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

/// All the datagrams carrying the first Init, excluding the optional junk
/// burst so wire-size comparisons charge only the Init itself.
fn first_flight(p: &mut Pair) -> Vec<EgressDatagram> {
    let key = p.pm_i.obf_key;
    let flight: Vec<_> = p
        .pm_i
        .on_tun(&dummy_tun_pkt(), 0)
        .iter()
        .filter(|d| {
            key.is_none_or(|k| {
                yip_obf::peek_header(&k, &d.bytes)
                    .expect("network envelope")
                    .0
                    != yip_obf::JUNK_TYPE
            })
        })
        .cloned()
        .collect();
    assert!(flight.len() > 1, "the v3 Init spans multiple datagrams");
    flight
}

fn wire_len(flight: &[EgressDatagram]) -> usize {
    flight.iter().map(|d| d.bytes.len()).sum()
}

/// Exercise the real fragment and envelope handling, collecting every reply.
fn send_flight(
    pm: &mut PeerManager,
    src: SocketAddr,
    flight: &[EgressDatagram],
    now: u64,
) -> Vec<EgressDatagram> {
    flight
        .iter()
        .flat_map(|d| udp(pm.on_udp(src, &d.bytes, now)))
        .collect()
}

/// Tests inspecting or modifying fields need the complete plaintext flight.
fn first_init(p: &mut Pair) -> Vec<u8> {
    assert!(p.pm_i.obf_key.is_none());
    single_handshake(&first_flight(p))
}

fn cookie_retry(out: DispatchOut<'_>) -> Vec<u8> {
    let retry = single_handshake(&udp(out));
    assert_eq!(
        retry[0],
        yip_wire::cookie::PACKET_TYPE_HANDSHAKE_INIT_COOKIE
    );
    retry
}

/// `[HandshakeInitCookie] ‖ cookie ‖ msg1 ‖ mac1`, msg1 taken from the plain
/// Init `init`: what anyone who saw `init` and knows the responder's public
/// key can build.
fn echo_cookie(
    cookie: &yip_crypto::cookie::Cookie,
    init: &[u8],
    responder_pub: &[u8; 32],
) -> Vec<u8> {
    let body = yip_wire::cookie::split_mac1(init).unwrap();
    let mut pkt = yip_wire::cookie::encode_init_with_cookie(cookie, &body[1..]);
    crate::handshake::seal_init(&mut pkt, responder_pub);
    pkt
}

/// The cookie in a cookie reply `reply` (plaintext).
fn cookie_in(reply: &[u8]) -> yip_crypto::cookie::Cookie {
    yip_wire::cookie::CookieReply::decode(reply)
        .expect("a cookie reply")
        .cookie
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
/// one with our `mac1` gets one cookie reply no larger than itself, and the
/// responder keeps nothing of any of them. Without the cookie, a legitimate
/// Init replayed from a spoofed source builds a session and moves the
/// endpoint there.
#[test]
fn spoofed_source_flood_under_load_allocates_no_session_state() {
    for obf in [false, true] {
        let mut p = pair(obf);
        p.pm_r.set_handshake_cookie_threshold(0);
        let legit = first_flight(&mut p);
        let sent = wire_len(&legit);
        for n in 0..512u32 {
            let src = SocketAddr::from(([198, 18, (n >> 8) as u8, n as u8], 40_000 + n as u16));
            let out = send_flight(&mut p.pm_r, src, &legit, u64::from(n));
            assert_eq!(out.len(), 1, "one reply per Init (obf {obf})");
            assert_eq!(out[0].dst, src, "the reply goes where the Init came from");
            assert!(
                out[0].bytes.len() <= sent,
                "a cookie reply ({}) must not outgrow its Init ({})",
                out[0].bytes.len(),
                sent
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

/// Under obfuscation a stale Init gets no cookie, and replaying one capture
/// fast enough to pass the load threshold must not change that: past a
/// few sightings the capture is no longer counted toward the load, so the
/// node stays below the threshold and silent to it.
#[test]
fn replaying_one_capture_under_obfuscation_does_not_load_the_node_or_draw_replies() {
    let mut p = pair(true);
    let captured = first_flight(&mut p);
    let resp = send_flight(&mut p.pm_r, p.ep_i, &captured, 0);
    assert_eq!(resp.len(), 1, "the real handshake");
    p.pm_r.drop_session(0, 1);
    let attacker: SocketAddr = "203.0.113.70:7070".parse().unwrap();
    let mut replies = 0;
    for n in 0..1_000u64 {
        replies += send_flight(&mut p.pm_r, attacker, &captured, 10 + n / 2).len();
    }
    assert_eq!(replies, 0, "a replayed capture draws nothing");
    let counted = p.pm_r.handshake_load.current;
    assert!(
        counted <= super::cookie_limit::REPEAT_BURST + 2,
        "{counted} Inits counted toward the load"
    );
    assert!(counted < DEFAULT_COOKIE_THRESHOLD);
}

/// A scanner that does not know the responder's public key gets nothing
/// back, not even a cookie under load: an Init sealed for another key, or
/// the right Init with any byte changed, fails `mac1` before anything is
/// sent. With obfuscation too (same network key).
#[test]
fn an_init_without_our_mac1_gets_no_reply_even_under_load() {
    for obf in [false, true] {
        let mut p = pair(obf);
        p.pm_r.set_handshake_cookie_threshold(0);
        // A well-formed Init for some other responder.
        let stranger = first_flight(&mut pair(obf));
        let src: SocketAddr = "198.18.9.9:9999".parse().unwrap();
        for n in 0..64u64 {
            assert!(
                send_flight(&mut p.pm_r, src, &stranger, n).is_empty(),
                "an Init for another key is not answered (obf {obf})"
            );
        }
        if !obf {
            // Our own Init with one byte changed, anywhere.
            let legit = first_init(&mut p);
            for i in [1, 40, legit.len() / 2, legit.len() - 1] {
                let mut bad = legit.clone();
                bad[i] ^= 1;
                assert!(udp(p.pm_r.on_udp(src, &bad, 100)).is_empty(), "byte {i}");
            }
            // Junk the size of an Init, with a cookie-Init type.
            let mut junk = vec![0x5Au8; legit.len()];
            junk[0] = PacketType::HandshakeInitCookie as u8;
            assert!(udp(p.pm_r.on_udp(src, &junk, 101)).is_empty());
        }
        assert_no_session_state(&p.pm_r, None);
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
        let init = first_flight(&mut p);

        // Round trip 1: a cookie, and nothing kept.
        let reply = send_flight(&mut p.pm_r, p.ep_i, &init, 10);
        assert_eq!(reply.len(), 1);
        assert!(reply[0].bytes.len() <= wire_len(&init));
        assert_no_session_state(&p.pm_r, None);

        // The initiator answers with the cookie at once.
        let retry = udp(p.pm_i.on_udp(p.ep_r, &reply[0].bytes, 20));
        assert!(retry.len() > 1);
        assert!(retry.iter().all(|d| d.dst == p.ep_r));
        let plain = retry
            .iter()
            .map(|d| match p.pm_r.obf_key {
                Some(_) => p.pm_r.deobf_ingress(p.ep_i, &d.bytes).expect("unmasks"),
                None => d.bytes.clone(),
            })
            .collect::<Vec<_>>();
        match &p.pm_i.peers[0].state {
            PeerSessionState::Handshaking(h) => {
                assert_eq!(h.init_pkt[0], PacketType::HandshakeInitCookie as u8);
                assert_eq!(
                    handshake_messages(plain.iter().map(Vec::as_slice)).as_slice(),
                    std::slice::from_ref(&h.init_pkt)
                );
                assert_eq!(h.hs.cookie_rebuilds(), 1);
            }
            _ => panic!("still handshaking"),
        }

        // Round trip 2: the handshake.
        let resp = send_flight(&mut p.pm_r, p.ep_i, &retry, 30);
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

    let retry = cookie_retry(p.pm_i.on_udp(p.ep_r, &reply[0].bytes, 20));
    let resp = resp_bytes(&p.pm_r.on_udp(p.ep_i, &retry, 30));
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
    let replay = udp(p.pm_r.on_udp(p.ep_i, &retry, 60));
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
            sent_us: 0,
            via_relay: false,
        });
    }
    let reply = udp(pm_b.on_udp(ep_a, &init_pkt, 100));
    assert_eq!(reply.len(), 1);
    assert_eq!(reply[0].bytes[0], PacketType::HandshakeCookie as u8);
    assert_eq!(established_tag(&pm_b, 0), Some(old_tag));

    let retry = cookie_retry(pm_a.on_udp(ep_b, &reply[0].bytes, 110));
    let resp = resp_bytes(&pm_b.on_udp(ep_a, &retry, 120));
    assert_eq!(resp.len(), 1, "the rekey goes through on the retry");
    let _ = pm_a.on_udp(ep_b, &resp[0], 130);
    let new_tag = established_tag(&pm_a, 0).unwrap();
    assert_ne!(new_tag, old_tag, "A moved to the new epoch");
    assert_eq!(pm_b.peers[0].last_accepted_init_ts, Some(ahead));
}

/// An Init rebuilt for a cookie is not the one first sent: even when the
/// cookie came back within the same millisecond, the reply to it times no
/// round trip. The same exchange without a cookie does.
#[test]
fn a_handshake_completed_by_cookie_times_no_round_trip() {
    for load in [false, true] {
        let mut p = pair(false);
        if load {
            p.pm_r.set_handshake_cookie_threshold(0);
        }
        let mut to_r = first_flight(&mut p);
        while !to_r.is_empty() {
            let to_i = send_flight(&mut p.pm_r, p.ep_i, &to_r, 0);
            to_r = send_flight(&mut p.pm_i, p.ep_r, &to_i, 0);
        }
        assert!(established_tag(&p.pm_i, 0).is_some(), "load {load}");
        assert_eq!(p.pm_i.peers[0].rtt_us.is_some(), !load, "load {load}");
    }
}

/// The same for a rekey.
#[test]
fn a_rekey_completed_by_cookie_times_no_round_trip() {
    let (mut pm_a, mut pm_b, ep_a, ep_b, kp_a, kp_b) = established_pm_pair(1_000_000);
    pm_b.set_handshake_cookie_threshold(0);
    pm_a.peers[0].rtt_us = None;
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
            sent_us: 0,
            via_relay: false,
        });
    }
    let old_tag = established_tag(&pm_a, 0).unwrap();
    let reply = udp(pm_b.on_udp(ep_a, &init_pkt, 100));
    assert_eq!(reply[0].bytes[0], PacketType::HandshakeCookie as u8);
    let retry = cookie_retry(pm_a.on_udp(ep_b, &reply[0].bytes, 100));
    let resp = resp_bytes(&pm_b.on_udp(ep_a, &retry, 100));
    assert_eq!(resp.len(), 1);
    let _ = pm_a.on_udp(ep_b, &resp[0], 100);
    assert_ne!(established_tag(&pm_a, 0).unwrap(), old_tag);
    assert_eq!(pm_a.peers[0].rtt_us, None);
}

/// A cookie is refused from another source or for another ephemeral key; the Init is then judged as one without a cookie (so,
/// under load, answered with a fresh cookie and nothing else).
#[test]
fn an_expired_or_misbound_cookie_is_refused() {
    let mut p = pair(false);
    p.pm_r.set_handshake_cookie_threshold(0);
    let init = first_init(&mut p);
    let reply = udp(p.pm_r.on_udp(p.ep_i, &init, 0));
    let retry = cookie_retry(p.pm_i.on_udp(p.ep_r, &reply[0].bytes, 1));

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
    let (cookie, _) =
        yip_wire::cookie::decode_init_with_cookie(yip_wire::cookie::split_mac1(&retry).unwrap())
            .unwrap();
    let (_hs, fresh) = HandshakeState::start_initiator(
        &p.kp_i.private,
        &p.kp_r.public,
        &crate::handshake::frame_init_payload_with_cookie(&cookie, &[]),
    )
    .unwrap();
    let swapped = echo_cookie(&cookie, &fresh, &p.kp_r.public);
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
    let retry = cookie_retry(p.pm_i.on_udp(p.ep_r, &reply[0].bytes, 1));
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
    let cookie = cookie_in(&reply[0].bytes);
    let echoed = echo_cookie(&cookie, &captured, &p.kp_r.public);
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
        let init = first_flight(&mut p);
        let sent = wire_len(&init);
        // One Init many times, to draw padding: lift the repeat limit.
        p.pm_r.init_repeats = super::cookie_limit::InitRepeatLimit::unlimited();
        let mut largest = 0;
        for n in 0..400u64 {
            let src = SocketAddr::from(([198, 19, 0, (n % 250) as u8], 5000 + n as u16));
            let out = send_flight(&mut p.pm_r, src, &init, n);
            assert_eq!(out.len(), 1);
            let wire = out[0].bytes.len();
            largest = largest.max(wire);
            assert!(wire <= sent, "{wire} > {sent} (buckets {buckets:?})");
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
        let at = 2 + u64::try_from(n).unwrap();
        let r = udp(p.pm_r.on_udp(p.ep_i, &init, at)).pop().unwrap().bytes;
        cookie_retry(p.pm_i.on_udp(p.ep_r, &r, at));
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
    cookie_retry(p.pm_i.on_udp(p.ep_r, &reply, 2));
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

/// A second with exactly the threshold of Inits does not load the next.
#[test]
fn a_previous_second_at_the_threshold_is_no_load() {
    let mut l = HandshakeLoad::default();
    assert!(!l.note(0, 2));
    assert!(!l.note(10, 2));
    assert!(!l.note(1_000, 2), "the second before had 2, not more");
}

// ── #566 security review follow-ups ────────────────────────────────────

/// An Init accepted as fresh can still carry a valid cookie (one asked for
/// under load). Accepting it spends that cookie: a replay of the same
/// cookie-bearing Init from the same address, within the cookie's
/// lifetime, after the session is gone, gets no session.
#[test]
fn a_cookie_carried_by_a_fresh_init_is_spent_when_it_is_accepted() {
    let mut p = pair(false);
    p.pm_r.set_handshake_cookie_threshold(0);
    let init = first_init(&mut p);
    let reply = udp(p.pm_r.on_udp(p.ep_i, &init, 10)).pop().unwrap().bytes;
    let retry = cookie_retry(p.pm_i.on_udp(p.ep_r, &reply, 20));
    let resp = resp_bytes(&p.pm_r.on_udp(p.ep_i, &retry, 30));
    assert_eq!(resp.len(), 1, "accepted, its timestamp fresh");
    assert!(
        p.pm_r.peers[0].last_cookie_issued_ms >= Some(30),
        "accepting it spent every cookie issued so far"
    );

    p.pm_r.drop_session(0, 40);
    for (n, at) in [1_000u64, 60_000, 110_000].into_iter().enumerate() {
        let out = udp(p.pm_r.on_udp(p.ep_i, &retry, at));
        assert!(
            out.iter()
                .all(|d| d.bytes[0] == PacketType::HandshakeCookie as u8),
            "replay {n} must not get a handshake"
        );
        assert!(matches!(p.pm_r.peers[0].state, PeerSessionState::Idle));
        assert!(p.pm_r.by_tag.is_empty());
    }
}

/// The same while Established: the session was rebuilt since by another,
/// plain Init (so the replay's ephemeral is not the one answered last and
/// no retransmit dedup catches it). A replay of the cookie-bearing Init
/// installs no `next` epoch.
#[test]
fn a_spent_cookie_installs_no_next_epoch_in_a_later_session() {
    let mut p = pair(false);
    p.pm_r.set_handshake_cookie_threshold(0);
    let init = first_init(&mut p);
    let reply = udp(p.pm_r.on_udp(p.ep_i, &init, 10)).pop().unwrap().bytes;
    let retry = cookie_retry(p.pm_i.on_udp(p.ep_r, &reply, 20));
    assert_eq!(resp_bytes(&p.pm_r.on_udp(p.ep_i, &retry, 30)).len(), 1);
    p.pm_r
        .set_handshake_cookie_threshold(DEFAULT_COOKIE_THRESHOLD);

    // The session is lost and rebuilt by a fresh plain Init.
    p.pm_r.drop_session(0, 500);
    let (_hs, again) = HandshakeState::start_initiator(
        &p.kp_i.private,
        &p.kp_r.public,
        &crate::handshake::frame_init_payload(&[]),
    )
    .unwrap();
    assert_eq!(resp_bytes(&p.pm_r.on_udp(p.ep_i, &again, 1_000)).len(), 1);
    let tag = established_tag(&p.pm_r, 0).expect("re-established");

    let out = udp(p.pm_r.on_udp(p.ep_i, &retry, 2_000));
    assert!(
        out.iter()
            .all(|d| d.bytes[0] != PacketType::HandshakeResp as u8),
        "no handshake for the replay"
    );
    let PeerSessionState::Established(epochs) = &p.pm_r.peers[0].state else {
        panic!("still established");
    };
    assert!(epochs.next.is_none(), "no next epoch from a spent cookie");
    assert_eq!(established_tag(&p.pm_r, 0), Some(tag));
}

/// The hijack check in membership mode, where msg1's payload carries a
/// certificate long enough to read as `ts ‖ cookie ‖ cert`: the payload
/// says it is the plain form, so the cookie-bearing Init is dropped. The
/// initiator is a root, so no certificate check stands in for that one.
/// (`a_captured_cookie_init_rewrapped_with_a_new_cookie_does_not_hijack`
/// covers the inner/outer cookie comparison.)
#[test]
fn a_replayed_init_with_an_echoed_cookie_does_not_hijack_in_membership_mode() {
    let ca = test_ca();
    let kp_i = generate_keypair();
    let kp_r = generate_keypair();
    let ep_i: SocketAddr = "10.5.67.1:1000".parse().unwrap();
    let ca_pub = ca.verifying_key().to_bytes();
    let own_sign = ed25519_dalek::SigningKey::from_bytes(&[202u8; 32]);
    let membership = Membership::new(
        vec![ca_pub],
        TEST_NET,
        mk_cert(&ca, kp_r.public, own_sign.verifying_key().to_bytes()),
        own_sign.to_bytes(),
        yip_membership::RootSet {
            pq_keys: Default::default(),
            roots: vec![(kp_i.public, ep_i)],
            version: 0,
            ca_sig: [0u8; 64],
        },
        vec!["10.5.67.2:2000".parse().unwrap()],
    );
    let cfg_i = PeerConfig {
        public_key: kp_i.public,
        endpoint: None,
        alias: None,
        kem: None,
        pq_public_key: None,
    };
    let mut pm_r = PeerManager::new(
        kp_r.private,
        kp_r.public,
        &[cfg_i],
        TunnelMode::L3Tun,
        None,
        Some(membership),
        false,
    );
    assert!(pm_r.is_root(kp_i.public));
    let i_sign = ed25519_dalek::SigningKey::from_bytes(&[203u8; 32]);
    let mut cert = Vec::new();
    mk_cert(&ca, kp_i.public, i_sign.verifying_key().to_bytes()).encode(&mut cert);
    assert!(cert.len() > yip_crypto::cookie::COOKIE_LEN);

    let (_hs, captured) = HandshakeState::start_initiator(
        &kp_i.private,
        &kp_r.public,
        &init_payload_with_ts(crate::handshake::now_tai64n(), &cert),
    )
    .unwrap();
    assert_eq!(resp_bytes(&pm_r.on_udp(ep_i, &captured, 0)).len(), 1);
    pm_r.drop_session(0, 1);
    let watermark = pm_r.peers[0].last_accepted_init_ts;

    let attacker: SocketAddr = "203.0.113.67:6767".parse().unwrap();
    let reply = udp(pm_r.on_udp(attacker, &captured, 10));
    assert_eq!(reply.len(), 1, "a stale Init gets a cookie (no obf)");
    let echoed = echo_cookie(&cookie_in(&reply[0].bytes), &captured, &kp_r.public);
    let out = udp(pm_r.on_udp(attacker, &echoed, 20));
    assert!(
        out.iter()
            .all(|d| d.bytes[0] != PacketType::HandshakeResp as u8),
        "no handshake for the attacker"
    );
    assert!(matches!(pm_r.peers[0].state, PeerSessionState::Idle));
    assert_eq!(pm_r.peers[0].endpoint, Some(ep_i), "endpoint not hijacked");
    assert_eq!(pm_r.peers[0].last_accepted_init_ts, watermark);
    assert!(pm_r.by_tag.is_empty());
}

/// An unknown member (valid certificate, not in the table) whose first Init
/// is behind the boot floor gets no peer entry.
#[test]
fn an_unknown_members_stale_init_creates_no_peer_entry() {
    let ca = test_ca();
    let kp_i = generate_keypair();
    let kp_r = generate_keypair();
    let mut pm_r = PeerManager::new(
        kp_r.private,
        kp_r.public,
        &[],
        TunnelMode::L3Tun,
        None,
        Some(membership_for(&ca, kp_r.public)),
        false,
    );
    let i_sign = ed25519_dalek::SigningKey::from_bytes(&[204u8; 32]);
    let mut cert = Vec::new();
    mk_cert(&ca, kp_i.public, i_sign.verifying_key().to_bytes()).encode(&mut cert);
    let stale = older_ts(pm_r.boot_floor_ts);
    let (_hs, init) = HandshakeState::start_initiator(
        &kp_i.private,
        &kp_r.public,
        &init_payload_with_ts(stale, &cert),
    )
    .unwrap();
    let src: SocketAddr = "10.5.68.1:1000".parse().unwrap();
    let out = pm_r.on_udp(src, &init, 0);
    assert_cookie_reply_only(&out, src, "a stale first Init gets at most a cookie");
    assert!(pm_r.peers.is_empty(), "no peer entry for a stale Init");
    assert!(pm_r.by_tag.is_empty());

    // A fresh one from the same member is admitted.
    let (_hs, init) = HandshakeState::start_initiator(
        &kp_i.private,
        &kp_r.public,
        &init_payload_with_ts(crate::handshake::now_tai64n(), &cert),
    )
    .unwrap();
    assert_eq!(resp_bytes(&pm_r.on_udp(src, &init, 1)).len(), 1);
    assert_eq!(pm_r.peers.len(), 1);
}

/// The reply to a stale Init is opt-in where it would help a prober: by
/// default a node with `obf_psk` stays silent (a cookie for a replayed
/// captured Init would tell an active prober what it is), a node without
/// answers; either way can be set.
#[test]
fn the_cookie_for_a_stale_init_defaults_off_under_obfuscation() {
    for (obf, setting, answered) in [
        (false, None, true),
        (false, Some(false), false),
        (true, None, false),
        (true, Some(true), true),
    ] {
        let mut p = pair(obf);
        p.pm_r.set_handshake_cookie_on_stale(setting);
        p.pm_r.boot_floor_ts = (0..3600).fold(crate::handshake::now_tai64n(), |t, _| newer_ts(t));
        let init = first_flight(&mut p);
        let out = send_flight(&mut p.pm_r, p.ep_i, &init, 10);
        assert_eq!(!out.is_empty(), answered, "obf {obf}, setting {setting:?}");
        if answered {
            assert_eq!(
                ptype_of(&mut p.pm_r, p.ep_i, &out[0].bytes),
                PacketType::HandshakeCookie as u8
            );
        }
        assert_no_session_state(&p.pm_r, None);
    }
}

/// One address resending a valid cookie gets [`cookie_limit::BURST`] Inits
/// handled at once, then nothing until it earns another; a second
/// initiator behind the same NAT address (another port) is not held back.
#[test]
fn a_source_resending_a_valid_cookie_is_rate_limited() {
    let mut p = pair(false);
    p.pm_r.set_handshake_cookie_threshold(0);
    let init = first_init(&mut p);
    let reply = udp(p.pm_r.on_udp(p.ep_i, &init, 10)).pop().unwrap().bytes;
    let retry = cookie_retry(p.pm_i.on_udp(p.ep_r, &reply, 20));
    for n in 0..super::cookie_limit::BURST {
        let out = udp(p.pm_r.on_udp(p.ep_i, &retry, 30));
        assert_eq!(out.len(), 1, "Init {n} within the burst is handled");
    }
    assert!(
        udp(p.pm_r.on_udp(p.ep_i, &retry, 30)).is_empty(),
        "past the burst it is dropped before any DH"
    );
    let later = 30 + super::cookie_limit::REFILL_MS;
    assert_eq!(udp(p.pm_r.on_udp(p.ep_i, &retry, later)).len(), 1);

    // Another initiator behind the same address completes meanwhile.
    let kp_n = generate_keypair();
    let neighbour = SocketAddr::new(p.ep_i.ip(), p.ep_i.port() + 1);
    p.pm_r.admit_member(kp_n.public, Vec::new(), later);
    let (mut hs, n_init) = HandshakeState::start_initiator(
        &kp_n.private,
        &p.kp_r.public,
        &crate::handshake::frame_init_payload(&[]),
    )
    .unwrap();
    let n_reply = udp(p.pm_r.on_udp(neighbour, &n_init, later)).pop().unwrap();
    let n_retry = hs
        .rebuild_with_cookie(&cookie_in(&n_reply.bytes), &[])
        .unwrap();
    assert_eq!(
        resp_bytes(&p.pm_r.on_udp(neighbour, &n_retry, later)).len(),
        1
    );
}

/// A cookie-bearing Init too large for the path, split into fragments by
/// the initiator, is reassembled and answered like a whole one.
#[test]
fn a_fragmented_cookie_bearing_init_completes() {
    let mut p = pair(false);
    p.pm_r.set_handshake_cookie_threshold(0);
    p.pm_i.set_max_egress_len(500);
    p.pm_r.set_max_egress_len(500);
    let init_frags = first_flight(&mut p);
    let (last, partial) = init_frags.split_last().unwrap();
    assert!(send_flight(&mut p.pm_r, p.ep_i, partial, 1).is_empty());
    assert_no_session_state(&p.pm_r, None);
    assert_eq!(p.pm_r.handshake_load.current, 0);
    let reply = udp(p.pm_r.on_udp(p.ep_i, &last.bytes, 1));
    assert_eq!(reply.len(), 1);
    assert_eq!(reply[0].bytes[0], PacketType::HandshakeCookie as u8);
    let retry = udp(p.pm_i.on_udp(p.ep_r, &reply[0].bytes, 2));
    assert!(retry.len() > 1, "the cookie-bearing Init goes in fragments");
    assert!(retry
        .iter()
        .all(|d| d.bytes[0] == PacketType::HandshakeFrag as u8));
    let (last, partial) = retry.split_last().unwrap();
    assert!(send_flight(&mut p.pm_r, p.ep_i, partial, 3).is_empty());
    assert_no_session_state(&p.pm_r, None);
    let resp = udp(p.pm_r.on_udp(p.ep_i, &last.bytes, 3));
    assert!(resp.len() > 1, "the response also spans datagrams");
    assert!(wire_len(&resp) < wire_len(&retry));
    assert!(resp.iter().all(|d| d.bytes.len() <= 500));
    let (first, rest) = resp.split_first().unwrap();
    send_flight(&mut p.pm_i, p.ep_r, rest, 4);
    assert!(established_tag(&p.pm_i, 0).is_none());
    let _ = p.pm_i.on_udp(p.ep_r, &first.bytes, 4);
    assert!(established_tag(&p.pm_i, 0).is_some());
    assert_eq!(established_tag(&p.pm_i, 0), established_tag(&p.pm_r, 0));
}

/// Both sides initiate at once while both are loaded: each gets a cookie,
/// each retries, and they still end on one session (the glare rule).
#[test]
fn simultaneous_handshakes_under_load_converge_through_cookies() {
    let mut p = pair(false);
    // Each knows the other's endpoint.
    p.pm_r.peers[0].endpoint = Some(p.ep_i);
    p.pm_i.set_handshake_cookie_threshold(0);
    p.pm_r.set_handshake_cookie_threshold(0);
    let mut to_r: Vec<Vec<u8>> = p
        .pm_i
        .on_tun(&dummy_tun_pkt(), 0)
        .iter()
        .map(|d| d.bytes.clone())
        .collect();
    let mut to_i: Vec<Vec<u8>> = p
        .pm_r
        .on_tun(&dummy_tun_pkt(), 0)
        .iter()
        .map(|d| d.bytes.clone())
        .collect();
    assert!(!to_r.is_empty() && !to_i.is_empty(), "both initiate");
    for step in 1..20u64 {
        let mut next_r = Vec::new();
        let mut next_i = Vec::new();
        for dg in to_r.drain(..) {
            next_i.extend(
                udp(p.pm_r.on_udp(p.ep_i, &dg, step))
                    .into_iter()
                    .map(|d| d.bytes),
            );
        }
        for dg in to_i.drain(..) {
            next_r.extend(
                udp(p.pm_i.on_udp(p.ep_r, &dg, step))
                    .into_iter()
                    .map(|d| d.bytes),
            );
        }
        to_r = next_r;
        to_i = next_i;
        if established_tag(&p.pm_i, 0).is_some()
            && established_tag(&p.pm_i, 0) == established_tag(&p.pm_r, 0)
        {
            return;
        }
    }
    panic!(
        "no single session: {:?} vs {:?}",
        established_tag(&p.pm_i, 0),
        established_tag(&p.pm_r, 0)
    );
}

/// An initiator that got a cookie and then moved to the relay resends its
/// cookie-bearing Init there. The responder answers it over the relay (it
/// used to ignore that type there, so the attempt stalled), but the cookie
/// grants nothing: a stale timestamp stays refused.
#[test]
fn a_cookie_bearing_init_resent_over_the_relay_completes() {
    let local = generate_keypair();
    let peer_kp = generate_keypair();
    let cfg_peer = PeerConfig {
        public_key: peer_kp.public,
        endpoint: None,
        alias: None,
        kem: None,
        pq_public_key: None,
    };
    let (mut pm, _sent) = pm_with_mock_rdv(&local, &[cfg_peer]);
    let cookie = [0xABu8; yip_crypto::cookie::COOKIE_LEN];

    let (mut hs, _plain) = HandshakeState::start_initiator(
        &peer_kp.private,
        &local.public,
        &crate::handshake::frame_init_payload(&[]),
    )
    .unwrap();
    let rebuilt = hs.rebuild_with_cookie(&cookie, &[]).unwrap();
    assert_eq!(rebuilt[0], PacketType::HandshakeInitCookie as u8);
    let out = pm.on_udp(mock_server(), &relay_deliver(&peer_kp, rebuilt), 0);
    assert!(has_relayed_handshake_resp(&out), "answered over the relay");
    assert!(matches!(
        pm.peers[0].state,
        PeerSessionState::Established(_)
    ));

    // Stale, with a cookie, over the relay: refused.
    pm.drop_session(0, 1);
    // (`rebuild_with_cookie` stamps a fresh ts, so build it by hand: an
    // old ts, then the same cookie inside msg1 as outside.)
    let (_hs, plain) = HandshakeState::start_initiator(
        &peer_kp.private,
        &local.public,
        &init_payload_with_ts_and_cookie(older_ts(pm.boot_floor_ts), &cookie, &[]),
    )
    .unwrap();
    let stale = echo_cookie(&cookie, &plain, &local.public);
    let out = pm.on_udp(mock_server(), &relay_deliver(&peer_kp, stale), 2);
    assert!(!has_relayed_handshake_resp(&out));
    assert!(matches!(pm.peers[0].state, PeerSessionState::Idle));
}

/// A two-shard responder: the Init, the cookie-bearing retry and the
/// initiator's cookie reply all land on a worker shard, which forwards
/// them to shard 0, where the handshake completes.
#[test]
fn a_cookie_round_trip_across_real_shards_completes() {
    let mut p = pair(false);
    p.pm_r.set_handshake_cookie_threshold(0);
    p.pm_r.set_shard_id(0);
    p.pm_r.num_shards = 2;
    let cfg_i = PeerConfig {
        public_key: p.kp_i.public,
        endpoint: None,
        alias: None,
        kem: None,
        pq_public_key: None,
    };
    let mut worker = PeerManager::new(
        p.kp_r.private,
        p.kp_r.public,
        &[cfg_i],
        TunnelMode::L3Tun,
        None,
        None,
        false,
    );
    worker.set_shard_id(1);
    worker.num_shards = 2;

    // Every handshake datagram the worker gets goes to shard 0.
    let ep_i = p.ep_i;
    let mut via_worker = |pm_r: &mut PeerManager, flight: &[EgressDatagram], at| {
        assert!(flight.len() > 1);
        flight
            .iter()
            .flat_map(|d| {
                let dg = d.bytes.as_slice();
                assert!(udp(worker.on_udp(ep_i, dg, at)).is_empty());
                match crate::sharding::forward_peer_datagram_to_shard0(1, dg, ep_i) {
                    Some(crate::sharding::ShardMsg::PeerDatagram(bytes, src)) => {
                        udp(pm_r.on_udp(src, &bytes, at))
                    }
                    _ => panic!("type {} not forwarded to shard 0", dg[0]),
                }
            })
            .collect::<Vec<_>>()
    };
    let init = first_flight(&mut p);
    let reply = via_worker(&mut p.pm_r, &init, 1);
    assert_eq!(reply[0].bytes[0], PacketType::HandshakeCookie as u8);
    // The cookie reply reaching an initiator's worker shard is forwarded too.
    assert!(crate::sharding::forward_peer_datagram_to_shard0(1, &reply[0].bytes, p.ep_r).is_some());
    let retry = udp(p.pm_i.on_udp(p.ep_r, &reply[0].bytes, 2));
    let resp = via_worker(&mut p.pm_r, &retry, 3);
    assert_eq!(resp[0].bytes[0], PacketType::HandshakeResp as u8);
    let _ = p.pm_i.on_udp(p.ep_r, &resp[0].bytes, 4);
    assert!(established_tag(&p.pm_i, 0).is_some());
    assert_eq!(established_tag(&p.pm_i, 0), established_tag(&p.pm_r, 0));
}

/// The padding of obfuscated cookie replies is spread over its range, not
/// piled up at the cap, and with traffic-defense buckets every reply is
/// exactly one of them (and still no larger than the Init).
#[test]
fn obfuscated_cookie_replies_are_spread_out_and_on_bucket() {
    let mut p = pair(true);
    p.pm_r.set_handshake_cookie_threshold(0);
    let init = first_flight(&mut p);
    // One Init many times, to draw padding: lift the repeat limit.
    p.pm_r.init_repeats = super::cookie_limit::InitRepeatLimit::unlimited();
    let mut sizes = Vec::new();
    for n in 0..2_000u64 {
        let src = SocketAddr::from(([198, 20, (n >> 8) as u8, n as u8], 7000));
        let out = send_flight(&mut p.pm_r, src, &init, n / 64);
        sizes.push(out[0].bytes.len());
    }
    let max = COOKIE_REPLY_MAX_WIRE.min(wire_len(&init));
    let at_max = sizes.iter().filter(|&&s| s == max).count();
    assert!(at_max < 40, "{at_max} of 2000 replies at the cap");
    let mid = (yip_obf::MIN_ENVELOPE + yip_wire::cookie::COOKIE_REPLY_LEN - 1 + max) / 2;
    let low = sizes.iter().filter(|&&s| s < mid).count();
    assert!(
        (700..1300).contains(&low),
        "{low} of 2000 below the midpoint"
    );
    assert!(sizes.iter().all(|&s| s <= max));

    let buckets = vec![128, 300, 512, 1024, 1420];
    let mut p = pair(true);
    p.pm_r.set_handshake_cookie_threshold(0);
    p.pm_r
        .set_traffic_defense(crate::config::TrafficDefenseConfig {
            preset: yip_obf::TrafficDefensePreset::Balanced,
            buckets: buckets.clone(),
            ..Default::default()
        });
    let init = first_flight(&mut p);
    p.pm_r.init_repeats = super::cookie_limit::InitRepeatLimit::unlimited();
    let mut seen = std::collections::BTreeSet::new();
    for n in 0..600u64 {
        let src = SocketAddr::from(([198, 21, (n >> 8) as u8, n as u8], 7000));
        let wire = send_flight(&mut p.pm_r, src, &init, n / 64)[0].bytes.len();
        assert!(buckets.contains(&wire), "{wire} is not a bucket");
        assert!(wire <= wire_len(&init));
        seen.insert(wire);
    }
    assert_eq!(
        seen.into_iter().collect::<Vec<_>>(),
        vec![128, 300, 512],
        "every bucket under the cap is used"
    );
}

/// A captured cookie-bearing Init, its cookie swapped for a fresh one the
/// attacker was issued for its own address: the cookie sealed inside msg1
/// is the old one, so the Init is dropped. This is the case where the
/// inner/outer comparison is what decides (the payload form matches).
#[test]
fn a_captured_cookie_init_rewrapped_with_a_new_cookie_does_not_hijack() {
    let mut p = pair(false);
    p.pm_r.set_handshake_cookie_threshold(0);
    let init = first_init(&mut p);
    let reply = udp(p.pm_r.on_udp(p.ep_i, &init, 0));
    let retry = cookie_retry(p.pm_i.on_udp(p.ep_r, &reply[0].bytes, 1));
    let resp = resp_bytes(&p.pm_r.on_udp(p.ep_i, &retry, 2));
    assert_eq!(resp.len(), 1, "the real handshake completes");
    p.pm_r.drop_session(0, 3);
    let watermark = p.pm_r.peers[0].last_accepted_init_ts;

    let attacker: SocketAddr = "203.0.113.68:6868".parse().unwrap();
    let reply = udp(p.pm_r.on_udp(attacker, &retry, 10));
    assert_eq!(reply.len(), 1, "a cookie for the attacker's address");
    let fresh = cookie_in(&reply[0].bytes);
    let (_, msg1) =
        yip_wire::cookie::decode_init_with_cookie(yip_wire::cookie::split_mac1(&retry).unwrap())
            .unwrap();
    let mut rewrapped = yip_wire::cookie::encode_init_with_cookie(&fresh, msg1);
    crate::handshake::seal_init(&mut rewrapped, &p.kp_r.public);
    let out = resp_bytes(&p.pm_r.on_udp(attacker, &rewrapped, 20));
    assert!(out.is_empty(), "no handshake for the attacker");
    assert!(matches!(p.pm_r.peers[0].state, PeerSessionState::Idle));
    assert_eq!(
        p.pm_r.peers[0].endpoint,
        Some(p.ep_i),
        "endpoint not hijacked"
    );
    assert_eq!(p.pm_r.peers[0].last_accepted_init_ts, watermark);
}

/// The private key of `pm`'s first peer, as `pm_mesh_established_peer`
/// registered it.
fn mesh_peer_priv(pm: &PeerManager) -> [u8; 32] {
    peer_test_key_registry()
        .lock()
        .unwrap()
        .get(&pm.peers[0].pubkey)
        .expect("registered by pm_mesh_established_peer")
        .0
}

/// The outer packet type of an Init is not authenticated: anyone with the
/// responder's public key can recompute `mac1`. A cookie-form Init sent on
/// under the plain type must be dropped before its certificate is read,
/// leaving the live session alone.
#[test]
fn a_cookie_form_init_sent_as_plain_leaves_the_session_alone() {
    let (mut pm, tag) = pm_mesh_established_peer([31u8; 32], [32u8; 32], 100_000);
    let cert = valid_cert_bytes(&pm, 0);
    let cookie = [9u8; yip_crypto::cookie::COOKIE_LEN];
    // `start_initiator` frames `[HandshakeInit] ‖ msg1 ‖ mac1`: the plain
    // type around a cookie-form payload.
    let (_hs, flipped) = HandshakeState::start_initiator(
        &mesh_peer_priv(&pm),
        &pm.local_pub,
        &crate::handshake::frame_init_payload_with_cookie(&cookie, &cert),
    )
    .unwrap();
    let out = resp_bytes(&pm.on_udp(peer_src(&pm, 0), &flipped, 200_000));
    assert!(out.is_empty(), "no handshake");
    assert_eq!(established_tag(&pm, 0), Some(tag), "the session stays");
}

/// The other flip: a plain Init sent on as `HandshakeInitCookie` with the
/// certificate's first bytes as its outer cookie. The payload says it is
/// plain, so it is dropped; the live session stays.
#[test]
fn a_plain_init_sent_with_a_cookie_type_leaves_the_session_alone() {
    let (mut pm, tag) = pm_mesh_established_peer([33u8; 32], [34u8; 32], 100_000);
    let cert = valid_cert_bytes(&pm, 0);
    let (_hs, plain) = HandshakeState::start_initiator(
        &mesh_peer_priv(&pm),
        &pm.local_pub,
        &crate::handshake::frame_init_payload(&cert),
    )
    .unwrap();
    let outer: yip_crypto::cookie::Cookie =
        cert[..yip_crypto::cookie::COOKIE_LEN].try_into().unwrap();
    let flipped = echo_cookie(&outer, &plain, &pm.local_pub);
    let src = peer_src(&pm, 0);
    let out = resp_bytes(&pm.on_udp(src, &flipped, 200_000));
    assert!(out.is_empty(), "no handshake");
    assert_eq!(established_tag(&pm, 0), Some(tag), "the session stays");
}

/// A mesh responder with one non-root member established over the relay:
/// `(pm, local, peer, peer cert, conn_tag)`.
fn relay_mesh() -> (
    PeerManager,
    yip_crypto::Keypair,
    yip_crypto::Keypair,
    Vec<u8>,
    u64,
) {
    let ca = test_ca();
    let local = generate_keypair();
    let peer = generate_keypair();
    let cfg = PeerConfig {
        public_key: peer.public,
        endpoint: None,
        alias: None,
        kem: None,
        pq_public_key: None,
    };
    let (mut pm, _sent) =
        pm_with_mock_rdv_and_membership(&local, &[cfg], membership_for(&ca, local.public));
    let sign = ed25519_dalek::SigningKey::from_bytes(&[35u8; 32]);
    let mut cert = Vec::new();
    mk_cert(&ca, peer.public, sign.verifying_key().to_bytes()).encode(&mut cert);
    assert!(!pm.is_root(peer.public));
    let (_hs, init) = HandshakeState::start_initiator(
        &peer.private,
        &local.public,
        &crate::handshake::frame_init_payload(&cert),
    )
    .unwrap();
    let out = pm.on_udp(mock_server(), &relay_deliver(&peer, init), 0);
    assert!(has_relayed_handshake_resp(&out));
    assert!(pm.peers[0].relay);
    let tag = established_tag(&pm, 0).expect("established over the relay");
    (pm, local, peer, cert, tag)
}

/// Both flips over the relay, which takes the cookie form from any sender
/// (the cookie grants nothing there): neither ends the live session.
#[test]
fn flipped_inits_over_the_relay_leave_the_session_alone() {
    // Cookie form under the plain type.
    let (mut pm, local, peer, cert, tag) = relay_mesh();
    let cookie = [9u8; yip_crypto::cookie::COOKIE_LEN];
    let (_hs, flipped) = HandshakeState::start_initiator(
        &peer.private,
        &local.public,
        &crate::handshake::frame_init_payload_with_cookie(&cookie, &cert),
    )
    .unwrap();
    let out = pm.on_udp(mock_server(), &relay_deliver(&peer, flipped), 10);
    assert!(!has_relayed_handshake_resp(&out));
    assert_eq!(established_tag(&pm, 0), Some(tag), "cookie form as plain");

    // Plain form under the cookie type, the cert's first bytes outside.
    let (_hs, plain) = HandshakeState::start_initiator(
        &peer.private,
        &local.public,
        &crate::handshake::frame_init_payload(&cert),
    )
    .unwrap();
    let outer: yip_crypto::cookie::Cookie =
        cert[..yip_crypto::cookie::COOKIE_LEN].try_into().unwrap();
    let flipped = echo_cookie(&outer, &plain, &local.public);
    let out = pm.on_udp(mock_server(), &relay_deliver(&peer, flipped), 20);
    assert!(!has_relayed_handshake_resp(&out));
    assert_eq!(established_tag(&pm, 0), Some(tag), "plain form as cookie");
}

/// Over the relay, a cookie-form Init whose outer cookie is not the one
/// sealed inside is dropped, as on the direct path.
#[test]
fn a_relayed_cookie_init_with_another_outer_cookie_is_dropped() {
    let (mut pm, local, peer, cert, tag) = relay_mesh();
    let inner = [9u8; yip_crypto::cookie::COOKIE_LEN];
    let other = [10u8; yip_crypto::cookie::COOKIE_LEN];
    let (_hs, init) = HandshakeState::start_initiator(
        &peer.private,
        &local.public,
        &crate::handshake::frame_init_payload_with_cookie(&inner, &cert),
    )
    .unwrap();
    let swapped = echo_cookie(&other, &init, &local.public);
    let out = pm.on_udp(mock_server(), &relay_deliver(&peer, swapped), 10);
    assert!(!has_relayed_handshake_resp(&out));
    assert_eq!(established_tag(&pm, 0), Some(tag));

    // The same Init with its own cookie outside is a real rekey.
    let (_hs, init) = HandshakeState::start_initiator(
        &peer.private,
        &local.public,
        &crate::handshake::frame_init_payload_with_cookie(&inner, &cert),
    )
    .unwrap();
    let matched = echo_cookie(&inner, &init, &local.public);
    let out = pm.on_udp(mock_server(), &relay_deliver(&peer, matched), 20);
    assert!(
        has_relayed_handshake_resp(&out),
        "the matching cookie rekeys"
    );
}

/// Deliver everything `pm_i` sends toward the responder to `pm_r` (as from
/// `p.ep_i`) and every reply for `p.ep_i` back to `pm_i`, at `now`.
fn deliver_both_ways(p: &mut Pair, from_i: Vec<EgressDatagram>, now: u64) {
    let mut pending = from_i;
    while !pending.is_empty() {
        let mut back = Vec::new();
        for d in pending.drain(..).filter(|d| d.dst == p.ep_r) {
            back.extend(
                udp(p.pm_r.on_udp(p.ep_i, &d.bytes, now))
                    .into_iter()
                    .filter(|r| r.dst == p.ep_i),
            );
        }
        for r in back {
            pending.extend(udp(p.pm_i.on_udp(p.ep_r, &r.bytes, now)));
        }
    }
}

/// Whether a data packet from `pm_i` reaches `pm_r`'s TUN.
fn data_flows(p: &mut Pair, now: u64) -> bool {
    let data = p.pm_i.on_tun(&dummy_tun_pkt(), now).to_vec();
    data.iter().any(|d| {
        matches!(
            p.pm_r.on_udp(p.ep_i, &d.bytes, now),
            DispatchOut::Tun(_) | DispatchOut::Both(..) | DispatchOut::TunBatch(_)
        )
    })
}

/// The ephemeral budget is not authenticated, so someone else replaying
/// the initiator's Init can spend it. An Init with a cookie valid for its
/// source is judged by that cookie, not by the budget: the initiator's
/// retry completes.
#[test]
fn a_cookie_retry_completes_after_another_address_spends_the_ephemeral() {
    for obf in [false, true] {
        let mut p = pair(obf);
        p.pm_r.set_handshake_cookie_threshold(0);
        let init = first_flight(&mut p);
        let reply = send_flight(&mut p.pm_r, p.ep_i, &init, 10);
        assert_eq!(reply.len(), 1);
        let attacker: SocketAddr = "203.0.113.71:7171".parse().unwrap();
        for n in 0..50u64 {
            send_flight(&mut p.pm_r, attacker, &init, 11 + n);
        }
        let retry = udp(p.pm_i.on_udp(p.ep_r, &reply[0].bytes, 70));
        assert!(retry.len() > 1);
        let resp = send_flight(&mut p.pm_r, p.ep_i, &retry, 80);
        assert_eq!(resp.len(), 1, "the retry is answered (obf {obf})");
        assert_eq!(
            ptype_of(&mut p.pm_i, p.ep_r, &resp[0].bytes),
            PacketType::HandshakeResp as u8,
            "with a handshake (obf {obf})"
        );
        let _ = p.pm_i.on_udp(p.ep_r, &resp[0].bytes, 90);
        assert!(established_tag(&p.pm_i, 0).is_some());
        assert_eq!(established_tag(&p.pm_i, 0), established_tag(&p.pm_r, 0));
        assert!(data_flows(&mut p, 100), "data flows (obf {obf})");
    }
}

/// An initiator holding no cookie, whose reply to its first Init was lost,
/// while another address replays that Init 100 times a second: its next
/// retransmit (about 1 s later) still completes the handshake, with and
/// without obfuscation, loaded (through a cookie) or not (handled within
/// the over-budget allowance).
#[test]
fn an_initiator_without_a_cookie_completes_while_its_ephemeral_is_replayed() {
    for obf in [false, true] {
        for loaded in [false, true] {
            let mut p = pair(obf);
            if loaded {
                p.pm_r.set_handshake_cookie_threshold(0);
            }
            let init = first_flight(&mut p);
            // The reply to the first Init (a handshake or a cookie) is lost.
            assert_eq!(send_flight(&mut p.pm_r, p.ep_i, &init, 0).len(), 1);
            let attacker: SocketAddr = "203.0.113.72:7272".parse().unwrap();
            let mut done_at = None;
            for t in (10..=3_000u64).step_by(10) {
                send_flight(&mut p.pm_r, attacker, &init, t);
                let out = p.pm_i.tick(t).map(<[EgressDatagram]>::to_vec);
                deliver_both_ways(&mut p, out.unwrap_or_default(), t);
                if established_tag(&p.pm_i, 0).is_some() {
                    done_at = Some(t);
                    break;
                }
            }
            let done_at = done_at
                .unwrap_or_else(|| panic!("no handshake in 3 s (obf {obf}, loaded {loaded})"));
            assert!(
                done_at <= 2_500,
                "completed at {done_at} ms (obf {obf}, loaded {loaded})"
            );
            assert_eq!(established_tag(&p.pm_i, 0), established_tag(&p.pm_r, 0));
            assert!(
                data_flows(&mut p, done_at + 10),
                "data flows (obf {obf}, loaded {loaded})"
            );
        }
    }
}

/// Over the relay, a rekey Init whose certificate field does not decode is
/// dropped and the live session stays; one whose certificate decodes but
/// has expired ends it.
#[test]
fn a_relayed_rekey_init_ends_the_session_only_for_a_cert_that_fails_verification() {
    use ed25519_dalek::Signer;
    let (mut pm, local, peer, _cert, tag) = relay_mesh();
    let (_hs, junk) = HandshakeState::start_initiator(
        &peer.private,
        &local.public,
        &crate::handshake::frame_init_payload(b"not-a-valid-cert"),
    )
    .unwrap();
    let out = pm.on_udp(mock_server(), &relay_deliver(&peer, junk), 10);
    assert!(!has_relayed_handshake_resp(&out));
    assert_eq!(
        established_tag(&pm, 0),
        Some(tag),
        "undecodable: the session stays"
    );

    let ca = test_ca();
    let sign = ed25519_dalek::SigningKey::from_bytes(&[35u8; 32]);
    let mut expired = mk_cert(&ca, peer.public, sign.verifying_key().to_bytes());
    expired.not_after = 1;
    expired.ca_sig = ca
        .sign(&yip_membership::cert::cert_signing_body(&expired))
        .to_bytes();
    let mut expired_bytes = Vec::new();
    expired.encode(&mut expired_bytes);
    let (_hs, init) = HandshakeState::start_initiator(
        &peer.private,
        &local.public,
        &crate::handshake::frame_init_payload(&expired_bytes),
    )
    .unwrap();
    let out = pm.on_udp(mock_server(), &relay_deliver(&peer, init), 20);
    assert!(!has_relayed_handshake_resp(&out));
    assert!(
        matches!(pm.peers[0].state, PeerSessionState::Idle),
        "expired: the session ends"
    );
    assert!(!pm.by_tag.values().any(|&i| i == 0));
}

/// Inits without our `mac1` are counted in a metric of their own (not the
/// handshake-failure one), and the log line says so at most once a minute,
/// with the count since the last line.
#[test]
fn inits_without_our_mac1_are_counted_and_logged_once_a_minute() {
    let mut p = pair(false);
    let stranger = first_init(&mut pair(false));
    let src: SocketAddr = "198.18.7.7:7777".parse().unwrap();
    let failures_before = p.pm_r.metrics().snapshot(&[]).crypto.handshake_failures;
    let _ = p.pm_r.on_udp(src, &stranger, 0);
    assert_eq!(p.pm_r.metrics().bad_mac1_dropped(), 1);
    assert_eq!(p.pm_r.bad_mac1_inits, (0, Some(0)), "the first is logged");
    for t in 1..=5u64 {
        let _ = p.pm_r.on_udp(src, &stranger, t * 1_000);
    }
    assert_eq!(p.pm_r.metrics().bad_mac1_dropped(), 6);
    assert_eq!(p.pm_r.bad_mac1_inits, (5, Some(0)), "counted, not logged");
    let _ = p.pm_r.on_udp(src, &stranger, 60_000);
    assert_eq!(
        p.pm_r.bad_mac1_inits,
        (0, Some(60_000)),
        "logged after a minute"
    );
    assert_eq!(p.pm_r.metrics().bad_mac1_dropped(), 7);
    assert_eq!(
        p.pm_r.metrics().snapshot(&[]).crypto.handshake_failures,
        failures_before
    );
}

/// The fallback past the global over-budget allowance: one stale capture
/// replayed from 40 source ports, below the load threshold. Every port has
/// its own over-budget allowance, so together they use up the global one.
/// With `obf_psk` nothing is sent back and the load count stays low;
/// without it, the fallback answers as for a stale Init, with a cookie.
#[test]
fn a_capture_replayed_from_many_ports_meets_the_stale_fallback() {
    for obf in [false, true] {
        let mut p = pair(obf);
        let captured = first_flight(&mut p);
        assert_eq!(send_flight(&mut p.pm_r, p.ep_i, &captured, 0).len(), 1);
        p.pm_r.drop_session(0, 1);
        let mut replies = 0usize;
        let mut cookies = 0usize;
        // 8 sightings spend the ephemeral's budget, then 40 ports send
        // their 2 over-budget Inits each (80 > the global 16) at once.
        for n in 0..(8 + 80u16) {
            let port = 20_000 + n / 2;
            let src = SocketAddr::from(([203, 0, 113, 80], port));
            for d in send_flight(&mut p.pm_r, src, &captured, 10) {
                replies += 1;
                if !obf && d.bytes[0] == PacketType::HandshakeCookie as u8 {
                    cookies += 1;
                }
            }
        }
        assert_eq!(
            p.pm_r.over_budget.global_left(),
            0,
            "the global allowance is used up (obf {obf})"
        );
        let counted = p.pm_r.handshake_load.current;
        assert!(
            counted <= super::cookie_limit::REPEAT_BURST + 1,
            "{counted} counted"
        );
        assert!(counted < DEFAULT_COOKIE_THRESHOLD);
        if obf {
            assert_eq!(replies, 0, "nothing back under obf_psk");
        } else {
            // Every replay is a stale Init answered with a cookie: the 7
            // left in the ephemeral's budget and the 16 of the global
            // allowance after a full handshake attempt, the rest by the
            // fallback, without one.
            assert_eq!(replies, 88, "every replay gets a cookie");
            assert_eq!(cookies, replies, "and nothing else");
        }
        assert!(matches!(p.pm_r.peers[0].state, PeerSessionState::Idle));
    }
}

/// A repeated Init also moves the freshness limit. The responder answered
/// Init 1 (the reply was lost), then answered the Init rebuilt for a
/// cookie (same ephemeral, newer timestamp) from its cache. After the
/// session drops, that rebuilt Init arriving again from another address is
/// refused as stale, and the endpoint does not move.
#[test]
fn a_repeated_init_also_moves_the_freshness_limit() {
    let mut p = pair(false);
    let init = first_init(&mut p);
    assert_eq!(
        resp_bytes(&p.pm_r.on_udp(p.ep_i, &init, 0)).len(),
        1,
        "Init 1"
    );
    // The reply is lost; the retransmit meets a loaded responder.
    p.pm_r.set_handshake_cookie_threshold(0);
    let reply = udp(p.pm_r.on_udp(p.ep_i, &init, 1000)).pop().unwrap().bytes;
    assert_eq!(reply[0], PacketType::HandshakeCookie as u8);
    let rebuilt = cookie_retry(p.pm_i.on_udp(p.ep_r, &reply, 1001));
    let resp = resp_bytes(&p.pm_r.on_udp(p.ep_i, &rebuilt, 1002));
    assert_eq!(resp.len(), 1, "Init 2 answered from the cache");
    let _ = p.pm_i.on_udp(p.ep_r, &resp[0], 1003);
    assert_eq!(established_tag(&p.pm_i, 0), established_tag(&p.pm_r, 0));

    p.pm_r
        .set_handshake_cookie_threshold(DEFAULT_COOKIE_THRESHOLD);
    p.pm_r.drop_session(0, 2000);
    let attacker: SocketAddr = "203.0.113.73:7373".parse().unwrap();
    let out = resp_bytes(&p.pm_r.on_udp(attacker, &rebuilt, 3000));
    assert!(out.is_empty(), "the repeated Init is refused as stale");
    assert!(matches!(p.pm_r.peers[0].state, PeerSessionState::Idle));
    assert_eq!(p.pm_r.peers[0].endpoint, Some(p.ep_i), "endpoint not moved");
}

/// The same over the relay: a relayed Init 1 is answered (reply lost), the
/// Init rebuilt for a cookie is answered from the cache over the relay;
/// after the session drops, that rebuilt Init arriving directly from
/// another address is refused as stale and the endpoint does not move.
#[test]
fn a_repeated_relayed_init_also_moves_the_freshness_limit() {
    let local = generate_keypair();
    let peer_kp = generate_keypair();
    let cfg = PeerConfig {
        public_key: peer_kp.public,
        endpoint: None,
        alias: None,
        kem: None,
        pq_public_key: None,
    };
    let (mut pm, _sent) = pm_with_mock_rdv(&local, &[cfg]);
    let (mut hs, init1) = HandshakeState::start_initiator(
        &peer_kp.private,
        &local.public,
        &crate::handshake::frame_init_payload(&[]),
    )
    .unwrap();
    let out = pm.on_udp(mock_server(), &relay_deliver(&peer_kp, init1), 0);
    assert!(has_relayed_handshake_resp(&out), "Init 1");
    let endpoint = pm.peers[0].endpoint;
    let cookie = [5u8; yip_crypto::cookie::COOKIE_LEN];
    let init2 = hs.rebuild_with_cookie(&cookie, &[]).unwrap();
    let out = pm.on_udp(mock_server(), &relay_deliver(&peer_kp, init2.clone()), 10);
    assert!(
        has_relayed_handshake_resp(&out),
        "Init 2 answered from the cache"
    );

    pm.drop_session(0, 20);
    let attacker: SocketAddr = "203.0.113.74:7474".parse().unwrap();
    let out = resp_bytes(&pm.on_udp(attacker, &init2, 30));
    assert!(out.is_empty(), "the repeated Init is refused as stale");
    assert!(matches!(pm.peers[0].state, PeerSessionState::Idle));
    assert_eq!(pm.peers[0].endpoint, endpoint, "endpoint not moved");
}

/// A repeated rekey Init in a live session (answered again from the next
/// epoch's cached reply) also moves the freshness limit: rebuilt for a
/// cookie, it carries a newer timestamp, and after the session drops it
/// is refused when it arrives again from another address.
#[test]
fn a_repeated_rekey_init_also_moves_the_freshness_limit() {
    let mut p = pair(false);
    let init = first_init(&mut p);
    let resp = resp_bytes(&p.pm_r.on_udp(p.ep_i, &init, 0));
    let _ = p.pm_i.on_udp(p.ep_r, &resp[0], 1);
    assert!(established_tag(&p.pm_r, 0).is_some());

    // A rekey Init from the peer (new ephemeral); its reply is lost.
    let (mut hs, rekey) = HandshakeState::start_initiator(
        &p.kp_i.private,
        &p.kp_r.public,
        &crate::handshake::frame_init_payload(&[]),
    )
    .unwrap();
    assert_eq!(resp_bytes(&p.pm_r.on_udp(p.ep_i, &rekey, 1_000)).len(), 1);
    // Rebuilt for a cookie: same ephemeral, newer timestamp, answered again.
    let cookie = [6u8; yip_crypto::cookie::COOKIE_LEN];
    let rebuilt = hs.rebuild_with_cookie(&cookie, &[]).unwrap();
    assert_eq!(
        resp_bytes(&p.pm_r.on_udp(p.ep_i, &rebuilt, 1_010)).len(),
        1,
        "answered from the cached reply"
    );

    p.pm_r.drop_session(0, 2_000);
    let attacker: SocketAddr = "203.0.113.75:7575".parse().unwrap();
    let out = resp_bytes(&p.pm_r.on_udp(attacker, &rebuilt, 3_000));
    assert!(out.is_empty(), "the repeated Init is refused as stale");
    assert!(matches!(p.pm_r.peers[0].state, PeerSessionState::Idle));
    assert_eq!(p.pm_r.peers[0].endpoint, Some(p.ep_i), "endpoint not moved");
}

/// Only a new timestamp or an unspent cookie on a repeat consumes
/// challenges issued since the last acceptance.
#[test]
fn only_a_repeat_with_a_new_timestamp_or_unspent_cookie_spends_cookies() {
    let mut p = pair(false);
    let init = first_init(&mut p);
    assert_eq!(resp_bytes(&p.pm_r.on_udp(p.ep_i, &init, 0)).len(), 1);
    let spent = p.pm_r.peers[0].last_cookie_issued_ms;
    let ts = p.pm_r.peers[0].last_accepted_init_ts.unwrap();

    // The same Init again, later: answered from the cache, nothing spent.
    assert_eq!(resp_bytes(&p.pm_r.on_udp(p.ep_i, &init, 5_000)).len(), 1);
    assert_eq!(p.pm_r.peers[0].last_cookie_issued_ms, spent);
    assert_eq!(p.pm_r.peers[0].last_accepted_init_ts, Some(ts));

    // Same timestamp, but it carried a cookie issued at 7 s: spent.
    p.pm_r.note_repeated_init(0, ts, Some(7_000), 6_000);
    assert_eq!(p.pm_r.peers[0].last_cookie_issued_ms, Some(7_000));
    assert_eq!(p.pm_r.peers[0].last_accepted_init_ts, Some(ts));

    // Neither the exact same cookie nor an older one consumes a later challenge.
    for issued in [7_000, 6_999] {
        p.pm_r.note_repeated_init(0, ts, Some(issued), 8_000);
        assert_eq!(p.pm_r.peers[0].last_cookie_issued_ms, Some(7_000));
    }

    // A new cookie spends all cookies through receipt, even with the same label.
    p.pm_r.note_repeated_init(0, ts, Some(7_001), 8_000);
    assert_eq!(p.pm_r.peers[0].last_cookie_issued_ms, Some(8_000));

    // A newer timestamp and no cookie: spent up to now.
    p.pm_r.note_repeated_init(0, newer_ts(ts), None, 9_000);
    assert_eq!(p.pm_r.peers[0].last_cookie_issued_ms, Some(9_000));
    assert_eq!(p.pm_r.peers[0].last_accepted_init_ts, Some(newer_ts(ts)));

    // The same again: nothing more.
    p.pm_r.note_repeated_init(0, newer_ts(ts), None, 12_000);
    assert_eq!(p.pm_r.peers[0].last_cookie_issued_ms, Some(9_000));
}

/// An Init with the same time as the boot floor is not fresh; one after it
/// is.
#[test]
fn an_init_with_the_boot_floors_time_is_not_fresh() {
    use super::handshake::InitTs;
    let mut pm = pair(false).pm_r;
    let floor = crate::handshake::now_tai64n();
    pm.boot_floor_ts = floor;
    assert_eq!(pm.peers[0].last_accepted_init_ts, None);
    assert_eq!(pm.init_ts_gate(0, &older_ts(floor), None), InitTs::Miss);
    assert_eq!(pm.init_ts_gate(0, &floor, None), InitTs::Miss);
    assert_eq!(pm.init_ts_gate(0, &newer_ts(floor), None), InitTs::Fresh);
}

/// A stale Init gets in by cookie only with a cookie issued after the one
/// the peer was last let in with: not one issued in the same millisecond.
#[test]
fn a_cookie_issued_with_the_same_time_as_the_last_one_does_not_let_a_stale_init_in() {
    use super::handshake::InitTs;
    let mut pm = pair(false).pm_r;
    let floor = crate::handshake::now_tai64n();
    pm.boot_floor_ts = floor;
    pm.peers[0].last_cookie_issued_ms = Some(5_000);
    assert_eq!(pm.init_ts_gate(0, &floor, Some(4_999)), InitTs::Miss);
    assert_eq!(pm.init_ts_gate(0, &floor, Some(5_000)), InitTs::Miss);
    assert_eq!(
        pm.init_ts_gate(0, &floor, Some(5_001)),
        InitTs::ByCookie(5_001)
    );
}

/// A cookie reply that arrives once the session is up, with no rekey in
/// flight, is ignored and leaves the session alone.
#[test]
fn a_cookie_reply_after_the_session_is_up_is_ignored() {
    let mut p = pair(false);
    let init = first_init(&mut p);
    p.pm_r.set_handshake_cookie_threshold(0);
    let late = udp(p.pm_r.on_udp(p.ep_i, &init, 0)).pop().unwrap().bytes;
    assert_eq!(late[0], PacketType::HandshakeCookie as u8);
    p.pm_r
        .set_handshake_cookie_threshold(DEFAULT_COOKIE_THRESHOLD);
    let resp = resp_bytes(&p.pm_r.on_udp(p.ep_i, &init, 1));
    assert_eq!(resp.len(), 1);
    let _ = p.pm_i.on_udp(p.ep_r, &resp[0], 2);
    let tag = established_tag(&p.pm_i, 0);
    assert!(tag.is_some());
    assert!(udp(p.pm_i.on_udp(p.ep_r, &late, 3)).is_empty());
    assert_eq!(established_tag(&p.pm_i, 0), tag);
}

/// `init` with its last byte taken off, sealed again with a valid `mac1`.
fn one_byte_shorter(init: &[u8], responder_pub: &[u8; 32]) -> Vec<u8> {
    let body = yip_wire::cookie::split_mac1(init).unwrap();
    let mut pkt = body[..body.len() - 1].to_vec();
    crate::handshake::seal_init(&mut pkt, responder_pub);
    pkt
}

/// An Init with our `mac1` one byte shorter than a whole Flight 1 of this
/// node's KEM (plain, and with a cookie) is dropped without a reply and
/// counted as a handshake failure; the log line comes at most once a
/// minute, with the count. A whole one is answered.
#[test]
fn an_init_one_byte_short_of_a_whole_flight_1_is_dropped_and_counted() {
    let mut p = pair(false);
    p.pm_r.set_handshake_cookie_threshold(0);
    let r_pub = p.kp_r.public;
    let failures = |pm: &PeerManager| pm.metrics().snapshot(&[]).crypto.handshake_failures;
    let init = first_init(&mut p);

    let before = failures(&p.pm_r);
    assert!(udp(p.pm_r.on_udp(p.ep_i, &one_byte_shorter(&init, &r_pub), 0)).is_empty());
    assert_eq!(p.pm_r.short_inits, (0, Some(0)), "dropped as short, logged");
    assert_eq!(failures(&p.pm_r), before + 1);
    let reply = udp(p.pm_r.on_udp(p.ep_i, &init, 1));
    assert_eq!(reply.len(), 1, "a whole one gets its cookie");
    assert_eq!(p.pm_r.short_inits, (0, Some(0)));

    let retry = cookie_retry(p.pm_i.on_udp(p.ep_r, &reply[0].bytes, 2));
    let short_retry = one_byte_shorter(&retry, &r_pub);
    assert!(udp(p.pm_r.on_udp(p.ep_i, &short_retry, 3)).is_empty());
    assert_eq!(p.pm_r.short_inits, (1, Some(0)), "counted, not logged");
    assert!(udp(p.pm_r.on_udp(p.ep_i, &short_retry, 59_999)).is_empty());
    assert_eq!(p.pm_r.short_inits, (2, Some(0)), "not yet a minute");
    assert!(udp(p.pm_r.on_udp(p.ep_i, &short_retry, 60_000)).is_empty());
    assert_eq!(
        p.pm_r.short_inits,
        (0, Some(60_000)),
        "logged after a minute"
    );
    assert_eq!(
        resp_bytes(&p.pm_r.on_udp(p.ep_i, &retry, 60_001)).len(),
        1,
        "a whole one with its cookie is answered"
    );
}

/// Handshake packets that come over the relay in fragments are handled by
/// their type once put together: a cookie-bearing Init is answered, and a
/// response completes the rekey it answers.
#[test]
fn handshakes_put_together_from_relayed_fragments_are_handled_by_type() {
    let local = generate_keypair();
    let peer_kp = generate_keypair();
    let cfg_peer = PeerConfig {
        public_key: peer_kp.public,
        endpoint: None,
        alias: None,
        kem: None,
        pq_public_key: None,
    };
    let (mut pm, _sent) = pm_with_mock_rdv(&local, &[cfg_peer]);
    let (mut hs, _plain) = HandshakeState::start_initiator(
        &peer_kp.private,
        &local.public,
        &crate::handshake::frame_init_payload(&[]),
    )
    .unwrap();
    let rebuilt = hs
        .rebuild_with_cookie(&[0xAB; yip_crypto::cookie::COOKIE_LEN], &[])
        .unwrap();
    let frags = super::handshake_packets(&rebuilt, 400);
    assert!(frags.len() > 1);
    let mut answered = false;
    for f in frags {
        answered |=
            has_relayed_handshake_resp(&pm.on_udp(mock_server(), &relay_deliver(&peer_kp, f), 0));
    }
    assert!(answered, "the cookie-bearing Init is answered");

    let (mut pm, local, peer_kp, old_tag) = established_relay_pm(100);
    let (hs, init_pkt) = HandshakeState::start_initiator(
        &local.private,
        &peer_kp.public,
        &crate::handshake::frame_init_payload(&[]),
    )
    .unwrap();
    {
        let PeerSessionState::Established(epochs) = &mut pm.peers[0].state else {
            panic!("established");
        };
        epochs.rekey = Some(crate::epoch::RekeyInFlight {
            hs,
            init_pkt: init_pkt.clone(),
            started_ms: 100,
            last_sent_ms: 100,
            sent_us: 0,
            retry_ms: 1000,
            target: mock_server(),
            via_relay: true,
        });
    }
    let (_est, resp_pkt, _, _) =
        HandshakeState::start_responder(&peer_kp.private, &init_pkt, &[]).unwrap();
    // As small as fragments go: whatever its length, the Resp arrives as
    // fragments and is put together.
    let frags = super::handshake_packets(&resp_pkt, yip_wire::fragment::FRAGMENT_HEADER_LEN + 64);
    assert!(frags.iter().all(|f| f[0] != resp_pkt[0]), "fragments");
    for f in frags {
        let _ = pm.on_udp(mock_server(), &relay_deliver(&peer_kp, f), 100);
    }
    assert_ne!(
        established_tag(&pm, 0),
        Some(old_tag),
        "the rekey completed"
    );
    assert!(established_tag(&pm, 0).is_some());
}

/// #568: tick the initiator; what it sends to the responder (obfuscated
/// when obf_psk is on, junk included).
fn tick_out(p: &mut Pair, now_ms: u64) -> Vec<Vec<u8>> {
    p.pm_i
        .tick(now_ms)
        .map(|out| {
            out.iter()
                .filter(|d| d.dst == p.ep_r)
                .map(|d| d.bytes.clone())
                .collect()
        })
        .unwrap_or_default()
}

/// #568: the Init the initiator has in flight, before any obfuscation.
fn init_in_flight(p: &PeerManager) -> Vec<u8> {
    match &p.peers[0].state {
        PeerSessionState::Handshaking(h) => h.init_pkt.clone(),
        _ => panic!("a handshake in flight"),
    }
}

/// #568: hand `dgs` to the responder; the handshake answers it sends.
fn deliver(p: &mut Pair, dgs: &[Vec<u8>], now_ms: u64) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for d in dgs {
        out.extend(
            udp(p.pm_r.on_udp(p.ep_i, d, now_ms))
                .into_iter()
                .map(|e| e.bytes),
        );
    }
    out
}

/// #568: a responder that started after the initiator built its Init (with
/// no cookie to stand in for the old timestamp: obf_psk, or cookies on
/// stale timestamps off) refuses that Init, every retransmit of it too; the
/// Init rebuilt at 4 s gets in.
#[test]
fn an_init_older_than_the_responders_start_is_refreshed_and_gets_in() {
    for obf in [false, true] {
        let mut p = pair(obf);
        p.pm_r.set_handshake_cookie_on_stale(Some(false));
        let first = p
            .pm_i
            .on_tun(&dummy_tun_pkt(), 0)
            .iter()
            .map(|d| d.bytes.clone())
            .collect::<Vec<_>>();
        let v1 = init_in_flight(&p.pm_i);
        std::thread::sleep(std::time::Duration::from_millis(2));
        // The responder starts now.
        p.pm_r.boot_floor_ts = crate::handshake::now_tai64n();
        std::thread::sleep(std::time::Duration::from_millis(2));
        assert!(deliver(&mut p, &first, 10).is_empty());
        // Retransmits (jittered with obf_psk) go unanswered until the Init
        // is rebuilt, at 4 s of age.
        let mut resp = Vec::new();
        let mut at = 0;
        for t in (250..=6_000).step_by(250) {
            let out = tick_out(&mut p, t);
            let answered = deliver(&mut p, &out, t);
            if init_in_flight(&p.pm_i) == v1 {
                assert!(answered.is_empty(), "the old Init is refused (obf {obf})");
                continue;
            }
            resp = answered;
            at = t;
            break;
        }
        if obf {
            assert!((4_000..=5_500).contains(&at), "rebuilt at {at}");
        } else {
            assert_eq!(at, 4_000);
        }
        assert_eq!(resp.len(), 1, "the refreshed Init is answered (obf {obf})");
        let _ = p.pm_i.on_udp(p.ep_r, &resp[0], at + 1);
        assert!(established_tag(&p.pm_i, 0).is_some());
        assert_eq!(established_tag(&p.pm_i, 0), established_tag(&p.pm_r, 0));
    }
}

/// #568: the responder answered the first Init but the answer was lost.
/// The refreshed Init has the same ephemeral key: the responder sends the
/// same answer again, builds no second session, and the initiator completes
/// on it through the earlier version.
#[test]
fn a_lost_answer_is_resent_for_the_refreshed_init() {
    let mut p = pair(false);
    let v1 = first_init(&mut p);
    let lost = resp_bytes(&p.pm_r.on_udp(p.ep_i, &v1, 10));
    assert_eq!(lost.len(), 1);
    let tag = established_tag(&p.pm_r, 0).expect("the responder has the session");
    let mut v2 = Vec::new();
    for t in (1_000..=4_000).step_by(1_000) {
        v2 = tick_out(&mut p, t);
    }
    assert_ne!(init_in_flight(&p.pm_i), v1, "refreshed");
    assert_eq!(
        handshake_messages(v2.iter().map(Vec::as_slice)),
        [init_in_flight(&p.pm_i)]
    );
    let again = deliver(&mut p, &v2, 4_001);
    assert_eq!(again, lost, "the same answer");
    assert_eq!(established_tag(&p.pm_r, 0), Some(tag));
    match &p.pm_r.peers[0].state {
        PeerSessionState::Established(e) => {
            assert!(e.next_epoch().is_none(), "no second session");
        }
        _ => panic!("the responder keeps its session"),
    }
    let _ = p.pm_i.on_udp(p.ep_r, &again[0], 4_002);
    assert_eq!(established_tag(&p.pm_i, 0), Some(tag));
}

/// #568: an Init nobody answers is rebuilt at 4, 12, 28 and 60 s, then no
/// more until the attempt ends; nothing else rebuilds it.
#[test]
fn an_unanswered_init_is_refreshed_at_growing_gaps_and_at_most_four_times() {
    let mut p = pair(false);
    let _ = first_init(&mut p);
    let mut last = init_in_flight(&p.pm_i);
    let mut changed = Vec::new();
    for t in (500..HANDSHAKE_TOTAL_MS).step_by(500) {
        let _ = tick_out(&mut p, t);
        let now = init_in_flight(&p.pm_i);
        if now != last {
            changed.push(t);
            last = now;
        }
    }
    assert_eq!(changed, [4_000, 12_000, 28_000, 60_000]);
}

/// Under load an unproven connection names its peer only by an Init that
/// echoes a cookie, sealed for this node.
#[test]
fn under_load_only_an_init_with_a_cookie_names_its_peer() {
    let mut p = pair(false);
    p.pm_r.set_handshake_cookie_threshold(0);
    let init = first_init(&mut p);
    let reply = udp(p.pm_r.on_udp(p.ep_i, &init, 10));
    let echo = echo_cookie(&cookie_in(&reply[0].bytes), &init, &p.kp_r.public);
    assert_eq!(p.pm_r.peek_provisional_sender(p.ep_i, &init, 20), None);
    assert_eq!(
        p.pm_r.peek_provisional_sender(p.ep_i, &echo, 20),
        Some(p.kp_i.public)
    );
    let mut torn = echo;
    *torn.last_mut().unwrap() ^= 1;
    assert_eq!(p.pm_r.peek_provisional_sender(p.ep_i, &torn, 20), None);
    assert_no_session_state(&p.pm_r, None);
}
