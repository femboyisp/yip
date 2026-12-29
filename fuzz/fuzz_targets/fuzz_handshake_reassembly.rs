#![no_main]

//! Drives one `HandshakeReassembler` with a SEQUENCE of fragments from the
//! input: raw datagrams, structured fragments over a small message-id space
//! (so duplicates and conflicting totals collide), floods of sessions past
//! `MAX_REASSEMBLY_SESSIONS` (eviction), and a chunk/shuffle/duplicate
//! round-trip oracle. Fragments arrive unauthenticated from any source.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use libfuzzer_sys::fuzz_target;
use yip_crypto::{cookie::Mac1Key, PqKemAlgorithm};
use yip_wire::cookie::{decode_init_with_cookie, encode_init_with_cookie, split_mac1, COOKIE_LEN};
use yip_wire::{
    chunk_handshake_datagram, fragment::MAX_REASSEMBLY_SESSIONS, HandshakeFragment,
    HandshakeReassembler,
};
use yipd::handshake::{
    frame_member_init_payload, init_mac1_ok, parse_init_payload, parse_init_payload_with_cookie,
    resp_ephemeral, resp_pkt_len, seal_init, PacketType, MAX_INIT_CERT_LEN,
};

struct Input<'a>(&'a [u8]);

impl Input<'_> {
    fn u8(&mut self) -> Option<u8> {
        let (&b, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(b)
    }
    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_be_bytes([self.u8()?, self.u8()?]))
    }
    fn bytes(&mut self, n: usize) -> &[u8] {
        let n = n.min(self.0.len());
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        head
    }
}

fn src(sel: u8) -> Option<SocketAddr> {
    match sel % 3 {
        0 => None,
        n => Some(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, n)),
            51820,
        )),
    }
}

// V3 always fragments a plain Init at 1,400 bytes. A Resp can fall on
// either side of that boundary. Keep Noise bytes opaque here so each
// iteration checks both real outer envelopes without a KEM operation.
fn v3_flights(mode: u8, input: &mut Input<'_>) {
    let kem = match mode & 3 {
        0 => PqKemAlgorithm::MlKem512,
        1 => PqKemAlgorithm::MlKem768,
        _ => PqKemAlgorithm::MlKem1024,
    };
    const MIN_MTU: usize = 512;
    const MAX_MTU: usize = 1500;
    let mtu = MIN_MTU + usize::from(input.u16().unwrap_or(0)) % (MAX_MTU - MIN_MTU + 1);
    let cert_len = usize::from(input.u16().unwrap_or(0)) % (MAX_INIT_CERT_LEN + 1);
    let echo = mode & 4 != 0;
    let cookie = [input.u8().unwrap_or(0); COOKIE_LEN];
    let cert = opaque_bytes(cert_len);
    let payload = frame_member_init_payload(kem, &cert, echo.then_some(&cookie));
    if echo {
        let (_, echoed, recovered) = parse_init_payload_with_cookie(&payload).unwrap();
        assert_eq!(echoed, cookie);
        assert_eq!(recovered, cert);
    } else {
        assert_eq!(parse_init_payload(&payload).unwrap().1, cert);
    }
    let msg1 = opaque_bytes(kem.flight_1_base_len() + payload.len());
    let mut init = if echo {
        encode_init_with_cookie(&cookie, &msg1)
    } else {
        let mut pkt = vec![u8::from(PacketType::HandshakeInit)];
        pkt.extend_from_slice(&msg1);
        pkt
    };
    let responder = [42; 32];
    seal_init(&mut init, &responder);
    let got = round_trip(&init, mtu, 1, input);
    assert!(init_mac1_ok(&Mac1Key::new(&responder), &got));
    let body = split_mac1(&got).unwrap();
    let recovered = if echo {
        let (got_cookie, msg) = decode_init_with_cookie(body).unwrap();
        assert_eq!(cookie, got_cookie);
        msg
    } else {
        &body[1..]
    };
    assert_eq!(recovered, msg1);

    let msg2 = opaque_bytes(kem.flight_2_base_len() + cert_len);
    let mut resp = vec![u8::from(PacketType::HandshakeResp)];
    resp.extend_from_slice(&msg2);
    assert_eq!(resp.len(), resp_pkt_len(cert_len, kem));
    let reply = round_trip(&resp, mtu, 2, input);
    assert_eq!(resp_ephemeral(&reply).unwrap(), msg2[..32]);
}

fn opaque_bytes(len: usize) -> Vec<u8> {
    (0u8..=250).cycle().take(len).collect()
}

fn round_trip(original: &[u8], max_packet: usize, msg_id: u32, input: &mut Input<'_>) -> Vec<u8> {
    let frags = chunk_handshake_datagram(original, max_packet, msg_id);
    // With room for at least 64 payload bytes per packet the splitter
    // can always respect the MTU for these bounded inputs.
    if max_packet >= yip_wire::fragment::FRAGMENT_HEADER_LEN + 64 {
        assert!(frags.iter().all(|frag| frag.len() <= max_packet));
    }
    let mut order: Vec<usize> = (0..frags.len()).collect();
    for i in (1..order.len()).rev() {
        let j = usize::from(input.u8().unwrap_or(0)) % (i + 1);
        order.swap(i, j);
    }
    if let Some(dup) = input.u8() {
        order.insert(0, usize::from(dup) % frags.len());
    }
    let mut fresh = HandshakeReassembler::new();
    let mut done = None;
    for i in order {
        match fresh.process_datagram(&frags[i]) {
            Ok(Some(out)) => {
                assert_eq!(out, original);
                done.get_or_insert(out);
            }
            Ok(None) => {}
            Err(e) => panic!("own fragment {i} rejected: {e:?}"),
        }
    }
    done.expect("all fragments delivered")
}

fuzz_target!(|data: &[u8]| {
    let mut input = Input(data);
    let Some(mode) = input.u8() else {
        return;
    };
    if (0x80..=0x87).contains(&mode) {
        v3_flights(mode, &mut input);
        return;
    }
    let mut re = if mode & 1 == 0 {
        HandshakeReassembler::new()
    } else {
        // Every session expires at the next call: exercises the expiry path.
        HandshakeReassembler::with_ttl(Duration::ZERO)
    };
    let mut flood_id: u32 = 0x8000_0000;
    let mut flooded = false;

    for _ in 0..64 {
        let Some(op) = input.u8() else {
            break;
        };
        match op % 4 {
            0 => {
                let from = src(input.u8().unwrap_or(0));
                let len = usize::from(input.u8().unwrap_or(0));
                let dgram = input.bytes(len).to_vec();
                if let Ok(Some(out)) = re.process_datagram_from(from, &dgram) {
                    if dgram.first() != Some(&5) {
                        assert_eq!(out, dgram, "non-fragments pass through unchanged");
                    }
                }
            }
            1 => {
                let from = src(input.u8().unwrap_or(0));
                let frag = HandshakeFragment {
                    target_packet_type: input.u8().unwrap_or(0) % 2,
                    // A small id space so fragments collide: duplicates and
                    // conflicting totals for the same message.
                    message_id: u32::from(input.u8().unwrap_or(0) % 4),
                    frag_index: input.u8().unwrap_or(0) % 66,
                    total_frags: input.u8().unwrap_or(0) % 66,
                    total_len: input.u16().unwrap_or(0) % 4096,
                    offset: input.u16().unwrap_or(0) % 4096,
                    payload: {
                        let n = usize::from(input.u8().unwrap_or(0));
                        input.bytes(n).to_vec()
                    },
                };
                if let Ok(Some(out)) = re.add_fragment_from(from, &frag) {
                    assert_eq!(out.len(), 1 + usize::from(frag.total_len));
                    assert_eq!(out[0], frag.target_packet_type);
                }
            }
            2 if !flooded => {
                // Flood fresh sessions to force eviction of the oldest. Once
                // per input: every fragment scans all sessions, so repeated
                // floods only slow the fuzzer down.
                flooded = true;
                // From a source `src()` never yields: an op-0 datagram can carry
                // any message id, so a flood from `None` could land on a session
                // it planted and the "fresh session" assert below would fail on
                // correct code.
                let flood_src = Some(SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::new(192, 0, 2, 250)),
                    51820,
                ));
                let n = usize::from(input.u8().unwrap_or(0)) + MAX_REASSEMBLY_SESSIONS / 2;
                for _ in 0..n {
                    flood_id = flood_id.wrapping_add(1);
                    let frag = HandshakeFragment {
                        target_packet_type: 0,
                        message_id: flood_id,
                        frag_index: 0,
                        total_frags: 2,
                        total_len: 32,
                        offset: 0,
                        payload: vec![0xAA; 16],
                    };
                    assert_eq!(re.add_fragment_from(flood_src, &frag), Ok(None));
                }
            }
            _ => {
                // Round trip: chunk a datagram, deliver its fragments in an
                // input-chosen order with duplicates, and require the exact
                // original back from a fresh reassembler.
                let len = usize::from(input.u16().unwrap_or(0) % 4000) + 2;
                let max_packet = usize::from(input.u16().unwrap_or(0) % 1500) + 1;
                let msg_id = u32::from(input.u16().unwrap_or(0));
                let mut original = opaque_bytes(len);
                original[0] = input.u8().unwrap_or(0) % 2;
                round_trip(&original, max_packet, msg_id, &mut input);
            }
        }
    }
});
