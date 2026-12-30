#![no_main]

//! Drives one `HandshakeReassembler` with a SEQUENCE of fragments from the
//! input: raw datagrams, structured fragments over a small message-id space
//! (so duplicates and conflicting totals collide), floods of sessions past
//! `MAX_REASSEMBLY_SESSIONS` (eviction), and a chunk/shuffle/duplicate
//! round-trip oracle. Fragments arrive unauthenticated from any source.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use libfuzzer_sys::fuzz_target;
use yip_wire::{
    chunk_handshake_datagram, fragment::MAX_REASSEMBLY_SESSIONS, HandshakeFragment,
    HandshakeReassembler,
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

fuzz_target!(|data: &[u8]| {
    let mut input = Input(data);
    let Some(mode) = input.u8() else {
        return;
    };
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
                let mut original = vec![u8::from(input.u8().unwrap_or(0) % 2 == 1)];
                original.extend((1..len).map(|i| (i % 251) as u8));
                let frags = chunk_handshake_datagram(&original, max_packet, msg_id);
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
                for &i in &order {
                    match fresh.process_datagram(&frags[i]) {
                        Ok(Some(out)) => {
                            done.get_or_insert(out);
                        }
                        Ok(None) => {}
                        Err(e) => panic!("own fragment {i} rejected: {e:?}"),
                    }
                }
                assert_eq!(done.as_deref(), Some(original.as_slice()));
            }
        }
    }
});
