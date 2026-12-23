//! RLNC-v1 through the data plane (#570): negotiation and fallback, and
//! loopback with loss on both receive paths.

use super::*;
use crate::mode::TunnelMode;
use std::collections::BTreeSet;

/// An IPv4/UDP packet of `len` bytes, DSCP 0 (the `Default` class), whose
/// payload starts with `id`.
fn packet(id: u32, len: usize) -> Vec<u8> {
    let mut p = vec![0u8; len];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&u16::try_from(len).unwrap().to_be_bytes());
    p[8] = 64;
    p[9] = 17;
    p[12..16].copy_from_slice(&[10, 9, 0, 1]);
    p[16..20].copy_from_slice(&[10, 9, 0, 2]);
    p[20..22].copy_from_slice(&40_000u16.to_be_bytes());
    p[22..24].copy_from_slice(&40_001u16.to_be_bytes());
    p[24..26].copy_from_slice(&u16::try_from(len - 20).unwrap().to_be_bytes());
    p[28..32].copy_from_slice(&id.to_be_bytes());
    for (i, b) in p[32..].iter_mut().enumerate() {
        *b = (id as u8).wrapping_add(i as u8);
    }
    p
}

fn packet_id(p: &[u8]) -> u32 {
    u32::from_be_bytes(p[28..32].try_into().unwrap())
}

/// A pair past the `Capabilities` exchange, `a` and `b` offering RLNC as
/// given. The exchange runs through real control packets.
fn pair(a_offers: bool, b_offers: bool) -> (DataPlane, DataPlane) {
    let (mut a, mut b) = test_dataplane_pair(TunnelMode::L3Tun, false);
    a.rlnc_offered = a_offers;
    b.rlnc_offered = b_offers;
    a.set_created_ms(0);
    b.set_created_ms(0);
    for t in [1u64, 2] {
        for dg in a.on_tun_packet(&packet(0, 60), t).to_vec() {
            let _ = b.on_udp_datagram(&dg.bytes, t);
        }
        for dg in b.on_tun_packet(&packet(0, 60), t).to_vec() {
            let _ = a.on_udp_datagram(&dg.bytes, t);
        }
    }
    for t in [10u64, 20, 30, 40, 50] {
        tick_into(&mut a, &mut b, t);
        tick_into(&mut b, &mut a, t);
    }
    (a, b)
}

/// Give `to` what `from`'s tick at `t` sends.
fn tick_into(from: &mut DataPlane, to: &mut DataPlane, t: u64) {
    let sent = from.tick(t).map(<[_]>::to_vec).unwrap_or_default();
    for dg in sent {
        let _ = to.on_udp_datagram(&dg.bytes, t);
    }
}

/// Inner packets an outcome delivers.
fn delivered(out: Outcome<'_>) -> Vec<Vec<u8>> {
    match out {
        Outcome::TunWrite(p) | Outcome::TunWriteThenSend(p, _) => vec![p.to_vec()],
        Outcome::TunWriteBatch(b) | Outcome::TunWriteBatchThenSend(b, _) => b.to_vec(),
        Outcome::None | Outcome::Send(_) => Vec::new(),
    }
}

/// What a lossy run from `a` to `b` came to.
struct Run {
    sent: u32,
    lost: BTreeSet<u32>,
    got: BTreeSet<u32>,
    rlnc_repairs: u64,
    rs_copies: usize,
}

/// Send `n` packets from `a` to `b` with copies at `ratio`, eight to a
/// millisecond, dropping the source of every packet `lose` picks; repairs
/// and copies always arrive. `preopened` hands `b` the sources as the
/// pipeline's workers would, already opened, instead of as datagrams.
fn lossy_run(
    a: &mut DataPlane,
    b: &mut DataPlane,
    n: u32,
    ratio: f32,
    lose: impl Fn(u32) -> bool,
    preopened: bool,
) -> Run {
    a.transport.set_fec_repair_ratio(ratio);
    let mut run = Run {
        sent: n,
        lost: BTreeSet::new(),
        got: BTreeSet::new(),
        rlnc_repairs: 0,
        rs_copies: 0,
    };
    let t0 = 1_000u64;
    let mut last_t = t0;
    for i in 1..=n {
        let t = t0 + u64::from(i / 8);
        last_t = t;
        // One symbol even at the smallest tier (1120), lengths mixed.
        let inner = packet(i, 400 + (i as usize * 37) % 700);
        let before = a.session.send_counter();
        let dgs = a.on_tun_packet(&inner, t).to_vec();
        let counter = before;
        // The first datagram is the packet; the rest are copies due now.
        for (k, dg) in dgs.iter().enumerate() {
            if k == 0 {
                if lose(i) {
                    run.lost.insert(i);
                    continue;
                }
                if preopened {
                    let class = a.sent_log.map.get(&counter).map(|&(c, _)| c).unwrap();
                    for p in delivered(b.on_preopened_single_symbol(counter, class, &inner, t)) {
                        run.got.insert(packet_id(&p));
                    }
                    continue;
                }
            }
            give(b, dg, t, &mut run);
        }
    }
    let mut rest = Vec::new();
    a.take_copies(last_t + 100, &mut rest);
    for dg in &rest {
        give(b, dg, last_t + 100, &mut run);
    }
    run.rlnc_repairs = a.transport.rlnc_repairs_built();
    run.rs_copies = usize::try_from(a.transport.total_symbols_tx()).unwrap()
        - usize::try_from(run.rlnc_repairs).unwrap()
        - n as usize;
    run
}

/// Send `n` packets from `a` to `b` with copies at 25%, eight to a
/// millisecond, dropping each
/// datagram (packet, copy or repair alike) with probability `pct`/100 from
/// a PRNG seeded with `seed`: random loss, the same pattern for both codecs.
/// `lost` holds the packets whose own datagram was dropped.
fn random_loss_run(a: &mut DataPlane, b: &mut DataPlane, n: u32, seed: u64, pct: u64) -> Run {
    a.transport.set_fec_repair_ratio(0.25);
    let mut state = seed;
    let mut drop = move || {
        // SplitMix64.
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        (z ^ (z >> 31)) % 100 < pct
    };
    let mut run = Run {
        sent: n,
        lost: BTreeSet::new(),
        got: BTreeSet::new(),
        rlnc_repairs: 0,
        rs_copies: 0,
    };
    let t0 = 1_000u64;
    let mut last_t = t0;
    for i in 1..=n {
        let t = t0 + u64::from(i / 8);
        last_t = t;
        let inner = packet(i, 400 + (i as usize * 37) % 700);
        let dgs = a.on_tun_packet(&inner, t).to_vec();
        for (k, dg) in dgs.iter().enumerate() {
            if drop() {
                if k == 0 {
                    run.lost.insert(i);
                }
                continue;
            }
            give(b, dg, t, &mut run);
        }
    }
    let mut rest = Vec::new();
    a.take_copies(last_t + 100, &mut rest);
    for dg in &rest {
        if !drop() {
            give(b, dg, last_t + 100, &mut run);
        }
    }
    run.rlnc_repairs = a.transport.rlnc_repairs_built();
    run.rs_copies = usize::try_from(a.transport.total_symbols_tx()).unwrap()
        - usize::try_from(run.rlnc_repairs).unwrap()
        - n as usize;
    run
}

/// Give `dg` to `b`, noting what it delivers.
fn give(b: &mut DataPlane, dg: &yip_io::poll::EgressDatagram, t: u64, run: &mut Run) {
    for p in delivered(b.on_udp_datagram(&dg.bytes, t)) {
        run.got.insert(packet_id(&p));
    }
}

/// Every fifth packet from the 20th to the 380th, in a 400-packet run.
fn every_fifth(i: u32) -> bool {
    (20..380).contains(&i) && i.is_multiple_of(5)
}

#[test]
fn both_offering_negotiates_rlnc() {
    let (a, b) = pair(true, true);
    assert!(a.caps.rlnc && b.caps.rlnc);
    assert_eq!(a.transport.fec_codec(), yip_transport::FecCodec::Rlnc);
    assert_eq!(b.transport.fec_codec(), yip_transport::FecCodec::Rlnc);
    assert!(a.rlnc_send_ok(100) && b.rlnc_send_ok(100));
}

#[test]
fn one_side_offering_falls_back_to_rs() {
    for (a_offers, b_offers) in [(true, false), (false, true), (false, false)] {
        let (a, b) = pair(a_offers, b_offers);
        assert_eq!(a.caps.rlnc, b_offers, "a learns what b says");
        assert_eq!(b.caps.rlnc, a_offers, "b learns what a says");
        assert_eq!(a.transport.fec_codec(), yip_transport::FecCodec::Rs);
        assert_eq!(b.transport.fec_codec(), yip_transport::FecCodec::Rs);
        assert!(!a.rlnc_send_ok(100) && !b.rlnc_send_ok(100));
    }
}

/// A peer that never sends `Capabilities` (an older version) gets RS.
#[test]
fn a_peer_without_capabilities_gets_rs() {
    let (mut a, mut b) = test_dataplane_pair(TunnelMode::L3Tun, false);
    a.rlnc_offered = true;
    b.set_ratchet_supported(false);
    for t in [10u64, 20, 30] {
        let sent = b.tick(t).map(<[_]>::to_vec).unwrap_or_default();
        for dg in sent {
            let _ = a.on_udp_datagram(&dg.bytes, t);
        }
    }
    assert!(!a.caps.rlnc);
    assert!(!a.rlnc_send_ok(100));
}

/// The `Capabilities` a shard passes on to the others says nothing of RLNC:
/// it must not turn RLNC off once the peer said it.
#[test]
fn a_shared_capabilities_does_not_turn_rlnc_off() {
    let (mut a, _b) = pair(true, true);
    let caps = ControlFrame::Capabilities {
        ratchet: true,
        seen: true,
        shards: None,
        rlnc: false,
    };
    let _ = a.on_shared_control(1, &caps.encode(), 200);
    assert!(a.caps.rlnc);
    assert!(a.rlnc_send_ok(200));
}

/// A peer with more than one shard that does not steer by counter would
/// hand a repair to a shard other than its members': RS then.
#[test]
fn an_unsteered_sharded_peer_gets_rs() {
    let (mut a, _b) = pair(true, true);
    a.caps.shards = Some(4);
    assert!(!a.rlnc_send_ok(100));
    a.caps.shards = Some(1);
    assert!(a.rlnc_send_ok(100));
}

/// Lost packets that were owed a copy come back from it either way, so
/// the difference is a packet whose copy is lost too: under RS it is gone,
/// under RLNC the repairs owed to the packets around it still cover it. With
/// random loss of 20% of all datagrams, RLNC must leave far fewer packets
/// lost than RS, at the same number of repair symbols.
#[test]
fn rlnc_recovers_losses_rs_copies_cannot_at_the_same_cost() {
    let (mut a, mut b) = pair(true, true);
    let rlnc = random_loss_run(&mut a, &mut b, 400, 7, 20);
    let (mut a2, mut b2) = pair(false, false);
    let rs = random_loss_run(&mut a2, &mut b2, 400, 7, 20);

    assert!(rlnc.rlnc_repairs > 0, "RLNC repairs went out");
    assert_eq!(rs.rlnc_repairs, 0);
    // The same wire cost: one repair symbol per copy owed, either way.
    assert_eq!(rlnc.rlnc_repairs as usize + rlnc.rs_copies, rs.rs_copies);
    assert!(!rs.lost.is_empty() && !rlnc.lost.is_empty());

    let rs_missing = rs.lost.difference(&rs.got).count();
    let rlnc_missing = rlnc.lost.difference(&rlnc.got).count();
    assert!(rs_missing > 0, "RS left no loss: the run proves nothing");
    assert!(
        rlnc_missing * 4 <= rs_missing,
        "RLNC left {rlnc_missing} lost, RS {rs_missing}"
    );
    assert!(b.transport.fec_recovered_count() > b2.transport.fec_recovered_count());
}

/// Every lost packet in this run is owed a copy of its own (`Default`, one
/// symbol), and the copies arrive: RLNC must still recover all of them when
/// it codes those copies as repairs over several packets.
#[test]
fn rlnc_recovers_every_lost_source_when_repairs_arrive() {
    let (mut a, mut b) = pair(true, true);
    let run = lossy_run(&mut a, &mut b, 400, 0.25, every_fifth, false);
    assert!(run.rlnc_repairs > 0, "RLNC repairs went out");
    assert!(!run.lost.is_empty());
    let missing: Vec<_> = run.lost.difference(&run.got).collect();
    assert!(missing.is_empty(), "RLNC left {missing:?} lost");
    assert_eq!(run.got.len(), run.sent as usize);
    assert!(b.transport.fec_recovered_count() >= run.lost.len() as u64);
}

/// Through the pipeline's receive path the sources arrive opened: the
/// receiver keeps their plaintext and seals it again for the repairs.
#[test]
fn rlnc_recovers_through_the_pipeline_receive_path() {
    let (mut a, mut b) = pair(true, true);
    let run = lossy_run(&mut a, &mut b, 400, 0.25, every_fifth, true);
    assert!(run.rlnc_repairs > 0);
    let missing: Vec<_> = run.lost.difference(&run.got).collect();
    assert!(missing.is_empty(), "left {missing:?} lost");
}

/// Bursts of three in a row, within one window: several unknowns per
/// repair, solved together or as late repairs arrive.
#[test]
fn rlnc_recovers_bursts_within_its_window() {
    let (mut a, mut b) = pair(true, true);
    let burst = |i: u32| (20..380).contains(&i) && i % 20 < 3;
    let run = lossy_run(&mut a, &mut b, 400, 0.5, burst, false);
    assert!(run.rlnc_repairs > 0);
    let missing: Vec<_> = run.lost.difference(&run.got).collect();
    assert!(missing.is_empty(), "left {missing:?} lost");
}

/// Nothing is delivered twice: a source that turns up after its recovery
/// is refused by the replay window.
#[test]
fn a_recovered_packet_is_not_delivered_again() {
    let (mut a, mut b) = pair(true, true);
    a.transport.set_fec_repair_ratio(0.5);
    let mut held = Vec::new();
    let mut got = Vec::new();
    for i in 1..=64u32 {
        let t = 1_000 + u64::from(i / 8);
        let dgs = a.on_tun_packet(&packet(i, 500), t).to_vec();
        for (k, dg) in dgs.iter().enumerate() {
            if k == 0 && i == 30 {
                held.push(dg.clone());
                continue;
            }
            got.extend(delivered(b.on_udp_datagram(&dg.bytes, t)));
        }
    }
    let mut rest = Vec::new();
    a.take_copies(5_000, &mut rest);
    for dg in &rest {
        got.extend(delivered(b.on_udp_datagram(&dg.bytes, 5_000)));
    }
    assert_eq!(got.iter().filter(|p| packet_id(p) == 30).count(), 1);
    for dg in &held {
        assert!(delivered(b.on_udp_datagram(&dg.bytes, 5_001)).is_empty());
    }
}

/// A node that did not offer RLNC drops a repair without effect.
#[test]
fn a_repair_to_a_node_that_did_not_offer_is_dropped() {
    let (mut a, mut b) = pair(true, true);
    let (_, mut c) = pair(false, false);
    a.transport.set_fec_repair_ratio(0.5);
    let mut repairs = Vec::new();
    for i in 1..=64u32 {
        let t = 1_000 + u64::from(i / 8);
        let dgs = a.on_tun_packet(&packet(i, 500), t).to_vec();
        for dg in &dgs[1..] {
            repairs.push(dg.clone());
        }
        let _ = b.on_udp_datagram(&dgs[0].bytes, t);
    }
    assert!(a.transport.rlnc_repairs_built() > 0);
    // `c` shares no keys with `a`: its frames fail to deframe. Turning `b`'s
    // offer off stands in for a node that never offered.
    b.rlnc_offered = false;
    for dg in &repairs {
        assert!(delivered(b.on_udp_datagram(&dg.bytes, 2_000)).is_empty());
        assert!(delivered(c.on_udp_datagram(&dg.bytes, 2_000)).is_empty());
    }
    assert_eq!(b.transport.rlnc_decoder().pending(), 0);
}

/// On a clean link the controller owes no copies: neither ring keeps a
/// packet, so RLNC costs nothing there.
#[test]
fn a_clean_link_keeps_nothing() {
    let (mut a, mut b) = pair(true, true);
    for i in 1..=64u32 {
        let t = 10_000 + u64::from(i);
        for dg in a.on_tun_packet(&packet(i, 500), t).to_vec() {
            let _ = b.on_udp_datagram(&dg.bytes, t);
        }
    }
    assert_eq!(a.rlnc_tx.len(), 0);
    assert_eq!(b.rlnc_rx.len(), 0);
    assert_eq!(a.transport.rlnc_repairs_built(), 0);
}
