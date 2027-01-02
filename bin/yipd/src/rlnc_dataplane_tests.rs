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
        *b = id.to_le_bytes()[0].wrapping_add(i.to_le_bytes()[0]);
    }
    p
}

fn packet_id(p: &[u8]) -> u32 {
    u32::from_be_bytes(p[28..32].try_into().unwrap())
}

/// A pair past the `Capabilities` exchange, `a` and `b` offering RLNC as
/// given. The exchange runs through real control packets.
fn pair(a_offers: bool, b_offers: bool) -> (DataPlane, DataPlane) {
    pair_offers(offer(a_offers), offer(b_offers))
}

fn offer(enabled: bool) -> FecCodec {
    if enabled {
        FecCodec::Rlnc
    } else {
        FecCodec::Rs
    }
}

fn pair_offers(a_offer: FecCodec, b_offer: FecCodec) -> (DataPlane, DataPlane) {
    pair_with_hello_loss(a_offer, b_offer, false, false)
}

/// Drop only the extension in one or both directions. Dropping both gives
/// the selection behavior of peers that predate the RLC extension.
fn pair_with_hello_loss(
    a_offer: FecCodec,
    b_offer: FecCodec,
    lose_a: bool,
    lose_b: bool,
) -> (DataPlane, DataPlane) {
    let (mut a, mut b) = test_dataplane_pair(TunnelMode::L3Tun, false);
    a.fec_offer = a_offer;
    b.fec_offer = b_offer;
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
        tick_dropping_hello(&mut a, &mut b, t, lose_a);
        tick_dropping_hello(&mut b, &mut a, t, lose_b);
    }
    (a, b)
}

/// Give `to` what `from`'s tick at `t` sends.
fn tick_into(from: &mut DataPlane, to: &mut DataPlane, t: u64) {
    tick_dropping_hello(from, to, t, false);
}

fn tick_dropping_hello(from: &mut DataPlane, to: &mut DataPlane, t: u64, lose: bool) {
    let before = from.rlc_sends;
    let sent = from.tick(t).map(<[_]>::to_vec).unwrap_or_default();
    if lose && before != from.rlc_sends {
        assert_eq!(sent.len(), 1);
        return;
    }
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
    rlc_repairs: u64,
    rs_copies: usize,
    /// Bytes of every datagram but the packets' own, sent (lost or not).
    extra_bytes: usize,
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
        rlc_repairs: 0,
        rs_copies: 0,
        extra_bytes: 0,
    };
    let t0 = 1_000u64;
    let mut last_t = t0;
    for i in 1..=n {
        let t = t0 + u64::from(i / 8);
        last_t = t;
        // One symbol even at the smallest tier (1120), lengths mixed.
        let inner = packet(i, 400 + (usize::try_from(i).unwrap() * 37) % 700);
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
                    for p in
                        delivered(b.on_preopened_single_symbol(counter, false, class, &inner, t))
                    {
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
    run.rlc_repairs = a.transport.rlc_repairs_built();
    run.rs_copies = usize::try_from(a.transport.total_symbols_tx()).unwrap()
        - usize::try_from(run.rlnc_repairs + run.rlc_repairs).unwrap()
        - usize::try_from(n).unwrap();
    run
}

/// How a lossy link drops datagrams: random loss of `pct`% of all of them,
/// or (`burst`) Gilbert-Elliott loss averaging `pct`% in runs of mean 4,
/// from a PRNG seeded with `seed`.
#[derive(Clone, Copy, Debug)]
struct Loss {
    seed: u64,
    pct: u64,
    burst: bool,
}

impl Loss {
    /// Whether each next datagram is dropped.
    fn dropper(self) -> impl FnMut() -> bool {
        let mut state = self.seed;
        let mut bad = false;
        // Into the bad state at q per datagram, out at 1/4: q / (q + 1/4)
        // of datagrams lost.
        let q_ppm = 250_000 * self.pct / (100 - self.pct);
        move || {
            // SplitMix64.
            state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            let u = (z ^ (z >> 31)) % 1_000_000;
            if !self.burst {
                return u < self.pct * 10_000;
            }
            if bad {
                bad = u >= 250_000;
            } else {
                bad = u < q_ppm;
            }
            bad
        }
    }
}

/// Send `n` packets from `a` to `b` (`Bulk` if `bulk`, else `Default`),
/// mixed sizes, eight to a millisecond, with the repair ratio pinned at
/// `ratio`, dropping datagrams (packet, copy or repair alike) as `loss`
/// says: the same pattern for both codecs. `lost` holds the packets whose
/// own datagram was dropped.
///
/// The ratio is pinned as a floor too ([`Transport::set_fec_repair_ratio`]):
/// a `Default` one-symbol packet then gets one copy each at any ratio above
/// zero, a `Bulk` one gets copies for `ratio` of packets.
fn random_loss_run(
    a: &mut DataPlane,
    b: &mut DataPlane,
    n: u32,
    ratio: f32,
    bulk: bool,
    loss: Loss,
) -> Run {
    a.transport.set_fec_repair_ratio(ratio);
    let mut drop = loss.dropper();
    let mut run = Run {
        sent: n,
        lost: BTreeSet::new(),
        got: BTreeSet::new(),
        rlnc_repairs: 0,
        rlc_repairs: 0,
        rs_copies: 0,
        extra_bytes: 0,
    };
    let t0 = 1_000u64;
    let mut last_t = t0;
    for i in 1..=n {
        let t = t0 + u64::from(i / 8);
        last_t = t;
        let mut inner = packet(i, 400 + (usize::try_from(i).unwrap() * 37) % 700);
        if bulk {
            // DSCP AF11: `Bulk`.
            inner[1] = 10 << 2;
        }
        let dgs = a.on_tun_packet(&inner, t).to_vec();
        for (k, dg) in dgs.iter().enumerate() {
            if k > 0 {
                run.extra_bytes += dg.bytes.len();
            }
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
        run.extra_bytes += dg.bytes.len();
        if !drop() {
            give(b, dg, last_t + 100, &mut run);
        }
    }
    run.rlnc_repairs = a.transport.rlnc_repairs_built();
    run.rlc_repairs = a.transport.rlc_repairs_built();
    run.rs_copies = usize::try_from(a.transport.total_symbols_tx()).unwrap()
        - usize::try_from(run.rlnc_repairs + run.rlc_repairs).unwrap()
        - usize::try_from(n).unwrap();
    run
}

/// The same run under RLNC and under RS: `(rlnc, rs)`, with the packets
/// each left lost.
fn compare(n: u32, ratio: f32, bulk: bool, loss: Loss) -> ((Run, usize), (Run, usize)) {
    let (mut a, mut b) = pair(true, true);
    let rlnc = random_loss_run(&mut a, &mut b, n, ratio, bulk, loss);
    let (mut a2, mut b2) = pair(false, false);
    let rs = random_loss_run(&mut a2, &mut b2, n, ratio, bulk, loss);
    let rlnc_missing = rlnc.lost.difference(&rlnc.got).count();
    let rs_missing = rs.lost.difference(&rs.got).count();
    ((rlnc, rlnc_missing), (rs, rs_missing))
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
    assert_eq!(
        (a.caps.codec, b.caps.codec),
        (FecCodec::Rlnc, FecCodec::Rlnc)
    );
    assert_eq!(a.transport.fec_codec(), yip_transport::FecCodec::Rlnc);
    assert_eq!(b.transport.fec_codec(), yip_transport::FecCodec::Rlnc);
    assert!(a.rlnc_send_ok(100) && b.rlnc_send_ok(100));
}

/// Drop A's capability. B can still open an RS copy but cannot use
/// sliding repairs until it learns A's offer. Both offers are epoch-local.
#[test]
fn lost_startup_offer_keeps_copies_decodable_until_confirmed() {
    for codec in [FecCodec::Hybrid, FecCodec::Rlnc] {
        let (mut a, mut b) = test_dataplane_pair(TunnelMode::L3Tun, false);
        a.fec_offer = codec;
        b.fec_offer = codec;
        assert_eq!(a.tick(10).unwrap().len(), 1);
        tick_into(&mut b, &mut a, 10);
        assert_eq!(a.caps.codec, codec);
        assert_eq!(b.caps.codec, FecCodec::Rs);

        // Lose the first packet, whose copy could otherwise code both.
        let (sent, copies) = capture(&mut a, 2, 20);
        assert_eq!(late(&mut b, &sent[1], false, 21), BTreeSet::from([2]));
        let recovered: Vec<_> = copies
            .iter()
            .flat_map(|dg| delivered(b.on_udp_datagram(&dg.bytes, 1_020)))
            .collect();
        assert_eq!(recovered.as_slice(), std::slice::from_ref(&sent[0].inner));
        assert_eq!(a.transport.fec_codec(), FecCodec::Rs);
        assert_eq!(a.transport.rlnc_repairs_built(), 0);
        assert!(!a.rlnc_send_ok(1_020));

        // A's reply proves receipt to B. A can already decode B's repairs
        // while A still waits to hear that B received its own offer.
        tick_into(&mut a, &mut b, 1_030);
        assert!(b.rlnc_send_ok(1_030));
        assert!(!a.rlnc_send_ok(1_030));
        let (sent, repairs) = capture(&mut b, 2, 1_040);
        assert_eq!(b.transport.rlnc_repairs_built(), 1);
        assert_eq!(late(&mut a, &sent[1], false, 1_041), BTreeSet::from([2]));
        let recovered: Vec<_> = repairs
            .iter()
            .flat_map(|dg| delivered(a.on_udp_datagram(&dg.bytes, 2_040)))
            .collect();
        assert_eq!(recovered.as_slice(), std::slice::from_ref(&sent[0].inner));
        tick_into(&mut b, &mut a, 2_050);
        assert!(a.rlnc_send_ok(2_050));
        assert_eq!(a.transport.fec_codec(), codec);
    }
}

/// A already knows B received its offer. If A's last acknowledgement
/// goes missing, B has to ask for a reply even though it knows A's offer.
#[test]
fn lost_final_codec_ack_is_retried_without_an_ack_loop() {
    for codec in [FecCodec::Hybrid, FecCodec::Rlnc] {
        let (mut a, mut b) = test_dataplane_pair(TunnelMode::L3Tun, false);
        a.fec_offer = codec;
        b.fec_offer = codec;
        tick_into(&mut a, &mut b, 10);
        tick_into(&mut b, &mut a, 20);
        assert_eq!(a.tick(30).unwrap().len(), 1); // Lose the last reply.
        assert!(a.rlnc_send_ok(30));
        assert!(!b.rlnc_send_ok(30));
        assert!(!b.capabilities_due(269));
        assert!(b.capabilities_due(270));
        tick_into(&mut b, &mut a, 270);
        assert!(a.capabilities_due(280));
        tick_into(&mut a, &mut b, 280);
        assert!(b.rlnc_send_ok(280));
        for t in [290, 520, 1_000, 100_000] {
            assert!(!a.capabilities_due(t) && !b.capabilities_due(t));
        }
    }
}

#[test]
fn matching_offer_retries_stay_within_the_epoch_budget() {
    let (mut a, mut b) = test_dataplane_pair(TunnelMode::L3Tun, false);
    a.fec_offer = FecCodec::Hybrid;
    b.fec_offer = FecCodec::Hybrid;
    tick_into(&mut a, &mut b, 10);
    for t in [20, 270, 520, 770] {
        assert!(b.capabilities_due(t));
        let _ = b.tick(t);
    }
    assert_eq!(b.caps_sends, 4);
    assert!(!b.capabilities_due(1_020));
    assert!(!b.capabilities_due(100_000));
    assert!(!b.rlnc_send_ok(1_020));
}

/// A synthetic, ratchet-only notification and an unrelated codec offer
/// cannot confirm the matching offer even when both carry the seen bit.
#[test]
fn confirmation_requires_the_same_codec_in_the_same_frame() {
    let (mut a, mut b) = test_dataplane_pair(TunnelMode::L3Tun, false);
    a.fec_offer = FecCodec::Hybrid;
    b.fec_offer = FecCodec::Hybrid;
    let caps = |codec, seen| {
        ControlFrame::Capabilities {
            ratchet: true,
            seen,
            shards: None,
            codec,
        }
        .encode()
    };
    let _ = a.on_shared_control(0, &caps(FecCodec::Rs, true), 1);
    assert!(a.peer_acked());
    tick_into(&mut a, &mut b, 2);
    assert!(!b.rlnc_send_ok(2));
    let _ = a.on_shared_control(1, &caps(FecCodec::Hybrid, false), 3);
    let _ = a.on_shared_control(2, &caps(FecCodec::Rs, true), 4);
    let _ = a.on_shared_control(3, &caps(FecCodec::Rlnc, true), 5);
    assert!(!a.rlnc_send_ok(5));
    let _ = a.on_shared_control(4, &caps(FecCodec::Hybrid, true), 6);
    assert!(a.rlnc_send_ok(6));
    let _ = a.on_shared_control(5, &caps(FecCodec::Hybrid, false), 7);
    assert!(a.rlnc_send_ok(7));
}

#[test]
fn one_side_offering_falls_back_to_rs() {
    for (a_offers, b_offers) in [(true, false), (false, true), (false, false)] {
        let (a, b) = pair(a_offers, b_offers);
        assert_eq!(a.caps.codec, offer(b_offers), "a learns what b says");
        assert_eq!(b.caps.codec, offer(a_offers), "b learns what a says");
        assert_eq!(a.transport.fec_codec(), yip_transport::FecCodec::Rs);
        assert_eq!(b.transport.fec_codec(), yip_transport::FecCodec::Rs);
        assert!(!a.rlnc_send_ok(100) && !b.rlnc_send_ok(100));
        assert!(!a.rlnc_rx.is_active(100) && !b.rlnc_rx.is_active(100));
    }
}

/// A peer that never sends `Capabilities` (an older version) gets RS.
#[test]
fn a_peer_without_capabilities_gets_rs() {
    let (mut a, mut b) = test_dataplane_pair(TunnelMode::L3Tun, false);
    a.fec_offer = FecCodec::Rlnc;
    b.set_ratchet_supported(false);
    for t in [10u64, 20, 30] {
        let sent = b.tick(t).map(<[_]>::to_vec).unwrap_or_default();
        for dg in sent {
            let _ = a.on_udp_datagram(&dg.bytes, t);
        }
    }
    assert_eq!(a.caps.codec, FecCodec::Rs);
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
        codec: FecCodec::Rs,
    };
    let _ = a.on_shared_control(1, &caps.encode(), 200);
    assert_eq!(a.caps.codec, FecCodec::Rlnc);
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

/// Every `Default` one-symbol packet is owed a copy here. A lost packet
/// whose copy arrives comes back either way; one whose copy is lost too is
/// gone under RS, while under RLNC the repairs owed to the packets around it
/// may still cover it. Random loss of 20% of all datagrams, three seeds:
/// RLNC must leave no more packets lost than RS in each, fewer over all,
/// in the same repair datagrams and bytes.
#[test]
fn rlnc_recovers_losses_rs_copies_cannot_at_the_same_cost() {
    let (mut rlnc_total, mut rs_total) = (0, 0);
    for seed in [7, 11, 23] {
        let loss = Loss {
            seed,
            pct: 20,
            burst: false,
        };
        let ((rlnc, rlnc_missing), (rs, rs_missing)) = compare(400, 1.0, false, loss);
        assert!(rlnc.rlnc_repairs > 0, "RLNC repairs went out ({loss:?})");
        assert_eq!(rs.rlnc_repairs, 0);
        // One repair per copy owed, each as long as the copy it replaces.
        assert_eq!(
            usize::try_from(rlnc.rlnc_repairs).unwrap() + rlnc.rs_copies,
            rs.rs_copies
        );
        assert_eq!(rlnc.extra_bytes, rs.extra_bytes);
        assert!(rs_missing > 0, "RS left no loss: the run proves nothing");
        assert!(
            rlnc_missing <= rs_missing,
            "{loss:?}: RLNC left {rlnc_missing} lost, RS {rs_missing}"
        );
        rlnc_total += rlnc_missing;
        rs_total += rs_missing;
    }
    assert!(rlnc_total < rs_total, "RLNC {rlnc_total}, RS {rs_total}");
}

/// Burst loss, which takes a packet and the packets around it together:
/// RLNC must still leave no more packets lost than RS.
#[test]
fn under_burst_loss_rlnc_leaves_no_more_losses_than_rs() {
    for seed in [3, 5, 8] {
        let loss = Loss {
            seed,
            pct: 15,
            burst: true,
        };
        let ((rlnc, rlnc_missing), (_, rs_missing)) = compare(400, 1.0, false, loss);
        assert!(rlnc.rlnc_repairs > 0, "RLNC repairs went out ({loss:?})");
        assert!(
            rs_missing > 0,
            "RS left no loss: the run proves nothing ({loss:?})"
        );
        assert!(
            rlnc_missing <= rs_missing,
            "{loss:?}: RLNC left {rlnc_missing} lost, RS {rs_missing}"
        );
    }
}

/// `Bulk` copies at a ratio below one go to some packets only: a repair
/// codes only packets owed copies of their own (a packet owed none is left
/// to ARQ, as under RS), so each window holds as many repairs as members.
/// RLNC must leave no more packets lost than RS, in the same repair
/// datagrams and bytes.
#[test]
fn bulk_copies_below_one_per_packet_code_only_copied_packets() {
    for (ratio, pct, burst, seed) in [(0.25, 5, false, 1), (0.5, 10, true, 2), (0.25, 10, true, 9)]
    {
        let loss = Loss { seed, pct, burst };
        let ((rlnc, rlnc_missing), (rs, rs_missing)) = compare(400, ratio, true, loss);
        assert!(rs.rs_copies > 0, "copies went out ({loss:?})");
        assert!(rlnc.rlnc_repairs > 0, "RLNC repairs went out ({loss:?})");
        assert_eq!(
            usize::try_from(rlnc.rlnc_repairs).unwrap() + rlnc.rs_copies,
            rs.rs_copies
        );
        assert_eq!(rlnc.extra_bytes, rs.extra_bytes);
        assert!(rs_missing > 0, "RS left no loss: the run proves nothing");
        assert!(
            rlnc_missing <= rs_missing,
            "{ratio} {loss:?}: RLNC left {rlnc_missing} lost, RS {rs_missing}"
        );
    }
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
    assert_eq!(run.got.len(), usize::try_from(run.sent).unwrap());
    assert!(b.transport.fec_recovered_count() >= u64::try_from(run.lost.len()).unwrap());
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
    b.fec_offer = FecCodec::Rs;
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

#[test]
fn the_process_wide_offer_is_set_and_read() {
    for codec in [FecCodec::Rlnc, FecCodec::Hybrid, FecCodec::Rs] {
        set_fec_offer(codec);
        assert_eq!(fec_offer_now(), codec);
    }
}

#[test]
fn rlnc_is_negotiated_only_when_both_offer() {
    let (mut a, _b) = pair(true, true);
    for (offered, peer) in [(true, true), (true, false), (false, true), (false, false)] {
        a.fec_offer = offer(offered);
        a.caps.codec = offer(peer);
        assert_eq!(a.rlnc_negotiated(), offered && peer, "{offered} {peer}");
    }
}

/// The receiver keeps only `Bulk` and `Default` one-symbol objects, only
/// with RLNC negotiated, and only up to `MAX_CODED_LEN` of ciphertext.
#[test]
fn a_received_source_is_kept_only_when_it_can_be_a_member() {
    use yip_transport::rlnc_window::MAX_CODED_LEN;
    fn keep(b: &mut DataPlane, c: u64, class: FlowClass, len: usize, sealed: bool) -> bool {
        // Nothing waits on `c`: never a recovery.
        assert!(!b.rlnc_on_source(c, false, class, &vec![1u8; len], sealed, 1_000));
        b.rlnc_rx.get(c).is_some()
    }
    let (_a, mut b) = pair(true, true);
    b.rlnc_rx.mark_active(1_000);
    assert!(!keep(&mut b, 1, FlowClass::Realtime, 100, true));
    assert!(keep(&mut b, 2, FlowClass::Bulk, MAX_CODED_LEN, true));
    assert!(!keep(&mut b, 3, FlowClass::Bulk, MAX_CODED_LEN + 1, true));
    assert!(keep(
        &mut b,
        4,
        FlowClass::Default,
        MAX_CODED_LEN - 16,
        false
    ));
    assert!(!keep(
        &mut b,
        5,
        FlowClass::Default,
        MAX_CODED_LEN - 15,
        false
    ));
    b.caps.codec = FecCodec::Rs;
    assert!(!keep(&mut b, 6, FlowClass::Default, 100, true));
}

/// One sent packet: its counter, class, inner packet and datagram.
struct SentPacket {
    counter: u64,
    class: FlowClass,
    inner: Vec<u8>,
    dg: yip_io::poll::EgressDatagram,
}

/// `n` packets of 300 bytes from `a`, eight to a millisecond from `t0`, a
/// copy owed to each: the packets, and every repair or copy sent.
fn capture(
    a: &mut DataPlane,
    n: u32,
    t0: u64,
) -> (Vec<SentPacket>, Vec<yip_io::poll::EgressDatagram>) {
    a.transport.set_fec_repair_ratio(1.0);
    let mut sent = Vec::new();
    let mut repairs = Vec::new();
    for i in 1..=n {
        let t = t0 + u64::from(i / 8);
        let inner = packet(i, 300);
        let counter = a.session.send_counter();
        let dgs = a.on_tun_packet(&inner, t).to_vec();
        let class = a.sent_log.map.get(&counter).map(|&(c, _)| c).unwrap();
        repairs.extend(dgs[1..].iter().cloned());
        sent.push(SentPacket {
            counter,
            class,
            inner,
            dg: dgs[0].clone(),
        });
    }
    a.take_copies(t0 + 1_000, &mut repairs);
    (sent, repairs)
}

/// Give `b` the packets not in `lost`, opened by the pipeline's workers
/// (`preopened`) or as datagrams, then repairs one at a time until `b`
/// waits on every lost packet. Returns what was delivered.
fn deliver_until_waiting(
    b: &mut DataPlane,
    sent: &[SentPacket],
    repairs: &[yip_io::poll::EgressDatagram],
    lost: &[u32],
    preopened: bool,
    t: u64,
) -> BTreeSet<u32> {
    let mut got = BTreeSet::new();
    for (i, p) in (1u32..).zip(sent) {
        if lost.contains(&i) {
            continue;
        }
        let out = if preopened {
            b.on_preopened_single_symbol(p.counter, false, p.class, &p.inner, t)
        } else {
            b.on_udp_datagram(&p.dg.bytes, t)
        };
        got.extend(delivered(out).iter().map(|p| packet_id(p)));
    }
    let waiting = |b: &DataPlane| {
        lost.iter().all(|&i| {
            b.transport
                .rlnc_decoder()
                .is_waiting_on(sent[usize::try_from(i).unwrap() - 1].counter)
        })
    };
    for dg in repairs {
        if waiting(b) {
            break;
        }
        got.extend(
            delivered(b.on_udp_datagram(&dg.bytes, t))
                .iter()
                .map(|p| packet_id(p)),
        );
    }
    assert!(
        waiting(b),
        "a repair over all of {lost:?} left them unknown"
    );
    got
}

/// Hand `b` the lost packet `p` late; returns what that delivered.
fn late(b: &mut DataPlane, p: &SentPacket, preopened: bool, t: u64) -> BTreeSet<u32> {
    let out = if preopened {
        b.on_preopened_single_symbol(p.counter, false, p.class, &p.inner, t)
    } else {
        b.on_udp_datagram(&p.dg.bytes, t)
    };
    delivered(out).iter().map(|p| packet_id(p)).collect()
}

/// Two losses under one repair: the repair waits; the second lost packet
/// arriving late completes it and both are delivered, on either receive
/// path.
#[test]
fn a_late_source_completes_a_waiting_repair() {
    for preopened in [false, true] {
        let (mut a, mut b) = pair(true, true);
        let (sent, repairs) = capture(&mut a, 24, 1_000);
        let got = deliver_until_waiting(&mut b, &sent, &repairs, &[3, 4], preopened, 1_010);
        assert!(!got.contains(&3) && !got.contains(&4), "{preopened}");
        b.last_traffic_ms = 0;
        let late_got = late(&mut b, &sent[3], preopened, 1_020);
        assert_eq!(late_got, BTreeSet::from([3, 4]), "{preopened}");
        assert_eq!(b.last_traffic_ms, 1_020);
        assert!(!b.transport.rlnc_decoder().is_waiting_on(sent[2].counter));
    }
}

#[test]
fn late_source_reports_only_gaps_still_open_after_recovery() {
    for preopened in [false, true] {
        let (mut a, mut b) = pair(true, true);
        let (sent, repairs) = capture(&mut a, 24, 1_000);
        let _ = deliver_until_waiting(&mut b, &sent, &repairs, &[3, 4], preopened, 1_010);
        // An unrelated loss after the window must still be reported.
        let missing = sent.last().unwrap().counter + 1;
        b.detector.on_control(missing + 1, 1_011);
        let p = &sent[3];
        let result = if preopened {
            b.on_preopened_single_symbol(p.counter, false, p.class, &p.inner, 1_100)
        } else {
            b.on_udp_datagram(&p.dg.bytes, 1_100)
        };
        let Outcome::TunWriteBatchThenSend(batch, feedback) = result else {
            panic!("expected both recovered batch and feedback, preopened={preopened}");
        };
        assert_eq!(batch.len(), 2);
        assert_eq!(feedback.len(), 1);
        let bytes = &feedback[0].bytes;
        let counter = u64::from_be_bytes(bytes[1..9].try_into().unwrap());
        let plain = a.session.open(counter, &bytes[9..]).unwrap();
        let Some(ControlFrame::Feedback(report)) = ControlFrame::decode(&plain) else {
            panic!("expected a loss report");
        };
        assert_eq!(report.missing, [missing]);
    }
}

/// The caller only switches to the drained delivery path when there are
/// recovered members to open. A late source may leave a row underdetermined.
#[test]
fn a_late_source_signals_only_newly_solved_members() {
    let (mut a, mut b) = pair(true, true);
    let (sent, repairs) = capture(&mut a, 24, 1_000);
    let _ = deliver_until_waiting(&mut b, &sent, &repairs, &[3, 4, 5], true, 1_010);
    for (packet, solved) in [(&sent[4], false), (&sent[3], true)] {
        assert_eq!(
            b.rlnc_on_source(
                packet.counter,
                false,
                packet.class,
                &packet.inner,
                false,
                1_020
            ),
            solved
        );
    }
    let recovered = b.transport.rlnc_decoder_mut().pop_recovered().unwrap();
    assert_eq!(recovered.counter, sent[2].counter);
    assert!(b.transport.rlnc_decoder_mut().pop_recovered().is_none());
}

/// Three losses under one repair: one arriving late is delivered alone and
/// the repair goes on waiting for the other two.
#[test]
fn a_late_source_that_completes_nothing_is_delivered_alone() {
    for preopened in [false, true] {
        let (mut a, mut b) = pair(true, true);
        let (sent, repairs) = capture(&mut a, 24, 1_000);
        let _ = deliver_until_waiting(&mut b, &sent, &repairs, &[3, 4, 5], preopened, 1_010);
        assert_eq!(
            late(&mut b, &sent[4], preopened, 1_020),
            BTreeSet::from([5])
        );
        assert!(b.transport.rlnc_decoder().is_waiting_on(sent[2].counter));
        assert!(b.transport.rlnc_decoder().is_waiting_on(sent[3].counter));
    }
}

/// A repair over packets the receiver delivered while it kept nothing
/// (its ring idle) cannot be used: it is dropped, not kept as unknowns.
#[test]
fn a_repair_over_packets_delivered_but_not_kept_is_dropped() {
    let (mut a, mut b) = pair(true, true);
    // Long after the exchange: `b`'s ring has gone idle.
    let t0 = 10_000;
    assert!(!b.rlnc_rx.is_active(t0));
    let (sent, repairs) = capture(&mut a, 24, t0);
    assert!(a.transport.rlnc_repairs_built() > 0);
    for p in &sent {
        let _ = b.on_udp_datagram(&p.dg.bytes, t0 + 5);
    }
    for dg in &repairs {
        assert!(delivered(b.on_udp_datagram(&dg.bytes, t0 + 6)).is_empty());
    }
    assert_eq!(b.transport.rlnc_decoder().pending(), 0);
}

/// The pipeline sender keeps plaintext; its RLNC repairs seal it again and
/// recover a loss at the peer.
#[test]
fn a_pipeline_sender_codes_repairs_from_kept_plaintext() {
    let (mut a, mut b) = pair(true, true);
    a.transport.set_fec_repair_ratio(1.0);
    let mut got = BTreeSet::new();
    for i in 1..=24u32 {
        let t = 1_000 + u64::from(i / 8);
        let inner = packet(i, 300);
        let counter = a.session.send_counter();
        let item = a.prepare_outbound_item(&inner, 0, t).expect("planned");
        if i != 3 {
            let out = b.on_preopened_single_symbol(counter, false, item.class, &inner, t);
            got.extend(delivered(out).iter().map(|p| packet_id(p)));
        }
    }
    let mut repairs = Vec::new();
    a.take_copies(2_000, &mut repairs);
    assert!(a.transport.rlnc_repairs_built() > 0);
    for dg in &repairs {
        got.extend(
            delivered(b.on_udp_datagram(&dg.bytes, 1_010))
                .iter()
                .map(|p| packet_id(p)),
        );
    }
    assert_eq!(got, (1..=24).collect::<BTreeSet<u32>>());
}

/// A packet an RLNC repair recovers is a repaired loss, however late it
/// comes: the receiver's reordering grace stays where it was.
#[test]
fn an_rlnc_recovery_does_not_widen_the_reordering_grace() {
    let (mut a, mut b) = pair(true, true);
    let (sent, repairs) = capture(&mut a, 24, 1_000);
    for p in sent.iter().filter(|p| packet_id(&p.inner) != 3) {
        let _ = b.on_udp_datagram(&p.dg.bytes, 1_010);
    }
    let base = b.detector.grace_ms();
    let mut got = BTreeSet::new();
    for dg in &repairs {
        got.extend(
            delivered(b.on_udp_datagram(&dg.bytes, 1_060))
                .iter()
                .map(|p| packet_id(p)),
        );
        if got.contains(&3) {
            break;
        }
    }
    assert!(got.contains(&3), "a repair recovered the loss");
    assert!(b.transport.fec_recovered_count() > 0);
    // The process totals the metrics show moved too (other tests may add).
    let (sent, recovered) = rlnc_totals();
    assert!(sent >= a.transport.rlnc_repairs_built() && sent > 0);
    assert!(recovered > 0);
    assert_eq!(b.detector.grace_ms(), base);
}

/// Plaintext a pipeline worker opened under a receive phase the data plane
/// has stepped past cannot be sealed again with the current key: it is
/// delivered but not kept.
#[test]
fn plaintext_opened_under_another_phase_is_not_kept() {
    let (_a, mut b) = pair(true, true);
    b.rlnc_rx.mark_active(1_000);
    let current = b.session.recv_step() & 1 == 1;
    let c = b.session.replay_latest() + 1;
    let (p1, p2) = (packet(1, 300), packet(2, 300));
    let out = b.on_preopened_single_symbol(c, !current, FlowClass::Default, &p1, 1_000);
    assert_eq!(delivered(out).len(), 1);
    assert!(b.rlnc_rx.get(c).is_none());
    let out = b.on_preopened_single_symbol(c + 1, current, FlowClass::Default, &p2, 1_000);
    assert_eq!(delivered(out).len(), 1);
    assert!(b.rlnc_rx.get(c + 1).is_some());
}

/// A repair wakes an idle receive ring only if it is recent: one captured
/// and replayed after more than a ring of packets does not.
#[test]
fn only_a_recent_repair_wakes_the_receive_ring() {
    let (mut a, mut b) = pair(true, true);
    let t0 = 10_000;
    let (sent, old_repairs) = capture(&mut a, 24, t0);
    assert!(!old_repairs.is_empty());
    for p in &sent {
        let _ = b.on_udp_datagram(&p.dg.bytes, t0);
    }
    // A ring and more of packets later, nothing kept at `b`.
    let (later, new_repairs) = capture(&mut a, 220, t0 + 2_000);
    for p in &later {
        let _ = b.on_udp_datagram(&p.dg.bytes, t0 + 2_100);
    }
    let t = t0 + 2_200;
    assert!(!b.rlnc_rx.is_active(t));
    let _ = b.on_udp_datagram(&old_repairs[0].bytes, t);
    assert!(!b.rlnc_rx.is_active(t), "an old repair, replayed");
    // The newest repairs: those for the last packets `b` received.
    for dg in new_repairs.iter().rev().take(20) {
        let _ = b.on_udp_datagram(&dg.bytes, t);
    }
    assert!(b.rlnc_rx.is_active(t), "the peer is sending repairs");
}

/// A packet whose plain RS copy delivers it is kept for RLNC repairs like
/// one that arrived itself.
#[test]
fn a_packet_an_rs_copy_delivers_is_kept() {
    let (mut a, mut b) = pair(true, true);
    // `a` sends plain copies; `b` still takes RLNC repairs.
    a.fec_offer = FecCodec::Rs;
    let (sent, copies) = capture(&mut a, 24, 1_000);
    assert_eq!(a.transport.rlnc_repairs_built(), 0);
    b.rlnc_rx.mark_active(1_010);
    for p in sent.iter().filter(|p| packet_id(&p.inner) != 3) {
        let _ = b.on_udp_datagram(&p.dg.bytes, 1_010);
    }
    let lost = sent[2].counter;
    assert!(b.rlnc_rx.get(lost).is_none());
    let mut got = BTreeSet::new();
    for dg in &copies {
        got.extend(
            delivered(b.on_udp_datagram(&dg.bytes, 1_010))
                .iter()
                .map(|p| packet_id(p)),
        );
    }
    assert!(got.contains(&3), "its copy delivered it");
    assert!(b.rlnc_rx.get(lost).is_some());
}

/// The newest counter opened (what a repair's recency is judged by, without
/// locking the replay classes) follows every receive path: control, data
/// opened here, a member an RLNC repair recovers, and a packet a pipeline
/// worker opened.
#[test]
fn the_newest_counter_opened_follows_every_receive_path() {
    let (mut a, mut b) = pair(true, true);
    // The exchange was control and data packets.
    assert!(b.rx_newest > 0);
    assert_eq!(b.rx_newest, b.session.replay_latest());
    let (sent, repairs) = capture(&mut a, 24, 1_000);
    let last = sent.last().expect("sent").counter;
    for p in &sent[..23] {
        let _ = b.on_udp_datagram(&p.dg.bytes, 1_010);
    }
    assert_eq!(b.rx_newest, sent[22].counter, "data opened here");
    // The last packet is lost; a repair over it recovers it.
    let mut got = BTreeSet::new();
    for dg in &repairs {
        got.extend(
            delivered(b.on_udp_datagram(&dg.bytes, 1_020))
                .iter()
                .map(|p| packet_id(p)),
        );
    }
    assert!(got.contains(&24), "recovered");
    assert_eq!(b.rx_newest, last, "recovered");
    assert_eq!(b.rx_newest, b.session.replay_latest());
    // Control: a report from `a`, sealed under the next counter.
    let frame = ControlFrame::Feedback(yip_transport::LossReport {
        delivered_count: 0,
        high_counter: 0,
        missing: Vec::new(),
    });
    let sealed = a.session.seal(&frame.encode()).expect("sealed");
    assert!(sealed.counter > last);
    let mut dg = vec![PacketType::Control as u8];
    dg.extend_from_slice(&a.session.wire_counter(sealed.counter).to_be_bytes());
    dg.extend_from_slice(&sealed.ciphertext);
    let _ = b.on_udp_datagram(&dg, 1_040);
    assert_eq!(b.rx_newest, sealed.counter, "control opened here");
    let worker = sealed.counter + 5;
    let p = packet(99, 300);
    let _ = b.on_preopened_single_symbol(worker, false, FlowClass::Default, &p, 1_050);
    assert_eq!(b.rx_newest, worker, "worker-opened");
}

#[test]
fn only_eligible_copies_enter_an_active_send_window() {
    let mut ring = SourceRing::default();
    let packets = [
        (1, FlowClass::Bulk, 1, 16, true),
        (2, FlowClass::Bulk, 0, 16, false),
        (3, FlowClass::Default, 2, 1_200, true),
        (4, FlowClass::Ack, 1, 16, false),
        (5, FlowClass::Realtime, 1, 16, false),
        (6, FlowClass::Default, 1, 1_201, false),
    ];
    for (counter, class, owed, len, _) in packets {
        rlnc_keep_into(
            &mut ring,
            FecCodec::Rlnc,
            counter,
            false,
            class,
            &vec![1; len],
            true,
            owed > 0,
            None,
            1_200,
            100,
        );
    }
    for (counter, _, _, _, kept) in packets {
        assert_eq!(ring.get(counter).is_some(), kept, "counter {counter}");
    }
}

#[test]
fn rlnc_repairs_follow_the_same_df_policy_as_data() {
    let (mut a, _) = pair(true, true);
    for (t, enabled) in [(1_000, true), (3_000, false)] {
        a.set_df_clear(enabled);
        let before = a.transport.rlnc_repairs_built();
        let (sent, repairs) = capture(&mut a, 24, t);
        assert!(a.transport.rlnc_repairs_built() > before);
        assert!(sent.iter().all(|p| p.dg.df_clear == enabled));
        assert!(repairs.iter().all(|dg| dg.df_clear == enabled));
    }
}

#[test]
fn an_expired_row_cannot_recover_a_packet_from_a_late_source() {
    use yip_transport::rlnc_window::ROW_TTL_MS;
    for preopened in [false, true] {
        for tick_first in [false, true] {
            let (mut a, mut b) = pair(true, true);
            let (sent, repairs) = capture(&mut a, 24, 1_000);
            let t = 1_010;
            let _ = deliver_until_waiting(&mut b, &sent, &repairs, &[3, 4], preopened, t);
            let expired = t + ROW_TTL_MS + 1;
            if tick_first {
                let _ = b.tick(expired);
                assert_eq!(b.transport.rlnc_decoder().pending(), 0);
            }
            assert_eq!(
                late(&mut b, &sent[3], preopened, expired),
                BTreeSet::from([4])
            );
            assert_eq!(b.transport.rlnc_decoder().pending(), 0);
            assert!(!b.transport.rlnc_decoder().is_waiting_on(sent[2].counter));
            assert!(b.transport.rlnc_decoder().dropped_total() > 0);
        }
    }
}

#[test]
fn already_delivered_windows_leave_pipeline_sources_unsealed() {
    let (mut a, mut b) = pair(true, true);
    let (sent, repairs) = capture(&mut a, 24, 1_000);
    assert!(a.transport.rlnc_repairs_built() > 0);
    for p in &sent {
        assert_eq!(late(&mut b, p, true, 1_010).len(), 1);
    }
    for dg in &repairs {
        assert!(delivered(b.on_udp_datagram(&dg.bytes, 1_015)).is_empty());
    }
    assert!(sent
        .iter()
        .all(|p| !b.rlnc_rx.get(p.counter).unwrap().sealed));
    assert_eq!(b.transport.rlnc_decoder().pending(), 0);
}

/// When every member has arrived, the decoder is skipped. Only a recent,
/// well-sized repair can extend the lifetime of the receive ring.
#[test]
fn a_complete_window_refreshes_the_ring_only_for_a_valid_recent_repair() {
    use yip_transport::rlnc_window::{encode_repair, source_meta, RepairHeader, MAX_CODED_LEN};

    let header = RepairHeader::new(11, 1, 1, 0).unwrap();
    let (object_id, payload_id) = header.to_wire();
    let mut data = Vec::new();
    let meta = source_meta(MAX_CODED_LEN, false, 1);
    let sources = [
        (&[1; MAX_CODED_LEN][..], meta),
        (&[2; MAX_CODED_LEN][..], meta),
    ];
    let coded = encode_repair(&header, &sources, &mut data).unwrap();
    for (len, latest, refreshed) in [
        (0, 11, false),
        (MAX_CODED_LEN + 1, 11, false),
        (MAX_CODED_LEN, 1_000, false),
        (MAX_CODED_LEN, 11, true),
    ] {
        let (_, mut b) = pair(true, true);
        b.rx_newest = latest;
        b.rlnc_rx.mark_active(1_000);
        for (counter, (bytes, _)) in (10..=11).zip(sources) {
            b.rlnc_rx.keep(counter, false, 1, bytes, true, 0);
        }
        let mut sym = yip_transport::Symbol {
            object_id,
            object_size: u32::from_be_bytes(coded),
            payload_id,
            data: data.clone(),
        };
        sym.data.resize(len, 0);
        let deadline = 1_000 + rlnc_glue::ACTIVE_MS;
        assert!(!b.rlnc_rx.is_active(deadline));
        assert!(matches!(
            b.on_rlnc_repair(&sym, header.newest(), deadline - 1),
            Outcome::None
        ));
        assert_eq!(
            b.rlnc_rx.is_active(deadline),
            refreshed,
            "len {len}, latest {latest}"
        );
    }
}

#[test]
fn hybrid_without_rlc_matches_each_codec_on_its_class_at_the_same_cost() {
    for bulk in [true, false] {
        for burst in [false, true] {
            let loss = Loss {
                seed: 57011,
                pct: 10,
                burst,
            };
            let ((rlnc, _), (rs, _)) = compare(400, 0.25, bulk, loss);
            let (mut a, mut b) =
                pair_with_hello_loss(FecCodec::Hybrid, FecCodec::Hybrid, true, true);
            let mixed = random_loss_run(&mut a, &mut b, 400, 0.25, bulk, loss);
            let expected = if bulk { &rs } else { &rlnc };
            assert_eq!(mixed.lost, expected.lost);
            assert_eq!(mixed.got, expected.got);
            assert_eq!(mixed.rlnc_repairs, expected.rlnc_repairs);
            assert_eq!(mixed.rlc_repairs, 0);
            assert_eq!(mixed.rs_copies, expected.rs_copies);
            assert_eq!(mixed.extra_bytes, rs.extra_bytes);
            assert_eq!(
                mixed.rs_copies + usize::try_from(mixed.rlnc_repairs).unwrap(),
                rs.rs_copies
            );
            assert!(rlnc.rlnc_repairs > 0 && rs.rs_copies > 0);
        }
    }
}

#[test]
fn hybrid_combines_both_codecs_in_one_session_without_extra_copies() {
    for remote in [FecCodec::Hybrid, FecCodec::Rs, FecCodec::Rlnc] {
        let (mut a, mut b) = pair_offers(FecCodec::Hybrid, remote);
        let matched = remote == FecCodec::Hybrid;
        let expected = if matched {
            FecCodec::Hybrid
        } else {
            FecCodec::Rs
        };
        assert_eq!(a.transport.fec_codec(), expected);
        assert_eq!(b.transport.fec_codec(), expected);
        assert_eq!(a.rlnc_negotiated(), matched);
        assert_eq!(b.rlnc_negotiated(), matched);
        let planned = a.transport.repair_symbols_planned();
        let tx = a.transport.total_symbols_tx();
        a.set_df_clear(true);
        a.transport.set_fec_repair_ratio(1.0);
        let mut delivered_ids = BTreeSet::new();
        let mut originals = Vec::new();
        let mut repairs = Vec::new();
        for i in 1..=48 {
            let t = 1000 + u64::from(i / 8);
            let mut p = if i % 2 == 0 {
                packet(i, 1100)
            } else {
                packet(i, 200)
            };
            if i % 2 == 0 {
                // TCP data above the Bulk threshold, with no DSCP hint.
                p[9] = 6;
                p[32] = 0x50;
                p[33] = 0x18;
            } else {
                p[1] = 46 << 2; // EF voice
            }
            let counter = a.session.send_counter();
            let group = a.on_tun_packet(&p, t).to_vec();
            let class = a.sent_log.map.get(&counter).unwrap().0;
            assert_eq!(
                class,
                if i % 2 == 0 {
                    FlowClass::Bulk
                } else {
                    FlowClass::Realtime
                }
            );
            originals.push(group[0].bytes.len());
            repairs.extend_from_slice(&group[1..]);
            if i % 5 != 0 {
                delivered_ids.extend(
                    delivered(b.on_udp_datagram(&group[0].bytes, t))
                        .iter()
                        .map(|q| packet_id(q)),
                );
            }
        }
        a.take_copies(2_000, &mut repairs);
        assert_eq!(repairs.len(), originals.len());
        assert_eq!(a.transport.repair_symbols_planned() - planned, 48);
        assert_eq!(a.transport.total_symbols_tx() - tx, 96);
        assert_eq!(
            repairs.iter().map(|dg| dg.bytes.len()).sum::<usize>(),
            originals.iter().sum::<usize>()
        );
        assert!(repairs
            .iter()
            .all(|dg| dg.df_clear && dg.bytes.len() <= *originals.iter().max().unwrap()));
        assert_eq!(a.transport.rlc_repairs_built(), 0);
        let rlnc = a.transport.rlnc_repairs_built();
        if matched {
            assert_eq!(rlnc, 23);
        } else {
            assert_eq!(rlnc, 0);
        }
        for dg in &repairs {
            delivered_ids.extend(
                delivered(b.on_udp_datagram(&dg.bytes, 1_020))
                    .iter()
                    .map(|q| packet_id(q)),
            );
        }
        assert_eq!(delivered_ids, (1..=48).collect::<BTreeSet<_>>());
    }
}

/// Real voice and game cadences leave the forward window empty at the
/// copy deadline. A hybrid peer can still repair them using recent packets.
#[test]
fn hybrid_repairs_voice_and_interactive_packets_before_the_next_packet() {
    for (len, spacing, dscp) in [(200, 20, 46), (200, 20, 0), (96, 10, 0)] {
        let (mut a, mut b) = pair_offers(FecCodec::Hybrid, FecCodec::Hybrid);
        a.transport.set_fec_repair_ratio(1.0);
        let mut got = BTreeSet::new();
        let mut realtime = 0;
        for i in 1..=24u32 {
            let t = 1000 + u64::from(i) * spacing;
            let mut p = packet(i, len);
            p[1] = dscp << 2;
            p[20..22].copy_from_slice(&50_000u16.to_be_bytes());
            let counter = a.session.send_counter();
            let before = a.transport.rlnc_repairs_built();
            let group = a.on_tun_packet(&p, t).to_vec();
            assert_eq!(group.len(), 1, "the original leaves immediately");
            let class = a.sent_log.map.get(&counter).unwrap().0;
            let rt = i >= 4 || dscp == 46;
            assert_eq!(
                class,
                if rt {
                    FlowClass::Realtime
                } else {
                    FlowClass::Default
                }
            );
            if rt {
                realtime += 1;
            }
            if i % 5 != 0 {
                got.extend(
                    delivered(b.on_udp_datagram(&group[0].bytes, t))
                        .iter()
                        .map(|q| packet_id(q)),
                );
            }
            let mut copies = Vec::new();
            a.take_copies(t + 3, &mut copies);
            assert_eq!(copies.len(), 1);
            assert!(copies[0].bytes.len() <= group[0].bytes.len());
            // One prior Realtime packet suffices. Before that, keep the
            // ordinary RS copy even if Default traffic is already in memory.
            assert_eq!(
                a.transport.rlnc_repairs_built() - before,
                u64::from(realtime > 1)
            );
            got.extend(
                delivered(b.on_udp_datagram(&copies[0].bytes, t + 3))
                    .iter()
                    .map(|q| packet_id(q)),
            );
            assert!(got.contains(&i), "missing packet {i}, spacing {spacing}");
        }
        assert_eq!(got.len(), 24);
        assert_eq!(b.transport.fec_recovered_count(), 4);
    }
}

#[test]
fn hybrid_latches_the_first_offer_without_reactivating_an_idle_ring() {
    let (mut a, _) = pair_offers(FecCodec::Hybrid, FecCodec::Hybrid);
    let later = 10_000;
    assert!(!a.rlnc_rx.is_active(later));
    for codec in [FecCodec::Hybrid, FecCodec::Rlnc, FecCodec::Rs] {
        let caps = ControlFrame::Capabilities {
            ratchet: true,
            seen: true,
            shards: None,
            codec,
        };
        let _ = a.on_shared_control(1, &caps.encode(), later);
        assert_eq!(a.caps.codec, FecCodec::Hybrid);
        assert_eq!(a.transport.fec_codec(), FecCodec::Hybrid);
        assert!(!a.rlnc_rx.is_active(later));
    }
}

fn repair_parts(
    b: &DataPlane,
    dg: &yip_io::poll::EgressDatagram,
) -> (yip_transport::Symbol, u64, FlowClass) {
    let frame = b.recv_codec.deframe_borrowed(&dg.bytes[1..]).unwrap();
    wire_glue::frame_ref_to_symbol(&frame).unwrap()
}

/// Two sparse Default windows, two adjacent EF packets, Bulk copies and
/// finally a consecutive Default run. Recover a loss from each kind of row
/// and from a plain copy, with one and only one repair slot per packet.
#[test]
fn hybrid_uses_rlc_rlnc_and_rs_in_one_repair_budget() {
    use yip_transport::{fec::CODEC_RS_V1, rlnc_window::RepairHeader, CODEC_RLC_V1, CODEC_RLNC_V1};
    let (mut a, mut b) = pair_offers(FecCodec::Hybrid, FecCodec::Hybrid);
    assert!(a.caps.rlc && b.caps.rlc);
    a.transport.set_fec_repair_ratio(1.0);
    a.set_df_clear(true);
    let planned = a.transport.repair_symbols_planned();
    let sent = a.transport.total_symbols_tx();
    let mut repairs = Vec::new();
    let mut got = BTreeSet::new();
    let mut lengths = Vec::new();
    for (id, dscp) in (1..).zip([0, 10, 0, 10, 46, 46, 10, 0, 0, 0, 0, 0]) {
        let mut p = packet(id, 600);
        p[1] = dscp << 2;
        let group = a.on_tun_packet(&p, 1_000);
        lengths.push(group[0].bytes.len());
        repairs.extend_from_slice(&group[1..]);
        if ![1, 2, 6, 9].contains(&id) {
            assert_eq!(delivered(b.on_udp_datagram(&group[0].bytes, 1_001)), [p]);
            assert!(got.insert(id));
        }
    }
    a.take_copies(1_003, &mut repairs);
    assert_eq!(a.transport.repair_symbols_planned() - planned, 12);
    assert_eq!(a.transport.total_symbols_tx() - sent, 24);
    assert_eq!(a.transport.rlc_repairs_built(), 4);
    assert_eq!(a.transport.rlnc_repairs_built(), 3);
    assert_eq!(repairs.len(), lengths.len());
    assert!(repairs
        .iter()
        .all(|dg| dg.df_clear && dg.bytes.len() == lengths[0]));

    // Take the contiguous rows first so an overlapping sparse equation
    // cannot recover their missing packet before they arrive.
    for (codec, expected) in [
        (CODEC_RLC_V1, vec![9]),
        (CODEC_RLNC_V1, vec![1, 6]),
        (CODEC_RS_V1, vec![2]),
    ] {
        let mut recovered = Vec::new();
        for dg in &repairs {
            let (sym, wire, class) = repair_parts(&b, dg);
            if sym.payload_id[0] != codec {
                continue;
            }
            if codec != CODEC_RS_V1 {
                let header = RepairHeader::from_wire(
                    split_wire_counter(wire).0,
                    sym.object_id,
                    sym.payload_id,
                )
                .unwrap();
                let dense = header.mask().count_ones() == header.mask().trailing_ones();
                assert_eq!(header.is_rlc(), class == FlowClass::Default && dense);
                assert!((2..=16).contains(&header.len()));
            }
            for p in delivered(b.on_udp_datagram(&dg.bytes, 1_005)) {
                assert!(got.insert(packet_id(&p)));
                recovered.push(packet_id(&p));
            }
        }
        recovered.sort_unstable();
        assert_eq!(recovered, expected, "codec {codec}");
    }
    assert_eq!(got, (1..=12).collect());
    assert_eq!(b.transport.fec_recovered_count(), 4);
}

#[test]
fn rlc_announcement_is_bounded_and_only_for_active_matched_hybrids() {
    use FecCodec::{Hybrid, Rlnc, Rs};
    let (mut idle, _) = test_dataplane_pair(TunnelMode::L3Tun, false);
    idle.transport.set_fec_codec(Hybrid);
    assert!(idle.is_active(0) && !idle.carried_data());
    assert!(!idle.rlc_announcement_due(0));
    for (local, remote) in [(Rs, Rs), (Rlnc, Rlnc), (Hybrid, Rs), (Hybrid, Rlnc)] {
        let (mut a, b) = pair_offers(local, remote);
        assert_eq!((a.rlc_sends, b.rlc_sends), (0, 0));
        let _ = a.on_shared_control(1, &ControlFrame::RlcV1.encode(), 100);
        assert_eq!(a.caps.rlc, local == Hybrid);
        assert!(!b.caps.rlc);
        assert_eq!(a.rlnc_send_ok(100), local == Rlnc && remote == Rlnc);
    }
    let (mut a, mut b) = pair_with_hello_loss(Hybrid, Hybrid, true, true);
    assert_eq!(a.rlc_sends, 1);
    assert!(!a.caps.rlc && !b.caps.rlc);
    let next = a.next_rlc_ms;
    assert!(!a.rlc_announcement_due(next - 1));
    assert!(a.rlc_announcement_due(next));
    a.shard = (1, 2);
    assert!(!a.rlc_announcement_due(next));
    a.shard = (0, 1);
    tick_into(&mut a, &mut b, next);
    assert!(b.caps.rlc && !a.caps.rlc);
    assert_eq!(a.rlc_sends, 2);
    assert_eq!(a.next_rlc_ms, next + 250);
    tick_into(&mut a, &mut b, next + 250);
    assert_eq!(a.rlc_sends, 3);
    assert!(!a.rlc_announcement_due(next + 500));
    // A dropped control leaves an outstanding gap. Use a loss-free epoch
    // to distinguish one with prior activity that has since gone idle.
    let (quiet, _) = pair_offers(Hybrid, Hybrid);
    assert!(quiet.carried_data() && !quiet.is_active(100_000));
    assert!(!quiet.rlc_announcement_due(100_000));
}

#[test]
fn reordered_rlc_announcement_is_remembered_until_hybrid_is_confirmed() {
    let (mut a, mut b) = test_dataplane_pair(TunnelMode::L3Tun, false);
    a.fec_offer = FecCodec::Hybrid;
    b.fec_offer = FecCodec::Hybrid;
    tick_into(&mut a, &mut b, 10);
    let offer = b.tick(20).unwrap()[0].bytes.clone();
    let hello = b.emit_control(&ControlFrame::RlcV1, 30).unwrap()[0]
        .bytes
        .clone();
    let _ = a.on_udp_datagram(&hello, 30);
    assert!(a.caps.rlc);
    assert!(!a.rlnc_send_ok(30));
    let _ = a.on_udp_datagram(&offer, 40);
    assert!(a.rlnc_send_ok(40));
    let _ = capture(&mut a, 2, 1_000);
    assert_eq!(a.transport.rlc_repairs_built(), 1);
}

#[test]
fn rlc_announcement_needs_an_authenticated_control_packet() {
    let (mut a, mut b) = pair_with_hello_loss(FecCodec::Hybrid, FecCodec::Hybrid, true, true);
    let hello = a.emit_control(&ControlFrame::RlcV1, 100).unwrap()[0]
        .bytes
        .clone();
    let mut corrupted = hello.clone();
    *corrupted.last_mut().unwrap() ^= 1;
    let _ = b.on_udp_datagram(&corrupted, 100);
    assert!(!b.caps.rlc);
    let _ = b.on_udp_datagram(&hello, 101);
    assert!(b.caps.rlc);
}

#[test]
fn rlc_receipt_survives_asymmetric_announcement_loss() {
    for preopened in [true, false] {
        let (mut a, mut b) = pair_with_hello_loss(FecCodec::Hybrid, FecCodec::Hybrid, true, false);
        assert!(a.caps.rlc && !b.caps.rlc);
        let before = rlc_totals();
        let (sent, repairs) = capture(&mut a, 2, 1_000);
        assert_eq!(a.transport.rlc_repairs_built(), 1);
        assert_eq!(a.transport.rlnc_repairs_built(), 0);
        let repair = repairs
            .iter()
            .find(|dg| repair_parts(&b, dg).0.payload_id[0] == yip_transport::CODEC_RLC_V1)
            .unwrap();
        assert!(delivered(b.on_udp_datagram(&repair.bytes, 1_001)).is_empty());
        assert_eq!(
            late(&mut b, &sent[1], preopened, 1_002),
            BTreeSet::from([1, 2])
        );
        assert_eq!(b.transport.fec_recovered_count(), 1);
        assert!(late(&mut b, &sent[0], false, 1_003).is_empty());
        let after = rlc_totals();
        assert!(after.0 > before.0 && after.1 > before.1);

        // The reverse direction stays on the previous hybrid's RLNC.
        let _ = capture(&mut b, 2, 1_010);
        assert_eq!(b.transport.rlc_repairs_built(), 0);
        assert_eq!(b.transport.rlnc_repairs_built(), 1);
    }
}

#[test]
fn rlc_ignores_wrong_class_and_mode_and_authenticates_recovered_data() {
    let (mut a, mut b) = pair_offers(FecCodec::Hybrid, FecCodec::Hybrid);
    let (sent, repairs) = capture(&mut a, 2, 1_000);
    assert_eq!(late(&mut b, &sent[1], false, 1_001), BTreeSet::from([2]));
    let dg = repairs
        .iter()
        .find(|dg| repair_parts(&b, dg).0.payload_id[0] == yip_transport::CODEC_RLC_V1)
        .unwrap();
    let (mut sym, wire, class) = repair_parts(&b, dg);
    a.queue_copy(&sym, wire, FlowClass::Realtime, 1_002);
    let wrong_class = a.copy_out.pop().unwrap();
    assert!(delivered(b.on_udp_datagram(&wrong_class.bytes, 1_002)).is_empty());

    b.fec_offer = FecCodec::Rlnc;
    b.caps.codec = FecCodec::Rlnc;
    b.transport.set_fec_codec(FecCodec::Rlnc);
    assert!(delivered(b.on_udp_datagram(&dg.bytes, 1_003)).is_empty());
    b.fec_offer = FecCodec::Hybrid;
    b.caps.codec = FecCodec::Hybrid;
    b.transport.set_fec_codec(FecCodec::Hybrid);

    // Re-frame an inconsistent equation. Solving it cannot supply a valid
    // packet tag or consume the missing packet's replay slot.
    sym.data[0] ^= 1;
    a.queue_copy(&sym, wire, class, 1_004);
    let corrupt = a.copy_out.pop().unwrap();
    let errors = b.counters.ingress_open_errors.load(Ordering::Relaxed);
    assert!(delivered(b.on_udp_datagram(&corrupt.bytes, 1_004)).is_empty());
    assert_eq!(
        b.counters.ingress_open_errors.load(Ordering::Relaxed),
        errors + 1
    );
    assert_eq!(b.transport.fec_recovered_count(), 0);
    assert_eq!(late(&mut b, &sent[0], false, 1_005), BTreeSet::from([1]));
}

/// A different UDP flow from the short handshake warm-up packets.
fn adaptive_packet(id: u32, len: usize) -> Vec<u8> {
    let mut p = packet(id, len);
    p[20..22].copy_from_slice(&45_000u16.to_be_bytes());
    p
}

/// Drive roughly 2 Gbit/s of *offered* Default packets on the simulated
/// clock. This checks recovery and overhead, not CPU or wall-clock rate.
#[test]
fn hybrid_adaptive_default_shares_limited_repairs_across_a_burst() {
    let n = 4096u32;
    let loss = Loss {
        seed: 570,
        pct: 10,
        burst: false,
    };
    for modern in [false, true] {
        let (mut a, mut b) =
            pair_with_hello_loss(FecCodec::Hybrid, FecCodec::Hybrid, !modern, !modern);
        let mut drop = loss.dropper();
        let mut got = BTreeSet::new();
        let mut lost = 0;
        let mut give = |dg: &yip_io::poll::EgressDatagram, t, original| {
            if drop() {
                if original {
                    lost += 1;
                }
            } else {
                for p in delivered(b.on_udp_datagram(&dg.bytes, t)) {
                    let id = packet_id(&p);
                    assert_eq!(p, adaptive_packet(id, 1_000));
                    assert!(got.insert(id));
                }
            }
        };
        a.transport.clear_fec_repair_floor();
        a.transport.set_sliding_default(modern);
        a.transport.observe_loss(FlowClass::Default, 0.1);
        let before = a.transport.repair_symbols_planned();
        let mut copies = 0;
        for i in 1..=n {
            let t = 100 + u64::from((i - 1) / 256);
            let group = a.on_tun_packet(&adaptive_packet(i, 1_000), t);
            copies += group.len() - 1;
            for (j, dg) in group.iter().enumerate() {
                assert!(dg.bytes.len() <= group[0].bytes.len());
                give(dg, t, j == 0);
            }
        }
        let mut rest = Vec::new();
        a.take_copies(120, &mut rest);
        copies += rest.len();
        for dg in &rest {
            give(dg, 120, false);
        }
        let missing = usize::try_from(n).unwrap() - got.len();
        let repairs = a.transport.repair_symbols_planned() - before;
        assert_eq!(repairs, u64::try_from(copies).unwrap());
        assert!(lost > 300, "only {lost} original packets were dropped");
        if modern {
            assert!(missing < 100, "{missing} missing after {copies} repairs");
            assert!(a.transport.rlc_repairs_built() > 800);
            assert!(copies < 920);
        } else {
            assert!(missing > 250, "{missing} missing after {copies} repairs");
            assert_eq!(a.transport.rlc_repairs_built(), 0);
            assert_eq!(copies, 125);
        }
    }
}

#[test]
fn hybrid_adaptive_default_recovers_long_and_short_sources_in_the_same_burst() {
    let (mut a, mut b) = pair_offers(FecCodec::Hybrid, FecCodec::Hybrid);
    a.transport.clear_fec_repair_floor();
    a.transport.set_sliding_default(true);
    a.transport.observe_loss_at(FlowClass::Default, 0.125, 100);
    // Include the 16-byte seal in the 1,200- and 400-byte target costs.
    let source = |id| adaptive_packet(id, if id % 2 == 0 { 1_184 } else { 384 });
    let mut received = BTreeSet::new();
    let mut deliver = |dg: &yip_io::poll::EgressDatagram| {
        for p in delivered(b.on_udp_datagram(&dg.bytes, 110)) {
            let id = packet_id(&p);
            assert_eq!(p, source(id));
            assert!(received.insert(id));
        }
    };
    // Both losses are well past the 50 starting tokens and any window
    // those tokens can have covered. The receiver sends no feedback.
    for id in 0..160 {
        for (i, dg) in a.on_tun_packet(&source(id), 100).iter().enumerate() {
            if i != 0 || !matches!(id, 96 | 129) {
                deliver(dg);
            }
        }
    }
    let mut rest = Vec::new();
    a.take_copies(110, &mut rest);
    for dg in &rest {
        deliver(dg);
    }
    assert_eq!(received, (0..160).collect());
}

#[test]
fn hybrid_adaptive_default_respects_off_floor_mtu_steering_and_clean_path() {
    for scenario in [
        "clean",
        "floor",
        "off",
        "multi",
        "unsteered",
        "queued",
        "queued before announcement",
        "loss",
    ] {
        let (mut a, _) = pair_offers(FecCodec::Hybrid, FecCodec::Hybrid);
        a.transport.clear_fec_repair_floor();
        if scenario == "queued before announcement" {
            a.transport.set_sliding_default(false);
            a.transport.set_queue_standing(true);
        }
        a.transport.set_sliding_default(true);
        let len = if scenario == "multi" { 1800 } else { 300 };
        if scenario != "clean" {
            a.transport.observe_loss(FlowClass::Default, 0.1);
        }
        match scenario {
            "floor" => a.transport.set_fec_repair_ratio(0.25),
            "off" => a.transport.set_fec_off(),
            "unsteered" => a.caps.shards = Some(4),
            "queued" => a.transport.set_queue_standing(true),
            _ => {}
        }
        let before = a.transport.repair_symbols_planned();
        for id in 1..=256 {
            let _ = a.on_tun_packet(&adaptive_packet(id, len), 100);
        }
        let mut extra = Vec::new();
        a.take_copies(103, &mut extra);
        let repairs = a.transport.repair_symbols_planned() - before;
        let rlc = a.transport.rlc_repairs_built();
        match scenario {
            "clean" | "off" => assert_eq!((repairs, rlc), (0, 0)),
            "floor" => assert_eq!((repairs, rlc), (256, 255)),
            "multi" => assert_eq!((repairs, rlc), (256, 0)),
            "unsteered" => assert_eq!((repairs, rlc), (50, 0)),
            "queued" | "queued before announcement" => assert_eq!(repairs, 50),
            "loss" => assert!(rlc > 80 && repairs < 100),
            _ => unreachable!(),
        }
    }
}

fn request_gap(
    a: &mut DataPlane,
    b: &mut DataPlane,
    high_counter: u64,
    missing: Vec<u64>,
    t: u64,
) -> Vec<yip_io::poll::EgressDatagram> {
    let report = ControlFrame::Feedback(yip_transport::LossReport {
        delivered_count: 0,
        high_counter,
        missing,
    });
    let wire = b.emit_control(&report, t).unwrap()[0].bytes.clone();
    match a.on_udp_datagram(&wire, t) {
        Outcome::Send(packets) => packets.to_vec(),
        _ => vec![],
    }
}

#[test]
fn hybrid_adaptive_default_ages_loss_from_feedback_arrival() {
    let (mut a, mut b) = pair_offers(FecCodec::Hybrid, FecCodec::Hybrid);
    a.transport.clear_fec_repair_floor();
    // Model a long path. The short handshake samples would otherwise
    // turn the first 550 ms RTT into intentional queue backoff.
    a.rtt.reset();
    let first = a.session.send_counter();
    for id in 0..100 {
        let _ = a.on_tun_packet(&adaptive_packet(id, 300), 100);
    }
    // The originals have expired. The loss estimate is new, even though
    // two steps of the repair decay clock have passed since the last send.
    let _ = request_gap(&mut a, &mut b, first + 99, vec![first + 80], 650);
    assert_eq!(a.rtt.srtt_ms(), Some(550));
    assert!(!a.rtt.queue_standing());
    for id in 100..356 {
        let _ = a.on_tun_packet(&adaptive_packet(id, 300), 651);
    }
    assert!(a.transport.default_sliding_source());
    let mut extra = Vec::new();
    a.take_copies(654, &mut extra);
    assert!(a.transport.rlc_repairs_built() > 0);
}

#[test]
fn hybrid_idle_shard_ages_loss_from_the_arrival_of_a_path_hint() {
    let (mut a, _b) = pair_offers(FecCodec::Hybrid, FecCodec::Hybrid);
    a.transport.clear_fec_repair_floor();
    a.rtt.reset();
    for id in 0..100 {
        let _ = a.on_tun_packet(&adaptive_packet(id, 300), 100);
    }
    // Another shard measured the loss long after the last send here.
    let hint = PathHint {
        peer_addr: a.peer_addr,
        rtt_sample_ms: Some(50),
        loss_ppm: Some(50_000),
        bare_lost: 0,
        bare_sent: 0,
        saw_loss: true,
    };
    a.on_shared_path_hint(&hint, 5_000);
    for id in 100..356 {
        let _ = a.on_tun_packet(&adaptive_packet(id, 300), 5_001);
    }
    assert!(a.transport.default_sliding_source());
    let mut extra = Vec::new();
    a.take_copies(5_004, &mut extra);
    assert!(a.transport.rlc_repairs_built() > 0);
}

#[test]
fn hybrid_adaptive_default_retries_are_timely_single_symbol_and_authenticated() {
    for pipeline in [false, true] {
        let (mut a, mut b) = pair_offers(FecCodec::Hybrid, FecCodec::Hybrid);
        a.transport.clear_fec_repair_floor();
        a.rtt.reset();
        let first = a.session.send_counter();
        for id in 0..256 {
            let p = adaptive_packet(id, 1_000);
            if pipeline {
                a.prepare_outbound_item(&p, 0, 100).unwrap();
            } else {
                assert_eq!(a.on_tun_packet(&p, 100).len(), 1);
            }
        }
        let high = first + 255;
        let gap = first + 80;
        assert_eq!(a.retx.len(), 256);
        let retry = request_gap(&mut a, &mut b, high, vec![gap], 110);
        assert_eq!(a.rtt.srtt_ms(), Some(10));
        assert_eq!(retry.len(), 1);
        let mut corrupt = retry[0].bytes.clone();
        *corrupt.last_mut().unwrap() ^= 1;
        assert!(delivered(b.on_udp_datagram(&corrupt, 111)).is_empty());
        assert_eq!(
            delivered(b.on_udp_datagram(&retry[0].bytes, 112)),
            [adaptive_packet(80, 1_000)]
        );
        assert!(delivered(b.on_udp_datagram(&retry[0].bytes, 113)).is_empty());
        assert!(request_gap(&mut a, &mut b, high, vec![gap], 119).is_empty());
        assert_eq!(request_gap(&mut a, &mut b, high, vec![gap], 120).len(), 1);
        assert_eq!(request_gap(&mut a, &mut b, high, vec![gap], 130).len(), 1);
        assert!(request_gap(&mut a, &mut b, high, vec![gap], 140).is_empty());
        let early = request_gap(&mut a, &mut b, high, vec![first], 141);
        assert_eq!(early.len(), 1);
        assert_eq!(
            delivered(b.on_udp_datagram(&early[0].bytes, 142)),
            [adaptive_packet(0, 1_000)]
        );
        assert_eq!(
            request_gap(&mut a, &mut b, high, vec![gap + 1], 190).len(),
            1
        );
        assert!(request_gap(&mut a, &mut b, high, vec![gap + 2], 191).is_empty());
    }
}

#[test]
fn hybrid_adaptive_default_reports_retry_decisions() {
    let (mut a, mut b) = pair_offers(FecCodec::Hybrid, FecCodec::Hybrid);
    a.transport.clear_fec_repair_floor();
    a.rtt.reset();
    a.retx = RetxBuffer::new(16, RETX_BUFFER_TTL_MS);
    let first = a.session.send_counter();
    for id in 0..66 {
        let _ = a.on_tun_packet(&adaptive_packet(id, 1_000), 100);
    }
    let high = first + 65;
    let registry = crate::metrics::MetricsRegistry::new();
    let count = |decision: &str| -> u64 {
        let prefix = format!("yip_default_retry_total{{decision=\"{decision}\"}} ");
        registry
            .render_prometheus(&[])
            .lines()
            .find_map(|line| line.strip_prefix(&prefix)?.parse().ok())
            .expect(decision)
    };

    // Sixteen fast sends fund two replies. The evicted first packet
    // and the third retained gap take different paths through one report.
    let history = count("no_history");
    let credit = count("credit");
    let scheduled = count("scheduled");
    let gaps = vec![first, high - 4, high - 3, high - 2];
    assert_eq!(request_gap(&mut a, &mut b, high, gaps, 110).len(), 2);
    // Other tests can increase the process totals concurrently.
    assert!(count("no_history") > history);
    assert!(count("credit") > credit);
    assert!(count("scheduled") >= scheduled + 2);

    // A repeated request still has to clear the original path, age
    // and symbol checks before it can spend byte credit.
    let budget = count("budget");
    a.retx_budget = a.retx_reserved;
    assert!(request_gap(&mut a, &mut b, high, vec![high - 2], 120).is_empty());
    assert!(count("budget") > budget);
    let window = count("window");
    assert!(request_gap(&mut a, &mut b, high, vec![high - 2], 191).is_empty());
    assert!(count("window") > window);
    let path = count("path");
    a.rtt.reset();
    assert!(request_gap(&mut a, &mut b, 0, vec![high - 2], 192).is_empty());
    assert!(count("path") > path);
}

#[test]
fn hybrid_adaptive_default_retry_cannot_cross_epoch_mtu_or_mode_boundaries() {
    for case in [
        "rekey", "mtu", "legacy", "shards", "queue", "rtt", "off", "floor", "budget",
    ] {
        let (mut a, mut b) =
            pair_with_hello_loss(FecCodec::Hybrid, FecCodec::Hybrid, false, case == "legacy");
        a.transport.clear_fec_repair_floor();
        a.rtt.reset();
        let first = a.session.send_counter();
        for id in 0..128 {
            let _ = a.on_tun_packet(&adaptive_packet(id, 1_000), 100);
        }
        let high = first + 127;
        assert!(request_gap(&mut a, &mut b, high, vec![], 110).is_empty());
        match case {
            "rekey" => {
                let (mut newer, _) = test_dataplane_pair(TunnelMode::L3Tun, false);
                newer.adopt_path_state(&mut a);
            }
            "mtu" => a.transport.set_symbol_size(900),
            "legacy" => assert!(!a.caps.rlc),
            "shards" => a.caps.shards = Some(4),
            "queue" => {
                a.rtt.on_send(high + 1, 101);
                a.rtt.on_feedback(high + 1, 161);
                assert!(a.rtt.queue_standing());
            }
            "rtt" => a.rtt.reset(),
            "off" => a.transport.set_fec_off(),
            "floor" => a.transport.set_fec_repair_ratio(0.5),
            "budget" => a.retx_budget = 0,
            _ => unreachable!(),
        }
        let report_high = if case == "rtt" { 0 } else { high };
        assert!(
            request_gap(&mut a, &mut b, report_high, vec![first + 100], 162).is_empty(),
            "{case}"
        );
    }
}

#[test]
fn hybrid_adaptive_default_preserves_bulk_history_and_earned_budget() {
    for pipeline in [false, true] {
        let (mut a, mut b) = pair_offers(FecCodec::Hybrid, FecCodec::Hybrid);
        a.transport.clear_fec_repair_floor();
        a.rtt.reset();
        // Force churn before, between and after two ordinary objects.
        a.retx = RetxBuffer::new(4, RETX_BUFFER_TTL_MS);
        let first = a.session.send_counter();
        let budget = a.retx_budget;
        let reserved = a.retx_reserved;
        for id in 0..=257 {
            let mut p = adaptive_packet(id, 300);
            if id == 128 || id == 257 {
                p[1] = 8 << 2;
            }
            if pipeline {
                a.prepare_outbound_item(&p, 0, 100).unwrap();
            } else {
                assert_eq!(a.on_tun_packet(&p, 100).len(), 1);
            }
        }
        assert_eq!(a.retx_budget, budget + 258 * RETX_EARN_PER_SYMBOL);
        // The initial 50 packets were covered by the ordinary token bucket.
        assert_eq!(a.retx_reserved, reserved + 52 * RETX_EARN_PER_SYMBOL);
        let high = first + 257;
        let gap = first + 256;
        assert_eq!(a.retx.len(), 4);
        assert!(a.retx.get(first + 127, 100).is_none());
        assert_eq!(a.retx.get(first + 128, 100).unwrap().1, FlowClass::Bulk);
        assert_eq!(a.retx.get(high, 100).unwrap().1, FlowClass::Bulk);
        assert!(a.retx.default_retry_timely(gap, 110, 10));

        // A Default gap appears before a Bulk gap in the same report. Its
        // credit is one unit short. The ordinary packet must still go.
        a.retx_budget = a.retx_reserved + RETX_COST_PER_SYMBOL - 1;
        let protected = a.retx_reserved;
        let sent = request_gap(&mut a, &mut b, high, vec![gap, high], 110);
        assert_eq!(sent.len(), 1);
        assert!(a.retx.was_retransmitted(high));
        assert!(!a.retx.was_retransmitted(gap));
        assert_eq!(a.retx_reserved, protected - 2 * RETX_COST_PER_SYMBOL);
        assert_eq!(a.retx_budget - a.retx_reserved, RETX_COST_PER_SYMBOL - 1);

        // A fresh high-rate source earns enough for one retry. Rejecting
        // the earlier gap did not mark it as sent or spend its byte credit.
        a.earn_retx(1, 1);
        let protected = a.retx_reserved;
        let _ = request_gap(&mut a, &mut b, high, vec![gap], 120);
        assert!(a.retx.was_retransmitted(gap));
        assert_eq!(a.retx_reserved, protected);
        assert_eq!(a.retx_budget - protected, 1);
        // A repeat exactly one RTT later may consume the last five
        // unreserved units, leaving ordinary traffic's share untouched.
        a.earn_retx(2, 2);
        a.transport.set_symbol_size(316);
        let sent = request_gap(&mut a, &mut b, high, vec![gap], 130);
        assert_eq!(sent.len(), 1);
        assert_eq!(a.retx_budget, protected);
        assert_eq!(a.retx_reserved, protected);
    }
}

#[test]
fn hybrid_adaptive_default_sustained_clean_path_releases_history_and_rearms_on_loss() {
    for pipeline in [false, true] {
        let (mut a, _) = pair_offers(FecCodec::Hybrid, FecCodec::Hybrid);
        a.transport.clear_fec_repair_floor();
        let send = |a: &mut DataPlane, id, t| {
            let p = adaptive_packet(id, 300);
            if pipeline {
                a.prepare_outbound_item(&p, 0, t).unwrap();
            } else {
                let _ = a.on_tun_packet(&p, t);
            }
        };
        let initial = a.retx.len();
        for t in (100..=320).step_by(20) {
            for id in 1..=128 {
                send(&mut a, id, t);
            }
            if t == 100 {
                assert_eq!(a.retx.len(), initial + 128);
            }
        }
        let _ = a.tick(321);
        assert_eq!(a.retx.len(), initial);
        assert!(!a.transport.retain_sliding_default());
        assert!(!a.transport.can_slide_retry(1, 321));
        a.transport.observe_loss(FlowClass::Default, 0.1);
        let counter = a.session.send_counter();
        for id in 1..=128 {
            send(&mut a, id, 322);
        }
        assert!(a.transport.retain_sliding_default());
        assert!(a.transport.can_slide_retry(316, 323));
        assert!(a.retx.default_retry_timely(counter, 323, 1));

        // A fresh operator policy cannot inherit old selectable sources.
        a.apply_fec_config(&yip_proto::control::FecConfig::default());
        assert_eq!(a.retx.len(), initial);
        assert!(!a.transport.can_slide_retry(1, 324));
        assert!(!a.retx.default_retry_timely(counter, 324, 1));
    }
}

#[test]
fn hybrid_adaptive_default_recovers_the_refill_before_rate_detection() {
    for pipeline in [false, true] {
        let (mut a, mut b) = pair_offers(FecCodec::Hybrid, FecCodec::Hybrid);
        a.transport.clear_fec_repair_floor();
        a.rtt.reset();
        let first = a.session.send_counter();
        // At 20 packets/ms the detector's first 50 tokens are gone by
        // packet 50, but refills have admitted 10 more before the switch.
        for id in 0..128 {
            let p = adaptive_packet(id, 1_000);
            let t = 100 + u64::from(id / 20);
            if pipeline {
                a.prepare_outbound_item(&p, 0, t).unwrap();
            } else {
                assert_eq!(a.on_tun_packet(&p, t).len(), 1);
            }
            if id == 59 {
                assert!(!a.transport.fast_sliding_default());
                assert!(!a.transport.can_slide_retry(1, t));
            }
        }
        assert!(a.transport.fast_sliding_default());
        let retry = request_gap(&mut a, &mut b, first + 127, vec![first + 59], 116);
        assert_eq!(retry.len(), 1);
        assert_eq!(
            delivered(b.on_udp_datagram(&retry[0].bytes, 117)),
            [adaptive_packet(59, 1_000)]
        );
    }
}

#[test]
fn hybrid_adaptive_default_recovers_a_new_burst_after_idle() {
    for pipeline in [false, true] {
        let (mut a, mut b) = pair_offers(FecCodec::Hybrid, FecCodec::Hybrid);
        a.transport.clear_fec_repair_floor();
        a.rtt.reset();
        let send = |a: &mut DataPlane, id, t| {
            let p = adaptive_packet(id, 1_000);
            if pipeline {
                a.prepare_outbound_item(&p, 0, t).unwrap();
            } else {
                assert_eq!(a.on_tun_packet(&p, t).len(), 1);
            }
        };
        // Slow packets have already consumed the initial 50 tokens of
        // history. The same session now carries a fast burst after idle.
        for id in 0..50 {
            send(&mut a, id, 100 + 10 * u64::from(id));
        }
        let first = a.session.send_counter();
        for id in 0..128 {
            let t = 800 + u64::from(id / 20);
            send(&mut a, 50 + id, t);
            if id == 0 {
                assert!(!a.transport.retain_sliding_default());
            }
            if id == 59 {
                assert!(!a.transport.fast_sliding_default());
                assert!(!a.transport.can_slide_retry(1, t));
            }
        }
        let gaps = vec![first + 1, first + 59];
        let retry = request_gap(&mut a, &mut b, first + 127, gaps, 816);
        assert_eq!(retry.len(), 2);
        for (dg, id) in retry.iter().zip([51, 109]) {
            assert_eq!(
                delivered(b.on_udp_datagram(&dg.bytes, 817)),
                [adaptive_packet(id, 1_000)]
            );
        }
    }
}

#[test]
fn hybrid_adaptive_default_tail_feedback_needs_headroom_and_a_recent_lossy_source() {
    let (mut a, _) = pair_offers(FecCodec::Hybrid, FecCodec::Hybrid);
    a.transport.clear_fec_repair_floor();
    a.rtt.reset();
    let first = a.session.send_counter();
    for id in 0..64 {
        let _ = a.on_tun_packet(&adaptive_packet(id, 1_000), 100);
    }
    a.rtt.on_feedback(first + 63, 110);
    assert!(a.transport.can_slide_retry(1_016, 110));
    assert!(!a.tail_feedback_due(110), "clean burst");
    a.transport.observe_loss(FlowClass::Default, 0.1);
    let _ = a.on_tun_packet(&adaptive_packet(64, 1_000), 110);
    assert!(!a.tail_feedback_due(119));
    a.note_ingress(&adaptive_packet(900, 1_000), 119);
    assert!(a.tail_feedback_due(120));
    // One full RTT for the report and NACK, 5 ms detection grace,
    // another RTT for the retry. Do not probe beyond the deadline.
    assert!(a.tail_feedback_due(185));
    assert!(!a.tail_feedback_due(186));
    a.feedback_interval_ms = 37;
    assert!(!a.tail_feedback_due(121));
    assert!(a.tail_feedback_due(122));
    a.retx_budget = a.retx_reserved + RETX_COST_PER_SYMBOL;
    assert!(a.tail_feedback_due(122));
    a.retx_budget -= 1;
    assert!(!a.tail_feedback_due(122));
    a.retx_budget += 1;
    a.transport.set_queue_standing(true);
    assert!(!a.tail_feedback_due(122));
    a.transport.set_queue_standing(false);
    assert!(!a.tail_feedback_due(122), "stale credit");
}

#[test]
fn hybrid_adaptive_default_tail_gap_survives_two_lost_reports() {
    for early_tick in [false, true] {
        let (mut a, mut b) = pair_offers(FecCodec::Hybrid, FecCodec::Hybrid);
        a.pin_symbol_size();
        a.transport.clear_fec_repair_floor();
        a.transport.set_sliding_default(true);
        a.transport.observe_loss(FlowClass::Default, 0.1);
        a.rtt.reset();
        // A report just before the burst starts the normal 30 ms cadence.
        assert!(a.emit_feedback_into_scratch(99));
        let _ = b.on_udp_datagram(&a.tick_scratch[0].bytes, 104);
        let first = a.session.send_counter();
        for id in 0..80 {
            let p = adaptive_packet(id, 1_000);
            let dgs = a.on_tun_packet(&p, 100);
            // Drop the last original and every coded repair. No higher
            // counter has reached b yet, so it cannot see the final gap.
            if id < 79 {
                assert_eq!(delivered(b.on_udp_datagram(&dgs[0].bytes, 105)), [p]);
            }
        }
        a.take_copies(104, &mut Vec::new());
        assert!(!b.has_outstanding_repairs());
        assert!(b.emit_feedback_into_scratch(105));
        let _ = a.on_udp_datagram(&b.tick_scratch[0].bytes, 110);
        assert_eq!(a.rtt.srtt_ms(), Some(10));
        assert!(!a.retx.was_retransmitted(first + 79));

        // Skip the early tick in the control run. Drop the first two
        // reports after the burst and deliver the third on a 5 ms path.
        let t = if early_tick { 110 } else { 130 };
        for at in [t, t + 30] {
            assert!(a.tick(at).is_some());
            assert!(a.tick(at + 10).is_none(), "a single early report");
        }
        let at = t + 60;
        let report = a.tick(at).unwrap();
        let _ = b.on_udp_datagram(&report[0].bytes, at + 5);
        assert!(b.has_outstanding_repairs());
        assert!(b.tick_feedback(at + 9).is_none());
        let nack = b.tick_feedback(at + 10).unwrap();
        match a.on_udp_datagram(&nack[0].bytes, at + 15) {
            Outcome::Send(retry) if early_tick => {
                assert_eq!(retry.len(), 1);
                assert_eq!(
                    delivered(b.on_udp_datagram(&retry[0].bytes, at + 20)),
                    [adaptive_packet(79, 1_000)]
                );
            }
            Outcome::None if !early_tick => {}
            _ => panic!("unexpected tail repair with early tick {early_tick}"),
        }
        assert_eq!(a.retx.was_retransmitted(first + 79), early_tick);
    }
}

#[test]
fn hybrid_adaptive_default_can_retry_a_lost_startup_copy() {
    for pipeline in [false, true] {
        for queued in [false, true] {
            let (mut a, mut b) = pair_offers(FecCodec::Hybrid, FecCodec::Hybrid);
            a.transport.clear_fec_repair_floor();
            a.transport.set_sliding_default(true);
            a.transport.observe_loss(FlowClass::Default, 0.1);
            a.transport.set_queue_standing(queued);
            a.rtt.reset();
            a.take_copies(99, &mut Vec::new());
            let send = |a: &mut DataPlane, id, t| {
                let p = adaptive_packet(id, 1_000);
                if pipeline {
                    a.prepare_outbound_item(&p, 0, t).unwrap();
                    0
                } else {
                    a.on_tun_packet(&p, t).len() - 1
                }
            };
            let first = a.session.send_counter();
            let mut copies = 0;
            for id in 0..80 {
                let t = if id < 64 { 100 } else { 101 };
                copies += send(&mut a, id, t);
                // The first source and the first rate refill in a queue
                // both owe ordinary copies, before any adaptive credit.
                if id == 0 || (queued && id == 64) {
                    assert!(a.copy_line.is_pending(first + u64::from(id)));
                    assert!(!a.transport.can_slide_retry(1, t));
                }
            }
            let mut tail = Vec::new();
            a.take_copies(104, &mut tail);
            copies += tail.len();
            assert!(copies >= 50);
            assert!(a.transport.rlc_repairs_built() > 0);
            let mut gaps = vec![first];
            let mut high = first + 79;
            if queued {
                assert_eq!(copies, 55);
                gaps.push(first + 64);
                assert!(request_gap(&mut a, &mut b, high, gaps.clone(), 111).is_empty());
                for id in 80..96 {
                    send(&mut a, id, 112);
                }
                high += 16;
            }
            let retry = request_gap(&mut a, &mut b, high, gaps.clone(), 122);
            assert_eq!(retry.len(), gaps.len());
            for (dg, id) in retry.iter().zip([0, 64]) {
                assert_eq!(
                    delivered(b.on_udp_datagram(&dg.bytes, 123)),
                    [adaptive_packet(id, 1_000)]
                );
            }
        }
    }
}

#[test]
fn hybrid_adaptive_default_recovers_queued_startup_only_with_fresh_credit() {
    for pipeline in [false, true] {
        let (mut a, mut b) = pair_offers(FecCodec::Hybrid, FecCodec::Hybrid);
        a.transport.clear_fec_repair_floor();
        a.rtt.reset();
        a.earn_retx(u32::MAX, 0);
        a.transport.set_queue_standing(true);
        let send = |a: &mut DataPlane, id, t| {
            let p = adaptive_packet(id, 1_000);
            if pipeline {
                a.prepare_outbound_item(&p, 0, t).unwrap();
            } else {
                let _ = a.on_tun_packet(&p, t);
            }
        };
        let first = a.session.send_counter();
        for id in 0..300 {
            send(&mut a, id, 100 + u64::from(id / 20));
        }
        assert_eq!(a.retx_budget, a.retx_reserved);
        assert!(!a.transport.fast_sliding_default());
        // The first feedback clears the queue. Neither the initial
        // tokens nor the fast part of the queued burst earned credit.
        let gaps = vec![first, first + 250];
        assert!(request_gap(&mut a, &mut b, first + 299, gaps.clone(), 124).is_empty());
        assert!(!a.rtt.queue_standing());
        assert!(!a.transport.can_slide_retry(1, 124));
        for id in 300..316 {
            send(&mut a, id, 125);
        }
        let reserved = a.retx_reserved;
        assert_eq!(reserved, RETX_BUDGET_MAX - 16 * RETX_EARN_PER_SYMBOL);
        let retry = request_gap(&mut a, &mut b, first + 315, gaps, 135);
        assert_eq!(retry.len(), 2);
        assert_eq!(a.retx_reserved, reserved);
        assert!(!a.transport.can_slide_retry(1, 135));
        for (dg, id) in retry.iter().zip([0, 250]) {
            assert_eq!(
                delivered(b.on_udp_datagram(&dg.bytes, 136)),
                [adaptive_packet(id, 1_000)]
            );
        }
    }
}

#[test]
fn hybrid_adaptive_default_low_rate_never_spends_startup_history() {
    let (mut a, mut b) = pair_offers(FecCodec::Hybrid, FecCodec::Hybrid);
    a.transport.clear_fec_repair_floor();
    a.rtt.reset();
    let initial = a.retx.len();
    let first = a.session.send_counter();
    for id in 0..50 {
        assert_eq!(a.on_tun_packet(&adaptive_packet(id, 300), 100).len(), 1);
    }
    assert_eq!(a.retx.len(), initial + 50);
    assert!(request_gap(&mut a, &mut b, first + 49, vec![first], 110).is_empty());
    assert!(!a.retx.was_retransmitted(first));
    let _ = a.tick(201);
    assert_eq!(a.retx.len(), initial);
    // Neither refilling the bucket nor an idle tick restarts retention.
    let _ = a.on_tun_packet(&adaptive_packet(50, 300), 202);
    assert!(!a.transport.retain_sliding_default());
}

#[test]
fn hybrid_adaptive_default_keeps_syn_copies_on_the_right_worker_packet() {
    let mut syn = packet(0, 40);
    syn[9] = 6;
    syn[24..].fill(0);
    syn[32] = 5 << 4;
    syn[33] = 0x02;
    let udp = adaptive_packet(50, 300);
    for batch in [[(&syn, 3), (&udp, 1)], [(&udp, 1), (&syn, 3)]] {
        let (mut a, b) = pair_offers(FecCodec::Hybrid, FecCodec::Hybrid);
        a.transport.clear_fec_repair_floor();
        // The next eligible Default packet starts the fast sliding plan.
        for id in 0..50 {
            let _ = a.on_tun_packet(&adaptive_packet(id, 300), 100);
        }
        a.set_crypto_workers(1);
        // Both packets must be classified before either is framed, even
        // when the worker finishes sealing the first one immediately.
        a.outbound_pool.as_mut().unwrap().hold_completions = true;
        let mut out = Vec::new();
        let expected = batch.map(|(inner, count)| {
            let counter = a.session.send_counter();
            a.on_tun_into(inner, 100, &mut out);
            (counter, count)
        });
        let pool = a.outbound_pool.as_mut().unwrap();
        assert_eq!(pool.in_flight(), 2);
        pool.hold_completions = false;
        a.finish_tun(100, &mut out);

        let counters: Vec<_> = out
            .iter()
            .map(|dg| split_wire_counter(repair_parts(&b, dg).1).0)
            .collect();
        for (counter, count) in expected {
            assert_eq!(counters.iter().filter(|&&c| c == counter).count(), count);
            // Only UDP can borrow the fast Default retry history.
            assert_eq!(a.retx.get(counter, 100).is_some(), count == 1);
        }
    }
}

#[test]
fn hybrid_requires_both_rlc_and_a_steerable_peer() {
    for (rlc, shards) in [(true, 1), (false, 1), (true, 4), (false, 4)] {
        for pipeline in [false, true] {
            let (mut a, _) = pair_offers(FecCodec::Hybrid, FecCodec::Hybrid);
            a.transport.clear_fec_repair_floor();
            a.caps.rlc = rlc;
            a.caps.shards = Some(shards);
            assert_eq!(a.rlnc_send_ok(100), shards == 1);
            let send = |a: &mut DataPlane, id| {
                let packet = adaptive_packet(id, 300);
                if pipeline {
                    a.prepare_outbound_item(&packet, 0, 100).unwrap();
                } else {
                    let _ = a.on_tun_packet(&packet, 100);
                }
            };
            for id in 0..64 {
                send(&mut a, id);
            }
            assert_eq!(a.transport.fast_sliding_default(), rlc && shards == 1);
            assert_eq!(a.transport.retain_sliding_default(), rlc && shards == 1);
            // Clean traffic can warm retry history without owing a copy.
            assert_eq!(a.rlnc_tx.len(), 0);

            // A fixed floor always schedules a copy. Without RLC the peer
            // can still use RLNC, but an unsteered peer needs an RS copy.
            a.transport.set_fec_repair_ratio(1.0);
            let counter = a.session.send_counter();
            send(&mut a, 64);
            assert!(a.copy_line.is_pending(counter));
            assert_eq!(a.rlnc_tx.get(counter).is_some(), shards == 1);
        }
    }
}

#[test]
fn hybrid_worker_rechecks_steering_before_planning_a_copy() {
    let (mut a, mut b) = test_dataplane_pair(TunnelMode::L3Tun, false);
    a.set_shard(0, 2);
    a.fec_offer = FecCodec::Hybrid;
    a.caps.codec = FecCodec::Hybrid;
    a.transport.set_fec_codec(FecCodec::Hybrid);
    a.caps.rlc = true;
    a.peer_shards = Some((2, 100));
    let expiry = 100 + PEER_SHARDS_TTL_MS;
    assert!(a.rlnc_send_ok(expiry - 1));
    assert!(!a.rlnc_send_ok(expiry));

    // Leave no spare slot for sliding history. A scheduled copy must
    // have ordinary storage if the source ring cannot keep the packet.
    a.retx = RetxBuffer::new(1, RETX_BUFFER_TTL_MS);
    let mut bulk = adaptive_packet(0, 300);
    bulk[1] = 8 << 2;
    a.on_tun_packet(&bulk, expiry - 1);
    assert!(a.retx.has_arq_history());
    a.transport
        .observe_loss_at(FlowClass::Default, 0.5, expiry - 1);

    a.set_crypto_workers(1);
    a.outbound_pool.as_mut().unwrap().hold_completions = true;
    let packet = adaptive_packet(1, 300);
    let counter = a.session.send_counter();
    let mut out = Vec::new();
    a.on_tun_into(&packet, expiry - 1, &mut out);
    assert!(out.is_empty());
    a.outbound_pool.as_mut().unwrap().hold_completions = false;
    a.finish_tun(expiry, &mut out);
    assert_eq!(out.len(), 1);
    assert!(a.copy_line.is_pending(counter));
    assert!(a.rlnc_tx.get(counter).is_none());
    assert!(!a.transport.retain_sliding_default());

    let mut copies = Vec::new();
    a.take_copies(expiry + ONE_COPY, &mut copies);
    assert_eq!(copies.len(), 1);
    assert_eq!(copies[0].fate, out[0].fate);
    let recovered = delivered(b.on_udp_datagram(&copies[0].bytes, expiry + ONE_COPY));
    assert_eq!(recovered, [packet]);
}

#[test]
fn hybrid_adaptive_default_credits_worker_completions_once() {
    let (mut a, _) = pair_offers(FecCodec::Hybrid, FecCodec::Hybrid);
    a.transport.clear_fec_repair_floor();
    a.set_crypto_workers(1);
    let budget = a.retx_budget;
    let reserve = a.retx_reserved;
    let first = a.session.send_counter();
    let mut out = Vec::new();
    for id in 1..=128 {
        a.on_tun_into(&adaptive_packet(id, 300), 100, &mut out);
        // At the end of a burst, completions may be drained after
        // on_tun_into returns. Their credit belongs to this burst.
        a.finish_tun(100, &mut out);
        // Warm retry history alone must not populate the coding window.
        assert!(a.rlnc_tx.get(first + u64::from(id - 1)).is_none());
    }
    assert_eq!(out.len(), 128);
    assert_eq!(a.retx_budget, budget + 128 * RETX_EARN_PER_SYMBOL);
    assert_eq!(a.retx_reserved, reserve + 50 * RETX_EARN_PER_SYMBOL);
    a.finish_tun(101, &mut out);
    assert_eq!(a.retx_budget, budget + 128 * RETX_EARN_PER_SYMBOL);
    // A source without its own repair still belongs to the active
    // window once loss is observed. Worker completions must keep it.
    a.transport.observe_loss_at(FlowClass::Default, 0.01, 102);
    let counter = a.session.send_counter();
    let before = out.len();
    a.on_tun_into(&adaptive_packet(129, 300), 102, &mut out);
    a.finish_tun(102, &mut out);
    assert_eq!(out.len(), before + 1);
    assert!(a.transport.default_sliding_source());
    assert!(a.rlnc_tx.get(counter).is_some());
    // A floor disables adaptive sliding, but its scheduled copy still
    // needs the original in the coding window.
    a.transport.set_fec_repair_ratio(1.0);
    let copied = a.session.send_counter();
    a.on_tun_into(&adaptive_packet(130, 300), 103, &mut out);
    a.finish_tun(103, &mut out);
    assert!(!a.transport.default_sliding_source());
    assert!(a.rlnc_tx.get(copied).is_some());
}

#[test]
fn hybrid_adaptive_default_reserve_survives_saturation() {
    let (mut a, _) = pair_offers(FecCodec::Hybrid, FecCodec::Hybrid);
    let ordinary = a.retx_reserved;
    a.earn_retx(u32::MAX, u32::MAX);
    assert_eq!(a.retx_budget, RETX_BUDGET_MAX);
    assert_eq!(a.retx_reserved, ordinary);
    a.earn_retx(20, 10);
    assert_eq!(a.retx_reserved, ordinary + 10 * RETX_EARN_PER_SYMBOL);
    a.earn_retx(u32::MAX, 0);
    assert_eq!(a.retx_reserved, RETX_BUDGET_MAX);
    a.retx.put(777, vec![1], FlowClass::Bulk, 1, 100);
    a.earn_retx(200, 200);
    assert_eq!(a.retx_budget, RETX_BUDGET_MAX);
    assert_eq!(a.retx_reserved, RETX_BUDGET_MAX);

    let deadline = 100 + RETX_BUFFER_TTL_MS;
    a.retx.put(778, vec![2], FlowClass::Realtime, 1, deadline);
    a.earn_retx(200, 200);
    assert_eq!(a.retx_reserved, RETX_BUDGET_MAX);
    a.retx
        .put_sliding_default(779, vec![3], 1, deadline + 1, false);
    assert!(!a.retx.is_empty());
    a.earn_retx(200, 200);
    assert_eq!(
        a.retx_reserved,
        RETX_BUDGET_MAX - 200 * RETX_EARN_PER_SYMBOL
    );
    a.earn_retx(u32::MAX, u32::MAX);
    assert_eq!(a.retx_budget, RETX_BUDGET_MAX);
    assert_eq!(a.retx_reserved, RETX_BUDGET_MAX - RETX_BUDGET_START);
}

#[test]
fn hybrid_adaptive_default_only_replaces_overflowing_credit() {
    let (mut a, _) = pair_offers(FecCodec::Hybrid, FecCodec::Hybrid);
    a.retx_budget = RETX_BUDGET_MAX - 15;
    a.retx_reserved = a.retx_budget;
    // Two ordinary and eight fast sends earn 4 + 16 units. Eleven of
    // the fast units fit directly, so just five displace stale credit.
    a.earn_retx(10, 8);
    assert_eq!(a.retx_budget, RETX_BUDGET_MAX);
    assert_eq!(a.retx_reserved, RETX_BUDGET_MAX - 16);
    a.earn_retx(3, 0);
    assert_eq!(a.retx_reserved, RETX_BUDGET_MAX - 10);
}

#[test]
fn hybrid_adaptive_default_recycles_rejected_buffers_up_to_the_pool_limit() {
    for pipeline in [false, true] {
        let (mut a, _) = pair_offers(FecCodec::Hybrid, FecCodec::Hybrid);
        a.transport.clear_fec_repair_floor();
        a.rtt.reset();
        a.retx = RetxBuffer::new(1, RETX_BUFFER_TTL_MS);
        let bulk_counter = a.session.send_counter();
        let mut bulk = adaptive_packet(0, 300);
        bulk[1] = 8 << 2;
        a.on_tun_packet(&bulk, 100);

        // A Default packet cannot evict the sole Bulk entry. Framing pops
        // one buffer first, so 512 and 513 leave 511 and 512 at recycle time.
        let p = adaptive_packet(1, 300);
        for (before, after) in [(0, 1), (512, 512), (513, 512)] {
            a.retx_buf_pool = vec![Vec::new(); before];
            let counter = a.session.send_counter();
            if pipeline {
                a.prepare_outbound_item(&p, 0, 100).unwrap();
            } else {
                assert_eq!(a.on_tun_packet(&p, 100).len(), 1);
            }
            assert!(a.retx.get(counter, 100).is_none());
            assert_eq!(a.retx.get(bulk_counter, 100).unwrap().1, FlowClass::Bulk);
            assert_eq!(a.retx_buf_pool.len(), after);
            let last = a.retx_buf_pool.last().unwrap();
            assert!(last.is_empty());
            assert_eq!(last.capacity() >= p.len(), before <= 512);
        }
    }
}

#[test]
fn hybrid_adaptive_default_last_copy_survives_a_full_bulk_history() {
    for pipeline in [false, true] {
        let (mut a, mut b) = pair_offers(FecCodec::Hybrid, FecCodec::Hybrid);
        a.transport.clear_fec_repair_floor();
        a.retx = RetxBuffer::new(1, RETX_BUFFER_TTL_MS);
        let bulk_counter = a.session.send_counter();
        let mut bulk = adaptive_packet(0, 300);
        bulk[1] = 8 << 2;
        a.on_tun_packet(&bulk, 100);
        assert_eq!(a.retx.get(bulk_counter, 100).unwrap().1, FlowClass::Bulk);

        // Exhaust the ordinary token bucket on a clean path. At the maximum
        // adaptive rate (5/16), the fourth equal-length source owes a copy.
        for id in 1..=50 {
            a.on_tun_packet(&adaptive_packet(id, 300), 100);
        }
        a.transport.observe_loss(FlowClass::Default, 0.5);
        let mut last_oid = 0;
        for id in 51..=54 {
            let packet = adaptive_packet(id, 300);
            last_oid = if pipeline {
                a.prepare_outbound_item(&packet, 0, 100).unwrap().object_id
            } else {
                a.on_tun_packet(&packet, 100)[0].fate
            };
        }
        let last = a.session.send_counter() - 1;
        assert!(a.copy_line.is_pending(last));
        assert!(a.retx.get(last, 100).is_none());
        let reserved = a.retx_reserved;
        let built = a.transport.total_symbols_tx();

        // No following source. The scheduled repair must be the same
        // object's RS copy, even when the ring holds deferred plaintext.
        let mut copies = Vec::new();
        a.take_copies(100 + ONE_COPY, &mut copies);
        assert_eq!(copies.len(), 1);
        assert_eq!(copies[0].fate, last_oid);
        assert_eq!(a.transport.total_symbols_tx(), built + 1);
        assert_eq!(a.retx_reserved, reserved);
        assert_eq!(a.retx.len(), 1);
        assert_eq!(a.retx.get(bulk_counter, 104).unwrap().1, FlowClass::Bulk);
        assert_eq!(
            delivered(b.on_udp_datagram(&copies[0].bytes, 104)),
            [adaptive_packet(54, 300)]
        );
        assert!(delivered(b.on_udp_datagram(&copies[0].bytes, 105)).is_empty());
        assert!(a.sealed_for_resend(last, 105).is_none());
    }
}
