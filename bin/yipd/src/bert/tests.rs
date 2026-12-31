//! The BERT negotiation between two in-process managers (#557).

use super::*;
use std::time::{Duration, Instant};
use yip_proto::bert::{BertPattern, BertTransport};

const A: [u8; 32] = [0xaa; 32];
const B: [u8; 32] = [0xbb; 32];

fn ep() -> SocketAddr {
    "127.0.0.1:51820".parse().unwrap()
}

fn params(rate_kbps: u32, duration_ms: u64) -> BertParams {
    BertParams {
        pattern: BertPattern::Prbs23,
        transport: BertTransport::ZeroChecksum,
        rate_kbps,
        duration_ms,
        payload_len: 600,
    }
}

fn allowing(max_rate_kbps: u32, max_duration_secs: u32) -> Bert {
    let mut b = Bert::default();
    b.set_policy(
        BertPolicy {
            allow: true,
            max_rate_kbps,
            max_duration_secs,
        },
        0,
    );
    b
}

/// Whether test sockets open here (Linux); the tests that need them skip
/// elsewhere.
fn sockets_work() -> bool {
    match run::open_socket(ep().ip(), None, BertTransport::ZeroChecksum) {
        Ok(_) => true,
        Err(e) => {
            eprintln!("SKIP: {e}");
            false
        }
    }
}

/// Deliver each side's outbox to the other, `direct` as each sees the
/// other's session.
fn pump(a: &mut Bert, b: &mut Bert, now_ms: u64, direct: Option<SocketAddr>) -> Vec<BertMsg> {
    let mut seen = Vec::new();
    for (to, m) in a.take_outbox() {
        assert_eq!(to, B);
        seen.push(m.clone());
        b.on_msg(A, direct, m, now_ms);
    }
    for (to, m) in b.take_outbox() {
        assert_eq!(to, A);
        seen.push(m.clone());
        a.on_msg(B, direct, m, now_ms);
    }
    seen
}

fn run_until(
    a: &mut Bert,
    b: &mut Bert,
    limit: Duration,
    done: impl Fn(&Bert) -> bool,
) -> Vec<BertMsg> {
    let t0 = Instant::now();
    let mut all = Vec::new();
    while t0.elapsed() < limit {
        let now = t0.elapsed().as_millis() as u64;
        a.tick(now, |_| Some(ep()));
        b.tick(now, |_| Some(ep()));
        all.extend(pump(a, b, now, Some(ep())));
        if done(a) {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    all
}

fn phase(a: &Bert) -> BertPhase {
    a.status(None).unwrap().phase
}

#[cfg(target_os = "linux")]
#[test]
fn a_peer_refuses_by_default() {
    let mut a = allowing(10_000, 60);
    let mut b = Bert::default();
    a.start(B, ep(), params(1000, 1000), 0).unwrap();
    pump(&mut a, &mut b, 0, Some(ep()));
    let st = a.status(None).unwrap();
    assert_eq!(st.phase, BertPhase::Failed);
    assert!(st.error.unwrap().contains("bert_allow"));
    assert!(b.incoming.is_none(), "nothing is bound on a refusing peer");
}

#[cfg(target_os = "linux")]
#[test]
fn a_relayed_peer_is_refused() {
    let mut a = allowing(10_000, 60);
    let mut b = allowing(10_000, 60);
    a.start(B, ep(), params(1000, 1000), 0).unwrap();
    pump(&mut a, &mut b, 0, None);
    let st = a.status(None).unwrap();
    assert_eq!(st.phase, BertPhase::Failed);
    assert!(st.error.unwrap().contains("relay"));
}

#[test]
fn limits_clamp_rate_duration_and_packet_count() {
    let pol = BertPolicy {
        allow: true,
        max_rate_kbps: 500,
        max_duration_secs: 2,
    };
    let p = pol.clamp(params(9_999_999, 999_999_999)).unwrap();
    assert_eq!((p.rate_kbps, p.duration_ms), (500, 2000));
    // The node's limits never exceed the hard ceilings.
    let pol = BertPolicy {
        allow: true,
        max_rate_kbps: u32::MAX,
        max_duration_secs: u32::MAX,
    };
    let p = pol.clamp(params(u32::MAX, u64::MAX)).unwrap();
    assert_eq!(p.rate_kbps, RATE_CEILING_KBPS);
    assert!(stats::packets_total(&p) <= MAX_TEST_PACKETS);
    assert!(p.duration_ms <= u64::from(DURATION_CEILING_SECS) * 1000);
    // Sizes outside the packet limits and zero rates are refused.
    let mut bad = params(1000, 1000);
    bad.payload_len = 10;
    assert!(pol.clamp(bad).is_err());
    bad.payload_len = 9000;
    assert!(pol.clamp(bad).is_err());
    assert!(pol.clamp(params(0, 1000)).is_err());
    // Below one packet a second (600 bytes at 4 kbit/s) is refused, not
    // rounded up past the rate.
    let e = pol.clamp(params(4, 1000)).unwrap_err();
    assert!(e.contains("at least 5 kbit/s"), "{e}");
    assert!(pol.clamp(params(5, 1000)).is_ok());
}

/// An old yipd drops the unknown inner type: the request goes three
/// times, then the test fails with a clear reason.
#[cfg(target_os = "linux")]
#[test]
fn a_silent_peer_gets_three_requests_then_a_clear_failure() {
    let mut a = allowing(10_000, 60);
    a.start(B, ep(), params(1000, 1000), 0).unwrap();
    let mut requests = a.take_outbox().len();
    for now in (0..=5000).step_by(100) {
        a.tick(now, |_| Some(ep()));
        requests += a.take_outbox().len();
    }
    assert_eq!(requests, 3);
    let st = a.status(None).unwrap();
    assert_eq!(st.phase, BertPhase::Failed);
    assert!(st.error.unwrap().contains("did not answer"));
}

#[test]
fn only_one_test_at_a_time_in_each_role() {
    if !sockets_work() {
        return;
    }
    let mut a = allowing(10_000, 60);
    let mut b = allowing(10_000, 60);
    a.start(B, ep(), params(1000, 5000), 0).unwrap();
    assert!(a.start(B, ep(), params(1000, 5000), 0).is_err());
    pump(&mut a, &mut b, 0, Some(ep()));
    assert!(b.incoming.is_some());
    // A second initiator while B is receiving is refused.
    let mut c = allowing(10_000, 60);
    c.start(B, ep(), params(1000, 1000), 0).unwrap();
    for (_, m) in c.take_outbox() {
        b.on_msg(A, Some(ep()), m, 0);
    }
    let refused = b
        .take_outbox()
        .into_iter()
        .any(|(_, m)| matches!(m, BertMsg::Refuse { reason, .. } if reason.contains("already")));
    assert!(refused);
    // And a repeated request for the running test gets the same Accept.
    let id = u64::from_str_radix(&a.status(None).unwrap().id, 16).unwrap();
    b.on_msg(
        A,
        Some(ep()),
        BertMsg::Request {
            id,
            params: params(1000, 5000),
        },
        10,
    );
    let port = b.incoming.as_ref().unwrap().port;
    assert!(matches!(
        b.take_outbox().as_slice(),
        [(_, BertMsg::Accept { port: p, .. })] if *p == port
    ));
    b.abort_incoming("test over", 0, false);
}

#[test]
fn an_accept_that_raises_the_parameters_is_rejected() {
    if !sockets_work() {
        return;
    }
    let mut a = allowing(10_000, 60);
    a.start(B, ep(), params(1000, 1000), 0).unwrap();
    let id = u64::from_str_radix(&a.status(None).unwrap().id, 16).unwrap();
    a.take_outbox();
    a.on_msg(
        B,
        Some(ep()),
        BertMsg::Accept {
            id,
            port: 9,
            params: params(5000, 1000),
        },
        1,
    );
    let st = a.status(None).unwrap();
    assert_eq!(st.phase, BertPhase::Failed);
    // A message from another peer about this test is ignored.
    let mut a = allowing(10_000, 60);
    a.start(B, ep(), params(1000, 1000), 0).unwrap();
    let id = u64::from_str_radix(&a.status(None).unwrap().id, 16).unwrap();
    a.on_msg(
        A,
        Some(ep()),
        BertMsg::Refuse {
            id,
            reason: "x".into(),
        },
        1,
    );
    assert_eq!(phase(&a), BertPhase::Negotiating);
}

/// A probe confirmation must echo our own nonce, or nothing starts.
#[test]
fn a_probe_confirmation_with_a_nonce_we_did_not_send_starts_nothing() {
    if !sockets_work() {
        return;
    }
    // A peer that claims to have seen a probe it never received (its
    // session address is someone else's) must not get the stream started.
    let mut a = allowing(10_000, 60);
    a.start(B, ep(), params(1000, 1000), 0).unwrap();
    let id = u64::from_str_radix(&a.status(None).unwrap().id, 16).unwrap();
    a.take_outbox();
    a.on_msg(
        B,
        Some(ep()),
        BertMsg::Accept {
            id,
            port: 9,
            params: params(1000, 1000),
        },
        1,
    );
    let base = a.outgoing[0].nonce_base;
    for nonce in [
        0,
        1,
        base.wrapping_sub(1),
        base.wrapping_add(run::MAX_PROBES),
    ] {
        if nonce.wrapping_sub(base) < run::MAX_PROBES {
            continue; // 0 or 1 hit the window: chance 2^-60
        }
        a.on_msg(B, Some(ep()), BertMsg::ProbeSeen { id, nonce }, 2);
        assert_eq!(phase(&a), BertPhase::Negotiating);
    }
    // One we sent does start it.
    a.on_msg(
        B,
        Some(ep()),
        BertMsg::ProbeSeen {
            id,
            nonce: base.wrapping_add(3),
        },
        3,
    );
    assert_eq!(phase(&a), BertPhase::Running);
    a.fail(0, "test over".into(), false);
}

/// The whole exchange over loopback, as two daemons run it: the
/// responder's limits apply, the stream starts after a confirmed probe,
/// and the report arrives clean.
#[test]
fn a_full_test_over_loopback_reports_a_clean_path() {
    if !sockets_work() {
        return;
    }
    let mut a = allowing(10_000, 60);
    let mut b = allowing(2_000, 1);
    a.start(B, ep(), params(4_000, 3_000), 0).unwrap();
    let msgs = run_until(&mut a, &mut b, Duration::from_secs(30), |a| {
        !matches!(
            phase(a),
            BertPhase::Negotiating | BertPhase::Running | BertPhase::Collecting
        )
    });
    let st = a.status(None).unwrap();
    assert_eq!(st.phase, BertPhase::Done, "{:?}", st.error);
    assert_eq!((st.params.rate_kbps, st.params.duration_ms), (2_000, 1_000));
    let r = st.report.unwrap();
    let total = stats::packets_total(&st.params);
    assert_eq!(r.packets_sent, Some(total));
    assert_eq!(
        (r.packets_received, r.packets_lost, r.bit_errors),
        (total, 0, 0)
    );
    assert!(r.ber_upper_95 > 0.0 && r.ber_upper_95 < 1e-4);
    // Order: the stream went only after a probe was confirmed.
    let first_probe = msgs
        .iter()
        .position(|m| matches!(m, BertMsg::ProbeSeen { .. }))
        .unwrap();
    let first_finish = msgs
        .iter()
        .position(|m| matches!(m, BertMsg::Finish { .. }))
        .unwrap();
    assert!(first_probe < first_finish);
    // The peer now waits out its cooldown before the next test.
    // (B's clock in `run_until` started at 0; it is now a few seconds in,
    // and a request "at 0" is well inside the cooldown.)
    a.start(B, ep(), params(1000, 1000), 0).unwrap();
    pump(&mut a, &mut b, 0, Some(ep()));
    let st = a.status(None).unwrap();
    assert!(st.error.unwrap_or_default().contains("too soon"));
}

#[test]
fn a_session_change_ends_the_test_on_both_sides() {
    if !sockets_work() {
        return;
    }
    let mut a = allowing(10_000, 60);
    let mut b = allowing(10_000, 60);
    a.start(B, ep(), params(1000, 30_000), 0).unwrap();
    pump(&mut a, &mut b, 0, Some(ep()));
    assert!(b.incoming.is_some());
    let roamed: SocketAddr = "127.0.0.1:9999".parse().unwrap();
    a.tick(10, |_| Some(roamed));
    assert_eq!(phase(&a), BertPhase::Failed);
    // The abort reaches B, which stops receiving.
    pump(&mut a, &mut b, 10, Some(ep()));
    assert!(b.incoming.is_none());
    // And a receiver whose session drops stops by itself.
    let mut a = allowing(10_000, 60);
    let mut b = allowing(10_000, 60);
    a.start(B, ep(), params(1000, 30_000), 0).unwrap();
    pump(&mut a, &mut b, 0, Some(ep()));
    b.tick(10, |_| None);
    assert!(b.incoming.is_none());
}

/// A report with every field at its widest, and the most NIC entries, stays
/// under the message limit (a sealed frame past the link MTU is sent with
/// `df_clear` and fragmented, as large gossip records are).
#[test]
fn a_full_report_fits_a_control_frame() {
    let p = params(RATE_CEILING_KBPS, 3_600_000);
    let report = BertReport {
        params: p,
        packets_sent: Some(u64::MAX),
        packets_received: u64::MAX,
        packets_lost: u64::MAX,
        packets_errored: u64::MAX,
        packets_header_errored: u64::MAX,
        packets_duplicate: u64::MAX,
        packets_reordered: u64::MAX,
        bits_tested: u64::MAX,
        bit_errors: u64::MAX,
        ber: 1.234_567_890_123e-300,
        ber_lower_95: 1.234_567_890_123e-300,
        ber_upper_95: 1.234_567_890_123e-300,
        errors_per_packet: yip_proto::bert::BertErrorHistogram {
            one: u64::MAX,
            two_to_seven: u64::MAX,
            eight_to_63: u64::MAX,
            sixty_four_plus: u64::MAX,
        },
        seconds: u64::MAX,
        errored_seconds: u64::MAX,
        severely_errored_seconds: u64::MAX,
        bursts: u64::MAX,
        max_burst_bits: u64::MAX,
        nic: (0..8)
            .map(|i| yip_proto::bert::BertNicDelta {
                iface: format!("enp{i}s0f0np0abcd"),
                rx_crc_errors: u64::MAX,
                rx_frame_errors: u64::MAX,
            })
            .collect(),
        nic_counters_read: true,
        sender_elapsed_ms: Some(u64::MAX),
        packets_send_errors: Some(u64::MAX),
    };
    let m = BertMsg::Report {
        id: u64::MAX,
        report: Box::new(report),
    };
    let len = m.encode().len();
    assert!(len < msg::MAX_MSG_LEN, "{len} bytes");
    // serde_json reads long floats back to within an ulp, not exactly.
    let Some(BertMsg::Report {
        report: mut got, ..
    }) = BertMsg::decode(&m.encode())
    else {
        panic!("the report did not decode");
    };
    let BertMsg::Report { report: want, .. } = &m else {
        unreachable!()
    };
    for (g, w) in [
        (&mut got.ber, want.ber),
        (&mut got.ber_lower_95, want.ber_lower_95),
        (&mut got.ber_upper_95, want.ber_upper_95),
    ] {
        assert!(((*g - w) / w).abs() < 1e-12, "{g} vs {w}");
        *g = w;
    }
    assert_eq!(&got, want);
}

#[test]
fn either_end_can_stop_a_test() {
    if !sockets_work() {
        return;
    }
    // The receiver stops it: the sender hears and fails with the reason.
    let mut a = allowing(10_000, 60);
    let mut b = allowing(10_000, 60);
    assert!(b.stop(None, 0).is_err(), "nothing to stop yet");
    a.start(B, ep(), params(1000, 30_000), 0).unwrap();
    pump(&mut a, &mut b, 0, Some(ep()));
    assert!(b.incoming.is_some());
    assert!(b.stop(None, 1).unwrap().contains("receiving"));
    assert!(b.incoming.is_none());
    pump(&mut a, &mut b, 1, Some(ep()));
    let st = a.status(None).unwrap();
    assert_eq!(st.phase, BertPhase::Failed);
    assert!(st.error.unwrap().contains("stopped"));
    // The sender stops it, by id: the receiver lets go of its slot.
    let mut a = allowing(10_000, 60);
    let mut b = allowing(10_000, 60);
    let id = a.start(B, ep(), params(1000, 30_000), 0).unwrap().id;
    pump(&mut a, &mut b, 0, Some(ep()));
    assert!(a.stop(Some("0123"), 1).is_err(), "not this test");
    assert!(a.stop(Some("zz"), 1).is_err());
    assert!(a.stop(Some(&id), 1).unwrap().contains("sending"));
    assert_eq!(phase(&a), BertPhase::Failed);
    pump(&mut a, &mut b, 1, Some(ep()));
    assert!(b.incoming.is_none());
}

#[test]
fn turning_bert_allow_off_stops_a_test_being_received() {
    if !sockets_work() {
        return;
    }
    let mut a = allowing(10_000, 60);
    let mut b = allowing(10_000, 60);
    a.start(B, ep(), params(1000, 30_000), 0).unwrap();
    pump(&mut a, &mut b, 0, Some(ep()));
    // Other limits leave the running test alone ...
    b.set_policy(
        BertPolicy {
            allow: true,
            max_rate_kbps: 1,
            max_duration_secs: 1,
        },
        1,
    );
    assert!(b.incoming.is_some());
    // ... but bert_allow off stops it.
    b.set_policy(BertPolicy::default(), 2);
    assert!(b.incoming.is_none());
    pump(&mut a, &mut b, 2, Some(ep()));
    assert!(a
        .status(None)
        .unwrap()
        .error
        .unwrap()
        .contains("bert_allow"));
}

#[test]
fn replies_to_one_peer_are_capped() {
    if !sockets_work() {
        return;
    }
    // Repeated requests for an accepted test: at most MAX_REPLIES answers.
    let mut a = allowing(10_000, 60);
    let mut b = allowing(10_000, 60);
    let st = a.start(B, ep(), params(1000, 30_000), 0).unwrap();
    let id = u64::from_str_radix(&st.id, 16).unwrap();
    pump(&mut a, &mut b, 0, Some(ep()));
    for _ in 0..200 {
        b.on_msg(
            A,
            Some(ep()),
            BertMsg::Request {
                id,
                params: params(1000, 30_000),
            },
            1,
        );
    }
    assert!(b.take_outbox().len() < MAX_REPLIES as usize);
    b.abort_incoming("test over", 1, false);
    // Refusals: one per REFUSE_EVERY_MS per peer.
    let mut c = Bert::default();
    for _ in 0..50 {
        c.on_msg(
            A,
            Some(ep()),
            BertMsg::Request {
                id: 9,
                params: params(1000, 1000),
            },
            0,
        );
    }
    assert_eq!(c.take_outbox().len(), 1);
    c.on_msg(
        A,
        Some(ep()),
        BertMsg::Request {
            id: 9,
            params: params(1000, 1000),
        },
        REFUSE_EVERY_MS,
    );
    assert_eq!(c.take_outbox().len(), 1);
}

#[test]
fn a_peers_report_is_checked_and_its_ber_recomputed() {
    let p = params(800, 1000);
    let mut t = stats::Tally::new(p);
    let (bits, _) = run::tested_bits(&p);
    t.packet(
        0,
        bits,
        prbs::BitErrors {
            errors: 2,
            bursts: 1,
            max_burst: 2,
        },
    );
    t.packet(1, bits, Default::default());
    let good = t.report(Some(2), Vec::new());
    // A made-up BER is replaced by the one the counts give.
    let mut r = good.clone();
    r.ber = 0.5;
    r.ber_upper_95 = 0.0;
    r.nic = vec![yip_proto::bert::BertNicDelta {
        iface: "eth0\u{1b}[2J-and-a-very-long-name".into(),
        rx_crc_errors: 1,
        rx_frame_errors: 0,
    }];
    let checked = check_report(&p, 2, r).unwrap();
    assert_eq!(
        (checked.ber, checked.ber_upper_95),
        (good.ber, good.ber_upper_95)
    );
    assert_eq!(checked.nic[0].iface, "eth0?[2J-and-a-v");
    // Counts that cannot be true are refused.
    let bad = |f: &dyn Fn(&mut BertReport)| {
        let mut r = good.clone();
        f(&mut r);
        check_report(&p, 2, r).is_err()
    };
    assert!(bad(&|r| r.bits_tested += 1));
    assert!(bad(&|r| r.bit_errors = r.bits_tested + 1));
    assert!(bad(&|r| r.packets_errored += 1));
    assert!(bad(&|r| r.packets_received = u64::MAX));
    assert!(bad(&|r| r.errored_seconds = r.seconds + 1));
    assert!(bad(&|r| r.params.rate_kbps += 1));
    assert!(bad(&|r| r.errors_per_packet.one += 1));
    // More received than this node sent cannot be.
    assert!(check_report(&p, 1, good.clone()).is_err());
    // The sent count is ours and the loss follows from it, whatever the
    // peer claims (here: 1000 sent, none lost).
    let mut r = good.clone();
    r.packets_sent = Some(1000);
    r.packets_lost = 0;
    let checked = check_report(&p, 5, r).unwrap();
    assert_eq!((checked.packets_sent, checked.packets_lost), (Some(5), 3));
}

/// A test this node is sending, streaming since `now_ms` (no threads).
fn streaming(b: &mut Bert, now_ms: u64) -> u64 {
    let id = 7;
    b.outgoing.push(Outgoing {
        id,
        peer: B,
        endpoint: ep(),
        phase: BertPhase::Running,
        params: params(1000, 60_000),
        since_ms: now_ms,
        tries: 1,
        sender: None,
        nonce_base: 0,
        sent: 0,
        end: None,
        last_progress_ms: now_ms,
        received: 0,
        stale_notes: 0,
        abort_replies: 0,
        error: None,
        report: None,
    });
    id
}

#[test]
fn progress_notes_that_show_nothing_arriving_end_the_test() {
    let mut a = Bert::default();
    let id = streaming(&mut a, 0);
    let note = |a: &mut Bert, now: u64, received: u64| {
        a.on_msg(B, Some(ep()), BertMsg::Progress { id, received }, now);
        a.tick(now, |_| Some(ep()));
    };
    // Growth, then gaps (lost notes) do not count; only notes without
    // growth do.
    note(&mut a, 1_000, 10);
    for k in 0..NO_RX_NOTES - 1 {
        note(&mut a, 2_000 + 3_000 * u64::from(k), 10);
    }
    assert_eq!(phase(&a), BertPhase::Running);
    note(&mut a, 14_000, 11);
    for k in 0..NO_RX_NOTES - 1 {
        note(&mut a, 15_000 + u64::from(k) * 1_000, 11);
    }
    assert_eq!(phase(&a), BertPhase::Running);
    note(&mut a, 19_000, 11);
    let st = a.status(None).unwrap();
    assert_eq!(st.phase, BertPhase::Failed);
    assert!(st.error.unwrap().contains("received none"));
    assert!(matches!(
        a.take_outbox().as_slice(),
        [(_, BertMsg::Abort { .. })]
    ));
    // A note for the stopped test gets the Abort again (it was lost).
    a.on_msg(
        B,
        Some(ep()),
        BertMsg::Progress { id, received: 11 },
        20_000,
    );
    assert!(matches!(
        a.take_outbox().as_slice(),
        [(_, BertMsg::Abort { .. })]
    ));
}

#[test]
fn missing_progress_notes_end_the_test_only_after_a_long_silence() {
    let mut a = Bert::default();
    let id = streaming(&mut a, 0);
    // Heavy loss of notes: one in every few gets through, and the test runs.
    for k in 1..=10u64 {
        let now = k * 4_000;
        a.on_msg(B, Some(ep()), BertMsg::Progress { id, received: k }, now);
        a.tick(now + 3_999, |_| Some(ep()));
    }
    assert_eq!(phase(&a), BertPhase::Running);
    a.tick(40_000 + PROGRESS_TIMEOUT_MS - 1, |_| Some(ep()));
    assert_eq!(phase(&a), BertPhase::Running);
    a.tick(40_000 + PROGRESS_TIMEOUT_MS, |_| Some(ep()));
    let st = a.status(None).unwrap();
    assert_eq!(st.phase, BertPhase::Failed);
    assert!(st.error.unwrap().contains("no progress note"));
}

#[test]
fn test_sockets_bind_to_a_specific_listen_address() {
    if !sockets_work() {
        return;
    }
    let peer: std::net::IpAddr = "127.0.0.2".parse().unwrap();
    let listen: SocketAddr = "127.0.0.1:51820".parse().unwrap();
    let s = run::open_socket(peer, Some(listen), BertTransport::ZeroChecksum).unwrap();
    let local = s.local_addr().unwrap();
    assert_eq!(local.ip(), listen.ip());
    assert_ne!(local.port(), listen.port(), "an ephemeral port");
    // Unspecified, or the other family: the unspecified address.
    let any: SocketAddr = "0.0.0.0:51820".parse().unwrap();
    let s = run::open_socket(peer, Some(any), BertTransport::ZeroChecksum).unwrap();
    assert!(s.local_addr().unwrap().ip().is_unspecified());
    let v6: SocketAddr = "[::1]:51820".parse().unwrap();
    let s = run::open_socket(peer, Some(v6), BertTransport::ZeroChecksum).unwrap();
    assert!(s.local_addr().unwrap().ip().is_unspecified());
}

#[test]
fn peer_text_loses_control_characters_and_length() {
    assert_eq!(clean_text("busy\u{1b}]0;pwned\u{7}", 200), "busy?]0;pwned?");
    assert_eq!(
        clean_text(&"x".repeat(500), MAX_PEER_TEXT).len(),
        MAX_PEER_TEXT
    );
}

#[test]
fn bert_policy_clamp_history_status_and_progress_boundaries() {
    // hex_key returns 64 lowercase hex chars
    assert_eq!(hex_key(&B).len(), 64);

    // BertPolicy::clamp guards: rate_kbps==0, duration_ms==0, payload_len==MIN_PAYLOAD_LEN
    let pol = BertPolicy {
        allow: true,
        max_rate_kbps: 10_000,
        max_duration_secs: 60,
    };
    let mut p = params(1000, 1000);
    p.rate_kbps = 0;
    assert!(pol.clamp(p).is_err());
    let mut p = params(1000, 1000);
    p.duration_ms = 0;
    assert!(pol.clamp(p).is_err());
    let mut p = params(1000, 1000);
    p.payload_len = packet::MIN_PAYLOAD_LEN;
    assert_eq!(pol.clamp(p).unwrap().payload_len, packet::MIN_PAYLOAD_LEN);
    // Exact pps == 1.0 boundary (1 kbit/s, 125 B = 1000 bits -> 1.0 pkt/s) is accepted (< -> <=).
    let mut p = params(1, 1000);
    p.payload_len = 125;
    assert!(pol.clamp(p).is_ok());
    // Packet-count cap arithmetic (MAX_TEST_PACKETS / pps * 1000): 200_000 kbps / 100 B = 250_000 pps -> 80_000 ms.
    let big_pol = BertPolicy {
        allow: true,
        max_rate_kbps: RATE_CEILING_KBPS,
        max_duration_secs: DURATION_CEILING_SECS,
    };
    let mut p = params(RATE_CEILING_KBPS, 120_000);
    p.payload_len = 100;
    assert_eq!(big_pol.clamp(p).unwrap().duration_ms, 80_000);

    // Bert::status(Some(id)) finds exact id and returns None for unknown id
    let mut b = Bert::default();
    let id = streaming(&mut b, 100);
    assert!(b.status(Some(&hex_id(id))).is_some());
    assert!(b.status(Some("0000000000000000")).is_none());

    // Progress with equal received increments stale_notes; higher resets stale_notes
    b.on_answer(0, BertMsg::Progress { id, received: 0 }, 200);
    assert_eq!(b.outgoing[0].stale_notes, 1);
    b.on_answer(0, BertMsg::Progress { id, received: 5 }, 300);
    assert_eq!(b.outgoing[0].stale_notes, 0);
    assert_eq!(b.outgoing[0].received, 5);

    // Failed outgoing caps Abort replies at MAX_REPLIES
    b.outgoing[0].phase = BertPhase::Failed;
    b.take_outbox();
    for _ in 0..(MAX_REPLIES + 5) {
        b.on_answer(0, BertMsg::Progress { id, received: 5 }, 400);
    }
    assert_eq!(b.take_outbox().len(), MAX_REPLIES as usize);
}

#[test]
fn bert_mod_stop_history_on_msg_tick_and_events() {
    // PROBE_TIMEOUT_MS arithmetic guard (mod.rs:65)
    assert_eq!(
        PROBE_TIMEOUT_MS,
        run::PROBE_WINDOW.as_millis() as u64 + 2_000
    );

    let ep: SocketAddr = "127.0.0.1:51820".parse().unwrap();
    let other_peer = [0x99u8; 32];

    // Incoming stop & on_msg Finish/Abort/incoming_peer guards (mod.rs:341, 467, 487, 507, 509)
    let mut b = Bert::default();
    b.set_policy(
        BertPolicy {
            allow: true,
            max_rate_kbps: 10_000,
            max_duration_secs: 60,
        },
        0,
    );
    let inc_id = 0x1234_5678u64;
    let dummy_report = stats::Tally::new(params(1000, 1000)).report(Some(10), vec![]);
    b.incoming = Some(Incoming {
        id: inc_id,
        peer: B,
        endpoint: ep,
        port: 40000,
        params: params(1000, 1000),
        receiver: None,
        report: Some(dummy_report.clone()),
        done_ms: None,
        finish_sent: false,
        replies: 0,
    });

    // stop(Some(wrong_id)) fails while active
    assert!(b.stop(Some("deadbeef"), 100).is_err());
    // Finish from wrong peer or wrong id is ignored
    b.on_msg(
        other_peer,
        Some(ep),
        BertMsg::Finish {
            id: inc_id,
            sent: 10,
            elapsed_ms: Some(1000),
            send_errors: Some(0),
        },
        100,
    );
    b.on_msg(
        B,
        Some(ep),
        BertMsg::Finish {
            id: inc_id + 1,
            sent: 10,
            elapsed_ms: Some(1000),
            send_errors: Some(0),
        },
        100,
    );
    assert!(b.take_outbox().is_empty());

    // Abort from wrong peer or wrong id does not abort incoming
    b.on_msg(
        other_peer,
        Some(ep),
        BertMsg::Abort {
            id: inc_id,
            reason: "wrong peer".into(),
        },
        100,
    );
    b.on_msg(
        B,
        Some(ep),
        BertMsg::Abort {
            id: inc_id + 1,
            reason: "wrong id".into(),
        },
        100,
    );
    assert!(b.incoming.is_some());

    // incoming_peer + Event::Received matching and non-matching ids
    b.on_event(
        Event::Received {
            id: inc_id + 1,
            received: 7,
        },
        100,
    );
    assert!(b.take_outbox().is_empty());
    b.on_event(
        Event::Received {
            id: inc_id,
            received: 7,
        },
        100,
    );
    let out = b.take_outbox();
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].0, B);
    assert!(matches!(
        out[0].1,
        BertMsg::Progress {
            id,
            received: 7
        } if id == inc_id
    ));

    // Finished incoming cannot be stopped, and expires exactly at REPORT_KEEP_MS (mod.rs:341, 763)
    b.incoming.as_mut().unwrap().done_ms = Some(1_000);
    assert!(b.stop(Some(&hex_id(inc_id)), 1_100).is_err());
    b.tick(1_000 + REPORT_KEEP_MS - 1, |_| Some(ep));
    assert!(b.incoming.is_some());
    b.tick(1_000 + REPORT_KEEP_MS, |_| Some(ep));
    assert!(b.incoming.is_none());

    // Active incoming CAN be stopped by exact id
    b.incoming = Some(Incoming {
        id: inc_id,
        peer: B,
        endpoint: ep,
        port: 40000,
        params: params(1000, 1000),
        receiver: None,
        report: None,
        done_ms: None,
        finish_sent: false,
        replies: 0,
    });
    assert!(b.stop(Some(&hex_id(inc_id)), 2_000).is_ok());
    assert!(b.incoming.is_none());
    b.take_outbox();

    // Cooldown exact boundary: now_ms - last_served == COOLDOWN_MS is NOT refused for cooldown (mod.rs:578)
    b.last_served.insert(B, 10_000);
    b.last_refused.clear();
    // Pass direct=None so we fail on relay check only if cooldown passed (or check refusal text)
    b.on_msg(
        B,
        Some(ep),
        BertMsg::Request {
            id: 0x5555,
            params: params(1000, 1000),
        },
        10_000 + COOLDOWN_MS,
    );
    let out = b.take_outbox();
    assert_eq!(out.len(), 1);
    assert!(
        !matches!(&out[0].1, BertMsg::Refuse { reason, .. } if reason.contains("too soon")),
        "exact COOLDOWN_MS boundary must not refuse for cooldown: {:?}",
        out[0].1
    );
    let _ = b.stop(None, 10_000 + COOLDOWN_MS + 1);
    b.take_outbox();

    // HISTORY eviction boundary (mod.rs:395): 8 keeps 8, 9th evicts oldest to 8
    if sockets_work() {
        let mut h = Bert::default();
        for n in 0..HISTORY {
            h.start(B, ep, params(1000, 1000), n as u64 * 10).unwrap();
            let last = h.outgoing.len() - 1;
            h.outgoing[last].phase = BertPhase::Failed;
        }
        assert_eq!(h.outgoing.len(), HISTORY);
        let first_id = h.outgoing[0].id;
        h.start(B, ep, params(1000, 1000), 1000).unwrap();
        assert_eq!(h.outgoing.len(), HISTORY);
        assert_ne!(h.outgoing[0].id, first_id);
    }

    // on_answer Accept guard when phase != Negotiating and sender.is_none() (mod.rs:652)
    let mut b2 = Bert::default();
    let out_id = streaming(&mut b2, 100);
    b2.outgoing[0].sender = None;
    b2.take_outbox();
    b2.on_answer(
        0,
        BertMsg::Accept {
            id: out_id,
            port: 0, // invalid port; would fail if guard were broken
            params: params(1000, 1000),
        },
        200,
    );
    assert_eq!(b2.outgoing[0].phase, BertPhase::Running);

    // tick Negotiating with sender.is_none() vs sender.is_some() (mod.rs:777, 778)
    let mut b3 = Bert::default();
    let id3 = 0x7777u64;
    b3.outgoing.push(Outgoing {
        id: id3,
        peer: B,
        endpoint: ep,
        phase: BertPhase::Negotiating,
        params: params(1000, 1000),
        since_ms: 1_000,
        tries: 1,
        sender: None,
        nonce_base: 0,
        sent: 0,
        end: None,
        last_progress_ms: 1_000,
        received: 0,
        stale_notes: 0,
        abort_replies: 0,
        error: None,
        report: None,
    });
    b3.tick(1_000 + REQUEST_EVERY_MS - 1, |_| Some(ep));
    assert_eq!(b3.outgoing[0].tries, 1);
    assert!(b3.take_outbox().is_empty());
    b3.tick(1_000 + REQUEST_EVERY_MS, |_| Some(ep));
    assert_eq!(b3.outgoing[0].tries, 2);
    assert_eq!(b3.take_outbox().len(), 1);
    // At waited = REQUEST_EVERY_MS + 100: 1000*2=2000 > 1100, while 1000+2=1002 and 1000/2=500 <= 1100
    b3.tick(1_000 + REQUEST_EVERY_MS + 100, |_| Some(ep));
    assert_eq!(b3.outgoing[0].tries, 2);
    assert!(b3.take_outbox().is_empty());
    b3.tick(1_000 + REQUEST_EVERY_MS * 2, |_| Some(ep));
    assert_eq!(b3.outgoing[0].tries, 3);
    assert_eq!(b3.take_outbox().len(), 1);

    // When sender.is_some() in Negotiating (probing), do NOT resend Request
    let (tx, _rx) = channel();
    b3.outgoing[0].sender = Some(tx);
    b3.outgoing[0].since_ms = 10_000;
    b3.outgoing[0].tries = 1;
    b3.tick(10_000 + REQUEST_EVERY_MS, |_| Some(ep));
    assert!(b3.take_outbox().is_empty());
    assert_eq!(b3.outgoing[0].phase, BertPhase::Negotiating);

    // tick Collecting resends & tries arithmetic (mod.rs:809, 810, 813)
    b3.outgoing[0].sender = None;
    b3.outgoing[0].phase = BertPhase::Collecting;
    b3.outgoing[0].since_ms = 20_000;
    b3.outgoing[0].tries = 1;
    b3.tick(20_000 + FINISH_EVERY_MS, |_| Some(ep));
    assert_eq!(b3.outgoing[0].phase, BertPhase::Collecting);
    assert_eq!(b3.outgoing[0].tries, 2);
    assert_eq!(b3.take_outbox().len(), 1);
    b3.tick(20_000 + FINISH_EVERY_MS + 100, |_| Some(ep));
    assert_eq!(b3.outgoing[0].tries, 2);
    assert!(b3.take_outbox().is_empty());
    b3.tick(20_000 + FINISH_EVERY_MS * 2, |_| Some(ep));
    assert_eq!(b3.outgoing[0].tries, 3);
    assert_eq!(b3.take_outbox().len(), 1);

    // on_event Sent and Failed id matching (mod.rs:867, 897, 899)
    b3.incoming = Some(Incoming {
        id: inc_id,
        peer: B,
        endpoint: ep,
        port: 40000,
        params: params(1000, 1000),
        receiver: None,
        report: None,
        done_ms: None,
        finish_sent: false,
        replies: 0,
    });
    b3.on_event(
        Event::Sent {
            id: id3 + 1,
            sent: 99,
        },
        30_000,
    );
    assert_eq!(b3.outgoing[0].sent, 0);
    b3.on_event(Event::Sent { id: id3, sent: 42 }, 30_000);
    assert_eq!(b3.outgoing[0].sent, 42);

    b3.on_event(
        Event::Failed {
            id: 0xdead_beef,
            reason: "nope".into(),
        },
        30_000,
    );
    assert_eq!(b3.outgoing[0].phase, BertPhase::Collecting);
    assert!(b3.incoming.is_some());

    b3.on_event(
        Event::Failed {
            id: inc_id,
            reason: "rx err".into(),
        },
        30_000,
    );
    assert!(b3.incoming.is_none());
    assert_eq!(b3.outgoing[0].phase, BertPhase::Collecting);

    b3.on_event(
        Event::Failed {
            id: id3,
            reason: "tx err".into(),
        },
        30_000,
    );
    assert_eq!(b3.outgoing[0].phase, BertPhase::Failed);
}
