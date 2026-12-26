//! The BERT sender and receiver threads (#557). They own the test sockets
//! and never touch the event loop: they report through an [`Event`]
//! channel and take [`Cmd`]s, both drained by [`super::Bert`] on shard 0.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, TryRecvError};
use std::time::{Duration, Instant};

use yip_proto::bert::{BertNicDelta, BertParams, BertReport, BertTransport};

use super::packet::{self, Received};
use super::prbs::PacketPattern;
use super::stats::{packets_per_sec, packets_total, Tally};

/// How long the sender probes the test port before giving up.
pub const PROBE_WINDOW: Duration = Duration::from_secs(3);
/// Probe spacing.
const PROBE_EVERY: Duration = Duration::from_millis(200);
/// Probes in one window: nonces `base .. base + MAX_PROBES` (wrapping).
pub const MAX_PROBES: u64 = 16; // PROBE_WINDOW / PROBE_EVERY + 1
/// After the sender's final count, the receiver reads until the test socket
/// has been quiet this long ...
const DRAIN_QUIET: Duration = Duration::from_millis(300);
/// ... but no longer than this.
const DRAIN_MAX: Duration = Duration::from_secs(5);
/// Past the test's duration (plus probing), the receiver stops by itself.
const RECEIVER_GRACE: Duration = Duration::from_secs(10);
/// Once streaming, the receiver gives up after this long with nothing from
/// the sender (its stop may have been lost; the sender itself stops well
/// before this on a dead path).
pub const RECEIVER_IDLE: Duration = Duration::from_secs(20);
/// The sender stops this long after the test's duration even if a slow
/// link kept it from sending every packet.
const SENDER_SLACK: Duration = Duration::from_secs(1);
/// After a stall the sender catches up at most this many packet slots and
/// drops the rest of the backlog, so it never bursts above the rate.
const MAX_CATCH_UP: u32 = 4;
/// The most NIC counters a report carries.
pub const MAX_NIC_ENTRIES: usize = 8;

/// From a thread to the manager.
#[derive(Debug)]
pub enum Event {
    /// Receiver: a probe arrived.
    ProbeSeen { id: u64, nonce: u64 },
    /// Receiver: test packets that arrived so far, damaged ones included.
    Received { id: u64, received: u64 },
    /// Receiver: the test is over.
    Report { id: u64, report: Box<BertReport> },
    /// Sender: packets so far.
    Sent { id: u64, sent: u64 },
    /// Sender: the stream is complete.
    Done { id: u64, end: SendEnd },
    /// Either: it stopped early.
    Failed { id: u64, reason: String },
}

/// The sender's final figures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SendEnd {
    /// Packets the socket took (seqs `0..sent`).
    pub sent: u64,
    /// Sends the socket refused; the seq was sent again in the next slot.
    pub send_errors: u64,
    /// From the first packet to the last.
    pub elapsed_ms: u64,
}

/// From the manager to a thread.
#[derive(Debug)]
pub enum Cmd {
    /// Sender: a probe was confirmed; stream now.
    Start,
    /// Receiver: the sender's final figures (only `sent` from an old peer).
    Finish {
        sent: u64,
        elapsed_ms: Option<u64>,
        send_errors: Option<u64>,
    },
    /// Either: stop now.
    Abort,
}

/// The address the kernel shows for `ip`: IPv4-mapped IPv6 as IPv4.
pub fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 => v4,
    }
}

/// The session `endpoint` with its port set to `port`: IPv4-mapped IPv6
/// as IPv4, and an IPv6 link-local scope kept.
pub fn target_for(endpoint: SocketAddr, port: u16) -> SocketAddr {
    match endpoint {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(IpAddr::V4(v4), port),
            None => {
                let mut v6 = v6;
                v6.set_port(port);
                SocketAddr::V6(v6)
            }
        },
        SocketAddr::V4(mut v4) => {
            v4.set_port(port);
            SocketAddr::V4(v4)
        }
    }
}

/// A test socket on an ephemeral port of `peer`'s address family, bound to
/// `local`'s address when that is a specific address of the same family
/// (yipd's `listen` address), else to the unspecified one.
pub fn open_socket(
    peer: IpAddr,
    local: Option<SocketAddr>,
    transport: BertTransport,
) -> std::io::Result<UdpSocket> {
    let v4 = canonical(peer).is_ipv4();
    let specific = local
        .map(|l| target_for(l, 0))
        .filter(|l| !l.ip().is_unspecified() && l.is_ipv4() == v4);
    let bind = specific.unwrap_or_else(|| {
        if v4 {
            SocketAddr::from(([0, 0, 0, 0], 0))
        } else {
            SocketAddr::from(([0u16; 8], 0))
        }
    });
    let mode = match transport {
        BertTransport::ZeroChecksum => yip_io::bert_socket::Checksum::Zero,
        BertTransport::UdpLite => yip_io::bert_socket::Checksum::Lite {
            coverage: packet::UDPLITE_COVERAGE,
        },
    };
    yip_io::bert_socket::open(bind, mode)
}

/// Linux receive error counters per interface (loopback left out), `None`
/// where none can be read.
pub fn nic_snapshot() -> Option<HashMap<String, (u64, u64)>> {
    let mut out = HashMap::new();
    let dir = std::fs::read_dir("/sys/class/net").ok()?;
    for entry in dir.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name == "lo" {
            continue;
        }
        let read = |f: &str| -> Option<u64> {
            std::fs::read_to_string(entry.path().join("statistics").join(f))
                .ok()?
                .trim()
                .parse()
                .ok()
        };
        if let (Some(crc), Some(frame)) = (read("rx_crc_errors"), read("rx_frame_errors")) {
            out.insert(name, (crc, frame));
        }
    }
    (!out.is_empty()).then_some(out)
}

/// The interfaces whose counters moved between `before` and `after`.
pub fn nic_deltas(
    before: &HashMap<String, (u64, u64)>,
    after: &HashMap<String, (u64, u64)>,
) -> Vec<BertNicDelta> {
    let mut out: Vec<BertNicDelta> = after
        .iter()
        .filter_map(|(iface, &(crc, frame))| {
            let (c0, f0) = before.get(iface).copied().unwrap_or((crc, frame));
            let d = BertNicDelta {
                iface: iface.clone(),
                rx_crc_errors: crc.saturating_sub(c0),
                rx_frame_errors: frame.saturating_sub(f0),
            };
            (d.rx_crc_errors > 0 || d.rx_frame_errors > 0).then_some(d)
        })
        .collect();
    out.sort_by(|a, b| a.iface.cmp(&b.iface));
    out.truncate(MAX_NIC_ENTRIES);
    out
}

/// Bits tested per packet, and whether damage to one header copy counts:
/// with `udp0` the whole UDP payload; with UDP-Lite only the PRBS payload,
/// since the kernel drops a packet whose covered header is damaged (which
/// then shows as loss).
pub fn tested_bits(params: &BertParams) -> (u64, bool) {
    let payload = 8 * (u64::from(params.payload_len) - packet::HEADER_LEN as u64);
    match params.transport {
        BertTransport::ZeroChecksum => (payload + 8 * packet::HEADER_LEN as u64, true),
        BertTransport::UdpLite => (payload, false),
    }
}

/// When to send the packet due at `next`, at `now`: on time, or late by
/// at most [`MAX_CATCH_UP`] slots. After a longer stall (a blocked socket,
/// a descheduled thread) the backlog is dropped rather than sent at line
/// rate.
fn pace(next: Instant, now: Instant, interval: Duration) -> Instant {
    if now > next && now - next > interval * MAX_CATCH_UP {
        now
    } else {
        next
    }
}

/// Send test `id`'s probes (nonces from the random `nonce_base` on), then
/// (on [`Cmd::Start`]) its stream, to `target`. Sends nothing to any other
/// address, never faster than the test's rate, and stops at the test's
/// duration (plus [`SENDER_SLACK`]) whether or not every packet went.
pub fn sender(
    sock: UdpSocket,
    target: SocketAddr,
    id: u64,
    nonce_base: u64,
    params: BertParams,
    cmds: Receiver<Cmd>,
    events: Sender<Event>,
) {
    let fail = |reason: String| {
        let _ = events.send(Event::Failed { id, reason });
    };
    // ── probe until the receiver confirms one ─────────────────────────────
    let t0 = Instant::now();
    let mut sent_probes = 0u64;
    loop {
        if sent_probes < MAX_PROBES {
            let nonce = nonce_base.wrapping_add(sent_probes);
            let _ = sock.send_to(&packet::probe(id, nonce), target);
            sent_probes += 1;
        }
        match cmds.recv_timeout(PROBE_EVERY) {
            Ok(Cmd::Start) => break,
            Ok(Cmd::Abort) | Err(RecvTimeoutError::Disconnected) => return,
            Ok(Cmd::Finish { .. }) | Err(RecvTimeoutError::Timeout) => {}
        }
        if t0.elapsed() >= PROBE_WINDOW {
            return fail(format!(
                "the peer's test port {target} did not get our probes within {}s (a firewall or NAT in front of the peer?)",
                PROBE_WINDOW.as_secs()
            ));
        }
    }
    // ── stream ────────────────────────────────────────────────────────────
    let len = usize::from(params.payload_len);
    let pattern = PacketPattern::new(params.pattern, len - packet::HEADER_LEN);
    let total = packets_total(&params);
    let interval = Duration::from_secs_f64(1.0 / packets_per_sec(&params));
    let mut pkt = vec![0u8; len];
    let start = Instant::now();
    let stop_at = start + Duration::from_millis(params.duration_ms) + SENDER_SLACK;
    let mut next = start;
    let mut last_report = start;
    let mut last_send = start;
    let mut end = SendEnd::default();
    while end.sent < total {
        match cmds.try_recv() {
            Ok(Cmd::Abort) | Err(TryRecvError::Disconnected) => return,
            _ => {}
        }
        let now = Instant::now();
        if now >= stop_at {
            break;
        }
        let slot = pace(next, now, interval);
        if slot > now {
            std::thread::sleep(slot - now);
        }
        next = slot + interval;
        packet::write_header(&mut pkt, id, end.sent);
        pattern.fill(end.sent, &mut pkt[packet::HEADER_LEN..]);
        match sock.send_to(&pkt, target) {
            Ok(_) => {
                end.sent += 1;
                last_send = Instant::now();
            }
            // Not path loss: counted apart, and the seq goes again.
            Err(_) => end.send_errors += 1,
        }
        if last_report.elapsed() >= Duration::from_millis(250) {
            last_report = Instant::now();
            let _ = events.send(Event::Sent { id, sent: end.sent });
        }
    }
    end.elapsed_ms = u64::try_from(last_send.duration_since(start).as_millis()).unwrap_or(u64::MAX);
    let _ = events.send(Event::Done { id, end });
}

/// Receive test `id` from `peer_ip` (any port: the sender may be behind a
/// NAT) until the sender's count arrives and the socket goes quiet, or the
/// test's time is up, then report. Gives up if no probe arrives within
/// [`PROBE_WINDOW`] (and a second).
pub fn receiver(
    sock: UdpSocket,
    peer_ip: IpAddr,
    id: u64,
    params: BertParams,
    cmds: Receiver<Cmd>,
    events: Sender<Event>,
) {
    let peer_ip = canonical(peer_ip);
    let nic0 = nic_snapshot();
    let len = usize::from(params.payload_len);
    let pattern = PacketPattern::new(params.pattern, len - packet::HEADER_LEN);
    let (bits_per_packet, count_header) = tested_bits(&params);
    let mut tally = Tally::new(params);
    let _ = sock.set_read_timeout(Some(Duration::from_millis(50)));
    let t0 = Instant::now();
    let probe_by = t0 + PROBE_WINDOW + Duration::from_secs(1);
    let deadline = t0 + PROBE_WINDOW + Duration::from_millis(params.duration_ms) + RECEIVER_GRACE;
    let mut buf = vec![0u8; 2048];
    let mut scratch = Vec::with_capacity(len);
    let mut finish: Option<(u64, Option<u64>, Option<u64>)> = None;
    let mut finish_at: Option<Instant> = None;
    let mut drain_cap: Option<Instant> = None;
    let mut last_heard = t0;
    let mut probed = false;
    let mut last_probe_note: Option<Instant> = None;
    let mut last_progress = t0;
    loop {
        loop {
            match cmds.try_recv() {
                Ok(Cmd::Abort) | Err(TryRecvError::Disconnected) => return,
                Ok(Cmd::Finish {
                    sent,
                    elapsed_ms,
                    send_errors,
                }) => {
                    if finish.is_none() {
                        finish = Some((sent, elapsed_ms, send_errors));
                        let now = Instant::now();
                        finish_at = Some(now);
                        drain_cap = Some(now + DRAIN_MAX);
                    }
                }
                Ok(Cmd::Start) => {}
                Err(TryRecvError::Empty) => break,
            }
        }
        let now = Instant::now();
        if !probed && now >= probe_by {
            let _ = events.send(Event::Failed {
                id,
                reason: "no probe arrived on the test port".into(),
            });
            return;
        }
        if probed && finish.is_none() && now.duration_since(last_heard) >= RECEIVER_IDLE {
            let _ = events.send(Event::Failed {
                id,
                reason: format!("nothing from the sender for {} s", RECEIVER_IDLE.as_secs()),
            });
            return;
        }
        // Quiet since the later of the last packet and the final count.
        let quiet_from = finish_at.map_or(last_heard, |f| f.max(last_heard));
        let drained = drain_cap
            .is_some_and(|cap| now >= cap || now.duration_since(quiet_from) >= DRAIN_QUIET);
        if now >= deadline || drained {
            break;
        }
        if now.duration_since(last_progress) >= Duration::from_secs(1) {
            last_progress = now;
            let _ = events.send(Event::Received {
                id,
                received: tally.packets_heard(),
            });
        }
        let (n, from) = match sock.recv_from(&mut buf) {
            Ok(r) => r,
            Err(_) => continue,
        };
        if canonical(from.ip()) != peer_ip {
            continue;
        }
        let got = packet::classify(&buf[..n], id, len);
        if !matches!(got, Received::Other) {
            last_heard = Instant::now();
        }
        account(
            got,
            &pattern,
            bits_per_packet,
            count_header,
            &mut tally,
            &mut scratch,
            |nonce| {
                probed = true;
                // One note per 100 ms is plenty: the sender needs one.
                if last_probe_note.is_none_or(|t| t.elapsed() >= Duration::from_millis(100)) {
                    last_probe_note = Some(Instant::now());
                    let _ = events.send(Event::ProbeSeen { id, nonce });
                }
            },
        );
    }
    let mut report = match &nic0 {
        Some(before) => {
            let after = nic_snapshot().unwrap_or_default();
            let mut r = tally.report(finish.map(|f| f.0), nic_deltas(before, &after));
            r.nic_counters_read = true;
            r
        }
        None => tally.report(finish.map(|f| f.0), Vec::new()),
    };
    if let Some((_, elapsed_ms, send_errors)) = finish {
        report.sender_elapsed_ms = elapsed_ms;
        report.packets_send_errors = send_errors;
    }
    let _ = events.send(Event::Report {
        id,
        report: Box::new(report),
    });
}

/// Count one datagram from the peer into `tally`; `on_probe` gets a probe's
/// nonce.
fn account(
    got: Received<'_>,
    pattern: &PacketPattern,
    bits_per_packet: u64,
    count_header: bool,
    tally: &mut Tally,
    scratch: &mut Vec<u8>,
    mut on_probe: impl FnMut(u64),
) {
    match got {
        Received::Probe { nonce } => on_probe(nonce),
        Received::Data {
            seq,
            payload,
            header_errors,
        } => {
            if tally.accepts(seq) && !tally.seen(seq) {
                let mut errs = pattern.compare(seq, payload, scratch);
                if count_header && header_errors > 0 {
                    // Counted as one burst: the copy's errored bits are not
                    // located, so burst lengths here are approximate.
                    errs.errors += header_errors;
                    errs.bursts += 1;
                    errs.max_burst = errs.max_burst.max(header_errors);
                }
                tally.packet(seq, bits_per_packet, errs);
            } else {
                tally.packet(seq, bits_per_packet, Default::default());
            }
        }
        Received::HeaderErrored => tally.header_error(),
        Received::Other => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::channel;
    use yip_proto::bert::BertPattern;

    #[test]
    fn nic_deltas_keep_only_counters_that_moved() {
        let before: HashMap<String, (u64, u64)> =
            [("eth0".into(), (5, 1)), ("eth1".into(), (0, 0))].into();
        let after: HashMap<String, (u64, u64)> = [
            ("eth0".into(), (9, 1)),
            ("eth1".into(), (0, 0)),
            ("eth2".into(), (3, 3)),
        ]
        .into();
        assert_eq!(
            nic_deltas(&before, &after),
            vec![BertNicDelta {
                iface: "eth0".into(),
                rx_crc_errors: 4,
                rx_frame_errors: 0,
            }],
            "a new interface has no baseline and counts from its first reading"
        );
    }

    #[test]
    fn a_stall_drops_the_backlog_instead_of_bursting() {
        let iv = Duration::from_millis(10);
        let t = Instant::now();
        // On time, or a little late: the slot stands (catch up).
        assert_eq!(pace(t + iv, t, iv), t + iv);
        assert_eq!(pace(t, t + iv * MAX_CATCH_UP, iv), t);
        // A long stall: send now, and the next slot is a full interval on.
        let after = t + Duration::from_secs(1);
        assert_eq!(pace(t, after, iv), after);
        // Packets sent back to back after that stall, at most MAX_CATCH_UP+1.
        let (mut next, mut burst) = (t, 0);
        while pace(next, after, iv) <= after {
            next = pace(next, after, iv) + iv;
            burst += 1;
        }
        assert_eq!(burst, 1);
        let late = t + iv * MAX_CATCH_UP;
        let (mut next, mut burst) = (t, 0);
        while pace(next, late, iv) <= late {
            next = pace(next, late, iv) + iv;
            burst += 1;
        }
        assert_eq!(burst, MAX_CATCH_UP + 1);
    }

    /// A socket that refuses every send: nothing counts as sent, the
    /// refusals are counted at no more than the rate, and the sender stops
    /// at the test's duration plus [`SENDER_SLACK`].
    #[test]
    fn a_sender_whose_sends_fail_stops_on_time_and_counts_them() {
        let params = BertParams {
            pattern: BertPattern::Prbs7,
            transport: BertTransport::ZeroChecksum,
            rate_kbps: 400, // 100 packets a second of 500 bytes
            duration_ms: 300,
            payload_len: 500,
        };
        let lo: IpAddr = "127.0.0.1".parse().unwrap();
        let sock = match open_socket(lo, None, params.transport) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("SKIP: {e}");
                return;
            }
        };
        // An IPv6 target from an IPv4 socket: every send fails.
        let target: SocketAddr = "[::1]:9".parse().unwrap();
        let (ev_tx, ev_rx) = channel();
        let (cmd_tx, cmds) = channel();
        cmd_tx.send(Cmd::Start).unwrap();
        let t0 = Instant::now();
        let s = std::thread::spawn(move || sender(sock, target, 1, 0, params, cmds, ev_tx));
        let end = loop {
            match ev_rx.recv_timeout(Duration::from_secs(10)).expect("done") {
                Event::Done { end, .. } => break end,
                Event::Failed { reason, .. } => panic!("{reason}"),
                _ => {}
            }
        };
        let took = t0.elapsed();
        s.join().unwrap();
        assert_eq!(end.sent, 0);
        let slots = (params.duration_ms + SENDER_SLACK.as_millis() as u64) / 10;
        assert!(
            end.send_errors >= 1 && end.send_errors <= slots + u64::from(MAX_CATCH_UP) + 5,
            "{} send errors in {slots} slots",
            end.send_errors
        );
        let stop = Duration::from_millis(params.duration_ms) + SENDER_SLACK;
        assert!(
            took >= stop && took < stop + Duration::from_secs(2),
            "{took:?}"
        );
    }

    #[test]
    fn mapped_addresses_are_canonical() {
        let m: IpAddr = "::ffff:10.0.0.1".parse().unwrap();
        assert_eq!(canonical(m), "10.0.0.1".parse::<IpAddr>().unwrap());
        let v6: IpAddr = "fd00::1".parse().unwrap();
        assert_eq!(canonical(v6), v6);
    }

    /// A whole test over loopback, sender and receiver threads as yipd runs
    /// them, with no damage: every packet arrives and no bit is wrong.
    /// Skipped where the test sockets are unsupported.
    #[test]
    fn a_loopback_test_counts_every_packet_clean() {
        let params = BertParams {
            pattern: BertPattern::Prbs15,
            transport: BertTransport::ZeroChecksum,
            rate_kbps: 4_000,
            duration_ms: 500,
            payload_len: 500,
        };
        let lo: IpAddr = "127.0.0.1".parse().unwrap();
        let (rx_sock, tx_sock) = match (
            open_socket(lo, None, params.transport),
            open_socket(lo, None, params.transport),
        ) {
            (Ok(a), Ok(b)) => (a, b),
            (Err(e), _) | (_, Err(e)) => {
                eprintln!("SKIP: {e}");
                return;
            }
        };
        let target = SocketAddr::new(lo, rx_sock.local_addr().unwrap().port());
        let (ev_tx, ev_rx) = channel();
        let (rx_cmd, rx_cmds) = channel();
        let (tx_cmd, tx_cmds) = channel();
        let id = 0xfeed;
        let e = ev_tx.clone();
        let r = std::thread::spawn(move || receiver(rx_sock, lo, id, params, rx_cmds, e));
        let s = std::thread::spawn(move || sender(tx_sock, target, id, 7, params, tx_cmds, ev_tx));
        let deadline = Instant::now() + Duration::from_secs(20);
        let report = loop {
            let ev = ev_rx
                .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                .expect("events before the deadline");
            match ev {
                Event::ProbeSeen { .. } => {
                    let _ = tx_cmd.send(Cmd::Start);
                }
                Event::Done { end, .. } => {
                    assert_eq!(end.send_errors, 0);
                    let _ = rx_cmd.send(Cmd::Finish {
                        sent: end.sent,
                        elapsed_ms: Some(end.elapsed_ms),
                        send_errors: Some(end.send_errors),
                    });
                }
                Event::Report { report, .. } => break report,
                Event::Failed { reason, .. } => panic!("{reason}"),
                Event::Sent { .. } | Event::Received { .. } => {}
            }
        };
        r.join().unwrap();
        s.join().unwrap();
        let total = packets_total(&params);
        assert_eq!(report.packets_sent, Some(total));
        assert_eq!(report.packets_received, total);
        assert_eq!((report.packets_lost, report.bit_errors), (0, 0));
        assert_eq!(report.bits_tested, total * 500 * 8);
        assert_eq!(report.errored_seconds, 0);
        assert_eq!(report.packets_send_errors, Some(0));
        // Paced: the stream takes about its duration, not less.
        let elapsed = report.sender_elapsed_ms.unwrap();
        assert!((400..=1600).contains(&elapsed), "{elapsed} ms");
    }

    #[test]
    fn link_local_targets_keep_their_scope_and_mapped_ones_turn_v4() {
        let ll: SocketAddr = "[fe80::1%3]:51820".parse().unwrap();
        let t = target_for(ll, 9);
        assert_eq!(t.to_string(), "[fe80::1%3]:9");
        let mapped: SocketAddr = "[::ffff:10.0.0.1]:51820".parse().unwrap();
        assert_eq!(target_for(mapped, 9).to_string(), "10.0.0.1:9");
    }

    #[test]
    fn udplite_tests_only_the_prbs_payload() {
        let mut p = BertParams {
            pattern: BertPattern::Prbs7,
            transport: BertTransport::ZeroChecksum,
            rate_kbps: 1000,
            duration_ms: 1000,
            payload_len: 64,
        };
        assert_eq!(tested_bits(&p), (64 * 8, true));
        p.transport = BertTransport::UdpLite;
        assert_eq!(tested_bits(&p), (16 * 8, false));
    }

    /// The receiver's accounting, driven with hand-made datagrams: a clean
    /// packet, one payload bit flipped, one header copy damaged, both copies
    /// damaged, a duplicate and a gap.
    fn drive(transport: BertTransport) -> BertReport {
        let params = BertParams {
            pattern: BertPattern::Prbs23,
            transport,
            rate_kbps: 800,
            duration_ms: 1000,
            payload_len: 200,
        };
        let id = 0xabc;
        let pattern = PacketPattern::new(params.pattern, 200 - packet::HEADER_LEN);
        let pkt = |seq: u64| {
            let mut p = vec![0u8; 200];
            packet::write_header(&mut p, id, seq);
            pattern.fill(seq, &mut p[packet::HEADER_LEN..]);
            p
        };
        let mut payload_flip = pkt(1);
        payload_flip[100] ^= 0x08;
        let mut one_copy = pkt(2);
        one_copy[5] ^= 0x01;
        let mut both = pkt(3);
        both[5] ^= 0x01;
        both[packet::COPY_LEN + 5] ^= 0x01;
        // Seq 4 never arrives.
        let datagrams = [pkt(0), payload_flip, one_copy, both, pkt(0), pkt(5)];
        let (bits, count_header) = tested_bits(&params);
        let mut tally = Tally::new(params);
        let mut scratch = Vec::new();
        for d in &datagrams {
            account(
                packet::classify(d, id, 200),
                &pattern,
                bits,
                count_header,
                &mut tally,
                &mut scratch,
                |_| panic!("not a probe"),
            );
        }
        tally.report(Some(6), Vec::new())
    }

    #[test]
    fn hand_made_packets_land_in_every_counter() {
        let r = drive(BertTransport::ZeroChecksum);
        assert_eq!(r.packets_sent, Some(6));
        assert_eq!(r.packets_received, 4, "seqs 0, 1, 2 and 5");
        assert_eq!(r.packets_header_errored, 1, "seq 3");
        assert_eq!(r.packets_duplicate, 1, "seq 0 again");
        assert_eq!(r.packets_lost, 1, "seq 4");
        assert_eq!(r.packets_reordered, 0);
        assert_eq!(r.packets_errored, 2, "seq 1 (payload) and 2 (header copy)");
        assert_eq!(r.bit_errors, 2);
        assert_eq!(r.errors_per_packet.one, 2);
        assert_eq!(r.bits_tested, 4 * 200 * 8);
        assert_eq!(r.bursts, 2);
    }

    #[test]
    fn udplite_accounting_leaves_the_header_out() {
        // The kernel would have dropped seqs 2 and 3; delivered anyway, the
        // header damage still counts for nothing and only the PRBS payload
        // is tested.
        let r = drive(BertTransport::UdpLite);
        assert_eq!(r.packets_received, 4);
        assert_eq!(r.packets_errored, 1, "seq 1 only");
        assert_eq!(r.bit_errors, 1);
        assert_eq!(r.bits_tested, 4 * (200 - 48) * 8);
    }

    #[test]
    fn nic_snapshot_reads_linux_interfaces_and_deltas_require_increase() {
        #[cfg(target_os = "linux")]
        {
            let snap = nic_snapshot().expect("/sys/class/net readable on Linux");
            assert!(
                !snap.contains_key("lo"),
                "loopback must be skipped: {snap:?}"
            );
            assert!(
                !snap.is_empty() && !snap.contains_key("") && !snap.contains_key("xyzzy"),
                "expected real non-loopback interfaces in {snap:?}"
            );
        }
        let mut before = HashMap::new();
        before.insert("eth0".to_string(), (10, 5));
        let mut after_wrap = HashMap::new();
        after_wrap.insert("eth0".to_string(), (9, 5));
        assert!(nic_deltas(&before, &after_wrap).is_empty());
        let mut after_inc = HashMap::new();
        after_inc.insert("eth0".to_string(), (12, 6));
        let deltas = nic_deltas(&before, &after_inc);
        assert_eq!(deltas.len(), 1);
        // Frame-error-only delta (rx_crc_errors == 0, rx_frame_errors > 0) kills `>` -> `<` on frame check.
        let mut after_frame = HashMap::new();
        after_frame.insert("eth0".to_string(), (10, 6));
        let fdeltas = nic_deltas(&before, &after_frame);
        assert_eq!(fdeltas.len(), 1);
        assert_eq!(fdeltas[0].rx_crc_errors, 0);
        assert_eq!(fdeltas[0].rx_frame_errors, 1);
        assert_eq!((deltas[0].rx_crc_errors, deltas[0].rx_frame_errors), (2, 1));
    }
}
