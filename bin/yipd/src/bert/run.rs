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
/// How long the receiver keeps reading after the sender's final count, for
/// packets still in flight.
const DRAIN: Duration = Duration::from_millis(500);
/// Past the test's duration (plus probing), the receiver stops by itself.
const RECEIVER_GRACE: Duration = Duration::from_secs(10);
/// The most NIC counters a report carries.
const MAX_NIC_ENTRIES: usize = 8;

/// From a thread to the manager.
#[derive(Debug)]
pub enum Event {
    /// Receiver: a probe arrived.
    ProbeSeen { id: u64, nonce: u64 },
    /// Receiver: distinct packets so far.
    Received { id: u64, received: u64 },
    /// Receiver: the test is over.
    Report { id: u64, report: Box<BertReport> },
    /// Sender: packets so far.
    Sent { id: u64, sent: u64 },
    /// Sender: the stream is complete.
    Done { id: u64, sent: u64 },
    /// Either: it stopped early.
    Failed { id: u64, reason: String },
}

/// From the manager to a thread.
#[derive(Debug)]
pub enum Cmd {
    /// Sender: a probe was confirmed; stream now.
    Start,
    /// Receiver: the sender's final count.
    Finish { sent: u64 },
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

/// A test socket on an ephemeral port of `peer`'s address family.
pub fn open_socket(peer: IpAddr, transport: BertTransport) -> std::io::Result<UdpSocket> {
    let any: SocketAddr = match canonical(peer) {
        IpAddr::V4(_) => "0.0.0.0:0".parse().expect("literal"),
        IpAddr::V6(_) => "[::]:0".parse().expect("literal"),
    };
    let mode = match transport {
        BertTransport::ZeroChecksum => yip_io::bert_socket::Checksum::Zero,
        BertTransport::UdpLite => yip_io::bert_socket::Checksum::Lite {
            coverage: packet::UDPLITE_COVERAGE,
        },
    };
    yip_io::bert_socket::open(any, mode)
}

/// Linux receive error counters per interface (loopback left out).
pub fn nic_snapshot() -> HashMap<String, (u64, u64)> {
    let mut out = HashMap::new();
    let Ok(dir) = std::fs::read_dir("/sys/class/net") else {
        return out;
    };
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
    out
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

/// Send test `id`'s probes (nonces from the random `nonce_base` on), then
/// (on [`Cmd::Start`]) its stream, to `target`. Sends nothing to any other
/// address.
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
            Ok(Cmd::Finish { .. }) => {}
            Err(RecvTimeoutError::Timeout) => {}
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
    let mut last_report = start;
    let mut seq = 0u64;
    while seq < total {
        match cmds.try_recv() {
            Ok(Cmd::Abort) | Err(TryRecvError::Disconnected) => return,
            _ => {}
        }
        let due = start + interval.mul_f64(seq as f64);
        let now = Instant::now();
        if due > now {
            std::thread::sleep(due - now);
        }
        packet::write_header(&mut pkt, id, seq);
        pattern.fill(seq, &mut pkt[packet::HEADER_LEN..]);
        // A full socket buffer drops the packet here, as the receiver will
        // see: it counts as lost, like any other drop on the path.
        let _ = sock.send_to(&pkt, target);
        seq += 1;
        if last_report.elapsed() >= Duration::from_millis(250) {
            last_report = Instant::now();
            let _ = events.send(Event::Sent { id, sent: seq });
        }
    }
    let _ = events.send(Event::Done { id, sent: seq });
}

/// Receive test `id` from `peer_ip` (any port: the sender may be behind a
/// NAT) until the sender's count arrives or the test's time is up, then
/// report.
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
    // Both header copies are tested too: one copy damaged shows as the bits
    // in which they differ.
    let tested_bits = pattern.payload_bits() + 8 * packet::HEADER_LEN as u64;
    let mut tally = Tally::new(params);
    let _ = sock.set_read_timeout(Some(Duration::from_millis(50)));
    let deadline =
        Instant::now() + PROBE_WINDOW + Duration::from_millis(params.duration_ms) + RECEIVER_GRACE;
    let mut buf = vec![0u8; 2048];
    let mut scratch = Vec::with_capacity(len);
    let mut sent: Option<u64> = None;
    let mut drain_until: Option<Instant> = None;
    let mut last_probe_note: Option<Instant> = None;
    let mut last_progress = Instant::now();
    loop {
        match cmds.try_recv() {
            Ok(Cmd::Abort) | Err(TryRecvError::Disconnected) => return,
            Ok(Cmd::Finish { sent: s }) => {
                if sent.is_none() {
                    sent = Some(s);
                    drain_until = Some(Instant::now() + DRAIN);
                }
            }
            Ok(Cmd::Start) | Err(TryRecvError::Empty) => {}
        }
        let now = Instant::now();
        if now >= deadline || drain_until.is_some_and(|d| now >= d) {
            break;
        }
        if now.duration_since(last_progress) >= Duration::from_secs(1) {
            last_progress = now;
            let _ = events.send(Event::Received {
                id,
                received: tally.packets_received(),
            });
        }
        let (n, from) = match sock.recv_from(&mut buf) {
            Ok(r) => r,
            Err(_) => continue,
        };
        if canonical(from.ip()) != peer_ip {
            continue;
        }
        match packet::classify(&buf[..n], id, len) {
            Received::Probe { nonce } => {
                // One note per 100 ms is plenty: the sender needs one.
                if last_probe_note.is_none_or(|t| t.elapsed() >= Duration::from_millis(100)) {
                    last_probe_note = Some(Instant::now());
                    let _ = events.send(Event::ProbeSeen { id, nonce });
                }
            }
            Received::Data {
                seq,
                payload,
                header_errors,
            } => {
                if tally.accepts(seq) && !tally.seen(seq) {
                    let mut errs = pattern.compare(seq, payload, &mut scratch);
                    if header_errors > 0 {
                        errs.errors += header_errors;
                        errs.bursts += 1;
                        errs.max_burst = errs.max_burst.max(header_errors);
                    }
                    tally.packet(seq, tested_bits, errs);
                } else {
                    tally.packet(seq, tested_bits, Default::default());
                }
            }
            Received::HeaderErrored => tally.header_error(),
            Received::Other => {}
        }
    }
    let nic = nic_deltas(&nic0, &nic_snapshot());
    let report = tally.report(sent, nic);
    let _ = events.send(Event::Report {
        id,
        report: Box::new(report),
    });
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
            open_socket(lo, params.transport),
            open_socket(lo, params.transport),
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
                Event::Done { sent, .. } => {
                    let _ = rx_cmd.send(Cmd::Finish { sent });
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
    }
}
