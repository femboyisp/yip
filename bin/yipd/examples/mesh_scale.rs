#![forbid(unsafe_code)]

//! yipd mesh-scale benchmark: one hub `PeerManager` with N peers.
//!
//! Drives the real public `PeerManager` API (`on_tun`, `on_udp`, `tick`),
//! single-threaded, the way `yipd`'s event loop does, and reports what a node
//! pays per peer:
//!
//! 1. memory for N configured peers, and per established session;
//! 2. hub-side CPU per cold handshake (Noise IK + ML-KEM);
//! 3. per-packet ingress cost on the hub with N peers, against the same hub
//!    with only a handful of peers, so a per-packet scan over all peers
//!    shows up as a ratio. Each is measured five times, small and big in
//!    turn in this one process, and the gate takes the ratio of the
//!    medians: one measurement each swung both ways by more than the
//!    budget, on main too;
//! 4. `tick` cost with N established peers;
//! 5. RSS, tick cost and egress after every peer has sent data and gone
//!    idle, then delivery when the live spokes resume.
//!
//! Only the last `--live` spokes are kept after their handshake (the rest
//! are dropped once established), so the hub's state is measured, not the
//! spokes'. Those live spokes sit at the END of the hub's peer list, the
//! worst case for any linear search.
//!
//! ```text
//! cargo run --release -p yipd --example mesh_scale -- --peers 5000 --obf --gate
//! ```
//!
//! Budgets (each a failure under `--gate`): `--max-ratio` (ingress cost vs the
//! small-mesh baseline, default 3), `--max-tick-ratio` (tick cost vs the
//! baseline, default unchecked), `--max-kib-per-peer` (RSS per established
//! peer, default unchecked; includes allocator slack from the dropped
//! spokes, so it over-reports), `--min-established-pct` (default 100),
//! `--max-tick-ns-per-peer` (steady-state tick cost per peer, default
//! unchecked), `--min-handshake-ratio` (hub handshakes/s with N peers over
//! the small mesh's, default unchecked) and `--max-idle-egress-per-peer`
//! (datagrams/s the hub sends per idle peer, default unchecked; set
//! `YIP_REKEY_INTERVAL_MS` below the idle window to include rekeys).
//! The RSS, per-peer tick and idle egress limits apply in both idle phases.
//! `--max-idle-growth-kib-per-peer` bounds the extra RSS between the two
//! settled phases (default unchecked).
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use yip_io::poll::DispatchOut;
use yipd::config::PeerConfig;
use yipd::mode::TunnelMode;
use yipd::peer_manager::PeerManager;

struct Args {
    peers: usize,
    live: usize,
    packets: usize,
    obf: bool,
    gate: bool,
    max_ratio: f64,
    max_tick_ratio: f64,
    max_kib_per_peer: f64,
    max_idle_growth_kib_per_peer: f64,
    min_established_pct: f64,
    max_tick_ns_per_peer: f64,
    max_idle_egress_per_peer: f64,
    min_handshake_ratio: f64,
}

fn parse_args() -> Args {
    let mut a = Args {
        peers: 5_000,
        live: 32,
        packets: 20_000,
        obf: false,
        gate: false,
        max_ratio: 3.0,
        max_tick_ratio: f64::INFINITY,
        max_kib_per_peer: f64::INFINITY,
        max_idle_growth_kib_per_peer: f64::INFINITY,
        min_established_pct: 100.0,
        max_tick_ns_per_peer: f64::INFINITY,
        max_idle_egress_per_peer: f64::INFINITY,
        min_handshake_ratio: 0.0,
    };
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        let mut val = || it.next().unwrap_or_else(|| panic!("{arg} needs a value"));
        match arg.as_str() {
            "--peers" => a.peers = val().parse().expect("--peers"),
            "--live" => a.live = val().parse().expect("--live"),
            "--packets" => a.packets = val().parse().expect("--packets"),
            "--max-ratio" => a.max_ratio = val().parse().expect("--max-ratio"),
            "--max-tick-ratio" => a.max_tick_ratio = val().parse().expect("--max-tick-ratio"),
            "--max-kib-per-peer" => a.max_kib_per_peer = val().parse().expect("--max-kib-per-peer"),
            "--max-idle-growth-kib-per-peer" => {
                a.max_idle_growth_kib_per_peer =
                    val().parse().expect("--max-idle-growth-kib-per-peer");
            }
            "--max-idle-egress-per-peer" => {
                a.max_idle_egress_per_peer = val().parse().expect("--max-idle-egress-per-peer");
            }
            "--max-tick-ns-per-peer" => {
                a.max_tick_ns_per_peer = val().parse().expect("--max-tick-ns-per-peer");
            }
            "--min-handshake-ratio" => {
                a.min_handshake_ratio = val().parse().expect("--min-handshake-ratio");
            }
            "--min-established-pct" => {
                a.min_established_pct = val().parse().expect("--min-established-pct");
            }
            "--obf" => a.obf = true,
            "--gate" => a.gate = true,
            other => panic!("unknown argument {other}"),
        }
    }
    a.live = a.live.clamp(1, a.peers.max(1));
    a
}

/// Linux reports VmRSS in KiB. Keep that unit for both per-peer gates.
fn rss_kib() -> f64 {
    std::fs::read_to_string("/proc/self/status")
        .unwrap_or_default()
        .lines()
        .find_map(|l| l.strip_prefix("VmRSS:"))
        .and_then(|v| v.split_whitespace().next())
        .and_then(|kb| kb.parse().ok())
        .unwrap_or(0.0)
}

fn rss_growth_kib(start_kib: f64) -> f64 {
    (rss_kib() - start_kib).max(0.0)
}

fn count_f64(count: usize) -> f64 {
    f64::from(u32::try_from(count).expect("mesh count fits u32"))
}

fn udp_out(out: &DispatchOut<'_>) -> Vec<Vec<u8>> {
    match out {
        DispatchOut::Udp(e) | DispatchOut::Both(_, e) | DispatchOut::TunBatchThenUdp(_, e) => {
            e.iter().map(|d| d.bytes.clone()).collect()
        }
        _ => Vec::new(),
    }
}

fn delivered(out: &DispatchOut<'_>) -> usize {
    match out {
        DispatchOut::Tun(_) | DispatchOut::Both(_, _) => 1,
        DispatchOut::TunBatch(b) | DispatchOut::TunBatchThenUdp(b, _) => b.len(),
        _ => 0,
    }
}

struct Spoke {
    pm: PeerManager,
    ep: SocketAddr,
    packet: Vec<u8>,
}

fn endpoint(i: usize) -> SocketAddr {
    let [_, a, b, c] = u32::try_from(i).expect("peer index fits u32").to_be_bytes();
    SocketAddr::from(([10, a, b, c], 40_000))
}

const HUB_EP: ([u8; 4], u16) = ([192, 0, 2, 1], 443);

/// Ingress measurements per mesh; the gate takes the ratio of the medians.
const INGRESS_ROUNDS: usize = 5;

/// The median of `xs` (the mean of the middle two for an even count).
fn median(xs: &[f64]) -> f64 {
    let mut v = xs.to_vec();
    v.sort_by(f64::total_cmp);
    match v.len() {
        0 => 0.0,
        n if n % 2 == 1 => v[n / 2],
        n => (v[n / 2 - 1] + v[n / 2]) / 2.0,
    }
}

/// Datagrams to the hub one spoke's handshake may take: the Init, and the
/// Init that carries the hub's cookie. More means the exchange loops.
const MAX_ROUNDS: usize = 4;

fn is_established(pm: &PeerManager) -> bool {
    pm.list_peers()
        .iter()
        .any(|p| p.state.eq_ignore_ascii_case("established"))
}

fn pq_public(private: &[u8; 32]) -> Vec<u8> {
    let (ek, _) = yip_crypto::derive_pq_keypair(private, yip_crypto::PqKemAlgorithm::MlKem768);
    ek.as_bytes().to_vec()
}

/// An IPv6 packet from `src` to `dst` overlay addresses with a 24-byte
/// payload (next header 59, "no next header").
fn inner_packet(src: std::net::Ipv6Addr, dst: std::net::Ipv6Addr) -> Vec<u8> {
    let payload = 24u16;
    let mut p = vec![0u8; 40 + usize::from(payload)];
    p[0] = 0x60;
    p[4..6].copy_from_slice(&payload.to_be_bytes());
    p[6] = 59;
    p[7] = 64;
    p[8..24].copy_from_slice(&src.octets());
    p[24..40].copy_from_slice(&dst.octets());
    p
}

struct Mesh {
    hub: PeerManager,
    live: Vec<Spoke>,
    handshake_time: Duration,
    established: usize,
    /// Handshakes that took a second round trip: the hub answered the
    /// first Init with a cookie (its load gate, #566).
    cookie_handshakes: usize,
    /// The first data packet from each spoke that won't be kept live.
    /// Hold these back until the connected-only measurement is complete.
    queued: Vec<(SocketAddr, Vec<Vec<u8>>)>,
    rss_start_kib: f64,
    rss_configured_kib: f64,
    rss_established_kib: f64,
    idle_datagrams_per_sec: f64,
}

/// Build a hub with `n` peers, handshake every spoke, keep the last `live`.
fn build_mesh(n: usize, live: usize, obf: bool) -> Mesh {
    let psk = [0x42u8; 32];
    let hub_kp = yip_crypto::generate_keypair();
    let hub_addr = yip_proto::addr::node_addr(&hub_kp.public);
    let hub_cfg = PeerConfig {
        public_key: hub_kp.public,
        endpoint: Some(SocketAddr::from(HUB_EP)),
        alias: None,
        kem: None,
        pq_public_key: Some(pq_public(&hub_kp.private)),
    };
    let spokes: Vec<_> = (0..n).map(|_| yip_crypto::generate_keypair()).collect();
    let cfgs: Vec<PeerConfig> = spokes
        .iter()
        .enumerate()
        .map(|(i, kp)| PeerConfig {
            public_key: kp.public,
            endpoint: Some(endpoint(i)),
            alias: None,
            kem: None,
            pq_public_key: Some(pq_public(&kp.private)),
        })
        .collect();

    let rss_start_kib = rss_kib();
    let mut hub = PeerManager::new(
        hub_kp.private,
        hub_kp.public,
        &cfgs,
        TunnelMode::L3Tun,
        None,
        None,
        false,
    );
    if obf {
        hub.set_obf_psk(Some(psk));
    }
    drop(cfgs);
    let rss_configured_kib = rss_growth_kib(rss_start_kib);

    let mut live_spokes = Vec::with_capacity(live);
    let mut handshake_time = Duration::ZERO;
    let mut established = 0;
    let mut cookie_handshakes = 0;
    let mut queued = Vec::with_capacity(n);
    for (i, kp) in spokes.iter().enumerate() {
        let mut pm = PeerManager::new(
            kp.private,
            kp.public,
            std::slice::from_ref(&hub_cfg),
            TunnelMode::L3Tun,
            None,
            None,
            false,
        );
        if obf {
            pm.set_obf_psk(Some(psk));
        }
        let ep = endpoint(i);
        let packet = inner_packet(yip_proto::addr::node_addr(&kp.public), hub_addr);
        let mut to_hub: Vec<Vec<u8>> = pm
            .on_tun(&packet, 0)
            .iter()
            .map(|d| d.bytes.clone())
            .collect();
        // Both ways until the spoke is established: every Init arrives at
        // t=0, so past the hub's cookie threshold (#566) its first answer
        // is a cookie and the spoke's retry carries it. The hub's work is
        // timed in every round. What the spoke sends once established (the
        // packet it queued) is held back.
        let mut done_in = None;
        let mut rounds = 0;
        while !to_hub.is_empty() {
            rounds += 1;
            if rounds > MAX_ROUNDS {
                eprintln!(
                    "mesh_scale: spoke {i} still exchanging packets with the hub after {MAX_ROUNDS} rounds"
                );
                std::process::exit(1);
            }
            let mut to_spoke = Vec::new();
            let t = Instant::now();
            for dg in &to_hub {
                to_spoke.extend(udp_out(&hub.on_udp(ep, dg, 0)));
            }
            handshake_time += t.elapsed();
            to_hub.clear();
            for dg in &to_spoke {
                to_hub.extend(udp_out(&pm.on_udp(SocketAddr::from(HUB_EP), dg, 0)));
            }
            if is_established(&pm) {
                done_in = Some(rounds);
                if i + live < n {
                    queued.push((ep, std::mem::take(&mut to_hub)));
                } else {
                    to_hub.clear();
                }
            }
        }
        match done_in {
            Some(1) => established += 1,
            Some(_) => {
                established += 1;
                cookie_handshakes += 1;
            }
            None => {}
        }
        if i + live >= n {
            live_spokes.push(Spoke { pm, ep, packet });
        }
    }
    let rss_established_kib = rss_growth_kib(rss_start_kib);
    Mesh {
        hub,
        live: live_spokes,
        handshake_time,
        established,
        cookie_handshakes,
        queued,
        rss_start_kib,
        rss_configured_kib,
        rss_established_kib,
        idle_datagrams_per_sec: 0.0,
    }
}

/// Hub-side ns per ingress data datagram, spread over the live spokes.
fn ingress_ns(mesh: &mut Mesh, packets: usize, start_ms: u64) -> (f64, usize) {
    let mut hub_time = Duration::ZERO;
    let mut sent = 0usize;
    let mut got = 0usize;
    let mut now = start_ms;
    let n_live = mesh.live.len();
    for k in 0..packets {
        if k % 64 == 0 {
            now += 1;
        }
        let spoke = &mut mesh.live[k % n_live];
        let dgs: Vec<Vec<u8>> = spoke
            .pm
            .on_tun(&spoke.packet.clone(), now)
            .iter()
            .map(|d| d.bytes.clone())
            .collect();
        let t = Instant::now();
        for dg in &dgs {
            got += delivered(&mesh.hub.on_udp(spoke.ep, dg, now));
        }
        hub_time += t.elapsed();
        sent += dgs.len();
    }
    (hub_time.as_secs_f64() * 1e9 / count_f64(sent.max(1)), got)
}

/// Mean `tick` cost, and the datagrams those ticks sent (idle traffic), in
/// steady state: one simulated minute of 50 ms ticks first lets one-off
/// start-up work (MTU probing, the first keepalives) finish.
fn tick_us(mesh: &mut Mesh, ticks: u32, start_ms: u64) -> f64 {
    let settle_until = start_ms + 60_000;
    let mut t_ms = start_ms;
    while t_ms < settle_until {
        let _ = mesh.hub.tick(t_ms);
        t_ms += 50;
    }
    let start_ms = settle_until;
    let t = Instant::now();
    let mut sent = 0usize;
    let mut sizes = std::collections::BTreeMap::new();
    for j in 0..ticks {
        if let Some(out) = mesh.hub.tick(start_ms + 10 * u64::from(j)) {
            sent += out.len();
            for d in out {
                *sizes
                    .entry((d.bytes[0], d.bytes.len() / 100 * 100))
                    .or_insert(0usize) += 1;
            }
        }
    }
    if std::env::var_os("MESH_SIZES").is_some() {
        eprintln!("idle egress by (type, size bucket): {sizes:?}");
    }
    let us = t.elapsed().as_secs_f64() * 1e6 / f64::from(ticks);
    mesh.idle_datagrams_per_sec = count_f64(sent) / (f64::from(ticks) * 0.010);
    us
}

fn main() {
    let args = parse_args();
    let mut failures = Vec::new();
    let mut check = |ok: bool, what: String| {
        println!("  [{}] {what}", if ok { "ok" } else { "FAIL" });
        if !ok {
            failures.push(what);
        }
    };
    println!(
        "mesh_scale: hub with {} peers, {} live spokes, obf={}",
        args.peers, args.live, args.obf
    );

    let mut small = build_mesh(args.live, args.live, args.obf);
    let mut big = build_mesh(args.peers, args.live, args.obf);
    let n = count_f64(args.peers.max(1));
    println!(
        "  {} peers: {} established; configured +{:.1} MiB ({:.0} B/peer), established +{:.1} MiB ({:.0} B/peer)",
        args.peers,
        big.established,
        big.rss_configured_kib / 1024.0,
        big.rss_configured_kib * 1024.0 / n,
        big.rss_established_kib / 1024.0,
        big.rss_established_kib * 1024.0 / n,
    );
    let hs_per_sec = n / big.handshake_time.as_secs_f64().max(1e-9);
    println!(
        "  hub handshakes: {:?} for {} = {hs_per_sec:.0}/s on one core; {} went through a cookie",
        big.handshake_time, args.peers, big.cookie_handshakes
    );
    // Ingress, five rounds of small then big (big then small every other
    // round), each round later on the clock, all before the ticks below.
    let mut small_runs = Vec::with_capacity(INGRESS_ROUNDS);
    let mut big_runs = Vec::with_capacity(INGRESS_ROUNDS);
    let (mut small_got, mut big_got) = (0, 0);
    let round_ms = u64::try_from(args.packets / 64).expect("round duration fits u64") + 10;
    for r in 0..INGRESS_ROUNDS {
        // `ingress_ns` moves the clock 1 ms per 64 packets; rounds follow on.
        let start = 1_000 + u64::try_from(r).expect("round index fits u64") * round_ms;
        let measure = |mesh: &mut Mesh, runs: &mut Vec<f64>, got: &mut usize| {
            let (ns, g) = ingress_ns(mesh, args.packets, start);
            runs.push(ns);
            *got += g;
        };
        if r % 2 == 0 {
            measure(&mut small, &mut small_runs, &mut small_got);
            measure(&mut big, &mut big_runs, &mut big_got);
        } else {
            measure(&mut big, &mut big_runs, &mut big_got);
            measure(&mut small, &mut small_runs, &mut small_got);
        }
    }
    let rounds: Vec<String> = small_runs
        .iter()
        .zip(&big_runs)
        .map(|(s, b)| format!("{s:.0}/{b:.0}"))
        .collect();
    println!(
        "  ingress ns/datagram, {} vs {} peers, {INGRESS_ROUNDS} rounds: {}",
        args.live,
        args.peers,
        rounds.join(", ")
    );
    let small_ns = median(&small_runs);
    let big_ns = median(&big_runs);
    let small_tick = tick_us(&mut small, 200, 10_000);
    println!(
        "  baseline ({} peers): ingress median {small_ns:.0} ns/datagram ({small_got} delivered), tick {small_tick:.1} us",
        args.live
    );
    let big_tick = tick_us(&mut big, 200, 10_000);
    let idle_kib = rss_growth_kib(big.rss_start_kib) / n;
    let ratio = big_ns / small_ns.max(1.0);
    println!(
        "  {} peers: ingress median {big_ns:.0} ns/datagram ({big_got} delivered, {ratio:.2}x baseline), tick {big_tick:.1} us ({:.1}x baseline)",
        args.peers,
        big_tick / small_tick.max(1e-9)
    );

    let established_pct = 100.0 * count_f64(big.established) / n;
    check(
        established_pct >= args.min_established_pct,
        format!(
            "{established_pct:.1}% of peers established (>= {}%)",
            args.min_established_pct
        ),
    );
    let kib_per_peer = big.rss_established_kib / n;
    check(
        kib_per_peer <= args.max_kib_per_peer,
        format!(
            "{kib_per_peer:.0} KiB RSS per established peer (<= {})",
            args.max_kib_per_peer
        ),
    );
    let tick_ns_per_peer = big_tick * 1_000.0 / n;
    check(
        tick_ns_per_peer <= args.max_tick_ns_per_peer,
        format!(
            "steady-state tick {tick_ns_per_peer:.1} ns per peer (<= {})",
            args.max_tick_ns_per_peer
        ),
    );
    let small_hs = count_f64(args.live) / small.handshake_time.as_secs_f64().max(1e-9);
    let hs_ratio = hs_per_sec / small_hs.max(1e-9);
    check(
        hs_ratio >= args.min_handshake_ratio,
        format!("handshakes {hs_per_sec:.0}/s with {} peers vs {small_hs:.0}/s with {} ({hs_ratio:.2}x, >= {})", args.peers, args.live, args.min_handshake_ratio),
    );
    let tick_ratio = big_tick / small_tick.max(1e-9);
    check(
        tick_ratio <= args.max_tick_ratio,
        format!(
            "tick {tick_ratio:.1}x baseline (<= {})",
            args.max_tick_ratio
        ),
    );
    println!(
        "  idle tick egress: {:.0} datagrams/s with {} peers ({:.1}/s per peer); {:.0}/s with {}",
        big.idle_datagrams_per_sec,
        args.peers,
        big.idle_datagrams_per_sec / n,
        small.idle_datagrams_per_sec,
        args.live
    );
    let idle_per_peer = (big.idle_datagrams_per_sec - small.idle_datagrams_per_sec).max(0.0) / n;
    check(
        idle_per_peer <= args.max_idle_egress_per_peer,
        format!(
            "idle egress {idle_per_peer:.2}/s per peer beyond the baseline (<= {})",
            args.max_idle_egress_per_peer
        ),
    );
    check(big_got > 0, "hub delivered inner packets".to_string());
    check(
        ratio <= args.max_ratio,
        format!(
            "ingress with {} peers is {ratio:.2}x the {}-peer baseline, medians of {INGRESS_ROUNDS} (<= {})",
            args.peers, args.live, args.max_ratio
        ),
    );

    // The live spokes already sent data. Count actual inner deliveries
    // from the rest, so a dropped packet can't make the budget look good.
    let mut activated = 0;
    for (ep, dgs) in std::mem::take(&mut big.queued) {
        let mut got = 0;
        for dg in &dgs {
            got += delivered(&big.hub.on_udp(ep, dg, 80_000));
        }
        activated += usize::from(got == 1);
    }
    let expected = big.established.saturating_sub(big.live.len());
    check(
        activated == expected,
        format!("first packet delivered from {activated}/{expected} previously idle spokes"),
    );

    // Include the feedback and repair window right after the burst.
    for now in (80_000..90_000).step_by(50) {
        let _ = big.hub.tick(now);
    }
    // Measure 50 s after settling, covering two keepalive periods and
    // (with the CI rekey interval) the end of an unanswered rekey round.
    // Count all egress, and sample RSS after ticks have run as well.
    let data_tick = tick_us(&mut big, 5_000, 90_000) * 1_000.0 / n;
    let data_idle = big.idle_datagrams_per_sec / n;
    let data_kib = rss_growth_kib(big.rss_start_kib) / n;
    check(
        idle_kib.max(data_kib) <= args.max_kib_per_peer,
        format!(
            "idle RSS per peer: {idle_kib:.0} KiB before data, {data_kib:.0} KiB after (<= {})",
            args.max_kib_per_peer
        ),
    );
    let growth = data_kib - idle_kib;
    check(
        growth <= args.max_idle_growth_kib_per_peer,
        format!(
            "idle after data: {growth:+.1} KiB RSS per peer (growth <= {})",
            args.max_idle_growth_kib_per_peer
        ),
    );
    check(
        data_tick <= args.max_tick_ns_per_peer,
        format!(
            "idle after data: tick {data_tick:.1} ns per peer (<= {})",
            args.max_tick_ns_per_peer
        ),
    );
    check(
        data_idle <= args.max_idle_egress_per_peer,
        format!(
            "idle after data: egress {data_idle:.3}/s per peer (<= {})",
            args.max_idle_egress_per_peer
        ),
    );
    let (_, resumed) = ingress_ns(&mut big, args.live, 200_000);
    check(
        resumed == args.live,
        format!(
            "first packet after idle delivered from {resumed}/{} live spokes",
            args.live
        ),
    );
    if args.gate && !failures.is_empty() {
        eprintln!("mesh_scale: {} budget(s) failed", failures.len());
        std::process::exit(1);
    }
}
