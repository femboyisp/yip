//! The rest of the `yipd` CLI against a scripted control socket: `status`,
//! `peers`, `top`, `ping`, `trace`, `ticket`, `daita`, `routes`,
//! `topology`, `split`, `metrics`, `xdp`, `crypto`, `reload`, `config` and
//! every `--help`. Each test pins the exact requests, stdout, stderr and
//! exit status of the real binary (#437). The same paths are unit-tested in
//! process in `src/main.rs`, where cargo-mutants can see them; these tests
//! keep the bytes the same while the code moves.
#![cfg(unix)]

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixListener;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use yipd::control::{
    ControlResponse, DaemonConfig, HopTrace, LatencyCategory, MeshTopologyGraph, NatProbeResult,
    NatStatus, PeerConfigEntry, PeerCryptoStatus, RelayStatus, RouteEntry, TopologyLink,
    TopologyNode,
};
use yipd::ticket::NetworkTicket;

/// The daemon's reply to a request, by the request's `cmd`; `None` closes
/// the connection without one.
type Daemon = fn(&str) -> Option<ControlResponse>;

/// What a run must have done.
struct Want<'a> {
    requests: &'a [&'a str],
    success: bool,
    stdout: &'a str,
    stderr: &'a str,
}

struct Run {
    requests: Vec<serde_json::Value>,
    success: bool,
    stdout: String,
    stderr: String,
}

/// A daemon on a fresh socket in its own directory, answering by `daemon`
/// and recording each request.
struct FakeDaemon {
    dir: PathBuf,
    path: PathBuf,
    requests: Arc<Mutex<Vec<serde_json::Value>>>,
}

impl FakeDaemon {
    fn start(name: &str, daemon: Daemon) -> Self {
        let dir = std::env::temp_dir().join(format!("yipd-cli-q-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // Give the directory its mode outright, whatever the umask.
        std::fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o700))
            .unwrap();
        let path = dir.join("ctl.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let seen = requests.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { return };
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    continue;
                }
                let req: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
                let cmd = req["cmd"].as_str().unwrap_or_default().to_string();
                seen.lock().unwrap().push(req);
                if let Some(reply) = daemon(&cmd) {
                    let mut w = stream;
                    let _ = w.write_all(
                        format!("{}\n", serde_json::to_string(&reply).unwrap()).as_bytes(),
                    );
                }
            }
        });
        FakeDaemon {
            dir,
            path,
            requests,
        }
    }

    fn requests(&self) -> Vec<serde_json::Value> {
        self.requests.lock().unwrap().clone()
    }
}

impl Drop for FakeDaemon {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Runs `yipd ARGS -c SOCKET` against `daemon`.
fn run(name: &str, args: &[&str], daemon: Daemon) -> Run {
    let d = FakeDaemon::start(name, daemon);
    let out = Command::new(env!("CARGO_BIN_EXE_yipd"))
        .args(args)
        .arg("-c")
        .arg(&d.path)
        .output()
        .expect("run yipd");
    Run {
        requests: d.requests(),
        success: out.status.success(),
        stdout: String::from_utf8(out.stdout).unwrap(),
        stderr: String::from_utf8(out.stderr).unwrap(),
    }
}

fn check(name: &str, args: &[&str], daemon: Daemon, want: Want<'_>) {
    check_run(name, run(name, args, daemon), want);
}

fn check_run(name: &str, r: Run, want: Want<'_>) {
    let requests: Vec<serde_json::Value> = want
        .requests
        .iter()
        .map(|s| serde_json::from_str(s).unwrap())
        .collect();
    assert_eq!(r.requests, requests, "{name}: requests");
    assert_eq!(r.stdout, want.stdout, "{name}: stdout");
    assert_eq!(r.stderr, want.stderr, "{name}: stderr");
    assert_eq!(r.success, want.success, "{name}: success");
}

/// The reply as `--json` prints it.
fn pretty(reply: &ControlResponse) -> String {
    format!("{}\n", serde_json::to_string_pretty(reply).unwrap())
}

fn ack() -> ControlResponse {
    ControlResponse::Ack {
        ok: true,
        message: "done it".into(),
    }
}

fn daemon_err() -> ControlResponse {
    ControlResponse::err("no such peer")
}

fn acks(_: &str) -> Option<ControlResponse> {
    Some(ack())
}

fn errs(_: &str) -> Option<ControlResponse> {
    Some(daemon_err())
}

/// A reply of the wrong kind for every command.
fn odd(_: &str) -> Option<ControlResponse> {
    Some(ControlResponse::Routes {
        ok: true,
        routes: vec![],
    })
}

fn silent(_: &str) -> Option<ControlResponse> {
    None
}

/// Every reply has `ok: false`.
fn not_ok(cmd: &str) -> Option<ControlResponse> {
    let mut r = full(cmd)?;
    set_not_ok(&mut r);
    Some(r)
}

fn set_not_ok(r: &mut ControlResponse) {
    match r {
        ControlResponse::Status { ok, .. }
        | ControlResponse::ListPeers { ok, .. }
        | ControlResponse::DaitaStatus { ok, .. }
        | ControlResponse::Routes { ok, .. }
        | ControlResponse::Topology { ok, .. }
        | ControlResponse::SplitTunnelStatus { ok, .. }
        | ControlResponse::Metrics { ok, .. }
        | ControlResponse::CryptoStatus { ok, .. }
        | ControlResponse::XdpStatus { ok, .. }
        | ControlResponse::Ticket { ok, .. }
        | ControlResponse::Config { ok, .. }
        | ControlResponse::Reload { ok, .. } => *ok = false,
        _ => {}
    }
}

fn peer(n: u8, state: &str) -> yipd::peer_manager::PeerStats {
    yipd::peer_manager::PeerStats {
        public_key: [n; 32],
        alias: None,
        controller_name: None,
        endpoint: Some(format!("192.0.2.{n}:51820").parse().unwrap()),
        node_addr: format!("fd00::{n}").parse().unwrap(),
        state: state.into(),
        last_activity_ms: 5,
        tx_bytes: 2048 * n as u64,
        rx_bytes: 3 * 1024 * 1024,
        tx_packets: 10,
        rx_packets: 20,
        fec_recovered: n as u64,
        transport: "udp".into(),
        rtt_ms: Some(12.0),
        fec_ratio_pct: 25,
        cert_status: "CA valid".into(),
        allowed_ips: vec![],
        path: None,
        name: None,
        name_source: None,
        name_collision: false,
    }
}

fn peers_full() -> Vec<yipd::peer_manager::PeerStats> {
    let mut a = peer(1, "established");
    a.alias = Some("pal".into());
    a.allowed_ips = vec!["10.0.0.0/24".into(), "10.1.0.0/24".into()];
    let mut b = peer(2, "handshaking");
    b.alias = Some(String::new());
    b.endpoint = None;
    b.rtt_ms = None;
    let c = peer(3, "idle");
    vec![a, b, c]
}

fn ticket() -> NetworkTicket {
    let mut t = NetworkTicket::new("Office Mesh", "aabbccddeeff0011", "ExitNode");
    t.endpoint = Some("203.0.113.1:51820".into());
    t
}

/// A finished NAT classification with every part present (#568).
fn nat_full() -> NatStatus {
    let rdv = "198.51.100.1:51821".parse().unwrap();
    NatStatus {
        state: "done".into(),
        nat_type: "symmetric".into(),
        mapping: "address_and_port_dependent".into(),
        filtering: "address_and_port_dependent".into(),
        server: Some(rdv),
        mapped: Some("203.0.113.5:20000".parse().unwrap()),
        port_delta: Some(1),
        predictable: true,
        provisional: false,
        prediction_enabled: true,
        reason: Some("the server has no other address".into()),
        probes: vec![
            NatProbeResult {
                test: "base".into(),
                to: rdv,
                reply_from: rdv,
                sent: 1,
                answered: true,
                mapped: Some("203.0.113.5:20000".parse().unwrap()),
            },
            NatProbeResult {
                test: "change_ip".into(),
                to: rdv,
                reply_from: "198.51.100.2:51821".parse().unwrap(),
                sent: 4,
                answered: false,
                mapped: None,
            },
        ],
        age_ms: Some(65_000),
    }
}

/// The full reply to each command, with every optional part present.
fn full(cmd: &str) -> Option<ControlResponse> {
    Some(match cmd {
        "get_nat_status" => ControlResponse::NatStatus {
            ok: true,
            nat: nat_full(),
        },
        "status" => ControlResponse::Status {
            ok: true,
            version: "9.9.9".into(),
            node_addr: "fd00::1".into(),
            device: "yip0".into(),
            public_key: "abcd".into(),
            listen_port: 51820,
            network_id: "net-1".into(),
            peers_count: 3,
            uptime_secs: 3725,
            ca_status: Some("Threshold CA".into()),
            spsc_queue_drops: 7,
            mesh_ipv4: Some("100.64.0.1".into()),
            relays: vec![
                RelayStatus {
                    id: "relay.example:7000".into(),
                    addr: "192.0.2.7:7000".parse().unwrap(),
                    up: true,
                    last_answer_ms_ago: Some(1500),
                },
                RelayStatus {
                    id: "tls://relay2.example:443".into(),
                    addr: "192.0.2.8:443".parse().unwrap(),
                    up: false,
                    last_answer_ms_ago: None,
                },
            ],
            netmap_key: Some("ab".repeat(32)),
            nat: Some(Box::new(nat_full())),
            exits: Vec::new(),
            routes_not_installed: vec![yip_proto::control::RouteNotInstalled {
                route: "0.0.0.0/0".into(),
                reason: "why".into(),
            }],
            route_warnings: vec!["careful".into()],
            device_name: None,
            network_name: None,
            dns_suffix: None,
            dns_enabled: None,
            dns_served: None,
        },
        "list_peers" => ControlResponse::ListPeers {
            ok: true,
            peers: peers_full(),
        },
        "ping_peer" => ControlResponse::PingPeer {
            ok: true,
            target: "fd00::2".into(),
            endpoint: Some("192.0.2.2:51820".into()),
            sent: 3,
            received: 2,
            packet_loss_pct: Some(33.3),
            min_rtt_ms: Some(1.25),
            avg_rtt_ms: Some(2.5),
            max_rtt_ms: Some(3.75),
            stddev_rtt_ms: Some(0.5),
            samples: vec![1.25, 3.75],
            replies: vec![],
            hint: None,
        },
        "trace_path" => ControlResponse::TracePath {
            ok: true,
            target: "fd00::3".into(),
            reachable: true,
            hops: vec![
                HopTrace {
                    hop_index: 1,
                    node_id: "relay-a".into(),
                    endpoint: Some("192.0.2.9:51820".into()),
                    rtt_ms: Some(4.5),
                    is_direct: false,
                    transport: "tls".into(),
                },
                HopTrace {
                    hop_index: 2,
                    node_id: "fd00::3".into(),
                    endpoint: None,
                    rtt_ms: Some(9.25),
                    is_direct: true,
                    transport: "udp".into(),
                },
            ],
            total_rtt_ms: Some(13.75),
            hint: None,
        },
        "create_ticket" => ControlResponse::Ticket {
            ok: true,
            ticket: ticket(),
            uri: "yip://join?ticket=abc".into(),
            qr_terminal: "QR-ART".into(),
        },
        "get_daita_status" => ControlResponse::DaitaStatus {
            ok: true,
            preset: "balanced".into(),
            buckets: vec![256, 512, 1420],
            cover_interval_ms: Some(250),
            cover_burst_max: 4,
            jitter_max_ms: 2,
            authentic_bytes_tx: 5 * 1024 * 1024,
            padding_bytes_tx: 300,
            decoy_packets_tx: 9,
            decoy_bytes_tx: 4096,
            padding_ratio_pct: 12.25,
            shard_note: None,
        },
        "get_routes" => ControlResponse::Routes {
            ok: true,
            routes: vec![
                RouteEntry {
                    prefix: "fd00::2/128".into(),
                    next_hop: "fd00::2".into(),
                    peer_name: "pal".into(),
                    direct: true,
                    relayed: false,
                    mtu: 1400,
                    margin: Some(80),
                    metric: Some(1),
                },
                RouteEntry {
                    prefix: "10.9.0.0/16".into(),
                    next_hop: "fd00::3".into(),
                    peer_name: "far".into(),
                    direct: false,
                    relayed: true,
                    mtu: 1280,
                    margin: Some(120),
                    metric: Some(5),
                },
            ],
        },
        "get_topology" => ControlResponse::Topology {
            ok: true,
            topology: MeshTopologyGraph {
                nodes: vec![
                    TopologyNode {
                        id: "a".into(),
                        label: "me".into(),
                        ip: "fd00::1".into(),
                        is_self: true,
                        is_relay: true,
                        rtt_ms: Some(0.0),
                        kem_algo: "mlkem768".into(),
                        rx_bytes: 0,
                        tx_bytes: 0,
                    },
                    TopologyNode {
                        id: "b".into(),
                        label: "relay".into(),
                        ip: "fd00::2".into(),
                        is_self: false,
                        is_relay: true,
                        rtt_ms: Some(4.25),
                        kem_algo: "mlkem1024".into(),
                        rx_bytes: 1,
                        tx_bytes: 2,
                    },
                    TopologyNode {
                        id: "c".into(),
                        label: "pal".into(),
                        ip: "fd00::3".into(),
                        is_self: false,
                        is_relay: false,
                        rtt_ms: Some(30.5),
                        kem_algo: "none".into(),
                        rx_bytes: 1,
                        tx_bytes: 2,
                    },
                ],
                links: vec![
                    TopologyLink {
                        source: "a".into(),
                        target: "b".into(),
                        direct: true,
                        relayed: false,
                        rtt_ms: Some(4.25),
                        metric: Some(1),
                        latency_category: Some(LatencyCategory::Optimal),
                    },
                    TopologyLink {
                        source: "b".into(),
                        target: "c".into(),
                        direct: false,
                        relayed: true,
                        rtt_ms: Some(26.25),
                        metric: Some(3),
                        latency_category: Some(LatencyCategory::Normal),
                    },
                    TopologyLink {
                        source: "a".into(),
                        target: "c".into(),
                        direct: false,
                        relayed: true,
                        rtt_ms: Some(300.0),
                        metric: Some(9),
                        latency_category: Some(LatencyCategory::Elevated),
                    },
                ],
                total_peers: 2,
                direct_peers: 1,
                relay_peers: 1,
                avg_rtt_ms: Some(17.375),
            },
        },
        "get_split_tunnel" => ControlResponse::SplitTunnelStatus {
            ok: true,
            enabled: true,
            mode: "include".into(),
            cidrs: vec!["10.0.0.0/8".into(), "192.168.0.0/16".into()],
            domains: vec!["example.org".into()],
            apps: vec!["backup.service".into(), "cgroup:jobs/sync".into()],
            blocked_packets: 11,
            blocked_bytes: 2048,
            overlay_packets: 22,
            overlay_bytes: 3 * 1024 * 1024,
        },
        "get_metrics" => ControlResponse::Metrics {
            ok: true,
            metrics: serde_json::from_value(serde_json::json!({
                "uptime_seconds": 61,
                "traffic": {"tx_bytes": 1, "rx_bytes": 2, "tx_packets": 3, "rx_packets": 4, "dropped_packets": 5},
                "fec": {"symbols_tx": 6, "recovered_symbols": 7, "unrecoverable_bursts": 8, "recovery_rate_ratio": 0.5},
                "daita": {"padding_bytes": 9, "decoy_packets": 10, "decoy_bytes": 11, "padding_ratio": 0.25},
                "crypto": {"handshakes": 12, "handshake_failures": 13, "rekeys": 14, "current_epoch": 15},
                "split_tunnel": {"blocked_packets": 16, "blocked_bytes": 17, "overlay_packets": 18, "overlay_bytes": 19},
                "peers": {"active": 1, "total": 2, "list": []}
            }))
            .unwrap(),
            prometheus: "yip_up 1\nyip_peers 2\n".into(),
        },
        "get_crypto_status" => ControlResponse::CryptoStatus {
            ok: true,
            sessions: vec![
                PeerCryptoStatus {
                    peer: "0123456789abcdef0123".into(),
                    node_addr: "fd00::2".into(),
                    session_state: "Established".into(),
                    cipher_suite: "chacha".into(),
                    current_epoch: Some(4),
                    current_epoch_age_secs: Some(30),
                    next_epoch: Some(5),
                    rekey_in_flight: true,
                    send_counter: Some(99),
                    replay_floor: Some(10),
                    replay_latest: Some(20),
                    ..Default::default()
                },
                PeerCryptoStatus {
                    peer: "0123456789abcdef".into(),
                    session_state: "Handshaking".into(),
                    current_epoch: Some(1),
                    replay_floor: Some(3),
                    ..Default::default()
                },
                PeerCryptoStatus {
                    peer: "short".into(),
                    session_state: "Closed".into(),
                    ..Default::default()
                },
            ],
        },
        "get_xdp_status" => ControlResponse::XdpStatus {
            ok: true,
            interface: Some("eth0".into()),
            mode: "native".into(),
            bound_mode: "native".into(),
            attached_mode: "drv".into(),
            zero_copy_supported: true,
            prog_id: Some(42),
            inactive_reason: None,
            queues_count: 4,
            hardware_offload_queues: vec![0, 2],
            umem_slabs: 2,
            umem_chunk_size: 2048,
            umem_total_chunks: 400,
            umem_free_chunks: Some(300),
            fill_ring_drops: 1,
            rx_ring_drops: 2,
            tx_ring_drops: 3,
            completion_ring_drops: 4,
            rx_packets: 5,
            tx_packets: 6,
            rx_bytes: 7,
            tx_bytes: 8,
            path: Default::default(),
            zero_copy_refused: None,
        },
        "get_config" => ControlResponse::Config {
            ok: true,
            config: DaemonConfig {
                device: "yip0".into(),
                listen: Some("0.0.0.0:51820".into()),
                public_key: Some("abcd".into()),
                rendezvous: Some("rdv.example:443".into()),
                network_id: Some("net-1".into()),
                peers: vec![
                    PeerConfigEntry {
                        public_key: "k1".into(),
                        endpoint: Some("192.0.2.1:51820".into()),
                        alias: Some("pal".into()),
                        transport: Some("tls".into()),
                        ..Default::default()
                    },
                    PeerConfigEntry {
                        public_key: "k2".into(),
                        ..Default::default()
                    },
                ],
                fec: Some(
                    serde_json::from_value(serde_json::json!({
                        "preset": "hostile", "redundancy_pct": 30
                    }))
                    .unwrap(),
                ),
                daita: Some(
                    serde_json::from_value(serde_json::json!({
                        "preset": "max", "buckets": [256, 512], "cover_burst_max": 3, "jitter_max_ms": 2
                    }))
                    .unwrap(),
                ),
                split_tunnel: Some(
                    serde_json::from_value(serde_json::json!({
                        "enabled": true, "mode": "exclude", "cidrs": [], "domains": [], "apps": []
                    }))
                    .unwrap(),
                ),
                kem: None,
            },
        },
        "reload" => ControlResponse::Reload {
            ok: true,
            message: "reloaded 2 peers".into(),
            reloaded: true,
        },
        _ => ack(),
    })
}

/// The reply to each command with every optional part left out.
fn bare(cmd: &str) -> Option<ControlResponse> {
    Some(match cmd {
        "get_nat_status" => ControlResponse::NatStatus {
            ok: true,
            nat: NatStatus {
                state: "no_answer".into(),
                nat_type: "unknown".into(),
                mapping: "unknown".into(),
                filtering: "unknown".into(),
                ..Default::default()
            },
        },
        "status" => ControlResponse::Status {
            ok: true,
            version: "9.9.9".into(),
            node_addr: "fd00::1".into(),
            device: "yip0".into(),
            public_key: String::new(),
            listen_port: 0,
            network_id: String::new(),
            peers_count: 0,
            uptime_secs: 5,
            ca_status: None,
            spsc_queue_drops: 0,
            mesh_ipv4: None,
            relays: vec![],
            netmap_key: None,
            nat: None,
            exits: Vec::new(),
            routes_not_installed: Vec::new(),
            route_warnings: Vec::new(),
            device_name: None,
            network_name: None,
            dns_suffix: None,
            dns_enabled: None,
            dns_served: None,
        },
        "list_peers" => ControlResponse::ListPeers {
            ok: true,
            peers: vec![],
        },
        "ping_peer" => ControlResponse::PingPeer {
            ok: true,
            target: "fd00::2".into(),
            endpoint: None,
            sent: 2,
            received: 0,
            packet_loss_pct: Some(100.0),
            min_rtt_ms: None,
            avg_rtt_ms: None,
            max_rtt_ms: None,
            stddev_rtt_ms: None,
            samples: vec![],
            replies: vec![],
            hint: None,
        },
        "trace_path" => ControlResponse::TracePath {
            ok: true,
            target: "fd00::3".into(),
            reachable: false,
            hops: vec![],
            total_rtt_ms: None,
            hint: None,
        },
        "create_ticket" => {
            let mut t = ticket();
            t.endpoint = None;
            ControlResponse::Ticket {
                ok: true,
                ticket: t,
                uri: "yip://join?ticket=abc".into(),
                qr_terminal: String::new(),
            }
        }
        "get_daita_status" => ControlResponse::DaitaStatus {
            ok: true,
            preset: "off".into(),
            buckets: vec![],
            cover_interval_ms: None,
            cover_burst_max: 0,
            jitter_max_ms: 0,
            authentic_bytes_tx: 0,
            padding_bytes_tx: 0,
            decoy_packets_tx: 0,
            decoy_bytes_tx: 0,
            padding_ratio_pct: 0.0,
            shard_note: None,
        },
        "get_routes" => ControlResponse::Routes {
            ok: true,
            routes: vec![],
        },
        "get_topology" => ControlResponse::Topology {
            ok: true,
            topology: MeshTopologyGraph {
                nodes: vec![TopologyNode {
                    label: "me".into(),
                    ip: "fd00::1".into(),
                    is_self: true,
                    ..Default::default()
                }],
                ..Default::default()
            },
        },
        "get_split_tunnel" => ControlResponse::SplitTunnelStatus {
            ok: true,
            enabled: false,
            mode: "exclude".into(),
            cidrs: vec![],
            domains: vec![],
            apps: vec![],
            blocked_packets: 0,
            blocked_bytes: 0,
            overlay_packets: 0,
            overlay_bytes: 0,
        },
        "get_metrics" => {
            let Some(ControlResponse::Metrics { metrics, .. }) = full(cmd) else {
                unreachable!()
            };
            ControlResponse::Metrics {
                ok: true,
                metrics,
                prometheus: "yip_up 1".into(),
            }
        }
        "get_crypto_status" => ControlResponse::CryptoStatus {
            ok: true,
            sessions: vec![],
        },
        "get_xdp_status" => ControlResponse::XdpStatus {
            ok: true,
            interface: None,
            mode: "auto".into(),
            bound_mode: "generic".into(),
            attached_mode: "skb".into(),
            zero_copy_supported: false,
            prog_id: None,
            inactive_reason: None,
            queues_count: 1,
            hardware_offload_queues: vec![],
            umem_slabs: 0,
            umem_chunk_size: 0,
            umem_total_chunks: 0,
            umem_free_chunks: None,
            fill_ring_drops: 0,
            rx_ring_drops: 0,
            tx_ring_drops: 0,
            completion_ring_drops: 0,
            rx_packets: 0,
            tx_packets: 0,
            rx_bytes: 0,
            tx_bytes: 0,
            path: Default::default(),
            zero_copy_refused: Some(
                "busy (Device or resource busy (os error 16)), so bound in copy mode".into(),
            ),
        },
        "get_config" => ControlResponse::Config {
            ok: true,
            config: DaemonConfig {
                device: "yip0".into(),
                ..Default::default()
            },
        },
        "reload" => ControlResponse::Reload {
            ok: false,
            message: "config file has an error".into(),
            reloaded: false,
        },
        _ => ack(),
    })
}

/// `bare`, with AF_XDP not in use (#564): nothing attached, for a reason,
/// and zero-copy claimed supported (the CLI must not show it as in use).
fn xdp_off(cmd: &str) -> Option<ControlResponse> {
    match bare(cmd)? {
        ControlResponse::XdpStatus {
            ok,
            interface,
            mode,
            bound_mode,
            zero_copy_supported,
            queues_count,
            hardware_offload_queues,
            umem_slabs,
            umem_chunk_size,
            umem_total_chunks,
            umem_free_chunks,
            fill_ring_drops,
            rx_ring_drops,
            tx_ring_drops,
            completion_ring_drops,
            rx_packets,
            tx_packets,
            rx_bytes,
            tx_bytes,
            path,
            ..
        } => Some(ControlResponse::XdpStatus {
            ok,
            interface,
            mode,
            bound_mode,
            attached_mode: "none".into(),
            // As an older daemon could say beside a gone program: the CLI
            // still says nothing is in use.
            zero_copy_supported: !zero_copy_supported,
            prog_id: None,
            inactive_reason: Some("AF_XDP setup on a0 failed: no such device".into()),
            queues_count,
            hardware_offload_queues,
            umem_slabs,
            umem_chunk_size,
            umem_total_chunks,
            umem_free_chunks,
            fill_ring_drops,
            rx_ring_drops,
            tx_ring_drops,
            completion_ring_drops,
            rx_packets,
            tx_packets,
            rx_bytes,
            tx_bytes,
            path,
            zero_copy_refused: None,
        }),
        other => Some(other),
    }
}

#[test]
fn every_fixture_reads_back_as_itself() {
    // The reply enum is untagged: a fixture that reads back as another
    // variant would test the wrong path.
    for cmd in [
        "status",
        "list_peers",
        "ping_peer",
        "trace_path",
        "create_ticket",
        "get_daita_status",
        "get_routes",
        "get_topology",
        "get_split_tunnel",
        "get_metrics",
        "get_crypto_status",
        "get_xdp_status",
        "get_nat_status",
        "get_config",
        "reload",
        "ack",
    ] {
        for (which, r) in [
            ("full", full(cmd)),
            ("bare", bare(cmd)),
            ("xdp_off", xdp_off(cmd)),
            ("not_ok", not_ok(cmd)),
        ] {
            let r = r.unwrap();
            let back: ControlResponse =
                serde_json::from_str(&serde_json::to_string(&r).unwrap()).unwrap();
            assert_eq!(back, r, "{which} {cmd}");
        }
    }
}

#[test]
fn status() {
    check(
        "status-full",
        &["status"],
        full,
        Want {
            requests: &[r#"{"cmd":"status"}"#],
            success: true,
            stdout: "\x1b[1;32m●\x1b[0m \x1b[1myipd\x1b[0m v9.9.9\n\
             \x20 Device:     \x1b[1myip0\x1b[0m\n\
             \x20 Mesh IPv6:  \x1b[36mfd00::1\x1b[0m\n\
             \x20 Mesh IPv4:  \x1b[36m100.64.0.1\x1b[0m\n\
             \x20 Public Key: \x1b[33mabcd\x1b[0m\n\
             \x20 Listen:     :51820\n\
             \x20 Network ID: net-1\n\
             \x20 CA Gating:  \x1b[32mThreshold CA\x1b[0m\n\
             \x20 Uptime:     1h 2m 5s\n\
             \x20 Peers:      3 configured\n\
             \x20 Relays:     relay.example:7000 (up), tls://relay2.example:443 (down)\n\
             \x20 Netmap:     \x1b[32mverified\x1b[0m (key abababababababababababababababababababababababababababababababab)\n\
             \x20 NAT:        symmetric (mapping address_and_port_dependent, filtering address_and_port_dependent), public 203.0.113.5:20000, ports predictable\n\
             \x20 Not routed: \x1b[33m0.0.0.0/0: why\x1b[0m\n\
             \x20 Routes:     \x1b[33mcareful\x1b[0m\n\
             \x20 Ring Drops: \x1b[31m7\x1b[0m\n",
            stderr: "",
        },
    );
    check(
        "status-bare",
        &["status"],
        bare,
        Want {
            requests: &[r#"{"cmd":"status"}"#],
            success: true,
            stdout: "\x1b[1;32m●\x1b[0m \x1b[1myipd\x1b[0m v9.9.9\n\
             \x20 Device:     \x1b[1myip0\x1b[0m\n\
             \x20 Mesh IPv6:  \x1b[36mfd00::1\x1b[0m\n\
             \x20 CA Gating:  \x1b[33munknown (daemon did not report it)\x1b[0m\n\
             \x20 Uptime:     5s\n\
             \x20 Peers:      0 configured\n",
            stderr: "",
        },
    );
    check(
        "status-json",
        &["status", "--json"],
        full,
        Want {
            requests: &[r#"{"cmd":"status"}"#],
            success: true,
            stdout: &pretty(&full("status").unwrap()),
            stderr: "",
        },
    );
    check(
        "status-err",
        &["status"],
        errs,
        Want {
            requests: &[r#"{"cmd":"status"}"#],
            success: false,
            stdout: "",
            stderr: "Error: Custom { kind: Other, error: \"no such peer\" }\n",
        },
    );
    check(
        "status-not-ok",
        &["status"],
        not_ok,
        Want {
            requests: &[r#"{"cmd":"status"}"#],
            success: false,
            stdout: "",
            stderr: "Error: Custom { kind: Other, error: \"daemon reported status error\" }\n",
        },
    );
    check(
        "status-odd",
        &["status"],
        odd,
        Want {
            requests: &[r#"{"cmd":"status"}"#],
            success: false,
            stdout: "",
            stderr:
                "Error: Custom { kind: Other, error: \"unexpected response format from daemon\" }\n",
        },
    );
    check(
        "status-silent",
        &["status"],
        silent,
        Want {
            requests: &[r#"{"cmd":"status"}"#],
            success: false,
            stdout: "",
            stderr: "Error: Custom { kind: Other, error: \"empty response received from yipd daemon\" }\n",
        },
    );
}

#[test]
fn status_without_a_daemon() {
    let out = Command::new(env!("CARGO_BIN_EXE_yipd"))
        .args(["status", "-c", "/nonexistent/yipd-cli-q.sock"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert_eq!(out.stdout, b"");
    assert!(
        String::from_utf8(out.stderr).unwrap().starts_with(
            "Error: Custom { kind: Other, error: \"failed to connect to yipd control socket at /nonexistent/yipd-cli-q.sock: "
        )
    );
}

#[test]
fn peers() {
    check("peers-full", &["peers"], full, Want {
        requests: &[r#"{"cmd":"list_peers"}"#],
        success: true,
        stdout: "\x1b[1;4mPEER                                    ENDPOINT               RTT      STATE         TRANSPORT        CERT       TX / RX                  FEC PARITY FEC RECOVERED\x1b[0m\n\
         fd00::1 (pal)                           192.0.2.1:51820        12 ms    \x1b[32mestablished\x1b[0m   udp              \x1b[32mCA valid\x1b[0m   2.0 KiB / 3.00 MiB       25%        1 pkts      \n\
         \x20 allowed_ips: 10.0.0.0/24, 10.1.0.0/24\n\
         fd00::2                                 none                   --       \x1b[33mhandshaking\x1b[0m   udp              \x1b[32mCA valid\x1b[0m   4.0 KiB / 3.00 MiB       25%        2 pkts      \n\
         fd00::3                                 192.0.2.3:51820        12 ms    \x1b[90midle\x1b[0m          udp              \x1b[32mCA valid\x1b[0m   6.0 KiB / 3.00 MiB       25%        3 pkts      \n",
        stderr: "",
    });
    check(
        "peers-empty",
        &["peers"],
        bare,
        Want {
            requests: &[r#"{"cmd":"list_peers"}"#],
            success: true,
            stdout: "No peers currently configured.\n",
            stderr: "",
        },
    );
    check(
        "peers-json",
        &["peers", "--json"],
        full,
        Want {
            requests: &[r#"{"cmd":"list_peers"}"#],
            success: true,
            stdout: &pretty(&full("list_peers").unwrap()),
            stderr: "",
        },
    );
    check(
        "peers-err",
        &["peers"],
        errs,
        Want {
            requests: &[r#"{"cmd":"list_peers"}"#],
            success: false,
            stdout: "",
            stderr: "Error: Custom { kind: Other, error: \"no such peer\" }\n",
        },
    );
    check(
        "peers-not-ok",
        &["peers"],
        not_ok,
        Want {
            requests: &[r#"{"cmd":"list_peers"}"#],
            success: false,
            stdout: "",
            stderr:
                "Error: Custom { kind: Other, error: \"daemon reported error listing peers\" }\n",
        },
    );
    check(
        "peers-odd",
        &["peers"],
        odd,
        Want {
            requests: &[r#"{"cmd":"list_peers"}"#],
            success: false,
            stdout: "",
            stderr:
                "Error: Custom { kind: Other, error: \"unexpected response format from daemon\" }\n",
        },
    );
}

#[test]
fn ping() {
    check(
        "ping-full",
        &["ping", "fd00::2", "-n", "3", "-W", "500"],
        full,
        Want {
            requests: &[
                r#"{"cmd":"ping_peer","count":3,"peer_node_id":"fd00::2","timeout_ms":500}"#,
            ],
            success: true,
            stdout: "\x1b[1mPING\x1b[0m \x1b[36mfd00::2\x1b[0m (192.0.2.2:51820): echo probes over the session\n\
             reply from fd00::2: seq=1 time=1.250 ms\n\
             reply from fd00::2: seq=2 time=3.750 ms\n\
             \n\
             --- fd00::2 ping statistics ---\n\
             3 probes transmitted, 2 received, \x1b[31m33.3% packet loss\x1b[0m\n\
             rtt min/avg/max/stddev = 1.25/2.50/3.75/0.50 ms\n",
            stderr: "",
        },
    );
    check(
        "ping-timeouts",
        &["ping", "fd00::2", "--count", "2", "--timeout", "100"],
        bare,
        Want {
            requests: &[
                r#"{"cmd":"ping_peer","count":2,"peer_node_id":"fd00::2","timeout_ms":100}"#,
            ],
            // No reply: a failing exit status, and nothing more on stderr.
            success: false,
            stdout: "\x1b[1mPING\x1b[0m \x1b[36mfd00::2\x1b[0m (overlay-mesh): echo probes over the session\n\
             Request timeout for seq 1\n\
             Request timeout for seq 2\n\
             \n\
             --- fd00::2 ping statistics ---\n\
             2 probes transmitted, 0 received, \x1b[31m100.0% packet loss\x1b[0m\n",
            stderr: "",
        },
    );
    check(
        "ping-defaults",
        &["ping"],
        full,
        Want {
            requests: &[r#"{"cmd":"ping_peer","count":4,"peer_node_id":"","timeout_ms":2000}"#],
            success: true,
            stdout: "\x1b[1mPING\x1b[0m \x1b[36mfd00::2\x1b[0m (192.0.2.2:51820): echo probes over the session\n\
         reply from fd00::2: seq=1 time=1.250 ms\n\
         reply from fd00::2: seq=2 time=3.750 ms\n\
         \n\
         --- fd00::2 ping statistics ---\n\
         3 probes transmitted, 2 received, \x1b[31m33.3% packet loss\x1b[0m\n\
         rtt min/avg/max/stddev = 1.25/2.50/3.75/0.50 ms\n",
            stderr: "",
        },
    );
    check(
        "ping-json",
        &["ping", "fd00::2", "--json"],
        full,
        Want {
            requests: &[
                r#"{"cmd":"ping_peer","count":4,"peer_node_id":"fd00::2","timeout_ms":2000}"#,
            ],
            success: true,
            stdout: &pretty(&full("ping_peer").unwrap()),
            stderr: "",
        },
    );
    check(
        "ping-err",
        &["ping", "fd00::2"],
        errs,
        Want {
            requests: &[
                r#"{"cmd":"ping_peer","count":4,"peer_node_id":"fd00::2","timeout_ms":2000}"#,
            ],
            success: false,
            stdout: "",
            stderr: "\x1b[1;31m✗\x1b[0m Error: no such peer\n",
        },
    );
    check(
        "ping-odd",
        &["ping", "fd00::2"],
        odd,
        Want {
            requests: &[
                r#"{"cmd":"ping_peer","count":4,"peer_node_id":"fd00::2","timeout_ms":2000}"#,
            ],
            success: false,
            stdout: "",
            stderr:
                "Error: Custom { kind: Other, error: \"unexpected response format from daemon\" }\n",
        },
    );
    check(
        "ping-loss-0",
        &["ping", "x"],
        |_| {
            Some(ControlResponse::PingPeer {
                ok: true,
                target: "x".into(),
                endpoint: None,
                sent: 1,
                received: 1,
                packet_loss_pct: Some(0.0),
                min_rtt_ms: Some(1.0),
                avg_rtt_ms: None,
                max_rtt_ms: Some(1.0),
                stddev_rtt_ms: Some(0.0),
                samples: vec![1.0],
                replies: vec![],
                hint: None,
            })
        },
        Want {
            requests: &[r#"{"cmd":"ping_peer","count":4,"peer_node_id":"x","timeout_ms":2000}"#],
            success: true,
            stdout:
                "\x1b[1mPING\x1b[0m \x1b[36mx\x1b[0m (overlay-mesh): echo probes over the session\n\
         reply from x: seq=1 time=1.000 ms\n\
         \n\
         --- x ping statistics ---\n\
         1 probes transmitted, 1 received, \x1b[32m0.0% packet loss\x1b[0m\n",
            stderr: "",
        },
    );
    check(
        "ping-loss-20",
        &["ping", "x"],
        |_| {
            Some(ControlResponse::PingPeer {
                ok: true,
                target: "x".into(),
                endpoint: None,
                sent: 5,
                received: 4,
                packet_loss_pct: Some(20.0),
                min_rtt_ms: None,
                avg_rtt_ms: None,
                max_rtt_ms: None,
                stddev_rtt_ms: None,
                samples: vec![1.0, 2.0, 3.0, 4.0],
                replies: vec![],
                hint: None,
            })
        },
        Want {
            requests: &[r#"{"cmd":"ping_peer","count":4,"peer_node_id":"x","timeout_ms":2000}"#],
            success: true,
            stdout:
                "\x1b[1mPING\x1b[0m \x1b[36mx\x1b[0m (overlay-mesh): echo probes over the session\n\
         reply from x: seq=1 time=1.000 ms\n\
         reply from x: seq=2 time=2.000 ms\n\
         reply from x: seq=3 time=3.000 ms\n\
         reply from x: seq=4 time=4.000 ms\n\
         \n\
         --- x ping statistics ---\n\
         5 probes transmitted, 4 received, \x1b[31m20.0% packet loss\x1b[0m\n",
            stderr: "",
        },
    );
    check(
        "ping-loss-19",
        &["ping", "x"],
        |_| {
            Some(ControlResponse::PingPeer {
                ok: true,
                target: "x".into(),
                endpoint: None,
                sent: 5,
                received: 4,
                packet_loss_pct: Some(19.9),
                min_rtt_ms: None,
                avg_rtt_ms: None,
                max_rtt_ms: None,
                stddev_rtt_ms: None,
                samples: vec![1.0],
                replies: vec![],
                hint: None,
            })
        },
        Want {
            requests: &[r#"{"cmd":"ping_peer","count":4,"peer_node_id":"x","timeout_ms":2000}"#],
            success: true,
            stdout:
                "\x1b[1mPING\x1b[0m \x1b[36mx\x1b[0m (overlay-mesh): echo probes over the session\n\
         reply from x: seq=1 time=1.000 ms\n\
         \n\
         --- x ping statistics ---\n\
         5 probes transmitted, 4 received, \x1b[33m19.9% packet loss\x1b[0m\n",
            stderr: "",
        },
    );
}

#[test]
fn trace() {
    check("trace-full", &["trace", "fd00::3"], full, Want {
        requests: &[r#"{"cmd":"trace_path","peer_node_id":"fd00::3"}"#],
        success: true,
        stdout: "traceroute to fd00::3 (2 hops max):\n\
         \x20 1  relay-a          (192.0.2.9:51820)  4.50 ms  \x1b[33m[RELAYED]\x1b[0m via \x1b[1;34mtls\x1b[0m\n\
         \x20 2  fd00::3          (overlay-internal)  9.25 ms  \x1b[32m[DIRECT]\x1b[0m via \x1b[1;34mudp\x1b[0m\n\
         Trace complete: 13.75 ms total circuit latency\n",
        stderr: "",
    });
    check(
        "trace-unreachable",
        &["traceroute", "fd00::3"],
        bare,
        Want {
            requests: &[r#"{"cmd":"trace_path","peer_node_id":"fd00::3"}"#],
            success: false,
            stdout: "traceroute to fd00::3 (1 hops max):\n\
         \x20 \x1b[1;31m* * * not probed\x1b[0m\n",
            stderr: "",
        },
    );
    check(
        "trace-json",
        &["trace", "fd00::3", "--json"],
        full,
        Want {
            requests: &[r#"{"cmd":"trace_path","peer_node_id":"fd00::3"}"#],
            success: true,
            stdout: &pretty(&full("trace_path").unwrap()),
            stderr: "",
        },
    );
    check(
        "trace-err",
        &["trace", "fd00::3"],
        errs,
        Want {
            requests: &[r#"{"cmd":"trace_path","peer_node_id":"fd00::3"}"#],
            success: false,
            stdout: "",
            stderr: "\x1b[1;31m✗\x1b[0m Error: no such peer\n",
        },
    );
    check(
        "trace-odd",
        &["trace"],
        odd,
        Want {
            requests: &[r#"{"cmd":"trace_path","peer_node_id":""}"#],
            success: false,
            stdout: "",
            stderr:
                "Error: Custom { kind: Other, error: \"unexpected response format from daemon\" }\n",
        },
    );
}

/// The card `ticket create` and `ticket show` print, with no QR code.
fn ticket_card(t: &NetworkTicket, uri: &str) -> String {
    let endpoint = match &t.endpoint {
        Some(ep) => format!("  Endpoint:      {ep}\n"),
        None => String::new(),
    };
    format!(
        "\x1b[1;38;5;208m●\x1b[0m \x1b[1mYip Network Invitation Ticket\x1b[0m\n\
         \x20 Network Name:  \x1b[1m{}\x1b[0m\n\
         \x20 Network ID:    \x1b[1;36m{}\x1b[0m\n\
         \x20 Route Mode:    \x1b[1;32m{}\x1b[0m\n\
         {endpoint}\
         \n\x1b[1mInvitation URI:\x1b[0m\n  \x1b[4;34m{uri}\x1b[0m\n\n\
         \x1b[1mBase64 Payload:\x1b[0m\n  {}\n",
        t.name,
        t.network_id,
        t.route_mode,
        t.to_base64().unwrap()
    )
}

const TICKET_USAGE: &str = "Usage: yipctl ticket <create|show> [ARGS] [OPTIONS]\n";

#[test]
fn ticket_is_a_subcommand_of_both_binaries() {
    let card = ticket_card(&ticket(), "yip://join?ticket=abc");
    // `yipd ticket create` asks the daemon for a ticket and prints it.
    check(
        "ticket-create",
        &["ticket", "create", "--no-qr"],
        full,
        Want {
            requests: &[r#"{"cmd":"create_ticket","name":null,"route_mode":null,"endpoint":null}"#],
            success: true,
            stdout: &card,
            stderr: "",
        },
    );
    check(
        "ticket-create-qr",
        &[
            "ticket",
            "create",
            "--name",
            "N",
            "-m",
            "ExitNode",
            "-e",
            "1.2.3.4:5",
        ],
        full,
        Want {
            requests: &[
                r#"{"cmd":"create_ticket","name":"N","route_mode":"ExitNode","endpoint":"1.2.3.4:5"}"#,
            ],
            success: true,
            stdout: &format!("QR-ART\n\n{card}"),
            stderr: "",
        },
    );
    // `yipd ticket show` reads a ticket without a daemon.
    let t = ticket();
    let uri = t.to_uri().unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_yipd"))
        .args(["ticket", "show", &uri, "--no-qr"])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(out.stderr, b"");
    assert_eq!(
        String::from_utf8(out.stdout).unwrap(),
        ticket_card(&t, &uri)
    );
    // `--help` is the subcommand's, not an unrecognised daemon option.
    let out = Command::new(env!("CARGO_BIN_EXE_yipd"))
        .args(["ticket", "--help"])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(String::from_utf8(out.stdout)
        .unwrap()
        .starts_with(TICKET_USAGE));
    // yipctl reaches the same code.
    let d = FakeDaemon::start("yipctl-ticket", full);
    let out = Command::new(env!("CARGO_BIN_EXE_yipd"))
        .arg0("yipctl")
        .args(["ticket", "create", "--no-qr", "-c"])
        .arg(&d.path)
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(out.stderr, b"");
    assert_eq!(String::from_utf8(out.stdout).unwrap(), card);
    assert_eq!(d.requests().len(), 1);
    let out = yipctl(&["ticket", "show", &uri, "--no-qr"]);
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8(out.stdout).unwrap(),
        ticket_card(&t, &uri)
    );
    let out = yipctl(&["ticket", "--help"]);
    assert!(out.status.success());
    assert!(String::from_utf8(out.stdout)
        .unwrap()
        .starts_with(TICKET_USAGE));
}

#[test]
fn ticket_errors_reach_the_binary_as_they_do_in_process() {
    let out = yipctl(&["ticket", "bogus"]);
    assert!(!out.status.success());
    assert_eq!(out.stdout, b"");
    assert_eq!(
        String::from_utf8(out.stderr).unwrap(),
        "Unknown ticket action: bogus\n\
         Error: Custom { kind: InvalidInput, error: \"unknown ticket action (expected 'create' or 'show')\" }\n"
    );
    let out = yipctl(&["ticket", "show"]);
    assert!(!out.status.success());
    assert_eq!(
        String::from_utf8(out.stderr).unwrap(),
        "Usage: yipctl ticket show <TICKET_OR_URI> [OPTIONS]\n\
         Error: Custom { kind: InvalidInput, error: \"missing ticket or URI payload\" }\n"
    );
}

#[test]
fn daita() {
    check(
        "daita-status",
        &["daita"],
        full,
        Want {
            requests: &[r#"{"cmd":"get_daita_status"}"#],
            success: true,
            stdout: "\x1b[1;38;5;208m●\x1b[0m \x1b[1mDAITA Traffic Defense Controller\x1b[0m\n\
         \x20 Preset:              \x1b[1;36mbalanced\x1b[0m\n\
         \x20 Quantization Buckets: \x1b[1;32m256B, 512B, 1420B\x1b[0m\n\
         \x20 Cover Interval:      250 ms\n\
         \x20 Burst Ceiling:       4 pkts\n\
         \x20 Max Egress Jitter:   2 ms\n\
         \x20 Authentic Data:      5.00 MiB (5242880 B)\n\
         \x20 Padding Overhead:    300 B (300 B)\n\
         \x20 Decoy Cover Bursts:  9 pkts / 4.0 KiB (4096 B)\n\
         \x20 Padding Ratio:       \x1b[1;38;5;48m12.2%\x1b[0m\n",
            stderr: "",
        },
    );
    check(
        "daita-status-bare",
        &["daita", "status"],
        bare,
        Want {
            requests: &[r#"{"cmd":"get_daita_status"}"#],
            success: true,
            stdout: "\x1b[1;38;5;208m●\x1b[0m \x1b[1mDAITA Traffic Defense Controller\x1b[0m\n\
         \x20 Preset:              \x1b[1;36moff\x1b[0m\n\
         \x20 Quantization Buckets: \x1b[1;32mnone (raw wire size)\x1b[0m\n\
         \x20 Cover Interval:      disabled\n\
         \x20 Burst Ceiling:       0 pkts\n\
         \x20 Max Egress Jitter:   0 ms\n\
         \x20 Authentic Data:      0 B (0 B)\n\
         \x20 Padding Overhead:    0 B (0 B)\n\
         \x20 Decoy Cover Bursts:  0 pkts / 0 B (0 B)\n\
         \x20 Padding Ratio:       \x1b[1;38;5;48m0.0%\x1b[0m\n",
            stderr: "",
        },
    );
    check(
        "daita-status-json",
        &["daita", "status", "--json"],
        full,
        Want {
            requests: &[r#"{"cmd":"get_daita_status"}"#],
            success: true,
            stdout: &pretty(&full("get_daita_status").unwrap()),
            stderr: "",
        },
    );
    check(
        "daita-status-err",
        &["daita"],
        errs,
        Want {
            requests: &[r#"{"cmd":"get_daita_status"}"#],
            success: false,
            stdout: "",
            stderr: "Error: Custom { kind: Other, error: \"no such peer\" }\n",
        },
    );
    check(
        "daita-status-not-ok",
        &["daita"],
        not_ok,
        Want {
            requests: &[r#"{"cmd":"get_daita_status"}"#],
            success: false,
            stdout: "",
            stderr:
                "Error: Custom { kind: Other, error: \"daemon reported DAITA status error\" }\n",
        },
    );
    check(
        "daita-status-odd",
        &["daita"],
        odd,
        Want {
            requests: &[r#"{"cmd":"get_daita_status"}"#],
            success: false,
            stdout: "",
            stderr:
                "Error: Custom { kind: Other, error: \"unexpected response format from daemon\" }\n",
        },
    );
    check(
        "daita-set",
        &[
            "daita",
            "set",
            "-p",
            "max",
            "--buckets",
            "256, 512,,1420",
            "--cover-interval",
            "250",
            "--burst",
            "4",
            "--jitter",
            "2",
        ],
        acks,
        Want {
            requests: &[
                r#"{"buckets":[256,512,1420],"cmd":"set_daita_config","cover_burst_max":4,"cover_interval_ms":250,"jitter_max_ms":2,"preset":"max"}"#,
            ],
            success: true,
            stdout: "\x1b[1;32m✓\x1b[0m done it\n",
            stderr: "",
        },
    );
    check(
        "daita-set-none",
        &["daita", "set", "--cover-burst", "1"],
        acks,
        Want {
            requests: &[
                r#"{"buckets":null,"cmd":"set_daita_config","cover_burst_max":1,"cover_interval_ms":null,"jitter_max_ms":null,"preset":null}"#,
            ],
            success: true,
            stdout: "\x1b[1;32m✓\x1b[0m done it\n",
            stderr: "",
        },
    );
    check(
        "daita-set-err",
        &["daita", "set"],
        errs,
        Want {
            requests: &[
                r#"{"buckets":null,"cmd":"set_daita_config","cover_burst_max":null,"cover_interval_ms":null,"jitter_max_ms":null,"preset":null}"#,
            ],
            success: false,
            stdout: "",
            stderr: "Error: Custom { kind: Other, error: \"no such peer\" }\n",
        },
    );
    check(
        "daita-set-odd",
        &["daita", "set"],
        odd,
        Want {
            requests: &[
                r#"{"buckets":null,"cmd":"set_daita_config","cover_burst_max":null,"cover_interval_ms":null,"jitter_max_ms":null,"preset":null}"#,
            ],
            success: false,
            stdout: "",
            stderr:
                "Error: Custom { kind: Other, error: \"unexpected response format from daemon\" }\n",
        },
    );
    check(
        "daita-bogus",
        &["daita", "bogus"],
        acks,
        Want {
            requests: &[],
            success: false,
            stdout: "",
            stderr: "Unknown daita action: bogus\n\
         Error: Custom { kind: InvalidInput, error: \"unknown daita action: bogus\" }\n",
        },
    );
}

#[test]
fn routes_and_topology() {
    check("routes", &["routes"], full, Want {
        requests: &[r#"{"cmd":"get_routes"}"#],
        success: true,
        stdout: "\x1b[1;38;5;208m●\x1b[0m \x1b[1mActive Overlay Routing Table\x1b[0m (2 routes)\n\
         \x20 PREFIX                               NEXT_HOP                 PEER               KIND     MTU    MARGIN   METRIC\n\
         \x20 ----------------------------------------------------------------------------------------------------------------\n\
         \x20 fd00::2/128                          fd00::2                  pal                \x1b[1;32mDirect\x1b[0m 1400   80       1     \n\
         \x20 10.9.0.0/16                          fd00::3                  far                \x1b[1;33mRelayed\x1b[0m 1280   120      5     \n",
        stderr: "",
    });
    check(
        "routes-empty",
        &["routes"],
        bare,
        Want {
            requests: &[r#"{"cmd":"get_routes"}"#],
            success: true,
            stdout:
                "\x1b[1;38;5;208m●\x1b[0m \x1b[1mActive Overlay Routing Table\x1b[0m (0 routes)\n\
         \x20 No active routes established.\n",
            stderr: "",
        },
    );
    check(
        "routes-json",
        &["routes", "--json"],
        full,
        Want {
            requests: &[r#"{"cmd":"get_routes"}"#],
            success: true,
            stdout: &pretty(&full("get_routes").unwrap()),
            stderr: "",
        },
    );
    check(
        "routes-err",
        &["routes"],
        errs,
        Want {
            requests: &[r#"{"cmd":"get_routes"}"#],
            success: false,
            stdout: "",
            stderr: "Error: Custom { kind: Other, error: \"no such peer\" }\n",
        },
    );
    check(
        "routes-not-ok",
        &["routes"],
        not_ok,
        Want {
            requests: &[r#"{"cmd":"get_routes"}"#],
            success: false,
            stdout: "",
            stderr: "Error: Custom { kind: Other, error: \"daemon reported routes error\" }\n",
        },
    );
    check(
        "routes-odd",
        &["routes"],
        |_| Some(ack()),
        Want {
            requests: &[r#"{"cmd":"get_routes"}"#],
            success: false,
            stdout: "",
            stderr:
                "Error: Custom { kind: Other, error: \"unexpected response format from daemon\" }\n",
        },
    );
    check("topology", &["topology"], full, Want {
        requests: &[r#"{"cmd":"get_topology"}"#],
        success: true,
        stdout: "\x1b[1;38;5;208m●\x1b[0m \x1b[1mMesh Topology Graph\x1b[0m (2 peers: 1 direct, 1 relayed, avg 17.4ms RTT)\n\
         \n\
         \x20 \x1b[1mNodes:\x1b[0m\n\
         \x20   \x1b[1;32m[SELF]\x1b[0m me                   fd00::1                              mlkem768     local\n\
         \x20   \x1b[1;33m[RELAY]\x1b[0m relay                fd00::2                              mlkem1024    4.2ms\n\
         \x20   \x1b[1;36m[PEER]\x1b[0m pal                  fd00::3                              none         30.5ms\n\
         \n\
         \x20 \x1b[1mLinks:\x1b[0m\n\
         \x20   a -> b (Direct P2P, 4.2ms, metric 1, category: \x1b[1;32mOptimal\x1b[0m)\n\
         \x20   b -> c (Relayed, 26.2ms, metric 3, category: \x1b[1;36mNormal\x1b[0m)\n\
         \x20   a -> c (Relayed, 300.0ms, metric 9, category: \x1b[1;31mElevated\x1b[0m)\n",
        stderr: "",
    });
    check("topology-bare", &["topology"], bare, Want {
        requests: &[r#"{"cmd":"get_topology"}"#],
        success: true,
        stdout: "\x1b[1;38;5;208m●\x1b[0m \x1b[1mMesh Topology Graph\x1b[0m (0 peers: 0 direct, 0 relayed, avg -- RTT)\n\
         \n\
         \x20 \x1b[1mNodes:\x1b[0m\n\
         \x20   \x1b[1;32m[SELF]\x1b[0m me                   fd00::1                                           local\n",
        stderr: "",
    });
    check(
        "topology-json",
        &["topology", "--json"],
        full,
        Want {
            requests: &[r#"{"cmd":"get_topology"}"#],
            success: true,
            stdout: &pretty(&full("get_topology").unwrap()),
            stderr: "",
        },
    );
    check(
        "topology-err",
        &["topology"],
        errs,
        Want {
            requests: &[r#"{"cmd":"get_topology"}"#],
            success: false,
            stdout: "",
            stderr: "Error: Custom { kind: Other, error: \"no such peer\" }\n",
        },
    );
    check(
        "topology-not-ok",
        &["topology"],
        not_ok,
        Want {
            requests: &[r#"{"cmd":"get_topology"}"#],
            success: false,
            stdout: "",
            stderr: "Error: Custom { kind: Other, error: \"daemon reported topology error\" }\n",
        },
    );
    check(
        "topology-odd",
        &["topology"],
        odd,
        Want {
            requests: &[r#"{"cmd":"get_topology"}"#],
            success: false,
            stdout: "",
            stderr:
                "Error: Custom { kind: Other, error: \"unexpected response format from daemon\" }\n",
        },
    );
}

#[test]
fn split() {
    check(
        "split-status",
        &["split"],
        full,
        Want {
            requests: &[r#"{"cmd":"get_split_tunnel"}"#],
            success: true,
            stdout: "\x1b[1;38;5;208m●\x1b[0m \x1b[1mSplit-Tunnel Policy Controller\x1b[0m\n\
         \x20 Status:              \x1b[1;32mENABLED\x1b[0m\n\
         \x20 Policy Mode:         \x1b[1;36mINCLUDE\x1b[0m\n\
         \x20 CIDRs (2):           10.0.0.0/8, 192.168.0.0/16\n\
         \x20 Domains/Apps:        example.org / backup.service, cgroup:jobs/sync\n\
         \x20 Blocked (dropped):   11 pkts / 2.0 KiB (2048 B)\n\
         \x20 Overlay Traffic:     22 pkts / 3.00 MiB (3145728 B)\n",
            stderr: "",
        },
    );
    check(
        "split-status-bare",
        &["split-tunnel", "status"],
        bare,
        Want {
            requests: &[r#"{"cmd":"get_split_tunnel"}"#],
            success: true,
            stdout: "\x1b[1;38;5;208m●\x1b[0m \x1b[1mSplit-Tunnel Policy Controller\x1b[0m\n\
         \x20 Status:              \x1b[1;31mDISABLED\x1b[0m\n\
         \x20 Policy Mode:         \x1b[1;36mEXCLUDE\x1b[0m\n\
         \x20 CIDRs (0):           none\n\
         \x20 Blocked (dropped):   0 pkts / 0 B (0 B)\n\
         \x20 Overlay Traffic:     0 pkts / 0 B (0 B)\n",
            stderr: "",
        },
    );
    check(
        "split-status-json",
        &["split", "--json"],
        full,
        Want {
            requests: &[r#"{"cmd":"get_split_tunnel"}"#],
            success: true,
            stdout: &pretty(&full("get_split_tunnel").unwrap()),
            stderr: "",
        },
    );
    check(
        "split-status-err",
        &["split"],
        errs,
        Want {
            requests: &[r#"{"cmd":"get_split_tunnel"}"#],
            success: false,
            stdout: "",
            stderr: "Error: Custom { kind: Other, error: \"no such peer\" }\n",
        },
    );
    check(
        "split-status-not-ok",
        &["split"],
        not_ok,
        Want {
            requests: &[r#"{"cmd":"get_split_tunnel"}"#],
            success: false,
            stdout: "",
            stderr:
                "Error: Custom { kind: Other, error: \"daemon reported split tunnel error\" }\n",
        },
    );
    check(
        "split-status-odd",
        &["split"],
        odd,
        Want {
            requests: &[r#"{"cmd":"get_split_tunnel"}"#],
            success: false,
            stdout: "",
            stderr:
                "Error: Custom { kind: Other, error: \"unexpected response format from daemon\" }\n",
        },
    );
    check(
        "split-set",
        &[
            "split",
            "set",
            "--enable",
            "--mode",
            "include",
            "--cidrs",
            "10.0.0.0/8, ,192.168.0.0/16",
            "--domains",
            "example.org,",
            "--apps",
            " backup.service ,cgroup:jobs/sync",
        ],
        acks,
        Want {
            requests: &[
                r#"{"apps":["backup.service","cgroup:jobs/sync"],"cidrs":["10.0.0.0/8","192.168.0.0/16"],"cmd":"set_split_tunnel","domains":["example.org"],"enabled":true,"mode":"include"}"#,
            ],
            success: true,
            stdout: "\x1b[1;32m✓\x1b[0m done it\n",
            stderr: "",
        },
    );
    check(
        "split-set-clear",
        &["split", "set", "--apps", "", "--domains", ""],
        acks,
        Want {
            requests: &[
                r#"{"apps":[],"cidrs":null,"cmd":"set_split_tunnel","domains":[],"enabled":null,"mode":null}"#,
            ],
            success: true,
            stdout: "\x1b[1;32m✓\x1b[0m done it\n",
            stderr: "",
        },
    );
    check(
        "split-set-disable",
        &["split", "set", "--disable"],
        acks,
        Want {
            requests: &[
                r#"{"apps":null,"cidrs":null,"cmd":"set_split_tunnel","domains":null,"enabled":false,"mode":null}"#,
            ],
            success: true,
            stdout: "\x1b[1;32m✓\x1b[0m done it\n",
            stderr: "",
        },
    );
    check(
        "split-set-none",
        &["split", "set"],
        acks,
        Want {
            requests: &[
                r#"{"apps":null,"cidrs":null,"cmd":"set_split_tunnel","domains":null,"enabled":null,"mode":null}"#,
            ],
            success: true,
            stdout: "\x1b[1;32m✓\x1b[0m done it\n",
            stderr: "",
        },
    );
    check(
        "split-set-err",
        &["split", "set"],
        errs,
        Want {
            requests: &[
                r#"{"apps":null,"cidrs":null,"cmd":"set_split_tunnel","domains":null,"enabled":null,"mode":null}"#,
            ],
            success: false,
            stdout: "",
            stderr: "Error: Custom { kind: Other, error: \"no such peer\" }\n",
        },
    );
    check(
        "split-set-odd",
        &["split", "set"],
        odd,
        Want {
            requests: &[
                r#"{"apps":null,"cidrs":null,"cmd":"set_split_tunnel","domains":null,"enabled":null,"mode":null}"#,
            ],
            success: false,
            stdout: "",
            stderr:
                "Error: Custom { kind: Other, error: \"unexpected response format from daemon\" }\n",
        },
    );
    check(
        "split-bogus",
        &["split", "bogus"],
        acks,
        Want {
            requests: &[],
            success: false,
            stdout: "",
            stderr: "Unknown split action: bogus\n\
         Error: Custom { kind: InvalidInput, error: \"unknown split action: bogus\" }\n",
        },
    );
}

#[test]
fn metrics() {
    check(
        "metrics",
        &["metrics"],
        full,
        Want {
            requests: &[r#"{"cmd":"get_metrics","peer":null}"#],
            success: true,
            stdout: "yip_up 1\n\
         yip_peers 2\n",
            stderr: "",
        },
    );
    check(
        "metrics-no-newline",
        &["metrics"],
        bare,
        Want {
            requests: &[r#"{"cmd":"get_metrics","peer":null}"#],
            success: true,
            stdout: "yip_up 1\n",
            stderr: "",
        },
    );
    check(
        "metrics-json",
        &["metrics", "--json"],
        full,
        Want {
            requests: &[r#"{"cmd":"get_metrics","peer":null}"#],
            success: true,
            stdout: "{\n\
         \x20 \"uptime_seconds\": 61,\n\
         \x20 \"traffic\": {\n\
         \x20   \"tx_bytes\": 1,\n\
         \x20   \"rx_bytes\": 2,\n\
         \x20   \"tx_packets\": 3,\n\
         \x20   \"rx_packets\": 4,\n\
         \x20   \"dropped_packets\": 5\n\
         \x20 },\n\
         \x20 \"fec\": {\n\
         \x20   \"symbols_tx\": 6,\n\
         \x20   \"recovered_symbols\": 7,\n\
         \x20   \"unrecoverable_bursts\": 8,\n\
         \x20   \"recovery_rate_ratio\": 0.5\n\
         \x20 },\n\
         \x20 \"daita\": {\n\
         \x20   \"padding_bytes\": 9,\n\
         \x20   \"decoy_packets\": 10,\n\
         \x20   \"decoy_bytes\": 11,\n\
         \x20   \"padding_ratio\": 0.25\n\
         \x20 },\n\
         \x20 \"crypto\": {\n\
         \x20   \"handshakes\": 12,\n\
         \x20   \"handshake_failures\": 13,\n\
         \x20   \"rekeys\": 14,\n\
         \x20   \"current_epoch\": 15\n\
         \x20 },\n\
         \x20 \"split_tunnel\": {\n\
         \x20   \"blocked_packets\": 16,\n\
         \x20   \"blocked_bytes\": 17,\n\
         \x20   \"overlay_packets\": 18,\n\
         \x20   \"overlay_bytes\": 19\n\
         \x20 },\n\
         \x20 \"peers\": {\n\
         \x20   \"active\": 1,\n\
         \x20   \"total\": 2,\n\
         \x20   \"list\": []\n\
         \x20 }\n\
         }\n",
            stderr: "",
        },
    );
    check(
        "metrics-err",
        &["metrics"],
        errs,
        Want {
            requests: &[r#"{"cmd":"get_metrics","peer":null}"#],
            success: false,
            stdout: "",
            stderr: "Error: Custom { kind: Other, error: \"no such peer\" }\n",
        },
    );
    check(
        "metrics-err-json",
        &["metrics", "--json"],
        errs,
        Want {
            requests: &[r#"{"cmd":"get_metrics","peer":null}"#],
            success: false,
            stdout: "",
            stderr: "Error: Custom { kind: Other, error: \"no such peer\" }\n",
        },
    );
    check(
        "metrics-not-ok",
        &["metrics"],
        not_ok,
        Want {
            requests: &[r#"{"cmd":"get_metrics","peer":null}"#],
            success: false,
            stdout: "",
            stderr: "Error: Custom { kind: Other, error: \"daemon reported metrics error\" }\n",
        },
    );
    check(
        "metrics-odd",
        &["metrics"],
        odd,
        Want {
            requests: &[r#"{"cmd":"get_metrics","peer":null}"#],
            success: false,
            stdout: "",
            stderr:
                "Error: Custom { kind: Other, error: \"unexpected response format from daemon\" }\n",
        },
    );
}

#[test]
fn nat() {
    check(
        "nat-full",
        &["nat"],
        full,
        Want {
            requests: &[r#"{"cmd":"get_nat_status"}"#],
            success: true,
            stdout: "NAT:          symmetric (mapping address_and_port_dependent, filtering address_and_port_dependent), public 203.0.113.5:20000, ports predictable\n\
                     Probed:       198.51.100.1:51821\n\
                     Port step:    1\n\
                     Prediction:   on (opens this NAT toward a symmetric peer's next ports)\n\
                     Note:         the server has no other address\n\
                     Found:        1m 5s ago\n\
                     Probes:\n\
                     \x20 base            to 198.51.100.1:51821, sent 1: seen as 203.0.113.5:20000\n\
                     \x20 change_ip       to 198.51.100.1:51821 (answer from 198.51.100.2:51821), sent 4: no answer\n",
            stderr: "",
        },
    );
    check(
        "nat-bare",
        &["nat"],
        bare,
        Want {
            requests: &[r#"{"cmd":"get_nat_status"}"#],
            success: true,
            stdout: "NAT:          no_answer\n\
                     Prediction:   off (nat_port_prediction=false)\n",
            stderr: "",
        },
    );
    check(
        "nat-json",
        &["nat", "--json"],
        full,
        Want {
            requests: &[r#"{"cmd":"get_nat_status"}"#],
            success: true,
            stdout: &pretty(&full("get_nat_status").unwrap()),
            stderr: "",
        },
    );
}

#[test]
fn xdp() {
    check(
        "xdp-status",
        &["xdp"],
        full,
        Want {
            requests: &[r#"{"cmd":"get_xdp_status"}"#],
            success: true,
            stdout: "\x1b[1;36meBPF XDP & Zero-Copy Packet Telemetry\x1b[0m\n\
         \x20 Interface:               eth0\n\
         \x20 Configured Mode:         native\n\
         \x20 Bound Mode:              native\n\
         \x20 Attached BPF Mode:       drv (prog id: 42)\n\
         \x20 Zero-Copy:               \x1b[32msupported (hardware zero-copy enabled)\x1b[0m\n\
         \x20 Queues:                  4 (offloaded queues: [0, 2])\n\
         \n\
         \x1b[1mUMEM Shared Memory Pool:\x1b[0m\n\
         \x20 Slabs:                   2\n\
         \x20 Chunk Size:              2048 B\n\
         \x20 Total Chunks:            400\n\
         \x20 Free Chunks:             300 (75.0% available)\n\
         \n\
         \x1b[1mRing Drop Counters:\x1b[0m\n\
         \x20 Fill Ring Drops:         1\n\
         \x20 RX Ring Drops:           2\n\
         \x20 TX Ring Drops:           3\n\
         \x20 Completion Ring Drops:   4\n\
         \x20 RX Invalid Descs:        0\n\
         \x20 TX Ring Empty (kicks):   0\n\
         \n\
         \x1b[1mTraffic Counters:\x1b[0m\n\
         \x20 RX:                      5 pkts (7 B)\n\
         \x20 TX:                      6 pkts (8 B)\n\
         \x20 RX Rejected:             0 malformed, 0 not for this host, 0 martian source, 0 bad UDP checksum (dropped)\n\
         \x20 TX via Kernel Socket:    0 (ring full 0, frame build failed 0, ring stalled 0)\n\
         \x20 TX Send Errors:          0 (dropped datagrams: yip_udp_send_dropped_total in yipctl metrics)\n\
         \x20 Multi-buffer Frames:     rx 0 tx 0\n",
            stderr: "",
        },
    );
    check(
        "xdp-status-bare",
        &["xdp", "status"],
        bare,
        Want {
            requests: &[r#"{"cmd":"get_xdp_status"}"#],
            success: true,
            stdout: "\x1b[1;36meBPF XDP & Zero-Copy Packet Telemetry\x1b[0m\n\
         \x20 Interface:               none (unbound)\n\
         \x20 Configured Mode:         auto\n\
         \x20 Bound Mode:              generic\n\
         \x20 Attached BPF Mode:       skb (prog id: unknown)\n\
         \x20 Zero-Copy:               \x1b[33mnot in use: busy (Device or resource busy (os error 16)), so bound in copy mode\x1b[0m\n\
         \x20 Queues:                  1 (offloaded queues: none)\n\
         \n\
         \x1b[1mUMEM Shared Memory Pool:\x1b[0m\n\
         \x20 Slabs:                   0\n\
         \x20 Chunk Size:              0 B\n\
         \x20 Total Chunks:            0\n\
         \x20 Free Chunks:             unknown\n\
         \n\
         \x1b[1mRing Drop Counters:\x1b[0m\n\
         \x20 Fill Ring Drops:         0\n\
         \x20 RX Ring Drops:           0\n\
         \x20 TX Ring Drops:           0\n\
         \x20 Completion Ring Drops:   0\n\
         \x20 RX Invalid Descs:        0\n\
         \x20 TX Ring Empty (kicks):   0\n\
         \n\
         \x1b[1mTraffic Counters:\x1b[0m\n\
         \x20 RX:                      0 pkts (0 B)\n\
         \x20 TX:                      0 pkts (0 B)\n\
         \x20 RX Rejected:             0 malformed, 0 not for this host, 0 martian source, 0 bad UDP checksum (dropped)\n\
         \x20 TX via Kernel Socket:    0 (ring full 0, frame build failed 0, ring stalled 0)\n\
         \x20 TX Send Errors:          0 (dropped datagrams: yip_udp_send_dropped_total in yipctl metrics)\n\
         \x20 Multi-buffer Frames:     rx 0 tx 0\n",
            stderr: "",
        },
    );
    check(
        "xdp-status-off",
        &["xdp", "status"],
        xdp_off,
        Want {
            requests: &[r#"{"cmd":"get_xdp_status"}"#],
            success: true,
            stdout: "\x1b[1;36meBPF XDP & Zero-Copy Packet Telemetry\x1b[0m\n\
         \x20 Interface:               none (unbound)\n\
         \x20 Configured Mode:         auto\n\
         \x20 Bound Mode:              generic\n\
         \x20 Attached BPF Mode:       none (not attached: AF_XDP setup on a0 failed: no such device)\n\
         \x20 Zero-Copy:               \x1b[33mnot in use (nothing attached)\x1b[0m\n\
         \x20 Queues:                  1 (offloaded queues: none)\n\
         \n\
         \x1b[1mUMEM Shared Memory Pool:\x1b[0m\n\
         \x20 Slabs:                   0\n\
         \x20 Chunk Size:              0 B\n\
         \x20 Total Chunks:            0\n\
         \x20 Free Chunks:             unknown\n\
         \n\
         \x1b[1mRing Drop Counters:\x1b[0m\n\
         \x20 Fill Ring Drops:         0\n\
         \x20 RX Ring Drops:           0\n\
         \x20 TX Ring Drops:           0\n\
         \x20 Completion Ring Drops:   0\n\
         \x20 RX Invalid Descs:        0\n\
         \x20 TX Ring Empty (kicks):   0\n\
         \n\
         \x1b[1mTraffic Counters:\x1b[0m\n\
         \x20 RX:                      0 pkts (0 B)\n\
         \x20 TX:                      0 pkts (0 B)\n\
         \x20 RX Rejected:             0 malformed, 0 not for this host, 0 martian source, 0 bad UDP checksum (dropped)\n\
         \x20 TX via Kernel Socket:    0 (ring full 0, frame build failed 0, ring stalled 0)\n\
         \x20 TX Send Errors:          0 (dropped datagrams: yip_udp_send_dropped_total in yipctl metrics)\n\
         \x20 Multi-buffer Frames:     rx 0 tx 0\n",
            stderr: "",
        },
    );
    check(
        "xdp-status-json",
        &["xdp", "--json"],
        full,
        Want {
            requests: &[r#"{"cmd":"get_xdp_status"}"#],
            success: true,
            stdout: &pretty(&full("get_xdp_status").unwrap()),
            stderr: "",
        },
    );
    check(
        "xdp-status-err",
        &["xdp"],
        errs,
        Want {
            requests: &[r#"{"cmd":"get_xdp_status"}"#],
            success: false,
            stdout: "",
            stderr: "Error: Custom { kind: Other, error: \"no such peer\" }\n",
        },
    );
    check(
        "xdp-status-err-json",
        &["xdp", "--json"],
        errs,
        Want {
            requests: &[r#"{"cmd":"get_xdp_status"}"#],
            success: false,
            stdout: &pretty(&daemon_err()),
            stderr: "Error: Custom { kind: Other, error: \"no such peer\" }\n",
        },
    );
    check("xdp-status-not-ok", &["xdp"], not_ok, Want {
        requests: &[r#"{"cmd":"get_xdp_status"}"#],
        success: false,
        stdout: "",
        stderr: "Error: Custom { kind: Other, error: \"daemon reported error querying XDP status\" }\n",
    });
    check(
        "xdp-status-odd",
        &["xdp"],
        odd,
        Want {
            requests: &[r#"{"cmd":"get_xdp_status"}"#],
            success: false,
            stdout: "",
            stderr:
                "Error: Custom { kind: Other, error: \"unexpected response format from daemon\" }\n",
        },
    );
    check(
        "xdp-set-mode",
        &["xdp", "set", "--mode", "generic"],
        acks,
        Want {
            requests: &[r#"{"cmd":"set_xdp_mode","mode":"generic"}"#],
            success: true,
            stdout: "\x1b[1;32m✓\x1b[0m done it\n",
            stderr: "",
        },
    );
    check(
        "xdp-set-positional",
        &["xdp", "set", "native"],
        acks,
        Want {
            requests: &[r#"{"cmd":"set_xdp_mode","mode":"native"}"#],
            success: true,
            stdout: "\x1b[1;32m✓\x1b[0m done it\n",
            stderr: "",
        },
    );
    check(
        "xdp-set-both",
        &["xdp", "set", "native", "-m", "offload"],
        acks,
        Want {
            requests: &[r#"{"cmd":"set_xdp_mode","mode":"offload"}"#],
            success: true,
            stdout: "\x1b[1;32m✓\x1b[0m done it\n",
            stderr: "",
        },
    );
    check(
        "xdp-set-json",
        &["xdp", "set", "native", "--json"],
        acks,
        Want {
            requests: &[r#"{"cmd":"set_xdp_mode","mode":"native"}"#],
            success: true,
            stdout: &pretty(&ack()),
            stderr: "",
        },
    );
    check(
        "xdp-set-err",
        &["xdp", "set", "native"],
        errs,
        Want {
            requests: &[r#"{"cmd":"set_xdp_mode","mode":"native"}"#],
            success: false,
            stdout: "",
            stderr: "Error: Custom { kind: Other, error: \"no such peer\" }\n",
        },
    );
    check(
        "xdp-set-err-json",
        &["xdp", "set", "native", "--json"],
        errs,
        Want {
            requests: &[r#"{"cmd":"set_xdp_mode","mode":"native"}"#],
            success: false,
            stdout: &pretty(&daemon_err()),
            stderr: "Error: Custom { kind: Other, error: \"no such peer\" }\n",
        },
    );
    check(
        "xdp-set-odd",
        &["xdp", "set", "native"],
        odd,
        Want {
            requests: &[r#"{"cmd":"set_xdp_mode","mode":"native"}"#],
            success: false,
            stdout: "",
            stderr:
                "Error: Custom { kind: Other, error: \"unexpected response format from daemon\" }\n",
        },
    );
    check("xdp-set-missing", &["xdp", "set"], acks, Want {
        requests: &[],
        success: false,
        stdout: "",
        stderr: "Error: Custom { kind: InvalidInput, error: \"xdp set requires --mode <auto|generic|native|offload> or positional mode\" }\n",
    });
    check("xdp-bogus", &["xdp", "bogus"], acks, Want {
        requests: &[],
        success: false,
        stdout: "",
        stderr: "Unknown xdp action: bogus\n\
         Error: Custom { kind: InvalidInput, error: \"unknown xdp action: bogus (valid: status, set)\" }\n",
    });
}

#[test]
fn crypto() {
    check("crypto-status", &["crypto"], full, Want {
        requests: &[r#"{"cmd":"get_crypto_status","peer":null}"#],
        success: true,
        stdout: "\x1b[1;4mPEER                 STATE         EPOCH   AGE      REKEY      TX COUNTER     REPLAY WINDOW     \x1b[0m\n\
         0123456789abcdef...  \x1b[32mEstablished\x1b[0m   4 (->5) 30s      \x1b[33min-flight\x1b[0m  99             10..20            \n\
         0123456789abcdef     \x1b[33mHandshaking\x1b[0m   1       --       \x1b[90midle\x1b[0m       --             --                \n\
         short                \x1b[90mClosed\x1b[0m        --      --       \x1b[90midle\x1b[0m       --             --                \n",
        stderr: "",
    });
    check(
        "crypto-status-peer",
        &["crypto", "status", "fd00::2"],
        bare,
        Want {
            requests: &[r#"{"cmd":"get_crypto_status","peer":"fd00::2"}"#],
            success: true,
            stdout: "No active crypto sessions found.\n",
            stderr: "",
        },
    );
    check(
        "crypto-status-json",
        &["crypto", "--json"],
        full,
        Want {
            requests: &[r#"{"cmd":"get_crypto_status","peer":null}"#],
            success: true,
            stdout: &pretty(&full("get_crypto_status").unwrap()),
            stderr: "",
        },
    );
    check(
        "crypto-status-err",
        &["crypto"],
        errs,
        Want {
            requests: &[r#"{"cmd":"get_crypto_status","peer":null}"#],
            success: false,
            stdout: "",
            stderr: "Error: Custom { kind: Other, error: \"no such peer\" }\n",
        },
    );
    check(
        "crypto-status-err-json",
        &["crypto", "--json"],
        errs,
        Want {
            requests: &[r#"{"cmd":"get_crypto_status","peer":null}"#],
            success: false,
            stdout: &pretty(&daemon_err()),
            stderr: "Error: Custom { kind: Other, error: \"no such peer\" }\n",
        },
    );
    check("crypto-status-not-ok", &["crypto"], not_ok, Want {
        requests: &[r#"{"cmd":"get_crypto_status","peer":null}"#],
        success: false,
        stdout: "",
        stderr: "Error: Custom { kind: Other, error: \"daemon reported error querying crypto status\" }\n",
    });
    check(
        "crypto-status-odd",
        &["crypto"],
        odd,
        Want {
            requests: &[r#"{"cmd":"get_crypto_status","peer":null}"#],
            success: false,
            stdout: "",
            stderr:
                "Error: Custom { kind: Other, error: \"unexpected response format from daemon\" }\n",
        },
    );
    check(
        "crypto-rekey",
        &["crypto", "rekey", "fd00::2"],
        acks,
        Want {
            requests: &[r#"{"cmd":"trigger_rekey","peer":"fd00::2"}"#],
            success: true,
            stdout: "\x1b[1;32m✓\x1b[0m done it\n",
            stderr: "",
        },
    );
    check(
        "crypto-rekey-json",
        &["crypto", "rekey", "fd00::2", "--json"],
        acks,
        Want {
            requests: &[r#"{"cmd":"trigger_rekey","peer":"fd00::2"}"#],
            success: true,
            stdout: &pretty(&ack()),
            stderr: "",
        },
    );
    check(
        "crypto-rekey-err",
        &["crypto", "rekey", "fd00::2"],
        errs,
        Want {
            requests: &[r#"{"cmd":"trigger_rekey","peer":"fd00::2"}"#],
            success: false,
            stdout: "",
            stderr: "Error: Custom { kind: Other, error: \"no such peer\" }\n",
        },
    );
    check(
        "crypto-rekey-err-json",
        &["crypto", "rekey", "fd00::2", "--json"],
        errs,
        Want {
            requests: &[r#"{"cmd":"trigger_rekey","peer":"fd00::2"}"#],
            success: false,
            stdout: &pretty(&daemon_err()),
            stderr: "Error: Custom { kind: Other, error: \"no such peer\" }\n",
        },
    );
    check(
        "crypto-rekey-odd",
        &["crypto", "rekey", "fd00::2"],
        odd,
        Want {
            requests: &[r#"{"cmd":"trigger_rekey","peer":"fd00::2"}"#],
            success: false,
            stdout: "",
            stderr:
                "Error: Custom { kind: Other, error: \"unexpected response format from daemon\" }\n",
        },
    );
    check("crypto-rekey-missing", &["crypto", "rekey"], acks, Want {
        requests: &[],
        success: false,
        stdout: "",
        stderr: "Error: Custom { kind: InvalidInput, error: \"crypto rekey requires a <PEER> argument\" }\n",
    });
    check("crypto-bogus", &["crypto", "bogus"], acks, Want {
        requests: &[],
        success: false,
        stdout: "",
        stderr: "Unknown crypto action: bogus\n\
         Error: Custom { kind: InvalidInput, error: \"unknown crypto action: bogus (valid: status, rekey)\" }\n",
    });
}

#[test]
fn reload() {
    check(
        "reload",
        &["reload"],
        full,
        Want {
            requests: &[r#"{"cmd":"reload"}"#],
            success: true,
            stdout: "reloaded 2 peers\n",
            stderr: "",
        },
    );
    check("reload-path", &["reload", "/etc/yip/yip0.conf"], full, Want {
        requests: &[r#"{"cmd":"reload","path":"/etc/yip/yip0.conf"}"#],
        success: true,
        stdout: "reloaded 2 peers\n",
        stderr: "yipctl: reload CONFIG_FILE is deprecated: only root and the daemon's user may pass one, and a later version drops it. Edit the daemon's config file instead.\n",
    });
    check(
        "reload-json",
        &["reload", "--json"],
        full,
        Want {
            requests: &[r#"{"cmd":"reload"}"#],
            success: true,
            stdout: &pretty(&full("reload").unwrap()),
            stderr: "",
        },
    );
    check(
        "reload-failed",
        &["reload"],
        bare,
        Want {
            requests: &[r#"{"cmd":"reload"}"#],
            success: false,
            stdout: "",
            stderr: "Error: Custom { kind: Other, error: \"config file has an error\" }\n",
        },
    );
    check(
        "reload-err",
        &["reload"],
        errs,
        Want {
            requests: &[r#"{"cmd":"reload"}"#],
            success: false,
            stdout: "",
            stderr: "Error: Custom { kind: Other, error: \"no such peer\" }\n",
        },
    );
    check("reload-odd", &["reload"], odd, Want {
        requests: &[r#"{"cmd":"reload"}"#],
        success: false,
        stdout: "",
        stderr: "Error: Custom { kind: Other, error: \"unexpected response: Routes { ok: true, routes: [] }\" }\n",
    });
    check("reload-silent", &["reload"], silent, Want {
        requests: &[r#"{"cmd":"reload"}"#],
        success: false,
        stdout: "",
        stderr: "Error: Custom { kind: Other, error: \"empty response received from yipd daemon\" }\n",
    });
}

#[test]
fn config() {
    check(
        "config",
        &["config"],
        full,
        Want {
            requests: &[r#"{"cmd":"get_config"}"#],
            success: true,
            stdout: "\x1b[1;32m●\x1b[0m \x1b[1mActive Daemon Configuration\x1b[0m\n\
         \x20 Device:     \x1b[1myip0\x1b[0m\n\
         \x20 Public Key: \x1b[33mabcd\x1b[0m\n\
         \x20 Listen:     0.0.0.0:51820\n\
         \x20 Rendezvous: rdv.example:443\n\
         \x20 Network ID: net-1\n\
         \x20 FEC:        preset=hostile redundancy=30%\n\
         \x20 DAITA:      preset=max buckets=[256, 512] burst_max=3 jitter=2ms\n\
         \x20 Split:      enabled=true mode=exclude\n\
         \x20 Peers (2):\n\
         \x20   • k1 alias=pal endpoint=192.0.2.1:51820 transport=tls\n\
         \x20   • k2 alias=- endpoint=- transport=-\n",
            stderr: "",
        },
    );
    check(
        "config-bare",
        &["config", "get"],
        bare,
        Want {
            requests: &[r#"{"cmd":"get_config"}"#],
            success: true,
            stdout: "\x1b[1;32m●\x1b[0m \x1b[1mActive Daemon Configuration\x1b[0m\n\
         \x20 Device:     \x1b[1myip0\x1b[0m\n\
         \x20 Peers (0):\n",
            stderr: "",
        },
    );
    check(
        "config-json",
        &["config", "--json"],
        full,
        Want {
            requests: &[r#"{"cmd":"get_config"}"#],
            success: true,
            stdout: &pretty(&full("get_config").unwrap()),
            stderr: "",
        },
    );
    check(
        "config-err",
        &["config"],
        errs,
        Want {
            requests: &[r#"{"cmd":"get_config"}"#],
            success: false,
            stdout: "",
            stderr: "Error: Custom { kind: Other, error: \"no such peer\" }\n",
        },
    );
    check(
        "config-not-ok",
        &["config"],
        not_ok,
        Want {
            requests: &[r#"{"cmd":"get_config"}"#],
            success: false,
            stdout: "",
            stderr: "Error: Custom { kind: Other, error: \"failed to retrieve daemon config\" }\n",
        },
    );
    check("config-odd", &["config"], odd, Want {
        requests: &[r#"{"cmd":"get_config"}"#],
        success: false,
        stdout: "",
        stderr: "Error: Custom { kind: Other, error: \"unexpected response: Routes { ok: true, routes: [] }\" }\n",
    });
}

#[test]
fn every_help() {
    for sub in [
        "status",
        "peers",
        "top",
        "ping",
        "trace",
        "traceroute",
        "peer",
        "fec",
        "daita",
        "cert",
        "routes",
        "topology",
        "split",
        "split-tunnel",
        "metrics",
        "crypto",
        "xdp",
        "reload",
        "config",
    ] {
        let r = run(&format!("help-{sub}"), &[sub, "--help"], acks);
        assert!(r.requests.is_empty(), "{sub}");
        assert!(r.success, "{sub}");
        assert_eq!(r.stderr, "", "{sub}");
        let short = run(&format!("h-{sub}"), &[sub, "-h", "--bogus"], acks);
        assert_eq!(short.stdout, r.stdout, "{sub}");
        let want = HELP.iter().find(|(s, _)| *s == sub).unwrap().1;
        assert_eq!(r.stdout, want, "{sub}");
    }
}

#[test]
fn bare_peer_prints_its_usage() {
    check(
        "peer-bare",
        &["peer"],
        acks,
        Want {
            requests: &[],
            success: true,
            stdout: "Usage: yipctl peer <add|rm> [ARGS] [OPTIONS]\n\
         \n\
         Dynamically manage mesh peers at runtime.\n\
         \n\
         Commands:\n\
         \x20 add <PUBLIC_KEY> [ENDPOINT] [TRANSPORT]  Add peer dynamically\n\
         \x20 rm  <PUBLIC_KEY>                         Remove peer\n\
         \n\
         Options:\n\
         \x20 -c, --control <SOCKET>  Path to yipd UNIX control socket\n\
         \x20     --alias <ALIAS>     Human-readable nickname/alias for peer\n\
         \x20 -h, --help              Print help\n",
            stderr: "",
        },
    );
}

/// Runs the binary as `yipctl ARGS`.
fn yipctl(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_yipd"))
        .arg0("yipctl")
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn yipctl_help() {
    let bare = yipctl(&[]);
    assert!(bare.status.success());
    let help = yipctl(&["--help"]);
    assert!(help.status.success());
    assert_eq!(help.stdout, bare.stdout);
    assert_eq!(yipctl(&["-h"]).stdout, bare.stdout);
    assert_eq!(help.stderr, b"");
    assert_eq!(String::from_utf8(help.stdout).unwrap(), YIPCTL_HELP);
    // yipctl's subcommands reach the same code as yipd's.
    let d = FakeDaemon::start("yipctl-status", full);
    let out = Command::new(env!("CARGO_BIN_EXE_yipd"))
        .arg0("yipctl")
        .args(["status", "-c"])
        .arg(&d.path)
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(d.requests(), [serde_json::json!({"cmd": "status"})]);
    assert!(String::from_utf8(out.stdout)
        .unwrap()
        .contains("yipd\x1b[0m v9.9.9"));
    // The options every command takes may come first, as the refusal and
    // the CHANGELOG show them.
    let d = FakeDaemon::start("yipctl-lead", full);
    let out = Command::new(env!("CARGO_BIN_EXE_yipd"))
        .arg0("yipctl")
        .args(["--server-user", "root", "-c"])
        .arg(&d.path)
        .arg("status")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(d.requests(), [serde_json::json!({"cmd": "status"})]);
}

/// Reads `top`'s stdout until `frames` frames have started and one more
/// has, or a deadline passes, then kills it.
fn top(name: &str, args: &[&str], socket: &Path, frames: usize) -> String {
    let mut child = Command::new(env!("CARGO_BIN_EXE_yipd"))
        .arg("top")
        .args(args)
        .arg("-c")
        .arg(socket)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut stdout = child.stdout.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        loop {
            match stdout.read(&mut buf) {
                Ok(0) | Err(_) => return,
                Ok(n) => {
                    if tx.send(buf[..n].to_vec()).is_err() {
                        return;
                    }
                }
            }
        }
    });
    let mut seen = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(20);
    let clear = b"\x1b[2J\x1b[H";
    let count = |s: &[u8]| s.windows(clear.len()).filter(|w| w == clear).count();
    while count(&seen) <= frames {
        let left = deadline.saturating_duration_since(Instant::now());
        assert!(!left.is_zero(), "{name}: top showed too few frames");
        if let Ok(chunk) = rx.recv_timeout(left) {
            seen.extend(chunk);
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    let text = String::from_utf8(seen).unwrap();
    // Everything up to the frame that has started but may not be whole.
    let cut = text.rmatch_indices("\x1b[2J\x1b[H").next().unwrap().0;
    text[..cut].to_string()
}

#[test]
fn top_draws_a_frame_per_interval() {
    let d = FakeDaemon::start("top", full);
    let shown = top("top", &["-i", "50"], &d.path, 2);
    let requests = d.requests();
    assert!(requests.len() >= 4, "{requests:?}");
    for pair in requests.chunks(2).take(2) {
        assert_eq!(
            pair,
            [
                serde_json::json!({"cmd": "status"}),
                serde_json::json!({"cmd": "list_peers"})
            ]
        );
    }
    assert_eq!(shown, TOP_FRAMES);
}

#[test]
fn top_shows_errors_and_odd_replies() {
    let shown = top(
        "top-none",
        &["--interval", "50"],
        Path::new("/nonexistent/yipd-cli-q.sock"),
        1,
    );
    assert_eq!(shown, TOP_NONE);
    let d = FakeDaemon::start("top-odd", odd);
    let shown = top("top-odd", &["-i", "50"], &d.path, 1);
    assert_eq!(shown, TOP_ODD);
}

#[test]
fn bad_options_fail_before_asking() {
    check(
        "bad-interval",
        &["top", "-i", "soon"],
        acks,
        Want {
            requests: &[],
            success: false,
            stdout: "",
            stderr:
                "Error: Custom { kind: InvalidInput, error: \"invalid digit found in string\" }\n",
        },
    );
    check(
        "bad-interval-missing",
        &["top", "--interval"],
        acks,
        Want {
            requests: &[],
            success: false,
            stdout: "",
            stderr:
                "Error: Custom { kind: InvalidInput, error: \"invalid digit found in string\" }\n",
        },
    );
    check("bad-count", &["ping", "x", "-n", "-1"], acks, Want {
        requests: &[],
        success: false,
        stdout: "",
        stderr: "Error: Custom { kind: InvalidInput, error: \"invalid count: invalid digit found in string\" }\n",
    });
    check("bad-timeout", &["ping", "x", "-W", "x"], acks, Want {
        requests: &[],
        success: false,
        stdout: "",
        stderr: "Error: Custom { kind: InvalidInput, error: \"invalid timeout: invalid digit found in string\" }\n",
    });
    check("bad-bucket", &["daita", "set", "--buckets", "1,x"], acks, Want {
        requests: &[],
        success: false,
        stdout: "",
        stderr: "Error: Custom { kind: InvalidInput, error: \"invalid bucket size 'x': invalid digit found in string\" }\n",
    });
    check("bad-cover", &["daita", "set", "--cover-interval", "x"], acks, Want {
        requests: &[],
        success: false,
        stdout: "",
        stderr: "Error: Custom { kind: InvalidInput, error: \"invalid cover interval: invalid digit found in string\" }\n",
    });
    check("bad-burst", &["daita", "set", "--burst", "x"], acks, Want {
        requests: &[],
        success: false,
        stdout: "",
        stderr: "Error: Custom { kind: InvalidInput, error: \"invalid burst count: invalid digit found in string\" }\n",
    });
    check("bad-jitter", &["daita", "set", "--jitter", "x"], acks, Want {
        requests: &[],
        success: false,
        stdout: "",
        stderr: "Error: Custom { kind: InvalidInput, error: \"invalid jitter: invalid digit found in string\" }\n",
    });
}

const YIPCTL_HELP: &str = "Usage: yipctl <COMMAND> [OPTIONS]\n\
    \n\
    Commands:\n\
    \x20 status    Display daemon status and summary\n\
    \x20 peers     List connected peers and statistics\n\
    \x20 rename    Rename this node's local device DNS label\n\
    \x20 dns       Inspect DNS stub resolver status or query the NameTable\n\
    \x20 mdns      Inspect the mDNS / DNS-SD reflector (not ready yet)\n\
    \x20 config    Inspect active running daemon configuration\n\
    \x20 reload    Reload daemon configuration dynamically from file\n\
    \x20 crypto    Inspect active crypto session states or trigger rekeying\n\
    \x20 xdp       Inspect eBPF XDP telemetry or change the attach mode\n\
    \x20 metrics   Display runtime metrics and telemetry\n\
    \x20 nat       Display this node's NAT type and the probes behind it\n\
    \x20 routes    Display live mesh overlay routing table\n\
    \x20 topology  Display mesh topology graph projection\n\
    \x20 split     Inspect or configure split-tunnel rules\n\
    \x20 top       Real-time ANSI telemetry dashboard\n\
    \x20 ping      Probe round-trip latency to a peer\n\
    \x20 bert      Bit error rate test of the underlay path to a peer\n\
    \x20 trace     Show the hop to a peer and its measured round trip\n\
    \x20 peer      Dynamically add or remove peers\n\
    \x20 ticket    Generate or inspect network onboarding tickets and QR codes\n\
    \x20 fec       Query or configure dynamic Reed-Solomon FEC\n\
    \x20 daita     Query or configure dynamic DAITA traffic defense\n\
    \x20 cert      Display certificate status or trigger manual renewal\n\
    \n\
    Options:\n\
    \x20 -c, --control <SOCKET>    yipd's control socket (default /run/yipd/yip.sock)\n\
    \x20     --server-user <USER>  Also trust a socket this user serves (yipd's own user)\n\
    \x20 -V, --version             Print version\n\
    \x20 -h, --help                Print help\n";

const TOP_FRAMES: &str = "\x1b[?25l\x1b[2J\x1b[H\x1b[1;36myipctl top\x1b[0m — \x1b[1myipd\x1b[0m v9.9.9 (Uptime: 1h 2m 5s)\n\
    Device: \x1b[1myip0\x1b[0m  Node: \x1b[36mfd00::1\x1b[0m  Peers: \x1b[1;32m3\x1b[0m  Total Healed: \x1b[1;32m6 pkts\x1b[0m\n\
    Throughput:  \x1b[34mTX:\x1b[0m [\x1b[34m░░░░░░░░░░░░░░░░░░░░\x1b[0m]      0 bps (Total: 12.0 KiB)\n\
    \x20            \x1b[35mRX:\x1b[0m [\x1b[35m░░░░░░░░░░░░░░░░░░░░\x1b[0m]      0 bps (Total: 9.00 MiB)\n\
    ──────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────\n\
    \x1b[1;4mPEER                                    ENDPOINT               RTT      STATE         TRANSPORT        CERT       TX / RX                  FEC PARITY FEC RECOVERED\x1b[0m\n\
    fd00::1                                 192.0.2.1:51820        12 ms    \x1b[32mestablished\x1b[0m   udp              \x1b[32mCA valid\x1b[0m   2.0 KiB / 3.00 MiB       25%        1 pkts      \n\
    fd00::2                                 none                   --       \x1b[33mhandshaking\x1b[0m   udp              \x1b[32mCA valid\x1b[0m   4.0 KiB / 3.00 MiB       25%        2 pkts      \n\
    fd00::3                                 192.0.2.3:51820        12 ms    \x1b[90midle\x1b[0m          udp              \x1b[32mCA valid\x1b[0m   6.0 KiB / 3.00 MiB       25%        3 pkts      \n\
    ──────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────\n\
    1/3 peers established  |  Reed-Solomon FEC: \x1b[1;32m6 packets repaired\x1b[0m\n\
    \x1b[2J\x1b[H\x1b[1;36myipctl top\x1b[0m — \x1b[1myipd\x1b[0m v9.9.9 (Uptime: 1h 2m 5s)\n\
    Device: \x1b[1myip0\x1b[0m  Node: \x1b[36mfd00::1\x1b[0m  Peers: \x1b[1;32m3\x1b[0m  Total Healed: \x1b[1;32m6 pkts\x1b[0m\n\
    Throughput:  \x1b[34mTX:\x1b[0m [\x1b[34m░░░░░░░░░░░░░░░░░░░░\x1b[0m]      0 bps (Total: 12.0 KiB)\n\
    \x20            \x1b[35mRX:\x1b[0m [\x1b[35m░░░░░░░░░░░░░░░░░░░░\x1b[0m]      0 bps (Total: 9.00 MiB)\n\
    ──────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────\n\
    \x1b[1;4mPEER                                    ENDPOINT               RTT      STATE         TRANSPORT        CERT       TX / RX                  FEC PARITY FEC RECOVERED\x1b[0m\n\
    fd00::1                                 192.0.2.1:51820        12 ms    \x1b[32mestablished\x1b[0m   udp              \x1b[32mCA valid\x1b[0m   2.0 KiB / 3.00 MiB       25%        1 pkts      \n\
    fd00::2                                 none                   --       \x1b[33mhandshaking\x1b[0m   udp              \x1b[32mCA valid\x1b[0m   4.0 KiB / 3.00 MiB       25%        2 pkts      \n\
    fd00::3                                 192.0.2.3:51820        12 ms    \x1b[90midle\x1b[0m          udp              \x1b[32mCA valid\x1b[0m   6.0 KiB / 3.00 MiB       25%        3 pkts      \n\
    ──────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────\n\
    1/3 peers established  |  Reed-Solomon FEC: \x1b[1;32m6 packets repaired\x1b[0m\n";

const TOP_NONE: &str = "\x1b[?25l\x1b[2J\x1b[H\x1b[1;31mError connecting to yipd control socket:\x1b[0m failed to connect to yipd control socket at /nonexistent/yipd-cli-q.sock: No such file or directory (os error 2) (yipd opens a control socket only when its config sets control_socket=, or it runs as `yipd <conf> --control <path>` or with --control-default <path>, which the packaged systemd, OpenRC, runit, NixOS and OpenWrt services and the container images pass; give yipctl that path with -c)\n\
    Retrying in 50ms... (press Ctrl+C to exit)\n";

const TOP_ODD: &str = "\x1b[?25l\x1b[2J\x1b[HWaiting for daemon telemetry...\n";

/// `yipd SUB --help` for each subcommand.
const HELP: &[(&str, &str)] = &[
    ("cert", "Usage: yipctl <COMMAND> [OPTIONS]\n\
         \n\
         Commands:\n\
         \x20 status    Display daemon status and summary\n\
         \x20 peers     List connected peers and statistics\n\
         \x20 rename    Rename this node's local device DNS label\n\
         \x20 dns       Inspect DNS stub resolver status or query the NameTable\n\
         \x20 mdns      Inspect the mDNS / DNS-SD reflector (not ready yet)\n\
         \x20 config    Inspect active running daemon configuration\n\
         \x20 reload    Reload daemon configuration dynamically from file\n\
         \x20 crypto    Inspect active crypto session states or trigger rekeying\n\
         \x20 xdp       Inspect eBPF XDP telemetry or change the attach mode\n\
         \x20 metrics   Display runtime metrics and telemetry\n\
         \x20 nat       Display this node's NAT type and the probes behind it\n\
         \x20 routes    Display live mesh overlay routing table\n\
         \x20 topology  Display mesh topology graph projection\n\
         \x20 split     Inspect or configure split-tunnel rules\n\
         \x20 top       Real-time ANSI telemetry dashboard\n\
         \x20 ping      Probe round-trip latency to a peer\n\
         \x20 bert      Bit error rate test of the underlay path to a peer\n\
         \x20 trace     Show the hop to a peer and its measured round trip\n\
         \x20 peer      Dynamically add or remove peers\n\
         \x20 ticket    Generate or inspect network onboarding tickets and QR codes\n\
         \x20 fec       Query or configure dynamic Reed-Solomon FEC\n\
         \x20 daita     Query or configure dynamic DAITA traffic defense\n\
         \x20 cert      Display certificate status or trigger manual renewal\n\
         \n\
         Options:\n\
         \x20 -c, --control <SOCKET>    yipd's control socket (default /run/yipd/yip.sock)\n\
         \x20     --server-user <USER>  Also trust a socket this user serves (yipd's own user)\n\
         \x20 -V, --version             Print version\n\
         \x20 -h, --help                Print help\n"),
    ("config", "Usage: yipctl config [get] [OPTIONS]\n\
         \n\
         Inspect active running daemon configuration.\n\
         \n\
         Options:\n\
         \x20 -c, --control <SOCKET>  Path to yipd UNIX control socket\n\
         \x20     --json              Output raw JSON\n\
         \x20 -h, --help              Print help\n"),
    ("crypto", "Usage: yipctl crypto <status|rekey> [ARGS] [OPTIONS]\n\
         \n\
         Inspect active cryptographic session states or trigger on-demand rekeying.\n\
         \n\
         Commands:\n\
         \x20 status [PEER]  Display session epoch, handshake params, and replay floors\n\
         \x20 rekey <PEER>   Trigger immediate on-demand session rekeying\n\
         \n\
         Options:\n\
         \x20 -c, --control <SOCKET>  Path to yipd UNIX control socket\n\
         \x20     --json              Output raw JSON\n\
         \x20 -h, --help              Print help\n"),
    ("daita", "Usage: yipctl daita <status|set> [OPTIONS]\n\
         \n\
         Inspect or dynamically tune DAITA traffic analysis defenses.\n\
         \n\
         Commands:\n\
         \x20 status                               Query padding & decoy burst telemetry\n\
         \x20 set [--preset P] [--buckets B1,B2]   Update quantization & cover bursts\n\
         \n\
         Options:\n\
         \x20 -c, --control <SOCKET>          Path to yipd UNIX control socket\n\
         \x20 -p, --preset <PRESET>           Preset (off, low, balanced, max, paranoid)\n\
         \x20     --buckets <B1,B2,...>       Quantization buckets in bytes (e.g. 256,512,1024,1420)\n\
         \x20     --cover-interval <MILLIS>   Decoy burst interval in ms (0 to disable)\n\
         \x20     --burst <COUNT>             Decoy burst packet ceiling\n\
         \x20     --jitter <MILLIS>           Maximum egress micro-jitter delay in ms\n\
         \x20     --json                      Output raw JSON\n\
         \x20 -h, --help                      Print help\n"),
    ("fec", "Usage: yipctl fec <status|set> [OPTIONS]\n\
         \n\
         Inspect or dynamically tune Reed-Solomon Forward Error Correction (FEC).\n\
         \n\
         Commands:\n\
         \x20 status                               Query FEC recovery telemetry\n\
         \x20 set [--preset P] [--redundancy PCT]  Set the preset & redundancy ratio\n\
         \n\
         Options:\n\
         \x20 -c, --control <SOCKET>    Path to yipd UNIX control socket\n\
         \x20 -p, --preset <PRESET>     Preset (off, low, adaptive, hostile, custom)\n\
         \x20                           off: no parity and no copies; lost packets are still resent\n\
         \x20 -r, --redundancy <PCT>    Redundancy percentage (0..100)\n\
         \x20     --json                Output raw JSON\n\
         \x20 -h, --help                Print help\n"),
    ("metrics", "Usage: yipctl metrics [OPTIONS]\n\
         \n\
         Display system, transport, crypto, and peer metrics.\n\
         \n\
         Options:\n\
         \x20 -c, --control <SOCKET>  Path to yipd UNIX control socket\n\
         \x20     --json              Output raw JSON\n\
         \x20 -h, --help              Print help\n"),
    ("peer", "Usage: yipctl peer <add|rm> [ARGS] [OPTIONS]\n\
         \n\
         Dynamically manage mesh peers at runtime.\n\
         \n\
         Commands:\n\
         \x20 add <PUBLIC_KEY> [ENDPOINT] [TRANSPORT]  Add peer dynamically\n\
         \x20 rm  <PUBLIC_KEY>                         Remove peer\n\
         \n\
         Options:\n\
         \x20 -c, --control <SOCKET>  Path to yipd UNIX control socket\n\
         \x20     --alias <ALIAS>     Human-readable nickname/alias for peer\n\
         \x20 -h, --help              Print help\n"),
    ("peers", "Usage: yipctl peers [OPTIONS]\n\
         \n\
         List peers and transport telemetry from the local yipd daemon.\n\
         \n\
         Options:\n\
         \x20 -c, --control <SOCKET>  Path to yipd UNIX control socket\n\
         \x20     --json              Output raw JSON\n\
         \x20 -h, --help              Print help\n"),
    ("ping", "Usage: yipctl ping <PEER> [OPTIONS]\n\
         \n\
         Send echo probes to a mesh peer over its encrypted session and time the replies.\n\
         Probes go one every 200 ms; a peer without a session is not probed.\n\
         Exit status: 0 if at least one reply came back; 1 if none did, or on any error.\n\
         \n\
         Options:\n\
         \x20 -c, --control <SOCKET>  Path to yipd UNIX control socket\n\
         \x20 -n, --count <COUNT>     Number of probes to transmit, 1 to 20 [default: 4]\n\
         \x20 -W, --timeout <MILLIS>  Probe response timeout in milliseconds, up to 10000 [default: 2000]\n\
         \x20     --json              Output raw JSON\n\
         \x20 -h, --help              Print help\n"),
    ("reload", "Usage: yipctl reload [CONFIG_FILE] [OPTIONS]\n\
         \n\
         Dynamically reload daemon configuration from disk without network downtime.\n\
         \n\
         Options:\n\
         \x20 -c, --control <SOCKET>  Path to yipd UNIX control socket\n\
         \x20     --json              Output raw JSON\n\
         \x20 -h, --help              Print help\n"),
    ("routes", "Usage: yipctl routes [OPTIONS]\n\
         \n\
         Display the live mesh overlay routing table and next-hop metrics.\n\
         \n\
         Options:\n\
         \x20 -c, --control <SOCKET>  Path to yipd UNIX control socket\n\
         \x20     --json              Output raw JSON\n\
         \x20 -h, --help              Print help\n"),
    ("split", "Usage: yipctl split <status|set> [OPTIONS]\n\
         \n\
         Filter packets at the tunnel by CIDR. On Linux, route traffic by domain or app.\n\
         \n\
         Commands:\n\
         \x20 status                               Query split-tunnel policy & telemetry\n\
         \x20 set [--enable|--disable] [--mode M]  Update the rules & subnets\n\
         \n\
         Options:\n\
         \x20 -c, --control <SOCKET>          Path to yipd UNIX control socket\n\
         \x20     --enable                    Enable split-tunnel policy enforcement\n\
         \x20     --disable                   Disable split-tunnel policy enforcement\n\
         \x20 -m, --mode <MODE>               Policy mode (exclude, include)\n\
         \x20     --cidrs <C1,C2,...>         Comma-separated subnets (e.g. 10.0.0.0/8)\n\
         \x20     --domains <D1,D2,...>       Domain suffixes (requires yipd's DNS stub)\n\
         \x20     --apps <A1,A2,...>          systemd units or cgroup:<path> (Linux)\n\
         \x20     --json                      Output raw JSON\n\
         \x20 -h, --help                      Print help\n"),
    ("split-tunnel", "Usage: yipctl split <status|set> [OPTIONS]\n\
         \n\
         Filter packets at the tunnel by CIDR. On Linux, route traffic by domain or app.\n\
         \n\
         Commands:\n\
         \x20 status                               Query split-tunnel policy & telemetry\n\
         \x20 set [--enable|--disable] [--mode M]  Update the rules & subnets\n\
         \n\
         Options:\n\
         \x20 -c, --control <SOCKET>          Path to yipd UNIX control socket\n\
         \x20     --enable                    Enable split-tunnel policy enforcement\n\
         \x20     --disable                   Disable split-tunnel policy enforcement\n\
         \x20 -m, --mode <MODE>               Policy mode (exclude, include)\n\
         \x20     --cidrs <C1,C2,...>         Comma-separated subnets (e.g. 10.0.0.0/8)\n\
         \x20     --domains <D1,D2,...>       Domain suffixes (requires yipd's DNS stub)\n\
         \x20     --apps <A1,A2,...>          systemd units or cgroup:<path> (Linux)\n\
         \x20     --json                      Output raw JSON\n\
         \x20 -h, --help                      Print help\n"),
    ("status", "Usage: yipctl status [OPTIONS]\n\
         \n\
         Display status and summary telemetry of the local yipd daemon.\n\
         \n\
         Options:\n\
         \x20 -c, --control <SOCKET>  Path to yipd UNIX control socket\n\
         \x20     --json              Output raw JSON\n\
         \x20 -h, --help              Print help\n"),
    ("top", "Usage: yipctl top [OPTIONS]\n\
         \n\
         Real-time terminal dashboard of daemon throughput, loss & FEC recovery.\n\
         \n\
         Options:\n\
         \x20 -c, --control <SOCKET>   Path to yipd UNIX control socket\n\
         \x20 -i, --interval <MILLIS>  Refresh interval in milliseconds [default: 500]\n\
         \x20 -h, --help               Print help\n"),
    ("topology", "Usage: yipctl topology [OPTIONS]\n\
         \n\
         Display the interactive mesh topology graph with nodes and link categories.\n\
         \n\
         Options:\n\
         \x20 -c, --control <SOCKET>  Path to yipd UNIX control socket\n\
         \x20     --json              Output raw JSON\n\
         \x20 -h, --help              Print help\n"),
    ("trace", "Usage: yipctl trace <PEER> [OPTIONS]\n\
         \n\
         Send one echo probe to a mesh peer and report the hop to it (direct or\n\
         through its relay) with the measured round trip. No session: not probed.\n\
         Exit status: 0 if the peer answered; 1 if it did not, or on any error.\n\
         \n\
         Options:\n\
         \x20 -c, --control <SOCKET>  Path to yipd UNIX control socket\n\
         \x20     --json              Output raw JSON\n\
         \x20 -h, --help              Print help\n"),
    ("traceroute", "Usage: yipctl trace <PEER> [OPTIONS]\n\
         \n\
         Send one echo probe to a mesh peer and report the hop to it (direct or\n\
         through its relay) with the measured round trip. No session: not probed.\n\
         Exit status: 0 if the peer answered; 1 if it did not, or on any error.\n\
         \n\
         Options:\n\
         \x20 -c, --control <SOCKET>  Path to yipd UNIX control socket\n\
         \x20     --json              Output raw JSON\n\
         \x20 -h, --help              Print help\n"),
    ("xdp", "Usage: yipctl xdp <status|set> [OPTIONS]\n\
         \n\
         Inspect eBPF XDP zero-copy telemetry or change the attach mode.\n\
         \n\
         Commands:\n\
         \x20 status                       Query XDP driver mode, ring drops, and telemetry\n\
         \x20 set [--mode <M>] [M]         Set XDP attachment mode (auto, generic, native; offload is refused)\n\
         \n\
         Options:\n\
         \x20 -c, --control <SOCKET>  Path to yipd UNIX control socket\n\
         \x20 -m, --mode <MODE>       XDP attachment mode (auto, generic, native; offload is refused)\n\
         \x20     --json              Output raw JSON\n\
         \x20 -h, --help              Print help\n"),
];

/// Runs `cmd` with its stdout's reader already gone, as in `yipctl ... | head`.
fn with_closed_stdout(mut cmd: Command) -> std::process::Output {
    let mut child = cmd
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    drop(child.stdout.take());
    child.wait_with_output().unwrap()
}

#[test]
fn a_closed_stdout_exits_zero_quietly_whichever_command_writes() {
    let d = FakeDaemon::start("closed-stdout", full);
    let mut status = Command::new(env!("CARGO_BIN_EXE_yipd"));
    status.arg0("yipctl").args(["status", "-c"]).arg(&d.path);
    let mut genkey = Command::new(env!("CARGO_BIN_EXE_yipd"));
    genkey.arg0("yipctl").arg("genkey");
    let mut addr = Command::new(env!("CARGO_BIN_EXE_yipd"));
    addr.arg0("yipctl").args(["addr", &"01".repeat(32)]);
    let mut version = Command::new(env!("CARGO_BIN_EXE_yipd"));
    version.arg("--version");
    let mut help = Command::new(env!("CARGO_BIN_EXE_yipd"));
    help.arg("--help");
    let mut daemon_genkey = Command::new(env!("CARGO_BIN_EXE_yipd"));
    daemon_genkey.arg("--genkey");
    for (name, cmd) in [
        ("status", status),
        ("genkey", genkey),
        ("addr", addr),
        ("version", version),
        ("help", help),
        ("--genkey", daemon_genkey),
    ] {
        let out = with_closed_stdout(cmd);
        assert!(out.status.success(), "{name}: {:?}", out.status);
        assert_eq!(String::from_utf8(out.stderr).unwrap(), "", "{name}");
    }
}

#[test]
fn a_closed_stdout_does_not_hide_an_unrecognized_option() {
    // The usage goes to a closed stdout, but the error still reaches stderr.
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_yipd"));
    cmd.arg("--bogus");
    let out = with_closed_stdout(cmd);
    assert!(!out.status.success());
    assert_eq!(
        String::from_utf8(out.stderr).unwrap(),
        "Error: Custom { kind: InvalidInput, error: \"unrecognized option: --bogus\" }\n"
    );
    let out = with_closed_stdout(Command::new(env!("CARGO_BIN_EXE_yipd")));
    assert!(!out.status.success());
    assert_eq!(
        String::from_utf8(out.stderr).unwrap(),
        "Error: Custom { kind: InvalidInput, error: \"no config file specified\" }\n"
    );
}

#[test]
fn a_first_argument_without_a_dash_is_a_config_path() {
    // Not an unrecognized option: the file is read, and a missing one says so.
    let out = Command::new(env!("CARGO_BIN_EXE_yipd"))
        .arg("/nonexistent-yipd-dir/yipd.conf")
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert_eq!(out.stdout, b"");
    let err = String::from_utf8(out.stderr).unwrap();
    assert!(
        err.starts_with("Error: Os { code: 2, kind: NotFound"),
        "{err}"
    );
}
