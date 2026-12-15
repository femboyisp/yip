#![forbid(unsafe_code)]
#![allow(dead_code)]

//! The yip daemon. M6 wires device <-> transport <-> crypto <-> wire <-> io
//! and loads a static 2-peer config from a key=value file.

use yipd::config::Config;
use yipd::{addr, config, control, tunnel};

fn banner() -> String {
    format!("yipd {}", env!("CARGO_PKG_VERSION"))
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Inverse of [`hex_encode`]: decode a 64-char hex string into a 32-byte
/// pubkey. Returns `Err` (message on stderr already emitted by the caller)
/// on wrong length or a non-hex digit.
fn hex_decode_32(hex: &str) -> Result<[u8; 32], String> {
    // Single-sourced with the config parser so the two decoders can't drift.
    config::hex_to_32(hex).map_err(|e| e.to_string())
}

fn print_daemon_usage() {
    println!("Usage: yipd <config-file> [OPTIONS]");
    println!("       yipd --control <URL> --ticket <TICKET> [CONTROLLER OPTIONS]");
    println!("       yipd <COMMAND> [OPTIONS]");
    println!();
    println!("Commands:");
    println!("  status       Display daemon status and summary");
    println!("  peers        List connected peers and statistics");
    println!("  ticket       Generate or inspect network invitation tickets and QR codes");
    println!("  crypto       Inspect active cryptographic session states or trigger rekeying");
    println!("  metrics      Display runtime metrics and telemetry");
    println!("  top          Real-time ANSI telemetry dashboard");
    println!();
    println!("Options:");
    println!("  -c, --control <SOCKET>  UNIX domain control socket path");
    println!("      --cert <PATH>       Node certificate file, overriding the config's cert= (renewals are saved there)");
    println!("      --kem <ALGO>        Post-quantum KEM algorithm: mlkem768, mlkem1024, mlkem512 (default: mlkem768)");
    println!("      --mtu <BYTES>       TUN device MTU (576-65535, default: 1400)");
    println!("      --metrics-listen <ADDR> Prometheus/OTEL HTTP metrics listen address (e.g. 127.0.0.1:9184)");
    println!("      --shards <N|auto>   Worker shards for multi-core scaling (default: 1)");
    println!("      --crypto-workers <N|auto> Dedicated crypto workers (default: 0)");
    println!("      --driver <DRIVER>   I/O engine driver: epoll, uring, xdp");
    println!("      --xdp               Enable AF_XDP (XSK) zero-copy kernel bypass");
    println!("      --xdp-ifname <DEV>  Underlay network interface for AF_XDP binding");
    println!("      --xdp-mode <MODE>   XDP driver mode: auto, generic, native, offload");
    println!();
    println!("Controller options (yipd --control <URL>; the first start enrols with the ticket,");
    println!("later starts reuse the saved enrolment and need no ticket or controller):");
    println!("      --ticket <TICKET>   yip-ctrl enrolment ticket (first start only)");
    println!(
        "      --state <PATH>      Where the enrolment is kept (default: /etc/yip/<device>.ctrl)"
    );
    println!(
        "      --control-ca <PEM>  CA bundle to verify an https:// controller (default: system)"
    );
    println!("      --control-insecure  Allow plain http:// to a controller that is not loopback");
    println!(
        "      --ca-public <HEX>   Pin a yip-ca key (needed for a CA-backed mesh; repeatable)"
    );
    println!(
        "      --endpoint <IP:PORT> Endpoint to advertise (default: as the controller sees it)"
    );
    println!("      --allow-exit        Accept default routes (exit nodes) from the controller");
    println!("      --accept-routes <cidrs> Accept these controller routes outside the mesh pool");
    println!("      --device <NAME>, --listen <ADDR>, --name <NAME>");
    println!("      --genkey            Generate a fresh X25519 keypair");
    println!("      --addr <HEX-KEY>    Derive self-certifying mesh IPv6 address");
    println!("      --node-id <HEX-KEY> Derive rendezvous node ID");
    println!("  -V, --version           Print version");
    println!("  -h, --help              Print help");
}

fn print_cli_usage(subcmd: &str) {
    match subcmd {
        "status" => {
            println!("Usage: yipctl status [OPTIONS]");
            println!();
            println!("Display status and summary telemetry of the local yipd daemon.");
            println!();
            println!("Options:");
            println!("  -c, --control <SOCKET>  Path to yipd UNIX control socket");
            println!("      --json              Output raw JSON");
            println!("  -h, --help              Print help");
        }
        "peers" => {
            println!("Usage: yipctl peers [OPTIONS]");
            println!();
            println!("List peers and transport telemetry from the local yipd daemon.");
            println!();
            println!("Options:");
            println!("  -c, --control <SOCKET>  Path to yipd UNIX control socket");
            println!("      --json              Output raw JSON");
            println!("  -h, --help              Print help");
        }
        "metrics" => {
            println!("Usage: yipctl metrics [OPTIONS]");
            println!();
            println!("Display system, transport, crypto, and peer metrics.");
            println!();
            println!("Options:");
            println!("  -c, --control <SOCKET>  Path to yipd UNIX control socket");
            println!("      --json              Output raw JSON");
            println!("  -h, --help              Print help");
        }
        "top" => {
            println!("Usage: yipctl top [OPTIONS]");
            println!();
            println!("Real-time terminal dashboard of daemon throughput, loss & FEC recovery.");
            println!();
            println!("Options:");
            println!("  -c, --control <SOCKET>   Path to yipd UNIX control socket");
            println!("  -i, --interval <MILLIS>  Refresh interval in milliseconds [default: 500]");
            println!("  -h, --help               Print help");
        }
        "ping" => {
            println!("Usage: yipctl ping <PEER> [OPTIONS]");
            println!();
            println!("Send latency probes to a mesh peer through the active transport.");
            println!();
            println!("Options:");
            println!("  -c, --control <SOCKET>  Path to yipd UNIX control socket");
            println!("  -n, --count <COUNT>     Number of probes to transmit [default: 4]");
            println!(
                "  -W, --timeout <MILLIS>  Probe response timeout in milliseconds [default: 2000]"
            );
            println!("      --json              Output raw JSON");
            println!("  -h, --help              Print help");
        }
        "trace" | "traceroute" => {
            println!("Usage: yipctl trace <PEER> [OPTIONS]");
            println!();
            println!("Trace the multi-hop path and segment latencies across the mesh.");
            println!();
            println!("Options:");
            println!("  -c, --control <SOCKET>  Path to yipd UNIX control socket");
            println!("      --json              Output raw JSON");
            println!("  -h, --help              Print help");
        }
        "peer" => {
            println!("Usage: yipctl peer <add|rm> [ARGS] [OPTIONS]");
            println!();
            println!("Dynamically manage mesh peers at runtime.");
            println!();
            println!("Commands:");
            println!("  add <PUBLIC_KEY> [ENDPOINT] [TRANSPORT]  Add peer dynamically");
            println!("  rm  <PUBLIC_KEY>                         Remove peer");
            println!();
            println!("Options:");
            println!("  -c, --control <SOCKET>  Path to yipd UNIX control socket");
            println!("      --alias <ALIAS>     Human-readable nickname/alias for peer");
            println!("  -h, --help              Print help");
        }
        "ticket" => {
            println!("Usage: yipctl ticket <create|show> [ARGS] [OPTIONS]");
            println!();
            println!("Generate or inspect network onboarding tickets and terminal QR codes.");
            println!();
            println!("Commands:");
            println!("  create [--name <NAME>] [--route-mode <MODE>] [--endpoint <EP>]  Generate new ticket");
            println!("  show   <TICKET_OR_URI>                                          Display existing ticket");
            println!();
            println!("Options:");
            println!("  -c, --control <SOCKET>    Path to yipd UNIX control socket");
            println!("      --name <NAME>         Network human-readable name");
            println!("  -m, --route-mode <MODE>   Routing mode (MeshOnly, ExitNode, SplitTunnel)");
            println!("  -e, --endpoint <ADDR>     External endpoint (e.g. 203.0.113.1:51820)");
            println!("      --no-qr               Omit rendering terminal QR code");
            println!("      --json                Output raw JSON");
            println!("  -h, --help                Print help");
        }
        "fec" => {
            println!("Usage: yipctl fec <status|set> [OPTIONS]");
            println!();
            println!("Inspect or dynamically tune Reed-Solomon Forward Error Correction (FEC).");
            println!();
            println!("Commands:");
            println!("  status                               Query FEC recovery telemetry");
            println!("  set [--preset P] [--redundancy PCT]  Update redundancy ratio & shards");
            println!();
            println!("Options:");
            println!("  -c, --control <SOCKET>    Path to yipd UNIX control socket");
            println!("  -p, --preset <PRESET>     Preset (off, low, adaptive, hostile, custom)");
            println!("  -r, --redundancy <PCT>    Redundancy percentage (0..100)");
            println!("      --k <SHARDS>          Data shards count (K >= 1)");
            println!("      --m <SHARDS>          Parity shards count (M)");
            println!("      --json                Output raw JSON");
            println!("  -h, --help                Print help");
        }
        "daita" => {
            println!("Usage: yipctl daita <status|set> [OPTIONS]");
            println!();
            println!("Inspect or dynamically tune DAITA traffic analysis defenses.");
            println!();
            println!("Commands:");
            println!(
                "  status                               Query padding & decoy burst telemetry"
            );
            println!("  set [--preset P] [--buckets B1,B2]   Update quantization & cover bursts");
            println!();
            println!("Options:");
            println!("  -c, --control <SOCKET>          Path to yipd UNIX control socket");
            println!(
                "  -p, --preset <PRESET>           Preset (off, low, balanced, max, paranoid)"
            );
            println!("      --buckets <B1,B2,...>       Quantization buckets in bytes (e.g. 256,512,1024,1420)");
            println!("      --cover-interval <MILLIS>   Decoy burst interval in ms (0 to disable)");
            println!("      --burst <COUNT>             Decoy burst packet ceiling");
            println!("      --jitter <MILLIS>           Maximum egress micro-jitter delay in ms");
            println!("      --json                      Output raw JSON");
            println!("  -h, --help                      Print help");
        }
        "routes" => {
            println!("Usage: yipctl routes [OPTIONS]");
            println!();
            println!("Display the live mesh overlay routing table and next-hop metrics.");
            println!();
            println!("Options:");
            println!("  -c, --control <SOCKET>  Path to yipd UNIX control socket");
            println!("      --json              Output raw JSON");
            println!("  -h, --help              Print help");
        }
        "topology" => {
            println!("Usage: yipctl topology [OPTIONS]");
            println!();
            println!("Display the interactive mesh topology graph with nodes and link categories.");
            println!();
            println!("Options:");
            println!("  -c, --control <SOCKET>  Path to yipd UNIX control socket");
            println!("      --json              Output raw JSON");
            println!("  -h, --help              Print help");
        }
        "split" | "split-tunnel" => {
            println!("Usage: yipctl split <status|set> [OPTIONS]");
            println!();
            println!("Inspect or dynamically tune split-tunnel routing and traffic bypass rules.");
            println!();
            println!("Commands:");
            println!(
                "  status                               Query split-tunnel policy & telemetry"
            );
            println!("  set [--enable|--disable] [--mode M]  Update bypass rules & subnets");
            println!();
            println!("Options:");
            println!("  -c, --control <SOCKET>          Path to yipd UNIX control socket");
            println!("      --enable                    Enable split-tunnel policy enforcement");
            println!("      --disable                   Disable split-tunnel policy enforcement");
            println!("  -m, --mode <MODE>               Policy mode (exclude, include)");
            println!("      --cidrs <C1,C2,...>         Comma-separated subnets (e.g. 10.0.0.0/8)");
            println!("      --domains <D1,D2,...>       Comma-separated domain suffixes");
            println!("      --apps <A1,A2,...>          Comma-separated application names");
            println!("      --json                      Output raw JSON");
            println!("  -h, --help                      Print help");
        }
        "crypto" => {
            println!("Usage: yipctl crypto <status|rekey> [ARGS] [OPTIONS]");
            println!();
            println!("Inspect active cryptographic session states or trigger on-demand rekeying.");
            println!();
            println!("Commands:");
            println!("  status [PEER]  Display session epoch, handshake params, and replay floors");
            println!("  rekey <PEER>   Trigger immediate on-demand session rekeying");
            println!();
            println!("Options:");
            println!("  -c, --control <SOCKET>  Path to yipd UNIX control socket");
            println!("      --json              Output raw JSON");
            println!("  -h, --help              Print help");
        }
        "xdp" => {
            println!("Usage: yipctl xdp <status|set> [OPTIONS]");
            println!();
            println!("Inspect eBPF XDP zero-copy telemetry or tune hardware offload driver modes.");
            println!();
            println!("Commands:");
            println!(
                "  status                       Query XDP driver mode, ring drops, and telemetry"
            );
            println!("  set [--mode <M>] [M]         Set XDP attachment mode (auto, generic, native, offload)");
            println!();
            println!("Options:");
            println!("  -c, --control <SOCKET>  Path to yipd UNIX control socket");
            println!(
                "  -m, --mode <MODE>       XDP attachment mode (auto, generic, native, offload)"
            );
            println!("      --json              Output raw JSON");
            println!("  -h, --help              Print help");
        }
        "reload" => {
            println!("Usage: yipctl reload [CONFIG_FILE] [OPTIONS]");
            println!();
            println!("Dynamically reload daemon configuration from disk without network downtime.");
            println!();
            println!("Options:");
            println!("  -c, --control <SOCKET>  Path to yipd UNIX control socket");
            println!("      --json              Output raw JSON");
            println!("  -h, --help              Print help");
        }
        "config" => {
            println!("Usage: yipctl config [get] [OPTIONS]");
            println!();
            println!("Inspect active running daemon configuration.");
            println!();
            println!("Options:");
            println!("  -c, --control <SOCKET>  Path to yipd UNIX control socket");
            println!("      --json              Output raw JSON");
            println!("  -h, --help              Print help");
        }
        _ => {
            println!("Usage: yipctl <COMMAND> [OPTIONS]");
            println!();
            println!("Commands:");
            println!("  status    Display daemon status and summary");
            println!("  peers     List connected peers and statistics");
            println!("  config    Inspect active running daemon configuration");
            println!("  reload    Reload daemon configuration dynamically from file");
            println!("  crypto    Inspect active crypto session states or trigger rekeying");
            println!("  xdp       Inspect eBPF XDP telemetry or configure hardware offload mode");
            println!("  metrics   Display runtime metrics and telemetry");
            println!("  routes    Display live mesh overlay routing table");
            println!("  topology  Display mesh topology graph projection");
            println!("  split     Inspect or configure split-tunnel bypass rules");
            println!("  top       Real-time ANSI telemetry dashboard");
            println!("  ping      Probe round-trip latency to a peer");
            println!("  trace     Trace multi-hop path and segment latencies across mesh");
            println!("  peer      Dynamically add or remove peers");
            println!("  ticket    Generate or inspect network onboarding tickets and QR codes");
            println!("  fec       Query or configure dynamic Reed-Solomon FEC");
            println!("  daita     Query or configure dynamic DAITA traffic defense");
            println!("  cert      Display certificate status or trigger manual renewal");
            println!();
            println!("Options:");
            println!("  -V, --version  Print version");
            println!("  -h, --help     Print help");
        }
    }
}

/// How often `yipd cert renew` polls `cert status` while a renewal runs.
const CLI_RENEW_INTERVAL: std::time::Duration = std::time::Duration::from_millis(250);

/// How long `yipd cert renew` follows a renewal: the daemon's own limit
/// (`RENEWAL_TIMEOUT`, 30 s) and a little for the result to reach
/// `cert status`.
const CLI_RENEW_WAIT: std::time::Duration = std::time::Duration::from_secs(35);

/// What `yipd cert renew` does, with the daemon behind `query`: asks for a
/// renewal, then polls `cert status` every `interval`, for at most `wait`,
/// until none is running. An older daemon renews within the request and says so; an
/// automatic renewal already running is followed instead.
fn cert_renew(
    query: &mut dyn FnMut(
        yipd::control::ControlCmd,
    ) -> Result<yipd::control::ControlResponse, String>,
    json: bool,
    interval: std::time::Duration,
    wait: std::time::Duration,
    out: &mut dyn std::io::Write,
    err: &mut dyn std::io::Write,
) -> std::io::Result<()> {
    use yipd::control::{ControlCmd, ControlResponse};
    let renewals_of = |resp: &ControlResponse| match resp {
        ControlResponse::CertStatus { renewals, .. } => Some(*renewals),
        _ => None,
    };
    let before = query(ControlCmd::CertStatus)
        .ok()
        .and_then(|r| renewals_of(&r))
        .unwrap_or(0);
    let resp = query(ControlCmd::CertRenew).map_err(std::io::Error::other)?;
    match &resp {
        ControlResponse::CertRenew {
            renewed: true,
            message,
            new_not_after,
            ..
        } => {
            if json {
                writeln!(out, "{}", serde_json::to_string_pretty(&resp).unwrap())?;
            } else {
                writeln!(out, "\x1b[1;32m✓\x1b[0m {message}")?;
                if let Some(na) = new_not_after {
                    writeln!(out, "  New Not After: {na}")?;
                }
            }
            return Ok(());
        }
        ControlResponse::CertRenew { .. } => {}
        // An automatic renewal is running: follow that one.
        ControlResponse::Err { error, .. } if error.contains("already in progress") => {}
        ControlResponse::Err { error, .. } => {
            if json {
                writeln!(out, "{}", serde_json::to_string_pretty(&resp).unwrap())?;
            } else {
                writeln!(err, "\x1b[1;31m✗\x1b[0m Error: {error}")?;
            }
            return Err(std::io::Error::other(error.clone()));
        }
        other => {
            return Err(std::io::Error::other(format!(
                "unexpected reply: {other:?}"
            )))
        }
    }
    if !json {
        writeln!(out, "Renewing with the threshold CA...")?;
    }
    let deadline = std::time::Instant::now() + wait;
    loop {
        std::thread::sleep(interval);
        let status = query(ControlCmd::CertStatus).map_err(std::io::Error::other)?;
        let ControlResponse::CertStatus {
            renewal_in_progress,
            renewals,
            not_after,
            ref last_renewal_error,
            ref cert_save_error,
            ..
        } = status
        else {
            return Err(std::io::Error::other(format!(
                "unexpected reply: {status:?}"
            )));
        };
        if renewal_in_progress {
            if deadline
                .saturating_duration_since(std::time::Instant::now())
                .is_zero()
            {
                return Err(std::io::Error::other(
                    "the renewal is still running; check `yipd cert status`",
                ));
            }
            continue;
        }
        if json {
            writeln!(out, "{}", serde_json::to_string_pretty(&status).unwrap())?;
        }
        if renewals > before {
            if !json {
                writeln!(out, "\x1b[1;32m✓\x1b[0m certificate renewed")?;
                writeln!(out, "  New Not After: {not_after}")?;
                if let Some(e) = cert_save_error {
                    writeln!(out, "\x1b[1;33m!\x1b[0m {e}")?;
                }
            }
            return Ok(());
        }
        let error = last_renewal_error
            .clone()
            .unwrap_or_else(|| "the renewal did not complete".into());
        if !json {
            writeln!(
                err,
                "\x1b[1;31m✗\x1b[0m certificate renewal failed: {error}"
            )?;
        }
        return Err(std::io::Error::other(error));
    }
}

/// A CLI subcommand against the real control socket, printing to the
/// terminal.
fn run_client_subcommand(subcmd: &str, args: impl Iterator<Item = String>) -> std::io::Result<()> {
    client_subcommand(
        subcmd,
        args,
        &mut control::client_query,
        &mut std::io::stdout(),
        &mut std::io::stderr(),
    )
}

/// The daemon behind a socket path: [`control::client_query`] in
/// production, a script in tests.
type SocketQuery<'a> = dyn FnMut(&std::path::Path, control::ControlCmd) -> Result<control::ControlResponse, String>
    + 'a;

/// What `run_client_subcommand` does, with the daemon behind `query` and
/// output to `out` and `err`, so it can be tested in process (cargo-mutants
/// does not see a binary started by a test). The `peer`, `cert` and `fec`
/// subcommands go through `query`, `out` and `err`; the others still open
/// the socket and print themselves (#437).
fn client_subcommand(
    subcmd: &str,
    mut args: impl Iterator<Item = String>,
    query: &mut SocketQuery<'_>,
    out: &mut dyn std::io::Write,
    err: &mut dyn std::io::Write,
) -> std::io::Result<()> {
    let mut control_path = None;
    let mut json = false;
    let mut interval_ms = 500u64;
    let mut preset = None;
    let mut redundancy = None;
    let mut k_shards = None;
    let mut m_shards = None;
    let mut buckets: Option<Vec<usize>> = None;
    let mut cover_interval: Option<u64> = None;
    let mut cover_burst: Option<u64> = None;
    let mut jitter: Option<u64> = None;
    let mut mode: Option<String> = None;
    let mut split_enabled: Option<bool> = None;
    let mut cidrs: Option<Vec<String>> = None;
    let mut domains: Option<Vec<String>> = None;
    let mut apps: Option<Vec<String>> = None;
    let mut ping_count = 4u32;
    let mut ping_timeout = 2000u64;
    let mut alias: Option<String> = None;
    let mut ticket_name: Option<String> = None;
    let mut ticket_endpoint: Option<String> = None;
    let mut no_qr = false;
    let mut positional: Vec<String> = Vec::new();

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--control" | "-c" => {
                let p = args.next().ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "--control requires a socket path",
                    )
                })?;
                control_path = Some(std::path::PathBuf::from(p));
            }
            "--json" => {
                json = true;
            }
            "--interval" | "-i" => {
                let s = args.next().ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "--interval requires milliseconds (e.g. 500)",
                    )
                })?;
                interval_ms = s.parse::<u64>().map_err(|e| {
                    std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string())
                })?;
            }
            "--preset" | "-p" => {
                let p = args.next().ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "--preset requires a preset name (off, low, adaptive, hostile)",
                    )
                })?;
                preset = Some(p);
            }
            "--redundancy" | "-r" => {
                let r = args.next().ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "--redundancy requires a percentage (0..100)",
                    )
                })?;
                let pct = r.parse::<u8>().map_err(|e| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("invalid redundancy percentage: {e}"),
                    )
                })?;
                redundancy = Some(pct);
            }
            "--k" => {
                let k = args.next().ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "--k requires data shards count",
                    )
                })?;
                let k_val = k.parse::<usize>().map_err(|e| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("invalid data shards: {e}"),
                    )
                })?;
                k_shards = Some(k_val);
            }
            "--m" => {
                let m = args.next().ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "--m requires parity shards count",
                    )
                })?;
                let m_val = m.parse::<usize>().map_err(|e| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("invalid parity shards: {e}"),
                    )
                })?;
                m_shards = Some(m_val);
            }
            "--buckets" => {
                let s = args.next().ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "--buckets requires comma-separated byte sizes (e.g. 256,512,1024)",
                    )
                })?;
                let mut parsed_buckets = Vec::new();
                for part in s.split(',') {
                    let trimmed = part.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    let b = trimmed.parse::<usize>().map_err(|e| {
                        std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            format!("invalid bucket size '{trimmed}': {e}"),
                        )
                    })?;
                    parsed_buckets.push(b);
                }
                buckets = Some(parsed_buckets);
            }
            "--cover-interval" => {
                let s = args.next().ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "--cover-interval requires milliseconds (e.g. 500)",
                    )
                })?;
                let civ = s.parse::<u64>().map_err(|e| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("invalid cover interval: {e}"),
                    )
                })?;
                cover_interval = Some(civ);
            }
            "--burst" | "--cover-burst" => {
                let s = args.next().ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "--burst requires packet count (e.g. 2)",
                    )
                })?;
                let b = s.parse::<u64>().map_err(|e| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("invalid burst count: {e}"),
                    )
                })?;
                cover_burst = Some(b);
            }
            "--jitter" => {
                let s = args.next().ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "--jitter requires milliseconds (e.g. 2)",
                    )
                })?;
                let j = s.parse::<u64>().map_err(|e| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("invalid jitter: {e}"),
                    )
                })?;
                jitter = Some(j);
            }
            "--mode" | "-m" => {
                let m = args.next().ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "--mode requires mode name (exclude, include)",
                    )
                })?;
                mode = Some(m);
            }
            "--enable" => {
                split_enabled = Some(true);
            }
            "--disable" => {
                split_enabled = Some(false);
            }
            "--cidrs" => {
                let s = args.next().ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "--cidrs requires comma-separated subnets (e.g. 10.0.0.0/8,192.168.0.0/16)",
                    )
                })?;
                let list = s
                    .split(',')
                    .map(|c| c.trim().to_string())
                    .filter(|c| !c.is_empty())
                    .collect();
                cidrs = Some(list);
            }
            "--domains" => {
                let s = args.next().ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "--domains requires comma-separated domain suffixes",
                    )
                })?;
                let list = s
                    .split(',')
                    .map(|d| d.trim().to_string())
                    .filter(|d| !d.is_empty())
                    .collect();
                domains = Some(list);
            }
            "--apps" => {
                let s = args.next().ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "--apps requires comma-separated application names",
                    )
                })?;
                let list = s
                    .split(',')
                    .map(|a| a.trim().to_string())
                    .filter(|a| !a.is_empty())
                    .collect();
                apps = Some(list);
            }
            "--count" | "-n" => {
                let s = args.next().ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "--count requires packet count (e.g. 4)",
                    )
                })?;
                let c = s.parse::<u32>().map_err(|e| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("invalid count: {e}"),
                    )
                })?;
                ping_count = c;
            }
            "--timeout" | "-W" => {
                let s = args.next().ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "--timeout requires milliseconds (e.g. 2000)",
                    )
                })?;
                let t = s.parse::<u64>().map_err(|e| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("invalid timeout: {e}"),
                    )
                })?;
                ping_timeout = t;
            }
            "--alias" => {
                let a = args.next().ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "--alias requires a peer nickname/alias",
                    )
                })?;
                alias = Some(a);
            }
            "--name" => {
                let n = args.next().ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "--name requires a network name",
                    )
                })?;
                ticket_name = Some(n);
            }
            "--route-mode" => {
                let m = args.next().ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "--route-mode requires a mode (MeshOnly, ExitNode, SplitTunnel)",
                    )
                })?;
                mode = Some(m);
            }
            "--endpoint" | "-e" => {
                let ep = args.next().ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "--endpoint requires an address (e.g. 203.0.113.1:51820)",
                    )
                })?;
                ticket_endpoint = Some(ep);
            }
            "--no-qr" => {
                no_qr = true;
            }
            "--help" | "-h" => {
                print_cli_usage(subcmd);
                return Ok(());
            }
            other if !other.starts_with('-') => {
                positional.push(other.to_string());
            }
            other => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("unrecognized option: {other}"),
                ));
            }
        }
    }

    let socket = control::resolve_control_socket(control_path.as_deref());
    let mut ask = |cmd| query(&socket, cmd);

    match subcmd {
        "status" => control::run_cli_status(&socket, json).map_err(std::io::Error::other),
        "peers" => control::run_cli_peers(&socket, json).map_err(std::io::Error::other),
        "top" => control::run_cli_top(&socket, interval_ms).map_err(std::io::Error::other),
        "ping" => {
            let target = positional.first().map(|s| s.as_str()).unwrap_or("");
            control::run_cli_ping(&socket, target, ping_count, ping_timeout, json)
                .map_err(std::io::Error::other)
        }
        "trace" | "traceroute" => {
            let target = positional.first().map(|s| s.as_str()).unwrap_or("");
            control::run_cli_trace(&socket, target, json).map_err(std::io::Error::other)
        }
        "peer" => {
            if positional.is_empty() {
                print_cli_usage("peer");
                return Ok(());
            }
            match positional[0].as_str() {
                "add" => {
                    if positional.len() < 2 {
                        writeln!(
                            err,
                            "Usage: yipctl peer add <PUBLIC_KEY> [ENDPOINT] [TRANSPORT]"
                        )?;
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            "missing public key",
                        ));
                    }
                    let pk = &positional[1];
                    let ep = positional.get(2).map(|s| s.as_str());
                    let tr = positional.get(3).map(|s| s.as_str());
                    control::peer_add(&mut ask, pk, ep, tr, alias.as_deref(), out)
                        .map_err(std::io::Error::other)
                }
                "rm" => {
                    if positional.len() < 2 {
                        writeln!(err, "Usage: yipctl peer rm <PUBLIC_KEY>")?;
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            "missing public key",
                        ));
                    }
                    let resp = ask(control::ControlCmd::RemovePeer {
                        public_key: positional[1].clone(),
                    })
                    .map_err(std::io::Error::other)?;
                    print_ack(&resp, out)
                }
                "set-transport" => {
                    if positional.len() < 3 {
                        writeln!(
                            err,
                            "Usage: yipctl peer set-transport <PUBLIC_KEY> <TRANSPORT>"
                        )?;
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            "missing parameters",
                        ));
                    }
                    let resp = ask(control::ControlCmd::SetTransport {
                        public_key: positional[1].clone(),
                        transport: positional[2..].join(" "),
                    })
                    .map_err(std::io::Error::other)?;
                    print_ack(&resp, out)
                }
                other => {
                    writeln!(err, "Unknown peer action: {other}")?;
                    Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "unknown peer action",
                    ))
                }
            }
        }
        "ticket" => {
            if positional.is_empty() {
                print_cli_usage("ticket");
                return Ok(());
            }
            match positional[0].as_str() {
                "create" => control::run_cli_ticket_create(
                    &socket,
                    ticket_name,
                    mode,
                    ticket_endpoint,
                    no_qr,
                    json,
                )
                .map_err(std::io::Error::other),
                "show" => {
                    if positional.len() < 2 {
                        eprintln!("Usage: yipctl ticket show <TICKET_OR_URI> [OPTIONS]");
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            "missing ticket or URI payload",
                        ));
                    }
                    let raw = &positional[1];
                    control::run_cli_ticket_show(raw, no_qr, json).map_err(std::io::Error::other)
                }
                other => {
                    eprintln!("Unknown ticket action: {other}");
                    Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "unknown ticket action (expected 'create' or 'show')",
                    ))
                }
            }
        }
        "cert" => {
            if positional.is_empty() {
                writeln!(out, "Usage: yipd cert <status|renew>")?;
                return Ok(());
            }
            match positional[0].as_str() {
                "status" => {
                    let resp =
                        ask(control::ControlCmd::CertStatus).map_err(std::io::Error::other)?;
                    print_cert_status(&resp, json, out, err)
                }
                "renew" => cert_renew(&mut ask, json, CLI_RENEW_INTERVAL, CLI_RENEW_WAIT, out, err),
                other => {
                    writeln!(err, "Unknown cert action: {other}")?;
                    Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "unknown cert action",
                    ))
                }
            }
        }
        "fec" => {
            let action = positional.first().map(|s| s.as_str()).unwrap_or("status");
            match action {
                "status" => control::fec_status(&mut ask, json, out).map_err(std::io::Error::other),
                "set" => control::fec_set(&mut ask, preset, redundancy, k_shards, m_shards, out)
                    .map_err(std::io::Error::other),
                other => {
                    writeln!(err, "Unknown fec action: {other}")?;
                    Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("unknown fec action: {other}"),
                    ))
                }
            }
        }
        "daita" => {
            let action = positional.first().map(|s| s.as_str()).unwrap_or("status");
            match action {
                "status" => {
                    control::run_cli_daita_status(&socket, json).map_err(std::io::Error::other)
                }
                "set" => control::run_cli_daita_set(
                    &socket,
                    preset,
                    buckets,
                    cover_interval,
                    cover_burst,
                    jitter,
                )
                .map_err(std::io::Error::other),
                other => {
                    eprintln!("Unknown daita action: {other}");
                    Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("unknown daita action: {other}"),
                    ))
                }
            }
        }
        "routes" => control::run_cli_routes(&socket, json).map_err(std::io::Error::other),
        "topology" => control::run_cli_topology(&socket, json).map_err(std::io::Error::other),
        "split" | "split-tunnel" => {
            let action = positional.first().map(|s| s.as_str()).unwrap_or("status");
            match action {
                "status" => {
                    control::run_cli_split_status(&socket, json).map_err(std::io::Error::other)
                }
                "set" => {
                    control::run_cli_split_set(&socket, split_enabled, mode, cidrs, domains, apps)
                        .map_err(std::io::Error::other)
                }
                other => {
                    eprintln!("Unknown split action: {other}");
                    Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("unknown split action: {other}"),
                    ))
                }
            }
        }
        "metrics" => control::run_cli_metrics(&socket, json).map_err(std::io::Error::other),
        "xdp" => {
            let action = positional.first().map(|s| s.as_str()).unwrap_or("status");
            match action {
                "status" => {
                    control::run_cli_xdp_status(&socket, json).map_err(std::io::Error::other)
                }
                "set" => {
                    let chosen_mode = mode.or_else(|| positional.get(1).cloned()).ok_or_else(|| {
                        std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            "xdp set requires --mode <auto|generic|native|offload> or positional mode",
                        )
                    })?;
                    control::run_cli_xdp_set(&socket, &chosen_mode, json)
                        .map_err(std::io::Error::other)
                }
                other => {
                    eprintln!("Unknown xdp action: {other}");
                    Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("unknown xdp action: {other} (valid: status, set)"),
                    ))
                }
            }
        }
        "crypto" => {
            let action = positional.first().map(|s| s.as_str()).unwrap_or("status");
            match action {
                "status" => {
                    let peer_target = positional.get(1).cloned();
                    control::run_cli_crypto_status(&socket, peer_target.as_deref(), json)
                        .map_err(std::io::Error::other)
                }
                "rekey" => {
                    let peer_target = positional.get(1).cloned().ok_or_else(|| {
                        std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            "crypto rekey requires a <PEER> argument",
                        )
                    })?;
                    control::run_cli_trigger_rekey(&socket, &peer_target, json)
                        .map_err(std::io::Error::other)
                }
                other => {
                    eprintln!("Unknown crypto action: {other}");
                    Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("unknown crypto action: {other} (valid: status, rekey)"),
                    ))
                }
            }
        }
        "reload" => {
            let custom_path = positional.first().map(|s| s.as_str());
            control::run_cli_reload(&socket, custom_path, json)
        }
        "config" => control::run_cli_config(&socket, json),
        _ => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("unknown subcommand: {subcmd}"),
        )),
    }
}

/// A daemon's `Ack` as a green tick and its message; any other reply
/// prints nothing.
fn print_ack(resp: &control::ControlResponse, out: &mut dyn std::io::Write) -> std::io::Result<()> {
    if let control::ControlResponse::Ack { message, .. } = resp {
        writeln!(out, "\x1b[1;32m✓\x1b[0m {message}")?;
    }
    Ok(())
}

/// `yipd cert status`: the reply as JSON, as a table, or its error on `err`.
fn print_cert_status(
    resp: &control::ControlResponse,
    json: bool,
    out: &mut dyn std::io::Write,
    err: &mut dyn std::io::Write,
) -> std::io::Result<()> {
    if json {
        writeln!(out, "{}", serde_json::to_string_pretty(resp).unwrap())?;
    } else if let control::ControlResponse::CertStatus {
        not_before,
        not_after,
        ttl_remaining_secs,
        renewal_threshold_secs,
        is_threshold_ca,
        renewal_in_progress,
        renewals,
        last_renewal_error,
        cert_save_error,
        ..
    } = resp
    {
        writeln!(out, "Certificate Status:")?;
        writeln!(out, "  Not Before:        {not_before}")?;
        writeln!(out, "  Not After:         {not_after}")?;
        writeln!(out, "  TTL Remaining:     {ttl_remaining_secs}s")?;
        writeln!(
            out,
            "  Renewal Threshold: {renewal_threshold_secs}s (70% TTL)"
        )?;
        writeln!(
            out,
            "  Threshold CA:      {}",
            if *is_threshold_ca {
                "configured"
            } else {
                "none (offline root CA)"
            }
        )?;
        if *is_threshold_ca {
            writeln!(
                out,
                "  Renewal:           {}",
                if *renewal_in_progress {
                    "in progress"
                } else {
                    "idle"
                }
            )?;
            writeln!(out, "  Renewed:           {renewals} time(s) since start")?;
        }
        if let Some(e) = last_renewal_error {
            writeln!(out, "  Last Renewal Error: {e}")?;
        }
        if let Some(e) = cert_save_error {
            writeln!(out, "  Not Saved:         {e}")?;
        }
    } else if let control::ControlResponse::Err { error, .. } = resp {
        writeln!(err, "\x1b[1;31m✗\x1b[0m Error: {error}")?;
    }
    Ok(())
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct DaemonOverrides {
    pub control: Option<std::path::PathBuf>,
    pub cert: Option<std::path::PathBuf>,
    pub kem: Option<yip_crypto::PqKemAlgorithm>,
    pub mtu: Option<u32>,
    pub metrics_listen: Option<std::net::SocketAddr>,
    pub shards: Option<usize>,
    pub crypto_workers: Option<usize>,
    pub driver: Option<String>,
    pub xdp: Option<bool>,
    pub xdp_ifname: Option<String>,
    pub xdp_mode: Option<String>,
}

pub(crate) fn parse_daemon_flags(
    args: &mut impl Iterator<Item = String>,
) -> std::io::Result<DaemonOverrides> {
    let mut overrides = DaemonOverrides::default();
    while let Some(arg) = args.next() {
        if arg == "--control" || arg == "-c" {
            let cpath = args.next().ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "--control requires a socket path argument",
                )
            })?;
            overrides.control = Some(std::path::PathBuf::from(cpath));
        } else if arg == "--cert" {
            let cpath = args.next().ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "--cert requires a certificate file path argument",
                )
            })?;
            overrides.cert = Some(std::path::PathBuf::from(cpath));
        } else if arg == "--kem" {
            let kstr = args.next().ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "--kem requires an algorithm argument (mlkem768, mlkem1024, mlkem512)",
                )
            })?;
            let kem: yip_crypto::PqKemAlgorithm = kstr.parse().map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("invalid kem '{kstr}': expected mlkem768, mlkem1024, or mlkem512"),
                )
            })?;
            overrides.kem = Some(kem);
        } else if arg == "--mtu" {
            let mstr = args.next().ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "--mtu requires a byte count argument",
                )
            })?;
            let m: u32 = mstr.parse().map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("invalid mtu '{mstr}': must be an integer"),
                )
            })?;
            if !(576..=65535).contains(&m) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("invalid mtu '{m}': must be between 576 and 65535"),
                ));
            }
            overrides.mtu = Some(m);
        } else if arg == "--metrics-listen" {
            let mstr = args.next().ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "--metrics-listen requires a socket address argument (e.g. 127.0.0.1:9184)",
                )
            })?;
            let addr: std::net::SocketAddr = mstr.parse().map_err(|e| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("invalid metrics listen address '{mstr}': {e}"),
                )
            })?;
            overrides.metrics_listen = Some(addr);
        } else if arg == "--shards" {
            let sstr = args.next().ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "--shards requires a count or 'auto'",
                )
            })?;
            let n = if sstr.eq_ignore_ascii_case("auto") {
                std::thread::available_parallelism()
                    .map(|p| p.get().min(8))
                    .unwrap_or(1)
            } else {
                let parsed: usize = sstr.parse().map_err(|_| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("invalid shards count '{sstr}': must be integer or 'auto'"),
                    )
                })?;
                if parsed == 0 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "shards must be at least 1",
                    ));
                }
                parsed
            };
            overrides.shards = Some(n);
        } else if arg == "--crypto-workers" {
            let cstr = args.next().ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "--crypto-workers requires a count or 'auto'",
                )
            })?;
            let n = if cstr.eq_ignore_ascii_case("auto") {
                std::thread::available_parallelism()
                    .map(|p| {
                        let count = p.get();
                        if count > 2 {
                            (count / 2).min(4)
                        } else {
                            0
                        }
                    })
                    .unwrap_or(0)
            } else {
                cstr.parse::<usize>().map_err(|_| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("invalid crypto-workers count '{cstr}': must be integer or 'auto'"),
                    )
                })?
            };
            overrides.crypto_workers = Some(n);
        } else if arg == "--driver" {
            let dstr = args.next().ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "--driver requires a driver name (epoll, uring, xdp)",
                )
            })?;
            match dstr.to_ascii_lowercase().as_str() {
                "epoll" | "poll" => {
                    overrides.driver = Some("epoll".to_string());
                    overrides.xdp = Some(false);
                }
                "uring" | "io_uring" => {
                    overrides.driver = Some("uring".to_string());
                    overrides.xdp = Some(false);
                }
                "xdp" | "af_xdp" => {
                    overrides.driver = Some("xdp".to_string());
                    overrides.xdp = Some(true);
                }
                other => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("invalid driver '{other}', expected one of: epoll, uring, xdp"),
                    ));
                }
            }
        } else if arg == "--xdp" {
            overrides.xdp = Some(true);
        } else if arg == "--no-xdp" {
            overrides.xdp = Some(false);
        } else if arg == "--xdp-ifname" {
            let ifname = args.next().ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "--xdp-ifname requires an interface name argument",
                )
            })?;
            overrides.xdp_ifname = Some(ifname);
        } else if arg == "--xdp-mode" {
            let mode = args.next().ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "--xdp-mode requires a mode argument (auto, generic, native, offload)",
                )
            })?;
            match mode.to_ascii_lowercase().as_str() {
                "auto" | "generic" | "native" | "offload" => {
                    overrides.xdp_mode = Some(mode.to_ascii_lowercase());
                }
                other => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("invalid xdp-mode '{other}', expected one of: auto, generic, native, offload"),
                    ));
                }
            }
        } else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("unrecognized option: {arg}"),
            ));
        }
    }
    Ok(overrides)
}

fn main() -> std::io::Result<()> {
    let mut args = std::env::args();
    let prog_name = args.next();

    let is_yipctl = prog_name
        .as_deref()
        .and_then(|p| std::path::Path::new(p).file_name())
        .map(|f| f == "yipctl")
        .unwrap_or(false);

    if is_yipctl {
        match args.next().as_deref() {
            Some("--version") | Some("-V") => {
                println!("{}", banner());
                return Ok(());
            }
            Some("--help") | Some("-h") | None => {
                print_cli_usage("");
                return Ok(());
            }
            Some("status") => return run_client_subcommand("status", args),
            Some("peers") => return run_client_subcommand("peers", args),
            Some("top") => return run_client_subcommand("top", args),
            Some("ping") => return run_client_subcommand("ping", args),
            Some("trace") | Some("traceroute") => return run_client_subcommand("trace", args),
            Some("peer") => return run_client_subcommand("peer", args),
            Some("fec") => return run_client_subcommand("fec", args),
            Some("daita") => return run_client_subcommand("daita", args),
            Some("cert") => return run_client_subcommand("cert", args),
            Some("routes") => return run_client_subcommand("routes", args),
            Some("topology") => return run_client_subcommand("topology", args),
            Some("split") | Some("split-tunnel") => return run_client_subcommand("split", args),
            Some("metrics") => return run_client_subcommand("metrics", args),
            Some("crypto") => return run_client_subcommand("crypto", args),
            Some("xdp") => return run_client_subcommand("xdp", args),
            Some("reload") => return run_client_subcommand("reload", args),
            Some("config") => return run_client_subcommand("config", args),
            Some("genkey") | Some("--genkey") => {
                let kp = yip_crypto::generate_keypair();
                let (pq_ek, _) = yip_crypto::derive_pq_keypair(
                    &kp.private,
                    yip_crypto::PqKemAlgorithm::MlKem768,
                );
                println!("private={}", hex_encode(&kp.private));
                println!("public={}", hex_encode(&kp.public));
                println!("pq_public={}", hex_encode(pq_ek.as_bytes()));
                return Ok(());
            }
            Some("addr") | Some("--addr") => {
                let hex = args.next().ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "addr requires a 64-char hex pubkey argument",
                    )
                })?;
                let pubkey = hex_decode_32(&hex)
                    .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
                println!("{}", addr::node_addr(&pubkey));
                return Ok(());
            }
            Some("node-id") | Some("--node-id") => {
                let hex = args.next().ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "node-id requires a 64-char hex pubkey argument",
                    )
                })?;
                let pubkey = hex_decode_32(&hex)
                    .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
                println!("{}", hex_encode(&yip_membership::node_id(&pubkey)));
                return Ok(());
            }
            Some(unknown) => {
                eprintln!("yipctl: unknown command '{unknown}'");
                eprintln!("See 'yipctl --help' for available commands.");
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("unknown command: {unknown}"),
                ));
            }
        }
    }

    match args.next().as_deref() {
        Some("status") => run_client_subcommand("status", args),
        Some("peers") => run_client_subcommand("peers", args),
        Some("top") => run_client_subcommand("top", args),
        Some("ping") => run_client_subcommand("ping", args),
        Some("trace") | Some("traceroute") => run_client_subcommand("trace", args),
        Some("peer") => run_client_subcommand("peer", args),
        Some("fec") => run_client_subcommand("fec", args),
        Some("daita") => run_client_subcommand("daita", args),
        Some("cert") => run_client_subcommand("cert", args),
        Some("routes") => run_client_subcommand("routes", args),
        Some("topology") => run_client_subcommand("topology", args),
        Some("split") | Some("split-tunnel") => run_client_subcommand("split", args),
        Some("metrics") => run_client_subcommand("metrics", args),
        Some("crypto") => run_client_subcommand("crypto", args),
        Some("xdp") => run_client_subcommand("xdp", args),
        Some("reload") => run_client_subcommand("reload", args),
        Some("config") => run_client_subcommand("config", args),
        Some("--version") | Some("-V") => {
            println!("{}", banner());
            Ok(())
        }
        Some("--help") | Some("-h") => {
            print_daemon_usage();
            Ok(())
        }
        Some("--control") => {
            let url = args.next().ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "--control requires a controller URL (e.g. https://ctrl.example.com)",
                )
            })?;
            let cli = yipd::ctrl_state::parse_cli_control(url, &mut args)?;
            let config =
                yipd::ctrl_state::cli_config(&cli, &yipd::ctrl_client::enroll_with_controller)?;
            tunnel::run(config)
        }
        Some("--genkey") => {
            let kp = yip_crypto::generate_keypair();
            let (pq_ek, _) =
                yip_crypto::derive_pq_keypair(&kp.private, yip_crypto::PqKemAlgorithm::MlKem768);
            println!("private={}", hex_encode(&kp.private));
            println!("public={}", hex_encode(&kp.public));
            println!("pq_public={}", hex_encode(pq_ek.as_bytes()));
            Ok(())
        }
        Some("--addr") => {
            let hex = args.next().ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "--addr requires a 64-char hex pubkey argument",
                )
            })?;
            let pubkey = hex_decode_32(&hex)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
            println!("{}", addr::node_addr(&pubkey));
            Ok(())
        }
        Some("--node-id") => {
            let hex = args.next().ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "--node-id requires a 64-char hex pubkey argument",
                )
            })?;
            let pubkey = hex_decode_32(&hex)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
            println!("{}", hex_encode(&yip_membership::node_id(&pubkey)));
            Ok(())
        }
        Some(arg) if arg.starts_with('-') => {
            print_daemon_usage();
            Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("unrecognized option: {arg}"),
            ))
        }
        Some(path) => {
            let overrides = parse_daemon_flags(&mut args)?;

            let text = std::fs::read_to_string(path)?;
            let mut config =
                Config::parse_with_cert(&text, overrides.cert.as_deref(), &mut |notice| {
                    eprintln!("yipd: {notice}")
                })?;
            config.config_path = Some(std::path::PathBuf::from(path));
            if let Some(sock_path) = overrides.control {
                config.control_socket = Some(sock_path);
            }
            if let Some(kem) = overrides.kem {
                config.kem = kem;
            }
            if let Some(mtu) = overrides.mtu {
                config.mtu = Some(mtu);
            }
            if let Some(maddr) = overrides.metrics_listen {
                config.metrics_listen = Some(maddr);
            }
            if let Some(shards) = overrides.shards {
                config.shards = shards;
            }
            if let Some(cw) = overrides.crypto_workers {
                config.crypto_workers = cw;
            }
            if let Some(driver) = overrides.driver {
                config.driver = Some(driver);
            }
            if let Some(xdp) = overrides.xdp {
                config.xdp = xdp;
            }
            if let Some(ifname) = overrides.xdp_ifname {
                config.xdp_ifname = Some(ifname);
            }
            if let Some(mode) = overrides.xdp_mode {
                config.xdp_mode = Some(mode);
            }
            yipd::ctrl_state::prepare(
                &mut config,
                None,
                false,
                &yipd::ctrl_client::enroll_with_controller,
            )?;
            tunnel::run(config)
        }
        None => {
            print_daemon_usage();
            Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "no config file specified",
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `yipd cert renew` against a scripted daemon: `renew` answers the
    /// request; `statuses` answer `cert status` in turn, the last repeating.
    /// Returns the result, stdout and stderr.
    fn renew_against(
        renew: &str,
        statuses: &[&str],
        json: bool,
    ) -> (std::io::Result<()>, String, String) {
        renew_waiting(renew, statuses, json, std::time::Duration::from_secs(5))
    }

    /// As `renew_against`, following the renewal for at most `wait`.
    fn renew_waiting(
        renew: &str,
        statuses: &[&str],
        json: bool,
        wait: std::time::Duration,
    ) -> (std::io::Result<()>, String, String) {
        use yipd::control::{ControlCmd, ControlResponse};
        let parse = |s: &str| serde_json::from_str::<ControlResponse>(s).unwrap();
        let mut asked = 0;
        let mut query = |cmd: ControlCmd| -> Result<ControlResponse, String> {
            match cmd {
                ControlCmd::CertRenew => Ok(parse(renew)),
                ControlCmd::CertStatus => {
                    let s = statuses[asked.min(statuses.len() - 1)];
                    asked += 1;
                    Ok(parse(s))
                }
                other => panic!("unexpected command {other:?}"),
            }
        };
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let result = cert_renew(
            &mut query,
            json,
            std::time::Duration::from_millis(1),
            wait,
            &mut out,
            &mut err,
        );
        (
            result,
            String::from_utf8(out).unwrap(),
            String::from_utf8(err).unwrap(),
        )
    }

    fn status(renewals: u64, running: bool, not_after: u64, extra: &str) -> String {
        format!(
            r#"{{"ok":true,"not_before":1,"not_after":{not_after},"ttl_remaining_secs":50,"renewal_threshold_secs":70,"is_threshold_ca":true,"renewal_in_progress":{running},"renewals":{renewals}{extra}}}"#
        )
    }

    const STARTED: &str = r#"{"ok":true,"renewed":false,"message":"certificate renewal started","new_not_after":null}"#;

    #[test]
    fn cert_renew_follows_the_renewal_to_success() {
        let (before, running, after) = (
            status(4, false, 100, ""),
            status(4, true, 100, ""),
            status(5, false, 4242, ""),
        );
        let (r, out, err) = renew_against(STARTED, &[&before, &running, &after], false);
        assert!(r.is_ok(), "{err}");
        assert!(out.contains("Renewing with the threshold CA"), "{out}");
        assert!(out.contains("certificate renewed"), "{out}");
        assert!(out.contains("New Not After: 4242"), "{out}");
        assert!(err.is_empty(), "{err}");
    }

    #[test]
    fn cert_renew_reports_a_failure_after_earlier_renewals() {
        let (before, after) = (
            status(5, false, 100, ""),
            status(
                5,
                false,
                100,
                r#","last_renewal_error":"a signer refused: expired""#,
            ),
        );
        let (r, out, err) = renew_against(STARTED, &[&before, &after], false);
        assert_eq!(r.unwrap_err().to_string(), "a signer refused: expired");
        assert!(
            err.contains("certificate renewal failed: a signer refused: expired"),
            "{err}"
        );
        assert!(!out.contains("certificate renewed"), "{out}");
    }

    #[test]
    fn cert_renew_reports_a_save_error_and_json() {
        let after = status(
            1,
            false,
            7272,
            r#","cert_save_error":"cannot save: read-only""#,
        );
        let (r, out, _) = renew_against(STARTED, &[&status(0, false, 1, ""), &after], false);
        assert!(r.is_ok());
        assert!(out.contains("cannot save: read-only"), "{out}");

        let (r, out, err) = renew_against(STARTED, &[&status(0, false, 1, ""), &after], true);
        assert!(r.is_ok());
        assert!(err.is_empty());
        let v: serde_json::Value = serde_json::from_str(&out).expect("only JSON on stdout");
        assert_eq!(v["not_after"], 7272);
    }

    #[test]
    fn cert_renew_json_failure_prints_only_json() {
        let after = status(0, false, 1, r#","last_renewal_error":"refused""#);
        let (r, out, err) = renew_against(STARTED, &[&status(0, false, 1, ""), &after], true);
        assert!(r.is_err());
        assert!(err.is_empty(), "{err}");
        let v: serde_json::Value = serde_json::from_str(&out).expect("only JSON on stdout");
        assert_eq!(v["last_renewal_error"], "refused");
    }

    /// A renewal already running is followed; any other refusal is final.
    #[test]
    fn cert_renew_follows_a_running_renewal_but_not_other_errors() {
        let after = status(1, false, 5151, "");
        let running = r#"{"ok":false,"error":"certificate renewal not started: a renewal is already in progress"}"#;
        let (r, out, _) = renew_against(running, &[&status(0, false, 1, ""), &after], false);
        assert!(r.is_ok());
        assert!(out.contains("New Not After: 5151"), "{out}");

        let refused = r#"{"ok":false,"error":"certificate renewal not started: no threshold CA server configured"}"#;
        let (r, out, err) = renew_against(refused, &[&status(0, false, 1, ""), &after], false);
        assert!(r.unwrap_err().to_string().contains("no threshold CA"));
        assert!(err.contains("no threshold CA"), "{err}");
        assert!(!out.contains("Renewing"), "{out}");
    }

    /// A renewal still running when the wait ends is reported as such,
    /// not as done or failed.
    #[test]
    fn cert_renew_gives_up_on_a_renewal_that_runs_too_long() {
        let running = status(0, true, 1, "");
        let (r, out, _) = renew_waiting(
            STARTED,
            &[&status(0, false, 1, ""), &running],
            false,
            std::time::Duration::ZERO,
        );
        assert!(r.unwrap_err().to_string().contains("still running"));
        assert!(!out.contains("certificate renewed"), "{out}");
    }

    /// The CLI waits a little longer than the daemon lets a renewal run.
    #[test]
    fn cert_renew_outwaits_the_daemons_limit() {
        let margin = CLI_RENEW_WAIT
            .checked_sub(yipd::peer_manager::RENEWAL_TIMEOUT)
            .expect("the CLI must wait at least as long as a renewal may run");
        assert!(!margin.is_zero());
    }

    /// A daemon from before 0.3.0 renews within the request.
    #[test]
    fn cert_renew_accepts_an_old_daemons_immediate_answer() {
        let old = r#"{"ok":true,"renewed":true,"message":"certificate renewed successfully","new_not_after":777}"#;
        let (r, out, _) = renew_against(old, &[&status(0, false, 1, "")], false);
        assert!(r.is_ok());
        assert!(out.contains("certificate renewed successfully"), "{out}");
        assert!(out.contains("New Not After: 777"), "{out}");
        let (r, out, _) = renew_against(old, &[&status(0, false, 1, "")], true);
        assert!(r.is_ok());
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["new_not_after"], 777);
    }

    /// What a CLI subcommand did in process: its result, each request with
    /// the socket it went to, stdout and stderr.
    struct Cli {
        result: std::io::Result<()>,
        asked: Vec<(std::path::PathBuf, control::ControlCmd)>,
        out: String,
        err: String,
    }

    impl Cli {
        fn err_text(&self) -> String {
            self.result.as_ref().unwrap_err().to_string()
        }

        fn err_kind(&self) -> std::io::ErrorKind {
            self.result.as_ref().unwrap_err().kind()
        }

        /// The commands sent, all of which went to `/test/ctl.sock`.
        fn cmds(&self) -> Vec<control::ControlCmd> {
            for (socket, _) in &self.asked {
                assert_eq!(socket, std::path::Path::new(SOCK));
            }
            self.asked.iter().map(|(_, c)| c.clone()).collect()
        }
    }

    const SOCK: &str = "/test/ctl.sock";

    /// Runs `yipd SUBCMD ARGS` in process against a daemon that answers
    /// every request with `reply` (JSON), or fails to connect if `reply` is
    /// `None`.
    fn cli(subcmd: &str, args: &[&str], reply: Option<&str>) -> Cli {
        let mut asked = Vec::new();
        let mut query = |socket: &std::path::Path, cmd: control::ControlCmd| {
            asked.push((socket.to_path_buf(), cmd));
            match reply {
                Some(r) => Ok(serde_json::from_str(r).unwrap()),
                None => Err("cannot connect".to_string()),
            }
        };
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let result = client_subcommand(
            subcmd,
            args.iter().map(|s| s.to_string()),
            &mut query,
            &mut out,
            &mut err,
        );
        Cli {
            result,
            asked,
            out: String::from_utf8(out).unwrap(),
            err: String::from_utf8(err).unwrap(),
        }
    }

    /// As `cli`, with `-c /test/ctl.sock` added.
    fn cli_at(subcmd: &str, args: &[&str], reply: Option<&str>) -> Cli {
        let mut all = vec!["-c", SOCK];
        all.extend_from_slice(args);
        cli(subcmd, &all, reply)
    }

    const ACK: &str = r#"{"ok":true,"message":"done it"}"#;
    const DAEMON_ERR: &str = r#"{"ok":false,"error":"no such peer","code":"failed"}"#;
    const TICK_DONE: &str = "\x1b[1;32m✓\x1b[0m done it\n";
    const PK: &str = "0404040404040404040404040404040404040404040404040404040404040404";

    #[test]
    fn peer_add_sends_every_field_and_prints_the_ack() {
        let r = cli_at(
            "peer",
            &["add", PK, "192.0.2.1:51820", "tls", "--alias", "pal"],
            Some(ACK),
        );
        r.result.as_ref().unwrap();
        assert_eq!(
            r.cmds(),
            [control::ControlCmd::AddPeer {
                public_key: PK.into(),
                endpoint: Some("192.0.2.1:51820".into()),
                transport: Some("tls".into()),
                alias: Some("pal".into()),
                pq_public_key: None,
            }]
        );
        assert_eq!(r.out, TICK_DONE);
        assert_eq!(r.err, "");
    }

    #[test]
    fn peer_add_needs_only_the_key() {
        let r = cli_at("peer", &["add", PK], Some(ACK));
        r.result.as_ref().unwrap();
        assert_eq!(
            r.cmds(),
            [control::ControlCmd::AddPeer {
                public_key: PK.into(),
                endpoint: None,
                transport: None,
                alias: None,
                pq_public_key: None,
            }]
        );
        assert_eq!(r.out, TICK_DONE);
    }

    #[test]
    fn peer_add_fails_with_the_daemons_error() {
        let r = cli_at("peer", &["add", PK], Some(DAEMON_ERR));
        assert_eq!(r.err_text(), "no such peer");
        assert_eq!(r.err_kind(), std::io::ErrorKind::Other);
        assert_eq!((r.out.as_str(), r.err.as_str()), ("", ""));
        let r = cli_at(
            "peer",
            &["add", PK],
            Some(
                r#"{"ok":true,"preset":"x","redundancy_pct":1,"data_shards":1,"parity_shards":1,"total_symbols_tx":0,"recovered_symbols_rx":0,"unrecoverable_burst_drops":0,"loss_recovery_rate_pct":0.0}"#,
            ),
        );
        assert_eq!(r.err_text(), "unexpected response format from daemon");
        let r = cli_at("peer", &["add", PK], None);
        assert_eq!(r.err_text(), "cannot connect");
    }

    #[test]
    fn peer_usage_errors_ask_nothing() {
        for (args, usage, error) in [
            (
                &["add"][..],
                "Usage: yipctl peer add <PUBLIC_KEY> [ENDPOINT] [TRANSPORT]\n",
                "missing public key",
            ),
            (
                &["rm"][..],
                "Usage: yipctl peer rm <PUBLIC_KEY>\n",
                "missing public key",
            ),
            (
                &["set-transport", PK][..],
                "Usage: yipctl peer set-transport <PUBLIC_KEY> <TRANSPORT>\n",
                "missing parameters",
            ),
            (
                &["bogus"][..],
                "Unknown peer action: bogus\n",
                "unknown peer action",
            ),
        ] {
            let r = cli_at("peer", args, Some(ACK));
            assert!(r.asked.is_empty(), "{args:?}");
            assert_eq!(r.err, usage, "{args:?}");
            assert_eq!(r.err_text(), error, "{args:?}");
            assert_eq!(r.err_kind(), std::io::ErrorKind::InvalidInput);
            assert_eq!(r.out, "");
        }
        // Bare `peer` prints its usage (to the terminal) and succeeds.
        let r = cli_at("peer", &[], Some(ACK));
        r.result.as_ref().unwrap();
        assert!(r.asked.is_empty());
    }

    #[test]
    fn peer_rm_prints_an_ack_and_ignores_an_error_reply() {
        let r = cli_at("peer", &["rm", PK], Some(ACK));
        r.result.as_ref().unwrap();
        assert_eq!(
            r.cmds(),
            [control::ControlCmd::RemovePeer {
                public_key: PK.into()
            }]
        );
        assert_eq!(r.out, TICK_DONE);
        let r = cli_at("peer", &["rm", PK], Some(DAEMON_ERR));
        r.result.as_ref().unwrap();
        assert_eq!((r.out.as_str(), r.err.as_str()), ("", ""));
        let r = cli_at("peer", &["rm", PK], None);
        assert_eq!(r.err_text(), "cannot connect");
    }

    #[test]
    fn peer_set_transport_joins_the_rest_of_the_line() {
        let r = cli_at("peer", &["set-transport", PK, "tls"], Some(ACK));
        r.result.as_ref().unwrap();
        assert_eq!(
            r.cmds(),
            [control::ControlCmd::SetTransport {
                public_key: PK.into(),
                transport: "tls".into()
            }]
        );
        assert_eq!(r.out, TICK_DONE);
        let r = cli_at(
            "peer",
            &["set-transport", PK, "tls", "sni=example.org"],
            Some(DAEMON_ERR),
        );
        r.result.as_ref().unwrap();
        assert_eq!(
            r.cmds(),
            [control::ControlCmd::SetTransport {
                public_key: PK.into(),
                transport: "tls sni=example.org".into()
            }]
        );
        assert_eq!(r.out, "");
        let r = cli_at("peer", &["set-transport", PK, "tls"], None);
        assert_eq!(r.err_text(), "cannot connect");
    }

    #[test]
    fn without_control_the_default_socket_is_asked() {
        let r = cli("peer", &["rm", PK], Some(ACK));
        r.result.as_ref().unwrap();
        assert_eq!(r.asked.len(), 1);
        assert_eq!(r.asked[0].0, control::resolve_control_socket(None));
    }

    fn cert_status_json(threshold: bool, running: bool, extra: &str) -> String {
        format!(
            r#"{{"ok":true,"not_before":10,"not_after":4242,"ttl_remaining_secs":4000,"renewal_threshold_secs":2968,"is_threshold_ca":{threshold},"renewal_in_progress":{running},"renewals":3{extra}}}"#
        )
    }

    const CERT_HEAD: &str = "Certificate Status:\n  Not Before:        10\n  Not After:         4242\n  TTL Remaining:     4000s\n  Renewal Threshold: 2968s (70% TTL)\n";

    #[test]
    fn cert_status_prints_every_field() {
        let reply = cert_status_json(
            true,
            true,
            r#","last_renewal_error":"CA unreachable","cert_save_error":"read-only file system""#,
        );
        let r = cli_at("cert", &["status"], Some(&reply));
        r.result.as_ref().unwrap();
        assert_eq!(r.cmds(), [control::ControlCmd::CertStatus]);
        assert_eq!(
            r.out,
            format!(
                "{CERT_HEAD}  Threshold CA:      configured\n  Renewal:           in progress\n  Renewed:           3 time(s) since start\n  Last Renewal Error: CA unreachable\n  Not Saved:         read-only file system\n"
            )
        );
        assert_eq!(r.err, "");
    }

    #[test]
    fn cert_status_idle_and_without_a_threshold_ca() {
        let r = cli_at(
            "cert",
            &["status"],
            Some(&cert_status_json(true, false, "")),
        );
        assert_eq!(
            r.out,
            format!(
                "{CERT_HEAD}  Threshold CA:      configured\n  Renewal:           idle\n  Renewed:           3 time(s) since start\n"
            )
        );
        let r = cli_at(
            "cert",
            &["status"],
            Some(&cert_status_json(false, true, "")),
        );
        assert_eq!(
            r.out,
            format!("{CERT_HEAD}  Threshold CA:      none (offline root CA)\n")
        );
    }

    #[test]
    fn cert_status_json_errors_and_usage() {
        let reply = cert_status_json(true, false, "");
        let r = cli_at("cert", &["status", "--json"], Some(&reply));
        r.result.as_ref().unwrap();
        let resp: control::ControlResponse = serde_json::from_str(&reply).unwrap();
        assert_eq!(
            r.out,
            format!("{}\n", serde_json::to_string_pretty(&resp).unwrap())
        );
        let r = cli_at("cert", &["status"], Some(DAEMON_ERR));
        r.result.as_ref().unwrap();
        assert_eq!(r.out, "");
        assert_eq!(r.err, "\x1b[1;31m✗\x1b[0m Error: no such peer\n");
        let r = cli_at("cert", &["status"], None);
        assert_eq!(r.err_text(), "cannot connect");
        let r = cli_at("cert", &[], Some(ACK));
        r.result.as_ref().unwrap();
        assert!(r.asked.is_empty());
        assert_eq!(r.out, "Usage: yipd cert <status|renew>\n");
        let r = cli_at("cert", &["bogus"], Some(ACK));
        assert!(r.asked.is_empty());
        assert_eq!(r.err, "Unknown cert action: bogus\n");
        assert_eq!(r.err_text(), "unknown cert action");
        assert_eq!(r.err_kind(), std::io::ErrorKind::InvalidInput);
    }

    #[test]
    fn cert_renew_goes_through_the_same_daemon() {
        let r = cli_at(
            "cert",
            &["renew"],
            Some(
                r#"{"ok":true,"renewed":true,"message":"certificate renewed successfully","new_not_after":777}"#,
            ),
        );
        r.result.as_ref().unwrap();
        assert_eq!(
            r.cmds(),
            [
                control::ControlCmd::CertStatus,
                control::ControlCmd::CertRenew
            ]
        );
        assert_eq!(
            r.out,
            "\x1b[1;32m✓\x1b[0m certificate renewed successfully\n  New Not After: 777\n"
        );
    }

    const FEC: &str = r#"{"ok":true,"preset":"adaptive","redundancy_pct":25,"data_shards":8,"parity_shards":2,"total_symbols_tx":1000,"recovered_symbols_rx":12,"unrecoverable_burst_drops":3,"loss_recovery_rate_pct":97.5}"#;

    fn fec_text(drops: &str) -> String {
        format!(
            "\x1b[1;38;5;208m●\x1b[0m \x1b[1mReed-Solomon FEC Controller\x1b[0m\n  Preset:              \x1b[1;36madaptive\x1b[0m\n  Redundancy Ratio:    \x1b[1;32m25%\x1b[0m\n  Shards (K/M):        \x1b[1m8\x1b[0m data / \x1b[1m2\x1b[0m parity\n  Symbols Transmitted: 1000\n  Symbols Recovered:   \x1b[1;32m12\x1b[0m\n  Unrecoverable Drops: {drops}\n  Loss Recovery Rate:  \x1b[1;38;5;48m97.5%\x1b[0m\n"
        )
    }

    #[test]
    fn fec_status_is_the_default_and_prints_every_field() {
        for args in [&[][..], &["status"][..]] {
            let r = cli_at("fec", args, Some(FEC));
            r.result.as_ref().unwrap();
            assert_eq!(r.cmds(), [control::ControlCmd::GetFecStatus]);
            assert_eq!(r.out, fec_text("\x1b[1;31m3\x1b[0m"));
            assert_eq!(r.err, "");
        }
        let no_drops = FEC.replace(
            r#""unrecoverable_burst_drops":3"#,
            r#""unrecoverable_burst_drops":0"#,
        );
        let r = cli_at("fec", &[], Some(&no_drops));
        assert_eq!(r.out, fec_text("\x1b[1;32m0\x1b[0m"));
    }

    #[test]
    fn fec_status_json_and_errors() {
        let r = cli_at("fec", &["status", "--json"], Some(FEC));
        r.result.as_ref().unwrap();
        let resp: control::ControlResponse = serde_json::from_str(FEC).unwrap();
        assert_eq!(
            r.out,
            format!("{}\n", serde_json::to_string_pretty(&resp).unwrap())
        );
        let not_ok = FEC.replace(r#""ok":true"#, r#""ok":false"#);
        let r = cli_at("fec", &[], Some(&not_ok));
        assert_eq!(r.err_text(), "daemon reported FEC status error");
        assert_eq!(r.out, "");
        let r = cli_at("fec", &[], Some(DAEMON_ERR));
        assert_eq!(r.err_text(), "no such peer");
        let r = cli_at("fec", &[], Some(ACK));
        assert_eq!(r.err_text(), "unexpected response format from daemon");
        let r = cli_at("fec", &[], None);
        assert_eq!(r.err_text(), "cannot connect");
        let r = cli_at("fec", &["bogus"], Some(FEC));
        assert!(r.asked.is_empty());
        assert_eq!(r.err, "Unknown fec action: bogus\n");
        assert_eq!(r.err_text(), "unknown fec action: bogus");
        assert_eq!(r.err_kind(), std::io::ErrorKind::InvalidInput);
    }

    #[test]
    fn fec_set_sends_every_option_and_prints_the_ack() {
        for args in [
            &[
                "set",
                "--preset",
                "hostile",
                "--redundancy",
                "30",
                "--k",
                "10",
                "--m",
                "4",
            ][..],
            &["set", "-p", "hostile", "-r", "30", "--k", "10", "--m", "4"][..],
        ] {
            let r = cli_at("fec", args, Some(ACK));
            r.result.as_ref().unwrap();
            assert_eq!(
                r.cmds(),
                [control::ControlCmd::SetFecConfig {
                    preset: Some("hostile".into()),
                    redundancy_pct: Some(30),
                    data_shards: Some(10),
                    parity_shards: Some(4),
                }]
            );
            assert_eq!(r.out, TICK_DONE);
        }
        let r = cli_at("fec", &["set"], Some(DAEMON_ERR));
        assert_eq!(
            r.cmds(),
            [control::ControlCmd::SetFecConfig {
                preset: None,
                redundancy_pct: None,
                data_shards: None,
                parity_shards: None,
            }]
        );
        assert_eq!(r.err_text(), "no such peer");
        assert_eq!(r.out, "");
        let r = cli_at("fec", &["set"], Some(FEC));
        assert_eq!(r.err_text(), "unexpected response format from daemon");
    }

    #[test]
    fn run_client_subcommand_asks_the_socket_given() {
        let e = run_client_subcommand(
            "fec",
            ["-c", "/nonexistent/yipd-test.sock"]
                .into_iter()
                .map(String::from),
        )
        .unwrap_err();
        assert!(
            e.to_string().starts_with(
                "failed to connect to yipd control socket at /nonexistent/yipd-test.sock"
            ),
            "{e}"
        );
    }

    #[test]
    fn bad_options_fail_before_asking() {
        for (args, error) in [
            (&["--control"][..], "--control requires a socket path"),
            (
                &["--preset"][..],
                "--preset requires a preset name (off, low, adaptive, hostile)",
            ),
            (
                &["--redundancy"][..],
                "--redundancy requires a percentage (0..100)",
            ),
            (
                &["-r", "lots"][..],
                "invalid redundancy percentage: invalid digit found in string",
            ),
            (
                &["-r", "300"][..],
                "invalid redundancy percentage: number too large to fit in target type",
            ),
            (&["--k"][..], "--k requires data shards count"),
            (
                &["--k", "x"][..],
                "invalid data shards: invalid digit found in string",
            ),
            (&["--m"][..], "--m requires parity shards count"),
            (
                &["--m", "x"][..],
                "invalid parity shards: invalid digit found in string",
            ),
            (&["--alias"][..], "--alias requires a peer nickname/alias"),
            (&["--bogus"][..], "unrecognized option: --bogus"),
        ] {
            let r = cli("fec", args, Some(ACK));
            assert!(r.asked.is_empty(), "{args:?}");
            assert_eq!(r.err_text(), error, "{args:?}");
            assert_eq!(r.err_kind(), std::io::ErrorKind::InvalidInput, "{args:?}");
            assert_eq!((r.out.as_str(), r.err.as_str()), ("", ""), "{args:?}");
        }
        // `--help` prints usage (to the terminal) before anything is asked,
        // even ahead of a bad option.
        let r = cli("fec", &["--help", "--bogus"], Some(ACK));
        r.result.as_ref().unwrap();
        assert!(r.asked.is_empty());
        let r = cli("cert", &["-h"], Some(ACK));
        r.result.as_ref().unwrap();
        assert!(r.asked.is_empty());
    }

    #[test]
    fn banner_contains_name() {
        assert!(banner().starts_with("yipd "));
    }

    #[test]
    fn hex_decode_32_round_trips_through_hex_encode() {
        let kp = yip_crypto::generate_keypair();
        let hex = hex_encode(&kp.public);
        assert_eq!(hex_decode_32(&hex).unwrap(), kp.public);
    }

    #[test]
    fn hex_decode_32_matches_node_addr_derivation() {
        let kp = yip_crypto::generate_keypair();
        let hex = hex_encode(&kp.public);
        let decoded = hex_decode_32(&hex).unwrap();
        assert_eq!(addr::node_addr(&decoded), addr::node_addr(&kp.public));
    }

    #[test]
    fn hex_decode_32_rejects_wrong_length() {
        assert!(hex_decode_32("deadbeef").is_err());
    }

    #[test]
    fn hex_decode_32_rejects_bad_digit() {
        let bad = "zz".repeat(32);
        assert!(hex_decode_32(&bad).is_err());
    }

    #[test]
    fn test_parse_daemon_flags_metrics_listen() {
        let args = vec![
            "--metrics-listen".to_string(),
            "127.0.0.1:9184".to_string(),
            "--control".to_string(),
            "/run/yipd.sock".to_string(),
            "--shards".to_string(),
            "4".to_string(),
            "--driver".to_string(),
            "uring".to_string(),
            "--mtu".to_string(),
            "1420".to_string(),
            "--xdp".to_string(),
            "--xdp-ifname".to_string(),
            "eth0".to_string(),
            "--xdp-mode".to_string(),
            "native".to_string(),
        ];
        let overrides = parse_daemon_flags(&mut args.into_iter()).unwrap();
        assert_eq!(
            overrides.metrics_listen,
            Some("127.0.0.1:9184".parse().unwrap())
        );
        assert_eq!(
            overrides.control,
            Some(std::path::PathBuf::from("/run/yipd.sock"))
        );
        assert_eq!(overrides.shards, Some(4));
        assert_eq!(overrides.driver.as_deref(), Some("uring"));
        assert_eq!(overrides.mtu, Some(1420));
        assert_eq!(overrides.xdp, Some(true));
        assert_eq!(overrides.xdp_ifname.as_deref(), Some("eth0"));
        assert_eq!(overrides.xdp_mode.as_deref(), Some("native"));

        // When --driver epoll follows --xdp, it should reset xdp to false
        let args_reset = vec![
            "--xdp".to_string(),
            "--driver".to_string(),
            "epoll".to_string(),
        ];
        let overrides_reset = parse_daemon_flags(&mut args_reset.into_iter()).unwrap();
        assert_eq!(overrides_reset.driver.as_deref(), Some("epoll"));
        assert_eq!(overrides_reset.xdp, Some(false));
    }

    #[test]
    fn test_parse_daemon_flags_invalid_metrics_listen() {
        let missing_arg = vec!["--metrics-listen".to_string()];
        assert!(parse_daemon_flags(&mut missing_arg.into_iter()).is_err());

        let invalid_addr = vec!["--metrics-listen".to_string(), "not-an-ip-addr".to_string()];
        assert!(parse_daemon_flags(&mut invalid_addr.into_iter()).is_err());
    }

    #[test]
    fn test_parse_daemon_flags_cert() {
        let args = vec!["--cert".to_string(), "/var/lib/yip/node.cert".to_string()];
        let o = parse_daemon_flags(&mut args.into_iter()).unwrap();
        assert_eq!(o.cert, Some("/var/lib/yip/node.cert".into()));

        let none = parse_daemon_flags(&mut Vec::<String>::new().into_iter()).unwrap();
        assert_eq!(none.cert, None);

        let missing = vec!["--cert".to_string()];
        let err = parse_daemon_flags(&mut missing.into_iter()).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[test]
    fn test_parse_daemon_flags_kem() {
        let args_768 = vec!["--kem".to_string(), "mlkem768".to_string()];
        let o_768 = parse_daemon_flags(&mut args_768.into_iter()).unwrap();
        assert_eq!(o_768.kem, Some(yip_crypto::PqKemAlgorithm::MlKem768));

        let args_1024 = vec!["--kem".to_string(), "mlkem1024".to_string()];
        let o_1024 = parse_daemon_flags(&mut args_1024.into_iter()).unwrap();
        assert_eq!(o_1024.kem, Some(yip_crypto::PqKemAlgorithm::MlKem1024));

        let args_512 = vec!["--kem".to_string(), "mlkem512".to_string()];
        let o_512 = parse_daemon_flags(&mut args_512.into_iter()).unwrap();
        assert_eq!(o_512.kem, Some(yip_crypto::PqKemAlgorithm::MlKem512));

        let args_invalid = vec!["--kem".to_string(), "unknown-kem".to_string()];
        assert!(parse_daemon_flags(&mut args_invalid.into_iter()).is_err());
    }

    #[test]
    fn test_print_cli_usage_metrics() {
        print_cli_usage("metrics");
        print_cli_usage("");
        print_daemon_usage();
    }
}
