#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![allow(dead_code)]

//! The yip daemon. M6 wires device <-> transport <-> crypto <-> wire <-> io
//! and loads a static 2-peer config from a key=value file.

use yipd::config::Config;
use yipd::{addr, config, control};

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

/// The daemon's `--help`.
fn write_daemon_usage(out: &mut dyn std::io::Write) -> std::io::Result<()> {
    writeln!(out, "Usage: yipd <config-file> [OPTIONS]")?;
    writeln!(
        out,
        "       yipd --control <URL> --ticket <TICKET> [CONTROLLER OPTIONS]"
    )?;
    writeln!(out, "       yipd <COMMAND> [OPTIONS]")?;
    writeln!(out)?;
    writeln!(out, "Commands:")?;
    writeln!(out, "  status       Display daemon status and summary")?;
    writeln!(out, "  peers        List connected peers and statistics")?;
    writeln!(
        out,
        "  ticket       Generate or inspect network invitation tickets and QR codes"
    )?;
    writeln!(
        out,
        "  crypto       Inspect active cryptographic session states or trigger rekeying"
    )?;
    writeln!(out, "  metrics      Display runtime metrics and telemetry")?;
    writeln!(out, "  top          Real-time ANSI telemetry dashboard")?;
    writeln!(out)?;
    writeln!(out, "Options:")?;
    writeln!(
        out,
        "  -c, --control <SOCKET>  UNIX domain control socket path"
    )?;
    writeln!(out, "      --control-default <SOCKET> Control socket unless the config sets control_socket=; yipd runs without it if it cannot be opened")?;
    writeln!(out, "      --cert <PATH>       Node certificate file, overriding the config's cert= (renewals are saved there)")?;
    writeln!(out, "      --kem <ALGO>        Post-quantum KEM algorithm: mlkem768, mlkem1024, mlkem512 (default: mlkem768)")?;
    writeln!(
        out,
        "      --mtu <BYTES>       TUN device MTU (576-65535, default: 1400)"
    )?;
    writeln!(out, "      --metrics-listen <ADDR> Prometheus/OTEL HTTP metrics listen address (e.g. 127.0.0.1:9184)")?;
    writeln!(
        out,
        "      --shards <N|auto>   Worker shards, 1 to 8 (default auto: 1)"
    )?;
    writeln!(
        out,
        "      --crypto-workers <N|auto> Dedicated crypto workers (default: 0)"
    )?;
    writeln!(
        out,
        "      --driver <DRIVER>   I/O engine driver: epoll, uring, xdp"
    )?;
    writeln!(
        out,
        "      --xdp               Enable AF_XDP (XSK) zero-copy kernel bypass"
    )?;
    writeln!(
        out,
        "      --xdp-ifname <DEV>  Underlay network interface for AF_XDP binding"
    )?;
    writeln!(
        out,
        "      --xdp-mode <MODE>   XDP driver mode: auto, generic, native, offload"
    )?;
    writeln!(
        out,
        "      --accept-dns        Resolve mesh names on this host: run the DNS stub and point\n\
         \x20                         systemd-resolved or openresolv at it (dns_mode=auto)"
    )?;
    writeln!(out)?;
    writeln!(
        out,
        "Controller options (yipd --control <URL>; the first start enrols with the ticket,"
    )?;
    writeln!(
        out,
        "later starts reuse the saved enrolment and need no ticket or controller):"
    )?;
    writeln!(
        out,
        "      --ticket <TICKET>   yip-ctrl enrolment ticket (first start only)"
    )?;
    writeln!(
        out,
        "      --state <PATH>      Where the enrolment is kept (default: /etc/yip/<device>.ctrl)"
    )?;
    writeln!(
        out,
        "      --control-ca <PEM>  CA bundle to verify an https:// controller (default: system)"
    )?;
    writeln!(
        out,
        "      --control-insecure  Allow plain http:// to a controller that is not loopback"
    )?;
    writeln!(
        out,
        "      --ca-public <HEX>   Pin a yip-ca key (needed for a CA-backed mesh; repeatable)"
    )?;
    writeln!(
        out,
        "      --control-public <HEX> Pin the controller's network map key (default: from enrolment)"
    )?;
    writeln!(
        out,
        "      --control-allow-unsigned-map Enrol with a controller that does not sign its map"
    )?;
    writeln!(
        out,
        "      --control-require-signed-map Refuse a map no pinned key verifies (default from 0.4.0)"
    )?;
    writeln!(
        out,
        "      --endpoint <IP:PORT> Endpoint to advertise (default: as the controller sees it)"
    )?;
    writeln!(
        out,
        "      --allow-exit        Accept default routes (an exit) from the controller"
    )?;
    writeln!(
        out,
        "      --accept-routes <cidrs> Accept these controller routes outside the mesh pool"
    )?;
    writeln!(
        out,
        "      --accept-split-dns <domains> Let the controller choose nameservers for these domains"
    )?;
    writeln!(out, "      --device <NAME>, --listen <ADDR>, --name <NAME>")?;
    writeln!(
        out,
        "      --genkey [--kem <ALGO>] Generate fresh X25519 and ML-KEM keys (default: mlkem768)"
    )?;
    writeln!(
        out,
        "      --addr <HEX-KEY>    Derive self-certifying mesh IPv6 address"
    )?;
    writeln!(out, "      --node-id <HEX-KEY> Derive rendezvous node ID")?;
    writeln!(out, "  -V, --version           Print version")?;
    writeln!(out, "  -h, --help              Print help")
}

/// A subcommand's `--help`, or yipctl's for any other `subcmd`.
fn write_cli_usage(subcmd: &str, out: &mut dyn std::io::Write) -> std::io::Result<()> {
    match subcmd {
        "status" => {
            writeln!(out, "Usage: yipctl status [OPTIONS]")?;
            writeln!(out)?;
            writeln!(
                out,
                "Display status and summary telemetry of the local yipd daemon."
            )?;
            writeln!(out)?;
            writeln!(out, "Options:")?;
            writeln!(
                out,
                "  -c, --control <SOCKET>  Path to yipd UNIX control socket"
            )?;
            writeln!(out, "      --json              Output raw JSON")?;
            writeln!(out, "  -h, --help              Print help")?;
        }
        "peers" => {
            writeln!(out, "Usage: yipctl peers [OPTIONS]")?;
            writeln!(out)?;
            writeln!(
                out,
                "List peers and transport telemetry from the local yipd daemon."
            )?;
            writeln!(out)?;
            writeln!(out, "Options:")?;
            writeln!(
                out,
                "  -c, --control <SOCKET>  Path to yipd UNIX control socket"
            )?;
            writeln!(out, "      --json              Output raw JSON")?;
            writeln!(out, "  -h, --help              Print help")?;
        }
        "nat" => {
            writeln!(out, "Usage: yipctl nat [OPTIONS]")?;
            writeln!(out)?;
            writeln!(
                out,
                "Display this node's NAT type (RFC 4787 mapping and filtering), found by"
            )?;
            writeln!(
                out,
                "probing the primary UDP relay, and every probe the classification rests on."
            )?;
            writeln!(out)?;
            writeln!(out, "Options:")?;
            writeln!(
                out,
                "  -c, --control <SOCKET>  Path to yipd UNIX control socket"
            )?;
            writeln!(out, "      --json              Output raw JSON")?;
            writeln!(out, "  -h, --help              Print help")?;
        }
        "metrics" => {
            writeln!(out, "Usage: yipctl metrics [OPTIONS]")?;
            writeln!(out)?;
            writeln!(out, "Display system, transport, crypto, and peer metrics.")?;
            writeln!(out)?;
            writeln!(out, "Options:")?;
            writeln!(
                out,
                "  -c, --control <SOCKET>  Path to yipd UNIX control socket"
            )?;
            writeln!(out, "      --json              Output raw JSON")?;
            writeln!(out, "  -h, --help              Print help")?;
        }
        "top" => {
            writeln!(out, "Usage: yipctl top [OPTIONS]")?;
            writeln!(out)?;
            writeln!(
                out,
                "Real-time terminal dashboard of daemon throughput, loss & FEC recovery."
            )?;
            writeln!(out)?;
            writeln!(out, "Options:")?;
            writeln!(
                out,
                "  -c, --control <SOCKET>   Path to yipd UNIX control socket"
            )?;
            writeln!(
                out,
                "  -i, --interval <MILLIS>  Refresh interval in milliseconds [default: 500]"
            )?;
            writeln!(out, "  -h, --help               Print help")?;
        }
        "ping" => {
            writeln!(out, "Usage: yipctl ping <PEER> [OPTIONS]")?;
            writeln!(out)?;
            writeln!(
                out,
                "Send echo probes to a mesh peer over its encrypted session and time the replies."
            )?;
            writeln!(
                out,
                "Probes go one every 200 ms; a peer without a session is not probed."
            )?;
            writeln!(
                out,
                "Exit status: 0 if at least one reply came back; 1 if none did, or on any error."
            )?;
            writeln!(out)?;
            writeln!(out, "Options:")?;
            writeln!(
                out,
                "  -c, --control <SOCKET>  Path to yipd UNIX control socket"
            )?;
            writeln!(
                out,
                "  -n, --count <COUNT>     Number of probes to transmit, 1 to 20 [default: 4]"
            )?;
            writeln!(
                out,
                "  -W, --timeout <MILLIS>  Probe response timeout in milliseconds, up to 10000 [default: 2000]"
            )?;
            writeln!(out, "      --json              Output raw JSON")?;
            writeln!(out, "  -h, --help              Print help")?;
        }
        "bert" => {
            writeln!(out, "Usage: yipctl bert <PEER> [OPTIONS]")?;
            writeln!(out, "       yipctl bert --stop [ID]")?;
            writeln!(out)?;
            writeln!(
                out,
                "Bit error rate test of the underlay path to a peer: send it a PRBS test"
            )?;
            writeln!(
                out,
                "stream outside the tunnel and print the errors it counted. The peer must"
            )?;
            writeln!(
                out,
                "allow it (bert_allow=true) and may lower the rate and duration. The test"
            )?;
            writeln!(
                out,
                "stream competes with other traffic on the path. Ctrl-C stops it at both ends;"
            )?;
            writeln!(
                out,
                "if the client is gone (a dropped session, a kill), `--stop` stops it from"
            )?;
            writeln!(
                out,
                "any client, on either node, or it ends by itself at its duration."
            )?;
            writeln!(out)?;
            writeln!(out, "Options:")?;
            writeln!(
                out,
                "  -c, --control <SOCKET>    Path to yipd UNIX control socket"
            )?;
            writeln!(
                out,
                "      --pattern <PATTERN>   prbs7, prbs15, prbs23 or prbs31 [default: prbs31]"
            )?;
            writeln!(
                out,
                "      --rate <KBIT/S>       Test payload bit rate [default: 2000]"
            )?;
            writeln!(
                out,
                "      --duration <SECS>     How long to send [default: 10]"
            )?;
            writeln!(
                out,
                "      --size <BYTES>        UDP payload per packet, 64..=1452 [default: 1200]"
            )?;
            writeln!(
                out,
                "      --transport <MODE>    udp0 (zero UDP checksum) or udplite [default: udp0]"
            )?;
            writeln!(
                out,
                "      --stop [ID]           Stop test ID, or the one running, on this node"
            )?;
            writeln!(out, "      --json                Output raw JSON")?;
            writeln!(out, "  -h, --help                Print help")?;
        }
        "trace" | "traceroute" => {
            writeln!(out, "Usage: yipctl trace <PEER> [OPTIONS]")?;
            writeln!(out)?;
            writeln!(
                out,
                "Send one echo probe to a mesh peer and report the hop to it (direct or"
            )?;
            writeln!(
                out,
                "through its relay) with the measured round trip. No session: not probed."
            )?;
            writeln!(
                out,
                "Exit status: 0 if the peer answered; 1 if it did not, or on any error."
            )?;
            writeln!(out)?;
            writeln!(out, "Options:")?;
            writeln!(
                out,
                "  -c, --control <SOCKET>  Path to yipd UNIX control socket"
            )?;
            writeln!(out, "      --json              Output raw JSON")?;
            writeln!(out, "  -h, --help              Print help")?;
        }
        "peer" => {
            writeln!(out, "Usage: yipctl peer <add|rm> [ARGS] [OPTIONS]")?;
            writeln!(out)?;
            writeln!(out, "Dynamically manage mesh peers at runtime.")?;
            writeln!(out)?;
            writeln!(out, "Commands:")?;
            writeln!(
                out,
                "  add <PUBLIC_KEY> [ENDPOINT] [TRANSPORT]  Add peer dynamically"
            )?;
            writeln!(
                out,
                "  rm  <PUBLIC_KEY>                         Remove peer"
            )?;
            writeln!(out)?;
            writeln!(out, "Options:")?;
            writeln!(
                out,
                "  -c, --control <SOCKET>  Path to yipd UNIX control socket"
            )?;
            writeln!(
                out,
                "      --alias <ALIAS>     Human-readable nickname/alias for peer"
            )?;
            writeln!(out, "  -h, --help              Print help")?;
        }
        "ticket" => {
            writeln!(out, "Usage: yipctl ticket <create|show> [ARGS] [OPTIONS]")?;
            writeln!(out)?;
            writeln!(
                out,
                "Generate or inspect network onboarding tickets and terminal QR codes."
            )?;
            writeln!(out)?;
            writeln!(out, "Commands:")?;
            writeln!(out, "  create [--name <NAME>] [--route-mode <MODE>] [--endpoint <EP>]  Generate new ticket (needs the admin role)")?;
            writeln!(out, "  show   <TICKET_OR_URI>                                          Display existing ticket")?;
            writeln!(out)?;
            writeln!(out, "Options:")?;
            writeln!(
                out,
                "  -c, --control <SOCKET>    Path to yipd UNIX control socket"
            )?;
            writeln!(
                out,
                "      --name <NAME>         Network human-readable name"
            )?;
            writeln!(
                out,
                "  -m, --route-mode <MODE>   Label in the ticket (MeshOnly, ExitNode, SplitTunnel);\n                            it changes no routes: an exit is allowed_ips = 0.0.0.0/0, ::/0"
            )?;
            writeln!(
                out,
                "  -e, --endpoint <ADDR>     External endpoint (e.g. 203.0.113.1:51820)"
            )?;
            writeln!(
                out,
                "      --no-qr               Omit rendering terminal QR code"
            )?;
            writeln!(out, "      --json                Output raw JSON")?;
            writeln!(out, "  -h, --help                Print help")?;
        }
        "fec" => {
            writeln!(out, "Usage: yipctl fec <status|set> [OPTIONS]")?;
            writeln!(out)?;
            writeln!(
                out,
                "Inspect or dynamically tune Reed-Solomon Forward Error Correction (FEC)."
            )?;
            writeln!(out)?;
            writeln!(out, "Commands:")?;
            writeln!(
                out,
                "  status                               Query FEC recovery telemetry"
            )?;
            writeln!(
                out,
                "  set [--preset P] [--redundancy PCT]  Set the preset & redundancy ratio"
            )?;
            writeln!(out)?;
            writeln!(out, "Options:")?;
            writeln!(
                out,
                "  -c, --control <SOCKET>    Path to yipd UNIX control socket"
            )?;
            writeln!(
                out,
                "  -p, --preset <PRESET>     Preset (off, low, adaptive, hostile, custom)"
            )?;
            writeln!(
                out,
                "                            off: no parity and no copies; lost packets are still resent"
            )?;
            writeln!(
                out,
                "  -r, --redundancy <PCT>    Redundancy percentage (0..100)"
            )?;
            writeln!(out, "      --json                Output raw JSON")?;
            writeln!(out, "  -h, --help                Print help")?;
        }
        "daita" => {
            writeln!(out, "Usage: yipctl daita <status|set> [OPTIONS]")?;
            writeln!(out)?;
            writeln!(
                out,
                "Inspect or dynamically tune DAITA traffic analysis defenses."
            )?;
            writeln!(out)?;
            writeln!(out, "Commands:")?;
            writeln!(
                out,
                "  status                               Query padding & decoy burst telemetry"
            )?;
            writeln!(
                out,
                "  set [--preset P] [--buckets B1,B2]   Update quantization & cover bursts"
            )?;
            writeln!(out)?;
            writeln!(out, "Options:")?;
            writeln!(
                out,
                "  -c, --control <SOCKET>          Path to yipd UNIX control socket"
            )?;
            writeln!(
                out,
                "  -p, --preset <PRESET>           Preset (off, low, balanced, max, paranoid)"
            )?;
            writeln!(out, "      --buckets <B1,B2,...>       Quantization buckets in bytes (e.g. 256,512,1024,1420)")?;
            writeln!(
                out,
                "      --cover-interval <MILLIS>   Decoy burst interval in ms (0 to disable)"
            )?;
            writeln!(
                out,
                "      --burst <COUNT>             Decoy burst packet ceiling"
            )?;
            writeln!(
                out,
                "      --jitter <MILLIS>           Maximum egress micro-jitter delay in ms"
            )?;
            writeln!(out, "      --json                      Output raw JSON")?;
            writeln!(out, "  -h, --help                      Print help")?;
        }
        "routes" => {
            writeln!(out, "Usage: yipctl routes [OPTIONS]")?;
            writeln!(out)?;
            writeln!(
                out,
                "Display the live mesh overlay routing table and next-hop metrics."
            )?;
            writeln!(out)?;
            writeln!(out, "Options:")?;
            writeln!(
                out,
                "  -c, --control <SOCKET>  Path to yipd UNIX control socket"
            )?;
            writeln!(out, "      --json              Output raw JSON")?;
            writeln!(out, "  -h, --help              Print help")?;
        }
        "topology" => {
            writeln!(out, "Usage: yipctl topology [OPTIONS]")?;
            writeln!(out)?;
            writeln!(
                out,
                "Display the interactive mesh topology graph with nodes and link categories."
            )?;
            writeln!(out)?;
            writeln!(out, "Options:")?;
            writeln!(
                out,
                "  -c, --control <SOCKET>  Path to yipd UNIX control socket"
            )?;
            writeln!(out, "      --json              Output raw JSON")?;
            writeln!(out, "  -h, --help              Print help")?;
        }
        "split" | "split-tunnel" => {
            writeln!(out, "Usage: yipctl split <status|set> [OPTIONS]")?;
            writeln!(out)?;
            writeln!(
                out,
                "Inspect or tune split-tunnel rules. Traffic they keep out of the tunnel is dropped."
            )?;
            writeln!(out)?;
            writeln!(out, "Commands:")?;
            writeln!(
                out,
                "  status                               Query split-tunnel policy & telemetry"
            )?;
            writeln!(
                out,
                "  set [--enable|--disable] [--mode M]  Update the rules & subnets"
            )?;
            writeln!(out)?;
            writeln!(out, "Options:")?;
            writeln!(
                out,
                "  -c, --control <SOCKET>          Path to yipd UNIX control socket"
            )?;
            writeln!(
                out,
                "      --enable                    Enable split-tunnel policy enforcement"
            )?;
            writeln!(
                out,
                "      --disable                   Disable split-tunnel policy enforcement"
            )?;
            writeln!(
                out,
                "  -m, --mode <MODE>               Policy mode (exclude, include)"
            )?;
            writeln!(
                out,
                "      --cidrs <C1,C2,...>         Comma-separated subnets (e.g. 10.0.0.0/8)"
            )?;
            writeln!(
                out,
                "      --domains <D1,D2,...>       Domain rules: not supported, refused"
            )?;
            writeln!(
                out,
                "      --apps <A1,A2,...>          Application rules: not supported, refused"
            )?;
            writeln!(out, "      --json                      Output raw JSON")?;
            writeln!(out, "  -h, --help                      Print help")?;
        }
        "crypto" => {
            writeln!(out, "Usage: yipctl crypto <status|rekey> [ARGS] [OPTIONS]")?;
            writeln!(out)?;
            writeln!(
                out,
                "Inspect active cryptographic session states or trigger on-demand rekeying."
            )?;
            writeln!(out)?;
            writeln!(out, "Commands:")?;
            writeln!(
                out,
                "  status [PEER]  Display session epoch, handshake params, and replay floors"
            )?;
            writeln!(
                out,
                "  rekey <PEER>   Trigger immediate on-demand session rekeying"
            )?;
            writeln!(out)?;
            writeln!(out, "Options:")?;
            writeln!(
                out,
                "  -c, --control <SOCKET>  Path to yipd UNIX control socket"
            )?;
            writeln!(out, "      --json              Output raw JSON")?;
            writeln!(out, "  -h, --help              Print help")?;
        }
        "xdp" => {
            writeln!(out, "Usage: yipctl xdp <status|set> [OPTIONS]")?;
            writeln!(out)?;
            writeln!(
                out,
                "Inspect eBPF XDP zero-copy telemetry or change the attach mode."
            )?;
            writeln!(out)?;
            writeln!(out, "Commands:")?;
            writeln!(
                out,
                "  status                       Query XDP driver mode, ring drops, and telemetry"
            )?;
            writeln!(out, "  set [--mode <M>] [M]         Set XDP attachment mode (auto, generic, native; offload is refused)")?;
            writeln!(out)?;
            writeln!(out, "Options:")?;
            writeln!(
                out,
                "  -c, --control <SOCKET>  Path to yipd UNIX control socket"
            )?;
            writeln!(
                out,
                "  -m, --mode <MODE>       XDP attachment mode (auto, generic, native; offload is refused)"
            )?;
            writeln!(out, "      --json              Output raw JSON")?;
            writeln!(out, "  -h, --help              Print help")?;
        }
        "reload" => {
            writeln!(out, "Usage: yipctl reload [CONFIG_FILE] [OPTIONS]")?;
            writeln!(out)?;
            writeln!(
                out,
                "Dynamically reload daemon configuration from disk without network downtime."
            )?;
            writeln!(out)?;
            writeln!(out, "Options:")?;
            writeln!(
                out,
                "  -c, --control <SOCKET>  Path to yipd UNIX control socket"
            )?;
            writeln!(out, "      --json              Output raw JSON")?;
            writeln!(out, "  -h, --help              Print help")?;
        }
        "config" => {
            writeln!(out, "Usage: yipctl config [get] [OPTIONS]")?;
            writeln!(out)?;
            writeln!(out, "Inspect active running daemon configuration.")?;
            writeln!(out)?;
            writeln!(out, "Options:")?;
            writeln!(
                out,
                "  -c, --control <SOCKET>  Path to yipd UNIX control socket"
            )?;
            writeln!(out, "      --json              Output raw JSON")?;
            writeln!(out, "  -h, --help              Print help")?;
        }
        "rename" => {
            writeln!(out, "Usage: yipctl rename <LABEL> [OPTIONS]")?;
            writeln!(out)?;
            writeln!(
                out,
                "Rename this node's local device DNS label (requires admin role)."
            )?;
            writeln!(out)?;
            writeln!(out, "Options:")?;
            writeln!(
                out,
                "  -c, --control <SOCKET>  Path to yipd UNIX control socket"
            )?;
            writeln!(out, "      --json              Output raw JSON")?;
            writeln!(out, "  -h, --help              Print help")?;
        }
        "dns" => {
            writeln!(out, "Usage: yipctl dns <status|lookup <NAME>> [OPTIONS]")?;
            writeln!(out)?;
            writeln!(
                out,
                "Inspect DNS stub resolver status or query the local NameTable."
            )?;
            writeln!(out)?;
            writeln!(out, "Subcommands:")?;
            writeln!(
                out,
                "  status                  Show active OS DNS backend, bind address, and split-DNS rules"
            )?;
            writeln!(
                out,
                "  lookup <NAME>           Look up a device label or FQDN in the daemon NameTable"
            )?;
            writeln!(out)?;
            writeln!(out, "Options:")?;
            writeln!(
                out,
                "  -c, --control <SOCKET>  Path to yipd UNIX control socket"
            )?;
            writeln!(out, "      --json              Output raw JSON")?;
            writeln!(out, "  -h, --help              Print help")?;
        }
        "mdns" => {
            writeln!(out, "Usage: yipctl mdns <status> [OPTIONS]")?;
            writeln!(out)?;
            writeln!(
                out,
                "Inspect the mDNS / DNS-SD mesh reflector. It is not ready yet and can't be switched on."
            )?;
            writeln!(out)?;
            writeln!(out, "Subcommands:")?;
            writeln!(
                out,
                "  status                  Show mDNS allowlist, bound LAN interfaces, and reflected services"
            )?;
            writeln!(out)?;
            writeln!(out, "Options:")?;
            writeln!(
                out,
                "  -c, --control <SOCKET>  Path to yipd UNIX control socket"
            )?;
            writeln!(out, "      --json              Output raw JSON")?;
            writeln!(out, "  -h, --help              Print help")?;
        }
        _ => {
            writeln!(out, "Usage: yipctl <COMMAND> [OPTIONS]")?;
            writeln!(out)?;
            writeln!(out, "Commands:")?;
            writeln!(out, "  status    Display daemon status and summary")?;
            writeln!(out, "  peers     List connected peers and statistics")?;
            writeln!(out, "  rename    Rename this node's local device DNS label")?;
            writeln!(
                out,
                "  dns       Inspect DNS stub resolver status or query the NameTable"
            )?;
            writeln!(
                out,
                "  mdns      Inspect the mDNS / DNS-SD reflector (not ready yet)"
            )?;
            writeln!(
                out,
                "  config    Inspect active running daemon configuration"
            )?;
            writeln!(
                out,
                "  reload    Reload daemon configuration dynamically from file"
            )?;
            writeln!(
                out,
                "  crypto    Inspect active crypto session states or trigger rekeying"
            )?;
            writeln!(
                out,
                "  xdp       Inspect eBPF XDP telemetry or change the attach mode"
            )?;
            writeln!(out, "  metrics   Display runtime metrics and telemetry")?;
            writeln!(
                out,
                "  nat       Display this node's NAT type and the probes behind it"
            )?;
            writeln!(out, "  routes    Display live mesh overlay routing table")?;
            writeln!(out, "  topology  Display mesh topology graph projection")?;
            writeln!(out, "  split     Inspect or configure split-tunnel rules")?;
            writeln!(out, "  top       Real-time ANSI telemetry dashboard")?;
            writeln!(out, "  ping      Probe round-trip latency to a peer")?;
            writeln!(
                out,
                "  bert      Bit error rate test of the underlay path to a peer"
            )?;
            writeln!(
                out,
                "  trace     Show the hop to a peer and its measured round trip"
            )?;
            writeln!(out, "  peer      Dynamically add or remove peers")?;
            writeln!(
                out,
                "  ticket    Generate or inspect network onboarding tickets and QR codes"
            )?;
            writeln!(
                out,
                "  fec       Query or configure dynamic Reed-Solomon FEC"
            )?;
            writeln!(
                out,
                "  daita     Query or configure dynamic DAITA traffic defense"
            )?;
            writeln!(
                out,
                "  cert      Display certificate status or trigger manual renewal"
            )?;
            writeln!(out)?;
            writeln!(out, "Options:")?;
            writeln!(
                out,
                "  -c, --control <SOCKET>    yipd's control socket (default /run/yipd/yip.sock)"
            )?;
            writeln!(
                out,
                "      --server-user <USER>  Also trust a socket this user serves (yipd's own user)"
            )?;
            writeln!(out, "  -V, --version             Print version")?;
            writeln!(out, "  -h, --help                Print help")?;
        }
    }
    Ok(())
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
    let resp = query(ControlCmd::CertRenew).map_err(cli_io)?;
    match &resp {
        ControlResponse::CertRenew {
            renewed: true,
            message,
            new_not_after,
            ..
        } => {
            if json {
                let s = serde_json::to_string_pretty(&resp).map_err(std::io::Error::other)?;
                writeln!(out, "{s}")?;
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
                let s = serde_json::to_string_pretty(&resp).map_err(std::io::Error::other)?;
                writeln!(out, "{s}")?;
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
        let status = query(ControlCmd::CertStatus).map_err(cli_io)?;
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
            let s = serde_json::to_string_pretty(&status).map_err(std::io::Error::other)?;
            writeln!(out, "{s}")?;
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
    // `yipctl bert`: the first Ctrl-C ends the wait, and the client then
    // stops the test on the daemon (and so at the peer); a second one
    // kills the client as usual.
    #[cfg(unix)]
    if subcmd == "bert" {
        let _ = yip_io::signal::install();
    }
    let (server_user, args) = take_server_user(args)?;
    #[cfg(not(unix))]
    let _ = server_user;
    client_subcommand(
        subcmd,
        args.into_iter(),
        &mut |path, cmd| {
            #[cfg(unix)]
            {
                control::client_query_as(path, server_user, cmd)
            }
            #[cfg(not(unix))]
            {
                control::client_query(path, cmd)
            }
        },
        &mut std::io::stdout(),
        &mut std::io::stderr(),
        // Wait in 50 ms steps, so Ctrl-C is seen at once (a second one
        // kills the client before it could stop the test).
        &mut |interval| {
            let end = std::time::Instant::now() + interval;
            loop {
                #[cfg(unix)]
                if yip_io::signal::stop_requested() {
                    return false;
                }
                let left = end.saturating_duration_since(std::time::Instant::now());
                if left.is_zero() {
                    return true;
                }
                std::thread::sleep(left.min(std::time::Duration::from_millis(50)));
            }
        },
    )
}

/// `yipctl --server-user <USER> -c <SOCKET> <COMMAND> …`: the options that
/// apply to every command may come before it. They are moved after the
/// command, where its own option parsing takes them.
fn hoist_leading_options(args: Vec<String>) -> Vec<String> {
    let mut leading = Vec::new();
    let mut rest = args.into_iter().peekable();
    while let Some(arg) =
        rest.next_if(|a| matches!(a.as_str(), "--server-user" | "-c" | "--control"))
    {
        leading.push(arg);
        if let Some(value) = rest.next() {
            leading.push(value);
        }
    }
    let mut out: Vec<String> = rest.next().into_iter().collect();
    out.extend(leading);
    out.extend(rest);
    out
}

/// The line yipd logs when `--control <path>` replaces a different
/// `control_socket=` from the file. (The packaged service files pass
/// `--control-default`, which a `control_socket=` in the file overrides.)
fn control_socket_override_note(
    from_file: Option<&std::path::Path>,
    from_flag: Option<&std::path::Path>,
) -> Option<String> {
    match (from_file, from_flag) {
        (Some(file), Some(flag)) if file != flag => Some(format!(
            "control_socket={} from the config is replaced by --control {}",
            file.display(),
            flag.display()
        )),
        _ => None,
    }
}

/// `yipctl --server-user <name|uid>`, taken out of `args`: the one user
/// besides root and the caller whose control socket yipctl trusts. It is
/// only ever given on the command line (#567).
fn take_server_user(
    mut args: impl Iterator<Item = String>,
) -> std::io::Result<(Option<u32>, Vec<String>)> {
    #[cfg(unix)]
    let mut server_user = None;
    #[cfg(not(unix))]
    let server_user: Option<u32> = None;
    let mut rest = Vec::new();
    while let Some(arg) = args.next() {
        if arg == "--server-user" {
            let name = args.next().ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "--server-user requires a user name or uid",
                )
            })?;
            #[cfg(unix)]
            {
                let uid = control::resolve_server_user(&name)
                    .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
                server_user = Some(uid);
            }
            #[cfg(not(unix))]
            {
                let _ = name;
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "--server-user is only supported on Unix",
                ));
            }
        } else {
            rest.push(arg);
        }
    }
    Ok((server_user, rest))
}

/// The daemon behind a socket path: [`control::client_query`] in
/// production, a script in tests.
type SocketQuery<'a> = dyn FnMut(&std::path::Path, control::ControlCmd) -> Result<control::ControlResponse, String>
    + 'a;

/// What `run_client_subcommand` does, with the daemon behind `query` and
/// output to `out` and `err`, so it can be tested in process (cargo-mutants
/// does not see a binary started by a test, #437). `top` waits between
/// frames with `pause`, which says whether to draw another.
fn client_subcommand(
    subcmd: &str,
    mut args: impl Iterator<Item = String>,
    query: &mut SocketQuery<'_>,
    out: &mut dyn std::io::Write,
    err: &mut dyn std::io::Write,
    pause: &mut dyn FnMut(std::time::Duration) -> bool,
) -> std::io::Result<()> {
    let mut control_path = None;
    let mut json = false;
    let mut interval_ms = 500u64;
    let mut preset = None;
    let mut redundancy = None;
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
    let mut bert_req = control::BertRequest::default();
    let mut bert_stop = false;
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
            // #560: the codec sizes each block itself; k and m were echoed
            // back but never applied.
            "--k" | "--m" => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "--k and --m were removed: FEC block sizes are not configurable \
                     (the codec sizes each block itself); set the parity share with --redundancy",
                ));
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
            "--stop" if subcmd == "bert" => bert_stop = true,
            "--pattern" => {
                let v = args.next().unwrap_or_default();
                bert_req.pattern =
                    Some(yip_proto::bert::BertPattern::parse(&v).ok_or_else(|| {
                        std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            format!("--pattern takes prbs7, prbs15, prbs23 or prbs31, not '{v}'"),
                        )
                    })?);
            }
            "--transport" => {
                let v = args.next().unwrap_or_default();
                bert_req.transport =
                    Some(yip_proto::bert::BertTransport::parse(&v).ok_or_else(|| {
                        std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            format!("--transport takes udp0 or udplite, not '{v}'"),
                        )
                    })?);
            }
            "--rate" | "--duration" | "--size" => {
                let v = args.next().unwrap_or_default();
                let bad = |e: std::num::ParseIntError| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("invalid {arg} '{v}': {e}"),
                    )
                };
                match arg.as_str() {
                    "--rate" => bert_req.rate_kbps = Some(v.parse().map_err(bad)?),
                    "--duration" => bert_req.duration_secs = Some(v.parse().map_err(bad)?),
                    _ => bert_req.payload_len = Some(v.parse().map_err(bad)?),
                }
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
                return write_cli_usage(subcmd, out);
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
        "status" => control::show_status(&mut ask, json, out).map_err(cli_io),
        "peers" => control::show_peers(&mut ask, json, out).map_err(cli_io),
        "top" => control::top(&mut ask, interval_ms, out, pause).map_err(cli_io),
        "ping" => {
            let target = positional.first().map(|s| s.as_str()).unwrap_or("");
            control::ping(&mut ask, target, ping_count, ping_timeout, json, out, err)
                .map_err(cli_io)
        }
        "trace" | "traceroute" => {
            let target = positional.first().map(|s| s.as_str()).unwrap_or("");
            control::trace(&mut ask, target, json, out, err).map_err(cli_io)
        }
        "bert" => {
            if bert_stop {
                return control::bert_stop(
                    &mut ask,
                    positional.first().map(String::as_str),
                    out,
                    err,
                )
                .map_err(cli_io);
            }
            let Some(target) = positional.first() else {
                return write_cli_usage("bert", out);
            };
            control::bert(&mut ask, target, &bert_req, json, out, err, pause).map_err(cli_io)
        }
        "peer" => {
            if positional.is_empty() {
                return write_cli_usage("peer", out);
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
                    control::peer_add(&mut ask, pk, ep, tr, alias.as_deref(), out).map_err(cli_io)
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
                    .map_err(cli_io)?;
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
                    .map_err(cli_io)?;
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
                return write_cli_usage("ticket", out);
            }
            match positional[0].as_str() {
                "create" => control::ticket_create(
                    &mut ask,
                    ticket_name,
                    mode,
                    ticket_endpoint,
                    no_qr,
                    json,
                    out,
                )
                .map_err(cli_io),
                "show" => {
                    if positional.len() < 2 {
                        writeln!(err, "Usage: yipctl ticket show <TICKET_OR_URI> [OPTIONS]")?;
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            "missing ticket or URI payload",
                        ));
                    }
                    let raw = &positional[1];
                    control::ticket_show(raw, no_qr, json, out).map_err(cli_io)
                }
                other => {
                    writeln!(err, "Unknown ticket action: {other}")?;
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
                    let resp = ask(control::ControlCmd::CertStatus).map_err(cli_io)?;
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
                "status" => control::fec_status(&mut ask, json, out).map_err(cli_io),
                "set" => control::fec_set(&mut ask, preset, redundancy, out).map_err(cli_io),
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
                "status" => control::daita_status(&mut ask, json, out).map_err(cli_io),
                "set" => control::daita_set(
                    &mut ask,
                    preset,
                    buckets,
                    cover_interval,
                    cover_burst,
                    jitter,
                    out,
                )
                .map_err(cli_io),
                other => {
                    writeln!(err, "Unknown daita action: {other}")?;
                    Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("unknown daita action: {other}"),
                    ))
                }
            }
        }
        "routes" => control::show_routes(&mut ask, json, out).map_err(cli_io),
        "topology" => control::show_topology(&mut ask, json, out).map_err(cli_io),
        "split" | "split-tunnel" => {
            let action = positional.first().map(|s| s.as_str()).unwrap_or("status");
            match action {
                "status" => control::split_status(&mut ask, json, out).map_err(cli_io),
                "set" => {
                    control::split_set(&mut ask, split_enabled, mode, cidrs, domains, apps, out)
                        .map_err(cli_io)
                }
                other => {
                    writeln!(err, "Unknown split action: {other}")?;
                    Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("unknown split action: {other}"),
                    ))
                }
            }
        }
        "metrics" => control::show_metrics(&mut ask, json, out).map_err(cli_io),
        "nat" => control::nat_status(&mut ask, json, out).map_err(cli_io),
        "xdp" => {
            let action = positional.first().map(|s| s.as_str()).unwrap_or("status");
            match action {
                "status" => control::xdp_status(&mut ask, json, out).map_err(cli_io),
                "set" => {
                    let chosen_mode = mode.or_else(|| positional.get(1).cloned()).ok_or_else(|| {
                        std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            "xdp set requires --mode <auto|generic|native|offload> or positional mode",
                        )
                    })?;
                    control::xdp_set(&mut ask, &chosen_mode, json, out).map_err(cli_io)
                }
                other => {
                    writeln!(err, "Unknown xdp action: {other}")?;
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
                    control::crypto_status(&mut ask, peer_target.as_deref(), json, out)
                        .map_err(cli_io)
                }
                "rekey" => {
                    let peer_target = positional.get(1).cloned().ok_or_else(|| {
                        std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            "crypto rekey requires a <PEER> argument",
                        )
                    })?;
                    control::trigger_rekey(&mut ask, &peer_target, json, out).map_err(cli_io)
                }
                other => {
                    writeln!(err, "Unknown crypto action: {other}")?;
                    Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("unknown crypto action: {other} (valid: status, rekey)"),
                    ))
                }
            }
        }
        "reload" => {
            let custom_path = positional.first().map(|s| s.as_str());
            control::reload(&mut ask, custom_path, json, out, err)
        }
        "rename" => {
            let label = positional.first().ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "usage: yipctl rename <label> [--control <socket>] [--json]",
                )
            })?;
            control::rename(&mut ask, label, json, out)
        }
        "dns" => {
            let action = positional.first().map(|s| s.as_str()).unwrap_or("status");
            match action {
                "status" => control::dns_status(&mut ask, json, out),
                "lookup" => {
                    let name = positional.get(1).ok_or_else(|| {
                        std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            "usage: yipctl dns lookup <name> [--control <socket>] [--json]",
                        )
                    })?;
                    control::dns_lookup(&mut ask, name, json, out)
                }
                other => {
                    writeln!(err, "Unknown dns action: {other}")?;
                    Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("unknown dns action: {other} (valid: status, lookup)"),
                    ))
                }
            }
        }
        "mdns" => {
            let action = positional.first().map(|s| s.as_str()).ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "usage: yipctl mdns status [--control <socket>] [--json]",
                )
            })?;
            match action {
                "status" => control::mdns_status(&mut ask, json, out),
                other => {
                    writeln!(err, "Unknown mdns action: {other}")?;
                    Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("unknown mdns action: {other} (valid: status)"),
                    ))
                }
            }
        }
        "config" => control::show_config(&mut ask, json, out),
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
        let s = serde_json::to_string_pretty(resp).map_err(std::io::Error::other)?;
        writeln!(out, "{s}")?;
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
    pub control_default: Option<std::path::PathBuf>,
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
    pub accept_dns: bool,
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
        } else if arg == "--control-default" {
            let cpath = args.next().ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "--control-default requires a socket path argument",
                )
            })?;
            overrides.control_default = Some(std::path::PathBuf::from(cpath));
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
                config::AUTO_SHARDS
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
        } else if arg == "--accept-dns" {
            overrides.accept_dns = true;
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

/// A helper's error as the CLI's `io::Error`, keeping a failed write's kind.
fn cli_io(e: impl Into<control::CliError>) -> std::io::Error {
    e.into().into()
}

/// Parses optional `--kem <mlkem512|mlkem768|mlkem1024>` for `genkey`.
fn parse_genkey_kem(
    args: &mut impl Iterator<Item = String>,
) -> std::io::Result<yip_crypto::PqKemAlgorithm> {
    let mut kem = yip_crypto::PqKemAlgorithm::MlKem768;
    while let Some(arg) = args.next() {
        let kstr = if arg == "--kem" {
            args.next().ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "--kem requires an algorithm argument (mlkem768, mlkem1024, mlkem512)",
                )
            })?
        } else if let Some(val) = arg.strip_prefix("--kem=") {
            val.to_string()
        } else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("unrecognized option for genkey: {arg}"),
            ));
        };
        kem = kstr.parse().map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("invalid kem '{kstr}': expected mlkem768, mlkem1024, or mlkem512"),
            )
        })?;
    }
    Ok(kem)
}

/// `yipd --genkey`, `yipctl genkey`: a new key pair on `out` for `kem`.
fn genkey_with_kem(
    kem: yip_crypto::PqKemAlgorithm,
    out: &mut dyn std::io::Write,
) -> std::io::Result<()> {
    let kp = yip_crypto::generate_keypair();
    let pq_seed = yip_crypto::generate_pq_seed();
    let (pq_ek, _) = yip_crypto::generate_pq_keypair_from_seed_for_algo(kem, &pq_seed);
    writeln!(out, "private={}", hex_encode(&kp.private))?;
    writeln!(out, "public={}", hex_encode(&kp.public))?;
    let pq_seed_hex = zeroize::Zeroizing::new(hex_encode(pq_seed.as_slice()));
    writeln!(out, "local_pq_seed={}", pq_seed_hex.as_str())?;
    writeln!(out, "pq_public={}", hex_encode(pq_ek.as_bytes()))
}

/// `yipd --genkey [--kem <ALGO>]`, `yipctl genkey [--kem <ALGO>]`.
fn genkey_cmd(
    args: &mut impl Iterator<Item = String>,
    out: &mut dyn std::io::Write,
) -> std::io::Result<()> {
    let kem = parse_genkey_kem(args)?;
    genkey_with_kem(kem, out)
}

/// `yipd --genkey` with the default ML-KEM-768 parameter set.
#[cfg(test)]
fn genkey(out: &mut dyn std::io::Write) -> std::io::Result<()> {
    genkey_with_kem(yip_crypto::PqKemAlgorithm::MlKem768, out)
}

/// The public key `name` (`addr`, `--node-id`, ...) was given, decoded.
fn pubkey_arg(name: &str, hex: Option<String>) -> std::io::Result<[u8; 32]> {
    let hex = hex.ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{name} requires a 64-char hex pubkey argument"),
        )
    })?;
    hex_decode_32(&hex).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))
}

/// `addr <PUBKEY>`: the mesh address of a public key, on `out`.
fn print_addr(
    name: &str,
    hex: Option<String>,
    out: &mut dyn std::io::Write,
) -> std::io::Result<()> {
    let pubkey = pubkey_arg(name, hex)?;
    writeln!(out, "{}", addr::node_addr(&pubkey))
}

/// `node-id <PUBKEY>`: the membership node id of a public key, on `out`.
fn print_node_id(
    name: &str,
    hex: Option<String>,
    out: &mut dyn std::io::Write,
) -> std::io::Result<()> {
    let pubkey = pubkey_arg(name, hex)?;
    writeln!(out, "{}", hex_encode(&yip_membership::node_id(&pubkey)))
}

/// `--version` on `out`.
fn print_version(out: &mut dyn std::io::Write) -> std::io::Result<()> {
    writeln!(out, "{}", banner())
}

/// The exit status for the CLI's result; an error is reported on stderr.
fn exit_code(result: std::io::Result<()>, err: &mut dyn std::io::Write) -> std::process::ExitCode {
    use std::process::ExitCode;
    match result {
        Ok(()) => ExitCode::SUCCESS,
        // The reader went away (`yipctl status | head`): not an error, as
        // for any other Unix tool.
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => ExitCode::SUCCESS,
        // Already printed (a ping with no reply, an unreachable trace).
        Err(e) if control::is_result_failure(&e) => ExitCode::FAILURE,
        Err(e) if control::is_write_failure(&e) => {
            let _ = writeln!(err, "yipd: {e}");
            ExitCode::FAILURE
        }
        Err(e) => {
            let _ = writeln!(err, "Error: {e:?}");
            ExitCode::FAILURE
        }
    }
}

/// `SIGHUP` reloads the config file instead of killing the daemon (#567).
/// Installed before the file is first read: a `SIGHUP` during start is
/// held for the first tick.
fn install_sighup() {
    #[cfg(unix)]
    if let Err(e) = yipd::peer_manager::install_sighup() {
        eprintln!("yipd: warning: cannot handle SIGHUP ({e}); a SIGHUP will stop yipd");
    }
}

fn main() -> std::process::ExitCode {
    #[cfg(windows)]
    if let Err(e) = yipd::windows::harden_process() {
        return exit_code(Err(e), &mut std::io::stderr());
    }
    exit_code(run(), &mut std::io::stderr())
}

/// Whether the binary was run as `yipctl` (a link or copy of `yipd`
/// under that name). On Windows that is `yipctl.exe`, in any case, as
/// file names are; elsewhere exactly `yipctl`.
fn invoked_as_yipctl(prog: &str) -> bool {
    let path = std::path::Path::new(prog);
    #[cfg(windows)]
    {
        path.file_stem()
            .and_then(|s| s.to_str())
            .is_some_and(|s| s.eq_ignore_ascii_case("yipctl"))
    }
    #[cfg(not(windows))]
    {
        path.file_name().is_some_and(|f| f == "yipctl")
    }
}

fn run() -> std::io::Result<()> {
    let mut out = std::io::stdout();
    let mut args = std::env::args();
    let prog_name = args.next();

    let is_yipctl = prog_name.as_deref().is_some_and(invoked_as_yipctl);

    if is_yipctl {
        let mut args = hoist_leading_options(args.collect()).into_iter();
        match args.next().as_deref() {
            Some("--version") | Some("-V") => return print_version(&mut out),
            Some("--help") | Some("-h") | None => return write_cli_usage("", &mut out),
            Some("status") => return run_client_subcommand("status", args),
            Some("peers") => return run_client_subcommand("peers", args),
            Some("top") => return run_client_subcommand("top", args),
            Some("ping") => return run_client_subcommand("ping", args),
            Some("bert") => return run_client_subcommand("bert", args),
            Some("trace") | Some("traceroute") => return run_client_subcommand("trace", args),
            Some("peer") => return run_client_subcommand("peer", args),
            Some("ticket") => return run_client_subcommand("ticket", args),
            Some("fec") => return run_client_subcommand("fec", args),
            Some("daita") => return run_client_subcommand("daita", args),
            Some("cert") => return run_client_subcommand("cert", args),
            Some("routes") => return run_client_subcommand("routes", args),
            Some("topology") => return run_client_subcommand("topology", args),
            Some("split") | Some("split-tunnel") => return run_client_subcommand("split", args),
            Some("metrics") => return run_client_subcommand("metrics", args),
            Some("nat") => return run_client_subcommand("nat", args),
            Some("crypto") => return run_client_subcommand("crypto", args),
            Some("xdp") => return run_client_subcommand("xdp", args),
            Some("reload") => return run_client_subcommand("reload", args),
            Some("rename") => return run_client_subcommand("rename", args),
            Some("dns") => return run_client_subcommand("dns", args),
            Some("mdns") => return run_client_subcommand("mdns", args),
            Some("config") => return run_client_subcommand("config", args),
            Some("genkey") | Some("--genkey") => return genkey_cmd(&mut args, &mut out),
            Some(name @ ("addr" | "--addr")) => return print_addr(name, args.next(), &mut out),
            Some(name @ ("node-id" | "--node-id")) => {
                return print_node_id(name, args.next(), &mut out)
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
        Some("bert") => run_client_subcommand("bert", args),
        Some("trace") | Some("traceroute") => run_client_subcommand("trace", args),
        Some("peer") => run_client_subcommand("peer", args),
        Some("ticket") => run_client_subcommand("ticket", args),
        Some("fec") => run_client_subcommand("fec", args),
        Some("daita") => run_client_subcommand("daita", args),
        Some("cert") => run_client_subcommand("cert", args),
        Some("routes") => run_client_subcommand("routes", args),
        Some("topology") => run_client_subcommand("topology", args),
        Some("split") | Some("split-tunnel") => run_client_subcommand("split", args),
        Some("metrics") => run_client_subcommand("metrics", args),
        Some("nat") => run_client_subcommand("nat", args),
        Some("crypto") => run_client_subcommand("crypto", args),
        Some("xdp") => run_client_subcommand("xdp", args),
        Some("reload") => run_client_subcommand("reload", args),
        Some("rename") => run_client_subcommand("rename", args),
        Some("dns") => run_client_subcommand("dns", args),
        Some("mdns") => run_client_subcommand("mdns", args),
        Some("config") => run_client_subcommand("config", args),
        Some("--version") | Some("-V") => print_version(&mut out),
        Some("--help") | Some("-h") => write_daemon_usage(&mut out),
        #[cfg(windows)]
        Some("--control") => Err(yipd::windows::unsupported(
            "--control (enrolling with a controller)",
        )),
        #[cfg(unix)]
        Some("--control") => {
            install_sighup();
            let url = args.next().ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "--control requires a controller URL (e.g. https://ctrl.example.com)",
                )
            })?;
            let cli = yipd::ctrl_state::parse_cli_control(url, &mut args)?;
            yipd::dns::os::recover_at_start();
            let config =
                yipd::ctrl_state::cli_config(&cli, &yipd::ctrl_client::enroll_with_controller)?;
            yipd::tunnel::run(config)
        }
        Some("--genkey") => genkey_cmd(&mut args, &mut out),
        Some(name @ "--addr") => print_addr(name, args.next(), &mut out),
        Some(name @ "--node-id") => print_node_id(name, args.next(), &mut out),
        Some(arg) if arg.starts_with('-') => {
            // A closed stdout must not hide the real error below.
            let _ = write_daemon_usage(&mut out);
            Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("unrecognized option: {arg}"),
            ))
        }
        Some(path) => {
            install_sighup();
            let overrides = parse_daemon_flags(&mut args)?;
            // Before the config is read: a crashed run may have left the
            // host without a working resolver, also if DNS is off now.
            #[cfg(unix)]
            yipd::dns::os::recover_at_start();

            let text = std::fs::read_to_string(path)?;
            let mut config =
                Config::parse_with_cert(&text, overrides.cert.as_deref(), &mut |notice| {
                    eprintln!("yipd: {notice}")
                })?;
            config.config_path = Some(std::path::PathBuf::from(path));
            if let Some(note) = control_socket_override_note(
                config.control_socket.as_deref(),
                overrides.control.as_deref(),
            ) {
                eprintln!("yipd: {note}");
            }
            yipd::config::CliOverrides {
                control_socket: overrides.control,
                control_default: overrides.control_default,
                kem: overrides.kem,
                mtu: overrides.mtu,
                metrics_listen: overrides.metrics_listen,
                shards: overrides.shards,
                crypto_workers: overrides.crypto_workers,
                driver: overrides.driver,
                xdp: overrides.xdp,
                xdp_ifname: overrides.xdp_ifname,
                xdp_mode: overrides.xdp_mode,
            }
            .apply_to(&mut config);
            if overrides.accept_dns {
                config.set_accept_dns()?;
            }
            #[cfg(windows)]
            let result = yipd::windows::start(config);
            #[cfg(unix)]
            let result = {
                yipd::ctrl_state::prepare(
                    &mut config,
                    None,
                    false,
                    &yipd::ctrl_client::enroll_with_controller,
                )?;
                yipd::tunnel::run(config)
            };
            result
        }
        None => {
            let _ = write_daemon_usage(&mut out);
            Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "no config file specified",
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    #[cfg(windows)]
    fn yipctl_exe_is_yipctl_in_any_case() {
        use super::invoked_as_yipctl;
        assert!(invoked_as_yipctl("yipctl.exe"));
        assert!(invoked_as_yipctl("YIPCTL.EXE"));
        assert!(invoked_as_yipctl(r"C:\Program Files\yip\yipctl.exe"));
        assert!(invoked_as_yipctl("yipctl"));
        assert!(!invoked_as_yipctl("yipd.exe"));
        assert!(!invoked_as_yipctl(r"C:\yipctl\yipd.exe"));
    }

    #[test]
    #[cfg(not(windows))]
    fn only_exactly_yipctl_is_yipctl_off_windows() {
        use super::invoked_as_yipctl;
        assert!(invoked_as_yipctl("yipctl"));
        assert!(invoked_as_yipctl("/usr/local/bin/yipctl"));
        assert!(!invoked_as_yipctl("yipctl.exe"));
        assert!(!invoked_as_yipctl("YIPCTL"));
        assert!(!invoked_as_yipctl("/usr/bin/yipd"));
        assert!(!invoked_as_yipctl("/yipctl/yipd"));
    }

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
    #[cfg(unix)]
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
        cli_by(
            subcmd,
            args,
            |_| match reply {
                Some(r) => Ok(serde_json::from_str(r).unwrap()),
                None => Err("cannot connect".to_string()),
            },
            0,
            &mut Vec::new(),
        )
    }

    /// As `cli`, with the daemon answering by `answer`, and `top` drawing
    /// `frames` frames; each pause between them is pushed to `pauses`. A
    /// pause after the last frame fails the test, so a loop that does not
    /// stop cannot hang it.
    fn cli_by(
        subcmd: &str,
        args: &[&str],
        answer: impl Fn(&control::ControlCmd) -> Result<control::ControlResponse, String>,
        frames: usize,
        pauses: &mut Vec<std::time::Duration>,
    ) -> Cli {
        let mut asked = Vec::new();
        let mut query = |socket: &std::path::Path, cmd: control::ControlCmd| {
            let reply = answer(&cmd);
            asked.push((socket.to_path_buf(), cmd));
            reply
        };
        let mut pause = |interval| {
            pauses.push(interval);
            assert!(pauses.len() <= frames, "paused after the last frame");
            pauses.len() < frames
        };
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let result = client_subcommand(
            subcmd,
            args.iter().map(|s| s.to_string()),
            &mut query,
            &mut out,
            &mut err,
            &mut pause,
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

    /// A `bert_start` / `bert_status` reply in `phase`, with a report when
    /// done.
    fn bert_reply(
        phase: yip_proto::bert::BertPhase,
        error: Option<&str>,
    ) -> control::ControlResponse {
        use yip_proto::bert::*;
        let params = BertParams {
            pattern: BertPattern::Prbs15,
            transport: BertTransport::UdpLite,
            rate_kbps: 500,
            duration_ms: 3000,
            payload_len: 800,
        };
        let report = (phase == BertPhase::Done).then(|| BertReport {
            params,
            packets_sent: Some(10),
            packets_received: 9,
            packets_lost: 1,
            packets_errored: 2,
            packets_header_errored: 0,
            packets_duplicate: 0,
            packets_reordered: 0,
            bits_tested: 9 * 752 * 8,
            bit_errors: 3,
            ber: 3.0 / (9.0 * 752.0 * 8.0),
            ber_lower_95: 1e-5,
            ber_upper_95: 1e-4,
            errors_per_packet: BertErrorHistogram {
                one: 1,
                two_to_seven: 1,
                ..Default::default()
            },
            seconds: 3,
            errored_seconds: 2,
            severely_errored_seconds: 0,
            bursts: 2,
            max_burst_bits: 2,
            nic: vec![BertNicDelta {
                iface: "eth0".into(),
                rx_crc_errors: 4,
                rx_frame_errors: 0,
            }],
            nic_counters_read: true,
            sender_elapsed_ms: Some(3000),
            packets_send_errors: Some(0),
        });
        control::ControlResponse::Bert {
            ok: true,
            bert: BertStatus {
                id: "00000000000000ab".into(),
                peer: PK.into(),
                phase,
                params,
                packets_sent: 10,
                error: error.map(str::to_string),
                report,
            },
        }
    }

    #[test]
    fn bert_sends_its_options_polls_and_prints_the_report() {
        use yip_proto::bert::{BertPattern, BertPhase, BertTransport};
        let mut replies = vec![
            bert_reply(BertPhase::Negotiating, None),
            bert_reply(BertPhase::Running, None),
            bert_reply(BertPhase::Done, None),
        ]
        .into_iter();
        let mut asked = Vec::new();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let mut pauses = 0;
        let args = [
            "fd00::2",
            "-c",
            SOCK,
            "--pattern",
            "PRBS-15",
            "--transport",
            "udplite",
            "--rate",
            "500",
            "--duration",
            "3",
            "--size",
            "800",
        ];
        client_subcommand(
            "bert",
            args.into_iter().map(String::from),
            &mut |_, cmd| {
                asked.push(cmd);
                Ok(replies.next().unwrap())
            },
            &mut out,
            &mut err,
            &mut |d| {
                assert_eq!(d, std::time::Duration::from_millis(500));
                pauses += 1;
                true
            },
        )
        .unwrap();
        assert_eq!(pauses, 2);
        assert_eq!(
            asked,
            [
                control::ControlCmd::BertStart {
                    peer: "fd00::2".into(),
                    pattern: Some(BertPattern::Prbs15),
                    transport: Some(BertTransport::UdpLite),
                    rate_kbps: Some(500),
                    duration_secs: Some(3),
                    payload_len: Some(800),
                },
                control::ControlCmd::BertStatus {
                    id: Some("00000000000000ab".into())
                },
                control::ControlCmd::BertStatus {
                    id: Some("00000000000000ab".into())
                },
            ]
        );
        let out = String::from_utf8(out).unwrap();
        for line in [
            "pattern prbs15, udplite, 800-byte packets, 500 kbit/s for 3.0 s\n",
            "(below, all but \"sent\" was counted by the peer and cannot be verified on this node)\n",
            "packets: 10 sent, 9 received, 1 lost, 2 errored, 0 header-errored, 0 duplicate, 0 reordered\n",
            "bits:    54144 tested, 3 errored\n",
            "sender:  10 packets in 3.0 s (achieved 21.3 kbit/s), 0 send errors\n",
            "BER:     5.541e-5 (one-sided 95% bounds: lower 1.00e-5, upper 1.00e-4)\n",
            "errored bits per packet: 1: 1  2-7: 1  8-63: 0  64+: 0\n",
            "seconds: 3, errored 2 (ES), severely errored 0 (SES)\n",
            "bursts:  2, longest 2 bits\n",
            "errors come in bursts, so the Poisson bounds above are too narrow\n",
            "peer NIC rx errors (interface-wide, any traffic): eth0 crc +4 frame +0\n",
        ] {
            assert!(out.contains(line), "missing {line:?} in:\n{out}");
        }
        assert_eq!(String::from_utf8(err).unwrap(), "");
    }

    #[test]
    fn ctrl_c_stops_the_test_on_the_daemon() {
        use yip_proto::bert::BertPhase;
        let mut asked = Vec::new();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let r = client_subcommand(
            "bert",
            ["x", "-c", SOCK].into_iter().map(String::from),
            &mut |_, cmd| {
                let stop = matches!(cmd, control::ControlCmd::BertStop { .. });
                asked.push(cmd);
                Ok(if stop {
                    control::ControlResponse::Ack {
                        ok: true,
                        message: "stopped test 00000000000000ab (sending)".into(),
                    }
                } else {
                    bert_reply(BertPhase::Running, None)
                })
            },
            &mut out,
            &mut err,
            // Ctrl-C during the first wait.
            &mut |_| false,
        );
        assert!(r.is_err());
        assert_eq!(
            asked.last(),
            Some(&control::ControlCmd::BertStop {
                id: Some("00000000000000ab".into())
            })
        );
        assert!(String::from_utf8(err)
            .unwrap()
            .contains("BERT test 00000000000000ab: stopped"));
    }

    #[test]
    fn ctrl_c_as_the_test_ends_prints_its_report() {
        use yip_proto::bert::BertPhase;
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let mut started = false;
        client_subcommand(
            "bert",
            ["x", "-c", SOCK].into_iter().map(String::from),
            &mut |_, cmd| {
                Ok(match cmd {
                    control::ControlCmd::BertStop { .. } => {
                        control::ControlResponse::err("no bit error rate test is running")
                    }
                    _ if !started => {
                        started = true;
                        bert_reply(BertPhase::Running, None)
                    }
                    _ => bert_reply(BertPhase::Done, None),
                })
            },
            &mut out,
            &mut err,
            &mut |_| false,
        )
        .unwrap();
        assert!(String::from_utf8(out)
            .unwrap()
            .contains("bits:    54144 tested"));
    }

    #[test]
    fn bert_stop_stops_a_test_from_any_client() {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let mut asked = Vec::new();
        client_subcommand(
            "bert",
            ["--stop", "00000000000000ab", "-c", SOCK]
                .into_iter()
                .map(String::from),
            &mut |_, cmd| {
                asked.push(cmd);
                Ok(control::ControlResponse::Ack {
                    ok: true,
                    message: "stopped test 00000000000000ab (receiving)".into(),
                })
            },
            &mut out,
            &mut err,
            &mut |_| panic!("--stop does not wait"),
        )
        .unwrap();
        assert_eq!(
            asked,
            [control::ControlCmd::BertStop {
                id: Some("00000000000000ab".into())
            }]
        );
        assert!(String::from_utf8(std::mem::take(&mut out))
            .unwrap()
            .contains("(receiving)"));
        // No id: whatever runs; nothing running is an error.
        let mut asked = Vec::new();
        let r = client_subcommand(
            "bert",
            ["--stop", "-c", SOCK].into_iter().map(String::from),
            &mut |_, cmd| {
                asked.push(cmd);
                Ok(control::ControlResponse::err(
                    "no bit error rate test is running",
                ))
            },
            &mut out,
            &mut err,
            &mut |_| panic!("--stop does not wait"),
        );
        assert!(r.is_err());
        assert_eq!(asked, [control::ControlCmd::BertStop { id: None }]);
    }

    #[test]
    fn bert_reports_a_refusal_and_bad_options() {
        use yip_proto::bert::BertPhase;
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let r = client_subcommand(
            "bert",
            ["x", "-c", SOCK].into_iter().map(String::from),
            &mut |_, _| {
                Ok(bert_reply(
                    BertPhase::Failed,
                    Some("refused: bert_allow is off"),
                ))
            },
            &mut out,
            &mut err,
            &mut |_| panic!("a failed test is not polled"),
        );
        assert!(r.unwrap_err().to_string().contains("bert_allow"));
        assert!(String::from_utf8(err)
            .unwrap()
            .contains("BERT failed: refused"));
        // The daemon's own error.
        let r = cli_at("bert", &["x"], Some(DAEMON_ERR));
        assert!(r.err_text().contains("no such peer"), "{}", r.err);
        assert!(r.err.contains("Error: no such peer"));
        // No peer: the usage, nothing asked.
        let r = cli_at("bert", &[], Some(DAEMON_ERR));
        r.result.as_ref().unwrap();
        assert!(r.out.starts_with("Usage: yipctl bert <PEER>"));
        assert!(r.cmds().is_empty());
        for bad in [
            &["x", "--pattern", "prbs9"][..],
            &["x", "--transport", "tcp"],
            &["x", "--rate", "fast"],
            &["x", "--size", "99999"],
        ] {
            let r = cli_at("bert", bad, Some(DAEMON_ERR));
            let e = r.result.unwrap_err();
            assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput, "{bad:?}");
        }
        // `--stop` is only accepted by `bert` (kills `subcmd == "bert"` -> `true`).
        let r = cli_at("status", &["--stop"], Some(DAEMON_ERR));
        assert_eq!(
            r.result.unwrap_err().kind(),
            std::io::ErrorKind::InvalidInput
        );
    }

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
                r#"{"ok":true,"preset":"x","redundancy_pct":1,"total_symbols_tx":0,"recovered_symbols_rx":0,"unrecoverable_burst_drops":0,"loss_recovery_rate_pct":0.0}"#,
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

    const K_M_REMOVED: &str = "--k and --m were removed: FEC block sizes are not configurable \
         (the codec sizes each block itself); set the parity share with --redundancy";

    const FEC: &str = r#"{"ok":true,"preset":"adaptive","redundancy_pct":25,"total_symbols_tx":1000,"recovered_symbols_rx":12,"unrecoverable_burst_drops":3,"loss_recovery_rate_pct":97.5}"#;

    fn fec_text(drops: &str) -> String {
        format!(
            "\x1b[1;38;5;208m●\x1b[0m \x1b[1mReed-Solomon FEC Controller\x1b[0m\n  Preset:              \x1b[1;36madaptive\x1b[0m\n  Redundancy Ratio:    \x1b[1;32m25%\x1b[0m\n  Symbols Transmitted: 1000\n  Symbols Recovered:   \x1b[1;32m12\x1b[0m\n  Unrecoverable Drops: {drops}\n  Loss Recovery Rate:  \x1b[1;38;5;48m97.5%\x1b[0m\n"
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
        // #560: no loss measured is n/a, not 100%.
        let unmeasured = FEC.replace(
            r#""loss_recovery_rate_pct":97.5"#,
            r#""loss_recovery_rate_pct":null"#,
        );
        let r = cli_at("fec", &[], Some(&unmeasured));
        assert!(
            r.out
                .ends_with("  Loss Recovery Rate:  n/a (no losses yet)\n"),
            "{}",
            r.out
        );
        // #560: stock adaptive pins no ratio; its nominal 12% is not one.
        let stock = FEC.replace(r#""redundancy_pct":25"#, r#""redundancy_pct":12"#);
        let r = cli_at("fec", &[], Some(&stock));
        assert!(
            r.out
                .contains("Redundancy Ratio:    \x1b[1;32madaptive (follows measured loss)"),
            "{}",
            r.out
        );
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
            &["set", "--preset", "hostile", "--redundancy", "30"][..],
            &["set", "-p", "hostile", "-r", "30"][..],
        ] {
            let r = cli_at("fec", args, Some(ACK));
            r.result.as_ref().unwrap();
            assert_eq!(
                r.cmds(),
                [control::ControlCmd::SetFecConfig {
                    preset: Some("hostile".into()),
                    redundancy_pct: Some(30),
                    data_shards: None,
                    parity_shards: None,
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
        // It names the setting that opens a socket, which has no default.
        assert!(e.to_string().contains("control_socket="), "{e}");
    }

    #[test]
    fn a_control_flag_over_a_different_file_socket_is_logged() {
        use std::path::Path;
        let note = control_socket_override_note(
            Some(Path::new("/run/me/ctl.sock")),
            Some(Path::new("/run/yipd/yip.sock")),
        )
        .unwrap();
        assert_eq!(
            note,
            "control_socket=/run/me/ctl.sock from the config is replaced by --control /run/yipd/yip.sock"
        );
        let same = Some(Path::new("/run/yipd/yip.sock"));
        assert_eq!(control_socket_override_note(same, same), None);
        assert_eq!(control_socket_override_note(None, same), None);
        assert_eq!(control_socket_override_note(same, None), None);
    }

    #[test]
    fn options_before_the_command_are_moved_after_it() {
        let v = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            hoist_leading_options(v(&["--server-user", "yip", "status"])),
            v(&["status", "--server-user", "yip"])
        );
        assert_eq!(
            hoist_leading_options(v(&["--server-user", "998", "-c", "/s", "peers", "--json"])),
            v(&["peers", "--server-user", "998", "-c", "/s", "--json"])
        );
        assert_eq!(
            hoist_leading_options(v(&["status", "--json"])),
            v(&["status", "--json"])
        );
        assert_eq!(hoist_leading_options(v(&["--help"])), v(&["--help"]));
        // A flag with no command after it is left for the command parser.
        assert_eq!(
            hoist_leading_options(v(&["--server-user", "yip"])),
            v(&["--server-user", "yip"])
        );
    }

    #[test]
    fn server_user_is_taken_from_anywhere_in_the_arguments() {
        let args = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let (uid, rest) =
            take_server_user(args(&["-c", "/s", "--server-user", "998", "--json"]).into_iter())
                .unwrap();
        assert_eq!(uid, Some(998));
        assert_eq!(rest, args(&["-c", "/s", "--json"]));
        let (uid, rest) = take_server_user(args(&["--server-user", "root"]).into_iter()).unwrap();
        assert_eq!((uid, rest.len()), (Some(0), 0));
        let (uid, _) = take_server_user(args(&["--json"]).into_iter()).unwrap();
        assert_eq!(uid, None, "no default: only the flag names one");
        let e =
            take_server_user(args(&["--server-user", "no-such-user-567"]).into_iter()).unwrap_err();
        assert!(
            e.to_string().contains("no such user 'no-such-user-567'"),
            "{e}"
        );
        let e = take_server_user(args(&["--server-user"]).into_iter()).unwrap_err();
        assert!(e.to_string().contains("--server-user requires"), "{e}");
        // An unknown user fails before any socket is tried.
        let e = run_client_subcommand(
            "status",
            args(&[
                "-c",
                "/nonexistent/yipd-test.sock",
                "--server-user",
                "no-such-user-567",
            ])
            .into_iter(),
        )
        .unwrap_err();
        assert!(e.to_string().contains("no such user"), "{e}");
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
            // #560: removed, refused before anything is asked.
            (&["--k", "10"][..], K_M_REMOVED),
            (&["--m", "4"][..], K_M_REMOVED),
            (&["--alias"][..], "--alias requires a peer nickname/alias"),
            (&["--bogus"][..], "unrecognized option: --bogus"),
        ] {
            let r = cli("fec", args, Some(ACK));
            assert!(r.asked.is_empty(), "{args:?}");
            assert_eq!(r.err_text(), error, "{args:?}");
            assert_eq!(r.err_kind(), std::io::ErrorKind::InvalidInput, "{args:?}");
            assert_eq!((r.out.as_str(), r.err.as_str()), ("", ""), "{args:?}");
        }
        // `--help` prints usage before anything is asked, even ahead of a
        // bad option.
        let r = cli("fec", &["--help", "--bogus"], Some(ACK));
        r.result.as_ref().unwrap();
        assert!(r.asked.is_empty());
        assert!(r.out.starts_with("Usage: yipctl fec <status|set>"));
        let r = cli("cert", &["-h"], Some(ACK));
        r.result.as_ref().unwrap();
        assert!(r.asked.is_empty());
        assert!(r.out.starts_with("Usage: yipctl <COMMAND>"));
    }

    #[test]
    fn a_closed_stdout_is_a_closed_pipe_through_every_helper() {
        // The helpers return a `String`-like error; the kind of a failed
        // write must survive to `main` (#459).
        for args in [
            &["status"][..],
            &["peers"],
            &["routes", "--json"],
            &["ticket", "create"],
            &["config"],
            &["reload"],
        ] {
            let e = closed(args[0], &args[1..]).unwrap_err();
            assert_eq!(e.kind(), std::io::ErrorKind::BrokenPipe, "{args:?}: {e}");
        }
        let e = closed("status", &[]).unwrap_err();
        assert!(yipd::control::is_write_failure(&e), "{e}");
    }

    /// A stdout that fails for some other reason.
    struct Full;

    impl std::io::Write for Full {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::from_raw_os_error(28))
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn exit(r: std::io::Result<()>) -> (std::process::ExitCode, String) {
        let mut err = Vec::new();
        let code = exit_code(r, &mut err);
        (code, String::from_utf8(err).unwrap())
    }

    #[test]
    fn a_closed_pipe_exits_quietly_and_other_write_errors_exit_one_readably() {
        use std::process::ExitCode;
        let (code, err) = exit(closed("status", &[]));
        assert_eq!((code, err.as_str()), (ExitCode::SUCCESS, ""));
        let (code, err) = exit(Ok(()));
        assert_eq!((code, err.as_str()), (ExitCode::SUCCESS, ""));

        let full = client_subcommand(
            "status",
            ["-c", SOCK].into_iter().map(String::from),
            &mut |_, cmd| daemon_reply("full", &cmd_name(&cmd)),
            &mut Full,
            &mut Vec::new(),
            &mut |_| false,
        );
        let (code, err) = exit(full);
        assert_eq!(code, ExitCode::FAILURE);
        assert!(err.starts_with("yipd: cannot write output: "), "{err}");
        assert!(!err.contains("Custom"), "{err}");
        assert_eq!(err.lines().count(), 1);

        // Anything else keeps the Debug text the CLI always printed.
        let (code, err) = exit(Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "nope",
        )));
        assert_eq!(code, ExitCode::FAILURE);
        assert_eq!(
            err,
            "Error: Custom { kind: InvalidInput, error: \"nope\" }\n"
        );
    }

    #[test]
    fn the_tool_commands_write_to_the_given_output() {
        let mut out = Vec::new();
        genkey(&mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        let lines: Vec<_> = text.lines().collect();
        assert_eq!(lines.len(), 4);
        for (line, key) in lines
            .iter()
            .zip(["private=", "public=", "local_pq_seed=", "pq_public="])
        {
            assert!(line.starts_with(key), "{line}");
        }
        assert_eq!(lines[0].len(), "private=".len() + 64);
        assert_eq!(lines[1].len(), "public=".len() + 64);
        assert_eq!(lines[2].len(), "local_pq_seed=".len() + 128);
        // Verify pq_public matches local_pq_seed and NOT legacy derive_pq_keypair(private).
        let priv_bytes = config::hex_to_32(lines[0].strip_prefix("private=").unwrap()).unwrap();
        let seed_bytes =
            config::hex_to_64(lines[2].strip_prefix("local_pq_seed=").unwrap()).unwrap();
        let pq_pub_hex = lines[3].strip_prefix("pq_public=").unwrap();
        let (ek_from_seed, _) = yip_crypto::generate_pq_keypair_from_seed_for_algo(
            yip_crypto::PqKemAlgorithm::MlKem768,
            &seed_bytes,
        );
        let (ek_legacy, _) =
            yip_crypto::derive_pq_keypair(&priv_bytes, yip_crypto::PqKemAlgorithm::MlKem768);
        assert_eq!(pq_pub_hex, hex_encode(ek_from_seed.as_bytes()));
        assert_ne!(pq_pub_hex, hex_encode(ek_legacy.as_bytes()));

        let hex = "01".repeat(32);
        let pubkey = [1u8; 32];
        let mut out = Vec::new();
        print_addr("addr", Some(hex.clone()), &mut out).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            format!("{}\n", addr::node_addr(&pubkey))
        );
        let mut out = Vec::new();
        print_node_id("node-id", Some(hex.clone()), &mut out).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            format!("{}\n", hex_encode(&yip_membership::node_id(&pubkey)))
        );
        let mut out = Vec::new();
        print_version(&mut out).unwrap();
        assert_eq!(String::from_utf8(out).unwrap(), format!("{}\n", banner()));
    }

    #[test]
    fn genkey_cmd_supports_kem_selection() {
        for (argv, algo, expected_hex_len) in [
            (vec![], yip_crypto::PqKemAlgorithm::MlKem768, 1184 * 2),
            (
                vec!["--kem".to_string(), "mlkem512".to_string()],
                yip_crypto::PqKemAlgorithm::MlKem512,
                800 * 2,
            ),
            (
                vec!["--kem=mlkem512".to_string()],
                yip_crypto::PqKemAlgorithm::MlKem512,
                800 * 2,
            ),
            (
                vec!["--kem".to_string(), "mlkem1024".to_string()],
                yip_crypto::PqKemAlgorithm::MlKem1024,
                1568 * 2,
            ),
            (
                vec!["--kem=mlkem1024".to_string()],
                yip_crypto::PqKemAlgorithm::MlKem1024,
                1568 * 2,
            ),
        ] {
            let mut out = Vec::new();
            let mut iter = argv.into_iter();
            genkey_cmd(&mut iter, &mut out).unwrap();
            let text = String::from_utf8(out).unwrap();
            let lines: Vec<_> = text.lines().collect();
            assert_eq!(lines.len(), 4);
            let seed_bytes =
                config::hex_to_64(lines[2].strip_prefix("local_pq_seed=").unwrap()).unwrap();
            let pq_pub_hex = lines[3].strip_prefix("pq_public=").unwrap();
            assert_eq!(pq_pub_hex.len(), expected_hex_len);
            let (ek, _) = yip_crypto::generate_pq_keypair_from_seed_for_algo(algo, &seed_bytes);
            assert_eq!(pq_pub_hex, hex_encode(ek.as_bytes()));
        }

        // Invalid KEM or missing value or unknown flag is rejected.
        for bad_argv in [
            vec!["--kem".to_string()],
            vec!["--kem".to_string(), "bogus".to_string()],
            vec!["--kem=bogus".to_string()],
            vec!["--unknown".to_string()],
        ] {
            let mut out = Vec::new();
            let mut iter = bad_argv.into_iter();
            let err = genkey_cmd(&mut iter, &mut out).unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        }
    }

    #[test]
    fn the_tool_commands_name_what_is_missing_or_wrong() {
        let e = print_addr("--addr", None, &mut Vec::new()).unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput);
        assert_eq!(
            e.to_string(),
            "--addr requires a 64-char hex pubkey argument"
        );
        let e = print_node_id("node-id", None, &mut Vec::new()).unwrap_err();
        assert_eq!(
            e.to_string(),
            "node-id requires a 64-char hex pubkey argument"
        );
        let e = print_addr("addr", Some("zz".into()), &mut Vec::new()).unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[test]
    fn the_tool_commands_report_a_closed_stdout_instead_of_panicking() {
        let hex = || Some("01".repeat(32));
        let kind = std::io::ErrorKind::BrokenPipe;
        assert_eq!(genkey(&mut Closed).unwrap_err().kind(), kind);
        assert_eq!(
            print_addr("addr", hex(), &mut Closed).unwrap_err().kind(),
            kind
        );
        assert_eq!(
            print_node_id("node-id", hex(), &mut Closed)
                .unwrap_err()
                .kind(),
            kind
        );
        assert_eq!(print_version(&mut Closed).unwrap_err().kind(), kind);
        assert_eq!(write_daemon_usage(&mut Closed).unwrap_err().kind(), kind);
        assert_eq!(write_cli_usage("", &mut Closed).unwrap_err().kind(), kind);
        let (code, err) = exit(genkey(&mut Closed));
        assert_eq!((code, err.as_str()), (std::process::ExitCode::SUCCESS, ""));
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

        let auto = vec!["--shards".to_string(), "auto".to_string()];
        let auto = parse_daemon_flags(&mut auto.into_iter()).unwrap();
        assert_eq!(auto.shards, Some(1));

        // When --driver epoll follows --xdp, it should reset xdp to false
        let args_reset = vec![
            "--xdp".to_string(),
            "--driver".to_string(),
            "epoll".to_string(),
        ];
        let overrides_reset = parse_daemon_flags(&mut args_reset.into_iter()).unwrap();
        assert_eq!(overrides_reset.driver.as_deref(), Some("epoll"));
        assert_eq!(overrides_reset.xdp, Some(false));
        assert!(!overrides_reset.accept_dns);
    }

    #[test]
    fn test_parse_daemon_flags_accept_dns() {
        let args = vec!["--accept-dns".to_string()];
        let overrides = parse_daemon_flags(&mut args.into_iter()).unwrap();
        assert!(overrides.accept_dns);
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
    fn write_cli_usage_has_a_text_per_subcommand() {
        let usage = |subcmd| {
            let mut out = Vec::new();
            write_cli_usage(subcmd, &mut out).unwrap();
            String::from_utf8(out).unwrap()
        };
        for (subcmd, first) in [
            ("status", "Usage: yipctl status [OPTIONS]"),
            ("peers", "Usage: yipctl peers [OPTIONS]"),
            ("metrics", "Usage: yipctl metrics [OPTIONS]"),
            ("nat", "Usage: yipctl nat [OPTIONS]"),
            ("top", "Usage: yipctl top [OPTIONS]"),
            ("ping", "Usage: yipctl ping <PEER> [OPTIONS]"),
            ("trace", "Usage: yipctl trace <PEER> [OPTIONS]"),
            ("traceroute", "Usage: yipctl trace <PEER> [OPTIONS]"),
            ("peer", "Usage: yipctl peer <add|rm> [ARGS] [OPTIONS]"),
            (
                "ticket",
                "Usage: yipctl ticket <create|show> [ARGS] [OPTIONS]",
            ),
            ("fec", "Usage: yipctl fec <status|set> [OPTIONS]"),
            ("daita", "Usage: yipctl daita <status|set> [OPTIONS]"),
            ("routes", "Usage: yipctl routes [OPTIONS]"),
            ("topology", "Usage: yipctl topology [OPTIONS]"),
            ("bert", "Usage: yipctl bert <PEER> [OPTIONS]"),
            ("split", "Usage: yipctl split <status|set> [OPTIONS]"),
            ("split-tunnel", "Usage: yipctl split <status|set> [OPTIONS]"),
            (
                "crypto",
                "Usage: yipctl crypto <status|rekey> [ARGS] [OPTIONS]",
            ),
            ("xdp", "Usage: yipctl xdp <status|set> [OPTIONS]"),
            ("reload", "Usage: yipctl reload [CONFIG_FILE] [OPTIONS]"),
            ("rename", "Usage: yipctl rename <LABEL> [OPTIONS]"),
            ("dns", "Usage: yipctl dns <status|lookup <NAME>> [OPTIONS]"),
            ("mdns", "Usage: yipctl mdns <status> [OPTIONS]"),
            ("config", "Usage: yipctl config [get] [OPTIONS]"),
            ("cert", "Usage: yipctl <COMMAND> [OPTIONS]"),
            ("", "Usage: yipctl <COMMAND> [OPTIONS]"),
        ] {
            let text = usage(subcmd);
            assert_eq!(text.lines().next(), Some(first), "{subcmd:?}");
            assert!(text.ends_with("Print help\n"), "{subcmd:?}");
        }
        let mut full = Vec::new();
        write_cli_usage("", &mut full).unwrap();
        assert_eq!(String::from_utf8(full).unwrap().lines().count(), 32);
        let mut out = Vec::new();
        write_daemon_usage(&mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.starts_with("Usage: yipd <config-file> [OPTIONS]\n"));
        assert!(text.ends_with("  -h, --help              Print help\n"));
        // A closed stdout is an error, not a panic.
        assert!(write_cli_usage("status", &mut Closed).is_err());
        assert!(write_daemon_usage(&mut Closed).is_err());
    }

    /// A stdout that has been closed.
    struct Closed;

    impl std::io::Write for Closed {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::BrokenPipe.into())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Err(std::io::ErrorKind::BrokenPipe.into())
        }
    }

    /// One of [`QUERY_CASES`].
    struct QueryCase {
        name: &'static str,
        args: &'static [&'static str],
        daemon: &'static str,
        sent: &'static [&'static str],
        fails: Option<(std::io::ErrorKind, &'static str)>,
        out: Option<&'static str>,
        err: &'static str,
    }

    fn cmd_name(cmd: &control::ControlCmd) -> String {
        serde_json::to_value(cmd).unwrap()["cmd"]
            .as_str()
            .unwrap()
            .to_string()
    }

    /// What the daemon `daemon` of `tests/cli_queries_test.rs` answers to
    /// `cmd`.
    fn daemon_reply(daemon: &str, cmd: &str) -> Result<control::ControlResponse, String> {
        let json = match daemon {
            "acks" => ACK.to_string(),
            "errs" => DAEMON_ERR.to_string(),
            "odd" => ODD.to_string(),
            "silent" => return Err("empty response received from yipd daemon".into()),
            "not_ok" => fixture("full", cmd).replacen(r#""ok":true"#, r#""ok":false"#, 1),
            kind => fixture(kind, cmd).to_string(),
        };
        Ok(serde_json::from_str(&json).unwrap())
    }

    fn pretty(resp: &control::ControlResponse) -> String {
        format!("{}\n", serde_json::to_string_pretty(resp).unwrap())
    }

    #[test]
    fn the_cli_prints_what_the_binary_does() {
        for c in QUERY_CASES {
            // As the binary test runs it: `-c SOCKET` last.
            let mut args = c.args[1..].to_vec();
            args.extend(["-c", SOCK]);
            let r = cli_by(
                c.args[0],
                &args,
                |cmd| daemon_reply(c.daemon, &cmd_name(cmd)),
                0,
                &mut Vec::new(),
            );
            let sent: Vec<serde_json::Value> = r
                .cmds()
                .iter()
                .map(|cmd| serde_json::to_value(cmd).unwrap())
                .collect();
            let want: Vec<serde_json::Value> = c
                .sent
                .iter()
                .map(|s| serde_json::from_str(s).unwrap())
                .collect();
            assert_eq!(sent, want, "{}: requests", c.name);
            match c.fails {
                None => assert!(r.result.is_ok(), "{}: {:?}", c.name, r.result),
                Some((kind, text)) => {
                    assert_eq!(r.err_kind(), kind, "{}", c.name);
                    assert_eq!(r.err_text(), text, "{}", c.name);
                }
            }
            let out = match c.out {
                Some(out) => out.to_string(),
                None => pretty(&daemon_reply(c.daemon, &cmd_name(&r.cmds()[0])).unwrap()),
            };
            assert_eq!(r.out, out, "{}: stdout", c.name);
            assert_eq!(r.err, c.err, "{}: stderr", c.name);
        }
    }

    /// `ping` against a reply with `loss` percent lost.
    fn ping_loss(loss: f64) -> Cli {
        cli_at(
            "ping",
            &["x"],
            Some(&format!(
                r#"{{"ok":true,"target":"x","endpoint":null,"sent":2,"received":1,"packet_loss_pct":{loss:?},"min_rtt_ms":null,"avg_rtt_ms":null,"max_rtt_ms":null,"stddev_rtt_ms":null,"samples":[1.0]}}"#
            )),
        )
    }

    #[test]
    fn ping_colours_the_loss_by_how_much() {
        for (loss, line) in [
            (0.0, "\x1b[32m0.0% packet loss"),
            (0.5, "\x1b[33m0.5% packet loss"),
            (19.9, "\x1b[33m19.9% packet loss"),
            (20.0, "\x1b[31m20.0% packet loss"),
            (50.0, "\x1b[31m50.0% packet loss"),
        ] {
            let r = ping_loss(loss);
            r.result.as_ref().unwrap();
            assert!(
                r.out.contains(&format!(
                    "2 probes transmitted, 1 received, {line}\x1b[0m\n"
                )),
                "{loss}: {}",
                r.out
            );
        }
    }

    #[test]
    fn crypto_shortens_only_peers_longer_than_16() {
        let reply = |peer: &str| {
            format!(
                r#"{{"ok":true,"sessions":[{{"peer":"{peer}","node_addr":"","endpoint":null,"session_state":"x","cipher_suite":"","current_epoch":null,"current_epoch_age_secs":null,"next_epoch":null,"previous_epoch":null,"rekey_in_flight":false,"send_counter":null,"replay_floor":null,"replay_latest":null,"last_accepted_init_tai64n":null}}]}}"#
            )
        };
        let r = cli_at("crypto", &[], Some(&reply("0123456789abcdefg")));
        assert!(r.out.contains("\n0123456789abcdef... "), "{}", r.out);
        let r = cli_at("crypto", &[], Some(&reply("0123456789abcdef")));
        assert!(r.out.contains("\n0123456789abcdef     "), "{}", r.out);
    }

    #[test]
    #[cfg(unix)]
    fn top_draws_a_frame_per_pause_until_told_to_stop() {
        let mut pauses = Vec::new();
        let r = cli_by(
            "top",
            &["-c", SOCK, "-i", "70"],
            |cmd| daemon_reply("full", &cmd_name(cmd)),
            2,
            &mut pauses,
        );
        r.result.as_ref().unwrap();
        assert_eq!(pauses, [std::time::Duration::from_millis(70); 2]);
        assert_eq!(
            r.cmds(),
            [
                control::ControlCmd::Status,
                control::ControlCmd::ListPeers,
                control::ControlCmd::Status,
                control::ControlCmd::ListPeers,
            ]
        );
        assert_eq!(r.out, format!("{TOP_FRAMES}\x1b[?25h\x1b[0m\n"));
        assert_eq!(r.err, "");
    }

    #[test]
    #[cfg(unix)]
    fn top_shows_errors_and_odd_replies() {
        let mut pauses = Vec::new();
        let r = cli_by("top", &["-c", SOCK], |_| Err("down".into()), 1, &mut pauses);
        r.result.as_ref().unwrap();
        assert_eq!(pauses, [std::time::Duration::from_millis(500)]);
        assert_eq!(
            r.out,
            "\x1b[?25l\x1b[2J\x1b[H\x1b[1;31mError connecting to yipd control socket:\x1b[0m down\n\
             Retrying in 500ms... (press Ctrl+C to exit)\n\x1b[?25h\x1b[0m\n"
        );
        // Either reply failing is shown.
        for failing in [control::ControlCmd::Status, control::ControlCmd::ListPeers] {
            let r = cli_by(
                "top",
                &["-c", SOCK],
                |cmd| {
                    if *cmd == failing {
                        Err("down".into())
                    } else {
                        daemon_reply("full", &cmd_name(cmd))
                    }
                },
                1,
                &mut Vec::new(),
            );
            assert!(r.out.contains("socket:\x1b[0m down\n"), "{failing:?}");
        }
        let r = cli_by(
            "top",
            &["-c", SOCK, "--interval", "50"],
            |cmd| daemon_reply("odd", &cmd_name(cmd)),
            1,
            &mut Vec::new(),
        );
        assert_eq!(r.out, format!("{TOP_ODD}\x1b[?25h\x1b[0m\n"));
        // A status with an odd peer list is odd too.
        let r = cli_by(
            "top",
            &["-c", SOCK],
            |cmd| match cmd {
                control::ControlCmd::Status => daemon_reply("full", "status"),
                _ => daemon_reply("odd", ""),
            },
            1,
            &mut Vec::new(),
        );
        assert!(
            r.out.contains("Waiting for daemon telemetry...\n"),
            "{}",
            r.out
        );
    }

    /// Runs `yipd SUBCMD ARGS -c SOCKET` with stdout and stderr closed,
    /// every reply `full`, and `top` stopping after a frame.
    fn closed(subcmd: &str, args: &[&str]) -> std::io::Result<()> {
        let mut all = args.to_vec();
        all.extend(["-c", SOCK]);
        client_subcommand(
            subcmd,
            all.iter().map(|s| s.to_string()),
            &mut |_, cmd| daemon_reply("full", &cmd_name(&cmd)),
            &mut Closed,
            &mut Closed,
            &mut |_| false,
        )
    }

    #[test]
    fn a_closed_stdout_is_an_error_not_a_panic() {
        for args in [
            &["status"][..],
            &["status", "--json"],
            &["peers"],
            &["top"],
            &["ping", "x"],
            &["trace", "x"],
            &["ticket", "create"],
            &["ticket", "create", "--no-qr"],
            &["ticket"],
            &["daita"],
            &["daita", "set"],
            &["routes"],
            &["topology"],
            &["split"],
            &["split", "set"],
            &["metrics"],
            &["metrics", "--json"],
            &["crypto"],
            &["crypto", "--json"],
            &["crypto", "rekey", "x"],
            &["xdp"],
            &["xdp", "set", "auto"],
            &["reload"],
            &["reload", "--json"],
            &["config"],
            &["config", "--json"],
            &["status", "--help"],
        ] {
            // No `top` on Windows: it fails before writing anything.
            if cfg!(windows) && args[0] == "top" {
                continue;
            }
            let e = closed(args[0], &args[1..]).unwrap_err();
            assert!(e.to_string().contains("broken pipe"), "{args:?}: {e}");
        }
        // The daemon's error is written to stderr first.
        let r = client_subcommand(
            "ping",
            ["x", "-c", SOCK].into_iter().map(String::from),
            &mut |_, _| Ok(serde_json::from_str(DAEMON_ERR).unwrap()),
            &mut Vec::new(),
            &mut Closed,
            &mut |_| false,
        );
        assert!(r.unwrap_err().to_string().contains("broken pipe"));
        let r = client_subcommand(
            "reload",
            ["/etc/yip.conf", "-c", SOCK].into_iter().map(String::from),
            &mut |_, _| Ok(serde_json::from_str(ACK).unwrap()),
            &mut Vec::new(),
            &mut Closed,
            &mut |_| false,
        );
        assert_eq!(r.unwrap_err().kind(), std::io::ErrorKind::BrokenPipe);
    }

    #[test]
    fn client_subcommand_rename_dispatches_and_requires_label() {
        let mut seen = Vec::new();
        let mut out = Vec::new();
        let mut err = Vec::new();
        client_subcommand(
            "rename",
            ["beta", "-c", SOCK].into_iter().map(String::from),
            &mut |_, cmd| {
                seen.push(format!("{cmd:?}"));
                Ok(serde_json::from_str(ACK).unwrap())
            },
            &mut out,
            &mut err,
            &mut |_| false,
        )
        .unwrap();
        assert_eq!(seen.len(), 1);
        assert!(
            seen[0].contains("Rename") && seen[0].contains("beta"),
            "{seen:?}"
        );

        let missing = client_subcommand(
            "rename",
            ["-c", SOCK].into_iter().map(String::from),
            &mut |_, _| Ok(serde_json::from_str(ACK).unwrap()),
            &mut out,
            &mut err,
            &mut |_| false,
        )
        .unwrap_err();
        assert_eq!(missing.kind(), std::io::ErrorKind::InvalidInput);
    }

    fn ticket_reply(ok: bool, endpoint: bool, qr: &str) -> String {
        let ep = if endpoint {
            r#","endpoint":"203.0.113.1:51820""#
        } else {
            ""
        };
        format!(
            r#"{{"ok":{ok},"ticket":{{"v":1,"name":"Office Mesh","network_id":"aabbccddeeff0011","route_mode":"ExitNode"{ep}}},"uri":"yip://join?ticket=abc","qr_terminal":"{qr}"}}"#
        )
    }

    fn ticket_card(t: &yipd::ticket::NetworkTicket, uri: &str) -> String {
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

    #[test]
    fn ticket_create_sends_every_option_and_prints_the_ticket() {
        let reply = ticket_reply(true, true, "QR-ART");
        let r = cli_at(
            "ticket",
            &[
                "create",
                "--name",
                "Office Mesh",
                "--route-mode",
                "ExitNode",
                "-e",
                "203.0.113.1:51820",
            ],
            Some(&reply),
        );
        r.result.as_ref().unwrap();
        assert_eq!(
            r.cmds(),
            [control::ControlCmd::CreateTicket {
                name: Some("Office Mesh".into()),
                route_mode: Some("ExitNode".into()),
                endpoint: Some("203.0.113.1:51820".into()),
            }]
        );
        let control::ControlResponse::Ticket { ticket, .. } = serde_json::from_str(&reply).unwrap()
        else {
            unreachable!()
        };
        let card = ticket_card(&ticket, "yip://join?ticket=abc");
        assert_eq!(r.out, format!("QR-ART\n\n{card}"));
        assert_eq!(r.err, "");
        let r = cli_at("ticket", &["create", "--no-qr"], Some(&reply));
        assert_eq!(r.out, card);
        let bare = ticket_reply(true, false, "");
        let r = cli_at("ticket", &["create", "-m", "MeshOnly"], Some(&bare));
        let control::ControlResponse::Ticket { ticket, .. } = serde_json::from_str(&bare).unwrap()
        else {
            unreachable!()
        };
        assert_eq!(r.out, ticket_card(&ticket, "yip://join?ticket=abc"));
        let r = cli_at("ticket", &["create", "--json"], Some(&reply));
        assert_eq!(r.out, pretty(&serde_json::from_str(&reply).unwrap()));
    }

    #[test]
    fn ticket_create_errors() {
        let r = cli_at("ticket", &["create"], Some(&ticket_reply(false, true, "")));
        assert_eq!(r.err_text(), "daemon reported error creating ticket");
        assert_eq!(r.out, "");
        let r = cli_at("ticket", &["create"], Some(DAEMON_ERR));
        assert_eq!(r.err_text(), "no such peer");
        let r = cli_at("ticket", &["create"], Some(ODD));
        assert_eq!(r.err_text(), "unexpected response format from daemon");
        let r = cli_at("ticket", &["create"], None);
        assert_eq!(r.err_text(), "cannot connect");
    }

    #[test]
    fn ticket_show_reads_a_ticket_without_asking() {
        let mut t = yipd::ticket::NetworkTicket::new("Office Mesh", "aabbccddeeff0011", "ExitNode");
        t.endpoint = Some("203.0.113.1:51820".into());
        let uri = t.to_uri().unwrap();
        let card = ticket_card(&t, &uri);
        let qr = t.render_qr_terminal().unwrap();
        let r = cli_at("ticket", &["show", &uri], Some(ACK));
        r.result.as_ref().unwrap();
        assert!(r.asked.is_empty());
        assert_eq!(r.out, format!("{qr}\n\n{card}"));
        let r = cli_at(
            "ticket",
            &["show", &t.to_base64().unwrap(), "--no-qr"],
            None,
        );
        assert_eq!(r.out, card);
        let r = cli_at("ticket", &["show", &uri, "--json"], None);
        assert_eq!(
            r.out,
            format!("{}\n", serde_json::to_string_pretty(&t).unwrap())
        );
        let r = cli_at("ticket", &["show", "not-a-ticket@@@"], None);
        assert!(r.result.is_err());
        assert_eq!(r.out, "");
    }

    #[test]
    fn ticket_usage_and_unknown_actions() {
        let r = cli_at("ticket", &[], Some(ACK));
        r.result.as_ref().unwrap();
        assert!(r.asked.is_empty());
        assert!(r.out.starts_with("Usage: yipctl ticket <create|show>"));
        let r = cli_at("ticket", &["show"], Some(ACK));
        assert_eq!(r.err_kind(), std::io::ErrorKind::InvalidInput);
        assert_eq!(r.err_text(), "missing ticket or URI payload");
        assert_eq!(
            r.err,
            "Usage: yipctl ticket show <TICKET_OR_URI> [OPTIONS]\n"
        );
        let r = cli_at("ticket", &["bogus"], Some(ACK));
        assert!(r.asked.is_empty());
        assert_eq!(r.err_kind(), std::io::ErrorKind::InvalidInput);
        assert_eq!(
            r.err_text(),
            "unknown ticket action (expected 'create' or 'show')"
        );
        assert_eq!(r.err, "Unknown ticket action: bogus\n");
    }

    #[test]
    fn an_unknown_subcommand_asks_nothing() {
        let r = cli_at("bogus", &[], Some(ACK));
        assert!(r.asked.is_empty());
        assert_eq!(r.err_kind(), std::io::ErrorKind::InvalidInput);
        assert_eq!(r.err_text(), "unknown subcommand: bogus");
    }

    /// The binary's cases in `tests/cli_queries_test.rs`, run in process:
    /// name, subcommand and arguments, the daemon's replies, the requests,
    /// the error (kind and text), stdout (`None`: the reply as JSON) and
    /// stderr.
    #[rustfmt::skip]
    const QUERY_CASES: &[QueryCase] = &[
        QueryCase {
            name: "status-full",
            args: &["status"],
            daemon: "full",
            sent: &[r#"{"cmd":"status"}"#],
            fails: None,
            out: Some("\x1b[1;32m●\x1b[0m \x1b[1myipd\x1b[0m v9.9.9\n\
             \x20 Device:     \x1b[1myip0\x1b[0m\n\
             \x20 Mesh IPv6:  \x1b[36mfd00::1\x1b[0m\n\
             \x20 Mesh IPv4:  \x1b[36m100.64.0.1\x1b[0m\n\
             \x20 Public Key: \x1b[33mabcd\x1b[0m\n\
             \x20 Listen:     :51820\n\
             \x20 Network ID: net-1\n\
             \x20 CA Gating:  \x1b[32mThreshold CA\x1b[0m\n\
             \x20 Uptime:     1h 2m 5s\n\
             \x20 Peers:      3 configured\n\
             \x20 Ring Drops: \x1b[31m7\x1b[0m\n"),
            err: "",
        },
        QueryCase {
            name: "status-bare",
            args: &["status"],
            daemon: "bare",
            sent: &[r#"{"cmd":"status"}"#],
            fails: None,
            out: Some("\x1b[1;32m●\x1b[0m \x1b[1myipd\x1b[0m v9.9.9\n\
             \x20 Device:     \x1b[1myip0\x1b[0m\n\
             \x20 Mesh IPv6:  \x1b[36mfd00::1\x1b[0m\n\
             \x20 CA Gating:  \x1b[33munknown (daemon did not report it)\x1b[0m\n\
             \x20 Uptime:     5s\n\
             \x20 Peers:      0 configured\n"),
            err: "",
        },
        QueryCase {
            name: "status-json",
            args: &["status", "--json"],
            daemon: "full",
            sent: &[r#"{"cmd":"status"}"#],
            fails: None,
            out: None,
            err: "",
        },
        QueryCase {
            name: "status-err",
            args: &["status"],
            daemon: "errs",
            sent: &[r#"{"cmd":"status"}"#],
            fails: Some((std::io::ErrorKind::Other, "no such peer")),
            out: Some(""),
            err: "",
        },
        QueryCase {
            name: "status-not-ok",
            args: &["status"],
            daemon: "not_ok",
            sent: &[r#"{"cmd":"status"}"#],
            fails: Some((std::io::ErrorKind::Other, "daemon reported status error")),
            out: Some(""),
            err: "",
        },
        QueryCase {
            name: "status-odd",
            args: &["status"],
            daemon: "odd",
            sent: &[r#"{"cmd":"status"}"#],
            fails: Some((std::io::ErrorKind::Other, "unexpected response format from daemon")),
            out: Some(""),
            err: "",
        },
        QueryCase {
            name: "status-silent",
            args: &["status"],
            daemon: "silent",
            sent: &[r#"{"cmd":"status"}"#],
            fails: Some((std::io::ErrorKind::Other, "empty response received from yipd daemon")),
            out: Some(""),
            err: "",
        },
        QueryCase {
            name: "peers-full",
            args: &["peers"],
            daemon: "full",
            sent: &[r#"{"cmd":"list_peers"}"#],
            fails: None,
            out: Some("\x1b[1;4mPEER                                    ENDPOINT               RTT      STATE         TRANSPORT        CERT       TX / RX                  FEC PARITY FEC RECOVERED\x1b[0m\n\
             fd00::1 (pal)                           192.0.2.1:51820        12 ms    \x1b[32mestablished\x1b[0m   udp              \x1b[32mCA valid\x1b[0m   2.0 KiB / 3.00 MiB       25%        1 pkts      \n\
             \x20 allowed_ips: 10.0.0.0/24, 10.1.0.0/24\n\
             fd00::2                                 none                   --       \x1b[33mhandshaking\x1b[0m   udp              \x1b[32mCA valid\x1b[0m   4.0 KiB / 3.00 MiB       25%        2 pkts      \n\
             fd00::3                                 192.0.2.3:51820        12 ms    \x1b[90midle\x1b[0m          udp              \x1b[32mCA valid\x1b[0m   6.0 KiB / 3.00 MiB       25%        3 pkts      \n"),
            err: "",
        },
        QueryCase {
            name: "peers-empty",
            args: &["peers"],
            daemon: "bare",
            sent: &[r#"{"cmd":"list_peers"}"#],
            fails: None,
            out: Some("No peers currently configured.\n"),
            err: "",
        },
        QueryCase {
            name: "peers-json",
            args: &["peers", "--json"],
            daemon: "full",
            sent: &[r#"{"cmd":"list_peers"}"#],
            fails: None,
            out: None,
            err: "",
        },
        QueryCase {
            name: "peers-err",
            args: &["peers"],
            daemon: "errs",
            sent: &[r#"{"cmd":"list_peers"}"#],
            fails: Some((std::io::ErrorKind::Other, "no such peer")),
            out: Some(""),
            err: "",
        },
        QueryCase {
            name: "peers-not-ok",
            args: &["peers"],
            daemon: "not_ok",
            sent: &[r#"{"cmd":"list_peers"}"#],
            fails: Some((std::io::ErrorKind::Other, "daemon reported error listing peers")),
            out: Some(""),
            err: "",
        },
        QueryCase {
            name: "peers-odd",
            args: &["peers"],
            daemon: "odd",
            sent: &[r#"{"cmd":"list_peers"}"#],
            fails: Some((std::io::ErrorKind::Other, "unexpected response format from daemon")),
            out: Some(""),
            err: "",
        },
        QueryCase {
            name: "ping-full",
            args: &["ping", "fd00::2", "-n", "3", "-W", "500"],
            daemon: "full",
            sent: &[r#"{"cmd":"ping_peer","count":3,"peer_node_id":"fd00::2","timeout_ms":500}"#],
            fails: None,
            out: Some("\x1b[1mPING\x1b[0m \x1b[36mfd00::2\x1b[0m (192.0.2.2:51820): echo probes over the session\n\
             reply from fd00::2: seq=1 time=1.250 ms\n\
             reply from fd00::2: seq=2 time=3.750 ms\n\
             \n\
             --- fd00::2 ping statistics ---\n\
             3 probes transmitted, 2 received, \x1b[31m33.3% packet loss\x1b[0m\n\
             rtt min/avg/max/stddev = 1.25/2.50/3.75/0.50 ms\n"),
            err: "",
        },
        QueryCase {
            name: "ping-timeouts",
            args: &["ping", "fd00::2", "--count", "2", "--timeout", "100"],
            daemon: "bare",
            sent: &[r#"{"cmd":"ping_peer","count":2,"peer_node_id":"fd00::2","timeout_ms":100}"#],
            fails: Some((std::io::ErrorKind::Other, "no reply")),
            out: Some("\x1b[1mPING\x1b[0m \x1b[36mfd00::2\x1b[0m (overlay-mesh): echo probes over the session\n\
             Request timeout for seq 1\n\
             Request timeout for seq 2\n\
             \n\
             --- fd00::2 ping statistics ---\n\
             2 probes transmitted, 0 received, \x1b[31m100.0% packet loss\x1b[0m\n"),
            err: "",
        },
        QueryCase {
            name: "ping-defaults",
            args: &["ping"],
            daemon: "full",
            sent: &[r#"{"cmd":"ping_peer","count":4,"peer_node_id":"","timeout_ms":2000}"#],
            fails: None,
            out: Some("\x1b[1mPING\x1b[0m \x1b[36mfd00::2\x1b[0m (192.0.2.2:51820): echo probes over the session\n\
             reply from fd00::2: seq=1 time=1.250 ms\n\
             reply from fd00::2: seq=2 time=3.750 ms\n\
             \n\
             --- fd00::2 ping statistics ---\n\
             3 probes transmitted, 2 received, \x1b[31m33.3% packet loss\x1b[0m\n\
             rtt min/avg/max/stddev = 1.25/2.50/3.75/0.50 ms\n"),
            err: "",
        },
        QueryCase {
            name: "ping-json",
            args: &["ping", "fd00::2", "--json"],
            daemon: "full",
            sent: &[r#"{"cmd":"ping_peer","count":4,"peer_node_id":"fd00::2","timeout_ms":2000}"#],
            fails: None,
            out: None,
            err: "",
        },
        QueryCase {
            // No reply: the JSON is printed and the exit status fails (#558).
            name: "ping-json-no-reply",
            args: &["ping", "fd00::2", "--json"],
            daemon: "bare",
            sent: &[r#"{"cmd":"ping_peer","count":4,"peer_node_id":"fd00::2","timeout_ms":2000}"#],
            fails: Some((std::io::ErrorKind::Other, "no reply")),
            out: None,
            err: "",
        },
        QueryCase {
            // Not reachable: the same for a trace.
            name: "trace-json-unreachable",
            args: &["trace", "fd00::3", "--json"],
            daemon: "bare",
            sent: &[r#"{"cmd":"trace_path","peer_node_id":"fd00::3"}"#],
            fails: Some((std::io::ErrorKind::Other, "unreachable")),
            out: None,
            err: "",
        },
        QueryCase {
            name: "ping-err",
            args: &["ping", "fd00::2"],
            daemon: "errs",
            sent: &[r#"{"cmd":"ping_peer","count":4,"peer_node_id":"fd00::2","timeout_ms":2000}"#],
            fails: Some((std::io::ErrorKind::Other, "no such peer")),
            out: Some(""),
            err: "\x1b[1;31m✗\x1b[0m Error: no such peer\n",
        },
        QueryCase {
            name: "ping-odd",
            args: &["ping", "fd00::2"],
            daemon: "odd",
            sent: &[r#"{"cmd":"ping_peer","count":4,"peer_node_id":"fd00::2","timeout_ms":2000}"#],
            fails: Some((std::io::ErrorKind::Other, "unexpected response format from daemon")),
            out: Some(""),
            err: "",
        },
        QueryCase {
            name: "trace-full",
            args: &["trace", "fd00::3"],
            daemon: "full",
            sent: &[r#"{"cmd":"trace_path","peer_node_id":"fd00::3"}"#],
            fails: None,
            out: Some("traceroute to fd00::3 (2 hops max):\n\
             \x20 1  relay-a          (192.0.2.9:51820)  4.50 ms  \x1b[33m[RELAYED]\x1b[0m via \x1b[1;34mtls\x1b[0m\n\
             \x20 2  fd00::3          (overlay-internal)  9.25 ms  \x1b[32m[DIRECT]\x1b[0m via \x1b[1;34mudp\x1b[0m\n\
             Trace complete: 13.75 ms total circuit latency\n"),
            err: "",
        },
        QueryCase {
            name: "trace-unreachable",
            args: &["trace", "fd00::3"],
            daemon: "bare",
            sent: &[r#"{"cmd":"trace_path","peer_node_id":"fd00::3"}"#],
            fails: Some((std::io::ErrorKind::Other, "unreachable")),
            out: Some("traceroute to fd00::3 (1 hops max):\n\
             \x20 \x1b[1;31m* * * not probed\x1b[0m\n"),
            err: "",
        },
        QueryCase {
            name: "trace-json",
            args: &["trace", "fd00::3", "--json"],
            daemon: "full",
            sent: &[r#"{"cmd":"trace_path","peer_node_id":"fd00::3"}"#],
            fails: None,
            out: None,
            err: "",
        },
        QueryCase {
            name: "trace-err",
            args: &["trace", "fd00::3"],
            daemon: "errs",
            sent: &[r#"{"cmd":"trace_path","peer_node_id":"fd00::3"}"#],
            fails: Some((std::io::ErrorKind::Other, "no such peer")),
            out: Some(""),
            err: "\x1b[1;31m✗\x1b[0m Error: no such peer\n",
        },
        QueryCase {
            name: "trace-odd",
            args: &["trace"],
            daemon: "odd",
            sent: &[r#"{"cmd":"trace_path","peer_node_id":""}"#],
            fails: Some((std::io::ErrorKind::Other, "unexpected response format from daemon")),
            out: Some(""),
            err: "",
        },
        QueryCase {
            name: "daita-status",
            args: &["daita"],
            daemon: "full",
            sent: &[r#"{"cmd":"get_daita_status"}"#],
            fails: None,
            out: Some("\x1b[1;38;5;208m●\x1b[0m \x1b[1mDAITA Traffic Defense Controller\x1b[0m\n\
             \x20 Preset:              \x1b[1;36mbalanced\x1b[0m\n\
             \x20 Quantization Buckets: \x1b[1;32m256B, 512B, 1420B\x1b[0m\n\
             \x20 Cover Interval:      250 ms\n\
             \x20 Burst Ceiling:       4 pkts\n\
             \x20 Max Egress Jitter:   2 ms\n\
             \x20 Authentic Data:      5.00 MiB (5242880 B)\n\
             \x20 Padding Overhead:    300 B (300 B)\n\
             \x20 Decoy Cover Bursts:  9 pkts / 4.0 KiB (4096 B)\n\
             \x20 Padding Ratio:       \x1b[1;38;5;48m12.2%\x1b[0m\n"),
            err: "",
        },
        QueryCase {
            name: "daita-status-bare",
            args: &["daita", "status"],
            daemon: "bare",
            sent: &[r#"{"cmd":"get_daita_status"}"#],
            fails: None,
            out: Some("\x1b[1;38;5;208m●\x1b[0m \x1b[1mDAITA Traffic Defense Controller\x1b[0m\n\
             \x20 Preset:              \x1b[1;36moff\x1b[0m\n\
             \x20 Quantization Buckets: \x1b[1;32mnone (raw wire size)\x1b[0m\n\
             \x20 Cover Interval:      disabled\n\
             \x20 Burst Ceiling:       0 pkts\n\
             \x20 Max Egress Jitter:   0 ms\n\
             \x20 Authentic Data:      0 B (0 B)\n\
             \x20 Padding Overhead:    0 B (0 B)\n\
             \x20 Decoy Cover Bursts:  0 pkts / 0 B (0 B)\n\
             \x20 Padding Ratio:       \x1b[1;38;5;48m0.0%\x1b[0m\n"),
            err: "",
        },
        QueryCase {
            name: "daita-status-json",
            args: &["daita", "status", "--json"],
            daemon: "full",
            sent: &[r#"{"cmd":"get_daita_status"}"#],
            fails: None,
            out: None,
            err: "",
        },
        QueryCase {
            name: "daita-status-err",
            args: &["daita"],
            daemon: "errs",
            sent: &[r#"{"cmd":"get_daita_status"}"#],
            fails: Some((std::io::ErrorKind::Other, "no such peer")),
            out: Some(""),
            err: "",
        },
        QueryCase {
            name: "daita-status-not-ok",
            args: &["daita"],
            daemon: "not_ok",
            sent: &[r#"{"cmd":"get_daita_status"}"#],
            fails: Some((std::io::ErrorKind::Other, "daemon reported DAITA status error")),
            out: Some(""),
            err: "",
        },
        QueryCase {
            name: "daita-status-odd",
            args: &["daita"],
            daemon: "odd",
            sent: &[r#"{"cmd":"get_daita_status"}"#],
            fails: Some((std::io::ErrorKind::Other, "unexpected response format from daemon")),
            out: Some(""),
            err: "",
        },
        QueryCase {
            name: "daita-set",
            args: &["daita", "set", "-p", "max", "--buckets", "256, 512,,1420", "--cover-interval", "250", "--burst", "4", "--jitter", "2"],
            daemon: "acks",
            sent: &[r#"{"buckets":[256,512,1420],"cmd":"set_daita_config","cover_burst_max":4,"cover_interval_ms":250,"jitter_max_ms":2,"preset":"max"}"#],
            fails: None,
            out: Some("\x1b[1;32m✓\x1b[0m done it\n"),
            err: "",
        },
        QueryCase {
            name: "daita-set-none",
            args: &["daita", "set", "--cover-burst", "1"],
            daemon: "acks",
            sent: &[r#"{"buckets":null,"cmd":"set_daita_config","cover_burst_max":1,"cover_interval_ms":null,"jitter_max_ms":null,"preset":null}"#],
            fails: None,
            out: Some("\x1b[1;32m✓\x1b[0m done it\n"),
            err: "",
        },
        QueryCase {
            name: "daita-set-err",
            args: &["daita", "set"],
            daemon: "errs",
            sent: &[r#"{"buckets":null,"cmd":"set_daita_config","cover_burst_max":null,"cover_interval_ms":null,"jitter_max_ms":null,"preset":null}"#],
            fails: Some((std::io::ErrorKind::Other, "no such peer")),
            out: Some(""),
            err: "",
        },
        QueryCase {
            name: "daita-set-odd",
            args: &["daita", "set"],
            daemon: "odd",
            sent: &[r#"{"buckets":null,"cmd":"set_daita_config","cover_burst_max":null,"cover_interval_ms":null,"jitter_max_ms":null,"preset":null}"#],
            fails: Some((std::io::ErrorKind::Other, "unexpected response format from daemon")),
            out: Some(""),
            err: "",
        },
        QueryCase {
            name: "daita-bogus",
            args: &["daita", "bogus"],
            daemon: "acks",
            sent: &[],
            fails: Some((std::io::ErrorKind::InvalidInput, "unknown daita action: bogus")),
            out: Some(""),
            err: "Unknown daita action: bogus\n",
        },
        QueryCase {
            name: "routes",
            args: &["routes"],
            daemon: "full",
            sent: &[r#"{"cmd":"get_routes"}"#],
            fails: None,
            out: Some("\x1b[1;38;5;208m●\x1b[0m \x1b[1mActive Overlay Routing Table\x1b[0m (2 routes)\n\
             \x20 PREFIX                               NEXT_HOP                 PEER               KIND     MTU    MARGIN   METRIC\n\
             \x20 ----------------------------------------------------------------------------------------------------------------\n\
             \x20 fd00::2/128                          fd00::2                  pal                \x1b[1;32mDirect\x1b[0m 1400   80       1     \n\
             \x20 10.9.0.0/16                          fd00::3                  far                \x1b[1;33mRelayed\x1b[0m 1280   120      5     \n"),
            err: "",
        },
        QueryCase {
            name: "routes-empty",
            args: &["routes"],
            daemon: "bare",
            sent: &[r#"{"cmd":"get_routes"}"#],
            fails: None,
            out: Some("\x1b[1;38;5;208m●\x1b[0m \x1b[1mActive Overlay Routing Table\x1b[0m (0 routes)\n\
             \x20 No active routes established.\n"),
            err: "",
        },
        QueryCase {
            name: "routes-json",
            args: &["routes", "--json"],
            daemon: "full",
            sent: &[r#"{"cmd":"get_routes"}"#],
            fails: None,
            out: None,
            err: "",
        },
        QueryCase {
            name: "routes-err",
            args: &["routes"],
            daemon: "errs",
            sent: &[r#"{"cmd":"get_routes"}"#],
            fails: Some((std::io::ErrorKind::Other, "no such peer")),
            out: Some(""),
            err: "",
        },
        QueryCase {
            name: "routes-not-ok",
            args: &["routes"],
            daemon: "not_ok",
            sent: &[r#"{"cmd":"get_routes"}"#],
            fails: Some((std::io::ErrorKind::Other, "daemon reported routes error")),
            out: Some(""),
            err: "",
        },
        QueryCase {
            name: "topology",
            args: &["topology"],
            daemon: "full",
            sent: &[r#"{"cmd":"get_topology"}"#],
            fails: None,
            out: Some("\x1b[1;38;5;208m●\x1b[0m \x1b[1mMesh Topology Graph\x1b[0m (2 peers: 1 direct, 1 relayed, avg 17.4ms RTT)\n\
             \n\
             \x20 \x1b[1mNodes:\x1b[0m\n\
             \x20   \x1b[1;32m[SELF]\x1b[0m me                   fd00::1                              mlkem768     local\n\
             \x20   \x1b[1;33m[RELAY]\x1b[0m relay                fd00::2                              mlkem1024    4.2ms\n\
             \x20   \x1b[1;36m[PEER]\x1b[0m pal                  fd00::3                              none         30.5ms\n\
             \n\
             \x20 \x1b[1mLinks:\x1b[0m\n\
             \x20   a -> b (Direct P2P, 4.2ms, metric 1, category: \x1b[1;32mOptimal\x1b[0m)\n\
             \x20   b -> c (Relayed, 26.2ms, metric 3, category: \x1b[1;36mNormal\x1b[0m)\n\
             \x20   a -> c (Relayed, 300.0ms, metric 9, category: \x1b[1;31mElevated\x1b[0m)\n"),
            err: "",
        },
        QueryCase {
            name: "topology-bare",
            args: &["topology"],
            daemon: "bare",
            sent: &[r#"{"cmd":"get_topology"}"#],
            fails: None,
            out: Some("\x1b[1;38;5;208m●\x1b[0m \x1b[1mMesh Topology Graph\x1b[0m (0 peers: 0 direct, 0 relayed, avg 0.0ms RTT)\n\
             \n\
             \x20 \x1b[1mNodes:\x1b[0m\n\
             \x20   \x1b[1;32m[SELF]\x1b[0m me                   fd00::1                                           local\n"),
            err: "",
        },
        QueryCase {
            name: "topology-json",
            args: &["topology", "--json"],
            daemon: "full",
            sent: &[r#"{"cmd":"get_topology"}"#],
            fails: None,
            out: None,
            err: "",
        },
        QueryCase {
            name: "topology-err",
            args: &["topology"],
            daemon: "errs",
            sent: &[r#"{"cmd":"get_topology"}"#],
            fails: Some((std::io::ErrorKind::Other, "no such peer")),
            out: Some(""),
            err: "",
        },
        QueryCase {
            name: "topology-not-ok",
            args: &["topology"],
            daemon: "not_ok",
            sent: &[r#"{"cmd":"get_topology"}"#],
            fails: Some((std::io::ErrorKind::Other, "daemon reported topology error")),
            out: Some(""),
            err: "",
        },
        QueryCase {
            name: "topology-odd",
            args: &["topology"],
            daemon: "odd",
            sent: &[r#"{"cmd":"get_topology"}"#],
            fails: Some((std::io::ErrorKind::Other, "unexpected response format from daemon")),
            out: Some(""),
            err: "",
        },
        QueryCase {
            name: "split-status",
            args: &["split"],
            daemon: "full",
            sent: &[r#"{"cmd":"get_split_tunnel"}"#],
            fails: None,
            out: Some("\x1b[1;38;5;208m●\x1b[0m \x1b[1mSplit-Tunnel Policy Controller\x1b[0m\n\
             \x20 Status:              \x1b[1;32mENABLED\x1b[0m\n\
             \x20 Policy Mode:         \x1b[1;36mINCLUDE\x1b[0m\n\
             \x20 CIDRs (2):           10.0.0.0/8, 192.168.0.0/16\n\
             \x20 Domains/Apps:        example.org / firefox, curl (not matched)\n\
             \x20 Blocked (dropped):   11 pkts / 2.0 KiB (2048 B)\n\
             \x20 Overlay Traffic:     22 pkts / 3.00 MiB (3145728 B)\n"),
            err: "",
        },
        QueryCase {
            name: "split-status-bare",
            args: &["split", "status"],
            daemon: "bare",
            sent: &[r#"{"cmd":"get_split_tunnel"}"#],
            fails: None,
            out: Some("\x1b[1;38;5;208m●\x1b[0m \x1b[1mSplit-Tunnel Policy Controller\x1b[0m\n\
             \x20 Status:              \x1b[1;31mDISABLED\x1b[0m\n\
             \x20 Policy Mode:         \x1b[1;36mEXCLUDE\x1b[0m\n\
             \x20 CIDRs (0):           none\n\
             \x20 Blocked (dropped):   0 pkts / 0 B (0 B)\n\
             \x20 Overlay Traffic:     0 pkts / 0 B (0 B)\n"),
            err: "",
        },
        QueryCase {
            name: "split-status-json",
            args: &["split", "--json"],
            daemon: "full",
            sent: &[r#"{"cmd":"get_split_tunnel"}"#],
            fails: None,
            out: None,
            err: "",
        },
        QueryCase {
            name: "split-status-err",
            args: &["split"],
            daemon: "errs",
            sent: &[r#"{"cmd":"get_split_tunnel"}"#],
            fails: Some((std::io::ErrorKind::Other, "no such peer")),
            out: Some(""),
            err: "",
        },
        QueryCase {
            name: "split-status-not-ok",
            args: &["split"],
            daemon: "not_ok",
            sent: &[r#"{"cmd":"get_split_tunnel"}"#],
            fails: Some((std::io::ErrorKind::Other, "daemon reported split tunnel error")),
            out: Some(""),
            err: "",
        },
        QueryCase {
            name: "split-status-odd",
            args: &["split"],
            daemon: "odd",
            sent: &[r#"{"cmd":"get_split_tunnel"}"#],
            fails: Some((std::io::ErrorKind::Other, "unexpected response format from daemon")),
            out: Some(""),
            err: "",
        },
        QueryCase {
            name: "split-set",
            args: &["split", "set", "--enable", "--mode", "include", "--cidrs", "10.0.0.0/8, ,192.168.0.0/16", "--domains", "example.org,", "--apps", " firefox ,curl"],
            daemon: "acks",
            sent: &[r#"{"apps":["firefox","curl"],"cidrs":["10.0.0.0/8","192.168.0.0/16"],"cmd":"set_split_tunnel","domains":["example.org"],"enabled":true,"mode":"include"}"#],
            fails: None,
            out: Some("\x1b[1;32m✓\x1b[0m done it\n"),
            err: "",
        },
        QueryCase {
            name: "split-set-disable",
            args: &["split", "set", "--disable"],
            daemon: "acks",
            sent: &[r#"{"apps":null,"cidrs":null,"cmd":"set_split_tunnel","domains":null,"enabled":false,"mode":null}"#],
            fails: None,
            out: Some("\x1b[1;32m✓\x1b[0m done it\n"),
            err: "",
        },
        QueryCase {
            name: "split-set-none",
            args: &["split", "set"],
            daemon: "acks",
            sent: &[r#"{"apps":null,"cidrs":null,"cmd":"set_split_tunnel","domains":null,"enabled":null,"mode":null}"#],
            fails: None,
            out: Some("\x1b[1;32m✓\x1b[0m done it\n"),
            err: "",
        },
        QueryCase {
            name: "split-set-err",
            args: &["split", "set"],
            daemon: "errs",
            sent: &[r#"{"apps":null,"cidrs":null,"cmd":"set_split_tunnel","domains":null,"enabled":null,"mode":null}"#],
            fails: Some((std::io::ErrorKind::Other, "no such peer")),
            out: Some(""),
            err: "",
        },
        QueryCase {
            name: "split-set-odd",
            args: &["split", "set"],
            daemon: "odd",
            sent: &[r#"{"apps":null,"cidrs":null,"cmd":"set_split_tunnel","domains":null,"enabled":null,"mode":null}"#],
            fails: Some((std::io::ErrorKind::Other, "unexpected response format from daemon")),
            out: Some(""),
            err: "",
        },
        QueryCase {
            name: "split-bogus",
            args: &["split", "bogus"],
            daemon: "acks",
            sent: &[],
            fails: Some((std::io::ErrorKind::InvalidInput, "unknown split action: bogus")),
            out: Some(""),
            err: "Unknown split action: bogus\n",
        },
        QueryCase {
            name: "metrics",
            args: &["metrics"],
            daemon: "full",
            sent: &[r#"{"cmd":"get_metrics","peer":null}"#],
            fails: None,
            out: Some("yip_up 1\n\
             yip_peers 2\n"),
            err: "",
        },
        QueryCase {
            name: "metrics-no-newline",
            args: &["metrics"],
            daemon: "bare",
            sent: &[r#"{"cmd":"get_metrics","peer":null}"#],
            fails: None,
            out: Some("yip_up 1\n"),
            err: "",
        },
        QueryCase {
            name: "metrics-json",
            args: &["metrics", "--json"],
            daemon: "full",
            sent: &[r#"{"cmd":"get_metrics","peer":null}"#],
            fails: None,
            out: Some("{\n\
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
             }\n"),
            err: "",
        },
        QueryCase {
            name: "metrics-err",
            args: &["metrics"],
            daemon: "errs",
            sent: &[r#"{"cmd":"get_metrics","peer":null}"#],
            fails: Some((std::io::ErrorKind::Other, "no such peer")),
            out: Some(""),
            err: "",
        },
        QueryCase {
            name: "metrics-err-json",
            args: &["metrics", "--json"],
            daemon: "errs",
            sent: &[r#"{"cmd":"get_metrics","peer":null}"#],
            fails: Some((std::io::ErrorKind::Other, "no such peer")),
            out: Some(""),
            err: "",
        },
        QueryCase {
            name: "metrics-not-ok",
            args: &["metrics"],
            daemon: "not_ok",
            sent: &[r#"{"cmd":"get_metrics","peer":null}"#],
            fails: Some((std::io::ErrorKind::Other, "daemon reported metrics error")),
            out: Some(""),
            err: "",
        },
        QueryCase {
            name: "metrics-odd",
            args: &["metrics"],
            daemon: "odd",
            sent: &[r#"{"cmd":"get_metrics","peer":null}"#],
            fails: Some((std::io::ErrorKind::Other, "unexpected response format from daemon")),
            out: Some(""),
            err: "",
        },
        QueryCase {
            name: "xdp-status",
            args: &["xdp"],
            daemon: "full",
            sent: &[r#"{"cmd":"get_xdp_status"}"#],
            fails: None,
            out: Some("\x1b[1;36meBPF XDP & Zero-Copy Packet Telemetry\x1b[0m\n\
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
             \x20 Multi-buffer Frames:     rx 0 tx 0\n"),
            err: "",
        },
        QueryCase {
            name: "xdp-status-bare",
            args: &["xdp", "status"],
            daemon: "bare",
            sent: &[r#"{"cmd":"get_xdp_status"}"#],
            fails: None,
            out: Some("\x1b[1;36meBPF XDP & Zero-Copy Packet Telemetry\x1b[0m\n\
             \x20 Interface:               none (unbound)\n\
             \x20 Configured Mode:         auto\n\
             \x20 Bound Mode:              generic\n\
             \x20 Attached BPF Mode:       skb (prog id: unknown)\n\
             \x20 Zero-Copy:               \x1b[33mnot in use (copy mode or fallback)\x1b[0m\n\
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
             \x20 Multi-buffer Frames:     rx 0 tx 0\n"),
            err: "",
        },
        QueryCase {
            name: "xdp-status-json",
            args: &["xdp", "--json"],
            daemon: "full",
            sent: &[r#"{"cmd":"get_xdp_status"}"#],
            fails: None,
            out: None,
            err: "",
        },
        QueryCase {
            name: "xdp-status-err",
            args: &["xdp"],
            daemon: "errs",
            sent: &[r#"{"cmd":"get_xdp_status"}"#],
            fails: Some((std::io::ErrorKind::Other, "no such peer")),
            out: Some(""),
            err: "",
        },
        QueryCase {
            name: "xdp-status-err-json",
            args: &["xdp", "--json"],
            daemon: "errs",
            sent: &[r#"{"cmd":"get_xdp_status"}"#],
            fails: Some((std::io::ErrorKind::Other, "no such peer")),
            out: None,
            err: "",
        },
        QueryCase {
            name: "xdp-status-not-ok",
            args: &["xdp"],
            daemon: "not_ok",
            sent: &[r#"{"cmd":"get_xdp_status"}"#],
            fails: Some((std::io::ErrorKind::Other, "daemon reported error querying XDP status")),
            out: Some(""),
            err: "",
        },
        QueryCase {
            name: "xdp-status-odd",
            args: &["xdp"],
            daemon: "odd",
            sent: &[r#"{"cmd":"get_xdp_status"}"#],
            fails: Some((std::io::ErrorKind::Other, "unexpected response format from daemon")),
            out: Some(""),
            err: "",
        },
        QueryCase {
            name: "xdp-set-mode",
            args: &["xdp", "set", "--mode", "generic"],
            daemon: "acks",
            sent: &[r#"{"cmd":"set_xdp_mode","mode":"generic"}"#],
            fails: None,
            out: Some("\x1b[1;32m✓\x1b[0m done it\n"),
            err: "",
        },
        QueryCase {
            name: "xdp-set-positional",
            args: &["xdp", "set", "native"],
            daemon: "acks",
            sent: &[r#"{"cmd":"set_xdp_mode","mode":"native"}"#],
            fails: None,
            out: Some("\x1b[1;32m✓\x1b[0m done it\n"),
            err: "",
        },
        QueryCase {
            name: "xdp-set-both",
            args: &["xdp", "set", "native", "-m", "offload"],
            daemon: "acks",
            sent: &[r#"{"cmd":"set_xdp_mode","mode":"offload"}"#],
            fails: None,
            out: Some("\x1b[1;32m✓\x1b[0m done it\n"),
            err: "",
        },
        QueryCase {
            name: "xdp-set-json",
            args: &["xdp", "set", "native", "--json"],
            daemon: "acks",
            sent: &[r#"{"cmd":"set_xdp_mode","mode":"native"}"#],
            fails: None,
            out: None,
            err: "",
        },
        QueryCase {
            name: "xdp-set-err",
            args: &["xdp", "set", "native"],
            daemon: "errs",
            sent: &[r#"{"cmd":"set_xdp_mode","mode":"native"}"#],
            fails: Some((std::io::ErrorKind::Other, "no such peer")),
            out: Some(""),
            err: "",
        },
        QueryCase {
            name: "xdp-set-err-json",
            args: &["xdp", "set", "native", "--json"],
            daemon: "errs",
            sent: &[r#"{"cmd":"set_xdp_mode","mode":"native"}"#],
            fails: Some((std::io::ErrorKind::Other, "no such peer")),
            out: None,
            err: "",
        },
        QueryCase {
            name: "xdp-set-odd",
            args: &["xdp", "set", "native"],
            daemon: "odd",
            sent: &[r#"{"cmd":"set_xdp_mode","mode":"native"}"#],
            fails: Some((std::io::ErrorKind::Other, "unexpected response format from daemon")),
            out: Some(""),
            err: "",
        },
        QueryCase {
            name: "xdp-set-missing",
            args: &["xdp", "set"],
            daemon: "acks",
            sent: &[],
            fails: Some((std::io::ErrorKind::InvalidInput, "xdp set requires --mode <auto|generic|native|offload> or positional mode")),
            out: Some(""),
            err: "",
        },
        QueryCase {
            name: "xdp-bogus",
            args: &["xdp", "bogus"],
            daemon: "acks",
            sent: &[],
            fails: Some((std::io::ErrorKind::InvalidInput, "unknown xdp action: bogus (valid: status, set)")),
            out: Some(""),
            err: "Unknown xdp action: bogus\n",
        },
        QueryCase {
            name: "crypto-status",
            args: &["crypto"],
            daemon: "full",
            sent: &[r#"{"cmd":"get_crypto_status","peer":null}"#],
            fails: None,
            out: Some("\x1b[1;4mPEER                 STATE         EPOCH   AGE      REKEY      TX COUNTER     REPLAY WINDOW     \x1b[0m\n\
             0123456789abcdef...  \x1b[32mEstablished\x1b[0m   4 (->5) 30s      \x1b[33min-flight\x1b[0m  99             10..20            \n\
             0123456789abcdef     \x1b[33mHandshaking\x1b[0m   1       --       \x1b[90midle\x1b[0m       --             --                \n\
             short                \x1b[90mClosed\x1b[0m        --      --       \x1b[90midle\x1b[0m       --             --                \n"),
            err: "",
        },
        QueryCase {
            name: "crypto-status-peer",
            args: &["crypto", "status", "fd00::2"],
            daemon: "bare",
            sent: &[r#"{"cmd":"get_crypto_status","peer":"fd00::2"}"#],
            fails: None,
            out: Some("No active crypto sessions found.\n"),
            err: "",
        },
        QueryCase {
            name: "crypto-status-json",
            args: &["crypto", "--json"],
            daemon: "full",
            sent: &[r#"{"cmd":"get_crypto_status","peer":null}"#],
            fails: None,
            out: None,
            err: "",
        },
        QueryCase {
            name: "crypto-status-err",
            args: &["crypto"],
            daemon: "errs",
            sent: &[r#"{"cmd":"get_crypto_status","peer":null}"#],
            fails: Some((std::io::ErrorKind::Other, "no such peer")),
            out: Some(""),
            err: "",
        },
        QueryCase {
            name: "crypto-status-err-json",
            args: &["crypto", "--json"],
            daemon: "errs",
            sent: &[r#"{"cmd":"get_crypto_status","peer":null}"#],
            fails: Some((std::io::ErrorKind::Other, "no such peer")),
            out: None,
            err: "",
        },
        QueryCase {
            name: "crypto-status-not-ok",
            args: &["crypto"],
            daemon: "not_ok",
            sent: &[r#"{"cmd":"get_crypto_status","peer":null}"#],
            fails: Some((std::io::ErrorKind::Other, "daemon reported error querying crypto status")),
            out: Some(""),
            err: "",
        },
        QueryCase {
            name: "crypto-status-odd",
            args: &["crypto"],
            daemon: "odd",
            sent: &[r#"{"cmd":"get_crypto_status","peer":null}"#],
            fails: Some((std::io::ErrorKind::Other, "unexpected response format from daemon")),
            out: Some(""),
            err: "",
        },
        QueryCase {
            name: "crypto-rekey",
            args: &["crypto", "rekey", "fd00::2"],
            daemon: "acks",
            sent: &[r#"{"cmd":"trigger_rekey","peer":"fd00::2"}"#],
            fails: None,
            out: Some("\x1b[1;32m✓\x1b[0m done it\n"),
            err: "",
        },
        QueryCase {
            name: "crypto-rekey-json",
            args: &["crypto", "rekey", "fd00::2", "--json"],
            daemon: "acks",
            sent: &[r#"{"cmd":"trigger_rekey","peer":"fd00::2"}"#],
            fails: None,
            out: None,
            err: "",
        },
        QueryCase {
            name: "crypto-rekey-err",
            args: &["crypto", "rekey", "fd00::2"],
            daemon: "errs",
            sent: &[r#"{"cmd":"trigger_rekey","peer":"fd00::2"}"#],
            fails: Some((std::io::ErrorKind::Other, "no such peer")),
            out: Some(""),
            err: "",
        },
        QueryCase {
            name: "crypto-rekey-err-json",
            args: &["crypto", "rekey", "fd00::2", "--json"],
            daemon: "errs",
            sent: &[r#"{"cmd":"trigger_rekey","peer":"fd00::2"}"#],
            fails: Some((std::io::ErrorKind::Other, "no such peer")),
            out: None,
            err: "",
        },
        QueryCase {
            name: "crypto-rekey-odd",
            args: &["crypto", "rekey", "fd00::2"],
            daemon: "odd",
            sent: &[r#"{"cmd":"trigger_rekey","peer":"fd00::2"}"#],
            fails: Some((std::io::ErrorKind::Other, "unexpected response format from daemon")),
            out: Some(""),
            err: "",
        },
        QueryCase {
            name: "crypto-rekey-missing",
            args: &["crypto", "rekey"],
            daemon: "acks",
            sent: &[],
            fails: Some((std::io::ErrorKind::InvalidInput, "crypto rekey requires a <PEER> argument")),
            out: Some(""),
            err: "",
        },
        QueryCase {
            name: "crypto-bogus",
            args: &["crypto", "bogus"],
            daemon: "acks",
            sent: &[],
            fails: Some((std::io::ErrorKind::InvalidInput, "unknown crypto action: bogus (valid: status, rekey)")),
            out: Some(""),
            err: "Unknown crypto action: bogus\n",
        },
        QueryCase {
            name: "reload",
            args: &["reload"],
            daemon: "full",
            sent: &[r#"{"cmd":"reload"}"#],
            fails: None,
            out: Some("reloaded 2 peers\n"),
            err: "",
        },
        QueryCase {
            name: "reload-path",
            args: &["reload", "/etc/yip/yip0.conf"],
            daemon: "full",
            sent: &[r#"{"cmd":"reload","path":"/etc/yip/yip0.conf"}"#],
            fails: None,
            out: Some("reloaded 2 peers\n"),
            err: "yipctl: reload CONFIG_FILE is deprecated: only root and the daemon's user may pass one, and a later version drops it. Edit the daemon's config file instead.\n",
        },
        QueryCase {
            name: "reload-json",
            args: &["reload", "--json"],
            daemon: "full",
            sent: &[r#"{"cmd":"reload"}"#],
            fails: None,
            out: None,
            err: "",
        },
        QueryCase {
            name: "reload-failed",
            args: &["reload"],
            daemon: "bare",
            sent: &[r#"{"cmd":"reload"}"#],
            fails: Some((std::io::ErrorKind::Other, "config file has an error")),
            out: Some(""),
            err: "",
        },
        QueryCase {
            name: "reload-err",
            args: &["reload"],
            daemon: "errs",
            sent: &[r#"{"cmd":"reload"}"#],
            fails: Some((std::io::ErrorKind::Other, "no such peer")),
            out: Some(""),
            err: "",
        },
        QueryCase {
            name: "reload-odd",
            args: &["reload"],
            daemon: "odd",
            sent: &[r#"{"cmd":"reload"}"#],
            fails: Some((std::io::ErrorKind::Other, "unexpected response: Routes { ok: true, routes: [] }")),
            out: Some(""),
            err: "",
        },
        QueryCase {
            name: "reload-silent",
            args: &["reload"],
            daemon: "silent",
            sent: &[r#"{"cmd":"reload"}"#],
            fails: Some((std::io::ErrorKind::Other, "empty response received from yipd daemon")),
            out: Some(""),
            err: "",
        },
        QueryCase {
            name: "config",
            args: &["config"],
            daemon: "full",
            sent: &[r#"{"cmd":"get_config"}"#],
            fails: None,
            out: Some("\x1b[1;32m●\x1b[0m \x1b[1mActive Daemon Configuration\x1b[0m\n\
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
             \x20   • k2 alias=- endpoint=- transport=-\n"),
            err: "",
        },
        QueryCase {
            name: "config-bare",
            args: &["config", "get"],
            daemon: "bare",
            sent: &[r#"{"cmd":"get_config"}"#],
            fails: None,
            out: Some("\x1b[1;32m●\x1b[0m \x1b[1mActive Daemon Configuration\x1b[0m\n\
             \x20 Device:     \x1b[1myip0\x1b[0m\n\
             \x20 Peers (0):\n"),
            err: "",
        },
        QueryCase {
            name: "config-json",
            args: &["config", "--json"],
            daemon: "full",
            sent: &[r#"{"cmd":"get_config"}"#],
            fails: None,
            out: None,
            err: "",
        },
        QueryCase {
            name: "config-err",
            args: &["config"],
            daemon: "errs",
            sent: &[r#"{"cmd":"get_config"}"#],
            fails: Some((std::io::ErrorKind::Other, "no such peer")),
            out: Some(""),
            err: "",
        },
        QueryCase {
            name: "config-not-ok",
            args: &["config"],
            daemon: "not_ok",
            sent: &[r#"{"cmd":"get_config"}"#],
            fails: Some((std::io::ErrorKind::Other, "failed to retrieve daemon config")),
            out: Some(""),
            err: "",
        },
        QueryCase {
            name: "config-odd",
            args: &["config"],
            daemon: "odd",
            sent: &[r#"{"cmd":"get_config"}"#],
            fails: Some((std::io::ErrorKind::Other, "unexpected response: Routes { ok: true, routes: [] }")),
            out: Some(""),
            err: "",
        },
        QueryCase {
            name: "bad-interval",
            args: &["top", "-i", "soon"],
            daemon: "acks",
            sent: &[],
            fails: Some((std::io::ErrorKind::InvalidInput, "invalid digit found in string")),
            out: Some(""),
            err: "",
        },
        QueryCase {
            name: "bad-interval-missing",
            args: &["top", "--interval"],
            daemon: "acks",
            sent: &[],
            fails: Some((std::io::ErrorKind::InvalidInput, "invalid digit found in string")),
            out: Some(""),
            err: "",
        },
        QueryCase {
            name: "bad-count",
            args: &["ping", "x", "-n", "-1"],
            daemon: "acks",
            sent: &[],
            fails: Some((std::io::ErrorKind::InvalidInput, "invalid count: invalid digit found in string")),
            out: Some(""),
            err: "",
        },
        QueryCase {
            name: "bad-timeout",
            args: &["ping", "x", "-W", "x"],
            daemon: "acks",
            sent: &[],
            fails: Some((std::io::ErrorKind::InvalidInput, "invalid timeout: invalid digit found in string")),
            out: Some(""),
            err: "",
        },
        QueryCase {
            name: "bad-bucket",
            args: &["daita", "set", "--buckets", "1,x"],
            daemon: "acks",
            sent: &[],
            fails: Some((std::io::ErrorKind::InvalidInput, "invalid bucket size 'x': invalid digit found in string")),
            out: Some(""),
            err: "",
        },
        QueryCase {
            name: "bad-cover",
            args: &["daita", "set", "--cover-interval", "x"],
            daemon: "acks",
            sent: &[],
            fails: Some((std::io::ErrorKind::InvalidInput, "invalid cover interval: invalid digit found in string")),
            out: Some(""),
            err: "",
        },
        QueryCase {
            name: "bad-burst",
            args: &["daita", "set", "--burst", "x"],
            daemon: "acks",
            sent: &[],
            fails: Some((std::io::ErrorKind::InvalidInput, "invalid burst count: invalid digit found in string")),
            out: Some(""),
            err: "",
        },
        QueryCase {
            name: "bad-jitter",
            args: &["daita", "set", "--jitter", "x"],
            daemon: "acks",
            sent: &[],
            fails: Some((std::io::ErrorKind::InvalidInput, "invalid jitter: invalid digit found in string")),
            out: Some(""),
            err: "",
        },
    ];

    /// The replies the binary's daemon gives in `tests/cli_queries_test.rs`,
    /// by command, with every optional part (`full`) or none (`bare`).
    fn fixture(kind: &str, cmd: &str) -> &'static str {
        match (kind, cmd) {
            ("full", "status") => {
                r#"{"ok":true,"version":"9.9.9","node_addr":"fd00::1","device":"yip0","public_key":"abcd","listen_port":51820,"network_id":"net-1","peers_count":3,"uptime_secs":3725,"ca_status":"Threshold CA","spsc_queue_drops":7,"mesh_ipv4":"100.64.0.1"}"#
            }
            ("bare", "status") => {
                r#"{"ok":true,"version":"9.9.9","node_addr":"fd00::1","device":"yip0","public_key":"","listen_port":0,"network_id":"","peers_count":0,"uptime_secs":5,"ca_status":null,"spsc_queue_drops":0}"#
            }
            ("full", "list_peers") => {
                r#"{"ok":true,"peers":[{"public_key":[1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1],"alias":"pal","endpoint":"192.0.2.1:51820","node_addr":"fd00::1","state":"established","last_activity_ms":5,"tx_bytes":2048,"rx_bytes":3145728,"tx_packets":10,"rx_packets":20,"fec_recovered":1,"transport":"udp","rtt_ms":12,"fec_ratio_pct":25,"cert_status":"CA valid","allowed_ips":["10.0.0.0/24","10.1.0.0/24"]},{"public_key":[2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2],"alias":"","endpoint":null,"node_addr":"fd00::2","state":"handshaking","last_activity_ms":5,"tx_bytes":4096,"rx_bytes":3145728,"tx_packets":10,"rx_packets":20,"fec_recovered":2,"transport":"udp","rtt_ms":null,"fec_ratio_pct":25,"cert_status":"CA valid"},{"public_key":[3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3],"endpoint":"192.0.2.3:51820","node_addr":"fd00::3","state":"idle","last_activity_ms":5,"tx_bytes":6144,"rx_bytes":3145728,"tx_packets":10,"rx_packets":20,"fec_recovered":3,"transport":"udp","rtt_ms":12,"fec_ratio_pct":25,"cert_status":"CA valid"}]}"#
            }
            ("bare", "list_peers") => r#"{"ok":true,"peers":[]}"#,
            ("full", "ping_peer") => {
                r#"{"ok":true,"target":"fd00::2","endpoint":"192.0.2.2:51820","sent":3,"received":2,"packet_loss_pct":33.3,"min_rtt_ms":1.25,"avg_rtt_ms":2.5,"max_rtt_ms":3.75,"stddev_rtt_ms":0.5,"samples":[1.25,3.75]}"#
            }
            ("bare", "ping_peer") => {
                r#"{"ok":true,"target":"fd00::2","endpoint":null,"sent":2,"received":0,"packet_loss_pct":100.0,"min_rtt_ms":null,"avg_rtt_ms":null,"max_rtt_ms":null,"stddev_rtt_ms":null,"samples":[]}"#
            }
            ("full", "trace_path") => {
                r#"{"ok":true,"target":"fd00::3","reachable":true,"hops":[{"hop_index":1,"node_id":"relay-a","endpoint":"192.0.2.9:51820","rtt_ms":4.5,"is_direct":false,"transport":"tls"},{"hop_index":2,"node_id":"fd00::3","endpoint":null,"rtt_ms":9.25,"is_direct":true,"transport":"udp"}],"total_rtt_ms":13.75}"#
            }
            ("bare", "trace_path") => {
                r#"{"ok":true,"target":"fd00::3","reachable":false,"hops":[],"total_rtt_ms":0.0}"#
            }
            ("full", "create_ticket") => {
                r#"{"ok":true,"ticket":{"v":1,"name":"Office Mesh","network_id":"aabbccddeeff0011","route_mode":"ExitNode","endpoint":"203.0.113.1:51820"},"uri":"yip://join?ticket=abc","qr_terminal":"QR-ART"}"#
            }
            ("bare", "create_ticket") => {
                r#"{"ok":true,"ticket":{"v":1,"name":"Office Mesh","network_id":"aabbccddeeff0011","route_mode":"ExitNode"},"uri":"yip://join?ticket=abc","qr_terminal":""}"#
            }
            ("full", "get_daita_status") => {
                r#"{"ok":true,"preset":"balanced","buckets":[256,512,1420],"cover_interval_ms":250,"cover_burst_max":4,"jitter_max_ms":2,"authentic_bytes_tx":5242880,"padding_bytes_tx":300,"decoy_packets_tx":9,"decoy_bytes_tx":4096,"padding_ratio_pct":12.25}"#
            }
            ("bare", "get_daita_status") => {
                r#"{"ok":true,"preset":"off","buckets":[],"cover_interval_ms":null,"cover_burst_max":0,"jitter_max_ms":0,"authentic_bytes_tx":0,"padding_bytes_tx":0,"decoy_packets_tx":0,"decoy_bytes_tx":0,"padding_ratio_pct":0.0}"#
            }
            ("full", "get_routes") => {
                r#"{"ok":true,"routes":[{"prefix":"fd00::2/128","next_hop":"fd00::2","peer_name":"pal","direct":true,"mtu":1400,"margin":80,"metric":1},{"prefix":"10.9.0.0/16","next_hop":"fd00::3","peer_name":"far","direct":false,"relayed":true,"mtu":1280,"margin":120,"metric":5}]}"#
            }
            ("bare", "get_routes") => r#"{"ok":true,"routes":[]}"#,
            ("full", "get_topology") => {
                r#"{"ok":true,"topology":{"nodes":[{"id":"a","label":"me","ip":"fd00::1","is_self":true,"is_relay":true,"rtt_ms":0.0,"kem_algo":"mlkem768","rx_bytes":0,"tx_bytes":0},{"id":"b","label":"relay","ip":"fd00::2","is_self":false,"is_relay":true,"rtt_ms":4.25,"kem_algo":"mlkem1024","rx_bytes":1,"tx_bytes":2},{"id":"c","label":"pal","ip":"fd00::3","is_self":false,"is_relay":false,"rtt_ms":30.5,"kem_algo":"none","rx_bytes":1,"tx_bytes":2}],"links":[{"source":"a","target":"b","direct":true,"rtt_ms":4.25,"metric":1,"latency_category":"Optimal"},{"source":"b","target":"c","direct":false,"relayed":true,"rtt_ms":26.25,"metric":3,"latency_category":"Normal"},{"source":"a","target":"c","direct":false,"relayed":true,"rtt_ms":300.0,"metric":9,"latency_category":"Elevated"}],"total_peers":2,"direct_peers":1,"relay_peers":1,"avg_rtt_ms":17.375}}"#
            }
            ("bare", "get_topology") => {
                r#"{"ok":true,"topology":{"nodes":[{"id":"","label":"me","ip":"fd00::1","is_self":true,"is_relay":false,"rtt_ms":0.0,"kem_algo":"","rx_bytes":0,"tx_bytes":0}],"links":[],"total_peers":0,"direct_peers":0,"relay_peers":0,"avg_rtt_ms":0.0}}"#
            }
            ("full", "get_split_tunnel") => {
                r#"{"ok":true,"enabled":true,"mode":"include","cidrs":["10.0.0.0/8","192.168.0.0/16"],"domains":["example.org"],"apps":["firefox","curl"],"blocked_packets":11,"blocked_bytes":2048,"overlay_packets":22,"overlay_bytes":3145728}"#
            }
            ("bare", "get_split_tunnel") => {
                r#"{"ok":true,"enabled":false,"mode":"exclude","cidrs":[],"domains":[],"apps":[],"blocked_packets":0,"blocked_bytes":0,"overlay_packets":0,"overlay_bytes":0}"#
            }
            ("full", "get_metrics") => {
                r#"{"ok":true,"metrics":{"uptime_seconds":61,"traffic":{"tx_bytes":1,"rx_bytes":2,"tx_packets":3,"rx_packets":4,"dropped_packets":5},"fec":{"symbols_tx":6,"recovered_symbols":7,"unrecoverable_bursts":8,"recovery_rate_ratio":0.5},"daita":{"padding_bytes":9,"decoy_packets":10,"decoy_bytes":11,"padding_ratio":0.25},"crypto":{"handshakes":12,"handshake_failures":13,"rekeys":14,"current_epoch":15},"split_tunnel":{"blocked_packets":16,"blocked_bytes":17,"overlay_packets":18,"overlay_bytes":19},"peers":{"active":1,"total":2,"list":[]}},"prometheus":"yip_up 1\nyip_peers 2\n"}"#
            }
            ("bare", "get_metrics") => {
                r#"{"ok":true,"metrics":{"uptime_seconds":61,"traffic":{"tx_bytes":1,"rx_bytes":2,"tx_packets":3,"rx_packets":4,"dropped_packets":5},"fec":{"symbols_tx":6,"recovered_symbols":7,"unrecoverable_bursts":8,"recovery_rate_ratio":0.5},"daita":{"padding_bytes":9,"decoy_packets":10,"decoy_bytes":11,"padding_ratio":0.25},"crypto":{"handshakes":12,"handshake_failures":13,"rekeys":14,"current_epoch":15},"split_tunnel":{"blocked_packets":16,"blocked_bytes":17,"overlay_packets":18,"overlay_bytes":19},"peers":{"active":1,"total":2,"list":[]}},"prometheus":"yip_up 1"}"#
            }
            ("full", "get_crypto_status") => {
                r#"{"ok":true,"sessions":[{"peer":"0123456789abcdef0123","node_addr":"fd00::2","endpoint":null,"session_state":"Established","cipher_suite":"chacha","current_epoch":4,"current_epoch_age_secs":30,"next_epoch":5,"previous_epoch":null,"rekey_in_flight":true,"send_counter":99,"replay_floor":10,"replay_latest":20,"last_accepted_init_tai64n":null},{"peer":"0123456789abcdef","node_addr":"","endpoint":null,"session_state":"Handshaking","cipher_suite":"","current_epoch":1,"current_epoch_age_secs":null,"next_epoch":null,"previous_epoch":null,"rekey_in_flight":false,"send_counter":null,"replay_floor":3,"replay_latest":null,"last_accepted_init_tai64n":null},{"peer":"short","node_addr":"","endpoint":null,"session_state":"Closed","cipher_suite":"","current_epoch":null,"current_epoch_age_secs":null,"next_epoch":null,"previous_epoch":null,"rekey_in_flight":false,"send_counter":null,"replay_floor":null,"replay_latest":null,"last_accepted_init_tai64n":null}]}"#
            }
            ("bare", "get_crypto_status") => r#"{"ok":true,"sessions":[]}"#,
            ("full", "get_xdp_status") => {
                r#"{"ok":true,"interface":"eth0","mode":"native","bound_mode":"native","attached_mode":"drv","zero_copy_supported":true,"prog_id":42,"queues_count":4,"hardware_offload_queues":[0,2],"umem_slabs":2,"umem_chunk_size":2048,"umem_total_chunks":400,"umem_free_chunks":300,"fill_ring_drops":1,"rx_ring_drops":2,"tx_ring_drops":3,"completion_ring_drops":4,"rx_packets":5,"tx_packets":6,"rx_bytes":7,"tx_bytes":8}"#
            }
            ("bare", "get_xdp_status") => {
                r#"{"ok":true,"interface":null,"mode":"auto","bound_mode":"generic","attached_mode":"skb","zero_copy_supported":false,"prog_id":null,"queues_count":1,"hardware_offload_queues":[],"umem_slabs":0,"umem_chunk_size":0,"umem_total_chunks":0,"umem_free_chunks":null,"fill_ring_drops":0,"rx_ring_drops":0,"tx_ring_drops":0,"completion_ring_drops":0,"rx_packets":0,"tx_packets":0,"rx_bytes":0,"tx_bytes":0}"#
            }
            ("full", "get_config") => {
                r#"{"ok":true,"config":{"device":"yip0","listen":"0.0.0.0:51820","public_key":"abcd","rendezvous":"rdv.example:443","network_id":"net-1","peers":[{"public_key":"k1","endpoint":"192.0.2.1:51820","alias":"pal","transport":"tls"},{"public_key":"k2"}],"fec":{"preset":"hostile","redundancy_pct":30},"daita":{"preset":"max","buckets":[256,512],"cover_burst_max":3,"jitter_max_ms":2},"split_tunnel":{"enabled":true,"mode":"exclude","cidrs":[],"domains":[],"apps":[]}}}"#
            }
            ("bare", "get_config") => r#"{"ok":true,"config":{"device":"yip0","peers":[]}}"#,
            ("full", "reload") => r#"{"ok":true,"message":"reloaded 2 peers","reloaded":true}"#,
            ("bare", "reload") => {
                r#"{"ok":false,"message":"config file has an error","reloaded":false}"#
            }
            _ => ACK,
        }
    }

    const ODD: &str = r#"{"ok":true,"routes":[]}"#;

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

    const TOP_ODD: &str = "\x1b[?25l\x1b[2J\x1b[HWaiting for daemon telemetry...\n";

    #[test]
    fn client_subcommand_dns_dispatch_and_validation() {
        let mut pause = |_| false;

        // 1. `dns status` sends ControlCmd::DnsStatus and renders human output.
        let mut seen_cmds = Vec::new();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let mut query = |_sock: &std::path::Path, cmd: control::ControlCmd| {
            seen_cmds.push(cmd);
            Ok(control::ControlResponse::DnsStatus {
                ok: true,
                enabled: true,
                listen_addr: Some("[fd12::1]:53".into()),
                os_backend: "resolv-conf".into(),
                mesh_domain: "yip.internal".into(),
                fallback_upstreams: vec!["1.1.1.1:53".into()],
                split_rules: vec![control::SplitDnsRuleInfo {
                    domain: "corp.example".into(),
                    upstreams: vec!["10.0.0.53:53".into()],
                    origin: "local".into(),
                }],
            })
        };
        client_subcommand(
            "dns",
            ["status".to_owned()].into_iter(),
            &mut query,
            &mut out,
            &mut err,
            &mut pause,
        )
        .unwrap();
        assert_eq!(seen_cmds, vec![control::ControlCmd::DnsStatus]);
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("resolv-conf"), "{text}");
        assert!(text.contains("corp.example"), "{text}");
        assert!(text.contains("local"), "{text}");

        // 2. `dns lookup alpha --json` sends ControlCmd::DnsLookup and outputs JSON.
        let mut seen_cmds = Vec::new();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let mut query = |_sock: &std::path::Path, cmd: control::ControlCmd| {
            seen_cmds.push(cmd);
            Ok(control::ControlResponse::DnsLookup {
                ok: true,
                query: "alpha".into(),
                found: true,
                canonical_name: Some("alpha".into()),
                fqdn: Some("alpha.yip.internal".into()),
                ipv6: Some("fd12::1".into()),
                ipv4: Some("10.99.0.1".into()),
                source: Some("ca_pinned".into()),
            })
        };
        client_subcommand(
            "dns",
            ["lookup".to_owned(), "alpha".to_owned(), "--json".to_owned()].into_iter(),
            &mut query,
            &mut out,
            &mut err,
            &mut pause,
        )
        .unwrap();
        assert_eq!(
            seen_cmds,
            vec![control::ControlCmd::DnsLookup {
                name: "alpha".into()
            }]
        );
        let json_out = String::from_utf8(out).unwrap();
        assert!(
            json_out.contains("\"fqdn\": \"alpha.yip.internal\""),
            "{json_out}"
        );

        // 3. `dns lookup` without `<name>` returns InvalidInput without querying.
        let mut queried = false;
        let mut out = Vec::new();
        let mut err = Vec::new();
        let mut query = |_sock: &std::path::Path, _cmd: control::ControlCmd| {
            queried = true;
            Ok(control::ControlResponse::Ack {
                ok: true,
                message: String::new(),
            })
        };
        let res = client_subcommand(
            "dns",
            ["lookup".to_owned()].into_iter(),
            &mut query,
            &mut out,
            &mut err,
            &mut pause,
        );
        assert!(res.is_err());
        assert_eq!(res.unwrap_err().kind(), std::io::ErrorKind::InvalidInput);
        assert!(!queried);
    }

    #[test]
    fn client_subcommand_mdns_dispatch_and_validation() {
        let mut pause = |_| false;

        // 1. `mdns status` sends ControlCmd::MdnsStatus and renders human output.
        let mut seen_cmds = Vec::new();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let mut query = |_sock: &std::path::Path, cmd: control::ControlCmd| {
            seen_cmds.push(cmd);
            Ok(control::ControlResponse::MdnsStatus {
                ok: true,
                enabled: true,
                services: vec!["_ssh._tcp".into()],
                interfaces: vec!["eth0".into()],
                reflected_services: vec![control::MdnsServiceInfo {
                    service_type: "_ssh._tcp".into(),
                    instance: "host-b._ssh._tcp.local".into(),
                    host: "desktop-2.local".into(),
                    port: Some(22),
                    peer_node_id: "bb".repeat(16),
                }],
            })
        };
        client_subcommand(
            "mdns",
            ["status".to_owned()].into_iter(),
            &mut query,
            &mut out,
            &mut err,
            &mut pause,
        )
        .unwrap();
        assert_eq!(seen_cmds, vec![control::ControlCmd::MdnsStatus]);
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("mDNS Status:"), "{text}");
        assert!(text.contains("_ssh._tcp"), "{text}");
        assert!(text.contains("eth0"), "{text}");
        assert!(text.contains("desktop-2.local:22"), "{text}");

        // 2. `mdns status --json` outputs JSON.
        let mut out = Vec::new();
        let mut err = Vec::new();
        let mut query = |_sock: &std::path::Path, _cmd: control::ControlCmd| {
            Ok(control::ControlResponse::MdnsStatus {
                ok: true,
                enabled: true,
                services: vec!["_ssh._tcp".into()],
                interfaces: vec!["eth0".into()],
                reflected_services: Vec::new(),
            })
        };
        client_subcommand(
            "mdns",
            ["status".to_owned(), "--json".to_owned()].into_iter(),
            &mut query,
            &mut out,
            &mut err,
            &mut pause,
        )
        .unwrap();
        let json_out = String::from_utf8(out).unwrap();
        assert!(json_out.contains("\"_ssh._tcp\""), "{json_out}");

        // 3. Missing subcommand (`mdns`) returns InvalidInput without querying.
        let mut queried = false;
        let mut out = Vec::new();
        let mut err = Vec::new();
        let mut query = |_sock: &std::path::Path, _cmd: control::ControlCmd| {
            queried = true;
            Ok(control::ControlResponse::Ack {
                ok: true,
                message: String::new(),
            })
        };
        let res = client_subcommand(
            "mdns",
            std::iter::empty(),
            &mut query,
            &mut out,
            &mut err,
            &mut pause,
        );
        assert!(res.is_err());
        assert_eq!(res.unwrap_err().kind(), std::io::ErrorKind::InvalidInput);
        assert!(!queried);

        // 4. Unknown subcommand (`mdns bogus`) returns InvalidInput without querying.
        let mut queried = false;
        let mut out = Vec::new();
        let mut err = Vec::new();
        let mut query = |_sock: &std::path::Path, _cmd: control::ControlCmd| {
            queried = true;
            Ok(control::ControlResponse::Ack {
                ok: true,
                message: String::new(),
            })
        };
        let res = client_subcommand(
            "mdns",
            ["bogus".to_owned()].into_iter(),
            &mut query,
            &mut out,
            &mut err,
            &mut pause,
        );
        assert!(res.is_err());
        assert_eq!(res.unwrap_err().kind(), std::io::ErrorKind::InvalidInput);
        assert!(!queried);
        assert!(String::from_utf8(err)
            .unwrap()
            .contains("Unknown mdns action: bogus"));
    }
}
