//! The yip rendezvous + blind relay server. Binds one UDP socket, drives the
//! pure `RendezvousServer` state machine, and sweeps expired registrations on a
//! read-timeout cadence. No TUN, no tunnel keys, no unsafe.
#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod conn;
mod conn_tunnel;
mod ctrl_pull_loop;
mod reality;
mod reality_cert;
mod reality_io;
mod reality_replay;
mod tls_front;

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::Mutex;

use tls_front::RealityCfg;
use yip_membership::RootSet;
#[cfg(test)]
use yip_rendezvous::decode;
use yip_rendezvous::roots_dir::{self, RootsDir};
use yip_rendezvous::{encode, Limits, Message, NatCaps, RendezvousServer};

const SWEEP_INTERVAL: Duration = Duration::from_secs(5);
/// How often `--roots-dir` is rescanned for added, changed or removed networks.
const ROOTS_RESCAN_INTERVAL: Duration = Duration::from_secs(10);

/// Recover the inbound rendezvous `Message` from a received datagram.
/// Obf on (`obf_key = Some`): deobfuscate the envelope, require the dedicated
/// `yip_obf::RDV_TYPE`, then decode — a wrong key / wrong ptype / garbage
/// datagram ⇒ `None` (fail-closed, no panic). Obf off: decode the plain bytes,
/// byte-identical to the pre-Task-4 path.
#[cfg(test)]
fn decode_inbound(obf_key: Option<&[u8; 16]>, dg: &[u8]) -> Option<Message> {
    match obf_key {
        Some(key) => yip_obf::deobfuscate(key, dg).and_then(|(pt, body)| {
            if pt == yip_obf::RDV_TYPE {
                decode(&body)
            } else {
                None
            }
        }),
        None => decode(dg),
    }
}

/// Serialize a reply for the wire. Obf on: wrap the encoded `Message` in an
/// `obf_key`-keyed envelope under `yip_obf::RDV_TYPE` with random-length zero
/// padding. Obf off: the plain encoding, byte-identical to before Task 4.
fn wrap_reply(obf_key: Option<&[u8; 16]>, reply: &Message) -> Vec<u8> {
    let mut out = Vec::new();
    encode(reply, &mut out);
    // A NAT probe answer stays no larger than the probe (a fixed
    // `REFLECT_LEN` body): no amplification toward a spoofed source.
    let pad_max = if matches!(reply, Message::Reflected { .. }) {
        yip_rendezvous::REFLECT_LEN.saturating_sub(out.len())
    } else {
        OBF_PAD_MAX
    };
    match obf_key {
        #[expect(
            clippy::expect_used,
            reason = "rendezvous reply body is a small fixed-shape Message, always fits u16"
        )]
        Some(key) => yip_obf::obfuscate(key, yip_obf::RDV_TYPE, &out, random_pad(pad_max))
            .expect("rendezvous reply body is a small fixed-shape Message, always fits u16"),
        None => out,
    }
}

/// Largest length-prefixed TLS-front frame (a Register during classification,
/// or any framed message once upgraded onto the relay tunnel) that will ever
/// be accepted. Shared by `conn`'s classifier and `conn_tunnel::drain_frames`
/// so the two paths' caps can never desync (M8).
pub(crate) const TLS_FRAME_CAP: usize = yip_rendezvous::MAX_MESSAGE;

/// Frame a rendezvous Message for the TLS byte-stream: `[u16 BE len][obf env]`.
pub(crate) fn frame_obf(obf_key: &[u8; 16], msg: &Message) -> Vec<u8> {
    let mut plain = Vec::new();
    encode(msg, &mut plain);
    #[expect(
        clippy::expect_used,
        reason = "rendezvous message body is a small fixed-shape Message, always fits u16"
    )]
    let env = yip_obf::obfuscate(obf_key, yip_obf::RDV_TYPE, &plain, random_pad(OBF_PAD_MAX))
        .expect("rendezvous message body is a small fixed-shape Message, always fits u16");
    let mut out = Vec::with_capacity(2 + env.len());
    let len = u16::try_from(env.len()).unwrap_or(u16::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&env);
    out
}

/// Maximum random padding (bytes) added to an obfuscated rendezvous-message
/// envelope. Rendezvous messages are small control/relay datagrams, so a
/// modest cap (mirrors `yipd`'s `OBF_DATA_PAD_MAX`) is enough to break any
/// fixed-size fingerprint without materially inflating the wire size.
const OBF_PAD_MAX: usize = 64;

/// A uniformly-random padding length in `0..=max`, drawn from the OS RNG.
/// `max == 0` ⇒ `0` (no `getrandom` call). No numeric `as` casts.
fn random_pad(max: usize) -> usize {
    if max == 0 {
        return 0;
    }
    let mut b = [0u8; 8];
    #[expect(clippy::expect_used, reason = "OS CSPRNG failure is unrecoverable")]
    getrandom::fill(&mut b).expect("OS RNG");
    let v = u64::from_le_bytes(b);
    let span = u64::try_from(max).unwrap_or(u64::MAX).saturating_add(1);
    usize::try_from(v % span).unwrap_or(0)
}

/// Decode a 64-char hex string into 32 bytes (`--obf-psk <hex64>`). Kept
/// local to this binary rather than shared with `yipd::config::hex_to_32`
/// since the two live in separate crates; feeds `yip_obf::derive_key` for
/// wrap/unwrap of the rendezvous-message layer (Task 4).
fn hex_to_32(hex: &str) -> Result<[u8; 32], String> {
    if hex.len() != 64 {
        return Err(format!("expected 64 hex chars, got {}", hex.len()));
    }
    let mut out = [0u8; 32];
    for (i, chunk) in hex.as_bytes().chunks(2).enumerate() {
        let hi = hex_nibble(chunk[0])?;
        let lo = hex_nibble(chunk[1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

/// Decode a 16-char hex string into 8 bytes (`--reality-short-id <hex16>`).
/// Mirrors `hex_to_32` at a shorter width (REALITY short IDs are 8 bytes).
fn hex_to_8(hex: &str) -> Result<[u8; 8], String> {
    if hex.len() != 16 {
        return Err(format!("expected 16 hex chars, got {}", hex.len()));
    }
    let mut out = [0u8; 8];
    for (i, chunk) in hex.as_bytes().chunks(2).enumerate() {
        let hi = hex_nibble(chunk[0])?;
        let lo = hex_nibble(chunk[1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(format!("invalid hex digit: {}", b as char)),
    }
}

/// Decode a 32-char hex string into 16 bytes (`--network-id <hex32>`).
/// Mirrors `yipd::config::hex_to_16` — kept local to this binary for the same
/// reason as `hex_to_32`/`hex_to_8` above (separate crates).
fn hex_to_16(hex: &str) -> Result<[u8; 16], String> {
    if hex.len() != 32 {
        return Err(format!("expected 32 hex chars, got {}", hex.len()));
    }
    let mut out = [0u8; 16];
    for (i, chunk) in hex.as_bytes().chunks(2).enumerate() {
        let hi = hex_nibble(chunk[0])?;
        let lo = hex_nibble(chunk[1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

/// Decode an arbitrary-length hex string into bytes — the `--roots <path>`
/// file contents (a `RootSet::encode` blob is variable-length, unlike the
/// fixed-size 32/16/8-byte keys the other `hex_to_*` helpers handle). Mirrors
/// `yipd::config::hex_decode_vec`.
fn hex_decode_vec(hex: &str) -> Result<Vec<u8>, String> {
    if !hex.len().is_multiple_of(2) {
        return Err("odd-length hex string".to_string());
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    for chunk in hex.as_bytes().chunks(2) {
        let hi = hex_nibble(chunk[0])?;
        let lo = hex_nibble(chunk[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

/// Build the mesh-mode roots config (CA pubkeys + network id) from the raw
/// `--roots` file contents (hex-encoded `RootSet::encode`, one line — same
/// artifact `yipd` loads, see `bin/yipd/src/config.rs::load_roots_file`) and
/// the raw `--network-id` hex string.
///
/// Pure (no I/O) so it is unit-testable directly: decodes the root set,
/// derives the CA pubkeys from its own entries
/// (`roots.roots.iter().map(|(pk, _)| *pk)`), verifies the root set is
/// self-consistent (`RootSet::verify_rootset`, signed by one of its own CA
/// keys — mirrors `yipd`'s config-load verification), and parses the network
/// id. Any failure returns a `String` describing what's wrong; callers must
/// fail loudly (exit), never fall back to rootless.
fn roots_cfg_from(
    roots_hex: &str,
    network_id_hex: &str,
) -> Result<(Vec<[u8; 32]>, [u8; 16]), String> {
    let bytes = hex_decode_vec(roots_hex.trim())?;
    let roots = RootSet::decode(&bytes).ok_or_else(|| "failed to decode root set".to_string())?;
    let ca_pubkeys: Vec<[u8; 32]> = roots.roots.iter().map(|(pk, _)| *pk).collect();
    if !roots.verify_rootset(&ca_pubkeys) {
        return Err(
            "root set signature does not verify against its own CA pubkeys (self-consistency \
             check failed)"
                .to_string(),
        );
    }
    let network_id = hex_to_16(network_id_hex).map_err(|e| format!("invalid --network-id: {e}"))?;
    Ok((ca_pubkeys, network_id))
}

/// If `port` is a canonical VPN/tunnel default port that DPI port-matches,
/// return the protocol it makes the relay look like; `None` for a plausible
/// port. Mirrors `yipd::config::fingerprinted_vpn_port` — kept local to this
/// binary rather than shared with `yipd` since the two live in separate
/// crates (same rationale as `hex_to_32` above). Used to warn (not reject) at
/// startup — anti-DPI R8 (#45).
fn fingerprinted_vpn_port(port: u16) -> Option<&'static str> {
    match port {
        51820 => Some("WireGuard"),
        1194 => Some("OpenVPN"),
        500 | 4500 => Some("IPsec/IKE"),
        1701 => Some("L2TP"),
        1723 => Some("PPTP"),
        655 => Some("tinc"),
        _ => None,
    }
}

/// The anti-DPI startup warning for a fingerprinted VPN listen `port`, or `None`
/// for a plausible port. Kept a pure function (rather than inlining the
/// `format!` in `main`) so the message construction is unit-testable; `main`
/// only prints what this returns.
fn vpn_port_warning(port: u16) -> Option<String> {
    fingerprinted_vpn_port(port).map(|proto| {
        format!(
            "yip-rendezvous: listen port {port} is {proto}'s default; DPI classifies the relay's \
             UDP traffic as {proto} by port — prefer a neutral/plausible port (anti-DPI R8)"
        )
    })
}

fn usage_exit() -> ! {
    eprintln!(
        "usage: yip-rendezvous [--listen-udp] <listen-addr> [--obf-psk <hex64>] \
         [--listen-tcp <addr> [--tls-cert <path> --tls-key <path>] [--decoy <addr>] \
         [--reality-dest <host:port> --reality-private-key <hex64> \
         [--reality-short-id <hex16>]... [--reality-server-name <name>]... \
         [--reality-cert-refresh-secs <secs>] [--reality-cert-max-stale-secs <secs>] \
         [--reality-replay-max-bucket <n>] [--reality-max-inflight <n>]]] \
         [--roots <path> --network-id <hex32>] [--nat-alt-port <port>] [--nat-alt-ip <ip>]\n\
         (--reality-dest supersedes --decoy when both are set; --tls-cert/--tls-key are \
         optional when --reality-dest is set — REALITY forges its own per-SNI cert; \
         --roots/--network-id are both-or-neither and switch the server into mesh mode, \
         requiring every registration to carry a verified signed record)\n\
         e.g. 0.0.0.0:51821"
    );
    std::process::exit(2);
}

#[tokio::main(flavor = "multi_thread")]
async fn main() -> std::io::Result<()> {
    let mut args = std::env::args();
    let _prog = args.next();

    let mut listen: Option<String> = None;
    // Network-wide anti-DPI obfuscation shared secret. Fed to
    // `yip_obf::derive_key`; when set, every inbound datagram is deobfuscated
    // (expecting `yip_obf::RDV_TYPE`) before `Message::decode`, and every
    // reply is obfuscated before `send_to`.
    let mut obf_psk: Option<[u8; 32]> = None;
    // TCP/TLS Trojan front (3c.3), all opt-in via `--listen-tcp`.
    let mut listen_tcp: Option<String> = None;
    let mut tls_cert: Option<String> = None;
    let mut tls_key: Option<String> = None;
    let mut decoy: Option<String> = None;
    // REALITY anti-probe front (REALITY.1 Task 4), all opt-in via
    // --reality-dest.
    let mut reality_dest: Option<String> = None;
    let mut reality_priv_key: Option<[u8; 32]> = None;
    let mut reality_short_ids: Vec<[u8; 8]> = Vec::new();
    let mut reality_server_names: Vec<String> = Vec::new();
    // REALITY.3 cert-cache / replay-guard tuning (Task 8), all optional with
    // spec-default values.
    let mut reality_cert_refresh_secs: u64 = 3600;
    let mut reality_cert_max_stale_secs: u64 = 21600;
    let mut reality_replay_max_bucket: usize = 16384;
    let mut reality_max_inflight: usize = 1024;
    // Mesh mode (rdv.37 Task 3), both opt-in and both-or-neither: a signed
    // `RootSet` file (`--roots`) plus the mesh network id (`--network-id`)
    // switch the server from legacy rootless registration to
    // `RendezvousServer::new_with_roots`, which requires every registration
    // to carry a verified `RegisterSigned` record.
    let mut roots_path: Option<String> = None;
    let mut network_id_hex: Option<String> = None;
    // Multi-network mode (#382): a directory of `<network-id-hex32>.roots`
    // files, rescanned while running. Exclusive with --roots/--network-id.
    let mut roots_dir_path: Option<String> = None;
    // Capacity limits (#385); each refuses only NEW registrations/networks.
    let mut limits = Limits::default();
    let mut relay_rate_limit = yip_rendezvous::server::MAX_MSGS_PER_WINDOW;
    let mut allow_unsigned = false;
    // Controller-pulled roots (#386): all four of --ctrl-url, --relay-id,
    // --relay-token-file and --ctrl-pubkey, with --roots-dir.
    let mut pull_flags = ctrl_pull_loop::PullFlags::default();
    let mut unpin_id: Option<String> = None;
    // NAT classification (#568): a second UDP port and a second local IP
    // that `Reflect` probes are answered from.
    let mut nat_alt_port: Option<u16> = None;
    let mut nat_alt_ip: Option<IpAddr> = None;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--help" | "-h" => {
                println!(
                    "usage: yip-rendezvous [--listen-udp] <listen-addr> [--obf-psk <hex64>] \
                     [--listen-tcp <addr> [--tls-cert <path> --tls-key <path>] [--decoy <addr>] \
                     [--reality-dest <host:port> --reality-private-key <hex64> \
                     [--reality-short-id <hex16>]... [--reality-server-name <name>]... \
                     [--reality-cert-refresh-secs <secs>] [--reality-cert-max-stale-secs <secs>] \
                     [--reality-replay-max-bucket <n>] [--reality-max-inflight <n>]]] \
                     [--roots <path> --network-id <hex32> | --roots-dir <dir> [--allow-unsigned] \
                     | --allow-unsigned] [--max-registrations <n>] [--max-peers-per-network <n>] \
                     [--max-unsigned <n>] [--max-networks <n>] [--relay-rate-limit <n>] \
                     [--ctrl-url <http(s)://host:port> --relay-id <id> --relay-token-file <path> \
                     --ctrl-pubkey <hex64> [--ctrl-ca-file <pem>]] | --roots-dir <dir> \
                     --unpin <network-id> [--nat-alt-port <port>] [--nat-alt-ip <ip>]\n\
                     (--reality-dest supersedes --decoy when both are set; --tls-cert/--tls-key are \
                     optional when --reality-dest is set — REALITY forges its own per-SNI cert; \
                     --roots/--network-id are both-or-neither and switch the server into mesh mode, \
                     requiring every registration to carry a verified signed record; --roots-dir \
                     serves many networks from <dir>/<network-id-hex32>.roots files (same format as \
                     --roots), rescanned every 10 s, and keeps networks apart; with --allow-unsigned \
                     it also accepts unsigned registrations, which never see mesh members; the --max-* \
                     limits (defaults 65536 / 8192 / 65536 / 100000) only ever refuse new node ids or \
                     networks; --relay-rate-limit <n> (default 64) sets the per-source relayed-data \
                     (RelaySend) datagrams/sec cap for registered sources without loosening \
                     lookup/registration or unregistered limits; without them, \
                     UDP registrations are refused unless --allow-unsigned accepts unsigned ones, \
                     in which anyone can claim any node id; --ctrl-url, --relay-id, \
                     --relay-token-file (mode 600) and --ctrl-pubkey come together with --roots-dir \
                     and keep it in step with yip-ctrl's signed manifests; --unpin drops a \
                     network's root set pin in --roots-dir and exits; --nat-alt-port and \
                     --nat-alt-ip give the second port and the second local IP address NAT \
                     classification probes are answered from: --nat-alt-ip needs a wildcard \
                     <listen-addr>)\n\
                     e.g. 0.0.0.0:51821"
                );
                return Ok(());
            }
            "--version" | "-V" => {
                println!("yip-rendezvous {}", env!("CARGO_PKG_VERSION"));
                return Ok(());
            }
            "--listen-udp" => {
                let Some(v) = args.next() else {
                    eprintln!("--listen-udp requires an address argument");
                    std::process::exit(2);
                };
                listen = Some(v);
            }
            "--obf-psk" => {
                let Some(hex) = args.next() else {
                    eprintln!("--obf-psk requires a 64-char hex argument");
                    std::process::exit(2);
                };
                match hex_to_32(&hex) {
                    Ok(psk) => obf_psk = Some(psk),
                    Err(e) => {
                        eprintln!("invalid --obf-psk: {e}");
                        std::process::exit(2);
                    }
                }
            }
            "--nat-alt-port" => match args.next().map(|v| v.parse::<u16>()) {
                Some(Ok(p)) if p != 0 => nat_alt_port = Some(p),
                _ => {
                    eprintln!("--nat-alt-port requires a port (1-65535)");
                    std::process::exit(2);
                }
            },
            "--nat-alt-ip" => match args.next().map(|v| v.parse::<IpAddr>()) {
                Some(Ok(ip)) if !ip.is_unspecified() => nat_alt_ip = Some(ip),
                _ => {
                    eprintln!("--nat-alt-ip requires an IP address (not a wildcard)");
                    std::process::exit(2);
                }
            },
            "--listen-tcp" => {
                let Some(v) = args.next() else {
                    eprintln!("--listen-tcp requires an address argument");
                    std::process::exit(2);
                };
                listen_tcp = Some(v);
            }
            "--tls-cert" => {
                let Some(v) = args.next() else {
                    eprintln!("--tls-cert requires a path argument");
                    std::process::exit(2);
                };
                tls_cert = Some(v);
            }
            "--tls-key" => {
                let Some(v) = args.next() else {
                    eprintln!("--tls-key requires a path argument");
                    std::process::exit(2);
                };
                tls_key = Some(v);
            }
            "--decoy" => {
                let Some(v) = args.next() else {
                    eprintln!("--decoy requires an address argument");
                    std::process::exit(2);
                };
                decoy = Some(v);
            }
            "--reality-dest" => {
                let Some(v) = args.next() else {
                    eprintln!("--reality-dest requires a host:port argument");
                    std::process::exit(2);
                };
                reality_dest = Some(v);
            }
            "--reality-private-key" => {
                let Some(hex) = args.next() else {
                    eprintln!("--reality-private-key requires a 64-char hex argument");
                    std::process::exit(2);
                };
                match hex_to_32(&hex) {
                    Ok(key) => reality_priv_key = Some(key),
                    Err(e) => {
                        eprintln!("invalid --reality-private-key: {e}");
                        std::process::exit(2);
                    }
                }
            }
            "--reality-short-id" => {
                let Some(hex) = args.next() else {
                    eprintln!("--reality-short-id requires a 16-char hex argument");
                    std::process::exit(2);
                };
                match hex_to_8(&hex) {
                    Ok(id) => reality_short_ids.push(id),
                    Err(e) => {
                        eprintln!("invalid --reality-short-id: {e}");
                        std::process::exit(2);
                    }
                }
            }
            "--reality-server-name" => {
                let Some(v) = args.next() else {
                    eprintln!("--reality-server-name requires a name argument");
                    std::process::exit(2);
                };
                reality_server_names.push(v);
            }
            "--reality-cert-refresh-secs" => {
                let Some(v) = args.next() else {
                    eprintln!("--reality-cert-refresh-secs requires a seconds argument");
                    std::process::exit(2);
                };
                reality_cert_refresh_secs = v.parse().unwrap_or_else(|e| {
                    eprintln!("invalid --reality-cert-refresh-secs: {e}");
                    std::process::exit(2);
                });
            }
            "--reality-cert-max-stale-secs" => {
                let Some(v) = args.next() else {
                    eprintln!("--reality-cert-max-stale-secs requires a seconds argument");
                    std::process::exit(2);
                };
                reality_cert_max_stale_secs = v.parse().unwrap_or_else(|e| {
                    eprintln!("invalid --reality-cert-max-stale-secs: {e}");
                    std::process::exit(2);
                });
            }
            "--reality-replay-max-bucket" => {
                let Some(v) = args.next() else {
                    eprintln!("--reality-replay-max-bucket requires a count argument");
                    std::process::exit(2);
                };
                reality_replay_max_bucket = v.parse().unwrap_or_else(|e| {
                    eprintln!("invalid --reality-replay-max-bucket: {e}");
                    std::process::exit(2);
                });
            }
            "--reality-max-inflight" => {
                let Some(v) = args.next() else {
                    eprintln!("--reality-max-inflight requires a count argument");
                    std::process::exit(2);
                };
                reality_max_inflight = v.parse().unwrap_or_else(|e| {
                    eprintln!("invalid --reality-max-inflight: {e}");
                    std::process::exit(2);
                });
            }
            "--roots" => {
                let Some(v) = args.next() else {
                    eprintln!("--roots requires a path argument");
                    std::process::exit(2);
                };
                roots_path = Some(v);
            }
            "--allow-unsigned" => allow_unsigned = true,
            "--max-registrations"
            | "--max-peers-per-network"
            | "--max-unsigned"
            | "--max-networks"
            | "--relay-rate-limit" => {
                let value = args.next().and_then(|v| v.parse::<usize>().ok());
                let Some(value) = value.filter(|v| *v > 0) else {
                    eprintln!("{arg} requires a positive integer");
                    std::process::exit(2);
                };
                match arg.as_str() {
                    "--max-registrations" => limits.max_registrations = value,
                    "--max-peers-per-network" => limits.max_per_network = value,
                    "--max-unsigned" => limits.max_unsigned = value,
                    "--max-networks" => limits.max_networks = value,
                    _ => relay_rate_limit = value,
                }
            }
            "--roots-dir" => {
                let Some(v) = args.next() else {
                    eprintln!("--roots-dir requires a directory argument");
                    std::process::exit(2);
                };
                roots_dir_path = Some(v);
            }
            "--network-id" => {
                let Some(v) = args.next() else {
                    eprintln!("--network-id requires a 32-char hex argument");
                    std::process::exit(2);
                };
                network_id_hex = Some(v);
            }
            "--ctrl-url" | "--relay-id" | "--relay-token-file" | "--ctrl-pubkey"
            | "--ctrl-ca-file" | "--unpin" => {
                let Some(v) = args.next() else {
                    eprintln!("{arg} requires an argument");
                    std::process::exit(2);
                };
                let slot = match arg.as_str() {
                    "--ctrl-url" => &mut pull_flags.ctrl_url,
                    "--relay-id" => &mut pull_flags.relay_id,
                    "--relay-token-file" => &mut pull_flags.token_file,
                    "--ctrl-pubkey" => &mut pull_flags.ctrl_pubkey,
                    "--ctrl-ca-file" => &mut pull_flags.ctrl_ca_file,
                    _ => &mut unpin_id,
                };
                *slot = Some(v);
            }
            _ if listen.is_none() => listen = Some(arg),
            other => {
                eprintln!("unexpected argument: {other}");
                usage_exit();
            }
        }
    }

    // `--unpin <network-id>` is a one-shot maintenance command: drop the pin
    // and exit, without serving.
    if let Some(id) = unpin_id {
        let ctrl_pull_loop::PullFlags {
            ctrl_url,
            relay_id,
            token_file,
            ctrl_pubkey,
            ctrl_ca_file,
        } = &pull_flags;
        if [ctrl_url, relay_id, token_file, ctrl_pubkey, ctrl_ca_file]
            .iter()
            .any(|f| f.is_some())
        {
            eprintln!(
                "--unpin runs once and exits; it cannot be combined with the --ctrl-* pull flags"
            );
            usage_exit();
        }
        let Some(dir) = roots_dir_path.as_deref() else {
            eprintln!("--unpin requires --roots-dir");
            std::process::exit(2);
        };
        match yip_rendezvous::ctrl_pull::unpin(std::path::Path::new(dir), &id) {
            Ok(true) => println!("unpinned network {id}"),
            Ok(false) => println!("network {id} was not pinned"),
            Err(e) => {
                eprintln!("--unpin {id}: {e}");
                std::process::exit(1);
            }
        }
        return Ok(());
    }

    let listen = listen.unwrap_or_else(|| usage_exit());
    if let Ok(sa) = listen.parse::<std::net::SocketAddr>() {
        if let Some(w) = vpn_port_warning(sa.port()) {
            eprintln!("{w}");
        }
    }
    // The derived rendezvous-layer obfuscation key, or `None` when `--obf-psk`
    // was not given (plain rendezvous path, byte-identical to before Task 4).
    let obf_key: Option<[u8; 16]> = obf_psk.map(|psk| yip_obf::derive_key(&psk));
    let decoy_addr: Option<SocketAddr> = match decoy {
        Some(ref d) => match d.parse() {
            Ok(a) => Some(a),
            Err(e) => {
                eprintln!("invalid --decoy address: {e}");
                std::process::exit(2);
            }
        },
        None => None,
    };
    // Pure flag-combo validation, before any network I/O (Task 8 review
    // reorder — a misconfigured REALITY setup must fail fast, not after the
    // ~10s `prewarm` dial below). REALITY runs on the TCP front (the authed
    // branch terminates TLS there), so `--reality-dest` without
    // `--listen-tcp` would be silently ignored — reject it up front.
    if reality_dest.is_some() && listen_tcp.is_none() {
        eprintln!("--reality-dest requires --listen-tcp (REALITY runs on the TCP front)");
        std::process::exit(2);
    }

    // REALITY config: presence of --reality-dest enables it. --reality-dest
    // supersedes --decoy at runtime (tls_front branches on cfg.reality first),
    // so accepting both flags together is harmless.
    let reality_cfg: Option<RealityCfg> = match reality_dest {
        Some(ref d) => {
            let dest: SocketAddr = d.parse().unwrap_or_else(|e| {
                eprintln!("invalid --reality-dest address: {e}");
                std::process::exit(2);
            });
            let Some(priv_key) = reality_priv_key else {
                eprintln!("--reality-dest requires --reality-private-key");
                std::process::exit(2);
            };
            let refresh = Duration::from_secs(reality_cert_refresh_secs);
            let max_stale = Duration::from_secs(reality_cert_max_stale_secs);
            let fetch_timeout = Duration::from_secs(10);
            let certs = reality_cert::RealityCertCache::prewarm(
                &reality_server_names,
                dest,
                refresh,
                max_stale,
                fetch_timeout,
            )
            .await
            .unwrap_or_else(|e| {
                eprintln!("fatal: {e}");
                std::process::exit(1);
            });
            // Start the background refresh now, before `certs` moves into
            // `RealityCfg` — `spawn_refresh` takes `&Arc<Self>`.
            certs.spawn_refresh(dest, refresh, max_stale, fetch_timeout);
            let start_min = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() / 60)
                .unwrap_or(0);
            let replay = Arc::new(reality_replay::ReplayGuard::new(
                start_min,
                reality_replay_max_bucket,
            ));
            Some(RealityCfg {
                dest,
                priv_key,
                short_ids: reality_short_ids,
                server_names: reality_server_names,
                certs,
                replay,
            })
        }
        None => None,
    };

    // No short-ids ⇒ no client can ever authenticate, so the relay forwards EVERY
    // connection to dest (a pure, correct front, but likely a misconfiguration if
    // the operator meant to serve a tunnel). Warn rather than fail — this is a
    // valid "decoy-only" mode (review M-3).
    if reality_cfg.as_ref().is_some_and(|c| c.short_ids.is_empty()) {
        eprintln!(
            "warning: --reality-dest set with no --reality-short-id; no client can \
             authenticate — every connection will be forwarded to the dest"
        );
    }

    // Mesh mode (rdv.37 Task 3): `--roots` and `--network-id` are
    // both-or-neither — an operator passing only one clearly wants mesh and
    // silently falling back to rootless would be a security downgrade, so
    // that mismatch is rejected up front, before any network I/O.
    if roots_dir_path.is_some() && (roots_path.is_some() || network_id_hex.is_some()) {
        eprintln!("--roots-dir replaces --roots/--network-id; pass one or the other");
        std::process::exit(2);
    }
    let pull = ctrl_pull_loop::validate_pull_flags(
        pull_flags,
        roots_dir_path.is_some(),
        roots_path.is_some() || network_id_hex.is_some(),
    )
    .unwrap_or_else(|e| {
        eprintln!("{e}");
        std::process::exit(2);
    });
    // Read the token and build the TLS connector now, so a bad file fails
    // before serving.
    let pull = pull.map(|settings| {
        let token = ctrl_pull_loop::read_token_file(&settings.token_file).unwrap_or_else(|e| {
            eprintln!("fatal: --relay-token-file: {e}");
            std::process::exit(2);
        });
        let connector = settings.url.tls.then(|| {
            Arc::new(
                ctrl_pull_loop::build_connector(settings.ca_file.as_deref()).unwrap_or_else(|e| {
                    eprintln!("fatal: --ctrl-url: {e}");
                    std::process::exit(2);
                }),
            )
        });
        (settings, token, connector)
    });
    let multi_roots: Option<RootsDir> = roots_dir_path.map(RootsDir::new);
    let mesh_cfg: Option<(Vec<[u8; 32]>, [u8; 16])> = match (roots_path, network_id_hex) {
        (Some(path), Some(net_hex)) => {
            let contents = std::fs::read_to_string(&path).unwrap_or_else(|e| {
                eprintln!("failed to read --roots file {path:?}: {e}");
                std::process::exit(2);
            });
            let cfg = roots_cfg_from(&contents, &net_hex).unwrap_or_else(|e| {
                eprintln!("fatal: invalid --roots/--network-id: {e}");
                std::process::exit(1);
            });
            eprintln!(
                "yip-rendezvous: mesh mode ({} root{})",
                cfg.0.len(),
                if cfg.0.len() == 1 { "" } else { "s" }
            );
            Some(cfg)
        }
        (None, None) => None,
        (Some(_), None) => {
            eprintln!("--roots requires --network-id (mesh mode needs both)");
            std::process::exit(2);
        }
        (None, Some(_)) => {
            eprintln!("--network-id requires --roots (mesh mode needs both)");
            std::process::exit(2);
        }
    };

    match (
        mesh_cfg.is_some() || multi_roots.is_some(),
        allow_unsigned,
        listen_tcp.is_some(),
    ) {
        (true, true, _) if multi_roots.is_some() => {
            eprintln!(
                "warning: --allow-unsigned with --roots-dir: unsigned registrations are accepted \
                 alongside the configured networks; they only ever see each other"
            );
        }
        (true, true, _) => {
            eprintln!(
                "--allow-unsigned conflicts with --roots, which requires signed registrations"
            );
            std::process::exit(2);
        }
        (false, false, false) => {
            eprintln!(
                "no way for nodes to register: pass --roots and --network-id to accept signed \
                 registrations (recommended), or --allow-unsigned to accept unsigned ones, in \
                 which anyone can claim any node id. The packaged service reads these flags \
                 from YIP_RENDEZVOUS_ARGS in /etc/default/yip-rendezvous (Debian, Fedora, Arch, \
                 runit) or /etc/conf.d/yip-rendezvous (Alpine), from `list arg` in \
                 /etc/config/yip-rendezvous (OpenWrt), or from services.yip.rendezvous.extraArgs \
                 (NixOS)"
            );
            std::process::exit(2);
        }
        (false, false, true) => {
            eprintln!(
                "yip-rendezvous: refusing UDP registrations; nodes register over the TLS front \
                 (--roots or --allow-unsigned enables UDP)"
            );
        }
        (false, true, _) => {
            eprintln!(
                "warning: --allow-unsigned: anyone who can reach this server can claim any node id"
            );
        }
        (true, false, _) => {}
    }

    // Millisecond clock from a monotonic base (Instant), so `now_ms` never goes
    // backwards and needs no wall clock.
    let base = Instant::now();
    let mut server = match (multi_roots.is_some(), mesh_cfg) {
        (true, _) => RendezvousServer::new_multi_network(0, HashMap::new(), allow_unsigned),
        (false, None) if allow_unsigned => RendezvousServer::new_unsigned(0),
        (false, None) => RendezvousServer::new(0),
        (false, Some((ca_pubkeys, network_id))) => {
            RendezvousServer::new_with_roots(0, ca_pubkeys, network_id)
        }
    }
    .with_limits(limits)
    .with_relay_rate_limit(relay_rate_limit);
    // Shared per-network + global obfuscation key ring (#628).
    let obf_keys = tls_front::shared_obf_keys(obf_key);
    // TLS-front delivery routes, shared with the `--roots-dir` reload task so
    // removing a network also closes its members' tunnels.
    let routes: tls_front::Routes = Arc::new(Mutex::new(HashMap::new()));
    let roots_dir = match multi_roots {
        Some(mut rd) => {
            let (diff, stats) = rd.scan().unwrap_or_else(|e| {
                eprintln!("failed to read --roots-dir {}: {e}", rd.path().display());
                std::process::exit(2);
            });
            let refused = {
                let mut ring = obf_keys
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                apply_roots_diff(&mut server, &mut ring, &diff, &mut Vec::new(), true)
            };
            rd.commit(&diff, &refused);
            let obf_nets = obf_keys
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .network_count();
            eprintln!(
                "yip-rendezvous: multi-network mode, {} network{} ({} with per-network obf key) from {} ({} file{} read)",
                rd.applied().len(),
                if rd.applied().len() == 1 { "" } else { "s" },
                obf_nets,
                rd.path().display(),
                stats.parsed,
                if stats.parsed == 1 { "" } else { "s" },
            );
            Some(rd)
        }
        None => None,
    };
    let server = Arc::new(Mutex::new(server));
    // Held by the rescan and the pull while they change the roots directory
    // and the server, so neither applies a view older than the other's.
    let roots_gate = Arc::new(Mutex::new(()));
    let has_roots_dir = roots_dir.is_some();
    if let Some(rd) = roots_dir {
        if let Some((settings, token, connector)) = pull {
            if let Some(w) = ctrl_pull_loop::cleartext_warning(&settings.url) {
                eprintln!("{w}");
            }
            eprintln!(
                "yip-rendezvous: pulling roots for relay {} from {}://{}{}",
                settings.relay_id,
                if settings.url.tls { "https" } else { "http" },
                settings.url.host_header(),
                settings.url.base_path,
            );
            let puller = ctrl_pull_loop::Puller::new(
                ctrl_pull_loop::PullTarget {
                    url: settings.url,
                    relay_id: settings.relay_id,
                    token,
                    ctrl_pub: settings.ctrl_pub,
                    roots_dir: rd.path().to_path_buf(),
                    connector,
                },
                Arc::clone(&server),
                Arc::clone(&routes),
                Arc::clone(&roots_gate),
            )
            .with_obf_keys(Arc::clone(&obf_keys));
            tokio::spawn(puller.run());
        }
        tokio::spawn(rescan_roots_dir(
            rd,
            Arc::clone(&server),
            Arc::clone(&routes),
            Arc::clone(&obf_keys),
            roots_gate,
        ));
    }

    let sock = tokio::net::UdpSocket::bind(&listen).await?;
    eprintln!("yip-rendezvous listening on {listen} (udp)");
    let bound = sock.local_addr()?;
    if let Err(e) = check_nat_alt(bound, nat_alt_port, nat_alt_ip) {
        eprintln!("{e}");
        std::process::exit(2);
    }
    let alt_sock = match nat_alt_port {
        Some(port) => {
            let alt = SocketAddr::new(bound.ip(), port);
            let s = tokio::net::UdpSocket::bind(alt).await?;
            eprintln!("yip-rendezvous answering NAT probes on {alt} (udp, probes only)");
            Some(s)
        }
        None => None,
    };
    if let Some(ip) = nat_alt_ip {
        eprintln!("yip-rendezvous answering NAT probes from {ip} as its other address");
    }
    server.lock().await.set_nat_caps(NatCaps {
        alt_port: nat_alt_port,
        alt_ip: nat_alt_ip,
    });

    // TLS Trojan front (3c.3): opt-in via --listen-tcp. Requires --obf-psk
    // (as the discriminator) always. --tls-cert/--tls-key are required for
    // the non-REALITY Trojan front, but optional under REALITY.3: the authed
    // branch (`run_reality_conn`) never uses this generic `acceptor` at all —
    // it builds its own per-SNI forged acceptor from `RealityCfg::certs` — so
    // this acceptor only backstops the (never-taken under REALITY) plain
    // `tokio_boring::accept(&acceptor, ..)` fallback in `run_tls_front`, and a
    // throwaway self-signed cert is fine for that.
    if let Some(tcp_addr) = listen_tcp {
        if obf_key.is_none() && !has_roots_dir {
            eprintln!(
                "--listen-tcp requires --obf-psk or --roots-dir (for per-network .obf-psk keys)"
            );
            std::process::exit(2);
        }
        let acceptor = match (tls_cert.as_deref(), tls_key.as_deref()) {
            (Some(cert), Some(key)) => tls_front::build_acceptor(cert, key).unwrap_or_else(|e| {
                eprintln!("tls cert/key error: {e}");
                std::process::exit(2);
            }),
            _ if reality_cfg.is_some() => {
                tls_front::build_throwaway_acceptor().unwrap_or_else(|e| {
                    eprintln!("failed to build throwaway TLS acceptor: {e}");
                    std::process::exit(1);
                })
            }
            _ => {
                eprintln!("--listen-tcp requires --tls-cert and --tls-key");
                std::process::exit(2);
            }
        };
        let acceptor = Arc::new(acceptor);
        let tcp = tokio::net::TcpListener::bind(&tcp_addr).await?;
        eprintln!("yip-rendezvous TLS front listening on {tcp_addr} (tcp)");
        // One-time (off the hot path): clone the shared forward-count handle
        // so the TLS front bumps the counter lock-free per frame (#68).
        let forwarded = server.lock().await.forwarded_handle();
        let cfg = Arc::new(tls_front::TlsFrontCfg {
            server: Arc::clone(&server),
            obf_keys: Arc::clone(&obf_keys),
            decoy: decoy_addr,
            base,
            routes: Arc::clone(&routes),
            // REALITY.1 Task 4: wired from --reality-*; None keeps the 3c.3
            // Trojan front's behavior byte-identical.
            reality: reality_cfg,
            max_conns: reality_max_inflight,
            forwarded,
        });
        tokio::spawn(tls_front::run_tls_front(tcp, acceptor, cfg));
    }

    run_udp(
        UdpFront {
            main: Arc::new(sock),
            alt: alt_sock.map(Arc::new),
            alt_ip: nat_alt_ip,
        },
        Arc::clone(&server),
        obf_keys,
        base,
    )
    .await
}

/// `--nat-alt-port` / `--nat-alt-ip` against the bound UDP address (#568):
/// the other port must differ from it, and the other IP must be a second
/// address, reachable only through a wildcard bind (the reply leaves from
/// it via `IP_PKTINFO`).
fn check_nat_alt(
    bound: SocketAddr,
    alt_port: Option<u16>,
    alt_ip: Option<IpAddr>,
) -> Result<(), String> {
    if alt_port == Some(bound.port()) {
        return Err(format!(
            "--nat-alt-port {} is the port the server listens on",
            bound.port()
        ));
    }
    if let Some(ip) = alt_ip {
        if !bound.ip().is_unspecified() {
            return Err(format!(
                "--nat-alt-ip needs a wildcard listen address (listening on {bound})"
            ));
        }
        if bound.is_ipv4() && ip.is_ipv6() {
            return Err(format!(
                "--nat-alt-ip {ip} is not of the listen address's family"
            ));
        }
        if !cfg!(target_os = "linux") {
            return Err("--nat-alt-ip needs Linux (IP_PKTINFO)".to_string());
        }
        // Answers from the other IP leave from it, so it must be one of this
        // host's addresses. On a cloud with 1:1 NAT the public address is
        // not: such a host cannot offer one (see deploy/rendezvous/README.md).
        if let Err(e) = std::net::UdpSocket::bind(SocketAddr::new(ip, 0)) {
            return Err(format!(
                "--nat-alt-ip {ip} is not an address of this host ({e}); \
                 behind 1:1 NAT give only --nat-alt-port"
            ));
        }
    }
    Ok(())
}

/// The UDP sockets: the main one, and the probes-only other port.
struct UdpFront {
    main: Arc<tokio::net::UdpSocket>,
    alt: Option<Arc<tokio::net::UdpSocket>>,
    alt_ip: Option<IpAddr>,
}

/// Answer a `Reflect` that arrived on `on` (the main socket, or the other
/// port when `on_alt`) at the local address `local`: from the other port
/// and/or the other IP when the answer says so.
async fn answer_reflect(
    front: &UdpFront,
    server: &Mutex<RendezvousServer>,
    obf_key: Option<&[u8; 16]>,
    (src, local, on_alt): (SocketAddr, Option<IpAddr>, bool),
    (txid, change): ([u8; 8], u8),
    now: u64,
) {
    let Some(reply) = server
        .lock()
        .await
        .reflect(src, local, on_alt, txid, change, now)
    else {
        return;
    };
    let applied = match reply {
        Message::Reflected { applied, .. } => applied,
        _ => 0,
    };
    let port_changed = applied & yip_rendezvous::CHANGE_PORT != 0;
    let sock = match (&front.alt, on_alt != port_changed) {
        (Some(alt), true) => alt,
        _ => &front.main,
    };
    let from = if applied & yip_rendezvous::CHANGE_IP != 0 {
        front.alt_ip
    } else {
        local
    };
    let wire = wrap_reply(obf_key, &reply);
    let _ = send_udp(sock, &wire, src, from).await;
}

/// Apply one `--roots-dir` diff to `srv`. Returns the networks refused for
/// lack of room (over `--max-networks`); they stay pending and are offered
/// again. Parse errors are logged only when they change, so a steady state is
/// quiet. At `startup`, individual adds are not logged (the caller prints a
/// summary).
fn apply_roots_diff(
    srv: &mut RendezvousServer,
    obf_keys: &mut yip_rendezvous::obf_keys::ObfKeyRing,
    diff: &roots_dir::RootsDiff,
    last_errors: &mut Vec<String>,
    startup: bool,
) -> std::collections::HashSet<[u8; 16]> {
    let mut refused = std::collections::HashSet::new();
    for (network_id, keys) in &diff.upsert {
        let current = srv.network_roots(network_id);
        // Already applied (by the yip-ctrl pull, which wrote this file).
        if current == Some(keys.as_slice()) {
            continue;
        }
        let existed = current.is_some();
        if srv.set_network_roots(*network_id, keys.clone()) {
            if !startup {
                let verb = if existed { "updated" } else { "added" };
                eprintln!(
                    "yip-rendezvous: {verb} network {}",
                    roots_dir::hex16(network_id)
                );
            }
        } else {
            refused.insert(*network_id);
        }
    }
    if !refused.is_empty() {
        eprintln!(
            "warning: --max-networks ({}) reached: {} network{} not loaded",
            srv.limits().max_networks,
            refused.len(),
            if refused.len() == 1 { "" } else { "s" }
        );
    }
    for network_id in &diff.remove {
        obf_keys.remove_network_keys(network_id);
        // Already removed (by the yip-ctrl pull).
        if srv.network_roots(network_id).is_none() {
            continue;
        }
        let evicted = srv.remove_network(network_id);
        eprintln!(
            "yip-rendezvous: removed network {} ({evicted} registration{} evicted)",
            roots_dir::hex16(network_id),
            if evicted == 1 { "" } else { "s" }
        );
    }
    for (network_id, keys) in &diff.obf_upsert {
        if refused.contains(network_id) {
            continue;
        }
        if srv.network_roots(network_id).is_none() {
            // Keep pending in RootsDir until the corresponding .roots file loads.
            refused.insert(*network_id);
            continue;
        }
        let existed = obf_keys.network_keys(network_id).is_some();
        if obf_keys.network_keys(network_id) != Some(keys.as_slice()) {
            obf_keys.set_network_keys(*network_id, keys.clone());
            if !startup {
                let verb = if existed { "updated" } else { "loaded" };
                eprintln!(
                    "yip-rendezvous: {verb} per-network obf key for {}",
                    roots_dir::hex16(network_id)
                );
            }
        }
    }
    for network_id in &diff.obf_remove {
        if obf_keys.network_keys(network_id).is_some() {
            obf_keys.remove_network_keys(network_id);
            if !startup {
                eprintln!(
                    "yip-rendezvous: removed per-network obf key for {}",
                    roots_dir::hex16(network_id)
                );
            }
        }
    }
    if diff.errors != *last_errors {
        for e in &diff.errors {
            eprintln!("warning: --roots-dir: {e}; keeping that network's current roots");
        }
        last_errors.clone_from(&diff.errors);
    }
    refused
}

/// Rescan `--roots-dir` every [`ROOTS_RESCAN_INTERVAL`] (see
/// [`rescan_once`]).
async fn rescan_roots_dir(
    mut rd: RootsDir,
    server: Arc<Mutex<RendezvousServer>>,
    routes: tls_front::Routes,
    obf_keys: tls_front::SharedObfKeys,
    gate: Arc<Mutex<()>>,
) {
    let mut tick = tokio::time::interval_at(
        tokio::time::Instant::now() + ROOTS_RESCAN_INTERVAL,
        ROOTS_RESCAN_INTERVAL,
    );
    let mut last_errors: Vec<String> = Vec::new();
    loop {
        tick.tick().await;
        let Some(back) =
            rescan_once_with_obf(rd, &server, &routes, &obf_keys, &gate, &mut last_errors).await
        else {
            eprintln!("warning: --roots-dir rescan task failed; stopping rescans");
            return;
        };
        rd = back;
    }
}

#[cfg(test)]
async fn rescan_once(
    rd: RootsDir,
    server: &Arc<Mutex<RendezvousServer>>,
    routes: &tls_front::Routes,
    gate: &Arc<Mutex<()>>,
    last_errors: &mut Vec<String>,
) -> Option<RootsDir> {
    let obf_keys = tls_front::shared_obf_keys(None);
    rescan_once_with_obf(rd, server, routes, &obf_keys, gate, last_errors).await
}

/// One `--roots-dir` rescan. Reading and verifying happen on a blocking
/// thread without the server lock; an unchanged directory costs one `stat`
/// and never touches the server lock. Removing a network evicts its
/// registrations and closes its TLS tunnels. `gate` is held throughout, so
/// a yip-ctrl pull cannot land between this scan and its apply. `None`:
/// the scan task failed and the scanner is lost.
async fn rescan_once_with_obf(
    rd: RootsDir,
    server: &Arc<Mutex<RendezvousServer>>,
    routes: &tls_front::Routes,
    obf_keys: &tls_front::SharedObfKeys,
    gate: &Arc<Mutex<()>>,
    last_errors: &mut Vec<String>,
) -> Option<RootsDir> {
    let _gate = gate.lock().await;
    let scanned = tokio::task::spawn_blocking(move || {
        let mut rd = rd;
        let res = rd.scan();
        (rd, res)
    })
    .await;
    let Ok((mut rd, res)) = scanned else {
        return None;
    };
    let diff = match res {
        Ok((diff, _)) => diff,
        Err(e) => {
            eprintln!(
                "warning: --roots-dir rescan of {} failed: {e}; keeping current networks",
                rd.path().display()
            );
            return Some(rd);
        }
    };
    if diff.upsert.is_empty()
        && diff.remove.is_empty()
        && diff.obf_upsert.is_empty()
        && diff.obf_remove.is_empty()
    {
        if diff.errors != *last_errors {
            let mut srv = server.lock().await;
            let mut ring = obf_keys
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            apply_roots_diff(&mut srv, &mut ring, &diff, last_errors, false);
        }
        return Some(rd);
    }
    let refused = {
        let mut srv = server.lock().await;
        let mut ring = obf_keys
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        apply_roots_diff(&mut srv, &mut ring, &diff, last_errors, false)
    };
    rd.commit(&diff, &refused);
    if !diff.remove.is_empty() || !diff.obf_upsert.is_empty() || !diff.obf_remove.is_empty() {
        let mut r = routes.lock().await;
        if !diff.remove.is_empty() {
            r.retain(|key, _| key.0.is_none_or(|n| !diff.remove.contains(&n)));
        }
        if !diff.obf_upsert.is_empty() || !diff.obf_remove.is_empty() {
            let ring = obf_keys
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            r.retain(|key, route| {
                key.0
                    .is_none_or(|net| ring.key_allowed_for_network(&net, Some(&route.obf_key)))
            });
        }
    }
    Some(rd)
}

/// Have `sock` report the local address of each datagram (Linux).
#[cfg(target_os = "linux")]
fn enable_local_addrs(sock: &tokio::net::UdpSocket) -> std::io::Result<()> {
    yip_io::pktinfo::enable(sock, sock.local_addr()?.is_ipv6())
}

/// Not Linux: datagrams carry no local address.
#[cfg(not(target_os = "linux"))]
fn enable_local_addrs(_sock: &tokio::net::UdpSocket) -> std::io::Result<()> {
    Ok(())
}

/// One datagram: its length, sender, and the local address it was sent to.
#[cfg(target_os = "linux")]
async fn recv_udp(
    sock: &tokio::net::UdpSocket,
    buf: &mut [u8],
) -> std::io::Result<(usize, SocketAddr, Option<IpAddr>)> {
    let mut errors = yip_io::send_error::RecvErrors::new();
    loop {
        let r = sock
            .async_io(tokio::io::Interest::READABLE, || {
                yip_io::pktinfo::recv(sock, buf)
            })
            .await;
        // An error that leaves the socket usable: receive again.
        if !r.as_ref().is_err_and(|e| errors.soft(e)) {
            return r;
        }
    }
}

/// One datagram from the other-port socket; never ready without one.
async fn recv_alt(
    sock: Option<&tokio::net::UdpSocket>,
    buf: &mut [u8],
) -> std::io::Result<(usize, SocketAddr, Option<IpAddr>)> {
    match sock {
        Some(s) => recv_udp(s, buf).await,
        None => std::future::pending().await,
    }
}

/// Not Linux: no local address.
#[cfg(not(target_os = "linux"))]
async fn recv_udp(
    sock: &tokio::net::UdpSocket,
    buf: &mut [u8],
) -> std::io::Result<(usize, SocketAddr, Option<IpAddr>)> {
    let (n, src) = sock.recv_from(buf).await?;
    Ok((n, src, None))
}

/// Send `wire` to `dst` from the local address `from` (`None`: the kernel's
/// choice).
#[cfg(target_os = "linux")]
async fn send_udp(
    sock: &tokio::net::UdpSocket,
    wire: &[u8],
    dst: SocketAddr,
    from: Option<IpAddr>,
) -> std::io::Result<usize> {
    let sent = sock
        .async_io(tokio::io::Interest::WRITABLE, || {
            yip_io::pktinfo::send(sock, wire, dst, from)
        })
        .await;
    match sent {
        // The pinned address is gone (removed since the client registered):
        // let the kernel choose rather than drop the datagram.
        Err(e)
            if from.is_some()
                && matches!(
                    e.kind(),
                    std::io::ErrorKind::InvalidInput | std::io::ErrorKind::AddrNotAvailable
                ) =>
        {
            sock.send_to(wire, dst).await
        }
        other => other,
    }
}

/// Not Linux: the kernel chooses the source.
#[cfg(not(target_os = "linux"))]
async fn send_udp(
    sock: &tokio::net::UdpSocket,
    wire: &[u8],
    dst: SocketAddr,
    _from: Option<IpAddr>,
) -> std::io::Result<usize> {
    sock.send_to(wire, dst).await
}

/// The UDP rendezvous task: recover a Message, drive the shared state machine,
/// send replies, each from the address its client sent to. Sweeps on a 5 s
/// interval.
async fn run_udp(
    front: UdpFront,
    server: Arc<Mutex<RendezvousServer>>,
    obf_keys: tls_front::SharedObfKeys,
    base: Instant,
) -> std::io::Result<()> {
    let now_ms =
        |base: Instant| -> u64 { u64::try_from(base.elapsed().as_millis()).unwrap_or(u64::MAX) };
    // WALL-CLOCK seconds, used by `handle`'s `RegisterSigned` verify
    // path to check a cert's `not_before`/`not_after` window and sequence
    // freshness window — distinct from `now_ms`'s monotonic `Instant`-based
    // clock used for TTL/rate.
    let now_secs = || -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    };
    let mut rx = [0u8; yip_rendezvous::MAX_MESSAGE];
    let mut alt_rx = [0u8; yip_rendezvous::MAX_MESSAGE];
    let sock = Arc::clone(&front.main);
    if let Some(alt) = &front.alt {
        if let Err(e) = enable_local_addrs(alt) {
            eprintln!(
                "yip-rendezvous: cannot learn NAT probes' local addresses on the other port ({e})"
            );
        }
    }
    if let Err(e) = enable_local_addrs(&sock) {
        // Degrade to the kernel's choice of source rather than not serving.
        eprintln!("yip-rendezvous: cannot learn datagrams' local addresses ({e}); replies leave from the kernel's choice");
    }
    let mut sweep =
        tokio::time::interval_at(tokio::time::Instant::now() + SWEEP_INTERVAL, SWEEP_INTERVAL);
    let mut last_relay_rate_dropped: u64 = 0;
    loop {
        tokio::select! {
            r = recv_udp(&sock, &mut rx) => {
                let (n, src, local) = r?;
                let now = now_ms(base);
                let known_net = {
                    let s = server.lock().await;
                    s.network_for_addr(src, now)
                };
                let decoded = {
                    let mut ring = obf_keys
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    ring.deobfuscate_udp(src, known_net, &rx[..n], now)
                };
                let Some(decoded) = decoded else {
                    continue;
                };
                let msg = decoded.msg;
                let used_key = decoded.used_key;
                // Enforce per-network key isolation across all message types (#628):
                // - Signed registrations must use a key allowed for their cert's network.
                // - Unsigned `Register` may only use the global key (or plaintext), never
                //   a private per-network key.
                // - Packets from an already-registered source are already bound to
                //   `known_net` above; double-check under `server.lock()` below before
                //   calling `handle_on` or caching `src`.
                let key_ok = {
                    let ring = obf_keys
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    match &msg {
                        Message::RegisterSigned { record } => {
                            let net = record.cert.network_id;
                            ring.key_allowed_for_network(&net, used_key.as_ref())
                        }
                        Message::RegisterSignedV2 { record, .. } => {
                            let net = record.cert.network_id;
                            ring.key_allowed_for_network(&net, used_key.as_ref())
                        }
                        Message::Register { .. } => used_key == ring.global_key(),
                        _ => true,
                    }
                };
                if !key_ok {
                    continue;
                }
                if let Message::Reflect { txid, change } = msg {
                    answer_reflect(&front, &server, used_key.as_ref(), (src, local, false), (txid, change), now).await;
                } else {
                    // Each datagram leaves from the address its client sent
                    // to (#394) and under that recipient's obfuscation key (#628):
                    // direct replies use `used_key`, while relayed packets and
                    // punch hints use the destination member's key.
                    let replies: Vec<_> = {
                        let mut s = server.lock().await;
                        let current_net = s.network_for_addr(src, now);
                        let mut ring = obf_keys
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        if let Some(net_id) = current_net {
                            if !ring.key_allowed_for_network(&net_id, used_key.as_ref()) {
                                continue;
                            }
                        }
                        let out = s.handle_on(src, local, msg, now, now_secs());
                        // Cache `src`'s obfuscation key strictly from the
                        // server's verified registration table AFTER `handle_on`
                        // succeeds, so rejected/replayed registrations cannot
                        // fill `src_cache`.
                        if let Some(k) = used_key {
                            if let Some(net_id) = s.network_for_addr(src, now) {
                                if ring.key_allowed_for_network(&net_id, Some(&k)) {
                                    ring.remember_src(src, k, Some(net_id), now);
                                }
                            } else if !s.is_rooted() && ring.global_key() == Some(k) {
                                ring.remember_src(src, k, None, now);
                            }
                        }
                        out.into_iter()
                            .map(|(dst, reply)| {
                                let (from, out_key) = if dst == src {
                                    (local, used_key)
                                } else {
                                    let dst_net = s.network_for_addr(dst, now);
                                    (
                                        s.local_addr_for(dst, now),
                                        ring.outbound_key_for(dst, dst_net.as_ref()),
                                    )
                                };
                                (dst, reply, from, out_key)
                            })
                            .collect()
                    };
                    for (dst, reply, from, out_key) in replies {
                        let wire = wrap_reply(out_key.as_ref(), &reply);
                        // Best-effort; drop on error.
                        let _ = send_udp(&sock, &wire, dst, from).await;
                    }
                }
            }
            r = recv_alt(front.alt.as_deref(), &mut alt_rx) => {
                let (n, src, local) = r?;
                let now = now_ms(base);
                let decoded = {
                    let mut ring = obf_keys
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    ring.deobfuscate_udp(src, None, &alt_rx[..n], now)
                };
                if let Some(decoded) = decoded {
                    if let Message::Reflect { txid, change } = decoded.msg {
                        answer_reflect(&front, &server, decoded.used_key.as_ref(), (src, local, true), (txid, change), now).await;
                    }
                }
            }
            _ = sweep.tick() => {
                let now = now_ms(base);
                {
                    let mut ring = obf_keys
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    ring.sweep(now);
                }
                let mut s = server.lock().await;
                s.sweep(now);
                // Lets the netns money tests (and operators) grep stderr for the
                // final relay-forward count to assert *which path* carried
                // traffic, without needing any extra IPC/metrics surface.
                eprintln!("relay-forwarded={}", s.forwarded_count());
                let dropped = s.relay_rate_dropped_count();
                if dropped > last_relay_rate_dropped {
                    let delta = dropped - last_relay_rate_dropped;
                    last_relay_rate_dropped = dropped;
                    eprintln!(
                        "yip-rendezvous: dropped {delta} relayed datagram(s) from registered \
                         sources over the per-source rate limit ({}/s; total {dropped}; raise with --relay-rate-limit)",
                        s.relay_rate_limit()
                    );
                }
            }
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod recv_udp_tests {
    /// An earlier send's error does not end the receive.
    #[tokio::test]
    async fn recv_udp_goes_on_after_a_reported_send_error() {
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        // An address no other test binds.
        let other = std::net::UdpSocket::bind("127.0.0.96:0").unwrap();
        let to = other.local_addr().unwrap();
        drop(other);
        sock.connect(to).await.unwrap();
        sock.send(b"x").await.unwrap();
        let other = std::net::UdpSocket::bind(to).unwrap();
        other.send_to(b"hi", sock.local_addr().unwrap()).unwrap();
        let mut buf = [0u8; 64];
        let wait = std::time::Duration::from_secs(5);
        let (n, src, _) = tokio::time::timeout(wait, super::recv_udp(&sock, &mut buf))
            .await
            .expect("a datagram is waiting")
            .expect("goes on");
        assert_eq!((&buf[..n], src), (&b"hi"[..], to));
    }
}

#[cfg(test)]
mod nat_alt_tests {
    use super::check_nat_alt;

    #[test]
    fn the_other_port_must_differ_and_the_other_ip_needs_a_wildcard() {
        let wild = "0.0.0.0:51821".parse().unwrap();
        let fixed = "198.51.100.1:51821".parse().unwrap();
        let ip2 = Some("198.51.100.2".parse().unwrap());
        assert!(check_nat_alt(wild, None, None).is_ok());
        assert!(check_nat_alt(fixed, Some(3479), None).is_ok());
        assert!(check_nat_alt(fixed, Some(51821), None).is_err());
        assert!(check_nat_alt(fixed, None, ip2).is_err());
        assert!(check_nat_alt(wild, None, Some("2001:db8::2".parse().unwrap())).is_err());
        if cfg!(target_os = "linux") {
            // Loopback is this host's; the documentation address is not.
            let lo = Some("127.0.0.2".parse().unwrap());
            assert!(check_nat_alt(wild, Some(3479), lo).is_ok());
            let err = check_nat_alt(wild, Some(3479), ip2).unwrap_err();
            assert!(err.contains("not an address of this host"), "{err}");
        }
    }
}

#[cfg(test)]
mod port_lint_tests {
    use super::{fingerprinted_vpn_port, vpn_port_warning};

    /// Known VPN default ports are flagged with their protocol name; a
    /// plausible/neutral port (including the rendezvous crate's own example
    /// port, 51821) is not — mirrors `yipd::config::fingerprinted_vpn_ports_are_flagged`.
    #[test]
    fn fingerprinted_vpn_ports_are_flagged() {
        assert_eq!(fingerprinted_vpn_port(51820), Some("WireGuard"));
        assert_eq!(fingerprinted_vpn_port(1194), Some("OpenVPN"));
        assert_eq!(fingerprinted_vpn_port(500), Some("IPsec/IKE"));
        assert_eq!(fingerprinted_vpn_port(4500), Some("IPsec/IKE"));
        assert_eq!(fingerprinted_vpn_port(1701), Some("L2TP"));
        assert_eq!(fingerprinted_vpn_port(1723), Some("PPTP"));
        assert_eq!(fingerprinted_vpn_port(655), Some("tinc"));
        assert_eq!(fingerprinted_vpn_port(51821), None);
        assert_eq!(fingerprinted_vpn_port(443), None);
    }

    /// A fingerprinted port yields a warning naming both the port and the
    /// protocol it looks like; a plausible port yields no warning.
    #[test]
    fn vpn_port_warning_names_port_and_protocol() {
        let w = vpn_port_warning(51820).expect("51820 must warn");
        assert!(w.contains("51820"), "warning names the port: {w}");
        assert!(w.contains("WireGuard"), "warning names the protocol: {w}");
        assert_eq!(vpn_port_warning(443), None);
    }
}

#[cfg(test)]
mod cli_tests {
    use super::hex_to_8;

    /// A valid 16-char hex string decodes to the expected 8 bytes.
    #[test]
    fn hex_to_8_valid() {
        assert_eq!(
            hex_to_8("0123456789abcdef"),
            Ok([0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef])
        );
    }

    /// Wrong-length input (too short / too long) is rejected.
    #[test]
    fn hex_to_8_wrong_length() {
        assert!(hex_to_8("0123456789abcde").is_err()); // 15 chars
        assert!(hex_to_8("0123456789abcdef00").is_err()); // 18 chars
    }

    /// Non-hex characters are rejected.
    #[test]
    fn hex_to_8_non_hex() {
        assert!(hex_to_8("012345678zabcdef").is_err());
    }
}

/// `--roots`/`--network-id` mesh-mode construction: covers `hex_to_16` and
/// the pure `roots_cfg_from` failure paths directly. The positive
/// (successfully-verifying, real CA-signed root set) path is exercised as a
/// real-binary smoke check instead — building a signed `RootSet` here would
/// need ed25519 signing dev-dependencies for a single assertion already
/// covered end-to-end by `crates/yip-rendezvous/src/server.rs`'s
/// `rooted_server_*` tests plus the `yip-ca`-generated smoke fixture (see
/// `task-3-report.md`).
#[cfg(test)]
mod roots_cfg_tests {
    use super::{hex_to_16, roots_cfg_from};

    /// A valid 32-char hex string decodes to the expected 16 bytes.
    #[test]
    fn hex_to_16_valid() {
        assert_eq!(
            hex_to_16("00112233445566778899aabbccddeeff"),
            Ok([
                0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
                0xee, 0xff
            ])
        );
    }

    /// Wrong-length input (too short / too long) is rejected.
    #[test]
    fn hex_to_16_wrong_length() {
        assert!(hex_to_16("00112233445566778899aabbccddeef").is_err()); // 31 chars
        assert!(hex_to_16("00112233445566778899aabbccddeeff00").is_err()); // 34 chars
    }

    /// Non-hex characters are rejected.
    #[test]
    fn hex_to_16_non_hex() {
        assert!(hex_to_16("0011223344556677889zaabbccddeeff").is_err());
    }

    /// Garbage (non-hex) `--roots` file contents are rejected before any
    /// `RootSet::decode` is attempted.
    #[test]
    fn roots_cfg_from_bad_hex_is_rejected() {
        let err = roots_cfg_from("not hex at all", "00112233445566778899aabbccddeeff").unwrap_err();
        assert!(!err.is_empty());
    }

    /// Well-formed hex that isn't a valid `RootSet` encoding is rejected.
    /// (`roots_cfg_from` decodes+verifies the root set before ever touching
    /// `--network-id`, so a malformed network-id string can't be reached
    /// from here with an undecodable/unverified root set — that final step
    /// is already covered directly by the `hex_to_16_*` tests above.)
    #[test]
    fn roots_cfg_from_undecodable_roots_is_rejected() {
        let err = roots_cfg_from("deadbeef", "00112233445566778899aabbccddeeff").unwrap_err();
        assert!(err.contains("decode"), "error names the failure: {err}");
    }
}

#[cfg(test)]
mod obf_tests {
    use super::{decode_inbound, wrap_reply};
    use yip_rendezvous::{encode, node_id, Message};

    /// `wrap_reply` + `decode_inbound` round-trip a Message, obf ON: the wire
    /// bytes are obfuscated (not the plain encoding) yet recover exactly.
    #[test]
    fn wrap_and_decode_round_trip_obf_on() {
        let key = yip_obf::derive_key(&[3u8; 32]);
        let msg = Message::Lookup {
            node: node_id(&[8u8; 32]),
        };
        let mut plain = Vec::new();
        encode(&msg, &mut plain);

        let wire = wrap_reply(Some(&key), &msg);
        assert_ne!(
            wire, plain,
            "obf-on wire bytes must not be the plain encoding"
        );
        assert_eq!(
            decode_inbound(Some(&key), &wire),
            Some(msg),
            "obf-on round-trip recovers the Message"
        );
    }

    /// Obf OFF: `wrap_reply` is the plain encoding and `decode_inbound` decodes
    /// plain bytes — byte-identical to the pre-Task-4 path.
    #[test]
    fn wrap_and_decode_plain_obf_off() {
        let msg = Message::Register {
            node: node_id(&[4u8; 32]),
            counter: 1,
        };
        let mut plain = Vec::new();
        encode(&msg, &mut plain);

        assert_eq!(
            wrap_reply(None, &msg),
            plain,
            "obf-off wire == plain encoding"
        );
        assert_eq!(decode_inbound(None, &plain), Some(msg));
    }

    /// Fail-closed: obf ON, a wrong key or a plain (unwrapped) datagram must
    /// NOT decode (dropped, no panic).
    #[test]
    fn decode_inbound_fails_closed_on_wrong_key_and_plaintext() {
        let key = yip_obf::derive_key(&[5u8; 32]);
        let wrong = yip_obf::derive_key(&[6u8; 32]);
        let msg = Message::Lookup {
            node: node_id(&[9u8; 32]),
        };
        let wire = wrap_reply(Some(&key), &msg);
        assert_ne!(
            decode_inbound(Some(&wrong), &wire),
            Some(msg.clone()),
            "a wrong key must not recover the Message"
        );
        let mut plain = Vec::new();
        encode(&msg, &mut plain);
        // A plaintext datagram fed to the obf-on path is not a valid RDV
        // envelope for this key ⇒ it must not recover the original Message
        // (it unmasks to garbage under the key, then fails the RDV_TYPE/decode).
        assert_ne!(decode_inbound(Some(&key), &plain), Some(msg));
    }

    /// `obfuscate` a `Lookup`, `deobfuscate` + `Message::decode` recovers it
    /// exactly, under the dedicated `yip_obf::RDV_TYPE`.
    #[test]
    fn lookup_round_trips_through_obf_envelope() {
        let key = yip_obf::derive_key(&[7u8; 32]);
        let node = node_id(&[1u8; 32]);
        let msg = Message::Lookup { node };
        let mut plain = Vec::new();
        encode(&msg, &mut plain);

        let wrapped = yip_obf::obfuscate(&key, yip_obf::RDV_TYPE, &plain, 12)
            .expect("small test body fits u16");
        let (ptype, body) = yip_obf::deobfuscate(&key, &wrapped).expect("round-trips");
        assert_eq!(ptype, yip_obf::RDV_TYPE);
        assert_eq!(
            yip_rendezvous::decode(&body),
            Some(msg),
            "decoded Lookup must match the original"
        );
    }

    /// A `RelaySend` payload rides inside the envelope verbatim: it is not
    /// touched by the obf layer, only carried and recovered byte-for-byte.
    #[test]
    fn relay_send_payload_preserved_verbatim() {
        let key = yip_obf::derive_key(&[9u8; 32]);
        let src = node_id(&[2u8; 32]);
        let dst = node_id(&[3u8; 32]);
        let payload = vec![1, 2, 3, 4, 5, 250, 251, 252];
        let msg = Message::RelaySend {
            src,
            dst,
            payload: payload.clone(),
        };
        let mut plain = Vec::new();
        encode(&msg, &mut plain);

        let wrapped = yip_obf::obfuscate(&key, yip_obf::RDV_TYPE, &plain, 0)
            .expect("small test body fits u16");
        let (ptype, body) = yip_obf::deobfuscate(&key, &wrapped).expect("round-trips");
        assert_eq!(ptype, yip_obf::RDV_TYPE);
        match yip_rendezvous::decode(&body) {
            Some(Message::RelaySend {
                src: s,
                dst: d,
                payload: p,
            }) => {
                assert_eq!(s, src);
                assert_eq!(d, dst);
                assert_eq!(p, payload, "relay payload must survive verbatim");
            }
            other => panic!("expected RelaySend, got {other:?}"),
        }
    }

    /// The wrong key must not recover the original message: `deobfuscate`
    /// either fails outright or yields bytes that do not decode back to the
    /// same `Lookup` — never a false recovery.
    #[test]
    fn wrong_key_does_not_recover_message() {
        let k1 = yip_obf::derive_key(&[1u8; 32]);
        let k2 = yip_obf::derive_key(&[2u8; 32]);
        let node = node_id(&[4u8; 32]);
        let msg = Message::Lookup { node };
        let mut plain = Vec::new();
        encode(&msg, &mut plain);

        let wrapped = yip_obf::obfuscate(&k1, yip_obf::RDV_TYPE, &plain, 8)
            .expect("small test body fits u16");
        match yip_obf::deobfuscate(&k2, &wrapped) {
            None => {}
            Some((ptype, body)) => {
                let recovered = (ptype == yip_obf::RDV_TYPE)
                    .then(|| yip_rendezvous::decode(&body))
                    .flatten();
                assert_ne!(
                    recovered,
                    Some(msg),
                    "wrong key must not recover the original Lookup"
                );
            }
        }
    }

    /// The anti-DPI property at the message layer: obfuscating the same
    /// `Lookup` many times must not leave any byte offset constant — no
    /// fixed-size/fixed-byte fingerprint for a censor to key on.
    #[test]
    fn no_byte_position_is_constant_across_wrapped_lookups() {
        let key = yip_obf::derive_key(&[5u8; 32]);
        let node = node_id(&[6u8; 32]);
        let mut plain = Vec::new();
        encode(&Message::Lookup { node }, &mut plain);

        let n = 512usize;
        let dgs: Vec<Vec<u8>> = (0..n)
            .map(|_| {
                yip_obf::obfuscate(&key, yip_obf::RDV_TYPE, &plain, 4)
                    .expect("small test body fits u16")
            })
            .collect();
        let len = dgs[0].len();
        for pos in 0..len {
            let first = dgs[0][pos];
            let all_same = dgs.iter().all(|d| d.len() == len && d[pos] == first);
            assert!(
                !all_same,
                "byte position {pos} is constant across wrapped Lookups — a DPI signature"
            );
        }
    }
}
