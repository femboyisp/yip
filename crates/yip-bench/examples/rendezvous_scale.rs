//! Rendezvous relay scale benchmark (#385).
//!
//! Measures what one `yip-rendezvous` costs with many networks and many
//! registrations, single-threaded, so the numbers size a small relay:
//!
//! 1. `--roots-dir` with `--networks` root-set files: cold scan (read and
//!    verify all), an unchanged rescan, a full re-`stat` rescan, and a rescan
//!    after 1% of the files were replaced. The roots are loaded into a server
//!    and the memory measured.
//! 2. `--reg-networks` × `--members` signed registrations through
//!    `RendezvousServer::handle` (each verifies a cert and a record
//!    signature), then one in-network `Lookup` per member.
//!
//! Memory is resident set size from `/proc/self/status` (Linux), so the
//! per-item figures include allocator overhead.
//!
//! `--gate` turns the budgets below into a non-zero exit. Budgets are loose
//! on time (shared CI runners) and tight on work done (files re-read) and on
//! memory per item.
//!
//! ```text
//! cargo run --release -p yip-bench --example rendezvous_scale -- \
//!     --networks 100000 --reg-networks 13 --members 5000 --gate
//! ```
//!
//! `--max-rss-mib <n>` (default 512) sets the peak-memory budget; `--dir`
//! keeps the generated root-set files in a given directory.
#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use ed25519_dalek::SigningKey;
use yip_membership::cert::{cert_signing_body, rootset_signing_body};
use yip_membership::{Cert, Record, RootSet};
use yip_rendezvous::roots_dir::RootsDir;
use yip_rendezvous::{node_id, Limits, Message, RendezvousServer};

struct Args {
    networks: usize,
    reg_networks: usize,
    members: usize,
    gate: bool,
    max_rss_mib: u64,
    dir: Option<PathBuf>,
}

fn parse_args() -> Args {
    let mut a = Args {
        networks: 100_000,
        reg_networks: 13,
        members: 5_000,
        gate: false,
        max_rss_mib: 512,
        dir: None,
    };
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        let mut num = || -> usize {
            it.next()
                .and_then(|v| v.parse().ok())
                .unwrap_or_else(|| panic!("{arg} needs a number"))
        };
        match arg.as_str() {
            "--networks" => a.networks = num(),
            "--reg-networks" => a.reg_networks = num(),
            "--members" => a.members = num(),
            "--gate" => a.gate = true,
            "--max-rss-mib" => a.max_rss_mib = num() as u64,
            "--dir" => a.dir = it.next().map(PathBuf::from),
            other => panic!("unknown argument {other}"),
        }
    }
    a
}

/// (current RSS, peak RSS) in bytes, from /proc/self/status.
fn rss() -> (u64, u64) {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let field = |name: &str| -> u64 {
        status
            .lines()
            .find_map(|l| l.strip_prefix(name))
            .and_then(|v| v.split_whitespace().next())
            .and_then(|kb| kb.parse::<u64>().ok())
            .map_or(0, |kb| kb * 1024)
    };
    (field("VmRSS:"), field("VmHWM:"))
}

fn mib(bytes: u64) -> String {
    format!("{:.1} MiB", bytes as f64 / (1024.0 * 1024.0))
}

/// Deterministic CA key for network `i`.
fn ca_key(i: usize) -> SigningKey {
    let mut seed = [0u8; 32];
    seed[..8].copy_from_slice(&(i as u64).to_le_bytes());
    seed[31] = 0xca;
    SigningKey::from_bytes(&seed)
}

fn network_id(i: usize) -> [u8; 16] {
    let mut id = [0u8; 16];
    id[..8].copy_from_slice(&(i as u64).to_be_bytes());
    id[15] = 0x5a;
    id
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A root set with one CA key, signed by that key.
fn root_set_hex(ca: &SigningKey) -> String {
    let mut rs = RootSet {
        pq_keys: Default::default(),
        roots: vec![(
            ca.verifying_key().to_bytes(),
            SocketAddr::from(([192, 0, 2, 1], 443)),
        )],
        version: 1,
        ca_sig: [0u8; 64],
    };
    rs.ca_sig = yip_membership::record::sign(&rootset_signing_body(&rs), &ca.to_bytes());
    let mut out = Vec::new();
    rs.encode(&mut out);
    hex(&out)
}

/// Write `contents` to `dir/name` via a temp file and rename.
fn put(dir: &Path, name: &str, contents: &str) {
    let tmp = dir.join(format!(".{name}.tmp"));
    std::fs::write(&tmp, contents).expect("write root set");
    std::fs::rename(&tmp, dir.join(name)).expect("rename root set");
}

/// A signed registration for member `m` of network `n`, along with its signing seed.
fn member_record(
    ca: &SigningKey,
    net: [u8; 16],
    n: usize,
    m: usize,
    now_secs: u64,
) -> (Record, [u8; 32]) {
    let mut seed = [0u8; 32];
    seed[..8].copy_from_slice(&(n as u64).to_le_bytes());
    seed[8..16].copy_from_slice(&(m as u64).to_le_bytes());
    seed[31] = 0x11;
    let member_sign = SigningKey::from_bytes(&seed);
    let mut member_pub = seed;
    member_pub[31] = 0x22;
    let mut cert = Cert {
        version: 1,
        member_pubkey: member_pub,
        member_sign_pubkey: member_sign.verifying_key().to_bytes(),
        network_id: net,
        not_before: 0,
        not_after: u64::MAX,
        tags: vec![],
        ca_sig: [0u8; 64],
    };
    cert.ca_sig = yip_membership::record::sign(&cert_signing_body(&cert), &ca.to_bytes());
    let mut rec = Record {
        node_id: node_id(&member_pub),
        cert,
        endpoints: vec![],
        seq: now_secs * 1000,
        tags: Vec::new(),
        sig: [0u8; 64],
    };
    rec.sig = yip_membership::record::sign(
        &yip_membership::record::record_signing_body(&rec),
        &member_sign.to_bytes(),
    );
    (rec, seed)
}

fn reg_v2_msg(
    server: &RendezvousServer,
    src: SocketAddr,
    rec: Record,
    sign_priv: &[u8; 32],
    now_ms: u64,
) -> Message {
    let Message::RegChallenge {
        relay_id,
        transport,
        nonce,
    } = server.issue_udp_challenge(src.ip(), now_ms)
    else {
        unreachable!()
    };
    let reg_sig = yip_rendezvous::sign_reg_v2(
        sign_priv,
        &relay_id,
        transport,
        &nonce,
        &rec.node_id,
        rec.seq,
    );
    Message::RegisterSignedV2 {
        record: Box::new(rec),
        relay_id,
        transport,
        nonce,
        reg_sig,
    }
}

fn member_addr(n: usize, m: usize) -> SocketAddr {
    let k = (n * 1_000_003 + m) as u64;
    let ip = [
        10,
        ((k >> 16) & 0xff) as u8,
        ((k >> 8) & 0xff) as u8,
        (k & 0xff) as u8,
    ];
    SocketAddr::from((ip, 1024 + ((k >> 24) & 0x7fff) as u16))
}

struct Gate {
    failures: Vec<String>,
}

impl Gate {
    fn check(&mut self, ok: bool, what: String) {
        println!("  [{}] {what}", if ok { "ok" } else { "FAIL" });
        if !ok {
            self.failures.push(what);
        }
    }
}

fn main() {
    let args = parse_args();
    let mut gate = Gate { failures: vec![] };
    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    println!(
        "rendezvous_scale: {} networks on disk, {} x {} registrations",
        args.networks, args.reg_networks, args.members
    );

    // ── 1. --roots-dir ─────────────────────────────────────────────────
    let dir = args.dir.clone().unwrap_or_else(|| {
        std::env::temp_dir().join(format!("yip-rdv-scale-{}", std::process::id()))
    });
    std::fs::create_dir_all(&dir).expect("create roots dir");
    let t = Instant::now();
    for i in 0..args.networks {
        put(
            &dir,
            &format!("{}.roots", hex(&network_id(i))),
            &root_set_hex(&ca_key(i)),
        );
    }
    println!(
        "  wrote {} root-set files in {:?}",
        args.networks,
        t.elapsed()
    );

    let (rss0, _) = rss();
    let mut rd = RootsDir::new(&dir);
    let t = Instant::now();
    let (diff, stats) = rd.scan().expect("cold scan");
    let cold = t.elapsed();
    let mut server =
        RendezvousServer::new_multi_network(0, HashMap::new(), false).with_limits(Limits {
            max_registrations: (args.reg_networks * args.members)
                .max(Limits::default().max_registrations),
            max_networks: args.networks + args.reg_networks,
            ..Limits::default()
        });
    let mut refused = HashSet::new();
    for (id, keys) in &diff.upsert {
        if !server.set_network_roots(*id, keys.clone()) {
            refused.insert(*id);
        }
    }
    rd.commit(&diff, &refused);
    let (rss1, _) = rss();
    let per_network = rss1.saturating_sub(rss0) / args.networks.max(1) as u64;
    println!(
        "  cold scan: {cold:?}, {} files read, {} loaded, +{} RSS ({per_network} B/network incl. scanner cache)",
        stats.parsed,
        server.network_ids().len(),
        mib(rss1.saturating_sub(rss0))
    );
    gate.check(
        stats.parsed == args.networks,
        format!("cold scan read every file ({})", stats.parsed),
    );
    gate.check(
        diff.errors.is_empty(),
        format!("no parse errors ({})", diff.errors.len()),
    );
    gate.check(
        per_network <= 2_048,
        format!("roots memory {per_network} B/network <= 2048"),
    );

    let t = Instant::now();
    let (diff, stats) = rd.scan().expect("unchanged scan");
    let unchanged = t.elapsed();
    println!(
        "  unchanged rescan: {unchanged:?}, {} files read",
        stats.parsed
    );
    gate.check(
        stats.dir_unchanged
            && stats.parsed == 0
            && diff.upsert.is_empty()
            && diff.remove.is_empty(),
        "unchanged rescan reads nothing".to_string(),
    );
    gate.check(
        unchanged < Duration::from_millis(50),
        format!("unchanged rescan {unchanged:?} < 50ms"),
    );

    rd.full_every = 1;
    let t = Instant::now();
    let (_, stats) = rd.scan().expect("full rescan");
    let full = t.elapsed();
    println!(
        "  full re-stat rescan: {full:?}, {} files stat'ed, {} read",
        stats.files, stats.parsed
    );
    gate.check(
        stats.parsed == 0,
        "full rescan re-reads no unchanged file".to_string(),
    );
    rd.full_every = 6;

    let changed = (args.networks / 100).max(1);
    for i in 0..changed {
        // Rotate the CA key for the first 1% of networks.
        put(
            &dir,
            &format!("{}.roots", hex(&network_id(i))),
            &root_set_hex(&ca_key(i + args.networks)),
        );
    }
    let t = Instant::now();
    let (diff, stats) = rd.scan().expect("1% rescan");
    let one_pct = t.elapsed();
    let mut applied = 0;
    for (id, keys) in &diff.upsert {
        if server.set_network_roots(*id, keys.clone()) {
            applied += 1;
        }
    }
    rd.commit(&diff, &HashSet::new());
    println!(
        "  1% changed rescan: {one_pct:?}, {} files read, {applied} networks updated",
        stats.parsed
    );
    gate.check(
        stats.parsed == changed && applied == changed,
        format!("only the {changed} changed files re-read"),
    );
    if args.dir.is_none() {
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ── 2. registrations ───────────────────────────────────────────────
    // Minted and registered one network at a time, so peak memory reflects
    // the relay rather than a million records waiting to be sent.
    let total = args.reg_networks * args.members;
    let mut ids = Vec::with_capacity(total);
    let mut mint_time = Duration::ZERO;
    let mut reg_time = Duration::ZERO;
    let (rss2, _) = rss();
    for n in 0..args.reg_networks {
        let net = network_id(n + args.networks); // separate, freshly-added networks
        let ca = ca_key(n + 2 * args.networks);
        server.set_network_roots(net, vec![ca.verifying_key().to_bytes()]);
        let t = Instant::now();
        let chunk: Vec<(SocketAddr, Message, [u8; 16])> = (0..args.members)
            .map(|m| {
                let (rec, seed) = member_record(&ca, net, n, m, now_secs);
                let nid = rec.node_id;
                let src = member_addr(n, m);
                let msg = reg_v2_msg(&server, src, rec, &seed, 1);
                (src, msg, nid)
            })
            .collect();
        mint_time += t.elapsed();
        let t = Instant::now();
        for (m, (src, msg, nid)) in chunk.into_iter().enumerate() {
            ids.push((n, m, nid));
            server.handle(src, msg, 1, now_secs);
        }
        reg_time += t.elapsed();
    }
    // Steady state: the relay sweeps every 5 s, dropping rate-limit windows
    // older than 1 s (registrations live 60 s and stay).
    server.sweep(yip_rendezvous::server::RATE_WINDOW_MS + 2);
    let (rss3, _) = rss();
    println!("  minted {total} signed registrations in {mint_time:?}");
    let regs_per_sec = total as f64 / reg_time.as_secs_f64().max(1e-9);
    let registered: usize = (0..args.reg_networks)
        .map(|n| server.registrations_in(Some(network_id(n + args.networks))))
        .sum();
    // Everything the server keeps per registration once swept: the boxed
    // signed record, the registration entry, the address index, and the last
    // `seq` seen, which outlives the registration (88 B, measured).
    let per_reg = rss3.saturating_sub(rss2) / total.max(1) as u64;
    println!(
        "  RegisterSigned: {registered}/{total} in {reg_time:?} = {regs_per_sec:.0}/s on one core ({:.0} nodes at a 20 s refresh)",
        regs_per_sec * 20.0
    );
    println!(
        "  server memory for registrations: +{} ({per_reg} B/registration)",
        mib(rss3.saturating_sub(rss2))
    );
    gate.check(
        registered == total,
        format!(
            "all {total} registered (per-network quota {})",
            Limits::default().max_per_network
        ),
    );
    gate.check(
        regs_per_sec >= 2_000.0,
        format!("{regs_per_sec:.0} registrations/s >= 2000"),
    );
    // 882 with 65k registrations, 900 with 1M.
    gate.check(
        per_reg <= 1_000,
        format!("{per_reg} B/registration <= 1000"),
    );

    // Steady state: every member refreshes with a new seq and the same cert,
    // which the relay has already verified (two signature checks instead of
    // three). Minting stays outside the timed part.
    let mut refresh_time = Duration::ZERO;
    for n in 0..args.reg_networks {
        let net = network_id(n + args.networks);
        let ca = ca_key(n + 2 * args.networks);
        let chunk: Vec<(SocketAddr, Message)> = (0..args.members)
            .map(|m| {
                let (rec, seed) = member_record(&ca, net, n, m, now_secs + 1);
                let src = member_addr(n, m);
                let msg = reg_v2_msg(&server, src, rec, &seed, 25_000);
                (src, msg)
            })
            .collect();
        let t = Instant::now();
        for (src, msg) in chunk {
            server.handle(src, msg, 25_000, now_secs + 1);
        }
        refresh_time += t.elapsed();
    }
    let refresh_per_sec = total as f64 / refresh_time.as_secs_f64().max(1e-9);
    println!(
        "  refresh (cached cert): {total} in {refresh_time:?} = {refresh_per_sec:.0}/s on one core ({:.0} nodes at a 20 s refresh)",
        refresh_per_sec * 20.0
    );
    gate.check(
        refresh_per_sec >= 1.2 * regs_per_sec,
        format!(
            "cached refresh {refresh_per_sec:.0}/s >= 1.2 x first registration {regs_per_sec:.0}/s"
        ),
    );

    let t = Instant::now();
    let mut found = 0usize;
    for (n, m, _) in &ids {
        let target = ids[n * args.members + (m + 1) % args.members].2;
        let out = server.handle(
            member_addr(*n, *m),
            Message::Lookup { node: target },
            2,
            now_secs,
        );
        if out
            .iter()
            .any(|(_, msg)| matches!(msg, Message::PeerInfo { .. }))
        {
            found += 1;
        }
    }
    let lookup_time = t.elapsed();
    println!(
        "  Lookup: {found}/{} found in {lookup_time:?} = {:.0}/s",
        ids.len(),
        ids.len() as f64 / lookup_time.as_secs_f64().max(1e-9)
    );
    gate.check(
        found == ids.len(),
        "every in-network lookup answered".to_string(),
    );

    let (_, peak) = rss();
    println!("  peak RSS: {}", mib(peak));
    gate.check(
        peak <= args.max_rss_mib * 1024 * 1024,
        format!("peak RSS {} <= {} MiB", mib(peak), args.max_rss_mib),
    );

    if args.gate && !gate.failures.is_empty() {
        eprintln!("rendezvous_scale: {} budget(s) failed", gate.failures.len());
        std::process::exit(1);
    }
}
