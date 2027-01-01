//! `yip-ca` — the offline mesh CA. Generates an Ed25519 CA keypair, issues
//! member certs, and signs bootstrap root sets. Never runs as a service and
//! is never linked into `yipd`; it is a one-shot operator tool whose output
//! (certs, signed root sets) is loaded by mesh nodes via config.
#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::Read as _;
use std::net::{Ipv4Addr, SocketAddr};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::{Signer, SigningKey};
use getrandom::SysRng;
use rand_core::UnwrapErr;
use yip_membership::cert::{cert_signing_body, rootset_signing_body, Cert, RootSet};

const SECS_PER_DAY: u64 = 86_400;

fn main() -> ExitCode {
    let mut args = std::env::args();
    let _prog = args.next();
    let cmd = args.next();
    let rest: Vec<String> = args.collect();

    let result = match cmd.as_deref() {
        Some("genkey") => cmd_genkey(),
        Some("sign-cert") => cmd_sign_cert(&rest),
        Some("sign-roots") => cmd_sign_roots(&rest),
        Some("dealer-gen") => cmd_dealer_gen(&rest),
        Some("serve") => cmd_serve(&rest),
        Some("enroll") => cmd_enroll(&rest),
        Some("issue-token") => cmd_issue_token(&rest),
        Some("network-id") => cmd_network_id(&rest).map(|id| println!("{id}")),
        Some("show-cert") => cmd_show_cert(&rest),
        _ => Err(usage()),
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("{msg}");
            ExitCode::from(2)
        }
    }
}

fn usage() -> String {
    "usage: yip-ca <genkey|sign-cert|show-cert|sign-roots|dealer-gen|serve|issue-token|enroll|network-id> [args]\n\
     \n\
     yip-ca genkey\n\
     yip-ca sign-cert --member <hex32> --member-sign <hex32> --network <hex16> (--days <N> | --secs <N>) [--ca-private <hex>] [--pq-key <hex>] [--node-ipv4 <ip/cidr>] [--ipv4-pool <net/cidr> [--pool-state <file>]] [--leased-at <unix>] [--advertise-routes <cidr,...>] [--device-name <label>] [--first-issued <unix>]\n\
     yip-ca show-cert --cert <FILE>   (prints its fields; when re-issuing, copy v4_leased_at= into --leased-at and first_issued= into --first-issued)\n\
     yip-ca sign-roots --roots <file> --version <N> [--ca-private <hex>]   (file lines: <pubkey hex> <ip:port> [<pq_public hex>])\n\
     yip-ca dealer-gen --threshold <T> --signers <N> --out-dir <DIR>\n\
     yip-ca serve --role coordinator --bind <ADDR> --threshold <T> --pubkey <FILE> [--admin-pubkey <hex32>] [--max-ttl <SECS>]\n\
     yip-ca serve --role signer --coordinator <ADDR> --key <FILE> --pubkey <FILE> [--admin-pubkey <hex32>] [--max-ttl <SECS>] [--allow-unlocked-memory true]\n\
     On the coordinator and each signer, optionally add --revocations <DIR> --network <hex16> --revocation-delegate <hex32>\n\
     yip-ca issue-token --network <hex16> --node <hex32> --node-sign <hex32> [--node-ipv4 <ip/cidr>] [--valid-secs <N>] [--admin-private <hex>]\n\
     yip-ca enroll --server <ADDR> --client-key <hex32> --member <hex32> --network <hex16> (--token <hex> [--pq-key <hex>] [--days <N> | --secs <N>] | --renew <CERT_FILE>) [--out <FILE>]\n\
     yip-ca network-id --ca-public <hex32>\n\
     \n\
     network-id: derive a self-certifying network id from the CA's public key; pass it as --network.\n\
     \n\
     Exactly one of --days/--secs sets the cert's validity window: --days N\n\
     is N*86400 seconds, --secs N is exactly N seconds (overrides --days if\n\
     both are given). --secs is meant for minting short-lived certs in\n\
     revocation tests.\n\
     \n\
     If --ca-private is omitted, the CA private key hex is read from stdin.\n\
     \n\
     The online CA signs a node's first certificate only with a bootstrap\n\
     token from issue-token, signed by the key whose public half is given to\n\
     serve as --admin-pubkey (make one with genkey; without it, first\n\
     enrolment is refused). A renewal presents the node's current, still\n\
     valid certificate and keeps its tags. --max-ttl (default 30 days)\n\
     caps every certificate's lifetime; give the coordinator and all signers\n\
     the same --admin-pubkey and --max-ttl.\n\
     If --admin-private is omitted, issue-token reads the key hex from stdin.\n\
     \n\
     A signer keeps its FROST nonces in memory locked into RAM and left out of\n\
     core dumps, and refuses to start if it cannot lock them (raise\n\
     RLIMIT_MEMLOCK, e.g. LimitMEMLOCK= in systemd). --allow-unlocked-memory\n\
     true runs it anyway, with a warning."
        .to_string()
}

// --- dealer-gen -------------------------------------------------------

fn cmd_dealer_gen(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(args)?;
    let threshold: u16 = require(&flags, "threshold")?
        .parse()
        .map_err(|e| format!("bad threshold: {e}"))?;
    let signers: u16 = require(&flags, "signers")?
        .parse()
        .map_err(|e| format!("bad signers: {e}"))?;
    let out_dir = require(&flags, "out-dir")?;

    let (pubkey_package, key_packages) =
        yip_ca::threshold::dealer_generate(threshold, signers).map_err(|e| e.to_string())?;
    std::fs::create_dir_all(out_dir).map_err(|e| format!("failed to create dir {out_dir}: {e}"))?;

    let pk_json = serde_json::to_string_pretty(&pubkey_package).map_err(|e| e.to_string())?;
    std::fs::write(format!("{out_dir}/pubkey_package.json"), pk_json).map_err(|e| e.to_string())?;

    for (i, (_id, kp)) in key_packages.iter().enumerate() {
        let kp_json = serde_json::to_string_pretty(kp).map_err(|e| e.to_string())?;
        std::fs::write(format!("{out_dir}/signer_{}.json", i + 1), kp_json)
            .map_err(|e| e.to_string())?;
    }

    let root_vk = pubkey_package
        .verifying_key()
        .serialize()
        .map_err(|e| e.to_string())?;
    println!("threshold_ca_public={}", hex_encode(&root_vk));
    println!("generated {threshold}-of-{signers} keys in {out_dir}");
    Ok(())
}

// --- serve ------------------------------------------------------------

fn cmd_serve(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(args)?;
    let role = require(&flags, "role")?;
    let rt = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;

    match role {
        "coordinator" => {
            let bind_addr: SocketAddr = require(&flags, "bind")?
                .parse()
                .map_err(|e| format!("bad --bind: {e}"))?;
            let threshold: usize = require(&flags, "threshold")?
                .parse()
                .map_err(|e| format!("bad --threshold: {e}"))?;
            let pubkey_path = require(&flags, "pubkey")?;
            let pubkey_str = std::fs::read_to_string(pubkey_path)
                .map_err(|e| format!("failed to read {pubkey_path}: {e}"))?;
            let pubkey_package: frost_ed25519::keys::PublicKeyPackage =
                serde_json::from_str(&pubkey_str)
                    .map_err(|e| format!("failed to parse {pubkey_path}: {e}"))?;

            let policy = parse_serve_policy(&flags)?;
            if policy.admin_provisioning_pubkey.is_none() {
                eprintln!(
                    "warning: no --admin-pubkey: first enrolment is refused, only renewals are signed"
                );
            }

            rt.block_on(async {
                let listener = tokio::net::TcpListener::bind(bind_addr)
                    .await
                    .map_err(|e| e.to_string())?;
                println!("coordinator listening on {bind_addr} (threshold={threshold})");
                yip_ca::serve::run_coordinator(listener, threshold, pubkey_package, policy)
                    .await
                    .map_err(|e| e.to_string())
            })
        }
        "signer" => {
            let coord_addr: SocketAddr = require(&flags, "coordinator")?
                .parse()
                .map_err(|e| format!("bad --coordinator: {e}"))?;
            let key_path = require(&flags, "key")?;
            let pubkey_path = require(&flags, "pubkey")?;
            let key_str = std::fs::read_to_string(key_path)
                .map_err(|e| format!("failed to read {key_path}: {e}"))?;
            let pubkey_str = std::fs::read_to_string(pubkey_path)
                .map_err(|e| format!("failed to read {pubkey_path}: {e}"))?;

            let key_package: frost_ed25519::keys::KeyPackage = serde_json::from_str(&key_str)
                .map_err(|e| format!("failed to parse {key_path}: {e}"))?;
            let pubkey_package: frost_ed25519::keys::PublicKeyPackage =
                serde_json::from_str(&pubkey_str)
                    .map_err(|e| format!("failed to parse {pubkey_path}: {e}"))?;

            let policy = parse_serve_policy(&flags)?;

            rt.block_on(async {
                println!("signer connecting to coordinator at {coord_addr}...");
                yip_ca::serve::run_signer(coord_addr, key_package, pubkey_package, policy)
                    .await
                    .map_err(|e| e.to_string())
            })
        }
        _ => Err(format!(
            "unknown role {role:?}, expected 'coordinator' or 'signer'"
        )),
    }
}

// --- enroll -----------------------------------------------------------

fn cmd_enroll(args: &[String]) -> Result<(), String> {
    use yip_ca::enroll::{CertRequest, EnrollAuth};

    let flags = parse_flags(args)?;
    let server_addr: SocketAddr = require(&flags, "server")?
        .parse()
        .map_err(|e| format!("bad --server: {e}"))?;
    let client_key = SigningKey::from_bytes(&fixed32(
        &hex_decode(require(&flags, "client-key")?)?,
        "client-key",
    )?);
    let member_pubkey = fixed32(&hex_decode(require(&flags, "member")?)?, "member")?;
    let network_id = fixed16(&hex_decode(require(&flags, "network")?)?, "network")?;

    let (request, auth) = match (flags.get("token"), flags.get("renew")) {
        (Some(_), Some(_)) => return Err("give only one of --token and --renew".to_string()),
        (None, None) => {
            return Err("missing --token (first certificate) or --renew (renewal)".to_string())
        }
        (Some(token_hex), None) => {
            let token = yip_ca::policy::BootstrapToken::from_hex(token_hex)
                .map_err(|e| format!("bad --token: {e}"))?;
            let mut tags = Vec::new();
            if let Some(pq_hex) = flags.get("pq-key") {
                tags.push((yip_membership::cert::TAG_PQ_ENCAPS_KEY, hex_decode(pq_hex)?));
            }
            if let Some((octets, prefix)) = token.node_ipv4 {
                let mut value = octets.to_vec();
                value.push(prefix);
                tags.push((yip_membership::cert::TAG_NODE_IPV4, value));
            }
            let ttl_secs = match (flags.get("secs"), flags.get("days")) {
                (Some(secs), _) => secs.parse().map_err(|e| format!("bad --secs: {e}"))?,
                (None, Some(days)) => days
                    .parse::<u64>()
                    .map_err(|e| format!("bad --days: {e}"))?
                    .checked_mul(SECS_PER_DAY)
                    .ok_or_else(|| "--days too large".to_string())?,
                (None, None) => SECS_PER_DAY,
            };
            let request = CertRequest {
                member_pubkey,
                network_id,
                tags,
                ttl_secs,
            };
            (request, EnrollAuth::Token(token))
        }
        (None, Some(path)) => {
            let existing = read_cert_file(path)?;
            if existing.member_pubkey != member_pubkey || existing.network_id != network_id {
                return Err(format!("{path} is for a different --member or --network"));
            }
            (
                CertRequest::renewal_of(&existing),
                EnrollAuth::Renewal(existing),
            )
        }
    };

    let rt = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
    let cert = rt.block_on(yip_ca::enroll::enroll_node(
        server_addr,
        &client_key,
        request,
        auth,
    ))?;

    let mut cert_bytes = Vec::new();
    cert.encode(&mut cert_bytes);

    if let Some(out_path) = flags.get("out") {
        std::fs::write(out_path, &cert_bytes)
            .map_err(|e| format!("failed to write cert to {out_path}: {e}"))?;
        println!("wrote certificate to {out_path}");
    } else {
        println!("cert_hex={}", hex_encode(&cert_bytes));
    }

    Ok(())
}

/// Reads a certificate written by `enroll --out` (raw bytes) or printed by
/// `sign-cert` / `enroll` (hex, optionally after `cert_hex=`).
fn read_cert_file(path: &str) -> Result<Cert, String> {
    let raw = std::fs::read(path).map_err(|e| format!("failed to read {path}: {e}"))?;
    let from_hex = std::str::from_utf8(&raw)
        .ok()
        .map(|t| t.trim().trim_start_matches("cert_hex=").to_string())
        .and_then(|t| hex_decode(&t).ok());
    from_hex
        .as_deref()
        .and_then(Cert::decode)
        .or_else(|| Cert::decode(&raw))
        .ok_or_else(|| format!("{path} does not hold a certificate"))
}

// --- show-cert ----------------------------------------------------------

fn cmd_show_cert(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(args)?;
    let cert = read_cert_file(require(&flags, "cert")?)?;
    print!("{}", show_cert(&cert));
    Ok(())
}

/// A certificate's fields, one `key=value` per line. `v4_leased_at` is what
/// `sign-cert --leased-at` needs to re-issue the cert without a new lease,
/// `first_issued` what `--first-issued` needs to keep its rank for names.
fn show_cert(cert: &Cert) -> String {
    let opt = |v: Option<String>| v.unwrap_or_else(|| "none".to_string());
    let routes: Vec<String> = cert
        .advertised_routes_v4()
        .iter()
        .map(|(ip, len)| format!("{ip}/{len}"))
        .collect();
    format!(
        "member={}\nmember_sign={}\nnetwork={}\nnot_before={}\nnot_after={}\n\
         node_ipv4={}\nv4_leased_at={}\ndevice_name={}\nfirst_issued={}\n\
         advertised_routes={}\npq_key={}\n",
        hex_encode(&cert.member_pubkey),
        hex_encode(&cert.member_sign_pubkey),
        hex_encode(&cert.network_id),
        cert.not_before,
        cert.not_after,
        opt(cert.node_ipv4().map(|(ip, len)| format!("{ip}/{len}"))),
        opt(cert.v4_leased_at().map(|at| at.to_string())),
        opt(cert.device_name().map(str::to_owned)),
        opt(cert.first_issued().map(|at| at.to_string())),
        if routes.is_empty() {
            "none".to_string()
        } else {
            routes.join(",")
        },
        if cert.pq_encaps_key().is_some() {
            "yes"
        } else {
            "no"
        },
    )
}

// --- issue-token --------------------------------------------------------

fn cmd_issue_token(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(args)?;
    let network_id = fixed16(&hex_decode(require(&flags, "network")?)?, "network")?;
    let node_id = fixed32(&hex_decode(require(&flags, "node")?)?, "node")?;
    let node_sign_pubkey = fixed32(&hex_decode(require(&flags, "node-sign")?)?, "node-sign")?;
    let node_ipv4 = match flags.get("node-ipv4") {
        Some(raw) => {
            let (ip, prefix) = parse_ipv4_cidr(raw)?;
            Some((ip.octets(), prefix))
        }
        None => None,
    };
    let valid_secs: u64 = match flags.get("valid-secs") {
        Some(v) => v.parse().map_err(|e| format!("bad --valid-secs: {e}"))?,
        None => SECS_PER_DAY,
    };
    let issued_at_unix = now_secs()?;
    let not_after_unix = issued_at_unix
        .checked_add(valid_secs)
        .ok_or_else(|| "--valid-secs too large".to_string())?;
    let admin_key = load_ca_private(flags.get("admin-private").map(String::as_str))?;

    let mut token_id = [0u8; 16];
    rand_core::Rng::fill_bytes(&mut UnwrapErr(SysRng), &mut token_id);
    let mut token = yip_ca::policy::BootstrapToken {
        token_id,
        network_id,
        node_id,
        node_sign_pubkey,
        node_ipv4,
        issued_at_unix,
        not_after_unix,
        admin_signature: [0u8; 64],
    };
    token.sign(&admin_key);
    let bytes = token.encode();
    println!("token={}", hex_encode(&bytes));
    // The lease time of the token's address: a later token for the same
    // address wins it, and two issued in the same second tie (no owner).
    println!("issued_at={issued_at_unix}");
    Ok(())
}

/// `--admin-pubkey`, `--max-ttl` and `--allow-unlocked-memory` for `serve`,
/// either role (only a signer holds nonces).
fn parse_serve_policy(
    flags: &BTreeMap<String, String>,
) -> Result<yip_ca::signer_daemon::SignerPolicy, String> {
    let max_ttl_secs = match flags.get("max-ttl") {
        Some(v) => v.parse().map_err(|e| format!("bad --max-ttl: {e}"))?,
        None => 30 * SECS_PER_DAY,
    };
    let admin_provisioning_pubkey = match flags.get("admin-pubkey") {
        Some(hex) => {
            let raw = hex.strip_prefix("ca_public=").unwrap_or(hex);
            let bytes = fixed32(&hex_decode(raw)?, "admin-pubkey")?;
            Some(
                ed25519_dalek::VerifyingKey::from_bytes(&bytes)
                    .map_err(|e| format!("bad --admin-pubkey: {e}"))?,
            )
        }
        None => None,
    };
    let allow_unlocked_memory = match flags.get("allow-unlocked-memory").map(String::as_str) {
        None | Some("false") => false,
        Some("true") => true,
        Some(v) => {
            return Err(format!(
                "bad --allow-unlocked-memory {v:?}: expected true or false"
            ))
        }
    };
    let revocations = match (flags.get("revocations"), flags.get("revocation-delegate")) {
        (None, None) => None,
        (Some(dir), Some(key)) => {
            let network = fixed16(&hex_decode(require(flags, "network")?)?, "network")?;
            let delegate = fixed32(&hex_decode(key)?, "revocation-delegate")?;
            let config = yip_ca::revocation::RevocationPolicy {
                directory: dir.into(),
                network,
                delegate,
            };
            if !config.grant(0).valid_at(0) {
                return Err("invalid revocation delegate".into());
            }
            Some(config)
        }
        _ => return Err("--revocations and --revocation-delegate must be set together".into()),
    };
    Ok(yip_ca::signer_daemon::SignerPolicy {
        revocations,
        max_ttl_secs,
        admin_provisioning_pubkey,
        allow_unlocked_memory,
        ..Default::default()
    })
}

// --- genkey -----------------------------------------------------------

fn cmd_genkey() -> Result<(), String> {
    let signing_key = SigningKey::generate(&mut UnwrapErr(SysRng));
    let verifying_key = signing_key.verifying_key();
    println!("ca_private={}", hex_encode(&signing_key.to_bytes()));
    println!("ca_public={}", hex_encode(verifying_key.as_bytes()));
    Ok(())
}

// --- network-id ---------------------------------------------------------

fn cmd_network_id(args: &[String]) -> Result<String, String> {
    let flags = parse_flags(args)?;
    let raw = require(&flags, "ca-public")?;
    let bytes = hex_decode(raw).map_err(|e| format!("--ca-public: {e}"))?;
    let ca_public = fixed32(&bytes, "ca-public")?;
    Ok(hex_encode(&yip_membership::network_id::network_id_from_ca(
        &ca_public,
    )))
}

// --- sign-cert ----------------------------------------------------------

fn cmd_sign_cert(args: &[String]) -> Result<(), String> {
    let cert = sign_cert_from_args(args)?;
    let first_issued = cert.first_issued().unwrap_or(cert.not_before);
    if parse_flags(args)?.contains_key("first-issued") {
        eprintln!(
            "first issued, for device names: {} (first_issued={first_issued})",
            utc_date(first_issued)
        );
    } else {
        eprintln!("{}", new_for_names_note(first_issued));
    }
    let mut buf = Vec::new();
    cert.encode(&mut buf);
    println!("{}", hex_encode(&buf));
    Ok(())
}

/// Said when `--first-issued` is not given, on stderr: stdout is the cert.
fn new_for_names_note(first_issued: u64) -> String {
    format!(
        "note: no --first-issued: this certificate counts as newly issued for device names \
         ({}, first_issued={first_issued}), so a member with an older one wins a contested name. \
         To re-issue a certificate, pass the old one's first_issued= from `yip-ca show-cert`, \
         or its not_before= if that says none.",
        utc_date(first_issued)
    )
}

/// The UTC day of a Unix time, `YYYY-MM-DD`.
fn utc_date(unix: u64) -> String {
    let leap = |y: u64| y.is_multiple_of(4) && (!y.is_multiple_of(100) || y.is_multiple_of(400));
    // The calendar repeats every 400 years (146,097 days).
    let days = unix / 86_400;
    let mut year = 1970 + days / 146_097 * 400;
    let mut left = days % 146_097;
    // Fewer days are left than 400 years have, so this always ends in `break`.
    for _ in 0..400 {
        let len = if leap(year) { 366 } else { 365 };
        if left < len {
            break;
        }
        left -= len;
        year += 1;
    }
    let feb = if leap(year) { 29 } else { 28 };
    let mut month = 1;
    for len in [31, feb, 31, 30, 31, 30, 31, 31, 30, 31, 30] {
        if left < len {
            break;
        }
        left -= len;
        month += 1;
    }
    format!("{year:04}-{month:02}-{:02}", left + 1)
}

fn sign_cert_from_args(args: &[String]) -> Result<Cert, String> {
    let flags = parse_flags(args)?;
    let member_pubkey = fixed32(&hex_decode(require(&flags, "member")?)?, "member")?;
    let member_sign_pubkey = fixed32(&hex_decode(require(&flags, "member-sign")?)?, "member-sign")?;
    let network_id = fixed16(&hex_decode(require(&flags, "network")?)?, "network")?;
    let ca_key = load_ca_private(flags.get("ca-private").map(String::as_str))?;

    let not_before = now_secs()?;
    // `--secs`, when present, overrides `--days`: an exact-seconds validity
    // window instead of a whole-days one. Used to mint short-lived certs for
    // revocation tests. Exactly one of the two must be given.
    let validity = match (flags.get("secs"), flags.get("days")) {
        (Some(secs_str), _) => secs_str
            .parse::<u64>()
            .map_err(|e| format!("bad --secs {secs_str:?}: {e}"))?,
        (None, Some(days_str)) => {
            let days: u64 = days_str
                .parse()
                .map_err(|e| format!("bad --days {days_str:?}: {e}"))?;
            days.checked_mul(SECS_PER_DAY)
                .ok_or_else(|| "--days too large: overflow computing validity window".to_string())?
        }
        (None, None) => return Err("missing required --days (or --secs)".to_string()),
    };
    let not_after = not_before
        .checked_add(validity)
        .ok_or_else(|| "validity window too large: overflow computing not_after".to_string())?;

    let mut tags = Vec::new();
    if let Some(pq_hex) = flags.get("pq-key") {
        let pq_bytes = hex_decode(pq_hex)?;
        tags.push((yip_membership::cert::TAG_PQ_ENCAPS_KEY, pq_bytes));
    }

    let leased_at = parse_leased_at(
        flags.get("leased-at").map(String::as_str),
        flags.contains_key("node-ipv4") || flags.contains_key("ipv4-pool"),
        not_before,
    )?;
    let first_issued =
        parse_first_issued(flags.get("first-issued").map(String::as_str), not_before)?;
    let node_ipv4 = match (flags.get("node-ipv4"), flags.get("ipv4-pool")) {
        (Some(_), Some(_)) => {
            return Err("cannot specify both --node-ipv4 and --ipv4-pool".to_string());
        }
        (Some(raw), None) => Some(parse_ipv4_cidr(raw)?),
        (None, Some(pool_raw)) => {
            let pool = parse_ipv4_cidr(pool_raw)?;
            let state_path = flags
                .get("pool-state")
                .map(String::as_str)
                .unwrap_or(".yip-ca-ipv4-pool.txt");
            let member_hex = hex_encode(&member_pubkey);
            let allocated = allocate_from_pool(pool, &member_hex, state_path)?;
            eprintln!("allocated node_ipv4={}/{}", allocated.0, allocated.1);
            Some(allocated)
        }
        (None, None) => None,
    };

    let advertised_routes = match flags.get("advertise-routes") {
        Some(raw) => raw
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(parse_ipv4_cidr)
            .collect::<Result<Vec<_>, _>>()?,
        None => Vec::new(),
    };

    let mut cert = Cert {
        version: 1,
        member_pubkey,
        member_sign_pubkey,
        network_id,
        not_before,
        not_after,
        tags,
        ca_sig: [0u8; 64],
    };
    if let Some((ip4, prefix)) = node_ipv4 {
        cert.set_node_ipv4(ip4, prefix);
        cert.set_v4_leased_at(leased_at.unwrap_or(not_before));
    }
    if !advertised_routes.is_empty() {
        cert.set_advertised_routes_v4(&advertised_routes);
    }
    if let Some(device_name) = flags.get("device-name") {
        cert.set_device_name(device_name)
            .map_err(|e| format!("invalid --device-name: {e}"))?;
        yip_membership::validate_own_label(device_name, &yip_membership::node_id(&member_pubkey))
            .map_err(|e| format!("invalid --device-name: {e}"))?;
    }
    cert.set_first_issued(first_issued);
    let sig = ca_key.sign(&cert_signing_body(&cert));
    cert.ca_sig = sig.to_bytes();

    Ok(cert)
}

/// `--leased-at`: keep an address's original lease time when re-issuing its
/// cert offline, so the re-issue does not count as a new lease. Needs an
/// address, and may not be after the cert's start (`not_before`), where mesh
/// peers would ignore it.
fn parse_leased_at(
    raw: Option<&str>,
    has_ipv4: bool,
    not_before: u64,
) -> Result<Option<u64>, String> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    if !has_ipv4 {
        return Err("--leased-at needs --node-ipv4 or --ipv4-pool".to_string());
    }
    let at: u64 = raw
        .parse()
        .map_err(|e| format!("bad --leased-at {raw:?}: {e}"))?;
    if at > not_before {
        return Err(format!(
            "--leased-at {at} is after the certificate's start {not_before}"
        ));
    }
    Ok(Some(at))
}

/// `--first-issued`: keep a member's rank for contested device names when
/// re-issuing its cert offline. Without it the cert is newly issued: its
/// start, `not_before`, which this may not be after.
fn parse_first_issued(raw: Option<&str>, not_before: u64) -> Result<u64, String> {
    let Some(raw) = raw else {
        return Ok(not_before);
    };
    if raw == "none" {
        return Err(
            "--first-issued none: the old certificate does not say when it was first issued; \
             pass its not_before= from `yip-ca show-cert`"
                .to_string(),
        );
    }
    let at: u64 = raw
        .parse()
        .map_err(|e| format!("bad --first-issued {raw:?}: {e}"))?;
    if at == 0 {
        return Err("--first-issued 0 is not a time: give Unix seconds".to_string());
    }
    if at > not_before {
        return Err(format!(
            "--first-issued {at} is after the certificate's start {not_before}"
        ));
    }
    Ok(at)
}

// --- sign-roots ---------------------------------------------------------

fn cmd_sign_roots(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(args)?;
    let roots_path = require(&flags, "roots")?;
    let version_str = require(&flags, "version")?;
    let version: u64 = version_str
        .parse()
        .map_err(|e| format!("bad --version {version_str:?}: {e}"))?;
    let ca_key = load_ca_private(flags.get("ca-private").map(String::as_str))?;

    let contents = std::fs::read_to_string(roots_path)
        .map_err(|e| format!("failed to read roots file {roots_path:?}: {e}"))?;
    let (roots, pq_keys) = parse_roots_file(&contents)?;

    let mut rootset = RootSet {
        pq_keys,
        roots,
        version,
        ca_sig: [0u8; 64],
    };
    let sig = ca_key.sign(&rootset_signing_body(&rootset));
    rootset.ca_sig = sig.to_bytes();

    let mut buf = Vec::new();
    rootset.encode(&mut buf);
    println!("{}", hex_encode(&buf));
    Ok(())
}

/// Roots and their ML-KEM keys from a roots file: one root per line,
/// `<x25519 pubkey hex> <ip:port> [<ml-kem public key hex>]` (#513).
type ParsedRoots = (
    Vec<([u8; 32], SocketAddr)>,
    std::collections::BTreeMap<[u8; 32], Vec<u8>>,
);

fn parse_roots_file(contents: &str) -> Result<ParsedRoots, String> {
    let mut roots = Vec::new();
    let mut pq_keys = std::collections::BTreeMap::new();
    for (idx, raw_line) in contents.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields = line.split_whitespace();
        let pk_hex = fields
            .next()
            .ok_or_else(|| format!("roots file line {line_no}: missing pubkey field"))?;
        let addr_str = fields
            .next()
            .ok_or_else(|| format!("roots file line {line_no}: missing address field"))?;
        let pq_hex = fields.next();
        if fields.next().is_some() {
            return Err(format!("roots file line {line_no}: too many fields"));
        }
        let pk = fixed32(&hex_decode(pk_hex)?, "root pubkey")?;
        if roots.iter().any(|(seen, _)| *seen == pk) {
            return Err(format!(
                "roots file line {line_no}: root {pk_hex} listed twice"
            ));
        }
        let addr: SocketAddr = addr_str
            .parse()
            .map_err(|e| format!("roots file line {line_no}: bad address {addr_str:?}: {e}"))?;
        if let Some(pq_hex) = pq_hex {
            let key = hex_decode(pq_hex)
                .map_err(|e| format!("roots file line {line_no}: bad ML-KEM key: {e}"))?;
            if !yip_membership::cert::PQ_KEY_LENS.contains(&key.len()) {
                return Err(format!(
                    "roots file line {line_no}: ML-KEM key is {} bytes; expected 800, 1184 or 1568 \
                     (the pq_public value `yipd --genkey` prints)",
                    key.len()
                ));
            }
            pq_keys.insert(pk, key);
        }
        roots.push((pk, addr));
    }
    Ok((roots, pq_keys))
}

// --- shared helpers -------------------------------------------------------

fn load_ca_private(arg: Option<&str>) -> Result<SigningKey, String> {
    let raw = match arg {
        Some(s) => s.to_string(),
        None => {
            let mut buf = String::new();
            std::io::stdin()
                .read_to_string(&mut buf)
                .map_err(|e| format!("failed to read CA private key from stdin: {e}"))?;
            buf.lines()
                .next()
                .ok_or_else(|| "stdin was empty".to_string())?
                .trim()
                .to_string()
        }
    };
    let raw = raw.strip_prefix("ca_private=").unwrap_or(&raw);
    let bytes = fixed32(&hex_decode(raw)?, "ca-private")?;
    Ok(SigningKey::from_bytes(&bytes))
}

fn now_secs() -> Result<u64, String> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| format!("system clock is before the Unix epoch: {e}"))
        .map(|d| d.as_secs())
}

fn parse_flags(args: &[String]) -> Result<BTreeMap<String, String>, String> {
    let mut map = BTreeMap::new();
    let mut i = 0;
    while i < args.len() {
        let key = &args[i];
        let Some(name) = key.strip_prefix("--") else {
            return Err(format!(
                "unexpected argument {key:?} (flags must start with --)"
            ));
        };
        let value = args
            .get(i + 1)
            .ok_or_else(|| format!("missing value for --{name}"))?;
        map.insert(name.to_string(), value.clone());
        i += 2;
    }
    Ok(map)
}

fn require<'a>(flags: &'a BTreeMap<String, String>, key: &str) -> Result<&'a str, String> {
    flags
        .get(key)
        .map(String::as_str)
        .ok_or_else(|| format!("missing required --{key}"))
}

fn fixed32(bytes: &[u8], what: &str) -> Result<[u8; 32], String> {
    <[u8; 32]>::try_from(bytes).map_err(|_| {
        format!(
            "--{what} must be 32 bytes (64 hex chars), got {}",
            bytes.len()
        )
    })
}

fn fixed16(bytes: &[u8], what: &str) -> Result<[u8; 16], String> {
    <[u8; 16]>::try_from(bytes).map_err(|_| {
        format!(
            "--{what} must be 16 bytes (32 hex chars), got {}",
            bytes.len()
        )
    })
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    let s = s.trim();
    if !s.len().is_multiple_of(2) {
        return Err(format!("odd-length hex string: {s:?}"));
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let mut chars = s.chars();
    while let (Some(a), Some(b)) = (chars.next(), chars.next()) {
        let mut byte_str = String::with_capacity(2);
        byte_str.push(a);
        byte_str.push(b);
        let byte = u8::from_str_radix(&byte_str, 16)
            .map_err(|e| format!("bad hex byte {byte_str:?} in {s:?}: {e}"))?;
        out.push(byte);
    }
    Ok(out)
}

fn parse_ipv4_cidr(raw: &str) -> Result<(Ipv4Addr, u8), String> {
    let trimmed = raw.trim();
    let (ip_str, prefix_str) = trimmed
        .split_once('/')
        .ok_or_else(|| format!("invalid IPv4 CIDR {trimmed:?}: expected <ip>/<prefix>"))?;
    let ip: Ipv4Addr = ip_str
        .trim()
        .parse()
        .map_err(|e| format!("invalid IPv4 address {ip_str:?}: {e}"))?;
    let prefix: u8 = prefix_str
        .trim()
        .parse()
        .map_err(|e| format!("invalid IPv4 prefix length {prefix_str:?}: {e}"))?;
    if prefix > 32 {
        return Err(format!(
            "invalid IPv4 prefix length {prefix}: must be 0..=32"
        ));
    }
    Ok((ip, prefix))
}

fn allocate_from_pool(
    pool: (Ipv4Addr, u8),
    member_hex: &str,
    state_path: &str,
) -> Result<(Ipv4Addr, u8), String> {
    let (net_ip, prefix) = pool;
    let mask = if prefix == 0 {
        0u32
    } else if prefix >= 32 {
        u32::MAX
    } else {
        u32::MAX << (32 - prefix)
    };
    let net_u32 = u32::from(net_ip) & mask;
    let bcast_u32 = net_u32 | !mask;
    let (first_host, last_host) = if prefix >= 31 {
        (net_u32, bcast_u32)
    } else {
        (net_u32 + 1, bcast_u32 - 1)
    };

    let mut entries: Vec<(String, Ipv4Addr, u8)> = Vec::new();
    if let Ok(content) = std::fs::read_to_string(state_path) {
        for line in content.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some((m, cidr)) = line.split_once('=') {
                if let Ok((ip, p)) = parse_ipv4_cidr(cidr) {
                    if m.trim() == member_hex {
                        return Ok((ip, p));
                    }
                    entries.push((m.trim().to_string(), ip, p));
                }
            }
        }
    }

    let mut candidate = first_host;
    while candidate <= last_host {
        let ip = Ipv4Addr::from(candidate);
        if !entries.iter().any(|(_, used, _)| *used == ip) {
            entries.push((member_hex.to_string(), ip, prefix));
            let mut out = String::new();
            for (m, used, p) in &entries {
                let _ = writeln!(out, "{m}={used}/{p}");
            }
            std::fs::write(state_path, out)
                .map_err(|e| format!("failed to write pool state {state_path:?}: {e}"))?;
            return Ok((ip, prefix));
        }
        if candidate == u32::MAX {
            break;
        }
        candidate += 1;
    }
    Err(format!("IPv4 pool {net_ip}/{prefix} is exhausted"))
}

#[cfg(test)]
mod tests {
    #[test]
    fn show_cert_prints_the_lease_time() {
        let mut cert = yip_membership::cert::Cert {
            version: 1,
            member_pubkey: [1; 32],
            member_sign_pubkey: [2; 32],
            network_id: [3; 16],
            not_before: 500,
            not_after: 900,
            tags: vec![],
            ca_sig: [0; 64],
        };
        let out = super::show_cert(&cert);
        assert!(out.contains("not_before=500\n"), "{out}");
        assert!(out.contains("not_after=900\n"), "{out}");
        assert!(out.contains("node_ipv4=none\n"), "{out}");
        assert!(out.contains("v4_leased_at=none\n"), "{out}");
        assert!(out.contains("device_name=none\n"), "{out}");
        assert!(out.contains("first_issued=none\n"), "{out}");
        assert!(out.contains("advertised_routes=none\n"), "{out}");
        assert!(out.contains("pq_key=no\n"), "{out}");
        cert.set_node_ipv4(std::net::Ipv4Addr::new(10, 0, 0, 5), 24);
        cert.set_v4_leased_at(123);
        cert.set_first_issued(45);
        cert.set_device_name("web").unwrap();
        cert.set_advertised_routes_v4(&[(std::net::Ipv4Addr::new(192, 168, 1, 0), 24)]);
        cert.tags
            .push((yip_membership::cert::TAG_PQ_ENCAPS_KEY, vec![1; 800]));
        let out = super::show_cert(&cert);
        assert!(
            out.contains(&format!("member={}\n", "01".repeat(32))),
            "{out}"
        );
        assert!(
            out.contains(&format!("member_sign={}\n", "02".repeat(32))),
            "{out}"
        );
        assert!(
            out.contains(&format!("network={}\n", "03".repeat(16))),
            "{out}"
        );
        assert!(out.contains("node_ipv4=10.0.0.5/24\n"), "{out}");
        assert!(out.contains("v4_leased_at=123\n"), "{out}");
        assert!(out.contains("device_name=web\n"), "{out}");
        assert!(out.contains("first_issued=45\n"), "{out}");
        assert!(out.contains("advertised_routes=192.168.1.0/24\n"), "{out}");
        assert!(out.contains("pq_key=yes\n"), "{out}");
    }

    #[test]
    fn leased_at_needs_an_address_and_is_not_after_the_start() {
        use super::parse_leased_at;
        assert_eq!(parse_leased_at(None, false, 100), Ok(None));
        assert_eq!(parse_leased_at(Some("100"), true, 100), Ok(Some(100)));
        assert_eq!(parse_leased_at(Some("7"), true, 100), Ok(Some(7)));
        assert!(parse_leased_at(Some("101"), true, 100)
            .unwrap_err()
            .contains("after the certificate's start"));
        assert!(parse_leased_at(Some("7"), false, 100)
            .unwrap_err()
            .contains("needs --node-ipv4"));
        assert!(parse_leased_at(Some("x"), true, 100).is_err());
    }

    #[test]
    fn a_root_listed_twice_is_refused() {
        let pk = "11".repeat(32);
        let err = parse_roots_file(&format!("{pk} 192.0.2.1:4000\n{pk} 192.0.2.2:4000\n"))
            .expect_err("duplicate root");
        assert!(err.contains("line 2") && err.contains("twice"), "{err}");
    }

    use super::*;

    #[test]
    fn test_ipv4_pool_allocator_sequential_and_idempotent() {
        let dir = std::env::temp_dir().join(format!("yip-ca-pool-test-{}", std::process::id()));
        let _ = std::fs::remove_file(&dir);
        let path = dir.to_string_lossy().to_string();
        let pool = parse_ipv4_cidr("10.42.0.0/30").unwrap();

        let a1 = allocate_from_pool(pool, "aaaa", &path).unwrap();
        assert_eq!(a1, (Ipv4Addr::new(10, 42, 0, 1), 30));

        // Idempotent for same member
        let a1_again = allocate_from_pool(pool, "aaaa", &path).unwrap();
        assert_eq!(a1_again, a1);

        // Next member gets .2
        let a2 = allocate_from_pool(pool, "bbbb", &path).unwrap();
        assert_eq!(a2, (Ipv4Addr::new(10, 42, 0, 2), 30));

        // /30 only has .1 and .2 as usable hosts; third fails
        let err = allocate_from_pool(pool, "cccc", &path).unwrap_err();
        assert!(err.contains("exhausted"));

        let _ = std::fs::remove_file(&dir);
    }

    fn flags(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect()
    }

    #[test]
    fn network_id_prints_the_derived_id() {
        let args = |k: String| vec!["--ca-public".to_string(), k];
        let got = cmd_network_id(&args(hex_encode(&[7u8; 32]))).unwrap();
        let want = hex_encode(&yip_membership::network_id::network_id_from_ca(&[7u8; 32]));
        assert_eq!(got, want);
        assert_eq!(got.len(), 32);
        let err = cmd_network_id(&args("a".repeat(63))).unwrap_err();
        assert!(err.contains("--ca-public"), "{err}");
        let err = cmd_network_id(&args("ab".repeat(31))).unwrap_err();
        assert!(err.contains("--ca-public"), "{err}");
        assert!(cmd_network_id(&[]).unwrap_err().contains("--ca-public"));
    }

    #[test]
    fn serve_policy_requires_complete_delegation_flags() {
        let default = parse_serve_policy(&flags(&[])).unwrap();
        assert!(default.revocations.is_none());
        let key = SigningKey::from_bytes(&[30; 32]);
        let delegate = hex_encode(&key.verifying_key().to_bytes());
        let network = hex_encode(&[4; 16]);
        let mut args = flags(&[("revocations", "/tmp/mesh")]);
        assert!(parse_serve_policy(&args).is_err());
        args.insert("revocation-delegate".into(), delegate);
        assert!(parse_serve_policy(&args).is_err());
        args.insert("network".into(), network);
        let policy = parse_serve_policy(&args).unwrap().revocations.unwrap();
        assert_eq!(policy.network, [4; 16]);
        assert_eq!(policy.delegate, key.verifying_key().to_bytes());
        args.insert("revocation-delegate".into(), hex_encode(&[0; 32]));
        assert!(parse_serve_policy(&args).is_err());
    }

    #[test]
    fn serve_policy_defaults_to_30_days_and_no_admin_key() {
        let p = parse_serve_policy(&flags(&[])).unwrap();
        assert_eq!(p.max_ttl_secs, 30 * 86_400);
        assert!(p.admin_provisioning_pubkey.is_none());
    }

    #[test]
    fn serve_policy_reads_max_ttl_and_admin_key() {
        let admin = SigningKey::from_bytes(&[2; 32]).verifying_key();
        let hex = hex_encode(admin.as_bytes());
        let p = parse_serve_policy(&flags(&[("max-ttl", "3600"), ("admin-pubkey", &hex)])).unwrap();
        assert_eq!(p.max_ttl_secs, 3_600);
        assert_eq!(p.admin_provisioning_pubkey, Some(admin));
        // genkey's `ca_public=` line works as-is.
        let prefixed = format!("ca_public={hex}");
        let p = parse_serve_policy(&flags(&[("admin-pubkey", &prefixed)])).unwrap();
        assert_eq!(p.admin_provisioning_pubkey, Some(admin));
    }

    #[test]
    fn serve_policy_locks_nonce_memory_unless_told_not_to() {
        assert!(
            !parse_serve_policy(&flags(&[]))
                .unwrap()
                .allow_unlocked_memory
        );
        let p = parse_serve_policy(&flags(&[("allow-unlocked-memory", "true")])).unwrap();
        assert!(p.allow_unlocked_memory);
        let p = parse_serve_policy(&flags(&[("allow-unlocked-memory", "false")])).unwrap();
        assert!(!p.allow_unlocked_memory);
        assert!(parse_serve_policy(&flags(&[("allow-unlocked-memory", "yes")])).is_err());
    }

    #[test]
    fn serve_policy_rejects_bad_values() {
        assert!(parse_serve_policy(&flags(&[("max-ttl", "abc")])).is_err());
        assert!(parse_serve_policy(&flags(&[("admin-pubkey", "abcd")])).is_err());
    }

    #[test]
    fn sign_cert_device_name_and_first_issued_tags() {
        let ca_key = SigningKey::from_bytes(&[0x11; 32]);
        let ca_pub = ca_key.verifying_key().to_bytes();
        let member = [0x22; 32];
        let member_sign = [0x33; 32];
        let net = [0x44; 16];

        let base_args = vec![
            "--member".to_string(),
            hex_encode(&member),
            "--member-sign".to_string(),
            hex_encode(&member_sign),
            "--network".to_string(),
            hex_encode(&net),
            "--secs".to_string(),
            "3600".to_string(),
            "--ca-private".to_string(),
            hex_encode(&ca_key.to_bytes()),
        ];

        // With --device-name (uppercase input normalized on wire)
        let mut args_with_name = base_args.clone();
        args_with_name.push("--device-name".to_string());
        args_with_name.push("Web-01".to_string());
        let cert = sign_cert_from_args(&args_with_name).unwrap();
        assert_eq!(cert.device_name(), Some("web-01"));
        assert_eq!(cert.first_issued(), Some(cert.not_before));
        yip_membership::verify_cert(&cert, &[ca_pub], &net, &member, cert.not_before, 0).unwrap();

        // Without --device-name, TAG_FIRST_ISSUED is still embedded
        let cert_no_name = sign_cert_from_args(&base_args).unwrap();
        assert_eq!(cert_no_name.device_name(), None);
        assert_eq!(cert_no_name.first_issued(), Some(cert_no_name.not_before));
        yip_membership::verify_cert(
            &cert_no_name,
            &[ca_pub],
            &net,
            &member,
            cert_no_name.not_before,
            0,
        )
        .unwrap();

        // Invalid and reserved --device-name labels are rejected
        for bad in ["bad_name", "-leading", "", "wpad", "localhost", "xn--abc"] {
            let mut bad_args = base_args.clone();
            bad_args.push("--device-name".to_string());
            bad_args.push(bad.to_string());
            let err = sign_cert_from_args(&bad_args).unwrap_err();
            assert!(
                err.contains("invalid --device-name"),
                "expected invalid --device-name error for {bad:?}, got {err:?}"
            );
        }
    }

    /// The CA signs no name that is another node's `node-<hex>`; the
    /// member's own is fine.
    #[test]
    fn sign_cert_refuses_another_nodes_fallback_name() {
        let member = [0x22; 32];
        let sign = |name: String| {
            let hex = |b: &[u8]| hex_encode(b);
            sign_cert_from_args(&[
                "--member".into(),
                hex(&member),
                "--member-sign".into(),
                hex(&[0x33; 32]),
                "--network".into(),
                hex(&[0x44; 16]),
                "--secs".into(),
                "3600".into(),
                "--ca-private".into(),
                hex(&[0x11; 32]),
                "--device-name".into(),
                name,
            ])
        };
        let own = yip_membership::fallback_device_name(&yip_membership::node_id(&member));
        assert_eq!(sign(own.clone()).unwrap().device_name(), Some(own.as_str()));
        let other = yip_membership::fallback_device_name(&yip_membership::node_id(&[0x55; 32]));
        let err = sign(other).unwrap_err();
        assert!(err.contains("invalid --device-name"), "{err}");
    }

    #[test]
    fn first_issued_is_the_start_or_earlier() {
        use super::parse_first_issued;
        assert_eq!(parse_first_issued(None, 100), Ok(100));
        assert_eq!(parse_first_issued(Some("100"), 100), Ok(100));
        assert_eq!(parse_first_issued(Some("7"), 100), Ok(7));
        assert!(parse_first_issued(Some("101"), 100)
            .unwrap_err()
            .contains("after the certificate's start"));
        assert!(parse_first_issued(Some("x"), 100).is_err());
        assert!(parse_first_issued(Some("0"), 100)
            .unwrap_err()
            .contains("not a time"));
        assert_eq!(parse_first_issued(Some("1"), 100), Ok(1));
        assert!(parse_first_issued(Some("none"), 100)
            .unwrap_err()
            .contains("pass its not_before="));
    }

    #[test]
    fn utc_date_knows_the_calendar() {
        for (unix, want) in [
            (0, "1970-01-01"),
            (86_399, "1970-01-01"),
            (86_400, "1970-01-02"),
            (951_782_400, "2000-02-29"),
            (951_868_800, "2000-03-01"),
            (1_700_000_000, "2023-11-14"),
            (1_704_067_199, "2023-12-31"),
            (1_704_067_200, "2024-01-01"),
            (1_735_603_200, "2024-12-31"),
            (4_107_542_399, "2100-02-28"),
            (4_107_542_400, "2100-03-01"),
            (12_622_780_800, "2370-01-01"),
        ] {
            assert_eq!(super::utc_date(unix), want, "{unix}");
        }
    }

    #[test]
    fn usage_documents_device_name_flag() {
        let text = usage();
        assert!(text.contains("--first-issued"));
        assert!(text.contains("--device-name"));
    }
}
