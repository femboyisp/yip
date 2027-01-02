//! `yipd peer`, `yipd cert` and `yipd fec` against a scripted control
//! socket: the exact requests sent, stdout, stderr and exit status of the
//! real binary (#437). The same paths are unit-tested in process in
//! `src/main.rs`, where cargo-mutants can see them; these tests pin the
//! bytes the binary prints, so moving code in process keeps them.
#![cfg(unix)]

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::process::Command;
use std::sync::{Arc, Mutex};

const GREEN_TICK: &str = "\x1b[1;32m✓\x1b[0m";
const RED_CROSS: &str = "\x1b[1;31m✗\x1b[0m";

struct Run {
    requests: Vec<serde_json::Value>,
    success: bool,
    stdout: String,
    stderr: String,
}

/// Runs `yipd ARGS -c SOCKET` against a daemon that answers each request
/// with `reply` (the same for every connection).
fn run(name: &str, args: &[&str], reply: &'static str) -> Run {
    let dir = std::env::temp_dir().join(format!("yipd-cli-sub-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path: PathBuf = dir.join("ctl.sock");
    let _ = std::fs::remove_file(&path);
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
            seen.lock()
                .unwrap()
                .push(serde_json::from_str::<serde_json::Value>(line.trim()).unwrap());
            let mut w = stream;
            let _ = w.write_all(format!("{reply}\n").as_bytes());
        }
    });
    let out = Command::new(env!("CARGO_BIN_EXE_yipd"))
        .args(args)
        .arg("-c")
        .arg(&path)
        .output()
        .expect("run yipd");
    let _ = std::fs::remove_dir_all(&dir);
    let requests = requests.lock().unwrap().clone();
    Run {
        requests,
        success: out.status.success(),
        stdout: String::from_utf8(out.stdout).unwrap(),
        stderr: String::from_utf8(out.stderr).unwrap(),
    }
}

fn json(s: &str) -> serde_json::Value {
    serde_json::from_str(s).unwrap()
}

const ACK: &str = r#"{"ok":true,"message":"done it"}"#;
const ERR: &str = r#"{"ok":false,"error":"no such peer","code":"failed"}"#;
const KEY: &str = "0404040404040404040404040404040404040404040404040404040404040404";

#[test]
fn peer_add_sends_every_field_and_prints_the_ack() {
    let r = run(
        "peer-add",
        &[
            "peer",
            "add",
            KEY,
            "192.0.2.1:51820",
            "tls",
            "--alias",
            "pal",
        ],
        ACK,
    );
    assert_eq!(
        r.requests,
        [json(&format!(
            r#"{{"cmd":"add_peer","public_key":"{KEY}","endpoint":"192.0.2.1:51820","transport":"tls","alias":"pal","pq_public_key":null}}"#
        ))]
    );
    assert!(r.success, "{}", r.stderr);
    assert_eq!(r.stdout, format!("{GREEN_TICK} done it\n"));
    assert_eq!(r.stderr, "");
}

#[test]
fn peer_add_dispatches_transport_as_an_option() {
    let r = run(
        "peer-add-flag",
        &["peer", "add", KEY, "192.0.2.1:51820", "--transport", "quic"],
        ACK,
    );
    assert!(r.success, "{}", r.stderr);
    assert_eq!(r.requests.len(), 1);
    assert_eq!(r.requests[0]["cmd"], "add_peer");
    assert_eq!(r.requests[0]["transport"], "quic");
    assert_eq!(r.requests[0]["endpoint"], "192.0.2.1:51820");
}

#[test]
fn peer_add_reports_the_daemons_error_as_the_exit_error() {
    let r = run("peer-add-err", &["peer", "add", KEY], ERR);
    assert!(!r.success);
    assert_eq!(r.stdout, "");
    assert_eq!(
        r.stderr,
        "Error: Custom { kind: Other, error: \"no such peer\" }\n"
    );
}

#[test]
fn peer_add_without_a_key_prints_usage() {
    let r = run("peer-add-usage", &["peer", "add"], ACK);
    assert!(r.requests.is_empty());
    assert!(!r.success);
    assert_eq!(r.stdout, "");
    assert_eq!(
        r.stderr,
        "Usage: yipctl peer add <PUBLIC_KEY> [ENDPOINT] [TRANSPORT]\n\
         Error: Custom { kind: InvalidInput, error: \"missing public key\" }\n"
    );
}

#[test]
fn peer_rm_sends_the_key_and_prints_the_ack() {
    let r = run("peer-rm", &["peer", "rm", KEY], ACK);
    assert_eq!(
        r.requests,
        [json(&format!(
            r#"{{"cmd":"remove_peer","public_key":"{KEY}"}}"#
        ))]
    );
    assert!(r.success);
    assert_eq!(r.stdout, format!("{GREEN_TICK} done it\n"));
    assert_eq!(r.stderr, "");
}

#[test]
fn peer_rm_reports_the_daemons_error_as_the_exit_error() {
    let r = run("peer-rm-err", &["peer", "rm", KEY], ERR);
    assert!(!r.success);
    assert_eq!(r.stdout, "");
    assert_eq!(
        r.stderr,
        "Error: Custom { kind: Other, error: \"no such peer\" }\n"
    );
}

#[test]
fn peer_set_transport_reports_a_refusal_as_the_exit_error() {
    // #565: a refused switch (unknown peer, no carriers, obf_psk) must not
    // look like a success to a script.
    let r = run("peer-tr-err", &["peer", "set-transport", KEY, "quic"], ERR);
    assert!(!r.success);
    assert_eq!(r.stdout, "");
    assert_eq!(
        r.stderr,
        "Error: Custom { kind: Other, error: \"no such peer\" }\n"
    );
}

#[test]
fn peer_set_transport_joins_the_rest_of_the_line() {
    let r = run(
        "peer-tr",
        &["peer", "set-transport", KEY, "tls", "sni=example.org"],
        ACK,
    );
    assert_eq!(
        r.requests,
        [json(&format!(
            r#"{{"cmd":"set_transport","public_key":"{KEY}","transport":"tls sni=example.org"}}"#
        ))]
    );
    assert!(r.success);
    assert_eq!(r.stdout, format!("{GREEN_TICK} done it\n"));
}

#[test]
fn peer_usage_errors() {
    let r = run("peer-rm-usage", &["peer", "rm"], ACK);
    assert!(!r.success);
    assert_eq!(
        r.stderr,
        "Usage: yipctl peer rm <PUBLIC_KEY>\n\
         Error: Custom { kind: InvalidInput, error: \"missing public key\" }\n"
    );
    let r = run("peer-tr-usage", &["peer", "set-transport", KEY], ACK);
    assert!(!r.success);
    assert_eq!(
        r.stderr,
        "Usage: yipctl peer set-transport <PUBLIC_KEY> <TRANSPORT>\n\
         Error: Custom { kind: InvalidInput, error: \"missing parameters\" }\n"
    );
    let r = run("peer-bogus", &["peer", "bogus"], ACK);
    assert!(r.requests.is_empty());
    assert!(!r.success);
    assert_eq!(
        r.stderr,
        "Unknown peer action: bogus\n\
         Error: Custom { kind: InvalidInput, error: \"unknown peer action\" }\n"
    );
}

const CERT_STATUS: &str = r#"{"ok":true,"not_before":10,"not_after":4242,"ttl_remaining_secs":4000,"renewal_threshold_secs":2968,"is_threshold_ca":true,"renewal_in_progress":true,"renewals":3,"last_renewal_error":"CA unreachable","cert_save_error":"read-only file system"}"#;

#[test]
fn cert_status_prints_every_field() {
    let r = run("cert-status", &["cert", "status"], CERT_STATUS);
    assert_eq!(r.requests, [json(r#"{"cmd":"cert_status"}"#)]);
    assert!(r.success);
    assert_eq!(
        r.stdout,
        "Certificate Status:\n\
         \x20 Not Before:        10\n\
         \x20 Not After:         4242\n\
         \x20 TTL Remaining:     4000s\n\
         \x20 Renewal Threshold: 2968s (70% TTL)\n\
         \x20 Threshold CA:      configured\n\
         \x20 Renewal:           in progress\n\
         \x20 Renewed:           3 time(s) since start\n\
         \x20 Last Renewal Error: CA unreachable\n\
         \x20 Not Saved:         read-only file system\n"
    );
    assert_eq!(r.stderr, "");
}

#[test]
fn cert_status_without_a_threshold_ca() {
    let r = run(
        "cert-status-offline",
        &["cert", "status"],
        r#"{"ok":true,"not_before":1,"not_after":2,"ttl_remaining_secs":1,"renewal_threshold_secs":1,"is_threshold_ca":false}"#,
    );
    assert!(r.success);
    assert_eq!(
        r.stdout,
        "Certificate Status:\n\
         \x20 Not Before:        1\n\
         \x20 Not After:         2\n\
         \x20 TTL Remaining:     1s\n\
         \x20 Renewal Threshold: 1s (70% TTL)\n\
         \x20 Threshold CA:      none (offline root CA)\n"
    );
}

#[test]
fn cert_status_json_and_errors() {
    let r = run(
        "cert-status-json",
        &["cert", "status", "--json"],
        CERT_STATUS,
    );
    assert!(r.success);
    let parsed: yipd::control::ControlResponse = serde_json::from_str(CERT_STATUS).unwrap();
    assert_eq!(
        r.stdout,
        format!("{}\n", serde_json::to_string_pretty(&parsed).unwrap())
    );
    let r = run("cert-status-err", &["cert", "status"], ERR);
    assert!(r.success);
    assert_eq!(r.stdout, "");
    assert_eq!(r.stderr, format!("{RED_CROSS} Error: no such peer\n"));
    let r = run("cert-bare", &["cert"], ERR);
    assert!(r.requests.is_empty());
    assert!(r.success);
    assert_eq!(r.stdout, "Usage: yipd cert <status|renew>\n");
    let r = run("cert-bogus", &["cert", "bogus"], ERR);
    assert!(!r.success);
    assert_eq!(
        r.stderr,
        "Unknown cert action: bogus\n\
         Error: Custom { kind: InvalidInput, error: \"unknown cert action\" }\n"
    );
}

const FEC_STATUS: &str = r#"{"ok":true,"preset":"adaptive","redundancy_pct":25,"total_symbols_tx":1000,"recovered_symbols_rx":12,"unrecoverable_burst_drops":3,"loss_recovery_rate_pct":97.5}"#;

#[test]
fn fec_status_is_the_default_and_prints_every_field() {
    let r = run("fec-status", &["fec"], FEC_STATUS);
    assert_eq!(r.requests, [json(r#"{"cmd":"get_fec_status"}"#)]);
    assert!(r.success);
    assert_eq!(
        r.stdout,
        "\x1b[1;38;5;208m●\x1b[0m \x1b[1mReed-Solomon FEC Controller\x1b[0m\n\
         \x20 Preset:              \x1b[1;36madaptive\x1b[0m\n\
         \x20 Redundancy Ratio:    \x1b[1;32m25%\x1b[0m\n\
         \x20 Symbols Transmitted: 1000\n\
         \x20 Symbols Recovered:   \x1b[1;32m12\x1b[0m\n\
         \x20 Unrecoverable Drops: \x1b[1;31m3\x1b[0m\n\
         \x20 Loss Recovery Rate:  \x1b[1;38;5;48m97.5%\x1b[0m\n"
    );
    assert_eq!(r.stderr, "");
}

#[test]
fn fec_status_json_and_errors() {
    let r = run("fec-status-json", &["fec", "status", "--json"], FEC_STATUS);
    assert!(r.success);
    let parsed: yipd::control::ControlResponse = serde_json::from_str(FEC_STATUS).unwrap();
    assert_eq!(
        r.stdout,
        format!("{}\n", serde_json::to_string_pretty(&parsed).unwrap())
    );
    let r = run("fec-status-err", &["fec", "status"], ERR);
    assert!(!r.success);
    assert_eq!(r.stdout, "");
    assert_eq!(
        r.stderr,
        "Error: Custom { kind: Other, error: \"no such peer\" }\n"
    );
    let r = run("fec-bogus", &["fec", "bogus"], ERR);
    assert!(r.requests.is_empty());
    assert!(!r.success);
    assert_eq!(
        r.stderr,
        "Unknown fec action: bogus\n\
         Error: Custom { kind: InvalidInput, error: \"unknown fec action: bogus\" }\n"
    );
}

#[test]
fn fec_set_sends_every_option_and_prints_the_ack() {
    let r = run(
        "fec-set",
        &["fec", "set", "--preset", "hostile", "-r", "30"],
        ACK,
    );
    assert_eq!(
        r.requests,
        [json(
            r#"{"cmd":"set_fec_config","preset":"hostile","redundancy_pct":30}"#
        )]
    );
    assert!(r.success);
    assert_eq!(r.stdout, format!("{GREEN_TICK} done it\n"));
    let r = run("fec-set-bad", &["fec", "set", "-r", "lots"], ACK);
    assert!(r.requests.is_empty());
    assert!(!r.success);
    assert_eq!(
        r.stderr,
        "Error: Custom { kind: InvalidInput, error: \"invalid redundancy percentage: invalid digit found in string\" }\n"
    );
}
