//! `yipd cert renew` against a scripted control socket (#422): the CLI
//! starts a renewal, follows it through `cert status`, and reports the
//! outcome with its exit status.
#![cfg(unix)]

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::process::Command;

/// Serves `cert status` and `cert renew` from a script: the first status
/// shows `renewals: 0`, the second a renewal in progress; the renew answer
/// is `renew_reply`; every later status is `final_status`.
fn fake_daemon(name: &str, renew_reply: &'static str, final_status: &'static str) -> PathBuf {
    fake_daemon_from(name, 0, renew_reply, final_status)
}

/// As `fake_daemon`, with `before` renewals already done.
fn fake_daemon_from(
    name: &str,
    before: u64,
    renew_reply: &'static str,
    final_status: &'static str,
) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("yipd-cli-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("ctl.sock");
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).unwrap();
    std::thread::spawn(move || {
        let mut statuses = 0;
        for stream in listener.incoming() {
            let Ok(stream) = stream else { return };
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                continue;
            }
            let reply = if line.contains("renew") {
                renew_reply.to_string()
            } else {
                statuses += 1;
                match statuses {
                    1 | 2 => format!(
                        r#"{{"ok":true,"not_before":1,"not_after":100,"ttl_remaining_secs":50,"renewal_threshold_secs":70,"is_threshold_ca":true,"renewal_in_progress":{},"renewals":{before}}}"#,
                        statuses == 2
                    ),
                    _ => final_status.to_string(),
                }
            };
            let mut w = stream;
            let _ = w.write_all(format!("{reply}\n").as_bytes());
        }
    });
    path
}

fn run_renew(socket: &PathBuf) -> std::process::Output {
    run_renew_with(socket, &[])
}

fn run_renew_with(socket: &PathBuf, extra: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_yipd"))
        .args(["cert", "renew", "-c"])
        .arg(socket)
        .args(extra)
        .output()
        .expect("run yipd")
}

const STARTED: &str =
    r#"{"ok":true,"renewed":false,"message":"certificate renewal started","new_not_after":null}"#;

#[test]
fn renew_waits_for_the_background_renewal_and_reports_it() {
    let socket = fake_daemon(
        "ok",
        STARTED,
        r#"{"ok":true,"not_before":2,"not_after":4242,"ttl_remaining_secs":4000,"renewal_threshold_secs":2968,"is_threshold_ca":true,"renewal_in_progress":false,"renewals":1}"#,
    );
    let out = run_renew(&socket);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "{stdout}{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout.contains("Renewing with the threshold CA"),
        "{stdout}"
    );
    assert!(stdout.contains("certificate renewed"), "{stdout}");
    assert!(stdout.contains("New Not After: 4242"), "{stdout}");
}

#[test]
fn renew_fails_with_the_daemons_reason() {
    // Five renewals before this one, and still five after: it failed.
    let socket = fake_daemon_from(
        "fail",
        5,
        STARTED,
        r#"{"ok":true,"not_before":1,"not_after":100,"ttl_remaining_secs":50,"renewal_threshold_secs":70,"is_threshold_ca":true,"renewal_in_progress":false,"renewals":5,"last_renewal_error":"a signer refused: expired"}"#,
    );
    let out = run_renew(&socket);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success());
    assert!(
        stderr.contains("certificate renewal failed: a signer refused: expired"),
        "{stderr}"
    );
}

/// A daemon from before 0.3.0 renews within the request and says so.
#[test]
fn renew_accepts_an_old_daemons_immediate_answer() {
    let socket = fake_daemon(
        "old",
        r#"{"ok":true,"renewed":true,"message":"certificate renewed successfully","new_not_after":777}"#,
        "{}",
    );
    let out = run_renew(&socket);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success());
    assert!(
        stdout.contains("certificate renewed successfully"),
        "{stdout}"
    );
    assert!(stdout.contains("New Not After: 777"), "{stdout}");
}

/// A renewal the daemon started on its own is followed, not refused.
#[test]
fn renew_follows_a_renewal_already_running() {
    let socket = fake_daemon(
        "running",
        r#"{"ok":false,"error":"certificate renewal not started: a renewal is already in progress"}"#,
        r#"{"ok":true,"not_before":2,"not_after":5151,"ttl_remaining_secs":4000,"renewal_threshold_secs":2968,"is_threshold_ca":true,"renewal_in_progress":false,"renewals":1}"#,
    );
    let out = run_renew(&socket);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "{stdout}{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(stdout.contains("New Not After: 5151"), "{stdout}");
}

/// `--json` prints the final status as JSON and nothing else.
#[test]
fn renew_json_prints_the_final_status() {
    let socket = fake_daemon_from(
        "json",
        2,
        STARTED,
        r#"{"ok":true,"not_before":2,"not_after":6262,"ttl_remaining_secs":4000,"renewal_threshold_secs":2968,"is_threshold_ca":true,"renewal_in_progress":false,"renewals":3,"cert_save_error":"cannot save: read-only"}"#,
    );
    let out = run_renew_with(&socket, &["--json"]);
    assert!(out.status.success());
    let status: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("stdout is one JSON value");
    assert_eq!(status["renewals"], 3);
    assert_eq!(status["not_after"], 6262);
}

/// A renewal that worked but could not be saved says so.
#[test]
fn renew_reports_a_save_error() {
    let socket = fake_daemon(
        "save",
        STARTED,
        r#"{"ok":true,"not_before":2,"not_after":7272,"ttl_remaining_secs":4000,"renewal_threshold_secs":2968,"is_threshold_ca":true,"renewal_in_progress":false,"renewals":1,"cert_save_error":"cannot save: read-only"}"#,
    );
    let out = run_renew(&socket);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success());
    assert!(stdout.contains("cannot save: read-only"), "{stdout}");
}
