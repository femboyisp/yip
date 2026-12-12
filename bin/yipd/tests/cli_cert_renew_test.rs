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
                renew_reply
            } else {
                statuses += 1;
                match statuses {
                    1 => {
                        r#"{"ok":true,"not_before":1,"not_after":100,"ttl_remaining_secs":50,"renewal_threshold_secs":70,"is_threshold_ca":true,"renewal_in_progress":false,"renewals":0}"#
                    }
                    2 => {
                        r#"{"ok":true,"not_before":1,"not_after":100,"ttl_remaining_secs":50,"renewal_threshold_secs":70,"is_threshold_ca":true,"renewal_in_progress":true,"renewals":0}"#
                    }
                    _ => final_status,
                }
            };
            let mut w = stream;
            let _ = w.write_all(format!("{reply}\n").as_bytes());
        }
    });
    path
}

fn run_renew(socket: &PathBuf) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_yipd"))
        .args(["cert", "renew", "-c"])
        .arg(socket)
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
    assert!(stdout.contains("certificate renewed"), "{stdout}");
    assert!(stdout.contains("New Not After: 4242"), "{stdout}");
}

#[test]
fn renew_fails_with_the_daemons_reason() {
    let socket = fake_daemon(
        "fail",
        STARTED,
        r#"{"ok":true,"not_before":1,"not_after":100,"ttl_remaining_secs":50,"renewal_threshold_secs":70,"is_threshold_ca":true,"renewal_in_progress":false,"renewals":0,"last_renewal_error":"a signer refused: expired"}"#,
    );
    let out = run_renew(&socket);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success());
    assert!(stderr.contains("a signer refused: expired"), "{stderr}");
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
