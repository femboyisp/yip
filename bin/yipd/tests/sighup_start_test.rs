#![forbid(unsafe_code)]
//! A `SIGHUP` that reaches yipd while it starts does not kill it (#567):
//! the handler is installed before the config file is read. The config is
//! a FIFO, so yipd waits on it while the signal is sent; then a refused
//! config ends the start with an error exit, not death by signal. Needs no
//! root: yipd stops at the config, before any device.

use std::io::{Read, Write};
use std::os::unix::process::ExitStatusExt;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Whether `pid` catches SIGHUP (`SigCgt` in /proc), i.e. its handler is in.
fn catches_sighup(pid: u32) -> bool {
    let Ok(status) = std::fs::read_to_string(format!("/proc/{pid}/status")) else {
        return false;
    };
    status
        .lines()
        .find_map(|l| l.strip_prefix("SigCgt:"))
        .and_then(|m| u64::from_str_radix(m.trim(), 16).ok())
        .is_some_and(|mask| mask & 1 != 0)
}

#[test]
fn a_sighup_during_start_does_not_kill_yipd() {
    let dir = std::env::temp_dir().join(format!("yipd-sighup-start-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let fifo = dir.join("yipd.conf");
    assert!(Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .expect("mkfifo")
        .success());

    let mut child = Command::new(env!("CARGO_BIN_EXE_yipd"))
        .arg(&fifo)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn yipd");
    let pid = child.id();

    // Wait for the handler; on a yipd without one, signal anyway after 5 s.
    let deadline = Instant::now() + Duration::from_secs(5);
    while !catches_sighup(pid) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(Command::new("kill")
        .args(["-HUP", &pid.to_string()])
        .status()
        .expect("kill")
        .success());
    std::thread::sleep(Duration::from_millis(200));

    // Feed the FIFO a config with an unknown key. If yipd already died,
    // opening it for writing would block, so only open it while yipd runs.
    let alive = child.try_wait().unwrap().is_none();
    if alive {
        let mut w = std::fs::OpenOptions::new()
            .write(true)
            .open(&fifo)
            .expect("open the FIFO");
        w.write_all(b"log_levle=debug\n").unwrap();
    }
    let status = child.wait().unwrap();
    let mut stderr = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut stderr)
        .unwrap();
    let _ = std::fs::remove_dir_all(&dir);

    assert_eq!(
        status.signal(),
        None,
        "killed by a signal: {status:?}\n{stderr}"
    );
    assert!(
        alive,
        "yipd died before its config arrived: {status:?}\n{stderr}"
    );
    assert!(!status.success(), "{stderr}");
    assert!(
        stderr.contains("line 1: unknown config key 'log_levle'"),
        "{stderr}"
    );
}
