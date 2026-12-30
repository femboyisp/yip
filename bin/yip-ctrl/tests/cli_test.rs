//! The `yip-ctrl` binary: its usage text, and `serve` naming the network
//! map key nodes pin (#464).

use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use ed25519_dalek::SigningKey;

const BIN: &str = env!("CARGO_BIN_EXE_yip-ctrl");

#[test]
fn usage_names_the_netmap_key_flags() {
    let out = Command::new(BIN).output().unwrap();
    assert!(out.status.success());
    let text = String::from_utf8(out.stderr).unwrap();
    assert!(text.contains("yip-ctrl serve"), "{text}");
    assert!(text.contains("--netmap-signing-key"), "{text}");
    assert!(text.contains("--netmap-previous-key"), "{text}");
    assert!(text.contains("--netmap-new-key"), "{text}");
}

#[test]
fn serve_prints_the_netmap_key_nodes_pin() {
    let dir = std::env::temp_dir().join(format!("yip-ctrl-cli-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let write_private = |name: &str, text: &str| {
        let p = dir.join(name);
        std::fs::write(&p, text).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        p
    };
    let token = write_private("token", &"t".repeat(48));
    let key = write_private("netmap.key", &format!("{}\n", "07".repeat(32)));
    let want: String = SigningKey::from_bytes(&[7; 32])
        .verifying_key()
        .to_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();

    let mut child = Command::new(BIN)
        .args(["serve", "--listen", "127.0.0.1:0", "--db"])
        .arg(dir.join("ctrl.db"))
        .arg("--admin-token-file")
        .arg(&token)
        .arg("--netmap-signing-key")
        .arg(&key)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // Read on a thread: the server keeps running, and a missing line must
    // fail the test, not hang it.
    let (tx, rx) = std::sync::mpsc::channel();
    let stderr = child.stderr.take().unwrap();
    std::thread::spawn(move || {
        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut seen = Vec::new();
    let found = loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(left) {
            Ok(line) if line == format!("netmap signing key: {want}") => break true,
            Ok(line) => seen.push(line),
            Err(_) => break false,
        }
    };
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(found, "no `netmap signing key: {want}` in {seen:?}");
}

/// Service managers stop yip-ctrl with SIGTERM (systemd, OpenRC, runit,
/// `docker stop`): it must shut down cleanly on it, as on Ctrl-C, instead of
/// dying by the signal or waiting for SIGKILL.
#[cfg(unix)]
#[test]
fn serve_exits_cleanly_on_sigterm() {
    use std::os::unix::process::ExitStatusExt;

    let dir = std::env::temp_dir().join(format!("yip-ctrl-term-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let token = dir.join("token");
    std::fs::write(&token, "t".repeat(48)).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    let mut child = Command::new(BIN)
        .args(["serve", "--listen", "127.0.0.1:0", "--db"])
        .arg(dir.join("ctrl.db"))
        .arg("--admin-token-file")
        .arg(&token)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    let stderr = child.stderr.take().unwrap();
    std::thread::spawn(move || {
        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    // Signal only once it serves, so the handler is installed.
    let deadline = Instant::now() + Duration::from_secs(20);
    let listening = loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(left) {
            Ok(line) if line.starts_with("yip-ctrl listening on ") => break true,
            Ok(_) => {}
            Err(_) => break false,
        }
    };
    assert!(listening, "yip-ctrl never started listening");
    // It must keep serving until signalled, not shut down on its own.
    std::thread::sleep(Duration::from_millis(500));
    let early = child.try_wait().unwrap();
    if early.is_some() {
        let _ = std::fs::remove_dir_all(&dir);
    }
    assert!(
        early.is_none(),
        "yip-ctrl exited before any signal: {early:?}"
    );

    let sent = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .unwrap();
    assert!(sent.success());
    let deadline = Instant::now() + Duration::from_secs(10);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break Some(status);
        }
        if Instant::now() >= deadline {
            break None;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    if status.is_none() {
        let _ = child.kill();
        let _ = child.wait();
    }
    let _ = std::fs::remove_dir_all(&dir);
    let status = status.expect("yip-ctrl still running 10 s after SIGTERM");
    assert!(
        status.success(),
        "yip-ctrl did not exit cleanly on SIGTERM: {status:?} (signal {:?})",
        status.signal()
    );
}
