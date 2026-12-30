//! The versioned control protocol (#369): `hello` negotiation, typed errors,
//! fields refused from version 1, and the socket's permissions.

use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::UnixStream;

/// The name of group 0: `root` on Linux, `wheel` on the BSDs.
const ROOT_GROUP: &str = if cfg!(target_os = "linux") {
    "root"
} else {
    "wheel"
};

use serde_json::{json, Value};
use yipd::config::{ControlPrincipal, ControlRolesSpec};
use yipd::control::{ControlHandle, SocketAccess};
use yipd::peer_manager::PeerManager;

fn socket_path(name: &str) -> String {
    format!("/tmp/yipd-proto-{}-{name}.sock", std::process::id())
}

fn daemon(name: &str) -> (PeerManager, String) {
    daemon_with_peers(name, &[])
}

fn one_peer() -> Vec<yipd::config::PeerConfig> {
    vec![yipd::config::PeerConfig {
        public_key: [1u8; 32],
        endpoint: Some("10.0.0.1:1000".parse().unwrap()),
        alias: None,
        kem: None,
        pq_public_key: None,
    }]
}

fn daemon_with_peers(name: &str, peers: &[yipd::config::PeerConfig]) -> (PeerManager, String) {
    let path = socket_path(name);
    let kp = yip_crypto::generate_keypair();
    let mut pm = PeerManager::new(
        kp.private,
        kp.public,
        peers,
        yipd::mode::TunnelMode::L3Tun,
        None,
        None,
        false,
    );
    let handle = ControlHandle::bind(&path).expect("bind");
    pm.set_control(Some(handle), "yip-test0".into(), std::time::Instant::now());
    (pm, path)
}

/// One client connection; `ask` drives the event loop until the answer is in.
struct Client {
    writer: UnixStream,
    reader: BufReader<UnixStream>,
}

impl Client {
    fn connect(path: &str) -> Self {
        let stream = UnixStream::connect(path).expect("connect");
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .expect("timeout");
        Self {
            writer: stream.try_clone().expect("clone"),
            reader: BufReader::new(stream),
        }
    }

    fn ask_raw(&mut self, pm: &mut PeerManager, line: &str) -> Value {
        self.writer
            .write_all(format!("{line}\n").as_bytes())
            .expect("write");
        for _ in 0..40 {
            let _ = pm.tick(1_000);
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        let mut out = String::new();
        self.reader.read_line(&mut out).expect("read");
        serde_json::from_str(&out).expect("a JSON response")
    }

    fn ask(&mut self, pm: &mut PeerManager, req: &Value) -> Value {
        self.ask_raw(pm, &req.to_string())
    }

    fn send(&mut self, req: &Value) {
        self.writer
            .write_all(format!("{req}\n").as_bytes())
            .expect("write");
    }

    /// Every message that arrives within `for_ms`, driving the event loop.
    fn collect(&mut self, pm: &mut PeerManager, for_ms: u64) -> Vec<Value> {
        let stream = self.reader.get_ref();
        stream
            .set_read_timeout(Some(std::time::Duration::from_millis(2)))
            .expect("timeout");
        let end = std::time::Instant::now() + std::time::Duration::from_millis(for_ms);
        let (mut out, mut buf) = (Vec::new(), Vec::new());
        while std::time::Instant::now() < end {
            let _ = pm.tick(1_000);
            match self.reader.read_until(b'\n', &mut buf) {
                Ok(n) if n > 0 && buf.ends_with(b"\n") => {
                    out.push(serde_json::from_slice(&buf).expect("JSON"));
                    buf.clear();
                }
                _ => {}
            }
        }
        self.reader
            .get_ref()
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .expect("timeout");
        out
    }
}

fn frames(msgs: &[Value]) -> Vec<&Value> {
    msgs.iter()
        .filter(|m| m.get("telemetry").is_some())
        .collect()
}

fn subscribe(interval_ms: u64, peers: bool) -> Value {
    json!({"cmd": "subscribe", "interval_ms": interval_ms, "peers": peers})
}

/// A subscription needs version 1 and a sane interval.
#[test]
fn subscribing_needs_version_1_and_an_interval_in_range() {
    let (mut pm, path) = daemon("sub-refused");
    let mut c = Client::connect(&path);
    let r = c.ask(&mut pm, &subscribe(1000, true));
    assert_eq!(r["code"], "unsupported_version", "version 0: {r}");
    c.ask(&mut pm, &hello(1, 1));
    for ms in [0, 99, 3_600_001] {
        let r = c.ask(&mut pm, &subscribe(ms, true));
        assert_eq!(r["code"], "invalid_request", "{ms} ms: {r}");
    }
    let r = c.ask(&mut pm, &subscribe(3_600_000, true));
    assert_eq!(r["ok"], true, "{r}");
}

/// Frames come about once per interval, numbered from 0, with the counters
/// and every peer; other replies interleave; `unsubscribe` stops them.
#[test]
fn a_subscription_streams_numbered_frames_until_unsubscribed() {
    let (mut pm, path) = daemon_with_peers("sub-stream", &one_peer());
    let mut c = Client::connect(&path);
    c.ask(&mut pm, &hello(1, 1));
    c.send(&subscribe(100, true));
    let msgs = c.collect(&mut pm, 1_050);
    assert_eq!(msgs[0]["ok"], true, "the ack first: {}", msgs[0]);
    assert!(msgs[0].get("telemetry").is_none());
    let fs = frames(&msgs);
    assert!(
        (8..=13).contains(&fs.len()),
        "about 11 frames in 1.05 s: {}",
        fs.len()
    );
    for (i, f) in fs.iter().enumerate() {
        assert_eq!(f["telemetry"]["seq"], i, "numbered from 0");
        assert!(f["telemetry"]["snapshot"]["uptime_seconds"].is_u64());
    }
    // The peers come in the first frame and again only when the daemon has
    // refreshed them (every 500 ms here), not in every frame.
    let with_peers: Vec<_> = fs
        .iter()
        .filter_map(|f| f["telemetry"]["peers"].as_array())
        .collect();
    assert_eq!(
        fs[0]["telemetry"]["peers"].as_array().map(Vec::len),
        Some(1),
        "the first frame has every peer"
    );
    assert!(
        (1..=4).contains(&with_peers.len()),
        "peers on refresh only: {} of {} frames",
        with_peers.len(),
        fs.len()
    );
    assert!(with_peers.iter().all(|p| p.len() == 1));

    // A command mid-stream is answered among the frames.
    c.send(&json!({"cmd": "status"}));
    let msgs = c.collect(&mut pm, 300);
    let replies: Vec<_> = msgs
        .iter()
        .filter(|m| m.get("telemetry").is_none())
        .collect();
    assert_eq!(replies.len(), 1, "{msgs:?}");
    assert_eq!(replies[0]["peers_count"], 1);
    assert!(!frames(&msgs).is_empty(), "the stream goes on");

    c.send(&json!({"cmd": "unsubscribe"}));
    let msgs = c.collect(&mut pm, 200);
    let ack = msgs
        .iter()
        .position(|m| m["message"] == "unsubscribed")
        .expect("unsubscribe acked");
    assert!(frames(&msgs[ack..]).is_empty(), "no frames after the ack");
    assert!(frames(&c.collect(&mut pm, 400)).is_empty(), "nor later");
}

/// Frames are built on the connection's thread from what the event loop
/// already keeps: once it has run, they keep coming while it is idle.
#[test]
fn frames_need_nothing_from_the_event_loop() {
    let (mut pm, path) = daemon_with_peers("sub-idle", &one_peer());
    let mut c = Client::connect(&path);
    c.ask(&mut pm, &hello(1, 1));
    let _ = pm.tick(1_000);
    c.send(&subscribe(100, true));
    // Collect while ticking another daemon: nothing serves this one's
    // requests meanwhile.
    let (mut idle, _) = daemon("sub-idle-other");
    let msgs = c.collect(&mut idle, 450);
    let fs = frames(&msgs);
    assert!(fs.len() >= 3, "frames while idle: {msgs:?}");
    assert_eq!(
        fs[0]["telemetry"]["peers"].as_array().map(Vec::len),
        Some(1)
    );
}

/// Blank lines are skipped, not answered.
#[test]
fn blank_lines_get_no_answer() {
    let (mut pm, path) = daemon("blank");
    let mut c = Client::connect(&path);
    c.writer.write_all(b"\n  \n").expect("write");
    let r = c.ask(&mut pm, &hello(1, 1));
    assert_eq!(
        r["protocol_version"], 1,
        "the first answer is the hello's: {r}"
    );
}

/// A last request cut off by the client closing its side is still
/// answered, and then the daemon closes the connection.
#[test]
fn a_request_without_a_newline_is_answered_at_eof() {
    use std::io::Read;
    let (_pm, path) = daemon("eof");
    let mut s = UnixStream::connect(&path).expect("connect");
    s.write_all(hello(1, 1).to_string().as_bytes())
        .expect("write");
    s.shutdown(std::net::Shutdown::Write).expect("shutdown");
    s.set_read_timeout(Some(std::time::Duration::from_secs(3)))
        .expect("timeout");
    let mut out = String::new();
    s.read_to_string(&mut out)
        .expect("the daemon answers and closes within 3 s");
    assert!(out.contains(r#""protocol_version":1"#), "{out}");
}

/// A subscribed connection wakes for frames while a request is still
/// arriving; the part read so far is kept, and answered if the client then
/// closes its side.
#[test]
fn a_partial_request_survives_wake_ups_and_is_answered_at_eof() {
    use std::io::Read;
    let (mut pm, path) = daemon("partial-eof");
    let mut c = Client::connect(&path);
    c.ask(&mut pm, &hello(1, 1));
    c.send(&subscribe(100, false));
    // All of it but the newline, then wake-ups, then EOF with nothing new.
    c.writer
        .write_all(br#"{"cmd":"hello","min_version":1,"max_version":1}"#)
        .expect("write");
    std::thread::sleep(std::time::Duration::from_millis(350));
    c.writer
        .shutdown(std::net::Shutdown::Write)
        .expect("shutdown");
    c.reader
        .get_ref()
        .set_read_timeout(Some(std::time::Duration::from_secs(3)))
        .expect("timeout");
    let mut out = String::new();
    c.reader
        .read_to_string(&mut out)
        .expect("the daemon answers and closes within 3 s");
    assert!(
        out.contains(r#""protocol_version":1"#),
        "the joined request is answered: {out}"
    );
}

/// A subscriber that stops reading is dropped once its socket buffer is
/// full and a write has waited 5 s.
#[test]
fn a_subscriber_that_stops_reading_is_dropped() {
    use std::io::Read;
    let peers: Vec<_> = (0..3000u16)
        .map(|i| {
            let mut key = [7u8; 32];
            key[..2].copy_from_slice(&i.to_be_bytes());
            yipd::config::PeerConfig {
                public_key: key,
                endpoint: Some(
                    format!("10.1.{}.{}:1000", i / 250, i % 250 + 1)
                        .parse()
                        .unwrap(),
                ),
                alias: None,
                kem: None,
                pq_public_key: None,
            }
        })
        .collect();
    let (mut pm, path) = daemon_with_peers("stalled", &peers);
    let mut c = Client::connect(&path);
    c.ask(&mut pm, &hello(1, 1));
    c.send(&subscribe(100, true));
    // Tick until the first frame, with every peer, is being written; then
    // read nothing. A write that sends part of it may wait 5 s, and the next
    // waits 5 s more with nothing taken: by 12 s the daemon has given up.
    let started = std::time::Instant::now();
    while started.elapsed() < std::time::Duration::from_secs(12) {
        let _ = pm.tick(1_000);
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    c.reader
        .get_ref()
        .set_read_timeout(Some(std::time::Duration::from_secs(3)))
        .expect("timeout");
    // What was buffered drains, then EOF, within 3 s; a daemon still
    // writing frames never gets there.
    let mut rest = Vec::new();
    let mut buf = vec![0u8; 1 << 16];
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    loop {
        assert!(
            std::time::Instant::now() < deadline,
            "still open after the stall: {} bytes more",
            rest.len()
        );
        match c
            .reader
            .read(&mut buf)
            .expect("the daemon closed the connection")
        {
            0 => break,
            n => rest.extend_from_slice(&buf[..n]),
        }
    }
    assert!(
        rest.split(|b| *b == b'\n').count() < 5,
        "no stream of frames after the stall: {} bytes",
        rest.len()
    );
    // Others still get answers.
    let mut other = Client::connect(&path);
    other
        .reader
        .get_ref()
        .set_read_timeout(Some(std::time::Duration::from_secs(3)))
        .expect("timeout");
    assert_eq!(other.ask(&mut pm, &hello(1, 1))["protocol_version"], 1);
}

/// Without a subscription, a connection that sends nothing is closed after
/// the 5 s timeout.
#[test]
fn an_idle_connection_is_closed() {
    use std::io::Read;
    let (_pm, path) = daemon("idle-close");
    let mut s = UnixStream::connect(&path).expect("connect");
    s.set_read_timeout(Some(std::time::Duration::from_secs(8)))
        .expect("timeout");
    let started = std::time::Instant::now();
    let mut buf = [0u8; 16];
    assert_eq!(s.read(&mut buf).expect("closed, not timed out"), 0);
    assert!(started.elapsed() >= std::time::Duration::from_secs(4));
}

/// `peers: false` leaves the per-peer stats out.
#[test]
fn frames_can_leave_out_the_peers() {
    let (mut pm, path) = daemon_with_peers("sub-nopeers", &one_peer());
    let mut c = Client::connect(&path);
    c.ask(&mut pm, &hello(1, 1));
    c.send(&subscribe(100, false));
    let msgs = c.collect(&mut pm, 350);
    let fs = frames(&msgs);
    assert!(!fs.is_empty());
    for f in fs {
        assert!(f["telemetry"].get("peers").is_none(), "{f}");
        assert_eq!(f["telemetry"]["snapshot"]["peers"]["total"], 1, "{f}");
        assert_eq!(
            f["telemetry"]["snapshot"]["peers"]["list"],
            json!([]),
            "the per-peer list never rides in the snapshot: {f}"
        );
    }
}

fn hello(min: u32, max: u32) -> Value {
    json!({"cmd": "hello", "min_version": min, "max_version": max})
}

#[test]
fn hello_settles_on_the_newest_common_version() {
    let (mut pm, path) = daemon("hello");
    let mut c = Client::connect(&path);
    let r = c.ask(&mut pm, &hello(1, 1));
    assert_eq!(r["ok"], true);
    assert_eq!(r["protocol_version"], 1);
    assert_eq!(r["supported"], json!({"min_version": 1, "max_version": 1}));
    // A newer client that still speaks 1 gets 1.
    let r = c.ask(&mut pm, &hello(1, 9));
    assert_eq!(r["protocol_version"], 1);
}

/// No common version is a typed error, and the connection stays usable.
#[test]
fn an_unsupported_version_is_a_typed_error_not_a_disconnect() {
    let (mut pm, path) = daemon("unsupported");
    let mut c = Client::connect(&path);
    for (min, max) in [(2, 3), (0, 0), (3, 2)] {
        let r = c.ask(&mut pm, &hello(min, max));
        assert_eq!(r["ok"], false, "{min}..={max}");
        assert_eq!(r["code"], "unsupported_version", "{min}..={max}");
        assert_eq!(r["supported"], json!({"min_version": 1, "max_version": 1}));
    }
    let r = c.ask(&mut pm, &json!({"cmd": "status"}));
    assert_eq!(
        r["ok"], true,
        "still answering after the refused hello: {r}"
    );
}

/// Malformed requests and unknown commands get their own codes, and the
/// connection carries on.
#[test]
fn bad_requests_are_typed_errors() {
    let (mut pm, path) = daemon("bad");
    let mut c = Client::connect(&path);
    let r = c.ask(&mut pm, &json!({"cmd": "connect", "profile": "x"}));
    assert_eq!(
        (r["ok"].clone(), r["code"].clone()),
        (json!(false), json!("unknown_command"))
    );
    for bad in [
        "not json",
        r#"{"cmd": 5}"#,
        r#"["status"]"#,
        r#"{"cmd":"remove_peer"}"#,
    ] {
        let r = c.ask_raw(&mut pm, bad);
        assert_eq!(r["code"], "invalid_request", "{bad}: {r}");
    }
    let r = c.ask(&mut pm, &json!({"cmd": "status"}));
    assert_eq!(r["ok"], true);
}

/// A request line may be 64 KiB, newline included; one byte more is
/// refused as too large.
#[test]
fn the_request_size_limit_is_exact() {
    let (mut pm, path) = daemon("size");
    let max = yipd::control::MAX_REQUEST_LINE_BYTES;
    let mut c = Client::connect(&path);
    // `ask_raw` adds the newline: max - 1 bytes + '\n' = max.
    let r = c.ask_raw(&mut pm, &"a".repeat(max - 1));
    assert_eq!(
        r["code"], "invalid_request",
        "a full-size line is read whole"
    );
    let mut c = Client::connect(&path);
    let r = c.ask_raw(&mut pm, &"a".repeat(max));
    assert_eq!(r["code"], "payload_too_large");
}

/// From version 1 no field names a path: `reload` re-reads the daemon's own
/// config, and split-tunnel apps are names. Version 0 keeps `reload`'s path
/// for now.
#[test]
fn version_1_refuses_paths() {
    let (mut pm, path) = daemon("paths");
    let mut v1 = Client::connect(&path);
    v1.ask(&mut pm, &hello(1, 1));
    let r = v1.ask(&mut pm, &json!({"cmd": "reload", "path": "/etc/passwd"}));
    assert_eq!(r["code"], "field_not_allowed", "{r}");
    for app in ["/usr/bin/firefox", "C:\\Program Files\\x.exe"] {
        let r = v1.ask(&mut pm, &json!({"cmd": "set_split_tunnel", "apps": [app]}));
        assert_eq!(r["code"], "field_not_allowed", "{app}: {r}");
    }
    let r = v1.ask(
        &mut pm,
        &json!({"cmd": "set_split_tunnel", "apps": ["firefox"]}),
    );
    assert_ne!(r["code"], "field_not_allowed", "a name is fine: {r}");

    let mut v0 = Client::connect(&path);
    let r = v0.ask(
        &mut pm,
        &json!({"cmd": "reload", "path": "/nonexistent/yipd.conf"}),
    );
    assert_ne!(
        r["code"], "field_not_allowed",
        "version 0 keeps the path: {r}"
    );
}

/// The name of the group with `gid`, from /etc/group.
fn group_name(gid: u32) -> Option<String> {
    std::fs::read_to_string("/etc/group")
        .ok()?
        .lines()
        .find_map(|l| {
            let mut f = l.split(':');
            let (name, _, id) = (f.next()?, f.next()?, f.next()?);
            (id.parse::<u32>().ok()? == gid).then(|| name.to_string())
        })
}

/// This process's effective uid (`-u`) or gid (`-g`), from `id(1)`, which
/// every Unix has (unlike `/proc/self`).
fn own_id(which: &str) -> u32 {
    let out = std::process::Command::new("id")
        .arg(which)
        .output()
        .expect("run id");
    String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse()
        .expect("id prints a number")
}

/// With the control group the socket is group read-write and owned by that
/// group; without it, owner-only.
#[test]
fn the_socket_is_open_only_to_its_owner_and_the_control_group() {
    let path = socket_path("perms");
    let gid = own_id("-g");
    let Some(group) = group_name(gid) else {
        eprintln!("skip: no /etc/group name for gid {gid}");
        return;
    };
    let access = SocketAccess {
        group: Some(group),
        mode: None,
    };
    let h = ControlHandle::bind_with(&path, &access).expect("bind");
    let meta = std::fs::metadata(&path).expect("stat");
    assert_eq!(
        (meta.permissions().mode() & 0o777, meta.gid()),
        (0o660, gid)
    );
    drop(h);

    let none = SocketAccess {
        group: Some("no-such-group-369".into()),
        mode: None,
    };
    let h = ControlHandle::bind_with(&path, &none).expect("bind");
    let meta = std::fs::metadata(&path).expect("stat");
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    drop(h);

    // Without the control group the socket is owner-only, whatever mode
    // was asked for.
    let wide = SocketAccess {
        group: None,
        mode: Some(0o666),
    };
    let h = ControlHandle::bind_with(&path, &wide).expect("bind");
    let meta = std::fs::metadata(&path).expect("stat");
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    drop(h);
}

/// Connect to `path` as uid 65534 with only group `gid`, send each of
/// `requests`, and return the lines read back (or the connect error).
fn connect_as_nobody(path: &str, gid: u32, requests: &[&str]) -> String {
    // Started as root, the script drops to nobody with no groups itself.
    let out = std::process::Command::new("python3")
        .args([
            "-c",
            "import os,socket,sys\n\
             g=int(sys.argv[2]); os.setgroups([]); os.setgid(g); os.setuid(65534)\n\
             s=socket.socket(socket.AF_UNIX)\n\
             try:\n s.connect(sys.argv[1])\n\
             except OSError as e:\n print('connect-error', e.errno); sys.exit()\n\
             f=s.makefile('rw')\n\
             reqs=sys.argv[3:]\n\
             if not reqs: print(f.readline().strip())\n\
             for r in reqs:\n f.write(r+'\\n'); f.flush(); print(f.readline().strip())",
            path,
            &gid.to_string(),
        ])
        .args(requests)
        .output()
        .expect("python3");
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

/// Run as root (`sudo`, CI's netns job): someone outside root, the daemon's
/// user and the control group gets EACCES from the socket's permissions,
/// and if an operator opens the socket wider, `forbidden` from the
/// credential check.
#[test]
#[ignore = "needs root: run with --ignored under sudo"]
fn an_outsider_gets_eacces_and_then_forbidden() {
    let uid = own_id("-u");
    assert_eq!(uid, 0, "run this test as root");

    let path = socket_path("outsider");
    let access = SocketAccess {
        group: Some(ROOT_GROUP.into()),
        mode: None,
    };
    let h = ControlHandle::bind_with(&path, &access).expect("bind");
    assert_eq!(
        connect_as_nobody(&path, 65534, &[]),
        format!("connect-error {}", 13)
    );
    drop(h);

    let open = SocketAccess {
        group: Some(ROOT_GROUP.into()),
        mode: Some(0o666),
    };
    let h = ControlHandle::bind_with(&path, &open).expect("bind");
    let line = connect_as_nobody(&path, 65534, &[]);
    let r: Value = serde_json::from_str(&line).unwrap_or_else(|_| panic!("a response: {line}"));
    assert_eq!(r["code"], "forbidden", "{r}");
    drop(h);

    // A control-group member that is neither root nor the daemon reads, and is
    // refused the commands that change the daemon.
    // Any ordinary group will do as the control group.
    let (group, gid) = std::fs::read_to_string("/etc/group")
        .expect("/etc/group")
        .lines()
        .find_map(|l| {
            let mut f = l.split(':');
            let (name, _, id) = (f.next()?, f.next()?, f.next()?);
            let id: u32 = id.parse().ok()?;
            (100..60000).contains(&id).then(|| (name.to_string(), id))
        })
        .expect("an ordinary group");
    let member = SocketAccess {
        group: Some(group),
        mode: None,
    };
    let ask = |roles: &ControlRolesSpec, requests: &'static [&'static str]| {
        let (mut pm, _) = daemon("member-unused");
        let h = ControlHandle::bind_with_roles(&path, &member, roles).expect("bind");
        pm.set_control(Some(h), "yip-test0".into(), std::time::Instant::now());
        let client_path = path.clone();
        let client = std::thread::spawn(move || connect_as_nobody(&client_path, gid, requests));
        for _ in 0..1000 {
            if client.is_finished() {
                break;
            }
            let _ = pm.tick(1_000);
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        let out = client.join().expect("client");
        let lines: Vec<Value> = out
            .lines()
            .map(|l| serde_json::from_str(l).unwrap_or_else(|_| panic!("JSON: {l}")))
            .collect();
        assert_eq!(lines.len(), requests.len().max(1), "{out}");
        lines
    };
    const READ: &str = r#"{"cmd":"get_routes"}"#;
    const OPERATE: &str = r#"{"cmd":"set_fec_config","preset":"off"}"#;
    const ADMIN: &str = r#"{"cmd":"remove_peer","public_key":"00"}"#;
    const FILE: &str = r#"{"cmd":"reload","path":"/etc/shadow"}"#;
    let forbidden = |r: &Value| r["code"] == "forbidden";

    // By default a control-group member reads, and is refused the
    // commands that run or change the daemon.
    let r = ask(&ControlRolesSpec::default(), &[READ, OPERATE, ADMIN, FILE]);
    assert_eq!(r[0]["ok"], true, "a member reads: {}", r[0]);
    for r in &r[1..] {
        assert!(forbidden(r), "a member changes nothing: {r}");
    }

    // An operator group runs the tunnel, and still does not change it.
    let operators = ControlRolesSpec {
        operate: Some(vec![ControlPrincipal::Gid(gid)]),
        ..ControlRolesSpec::default()
    };
    let r = ask(&operators, &[READ, OPERATE, ADMIN, FILE]);
    assert_eq!(r[0]["ok"], true, "{}", r[0]);
    assert!(!forbidden(&r[1]), "an operator operates: {}", r[1]);
    assert!(forbidden(&r[2]), "{}", r[2]);
    assert!(forbidden(&r[3]), "{}", r[3]);

    // An admin changes the daemon, but only root and the daemon's user name
    // files for it to open.
    let admins = ControlRolesSpec {
        admin: Some(vec![ControlPrincipal::Uid(65534)]),
        ..ControlRolesSpec::default()
    };
    let r = ask(&admins, &[ADMIN, FILE]);
    assert!(!forbidden(&r[0]), "an admin administers: {}", r[0]);
    assert!(forbidden(&r[1]), "but names no file: {}", r[1]);

    // With no role at all, not even the group gets in.
    let nobody = ControlRolesSpec {
        read: Some(vec![]),
        ..ControlRolesSpec::default()
    };
    let r = ask(&nobody, &[]);
    assert!(forbidden(&r[0]), "{}", r[0]);
}

/// Run as root (`sudo`, CI's netns job): `yipctl` refuses a control socket
/// served by a user that is neither root nor itself, and says which, unless
/// `--server-user` names that user (#567).
#[test]
#[ignore = "needs root: run with --ignored under sudo"]
fn yipctl_refuses_a_socket_another_user_serves() {
    use yip_proto::control::{ControlCmd, ControlResponse};
    use yipd::control::client_query_as;
    let uid = std::fs::metadata("/proc/self").expect("self").uid();
    assert_eq!(uid, 0, "run this test as root");
    let dir = std::env::temp_dir().join(format!("yipd-foreign-sock-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();
    let sock = dir.join("ctl.sock");
    // nobody serves it, open to all, and answers every connection like a
    // daemon would.
    let mut server = std::process::Command::new("python3")
        .args([
            "-c",
            concat!(
                "import os,socket,sys\n",
                "os.setgroups([]); os.setgid(65534); os.setuid(65534)\n",
                "s=socket.socket(socket.AF_UNIX); s.bind(sys.argv[1]); os.chmod(sys.argv[1],0o666)\n",
                "s.listen(8)\n",
                "while True:\n",
                "  c,_=s.accept()\n",
                "  try:\n",
                "    c.recv(65536); c.sendall(b'{\"ok\":true,\"message\":\"hi\"}\\n')\n",
                "  except OSError:\n",
                "    pass\n",
                "  c.close()\n",
            ),
        ])
        .arg(&sock)
        .spawn()
        .expect("python3");
    // The file appears at bind, before listen: retry until it connects.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let ask = |server_user: Option<u32>| loop {
        let r = client_query_as(&sock, server_user, ControlCmd::Status);
        match &r {
            Err(e)
                if e.starts_with("failed to connect") && std::time::Instant::now() < deadline =>
            {
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            _ => break r,
        }
    };
    let refused = ask(None);
    let other = ask(Some(65533));
    let named = ask(Some(65534));
    let _ = server.kill();
    let _ = server.wait();
    let _ = std::fs::remove_dir_all(&dir);

    let err = refused.expect_err("a socket nobody serves is refused");
    assert!(err.contains("refusing the control socket"), "{err}");
    assert!(err.contains("served by uid 65534"), "{err}");
    assert!(
        err.contains("--server-user"),
        "the error names the way out: {err}"
    );
    let err = other.expect_err("--server-user trusts only the user it names");
    assert!(err.contains("served by uid 65534"), "{err}");
    match named {
        Ok(ControlResponse::Ack { ok: true, .. }) => {}
        r => panic!("--server-user 65534 talks to nobody's socket: {r:?}"),
    }
}

/// `xdp set` on a daemon whose shards can reattach the XDP program (#564)
/// goes to the switch, which answers once it is done; an unknown mode is
/// refused without reaching it. Without a switch the change is refused.
#[test]
fn xdp_set_is_answered_by_the_switch() {
    let (mut pm, path) = daemon("xdp-switch");
    let mut c = Client::connect(&path);
    let r = c.ask(&mut pm, &json!({"cmd": "set_xdp_mode", "mode": "native"}));
    assert_eq!(r["ok"], false, "{r}");
    assert!(
        r["error"]
            .as_str()
            .is_some_and(|e| e.contains("driver=xdp is not in use")),
        "{r}"
    );

    let (tx, rx) = std::sync::mpsc::channel::<yipd::xdp_switch::SwitchRequest>();
    pm.set_xdp_switch(Some(tx));
    let switch = std::thread::spawn(move || {
        let req = rx.recv().expect("the request reaches the switch");
        let mode = req.mode;
        req.reply
            .send(yipd::control::ControlResponse::Ack {
                ok: true,
                message: format!("reattached in {mode} mode"),
            })
            .expect("the connection waits");
        // Nothing else arrives: the bad mode below is refused first.
        rx.recv_timeout(std::time::Duration::from_millis(500))
            .err()
            .map(|_| mode)
    });
    let r = c.ask(&mut pm, &json!({"cmd": "set_xdp_mode", "mode": "drv"}));
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["message"], "reattached in native mode");
    let r = c.ask(&mut pm, &json!({"cmd": "set_xdp_mode", "mode": "bogus"}));
    assert_eq!(r["ok"], false, "{r}");
    assert!(
        r["error"]
            .as_str()
            .is_some_and(|e| e.contains("invalid xdp mode")),
        "{r}"
    );
    assert_eq!(switch.join().unwrap(), Some(yipd::control::XdpMode::Native));
}
