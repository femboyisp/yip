//! The control server on its named pipe (#408), end to end: a real pipe,
//! real clients, real tokens. Windows only.
//!
//! The CI runner is an elevated administrator, so the default client is an
//! admin. Non-admins are this process's token with Administrators
//! disabled, and (ignored by default, as they create local accounts; CI
//! runs them) fresh local users logged on interactively, in or out of a
//! fresh local group used as the control group.
#![cfg(windows)]

use std::io::{BufRead, BufReader, Read, Write};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;
use yip_windows_testutil::{
    add_pipe_instance, open_with_flags, open_without_qos, token_without_administrators, with_token,
    TempLocalGroup, TempLocalUser,
};
use yipd::config::ControlRolesSpec;
use yipd::control::{ControlHandle, SocketAccess};

static NEXT: AtomicUsize = AtomicUsize::new(0);

fn pipe_name() -> String {
    format!(
        r"\\.\pipe\yipd-test-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    )
}

/// A control server with the default roles and the `yip` control group,
/// answering what reaches its event loop as a Windows yipd does.
struct Server {
    name: String,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

/// Trust this process to serve: the test server runs as the runner's
/// administrator, not LocalSystem, which clients take only when
/// `YIP_DAEMON_SID` names it (as yip-client does).
fn trust_this_process() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let sid = yip_windows_testutil::current_user_sid().unwrap();
        // SAFETY (of the environment): set once, before any client thread
        // reads it, and to the same value every time.
        std::env::set_var(yip_windows::trust::DAEMON_SID_ENV, sid);
    });
}

impl Server {
    /// With no control group on the machine: administrators only.
    fn start() -> Self {
        Self::with_group(None)
    }

    /// With `group` (a local group's name) as the control group.
    fn with_group(group: Option<&str>) -> Self {
        trust_this_process();
        let name = pipe_name();
        let access = SocketAccess {
            group: Some(group.unwrap_or("yip-no-such-group").into()),
            mode: None,
        };
        let handle =
            ControlHandle::bind_with_roles(&name, &access, &ControlRolesSpec::default()).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let flag = stop.clone();
        let thread = std::thread::spawn(move || {
            handle.serve_without_dataplane(&|| flag.load(Ordering::Relaxed));
        });
        Self {
            name,
            stop,
            thread: Some(thread),
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// A client: the pipe opened as `client_query` opens it.
struct Client {
    writer: Box<dyn Write + Send>,
    reader: BufReader<Box<dyn Read + Send>>,
}

impl Client {
    /// As `yipctl` opens it, server trust check included.
    fn open(name: &str) -> std::io::Result<Self> {
        let stream = yip_windows::pipe::connect(name)?;
        Ok(Self {
            writer: Box::new(stream.try_clone()?),
            reader: BufReader::new(Box::new(stream)),
        })
    }

    /// Opened with no `SECURITY_SQOS_PRESENT` (dynamic tracking), as
    /// .NET's `NamedPipeClientStream` does unless given an impersonation
    /// level: refused.
    fn open_dynamic(name: &str) -> std::io::Result<Self> {
        Self::from_file(open_without_qos(name, yip_windows::sddl::CLIENT_RIGHTS)?)
    }

    /// The same rights and identification level, without the client's
    /// trust check: for clients that test the server's DACL and roles. The
    /// test server runs as the runner's administrator, so its pipe is owned
    /// by Administrators, and a non-admin client cannot read its token;
    /// `connect` rightly refuses that combination before any role applies.
    fn open_raw(name: &str) -> std::io::Result<Self> {
        use std::os::windows::fs::OpenOptionsExt;
        let file = std::fs::OpenOptions::new()
            .access_mode(yip_windows::sddl::CLIENT_RIGHTS)
            .security_qos_flags(yip_windows::pipe::CLIENT_SECURITY_QOS)
            .open(name)?;
        Self::from_file(file)
    }

    fn from_file(file: std::fs::File) -> std::io::Result<Self> {
        Ok(Self {
            writer: Box::new(file.try_clone()?),
            reader: BufReader::new(Box::new(file)),
        })
    }

    fn send_raw(&mut self, bytes: &str) {
        self.writer.write_all(bytes.as_bytes()).unwrap();
        self.writer.flush().unwrap();
    }

    fn read(&mut self) -> Value {
        let mut line = String::new();
        self.reader.read_line(&mut line).unwrap();
        serde_json::from_str(line.trim()).unwrap_or_else(|e| panic!("{e}: {line:?}"))
    }

    fn ask(&mut self, req: &str) -> Value {
        self.send_raw(&format!("{req}\n"));
        self.read()
    }

    fn hello(&mut self) -> Value {
        self.ask(r#"{"cmd":"hello","min_version":1,"max_version":1}"#)
    }
}

fn code(v: &Value) -> &str {
    v["code"].as_str().unwrap_or("")
}

/// A read command passes the role check and reaches the event loop, which
/// says there is no data plane.
fn assert_reaches_event_loop(v: &Value) {
    assert_eq!(v["ok"], false, "{v}");
    assert_eq!(code(v), "failed", "{v}");
    assert!(
        v["error"].as_str().unwrap_or("").contains("data plane"),
        "{v}"
    );
}

fn assert_forbidden(v: &Value) {
    assert_eq!(v["ok"], false, "{v}");
    assert_eq!(code(v), "forbidden", "{v}");
}

/// What a non-administrator must see: the handshake, read commands, and
/// no admin command.
fn check_non_admin(client: &mut Client) {
    let hello = client.hello();
    assert_eq!(hello["ok"], true, "{hello}");
    assert_eq!(hello["protocol_version"], 1, "{hello}");
    assert_reaches_event_loop(&client.ask(r#"{"cmd":"status"}"#));
    assert_forbidden(&client.ask(r#"{"cmd":"cert_renew"}"#));
    assert_forbidden(&client.ask(r#"{"cmd":"remove_peer","public_key":"x"}"#));
}

#[test]
fn admin_handshake_and_commands() {
    let server = Server::start();
    let mut c = Client::open(&server.name).unwrap();
    let hello = c.hello();
    assert_eq!(hello["ok"], true, "{hello}");
    assert_eq!(hello["protocol_version"], 1);
    assert_eq!(hello["supported"]["min_version"], 1, "{hello}");
    // An admin passes the role check for admin commands.
    assert_reaches_event_loop(&c.ask(r#"{"cmd":"cert_renew"}"#));
    assert_reaches_event_loop(&c.ask(r#"{"cmd":"status"}"#));
    // Same framing errors as the Unix socket.
    assert_eq!(code(&c.ask("not json")), "invalid_request");
    assert_eq!(code(&c.ask(r#"{"cmd":"no_such"}"#)), "unknown_command");
    // From version 1, `reload` takes no path, even from an admin.
    assert_eq!(
        code(&c.ask(r#"{"cmd":"reload","path":"C:\\x"}"#)),
        "field_not_allowed"
    );
}

#[test]
fn unversioned_client_query_works() {
    let server = Server::start();
    let resp = yipd::control::client_query(
        std::path::Path::new(&server.name),
        yipd::control::ControlCmd::Status,
    )
    .unwrap();
    let v = serde_json::to_value(&resp).unwrap();
    assert_reaches_event_loop(&v);
}

#[test]
fn a_second_first_instance_is_refused() {
    let server = Server::start();
    let err = ControlHandle::bind_with_roles(
        &server.name,
        &SocketAccess {
            group: None,
            mode: None,
        },
        &ControlRolesSpec::default(),
    )
    .err()
    .expect("the name is taken");
    assert!(err.to_string().contains("another yipd"), "{err}");
    // The first server still serves.
    assert_eq!(Client::open(&server.name).unwrap().hello()["ok"], true);
}

#[test]
fn many_clients_at_once() {
    let server = Server::start();
    // Each gets its own instance (a busy moment is retried by `connect`).
    let mut clients: Vec<Client> = (0..8)
        .map(|_| Client::open(&server.name).unwrap())
        .collect();
    for c in &mut clients {
        assert_eq!(c.hello()["ok"], true);
    }
}

#[test]
fn a_request_split_across_read_timeouts_is_kept() {
    let server = Server::start();
    let mut c = Client::open(&server.name).unwrap();
    assert_eq!(c.hello()["ok"], true);
    // A subscription makes the server's reads time out every 100 ms.
    let ack = c.ask(r#"{"cmd":"subscribe","interval_ms":100}"#);
    assert_eq!(ack["ok"], true, "{ack}");
    c.send_raw(r#"{"cmd":"st"#);
    std::thread::sleep(Duration::from_millis(450));
    // No telemetry frames on Windows, so the next line is the answer.
    c.send_raw("atus\"}\n");
    assert_reaches_event_loop(&c.read());
}

#[test]
fn remote_names_do_not_reach_the_pipe() {
    let server = Server::start();
    // Through the SMB redirector, which PIPE_REJECT_REMOTE_CLIENTS refuses
    // (or, with the Server service stopped, which cannot connect at all).
    let remote = server.name.replacen(r"\\.\", r"\\localhost\", 1);
    let got = Client::open(&remote).map(|mut c| c.hello());
    assert!(got.is_err(), "a remote client got through: {got:?}");
    eprintln!("remote open: {:?}", got.err());
    assert_eq!(Client::open(&server.name).unwrap().hello()["ok"], true);
}

#[test]
fn administrators_disabled_is_kept_out() {
    // Not an administrator and in no control group: the DACL refuses it.
    let server = Server::start();
    let token = token_without_administrators().unwrap();
    let err = with_token(&token, || Client::open_raw(&server.name))
        .err()
        .expect("refused by the DACL");
    assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied, "{err}");
}

#[test]
#[ignore = "creates local accounts; run on CI with --ignored"]
fn a_member_of_the_control_group_gets_its_role() {
    let group = TempLocalGroup::create().unwrap();
    let user = TempLocalUser::create().unwrap();
    group.add(&user).unwrap();
    let server = Server::with_group(Some(group.name()));
    let token = user.logon_interactive().unwrap();
    let mut client = with_token(&token, || Client::open_raw(&server.name)).unwrap();
    check_non_admin(&mut client);
    let ack = client.ask(r#"{"cmd":"subscribe","interval_ms":100}"#);
    assert_eq!(ack["ok"], true, "{ack}");
}

#[test]
#[ignore = "creates local accounts; run on CI with --ignored"]
fn an_interactive_user_outside_the_control_group_is_kept_out() {
    let group = TempLocalGroup::create().unwrap();
    let user = TempLocalUser::create().unwrap();
    let server = Server::with_group(Some(group.name()));
    let token = user.logon_interactive().unwrap();
    let err = with_token(&token, || Client::open_raw(&server.name))
        .err()
        .expect("refused by the DACL");
    assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied, "{err}");
}

#[test]
#[ignore = "creates local accounts; run on CI with --ignored"]
fn a_name_squatted_by_another_user_is_refused() {
    let user = TempLocalUser::create().unwrap();
    let token = user.logon_interactive().unwrap();
    let name = pipe_name();
    let _squat = with_token(&token, || yip_windows_testutil::squat_pipe(&name)).unwrap();
    // Clients see the pipe is not yipd's (owned by that user)...
    let err = yip_windows::pipe::connect(&name).expect_err("a squatted pipe is refused");
    assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied, "{err}");
    assert!(err.to_string().contains("not yipd"), "{err}");
    // ...and yipd will not serve under it.
    let bind = ControlHandle::bind_with_roles(
        &name,
        &SocketAccess {
            group: None,
            mode: None,
        },
        &ControlRolesSpec::default(),
    );
    assert!(bind.is_err(), "bound a squatted name");
}

#[test]
fn a_server_that_is_not_yipds_account_is_refused() {
    let server = Server::start();
    // The server runs as the runner's administrator: Administrators own
    // the pipe, but without YIP_DAEMON_SID naming that user the client
    // does not take it for yipd (yip-client's rule).
    let err = yip_windows::pipe::connect_trusting(
        &server.name,
        &yip_windows::trust::DaemonTrust::root_only(),
    )
    .expect_err("refused");
    assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied, "{err}");
    assert!(err.to_string().contains("not as yipd"), "{err}");
}

#[test]
#[ignore = "creates local accounts; run on CI with --ignored"]
fn a_member_does_not_take_an_admins_pipe_on_the_owner_alone() {
    // What `yipctl` does for a member here: Administrators own the pipe
    // and the server's token is not the member's to read, which any
    // elevated process could arrange; refused.
    let group = TempLocalGroup::create().unwrap();
    let user = TempLocalUser::create().unwrap();
    group.add(&user).unwrap();
    let server = Server::with_group(Some(group.name()));
    let token = user.logon_interactive().unwrap();
    let err = with_token(&token, || Client::open(&server.name))
        .err()
        .expect("refused by the client");
    assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied, "{err}");
    assert!(err.to_string().contains("cannot be read"), "{err}");
}

/// What a client must be told when it did not open the pipe with
/// `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION` and static tracking.
fn assert_told_to_use_static_sqos(refused: &Value) {
    assert_eq!(refused["ok"], false, "{refused}");
    assert_eq!(code(refused), "forbidden", "{refused}");
    let why = refused["error"].as_str().unwrap_or("");
    assert!(
        why.contains("SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION")
            && why.contains("no SECURITY_CONTEXT_TRACKING"),
        "{refused}"
    );
}

#[test]
fn a_client_without_sqos_is_refused_with_a_hint() {
    let server = Server::start();
    // Dynamic tracking: never identified, as its token would be whatever
    // it impersonates when it writes. Told why; the pipe is closed.
    let mut client = Client::open_dynamic(&server.name).unwrap();
    assert_told_to_use_static_sqos(&client.read());
    // The same client with SQOS gets in.
    let mut client = Client::open_raw(&server.name).unwrap();
    assert_eq!(client.hello()["ok"], true);
}

#[test]
fn a_client_without_sqos_that_writes_first_is_still_refused() {
    let server = Server::start();
    // Writing before the server looks at it changes nothing: the server
    // identifies before it reads anything, and never after a read. A
    // regression guard: nothing here makes the write land before the
    // server tries to identify the client, but if it does, or if the
    // server ever reads first, the client must still be refused.
    let mut client = Client::open_dynamic(&server.name).unwrap();
    client.send_raw("{\"cmd\":\"hello\",\"min_version\":1,\"max_version\":1}\n");
    assert_told_to_use_static_sqos(&client.read());
}

#[test]
fn a_client_with_context_tracking_is_refused() {
    let server = Server::start();
    let file = open_with_flags(
        &server.name,
        yip_windows::sddl::CLIENT_RIGHTS,
        yip_windows_testutil::SQOS_DYNAMIC_IDENTIFICATION,
    )
    .unwrap();
    let mut client = Client::from_file(file).unwrap();
    client.send_raw("{\"cmd\":\"hello\",\"min_version\":1,\"max_version\":1}\n");
    assert_told_to_use_static_sqos(&client.read());
}

#[test]
fn a_silent_client_does_not_hold_up_the_next() {
    let server = Server::start();
    let _silent = Client::open_raw(&server.name).unwrap();
    let started = std::time::Instant::now();
    let mut client = Client::open(&server.name).unwrap();
    assert_eq!(client.hello()["ok"], true);
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "{:?}",
        started.elapsed()
    );
}

#[test]
#[ignore = "creates local accounts; run on CI with --ignored"]
fn a_member_cannot_add_an_instance_to_the_live_pipe() {
    let group = TempLocalGroup::create().unwrap();
    let user = TempLocalUser::create().unwrap();
    group.add(&user).unwrap();
    let server = Server::with_group(Some(group.name()));
    let max = u32::try_from(yipd::control::MAX_CONCURRENT_CLIENTS + 2).unwrap();
    // An administrator may (so the parameters are right)...
    drop(add_pipe_instance(&server.name, max).unwrap());
    // ...a member may not: its rights lack FILE_CREATE_PIPE_INSTANCE.
    let token = user.logon_interactive().unwrap();
    let err = with_token(&token, || add_pipe_instance(&server.name, max))
        .expect_err("a member cannot add an instance");
    assert_eq!(err.raw_os_error(), Some(5), "ERROR_ACCESS_DENIED: {err}");
    // And the member still reaches the real server.
    let mut client = with_token(&token, || Client::open_raw(&server.name)).unwrap();
    check_non_admin(&mut client);
}

#[test]
#[ignore = "creates local accounts; run on CI with --ignored"]
fn a_member_holding_every_instance_does_not_lock_out_administrators() {
    let group = TempLocalGroup::create().unwrap();
    let user = TempLocalUser::create().unwrap();
    group.add(&user).unwrap();
    let server = Server::with_group(Some(group.name()));
    let token = user.logon_interactive().unwrap();
    // More connections than the pipe has instances, none ever closed:
    // the member's slots fill, the rest are refused and disconnected.
    let mut held = Vec::new();
    with_token(&token, || {
        for _ in 0..100 {
            for _ in 0..50 {
                match Client::open_raw(&server.name) {
                    Ok(c) => {
                        held.push(c);
                        break;
                    }
                    Err(e) if e.raw_os_error() == Some(231) => {
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    Err(e) => return Err(e),
                }
            }
        }
        Ok(())
    })
    .unwrap();
    // More than the pipe's instances (64 slots, 8 refusals, 4 spare).
    assert!(held.len() > 76, "only {} connections opened", held.len());
    // An administrator still gets in.
    let started = std::time::Instant::now();
    let mut admin = loop {
        match Client::open(&server.name) {
            Ok(c) => break c,
            Err(e) if started.elapsed() < Duration::from_secs(10) => {
                eprintln!("admin connect: {e}");
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(e) => panic!("administrator locked out: {e}"),
        }
    };
    let hello = admin.hello();
    assert_eq!(hello["ok"], true, "{hello}");
    drop(held);
}
