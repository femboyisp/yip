//! The control server on a named pipe, for a Windows yipd (#408).
//!
//! The same versioned protocol and framing as the Unix socket: each
//! connection is served by [`super::handle_client`], which only needs a
//! [`super::ControlStream`]. What differs is the transport
//! ([`yip_windows::pipe`]: explicit DACL, first-instance creation, remote
//! clients rejected) and who holds which role ([`super::pipe_roles`]).
//!
//! Without a data plane yet there is no event loop to run commands on, so
//! [`ControlHandle::serve_without_dataplane`] answers every command that
//! reaches it with an error saying so. `hello`, `subscribe`, `unsubscribe`
//! and role checks happen before that, on the connection's own thread.

use std::path::Path;
use std::sync::mpsc::{channel, sync_channel, Receiver, RecvTimeoutError, Sender};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use yip_windows::pipe::{
    needs_read_to_identify, ClientIdentity, PipeListener, PipeStream, SQOS_REQUIRED,
};

use super::pipe_roles::{mode_on_windows, slot_key, PipePeer, PipeRoles};
use super::{
    busy_response, command_name, handle_client, no_role_response, send_response, ClientSlot,
    ControlHandle, ControlRequest, ControlResponse, ControlStream, ErrorCode, Grant, MetricsSlot,
    SocketAccess,
};
use crate::config::ControlRolesSpec;

pub use yip_windows::pipe::DEFAULT_CONTROL_PIPE;

/// The control pipe: an override, or `\\.\pipe\yipd`.
pub fn resolve_control_socket(override_path: Option<&Path>) -> std::path::PathBuf {
    override_path.map_or_else(
        || std::path::PathBuf::from(DEFAULT_CONTROL_PIPE),
        Path::to_path_buf,
    )
}

/// `yipctl top` needs telemetry frames, which yipd does not send on
/// Windows yet.
pub fn top(
    _query: &mut super::Query<'_>,
    _interval_ms: u64,
    _out: &mut dyn std::io::Write,
    _pause: &mut dyn FnMut(Duration) -> bool,
) -> Result<(), super::CliError> {
    Err(super::CliError::from(
        "`top` is not supported on Windows yet: yipd serves no telemetry there",
    ))
}

/// No telemetry on Windows yet: there are no metrics without the data
/// plane, so a subscription is acknowledged and sends no frames.
#[derive(Default)]
pub struct TelemetrySource;

impl TelemetrySource {
    pub(super) fn parts(&self, _now: std::time::Instant) -> Option<(Arc<str>, u64, Arc<str>)> {
        None
    }
}

impl ControlStream for PipeStream {
    fn set_read_timeout(&self, t: Option<Duration>) -> std::io::Result<()> {
        PipeStream::set_read_timeout(self, t)
    }
    fn set_write_timeout(&self, t: Option<Duration>) -> std::io::Result<()> {
        PipeStream::set_write_timeout(self, t)
    }
    fn try_clone(&self) -> std::io::Result<Self> {
        PipeStream::try_clone(self)
    }
    fn finish(&mut self) {
        self.linger(LINGER);
    }
    fn peer_hung_up(&self) -> bool {
        false
    }
}

impl From<&ClientIdentity> for PipePeer {
    fn from(id: &ClientIdentity) -> Self {
        Self {
            system: id.system,
            admin: id.admin,
            member: id.member,
        }
    }
}

impl ControlHandle {
    /// Listen on pipe `name` with the control group from the environment
    /// (`YIP_CONTROL_SOCKET_GROUP`, default `yip`) and the roles in `roles`.
    pub fn bind_configured(
        name: impl AsRef<Path>,
        roles: &ControlRolesSpec,
    ) -> std::io::Result<Self> {
        Self::bind_with_roles(name, &SocketAccess::from_env(), roles)
    }

    /// Create the pipe `name` (`\\.\pipe\...`) and start accepting clients.
    /// Fails if another process already holds the name.
    pub fn bind_with_roles(
        name: impl AsRef<Path>,
        access: &SocketAccess,
        roles: &ControlRolesSpec,
    ) -> std::io::Result<Self> {
        let path = name.as_ref().to_path_buf();
        let name = path
            .to_str()
            .filter(|n| yip_windows::trust::check_local_pipe_name(n).is_ok())
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!(
                        r"control pipe {} is not a local pipe name (\\.\pipe\...)",
                        path.display()
                    ),
                )
            })?;
        // The control group, as a local group of this machine (never a
        // domain's): its SID goes in the DACL, and members are told apart by it. None: admins only.
        let (mode_admits_group, mode_warnings) = mode_on_windows(access.mode);
        for warning in mode_warnings {
            eprintln!("yipd: control: {warning}");
        }
        let group_sid = match access.group.as_deref().filter(|_| mode_admits_group) {
            Some(g) => match yip_windows::pipe::lookup_group_sid(g) {
                Ok(Some(sid)) => Some(sid),
                Ok(None) => {
                    eprintln!(
                        "yipd: control: no local group `{g}`: the control pipe is for administrators only"
                    );
                    None
                }
                Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                    eprintln!("yipd: control: {e}: the control pipe is for administrators only");
                    None
                }
                Err(e) => {
                    eprintln!(
                        "yipd: control: cannot look up local group `{g}` ({e}): the control pipe is for administrators only"
                    );
                    None
                }
            },
            None => None,
        };
        // Every client a slot may admit, the refusals still being
        // delivered, the one being looked at, the listening instance and
        // its spare. Every server end is disconnected when it is done with
        // (see yip_windows::pipe), so a client keeping its end open holds
        // no instance past that, and the reserved slots stay reachable.
        let max_instances =
            u32::try_from(super::MAX_CONCURRENT_CLIENTS + REFUSALS_IN_FLIGHT + 1 + 3)
                .unwrap_or(u32::MAX);
        let listener =
            PipeListener::bind(name, group_sid.as_deref(), max_instances).map_err(|e| {
                std::io::Error::new(
                    e.kind(),
                    format!("cannot create control pipe {name} (is another yipd running?): {e}"),
                )
            })?;
        // With no such group nobody holds a role through it: resolve (here
        // and in `changes_roles`) as if none were configured, so neither
        // its warnings nor a reload see a group that is not there.
        let access = SocketAccess {
            group: group_sid.as_ref().and(access.group.clone()),
            mode: access.mode,
        };
        let (resolved, warnings) = PipeRoles::resolve_reporting(roles, &access);
        for warning in warnings {
            eprintln!("yipd: control: {warning}");
        }
        let roles = Arc::new(resolved);
        let listener_roles = roles.clone();
        let (tx, rx) = channel();
        let metrics = MetricsSlot::default();
        let listener_metrics = metrics.clone();
        let worker = thread::Builder::new()
            .name("yipd-control".into())
            .spawn(move || run_pipe_listener(listener, tx, listener_roles, listener_metrics))?;
        Ok(Self {
            rx,
            _worker: worker,
            socket_path: path,
            metrics,
            roles,
            access,
        })
    }

    /// Answer every command that needs the event loop until `stop` says
    /// so: there is no data plane on Windows yet.
    pub fn serve_without_dataplane(&self, stop: &dyn Fn() -> bool) {
        while !stop() {
            match self.rx.recv_timeout(Duration::from_millis(200)) {
                Ok(req) => {
                    let _ = req.responder.send(no_dataplane(&req.cmd));
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => break,
            }
        }
    }
}

/// The answer to a command that needs the data plane.
pub(super) fn no_dataplane(cmd: &super::ControlCmd) -> ControlResponse {
    ControlResponse::err_with(
        ErrorCode::Failed,
        format!(
            "`{}` needs the data plane, which yipd does not run on Windows yet",
            command_name(cmd)
        ),
    )
}

/// How long to wait after a failed accept: doubling from the first to the
/// second.
const ACCEPT_BACKOFF_MIN: Duration = Duration::from_millis(50);
const ACCEPT_BACKOFF_MAX: Duration = Duration::from_secs(5);

/// Refusals (no role, busy, no SQOS) waiting to be delivered: each is
/// written, then given up to [`LINGER`] for the client to read it and
/// close, on one thread of its own, so a client that does neither cannot
/// hold up the accept loop. Beyond this many the connection is dropped
/// without a reply.
const REFUSALS_IN_FLIGHT: usize = 8;

/// How long a closing connection waits for its client to read the last
/// reply and close, before it is disconnected (which throws away what the
/// client has not read).
const LINGER: Duration = Duration::from_secs(1);

fn run_refusals(rx: Receiver<(PipeStream, Box<ControlResponse>)>) {
    for (mut stream, response) in rx {
        // One deadline for writing the reply and waiting for the client to
        // read it: a refusal holds its instance for at most LINGER.
        let deadline = std::time::Instant::now() + LINGER;
        let _ = stream.set_write_timeout(Some(LINGER));
        if send_response(&mut stream, &response).is_ok() {
            stream.linger(deadline.saturating_duration_since(std::time::Instant::now()));
        }
    }
}

fn run_pipe_listener(
    mut listener: PipeListener,
    req_tx: Sender<ControlRequest>,
    roles: Arc<PipeRoles>,
    metrics: MetricsSlot,
) {
    let (refusals, refusals_rx) = sync_channel(REFUSALS_IN_FLIGHT);
    if let Err(e) = thread::Builder::new()
        .name("yipd-control-refuse".into())
        .spawn(move || run_refusals(refusals_rx))
    {
        eprintln!("yipd: control: cannot start the refusal thread: {e}");
    }
    let mut backoff = ACCEPT_BACKOFF_MIN;
    let mut warned_sqos = false;
    loop {
        // A failure here is the OS short of something (a handle, memory):
        // wait and go on, as giving up would leave the daemon unreachable.
        let stream = match listener.accept() {
            Ok(s) => {
                backoff = ACCEPT_BACKOFF_MIN;
                s
            }
            Err(e) => {
                eprintln!("yipd: control: pipe accept failed, retrying in {backoff:?}: {e}");
                thread::sleep(backoff);
                backoff = (backoff * 2).min(ACCEPT_BACKOFF_MAX);
                continue;
            }
        };
        let identity = stream.client_identity();
        // Opened without SECURITY_SQOS_PRESENT (dynamic tracking): its
        // token would be whatever it impersonates when it writes, so it is
        // never identified; it is told how to open the pipe.
        if identity.as_ref().is_err_and(needs_read_to_identify) && !warned_sqos {
            warned_sqos = true;
            eprintln!(
                "yipd: control: refused a client that opened the pipe without SECURITY_SQOS_PRESENT (logged once)"
            );
        }
        match admit(stream, &identity, &roles) {
            Admission::In(stream, grant, slot) => {
                let tx = req_tx.clone();
                let metrics = metrics.clone();
                let spawned = thread::Builder::new()
                    .name("yipd-control-client".into())
                    .spawn(move || {
                        let _slot = slot;
                        handle_client(stream, tx, grant, metrics);
                    });
                if let Err(e) = spawned {
                    eprintln!("yipd: control: cannot start a client thread: {e}");
                }
            }
            // Full: dropped (and so disconnected) without a reply.
            Admission::Refused(stream, response) => {
                let _ = refusals.try_send((stream, response));
            }
        }
    }
}

/// What becomes of a connection.
enum Admission {
    /// Served with this role, counted in this slot.
    In(PipeStream, Grant, ClientSlot),
    /// Told this, then closed.
    Refused(PipeStream, Box<ControlResponse>),
}

/// The role and client slot for the client `identity` says this is, or
/// what to tell it.
fn admit(
    stream: PipeStream,
    identity: &std::io::Result<ClientIdentity>,
    roles: &PipeRoles,
) -> Admission {
    let id = match identity {
        Ok(id) => id,
        Err(e) if needs_read_to_identify(e) => {
            return Admission::Refused(stream, Box::new(sqos_required_response()))
        }
        Err(e) => {
            eprintln!("yipd: control: refused a client whose token cannot be read: {e}");
            return Admission::Refused(stream, Box::new(no_role_response()));
        }
    };
    let Some(grant) = roles.grant(PipePeer::from(id)) else {
        eprintln!(
            "yipd: control: refused pid {} ({}): no control role",
            id.pid, id.user_sid
        );
        return Admission::Refused(stream, Box::new(no_role_response()));
    };
    let Some(slot) = ClientSlot::take(slot_key(&id.user_sid), grant) else {
        return Admission::Refused(stream, Box::new(busy_response()));
    };
    Admission::In(stream, grant, slot)
}

/// The answer to a client that opened the pipe without
/// `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION` and static tracking.
fn sqos_required_response() -> ControlResponse {
    ControlResponse::err_with(ErrorCode::Forbidden, SQOS_REQUIRED)
}

#[cfg(test)]
mod tests {
    use super::super::{names_a_file, ControlCmd};

    #[test]
    fn drive_relative_app_paths_name_files() {
        let split = |app: &str| ControlCmd::SetSplitTunnelConfig {
            enabled: None,
            mode: None,
            cidrs: None,
            domains: None,
            apps: Some(vec![app.to_string()]),
        };
        assert!(names_a_file(&split("C:curl.exe")));
        assert!(names_a_file(&split(r"C:\curl.exe")));
        assert!(!names_a_file(&split("curl.exe")));
    }
}
