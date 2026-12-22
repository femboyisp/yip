//! `yipd`'s control pipe: a byte-mode named pipe the same newline-delimited
//! JSON runs over as on the Unix socket.
//!
//! - Every instance has the security descriptor of
//!   [`control_pipe_sddl`](crate::sddl::control_pipe_sddl).
//! - The first instance is created with `FILE_FLAG_FIRST_PIPE_INSTANCE`, so
//!   binding fails if anyone else already holds the name.
//! - `PIPE_REJECT_REMOTE_CLIENTS` on every instance, and a cap on how
//!   many instances may exist.
//! - The next instance is created as soon as a client connects, before the
//!   connected one is handed out; [`connect`] retries on `ERROR_PIPE_BUSY`
//!   for the moment in between.
//! - [`PipeStream::client_identity`] reads who connected from the client's
//!   token (by impersonating it just long enough to open it). Clients
//!   must open the pipe with `SECURITY_SQOS_PRESENT |
//!   SECURITY_IDENTIFICATION` ([`CLIENT_SECURITY_QOS`]): static tracking,
//!   so the token is the one the client opened the pipe with. One opened
//!   without (dynamic tracking) is not identified at all
//!   ([`needs_read_to_identify`]): its token would be whatever it
//!   impersonates when it writes, an identification token it got from
//!   someone else included.
//!
//! Handles are overlapped, so reads and writes can time out (a pending
//! operation is cancelled and its result collected before returning, so no
//! byte read is lost and no buffer outlives the call).

use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use windows_sys::Win32::Foundation::{
    LocalFree, ERROR_BROKEN_PIPE, ERROR_CANNOT_IMPERSONATE, ERROR_IO_PENDING, ERROR_NO_DATA,
    ERROR_OPERATION_ABORTED, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, ERROR_PIPE_NOT_CONNECTED,
    HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, RevertToSelf, SecurityAnonymous, TokenImpersonationLevel,
    PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, SECURITY_IMPERSONATION_LEVEL, TOKEN_QUERY,
};
use windows_sys::Win32::Storage::FileSystem::{
    ReadFile, WriteFile, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, PIPE_ACCESS_DUPLEX,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId,
    GetNamedPipeServerProcessId, ImpersonateNamedPipeClient, PeekNamedPipe, PIPE_READMODE_BYTE,
    PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, GetCurrentThread, OpenThreadToken, WaitForSingleObject, INFINITE,
};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};

use crate::sddl::{control_pipe_sddl, PipeOwner};
use crate::trust::{DaemonTrust, PipeServer, YIPD_SERVICE_SID};

pub use crate::sid::{
    lookup_group_sid, process_is_local_system, process_may_serve, process_user_sid,
};

/// The pipe `yipd` listens on by default; yip-client's `DEFAULT_WINDOWS_PIPE`.
pub const DEFAULT_CONTROL_PIPE: &str = r"\\.\pipe\yipd";

/// Each direction's pipe buffer.
const PIPE_BUFFER: u32 = 64 * 1024;

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// A security descriptor from `ConvertStringSecurityDescriptorToSecurityDescriptorW`.
struct SecurityDescriptor(PSECURITY_DESCRIPTOR);

// SAFETY: the descriptor is immutable after creation and only read by
// CreateNamedPipeW, from whichever thread owns the listener.
unsafe impl Send for SecurityDescriptor {}

impl SecurityDescriptor {
    fn from_sddl(sddl: &str) -> io::Result<Self> {
        let sddl = wide(sddl);
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: `sddl` is NUL-terminated; `sd` receives a LocalAlloc'd
        // descriptor, freed in Drop.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &raw mut sd,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(sd))
    }
}

impl Drop for SecurityDescriptor {
    fn drop(&mut self) {
        // SAFETY: allocated by LocalAlloc in `from_sddl`, freed once.
        unsafe { LocalFree(self.0) };
    }
}

/// One end of a pipe. A server instance is disconnected
/// (`DisconnectNamedPipe`) before it is closed: until then it would count
/// against the pipe's instances for as long as the client keeps its end
/// open, and a client that never closes could use them all up.
struct PipeHandle {
    handle: OwnedHandle,
    server: bool,
}

impl PipeHandle {
    fn raw(&self) -> HANDLE {
        self.handle.as_raw_handle()
    }
}

impl Drop for PipeHandle {
    fn drop(&mut self) {
        if self.server {
            // SAFETY: our own server instance; harmless if not connected.
            unsafe { DisconnectNamedPipe(self.raw()) };
        }
    }
}

/// A manual-reset event for one overlapped operation at a time.
fn new_event() -> io::Result<OwnedHandle> {
    // SAFETY: no attributes, no name; the handle is owned below.
    let ev = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
    if ev.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a fresh handle nobody else owns.
    Ok(unsafe { OwnedHandle::from_raw_handle(ev) })
}

fn timeout_ms(t: Option<Duration>) -> u32 {
    t.map_or(INFINITE, |d| {
        u32::try_from(d.as_millis())
            .unwrap_or(INFINITE - 1)
            .clamp(1, INFINITE - 1)
    })
}

/// How an overlapped operation ended.
enum Outcome {
    Done(u32),
    TimedOut,
    Failed(io::Error),
}

/// Run one overlapped operation on `handle`: `start` issues it with the
/// OVERLAPPED it is given, then this waits up to `timeout` and, if the time
/// runs out, cancels it. Its result is always collected (waiting for the
/// cancel to land), so whatever it transferred is reported and nothing it
/// points to is used after this returns.
fn overlapped(
    handle: HANDLE,
    event: &OwnedHandle,
    timeout: Option<Duration>,
    start: impl FnOnce(*mut OVERLAPPED) -> i32,
) -> Outcome {
    // SAFETY: OVERLAPPED is plain data; all zero is its initial state.
    let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
    ov.hEvent = event.as_raw_handle();
    if start(&raw mut ov) == 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(i32::try_from(ERROR_IO_PENDING).unwrap_or(0)) {
            return Outcome::Failed(err);
        }
        // SAFETY: `ov.hEvent` is a live event.
        if unsafe { WaitForSingleObject(ov.hEvent, timeout_ms(timeout)) } != WAIT_OBJECT_0 {
            // SAFETY: cancels only this operation; harmless if it finished.
            unsafe { CancelIoEx(handle, &raw const ov) };
        }
    }
    let mut n = 0u32;
    // SAFETY: `ov` is the operation's OVERLAPPED; waiting (TRUE) returns
    // only once the operation is complete or cancelled.
    if unsafe { GetOverlappedResult(handle, &raw const ov, &raw mut n, 1) } != 0 {
        return Outcome::Done(n);
    }
    let err = io::Error::last_os_error();
    match err.raw_os_error().and_then(|e| u32::try_from(e).ok()) {
        Some(ERROR_OPERATION_ABORTED) if n > 0 => Outcome::Done(n),
        Some(ERROR_OPERATION_ABORTED) => Outcome::TimedOut,
        _ => Outcome::Failed(err),
    }
}

/// The listening end of the control pipe.
pub struct PipeListener {
    name: Vec<u16>,
    sd: SecurityDescriptor,
    /// The control group, whose members are told apart by their token.
    group: Option<Arc<crate::sid::Sid>>,
    /// The most instances at once (connected ones and the listening one).
    max_instances: u32,
    /// The instance waiting for the next client.
    next: PipeHandle,
    event: OwnedHandle,
}

impl PipeListener {
    /// Create the first instance of pipe `name` (`\\.\pipe\...`), failing if
    /// the name is taken. Owned by LocalSystem (S-1-5-18) when this process
    /// is LocalSystem, by `NT SERVICE\yipd` when it is that, else by the
    /// token's default owner (Administrators, for an elevated admin).
    ///
    /// Only LocalSystem or an elevated administrator may serve the pipe:
    /// anyone else could create the first instance but not the next ones,
    /// which the DACL keeps for SY and BA.
    /// `group` is the control group's SID (see
    /// [`control_pipe_sddl`]); `max_instances` caps the pipe's instances
    /// (`1..=255`), so a client cannot have it open more.
    pub fn bind(name: &str, group: Option<&str>, max_instances: u32) -> io::Result<Self> {
        if !process_may_serve()? {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "the control pipe needs yipd to run as LocalSystem or an elevated Administrator",
            ));
        }
        let owner = if process_is_local_system()? {
            PipeOwner::LocalSystem
        } else if crate::sid::process_user_sid()?.eq_ignore_ascii_case(YIPD_SERVICE_SID) {
            PipeOwner::ServiceAccount
        } else {
            PipeOwner::TokenDefault
        };
        let sd = SecurityDescriptor::from_sddl(&control_pipe_sddl(owner, group))?;
        let group = group
            .map(crate::sid::Sid::from_string)
            .transpose()?
            .map(Arc::new);
        let max_instances = max_instances.clamp(1, PIPE_UNLIMITED_INSTANCES - 1);
        let name = wide(name);
        let next = create_instance(&name, &sd, true, max_instances)?;
        Ok(Self {
            name,
            sd,
            group,
            max_instances,
            next,
            event: new_event()?,
        })
    }

    /// Wait for the next client. The next instance is created as soon as one
    /// connects, before this returns; a client arriving in between sees
    /// `ERROR_PIPE_BUSY` and retries (see [`connect`]). On an error the
    /// connected instance is kept, so calling again picks it up.
    pub fn accept(&mut self) -> io::Result<PipeStream> {
        loop {
            let handle = self.next.raw();
            // SAFETY: `handle` is our listening instance; the OVERLAPPED is
            // kept alive by `overlapped` until the connect completes.
            let outcome = overlapped(handle, &self.event, None, |ov| unsafe {
                ConnectNamedPipe(handle, ov)
            });
            let connected = match outcome {
                Outcome::Done(_) => true,
                Outcome::Failed(e)
                    if e.raw_os_error() == i32::try_from(ERROR_PIPE_CONNECTED).ok() =>
                {
                    true
                }
                // The client came and went: this instance is spent.
                Outcome::Failed(e) if e.raw_os_error() == i32::try_from(ERROR_NO_DATA).ok() => {
                    false
                }
                // Anything else: this instance may be stuck in that state,
                // so it is replaced before the error is returned, and the
                // next call waits on a fresh one.
                Outcome::Failed(e) => {
                    let spare = create_instance(&self.name, &self.sd, false, self.max_instances)?;
                    drop(std::mem::replace(&mut self.next, spare));
                    return Err(e);
                }
                Outcome::TimedOut => false,
            };
            let spare = create_instance(&self.name, &self.sd, false, self.max_instances)?;
            let used = std::mem::replace(&mut self.next, spare);
            if connected {
                return PipeStream::new(used, self.group.clone());
            }
        }
    }
}

/// One instance of the pipe, overlapped, byte mode, local clients only.
fn create_instance(
    name: &[u16],
    sd: &SecurityDescriptor,
    first: bool,
    max_instances: u32,
) -> io::Result<PipeHandle> {
    let attrs = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(std::mem::size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(0),
        lpSecurityDescriptor: sd.0,
        bInheritHandle: 0,
    };
    let mut open_mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED;
    if first {
        open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
    }
    // SAFETY: `name` is NUL-terminated and `attrs` points to a live
    // descriptor for the duration of the call.
    let h = unsafe {
        CreateNamedPipeW(
            name.as_ptr(),
            open_mode,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            max_instances,
            PIPE_BUFFER,
            PIPE_BUFFER,
            0,
            &raw const attrs,
        )
    };
    if h == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    Ok(PipeHandle {
        // SAFETY: a fresh handle nobody else owns.
        handle: unsafe { OwnedHandle::from_raw_handle(h) },
        server: true,
    })
}

/// Who is on the other end of a [`PipeStream`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientIdentity {
    /// `GetNamedPipeClientProcessId`, for the log.
    pub pid: u32,
    /// The client token's user, `S-1-5-...`.
    pub user_sid: String,
    /// The user is LocalSystem.
    pub system: bool,
    /// Administrators is enabled in the token (an elevated administrator;
    /// a UAC-filtered one holds it for deny only and is not).
    pub admin: bool,
    /// The token holds the control group (enabled).
    pub member: bool,
}

/// Undoes `ImpersonateNamedPipeClient` when dropped. A thread that cannot
/// stop impersonating must not run on as the client: abort.
struct Impersonation;

impl Drop for Impersonation {
    fn drop(&mut self) {
        // SAFETY: no arguments; reverts this thread's token.
        if unsafe { RevertToSelf() } == 0 {
            std::process::abort();
        }
    }
}

/// A connected control client. Clones share the pipe; each has its own
/// events and timeouts.
pub struct PipeStream {
    handle: Arc<PipeHandle>,
    group: Option<Arc<crate::sid::Sid>>,
    read_event: OwnedHandle,
    write_event: OwnedHandle,
    /// Milliseconds, 0 for none.
    read_timeout: AtomicU64,
    write_timeout: AtomicU64,
}

impl std::fmt::Debug for PipeStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PipeStream")
            .field("handle", &self.handle.raw())
            .finish_non_exhaustive()
    }
}

fn to_ms(t: Option<Duration>) -> u64 {
    t.map_or(0, |d| {
        u64::try_from(d.as_millis()).unwrap_or(u64::MAX).max(1)
    })
}

fn from_ms(ms: u64) -> Option<Duration> {
    (ms != 0).then(|| Duration::from_millis(ms))
}

impl PipeStream {
    fn new(handle: PipeHandle, group: Option<Arc<crate::sid::Sid>>) -> io::Result<Self> {
        Ok(Self {
            handle: Arc::new(handle),
            group,
            read_event: new_event()?,
            write_event: new_event()?,
            read_timeout: AtomicU64::new(0),
            write_timeout: AtomicU64::new(0),
        })
    }

    /// Another handle to the same connection, with the same timeouts.
    pub fn try_clone(&self) -> io::Result<Self> {
        Ok(Self {
            handle: self.handle.clone(),
            group: self.group.clone(),
            read_event: new_event()?,
            write_event: new_event()?,
            read_timeout: AtomicU64::new(self.read_timeout.load(Ordering::Relaxed)),
            write_timeout: AtomicU64::new(self.write_timeout.load(Ordering::Relaxed)),
        })
    }

    /// How long a read waits; `None` for ever. A read that times out
    /// returns `ErrorKind::TimedOut`.
    pub fn set_read_timeout(&self, t: Option<Duration>) -> io::Result<()> {
        self.read_timeout.store(to_ms(t), Ordering::Relaxed);
        Ok(())
    }

    /// How long a write waits; `None` for ever.
    pub fn set_write_timeout(&self, t: Option<Duration>) -> io::Result<()> {
        self.write_timeout.store(to_ms(t), Ordering::Relaxed);
        Ok(())
    }

    /// Who connected: the client's process id, and its user and groups
    /// from its token, read by impersonating it on this thread just long
    /// enough to open the token. A client that connected anonymously (or at
    /// `SecurityAnonymous`) has no token to read and gets an error.
    pub fn client_identity(&self) -> io::Result<ClientIdentity> {
        let h = self.handle.raw();
        let mut pid = 0u32;
        // SAFETY: `h` is a connected pipe instance.
        if unsafe { GetNamedPipeClientProcessId(h, &raw mut pid) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let token = {
            // SAFETY: `h` is a connected pipe instance.
            if unsafe { ImpersonateNamedPipeClient(h) } == 0 {
                return Err(io::Error::last_os_error());
            }
            let _revert = Impersonation;
            let mut token: HANDLE = std::ptr::null_mut();
            // SAFETY: a pseudo-handle for this thread; no arguments.
            let thread = unsafe { GetCurrentThread() };
            // SAFETY: opened with the process's own rights (OpenAsSelf), so
            // the client's token need not grant us access to itself.
            if unsafe { OpenThreadToken(thread, TOKEN_QUERY, 1, &raw mut token) } == 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: a fresh handle nobody else owns.
            unsafe { OwnedHandle::from_raw_handle(token) }
        };
        // Defence in depth: an anonymous token says nothing about who the
        // client is (opening one normally fails already).
        if impersonation_level(token.as_raw_handle())? == SecurityAnonymous {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "the client connected anonymously",
            ));
        }
        let facts = crate::sid::token_facts(token.as_raw_handle(), self.group.as_deref())?;
        Ok(ClientIdentity {
            pid,
            user_sid: facts.user_sid,
            system: facts.system,
            admin: facts.admin,
            member: facts.member,
        })
    }

    /// Before this end is dropped (which disconnects a server instance
    /// and throws away whatever the client has not read yet): wait up to
    /// `wait` for the client to close its end, reading and discarding
    /// anything it still sends.
    pub fn linger(&mut self, wait: Duration) {
        let deadline = std::time::Instant::now() + wait;
        let mut buf = [0u8; 4096];
        loop {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                return;
            }
            self.read_timeout
                .store(to_ms(Some(left)), Ordering::Relaxed);
            match io::Read::read(self, &mut buf) {
                Ok(0) | Err(_) => return,
                Ok(_) => {}
            }
        }
    }

    fn result(outcome: Outcome) -> io::Result<usize> {
        match outcome {
            Outcome::Done(n) => Ok(usize::try_from(n).unwrap_or(usize::MAX)),
            Outcome::TimedOut => Err(io::ErrorKind::TimedOut.into()),
            Outcome::Failed(e) => Err(e),
        }
    }
}

/// Whether [`PipeStream::client_identity`] failed because the client
/// opened the pipe without `SECURITY_SQOS_PRESENT` (dynamic tracking:
/// `ERROR_CANNOT_IMPERSONATE` until something is read). Such a client is
/// refused, never identified after a read: with dynamic tracking its
/// token is whatever it impersonates when it writes, which could be an
/// identification token it got from an administrator.
pub fn needs_read_to_identify(e: &io::Error) -> bool {
    e.raw_os_error() == i32::try_from(ERROR_CANNOT_IMPERSONATE).ok()
}

/// What a client that must reopen the pipe with [`CLIENT_SECURITY_QOS`]
/// is told.
pub const SQOS_REQUIRED: &str = "open the control pipe with \
    SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION and static tracking \
    (no SECURITY_CONTEXT_TRACKING); other clients cannot be identified";

/// The impersonation level of the impersonation token `token`.
fn impersonation_level(token: HANDLE) -> io::Result<SECURITY_IMPERSONATION_LEVEL> {
    let mut level: SECURITY_IMPERSONATION_LEVEL = SecurityAnonymous;
    let mut len = 0u32;
    let size = u32::try_from(std::mem::size_of::<SECURITY_IMPERSONATION_LEVEL>()).unwrap_or(0);
    // SAFETY: `level` is `size` writable bytes, which is what this class
    // returns.
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenImpersonationLevel,
            (&raw mut level).cast(),
            size,
            &raw mut len,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(level)
}

fn is_disconnect(e: &io::Error) -> bool {
    e.raw_os_error()
        .and_then(|c| u32::try_from(c).ok())
        .is_some_and(|c| {
            matches!(
                c,
                ERROR_BROKEN_PIPE | ERROR_PIPE_NOT_CONNECTED | ERROR_NO_DATA
            )
        })
}

impl io::Read for PipeStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let h = self.handle.raw();
        let len = u32::try_from(buf.len()).unwrap_or(u32::MAX);
        let ptr = buf.as_mut_ptr();
        let timeout = from_ms(self.read_timeout.load(Ordering::Relaxed));
        // SAFETY: `buf` outlives the operation, which `overlapped` waits out.
        let outcome = overlapped(h, &self.read_event, timeout, |ov| unsafe {
            ReadFile(h, ptr, len, std::ptr::null_mut(), ov)
        });
        match Self::result(outcome) {
            // The client closed its end: end of stream.
            Err(e) if is_disconnect(&e) => Ok(0),
            r => r,
        }
    }
}

impl io::Write for PipeStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let h = self.handle.raw();
        let len = u32::try_from(buf.len()).unwrap_or(u32::MAX);
        let ptr = buf.as_ptr();
        let timeout = from_ms(self.write_timeout.load(Ordering::Relaxed));
        // SAFETY: `buf` outlives the operation, which `overlapped` waits out.
        let outcome = overlapped(h, &self.write_event, timeout, |ov| unsafe {
            WriteFile(h, ptr, len, std::ptr::null_mut(), ov)
        });
        match Self::result(outcome) {
            Err(e) if is_disconnect(&e) => Err(io::ErrorKind::BrokenPipe.into()),
            r => r,
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// What a control client asks for: the server may read who the client is
/// (`SecurityIdentification`), never act as it.
pub const CLIENT_SECURITY_QOS: u32 =
    windows_sys::Win32::Storage::FileSystem::SECURITY_IDENTIFICATION;

/// Open the control pipe `name` as a client, as `yipctl` does:
/// - asking for [`crate::sddl::CLIENT_RIGHTS`] only, what the DACL grants
///   the control group;
/// - at identification level ([`CLIENT_SECURITY_QOS`]), so even a rogue
///   server cannot act as the user;
/// - retrying for up to two seconds while every instance is busy;
/// - overlapped, so the returned stream's reads and writes can time out;
/// - only if [`DaemonTrust`] (yip-client's rules: the pipe's owner, then
///   the serving process's user) accepts the server; a pipe another user
///   made under the name while `yipd` was down is refused.
pub fn connect(name: &str) -> io::Result<PipeStream> {
    connect_trusting(name, &DaemonTrust::default())
}

/// [`connect`] with explicit trust.
pub fn connect_trusting(name: &str, trust: &DaemonTrust) -> io::Result<PipeStream> {
    use std::os::windows::fs::OpenOptionsExt;
    // A remote name would be opened over SMB, with this user's NTLM
    // credentials offered to whoever answers.
    crate::trust::check_local_pipe_name(name)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let mut tries = 0;
    let file = loop {
        // Exactly what the DACL grants the control group: asking for
        // GENERIC_WRITE would include FILE_CREATE_PIPE_INSTANCE, which it
        // is (deliberately) not granted.
        match std::fs::OpenOptions::new()
            .access_mode(crate::sddl::CLIENT_RIGHTS)
            .security_qos_flags(CLIENT_SECURITY_QOS)
            .custom_flags(FILE_FLAG_OVERLAPPED)
            .open(name)
        {
            Ok(f) => break f,
            Err(e) if e.raw_os_error() == i32::try_from(ERROR_PIPE_BUSY).ok() && tries < 100 => {
                tries += 1;
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => return Err(e),
        }
    };
    let server = pipe_server(file.as_raw_handle());
    trust.check(&server).map_err(|why| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{name} is not yipd's: {why}"),
        )
    })?;
    PipeStream::new(
        PipeHandle {
            handle: OwnedHandle::from(file),
            server: false,
        },
        None,
    )
}

/// What Windows says about the server of the pipe `handle`: the owner,
/// then the server's user between two reads of its PID. The process stays
/// open across the second read, so its PID cannot have been reused.
fn pipe_server(handle: HANDLE) -> PipeServer {
    let server_pid = || {
        let mut pid = 0u32;
        // SAFETY: `handle` is an open client end of a pipe.
        if unsafe { GetNamedPipeServerProcessId(handle, &raw mut pid) } == 0 {
            Err(format!(
                "GetNamedPipeServerProcessId: {}",
                io::Error::last_os_error()
            ))
        } else {
            Ok(pid)
        }
    };
    // Still connected: a server that went away leaves its PID free for
    // reuse, and the check below would be about some other process.
    let connected = || {
        // SAFETY: `handle` is an open client end; nothing is read.
        let ok = unsafe {
            PeekNamedPipe(
                handle,
                std::ptr::null_mut(),
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            Err(format!(
                "the pipe closed while it was checked: {}",
                io::Error::last_os_error()
            ))
        } else {
            Ok(())
        }
    };
    let owner_sid = crate::sid::handle_owner(handle);
    let pid_before = server_pid();
    let (user_sid, pid_after) = match &pid_before {
        Ok(pid) => crate::sid::process_user(*pid, || connected().and_then(|()| server_pid())),
        Err(e) => (Err(Some(e.clone())), Err(e.clone())),
    };
    PipeServer {
        owner_sid,
        pid_before,
        pid_after,
        user_sid,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timeouts_round_trip() {
        assert_eq!(from_ms(to_ms(None)), None);
        let t = Some(Duration::from_millis(250));
        assert_eq!(from_ms(to_ms(t)), t);
        // Below a millisecond still waits, never "for ever".
        assert_eq!(
            from_ms(to_ms(Some(Duration::from_micros(10)))),
            Some(Duration::from_millis(1))
        );
        assert_eq!(timeout_ms(None), INFINITE);
        assert_eq!(timeout_ms(Some(Duration::ZERO)), 1);
        assert_eq!(
            timeout_ms(Some(Duration::from_secs(u64::MAX))),
            INFINITE - 1
        );
    }
}
