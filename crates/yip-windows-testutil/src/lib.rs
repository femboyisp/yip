//! Other Windows identities for yip's control pipe tests: a temporary
//! local user logged on interactively, a temporary local group, this
//! process's token with Administrators disabled, and running code as any
//! of them. Creating users and groups needs Administrator rights.
//!
//! Not published: these helpers add and delete accounts, which belongs in
//! tests only. Off Windows the crate is empty.
#![cfg(windows)]

use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};

use windows_sys::Win32::Foundation::{LocalFree, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::NetworkManagement::NetManagement::{
    NetLocalGroupAdd, NetLocalGroupAddMembers, NetLocalGroupDel, NetUserAdd, NetUserDel,
    LOCALGROUP_INFO_0, LOCALGROUP_MEMBERS_INFO_3, UF_DONT_EXPIRE_PASSWD, UF_SCRIPT, USER_INFO_1,
    USER_PRIV_USER,
};
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::{
    CreateRestrictedToken, CreateWellKnownSid, GetTokenInformation, ImpersonateLoggedOnUser,
    LogonUserW, RevertToSelf, TokenUser, WinBuiltinAdministratorsSid, DISABLE_MAX_PRIVILEGE,
    LOGON32_LOGON_INTERACTIVE, LOGON32_PROVIDER_DEFAULT, SID_AND_ATTRIBUTES, TOKEN_ASSIGN_PRIMARY,
    TOKEN_DUPLICATE, TOKEN_IMPERSONATE, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, OPEN_EXISTING, PIPE_ACCESS_DUPLEX,
    SECURITY_CONTEXT_TRACKING, SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT,
};
use windows_sys::Win32::System::Pipes::{
    CreateNamedPipeW, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn net(what: &str, rc: u32) -> io::Result<()> {
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::other(format!("{what} failed: {rc}")))
    }
}

fn random_hex(bytes: usize) -> io::Result<String> {
    let mut rnd = vec![0u8; bytes];
    getrandom::fill(&mut rnd).map_err(|e| io::Error::other(format!("os rng: {e}")))?;
    Ok(rnd.iter().map(|b| format!("{b:02x}")).collect())
}

/// A local user created for a test and deleted when dropped.
pub struct TempLocalUser {
    name: String,
    password: String,
}

impl TempLocalUser {
    /// A new ordinary (non-administrator) local user with a random name
    /// and password.
    pub fn create() -> io::Result<Self> {
        let hex = random_hex(12)?;
        let name = format!("yipt{}", &hex[..12]);
        let password = format!("Yp!{hex}aZ9");
        let mut wname = wide(&name);
        let mut wpass = wide(&password);
        let info = USER_INFO_1 {
            usri1_name: wname.as_mut_ptr(),
            usri1_password: wpass.as_mut_ptr(),
            usri1_password_age: 0,
            usri1_priv: USER_PRIV_USER,
            usri1_home_dir: std::ptr::null_mut(),
            usri1_comment: std::ptr::null_mut(),
            usri1_flags: UF_SCRIPT | UF_DONT_EXPIRE_PASSWD,
            usri1_script_path: std::ptr::null_mut(),
        };
        // SAFETY: `info` and the strings it points to outlive the call.
        let rc = unsafe {
            NetUserAdd(
                std::ptr::null(),
                1,
                (&raw const info).cast(),
                std::ptr::null_mut(),
            )
        };
        net("NetUserAdd", rc)?;
        Ok(Self { name, password })
    }

    /// The account name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The user logged on interactively, as a desktop user is.
    pub fn logon_interactive(&self) -> io::Result<OwnedHandle> {
        let (name, dot, pass) = (wide(&self.name), wide("."), wide(&self.password));
        let mut token: HANDLE = std::ptr::null_mut();
        // SAFETY: NUL-terminated strings; `token` receives a new handle.
        let ok = unsafe {
            LogonUserW(
                name.as_ptr(),
                dot.as_ptr(),
                pass.as_ptr(),
                LOGON32_LOGON_INTERACTIVE,
                LOGON32_PROVIDER_DEFAULT,
                &raw mut token,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: a fresh handle nobody else owns.
        Ok(unsafe { OwnedHandle::from_raw_handle(token) })
    }
}

impl Drop for TempLocalUser {
    fn drop(&mut self) {
        let name = wide(&self.name);
        // SAFETY: NUL-terminated name.
        unsafe { NetUserDel(std::ptr::null(), name.as_ptr()) };
    }
}

/// A local group created for a test and deleted when dropped.
pub struct TempLocalGroup {
    name: String,
}

impl TempLocalGroup {
    /// A new, empty local group with a random name.
    pub fn create() -> io::Result<Self> {
        let name = format!("yipg{}", random_hex(6)?);
        let mut wname = wide(&name);
        let info = LOCALGROUP_INFO_0 {
            lgrpi0_name: wname.as_mut_ptr(),
        };
        // SAFETY: `info` and its string outlive the call.
        let rc = unsafe {
            NetLocalGroupAdd(
                std::ptr::null(),
                0,
                (&raw const info).cast(),
                std::ptr::null_mut(),
            )
        };
        net("NetLocalGroupAdd", rc)?;
        Ok(Self { name })
    }

    /// The group name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Make `user` a member. Takes effect at the user's next logon.
    pub fn add(&self, user: &TempLocalUser) -> io::Result<()> {
        let group = wide(&self.name);
        // Level 3 resolves `DOMAIN\name` like LookupAccountNameW, which
        // has no `.` for this machine: name it.
        let member = match std::env::var("COMPUTERNAME") {
            Ok(computer) => format!("{computer}\\{}", user.name),
            Err(_) => user.name.clone(),
        };
        let mut member = wide(&member);
        let info = LOCALGROUP_MEMBERS_INFO_3 {
            lgrmi3_domainandname: member.as_mut_ptr(),
        };
        // SAFETY: NUL-terminated strings; one entry.
        let rc = unsafe {
            NetLocalGroupAddMembers(
                std::ptr::null(),
                group.as_ptr(),
                3,
                (&raw const info).cast(),
                1,
            )
        };
        net("NetLocalGroupAddMembers", rc)
    }
}

impl Drop for TempLocalGroup {
    fn drop(&mut self) {
        let name = wide(&self.name);
        // SAFETY: NUL-terminated name.
        unsafe { NetLocalGroupDel(std::ptr::null(), name.as_ptr()) };
    }
}

fn process_token(access: u32) -> io::Result<OwnedHandle> {
    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: a pseudo-handle for this process; no arguments.
    let process = unsafe { GetCurrentProcess() };
    // SAFETY: `token` receives a new handle.
    if unsafe { OpenProcessToken(process, access, &raw mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a fresh handle nobody else owns.
    Ok(unsafe { OwnedHandle::from_raw_handle(token) })
}

/// This process's user, as `S-1-...`.
pub fn current_user_sid() -> io::Result<String> {
    let token = process_token(TOKEN_QUERY)?;
    let mut buf = [0u64; 64];
    let mut len = 0u32;
    // SAFETY: `buf` is 512 writable bytes and the size says so.
    let ok = unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            buf.as_mut_ptr().cast(),
            512,
            &raw mut len,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a TOKEN_USER whose SID points into `buf`.
    let sid = unsafe { buf.as_ptr().cast::<TOKEN_USER>().read() }.User.Sid;
    let mut out: *mut u16 = std::ptr::null_mut();
    // SAFETY: a valid SID; `out` is LocalAlloc'd, freed below.
    if unsafe { ConvertSidToStringSidW(sid, &raw mut out) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut n = 0;
    // SAFETY: NUL-terminated.
    while unsafe { *out.wrapping_add(n) } != 0 {
        n += 1;
    }
    // SAFETY: `n` initialized u16s.
    let s = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(out, n) });
    // SAFETY: freed once.
    unsafe { LocalFree(out.cast()) };
    Ok(s)
}

/// This process's token with Administrators set to deny-only and every
/// privilege but SeChangeNotify removed: an unelevated process of the
/// same user, to an access check.
pub fn token_without_administrators() -> io::Result<OwnedHandle> {
    let own =
        process_token(TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY | TOKEN_IMPERSONATE)?;
    let mut admins = [0u32; 17];
    let mut len = 68u32;
    // SAFETY: a 68-byte buffer, as `len` says.
    if unsafe {
        CreateWellKnownSid(
            WinBuiltinAdministratorsSid,
            std::ptr::null_mut(),
            admins.as_mut_ptr().cast(),
            &raw mut len,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let disable = SID_AND_ATTRIBUTES {
        Sid: admins.as_mut_ptr().cast(),
        Attributes: 0,
    };
    let mut out: HANDLE = std::ptr::null_mut();
    // SAFETY: `own` is a live token, `disable` one valid entry, `out`
    // receives a new handle.
    let ok = unsafe {
        CreateRestrictedToken(
            own.as_raw_handle(),
            DISABLE_MAX_PRIVILEGE,
            1,
            &raw const disable,
            0,
            std::ptr::null(),
            0,
            std::ptr::null(),
            &raw mut out,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a fresh handle nobody else owns.
    Ok(unsafe { OwnedHandle::from_raw_handle(out) })
}

/// Reverts this thread's impersonation when dropped, even on a panic; a
/// thread that cannot revert must not run on: abort.
struct Revert;

impl Drop for Revert {
    fn drop(&mut self) {
        // SAFETY: reverts this thread's token.
        if unsafe { RevertToSelf() } == 0 {
            std::process::abort();
        }
    }
}

/// Run `f` on this thread as `token`'s holder.
pub fn with_token<R>(token: &OwnedHandle, f: impl FnOnce() -> io::Result<R>) -> io::Result<R> {
    // SAFETY: `token` is a live token handle.
    if unsafe { ImpersonateLoggedOnUser(token.as_raw_handle()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let _revert = Revert;
    f()
}

/// A pipe named `name` with the default security, as anyone could make it
/// (owned by whoever runs this): a squatter on yipd's name.
pub fn squat_pipe(name: &str) -> io::Result<OwnedHandle> {
    let name = wide(name);
    // SAFETY: NUL-terminated name; default security (null attributes).
    let h = unsafe {
        CreateNamedPipeW(
            name.as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_BYTE,
            PIPE_UNLIMITED_INSTANCES,
            4096,
            4096,
            0,
            std::ptr::null(),
        )
    };
    if h == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a fresh handle nobody else owns.
    Ok(unsafe { OwnedHandle::from_raw_handle(h) })
}

/// Another instance of the existing pipe `name` (`max_instances` must be
/// what its server gave): what a rogue server would add to intercept the
/// next clients. Needs `FILE_CREATE_PIPE_INSTANCE` on the pipe.
pub fn add_pipe_instance(name: &str, max_instances: u32) -> io::Result<OwnedHandle> {
    let name = wide(name);
    // SAFETY: NUL-terminated name; a new instance takes the pipe's security.
    let h = unsafe {
        CreateNamedPipeW(
            name.as_ptr(),
            PIPE_ACCESS_DUPLEX,
            PIPE_TYPE_BYTE,
            max_instances,
            4096,
            4096,
            0,
            std::ptr::null(),
        )
    };
    if h == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a fresh handle nobody else owns.
    Ok(unsafe { OwnedHandle::from_raw_handle(h) })
}

/// The pipe `name` opened with `access` and no `SECURITY_SQOS_PRESENT`:
/// dynamic tracking at impersonation level, as .NET's
/// `NamedPipeClientStream` opens it unless given a level.
pub fn open_without_qos(name: &str, access: u32) -> io::Result<std::fs::File> {
    open_with_flags(name, access, 0)
}

/// SQOS present at identification level, but with dynamic tracking: the
/// server must refuse it.
pub const SQOS_DYNAMIC_IDENTIFICATION: u32 =
    SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION | SECURITY_CONTEXT_TRACKING;

/// The pipe `name` opened with `access` and `flags` (`CreateFileW`'s
/// `dwFlagsAndAttributes`: the `SECURITY_*` quality-of-service bits).
pub fn open_with_flags(name: &str, access: u32, flags: u32) -> io::Result<std::fs::File> {
    let name = wide(name);
    // SAFETY: NUL-terminated name; no security attributes or template.
    let h = unsafe {
        CreateFileW(
            name.as_ptr(),
            access,
            0,
            std::ptr::null(),
            OPEN_EXISTING,
            flags,
            std::ptr::null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a fresh handle nobody else owns.
    Ok(std::fs::File::from(unsafe {
        OwnedHandle::from_raw_handle(h)
    }))
}
