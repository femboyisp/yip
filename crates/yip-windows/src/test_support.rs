//! Other identities for tests (feature `test-support`): a temporary local
//! user logged on interactively, a token with Administrators disabled, and
//! running code as either.

use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};

use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::NetworkManagement::NetManagement::{
    NetUserAdd, NetUserDel, UF_DONT_EXPIRE_PASSWD, UF_SCRIPT, USER_INFO_1, USER_PRIV_USER,
};
use windows_sys::Win32::Security::{
    CreateRestrictedToken, ImpersonateLoggedOnUser, LogonUserW, RevertToSelf,
    DISABLE_MAX_PRIVILEGE, LOGON32_LOGON_INTERACTIVE, LOGON32_PROVIDER_DEFAULT, SID_AND_ATTRIBUTES,
    TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE, TOKEN_IMPERSONATE, TOKEN_QUERY,
};

use crate::sid::{is_member, process_token, Sid, WinBuiltinAdministratorsSid, WinInteractiveSid};

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// A local user created for a test and deleted when dropped. Creating one
/// needs Administrator rights.
pub struct TempLocalUser {
    name: String,
    password: String,
}

impl TempLocalUser {
    /// A new ordinary (non-administrator) local user with a random name
    /// and password.
    pub fn create() -> io::Result<Self> {
        let mut rnd = [0u8; 12];
        getrandom_fill(&mut rnd)?;
        let hex: String = rnd.iter().map(|b| format!("{b:02x}")).collect();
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
        if rc != 0 {
            return Err(io::Error::other(format!("NetUserAdd failed: {rc}")));
        }
        Ok(Self { name, password })
    }

    /// The user logged on interactively: its token carries the
    /// Interactive SID, as a desktop user's does.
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

fn getrandom_fill(buf: &mut [u8]) -> io::Result<()> {
    getrandom::fill(buf).map_err(|e| io::Error::other(format!("os rng: {e}")))
}

/// This process's token with Administrators set to deny-only and every
/// privilege but SeChangeNotify removed: what an unelevated process of the
/// same user looks like to an access check.
pub fn token_without_administrators() -> io::Result<OwnedHandle> {
    let own =
        process_token(TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY | TOKEN_IMPERSONATE)?;
    let admins = Sid::well_known(WinBuiltinAdministratorsSid)?;
    let disable = SID_AND_ATTRIBUTES {
        Sid: admins.as_psid(),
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

/// This process's user, as `S-1-...`.
pub fn current_user_sid() -> io::Result<String> {
    crate::sid::process_user_sid()
}

/// Whether `token` holds the Interactive SID.
pub fn is_interactive(token: &OwnedHandle) -> io::Result<bool> {
    with_token(token, || {
        let thread = thread_token()?;
        is_member(thread.as_raw_handle(), WinInteractiveSid)
    })
}

/// This thread's impersonation token.
fn thread_token() -> io::Result<OwnedHandle> {
    use windows_sys::Win32::System::Threading::{GetCurrentThread, OpenThreadToken};
    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: `token` receives a new handle.
    if unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &raw mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a fresh handle nobody else owns.
    Ok(unsafe { OwnedHandle::from_raw_handle(token) })
}

/// Run `f` on this thread as `token`'s holder.
pub fn with_token<R>(token: &OwnedHandle, f: impl FnOnce() -> io::Result<R>) -> io::Result<R> {
    // SAFETY: `token` is a live token handle.
    if unsafe { ImpersonateLoggedOnUser(token.as_raw_handle()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let result = f();
    // SAFETY: reverts this thread's token.
    if unsafe { RevertToSelf() } == 0 {
        std::process::abort();
    }
    result
}

/// A pipe named `name` with the default security, as anyone could make it
/// (owned by whoever runs this): a squatter on yipd's name.
pub fn squat_pipe(name: &str) -> io::Result<OwnedHandle> {
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX,
    };
    use windows_sys::Win32::System::Pipes::{
        CreateNamedPipeW, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES,
    };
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
