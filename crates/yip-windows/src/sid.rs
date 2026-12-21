//! SIDs and token queries.

use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};

use windows_sys::Win32::Foundation::{LocalFree, HANDLE};
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::{
    CheckTokenMembership, CreateWellKnownSid, EqualSid, GetTokenInformation, TokenUser, PSID,
    TOKEN_QUERY, TOKEN_USER, WELL_KNOWN_SID_TYPE,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

pub(crate) use windows_sys::Win32::Security::{
    WinBuiltinAdministratorsSid, WinInteractiveSid, WinLocalSystemSid,
};

/// `SECURITY_MAX_SID_SIZE`.
const MAX_SID: usize = 68;

/// A SID in its own buffer.
pub(crate) struct Sid {
    /// u32-aligned, as a SID needs.
    buf: [u32; MAX_SID / 4],
}

impl Sid {
    pub(crate) fn well_known(kind: WELL_KNOWN_SID_TYPE) -> io::Result<Self> {
        let mut sid = Self {
            buf: [0; MAX_SID / 4],
        };
        let mut len = u32::try_from(MAX_SID).expect("68 fits u32");
        // SAFETY: `buf` is MAX_SID writable bytes and `len` says so; a
        // well-known SID without a domain needs no domain SID.
        let ok = unsafe {
            CreateWellKnownSid(
                kind,
                std::ptr::null_mut(),
                sid.buf.as_mut_ptr().cast(),
                &raw mut len,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(sid)
    }

    pub(crate) fn as_psid(&self) -> PSID {
        self.buf.as_ptr().cast_mut().cast()
    }
}

/// `S-1-5-...` for `sid`.
///
/// # Safety
/// `sid` points to a valid SID.
pub(crate) unsafe fn sid_string(sid: PSID) -> io::Result<String> {
    let mut out: *mut u16 = std::ptr::null_mut();
    // SAFETY: the caller vouches for `sid`; `out` receives a LocalAlloc'd
    // NUL-terminated string, freed below.
    if unsafe { ConvertSidToStringSidW(sid, &raw mut out) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut len = 0;
    // SAFETY: `out` is NUL-terminated, so every read up to the NUL is in it.
    while unsafe { *out.add(len) } != 0 {
        len += 1;
    }
    // SAFETY: `out` holds `len` initialized u16s.
    let s = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(out, len) });
    // SAFETY: `out` came from LocalAlloc and is not used again.
    unsafe { LocalFree(out.cast()) };
    Ok(s)
}

/// What a token says about its holder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TokenFacts {
    pub(crate) user_sid: String,
    pub(crate) system: bool,
    pub(crate) admin: bool,
    pub(crate) interactive: bool,
}

/// Run `f` on the user SID of `token` (opened for `TOKEN_QUERY`).
fn with_token_user<R>(token: HANDLE, f: impl FnOnce(PSID) -> io::Result<R>) -> io::Result<R> {
    // TOKEN_USER and the SID after it; u64 for alignment.
    let mut buf = [0u64; 64];
    let mut len = 0u32;
    // SAFETY: `buf` is 512 writable bytes and the size passed says so.
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            buf.as_mut_ptr().cast(),
            u32::try_from(std::mem::size_of_val(&buf)).expect("512 fits u32"),
            &raw mut len,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: on success the buffer starts with a TOKEN_USER whose SID
    // points into the same buffer, which outlives `f`.
    let user = unsafe { buf.as_ptr().cast::<TOKEN_USER>().read() }.User.Sid;
    f(user)
}

/// Whether `sid` is LocalSystem.
pub(crate) fn is_system(sid: PSID) -> io::Result<bool> {
    let system_sid = Sid::well_known(WinLocalSystemSid)?;
    // SAFETY: both are valid SIDs.
    Ok(unsafe { EqualSid(sid, system_sid.as_psid()) } != 0)
}

/// The user and the memberships that matter of `token`, which must be
/// opened for `TOKEN_QUERY`. Membership is `CheckTokenMembership`'s answer,
/// so a group held only for deny (Administrators in a UAC-filtered token)
/// does not count. `token` must be an impersonation token.
pub(crate) fn token_facts(token: HANDLE) -> io::Result<TokenFacts> {
    let (user_sid, system) = with_token_user(token, |user| {
        // SAFETY: `user` is the token's valid user SID.
        Ok((unsafe { sid_string(user) }?, is_system(user)?))
    })?;
    Ok(TokenFacts {
        user_sid,
        system,
        admin: is_member(token, WinBuiltinAdministratorsSid)?,
        interactive: is_member(token, WinInteractiveSid)?,
    })
}

/// Whether `token` holds `kind` enabled.
pub(crate) fn is_member(token: HANDLE, kind: WELL_KNOWN_SID_TYPE) -> io::Result<bool> {
    let sid = Sid::well_known(kind)?;
    let mut member = 0;
    // SAFETY: `token` is a live token handle, `sid` a valid SID.
    if unsafe { CheckTokenMembership(token, sid.as_psid(), &raw mut member) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(member != 0)
}

/// This process's primary token, for `access`.
pub(crate) fn process_token(access: u32) -> io::Result<OwnedHandle> {
    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: GetCurrentProcess is a pseudo-handle; `token` receives a new
    // handle on success, owned below.
    if unsafe { OpenProcessToken(GetCurrentProcess(), access, &raw mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `token` is a fresh handle nobody else owns.
    Ok(unsafe { OwnedHandle::from_raw_handle(token) })
}

/// Whether this process runs as LocalSystem.
pub fn process_is_local_system() -> io::Result<bool> {
    let token = process_token(TOKEN_QUERY)?;
    with_token_user(token.as_raw_handle(), is_system)
}

/// The owner of the kernel object `handle` (a pipe), as `S-1-...`; the
/// handle must allow `READ_CONTROL`.
pub(crate) fn handle_owner(handle: HANDLE) -> Result<String, String> {
    use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_KERNEL_OBJECT};
    use windows_sys::Win32::Security::{OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR};
    let mut owner: PSID = std::ptr::null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: `handle` is live; `owner` points into `sd`, which is
    // LocalAlloc'd and freed below after the last use of `owner`.
    let rc = unsafe {
        GetSecurityInfo(
            handle,
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &raw mut owner,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &raw mut sd,
        )
    };
    if rc != 0 {
        return Err(format!(
            "GetSecurityInfo: {}",
            io::Error::from_raw_os_error(i32::try_from(rc).unwrap_or(i32::MAX))
        ));
    }
    // SAFETY: `owner` is a valid SID inside `sd`.
    let sid = unsafe { sid_string(owner) }.map_err(|e| e.to_string());
    // SAFETY: allocated by GetSecurityInfo, freed once; `owner` is unused
    // from here on.
    unsafe { LocalFree(sd) };
    sid
}

/// The user of process `pid`. `Err(None)` if this process may not open
/// it or its token (an unelevated client looking at a service).
pub(crate) fn process_user(pid: u32) -> Result<String, Option<String>> {
    use windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED;
    use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};
    let fail = |what: &str| {
        let e = io::Error::last_os_error();
        if e.raw_os_error() == i32::try_from(ERROR_ACCESS_DENIED).ok() {
            None
        } else {
            Some(format!("{what}: {e}"))
        }
    };
    // SAFETY: plain call; a null result is checked.
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if process.is_null() {
        return Err(fail("OpenProcess"));
    }
    // SAFETY: a fresh handle nobody else owns.
    let process = unsafe { OwnedHandle::from_raw_handle(process) };
    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: `process` is open; `token` receives a new handle.
    if unsafe { OpenProcessToken(process.as_raw_handle(), TOKEN_QUERY, &raw mut token) } == 0 {
        return Err(fail("OpenProcessToken"));
    }
    // SAFETY: a fresh handle nobody else owns.
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    with_token_user(token.as_raw_handle(), |user| {
        // SAFETY: `user` is the token's valid user SID.
        unsafe { sid_string(user) }
    })
    .map_err(|e| Some(e.to_string()))
}

/// This process's user, as `S-1-...`.
pub(crate) fn process_user_sid() -> io::Result<String> {
    let token = process_token(TOKEN_QUERY)?;
    with_token_user(token.as_raw_handle(), |user| {
        // SAFETY: `user` is the token's valid user SID.
        unsafe { sid_string(user) }
    })
}

/// Whether this process may serve the control pipe: it runs as
/// LocalSystem or `NT SERVICE\yipd`, or holds Administrators enabled (is
/// elevated). Only they may create the pipe's further instances under
/// its DACL.
pub fn process_may_serve() -> io::Result<bool> {
    if process_is_local_system()?
        || process_user_sid()?.eq_ignore_ascii_case(crate::trust::YIPD_SERVICE_SID)
    {
        return Ok(true);
    }
    let admins = Sid::well_known(WinBuiltinAdministratorsSid)?;
    let mut member = 0;
    // SAFETY: a null token means this thread's (or the process's) token;
    // `admins` is a valid SID.
    if unsafe { CheckTokenMembership(std::ptr::null_mut(), admins.as_psid(), &raw mut member) } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(member != 0)
}
