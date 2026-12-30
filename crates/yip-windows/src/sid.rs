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

pub(crate) use windows_sys::Win32::Security::{WinBuiltinAdministratorsSid, WinLocalSystemSid};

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
    while unsafe { *out.wrapping_add(len) } != 0 {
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
    /// Holds the control group (enabled).
    pub(crate) member: bool,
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
/// does not count. `token` must be an impersonation token; `group` is the
/// control group, if there is one.
pub(crate) fn token_facts(token: HANDLE, group: Option<&Sid>) -> io::Result<TokenFacts> {
    let (user_sid, system) = with_token_user(token, |user| {
        // SAFETY: `user` is the token's valid user SID.
        Ok((unsafe { sid_string(user) }?, is_system(user)?))
    })?;
    Ok(TokenFacts {
        user_sid,
        system,
        admin: is_member(token, WinBuiltinAdministratorsSid)?,
        member: match group {
            Some(g) => is_member_of(token, g)?,
            None => false,
        },
    })
}

/// Whether `token` holds `kind` enabled.
pub(crate) fn is_member(token: HANDLE, kind: WELL_KNOWN_SID_TYPE) -> io::Result<bool> {
    is_member_of(token, &Sid::well_known(kind)?)
}

/// Whether `token` holds `sid` enabled.
pub(crate) fn is_member_of(token: HANDLE, sid: &Sid) -> io::Result<bool> {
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
    // SAFETY: a pseudo-handle for this process; no arguments.
    let process = unsafe { GetCurrentProcess() };
    // SAFETY: `token` receives a new handle on success, owned below.
    if unsafe { OpenProcessToken(process, access, &raw mut token) } == 0 {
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

/// The user of process `pid`, and `recheck()` run while that process is
/// still open (an open process handle keeps its PID from being reused, so
/// a PID read then still names this process). The user is `Err(None)` if
/// this process may not open it or its token (an unelevated client looking
/// at a service); `recheck` then runs without the process held.
pub(crate) fn process_user<T>(
    pid: u32,
    recheck: impl FnOnce() -> T,
) -> (Result<String, Option<String>>, T) {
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
        let why = fail("OpenProcess");
        return (Err(why), recheck());
    }
    // SAFETY: a fresh handle nobody else owns.
    let process = unsafe { OwnedHandle::from_raw_handle(process) };
    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: `process` is open; `token` receives a new handle.
    let user =
        if unsafe { OpenProcessToken(process.as_raw_handle(), TOKEN_QUERY, &raw mut token) } == 0 {
            Err(fail("OpenProcessToken"))
        } else {
            // SAFETY: a fresh handle nobody else owns.
            let token = unsafe { OwnedHandle::from_raw_handle(token) };
            with_token_user(token.as_raw_handle(), |user| {
                // SAFETY: `user` is the token's valid user SID.
                unsafe { sid_string(user) }
            })
            .map_err(|e| Some(e.to_string()))
        };
    // `process` is still open here.
    let after = recheck();
    drop(process);
    (user, after)
}

/// This process's user, as `S-1-...`.
pub fn process_user_sid() -> io::Result<String> {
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

impl Sid {
    /// The SID written `S-1-...`.
    pub(crate) fn from_string(s: &str) -> io::Result<Self> {
        use windows_sys::Win32::Security::Authorization::ConvertStringSidToSidW;
        use windows_sys::Win32::Security::CopySid;
        let w: Vec<u16> = s.encode_utf16().chain(std::iter::once(0)).collect();
        let mut parsed: PSID = std::ptr::null_mut();
        // SAFETY: NUL-terminated string; `parsed` receives a LocalAlloc'd
        // SID, freed below.
        if unsafe { ConvertStringSidToSidW(w.as_ptr(), &raw mut parsed) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut sid = Self {
            buf: [0; MAX_SID / 4],
        };
        // SAFETY: `parsed` is a valid SID; `buf` holds MAX_SID bytes, the
        // most any SID takes.
        let ok = unsafe {
            CopySid(
                u32::try_from(MAX_SID).expect("68 fits u32"),
                sid.buf.as_mut_ptr().cast(),
                parsed,
            )
        };
        let err = io::Error::last_os_error();
        // SAFETY: `parsed` came from LocalAlloc and is not used again.
        unsafe { LocalFree(parsed) };
        if ok == 0 {
            return Err(err);
        }
        Ok(sid)
    }
}

/// This computer's NetBIOS name, the domain of its local accounts.
pub fn computer_name() -> io::Result<String> {
    use windows_sys::Win32::System::WindowsProgramming::{
        GetComputerNameW, MAX_COMPUTERNAME_LENGTH,
    };
    let mut buf = [0u16; MAX_COMPUTERNAME_LENGTH as usize + 1];
    let mut len = u32::try_from(buf.len()).expect("16 fits u32");
    // SAFETY: `buf` holds `len` u16s; on success `len` is the length
    // written, without the NUL.
    if unsafe { GetComputerNameW(buf.as_mut_ptr(), &raw mut len) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let len = usize::try_from(len).map_or(buf.len(), |l| l.min(buf.len()));
    Ok(String::from_utf16_lossy(&buf[..len]))
}

/// `name` looked up on this machine: its SID (`S-1-...`) and kind, or
/// `None` if there is no account by that name.
fn lookup_account(name: &str) -> io::Result<Option<(String, i32)>> {
    use windows_sys::Win32::Foundation::ERROR_NONE_MAPPED;
    use windows_sys::Win32::Security::{LookupAccountNameW, SID_NAME_USE};
    let wname: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
    let mut sid = [0u32; MAX_SID / 4];
    let mut sid_len = u32::try_from(MAX_SID).expect("68 fits u32");
    let mut domain = [0u16; 256];
    let mut domain_len = u32::try_from(domain.len()).expect("256 fits u32");
    let mut kind: SID_NAME_USE = 0;
    // SAFETY: NUL-terminated name; the buffers and their sizes match. A
    // NULL system name looks up on this machine.
    let ok = unsafe {
        LookupAccountNameW(
            std::ptr::null(),
            wname.as_ptr(),
            sid.as_mut_ptr().cast(),
            &raw mut sid_len,
            domain.as_mut_ptr(),
            &raw mut domain_len,
            &raw mut kind,
        )
    };
    if ok == 0 {
        let e = io::Error::last_os_error();
        if e.raw_os_error() == i32::try_from(ERROR_NONE_MAPPED).ok() {
            return Ok(None);
        }
        return Err(e);
    }
    // SAFETY: LookupAccountNameW wrote a valid SID into `sid`.
    let sid = unsafe { sid_string(sid.as_mut_ptr().cast()) }?;
    Ok(Some((sid, kind)))
}

/// The SID of this machine's own account domain (`S-1-5-21-...`), the
/// domain its local users and groups are in: what its computer name
/// resolves to.
fn machine_domain_sid(computer: &str) -> io::Result<String> {
    use crate::group::SID_TYPE_DOMAIN;
    match lookup_account(computer)? {
        Some((sid, SID_TYPE_DOMAIN)) => Ok(sid),
        other => Err(io::Error::other(format!(
            "this computer's name `{computer}` does not resolve to its account domain ({other:?})"
        ))),
    }
}

/// The SID of the local group `name` (`S-1-...`) of this machine, or
/// `None` if there is no account by that name here.
///
/// Only a dedicated local group will do (see [`crate::group`]): the name
/// is looked up as `COMPUTER\name`, and the answer must be an alias whose
/// SID is in this machine's account domain. A domain group, a well-known
/// or built-in group, a user, or a name in another domain is refused with
/// `PermissionDenied`.
pub fn lookup_group_sid(name: &str) -> io::Result<Option<String>> {
    use crate::group::{check_local_group, qualified_name};
    let refuse = |e: String| io::Error::new(io::ErrorKind::PermissionDenied, e);
    let computer = computer_name()?;
    let qualified = qualified_name(name, &computer).map_err(refuse)?;
    let Some((sid, kind)) = lookup_account(&qualified)? else {
        return Ok(None);
    };
    let machine = machine_domain_sid(&computer)?;
    check_local_group(name, kind, &sid, &machine).map_err(refuse)?;
    Ok(Some(sid))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn this_machines_account_domain_resolves() {
        let sid = machine_domain_sid(&computer_name().unwrap()).unwrap();
        assert!(sid.starts_with("S-1-5-21-"), "{sid}");
    }

    #[test]
    fn builtin_well_known_and_foreign_domain_groups_are_refused() {
        for name in [
            r"BUILTIN\Users",
            "Users",
            r"NT AUTHORITY\INTERACTIVE",
            "Everyone",
            r"CORP\yip",
            "yip@corp.example",
        ] {
            match lookup_group_sid(name) {
                Ok(Some(sid)) => panic!("{name} resolved to {sid}"),
                Ok(None) => {}
                Err(e) => assert_eq!(e.kind(), io::ErrorKind::PermissionDenied, "{name}: {e}"),
            }
        }
    }

    #[test]
    fn a_user_is_not_a_group() {
        let me = std::env::var("USERNAME").unwrap();
        match lookup_group_sid(&me) {
            Ok(Some(sid)) => panic!("user {me} resolved as a group: {sid}"),
            Ok(None) => {}
            Err(e) => assert_eq!(e.kind(), io::ErrorKind::PermissionDenied, "{me}: {e}"),
        }
    }
}
