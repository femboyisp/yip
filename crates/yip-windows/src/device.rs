//! Wintun adapters: the Windows counterpart of a Linux TUN device.
//!
//! `wintun.dll` is not shipped in this crate. It is loaded only as
//! [`crate::dll`] allows: from an absolute path (next to the executable by
//! default) in an administrators-only directory, signed by WireGuard LLC,
//! with its own dependencies searched for in System32 only. Call
//! [`harden_dll_search`] first thing in `main`, so no other DLL the
//! process loads is searched for in the current directory or `PATH`.

use std::io;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use windows_sys::Win32::Foundation::{LocalFree, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::Authorization::{GetNamedSecurityInfoW, SE_FILE_OBJECT};
use windows_sys::Win32::Security::Cryptography::{
    CertGetNameStringW, CERT_NAME_SIMPLE_DISPLAY_TYPE,
};
use windows_sys::Win32::Security::WinTrust::{
    WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData, WinVerifyTrust,
    WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_FILE_INFO,
    WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_FILE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE,
    WTD_STATEACTION_VERIFY, WTD_UI_NONE,
};
use windows_sys::Win32::Security::{
    GetAce, ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, DACL_SECURITY_INFORMATION, INHERIT_ONLY_ACE,
    OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
};
use windows_sys::Win32::System::LibraryLoader::{
    SetDefaultDllDirectories, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32,
};

use crate::dll::{check_admin_only, wintun_path, AllowAce, WINTUN_SIGNER};

/// Make System32 the only place DLLs this process loads by name are
/// searched for (not the current directory, the executable's directory
/// or `PATH`).
pub fn harden_dll_search() -> io::Result<()> {
    // SAFETY: plain call with a valid flag.
    if unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn wide(p: &Path) -> Vec<u16> {
    p.as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

/// The owner and allow ACEs of file or directory `path`; `None` for a
/// null DACL.
fn object_security(path: &Path) -> io::Result<(String, Option<Vec<AllowAce>>)> {
    let wpath = wide(path);
    let mut owner: PSID = std::ptr::null_mut();
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: NUL-terminated path; the out-pointers point into `sd`, which
    // is freed below after their last use.
    let rc = unsafe {
        GetNamedSecurityInfoW(
            wpath.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &raw mut owner,
            std::ptr::null_mut(),
            &raw mut dacl,
            std::ptr::null_mut(),
            &raw mut sd,
        )
    };
    if rc != 0 {
        return Err(io::Error::from_raw_os_error(
            i32::try_from(rc).unwrap_or(i32::MAX),
        ));
    }
    let result = (|| {
        // SAFETY: `owner` is a valid SID inside `sd`.
        let owner = unsafe { crate::sid::sid_string(owner) }?;
        if dacl.is_null() {
            return Ok((owner, None));
        }
        // SAFETY: a non-null DACL inside `sd`.
        let count = unsafe { (*dacl).AceCount };
        let mut aces = Vec::new();
        for i in 0..u32::from(count) {
            let mut ace: *mut core::ffi::c_void = std::ptr::null_mut();
            // SAFETY: `i` is below the ACE count.
            if unsafe { GetAce(dacl, i, &raw mut ace) } == 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: every ACE starts with an ACE_HEADER.
            let header = unsafe { ace.cast::<ACE_HEADER>().read_unaligned() };
            match header.AceType {
                // ACCESS_ALLOWED_ACE_TYPE, ACCESS_ALLOWED_CALLBACK_ACE_TYPE:
                // the same layout, SID after the mask.
                0 | 9 => {
                    let allowed = ace.cast::<ACCESS_ALLOWED_ACE>();
                    // SAFETY: an allow ACE of this layout; the SID starts
                    // at `SidStart` and lies within the ACE.
                    let (mask, sid) = unsafe {
                        (
                            (*allowed).Mask,
                            crate::sid::sid_string((&raw mut (*allowed).SidStart).cast())?,
                        )
                    };
                    aces.push(AllowAce {
                        inherit_only: u32::from(header.AceFlags) & INHERIT_ONLY_ACE != 0,
                        mask,
                        sid,
                    });
                }
                // Deny ACEs only take rights away.
                1 | 6 | 10 | 12 => {}
                other => {
                    return Err(io::Error::other(format!(
                        "{} has an ACE of type {other}, which yipd does not judge",
                        path.display()
                    )))
                }
            }
        }
        Ok((owner, Some(aces)))
    })();
    // SAFETY: allocated by GetNamedSecurityInfoW, freed once; nothing
    // points into it any more.
    unsafe { LocalFree(sd) };
    result
}

/// Refuse `path` unless only administrators can change it.
fn require_admin_only(path: &Path) -> io::Result<()> {
    let (owner, dacl) = object_security(path)?;
    check_admin_only(path, &owner, dacl.as_deref())
        .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e))
}

/// Check that `path` carries a valid Authenticode signature whose signer
/// is called `expected`. Revocation is not checked: `yipd` may start
/// before the network is up, and the file is in an administrators-only
/// directory anyway.
pub fn verify_signer(path: &Path, expected: &str) -> io::Result<()> {
    let wpath = wide(path);
    let mut file = WINTRUST_FILE_INFO {
        cbStruct: u32::try_from(std::mem::size_of::<WINTRUST_FILE_INFO>()).unwrap_or(0),
        pcwszFilePath: wpath.as_ptr(),
        hFile: std::ptr::null_mut(),
        pgKnownSubject: std::ptr::null_mut(),
    };
    let mut data = WINTRUST_DATA {
        cbStruct: u32::try_from(std::mem::size_of::<WINTRUST_DATA>()).unwrap_or(0),
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        dwStateAction: WTD_STATEACTION_VERIFY,
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL,
        ..Default::default()
    };
    data.Anonymous.pFile = &raw mut file;
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    // SAFETY: `data` and `file` (and the path it names) outlive both calls;
    // the state opened here is closed below.
    let rc = unsafe {
        WinVerifyTrust(
            INVALID_HANDLE_VALUE,
            &raw mut action,
            (&raw mut data).cast(),
        )
    };
    let result = if rc == 0 {
        // SAFETY: after a successful verify, the state data holds the
        // provider data and its signer chain until it is closed.
        unsafe { signer_name(data.hWVTStateData) }.and_then(|name| {
            if name == expected {
                Ok(())
            } else {
                Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("{} is signed by {name:?}, not {expected:?}", path.display()),
                ))
            }
        })
    } else {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{} has no valid signature (WinVerifyTrust: 0x{:08x})",
                path.display(),
                rc.cast_unsigned()
            ),
        ))
    };
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    // SAFETY: closes the state the first call opened.
    unsafe {
        WinVerifyTrust(
            INVALID_HANDLE_VALUE,
            &raw mut action,
            (&raw mut data).cast(),
        )
    };
    result
}

/// The display name of the first signer's certificate.
///
/// # Safety
/// `state` is the open state of a successful `WinVerifyTrust`.
unsafe fn signer_name(state: windows_sys::Win32::Foundation::HANDLE) -> io::Result<String> {
    let none = || io::Error::other("no signer in the signature");
    // SAFETY: the caller vouches for `state`.
    let prov = unsafe { WTHelperProvDataFromStateData(state) };
    if prov.is_null() {
        return Err(none());
    }
    // SAFETY: `prov` is the state's provider data.
    let signer = unsafe { WTHelperGetProvSignerFromChain(prov, 0, 0, 0) };
    // SAFETY: a non-null signer from the provider data.
    if signer.is_null() || unsafe { (*signer).csCertChain } == 0 {
        return Err(none());
    }
    // SAFETY: the chain has at least one entry; the first is the signer's.
    let cert = unsafe { (*(*signer).pasCertChain).pCert };
    if cert.is_null() {
        return Err(none());
    }
    let mut buf = [0u16; 256];
    // SAFETY: `cert` is a live certificate context; `buf` holds 256 u16s.
    let n = unsafe {
        CertGetNameStringW(
            cert,
            CERT_NAME_SIMPLE_DISPLAY_TYPE,
            0,
            std::ptr::null(),
            buf.as_mut_ptr(),
            u32::try_from(buf.len()).unwrap_or(0),
        )
    };
    // `n` counts the NUL.
    let len = usize::try_from(n)
        .unwrap_or(0)
        .saturating_sub(1)
        .min(buf.len());
    Ok(String::from_utf16_lossy(&buf[..len]))
}

/// Find, check and load `wintun.dll`: [`wintun_path`] from `configured`
/// and this executable, the file and its directory administrators-only,
/// signed by WireGuard LLC, then loaded from that path with its
/// dependencies from System32 only.
pub fn load_wintun(configured: Option<&Path>) -> io::Result<(wintun::Wintun, PathBuf)> {
    let exe = std::env::current_exe()?;
    let path = wintun_path(configured, &exe)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let dir = path
        .parent()
        .ok_or_else(|| io::Error::other(format!("{} has no directory", path.display())))?;
    require_admin_only(dir)?;
    require_admin_only(&path)?;
    verify_signer(&path, WINTUN_SIGNER)?;
    // SAFETY: loading runs the DLL's initialisation; it is the checked,
    // signed wintun.dll from an administrators-only directory, and its own
    // imports are resolved from its directory and System32 only.
    let lib = unsafe {
        libloading::os::windows::Library::load_with_flags(
            &path,
            LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
        )
    }
    .map_err(|e| io::Error::other(format!("cannot load {}: {e}", path.display())))?;
    // SAFETY: as above; this resolves wintun's exports from `lib`.
    let wintun = unsafe { wintun::load_from_library(libloading::Library::from(lib)) }
        .map_err(|e| io::Error::other(format!("{} is not wintun: {e}", path.display())))?;
    Ok((wintun, path))
}

/// An open Wintun adapter with a running session.
pub struct WintunDevice {
    adapter: Arc<wintun::Adapter>,
    session: Arc<wintun::Session>,
}

/// The adapter type Wintun shows for yip's adapters.
const TUNNEL_TYPE: &str = "yip";

fn err(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(format!("wintun: {e}"))
}

impl WintunDevice {
    /// Load `wintun.dll` ([`load_wintun`]), open the adapter called `name`
    /// or create it, and start a session on it. Needs Administrator
    /// rights.
    pub fn open(dll: Option<&Path>, name: &str) -> io::Result<Self> {
        let (wintun, _) = load_wintun(dll)?;
        let adapter = match wintun::Adapter::open(&wintun, name) {
            Ok(a) => a,
            Err(_) => wintun::Adapter::create(&wintun, name, TUNNEL_TYPE, None).map_err(err)?,
        };
        let session = Arc::new(
            adapter
                .start_session(wintun::MAX_RING_CAPACITY)
                .map_err(err)?,
        );
        Ok(Self { adapter, session })
    }

    /// The adapter's name.
    pub fn name(&self) -> io::Result<String> {
        self.adapter.get_name().map_err(err)
    }

    /// The adapter's interface index.
    pub fn index(&self) -> io::Result<u32> {
        self.adapter.get_adapter_index().map_err(err)
    }

    /// Stop the session; reads in progress return.
    pub fn shutdown(&self) -> io::Result<()> {
        self.session.shutdown().map_err(err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system32_is_administrators_only() {
        let sys = std::env::var_os("SystemRoot")
            .map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from);
        require_admin_only(&sys.join("System32")).unwrap();
        require_admin_only(&sys.join("System32").join("kernel32.dll")).unwrap();
    }

    #[test]
    fn a_user_writable_directory_is_refused() {
        // The temporary directory belongs to the user running the tests.
        let dir = std::env::temp_dir();
        let err = require_admin_only(&dir).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{err}");
    }

    #[test]
    fn a_microsoft_binary_is_not_wintun() {
        let sys = std::env::var_os("SystemRoot")
            .map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from);
        // A system DLL is signed by Microsoft (or only in a catalog):
        // never by WireGuard LLC.
        let err =
            verify_signer(&sys.join("System32").join("kernel32.dll"), WINTUN_SIGNER).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{err}");
    }

    #[test]
    fn a_relative_configured_path_is_refused_before_anything_loads() {
        let err = load_wintun(Some(Path::new("wintun.dll")))
            .err()
            .expect("refused");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{err}");
    }
}
