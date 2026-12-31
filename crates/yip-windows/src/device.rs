//! Wintun adapters: the Windows counterpart of a Linux TUN device.
//!
//! `wintun.dll` is not shipped in this crate. It is loaded only as
//! [`crate::dll`] allows: from an absolute path (next to the executable by
//! default) under administrators-only directories, signed by WireGuard LLC
//! through DigiCert's EV code-signing CA, with its own dependencies
//! searched for in its directory and System32 only. The file is opened
//! once; that handle is what is checked and verified, and it is held
//! (sharing reads only, so the file cannot be replaced or deleted) until
//! the DLL has been loaded from the handle's own canonical path. Call
//! [`harden_dll_search`] first thing in `main`, so no other DLL the
//! process loads is searched for in the current directory or `PATH`.

use std::io;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use windows_sys::Win32::Foundation::{LocalFree, GENERIC_READ, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::Authorization::{
    GetNamedSecurityInfoW, GetSecurityInfo, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::Cryptography::{
    CertGetNameStringW, CERT_CONTEXT, CERT_NAME_ISSUER_FLAG, CERT_NAME_SIMPLE_DISPLAY_TYPE,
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

use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, GetFileInformationByHandle, GetFinalPathNameByHandleW, BY_HANDLE_FILE_INFORMATION,
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_NAME_NORMALIZED, FILE_SHARE_READ, OPEN_EXISTING,
};

use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};

use crate::dll::{
    canonical_load_path, check_admin_only, check_signer, dirs_to_check, wintun_path, AllowAce,
    ANCESTOR_RIGHTS, WRITE_RIGHTS,
};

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

/// The owner and allow ACEs from a security descriptor's parts; frees
/// `sd`. `None` for a null DACL.
///
/// # Safety
/// `owner` and `dacl` point into `sd`, a descriptor from
/// `Get(Named)SecurityInfo`, which nothing else frees.
unsafe fn parse_security(
    what: &Path,
    owner: PSID,
    dacl: *mut ACL,
    sd: PSECURITY_DESCRIPTOR,
) -> io::Result<(String, Option<Vec<AllowAce>>)> {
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
                    // SAFETY: an allow ACE of this layout.
                    let mask = unsafe { (*allowed).Mask };
                    // SAFETY: the same ACE; this only takes the address of
                    // its `SidStart`, where the SID starts.
                    let sid_start = unsafe { &raw mut (*allowed).SidStart };
                    // SAFETY: the SID starts there and lies within the ACE.
                    let sid = unsafe { crate::sid::sid_string(sid_start.cast()) }?;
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
                        what.display()
                    )))
                }
            }
        }
        Ok((owner, Some(aces)))
    })();
    // SAFETY: allocated by Get(Named)SecurityInfo, freed once; nothing
    // points into it any more.
    unsafe { LocalFree(sd) };
    result
}

fn win32(rc: u32) -> io::Error {
    io::Error::from_raw_os_error(i32::try_from(rc).unwrap_or(i32::MAX))
}

/// The owner and allow ACEs of directory `path`.
fn dir_security(path: &Path) -> io::Result<(String, Option<Vec<AllowAce>>)> {
    let wpath = wide(path);
    let (mut owner, mut dacl, mut sd): (PSID, *mut ACL, PSECURITY_DESCRIPTOR) = (
        std::ptr::null_mut(),
        std::ptr::null_mut(),
        std::ptr::null_mut(),
    );
    // SAFETY: NUL-terminated path; the out-pointers receive pointers into
    // `sd`, which `parse_security` frees.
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
        return Err(win32(rc));
    }
    // SAFETY: as `parse_security` requires.
    unsafe { parse_security(path, owner, dacl, sd) }
}

/// The owner and allow ACEs of the open file `handle`.
fn handle_security(what: &Path, handle: HANDLE) -> io::Result<(String, Option<Vec<AllowAce>>)> {
    let (mut owner, mut dacl, mut sd): (PSID, *mut ACL, PSECURITY_DESCRIPTOR) = (
        std::ptr::null_mut(),
        std::ptr::null_mut(),
        std::ptr::null_mut(),
    );
    // SAFETY: `handle` is open with READ_CONTROL; as above.
    let rc = unsafe {
        GetSecurityInfo(
            handle,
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
        return Err(win32(rc));
    }
    // SAFETY: as `parse_security` requires.
    unsafe { parse_security(what, owner, dacl, sd) }
}

fn refused(e: String) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, e)
}

/// Every directory from the volume root down to the one holding `dll`:
/// no reparse point (junction, symlink), and only administrators may
/// change what it holds (the DLL's own directory: add or change anything;
/// the ones above: rename or replace).
fn check_directories(dll: &Path) -> io::Result<()> {
    use std::os::windows::fs::MetadataExt;
    let dirs = dirs_to_check(dll).map_err(refused)?;
    let last = dirs.len() - 1;
    for (i, dir) in dirs.iter().enumerate() {
        let meta = std::fs::symlink_metadata(dir)?;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(refused(format!(
                "{} is a reparse point (a junction or link): not loading wintun.dll through it",
                dir.display()
            )));
        }
        let (owner, dacl) = dir_security(dir)?;
        let rights = if i == last {
            WRITE_RIGHTS
        } else {
            ANCESTOR_RIGHTS
        };
        check_admin_only(dir, &owner, dacl.as_deref(), rights).map_err(refused)?;
    }
    Ok(())
}

/// Open `path` once, for reading, sharing reads only (nobody may write,
/// rename or delete it while this is open), without following a reparse
/// point; refused if it is one, or a directory.
fn open_dll(path: &Path) -> io::Result<OwnedHandle> {
    let wpath = wide(path);
    // SAFETY: NUL-terminated path; no security attributes or template.
    let h = unsafe {
        CreateFileW(
            wpath.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a fresh handle nobody else owns.
    let handle = unsafe { OwnedHandle::from_raw_handle(h) };
    // SAFETY: plain data, filled in below.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: `handle` is open; `info` is writable.
    if unsafe { GetFileInformationByHandle(handle.as_raw_handle(), &raw mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY) != 0 {
        return Err(refused(format!(
            "{} is a reparse point or a directory, not wintun.dll",
            path.display()
        )));
    }
    Ok(handle)
}

/// The canonical path of the open file `handle` (`\\?\C:\...`).
fn final_path(handle: HANDLE) -> io::Result<String> {
    let mut buf = vec![0u16; 1024];
    loop {
        // SAFETY: `handle` is open; `buf` holds `buf.len()` u16s.
        let n = unsafe {
            GetFinalPathNameByHandleW(
                handle,
                buf.as_mut_ptr(),
                u32::try_from(buf.len()).unwrap_or(u32::MAX),
                FILE_NAME_NORMALIZED,
            )
        };
        let n = usize::try_from(n).unwrap_or(usize::MAX);
        if n == 0 {
            return Err(io::Error::last_os_error());
        }
        if n < buf.len() {
            return Ok(String::from_utf16_lossy(&buf[..n]));
        }
        // Too small: `n` is the size needed, with the NUL.
        buf.resize(n, 0);
    }
}

/// Check that the open file `handle` (`path`, for messages) carries a
/// valid Authenticode signature by Wintun's publisher (see
/// [`crate::dll::check_signer`]). Revocation is not checked: `yipd` may
/// start before the network is up, and the file sits under
/// administrators-only directories anyway.
pub fn verify_signer(path: &Path, handle: HANDLE) -> io::Result<()> {
    let wpath = wide(path);
    let mut file = WINTRUST_FILE_INFO {
        cbStruct: u32::try_from(std::mem::size_of::<WINTRUST_FILE_INFO>()).unwrap_or(0),
        pcwszFilePath: wpath.as_ptr(),
        hFile: handle,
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
        unsafe { signer_names(data.hWVTStateData) }.and_then(|(subject, issuer)| {
            check_signer(&subject, &issuer).map_err(|e| refused(format!("{}: {e}", path.display())))
        })
    } else {
        Err(refused(format!(
            "{} has no valid signature (WinVerifyTrust: 0x{:08x})",
            path.display(),
            rc.cast_unsigned()
        )))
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

/// A certificate's subject (or, with `CERT_NAME_ISSUER_FLAG`, issuer)
/// common name.
///
/// # Safety
/// `cert` is a live certificate context.
unsafe fn cert_name(cert: *const CERT_CONTEXT, flags: u32) -> String {
    let mut buf = [0u16; 256];
    // SAFETY: the caller vouches for `cert`; `buf` holds 256 u16s.
    let n = unsafe {
        CertGetNameStringW(
            cert,
            CERT_NAME_SIMPLE_DISPLAY_TYPE,
            flags,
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
    String::from_utf16_lossy(&buf[..len])
}

/// The first signer's certificate's subject and issuer names.
///
/// # Safety
/// `state` is the open state of a successful `WinVerifyTrust`.
unsafe fn signer_names(state: HANDLE) -> io::Result<(String, String)> {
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
    // SAFETY: `signer` is live while the state is open.
    let chain = unsafe { (*signer).pasCertChain };
    if chain.is_null() {
        return Err(none());
    }
    // SAFETY: the chain has at least one entry; the first is the signer's.
    let cert = unsafe { (*chain).pCert };
    if cert.is_null() {
        return Err(none());
    }
    // SAFETY: `cert` is live while the state is open.
    let subject = unsafe { cert_name(cert, 0) };
    // SAFETY: as above.
    let issuer = unsafe { cert_name(cert, CERT_NAME_ISSUER_FLAG) };
    Ok((subject, issuer))
}

/// Find, check and load `wintun.dll`:
/// 1. [`wintun_path`] from `configured` and this executable;
/// 2. every directory from the root down: no reparse point,
///    administrators-only ([`check_directories`]);
/// 3. the file opened once ([`open_dll`]), and through that handle: owned
///    by and writable only by administrators, and signed by Wintun's
///    publisher;
/// 4. while the handle is still held, the DLL loaded from the handle's
///    canonical path (which must be the checked one), with its imports
///    from its directory and System32 only.
pub fn load_wintun(configured: Option<&Path>) -> io::Result<(wintun::Wintun, PathBuf)> {
    let exe = std::env::current_exe()?;
    let path = wintun_path(configured, &exe)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    check_directories(&path)?;
    let handle = open_dll(&path)?;
    let (owner, dacl) = handle_security(&path, handle.as_raw_handle())?;
    check_admin_only(&path, &owner, dacl.as_deref(), WRITE_RIGHTS).map_err(refused)?;
    verify_signer(&path, handle.as_raw_handle())?;
    let load = canonical_load_path(&path, &final_path(handle.as_raw_handle())?).map_err(refused)?;
    // SAFETY: loading runs the DLL's initialisation. It is the file checked
    // and verified above, which cannot have been replaced: `handle` is
    // still open and shares reads only. Its imports are resolved from its
    // (administrators-only) directory and System32 only.
    let lib = unsafe {
        libloading::os::windows::Library::load_with_flags(
            &load,
            LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
        )
    }
    .map_err(|e| io::Error::other(format!("cannot load {}: {e}", load.display())))?;
    drop(handle);
    // SAFETY: as above; this resolves wintun's exports from `lib`.
    let wintun = unsafe { wintun::load_from_library(libloading::Library::from(lib)) }
        .map_err(|e| io::Error::other(format!("{} is not wintun: {e}", load.display())))?;
    Ok((wintun, load))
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

    /// Cloneable handle to the active Wintun packet ring for a reader thread.
    pub fn reader(&self) -> WintunReader {
        WintunReader {
            session: Arc::clone(&self.session),
        }
    }

    /// Write one IP packet into the Wintun adapter's send ring.
    pub fn send_packet(&self, bytes: &[u8]) -> io::Result<()> {
        let len = u16::try_from(bytes.len()).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "packet exceeds 65535 bytes")
        })?;
        let mut pkt = self.session.allocate_send_packet(len).map_err(err)?;
        pkt.bytes_mut().copy_from_slice(bytes);
        self.session.send_packet(pkt);
        Ok(())
    }

    /// Stop the session; reads in progress return.
    pub fn shutdown(&self) -> io::Result<()> {
        self.session.shutdown().map_err(err)
    }
}

/// Reader half of a [`WintunDevice`] suitable for moving onto a dedicated
/// blocking reader thread.
pub struct WintunReader {
    session: Arc<wintun::Session>,
}

impl WintunReader {
    /// Block until the Windows TCP/IP stack delivers one IP packet to the
    /// Wintun adapter, or until [`WintunDevice::shutdown`] is called.
    pub fn receive_blocking(&self) -> io::Result<Vec<u8>> {
        let pkt = self.session.receive_blocking().map_err(err)?;
        Ok(pkt.bytes().to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn system32() -> PathBuf {
        std::env::var_os("SystemRoot")
            .map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from)
            .join("System32")
    }

    #[test]
    fn system32_and_the_path_to_it_are_administrators_only() {
        check_directories(&system32().join("kernel32.dll")).unwrap();
        let dll = system32().join("kernel32.dll");
        let handle = open_dll(&dll).unwrap();
        let (owner, dacl) = handle_security(&dll, handle.as_raw_handle()).unwrap();
        check_admin_only(&dll, &owner, dacl.as_deref(), WRITE_RIGHTS).unwrap();
        // The canonical path of a plain file is itself.
        let fin = final_path(handle.as_raw_handle()).unwrap();
        assert!(canonical_load_path(&dll, &fin).is_ok(), "{fin}");
    }

    #[test]
    fn a_user_writable_directory_is_refused() {
        // The temporary directory belongs to the user running the tests.
        let dir = std::env::temp_dir();
        let err = check_directories(&dir.join("wintun.dll")).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{err}");
    }

    #[test]
    fn a_junction_on_the_way_is_refused() {
        // `C:\Documents and Settings` is a junction to `C:\Users`.
        let dir = PathBuf::from(r"C:\Documents and Settings");
        if std::fs::symlink_metadata(&dir).is_err() {
            return;
        }
        let err = check_directories(&dir.join("x").join("wintun.dll")).unwrap_err();
        assert!(err.to_string().contains("reparse point"), "{err}");
    }

    #[test]
    fn a_microsoft_binary_is_not_wintun() {
        let dll = system32().join("kernel32.dll");
        let handle = open_dll(&dll).unwrap();
        // Signed by Microsoft (or only in a catalog): never WireGuard LLC.
        let err = verify_signer(&dll, handle.as_raw_handle()).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{err}");
    }

    #[test]
    fn a_held_dll_cannot_be_replaced() {
        // A user-writable copy, opened as `load_wintun` opens it.
        let dir = std::env::temp_dir().join(format!("yip-held-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("held.dll");
        std::fs::copy(system32().join("kernel32.dll"), &file).unwrap();
        let handle = open_dll(&file).unwrap();
        assert!(std::fs::OpenOptions::new().write(true).open(&file).is_err());
        assert!(std::fs::rename(&file, dir.join("moved.dll")).is_err());
        assert!(std::fs::remove_file(&file).is_err());
        drop(handle);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_relative_configured_path_is_refused_before_anything_loads() {
        let err = load_wintun(Some(Path::new("wintun.dll")))
            .err()
            .expect("refused");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{err}");
    }
}
