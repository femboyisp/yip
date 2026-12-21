//! Where `wintun.dll` may be loaded from, and what makes a file or
//! directory safe to load it from. `yipd` runs as LocalSystem, so a DLL it
//! loads from a place an ordinary user can write is a way to run code as
//! LocalSystem.
//!
//! - Never by bare name (the DLL search order includes the current
//!   directory and `PATH`): only an absolute path, next to `yipd.exe` by
//!   default, or one an administrator configured.
//! - The DLL and its directory must be owned by LocalSystem,
//!   Administrators or TrustedInstaller, and grant no write access to
//!   anyone else ([`check_admin_only`]).
//! - It must carry a valid Authenticode signature by [`WINTUN_SIGNER`]
//!   (checked on Windows, see `device`).
//!
//! Plain logic, built and tested everywhere.

use std::path::{Path, PathBuf};

use crate::trust::{ADMINISTRATORS_SID, LOCAL_SYSTEM_SID, TRUSTED_INSTALLER_SID};

/// The file name looked for next to the executable.
pub const WINTUN_DLL: &str = "wintun.dll";

/// The publisher whose signature `wintun.dll` must carry.
pub const WINTUN_SIGNER: &str = "WireGuard LLC";

/// The environment variable that may name `wintun.dll` elsewhere.
pub const WINTUN_DLL_ENV: &str = "YIP_WINTUN_DLL";

/// The DLL to load: `configured` if given (absolute, local), else
/// `wintun.dll` next to `exe` (which must be absolute too).
pub fn wintun_path(configured: Option<&Path>, exe: &Path) -> Result<PathBuf, String> {
    if let Some(path) = configured {
        check_local_absolute(path)?;
        return Ok(path.to_path_buf());
    }
    check_local_absolute(exe)?;
    let dir = exe
        .parent()
        .ok_or_else(|| format!("{} has no directory", exe.display()))?;
    Ok(dir.join(WINTUN_DLL))
}

/// Refuse a relative path (searched for, or relative to the working
/// directory) and a network path (`\\server\share`, `//server/share`).
fn check_local_absolute(path: &Path) -> Result<(), String> {
    if !path.is_absolute() {
        return Err(format!(
            "{}: wintun.dll is loaded only from an absolute path",
            path.display()
        ));
    }
    let s = path.to_string_lossy();
    if s.starts_with(r"\\") || s.starts_with("//") {
        return Err(format!(
            "{}: wintun.dll is not loaded from a network path",
            path.display()
        ));
    }
    Ok(())
}

/// An access-allowed ACE, as far as the check goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowAce {
    /// Only a template for children (`INHERIT_ONLY_ACE`): grants nothing
    /// on this object.
    pub inherit_only: bool,
    pub mask: u32,
    pub sid: String,
}

/// Rights that let a holder change a file, or what a directory holds.
pub const WRITE_RIGHTS: u32 = 0x0000_0002 // FILE_WRITE_DATA / FILE_ADD_FILE
    | 0x0000_0004 // FILE_APPEND_DATA / FILE_ADD_SUBDIRECTORY
    | 0x0000_0010 // FILE_WRITE_EA
    | 0x0000_0040 // FILE_DELETE_CHILD
    | 0x0000_0100 // FILE_WRITE_ATTRIBUTES
    | 0x0001_0000 // DELETE
    | 0x0004_0000 // WRITE_DAC
    | 0x0008_0000 // WRITE_OWNER
    | 0x1000_0000 // GENERIC_ALL
    | 0x4000_0000; // GENERIC_WRITE

/// SIDs that may own or write where `wintun.dll` comes from.
const ADMIN_SIDS: [&str; 3] = [LOCAL_SYSTEM_SID, ADMINISTRATORS_SID, TRUSTED_INSTALLER_SID];

/// SIDs in an ACE that grant nothing to anyone in an access check:
/// `CREATOR OWNER` and `CREATOR GROUP` are templates for inheritance.
const TEMPLATE_SIDS: [&str; 2] = ["S-1-3-0", "S-1-3-1"];

fn is_admin_sid(sid: &str) -> bool {
    ADMIN_SIDS.iter().any(|a| a.eq_ignore_ascii_case(sid))
}

/// Whether an object owned by `owner` with `dacl` (`None`: a null DACL,
/// which grants everyone everything) can be changed only by
/// administrators. Deny ACEs are left out: they can only take away.
pub fn check_admin_only(what: &Path, owner: &str, dacl: Option<&[AllowAce]>) -> Result<(), String> {
    if !is_admin_sid(owner) {
        return Err(format!(
            "{} is owned by {owner}, not LocalSystem, Administrators or TrustedInstaller",
            what.display()
        ));
    }
    let Some(dacl) = dacl else {
        return Err(format!(
            "{} has no DACL: anyone may change it",
            what.display()
        ));
    };
    for ace in dacl {
        if ace.inherit_only || ace.mask & WRITE_RIGHTS == 0 {
            continue;
        }
        let sid = ace.sid.as_str();
        // OWNER RIGHTS is the owner, checked above.
        if is_admin_sid(sid) || sid == "S-1-3-4" || TEMPLATE_SIDS.contains(&sid) {
            continue;
        }
        return Err(format!(
            "{} lets {sid} change it (rights 0x{:x}): wintun.dll must be in an administrators-only directory",
            what.display(),
            ace.mask
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    const EXE: &str = r"C:\Program Files\yip\yipd.exe";
    #[cfg(not(windows))]
    const EXE: &str = "/opt/yip/yipd.exe";

    #[test]
    fn defaults_to_next_to_the_executable() {
        let p = wintun_path(None, Path::new(EXE)).unwrap();
        assert_eq!(p, Path::new(EXE).parent().unwrap().join("wintun.dll"));
    }

    #[test]
    fn a_configured_path_must_be_absolute_and_local() {
        let elsewhere = Path::new(EXE)
            .parent()
            .unwrap()
            .join("lib")
            .join("wintun.dll");
        assert_eq!(
            wintun_path(Some(&elsewhere), Path::new(EXE)).unwrap(),
            elsewhere
        );
        for bad in ["wintun.dll", r".\wintun.dll", "lib/wintun.dll"] {
            let err = wintun_path(Some(Path::new(bad)), Path::new(EXE)).unwrap_err();
            assert!(err.contains("absolute"), "{bad}: {err}");
        }
        // The executable's own path too.
        assert!(wintun_path(None, Path::new("yipd.exe")).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn network_paths_are_refused() {
        for bad in [
            r"\\server\share\wintun.dll",
            r"\\?\UNC\server\share\wintun.dll",
        ] {
            assert!(
                wintun_path(Some(Path::new(bad)), Path::new(EXE)).is_err(),
                "{bad}"
            );
        }
    }

    #[cfg(not(windows))]
    #[test]
    fn network_paths_are_refused() {
        assert!(wintun_path(Some(Path::new("//server/share/wintun.dll")), Path::new(EXE)).is_err());
    }

    fn ace(sid: &str, mask: u32) -> AllowAce {
        AllowAce {
            inherit_only: false,
            mask,
            sid: sid.into(),
        }
    }

    const USERS: &str = "S-1-5-32-545";
    const AUTH_USERS: &str = "S-1-5-11";
    const RX: u32 = 0x0012_00a9;

    /// `C:\Program Files` as installed.
    fn program_files() -> Vec<AllowAce> {
        vec![
            ace(TRUSTED_INSTALLER_SID, 0x001f_01ff),
            ace(LOCAL_SYSTEM_SID, 0x0013_01bf),
            ace(ADMINISTRATORS_SID, 0x0013_01bf),
            ace(USERS, RX),
            AllowAce {
                inherit_only: true,
                mask: 0x1000_0000,
                sid: "S-1-3-0".into(),
            },
            ace("S-1-15-2-1", RX),
        ]
    }

    #[test]
    fn program_files_is_admin_only() {
        let p = Path::new("dir");
        assert_eq!(
            check_admin_only(p, TRUSTED_INSTALLER_SID, Some(&program_files())),
            Ok(())
        );
        assert_eq!(
            check_admin_only(p, "s-1-5-18", Some(&program_files())),
            Ok(())
        );
    }

    #[test]
    fn any_write_right_for_others_is_refused() {
        let p = Path::new("dir");
        for bit in [
            0x2,
            0x4,
            0x10,
            0x40,
            0x100,
            0x1_0000,
            0x4_0000,
            0x8_0000,
            0x1000_0000,
            0x4000_0000,
        ] {
            for who in [USERS, AUTH_USERS, "S-1-1-0", "S-1-5-21-1-2-3-1001"] {
                let mut dacl = program_files();
                dacl.push(ace(who, RX | bit));
                let err = check_admin_only(p, ADMINISTRATORS_SID, Some(&dacl)).unwrap_err();
                assert!(err.contains(who), "{who} {bit:#x}: {err}");
            }
        }
    }

    #[test]
    fn templates_and_owner_rights_grant_nothing_here() {
        let p = Path::new("dir");
        let dacl = vec![
            ace("S-1-3-0", 0x1000_0000),
            ace("S-1-3-1", 0x4000_0000),
            ace("S-1-3-4", 0x001f_01ff),
            AllowAce {
                inherit_only: true,
                mask: 0x4000_0000,
                sid: USERS.into(),
            },
        ];
        assert_eq!(check_admin_only(p, ADMINISTRATORS_SID, Some(&dacl)), Ok(()));
    }

    #[test]
    fn a_user_owner_or_null_dacl_is_refused() {
        let p = Path::new("dir");
        let err = check_admin_only(p, "S-1-5-21-1-2-3-1001", Some(&program_files())).unwrap_err();
        assert!(err.contains("owned by"), "{err}");
        let err = check_admin_only(p, LOCAL_SYSTEM_SID, None).unwrap_err();
        assert!(err.contains("no DACL"), "{err}");
        assert_eq!(check_admin_only(p, LOCAL_SYSTEM_SID, Some(&[])), Ok(()));
    }
}
