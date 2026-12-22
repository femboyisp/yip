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
//!   anyone else ([`check_admin_only`] with [`WRITE_RIGHTS`]); every
//!   directory above it, from the volume root down ([`dirs_to_check`]),
//!   must let no one else rename or replace what it holds
//!   ([`ANCESTOR_RIGHTS`]), and none may be a reparse point.
//! - It is opened once, and that handle is checked, verified and held
//!   (sharing reads only) until the DLL is loaded from its canonical path
//!   ([`canonical_load_path`]), so the file checked is the file loaded.
//! - It must carry a valid Authenticode signature by [`WINTUN_SIGNER`]
//!   (checked on Windows, see `device`).
//!
//! Plain logic, built and tested everywhere.

use std::path::{Path, PathBuf};

use crate::trust::{ADMINISTRATORS_SID, LOCAL_SYSTEM_SID, TRUSTED_INSTALLER_SID};

/// The file name looked for next to the executable.
pub const WINTUN_DLL: &str = "wintun.dll";

/// The publisher whose signature `wintun.dll` must carry (the signing
/// certificate's subject CN)...
pub const WINTUN_SIGNER: &str = "WireGuard LLC";

/// ...issued by this CA (the certificate's issuer CN), so a certificate
/// some other CA issued to a "WireGuard LLC" is not enough. Wintun 0.14.1's
/// signing certificate is an EV certificate from DigiCert. A Wintun
/// release signed under another CA needs this updated, deliberately; a
/// thumbprint pin would break on every certificate renewal instead.
pub const WINTUN_SIGNER_ISSUER: &str = "DigiCert EV Code Signing CA (SHA2)";

/// Whether a valid signature's leaf certificate, with `subject` and
/// `issuer` common names, is Wintun's publisher's.
pub fn check_signer(subject: &str, issuer: &str) -> Result<(), String> {
    if subject == WINTUN_SIGNER && issuer == WINTUN_SIGNER_ISSUER {
        Ok(())
    } else {
        Err(format!(
            "signed by {subject:?} (issued by {issuer:?}), not {WINTUN_SIGNER:?} (issued by {WINTUN_SIGNER_ISSUER:?})"
        ))
    }
}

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

/// Rights that let a holder change a file, or what a directory holds:
/// `FILE_WRITE_DATA`/`FILE_ADD_FILE` (0x2), `FILE_APPEND_DATA`/
/// `FILE_ADD_SUBDIRECTORY` (0x4), `FILE_WRITE_EA` (0x10),
/// `FILE_DELETE_CHILD` (0x40), `FILE_WRITE_ATTRIBUTES` (0x100), `DELETE`
/// (0x1_0000), `WRITE_DAC` (0x4_0000), `WRITE_OWNER` (0x8_0000),
/// `GENERIC_ALL` (0x1000_0000) and `GENERIC_WRITE` (0x4000_0000).
pub const WRITE_RIGHTS: u32 = 0x500d_0156;

/// Rights on a directory above the DLL's that would let a holder replace
/// the path below it: `FILE_DELETE_CHILD` (0x40), `DELETE` (0x1_0000),
/// `WRITE_DAC` (0x4_0000), `WRITE_OWNER` (0x8_0000), `GENERIC_ALL`
/// (0x1000_0000). Adding entries (a user may create folders in `C:\`) does
/// not: the path's existing entries stay as they are.
pub const ANCESTOR_RIGHTS: u32 = 0x100d_0040;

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
pub fn check_admin_only(
    what: &Path,
    owner: &str,
    dacl: Option<&[AllowAce]>,
    rights: u32,
) -> Result<(), String> {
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
        if ace.inherit_only || ace.mask & rights == 0 {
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

/// The directories to check for `dll`, from the volume root down to the
/// one holding it. A `.` or `..` component is refused: the path must say
/// plainly where the DLL is.
pub fn dirs_to_check(dll: &Path) -> Result<Vec<PathBuf>, String> {
    use std::path::Component;
    if dll
        .components()
        .any(|c| matches!(c, Component::CurDir | Component::ParentDir))
    {
        return Err(format!(
            "{}: no `.` or `..` in the wintun.dll path",
            dll.display()
        ));
    }
    let mut dirs: Vec<PathBuf> = dll.ancestors().skip(1).map(Path::to_path_buf).collect();
    dirs.reverse();
    if dirs.is_empty() {
        return Err(format!("{} has no directory", dll.display()));
    }
    Ok(dirs)
}

/// The path to load, from `final_path` (`GetFinalPathNameByHandleW` of
/// the handle opened on `checked`): the same file by its canonical name,
/// without the `\\?\` prefix. Refused if it names another place (a link
/// somewhere on the way) or a network share.
pub fn canonical_load_path(checked: &Path, final_path: &str) -> Result<PathBuf, String> {
    let lower = final_path.to_ascii_lowercase();
    if lower.starts_with(r"\\?\unc\") || lower.starts_with(r"\\") && !lower.starts_with(r"\\?\") {
        return Err(format!(
            "{final_path}: wintun.dll is not loaded from a network path"
        ));
    }
    let plain = final_path.strip_prefix(r"\\?\").unwrap_or(final_path);
    if !plain.eq_ignore_ascii_case(&checked.to_string_lossy()) {
        return Err(format!(
            "{} is really {plain}: wintun.dll is not loaded through a link",
            checked.display()
        ));
    }
    Ok(PathBuf::from(plain))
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
            check_admin_only(
                p,
                TRUSTED_INSTALLER_SID,
                Some(&program_files()),
                WRITE_RIGHTS
            ),
            Ok(())
        );
        assert_eq!(
            check_admin_only(p, "s-1-5-18", Some(&program_files()), WRITE_RIGHTS),
            Ok(())
        );
    }

    #[test]
    fn write_rights_are_exactly_the_listed_bits() {
        let bits = [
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
        ];
        assert_eq!(bits.iter().fold(0, |m, b| m | b), WRITE_RIGHTS);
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
                let err =
                    check_admin_only(p, ADMINISTRATORS_SID, Some(&dacl), WRITE_RIGHTS).unwrap_err();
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
        assert_eq!(
            check_admin_only(p, ADMINISTRATORS_SID, Some(&dacl), WRITE_RIGHTS),
            Ok(())
        );
    }

    #[test]
    fn a_user_owner_or_null_dacl_is_refused() {
        let p = Path::new("dir");
        let err = check_admin_only(
            p,
            "S-1-5-21-1-2-3-1001",
            Some(&program_files()),
            WRITE_RIGHTS,
        )
        .unwrap_err();
        assert!(err.contains("owned by"), "{err}");
        let err = check_admin_only(p, LOCAL_SYSTEM_SID, None, WRITE_RIGHTS).unwrap_err();
        assert!(err.contains("no DACL"), "{err}");
        assert_eq!(
            check_admin_only(p, LOCAL_SYSTEM_SID, Some(&[]), WRITE_RIGHTS),
            Ok(())
        );
    }

    /// `C:\` as installed: Authenticated Users may create folders and
    /// files in it, which does not touch the path to the DLL.
    fn volume_root() -> Vec<AllowAce> {
        vec![
            ace(ADMINISTRATORS_SID, 0x001f_01ff),
            ace(LOCAL_SYSTEM_SID, 0x001f_01ff),
            ace(USERS, RX),
            ace(AUTH_USERS, 0x0000_0004),
            AllowAce {
                inherit_only: true,
                mask: 0x0001_0000 | 0x2 | 0x4,
                sid: AUTH_USERS.into(),
            },
        ]
    }

    #[test]
    fn ancestors_only_need_to_be_unreplaceable() {
        let p = Path::new("root");
        assert_eq!(
            check_admin_only(p, LOCAL_SYSTEM_SID, Some(&volume_root()), ANCESTOR_RIGHTS),
            Ok(())
        );
        // The same ACL on the DLL's own directory is refused: a user could
        // plant a dependency beside it.
        assert!(check_admin_only(p, LOCAL_SYSTEM_SID, Some(&volume_root()), WRITE_RIGHTS).is_err());
        for bit in [0x40, 0x1_0000, 0x4_0000, 0x8_0000, 0x1000_0000] {
            let mut dacl = volume_root();
            dacl.push(ace(AUTH_USERS, bit));
            assert!(
                check_admin_only(p, LOCAL_SYSTEM_SID, Some(&dacl), ANCESTOR_RIGHTS).is_err(),
                "{bit:#x}"
            );
        }
        let bits = [0x40, 0x1_0000, 0x4_0000, 0x8_0000, 0x1000_0000];
        assert_eq!(bits.iter().fold(0, |m, b| m | b), ANCESTOR_RIGHTS);
        assert_eq!(
            ANCESTOR_RIGHTS & !WRITE_RIGHTS,
            0,
            "a subset of WRITE_RIGHTS"
        );
    }

    #[test]
    fn directories_from_the_root_down() {
        let dll = Path::new(EXE).parent().unwrap().join("wintun.dll");
        let dirs = dirs_to_check(&dll).unwrap();
        assert_eq!(dirs.last().unwrap(), Path::new(EXE).parent().unwrap());
        assert_eq!(dirs[0], dll.ancestors().last().unwrap());
        assert!(dirs
            .windows(2)
            .all(|w| w[1].parent() == Some(w[0].as_path())));
        assert_eq!(dirs.len(), dll.ancestors().count() - 1);
        // (An interior `.` is normalised away by `components`, and the
        // canonical-path check refuses any path that is not the file's own.)
        let bad = Path::new(EXE).parent().unwrap().join("a/../wintun.dll");
        assert!(
            dirs_to_check(&bad).unwrap_err().contains(".."),
            "{}",
            bad.display()
        );
        assert!(dirs_to_check(Path::new("")).is_err());
    }

    #[test]
    fn the_canonical_path_must_be_the_checked_one() {
        let checked = Path::new(r"C:\Program Files\yip\wintun.dll");
        assert_eq!(
            canonical_load_path(checked, r"\\?\C:\Program Files\yip\wintun.dll").unwrap(),
            Path::new(r"C:\Program Files\yip\wintun.dll")
        );
        // Case differs only.
        assert!(canonical_load_path(checked, r"\\?\c:\program files\YIP\wintun.dll").is_ok());
        // A junction or symlink on the way leads elsewhere.
        let err = canonical_load_path(checked, r"\\?\C:\Users\eve\wintun.dll").unwrap_err();
        assert!(err.contains("link"), "{err}");
        for share in [
            r"\\?\UNC\server\share\wintun.dll",
            r"\\server\share\wintun.dll",
        ] {
            let err = canonical_load_path(checked, share).unwrap_err();
            assert!(err.contains("network"), "{share}: {err}");
        }
    }

    #[test]
    fn the_signer_is_pinned_by_name_and_issuer() {
        assert_eq!(check_signer(WINTUN_SIGNER, WINTUN_SIGNER_ISSUER), Ok(()));
        for (subject, issuer) in [
            ("WireGuard LLC", "Some Other CA"),
            ("Microsoft Windows", WINTUN_SIGNER_ISSUER),
            ("wireguard llc", WINTUN_SIGNER_ISSUER),
            ("", ""),
        ] {
            assert!(
                check_signer(subject, issuer).is_err(),
                "{subject} / {issuer}"
            );
        }
    }
}
