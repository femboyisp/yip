//! Which processes and owners a control client trusts to be `yipd`: the
//! same trusted SIDs as yip-client's `control/trust.rs` (yip-client #52).
//! One difference: when the server's token cannot be read (step 2), this
//! client accepts on the owner check alone, where yip-client #107 as first
//! written refused; it is adopting the same rule.
//!
//! Plain logic, built and tested everywhere; [`crate::pipe::connect`]
//! feeds it what Windows says about the pipe.
//!
//! 1. The pipe object's owner must be a trusted SID or Administrators
//!    (`S-1-5-32-544`). No unelevated process can create an object owned
//!    by any of them, so this alone keeps out a user who took the name
//!    while `yipd` was down.
//! 2. The serving process's user, read between two reads of the server's
//!    PID (unchanged, so it is the pipe's server), must be a trusted SID.
//!    An unelevated client usually may not open a LocalSystem service's
//!    token; then the owner alone decides, and only a LocalSystem or
//!    `NT SERVICE\yipd` owner will do (any elevated process can make an
//!    Administrators-owned pipe). A token that is read and names someone
//!    else is refused.
//!
//! Trusted SIDs: LocalSystem, the service account `NT SERVICE\yipd`, and
//! `$YIP_DAEMON_SID` (another account `yipd` runs as).
//!
//! `yipd` itself owns its pipe by LocalSystem (`O:SY`) when it runs as
//! LocalSystem, by `NT SERVICE\yipd` when it runs as that, and otherwise
//! (an elevated administrator running it by hand) by the token's default
//! owner, Administrators. See [`crate::sddl::PipeOwner`].

/// LocalSystem.
pub const LOCAL_SYSTEM_SID: &str = "S-1-5-18";
/// `BUILTIN\Administrators`.
pub const ADMINISTRATORS_SID: &str = "S-1-5-32-544";
/// The virtual service account `NT SERVICE\yipd`: `S-1-5-80-` and the
/// SHA-1 of the upper-cased UTF-16LE service name as five little-endian
/// `u32`s, the same on every machine.
pub const YIPD_SERVICE_SID: &str =
    "S-1-5-80-2903053931-4127748798-2499661883-3577743251-4002766056";
/// `NT SERVICE\TrustedInstaller`, which owns system files.
pub const TRUSTED_INSTALLER_SID: &str =
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
/// The environment variable naming another SID `yipd` runs as.
pub const DAEMON_SID_ENV: &str = "YIP_DAEMON_SID";

/// What the client learnt about the pipe's server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PipeServer {
    /// The pipe object's owner, or why it could not be read.
    pub owner_sid: Result<String, String>,
    /// The server's PID before and after its token was read.
    pub pid_before: Result<u32, String>,
    pub pid_after: Result<u32, String>,
    /// The server process's user. `Err(None)`: its process or token may
    /// not be opened by this client; `Err(Some(why))`: any other failure.
    pub user_sid: Result<String, Option<String>>,
}

/// The SIDs a client trusts to serve the pipe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaemonTrust {
    sids: Vec<String>,
}

impl Default for DaemonTrust {
    fn default() -> Self {
        Self::from_env_value(std::env::var(DAEMON_SID_ENV).ok().as_deref())
    }
}

impl DaemonTrust {
    /// LocalSystem and `NT SERVICE\yipd`.
    pub fn root_only() -> Self {
        Self {
            sids: vec![LOCAL_SYSTEM_SID.into(), YIPD_SERVICE_SID.into()],
        }
    }

    /// [`root_only`](Self::root_only), and `value` (`$YIP_DAEMON_SID`)
    /// when it is a SID.
    pub fn from_env_value(value: Option<&str>) -> Self {
        let trust = Self::root_only();
        match value.map(str::trim) {
            Some(sid) if sid.get(..4).is_some_and(|p| p.eq_ignore_ascii_case("S-1-")) => {
                trust.with_sid(sid)
            }
            _ => trust,
        }
    }

    /// Also trust `sid`.
    pub fn with_sid(mut self, sid: &str) -> Self {
        if !self.admits_sid(sid) {
            self.sids.push(sid.to_string());
        }
        self
    }

    /// Whether a process running as `sid` may serve the pipe. SIDs compare
    /// case-insensitively, as `s-1-5-18` is the same SID.
    pub fn admits_sid(&self, sid: &str) -> bool {
        self.sids.iter().any(|s| s.eq_ignore_ascii_case(sid))
    }

    /// Whether `sid` may own the pipe object: a trusted SID or
    /// Administrators.
    pub fn admits_pipe_owner(&self, sid: &str) -> bool {
        self.admits_sid(sid) || sid.eq_ignore_ascii_case(ADMINISTRATORS_SID)
    }

    /// The decision, with the reason for a refusal.
    pub fn check(&self, server: &PipeServer) -> Result<(), String> {
        match &server.owner_sid {
            Ok(sid) if self.admits_pipe_owner(sid) => {}
            Ok(sid) => {
                return Err(format!(
                    "the pipe is owned by {sid}, not by yipd ({}, or {ADMINISTRATORS_SID})",
                    self.sids.join(", ")
                ))
            }
            Err(why) => return Err(format!("could not read the pipe's owner ({why})")),
        }
        match &server.user_sid {
            // Not ours to read: the owner alone must prove it, and only
            // LocalSystem or the service account will do. Any elevated
            // process can make an Administrators-owned pipe.
            Err(None) => {
                let owner = server.owner_sid.as_deref().unwrap_or_default();
                return if [LOCAL_SYSTEM_SID, YIPD_SERVICE_SID]
                    .iter()
                    .any(|s| s.eq_ignore_ascii_case(owner))
                {
                    Ok(())
                } else {
                    Err(format!(
                        "the pipe is owned by {owner} and who serves it cannot be read: \
                         only a LocalSystem or NT SERVICE\\yipd owner is enough alone"
                    ))
                };
            }
            Err(Some(why)) => return Err(format!("could not tell who serves it ({why})")),
            Ok(_) => {}
        }
        match (&server.pid_before, &server.pid_after) {
            (Ok(a), Ok(b)) if a == b => {}
            (Ok(a), Ok(b)) => {
                return Err(format!(
                    "the pipe's server process changed while it was checked (pid {a}, then {b})"
                ))
            }
            (Err(why), _) | (_, Err(why)) => {
                return Err(format!("could not tell who serves it ({why})"))
            }
        }
        match &server.user_sid {
            Ok(sid) if self.admits_sid(sid) => Ok(()),
            Ok(sid) => Err(format!(
                "the process serving it runs as {sid}, not as yipd ({})",
                self.sids.join(", ")
            )),
            Err(_) => unreachable!("handled above"),
        }
    }
}

/// Checks that a control client is about to open a pipe on this machine
/// (`\\.\pipe\NAME`, one plain component): a remote name
/// (`\\host\pipe\...`) would be opened over SMB, offering the user's
/// NTLM credentials to whoever answers, and `..` could climb out of the
/// pipe namespace.
///
/// # Errors
/// A message naming the problem.
pub fn check_local_pipe_name(name: &str) -> Result<(), String> {
    const PREFIX: &str = r"\\.\pipe\";
    let rest = name
        .get(..PREFIX.len())
        .filter(|p| p.eq_ignore_ascii_case(PREFIX))
        .map(|_| &name[PREFIX.len()..]);
    match rest {
        Some(r) if !r.is_empty() && r != "." && r != ".." && !r.contains(['\\', '/']) => Ok(()),
        _ => Err(format!(
            r"{name} is not a local pipe name: only \\.\pipe\NAME is opened"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn server(owner: &str, user: Result<&str, Option<&str>>, pids: (u32, u32)) -> PipeServer {
        PipeServer {
            owner_sid: Ok(owner.into()),
            pid_before: Ok(pids.0),
            pid_after: Ok(pids.1),
            user_sid: user.map(str::to_string).map_err(|e| e.map(str::to_string)),
        }
    }

    const USER: &str = "S-1-5-21-1-2-3-1001";

    #[test]
    fn the_service_sid_is_ntservice_yipd() {
        // Same constant as yip-client, which derives it the same way.
        assert_eq!(
            YIPD_SERVICE_SID,
            "S-1-5-80-2903053931-4127748798-2499661883-3577743251-4002766056"
        );
    }

    #[test]
    fn yipd_as_localsystem_or_its_service_account_is_trusted() {
        let t = DaemonTrust::root_only();
        assert_eq!(
            t.check(&server(LOCAL_SYSTEM_SID, Ok(LOCAL_SYSTEM_SID), (7, 7))),
            Ok(())
        );
        assert_eq!(
            t.check(&server(YIPD_SERVICE_SID, Ok(YIPD_SERVICE_SID), (7, 7))),
            Ok(())
        );
        // An object a LocalSystem service makes without `O:` is owned by
        // Administrators.
        assert_eq!(
            t.check(&server(ADMINISTRATORS_SID, Ok("s-1-5-18"), (7, 7))),
            Ok(())
        );
    }

    #[test]
    fn a_squatter_is_refused() {
        let t = DaemonTrust::root_only();
        let err = t.check(&server(USER, Ok(USER), (7, 7))).unwrap_err();
        assert!(err.contains("owned by S-1-5-21-1-2-3-1001"), "{err}");
        // Even when its token cannot be read.
        assert!(t.check(&server(USER, Err(None), (7, 7))).is_err());
        // An administrators-owned pipe served by someone else.
        let err = t
            .check(&server(ADMINISTRATORS_SID, Ok(USER), (7, 7)))
            .unwrap_err();
        assert!(err.contains("runs as S-1-5-21-1-2-3-1001"), "{err}");
    }

    #[test]
    fn an_unreadable_token_leaves_the_owner_check() {
        let t = DaemonTrust::root_only();
        // LocalSystem or the service account owning it: enough alone.
        assert_eq!(
            t.check(&server(LOCAL_SYSTEM_SID, Err(None), (7, 7))),
            Ok(())
        );
        assert_eq!(
            t.check(&server(YIPD_SERVICE_SID, Err(None), (7, 7))),
            Ok(())
        );
        // Administrators owning it: any elevated process could; refused.
        let err = t
            .check(&server(ADMINISTRATORS_SID, Err(None), (7, 7)))
            .unwrap_err();
        assert!(err.contains("cannot be read"), "{err}");
        // So is a trusted $YIP_DAEMON_SID owner whose token is unreadable.
        let t2 = DaemonTrust::from_env_value(Some(USER));
        assert!(t2.check(&server(USER, Err(None), (7, 7))).is_err());
        // Administrators owning it, a readable token of someone else.
        assert!(t
            .check(&server(ADMINISTRATORS_SID, Ok(USER), (7, 7)))
            .unwrap_err()
            .contains("not as yipd"));
        let err = t
            .check(&server(LOCAL_SYSTEM_SID, Err(Some("boom")), (7, 7)))
            .unwrap_err();
        assert!(err.contains("boom"), "{err}");
    }

    #[test]
    fn the_server_must_not_change_while_checked() {
        let t = DaemonTrust::root_only();
        let err = t
            .check(&server(LOCAL_SYSTEM_SID, Ok(LOCAL_SYSTEM_SID), (7, 8)))
            .unwrap_err();
        assert!(err.contains("changed"), "{err}");
        let mut s = server(LOCAL_SYSTEM_SID, Ok(LOCAL_SYSTEM_SID), (7, 7));
        s.pid_after = Err("gone".into());
        assert!(t.check(&s).unwrap_err().contains("gone"));
        s.pid_before = Err("early".into());
        s.pid_after = Ok(7);
        assert!(t.check(&s).unwrap_err().contains("early"));
    }

    #[test]
    fn an_unreadable_owner_is_refused() {
        let mut s = server(LOCAL_SYSTEM_SID, Ok(LOCAL_SYSTEM_SID), (7, 7));
        s.owner_sid = Err("denied".into());
        assert!(DaemonTrust::root_only()
            .check(&s)
            .unwrap_err()
            .contains("denied"));
    }

    #[test]
    fn the_default_trusts_localsystem_and_the_service() {
        let t = DaemonTrust::default();
        assert!(t.admits_sid(LOCAL_SYSTEM_SID) && t.admits_sid(YIPD_SERVICE_SID));
    }

    #[test]
    fn daemon_sid_from_the_environment() {
        let t = DaemonTrust::from_env_value(Some(&format!(" {USER} ")));
        assert!(t.admits_sid(USER));
        assert_eq!(t.check(&server(USER, Ok(USER), (1, 1))), Ok(()));
        for junk in [None, Some(""), Some("alice"), Some("1001")] {
            assert_eq!(
                DaemonTrust::from_env_value(junk),
                DaemonTrust::root_only(),
                "{junk:?}"
            );
        }
        // Adding a SID twice keeps one.
        assert_eq!(
            DaemonTrust::root_only().with_sid(LOCAL_SYSTEM_SID),
            DaemonTrust::root_only()
        );
        // Administrators may own the pipe but not serve it.
        assert!(!DaemonTrust::root_only().admits_sid(ADMINISTRATORS_SID));
        assert!(DaemonTrust::root_only().admits_pipe_owner(ADMINISTRATORS_SID));
    }

    #[test]
    fn only_local_pipe_names_are_opened() {
        for ok in [r"\\.\pipe\yipd", r"\\.\PIPE\yipd-test-1", r"\\.\pipe\a.b"] {
            assert!(check_local_pipe_name(ok).is_ok(), "{ok}");
        }
        for bad in [
            r"\\host\pipe\yipd",
            r"\\localhost\pipe\yipd",
            r"\\?\pipe\yipd",
            r"//./pipe/yipd",
            r"\\.\pipe\",
            r"\\.\pipe\.",
            r"\\.\pipe\..",
            r"\\.\pipe\..\UNC\host\share",
            r"\\.\pipe\a/b",
            r"\\.\pip",
            "yipd",
            "",
        ] {
            let e = check_local_pipe_name(bad).unwrap_err();
            assert!(e.contains("not a local pipe name"), "{bad}: {e}");
        }
    }
}
