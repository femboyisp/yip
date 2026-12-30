//! Who may do what on the Windows control pipe (#408).
//!
//! Plain logic with no Win32 calls, so it is built and tested everywhere;
//! [`super::windows`] feeds it what the client's token says.
//!
//! The control group (`YIP_CONTROL_SOCKET_GROUP`, default `yip`) is a
//! Windows local group, as it is a Unix group on Linux. The pipe's DACL
//! admits only LocalSystem, Administrators, `NT SERVICE\yipd` and that
//! group (see `yip_windows::sddl`); with no such group, administrators
//! only. Roles map onto the Unix socket's like this:
//!
//! | Windows client                       | Unix counterpart              | Grant                               |
//! |--------------------------------------|-------------------------------|-------------------------------------|
//! | LocalSystem                          | root                          | admin, may name files               |
//! | Administrators (enabled, elevated)   | root                          | admin, may name files               |
//! | a member of the control group        | a member of the control group | that group's role (read by default) |
//! | anyone else                          | not in any role               | refused                             |
//!
//! An administrator's unelevated (UAC-filtered) process holds
//! Administrators for deny only, so it gets the control group's role if it
//! is a member, else nothing.
//!
//! Users, groups and ids named in `control_read` / `control_operate` /
//! `control_admin` are Unix principals and are skipped on Windows, with a
//! warning, except the control group itself: listing it under
//! `control_operate`, say, makes its members operators, as on Unix. Raising
//! it above read is warned about too, since a carried-over Unix config can
//! do it unnoticed.

use crate::config::{ControlPrincipal, ControlRolesSpec};

use super::{ControlTier, Grant, SocketAccess, DEFAULT_OPERATOR_GROUP};

/// What the client's token says, as far as roles go.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PipePeer {
    /// The user is LocalSystem.
    pub system: bool,
    /// Administrators is enabled in the token.
    pub admin: bool,
    /// The token holds the control group (enabled).
    pub member: bool,
}

/// The roles on the pipe: administrators and LocalSystem always hold
/// admin; the control group's members hold whatever the group holds.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PipeRoles {
    pub group: Option<ControlTier>,
}

impl PipeRoles {
    /// The roles in `spec`, with the same defaults as the Unix socket.
    pub fn resolve(spec: &ControlRolesSpec, access: &SocketAccess) -> Self {
        Self::resolve_reporting(spec, access).0
    }

    /// [`resolve`](Self::resolve), and a warning for each configured
    /// principal that means nothing on Windows.
    pub fn resolve_reporting(
        spec: &ControlRolesSpec,
        access: &SocketAccess,
    ) -> (Self, Vec<String>) {
        let group = access.group.as_deref();
        #[cfg(windows)]
        let computer = yip_windows::sid::computer_name()
            .ok()
            .or_else(|| std::env::var("COMPUTERNAME").ok());
        #[cfg(not(windows))]
        let computer = std::env::var("COMPUTERNAME").ok();
        let is_group = |p: &ControlPrincipal| {
            matches!(p, ControlPrincipal::Group(g)
                if group.is_some_and(|c| same_group(g, c, computer.as_deref())))
        };
        let mut warnings = Vec::new();
        let default_read: Vec<_> = group
            .map(|g| ControlPrincipal::Group(g.to_string()))
            .into_iter()
            .collect();
        let default_operate = [ControlPrincipal::Group(DEFAULT_OPERATOR_GROUP.into())];
        let mut held = None;
        // Highest tier first: members get the best one the group is in.
        for (list, default, tier) in [
            (&spec.admin, &[][..], ControlTier::Admin),
            (&spec.operate, &default_operate[..], ControlTier::Operate),
            (&spec.read, &default_read[..], ControlTier::Read),
        ] {
            let list = list.as_deref().unwrap_or(default);
            if list.iter().any(is_group) && held.is_none() {
                held = Some(tier);
            }
            if spec_of(spec, tier).is_some() {
                warnings.extend(list.iter().filter(|p| !is_group(p)).map(|p| {
                    format!(
                        "`control_{}` names {p:?}: on Windows only the control group and \
                         Administrators hold roles; skipped",
                        tier.name()
                    )
                }));
            }
        }
        if let (Some(tier @ (ControlTier::Operate | ControlTier::Admin)), Some(g)) = (held, group) {
            warnings.push(format!(
                "every member of the local group `{g}` holds the {} role on the control pipe",
                tier.name()
            ));
        }
        (Self { group: held }, warnings)
    }

    /// What `peer` may do, or `None` if it may not use the pipe at all.
    pub fn grant(&self, peer: PipePeer) -> Option<Grant> {
        if peer.system || peer.admin {
            return Some(Grant {
                tier: ControlTier::Admin,
                owner: true,
            });
        }
        if !peer.member {
            return None;
        }
        self.group.map(|tier| Grant { tier, owner: false })
    }
}

/// Whether two names of the control group are the same group: Windows
/// account names are case-insensitive, and `.\yip` and `COMPUTER\yip`
/// (this machine, `computer`) name the local `yip`. Any other domain's
/// `yip` is a different group.
fn same_group(a: &str, b: &str, computer: Option<&str>) -> bool {
    let local = |n: &str| {
        let n = n.to_lowercase();
        match n.split_once('\\') {
            Some((".", g)) => g.to_string(),
            Some((d, g)) if computer.is_some_and(|c| c.to_lowercase() == d) => g.to_string(),
            _ => n,
        }
    };
    local(a) == local(b)
}

/// What `YIP_CONTROL_SOCKET_MODE` means for the pipe: whether the control
/// group gets its ACE (as on Unix, connecting needs the group's write
/// bit, `0o020`), and warnings for what Windows does not do.
pub fn mode_on_windows(mode: Option<u32>) -> (bool, Vec<String>) {
    let Some(mode) = mode else {
        return (true, Vec::new());
    };
    let group = mode & 0o020 != 0;
    let mut warnings = Vec::new();
    if !group {
        warnings.push(format!(
            "YIP_CONTROL_SOCKET_MODE {mode:o} gives the control group no write: \
             the control pipe is for administrators only"
        ));
    }
    if mode & 0o007 != 0 {
        warnings.push(format!(
            "YIP_CONTROL_SOCKET_MODE {mode:o} opens the socket to others: \
             on Windows the control pipe never is"
        ));
    }
    (group, warnings)
}

fn spec_of(spec: &ControlRolesSpec, tier: ControlTier) -> Option<&Vec<ControlPrincipal>> {
    match tier {
        ControlTier::Read => spec.read.as_ref(),
        ControlTier::Operate => spec.operate.as_ref(),
        ControlTier::Admin => spec.admin.as_ref(),
    }
}

/// The key a client's connections are counted under (the Unix side counts
/// by uid): its user SID, hashed.
pub fn slot_key(user_sid: &str) -> u32 {
    let h = blake3::hash(user_sid.as_bytes());
    let b = h.as_bytes();
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn access(group: Option<&str>) -> SocketAccess {
        SocketAccess {
            group: group.map(str::to_string),
            mode: None,
        }
    }

    const SYSTEM: PipePeer = PipePeer {
        system: true,
        admin: false,
        member: false,
    };
    const ADMIN: PipePeer = PipePeer {
        system: false,
        admin: true,
        member: true,
    };
    const USER: PipePeer = PipePeer {
        system: false,
        admin: false,
        member: true,
    };
    const SERVICE: PipePeer = PipePeer {
        system: false,
        admin: false,
        member: false,
    };

    fn owner_admin() -> Option<Grant> {
        Some(Grant {
            tier: ControlTier::Admin,
            owner: true,
        })
    }

    #[test]
    fn defaults_mirror_the_unix_socket() {
        let roles = PipeRoles::resolve(&ControlRolesSpec::default(), &access(Some("yip")));
        assert_eq!(roles.group, Some(ControlTier::Read));
        assert_eq!(roles.grant(SYSTEM), owner_admin());
        assert_eq!(roles.grant(ADMIN), owner_admin());
        assert_eq!(
            roles.grant(USER),
            Some(Grant {
                tier: ControlTier::Read,
                owner: false
            })
        );
        assert_eq!(roles.grant(SERVICE), None);
    }

    #[test]
    fn without_a_control_group_only_administrators() {
        let roles = PipeRoles::resolve(&ControlRolesSpec::default(), &access(None));
        assert_eq!(roles.group, None);
        assert_eq!(roles.grant(USER), None);
        assert_eq!(roles.grant(ADMIN), owner_admin());
        assert_eq!(roles.grant(SYSTEM), owner_admin());
    }

    #[test]
    fn the_control_group_takes_the_highest_tier_it_is_named_in() {
        let yip = || vec![ControlPrincipal::Group("yip".into())];
        for (spec, want) in [
            (
                ControlRolesSpec {
                    operate: Some(yip()),
                    ..Default::default()
                },
                Some(ControlTier::Operate),
            ),
            (
                ControlRolesSpec {
                    admin: Some(yip()),
                    read: Some(yip()),
                    ..Default::default()
                },
                Some(ControlTier::Admin),
            ),
            // Taken out of read, and in nothing else: no role.
            (
                ControlRolesSpec {
                    read: Some(vec![]),
                    ..Default::default()
                },
                None,
            ),
        ] {
            let (roles, warnings) = PipeRoles::resolve_reporting(&spec, &access(Some("yip")));
            assert_eq!(roles.group, want, "{spec:?}");
            // Raised above read: said so, once.
            let raised = matches!(want, Some(ControlTier::Operate | ControlTier::Admin));
            assert_eq!(warnings.len(), usize::from(raised), "{warnings:?}");
            if raised {
                assert!(
                    warnings[0].contains("every member of the local group `yip`")
                        && warnings[0].contains(want.unwrap().name()),
                    "{warnings:?}"
                );
            }
            let got = roles.grant(USER);
            assert_eq!(got.map(|g| g.tier), want);
            assert!(got.is_none_or(|g| !g.owner), "never owner");
        }
    }

    #[test]
    fn the_default_operator_group_counts_when_it_is_the_control_group() {
        let roles = PipeRoles::resolve(
            &ControlRolesSpec::default(),
            &access(Some(DEFAULT_OPERATOR_GROUP)),
        );
        assert_eq!(roles.group, Some(ControlTier::Operate));
    }

    #[test]
    fn unix_principals_are_skipped_with_a_warning() {
        let spec = ControlRolesSpec {
            admin: Some(vec![
                ControlPrincipal::Uid(1000),
                ControlPrincipal::User("alice".into()),
            ]),
            read: Some(vec![
                ControlPrincipal::Group("yip".into()),
                ControlPrincipal::Gid(5),
            ]),
            ..Default::default()
        };
        let (roles, warnings) = PipeRoles::resolve_reporting(&spec, &access(Some("yip")));
        assert_eq!(roles.group, Some(ControlTier::Read));
        assert_eq!(warnings.len(), 3, "{warnings:?}");
        assert!(warnings[0].contains("control_admin") && warnings[0].contains("Uid(1000)"));
        assert!(warnings[2].contains("control_read") && warnings[2].contains("Gid(5)"));
        // Defaults never warn.
        let (_, none) =
            PipeRoles::resolve_reporting(&ControlRolesSpec::default(), &access(Some("yip")));
        assert!(none.is_empty());
    }

    #[test]
    fn the_control_group_is_matched_without_case_or_machine_prefix() {
        let host = Some("HOST");
        assert!(same_group("yip", "YIP", host));
        assert!(same_group(r"HOST\yip", "yip", host));
        assert!(same_group(r".\Yip", r"host\YIP", host));
        assert!(!same_group(r"CORP\yip", "yip", host));
        assert!(!same_group(r"HOST\yip", "yip", None));
        assert!(!same_group("yip", "yip-operators", host));
        assert!(!same_group(r"yip\x", "yip", host));
        let spec = ControlRolesSpec {
            operate: Some(vec![ControlPrincipal::Group(r".\YIP".into())]),
            ..Default::default()
        };
        let roles = PipeRoles::resolve(&spec, &access(Some("yip")));
        assert_eq!(roles.group, Some(ControlTier::Operate));
    }

    #[test]
    fn the_socket_mode_decides_the_group_ace() {
        assert_eq!(mode_on_windows(None), (true, vec![]));
        assert_eq!(mode_on_windows(Some(0o660)), (true, vec![]));
        assert_eq!(mode_on_windows(Some(0o620)), (true, vec![]));
        let (group, warnings) = mode_on_windows(Some(0o640));
        assert!(!group);
        assert!(
            warnings.len() == 1 && warnings[0].contains("no write"),
            "{warnings:?}"
        );
        let (group, warnings) = mode_on_windows(Some(0o600));
        assert!(!group && warnings.len() == 1, "{warnings:?}");
        for others in [0o661, 0o662, 0o664] {
            let (group, warnings) = mode_on_windows(Some(others));
            assert!(group);
            assert!(
                warnings.len() == 1 && warnings[0].contains("others"),
                "{others:o}: {warnings:?}"
            );
        }
    }

    #[test]
    fn slot_keys_differ_per_user() {
        assert_eq!(
            slot_key("S-1-5-21-1-2-3-1001"),
            slot_key("S-1-5-21-1-2-3-1001")
        );
        assert_ne!(
            slot_key("S-1-5-21-1-2-3-1001"),
            slot_key("S-1-5-21-1-2-3-1002")
        );
    }
}
