//! Who may do what on the Windows control pipe (#408).
//!
//! Plain logic with no Win32 calls, so it is built and tested everywhere;
//! [`super::windows`] feeds it what the client's token says.
//!
//! The pipe's DACL admits only LocalSystem, Administrators and the
//! interactive user (see `yip_windows::sddl`). Their roles map onto the
//! Unix socket's like this:
//!
//! | Windows client                     | Unix counterpart          | Grant                          |
//! |------------------------------------|---------------------------|--------------------------------|
//! | LocalSystem                        | root                      | admin, may name files          |
//! | Administrators (enabled, elevated) | root                      | admin, may name files          |
//! | interactive user                   | a member of the control group (`yip`) | that group's role (read by default) |
//! | anyone else                        | not in any role           | refused                        |
//!
//! An administrator's unelevated (UAC-filtered) process holds
//! Administrators for deny only, so it counts as the interactive user.
//!
//! Users, groups and ids named in `control_read` / `control_operate` /
//! `control_admin` are Unix principals and are skipped on Windows, with a
//! warning, except the control group itself: listing it under
//! `control_operate`, say, makes the interactive user an operator, as it
//! would make the group's members operators on Unix.

use crate::config::{ControlPrincipal, ControlRolesSpec};

use super::{ControlTier, Grant, SocketAccess, DEFAULT_OPERATOR_GROUP};

/// What the client's token says, as far as roles go.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PipePeer {
    /// The user is LocalSystem.
    pub system: bool,
    /// Administrators is enabled in the token.
    pub admin: bool,
    /// The token carries the Interactive SID.
    pub interactive: bool,
}

/// The roles on the pipe: administrators and LocalSystem always hold
/// admin; the interactive user holds whatever the control group holds.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PipeRoles {
    pub interactive: Option<ControlTier>,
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
        let is_group = |p: &ControlPrincipal| matches!(p, ControlPrincipal::Group(g) if Some(g.as_str()) == group);
        let mut warnings = Vec::new();
        let default_read: Vec<_> = group
            .map(|g| ControlPrincipal::Group(g.to_string()))
            .into_iter()
            .collect();
        let default_operate = [ControlPrincipal::Group(DEFAULT_OPERATOR_GROUP.into())];
        let mut interactive = None;
        // Highest tier first: the interactive user gets the best one the
        // control group is in.
        for (list, default, tier) in [
            (&spec.admin, &[][..], ControlTier::Admin),
            (&spec.operate, &default_operate[..], ControlTier::Operate),
            (&spec.read, &default_read[..], ControlTier::Read),
        ] {
            let list = list.as_deref().unwrap_or(default);
            if list.iter().any(is_group) && interactive.is_none() {
                interactive = Some(tier);
            }
            if spec_of(spec, tier).is_some() {
                warnings.extend(list.iter().filter(|p| !is_group(p)).map(|p| {
                    format!(
                        "`control_{}` names {p:?}: on Windows only the control group (the \
                         interactive user) and Administrators hold roles; skipped",
                        tier.name()
                    )
                }));
            }
        }
        (Self { interactive }, warnings)
    }

    /// What `peer` may do, or `None` if it may not use the pipe at all.
    pub fn grant(&self, peer: PipePeer) -> Option<Grant> {
        if peer.system || peer.admin {
            return Some(Grant {
                tier: ControlTier::Admin,
                owner: true,
            });
        }
        if !peer.interactive {
            return None;
        }
        self.interactive.map(|tier| Grant { tier, owner: false })
    }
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
        interactive: false,
    };
    const ADMIN: PipePeer = PipePeer {
        system: false,
        admin: true,
        interactive: true,
    };
    const USER: PipePeer = PipePeer {
        system: false,
        admin: false,
        interactive: true,
    };
    const SERVICE: PipePeer = PipePeer {
        system: false,
        admin: false,
        interactive: false,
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
        assert_eq!(roles.interactive, Some(ControlTier::Read));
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
        assert_eq!(roles.interactive, None);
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
            assert_eq!(roles.interactive, want, "{spec:?}");
            assert!(warnings.is_empty(), "{warnings:?}");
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
        assert_eq!(roles.interactive, Some(ControlTier::Operate));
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
        assert_eq!(roles.interactive, Some(ControlTier::Read));
        assert_eq!(warnings.len(), 3, "{warnings:?}");
        assert!(warnings[0].contains("control_admin") && warnings[0].contains("Uid(1000)"));
        assert!(warnings[2].contains("control_read") && warnings[2].contains("Gid(5)"));
        // Defaults never warn.
        let (_, none) =
            PipeRoles::resolve_reporting(&ControlRolesSpec::default(), &access(Some("yip")));
        assert!(none.is_empty());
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
