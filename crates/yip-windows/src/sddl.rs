//! The security descriptor of `yipd`'s control pipe.
//!
//! Four principals at most may open it:
//!
//! | SID                   | Rights                     | Control role (see `yipd`) |
//! |-----------------------|----------------------------|---------------------------|
//! | `SY` (LocalSystem)    | all                        | admin, may name files     |
//! | `BA` (Administrators) | all                        | admin, may name files     |
//! | `NT SERVICE\yipd`     | all                        | (the daemon itself)       |
//! | the control group     | [`CLIENT_RIGHTS`]          | the control group's role  |
//!
//! The control group is a Windows local group (`yip` by default) whose
//! members get the role the `yip` group gets on Unix (read, by default).
//! Without such a group there is no fourth entry: administrators only.
//!
//! The DACL is protected (`P`), so nothing is inherited. The control group
//! gets read and write, but not `FILE_CREATE_PIPE_INSTANCE`: that is the
//! same bit as `FILE_APPEND_DATA`, so a DACL granting `GW` would let any
//! member create a further instance of the pipe and answer the clients
//! that connect to it, an administrator's among them. That matters twice:
//! every instance shares this descriptor, so a rogue instance would report
//! the same trusted owner, and an unelevated client that may not read the
//! server's token trusts the owner alone (see [`crate::trust`]). Clients
//! therefore open with exactly [`CLIENT_RIGHTS`], never `GENERIC_WRITE`
//! (which maps to include the missing bit).
//!
//! The owner is set explicitly when `yipd` runs as LocalSystem (`SY`; a
//! LocalSystem token's default owner would be Administrators) or as
//! `NT SERVICE\yipd`, so a client can check it is talking to the service
//! (see [`crate::trust`]); see [`PipeOwner`].

use crate::trust::YIPD_SERVICE_SID;

/// What the control group may do with the pipe: `FILE_GENERIC_READ |
/// FILE_GENERIC_WRITE` without `FILE_CREATE_PIPE_INSTANCE` (0x4).
pub const CLIENT_RIGHTS: u32 =
    FILE_GENERIC_READ | (FILE_GENERIC_WRITE & !FILE_CREATE_PIPE_INSTANCE);

/// `FILE_CREATE_PIPE_INSTANCE`, which is also `FILE_APPEND_DATA`.
pub const FILE_CREATE_PIPE_INSTANCE: u32 = 0x0004;

const FILE_GENERIC_READ: u32 = 0x0012_0089;
const FILE_GENERIC_WRITE: u32 = 0x0012_0116;

/// Who owns the pipe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PipeOwner {
    /// LocalSystem (`O:SY`, S-1-5-18), for `yipd` running as a service.
    LocalSystem,
    /// `NT SERVICE\yipd`, for `yipd` running as its own service account.
    ServiceAccount,
    /// The creating token's default owner: Administrators (S-1-5-32-544)
    /// for an elevated administrator running `yipd` by hand. Setting another
    /// owner would need `SeRestorePrivilege`.
    TokenDefault,
}

/// The pipe's security descriptor in SDDL; `group` is the control
/// group's SID (`S-1-...`), if there is one.
pub fn control_pipe_sddl(owner: PipeOwner, group: Option<&str>) -> String {
    let owner = match owner {
        PipeOwner::LocalSystem => "O:SY".to_string(),
        PipeOwner::ServiceAccount => format!("O:{YIPD_SERVICE_SID}"),
        PipeOwner::TokenDefault => String::new(),
    };
    let group = group.map_or_else(String::new, |sid| {
        format!("(A;;0x{CLIENT_RIGHTS:x};;;{sid})")
    });
    format!("{owner}D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;{YIPD_SERVICE_SID}){group}")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The ACEs of an SDDL string: `(type;flags;rights;;;sid)`.
    fn aces(sddl: &str) -> Vec<(String, String)> {
        sddl.split('(')
            .skip(1)
            .map(|ace| {
                let fields: Vec<&str> = ace.trim_end_matches(')').split(';').collect();
                assert_eq!(fields.len(), 6, "ACE {ace}");
                assert_eq!(fields[0], "A", "only allow ACEs: {ace}");
                (fields[2].to_string(), fields[5].to_string())
            })
            .collect()
    }

    #[test]
    fn client_rights_are_read_and_write_without_new_instances() {
        assert_eq!(CLIENT_RIGHTS, 0x0012_019b);
        assert_eq!(CLIENT_RIGHTS & FILE_CREATE_PIPE_INSTANCE, 0);
        // FILE_READ_DATA and FILE_WRITE_DATA, and SYNCHRONIZE for waits.
        assert_eq!(CLIENT_RIGHTS & 0x3, 0x3);
        assert_ne!(CLIENT_RIGHTS & 0x0010_0000, 0);
        // No WRITE_DAC, WRITE_OWNER or DELETE.
        assert_eq!(CLIENT_RIGHTS & 0x000d_0000, 0);
        // READ_CONTROL, which a client (opening with exactly these rights)
        // needs to read the pipe's owner.
        assert_ne!(CLIENT_RIGHTS & 0x0002_0000, 0);
    }

    const YIP: &str = "S-1-5-21-1-2-3-1009";

    fn admins() -> Vec<(String, String)> {
        vec![
            ("GA".to_string(), "SY".to_string()),
            ("GA".to_string(), "BA".to_string()),
            ("GA".to_string(), YIPD_SERVICE_SID.to_string()),
        ]
    }

    #[test]
    fn only_system_administrators_the_service_and_the_control_group() {
        for owner in [
            PipeOwner::LocalSystem,
            PipeOwner::ServiceAccount,
            PipeOwner::TokenDefault,
        ] {
            let sddl = control_pipe_sddl(owner, Some(YIP));
            assert!(sddl.contains("D:P("), "protected DACL: {sddl}");
            let mut want = admins();
            want.push(("0x12019b".to_string(), YIP.to_string()));
            assert_eq!(aces(&sddl), want);
            // No control group: administrators only.
            assert_eq!(aces(&control_pipe_sddl(owner, None)), admins());
        }
    }

    #[test]
    fn the_control_group_never_gets_generic_write() {
        let sddl = control_pipe_sddl(PipeOwner::LocalSystem, Some(YIP));
        let (rights, _) = aces(&sddl).into_iter().find(|(_, sid)| sid == YIP).unwrap();
        assert!(!rights.contains("GW") && !rights.contains("GA"));
        let mask = u32::from_str_radix(rights.trim_start_matches("0x"), 16).unwrap();
        assert_eq!(mask & FILE_CREATE_PIPE_INSTANCE, 0);
        // Nobody else is admitted: not the interactive user, not everyone.
        assert!(!sddl.contains(";IU)") && !sddl.contains(";WD)") && !sddl.contains(";AU)"));
    }

    #[test]
    fn owner_is_set_only_when_asked() {
        assert!(control_pipe_sddl(PipeOwner::LocalSystem, None).starts_with("O:SYD:P"));
        assert!(control_pipe_sddl(PipeOwner::ServiceAccount, None)
            .starts_with(&format!("O:{YIPD_SERVICE_SID}D:P")));
        assert!(control_pipe_sddl(PipeOwner::TokenDefault, None).starts_with("D:P"));
    }
}
