//! Which group `access.group` names on Windows: a local group of this
//! machine's own account domain, never a domain's and never a built-in one.
//!
//! - On a domain-joined machine an unqualified name passed to
//!   `LookupAccountNameW` can resolve to a domain group, which would let
//!   every member of it onto the control pipe. So the name is qualified
//!   with this computer's name before the lookup ([`qualified_name`]).
//! - What the lookup answers is then checked by its SID, not by the domain
//!   name it reports ([`check_local_group`]): a local group (an alias,
//!   `SidTypeAlias`) whose SID is this machine's account-domain SID plus
//!   one RID.
//! - The built-in aliases (`BUILTIN\Users`, `S-1-5-32-*`) hold broad sets
//!   such as every interactive or authenticated user, or a domain's users,
//!   so they are refused: the control group is a dedicated one.
//!
//! Plain logic, built and tested everywhere; [`crate::pipe`] feeds it what
//! Windows says.

/// `SidTypeGroup`: a domain (global) group.
pub const SID_TYPE_GROUP: i32 = 2;
/// `SidTypeDomain`: what this computer's name resolves to.
pub const SID_TYPE_DOMAIN: i32 = 3;
/// `SidTypeAlias`: a local group, the only kind accepted.
pub const SID_TYPE_ALIAS: i32 = 4;
/// `SidTypeWellKnownGroup`: `Everyone`, `INTERACTIVE` and the like.
pub const SID_TYPE_WELL_KNOWN_GROUP: i32 = 5;
/// The SID prefix of the built-in aliases (`BUILTIN\...`).
pub const BUILTIN_PREFIX: &str = "S-1-5-32-";

/// The name to look up for `name` on the computer called `computer`:
/// `computer\name` for a bare name; a `DOMAIN\name` only if `DOMAIN` is
/// this computer (or `.`). Any other domain (`BUILTIN` included), a
/// `name@domain` form, or an empty part is refused.
///
/// # Errors
/// A message naming the problem, for the log.
pub fn qualified_name(name: &str, computer: &str) -> Result<String, String> {
    let only_local = |what: String| {
        Err(format!(
            "control group `{name}` {what}: only a local group of this machine is allowed"
        ))
    };
    if name.contains('@') {
        return only_local("names a domain account".into());
    }
    let group = match name.split_once('\\') {
        None => name,
        Some((".", group)) => group,
        Some((domain, group)) if domain.to_lowercase() == computer.to_lowercase() => group,
        Some((domain, _)) => return only_local(format!("is in domain `{domain}`")),
    };
    if group.is_empty() || group.contains('\\') {
        return Err(format!("control group `{name}` is not a group name"));
    }
    Ok(format!("{computer}\\{group}"))
}

/// Whether `sid` is `domain` and one RID more (`domain-1001`).
fn in_domain(sid: &str, domain: &str) -> bool {
    sid.strip_prefix(domain)
        .and_then(|rest| rest.strip_prefix('-'))
        .is_some_and(|rid| !rid.is_empty() && rid.bytes().all(|b| b.is_ascii_digit()))
}

/// Checks what `LookupAccountNameW` answered for the control group `name`:
/// its kind must be a local group (`SidTypeAlias`), and its SID in this
/// machine's account domain (`machine_sid`, `S-1-5-21-...`).
///
/// # Errors
/// A message naming the problem, for the log.
pub fn check_local_group(
    name: &str,
    kind: i32,
    sid: &str,
    machine_sid: &str,
) -> Result<(), String> {
    let what = match kind {
        SID_TYPE_ALIAS => None,
        SID_TYPE_GROUP => Some("a domain group"),
        SID_TYPE_WELL_KNOWN_GROUP => Some("a well-known group"),
        _ => Some("not a group"),
    };
    if let Some(what) = what {
        return Err(format!(
            "control group `{name}` is {what}: only a local group of this machine is allowed"
        ));
    }
    if sid.starts_with(BUILTIN_PREFIX) {
        return Err(format!(
            "control group `{name}` is a built-in group ({sid}), which can hold every \
             interactive or domain user: make a dedicated local group"
        ));
    }
    if !in_domain(sid, machine_sid) {
        return Err(format!(
            "control group `{name}` ({sid}) is not in this machine's account domain ({machine_sid})"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const PC: &str = "YIPHOST";
    const MACHINE: &str = "S-1-5-21-1111-2222-3333";

    #[test]
    fn a_bare_name_is_qualified_with_this_computer() {
        assert_eq!(qualified_name("yip", PC).unwrap(), r"YIPHOST\yip");
    }

    #[test]
    fn this_computer_and_dot_prefixes_name_this_computer() {
        assert_eq!(qualified_name(r"yiphost\yip", PC).unwrap(), r"YIPHOST\yip");
        assert_eq!(qualified_name(r".\yip", PC).unwrap(), r"YIPHOST\yip");
    }

    #[test]
    fn other_domains_and_bad_names_are_refused() {
        for bad in [
            r"CORP\yip",
            r"BUILTIN\Users",
            "yip@corp.example",
            r"\yip",
            r"YIPHOST\",
            r"YIPHOST\a\b",
            "",
        ] {
            assert!(qualified_name(bad, PC).is_err(), "{bad:?}");
        }
        assert!(qualified_name(r"CORP\yip", PC)
            .unwrap_err()
            .contains("domain `CORP`"));
        assert!(qualified_name("yip@corp", PC)
            .unwrap_err()
            .contains("domain account"));
        assert!(qualified_name(r"YIPHOST\", PC)
            .unwrap_err()
            .contains("not a group name"));
    }

    #[test]
    fn only_a_local_alias_of_this_machine_is_accepted() {
        let local = format!("{MACHINE}-1001");
        assert!(check_local_group("yip", SID_TYPE_ALIAS, &local, MACHINE).is_ok());
    }

    #[test]
    fn domain_and_well_known_groups_are_refused() {
        let local = format!("{MACHINE}-1001");
        let e = check_local_group("yip", SID_TYPE_GROUP, &local, MACHINE).unwrap_err();
        assert!(e.contains("a domain group"), "{e}");
        let e = check_local_group("Everyone", SID_TYPE_WELL_KNOWN_GROUP, "S-1-1-0", MACHINE)
            .unwrap_err();
        assert!(e.contains("a well-known group"), "{e}");
        // SidTypeUser (1), SidTypeDomain (3), SidTypeComputer (9).
        for kind in [1, SID_TYPE_DOMAIN, 9] {
            let e = check_local_group("x", kind, &local, MACHINE).unwrap_err();
            assert!(e.contains("not a group"), "{e}");
        }
    }

    #[test]
    fn builtin_aliases_are_refused() {
        // BUILTIN\Users holds INTERACTIVE, Authenticated Users and, when
        // joined, Domain Users.
        let e = check_local_group("Users", SID_TYPE_ALIAS, "S-1-5-32-545", MACHINE).unwrap_err();
        assert!(e.contains("built-in"), "{e}");
    }

    #[test]
    fn an_alias_outside_this_machines_domain_is_refused() {
        for sid in [
            "S-1-5-21-9999-2222-3333-1001",
            "S-1-5-21-1111-2222-33334-1001",
            "S-1-5-21-1111-2222-3333",
            "S-1-5-21-1111-2222-3333-",
            "S-1-5-21-1111-2222-3333-1001-5",
            "S-1-5-21-1111-2222-3333-x",
        ] {
            let e = check_local_group("yip", SID_TYPE_ALIAS, sid, MACHINE).unwrap_err();
            assert!(e.contains("account domain"), "{sid}: {e}");
        }
    }
}
