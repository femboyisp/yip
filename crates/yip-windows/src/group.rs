//! Which group `access.group` names on Windows: a group of this machine
//! only, never a domain's.
//!
//! On a domain-joined machine an unqualified name passed to
//! `LookupAccountNameW` can resolve to a domain group, which would let
//! every member of it onto the control pipe. So the name is qualified with
//! this computer's name before the lookup ([`qualified_name`]), and the
//! answer is accepted only if it is a local group (an alias, `SidTypeAlias`)
//! in this computer's account domain or `BUILTIN` ([`check_local_group`]).
//!
//! Plain logic, built and tested everywhere; [`crate::pipe`] feeds it what
//! Windows says.

/// `SidTypeGroup`: a domain (global) group.
pub const SID_TYPE_GROUP: i32 = 2;
/// `SidTypeAlias`: a local group, the only kind accepted.
pub const SID_TYPE_ALIAS: i32 = 4;
/// `SidTypeWellKnownGroup`: `Everyone`, `INTERACTIVE` and the like.
pub const SID_TYPE_WELL_KNOWN_GROUP: i32 = 5;
/// The domain of the built-in local groups (`BUILTIN\Users`, ...).
pub const BUILTIN_DOMAIN: &str = "BUILTIN";

fn same_name(a: &str, b: &str) -> bool {
    a.to_lowercase() == b.to_lowercase()
}

fn local_domain(domain: &str, computer: &str) -> bool {
    same_name(domain, computer) || same_name(domain, BUILTIN_DOMAIN)
}

/// The name to look up for `name` on the computer called `computer`:
/// `computer\name` for a bare name; a `DOMAIN\name` only if `DOMAIN` is
/// this computer (or `.`) or `BUILTIN`. Any other domain, a `name@domain`
/// form, or an empty part is refused.
///
/// # Errors
/// A message naming the problem, for the log.
pub fn qualified_name(name: &str, computer: &str) -> Result<String, String> {
    if name.contains('@') {
        return Err(format!(
            "control group `{name}` names a domain account: only a local group of this machine is allowed"
        ));
    }
    let (domain, group) = match name.split_once('\\') {
        Some((".", group)) => (computer, group),
        Some((domain, group)) if local_domain(domain, computer) => (domain, group),
        Some((domain, _)) => {
            return Err(format!(
                "control group `{name}` is in domain `{domain}`: only a local group of this machine is allowed"
            ))
        }
        None => (computer, name),
    };
    if domain.is_empty() || group.is_empty() || group.contains('\\') {
        return Err(format!("control group `{name}` is not a group name"));
    }
    Ok(format!("{domain}\\{group}"))
}

/// Checks what `LookupAccountNameW` answered for the control group `name`:
/// its kind must be a local group (`SidTypeAlias`) and its domain this
/// computer or `BUILTIN`.
///
/// # Errors
/// A message naming the problem, for the log.
pub fn check_local_group(
    name: &str,
    kind: i32,
    domain: &str,
    computer: &str,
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
    if !local_domain(domain, computer) {
        return Err(format!(
            "control group `{name}` resolved in domain `{domain}`, not on this machine `{computer}`"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const PC: &str = "YIPHOST";

    #[test]
    fn a_bare_name_is_qualified_with_this_computer() {
        assert_eq!(qualified_name("yip", PC).unwrap(), r"YIPHOST\yip");
    }

    #[test]
    fn this_computer_dot_and_builtin_prefixes_are_kept() {
        assert_eq!(qualified_name(r"yiphost\yip", PC).unwrap(), r"yiphost\yip");
        assert_eq!(qualified_name(r".\yip", PC).unwrap(), r"YIPHOST\yip");
        assert_eq!(
            qualified_name(r"builtin\Users", PC).unwrap(),
            r"builtin\Users"
        );
    }

    #[test]
    fn other_domains_and_bad_names_are_refused() {
        for bad in [
            r"CORP\yip",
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
    }

    #[test]
    fn only_a_local_alias_is_accepted() {
        assert!(check_local_group("yip", SID_TYPE_ALIAS, PC, PC).is_ok());
        assert!(check_local_group("yip", SID_TYPE_ALIAS, "yiphost", PC).is_ok());
        assert!(check_local_group("Users", SID_TYPE_ALIAS, "BUILTIN", PC).is_ok());
    }

    #[test]
    fn domain_and_well_known_groups_are_refused() {
        let e = check_local_group("yip", SID_TYPE_GROUP, PC, PC).unwrap_err();
        assert!(e.contains("a domain group"), "{e}");
        let e = check_local_group("Everyone", SID_TYPE_WELL_KNOWN_GROUP, "", PC).unwrap_err();
        assert!(e.contains("a well-known group"), "{e}");
        // SidTypeUser (1), SidTypeDomain (3), SidTypeComputer (9).
        for kind in [1, 3, 9] {
            let e = check_local_group("x", kind, PC, PC).unwrap_err();
            assert!(e.contains("not a group"), "{e}");
        }
    }

    #[test]
    fn an_alias_in_another_domain_is_refused() {
        let e = check_local_group("yip", SID_TYPE_ALIAS, "CORP", PC).unwrap_err();
        assert!(e.contains("domain `CORP`"), "{e}");
    }
}
