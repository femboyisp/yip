//! DNS label validation, sanitization, and deterministic device name resolution.
//!
//! Pure (no I/O) device naming foundation for yip mesh nodes: validates and
//! normalizes RFC-style DNS labels, sanitizes arbitrary hostnames into safe
//! labels, formats deterministic fallback names from [`NodeId`], and builds a
//! permutation-invariant [`NameTable`] that gives a contested name to the most
//! trusted claim ([`NameSource`]) and suffixes the others.

use std::collections::{btree_map::Entry, BTreeMap, HashMap, HashSet};
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

use crate::ids::NodeId;

/// Maximum byte length of a single DNS label per RFC 1035.
const MAX_LABEL_LEN: usize = 63;

/// Reserved or hazardous DNS labels that must never be assigned to mesh nodes.
const RESERVED_LABELS: &[&str] = &[
    "localhost",
    "wpad",
    "isatap",
    "local",
    "internal",
    "invalid",
    "test",
    "example",
    "localdomain",
    "broadcasthost",
    "ip6-localhost",
    "ip6-loopback",
    "arpa",
    "onion",
];

/// Reason a candidate DNS label was rejected by [`validate_label`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameError {
    /// The label was empty.
    Empty,
    /// The label exceeded 63 bytes.
    TooLong,
    /// The label contained a character outside `[a-z0-9-]` (after ASCII lowercasing).
    InvalidChar,
    /// The label started or ended with `'-'`.
    LeadingOrTrailingHyphen,
    /// The label matched a reserved/hazardous DNS name or prefix (`xn--`, `_`).
    ReservedLabel,
    /// The label has the form of another node's `node-<hex>` fallback name
    /// ([`is_foreign_node_name`]).
    ForeignNodeName,
}

impl fmt::Display for NameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NameError::Empty => write!(f, "DNS label must not be empty"),
            NameError::TooLong => write!(f, "DNS label must be at most {MAX_LABEL_LEN} bytes"),
            NameError::InvalidChar => {
                write!(
                    f,
                    "DNS label may only contain ASCII letters, digits, and '-'"
                )
            }
            NameError::LeadingOrTrailingHyphen => {
                write!(f, "DNS label must not start or end with '-'")
            }
            NameError::ReservedLabel => write!(f, "DNS label is reserved or hazardous"),
            NameError::ForeignNodeName => write!(
                f,
                "names of the form node-<8 hex digits> are reserved for the node with that id"
            ),
        }
    }
}

impl std::error::Error for NameError {}

fn is_reserved_label(label: &str) -> bool {
    RESERVED_LABELS.contains(&label) || label.starts_with("xn--")
}

/// Validate and normalize a single DNS label.
///
/// Rejects empty labels, labels longer than 63 bytes, characters outside
/// ASCII `[a-zA-Z0-9-]`, leading or trailing `'-'`, and reserved/hazardous
/// labels (`localhost`, `wpad`, `isatap`, `local`, `internal`, `invalid`,
/// `test`, `example`, `localdomain`, `broadcasthost`, `ip6-localhost`,
/// `ip6-loopback`, `arpa`, `onion`, `xn--*`, `_*`). Returns the ASCII-lowercased label.
pub fn validate_label(raw: &str) -> Result<String, NameError> {
    if raw.is_empty() {
        return Err(NameError::Empty);
    }
    if raw.len() > MAX_LABEL_LEN {
        return Err(NameError::TooLong);
    }
    if raw.starts_with('_') {
        return Err(NameError::ReservedLabel);
    }

    let mut normalized = String::with_capacity(raw.len());
    for byte in raw.bytes() {
        let lower = byte.to_ascii_lowercase();
        match lower {
            b'a'..=b'z' | b'0'..=b'9' | b'-' => normalized.push(lower as char),
            _ => return Err(NameError::InvalidChar),
        }
    }

    if normalized.starts_with('-') || normalized.ends_with('-') {
        return Err(NameError::LeadingOrTrailingHyphen);
    }

    if is_reserved_label(&normalized) {
        return Err(NameError::ReservedLabel);
    }

    Ok(normalized)
}

/// Sanitize an arbitrary hostname or label candidate into a valid DNS label.
///
/// Takes the first dot-separated segment, refuses `_*` and `xn--*` prefixes,
/// folds ASCII to lowercase, collapses contiguous runs of non-`[a-z0-9]`
/// characters into a single `'-'`, trims leading/trailing `'-'`, truncates to
/// at most 63 bytes, trims any trailing `'-'` exposed by truncation, and
/// validates the result via [`validate_label`].
pub fn sanitize_label(raw: &str) -> Option<String> {
    let segment = raw.split('.').next()?;
    let lower_seg = segment.to_ascii_lowercase();
    let trimmed_start = lower_seg.trim_start();
    if trimmed_start.starts_with('_') || trimmed_start.starts_with("xn--") {
        return None;
    }

    let mut out = String::with_capacity(lower_seg.len().min(MAX_LABEL_LEN));
    let mut prev_hyphen = true;
    for ch in lower_seg.chars() {
        if ch.is_ascii_lowercase() || ch.is_ascii_digit() {
            out.push(ch);
            prev_hyphen = false;
        } else if !prev_hyphen {
            out.push('-');
            prev_hyphen = true;
        }
    }

    while out.ends_with('-') {
        out.pop();
    }

    out.truncate(MAX_LABEL_LEN);
    while out.ends_with('-') {
        out.pop();
    }

    validate_label(&out).ok()
}

/// Deterministic fallback device name derived from the first 4 bytes of `node_id`.
pub fn fallback_device_name(node_id: &NodeId) -> String {
    format!(
        "node-{:02x}{:02x}{:02x}{:02x}",
        node_id[0], node_id[1], node_id[2], node_id[3]
    )
}

/// Whether `label` has the form of a fallback name (`node-<8 hex>`, or that
/// with a collision suffix, `node-<8 hex>-<n>`) other than `node_id`'s own.
/// A node may not call itself that: it would pass for the node with that id.
pub fn is_foreign_node_name(label: &str, node_id: &NodeId) -> bool {
    let label = label.to_ascii_lowercase();
    if label == fallback_device_name(node_id) {
        return false;
    }
    let Some(rest) = label.strip_prefix("node-") else {
        return false;
    };
    let (hex, suffix) = match rest.split_once('-') {
        Some((hex, n)) => (hex, Some(n)),
        None => (rest, None),
    };
    hex.len() == 8
        && hex.bytes().all(|b| b.is_ascii_hexdigit())
        && suffix.is_none_or(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

/// [`validate_label`] for a name `node_id` gives itself: also refuses another
/// node's fallback name.
pub fn validate_own_label(raw: &str, node_id: &NodeId) -> Result<String, NameError> {
    let label = validate_label(raw)?;
    if is_foreign_node_name(&label, node_id) {
        return Err(NameError::ForeignNodeName);
    }
    Ok(label)
}

/// Where a [`NameClaim`] comes from, ordered from most to least trusted. The
/// order decides both which of one node's claims counts and which of several
/// nodes gets a contested name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum NameSource {
    /// Local user-configured alias override.
    LocalAlias,
    /// CA-pinned name from a signed membership certificate.
    CaPinned,
    /// Name from a controller-issued certificate.
    ControllerCert,
    /// Unpinned name advertised via gossip hint.
    GossipHint,
    /// Name suggested by a controller directory.
    ControllerName,
    /// Deterministic `node-<hex>` fallback.
    Fallback,
}

impl NameSource {
    /// Canonical snake_case string identifier for wire/CLI reporting.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::LocalAlias => "local_alias",
            Self::CaPinned => "ca_pinned",
            Self::ControllerCert => "controller_cert",
            Self::GossipHint => "gossip_hint",
            Self::ControllerName => "controller_name",
            Self::Fallback => "fallback",
        }
    }
}

/// Candidate name claim for a mesh node prior to deduplication and collision resolution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NameClaim {
    pub node_id: NodeId,
    pub base_name: String,
    pub is_ca_pinned: bool,
    /// When the node's certificate was first issued
    /// ([`Cert::name_seniority`](crate::Cert::name_seniority)); `u64::MAX`,
    /// the lowest rank, when unknown.
    pub first_issued_at: u64,
    pub source: NameSource,
    pub ipv6: Ipv6Addr,
    pub ipv4: Option<Ipv4Addr>,
}

/// Final resolved name entry stored in [`NameTable`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedName {
    pub name: String,
    pub node_id: NodeId,
    pub source: NameSource,
    /// Another node claimed this name too, or this node did not get the name
    /// it claimed: the name may mean another node once claims change.
    pub name_collision: bool,
    pub ipv6: Ipv6Addr,
    pub ipv4: Option<Ipv4Addr>,
}

/// Deterministic, bidirectional lookup table of resolved mesh device names.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NameTable {
    by_name: BTreeMap<String, ResolvedName>,
    by_node: BTreeMap<NodeId, String>,
    by_ipv6: BTreeMap<Ipv6Addr, String>,
    by_ipv4: BTreeMap<Ipv4Addr, String>,
}

fn dedup_key(claim: &NameClaim) -> (NameSource, bool, u64, &str, Ipv6Addr, Option<Ipv4Addr>) {
    (
        claim.source,
        !claim.is_ca_pinned,
        claim.first_issued_at,
        &claim.base_name,
        claim.ipv6,
        claim.ipv4,
    )
}

/// Turns a claim to another node's `node-<hex>` name into the claimant's own
/// fallback name, and a claim to its own into the [`NameSource::Fallback`] it
/// is (eight hex digits of a node id can be ground out, so the name is no
/// more trusted for having been asked for). The operator's own alias and a
/// CA-signed name are left alone.
fn settle_node_name(claim: &mut NameClaim) {
    if !matches!(
        claim.source,
        NameSource::GossipHint | NameSource::ControllerName
    ) {
        return;
    }
    let own = fallback_device_name(&claim.node_id);
    if claim.base_name == own || is_foreign_node_name(&claim.base_name, &claim.node_id) {
        claim.base_name = own;
        claim.source = NameSource::Fallback;
        claim.is_ca_pinned = false;
    }
}

/// Hands out names in the order it is asked.
#[derive(Default)]
struct NameAllocator {
    used: HashSet<String>,
    /// Names the operator's aliases claim as written: no suffix takes one.
    aliases: HashSet<String>,
    /// Assigned names some other node wanted.
    contested: HashSet<String>,
    /// Per base name, the suffixes not yet tried: many nodes sharing one
    /// name (`debian`) do not each count up from 2.
    suffixes: HashMap<String, std::ops::RangeFrom<usize>>,
}

impl NameAllocator {
    fn assign(&mut self, base_name: &str) -> String {
        if self.used.insert(base_name.to_owned()) {
            return base_name.to_owned();
        }
        self.contested.insert(base_name.to_owned());
        let suffixes = self.suffixes.entry(base_name.to_owned()).or_insert(2..);
        // Ends: every candidate differs, and only the names in the two sets
        // are skipped.
        for n in suffixes.by_ref() {
            let suffix = format!("-{n}");
            let max_prefix_len = MAX_LABEL_LEN.saturating_sub(suffix.len());
            let raw_prefix = &base_name[..base_name.len().min(max_prefix_len)];
            let candidate = format!("{}{suffix}", raw_prefix.trim_end_matches('-'));
            if self.aliases.contains(&candidate) || self.used.contains(&candidate) {
                self.contested.insert(candidate);
                continue;
            }
            self.used.insert(candidate.clone());
            return candidate;
        }
        unreachable!("the suffixes do not run out")
    }
}

impl NameTable {
    /// Build a deterministic [`NameTable`] from an arbitrary iterator of [`NameClaim`]s.
    ///
    /// Invalid `base_name` claims are discarded, claims are deduplicated per `node_id`
    /// using the [`NameSource`] precedence ladder (and tie-broken independently of
    /// input order), and names are handed out in `(source, first_issued_at, node_id)`
    /// order: a less trusted claim never gets a name, suffixed ones included, that a
    /// more trusted one would have. Within one source the older certificate wins. Every
    /// entry whose name another node wanted, or that did not get the name it claimed, has
    /// `name_collision` set.
    ///
    /// A self-asserted or controller-supplied name of the form `node-<8 hex>` that is
    /// not the claimant's own is replaced by the claimant's own fallback name.
    pub fn build(claims: impl IntoIterator<Item = NameClaim>) -> Self {
        let mut deduped: BTreeMap<NodeId, NameClaim> = BTreeMap::new();

        for mut claim in claims {
            let Ok(normalized_base) = validate_label(&claim.base_name) else {
                continue;
            };
            claim.base_name = normalized_base;
            settle_node_name(&mut claim);

            match deduped.entry(claim.node_id) {
                Entry::Vacant(slot) => {
                    slot.insert(claim);
                }
                Entry::Occupied(mut slot) => {
                    if dedup_key(&claim).cmp(&dedup_key(slot.get())) == std::cmp::Ordering::Less {
                        slot.insert(claim);
                    }
                }
            }
        }

        let mut sorted: Vec<NameClaim> = deduped.into_values().collect();
        sorted.sort_by_key(|c| (c.source, c.first_issued_at, c.node_id));

        let mut names = NameAllocator {
            aliases: sorted
                .iter()
                .take_while(|c| c.source == NameSource::LocalAlias)
                .map(|c| c.base_name.clone())
                .collect(),
            ..NameAllocator::default()
        };
        let mut by_name: BTreeMap<String, ResolvedName> = BTreeMap::new();
        let mut by_node: BTreeMap<NodeId, String> = BTreeMap::new();
        let mut by_ipv6: BTreeMap<Ipv6Addr, String> = BTreeMap::new();
        let mut by_ipv4: BTreeMap<Ipv4Addr, String> = BTreeMap::new();

        for claim in sorted {
            let assigned = names.assign(&claim.base_name);
            let name_collision = assigned != claim.base_name;

            let resolved = ResolvedName {
                name: assigned.clone(),
                node_id: claim.node_id,
                source: claim.source,
                name_collision,
                ipv6: claim.ipv6,
                ipv4: claim.ipv4,
            };

            by_node.insert(claim.node_id, assigned.clone());
            by_ipv6
                .entry(claim.ipv6)
                .or_insert_with(|| assigned.clone());
            if let Some(ip4) = claim.ipv4 {
                by_ipv4.entry(ip4).or_insert_with(|| assigned.clone());
            }
            by_name.insert(assigned, resolved);
        }
        for name in &names.contested {
            if let Some(entry) = by_name.get_mut(name) {
                entry.name_collision = true;
            }
        }

        Self {
            by_name,
            by_node,
            by_ipv6,
            by_ipv4,
        }
    }

    /// Look up a resolved device entry by name (ASCII case-insensitive).
    pub fn by_name(&self, name: &str) -> Option<&ResolvedName> {
        self.by_name.get(&name.to_ascii_lowercase())
    }

    /// Look up a resolved device entry by [`NodeId`].
    pub fn by_node(&self, id: &NodeId) -> Option<&ResolvedName> {
        self.by_node.get(id).and_then(|name| self.by_name.get(name))
    }

    /// Look up a resolved device name by overlay IPv6 address.
    pub fn by_ipv6(&self, ip: &Ipv6Addr) -> Option<&str> {
        self.by_ipv6.get(ip).map(String::as_str)
    }

    /// Look up a resolved device name by overlay IPv4 address.
    pub fn by_ipv4(&self, ip: &Ipv4Addr) -> Option<&str> {
        self.by_ipv4.get(ip).map(String::as_str)
    }

    /// Number of nodes in the table.
    pub fn len(&self) -> usize {
        self.by_node.len()
    }

    /// Whether the table has no nodes.
    pub fn is_empty(&self) -> bool {
        self.by_node.is_empty()
    }

    /// Return the number of resolved entries that experienced a base-name collision.
    pub fn collision_count(&self) -> usize {
        self.by_name
            .values()
            .filter(|entry| entry.name_collision)
            .count()
    }

    /// Iterate over all resolved entries in deterministic name order.
    pub fn entries(&self) -> impl Iterator<Item = &ResolvedName> {
        self.by_name.values()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(tag: u8) -> NodeId {
        [tag; 16]
    }

    fn v6(tag: u8) -> Ipv6Addr {
        Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, u16::from(tag))
    }

    fn v4(tag: u8) -> Ipv4Addr {
        Ipv4Addr::new(100, 64, 0, tag)
    }

    fn make_claim(
        tag: u8,
        base_name: &str,
        is_ca_pinned: bool,
        first_issued_at: u64,
        source: NameSource,
    ) -> NameClaim {
        NameClaim {
            node_id: node(tag),
            base_name: base_name.to_string(),
            is_ca_pinned,
            first_issued_at,
            source,
            ipv6: v6(tag),
            ipv4: Some(v4(tag)),
        }
    }

    #[test]
    fn validate_label_boundaries_and_normalization() {
        assert_eq!(validate_label(""), Err(NameError::Empty));
        assert_eq!(validate_label("a"), Ok("a".to_string()));
        assert_eq!(validate_label("9"), Ok("9".to_string()));

        let max_ok = "a".repeat(63);
        assert_eq!(validate_label(&max_ok), Ok(max_ok));

        let too_long = "a".repeat(64);
        assert_eq!(validate_label(&too_long), Err(NameError::TooLong));

        assert_eq!(validate_label("Web-01-Prod"), Ok("web-01-prod".to_string()));
        assert_eq!(validate_label("ABC123"), Ok("abc123".to_string()));
    }

    #[test]
    fn validate_label_rejects_hyphens_and_invalid_chars() {
        assert_eq!(
            validate_label("-leading"),
            Err(NameError::LeadingOrTrailingHyphen)
        );
        assert_eq!(
            validate_label("trailing-"),
            Err(NameError::LeadingOrTrailingHyphen)
        );
        assert_eq!(validate_label("-"), Err(NameError::LeadingOrTrailingHyphen));

        assert_eq!(validate_label("bad_mid"), Err(NameError::InvalidChar));
        assert_eq!(validate_label("a.b"), Err(NameError::InvalidChar));
        assert_eq!(validate_label("a b"), Err(NameError::InvalidChar));
        assert_eq!(validate_label("café"), Err(NameError::InvalidChar));
    }

    #[test]
    fn validate_label_rejects_all_reserved_labels() {
        for reserved in [
            "localhost",
            "LOCALHOST",
            "wpad",
            "WPAD",
            "isatap",
            "local",
            "internal",
            "invalid",
            "test",
            "example",
            "localdomain",
            "broadcasthost",
            "ip6-localhost",
            "ip6-loopback",
            "arpa",
            "onion",
            "xn--abc",
            "XN--BCHER-KVA",
            "_ssh",
            "_http",
            "_",
        ] {
            assert_eq!(
                validate_label(reserved),
                Err(NameError::ReservedLabel),
                "expected ReservedLabel for {reserved:?}"
            );
        }
        assert_eq!(
            validate_label("xn--"),
            Err(NameError::LeadingOrTrailingHyphen)
        );
    }

    #[test]
    fn name_error_display_messages_are_non_empty() {
        for err in [
            NameError::Empty,
            NameError::TooLong,
            NameError::InvalidChar,
            NameError::LeadingOrTrailingHyphen,
            NameError::ReservedLabel,
            NameError::ForeignNodeName,
        ] {
            assert!(!err.to_string().is_empty());
        }
    }

    #[test]
    fn sanitize_label_cases() {
        assert_eq!(
            sanitize_label("web01.prod.example.com"),
            Some("web01".to_string())
        );
        assert_eq!(
            sanitize_label("My_Laptop!! "),
            Some("my-laptop".to_string())
        );
        assert_eq!(sanitize_label("---"), None);
        assert_eq!(sanitize_label(""), None);
        assert_eq!(sanitize_label(".hidden"), None);
        assert_eq!(sanitize_label("wpad.corp"), None);
        assert_eq!(sanitize_label("localhost.localdomain"), None);
        assert_eq!(sanitize_label("xn--abc.example"), None);
        assert_eq!(sanitize_label("_ssh.local"), None);

        // 70-char label where byte 63 falls on a '-' after truncation.
        let long_raw = format!("{}-bbbbbbb", "a".repeat(62));
        assert_eq!(long_raw.len(), 70);
        assert_eq!(sanitize_label(&long_raw), Some("a".repeat(62)));

        // 70-char alphanumeric label truncates cleanly to 63 bytes.
        let long_alnum = "b".repeat(70);
        assert_eq!(sanitize_label(&long_alnum), Some("b".repeat(63)));
    }

    #[test]
    fn fallback_device_name_format() {
        let mut id = [0u8; 16];
        id[0] = 0xde;
        id[1] = 0xad;
        id[2] = 0xbe;
        id[3] = 0xef;
        id[4] = 0xff;
        assert_eq!(fallback_device_name(&id), "node-deadbeef");

        let zero = [0u8; 16];
        assert_eq!(fallback_device_name(&zero), "node-00000000");
    }

    #[test]
    fn name_table_ca_pinned_beats_gossip_regardless_of_timestamp() {
        let gossip_older = make_claim(1, "gateway", false, 10, NameSource::GossipHint);
        let ca_newer = make_claim(2, "gateway", true, 9999, NameSource::CaPinned);

        let table = NameTable::build([gossip_older, ca_newer]);
        assert_eq!(table.collision_count(), 2);

        let n2 = table.by_node(&node(2)).expect("node 2 present");
        assert_eq!(n2.name, "gateway");
        assert!(n2.name_collision);

        let n1 = table.by_node(&node(1)).expect("node 1 present");
        assert_eq!(n1.name, "gateway-2");
        assert!(n1.name_collision);
    }

    #[test]
    fn name_table_older_first_issued_at_wins_and_tie_breaks_by_node_id() {
        // Older first_issued_at wins when is_ca_pinned is equal.
        let newer = make_claim(1, "db", true, 200, NameSource::CaPinned);
        let older = make_claim(2, "db", true, 100, NameSource::CaPinned);
        let table = NameTable::build([newer, older]);
        assert_eq!(table.by_node(&node(2)).unwrap().name, "db");
        assert_eq!(table.by_node(&node(1)).unwrap().name, "db-2");

        // Exact tie on (!is_ca_pinned, first_issued_at) broken by node_id ASC.
        let high_id = make_claim(20, "cache", false, 500, NameSource::GossipHint);
        let low_id = make_claim(10, "cache", false, 500, NameSource::GossipHint);
        let tie_table = NameTable::build([high_id, low_id]);
        assert_eq!(tie_table.by_node(&node(10)).unwrap().name, "cache");
        assert_eq!(tie_table.by_node(&node(20)).unwrap().name, "cache-2");
    }

    #[test]
    fn name_table_three_way_collision_and_preexisting_suffix_avoidance() {
        let c1 = make_claim(1, "laptop", true, 10, NameSource::CaPinned);
        let c2 = make_claim(2, "laptop", true, 20, NameSource::CaPinned);
        let c3 = make_claim(3, "laptop", true, 30, NameSource::CaPinned);

        let table3 = NameTable::build([c3.clone(), c1.clone(), c2.clone()]);
        assert_eq!(table3.by_node(&node(1)).unwrap().name, "laptop");
        assert_eq!(table3.by_node(&node(2)).unwrap().name, "laptop-2");
        assert_eq!(table3.by_node(&node(3)).unwrap().name, "laptop-3");
        assert_eq!(table3.collision_count(), 3);

        // Pre-existing `laptop-2` (earlier timestamp) forces second `laptop` to `laptop-3`.
        let pre_existing = make_claim(4, "laptop-2", true, 5, NameSource::CaPinned);
        let table_avoid = NameTable::build([c2, pre_existing, c1]);
        assert_eq!(table_avoid.by_node(&node(4)).unwrap().name, "laptop-2");
        assert!(
            table_avoid.by_node(&node(4)).unwrap().name_collision,
            "node 2 would be laptop-2 without node 4: the name is contested"
        );
        assert_eq!(table_avoid.by_node(&node(1)).unwrap().name, "laptop");
        assert!(table_avoid.by_node(&node(1)).unwrap().name_collision);
        assert_eq!(table_avoid.by_node(&node(2)).unwrap().name, "laptop-3");
        assert!(table_avoid.by_node(&node(2)).unwrap().name_collision);
        assert_eq!(table_avoid.collision_count(), 3);
    }

    #[test]
    fn name_table_63_char_collision_truncation() {
        let base63 = "a".repeat(63);
        let c1 = make_claim(1, &base63, true, 10, NameSource::CaPinned);
        let c2 = make_claim(2, &base63, true, 20, NameSource::CaPinned);

        let table = NameTable::build([c1, c2]);
        assert_eq!(table.by_node(&node(1)).unwrap().name, base63);

        let expected_second = format!("{}-2", "a".repeat(61));
        assert_eq!(expected_second.len(), 63);
        assert_eq!(table.by_node(&node(2)).unwrap().name, expected_second);

        // Also ensure trailing '-' exposed by truncation to 61 bytes is trimmed.
        let hyphen_boundary = format!("{}-b", "a".repeat(60));
        assert_eq!(hyphen_boundary.len(), 62);
        let h1 = make_claim(3, &hyphen_boundary, true, 10, NameSource::CaPinned);
        let h2 = make_claim(4, &hyphen_boundary, true, 20, NameSource::CaPinned);
        let h_table = NameTable::build([h1, h2]);
        assert_eq!(
            h_table.by_node(&node(4)).unwrap().name,
            format!("{}-2", "a".repeat(60))
        );
    }

    #[test]
    fn name_table_per_node_dedup_precedence_ladder_and_permutation_invariance() {
        // Construct claims for the same node across every NameSource variant, in reverse
        // precedence order, and verify LocalAlias always wins regardless of input order.
        let node_a_claims = vec![
            make_claim(1, "fallback-name", false, 1, NameSource::Fallback),
            make_claim(1, "ctrl-name", false, 2, NameSource::ControllerName),
            make_claim(1, "gossip-name", false, 3, NameSource::GossipHint),
            make_claim(1, "ctrl-cert", true, 4, NameSource::ControllerCert),
            make_claim(1, "ca-pinned", true, 5, NameSource::CaPinned),
            make_claim(1, "local-alias", false, 999, NameSource::LocalAlias),
        ];

        let mut reversed_claims = node_a_claims.clone();
        reversed_claims.reverse();

        let t1 = NameTable::build(node_a_claims);
        let t2 = NameTable::build(reversed_claims);
        assert_eq!(t1, t2);
        assert_eq!(t1.entries().count(), 1);
        let entry = t1.by_node(&node(1)).unwrap();
        assert_eq!(entry.name, "local-alias");
        assert_eq!(entry.source, NameSource::LocalAlias);
        assert!(!entry.name_collision);

        // Verify adjacent steps on the precedence ladder too.
        let ladder = [
            NameSource::LocalAlias,
            NameSource::CaPinned,
            NameSource::ControllerCert,
            NameSource::GossipHint,
            NameSource::ControllerName,
            NameSource::Fallback,
        ];
        for pair in ladder.windows(2) {
            let higher = make_claim(7, "winner", false, 900, pair[0]);
            let lower = make_claim(7, "loser", true, 1, pair[1]);
            let fwd = NameTable::build([higher.clone(), lower.clone()]);
            let rev = NameTable::build([lower, higher]);
            assert_eq!(fwd, rev);
            assert_eq!(fwd.by_node(&node(7)).unwrap().name, "winner");
            assert_eq!(fwd.by_node(&node(7)).unwrap().source, pair[0]);
        }
    }

    #[test]
    fn name_table_permutation_invariance_multi_node_and_invalid_filtering() {
        let claims = vec![
            make_claim(1, "Alpha", true, 10, NameSource::CaPinned),
            make_claim(2, "alpha", false, 5, NameSource::GossipHint),
            make_claim(3, "beta", true, 15, NameSource::CaPinned),
            make_claim(4, "localhost", true, 1, NameSource::CaPinned), // filtered out
            make_claim(5, "bad_name", true, 1, NameSource::CaPinned),  // filtered out
            NameClaim {
                node_id: node(6),
                base_name: "gamma".to_string(),
                is_ca_pinned: false,
                first_issued_at: 30,
                source: NameSource::ControllerName,
                ipv6: v6(6),
                ipv4: None,
            },
        ];
        let mut reversed = claims.clone();
        reversed.reverse();

        let t_fwd = NameTable::build(claims);
        let t_rev = NameTable::build(reversed);

        assert_eq!(t_fwd, t_rev);
        assert_eq!(
            t_fwd.entries().collect::<Vec<_>>(),
            t_rev.entries().collect::<Vec<_>>()
        );
        assert_eq!(t_fwd.entries().count(), 4);
        assert_eq!(t_fwd.collision_count(), 2);
        assert!(t_fwd.by_node(&node(4)).is_none());
        assert!(t_fwd.by_node(&node(5)).is_none());
    }

    #[test]
    fn name_table_lookups_case_insensitive_and_ip_maps() {
        let c1 = make_claim(1, "MyHost", true, 10, NameSource::CaPinned);
        let c2 = NameClaim {
            node_id: node(2),
            base_name: "ipv6only".to_string(),
            is_ca_pinned: false,
            first_issued_at: 20,
            source: NameSource::GossipHint,
            ipv6: v6(2),
            ipv4: None,
        };

        let table = NameTable::build([c1, c2]);

        let by_lower = table.by_name("myhost").unwrap();
        let by_upper = table.by_name("MYHOST").unwrap();
        let by_mixed = table.by_name("MyHoSt").unwrap();
        assert_eq!(by_lower, by_upper);
        assert_eq!(by_lower, by_mixed);
        assert_eq!(by_lower.name, "myhost");
        assert_eq!(table.by_name("missing"), None);

        assert_eq!(table.by_ipv6(&v6(1)), Some("myhost"));
        assert_eq!(table.by_ipv4(&v4(1)), Some("myhost"));
        assert_eq!(table.by_ipv6(&v6(2)), Some("ipv6only"));
        assert_eq!(table.by_ipv4(&v4(2)), None);
        assert_eq!(table.by_ipv6(&v6(99)), None);
        assert_eq!(table.by_ipv4(&v4(99)), None);
    }

    #[test]
    fn name_source_as_str_values() {
        assert_eq!(NameSource::LocalAlias.as_str(), "local_alias");
        assert_eq!(NameSource::CaPinned.as_str(), "ca_pinned");
        assert_eq!(NameSource::ControllerCert.as_str(), "controller_cert");
        assert_eq!(NameSource::GossipHint.as_str(), "gossip_hint");
        assert_eq!(NameSource::ControllerName.as_str(), "controller_name");
        assert_eq!(NameSource::Fallback.as_str(), "fallback");
    }

    #[test]
    fn sanitize_label_rejects_leading_whitespace_before_underscore_or_punycode() {
        assert_eq!(sanitize_label(" _ssh"), None);
        assert_eq!(sanitize_label(" xn--abc"), None);
        let exact63 = "a".repeat(63);
        assert_eq!(sanitize_label(&exact63).as_deref(), Some(exact63.as_str()));
        let over64 = format!("{}z", "a".repeat(63));
        assert_eq!(sanitize_label(&over64).as_deref(), Some(exact63.as_str()));
    }

    #[test]
    fn name_table_dedup_key_secondary_tie_breakers() {
        // Equal NameSource: is_ca_pinned wins over !is_ca_pinned.
        let pinned = make_claim(1, "zeta", true, 500, NameSource::GossipHint);
        let unpinned = make_claim(1, "alpha", false, 1, NameSource::GossipHint);
        let t_fwd = NameTable::build([pinned.clone(), unpinned.clone()]);
        let t_rev = NameTable::build([unpinned, pinned]);
        assert_eq!(t_fwd, t_rev);
        assert_eq!(t_fwd.by_node(&node(1)).unwrap().name, "zeta");

        // Equal NameSource + is_ca_pinned: earlier first_issued_at wins.
        let older = make_claim(2, "zeta", false, 10, NameSource::GossipHint);
        let newer = make_claim(2, "alpha", false, 20, NameSource::GossipHint);
        let t_fwd = NameTable::build([older.clone(), newer.clone()]);
        let t_rev = NameTable::build([newer, older]);
        assert_eq!(t_fwd, t_rev);
        assert_eq!(t_fwd.by_node(&node(2)).unwrap().name, "zeta");

        // Equal NameSource + is_ca_pinned + first_issued_at: lexicographically smaller base_name wins.
        let lex_first = make_claim(3, "alpha", false, 10, NameSource::GossipHint);
        let lex_second = make_claim(3, "beta", false, 10, NameSource::GossipHint);
        let t_fwd = NameTable::build([lex_first.clone(), lex_second.clone()]);
        let t_rev = NameTable::build([lex_second, lex_first]);
        assert_eq!(t_fwd, t_rev);
        assert_eq!(t_fwd.by_node(&node(3)).unwrap().name, "alpha");

        // Equal up through base_name: smaller ipv6 wins, then smaller ipv4.
        let low_v6 = NameClaim {
            node_id: node(4),
            base_name: "same".to_string(),
            is_ca_pinned: false,
            first_issued_at: 10,
            source: NameSource::GossipHint,
            ipv6: v6(1),
            ipv4: Some(v4(20)),
        };
        let high_v6 = NameClaim {
            ipv6: v6(2),
            ipv4: Some(v4(1)),
            ..low_v6.clone()
        };
        let t_fwd = NameTable::build([low_v6.clone(), high_v6.clone()]);
        let t_rev = NameTable::build([high_v6, low_v6.clone()]);
        assert_eq!(t_fwd, t_rev);
        assert_eq!(t_fwd.by_node(&node(4)).unwrap().ipv6, v6(1));

        let low_v4 = NameClaim {
            ipv4: Some(v4(5)),
            ..low_v6.clone()
        };
        let t_fwd = NameTable::build([low_v6.clone(), low_v4.clone()]);
        let t_rev = NameTable::build([low_v4, low_v6]);
        assert_eq!(t_fwd, t_rev);
        assert_eq!(t_fwd.by_node(&node(4)).unwrap().ipv4, Some(v4(5)));
    }

    #[test]
    fn name_table_flags_suffix_induced_rename_as_collision() {
        // Nodes 1 and 2 claim "alpha" -> assigned "alpha" and "alpha-2".
        // Node 3 uniquely claims "alpha-2" (base_counts["alpha-2"] == 1),
        // but must be suffixed to "alpha-2-2" and flagged as name_collision.
        let c1 = make_claim(1, "alpha", true, 10, NameSource::CaPinned);
        let c2 = make_claim(2, "alpha", true, 20, NameSource::CaPinned);
        let c3 = make_claim(3, "alpha-2", false, 30, NameSource::GossipHint);

        let table = NameTable::build([c1, c2, c3]);
        assert_eq!(table.by_node(&node(1)).unwrap().name, "alpha");
        assert!(table.by_node(&node(1)).unwrap().name_collision);
        assert_eq!(table.by_node(&node(2)).unwrap().name, "alpha-2");
        assert!(table.by_node(&node(2)).unwrap().name_collision);
        let e3 = table.by_node(&node(3)).unwrap();
        assert_eq!(e3.name, "alpha-2-2");
        assert!(e3.name_collision);
    }

    fn named(table: &NameTable, tag: u8) -> (&str, bool) {
        let e = table.by_node(&node(tag)).unwrap();
        (&e.name, e.name_collision)
    }

    /// Every order of `claims` gives the same table; returns it.
    fn build_any_order(claims: &[NameClaim]) -> NameTable {
        fn permute(rest: &mut Vec<NameClaim>, k: usize, out: &mut Vec<NameTable>) {
            if k == rest.len() {
                out.push(NameTable::build(rest.clone()));
                return;
            }
            for i in k..rest.len() {
                rest.swap(k, i);
                permute(rest, k + 1, out);
                rest.swap(k, i);
            }
        }
        let mut tables = Vec::new();
        permute(&mut claims.to_vec(), 0, &mut tables);
        let first = tables.remove(0);
        assert!(tables.iter().all(|t| *t == first), "input order matters");
        first
    }

    #[test]
    fn a_gossip_hint_never_takes_a_local_aliass_name() {
        // The alias knows no issue time; the gossip claimant's is the oldest.
        let alias = make_claim(9, "web", false, u64::MAX, NameSource::LocalAlias);
        let squatter = make_claim(1, "web", false, 0, NameSource::GossipHint);
        let table = build_any_order(&[alias, squatter]);
        assert_eq!(named(&table, 9), ("web", true));
        assert_eq!(named(&table, 1), ("web-2", true));
    }

    #[test]
    fn a_contested_name_goes_to_the_most_trusted_source() {
        let ladder = [
            NameSource::LocalAlias,
            NameSource::CaPinned,
            NameSource::ControllerCert,
            NameSource::GossipHint,
            NameSource::ControllerName,
        ];
        for pair in ladder.windows(2) {
            // The less trusted claim has the older certificate, the lower
            // node id, and says it is pinned.
            let high = make_claim(9, "web", false, u64::MAX, pair[0]);
            let low = make_claim(1, "web", true, 0, pair[1]);
            let table = build_any_order(&[high, low]);
            assert_eq!(named(&table, 9).0, "web", "{pair:?}");
            assert_eq!(named(&table, 1).0, "web-2", "{pair:?}");
        }
    }

    #[test]
    fn a_gossip_hint_cannot_take_a_trusted_nodes_suffixed_name() {
        // Two aliases sanitized to one label: the second is web-2.
        let claims = [
            make_claim(8, "web", false, u64::MAX, NameSource::LocalAlias),
            make_claim(9, "web", false, u64::MAX, NameSource::LocalAlias),
            make_claim(1, "web-2", false, 0, NameSource::GossipHint),
        ];
        let table = build_any_order(&claims);
        assert_eq!(named(&table, 8), ("web", true));
        assert_eq!(named(&table, 9), ("web-2", true));
        assert_eq!(named(&table, 1), ("web-2-2", true));
    }

    #[test]
    fn a_suffixed_name_never_displaces_an_alias() {
        // Node 2 would be web-2, but the operator calls node 9 that.
        let claims = [
            make_claim(1, "web", false, u64::MAX, NameSource::LocalAlias),
            make_claim(2, "web", false, u64::MAX, NameSource::LocalAlias),
            make_claim(9, "web-2", false, u64::MAX, NameSource::LocalAlias),
        ];
        let table = build_any_order(&claims);
        assert_eq!(named(&table, 1), ("web", true));
        assert_eq!(named(&table, 2), ("web-3", true));
        assert_eq!(named(&table, 9), ("web-2", true));
    }

    #[test]
    fn a_hint_that_moves_a_suffixed_name_is_flagged() {
        let old = make_claim(5, "web", false, 10, NameSource::GossipHint);
        let new = make_claim(6, "web", false, 30, NameSource::GossipHint);
        let before = build_any_order(&[old.clone(), new.clone()]);
        assert_eq!(named(&before, 6), ("web-2", true));
        // An older member takes web-2, which meant node 6 until now: both
        // entries say so.
        let hint = make_claim(7, "web-2", false, 20, NameSource::GossipHint);
        let after = build_any_order(&[old, new, hint]);
        assert_eq!(named(&after, 7), ("web-2", true));
        assert_eq!(named(&after, 6), ("web-3", true));
    }

    #[test]
    fn another_nodes_fallback_name_is_refused() {
        let victim = fallback_device_name(&node(0xaa));
        assert_eq!(victim, "node-aaaaaaaa");
        for source in [NameSource::GossipHint, NameSource::ControllerName] {
            for forged in ["node-aaaaaaaa", "NODE-AAAAAAAA", "node-aaaaaaaa-2"] {
                let claims = [
                    make_claim(1, forged, false, 0, source),
                    make_claim(0xaa, &victim, false, u64::MAX, NameSource::Fallback),
                ];
                let table = build_any_order(&claims);
                assert_eq!(named(&table, 0xaa), ("node-aaaaaaaa", false));
                assert_eq!(named(&table, 1), ("node-01010101", false), "{forged}");
                let e = table.by_node(&node(1)).unwrap();
                assert_eq!(e.source, NameSource::Fallback);
            }
        }
        // The operator may call a peer anything.
        let alias = make_claim(1, "node-aaaaaaaa", false, 0, NameSource::LocalAlias);
        assert_eq!(named(&NameTable::build([alias]), 1).0, "node-aaaaaaaa");
    }

    #[test]
    fn asking_for_ones_own_fallback_name_gives_no_precedence() {
        // Node ids sharing their first four bytes can be ground out.
        let mut twin = node(0xaa);
        twin[15] = 0;
        let hint = NameClaim {
            node_id: twin,
            ..make_claim(1, "node-aaaaaaaa", false, 50, NameSource::GossipHint)
        };
        let victim = make_claim(0xaa, "node-aaaaaaaa", false, 10, NameSource::Fallback);
        let table = build_any_order(&[hint, victim]);
        assert_eq!(named(&table, 0xaa), ("node-aaaaaaaa", true));
        let e = table.by_node(&twin).unwrap();
        assert_eq!(
            (e.name.as_str(), e.source),
            ("node-aaaaaaaa-2", NameSource::Fallback)
        );
    }

    #[test]
    fn is_foreign_node_name_matches_only_the_fallback_form() {
        let me = node(0xaa);
        for foreign in [
            "node-12345678",
            "node-12345678-2",
            "Node-ABCDEF01",
            "node-aaaaaaaa-2",
        ] {
            assert!(is_foreign_node_name(foreign, &me), "{foreign}");
            assert_eq!(
                validate_own_label(foreign, &me),
                Err(NameError::ForeignNodeName)
            );
        }
        for fine in [
            "node-aaaaaaaa",
            "node-1234567",
            "node-123456789",
            "node-1234567g",
            "node-12345678-x",
            "node-12345678-2-3",
            "node-1",
            "web",
        ] {
            assert!(!is_foreign_node_name(fine, &me), "{fine}");
            assert_eq!(validate_own_label(fine, &me).as_deref(), Ok(fine));
        }
        assert_eq!(
            validate_own_label("wpad", &me),
            Err(NameError::ReservedLabel)
        );
    }

    /// The suffix search gets past every name in use or reserved: names
    /// other nodes hold as written, and aliases that two nodes share.
    #[test]
    fn a_suffix_is_found_past_names_held_and_reserved() {
        let hint = |tag, name, at| make_claim(tag, name, false, at, NameSource::GossipHint);
        let table = build_any_order(&[
            hint(1, "web", 1),
            hint(2, "web-2", 2),
            hint(3, "web-3", 3),
            hint(4, "web-4", 4),
            hint(5, "web", 5),
            hint(6, "web", 6),
        ]);
        assert_eq!(named(&table, 5), ("web-5", true));
        assert_eq!(named(&table, 6), ("web-6", true));

        let alias = |tag, name| make_claim(tag, name, false, u64::MAX, NameSource::LocalAlias);
        let table = build_any_order(&[
            alias(1, "web"),
            alias(2, "web-2"),
            alias(3, "web-3"),
            alias(4, "web-4"),
            hint(5, "web", 5),
        ]);
        assert_eq!(named(&table, 5), ("web-5", true));

        // The second "web" is handed out before "web-2" to "web-4" are.
        let table = build_any_order(&[
            alias(1, "web"),
            alias(2, "web"),
            alias(3, "web-2"),
            alias(4, "web-3"),
            alias(5, "web-4"),
        ]);
        assert_eq!(named(&table, 2), ("web-5", true));
        assert_eq!(named(&table, 5), ("web-4", true));
    }

    #[test]
    fn a_table_built_from_no_claims_is_empty() {
        let table = NameTable::build(std::iter::empty());
        assert_eq!(table.len(), 0);
        assert!(table.is_empty());
    }

    #[test]
    fn many_nodes_sharing_a_name_get_consecutive_suffixes() {
        let claims = (0..5_000u32).map(|i| {
            let mut id = [0u8; 16];
            id[..4].copy_from_slice(&i.to_be_bytes());
            NameClaim {
                node_id: id,
                ipv6: Ipv6Addr::from(u128::from(i)),
                ipv4: None,
                ..make_claim(1, "debian", false, 7, NameSource::GossipHint)
            }
        });
        let table = NameTable::build(claims);
        assert_eq!(table.len(), 5_000);
        assert!(!table.is_empty());
        let last = 4_999u32.to_be_bytes();
        let e = table.by_name("debian-5000").unwrap();
        assert_eq!(e.node_id[..4], last);
        assert_eq!(table.collision_count(), 5_000);
    }
}
