//! `--roots-dir`: one relay serving many networks (#382).
//!
//! The directory holds one file per network, named `<network-id-hex32>.roots`
//! and containing the same hex-encoded signed `RootSet` that `--roots` takes.
//! The relay rescans it periodically and applies only the difference:
//!
//! - a new or changed valid file adds or replaces that network's CA keys;
//! - a file that no longer parses KEEPS the network's previous keys (a
//!   half-written or corrupt file must never evict a live network);
//! - only deleting the file removes the network (and evicts its members).
//!
//! Writers must create the file under a temporary name and `rename(2)` it into
//! place. Dotfiles and any name that is not exactly `<hex32>.roots` are
//! ignored, so `.foo.roots.tmp`, `foo.roots~` and editor swap files are safe.
use std::collections::HashMap;
use std::path::Path;

/// File suffix the scanner accepts.
pub const ROOTS_SUFFIX: &str = ".roots";

/// One candidate file: its network ID (from the file name) and either the
/// parsed CA keys or why parsing failed.
pub type Scanned = Vec<([u8; 16], Result<Vec<[u8; 32]>, String>)>;

/// Trusted CA public keys per network ID.
pub type NetworkRoots = HashMap<[u8; 16], Vec<[u8; 32]>>;

/// The network ID encoded in `file_name`, if it is exactly `<hex32>.roots`.
pub fn network_id_from_file_name(file_name: &str) -> Option<[u8; 16]> {
    if file_name.starts_with('.') {
        return None;
    }
    let stem = file_name.strip_suffix(ROOTS_SUFFIX)?;
    if stem.len() != 32 || !stem.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, chunk) in stem.as_bytes().chunks(2).enumerate() {
        let s = std::str::from_utf8(chunk).ok()?;
        out[i] = u8::from_str_radix(s, 16).ok()?;
    }
    Some(out)
}

/// Read every `<hex32>.roots` file in `dir`. `parse(contents, network_hex)`
/// turns one file into its CA keys (in production: `roots_cfg_from`, which
/// also verifies the root set's signature). Unreadable files are reported as
/// parse errors so they too keep their previous keys.
pub fn scan_dir(
    dir: &Path,
    parse: impl Fn(&str, &str) -> Result<Vec<[u8; 32]>, String>,
) -> std::io::Result<Scanned> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        let Some(network_id) = network_id_from_file_name(name) else {
            continue;
        };
        if !entry.file_type().map(|t| t.is_file()).unwrap_or(false) {
            continue;
        }
        let stem = &name[..name.len() - ROOTS_SUFFIX.len()];
        let parsed = std::fs::read_to_string(entry.path())
            .map_err(|e| format!("{name}: {e}"))
            .and_then(|contents| parse(&contents, stem).map_err(|e| format!("{name}: {e}")));
        out.push((network_id, parsed));
    }
    out.sort_by_key(|a| a.0);
    Ok(out)
}

/// What to change on the server after a rescan.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct RootsDiff {
    /// Networks to add, or whose CA keys changed.
    pub upsert: Vec<([u8; 16], Vec<[u8; 32]>)>,
    /// Networks whose file was deleted.
    pub remove: Vec<[u8; 16]>,
    /// Files that failed to parse; their networks keep their current keys.
    pub errors: Vec<String>,
}

/// Compare the server's `current` networks with a fresh `scanned` directory.
pub fn diff(current: &HashMap<[u8; 16], Vec<[u8; 32]>>, scanned: Scanned) -> RootsDiff {
    let mut d = RootsDiff::default();
    let mut present = std::collections::HashSet::new();
    for (network_id, parsed) in scanned {
        present.insert(network_id);
        match parsed {
            Ok(keys) => {
                if current.get(&network_id) != Some(&keys) {
                    d.upsert.push((network_id, keys));
                }
            }
            Err(e) => d.errors.push(e),
        }
    }
    let mut remove: Vec<[u8; 16]> = current
        .keys()
        .filter(|id| !present.contains(*id))
        .copied()
        .collect();
    remove.sort_unstable();
    d.remove = remove;
    d
}

/// Lowercase hex of a network ID, for logs.
pub fn hex16(id: &[u8; 16]) -> String {
    id.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    /// Test parser: the file holds a single hex byte that becomes the CA key
    /// fill value; anything else is "corrupt".
    fn fake_parse(contents: &str, _network_hex: &str) -> Result<Vec<[u8; 32]>, String> {
        u8::from_str_radix(contents.trim(), 16)
            .map(|b| vec![[b; 32]])
            .map_err(|_| "corrupt root set".to_string())
    }

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "yip-rdv-roots-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn only_exact_hex32_roots_names_are_considered() {
        assert_eq!(
            network_id_from_file_name(&format!("{A}.roots")),
            Some([0xaa; 16])
        );
        assert_eq!(
            network_id_from_file_name(&format!("{}.roots", A.to_uppercase())),
            Some([0xaa; 16])
        );
        for name in [
            format!(".{A}.roots"),
            format!("{A}.roots.tmp"),
            format!("{A}.roots~"),
            format!("{A}.txt"),
            "short.roots".to_string(),
            format!("{}.roots", "g".repeat(32)),
            ".roots".to_string(),
        ] {
            assert_eq!(network_id_from_file_name(&name), None, "{name}");
        }
    }

    #[test]
    fn scan_reads_valid_and_reports_corrupt_files_and_skips_temp_files() {
        let dir = temp_dir("scan");
        std::fs::write(dir.join(format!("{A}.roots")), "01\n").unwrap();
        std::fs::write(dir.join(format!("{B}.roots")), "not hex").unwrap();
        std::fs::write(dir.join(format!(".{A}.roots.tmp")), "02").unwrap();
        std::fs::create_dir(dir.join(format!("{}.roots", "c".repeat(32)))).unwrap();
        let scanned = scan_dir(&dir, fake_parse).unwrap();
        assert_eq!(scanned.len(), 2);
        assert_eq!(scanned[0], ([0xaa; 16], Ok(vec![[1u8; 32]])));
        assert_eq!(scanned[1].0, [0xbb; 16]);
        assert!(scanned[1].1.as_ref().unwrap_err().contains("corrupt"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn diff_adds_changes_removes_and_keeps_networks_with_corrupt_files() {
        let mut current = HashMap::new();
        current.insert([0xaa; 16], vec![[1u8; 32]]); // unchanged
        current.insert([0xbb; 16], vec![[2u8; 32]]); // file now corrupt
        current.insert([0xcc; 16], vec![[3u8; 32]]); // key rotated
        current.insert([0xdd; 16], vec![[4u8; 32]]); // file deleted
        let scanned: Scanned = vec![
            ([0xaa; 16], Ok(vec![[1u8; 32]])),
            ([0xbb; 16], Err("bb: corrupt".to_string())),
            ([0xcc; 16], Ok(vec![[9u8; 32]])),
            ([0xee; 16], Ok(vec![[5u8; 32]])), // new
        ];
        let d = diff(&current, scanned);
        assert_eq!(
            d.upsert,
            vec![([0xcc; 16], vec![[9u8; 32]]), ([0xee; 16], vec![[5u8; 32]])]
        );
        assert_eq!(
            d.remove,
            vec![[0xdd; 16]],
            "a corrupt file never removes its network"
        );
        assert_eq!(d.errors, vec!["bb: corrupt".to_string()]);
    }

    #[test]
    fn unchanged_directory_is_an_empty_diff() {
        let mut current = HashMap::new();
        current.insert([0xaa; 16], vec![[1u8; 32]]);
        let d = diff(&current, vec![([0xaa; 16], Ok(vec![[1u8; 32]]))]);
        assert_eq!(d, RootsDiff::default());
    }
}
