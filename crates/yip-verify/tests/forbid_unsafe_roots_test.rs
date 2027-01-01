//! Every workspace crate is `#![forbid(unsafe_code)]` except the ones CONTRIBUTING.md
//! names (#569). Without this, a new crate could leave the attribute out and nothing
//! would notice. The crate roots checked are each package's `src/lib.rs`,
//! `src/main.rs`, `src/bin/*.rs` and `src/bin/<name>/main.rs`; benches, examples and integration tests are
//! separate crates and are not covered.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .expect("crates/yip-verify sits two levels below the workspace root")
        .to_path_buf()
}

/// Root source files of the package at `dir`.
fn crate_roots(dir: &Path) -> Vec<PathBuf> {
    let src = dir.join("src");
    let mut roots: Vec<PathBuf> = ["lib.rs", "main.rs"]
        .iter()
        .map(|f| src.join(f))
        .filter(|p| p.is_file())
        .collect();
    if let Ok(bins) = fs::read_dir(src.join("bin")) {
        for entry in bins {
            let path = entry.expect("dir entry").path();
            if path.extension().is_some_and(|e| e == "rs") {
                roots.push(path);
            } else if path.join("main.rs").is_file() {
                roots.push(path.join("main.rs"));
            }
        }
    }
    roots
}

/// Whether a line, ignoring whitespace, is exactly `#![forbid(unsafe_code)]`.
fn has_forbid(source: &str) -> bool {
    source.lines().any(|line| {
        let compact: String = line.chars().filter(|c| !c.is_whitespace()).collect();
        compact == "#![forbid(unsafe_code)]"
    })
}

/// Package names whose crate roots are not all `#![forbid(unsafe_code)]`.
fn crates_without_forbid(root: &Path) -> BTreeSet<String> {
    let mut missing = BTreeSet::new();
    for group in ["crates", "bin"] {
        for entry in fs::read_dir(root.join(group)).expect("read workspace group") {
            let dir = entry.expect("dir entry").path();
            if !dir.join("Cargo.toml").is_file() {
                continue;
            }
            let roots = crate_roots(&dir);
            assert!(!roots.is_empty(), "{} has no crate root", dir.display());
            let all_forbid = roots
                .iter()
                .all(|r| has_forbid(&fs::read_to_string(r).expect("read crate root")));
            if !all_forbid {
                let name = dir.file_name().expect("dir name").to_string_lossy();
                missing.insert(name.into_owned());
            }
        }
    }
    missing
}

/// The crates CONTRIBUTING.md exempts: the backticked names between "on every crate
/// except" and the end of that sentence.
fn contributing_exemptions(root: &Path) -> BTreeSet<String> {
    let text = fs::read_to_string(root.join("CONTRIBUTING.md")).expect("read CONTRIBUTING.md");
    let start = text
        .find("on every crate except")
        .expect("CONTRIBUTING.md lists the crates exempt from forbid(unsafe_code)");
    let rest = &text[start..];
    let sentence = &rest[..rest.find(". ").expect("end of the exemption sentence")];
    sentence
        .split('`')
        .skip(1)
        .step_by(2)
        .filter(|name| name.starts_with("yip"))
        .map(str::to_owned)
        .collect()
}

#[test]
fn only_the_crates_contributing_names_lack_forbid_unsafe_code() {
    let root = workspace_root();
    let missing = crates_without_forbid(&root);
    let exempt = contributing_exemptions(&root);
    assert_eq!(
        exempt.len(),
        7,
        "expected seven exempt crates in CONTRIBUTING.md, found {exempt:?}"
    );
    assert_eq!(
        missing, exempt,
        "crates without #![forbid(unsafe_code)] must be exactly the ones CONTRIBUTING.md names: \
         add the attribute to a new crate, or list it there with a reason"
    );
}

#[test]
fn forbid_detection_needs_the_exact_attribute() {
    assert!(has_forbid("//! doc\n#![forbid(unsafe_code)]\n"));
    assert!(has_forbid("#![ forbid( unsafe_code ) ]"));
    assert!(!has_forbid("#![deny(unsafe_code)]"));
    assert!(!has_forbid("// #![forbid(unsafe_code)] is what we want"));
}
