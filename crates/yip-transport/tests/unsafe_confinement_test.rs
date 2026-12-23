//! #569: all `unsafe` in yip-transport lives in `src/rs_simd.rs`.
//!
//! The crate root is `#![deny(unsafe_code)]` and only `rs_simd.rs` overrides it
//! (`#![allow(unsafe_code)]`). The compiler enforces the deny, but any module could
//! add its own `allow`, so this test scans the sources and fails if `unsafe`, or any
//! `unsafe_code` lint attribute other than the expected ones, appears anywhere else.

use std::fs;
use std::path::{Path, PathBuf};

/// The one source file allowed to contain `unsafe`, relative to `src/`.
const SIMD_MODULE: &str = "rs_simd.rs";

fn rust_sources(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).expect("read src dir") {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            rust_sources(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// The source with `//` comments (including doc comments) and `/* */` comments
/// removed, so prose that mentions `unsafe` does not count.
fn code_only(src: &str) -> String {
    let mut out = String::with_capacity(src.len());
    let mut in_block = false;
    for line in src.lines() {
        let mut rest = line;
        loop {
            if in_block {
                match rest.find("*/") {
                    Some(end) => {
                        rest = &rest[end + 2..];
                        in_block = false;
                    }
                    None => break,
                }
            } else {
                let line_comment = rest.find("//");
                let block_comment = rest.find("/*");
                match (line_comment, block_comment) {
                    (Some(l), Some(b)) if b < l => {
                        out.push_str(&rest[..b]);
                        rest = &rest[b + 2..];
                        in_block = true;
                    }
                    (Some(l), _) => {
                        out.push_str(&rest[..l]);
                        break;
                    }
                    (None, Some(b)) => {
                        out.push_str(&rest[..b]);
                        rest = &rest[b + 2..];
                        in_block = true;
                    }
                    (None, None) => {
                        out.push_str(rest);
                        break;
                    }
                }
            }
        }
        out.push('\n');
    }
    out
}

/// Byte offsets of `word` in `code` where it is not part of a longer identifier.
fn word_hits(code: &str, word: &str) -> Vec<usize> {
    let is_ident = |c: char| c.is_alphanumeric() || c == '_';
    code.match_indices(word)
        .filter(|&(i, _)| {
            let before = code[..i].chars().next_back();
            let after = code[i + word.len()..].chars().next();
            !before.is_some_and(is_ident) && !after.is_some_and(is_ident)
        })
        .map(|(i, _)| i)
        .collect()
}

fn line_of(code: &str, offset: usize) -> usize {
    code[..offset].matches('\n').count() + 1
}

/// Every `unsafe_code` lint attribute in `code`, e.g. `#![forbid(unsafe_code)]`,
/// with whitespace removed.
fn unsafe_code_attrs(code: &str) -> Vec<(usize, String)> {
    word_hits(code, "unsafe_code")
        .into_iter()
        .map(|i| {
            let start = code[..i].rfind('#').unwrap_or(i);
            let end = code[i..].find(']').map_or(code.len(), |e| i + e + 1);
            let attr: String = code[start..end]
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect();
            (line_of(code, i), attr)
        })
        .collect()
}

#[test]
fn unsafe_is_confined_to_the_simd_module() {
    let src_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    rust_sources(&src_dir, &mut files);
    files.sort();
    assert!(
        files.iter().any(|f| f.ends_with(SIMD_MODULE)),
        "src/{SIMD_MODULE} not found; update this test if the SIMD module moved"
    );

    let mut violations = Vec::new();
    for file in &files {
        let rel = file
            .strip_prefix(&src_dir)
            .expect("under src")
            .to_string_lossy()
            .replace('\\', "/");
        let code = code_only(&fs::read_to_string(file).expect("read source"));

        if rel == SIMD_MODULE {
            let attrs: Vec<String> = unsafe_code_attrs(&code).into_iter().map(|a| a.1).collect();
            assert_eq!(
                attrs,
                ["#![allow(unsafe_code)]"],
                "src/{SIMD_MODULE} must carry exactly one #![allow(unsafe_code)]"
            );
            continue;
        }

        for offset in word_hits(&code, "unsafe") {
            violations.push(format!("src/{rel}:{}: `unsafe`", line_of(&code, offset)));
        }
        let allowed_attr = if rel == "lib.rs" {
            "#![deny(unsafe_code)]"
        } else {
            "#![forbid(unsafe_code)]"
        };
        for (line, attr) in unsafe_code_attrs(&code) {
            if attr != allowed_attr {
                violations.push(format!("src/{rel}:{line}: `{attr}`"));
            }
        }
    }

    assert!(
        violations.is_empty(),
        "unsafe code outside src/{SIMD_MODULE} (#569):\n{}",
        violations.join("\n")
    );
}

#[test]
fn crate_root_denies_unsafe_code() {
    let lib = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/lib.rs");
    let code = code_only(&fs::read_to_string(lib).expect("read lib.rs"));
    let attrs = unsafe_code_attrs(&code);
    assert!(
        attrs.iter().any(|(_, a)| a == "#![deny(unsafe_code)]"),
        "src/lib.rs must be #![deny(unsafe_code)], found {attrs:?}"
    );
}

#[test]
fn scanner_sees_through_comments_but_not_code() {
    let code = code_only("// unsafe in prose\n/* unsafe */ let x = 1;\nunsafe { f() }\n");
    assert_eq!(
        word_hits(&code, "unsafe")
            .into_iter()
            .map(|o| line_of(&code, o))
            .collect::<Vec<_>>(),
        [3]
    );
    assert!(word_hits("unsafe_code unsafe_op", "unsafe").is_empty());
    assert_eq!(
        unsafe_code_attrs("#![ allow( unsafe_code ) ]"),
        [(1, "#![allow(unsafe_code)]".to_owned())]
    );
}
