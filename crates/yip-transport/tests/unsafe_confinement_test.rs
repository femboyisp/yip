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

/// The source with comments (`//`, doc comments, nested `/* */`) and the contents
/// of string, raw string, byte string and char literals blanked out, so neither
/// prose nor a string that mentions `unsafe` counts, and a `//` or `/*` inside a
/// string does not hide the code after it. Newlines are kept, so line numbers hold.
fn code_only(src: &str) -> String {
    let c: Vec<char> = src.chars().collect();
    let mut out = String::with_capacity(src.len());
    let blank = |ch: char| if ch == '\n' { '\n' } else { ' ' };
    let mut i = 0;
    while i < c.len() {
        let next = c.get(i + 1).copied();
        if c[i] == '/' && next == Some('/') {
            while i < c.len() && c[i] != '\n' {
                i += 1;
            }
        } else if c[i] == '/' && next == Some('*') {
            // A comment separates tokens: `return/**/unsafe` must still show `unsafe`.
            out.push(' ');
            let mut depth = 0usize;
            while i < c.len() {
                if c[i] == '/' && c.get(i + 1) == Some(&'*') {
                    depth += 1;
                    i += 2;
                } else if c[i] == '*' && c.get(i + 1) == Some(&'/') {
                    depth -= 1;
                    i += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    out.push(blank(c[i]));
                    i += 1;
                }
            }
        } else if let Some(hashes) = raw_string_start(&c, i) {
            // r"..." / r#"..."# / br"..." / cr#"..."#: ends at `"` followed by `hashes` `#`s.
            let open = c[i..].iter().position(|&ch| ch == '"').expect("raw start") + i;
            out.push('"');
            i = open + 1;
            while i < c.len() {
                if c[i] == '"'
                    && c[i + 1..]
                        .iter()
                        .take(hashes)
                        .filter(|&&h| h == '#')
                        .count()
                        == hashes
                {
                    i += 1 + hashes;
                    break;
                }
                out.push(blank(c[i]));
                i += 1;
            }
            out.push('"');
        } else if c[i] == '"' {
            out.push('"');
            i += 1;
            while i < c.len() && c[i] != '"' {
                if c[i] == '\\' {
                    out.push(' ');
                    i += 1;
                }
                if i < c.len() {
                    out.push(blank(c[i]));
                    i += 1;
                }
            }
            out.push('"');
            i += 1;
        } else if c[i] == '\'' && is_char_literal(&c, i) {
            // 'x' or '\n' / '\u{..}'; a lifetime ('a) is left alone.
            out.push('\'');
            i += 1;
            while i < c.len() && c[i] != '\'' {
                if c[i] == '\\' {
                    i += 1;
                }
                i += 1;
                out.push(' ');
            }
            out.push('\'');
            i += 1;
        } else {
            out.push(c[i]);
            i += 1;
        }
    }
    out
}

/// `Some(hash count)` if a raw string literal (`r`, `br` or `cr`) starts at `i`.
fn raw_string_start(c: &[char], i: usize) -> Option<usize> {
    let prev_is_ident = i > 0 && (c[i - 1].is_alphanumeric() || c[i - 1] == '_');
    if prev_is_ident {
        return None;
    }
    let mut j = i;
    if matches!(c.get(j), Some('b' | 'c')) {
        j += 1;
    }
    if c.get(j) != Some(&'r') {
        return None;
    }
    j += 1;
    let hashes = c[j..].iter().take_while(|&&h| h == '#').count();
    (c.get(j + hashes) == Some(&'"')).then_some(hashes)
}

/// Whether the `'` at `i` opens a char literal rather than a lifetime or label.
fn is_char_literal(c: &[char], i: usize) -> bool {
    matches!(
        (c.get(i + 1), c.get(i + 2)),
        (Some('\\'), _) | (Some(_), Some('\''))
    )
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

/// Offsets of `path = …` inside an attribute (`#[path]`, `cfg_attr` included) and of
/// `include!` invocations.
fn path_or_include(code: &str) -> Vec<(usize, &'static str)> {
    let mut hits = Vec::new();
    for o in word_hits(code, "path") {
        let in_attr = code[..o]
            .rfind('#')
            .is_some_and(|h| !code[h..o].contains(']'));
        if in_attr && code[o + 4..].trim_start().starts_with('=') {
            hits.push((o, "#[path]"));
        }
    }
    for o in word_hits(code, "include") {
        if code[o + 7..].trim_start().starts_with('!') {
            hits.push((o, "include!"));
        }
    }
    hits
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
        }

        // `#[path]` or `include!` could pull code into the crate from a file
        // this scan does not see.
        for (offset, what) in path_or_include(&code) {
            violations.push(format!("src/{rel}:{}: `{what}`", line_of(&code, offset)));
        }
        if rel == SIMD_MODULE {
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
fn scanner_blanks_literals_but_keeps_the_code_after_them() {
    let src = concat!(
        "let a = \"// not a comment\"; unsafe { f() }\n",
        "let b = \"/* nor this\"; unsafe { g() }\n",
        "let c = r#\"unsafe \" // \"#; let d = b\"unsafe\";\n",
        "let e = '\"'; let f = '\\''; unsafe { h() }\n",
        "fn l<'a>(x: &'a u8) {} /* outer /* unsafe */ still comment */ unsafe {}\n",
    );
    let code = code_only(src);
    let lines: Vec<usize> = word_hits(&code, "unsafe")
        .into_iter()
        .map(|o| line_of(&code, o))
        .collect();
    assert_eq!(lines, [1, 2, 4, 5], "{code}");
}

#[test]
fn scanner_handles_c_raw_strings_and_comments_between_tokens() {
    let src = concat!(
        "let s = cr#\"unsafe \" // \"#; unsafe { f() }\n",
        "fn g() -> u8 { return/**/unsafe { h() }; }\n",
    );
    let code = code_only(src);
    let lines: Vec<usize> = word_hits(&code, "unsafe")
        .into_iter()
        .map(|o| line_of(&code, o))
        .collect();
    assert_eq!(lines, [1, 2], "{code}");
}

#[test]
fn scanner_flags_path_and_include() {
    for (src, hits) in [
        ("#[path = \"x.rs\"] mod m;", 1),
        ("#[cfg_attr(test, path = \"x.rs\")] mod m;", 1),
        ("include!(\"x.rs\");", 1),
        ("let path = 1; include_str!(\"x\"); // include!(\"y\")", 0),
    ] {
        let found = path_or_include(&code_only(src)).len();
        assert_eq!(found, hits, "{src}");
    }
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
