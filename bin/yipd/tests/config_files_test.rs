//! Every yipd config in the repository uses only keys yipd reads (#567).
//!
//! Unknown keys are an error since #567, so a config here with a dead or
//! misspelt key would fail at start. Each `key=value` line is put through
//! the real parser on its own (the parser's match is the only key list),
//! and the error, if any, must not be the unknown-key or unsupported-key
//! one: example values (placeholders, `cert=` paths) may fail for other
//! reasons. The complete example configs must also parse as they are.
//!
//! Covered: `example.config`, `examples/**/*.conf` (commented-out keys
//! too), the yipd configs written by heredocs in the netns, bench and demo
//! shell scripts, and the config blocks in the README and docs (fenced
//! `ini`/`toml`/`conf` blocks, and any block with a `local_private=`,
//! `peer_public=` or `device=` line).

use std::path::{Path, PathBuf};
use yipd::config::Config;

const BASE: &str = "\
device=yip0
listen=0.0.0.0:443
peer_endpoint=10.0.0.2:443
local_private=0000000000000000000000000000000000000000000000000000000000000001
local_public=0000000000000000000000000000000000000000000000000000000000000002
peer_public=0000000000000000000000000000000000000000000000000000000000000003
";

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// `key=value` with a lowercase key, as yipd reads it, else `None`.
fn key_value(line: &str) -> Option<(&str, &str)> {
    let (key, val) = line.trim().split_once('=')?;
    let key = key.trim();
    let ok = key.starts_with(|c: char| c.is_ascii_lowercase())
        && key
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_');
    ok.then_some((key, val.trim()))
}

/// One parsed config line: where it came from, its `[section]`, key, value.
struct Line {
    origin: String,
    section: String,
    key: String,
    value: String,
}

/// The `key=value` lines of a config text. With `commented`, `# key=value`
/// lines (a key the reader may uncomment) count too.
fn config_lines(origin: &str, first_line: usize, text: &[&str], commented: bool) -> Vec<Line> {
    let mut section = String::new();
    let mut out = Vec::new();
    for (i, raw) in text.iter().enumerate() {
        let mut line = raw.trim();
        if line.starts_with('[') && line.ends_with(']') {
            section = line.trim_matches(|c| c == '[' || c == ']').to_owned();
            continue;
        }
        if let Some(rest) = line.strip_prefix('#') {
            if !commented {
                continue;
            }
            // `# key=value` only, with no space in it: prose such as
            // `# verify=off as a deliberate downgrade` is not a config line.
            line = rest.strip_prefix(' ').unwrap_or(rest);
            if line.contains(char::is_whitespace) {
                continue;
            }
        }
        if let Some((key, value)) = key_value(line) {
            out.push(Line {
                origin: format!("{origin}:{}", first_line + i),
                section: section.clone(),
                key: key.to_owned(),
                value: value.to_owned(),
            });
        }
    }
    out
}

/// The yipd configs written by heredocs in a shell script: heredoc bodies
/// with a `local_private=`, `peer_public=` or `device=` line.
fn script_configs(path: &Path) -> Vec<Line> {
    let text = std::fs::read_to_string(path).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    let origin = path.strip_prefix(repo_root()).unwrap_or(path);
    let mut out = Vec::new();
    heredoc_configs(&origin.display().to_string(), &lines, 1, &mut out);
    out
}

/// The heredoc a shell line starts (`<<EOF`, `<<-'EOF'`, ...): its
/// terminator. A here-string (`<<<`) starts none.
fn heredoc_term(line: &str) -> Option<String> {
    if line.trim_start().starts_with('#') {
        return None;
    }
    let (_, rest) = line.split_once("<<")?;
    if rest.starts_with('<') {
        return None;
    }
    let term = rest
        .trim_start_matches('-')
        .trim_start()
        .trim_start_matches(['\'', '"'])
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect::<String>();
    term.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        .then_some(term)
}

/// The yipd configs among the heredocs in `lines` (line `first` of
/// `origin` is `lines[0]`). A heredoc that holds heredocs itself (a whole
/// script fed to `bash -s`) is searched in turn rather than read as one.
fn heredoc_configs(origin: &str, lines: &[&str], first: usize, out: &mut Vec<Line>) {
    let mut i = 0;
    while i < lines.len() {
        let term = heredoc_term(lines[i]);
        i += 1;
        let Some(term) = term else { continue };
        let start = i;
        while i < lines.len() && lines[i].trim() != term {
            i += 1;
        }
        let body = &lines[start..i];
        if body.iter().any(|l| heredoc_term(l).is_some()) {
            heredoc_configs(origin, body, first + start, out);
            continue;
        }
        let is_config = body.iter().any(|l| {
            key_value(l)
                .is_some_and(|(k, _)| matches!(k, "local_private" | "peer_public" | "device"))
        });
        if is_config {
            out.extend(config_lines(origin, first + start, body, false));
        }
    }
}

/// The error for `line` read on its own, if it is the unknown-key or
/// unsupported-key error.
fn key_refused(line: &Line) -> Option<String> {
    // The mDNS reflector's own keys are read only beside `mdns=on`, which
    // only an `unstable-mdns` build accepts. Other builds refuse a known
    // `mdns_*` key alone for having no effect, which does not count here; a
    // misspelt one is still an unknown key, found before that check.
    let mdns = if cfg!(feature = "unstable-mdns") && line.key.starts_with("mdns_") {
        "mdns=on\n"
    } else {
        ""
    };
    let text = format!(
        "{BASE}{mdns}[{}]\n{}={}\n",
        line.section, line.key, line.value
    );
    match Config::parse(&text) {
        Err(e) => {
            let e = e.to_string();
            let refused = e.contains("unknown config key") || e.contains("is not supported");
            (refused && !e.contains("it has no effect without mdns=on")).then_some(e)
        }
        Ok(_) => None,
    }
}

fn files_under(dir: &Path, keep: &dyn Fn(&Path) -> bool, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            files_under(&path, keep, out);
        } else if keep(&path) {
            out.push(path);
        }
    }
}

fn example_configs() -> Vec<PathBuf> {
    let root = repo_root();
    let mut files = vec![root.join("example.config")];
    files_under(
        &root.join("examples"),
        &|p| p.extension().is_some_and(|e| e == "conf"),
        &mut files,
    );
    files
}

fn scripts() -> Vec<PathBuf> {
    let root = repo_root();
    // A script under a bench `results/` folder records a run against the
    // yipd it names (0.2.1, say) and is kept as it ran.
    let results = root.join("crates/yip-bench/results");
    let mut files = Vec::new();
    for dir in ["bin", "crates", "scripts", "tests", "packaging"] {
        files_under(
            &root.join(dir),
            &|p| p.extension().is_some_and(|e| e == "sh") && !p.starts_with(&results),
            &mut files,
        );
    }
    files
}

#[test]
fn every_key_in_the_example_configs_is_one_yipd_reads() {
    let files = example_configs();
    assert!(files.len() >= 4, "found only {files:?}");
    let mut refused = Vec::new();
    for path in &files {
        let text = std::fs::read_to_string(path).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        let origin = path.strip_prefix(repo_root()).unwrap_or(path);
        for line in config_lines(&origin.display().to_string(), 1, &lines, true) {
            if let Some(e) = key_refused(&line) {
                refused.push(format!("{}: {}: {e}", line.origin, line.key));
            }
        }
    }
    assert!(refused.is_empty(), "{}", refused.join("\n"));
}

#[test]
fn the_self_contained_example_configs_parse_as_they_are() {
    // The threshold-CA member reads cert and roots files that are not in
    // the repo; its keys are checked above.
    let root = repo_root();
    for rel in [
        "example.config",
        "examples/point-to-point/yipd-host-a.conf",
        "examples/point-to-point/yipd-host-b.conf",
    ] {
        let text = std::fs::read_to_string(root.join(rel)).unwrap();
        if let Err(e) = Config::parse(&text) {
            panic!("{rel}: {e}");
        }
    }
}

#[test]
fn every_key_in_the_script_written_configs_is_one_yipd_reads() {
    let files = scripts();
    let mut checked = 0;
    let mut refused = Vec::new();
    for path in &files {
        for line in script_configs(path) {
            checked += 1;
            if let Some(e) = key_refused(&line) {
                refused.push(format!("{}: {}: {e}", line.origin, line.key));
            }
        }
    }
    // The netns and bench scripts write dozens of configs; finding none
    // means the heredoc scan broke, not that they are all clean.
    assert!(
        checked > 200,
        "only {checked} config lines found in {} scripts",
        files.len()
    );
    assert!(refused.is_empty(), "{}", refused.join("\n"));
}

/// The config blocks of a markdown file: fenced `ini`, `toml` or `conf`
/// blocks, and any fenced block that holds a yipd config.
fn markdown_configs(path: &Path) -> Vec<Line> {
    let text = std::fs::read_to_string(path).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    let origin = path.strip_prefix(repo_root()).unwrap_or(path);
    let mut out = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let Some(tag) = lines[i].trim().strip_prefix("```") else {
            i += 1;
            continue;
        };
        let tag = tag.trim().to_owned();
        i += 1;
        let start = i;
        while i < lines.len() && !lines[i].trim().starts_with("```") {
            i += 1;
        }
        let body = &lines[start..i.min(lines.len())];
        i += 1;
        let yipd_lines = body.iter().any(|l| {
            key_value(l)
                .is_some_and(|(k, _)| matches!(k, "local_private" | "peer_public" | "device"))
        });
        let lines = config_lines(&origin.display().to_string(), start + 1, body, false);
        // A package repository file (`baseurl=`, for dnf) is not a yipd
        // config.
        let tagged = matches!(tag.as_str(), "ini" | "toml" | "conf")
            && !lines.iter().any(|l| l.key == "baseurl");
        if yipd_lines || tagged {
            out.extend(lines);
        }
    }
    out
}

#[test]
fn every_key_in_the_docs_config_blocks_is_one_yipd_reads() {
    let root = repo_root();
    let skip = root.join("docs/superpowers");
    let mut files = vec![root.join("README.md")];
    for dir in ["docs", "examples", "crates"] {
        files_under(
            &root.join(dir),
            &|p| p.extension().is_some_and(|e| e == "md") && !p.starts_with(&skip),
            &mut files,
        );
    }
    let mut checked = 0;
    let mut refused = Vec::new();
    for path in &files {
        for line in markdown_configs(path) {
            checked += 1;
            if let Some(e) = key_refused(&line) {
                refused.push(format!("{}: {}: {e}", line.origin, line.key));
            }
        }
    }
    assert!(
        checked > 100,
        "only {checked} config lines found in the docs"
    );
    assert!(refused.is_empty(), "{}", refused.join("\n"));
}

/// `listen=0.0.0.0:443` is in every guide, and an explicit port has no
/// fallback: without this capability the service stops at start.
#[test]
fn the_shipped_services_may_bind_ports_below_1024() {
    let read = |path: &str| std::fs::read_to_string(repo_root().join(path)).unwrap();

    let unit = read("contrib/systemd/yipd.service");
    for set in ["CapabilityBoundingSet=", "AmbientCapabilities="] {
        let caps = unit.lines().find_map(|l| l.strip_prefix(set)).unwrap();
        let granted = caps.split(' ').any(|c| c == "CAP_NET_BIND_SERVICE");
        assert!(granted, "{set}{caps}");
    }

    let module = read("nix/module.nix");
    for set in ["CapabilityBoundingSet = [", "AmbientCapabilities = ["] {
        // The module's first such list is yipd's, the next yip-rendezvous's.
        let list = module.split_once(set).unwrap().1.split_once(']').unwrap().0;
        assert!(list.contains("\"CAP_NET_BIND_SERVICE\""), "{set}{list}");
    }

    let openrc = read("contrib/openrc/yipd");
    let caps = openrc
        .lines()
        .find_map(|l| l.strip_prefix("capabilities="))
        .unwrap();
    assert!(caps.contains("^cap_net_bind_service"), "{caps}");
}

#[test]
fn the_scan_catches_a_dead_key() {
    // The checks above only mean something if a dead key in a heredoc or
    // an example would be reported.
    let dir = std::env::temp_dir().join(format!("yipd-config-files-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let script = dir.join("t.sh");
    std::fs::write(
        &script,
        "cat > a.conf <<EOF\nlocal_private=$K\ndevice=yip0\ninitiate=true\nlog_level=info\nEOF\n",
    )
    .unwrap();
    let lines = script_configs(&script);
    let _ = std::fs::remove_dir_all(&dir);
    let refused: Vec<_> = lines
        .iter()
        .filter_map(|l| key_refused(l).map(|_| l.key.as_str()))
        .collect();
    assert_eq!(refused, ["initiate", "log_level"]);

    let dir = std::env::temp_dir().join(format!("yipd-config-md-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let md = dir.join("t.md");
    std::fs::write(
        &md,
        "text\n```toml\n[network]\npersistent_keepalive = 25\n```\n```sh\nfoo=1\n```\n",
    )
    .unwrap();
    let lines = markdown_configs(&md);
    let _ = std::fs::remove_dir_all(&dir);
    let refused: Vec<_> = lines
        .iter()
        .filter_map(|l| key_refused(l).map(|_| l.key.as_str()))
        .collect();
    assert_eq!(refused, ["persistent_keepalive"]);

    // A dnf repository file is skipped; a config inside a script fed to
    // `bash -s` through a heredoc is found, the script itself is not.
    let dir = std::env::temp_dir().join(format!("yipd-config-nest-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let md = dir.join("r.md");
    std::fs::write(&md, "```ini\n[yip]\nname=yip\nbaseurl=https://x\n```\n").unwrap();
    assert!(markdown_configs(&md).is_empty());
    let script = dir.join("n.sh");
    std::fs::write(
        &script,
        "bash -s <<'OUTER'\nst=\"$(true)\"\ndevice=yip0\ncat > a.conf <<EOF\n\
         local_private=$K\ndevice=yip0\nlog_level=info\nEOF\nout=1 <<<\"$st\"\nOUTER\n",
    )
    .unwrap();
    let lines = script_configs(&script);
    let _ = std::fs::remove_dir_all(&dir);
    let refused: Vec<_> = lines
        .iter()
        .filter_map(|l| key_refused(l).map(|_| l.origin.as_str()))
        .collect();
    assert_eq!(refused, [format!("{}:7", script.display())]);

    let example = [
        "# obf_psk=<64hex>",
        "# verify=off as a downgrade",
        "# typo_key=1",
    ];
    let lines = config_lines("example", 1, &example, true);
    let refused: Vec<_> = lines
        .iter()
        .filter_map(|l| key_refused(l).map(|_| l.key.as_str()))
        .collect();
    assert_eq!(refused, ["typo_key"]);
}
