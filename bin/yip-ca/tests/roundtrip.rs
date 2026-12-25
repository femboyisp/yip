//! Round-trip proof: a cert (and root set) emitted by the `yip-ca` binary
//! decodes and verifies against `yip-membership`'s own verifier.
use std::io::Write as _;
use std::process::{Command, Stdio};

use yip_membership::cert::{verify_cert, Cert, RootSet};

fn run(args: &[&str]) -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_yip-ca"))
        .args(args)
        .output()
        .expect("failed to spawn yip-ca");
    assert!(
        output.status.success(),
        "yip-ca {args:?} exited with {}: stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).expect("yip-ca stdout was not utf8")
}

fn hex_decode(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0, "odd-length hex string: {s:?}");
    (0..s.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(&s[i..i + 2], 16).unwrap_or_else(|e| panic!("bad hex in {s:?}: {e}"))
        })
        .collect()
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock before epoch")
        .as_secs()
}

struct GenKey {
    ca_private: String,
    ca_public: String,
}

fn genkey() -> GenKey {
    let out = run(&["genkey"]);
    let mut ca_private = None;
    let mut ca_public = None;
    for line in out.lines() {
        if let Some(v) = line.strip_prefix("ca_private=") {
            ca_private = Some(v.to_string());
        } else if let Some(v) = line.strip_prefix("ca_public=") {
            ca_public = Some(v.to_string());
        }
    }
    GenKey {
        ca_private: ca_private.expect("genkey printed ca_private=<hex>"),
        ca_public: ca_public.expect("genkey printed ca_public=<hex>"),
    }
}

#[test]
fn cert_issued_by_yip_ca_verifies_in_yip_membership() {
    let key = genkey();

    let member_hex = "11".repeat(32);
    let member_sign_hex = "22".repeat(32);
    let network_hex = "33".repeat(16);

    let cert_out = run(&[
        "sign-cert",
        "--member",
        &member_hex,
        "--member-sign",
        &member_sign_hex,
        "--network",
        &network_hex,
        "--days",
        "30",
        "--ca-private",
        &key.ca_private,
    ]);
    let cert_bytes = hex_decode(cert_out.trim());
    let cert = Cert::decode(&cert_bytes).expect("emitted cert decodes");

    let member_pubkey: [u8; 32] = hex_decode(&member_hex).try_into().unwrap();
    let member_sign_pubkey: [u8; 32] = hex_decode(&member_sign_hex).try_into().unwrap();
    let network_id: [u8; 16] = hex_decode(&network_hex).try_into().unwrap();
    let ca_pub: [u8; 32] = hex_decode(&key.ca_public).try_into().unwrap();

    assert_eq!(cert.version, 1);
    assert_eq!(cert.member_pubkey, member_pubkey);
    assert_eq!(cert.member_sign_pubkey, member_sign_pubkey);
    assert_eq!(cert.network_id, network_id);
    assert_eq!(cert.not_after - cert.not_before, 30 * 86400);

    let now = now_secs();
    assert_eq!(
        verify_cert(&cert, &[ca_pub], &network_id, &member_pubkey, now, 0),
        Ok(())
    );

    // A cert against the wrong CA key must not verify.
    let other = genkey();
    let other_pub: [u8; 32] = hex_decode(&other.ca_public).try_into().unwrap();
    assert!(verify_cert(&cert, &[other_pub], &network_id, &member_pubkey, now, 0).is_err());
}

#[test]
fn sign_cert_secs_flag_overrides_days_with_exact_seconds_validity() {
    let key = genkey();

    let member_hex = "66".repeat(32);
    let member_sign_hex = "77".repeat(32);
    let network_hex = "88".repeat(16);

    let cert_out = run(&[
        "sign-cert",
        "--member",
        &member_hex,
        "--member-sign",
        &member_sign_hex,
        "--network",
        &network_hex,
        // --days is still required by the parser but must be ignored once
        // --secs is present -- pick an outlandish days value to prove that.
        "--days",
        "365",
        "--secs",
        "5",
        "--ca-private",
        &key.ca_private,
    ]);
    let cert_bytes = hex_decode(cert_out.trim());
    let cert = Cert::decode(&cert_bytes).expect("emitted cert decodes");

    assert_eq!(
        cert.not_after - cert.not_before,
        5,
        "--secs 5 must produce an exact 5-second validity window, not 365 days"
    );

    let member_pubkey: [u8; 32] = hex_decode(&member_hex).try_into().unwrap();
    let network_id: [u8; 16] = hex_decode(&network_hex).try_into().unwrap();
    let ca_pub: [u8; 32] = hex_decode(&key.ca_public).try_into().unwrap();
    let now = now_secs();
    assert_eq!(
        verify_cert(&cert, &[ca_pub], &network_id, &member_pubkey, now, 0),
        Ok(())
    );
}

fn run_err(args: &[&str]) -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_yip-ca"))
        .args(args)
        .output()
        .expect("failed to spawn yip-ca");
    assert!(!output.status.success(), "yip-ca {args:?} must fail");
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// An offline re-issue keeps the address's original lease with
/// `--leased-at`; without it the lease is the cert's start.
#[test]
fn sign_cert_leases_the_address_at_the_start_or_at_leased_at() {
    let key = genkey();
    let base = [
        "sign-cert",
        "--member",
        &"11".repeat(32),
        "--member-sign",
        &"22".repeat(32),
        "--network",
        &"33".repeat(16),
        "--days",
        "30",
        "--ca-private",
        &key.ca_private,
    ];
    let with = |extra: &[&str]| -> Vec<String> {
        base.iter().chain(extra).map(|s| s.to_string()).collect()
    };
    let decode = |out: String| Cert::decode(&hex_decode(out.trim())).expect("cert decodes");

    let args = with(&["--node-ipv4", "10.0.0.5/24"]);
    let fresh = decode(run(&args.iter().map(String::as_str).collect::<Vec<_>>()));
    assert_eq!(fresh.v4_leased_at(), Some(fresh.not_before));

    let args = with(&["--node-ipv4", "10.0.0.5/24", "--leased-at", "1700000000"]);
    let kept = decode(run(&args.iter().map(String::as_str).collect::<Vec<_>>()));
    assert_eq!(kept.v4_leased_at(), Some(1_700_000_000));

    let args = with(&["--leased-at", "1700000000"]);
    let err = run_err(&args.iter().map(String::as_str).collect::<Vec<_>>());
    assert!(err.contains("needs --node-ipv4"), "{err}");

    let future = (now_secs() + 3_600).to_string();
    let args = with(&["--node-ipv4", "10.0.0.5/24", "--leased-at", &future]);
    let err = run_err(&args.iter().map(String::as_str).collect::<Vec<_>>());
    assert!(err.contains("after the certificate's start"), "{err}");
}

/// `issue-token` signs a token that records when it was issued: the lease
/// time of its address.
#[test]
fn issue_token_signs_its_issue_time() {
    let admin = genkey();
    let before = now_secs();
    let out = run(&[
        "issue-token",
        "--network",
        &"33".repeat(16),
        "--node",
        &"11".repeat(32),
        "--node-sign",
        &"22".repeat(32),
        "--node-ipv4",
        "10.0.0.5/24",
        "--valid-secs",
        "600",
        "--admin-private",
        &admin.ca_private,
    ]);
    let after = now_secs();
    let hex = out
        .lines()
        .find_map(|l| l.strip_prefix("token="))
        .expect("issue-token printed token=<hex>");
    // The printed line as is, `token=` and all: what an operator pastes
    // into `yip-ctrl ticket create --bootstrap-token` or `enroll --token`.
    let line = out
        .lines()
        .find(|l| l.starts_with("token="))
        .expect("a token= line");
    let token = yip_ca::policy::BootstrapToken::from_hex(line).expect("token decodes");
    assert_eq!(
        yip_ca::policy::BootstrapToken::from_hex(hex).unwrap(),
        token,
        "bare hex too"
    );
    // yipd reads a controller ticket's token the same way.
    assert_eq!(
        yip_ca::policy::BootstrapToken::decode(&hex_decode(hex.trim())).unwrap(),
        token
    );
    assert!((before..=after).contains(&token.issued_at_unix));
    let printed = out
        .lines()
        .find_map(|l| l.strip_prefix("issued_at="))
        .expect("issue-token printed issued_at=<unix>");
    assert_eq!(printed.trim().parse::<u64>().unwrap(), token.issued_at_unix);
    assert_eq!(token.not_after_unix, token.issued_at_unix + 600);
    assert_eq!(token.node_ipv4, Some(([10, 0, 0, 5], 24)));
    let admin_pub: [u8; 32] = hex_decode(&admin.ca_public).try_into().unwrap();
    ed25519_dalek::VerifyingKey::from_bytes(&admin_pub)
        .unwrap()
        .verify_strict(
            &token.signing_bytes(),
            &ed25519_dalek::Signature::from_bytes(&token.admin_signature),
        )
        .expect("signed by the admin key");
}

/// A token that does not decode (one from an older `yip-ca`, say) is
/// refused before anything is sent, with a hint to re-issue it.
#[test]
fn enroll_with_an_undecodable_token_says_to_reissue_it() {
    let err = run_err(&[
        "enroll",
        "--server",
        "127.0.0.1:9",
        "--client-key",
        &"22".repeat(32),
        "--member",
        &"11".repeat(32),
        "--network",
        &"33".repeat(16),
        "--token",
        "00",
    ]);
    assert!(err.contains("bad --token"), "{err}");
    assert!(err.contains("re-issue it"), "{err}");
}

/// `show-cert` prints the lease time `sign-cert --leased-at` needs.
#[test]
fn show_cert_prints_what_sign_cert_leased() {
    let key = genkey();
    let out = run(&[
        "sign-cert",
        "--member",
        &"11".repeat(32),
        "--member-sign",
        &"22".repeat(32),
        "--network",
        &"33".repeat(16),
        "--days",
        "30",
        "--node-ipv4",
        "10.0.0.5/24",
        "--leased-at",
        "1700000000",
        "--ca-private",
        &key.ca_private,
    ]);
    let dir = std::env::temp_dir().join(format!("yip-ca-show-cert-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("node.cert");
    std::fs::write(&path, out.trim()).unwrap();
    let shown = run(&["show-cert", "--cert", path.to_str().unwrap()]);
    std::fs::remove_file(&path).unwrap();
    std::fs::remove_dir(&dir).unwrap();
    assert!(shown.contains("v4_leased_at=1700000000\n"), "{shown}");
    assert!(shown.contains("node_ipv4=10.0.0.5/24\n"), "{shown}");
}

#[test]
fn rootset_issued_by_yip_ca_verifies_in_yip_membership() {
    let key = genkey();

    let root1_pk = "44".repeat(32);
    let root2_pk = "55".repeat(32);
    let roots_file = std::env::temp_dir().join(format!("yip-ca-roots-{}.txt", std::process::id()));
    std::fs::write(
        &roots_file,
        format!("{root1_pk} 192.0.2.1:8080\n{root2_pk} [2001:db8::1]:9090\n"),
    )
    .expect("write roots file");

    let out = run(&[
        "sign-roots",
        "--roots",
        roots_file.to_str().unwrap(),
        "--version",
        "7",
        "--ca-private",
        &key.ca_private,
    ]);
    let _ = std::fs::remove_file(&roots_file);

    let bytes = hex_decode(out.trim());
    let rootset = RootSet::decode(&bytes).expect("emitted rootset decodes");
    assert_eq!(rootset.version, 7);
    assert_eq!(rootset.roots.len(), 2);

    let ca_pub: [u8; 32] = hex_decode(&key.ca_public).try_into().unwrap();
    assert!(rootset.verify_rootset(&[ca_pub]));
}

#[test]
fn sign_roots_carries_an_optional_ml_kem_key_per_root() {
    // #513: a third column gives a root's ML-KEM key, signed into the set, so
    // a member can make its first (post-quantum) handshake to that root.
    let key = genkey();
    let root1_pk = "44".repeat(32);
    let root2_pk = "55".repeat(32);
    let pq = "ab".repeat(1184);
    let roots_file =
        std::env::temp_dir().join(format!("yip-ca-roots-pq-{}.txt", std::process::id()));
    std::fs::write(
        &roots_file,
        format!("{root1_pk} 192.0.2.1:8080 {pq}\n{root2_pk} [2001:db8::1]:9090\n"),
    )
    .expect("write roots file");
    let out = run(&[
        "sign-roots",
        "--roots",
        roots_file.to_str().unwrap(),
        "--version",
        "8",
        "--ca-private",
        &key.ca_private,
    ]);
    let _ = std::fs::remove_file(&roots_file);

    let rootset = RootSet::decode(&hex_decode(out.trim())).expect("emitted rootset decodes");
    let r1: [u8; 32] = hex_decode(&root1_pk).try_into().unwrap();
    let r2: [u8; 32] = hex_decode(&root2_pk).try_into().unwrap();
    assert_eq!(rootset.pq_key(&r1), Some(&hex_decode(&pq)[..]));
    assert_eq!(rootset.pq_key(&r2), None);
    let ca_pub: [u8; 32] = hex_decode(&key.ca_public).try_into().unwrap();
    assert!(rootset.verify_rootset(&[ca_pub]));
}

#[test]
fn genkey_piped_into_sign_cert_works() {
    // Run yip-ca genkey and capture its two-line output
    let genkey_output = run(&["genkey"]);

    // Extract ca_public from the output for verification
    let mut ca_public = None;
    for line in genkey_output.lines() {
        if let Some(v) = line.strip_prefix("ca_public=") {
            ca_public = Some(v.to_string());
        }
    }
    let ca_public = ca_public.expect("genkey printed ca_public=<hex>");

    // Prepare sign-cert arguments
    let member_hex = "aa".repeat(32);
    let member_sign_hex = "bb".repeat(32);
    let network_hex = "cc".repeat(16);

    // Spawn yip-ca sign-cert with stdin piped and capture its output
    let mut child = Command::new(env!("CARGO_BIN_EXE_yip-ca"))
        .args([
            "sign-cert",
            "--member",
            &member_hex,
            "--member-sign",
            &member_sign_hex,
            "--network",
            &network_hex,
            "--days",
            "30",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn yip-ca sign-cert");

    {
        let mut stdin = child.stdin.take().expect("failed to open stdin");
        stdin
            .write_all(genkey_output.as_bytes())
            .expect("failed to write to stdin");
    }

    let output = child
        .wait_with_output()
        .expect("failed to wait for yip-ca sign-cert");
    assert!(
        output.status.success(),
        "yip-ca sign-cert exited with {}: stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );

    let cert_hex = String::from_utf8(output.stdout)
        .expect("yip-ca stdout was not utf8")
        .trim()
        .to_string();
    let cert_bytes = hex_decode(&cert_hex);
    let cert = Cert::decode(&cert_bytes).expect("emitted cert decodes");

    let member_pubkey: [u8; 32] = hex_decode(&member_hex).try_into().unwrap();
    let member_sign_pubkey: [u8; 32] = hex_decode(&member_sign_hex).try_into().unwrap();
    let network_id: [u8; 16] = hex_decode(&network_hex).try_into().unwrap();
    let ca_pub: [u8; 32] = hex_decode(&ca_public).try_into().unwrap();

    // Verify the cert is well-formed
    assert_eq!(cert.version, 1);
    assert_eq!(cert.member_pubkey, member_pubkey);
    assert_eq!(cert.member_sign_pubkey, member_sign_pubkey);
    assert_eq!(cert.network_id, network_id);
    assert_eq!(cert.not_after - cert.not_before, 30 * 86400);

    // Verify the cert signature is valid
    let now = now_secs();
    assert_eq!(
        verify_cert(&cert, &[ca_pub], &network_id, &member_pubkey, now, 0),
        Ok(())
    );
}

/// No subcommand prints the usage, which documents the roots file's optional
/// third column (a root's ML-KEM public key, #513).
#[test]
fn no_subcommand_prints_usage_with_the_roots_file_format() {
    let output = Command::new(env!("CARGO_BIN_EXE_yip-ca"))
        .output()
        .expect("failed to spawn yip-ca");
    assert!(!output.status.success());
    let err = String::from_utf8_lossy(&output.stderr);
    assert!(
        err.contains("usage: yip-ca <genkey|sign-cert|show-cert|sign-roots"),
        "{err}"
    );
    assert!(
        err.contains("<pubkey hex> <ip:port> [<pq_public hex>]"),
        "{err}"
    );
}

/// Re-issuing a named member's cert offline keeps its rank for the name:
/// `show-cert` prints the first issue time and `--first-issued` carries it
/// over. Without the flag the output says the cert counts as new.
#[test]
fn an_offline_re_issue_keeps_the_first_issue_time() {
    let key = genkey();
    let (member, sign, net) = ("11".repeat(32), "22".repeat(32), "33".repeat(16));
    let sign_cert = |extra: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_yip-ca"))
            .args(["sign-cert", "--member", &member, "--member-sign", &sign])
            .args(["--network", &net, "--days", "30", "--device-name", "web"])
            .args(["--ca-private", &key.ca_private])
            .args(extra)
            .output()
            .expect("yip-ca runs")
    };
    let decode = |out: &std::process::Output| {
        assert!(out.status.success(), "{out:?}");
        let hex = String::from_utf8(out.stdout.clone()).unwrap();
        Cert::decode(&hex_decode(hex.trim())).expect("stdout is only the cert")
    };

    let out = sign_cert(&[]);
    let fresh = decode(&out);
    assert_eq!(fresh.first_issued(), Some(fresh.not_before));
    let said = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(
        said.contains("counts as newly issued for device names"),
        "{said}"
    );

    let out = sign_cert(&["--first-issued", "1700000000"]);
    let kept = decode(&out);
    assert_eq!(kept.first_issued(), Some(1_700_000_000));
    assert!(kept.name_seniority() < fresh.name_seniority());
    let said = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(said.contains("2023-11-14"), "{said}");
    assert!(!said.contains("newly issued"), "{said}");

    let file = std::env::temp_dir().join(format!("yip-ca-first-issued-{}", std::process::id()));
    std::fs::write(&file, &out.stdout).unwrap();
    let shown = run(&["show-cert", "--cert", file.to_str().unwrap()]);
    let _ = std::fs::remove_file(&file);
    assert!(shown.contains("first_issued=1700000000\n"), "{shown}");

    let future = (now_secs() + 3_600).to_string();
    let out = sign_cert(&["--first-issued", &future]);
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(err.contains("after the certificate's start"), "{err}");
}
