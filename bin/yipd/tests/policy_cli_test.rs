use std::process::Command;

#[test]
fn policy_test_requires_true_assertions_and_never_needs_a_daemon() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let invoke = |action: &str, path: &str| {
        Command::new(env!("CARGO_BIN_EXE_yip"))
            .args(["policy", action])
            .arg(root.join(path))
            .output()
            .unwrap()
    };
    let sample = "../../examples/grants.json";
    let good = invoke("test", sample);
    assert!(
        good.status.success(),
        "{}",
        String::from_utf8_lossy(&good.stderr)
    );
    assert!(String::from_utf8_lossy(&good.stdout).contains("4 policy assertions passed"));
    assert!(!invoke("apply", sample).status.success());
    let bad = invoke("test", "tests/fixtures/failing-policy.json");
    assert!(!bad.status.success());
    assert!(String::from_utf8_lossy(&bad.stderr).contains("assertion"));
    let empty = invoke("test", "tests/fixtures/empty-policy.json");
    assert!(!empty.status.success());
    assert!(String::from_utf8_lossy(&empty.stderr).contains("no assertions"));
}

#[test]
fn non_policy_commands_forward_arguments_to_the_sibling_daemon() {
    let version = |bin: &str| Command::new(bin).arg("--version").output().unwrap();
    let direct = version(env!("CARGO_BIN_EXE_yipd"));
    let forwarded = version(env!("CARGO_BIN_EXE_yip"));
    assert!(direct.status.success());
    assert_eq!(forwarded.status, direct.status);
    assert_eq!(forwarded.stdout, direct.stdout);
    assert_eq!(forwarded.stderr, direct.stderr);
}
