use std::process::Command;

#[test]
fn policy_test_requires_true_assertions_and_never_needs_a_daemon() {
    let path = std::env::temp_dir().join(format!("yip-policy-{}.json", std::process::id()));
    let invoke = |action: &str| {
        Command::new(env!("CARGO_BIN_EXE_yip"))
            .args(["policy", action])
            .arg(&path)
            .output()
            .unwrap()
    };
    let sample = include_str!("../../../examples/grants.json");
    std::fs::write(&path, sample).unwrap();
    let good = invoke("test");
    assert!(
        good.status.success(),
        "{}",
        String::from_utf8_lossy(&good.stderr)
    );
    assert!(String::from_utf8_lossy(&good.stdout).contains("4 policy assertions passed"));
    assert!(!invoke("apply").status.success());
    std::fs::write(&path, sample.replace("\"allow\": false", "\"allow\": true")).unwrap();
    let bad = invoke("test");
    assert!(!bad.status.success());
    assert!(String::from_utf8_lossy(&bad.stderr).contains("assertion"));
    std::fs::write(&path, r#"{"grants":[]}"#).unwrap();
    let empty = invoke("test");
    assert!(!empty.status.success());
    assert!(String::from_utf8_lossy(&empty.stderr).contains("no assertions"));
    std::fs::remove_file(path).unwrap();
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
