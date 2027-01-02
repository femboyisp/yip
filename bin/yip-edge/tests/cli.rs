use std::process::Command;

#[test]
fn help_and_invalid_config_do_not_start_the_service() {
    for flag in ["--help", "-h"] {
        let output = Command::new(env!("CARGO_BIN_EXE_yip-edge"))
            .arg(flag)
            .output()
            .unwrap();
        assert!(output.status.success());
        assert_eq!(output.stdout, b"Usage: yip-edge CONFIG.json\n");
    }
    for args in [vec![], vec!["missing-config.json"], vec!["a", "b"]] {
        let output = Command::new(env!("CARGO_BIN_EXE_yip-edge"))
            .args(args)
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
    }
}
