#![forbid(unsafe_code)]

//! The short CLI entry point. Policy assertions are local and work without
//! a daemon or controller. Other commands belong to the sibling yipd.

use std::ffi::OsString;
use std::io;
use std::path::Path;
use std::process::{Command, ExitCode};

fn main() -> ExitCode {
    match run(std::env::args_os().skip(1).collect()) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("yip: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: Vec<OsString>) -> io::Result<ExitCode> {
    if args.first().is_some_and(|a| a == "policy") {
        let [_, action, file] = args.as_slice() else {
            return Err(io::Error::other("usage: yip policy test <policy.json>"));
        };
        if action != "test" {
            return Err(io::Error::other("usage: yip policy test <policy.json>"));
        }
        let bytes = std::fs::read(Path::new(file))?;
        let policy = yip_proto::policy::Policy::parse(&bytes).map_err(io::Error::other)?;
        if policy.test_count() == 0 {
            return Err(io::Error::other("policy has no assertions"));
        }
        println!("{} policy assertions passed", policy.test_count());
        return Ok(ExitCode::SUCCESS);
    }
    let sibling =
        std::env::current_exe()?.with_file_name(format!("yipd{}", std::env::consts::EXE_SUFFIX));
    let mut daemon = Command::new(sibling);
    daemon.args(args);
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        Err(daemon.exec())
    }
    #[cfg(not(unix))]
    {
        let status = daemon.status()?;
        Ok(ExitCode::from(
            status
                .code()
                .and_then(|c| u8::try_from(c).ok())
                .unwrap_or(1),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_dispatch_distinguishes_invalid_invocations_and_missing_assertions() {
        let sample = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/grants.json");
        let invoke =
            |action: &str, path: &Path| run(vec!["policy".into(), action.into(), path.into()]);
        assert_eq!(invoke("test", &sample).unwrap(), ExitCode::SUCCESS);
        assert!(invoke("apply", &sample)
            .unwrap_err()
            .to_string()
            .contains("usage:"));
        assert!(run(vec!["policy".into()])
            .unwrap_err()
            .to_string()
            .contains("usage:"));
        let empty =
            std::env::temp_dir().join(format!("yip-empty-policy-{}.json", std::process::id()));
        std::fs::write(&empty, r#"{"grants":[]}"#).unwrap();
        let err = invoke("test", &empty).unwrap_err();
        std::fs::remove_file(empty).unwrap();
        assert!(err.to_string().contains("no assertions"));
    }

    #[test]
    fn missing_sibling_daemon_is_a_failure() {
        // Cargo places unit tests alongside hashed test executables. Only
        // invoke the entry point if this directory has no runnable daemon.
        let sibling = std::env::current_exe()
            .unwrap()
            .with_file_name(format!("yipd{}", std::env::consts::EXE_SUFFIX));
        assert!(
            !sibling.try_exists().unwrap(),
            "expected an isolated test binary directory"
        );
        assert_eq!(main(), ExitCode::FAILURE);
    }
}
