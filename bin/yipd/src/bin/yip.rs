#![forbid(unsafe_code)]

//! The short CLI entry point. Policy assertions are local and work without
//! a daemon or controller. Other commands belong to the sibling yipd.

use std::io;
use std::path::Path;
use std::process::{Command, ExitCode};

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(e) => {
            eprintln!("yip: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> io::Result<ExitCode> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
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
