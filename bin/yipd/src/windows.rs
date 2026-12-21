//! yipd on Windows, as far as it goes today (#408): the config is parsed,
//! the control server listens on its named pipe, and the Wintun adapter is
//! opened. The data plane (peers, the tunnel itself) is not ported yet, so
//! every control command that needs it is answered with an error saying
//! so, and the daemon otherwise waits.

use std::path::PathBuf;

use crate::config::Config;
use crate::control::{ControlHandle, DEFAULT_CONTROL_PIPE};

/// Where `wintun.dll` is loaded from, if not the DLL search path.
pub const WINTUN_DLL_ENV: &str = "YIP_WINTUN_DLL";

/// The pipe `config` asks for, else `\\.\pipe\yipd` (yip-client's
/// default): unlike the Unix socket, the pipe is always served, as it is
/// the only way to reach the daemon.
pub fn control_pipe(config: &Config) -> PathBuf {
    config
        .control_socket
        .clone()
        .unwrap_or_else(|| PathBuf::from(DEFAULT_CONTROL_PIPE))
}

/// Start the daemon from a parsed config: refuse what Windows cannot do
/// yet, then [`run`].
pub fn start(config: Config) -> std::io::Result<()> {
    if config.control_url.is_some() {
        return Err(unsupported("a controller (`control_url`)"));
    }
    run(config)
}

/// The error for something yipd cannot do on Windows yet.
pub fn unsupported(what: &str) -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        format!("{what} is not supported on Windows yet"),
    )
}

/// Run the daemon: bind the control pipe, open the Wintun adapter named
/// after the config's `device`, and serve control clients until killed.
pub fn run(config: Config) -> std::io::Result<()> {
    let pipe = control_pipe(&config);
    let control = ControlHandle::bind_configured(&pipe, &config.control_roles)?;
    eprintln!("yipd: control: listening on {}", pipe.display());
    let dll = std::env::var_os(WINTUN_DLL_ENV).map(PathBuf::from);
    let device = yip_windows::device::WintunDevice::open(dll.as_deref(), &config.device)?;
    eprintln!(
        "yipd: opened Wintun adapter {} (index {})",
        device.name().unwrap_or_else(|_| config.device.clone()),
        device
            .index()
            .map_or_else(|_| "?".into(), |i| i.to_string()),
    );
    eprintln!(
        "yipd: the data plane is not yet supported on Windows: no peers will connect; \
         the control pipe answers hello/subscribe and refuses everything else"
    );
    control.serve_without_dataplane(&|| false);
    let _ = device.shutdown();
    Ok(())
}
