//! Portable signal state for non-Unix targets (Windows).

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};

/// Maximum seconds to wait for clean shutdown.
pub const STOP_LIMIT_SECS: u32 = 45;

static STOP: AtomicBool = AtomicBool::new(false);

/// True once a stop has been requested.
pub fn stop_requested() -> bool {
    STOP.load(Ordering::Acquire)
}

/// Request shutdown.
pub fn request_stop() {
    STOP.store(true, Ordering::Release);
}

/// SIGHUP reload check (no-op on Windows).
pub fn reload_on_hup(_flag: &'static AtomicBool) -> io::Result<()> {
    Ok(())
}

/// Signal handler install (no-op on Windows; Ctrl-C is installed in `yip-windows`).
pub fn install() -> io::Result<()> {
    Ok(())
}
