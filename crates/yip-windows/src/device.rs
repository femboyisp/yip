//! Wintun adapters: the Windows counterpart of a Linux TUN device.
//!
//! `wintun.dll` is not shipped in this crate; it is loaded from the path
//! given, or else found the usual way (next to the executable first).

use std::io;
use std::path::Path;
use std::sync::Arc;

/// An open Wintun adapter with a running session.
pub struct WintunDevice {
    adapter: Arc<wintun::Adapter>,
    session: Arc<wintun::Session>,
}

/// The adapter type Wintun shows for yip's adapters.
const TUNNEL_TYPE: &str = "yip";

fn err(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(format!("wintun: {e}"))
}

impl WintunDevice {
    /// Load `wintun.dll` (from `dll`, else the DLL search path), open the
    /// adapter called `name` or create it, and start a session on it.
    /// Needs Administrator rights.
    pub fn open(dll: Option<&Path>, name: &str) -> io::Result<Self> {
        // SAFETY: loading wintun.dll runs its initialisation code; it is
        // the signed library from wintun.net, which the caller (an
        // administrator's service) chose to install.
        let wintun = unsafe {
            match dll {
                Some(path) => wintun::load_from_path(path),
                None => wintun::load(),
            }
        }
        .map_err(|e| err(format!("cannot load wintun.dll: {e}")))?;
        let adapter = match wintun::Adapter::open(&wintun, name) {
            Ok(a) => a,
            Err(_) => wintun::Adapter::create(&wintun, name, TUNNEL_TYPE, None).map_err(err)?,
        };
        let session = Arc::new(
            adapter
                .start_session(wintun::MAX_RING_CAPACITY)
                .map_err(err)?,
        );
        Ok(Self { adapter, session })
    }

    /// The adapter's name.
    pub fn name(&self) -> io::Result<String> {
        self.adapter.get_name().map_err(err)
    }

    /// The adapter's interface index.
    pub fn index(&self) -> io::Result<u32> {
        self.adapter.get_adapter_index().map_err(err)
    }

    /// Stop the session; reads in progress return.
    pub fn shutdown(&self) -> io::Result<()> {
        self.session.shutdown().map_err(err)
    }
}
