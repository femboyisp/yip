//! Stub BERT socket for non-Unix targets (Windows).

use std::io;
use std::net::{SocketAddr, UdpSocket};

/// Checksum mode for BERT sockets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Checksum {
    Lite { coverage: u16 },
    Zero,
}

/// Open a BERT UDP socket (not yet supported on Windows).
pub fn open(_bind: SocketAddr, _mode: Checksum) -> io::Result<UdpSocket> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "BERT raw-checksum sockets are not supported on Windows yet",
    ))
}
