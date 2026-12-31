//! AF_XDP is Linux-only. Off Linux this module keeps the names the daemon
//! uses, so it builds unchanged, but nothing here can be opened:
//! [`open_xdp_data_path`] always fails with `Unsupported`, and the daemon
//! stays on the kernel UDP socket, as it does on Linux when AF_XDP will not
//! come up. [`XdpPath`] and [`XdpDataPath`] cannot be built at all.
//!
//! The plain data types ([`XdpCounters`], [`XdpStatistics`],
//! [`XskQueueConfig`], [`XskBindMode`], [`NextHopEvent`]) mirror the Linux
//! module's, as `yipctl xdp status` reads them.
//!
//! On FreeBSD, netmap(4) would be the later kernel-bypass option.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::RawFd;
use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};
use std::sync::Arc;

use crate::batch::ReceivedDatagram;
use crate::poll::{EgressDatagram, GsoScratch};
use crate::MAX_WIRE_DATAGRAM;

/// Default UMEM chunk size in bytes, as on Linux.
pub const UMEM_CHUNK_SIZE: usize = 2048;

/// Headroom left before each received frame, as on Linux.
pub const XSK_FRAME_HEADROOM: usize = 256;

/// A shard's free-chunk gauge before its open path has published (#564).
pub const FREE_UNPUBLISHED: u64 = u64::MAX;
/// [`XdpCounters::program_state`]: not checked yet.
pub const PROGRAM_UNKNOWN: u8 = 0;
/// [`XdpCounters::program_state`]: the open program is attached.
pub const PROGRAM_ATTACHED: u8 = 1;
/// [`XdpCounters::program_state`]: the open program is not attached any more.
pub const PROGRAM_GONE: u8 = 2;

/// Maximum time spent retrying busy queue binds at daemon startup.
pub const STARTUP_BIND_DEADLINE: std::time::Duration = std::time::Duration::from_secs(10);

/// Retry parameters for busy AF_XDP queue binds.
#[derive(Debug, Clone, Copy)]
pub struct BusyRetry {
    /// Calls in all, the first included.
    pub tries: u32,
    /// Wait between calls.
    pub pause: std::time::Duration,
    /// No call starts after this, whatever `tries` is left.
    pub deadline: Option<std::time::Instant>,
}

impl BusyRetry {
    /// Startup: about a second per queue.
    pub const STARTUP: Self = Self {
        tries: 10,
        pause: std::time::Duration::from_millis(100),
        deadline: None,
    };

    /// The same with one call only.
    pub fn once(&self) -> Self {
        Self { tries: 1, ..*self }
    }
}

/// Why a TX ring stalled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TxStallCause {
    /// A hard error from the TX kick.
    KickError(String),
    /// The kernel held a chunk past the stall threshold.
    NoProgress,
}

/// A TX ring state transition reported by [`XdpPath::drain_tx_notes`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TxRingNote {
    /// New datagrams go on the kernel socket for a while.
    Stalled {
        /// Queue id.
        queue: u32,
        /// Why it stalled.
        cause: TxStallCause,
        /// Datagrams left with the kernel.
        stranded: u64,
    },
    /// The ring completed frames again after a noted stall.
    Draining {
        /// Queue id.
        queue: u32,
    },
    /// All TX chunks were written off.
    ChunksLost {
        /// Queue id.
        queue: u32,
        /// Chunks lost.
        chunks: u64,
    },
}

/// Linux netlink / ethtool next-hop helpers (unsupported off Linux).
pub mod nexthop {
    use std::io;

    /// Driver name of `ifname` (Linux-only).
    pub fn driver_name(_ifname: &str) -> io::Result<String> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "AF_XDP is only supported on Linux",
        ))
    }

    /// Attached XDP program ids on interface `idx` (Linux-only).
    pub fn xdp_prog_ids(_idx: u32) -> io::Result<Vec<u32>> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "AF_XDP is only supported on Linux",
        ))
    }
}

/// Nothing: what an [`XdpPath`] would need to exist.
#[derive(Debug, Clone, Copy)]
enum Never {}

/// Kernel drop counters of an AF_XDP socket.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct XdpStatistics {
    /// Packets dropped for reasons other than RX ring being full.
    pub rx_dropped: u64,
    /// Descriptors with invalid chunk address or length received in RX ring.
    pub rx_invalid_descs: u64,
    /// Descriptors with invalid chunk address or length submitted to TX ring.
    pub tx_invalid_descs: u64,
    /// Packets dropped because the RX ring was full.
    pub rx_ring_full: u64,
    /// Packets dropped because the UMEM fill ring was empty.
    pub rx_fill_ring_empty_descs: u64,
    /// Packets dropped because the TX ring was empty.
    pub tx_ring_empty_descs: u64,
}

/// The operational mode for AF_XDP binding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XskBindMode {
    /// Hardware/driver zero-copy mode directly to NIC ring.
    ZeroCopy,
    /// Kernel copy mode.
    Copy,
    /// Standard recvmmsg/sendmmsg socket I/O.
    FallbackRecvmmsg,
}

impl std::fmt::Display for XskBindMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ZeroCopy => write!(f, "zero-copy"),
            Self::Copy => write!(f, "copy"),
            Self::FallbackRecvmmsg => write!(f, "fallback-recvmmsg"),
        }
    }
}

/// Sizes for one AF_XDP queue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XskQueueConfig {
    /// Entries in each of the four rings (a power of two).
    pub ring_size: u32,
    /// UMEM chunk size (a power of two, 2048 to the page size).
    pub chunk_size: usize,
}

impl Default for XskQueueConfig {
    fn default() -> Self {
        Self {
            ring_size: 2048,
            chunk_size: 4096,
        }
    }
}

impl XskQueueConfig {
    /// The longest frame a chunk takes on receive.
    pub fn max_rx_frame(&self) -> usize {
        self.chunk_size - XSK_FRAME_HEADROOM
    }
}

/// AF_XDP data path counters (all zero here: there is no data path).
#[derive(Debug, Default)]
pub struct XdpCounters {
    /// Datagrams received on the AF_XDP path.
    pub rx_packets: AtomicU64,
    /// Bytes received on the AF_XDP path.
    pub rx_bytes: AtomicU64,
    /// Datagrams sent on the AF_XDP path.
    pub tx_packets: AtomicU64,
    /// Bytes sent on the AF_XDP path.
    pub tx_bytes: AtomicU64,
    /// Datagrams received on the kernel socket.
    pub rx_kernel: AtomicU64,
    /// Datagrams sent on the kernel socket.
    pub tx_kernel: AtomicU64,
    /// Frames that did not parse.
    pub rx_malformed: AtomicU64,
    /// Frames with a bad UDP checksum.
    pub rx_bad_checksum: AtomicU64,
    /// Frames with a martian source/destination address.
    pub rx_martian: AtomicU64,
    /// Multi-buffer frames received.
    pub rx_multi_buffer: AtomicU64,
    /// Multi-buffer frames sent.
    pub tx_multi_buffer: AtomicU64,
    /// Frames not addressed to this host.
    pub rx_not_local: AtomicU64,
    /// Datagrams that found the TX ring full.
    pub tx_ring_full: AtomicU64,
    /// Datagrams sent on the kernel socket while the TX ring was stalled.
    pub tx_stalled: AtomicU64,
    /// Frames that could not be built.
    pub tx_build_errors: AtomicU64,
    /// Send errors.
    pub tx_errors: AtomicU64,
    /// Per shard, the kernel's [`XdpStatistics`] in field order.
    pub kernel: Vec<[AtomicU64; 6]>,
    /// Counters from sockets closed during a mode switch.
    pub kernel_closed: [AtomicU64; 6],
    /// Free UMEM chunks per shard (gauge).
    pub free_chunks: Vec<AtomicU64>,
    /// Whether the open XDP program is still attached.
    program: AtomicU8,
}

impl XdpCounters {
    /// Counters for `shards` shards.
    pub fn new(shards: usize) -> Self {
        Self {
            kernel: (0..shards).map(|_| Default::default()).collect(),
            free_chunks: (0..shards)
                .map(|_| AtomicU64::new(FREE_UNPUBLISHED))
                .collect(),
            ..Default::default()
        }
    }

    /// Whether the open program is still attached (`PROGRAM_*`).
    pub fn program_state(&self) -> u8 {
        self.program.load(Ordering::Relaxed)
    }

    /// Record whether the open program is still attached (`PROGRAM_*`).
    pub fn set_program_state(&self, state: u8) {
        self.program.store(state, Ordering::Relaxed);
    }

    /// Total free UMEM chunks across shards (`None` if any shard has not published).
    pub fn free_chunks_total(&self) -> Option<u64> {
        if self.free_chunks.is_empty() {
            return None;
        }
        self.free_chunks
            .iter()
            .map(|f| f.load(Ordering::Relaxed))
            .try_fold(0u64, |sum, v| {
                (v != FREE_UNPUBLISHED).then(|| sum.saturating_add(v))
            })
    }

    /// The kernel counters summed over every shard.
    pub fn kernel_totals(&self) -> XdpStatistics {
        let mut t: [u64; 6] =
            std::array::from_fn(|i| self.kernel_closed[i].load(Ordering::Relaxed));
        for s in &self.kernel {
            for (acc, v) in t.iter_mut().zip(s.iter()) {
                *acc += v.load(Ordering::Relaxed);
            }
        }
        XdpStatistics {
            rx_dropped: t[0],
            rx_invalid_descs: t[1],
            tx_invalid_descs: t[2],
            rx_ring_full: t[3],
            rx_fill_ring_empty_descs: t[4],
            tx_ring_empty_descs: t[5],
        }
    }
}

/// A change in how a destination is reached.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NextHopEvent {
    /// Frames to `dst` go to `mac` (through `via`, or on-link), from `src`.
    Resolved {
        /// The destination.
        dst: IpAddr,
        /// The gateway, if not on-link.
        via: Option<IpAddr>,
        /// The next hop's MAC address.
        mac: [u8; 6],
        /// The source address.
        src: IpAddr,
    },
    /// `dst` cannot be reached through AF_XDP yet.
    Unresolved {
        /// The destination.
        dst: IpAddr,
        /// Why not.
        reason: String,
    },
}

/// A shard's AF_XDP queues. Cannot be built here.
pub struct XdpPath {
    never: Never,
}

impl XdpPath {
    /// The AF_XDP socket fds.
    pub fn fds(&self) -> Vec<RawFd> {
        match self.never {}
    }

    /// The RX queue ids.
    pub fn queue_ids(&self) -> Vec<u32> {
        match self.never {}
    }

    /// Whether the shard has any queue.
    pub fn has_queues(&self) -> bool {
        match self.never {}
    }

    /// The shared counters.
    pub fn counters(&self) -> &Arc<XdpCounters> {
        match self.never {}
    }

    /// Next-hop changes since the last call.
    pub fn drain_events(&mut self) -> std::vec::Drain<'_, NextHopEvent> {
        match self.never {}
    }

    /// Whether a receive ring holds frames.
    pub fn rx_ready(&mut self) -> bool {
        match self.never {}
    }

    /// Whether frames wait to leave.
    pub fn tx_pending(&mut self) -> bool {
        match self.never {}
    }

    /// Copy the kernel's counters into [`XdpCounters`].
    pub fn publish_kernel_stats(&mut self) {
        match self.never {}
    }

    /// Receive datagrams into `bufs`.
    pub fn recv_into(
        &mut self,
        _bufs: &mut [[u8; MAX_WIRE_DATAGRAM]],
        _out: &mut [ReceivedDatagram],
    ) -> usize {
        match self.never {}
    }

    /// Send `tx`.
    pub fn send(
        &mut self,
        _tx: &mut Vec<EgressDatagram>,
        _fallback_fd: RawFd,
        _gso: &mut GsoScratch,
    ) -> io::Result<()> {
        match self.never {}
    }

    /// Return completed TX chunks.
    pub fn service(&mut self) {
        match self.never {}
    }

    /// Stop submitting new TX frames while draining in-flight chunks.
    pub fn drain(&mut self) {
        match self.never {}
    }

    /// Whether any sent frame is still awaiting completion.
    pub fn tx_in_flight(&mut self) -> bool {
        match self.never {}
    }

    /// Pending TX ring stall/recovery notes since the last call.
    pub fn drain_tx_notes(&mut self) -> Vec<TxRingNote> {
        match self.never {}
    }
}

/// The next-hop monitor of an [`XdpDataPath`].
pub struct XdpMonitor {
    _private: (),
}

/// An opened AF_XDP data path. Cannot be built here: no
/// [`crate::bpf::XdpRedirectFilter`] can.
pub struct XdpDataPath {
    /// Each shard's path.
    pub paths: Vec<XdpPath>,
    /// The attached redirect program.
    pub filter: crate::bpf::XdpRedirectFilter,
    /// The next-hop monitor thread.
    pub monitor: XdpMonitor,
    /// The interface's index when it was opened.
    pub ifindex: u32,
    /// The bind mode the queues came up in.
    pub bound_mode: XskBindMode,
    /// Queues bound in zero-copy mode.
    pub zero_copy_queues: Vec<u32>,
    /// Frames sent per kick.
    pub tx_budget: u32,
    /// Queues bound.
    pub queues: u32,
    /// Every socket was bound with `XDP_USE_SG`.
    pub multi_buffer: bool,
    /// The sockets were bound with `XDP_USE_NEED_WAKEUP`.
    pub need_wakeup: bool,
    /// Why zero-copy was refused, if it was tried.
    pub zero_copy_refused: Option<String>,
    /// The shared counters.
    pub counters: Arc<XdpCounters>,
    /// Queue sizes.
    pub cfg: XskQueueConfig,
}

/// Whether `sock` is an IPv6 socket that takes no IPv4.
pub fn socket_is_v6only(sock: &std::net::UdpSocket) -> bool {
    use std::os::fd::AsRawFd;
    let mut v: libc::c_int = 0;
    let mut len = libc::socklen_t::try_from(std::mem::size_of::<libc::c_int>())
        .expect("size_of::<c_int>() fits socklen_t");
    // SAFETY: `v` and `len` are live locals of the sizes passed; getsockopt
    // writes at most `len` bytes into `v`.
    let rc = unsafe {
        libc::getsockopt(
            sock.as_raw_fd(),
            libc::IPPROTO_IPV6,
            libc::IPV6_V6ONLY,
            std::ptr::addr_of_mut!(v).cast::<libc::c_void>(),
            &raw mut len,
        )
    };
    rc == 0 && v != 0
}

/// AF_XDP is Linux-only: always `Unsupported`.
pub fn open_xdp_data_path(
    _ifname: &str,
    _shards: usize,
    _mode: Option<&str>,
    _attach_flags: u32,
    _listen: SocketAddr,
    _v6only: bool,
    _cfg: XskQueueConfig,
) -> io::Result<XdpDataPath> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "AF_XDP is only supported on Linux",
    ))
}

/// AF_XDP is Linux-only: always `Unsupported`.
#[expect(
    clippy::too_many_arguments,
    reason = "mirrors the Linux open_xdp_data_path_counting signature"
)]
pub fn open_xdp_data_path_counting(
    _ifname: &str,
    _shards: usize,
    _mode: Option<&str>,
    _attach_flags: u32,
    _listen: SocketAddr,
    _v6only: bool,
    _cfg: XskQueueConfig,
    _counters: Arc<XdpCounters>,
    _retry: &BusyRetry,
    _stop: &dyn Fn() -> bool,
) -> io::Result<XdpDataPath> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "AF_XDP is only supported on Linux",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_data_path_never_opens() {
        let e = open_xdp_data_path(
            "lo0",
            1,
            None,
            0,
            "127.0.0.1:0".parse().unwrap(),
            false,
            XskQueueConfig::default(),
        )
        .err()
        .unwrap();
        assert_eq!(e.kind(), io::ErrorKind::Unsupported);
    }

    #[test]
    fn counters_sum_over_shards() {
        let c = XdpCounters::new(2);
        c.kernel[0][0].store(3, Ordering::Relaxed);
        c.kernel[1][0].store(4, Ordering::Relaxed);
        c.kernel[1][5].store(1, Ordering::Relaxed);
        let t = c.kernel_totals();
        assert_eq!(t.rx_dropped, 7);
        assert_eq!(t.tx_ring_empty_descs, 1);
        assert_eq!(XskQueueConfig::default().max_rx_frame(), 4096 - 256);
        assert_eq!(XskBindMode::ZeroCopy.to_string(), "zero-copy");
    }

    #[test]
    fn a_v4_socket_is_not_v6only() {
        let s = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        assert!(!socket_is_v6only(&s));
    }
}
