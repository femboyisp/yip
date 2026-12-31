//! L3 (TUN) and L2 (TAP) tunnel endpoints behind one trait. Real device
//! I/O lands in M4; this milestone fixes the public surface.
//!
//! Linux opens `/dev/net/tun`; FreeBSD and OpenBSD open `tun(4)` (see the
//! `bsd` module, L3 only).
#![deny(unsafe_op_in_unsafe_fn)]

#[cfg(all(target_os = "linux", target_env = "musl"))]
type IoctlReq = libc::c_int;
#[cfg(all(target_os = "linux", not(target_env = "musl")))]
type IoctlReq = libc::c_ulong;

#[cfg(any(target_os = "freebsd", target_os = "openbsd", target_os = "macos"))]
mod bsd;
#[cfg(any(target_os = "freebsd", target_os = "openbsd", target_os = "macos"))]
pub use bsd::af_frame;

/// Destroy the interface `name` (FreeBSD), best effort: for a process ending
/// on a signal, which skips the device's own drop
/// ([`TunTap::destroyed_on_close`] names the interface).
#[cfg(target_os = "freebsd")]
pub fn destroy_interface(name: &str) {
    bsd::destroy(name);
}

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

#[cfg(target_os = "linux")]
const TUN_PATH: &str = "/dev/net/tun";
#[cfg(target_os = "linux")]
const IFF_TUN: libc::c_short = 0x0001;
#[cfg(target_os = "linux")]
const IFF_TAP: libc::c_short = 0x0002;
/// Support multiple independent queue file descriptors for the same interface.
#[cfg(target_os = "linux")]
const IFF_MULTI_QUEUE: libc::c_short = 0x0100;
#[cfg(target_os = "linux")]
const IFF_NO_PI: libc::c_short = 0x1000;
/// Prefix every TUN read/write with a `virtio_net_hdr` (GSO/GRO framing).
#[cfg(target_os = "linux")]
const IFF_VNET_HDR: libc::c_short = 0x4000;
// _IOW('T', 202, int) on Linux.
#[cfg(target_os = "linux")]
const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
// _IOW('T', 208, unsigned int) on Linux.
#[cfg(target_os = "linux")]
const TUNSETOFFLOAD: libc::c_ulong = 0x4004_54d0;
// _IOW('T', 216, int) on Linux.
pub const TUNSETVNETHDRSZ: libc::c_ulong = 0x4004_54d8;
/// Alias for `TUNSETVNETHDRSZ`.
pub const TUNSETVNETHDR: libc::c_ulong = TUNSETVNETHDRSZ;
pub const TUN_F_CSUM: libc::c_uint = 0x01;
pub const TUN_F_TSO4: libc::c_uint = 0x02;
pub const TUN_F_TSO6: libc::c_uint = 0x04;
pub const TUN_F_USO4: libc::c_uint = 0x20;
pub const TUN_F_USO6: libc::c_uint = 0x40;

/// Length (bytes) of the `virtio_net_hdr` prefix on every TUN read/write when
/// [`TunTap::vnet_hdr_len`] is `Some`. Kept as its own constant (rather than
/// depending on `yip-io`) so `yip-device` has no dependency on `yip-io`.
pub const VNET_HDR_LEN: usize = 10;

/// Errors creating or configuring a tunnel device.
#[derive(Debug, thiserror::Error)]
pub enum DeviceError {
    /// Interface name does not fit in `IFNAMSIZ` (including the NUL terminator).
    #[error("interface name too long")]
    NameTooLong,
    /// Underlying OS error (open / ioctl / read / write).
    #[error("device io error: {0}")]
    Io(#[from] io::Error),
}

/// Encode an interface name into a NUL-padded `IFNAMSIZ` buffer.
fn encode_ifname(name: &str) -> Result<[u8; libc::IFNAMSIZ], DeviceError> {
    let bytes = name.as_bytes();
    if bytes.len() >= libc::IFNAMSIZ {
        return Err(DeviceError::NameTooLong);
    }
    let mut buf = [0u8; libc::IFNAMSIZ];
    buf[..bytes.len()].copy_from_slice(bytes);
    Ok(buf)
}

/// Decode a NUL-padded `IFNAMSIZ` buffer into a `String`.
#[cfg(any(target_os = "linux", target_os = "freebsd", target_os = "macos"))]
fn decode_ifname(buf: &[u8; libc::IFNAMSIZ]) -> Result<String, DeviceError> {
    let nul_pos = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    let s = std::str::from_utf8(&buf[..nul_pos])
        .map_err(|e| DeviceError::Io(io::Error::new(io::ErrorKind::InvalidData, e)))?;
    Ok(s.to_owned())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OffloadMode {
    /// Full TCP and UDP GSO/GRO offload (Linux 6.2+).
    FullUso,
    /// TCP-only GSO/GRO offload (Linux 3.x - 6.1).
    FullTso,
    /// L4 Checksum offload only.
    CsumOnly,
}

impl OffloadMode {
    #[inline]
    pub fn has_uso(&self) -> bool {
        matches!(self, Self::FullUso)
    }
}

#[cfg(target_os = "linux")]
fn negotiate_offload(fd: std::os::fd::RawFd) -> Option<OffloadMode> {
    // 1. Try FullUso: CSUM | TSO4 | TSO6 | USO4 | USO6 (Linux 6.2+)
    // SAFETY: `fd` is a valid open /dev/net/tun fd on which TUNSETIFF (with IFF_VNET_HDR)
    // just succeeded. TUNSETOFFLOAD takes its flags as an integer argument passed by value.
    let full_uso = unsafe {
        libc::ioctl(
            fd,
            TUNSETOFFLOAD as IoctlReq,
            libc::c_ulong::from(TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6 | TUN_F_USO4 | TUN_F_USO6),
        )
    };
    if full_uso == 0 {
        return Some(OffloadMode::FullUso);
    }

    // 2. Fall back to FullTso: CSUM | TSO4 | TSO6 (Linux 3.x - 6.1)
    // SAFETY: same rationale as the previous TUNSETOFFLOAD call.
    let full_tso = unsafe {
        libc::ioctl(
            fd,
            TUNSETOFFLOAD as IoctlReq,
            libc::c_ulong::from(TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6),
        )
    };
    if full_tso == 0 {
        return Some(OffloadMode::FullTso);
    }

    // 3. Fall back to CsumOnly: CSUM
    // SAFETY: same rationale as the previous TUNSETOFFLOAD call.
    let csum_only = unsafe {
        libc::ioctl(
            fd,
            TUNSETOFFLOAD as IoctlReq,
            libc::c_ulong::from(TUN_F_CSUM),
        )
    };
    if csum_only == 0 {
        return Some(OffloadMode::CsumOnly);
    }

    None
}

#[cfg(target_os = "linux")]
fn apply_offload(fd: std::os::fd::RawFd, mode: OffloadMode) -> Result<(), DeviceError> {
    let flags = match mode {
        OffloadMode::FullUso => {
            libc::c_ulong::from(TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6 | TUN_F_USO4 | TUN_F_USO6)
        }
        OffloadMode::FullTso => libc::c_ulong::from(TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6),
        OffloadMode::CsumOnly => libc::c_ulong::from(TUN_F_CSUM),
    };
    // SAFETY: `fd` is a valid open /dev/net/tun fd. TUNSETOFFLOAD takes its flags as an integer passed by value.
    let rc = unsafe { libc::ioctl(fd, TUNSETOFFLOAD as IoctlReq, flags) };
    if rc != 0 {
        return Err(DeviceError::Io(io::Error::last_os_error()));
    }
    Ok(())
}

/// Whether a device operates at L3 (IP) or L2 (Ethernet).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceKind {
    /// L3 IP tunnel (`/dev/net/tun`, TUN mode).
    Tun,
    /// L2 Ethernet tap (`/dev/net/tun`, TAP mode) with MAC learning.
    Tap,
}

/// A tunnel endpoint that yields and accepts inner frames. Implemented in M4.
pub trait Device {
    /// Whether this is an L3 (TUN) or L2 (TAP) device.
    fn kind(&self) -> DeviceKind;
    /// Read one inner frame into `buf`, returning its length.
    fn read_frame(&mut self, buf: &mut [u8]) -> std::io::Result<usize>;
    /// Write one inner frame, returning the number of bytes written.
    fn write_frame(&mut self, frame: &[u8]) -> std::io::Result<usize>;
}

#[cfg(target_os = "linux")]
/// Bring a network interface up (set IFF_UP | IFF_RUNNING).
///
/// Opens a temporary AF_INET socket to issue `SIOCGIFFLAGS` / `SIOCSIFFLAGS`.
fn bring_up(ifname: &[u8; libc::IFNAMSIZ]) -> Result<(), DeviceError> {
    // struct ifreq layout for SIOCGIFFLAGS / SIOCSIFFLAGS: name then ifr_flags (c_short).
    #[repr(C)]
    struct IfReqFlags {
        name: [u8; libc::IFNAMSIZ],
        flags: libc::c_short,
        _pad: [u8; 22],
    }
    let mut req = IfReqFlags {
        name: *ifname,
        flags: 0,
        _pad: [0; 22],
    };

    // `req` is a correctly-laid-out `ifreq` for SIOCGIFFLAGS / SIOCSIFFLAGS, exclusively
    // owned here. We check both ioctl return values and close the socket before returning.
    // SAFETY: socket(2) takes no pointers.
    let sock_fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
    if sock_fd.is_negative() {
        return Err(DeviceError::Io(io::Error::last_os_error()));
    }
    // SAFETY: `sock_fd` is a valid AF_INET socket; `req` is a valid `ifreq` the kernel
    // reads the name from and writes the flags into.
    let rc_get = unsafe { libc::ioctl(sock_fd, libc::SIOCGIFFLAGS as IoctlReq, &raw mut req) };
    let err = if rc_get == 0 {
        // FFI: libc exposes IFF_UP/IFF_RUNNING as c_int, but `ifreq.ifr_flags`
        // is c_short; the combined value (0x41) fits trivially.
        req.flags |= (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
        // SAFETY: as above; SIOCSIFFLAGS only reads `req`.
        let rc_set = unsafe { libc::ioctl(sock_fd, libc::SIOCSIFFLAGS as IoctlReq, &raw mut req) };
        let e = (rc_set != 0).then(io::Error::last_os_error);
        // SAFETY: `sock_fd` is open, owned here, and closed only once.
        unsafe { libc::close(sock_fd) };
        e
    } else {
        let e = io::Error::last_os_error();
        // SAFETY: `sock_fd` is open, owned here, and closed only once.
        unsafe { libc::close(sock_fd) };
        Some(e)
    };
    match err {
        Some(e) => Err(DeviceError::Io(e)),
        None => Ok(()),
    }
}

#[cfg(target_os = "linux")]
/// Set the MTU of a network interface via `SIOCSIFMTU`.
fn set_device_mtu(ifname: &[u8; libc::IFNAMSIZ], mtu: u32) -> Result<(), DeviceError> {
    #[repr(C)]
    struct IfReqMtu {
        name: [u8; libc::IFNAMSIZ],
        mtu: libc::c_int,
        _pad: [u8; 20],
    }
    let req = IfReqMtu {
        name: *ifname,
        mtu: mtu as libc::c_int,
        _pad: [0; 20],
    };

    // `req` is a correctly-laid-out `ifreq` for SIOCSIFMTU, exclusively owned here. We check
    // both socket creation and ioctl return values, and close `sock_fd` before returning.
    // SAFETY: socket(2) takes no pointers.
    let sock_fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
    if sock_fd.is_negative() {
        return Err(DeviceError::Io(io::Error::last_os_error()));
    }
    // SAFETY: `sock_fd` is a valid AF_INET socket; `req` is a valid `ifreq` the kernel
    // only reads.
    let rc = unsafe { libc::ioctl(sock_fd, libc::SIOCSIFMTU as IoctlReq, &req) };
    let err = (rc != 0).then(io::Error::last_os_error);
    // SAFETY: `sock_fd` is open, owned here, and closed only once.
    unsafe { libc::close(sock_fd) };
    match err {
        Some(e) => Err(DeviceError::Io(e)),
        None => Ok(()),
    }
}

#[cfg(target_os = "linux")]
/// Set the transmit queue length (txqueuelen) of a network interface via `SIOCSIFTXQLEN`.
fn set_device_tx_queue_len(ifname: &[u8; libc::IFNAMSIZ], qlen: u32) -> Result<(), DeviceError> {
    #[repr(C)]
    struct IfReqTxQLen {
        name: [u8; libc::IFNAMSIZ],
        qlen: libc::c_int,
        _pad: [u8; 20],
    }
    let req = IfReqTxQLen {
        name: *ifname,
        qlen: qlen as libc::c_int,
        _pad: [0; 20],
    };

    // `req` is a correctly-laid-out `ifreq` for SIOCSIFTXQLEN, exclusively owned here. We check
    // both socket creation and ioctl return values, and close `sock_fd` before returning.
    // SAFETY: socket(2) takes no pointers.
    let sock_fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
    if sock_fd.is_negative() {
        return Err(DeviceError::Io(io::Error::last_os_error()));
    }
    // SAFETY: `sock_fd` is a valid AF_INET socket; `req` is a valid `ifreq` the kernel
    // only reads.
    let rc = unsafe { libc::ioctl(sock_fd, libc::SIOCSIFTXQLEN as IoctlReq, &req) };
    let err = (rc != 0).then(io::Error::last_os_error);
    // SAFETY: `sock_fd` is open, owned here, and closed only once.
    unsafe { libc::close(sock_fd) };
    if let Some(e) = err {
        return Err(DeviceError::Io(e));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
// struct ifreq: name[IFNAMSIZ] then a union; we only set ifr_flags.
#[repr(C)]
struct IfReq {
    name: [u8; libc::IFNAMSIZ],
    flags: libc::c_short,
    _pad: [u8; 22],
}

/// A TUN (L3) or TAP (L2) tunnel device.
pub struct TunTap {
    /// Undone before `file` closes (fields drop in order).
    #[cfg(any(target_os = "freebsd", target_os = "openbsd", target_os = "macos"))]
    teardown: bsd::Teardown,
    file: std::fs::File,
    kind: DeviceKind,
    name: String,
    /// `Some(VNET_HDR_LEN)` iff `IFF_VNET_HDR` framing + kernel GSO/GRO
    /// offload are both active on this fd; `None` for a plain device.
    vnet_hdr_len: Option<usize>,
    /// The negotiated kernel offload mode (`Some`), or `None` if plain device.
    offload_mode: Option<OffloadMode>,
}

#[cfg(target_os = "linux")]
impl TunTap {
    /// Create a tunnel device of `kind` named `name`. Requires `CAP_NET_ADMIN`.
    ///
    /// When `want_vnet_hdr` is set, first attempts to open with `IFF_VNET_HDR`
    /// framing and kernel GSO/GRO offload (`TUNSETOFFLOAD`) enabled. If the
    /// kernel or driver doesn't support one of the two, this falls back
    /// transparently to a plain device (no vnet_hdr framing) with a fresh fd
    /// — see [`TunTap::vnet_hdr_len`] to check which mode was actually
    /// negotiated.
    pub fn create(
        name: &str,
        kind: DeviceKind,
        want_vnet_hdr: bool,
    ) -> Result<TunTap, DeviceError> {
        let ifname = encode_ifname(name)?;

        let tun = if want_vnet_hdr {
            if let Some(tun) = Self::open_with_offload(kind, &ifname)? {
                tun
            } else {
                Self::open_plain(kind, &ifname)?
            }
        } else {
            Self::open_plain(kind, &ifname)?
        };

        let _ = tun.set_tx_queue_len(10_000);
        Ok(tun)
    }

    /// Create a multi-queue TUN/TAP device with `queue_count` independent queue fds.
    ///
    /// When `queue_count == 1`, delegates transparently to [`TunTap::create`].
    /// When `queue_count > 1`, opens `/dev/net/tun` `queue_count` times with
    /// `IFF_MULTI_QUEUE` set, returning one [`TunTap`] per queue.
    ///
    /// All returned queue fds are placed in non-blocking mode (`O_NONBLOCK`).
    /// If `want_vnet_hdr` is requested, `IFF_VNET_HDR` and kernel offload
    /// (`TUNSETOFFLOAD`) are negotiated across all queues, falling back
    /// transparently to plain queues if unsupported.
    pub fn create_multi_queue(
        name: &str,
        kind: DeviceKind,
        queue_count: usize,
        want_vnet_hdr: bool,
    ) -> Result<Vec<TunTap>, DeviceError> {
        if queue_count == 0 {
            return Err(DeviceError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "queue_count must be at least 1",
            )));
        }

        if queue_count == 1 {
            let tun = Self::create(name, kind, want_vnet_hdr)?;
            tun.set_nonblocking()?;
            return Ok(vec![tun]);
        }

        let ifname = encode_ifname(name)?;

        let queues = if want_vnet_hdr {
            if let Some(queues) = Self::open_multi_queue_with_offload(kind, &ifname, queue_count)? {
                queues
            } else {
                Self::open_multi_queue_plain(kind, &ifname, queue_count)?
            }
        } else {
            Self::open_multi_queue_plain(kind, &ifname, queue_count)?
        };

        if let Some(tun) = queues.first() {
            let _ = tun.set_tx_queue_len(10_000);
        }

        Ok(queues)
    }

    /// Attempt to open with `IFF_VNET_HDR` framing and kernel GSO/GRO
    /// offload (`TUNSETOFFLOAD`) enabled. Returns `Ok(Some(_))` only when
    /// `TUNSETIFF` (with `IFF_VNET_HDR`) *and* `TUNSETOFFLOAD` both succeed;
    /// `Ok(None)` on any unsupported step (the freshly-opened fd is dropped/
    /// closed here), so the caller falls back to [`Self::open_plain`] with a
    /// fresh fd — clean framing, no half-enabled state. A hard I/O failure
    /// that would fail identically on the plain path (e.g. `/dev/net/tun`
    /// cannot be opened at all) is propagated as `Err`.
    fn open_with_offload(
        kind: DeviceKind,
        ifname: &[u8; libc::IFNAMSIZ],
    ) -> Result<Option<TunTap>, DeviceError> {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(TUN_PATH)?;

        let type_flag = match kind {
            DeviceKind::Tun => IFF_TUN,
            DeviceKind::Tap => IFF_TAP,
        };
        let mut req = IfReq {
            name: *ifname,
            flags: type_flag | IFF_NO_PI | IFF_VNET_HDR,
            _pad: [0; 22],
        };

        // SAFETY: `req` is a correctly-sized, properly-initialized `ifreq` for
        // TUNSETIFF; the fd is a freshly-opened /dev/net/tun. The kernel reads
        // `req` and writes back the resolved name into the same buffer, which
        // we own exclusively here.
        let rc = unsafe { libc::ioctl(file.as_raw_fd(), TUNSETIFF as IoctlReq, &raw mut req) };
        if rc != 0 {
            // Driver rejected IFF_VNET_HDR (or the type/name flags altogether).
            // `file` drops here, closing the fd; caller reopens plain.
            return Ok(None);
        }

        // Set or verify vnet header size to VNET_HDR_LEN (10).
        let mut hdr_sz: libc::c_int = VNET_HDR_LEN as libc::c_int;
        // SAFETY: `file` is a valid open /dev/net/tun fd. TUNSETVNETHDRSZ takes an int pointer
        // specifying the virtio_net_hdr byte size.
        let _ = unsafe {
            libc::ioctl(
                file.as_raw_fd(),
                TUNSETVNETHDRSZ as IoctlReq,
                &raw mut hdr_sz,
            )
        };

        if let Some(mode) = negotiate_offload(file.as_raw_fd()) {
            bring_up(&req.name)?;
            let actual_name = decode_ifname(&req.name)?;
            return Ok(Some(TunTap {
                file,
                kind,
                name: actual_name,
                vnet_hdr_len: Some(VNET_HDR_LEN),
                offload_mode: Some(mode),
            }));
        }

        // Neither offload attempt was accepted: the fd has vnet_hdr framing
        // but no GSO/GRO — not a state we run with. `file` drops here
        // (closing the fd); the caller reopens plain.
        Ok(None)
    }

    /// Open without `IFF_VNET_HDR` framing (today's plain TUN/TAP path).
    fn open_plain(kind: DeviceKind, ifname: &[u8; libc::IFNAMSIZ]) -> Result<TunTap, DeviceError> {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(TUN_PATH)?;

        let type_flag = match kind {
            DeviceKind::Tun => IFF_TUN,
            DeviceKind::Tap => IFF_TAP,
        };
        let mut req = IfReq {
            name: *ifname,
            flags: type_flag | IFF_NO_PI,
            _pad: [0; 22],
        };

        // SAFETY: `req` is a correctly-sized, properly-initialized `ifreq` for TUNSETIFF;
        // the fd is a freshly-opened /dev/net/tun. The kernel reads `req` and writes back
        // the resolved name into the same buffer, which we own exclusively here.
        let rc = unsafe { libc::ioctl(file.as_raw_fd(), TUNSETIFF as IoctlReq, &raw mut req) };
        if rc != 0 {
            return Err(DeviceError::Io(io::Error::last_os_error()));
        }

        // Bring the interface up so that reads and writes work immediately.
        bring_up(&req.name)?;
        let actual_name = decode_ifname(&req.name)?;

        Ok(TunTap {
            file,
            kind,
            name: actual_name,
            vnet_hdr_len: None,
            offload_mode: None,
        })
    }

    fn open_multi_queue_with_offload(
        kind: DeviceKind,
        ifname: &[u8; libc::IFNAMSIZ],
        queue_count: usize,
    ) -> Result<Option<Vec<TunTap>>, DeviceError> {
        let file0 = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(TUN_PATH)?;

        let type_flag = match kind {
            DeviceKind::Tun => IFF_TUN,
            DeviceKind::Tap => IFF_TAP,
        };
        let mut req0 = IfReq {
            name: *ifname,
            flags: type_flag | IFF_NO_PI | IFF_MULTI_QUEUE | IFF_VNET_HDR,
            _pad: [0; 22],
        };

        // SAFETY: req0 is a correctly-sized ifreq for TUNSETIFF; file0 is a freshly-opened /dev/net/tun.
        let rc = unsafe { libc::ioctl(file0.as_raw_fd(), TUNSETIFF as IoctlReq, &raw mut req0) };
        if rc != 0 {
            return Ok(None);
        }

        let mut hdr_sz0: libc::c_int = VNET_HDR_LEN as libc::c_int;
        // SAFETY: file0 is a valid open /dev/net/tun fd. TUNSETVNETHDRSZ takes an int pointer.
        let _ = unsafe {
            libc::ioctl(
                file0.as_raw_fd(),
                TUNSETVNETHDRSZ as IoctlReq,
                &raw mut hdr_sz0,
            )
        };

        let offload_mode = match negotiate_offload(file0.as_raw_fd()) {
            Some(mode) => mode,
            None => return Ok(None),
        };

        bring_up(&req0.name)?;
        let actual_name = decode_ifname(&req0.name)?;

        let q0 = TunTap {
            file: file0,
            kind,
            name: actual_name.clone(),
            vnet_hdr_len: Some(VNET_HDR_LEN),
            offload_mode: Some(offload_mode),
        };
        q0.set_nonblocking()?;

        let mut queues = Vec::with_capacity(queue_count);
        queues.push(q0);

        for _ in 1..queue_count {
            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(TUN_PATH)?;

            let mut req = IfReq {
                name: req0.name,
                flags: type_flag | IFF_NO_PI | IFF_MULTI_QUEUE | IFF_VNET_HDR,
                _pad: [0; 22],
            };

            // SAFETY: req is a correctly-sized ifreq for TUNSETIFF; file is a freshly-opened /dev/net/tun.
            let rc = unsafe { libc::ioctl(file.as_raw_fd(), TUNSETIFF as IoctlReq, &raw mut req) };
            if rc != 0 {
                return Err(DeviceError::Io(io::Error::last_os_error()));
            }

            let mut hdr_sz: libc::c_int = VNET_HDR_LEN as libc::c_int;
            // SAFETY: file is a valid open /dev/net/tun fd. TUNSETVNETHDRSZ takes an int pointer.
            let _ = unsafe {
                libc::ioctl(
                    file.as_raw_fd(),
                    TUNSETVNETHDRSZ as IoctlReq,
                    &raw mut hdr_sz,
                )
            };

            apply_offload(file.as_raw_fd(), offload_mode)?;

            let q = TunTap {
                file,
                kind,
                name: actual_name.clone(),
                vnet_hdr_len: Some(VNET_HDR_LEN),
                offload_mode: Some(offload_mode),
            };
            q.set_nonblocking()?;
            queues.push(q);
        }

        Ok(Some(queues))
    }

    fn open_multi_queue_plain(
        kind: DeviceKind,
        ifname: &[u8; libc::IFNAMSIZ],
        queue_count: usize,
    ) -> Result<Vec<TunTap>, DeviceError> {
        let file0 = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(TUN_PATH)?;

        let type_flag = match kind {
            DeviceKind::Tun => IFF_TUN,
            DeviceKind::Tap => IFF_TAP,
        };
        let mut req0 = IfReq {
            name: *ifname,
            flags: type_flag | IFF_NO_PI | IFF_MULTI_QUEUE,
            _pad: [0; 22],
        };

        // SAFETY: req0 is a correctly-sized ifreq for TUNSETIFF; file0 is a freshly-opened /dev/net/tun.
        let rc = unsafe { libc::ioctl(file0.as_raw_fd(), TUNSETIFF as IoctlReq, &raw mut req0) };
        if rc != 0 {
            return Err(DeviceError::Io(io::Error::last_os_error()));
        }

        bring_up(&req0.name)?;
        let actual_name = decode_ifname(&req0.name)?;

        let q0 = TunTap {
            file: file0,
            kind,
            name: actual_name.clone(),
            vnet_hdr_len: None,
            offload_mode: None,
        };
        q0.set_nonblocking()?;

        let mut queues = Vec::with_capacity(queue_count);
        queues.push(q0);

        for _ in 1..queue_count {
            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(TUN_PATH)?;

            let mut req = IfReq {
                name: req0.name,
                flags: type_flag | IFF_NO_PI | IFF_MULTI_QUEUE,
                _pad: [0; 22],
            };

            // SAFETY: req is a correctly-sized ifreq for TUNSETIFF; file is a freshly-opened /dev/net/tun.
            let rc = unsafe { libc::ioctl(file.as_raw_fd(), TUNSETIFF as IoctlReq, &raw mut req) };
            if rc != 0 {
                return Err(DeviceError::Io(io::Error::last_os_error()));
            }

            let q = TunTap {
                file,
                kind,
                name: actual_name.clone(),
                vnet_hdr_len: None,
                offload_mode: None,
            };
            q.set_nonblocking()?;
            queues.push(q);
        }

        Ok(queues)
    }

    /// Set the MTU of this device. Requires `CAP_NET_ADMIN`.
    pub fn set_mtu(&self, mtu: u32) -> Result<(), DeviceError> {
        let ifname = encode_ifname(&self.name)?;
        set_device_mtu(&ifname, mtu)
    }

    /// Set the transmit queue length (txqueuelen) of this device. Requires `CAP_NET_ADMIN`.
    pub fn set_tx_queue_len(&self, qlen: u32) -> Result<(), DeviceError> {
        let ifname = encode_ifname(&self.name)?;
        set_device_tx_queue_len(&ifname, qlen)
    }
}

#[cfg(any(target_os = "freebsd", target_os = "openbsd", target_os = "macos"))]
impl TunTap {
    /// Create the L3 tunnel device `name`. Requires root. There is no
    /// virtio-net offload here, so `want_vnet_hdr` is ignored and
    /// [`TunTap::vnet_hdr_len`] is always `None`; `kind` must be
    /// [`DeviceKind::Tun`].
    pub fn create(
        name: &str,
        kind: DeviceKind,
        _want_vnet_hdr: bool,
    ) -> Result<TunTap, DeviceError> {
        bsd::create(name, kind)
    }

    /// One queue only: a BSD tun device has no multi-queue mode, so a
    /// `queue_count` above 1 is refused. The queue is non-blocking.
    pub fn create_multi_queue(
        name: &str,
        kind: DeviceKind,
        queue_count: usize,
        want_vnet_hdr: bool,
    ) -> Result<Vec<TunTap>, DeviceError> {
        if queue_count != 1 {
            return Err(DeviceError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a tun device here has exactly one queue (use shards = 1)",
            )));
        }
        let tun = Self::create(name, kind, want_vnet_hdr)?;
        tun.set_nonblocking()?;
        Ok(vec![tun])
    }

    /// Set the MTU of this device. Requires root.
    pub fn set_mtu(&self, mtu: u32) -> Result<(), DeviceError> {
        bsd::set_mtu(&self.name, mtu)
    }

    /// The interface yipd destroys when this device closes, on FreeBSD
    /// where the kernel could not make it transient; `None` otherwise (the
    /// kernel removes it with the last close, or it is not yipd's).
    pub fn destroyed_on_close(&self) -> Option<&str> {
        self.teardown.destroys()
    }

    /// The transmit queue length is a Linux knob: unsupported here.
    pub fn set_tx_queue_len(&self, _qlen: u32) -> Result<(), DeviceError> {
        Err(DeviceError::Io(io::Error::new(
            io::ErrorKind::Unsupported,
            "txqueuelen is Linux-only",
        )))
    }
}

impl TunTap {
    /// The interface name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The `virtio_net_hdr` prefix length (bytes) on every TUN read/write
    /// when kernel GSO/GRO offload is active, or `None` for a plain device
    /// (see [`TunTap::create`]'s `want_vnet_hdr` parameter).
    pub fn vnet_hdr_len(&self) -> Option<usize> {
        self.vnet_hdr_len
    }

    /// Return the negotiated kernel offload mode, or `None` if running without offload.
    #[inline]
    pub fn offload_mode(&self) -> Option<OffloadMode> {
        self.offload_mode
    }

    /// Whether UDP Generic Segmentation Offload (`GSO_UDP_L4` / `USO`) was negotiated.
    #[inline]
    pub fn has_uso(&self) -> bool {
        self.offload_mode.is_some_and(|m| m.has_uso())
    }

    /// Return the raw file descriptor for this TUN/TAP device.
    ///
    /// The fd is bidirectional: `read` pulls frames injected by the kernel
    /// (egress path for the tunnel), and `write` injects frames into the
    /// kernel network stack (ingress path for the tunnel).
    ///
    /// The fd is valid as long as this `TunTap` value lives.
    pub fn as_raw_fd(&self) -> std::os::fd::RawFd {
        self.file.as_raw_fd()
    }

    /// Set the TUN/TAP fd non-blocking via `fcntl(F_SETFL, O_NONBLOCK)`.
    ///
    /// Required before passing the fd to an `epoll`-based event loop that
    /// drains with `MSG_DONTWAIT` / non-blocking `read`.
    pub fn set_nonblocking(&self) -> Result<(), DeviceError> {
        // SAFETY: `self.file` is a valid open fd owned by this `TunTap`
        // instance, which outlives this call.  `fcntl(F_SETFL, O_NONBLOCK)`
        // is a pure flag-set on the open-file description and cannot cause UB.
        let rc = unsafe { libc::fcntl(self.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) };
        if rc < 0 {
            Err(DeviceError::Io(io::Error::last_os_error()))
        } else {
            Ok(())
        }
    }
}

/// The read half of a split [`TunTap`].
pub struct TunReader {
    #[cfg(any(target_os = "freebsd", target_os = "openbsd", target_os = "macos"))]
    _teardown: bsd::Teardown,
    file: std::fs::File,
}

/// The write half of a split [`TunTap`].
pub struct TunWriter {
    #[cfg(any(target_os = "freebsd", target_os = "openbsd", target_os = "macos"))]
    _teardown: bsd::Teardown,
    file: std::fs::File,
}

/// Read one packet from the device file.
#[cfg(target_os = "linux")]
fn read_device(file: &mut std::fs::File, buf: &mut [u8]) -> io::Result<usize> {
    use std::io::Read;
    file.read(buf)
}

/// Write one packet to the device file.
#[cfg(target_os = "linux")]
fn write_device(file: &mut std::fs::File, frame: &[u8]) -> io::Result<usize> {
    use std::io::Write;
    file.write(frame)
}

/// Read one packet from the device file, without its address family.
#[cfg(any(target_os = "freebsd", target_os = "openbsd", target_os = "macos"))]
fn read_device(file: &mut std::fs::File, buf: &mut [u8]) -> io::Result<usize> {
    let n = af_frame::read(file.as_raw_fd(), buf);
    usize::try_from(n).map_err(|_| io::Error::last_os_error())
}

/// Write one packet to the device file, behind its address family.
#[cfg(any(target_os = "freebsd", target_os = "openbsd", target_os = "macos"))]
fn write_device(file: &mut std::fs::File, frame: &[u8]) -> io::Result<usize> {
    let n = af_frame::write(file.as_raw_fd(), frame);
    usize::try_from(n).map_err(|_| io::Error::last_os_error())
}

impl TunReader {
    /// Read one inner frame.
    pub fn read_frame(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        read_device(&mut self.file, buf)
    }

    /// Return the raw fd for this reader half.
    pub fn as_raw_fd(&self) -> std::os::fd::RawFd {
        self.file.as_raw_fd()
    }
}

impl TunWriter {
    /// Write one inner frame.
    pub fn write_frame(&mut self, frame: &[u8]) -> io::Result<usize> {
        write_device(&mut self.file, frame)
    }

    /// Return the raw fd for this writer half.
    pub fn as_raw_fd(&self) -> std::os::fd::RawFd {
        self.file.as_raw_fd()
    }
}

impl TunTap {
    /// Split into independent reader/writer halves backed by duplicated fds,
    /// so one thread can read while another writes the same device.
    pub fn split(self) -> Result<(TunReader, TunWriter), DeviceError> {
        let raw = self.file.as_raw_fd();
        // SAFETY: `raw` is a valid open fd owned by `self.file`; `dup` returns a new
        // independent fd referring to the same TUN/TAP device, or -1 on error.
        let dup = unsafe { libc::dup(raw) };
        if dup < 0 {
            return Err(DeviceError::Io(io::Error::last_os_error()));
        }
        // SAFETY: `dup` is a fresh, valid, exclusively-owned fd from `dup`.
        let dup_file = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(dup) });
        let reader = TunReader {
            #[cfg(any(target_os = "freebsd", target_os = "openbsd", target_os = "macos"))]
            _teardown: bsd::Teardown::dup(dup)?,
            file: dup_file,
        };
        let writer = TunWriter {
            #[cfg(any(target_os = "freebsd", target_os = "openbsd", target_os = "macos"))]
            _teardown: self.teardown,
            file: self.file,
        };
        Ok((reader, writer))
    }
}

// NOTE: a TAP device yields raw Ethernet frames. MAC learning and L2 forwarding
// (bridging frames between peers by destination MAC) belong to the data-plane
// forwarding loop wired in M6, not to the device itself, which is a dumb fd.
impl Device for TunTap {
    fn kind(&self) -> DeviceKind {
        self.kind
    }
    fn read_frame(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        read_device(&mut self.file, buf)
    }
    fn write_frame(&mut self, frame: &[u8]) -> io::Result<usize> {
        write_device(&mut self.file, frame)
    }
}

impl AsRawFd for TunTap {
    fn as_raw_fd(&self) -> std::os::fd::RawFd {
        self.file.as_raw_fd()
    }
}

impl AsRawFd for TunReader {
    fn as_raw_fd(&self) -> std::os::fd::RawFd {
        self.file.as_raw_fd()
    }
}

impl AsRawFd for TunWriter {
    fn as_raw_fd(&self) -> std::os::fd::RawFd {
        self.file.as_raw_fd()
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn device_kinds_are_distinct() {
        assert_ne!(DeviceKind::Tun, DeviceKind::Tap);
    }

    #[test]
    fn ifname_encodes_and_rejects_too_long() {
        let enc = encode_ifname("yip0").unwrap();
        assert_eq!(&enc[..4], b"yip0");
        assert_eq!(enc[4], 0, "NUL-padded");
        let long = "x".repeat(libc::IFNAMSIZ); // == IFNAMSIZ chars, no room for NUL
        assert!(matches!(
            encode_ifname(&long),
            Err(DeviceError::NameTooLong)
        ));
    }

    /// Returns true if we can create tunnel devices (root / CAP_NET_ADMIN).
    fn can_create_devices() -> bool {
        TunTap::create("yipcap0", DeviceKind::Tun, false)
            .map(drop)
            .is_ok()
    }

    #[test]
    fn tun_create_roundtrips_a_write() {
        if !can_create_devices() {
            eprintln!("SKIP tun_create_roundtrips_a_write: needs CAP_NET_ADMIN (run under sudo)");
            return;
        }
        let mut dev = TunTap::create("yiptun0", DeviceKind::Tun, false).unwrap();
        assert_eq!(dev.kind(), DeviceKind::Tun);
        assert_eq!(dev.name(), "yiptun0");
        // Writing a minimal IPv4 packet to the device must not error (kernel accepts the inject).
        let pkt = [
            0x45u8, 0, 0, 20, 0, 0, 0, 0, 64, 17, 0, 0, 10, 9, 9, 1, 10, 9, 9, 2,
        ];
        let n = dev.write_frame(&pkt).unwrap();
        assert_eq!(n, pkt.len());
    }

    #[test]
    fn tap_create_reports_l2_kind() {
        if !can_create_devices() {
            eprintln!("SKIP tap_create_reports_l2_kind: needs CAP_NET_ADMIN (run under sudo)");
            return;
        }
        let dev = TunTap::create("yiptap0", DeviceKind::Tap, false).unwrap();
        assert_eq!(dev.kind(), DeviceKind::Tap);
        assert_eq!(dev.name(), "yiptap0");
    }

    #[test]
    fn split_yields_independent_reader_writer() {
        if !can_create_devices() {
            eprintln!("SKIP split_yields_independent_reader_writer: needs CAP_NET_ADMIN");
            return;
        }
        let dev = TunTap::create("yipsplit0", DeviceKind::Tun, false).unwrap();
        let (_reader, mut writer) = dev.split().unwrap();
        // the writer half can still inject a frame
        let pkt = [
            0x45u8, 0, 0, 20, 0, 0, 0, 0, 64, 17, 0, 0, 10, 9, 9, 1, 10, 9, 9, 2,
        ];
        assert_eq!(writer.write_frame(&pkt).unwrap(), pkt.len());
    }

    #[test]
    fn plain_create_reports_no_vnet_hdr() {
        if !can_create_devices() {
            eprintln!(
                "SKIP plain_create_reports_no_vnet_hdr: needs CAP_NET_ADMIN (run under sudo)"
            );
            return;
        }
        let dev = TunTap::create("yipvnh0", DeviceKind::Tun, false).unwrap();
        assert_eq!(
            dev.vnet_hdr_len(),
            None,
            "want_vnet_hdr=false must never activate vnet_hdr framing"
        );
    }

    #[test]
    fn set_mtu_fails_on_too_long_name() {
        let dummy_file = std::fs::File::open("/dev/null").unwrap();
        let dev = TunTap {
            file: dummy_file,
            kind: DeviceKind::Tun,
            name: "x".repeat(libc::IFNAMSIZ),
            vnet_hdr_len: None,
            offload_mode: None,
        };
        assert!(matches!(dev.set_mtu(1500), Err(DeviceError::NameTooLong)));
    }

    #[test]
    fn set_device_mtu_nonexistent_interface() {
        let enc = encode_ifname("nonexistent0").unwrap();
        let res = set_device_mtu(&enc, 1500);
        assert!(matches!(res, Err(DeviceError::Io(_))));
    }

    #[test]
    fn test_set_device_tx_queue_len_nonexistent_interface() {
        let enc = encode_ifname("nonexistent0").unwrap();
        let res = set_device_tx_queue_len(&enc, 10_000);
        match res {
            Err(DeviceError::Io(e)) => {
                let code = e.raw_os_error();
                assert!(
                    code == Some(libc::EPERM) || code == Some(libc::ENODEV),
                    "unexpected error code: {code:?}"
                );
            }
            other => panic!("expected Err(DeviceError::Io(EPERM or ENODEV)), got {other:?}"),
        }
    }

    #[test]
    fn set_mtu_nonexistent_interface() {
        let dummy_file = std::fs::File::open("/dev/null").unwrap();
        let dev = TunTap {
            file: dummy_file,
            kind: DeviceKind::Tun,
            name: "nonexistent0".to_owned(),
            vnet_hdr_len: None,
            offload_mode: None,
        };
        assert!(matches!(dev.set_mtu(1500), Err(DeviceError::Io(_))));
    }

    #[test]
    fn tun_set_mtu_succeeds_when_privileged() {
        if !can_create_devices() {
            eprintln!("SKIP tun_set_mtu_succeeds_when_privileged: needs CAP_NET_ADMIN");
            return;
        }
        let dev = TunTap::create("yipmtu0", DeviceKind::Tun, false).unwrap();
        assert!(dev.set_mtu(1400).is_ok());
        assert!(dev.set_mtu(1500).is_ok());
    }

    #[test]
    fn set_tx_queue_len_fails_on_too_long_name() {
        let dummy_file = std::fs::File::open("/dev/null").unwrap();
        let dev = TunTap {
            file: dummy_file,
            kind: DeviceKind::Tun,
            name: "x".repeat(libc::IFNAMSIZ),
            vnet_hdr_len: None,
            offload_mode: None,
        };
        assert!(matches!(
            dev.set_tx_queue_len(10_000),
            Err(DeviceError::NameTooLong)
        ));
    }

    #[test]
    fn test_set_tx_queue_len_nonexistent_interface() {
        let dummy_file = std::fs::File::open("/dev/null").unwrap();
        let dev = TunTap {
            file: dummy_file,
            kind: DeviceKind::Tun,
            name: "nonexistent0".to_owned(),
            vnet_hdr_len: None,
            offload_mode: None,
        };
        match dev.set_tx_queue_len(10_000) {
            Err(DeviceError::Io(e)) => {
                let code = e.raw_os_error();
                assert!(
                    code == Some(libc::EPERM) || code == Some(libc::ENODEV),
                    "unexpected error code: {code:?}"
                );
            }
            other => panic!("expected Err(DeviceError::Io(EPERM or ENODEV)), got {other:?}"),
        }
    }

    #[test]
    fn test_tun_set_tx_queue_len_succeeds_when_privileged() {
        if !can_create_devices() {
            eprintln!(
                "SKIP test_tun_set_tx_queue_len_succeeds_when_privileged: needs CAP_NET_ADMIN"
            );
            return;
        }
        let dev = TunTap::create("yiptxq0", DeviceKind::Tun, false).unwrap();
        assert!(dev.set_tx_queue_len(10_000).is_ok());
    }
}
