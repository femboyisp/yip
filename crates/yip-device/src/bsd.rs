//! TUN devices on FreeBSD (`tun(4)`, `if_tuntap`) and OpenBSD (`tun(4)`).
//!
//! On both, every packet read from or written to the device carries a 4-byte
//! address-family header in network byte order (on FreeBSD once `TUNSIFHEAD`
//! is set; OpenBSD always has it). The rest of yip reads and writes bare IP
//! packets, as on Linux with `IFF_NO_PI`, so [`af_frame`] adds the header on
//! write and strips it on read. Neither system has virtio-net offload
//! headers, so a BSD device never has a `vnet_hdr` prefix.
//!
//! Only L3 (TUN) devices are supported: an L2 `tap(4)` device is refused
//! with `Unsupported`.
//!
//! - FreeBSD: a `tunN` name opens `/dev/tunN`; any other name opens the
//!   cloning `/dev/tun` and renames the new interface (`SIOCSIFNAME`). The
//!   interface is made transient (`TUNSTRANSIENT`, so it goes away with the
//!   last close) where the kernel can; elsewhere it is destroyed on drop.
//! - OpenBSD: interfaces cannot be renamed, so the name must be `tunN`; it
//!   opens `/dev/tunN`, which creates the interface if needed.

use std::io;
use std::os::fd::{AsRawFd, RawFd};

use crate::{DeviceError, DeviceKind, TunTap};

/// `_IOC` from `<sys/ioccom.h>`, the same on FreeBSD and OpenBSD.
const fn ioc(dir: u32, group: u8, num: u8, len: usize) -> libc::c_ulong {
    const IOCPARM_MASK: u32 = 0x1fff;
    (dir | ((len as u32 & IOCPARM_MASK) << 16) | ((group as u32) << 8) | num as u32)
        as libc::c_ulong
}
const IOC_OUT: u32 = 0x4000_0000;
const IOC_IN: u32 = 0x8000_0000;
const fn iow(group: u8, num: u8, len: usize) -> libc::c_ulong {
    ioc(IOC_IN, group, num, len)
}
const fn iowr(group: u8, num: u8, len: usize) -> libc::c_ulong {
    ioc(IOC_IN | IOC_OUT, group, num, len)
}

/// `struct ifreq`: the name, then a 16-byte union (a `sockaddr`, flags,
/// the MTU, or a pointer), on both systems.
#[repr(C, align(8))]
#[derive(Clone, Copy)]
struct IfReq {
    name: [u8; libc::IFNAMSIZ],
    data: [u8; 16],
}
const IFREQ_LEN: usize = std::mem::size_of::<IfReq>();
const _: () = assert!(IFREQ_LEN == 32);

const SIOCSIFFLAGS: libc::c_ulong = iow(b'i', 16, IFREQ_LEN);
const SIOCGIFFLAGS: libc::c_ulong = iowr(b'i', 17, IFREQ_LEN);
#[cfg(any(target_os = "freebsd", target_os = "macos"))]
const SIOCSIFMTU: libc::c_ulong = iow(b'i', 52, IFREQ_LEN);
#[cfg(target_os = "openbsd")]
const SIOCSIFMTU: libc::c_ulong = iow(b'i', 127, IFREQ_LEN);
#[cfg(target_os = "freebsd")]
const SIOCSIFNAME: libc::c_ulong = iow(b'i', 40, IFREQ_LEN);
#[cfg(target_os = "freebsd")]
const SIOCIFDESTROY: libc::c_ulong = iow(b'i', 121, IFREQ_LEN);
#[cfg(target_os = "freebsd")]
const TUNGIFNAME: libc::c_ulong = ioc(IOC_OUT, b't', 93, IFREQ_LEN);
#[cfg(target_os = "freebsd")]
const TUNSIFHEAD: libc::c_ulong = iow(b't', 96, std::mem::size_of::<libc::c_int>());
#[cfg(target_os = "freebsd")]
const TUNSTRANSIENT: libc::c_ulong = iow(b't', 98, std::mem::size_of::<libc::c_int>());

impl IfReq {
    fn named(name: &str) -> Result<Self, DeviceError> {
        Ok(Self {
            name: crate::encode_ifname(name)?,
            data: [0; 16],
        })
    }
}

/// Run `ioctl(req, ifr)` on a throwaway `AF_INET` datagram socket.
fn if_ioctl(req: libc::c_ulong, ifr: &mut IfReq) -> io::Result<()> {
    // SAFETY: plain socket(2); the result is checked and closed below.
    let sock = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
    if sock < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `ifr` is a live, exclusively borrowed 32-byte `struct ifreq`,
    // which is what every request here reads or writes.
    let rc = unsafe { libc::ioctl(sock, req, std::ptr::from_mut(ifr)) };
    let err = (rc < 0).then(io::Error::last_os_error);
    // SAFETY: `sock` is the socket opened above, closed once.
    unsafe { libc::close(sock) };
    err.map_or(Ok(()), Err)
}

/// Set `IFF_UP` on `name`.
fn bring_up(name: &str) -> Result<(), DeviceError> {
    let mut ifr = IfReq::named(name)?;
    if_ioctl(SIOCGIFFLAGS, &mut ifr)?;
    let flags = i16::from_ne_bytes([ifr.data[0], ifr.data[1]]);
    let up = flags | i16::try_from(libc::IFF_UP).expect("IFF_UP fits a short");
    ifr.data[..2].copy_from_slice(&up.to_ne_bytes());
    if_ioctl(SIOCSIFFLAGS, &mut ifr)?;
    Ok(())
}

/// Set the MTU of `name`.
pub(crate) fn set_mtu(name: &str, mtu: u32) -> Result<(), DeviceError> {
    let mut ifr = IfReq::named(name)?;
    let mtu = libc::c_int::try_from(mtu)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "mtu too large"))?;
    ifr.data[..4].copy_from_slice(&mtu.to_ne_bytes());
    if_ioctl(SIOCSIFMTU, &mut ifr)?;
    Ok(())
}

/// The unit number of a `tunN` name.
#[cfg(any(test, not(target_os = "macos")))]
fn tun_unit(name: &str) -> Option<u32> {
    let digits = name.strip_prefix("tun")?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if digits.len() > 1 && digits.starts_with('0') {
        return None;
    }
    digits.parse().ok()
}

/// The `sc_unit` for a macOS `utun` name: `"utun"` -> `0` (kernel auto-assigns
/// the next free `utunN`), `"utunN"` -> `N + 1` (1-based).
#[cfg(any(test, target_os = "macos"))]
fn utun_unit(name: &str) -> Option<u32> {
    if name == "utun" {
        return Some(0);
    }
    let digits = name.strip_prefix("utun")?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if digits.len() > 1 && digits.starts_with('0') {
        return None;
    }
    digits.parse::<u32>().ok()?.checked_add(1)
}

#[cfg(not(target_os = "macos"))]
fn open_rw(path: &str) -> io::Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
}

/// Open `/dev/tun` for a new clone. Two opens at once can race on the unit
/// number: the loser gets `ENXIO` (seen with parallel tests), so retry.
#[cfg(target_os = "freebsd")]
fn open_clone() -> io::Result<std::fs::File> {
    let mut tries = 0;
    loop {
        match open_rw("/dev/tun") {
            Err(e) if e.raw_os_error() == Some(libc::ENXIO) && tries < 10 => {
                tries += 1;
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            r => return r,
        }
    }
}

/// Set an `int` tun ioctl on `fd`.
#[cfg(target_os = "freebsd")]
fn tun_set_int(fd: RawFd, req: libc::c_ulong, value: libc::c_int) -> io::Result<()> {
    let mut v = value;
    // SAFETY: `fd` is an open tun device and `v` a live `int`, the argument
    // these requests take.
    let rc = unsafe { libc::ioctl(fd, req, std::ptr::addr_of_mut!(v)) };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Whether interface `name` exists now.
#[cfg(target_os = "freebsd")]
fn exists(name: &str) -> bool {
    let Ok(c) = std::ffi::CString::new(name) else {
        return false;
    };
    // SAFETY: `c` is a live NUL-terminated string.
    unsafe { libc::if_nametoindex(c.as_ptr()) != 0 }
}

/// Open the device for `name` and give back the file, the interface's name
/// and whether yipd must destroy the interface when it closes the file.
///
/// Only an interface yipd brings into being is yipd's to remove: it is
/// made transient (`TUNSTRANSIENT`, gone with the last close) or, where the
/// kernel cannot, destroyed on drop. A `tunN` an operator created stays.
#[cfg(target_os = "freebsd")]
fn open_tun(name: &str) -> Result<(std::fs::File, String, bool), DeviceError> {
    // A clone renamed to `name` fails with EEXIST if `name` is taken; check
    // first rather than clone, fail and destroy on every restart. A `yip0`
    // left by a yipd killed on a kernel without TUNSTRANSIENT is one such.
    if tun_unit(name).is_none() && exists(name) {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!(
                "interface {name} already exists (another yipd, or one left by a yipd that \
                 did not stop cleanly): remove it with `ifconfig {name} destroy`, or set \
                 another device="
            ),
        )
        .into());
    }
    let ours = tun_unit(name).is_none() || !exists(name);
    let file = match tun_unit(name) {
        Some(_) => open_rw(&format!("/dev/{name}"))?,
        None => open_clone()?,
    };
    let fd = file.as_raw_fd();
    let mut ifr = IfReq {
        name: [0; libc::IFNAMSIZ],
        data: [0; 16],
    };
    // SAFETY: `fd` is the open tun device; TUNGIFNAME writes one `struct
    // ifreq` into the live, exclusively borrowed `ifr`.
    if unsafe { libc::ioctl(fd, TUNGIFNAME, std::ptr::addr_of_mut!(ifr)) } < 0 {
        return Err(io::Error::last_os_error().into());
    }
    let mut actual = crate::decode_ifname(&ifr.name)?;
    // Settled first, so a clone is not left behind on a kernel without
    // TUNSTRANSIENT when a later step fails.
    let transient = ours && tun_set_int(fd, TUNSTRANSIENT, 1).is_ok();
    let destroy_on_drop = ours && !transient;
    // Every packet carries its address family, so IPv6 works too.
    if let Err(e) = tun_set_int(fd, TUNSIFHEAD, 1) {
        if destroy_on_drop {
            destroy(&actual);
        }
        return Err(e.into());
    }
    if actual != name {
        let mut want = crate::encode_ifname(name)?;
        let mut ifr = IfReq::named(&actual)?;
        let ptr = want.as_mut_ptr() as usize;
        ifr.data[..std::mem::size_of::<usize>()].copy_from_slice(&ptr.to_ne_bytes());
        // `want` outlives the call: SIOCSIFNAME copies the name in.
        if let Err(e) = if_ioctl(SIOCSIFNAME, &mut ifr) {
            if destroy_on_drop {
                destroy(&actual);
            }
            return Err(
                io::Error::new(e.kind(), format!("cannot rename {actual} to {name}: {e}")).into(),
            );
        }
        actual = name.to_owned();
    }
    Ok((file, actual, destroy_on_drop))
}

/// Open `/dev/tunN` for `name`, which OpenBSD requires to be `tunN`. The
/// address-family header is always on.
#[cfg(target_os = "openbsd")]
fn open_tun(name: &str) -> Result<(std::fs::File, String, bool), DeviceError> {
    if tun_unit(name).is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("OpenBSD tun interfaces cannot be renamed: use a tunN name, not {name:?}"),
        )
        .into());
    }
    let file = open_rw(&format!("/dev/{name}"))?;
    // One opened into being goes away with the last close; one an operator
    // created stays. Either way there is nothing to destroy.
    Ok((file, name.to_owned(), false))
}

/// Open a macOS `utun` device via `PF_SYSTEM` / `SYSPROTO_CONTROL` (#571).
/// Accepts `"utun"` (kernel auto-assigns the next free `utunN`) or `"utunN"`.
/// Every packet carries a 4-byte network-byte-order address family header, and
/// the kernel destroys the interface automatically when the socket closes.
#[cfg(target_os = "macos")]
fn open_tun(name: &str) -> Result<(std::fs::File, String, bool), DeviceError> {
    use std::os::fd::FromRawFd;

    const UTUN_CONTROL_NAME: &[u8] = b"com.apple.net.utun_control";
    const UTUN_OPT_IFNAME: libc::c_int = 2;

    let Some(sc_unit) = utun_unit(name) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "macOS utun interfaces cannot be renamed: use \"utun\" (auto-assign) or a \
                 utunN name, not {name:?}"
            ),
        )
        .into());
    };

    // SAFETY: plain socket(2); wrapped in `File` (OwnedFd) below or closed on error.
    let fd = unsafe { libc::socket(libc::PF_SYSTEM, libc::SOCK_DGRAM, libc::SYSPROTO_CONTROL) };
    if fd < 0 {
        return Err(io::Error::last_os_error().into());
    }
    // SAFETY: `fd` is a newly created owned descriptor.
    let file = unsafe { std::fs::File::from_raw_fd(fd) };

    // SAFETY: `fd` is valid; setting FD_CLOEXEC matches File::open semantics.
    let _ = unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };

    // SAFETY: `ctl_info` is integers and a fixed byte array; all-zero is valid.
    let mut info: libc::ctl_info = unsafe { std::mem::zeroed() };
    for (dst, &src) in info.ctl_name.iter_mut().zip(UTUN_CONTROL_NAME.iter()) {
        *dst = src as libc::c_char;
    }
    // SAFETY: `fd` is a PF_SYSTEM/SYSPROTO_CONTROL socket and `info` is a live `ctl_info`.
    if unsafe { libc::ioctl(fd, libc::CTLIOCGINFO, std::ptr::addr_of_mut!(info)) } < 0 {
        return Err(io::Error::last_os_error().into());
    }

    let addr = libc::sockaddr_ctl {
        sc_len: u8::try_from(std::mem::size_of::<libc::sockaddr_ctl>())
            .expect("sockaddr_ctl fits u8"),
        sc_family: u8::try_from(libc::AF_SYSTEM).expect("AF_SYSTEM fits u8"),
        ss_sysaddr: u16::try_from(libc::AF_SYS_CONTROL).expect("AF_SYS_CONTROL fits u16"),
        sc_id: info.ctl_id,
        sc_unit,
        sc_reserved: [0; 5],
    };
    let addr_len = libc::socklen_t::try_from(std::mem::size_of::<libc::sockaddr_ctl>())
        .expect("sockaddr_ctl fits socklen_t");
    // SAFETY: `addr` is a live `sockaddr_ctl` of `addr_len` bytes.
    if unsafe {
        libc::connect(
            fd,
            std::ptr::addr_of!(addr).cast::<libc::sockaddr>(),
            addr_len,
        )
    } < 0
    {
        return Err(io::Error::last_os_error().into());
    }

    let mut ifname = [0u8; libc::IFNAMSIZ];
    let mut ifname_len = libc::socklen_t::try_from(ifname.len()).expect("IFNAMSIZ fits socklen_t");
    // SAFETY: `ifname` is a live writable buffer of `ifname_len` bytes.
    if unsafe {
        libc::getsockopt(
            fd,
            libc::SYSPROTO_CONTROL,
            UTUN_OPT_IFNAME,
            ifname.as_mut_ptr().cast::<libc::c_void>(),
            &raw mut ifname_len,
        )
    } < 0
    {
        return Err(io::Error::last_os_error().into());
    }
    let actual = crate::decode_ifname(&ifname)?;
    Ok((file, actual, false))
}

/// Destroy interface `name`, best effort.
#[cfg(target_os = "freebsd")]
pub(crate) fn destroy(name: &str) {
    if let Ok(mut ifr) = IfReq::named(name) {
        let _ = if_ioctl(SIOCIFDESTROY, &mut ifr);
    }
}

/// What a device needs undone when it closes: its fd's entry in the
/// [`af_frame`] registry, and on FreeBSD the interface itself where the
/// kernel could not make it transient. Dropped before the fd is closed.
pub(crate) struct Teardown {
    fd: RawFd,
    destroy: Option<String>,
}

impl Teardown {
    pub(crate) fn new(fd: RawFd, destroy: Option<String>) -> io::Result<Self> {
        af_frame::register(fd)?;
        Ok(Self { fd, destroy })
    }

    /// The interface this destroys when dropped, if any.
    pub(crate) fn destroys(&self) -> Option<&str> {
        self.destroy.as_deref()
    }

    /// The same for `fd`, a duplicate of the device's fd: registered, and
    /// destroying nothing.
    pub(crate) fn dup(fd: RawFd) -> io::Result<Self> {
        Self::new(fd, None)
    }
}

impl Drop for Teardown {
    fn drop(&mut self) {
        af_frame::unregister(self.fd);
        #[cfg(target_os = "macos")]
        assert_eq!(SIOCSIFMTU, 0x8020_6934);
        #[cfg(target_os = "freebsd")]
        if let Some(name) = self.destroy.take() {
            destroy(&name);
        }
        #[cfg(not(target_os = "freebsd"))]
        let _ = self.destroy.take();
    }
}

/// Create the TUN device `name`. Requires root.
pub(crate) fn create(name: &str, kind: DeviceKind) -> Result<TunTap, DeviceError> {
    if kind == DeviceKind::Tap {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "L2 (tap) devices are not supported on this system; use L3 (tun) mode",
        )
        .into());
    }
    if name.contains('%') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{name:?}: an interface name cannot hold '%'"),
        )
        .into());
    }
    crate::encode_ifname(name)?;
    let (file, actual, destroy_on_drop) = open_tun(name)?;
    let teardown = Teardown::new(file.as_raw_fd(), destroy_on_drop.then(|| actual.clone()))?;
    let tun = TunTap {
        teardown,
        file,
        kind,
        name: actual,
        vnet_hdr_len: None,
        offload_mode: None,
    };
    bring_up(&tun.name)?;
    Ok(tun)
}

/// Bare IP packets in, address-family-framed packets on the device.
///
/// A process-wide registry says which fds are such devices, so the generic
/// fd helpers in `yip-io` (which only see a raw fd) frame exactly those.
/// [`TunTap`] registers its fd for as long as it is open.
pub mod af_frame {
    use std::io;
    use std::os::fd::RawFd;
    use std::sync::atomic::{AtomicI32, AtomicUsize, Ordering};

    /// Length of the address-family header.
    pub const HEADER_LEN: usize = 4;

    const SLOTS: usize = 64;
    static FDS: [AtomicI32; SLOTS] = [const { AtomicI32::new(-1) }; SLOTS];
    /// How many slots hold an fd, so a lookup stops once it has seen them.
    static COUNT: AtomicUsize = AtomicUsize::new(0);

    pub(crate) fn register(fd: RawFd) -> io::Result<()> {
        if fd < 0 {
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        }
        // Reserve the count before claiming a slot so a concurrent `is_framed`
        // scan never underestimates the number of populated slots in `FDS`.
        COUNT.fetch_add(1, Ordering::AcqRel);
        for slot in &FDS {
            if slot
                .compare_exchange(-1, fd, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return Ok(());
            }
        }
        COUNT.fetch_sub(1, Ordering::AcqRel);
        Err(io::Error::other("too many open tun devices"))
    }

    pub(crate) fn unregister(fd: RawFd) {
        for slot in &FDS {
            if slot
                .compare_exchange(fd, -1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                COUNT.fetch_sub(1, Ordering::AcqRel);
                return;
            }
        }
    }

    /// Whether `fd` is an open tun device whose packets carry the header.
    #[inline]
    pub fn is_framed(fd: RawFd) -> bool {
        let mut left = COUNT.load(Ordering::Acquire);
        if fd < 0 {
            return false;
        }
        for slot in &FDS {
            if left == 0 {
                return false;
            }
            match slot.load(Ordering::Acquire) {
                -1 => {}
                f if f == fd => return true,
                _ => left -= 1,
            }
        }
        false
    }

    /// The header for an IP packet: its address family, from the version
    /// nibble.
    pub fn header_for(packet: &[u8]) -> io::Result<[u8; HEADER_LEN]> {
        let family = match packet.first().map(|b| b >> 4) {
            Some(4) => libc::AF_INET,
            Some(6) => libc::AF_INET6,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "not an IPv4 or IPv6 packet",
                ))
            }
        };
        let family = u32::try_from(family).expect("address families are positive");
        Ok(family.to_be_bytes())
    }

    /// `read(2)` one packet from `fd` into `buf` without its header, with
    /// `read`'s return convention (`-1` and `errno` on failure).
    pub fn read(fd: RawFd, buf: &mut [u8]) -> libc::ssize_t {
        let mut hdr = [0u8; HEADER_LEN];
        let iov = [
            libc::iovec {
                iov_base: hdr.as_mut_ptr().cast(),
                iov_len: HEADER_LEN,
            },
            libc::iovec {
                iov_base: buf.as_mut_ptr().cast(),
                iov_len: buf.len(),
            },
        ];
        // SAFETY: both iovecs point into live, exclusively borrowed buffers
        // of the lengths given; readv writes at most that much.
        let n = unsafe { libc::readv(fd, iov.as_ptr(), 2) };
        if n < 0 {
            return n;
        }
        // A read shorter than the header carries no packet.
        (n - HEADER_LEN as libc::ssize_t).max(0)
    }

    /// `write(2)` the packet `buf` to `fd` behind its header, with `write`'s
    /// return convention. A packet that is not IP fails with `EINVAL`.
    pub fn write(fd: RawFd, buf: &[u8]) -> libc::ssize_t {
        let Ok(hdr) = header_for(buf) else {
            // SAFETY: errno is this thread's; setting it is always sound.
            unsafe { *errno() = libc::EINVAL };
            return -1;
        };
        let iov = [
            libc::iovec {
                iov_base: hdr.as_ptr().cast_mut().cast(),
                iov_len: HEADER_LEN,
            },
            libc::iovec {
                iov_base: buf.as_ptr().cast_mut().cast(),
                iov_len: buf.len(),
            },
        ];
        // SAFETY: both iovecs point into live buffers of the lengths given;
        // writev only reads through them.
        let n = unsafe { libc::writev(fd, iov.as_ptr(), 2) };
        if n < 0 {
            return n;
        }
        (n - HEADER_LEN as libc::ssize_t).max(0)
    }

    #[cfg(any(target_os = "freebsd", target_os = "macos"))]
    fn errno() -> *mut libc::c_int {
        // SAFETY: returns this thread's errno location.
        unsafe { libc::__error() }
    }

    #[cfg(target_os = "openbsd")]
    fn errno() -> *mut libc::c_int {
        // SAFETY: returns this thread's errno location.
        unsafe { libc::__errno() }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ioctl_numbers_match_the_system_headers() {
        // From <sys/sockio.h> and <net/if_tun.h> with a 32-byte ifreq.
        assert_eq!(SIOCSIFFLAGS, 0x8020_6910);
        assert_eq!(SIOCGIFFLAGS, 0xc020_6911);
        #[cfg(target_os = "macos")]
        assert_eq!(SIOCSIFMTU, 0x8020_6934);
        #[cfg(target_os = "freebsd")]
        {
            assert_eq!(SIOCSIFMTU, 0x8020_6934);
            assert_eq!(SIOCSIFNAME, 0x8020_6928);
            assert_eq!(SIOCIFDESTROY, 0x8020_6979);
            assert_eq!(TUNGIFNAME, 0x4020_745d);
            assert_eq!(TUNSIFHEAD, 0x8004_7460);
            assert_eq!(TUNSTRANSIENT, 0x8004_7462);
        }
        #[cfg(target_os = "openbsd")]
        assert_eq!(SIOCSIFMTU, 0x8020_697f);
    }

    #[test]
    fn tun_units_parse() {
        assert_eq!(tun_unit("tun0"), Some(0));
        assert_eq!(tun_unit("tun17"), Some(17));
        assert_eq!(tun_unit("tun"), None);
        assert_eq!(tun_unit("tun01"), None);
        assert_eq!(tun_unit("tunx"), None);
        assert_eq!(tun_unit("yip0"), None);
        assert_eq!(utun_unit("utun"), Some(0));
        assert_eq!(utun_unit("utun0"), Some(1));
        assert_eq!(utun_unit("utun17"), Some(18));
        assert_eq!(utun_unit("utun01"), None);
        assert_eq!(utun_unit("utunx"), None);
        assert_eq!(utun_unit("yip0"), None);
    }

    #[test]
    fn headers_carry_the_family() {
        let v4 = af_frame::header_for(&[0x45, 0]).unwrap();
        assert_eq!(u32::from_be_bytes(v4), libc::AF_INET as u32);
        let v6 = af_frame::header_for(&[0x60, 0]).unwrap();
        assert_eq!(u32::from_be_bytes(v6), libc::AF_INET6 as u32);
        assert!(af_frame::header_for(&[0x10]).is_err());
        assert!(af_frame::header_for(&[]).is_err());
    }

    #[test]
    fn framing_round_trips_through_a_pipe() {
        let mut fds = [0; 2];
        // SAFETY: `fds` has room for the two fds pipe(2) writes.
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        let (rd, wr) = (fds[0], fds[1]);
        let pkt = [0x45u8, 0, 0, 20, 1, 2, 3, 4];
        assert_eq!(af_frame::write(wr, &pkt), pkt.len() as libc::ssize_t);
        let mut raw = [0u8; 64];
        // SAFETY: `raw` is a live buffer of the length passed.
        let n = unsafe { libc::read(rd, raw.as_mut_ptr().cast(), raw.len()) };
        assert_eq!(n, (pkt.len() + 4) as libc::ssize_t);
        assert_eq!(&raw[..4], &(libc::AF_INET as u32).to_be_bytes());
        assert_eq!(&raw[4..n as usize], &pkt);
        // And back: the header is stripped.
        // SAFETY: `raw` is live for the length passed.
        unsafe { libc::write(wr, raw.as_ptr().cast(), n as usize) };
        let mut buf = [0u8; 64];
        assert_eq!(af_frame::read(rd, &mut buf), pkt.len() as libc::ssize_t);
        assert_eq!(&buf[..pkt.len()], &pkt);
        // Not IP: refused before the kernel.
        assert_eq!(af_frame::write(wr, &[0u8; 4]), -1);
        assert_eq!(
            io::Error::last_os_error().raw_os_error(),
            Some(libc::EINVAL)
        );
        for fd in [rd, wr] {
            // SAFETY: each is one of the pipe's fds, closed once.
            unsafe { libc::close(fd) };
        }
    }

    #[test]
    fn the_registry_tracks_fds() {
        let fd = 1_000_001;
        assert!(!af_frame::is_framed(fd));
        {
            let _t = Teardown::dup(fd).unwrap();
            assert!(af_frame::is_framed(fd));
        }
        assert!(!af_frame::is_framed(fd));
        assert!(!af_frame::is_framed(-1));
    }

    #[test]
    fn a_name_with_a_percent_sign_is_refused() {
        match create("tun%d", DeviceKind::Tun).err().unwrap() {
            DeviceError::Io(e) => assert_eq!(e.kind(), io::ErrorKind::InvalidInput),
            DeviceError::NameTooLong => panic!("wrong error"),
        }
    }

    #[test]
    fn tap_is_refused() {
        let e = create("tun9", DeviceKind::Tap).err().unwrap();
        match e {
            DeviceError::Io(e) => assert_eq!(e.kind(), io::ErrorKind::Unsupported),
            DeviceError::NameTooLong => panic!("wrong error"),
        }
    }

    /// Root only: a real device comes up, framed, and goes away again.
    #[test]
    fn a_tun_device_opens_when_root() {
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("SKIP a_tun_device_opens_when_root: not root");
            return;
        }
        let tun = create("tun97", DeviceKind::Tun).unwrap();
        assert_eq!(tun.name(), "tun97");
        assert!(tun.vnet_hdr_len().is_none());
        assert!(af_frame::is_framed(tun.as_raw_fd()));
        tun.set_mtu(1400).unwrap();
        let fd = tun.as_raw_fd();
        drop(tun);
        assert!(!af_frame::is_framed(fd));
    }
}
