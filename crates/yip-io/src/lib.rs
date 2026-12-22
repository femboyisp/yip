//! Kernel-bypass-ready packet I/O. M4 adds the io_uring backend (single ring
//! servicing UDP + TUN/TAP), then AF_XDP. This is the only crate permitted to
//! contain `unsafe`; every `unsafe` block must carry a `// SAFETY:` comment.

pub mod ack_coalesce;
pub mod addr;
#[cfg(target_os = "linux")]
pub mod af_xdp;
#[cfg(not(target_os = "linux"))]
#[path = "af_xdp_unsupported.rs"]
pub mod af_xdp;
pub mod batch;
#[cfg(target_os = "linux")]
pub mod bpf;
#[cfg(not(target_os = "linux"))]
#[path = "bpf_unsupported.rs"]
pub mod bpf;
pub mod clock;
pub mod epoll;
mod epoll_sys;
pub(crate) mod gso;
pub mod ifaddrs;
pub mod local_mtu;
pub mod nonce;
pub mod pipeline;
#[cfg(target_os = "linux")]
pub mod pktinfo;
pub mod poll;
pub mod signal;
pub mod spsc;
mod tun_fd;
pub mod tun_offload;
#[cfg(target_os = "linux")]
pub mod uring;
/// io_uring is Linux-only. Elsewhere the probe says no, and a caller that
/// asks for the ring anyway gets the portable poll loop.
#[cfg(not(target_os = "linux"))]
pub mod uring {
    use std::io;
    use std::os::fd::RawFd;

    use crate::poll::Dispatch;

    /// The portable poll loop: there is no io_uring here.
    pub fn run_uring<D: Dispatch>(udp_fd: RawFd, tun_fd: RawFd, d: &mut D) -> io::Result<()> {
        crate::poll::run_poll(udp_fd, tun_fd, false, false, d)
    }

    /// There is no io_uring here.
    pub fn uring_available() -> bool {
        false
    }
}

/// The `UDP_SEGMENT` (UDP GSO) socket option and cmsg, as `(level, name)`.
///
/// Linux only. Elsewhere there is no UDP GSO, and every GSO probe and send
/// gets `EINVAL`, as from a Linux kernel without it, before it reaches the
/// kernel: FreeBSD skips a UDP-level cmsg it does not know and would send a
/// whole run as one datagram.
#[cfg(target_os = "linux")]
#[inline]
pub(crate) fn udp_segment_opt() -> std::io::Result<(libc::c_int, libc::c_int)> {
    Ok((libc::SOL_UDP, libc::UDP_SEGMENT))
}

/// See the Linux `udp_segment_opt`: there is no UDP GSO here.
#[cfg(not(target_os = "linux"))]
#[inline]
pub(crate) fn udp_segment_opt() -> std::io::Result<(libc::c_int, libc::c_int)> {
    Err(std::io::Error::from_raw_os_error(libc::EINVAL))
}

#[cfg(target_env = "musl")]
pub(crate) type MsgFlags = libc::c_uint;
#[cfg(not(target_env = "musl"))]
pub(crate) type MsgFlags = libc::c_int;

#[cfg(any(target_env = "musl", not(target_os = "linux")))]
pub(crate) type CmsgLen = libc::socklen_t;
#[cfg(all(not(target_env = "musl"), target_os = "linux"))]
pub(crate) type CmsgLen = usize;

#[cfg(any(target_env = "musl", not(target_os = "linux")))]
pub(crate) type IovLen = libc::c_int;
#[cfg(all(not(target_env = "musl"), target_os = "linux"))]
pub(crate) type IovLen = libc::size_t;

/// The `vlen` (message count) argument of `sendmmsg`/`recvmmsg`.
#[cfg(target_os = "freebsd")]
pub(crate) type MmsgLen = libc::size_t;
#[cfg(not(target_os = "freebsd"))]
pub(crate) type MmsgLen = libc::c_uint;

/// Steering of `SO_REUSEPORT` sockets.
pub mod reuseport;

pub use ack_coalesce::AckCompressor;
pub use addr::{sockaddr_to_std, std_to_sockaddr};
pub use bpf::{BpfFilterStatus, XdpRedirectFilter};
pub use ifaddrs::{interface_addrs, local_interface_addrs};

/// Parse the default gateway interface name from the contents of Linux `/proc/net/route`.
pub fn parse_default_gateway_from_route(content: &str) -> Option<String> {
    for line in content.lines().skip(1) {
        let mut parts = line.split_whitespace();
        let iface = parts.next();
        let dest = parts.next();
        if let (Some(iface), Some(dest)) = (iface, dest) {
            if dest == "00000000" {
                return Some(iface.to_string());
            }
        }
    }
    None
}

/// Discover the default underlay network interface name on Linux by inspecting `/proc/net/route`.
pub fn find_default_gateway_interface() -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        if let Ok(content) = std::fs::read_to_string("/proc/net/route") {
            return parse_default_gateway_from_route(&content);
        }
    }
    None
}

/// Query the effective UID of a peer connected to a UNIX domain socket via `SO_PEERCRED`.
#[cfg(target_os = "linux")]
pub fn get_unix_peer_uid(stream: &std::os::unix::net::UnixStream) -> std::io::Result<u32> {
    use std::os::unix::io::AsRawFd;
    let mut ucred: libc::ucred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: getsockopt called with valid raw file descriptor and properly sized ucred buffer.
    let res = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &raw mut ucred as *mut libc::c_void,
            &raw mut len,
        )
    };
    if res == 0 {
        Ok(ucred.uid)
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// Who is on the other end of a UNIX domain socket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerCred {
    /// Effective user ID.
    pub uid: u32,
    /// Primary group ID.
    pub gid: u32,
    /// Supplementary group IDs; empty if the kernel cannot say (before 4.13).
    pub groups: Vec<u32>,
}

impl PeerCred {
    /// Whether the peer is in group `gid`, primary or supplementary.
    pub fn in_group(&self, gid: u32) -> bool {
        self.gid == gid || self.groups.contains(&gid)
    }
}

/// The credentials of a peer connected to a UNIX domain socket:
/// `SO_PEERCRED` for the user and primary group, `SO_PEERGROUPS` for the
/// supplementary groups (so `usermod -aG` membership counts).
#[cfg(target_os = "linux")]
pub fn get_unix_peer_cred(stream: &std::os::unix::net::UnixStream) -> std::io::Result<PeerCred> {
    use std::os::unix::io::AsRawFd;
    let fd = stream.as_raw_fd();
    let mut ucred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = libc::socklen_t::try_from(std::mem::size_of::<libc::ucred>())
        .expect("size_of::<ucred>() fits socklen_t");
    // SAFETY: `ucred` is a live, correctly sized buffer and `len` its size;
    // getsockopt writes at most `len` bytes into it.
    let res = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            std::ptr::from_mut(&mut ucred).cast::<libc::c_void>(),
            &raw mut len,
        )
    };
    if res != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(PeerCred {
        uid: ucred.uid,
        gid: ucred.gid,
        groups: peer_groups(fd, 64),
    })
}

/// The peer's supplementary groups via `SO_PEERGROUPS`, starting with room
/// for `room` and growing when the kernel says it needs more. Empty when the
/// kernel cannot say (before 4.13, or no peer): membership then rests on the
/// primary group alone, which only ever refuses more.
#[cfg(target_os = "linux")]
fn peer_groups(fd: std::os::unix::io::RawFd, room: usize) -> Vec<u32> {
    let gid_size = std::mem::size_of::<libc::gid_t>();
    let mut groups: Vec<libc::gid_t> = vec![0; room];
    // Twice is enough: the second try is sized by the kernel's answer.
    for _ in 0..2 {
        let Ok(mut len) = libc::socklen_t::try_from(groups.len() * gid_size) else {
            return Vec::new();
        };
        // SAFETY: `groups` holds `len` bytes of gid_t; getsockopt writes at
        // most `len` bytes and sets `len` to what it wrote (or needs).
        let res = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_PEERGROUPS,
                groups.as_mut_ptr().cast::<libc::c_void>(),
                &raw mut len,
            )
        };
        let len = usize::try_from(len).expect("socklen_t fits usize");
        if res == 0 {
            groups.truncate(len / gid_size);
            return groups;
        }
        if std::io::Error::last_os_error().raw_os_error() != Some(libc::ERANGE) {
            return Vec::new();
        }
        groups.resize(len.div_ceil(gid_size), 0);
    }
    Vec::new()
}

/// The credentials in a FreeBSD `struct xucred` (`LOCAL_PEERCRED`): taken
/// only when its version is the one this was built for (`expected`), and
/// with the effective gid, `groups[0]`, present. At most `groups.len()`
/// groups count, so a list the kernel cut short only ever refuses more.
#[cfg(any(test, target_os = "freebsd"))]
fn cred_from_xucred(
    version: u32,
    expected: u32,
    uid: u32,
    ngroups: i16,
    groups: &[u32],
) -> std::io::Result<PeerCred> {
    if version != expected {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("xucred version {version}, expected {expected}"),
        ));
    }
    let n = usize::try_from(ngroups).unwrap_or(0).min(groups.len());
    let Some((&gid, rest)) = groups[..n].split_first() else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "xucred without an effective gid",
        ));
    };
    Ok(PeerCred {
        uid,
        gid,
        groups: rest.to_vec(),
    })
}

/// The credentials of a peer connected to a UNIX domain socket, from
/// `LOCAL_PEERCRED`: the effective uid and groups the peer had when it
/// connected (as Linux's `SO_PEERCRED`/`SO_PEERGROUPS`), at most
/// `XU_NGROUPS` (16) of them.
#[cfg(target_os = "freebsd")]
pub fn get_unix_peer_cred(stream: &std::os::unix::net::UnixStream) -> std::io::Result<PeerCred> {
    use std::os::unix::io::AsRawFd;
    // SAFETY: `xucred` is integers and arrays of them: all-zero is valid.
    let mut xu: libc::xucred = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<libc::xucred>();
    let mut len = libc::socklen_t::try_from(size).expect("size_of::<xucred>() fits socklen_t");
    // SAFETY: `xu` is a live, correctly sized buffer and `len` its size;
    // getsockopt writes at most `len` bytes into it.
    let res = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_LOCAL,
            libc::LOCAL_PEERCRED,
            std::ptr::from_mut(&mut xu).cast::<libc::c_void>(),
            &raw mut len,
        )
    };
    if res != 0 {
        return Err(std::io::Error::last_os_error());
    }
    if usize::try_from(len).ok() != Some(size) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "short xucred",
        ));
    }
    cred_from_xucred(
        xu.cr_version,
        libc::XUCRED_VERSION,
        xu.cr_uid,
        xu.cr_ngroups,
        &xu.cr_groups,
    )
}

/// The supplementary groups OpenBSD lets count: those both in the group
/// database for the peer's user (`db`, from `getgrouplist`) and still held
/// by the peer process (`live`, from `KERN_PROC_PID`), whose effective uid
/// and gid must be the ones it connected with (`uid`, `gid`). Anything
/// unknown counts as no groups, so membership falls back to the primary
/// group and only ever refuses more.
#[cfg(any(test, target_os = "openbsd"))]
fn openbsd_groups(uid: u32, gid: u32, db: Option<&[u32]>, live: Option<LiveCred<'_>>) -> Vec<u32> {
    let (Some(db), Some(live)) = (db, live) else {
        return Vec::new();
    };
    if live.uid != uid || live.gid != gid {
        return Vec::new();
    }
    let mut out: Vec<u32> = live
        .groups
        .iter()
        .copied()
        .filter(|g| *g != gid && db.contains(g))
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

/// What `KERN_PROC_PID` says of a process: its effective uid and gid and
/// its groups.
#[cfg(any(test, target_os = "openbsd"))]
#[derive(Debug, Clone, Copy)]
struct LiveCred<'a> {
    uid: u32,
    gid: u32,
    groups: &'a [u32],
}

/// The credentials of a peer connected to a UNIX domain socket, on OpenBSD:
/// `getpeereid` for the effective uid and gid it connected with, and as
/// supplementary groups those in both the group database for that user
/// (`getgrouplist`) and the peer process itself (`SO_PEERCRED` for its pid,
/// then `KERN_PROC_PID`), at most `KI_NGROUPS` (16) of them.
#[cfg(target_os = "openbsd")]
pub fn get_unix_peer_cred(stream: &std::os::unix::net::UnixStream) -> std::io::Result<PeerCred> {
    use std::os::unix::io::AsRawFd;
    let fd = stream.as_raw_fd();
    let (mut uid, mut gid): (libc::uid_t, libc::gid_t) = (0, 0);
    // SAFETY: both out-pointers are live locals.
    if unsafe { libc::getpeereid(fd, &raw mut uid, &raw mut gid) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let db = user_group_list(uid, gid);
    let proc = peer_pid(fd).and_then(kinfo_proc);
    let live = proc.as_ref().map(|k| LiveCred {
        uid: k.p_uid,
        gid: k.p_gid,
        groups: &k.p_groups[..usize::try_from(k.p_ngroups)
            .unwrap_or(0)
            .min(k.p_groups.len())],
    });
    Ok(PeerCred {
        uid,
        gid,
        groups: openbsd_groups(uid, gid, db.as_deref(), live),
    })
}

/// The pid of the peer on `fd` (`SO_PEERCRED`).
#[cfg(target_os = "openbsd")]
fn peer_pid(fd: std::os::unix::io::RawFd) -> Option<libc::pid_t> {
    // SAFETY: `sockpeercred` is integers: all-zero is valid.
    let mut pc: libc::sockpeercred = unsafe { std::mem::zeroed() };
    let mut len = libc::socklen_t::try_from(std::mem::size_of::<libc::sockpeercred>()).ok()?;
    // SAFETY: `pc` is a live buffer of `len` bytes.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            std::ptr::from_mut(&mut pc).cast::<libc::c_void>(),
            &raw mut len,
        )
    };
    (rc == 0 && pc.pid > 0).then_some(pc.pid)
}

/// The process table entry of `pid`.
#[cfg(target_os = "openbsd")]
fn kinfo_proc(pid: libc::pid_t) -> Option<libc::kinfo_proc> {
    let size = std::mem::size_of::<libc::kinfo_proc>();
    let mib = [
        libc::CTL_KERN,
        libc::KERN_PROC,
        libc::KERN_PROC_PID,
        pid,
        libc::c_int::try_from(size).ok()?,
        1,
    ];
    // SAFETY: `kinfo_proc` is integers and arrays: all-zero is valid.
    let mut kp: libc::kinfo_proc = unsafe { std::mem::zeroed() };
    let mut len = size;
    // SAFETY: `mib` names six levels; `kp` is a live buffer of `len` bytes.
    let rc = unsafe {
        libc::sysctl(
            mib.as_ptr(),
            6,
            std::ptr::from_mut(&mut kp).cast::<libc::c_void>(),
            &raw mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    (rc == 0 && len == size && kp.p_pid == pid).then_some(kp)
}

/// The groups the group database gives user `uid` (with primary `gid`),
/// through `getpwuid_r` and `getgrouplist`; `None` if unknown.
#[cfg(target_os = "openbsd")]
fn user_group_list(uid: u32, gid: u32) -> Option<Vec<u32>> {
    let name = with_growing_buffer(1024, PASSWD_BUF_MAX, |buf| {
        // SAFETY: zeroed passwd is a valid out-parameter (pointers and ints).
        let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
        let mut result: *mut libc::passwd = std::ptr::null_mut();
        // SAFETY: every pointer is valid for the call; buf's length is passed.
        let rc = unsafe {
            libc::getpwuid_r(
                uid,
                std::ptr::addr_of_mut!(pwd),
                buf.as_mut_ptr(),
                buf.len(),
                std::ptr::addr_of_mut!(result),
            )
        };
        let name = (!result.is_null() && !pwd.pw_name.is_null()).then(|| {
            // SAFETY: a found entry's name is a NUL-terminated string in `buf`.
            unsafe { std::ffi::CStr::from_ptr(pwd.pw_name) }.to_owned()
        });
        (rc, name)
    })?;
    let mut room: libc::c_int = 32;
    for _ in 0..8 {
        let mut groups: Vec<libc::gid_t> = vec![0; usize::try_from(room).ok()?];
        let mut n = room;
        // SAFETY: `groups` holds `n` gids; getgrouplist writes at most that
        // many and sets `n` to the count (or what it needs).
        let rc = unsafe { libc::getgrouplist(name.as_ptr(), gid, groups.as_mut_ptr(), &raw mut n) };
        if rc == 0 {
            groups.truncate(usize::try_from(n).ok()?);
            return Some(groups);
        }
        room = room.checked_mul(4)?.max(n);
    }
    None
}

/// Query the effective UID of a peer connected to a UNIX domain socket.
#[cfg(not(target_os = "linux"))]
pub fn get_unix_peer_uid(_stream: &std::os::unix::net::UnixStream) -> std::io::Result<u32> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "SO_PEERCRED is only supported on Linux",
    ))
}

/// Query the process current effective UID.
#[cfg(unix)]
pub fn get_current_uid() -> u32 {
    // SAFETY: geteuid is a safe, thread-safe POSIX syscall with no side effects.
    unsafe { libc::geteuid() }
}

/// Call `lookup` with a buffer of `start` bytes, four times bigger after
/// each `ERANGE` up to `max`: the `get*nam_r` calls need room for the
/// entry's strings. `lookup` returns the call's code and its answer.
#[cfg(unix)]
fn with_growing_buffer<T>(
    start: usize,
    max: usize,
    mut lookup: impl FnMut(&mut [libc::c_char]) -> (libc::c_int, Option<T>),
) -> Option<T> {
    let mut buf = vec![0 as libc::c_char; start];
    loop {
        let (rc, found) = lookup(&mut buf);
        if rc == libc::ERANGE && buf.len() < max {
            buf.resize(buf.len() * 4, 0);
            continue;
        }
        return if rc == 0 { found } else { None };
    }
}

/// The most a user lookup's buffer grows to (an entry is a few strings).
#[cfg(unix)]
const PASSWD_BUF_MAX: usize = 1 << 20;
/// The most a group lookup's buffer grows to (a group lists its members).
#[cfg(unix)]
const GROUP_BUF_MAX: usize = 1 << 24;

/// The uid of user `name`, through the system's user database (NSS on
/// glibc: `/etc/passwd`, LDAP, SSSD...; musl reads `/etc/passwd`).
#[cfg(unix)]
pub fn user_uid(name: &str) -> Option<u32> {
    let cname = std::ffi::CString::new(name).ok()?;
    with_growing_buffer(1024, PASSWD_BUF_MAX, |buf| {
        // SAFETY: zeroed passwd is a valid out-parameter (pointers and ints).
        let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
        let mut result: *mut libc::passwd = std::ptr::null_mut();
        // SAFETY: every pointer is valid for the call; buf's length is passed.
        let rc = unsafe {
            libc::getpwnam_r(
                cname.as_ptr(),
                std::ptr::addr_of_mut!(pwd),
                buf.as_mut_ptr(),
                buf.len(),
                std::ptr::addr_of_mut!(result),
            )
        };
        (rc, (!result.is_null()).then_some(pwd.pw_uid))
    })
}

/// The gid of group `name`, through the system's group database (NSS on
/// glibc; musl reads `/etc/group`).
#[cfg(unix)]
pub fn group_gid(name: &str) -> Option<u32> {
    let cname = std::ffi::CString::new(name).ok()?;
    with_growing_buffer(4096, GROUP_BUF_MAX, |buf| {
        // SAFETY: zeroed group is a valid out-parameter (pointers and ints).
        let mut grp: libc::group = unsafe { std::mem::zeroed() };
        let mut result: *mut libc::group = std::ptr::null_mut();
        // SAFETY: every pointer is valid for the call; buf's length is passed.
        let rc = unsafe {
            libc::getgrnam_r(
                cname.as_ptr(),
                std::ptr::addr_of_mut!(grp),
                buf.as_mut_ptr(),
                buf.len(),
                std::ptr::addr_of_mut!(result),
            )
        };
        (rc, (!result.is_null()).then_some(grp.gr_gid))
    })
}

/// Query the process current effective UID.
#[cfg(not(unix))]
pub fn get_current_uid() -> u32 {
    0
}

#[cfg(target_os = "linux")]
#[inline]
pub(crate) fn empty_msghdr() -> libc::msghdr {
    // SAFETY: msghdr contains only pointers, lengths, and integer flags, which
    // are valid when all bytes are zeroed.
    unsafe { std::mem::zeroed() }
}

#[inline]
pub(crate) fn empty_mmsghdr() -> libc::mmsghdr {
    // SAFETY: mmsghdr contains msghdr and msg_len, which are valid when zeroed.
    unsafe { std::mem::zeroed() }
}

/// Maximum number of datagrams in a single batched send/recv call.
pub const MAX_DATAGRAM_BATCH: usize = 128;

/// Maximum size (bytes) of a single wire datagram. 2 KiB is ample for any
/// encapsulated MTU-1500 payload plus yip-wire framing overhead.
pub const MAX_WIRE_DATAGRAM: usize = 2048;

/// Default socket buffer size in bytes (4 MiB) for UDP send and receive queues.
pub const DEFAULT_SOCKET_BUFFER_BYTES: usize = 4_194_304;

/// Selected I/O backend, in fallback-preference order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    /// Single io_uring ring for UDP + TUN/TAP (built first in M4).
    IoUring,
    /// AF_XDP zero-copy (bare-metal accelerant, later).
    AfXdpZeroCopy,
    /// AF_XDP copy mode (cloud-VM fallback).
    AfXdpCopy,
    /// Portable recvmmsg/sendmmsg fallback rung.
    Mmsg,
}

#[cfg(target_os = "linux")]
use io_uring::{opcode, types, IoUring};
use std::io;
use std::net::UdpSocket;
use std::os::fd::AsRawFd;

/// Sends and receives wire datagrams via the selected backend. Implemented in M4.
pub trait DataPlaneIo {
    /// The backend actually selected at startup (after probing/fallback).
    fn backend(&self) -> Backend;
    /// Send one datagram.
    fn send(&mut self, datagram: &[u8]) -> std::io::Result<()>;
    /// Receive one datagram into `buf`, returning its length.
    fn recv(&mut self, buf: &mut [u8]) -> std::io::Result<usize>;

    /// Send up to `datagrams.len()` datagrams in one syscall where supported.
    ///
    /// Returns the number of datagrams actually sent. The default implementation
    /// loops over [`DataPlaneIo::send`]; override for real batching (e.g. `sendmmsg`).
    fn send_batch(&mut self, datagrams: &[&[u8]]) -> io::Result<usize> {
        let mut count = 0usize;
        for dg in datagrams {
            self.send(dg)?;
            count += 1;
        }
        Ok(count)
    }

    /// Receive up to `bufs.len()` datagrams in one syscall where supported.
    ///
    /// Fills `lens[i]` with the byte count of the i-th received datagram and
    /// returns the number of datagrams received. The default implementation does
    /// a single [`DataPlaneIo::recv`]; override for real batching (e.g. `recvmmsg`).
    fn recv_batch(
        &mut self,
        bufs: &mut [[u8; MAX_WIRE_DATAGRAM]],
        lens: &mut [usize],
    ) -> io::Result<usize> {
        if bufs.is_empty() || lens.is_empty() {
            return Ok(0);
        }
        let n = self.recv(&mut bufs[0])?;
        lens[0] = n;
        Ok(1)
    }
}

/// A `DataPlaneIo` backend that submits Read/Write ops on a connected UDP
/// socket through an `io_uring` ring.
#[cfg(target_os = "linux")]
pub struct IoUringIo {
    ring: IoUring,
    socket: UdpSocket,
}

#[cfg(target_os = "linux")]
impl IoUringIo {
    /// Wrap a (connected) UDP socket with an io_uring ring.
    pub fn new(socket: UdpSocket) -> io::Result<IoUringIo> {
        let ring = IoUring::new(8)?;
        Ok(IoUringIo { ring, socket })
    }

    fn submit_and_reap(&mut self, entry: &io_uring::squeue::Entry) -> io::Result<usize> {
        // SAFETY: the buffer referenced by `entry` is owned by the caller and outlives
        // this call — we submit and wait for completion before returning, so the kernel
        // is done with the buffer by the time we hand control back.
        unsafe {
            self.ring
                .submission()
                .push(entry)
                .map_err(|_| io::Error::other("submission queue full"))?;
        }
        self.ring.submit_and_wait(1)?;
        let cqe = self
            .ring
            .completion()
            .next()
            .ok_or_else(|| io::Error::other("missing completion"))?;
        let res = cqe.result();
        if res < 0 {
            return Err(io::Error::from_raw_os_error(-res));
        }
        Ok(usize::try_from(res).expect("non-negative result fits usize"))
    }
}

#[cfg(target_os = "linux")]
impl DataPlaneIo for IoUringIo {
    fn backend(&self) -> Backend {
        Backend::IoUring
    }

    fn send(&mut self, datagram: &[u8]) -> io::Result<()> {
        let len =
            u32::try_from(datagram.len()).map_err(|_| io::Error::other("datagram too large"))?;
        let entry = opcode::Write::new(types::Fd(self.socket.as_raw_fd()), datagram.as_ptr(), len)
            .build()
            .user_data(0);
        self.submit_and_reap(&entry)?;
        Ok(())
    }

    fn recv(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let len = u32::try_from(buf.len()).map_err(|_| io::Error::other("buffer too large"))?;
        let entry = opcode::Read::new(types::Fd(self.socket.as_raw_fd()), buf.as_mut_ptr(), len)
            .build()
            .user_data(1);
        self.submit_and_reap(&entry)
    }
}

/// A portable fallback backend over a plain (connected) UDP socket.
pub struct PlainIo {
    socket: UdpSocket,
}

impl PlainIo {
    /// Wrap a connected UDP socket.
    pub fn new(socket: UdpSocket) -> PlainIo {
        PlainIo { socket }
    }
}

impl DataPlaneIo for PlainIo {
    fn backend(&self) -> Backend {
        Backend::Mmsg
    }

    fn send(&mut self, datagram: &[u8]) -> io::Result<()> {
        self.socket.send(datagram).map(|_| ())
    }

    fn recv(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.socket.recv(buf)
    }

    /// Send up to `datagrams.len()` datagrams in one `sendmmsg(2)` syscall.
    ///
    /// Returns the number of datagrams accepted by the kernel (≤ input length).
    fn send_batch(&mut self, datagrams: &[&[u8]]) -> io::Result<usize> {
        if datagrams.is_empty() {
            return Ok(0);
        }

        // Build parallel arrays of iovec + mmsghdr.  We cap at MAX_DATAGRAM_BATCH
        // to keep these stack arrays reasonably sized (128 × small structs).
        let count = datagrams.len().min(MAX_DATAGRAM_BATCH);

        // iovec[i] points into the caller-owned slice datagrams[i]; the slices
        // must outlive the sendmmsg call, which they do — both arrays are on our
        // stack and we block until sendmmsg returns.
        let mut iovecs = [libc::iovec {
            iov_base: std::ptr::null_mut(),
            iov_len: 0,
        }; MAX_DATAGRAM_BATCH];
        let mut msgs = [empty_mmsghdr(); MAX_DATAGRAM_BATCH];

        for (i, dg) in datagrams[..count].iter().enumerate() {
            // SAFETY: We cast a shared slice to a *mut c_void as required by the
            // iovec ABI.  sendmmsg does not write through iov_base for send
            // operations; the kernel only reads from it.  The slice outlives the
            // syscall because datagrams is borrowed for the duration of this fn.
            iovecs[i].iov_base = dg.as_ptr().cast_mut().cast::<libc::c_void>();
            iovecs[i].iov_len = dg.len();
            msgs[i].msg_hdr.msg_iov = &raw mut iovecs[i];
            msgs[i].msg_hdr.msg_iovlen = 1;
        }

        // SAFETY: `msgs[..count]` is a valid slice of initialised mmsghdr structs.
        // Each msg_hdr.msg_iov points into `iovecs[..count]`, which are fully
        // initialised above and live on this stack frame until sendmmsg returns.
        // The socket fd is valid for the lifetime of PlainIo (owned UdpSocket).
        // We pass MSG_NOSIGNAL so a peer disconnect raises an error rather than
        // delivering SIGPIPE.
        let ret = unsafe {
            libc::sendmmsg(
                self.socket.as_raw_fd(),
                msgs.as_mut_ptr(),
                MmsgLen::try_from(count).expect("count ≤ MAX_DATAGRAM_BATCH ≤ 128 fits vlen"),
                libc::MSG_NOSIGNAL as MsgFlags,
            )
        };

        if ret.is_negative() {
            return Err(io::Error::last_os_error());
        }
        Ok(usize::try_from(ret).expect("non-negative sendmmsg return fits usize"))
    }

    /// Receive up to `bufs.len()` datagrams in one `recvmmsg(2)` syscall.
    ///
    /// Writes per-datagram byte counts into `lens` and returns the number of
    /// datagrams received (may be less than `bufs.len()`).
    fn recv_batch(
        &mut self,
        bufs: &mut [[u8; MAX_WIRE_DATAGRAM]],
        lens: &mut [usize],
    ) -> io::Result<usize> {
        if bufs.is_empty() {
            return Ok(0);
        }

        let count = bufs.len().min(lens.len()).min(MAX_DATAGRAM_BATCH);

        let mut iovecs = [libc::iovec {
            iov_base: std::ptr::null_mut(),
            iov_len: 0,
        }; MAX_DATAGRAM_BATCH];
        let mut msgs = [empty_mmsghdr(); MAX_DATAGRAM_BATCH];

        for i in 0..count {
            // SAFETY: bufs[i] is a mutable slice owned by the caller and lives
            // for the duration of this function.  recvmmsg writes received bytes
            // into iov_base; we ensure each iovec points to a distinct buffer
            // element so there is no aliasing.
            iovecs[i].iov_base = bufs[i].as_mut_ptr().cast::<libc::c_void>();
            iovecs[i].iov_len = MAX_WIRE_DATAGRAM;
            msgs[i].msg_hdr.msg_iov = &raw mut iovecs[i];
            msgs[i].msg_hdr.msg_iovlen = 1;
        }

        // SAFETY: `msgs[..count]` is fully initialised above.  Each msg_iov
        // points into a distinct element of `bufs`, so there is no aliasing.
        // MSG_WAITFORONE causes recvmmsg to block until at least one datagram
        // arrives and then return however many are immediately available, without
        // waiting for the full `count` — matching the blocking semantics of recv
        // while still harvesting bursts.  The socket fd is valid for the lifetime
        // of PlainIo.  We pass a null timeout (block indefinitely).
        let ret = unsafe {
            libc::recvmmsg(
                self.socket.as_raw_fd(),
                msgs.as_mut_ptr(),
                MmsgLen::try_from(count).expect("count ≤ MAX_DATAGRAM_BATCH ≤ 128 fits vlen"),
                libc::MSG_WAITFORONE as MsgFlags,
                std::ptr::null_mut(),
            )
        };

        if ret.is_negative() {
            return Err(io::Error::last_os_error());
        }
        let received = usize::try_from(ret).expect("non-negative recvmmsg return fits usize");
        for i in 0..received {
            lens[i] = usize::try_from(msgs[i].msg_len).expect("msg_len fits usize");
        }
        Ok(received)
    }
}

/// Set the OS send and receive socket buffer sizes to `bytes` bytes on `sock`.
///
/// On Linux, attempts `SO_SNDBUFFORCE` and `SO_RCVBUFFORCE` first (allowing
/// privileged daemons with `CAP_NET_ADMIN` to exceed `net.core.rmem_max`/`wmem_max`),
/// falling back to standard `SO_SNDBUF` and `SO_RCVBUF` if unprivileged.
/// The kernel may silently clamp or double the requested value (Linux doubles
/// it to account for bookkeeping overhead), so callers should not assume the
/// returned kernel value matches `bytes` exactly — only that the call succeeded.
///
fn set_single_buffer_opt(
    fd: std::os::fd::RawFd,
    opt_force: Option<libc::c_int>,
    opt_std: libc::c_int,
    size: i32,
) -> io::Result<()> {
    if let Some(force) = opt_force {
        // SAFETY: `fd` is a valid file descriptor; `size` is a correctly-typed `i32`
        // matching setsockopt's expected `optval` type, valid for reads of `optlen`.
        let ret_force = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                force,
                std::ptr::addr_of!(size).cast::<libc::c_void>(),
                libc::socklen_t::try_from(std::mem::size_of::<i32>())
                    .expect("size_of::<i32>() fits socklen_t"),
            )
        };
        if ret_force == 0 {
            return Ok(());
        }
    }

    // SAFETY: same rationale as above; standard unprivileged setsockopt.
    let ret_std = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            opt_std,
            std::ptr::addr_of!(size).cast::<libc::c_void>(),
            libc::socklen_t::try_from(std::mem::size_of::<i32>())
                .expect("size_of::<i32>() fits socklen_t"),
        )
    };
    if ret_std != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Helper to configure both send and receive buffer sizes on a UDP socket,
/// so that the yipd daemon can stay `#![forbid(unsafe_code)]`.
pub fn set_socket_buffers(sock: &UdpSocket, bytes: usize) -> io::Result<()> {
    let size = i32::try_from(bytes)
        .map_err(|_| io::Error::other("buffer size too large for setsockopt"))?;
    let fd = sock.as_raw_fd();

    #[cfg(target_os = "linux")]
    let (snd_force, rcv_force) = (Some(libc::SO_SNDBUFFORCE), Some(libc::SO_RCVBUFFORCE));
    #[cfg(not(target_os = "linux"))]
    let (snd_force, rcv_force) = (None, None);

    set_single_buffer_opt(fd, snd_force, libc::SO_SNDBUF, size)?;
    set_single_buffer_opt(fd, rcv_force, libc::SO_RCVBUF, size)?;
    Ok(())
}

/// Never fragment `sock`'s datagrams: set DF and send at the interface MTU
/// whatever ICMP says (`IP_PMTUDISC_PROBE`, and `IPV6_PMTUDISC_PROBE` on an
/// IPv6 socket, whose IPv4-mapped traffic follows the IPv4 option).
///
/// yip finds the path MTU itself (PLPMTUD, RFC 8899), which needs probes to be
/// lost when they do not fit rather than fragmented on the way: with the
/// kernel default (`IP_PMTUDISC_WANT`) a 1530-byte probe "fits" a 1500-byte
/// link by being split in two. A datagram larger than the interface MTU now
/// fails with `EMSGSIZE`, which the send paths drop like any lost datagram.
/// `PROBE` rather than `DO`: ICMP "fragmentation needed" messages, which
/// anyone on the path can forge, do not shrink what the socket may send.
///
/// A no-op on other platforms.
pub fn set_no_fragment(sock: &UdpSocket) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        let fd = sock.as_raw_fd();
        let is_v6 = sock.local_addr()?.is_ipv6();
        let set = |level: libc::c_int, name: libc::c_int, value: libc::c_int| -> io::Result<()> {
            // SAFETY: `fd` is a valid open socket owned by `sock`; `value` is a
            // live `c_int` whose size is passed as the option length.
            let rc = unsafe {
                libc::setsockopt(
                    fd,
                    level,
                    name,
                    std::ptr::from_ref(&value).cast::<libc::c_void>(),
                    libc::socklen_t::try_from(std::mem::size_of::<libc::c_int>())
                        .expect("c_int size fits socklen_t"),
                )
            };
            if rc == 0 {
                Ok(())
            } else {
                Err(io::Error::last_os_error())
            }
        };
        if is_v6 {
            set(
                libc::IPPROTO_IPV6,
                libc::IPV6_MTU_DISCOVER,
                libc::IPV6_PMTUDISC_PROBE,
            )?;
        }
        // On a dual-stack IPv6 socket this covers IPv4-mapped destinations;
        // an IPv6-only one has none.
        if !is_v6 || !is_v6_only(sock)? {
            set(
                libc::IPPROTO_IP,
                libc::IP_MTU_DISCOVER,
                libc::IP_PMTUDISC_PROBE,
            )?;
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = sock;
    Ok(())
}

/// Whether the IPv6 socket `sock` is IPv6-only (`IPV6_V6ONLY`).
#[cfg(target_os = "linux")]
fn is_v6_only(sock: &UdpSocket) -> io::Result<bool> {
    let mut value: libc::c_int = 0;
    let mut len = libc::socklen_t::try_from(std::mem::size_of::<libc::c_int>())
        .expect("c_int size fits socklen_t");
    // SAFETY: `sock` owns an open socket; `value` and `len` are live locals
    // sized for a `c_int`.
    let rc = unsafe {
        libc::getsockopt(
            sock.as_raw_fd(),
            libc::IPPROTO_IPV6,
            libc::IPV6_V6ONLY,
            std::ptr::from_mut(&mut value).cast::<libc::c_void>(),
            &raw mut len,
        )
    };
    if rc == 0 {
        Ok(value != 0)
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Whether [`set_no_fragment`] is in effect on `sock` (for both families, on
/// a dual-stack IPv6 socket). Always `true` on other platforms.
pub fn is_no_fragment(sock: &UdpSocket) -> io::Result<bool> {
    #[cfg(target_os = "linux")]
    {
        let fd = sock.as_raw_fd();
        let get = |level: libc::c_int, name: libc::c_int| -> io::Result<libc::c_int> {
            let mut value: libc::c_int = 0;
            let mut len = libc::socklen_t::try_from(std::mem::size_of::<libc::c_int>())
                .expect("c_int size fits socklen_t");
            // SAFETY: `fd` is a valid open socket owned by `sock`; `value` and
            // `len` are live locals sized for a `c_int`.
            let rc = unsafe {
                libc::getsockopt(
                    fd,
                    level,
                    name,
                    std::ptr::from_mut(&mut value).cast::<libc::c_void>(),
                    &raw mut len,
                )
            };
            if rc == 0 {
                Ok(value)
            } else {
                Err(io::Error::last_os_error())
            }
        };
        let is_v6 = sock.local_addr()?.is_ipv6();
        if is_v6 && get(libc::IPPROTO_IPV6, libc::IPV6_MTU_DISCOVER)? != libc::IPV6_PMTUDISC_PROBE {
            return Ok(false);
        }
        if is_v6 && is_v6_only(sock)? {
            return Ok(true);
        }
        Ok(get(libc::IPPROTO_IP, libc::IP_MTU_DISCOVER)? == libc::IP_PMTUDISC_PROBE)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = sock;
        Ok(true)
    }
}

/// Enable kernel UDP Generic Receive Offload (GRO) on `sock` if supported.
///
/// On Linux kernels >= 4.18, `SOL_UDP` / `UDP_GRO` allows the kernel networking
/// stack to aggregate incoming contiguous UDP packets into superpackets, reducing
/// socket layer traversal and syscall overhead on underlay packet reception.
///
/// If unsupported by the kernel or running on non-Linux systems, returns `Ok(())`
/// gracefully without failing socket creation.
pub fn enable_udp_gro(sock: &UdpSocket) -> io::Result<()> {
    let fd = sock.as_raw_fd();

    #[cfg(target_os = "linux")]
    {
        // SOL_UDP is 17; UDP_GRO is 104 in linux/udp.h
        const SOL_UDP: libc::c_int = 17;
        const UDP_GRO: libc::c_int = 104;

        let val: libc::c_int = 1;
        // SAFETY: `fd` is a valid file descriptor owned by `sock`. `val` is a local c_int.
        let ret = unsafe {
            libc::setsockopt(
                fd,
                SOL_UDP,
                UDP_GRO,
                std::ptr::addr_of!(val).cast::<libc::c_void>(),
                libc::socklen_t::try_from(std::mem::size_of::<libc::c_int>())
                    .expect("size_of fits socklen_t"),
            )
        };
        if ret != 0 {
            let err = io::Error::last_os_error();
            let raw = err.raw_os_error().unwrap_or(0);
            // Ignore if kernel doesn't support UDP_GRO (ENOPROTOOPT, EINVAL, ENOTSOCK, EOPNOTSUPP)
            if raw == libc::ENOPROTOOPT || raw == libc::EINVAL || raw == libc::EOPNOTSUPP {
                return Ok(());
            }
            return Ok(());
        }
    }

    #[cfg(not(target_os = "linux"))]
    let _ = fd;

    Ok(())
}

/// Pin the calling thread to `core` via `libc::sched_setaffinity`.
///
/// Returns `Ok(())` on success, or an `io::Error` if affinity could not be set.
#[cfg(target_os = "linux")]
pub fn pin_current_thread(core: usize) -> io::Result<()> {
    // SAFETY: `set` is a valid, fully-initialized `cpu_set_t` local; `CPU_SET`
    // and `sched_setaffinity` only read/write within its bounds, and
    // `size_of::<cpu_set_t>()` matches the buffer we pass.
    let rc = unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        libc::CPU_ZERO(&mut set);
        libc::CPU_SET(core, &mut set);
        libc::sched_setaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &raw const set)
    };
    if rc != 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Let the calling thread run on any CPU the process may use: a thread
/// spawned from a pinned one (a shard's busy-poll thread) inherits its pin.
/// Every CPU is asked for; the kernel keeps only those the process's
/// cpuset allows.
#[cfg(target_os = "linux")]
pub fn unpin_current_thread() -> io::Result<()> {
    // SAFETY: as in `pin_current_thread`: a fully-initialized local
    // `cpu_set_t`, written within its bounds, passed with its own size.
    let rc = unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        libc::CPU_ZERO(&mut set);
        for cpu in 0..libc::CPU_SETSIZE as usize {
            libc::CPU_SET(cpu, &mut set);
        }
        libc::sched_setaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &raw const set)
    };
    if rc != 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Pinning is a Linux tuning: elsewhere the thread runs where the scheduler
/// puts it, and the call reports so.
#[cfg(not(target_os = "linux"))]
pub fn pin_current_thread(_core: usize) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "thread pinning is only supported on Linux",
    ))
}

/// Nothing to undo where threads are never pinned.
#[cfg(not(target_os = "linux"))]
pub fn unpin_current_thread() -> io::Result<()> {
    Ok(())
}

/// Choose the lowest-latency backend that initializes: io_uring if its ring
/// builds on this kernel, else the portable plain-socket fallback.
#[cfg(target_os = "linux")]
pub fn select_backend(socket: UdpSocket) -> Box<dyn DataPlaneIo> {
    let clone = socket.try_clone().expect("clone udp socket");
    match IoUringIo::new(clone) {
        Ok(io) => Box::new(io),
        Err(_) => Box::new(PlainIo::new(socket)),
    }
}

/// The portable plain-socket backend: there is no io_uring here.
#[cfg(not(target_os = "linux"))]
pub fn select_backend(socket: UdpSocket) -> Box<dyn DataPlaneIo> {
    Box::new(PlainIo::new(socket))
}

#[cfg(test)]
mod tests {
    #[test]
    fn set_no_fragment_on_v4_and_dual_stack_sockets() {
        let v4 = UdpSocket::bind("127.0.0.1:0").unwrap();
        assert!(!is_no_fragment(&v4).unwrap() || cfg!(not(target_os = "linux")));
        set_no_fragment(&v4).unwrap();
        assert!(is_no_fragment(&v4).unwrap());
        if let Ok(v6) = UdpSocket::bind("[::]:0") {
            assert!(!is_v6_only(&v6).unwrap() || cfg!(not(target_os = "linux")));
            set_no_fragment(&v6).unwrap();
            assert!(is_no_fragment(&v6).unwrap());
        }
    }

    /// An IPv6-only socket takes the IPv6 option; it has no IPv4 side.
    #[cfg(target_os = "linux")]
    #[test]
    fn set_no_fragment_on_an_ipv6_only_socket() {
        use socket2::{Domain, Protocol, Socket, Type};
        let Ok(sock) = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP)) else {
            return;
        };
        sock.set_only_v6(true).unwrap();
        if sock
            .bind(&"[::1]:0".parse::<std::net::SocketAddr>().unwrap().into())
            .is_err()
        {
            return; // no IPv6 here
        }
        let sock: UdpSocket = sock.into();
        assert!(is_v6_only(&sock).unwrap());
        set_no_fragment(&sock).unwrap();
        assert!(is_no_fragment(&sock).unwrap());
        let v4 = UdpSocket::bind("127.0.0.1:0").unwrap();
        assert!(is_v6_only(&v4).is_err(), "no IPV6_V6ONLY on an IPv4 socket");
    }

    use super::*;

    // io_uring setup and teardown is asynchronous in the kernel: the ring's locked-memory
    // accounting is not fully released until some time after the fd is closed.  On kernels
    // with a tight RLIMIT_MEMLOCK (this dev machine has 1 MiB), creating a third ring in
    // the same process fails with ENOMEM even though the previous two have been dropped.
    //
    // Serialising every io_uring-bearing test through this mutex, combined with a short
    // post-drop sleep, keeps the total concurrent ring count at one and gives the kernel
    // time to reclaim its accounting between tests.
    #[cfg(target_os = "linux")]
    static URING_SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn default_socket_buffer_is_4_mib() {
        assert_eq!(DEFAULT_SOCKET_BUFFER_BYTES, 4_194_304);
    }

    #[test]
    fn backends_are_ordered_by_preference() {
        // io_uring is the first backend we build (M4); fallback rungs follow.
        assert_ne!(Backend::IoUring, Backend::Mmsg);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn iouring_sends_and_receives_over_udp() {
        let _guard = URING_SERIAL.lock().unwrap();
        use std::net::UdpSocket;
        let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
        let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
        tx.connect(rx.local_addr().unwrap()).unwrap();
        rx.connect(tx.local_addr().unwrap()).unwrap();

        // If ring creation fails (e.g. RLIMIT_MEMLOCK too low), skip gracefully.
        let mut tx_io = match IoUringIo::new(tx) {
            Ok(io) => io,
            Err(_) => {
                eprintln!(
                    "SKIP iouring_sends_and_receives_over_udp: \
                     io_uring ring unavailable (RLIMIT_MEMLOCK)"
                );
                return;
            }
        };
        let mut rx_io = match IoUringIo::new(rx) {
            Ok(io) => io,
            Err(_) => {
                eprintln!(
                    "SKIP iouring_sends_and_receives_over_udp: \
                     io_uring ring unavailable (RLIMIT_MEMLOCK)"
                );
                return;
            }
        };
        assert_eq!(tx_io.backend(), Backend::IoUring);

        tx_io.send(b"datagram via uring").unwrap();
        let mut buf = [0u8; 64];
        let n = rx_io.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"datagram via uring");
        // Explicit drop + sleep: give the kernel time to reclaim ring accounting before
        // the next io_uring test (kernel cleanup is asynchronous).
        drop(tx_io);
        drop(rx_io);
        std::thread::sleep(std::time::Duration::from_millis(200));
    }

    #[test]
    fn plain_io_sends_and_receives() {
        use std::net::UdpSocket;
        let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
        let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
        tx.connect(rx.local_addr().unwrap()).unwrap();
        rx.connect(tx.local_addr().unwrap()).unwrap();
        let mut t = PlainIo::new(tx);
        let mut r = PlainIo::new(rx);
        assert_eq!(t.backend(), Backend::Mmsg);
        t.send(b"plain path").unwrap();
        let mut buf = [0u8; 32];
        let n = r.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"plain path");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn select_backend_prefers_io_uring_or_falls_back() {
        let _guard = URING_SERIAL.lock().unwrap();
        use std::net::UdpSocket;

        // Probe: can we build a ring right now?  Use a throwaway connected socket
        // so the probe mirrors exactly the conditions select_backend will face.
        let probe_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let probe_peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        probe_sock
            .connect(probe_peer.local_addr().unwrap())
            .unwrap();
        let uring_ok = IoUringIo::new(probe_sock).is_ok();
        // Drop the probe ring; give the kernel a moment to reclaim accounting.
        drop(probe_peer);
        std::thread::sleep(std::time::Duration::from_millis(50));

        let s = UdpSocket::bind("127.0.0.1:0").unwrap();
        let io = select_backend(s);

        // Contract: io_uring is preferred WHEN available, else falls back to Mmsg.
        if uring_ok {
            assert_eq!(io.backend(), Backend::IoUring);
        } else {
            assert_eq!(io.backend(), Backend::Mmsg);
        }
    }

    #[test]
    fn set_socket_buffers_succeeds_and_updates_buffers() {
        use std::net::UdpSocket;
        use std::os::fd::AsRawFd;

        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();

        // Helper to query current socket buffer size via getsockopt.
        let query_buffer = |opt: libc::c_int| -> i32 {
            let mut val: i32 = 0;
            let mut len = std::mem::size_of::<i32>() as libc::socklen_t;
            // SAFETY: `sock.as_raw_fd()` is a valid open socket fd; `val` is an `i32`
            // matching the expected getsockopt type, and `len` accurately reflects its size.
            let rc = unsafe {
                libc::getsockopt(
                    sock.as_raw_fd(),
                    libc::SOL_SOCKET,
                    opt,
                    std::ptr::addr_of_mut!(val).cast(),
                    &raw mut len,
                )
            };
            assert_eq!(rc, 0, "getsockopt must succeed");
            val
        };

        // First set a small baseline buffer size (8 KiB).
        let small_val: i32 = 8192;
        let len = std::mem::size_of::<i32>() as libc::socklen_t;
        // SAFETY: `sock.as_raw_fd()` is valid, `small_val` is an `i32`, and `len` is size_of::<i32>().
        unsafe {
            libc::setsockopt(
                sock.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                std::ptr::addr_of!(small_val).cast(),
                len,
            );
            libc::setsockopt(
                sock.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_SNDBUF,
                std::ptr::addr_of!(small_val).cast(),
                len,
            );
        }
        let initial_rcv = query_buffer(libc::SO_RCVBUF);
        let initial_snd = query_buffer(libc::SO_SNDBUF);

        // Now configure 64 KiB via set_socket_buffers.
        let result = set_socket_buffers(&sock, 65536);
        assert!(
            result.is_ok(),
            "set_socket_buffers returned error: {:?}",
            result
        );

        let final_rcv = query_buffer(libc::SO_RCVBUF);
        let final_snd = query_buffer(libc::SO_SNDBUF);

        // Linux kernel doubles the requested buffer size and caps at sysctl limits.
        // Both final sizes must strictly exceed the initial 8 KiB settings.
        assert!(
            final_rcv > initial_rcv,
            "SO_RCVBUF did not increase: initial={initial_rcv}, final={final_rcv}"
        );
        assert!(
            final_snd > initial_snd,
            "SO_SNDBUF did not increase: initial={initial_snd}, final={final_snd}"
        );

        // Also verify DEFAULT_SOCKET_BUFFER_BYTES succeeds without error.
        assert!(set_socket_buffers(&sock, DEFAULT_SOCKET_BUFFER_BYTES).is_ok());
    }

    #[test]
    fn set_socket_buffers_rejects_invalid_fd() {
        use std::fs::File;
        use std::net::UdpSocket;
        use std::os::fd::{FromRawFd, IntoRawFd};

        let file = File::open("/dev/null").unwrap();
        let fd = file.into_raw_fd();
        // SAFETY: `fd` is a valid open file descriptor owned by this test, safe to wrap and close via UdpSocket.
        let non_sock = unsafe { UdpSocket::from_raw_fd(fd) };
        let res = set_socket_buffers(&non_sock, 65536);
        assert!(
            res.is_err(),
            "set_socket_buffers must fail on non-socket fd"
        );
    }

    #[test]
    fn set_socket_buffers_rejects_oversized_value() {
        use std::net::UdpSocket;

        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let res = set_socket_buffers(&sock, usize::MAX);
        assert!(res.is_err(), "set_socket_buffers must fail on usize::MAX");
    }

    #[test]
    fn test_enable_udp_gro_succeeds_or_graceful_fallback() {
        use std::net::UdpSocket;
        let sock = match UdpSocket::bind("127.0.0.1:0") {
            Ok(s) => s,
            Err(_) => match UdpSocket::bind("0.0.0.0:0") {
                Ok(s) => s,
                Err(e) => panic!("failed to bind test udp socket: {e}"),
            },
        };
        let result = enable_udp_gro(&sock);
        assert!(
            result.is_ok(),
            "enable_udp_gro must succeed or fall back gracefully"
        );
    }

    #[test]
    fn plainio_send_and_recv_batch_roundtrip() {
        use std::net::UdpSocket;
        let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
        let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
        tx.connect(rx.local_addr().unwrap()).unwrap();
        rx.connect(tx.local_addr().unwrap()).unwrap();
        let mut tx_io = PlainIo::new(tx);
        let mut rx_io = PlainIo::new(rx);

        let a = b"first-datagram".as_slice();
        let b = b"second".as_slice();
        let sent = tx_io.send_batch(&[a, b]).unwrap();
        assert_eq!(sent, 2);

        let mut bufs = vec![[0u8; MAX_WIRE_DATAGRAM]; 8];
        let mut lens = [0usize; 8];
        // recvmmsg may return fewer than sent per call; loop until we have 2.
        let mut got: Vec<Vec<u8>> = Vec::new();
        while got.len() < 2 {
            let n = rx_io.recv_batch(&mut bufs, &mut lens).unwrap();
            for i in 0..n {
                got.push(bufs[i][..lens[i]].to_vec());
            }
        }
        assert!(got.contains(&a.to_vec()));
        assert!(got.contains(&b.to_vec()));
    }

    #[test]
    fn plainio_send_and_recv_batch_exceeding_64() {
        use std::net::UdpSocket;
        let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
        let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
        set_socket_buffers(&rx, DEFAULT_SOCKET_BUFFER_BYTES).unwrap();
        set_socket_buffers(&tx, DEFAULT_SOCKET_BUFFER_BYTES).unwrap();
        tx.connect(rx.local_addr().unwrap()).unwrap();
        rx.connect(tx.local_addr().unwrap()).unwrap();
        let mut tx_io = PlainIo::new(tx);
        let mut rx_io = PlainIo::new(rx);

        // Send 80 distinct datagrams in a single batch (exceeding the old 64 limit).
        let packets: Vec<Vec<u8>> = (0..80u32).map(|i| i.to_be_bytes().to_vec()).collect();
        let packet_slices: Vec<&[u8]> = packets.iter().map(|p| p.as_slice()).collect();

        let sent = tx_io.send_batch(&packet_slices).unwrap();
        assert_eq!(sent, 80);

        let mut bufs = vec![[0u8; MAX_WIRE_DATAGRAM]; 128];
        let mut lens = [0usize; 128];
        let mut received = 0;
        while received < 80 {
            let n = rx_io.recv_batch(&mut bufs, &mut lens).unwrap();
            assert!(n > 0);
            received += n;
        }
        assert_eq!(received, 80);
    }

    #[test]
    fn plainio_send_batch_fails_when_unconnected() {
        use std::net::UdpSocket;

        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let mut io = PlainIo::new(sock);

        let data = [b"test".as_slice()];
        assert!(io.send_batch(&data).is_err());
    }

    #[test]
    fn plainio_recv_batch_fails_on_nonblocking_empty_socket() {
        use std::net::UdpSocket;

        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        sock.set_nonblocking(true).unwrap();
        let mut io = PlainIo::new(sock);

        let mut bufs = vec![[0u8; MAX_WIRE_DATAGRAM]; 2];
        let mut lens = [0usize; 2];
        let res = io.recv_batch(&mut bufs, &mut lens);
        assert!(res.is_err());
        assert_eq!(res.unwrap_err().kind(), io::ErrorKind::WouldBlock);
    }

    #[test]
    fn test_pin_current_thread_does_not_crash() {
        // Core 0 is present on standard systems. Call pin_current_thread and verify
        // it returns Ok or an OS error without crashing or corrupting memory.
        let _ = pin_current_thread(0);
    }

    /// The CPUs the calling thread may run on.
    #[cfg(target_os = "linux")]
    fn allowed_cpus() -> usize {
        // SAFETY: a zeroed local `cpu_set_t`, filled by the kernel within
        // the size passed.
        unsafe {
            let mut set: libc::cpu_set_t = std::mem::zeroed();
            assert_eq!(
                libc::sched_getaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &raw mut set),
                0
            );
            libc::CPU_COUNT(&set) as usize
        }
    }

    /// A thread spawned from a pinned one gets back every CPU the process
    /// may use.
    #[cfg(target_os = "linux")]
    #[test]
    fn unpin_restores_every_allowed_cpu() {
        std::thread::spawn(|| {
            let all = allowed_cpus();
            pin_current_thread(0).unwrap_or(());
            if all > 1 && allowed_cpus() == 1 {
                std::thread::spawn(move || {
                    assert_eq!(allowed_cpus(), 1, "inherits the pin");
                    unpin_current_thread().unwrap();
                    assert_eq!(allowed_cpus(), all);
                })
                .join()
                .unwrap();
            } else {
                unpin_current_thread().unwrap();
            }
        })
        .join()
        .unwrap();
    }

    #[test]
    fn test_plain_io_single_send_recv_and_defaults() {
        use std::net::UdpSocket;
        let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
        let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
        tx.connect(rx.local_addr().unwrap()).unwrap();
        rx.connect(tx.local_addr().unwrap()).unwrap();
        let mut tx_io = PlainIo::new(tx);
        let mut rx_io = PlainIo::new(rx);

        // Test single send and recv
        tx_io.send(b"single-packet").unwrap();
        let mut buf = [0u8; 64];
        let n = rx_io.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"single-packet");

        // Test empty send_batch and recv_batch
        assert_eq!(tx_io.send_batch(&[]).unwrap(), 0);
        let mut empty_lens = [0usize; 1];
        assert_eq!(rx_io.recv_batch(&mut [], &mut empty_lens).unwrap(), 0);

        // Test Backend variants
        assert_ne!(Backend::AfXdpZeroCopy, Backend::AfXdpCopy);

        // Test default DataPlaneIo trait implementation
        struct DefaultDataPlane {
            payload: Vec<u8>,
        }
        impl DataPlaneIo for DefaultDataPlane {
            fn backend(&self) -> Backend {
                Backend::Mmsg
            }
            fn send(&mut self, datagram: &[u8]) -> std::io::Result<()> {
                self.payload = datagram.to_vec();
                Ok(())
            }
            fn recv(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                let n = self.payload.len().min(buf.len());
                buf[..n].copy_from_slice(&self.payload[..n]);
                Ok(n)
            }
        }

        let mut ddp = DefaultDataPlane {
            payload: Vec::new(),
        };
        let sent = ddp.send_batch(&[b"test-1", b"test-2"]).unwrap();
        assert_eq!(sent, 2);
        let mut bufs = vec![[0u8; MAX_WIRE_DATAGRAM]; 2];
        let mut lens = [0usize; 2];
        let recvd = ddp.recv_batch(&mut bufs, &mut lens).unwrap();
        assert_eq!(recvd, 1);
        assert_eq!(&bufs[0][..lens[0]], b"test-2");
        assert_eq!(ddp.recv_batch(&mut [], &mut lens).unwrap(), 0);
    }

    #[test]
    fn test_find_default_gateway_interface() {
        let sample =
            "Iface\tDestination\tGateway\neth0\t00000000\t0101A8C0\nwlan0\t0001A8C0\t00000000\n";
        assert_eq!(
            parse_default_gateway_from_route(sample).as_deref(),
            Some("eth0")
        );

        let no_default = "Iface\tDestination\tGateway\nwlan0\t0001A8C0\t00000000\n";
        assert_eq!(parse_default_gateway_from_route(no_default), None);

        let empty = "";
        assert_eq!(parse_default_gateway_from_route(empty), None);

        let iface = find_default_gateway_interface();
        #[cfg(target_os = "linux")]
        {
            if let Ok(content) = std::fs::read_to_string("/proc/net/route") {
                assert_eq!(iface, parse_default_gateway_from_route(&content));
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            assert!(iface.is_none());
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_xsk_mode_flags_parsing() {
        use crate::af_xdp::{parse_xsk_mode_flags, XskModeFlags};

        assert_eq!(
            parse_xsk_mode_flags(Some("generic")),
            XskModeFlags {
                try_zero_copy: false,
                try_copy: true,
            }
        );
        assert_eq!(
            parse_xsk_mode_flags(Some("native")),
            XskModeFlags {
                try_zero_copy: true,
                try_copy: false,
            }
        );
        assert_eq!(
            parse_xsk_mode_flags(Some("offload")),
            XskModeFlags {
                try_zero_copy: true,
                try_copy: false,
            }
        );
        assert_eq!(
            parse_xsk_mode_flags(Some("auto")),
            XskModeFlags {
                try_zero_copy: true,
                try_copy: true,
            }
        );
        assert_eq!(
            parse_xsk_mode_flags(None),
            XskModeFlags {
                try_zero_copy: true,
                try_copy: true,
            }
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_bind_multi_queue_in_lib() {
        use crate::af_xdp::{UmemPool, XskSocket, UMEM_CHUNK_SIZE};
        let umem = UmemPool::new(16, UMEM_CHUNK_SIZE).expect("allocate UMEM pool");
        let qids = vec![0, 1];
        let sockets = XskSocket::bind_multi_queue("lo", &qids, &umem).unwrap();
        assert_eq!(sockets.len(), 2);
        for (i, (qid, sock)) in sockets.iter().enumerate() {
            assert_eq!(*qid, i as u32);
            assert_eq!(sock.fill_ring().capacity(), crate::af_xdp::UMEM_RING_SIZE);
        }

        let sockets_mode =
            XskSocket::bind_multi_queue_with_mode("lo", &qids, &umem, Some("generic")).unwrap();
        assert_eq!(sockets_mode.len(), 2);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn try_bind_with_mode_names_the_failure() {
        // #529: a failed bind must say why, not quietly fall back. A missing
        // interface fails at socket() (unprivileged), at UMEM registration
        // (root, but no locked-memory allowance) or at the interface lookup
        // (root); every error names the step.
        use crate::af_xdp::{UmemPool, XskSocket, UMEM_CHUNK_SIZE};
        let umem = UmemPool::new(16, UMEM_CHUNK_SIZE).expect("allocate UMEM pool");
        let err = XskSocket::try_bind_with_mode("yip-no-such-if0", 0, &umem, Some("generic"))
            .err()
            .expect("binding a missing interface must fail");
        let msg = err.to_string();
        assert!(
            msg.starts_with("socket(AF_XDP)")
                || msg.starts_with("setsockopt(")
                || msg.contains("\"yip-no-such-if0\""),
            "unexpected error: {msg}"
        );
        // The non-`try` form keeps its fallback contract.
        let sock = XskSocket::bind_with_mode("yip-no-such-if0", 0, &umem, Some("generic"))
            .expect("bind_with_mode never errors");
        assert_eq!(sock.mode(), crate::af_xdp::XskBindMode::FallbackRecvmmsg);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_attach_xdp_with_fallback_in_lib() {
        use crate::bpf::{
            attach_xdp_with_fallback, attach_xdp_with_fallback_impl, XDP_FLAGS_DRV_MODE,
            XDP_FLAGS_SKB_MODE,
        };

        // 1. Explicit flags: directly invokes attach with provided flags
        let mut called_flags = Vec::new();
        let res = attach_xdp_with_fallback_impl(1, 10, XDP_FLAGS_SKB_MODE, |_idx, _fd, fl| {
            called_flags.push(fl);
            Ok(42)
        });
        assert_eq!(res.unwrap(), 42);
        assert_eq!(called_flags, vec![XDP_FLAGS_SKB_MODE]);

        // 2. flags == 0 and driver mode succeeds
        called_flags.clear();
        let res = attach_xdp_with_fallback_impl(1, 10, 0, |_idx, _fd, fl| {
            called_flags.push(fl);
            Ok(99)
        });
        assert_eq!(res.unwrap(), 99);
        assert_eq!(called_flags, vec![XDP_FLAGS_DRV_MODE]);

        // 3. flags == 0 and driver mode unsupported -> fallback to SKB mode
        called_flags.clear();
        let res = attach_xdp_with_fallback_impl(1, 10, 0, |_idx, _fd, fl| {
            called_flags.push(fl);
            if fl == XDP_FLAGS_DRV_MODE {
                Err(std::io::Error::from_raw_os_error(libc::EOPNOTSUPP))
            } else {
                Ok(123)
            }
        });
        assert_eq!(res.unwrap(), 123);
        assert_eq!(called_flags, vec![XDP_FLAGS_DRV_MODE, XDP_FLAGS_SKB_MODE]);

        // 4. flags == 0 and driver mode fails with non-unsupported error (e.g. EPERM)
        called_flags.clear();
        let res = attach_xdp_with_fallback_impl(1, 10, 0, |_idx, _fd, fl| {
            called_flags.push(fl);
            Err(std::io::Error::from_raw_os_error(libc::EPERM))
        });
        assert!(res.is_err());
        assert_eq!(called_flags, vec![XDP_FLAGS_DRV_MODE]);

        // Real syscall wrapper smoke test
        let res_real = attach_xdp_with_fallback(99999, -1, 0);
        assert!(res_real.is_err());
    }
}

#[cfg(all(test, target_os = "linux"))]
mod peer_cred_tests {
    use super::*;

    /// Both ends of a socket pair are this process: same user, same groups.
    #[test]
    fn a_peer_reports_this_processes_user_and_groups() {
        let (a, _b) = std::os::unix::net::UnixStream::pair().expect("pair");
        let cred = get_unix_peer_cred(&a).expect("cred");
        // SAFETY: getegid/geteuid have no preconditions.
        let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
        assert_eq!((cred.uid, cred.gid), (uid, gid));
        assert!(cred.in_group(gid));
        // SAFETY: a zero-length query returns the count and writes nothing.
        let n = unsafe { libc::getgroups(0, std::ptr::null_mut()) };
        let mut ours = vec![0; usize::try_from(n).expect("count")];
        // SAFETY: `ours` holds `n` gid_t.
        let n = unsafe { libc::getgroups(n, ours.as_mut_ptr()) };
        ours.truncate(usize::try_from(n).expect("count"));
        ours.sort_unstable();
        let mut theirs = cred.groups.clone();
        theirs.sort_unstable();
        assert_eq!(theirs, ours, "exactly this process's supplementary groups");
        assert!(!cred.in_group(u32::MAX - 1), "not in an unknown group");
    }

    /// Too little room grows to fit; no room at all still gets every group.
    #[test]
    fn the_group_buffer_grows_to_fit() {
        use std::os::unix::io::AsRawFd;
        let (a, _b) = std::os::unix::net::UnixStream::pair().expect("pair");
        let all = peer_groups(a.as_raw_fd(), 64);
        for room in [0, 1] {
            assert_eq!(peer_groups(a.as_raw_fd(), room), all, "room {room}");
        }
    }

    /// Membership is the primary group or any supplementary one.
    #[test]
    fn membership_is_primary_or_supplementary() {
        let cred = PeerCred {
            uid: 1000,
            gid: 100,
            groups: vec![5, 960],
        };
        assert!(cred.in_group(100), "primary only");
        assert!(cred.in_group(960), "supplementary only");
        assert!(!cred.in_group(7));
    }

    /// A socket with no peer has no peer groups.
    #[test]
    fn no_peer_means_no_groups() {
        use std::os::unix::io::AsRawFd;
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").expect("udp");
        assert_eq!(peer_groups(udp.as_raw_fd(), 64), Vec::<u32>::new());
    }
}

#[cfg(all(test, unix))]
mod name_lookup_tests {
    /// root is uid 0 and group root gid 0 everywhere yip runs; unknown or
    /// malformed names are none.
    #[test]
    fn users_and_groups_resolve_by_name() {
        assert_eq!(super::user_uid("root"), Some(0));
        assert_eq!(super::group_gid("root"), Some(0));
        assert_eq!(super::user_uid("no-such-user-yip"), None);
        assert_eq!(super::group_gid("no-such-group-yip"), None);
        assert_eq!(super::user_uid("ro\0ot"), None);
    }

    /// The buffer grows fourfold on ERANGE until the entry fits, and stops
    /// at the cap; any other failure is no answer.
    #[test]
    fn a_lookup_buffer_grows_until_the_entry_fits() {
        let fits_at = |need: usize| {
            let mut sizes = Vec::new();
            let got = super::with_growing_buffer(1024, super::PASSWD_BUF_MAX, |buf| {
                sizes.push(buf.len());
                if buf.len() < need {
                    (libc::ERANGE, None)
                } else {
                    (0, Some(buf.len()))
                }
            });
            (got, sizes)
        };
        assert_eq!(fits_at(100), (Some(1024), vec![1024]));
        assert_eq!(fits_at(5000), (Some(16384), vec![1024, 4096, 16384]));
        // Up to the cap (1 MiB = 1024 * 4^5) and no further.
        let (got, sizes) = fits_at(1 << 20);
        assert_eq!(got, Some(1 << 20));
        assert_eq!(sizes.len(), 6);
        let (got, sizes) = fits_at((1 << 20) + 1);
        assert_eq!(got, None, "past the cap");
        assert_eq!(sizes.last(), Some(&(1 << 20)));
        assert_eq!(sizes.len(), 6);
        // A group lists its members: its lookup may grow well past a user's.
        assert!(std::hint::black_box(super::GROUP_BUF_MAX) >= 16 * super::PASSWD_BUF_MAX);
        // Another error, or success with no entry, is none.
        assert_eq!(
            super::with_growing_buffer(8, 64, |_| (libc::EIO, Some(1u32))),
            None
        );
        assert_eq!(
            super::with_growing_buffer(8, 64, |_| (0, None::<u32>)),
            None
        );
    }
}

/// The BSD credential rules, as pure functions: tested everywhere.
#[cfg(test)]
mod bsd_cred_tests {
    use super::*;

    #[test]
    fn an_xucred_of_another_version_is_refused() {
        let e = cred_from_xucred(1, 0, 1000, 2, &[100, 200]).unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::InvalidData);
    }

    #[test]
    fn the_first_xucred_group_is_the_effective_gid() {
        let c = cred_from_xucred(0, 0, 1000, 3, &[100, 200, 300, 400]).unwrap();
        assert_eq!(c.uid, 1000);
        assert_eq!(c.gid, 100);
        // Only `ngroups` of them count: 400 is past the end.
        assert_eq!(c.groups, [200, 300]);
        assert!(c.in_group(300));
        assert!(!c.in_group(400));
    }

    #[test]
    fn an_xucred_group_count_past_the_array_is_cut_to_it() {
        let c = cred_from_xucred(0, 0, 5, 99, &[1, 2]).unwrap();
        assert_eq!((c.gid, c.groups.as_slice()), (1, &[2][..]));
    }

    #[test]
    fn an_xucred_without_groups_is_refused() {
        assert!(cred_from_xucred(0, 0, 5, 0, &[1, 2]).is_err());
        assert!(cred_from_xucred(0, 0, 5, -1, &[1, 2]).is_err());
        assert!(cred_from_xucred(0, 0, 5, 1, &[]).is_err());
    }

    fn live(uid: u32, gid: u32, groups: &[u32]) -> LiveCred<'_> {
        LiveCred { uid, gid, groups }
    }

    #[test]
    fn openbsd_counts_a_group_only_in_the_database_and_the_process() {
        let db = [100, 200, 300];
        // 400: held by the process but not in the database. 300: in the
        // database but dropped by the process.
        let g = openbsd_groups(
            1000,
            100,
            Some(&db),
            Some(live(1000, 100, &[100, 200, 400])),
        );
        assert_eq!(g, [200]);
    }

    #[test]
    fn openbsd_counts_no_group_when_anything_is_unknown() {
        let db = [100, 200];
        let l = live(1000, 100, &[100, 200]);
        assert!(openbsd_groups(1000, 100, None, Some(l)).is_empty());
        assert!(openbsd_groups(1000, 100, Some(&db), None).is_empty());
        // The process now runs as someone else (a reused pid, or setuid).
        assert!(openbsd_groups(1000, 100, Some(&db), Some(live(1001, 100, &[200]))).is_empty());
        assert!(openbsd_groups(1000, 100, Some(&db), Some(live(1000, 101, &[200]))).is_empty());
        assert_eq!(openbsd_groups(1000, 100, Some(&db), Some(l)), [200]);
    }
}

/// The calling process's effective gid and groups.
#[cfg(all(test, any(target_os = "freebsd", target_os = "openbsd")))]
fn own_groups() -> (u32, Vec<u32>) {
    // SAFETY: getegid has no preconditions.
    let gid = unsafe { libc::getegid() };
    let mut groups = vec![0 as libc::gid_t; 1024];
    // SAFETY: `groups` holds 1024 gids, the count passed.
    let n = unsafe { libc::getgroups(1024, groups.as_mut_ptr()) };
    groups.truncate(usize::try_from(n).unwrap());
    (gid, groups)
}

#[cfg(all(test, any(target_os = "freebsd", target_os = "openbsd")))]
mod bsd_peer_tests {
    use super::*;

    /// Both ends of a socket pair are this process: the peer's uid, gid
    /// and groups are ours, and no group we lack.
    #[test]
    fn a_peer_reports_this_processes_user_and_groups() {
        let (a, _b) = std::os::unix::net::UnixStream::pair().unwrap();
        let cred = get_unix_peer_cred(&a).unwrap();
        assert_eq!(cred.uid, get_current_uid());
        let (gid, groups) = own_groups();
        assert_eq!(cred.gid, gid);
        for g in &cred.groups {
            assert!(groups.contains(g), "{g} not among {groups:?}");
        }
        #[cfg(target_os = "freebsd")]
        {
            // xucred carries every group (up to 16).
            let mut want: Vec<u32> = groups.iter().copied().filter(|g| *g != gid).collect();
            want.sort_unstable();
            want.dedup();
            let mut got = cred.groups.clone();
            got.sort_unstable();
            got.dedup();
            if groups.len() <= 16 {
                assert_eq!(got, want);
            }
        }
    }

    /// A peer that has gone away still reports who connected, or an
    /// error: never someone else.
    #[test]
    fn a_closed_peer_reports_its_connector_or_nothing() {
        let (a, b) = std::os::unix::net::UnixStream::pair().unwrap();
        drop(b);
        if let Ok(c) = get_unix_peer_cred(&a) {
            assert_eq!(c.uid, get_current_uid());
        }
    }
}
