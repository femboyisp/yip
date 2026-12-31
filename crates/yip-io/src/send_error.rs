//! What a failed UDP send or receive means for the loop it happens in.
//!
//! A datagram the kernel will not send (no route, interface down, an address
//! this socket cannot reach, a firewall verdict) is dropped like one lost on
//! the way: the sessions' retransmission and rekey timers already deal with
//! loss, and the next datagram may well go. Only an error that says the socket
//! itself is unusable ends the loop. Everything here but the errno checks runs
//! after a failure, so a successful send pays nothing.

use std::io;
use std::net::SocketAddr;
use std::os::fd::RawFd;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::Instant;

/// Whether a failed send means the socket is unusable, so that no later
/// datagram can be sent either. Any other error costs one datagram.
pub fn is_fatal_send(e: &io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(libc::EBADF | libc::ENOTSOCK | libc::EFAULT | libc::EPIPE | libc::ENOSYS)
    )
}

/// Whether a failed send says the destination cannot be reached right now, so
/// that the next datagram to it would fail the same way.
pub(crate) fn is_unreachable(errno: i32) -> bool {
    matches!(
        errno,
        libc::ENETUNREACH
            | libc::EHOSTUNREACH
            | libc::ENETDOWN
            | libc::EHOSTDOWN
            | libc::EADDRNOTAVAIL
            | libc::EAFNOSUPPORT
            | libc::EDESTADDRREQ
            | libc::EACCES
            | libc::EINVAL
    )
}

/// Receives refused in a row (`EACCES`, `EPERM`) after which the refusal counts
/// as permanent. The limit of 100 assumes unconnected sockets without
/// `IP_RECVERR`.
const MAX_DENIED_RECVS: u32 = 100;

/// Tells receive errors that leave the socket usable from those that end the
/// loop.
#[derive(Debug, Default)]
pub struct RecvErrors {
    /// Refusals since the last receive that was not refused.
    denied: u32,
}

impl RecvErrors {
    pub const fn new() -> Self {
        Self { denied: 0 }
    }

    /// Whether the loop can go on after a receive failed with `e`: nothing to
    /// read, an earlier send's error (which the kernel reports once, on the
    /// next call) or an interrupted call. A list of its own rather than the
    /// opposite of [`is_fatal_send`]: a receive that fails every time
    /// (`EINVAL`) must end the loop, not spin it, and so must one that is
    /// refused `MAX_DENIED_RECVS` (100) times in a row.
    pub fn soft(&mut self, e: &io::Error) -> bool {
        let errno = e.raw_os_error().unwrap_or(0);
        if matches!(errno, libc::EACCES | libc::EPERM) {
            self.denied += 1;
            return self.denied < MAX_DENIED_RECVS;
        }
        self.denied = 0;
        errno == libc::EAGAIN
            || matches!(
                errno,
                libc::ECONNREFUSED
                    | libc::ECONNRESET
                    | libc::ENETUNREACH
                    | libc::EHOSTUNREACH
                    | libc::ENETDOWN
                    | libc::EHOSTDOWN
                    | libc::ENOPROTOOPT
                    | libc::EPROTO
                    | libc::EMSGSIZE
                    | libc::ETIMEDOUT
                    | libc::ENOBUFS
                    | libc::EINTR
            )
    }

    /// A receive worked.
    pub fn received(&mut self) {
        self.denied = 0;
    }
}

/// At most one log line per errno in this time.
const LOG_INTERVAL_MS: u64 = 10_000;
/// Errnos with a slot of their own; the rest share slot 0.
const ERRNO_SLOTS: usize = 136;

/// Why a datagram was not sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropReason {
    /// No room in the send buffer (or in the io_uring driver's queue, or on
    /// an AF_XDP TX ring).
    Buffer,
    /// Larger than the interface takes, on a socket that does not fragment, or
    /// than any datagram yipd sends ([`crate::MAX_WIRE_DATAGRAM`], io_uring).
    TooBig,
    /// Anything else: no route, network down, a firewall verdict.
    Refused,
}

impl DropReason {
    pub const ALL: [Self; 3] = [Self::Buffer, Self::TooBig, Self::Refused];

    /// The `reason` label of the metric.
    pub fn label(self) -> &'static str {
        match self {
            Self::Buffer => "buffer",
            Self::TooBig => "too_big",
            Self::Refused => "refused",
        }
    }

    fn of(e: &io::Error) -> Self {
        match e.raw_os_error() {
            Some(libc::EAGAIN | libc::ENOBUFS) => Self::Buffer,
            Some(libc::EMSGSIZE) => Self::TooBig,
            _ => Self::Refused,
        }
    }
}

/// Datagrams dropped since the process started, by [`DropReason`].
static DROPPED: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];
static LOG: LogLimiter = LogLimiter::new();

/// One log line per errno per ten seconds, carrying the count since the last
/// line.
pub struct LogLimiter {
    /// When each errno may be logged again, in ms.
    next_ms: [AtomicU64; ERRNO_SLOTS],
    unlogged: [AtomicU64; ERRNO_SLOTS],
}

impl LogLimiter {
    #[expect(clippy::new_without_default, reason = "made for statics")]
    pub const fn new() -> Self {
        Self {
            next_ms: [const { AtomicU64::new(0) }; ERRNO_SLOTS],
            unlogged: [const { AtomicU64::new(0) }; ERRNO_SLOTS],
        }
    }

    /// Count `n` datagrams lost to `errno`; the count to log now, if a line
    /// is due.
    fn note(&self, errno: i32, n: u64, now_ms: u64) -> Option<u64> {
        let slot = usize::try_from(errno)
            .ok()
            .filter(|&s| s < ERRNO_SLOTS)
            .unwrap_or(0);
        self.unlogged[slot].fetch_add(n, Ordering::Relaxed);
        let next = self.next_ms[slot].load(Ordering::Relaxed);
        if now_ms < next {
            return None;
        }
        // One thread wins the interval.
        self.next_ms[slot]
            .compare_exchange(
                next,
                now_ms.saturating_add(LOG_INTERVAL_MS),
                Ordering::Relaxed,
                Ordering::Relaxed,
            )
            .ok()?;
        Some(self.unlogged[slot].swap(0, Ordering::Relaxed))
    }

    /// Log that `what` failed with `e`, if a line is due; whether it was.
    #[cold]
    pub fn log(&self, what: &str, e: &io::Error) -> bool {
        let count = self.note(e.raw_os_error().unwrap_or(0), 1, log_clock_ms());
        if let Some(count) = count {
            eprintln!(
                "yipd: warning: {what} failed {count} time(s): {e} (logged at most every 10 s)"
            );
        }
        count.is_some()
    }
}

/// Milliseconds since the first failure that was logged.
fn log_clock_ms() -> u64 {
    static START: OnceLock<Instant> = OnceLock::new();
    u64::try_from(START.get_or_init(Instant::now).elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// Count `n` datagrams dropped for `reason`.
#[cold]
pub(crate) fn count_dropped(reason: DropReason, n: usize) {
    let n = u64::try_from(n).unwrap_or(u64::MAX);
    DROPPED[reason as usize].fetch_add(n, Ordering::Relaxed);
}

/// Count `n` datagrams dropped because sending failed with `e`. A refusal is
/// also logged, at most one line per errno every ten seconds and without
/// addresses. A full buffer and a datagram too large (an MTU probe, say) are
/// part of normal operation and only counted.
#[cold]
pub fn note_dropped(e: &io::Error, n: usize) {
    let reason = DropReason::of(e);
    count_dropped(reason, n);
    if reason != DropReason::Refused {
        return;
    }
    let now_ms = log_clock_ms();
    let n = u64::try_from(n).unwrap_or(u64::MAX);
    if let Some(count) = LOG.note(e.raw_os_error().unwrap_or(0), n, now_ms) {
        eprintln!("udp: {count} datagram(s) not sent and dropped: {e} (logged at most every 10 s)");
    }
}

/// Datagrams dropped for `reason` since the process started.
pub fn dropped(reason: DropReason) -> u64 {
    DROPPED[reason as usize].load(Ordering::Relaxed)
}

/// Whether a failed `UDP_SEGMENT` send may mean that GSO itself is not
/// available. Some of these errors are also what a destination that cannot be
/// reached gives, which [`probe_plain`] tells apart.
pub(crate) fn may_be_gso_unsupported(errno: i32) -> bool {
    errno == libc::EIO
        || errno == libc::EINVAL
        || errno == libc::ENOPROTOOPT
        || errno == libc::EOPNOTSUPP
}

/// What happened to the datagram of [`probe_plain`].
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum PlainProbe {
    /// It was sent: the refusal was about GSO, or is over by now.
    Sent,
    /// Too large for the interface, which says nothing about GSO either.
    TooBig,
    /// Dropped, like the rest of its run would be. Already counted.
    Dropped,
}

/// Send the first datagram of a GSO run of `run_len` that was refused with
/// [`may_be_gso_unsupported`] on its own, to learn whether GSO or the
/// destination is at fault.
///
/// # Errors
///
/// Only [`is_fatal_send`] errors.
#[cold]
pub(crate) fn probe_plain(
    fd: RawFd,
    bytes: &[u8],
    dst: SocketAddr,
    run_len: usize,
) -> io::Result<PlainProbe> {
    let (storage, len) = crate::std_to_sockaddr(dst);
    // SAFETY: `bytes` and `storage` are live for the call; `len` is the length
    // of the address in `storage`.
    let rc = unsafe {
        libc::sendto(
            fd,
            bytes.as_ptr().cast::<libc::c_void>(),
            bytes.len(),
            libc::MSG_NOSIGNAL,
            std::ptr::from_ref(&storage).cast::<libc::sockaddr>(),
            len,
        )
    };
    if rc != -1 {
        return Ok(PlainProbe::Sent);
    }
    let e = io::Error::last_os_error();
    match e.raw_os_error() {
        Some(libc::EMSGSIZE) => Ok(PlainProbe::TooBig),
        _ if is_fatal_send(&e) => Err(e),
        _ => {
            note_dropped(&e, run_len);
            Ok(PlainProbe::Dropped)
        }
    }
}

/// Destinations the tests use for refused sends.
#[cfg(test)]
pub(crate) const REFUSED: [&str; 3] = ["127.0.0.1:0", "[::1]:9", "255.255.255.255:9"];

/// A socket whose send buffer stays full, and its peer, which must be kept: a
/// TCP connection nobody reads. TCP ignores the address and the `UDP_SEGMENT`
/// option of a send, so the UDP send paths meet a plain `EAGAIN` on it.
#[cfg(test)]
pub(crate) fn full_socket() -> (std::net::TcpStream, std::net::TcpStream) {
    use std::io::Write;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let mut sock = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (peer, _) = listener.accept().unwrap();
    sock.set_nonblocking(true).unwrap();
    // Full three times in a row: the peer's buffer takes some more at first.
    let mut full = 0;
    while full < 3 {
        full += 1;
        while sock.write(&[0; 4096]).is_ok() {
            full = 0;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    (sock, peer)
}

/// Make `sock` send without a UDP checksum (or with one again), which
/// `UDP_SEGMENT` refuses (`EINVAL`) and a plain send does not: a socket
/// without GSO.
#[cfg(all(test, target_os = "linux"))]
pub(crate) fn refuse_gso(sock: &std::net::UdpSocket, refuse: bool) {
    #[cfg(target_os = "linux")]
    {
        let value = libc::c_int::from(refuse);
        // SAFETY: `sock` is open; `value` is a live `c_int` whose size is passed.
        let rc = unsafe {
            libc::setsockopt(
                std::os::fd::AsRawFd::as_raw_fd(sock),
                libc::SOL_SOCKET,
                libc::SO_NO_CHECK,
                std::ptr::from_ref(&value).cast::<libc::c_void>(),
                libc::socklen_t::try_from(std::mem::size_of::<libc::c_int>()).unwrap(),
            )
        };
        assert_eq!(rc, 0, "{}", io::Error::last_os_error());
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (sock, refuse);
}

/// Three datagrams to `good`, three to each address of [`REFUSED`], then three
/// more to `good`, each three a GSO run. The first byte numbers those to
/// `good` from 1 to 6; the others have 0.
#[cfg(test)]
pub(crate) fn mixed_batch(good: SocketAddr) -> Vec<crate::poll::EgressDatagram> {
    let refused = REFUSED.map(|a| a.parse::<SocketAddr>().unwrap());
    let mut out = Vec::new();
    let mut run = |dst, first: u8| {
        for i in 0..3 {
            out.push(crate::poll::EgressDatagram {
                fate: u16::from(i),
                dst,
                bytes: vec![if first == 0 { 0 } else { first + i }; 200],
                df_clear: false,
            });
        }
    };
    run(good, 1);
    for dst in refused {
        run(dst, 0);
    }
    run(good, 4);
    out
}

/// Point `fd` at something that is not a socket, so the next send on it fails
/// and the loop using it returns. Closing it instead would free the number for
/// another test running in parallel, whose descriptor the loop would then use
/// and close.
#[cfg(test)]
pub(crate) fn make_sends_fail(fd: RawFd) {
    let null = std::fs::File::open("/dev/null").unwrap();
    // SAFETY: both descriptors are open; dup2 atomically replaces `fd`.
    let rc = unsafe { libc::dup2(std::os::fd::AsRawFd::as_raw_fd(&null), fd) };
    assert_eq!(rc, fd);
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(target_os = "linux")]
    use std::net::UdpSocket;
    #[cfg(target_os = "linux")]
    use std::os::fd::AsRawFd;

    #[test]
    fn only_an_unusable_socket_is_fatal_to_sends() {
        for errno in [
            libc::EBADF,
            libc::ENOTSOCK,
            libc::EFAULT,
            libc::EPIPE,
            libc::ENOSYS,
        ] {
            assert!(
                is_fatal_send(&io::Error::from_raw_os_error(errno)),
                "{errno}"
            );
        }
        for errno in [
            libc::ENETUNREACH,
            libc::EHOSTUNREACH,
            libc::ENETDOWN,
            libc::EHOSTDOWN,
            libc::EACCES,
            libc::EPERM,
            libc::EINVAL,
            libc::EADDRNOTAVAIL,
            libc::EAFNOSUPPORT,
            libc::EDESTADDRREQ,
            libc::ECONNREFUSED,
            libc::ENOMEM,
        ] {
            assert!(
                !is_fatal_send(&io::Error::from_raw_os_error(errno)),
                "{errno}"
            );
        }
    }

    #[test]
    fn errors_that_mean_an_unreachable_destination_or_no_gso() {
        for errno in [libc::ENETUNREACH, libc::EACCES, libc::EINVAL] {
            assert!(is_unreachable(errno), "{errno}");
        }
        // A firewall can refuse one datagram and take the next.
        for errno in [libc::EPERM, libc::ENOMEM, 0] {
            assert!(!is_unreachable(errno), "{errno}");
        }
        for errno in [libc::EIO, libc::EINVAL, libc::ENOPROTOOPT, libc::EOPNOTSUPP] {
            assert!(may_be_gso_unsupported(errno), "{errno}");
        }
        for errno in [libc::ENETUNREACH, libc::EACCES, libc::EAGAIN, 0] {
            assert!(!may_be_gso_unsupported(errno), "{errno}");
        }
    }

    #[test]
    fn soft_receive_errors() {
        let mut errors = RecvErrors::new();
        let mut soft = |errno| errors.soft(&io::Error::from_raw_os_error(errno));
        for errno in [
            libc::EAGAIN,
            libc::ECONNREFUSED,
            libc::EHOSTUNREACH,
            libc::ENETUNREACH,
            libc::ENETDOWN,
            libc::EINTR,
        ] {
            assert!(soft(errno), "{errno}");
        }
        for errno in [
            libc::EBADF,
            libc::ENOTSOCK,
            libc::EINVAL,
            libc::EFAULT,
            libc::ENOTCONN,
        ] {
            assert!(!soft(errno), "{errno}");
        }
    }

    /// Only refusals in a row count as permanent: a receive that works, or
    /// finds nothing, starts the count again.
    #[test]
    fn a_receive_refused_every_time_is_not_soft() {
        let mut errors = RecvErrors::new();
        let denied = |errno| io::Error::from_raw_os_error(errno);
        let run = |errors: &mut RecvErrors| {
            (0..1_000)
                .take_while(|i| errors.soft(&denied([libc::EACCES, libc::EPERM][i % 2])))
                .count()
        };
        assert_eq!(run(&mut errors), 99);
        errors.received();
        assert_eq!(run(&mut errors), 99);
        assert!(errors.soft(&denied(libc::EAGAIN)));
        assert_eq!(run(&mut errors), 99);
    }

    #[test]
    fn drop_reasons() {
        for (errno, reason, label) in [
            (libc::EAGAIN, DropReason::Buffer, "buffer"),
            (libc::ENOBUFS, DropReason::Buffer, "buffer"),
            (libc::EMSGSIZE, DropReason::TooBig, "too_big"),
            (libc::ENETUNREACH, DropReason::Refused, "refused"),
        ] {
            let e = io::Error::from_raw_os_error(errno);
            assert_eq!(DropReason::of(&e), reason, "{errno}");
            assert_eq!(reason.label(), label);
            let before = dropped(reason);
            note_dropped(&e, 5);
            assert!(dropped(reason) >= before + 5, "{errno}");
        }
    }

    #[test]
    fn one_log_line_per_errno_per_interval() {
        let l = LogLimiter::new();
        assert_eq!(l.note(libc::ENETUNREACH, 3, 5), Some(3));
        for t in 6..1_000 {
            assert_eq!(l.note(libc::ENETUNREACH, 2, t), None);
        }
        // Another errno has its own interval; unknown ones share a slot.
        assert_eq!(l.note(libc::EPERM, 1, 7), Some(1));
        assert_eq!(l.note(-1, 1, 7), Some(1));
        assert_eq!(l.note(100_000, 1, 8), None);
        assert_eq!(l.note(i32::try_from(ERRNO_SLOTS).unwrap(), 1, 8), None);
        // The next line carries what was not logged.
        assert_eq!(
            l.note(libc::ENETUNREACH, 1, 5 + LOG_INTERVAL_MS),
            Some(994 * 2 + 1)
        );
        assert_eq!(l.note(libc::ENETUNREACH, 1, 6 + LOG_INTERVAL_MS), None);
    }

    #[test]
    fn a_failure_is_logged_once_per_interval() {
        let l = LogLimiter::new();
        let e = io::Error::from_raw_os_error(libc::EMFILE);
        assert!(l.log("test", &e));
        assert!(!l.log("test", &e));
    }

    #[test]
    fn the_log_clock_counts_milliseconds() {
        let before = log_clock_ms();
        std::thread::sleep(std::time::Duration::from_millis(20));
        let after = log_clock_ms();
        assert!(after >= before + 20, "{before} then {after}");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_plain_probe_tells_the_destination_from_gso() {
        let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
        let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
        let ok = rx.local_addr().unwrap();
        let fd = tx.as_raw_fd();
        assert_eq!(probe_plain(fd, b"x", ok, 4).unwrap(), PlainProbe::Sent);
        assert_eq!(
            probe_plain(fd, &[0; 65_508], ok, 4).unwrap(),
            PlainProbe::TooBig
        );
        for dst in REFUSED {
            let before = dropped(DropReason::Refused);
            assert_eq!(
                probe_plain(fd, b"x", dst.parse().unwrap(), 4).unwrap(),
                PlainProbe::Dropped,
                "{dst}"
            );
            assert!(dropped(DropReason::Refused) >= before + 4, "{dst}");
        }
        let null = std::fs::File::open("/dev/null").unwrap();
        let e = probe_plain(null.as_raw_fd(), b"x", ok, 4).unwrap_err();
        assert_eq!(e.raw_os_error(), Some(libc::ENOTSOCK));
    }
}
