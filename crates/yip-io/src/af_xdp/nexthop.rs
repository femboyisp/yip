//! Next-hop resolution for AF_XDP transmit (#531).
//!
//! A frame sent on an AF_XDP socket skips the kernel's routing and neighbour
//! layers, so the sender has to do their job: find the route to the peer
//! (`RTM_GETROUTE`, what `ip route get` asks), take its gateway when the peer
//! is off-link and its preferred source address (the private address behind
//! 1:1 NAT on EC2), and look the next hop's MAC up in the neighbour table
//! (`RTM_GETNEIGH`, one entry). Both are rtnetlink requests on a
//! `NETLINK_ROUTE` socket, made by the resolver thread (`monitor.rs`), never
//! by a shard. The same module parses the change notifications (link, address,
//! route and neighbour groups) that thread subscribes to, and the address dump
//! that fills the redirect program's local-address maps.
//!
//! Message building and parsing are pure functions over byte slices (tested
//! directly); only the socket calls are `unsafe`.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::RawFd;

const NLMSG_HDRLEN: usize = 16;
const RTMSG_LEN: usize = 12;
const NDMSG_LEN: usize = 12;
const RTA_HDRLEN: usize = 4;

const RTA_DST: u16 = 1;
const RTA_SRC: u16 = 2;
const RTA_OIF: u16 = 4;
const RTA_GATEWAY: u16 = 5;
const RTA_PREFSRC: u16 = 7;
const RTA_METRICS: u16 = 8;
const RTA_MARK: u16 = 16;
const RTAX_MTU: u16 = 2;
const IFADDRMSG_LEN: usize = 8;
const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;
const NDA_DST: u16 = 1;
const NDA_LLADDR: u16 = 2;

/// Neighbour states with a usable link-layer address. `STALE` and friends
/// count: once transmit bypasses the kernel, nothing re-confirms the entry,
/// and the address in it is still the best one known.
pub const NUD_USABLE: u16 = union(&[
    libc::NUD_REACHABLE as u32,
    libc::NUD_STALE as u32,
    libc::NUD_DELAY as u32,
    libc::NUD_PROBE as u32,
    libc::NUD_PERMANENT as u32,
    libc::NUD_NOARP as u32,
]) as u16;

/// Neighbour states the kernel holds as confirmed rather than remembered.
const NUD_CONFIRMED: u16 = union(&[
    libc::NUD_REACHABLE as u32,
    libc::NUD_PERMANENT as u32,
    libc::NUD_NOARP as u32,
]) as u16;

/// The union of flag bits. A function rather than `a | b | ...` at each flag
/// set, so the one `|` is tested where it matters (overlapping bits), not
/// at every set of disjoint flags, where `|` and `^` agree.
pub(crate) const fn union(bits: &[u32]) -> u32 {
    match bits {
        [] => 0,
        [first, rest @ ..] => *first | union(rest),
    }
}

/// A libc return value: negative is a failure, with the reason in `errno`
/// (read at once, before anything else can change it).
pub(crate) fn cvt<T: Default + PartialOrd>(rc: T) -> io::Result<T> {
    if rc < T::default() {
        Err(io::Error::last_os_error())
    } else {
        Ok(rc)
    }
}

/// The route the kernel would use to reach a destination.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Route {
    /// Outgoing interface index.
    pub oif: u32,
    /// The gateway, when the destination is off-link.
    pub gateway: Option<IpAddr>,
    /// The source address the kernel would pick.
    pub prefsrc: Option<IpAddr>,
    /// The route's MTU (`RTAX_MTU`): set on the route, or a path MTU the
    /// kernel learned and cached for this destination.
    pub mtu: Option<u32>,
}

impl Route {
    /// The address whose MAC the frame goes to: the gateway, or the
    /// destination itself when it is on-link.
    pub fn next_hop(&self, dst: IpAddr) -> IpAddr {
        self.gateway.unwrap_or(dst)
    }
}

/// A neighbour table entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Neighbour {
    /// Link-layer address.
    pub mac: [u8; 6],
    /// `NUD_*` state bits.
    pub state: u16,
}

impl Neighbour {
    /// Whether the MAC can be used to send to.
    pub fn usable(&self) -> bool {
        self.state & NUD_USABLE != 0
    }

    /// Whether the kernel holds the entry as confirmed (`REACHABLE`,
    /// `PERMANENT`, `NOARP`) rather than only remembered.
    pub fn confirmed(&self) -> bool {
        self.state & NUD_CONFIRMED != 0
    }
}

const fn align4(n: usize) -> usize {
    (n + 3) & !3
}

fn push_nlmsghdr(buf: &mut Vec<u8>, ty: u16, flags: u16, seq: u32) {
    buf.extend_from_slice(&0u32.to_ne_bytes()); // length, patched at the end
    buf.extend_from_slice(&ty.to_ne_bytes());
    buf.extend_from_slice(&flags.to_ne_bytes());
    buf.extend_from_slice(&seq.to_ne_bytes());
    buf.extend_from_slice(&0u32.to_ne_bytes()); // port id: the kernel
}

fn finish(mut buf: Vec<u8>) -> Vec<u8> {
    // Requests are a few dozen bytes.
    let len = buf.len() as u32;
    buf[0..4].copy_from_slice(&len.to_ne_bytes());
    buf
}

fn push_attr(buf: &mut Vec<u8>, ty: u16, data: &[u8]) {
    // Attribute payloads here are 4 or 16 bytes.
    let len = (RTA_HDRLEN + data.len()) as u16;
    buf.extend_from_slice(&len.to_ne_bytes());
    buf.extend_from_slice(&ty.to_ne_bytes());
    buf.extend_from_slice(data);
    buf.resize(align4(buf.len()), 0);
}

fn family_of(ip: IpAddr) -> u8 {
    match ip {
        IpAddr::V4(_) => libc::AF_INET as u8,
        IpAddr::V6(_) => libc::AF_INET6 as u8,
    }
}

fn ip_bytes(ip: &IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(a) => a.octets().to_vec(),
        IpAddr::V6(a) => a.octets().to_vec(),
    }
}

fn host_len(ip: IpAddr) -> u8 {
    if ip.is_ipv4() {
        32
    } else {
        128
    }
}

/// `RTM_GETROUTE` for `dst` (a single lookup, like `ip route get`). With
/// `src` (a daemon bound to one address), the lookup is `ip route get <dst>
/// from <src>`, so source-based policy rules (`ip rule from ...`) pick the
/// same route the kernel socket's datagrams take. yipd sets no socket mark,
/// so no `RTA_MARK` is sent.
pub fn build_route_request(seq: u32, dst: IpAddr, src: Option<IpAddr>) -> Vec<u8> {
    let src = src.filter(|s| s.is_ipv4() == dst.is_ipv4());
    let mut b = Vec::with_capacity(64);
    push_nlmsghdr(&mut b, libc::RTM_GETROUTE, libc::NLM_F_REQUEST as u16, seq);
    b.push(family_of(dst));
    b.push(host_len(dst)); // dst_len
    b.push(src.map_or(0, host_len)); // src_len
    b.extend_from_slice(&[0u8; RTMSG_LEN - 3]);
    push_attr(&mut b, RTA_DST, &ip_bytes(&dst));
    if let Some(src) = src {
        push_attr(&mut b, RTA_SRC, &ip_bytes(&src));
    }
    // Looked up as the kernel would route yipd's own datagrams: with an exit
    // route up, an unmarked lookup answers with the tunnel (#573).
    push_attr(&mut b, RTA_MARK, &crate::UNDERLAY_MARK.to_ne_bytes());
    finish(b)
}

/// `RTM_GETNEIGH` for one entry: `ip` on `ifindex` (Linux 5.0+), instead of a
/// dump of the whole table.
pub fn build_neigh_get_request(seq: u32, ifindex: u32, ip: IpAddr) -> Vec<u8> {
    let mut b = Vec::with_capacity(48);
    push_nlmsghdr(&mut b, libc::RTM_GETNEIGH, libc::NLM_F_REQUEST as u16, seq);
    b.push(family_of(ip));
    b.extend_from_slice(&[0u8; 3]);
    b.extend_from_slice(&ifindex.to_ne_bytes());
    b.extend_from_slice(&[0u8; NDMSG_LEN - 8]);
    push_attr(&mut b, NDA_DST, &ip_bytes(&ip));
    finish(b)
}

/// `RTM_GETADDR` dump of every address family.
pub fn build_addr_dump_request(seq: u32) -> Vec<u8> {
    let mut b = Vec::with_capacity(32);
    push_nlmsghdr(
        &mut b,
        libc::RTM_GETADDR,
        union(&[libc::NLM_F_REQUEST as u32, libc::NLM_F_DUMP as u32]) as u16,
        seq,
    );
    b.push(libc::AF_UNSPEC as u8);
    b.extend_from_slice(&[0u8; IFADDRMSG_LEN - 1]);
    finish(b)
}

/// One netlink message: type, flags, sequence and payload (after the header).
struct NlMsg<'a> {
    ty: u16,
    seq: u32,
    payload: &'a [u8],
}

fn ne16(b: &[u8], at: usize) -> u16 {
    u16::from_ne_bytes([b[at], b[at + 1]])
}

fn ne32(b: &[u8], at: usize) -> u32 {
    u32::from_ne_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

/// Split a `recv` buffer into netlink messages; stops at the first malformed
/// header.
fn messages(buf: &[u8]) -> impl Iterator<Item = NlMsg<'_>> {
    // Each step re-slices past the message it returns, so the walk always
    // moves forward and ends with the buffer.
    let mut rest = buf;
    std::iter::from_fn(move || {
        let cur = rest;
        if cur.len() < NLMSG_HDRLEN {
            return None;
        }
        let len = ne32(cur, 0) as usize;
        if len < NLMSG_HDRLEN || len > cur.len() {
            return None;
        }
        rest = cur.get(align4(len)..).unwrap_or_default();
        Some(NlMsg {
            ty: ne16(cur, 4),
            seq: ne32(cur, 8),
            payload: &cur[NLMSG_HDRLEN..len],
        })
    })
}

/// Route attributes (`rtattr`s) after a fixed header of `skip` bytes.
fn attrs(payload: &[u8], skip: usize) -> impl Iterator<Item = (u16, &[u8])> {
    let mut rest = payload.get(skip..).unwrap_or_default();
    std::iter::from_fn(move || {
        let cur = rest;
        if cur.len() < RTA_HDRLEN {
            return None;
        }
        let len = usize::from(ne16(cur, 0));
        if len < RTA_HDRLEN || len > cur.len() {
            return None;
        }
        rest = cur.get(align4(len)..).unwrap_or_default();
        Some((ne16(cur, 2), &cur[RTA_HDRLEN..len]))
    })
}

fn ip_from(family: u8, data: &[u8]) -> Option<IpAddr> {
    match (i32::from(family), data.len()) {
        (libc::AF_INET, 4) => Some(IpAddr::V4(Ipv4Addr::new(
            data[0], data[1], data[2], data[3],
        ))),
        (libc::AF_INET6, 16) => {
            let mut o = [0u8; 16];
            o.copy_from_slice(data);
            Some(IpAddr::V6(Ipv6Addr::from(o)))
        }
        _ => None,
    }
}

/// An `NLMSG_ERROR` payload's error (`Ok(())` for an ACK).
fn nl_error(payload: &[u8]) -> io::Result<()> {
    if payload.len() < 4 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "short netlink error",
        ));
    }
    let code = ne32(payload, 0) as i32;
    if code == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code.saturating_neg()))
    }
}

/// The route in a reply to [`build_route_request`]: `Ok(Some)` when found,
/// `Err` for a netlink error (e.g. `ENETUNREACH`), `Ok(None)` when the buffer
/// holds no message for `seq`.
pub fn parse_route_reply(buf: &[u8], seq: u32) -> io::Result<Option<Route>> {
    for m in messages(buf).filter(|m| m.seq == seq) {
        if m.ty == libc::NLMSG_ERROR as u16 {
            nl_error(m.payload)?;
            continue;
        }
        if m.ty != libc::RTM_NEWROUTE || m.payload.len() < RTMSG_LEN {
            continue;
        }
        let family = m.payload[0];
        let mut route = Route {
            oif: 0,
            gateway: None,
            prefsrc: None,
            mtu: None,
        };
        for (ty, data) in attrs(m.payload, RTMSG_LEN) {
            // Nested attributes carry NLA_F_NESTED in some kernels' replies.
            match ty & 0x3fff {
                RTA_OIF if data.len() == 4 => route.oif = ne32(data, 0),
                RTA_GATEWAY => route.gateway = ip_from(family, data),
                RTA_PREFSRC => route.prefsrc = ip_from(family, data),
                RTA_METRICS => {
                    for (mty, mdata) in attrs(data, 0) {
                        if mty & 0x3fff == RTAX_MTU && mdata.len() == 4 {
                            route.mtu = Some(ne32(mdata, 0)).filter(|&m| m > 0);
                        }
                    }
                }
                _ => {}
            }
        }
        return Ok(Some(route));
    }
    Ok(None)
}

fn neigh_from(payload: &[u8]) -> Option<(u32, Option<IpAddr>, Option<Neighbour>)> {
    if payload.len() < NDMSG_LEN {
        return None;
    }
    let family = payload[0];
    let idx = ne32(payload, 4);
    let state = ne16(payload, 8);
    let mut dst = None;
    let mut mac = None;
    for (ty, data) in attrs(payload, NDMSG_LEN) {
        match ty {
            NDA_DST => dst = ip_from(family, data),
            NDA_LLADDR if data.len() == 6 => {
                let mut a = [0u8; 6];
                a.copy_from_slice(data);
                mac = Some(a);
            }
            _ => {}
        }
    }
    Some((idx, dst, mac.map(|mac| Neighbour { mac, state })))
}

/// The entry in a reply to [`build_neigh_get_request`]: `Ok(Some(Some))` when
/// found with a link-layer address, `Ok(Some(None))` when there is no entry
/// (`ENOENT`) or it has no address yet, `Ok(None)` when the buffer holds no
/// message for `seq`.
pub fn parse_neigh_reply(
    buf: &[u8],
    seq: u32,
    ifindex: u32,
    ip: IpAddr,
) -> io::Result<Option<Option<Neighbour>>> {
    for m in messages(buf).filter(|m| m.seq == seq) {
        match m.ty {
            t if t == libc::NLMSG_ERROR as u16 => match nl_error(m.payload) {
                Ok(()) => continue,
                Err(e) if e.raw_os_error() == Some(libc::ENOENT) => return Ok(Some(None)),
                Err(e) => return Err(e),
            },
            t if t == libc::RTM_NEWNEIGH => {
                let Some((idx, dst, n)) = neigh_from(m.payload) else {
                    continue;
                };
                if idx == ifindex && dst == Some(ip) {
                    return Ok(Some(n));
                }
            }
            _ => {}
        }
    }
    Ok(None)
}

/// Collect the addresses in one `recv` buffer of an address dump into `out`.
/// Returns `Ok(true)` once the dump is complete (`NLMSG_DONE`).
pub fn parse_addr_dump(buf: &[u8], seq: u32, out: &mut Vec<IpAddr>) -> io::Result<bool> {
    for m in messages(buf).filter(|m| m.seq == seq) {
        match m.ty {
            t if t == libc::NLMSG_DONE as u16 => return Ok(true),
            t if t == libc::NLMSG_ERROR as u16 => {
                nl_error(m.payload)?;
                return Ok(true);
            }
            t if t == libc::RTM_NEWADDR => {
                if let Some(ip) = addr_from(m.payload) {
                    out.push(ip);
                }
            }
            _ => {}
        }
    }
    Ok(false)
}

/// The local address of an `ifaddrmsg` payload: `IFA_LOCAL` when present (on a
/// point-to-point link `IFA_ADDRESS` is the peer), else `IFA_ADDRESS`.
fn addr_from(payload: &[u8]) -> Option<IpAddr> {
    // A payload shorter than the `ifaddrmsg` has no attributes, so no address.
    let family = *payload.first()?;
    let (mut local, mut address) = (None, None);
    for (ty, data) in attrs(payload, IFADDRMSG_LEN) {
        match ty {
            IFA_LOCAL => local = ip_from(family, data),
            IFA_ADDRESS => address = ip_from(family, data),
            _ => {}
        }
    }
    local.or(address)
}

/// What a change notification on the monitor socket is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NlEvent {
    /// A link was added, changed or removed.
    Link { ifindex: u32 },
    /// An address was added or removed.
    Addr,
    /// A route was added, changed or removed: its destination prefix, when
    /// the message carries one (`None`: re-resolve everything).
    Route { prefix: Option<(IpAddr, u8)> },
    /// A neighbour entry changed (state, address) or was removed.
    Neigh { ifindex: u32, ip: IpAddr },
}

/// The change notifications in one `recv` buffer of the monitor socket.
pub fn parse_events(buf: &[u8]) -> impl Iterator<Item = NlEvent> + '_ {
    messages(buf).filter_map(|m| match m.ty {
        libc::RTM_NEWLINK | libc::RTM_DELLINK if m.payload.len() >= IFINFOMSG_LEN => {
            Some(NlEvent::Link {
                ifindex: ne32(m.payload, 4),
            })
        }
        libc::RTM_NEWADDR | libc::RTM_DELADDR => Some(NlEvent::Addr),
        libc::RTM_NEWROUTE | libc::RTM_DELROUTE => Some(NlEvent::Route {
            prefix: route_prefix(m.payload),
        }),
        libc::RTM_NEWNEIGH | libc::RTM_DELNEIGH => {
            let (ifindex, ip, _) = neigh_from(m.payload)?;
            Some(NlEvent::Neigh { ifindex, ip: ip? })
        }
        _ => None,
    })
}

/// A route message's destination prefix: `RTA_DST` and `rtm_dst_len`, or
/// the family's whole space for a default route (no `RTA_DST`, length 0).
/// `None` when it cannot be read.
fn route_prefix(payload: &[u8]) -> Option<(IpAddr, u8)> {
    if payload.len() < RTMSG_LEN {
        return None;
    }
    let (family, len) = (payload[0], payload[1]);
    let dst = attrs(payload, RTMSG_LEN)
        .find(|&(ty, _)| ty == RTA_DST)
        .and_then(|(_, d)| ip_from(family, d));
    match (dst, len, i32::from(family)) {
        (Some(d), l, _) => Some((d, l)),
        (None, 0, libc::AF_INET) => Some((IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)),
        (None, 0, libc::AF_INET6) => Some((IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)),
        _ => None,
    }
}

/// Whether `ip` lies in `prefix` (same family, first `len` bits equal).
pub(crate) fn in_prefix(ip: IpAddr, prefix: (IpAddr, u8)) -> bool {
    let (net, len) = prefix;
    match (ip, net) {
        (IpAddr::V4(a), IpAddr::V4(n)) => {
            let len = u32::from(len.min(32));
            let mask = u32::MAX.checked_shl(32 - len).unwrap_or(0);
            u32::from(a) & mask == u32::from(n) & mask
        }
        (IpAddr::V6(a), IpAddr::V6(n)) => {
            let len = u32::from(len.min(128));
            let mask = u128::MAX.checked_shl(128 - len).unwrap_or(0);
            u128::from(a) & mask == u128::from(n) & mask
        }
        _ => false,
    }
}

/// The lookups the AF_XDP resolver thread makes: a trait so that thread's
/// decisions can be tested without a kernel. [`RtNetlink`] is the real one.
pub trait Lookup {
    /// The route the kernel would use for `dst` (from `src`, when given).
    fn route_get(&mut self, dst: IpAddr, src: Option<IpAddr>) -> io::Result<Route>;
    /// The neighbour entry for `ip` on `ifindex`, if there is one.
    fn neigh_get(&mut self, ifindex: u32, ip: IpAddr) -> io::Result<Option<Neighbour>>;
    /// Every address on the host (in this network namespace).
    fn addrs_get(&mut self) -> io::Result<Vec<IpAddr>>;
    /// MAC, MTU and RX queue count of `ifindex`. Read over netlink rather
    /// than sysfs, which shows the namespace sysfs was mounted in, not the
    /// caller's.
    fn link_get(&mut self, ifindex: u32) -> io::Result<LinkInfo>;
}

/// A `NETLINK_ROUTE` socket for route and neighbour lookups.
pub struct RtNetlink {
    fd: RawFd,
    seq: u32,
    buf: Vec<u8>,
}

/// Read the pending notifications into `out` with `recv` (which fills its
/// buffer and returns the length), until it would block. `Ok(true)` when
/// notifications were lost (`ENOBUFS`).
fn drain(
    buf: &mut [u8],
    out: &mut Vec<NlEvent>,
    mut recv: impl FnMut(&mut [u8]) -> io::Result<usize>,
) -> io::Result<bool> {
    let mut lost = false;
    // Bounded: a flood of notifications cannot hold the thread forever.
    for _ in 0..1024 {
        match recv(buf) {
            Ok(n) => out.extend(parse_events(&buf[..n])),
            Err(e) => match e.raw_os_error() {
                Some(libc::EAGAIN) => return Ok(lost),
                Some(libc::EINTR) => {}
                Some(libc::ENOBUFS) => lost = true,
                _ => return Err(e),
            },
        }
    }
    Ok(lost)
}

impl RtNetlink {
    /// Open the socket, with a 200 ms receive timeout so a lookup can never
    /// stall the data path for long.
    pub fn open() -> io::Result<Self> {
        // SAFETY: plain socket(2) call; the result is checked.
        let fd = cvt(unsafe {
            libc::socket(
                libc::AF_NETLINK,
                union(&[libc::SOCK_RAW as u32, libc::SOCK_CLOEXEC as u32]) as i32,
                libc::NETLINK_ROUTE,
            )
        })?;
        let this = Self {
            fd,
            seq: 0,
            buf: vec![0u8; 32 * 1024],
        };
        let tv = libc::timeval {
            tv_sec: 0,
            tv_usec: 200_000,
        };
        // SAFETY: `fd` is the socket just opened; `tv` is a live stack value
        // of the size passed.
        let rc = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                std::ptr::addr_of!(tv).cast::<libc::c_void>(),
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(this)
    }

    fn send(&self, req: &[u8]) -> io::Result<()> {
        // SAFETY: `req` is a live slice of `req.len()` bytes; an unbound
        // netlink socket sends to the kernel.
        cvt(unsafe { libc::send(self.fd, req.as_ptr().cast(), req.len(), 0) })?;
        Ok(())
    }

    fn recv(&mut self) -> io::Result<usize> {
        // SAFETY: `buf` is a live, writable buffer of `buf.len()` bytes; the
        // kernel writes at most that many.
        let n =
            cvt(unsafe { libc::recv(self.fd, self.buf.as_mut_ptr().cast(), self.buf.len(), 0) })?;
        Ok(n as usize)
    }

    fn next_seq(&mut self) -> u32 {
        self.seq = self.seq.wrapping_add(1);
        self.seq
    }

    /// Send `req`, then read replies into `parse` until it finds its answer
    /// (`Ok(Some)`), for at most `tries` reads. Replies to an earlier,
    /// timed-out request carry another sequence number and are skipped.
    fn exchange<T>(
        &mut self,
        req: &[u8],
        tries: usize,
        missing: &str,
        mut parse: impl FnMut(&[u8]) -> io::Result<Option<T>>,
    ) -> io::Result<T> {
        self.send(req)?;
        for _ in 0..tries {
            let n = self.recv()?;
            if let Some(r) = parse(&self.buf[..n])? {
                return Ok(r);
            }
        }
        Err(io::Error::new(io::ErrorKind::InvalidData, missing))
    }

    /// A non-blocking socket subscribed to link, address, route and
    /// neighbour change notifications (IPv4 and IPv6).
    pub fn open_monitor() -> io::Result<Self> {
        // SAFETY: plain socket(2) call; the result is checked.
        let fd = cvt(unsafe {
            libc::socket(
                libc::AF_NETLINK,
                union(&[
                    libc::SOCK_RAW as u32,
                    libc::SOCK_CLOEXEC as u32,
                    libc::SOCK_NONBLOCK as u32,
                ]) as i32,
                libc::NETLINK_ROUTE,
            )
        })?;
        let this = Self {
            fd,
            seq: 0,
            buf: vec![0u8; 64 * 1024],
        };
        // 1 MiB.
        let rcvbuf: libc::c_int = 1_048_576;
        // SAFETY: `fd` is the socket just opened; `rcvbuf` is a live c_int.
        // A failure only leaves the default buffer (more ENOBUFS resyncs).
        unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                std::ptr::addr_of!(rcvbuf).cast::<libc::c_void>(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
        // SAFETY: an all-zero sockaddr_nl is valid; the fields are set below.
        let mut sa: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        sa.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        sa.nl_groups = union(&[
            libc::RTMGRP_LINK as u32,
            libc::RTMGRP_NEIGH as u32,
            libc::RTMGRP_IPV4_IFADDR as u32,
            libc::RTMGRP_IPV4_ROUTE as u32,
            libc::RTMGRP_IPV6_IFADDR as u32,
            libc::RTMGRP_IPV6_ROUTE as u32,
        ]);
        // SAFETY: `sa` is a live sockaddr_nl of the size passed.
        let rc = unsafe {
            libc::bind(
                fd,
                std::ptr::addr_of!(sa).cast::<libc::sockaddr>(),
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(this)
    }

    /// The socket fd (to `poll`).
    pub fn fd(&self) -> RawFd {
        self.fd
    }

    /// Read the pending notifications into `out`, without blocking. `Ok(true)`
    /// when notifications were lost (`ENOBUFS`): the caller must re-read
    /// everything it tracks.
    pub fn drain_events(&mut self, out: &mut Vec<NlEvent>) -> io::Result<bool> {
        let fd = self.fd;
        drain(&mut self.buf, out, |buf| {
            // SAFETY: `buf` is a live, writable buffer of `buf.len()` bytes.
            let n = cvt(unsafe {
                libc::recv(fd, buf.as_mut_ptr().cast(), buf.len(), libc::MSG_DONTWAIT)
            })?;
            Ok(n as usize)
        })
    }
}

impl Lookup for RtNetlink {
    fn route_get(&mut self, dst: IpAddr, src: Option<IpAddr>) -> io::Result<Route> {
        let seq = self.next_seq();
        let req = build_route_request(seq, dst, src);
        self.exchange(&req, 8, "no RTM_NEWROUTE reply", |b| {
            parse_route_reply(b, seq)
        })
    }

    fn neigh_get(&mut self, ifindex: u32, ip: IpAddr) -> io::Result<Option<Neighbour>> {
        let seq = self.next_seq();
        let req = build_neigh_get_request(seq, ifindex, ip);
        self.exchange(&req, 8, "no RTM_NEWNEIGH reply", |b| {
            parse_neigh_reply(b, seq, ifindex, ip)
        })
    }

    fn addrs_get(&mut self) -> io::Result<Vec<IpAddr>> {
        let seq = self.next_seq();
        let req = build_addr_dump_request(seq);
        let mut out = Vec::new();
        self.exchange(&req, 4096, "address dump did not finish", |b| {
            Ok(parse_addr_dump(b, seq, &mut out)?.then_some(()))
        })?;
        Ok(out)
    }

    fn link_get(&mut self, ifindex: u32) -> io::Result<LinkInfo> {
        let seq = self.next_seq();
        let req = build_link_request(seq, ifindex);
        self.exchange(&req, 8, "no RTM_NEWLINK reply", |b| {
            parse_link_reply(b, seq)
        })
    }
}

impl Drop for RtNetlink {
    fn drop(&mut self) {
        // SAFETY: `fd` was opened in `open` and is closed once, here.
        unsafe {
            libc::close(self.fd);
        }
    }
}

/// What the AF_XDP path needs to know about its interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkInfo {
    /// Ethernet address.
    pub mac: [u8; 6],
    /// MTU (the largest IP packet the interface sends).
    pub mtu: usize,
    /// RX queues (`IFLA_NUM_RX_QUEUES`).
    pub rx_queues: u32,
}

const IFINFOMSG_LEN: usize = 16;
const IFLA_ADDRESS: u16 = 1;
const IFLA_MTU: u16 = 4;
const IFLA_NUM_RX_QUEUES: u16 = 32;

/// `RTM_GETLINK` for one interface index.
pub fn build_link_request(seq: u32, ifindex: u32) -> Vec<u8> {
    let mut b = Vec::with_capacity(32);
    push_nlmsghdr(&mut b, libc::RTM_GETLINK, libc::NLM_F_REQUEST as u16, seq);
    b.push(libc::AF_UNSPEC as u8);
    b.extend_from_slice(&[0u8; 3]);
    b.extend_from_slice(&ifindex.to_ne_bytes());
    b.extend_from_slice(&[0u8; 8]);
    finish(b)
}

/// The link in a reply to [`build_link_request`] (see [`parse_route_reply`]
/// for the result's meaning). An interface without a 6-byte address (a TUN
/// device) is an error: AF_XDP frames are Ethernet.
pub fn parse_link_reply(buf: &[u8], seq: u32) -> io::Result<Option<LinkInfo>> {
    for m in messages(buf).filter(|m| m.seq == seq) {
        if m.ty == libc::NLMSG_ERROR as u16 {
            nl_error(m.payload)?;
            continue;
        }
        if m.ty != libc::RTM_NEWLINK || m.payload.len() < IFINFOMSG_LEN {
            continue;
        }
        let (mut mac, mut mtu, mut rxq) = (None, None, 1u32);
        for (ty, data) in attrs(m.payload, IFINFOMSG_LEN) {
            match ty {
                IFLA_ADDRESS if data.len() == 6 => {
                    let mut a = [0u8; 6];
                    a.copy_from_slice(data);
                    mac = Some(a);
                }
                IFLA_MTU if data.len() == 4 => mtu = Some(ne32(data, 0) as usize),
                IFLA_NUM_RX_QUEUES if data.len() == 4 => rxq = ne32(data, 0).max(1),
                _ => {}
            }
        }
        let mac = mac.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "interface has no Ethernet address",
            )
        })?;
        let mtu = mtu.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "no IFLA_MTU"))?;
        return Ok(Some(LinkInfo {
            mac,
            mtu,
            rx_queues: rxq,
        }));
    }
    Ok(None)
}

/// The index of interface `ifname`.
pub fn if_index(ifname: &str) -> io::Result<u32> {
    let c = std::ffi::CString::new(ifname)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in interface name"))?;
    // SAFETY: `c` is a valid NUL-terminated string that outlives the call.
    let idx = unsafe { libc::if_nametoindex(c.as_ptr()) };
    if idx == 0 {
        let e = io::Error::last_os_error();
        return Err(io::Error::new(
            e.kind(),
            format!("interface {ifname:?}: {e}"),
        ));
    }
    Ok(idx)
}

/// `struct ethtool_channels` (`ETHTOOL_GCHANNELS`).
#[repr(C)]
#[derive(Default)]
struct EthtoolChannels {
    cmd: u32,
    max_rx: u32,
    max_tx: u32,
    max_other: u32,
    max_combined: u32,
    rx_count: u32,
    tx_count: u32,
    other_count: u32,
    combined_count: u32,
}

const ETHTOOL_GCHANNELS: u32 = 0x3c;

/// RX queues in use on `ifname`, as `ethtool -l` reports them (RX-only plus
/// combined channels). `IFLA_NUM_RX_QUEUES` is the number allocated, which
/// can be more (a veth allocates one per CPU and uses one), and an AF_XDP
/// socket can only bind a queue in use. `None` when the driver does not
/// report channels.
pub fn rx_queues_in_use(ifname: &str) -> io::Result<Option<u32>> {
    let name = ifname.as_bytes();
    if name.is_empty() || name.len() >= libc::IFNAMSIZ || name.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("bad interface name {ifname:?}"),
        ));
    }
    let mut ch = EthtoolChannels {
        cmd: ETHTOOL_GCHANNELS,
        ..Default::default()
    };
    // SAFETY: an all-zero `ifreq` is a valid value (an empty name and a null
    // union member).
    let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
    for (dst, &b) in ifr.ifr_name.iter_mut().zip(name) {
        *dst = b as libc::c_char;
    }
    ifr.ifr_ifru.ifru_data = std::ptr::addr_of_mut!(ch).cast::<libc::c_char>();
    // SAFETY: plain socket(2); checked.
    let fd = cvt(unsafe {
        libc::socket(
            libc::AF_INET,
            union(&[libc::SOCK_DGRAM as u32, libc::SOCK_CLOEXEC as u32]) as i32,
            0,
        )
    })?;
    // SAFETY: `fd` is the socket just opened; `ifr` names the interface and
    // points `ifru_data` at `ch`, a live `ethtool_channels` the kernel fills
    // in. Both outlive the call.
    let rc = cvt(unsafe { libc::ioctl(fd, libc::SIOCETHTOOL as crate::IoctlReq, &raw mut ifr) });
    // SAFETY: `fd` was opened above and is closed once.
    unsafe {
        libc::close(fd);
    }
    if let Err(err) = rc {
        return match err.raw_os_error() {
            Some(libc::EOPNOTSUPP) => Ok(None),
            _ => Err(io::Error::new(
                err.kind(),
                format!("ETHTOOL_GCHANNELS on {ifname}: {err}"),
            )),
        };
    }
    Ok(channels_in_use(&ch))
}

/// `struct ethtool_drvinfo` (`ETHTOOL_GDRVINFO`).
#[repr(C)]
struct EthtoolDrvinfo {
    cmd: u32,
    driver: [u8; 32],
    version: [u8; 32],
    fw_version: [u8; 32],
    bus_info: [u8; 32],
    erom_version: [u8; 32],
    reserved2: [u8; 12],
    n_priv_flags: u32,
    n_stats: u32,
    testinfo_len: u32,
    eedump_len: u32,
    regdump_len: u32,
}

const ETHTOOL_GDRVINFO: u32 = 0x3;

/// The text before the first NUL of a fixed-size C string field.
fn c_field(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).into_owned()
}

/// The driver behind `ifname`, as `ethtool -i` names it (`veth`, `ena`,
/// `mlx5_core`, ...).
pub fn driver_name(ifname: &str) -> io::Result<String> {
    let name = ifname.as_bytes();
    if name.is_empty() || name.len() >= libc::IFNAMSIZ || name.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("bad interface name {ifname:?}"),
        ));
    }
    let mut info = EthtoolDrvinfo {
        cmd: ETHTOOL_GDRVINFO,
        driver: [0; 32],
        version: [0; 32],
        fw_version: [0; 32],
        bus_info: [0; 32],
        erom_version: [0; 32],
        reserved2: [0; 12],
        n_priv_flags: 0,
        n_stats: 0,
        testinfo_len: 0,
        eedump_len: 0,
        regdump_len: 0,
    };
    // SAFETY: an all-zero `ifreq` is a valid value (an empty name and a null
    // union member).
    let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
    for (dst, &b) in ifr.ifr_name.iter_mut().zip(name) {
        *dst = b as libc::c_char;
    }
    ifr.ifr_ifru.ifru_data = std::ptr::addr_of_mut!(info).cast::<libc::c_char>();
    // SAFETY: plain socket(2); checked.
    let fd = cvt(unsafe {
        libc::socket(
            libc::AF_INET,
            union(&[libc::SOCK_DGRAM as u32, libc::SOCK_CLOEXEC as u32]) as i32,
            0,
        )
    })?;
    // SAFETY: `fd` is the socket just opened; `ifr` names the interface and
    // points `ifru_data` at `info`, a live `ethtool_drvinfo` the kernel
    // fills in. Both outlive the call.
    let rc = cvt(unsafe { libc::ioctl(fd, libc::SIOCETHTOOL as crate::IoctlReq, &raw mut ifr) });
    // SAFETY: `fd` was opened above and is closed once.
    unsafe {
        libc::close(fd);
    }
    rc.map_err(|e| io::Error::new(e.kind(), format!("ETHTOOL_GDRVINFO on {ifname}: {e}")))?;
    Ok(c_field(&info.driver))
}

/// RX queues in use per a filled-in `ethtool_channels`: RX-only plus
/// combined channels, `None` when the driver reports none.
fn channels_in_use(ch: &EthtoolChannels) -> Option<u32> {
    let n = ch.rx_count.saturating_add(ch.combined_count);
    (n > 0).then_some(n)
}

const IFLA_XDP: u16 = 43;
const IFLA_XDP_PROG_ID: u16 = 4;
const IFLA_XDP_SKB_PROG_ID: u16 = 6;
const IFLA_XDP_DRV_PROG_ID: u16 = 7;
const IFLA_XDP_HW_PROG_ID: u16 = 8;
/// The flag bits of an attribute type (`NLA_F_NESTED`, `NLA_F_NET_BYTEORDER`).
const NLA_TYPE_MASK: u16 = 0x3fff;

/// The ids of the XDP programs attached to the link in a reply to
/// [`build_link_request`] (#564): one per attach mode (several only when
/// more than one mode is in use), none when no program is attached.
/// `Ok(None)` while the reply has not come.
pub fn parse_link_xdp_reply(buf: &[u8], seq: u32) -> io::Result<Option<Vec<u32>>> {
    for m in messages(buf).filter(|m| m.seq == seq) {
        if m.ty == libc::NLMSG_ERROR as u16 {
            nl_error(m.payload)?;
            continue;
        }
        if m.ty != libc::RTM_NEWLINK || m.payload.len() < IFINFOMSG_LEN {
            continue;
        }
        let mut ids = Vec::new();
        for (ty, data) in attrs(m.payload, IFINFOMSG_LEN) {
            if ty & NLA_TYPE_MASK != IFLA_XDP {
                continue;
            }
            for (t, d) in attrs(data, 0) {
                let id_attr = matches!(
                    t & NLA_TYPE_MASK,
                    IFLA_XDP_PROG_ID
                        | IFLA_XDP_SKB_PROG_ID
                        | IFLA_XDP_DRV_PROG_ID
                        | IFLA_XDP_HW_PROG_ID
                );
                if id_attr && d.len() == 4 {
                    let id = ne32(d, 0);
                    if id != 0 && !ids.contains(&id) {
                        ids.push(id);
                    }
                }
            }
        }
        return Ok(Some(ids));
    }
    Ok(None)
}

/// The ids of the XDP programs attached to the interface with index
/// `idx` (see [`parse_link_xdp_reply`]): by index, so a renamed interface
/// is still found. An interface that no longer exists is `ENODEV`.
pub fn xdp_prog_ids(idx: u32) -> io::Result<Vec<u32>> {
    let mut nl = RtNetlink::open()?;
    let seq = nl.next_seq();
    let req = build_link_request(seq, idx);
    nl.exchange(&req, 8, "no RTM_NEWLINK reply", |b| {
        parse_link_xdp_reply(b, seq)
    })
}

/// [`Lookup::link_get`] for `ifname`, on a one-off socket.
pub fn link_info(ifname: &str) -> io::Result<LinkInfo> {
    let idx = if_index(ifname)?;
    RtNetlink::open()?
        .link_get(idx)
        .map_err(|e| io::Error::new(e.kind(), format!("{ifname}: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nlmsg(ty: u16, seq: u32, payload: &[u8]) -> Vec<u8> {
        let mut b = Vec::new();
        push_nlmsghdr(&mut b, ty, 0, seq);
        b.extend_from_slice(payload);
        let mut b = finish(b);
        b.resize(align4(b.len()), 0);
        b
    }

    fn route_payload(family: u8, attrs: &[(u16, Vec<u8>)]) -> Vec<u8> {
        let mut p = vec![family, 32, 0, 0, 254, 0, 0, 1, 0, 0, 0, 0];
        for (ty, d) in attrs {
            push_attr(&mut p, *ty, d);
        }
        p
    }

    fn neigh_payload(family: u8, ifindex: u32, state: u16, dst: &[u8], mac: &[u8]) -> Vec<u8> {
        let mut p = vec![family, 0, 0, 0];
        p.extend_from_slice(&ifindex.to_ne_bytes());
        p.extend_from_slice(&state.to_ne_bytes());
        p.extend_from_slice(&[0, 1]);
        push_attr(&mut p, NDA_DST, dst);
        push_attr(&mut p, NDA_LLADDR, mac);
        p
    }

    #[test]
    fn route_request_layout() {
        let req = build_route_request(7, "198.51.100.2".parse().unwrap(), None);
        assert_eq!(ne32(&req, 0) as usize, req.len());
        assert_eq!(ne16(&req, 4), libc::RTM_GETROUTE);
        assert_eq!(ne32(&req, 8), 7);
        assert_eq!(req[16], libc::AF_INET as u8);
        assert_eq!(req[17], 32);
        let a: Vec<_> = attrs(&req[16..], RTMSG_LEN).collect();
        let mark = crate::UNDERLAY_MARK.to_ne_bytes();
        assert_eq!(
            a,
            vec![(RTA_DST, &[198u8, 51, 100, 2][..]), (RTA_MARK, &mark[..])]
        );

        let req6 = build_route_request(8, "2001:db8::2".parse().unwrap(), None);
        assert_eq!(req6[16], libc::AF_INET6 as u8);
        assert_eq!(req6[17], 128);
        assert_eq!(req6[18], 0, "no source: src_len 0");
    }

    #[test]
    fn route_request_from_a_bound_address_names_the_source() {
        let req = build_route_request(
            7,
            "198.51.100.2".parse().unwrap(),
            Some("10.0.0.5".parse().unwrap()),
        );
        assert_eq!(ne32(&req, 0) as usize, req.len());
        assert_eq!(req[18], 32, "src_len");
        let a: Vec<_> = attrs(&req[16..], RTMSG_LEN).collect();
        assert_eq!(
            a,
            vec![
                (RTA_DST, &[198u8, 51, 100, 2][..]),
                (RTA_SRC, &[10u8, 0, 0, 5][..]),
                (RTA_MARK, &crate::UNDERLAY_MARK.to_ne_bytes()[..])
            ]
        );
        // A source of the other family is left out, not sent mismatched.
        let mixed = build_route_request(
            7,
            "2001:db8::2".parse().unwrap(),
            Some("10.0.0.5".parse().unwrap()),
        );
        assert_eq!(mixed[18], 0);
        assert_eq!(attrs(&mixed[16..], RTMSG_LEN).count(), 2);
    }

    #[test]
    fn route_mtu_comes_from_the_metrics() {
        let mut metrics = Vec::new();
        push_attr(&mut metrics, 1 /* RTAX_LOCK */, &0u32.to_ne_bytes());
        push_attr(&mut metrics, RTAX_MTU, &1300u32.to_ne_bytes());
        let p = route_payload(
            libc::AF_INET as u8,
            &[
                (RTA_OIF, 3u32.to_ne_bytes().to_vec()),
                (RTA_METRICS | libc::NLA_F_NESTED as u16, metrics),
            ],
        );
        let r = parse_route_reply(&nlmsg(libc::RTM_NEWROUTE, 2, &p), 2)
            .unwrap()
            .unwrap();
        assert_eq!(r.mtu, Some(1300));
        // No metrics: no route MTU (the link MTU applies).
        let p = route_payload(
            libc::AF_INET as u8,
            &[(RTA_OIF, 3u32.to_ne_bytes().to_vec())],
        );
        let r = parse_route_reply(&nlmsg(libc::RTM_NEWROUTE, 2, &p), 2)
            .unwrap()
            .unwrap();
        assert_eq!(r.mtu, None);
    }

    #[test]
    fn off_link_route_names_gateway_and_source() {
        let p = route_payload(
            libc::AF_INET as u8,
            &[
                (RTA_DST, vec![198, 51, 100, 2]),
                (RTA_OIF, 3u32.to_ne_bytes().to_vec()),
                (RTA_PREFSRC, vec![10, 51, 1, 2]),
                (RTA_GATEWAY, vec![10, 51, 1, 1]),
            ],
        );
        let buf = nlmsg(libc::RTM_NEWROUTE, 5, &p);
        let r = parse_route_reply(&buf, 5).unwrap().unwrap();
        assert_eq!(r.oif, 3);
        assert_eq!(r.gateway, Some("10.51.1.1".parse().unwrap()));
        assert_eq!(r.prefsrc, Some("10.51.1.2".parse().unwrap()));
        assert_eq!(
            r.next_hop("198.51.100.2".parse().unwrap()),
            "10.51.1.1".parse::<IpAddr>().unwrap()
        );
        // A reply to another request is not this one's.
        assert_eq!(parse_route_reply(&buf, 6).unwrap(), None);
    }

    #[test]
    fn on_link_route_has_the_destination_as_next_hop() {
        let p = route_payload(
            libc::AF_INET6 as u8,
            &[
                (RTA_OIF, 2u32.to_ne_bytes().to_vec()),
                (
                    RTA_PREFSRC,
                    "2001:db8::1".parse::<Ipv6Addr>().unwrap().octets().to_vec(),
                ),
            ],
        );
        let r = parse_route_reply(&nlmsg(libc::RTM_NEWROUTE, 1, &p), 1)
            .unwrap()
            .unwrap();
        let dst: IpAddr = "2001:db8::2".parse().unwrap();
        assert_eq!(r.gateway, None);
        assert_eq!(r.next_hop(dst), dst);
        assert_eq!(r.prefsrc, Some("2001:db8::1".parse().unwrap()));
    }

    #[test]
    fn route_errors_surface_as_os_errors() {
        let mut p = (-libc::ENETUNREACH).to_ne_bytes().to_vec();
        p.extend_from_slice(&[0u8; 16]);
        let err = parse_route_reply(&nlmsg(libc::NLMSG_ERROR as u16, 9, &p), 9).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::ENETUNREACH));
    }

    #[test]
    fn neighbour_get_asks_for_one_entry_and_reads_it() {
        let ip: IpAddr = "10.51.1.1".parse().unwrap();
        let req = build_neigh_get_request(4, 3, ip);
        assert_eq!(ne32(&req, 0) as usize, req.len());
        assert_eq!(ne16(&req, 4), libc::RTM_GETNEIGH);
        assert_eq!(ne16(&req, 6), libc::NLM_F_REQUEST as u16, "not a dump");
        assert_eq!(req[16], libc::AF_INET as u8);
        assert_eq!(ne32(&req, 16 + 4), 3);
        let a: Vec<_> = attrs(&req[16..], NDMSG_LEN).collect();
        assert_eq!(a, vec![(NDA_DST, &[10u8, 51, 1, 1][..])]);

        let mac = [2, 0, 0, 0, 0, 0xb];
        let reply = nlmsg(
            libc::RTM_NEWNEIGH,
            4,
            &neigh_payload(
                libc::AF_INET as u8,
                3,
                libc::NUD_STALE,
                &[10, 51, 1, 1],
                &mac,
            ),
        );
        let n = parse_neigh_reply(&reply, 4, 3, ip)
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(n.mac, mac);
        assert!(n.usable());
        assert!(!n.confirmed());
        // Another interface's entry, or another request's, is not this one.
        assert_eq!(parse_neigh_reply(&reply, 4, 9, ip).unwrap(), None);
        assert_eq!(parse_neigh_reply(&reply, 5, 3, ip).unwrap(), None);

        let mut enoent = (-libc::ENOENT).to_ne_bytes().to_vec();
        enoent.extend_from_slice(&[0u8; 16]);
        let none = nlmsg(libc::NLMSG_ERROR as u16, 4, &enoent);
        assert_eq!(parse_neigh_reply(&none, 4, 3, ip).unwrap(), Some(None));
    }

    #[test]
    fn address_dump_takes_local_over_peer_address() {
        let mut v4 = vec![libc::AF_INET as u8, 24, 0, 0];
        v4.extend_from_slice(&2u32.to_ne_bytes());
        push_attr(&mut v4, IFA_ADDRESS, &[10, 0, 0, 9]); // the peer (ptp)
        push_attr(&mut v4, IFA_LOCAL, &[10, 0, 0, 1]);
        let mut v6 = vec![libc::AF_INET6 as u8, 64, 0, 0];
        v6.extend_from_slice(&2u32.to_ne_bytes());
        let a6: Ipv6Addr = "2001:db8::1".parse().unwrap();
        push_attr(&mut v6, IFA_ADDRESS, &a6.octets());
        let mut buf = nlmsg(libc::RTM_NEWADDR, 6, &v4);
        buf.extend(nlmsg(libc::RTM_NEWADDR, 6, &v6));
        let mut out = Vec::new();
        assert!(!parse_addr_dump(&buf, 6, &mut out).unwrap());
        assert_eq!(out, vec![IpAddr::from([10, 0, 0, 1]), IpAddr::V6(a6)]);
        let done = nlmsg(libc::NLMSG_DONE as u16, 6, &0u32.to_ne_bytes());
        assert!(parse_addr_dump(&done, 6, &mut out).unwrap());
        assert_eq!(build_addr_dump_request(6)[16], libc::AF_UNSPEC as u8);
    }

    #[test]
    fn events_say_what_changed() {
        let mut link = vec![0u8; IFINFOMSG_LEN];
        link[4..8].copy_from_slice(&7u32.to_ne_bytes());
        let mut buf = nlmsg(libc::RTM_NEWLINK, 0, &link);
        buf.extend(nlmsg(
            libc::RTM_DELNEIGH,
            0,
            &neigh_payload(
                libc::AF_INET as u8,
                7,
                libc::NUD_FAILED,
                &[10, 0, 0, 2],
                &[0; 6],
            ),
        ));
        buf.extend(nlmsg(
            libc::RTM_NEWROUTE,
            0,
            &route_payload(libc::AF_INET as u8, &[]),
        ));
        buf.extend(nlmsg(
            libc::RTM_DELADDR,
            0,
            &[libc::AF_INET as u8, 0, 0, 0, 0, 0, 0, 0],
        ));
        // A neighbour message without NDA_DST says nothing usable.
        buf.extend(nlmsg(libc::RTM_NEWNEIGH, 0, &[0u8; NDMSG_LEN]));
        let ev: Vec<_> = parse_events(&buf).collect();
        assert_eq!(
            ev,
            vec![
                NlEvent::Link { ifindex: 7 },
                NlEvent::Neigh {
                    ifindex: 7,
                    ip: "10.0.0.2".parse().unwrap()
                },
                NlEvent::Route { prefix: None },
                NlEvent::Addr,
            ]
        );
    }

    #[test]
    fn unusable_neighbour_states() {
        let mut n = Neighbour {
            mac: [0; 6],
            state: libc::NUD_INCOMPLETE,
        };
        assert!(!n.usable());
        n.state = libc::NUD_FAILED;
        assert!(!n.usable());
        for s in [
            libc::NUD_REACHABLE,
            libc::NUD_STALE,
            libc::NUD_DELAY,
            libc::NUD_PROBE,
            libc::NUD_PERMANENT,
        ] {
            n.state = s;
            assert!(n.usable(), "state {s:#x}");
        }
    }

    #[test]
    fn truncated_messages_are_ignored_not_misread() {
        let p = route_payload(
            libc::AF_INET as u8,
            &[(RTA_OIF, 3u32.to_ne_bytes().to_vec())],
        );
        let buf = nlmsg(libc::RTM_NEWROUTE, 1, &p);
        for cut in 0..buf.len() {
            // Never panics; a cut message is not a route.
            let _ = parse_route_reply(&buf[..cut], 1);
        }
        let mut bad_len = buf.clone();
        bad_len[0..4].copy_from_slice(&9999u32.to_ne_bytes());
        assert_eq!(parse_route_reply(&bad_len, 1).unwrap(), None);
    }

    #[test]
    fn link_reply_carries_mac_mtu_and_queues() {
        let mut p = vec![0u8; IFINFOMSG_LEN];
        push_attr(&mut p, IFLA_ADDRESS, &[2, 0, 0, 0, 0, 0xa]);
        push_attr(&mut p, IFLA_MTU, &9001u32.to_ne_bytes());
        push_attr(&mut p, IFLA_NUM_RX_QUEUES, &8u32.to_ne_bytes());
        let l = parse_link_reply(&nlmsg(libc::RTM_NEWLINK, 3, &p), 3)
            .unwrap()
            .unwrap();
        assert_eq!(l.mac, [2, 0, 0, 0, 0, 0xa]);
        assert_eq!(l.mtu, 9001);
        assert_eq!(l.rx_queues, 8);

        // A TUN device has no Ethernet address: not usable for AF_XDP frames.
        let mut tun = vec![0u8; IFINFOMSG_LEN];
        push_attr(&mut tun, IFLA_MTU, &1500u32.to_ne_bytes());
        assert!(parse_link_reply(&nlmsg(libc::RTM_NEWLINK, 3, &tun), 3).is_err());

        let req = build_link_request(3, 7);
        assert_eq!(ne32(&req, 0) as usize, req.len());
        assert_eq!(ne16(&req, 4), libc::RTM_GETLINK);
        assert_eq!(ne32(&req, 16 + 4), 7);
    }

    #[test]
    #[cfg_attr(miri, ignore = "opens a netlink socket")]
    fn loopback_route_resolves_through_the_kernel() {
        let mut nl = RtNetlink::open().unwrap();
        let r = nl.route_get("127.0.0.1".parse().unwrap(), None).unwrap();
        assert_ne!(r.oif, 0);
        assert_eq!(r.gateway, None);
        let from = nl
            .route_get(
                "127.0.0.1".parse().unwrap(),
                Some("127.0.0.1".parse().unwrap()),
            )
            .unwrap();
        assert_eq!(from.oif, r.oif);
        // lo has no neighbour entries: the single-entry lookup says so.
        assert_eq!(
            nl.neigh_get(r.oif, "127.0.0.1".parse().unwrap()).unwrap(),
            None
        );
        assert!(nl
            .addrs_get()
            .unwrap()
            .contains(&"127.0.0.1".parse::<IpAddr>().unwrap()));
        let mut mon = RtNetlink::open_monitor().unwrap();
        let mut ev = Vec::new();
        mon.drain_events(&mut ev).unwrap();
        assert_eq!(if_index("lo").unwrap(), r.oif);
        // lo's address is six zero bytes, so it parses as a link.
        let l = nl.link_get(r.oif).unwrap();
        assert!(l.mtu > 0);
        assert!(l.rx_queues >= 1);
        // lo reports no channels.
        assert!(rx_queues_in_use("lo").unwrap().is_none_or(|n| n >= 1));
        assert!(rx_queues_in_use("no/such").is_err());
    }

    fn os_err(code: i32) -> io::Error {
        io::Error::from_raw_os_error(code)
    }

    fn err_payload(code: i32) -> Vec<u8> {
        let mut p = code.to_ne_bytes().to_vec();
        p.extend_from_slice(&[0u8; 16]);
        p
    }

    #[test]
    fn flag_union_and_libc_results() {
        assert_eq!(union(&[]), 0);
        assert_eq!(union(&[1, 2, 4]), 7);
        // Overlapping bits: `|` keeps them, `^` and `&` would not.
        assert_eq!(union(&[3, 1]), 3);
        assert_eq!(union(&[6, 3]), 7);
        assert_eq!(NUD_USABLE, 0xde);
        assert_eq!(NUD_CONFIRMED, 0xc2);

        assert!(cvt(-1i32).is_err());
        assert_eq!(cvt(0i32).unwrap(), 0);
        assert_eq!(cvt(5isize).unwrap(), 5);
    }

    #[test]
    fn confirmed_neighbour_states() {
        let mut n = Neighbour {
            mac: [0; 6],
            state: 0,
        };
        for s in [libc::NUD_REACHABLE, libc::NUD_PERMANENT, libc::NUD_NOARP] {
            n.state = s;
            assert!(n.confirmed() && n.usable(), "state {s:#x}");
        }
        for s in [libc::NUD_STALE, libc::NUD_DELAY, libc::NUD_PROBE] {
            n.state = s;
            assert!(!n.confirmed() && n.usable(), "state {s:#x}");
        }
        n.state = libc::NUD_FAILED;
        assert!(!n.confirmed());
    }

    #[test]
    fn requests_are_exact_bytes() {
        let mut want = Vec::new();
        want.extend_from_slice(&24u32.to_ne_bytes());
        want.extend_from_slice(&libc::RTM_GETADDR.to_ne_bytes());
        want.extend_from_slice(&((libc::NLM_F_REQUEST | libc::NLM_F_DUMP) as u16).to_ne_bytes());
        want.extend_from_slice(&6u32.to_ne_bytes());
        want.extend_from_slice(&0u32.to_ne_bytes());
        want.extend_from_slice(&[libc::AF_UNSPEC as u8, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(build_addr_dump_request(6), want);

        let mut want = Vec::new();
        want.extend_from_slice(&52u32.to_ne_bytes());
        want.extend_from_slice(&libc::RTM_GETROUTE.to_ne_bytes());
        want.extend_from_slice(&(libc::NLM_F_REQUEST as u16).to_ne_bytes());
        want.extend_from_slice(&9u32.to_ne_bytes());
        want.extend_from_slice(&0u32.to_ne_bytes());
        want.extend_from_slice(&[libc::AF_INET as u8, 32, 32, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        want.extend_from_slice(&8u16.to_ne_bytes());
        want.extend_from_slice(&RTA_DST.to_ne_bytes());
        want.extend_from_slice(&[192, 0, 2, 7]);
        want.extend_from_slice(&8u16.to_ne_bytes());
        want.extend_from_slice(&RTA_SRC.to_ne_bytes());
        want.extend_from_slice(&[10, 0, 0, 1]);
        want.extend_from_slice(&8u16.to_ne_bytes());
        want.extend_from_slice(&RTA_MARK.to_ne_bytes());
        want.extend_from_slice(&crate::UNDERLAY_MARK.to_ne_bytes());
        assert_eq!(
            build_route_request(
                9,
                "192.0.2.7".parse().unwrap(),
                Some("10.0.0.1".parse().unwrap())
            ),
            want
        );
    }

    #[test]
    fn message_walk_handles_bare_headers_padding_and_bad_lengths() {
        // A header with no payload is a whole message.
        let done = nlmsg(libc::NLMSG_DONE as u16, 6, &[]);
        assert_eq!(done.len(), NLMSG_HDRLEN);
        assert!(parse_addr_dump(&done, 6, &mut Vec::new()).unwrap());

        // An unaligned message is followed by padding, then the next one.
        let mut buf = nlmsg(libc::RTM_NEWADDR, 1, &[7]);
        assert_eq!(buf.len(), 20);
        buf.extend(nlmsg(libc::RTM_NEWROUTE, 2, &[1, 2, 3, 4]));
        let m: Vec<_> = messages(&buf).map(|m| (m.ty, m.seq, m.payload)).collect();
        assert_eq!(
            m,
            vec![
                (libc::RTM_NEWADDR, 1, &[7u8][..]),
                (libc::RTM_NEWROUTE, 2, &[1u8, 2, 3, 4][..])
            ]
        );
        // The last message may end without its padding.
        assert_eq!(messages(&buf[..17]).count(), 1);

        // A length shorter than the header ends the walk.
        let mut short = nlmsg(libc::RTM_NEWROUTE, 1, &[0; 8]);
        short[0..4].copy_from_slice(&8u32.to_ne_bytes());
        assert_eq!(messages(&short).count(), 0);
        assert_eq!(messages(&short[..12]).count(), 0);
    }

    #[test]
    fn attribute_walk_handles_empty_short_and_overlong_attributes() {
        let mut p = Vec::new();
        push_attr(&mut p, 3, &[1, 2]);
        push_attr(&mut p, 9, &[]);
        let a: Vec<_> = attrs(&p, 0).collect();
        assert_eq!(a, vec![(3, &[1u8, 2][..]), (9, &[][..])]);
        // A length below the attribute header, or past the buffer, ends it.
        let mut bad = 2u16.to_ne_bytes().to_vec();
        bad.extend_from_slice(&[1, 0, 0, 0]);
        assert_eq!(attrs(&bad, 0).count(), 0);
        let mut long = 64u16.to_ne_bytes().to_vec();
        long.extend_from_slice(&[1, 0, 0, 0]);
        assert_eq!(attrs(&long, 0).count(), 0);
        assert_eq!(attrs(&[0u8; 4], 8).count(), 0);
    }

    #[test]
    fn netlink_error_payloads() {
        assert!(nl_error(&0i32.to_ne_bytes()).is_ok());
        assert_eq!(
            nl_error(&(-libc::ENOENT).to_ne_bytes())
                .unwrap_err()
                .raw_os_error(),
            Some(libc::ENOENT)
        );
        assert_eq!(
            nl_error(&[0, 0]).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn route_reply_edges() {
        let v4 = libc::AF_INET as u8;
        // Another message type for the same request is not a route.
        let p = route_payload(v4, &[(RTA_OIF, 3u32.to_ne_bytes().to_vec())]);
        assert_eq!(
            parse_route_reply(&nlmsg(libc::RTM_NEWLINK, 1, &p), 1).unwrap(),
            None
        );
        // A bare rtmsg is a route with nothing known; a shorter one is not.
        let r = parse_route_reply(&nlmsg(libc::RTM_NEWROUTE, 1, &p[..RTMSG_LEN]), 1).unwrap();
        assert_eq!(
            r,
            Some(Route {
                oif: 0,
                gateway: None,
                prefsrc: None,
                mtu: None
            })
        );
        assert_eq!(
            parse_route_reply(&nlmsg(libc::RTM_NEWROUTE, 1, &p[..4]), 1).unwrap(),
            None
        );
        // An ACK for the request is skipped, the route after it read.
        let mut buf = nlmsg(libc::NLMSG_ERROR as u16, 1, &err_payload(0));
        buf.extend(nlmsg(libc::RTM_NEWROUTE, 1, &p));
        assert_eq!(parse_route_reply(&buf, 1).unwrap().unwrap().oif, 3);
        // A malformed interface index is ignored.
        let p = route_payload(v4, &[(RTA_OIF, vec![3, 0])]);
        let r = parse_route_reply(&nlmsg(libc::RTM_NEWROUTE, 1, &p), 1).unwrap();
        assert_eq!(r.unwrap().oif, 0);

        let mtu_of = |metrics: &[(u16, Vec<u8>)]| {
            let mut m = Vec::new();
            for (ty, d) in metrics {
                push_attr(&mut m, *ty, d);
            }
            let p = route_payload(v4, &[(RTA_METRICS, m)]);
            parse_route_reply(&nlmsg(libc::RTM_NEWROUTE, 1, &p), 1)
                .unwrap()
                .unwrap()
                .mtu
        };
        // Another metric after the MTU leaves it alone.
        assert_eq!(
            mtu_of(&[
                (RTAX_MTU, 1300u32.to_ne_bytes().to_vec()),
                (1, 7u32.to_ne_bytes().to_vec())
            ]),
            Some(1300)
        );
        assert_eq!(mtu_of(&[(RTAX_MTU, 0u32.to_ne_bytes().to_vec())]), None);
        assert_eq!(mtu_of(&[(RTAX_MTU, vec![5, 5])]), None);
        assert_eq!(mtu_of(&[(RTAX_MTU, 1u32.to_ne_bytes().to_vec())]), Some(1));
    }

    #[test]
    fn neighbour_reply_edges() {
        let ip: IpAddr = "10.0.0.2".parse().unwrap();
        let v4 = libc::AF_INET as u8;
        assert_eq!(neigh_from(&[0u8; NDMSG_LEN]), Some((0, None, None)));
        assert_eq!(neigh_from(&[0u8; 8]), None);
        assert_eq!(neigh_from(&[0u8; NDMSG_LEN - 1]), None);

        // A link-layer address that is not Ethernet's is no MAC.
        let p = neigh_payload(v4, 3, libc::NUD_REACHABLE, &[10, 0, 0, 2], &[1; 8]);
        assert_eq!(
            parse_neigh_reply(&nlmsg(libc::RTM_NEWNEIGH, 1, &p), 1, 3, ip).unwrap(),
            Some(None)
        );
        // Only RTM_NEWNEIGH answers.
        let p = neigh_payload(v4, 3, libc::NUD_REACHABLE, &[10, 0, 0, 2], &[1; 6]);
        assert_eq!(
            parse_neigh_reply(&nlmsg(libc::RTM_DELNEIGH, 1, &p), 1, 3, ip).unwrap(),
            None
        );
        // Another address on the right interface is not the entry.
        assert_eq!(
            parse_neigh_reply(
                &nlmsg(libc::RTM_NEWNEIGH, 1, &p),
                1,
                3,
                "10.0.0.9".parse().unwrap()
            )
            .unwrap(),
            None
        );
        // An ACK is skipped; errors other than ENOENT are errors.
        let mut buf = nlmsg(libc::NLMSG_ERROR as u16, 1, &err_payload(0));
        buf.extend(nlmsg(libc::RTM_NEWNEIGH, 1, &p));
        assert_eq!(
            parse_neigh_reply(&buf, 1, 3, ip).unwrap(),
            Some(Some(Neighbour {
                mac: [1; 6],
                state: libc::NUD_REACHABLE
            }))
        );
        let einval = nlmsg(libc::NLMSG_ERROR as u16, 1, &err_payload(-libc::EINVAL));
        assert_eq!(
            parse_neigh_reply(&einval, 1, 3, ip)
                .unwrap_err()
                .raw_os_error(),
            Some(libc::EINVAL)
        );
    }

    #[test]
    fn address_dump_edges() {
        let mut v4 = vec![libc::AF_INET as u8, 24, 0, 0];
        v4.extend_from_slice(&2u32.to_ne_bytes());
        push_attr(&mut v4, IFA_ADDRESS, &[10, 0, 0, 1]);
        let mut out = Vec::new();
        // A removal in the same buffer is not an address.
        assert!(!parse_addr_dump(&nlmsg(libc::RTM_DELADDR, 6, &v4), 6, &mut out).unwrap());
        assert!(out.is_empty());
        // An error ends the dump with the error; an ACK ends it.
        let err = nlmsg(libc::NLMSG_ERROR as u16, 6, &err_payload(-libc::EPERM));
        assert_eq!(
            parse_addr_dump(&err, 6, &mut out)
                .unwrap_err()
                .raw_os_error(),
            Some(libc::EPERM)
        );
        let ack = nlmsg(libc::NLMSG_ERROR as u16, 6, &err_payload(0));
        assert!(parse_addr_dump(&ack, 6, &mut out).unwrap());
        // No room for the ifaddrmsg: no address.
        assert_eq!(addr_from(&[]), None);
        assert_eq!(addr_from(&v4[..4]), None);
        assert_eq!(addr_from(&v4[..IFADDRMSG_LEN]), None);
        assert_eq!(addr_from(&v4), Some(IpAddr::from([10, 0, 0, 1])));
    }

    #[test]
    fn link_xdp_reply_lists_the_attached_programs() {
        let link = |xdp: &[(u16, u32)]| {
            let mut p = vec![0u8; IFINFOMSG_LEN];
            push_attr(&mut p, IFLA_MTU, &1500u32.to_ne_bytes());
            if !xdp.is_empty() {
                let mut nest = Vec::new();
                push_attr(&mut nest, 2, &[1u8]); // IFLA_XDP_ATTACHED
                for &(t, id) in xdp {
                    push_attr(&mut nest, t, &id.to_ne_bytes());
                }
                // The kernel may set NLA_F_NESTED.
                push_attr(&mut p, IFLA_XDP | 0x8000, &nest);
            }
            nlmsg(libc::RTM_NEWLINK, 5, &p)
        };
        assert_eq!(parse_link_xdp_reply(&link(&[]), 5).unwrap(), Some(vec![]));
        // One program: its id comes as IFLA_XDP_PROG_ID and as the
        // mode's own attribute; listed once.
        let one = link(&[(IFLA_XDP_PROG_ID, 135), (IFLA_XDP_SKB_PROG_ID, 135)]);
        assert_eq!(parse_link_xdp_reply(&one, 5).unwrap(), Some(vec![135]));
        // Several modes at once (no IFLA_XDP_PROG_ID), and a zero id.
        let multi = link(&[
            (IFLA_XDP_DRV_PROG_ID, 7),
            (IFLA_XDP_HW_PROG_ID, 9),
            (IFLA_XDP_PROG_ID, 0),
        ]);
        assert_eq!(parse_link_xdp_reply(&multi, 5).unwrap(), Some(vec![7, 9]));
        // A short id attribute is not an id.
        let mut p = vec![0u8; IFINFOMSG_LEN];
        let mut nest = Vec::new();
        push_attr(&mut nest, IFLA_XDP_PROG_ID, &[1, 0]);
        push_attr(&mut p, IFLA_XDP, &nest);
        let short = nlmsg(libc::RTM_NEWLINK, 5, &p);
        assert_eq!(parse_link_xdp_reply(&short, 5).unwrap(), Some(vec![]));
        // Not ours yet, or another message: no answer.
        assert_eq!(parse_link_xdp_reply(&link(&[]), 6).unwrap(), None);
        assert_eq!(
            parse_link_xdp_reply(&nlmsg(libc::RTM_NEWROUTE, 5, &p), 5).unwrap(),
            None
        );
        assert_eq!(
            parse_link_xdp_reply(&nlmsg(libc::RTM_NEWLINK, 5, &p[..4]), 5).unwrap(),
            None
        );
        // An ACK first is skipped; a netlink error is the answer.
        let mut acked = nlmsg(libc::NLMSG_ERROR as u16, 5, &err_payload(0));
        acked.extend(link(&[(IFLA_XDP_PROG_ID, 3)]));
        assert_eq!(parse_link_xdp_reply(&acked, 5).unwrap(), Some(vec![3]));
        let e = parse_link_xdp_reply(
            &nlmsg(libc::NLMSG_ERROR as u16, 5, &err_payload(-libc::ENODEV)),
            5,
        )
        .unwrap_err();
        assert_eq!(e.raw_os_error(), Some(libc::ENODEV));
    }

    #[test]
    #[cfg_attr(miri, ignore = "makes syscalls")]
    fn xdp_prog_ids_of_a_missing_link_is_an_error() {
        // No interface has the largest index.
        let e = xdp_prog_ids(i32::MAX as u32).unwrap_err();
        assert_eq!(e.raw_os_error(), Some(libc::ENODEV));
    }

    #[test]
    fn link_reply_edges() {
        let mut p = vec![0u8; IFINFOMSG_LEN];
        push_attr(&mut p, IFLA_ADDRESS, &[2, 0, 0, 0, 0, 0xa]);
        push_attr(&mut p, IFLA_MTU, &1500u32.to_ne_bytes());
        // Another message type for the same request is not the link.
        assert_eq!(
            parse_link_reply(&nlmsg(libc::RTM_NEWROUTE, 3, &p), 3).unwrap(),
            None
        );
        // An ACK first is skipped. No IFLA_NUM_RX_QUEUES: one queue.
        let mut buf = nlmsg(libc::NLMSG_ERROR as u16, 3, &err_payload(0));
        buf.extend(nlmsg(libc::RTM_NEWLINK, 3, &p));
        assert_eq!(
            parse_link_reply(&buf, 3).unwrap(),
            Some(LinkInfo {
                mac: [2, 0, 0, 0, 0, 0xa],
                mtu: 1500,
                rx_queues: 1
            })
        );
        // A bare ifinfomsg has no address; a shorter one is no link.
        let bare = parse_link_reply(&nlmsg(libc::RTM_NEWLINK, 3, &p[..IFINFOMSG_LEN]), 3);
        assert_eq!(bare.unwrap_err().kind(), io::ErrorKind::InvalidInput);
        assert_eq!(
            parse_link_reply(&nlmsg(libc::RTM_NEWLINK, 3, &p[..4]), 3).unwrap(),
            None
        );

        let parse = |attrs: &[(u16, &[u8])]| {
            let mut p = vec![0u8; IFINFOMSG_LEN];
            for (ty, d) in attrs {
                push_attr(&mut p, *ty, d);
            }
            parse_link_reply(&nlmsg(libc::RTM_NEWLINK, 3, &p), 3)
        };
        let mac: &[u8] = &[2, 0, 0, 0, 0, 0xa];
        let mtu = 1500u32.to_ne_bytes();
        // A 4-byte link address (an IP tunnel) is not Ethernet.
        let e = parse(&[(IFLA_ADDRESS, &[1, 2, 3, 4]), (IFLA_MTU, &mtu)]).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidInput);
        let e = parse(&[(IFLA_ADDRESS, mac), (IFLA_MTU, &[1, 2])]).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
        let l = parse(&[
            (IFLA_ADDRESS, mac),
            (IFLA_MTU, &mtu),
            (IFLA_NUM_RX_QUEUES, &[4, 0]),
        ]);
        assert_eq!(l.unwrap().unwrap().rx_queues, 1);
        let l = parse(&[
            (IFLA_ADDRESS, mac),
            (IFLA_MTU, &mtu),
            (IFLA_NUM_RX_QUEUES, &0u32.to_ne_bytes()),
        ]);
        assert_eq!(l.unwrap().unwrap().rx_queues, 1);
    }

    #[test]
    fn short_link_notifications_are_skipped() {
        let mut buf = nlmsg(libc::RTM_DELLINK, 0, &[0u8; 4]);
        let mut link = vec![0u8; IFINFOMSG_LEN];
        link[4..8].copy_from_slice(&5u32.to_ne_bytes());
        buf.extend(nlmsg(libc::RTM_DELLINK, 0, &link));
        buf.extend(nlmsg(libc::RTM_NEWADDR, 0, &[]));
        buf.extend(nlmsg(libc::RTM_DELROUTE, 0, &[]));
        buf.extend(nlmsg(libc::RTM_GETLINK, 0, &link));
        let ev: Vec<_> = parse_events(&buf).collect();
        assert_eq!(
            ev,
            vec![
                NlEvent::Link { ifindex: 5 },
                NlEvent::Addr,
                NlEvent::Route { prefix: None }
            ]
        );
    }

    #[test]
    fn route_events_carry_their_prefix() {
        let rt = |family: i32, len: u8, dst: Option<&[u8]>| {
            let mut p = vec![0u8; RTMSG_LEN];
            p[0] = family as u8;
            p[1] = len;
            if let Some(d) = dst {
                push_attr(&mut p, RTA_DST, d);
            }
            parse_events(&nlmsg(libc::RTM_NEWROUTE, 0, &p))
                .next()
                .unwrap()
        };
        assert_eq!(
            rt(libc::AF_INET, 24, Some(&[198, 51, 100, 0])),
            NlEvent::Route {
                prefix: Some(("198.51.100.0".parse().unwrap(), 24))
            }
        );
        let v6: std::net::Ipv6Addr = "2001:db8::".parse().unwrap();
        assert_eq!(
            rt(libc::AF_INET6, 32, Some(&v6.octets())),
            NlEvent::Route {
                prefix: Some((IpAddr::V6(v6), 32))
            }
        );
        // Default routes cover their whole family.
        assert_eq!(
            rt(libc::AF_INET, 0, None),
            NlEvent::Route {
                prefix: Some(("0.0.0.0".parse().unwrap(), 0))
            }
        );
        assert_eq!(
            rt(libc::AF_INET6, 0, None),
            NlEvent::Route {
                prefix: Some(("::".parse().unwrap(), 0))
            }
        );
        // No destination but a length, a bad address, another family, a
        // short message: unknown.
        assert_eq!(rt(libc::AF_INET, 8, None), NlEvent::Route { prefix: None });
        assert_eq!(
            rt(libc::AF_INET, 8, Some(&[10, 0, 0])),
            NlEvent::Route { prefix: None }
        );
        assert_eq!(
            rt(libc::AF_BRIDGE, 0, None),
            NlEvent::Route { prefix: None }
        );
        assert_eq!(
            parse_events(&nlmsg(libc::RTM_DELROUTE, 0, &[2, 0])).next(),
            Some(NlEvent::Route { prefix: None })
        );
    }

    #[test]
    fn prefixes_match_by_their_leading_bits() {
        let ip = |s: &str| -> IpAddr { s.parse().unwrap() };
        let p = |s: &str, l| (ip(s), l);
        assert!(in_prefix(ip("198.51.100.7"), p("198.51.100.0", 24)));
        assert!(!in_prefix(ip("198.51.101.7"), p("198.51.100.0", 24)));
        assert!(in_prefix(ip("198.51.101.7"), p("198.51.100.0", 23)));
        assert!(in_prefix(ip("10.1.2.3"), p("0.0.0.0", 0)));
        assert!(in_prefix(ip("10.1.2.3"), p("10.1.2.3", 32)));
        assert!(!in_prefix(ip("10.1.2.4"), p("10.1.2.3", 32)));
        assert!(in_prefix(ip("10.1.2.2"), p("10.1.2.3", 31)));
        assert!(!in_prefix(ip("10.1.2.4"), p("10.1.2.3", 31)));
        assert!(
            !in_prefix(ip("10.1.2.4"), p("10.1.2.3", 40)),
            "clamped to 32"
        );
        assert!(in_prefix(ip("2001:db8::1"), p("2001:db8::", 32)));
        assert!(!in_prefix(ip("2001:db9::1"), p("2001:db8::", 32)));
        assert!(in_prefix(ip("2001:db9::1"), p("::", 0)));
        assert!(in_prefix(ip("2001:db8::1"), p("2001:db8::1", 128)));
        assert!(!in_prefix(ip("2001:db8::2"), p("2001:db8::1", 128)));
        assert!(in_prefix(ip("2001:db8::2"), p("2001:db8::3", 127)));
        // Families never match.
        assert!(!in_prefix(ip("10.0.0.1"), p("::", 0)));
        assert!(!in_prefix(ip("::1"), p("0.0.0.0", 0)));
    }

    /// A `recv` that plays back `script`, then would block.
    fn scripted(script: Vec<io::Result<Vec<u8>>>) -> impl FnMut(&mut [u8]) -> io::Result<usize> {
        let mut it = script.into_iter();
        move |buf| match it.next() {
            Some(Ok(d)) => {
                buf[..d.len()].copy_from_slice(&d);
                Ok(d.len())
            }
            Some(Err(e)) => Err(e),
            None => Err(os_err(libc::EAGAIN)),
        }
    }

    #[test]
    fn draining_retries_interrupts_and_reports_lost_notifications() {
        let mut link = vec![0u8; IFINFOMSG_LEN];
        link[4..8].copy_from_slice(&5u32.to_ne_bytes());
        let mut buf = vec![0u8; 256];
        let mut out = Vec::new();
        let lost = drain(
            &mut buf,
            &mut out,
            scripted(vec![
                Ok(nlmsg(libc::RTM_NEWLINK, 0, &link)),
                Err(os_err(libc::EINTR)),
                Ok(nlmsg(libc::RTM_NEWROUTE, 0, &[])),
            ]),
        );
        assert!(!lost.unwrap());
        assert_eq!(
            out,
            vec![
                NlEvent::Link { ifindex: 5 },
                NlEvent::Route { prefix: None }
            ]
        );

        out.clear();
        let lost = drain(
            &mut buf,
            &mut out,
            scripted(vec![
                Err(os_err(libc::ENOBUFS)),
                Ok(nlmsg(libc::RTM_NEWADDR, 0, &[])),
            ]),
        );
        assert!(lost.unwrap());
        assert_eq!(out, vec![NlEvent::Addr]);

        let e = drain(&mut buf, &mut out, scripted(vec![Err(os_err(libc::EBADF))]));
        assert_eq!(e.unwrap_err().raw_os_error(), Some(libc::EBADF));

        // A socket that never runs dry is read a bounded number of times.
        let mut reads = 0;
        let lost = drain(&mut buf, &mut out, |_| {
            reads += 1;
            if reads == 1 {
                Err(os_err(libc::ENOBUFS))
            } else {
                Ok(0)
            }
        });
        assert!(lost.unwrap());
        assert_eq!(reads, 1024);
    }

    /// An [`RtNetlink`] over one end of a datagram socket pair; the other end
    /// plays the kernel. Replies written to it are what the lookups read, and
    /// the requests they send arrive on it. Reads time out after 200 ms, as
    /// on the real socket.
    fn fake_kernel() -> (RtNetlink, std::os::fd::OwnedFd) {
        use std::os::fd::FromRawFd;
        let mut sv = [0; 2];
        // SAFETY: socketpair(2) writes two fds into a live array of two.
        cvt(unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
                0,
                sv.as_mut_ptr(),
            )
        })
        .unwrap();
        let tv = libc::timeval {
            tv_sec: 0,
            tv_usec: 200_000,
        };
        // SAFETY: `sv[0]` is the socket just made; `tv` is a live timeval.
        let rc = unsafe {
            libc::setsockopt(
                sv[0],
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                std::ptr::addr_of!(tv).cast::<libc::c_void>(),
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            )
        };
        assert_eq!(rc, 0);
        let nl = RtNetlink {
            fd: sv[0],
            seq: 0,
            buf: vec![0u8; 32 * 1024],
        };
        // SAFETY: `sv[1]` is a fresh fd owned by nothing else.
        (nl, unsafe { std::os::fd::OwnedFd::from_raw_fd(sv[1]) })
    }

    fn reply(kernel: &std::os::fd::OwnedFd, msg: &[u8]) {
        use std::os::fd::AsRawFd;
        // SAFETY: `msg` is a live slice of the length passed.
        let n = unsafe { libc::send(kernel.as_raw_fd(), msg.as_ptr().cast(), msg.len(), 0) };
        assert_eq!(n, msg.len() as isize);
    }

    /// The next request the lookups sent, if any.
    fn request(kernel: &std::os::fd::OwnedFd) -> Option<Vec<u8>> {
        use std::os::fd::AsRawFd;
        let mut b = vec![0u8; 4096];
        // SAFETY: `b` is a live, writable buffer of the length passed.
        let n = unsafe {
            libc::recv(
                kernel.as_raw_fd(),
                b.as_mut_ptr().cast(),
                b.len(),
                libc::MSG_DONTWAIT,
            )
        };
        let n = usize::try_from(n).ok()?;
        b.truncate(n);
        Some(b)
    }

    #[test]
    #[cfg_attr(miri, ignore = "makes syscalls")]
    fn lookups_send_one_request_and_skip_stale_replies() {
        let (mut nl, kernel) = fake_kernel();
        let ip: IpAddr = "10.51.1.1".parse().unwrap();
        let p = neigh_payload(
            libc::AF_INET as u8,
            3,
            libc::NUD_REACHABLE,
            &[10, 51, 1, 1],
            &[2, 0, 0, 0, 0, 7],
        );
        // A reply to an earlier request (sequence 0), then this one's (1).
        reply(&kernel, &nlmsg(libc::RTM_NEWNEIGH, 0, &p));
        reply(&kernel, &nlmsg(libc::RTM_NEWNEIGH, 1, &p));
        assert_eq!(
            nl.neigh_get(3, ip).unwrap(),
            Some(Neighbour {
                mac: [2, 0, 0, 0, 0, 7],
                state: libc::NUD_REACHABLE
            })
        );
        assert_eq!(request(&kernel).unwrap(), build_neigh_get_request(1, 3, ip));
        assert_eq!(request(&kernel), None);

        let dst: IpAddr = "192.0.2.9".parse().unwrap();
        let rp = route_payload(
            libc::AF_INET as u8,
            &[
                (RTA_OIF, 3u32.to_ne_bytes().to_vec()),
                (RTA_GATEWAY, vec![10, 51, 1, 1]),
            ],
        );
        reply(&kernel, &nlmsg(libc::RTM_NEWROUTE, 2, &rp));
        let r = nl.route_get(dst, None).unwrap();
        assert_eq!((r.oif, r.gateway), (3, Some(ip)));
        assert_eq!(request(&kernel).unwrap(), build_route_request(2, dst, None));

        let mut lp = vec![0u8; IFINFOMSG_LEN];
        push_attr(&mut lp, IFLA_ADDRESS, &[2, 0, 0, 0, 0, 1]);
        push_attr(&mut lp, IFLA_MTU, &1500u32.to_ne_bytes());
        reply(&kernel, &nlmsg(libc::RTM_NEWLINK, 3, &lp));
        assert_eq!(nl.link_get(3).unwrap().mtu, 1500);
        assert_eq!(request(&kernel).unwrap(), build_link_request(3, 3));

        // An address dump spans several reads, up to NLMSG_DONE.
        let addr = |a: [u8; 4]| {
            let mut v = vec![libc::AF_INET as u8, 24, 0, 0];
            v.extend_from_slice(&2u32.to_ne_bytes());
            push_attr(&mut v, IFA_LOCAL, &a);
            nlmsg(libc::RTM_NEWADDR, 4, &v)
        };
        reply(&kernel, &addr([10, 0, 0, 1]));
        reply(&kernel, &addr([10, 0, 0, 2]));
        reply(&kernel, &nlmsg(libc::NLMSG_DONE as u16, 4, &[0; 4]));
        assert_eq!(
            nl.addrs_get().unwrap(),
            vec![IpAddr::from([10, 0, 0, 1]), IpAddr::from([10, 0, 0, 2])]
        );
        assert_eq!(request(&kernel).unwrap(), build_addr_dump_request(4));

        // Only stale replies: the lookup gives up after eight reads.
        for _ in 0..8 {
            reply(&kernel, &nlmsg(libc::RTM_NEWROUTE, 1, &rp));
        }
        let e = nl.route_get(dst, None).unwrap_err();
        assert_eq!(e.to_string(), "no RTM_NEWROUTE reply");
        // And no reply at all is the read's timeout.
        assert!(nl.neigh_get(3, ip).is_err());
    }

    #[test]
    #[cfg_attr(miri, ignore = "makes syscalls")]
    fn sequence_numbers_count_up_and_wrap() {
        let (mut nl, _kernel) = fake_kernel();
        assert_eq!(nl.next_seq(), 1);
        assert_eq!(nl.next_seq(), 2);
        nl.seq = u32::MAX;
        assert_eq!(nl.next_seq(), 0);
    }

    #[test]
    #[cfg_attr(miri, ignore = "makes syscalls")]
    fn drain_events_reads_the_socket_until_it_is_empty() {
        let (mut nl, kernel) = fake_kernel();
        let mut link = vec![0u8; IFINFOMSG_LEN];
        link[4..8].copy_from_slice(&5u32.to_ne_bytes());
        reply(&kernel, &nlmsg(libc::RTM_NEWLINK, 0, &link));
        reply(&kernel, &nlmsg(libc::RTM_NEWROUTE, 0, &[]));
        let mut out = Vec::new();
        assert!(!nl.drain_events(&mut out).unwrap());
        assert_eq!(
            out,
            vec![
                NlEvent::Link { ifindex: 5 },
                NlEvent::Route { prefix: None }
            ]
        );
        // Not a socket: the read's error comes back.
        // SAFETY: plain eventfd(2); checked.
        let efd = cvt(unsafe { libc::eventfd(0, libc::EFD_CLOEXEC) }).unwrap();
        let mut not_sock = RtNetlink {
            fd: efd,
            seq: 0,
            buf: vec![0u8; 64],
        };
        assert_eq!(
            not_sock.drain_events(&mut out).unwrap_err().raw_os_error(),
            Some(libc::ENOTSOCK)
        );
    }

    fn inode(fd: RawFd) -> Option<u64> {
        // SAFETY: an all-zero `stat` is a valid value to be overwritten.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: `st` is a live, writable stat; a closed fd only fails.
        let rc = unsafe { libc::fstat(fd, &raw mut st) };
        (rc == 0).then_some(st.st_ino)
    }

    fn sockopt(fd: RawFd, opt: libc::c_int) -> libc::c_int {
        let mut v: libc::c_int = -1;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: `v` and `len` are live and sized as passed.
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                opt,
                std::ptr::addr_of_mut!(v).cast(),
                &raw mut len,
            )
        };
        assert_eq!(rc, 0, "getsockopt {opt}");
        v
    }

    #[test]
    #[cfg_attr(miri, ignore = "opens netlink sockets")]
    fn sockets_are_route_netlink_and_closed_on_drop() {
        for nl in [
            RtNetlink::open().unwrap(),
            RtNetlink::open_monitor().unwrap(),
        ] {
            assert_eq!(sockopt(nl.fd(), libc::SO_DOMAIN), libc::AF_NETLINK);
            assert_eq!(sockopt(nl.fd(), libc::SO_PROTOCOL), libc::NETLINK_ROUTE);
            let fd = nl.fd();
            let ino = inode(fd).unwrap();
            drop(nl);
            // Closed: the fd is gone, or already another file.
            assert_ne!(inode(fd), Some(ino));
        }
        let mon = RtNetlink::open_monitor().unwrap();
        // SAFETY: F_GETFL on a live fd.
        let fl = unsafe { libc::fcntl(mon.fd(), libc::F_GETFL) };
        assert_ne!(fl & libc::O_NONBLOCK, 0, "the monitor socket never blocks");
    }

    #[test]
    #[cfg_attr(miri, ignore = "makes syscalls")]
    fn interface_name_checks() {
        assert!(if_index("yip-no-such0").is_err());
        assert!(if_index("a\0b").is_err());
        for bad in ["", "a\0b", "0123456789abcdef"] {
            let e = rx_queues_in_use(bad).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::InvalidInput, "{bad:?}");
        }
        assert!(rx_queues_in_use("yip-no-such0").is_err());
        let ch = |rx_count, combined_count| EthtoolChannels {
            rx_count,
            combined_count,
            ..Default::default()
        };
        assert_eq!(channels_in_use(&ch(0, 0)), None);
        assert_eq!(channels_in_use(&ch(1, 0)), Some(1));
        assert_eq!(channels_in_use(&ch(0, 4)), Some(4));
        assert_eq!(channels_in_use(&ch(2, 3)), Some(5));
        assert_eq!(channels_in_use(&ch(u32::MAX, 3)), Some(u32::MAX));
    }

    #[test]
    fn c_field_stops_at_the_first_nul() {
        let mut b = [0u8; 32];
        b[..4].copy_from_slice(b"veth");
        assert_eq!(c_field(&b), "veth");
        assert_eq!(c_field(b"mlx5_core"), "mlx5_core");
        assert_eq!(c_field(&[0u8; 32]), "");
    }

    #[test]
    #[cfg_attr(miri, ignore = "makes syscalls")]
    fn driver_name_rejects_bad_names_and_missing_links() {
        for bad in ["", "a\0b", "0123456789abcdef"] {
            let e = driver_name(bad).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::InvalidInput, "{bad:?}");
        }
        assert!(driver_name("yip-no-such0").is_err());
        // `lo` has no ethtool driver info on some kernels; when it answers,
        // the name is not empty.
        if let Ok(d) = driver_name("lo") {
            assert!(!d.is_empty());
        }
    }

    #[test]
    fn parse_link_xdp_reply_accepts_exact_ifinfomsg_len_without_attrs() {
        let mut msg = Vec::new();
        let total_len = (16 + IFINFOMSG_LEN) as u32;
        msg.extend_from_slice(&total_len.to_ne_bytes());
        msg.extend_from_slice(&libc::RTM_NEWLINK.to_ne_bytes());
        msg.extend_from_slice(&0u16.to_ne_bytes());
        msg.extend_from_slice(&42u32.to_ne_bytes());
        msg.extend_from_slice(&0u32.to_ne_bytes());
        msg.extend_from_slice(&[0u8; IFINFOMSG_LEN]);
        assert_eq!(parse_link_xdp_reply(&msg, 42).unwrap(), Some(Vec::new()));
    }
}
