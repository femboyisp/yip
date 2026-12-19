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
const RTAX_MTU: u16 = 2;
const IFADDRMSG_LEN: usize = 8;
const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;
const NDA_DST: u16 = 1;
const NDA_LLADDR: u16 = 2;

/// Neighbour states with a usable link-layer address. `STALE` and friends
/// count: once transmit bypasses the kernel, nothing re-confirms the entry,
/// and the address in it is still the best one known.
pub const NUD_USABLE: u16 = libc::NUD_REACHABLE
    | libc::NUD_STALE
    | libc::NUD_DELAY
    | libc::NUD_PROBE
    | libc::NUD_PERMANENT
    | libc::NUD_NOARP;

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
        self.state & (libc::NUD_REACHABLE | libc::NUD_PERMANENT | libc::NUD_NOARP) != 0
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
        (libc::NLM_F_REQUEST | libc::NLM_F_DUMP) as u16,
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
    let mut off = 0usize;
    std::iter::from_fn(move || {
        let rest = buf.get(off..)?;
        if rest.len() < NLMSG_HDRLEN {
            return None;
        }
        let len = ne32(rest, 0) as usize;
        if len < NLMSG_HDRLEN || len > rest.len() {
            return None;
        }
        let msg = NlMsg {
            ty: ne16(rest, 4),
            seq: ne32(rest, 8),
            payload: &rest[NLMSG_HDRLEN..len],
        };
        off += align4(len);
        Some(msg)
    })
}

/// Route attributes (`rtattr`s) after a fixed header of `skip` bytes.
fn attrs(payload: &[u8], skip: usize) -> impl Iterator<Item = (u16, &[u8])> {
    let mut off = skip;
    std::iter::from_fn(move || {
        let rest = payload.get(off..)?;
        if rest.len() < RTA_HDRLEN {
            return None;
        }
        let len = usize::from(ne16(rest, 0));
        if len < RTA_HDRLEN || len > rest.len() {
            return None;
        }
        let item = (ne16(rest, 2), &rest[RTA_HDRLEN..len]);
        off += align4(len);
        Some(item)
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
    if payload.len() < IFADDRMSG_LEN {
        return None;
    }
    let family = payload[0];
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
    /// A route was added, changed or removed.
    Route,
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
        libc::RTM_NEWROUTE | libc::RTM_DELROUTE => Some(NlEvent::Route),
        libc::RTM_NEWNEIGH | libc::RTM_DELNEIGH => {
            let (ifindex, ip, _) = neigh_from(m.payload)?;
            Some(NlEvent::Neigh { ifindex, ip: ip? })
        }
        _ => None,
    })
}

/// A `NETLINK_ROUTE` socket for route and neighbour lookups.
pub struct RtNetlink {
    fd: RawFd,
    seq: u32,
    buf: Vec<u8>,
}

impl RtNetlink {
    /// Open the socket, with a 200 ms receive timeout so a lookup can never
    /// stall the data path for long.
    pub fn open() -> io::Result<Self> {
        // SAFETY: plain socket(2) call; the result is checked.
        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                libc::NETLINK_ROUTE,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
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
        let n = unsafe { libc::send(self.fd, req.as_ptr().cast(), req.len(), 0) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn recv(&mut self) -> io::Result<usize> {
        // SAFETY: `buf` is a live, writable buffer of `buf.len()` bytes; the
        // kernel writes at most that many.
        let n = unsafe { libc::recv(self.fd, self.buf.as_mut_ptr().cast(), self.buf.len(), 0) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(n as usize)
    }

    fn next_seq(&mut self) -> u32 {
        self.seq = self.seq.wrapping_add(1);
        self.seq
    }

    /// The route the kernel would use for `dst` (from `src`, when given).
    pub fn route_get(&mut self, dst: IpAddr, src: Option<IpAddr>) -> io::Result<Route> {
        let seq = self.next_seq();
        self.send(&build_route_request(seq, dst, src))?;
        // Replies to an earlier, timed-out request carry another sequence
        // number and are skipped.
        for _ in 0..8 {
            let n = self.recv()?;
            if let Some(r) = parse_route_reply(&self.buf[..n], seq)? {
                return Ok(r);
            }
        }
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "no RTM_NEWROUTE reply",
        ))
    }

    /// The neighbour entry for `ip` on `ifindex`, if there is one.
    pub fn neigh_get(&mut self, ifindex: u32, ip: IpAddr) -> io::Result<Option<Neighbour>> {
        let seq = self.next_seq();
        self.send(&build_neigh_get_request(seq, ifindex, ip))?;
        for _ in 0..8 {
            let n = self.recv()?;
            if let Some(found) = parse_neigh_reply(&self.buf[..n], seq, ifindex, ip)? {
                return Ok(found);
            }
        }
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "no RTM_NEWNEIGH reply",
        ))
    }

    /// Every address on the host (in this network namespace).
    pub fn addrs_get(&mut self) -> io::Result<Vec<IpAddr>> {
        let seq = self.next_seq();
        self.send(&build_addr_dump_request(seq))?;
        let mut out = Vec::new();
        for _ in 0..4096 {
            let n = self.recv()?;
            if parse_addr_dump(&self.buf[..n], seq, &mut out)? {
                return Ok(out);
            }
        }
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "address dump did not finish",
        ))
    }

    /// A non-blocking socket subscribed to link, address, route and
    /// neighbour change notifications (IPv4 and IPv6).
    pub fn open_monitor() -> io::Result<Self> {
        // SAFETY: plain socket(2) call; the result is checked.
        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                libc::NETLINK_ROUTE,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let this = Self {
            fd,
            seq: 0,
            buf: vec![0u8; 64 * 1024],
        };
        let rcvbuf: libc::c_int = 1 << 20;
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
        sa.nl_groups = (libc::RTMGRP_LINK
            | libc::RTMGRP_NEIGH
            | libc::RTMGRP_IPV4_IFADDR
            | libc::RTMGRP_IPV4_ROUTE
            | libc::RTMGRP_IPV6_IFADDR
            | libc::RTMGRP_IPV6_ROUTE) as u32;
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
        let mut lost = false;
        // Bounded: a flood of notifications cannot hold the thread forever.
        for _ in 0..1024 {
            // SAFETY: `buf` is a live, writable buffer of `buf.len()` bytes.
            let n = unsafe {
                libc::recv(
                    self.fd,
                    self.buf.as_mut_ptr().cast(),
                    self.buf.len(),
                    libc::MSG_DONTWAIT,
                )
            };
            if n < 0 {
                let e = io::Error::last_os_error();
                match e.raw_os_error() {
                    Some(libc::EAGAIN) => return Ok(lost),
                    Some(libc::EINTR) => continue,
                    Some(libc::ENOBUFS) => {
                        lost = true;
                        continue;
                    }
                    _ => return Err(e),
                }
            }
            out.extend(parse_events(&self.buf[..n as usize]));
        }
        Ok(lost)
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

impl RtNetlink {
    /// MAC, MTU and RX queue count of `ifindex`. Read over netlink rather than
    /// sysfs, which shows the namespace sysfs was mounted in, not the caller's.
    pub fn link_get(&mut self, ifindex: u32) -> io::Result<LinkInfo> {
        let seq = self.next_seq();
        self.send(&build_link_request(seq, ifindex))?;
        for _ in 0..8 {
            let n = self.recv()?;
            if let Some(l) = parse_link_reply(&self.buf[..n], seq)? {
                return Ok(l);
            }
        }
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "no RTM_NEWLINK reply",
        ))
    }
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
    // SAFETY: plain socket(2); checked below.
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is the socket just opened; `ifr` names the interface and
    // points `ifru_data` at `ch`, a live `ethtool_channels` the kernel fills
    // in. Both outlive the call.
    let rc = unsafe { libc::ioctl(fd, libc::SIOCETHTOOL, &raw mut ifr) };
    let err = io::Error::last_os_error();
    // SAFETY: `fd` was opened above and is closed once.
    unsafe {
        libc::close(fd);
    }
    if rc < 0 {
        return match err.raw_os_error() {
            Some(libc::EOPNOTSUPP) => Ok(None),
            _ => Err(io::Error::new(
                err.kind(),
                format!("ETHTOOL_GCHANNELS on {ifname}: {err}"),
            )),
        };
    }
    let n = ch.rx_count.saturating_add(ch.combined_count);
    Ok((n > 0).then_some(n))
}

/// [`RtNetlink::link_get`] for `ifname`, on a one-off socket.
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
        assert_eq!(a, vec![(RTA_DST, &[198u8, 51, 100, 2][..])]);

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
                (RTA_SRC, &[10u8, 0, 0, 5][..])
            ]
        );
        // A source of the other family is left out, not sent mismatched.
        let mixed = build_route_request(
            7,
            "2001:db8::2".parse().unwrap(),
            Some("10.0.0.5".parse().unwrap()),
        );
        assert_eq!(mixed[18], 0);
        assert_eq!(attrs(&mixed[16..], RTMSG_LEN).count(), 1);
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
                NlEvent::Route,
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
}
