//! The AF_XDP data path's netlink thread (#531).
//!
//! Shards never talk to netlink: a lookup can take milliseconds, and a
//! neighbour or route change has to reach every shard anyway. One thread per
//! data path does it instead:
//! - resolves the next hop (route, gateway, source, path MTU, neighbour MAC)
//!   of each destination a shard asks about, and sends the answer to every
//!   shard over a channel; until it arrives, the shard sends to that
//!   destination on its kernel UDP socket;
//! - listens for link, address, route and neighbour notifications and
//!   re-resolves what they touch at once: a neighbour change re-resolves the
//!   destinations behind that neighbour, a route change all of them, a link
//!   change also re-reads the interface's MAC and MTU;
//! - re-resolves every destination once a second anyway, because a path MTU
//!   the kernel learns from an ICMP "fragmentation needed" sends no
//!   notification;
//! - keeps the redirect program's maps current: the interface MAC, and the
//!   local addresses a wildcard listener takes (the one listen address
//!   otherwise).
//!
//! A shard reads what this thread publishes without waiting on it: hop
//! answers through a non-blocking channel, the link and address snapshots
//! behind a generation counter it checks once per batch.

use std::collections::{HashMap, HashSet};

/// The local addresses a listener takes. Looked up for every received
/// datagram, so with a cheap hasher (FxHash) instead of SipHash.
pub(crate) type AddrSet = rustc_hash::FxHashSet<IpAddr>;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::RawFd;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use super::frame;
use super::nexthop::{cvt, in_prefix, union, Lookup, NlEvent, RtNetlink};
use crate::bpf::AutoCloseFd;

/// How often every known destination is looked up again (path MTU changes
/// send no notification).
const REFRESH: Duration = Duration::from_secs(1);
/// The soonest a route change re-resolves every destination after the last
/// full pass (a router taking a stream of route updates would otherwise
/// re-resolve everything for each one).
const ROUTE_DEBOUNCE: Duration = Duration::from_millis(100);
/// How often a datagram to a next hop the kernel holds only as remembered
/// (`STALE`, ...) goes on the kernel socket, so the kernel re-confirms it.
const NUDGE: Duration = Duration::from_secs(5);
/// Destinations tracked at once; past this the table starts over.
pub(crate) const MAX_HOPS: usize = 4096;
/// Local addresses a wildcard listener's maps hold, per family.
const MAX_LOCAL_ADDRS: u32 = 1024;

/// How to reach one destination through AF_XDP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Hop {
    pub mac: [u8; 6],
    pub src: IpAddr,
    pub via: Option<IpAddr>,
    /// The kernel holds the neighbour entry as confirmed.
    pub confirmed: bool,
    /// The route's MTU (configured, or a learned path MTU), if any.
    pub mtu: Option<u32>,
}

/// What the thread tells the shards.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum HopMsg {
    /// The current answer for `dst`. `nudge`: send the next datagram to it
    /// on the kernel socket.
    Set {
        dst: IpAddr,
        hop: Result<Hop, String>,
        nudge: bool,
    },
    /// Forget every destination (the table started over).
    Flush,
}

/// The interface as last read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LinkSnap {
    pub mac: [u8; 6],
    pub mtu: usize,
}

/// State the thread publishes and the shards read.
pub(crate) struct Shared {
    link: Mutex<LinkSnap>,
    link_gen: AtomicU64,
    local: Mutex<Arc<AddrSet>>,
    local_gen: AtomicU64,
    requests: Mutex<Vec<IpAddr>>,
    wake: AutoCloseFd,
    stop: AtomicBool,
}

impl Shared {
    /// The initial state, with a fresh wake-up eventfd.
    fn new(link: LinkSnap, local: Arc<AddrSet>) -> io::Result<Self> {
        // SAFETY: plain eventfd(2); the result is checked.
        let wake = cvt(unsafe {
            libc::eventfd(
                0,
                union(&[libc::EFD_CLOEXEC as u32, libc::EFD_NONBLOCK as u32]) as i32,
            )
        })?;
        Ok(Self {
            link: Mutex::new(link),
            link_gen: AtomicU64::new(0),
            local: Mutex::new(local),
            local_gen: AtomicU64::new(0),
            requests: Mutex::new(Vec::new()),
            wake: AutoCloseFd(wake),
            stop: AtomicBool::new(false),
        })
    }

    /// Ask for `dst`'s next hop. Never blocks for longer than it takes the
    /// thread to swap out the request list.
    pub fn request(&self, dst: IpAddr) {
        if let Ok(mut r) = self.requests.lock() {
            r.push(dst);
        }
        self.wake();
    }

    fn wake(&self) {
        let one: u64 = 1;
        // SAFETY: `wake.0` is the eventfd this struct owns; writing a live
        // 8-byte value is the eventfd protocol. A full counter (EAGAIN) still
        // leaves the thread woken.
        unsafe {
            libc::write(self.wake.0, std::ptr::addr_of!(one).cast(), 8);
        }
    }

    /// The interface snapshot when its generation moved past `*seen`.
    pub fn link_if_changed(&self, seen: &mut u64) -> Option<LinkSnap> {
        let g = self.link_gen.load(Ordering::Acquire);
        if g == *seen {
            return None;
        }
        *seen = g;
        self.link.lock().ok().map(|l| *l)
    }

    /// The local-address snapshot when its generation moved past `*seen`.
    pub fn local_if_changed(&self, seen: &mut u64) -> Option<Arc<AddrSet>> {
        let g = self.local_gen.load(Ordering::Acquire);
        if g == *seen {
            return None;
        }
        *seen = g;
        self.local.lock().ok().map(|l| Arc::clone(&l))
    }

    fn set_link(&self, l: LinkSnap) {
        if let Ok(mut cur) = self.link.lock() {
            *cur = l;
        }
        self.link_gen.fetch_add(1, Ordering::Release);
    }

    fn set_local(&self, set: AddrSet) {
        if let Ok(mut cur) = self.local.lock() {
            *cur = Arc::new(set);
        }
        self.local_gen.fetch_add(1, Ordering::Release);
    }
}

/// Which destination addresses the listener takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Listen {
    /// Bound to one address (IPv4-mapped addresses unmapped).
    One(IpAddr),
    /// Bound to the wildcard: every local address of the families it takes.
    Any { v4: bool, v6: bool },
}

impl Listen {
    /// From the bound address; `v6only` is the socket's `IPV6_V6ONLY`.
    pub fn new(listen: SocketAddr, v6only: bool) -> Self {
        let ip = frame::unmap_v4(listen).ip();
        if !ip.is_unspecified() {
            return Self::One(ip);
        }
        match ip {
            IpAddr::V4(_) => Self::Any {
                v4: true,
                v6: false,
            },
            IpAddr::V6(_) => Self::Any {
                v4: !v6only,
                v6: true,
            },
        }
    }

    fn takes(&self, ip: &IpAddr) -> bool {
        match *self {
            Self::One(a) => a == *ip,
            Self::Any { v4, v6 } => {
                if ip.is_ipv4() {
                    v4
                } else {
                    v6
                }
            }
        }
    }

    fn takes_v4(&self) -> bool {
        match *self {
            Self::One(a) => a.is_ipv4(),
            Self::Any { v4, .. } => v4,
        }
    }

    fn takes_v6(&self) -> bool {
        match *self {
            Self::One(a) => a.is_ipv6(),
            Self::Any { v6, .. } => v6,
        }
    }
}

/// `bpf_map_update(fd, key, value)`.
type MapUpdate = fn(RawFd, &[u8], &[u8]) -> io::Result<()>;
/// `bpf_map_delete(fd, key)`.
type MapDelete = fn(RawFd, &[u8]) -> io::Result<()>;

/// The redirect program's MAC and local-address maps.
pub(crate) struct FilterMaps {
    pub mac: AutoCloseFd,
    pub v4: Option<AutoCloseFd>,
    pub v6: Option<AutoCloseFd>,
    /// The map syscalls: [`crate::bpf::bpf_map_update`] and
    /// [`crate::bpf::bpf_map_delete`], or a test's recorder.
    update: MapUpdate,
    delete: MapDelete,
}

impl FilterMaps {
    fn create(listen: Listen) -> io::Result<Self> {
        use crate::bpf::{bpf_map_create, BPF_MAP_TYPE_ARRAY, BPF_MAP_TYPE_HASH};
        let ctx = |what: &str, e: io::Error| io::Error::new(e.kind(), format!("{what}: {e}"));
        let mac = AutoCloseFd(
            bpf_map_create(BPF_MAP_TYPE_ARRAY, 4, 8, 1).map_err(|e| ctx("create MAC map", e))?,
        );
        let v4 = listen
            .takes_v4()
            .then(|| bpf_map_create(BPF_MAP_TYPE_HASH, 4, 4, MAX_LOCAL_ADDRS))
            .transpose()
            .map_err(|e| ctx("create IPv4 address map", e))?
            .map(AutoCloseFd);
        let v6 = listen
            .takes_v6()
            .then(|| bpf_map_create(BPF_MAP_TYPE_HASH, 16, 4, MAX_LOCAL_ADDRS))
            .transpose()
            .map_err(|e| ctx("create IPv6 address map", e))?
            .map(AutoCloseFd);
        Ok(Self {
            mac,
            v4,
            v6,
            update: crate::bpf::bpf_map_update,
            delete: crate::bpf::bpf_map_delete,
        })
    }

    /// Fds for [`crate::bpf::XdpFilterSpec`].
    pub fn fds(&self) -> (RawFd, Option<RawFd>, Option<RawFd>) {
        (
            self.mac.0,
            self.v4.as_ref().map(|f| f.0),
            self.v6.as_ref().map(|f| f.0),
        )
    }

    fn set_mac(&self, mac: [u8; 6]) -> io::Result<()> {
        let mut v = [0u8; 8];
        v[..6].copy_from_slice(&mac);
        (self.update)(self.mac.0, &0u32.to_ne_bytes(), &v)
    }

    fn addr_op(&self, ip: &IpAddr, add: bool) -> io::Result<()> {
        let (fd, key) = match ip {
            IpAddr::V4(a) => (self.v4.as_ref(), a.octets().to_vec()),
            IpAddr::V6(a) => (self.v6.as_ref(), a.octets().to_vec()),
        };
        let Some(fd) = fd else { return Ok(()) };
        if add {
            (self.update)(fd.0, &key, &1u32.to_ne_bytes())
        } else {
            (self.delete)(fd.0, &key)
        }
    }
}

/// The local addresses `listen` takes, out of the host's `all`.
pub(crate) fn local_set(listen: Listen, all: &[IpAddr]) -> AddrSet {
    match listen {
        Listen::One(a) => std::iter::once(a).collect(),
        // Loopback addresses never arrive on the interface, and a source
        // in this set reads as one of this host's own addresses: leave them
        // out.
        Listen::Any { .. } => all
            .iter()
            .copied()
            .filter(|ip| !ip.is_loopback() && listen.takes(ip))
            .collect(),
    }
}

struct Entry {
    hop: Result<Hop, String>,
    /// The neighbour the hop goes through, when the route lookup got that far.
    nh: Option<IpAddr>,
    nudged: Instant,
}

/// Whether two answers differ in anything a shard acts on.
fn differs(a: &Result<Hop, String>, b: &Result<Hop, String>) -> bool {
    match (a, b) {
        (Ok(x), Ok(y)) => x.mac != y.mac || x.src != y.src || x.via != y.via || x.mtu != y.mtu,
        (Err(_), Err(_)) => false,
        _ => true,
    }
}

/// Which re-reads one batch of notifications calls for.
#[derive(Debug, PartialEq, Eq)]
struct Touched {
    /// The interface itself (MAC, MTU).
    link: bool,
    /// The local addresses.
    addrs: bool,
    /// Routes: every destination, after [`ROUTE_DEBOUNCE`] (a lost
    /// notification, a link change, a route without a readable prefix).
    routes: bool,
    /// Routes whose prefix is known: the destinations inside them.
    route_prefixes: Vec<(IpAddr, u8)>,
    /// Neighbours on the interface: the destinations behind them.
    neighs: HashSet<IpAddr>,
}

/// What the notifications `evs` touch on interface `ifindex`. `lost`
/// (notifications were dropped) touches everything but the neighbours, which
/// the full pass covers.
fn touched(evs: &[NlEvent], lost: bool, ifindex: u32) -> Touched {
    let mut t = Touched {
        link: lost,
        addrs: lost,
        routes: lost,
        route_prefixes: Vec::new(),
        neighs: HashSet::new(),
    };
    for e in evs {
        match *e {
            // A link change can move routes too.
            NlEvent::Link { ifindex: i } if i == ifindex => {
                t.link = true;
                t.routes = true;
            }
            NlEvent::Link { .. } => {}
            NlEvent::Addr => t.addrs = true,
            NlEvent::Route { prefix: Some(p) } => t.route_prefixes.push(p),
            NlEvent::Route { prefix: None } => t.routes = true,
            NlEvent::Neigh { ifindex: i, ip } if i == ifindex => {
                t.neighs.insert(ip);
            }
            NlEvent::Neigh { .. } => {}
        }
    }
    t
}

struct Worker<N = RtNetlink> {
    shared: Arc<Shared>,
    nl: N,
    events: RtNetlink,
    maps: FilterMaps,
    ifindex: u32,
    listen: Listen,
    local: AddrSet,
    link: LinkSnap,
    table: HashMap<IpAddr, Entry>,
    shards: Vec<Sender<HopMsg>>,
    /// When the last full pass ran.
    last_full: Instant,
    /// When the next full pass is due.
    next_refresh: Instant,
}

impl<N: Lookup> Worker<N> {
    fn broadcast(&self, msg: &HopMsg) {
        for s in &self.shards {
            let _ = s.send(msg.clone());
        }
    }

    fn resolve(&mut self, dst: IpAddr) -> (Result<Hop, String>, Option<IpAddr>) {
        let bound = match self.listen {
            Listen::One(a) => Some(a),
            Listen::Any { .. } => None,
        };
        let route = match self.nl.route_get(dst, bound) {
            Ok(r) => r,
            Err(e) => return (Err(format!("route lookup: {e}")), None),
        };
        if route.oif != self.ifindex {
            return (
                Err(format!(
                    "the route leaves by interface index {}, not the AF_XDP interface (index {})",
                    route.oif, self.ifindex
                )),
                None,
            );
        }
        // A daemon bound to one address sends from it, as its kernel socket
        // would; one bound to the wildcard uses the route's preferred source.
        let src = match bound.or(route.prefsrc) {
            Some(s) if s.is_ipv4() == dst.is_ipv4() => s,
            Some(_) => {
                return (
                    Err("no source address of the destination's family".into()),
                    None,
                )
            }
            None => return (Err("the route names no source address".into()), None),
        };
        let nh = route.next_hop(dst);
        let hop = match self.nl.neigh_get(self.ifindex, nh) {
            Ok(Some(n)) if n.usable() => Ok(Hop {
                mac: n.mac,
                src,
                via: route.gateway,
                confirmed: n.confirmed(),
                mtu: route.mtu,
            }),
            Ok(_) => Err(format!("no neighbour entry for next hop {nh} yet")),
            Err(e) => Err(format!("neighbour lookup for {nh}: {e}")),
        };
        (hop, Some(nh))
    }

    /// Look `dst` up again and tell the shards if the answer changed (always,
    /// with `force`), or if a datagram should go the kernel's way to refresh
    /// an unconfirmed neighbour.
    fn refresh(&mut self, dst: IpAddr, force: bool, now: Instant) {
        if !self.table.contains_key(&dst) && self.table.len() >= MAX_HOPS {
            self.table.clear();
            self.broadcast(&HopMsg::Flush);
        }
        let (hop, nh) = self.resolve(dst);
        let prev = self.table.get(&dst);
        let changed = prev.is_none_or(|p| differs(&p.hop, &hop));
        let unconfirmed = matches!(&hop, Ok(h) if !h.confirmed);
        let nudge =
            unconfirmed && prev.is_none_or(|p| changed || now.duration_since(p.nudged) >= NUDGE);
        let nudged = match prev {
            Some(p) if !nudge => p.nudged,
            _ => now,
        };
        if changed || nudge || force {
            self.broadcast(&HopMsg::Set {
                dst,
                hop: hop.clone(),
                nudge,
            });
        }
        self.table.insert(dst, Entry { hop, nh, nudged });
    }

    fn refresh_link(&mut self) {
        let Ok(l) = self.nl.link_get(self.ifindex) else {
            return;
        };
        let snap = LinkSnap {
            mac: l.mac,
            mtu: l.mtu,
        };
        if snap != self.link {
            if snap.mac != self.link.mac {
                let _ = self.maps.set_mac(snap.mac);
            }
            self.link = snap;
            self.shared.set_link(snap);
        }
    }

    fn refresh_addrs(&mut self) {
        if matches!(self.listen, Listen::One(_)) {
            return;
        }
        let Ok(all) = self.nl.addrs_get() else {
            return;
        };
        let new = local_set(self.listen, &all);
        if new == self.local {
            return;
        }
        for ip in new.difference(&self.local) {
            let _ = self.maps.addr_op(ip, true);
        }
        for ip in self.local.difference(&new) {
            let _ = self.maps.addr_op(ip, false);
        }
        self.local = new.clone();
        self.shared.set_local(new);
    }

    /// A full pass ran at `now`: the next is due [`REFRESH`] later.
    fn full_pass_done(&mut self, now: Instant) {
        self.last_full = now;
        self.next_refresh = now + REFRESH;
    }

    /// How long `poll` may wait at `now`: until the next full pass.
    fn poll_ms(&self, now: Instant) -> libc::c_int {
        let wait = self.next_refresh.saturating_duration_since(now);
        libc::c_int::try_from(wait.as_millis()).unwrap_or(1000)
    }

    /// Act on one wake-up at `now`: the shards' `requests`, and the
    /// notifications `evs` (`lost`: some were dropped).
    fn step(&mut self, now: Instant, requests: Vec<IpAddr>, evs: &[NlEvent], lost: bool) {
        let t = touched(evs, lost, self.ifindex);
        if t.link {
            self.refresh_link();
        }
        if t.routes {
            self.next_refresh = self.next_refresh.min(self.last_full + ROUTE_DEBOUNCE);
        }
        if t.addrs {
            self.refresh_addrs();
        }
        for dst in requests {
            // A destination already known gets its current answer again
            // (another shard may be the one asking).
            self.refresh(dst, true, now);
        }
        if now >= self.next_refresh {
            let all: Vec<IpAddr> = self.table.keys().copied().collect();
            if !self.refresh_all(all, now) {
                return;
            }
            self.full_pass_done(now);
        } else {
            // A neighbour change re-resolves what goes through it; a route
            // change with a known prefix, what lies inside it.
            let hit: Vec<IpAddr> = self
                .table
                .iter()
                .filter(|(d, e)| {
                    e.nh.is_some_and(|nh| t.neighs.contains(&nh))
                        || t.route_prefixes.iter().any(|&p| in_prefix(**d, p))
                })
                .map(|(d, _)| *d)
                .collect();
            self.refresh_all(hit, now);
        }
    }

    /// Re-resolve `dsts`, stopping early when the thread is asked to stop.
    /// Returns whether it got through them all.
    fn refresh_all(&mut self, dsts: Vec<IpAddr>, now: Instant) -> bool {
        for dst in dsts {
            if self.shared.stop.load(Ordering::Acquire) {
                return false;
            }
            self.refresh(dst, false, now);
        }
        true
    }

    fn run(mut self) {
        self.full_pass_done(Instant::now());
        let mut evs = Vec::new();
        loop {
            let mut fds = [
                libc::pollfd {
                    fd: self.events.fd(),
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: self.shared.wake.0,
                    events: libc::POLLIN,
                    revents: 0,
                },
            ];
            let ms = self.poll_ms(Instant::now());
            // SAFETY: `fds` is a live array of two pollfds, as passed.
            unsafe {
                libc::poll(fds.as_mut_ptr(), 2, ms);
            }
            if self.shared.stop.load(Ordering::Acquire) {
                return;
            }
            let mut drained = 0u64;
            // SAFETY: reading the 8-byte counter of our own non-blocking
            // eventfd into a live u64.
            unsafe {
                libc::read(
                    self.shared.wake.0,
                    std::ptr::addr_of_mut!(drained).cast(),
                    8,
                );
            }
            let now = Instant::now();
            let requests = self
                .shared
                .requests
                .lock()
                .map(|mut r| std::mem::take(&mut *r))
                .unwrap_or_default();
            evs.clear();
            let lost = self.events.drain_events(&mut evs).unwrap_or(true);
            self.step(now, requests, &evs, lost);
        }
    }
}

/// The running thread; dropping this stops and joins it.
pub(crate) struct NetMonitor {
    shared: Arc<Shared>,
    thread: Option<JoinHandle<()>>,
}

impl Drop for NetMonitor {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::Release);
        self.shared.wake();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// The next-hop channels for shards that do (`true`) or do not have an RX
/// queue: a sender for each shard with one, and a receiver for every shard.
/// A shard without a queue never reads its receiver (it sends on the kernel
/// socket only), so it gets one whose sender is dropped at once: broadcasts
/// skip it and its channel stays empty.
fn shard_channels(with_queue: &[bool]) -> (Vec<Sender<HopMsg>>, Vec<Receiver<HopMsg>>) {
    let mut senders = Vec::with_capacity(with_queue.len());
    let mut receivers = Vec::with_capacity(with_queue.len());
    for &q in with_queue {
        let (tx, rx) = mpsc::channel();
        if q {
            senders.push(tx);
        }
        receivers.push(rx);
    }
    (senders, receivers)
}

/// What [`NetMonitor::start`] hands back.
pub(crate) struct Started {
    pub monitor: NetMonitor,
    pub shared: Arc<Shared>,
    /// One receiver per shard; a shard without an RX queue gets one whose
    /// sender is gone, so nothing piles up for it.
    pub receivers: Vec<Receiver<HopMsg>>,
    /// Map fds for the redirect program (owned by the thread).
    pub map_fds: (RawFd, Option<RawFd>, Option<RawFd>),
    pub link: LinkSnap,
    pub local: Arc<AddrSet>,
}

impl NetMonitor {
    /// Subscribe to changes, read the interface and the local addresses, fill
    /// the redirect program's maps, then start the thread. Everything the
    /// program and the shards need is in place when this returns.
    /// `with_queue[s]`: whether shard `s` has an RX queue (and so a path
    /// that reads the next-hop answers).
    pub fn start(ifindex: u32, listen: Listen, with_queue: &[bool]) -> io::Result<Started> {
        let ctx = |what: &str, e: io::Error| io::Error::new(e.kind(), format!("{what}: {e}"));
        // Subscribe first, so nothing changes unseen between the reads below
        // and the thread's first look at the socket.
        let events = RtNetlink::open_monitor().map_err(|e| ctx("netlink monitor socket", e))?;
        let mut nl = RtNetlink::open().map_err(|e| ctx("netlink socket", e))?;
        let l = nl.link_get(ifindex).map_err(|e| ctx("read interface", e))?;
        let link = LinkSnap {
            mac: l.mac,
            mtu: l.mtu,
        };
        let all = match listen {
            Listen::One(_) => Vec::new(),
            Listen::Any { .. } => nl.addrs_get().map_err(|e| ctx("read local addresses", e))?,
        };
        let local = local_set(listen, &all);
        let maps = FilterMaps::create(listen)?;
        maps.set_mac(link.mac).map_err(|e| ctx("fill MAC map", e))?;
        for ip in &local {
            maps.addr_op(ip, true)
                .map_err(|e| ctx(&format!("add {ip} to the address map"), e))?;
        }
        let local_arc = Arc::new(local.clone());
        let shared =
            Arc::new(Shared::new(link, Arc::clone(&local_arc)).map_err(|e| ctx("eventfd", e))?);
        let (senders, receivers) = shard_channels(with_queue);
        let map_fds = maps.fds();
        let worker = Worker {
            shared: Arc::clone(&shared),
            nl,
            events,
            maps,
            ifindex,
            listen,
            local,
            link,
            table: HashMap::new(),
            shards: senders,
            // Set when the thread starts.
            last_full: Instant::now(),
            next_refresh: Instant::now(),
        };
        let thread = std::thread::Builder::new()
            .name("yipd-xdp-netlink".into())
            .spawn(move || worker.run())?;
        Ok(Started {
            monitor: NetMonitor {
                shared: Arc::clone(&shared),
                thread: Some(thread),
            },
            shared,
            receivers,
            map_fds,
            link,
            local: local_arc,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sa(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn listen_families() {
        assert_eq!(
            Listen::new(sa("0.0.0.0:1"), false),
            Listen::Any {
                v4: true,
                v6: false
            }
        );
        assert_eq!(
            Listen::new(sa("[::]:1"), false),
            Listen::Any { v4: true, v6: true }
        );
        assert_eq!(
            Listen::new(sa("[::]:1"), true),
            Listen::Any {
                v4: false,
                v6: true
            }
        );
        assert_eq!(
            Listen::new(sa("[::ffff:10.0.0.1]:1"), false),
            Listen::One("10.0.0.1".parse().unwrap())
        );
        let one = Listen::new(sa("10.0.0.1:1"), false);
        assert!(one.takes_v4() && !one.takes_v6());
    }

    #[test]
    fn shards_without_a_queue_get_no_next_hop_messages() {
        let (senders, receivers) = shard_channels(&[true, false, true]);
        assert_eq!((senders.len(), receivers.len()), (2, 3));
        for s in &senders {
            s.send(HopMsg::Flush).unwrap();
        }
        assert!(matches!(receivers[0].try_recv(), Ok(HopMsg::Flush)));
        assert!(matches!(
            receivers[1].try_recv(),
            Err(mpsc::TryRecvError::Disconnected)
        ));
        assert!(matches!(receivers[2].try_recv(), Ok(HopMsg::Flush)));
        let (senders, receivers) = shard_channels(&[false]);
        assert!(senders.is_empty());
        assert_eq!(receivers.len(), 1);
    }

    #[test]
    #[cfg_attr(miri, ignore = "makes syscalls")]
    fn a_stopped_thread_leaves_a_pass_unfinished() {
        let (mut w, _rx) = worker(any4());
        let (a, b) = (ip("192.0.2.1"), ip("192.0.2.2"));
        assert!(w.refresh_all(vec![a, b], Instant::now()));
        assert_eq!(w.nl.routed.drain(..).count(), 2);
        w.shared.stop.store(true, Ordering::Release);
        assert!(!w.refresh_all(vec![a, b], Instant::now()));
        assert_eq!(w.nl.routed.len(), 0);
    }

    #[test]
    fn local_set_keeps_only_what_the_listener_takes() {
        let all: Vec<IpAddr> = ["10.0.0.1", "10.0.0.2", "2001:db8::1", "127.0.0.1", "::1"]
            .iter()
            .map(|s| s.parse().unwrap())
            .collect();
        let v4 = local_set(Listen::new(sa("0.0.0.0:1"), false), &all);
        assert_eq!(v4.len(), 2);
        assert!(!v4.contains(&all[2]), "a v4-only listener takes no IPv6");
        let dual = local_set(Listen::new(sa("[::]:1"), false), &all);
        assert_eq!(dual.len(), 3);
        assert!(
            !dual.contains(&all[3]) && !dual.contains(&all[4]),
            "no loopback"
        );
        let one = local_set(Listen::new(sa("10.0.0.2:1"), false), &all);
        assert_eq!(one, std::iter::once(all[1]).collect());
    }

    #[test]
    fn answers_differ_only_in_what_shards_use() {
        let h = Hop {
            mac: [2, 0, 0, 0, 0, 1],
            src: "10.0.0.1".parse().unwrap(),
            via: None,
            confirmed: true,
            mtu: None,
        };
        let stale = Hop {
            confirmed: false,
            ..h
        };
        assert!(
            !differs(&Ok(h), &Ok(stale)),
            "confirmation alone is no change"
        );
        assert!(differs(
            &Ok(h),
            &Ok(Hop {
                mtu: Some(1300),
                ..h
            })
        ));
        assert!(differs(&Ok(h), &Err("x".into())));
        assert!(!differs(&Err("a".into()), &Err("b".into())));
    }

    use super::super::nexthop::{LinkInfo, Neighbour, Route};
    use std::cell::RefCell;
    use std::net::Ipv4Addr;

    const IF: u32 = 7;
    const MAC: [u8; 6] = [2, 0, 0, 0, 0, 1];
    const GW_MAC: [u8; 6] = [2, 0, 0, 0, 0, 0xe];

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    /// The kernel's answers, made up; records what was asked.
    struct Fake {
        route: Result<Route, i32>,
        /// Gateways by destination (else the route's).
        via: HashMap<IpAddr, IpAddr>,
        neigh: Result<Option<Neighbour>, i32>,
        link: Result<LinkInfo, i32>,
        addrs: Vec<IpAddr>,
        routed: Vec<(IpAddr, Option<IpAddr>)>,
        neighed: Vec<(u32, IpAddr)>,
        links: usize,
        addr_dumps: usize,
    }

    impl Default for Fake {
        fn default() -> Self {
            Self {
                route: Ok(Route {
                    oif: IF,
                    gateway: Some(ip("10.0.0.254")),
                    prefsrc: Some(ip("10.0.0.1")),
                    mtu: None,
                }),
                via: HashMap::new(),
                neigh: Ok(Some(Neighbour {
                    mac: GW_MAC,
                    state: libc::NUD_REACHABLE,
                })),
                link: Ok(LinkInfo {
                    mac: MAC,
                    mtu: 1500,
                    rx_queues: 1,
                }),
                addrs: Vec::new(),
                routed: Vec::new(),
                neighed: Vec::new(),
                links: 0,
                addr_dumps: 0,
            }
        }
    }

    impl Lookup for Fake {
        fn route_get(&mut self, dst: IpAddr, src: Option<IpAddr>) -> io::Result<Route> {
            self.routed.push((dst, src));
            let mut r = self.route.map_err(io::Error::from_raw_os_error)?;
            if let Some(&gw) = self.via.get(&dst) {
                r.gateway = Some(gw);
            }
            Ok(r)
        }
        fn neigh_get(&mut self, ifindex: u32, ip: IpAddr) -> io::Result<Option<Neighbour>> {
            self.neighed.push((ifindex, ip));
            self.neigh.map_err(io::Error::from_raw_os_error)
        }
        fn addrs_get(&mut self) -> io::Result<Vec<IpAddr>> {
            self.addr_dumps += 1;
            Ok(self.addrs.clone())
        }
        fn link_get(&mut self, _ifindex: u32) -> io::Result<LinkInfo> {
            self.links += 1;
            self.link.map_err(io::Error::from_raw_os_error)
        }
    }

    /// A map operation: fd, key, and the value (`None`: a delete).
    type MapOp = (RawFd, Vec<u8>, Option<Vec<u8>>);

    thread_local! {
        static MAP_OPS: RefCell<Vec<MapOp>> = const { RefCell::new(Vec::new()) };
    }

    fn rec_update(fd: RawFd, key: &[u8], value: &[u8]) -> io::Result<()> {
        MAP_OPS.with(|o| {
            o.borrow_mut()
                .push((fd, key.to_vec(), Some(value.to_vec())))
        });
        Ok(())
    }

    fn rec_delete(fd: RawFd, key: &[u8]) -> io::Result<()> {
        MAP_OPS.with(|o| o.borrow_mut().push((fd, key.to_vec(), None)));
        Ok(())
    }

    fn map_ops() -> Vec<MapOp> {
        MAP_OPS.with(|o| std::mem::take(&mut *o.borrow_mut()))
    }

    fn efd() -> AutoCloseFd {
        // SAFETY: plain eventfd(2); checked.
        AutoCloseFd(cvt(unsafe { libc::eventfd(0, libc::EFD_CLOEXEC) }).unwrap())
    }

    fn fake_maps(v4: bool, v6: bool) -> FilterMaps {
        FilterMaps {
            mac: efd(),
            v4: v4.then(efd),
            v6: v6.then(efd),
            update: rec_update,
            delete: rec_delete,
        }
    }

    fn link0() -> LinkSnap {
        LinkSnap {
            mac: MAC,
            mtu: 1500,
        }
    }

    fn worker(listen: Listen) -> (Worker<Fake>, Receiver<HopMsg>) {
        let shared = Arc::new(Shared::new(link0(), Arc::new(AddrSet::default())).unwrap());
        let (tx, rx) = mpsc::channel();
        let now = Instant::now();
        let w = Worker {
            shared,
            nl: Fake::default(),
            events: RtNetlink::open_monitor().unwrap(),
            maps: fake_maps(listen.takes_v4(), listen.takes_v6()),
            ifindex: IF,
            listen,
            local: AddrSet::default(),
            link: link0(),
            table: HashMap::new(),
            shards: vec![tx],
            last_full: now,
            next_refresh: now,
        };
        (w, rx)
    }

    fn any4() -> Listen {
        Listen::Any {
            v4: true,
            v6: false,
        }
    }

    fn msgs(rx: &Receiver<HopMsg>) -> Vec<HopMsg> {
        rx.try_iter().collect()
    }

    fn set_of(msg: &HopMsg) -> (IpAddr, Result<Hop, String>, bool) {
        match msg {
            HopMsg::Set { dst, hop, nudge } => (*dst, hop.clone(), *nudge),
            HopMsg::Flush => panic!("a flush, not an answer"),
        }
    }

    /// The eventfd's counter (and resets it); `None` when it is zero.
    fn wakes(shared: &Shared) -> Option<u64> {
        // SAFETY: F_GETFL on our live eventfd.
        let fl = unsafe { libc::fcntl(shared.wake.0, libc::F_GETFL) };
        // Checked first: a read of an empty blocking eventfd never returns.
        assert_ne!(fl & libc::O_NONBLOCK, 0, "the wake-up eventfd never blocks");
        let mut v = 0u64;
        // SAFETY: reading 8 bytes from our non-blocking eventfd into a u64.
        let n = unsafe { libc::read(shared.wake.0, std::ptr::addr_of_mut!(v).cast(), 8) };
        (n == 8).then_some(v)
    }

    #[test]
    #[cfg_attr(miri, ignore = "makes syscalls")]
    fn shared_state_moves_by_generation() {
        let mut local = AddrSet::default();
        local.insert(ip("10.0.0.1"));
        let s = Shared::new(link0(), Arc::new(local)).unwrap();
        // Non-blocking: nothing to read yet.
        assert_eq!(wakes(&s), None);

        let (mut lseen, mut aseen) = (0, 0);
        assert_eq!(s.link_if_changed(&mut lseen), None);
        assert_eq!(s.local_if_changed(&mut aseen), None);
        let l2 = LinkSnap {
            mac: MAC,
            mtu: 9001,
        };
        s.set_link(l2);
        assert_eq!(s.link_if_changed(&mut lseen), Some(l2));
        assert_eq!(lseen, 1);
        assert_eq!(s.link_if_changed(&mut lseen), None);

        let mut a2 = AddrSet::default();
        a2.insert(ip("10.0.0.2"));
        s.set_local(a2.clone());
        assert_eq!(s.local_if_changed(&mut aseen).as_deref(), Some(&a2));
        assert_eq!(aseen, 1);
        assert_eq!(s.local_if_changed(&mut aseen), None);

        s.request(ip("192.0.2.1"));
        s.request(ip("192.0.2.2"));
        assert_eq!(
            *s.requests.lock().unwrap(),
            vec![ip("192.0.2.1"), ip("192.0.2.2")]
        );
        assert_eq!(wakes(&s), Some(2));
        s.wake();
        assert_eq!(wakes(&s), Some(1));
    }

    #[test]
    fn listener_families_and_addresses() {
        let one4 = Listen::One(ip("10.0.0.1"));
        assert!(one4.takes(&ip("10.0.0.1")));
        assert!(!one4.takes(&ip("10.0.0.2")));
        let one6 = Listen::One(ip("2001:db8::1"));
        assert!(!one6.takes_v4() && one6.takes_v6());
        let v6 = Listen::Any {
            v4: false,
            v6: true,
        };
        assert!(!v6.takes_v4() && v6.takes_v6());
        assert!(v6.takes(&ip("2001:db8::9")) && !v6.takes(&ip("10.0.0.9")));
        assert!(!any4().takes_v6());
        assert!(any4().takes(&ip("10.0.0.9")) && !any4().takes(&ip("2001:db8::9")));
    }

    #[test]
    #[cfg_attr(miri, ignore = "makes syscalls")]
    fn filter_maps_write_mac_and_addresses() {
        let m = fake_maps(true, false);
        let (mac, v4) = (m.mac.0, m.v4.as_ref().unwrap().0);
        assert_eq!(m.fds(), (mac, Some(v4), None));
        let m6 = fake_maps(false, true);
        assert_eq!(m6.fds(), (m6.mac.0, None, Some(m6.v6.as_ref().unwrap().0)));
        map_ops();

        m.set_mac(GW_MAC).unwrap();
        m.addr_op(&ip("10.0.0.1"), true).unwrap();
        m.addr_op(&ip("10.0.0.2"), false).unwrap();
        // No IPv6 map: nothing to do.
        m.addr_op(&ip("2001:db8::1"), true).unwrap();
        m6.addr_op(&ip("2001:db8::1"), false).unwrap();
        let mut macv = GW_MAC.to_vec();
        macv.extend_from_slice(&[0, 0]);
        let v6key = ip("2001:db8::1");
        let IpAddr::V6(v6key) = v6key else {
            unreachable!()
        };
        assert_eq!(
            map_ops(),
            vec![
                (mac, 0u32.to_ne_bytes().to_vec(), Some(macv)),
                (v4, vec![10, 0, 0, 1], Some(1u32.to_ne_bytes().to_vec())),
                (v4, vec![10, 0, 0, 2], None),
                (m6.v6.as_ref().unwrap().0, v6key.octets().to_vec(), None),
            ]
        );
    }

    #[test]
    fn every_field_a_shard_uses_is_a_difference() {
        let h = Hop {
            mac: MAC,
            src: ip("10.0.0.1"),
            via: None,
            confirmed: true,
            mtu: None,
        };
        assert!(!differs(&Ok(h), &Ok(h)));
        assert!(differs(&Ok(h), &Ok(Hop { mac: GW_MAC, ..h })));
        assert!(differs(
            &Ok(h),
            &Ok(Hop {
                src: ip("10.0.0.2"),
                ..h
            })
        ));
        assert!(differs(
            &Ok(h),
            &Ok(Hop {
                via: Some(ip("10.0.0.254")),
                ..h
            })
        ));
        assert!(differs(&Err("x".into()), &Ok(h)));
    }

    #[test]
    #[cfg_attr(miri, ignore = "makes syscalls")]
    fn resolving_a_destination() {
        let dst = ip("192.0.2.1");
        let (mut w, rx) = worker(any4());
        let t0 = Instant::now();
        w.refresh(dst, true, t0);
        assert_eq!(w.nl.routed, vec![(dst, None)]);
        assert_eq!(w.nl.neighed, vec![(IF, ip("10.0.0.254"))]);
        let want = Hop {
            mac: GW_MAC,
            src: ip("10.0.0.1"),
            via: Some(ip("10.0.0.254")),
            confirmed: true,
            mtu: None,
        };
        assert_eq!(
            msgs(&rx),
            vec![HopMsg::Set {
                dst,
                hop: Ok(want),
                nudge: false
            }]
        );
        assert_eq!(w.table[&dst].nh, Some(ip("10.0.0.254")));

        let err_of = |w: &mut Worker<Fake>, dst: IpAddr| {
            w.table.clear();
            w.refresh(dst, true, t0);
            let (_, hop, _) = set_of(&msgs(&rx)[0]);
            hop.unwrap_err()
        };
        // A route out of another interface.
        w.nl.route = Ok(Route {
            oif: IF + 1,
            ..w.nl.route.unwrap()
        });
        assert!(err_of(&mut w, dst).contains("interface index 8"));
        w.nl.route = Fake::default().route;
        // No source address.
        w.nl.route = Ok(Route {
            prefsrc: None,
            ..w.nl.route.unwrap()
        });
        assert!(err_of(&mut w, dst).contains("names no source"));
        w.nl.route = Fake::default().route;
        // A neighbour without a usable address yet.
        w.nl.neigh = Ok(Some(Neighbour {
            mac: GW_MAC,
            state: libc::NUD_INCOMPLETE,
        }));
        assert!(err_of(&mut w, dst).contains("no neighbour entry"));
        w.nl.neigh = Err(libc::EIO);
        assert!(err_of(&mut w, dst).contains("neighbour lookup"));
        w.nl.route = Err(libc::ENETUNREACH);
        assert!(err_of(&mut w, dst).contains("route lookup"));

        // Bound to one address: the lookup is from it, and it is the source.
        let (mut w, rx) = worker(Listen::One(ip("10.0.0.5")));
        w.refresh(dst, true, t0);
        assert_eq!(w.nl.routed, vec![(dst, Some(ip("10.0.0.5")))]);
        let (_, hop, _) = set_of(&msgs(&rx)[0]);
        assert_eq!(hop.unwrap().src, ip("10.0.0.5"));
        // ... which an IPv6 destination cannot use.
        w.refresh(ip("2001:db8::9"), true, t0);
        let (_, hop, _) = set_of(&msgs(&rx)[0]);
        assert!(hop.unwrap_err().contains("destination's family"));
    }

    #[test]
    #[cfg_attr(miri, ignore = "makes syscalls")]
    fn the_table_starts_over_when_full() {
        let (mut w, rx) = worker(any4());
        let t0 = Instant::now();
        for i in 0..MAX_HOPS - 1 {
            let i = u32::try_from(i).unwrap();
            w.table.insert(
                IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + i)),
                Entry {
                    hop: Err("x".into()),
                    nh: None,
                    nudged: t0,
                },
            );
        }
        let a = ip("192.0.2.1");
        w.refresh(a, false, t0);
        assert_eq!(w.table.len(), MAX_HOPS);
        assert!(!msgs(&rx).contains(&HopMsg::Flush));
        // A destination already in the full table is not a new one.
        w.refresh(a, true, t0);
        assert!(!msgs(&rx).contains(&HopMsg::Flush));
        let b = ip("192.0.2.2");
        w.refresh(b, false, t0);
        let m = msgs(&rx);
        assert_eq!(m[0], HopMsg::Flush);
        assert_eq!(set_of(&m[1]).0, b);
        assert_eq!(w.table.len(), 1);
    }

    #[test]
    #[cfg_attr(miri, ignore = "makes syscalls")]
    fn unconfirmed_neighbours_are_nudged_every_few_seconds() {
        let dst = ip("192.0.2.1");
        let (mut w, rx) = worker(any4());
        w.nl.neigh = Ok(Some(Neighbour {
            mac: GW_MAC,
            state: libc::NUD_STALE,
        }));
        let t0 = Instant::now();
        let at = |ms: u64| t0 + Duration::from_millis(ms);
        w.refresh(dst, false, t0);
        assert!(set_of(&msgs(&rx)[0]).2, "new and unconfirmed: nudge");
        assert_eq!(w.table[&dst].nudged, t0);
        // Unchanged, nudged recently: nothing to say, nudge time kept.
        w.refresh(dst, false, at(1000));
        assert!(msgs(&rx).is_empty());
        assert_eq!(w.table[&dst].nudged, t0);
        // NUDGE later: nudge again.
        w.refresh(dst, false, at(5000));
        let m = msgs(&rx);
        assert_eq!(m.len(), 1);
        assert!(set_of(&m[0]).2);
        assert_eq!(w.table[&dst].nudged, at(5000));
        // A changed answer is nudged at once.
        w.nl.neigh = Ok(Some(Neighbour {
            mac: MAC,
            state: libc::NUD_STALE,
        }));
        w.refresh(dst, false, at(6000));
        let m = msgs(&rx);
        assert_eq!(m.len(), 1);
        assert!(set_of(&m[0]).2);
        assert_eq!(w.table[&dst].nudged, at(6000));
    }

    #[test]
    #[cfg_attr(miri, ignore = "makes syscalls")]
    fn answers_go_out_when_changed_or_asked_for() {
        let dst = ip("192.0.2.1");
        let (mut w, rx) = worker(any4());
        let t0 = Instant::now();
        // New (changed), confirmed: told, no nudge.
        w.refresh(dst, false, t0);
        let m = msgs(&rx);
        assert_eq!(m.len(), 1);
        assert!(!set_of(&m[0]).2);
        // Unchanged: quiet, unless asked for.
        w.refresh(dst, false, t0);
        assert!(msgs(&rx).is_empty());
        w.refresh(dst, true, t0);
        assert_eq!(msgs(&rx).len(), 1);
        // Changed: told.
        w.nl.route = Ok(Route {
            mtu: Some(1400),
            ..w.nl.route.unwrap()
        });
        w.refresh(dst, false, t0);
        let m = msgs(&rx);
        assert_eq!(set_of(&m[0]).1.unwrap().mtu, Some(1400));
    }

    #[test]
    #[cfg_attr(miri, ignore = "makes syscalls")]
    fn link_changes_reach_the_shards_and_the_mac_map() {
        let (mut w, _rx) = worker(any4());
        map_ops();
        let mut seen = 0;
        w.refresh_link();
        assert_eq!(w.shared.link_if_changed(&mut seen), None, "unchanged");
        assert!(map_ops().is_empty());
        w.nl.link = Ok(LinkInfo {
            mac: MAC,
            mtu: 9001,
            rx_queues: 1,
        });
        w.refresh_link();
        let l = LinkSnap {
            mac: MAC,
            mtu: 9001,
        };
        assert_eq!(w.shared.link_if_changed(&mut seen), Some(l));
        assert_eq!(w.link, l);
        assert!(map_ops().is_empty(), "same MAC: map untouched");
        w.nl.link = Ok(LinkInfo {
            mac: GW_MAC,
            mtu: 9001,
            rx_queues: 1,
        });
        w.refresh_link();
        assert_eq!(w.link.mac, GW_MAC);
        assert!(w.shared.link_if_changed(&mut seen).is_some());
        assert_eq!(map_ops().len(), 1);
        w.nl.link = Err(libc::ENODEV);
        w.refresh_link();
        assert_eq!(w.shared.link_if_changed(&mut seen), None);
    }

    #[test]
    #[cfg_attr(miri, ignore = "makes syscalls")]
    fn address_changes_update_the_maps() {
        let (mut w, _rx) = worker(any4());
        let v4 = w.maps.v4.as_ref().unwrap().0;
        map_ops();
        let mut seen = 0;
        w.nl.addrs = vec![ip("10.0.0.1"), ip("10.0.0.2"), ip("2001:db8::1")];
        w.refresh_addrs();
        let want: AddrSet = [ip("10.0.0.1"), ip("10.0.0.2")].into_iter().collect();
        assert_eq!(w.local, want);
        assert_eq!(w.shared.local_if_changed(&mut seen).as_deref(), Some(&want));
        let mut ops = map_ops();
        ops.sort();
        let one = Some(1u32.to_ne_bytes().to_vec());
        assert_eq!(
            ops,
            vec![
                (v4, vec![10, 0, 0, 1], one.clone()),
                (v4, vec![10, 0, 0, 2], one.clone())
            ]
        );
        // The same set again: nothing published, nothing written.
        w.refresh_addrs();
        assert_eq!(w.shared.local_if_changed(&mut seen), None);
        assert!(map_ops().is_empty());
        w.nl.addrs = vec![ip("10.0.0.2"), ip("10.0.0.3")];
        w.refresh_addrs();
        let mut ops = map_ops();
        ops.sort();
        assert_eq!(
            ops,
            vec![(v4, vec![10, 0, 0, 1], None), (v4, vec![10, 0, 0, 3], one)]
        );
        assert!(w.shared.local_if_changed(&mut seen).is_some());

        // Bound to one address: no dump at all.
        let (mut w, _rx) = worker(Listen::One(ip("10.0.0.5")));
        w.refresh_addrs();
        assert_eq!(w.nl.addr_dumps, 0);
    }

    #[test]
    fn notifications_touch_what_they_name() {
        let n = |ifindex, s| NlEvent::Neigh { ifindex, ip: ip(s) };
        let t = touched(
            &[
                NlEvent::Link { ifindex: IF + 1 },
                n(IF + 1, "10.0.0.9"),
                n(IF, "10.0.0.254"),
            ],
            false,
            IF,
        );
        assert_eq!(
            t,
            Touched {
                link: false,
                addrs: false,
                routes: false,
                route_prefixes: vec![],
                neighs: [ip("10.0.0.254")].into_iter().collect(),
            }
        );
        let t = touched(&[NlEvent::Link { ifindex: IF }], false, IF);
        assert!(t.link && t.routes && !t.addrs);
        let t = touched(&[NlEvent::Addr], false, IF);
        assert!(t.addrs && !t.link && !t.routes);
        let t = touched(&[NlEvent::Route { prefix: None }], false, IF);
        assert!(t.routes && !t.link && !t.addrs);
        let t = touched(&[], true, IF);
        assert!(t.link && t.addrs && t.routes && t.neighs.is_empty());
    }

    #[test]
    #[cfg_attr(miri, ignore = "makes syscalls")]
    fn passes_follow_the_clock_and_the_notifications() {
        let (a, b) = (ip("192.0.2.1"), ip("192.0.2.2"));
        let (g1, g2) = (ip("10.0.0.253"), ip("10.0.0.254"));
        let (mut w, rx) = worker(any4());
        w.nl.via.insert(a, g1);
        w.nl.via.insert(b, g2);
        let t0 = Instant::now();
        let at = |ms: u64| t0 + Duration::from_millis(ms);
        w.full_pass_done(t0);
        assert_eq!(w.poll_ms(t0), 1000);
        assert_eq!(w.poll_ms(at(400)), 600);
        assert_eq!(w.poll_ms(at(2000)), 0);

        // Requests are answered at once, known or not.
        w.step(at(1), vec![a, b], &[], false);
        assert_eq!(msgs(&rx).len(), 2);
        w.step(at(2), vec![a], &[], false);
        assert_eq!(msgs(&rx).len(), 1);
        let routed = |w: &mut Worker<Fake>| -> Vec<IpAddr> {
            let mut r: Vec<_> = w.nl.routed.drain(..).map(|(d, _)| d).collect();
            r.sort();
            r
        };
        routed(&mut w);

        // The full pass is due REFRESH after the last.
        w.step(at(999), vec![], &[], false);
        assert!(routed(&mut w).is_empty());
        w.step(at(1000), vec![], &[], false);
        assert_eq!(routed(&mut w), vec![a, b]);
        w.step(at(1500), vec![], &[], false);
        assert!(routed(&mut w).is_empty());

        // A neighbour change re-resolves what goes through it, only.
        w.step(
            at(1510),
            vec![],
            &[NlEvent::Neigh {
                ifindex: IF,
                ip: g1,
            }],
            false,
        );
        assert_eq!(routed(&mut w), vec![a]);

        // A route change brings the full pass forward to ROUTE_DEBOUNCE
        // after the last one.
        w.step(at(1520), vec![], &[NlEvent::Route { prefix: None }], false);
        assert_eq!(routed(&mut w), vec![a, b], "1520 >= 1000 + 100");
        w.step(at(1550), vec![], &[NlEvent::Route { prefix: None }], false);
        assert!(routed(&mut w).is_empty(), "1550 < 1520 + 100");
        w.step(at(1620), vec![], &[], false);
        assert_eq!(routed(&mut w), vec![a, b]);

        // A route change with a known prefix re-resolves what lies inside
        // it, at once, and leaves the full pass where it was.
        w.step(
            at(1600),
            vec![],
            &[NlEvent::Route {
                prefix: Some((b, 32)),
            }],
            false,
        );
        assert_eq!(routed(&mut w), vec![b]);
        w.step(
            at(1601),
            vec![],
            &[NlEvent::Route {
                prefix: Some(("198.51.100.0".parse().unwrap(), 24)),
            }],
            false,
        );
        assert!(routed(&mut w).is_empty(), "neither is in 198.51.100.0/24");
        w.step(
            at(1602),
            vec![],
            &[NlEvent::Route {
                prefix: Some(("192.0.2.0".parse().unwrap(), 24)),
            }],
            false,
        );
        assert_eq!(routed(&mut w), vec![a, b]);

        // A link change re-reads the interface and counts as a route change.
        w.step(at(1650), vec![], &[NlEvent::Link { ifindex: IF }], false);
        assert_eq!(w.nl.links, 1);
        assert!(routed(&mut w).is_empty());
        w.step(at(1720), vec![], &[], false);
        assert_eq!(routed(&mut w), vec![a, b]);

        // An address change re-reads the addresses.
        w.step(at(1730), vec![], &[NlEvent::Addr], false);
        assert_eq!(w.nl.addr_dumps, 1);
        assert!(routed(&mut w).is_empty());
    }

    #[test]
    #[cfg_attr(miri, ignore = "opens a netlink socket and a thread")]
    fn the_thread_answers_requests_and_stops_when_dropped() {
        let (w, rx) = worker(any4());
        let shared = Arc::clone(&w.shared);
        let thread = std::thread::spawn(move || w.run());
        let monitor = NetMonitor {
            shared: Arc::clone(&shared),
            thread: Some(thread),
        };
        let dst = ip("192.0.2.1");
        shared.request(dst);
        let m = rx.recv_timeout(Duration::from_secs(10)).unwrap();
        assert_eq!(set_of(&m).0, dst);
        drop(monitor);
        // The thread is gone, and with it every sender.
        while let Ok(m) = rx.recv_timeout(Duration::from_secs(5)) {
            assert!(matches!(m, HopMsg::Set { .. }));
        }
        assert!(matches!(
            rx.recv_timeout(Duration::from_millis(1)),
            Err(mpsc::RecvTimeoutError::Disconnected)
        ));
    }
}
