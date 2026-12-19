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
use super::nexthop::{NlEvent, RtNetlink};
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

/// The redirect program's MAC and local-address maps.
pub(crate) struct FilterMaps {
    pub mac: AutoCloseFd,
    pub v4: Option<AutoCloseFd>,
    pub v6: Option<AutoCloseFd>,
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
        Ok(Self { mac, v4, v6 })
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
        crate::bpf::bpf_map_update(self.mac.0, &0u32.to_ne_bytes(), &v)
    }

    fn addr_op(&self, ip: &IpAddr, add: bool) -> io::Result<()> {
        let (fd, key) = match ip {
            IpAddr::V4(a) => (self.v4.as_ref(), a.octets().to_vec()),
            IpAddr::V6(a) => (self.v6.as_ref(), a.octets().to_vec()),
        };
        let Some(fd) = fd else { return Ok(()) };
        if add {
            crate::bpf::bpf_map_update(fd.0, &key, &1u32.to_ne_bytes())
        } else {
            crate::bpf::bpf_map_delete(fd.0, &key)
        }
    }
}

/// The local addresses `listen` takes, out of the host's `all`.
pub(crate) fn local_set(listen: Listen, all: &[IpAddr]) -> AddrSet {
    match listen {
        Listen::One(a) => std::iter::once(a).collect(),
        Listen::Any { .. } => all.iter().copied().filter(|ip| listen.takes(ip)).collect(),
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

struct Worker {
    shared: Arc<Shared>,
    nl: RtNetlink,
    events: RtNetlink,
    maps: FilterMaps,
    ifindex: u32,
    listen: Listen,
    local: AddrSet,
    link: LinkSnap,
    table: HashMap<IpAddr, Entry>,
    shards: Vec<Sender<HopMsg>>,
}

impl Worker {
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

    fn run(mut self) {
        let mut last_full = Instant::now();
        let mut next_refresh = last_full + REFRESH;
        let mut evs = Vec::new();
        loop {
            let now = Instant::now();
            let wait = next_refresh.saturating_duration_since(now);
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
            let ms = libc::c_int::try_from(wait.as_millis()).unwrap_or(1000);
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
            let (mut link, mut addrs, mut routes) = (lost, lost, lost);
            let mut neighs: HashSet<IpAddr> = HashSet::new();
            for e in &evs {
                match *e {
                    NlEvent::Link { ifindex } if ifindex == self.ifindex => link = true,
                    NlEvent::Link { .. } => {}
                    NlEvent::Addr => addrs = true,
                    NlEvent::Route => routes = true,
                    NlEvent::Neigh { ifindex, ip } if ifindex == self.ifindex => {
                        neighs.insert(ip);
                    }
                    NlEvent::Neigh { .. } => {}
                }
            }
            if link {
                self.refresh_link();
                routes = true;
            }
            if routes {
                next_refresh = next_refresh.min(last_full + ROUTE_DEBOUNCE);
            }
            if addrs {
                self.refresh_addrs();
            }
            for dst in requests {
                // A destination already known gets its current answer again
                // (another shard may be the one asking).
                self.refresh(dst, true, now);
            }
            if now >= next_refresh {
                let all: Vec<IpAddr> = self.table.keys().copied().collect();
                for dst in all {
                    self.refresh(dst, false, now);
                }
                last_full = now;
                next_refresh = now + REFRESH;
            } else if !neighs.is_empty() {
                let hit: Vec<IpAddr> = self
                    .table
                    .iter()
                    .filter(|(_, e)| e.nh.is_some_and(|nh| neighs.contains(&nh)))
                    .map(|(d, _)| *d)
                    .collect();
                for dst in hit {
                    self.refresh(dst, false, now);
                }
            }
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

/// What [`NetMonitor::start`] hands back.
pub(crate) struct Started {
    pub monitor: NetMonitor,
    pub shared: Arc<Shared>,
    /// One receiver per shard.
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
    pub fn start(ifindex: u32, listen: Listen, shards: usize) -> io::Result<Started> {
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
        // SAFETY: plain eventfd(2); the result is checked.
        let wake = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
        if wake < 0 {
            return Err(ctx("eventfd", io::Error::last_os_error()));
        }
        let local_arc = Arc::new(local.clone());
        let shared = Arc::new(Shared {
            link: Mutex::new(link),
            link_gen: AtomicU64::new(0),
            local: Mutex::new(Arc::clone(&local_arc)),
            local_gen: AtomicU64::new(0),
            requests: Mutex::new(Vec::new()),
            wake: AutoCloseFd(wake),
            stop: AtomicBool::new(false),
        });
        let (senders, receivers): (Vec<_>, Vec<_>) = (0..shards).map(|_| mpsc::channel()).unzip();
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
    fn local_set_keeps_only_what_the_listener_takes() {
        let all: Vec<IpAddr> = ["10.0.0.1", "10.0.0.2", "2001:db8::1"]
            .iter()
            .map(|s| s.parse().unwrap())
            .collect();
        let v4 = local_set(Listen::new(sa("0.0.0.0:1"), false), &all);
        assert_eq!(v4.len(), 2);
        assert!(!v4.contains(&all[2]), "a v4-only listener takes no IPv6");
        let dual = local_set(Listen::new(sa("[::]:1"), false), &all);
        assert_eq!(dual.len(), 3);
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
}
