//! The AF_XDP ring data path (#531): bound sockets with mapped rings, and the
//! per-shard receive and transmit logic on top of them.
//!
//! Layout per socket ([`XskQueue`]): its own UMEM of `2 * ring_size` chunks.
//! The first half is handed to the kernel through the fill ring for receive;
//! a received chunk goes straight back to the fill ring once its datagram is
//! copied out. The second half is the transmit pool: a chunk is taken for each
//! frame put on the TX ring and comes back through the completion ring.
//!
//! Per shard ([`XdpPath`]): the sockets of the RX queues the shard owns. It
//! receives from all of them and transmits on the first. A datagram whose
//! next hop is not resolved yet, or that does not fit a frame, is sent on the
//! kernel UDP socket instead; so is one datagram per refresh to a next hop the
//! kernel no longer holds as confirmed, which makes the kernel re-check it.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::RawFd;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::frame::{self, FrameAddrs};
use super::nexthop::{self, RtNetlink};
use super::ring::{ring_layout_fits, ConsRing, MappedRegion, ProdRing};
use super::{UmemPool, UmemPoolConfig, XdpStatistics, XskBindMode, XskSocket};
use crate::batch::ReceivedDatagram;
use crate::poll::{EgressDatagram, GsoScratch};
use crate::MAX_WIRE_DATAGRAM;

/// Bytes the kernel reserves at the front of each RX chunk in copy mode
/// (`XDP_PACKET_HEADROOM`): a received frame starts at `chunk + 256`.
pub const XSK_FRAME_HEADROOM: usize = 256;

/// How long a resolved next hop is used before it is looked up again.
const HOP_TTL: Duration = Duration::from_secs(5);
/// How soon an unresolved next hop is retried (meanwhile its datagrams go on
/// the kernel socket, which makes the kernel resolve it).
const HOP_RETRY: Duration = Duration::from_millis(250);
/// Destinations remembered at once; the cache starts over past this.
const MAX_HOPS: usize = 4096;

/// Sizes for one [`XskQueue`].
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

const ZERO_DESC: libc::xdp_desc = libc::xdp_desc {
    addr: 0,
    len: 0,
    options: 0,
};

/// One AF_XDP socket bound to one RX queue, with its rings mapped and its own
/// UMEM.
pub struct XskQueue {
    // Field order is drop order: the rings point into `maps`, which must be
    // unmapped before the socket closes, and the UMEM goes last.
    rx: ConsRing<libc::xdp_desc>,
    tx: ProdRing<libc::xdp_desc>,
    fill: ProdRing<u64>,
    comp: ConsRing<u64>,
    _maps: [MappedRegion; 4],
    sock: XskSocket,
    umem: UmemPool,
    chunk_mask: u64,
    tx_free: Vec<u64>,
    fill_pending: Vec<u64>,
    tx_pending: Vec<libc::xdp_desc>,
    queue_id: u32,
}

// SAFETY: an `XskQueue` exclusively owns its socket, mappings and UMEM; the
// raw pointers inside its rings point only into those mappings. Moving it to
// another thread (a shard) moves all of it; nothing is shared.
unsafe impl Send for XskQueue {}

fn mmap_offsets(fd: RawFd) -> io::Result<libc::xdp_mmap_offsets> {
    let zero = libc::xdp_ring_offset {
        producer: 0,
        consumer: 0,
        desc: 0,
        flags: 0,
    };
    let mut off = libc::xdp_mmap_offsets {
        rx: zero,
        tx: zero,
        fr: zero,
        cr: zero,
    };
    let mut len = std::mem::size_of::<libc::xdp_mmap_offsets>() as libc::socklen_t;
    // SAFETY: `fd` is an AF_XDP socket; `off` is a live stack value and `len`
    // holds its exact size, which the kernel will not write past.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_XDP,
            libc::XDP_MMAP_OFFSETS,
            std::ptr::addr_of_mut!(off).cast::<libc::c_void>(),
            &raw mut len,
        )
    };
    if rc != 0 {
        let e = io::Error::last_os_error();
        return Err(io::Error::new(
            e.kind(),
            format!("getsockopt(XDP_MMAP_OFFSETS): {e}"),
        ));
    }
    if len as usize != std::mem::size_of::<libc::xdp_mmap_offsets>() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "kernel predates ring flags in XDP_MMAP_OFFSETS (needs Linux 5.4+)",
        ));
    }
    Ok(off)
}

struct Mapped {
    rx: ConsRing<libc::xdp_desc>,
    tx: ProdRing<libc::xdp_desc>,
    fill: ProdRing<u64>,
    comp: ConsRing<u64>,
    maps: [MappedRegion; 4],
}

fn map_rings(fd: RawFd, size: u32) -> io::Result<Mapped> {
    let off = mmap_offsets(fd)?;
    let desc_sz = std::mem::size_of::<libc::xdp_desc>();
    let addr_sz = std::mem::size_of::<u64>();
    let map_one = |o: &libc::xdp_ring_offset, esz: usize, pgoff: u64, name: &str| {
        let len = usize::try_from(o.desc)
            .ok()
            .and_then(|d| d.checked_add(size as usize * esz))
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "ring offset overflow"))?;
        if !ring_layout_fits(len, o.producer, o.consumer, o.flags, o.desc, size, esz) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{name} ring offsets outside the mapping"),
            ));
        }
        let pgoff = libc::off_t::try_from(pgoff)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad page offset"))?;
        MappedRegion::map(fd, len, pgoff)
            .map_err(|e| io::Error::new(e.kind(), format!("mmap {name} ring: {e}")))
    };
    let rx_map = map_one(&off.rx, desc_sz, libc::XDP_PGOFF_RX_RING as u64, "RX")?;
    let tx_map = map_one(&off.tx, desc_sz, libc::XDP_PGOFF_TX_RING as u64, "TX")?;
    let fr_map = map_one(&off.fr, addr_sz, libc::XDP_UMEM_PGOFF_FILL_RING, "fill")?;
    let cr_map = map_one(
        &off.cr,
        addr_sz,
        libc::XDP_UMEM_PGOFF_COMPLETION_RING,
        "completion",
    )?;

    // SAFETY: each mapping is the kernel's ring for this socket, `size`
    // entries long, laid out at the offsets the kernel reported and checked
    // by `ring_layout_fits` to lie inside the mapping. The kernel aligns the
    // index words (u32) and descriptor arrays. The mappings move into the
    // same `XskQueue` as the rings and outlive them (field order). The same
    // holds for the three rings below.
    let rx = unsafe {
        ConsRing::new(
            rx_map.at(off.rx.producer),
            rx_map.at(off.rx.consumer),
            rx_map.at(off.rx.desc),
            size,
        )
    };
    // SAFETY: as above, for the TX ring.
    let tx = unsafe {
        ProdRing::new(
            tx_map.at(off.tx.producer),
            tx_map.at(off.tx.consumer),
            tx_map.at(off.tx.desc),
            size,
        )
    };
    // SAFETY: as above, for the fill ring.
    let fill = unsafe {
        ProdRing::new(
            fr_map.at(off.fr.producer),
            fr_map.at(off.fr.consumer),
            fr_map.at(off.fr.desc),
            size,
        )
    };
    // SAFETY: as above, for the completion ring.
    let comp = unsafe {
        ConsRing::new(
            cr_map.at(off.cr.producer),
            cr_map.at(off.cr.consumer),
            cr_map.at(off.cr.desc),
            size,
        )
    };
    Ok(Mapped {
        rx,
        tx,
        fill,
        comp,
        maps: [rx_map, tx_map, fr_map, cr_map],
    })
}

impl XskQueue {
    /// Bind an AF_XDP socket to `queue_id` of `ifname`, map its rings, and
    /// stock its fill ring. `mode` is `xdp_mode` (`generic` binds in copy
    /// mode; `native`/`offload` require zero-copy; `auto` tries zero-copy then
    /// copy).
    pub fn open(
        ifname: &str,
        queue_id: u32,
        mode: Option<&str>,
        cfg: XskQueueConfig,
    ) -> io::Result<Self> {
        if !cfg.ring_size.is_power_of_two() || !cfg.chunk_size.is_power_of_two() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "ring and chunk sizes must be powers of two",
            ));
        }
        let half = cfg.ring_size as usize;
        let umem = UmemPool::with_config(UmemPoolConfig {
            num_chunks: half * 2,
            chunk_size: cfg.chunk_size,
            pre_fault: true,
            lock_memory: false,
        })
        .map_err(|e| io::Error::new(e.kind(), format!("UMEM: {e}")))?;
        let mut mapped: Option<Mapped> = None;
        let sock =
            XskSocket::bind_inner(ifname, queue_id, &umem, mode, cfg.ring_size, &mut |fd| {
                mapped = Some(map_rings(fd, cfg.ring_size)?);
                Ok(())
            })?;
        let m = mapped.ok_or_else(|| io::Error::other("rings were not mapped"))?;
        let chunk = cfg.chunk_size as u64;
        let mut q = Self {
            rx: m.rx,
            tx: m.tx,
            fill: m.fill,
            comp: m.comp,
            _maps: m.maps,
            sock,
            umem,
            chunk_mask: !(chunk - 1),
            tx_free: (half..half * 2).rev().map(|i| i as u64 * chunk).collect(),
            fill_pending: (0..half).map(|i| i as u64 * chunk).collect(),
            tx_pending: Vec::with_capacity(64),
            queue_id,
        };
        q.flush_fill();
        if !q.fill_pending.is_empty() {
            return Err(io::Error::other("fill ring did not take the RX chunks"));
        }
        Ok(q)
    }

    /// The socket fd (for the XSK map and for `epoll`).
    pub fn fd(&self) -> RawFd {
        self.sock.fd()
    }

    /// The RX queue this socket is bound to.
    pub fn queue_id(&self) -> u32 {
        self.queue_id
    }

    /// Zero-copy or copy.
    pub fn mode(&self) -> XskBindMode {
        self.sock.mode()
    }

    /// The kernel's drop counters for this socket.
    pub fn statistics(&self) -> io::Result<XdpStatistics> {
        self.sock.statistics()
    }

    fn flush_fill(&mut self) {
        if self.fill_pending.is_empty() {
            return;
        }
        let n = self.fill.push_batch(&self.fill_pending);
        self.fill_pending.drain(..n);
    }

    /// Received frame for `d`, if the descriptor lies inside the UMEM.
    fn rx_frame(&self, d: &libc::xdp_desc) -> Option<&[u8]> {
        let len = d.len as usize;
        let off = (d.addr & !self.chunk_mask) as usize;
        let chunk = self.umem.chunk_size();
        let end = d.addr.checked_add(d.len as u64)?;
        (off + len <= chunk && (end as usize) <= self.umem.size())
            .then(|| self.umem.chunk_slice(d.addr, len))
    }

    /// Return completed TX chunks to the transmit pool.
    fn reap_completions(&mut self) {
        let mut done = [0u64; 64];
        loop {
            let n = self.comp.pop_batch(&mut done);
            if n == 0 {
                break;
            }
            self.tx_free.extend_from_slice(&done[..n]);
        }
    }

    /// Build one frame into a free TX chunk and queue its descriptor (not yet
    /// on the ring). `false` when no chunk or ring slot is free, or `build`
    /// declines.
    fn stage_tx(&mut self, build: impl FnOnce(&mut [u8]) -> Option<usize>) -> bool {
        let slots = self.tx.free(self.tx_pending.len() as u32 + 1) as usize;
        if slots <= self.tx_pending.len() {
            return false;
        }
        if self.tx_free.is_empty() {
            self.reap_completions();
        }
        let Some(chunk) = self.tx_free.pop() else {
            return false;
        };
        let cs = self.umem.chunk_size();
        match build(self.umem.chunk_slice_mut(chunk, cs)) {
            Some(len) => {
                self.tx_pending.push(libc::xdp_desc {
                    addr: chunk,
                    len: len as u32,
                    options: 0,
                });
                true
            }
            None => {
                self.tx_free.push(chunk);
                false
            }
        }
    }

    /// Put the staged frames on the TX ring and kick the kernel to send them.
    /// Copy mode sends from inside `sendto`, at most 32 frames a call
    /// (answering `EAGAIN` while more are queued), so this loops until the
    /// ring drains or the kernel stops taking frames.
    fn submit_tx(&mut self) -> io::Result<()> {
        if !self.tx_pending.is_empty() {
            let n = self.tx.push_batch(&self.tx_pending);
            // stage_tx never stages more than the ring has room for.
            debug_assert_eq!(n, self.tx_pending.len());
            for d in self.tx_pending.drain(n..) {
                self.tx_free.push(d.addr);
            }
            self.tx_pending.clear();
        }
        let mut last_err = None;
        for _ in 0..256 {
            if self.tx.outstanding() == 0 {
                last_err = None;
                break;
            }
            // SAFETY: a zero-length sendto with no buffer and no address is
            // the AF_XDP TX kick; the kernel reads only the socket's TX ring.
            let rc = unsafe {
                libc::sendto(
                    self.sock.fd(),
                    std::ptr::null(),
                    0,
                    libc::MSG_DONTWAIT,
                    std::ptr::null(),
                    0,
                )
            };
            if rc >= 0 {
                continue;
            }
            let e = io::Error::last_os_error();
            match e.raw_os_error() {
                Some(libc::EAGAIN | libc::EBUSY | libc::ENOBUFS | libc::EINTR) => {
                    self.reap_completions();
                    last_err = Some(e);
                }
                _ => return Err(e),
            }
        }
        self.reap_completions();
        match last_err {
            Some(e) if self.tx.outstanding() != 0 => Err(e),
            _ => Ok(()),
        }
    }
}

/// Counters for the AF_XDP path, shared by every shard.
#[derive(Debug, Default)]
pub struct XdpCounters {
    /// Datagrams received through AF_XDP.
    pub rx_packets: AtomicU64,
    /// UDP payload bytes received through AF_XDP.
    pub rx_bytes: AtomicU64,
    /// Datagrams sent through AF_XDP.
    pub tx_packets: AtomicU64,
    /// UDP payload bytes sent through AF_XDP.
    pub tx_bytes: AtomicU64,
    /// Datagrams received on the kernel UDP socket while AF_XDP was active.
    pub rx_kernel: AtomicU64,
    /// Datagrams sent on the kernel UDP socket while AF_XDP was active
    /// (next hop unresolved, refreshing the neighbour entry, too big for a
    /// frame, TX ring full, or a shard with no queue of its own).
    pub tx_kernel: AtomicU64,
    /// Redirected frames that were not a deliverable UDP datagram.
    pub rx_malformed: AtomicU64,
    /// Datagrams that found the TX ring or pool full and went to the kernel.
    pub tx_ring_full: AtomicU64,
    /// Kernel `XDP_STATISTICS`, summed per shard (index = shard).
    pub kernel: Vec<[AtomicU64; 6]>,
}

impl XdpCounters {
    /// Counters for `shards` shards.
    pub fn new(shards: usize) -> Self {
        Self {
            kernel: (0..shards).map(|_| Default::default()).collect(),
            ..Default::default()
        }
    }

    /// Kernel drop counters summed over every shard's sockets.
    pub fn kernel_totals(&self) -> XdpStatistics {
        let mut t = [0u64; 6];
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

/// A change in how a destination is reached, for the daemon to log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NextHopEvent {
    /// Frames to `dst` now go to `mac` (the gateway `via`, or `dst` on-link)
    /// from `src`.
    Resolved {
        dst: IpAddr,
        via: Option<IpAddr>,
        mac: [u8; 6],
        src: IpAddr,
    },
    /// `dst` cannot be reached through AF_XDP yet; its datagrams use the
    /// kernel socket.
    Unresolved { dst: IpAddr, reason: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Hop {
    mac: [u8; 6],
    src: IpAddr,
    via: Option<IpAddr>,
    confirmed: bool,
}

struct HopEntry {
    hop: Result<Hop, String>,
    checked: Instant,
    /// Send the next datagram on the kernel socket, so the kernel re-checks a
    /// neighbour entry nothing else is using.
    kernel_once: bool,
}

/// The AF_XDP data path of one shard.
pub struct XdpPath {
    queues: Vec<XskQueue>,
    ifindex: u32,
    src_mac: [u8; 6],
    if_mtu: usize,
    listen: SocketAddr,
    nl: Option<RtNetlink>,
    hops: HashMap<IpAddr, HopEntry>,
    events: Vec<NextHopEvent>,
    ip_id: u16,
    counters: Arc<XdpCounters>,
    shard: usize,
    fallback: Vec<EgressDatagram>,
    rx_descs: Vec<libc::xdp_desc>,
    rr: usize,
}

impl XdpPath {
    fn new(
        queues: Vec<XskQueue>,
        ifname: &str,
        listen: SocketAddr,
        counters: Arc<XdpCounters>,
        shard: usize,
    ) -> io::Result<Self> {
        let ifindex = nexthop::if_index(ifname)?;
        let link = nexthop::link_info(ifname)?;
        Ok(Self {
            queues,
            ifindex,
            src_mac: link.mac,
            if_mtu: link.mtu,
            listen,
            nl: None,
            hops: HashMap::new(),
            events: Vec::new(),
            ip_id: (std::process::id() as u16)
                .wrapping_mul(31)
                .wrapping_add(shard as u16),
            counters,
            shard,
            fallback: Vec::with_capacity(64),
            rx_descs: vec![ZERO_DESC; 64],
            rr: 0,
        })
    }

    /// The sockets' fds, to wait on.
    pub fn fds(&self) -> Vec<RawFd> {
        self.queues.iter().map(XskQueue::fd).collect()
    }

    /// The RX queues this shard owns.
    pub fn queue_ids(&self) -> Vec<u32> {
        self.queues.iter().map(XskQueue::queue_id).collect()
    }

    /// Whether this shard has a socket of its own (a shard with none sends
    /// and receives on the kernel socket only).
    pub fn has_queues(&self) -> bool {
        !self.queues.is_empty()
    }

    /// The shared counters.
    pub fn counters(&self) -> &Arc<XdpCounters> {
        &self.counters
    }

    /// Next-hop changes since the last call.
    pub fn drain_events(&mut self) -> std::vec::Drain<'_, NextHopEvent> {
        self.events.drain(..)
    }

    /// Whether any socket has received frames waiting.
    pub fn rx_ready(&mut self) -> bool {
        self.queues.iter_mut().any(|q| q.rx.has_entries())
    }

    /// Store this shard's kernel `XDP_STATISTICS` in the shared counters.
    pub fn publish_kernel_stats(&self) {
        let mut sum = [0u64; 6];
        for q in &self.queues {
            if let Ok(s) = q.statistics() {
                for (acc, v) in sum.iter_mut().zip([
                    s.rx_dropped,
                    s.rx_invalid_descs,
                    s.tx_invalid_descs,
                    s.rx_ring_full,
                    s.rx_fill_ring_empty_descs,
                    s.tx_ring_empty_descs,
                ]) {
                    *acc += v;
                }
            }
        }
        if let Some(slot) = self.counters.kernel.get(self.shard) {
            for (a, v) in slot.iter().zip(sum) {
                a.store(v, Ordering::Relaxed);
            }
        }
    }

    /// Move received datagrams into `bufs`/`out` (the arrays the kernel
    /// socket's `recvmmsg` fills), returning how many. Each source address is
    /// in the form the kernel socket reports (IPv4-mapped on an IPv6 socket),
    /// so a peer looks the same whichever path its datagram took.
    pub fn recv_into(
        &mut self,
        bufs: &mut [[u8; MAX_WIRE_DATAGRAM]],
        out: &mut [ReceivedDatagram],
    ) -> usize {
        let cap = bufs.len().min(out.len());
        let nq = self.queues.len();
        let mut n = 0;
        if nq == 0 {
            return 0;
        }
        let listen_port = self.listen.port();
        let v6_socket = self.listen.is_ipv6();
        let mut rx_bytes = 0u64;
        let mut malformed = 0u64;
        for i in 0..nq {
            let q = &mut self.queues[(self.rr + i) % nq];
            while n < cap {
                let want = (cap - n).min(self.rx_descs.len());
                let got = q.rx.pop_batch(&mut self.rx_descs[..want]);
                if got == 0 {
                    break;
                }
                for d in &self.rx_descs[..got] {
                    let delivered = q.rx_frame(d).and_then(|f| {
                        let u = frame::parse_udp_frame(f).ok()?;
                        (u.dst.port() == listen_port && u.payload.len() <= MAX_WIRE_DATAGRAM)
                            .then_some(u)
                    });
                    match delivered {
                        Some(u) => {
                            bufs[n][..u.payload.len()].copy_from_slice(u.payload);
                            out[n] = ReceivedDatagram {
                                len: u.payload.len(),
                                src: frame::as_socket_family(u.src, v6_socket),
                            };
                            rx_bytes += u.payload.len() as u64;
                            n += 1;
                        }
                        None => malformed += 1,
                    }
                    q.fill_pending.push(d.addr & q.chunk_mask);
                }
            }
            q.flush_fill();
        }
        self.rr = self.rr.wrapping_add(1);
        let c = &self.counters;
        c.rx_packets.fetch_add(n as u64, Ordering::Relaxed);
        c.rx_bytes.fetch_add(rx_bytes, Ordering::Relaxed);
        if malformed > 0 {
            c.rx_malformed.fetch_add(malformed, Ordering::Relaxed);
        }
        n
    }

    fn resolve(&mut self, dst: IpAddr) -> Result<Hop, String> {
        if self.nl.is_none() {
            self.nl = Some(RtNetlink::open().map_err(|e| format!("netlink socket: {e}"))?);
        }
        let nl = self.nl.as_mut().expect("opened above");
        let route = nl
            .route_get(dst)
            .map_err(|e| format!("route lookup: {e}"))?;
        if route.oif != self.ifindex {
            return Err(format!(
                "the route leaves by interface index {}, not the AF_XDP interface (index {})",
                route.oif, self.ifindex
            ));
        }
        // A daemon bound to one address sends from it, as its kernel socket
        // would; one bound to the wildcard uses the route's preferred source.
        let src = if self.listen.ip().is_unspecified() {
            route
                .prefsrc
                .ok_or_else(|| "the route names no source address".to_string())?
        } else {
            frame::unmap_v4(self.listen).ip()
        };
        let nh = route.next_hop(dst);
        match nl.neigh_get(self.ifindex, nh) {
            Ok(Some(n)) if n.usable() => Ok(Hop {
                mac: n.mac,
                src,
                via: route.gateway,
                confirmed: n.confirmed(),
            }),
            Ok(_) => Err(format!("no neighbour entry for next hop {nh} yet")),
            Err(e) => Err(format!("neighbour lookup for {nh}: {e}")),
        }
    }

    /// The next hop for `dst`, looked up at most every [`HOP_TTL`] (or
    /// [`HOP_RETRY`] while unresolved). `None`: use the kernel socket.
    fn next_hop(&mut self, dst: IpAddr, now: Instant) -> Option<Hop> {
        let stale = match self.hops.get(&dst) {
            None => true,
            Some(e) => {
                let ttl = if e.hop.is_ok() { HOP_TTL } else { HOP_RETRY };
                now.duration_since(e.checked) >= ttl
            }
        };
        if stale {
            let hop = self.resolve(dst);
            let prev = self.hops.get(&dst).map(|e| e.hop.clone());
            let changed = match (&prev, &hop) {
                (Some(Ok(a)), Ok(b)) => a.mac != b.mac || a.src != b.src || a.via != b.via,
                (Some(Err(_)), Err(_)) => false,
                _ => true,
            };
            if changed {
                self.events.push(match &hop {
                    Ok(h) => NextHopEvent::Resolved {
                        dst,
                        via: h.via,
                        mac: h.mac,
                        src: h.src,
                    },
                    Err(reason) => NextHopEvent::Unresolved {
                        dst,
                        reason: reason.clone(),
                    },
                });
            }
            let kernel_once = matches!(&hop, Ok(h) if !h.confirmed);
            if self.hops.len() >= MAX_HOPS && !self.hops.contains_key(&dst) {
                self.hops.clear();
            }
            self.hops.insert(
                dst,
                HopEntry {
                    hop,
                    checked: now,
                    kernel_once,
                },
            );
        }
        let e = self.hops.get_mut(&dst)?;
        if e.kernel_once {
            e.kernel_once = false;
            return None;
        }
        e.hop.clone().ok()
    }

    /// Send `tx`: on the AF_XDP socket where the next hop is known and the
    /// frame fits, on the kernel socket `fallback_fd` otherwise. Leaves `tx`
    /// empty with its buffers in `gso.recycle`, as [`crate::poll::flush_tx`]
    /// does.
    pub fn send(
        &mut self,
        tx: &mut Vec<EgressDatagram>,
        fallback_fd: RawFd,
        gso: &mut GsoScratch,
    ) -> io::Result<()> {
        if tx.is_empty() {
            return Ok(());
        }
        if self.queues.is_empty() {
            self.counters
                .tx_kernel
                .fetch_add(tx.len() as u64, Ordering::Relaxed);
            return crate::poll::flush_tx(fallback_fd, tx, gso);
        }
        let now = Instant::now();
        let mut fallback = std::mem::take(&mut self.fallback);
        let (mut sent, mut bytes, mut full) = (0u64, 0u64, 0u64);
        for mut dg in tx.drain(..) {
            let dst = frame::unmap_v4(dg.dst);
            let ipv6 = dst.is_ipv6();
            let flen = frame::frame_overhead(ipv6) + dg.bytes.len();
            let fits =
                flen - frame::ETH_HLEN <= self.if_mtu && flen <= self.queues[0].umem.chunk_size();
            let hop = if fits {
                self.next_hop(dst.ip(), now)
            } else {
                None
            };
            let Some(hop) = hop.filter(|h| h.src.is_ipv6() == ipv6) else {
                fallback.push(dg);
                continue;
            };
            let addrs = FrameAddrs {
                dst_mac: hop.mac,
                src_mac: self.src_mac,
                src: SocketAddr::new(hop.src, self.listen.port()),
                dst,
            };
            self.ip_id = self.ip_id.wrapping_add(1);
            let id = self.ip_id;
            let payload = &dg.bytes;
            let staged = self.queues[0]
                .stage_tx(|buf| frame::build_udp_frame(buf, &addrs, payload, id).ok());
            if staged {
                sent += 1;
                bytes += dg.bytes.len() as u64;
                dg.bytes.clear();
                if gso.recycle.len() < 512 {
                    gso.recycle.push(dg);
                }
            } else {
                full += 1;
                fallback.push(dg);
            }
        }
        let res = self.queues[0].submit_tx();
        let c = &self.counters;
        c.tx_packets.fetch_add(sent, Ordering::Relaxed);
        c.tx_bytes.fetch_add(bytes, Ordering::Relaxed);
        if full > 0 {
            c.tx_ring_full.fetch_add(full, Ordering::Relaxed);
        }
        let kres = if fallback.is_empty() {
            Ok(())
        } else {
            c.tx_kernel
                .fetch_add(fallback.len() as u64, Ordering::Relaxed);
            crate::poll::flush_tx(fallback_fd, &mut fallback, gso)
        };
        self.fallback = fallback;
        res.and(kres)
    }

    /// Return completed TX chunks; call once per loop iteration so the pool
    /// refills even when nothing is being sent.
    pub fn reap(&mut self) {
        for q in &mut self.queues {
            q.reap_completions();
        }
    }
}

/// Everything [`open_xdp_data_path`] set up.
pub struct XdpDataPath {
    /// One entry per shard; a shard with no queue gets a path with no sockets.
    pub paths: Vec<XdpPath>,
    /// The attached redirect program; dropping it detaches the program.
    pub filter: crate::bpf::XdpRedirectFilter,
    /// Bind mode of the sockets (copy or zero-copy).
    pub bound_mode: XskBindMode,
    /// RX queues on the interface (every one has a socket).
    pub queues: u32,
    /// Counters shared by every shard.
    pub counters: Arc<XdpCounters>,
    /// UMEM chunks per socket and chunk size.
    pub cfg: XskQueueConfig,
}

/// Bind one AF_XDP socket per RX queue of `ifname`, give queue `q` to shard
/// `q % shards`, then attach the redirect program for `listen`'s port.
///
/// Every queue gets a socket, so the NIC's RSS cannot steer a datagram to a
/// queue nobody reads; a queue missing from the map would still pass its
/// packets to the kernel stack (`XDP_PASS`), where the shards' kernel sockets
/// pick them up. `attach_flags` is an `XDP_FLAGS_*` mode (0: native, then
/// generic).
pub fn open_xdp_data_path(
    ifname: &str,
    shards: usize,
    mode: Option<&str>,
    attach_flags: u32,
    listen: SocketAddr,
    cfg: XskQueueConfig,
) -> io::Result<XdpDataPath> {
    let shards = shards.max(1);
    // Queues in use, from ethtool; a driver that reports no channels gets one
    // socket on queue 0, and the redirect passes the other queues' packets to
    // the kernel socket.
    let queues = nexthop::rx_queues_in_use(ifname)?.unwrap_or(1);
    let counters = Arc::new(XdpCounters::new(shards));
    let mut per_shard: Vec<Vec<XskQueue>> = (0..shards).map(|_| Vec::new()).collect();
    let mut queue_fds = Vec::with_capacity(queues as usize);
    let mut bound_mode = XskBindMode::Copy;
    for q in 0..queues {
        let xq = XskQueue::open(ifname, q, mode, cfg)
            .map_err(|e| io::Error::new(e.kind(), format!("queue {q}: {e}")))?;
        bound_mode = xq.mode();
        queue_fds.push((q, xq.fd()));
        per_shard[q as usize % shards].push(xq);
    }
    let max_frame = u32::try_from(cfg.max_rx_frame()).unwrap_or(u32::MAX);
    let filter = crate::bpf::XdpRedirectFilter::try_attach(
        ifname,
        listen.port(),
        &queue_fds,
        attach_flags,
        max_frame,
    )?;
    let paths = per_shard
        .into_iter()
        .enumerate()
        .map(|(s, qs)| XdpPath::new(qs, ifname, listen, Arc::clone(&counters), s))
        .collect::<io::Result<Vec<_>>>()?;
    Ok(XdpDataPath {
        paths,
        filter,
        bound_mode,
        queues,
        counters,
        cfg,
    })
}
