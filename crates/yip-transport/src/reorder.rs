//! Flow-aware ingress micro-reorder buffer.
//!
//! Absorbs network jitter, packet reordering and repair latency by holding
//! out-of-order TCP segments per 4-tuple until the gap in front of them fills,
//! then delivering contiguous runs in strictly monotonic sequence order.
//!
//! A gap that outlives the hold is let through alone: what follows it goes out up
//! to the next gap, which keeps its own hold. The inner sender, in recovery, may
//! take segments still held here for lost, so a later gap can cost a few
//! retransmissions; releasing everything would surface every gap behind the first,
//! thousands of them on a fast lossy path.
//!
//! Storage grows with use. Once buffers have been allocated they are recycled,
//! so steady-state processing performs no dynamic allocation.

use std::collections::VecDeque;

use crate::classify::FlowKey;

/// Maximum number of out-of-order slots buffered per flow.
///
/// Holding a gap open for one repair round trip means buffering everything that
/// arrives meanwhile. This covers 1 Gbit/s of 1400-byte packets for ~360 ms, a
/// round trip with a full queue ahead of it.
pub const MAX_FLOW_REORDER_SLOTS: usize = 32_768;

/// Maximum number of slots buffered across all flows, bounding memory to about
/// `MAX_HELD_SLOTS * MAX_SLOT_PACKET_LEN` (64 MiB) per tunnel session.
pub const MAX_HELD_SLOTS: usize = 32_768;

/// Buffers allocated when a session first carries TCP, so light reordering
/// never allocates. Not at construction: most sessions in a large mesh are
/// idle and should not hold them.
const PREALLOCATED_BUFFERS: usize = 32;

/// Idle buffers kept for reuse; the rest are freed after a burst drains.
const MAX_IDLE_BUFFERS: usize = 2_048;

/// Maximum number of concurrent flows actively tracked in the reorder table.
pub const MAX_CONCURRENT_TRACKED_FLOWS: usize = 16;

/// Maximum packet size in bytes that can be held in an individual reorder slot.
pub const MAX_SLOT_PACKET_LEN: usize = 2048;

/// Standard IEEE 802.3 Ethernet frame header length in bytes.
pub const ETHERNET_HEADER_LEN: usize = 14;

/// Default micro-reorder eviction deadline in milliseconds for typical network paths.
pub const DEFAULT_REORDER_DEADLINE_MS: u64 = 25;

const EMPTY_FLOW_KEY: FlowKey = FlowKey {
    src: [0u8; 16],
    dst: [0u8; 16],
    src_port: 0,
    dst_port: 0,
    proto: 0,
};

/// An individual buffered packet slot.
#[derive(Clone, Debug, Default)]
pub struct ReorderSlot {
    /// Starting TCP sequence number of the buffered packet.
    pub seq: u32,
    /// TCP sequence length (payload len + SYN/FIN) for sequence tracking.
    pub seg_len: u32,
    /// Total packet length stored in `data`.
    pub len: u16,
    /// Whether this slot currently holds a valid packet.
    pub valid: bool,
    /// When the packet was buffered.
    pub arrival_ms: u64,
    /// The raw packet.
    pub data: Vec<u8>,
}

/// State tracking for a single TCP directional flow.
#[derive(Debug)]
pub struct FlowReorderState {
    /// 5-tuple identifying this flow.
    pub key: FlowKey,
    /// Next expected TCP sequence number for in-order delivery.
    pub expected_seq: u32,
    /// Timestamp in milliseconds when the gap at `expected_seq` is given up on
    /// (0 when nothing is buffered).
    pub deadline_ms: u64,
    /// Timestamp in milliseconds when this flow was last observed.
    pub last_seen_ms: u64,
    /// Whether sequence tracking has been initialized for this flow.
    pub initialized: bool,
    /// Buffered out-of-order packets, in ascending sequence order.
    pub slots: VecDeque<ReorderSlot>,
    /// Number of valid slots currently held for this flow.
    pub slot_count: usize,
    /// Packets from behind `expected_seq` (the sender's retransmissions of gaps
    /// already let through), kept until what was held when they came has gone.
    deferred: VecDeque<Vec<u8>>,
    /// Sequence `expected_seq` must reach before `deferred` goes out.
    defer_until: u32,
}

impl FlowReorderState {
    pub const fn new() -> Self {
        Self {
            key: EMPTY_FLOW_KEY,
            expected_seq: 0,
            deadline_ms: 0,
            last_seen_ms: 0,
            initialized: false,
            slots: VecDeque::new(),
            slot_count: 0,
            deferred: VecDeque::new(),
            defer_until: 0,
        }
    }

    /// Reset all state and invalidate all buffered slots.
    pub fn reset(&mut self) {
        self.initialized = false;
        self.clear_slots();
    }

    fn clear_slots(&mut self) {
        self.deferred.clear();
        self.slots.clear();
        self.slot_count = 0;
        self.deadline_ms = 0;
    }

    /// Index at which a packet starting at `seq` keeps `slots` ordered, or `Err`
    /// if one is already buffered there.
    fn insert_position(&self, seq: u32) -> Result<usize, ()> {
        let idx = self.slots.partition_point(|s| seq_before(s.seq, seq));
        match self.slots.get(idx) {
            Some(s) if s.seq == seq => Err(()),
            _ => Ok(idx),
        }
    }

    /// Set the deadline for the gap in front of the first buffered packet.
    fn arm(&mut self, hold_ms: u64) {
        let first = self.slots.front();
        self.deadline_ms = first.map_or(0, |s| s.arrival_ms.saturating_add(hold_ms));
    }
}

impl Default for FlowReorderState {
    fn default() -> Self {
        Self::new()
    }
}

/// Recycled packet buffers.
#[derive(Debug)]
struct BufferPool {
    idle: Vec<Vec<u8>>,
    warmed: bool,
}

impl BufferPool {
    /// Starts empty; [`warm`](Self::warm) fills it on first use.
    fn new() -> Self {
        Self {
            idle: Vec::new(),
            warmed: false,
        }
    }

    /// Allocate the up-front buffers once. Returns true the first time.
    fn warm(&mut self) -> bool {
        if self.warmed {
            return false;
        }
        self.warmed = true;
        self.idle.reserve(PREALLOCATED_BUFFERS);
        self.idle
            .extend((0..PREALLOCATED_BUFFERS).map(|_| Vec::with_capacity(MAX_SLOT_PACKET_LEN)));
        true
    }

    fn take(&mut self, packet: &[u8]) -> Vec<u8> {
        let mut buf = self
            .idle
            .pop()
            .unwrap_or_else(|| Vec::with_capacity(MAX_SLOT_PACKET_LEN));
        buf.clear();
        buf.extend_from_slice(packet);
        buf
    }

    fn put(&mut self, buf: Vec<u8>) {
        if self.idle.len() < MAX_IDLE_BUFFERS {
            self.idle.push(buf);
        }
    }
}

/// Result outcome of processing an ingress packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReorderOutcome {
    /// Packet bypassed reordering directly (e.g. non-TCP, control flags, empty payload).
    Bypassed,
    /// Packet was emitted in sequence (and optionally drained buffered slots).
    InOrder,
    /// Packet was buffered awaiting missing sequence numbers.
    Buffered,
    /// Packet triggered a buffer flush or eviction.
    Flushed,
    /// Duplicate or stale packet.
    Duplicate,
}

/// Returns true if sequence number `s1` is strictly after `s2` in RFC 793 wrapping arithmetic.
#[inline]
pub fn seq_after(s1: u32, s2: u32) -> bool {
    (s1.wrapping_sub(s2) as i32) > 0
}

/// Returns true if sequence number `s1` is strictly before `s2` in RFC 793 wrapping arithmetic.
#[inline]
pub fn seq_before(s1: u32, s2: u32) -> bool {
    (s1.wrapping_sub(s2) as i32) < 0
}

/// Returns true if sequence number `s1` is greater than or equal to `s2`.
#[inline]
pub fn seq_geq(s1: u32, s2: u32) -> bool {
    (s1.wrapping_sub(s2) as i32) >= 0
}

/// Returns true if sequence number `s1` is less than or equal to `s2`.
#[inline]
pub fn seq_leq(s1: u32, s2: u32) -> bool {
    (s1.wrapping_sub(s2) as i32) <= 0
}

struct ParsedTcp {
    key: FlowKey,
    seq: u32,
    payload_len: usize,
    seg_len: u32,
    syn: bool,
    rst: bool,
    fin: bool,
}

fn parse_tcp(packet: &[u8], l2: bool) -> Option<ParsedTcp> {
    let ip = if l2 {
        let ethertype = u16::from_be_bytes([*packet.get(12)?, *packet.get(13)?]);
        match ethertype {
            0x0800 | 0x86DD => packet.get(ETHERNET_HEADER_LEN..)?,
            _ => return None,
        }
    } else {
        packet
    };

    let version = ip.first()? >> 4;
    let (proto, tcp_bytes, src, dst) = match version {
        4 => {
            let ihl_byte = *ip.first()?;
            let ihl = usize::from(ihl_byte & 0x0F) * 4;
            if ihl < 20 {
                return None;
            }
            let ip_header = ip.get(..ihl)?;
            let total_len = u16::from_be_bytes([ip_header[2], ip_header[3]]) as usize;
            let ip_packet = if total_len != 0 {
                ip.get(..total_len)?
            } else {
                ip
            };
            let tcp_slice = ip_packet.get(ihl..)?;
            let proto = ip_header[9];
            let mut src = [0u8; 16];
            let mut dst = [0u8; 16];
            src[..4].copy_from_slice(&ip_header[12..16]);
            dst[..4].copy_from_slice(&ip_header[16..20]);
            (proto, tcp_slice, src, dst)
        }
        6 => {
            let ip_header = ip.get(..40)?;
            let payload_len_field = u16::from_be_bytes([ip_header[4], ip_header[5]]) as usize;
            let next_hdr = ip_header[6];
            let ip_packet = if payload_len_field != 0 {
                let total = 40 + payload_len_field;
                ip.get(..total)?
            } else {
                ip
            };
            let tcp_slice = ip_packet.get(40..)?;
            let mut src = [0u8; 16];
            let mut dst = [0u8; 16];
            src.copy_from_slice(&ip_header[8..24]);
            dst.copy_from_slice(&ip_header[24..40]);
            (next_hdr, tcp_slice, src, dst)
        }
        _ => return None,
    };

    if proto != 6 {
        return None;
    }

    let tcp_header = tcp_bytes.get(..20)?;
    let src_port = u16::from_be_bytes([tcp_header[0], tcp_header[1]]);
    let dst_port = u16::from_be_bytes([tcp_header[2], tcp_header[3]]);
    let seq = u32::from_be_bytes([tcp_header[4], tcp_header[5], tcp_header[6], tcp_header[7]]);
    let data_offset = usize::from(tcp_header[12] >> 4) * 4;
    if data_offset < 20 {
        return None;
    }
    let tcp_full_header = tcp_bytes.get(..data_offset)?;
    let flags = tcp_full_header[13];
    let fin = (flags & 0x01) != 0;
    let syn = (flags & 0x02) != 0;
    let rst = (flags & 0x04) != 0;
    let payload_len = tcp_bytes.len() - data_offset;
    let fin_advance: u32 = if fin { 1 } else { 0 };
    let seg_len = (payload_len as u32) + fin_advance;

    Some(ParsedTcp {
        key: FlowKey {
            src,
            dst,
            src_port,
            dst_port,
            proto: 6,
        },
        seq,
        payload_len,
        seg_len,
        syn,
        rst,
        fin,
    })
}

/// Emit the first buffered packet and advance past it.
fn emit_front<F>(flow: &mut FlowReorderState, pool: &mut BufferPool, emit: &mut F)
where
    F: FnMut(&[u8]),
{
    let Some(slot) = flow.slots.pop_front() else {
        return;
    };
    flow.slot_count = flow.slots.len();
    emit(&slot.data);
    let slot_end = slot.seq.wrapping_add(slot.seg_len);
    if seq_after(slot_end, flow.expected_seq) {
        flow.expected_seq = slot_end;
    }
    pool.put(slot.data);
}

/// Emit buffered packets up to the next gap.
fn drain_contiguous_slots<F>(
    flow: &mut FlowReorderState,
    pool: &mut BufferPool,
    hold_ms: u64,
    emit: &mut F,
) where
    F: FnMut(&[u8]),
{
    for _ in 0..flow.slots.len() {
        match flow.slots.front() {
            Some(s) if seq_leq(s.seq, flow.expected_seq) => emit_front(flow, pool, emit),
            _ => break,
        }
    }
    flow.arm(hold_ms);
    release_deferred(flow, pool, emit);
}

/// Let deferred retransmissions out once the data held ahead of them has gone.
fn release_deferred<F>(flow: &mut FlowReorderState, pool: &mut BufferPool, emit: &mut F)
where
    F: FnMut(&[u8]),
{
    if flow.deferred.is_empty()
        || !(flow.slots.is_empty() || !seq_before(flow.expected_seq, flow.defer_until))
    {
        return;
    }
    while let Some(buf) = flow.deferred.pop_front() {
        emit(&buf);
        pool.put(buf);
    }
}

/// Surface each gap whose hold has run out. Returns the packets emitted.
fn flush_expired<F>(
    flow: &mut FlowReorderState,
    pool: &mut BufferPool,
    hold_ms: u64,
    now_ms: u64,
    emit: &mut F,
) -> usize
where
    F: FnMut(&[u8]),
{
    let mut flushed = 0;
    // At most one gap per packet held.
    for _ in 0..flow.slots.len() {
        if flow.deadline_ms == 0 || now_ms < flow.deadline_ms {
            break;
        }
        flushed += surface_gap(flow, pool, hold_ms, emit);
    }
    flushed
}

/// Let the first gap through: emit what is buffered up to the next one, which
/// keeps its own hold. Releasing the rest too would turn one late repair into as
/// many losses as there are gaps behind it. Returns the packets emitted.
fn surface_gap<F>(
    flow: &mut FlowReorderState,
    pool: &mut BufferPool,
    hold_ms: u64,
    emit: &mut F,
) -> usize
where
    F: FnMut(&[u8]),
{
    let held = flow.slots.len();
    if let Some(first) = flow.slots.front() {
        flow.expected_seq = first.seq;
    }
    drain_contiguous_slots(flow, pool, hold_ms, emit);
    held - flow.slots.len()
}

/// Emit everything a flow has buffered, gaps and all.
fn flush_all<F>(flow: &mut FlowReorderState, pool: &mut BufferPool, emit: &mut F) -> usize
where
    F: FnMut(&[u8]),
{
    let flushed = flow.slots.len();
    for _ in 0..flushed {
        emit_front(flow, pool, emit);
    }
    release_deferred(flow, pool, emit);
    flow.deadline_ms = 0;
    flushed
}

/// Zero-allocation flow-aware micro-reorder buffer.
pub struct ReorderBuffer {
    micro_deadline_ms: u64,
    flows: Box<[FlowReorderState; MAX_CONCURRENT_TRACKED_FLOWS]>,
    pool: BufferPool,
}

impl ReorderBuffer {
    /// Create a new reorder buffer with the specified eviction deadline in milliseconds.
    pub fn new(micro_deadline_ms: u64) -> Self {
        let flows: Vec<FlowReorderState> = (0..MAX_CONCURRENT_TRACKED_FLOWS)
            .map(|_| FlowReorderState::new())
            .collect();
        let flows = flows
            .into_boxed_slice()
            .try_into()
            .unwrap_or_else(|_| panic!("size mismatch"));
        Self {
            micro_deadline_ms: micro_deadline_ms.max(1),
            flows,
            pool: BufferPool::new(),
        }
    }

    /// Return the active micro-reorder eviction deadline in milliseconds.
    #[inline]
    pub fn deadline_ms(&self) -> u64 {
        self.micro_deadline_ms
    }

    /// Dynamically update the micro-reorder eviction deadline in milliseconds.
    /// Applies to packets already buffered as well.
    #[inline]
    pub fn set_deadline_ms(&mut self, deadline_ms: u64) {
        let hold_ms = deadline_ms.max(1);
        if hold_ms == self.micro_deadline_ms {
            return;
        }
        self.micro_deadline_ms = hold_ms;
        for flow in self.flows.iter_mut() {
            flow.arm(hold_ms);
        }
    }

    /// Packets currently buffered across all flows.
    pub fn held(&self) -> usize {
        self.flows
            .iter()
            .map(|f| f.slot_count + f.deferred.len())
            .sum()
    }

    fn find_or_create_flow<F>(&mut self, key: &FlowKey, now_ms: u64, emit: &mut F) -> usize
    where
        F: FnMut(&[u8]),
    {
        // 1. Look for matching initialized flow
        for (i, flow) in self.flows.iter_mut().enumerate() {
            if flow.initialized && flow.key == *key {
                flow.last_seen_ms = now_ms;
                return i;
            }
        }

        // 2. Look for an unused slot
        for (i, flow) in self.flows.iter_mut().enumerate() {
            if !flow.initialized {
                flow.key = key.clone();
                flow.last_seen_ms = now_ms;
                flow.expected_seq = 0;
                flow.clear_slots();
                return i;
            }
        }

        // 3. Table full: evict strictly oldest LRU flow (lowest index wins ties)
        let mut lru_idx = 0;
        let mut min_last_seen = self.flows[0].last_seen_ms;
        for (idx, f) in self.flows.iter().enumerate().skip(1) {
            if f.last_seen_ms < min_last_seen {
                min_last_seen = f.last_seen_ms;
                lru_idx = idx;
            }
        }

        let flow = &mut self.flows[lru_idx];
        flush_all(flow, &mut self.pool, emit);
        flow.key = key.clone();
        flow.initialized = false;
        flow.last_seen_ms = now_ms;
        flow.expected_seq = 0;
        flow.clear_slots();
        lru_idx
    }

    /// Process an ingress packet through the reorder buffer.
    ///
    /// Packets that arrive in order or cannot be reordered are passed to `emit` immediately.
    /// Out-of-order packets are buffered until missing packets arrive or the deadline expires.
    pub fn process<F>(
        &mut self,
        packet: &[u8],
        l2: bool,
        now_ms: u64,
        mut emit: F,
    ) -> ReorderOutcome
    where
        F: FnMut(&[u8]),
    {
        let Some(parsed) = parse_tcp(packet, l2) else {
            emit(packet);
            return ReorderOutcome::Bypassed;
        };
        // First TCP packet of this session: allocate the reorder buffers now
        // rather than for every idle session in the mesh.
        if self.pool.warm() {
            for flow in self.flows.iter_mut() {
                flow.slots.reserve(PREALLOCATED_BUFFERS);
            }
        }

        // TCP RST resets matching flow and bypasses
        if parsed.rst {
            for flow in self.flows.iter_mut() {
                if flow.initialized && flow.key == parsed.key {
                    flow.reset();
                    break;
                }
            }
            emit(packet);
            return ReorderOutcome::Bypassed;
        }

        // TCP SYN initializes/updates sequence and bypasses
        if parsed.syn {
            let flow_idx = self.find_or_create_flow(&parsed.key, now_ms, &mut emit);
            let flow = &mut self.flows[flow_idx];
            flow.expected_seq = parsed.seq.wrapping_add(1);
            flow.initialized = true;
            flow.clear_slots();
            emit(packet);
            return ReorderOutcome::Bypassed;
        }

        // Pure ACK (no payload and no FIN) bypasses reordering
        if parsed.payload_len == 0 && !parsed.fin {
            emit(packet);
            return ReorderOutcome::Bypassed;
        }

        let flow_idx = self.find_or_create_flow(&parsed.key, now_ms, &mut emit);
        let hold_ms = self.micro_deadline_ms;
        let table_full = self.held() >= MAX_HELD_SLOTS;
        let pool = &mut self.pool;
        let flow = &mut self.flows[flow_idx];
        let seq_end = parsed.seq.wrapping_add(parsed.seg_len);

        // Uninitialized flow: initialize with this packet's sequence range
        if !flow.initialized {
            flow.expected_seq = seq_end;
            flow.initialized = true;
            flow.last_seen_ms = now_ms;
            emit(packet);
            return ReorderOutcome::InOrder;
        }

        flow.last_seen_ms = now_ms;

        // In-order packet
        if parsed.seq == flow.expected_seq {
            emit(packet);
            flow.expected_seq = seq_end;
            drain_contiguous_slots(flow, pool, hold_ms, &mut emit);
            return ReorderOutcome::InOrder;
        }

        // Out-of-order gap in the future
        if seq_after(parsed.seq, flow.expected_seq) {
            let mut outcome = ReorderOutcome::Buffered;
            if table_full || flow.slot_count >= MAX_FLOW_REORDER_SLOTS {
                if surface_gap(flow, pool, hold_ms, &mut emit) == 0 {
                    // Other flows hold it all: there is no room for this one.
                    flow.expected_seq = seq_end;
                    emit(packet);
                    return ReorderOutcome::Flushed;
                }
                outcome = ReorderOutcome::Flushed;
            } else if flush_expired(flow, pool, hold_ms, now_ms, &mut emit) > 0 {
                outcome = ReorderOutcome::Flushed;
            }

            // Giving up on a gap may have moved `expected_seq` up to or past us.
            if seq_leq(parsed.seq, flow.expected_seq) {
                emit(packet);
                if seq_after(seq_end, flow.expected_seq) {
                    flow.expected_seq = seq_end;
                }
                drain_contiguous_slots(flow, pool, hold_ms, &mut emit);
                return outcome;
            }

            let Some(len) = u16::try_from(packet.len())
                .ok()
                .filter(|_| packet.len() <= MAX_SLOT_PACKET_LEN)
            else {
                // Too big to hold: it goes out now, and what preceded it with it.
                flush_all(flow, pool, &mut emit);
                emit(packet);
                if seq_after(seq_end, flow.expected_seq) {
                    flow.expected_seq = seq_end;
                }
                return ReorderOutcome::Bypassed;
            };
            let Ok(idx) = flow.insert_position(parsed.seq) else {
                return ReorderOutcome::Duplicate;
            };
            flow.slots.insert(
                idx,
                ReorderSlot {
                    seq: parsed.seq,
                    seg_len: parsed.seg_len,
                    len,
                    valid: true,
                    arrival_ms: now_ms,
                    data: pool.take(packet),
                },
            );
            flow.slot_count = flow.slots.len();
            // A packet landing ahead of the first one narrows the same gap; it
            // must not restart the clock on it.
            if flow.deadline_ms == 0 {
                flow.arm(hold_ms);
            }
            return outcome;
        }

        // Retransmitted / duplicate / old packet. Overtaking what is held would
        // show the sender a packet it sent just now arriving before thousands it
        // sent earlier, and it would take all of those for lost.
        if !seq_after(seq_end, flow.expected_seq)
            && packet.len() <= MAX_SLOT_PACKET_LEN
            && !table_full
        {
            if let Some(last) = flow.slots.back() {
                let end = last.seq.wrapping_add(last.seg_len);
                if flow.deferred.is_empty() || seq_after(end, flow.defer_until) {
                    flow.defer_until = end;
                }
                flow.deferred.push_back(pool.take(packet));
                return ReorderOutcome::Buffered;
            }
        }
        emit(packet);
        if seq_after(seq_end, flow.expected_seq) {
            flow.expected_seq = seq_end;
            drain_contiguous_slots(flow, pool, hold_ms, &mut emit);
            return ReorderOutcome::InOrder;
        }
        ReorderOutcome::Duplicate
    }

    /// Check all active flows for expired reorder deadlines and release what
    /// was held behind them.
    ///
    /// Returns the total number of packets flushed.
    pub fn poll_timeouts<F>(&mut self, now_ms: u64, mut emit: F) -> usize
    where
        F: FnMut(&[u8]),
    {
        let hold_ms = self.micro_deadline_ms;
        let mut total_flushed = 0;
        for flow in self.flows.iter_mut().filter(|f| f.initialized) {
            total_flushed += flush_expired(flow, &mut self.pool, hold_ms, now_ms, &mut emit);
        }
        total_flushed
    }
}

impl Default for ReorderBuffer {
    fn default() -> Self {
        Self::new(DEFAULT_REORDER_DEADLINE_MS)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reorder_buffers_are_allocated_on_the_first_tcp_packet_only() {
        let mut buf = ReorderBuffer::new(DEFAULT_REORDER_DEADLINE_MS);
        assert!(buf.pool.idle.is_empty());
        assert!(buf.flows.iter().all(|f| f.slots.capacity() == 0));
        // Not TCP: still nothing.
        buf.process(&[0u8; 20], false, 1, |_| {});
        assert!(buf.pool.idle.is_empty());
        let mut tcp = vec![0u8; 40];
        tcp[0] = 0x45;
        tcp[2..4].copy_from_slice(&40u16.to_be_bytes());
        tcp[9] = 6;
        tcp[32] = 0x50;
        tcp[33] = 0x10;
        buf.process(&tcp, false, 2, |_| {});
        assert_eq!(buf.pool.idle.len(), PREALLOCATED_BUFFERS);
        assert!(buf
            .flows
            .iter()
            .all(|f| f.slots.capacity() >= PREALLOCATED_BUFFERS));
    }

    #[test]
    fn buffer_pool_reuses_buffers_up_to_its_limit() {
        let mut pool = BufferPool::new();
        assert_eq!(pool.idle.len(), 0, "starts empty");
        let cold = pool.take(b"cold");
        assert_eq!(cold, b"cold");
        assert!(cold.capacity() >= MAX_SLOT_PACKET_LEN);
        assert!(pool.warm(), "first warm allocates");
        assert!(!pool.warm(), "only once");
        assert_eq!(pool.idle.len(), PREALLOCATED_BUFFERS);
        let buf = pool.take(b"packet");
        assert_eq!(buf, b"packet");
        assert_eq!(pool.idle.len(), PREALLOCATED_BUFFERS - 1);
        pool.put(buf);
        assert_eq!(pool.idle.len(), PREALLOCATED_BUFFERS);
        for _ in 0..MAX_IDLE_BUFFERS {
            pool.put(Vec::new());
        }
        assert_eq!(pool.idle.len(), MAX_IDLE_BUFFERS);
    }
}
