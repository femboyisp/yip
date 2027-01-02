//! Systematic Reed–Solomon FEC (RS-v1, spec §3.2.1) for the transport. Encrypt-
//! then-FEC: one sealed ciphertext frame is the object, split into K source
//! symbols of `symbol_size` (last zero-padded) plus R repair symbols generated
//! under a `rs::Scheme` (P+Q for R<=2, Cauchy for R>=3). Each `Symbol` carries a
//! codec-tagged `payload_id = [0x01, idx_hi, idx_lo, scheme]`.
#![forbid(unsafe_code)]

use crate::rs;
use std::collections::VecDeque;

/// Maximum permitted object size for a single FEC-coded frame (256 KiB): bounds
/// the memory a forged symbol can cause the decoder to allocate.
const MAX_OBJECT_SIZE: u32 = 262_144;

/// Codec tag for RS-v1 in `payload_id[0]` (pre-slots RLC as 0x02).
pub const CODEC_RS_V1: u8 = 0x01;

/// Canonical `payload_id` for a single-symbol (`K == 1`, `symbol_index == 0`,
/// `scheme == 0`) RS-v1 frame.
pub const SINGLE_SYMBOL_PAYLOAD_ID: [u8; 4] = [CODEC_RS_V1, 0, 0, 0];

/// One wire-bound RS symbol plus the metadata the receiver needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Symbol {
    /// Which pipelined object this symbol belongs to.
    pub object_id: u16,
    /// The object's original ciphertext byte count (yields K = ceil(size/symbol_size)).
    pub object_size: u32,
    /// `[codec_tag, symbol_index_hi, symbol_index_lo, scheme]`.
    pub payload_id: [u8; 4],
    /// The symbol bytes (up to `symbol_size`, wire-trimmed on last source shard or when K=1).
    pub data: Vec<u8>,
}

impl Symbol {
    /// Whether this is a repair symbol (a copy or ARQ parity), not one of the
    /// object's `K` source symbols, read from the symbol alone: its index
    /// (`payload_id[1..3]`) against `K = ceil(object_size / len)`.
    ///
    /// Only the last source symbol is cut short, and a shorter length only
    /// makes `K` look larger, so a source symbol is never taken for repair. A
    /// repair symbol is full length, giving `K` exactly. The sender sets
    /// every field, so a sender can make any symbol look like repair; the
    /// caller must only ever use the answer to do less (see
    /// `LossDetector::on_seen_repair`).
    #[must_use]
    pub fn is_repair(&self) -> bool {
        is_repair_symbol(self.object_size, self.payload_id, self.data.len())
    }
}

/// [`Symbol::is_repair`] from its parts.
#[must_use]
pub fn is_repair_symbol(object_size: u32, payload_id: [u8; 4], len: usize) -> bool {
    let Ok(len) = u64::try_from(len) else {
        return false;
    };
    if len == 0 {
        return false;
    }
    let index = u64::from(u16::from_be_bytes([payload_id[1], payload_id[2]]));
    let k = u64::from(object_size).div_ceil(len).max(1);
    index >= k
}

/// Deterministically pin all source and repair symbols of an FEC object block
/// to a single worker shard to ensure Cauchy Reed-Solomon decoding remains hot in L1D cache.
pub fn shard_for_fec_symbol(conn_tag: u64, object_id: u16, num_shards: usize) -> usize {
    if num_shards <= 1 {
        return 0;
    }
    let mixed = conn_tag ^ ((object_id as u64).wrapping_mul(0x9e3779b97f4a7c15));
    #[expect(
        clippy::cast_possible_truncation,
        reason = "intentional low-bits hash truncation for shard selection"
    )]
    let idx = (mixed as usize) % num_shards;
    idx
}

/// Pack `[0x01, idx_be_hi, idx_be_lo, scheme]`.
fn pack_payload_id(symbol_index: u16, scheme: u8) -> [u8; 4] {
    let idx = symbol_index.to_be_bytes();
    [CODEC_RS_V1, idx[0], idx[1], scheme]
}

/// Return `(symbol_index, scheme)` if the codec tag is RS-v1 and the scheme id is
/// known, else `None`.
fn parse_payload_id(payload_id: &[u8; 4]) -> Option<(u16, rs::Scheme)> {
    if payload_id[0] != CODEC_RS_V1 {
        return None;
    }
    let scheme = rs::Scheme::from_u8(payload_id[3])?;
    Some((u16::from_be_bytes([payload_id[1], payload_id[2]]), scheme))
}

/// Number of source symbols for an object of `object_size` at `symbol_size`.
#[expect(
    clippy::expect_used,
    reason = "target pointer width is >= 32 bits so u32 always fits usize"
)]
fn source_count(object_size: u32, symbol_size: u16) -> usize {
    let size = usize::try_from(object_size).expect("object_size fits usize");
    let sym = usize::from(symbol_size);
    if sym == 0 {
        return 0;
    }
    size.div_ceil(sym)
}

/// Largest symbol the reassembler accepts. Symbol sizes are `u16` everywhere,
/// and a symbol rides in one datagram.
const MAX_SYMBOL_SIZE: usize = 65_535;

/// What one received symbol says about its object's layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Geometry {
    /// `k` source symbols of `sym` bytes (the last one shorter).
    Known { k: usize, sym: usize },
    /// The symbol may be the short last source symbol, so its length does not
    /// give the symbol size. A second symbol of the object settles it.
    Ambiguous,
}

/// Work out an object's layout from one of its symbols, the way the sender
/// cut it: the receiver's own symbol size plays no part, so two peers whose
/// PLPMTUD sits at different tiers still decode each other (#535).
///
/// Every symbol of a `K >= 2` object is `sym` bytes long except the last
/// source symbol (index `K - 1`), which carries the remainder. So:
/// - `len == object_size` is a `K == 1` object (a source or a repair copy);
/// - index 0 of a longer object is never the last source symbol;
/// - an index at or past `ceil(object_size / len)` is a repair symbol, since
///   the last source symbol's index is below that bound.
///
/// Anything else is [`Geometry::Ambiguous`]. Returns `None` for a length no
/// layout allows.
fn geometry_from_symbol(object_size: usize, index: usize, len: usize) -> Option<Geometry> {
    if len == 0 || len > object_size || len > MAX_SYMBOL_SIZE {
        return None;
    }
    if len == object_size {
        return Some(Geometry::Known { k: 1, sym: len });
    }
    let k = object_size.div_ceil(len);
    if index == 0 || index >= k {
        return (k < 255).then_some(Geometry::Known { k, sym: len });
    }
    Some(Geometry::Ambiguous)
}

/// Wire length of symbol `index` of an object of `object_size` bytes cut into
/// `k` source symbols of `sym` bytes.
fn expected_symbol_len(object_size: usize, k: usize, sym: usize, index: usize) -> Option<usize> {
    if index == k.checked_sub(1)? {
        object_size.checked_sub((k - 1).checked_mul(sym)?)
    } else {
        Some(object_size.min(sym))
    }
}

/// Default pre-allocated shard count in [`FecScratchArena`], matching the maximum
/// GF(256) codeword symbol count (K + R <= 255).
pub const DEFAULT_MAX_SHARDS: usize = 256;

/// Default pre-allocated maximum shard length in bytes in [`FecScratchArena`],
/// sizing each shard buffer to comfortably fit standard MTU envelopes (1500-2048 bytes).
pub const DEFAULT_MAX_SHARD_LEN: usize = 2048;

/// Reusable scratch arena for systematic and repair shard generation, eliminating
/// heap allocations on the packet transmit hotpath once initialized/warmed.
#[derive(Debug, Clone)]
pub struct FecScratchArena {
    /// Pre-allocated repair shard buffers.
    repair_shards: Vec<Vec<u8>>,
    /// Scratch buffer for zero-padding the last source shard when length is sub-symbol.
    last_source_pad: Vec<u8>,
    /// Pre-allocated symbol structs returned as a borrowed slice.
    symbols: Vec<Symbol>,
}

/// An empty arena that grows on first use to what the encoder needs (see
/// [`FecScratchArena::ensure_capacity`]) and then stays allocation-free.
/// Every session owns an encoder, so preallocating the 256-shard maximum
/// here cost about 1 MB per session even when FEC never encodes more than a
/// few shards; [`FecScratchArena::new`] still preallocates for callers that
/// want the worst case warm up front.
impl Default for FecScratchArena {
    fn default() -> Self {
        Self::with_capacity(0, 0)
    }
}

impl FecScratchArena {
    /// Create a new scratch arena pre-allocated with default capacity
    /// (256 shards of 2048 bytes each).
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_MAX_SHARDS, DEFAULT_MAX_SHARD_LEN)
    }

    /// Create a new scratch arena with specified maximum shard count and shard capacity.
    pub fn with_capacity(max_shards: usize, max_shard_len: usize) -> Self {
        let mut repair_shards = Vec::with_capacity(max_shards);
        let mut symbols = Vec::with_capacity(max_shards);
        for _ in 0..max_shards {
            repair_shards.push(vec![0u8; max_shard_len]);
            symbols.push(Symbol {
                object_id: 0,
                object_size: 0,
                payload_id: [0u8; 4],
                data: Vec::with_capacity(max_shard_len),
            });
        }
        Self {
            repair_shards,
            last_source_pad: vec![0u8; max_shard_len],
            symbols,
        }
    }

    /// Ensure internal shard buffers and symbols have sufficient capacity for `required_symbols`
    /// of length `shard_len`. Once warmed, this performs zero allocations.
    pub fn ensure_capacity(&mut self, required_symbols: usize, shard_len: usize) {
        if self.last_source_pad.len() < shard_len {
            self.last_source_pad.resize(shard_len, 0);
        }
        if self.repair_shards.len() < required_symbols {
            let additional = required_symbols - self.repair_shards.len();
            for _ in 0..additional {
                self.repair_shards.push(vec![0u8; shard_len]);
            }
        }
        for shard in &mut self.repair_shards[..required_symbols] {
            if shard.len() < shard_len {
                shard.resize(shard_len, 0);
            }
        }
        if self.symbols.len() < required_symbols {
            let additional = required_symbols - self.symbols.len();
            for _ in 0..additional {
                self.symbols.push(Symbol {
                    object_id: 0,
                    object_size: 0,
                    payload_id: [0u8; 4],
                    data: Vec::with_capacity(shard_len),
                });
            }
        }
        for sym in &mut self.symbols[..required_symbols] {
            if sym.data.capacity() < shard_len {
                sym.data.reserve(shard_len - sym.data.capacity());
            }
        }
    }

    /// Returns the pre-allocated symbols slice.
    pub fn symbols(&self) -> &[Symbol] {
        &self.symbols
    }

    /// Returns the allocated length of the internal repair shard buffers.
    pub fn repair_shard_capacity(&self) -> usize {
        self.repair_shards.first().map_or(0, |s| s.len())
    }
}

/// Encodes ciphertext frames into RS symbols, assigning monotonic object ids.
#[derive(Debug, Clone)]
pub struct FecEncoder {
    next_object_id: u16,
    stride: u16,
    symbols_encoded: u64,
    arena: FecScratchArena,
}

impl Default for FecEncoder {
    fn default() -> Self {
        Self {
            next_object_id: 1,
            stride: 1,
            symbols_encoded: 0,
            arena: FecScratchArena::default(),
        }
    }
}

impl FecEncoder {
    /// Create an encoder starting at object id 1 with a default scratch arena.
    /// Object id 0 is reserved as the no-fate sentinel for GSO.
    pub fn new() -> Self {
        Self::default()
    }

    /// Create an encoder with a custom-capacity scratch arena.
    pub fn with_arena_capacity(max_shards: usize, max_shard_len: usize) -> Self {
        Self {
            next_object_id: 1,
            stride: 1,
            symbols_encoded: 0,
            arena: FecScratchArena::with_capacity(max_shards, max_shard_len),
        }
    }

    /// Access the internal scratch arena.
    pub fn arena(&self) -> &FecScratchArena {
        &self.arena
    }

    /// Access the internal scratch arena mutably.
    pub fn arena_mut(&mut self) -> &mut FecScratchArena {
        &mut self.arena
    }

    /// Total count of FEC symbols produced by this encoder.
    pub fn symbols_encoded(&self) -> u64 {
        self.symbols_encoded
    }

    /// Reconfigure shard start object id and stride increment.
    /// Reserves object id 0 as the no-fate sentinel for GSO.
    pub fn set_shard(&mut self, shard_id: u16, num_shards: u16) {
        let stride = if num_shards == 0 { 1 } else { num_shards };
        self.next_object_id = if shard_id == 0 { stride } else { shard_id };
        self.stride = stride;
    }

    #[inline]
    pub(crate) fn advance_object_id(&mut self) -> u16 {
        let id = self.next_object_id;
        let mut next = self.next_object_id.wrapping_add(self.stride);
        if next == 0 {
            next = self.stride.max(1);
        }
        self.next_object_id = next;
        id
    }

    /// Encode one ciphertext frame into K source + `repair` repair symbols, returning
    /// an owned `Vec<Symbol>`.
    pub fn encode(
        &mut self,
        ciphertext: &[u8],
        params: crate::FlowParams,
        repair: u32,
    ) -> Vec<Symbol> {
        let object_id = self.advance_object_id();
        let syms = Self::build_with_arena(ciphertext, params, object_id, repair, &mut self.arena);
        self.symbols_encoded = self.symbols_encoded.saturating_add(syms.len() as u64);
        syms.to_vec()
    }

    /// Encode one ciphertext frame into K source + `repair` repair symbols directly using
    /// an external [`FecScratchArena`], returning a borrowed slice of symbols with zero
    /// heap allocations once warmed.
    pub fn encode_with_arena<'a>(
        &mut self,
        ciphertext: &[u8],
        params: crate::FlowParams,
        repair: u32,
        arena: &'a mut FecScratchArena,
    ) -> &'a [Symbol] {
        let object_id = self.advance_object_id();
        let syms = Self::build_with_arena(ciphertext, params, object_id, repair, arena);
        self.symbols_encoded = self.symbols_encoded.saturating_add(syms.len() as u64);
        syms
    }

    /// Alias for [`Self::encode_with_arena`] to write encoded symbols into `arena`.
    pub fn encode_into<'a>(
        &mut self,
        ciphertext: &[u8],
        params: crate::FlowParams,
        repair: u32,
        arena: &'a mut FecScratchArena,
    ) -> &'a [Symbol] {
        self.encode_with_arena(ciphertext, params, repair, arena)
    }

    /// Zero-allocation encode under an explicit `object_id` using an external [`FecScratchArena`].
    pub fn encode_with_id_arena<'a>(
        ciphertext: &[u8],
        params: crate::FlowParams,
        object_id: u16,
        repair: u32,
        arena: &'a mut FecScratchArena,
    ) -> &'a [Symbol] {
        Self::build_with_arena(ciphertext, params, object_id, repair, arena)
    }

    /// Zero-allocation encode using the encoder's internal scratch arena, returning a
    /// borrowed slice of symbols.
    pub fn encode_scratch(
        &mut self,
        ciphertext: &[u8],
        params: crate::FlowParams,
        repair: u32,
    ) -> &[Symbol] {
        let object_id = self.advance_object_id();
        let syms = Self::build_with_arena(ciphertext, params, object_id, repair, &mut self.arena);
        self.symbols_encoded = self.symbols_encoded.saturating_add(syms.len() as u64);
        syms
    }

    /// Re-encode `ciphertext` under an EXPLICIT `object_id` (ARQ retransmit),
    /// returning all K source symbols + `extra_repair` repair symbols at indices
    /// K..K+extra_repair-1. Both `encode` and `repair_with_id` select the scheme
    /// via `build_with_arena` from `(params.arq, r)`: an ARQ (retransmit-eligible) class
    /// always uses Cauchy, regardless of `r`, so a retransmit batch stays
    /// scheme-compatible with the original send and a receiver that got zero
    /// original symbols can reconstruct from this batch alone.
    pub fn repair_with_id(
        &mut self,
        ciphertext: &[u8],
        params: crate::FlowParams,
        object_id: u16,
        extra_repair: u32,
    ) -> Vec<Symbol> {
        let syms =
            Self::build_with_arena(ciphertext, params, object_id, extra_repair, &mut self.arena);
        self.symbols_encoded = self.symbols_encoded.saturating_add(syms.len() as u64);
        syms.to_vec()
    }

    /// Zero-allocation ARQ re-encode under an explicit `object_id` using an external [`FecScratchArena`].
    pub fn repair_with_id_with_arena<'a>(
        &mut self,
        ciphertext: &[u8],
        params: crate::FlowParams,
        object_id: u16,
        extra_repair: u32,
        arena: &'a mut FecScratchArena,
    ) -> &'a [Symbol] {
        let syms = Self::build_with_arena(ciphertext, params, object_id, extra_repair, arena);
        self.symbols_encoded = self.symbols_encoded.saturating_add(syms.len() as u64);
        syms
    }

    /// Alias for [`Self::repair_with_id_with_arena`].
    pub fn repair_with_id_into<'a>(
        &mut self,
        ciphertext: &[u8],
        params: crate::FlowParams,
        object_id: u16,
        extra_repair: u32,
        arena: &'a mut FecScratchArena,
    ) -> &'a [Symbol] {
        self.repair_with_id_with_arena(ciphertext, params, object_id, extra_repair, arena)
    }

    /// Shared encode: K source + R repair (R clamped to 255-K), K bounds enforced.
    fn build_with_arena<'a>(
        ciphertext: &[u8],
        params: crate::FlowParams,
        object_id: u16,
        repair: u32,
        arena: &'a mut FecScratchArena,
    ) -> &'a [Symbol] {
        let Ok(object_size) = u32::try_from(ciphertext.len()) else {
            return &[];
        };
        let sym = usize::from(params.symbol_size);
        if sym == 0 {
            return &[];
        }
        let k = source_count(object_size, params.symbol_size);
        // Guard: K==0 (empty frame) or K>=255 (no GF(256) codeword room) -> no symbols.
        if k == 0 || k >= 255 {
            return &[];
        }
        let max_repair = 255 - k;
        let r = usize::try_from(repair)
            .unwrap_or(max_repair)
            .min(max_repair);

        let scheme = if !params.arq && (r == 1 || r == 2) {
            rs::Scheme::Pq
        } else {
            rs::Scheme::Cauchy
        };
        let scheme_u8 = scheme.to_u8();

        let total_symbols = k + r;
        let shard_len = if k == 1 { ciphertext.len() } else { sym };
        arena.ensure_capacity(total_symbols, shard_len);

        if k == 1 {
            let sym_slot = &mut arena.symbols[0];
            sym_slot.object_id = object_id;
            sym_slot.object_size = object_size;
            sym_slot.payload_id = pack_payload_id(0, scheme_u8);
            sym_slot.data.clear();
            sym_slot.data.extend_from_slice(ciphertext);

            if r > 0 {
                let mut coefs = [0u8; 256];
                for (m, rep_slot) in arena.repair_shards[..r].iter_mut().enumerate() {
                    let rep = &mut rep_slot[..shard_len];
                    rep.fill(0);
                    rs::repair_row_into(scheme, 1, m, &mut coefs[..1]);
                    rs::mul_add_row(coefs[0], ciphertext, rep);

                    #[expect(clippy::expect_used, reason = "r <= 255 - k so 1 + m < 255")]
                    let idx = u16::try_from(1 + m).expect("1+m < 255");
                    let sym_slot = &mut arena.symbols[1 + m];
                    sym_slot.object_id = object_id;
                    sym_slot.object_size = object_size;
                    sym_slot.payload_id = pack_payload_id(idx, scheme_u8);
                    sym_slot.data.clear();
                    sym_slot.data.extend_from_slice(rep);
                }
            }
        } else {
            #[expect(clippy::expect_used, reason = "target pointer width is >= 32 bits")]
            let obj_len = usize::try_from(object_size).expect("fits usize");
            let last_source_len = obj_len - (k - 1) * sym;

            for i in 0..k {
                let slice = if i == k - 1 {
                    &ciphertext[(k - 1) * sym..]
                } else {
                    &ciphertext[i * sym..(i + 1) * sym]
                };
                let sym_slot = &mut arena.symbols[i];
                sym_slot.object_id = object_id;
                sym_slot.object_size = object_size;
                #[expect(clippy::expect_used, reason = "k < 255 so i fits u16")]
                let sym_idx = u16::try_from(i).expect("i < 255");
                sym_slot.payload_id = pack_payload_id(sym_idx, scheme_u8);
                sym_slot.data.clear();
                sym_slot.data.extend_from_slice(slice);
            }

            if r > 0 {
                if last_source_len < sym {
                    arena.last_source_pad[..last_source_len]
                        .copy_from_slice(&ciphertext[(k - 1) * sym..]);
                    arena.last_source_pad[last_source_len..sym].fill(0);
                }

                let mut coefs = [0u8; 256];
                for (m, rep_slot) in arena.repair_shards[..r].iter_mut().enumerate() {
                    let rep = &mut rep_slot[..sym];
                    rep.fill(0);
                    rs::repair_row_into(scheme, k, m, &mut coefs[..k]);

                    for i in 0..k {
                        let src_slice = if i < k - 1 {
                            &ciphertext[i * sym..(i + 1) * sym]
                        } else if last_source_len == sym {
                            &ciphertext[(k - 1) * sym..]
                        } else {
                            &arena.last_source_pad[..sym]
                        };
                        rs::mul_add_row(coefs[i], src_slice, rep);
                    }

                    #[expect(clippy::expect_used, reason = "k + r <= 255 so k + m < 255")]
                    let idx = u16::try_from(k + m).expect("k+m < 255");
                    let sym_slot = &mut arena.symbols[k + m];
                    sym_slot.object_id = object_id;
                    sym_slot.object_size = object_size;
                    sym_slot.payload_id = pack_payload_id(idx, scheme_u8);
                    sym_slot.data.clear();
                    sym_slot.data.extend_from_slice(rep);
                }
            }
        }

        &arena.symbols[..total_symbols]
    }
}

pub const BUCKET_WAYS: usize = 4;
pub const MAX_PROBE_BUCKETS: usize = 2;

/// State for an object currently being received and reassembled.
#[derive(Clone, Debug, PartialEq)]
pub struct ObjState {
    /// Pre-allocated buffer for the assembled object.
    pub payload: Vec<u8>,
    /// Bitset of received symbol indices (0..255).
    pub seen_mask: [u64; 4],
    /// Count of received source shards (symbol_index < k).
    pub source_count: usize,
    /// Total count of distinct shards received (source + repair).
    pub total_count: usize,
    /// Source symbol count, or `0` while the layout is still unknown: then the
    /// one symbol received so far sits at `payload[..shard_len]`, and its index
    /// is the only bit set in `seen_mask`.
    pub k: usize,
    pub shard_len: usize,
    pub object_size: u32,
    pub scheme: rs::Scheme,
    pub done: bool,
    pub expires_at_ms: u64,
    /// Repair shards (symbol_index >= k), stored only when packet loss occurs.
    pub repair_shards: Vec<(u16, Vec<u8>)>,
    /// Pre-allocated repair buffers for zero-allocation reassembly under loss.
    pub repair_pool: Vec<Vec<u8>>,
}

impl Default for ObjState {
    fn default() -> Self {
        Self {
            payload: Vec::new(),
            seen_mask: [0; 4],
            source_count: 0,
            total_count: 0,
            k: 1,
            shard_len: 0,
            object_size: 0,
            scheme: rs::Scheme::Pq,
            done: false,
            expires_at_ms: 0,
            repair_shards: Vec::new(),
            repair_pool: Vec::new(),
        }
    }
}

#[inline]
fn is_seen(seen_mask: &[u64; 4], idx: u16) -> bool {
    let u = idx as usize;
    if u >= 256 {
        return false;
    }
    (seen_mask[u / 64] & (1u64 << (u % 64))) != 0
}

#[inline]
fn mark_seen(seen_mask: &mut [u64; 4], idx: u16) {
    let u = idx as usize;
    if u < 256 {
        seen_mask[u / 64] |= 1u64 << (u % 64);
    }
}

#[inline]
pub fn hash_key(key: u64, mask: usize) -> usize {
    let mut x = key;
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d049bb133111eb);
    x ^= x >> 31;
    #[expect(
        clippy::cast_possible_truncation,
        reason = "intentional low-bits hash truncation masked by power-of-two table mask"
    )]
    let idx = (x as usize) & mask;
    idx
}

#[derive(Clone, Debug)]
pub struct SlotEntry {
    pub key: u64,
    pub generation: u64,
    pub state: ObjState,
}

#[derive(Clone, Debug, Default)]
pub struct Bucket {
    pub entries: [Option<SlotEntry>; BUCKET_WAYS],
}

/// Bounded slot-map table mapping `u64` keys to `ObjState`.
/// Uses power-of-two bounded collision buckets with generational tracking,
/// ensuring strictly bounded O(1) eviction, lookup, and removal without
/// backward-shift cascades and with zero dynamic heap allocations.
#[derive(Clone, Debug)]
pub struct ObjectTable {
    buckets: Vec<Bucket>,
    mask: usize,
    len: usize,
    capacity: usize,
    next_generation: u64,
    eviction_cursor: usize,
}

impl ObjectTable {
    /// Create a new circular ObjectTable bounded to `capacity` active entries.
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        let num_buckets = (cap * 2).next_power_of_two().max(16);
        Self::with_buckets(cap, num_buckets)
    }

    fn with_buckets(cap: usize, num_buckets: usize) -> Self {
        let mask = num_buckets - 1;
        let mut buckets = Vec::with_capacity(num_buckets);
        for _ in 0..num_buckets {
            buckets.push(Bucket::default());
        }
        Self {
            buckets,
            mask,
            len: 0,
            capacity: cap,
            next_generation: 1,
            eviction_cursor: 0,
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.len
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline]
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    #[inline]
    pub fn contains_key(&self, key: &u64) -> bool {
        self.find_slot(*key).is_some()
    }

    fn find_slot(&self, key: u64) -> Option<(usize, usize)> {
        let b0 = hash_key(key, self.mask);
        for probe in 0..MAX_PROBE_BUCKETS {
            let b_idx = (b0 + probe) & self.mask;
            for (way, entry) in self.buckets[b_idx].entries.iter().enumerate() {
                if let Some(entry) = entry {
                    if entry.key == key {
                        return Some((b_idx, way));
                    }
                }
            }
        }
        None
    }

    pub fn find_index(&self, key: &u64) -> Option<usize> {
        let (b_idx, way) = self.find_slot(*key)?;
        Some(b_idx * BUCKET_WAYS + way)
    }

    pub fn get(&self, key: &u64) -> Option<&ObjState> {
        let (b_idx, way) = self.find_slot(*key)?;
        self.buckets[b_idx].entries[way].as_ref().map(|e| &e.state)
    }

    pub fn get_mut(&mut self, key: &u64) -> Option<&mut ObjState> {
        let (b_idx, way) = self.find_slot(*key)?;
        self.buckets[b_idx].entries[way]
            .as_mut()
            .map(|e| &mut e.state)
    }

    pub fn insert(&mut self, key: u64, state: ObjState) -> Option<ObjState> {
        let gen = self.next_generation;
        self.next_generation = self.next_generation.wrapping_add(1);

        let b0 = hash_key(key, self.mask);
        let mut first_empty = None;
        let mut min_gen = u64::MAX;
        let mut oldest_candidate = None;

        for probe in 0..MAX_PROBE_BUCKETS {
            let b_idx = (b0 + probe) & self.mask;
            for (way, slot) in self.buckets[b_idx].entries.iter_mut().enumerate() {
                if let Some(entry) = slot {
                    if entry.key == key {
                        entry.generation = gen;
                        return Some(std::mem::replace(&mut entry.state, state));
                    }
                    if entry.generation < min_gen {
                        min_gen = entry.generation;
                        oldest_candidate = Some((b_idx, way));
                    }
                } else if first_empty.is_none() {
                    first_empty = Some((b_idx, way));
                }
            }
        }

        if self.len < self.capacity {
            if let Some((b_idx, way)) = first_empty {
                self.buckets[b_idx].entries[way] = Some(SlotEntry {
                    key,
                    generation: gen,
                    state,
                });
                self.len += 1;
                None
            } else if let Some((b_idx, way)) = oldest_candidate {
                let old_entry = self.buckets[b_idx].entries[way].take();
                self.buckets[b_idx].entries[way] = Some(SlotEntry {
                    key,
                    generation: gen,
                    state,
                });
                old_entry.map(|e| e.state)
            } else {
                None
            }
        } else if let Some((b_idx, way)) = oldest_candidate {
            let old_entry = self.buckets[b_idx].entries[way].take();
            self.buckets[b_idx].entries[way] = Some(SlotEntry {
                key,
                generation: gen,
                state,
            });
            old_entry.map(|e| e.state)
        } else {
            let mut evicted = None;
            for step in 0..16.min(self.buckets.len()) {
                let b_idx = (self.eviction_cursor + step) & self.mask;
                for way in 0..BUCKET_WAYS {
                    if let Some(entry) = self.buckets[b_idx].entries[way].take() {
                        evicted = Some(entry.state);
                        self.eviction_cursor = (b_idx + 1) & self.mask;
                        break;
                    }
                }
                if evicted.is_some() {
                    break;
                }
            }
            if let Some((ins_b, ins_w)) = first_empty {
                self.buckets[ins_b].entries[ins_w] = Some(SlotEntry {
                    key,
                    generation: gen,
                    state,
                });
            }
            evicted
        }
    }

    pub fn remove(&mut self, key: &u64) -> Option<ObjState> {
        let (b_idx, way) = self.find_slot(*key)?;
        let entry = self.buckets[b_idx].entries[way].take()?;
        self.len -= 1;
        Some(entry.state)
    }
}

impl std::ops::Index<&u64> for ObjectTable {
    type Output = ObjState;
    #[expect(
        clippy::expect_used,
        reason = "std::ops::Index contract panics on missing key"
    )]
    fn index(&self, key: &u64) -> &Self::Output {
        self.get(key).expect("key not found in ObjectTable")
    }
}

struct ReassemblyBuffers {
    payload: Vec<u8>,
    repair_shards: Vec<(u16, Vec<u8>)>,
    repair_pool: Vec<Vec<u8>>,
}

/// Maximum number of recycled payload and repair buffers retained in the idle pool.
/// Keeps steady-state reassembly zero-allocation while bounding resident memory footprint.
pub const MAX_POOL_BUFFERS: usize = 16;

/// Reassembles RS symbols into objects, keeping multiple objects in flight
/// (keyed by `object_key: u64`), tolerating loss/reordering, evicting oldest at cap.
///
/// Each object is decoded at the symbol size its sender used, read from the
/// symbols themselves (see [`geometry_from_symbol`]), so the peers' symbol
/// sizes need not match.
pub struct FecReassembler {
    pub(crate) objects: ObjectTable,
    pub(crate) order: VecDeque<u64>,
    max_objects: usize,
    recovered_count: u64,
    unrecoverable_count: u64,
    pool_payloads: Vec<Vec<u8>>,
    pool_repair_shards: Vec<Vec<(u16, Vec<u8>)>>,
    pool_repair_pools: Vec<Vec<Vec<u8>>>,
    single_scratch: Vec<u8>,
}

enum PushResult {
    SingleSymbol(usize),
    Object { key: u64, size: usize },
}

impl FecReassembler {
    /// Create a reassembler keeping at most `max_objects` partially-received
    /// objects.
    ///
    /// `_symbol_size` is unused: each object is decoded at the size its sender
    /// cut it with. It stays for API compatibility.
    pub fn new(_symbol_size: u16, max_objects: usize) -> Self {
        let max_obj = max_objects.max(1);
        let pool_cap = MAX_POOL_BUFFERS.min(max_obj);
        Self {
            // In-order traffic needs just one entry, including the tombstone
            // for a completed single-symbol object. Defer the full table
            // until two objects actually overlap (#604).
            objects: ObjectTable::with_buckets(1, MAX_PROBE_BUCKETS),
            order: VecDeque::with_capacity(max_obj + 1),
            max_objects: max_obj,
            recovered_count: 0,
            unrecoverable_count: 0,
            pool_payloads: Vec::with_capacity(pool_cap),
            pool_repair_shards: Vec::with_capacity(pool_cap),
            pool_repair_pools: Vec::with_capacity(pool_cap),
            single_scratch: Vec::new(),
        }
    }

    fn insert_object(&mut self, object_key: u64, state: ObjState) {
        // Both callers have run make_room. A remaining entry in the small
        // table is still in flight. Move it with its buffers and deadline,
        // keeping its position at the front of the eviction queue.
        if self.objects.capacity() < self.max_objects && !self.objects.is_empty() {
            let pending = self
                .order
                .front()
                .copied()
                .and_then(|first| self.objects.remove(&first).map(|p| (first, p)));
            self.objects = ObjectTable::new(self.max_objects);
            if let Some((first, p)) = pending {
                self.objects.insert(first, p);
            }
        }
        if let Some(mut displaced) = self.objects.insert(object_key, state) {
            if !displaced.done {
                self.unrecoverable_count = self.unrecoverable_count.saturating_add(1);
            }
            self.recycle_state(&mut displaced);
        }
        self.order.push_back(object_key);
    }

    fn recycle_state(&mut self, state: &mut ObjState) {
        if state.payload.capacity() == 0
            && state.repair_shards.capacity() == 0
            && state.repair_pool.capacity() == 0
        {
            return;
        }
        let pool_limit = MAX_POOL_BUFFERS.min(self.max_objects);
        if self.pool_payloads.len() < pool_limit && !state.payload.is_empty() {
            let mut payload = std::mem::take(&mut state.payload);
            payload.clear();
            self.pool_payloads.push(payload);
        }
        for (_, buf) in state.repair_shards.drain(..) {
            state.repair_pool.push(buf);
        }
        if self.pool_repair_shards.len() < pool_limit {
            let mut shards = std::mem::take(&mut state.repair_shards);
            shards.clear();
            self.pool_repair_shards.push(shards);
        }
        if self.pool_repair_pools.len() < pool_limit && !state.repair_pool.is_empty() {
            let mut pool = std::mem::take(&mut state.repair_pool);
            for buf in &mut pool {
                buf.clear();
            }
            self.pool_repair_pools.push(pool);
        }
    }

    fn acquire_buffers(
        &mut self,
        payload_len: usize,
        k: usize,
        shard_len: usize,
    ) -> ReassemblyBuffers {
        let mut payload = self.pool_payloads.pop().unwrap_or_default();
        if payload.capacity() < payload_len {
            payload.reserve(payload_len - payload.capacity());
        }
        payload.resize(payload_len, 0);

        let mut repair_shards = self.pool_repair_shards.pop().unwrap_or_default();
        if repair_shards.capacity() < k {
            repair_shards.reserve(k - repair_shards.capacity());
        }
        repair_shards.clear();

        let mut repair_pool = self.pool_repair_pools.pop().unwrap_or_default();
        if repair_pool.len() < k {
            let additional = k - repair_pool.len();
            for _ in 0..additional {
                repair_pool.push(vec![0u8; shard_len]);
            }
        }
        for buf in &mut repair_pool {
            if buf.capacity() < shard_len {
                buf.reserve(shard_len - buf.capacity());
            }
            buf.resize(shard_len, 0);
        }
        ReassemblyBuffers {
            payload,
            repair_shards,
            repair_pool,
        }
    }

    /// Number of objects reconstructed via repair/parity shards.
    pub fn recovered_count(&self) -> u64 {
        self.recovered_count
    }

    /// Total count of objects dropped due to expiration or capacity eviction before decoding.
    pub fn unrecoverable_count(&self) -> u64 {
        self.unrecoverable_count
    }

    /// Number of objects currently being reassembled.
    pub fn in_flight(&self) -> usize {
        self.objects.len()
    }

    /// Whether any objects are currently in flight.
    pub fn is_empty(&self) -> bool {
        self.objects.is_empty()
    }

    /// No-op, kept for API compatibility: each object is decoded at the symbol
    /// size its sender used, whatever this side's own size is (#535).
    #[deprecated(note = "the reassembler reads each object's symbol size from its symbols")]
    pub fn set_symbol_size(&mut self, _s: u16) {}

    /// Evict expired or completed objects from the head of `order`, stopping
    /// at `object_key`, then make room for one more object if at capacity.
    fn make_room(&mut self, object_key: u64, now_ms: u64) {
        while let Some(&oldest_id) = self.order.front() {
            if oldest_id == object_key {
                break;
            }
            if let Some(state) = self.objects.get(&oldest_id) {
                if now_ms > state.expires_at_ms || state.done {
                    if !state.done {
                        self.unrecoverable_count = self.unrecoverable_count.saturating_add(1);
                    }
                    self.order.pop_front();
                    if let Some(mut st) = self.objects.remove(&oldest_id) {
                        self.recycle_state(&mut st);
                    }
                    continue;
                }
            } else {
                self.order.pop_front();
                continue;
            }
            break;
        }

        // `order` holds every key in `objects` (and maybe some evicted ones),
        // so it is at capacity whenever `objects` is.
        if !self.objects.contains_key(&object_key) && self.order.len() >= self.max_objects {
            while let Some(oldest) = self.order.pop_front() {
                if let Some(mut st) = self.objects.remove(&oldest) {
                    if !st.done {
                        self.unrecoverable_count = self.unrecoverable_count.saturating_add(1);
                    }
                    self.recycle_state(&mut st);
                    break;
                }
            }
        }
    }

    /// Hold the first symbol of an object whose layout it does not settle
    /// (see [`Geometry::Ambiguous`]) until a second symbol arrives.
    fn insert_pending(
        &mut self,
        object_key: u64,
        symbol: &Symbol,
        symbol_index: u16,
        scheme: rs::Scheme,
        now_ms: u64,
        deadline_ms: u64,
    ) {
        self.make_room(object_key, now_ms);
        let len = symbol.data.len();
        let mut bufs = self.acquire_buffers(len, 0, 0);
        bufs.payload[..len].copy_from_slice(&symbol.data);
        let mut seen_mask = [0u64; 4];
        mark_seen(&mut seen_mask, symbol_index);
        self.insert_object(
            object_key,
            ObjState {
                payload: bufs.payload,
                seen_mask,
                source_count: 0,
                total_count: 1,
                k: 0,
                shard_len: len,
                object_size: symbol.object_size,
                scheme,
                done: false,
                expires_at_ms: now_ms.saturating_add(deadline_ms),
                repair_shards: bufs.repair_shards,
                repair_pool: bufs.repair_pool,
            },
        );
    }

    /// Settle the layout of a pending object from its held symbol and `symbol`,
    /// a second one. Of two symbols with distinct indices at most one is the
    /// short last source symbol, so the longer length is the symbol size.
    ///
    /// On success the held symbol moves to its place and `(k, shard_len)` is
    /// returned for `symbol` to be stored as usual. Returns `None`, leaving the
    /// object pending, for a duplicate or a symbol no layout fits.
    fn resolve_pending(
        &mut self,
        object_key: u64,
        symbol: &Symbol,
        symbol_index: u16,
        scheme: rs::Scheme,
        now_ms: u64,
    ) -> Option<(usize, usize)> {
        let state = self.objects.get_mut(&object_key)?;
        if state.done
            || now_ms > state.expires_at_ms
            || state.scheme != scheme
            || is_seen(&state.seen_mask, symbol_index)
        {
            return None;
        }
        let held_index = (0..255u16).find(|&i| is_seen(&state.seen_mask, i))?;
        let held_len = state.shard_len;
        let obj_size = usize::try_from(state.object_size).ok()?;
        let sym = held_len.max(symbol.data.len());
        // A symbol size at or past the object size fits no layout with the
        // held symbol, which is shorter than the object: `fits` refuses it.
        if sym == 0 || sym > MAX_SYMBOL_SIZE {
            return None;
        }
        let k = obj_size.div_ceil(sym);
        if k >= 255 {
            return None;
        }
        let fits = |index: u16, len: usize| {
            let i = usize::from(index);
            expected_symbol_len(obj_size, k, sym, i) == Some(len)
                && !(scheme == rs::Scheme::Pq && i >= k + 2)
        };
        if !fits(held_index, held_len) || !fits(symbol_index, symbol.data.len()) {
            return None;
        }
        // A held symbol is always a source symbol: a repair symbol's index is
        // at or past `ceil(object_size / len)` and so is never held.
        let held = usize::from(held_index);
        if held >= k {
            return None;
        }
        state.payload.resize(k * sym, 0);
        if held != 0 {
            // `held * sym >= sym >= held_len`: the ranges do not overlap.
            state.payload.copy_within(..held_len, held * sym);
            state.payload[..held_len].fill(0);
        }
        state.source_count = 1;
        state.k = k;
        state.shard_len = sym;
        // The buffers were taken before `k` was known (`insert_pending`): size
        // them now, as `acquire_buffers` does for a known layout, so repair
        // symbols do not allocate one by one.
        state.repair_shards.reserve(k);
        let pool_len = state.repair_pool.len().max(k);
        state.repair_pool.resize_with(pool_len, Vec::new);
        for buf in &mut state.repair_pool {
            buf.resize(sym, 0);
        }
        Some((k, sym))
    }

    /// Feed one received symbol. Returns a borrowed slice of the decoded object when it completes.
    /// The decoded payload remains buffered in internal state and will be recycled when subsequent
    /// objects arrive, avoiding per-packet heap allocations.
    /// Returns `None` (never panics) for any malformed/attacker field.
    pub fn push_borrowed(
        &mut self,
        object_key: u64,
        symbol: &Symbol,
        now_ms: u64,
        deadline_ms: u64,
    ) -> Option<&[u8]> {
        match self.push_inner(object_key, symbol, now_ms, deadline_ms)? {
            PushResult::SingleSymbol(len) => {
                self.single_scratch.clear();
                self.single_scratch.extend_from_slice(&symbol.data[..len]);
                Some(&self.single_scratch[..len])
            }
            PushResult::Object { key, size } => Some(&self.objects.get(&key)?.payload[..size]),
        }
    }

    /// Feed one received symbol, returning `symbol.data` directly with zero
    /// copies and zero heap allocations for single-symbol (`K == 1`) source
    /// objects. Falls back to internal reassembly storage for multi-symbol or
    /// repair-reconstructed objects.
    pub fn push_zero_copy<'a>(
        &'a mut self,
        object_key: u64,
        symbol: &'a Symbol,
        now_ms: u64,
        deadline_ms: u64,
    ) -> Option<&'a [u8]> {
        match self.push_inner(object_key, symbol, now_ms, deadline_ms)? {
            PushResult::SingleSymbol(len) => Some(&symbol.data[..len]),
            PushResult::Object { key, size } => Some(&self.objects.get(&key)?.payload[..size]),
        }
    }

    fn push_inner(
        &mut self,
        object_key: u64,
        symbol: &Symbol,
        now_ms: u64,
        deadline_ms: u64,
    ) -> Option<PushResult> {
        // --- Guards: object_size, codec tag, symbol_index, K bounds ---
        if symbol.object_size == 0 || symbol.object_size > MAX_OBJECT_SIZE {
            return None;
        }
        let (symbol_index, scheme) = parse_payload_id(&symbol.payload_id)?; // bad tag/scheme → None
        if usize::from(symbol_index) >= 255 {
            return None;
        }
        let obj_size = usize::try_from(symbol.object_size).ok()?;
        // An object in flight keeps the layout it was given; a new one takes
        // the layout its first symbol shows, or waits for a second symbol.
        let (k, sym_size) = match self.objects.get(&object_key) {
            Some(existing) if existing.object_size != symbol.object_size => return None,
            Some(existing) if existing.k == 0 => {
                self.resolve_pending(object_key, symbol, symbol_index, scheme, now_ms)?
            }
            Some(existing) => (existing.k, existing.shard_len),
            None => {
                match geometry_from_symbol(obj_size, usize::from(symbol_index), symbol.data.len())?
                {
                    Geometry::Known { k, sym } => (k, sym),
                    Geometry::Ambiguous => {
                        self.insert_pending(
                            object_key,
                            symbol,
                            symbol_index,
                            scheme,
                            now_ms,
                            deadline_ms,
                        );
                        return None;
                    }
                }
            }
        };
        if k == 0 || k >= 255 {
            return None;
        }
        let expected_wire_len =
            expected_symbol_len(obj_size, k, sym_size, usize::from(symbol_index))?;
        if symbol.data.len() != expected_wire_len {
            return None;
        }
        // Ingest guard: a P+Q repair row m>=2 (index >= K+2) is invalid.
        if scheme == rs::Scheme::Pq && usize::from(symbol_index) >= k + 2 {
            return None;
        }

        // FIFO sweep of expired or completed objects, then room for a new one.
        self.make_room(object_key, now_ms);

        if !self.objects.contains_key(&object_key) {
            // Zero-allocation fast path for single-symbol (`K == 1`) systematic
            // source objects: insert a zero-allocation tombstone so duplicate or
            // repair copies of `object_key` are still deduped, without touching
            // `acquire_buffers` or `recycle_state`.
            if k == 1 && symbol_index == 0 {
                self.insert_object(
                    object_key,
                    ObjState {
                        payload: Vec::new(),
                        seen_mask: [1, 0, 0, 0],
                        source_count: 1,
                        total_count: 1,
                        k: 1,
                        shard_len: obj_size,
                        object_size: symbol.object_size,
                        scheme,
                        done: true,
                        expires_at_ms: now_ms.saturating_add(deadline_ms),
                        repair_shards: Vec::new(),
                        repair_pool: Vec::new(),
                    },
                );
                return Some(PushResult::SingleSymbol(obj_size));
            }
            let shard_len = obj_size.min(sym_size);
            let payload_len = k.checked_mul(shard_len).unwrap_or(0);
            let bufs = self.acquire_buffers(payload_len, k, shard_len);
            self.insert_object(
                object_key,
                ObjState {
                    payload: bufs.payload,
                    seen_mask: [0; 4],
                    source_count: 0,
                    total_count: 0,
                    k,
                    shard_len,
                    object_size: symbol.object_size,
                    scheme,
                    done: false,
                    expires_at_ms: now_ms.saturating_add(deadline_ms),
                    repair_shards: bufs.repair_shards,
                    repair_pool: bufs.repair_pool,
                },
            );
        }
        let state = self.objects.get_mut(&object_key)?;
        if now_ms > state.expires_at_ms {
            state.done = true;
            let pool_limit = MAX_POOL_BUFFERS.min(self.max_objects);
            if self.pool_payloads.len() < pool_limit && !state.payload.is_empty() {
                let mut payload = std::mem::take(&mut state.payload);
                payload.clear();
                self.pool_payloads.push(payload);
            } else {
                state.payload.clear();
            }
            for (_, buf) in state.repair_shards.drain(..) {
                state.repair_pool.push(buf);
            }
            return None;
        }
        if state.done {
            return None; // late/duplicate for an already-decoded or tombstoned object
        }
        // Reject a symbol whose scheme disagrees with the block's (confusion guard).
        if state.scheme != scheme {
            return None;
        }
        // Dedupe by index; only store what we don't have.
        if is_seen(&state.seen_mask, symbol_index) {
            return None;
        }
        mark_seen(&mut state.seen_mask, symbol_index);
        state.total_count += 1;

        let sym_idx = usize::from(symbol_index);
        if sym_idx < state.k {
            state.source_count += 1;
            let offset = sym_idx * state.shard_len;
            let copy_len = symbol.data.len().min(state.shard_len);
            state.payload[offset..offset + copy_len].copy_from_slice(&symbol.data[..copy_len]);
        } else {
            let mut shard_buf = state
                .repair_pool
                .pop()
                .unwrap_or_else(|| vec![0u8; state.shard_len]);
            if shard_buf.len() < state.shard_len {
                shard_buf.resize(state.shard_len, 0);
            }
            let copy_len = symbol.data.len().min(state.shard_len);
            shard_buf[..copy_len].copy_from_slice(&symbol.data[..copy_len]);
            if copy_len < state.shard_len {
                shard_buf[copy_len..state.shard_len].fill(0);
            }
            state.repair_shards.push((symbol_index, shard_buf));
        }

        if state.total_count < state.k {
            return None;
        }

        // We hold at least K distinct shards: complete object reassembly.
        state.done = true;
        let size = usize::try_from(symbol.object_size).ok()?;

        if state.source_count == state.k {
            // All K source shards arrived: fast systematic path with no RS decode!
            for (_, buf) in state.repair_shards.drain(..) {
                state.repair_pool.push(buf);
            }
            return Some(PushResult::Object {
                key: object_key,
                size,
            });
        }

        // Loss path: at least one repair shard is required.
        self.recovered_count += 1;

        let mut repair_refs = [(0u16, &[][..]); 256];
        let num_repair = state.repair_shards.len().min(256);
        for (i, (idx, d)) in state.repair_shards[..num_repair].iter().enumerate() {
            repair_refs[i] = (*idx, d.as_slice());
        }

        rs::reconstruct_missing_sources(
            state.k,
            state.shard_len,
            &mut state.payload,
            &state.seen_mask,
            &repair_refs[..num_repair],
            state.scheme,
        )?;

        for (_, buf) in state.repair_shards.drain(..) {
            state.repair_pool.push(buf);
        }
        Some(PushResult::Object {
            key: object_key,
            size,
        })
    }

    /// Feed one received symbol. Returns the decoded object as an owned `Vec<u8>` when it completes.
    pub fn push(
        &mut self,
        object_key: u64,
        symbol: &Symbol,
        now_ms: u64,
        deadline_ms: u64,
    ) -> Option<Vec<u8>> {
        self.push_zero_copy(object_key, symbol, now_ms, deadline_ms)
            .map(|s| s.to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(index: u16) -> [u8; 4] {
        let [hi, lo] = index.to_be_bytes();
        [CODEC_RS_V1, hi, lo, 0]
    }

    /// #522: what the receiver reads as repair, by shape alone.
    /// #522: symbols as the encoder builds them: its source symbols are not
    /// repair, its parity is, for one-symbol and multi-symbol objects alike.
    #[test]
    fn encoded_symbols_read_as_source_then_repair() {
        let mut enc = FecEncoder::new();
        for (len, class) in [
            (200_usize, FlowClass::Default),
            (2400, FlowClass::Bulk),
            (3000, FlowClass::Bulk),
        ] {
            let params = class.params();
            let k = len.div_ceil(usize::from(params.symbol_size));
            let syms = enc.encode(&vec![0x33u8; len], params, 2);
            assert_eq!(syms.len(), k + 2);
            for (i, sym) in syms.iter().enumerate() {
                assert_eq!(sym.is_repair(), i >= k, "{len} bytes, symbol {i} of K={k}");
            }
        }
    }

    #[test]
    fn repair_symbol_shapes() {
        // One symbol (K = 1): the source is index 0, trimmed to the object.
        assert!(!is_repair_symbol(200, id(0), 200));
        assert!(is_repair_symbol(200, id(1), 200));
        assert!(is_repair_symbol(200, id(2), 1200), "a full-length copy");
        // An exact multiple: 3 full source symbols, then parity.
        for i in 0..3 {
            assert!(!is_repair_symbol(3600, id(i), 1200), "source {i}");
        }
        assert!(is_repair_symbol(3600, id(3), 1200));
        assert!(is_repair_symbol(3600, id(7), 1200));
        // A short last source symbol reads K larger, never as repair.
        assert!(!is_repair_symbol(3000, id(2), 600));
        assert!(!is_repair_symbol(3000, id(1), 1200));
        // Multi-symbol parity is full length: K exact.
        assert!(is_repair_symbol(3000, id(3), 1200));
        // Nothing to go on: not repair.
        assert!(!is_repair_symbol(3000, id(9), 0));
        assert!(!is_repair_symbol(0, id(0), 10));
    }
    use crate::FlowClass;

    #[test]
    fn default_arena_is_empty_and_new_is_preallocated() {
        let lazy = FecScratchArena::default();
        assert!(lazy.symbols().is_empty());
        assert_eq!(lazy.repair_shards.len(), 0);
        let mut grown = FecScratchArena::default();
        grown.ensure_capacity(3, 100);
        assert_eq!(grown.symbols().len(), 3);
        let warm = FecScratchArena::new();
        assert_eq!(warm.symbols().len(), DEFAULT_MAX_SHARDS);
    }

    #[test]
    fn source_symbols_are_systematic_raw_data() {
        let params = FlowClass::Default.params();
        let ct = vec![0x5Au8; 1200];
        let mut enc = FecEncoder::new();
        let syms = enc.encode(&ct, params, 0);
        assert_eq!(syms.len(), 1); // K=1, R=0
        assert_eq!(syms[0].payload_id, [CODEC_RS_V1, 0, 0, 0]);
        assert_eq!(syms[0].data, ct); // systematic: symbol == data
    }

    #[test]
    fn encode_indices_and_tags_are_correct() {
        let params = FlowClass::Bulk.params();
        let ct = vec![0x11u8; 2400]; // K=2
        let mut enc = FecEncoder::new();
        let syms = enc.encode(&ct, params, 3); // R=3
        assert_eq!(syms.len(), 5);
        let idx: Vec<u16> = syms
            .iter()
            .map(|s| parse_payload_id(&s.payload_id).unwrap().0)
            .collect();
        assert_eq!(idx, vec![0, 1, 2, 3, 4]);
        assert!(syms
            .iter()
            .all(|s| s.object_size == 2400 && s.object_id == 1));
    }

    #[test]
    fn roundtrips_through_erasure_and_reordering() {
        let params = FlowClass::Bulk.params();
        let ct: Vec<u8> = (0..5000u32)
            .map(|i| u8::try_from(i % 251).unwrap())
            .collect();
        let mut enc = FecEncoder::new();
        let mut syms = enc.encode(&ct, params, 4);
        syms.reverse();
        let mut re = FecReassembler::new(params.symbol_size, 64);
        let mut out = None;
        for (i, s) in syms.iter().enumerate() {
            if i % 4 == 0 {
                continue; // drop every 4th
            }
            if let Some(frame) = re.push(u64::from(s.object_id), s, 0, 1000) {
                out = Some(frame);
                break;
            }
        }
        assert_eq!(out.as_deref(), Some(ct.as_slice()));
    }

    #[test]
    fn no_loss_decodes_from_source_only() {
        let params = FlowClass::Default.params();
        let ct: Vec<u8> = (0..3600u32)
            .map(|i| u8::try_from(i % 251).unwrap())
            .collect(); // K=3
        let mut enc = FecEncoder::new();
        let syms = enc.encode(&ct, params, 1);
        let mut re = FecReassembler::new(params.symbol_size, 64);
        let mut out = None;
        for s in syms.iter().take(3) {
            // only the 3 source symbols
            out = out.or(re.push(u64::from(s.object_id), s, 0, 1000));
        }
        assert_eq!(out.as_deref(), Some(ct.as_slice()));
    }

    #[test]
    fn out_of_order_source_shards_assemble_in_place() {
        let params = FlowClass::Default.params();
        let ct: Vec<u8> = (0..3600u32)
            .map(|i| u8::try_from(i % 251).unwrap())
            .collect(); // K=3
        let mut enc = FecEncoder::new();
        let syms = enc.encode(&ct, params, 0); // K=3, R=0
        assert_eq!(syms.len(), 3);

        let mut re = FecReassembler::new(params.symbol_size, 64);
        let obj_key = u64::from(syms[0].object_id);

        // Feed shard 2 first
        assert_eq!(re.push(obj_key, &syms[2], 100, 500), None);
        assert_eq!(re.recovered_count(), 0);

        // Feed shard 0 next
        assert_eq!(re.push(obj_key, &syms[0], 101, 500), None);
        assert_eq!(re.recovered_count(), 0);

        // Feed shard 1 last -> complete assembly
        let out = re.push(obj_key, &syms[1], 102, 500);
        assert_eq!(out.as_deref(), Some(ct.as_slice()));
        // Must NOT increment recovered_count because all shards were source shards
        assert_eq!(re.recovered_count(), 0);
    }

    #[test]
    fn repair_with_id_reencodes_full_object_for_zero_shard_receiver() {
        let params = FlowClass::Default.params();
        let ct = vec![0x33u8; 2400]; // K=2
        let mut enc = FecEncoder::new();
        let first = enc.encode(&ct, params, 1);
        let oid = first[0].object_id;
        // Receiver got NOTHING from the first batch. ARQ re-encode with extra=4.
        let batch = enc.repair_with_id(&ct, params, oid, 4);
        assert!(batch.iter().all(|s| s.object_id == oid));
        assert_eq!(batch.len(), 6); // 2 source + 4 repair
        let mut re = FecReassembler::new(params.symbol_size, 64);
        let mut out = None;
        for s in &batch {
            out = out.or(re.push(u64::from(s.object_id), s, 0, 1000));
        }
        assert_eq!(
            out.as_deref(),
            Some(ct.as_slice()),
            "ARQ batch alone reconstructs"
        );
    }

    #[test]
    fn arq_retransmit_recovers_after_partial_original_send() {
        // Bulk = ARQ class → both original send and RETX_EXTRA_REPAIR=4 retransmit
        // must use Cauchy, so the retransmit batch is accepted and decodes.
        let params = FlowClass::Bulk.params();
        assert!(params.arq, "Bulk is the ARQ class");
        let ct: Vec<u8> = (0..2400u32)
            .map(|i| u8::try_from(i % 251).unwrap())
            .collect(); // K=2
        let mut enc = FecEncoder::new();
        let original = enc.encode(&ct, params, 1); // R=1
        assert!(
            original
                .iter()
                .all(|s| s.payload_id[3] == crate::rs::SCHEME_CAUCHY),
            "ARQ class original send uses Cauchy"
        );
        let oid = original[0].object_id;
        // Receiver gets only ONE shard of the original — not enough to decode.
        let mut re = FecReassembler::new(params.symbol_size, 64);
        assert_eq!(
            re.push(u64::from(original[0].object_id), &original[0], 0, 1000),
            None
        );
        // ARQ retransmit with the production constant (4). Must be Cauchy and accepted.
        let retx = enc.repair_with_id(&ct, params, oid, 4);
        assert!(
            retx.iter()
                .all(|s| s.payload_id[3] == crate::rs::SCHEME_CAUCHY),
            "ARQ retransmit uses Cauchy"
        );
        let mut out = None;
        for s in &retx {
            out = out.or(re.push(u64::from(s.object_id), s, 0, 1000));
        }
        assert_eq!(
            out.as_deref(),
            Some(ct.as_slice()),
            "retransmit batch reconstructs the object"
        );
    }

    // --- Guard / DoS tests ---

    fn sym(object_size: u32, index: u16, sym_size: usize) -> Symbol {
        Symbol {
            object_id: 0,
            object_size,
            payload_id: pack_payload_id(index, crate::rs::SCHEME_CAUCHY),
            data: vec![0u8; sym_size],
        }
    }

    #[test]
    fn rejects_zero_and_oversized_object_size() {
        let mut re = FecReassembler::new(1200, 64);
        assert_eq!(re.push(0, &sym(0, 0, 1200), 0, 1000), None);
        assert_eq!(
            re.push(0, &sym(MAX_OBJECT_SIZE + 1, 0, 1200), 0, 1000),
            None
        );
    }

    /// K >= 255 (no GF(256) codeword room) must be rejected by `build`'s guard,
    /// yielding no symbols. Kills the `replace || with && in FecEncoder::build`
    /// mutant (line 119): under `&&`, `k==0 || k>=255` becomes impossible to
    /// satisfy (both can never be true at once), so the guard never fires,
    /// and `max_repair = 255 - k` would underflow/panic for k >= 255.
    #[test]
    fn build_rejects_k_at_or_above_255() {
        let params = crate::FlowParams {
            symbol_size: 1,
            initial_repair_ratio: 0.0,
            deadline: std::time::Duration::from_millis(1),
            arq: false,
        };
        let mut enc = FecEncoder::new();
        let ct = vec![0u8; 300]; // symbol_size=1 -> K = 300 >= 255
        let syms = enc.encode(&ct, params, 0);
        assert!(
            syms.is_empty(),
            "K >= 255 must yield no symbols, not panic/overflow"
        );
    }

    /// The repair count must be capped at exactly `255 - k`, not some other
    /// arithmetic combination. Kills the `replace - with +/in FecEncoder::build`
    /// mutants (line 122): request far more repair than fits, and check the
    /// resulting symbol count matches `k + (255 - k) = 255` exactly.
    #[test]
    fn build_caps_repair_at_255_minus_k() {
        let params = FlowClass::Bulk.params();
        let ct = vec![0x11u8; 2400]; // K = 2
        let mut enc = FecEncoder::new();
        let syms = enc.encode(&ct, params, 1000); // way more than max_repair
        assert_eq!(
            syms.len(),
            255,
            "total symbols must be k + (255 - k) = 255 when repair is requested \
             far beyond capacity"
        );
    }

    #[test]
    fn rejects_wrong_codec_tag() {
        let mut re = FecReassembler::new(1200, 64);
        let mut s = sym(1200, 0, 1200);
        s.payload_id[0] = 0x02; // not RS-v1
        assert_eq!(re.push(u64::from(s.object_id), &s, 0, 1000), None);
    }

    #[test]
    fn rejects_out_of_range_symbol_index() {
        let mut re = FecReassembler::new(1200, 64);
        assert_eq!(re.push(0, &sym(1200, 255, 1200), 0, 1000), None);
        assert_eq!(re.push(0, &sym(1200, 60000, 1200), 0, 1000), None);
    }

    #[test]
    fn rejects_wrong_symbol_length() {
        let mut re = FecReassembler::new(1200, 64);
        // Longer than the object: no layout has such a symbol.
        assert_eq!(re.push(0, &sym(1200, 0, 1201), 0, 1000), None);
        assert_eq!(re.push(0, &sym(1200, 3, 0), 0, 1000), None);
        assert_eq!(re.in_flight(), 0);
    }

    #[test]
    fn duplicate_index_is_deduped_not_double_counted() {
        let params = FlowClass::Bulk.params();
        let ct = vec![0x42u8; 3600]; // K=3
        let mut enc = FecEncoder::new();
        let syms = enc.encode(&ct, params, 2);
        let mut re = FecReassembler::new(params.symbol_size, 64);
        // Push symbol 0 three times, then 1, 2 → only 3 distinct → decodes exactly once.
        assert_eq!(
            re.push(u64::from(syms[0].object_id), &syms[0], 0, 1000),
            None
        );
        assert_eq!(
            re.push(u64::from(syms[0].object_id), &syms[0], 0, 1000),
            None
        );
        assert_eq!(
            re.push(u64::from(syms[0].object_id), &syms[0], 0, 1000),
            None
        );
        assert_eq!(
            re.push(u64::from(syms[1].object_id), &syms[1], 0, 1000),
            None
        );
        assert_eq!(
            re.push(u64::from(syms[1].object_id), &syms[1], 0, 1000),
            None
        );
        let out = re.push(u64::from(syms[2].object_id), &syms[2], 0, 1000);
        assert_eq!(out.as_deref(), Some(ct.as_slice()));
    }

    #[test]
    fn late_symbol_after_decode_returns_none() {
        let params = FlowClass::Default.params();
        let ct = vec![0xABu8; 1200];
        let mut enc = FecEncoder::new();
        let syms = enc.encode(&ct, params, 2);
        let mut re = FecReassembler::new(params.symbol_size, 64);
        let mut decoded = false;
        for s in &syms {
            if re.push(u64::from(s.object_id), s, 0, 1000).is_some() {
                decoded = true;
                break;
            }
        }
        assert!(decoded);
        assert_eq!(
            re.push(u64::from(syms[0].object_id), &syms[0], 0, 1000),
            None
        ); // late/dup after completion
    }

    #[test]
    fn evicts_oldest_when_full() {
        let params = FlowClass::Default.params();
        let mut enc = FecEncoder::new();
        let a = enc.encode(b"first object payload contents here!!", params, 4);
        let b = enc.encode(b"second object payload contents here!", params, 4);
        let mut re = FecReassembler::new(params.symbol_size, 1); // cap 1
        re.push(u64::from(a[0].object_id), &a[0], 0, 1000); // partial a
        assert_eq!(re.in_flight(), 1);
        let mut got_b = None;
        for s in &b {
            got_b = got_b.or(re.push(u64::from(s.object_id), s, 0, 1000));
        }
        assert_eq!(
            got_b.as_deref(),
            Some(&b"second object payload contents here!"[..])
        );
    }

    #[test]
    fn r1_uses_pq_scheme_in_payload_id() {
        let params = FlowClass::Default.params(); // ratio 0.10 → R=1 at K=2
        let ct = vec![0x11u8; 2400]; // K=2
        let mut enc = FecEncoder::new();
        let syms = enc.encode(&ct, params, 1);
        // scheme byte (payload_id[3]) is SCHEME_PQ on every symbol
        assert!(syms.iter().all(|s| s.payload_id[3] == crate::rs::SCHEME_PQ));
    }

    #[test]
    fn r3_uses_cauchy_scheme() {
        let params = FlowClass::Bulk.params();
        let ct = vec![0x22u8; 3600]; // K=3
        let mut enc = FecEncoder::new();
        let syms = enc.encode(&ct, params, 3);
        assert!(syms
            .iter()
            .all(|s| s.payload_id[3] == crate::rs::SCHEME_CAUCHY));
    }

    #[test]
    fn r1_pq_block_roundtrips_through_erasure() {
        let params = FlowClass::Default.params();
        let ct: Vec<u8> = (0..3600u32)
            .map(|i| u8::try_from(i % 251).unwrap())
            .collect(); // K=3
        let mut enc = FecEncoder::new();
        let syms = enc.encode(&ct, params, 1); // K=3, R=1 (P), 4 symbols
        let mut re = FecReassembler::new(params.symbol_size, 64);
        let mut out = None;
        // drop one source symbol; the P repair recovers it
        for (i, s) in syms.iter().enumerate() {
            if i == 1 {
                continue;
            }
            out = out.or(re.push(u64::from(s.object_id), s, 0, 1000));
        }
        assert_eq!(out.as_deref(), Some(ct.as_slice()));
    }

    #[test]
    fn r2_pq_block_recovers_two_losses() {
        let params = FlowClass::Realtime.params();
        let ct: Vec<u8> = (0..4800u32)
            .map(|i| u8::try_from(i % 251).unwrap())
            .collect(); // K=4
        let mut enc = FecEncoder::new();
        let syms = enc.encode(&ct, params, 2); // K=4, R=2 (P+Q), 6 symbols
        let mut re = FecReassembler::new(params.symbol_size, 64);
        let mut out = None;
        for (i, s) in syms.iter().enumerate() {
            if i == 0 || i == 2 {
                continue; // drop two sources
            }
            out = out.or(re.push(u64::from(s.object_id), s, 0, 1000));
        }
        assert_eq!(out.as_deref(), Some(ct.as_slice()));
    }

    #[test]
    fn k10_r2_cauchy_recovers_two_burst_losses() {
        let params = FlowClass::Bulk.params(); // arq=true -> Cauchy scheme for R=2
        let ct: Vec<u8> = (0..12000u32)
            .map(|i| u8::try_from(i % 251).unwrap())
            .collect(); // K=10 (1200-byte symbols)
        let mut enc = FecEncoder::new();
        let syms = enc.encode(&ct, params, 2); // K=10, R=2, 12 symbols total
        assert_eq!(syms.len(), 12);
        assert!(syms
            .iter()
            .all(|s| s.payload_id[3] == crate::rs::SCHEME_CAUCHY));

        let mut re = FecReassembler::new(params.symbol_size, 64);
        let mut out = None;
        // Drop source symbols 3 and 7 (two erasures in the 10-packet block)
        for (i, s) in syms.iter().enumerate() {
            if i == 3 || i == 7 {
                continue;
            }
            out = out.or(re.push(u64::from(s.object_id), s, 0, 1000));
        }
        assert_eq!(
            out.as_deref(),
            Some(ct.as_slice()),
            "Cauchy R=2 must recover 2 dropped packets"
        );
    }

    #[test]
    fn k10_r3_cauchy_recovers_three_severe_burst_losses() {
        let params = FlowClass::Default.params(); // arq=true -> Cauchy scheme
        let ct: Vec<u8> = (0..12000u32)
            .map(|i| u8::try_from(i % 251).unwrap())
            .collect(); // K=10
        let mut enc = FecEncoder::new();
        let syms = enc.encode(&ct, params, 3); // K=10, R=3, 13 symbols total
        assert_eq!(syms.len(), 13);
        assert!(syms
            .iter()
            .all(|s| s.payload_id[3] == crate::rs::SCHEME_CAUCHY));

        let mut re = FecReassembler::new(params.symbol_size, 64);
        let mut out = None;
        // Drop 3 source symbols (0, 4, 9)
        for (i, s) in syms.iter().enumerate() {
            if i == 0 || i == 4 || i == 9 {
                continue;
            }
            out = out.or(re.push(u64::from(s.object_id), s, 0, 1000));
        }
        assert_eq!(
            out.as_deref(),
            Some(ct.as_slice()),
            "Cauchy R=3 must recover 3 dropped packets"
        );
    }

    #[test]
    fn reassembler_rejects_pq_repair_index_out_of_range() {
        let params = FlowClass::Default.params();
        let ct = vec![0x33u8; 2400]; // K=2
        let mut enc = FecEncoder::new();
        let syms = enc.encode(&ct, params, 1); // K=2, R=1, PQ
        let mut re = FecReassembler::new(params.symbol_size, 64);
        // Craft a PQ symbol at index K+2 (=4) — an invalid P/Q row — must be rejected.
        let mut bad = syms[0].clone();
        bad.payload_id = pack_payload_id(4, crate::rs::SCHEME_PQ);
        assert_eq!(re.push(u64::from(bad.object_id), &bad, 0, 1000), None);
    }

    #[test]
    fn reassembler_rejects_unknown_scheme() {
        let mut re = FecReassembler::new(1200, 64);
        let mut s = sym(2400, 0, 1200);
        s.payload_id[3] = 9; // unknown scheme id
        assert_eq!(re.push(u64::from(s.object_id), &s, 0, 1000), None);
    }

    /// `in_flight` must report the exact number of in-progress objects, not a
    /// constant. Kills the `replace FecReassembler::in_flight -> usize with 1`
    /// mutant (line 192).
    #[test]
    fn in_flight_reports_exact_count() {
        let params = FlowClass::Default.params();
        let mut enc = FecEncoder::new();
        let mut re = FecReassembler::new(params.symbol_size, 64);
        assert_eq!(
            re.in_flight(),
            0,
            "fresh reassembler has no in-flight objects"
        );
        let a = enc.encode(&vec![0xAAu8; 2400], params, 0);
        let b = enc.encode(&vec![0xBBu8; 2400], params, 0);
        re.push(u64::from(a[0].object_id), &a[0], 0, 1000);
        re.push(u64::from(b[0].object_id), &b[0], 0, 1000);
        assert_eq!(
            re.in_flight(),
            2,
            "two distinct partial objects must both be tracked"
        );
    }

    /// A symbol implying `object_size > MAX_OBJECT_SIZE` must be rejected
    /// (returning `None`) even when enough valid-looking shards are supplied
    /// to otherwise complete a decode. Kills the `replace || with && in
    /// FecReassembler::push` mutant (line 199, col 36 — under `&&` the guard
    /// can never fire since `object_size == 0` and `object_size > MAX` are
    /// mutually exclusive) and the `replace > with == in ...push` mutant
    /// (line 199, col 58 — `262_145 == 262_144` is false, so a `==` mutant
    /// would also wrongly accept this oversized value). The `>=` variant at
    /// the same column is killed by the boundary test below.
    #[test]
    fn oversized_object_guard_rejects_before_touching_shards() {
        let symbol_size: u16 = 65535; // max u16, minimizes K for a > MAX_OBJECT_SIZE object
        let object_size = MAX_OBJECT_SIZE + 1; // 262_145: just over the cap
        let mut re = FecReassembler::new(symbol_size, 64);
        let k = 5usize; // ceil(262_145 / 65_535) = 5
        let mut out = None;
        for i in 0..k {
            let data_len = if i == k - 1 {
                usize::try_from(object_size).unwrap() - (k - 1) * usize::from(symbol_size)
            } else {
                usize::from(symbol_size)
            };
            let s = Symbol {
                object_id: 0,
                object_size,
                payload_id: pack_payload_id(u16::try_from(i).unwrap(), crate::rs::SCHEME_CAUCHY),
                data: vec![0u8; data_len],
            };
            out = out.or(re.push(u64::from(s.object_id), &s, 0, 1000));
        }
        assert!(
            out.is_none(),
            "object_size > MAX_OBJECT_SIZE must be rejected before any shard \
             is accepted, even when enough shards are supplied to decode"
        );
    }

    /// `object_size` exactly AT the cap (`MAX_OBJECT_SIZE`) must be ACCEPTED,
    /// not rejected. Kills the `replace > with ==/>= in FecReassembler::push`
    /// mutants (line 199, col 58): both wrongly treat the exact boundary value
    /// as over-cap.
    #[test]
    fn object_size_exactly_at_max_is_accepted() {
        let symbol_size: u16 = 65535;
        let object_size = MAX_OBJECT_SIZE; // exactly at the cap
        let mut re = FecReassembler::new(symbol_size, 64);
        let k = 5usize; // ceil(262_144 / 65_535) = 5
        let mut out = None;
        for i in 0..k {
            let len = if i == k - 1 {
                usize::try_from(object_size).unwrap() - (k - 1) * usize::from(symbol_size)
            } else {
                usize::from(symbol_size)
            };
            let s = Symbol {
                object_id: 0,
                object_size,
                payload_id: pack_payload_id(u16::try_from(i).unwrap(), crate::rs::SCHEME_CAUCHY),
                data: vec![0u8; len],
            };
            out = out.or(re.push(u64::from(s.object_id), &s, 0, 1000));
        }
        assert!(
            out.is_some(),
            "object_size exactly at MAX_OBJECT_SIZE must be accepted, not rejected"
        );
    }

    /// A symbol implying K >= 255 must be rejected before any per-object state
    /// is allocated. Kills the `replace || with && in FecReassembler::push`
    /// mutant (line 210): under `&&`, the (unreachable, given object_size != 0)
    /// `k == 0` conjunct neutralizes the whole guard, so the K >= 255 case is
    /// never rejected and an oversized object gets a map entry.
    #[test]
    fn oversized_k_guard_prevents_state_allocation() {
        let mut re = FecReassembler::new(1, 64); // symbol_size=1 -> tiny symbols inflate K
        let s = Symbol {
            object_id: 0,
            object_size: 300, // valid (<= MAX_OBJECT_SIZE), but K = 300 >= 255
            payload_id: pack_payload_id(0, crate::rs::SCHEME_CAUCHY),
            data: vec![0u8; 1],
        };
        let out = re.push(u64::from(s.object_id), &s, 0, 1000);
        assert!(out.is_none(), "K >= 255 must be rejected");
        assert_eq!(
            re.in_flight(),
            0,
            "a symbol implying K >= 255 must be rejected before any object \
            state is allocated"
        );
    }

    /// A Cauchy repair symbol at index >= K+2 is entirely valid (Cauchy has no
    /// such restriction — only P+Q does) and must decode correctly. Kills the
    /// `replace == with != in FecReassembler::push` mutant (line 214): under
    /// `!=`, the guard wrongly starts rejecting high-index CAUCHY symbols
    /// (the `scheme == Pq` restriction was meant to apply only to Pq).
    #[test]
    fn cauchy_repair_index_ge_k_plus_2_is_accepted() {
        let params = FlowClass::Bulk.params(); // ARQ class -> always Cauchy
        let ct: Vec<u8> = (0..2400u32)
            .map(|i| u8::try_from(i % 251).unwrap())
            .collect(); // K=2
        let mut enc = FecEncoder::new();
        let syms = enc.encode(&ct, params, 4); // K=2, R=4 (Cauchy) -> indices 0..5
        assert_eq!(syms.len(), 6);
        assert!(syms
            .iter()
            .all(|s| s.payload_id[3] == crate::rs::SCHEME_CAUCHY));
        let mut re = FecReassembler::new(params.symbol_size, 64);
        let mut out = None;
        // Only the two highest-index repair symbols (indices 4,5 = K+2, K+3):
        // both are >= K+2, exercising the guard for a Cauchy (not Pq) scheme,
        // where it must NOT reject.
        for s in syms.iter().skip(4) {
            out = out.or(re.push(u64::from(s.object_id), s, 0, 1000));
        }
        assert_eq!(
            out.as_deref(),
            Some(ct.as_slice()),
            "Cauchy repair symbols at index >= K+2 are valid and must decode"
        );
    }

    /// For K=1 P+Q, the Q row lives at index K+1 (=2), which must NOT be
    /// wrongly rejected. Kills the `replace + with * in FecReassembler::push`
    /// mutant (line 214): for K=1, `K+2 == 3` (correct: index 2 < 3, accepted)
    /// but `K*2 == 2` (mutant: index 2 >= 2, wrongly rejected).
    #[test]
    fn pq_k1_q_row_index_not_wrongly_rejected_by_arithmetic() {
        let params = FlowClass::Default.params(); // non-ARQ -> eligible for Pq at r in {1,2}
        let ct = vec![0xABu8; 500]; // fits in one symbol -> K=1
        let mut enc = FecEncoder::new();
        let syms = enc.encode(&ct, params, 2); // K=1, R=2 (Pq): indices 0(src),1(P),2(Q)
        assert_eq!(syms.len(), 3);
        assert!(syms.iter().all(|s| s.payload_id[3] == crate::rs::SCHEME_PQ));
        let mut re = FecReassembler::new(params.symbol_size, 64);
        // Feed ONLY the Q row (index 2 = K+1); it's the sole shard needed (K=1).
        let out = re.push(u64::from(syms[2].object_id), &syms[2], 0, 1000);
        assert_eq!(
            out.as_deref(),
            Some(ct.as_slice()),
            "the K+1 (Q) row for K=1 must be accepted, not wrongly rejected by \
             a K+2-vs-K*2 arithmetic mutant"
        );
    }

    /// Under churn well past `max_objects`, `in_flight()` must settle at
    /// exactly `max_objects`, not collapse below it. Kills the `replace >= with
    /// < in FecReassembler::push` mutant (line 219): that mutant evicts on
    /// every insert except when truly at capacity, so `in_flight()` collapses
    /// to 1 instead of staying pinned at `max_objects`.
    #[test]
    fn in_flight_stays_pinned_at_max_objects_under_churn() {
        let params = FlowClass::Default.params();
        let mut enc = FecEncoder::new();
        let mut re = FecReassembler::new(params.symbol_size, 2); // cap 2
        for i in 0u8..5 {
            let ct = vec![i; 2400]; // K=2 each; push only syms[0] so objects stay in flight
            let syms = enc.encode(&ct, params, 0);
            re.push(u64::from(syms[0].object_id), &syms[0], 0, 1000);
        }
        assert_eq!(
            re.in_flight(),
            2,
            "in_flight must settle at exactly max_objects (2) after churning past capacity"
        );
    }

    #[test]
    fn reassembler_evicts_expired_objects_on_deadline() {
        let params = FlowClass::Default.params();
        let ct = vec![0x42u8; 2400]; // K=2
        let mut enc = FecEncoder::new();
        let syms = enc.encode(&ct, params, 1);
        assert!(syms.len() >= 2);

        // Case A: receives at exact deadline (inclusive) -> decodes successfully
        let mut re = FecReassembler::new(params.symbol_size, 64);
        assert_eq!(
            re.push(u64::from(syms[0].object_id), &syms[0], 100, 50),
            None
        ); // expires_at = 150
        let res = re.push(u64::from(syms[1].object_id), &syms[1], 150, 50); // 150 <= 150 -> ok
        assert_eq!(res.as_deref(), Some(ct.as_slice()));

        // Case B: receives after deadline -> fails (None) and tombstones
        let mut re2 = FecReassembler::new(params.symbol_size, 64);
        assert_eq!(
            re2.push(u64::from(syms[0].object_id), &syms[0], 100, 50),
            None
        ); // expires_at = 150
        let res2 = re2.push(u64::from(syms[1].object_id), &syms[1], 151, 50); // 151 > 150 -> expired!
        assert_eq!(res2, None);
    }

    #[test]
    fn reassembler_trailing_symbols_do_not_resurrect_expired_object() {
        let params = FlowClass::Default.params();
        let ct = vec![0x42u8; 2400]; // K=2
        let mut enc = FecEncoder::new();
        let syms = enc.encode(&ct, params, 2); // K=2, R=2 -> 4 symbols
        assert!(syms.len() >= 4);

        let mut re = FecReassembler::new(params.symbol_size, 64);
        // Push first symbol at t=100 with deadline 50ms (expires at 150ms)
        assert_eq!(
            re.push(u64::from(syms[0].object_id), &syms[0], 100, 50),
            None
        );
        assert_eq!(re.in_flight(), 1);

        // Arrive at t=160 (past deadline): symbol 1 triggers tombstoning
        assert_eq!(
            re.push(u64::from(syms[1].object_id), &syms[1], 160, 50),
            None
        );
        let state = re.objects.get(&u64::from(syms[0].object_id)).unwrap();
        assert!(state.done, "object must be marked done");
        assert!(
            state.payload.is_empty() && state.repair_shards.is_empty(),
            "shards must be freed"
        );

        // Trailing parity symbol 2 arrives at t=165: hits tombstone, does not resurrect
        assert_eq!(
            re.push(u64::from(syms[2].object_id), &syms[2], 165, 50),
            None
        );
        let state = re.objects.get(&u64::from(syms[0].object_id)).unwrap();
        assert!(state.done, "must remain done");
        assert!(
            state.payload.is_empty() && state.repair_shards.is_empty(),
            "must not store shard"
        );

        // Trailing parity symbol 3 arrives at t=170: hits tombstone
        assert_eq!(
            re.push(u64::from(syms[3].object_id), &syms[3], 170, 50),
            None
        );
        let state = re.objects.get(&u64::from(syms[0].object_id)).unwrap();
        assert!(state.done, "must remain done");
        assert!(
            state.payload.is_empty() && state.repair_shards.is_empty(),
            "must not store shard"
        );
    }

    #[test]
    fn reassembler_fifo_sweep_exact_boundary() {
        let params = FlowClass::Default.params();
        let ct_a = vec![0x11u8; 2400]; // K=2
        let ct_b = vec![0x22u8; 2400]; // K=2
        let mut enc = FecEncoder::new();
        let syms_a = enc.encode(&ct_a, params, 0);
        let syms_b = enc.encode(&ct_b, params, 0);

        let mut re = FecReassembler::new(params.symbol_size, 64);
        // Push A shard 0 at t=100, deadline 50 -> expires at 150
        assert_eq!(re.push(1, &syms_a[0], 100, 50), None);
        assert_eq!(re.in_flight(), 1);

        // At t=150 (exact deadline), push B shard 0: A must NOT be swept yet (now_ms > expires_at_ms is false)
        assert_eq!(re.push(2, &syms_b[0], 150, 50), None);
        assert_eq!(re.in_flight(), 2);
        assert!(re.objects.contains_key(&1));

        // At t=151 (past deadline), push another shard for B: A MUST now be swept
        assert_eq!(
            re.push(2, &syms_b[1], 151, 50).as_deref(),
            Some(ct_b.as_slice())
        );
        assert!(!re.objects.contains_key(&1));
    }

    #[test]
    fn multi_class_deadlines_do_not_head_block() {
        let bulk_params = FlowClass::Bulk.params();
        let rt_params = FlowClass::Realtime.params();

        let ct_bulk = vec![0x11u8; 2400]; // K=2
        let ct_rt = vec![0x22u8; 2400]; // K=2

        let mut enc = FecEncoder::new();
        let bulk_syms = enc.encode(&ct_bulk, bulk_params, 1);
        let rt_syms = enc.encode(&ct_rt, rt_params, 1);

        let mut re = FecReassembler::new(1200, 64);

        // t=100: Bulk object arrives first (deadline 500ms, expires at 600ms)
        assert_eq!(
            re.push(u64::from(bulk_syms[0].object_id), &bulk_syms[0], 100, 500),
            None
        );

        // t=105: Realtime object arrives second (deadline 20ms, expires at 125ms)
        assert_eq!(
            re.push(u64::from(rt_syms[0].object_id), &rt_syms[0], 105, 20),
            None
        );

        // Order head is Bulk object
        assert_eq!(re.order.front(), Some(&u64::from(bulk_syms[0].object_id)));

        // At t=130:
        // Realtime object has expired (130 > 125).
        // Bulk object has NOT expired (130 <= 600).
        // Bulk at head of queue must NOT block Realtime object from expiring.
        let rt_res = re.push(u64::from(rt_syms[1].object_id), &rt_syms[1], 130, 20);
        assert_eq!(
            rt_res, None,
            "Realtime object must expire despite Bulk at queue head"
        );

        // Realtime object should be tombstoned
        let rt_state = re.objects.get(&u64::from(rt_syms[0].object_id)).unwrap();
        assert!(rt_state.done);
        assert!(rt_state.payload.is_empty() && rt_state.repair_shards.is_empty());

        // Bulk object at head was NOT prematurely evicted and can still decode within its deadline
        let bulk_res = re.push(u64::from(bulk_syms[1].object_id), &bulk_syms[1], 200, 500); // 200 <= 600
        assert_eq!(
            bulk_res.as_deref(),
            Some(ct_bulk.as_slice()),
            "Bulk object decodes successfully"
        );

        // Both objects are now done. When a new object arrives, both get swept from order/objects.
        let ct_new = vec![0x33u8; 1200];
        let new_syms = enc.encode(&ct_new, rt_params, 0);
        let _ = re.push(u64::from(new_syms[0].object_id), &new_syms[0], 250, 20);
        assert!(
            !re.objects.contains_key(&u64::from(bulk_syms[0].object_id)),
            "Bulk object must be swept"
        );
        assert!(
            !re.objects.contains_key(&u64::from(rt_syms[0].object_id)),
            "Realtime object must be swept"
        );
    }

    #[test]
    fn reassembler_keys_by_u64_preventing_u16_wraparound_collision() {
        let mut re = FecReassembler::new(1200, 64);
        let key1 = 42u64;
        let key2 = 42u64 + 65536;

        let mut sym1 = sym(2400, 0, 1200); // K=2
        sym1.object_id = 42;
        let mut sym2 = sym(2400, 0, 1200); // K=2
        sym2.object_id = 42;

        let res1 = re.push(key1, &sym1, 0, 1000);
        assert!(res1.is_none());
        assert!(re.objects.contains_key(&key1));

        let res2 = re.push(key2, &sym2, 0, 1000);
        assert!(res2.is_none());
        assert!(re.objects.contains_key(&key2));

        assert_eq!(re.in_flight(), 2);

        let mut sym1_shard1 = sym(2400, 1, 1200);
        sym1_shard1.object_id = 42;
        let res1_done = re.push(key1, &sym1_shard1, 0, 1000);
        assert!(res1_done.is_some());
        assert!(re.objects[&key1].done);
        assert!(!re.objects[&key2].done);
    }

    #[test]
    fn test_fec_encoder_set_shard() {
        let mut enc = FecEncoder::new();
        enc.set_shard(2, 4);
        assert_eq!(enc.next_object_id, 2);
        assert_eq!(enc.stride, 4);

        let params = FlowClass::Default.params();
        let syms1 = enc.encode(&[1, 2, 3], params, 0);
        let id1 = syms1[0].object_id;
        assert_eq!(id1, 2);

        let syms2 = enc.encode(&[4, 5, 6], params, 0);
        let id2 = syms2[0].object_id;
        assert_eq!(id2, 6);

        // Zero shards falls back to stride 1
        enc.set_shard(5, 0);
        assert_eq!(enc.stride, 1);

        // Shard 0 starts at stride (e.g. 4) to reserve object_id 0
        enc.set_shard(0, 4);
        assert_eq!(enc.next_object_id, 4);
        let syms_s0 = enc.encode(&[7, 8, 9], params, 0);
        assert_eq!(syms_s0[0].object_id, 4);
    }

    #[test]
    fn k1_wire_trimming_source_and_repair_shards() {
        let params = FlowClass::Default.params();
        assert_eq!(params.symbol_size, 1200);

        // Test varying small object sizes: 64, 128, 576, 1199 bytes
        for size in [64usize, 128, 576, 1199] {
            let ct: Vec<u8> = (0..size).map(|i| (i as u8).wrapping_mul(7)).collect();
            let mut enc = FecEncoder::new();
            let syms = enc.encode(&ct, params, 2); // K=1, R=2 (P+Q)
            assert_eq!(syms.len(), 3);
            assert_eq!(parse_payload_id(&syms[1].payload_id).unwrap().0, 1);
            assert_eq!(parse_payload_id(&syms[2].payload_id).unwrap().0, 2);

            // Shard 0 (source) and Shards 1, 2 (P, Q) must ALL have wire length == size (L_eff)
            for s in &syms {
                assert_eq!(s.data.len(), size, "wire length must match L_eff={size}");
            }

            // Direct decode with only source symbol
            let mut re = FecReassembler::new(params.symbol_size, 64);
            let out0 = re.push(u64::from(syms[0].object_id), &syms[0], 0, 1000);
            assert_eq!(out0.as_deref(), Some(ct.as_slice()));
            assert_eq!(re.recovered_count(), 0);

            // Decode from P repair shard only (erasure of source)
            let mut re_p = FecReassembler::new(params.symbol_size, 64);
            let out_p = re_p.push(u64::from(syms[1].object_id), &syms[1], 0, 1000);
            assert_eq!(out_p.as_deref(), Some(ct.as_slice()), "P shard decodes K=1");
            assert_eq!(re_p.recovered_count(), 1);

            // Decode from Q repair shard only (erasure of source and P)
            let mut re_q = FecReassembler::new(params.symbol_size, 64);
            let out_q = re_q.push(u64::from(syms[2].object_id), &syms[2], 0, 1000);
            assert_eq!(out_q.as_deref(), Some(ct.as_slice()), "Q shard decodes K=1");
            assert_eq!(re_q.recovered_count(), 1);

            // Wire length mismatch rejection: padded to 1200 instead of trimmed wire len
            let mut bad_s0 = syms[0].clone();
            bad_s0.data.resize(usize::from(params.symbol_size), 0);
            let mut re_bad0 = FecReassembler::new(params.symbol_size, 64);
            assert_eq!(re_bad0.push(0, &bad_s0, 0, 1000), None);

            let mut bad_s1 = syms[1].clone();
            bad_s1.data.resize(usize::from(params.symbol_size), 0);
            let mut re_bad1 = FecReassembler::new(params.symbol_size, 64);
            assert_eq!(re_bad1.push(0, &bad_s1, 0, 1000), None);
        }
    }

    #[test]
    fn k1_boundary_symbol_size_matches() {
        let params = FlowClass::Default.params();
        let ct = vec![0xEEu8; usize::from(params.symbol_size)]; // exactly 1200B
        let mut enc = FecEncoder::new();
        let syms = enc.encode(&ct, params, 1);
        assert_eq!(syms.len(), 2);
        assert_eq!(syms[0].data.len(), 1200);
        assert_eq!(syms[1].data.len(), 1200);
        let mut re = FecReassembler::new(params.symbol_size, 64);
        let out = re.push(u64::from(syms[0].object_id), &syms[0], 0, 1000);
        assert_eq!(out.as_deref(), Some(ct.as_slice()));
    }

    #[test]
    fn k_ge_2_wire_trimming_and_repadding_roundtrip() {
        let params = FlowClass::Bulk.params(); // Cauchy
        let _sym_size = usize::from(params.symbol_size); // 1200

        // 1400B packet: K=2 (Shard 0: 1200B, Shard 1: 200B, Repair: 1200B each)
        let ct_1400: Vec<u8> = (0..1400usize).map(|i| (i % 251) as u8).collect();
        let mut enc = FecEncoder::new();
        let syms_1400 = enc.encode(&ct_1400, params, 2);
        assert_eq!(syms_1400.len(), 4); // 2 source + 2 repair

        assert_eq!(syms_1400[0].data.len(), 1200);
        assert_eq!(syms_1400[1].data.len(), 200); // trimmed to 1400 - 1200
        assert_eq!(syms_1400[2].data.len(), 1200); // repair full length
        assert_eq!(syms_1400[3].data.len(), 1200);

        // Recovery with source symbols only [0, 1]
        let mut re = FecReassembler::new(params.symbol_size, 64);
        assert_eq!(re.push(0, &syms_1400[0], 0, 1000), None);
        let res = re.push(0, &syms_1400[1], 0, 1000);
        assert_eq!(res.as_deref(), Some(ct_1400.as_slice()));

        // Recovery with [0, 2] (shard 1 missing)
        let mut re_drop1 = FecReassembler::new(params.symbol_size, 64);
        assert_eq!(re_drop1.push(0, &syms_1400[0], 0, 1000), None);
        let res_drop1 = re_drop1.push(0, &syms_1400[2], 0, 1000);
        assert_eq!(res_drop1.as_deref(), Some(ct_1400.as_slice()));

        // Recovery with [1, 2] (shard 0 missing; shard 1 trimmed + repair shard)
        let mut re_drop0 = FecReassembler::new(params.symbol_size, 64);
        assert_eq!(re_drop0.push(0, &syms_1400[1], 0, 1000), None);
        let res_drop0 = re_drop0.push(0, &syms_1400[2], 0, 1000);
        assert_eq!(res_drop0.as_deref(), Some(ct_1400.as_slice()));

        // Wire length validation:
        // shard 0 with 200B -> rejected
        let mut bad_s0 = syms_1400[0].clone();
        bad_s0.data.truncate(200);
        let mut re_bad0 = FecReassembler::new(params.symbol_size, 64);
        assert_eq!(re_bad0.push(0, &bad_s0, 0, 1000), None);

        // shard 1 with 1200B (untrimmed) -> rejected
        let mut bad_s1 = syms_1400[1].clone();
        bad_s1.data.resize(1200, 0);
        let mut re_bad1 = FecReassembler::new(params.symbol_size, 64);
        assert_eq!(re_bad1.push(0, &bad_s1, 0, 1000), None);

        // repair shard with 200B -> rejected
        let mut bad_r = syms_1400[2].clone();
        bad_r.data.truncate(200);
        let mut re_badr = FecReassembler::new(params.symbol_size, 64);
        assert_eq!(re_badr.push(0, &bad_r, 0, 1000), None);

        // 2500B packet: K=3 (Shard 0: 1200B, Shard 1: 1200B, Shard 2: 100B, Repair: 1200B)
        let ct_2500: Vec<u8> = (0..2500usize).map(|i| (i % 251) as u8).collect();
        let syms_2500 = enc.encode(&ct_2500, params, 3);
        assert_eq!(syms_2500.len(), 6); // 3 source + 3 repair
        assert_eq!(syms_2500[0].data.len(), 1200);
        assert_eq!(syms_2500[1].data.len(), 1200);
        assert_eq!(syms_2500[2].data.len(), 100); // 2500 - 2400
        assert_eq!(syms_2500[3].data.len(), 1200);
        assert_eq!(syms_2500[4].data.len(), 1200);
        assert_eq!(syms_2500[5].data.len(), 1200);

        // Recover with [1, 3, 5] (missing 0, 2, 4)
        let mut re_cauchy = FecReassembler::new(params.symbol_size, 64);
        assert_eq!(re_cauchy.push(0, &syms_2500[1], 0, 1000), None);
        assert_eq!(re_cauchy.push(0, &syms_2500[3], 0, 1000), None);
        let res_cauchy = re_cauchy.push(0, &syms_2500[5], 0, 1000);
        assert_eq!(res_cauchy.as_deref(), Some(ct_2500.as_slice()));
    }

    #[test]
    fn repair_with_id_produces_identical_wire_trimming() {
        let params = FlowClass::Bulk.params();
        let ct: Vec<u8> = (0..1400usize).map(|i| (i % 251) as u8).collect();
        let mut enc = FecEncoder::new();
        let regular = enc.encode(&ct, params, 2);
        let retx = enc.repair_with_id(&ct, params, regular[0].object_id, 2);

        assert_eq!(regular.len(), retx.len());
        for (a, b) in regular.iter().zip(retx.iter()) {
            assert_eq!(a.data.len(), b.data.len());
            assert_eq!(a.data, b.data);
            assert_eq!(a.payload_id, b.payload_id);
            assert_eq!(a.object_size, b.object_size);
        }
    }

    #[test]
    fn dynamic_symbol_size_transition_preserves_inflight_objects() {
        let mut re = FecReassembler::new(1200, 64);
        let mut enc = FecEncoder::new();

        // Object 1: 2400B at symbol_size 1200 (K=2, Shard 0: 1200B, Shard 1: 1200B)
        let ct1 = vec![0x41u8; 2400];
        let mut params1 = FlowClass::Bulk.params();
        params1.symbol_size = 1200;
        let syms1 = enc.encode(&ct1, params1, 1);
        assert_eq!(syms1[0].data.len(), 1200);

        // Receive shard 0 of Object 1 at t=10
        assert_eq!(re.push(101, &syms1[0], 10, 1000), None);
        assert_eq!(re.in_flight(), 1);

        // Dynamic MTU upgrade: the sender moves to 1500. The receiver needs no
        // change: it reads each object's symbol size from its symbols.

        // Object 2 arrives: encoded with new symbol_size 1500 (1400B -> K=1, Shard 0: 1400B)
        let ct2 = vec![0x42u8; 1400];
        let mut params2 = FlowClass::Default.params();
        params2.symbol_size = 1500;
        let syms2 = enc.encode(&ct2, params2, 1);
        assert_eq!(syms2[0].data.len(), 1400);

        let res2 = re.push(102, &syms2[0], 20, 1000);
        assert_eq!(
            res2.as_deref(),
            Some(ct2.as_slice()),
            "Object 2 decodes with new symbol_size"
        );

        // Now shard 1 of Object 1 arrives (still using 1200B encoding)
        // Reassembler must NOT reject or corrupt Object 1 because its in-flight state is preserved
        let res1 = re.push(101, &syms1[1], 30, 1000);
        assert_eq!(
            res1.as_deref(),
            Some(ct1.as_slice()),
            "Object 1 completes using preserved in-flight parameters"
        );
    }

    #[test]
    fn test_object_table_churn_and_backward_shift() {
        let mut table = ObjectTable::new(64);
        assert!(table.is_empty());
        assert_eq!(table.len(), 0);

        let dummy = || ObjState {
            payload: Vec::new(),
            seen_mask: [0; 4],
            source_count: 0,
            total_count: 0,
            k: 1,
            shard_len: 100,
            object_size: 100,
            scheme: rs::Scheme::Pq,
            done: false,
            expires_at_ms: 1000,
            repair_shards: Vec::new(),
            repair_pool: Vec::new(),
        };

        // Insert 64 objects (keys 100..164)
        for k in 100..164u64 {
            table.insert(k, dummy());
        }
        assert_eq!(table.len(), 64);
        assert!(!table.is_empty());

        // Remove even keys: 100, 102, ...
        for k in (100..164u64).step_by(2) {
            let removed = table.remove(&k);
            assert!(removed.is_some());
        }
        assert_eq!(table.len(), 32);

        // Verify odd keys are still present and accessible via get and index
        for k in (101..164u64).step_by(2) {
            assert!(table.contains_key(&k));
            assert_eq!(table.get(&k).unwrap().shard_len, 100);
            assert_eq!(table[&k].shard_len, 100);
        }

        // Re-inserting an existing key replaces its value and returns the old state
        let mut updated = dummy();
        updated.shard_len = 999;
        let old = table.insert(101, updated);
        assert!(old.is_some());
        assert_eq!(old.unwrap().shard_len, 100);
        assert_eq!(table.get(&101).unwrap().shard_len, 999);
        assert_eq!(table.len(), 32);

        // Verify even keys are gone
        for k in (100..164u64).step_by(2) {
            assert!(!table.contains_key(&k));
            assert!(table.get(&k).is_none());
        }

        // Re-insert 32 new keys
        for k in 200..232u64 {
            table.insert(k, dummy());
        }
        assert_eq!(table.len(), 64);
    }

    #[test]
    fn test_is_seen_and_mark_seen_bounds() {
        let mut mask = [0u64; 4];
        assert!(!is_seen(&mask, 0));
        assert!(!is_seen(&mask, 1));
        assert!(!is_seen(&mask, 255));
        assert!(!is_seen(&mask, 256));

        mark_seen(&mut mask, 1);
        assert!(!is_seen(&mask, 0));
        assert!(is_seen(&mask, 1));

        mark_seen(&mut mask, 255);
        assert!(is_seen(&mask, 255));

        // 256 must be ignored safely without panic or out of bounds
        mark_seen(&mut mask, 256);
        assert!(!is_seen(&mask, 256));
    }

    #[test]
    fn test_hash_key_exact_vector() {
        assert_eq!(hash_key(1, 0x3f), 37);
        assert_eq!(hash_key(1, 0x7f), 101);
        assert_eq!(hash_key(2, 0x3f), 10);
        assert_eq!(hash_key(42, 0x3f), 34);
        assert_eq!(hash_key(100, 0x3f), 52);
        assert_eq!(hash_key(0x1234_5678_9abc_def0, 0x3f), 6);
        assert_eq!(hash_key(0xdead_beef_cafe_babe, 0x3f), 44);
    }

    #[test]
    fn test_object_table_backward_shift_wraparound() {
        let dummy = |shard_len| ObjState {
            payload: Vec::new(),
            seen_mask: [0; 4],
            source_count: 0,
            total_count: 0,
            k: 1,
            shard_len,
            object_size: 100,
            scheme: rs::Scheme::Pq,
            done: false,
            expires_at_ms: 1000,
            repair_shards: Vec::new(),
            repair_pool: Vec::new(),
        };

        // Table capacity 8: verify correct slot lookup, removal, and remaining key accessibility
        // across candidate probe buckets without interference between adjacent keys.
        let mut t1 = ObjectTable::new(8);
        t1.insert(49, dummy(49));
        t1.insert(61, dummy(61));
        t1.insert(3, dummy(3));
        assert!(t1.remove(&49).is_some());
        assert_eq!(t1.get(&61).unwrap().shard_len, 61);
        assert_eq!(t1.get(&3).unwrap().shard_len, 3);
        assert!(t1.get(&49).is_none());

        let mut t2 = ObjectTable::new(8);
        t2.insert(17, dummy(17));
        t2.insert(49, dummy(49));
        t2.insert(3, dummy(3));
        assert!(t2.remove(&17).is_some());
        assert_eq!(t2.get(&49).unwrap().shard_len, 49);
        assert_eq!(t2.get(&3).unwrap().shard_len, 3);
        assert!(t2.get(&17).is_none());
    }

    #[test]
    fn test_fec_reassembler_is_empty_and_unrecoverable() {
        let mut re = FecReassembler::new(1200, 16);
        assert!(re.is_empty());
        assert_eq!(re.in_flight(), 0);
        assert_eq!(re.unrecoverable_count(), 0);

        let params = FlowClass::Bulk.params();
        let ct = vec![0x11u8; 2400];
        let mut enc = FecEncoder::new();
        let syms1 = enc.encode(&ct, params, 1);
        let syms2 = enc.encode(&ct, params, 1);
        let syms3 = enc.encode(&ct, params, 1);

        // Push first symbol of object 1 -> in flight (at now_ms = 0, deadline_ms = 1000)
        assert!(re.push(1, &syms1[0], 0, 1000).is_none());
        assert!(!re.is_empty());
        assert_eq!(re.in_flight(), 1);
        assert_eq!(re.unrecoverable_count(), 0);

        // Push first symbol of object 2 -> in flight (at now_ms = 0, deadline_ms = 1000)
        assert!(re.push(2, &syms2[0], 0, 1000).is_none());
        assert_eq!(re.in_flight(), 2);
        assert_eq!(re.unrecoverable_count(), 0);

        // Advance time to 5000ms and push for object 3:
        // Sweeps both object 1 and 2 past their 1000ms deadline.
        assert!(re.push(3, &syms3[0], 5000, 1000).is_none());
        assert_eq!(re.unrecoverable_count(), 2);
        assert_ne!(re.unrecoverable_count(), 0);
        assert_ne!(re.unrecoverable_count(), 1);
    }

    #[test]
    fn test_completed_objects_do_not_increment_unrecoverable() {
        let params = FlowClass::Default.params();
        let ct = vec![0x22u8; 1200];
        let mut enc = FecEncoder::new();
        let syms1 = enc.encode(&ct, params, 0); // K=1
        let syms2 = enc.encode(&ct, params, 0);

        // Part A: FIFO deadline sweep does not count completed object as unrecoverable
        let mut re_sweep = FecReassembler::new(1200, 16);
        let completed = re_sweep.push(1, &syms1[0], 0, 1000);
        assert!(completed.is_some());
        assert_eq!(re_sweep.unrecoverable_count(), 0);

        // Push symbol for object 2 at 5000ms: sweeps object 1 (done == true)
        let _ = re_sweep.push(2, &syms2[0], 5000, 1000);
        assert_eq!(re_sweep.unrecoverable_count(), 0);

        // Part B: Capacity eviction does not count completed object as unrecoverable
        let mut re_evict = FecReassembler::new(1200, 1);
        let completed = re_evict.push(1, &syms1[0], 0, 100_000);
        assert!(completed.is_some());
        assert_eq!(re_evict.unrecoverable_count(), 0);

        // Max objects is 1. Pushing symbol for object 2 evicts completed object 1.
        let _ = re_evict.push(2, &syms2[0], 0, 100_000);
        assert_eq!(re_evict.unrecoverable_count(), 0);
    }

    #[test]
    fn test_capacity_eviction_of_incomplete_object_increments_unrecoverable() {
        let params = FlowClass::Bulk.params();
        let ct = vec![0x11u8; 2400]; // K=2
        let mut enc = FecEncoder::new();
        let syms1 = enc.encode(&ct, params, 1);
        let syms2 = enc.encode(&ct, params, 1);

        let mut re = FecReassembler::new(1200, 1);
        // Push only 1 of 2 shards for object 1 (incomplete)
        assert!(re.push(1, &syms1[0], 0, 100_000).is_none());
        assert_eq!(re.unrecoverable_count(), 0);

        // Capacity is 1. Pushing symbol for object 2 evicts incomplete object 1.
        assert!(re.push(2, &syms2[0], 0, 100_000).is_none());
        assert_eq!(re.unrecoverable_count(), 1);
        assert_ne!(re.unrecoverable_count(), 0);
    }

    #[test]
    fn test_fec_encoder_symbols_encoded() {
        let mut enc = FecEncoder::new();
        assert_eq!(enc.symbols_encoded(), 0);
        let params = FlowClass::Bulk.params();
        let ct = vec![0x11u8; 2400];
        let syms = enc.encode(&ct, params, 3);
        assert_eq!(syms.len(), 5);
        assert_eq!(enc.symbols_encoded(), 5);
        assert_ne!(enc.symbols_encoded(), 0);
        assert_ne!(enc.symbols_encoded(), 1);
    }

    #[test]
    fn test_recycled_repair_pool_buffer_length_regression() {
        let params = FlowClass::Bulk.params();
        let mut enc = FecEncoder::new();

        // Object 1: K=4 (requiring 4 repair pool slots)
        let ct1 = vec![0x42u8; 4800];
        let syms1 = enc.encode(&ct1, params, 2); // K=4, M=2

        let mut re = FecReassembler::new(1200, 4);

        // Receive with 1 loss: 3 source symbols + 1 repair symbol
        assert!(re.push(1, &syms1[0], 0, 100_000).is_none());
        assert!(re.push(1, &syms1[1], 0, 100_000).is_none());
        assert!(re.push(1, &syms1[2], 0, 100_000).is_none());
        // syms1[4] is repair shard (symbol_index = 4 >= k)
        let recovered1 = re.push(1, &syms1[4], 0, 100_000);
        assert!(recovered1.is_some());

        // Object 1 is completed. Evict or let it be recycled by pushing other objects.
        // Now Object 2 has K=1 (ct2 = 500 bytes)
        let ct2 = vec![0x99u8; 500];
        let syms2 = enc.encode(&ct2, params, 1); // K=1, M=1
                                                 // Object 2 receives ONLY the repair shard (syms2[1], symbol_index = 1 >= k)
                                                 // This forces popping from the recycled repair_pool where buffers had len == 0.
        let recovered2 = re.push(2, &syms2[1], 10, 100_000);
        assert!(recovered2.is_some());
        assert_eq!(recovered2.unwrap(), ct2);
    }

    #[test]
    fn test_pool_buffers_capped_at_max_pool_buffers() {
        let params = FlowClass::Bulk.params();
        let mut enc = FecEncoder::new();
        let mut re = FecReassembler::new(1200, 256);

        // Feed and complete 32 objects
        for i in 1..=32u64 {
            let ct = vec![0x11u8; 1000];
            let syms = enc.encode(&ct, params, 0);
            let res = re.push(i, &syms[0], 0, 100_000);
            assert!(res.is_some());
        }

        // Trigger sweeping/recycling
        for i in 33..=40u64 {
            let ct = vec![0x22u8; 1000];
            let syms = enc.encode(&ct, params, 0);
            let _ = re.push(i, &syms[0], 0, 100_000);
        }

        assert!(re.pool_payloads.len() <= MAX_POOL_BUFFERS);
        assert!(re.pool_repair_shards.len() <= MAX_POOL_BUFFERS);
        assert!(re.pool_repair_pools.len() <= MAX_POOL_BUFFERS);
    }

    #[test]
    fn test_push_borrowed_expired_recycling_and_pool_limit() {
        let params = FlowClass::Bulk.params();
        let mut enc = FecEncoder::new();
        let mut re = FecReassembler::new(1200, 2);

        // 1. Initial push on a fresh object
        let ct = vec![0x33u8; 2000];
        let syms = enc.encode(&ct, params, 0); // K=2
                                               // Push symbol 0 at t=0 with deadline 10 ms (expires at t=10)
        assert!(re.push_borrowed(1, &syms[0], 0, 10).is_none());
        assert_eq!(re.pool_payloads.len(), 0);

        // 2. Second symbol arrives at t=11 (past deadline).
        // Must mark done, return None, and recycle the non-empty payload to pool_payloads.
        assert!(re.push_borrowed(1, &syms[1], 11, 10).is_none());
        assert_eq!(
            re.pool_payloads.len(),
            1,
            "expired non-empty payload must be recycled to pool"
        );
        assert!(
            re.pool_payloads[0].capacity() >= 2000,
            "recycled payload buffer must retain allocated capacity"
        );

        // 3. A subsequent duplicate/late symbol arrives at t=12 for the same expired object.
        // Since state.payload is now empty, it must NOT recycle an empty vector into pool_payloads.
        assert!(re.push_borrowed(1, &syms[1], 12, 10).is_none());
        assert_eq!(
            re.pool_payloads.len(),
            1,
            "already-drained payload must not be re-added to pool"
        );

        // 4. Object 2 arrives and later expires when pool_payloads is ALREADY at pool_limit (2).
        // It must NOT exceed pool_limit.
        let ct2 = vec![0x44u8; 2000];
        let syms2 = enc.encode(&ct2, params, 0);
        assert!(re.push_borrowed(2, &syms2[0], 20, 10).is_none());
        // acquire_buffers popped 1 payload, so pool_payloads.len() is 0.
        // Pad pool_payloads to pool_limit (2) to test capacity bounding.
        re.pool_payloads.push(Vec::new());
        re.pool_payloads.push(Vec::new());
        assert_eq!(re.pool_payloads.len(), 2);

        // Second symbol for object 2 arrives past deadline (t=35 > 30).
        assert!(re.push_borrowed(2, &syms2[1], 35, 10).is_none());
        assert_eq!(
            re.pool_payloads.len(),
            2,
            "pool must not exceed capacity 2 when already full"
        );
    }

    #[test]
    fn encode_with_id_arena_encodes_with_explicit_id() {
        let mut arena = FecScratchArena::new();
        let params = crate::FlowParams {
            symbol_size: 64,
            initial_repair_ratio: 0.0,
            deadline: std::time::Duration::from_millis(10),
            arq: false,
        };
        let syms = FecEncoder::encode_with_id_arena(b"hello world", params, 42, 1, &mut arena);
        assert_eq!(syms.len(), 2);
        assert_eq!(syms[0].object_id, 42);
        assert_eq!(syms[0].data.as_slice(), b"hello world");
    }

    #[test]
    fn push_zero_copy_k1_borrows_input_dedupes_and_skips_pool_alloc() {
        let params = FlowClass::Default.params();
        let ct = vec![0xA5u8; 512];
        let mut enc = FecEncoder::new();
        let syms = enc.encode(&ct, params, 1); // K=1, R=1
        assert_eq!(syms.len(), 2);

        let mut re = FecReassembler::new(params.symbol_size, 16);
        let decoded = re
            .push_zero_copy(10, &syms[0], 100, 50)
            .expect("K=1 source symbol decodes immediately");
        assert!(
            std::ptr::eq(decoded.as_ptr(), syms[0].data.as_ptr()),
            "K=1 push_zero_copy must borrow symbol.data without copying"
        );
        assert_eq!(decoded, ct.as_slice());

        // Duplicate / repair symbol for the same object_key must still be deduped.
        assert!(re.push_zero_copy(10, &syms[0], 101, 50).is_none());
        assert!(re.push_zero_copy(10, &syms[1], 102, 50).is_none());

        // Sweeping the K=1 tombstone must not populate any recycle pools.
        let syms2 = enc.encode(&ct, params, 0);
        assert!(re.push_zero_copy(11, &syms2[0], 200, 50).is_some());
        assert!(re.pool_payloads.is_empty());
        assert!(re.pool_repair_shards.is_empty());
        assert!(re.pool_repair_pools.is_empty());

        // push_borrowed also decodes K=1 cleanly via single_scratch.
        let syms3 = enc.encode(&ct, params, 0);
        let borrowed = re.push_borrowed(12, &syms3[0], 201, 50).unwrap();
        assert_eq!(borrowed, ct.as_slice());
        assert_eq!(re.objects.capacity(), 1, "serial objects share one slot");
    }

    #[test]
    fn overlapping_objects_grow_the_table_without_losing_the_first() {
        let params = FlowClass::Default.params();
        let mut enc = FecEncoder::new();
        let mut re = FecReassembler::new(params.symbol_size, 256);
        let payload = ciphertext(2 * usize::from(params.symbol_size), 1);
        let first = enc.encode(&payload, params, 1);
        let second = enc.encode(b"second", params, 0);
        let third = enc.encode(b"third", params, 0);
        assert!(re.push_zero_copy(42, &first[0], 10, 50).is_none());
        assert_eq!(re.objects.capacity(), 1);
        assert_eq!(
            re.push_zero_copy(43, &second[0], 20, 50),
            Some(b"second".as_slice())
        );
        assert_eq!(re.objects.capacity(), 256);
        assert_eq!(re.objects[&42].expires_at_ms, 60);
        // Once the table has grown, a third object must leave the second
        // object's duplicate suppression intact while the first is pending.
        assert_eq!(
            re.push_zero_copy(44, &third[0], 21, 50),
            Some(b"third".as_slice())
        );
        assert!(re.push_zero_copy(43, &second[0], 22, 50).is_none());
        assert_eq!(
            re.push_zero_copy(42, &first[2], 30, 50),
            Some(payload.as_slice())
        );
        assert_eq!(re.unrecoverable_count(), 0);
        assert_eq!(re.recovered_count(), 1);
    }

    // --- Mismatched symbol sizes (#535) ---

    /// Deterministic ciphertext of `len` bytes.
    fn ciphertext(len: usize, seed: u32) -> Vec<u8> {
        (0..len)
            .map(|i| {
                let x = u32::try_from(i).unwrap().wrapping_mul(2_654_435_761) ^ seed;
                (x >> 13) as u8
            })
            .collect()
    }

    fn params_at(class: FlowClass, symbol_size: u16) -> crate::FlowParams {
        let mut p = class.params();
        p.symbol_size = symbol_size;
        p
    }

    /// Decode `order` (indices into `syms`) with a reassembler built for
    /// `receiver_size`; returns the decoded object, if any.
    fn decode_in_order(syms: &[Symbol], order: &[usize], receiver_size: u16) -> Option<Vec<u8>> {
        let mut re = FecReassembler::new(receiver_size, 64);
        let mut out = None;
        for &i in order {
            if let Some(obj) = re.push(7, &syms[i], 0, 1000) {
                assert!(out.is_none(), "an object decodes once");
                out = Some(obj);
            }
        }
        out
    }

    /// Every (sender size, receiver size) pair the PLPMTUD ladder, the
    /// configured `mtu + 48` and the QUIC sizes can produce decodes, for
    /// single- and multi-symbol objects, whichever symbol arrives first.
    #[test]
    fn decodes_at_the_senders_symbol_size_whatever_the_receivers() {
        let sizes = [972u16, 1120, 1134, 1200, 1320, 1436, 1448, 1530];
        let lens = [
            60usize, 1000, 1120, 1121, 1300, 1416, 1448, 1449, 2440, 4000,
        ];
        for &tx in &sizes {
            for &rx in &sizes {
                for &len in &lens {
                    let ct = ciphertext(len, u32::from(tx) ^ u32::try_from(len).unwrap());
                    let mut enc = FecEncoder::new();
                    let syms = enc.encode(&ct, params_at(FlowClass::Default, tx), 0);
                    let n = syms.len();
                    let forward: Vec<usize> = (0..n).collect();
                    let backward: Vec<usize> = (0..n).rev().collect();
                    for order in [&forward, &backward] {
                        assert_eq!(
                            decode_in_order(&syms, order, rx).as_deref(),
                            Some(ct.as_slice()),
                            "tx {tx} rx {rx} len {len} order {order:?}"
                        );
                    }
                }
            }
        }
    }

    /// Repair still works across sizes, including when the short last source
    /// symbol is the first to arrive and a source symbol is lost.
    #[test]
    fn recovers_losses_at_the_senders_symbol_size() {
        for (tx, rx) in [(1120u16, 1448u16), (1448, 1120), (1320, 1530), (1530, 1320)] {
            for class in [FlowClass::Bulk, FlowClass::Realtime] {
                let ct = ciphertext(3000, u32::from(tx));
                let mut enc = FecEncoder::new();
                let syms = enc.encode(&ct, params_at(class, tx), 2);
                let k = 3000usize.div_ceil(usize::from(tx));
                assert_eq!(syms.len(), k + 2);
                // Last source first, then repairs, losing source 0.
                let mut order = vec![k - 1];
                order.extend(k..k + 2);
                order.extend(1..k - 1);
                assert_eq!(
                    decode_in_order(&syms, &order, rx).as_deref(),
                    Some(ct.as_slice()),
                    "tx {tx} rx {rx} {class:?}"
                );
                // Losing the last source symbol instead.
                let order: Vec<usize> = (0..k - 1).chain(k..k + 1).collect();
                assert_eq!(
                    decode_in_order(&syms, &order, rx).as_deref(),
                    Some(ct.as_slice()),
                    "tx {tx} rx {rx} {class:?}, last source lost"
                );
            }
        }
    }

    /// A short last source symbol whose length also reads as a full symbol
    /// (here 880 bytes, index 1 of 2000 at 1120) is held, not trusted.
    #[test]
    fn short_last_source_symbol_first_is_held_until_a_second_symbol() {
        let ct = ciphertext(2000, 9);
        let mut enc = FecEncoder::new();
        let syms = enc.encode(&ct, params_at(FlowClass::Default, 1120), 0);
        assert_eq!(syms.len(), 2);
        assert_eq!(syms[1].data.len(), 880);
        assert_eq!(
            geometry_from_symbol(2000, 1, 880),
            Some(Geometry::Ambiguous)
        );
        let mut re = FecReassembler::new(1530, 64);
        assert_eq!(re.push(3, &syms[1], 0, 1000), None);
        assert_eq!(re.in_flight(), 1, "held while its layout is unknown");
        // A duplicate of the held symbol settles nothing.
        assert_eq!(re.push(3, &syms[1], 0, 1000), None);
        assert_eq!(
            re.push(3, &syms[0], 0, 1000).as_deref(),
            Some(ct.as_slice())
        );
    }

    #[test]
    fn layout_from_one_symbol() {
        use Geometry::{Ambiguous, Known};
        assert_eq!(
            geometry_from_symbol(1400, 0, 1400),
            Some(Known { k: 1, sym: 1400 })
        );
        assert_eq!(
            geometry_from_symbol(1400, 2, 1400),
            Some(Known { k: 1, sym: 1400 })
        );
        assert_eq!(
            geometry_from_symbol(1400, 0, 1120),
            Some(Known { k: 2, sym: 1120 })
        );
        assert_eq!(
            geometry_from_symbol(1400, 2, 1120),
            Some(Known { k: 2, sym: 1120 })
        );
        assert_eq!(geometry_from_symbol(1400, 1, 280), Some(Ambiguous));
        assert_eq!(geometry_from_symbol(1400, 1, 1120), Some(Ambiguous));
        assert_eq!(geometry_from_symbol(1400, 0, 1401), None);
        assert_eq!(geometry_from_symbol(1400, 0, 0), None);
        // A full symbol so small that K would not fit a GF(256) codeword.
        assert_eq!(geometry_from_symbol(1400, 0, 5), None);
        assert_eq!(geometry_from_symbol(255, 0, 1), None, "K = 255");
        assert_eq!(
            geometry_from_symbol(254, 0, 1),
            Some(Known { k: 254, sym: 1 })
        );
    }

    /// Source symbol `index` of `ct` cut at `sym`, under `scheme`.
    fn source_symbol(ct: &[u8], sym: usize, index: usize, scheme: rs::Scheme) -> Symbol {
        let start = index * sym;
        Symbol {
            object_id: 0,
            object_size: u32::try_from(ct.len()).unwrap(),
            payload_id: pack_payload_id(u16::try_from(index).unwrap(), scheme.to_u8()),
            data: ct[start..ct.len().min(start + sym)].to_vec(),
        }
    }

    /// A held symbol's object expires: a second symbol after the deadline
    /// settles nothing, and the object counts as lost when swept; one right
    /// at the deadline still completes it.
    #[test]
    fn pending_object_expires_at_its_deadline() {
        let ct = ciphertext(2000, 21);
        let last = source_symbol(&ct, 1120, 1, rs::Scheme::Cauchy);
        let first = source_symbol(&ct, 1120, 0, rs::Scheme::Cauchy);
        let mut re = FecReassembler::new(1120, 64);
        assert_eq!(re.push(3, &last, 0, 1000), None);
        assert_eq!(
            re.push(3, &first, 1000, 1000).as_deref(),
            Some(ct.as_slice())
        );

        let mut re = FecReassembler::new(1120, 64);
        assert_eq!(re.push(3, &last, 0, 1000), None);
        assert_eq!(re.push(3, &first, 1001, 1000), None, "past the deadline");
        assert_eq!(re.unrecoverable_count(), 0);
        // Another object sweeps the expired one: never decoded.
        let other = source_symbol(&ct, 1120, 0, rs::Scheme::Cauchy);
        let _ = re.push(4, &other, 1002, 1000);
        assert_eq!(re.unrecoverable_count(), 1);
    }

    /// A second symbol under another scheme does not settle a held
    /// symbol's layout (here it would settle the wrong one: 880-byte
    /// symbols); the right one still completes it.
    #[test]
    fn pending_object_ignores_another_schemes_symbol() {
        let ct = ciphertext(2000, 22);
        let mut re = FecReassembler::new(1120, 64);
        let last = source_symbol(&ct, 1120, 1, rs::Scheme::Cauchy);
        assert_eq!(re.push(3, &last, 0, 1000), None);
        let other = source_symbol(&ct, 880, 0, rs::Scheme::Pq);
        assert_eq!(re.push(3, &other, 0, 1000), None);
        let first = source_symbol(&ct, 1120, 0, rs::Scheme::Cauchy);
        assert_eq!(re.push(3, &first, 0, 1000).as_deref(), Some(ct.as_slice()));
    }

    /// P+Q has two repair rows: an index at or past K+2 settles nothing (it
    /// would settle 880-byte symbols, K=3, here).
    #[test]
    fn pending_pq_object_ignores_an_index_past_its_repair_rows() {
        let ct = ciphertext(2000, 23);
        let mut re = FecReassembler::new(1120, 64);
        let last = source_symbol(&ct, 1120, 1, rs::Scheme::Pq);
        assert_eq!(re.push(3, &last, 0, 1000), None);
        let mut bogus = source_symbol(&ct, 880, 0, rs::Scheme::Pq);
        bogus.payload_id = pack_payload_id(5, rs::Scheme::Pq.to_u8());
        assert_eq!(re.push(3, &bogus, 0, 1000), None);
        let first = source_symbol(&ct, 1120, 0, rs::Scheme::Pq);
        assert_eq!(re.push(3, &first, 0, 1000).as_deref(), Some(ct.as_slice()));
        // Under Cauchy the same index is a repair row, which settles it.
        let syms = FecEncoder::new().encode(&ct, params_at(FlowClass::Bulk, 880), 3);
        assert_eq!(syms.len(), 6);
        assert_eq!(
            parse_payload_id(&syms[5].payload_id),
            Some((5, rs::Scheme::Cauchy))
        );
        assert_eq!(syms[2].data.len(), 240);
        let mut re = FecReassembler::new(1120, 64);
        assert_eq!(re.push(3, &syms[2], 0, 1000), None);
        assert_eq!(re.push(3, &syms[5], 0, 1000), None);
        assert_eq!(
            re.push(3, &syms[0], 0, 1000).as_deref(),
            Some(ct.as_slice())
        );
    }

    /// Symbol sizes up to 65,535 bytes are taken, larger ones are not.
    #[test]
    fn pending_object_takes_symbols_up_to_the_largest_size() {
        for (sym, ok) in [(MAX_SYMBOL_SIZE, true), (MAX_SYMBOL_SIZE + 1, false)] {
            let ct = ciphertext(sym + 30_000, 24);
            let mut re = FecReassembler::new(1120, 64);
            let last = source_symbol(&ct, sym, 1, rs::Scheme::Cauchy);
            assert_eq!(last.data.len(), 30_000);
            assert_eq!(re.push(3, &last, 0, 1000), None);
            let first = source_symbol(&ct, sym, 0, rs::Scheme::Cauchy);
            let got = re.push(3, &first, 0, 1000);
            assert_eq!(got.as_deref(), ok.then_some(ct.as_slice()), "{sym}");
        }
    }

    /// A symbol claiming another size for an object in flight is dropped,
    /// whatever its length fits.
    #[test]
    fn object_in_flight_keeps_its_size() {
        let ct = ciphertext(2000, 25);
        let mut re = FecReassembler::new(1120, 64);
        let first = source_symbol(&ct, 1120, 0, rs::Scheme::Cauchy);
        assert_eq!(re.push(3, &first, 0, 1000), None);
        let other = ciphertext(2240, 26);
        let wrong = source_symbol(&other, 1120, 1, rs::Scheme::Cauchy);
        assert_eq!(wrong.data.len(), 1120);
        assert_eq!(re.push(3, &wrong, 0, 1000), None);
        let last = source_symbol(&ct, 1120, 1, rs::Scheme::Cauchy);
        assert_eq!(re.push(3, &last, 0, 1000).as_deref(), Some(ct.as_slice()));
    }

    /// A second symbol that fits no layout with the held one is dropped and
    /// the object stays pending; the right symbol still completes it.
    #[test]
    fn pending_object_rejects_an_inconsistent_second_symbol() {
        let ct = ciphertext(2000, 4);
        let mut enc = FecEncoder::new();
        let syms = enc.encode(&ct, params_at(FlowClass::Default, 1120), 0);
        let mut re = FecReassembler::new(1120, 64);
        assert_eq!(re.push(3, &syms[1], 0, 1000), None);
        let mut bogus = syms[0].clone();
        bogus.payload_id = pack_payload_id(5, bogus.payload_id[3]);
        bogus.data.truncate(1000);
        assert_eq!(re.push(3, &bogus, 0, 1000), None);
        assert_eq!(
            re.push(3, &syms[0], 0, 1000).as_deref(),
            Some(ct.as_slice())
        );
    }
}

#[cfg(kani)]
#[allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]
pub mod kani_proofs {
    use super::{is_seen, mark_seen};

    #[kani::proof]
    pub fn verify_seen_mask_bounds_and_distinctness() {
        let mut mask = [0u64; 4];
        let idx1: u16 = kani::any();
        let idx2: u16 = kani::any();

        assert!(!is_seen(&mask, idx1));
        mark_seen(&mut mask, idx1);
        assert_eq!(is_seen(&mask, idx1), idx1 < 256);

        kani::cover!(idx1 < 64, "word 0");
        kani::cover!(idx1 >= 64 && idx1 < 256, "words 1..3");
        kani::cover!(idx1 >= 256, "out-of-range index ignored");

        if idx1 != idx2 {
            assert!(
                !is_seen(&mask, idx2),
                "marking idx1 must not set distinct idx2"
            );
        }
    }

    #[kani::proof]
    pub fn verify_seen_mask_idempotent() {
        let mut mask: [u64; 4] = kani::any();
        let idx: u16 = kani::any();

        mark_seen(&mut mask, idx);
        let after_first = mask;
        mark_seen(&mut mask, idx);
        kani::cover!(idx < 256, "in-range idempotent mark");
        kani::cover!(idx >= 256, "out-of-range no-op");
        assert_eq!(mask, after_first);
    }
}
