//! Adaptive Reed–Solomon-FEC transport: per-flow classification, the adaptive
//! redundancy controller, and thin ARQ. Implemented across M5; this
//! milestone fixes the public surface and the flow taxonomy.
#![deny(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg_attr(
    not(test),
    deny(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_possible_wrap
    )
)]

// The only module that may use `unsafe` (#569): the SIMD GF(256) kernels and
// their runtime-feature dispatch. It overrides the deny above with an inner
// `#![allow(unsafe_code)]`; tests/unsafe_confinement_test.rs keeps it the only one.
pub mod rs_simd;
pub use rs_simd::{
    avx2_supported, avx512bw_supported, gfni_supported, neon_supported, ssse3_supported,
    wasm_simd_supported,
};

#[cfg(any(test, kani))]
pub mod rs_simd_kani;

pub mod rlnc;
pub use rlnc::{RlncDecoder, RlncEncoder};

mod rlc;
pub mod rlnc_window;
pub use rlnc_window::{RepairHeader, WindowDecoder, CODEC_RLC_V1, CODEC_RLNC_V1};

pub mod classify;
pub use classify::{is_pure_tcp_ack, is_tcp_handshake, Classifier, FlowKey, PolicyRule};

pub mod flow;
pub use flow::FlowTable;

pub mod control;
pub use control::AdaptiveController;

pub mod plpmtu;
pub use plpmtu::{
    ControlFrame, PlpmtuController, MAGIC_MTU_PROBE, MAGIC_MTU_PROBE_ACK, MAX_PROBE_ATTEMPTS,
    PLPMTU_LADDER, PROBE_INTERVAL_MS, REPROBE_INTERVAL_MS,
};

pub mod pmtu;
pub use pmtu::{
    clamp_tcp_mss, clamp_tcp_mss_for_mtu, is_tcp_syn, max_mss_for_mtu, maybe_clamp_tcp_syn,
    update_csum_16, PmtuManager, UnderlayTier,
};

pub mod fec;
pub use fec::{
    hash_key, shard_for_fec_symbol, FecEncoder, FecReassembler, FecScratchArena, ObjState,
    ObjectTable, Symbol,
};

pub mod gf256;

pub mod rs;

pub mod feedback;
pub use feedback::{LossReport, MAX_NACK};

pub mod lossdetect;
pub use lossdetect::LossDetector;

pub mod counter_map;
pub mod retxbuf;
pub use retxbuf::RetxBuffer;

pub mod rtt;
pub use rtt::RttEstimator;

pub mod reorder;
pub use reorder::{
    FlowReorderState, ReorderBuffer, ReorderOutcome, ReorderSlot, MAX_CONCURRENT_TRACKED_FLOWS,
    MAX_FLOW_REORDER_SLOTS, MAX_SLOT_PACKET_LEN,
};

use std::time::Duration;

/// The FEC codec a session codes with, chosen at the encode/decode boundary
/// (#570). Each symbol's `payload_id[0]` names its codec, so a receiver tells
/// them apart per symbol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FecCodec {
    /// Systematic Reed-Solomon within each object (RS-v1): every object, and
    /// the copies of one-symbol objects. The default, and what a session
    /// falls back to when the peer does not support RLNC.
    #[default]
    Rs,
    /// RS-v1 for every object's own symbols, but the proactive copies of
    /// one-symbol objects become sliding-window RLNC repairs over recent
    /// one-symbol objects ([`crate::rlnc_window`]). Only when both peers say
    /// they support it.
    Rlnc,
    /// Per-class dispatch (#491). Realtime uses short RLNC windows.
    /// Default uses RLC for consecutive sources when the peer supports
    /// it, and RLNC otherwise. Bulk and Ack use RS throughout.
    Hybrid,
}

impl FecCodec {
    /// Whether this mode uses sliding repairs for eligible copies in `class`.
    #[must_use]
    pub fn codes_copies(self, class: FlowClass) -> bool {
        match self {
            Self::Rs => false,
            Self::Rlnc => matches!(class, FlowClass::Bulk | FlowClass::Default),
            Self::Hybrid => matches!(class, FlowClass::Realtime | FlowClass::Default),
        }
    }
}

/// Latency/reliability class assigned to a flow by the classifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FlowClass {
    /// Latency-critical (games/voice): tiny block, no ARQ.
    Realtime,
    /// Bulk / L2-IXP: larger block, heavier redundancy, ARQ on.
    Bulk,
    /// Baseline when nothing else applies.
    #[default]
    Default,
    /// Pure TCP acknowledgments: elevated proactive FEC, 0-RTT, no reactive ARQ.
    Ack,
}

/// Per-class FEC parameters.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FlowParams {
    /// Reed–Solomon symbol size for this class (fixed, so it need not be signaled per packet).
    pub symbol_size: u16,
    /// Initial proactive repair fraction (the controller adjusts from here).
    pub initial_repair_ratio: f32,
    /// How long to keep a partially-received object before evicting it.
    pub deadline: Duration,
    /// Whether this class uses reactive ARQ (wired in M6).
    pub arq: bool,
}

impl FlowClass {
    /// Default FEC parameters for this class.
    pub fn params(self) -> FlowParams {
        match self {
            FlowClass::Realtime => FlowParams {
                symbol_size: 1200,
                initial_repair_ratio: 0.15,
                deadline: Duration::from_millis(20),
                arq: false,
            },
            FlowClass::Bulk => FlowParams {
                symbol_size: 1200,
                initial_repair_ratio: 0.05,
                deadline: Duration::from_millis(500),
                arq: true,
            },
            FlowClass::Default => FlowParams {
                symbol_size: 1200,
                initial_repair_ratio: 0.0,
                deadline: Duration::from_millis(100),
                arq: false,
            },
            FlowClass::Ack => FlowParams {
                symbol_size: 1200,
                initial_repair_ratio: 0.30,
                deadline: Duration::from_millis(40),
                arq: false,
            },
        }
    }
}

/// Map a `FlowClass` to a stable small index for keying arrays / maps.
fn class_index(c: FlowClass) -> usize {
    match c {
        FlowClass::Realtime => 0,
        FlowClass::Bulk => 1,
        FlowClass::Default => 2,
        FlowClass::Ack => 3,
    }
}

/// Per-packet TCP hints for the repair planner. Outbound workers carry
/// these alongside the flow class while other packets are classified.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PacketProtection {
    handshake: bool,
    young: bool,
}

/// The FEC transport: classifies, encodes sealed frames into symbols, and
/// reassembles received symbols back into frames.
pub struct Transport {
    classifier: Classifier,
    encoder: FecEncoder,
    controllers: [AdaptiveController; 4],
    reassemblers: [Option<FecReassembler>; 4],
    /// Reed–Solomon symbol size applied to every class's [`FlowParams`], overriding
    /// the per-class default from `FlowClass::params()`. Raw/obf mode passes
    /// `1200` (byte-identical to the pre-3c.1 hardcode); QUIC mode (Tasks 4/5)
    /// will pass a different value.
    symbol_size: u16,
    /// Timestamp of the latest classified packet, pacing duplicate emission.
    now_ms: u64,
    protection: PacketProtection,
    /// Source symbols planned for sending, all classes (#522).
    source_symbols_planned: u64,
    /// Repair symbols planned for sending, all classes: the wire cost of FEC
    /// in symbols, next to [`Self::source_symbols_planned`] (#522).
    repair_symbols_planned: u64,
    /// Symbols built by [`Self::repair_object`]: ARQ retransmissions (#522).
    retransmit_symbols: u64,
    /// Whether the caller sends the copies of one-symbol objects itself, later
    /// (see [`Self::set_defer_copies`]).
    defer_copies: bool,
    /// Copies the latest planned object is owed (see
    /// [`Self::take_deferred_copies`]).
    deferred_copies: u32,
    /// Builds deferred copies: [`Self::copy_symbol`] encodes the source again
    /// to reach one repair symbol, which must not count as sent.
    copy_encoder: FecEncoder,
    /// Copies built by [`Self::copy_symbol`], for [`Self::total_symbols_tx`].
    copies_built: u64,
    /// The codec this session codes copies with (#570).
    fec_codec: FecCodec,
    /// Shared-window budget for a peer that announced RLC and can steer repairs.
    sliding: Option<control::SlidingCredit>,
    /// Loss observed while waiting for this epoch's codec confirmation.
    pending_sliding_rate: control::SlidingRate,
    /// RLNC repairs sent in place of copies, for [`Self::total_symbols_tx`].
    rlnc_repairs_built: u64,
    /// Members of RLNC repairs recovered and opened, for
    /// [`Self::fec_recovered_count`].
    rlnc_recovered: u64,
    /// RLC counters have the same lifetime and accounting as RLNC.
    rlc_repairs_built: u64,
    rlc_recovered: u64,
    /// Both sliding codecs share the same bounded equation workspace.
    rlnc_rx: Option<Box<rlnc_window::WindowDecoder>>,
}

/// Measured loss, averaged, above which a young TCP connection's packets get
/// the handshake's protection.
const YOUNG_TCP_MIN_LOSS: f32 = 0.0025;

/// Repair symbols a TCP SYN or SYN-ACK is sent with at least, whatever the
/// link is doing: three copies in all, so 10% random loss drops one in a
/// thousand. A lost one costs the inner TCP its 1 s handshake timeout and
/// leaves it growing from a window of a few packets (#312).
const HANDSHAKE_REPAIRS: u32 = 2;

impl Transport {
    /// Build a transport with the given classifier policy rules and Reed–Solomon
    /// `symbol_size`, applied to every class's [`FlowParams`] in place of the
    /// per-class default from `FlowClass::params()`.
    pub fn new(rules: Vec<PolicyRule>, symbol_size: u16) -> Self {
        Self {
            classifier: Classifier::new(rules),
            encoder: FecEncoder::new(),
            controllers: Self::default_controllers(),
            reassemblers: [None, None, None, None],
            symbol_size,
            now_ms: 0,
            protection: PacketProtection::default(),
            source_symbols_planned: 0,
            repair_symbols_planned: 0,
            retransmit_symbols: 0,
            defer_copies: false,
            deferred_copies: 0,
            // Grown on first use: most transports never build a copy.
            copy_encoder: FecEncoder::with_arena_capacity(0, 0),
            copies_built: 0,
            fec_codec: FecCodec::Rs,
            sliding: None,
            pending_sliding_rate: control::SlidingRate::default(),
            rlnc_repairs_built: 0,
            rlnc_recovered: 0,
            rlc_repairs_built: 0,
            rlc_recovered: 0,
            rlnc_rx: None,
        }
    }

    /// Code the copies of one-symbol objects with `codec` from now on. The
    /// caller picks it per peer after matching the two offers.
    pub fn set_fec_codec(&mut self, codec: FecCodec) {
        self.fec_codec = codec;
        if codec != FecCodec::Hybrid {
            self.reset_sliding_path();
        }
    }

    /// Enable shared Default repair credit for a matched hybrid peer only
    /// while it accepts RLC-v1 and can route a repair to its members.
    pub fn set_sliding_default(&mut self, enabled: bool) {
        let c = &self.controllers[class_index(FlowClass::Default)];
        if enabled
            && self.fec_codec == FecCodec::Hybrid
            && c.min_ratio() <= f32::EPSILON
            && c.max_ratio() > f32::EPSILON
        {
            // The RLC announcement may arrive after a queue has formed.
            // Enabling windows must not clear the path's existing backoff.
            let bulk = &self.controllers[class_index(FlowClass::Bulk)];
            self.sliding.get_or_insert_with(|| {
                control::SlidingCredit::for_path(bulk, self.pending_sliding_rate)
            });
        } else if let Some(old) = self.sliding.take() {
            self.pending_sliding_rate = old.estimate;
        }
    }

    /// A new path or policy must earn its own repair and retry budgets.
    pub fn reset_sliding_path(&mut self) {
        self.sliding = None;
        self.pending_sliding_rate = control::SlidingRate::default();
    }

    /// A one-symbol Default packet with no individual copy must be kept
    /// for the shared repair windows of the preceding packets.
    #[must_use]
    pub fn default_sliding_source(&self) -> bool {
        self.sliding.as_ref().is_some_and(|s| s.member)
    }

    /// The codec copies are coded with.
    #[must_use]
    pub fn fec_codec(&self) -> FecCodec {
        self.fec_codec
    }

    /// Did the last packet use the high-rate Default plan? A source
    /// earns credit for this mode even if a clean path needs no copies.
    #[must_use]
    pub fn fast_sliding_default(&self) -> bool {
        self.sliding.as_ref().is_some_and(|s| s.fast)
    }

    /// Whether the latest Default packet qualifies for timely selective
    /// retry. The caller retains that packet under this epoch only.
    #[must_use]
    pub fn retain_sliding_default(&self) -> bool {
        self.sliding.as_ref().is_some_and(|s| s.retain)
    }

    /// Check eligibility without charging a retry that may fail to seal.
    #[must_use]
    pub fn can_slide_retry(&self, len: u16, now_ms: u64) -> bool {
        self.sliding
            .as_ref()
            .is_some_and(|s| s.can_retry(len, now_ms))
    }

    /// Charge one timely Default retry against recent high-rate traffic.
    pub fn take_sliding_retry(&mut self, len: u16, now_ms: u64) -> bool {
        self.sliding
            .as_mut()
            .is_some_and(|s| s.take_retry(len, now_ms))
    }

    /// Count one RLNC repair sent in place of a copy.
    pub fn note_rlnc_repair(&mut self) {
        self.rlnc_repairs_built = self.rlnc_repairs_built.saturating_add(1);
    }

    /// Count one RLNC member recovered: solved by the decoder, then opened
    /// under the AEAD by the caller.
    pub fn note_rlnc_recovered(&mut self) {
        self.rlnc_recovered = self.rlnc_recovered.saturating_add(1);
    }

    /// RLNC repairs sent since this transport started.
    #[must_use]
    pub fn rlnc_repairs_built(&self) -> u64 {
        self.rlnc_repairs_built
    }

    /// Count an RLC repair sent in place of a scheduled copy.
    pub fn note_rlc_repair(&mut self) {
        self.rlc_repairs_built = self.rlc_repairs_built.saturating_add(1);
    }

    /// Count an RLC recovery after the caller authenticates the packet.
    pub fn note_rlc_recovered(&mut self) {
        self.rlc_recovered = self.rlc_recovered.saturating_add(1);
    }

    /// RLC repairs sent since this transport started.
    #[must_use]
    pub fn rlc_repairs_built(&self) -> u64 {
        self.rlc_repairs_built
    }

    /// The shared sliding-window decoder.
    pub fn rlnc_decoder_mut(&mut self) -> &mut rlnc_window::WindowDecoder {
        self.rlnc_rx.get_or_insert_default()
    }

    /// The shared sliding-window decoder, read only.
    #[must_use]
    pub fn rlnc_decoder(&self) -> &rlnc_window::WindowDecoder {
        static EMPTY: rlnc_window::WindowDecoder = rlnc_window::WindowDecoder::new();
        self.rlnc_rx.as_deref().unwrap_or(&EMPTY)
    }

    /// Fresh per-class controllers, indexed by [`class_index`].
    fn default_controllers() -> [AdaptiveController; 4] {
        let mut default_ctrl = AdaptiveController::new_for(FlowClass::Default.params());
        default_ctrl.set_min_ratio(0.0);
        [
            AdaptiveController::new_for(FlowClass::Realtime.params()),
            AdaptiveController::new_for(FlowClass::Bulk.params()),
            default_ctrl,
            AdaptiveController::new_for(FlowClass::Ack.params()),
        ]
    }

    /// Reconfigure shard start object id and stride increment for multi-core scaling.
    pub fn set_shard(&mut self, shard_id: usize, num_shards: usize) {
        self.encoder.set_shard(
            u16::try_from(shard_id).unwrap_or(0),
            u16::try_from(num_shards).unwrap_or(1),
        );
    }

    /// Set the symbol size for future encodes. Decoding does not depend on it:
    /// the reassemblers take each object's symbol size from the peer's symbols,
    /// so the two sides may change size independently (#535).
    pub fn set_symbol_size(&mut self, symbol_size: u16) {
        self.symbol_size = symbol_size;
    }

    /// Return the active symbol size.
    pub fn symbol_size(&self) -> u16 {
        self.symbol_size
    }

    /// `class`'s default [`FlowParams`], with `symbol_size` overridden by the
    /// value this `Transport` was constructed with.
    pub fn params_for(&self, class: FlowClass) -> FlowParams {
        let mut params = class.params();
        params.symbol_size = self.symbol_size;
        params
    }

    /// Classify `inner`, then FEC-encode the sealed `ciphertext` for that class.
    /// `now_ms` is the current wall-clock time in milliseconds, forwarded to the
    /// flow-table heuristic inside the classifier.
    pub fn encode(
        &mut self,
        ciphertext: &[u8],
        inner: &[u8],
        l2: bool,
        now_ms: u64,
    ) -> (FlowClass, Vec<Symbol>) {
        let class = self.classify(inner, l2, now_ms);
        let params = self.params_for(class);
        let source = u32::try_from(ciphertext.len().div_ceil(usize::from(params.symbol_size)))
            .unwrap_or(u32::MAX)
            .max(1);
        let repair = self.next_repairs(class, source, ciphertext.len());
        let syms = self.encoder.encode(ciphertext, params, repair);
        (class, syms)
    }

    /// Classify an inner packet using the internal flow classifier.
    ///
    /// Inspects protocol headers (IPv4, IPv6, TCP, UDP, ICMP) to assign a [`FlowClass`]
    /// governing FEC redundancy parameters and latency trade-offs.
    ///
    /// - `inner`: Raw packet payload (L3 IP packet, or L2 Ethernet frame if `l2` is true).
    /// - `l2`: Whether the payload begins with an Ethernet header.
    /// - `now_ms`: Monotonic millisecond timestamp used for flow state and TCP ACK heuristics.
    ///
    /// # Example
    ///
    /// ```rust
    /// use yip_transport::{FlowClass, Transport};
    ///
    /// let mut transport = Transport::new(vec![], 1200);
    /// let dummy_packet = [
    ///     0x45, 0x00, 0x00, 0x28, 0, 0, 0, 0, 64, 6, 0, 0,
    ///     127, 0, 0, 1, 127, 0, 0, 1,
    /// ];
    /// let class = transport.classify(&dummy_packet, false, 1000);
    /// assert_eq!(class, FlowClass::Default);
    /// ```
    pub fn classify(&mut self, inner: &[u8], l2: bool, now_ms: u64) -> FlowClass {
        self.now_ms = now_ms;
        let class = self.classifier.classify(inner, l2, now_ms);
        self.protection = PacketProtection {
            handshake: is_tcp_handshake(inner, l2),
            young: self.classifier.young_tcp(),
        };
        class
    }

    /// Save the latest classification's hints when sealing asynchronously.
    pub fn take_packet_protection(&mut self) -> PacketProtection {
        std::mem::take(&mut self.protection)
    }

    /// Restore a completed packet's hints immediately before framing it.
    pub fn restore_packet_protection(&mut self, protection: PacketProtection, now_ms: u64) {
        self.protection = protection;
        self.now_ms = now_ms;
    }

    /// Whether any class has measured loss on the link (see [`YOUNG_TCP_MIN_LOSS`]).
    fn link_shows_loss(&self) -> bool {
        self.controllers
            .iter()
            .any(|c| c.is_initialized() && c.ewma_loss() >= YOUNG_TCP_MIN_LOSS)
    }

    /// Repair symbols for the next object of `class`, raised for a TCP
    /// handshake segment (see [`HANDSHAKE_REPAIRS`]).
    ///
    /// With [`Self::set_defer_copies`] on, the caller schedules eligible
    /// one-symbol copies via [`Self::take_deferred_copies`]. A TCP handshake
    /// segment keeps its copies inline.
    fn next_repairs(&mut self, class: FlowClass, source: u32, len: usize) -> u32 {
        let PacketProtection { handshake, young } = self.take_packet_protection();
        let controller = &mut self.controllers[class_index(class)];
        let mut repair = controller.next_repair_count(source, self.now_ms);
        if let Some(sliding) = &mut self.sliding {
            sliding.fast = false;
            sliding.member = false;
            sliding.retain = false;
            if self.defer_copies
                && class == FlowClass::Default
                && source == 1
                && len > 0
                && len <= rlnc_window::MAX_CODED_LEN
                && controller.min_ratio() <= f32::EPSILON
                && controller.max_ratio() > f32::EPSILON
                && !handshake
                && !young
            {
                repair = sliding.plan(repair, len, self.now_ms);
            }
        }
        // FEC off (#560) is off for handshakes too.
        let off = controller.max_ratio() <= f32::EPSILON;
        let young = young && self.link_shows_loss();
        let repair = if (handshake || young) && !off {
            repair.max(HANDSHAKE_REPAIRS)
        } else {
            repair
        };
        self.source_symbols_planned = self
            .source_symbols_planned
            .saturating_add(u64::from(source));
        self.repair_symbols_planned = self
            .repair_symbols_planned
            .saturating_add(u64::from(repair));
        // Hybrid uses the same copy timer for Realtime repairs. The
        // original is always immediate. Handshake and Ack stay inline.
        let deferrable = matches!(class, FlowClass::Bulk | FlowClass::Default)
            || (class == FlowClass::Realtime && self.fec_codec == FecCodec::Hybrid);
        if self.defer_copies && source == 1 && !handshake && deferrable {
            self.deferred_copies = repair;
            return 0;
        }
        self.deferred_copies = 0;
        repair
    }

    /// Let the caller schedule the copies of one-symbol `Bulk` and `Default`
    /// objects separately (#522). Hybrid also schedules `Realtime` copies.
    ///
    /// A copy sent right behind its packet shares its fate under burst loss:
    /// with Gilbert-Elliott runs of 4 the next packet is lost too three times
    /// in four, against p² under random loss. Off by default; the
    /// planners then return the copies with the object, as before.
    pub fn set_defer_copies(&mut self, defer: bool) {
        self.defer_copies = defer;
    }

    /// Copies owed for the object planned last (0 unless
    /// [`Self::set_defer_copies`] is on), and forget them.
    pub fn take_deferred_copies(&mut self) -> u32 {
        std::mem::take(&mut self.deferred_copies)
    }

    /// Repair symbol `index` (1-based, after the source) of a one-symbol
    /// object already sent, cut at `symbol_size`, the size it was first sent
    /// at, so the copy decodes whatever the sender's size is now (#538).
    /// `None` for index 0, an empty object, or one that does not fit one
    /// symbol of that size.
    pub fn copy_symbol_at(
        &mut self,
        ciphertext: &[u8],
        class: FlowClass,
        object_id: u16,
        index: u32,
        symbol_size: u16,
    ) -> Option<Symbol> {
        let mut params = self.params_for(class);
        params.symbol_size = symbol_size;
        if index == 0 {
            return None;
        }
        // An empty object encodes to no symbols, a multi-symbol one to more
        // than 1 + index: both fail the length check.
        let mut syms = self
            .copy_encoder
            .repair_with_id(ciphertext, params, object_id, index);
        if syms.len() != 1 + index as usize {
            return None;
        }
        self.copies_built = self.copies_built.saturating_add(1);
        syms.pop()
    }

    /// Count `n` symbols sent as part of an ARQ retransmission outside
    /// [`Self::repair_object`].
    pub fn note_retransmit_symbols(&mut self, n: u64) {
        self.retransmit_symbols = self.retransmit_symbols.saturating_add(n);
    }

    /// Source symbols planned for sending since this transport started.
    #[must_use]
    pub fn source_symbols_planned(&self) -> u64 {
        self.source_symbols_planned
    }

    /// Repair symbols planned for sending since this transport started: with
    /// [`Self::source_symbols_planned`], what FEC adds to the wire.
    #[must_use]
    pub fn repair_symbols_planned(&self) -> u64 {
        self.repair_symbols_planned
    }

    /// The Bulk class's raw (pre-FEC) loss estimate, `0.0..=1.0`.
    #[must_use]
    pub fn bulk_raw_loss(&self) -> f64 {
        self.controllers[class_index(FlowClass::Bulk)].raw_loss()
    }

    /// Whether the Bulk class is protecting every object up front (copies
    /// sent with each packet) rather than relying on ARQ.
    #[must_use]
    pub fn bulk_proactive(&self) -> bool {
        self.controllers[class_index(FlowClass::Bulk)].is_proactive()
    }

    /// Plan an encode for a ciphertext of `ciphertext_len` bytes without
    /// running RS-FEC yet: allocates `object_id` and returns
    /// `(object_id, repair_count, params)`.
    pub fn plan_encode_with_class(
        &mut self,
        ciphertext_len: usize,
        class: FlowClass,
    ) -> (u16, u32, FlowParams) {
        let params = self.params_for(class);
        let source = u32::try_from(ciphertext_len.div_ceil(usize::from(params.symbol_size)))
            .unwrap_or(u32::MAX)
            .max(1);
        let repair = self.next_repairs(class, source, ciphertext_len);
        let object_id = self.encoder.advance_object_id();
        (object_id, repair, params)
    }

    /// Whether an object of `object_size` bytes in `class` fits in a single
    /// FEC source symbol (`K == 1`).
    #[must_use]
    pub fn is_single_symbol_size(&self, object_size: u32, class: FlowClass) -> bool {
        let symbol_size = u32::from(self.params_for(class).symbol_size);
        object_size > 0 && object_size <= symbol_size
    }

    /// Zero-allocation encode using an explicit pre-computed `FlowClass`.
    ///
    /// Encodes `ciphertext` into Reed-Solomon source and repair symbols using the
    /// redundancy parameters of `class`, writing symbols into the encoder's reused scratch arena.
    ///
    /// Returns a borrowed slice of [`Symbol`]s valid until the next encoding call.
    ///
    /// # Example
    ///
    /// ```rust
    /// use yip_transport::{FlowClass, Transport};
    ///
    /// let mut transport = Transport::new(vec![], 1200);
    /// let ciphertext = vec![0xAB; 1000];
    /// let symbols = transport.encode_scratch_with_class(&ciphertext, FlowClass::Default);
    /// assert!(!symbols.is_empty());
    /// ```
    pub fn encode_scratch_with_class(&mut self, ciphertext: &[u8], class: FlowClass) -> &[Symbol] {
        let params = self.params_for(class);
        let source = u32::try_from(ciphertext.len().div_ceil(usize::from(params.symbol_size)))
            .unwrap_or(u32::MAX)
            .max(1);
        let repair = self.next_repairs(class, source, ciphertext.len());
        self.encoder.encode_scratch(ciphertext, params, repair)
    }

    /// [`Self::encode_scratch_with_class`], also returning the copies the
    /// object is owed (see [`Self::set_defer_copies`]), which the symbols
    /// do not include.
    pub fn encode_scratch_deferring(
        &mut self,
        ciphertext: &[u8],
        class: FlowClass,
    ) -> (u32, &[Symbol]) {
        let params = self.params_for(class);
        let source = u32::try_from(ciphertext.len().div_ceil(usize::from(params.symbol_size)))
            .unwrap_or(u32::MAX)
            .max(1);
        let repair = self.next_repairs(class, source, ciphertext.len());
        let deferred = self.take_deferred_copies();
        (
            deferred,
            self.encoder.encode_scratch(ciphertext, params, repair),
        )
    }

    /// Zero-allocation encode using the transport encoder's internal scratch arena.
    pub fn encode_scratch(
        &mut self,
        ciphertext: &[u8],
        inner: &[u8],
        l2: bool,
        now_ms: u64,
    ) -> (FlowClass, &[Symbol]) {
        let class = self.classify(inner, l2, now_ms);
        let syms = self.encode_scratch_with_class(ciphertext, class);
        (class, syms)
    }

    /// Feed a received symbol for `class`; returns the frame when its object decodes.
    pub fn decode(
        &mut self,
        object_key: u64,
        symbol: &Symbol,
        class: FlowClass,
        now_ms: u64,
    ) -> Option<Vec<u8>> {
        let params = self.params_for(class);
        let idx = class_index(class);
        let deadline_ms = u64::try_from(params.deadline.as_millis()).unwrap_or(u64::MAX);
        self.reassemblers[idx]
            .get_or_insert_with(|| FecReassembler::new(params.symbol_size, 256))
            .push(object_key, symbol, now_ms, deadline_ms)
    }

    /// Feed a received symbol into the FEC reassembler for `class`. Returns a borrowed
    /// slice of the decoded object upon completion with zero heap allocations.
    pub fn decode_borrowed(
        &mut self,
        object_key: u64,
        symbol: &Symbol,
        class: FlowClass,
        now_ms: u64,
    ) -> Option<&[u8]> {
        let params = self.params_for(class);
        let idx = class_index(class);
        let deadline_ms = u64::try_from(params.deadline.as_millis()).unwrap_or(u64::MAX);
        self.reassemblers[idx]
            .get_or_insert_with(|| FecReassembler::new(params.symbol_size, 256))
            .push_borrowed(object_key, symbol, now_ms, deadline_ms)
    }

    /// Feed a received symbol into the FEC reassembler for `class`, borrowing
    /// `symbol.data` directly with zero copies and zero heap allocations for
    /// single-symbol (`K == 1`) source objects.
    pub fn decode_zero_copy<'a>(
        &'a mut self,
        object_key: u64,
        symbol: &'a Symbol,
        class: FlowClass,
        now_ms: u64,
    ) -> Option<&'a [u8]> {
        let params = self.params_for(class);
        let idx = class_index(class);
        let deadline_ms = u64::try_from(params.deadline.as_millis()).unwrap_or(u64::MAX);
        self.reassemblers[idx]
            .get_or_insert_with(|| FecReassembler::new(params.symbol_size, 256))
            .push_zero_copy(object_key, symbol, now_ms, deadline_ms)
    }

    /// Update the classifier flow table with an observed decrypted ingress packet.
    pub fn observe_ingress(&mut self, inner: &[u8], l2: bool, now_ms: u64) {
        self.classifier.observe_ingress(inner, l2, now_ms);
    }

    /// Generate fresh FEC repair symbols for a previously-sent object,
    /// carrying the ORIGINAL `object_id` so the receiver's existing decoder
    /// can be topped up rather than starting a new one.
    ///
    /// Returns all source + `extra_repair` repair symbols — enough that a
    /// receiver that got zero original symbols can still reconstruct.
    pub fn repair_object(
        &mut self,
        ciphertext: &[u8],
        class: FlowClass,
        object_id: u16,
        extra_repair: u32,
    ) -> Vec<Symbol> {
        let params = self.params_for(class);
        let syms = self
            .encoder
            .repair_with_id(ciphertext, params, object_id, extra_repair);
        self.retransmit_symbols = self.retransmit_symbols.saturating_add(syms.len() as u64);
        syms
    }

    /// Symbols built by [`Self::repair_object`] since this transport started:
    /// what ARQ retransmission adds to the wire.
    #[must_use]
    pub fn retransmit_symbols(&self) -> u64 {
        self.retransmit_symbols
    }

    /// As [`Self::repair_object`], cut at `symbol_size`: the size the object
    /// was first sent at, which the receiver's partial copy follows.
    pub fn repair_object_at(
        &mut self,
        ciphertext: &[u8],
        class: FlowClass,
        object_id: u16,
        extra_repair: u32,
        symbol_size: u16,
    ) -> Vec<Symbol> {
        let mut params = self.params_for(class);
        params.symbol_size = symbol_size;
        let syms = self
            .encoder
            .repair_with_id(ciphertext, params, object_id, extra_repair);
        self.retransmit_symbols = self.retransmit_symbols.saturating_add(syms.len() as u64);
        syms
    }

    /// Feed loss at the current packet time. For asynchronous feedback,
    /// pass the time of receipt to [`Self::observe_loss_at`].
    pub fn observe_loss(&mut self, class: FlowClass, loss: f32) {
        self.observe_loss_at(class, loss, self.now_ms);
    }

    /// Apply a loss report at its arrival time, even after an idle period.
    pub fn observe_loss_at(&mut self, class: FlowClass, loss: f32, now_ms: u64) {
        let c = &mut self.controllers[class_index(class)];
        c.observe_loss(loss);
        if class == FlowClass::Default
            && c.min_ratio() <= f32::EPSILON
            && c.max_ratio() > f32::EPSILON
        {
            if let Some(sliding) = &mut self.sliding {
                sliding.observe(loss, now_ms);
            } else {
                let queued = self.controllers[class_index(FlowClass::Bulk)].queue_standing();
                self.pending_sliding_rate.observe(loss, now_ms, queued);
            }
        }
    }

    /// Carry adaptive FEC/loss controller state from a superseded epoch
    /// (`rekey`) so the new epoch keeps the measured path loss and ratio.
    pub fn adopt_controllers_from(&mut self, old: &Self) {
        self.controllers = old.controllers.clone();
        self.sliding = None;
        self.pending_sliding_rate = old
            .sliding
            .as_ref()
            .map_or(old.pending_sliding_rate, |s| s.estimate);
        // The session's FEC counters carry on across the rekey (#522).
        self.source_symbols_planned = old.source_symbols_planned;
        self.repair_symbols_planned = old.repair_symbols_planned;
        self.retransmit_symbols = old.retransmit_symbols;
        self.copies_built = old.copies_built;
        self.rlnc_repairs_built = old.rlnc_repairs_built;
        self.rlnc_recovered = old.rlnc_recovered;
        self.rlc_repairs_built = old.rlc_repairs_built;
        self.rlc_recovered = old.rlc_recovered;
    }

    /// Current repair ratio for the `Bulk` class controller.
    ///
    /// Useful for diagnostics: on a clean link this decays to 0.0 (ARQ bypass
    /// fires, no proactive FEC symbols sent for bulk traffic).
    pub fn bulk_repair_ratio(&self) -> f32 {
        self.controllers[class_index(FlowClass::Bulk)].ratio()
    }

    /// Report `lost` of `sent` `class` packets that carried no parity; see
    /// [`AdaptiveController::observe_unprotected`].
    pub fn observe_unprotected(&mut self, class: FlowClass, lost: u32, sent: u32) {
        self.controllers[class_index(class)].observe_unprotected(lost, sent);
    }

    /// Have ARQ classes protect objects up front on a lossy path instead of
    /// waiting for repair; see [`AdaptiveController::set_proactive`].
    pub fn set_proactive(&mut self, proactive: bool) {
        self.controllers[class_index(FlowClass::Bulk)].set_proactive(proactive);
    }

    /// Have ARQ classes protect every object under heavy loss where a repair
    /// would always be too slow; see
    /// [`AdaptiveController::set_too_long_to_repair`].
    pub fn set_too_long_to_repair(&mut self, too_long: bool) {
        self.controllers[class_index(FlowClass::Bulk)].set_too_long_to_repair(too_long);
    }

    /// See [`AdaptiveController::set_queue_standing`].
    pub fn set_queue_standing(&mut self, standing: bool) {
        self.controllers[class_index(FlowClass::Bulk)].set_queue_standing(standing);
        if let Some(sliding) = &mut self.sliding {
            sliding.set_queue_standing(standing);
        }
    }

    /// Dynamically override the repair ratio across all flow class controllers.
    pub fn set_fec_repair_ratio(&mut self, ratio: f32) {
        self.reset_sliding_path();
        for c in &mut self.controllers {
            c.set_max_ratio(1.0);
            c.set_ratio(ratio);
            c.set_min_ratio(ratio);
        }
    }

    /// Turn FEC off on every class: no parity and no up-front copies, at
    /// any loss, until [`Self::set_fec_repair_ratio`] or
    /// [`Self::clear_fec_repair_floor`] (#560).
    pub fn set_fec_off(&mut self) {
        self.reset_sliding_path();
        for c in &mut self.controllers {
            c.set_max_ratio(0.0);
        }
    }

    /// Whether [`Self::set_fec_off`] is in force.
    pub fn fec_off(&self) -> bool {
        self.controllers
            .iter()
            .all(|c| c.max_ratio() <= f32::EPSILON)
    }

    /// Remove any parity floor set by [`Self::set_fec_repair_ratio`], returning
    /// every class to its own adaptive controller defaults.
    pub fn clear_fec_repair_floor(&mut self) {
        self.reset_sliding_path();
        self.controllers = Self::default_controllers();
    }

    /// Total count of FEC symbols produced by the encoder, deferred copies
    /// included.
    pub fn total_symbols_tx(&self) -> u64 {
        self.encoder
            .symbols_encoded()
            .saturating_add(self.copies_built)
            .saturating_add(self.rlnc_repairs_built)
            .saturating_add(self.rlc_repairs_built)
    }

    /// Total number of objects reconstructed via repair/parity shards across all classes.
    pub fn fec_recovered_count(&self) -> u64 {
        self.reassemblers
            .iter()
            .flatten()
            .map(|r| r.recovered_count())
            .sum::<u64>()
            .saturating_add(self.rlnc_recovered)
            .saturating_add(self.rlc_recovered)
    }

    /// Total number of objects dropped due to expiration or capacity eviction before decoding.
    pub fn fec_unrecoverable_count(&self) -> u64 {
        self.reassemblers
            .iter()
            .flatten()
            .map(|r| r.unrecoverable_count())
            .sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The negotiated codec, RLNC repairs sent and RLNC recoveries are kept
    /// and counted where the data plane reads them (#570).
    #[test]
    fn rlnc_codec_repairs_and_recoveries_are_kept_and_counted() {
        use rlnc_window::{encode_repair, source_meta, Member, RepairHeader, RepairOutcome};
        let mut t = Transport::new(vec![], 1200);
        assert_eq!(t.fec_codec(), FecCodec::Rs);
        t.set_fec_codec(FecCodec::Rlnc);
        assert_eq!(t.fec_codec(), FecCodec::Rlnc);

        let before = t.total_symbols_tx();
        t.note_rlnc_repair();
        t.note_rlnc_repair();
        assert_eq!(t.rlnc_repairs_built(), 2);
        assert_eq!(t.total_symbols_tx(), before + 2);

        // One repair over two members, one lost: the transport's own
        // decoder solves it; it counts as recovered once the caller has
        // opened it.
        let h = RepairHeader::new(2, 1, 1, 0).unwrap();
        let a = vec![0x11u8; 40];
        let b = vec![0x22u8; 60];
        let (ma, mb) = (source_meta(40, false, 0), source_meta(60, false, 0));
        let mut coded = Vec::new();
        let cm = encode_repair(&h, &[(&a, ma), (&b, mb)], &mut coded).unwrap();
        let recovered_before = t.fec_recovered_count();
        assert_eq!(t.rlnc_decoder().pending(), 0);
        assert!(t.rlnc_rx.is_none());
        let out = t
            .rlnc_decoder_mut()
            .on_repair(&h, cm, &coded, 0, |c| match c {
                1 => Member::Known { meta: ma, data: &a },
                _ => Member::Missing,
            });
        assert_eq!(out, RepairOutcome::Recovered(1));
        assert_eq!(t.rlnc_decoder().recovered_total(), 1);
        assert_eq!(t.fec_recovered_count(), recovered_before);
        t.note_rlnc_recovered();
        assert_eq!(t.fec_recovered_count(), recovered_before + 1);
        assert_eq!(
            t.rlnc_decoder_mut().pop_recovered().map(|r| r.data),
            Some(b)
        );
        // Both counts carry across a rekey.
        let mut next = Transport::new(vec![], 1200);
        next.adopt_controllers_from(&t);
        assert_eq!(next.rlnc_repairs_built(), 2);
        assert_eq!(next.fec_recovered_count(), 1);
    }

    #[test]
    fn rlc_and_rlnc_counts_are_distinct_and_survive_rekey() {
        let mut old = Transport::new(vec![], 1200);
        old.note_rlc_repair();
        old.note_rlc_repair();
        old.note_rlnc_repair();
        old.note_rlc_recovered();
        assert_eq!(old.total_symbols_tx(), 3);
        assert_eq!(old.fec_recovered_count(), 1);
        let mut new = Transport::new(vec![], 1200);
        new.adopt_controllers_from(&old);
        assert_eq!(new.rlc_repairs_built(), 2);
        assert_eq!(new.rlnc_repairs_built(), 1);
        assert_eq!(new.total_symbols_tx(), 3);
        assert_eq!(new.fec_recovered_count(), 1);
        assert!(new.rlnc_rx.is_none());
    }

    fn tcp_with_flags(flags: u8, payload: usize) -> Vec<u8> {
        let total = u16::try_from(40 + payload).unwrap();
        let mut p = vec![0x45, 0];
        p.extend_from_slice(&total.to_be_bytes());
        p.extend_from_slice(&[0, 0, 0x40, 0, 64, 6, 0, 0, 10, 9, 0, 2, 10, 9, 0, 1]);
        p.extend_from_slice(&[0xe2, 0x84, 0x14, 0x51, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, flags]);
        p.extend_from_slice(&[0xff, 0xff, 0, 0, 0, 0]);
        p.resize(usize::from(total), 0xaa);
        p
    }

    #[test]
    fn sliding_credit_requires_a_current_hybrid_offer_and_an_unqueued_path() {
        let mut t = Transport::new(vec![], 1200);
        t.set_defer_copies(true);
        for codec in [FecCodec::Rs, FecCodec::Rlnc] {
            t.set_fec_codec(codec);
            t.set_sliding_default(true);
            assert!(t.sliding.is_none());
            assert!(!t.can_slide_retry(1, 0));
        }
        t.set_fec_codec(FecCodec::Hybrid);
        t.set_queue_standing(true);
        t.set_sliding_default(true);
        for _ in 0..64 {
            t.plan_encode_with_class(500, FlowClass::Default);
        }
        assert!(!t.fast_sliding_default());
        t.set_queue_standing(false);
        assert!(!t.can_slide_retry(1, 1));
        for _ in 0..16 {
            t.plan_encode_with_class(500, FlowClass::Default);
        }
        // Repeating the same offer preserves earned credit. Backing off
        // or reverting to an older codec invalidates it immediately.
        t.set_fec_codec(FecCodec::Hybrid);
        t.set_sliding_default(true);
        assert!(t.take_sliding_retry(500, 1));
        assert!(t.can_slide_retry(500, 1));
        t.set_queue_standing(true);
        t.set_queue_standing(false);
        assert!(!t.can_slide_retry(1, 1));
        t.set_fec_codec(FecCodec::Rlnc);
        assert!(t.sliding.is_none());
        assert!(!t.take_sliding_retry(1, 1));
        t.set_fec_codec(FecCodec::Hybrid);
        t.set_sliding_default(true);
        t.set_sliding_default(false);
        assert!(t.sliding.is_none());
    }

    #[test]
    fn sliding_default_honors_the_floor_and_cap_at_each_decision() {
        let eps = f32::EPSILON;
        for (floor, cap, allowed) in [
            (0.0, 1.0, true),
            (eps, 1.0, true),
            (2.0 * eps, 1.0, false),
            (0.0, 2.0 * eps, true),
            (0.0, eps, false),
            (0.0, 0.0, false),
        ] {
            let policy = |t: &mut Transport| {
                let c = &mut t.controllers[class_index(FlowClass::Default)];
                c.set_max_ratio(cap);
                c.set_min_ratio(floor);
            };
            let mut t = Transport::new(vec![], 1200);
            t.set_fec_codec(FecCodec::Hybrid);
            t.set_defer_copies(true);
            policy(&mut t);
            t.set_sliding_default(true);
            assert_eq!(t.sliding.is_some(), allowed, "agreement at {floor}..{cap}");

            // Exercise planning and feedback independently of negotiation.
            // A report received under a floor or with FEC off must not
            // create a sliding repair obligation once the limit is lifted.
            t.clear_fec_repair_floor();
            t.set_sliding_default(true);
            policy(&mut t);
            t.observe_loss(FlowClass::Default, 0.125);
            for _ in 0..64 {
                t.plan_encode_with_class(500, FlowClass::Default);
            }
            assert_eq!(t.fast_sliding_default(), allowed, "plan at {floor}..{cap}");
            t.controllers = Transport::default_controllers();
            for _ in 0..64 {
                t.plan_encode_with_class(500, FlowClass::Default);
            }
            assert_eq!(
                t.default_sliding_source(),
                allowed,
                "loss at {floor}..{cap}"
            );
        }
    }

    #[test]
    fn sliding_sources_are_nonempty_single_symbols_within_the_coding_limit() {
        let limit = rlnc_window::MAX_CODED_LEN;
        // Leave room for one uncodable byte within a single symbol.
        let mut t = Transport::new(vec![], u16::try_from(limit + 1).unwrap());
        t.set_fec_codec(FecCodec::Hybrid);
        t.set_defer_copies(true);
        t.set_sliding_default(true);
        for _ in 0..64 {
            t.plan_encode_with_class(500, FlowClass::Default);
        }
        assert!(t.fast_sliding_default());
        t.observe_loss(FlowClass::Bulk, 0.125);
        t.plan_encode_with_class(500, FlowClass::Default);
        assert!(!t.default_sliding_source());
        t.observe_loss(FlowClass::Default, 0.125);
        for (len, allowed) in [(1, true), (0, false), (limit, true), (limit + 1, false)] {
            t.plan_encode_with_class(len, FlowClass::Default);
            assert_eq!(t.default_sliding_source(), allowed, "length {len}");
            assert_eq!(t.retain_sliding_default(), allowed, "length {len}");
            assert_eq!(t.fast_sliding_default(), allowed, "length {len}");
        }
        t.set_symbol_size(500);
        t.plan_encode_with_class(501, FlowClass::Default);
        assert!(!t.default_sliding_source());
        t.plan_encode_with_class(500, FlowClass::Bulk);
        assert!(!t.default_sliding_source());
        t.set_defer_copies(false);
        t.plan_encode_with_class(500, FlowClass::Default);
        assert!(!t.default_sliding_source());
    }

    #[test]
    fn async_tcp_hints_keep_handshakes_and_young_segments_out_of_sliding_default() {
        // The policy selects Default before the young-flow heuristic runs.
        // A FIN on a second flow exercises the young flag independently.
        // It carries no payload that would qualify it for early Bulk ARQ.
        let rule = PolicyRule {
            proto: Some(6),
            dst_port: Some(443),
            class: FlowClass::Default,
        };
        let mut t = Transport::new(vec![rule], 1200);
        t.set_fec_codec(FecCodec::Hybrid);
        t.set_defer_copies(true);
        t.set_sliding_default(true);
        let mut syn = tcp_with_flags(0x02, 0);
        syn[22..24].copy_from_slice(&443u16.to_be_bytes());
        assert_eq!(t.classify(&syn, false, 1), FlowClass::Default);
        let handshake = t.take_packet_protection();
        let fin = tcp_with_flags(0x11, 0);
        assert_eq!(t.classify(&fin, false, 2), FlowClass::Default);
        let young = t.take_packet_protection();
        assert!(young.young && !young.handshake);
        for (hints, inline) in [(handshake, 3), (young, 1)] {
            t.restore_packet_protection(hints, 3);
            let (owed, symbols) = t.encode_scratch_deferring(&[0; 96], FlowClass::Default);
            assert_eq!((owed, symbols.len()), (0, inline));
            assert!(!t.retain_sliding_default());
            assert_eq!(t.take_packet_protection(), PacketProtection::default());
        }
    }

    #[test]
    fn hybrid_defers_only_eligible_copies_and_respects_fec_off() {
        use FlowClass::{Ack, Bulk, Default, Realtime};
        for (mode, coded, deferred) in [
            (FecCodec::Rs, [false; 4], [false, true, true, false]),
            (
                FecCodec::Rlnc,
                [false, true, true, false],
                [false, true, true, false],
            ),
            (
                FecCodec::Hybrid,
                [true, false, true, false],
                [true, true, true, false],
            ),
        ] {
            let mut tx = Transport::new(vec![], 1120);
            tx.set_fec_codec(mode);
            tx.set_defer_copies(true);
            for (i, class) in [Realtime, Bulk, Default, Ack].into_iter().enumerate() {
                assert_eq!(mode.codes_copies(class), coded[i]);
                tx.set_fec_repair_ratio(1.0);
                let (owed, symbols) = tx.encode_scratch_deferring(&[1; 200], class);
                assert_eq!(owed, u32::from(deferred[i]));
                assert_eq!(symbols.len(), if deferred[i] { 1 } else { 2 });
                tx.set_fec_off();
                let (owed, symbols) = tx.encode_scratch_deferring(&[1; 200], class);
                assert_eq!((owed, symbols.len()), (0, 1));
            }
        }
    }

    #[test]
    fn hybrid_keeps_systematic_cauchy_for_bulk_at_k16() {
        let mut tx = Transport::new(vec![], 1120);
        tx.set_fec_codec(FecCodec::Hybrid);
        tx.set_defer_copies(true);
        let data: Vec<u8> = (0u8..=255).cycle().take(16 * 1120 - 7).collect();
        for r in 2u8..=4 {
            tx.set_fec_repair_ratio(f32::from(r) / 16.0);
            let (owed, symbols) = tx.encode_scratch_deferring(&data, FlowClass::Bulk);
            assert_eq!(owed, 0);
            let r = usize::from(r);
            assert_eq!(symbols.len(), 16 + r);
            assert!(symbols.iter().all(|s| s.payload_id[3] == rs::SCHEME_CAUCHY));
            for (symbol, chunk) in symbols.iter().zip(data.chunks(1120)) {
                assert!(!symbol.is_repair());
                assert_eq!(symbol.data, chunk);
            }
            // Discard R sources. The ordinary RS receiver needs no hybrid mode.
            let mut rx = FecReassembler::new(1120, 256);
            let recovered = symbols[r..].iter().find_map(|sym| rx.push(1, sym, 1, 500));
            assert_eq!(recovered.as_deref(), Some(data.as_slice()));
        }
        // Smaller objects retain their natural geometry.
        tx.set_fec_repair_ratio(1.0);
        let (owed, symbols) = tx.encode_scratch_deferring(&data[..1000], FlowClass::Bulk);
        assert_eq!((owed, symbols.len()), (1, 1));
    }

    #[test]
    fn decode_zero_copy_borrows_k1_and_dedupes() {
        let mut tx = Transport::new(vec![], 1200);
        let mut rx = Transport::new(vec![], 1200);
        let payload = vec![0x7Cu8; 300];
        let syms = tx.encode_scratch_with_class(&payload, FlowClass::Default);
        let sym = syms[0].clone();
        let out = rx
            .decode_zero_copy(1, &sym, FlowClass::Default, 10)
            .expect("single symbol decodes");
        assert!(std::ptr::eq(out.as_ptr(), sym.data.as_ptr()));
        assert_eq!(out, payload.as_slice());
        assert!(rx
            .decode_zero_copy(1, &sym, FlowClass::Default, 11)
            .is_none());
    }

    /// A TCP connection's first packets are as costly to lose as its SYN: with
    /// nothing sent after them the tunnel cannot see the gap, and the inner
    /// TCP's retransmission timeout leaves it crawling (#312). While the link
    /// shows loss they go out three times; later packets and clean links are
    /// unaffected.
    #[test]
    fn young_tcp_connections_get_copies_while_the_link_is_lossy() {
        let data = tcp_with_flags(0x18, 37);

        let mut clean = Transport::new(vec![], 1200);
        let class = clean.classify(&data, false, 0);
        assert_eq!(
            clean.encode_scratch_with_class(&[0u8; 80], class).len(),
            1,
            "clean link"
        );

        let mut lossy = Transport::new(vec![], 1200);
        lossy.observe_loss(FlowClass::Default, 0.05);
        let mut sizes = Vec::new();
        for i in 0..20 {
            let class = lossy.classify(&data, false, i);
            sizes.push(lossy.encode_scratch_with_class(&[0u8; 80], class).len());
        }
        assert!(sizes[..16].iter().all(|&n| n == 3), "first 16: {sizes:?}");
        assert!(
            sizes[16..].iter().all(|&n| n < 3),
            "later packets: {sizes:?}"
        );

        // Loss measured, and measured to be nil: no copies.
        let mut measured_clean = Transport::new(vec![], 1200);
        measured_clean.observe_loss(FlowClass::Default, 0.0);
        let class = measured_clean.classify(&data, false, 0);
        let n = measured_clean
            .encode_scratch_with_class(&[0u8; 80], class)
            .len();
        assert_eq!(n, 1, "loss measured at zero");

        // A young UDP flow is not a TCP connection.
        let mut udp = data.clone();
        udp[9] = 17;
        let mut lossy_udp = Transport::new(vec![], 1200);
        lossy_udp.observe_loss(FlowClass::Default, 0.05);
        let class = lossy_udp.classify(&udp, false, 0);
        let n = lossy_udp.encode_scratch_with_class(&[0u8; 80], class).len();
        assert!(n < 3, "young UDP got {n} symbols");
    }

    /// A lost SYN or SYN-ACK costs the inner TCP its 1 s handshake timeout and
    /// leaves it starting with a congestion window of a few packets (#312), so
    /// both go out three times over whatever else the link is doing.
    #[test]
    fn tcp_handshake_segments_go_out_three_times() {
        let mut t = Transport::new(vec![], 1200);
        for flags in [0x02, 0x12] {
            t.classify(&tcp_with_flags(flags, 0), false, 0);
            let syms = t.encode_scratch_with_class(&[0u8; 60], FlowClass::Default);
            assert_eq!(
                syms.len(),
                3,
                "flags {flags:#x}: one source and two repairs"
            );
        }
        // Nothing else is affected: a plain data segment, an ACK, an RST.
        for flags in [0x18, 0x10, 0x04, 0x14] {
            let class = t.classify(&tcp_with_flags(flags, 0), false, 0);
            let syms = t.encode_scratch_with_class(&[0u8; 60], class);
            assert!(
                syms.len() < 3,
                "flags {flags:#x} got {} symbols",
                syms.len()
            );
        }
    }

    /// #560 review: FEC off is off for TCP handshakes and young TCP too,
    /// and the flags do not carry over once FEC is back on.
    #[test]
    fn fec_off_sends_no_handshake_or_young_tcp_copies_under_loss() {
        let mut t = Transport::new(vec![], 1200);
        t.observe_loss(FlowClass::Default, 0.10);
        t.set_fec_off();
        for (what, flags, payload) in [("SYN", 0x02, 0), ("young TCP", 0x18, 37)] {
            let class = t.classify(&tcp_with_flags(flags, payload), false, 0);
            let n = t.encode_scratch_with_class(&[0u8; 80], class).len();
            assert_eq!(n, 1, "{what}: no repairs with FEC off");
        }
        // Back on: a plain object after the off-time handshake is not raised.
        t.clear_fec_repair_floor();
        let n = t
            .encode_scratch_with_class(&[0u8; 80], FlowClass::Default)
            .len();
        assert!(n < 3, "no stale handshake raise: {n}");
    }

    #[test]
    fn default_flow_class_is_default() {
        assert_eq!(FlowClass::default(), FlowClass::Default);
    }

    #[test]
    fn transport_encodes_classifies_and_decodes_through_loss() {
        let mut tx = Transport::new(vec![], 1200);
        let mut rx = Transport::new(vec![], 1200);
        // a "sealed ciphertext" blob + the inner packet used only for classification
        let ciphertext: Vec<u8> = (0..4000u32)
            .map(|i| u8::try_from(i % 251).unwrap())
            .collect();
        let mut inner = vec![0u8; 64];
        inner[0] = 0x45;
        inner[1] = 46 << 2; // DSCP EF -> Realtime
        let (class, mut syms) = tx.encode(&ciphertext, &inner, false, 0);
        assert_eq!(class, FlowClass::Realtime);
        // drop every 6th symbol; decode the rest
        let mut out = None;
        for (i, s) in syms.drain(..).enumerate() {
            if i % 6 == 0 {
                continue;
            }
            if let Some(frame) = rx.decode(u64::from(s.object_id), &s, class, 0) {
                out = Some(frame);
                break;
            }
        }
        assert_eq!(out.as_deref(), Some(ciphertext.as_slice()));
    }

    /// `bulk_repair_ratio` must return the Bulk controller's actual live ratio.
    /// Kills the `replace ... with 0.0/1.0/-1.0` mutants (line 192): the
    /// initial Bulk ratio (0.05) is none of those constants, and it must also
    /// move when loss is observed.
    #[test]
    fn bulk_repair_ratio_reflects_controller_state() {
        let mut t = Transport::new(vec![], 1200);
        let initial = FlowClass::Bulk.params().initial_repair_ratio;
        assert!(
            (t.bulk_repair_ratio() - initial).abs() < 1e-6,
            "initial bulk_repair_ratio must equal the class's initial ratio ({initial}), got {}",
            t.bulk_repair_ratio()
        );
        t.observe_loss(FlowClass::Bulk, 0.5);
        assert!(
            t.bulk_repair_ratio() > initial,
            "bulk_repair_ratio must rise after observed loss, got {}",
            t.bulk_repair_ratio()
        );
        assert_ne!(t.bulk_repair_ratio(), 0.0);
        assert_ne!(t.bulk_repair_ratio(), 1.0);
        assert_ne!(t.bulk_repair_ratio(), -1.0);
    }

    #[test]
    fn observe_loss_routes_to_correct_class_controller() {
        let mut t = Transport::new(vec![], 1200);
        // Feed heavy loss to Bulk class; Realtime and Default ratios should be unaffected
        let bulk_ratio_before = t.controllers[class_index(FlowClass::Bulk)].ratio();
        let realtime_ratio_before = t.controllers[class_index(FlowClass::Realtime)].ratio();
        t.observe_loss(FlowClass::Bulk, 0.5);
        let bulk_ratio_after = t.controllers[class_index(FlowClass::Bulk)].ratio();
        let realtime_ratio_after = t.controllers[class_index(FlowClass::Realtime)].ratio();
        assert!(
            bulk_ratio_after > bulk_ratio_before,
            "bulk ratio rises under 50% loss"
        );
        assert_eq!(
            realtime_ratio_after, realtime_ratio_before,
            "realtime ratio unaffected"
        );
    }

    #[test]
    fn decode_late_symbol_returns_none_after_completion() {
        let mut tx = Transport::new(vec![], 1200);
        let mut rx = Transport::new(vec![], 1200);
        let ciphertext: Vec<u8> = (0..1200u32)
            .map(|i| u8::try_from(i % 251).unwrap())
            .collect();
        let inner = vec![0u8; 20]; // malformed -> Default class
        let (class, syms) = tx.encode(&ciphertext, &inner, false, 0);
        // Decode to completion
        let mut decoded = false;
        for s in &syms {
            if rx.decode(u64::from(s.object_id), s, class, 0).is_some() {
                decoded = true;
                break;
            }
        }
        assert!(decoded, "object decoded successfully");
        // Push a late/duplicate symbol after decode: should return None
        let late = rx.decode(u64::from(syms[0].object_id), &syms[0], class, 0);
        assert!(late.is_none(), "late symbol returns None after completion");
    }

    #[test]
    fn retransmitted_repair_completes_a_missing_object() {
        // Bulk is the reactive ARQ class that uses retransmission
        let mut tx = Transport::new(vec![], 1200);
        let ct = vec![0x33u8; 2400]; // 2 source symbols
        let mut inner = vec![0u8; 24];
        inner[0] = 0x45; // IPv4, IHL 5 (20 bytes)
        inner[1] = 8 << 2; // DSCP 8 -> Bulk
        inner[9] = 6; // TCP
        let (cls, syms) = tx.encode(&ct, &inner, false, 0);
        assert_eq!(cls, FlowClass::Bulk);
        let oid = syms[0].object_id; // the original object's identity
                                     // Deliver only ONE symbol of a 2-source-symbol object; decode stalls.
        let mut rx = Transport::new(vec![], 1200);
        let mut out = None;
        for s in syms.iter().take(1) {
            out = out.or(rx.decode(u64::from(s.object_id), s, cls, 0));
        }
        assert!(out.is_none(), "one symbol short -> not yet decoded");
        // Retransmit: fresh repair symbols carrying the SAME object_id top up the decoder.
        let repair = tx.repair_object(&ct, cls, oid, 2);
        assert!(
            repair.iter().all(|s| s.object_id == oid),
            "repair reuses object identity"
        );
        for s in &repair {
            out = out.or(rx.decode(u64::from(s.object_id), s, cls, 0));
        }
        assert_eq!(out.as_deref(), Some(ct.as_slice()));
    }

    #[test]
    fn classify_ipv6_ef_maps_to_realtime() {
        let mut tx = Transport::new(vec![], 1200);
        let ciphertext = vec![0u8; 100];
        // Construct a minimal IPv6 packet with Traffic Class EF (DSCP 46)
        // IPv6 header: version(4b)=6, TC(8b)=0xB8 (DSCP 46 << 2), Flow(20b), ...
        // Byte 0: 0x60 | (TC >> 4), Byte 1: (TC << 4) | ...
        // TC = 46 << 2 = 184 = 0xB8
        // Byte 0 = 0x60 | (0xB8 >> 4) = 0x60 | 0x0B = 0x6B
        // Byte 1 = (0xB8 << 4) & 0xF0 = 0x80
        let mut inner = vec![0u8; 44]; // 40-byte IPv6 header + 4 bytes L4
        inner[0] = 0x6B; // version=6, TC high nibble = 0xB
        inner[1] = 0x80; // TC low nibble = 0x8, flow = 0
        inner[6] = 17; // next header = UDP
                       // dst port at offset 40 + 2 = 42
        inner[42] = 0x13;
        inner[43] = 0x88; // port 5000
        let (class, _syms) = tx.encode(&ciphertext, &inner, false, 0);
        assert_eq!(class, FlowClass::Realtime);
    }

    // ── 3c.1 Task 2: parameterized symbol_size ──────────────────────────────

    /// `Transport::new`'s `symbol_size` overrides every class's `FlowParams`,
    /// replacing the per-class default from `FlowClass::params()`.
    #[test]
    fn transport_new_overrides_symbol_size_for_every_class() {
        let t = Transport::new(vec![], 1150);
        for class in [
            FlowClass::Realtime,
            FlowClass::Bulk,
            FlowClass::Default,
            FlowClass::Ack,
        ] {
            assert_eq!(
                t.params_for(class).symbol_size,
                1150,
                "{class:?} FlowParams.symbol_size must be overridden to the constructed value"
            );
        }
    }

    /// `Transport::new(vec![], 1200)` reproduces the pre-3c.1 hardcoded
    /// default — the byte-identical raw/obf-mode invariant.
    #[test]
    fn transport_new_default_symbol_size_is_1200() {
        let t = Transport::new(vec![], 1200);
        for class in [
            FlowClass::Realtime,
            FlowClass::Bulk,
            FlowClass::Default,
            FlowClass::Ack,
        ] {
            assert_eq!(t.params_for(class).symbol_size, 1200);
        }
    }

    /// So does the state of the queue: what is lost while one stands is not the
    /// path's.
    #[test]
    fn a_standing_queue_reaches_the_bulk_class() {
        let mut t = Transport::new(vec![], 1200);
        let clean = t.bulk_raw_loss();
        for (standing, raises) in [(true, false), (false, true)] {
            t.set_queue_standing(standing);
            t.observe_unprotected(FlowClass::Bulk, 200, 1_000);
            assert_eq!(t.bulk_raw_loss() > clean, raises);
        }
    }

    /// The switch reaches the bulk class: once loss is seen, every bulk object
    /// carries copies on a path too long to repair under heavy loss.
    #[test]
    fn too_long_to_repair_protects_bulk_objects() {
        let copies = |too_long: bool| {
            let mut t = Transport::new(vec![], 1200);
            for _ in 0..100 {
                t.observe_unprotected(FlowClass::Bulk, 50, 1_000);
            }
            t.observe_loss(FlowClass::Bulk, 0.0);
            t.set_too_long_to_repair(too_long);
            (0..50)
                .map(|_| {
                    t.encode_scratch_with_class(&[7; 100], FlowClass::Bulk)
                        .len()
                        - 1
                })
                .sum::<usize>()
        };
        assert_eq!(copies(true), 100, "two copies each at 5% loss");
        assert!(copies(false) < 10, "proportional to the loss");
    }

    #[test]
    fn test_transport_set_shard() {
        let mut t = Transport::new(vec![], 1200);
        t.set_shard(3, 8);
        let ciphertext = vec![0x42u8; 100];
        let inner = vec![0x42u8; 100];
        let (_class, symbols) = t.encode(&ciphertext, &inner, false, 0);
        assert!(!symbols.is_empty());
        let sym = &symbols[0];
        assert_eq!(
            sym.object_id % 8,
            3,
            "object_id must match configured shard"
        );
    }

    #[test]
    fn test_transport_symbol_size_and_set_symbol_size() {
        let mut t = Transport::new(vec![], 1200);
        assert_eq!(t.symbol_size(), 1200);
        t.set_symbol_size(1050);
        assert_eq!(t.symbol_size(), 1050);
        assert_eq!(t.params_for(FlowClass::Realtime).symbol_size, 1050);
    }

    #[test]
    fn test_transport_observe_ingress_and_fec_recovered_count() {
        let mut t = Transport::new(vec![], 1200);
        assert_eq!(t.fec_recovered_count(), 0);

        let make_udp = |src_ip: [u8; 4], dst_ip: [u8; 4], sport: u16, dport: u16| {
            let mut p = vec![0u8; 100];
            p[0] = 0x45;
            p[9] = 17;
            p[12..16].copy_from_slice(&src_ip);
            p[16..20].copy_from_slice(&dst_ip);
            p[20..22].copy_from_slice(&sport.to_be_bytes());
            p[22..24].copy_from_slice(&dport.to_be_bytes());
            p
        };

        let fwd = make_udp([192, 168, 1, 10], [192, 168, 1, 20], 10000, 20000);
        let rev = make_udp([192, 168, 1, 20], [192, 168, 1, 10], 20000, 10000);

        let (c0, _) = t.encode(&fwd, &fwd, false, 0);
        assert_eq!(c0, FlowClass::Default);

        t.observe_ingress(&rev, false, 10);
        t.observe_ingress(&rev, false, 20);

        let (c1, syms) = t.encode(&fwd, &fwd, false, 30);
        assert_eq!(c1, FlowClass::Realtime);
        assert!(syms.len() >= 2);

        // Receive only the repair symbol (index 1), dropping source symbol 0
        let decoded = t.decode(
            u64::from(syms[1].object_id),
            &syms[1],
            FlowClass::Realtime,
            30,
        );
        assert_eq!(decoded.as_deref(), Some(fwd.as_slice()));
        assert_eq!(t.fec_recovered_count(), 1);
    }

    #[test]
    fn test_transport_decode_borrowed() {
        let mut t = Transport::new(vec![], 1200);
        let payload = b"hello zero-copy world, this is a test payload for decode_borrowed";
        let (class, syms) = t.encode(payload, payload, false, 0);
        assert_eq!(class, FlowClass::Default);
        assert!(!syms.is_empty());

        let obj_key = u64::from(syms[0].object_id);
        let res = t.decode_borrowed(obj_key, &syms[0], class, 100);
        assert_eq!(res, Some(payload.as_slice()));
    }

    #[test]
    fn test_transport_set_fec_repair_ratio() {
        let mut t = Transport::new(vec![], 1200);
        t.set_fec_repair_ratio(0.42);
        for class in &[FlowClass::Default, FlowClass::Realtime, FlowClass::Bulk] {
            let ratio = t.controllers[class_index(*class)].ratio();
            assert!((ratio - 0.42).abs() < 1e-5);
            assert!((t.controllers[class_index(*class)].min_ratio() - 0.42).abs() < 1e-5);
        }
    }

    /// Raw-loss evidence and the proactive switch must reach the Bulk controller.
    #[test]
    fn raw_loss_and_proactive_reach_the_bulk_controller() {
        let mut t = Transport::new(vec![], 1200);
        t.observe_unprotected(FlowClass::Bulk, 0, 1_000_000);
        let raw = t.controllers[class_index(FlowClass::Bulk)].raw_loss();
        assert!(raw < 1e-5, "{raw}");
        t.observe_unprotected(FlowClass::Bulk, 100_000, 1_000_000);

        t.observe_loss(FlowClass::Bulk, 0.0);
        t.controllers[class_index(FlowClass::Bulk)].set_ratio(0.0);
        let ct = vec![0u8; 1000];
        assert_eq!(t.encode_scratch_with_class(&ct, FlowClass::Bulk).len(), 1);
        t.set_proactive(true);
        assert_eq!(t.encode_scratch_with_class(&ct, FlowClass::Bulk).len(), 3);
        t.set_proactive(false);
        assert_eq!(t.encode_scratch_with_class(&ct, FlowClass::Bulk).len(), 1);
    }

    #[test]
    fn clear_fec_repair_floor_restores_class_defaults() {
        let mut t = Transport::new(vec![], 1200);
        t.set_fec_repair_ratio(0.42);
        t.clear_fec_repair_floor();
        let fresh = Transport::new(vec![], 1200);
        for class in [
            FlowClass::Realtime,
            FlowClass::Bulk,
            FlowClass::Default,
            FlowClass::Ack,
        ] {
            let i = class_index(class);
            assert_eq!(t.controllers[i].ratio(), fresh.controllers[i].ratio());
            assert_eq!(
                t.controllers[i].min_ratio(),
                fresh.controllers[i].min_ratio()
            );
        }
    }

    #[test]
    fn test_transport_default_flow_class_starts_at_zero_parity_and_decays() {
        let mut t = Transport::new(vec![], 1200);
        let default_idx = class_index(FlowClass::Default);
        assert_eq!(t.controllers[default_idx].min_ratio(), 0.0);
        assert_eq!(t.controllers[default_idx].ratio(), 0.0);
        assert_eq!(t.controllers[default_idx].repair_count(1), 0);
        assert_eq!(t.controllers[default_idx].repair_count(10), 0);

        // Loss increases ratio and parity
        t.controllers[default_idx].observe_loss(0.10);
        assert!(t.controllers[default_idx].ratio() >= 0.10);
        assert_eq!(t.controllers[default_idx].repair_count(10), 3);

        // Clean link decays back to zero
        for _ in 0..200 {
            t.controllers[default_idx].observe_loss(0.0);
        }
        assert_eq!(t.controllers[default_idx].ratio(), 0.0);
        assert_eq!(t.controllers[default_idx].repair_count(1), 0);
    }

    #[test]
    fn bulk_proactive_reports_the_bulk_controller() {
        let mut t = Transport::new(vec![], 1200);
        t.observe_unprotected(FlowClass::Bulk, 30, 1_000);
        assert!(!t.bulk_proactive());
        t.set_proactive(true);
        assert!(t.bulk_proactive());
    }

    /// #522: every planned object adds its source and repair symbols to the
    /// counters `yipctl fec` reports as repair overhead.
    #[test]
    fn planned_symbol_counters_add_up_source_and_repair() {
        let mut t = Transport::new(vec![], 1448);
        let (mut source, mut repair) = (0u64, 0u64);
        for len in [100usize, 1416, 3000] {
            let class = FlowClass::Bulk;
            let (_, r, params) = t.plan_encode_with_class(len, class);
            source += len.div_ceil(usize::from(params.symbol_size)) as u64;
            repair += u64::from(r);
        }
        assert_eq!(t.source_symbols_planned(), source);
        assert_eq!(t.repair_symbols_planned(), repair);
        assert_eq!(source, 1 + 1 + 3);
        // A fresh transport assumes 1% loss but is not on a long path yet.
        assert!(!t.bulk_proactive());
        assert!(
            (t.bulk_raw_loss() - 0.01).abs() < 1e-12,
            "{}",
            t.bulk_raw_loss()
        );
        // With repairs planned, they count too.
        t.set_fec_repair_ratio(0.5);
        let (_, r, _) = t.plan_encode_with_class(3000, FlowClass::Bulk);
        assert!(r > 0);
        assert_eq!(t.repair_symbols_planned(), repair + u64::from(r));
        assert_eq!(t.source_symbols_planned(), source + 3);
    }

    /// #522: `bulk_raw_loss` is the Bulk controller's estimate, not another
    /// class's.
    #[test]
    fn bulk_raw_loss_follows_the_bulk_controller() {
        let mut t = Transport::new(vec![], 1448);
        t.observe_unprotected(FlowClass::Bulk, 0, 1_000_000);
        assert!(t.bulk_raw_loss() < 1e-5, "{}", t.bulk_raw_loss());
        assert_eq!(
            t.bulk_raw_loss(),
            t.controllers[class_index(FlowClass::Bulk)].raw_loss()
        );
    }

    #[test]
    fn test_transport_total_symbols_tx() {
        let mut t = Transport::new(vec![], 1200);
        assert_eq!(t.total_symbols_tx(), 0);
        let data = vec![0x42u8; 2500];
        let inner = vec![0x42u8; 64];
        let (_, syms) = t.encode(&data, &inner, false, 0);
        let count = syms.len() as u64;
        assert!(count >= 3);
        assert_eq!(t.total_symbols_tx(), count);
        assert_ne!(t.total_symbols_tx(), 0);
        assert_ne!(t.total_symbols_tx(), 1);
    }

    #[test]
    fn test_transport_fec_unrecoverable_count() {
        let mut tx = Transport::new(vec![], 1200);
        let mut rx = Transport::new(vec![], 1200);
        assert_eq!(rx.fec_unrecoverable_count(), 0);

        let data = vec![0x55u8; 3000];
        let inner = vec![0x55u8; 64];

        // Encode 2 objects requiring multiple symbols
        let (class1, syms1) = tx.encode(&data, &inner, false, 0);
        let (class2, syms2) = tx.encode(&data, &inner, false, 0);
        assert!(syms1.len() >= 3);
        assert!(syms2.len() >= 3);

        // Decode only the first symbol for each object
        assert!(rx
            .decode(u64::from(syms1[0].object_id), &syms1[0], class1, 0)
            .is_none());
        assert!(rx
            .decode(u64::from(syms2[0].object_id), &syms2[0], class2, 0)
            .is_none());
        assert_eq!(rx.fec_unrecoverable_count(), 0);

        // Sweep both objects past deadline by decoding a single-symbol object at 100_000ms
        let small = vec![0xaau8; 100];
        let (class3, syms3) = tx.encode(&small, &small, false, 100_000);
        // Small 1-symbol object under FlowClass::Default (initial repair ratio = 0.0) has 0 repair symbols
        assert_eq!(syms3.len(), 1);
        let dec3 = rx.decode(u64::from(syms3[0].object_id), &syms3[0], class3, 100_000);
        assert!(dec3.is_some());
        assert_eq!(rx.fec_unrecoverable_count(), 2);
        assert_ne!(rx.fec_unrecoverable_count(), 0);
        assert_ne!(rx.fec_unrecoverable_count(), 1);
        assert_ne!(rx.fec_unrecoverable_count(), 0);
        assert_ne!(rx.fec_unrecoverable_count(), 1);
    }

    #[test]
    fn test_transport_encode_scratch() {
        let mut t = Transport::new(vec![], 1200);
        let ciphertext = vec![0x33u8; 2500];
        let inner = vec![0x44u8; 64];
        let (class, syms) = t.encode_scratch(&ciphertext, &inner, false, 100);
        assert_eq!(class, FlowClass::Default);
        assert!(!syms.is_empty(), "encode_scratch must produce symbols");
        assert!(syms.len() >= 3);
        for s in syms {
            assert!(!s.data.is_empty(), "symbol data must not be empty");
        }

        let classified = t.classify(&inner, false, 100);
        assert_eq!(classified, FlowClass::Default);

        let mut ef_packet = vec![0x45, 46 << 2];
        ef_packet.resize(40, 0);
        let classified_ef = t.classify(&ef_packet, false, 100);
        assert_eq!(classified_ef, FlowClass::Realtime);
        assert_ne!(classified_ef, FlowClass::Default);
        assert_ne!(classified_ef, FlowClass::Bulk);
        assert_ne!(classified_ef, FlowClass::Ack);

        let syms_explicit = t.encode_scratch_with_class(&ciphertext, FlowClass::Realtime);
        assert!(
            !syms_explicit.is_empty(),
            "encode_scratch_with_class must produce symbols"
        );
        assert_eq!(syms_explicit.len(), 4);
    }

    #[test]
    fn is_single_symbol_size_boundaries_and_adopt_controllers() {
        let mut t1 = Transport::new(vec![], 1200);
        let sym = u32::from(t1.params_for(FlowClass::Bulk).symbol_size);
        assert!(!t1.is_single_symbol_size(0, FlowClass::Bulk));
        assert!(t1.is_single_symbol_size(1, FlowClass::Bulk));
        assert!(t1.is_single_symbol_size(sym, FlowClass::Bulk));
        assert!(!t1.is_single_symbol_size(sym + 1, FlowClass::Bulk));

        for _ in 0..10 {
            t1.observe_loss(FlowClass::Bulk, 0.15);
        }
        let ratio = t1.bulk_repair_ratio();
        assert!(ratio > 0.0);
        let mut t2 = Transport::new(vec![], 1200);
        assert!((t2.bulk_repair_ratio() - ratio).abs() > 1e-4);
        t2.adopt_controllers_from(&t1);
        assert!((t2.bulk_repair_ratio() - ratio).abs() < 1e-6);
    }

    /// #522: with deferral on, a one-symbol Bulk or Default object's copies
    /// are owed, not encoded; everything else is encoded as before.
    #[test]
    fn copies_of_one_symbol_objects_are_deferred_only_when_asked() {
        let one = vec![7u8; 1000];
        let two = vec![7u8; 2000];
        let mut t = Transport::new(vec![], 1200);
        t.set_fec_repair_ratio(1.0);
        // Off: copies are encoded with the object.
        let (owed, syms) = t.encode_scratch_deferring(&one, FlowClass::Bulk);
        assert_eq!((owed, syms.len()), (0, 2));
        assert_eq!(t.take_deferred_copies(), 0);
        t.set_defer_copies(true);
        for class in [FlowClass::Bulk, FlowClass::Default] {
            let (owed, syms) = t.encode_scratch_deferring(&one, class);
            assert_eq!((owed, syms.len()), (1, 1), "{class:?}");
            assert_eq!(
                t.take_deferred_copies(),
                0,
                "taken by encode_scratch_deferring"
            );
        }
        for class in [FlowClass::Realtime, FlowClass::Ack] {
            let (owed, syms) = t.encode_scratch_deferring(&one, class);
            assert_eq!(
                (owed, syms.len()),
                (0, 2),
                "{class:?} keeps its copy inline"
            );
        }
        // Two symbols: parity, not a copy.
        let (owed, syms) = t.encode_scratch_deferring(&two, FlowClass::Bulk);
        assert_eq!(owed, 0);
        assert_eq!(syms.len(), 4);
        // The planner path leaves the count for the caller to take.
        let (_, repair, _) = t.plan_encode_with_class(one.len(), FlowClass::Default);
        assert_eq!(repair, 0);
        assert_eq!(t.take_deferred_copies(), 1);
        assert_eq!(t.take_deferred_copies(), 0, "taken once");
        // Owed copies still count as planned repair.
        assert_eq!(t.repair_symbols_planned(), 1 + 1 + 1 + 1 + 1 + 2 + 1);
    }

    /// A TCP SYN keeps its copies inline, deferral or not.
    #[test]
    fn a_tcp_handshake_keeps_its_copies_inline() {
        let mut t = Transport::new(vec![], 1200);
        t.set_defer_copies(true);
        let mut syn = vec![0u8; 40];
        syn[0] = 0x45;
        syn[2..4].copy_from_slice(&40u16.to_be_bytes());
        syn[9] = 6;
        syn[20 + 12] = 5 << 4;
        syn[20 + 13] = 0x02;
        let class = t.classify(&syn, false, 0);
        assert!(
            matches!(class, FlowClass::Bulk | FlowClass::Default),
            "{class:?}"
        );
        let (owed, syms) = t.encode_scratch_deferring(&[1u8; 60], class);
        assert_eq!(owed, 0);
        assert_eq!(syms.len(), 1 + HANDSHAKE_REPAIRS as usize);
    }

    /// A deferred copy is the repair symbol the object would have carried.
    #[test]
    fn copy_symbol_is_the_objects_repair_symbol() {
        let ct: Vec<u8> = (0..900u32).map(|i| (i * 7) as u8).collect();
        for class in [FlowClass::Bulk, FlowClass::Default] {
            let mut t = Transport::new(vec![], 1200);
            let inline: Vec<Symbol> = t.repair_object(&ct, class, 42, 2);
            assert_eq!(t.retransmit_symbols(), 3);
            for index in 1..=2u32 {
                let copy = t
                    .copy_symbol_at(&ct, class, 42, index, 1200)
                    .expect("one symbol");
                assert_eq!(copy, inline[index as usize], "{class:?} #{index}");
            }
            assert_eq!(t.retransmit_symbols(), 3, "copies are not retransmissions");
            assert_eq!(t.total_symbols_tx(), 3 + 2, "each copy counts once");
            assert!(
                t.copy_symbol_at(&ct, class, 42, 0, 1200).is_none(),
                "index 0 is the source"
            );
            assert!(t.copy_symbol_at(&[], class, 42, 1, 1200).is_none());
            assert!(
                t.copy_symbol_at(&[1u8; 1201], class, 42, 1, 1200).is_none(),
                "two symbols"
            );
            assert!(
                t.copy_symbol_at(&[1u8; 1200], class, 42, 1, 1200).is_some(),
                "exactly one"
            );
        }
    }

    #[test]
    fn retransmit_symbols_count_repairs_and_noted_copies() {
        let mut t = Transport::new(vec![], 1200);
        assert_eq!(t.retransmit_symbols(), 0);
        let syms = t.repair_object(&[3u8; 2000], FlowClass::Bulk, 9, 1);
        assert_eq!(syms.len(), 3);
        assert_eq!(t.retransmit_symbols(), 3);
        t.note_retransmit_symbols(2);
        assert_eq!(t.retransmit_symbols(), 5);
        t.note_retransmit_symbols(u64::MAX);
        assert_eq!(t.retransmit_symbols(), u64::MAX, "saturates");
    }

    /// A repair cut at the size the object was first sent at, not the
    /// sender's size now (#538): a receiver holding one 1120-byte symbol
    /// completes the object with it.
    #[test]
    fn repair_object_at_uses_the_given_symbol_size() {
        let ct: Vec<u8> = (0..2000u32).map(|i| (i * 7) as u8).collect();
        let mut tx = Transport::new(vec![], 1120);
        let mut inner = vec![0u8; 24];
        inner[0] = 0x45;
        inner[1] = 8 << 2; // DSCP 8 -> Bulk
        let (cls, syms) = tx.encode(&ct, &inner, false, 0);
        assert_eq!(cls, FlowClass::Bulk);
        assert_eq!(syms[0].data.len(), 1120);
        let oid = syms[0].object_id;
        tx.set_symbol_size(1448);
        let repair = tx.repair_object_at(&ct, cls, oid, 1, 1120);
        assert!(!repair.is_empty());
        assert!(repair
            .iter()
            .all(|s| s.object_id == oid && s.data.len() <= 1120));
        let mut rx = Transport::new(vec![], 1448);
        let mut out = rx.decode(u64::from(oid), &syms[0], cls, 0);
        for s in &repair {
            out = out.or(rx.decode(u64::from(s.object_id), s, cls, 0));
        }
        assert_eq!(out.as_deref(), Some(ct.as_slice()));
    }

    /// #522 review: a rekey carries the session's FEC counters.
    #[test]
    fn a_rekey_carries_the_fec_counters() {
        let mut old = Transport::new(vec![], 1200);
        old.set_fec_repair_ratio(1.0);
        let _ = old.encode_scratch_with_class(&[1u8; 500], FlowClass::Bulk);
        let _ = old.repair_object(&[1u8; 500], FlowClass::Bulk, 3, 1);
        let _ = old.copy_symbol_at(&[1u8; 500], FlowClass::Bulk, 3, 1, 1200);
        let mut new = Transport::new(vec![], 1200);
        new.adopt_controllers_from(&old);
        assert_eq!(new.source_symbols_planned(), old.source_symbols_planned());
        assert_eq!(new.repair_symbols_planned(), old.repair_symbols_planned());
        assert_eq!(new.retransmit_symbols(), 2);
        assert_eq!(new.total_symbols_tx(), 1, "the copy built");
        assert!(new.source_symbols_planned() > 0 && new.repair_symbols_planned() > 0);
    }

    #[test]
    fn fec_off_reports_true_only_after_set_fec_off() {
        let mut t = Transport::new(vec![], 1448);
        assert!(!t.fec_off(), "default transport must not report fec_off");
        t.set_fec_off();
        assert!(t.fec_off(), "set_fec_off must make fec_off return true");
        t.clear_fec_repair_floor();
        assert!(
            !t.fec_off(),
            "clear_fec_repair_floor must restore fec_off to false"
        );
    }
}
