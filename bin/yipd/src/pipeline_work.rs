//! Pipeline worker stage: offloads per-packet AEAD seal/open, FEC encoding,
//! and wire framing/deframing onto `yip-io` worker threads.

use std::net::SocketAddr;
use std::sync::Arc;

use yip_crypto::session::ChaCha20Poly1305Cipher;
use yip_io::pipeline::{Batch, Direction, StageWork, BATCH_PACKETS};
use yip_io::poll::EgressDatagram;
use yip_transport::fec::{FecEncoder, FecScratchArena};
use yip_transport::{FlowClass, FlowParams};
use yip_wire::Codec;

use crate::wire_glue;

/// Result of worker-side inbound processing for one datagram in a [`Batch`].
#[derive(Debug, Clone, Copy)]
pub enum InboundResult {
    /// Could not be fast-pathed on the worker; fall back to `PeerManager::on_udp`.
    Fallback,
    /// Successfully deframed and AEAD-opened in place into `batch.bufs[buf_idx][..pt_len]`.
    Opened {
        peer_idx: usize,
        counter: u64,
        class: FlowClass,
        pt_len: usize,
    },
}

/// One inbound datagram scheduled for worker deframe + open.
pub struct InboundWorkItem {
    pub buf_idx: usize,
    pub peer_idx: usize,
    pub codec: Codec,
    pub recv_cipher: Arc<ChaCha20Poly1305Cipher>,
    pub recv_phase: bool,
    pub bulk_symbol_size: u16,
    pub default_symbol_size: u16,
    pub realtime_symbol_size: u16,
    pub ack_symbol_size: u16,
    pub result: InboundResult,
}

impl InboundWorkItem {
    fn symbol_size_for(&self, class: FlowClass) -> u16 {
        match class {
            FlowClass::Realtime => self.realtime_symbol_size,
            FlowClass::Ack => self.ack_symbol_size,
            FlowClass::Default => self.default_symbol_size,
            FlowClass::Bulk => self.bulk_symbol_size,
        }
    }
}

/// One outbound inner packet scheduled for worker AEAD seal + FEC + framing.
pub struct OutboundWorkItem {
    pub buf_idx: usize,
    pub pt_len: usize,
    pub clamped_syn: Option<Vec<u8>>,
    pub wire_counter: u64,
    pub dst: SocketAddr,
    pub conn_tag: u64,
    pub data_type: u8,
    pub class: FlowClass,
    pub object_id: u16,
    pub repair: u32,
    pub params: FlowParams,
    pub codec: Codec,
    pub cipher: Arc<ChaCha20Poly1305Cipher>,
}

/// Per-slot scratch retained inside `Batch::work_state` across pipeline cycles.
pub struct PipelineBatchWork {
    pub inbound: Vec<InboundWorkItem>,
    pub outbound: Vec<OutboundWorkItem>,
    pub fec_arena: FecScratchArena,
    pub seal_scratch: Vec<u8>,
    pub wire_payload_scratch: Vec<u8>,
}

impl PipelineBatchWork {
    pub fn new() -> Self {
        Self {
            inbound: Vec::with_capacity(BATCH_PACKETS),
            outbound: Vec::with_capacity(BATCH_PACKETS),
            fec_arena: FecScratchArena::new(),
            seal_scratch: Vec::with_capacity(2048),
            wire_payload_scratch: Vec::with_capacity(2048),
        }
    }
}

/// Worker implementation for `yipd`'s threaded data plane.
#[derive(Debug, Default, Clone, Copy)]
pub struct PipelineStageWork;

impl StageWork for PipelineStageWork {
    fn process(&self, dir: Direction, batch: &mut Batch) {
        let Some(state) = batch.work_state.as_mut() else {
            return;
        };
        let Some(work) = state.downcast_mut::<PipelineBatchWork>() else {
            return;
        };
        match dir {
            Direction::Inbound => process_inbound(batch.bufs.as_mut(), &batch.lens, work),
            Direction::Outbound => {
                // Split borrows: `bufs` is read-only, `egress` and `spare` are written,
                // `work_state` is already mutably borrowed via `work`? No, `batch.work_state`
                // borrows `batch` mutably, so take `work_state` temporarily or use spare.
                let mut state = batch.work_state.take().expect("checked above");
                if let Some(work) = state.downcast_mut::<PipelineBatchWork>() {
                    process_outbound(batch, work);
                }
                batch.work_state = Some(state);
            }
        }
    }
}

fn process_inbound(
    bufs: &mut [[u8; yip_io::MAX_WIRE_DATAGRAM]; BATCH_PACKETS],
    lens: &[usize; BATCH_PACKETS],
    work: &mut PipelineBatchWork,
) {
    for item in &mut work.inbound {
        let dg = &bufs[item.buf_idx][..lens[item.buf_idx]];
        if dg.len() < 2 {
            continue;
        }
        let wire = &dg[1..];
        let Ok(frame) = item.codec.deframe_borrowed(wire) else {
            continue;
        };
        let Some((sym, wire_counter, class)) = wire_glue::frame_ref_to_symbol(&frame) else {
            continue;
        };
        let sym_size = u32::from(item.symbol_size_for(class));
        // Only fast-path single-symbol objects (`K == 1`, `symbol_index == 0`)
        // under the current receive key phase; multi-symbol FEC or stepped keys
        // fall back cleanly to `PeerManager::on_udp`.
        if sym.object_size == 0
            || sym.object_size > sym_size
            || sym.payload_id[1] != 0
            || sym.payload_id[2] != 0
        {
            continue;
        }
        let (counter, phase) = yip_crypto::split_wire_counter(wire_counter);
        if phase != item.recv_phase {
            continue;
        }
        let ct_len = sym.data.len();
        if ct_len > bufs[item.buf_idx].len() {
            continue;
        }
        // Copy the ciphertext payload to the start of `bufs[buf_idx]` and open in place.
        let dst_buf = &mut bufs[item.buf_idx];
        dst_buf[..ct_len].copy_from_slice(&sym.data);
        if let Ok(pt_len) = item.recv_cipher.open_in_place(wire_counter, dst_buf, ct_len) {
            item.result = InboundResult::Opened {
                peer_idx: item.peer_idx,
                counter,
                class,
                pt_len,
            };
        }
    }
}

fn process_outbound(batch: &mut Batch, work: &mut PipelineBatchWork) {
    for item in work.outbound.drain(..) {
        let inner: &[u8] = match item.clamped_syn.as_deref() {
            Some(s) => s,
            None => &batch.bufs[item.buf_idx][..item.pt_len],
        };
        let pt_len = inner.len();
        work.seal_scratch.clear();
        work.seal_scratch.extend_from_slice(inner);
        work.seal_scratch.resize(pt_len + 16, 0);
        let Ok(ct_len) =
            item.cipher
                .seal_in_place(item.wire_counter, &mut work.seal_scratch, pt_len)
        else {
            continue;
        };
        let syms = FecEncoder::encode_with_id_arena(
            &work.seal_scratch[..ct_len],
            item.params,
            item.object_id,
            item.repair,
            &mut work.fec_arena,
        );
        for sym in syms {
            let mut bytes = batch.egress_buf();
            if bytes.capacity() < 1500 {
                bytes.reserve(1500 - bytes.capacity());
            }
            bytes.clear();
            bytes.push(item.data_type);
            let frame = wire_glue::symbol_to_frame_into(
                item.conn_tag,
                sym,
                item.wire_counter,
                item.class,
                &mut work.wire_payload_scratch,
            );
            item.codec.frame_ref_into(&frame, &mut bytes);
            batch.egress.push(EgressDatagram {
                fate: sym.object_id,
                dst: item.dst,
                bytes,
            });
        }
    }
}
