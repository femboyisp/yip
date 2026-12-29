//! Pipeline worker stage: offloads per-packet AEAD seal/open, FEC encoding,
//! and wire framing/deframing onto `yip-io` worker threads.

use std::cell::RefCell;
use std::net::SocketAddr;
use std::sync::Arc;

use yip_crypto::session::ChaCha20Poly1305Cipher;
use yip_io::pipeline::{Batch, Direction, StageWork, BATCH_PACKETS};
use yip_io::poll::EgressDatagram;
use yip_transport::fec::{FecEncoder, FecScratchArena};
use yip_transport::{FlowClass, FlowParams};
use yip_wire::Codec;
use zeroize::Zeroize;

use crate::wire_glue;

/// Length of the AEAD tag a sealed packet ends with.
const AEAD_TAG_LEN: usize = 16;

/// A copy of `bytes` with room for the AEAD tag already reserved, so
/// sealing it in place never reallocates (which would free a buffer still
/// holding plaintext).
fn copy_with_tag_room(bytes: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(bytes.len() + AEAD_TAG_LEN);
    v.extend_from_slice(bytes);
    v
}

/// Put `bytes` in `scratch`, in place of what it held, with room for the
/// tag. A buffer that is too small is wiped and replaced.
fn fill_scratch(scratch: &mut Vec<u8>, bytes: &[u8]) {
    if scratch.capacity() < bytes.len() + AEAD_TAG_LEN {
        scratch.zeroize();
        *scratch = copy_with_tag_room(bytes);
    } else {
        scratch.clear();
        scratch.extend_from_slice(bytes);
    }
}

/// Result of worker-side inbound processing for one datagram in a [`Batch`].
#[derive(Debug, Clone, Copy)]
pub enum InboundResult {
    /// Could not be fast-pathed on the worker; fall back to `PeerManager::on_udp`.
    Fallback,
    /// Successfully deframed and AEAD-opened in place into `batch.bufs[buf_idx][..pt_len]`.
    Opened {
        peer_idx: usize,
        peer_pk: [u8; 32],
        epoch: u64,
        counter: u64,
        /// The receive key phase it opened under (#570): the data plane may
        /// have stepped its keys since.
        phase: bool,
        class: FlowClass,
        pt_len: usize,
    },
}

/// One inbound datagram scheduled for worker deframe + open.
pub struct InboundWorkItem {
    pub buf_idx: usize,
    pub peer_idx: usize,
    pub peer_pk: [u8; 32],
    pub epoch: u64,
    pub codec: Codec,
    pub recv_cipher: Arc<ChaCha20Poly1305Cipher>,
    pub recv_phase: bool,
    pub result: InboundResult,
}

/// One outbound inner packet scheduled for worker AEAD seal + FEC + framing.
pub struct OutboundWorkItem {
    pub buf_idx: usize,
    pub pt_len: usize,
    pub clamped_syn: Option<Vec<u8>>,
    pub wire_counter: u64,
    pub dst: SocketAddr,
    /// Send with DF clear: the session's peer is held DF-clear (#538).
    pub df_clear: bool,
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
    /// O(1) map from `Batch` slot index (`0..BATCH_PACKETS`) to index in `inbound`,
    /// or `u8::MAX` if that slot has no inbound work item.
    pub inbound_by_slot: [u8; BATCH_PACKETS],
    pub outbound: Vec<OutboundWorkItem>,
    /// Copies that came due while `outbound` was planned (#522): the worker
    /// sends them behind the batch's own packets, which it frames only now.
    pub copies: Vec<EgressDatagram>,
    pub seal_scratch: Vec<u8>,
    pub wire_payload_scratch: Vec<u8>,
}

impl PipelineBatchWork {
    pub fn new() -> Self {
        Self {
            inbound: Vec::with_capacity(BATCH_PACKETS),
            inbound_by_slot: [u8::MAX; BATCH_PACKETS],
            outbound: Vec::with_capacity(BATCH_PACKETS),
            copies: Vec::new(),
            seal_scratch: Vec::with_capacity(2048),
            wire_payload_scratch: Vec::with_capacity(2048),
        }
    }
}

thread_local! {
    /// Per-thread FEC scratch arena for outbound encoding (avoids allocating
    /// 128 per-slot arenas and keeps the working set hot in L2 cache).
    static OUTBOUND_FEC_ARENA: RefCell<FecScratchArena> =
        RefCell::new(FecScratchArena::with_capacity(16, 2048));
}

impl Default for PipelineBatchWork {
    fn default() -> Self {
        Self::new()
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
        let Some(parts) = wire_glue::frame_ref_to_symbol_parts(&frame) else {
            continue;
        };
        let class = parts.class;
        let wire_counter = parts.counter;
        // Only fast-path single-symbol RS-v1 objects (`K == 1`, `symbol_index == 0`:
        // the symbol is the whole object, whatever symbol size the sender uses,
        // #535) under the current receive key phase; multi-symbol FEC or stepped
        // keys fall back cleanly to `PeerManager::on_udp`.
        if parts.object_size == 0
            || parts.payload_id[0] != yip_transport::fec::CODEC_RS_V1
            || parts.payload_id[1] != 0
            || parts.payload_id[2] != 0
            || parts.data.len() != parts.object_size as usize
        {
            continue;
        }
        let (counter, phase) = yip_crypto::split_wire_counter(wire_counter);
        if phase != item.recv_phase {
            continue;
        }
        let ct_len = parts.data.len();
        if ct_len > bufs[item.buf_idx].len() {
            continue;
        }
        // Open into scratch first so that on AEAD failure (e.g. previous-epoch
        // or fallback-step packet), `bufs[item.buf_idx]` still holds the intact
        // wire datagram for `PeerManager::on_udp` fallback.
        fill_scratch(&mut work.seal_scratch, parts.data);
        if let Ok(pt_len) =
            item.recv_cipher
                .open_in_place(wire_counter, &mut work.seal_scratch, ct_len)
        {
            bufs[item.buf_idx][..pt_len].copy_from_slice(&work.seal_scratch[..pt_len]);
            item.result = InboundResult::Opened {
                peer_idx: item.peer_idx,
                peer_pk: item.peer_pk,
                epoch: item.epoch,
                counter,
                phase,
                class,
                pt_len,
            };
        }
    }
}

fn process_outbound(batch: &mut Batch, work: &mut PipelineBatchWork) {
    let start = batch.egress.len();
    process_outbound_framed(batch, work);
    wire_glue::defer_repeats(&mut batch.egress, start);
    batch.egress.append(&mut work.copies);
}

fn process_outbound_framed(batch: &mut Batch, work: &mut PipelineBatchWork) {
    OUTBOUND_FEC_ARENA.with(|arena_cell| {
        let mut fec_arena = arena_cell.borrow_mut();
        for item in work.outbound.drain(..) {
            let pt_len = item.clamped_syn.as_deref().map_or(item.pt_len, <[u8]>::len);
            let expected_ct_len = pt_len + AEAD_TAG_LEN;
            // Fast path: single-symbol, zero-repair packets bypass FecEncoder
            // and seal directly into the egress datagram buffer at offset 28
            // (`[type:1][masked_header:15][wire_counter:8][ct_len:4][ct][tag:8]`),
            // eliminating both the FecEncoder copy and the wire_payload_scratch copy.
            if item.repair == 0 && expected_ct_len <= usize::from(item.params.symbol_size) {
                let mut bytes = batch.egress_buf();
                let inner: &[u8] = match item.clamped_syn.as_deref() {
                    Some(s) => s,
                    None => &batch.bufs[item.buf_idx][..item.pt_len],
                };
                bytes.clear();
                let header_offset = 1;
                let payload_offset = header_offset + yip_wire::HEADER_LEN;
                let ct_offset = payload_offset + 12;
                bytes.reserve((ct_offset + expected_ct_len + yip_wire::TAG_LEN).max(1500));
                bytes.push(item.data_type);
                bytes.resize(payload_offset, 0);
                bytes.extend_from_slice(&item.wire_counter.to_be_bytes());
                bytes.extend_from_slice(&(expected_ct_len as u32).to_be_bytes());
                bytes.extend_from_slice(inner);
                bytes.resize(ct_offset + expected_ct_len, 0);
                let Ok(ct_len) =
                    item.cipher
                        .seal_in_place(item.wire_counter, &mut bytes[ct_offset..], pt_len)
                else {
                    continue;
                };
                debug_assert_eq!(ct_len, expected_ct_len);
                item.codec.frame_in_place(
                    &mut bytes,
                    header_offset,
                    item.conn_tag,
                    item.object_id,
                    [yip_transport::fec::CODEC_RS_V1, 0, 0, 0],
                    wire_glue::class_to_flags(item.class),
                );
                batch.egress.push(EgressDatagram {
                    fate: item.object_id,
                    dst: item.dst,
                    bytes,
                    df_clear: item.df_clear,
                });
                continue;
            }
            let inner: &[u8] = match item.clamped_syn.as_deref() {
                Some(s) => s,
                None => &batch.bufs[item.buf_idx][..item.pt_len],
            };
            fill_scratch(&mut work.seal_scratch, inner);
            work.seal_scratch.resize(expected_ct_len, 0);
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
                &mut fec_arena,
            );
            for sym in syms {
                let mut bytes = batch.egress_buf();
                bytes.clear();
                bytes.reserve(1500);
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
                    df_clear: item.df_clear,
                });
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    fn test_codec_and_cipher() -> (Codec, Arc<ChaCha20Poly1305Cipher>) {
        let mut key = [0u8; 32];
        key[0] = 7;
        let cipher = Arc::new(ChaCha20Poly1305Cipher::new(key));
        let codec = Codec::new([1u8; 16], [2u8; 16]);
        (codec, cipher)
    }

    #[test]
    fn outbound_seals_and_inbound_opens_single_symbol_and_handles_fallbacks() {
        let stage = PipelineStageWork;
        let (codec, cipher) = test_codec_and_cipher();
        let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41000);

        // 1. Outbound: normal packet + clamped_syn packet.
        let mut out_batch = Batch::new();
        let p0 = b"hello pipeline outbound";
        let p1 = b"syn-clamped";
        out_batch.bufs[0][..p0.len()].copy_from_slice(p0);
        out_batch.lens[0] = p0.len();
        out_batch.bufs[1][..4].copy_from_slice(b"junk");
        out_batch.lens[1] = 4;
        out_batch.count = 2;

        let mut work = PipelineBatchWork::new();
        let params = FlowParams {
            symbol_size: 1200,
            initial_repair_ratio: 0.0,
            deadline: std::time::Duration::from_millis(10),
            arq: false,
        };
        work.outbound.push(OutboundWorkItem {
            buf_idx: 0,
            pt_len: p0.len(),
            clamped_syn: None,
            wire_counter: 42,
            dst,
            df_clear: false,
            conn_tag: 0xdeadbeef,
            data_type: 2,
            class: FlowClass::Default,
            object_id: 7,
            repair: 0,
            params,
            codec,
            cipher: Arc::clone(&cipher),
        });
        work.outbound.push(OutboundWorkItem {
            buf_idx: 1,
            pt_len: 4,
            clamped_syn: Some(p1.to_vec()),
            wire_counter: 43,
            dst,
            df_clear: true,
            conn_tag: 0xdeadbeef,
            data_type: 2,
            class: FlowClass::Realtime,
            object_id: 8,
            repair: 0,
            params,
            codec,
            cipher: Arc::clone(&cipher),
        });
        out_batch.work_state = Some(Box::new(work));
        stage.process(Direction::Outbound, &mut out_batch);
        assert_eq!(out_batch.egress.len(), 2);
        assert!(out_batch.egress[0].bytes.capacity() >= 1500);
        assert_eq!(out_batch.egress[0].fate, 7);
        assert_eq!(out_batch.egress[1].fate, 8);
        assert_eq!(out_batch.egress[0].dst, dst);
        // The session's DF-clear flag rides along (#538).
        assert!(!out_batch.egress[0].df_clear);
        assert!(out_batch.egress[1].df_clear);

        // Outbound with pt_len == 0 (kills `pt_len + 16` -> `pt_len * 16`).
        let mut empty_batch = Batch::new();
        empty_batch.count = 1;
        let mut empty_work = PipelineBatchWork::new();
        empty_work.outbound.push(OutboundWorkItem {
            buf_idx: 0,
            pt_len: 0,
            clamped_syn: None,
            wire_counter: 44,
            dst,
            df_clear: false,
            conn_tag: 0xdeadbeef,
            data_type: 2,
            class: FlowClass::Default,
            object_id: 9,
            repair: 0,
            params,
            codec,
            cipher: Arc::clone(&cipher),
        });
        empty_batch.work_state = Some(Box::new(empty_work));
        stage.process(Direction::Outbound, &mut empty_batch);
        assert_eq!(empty_batch.egress.len(), 1);

        // 2. Inbound: open the two outbound datagrams + test fallback cases.
        let mut in_batch = Batch::new();
        let dg0 = &out_batch.egress[0].bytes;
        let dg1 = &out_batch.egress[1].bytes;
        in_batch.bufs[0][..dg0.len()].copy_from_slice(dg0);
        in_batch.lens[0] = dg0.len();
        in_batch.bufs[1][..dg1.len()].copy_from_slice(dg1);
        in_batch.lens[1] = dg1.len();
        // index 2: wrong phase -> Fallback
        in_batch.bufs[2][..dg0.len()].copy_from_slice(dg0);
        in_batch.lens[2] = dg0.len();
        // index 3: bad frame -> Fallback
        in_batch.bufs[3][..4].copy_from_slice(&[2, 0, 0, 0]);
        in_batch.lens[3] = 4;
        // index 4: empty (len == 0) -> Fallback
        in_batch.lens[4] = 0;
        // index 5: multi-symbol (object_size > sym_size) -> Fallback
        let mut multi_batch = Batch::new();
        multi_batch.bufs[0][..50].copy_from_slice(&[0x45u8; 50]);
        multi_batch.lens[0] = 50;
        multi_batch.count = 1;
        let mut multi_work = PipelineBatchWork::new();
        multi_work.outbound.push(OutboundWorkItem {
            buf_idx: 0,
            pt_len: 50,
            clamped_syn: None,
            wire_counter: 45,
            dst,
            df_clear: false,
            conn_tag: 0xdeadbeef,
            data_type: 2,
            class: FlowClass::Default,
            object_id: 10,
            repair: 0,
            params: FlowParams {
                symbol_size: 32,
                initial_repair_ratio: 0.0,
                deadline: std::time::Duration::from_millis(10),
                arq: false,
            },
            codec,
            cipher: Arc::clone(&cipher),
        });
        multi_batch.work_state = Some(Box::new(multi_work));
        stage.process(Direction::Outbound, &mut multi_batch);
        assert!(multi_batch.egress.len() >= 2);
        let multi_dg = &multi_batch.egress[0].bytes;
        in_batch.bufs[5][..multi_dg.len()].copy_from_slice(multi_dg);
        in_batch.lens[5] = multi_dg.len();
        // index 6: exact symbol_size boundary (ct_len == sym_size) -> Opened
        let mut exact_batch = Batch::new();
        exact_batch.bufs[0][..16].copy_from_slice(&[0x55u8; 16]);
        exact_batch.lens[0] = 16;
        exact_batch.count = 1;
        let mut exact_work = PipelineBatchWork::new();
        exact_work.outbound.push(OutboundWorkItem {
            buf_idx: 0,
            pt_len: 16,
            clamped_syn: None,
            wire_counter: 46,
            dst,
            df_clear: false,
            conn_tag: 0xdeadbeef,
            data_type: 2,
            class: FlowClass::Default,
            object_id: 11,
            repair: 0,
            params: FlowParams {
                symbol_size: 32,
                initial_repair_ratio: 0.0,
                deadline: std::time::Duration::from_millis(10),
                arq: false,
            },
            codec,
            cipher: Arc::clone(&cipher),
        });
        exact_batch.work_state = Some(Box::new(exact_work));
        stage.process(Direction::Outbound, &mut exact_batch);
        let exact_dg = &exact_batch.egress[0].bytes;
        in_batch.bufs[6][..exact_dg.len()].copy_from_slice(exact_dg);
        in_batch.lens[6] = exact_dg.len();
        in_batch.count = 7;

        let mut in_work = PipelineBatchWork::new();
        for (idx, phase) in [
            (0, false),
            (1, false),
            (2, true),
            (3, false),
            (4, false),
            (5, false),
            (6, false),
        ] {
            in_work.inbound.push(InboundWorkItem {
                buf_idx: idx,
                peer_idx: 0,
                peer_pk: [7u8; 32],
                epoch: 3,
                codec,
                recv_cipher: Arc::clone(&cipher),
                recv_phase: phase,
                result: InboundResult::Fallback,
            });
        }
        in_batch.work_state = Some(Box::new(in_work));
        stage.process(Direction::Inbound, &mut in_batch);

        let st = in_batch
            .work_state
            .as_ref()
            .unwrap()
            .downcast_ref::<PipelineBatchWork>()
            .unwrap();
        match st.inbound[0].result {
            InboundResult::Opened {
                peer_idx: 0,
                peer_pk,
                epoch: 3,
                counter: 42,
                phase: false,
                class: FlowClass::Default,
                pt_len,
            } => {
                assert_eq!(peer_pk, [7u8; 32]);
                assert_eq!(&in_batch.bufs[0][..pt_len], p0);
            }
            other => panic!("unexpected result 0: {other:?}"),
        }
        match st.inbound[1].result {
            InboundResult::Opened {
                peer_idx: 0,
                peer_pk,
                epoch: 3,
                counter: 43,
                phase: false,
                class: FlowClass::Realtime,
                pt_len,
            } => {
                assert_eq!(peer_pk, [7u8; 32]);
                assert_eq!(&in_batch.bufs[1][..pt_len], p1);
            }
            other => panic!("unexpected result 1: {other:?}"),
        }
        assert!(matches!(st.inbound[2].result, InboundResult::Fallback));
        assert!(matches!(st.inbound[3].result, InboundResult::Fallback));
        assert!(matches!(st.inbound[4].result, InboundResult::Fallback));
        assert!(matches!(st.inbound[5].result, InboundResult::Fallback));
        match st.inbound[6].result {
            InboundResult::Opened {
                peer_idx: 0,
                peer_pk,
                epoch: 3,
                counter: 46,
                phase: false,
                class: FlowClass::Default,
                pt_len: 16,
            } => {
                assert_eq!(peer_pk, [7u8; 32]);
                assert_eq!(&in_batch.bufs[6][..16], &[0x55u8; 16]);
            }
            other => panic!("unexpected result 6: {other:?}"),
        }
    }

    #[test]
    fn inbound_failed_open_preserves_wire_datagram_for_fallback() {
        let stage = PipelineStageWork;
        let (codec, send_cipher) = test_codec_and_cipher();
        let wrong_cipher = Arc::new(ChaCha20Poly1305Cipher::new([99u8; 32]));
        let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41001);

        let mut out_batch = Batch::new();
        let payload = b"previous-epoch-packet";
        out_batch.bufs[0][..payload.len()].copy_from_slice(payload);
        out_batch.lens[0] = payload.len();
        out_batch.count = 1;
        let mut out_work = PipelineBatchWork::new();
        out_work.outbound.push(OutboundWorkItem {
            buf_idx: 0,
            pt_len: payload.len(),
            clamped_syn: None,
            wire_counter: 100,
            dst,
            df_clear: false,
            conn_tag: 0x1234,
            data_type: 2,
            class: FlowClass::Default,
            object_id: 1,
            repair: 0,
            params: FlowParams {
                symbol_size: 1200,
                initial_repair_ratio: 0.0,
                deadline: std::time::Duration::from_millis(10),
                arq: false,
            },
            codec,
            cipher: send_cipher,
        });
        out_batch.work_state = Some(Box::new(out_work));
        stage.process(Direction::Outbound, &mut out_batch);
        assert_eq!(out_batch.egress.len(), 1);
        let original_wire = out_batch.egress[0].bytes.clone();

        let mut in_batch = Batch::new();
        in_batch.bufs[0][..original_wire.len()].copy_from_slice(&original_wire);
        in_batch.lens[0] = original_wire.len();
        in_batch.count = 1;
        let mut in_work = PipelineBatchWork::new();
        in_work.inbound.push(InboundWorkItem {
            buf_idx: 0,
            peer_idx: 0,
            peer_pk: [7u8; 32],
            epoch: 2,
            codec,
            recv_cipher: wrong_cipher,
            recv_phase: false,
            result: InboundResult::Fallback,
        });
        in_batch.work_state = Some(Box::new(in_work));
        stage.process(Direction::Inbound, &mut in_batch);

        let st = in_batch
            .work_state
            .as_ref()
            .unwrap()
            .downcast_ref::<PipelineBatchWork>()
            .unwrap();
        assert!(matches!(st.inbound[0].result, InboundResult::Fallback));
        assert_eq!(
            &in_batch.bufs[0][..original_wire.len()],
            original_wire.as_slice(),
            "failed worker open_in_place must not corrupt the wire datagram needed for on_udp fallback"
        );
    }

    #[test]
    fn outbound_single_symbol_fast_path_matches_fec_encoder_byte_for_byte() {
        let stage = PipelineStageWork;
        let (codec, cipher) = test_codec_and_cipher();
        let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41002);
        let payload = b"exact-wire-parity-check";
        let params = FlowParams {
            symbol_size: 1200,
            initial_repair_ratio: 0.0,
            deadline: std::time::Duration::from_millis(10),
            arq: false,
        };

        // Fast path via PipelineStageWork.
        let mut batch = Batch::new();
        batch.bufs[0][..payload.len()].copy_from_slice(payload);
        batch.lens[0] = payload.len();
        batch.count = 1;
        let mut work = PipelineBatchWork::new();
        work.outbound.push(OutboundWorkItem {
            buf_idx: 0,
            pt_len: payload.len(),
            clamped_syn: None,
            wire_counter: 77,
            dst,
            df_clear: false,
            conn_tag: 0xfeedface,
            data_type: 2,
            class: FlowClass::Default,
            object_id: 19,
            repair: 0,
            params,
            codec,
            cipher: Arc::clone(&cipher),
        });
        batch.work_state = Some(Box::new(work));
        stage.process(Direction::Outbound, &mut batch);
        assert_eq!(batch.egress.len(), 1);
        let fast_wire = &batch.egress[0].bytes;

        // Canonical path via FecEncoder::encode_with_id_arena + symbol_to_frame_into.
        let mut ct = payload.to_vec();
        ct.resize(payload.len() + 16, 0);
        let ct_len = cipher.seal_in_place(77, &mut ct, payload.len()).unwrap();
        let mut arena = FecScratchArena::with_capacity(4, 2048);
        let syms = FecEncoder::encode_with_id_arena(&ct[..ct_len], params, 19, 0, &mut arena);
        assert_eq!(syms.len(), 1);
        let mut scratch = Vec::new();
        let frame = wire_glue::symbol_to_frame_into(
            0xfeedface,
            &syms[0],
            77,
            FlowClass::Default,
            &mut scratch,
        );
        let mut canon_wire = vec![2u8];
        codec.frame_ref_into(&frame, &mut canon_wire);

        assert_eq!(
            fast_wire.as_slice(),
            canon_wire.as_slice(),
            "single-symbol outbound fast path must be byte-identical to FecEncoder + symbol_to_frame_into"
        );
    }

    #[test]
    fn process_inbound_rejects_each_invalid_single_symbol_condition_independently() {
        let stage = PipelineStageWork;
        let (codec, cipher) = test_codec_and_cipher();
        let pt = b"valid-single-sym";
        let mut ct = pt.to_vec();
        ct.resize(pt.len() + 16, 0);
        let ct_len = cipher.seal_in_place(1, &mut ct, pt.len()).unwrap();
        let ct = &ct[..ct_len];

        let run_case = |object_size: u32, payload_id: [u8; 4], data: &[u8]| {
            let mut wire_payload = Vec::new();
            wire_payload.extend_from_slice(&1u64.to_be_bytes());
            wire_payload.extend_from_slice(&object_size.to_be_bytes());
            wire_payload.extend_from_slice(data);
            let frame = yip_wire::FrameRef {
                conn_tag: 0x1111,
                object_id: 1,
                payload_id,
                flags: 2,
                payload: &wire_payload,
            };
            let mut dg = vec![2u8];
            codec.frame_ref_into(&frame, &mut dg);

            let mut batch = Batch::new();
            batch.bufs[0][..dg.len()].copy_from_slice(&dg);
            batch.lens[0] = dg.len();
            batch.count = 1;
            let mut work = PipelineBatchWork::new();
            work.inbound.push(InboundWorkItem {
                buf_idx: 0,
                peer_idx: 0,
                peer_pk: [1u8; 32],
                epoch: 0,
                codec,
                recv_cipher: Arc::clone(&cipher),
                recv_phase: false,
                result: InboundResult::Fallback,
            });
            batch.work_state = Some(Box::new(work));
            stage.process(Direction::Inbound, &mut batch);
            let w = batch
                .work_state
                .as_ref()
                .unwrap()
                .downcast_ref::<PipelineBatchWork>()
                .unwrap();
            matches!(w.inbound[0].result, InboundResult::Opened { .. })
        };

        // Valid baseline opens cleanly.
        assert!(run_case(
            ct.len() as u32,
            [yip_transport::fec::CODEC_RS_V1, 0, 0, 0],
            ct
        ));
        // A whole-object symbol opens whatever its size: the receiver has no
        // symbol size of its own to hold it to (#535). This one is larger
        // than any raw-path symbol size.
        let big_pt = vec![0x5au8; 1600];
        let mut big = big_pt.clone();
        big.resize(big_pt.len() + 16, 0);
        let big_len = cipher.seal_in_place(1, &mut big, big_pt.len()).unwrap();
        assert!(run_case(
            big_len as u32,
            [yip_transport::fec::CODEC_RS_V1, 0, 0, 0],
            &big[..big_len]
        ));
        // Each guard condition must independently reject to Fallback (kills || -> && mutants).
        assert!(!run_case(
            0,
            [yip_transport::fec::CODEC_RS_V1, 0, 0, 0],
            &[]
        ));
        assert!(!run_case(ct.len() as u32, [0x99, 0, 0, 0], ct));
        assert!(!run_case(
            ct.len() as u32,
            [yip_transport::fec::CODEC_RS_V1, 1, 0, 0],
            ct
        ));
        assert!(!run_case(
            ct.len() as u32,
            [yip_transport::fec::CODEC_RS_V1, 0, 1, 0],
            ct
        ));
        assert!(!run_case(
            (ct.len() as u32) + 1,
            [yip_transport::fec::CODEC_RS_V1, 0, 0, 0],
            ct
        ));
    }

    #[test]
    fn process_outbound_with_repair_emits_source_plus_repair_symbols() {
        let stage = PipelineStageWork;
        let (codec, cipher) = test_codec_and_cipher();
        let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41003);
        let payload = b"repair-symbol-count-check";
        let params = FlowParams {
            symbol_size: 1200,
            initial_repair_ratio: 0.0,
            deadline: std::time::Duration::from_millis(10),
            arq: true,
        };
        let mut batch = Batch::new();
        batch.bufs[0][..payload.len()].copy_from_slice(payload);
        batch.lens[0] = payload.len();
        batch.count = 1;
        let mut work = PipelineBatchWork::new();
        work.outbound.push(OutboundWorkItem {
            buf_idx: 0,
            pt_len: payload.len(),
            clamped_syn: None,
            wire_counter: 88,
            dst,
            df_clear: false,
            conn_tag: 0xfeedface,
            data_type: 2,
            class: FlowClass::Bulk,
            object_id: 21,
            repair: 2,
            params,
            codec,
            cipher,
        });
        batch.work_state = Some(Box::new(work));
        stage.process(Direction::Outbound, &mut batch);
        assert_eq!(batch.egress.len(), 3, "1 source + 2 repair symbols");
    }

    /// #522: within a batch, every object's first datagram leaves before any
    /// repair symbol, so a loss burst does not take an object and its copies.
    #[test]
    fn process_outbound_sends_sources_before_repairs() {
        let stage = PipelineStageWork;
        let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41004);
        let params = FlowParams {
            symbol_size: 1200,
            initial_repair_ratio: 0.0,
            deadline: std::time::Duration::from_millis(10),
            arq: true,
        };
        let mut batch = Batch::new();
        let mut work = PipelineBatchWork::new();
        for (i, object_id) in [7u16, 8].into_iter().enumerate() {
            let (codec, cipher) = test_codec_and_cipher();
            let payload = b"defer-repeats-order";
            batch.bufs[i][..payload.len()].copy_from_slice(payload);
            batch.lens[i] = payload.len();
            work.outbound.push(OutboundWorkItem {
                buf_idx: i,
                pt_len: payload.len(),
                clamped_syn: None,
                wire_counter: 90 + i as u64,
                dst,
                df_clear: false,
                conn_tag: 0xfeedface,
                data_type: 2,
                class: FlowClass::Bulk,
                object_id,
                repair: 1,
                params,
                codec,
                cipher,
            });
        }
        batch.count = 2;
        batch.work_state = Some(Box::new(work));
        stage.process(Direction::Outbound, &mut batch);
        let fates: Vec<u16> = batch.egress.iter().map(|d| d.fate).collect();
        assert_eq!(batch.egress.len(), 4);
        assert_ne!(
            fates[0], fates[1],
            "the second source is not behind the first's copy: {fates:?}"
        );
        assert_eq!(fates[0], fates[2]);
        assert_eq!(fates[1], fates[3]);
    }
}

#[cfg(test)]
mod scratch_tests {
    use super::*;

    /// Seal a packet of `len` bytes that takes the FEC path.
    fn seal(work: &mut PipelineBatchWork, len: usize) {
        let mut batch = Batch::new();
        batch.count = 1;
        work.outbound.push(OutboundWorkItem {
            buf_idx: 0,
            pt_len: len,
            clamped_syn: Some(vec![7; len]),
            wire_counter: 42,
            dst: "127.0.0.1:41000".parse().unwrap(),
            conn_tag: 1,
            data_type: 2,
            class: FlowClass::Default,
            object_id: 7,
            repair: 1,
            params: FlowParams {
                symbol_size: 1200,
                initial_repair_ratio: 0.0,
                deadline: std::time::Duration::from_millis(10),
                arq: false,
            },
            codec: Codec::new([1; 16], [2; 16]),
            cipher: Arc::new(ChaCha20Poly1305Cipher::new([7; 32])),
            df_clear: false,
        });
        process_outbound(&mut batch, work);
        assert!(!batch.egress.is_empty());
    }

    /// A packet that fits the scratch buffer only without its tag must not
    /// make the buffer grow once the packet is in it.
    #[test]
    fn the_scratch_buffer_grows_before_the_copy() {
        let mut work = PipelineBatchWork::new();
        seal(&mut work, 1000);
        assert_eq!(work.seal_scratch.capacity(), 2048);
        seal(&mut work, 2040);
        assert_eq!(work.seal_scratch.capacity(), 2040 + 16);
    }

    #[test]
    fn a_filled_buffer_does_not_move_for_the_tag() {
        let mut scratch = Vec::with_capacity(2048);
        for len in [2032, 2033, 2048, 9000, 10] {
            fill_scratch(&mut scratch, &vec![7; len]);
            assert_eq!(scratch, vec![7; len]);
            let at = scratch.as_ptr();
            scratch.resize(len + AEAD_TAG_LEN, 0);
            assert_eq!(scratch.as_ptr(), at, "moved at {len}");
        }
    }

    #[test]
    fn a_buffer_that_just_fits_is_kept() {
        let mut scratch = Vec::with_capacity(100 + AEAD_TAG_LEN);
        assert_eq!(scratch.capacity(), 100 + AEAD_TAG_LEN);
        let at = scratch.as_ptr();
        fill_scratch(&mut scratch, &[7; 100]);
        assert_eq!(scratch.as_ptr(), at);
        assert_eq!(scratch, [7; 100]);
    }
}
