#![no_main]

use libfuzzer_sys::fuzz_target;
use yip_transport::{FecReassembler, RlncDecoder, Symbol};

fuzz_target!(|data: &[u8]| {
    if data.len() < 4 {
        return;
    }

    let mode = data[0];
    let p1 = data[1];
    let p2 = data[2];
    let rest = &data[3..];

    if mode & 1 == 0 {
        // Reed-Solomon FEC reassembler under adversarial indices, object sizes,
        // schemes, and truncated/oversized shards.
        let symbol_size = match p1 % 5 {
            0 => 0,
            1 => 1,
            2 => 16,
            3 => 64,
            _ => 1200,
        };
        let max_objects = usize::from(p2 % 8) + 1;
        let mut reassembler = FecReassembler::new(symbol_size, max_objects);

        let mut cursor = rest;
        let mut now_ms: u64 = 0;
        let mut steps = 0usize;
        while cursor.len() >= 14 && steps < 32 {
            let object_key = u64::from(u16::from_be_bytes([cursor[0], cursor[1]]));
            let object_id = u16::from_be_bytes([cursor[2], cursor[3]]);
            let object_size = u32::from_be_bytes([cursor[4], cursor[5], cursor[6], cursor[7]]);
            let payload_id = [cursor[8], cursor[9], cursor[10], cursor[11]];
            // A u16 modulo `symbol_size + 1` reaches every shard length up to a
            // full symbol, so 1200-byte multi-shard objects decode (a u8 length
            // capped shards at 255 bytes).
            let chunk_len = usize::from(u16::from_be_bytes([cursor[12], cursor[13]]))
                % (usize::from(symbol_size) + 1);
            cursor = &cursor[14..];

            let take = chunk_len.min(cursor.len());
            let shard_data = cursor[..take].to_vec();
            cursor = &cursor[take..];

            let sym = Symbol {
                object_id,
                object_size,
                payload_id,
                data: shard_data,
            };

            let deadline_ms = u64::from(p2) * 10;
            match steps % 3 {
                0 => {
                    let _ = reassembler.push(object_key, &sym, now_ms, deadline_ms);
                }
                1 => {
                    let _ = reassembler.push_borrowed(object_key, &sym, now_ms, deadline_ms);
                }
                _ => {
                    let _ = reassembler.push_zero_copy(object_key, &sym, now_ms, deadline_ms);
                }
            }

            now_ms = now_ms.saturating_add(5);
            steps += 1;
        }
    } else {
        // Rateless RLNC incremental Gaussian elimination decoder under adversarial
        // coefficient vectors and coded symbol lengths.
        let window_size = usize::from(p1 % 16) + 1;
        let symbol_len = usize::from(p2 % 64);
        let mut decoder = RlncDecoder::new(window_size, symbol_len);

        let mut cursor = rest;
        let mut steps = 0usize;
        while cursor.len() >= 2 && steps < 32 {
            let coeff_len = usize::from(cursor[0]).min(cursor.len() - 2);
            let coded_len = usize::from(cursor[1]).min(cursor.len() - 2 - coeff_len);
            let coeffs = &cursor[2..2 + coeff_len];
            let coded = &cursor[2 + coeff_len..2 + coeff_len + coded_len];
            cursor = &cursor[2 + coeff_len + coded_len..];

            let _ = decoder.consume_coded_symbol(coeffs, coded);
            if decoder.is_complete() {
                let extracted = decoder.extract_source_symbols();
                assert!(extracted.is_some());
                break;
            }
            steps += 1;
        }
    }
});
