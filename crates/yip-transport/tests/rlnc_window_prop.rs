//! Property tests for sliding-window RLNC (#570): any erasures up to the
//! window decode, from as many repairs plus a small bounded overshoot (a
//! random GF(256) matrix is singular about 0.4% of the time, so exactly `e`
//! repairs for `e` losses would flake), and nothing decodes to wrong bytes.

use proptest::prelude::*;
use yip_transport::rlnc_window::{
    encode_repair, plan_window, source_meta, Member, RepairHeader, RepairOutcome, WindowDecoder,
    MAX_WINDOW,
};

/// Repairs beyond the losses a case may use.
const OVERSHOOT: usize = 3;

fn bytes(counter: u64, len: usize, salt: u8) -> Vec<u8> {
    (0..len)
        .map(|i| counter.to_le_bytes()[0] ^ i.to_le_bytes()[0].wrapping_mul(13) ^ salt)
        .collect()
}

#[derive(Debug, Clone)]
struct Case {
    stride: u64,
    first: u64,
    /// Members: `(counter, ciphertext, phase, class)`.
    members: Vec<(u64, Vec<u8>, bool, u8)>,
    /// Indices into `members` that are lost.
    lost: Vec<usize>,
    /// Of the lost, those that turn up late, after the repairs.
    late: Vec<usize>,
    seed0: u16,
}

fn case() -> impl Strategy<Value = Case> {
    (
        1u64..=16,
        0u64..1_000_000,
        1usize..=MAX_WINDOW,
        any::<u8>(),
        any::<u16>(),
        proptest::collection::vec(
            (1usize..=1436, any::<bool>(), 0u8..4, any::<bool>()),
            MAX_WINDOW,
        ),
        proptest::collection::vec(any::<bool>(), MAX_WINDOW),
    )
        .prop_map(|(stride, first, n, salt, seed0, shape, late)| {
            // Members on consecutive stride slots, some slots skipped (other
            // traffic between them) while all fit the mask.
            let mut members = Vec::new();
            let mut c = first;
            for (i, &(len, phase, class, skip)) in shape.iter().take(n).enumerate() {
                if i > 0 {
                    c += stride * if skip { 2 } else { 1 };
                }
                if (c - first) / stride > 24 {
                    break;
                }
                members.push((c, bytes(c, len, salt), phase, class));
            }
            let lost: Vec<usize> = (0..members.len())
                .filter(|&i| (u64::from(salt) >> (i % 8)) & 1 == 1 || i == 0)
                .collect();
            let late = lost.iter().copied().filter(|&i| late[i]).collect();
            Case {
                stride,
                first,
                members,
                lost,
                late,
                seed0: seed0 & 0x0fff,
            }
        })
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 512, ..ProptestConfig::default() })]

    /// Every member lost is recovered, exactly, from at most `lost + OVERSHOOT`
    /// repairs, with some lost members arriving late instead.
    #[test]
    fn erasures_up_to_the_window_decode(c in case()) {
        let counters: Vec<u64> = c.members.iter().map(|m| m.0).collect();
        let mut planned = [0u64; MAX_WINDOW];
        let (newest, mask, n) =
            plan_window(c.first, c.stride, u64::MAX, &mut planned, |x| counters.contains(&x));
        prop_assert_eq!(&planned[..n], &counters[..]);
        let metas: Vec<[u8; 4]> = c
            .members
            .iter()
            .map(|(_, d, phase, class)| source_meta(d.len(), *phase, *class))
            .collect();
        let srcs: Vec<(&[u8], [u8; 4])> = c
            .members
            .iter()
            .zip(&metas)
            .map(|(m, meta)| (m.1.as_slice(), *meta))
            .collect();

        let mut d = WindowDecoder::new();
        let mut have: Vec<bool> = (0..n).map(|i| !c.lost.contains(&i)).collect();
        let mut coded = Vec::new();
        let mut repairs = 0;
        let budget = c.lost.len() + OVERSHOOT;
        while have.iter().any(|h| !h) && repairs < budget {
            let seed = (c.seed0 + u16::try_from(repairs).unwrap()) & 0x0fff;
            let h = RepairHeader::new(newest, mask, c.stride, seed).unwrap();
            let cm = encode_repair(&h, &srcs, &mut coded).unwrap();
            let out = d.on_repair(&h, cm, &coded, 0, |x| {
                let i = counters.iter().position(|&y| y == x).unwrap();
                if have[i] {
                    Member::Known { meta: metas[i], data: &c.members[i].1 }
                } else {
                    Member::Missing
                }
            });
            prop_assert!(!matches!(out, RepairOutcome::Malformed | RepairOutcome::Unusable));
            repairs += 1;
            while let Some(r) = d.pop_recovered() {
                let i = counters.iter().position(|&y| y == r.counter).unwrap();
                prop_assert!(!have[i], "recovered a member already held");
                prop_assert_eq!(&r.data, &c.members[i].1);
                prop_assert_eq!(r.phase, c.members[i].2);
                prop_assert_eq!(r.class, c.members[i].3);
                have[i] = true;
            }
            // After the first repair, the late members turn up.
            if repairs == 1 {
                for &i in &c.late {
                    if have[i] {
                        continue;
                    }
                    have[i] = true;
                    let _ = d.on_source(counters[i], metas[i], &c.members[i].1);
                    while let Some(r) = d.pop_recovered() {
                        let j = counters.iter().position(|&y| y == r.counter).unwrap();
                        prop_assert!(!have[j]);
                        prop_assert_eq!(&r.data, &c.members[j].1);
                        have[j] = true;
                    }
                }
            }
        }
        prop_assert!(have.iter().all(|&h| h), "{} repairs left a loss", repairs);
        prop_assert_eq!(d.pending(), 0);
    }

    /// Whatever the header fields, a parsed header names members within the
    /// window, never below zero, and its coefficients are nonzero.
    #[test]
    fn parsed_headers_stay_in_bounds(
        newest in any::<u64>(),
        object_id in any::<u16>(),
        mask in any::<[u8; 3]>(),
    ) {
        let pid = [yip_transport::CODEC_RLNC_V1, mask[0], mask[1], mask[2]];
        if let Some(h) = RepairHeader::from_wire(newest, object_id, pid) {
            let mut m = [0u64; MAX_WINDOW];
            let n = h.members(&mut m);
            prop_assert!((1..=MAX_WINDOW).contains(&n));
            prop_assert_eq!(m[n - 1], newest);
            prop_assert!(m[..n].windows(2).all(|w| w[0] < w[1]));
            prop_assert!(newest - m[0] <= 24 * u64::from(h.stride()));
            prop_assert!(h.coefficients()[..n].iter().all(|&c| c != 0));
            prop_assert_eq!(h.to_wire(), (object_id, pid));
        }
    }
}
