//! Shared fate-safe UDP GSO grouping rule, used by both the poll and io_uring
//! backends so the FEC(+addressing)-safety invariant lives in exactly one place:
//! a coalesced `UDP_SEGMENT` skb must never carry two datagrams of one FEC
//! object (same `fate`) and must never mix destinations.
use crate::poll::EgressDatagram;

/// Whether UDP GSO may be used: unless `YIP_UDP_GSO=off` (read once).
///
/// netem and other qdiscs see a `UDP_SEGMENT` send as one packet: `loss`
/// drops all of its datagrams at once, while `corrupt` damages one of them.
/// Turning GSO off makes each datagram its own packet, so a benchmark can
/// compare loss and corruption at the same datagram error rate (#557).
pub(crate) fn udp_gso_allowed() -> bool {
    static ALLOWED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ALLOWED.get_or_init(|| {
        std::env::var_os("YIP_UDP_GSO").is_none_or(|v| !v.eq_ignore_ascii_case("off"))
    })
}

/// Largest UDP payload the kernel accepts in one datagram.
pub(crate) const MAX_UDP_PAYLOAD: usize = 65_507;
/// Cap on segments coalesced into one `UDP_SEGMENT` send.
pub(crate) const MAX_GSO_SEGMENTS_PER_SEND: usize = 32;

/// If every datagram in `run` (len ≥ 2) shares one destination, one non-zero
/// byte length, and a pairwise-distinct `fate`, return that common length as the
/// GSO segment size; otherwise `None`. The single FEC(+addressing)-safety choke
/// point. (The io_uring driver's: the poll path partitions with
/// [`partition_fate_safe`].)
#[cfg(any(target_os = "linux", test))]
pub(crate) fn can_coalesce(run: &[EgressDatagram]) -> Option<u16> {
    if run.len() < 2 {
        return None;
    }
    let first = run.first()?;
    let first_len = first.bytes.len();
    if first_len == 0 {
        return None;
    }
    let segment_size = u16::try_from(first_len).ok()?;
    let first_dst = first.dst;
    for (i, d) in run.iter().enumerate() {
        if d.bytes.len() != first_len || d.dst != first_dst {
            return None;
        }
        if d.fate != 0 && run[..i].iter().any(|prior| prior.fate == d.fate) {
            return None;
        }
    }
    Some(segment_size)
}

/// Max datagrams to coalesce for a given segment size — bounded by the 64 KB UDP
/// payload ceiling, `MAX_GSO_SEGMENTS_PER_SEND`, and the caller's `hard_cap`.
pub(crate) fn max_gso_run_len(segment_size: u16, hard_cap: usize) -> usize {
    let seg = usize::from(segment_size);
    if seg == 0 {
        return 1;
    }
    (MAX_UDP_PAYLOAD / seg).clamp(1, MAX_GSO_SEGMENTS_PER_SEND.min(hard_cap))
}

/// One fate-safe run: indices into the partitioned slice, plus the common
/// segment size (the shared byte length, or 0 for a non-coalescable singleton).
/// A run with `members.len() >= 2` is GSO-coalescable; length 1 sends plain.
pub struct GsoRun {
    pub segment_size: u16,
    pub members: Vec<usize>,
}

/// Partition `dgs` into contiguous fate-safe runs in arrival order.
/// Each run starts at the next datagram and admits subsequent adjacent
/// datagrams that share its `dst` and byte length, have a `fate` not yet in
/// the run, and fit under `max_gso_run_len(seg, hard_cap)`. Stopping on the
/// first non-matching datagram preserves exact wire order across runs. A
/// zero-length or > `u16` datagram forms its own `segment_size 0` singleton.
/// Reuses `out` (cleared first).
pub fn partition_fate_safe(dgs: &[EgressDatagram], hard_cap: usize, out: &mut Vec<GsoRun>) {
    if dgs.is_empty() {
        out.clear();
        return;
    }

    let mut run_idx = 0;
    let mut i = 0;
    while i < dgs.len() {
        let head = &dgs[i];
        let Some(seg) = u16::try_from(head.bytes.len()).ok().filter(|&l| l != 0) else {
            // Cannot be a GSO segment (empty or > u16): emit as a singleton.
            if run_idx < out.len() {
                out[run_idx].segment_size = 0;
                out[run_idx].members.clear();
                out[run_idx].members.push(i);
            } else {
                out.push(GsoRun {
                    segment_size: 0,
                    members: vec![i],
                });
            }
            run_idx += 1;
            i += 1;
            continue;
        };

        let cap = max_gso_run_len(seg, hard_cap);
        if run_idx < out.len() {
            out[run_idx].segment_size = seg;
            out[run_idx].members.clear();
            out[run_idx].members.push(i);
        } else {
            let mut members = Vec::with_capacity(cap);
            members.push(i);
            out.push(GsoRun {
                segment_size: seg,
                members,
            });
        }

        let mut j = i + 1;
        while j < dgs.len() {
            let d = &dgs[j];
            let members = &out[run_idx].members;
            let admit = members.len() < cap
                && d.dst == head.dst
                && d.bytes.len() == head.bytes.len()
                && (d.fate == 0 || members.iter().all(|&k| dgs[k].fate != d.fate));
            if !admit {
                break;
            }
            out[run_idx].members.push(j);
            j += 1;
        }
        run_idx += 1;
        i = j;
    }
    out.truncate(run_idx);
}

/// `UDP_SEGMENT` cmsg payload length: one `u16` segment size.
const UDP_SEGMENT_PAYLOAD_LEN: u32 = std::mem::size_of::<u16>() as u32;
/// `CMSG_SPACE` of one `UDP_SEGMENT` cmsg, fixed at compile time.
// SAFETY: `CMSG_SPACE` is a pure size computation; nothing is dereferenced.
const UDP_SEGMENT_CMSG_SPACE: usize = unsafe { libc::CMSG_SPACE(UDP_SEGMENT_PAYLOAD_LEN) } as usize;
/// `CMSG_LEN` (the `cmsg_len` header value) of one `UDP_SEGMENT` cmsg.
// SAFETY: `CMSG_LEN` is a pure size computation; nothing is dereferenced.
const UDP_SEGMENT_CMSG_LEN: usize = unsafe { libc::CMSG_LEN(UDP_SEGMENT_PAYLOAD_LEN) } as usize;

/// Control-message buffer holding exactly one `SOL_UDP`/`UDP_SEGMENT` cmsg.
///
/// Its length is `CMSG_SPACE(size_of::<u16>())`, computed at compile time, and
/// its alignment is asserted below to suit `cmsghdr`, so no runtime size or
/// alignment check exists at the send sites. Shared by the poll, io_uring and
/// `BatchUdpSocket` GSO send paths.
#[repr(C, align(8))]
pub(crate) struct UdpSegmentCmsg([u8; UDP_SEGMENT_CMSG_SPACE]);

const _: () =
    assert!(std::mem::align_of::<UdpSegmentCmsg>() >= std::mem::align_of::<libc::cmsghdr>());
const _: () = assert!(UDP_SEGMENT_CMSG_LEN <= UDP_SEGMENT_CMSG_SPACE);

impl UdpSegmentCmsg {
    /// An all-zero buffer; [`Self::attach`] fills it before each send.
    pub(crate) const fn new() -> Self {
        Self([0; UDP_SEGMENT_CMSG_SPACE])
    }

    /// Write one `UDP_SEGMENT` cmsg carrying `segment_size` into this buffer
    /// and point `msg`'s control fields at it. `msg` then borrows `self`
    /// (as a raw pointer): `self` must stay in place until the send completes.
    /// `(level, kind)` is [`crate::udp_segment_opt`]'s, which exists only on
    /// Linux (other systems never get here).
    pub(crate) fn attach(
        &mut self,
        msg: &mut libc::msghdr,
        (level, kind): (libc::c_int, libc::c_int),
        segment_size: u16,
    ) {
        let base = self.0.as_mut_ptr().cast::<libc::cmsghdr>();
        // SAFETY: `cmsghdr` is plain-old-data (integers, plus private padding on
        // musl); the all-zero bit pattern is valid, and the fields are set below.
        let mut hdr: libc::cmsghdr = unsafe { std::mem::zeroed() };
        hdr.cmsg_len = UDP_SEGMENT_CMSG_LEN as crate::CmsgLen;
        hdr.cmsg_level = level;
        hdr.cmsg_type = kind;
        // SAFETY: `base` points at this buffer, which is CMSG_SPACE(u16) bytes
        // (>= size_of::<cmsghdr>()) and aligned for `cmsghdr` (const-asserted).
        unsafe { base.write(hdr) };
        // SAFETY: `base` is a valid header at the start of this buffer;
        // CMSG_DATA only offsets it, to CMSG_LEN(0) bytes in.
        let data = unsafe { libc::CMSG_DATA(base) }.cast::<u16>();
        // SAFETY: the u16 payload ends at CMSG_LEN(u16) <= CMSG_SPACE(u16) bytes
        // in (const-asserted), inside this buffer; written unaligned for safety.
        unsafe { data.write_unaligned(segment_size) };
        msg.msg_control = base.cast::<libc::c_void>();
        msg.msg_controllen = UDP_SEGMENT_CMSG_SPACE as crate::CmsgLen;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::poll::EgressDatagram;

    fn dg(fate: u16, dst: &str, len: usize) -> EgressDatagram {
        EgressDatagram {
            fate,
            dst: dst.parse().unwrap(),
            bytes: vec![0u8; len],
            df_clear: false,
        }
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn udp_segment_cmsg_attach_writes_one_segment_cmsg() {
        let mut control = UdpSegmentCmsg::new();
        // SAFETY: msghdr is plain-old-data; all-zero is a valid value.
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        control.attach(&mut msg, (libc::SOL_UDP, libc::UDP_SEGMENT), 1234);
        // SAFETY: msg's control fields describe `control`, a valid cmsg buffer.
        let cmsg = unsafe { libc::CMSG_FIRSTHDR(&raw const msg) };
        assert!(!cmsg.is_null());
        // SAFETY: `cmsg` is the non-null first header inside `control`.
        let hdr = unsafe { &*cmsg };
        assert_eq!(hdr.cmsg_level, libc::SOL_UDP);
        assert_eq!(hdr.cmsg_type, libc::UDP_SEGMENT);
        // SAFETY: CMSG_LEN is a pure size computation.
        let want_len = unsafe { libc::CMSG_LEN(2) } as usize;
        assert_eq!(hdr.cmsg_len as usize, want_len);
        // SAFETY: `cmsg` is valid; CMSG_DATA only offsets it.
        let data = unsafe { libc::CMSG_DATA(cmsg) }.cast::<u16>();
        // SAFETY: the u16 payload lies inside `control`.
        let seg = unsafe { data.read_unaligned() };
        assert_eq!(seg, 1234);
        // SAFETY: `cmsg` is a valid header in `msg`'s control buffer.
        assert!(unsafe { libc::CMSG_NXTHDR(&raw const msg, cmsg) }.is_null());
        // Checked last, and without a reference to `control`: a new `&mut` to it
        // (e.g. `control.0.as_mut_ptr()`) would invalidate `msg.msg_control`
        // under Stacked Borrows before the reads above went through it.
        assert_eq!(msg.msg_control, (&raw mut control).cast::<libc::c_void>());
        assert_eq!(
            msg.msg_controllen as usize,
            std::mem::size_of::<UdpSegmentCmsg>()
        );
    }

    const A: &str = "10.0.0.1:9";
    const B: &str = "10.0.0.2:9";

    #[test]
    fn coalesce_ok_same_dst_len_distinct_fate() {
        let run = [dg(1, A, 1200), dg(2, A, 1200), dg(3, A, 1200)];
        assert_eq!(can_coalesce(&run), Some(1200));
    }
    #[test]
    fn coalesce_none_single() {
        assert_eq!(can_coalesce(&[dg(1, A, 1200)]), None);
    }
    #[test]
    fn coalesce_none_mixed_dst() {
        assert_eq!(can_coalesce(&[dg(1, A, 1200), dg(2, B, 1200)]), None);
    }
    #[test]
    fn coalesce_none_mixed_len() {
        assert_eq!(can_coalesce(&[dg(1, A, 1200), dg(2, A, 1100)]), None);
    }
    #[test]
    fn coalesce_none_repeat_fate() {
        assert_eq!(can_coalesce(&[dg(1, A, 1200), dg(1, A, 1200)]), None);
    }
    #[test]
    fn coalesce_none_zero_len() {
        assert_eq!(can_coalesce(&[dg(1, A, 0), dg(2, A, 0)]), None);
    }
    #[test]
    fn max_run_len_caps_by_udp_ceiling_and_segment_cap() {
        // 1200-byte segments: 65507/1200 = 54, clamped to MAX_GSO_SEGMENTS_PER_SEND (32) ∧ hard_cap.
        assert_eq!(max_gso_run_len(1200, 64), 32);
        assert_eq!(max_gso_run_len(1200, 8), 8);
        assert_eq!(max_gso_run_len(0, 64), 1);
    }

    fn runs(dgs: &[EgressDatagram], cap: usize) -> Vec<(u16, Vec<usize>)> {
        let mut out = Vec::new();
        partition_fate_safe(dgs, cap, &mut out);
        out.into_iter()
            .map(|r| (r.segment_size, r.members))
            .collect()
    }

    #[test]
    fn partition_one_run_all_distinct_fate() {
        let d = [dg(1, A, 1200), dg(2, A, 1200), dg(3, A, 1200)];
        assert_eq!(runs(&d, 64), vec![(1200, vec![0, 1, 2])]);
    }
    #[test]
    fn partition_coalesces_zero_fate_datagrams() {
        let d = [dg(0, A, 1200), dg(0, A, 1200), dg(0, A, 1200)];
        assert_eq!(runs(&d, 64), vec![(1200, vec![0, 1, 2])]);
        assert_eq!(can_coalesce(&d), Some(1200));
    }
    #[test]
    fn partition_splits_repeat_fate_to_next_pass() {
        let d = [dg(1, A, 1200), dg(2, A, 1200), dg(1, A, 1200)];
        assert_eq!(runs(&d, 64), vec![(1200, vec![0, 1]), (1200, vec![2])]);
    }
    #[test]
    fn partition_splits_mixed_dst() {
        let d = [dg(1, A, 1200), dg(2, B, 1200)];
        assert_eq!(runs(&d, 64), vec![(1200, vec![0]), (1200, vec![1])]);
    }
    #[test]
    fn partition_splits_mixed_len() {
        let d = [dg(1, A, 1200), dg(2, A, 1100)];
        assert_eq!(runs(&d, 64), vec![(1200, vec![0]), (1100, vec![1])]);
    }
    #[test]
    fn partition_respects_hard_cap() {
        let d = [dg(1, A, 1200), dg(2, A, 1200), dg(3, A, 1200)];
        // cap 2 → first run takes 2, third defers to its own run.
        assert_eq!(runs(&d, 2), vec![(1200, vec![0, 1]), (1200, vec![2])]);
    }
    #[test]
    fn partition_singleton() {
        assert_eq!(runs(&[dg(7, A, 1200)], 64), vec![(1200, vec![0])]);
    }
    #[test]
    fn partition_zero_len_is_singleton_seg0() {
        assert_eq!(runs(&[dg(1, A, 0)], 64), vec![(0, vec![0])]);
    }
    #[test]
    fn partition_preserves_order_across_mixed_sizes() {
        let d = [dg(1, A, 1400), dg(2, A, 100), dg(3, A, 1400)];
        assert_eq!(
            runs(&d, 64),
            vec![(1400, vec![0]), (100, vec![1]), (1400, vec![2])]
        );
    }

    #[test]
    fn partition_reuses_out_vec_for_zero_len_singleton() {
        let mut out = Vec::new();
        partition_fate_safe(&[dg(1, A, 1200), dg(2, A, 1200)], 64, &mut out);
        assert_eq!(out[0].segment_size, 1200);
        partition_fate_safe(&[dg(1, A, 0)], 64, &mut out);
        assert_eq!(out[0].segment_size, 0);
        assert_eq!(out[0].members, vec![0]);
    }
}
