//! Multi-buffer descriptor chains (`XDP_USE_SG`, Linux 6.6+; #542).
//!
//! On a socket bound with `XDP_USE_SG`, one frame may span several
//! descriptors: every descriptor but the last carries `XDP_PKT_CONTD` in its
//! `options`, and the kernel publishes a frame's descriptors together. A
//! chain is still **one** frame on the wire; it cannot carry several
//! datagrams.
//!
//! RX: [`RxChain`] gathers the pieces of one frame. A ring batch may end
//! inside a chain, so the state carries over to the next batch.
//! TX: [`split`] cuts a frame longer than a chunk into chunk-sized pieces,
//! flagged the same way.
//!
//! A yip datagram is at most [`MAX_WIRE_DATAGRAM`] bytes, so at the default
//! 4096-byte chunk every frame fits one descriptor; chains appear with
//! 2048-byte chunks, or where a driver hands over smaller receive buffers.

use crate::MAX_WIRE_DATAGRAM;

/// `XDP_PKT_CONTD` (`linux/if_xdp.h`): the frame continues in the next
/// descriptor.
pub(crate) const XDP_PKT_CONTD: u32 = 1;

/// Longest frame gathered on receive: the largest datagram yip sends behind
/// the largest headers (Ethernet 14, IPv4 with options 60, UDP 8). Anything
/// longer cannot hold a yip datagram and is dropped as malformed.
pub(crate) const MAX_CHAIN_FRAME: usize = MAX_WIRE_DATAGRAM + 14 + 60 + 8;

/// Most descriptors one TX frame is split across. Frames are at most
/// `MAX_WIRE_DATAGRAM` plus 62 bytes of headers and chunks at least 2048
/// bytes, so two always do; every multi-buffer driver takes two.
pub(crate) const MAX_TX_SEGS: usize = 2;

/// What one descriptor did to the chain.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Step<'a> {
    /// The frame continues in the next descriptor.
    More,
    /// The frame is complete: its bytes, in order.
    Frame(&'a [u8]),
    /// The frame is complete but unusable: a piece lay outside the UMEM, or
    /// it outgrew [`MAX_CHAIN_FRAME`].
    Bad,
}

/// The pieces of one received multi-buffer frame, so far.
#[derive(Debug)]
pub(crate) struct RxChain {
    buf: Vec<u8>,
    open: bool,
    bad: bool,
}

impl Default for RxChain {
    fn default() -> Self {
        Self {
            buf: Vec::with_capacity(MAX_CHAIN_FRAME),
            open: false,
            bad: false,
        }
    }
}

impl RxChain {
    /// Whether a frame has started and its last descriptor not come yet.
    pub(crate) fn is_open(&self) -> bool {
        self.open
    }

    /// Add one descriptor: its bytes (`None`: the descriptor did not lie in
    /// the UMEM) and whether it carried `XDP_PKT_CONTD`.
    pub(crate) fn push(&mut self, piece: Option<&[u8]>, contd: bool) -> Step<'_> {
        if !self.open {
            self.buf.clear();
            self.bad = false;
            self.open = true;
        }
        match piece {
            Some(p) if !self.bad && self.buf.len() + p.len() <= MAX_CHAIN_FRAME => {
                self.buf.extend_from_slice(p);
            }
            _ => self.bad = true,
        }
        if contd {
            return Step::More;
        }
        self.open = false;
        if self.bad {
            Step::Bad
        } else {
            Step::Frame(&self.buf)
        }
    }
}

/// How many of `descs` (staged TX descriptors) can go on a ring with room
/// for `room`: the longest prefix that fits and ends at a frame boundary, so
/// a chain is never cut.
pub(crate) fn whole_frames(descs: &[libc::xdp_desc], room: usize) -> usize {
    let mut whole = 0;
    for (i, d) in descs.iter().take(room).enumerate() {
        if d.options & XDP_PKT_CONTD == 0 {
            whole = i + 1;
        }
    }
    whole
}

/// Descriptors a frame of `len` bytes needs at `chunk` bytes each.
pub(crate) fn segments(len: usize, chunk: usize) -> usize {
    len.div_ceil(chunk)
}

/// The pieces of a `len`-byte frame cut at `chunk` bytes: (offset, length,
/// `options`), with `XDP_PKT_CONTD` on all but the last.
pub(crate) fn split(len: usize, chunk: usize) -> impl Iterator<Item = (usize, usize, u32)> {
    let n = segments(len, chunk);
    (0..n).map(move |i| {
        let off = i * chunk;
        let last = i + 1 == n;
        let piece = if last { len - off } else { chunk };
        (off, piece, if last { 0 } else { XDP_PKT_CONTD })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_single_descriptor_is_a_whole_frame() {
        let mut c = RxChain::default();
        assert_eq!(c.push(Some(b"abc"), false), Step::Frame(b"abc"));
        assert!(!c.is_open());
        // The next frame starts afresh.
        assert_eq!(c.push(Some(b"de"), false), Step::Frame(b"de"));
    }

    #[test]
    fn chained_descriptors_are_gathered_in_order() {
        let mut c = RxChain::default();
        assert_eq!(c.push(Some(b"ab"), true), Step::More);
        assert!(c.is_open());
        assert_eq!(c.push(Some(b"cd"), true), Step::More);
        assert_eq!(c.push(Some(b"e"), false), Step::Frame(b"abcde"));
        assert!(!c.is_open());
        assert_eq!(c.push(Some(b"x"), false), Step::Frame(b"x"));
    }

    #[test]
    fn a_piece_outside_the_umem_spoils_the_whole_frame_only() {
        let mut c = RxChain::default();
        assert_eq!(c.push(Some(b"ab"), true), Step::More);
        assert_eq!(c.push(None, true), Step::More);
        assert_eq!(c.push(Some(b"cd"), false), Step::Bad);
        assert_eq!(c.push(Some(b"ok"), false), Step::Frame(b"ok"));
        assert_eq!(c.push(None, false), Step::Bad);
        assert!(!c.is_open());
    }

    #[test]
    fn a_frame_may_reach_the_limit_but_not_pass_it() {
        let mut c = RxChain::default();
        let half = vec![7u8; MAX_CHAIN_FRAME / 2];
        let rest = vec![8u8; MAX_CHAIN_FRAME - half.len()];
        assert_eq!(c.push(Some(&half), true), Step::More);
        match c.push(Some(&rest), false) {
            Step::Frame(f) => assert_eq!(f.len(), MAX_CHAIN_FRAME),
            other => panic!("{other:?}"),
        }
        assert_eq!(c.push(Some(&half), true), Step::More);
        assert_eq!(c.push(Some(&rest), true), Step::More);
        assert_eq!(c.push(Some(b"z"), false), Step::Bad);
        // Over the limit in one piece.
        let big = vec![0u8; MAX_CHAIN_FRAME + 1];
        assert_eq!(c.push(Some(&big), false), Step::Bad);
    }

    #[test]
    fn the_limit_holds_the_largest_datagram_behind_the_largest_headers() {
        assert_eq!(MAX_CHAIN_FRAME, 2048 + 82);
    }

    #[test]
    fn a_partial_push_stops_at_the_last_whole_frame() {
        let d = |options| libc::xdp_desc {
            addr: 0,
            len: 1,
            options,
        };
        // single, chain of two, single
        let descs = [d(0), d(XDP_PKT_CONTD), d(0), d(0)];
        assert_eq!(whole_frames(&descs, 0), 0);
        assert_eq!(whole_frames(&descs, 1), 1);
        assert_eq!(whole_frames(&descs, 2), 1, "would cut the chain");
        assert_eq!(whole_frames(&descs, 3), 3);
        assert_eq!(whole_frames(&descs, 4), 4);
        assert_eq!(whole_frames(&descs, 9), 4);
        // A chain left open at the end is never pushed.
        assert_eq!(whole_frames(&[d(0), d(XDP_PKT_CONTD)], 2), 1);
        assert_eq!(whole_frames(&[], 3), 0);
    }

    #[test]
    fn frames_split_at_chunk_boundaries() {
        assert_eq!(segments(1, 2048), 1);
        assert_eq!(segments(2048, 2048), 1);
        assert_eq!(segments(2049, 2048), 2);
        assert_eq!(segments(4097, 2048), 3);
        assert_eq!(
            split(2110, 2048).collect::<Vec<_>>(),
            vec![(0, 2048, XDP_PKT_CONTD), (2048, 62, 0)]
        );
        assert_eq!(split(100, 2048).collect::<Vec<_>>(), vec![(0, 100, 0)]);
        assert_eq!(split(2048, 2048).collect::<Vec<_>>(), vec![(0, 2048, 0)]);
        assert_eq!(
            split(5000, 2048).collect::<Vec<_>>(),
            vec![
                (0, 2048, XDP_PKT_CONTD),
                (2048, 2048, XDP_PKT_CONTD),
                (4096, 904, 0)
            ]
        );
    }

    #[test]
    fn two_segments_cover_every_frame_yip_sends_at_the_smallest_chunk() {
        let largest = MAX_WIRE_DATAGRAM + super::super::frame::frame_overhead(true);
        assert!(segments(largest, 2048) <= MAX_TX_SEGS);
    }
}
