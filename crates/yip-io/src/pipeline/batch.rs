//! Fixed-size packet batch that travels between pipeline threads.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use crate::poll::EgressDatagram;
use crate::MAX_WIRE_DATAGRAM;

/// Datagrams per batch.
pub const BATCH_PACKETS: usize = 64;
/// Batches in flight per direction.
pub const SLOTS_PER_DIRECTION: usize = 64;

const UNSPECIFIED: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);

/// One slot: up to [`BATCH_PACKETS`] received datagrams plus the egress the
/// workers produced from them.
pub struct Batch {
    /// Sequence number assigned by the reader; the writer releases in this order.
    pub seq: u64,
    /// Valid packets in `bufs`/`lens`/`srcs`.
    pub count: usize,
    /// Length of each packet.
    pub lens: [usize; BATCH_PACKETS],
    /// Source address of each packet.
    pub srcs: [SocketAddr; BATCH_PACKETS],
    /// Packet storage.
    pub bufs: Box<[[u8; MAX_WIRE_DATAGRAM]; BATCH_PACKETS]>,
    /// Datagrams produced by workers from this batch.
    pub egress: Vec<EgressDatagram>,
    /// Emptied egress buffers kept across `clear` for reuse.
    spare: Vec<Vec<u8>>,
    /// Opaque per-batch scratch owned by the `Dispatch`/`StageWork` pair.
    /// Retained across [`Self::clear`] so implementations can reuse allocations.
    pub work_state: Option<Box<dyn std::any::Any + Send + Sync>>,
}

impl std::fmt::Debug for Batch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Batch")
            .field("seq", &self.seq)
            .field("count", &self.count)
            .field("egress", &self.egress.len())
            .finish_non_exhaustive()
    }
}

impl Batch {
    /// Allocate an empty batch on the heap.
    #[must_use]
    #[expect(
        clippy::expect_used,
        reason = "vec initialized with exact length BATCH_PACKETS always converts to boxed array"
    )]
    pub fn new() -> Box<Self> {
        let bufs: Box<[[u8; MAX_WIRE_DATAGRAM]; BATCH_PACKETS]> =
            vec![[0u8; MAX_WIRE_DATAGRAM]; BATCH_PACKETS]
                .into_boxed_slice()
                .try_into()
                .expect("length is BATCH_PACKETS");
        Box::new(Self {
            seq: 0,
            count: 0,
            lens: [0; BATCH_PACKETS],
            srcs: [UNSPECIFIED; BATCH_PACKETS],
            bufs,
            egress: Vec::with_capacity(BATCH_PACKETS),
            spare: Vec::with_capacity(BATCH_PACKETS),
            work_state: None,
        })
    }

    /// Empty the batch; egress byte buffers are retained for [`Self::egress_buf`]
    /// up to `BATCH_PACKETS` per slot to keep pipeline RSS bounded after parity bursts.
    pub fn clear(&mut self) {
        self.count = 0;
        for mut d in self.egress.drain(..) {
            if self.spare.len() < BATCH_PACKETS {
                d.bytes.clear();
                self.spare.push(d.bytes);
            }
        }
    }

    /// Take a recycled (empty) egress buffer, or a fresh one.
    pub fn egress_buf(&mut self) -> Vec<u8> {
        self.spare.pop().unwrap_or_default()
    }

    /// Take one emptied egress buffer kept by [`Self::clear`], if any.
    pub fn take_spare(&mut self) -> Option<Vec<u8>> {
        self.spare.pop()
    }

    /// Append a packet; `false` when the batch is full or `bytes` exceeds
    /// [`MAX_WIRE_DATAGRAM`].
    pub fn push(&mut self, bytes: &[u8], src: SocketAddr) -> bool {
        if self.count >= BATCH_PACKETS || bytes.len() > MAX_WIRE_DATAGRAM {
            return false;
        }
        let i = self.count;
        self.bufs[i][..bytes.len()].copy_from_slice(bytes);
        self.lens[i] = bytes.len();
        self.srcs[i] = src;
        self.count += 1;
        true
    }

    /// Packet `i` (must be `< count`).
    #[must_use]
    pub fn packet(&self, i: usize) -> &[u8] {
        &self.bufs[i][..self.lens[i]]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;
    const SRC: SocketAddr = SocketAddr::new(
        std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1)),
        4000,
    );

    #[test]
    fn batch_fills_to_capacity_and_clears() {
        let mut b = Batch::new();
        for i in 0..BATCH_PACKETS {
            assert!(b.push(&[i as u8; 10], SRC));
        }
        assert!(!b.push(&[0; 10], SRC));
        assert_eq!(b.packet(5), &[5u8; 10]);
        b.clear();
        assert_eq!(b.count, 0);
    }

    #[test]
    fn egress_buffers_are_reused_across_clear() {
        let mut b = Batch::new();
        let mut buf = b.egress_buf();
        buf.extend_from_slice(&[7u8; 1500]);
        let ptr = buf.as_ptr();
        let cap = buf.capacity();
        b.egress.push(EgressDatagram {
            fate: 0,
            dst: SRC,
            bytes: buf,
            df_clear: false,
        });
        b.clear();
        assert!(b.egress.is_empty());
        let again = b.egress_buf();
        assert!(again.is_empty());
        assert_eq!(again.as_ptr(), ptr);
        assert_eq!(again.capacity(), cap);
        assert!(b.take_spare().is_none());

        b.egress.push(EgressDatagram {
            fate: 0,
            dst: SRC,
            bytes: again,
            df_clear: false,
        });
        b.clear();
        let taken = b.take_spare();
        assert!(taken.is_some());
        assert!(format!("{b:?}").contains("Batch"));
        assert!(b.push(&[1u8; MAX_WIRE_DATAGRAM], SRC));
        assert!(!b.push(&[1u8; MAX_WIRE_DATAGRAM + 1], SRC));
    }
}
