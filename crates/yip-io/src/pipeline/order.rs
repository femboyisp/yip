//! Release batches in sequence order after out-of-order completion.

use super::batch::{Batch, SLOTS_PER_DIRECTION};

/// Reorder buffer: a fixed ring indexed by `seq % SLOTS_PER_DIRECTION`.
pub struct InOrder {
    slots: [Option<Box<Batch>>; SLOTS_PER_DIRECTION],
    next: u64,
}

impl InOrder {
    #[must_use]
    pub fn new() -> Self {
        Self {
            slots: std::array::from_fn(|_| None),
            next: 0,
        }
    }

    /// Park a finished batch. Returns the batch back (nothing is dropped) when
    /// its `seq` is already released (`< next`), beyond the reorder window
    /// (`>= next + SLOTS_PER_DIRECTION`), or its slot is occupied, which means
    /// more than `SLOTS_PER_DIRECTION` batches are in flight or a sequence was
    /// duplicated.
    pub fn push(&mut self, b: Box<Batch>) -> Result<(), Box<Batch>> {
        let i = (b.seq % SLOTS_PER_DIRECTION as u64) as usize;
        if b.seq < self.next
            || b.seq - self.next >= SLOTS_PER_DIRECTION as u64
            || self.slots[i].is_some()
        {
            return Err(b);
        }
        self.slots[i] = Some(b);
        Ok(())
    }

    /// The next sequence number expected to be released.
    #[must_use]
    pub fn next_seq(&self) -> u64 {
        self.next
    }

    /// The batch whose `seq` is next, else `None`.
    pub fn pop_ready(&mut self) -> Option<Box<Batch>> {
        let i = (self.next % SLOTS_PER_DIRECTION as u64) as usize;
        if self.slots[i].as_ref().is_some_and(|b| b.seq == self.next) {
            self.next += 1;
            self.slots[i].take()
        } else {
            None
        }
    }
}

impl Default for InOrder {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pipeline::Batch;

    #[test]
    fn in_order_releases_by_sequence() {
        let mut o = InOrder::new();
        for seq in [2u64, 0, 3, 1] {
            let mut b = Batch::new();
            b.seq = seq;
            o.push(b).unwrap();
        }
        let got: Vec<u64> = std::iter::from_fn(|| o.pop_ready())
            .map(|b| b.seq)
            .collect();
        assert_eq!(got, vec![0, 1, 2, 3]);
    }
    #[test]
    fn in_order_waits_for_a_gap() {
        let mut o = InOrder::new();
        let mut b = Batch::new();
        b.seq = 1;
        o.push(b).unwrap();
        assert!(o.pop_ready().is_none());
    }

    fn batch(seq: u64) -> Box<Batch> {
        let mut b = Batch::new();
        b.seq = seq;
        b
    }

    #[test]
    fn in_order_wraps_around_reusing_popped_slots() {
        let mut o = InOrder::new();
        let n = SLOTS_PER_DIRECTION as u64;
        for seq in 0..3 * n {
            assert_eq!(o.next_seq(), seq);
            o.push(batch(seq)).unwrap();
            assert_eq!(o.pop_ready().unwrap().seq, seq);
            assert_eq!(o.next_seq(), seq + 1);
            assert!(o.pop_ready().is_none());
        }
    }

    #[test]
    fn in_order_returns_batch_on_slot_collision() {
        let mut o = InOrder::new();
        o.push(batch(0)).unwrap();
        let back = o.push(batch(SLOTS_PER_DIRECTION as u64)).unwrap_err();
        assert_eq!(back.seq, SLOTS_PER_DIRECTION as u64);
        // The occupant was not lost.
        assert_eq!(o.pop_ready().unwrap().seq, 0);
    }

    #[test]
    fn in_order_returns_batch_for_already_released_seq() {
        let mut o = InOrder::new();
        o.push(batch(0)).unwrap();
        o.pop_ready().unwrap();
        assert_eq!(o.push(batch(0)).unwrap_err().seq, 0);
    }

    #[test]
    fn in_order_returns_batch_beyond_window_when_slot_empty() {
        let mut o = InOrder::new();
        o.push(batch(0)).unwrap();
        o.pop_ready().unwrap();
        // `next` is now 1 and slot 1 is empty; `next + SLOTS_PER_DIRECTION`
        // would alias slot 1 and must be rejected immediately.
        let beyond = 1 + SLOTS_PER_DIRECTION as u64;
        assert_eq!(o.push(batch(beyond)).unwrap_err().seq, beyond);
    }
}
