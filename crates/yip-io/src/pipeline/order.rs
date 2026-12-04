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

    /// Park a finished batch. At most `SLOTS_PER_DIRECTION` batches are in
    /// flight, so distinct in-flight sequences never share a slot.
    pub fn push(&mut self, b: Box<Batch>) {
        let i = (b.seq % SLOTS_PER_DIRECTION as u64) as usize;
        debug_assert!(self.slots[i].is_none(), "slot collision for seq {}", b.seq);
        self.slots[i] = Some(b);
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
            o.push(b);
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
        o.push(b);
        assert!(o.pop_ready().is_none());
    }
}
