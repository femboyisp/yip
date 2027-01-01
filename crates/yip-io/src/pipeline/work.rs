//! Worker stage of the pipelined data plane: threads that run per-batch work
//! that needs no shared state, in parallel, between two ordered-stage visits.

use std::io;
use std::sync::Arc;
use std::thread::JoinHandle;

use super::batch::Batch;
use super::io_threads::{Rx, Stop, Tx};
use super::waker::Waker;

/// Which way a batch is travelling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// UDP socket towards the TUN device.
    Inbound,
    /// TUN device towards the UDP socket.
    Outbound,
}

/// Work a worker thread does on each batch. It sees one batch at a time and
/// must not depend on the order batches are processed in.
///
/// Contract:
/// - For [`Direction::Inbound`], `batch.bufs[0..batch.count]` holds raw
///   datagrams from the UDP socket.
/// - For [`Direction::Outbound`], `batch.bufs[0..batch.count]` holds raw TUN
///   packets to transform into `batch.egress`. Note that `batch.egress` may
///   *already* contain ready-to-send datagrams (e.g., pending feedback or
///   control frames prepended by the ordered stage); workers must preserve
///   existing entries in `batch.egress` and only append/extend with their own
///   output. Feedback-only batches (`batch.count == 0` with only ready
///   `egress`) bypass `StageWork` altogether.
pub trait StageWork: Send + Sync + 'static {
    fn process(&self, dir: Direction, batch: &mut Batch);
}

/// Work that leaves every batch unchanged.
#[derive(Debug, Default, Clone, Copy)]
pub struct PassThrough;

impl StageWork for PassThrough {
    fn process(&self, _dir: Direction, _batch: &mut Batch) {}
}

/// Rings connecting one worker to the ordered stage, one pair per direction.
pub(crate) struct WorkerRings {
    pub inbound_in: Rx,
    pub inbound_out: Tx,
    pub outbound_in: Rx,
    pub outbound_out: Tx,
}

/// Longest a worker parks before re-checking `stop` on its own.
const WORKER_IDLE_MS: i32 = 50;

/// Hand a processed batch back. The rings hold a whole direction's slot pool,
/// so a full ring is a bug.
fn give(out: &Tx, b: Box<Batch>) -> io::Result<()> {
    out.push(b)
        .map_err(|_| io::Error::other("pipeline: worker result ring full (slot accounting bug)"))
}

/// Spawn worker `index`: pops batches from both input rings, runs `work` on
/// each, pushes them back and wakes the ordered stage. Parks on `own` while idle.
#[expect(
    clippy::expect_used,
    reason = "pipeline worker thread spawn failure is unrecoverable at startup"
)]
pub(crate) fn spawn_worker(
    index: usize,
    work: Arc<dyn StageWork>,
    rings: WorkerRings,
    own: Arc<Waker>,
    ordered: Arc<Waker>,
    stop: Stop,
) -> JoinHandle<io::Result<()>> {
    std::thread::Builder::new()
        .name(format!("yip-work-{index}"))
        .spawn(move || {
            let WorkerRings {
                inbound_in,
                inbound_out,
                outbound_in,
                outbound_out,
            } = rings;
            while !stop.stopped() {
                let mut busy = false;
                if let Some(mut b) = inbound_in.pop() {
                    work.process(Direction::Inbound, &mut b);
                    give(&inbound_out, b)?;
                    ordered.wake();
                    busy = true;
                }
                if let Some(mut b) = outbound_in.pop() {
                    work.process(Direction::Outbound, &mut b);
                    give(&outbound_out, b)?;
                    ordered.wake();
                    busy = true;
                }
                if !busy {
                    own.wait(WORKER_IDLE_MS, || {
                        !inbound_in.is_empty() || !outbound_in.is_empty() || stop.stopped()
                    })?;
                }
            }
            Ok(())
        })
        .expect("spawn pipeline worker thread")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pipeline::batch::Batch;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    struct CountWork(Arc<AtomicUsize>);
    impl StageWork for CountWork {
        fn process(&self, _dir: Direction, _batch: &mut Batch) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[test]
    fn worker_processes_inbound_and_outbound_without_idle_sleep_and_stops() {
        let (in_in_tx, in_in_rx) =
            crate::spsc::spsc_pair::<Box<Batch>, { crate::pipeline::SLOTS_PER_DIRECTION }>();
        let (in_out_tx, in_out_rx) =
            crate::spsc::spsc_pair::<Box<Batch>, { crate::pipeline::SLOTS_PER_DIRECTION }>();
        let (out_in_tx, out_in_rx) =
            crate::spsc::spsc_pair::<Box<Batch>, { crate::pipeline::SLOTS_PER_DIRECTION }>();
        let (out_out_tx, out_out_rx) =
            crate::spsc::spsc_pair::<Box<Batch>, { crate::pipeline::SLOTS_PER_DIRECTION }>();
        let own = Waker::new().unwrap();
        let ordered = Waker::new().unwrap();
        let stop = Stop::new();
        let count = Arc::new(AtomicUsize::new(0));

        let h = spawn_worker(
            0,
            Arc::new(CountWork(Arc::clone(&count))),
            WorkerRings {
                inbound_in: in_in_rx,
                inbound_out: in_out_tx,
                outbound_in: out_in_rx,
                outbound_out: out_out_tx,
            },
            own.clone(),
            ordered,
            stop.clone(),
        );

        let t = Instant::now();
        for seq in 0..8 {
            assert!(in_in_tx.push(Batch::new()).is_ok());
            own.wake();
            assert!(out_in_tx.push(Batch::new()).is_ok());
            own.wake();
            let (mut got_in, mut got_out) = (false, false);
            while !got_in || !got_out {
                if !got_in && in_out_rx.pop().is_some() {
                    got_in = true;
                }
                if !got_out && out_out_rx.pop().is_some() {
                    got_out = true;
                }
                if t.elapsed() > Duration::from_secs(2) {
                    panic!("worker stalled at seq {seq}");
                }
                std::thread::yield_now();
            }
        }
        assert!(
            t.elapsed() < Duration::from_millis(180),
            "busy worker must not sleep WORKER_IDLE_MS"
        );
        assert_eq!(count.load(Ordering::Relaxed), 16);

        let t_stop = Instant::now();
        stop.stop();
        own.wake();
        h.join().unwrap().unwrap();
        assert!(t_stop.elapsed() < Duration::from_millis(150));
    }
}
