//! Building blocks of the opt-in threaded data plane: fixed-size batch slots
//! that travel between threads, an eventfd waker, and in-order release of
//! batches a worker pool finished out of order.

pub mod batch;
pub mod io_threads;
pub mod order;
pub mod run;
pub mod waker;
pub mod work;

pub use batch::{Batch, BATCH_PACKETS, SLOTS_PER_DIRECTION};
pub use io_threads::{
    spawn_tun_reader, spawn_tun_writer, spawn_udp_reader, spawn_udp_writer, Rx, Stop, Tx,
};
pub use order::InOrder;
pub use run::{run_pipeline, PipelineConfig};
pub use waker::Waker;
pub use work::{Direction, PassThrough, StageWork};
