//! A jump in the counters costs the loss detector its window, not the jump.
use std::alloc::System;
use yip_transport::lossdetect::LossDetector;
use yip_verify::alloc::{get_thread_bytes_allocated, AllocationScopeGuard};
use yip_verify::TrackingAllocator;

#[global_allocator]
static ALLOC: TrackingAllocator<System> = TrackingAllocator(System);

/// The window the data plane uses.
const WINDOW: usize = 32_768;

fn bytes_for_a_jump(to: u64, stride: u64) -> u64 {
    let mut d = LossDetector::new(5, WINDOW);
    d.set_stride(stride);
    d.on_seen(0, 0);
    let guard = AllocationScopeGuard::enter();
    d.on_seen(to, 1);
    drop(guard);
    get_thread_bytes_allocated()
}

#[test]
fn a_jump_costs_no_more_than_the_window() {
    for stride in [1, 4] {
        // The gap is a million counters, to bound what a failure takes.
        let bytes = bytes_for_a_jump(1_000_000 * stride, stride);
        assert!(bytes < 4 * 1024 * 1024, "{bytes} bytes, stride {stride}");
    }
}
