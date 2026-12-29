//! cargo run --locked --release -p yip-verify --example ingress_filter
use std::alloc::System;
use std::hint::black_box;
use std::time::Instant;
use yip_proto::policy::{IngressFilter, IngressRule};
use yip_verify::{
    get_thread_alloc_count, get_thread_dealloc_count, get_thread_realloc_count,
    AllocationScopeGuard, TrackingAllocator,
};

#[global_allocator]
static ALLOC: TrackingAllocator<System> = TrackingAllocator::new(System);

fn main() {
    // 256 authenticated sources, each with eight distinct port rules.
    // Alternate hits on the final rule with a complete miss.
    let mut rules = Vec::new();
    for source in 0..=u8::MAX {
        for port in 4000..4008 {
            rules.push(IngressRule {
                source: [source; 32],
                destination: "10.0.0.2/32".parse().unwrap(),
                service: format!("udp:{port}").parse().unwrap(),
            });
        }
    }
    let filter = IngressFilter::compile(&rules);
    let mut packet = [0u8; 28];
    packet[0] = 0x45;
    packet[3] = 28;
    packet[9] = 17;
    packet[16..20].copy_from_slice(&[10, 0, 0, 2]);
    packet[25] = 8;
    const N: u32 = 2_000_000;
    let scope = AllocationScopeGuard::enter();
    let mut hits = 0;
    let start = Instant::now();
    for i in 0..N {
        let port = if i % 2 == 0 { 4007_u16 } else { 4008_u16 };
        packet[22..24].copy_from_slice(&port.to_be_bytes());
        let key = [i.to_le_bytes()[0]; 32];
        hits += u32::from(filter.allows(black_box(&key), black_box(&packet)));
    }
    let ns = start.elapsed().as_nanos();
    let counts = (
        get_thread_alloc_count(),
        get_thread_realloc_count(),
        get_thread_dealloc_count(),
    );
    drop(scope);
    println!("rules={} lookups={N} hits={hits} elapsed_ns={ns} ns_per_lookup={} allocations={} reallocations={} deallocations={}",
        rules.len(),ns/u128::from(N), counts.0, counts.1, counts.2);
    assert_eq!(hits, N / 2);
    assert_eq!(counts, (0, 0, 0));
    assert!(
        ns < 100 * u128::from(N),
        "mean lookup exceeded the 100 ns budget"
    );
}
