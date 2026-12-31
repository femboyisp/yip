//! Entry point of the AF_XDP scaling bench (`af_xdp_scale.rs`): AF_XDP is
//! Linux-only, so elsewhere it only says so.

#[cfg(target_os = "linux")]
#[path = "af_xdp_scale.rs"]
mod bench;

#[cfg(target_os = "linux")]
fn main() {
    bench::main();
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("af_xdp_scale: AF_XDP is Linux-only; nothing to measure here");
}
