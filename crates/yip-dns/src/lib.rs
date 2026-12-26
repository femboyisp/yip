#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

pub mod mdns;
pub mod resolver;
pub mod split;
pub mod wire;
