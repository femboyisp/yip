#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! `yip-ctrl`: self-hosted coordination service with resumable per-node sync,
//! single-writer SQLite persistence, in-memory presence, and dual-stack overlay IPAM (#370).

pub mod clock;
mod edge;
pub mod http;
pub mod ipam;
pub mod netmap_sign;
pub mod presence;
pub mod relay_assign;
pub mod relay_http;
pub mod relay_hub;
pub mod relay_reconcile;
pub mod relay_store;
pub mod revocation;
pub mod store;
