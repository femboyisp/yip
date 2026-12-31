#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![allow(dead_code)]
#![allow(unfulfilled_lint_expectations)]
//! On Windows only the config, the control server (on a named pipe, #408)
//! and the start-up in the `windows` module are built: the data plane is Unix-only
//! for now.

pub mod addr;
#[cfg(unix)]
pub mod bert;
pub mod config;
pub mod control;
#[cfg(unix)]
pub mod control_codec;
#[cfg(unix)]
mod copy_line;
#[cfg(unix)]
pub mod crypto_pool;
#[cfg(unix)]
pub mod ctrl_client;
#[cfg(unix)]
pub mod ctrl_conn;
#[cfg(unix)]
pub mod ctrl_policy;
#[cfg(unix)]
pub mod ctrl_routes;
#[cfg(unix)]
pub mod ctrl_state;
#[cfg(unix)]
pub mod ctrl_verify;
#[cfg(unix)]
pub mod dataplane;
#[cfg(unix)]
pub mod dns;
#[cfg(unix)]
mod epoch;
#[cfg(unix)]
pub mod flow;
#[cfg(unix)]
pub mod handshake;
#[cfg(unix)]
pub mod known;
#[cfg(unix)]
pub mod mac_table;
#[cfg(unix)]
pub mod mdns;
#[cfg(unix)]
pub mod membership;
#[cfg(unix)]
pub mod metrics;
pub mod mode;
#[cfg(unix)]
mod nat;
#[cfg(unix)]
mod net_group;
#[cfg(unix)]
mod path;
#[cfg(unix)]
pub mod peer_manager;
#[cfg(unix)]
pub mod pipeline_work;
#[cfg(unix)]
mod port;
#[cfg(unix)]
mod quic;
#[cfg(unix)]
mod reflexive;
#[cfg(unix)]
mod relay_client;
#[cfg(unix)]
mod relay_set;
#[cfg(unix)]
mod rendezvous;
#[cfg(unix)]
pub mod sharding;
pub mod ticket;
#[cfg(unix)]
mod tls;
#[cfg(unix)]
pub mod tunnel;
#[cfg(windows)]
pub mod windows;
#[cfg(unix)]
pub mod wire_glue;
#[cfg(unix)]
pub mod xdp_switch;
