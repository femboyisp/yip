#![forbid(unsafe_code)]
#![allow(dead_code)]
#![allow(unfulfilled_lint_expectations)]
//! On Windows only the config, the control server (on a named pipe, #408)
//! and the start-up in the `windows` module are built: the data plane is Unix-only
//! for now.

pub mod addr;
pub mod bert;
pub mod config;
pub mod control;
pub mod control_codec;
mod copy_line;
pub mod crypto_pool;
pub mod ctrl_client;
pub mod ctrl_conn;
pub mod ctrl_policy;
pub mod ctrl_routes;
pub mod ctrl_state;
pub mod ctrl_verify;
pub mod dataplane;
pub mod dns;
mod epoch;
pub mod flow;
pub mod handshake;
pub mod known;
pub mod mac_table;
pub mod mdns;
pub mod membership;
pub mod metrics;
pub mod mode;
mod nat;
mod net_group;
mod path;
pub mod peer_manager;
#[cfg(unix)]
pub mod pipeline_work;
mod port;
#[cfg(unix)]
mod quic;
mod reflexive;
#[cfg(unix)]
mod relay_client;
mod relay_set;
mod rendezvous;
#[cfg(unix)]
pub mod sharding;
#[cfg(not(unix))]
#[path = "sharding_windows.rs"]
pub mod sharding;
pub mod ticket;
#[cfg(unix)]
mod tls;
#[cfg(unix)]
pub mod tunnel;
#[cfg(not(unix))]
#[path = "tunnel_windows.rs"]
pub mod tunnel;
#[cfg(windows)]
pub mod windows;
pub mod wire_glue;
pub mod xdp_switch;
