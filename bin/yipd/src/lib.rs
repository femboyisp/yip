#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![allow(dead_code)]
#![allow(unfulfilled_lint_expectations)]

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
pub mod pipeline_work;
mod port;
mod quic;
mod reflexive;
mod relay_client;
mod relay_set;
mod rendezvous;
mod rlnc_glue;
pub mod sharding;
pub mod split;
pub mod ticket;
mod tls;
pub mod tunnel;
pub mod wire_glue;
pub mod xdp_switch;
