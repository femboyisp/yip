//! Rendezvous + relay control protocol shared by `yipd` (client) and the
//! `yip-rendezvous` server: node-id derivation, the wire `Message` codec, and
//! the pure server state machine.
#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

pub mod ctrl_pull;
pub mod obf_keys;
pub mod proto;
pub mod roots_dir;
pub mod server;

pub use proto::{
    compute_register_auth_mac, compute_register_mac, decode, derive_node_id, derive_reg_auth_key,
    encode, node_id, reg_v2_signing_body, register_auth_payload, sign_reg_v2, verify_reg_v2,
    verify_register_auth_mac, verify_register_mac, Message, NatObservations, NodeId, CHANGE_IP,
    CHANGE_PORT, MAX_MESSAGE, MAX_NAT_OBS, NAT_OBS_CONTEXT, REFLECTED_MAX_LEN, REFLECT_LEN,
    REG_TRANSPORT_TLS, REG_TRANSPORT_UDP, REG_V2_SIGNING_CONTEXT, RENDEZVOUS_NODE_ID_CONTEXT_V2,
    RENDEZVOUS_REG_AUTH_KEY_CONTEXT_V2,
};
pub use server::{Limits, NatCaps, RendezvousServer};
