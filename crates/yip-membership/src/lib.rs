//! yip mesh membership: CA-signed certificates, member-signed directory
//! records, the signed root set, and the gossip wire codec. Pure (no I/O);
//! shared by `yipd`, its membership module, and the `yip-ca` tool.
#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

pub mod cert;
pub mod gossip;
pub mod ids;
pub mod names;
pub mod network_id;
pub mod record;

pub use cert::{
    verify_cert, Cert, CertError, RootSet, TAG_ADVERTISED_ROUTES_V4, TAG_DEVICE_NAME,
    TAG_FIRST_ISSUED, TAG_HYBRID_MLDSA65_CREDENTIAL, TAG_NODE_IPV4, TAG_PQ_ENCAPS_KEY,
    TAG_V4_LEASED_AT,
};
pub use gossip::GossipMsg;
pub use ids::{node_addr, node_id, NodeId};
pub use names::{
    fallback_device_name, is_foreign_node_name, sanitize_label, validate_label, validate_own_label,
    NameClaim, NameError, NameSource, NameTable, ResolvedName,
};
pub use record::{
    Record, MAX_RECORD_TAGS, MAX_RECORD_TAG_LEN, RECORD_EXT_VERSION_2, REC_TAG_DEVICE_NAME,
};
