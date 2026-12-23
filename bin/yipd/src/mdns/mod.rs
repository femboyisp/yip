//! Opt-in mDNS / DNS-SD mesh reflector state and runtime (#383).
#![forbid(unsafe_code)]

pub mod state;

pub use state::{
    decode_mdns_ctrl, encode_mdns_ctrl, MdnsCtrlKind, MdnsDedupeCache, MdnsInterestTable,
    MdnsPeerRateLimiter, CTRL_SUBTAG_MDNS, MDNS_DEDUPE_TTL, MDNS_INTEREST_TTL,
    MDNS_MAX_DEDUPE_ENTRIES, MDNS_MAX_INTEREST_ENTRIES, SERVICES_ENUM_TYPE,
};
