#![no_main]

use libfuzzer_sys::fuzz_target;
use yip_membership::{Cert, GossipMsg, Record, RootSet};

fuzz_target!(|data: &[u8]| {
    if let Some(cert) = Cert::decode(data) {
        let _ = cert.pq_encaps_key();
        let _ = cert.node_ipv4();
        let _ = cert.advertised_routes_v4();

        let mut out = Vec::new();
        cert.encode(&mut out);
        assert_eq!(Cert::decode(&out), Some(cert));
    }

    if let Some(record) = Record::decode(data) {
        let mut out = Vec::new();
        record.encode(&mut out);
        assert_eq!(Record::decode(&out), Some(record));
    }

    if let Some(msg) = GossipMsg::decode(data) {
        let mut out = Vec::new();
        msg.encode(&mut out);
        assert_eq!(GossipMsg::decode(&out), Some(msg));
    }

    if let Some(root_set) = RootSet::decode(data) {
        let mut out = Vec::new();
        root_set.encode(&mut out);
        assert_eq!(RootSet::decode(&out), Some(root_set));
    }
});
