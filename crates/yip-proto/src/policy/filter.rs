//! Flat, receiver-specific packet filter. The index is built only on
//! policy changes. Packets use their authenticated peer's public key as
//! source identity, independent of the IP header's claimed source.
use super::{IngressRule, Network, Protocol, Service};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ops::Range;

#[derive(Debug, Default)]
pub struct IngressFilter {
    by_prefix: Box<[Range<usize>]>,
    peers: Box<[PeerRules]>,
    rules: Box<[(Network, Service)]>,
}

#[derive(Debug)]
struct PeerRules {
    key: [u8; 32],
    range: Range<usize>,
}

impl IngressFilter {
    pub fn compile(rules: &[IngressRule]) -> Self {
        let mut sorted = rules.to_vec();
        sorted.sort_unstable_by_key(|rule| rule.source);
        let mut peers = Vec::new();
        let mut flat = Vec::with_capacity(rules.len());
        let mut by_prefix = vec![0..0; 256];
        for group in sorted.chunk_by(|a, b| a.source == b.source) {
            let key = group[0].source;
            let bucket = &mut by_prefix[usize::from(key[0])];
            if bucket.start == bucket.end {
                bucket.start = peers.len();
            }
            let start = flat.len();
            for r in group {
                let pair = (r.destination, r.service);
                if !flat[start..].contains(&pair) {
                    flat.push(pair);
                }
            }
            peers.push(PeerRules {
                key,
                range: start..flat.len(),
            });
            bucket.end = peers.len();
        }
        Self {
            by_prefix: by_prefix.into_boxed_slice(),
            peers: peers.into_boxed_slice(),
            rules: flat.into_boxed_slice(),
        }
    }

    #[inline]
    pub fn allows(&self, source: &[u8; 32], packet: &[u8]) -> bool {
        // A prefix only narrows the search. Always compare the complete
        // authenticated key, with logarithmic work even for colliding keys.
        let Some(bucket) = self.by_prefix.get(usize::from(source[0])) else {
            return false;
        };
        let Some((first, rest)) = self.peers[bucket.clone()].split_first() else {
            return false;
        };
        let peer = if first.key == *source {
            first
        } else {
            let Ok(i) = rest.binary_search_by(|peer| peer.key.cmp(source)) else {
                return false;
            };
            &rest[i]
        };
        let Some((dst, protocol, port)) = parse(packet) else {
            return false;
        };
        self.rules[peer.range.clone()]
            .iter()
            .any(|&(network, service)| service.includes(protocol, port) && network.contains(dst))
    }
}

// Only unfragmented plain IP can be safely authorized here. No fragment
// cache, IPv4 source routing or IPv6 extension header processing in TUN.
#[inline]
fn parse(packet: &[u8]) -> Option<(IpAddr, Protocol, u16)> {
    let (dst, next, data) = match *packet.first()? {
        0x45 if packet.len() >= 20 => {
            let len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
            if len != packet.len() || packet[6] & !0x40 != 0 || packet[7] != 0 {
                return None;
            }
            let dst: [u8; 4] = packet[16..20].try_into().ok()?;
            (IpAddr::V4(Ipv4Addr::from(dst)), packet[9], &packet[20..])
        }
        0x60..=0x6f if packet.len() >= 40 => {
            let len = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
            if len != packet.len() - 40 {
                return None;
            }
            let dst: [u8; 16] = packet[24..40].try_into().ok()?;
            (IpAddr::V6(Ipv6Addr::from(dst)), packet[6], &packet[40..])
        }
        _ => return None,
    };
    let (protocol, port) = match next {
        6 if data.len() >= 20 => {
            let size = usize::from(data[12] >> 4) * 4;
            if !(20..=data.len()).contains(&size) {
                return None;
            }
            (Protocol::Tcp, u16::from_be_bytes([data[2], data[3]]))
        }
        17 if data.len() >= 8 => {
            if usize::from(u16::from_be_bytes([data[4], data[5]])) != data.len() {
                return None;
            }
            (Protocol::Udp, u16::from_be_bytes([data[2], data[3]]))
        }
        1 if dst.is_ipv4() && data.len() >= 8 => (Protocol::Icmp, 0),
        58 if dst.is_ipv6() && data.len() >= 8 => (Protocol::Icmp6, 0),
        _ => return None,
    };
    Some((dst, protocol, port))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(source: u8, cidr: &str, service: &str) -> IngressRule {
        IngressRule {
            source: [source; 32],
            destination: cidr.parse().unwrap(),
            service: service.parse().unwrap(),
        }
    }

    fn udp() -> [u8; 28] {
        let mut p = [0u8; 28];
        p[0] = 0x45;
        p[3] = 28;
        p[6] = 0x40;
        p[9] = 17;
        p[16..20].copy_from_slice(&[10, 2, 3, 4]);
        p[23] = 53;
        p[25] = 8;
        p
    }

    #[test]
    fn source_and_port_are_bound_to_the_peer_and_destination() {
        let f = IngressFilter::compile(&[
            rule(2, "10.2.3.4/32", "udp:54"),
            rule(1, "10.2.3.4/32", "tcp:53"),
            rule(1, "10.2.3.0/24", "udp:52-53"),
        ]);
        let mut p = udp();
        assert!(!IngressFilter::default().allows(&[1; 32], &p));
        assert!(!f.allows(&[0; 32], &p));
        assert!(f.allows(&[1; 32], &p));
        assert!(!f.allows(&[2; 32], &p));
        p[23] = 54;
        assert!(!f.allows(&[1; 32], &p));
        assert!(f.allows(&[2; 32], &p));
        p[23] = 52;
        assert!(f.allows(&[1; 32], &p));
        p[18] = 4;
        assert!(!f.allows(&[1; 32], &p));
    }

    #[test]
    fn a_prefix_collision_never_grants_another_source_access() {
        let a = rule(7, "10.2.3.4/32", "udp:53");
        let mut b = rule(7, "10.2.3.4/32", "udp:80");
        b.source[31] = 9;
        let mut absent = b.source;
        absent[31] = 8;
        let f = IngressFilter::compile(&[
            rule(8, "10.2.3.4/32", "udp:53"),
            b,
            a,
            rule(0, "10.2.3.4/32", "udp:22"),
        ]);
        assert_eq!(f.by_prefix[0], 0..1);
        assert_eq!(f.by_prefix[7], 1..3);
        assert_eq!(f.by_prefix[8], 3..4);
        let p = udp();
        assert!(f.allows(&a.source, &p));
        assert!(!f.allows(&b.source, &p));
        assert!(!f.allows(&absent, &p));
        assert!(f.allows(&[8; 32], &p));
        let mut singleton_collision = [8; 32];
        singleton_collision[31] = 2;
        assert!(!f.allows(&singleton_collision, &p));
    }

    #[test]
    fn malformed_packets_and_fragments_do_not_match_even_wildcards() {
        let f = IngressFilter::compile(&[rule(1, "0.0.0.0/0", "*")]);
        let p = udp();
        assert!(f.allows(&[1; 32], &p));
        for i in 0..p.len() {
            assert!(!f.allows(&[1; 32], &p[..i]));
        }
        for (i, b) in [
            (0, 0x46),
            (3, 27),
            (6, 0x20),
            (7, 1),
            (9, 6),
            (9, 58),
            (25, 7),
            (25, 9),
        ] {
            let mut bad = p;
            bad[i] = b;
            assert!(!f.allows(&[1; 32], &bad), "{i} = {b}");
        }
        let mut ping = p;
        ping[9] = 1;
        assert!(f.allows(&[1; 32], &ping));
    }

    #[test]
    fn wildcard_refuses_zero_destination_ports_but_allows_icmp() {
        let f = IngressFilter::compile(&[rule(1, "0.0.0.0/0", "*"), rule(1, "::/0", "*")]);
        let mut v4 = udp();
        v4[23] = 0;
        assert!(!f.allows(&[1; 32], &v4));
        v4[9] = 1;
        assert!(f.allows(&[1; 32], &v4));

        let mut v6 = [0u8; 60];
        v6[0] = 0x60;
        v6[5] = 20;
        v6[6] = 6;
        v6[52] = 0x50;
        assert!(!f.allows(&[1; 32], &v6));
        v6[43] = 1;
        assert!(f.allows(&[1; 32], &v6));
        v6[6] = 58;
        assert!(f.allows(&[1; 32], &v6));
    }

    #[test]
    fn short_transport_headers_and_wrong_icmp_families_are_refused() {
        let f = IngressFilter::compile(&[rule(1, "0.0.0.0/0", "*"), rule(1, "::/0", "*")]);
        for protocol in [1, 6, 17, 58] {
            let mut p = udp();
            p[3] = 22;
            p[9] = protocol;
            assert!(!f.allows(&[1; 32], &p[..22]));
            let mut v6 = [0u8; 48];
            v6[0] = 0x60;
            v6[5] = 2;
            v6[6] = protocol;
            assert!(!f.allows(&[1; 32], &v6[..42]));
            v6[5] = 8;
            assert_eq!(f.allows(&[1; 32], &v6), protocol == 58);
        }
    }

    #[test]
    fn ipv6_tcp_and_icmp6_are_distinct_and_extensions_are_rejected() {
        let f = IngressFilter::compile(&[
            rule(1, "fd00::a/128", "tcp:443"),
            rule(2, "fd00::/8", "icmp6"),
        ]);
        let mut p = [0u8; 60];
        p[0] = 0x60;
        p[5] = 20;
        p[6] = 6;
        p[24] = 0xfd;
        p[39] = 10;
        p[42..44].copy_from_slice(&443u16.to_be_bytes());
        p[52] = 0x50;
        assert!(f.allows(&[1; 32], &p));
        assert!(!f.allows(&[2; 32], &p));
        for i in 0..p.len() {
            assert!(!f.allows(&[1; 32], &p[..i]));
        }
        for (i, b) in [
            (5, 21),
            (6, 44),
            (6, 0),
            (6, 43),
            (6, 60),
            (39, 11),
            (42, 0),
            (52, 0x40),
            (52, 0x60),
        ] {
            let mut bad = p;
            bad[i] = b;
            assert!(!f.allows(&[1; 32], &bad), "{i} = {b}");
        }
        p[6] = 58;
        assert!(!f.allows(&[1; 32], &p));
        assert!(f.allows(&[2; 32], &p));
    }
}
