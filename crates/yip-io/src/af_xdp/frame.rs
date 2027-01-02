//! Ethernet, IPv4/IPv6 and UDP framing for the AF_XDP data path (#531).
//!
//! An AF_XDP socket hands userspace whole Ethernet frames and takes whole
//! Ethernet frames back, so the shard loop needs what the kernel's UDP socket
//! did for it: find the UDP payload and its source in a received frame, and
//! wrap an outgoing datagram in UDP, IP and Ethernet headers with correct
//! checksums. Everything here is pure byte manipulation over slices, so it is
//! tested directly (and under Miri) without a socket.
#![forbid(unsafe_code)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

/// Ethernet header length (no VLAN tag).
pub const ETH_HLEN: usize = 14;
/// Ethertype for IPv4.
pub const ETH_P_IP: u16 = 0x0800;
/// Ethertype for IPv6.
pub const ETH_P_IPV6: u16 = 0x86dd;
/// IPv4 header length without options (what [`build_udp_frame`] writes).
pub const IPV4_HLEN: usize = 20;
/// IPv6 fixed header length.
pub const IPV6_HLEN: usize = 40;
/// UDP header length.
pub const UDP_HLEN: usize = 8;
/// IP protocol number for UDP.
pub const IPPROTO_UDP: u8 = 17;
/// TTL / hop limit on frames this module builds (Linux's default).
pub const DEFAULT_TTL: u8 = 64;

/// A UDP datagram found in a received Ethernet frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpFrame<'a> {
    /// The sender's address and port.
    pub src: SocketAddr,
    /// The address and port the datagram was sent to.
    pub dst: SocketAddr,
    /// The UDP payload, sliced by the UDP length field (never by the frame
    /// length, which includes Ethernet padding on short frames).
    pub payload: &'a [u8],
}

/// Why a received frame is not a UDP datagram this path can deliver.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    /// Shorter than the headers it claims to carry.
    Truncated,
    /// Not IPv4 or IPv6 (ARP, VLAN-tagged, ...).
    NotIp,
    /// IP, but not UDP (or an IPv6 extension header precedes UDP).
    NotUdp,
    /// An IPv4 fragment: the UDP header is in the first fragment only, and
    /// reassembly is the kernel's job.
    Fragment,
    /// A length field disagrees with the frame (bad IHL, total length or UDP
    /// length).
    BadLength,
    /// The IPv4 header checksum is wrong.
    BadChecksum,
    /// The UDP checksum is wrong, or zero over IPv6.
    BadUdpChecksum,
}

#[inline]
fn be16(b: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([b[at], b[at + 1]])
}

/// Find the UDP datagram in an Ethernet frame.
///
/// The IPv4 header checksum is verified, as the kernel's IP layer would. So
/// is the UDP checksum, as the kernel's UDP layer would: over IPv6 always (a
/// zero checksum is invalid there), over IPv4 unless it is zero ("none").
/// One exception, see [`udp_checksum_ok`]: a checksum field holding just the
/// pseudo-header sum, which is what a sender's `CHECKSUM_PARTIAL` buffer
/// carries when it crosses a veth or virtio link without the checksum being
/// finished; copy mode hands it over that way, without the `skb` flag that
/// tells the kernel's own UDP layer to trust it.
pub fn parse_udp_frame(frame: &[u8]) -> Result<UdpFrame<'_>, ParseError> {
    if frame.len() < ETH_HLEN {
        return Err(ParseError::Truncated);
    }
    let l3 = &frame[ETH_HLEN..];
    match be16(frame, 12) {
        ETH_P_IP => parse_ipv4(l3),
        ETH_P_IPV6 => parse_ipv6(l3),
        _ => Err(ParseError::NotIp),
    }
}

fn parse_ipv4(ip: &[u8]) -> Result<UdpFrame<'_>, ParseError> {
    if ip.len() < IPV4_HLEN {
        return Err(ParseError::Truncated);
    }
    if ip[0] >> 4 != 4 {
        return Err(ParseError::NotIp);
    }
    let ihl = usize::from(ip[0] & 0x0f) * 4;
    let total = usize::from(be16(ip, 2));
    if ihl < IPV4_HLEN || total < ihl || total > ip.len() {
        return Err(ParseError::BadLength);
    }
    if ipv4_header_checksum(&ip[..ihl]) != 0 {
        return Err(ParseError::BadChecksum);
    }
    if ip[9] != IPPROTO_UDP {
        return Err(ParseError::NotUdp);
    }
    // MF set, or a non-zero fragment offset.
    if be16(ip, 6) & 0x3fff != 0 {
        return Err(ParseError::Fragment);
    }
    let src = Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]);
    let dst = Ipv4Addr::new(ip[16], ip[17], ip[18], ip[19]);
    let (sport, dport, payload) = parse_udp(&ip[ihl..total], src.into(), dst.into())?;
    Ok(UdpFrame {
        src: SocketAddr::V4(SocketAddrV4::new(src, sport)),
        dst: SocketAddr::V4(SocketAddrV4::new(dst, dport)),
        payload,
    })
}

fn parse_ipv6(ip: &[u8]) -> Result<UdpFrame<'_>, ParseError> {
    if ip.len() < IPV6_HLEN {
        return Err(ParseError::Truncated);
    }
    if ip[0] >> 4 != 6 {
        return Err(ParseError::NotIp);
    }
    let plen = usize::from(be16(ip, 4));
    if IPV6_HLEN + plen > ip.len() {
        return Err(ParseError::BadLength);
    }
    if ip[6] != IPPROTO_UDP {
        return Err(ParseError::NotUdp);
    }
    let mut s = [0u8; 16];
    s.copy_from_slice(&ip[8..24]);
    let mut d = [0u8; 16];
    d.copy_from_slice(&ip[24..40]);
    let (src, dst) = (Ipv6Addr::from(s), Ipv6Addr::from(d));
    let (sport, dport, payload) =
        parse_udp(&ip[IPV6_HLEN..IPV6_HLEN + plen], src.into(), dst.into())?;
    Ok(UdpFrame {
        src: SocketAddr::V6(SocketAddrV6::new(src, sport, 0, 0)),
        dst: SocketAddr::V6(SocketAddrV6::new(dst, dport, 0, 0)),
        payload,
    })
}

/// `l4` is the IP payload, already cut to the IP length; `src`/`dst` the IP
/// addresses, for the checksum's pseudo-header.
fn parse_udp(l4: &[u8], src: IpAddr, dst: IpAddr) -> Result<(u16, u16, &[u8]), ParseError> {
    if l4.len() < UDP_HLEN {
        return Err(ParseError::Truncated);
    }
    let ulen = usize::from(be16(l4, 4));
    if ulen < UDP_HLEN || ulen > l4.len() {
        return Err(ParseError::BadLength);
    }
    if !udp_checksum_ok(src, dst, &l4[..ulen]) {
        return Err(ParseError::BadUdpChecksum);
    }
    Ok((be16(l4, 0), be16(l4, 2), &l4[UDP_HLEN..ulen]))
}

/// One's-complement sum (not folded) of the UDP pseudo-header for a datagram
/// of `len` bytes between `src` and `dst`; mixed families sum to 0.
fn pseudo_sum(src: IpAddr, dst: IpAddr, len: u32) -> u32 {
    let acc = match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => sum16(&d.octets(), sum16(&s.octets(), 0)),
        (IpAddr::V6(s), IpAddr::V6(d)) => sum16(&d.octets(), sum16(&s.octets(), 0)),
        _ => 0,
    };
    acc.wrapping_add(u32::from(IPPROTO_UDP))
        .wrapping_add(len >> 16)
        .wrapping_add(len & 0xffff)
}

/// Whether the received UDP datagram `udp` (header and payload, cut to the
/// UDP length) between `src` and `dst` carries an acceptable checksum:
/// - it sums to zero with its pseudo-header (a correct checksum); or
/// - over IPv4, the field is 0: the sender computed none;
/// - or the field holds exactly the folded pseudo-header sum: a
///   `CHECKSUM_PARTIAL` buffer whose checksum the sending stack left for
///   hardware that never ran (a veth or virtio peer on this host). The
///   kernel trusts such a buffer by its `skb` flag, which copy mode does not
///   pass on. A corrupted datagram matches this by chance about once in
///   65536; every tunnel payload is authenticated by its AEAD anyway.
pub fn udp_checksum_ok(src: IpAddr, dst: IpAddr, udp: &[u8]) -> bool {
    if udp.len() < UDP_HLEN {
        return false;
    }
    let field = be16(udp, 6);
    if field == 0 {
        return src.is_ipv4();
    }
    // UDP lengths never exceed u32.
    let pseudo = pseudo_sum(src, dst, udp.len() as u32);
    fold(sum16(udp, pseudo)) == 0 || field == fold16(pseudo)
}

/// Whether `src` is a source address yipd refuses to receive from. This is
/// stricter than the kernel's martian-source filter, which, for one,
/// accepts class E and some of `::/96`: unspecified, loopback, multicast,
/// IPv4 `0.0.0.0/8`, class E and the limited broadcast (`240.0.0.0/4`),
/// IPv6 `::/96` and `::ffff:0:0/96` (IPv4-compatible and -mapped, which
/// `ipv6_rcv` drops). A link-local source is refused unless the datagram
/// was sent to a link-local address too. (A subnet's directed broadcast is
/// not caught here: the local-address set has no prefix lengths.)
pub fn martian_source(src: IpAddr, dst: IpAddr) -> bool {
    match src {
        IpAddr::V4(s) => {
            let o = s.octets();
            o[0] == 0
                || o[0] == 127
                || o[0] >= 224
                || (o[0] == 169 && o[1] == 254 && !is_link_local(dst))
        }
        IpAddr::V6(s) => {
            let g = s.segments();
            // ::/96 holds ::, ::1 and the IPv4-compatible addresses.
            let v4_compat = g[..6] == [0; 6];
            let v4_mapped = g[..5] == [0; 5] && g[5] == 0xffff;
            v4_compat
                || v4_mapped
                || g[0] >> 8 == 0xff
                || (g[0] & 0xffc0 == 0xfe80 && !is_link_local(dst))
        }
    }
}

/// `169.254.0.0/16` or `fe80::/10`.
fn is_link_local(a: IpAddr) -> bool {
    match a {
        IpAddr::V4(a) => a.octets()[..2] == [169, 254],
        IpAddr::V6(a) => a.segments()[0] & 0xffc0 == 0xfe80,
    }
}

/// Header bytes [`build_udp_frame`] puts in front of a payload to `dst`.
pub const fn frame_overhead(ipv6: bool) -> usize {
    ETH_HLEN + if ipv6 { IPV6_HLEN } else { IPV4_HLEN } + UDP_HLEN
}

/// One's-complement sum of `data` as big-endian 16-bit words, added to `acc`.
/// An odd trailing byte is padded with zero, as RFC 1071 says.
fn sum16(data: &[u8], acc: u32) -> u32 {
    // The one's-complement sum does not depend on byte order (RFC 1071,
    // 2.B): add native-endian 32-bit lanes of 8-byte blocks into a 64-bit
    // accumulator, fold to 16 bits, and swap that to big-endian once. A
    // datagram's payload is most of a frame, so this is the send path's
    // per-byte cost.
    let (blocks, rest) = data.as_chunks::<8>();
    let mut wide: u64 = 0;
    for b in blocks {
        let v = u64::from_ne_bytes(*b);
        // Two 32-bit halves: 2^32 blocks would be needed to overflow.
        wide += (v & 0xffff_ffff) + (v >> 32);
    }
    // Fold to 16 bits in a fixed number of steps (no data-dependent loop).
    // `wide` < 2^33 * blocks < 2^64. 64 -> 33 bits: `lo + hi` <= 2 * (2^32 - 1).
    wide = (wide & 0xffff_ffff) + (wide >> 32);
    // 33 -> 32 bits: `hi` is 0 or 1, and when it is 1, `lo` <= 2^32 - 2.
    wide = (wide & 0xffff_ffff) + (wide >> 32);
    // Now < 2^32: the same two steps as `fold` take it to 16 bits.
    // Truncation is lossless: `wide` < 2^32 here.
    let mut acc = acc.wrapping_add(u32::from(u16::from_be(fold16(wide as u32))));
    let (words, tail) = rest.as_chunks::<2>();
    for w in words {
        acc = acc.wrapping_add(u32::from(u16::from_be_bytes(*w)));
    }
    if let [last] = tail {
        acc = acc.wrapping_add(u32::from(*last) << 8);
    }
    acc
}

/// One's-complement fold of a 32-bit sum to 16 bits (not complemented).
/// Two steps suffice for any `u32`: the first leaves at most
/// `0xffff + 0xffff = 0x1fffe`; in the second, `hi` is 0 or 1, and when it is
/// 1, `lo` <= `0xfffe`, so the result is at most `0xffff`.
#[inline]
fn fold16(acc: u32) -> u16 {
    let acc = (acc & 0xffff) + (acc >> 16);
    let acc = (acc & 0xffff) + (acc >> 16);
    // Truncation is lossless: `acc` <= 0xffff here (see above).
    acc as u16
}

fn fold(acc: u32) -> u16 {
    !fold16(acc)
}

/// The IPv4 header checksum of `hdr` (with its checksum field zeroed, or
/// holding the checksum: a correct header sums to 0).
pub fn ipv4_header_checksum(hdr: &[u8]) -> u16 {
    fold(sum16(hdr, 0))
}

/// The UDP checksum of `udp` (header with a zero checksum field, then the
/// payload) under the IPv4 or IPv6 pseudo-header. A computed 0 is returned as
/// `0xffff`, since 0 on the wire means "no checksum" (and is not allowed over
/// IPv6).
pub fn udp_checksum(src: IpAddr, dst: IpAddr, udp: &[u8]) -> u16 {
    // UDP lengths never exceed u32; the IPv6 pseudo-header carries 32 bits.
    // Mixed families never reach here: build_udp_frame refuses them.
    let acc = pseudo_sum(src, dst, udp.len() as u32);
    match fold(sum16(udp, acc)) {
        0 => 0xffff,
        c => c,
    }
}

/// `addr` with an IPv4-mapped IPv6 address (`::ffff:a.b.c.d`) turned into
/// plain IPv4, so a dual-stack socket's view of a v4 peer and the wire agree.
pub fn unmap_v4(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::V4(SocketAddrV4::new(v4, v6.port())),
            None => addr,
        },
        SocketAddr::V4(_) => addr,
    }
}

/// `addr` as the kernel socket would report it: when the socket is IPv6
/// (dual-stack), an IPv4 sender appears as `::ffff:a.b.c.d`. Mixing the two
/// forms would look like the peer roaming each time a datagram arrived on the
/// other path.
pub fn as_socket_family(addr: SocketAddr, socket_is_v6: bool) -> SocketAddr {
    match (addr, socket_is_v6) {
        (SocketAddr::V4(v4), true) => {
            SocketAddr::V6(SocketAddrV6::new(v4.ip().to_ipv6_mapped(), v4.port(), 0, 0))
        }
        _ => addr,
    }
}

/// Why [`build_udp_frame`] could not build a frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BuildError {
    /// `buf` is smaller than the frame.
    BufferTooSmall,
    /// The datagram does not fit an IP length field.
    PayloadTooLarge,
    /// Source and destination are of different address families.
    FamilyMismatch,
}

/// Addressing for one outgoing frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameAddrs {
    /// Next hop's MAC (the gateway's, when the destination is off-link).
    pub dst_mac: [u8; 6],
    /// The sending interface's MAC.
    pub src_mac: [u8; 6],
    /// Source address and port (the route's preferred source, the listen port).
    pub src: SocketAddr,
    /// Destination address and port.
    pub dst: SocketAddr,
}

/// Write an Ethernet + IPv4/IPv6 + UDP frame carrying `payload` into the
/// front of `buf`, with the IPv4 header and UDP checksums computed in
/// software. Returns the frame length.
///
/// IPv4 frames are sent with DF set and `ip_id` as the identification field.
/// DF is safe because the caller only builds frames that fit the path MTU
/// (the route's, including one the kernel learned, else the interface's) and
/// sends anything larger on the kernel socket, which fragments it. TOS/traffic
/// class is 0, as on the daemon's kernel socket, which sets no `IP_TOS` or
/// `IPV6_TCLASS` (the inner packet's ECN is not copied on either path).
pub fn build_udp_frame(
    buf: &mut [u8],
    addrs: &FrameAddrs,
    payload: &[u8],
    ip_id: u16,
) -> Result<usize, BuildError> {
    let ipv6 = match (addrs.src.ip(), addrs.dst.ip()) {
        (IpAddr::V4(_), IpAddr::V4(_)) => false,
        (IpAddr::V6(_), IpAddr::V6(_)) => true,
        _ => return Err(BuildError::FamilyMismatch),
    };
    let ip_hlen = if ipv6 { IPV6_HLEN } else { IPV4_HLEN };
    let udp_len = UDP_HLEN + payload.len();
    let ip_len = ip_hlen + udp_len;
    // IPv4's total length and IPv6's payload length are both 16 bits.
    if (ipv6 && udp_len > usize::from(u16::MAX)) || (!ipv6 && ip_len > usize::from(u16::MAX)) {
        return Err(BuildError::PayloadTooLarge);
    }
    let total = ETH_HLEN + ip_len;
    if buf.len() < total {
        return Err(BuildError::BufferTooSmall);
    }
    let frame = &mut buf[..total];

    frame[0..6].copy_from_slice(&addrs.dst_mac);
    frame[6..12].copy_from_slice(&addrs.src_mac);
    frame[12..14].copy_from_slice(&if ipv6 { ETH_P_IPV6 } else { ETH_P_IP }.to_be_bytes());

    let (ip, l4) = frame[ETH_HLEN..].split_at_mut(ip_hlen);
    match (addrs.src.ip(), addrs.dst.ip()) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            ip[0] = 0x45;
            ip[1] = 0;
            // Checked above: ip_len <= u16::MAX.
            ip[2..4].copy_from_slice(&(ip_len as u16).to_be_bytes());
            ip[4..6].copy_from_slice(&ip_id.to_be_bytes());
            ip[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // DF
            ip[8] = DEFAULT_TTL;
            ip[9] = IPPROTO_UDP;
            ip[10..12].fill(0);
            ip[12..16].copy_from_slice(&s.octets());
            ip[16..20].copy_from_slice(&d.octets());
            let csum = ipv4_header_checksum(ip);
            ip[10..12].copy_from_slice(&csum.to_be_bytes());
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            ip[0..4].copy_from_slice(&0x6000_0000u32.to_be_bytes());
            // Checked above: udp_len <= u16::MAX.
            ip[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
            ip[6] = IPPROTO_UDP;
            ip[7] = DEFAULT_TTL;
            ip[8..24].copy_from_slice(&s.octets());
            ip[24..40].copy_from_slice(&d.octets());
        }
        _ => return Err(BuildError::FamilyMismatch),
    }

    l4[0..2].copy_from_slice(&addrs.src.port().to_be_bytes());
    l4[2..4].copy_from_slice(&addrs.dst.port().to_be_bytes());
    // udp_len fits u16: checked above for both families.
    l4[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    l4[6..8].fill(0);
    l4[UDP_HLEN..].copy_from_slice(payload);
    let csum = udp_checksum(addrs.src.ip(), addrs.dst.ip(), l4);
    l4[6..8].copy_from_slice(&csum.to_be_bytes());
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAC_A: [u8; 6] = [0x02, 0, 0, 0, 0, 0x0a];
    const MAC_B: [u8; 6] = [0x02, 0, 0, 0, 0, 0x0b];

    fn v4(a: [u8; 4], port: u16) -> SocketAddr {
        SocketAddr::from((a, port))
    }

    /// Recompute the IPv4 header checksum of an Ethernet frame after a test
    /// edited the header.
    fn fix_ipv4_csum(f: &mut [u8]) {
        let ihl = usize::from(f[14] & 0x0f) * 4;
        f[24..26].fill(0);
        let c = ipv4_header_checksum(&f[14..14 + ihl]);
        f[24..26].copy_from_slice(&c.to_be_bytes());
    }

    fn addrs(src: SocketAddr, dst: SocketAddr) -> FrameAddrs {
        FrameAddrs {
            dst_mac: MAC_B,
            src_mac: MAC_A,
            src,
            dst,
        }
    }

    #[test]
    fn ipv4_header_checksum_matches_the_rfc1071_example() {
        // The header from Wikipedia's "IPv4 header checksum" worked example:
        // the checksum is 0xb861.
        let mut hdr = [
            0x45, 0x00, 0x00, 0x73, 0x00, 0x00, 0x40, 0x00, 0x40, 0x11, 0x00, 0x00, 0xc0, 0xa8,
            0x00, 0x01, 0xc0, 0xa8, 0x00, 0xc7,
        ];
        assert_eq!(ipv4_header_checksum(&hdr), 0xb861);
        hdr[10..12].copy_from_slice(&0xb861u16.to_be_bytes());
        // A header holding its checksum sums to zero.
        assert_eq!(ipv4_header_checksum(&hdr), 0);
    }

    #[test]
    fn odd_length_sums_pad_the_last_byte() {
        assert_eq!(sum16(&[0x01], 0), 0x0100);
        assert_eq!(sum16(&[0x12, 0x34, 0x56], 0), 0x1234 + 0x5600);
    }

    #[test]
    fn udp_checksum_never_returns_zero() {
        // Find a payload whose checksum computes to 0 and check it goes out
        // as 0xffff: walk the last two bytes until the folded sum is 0.
        let src = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let dst = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let mut udp = [0u8; 10];
        udp[0..2].copy_from_slice(&1000u16.to_be_bytes());
        udp[2..4].copy_from_slice(&2000u16.to_be_bytes());
        udp[4..6].copy_from_slice(&10u16.to_be_bytes());
        let mut hit = false;
        for w in 0..=u16::MAX {
            udp[8..10].copy_from_slice(&w.to_be_bytes());
            let acc = sum16(&udp, {
                let a = sum16(&[10, 0, 0, 1], 0);
                let a = sum16(&[10, 0, 0, 2], a);
                a + 17 + 10
            });
            let mut folded = acc;
            while folded > 0xffff {
                folded = (folded & 0xffff) + (folded >> 16);
            }
            if folded == 0xffff {
                assert_eq!(udp_checksum(src, dst, &udp), 0xffff);
                hit = true;
                break;
            }
        }
        assert!(hit, "some 16-bit word makes the sum 0xffff");
    }

    #[test]
    fn built_ipv4_frame_parses_back_and_verifies() {
        let src = v4([10, 51, 1, 2], 4529);
        let dst = v4([198, 51, 100, 2], 4529);
        let payload = b"hello, tunnel";
        let mut buf = [0u8; 256];
        let n = build_udp_frame(&mut buf, &addrs(src, dst), payload, 0x1234).unwrap();
        assert_eq!(n, frame_overhead(false) + payload.len());
        let f = &buf[..n];
        assert_eq!(&f[0..6], &MAC_B);
        assert_eq!(&f[6..12], &MAC_A);
        assert_eq!(be16(f, 12), ETH_P_IP);
        // IP header checksum verifies, DF is set, TTL is 64.
        assert_eq!(ipv4_header_checksum(&f[14..34]), 0);
        assert_eq!(be16(f, 14 + 6), 0x4000);
        assert_eq!(f[14 + 8], 64);
        assert_eq!(be16(f, 14 + 4), 0x1234);
        // The UDP checksum verifies: recomputing over the segment holding it
        // folds to 0 (returned as 0xffff by udp_checksum's 0 rule).
        let udp = &f[34..];
        let mut zeroed = udp.to_vec();
        zeroed[6..8].fill(0);
        assert_eq!(udp_checksum(src.ip(), dst.ip(), &zeroed), be16(udp, 6));

        let parsed = parse_udp_frame(f).unwrap();
        assert_eq!(parsed.src, src);
        assert_eq!(parsed.dst, dst);
        assert_eq!(parsed.payload, payload);
    }

    #[test]
    fn built_ipv6_frame_parses_back_and_verifies() {
        let src: SocketAddr = "[2001:db8::1]:4529".parse().unwrap();
        let dst: SocketAddr = "[2001:db8::2]:51820".parse().unwrap();
        let payload = [0xabu8; 1200];
        let mut buf = [0u8; 2048];
        let n = build_udp_frame(&mut buf, &addrs(src, dst), &payload, 0).unwrap();
        assert_eq!(n, frame_overhead(true) + payload.len());
        let f = &buf[..n];
        assert_eq!(be16(f, 12), ETH_P_IPV6);
        assert_eq!(usize::from(be16(f, 14 + 4)), UDP_HLEN + payload.len());
        let udp = &f[54..];
        assert_ne!(be16(udp, 6), 0, "IPv6 UDP checksum is mandatory");
        let mut zeroed = udp.to_vec();
        zeroed[6..8].fill(0);
        assert_eq!(udp_checksum(src.ip(), dst.ip(), &zeroed), be16(udp, 6));

        let parsed = parse_udp_frame(f).unwrap();
        assert_eq!(parsed.src, src);
        assert_eq!(parsed.dst, dst);
        assert_eq!(parsed.payload, &payload[..]);
    }

    #[test]
    fn udp_checksum_matches_a_hand_computed_sum() {
        // 10.0.0.1:40000 -> 10.0.0.2:4529, payload "hi\n", summed word by
        // word: pseudo-header 0x0a00+0x0001+0x0a00+0x0002+0x0011+0x000b,
        // header 0x9c40+0x11b1+0x000b, payload 0x6869+0x0a00 (odd byte
        // padded). That the kernel accepts these checksums is checked by the
        // veth test in tests/xsk_ring_test.rs.
        let udp = [
            0x9c, 0x40, 0x11, 0xb1, 0x00, 0x0b, 0x00, 0x00, b'h', b'i', b'\n',
        ];
        let src = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let dst = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let sum: u32 = 0x0a00
            + 0x0001
            + 0x0a00
            + 0x0002
            + 0x0011
            + 0x000b
            + 0x9c40
            + 0x11b1
            + 0x000b
            + 0x6869
            + 0x0a00;
        let mut folded = sum;
        while folded > 0xffff {
            folded = (folded & 0xffff) + (folded >> 16);
        }
        assert_eq!(udp_checksum(src, dst, &udp), !(folded as u16));
    }

    #[test]
    fn padded_short_frames_slice_the_payload_by_the_udp_length() {
        let src = v4([10, 0, 0, 1], 1);
        let dst = v4([10, 0, 0, 2], 2);
        let mut buf = [0u8; 64];
        let n = build_udp_frame(&mut buf, &addrs(src, dst), b"k", 7).unwrap();
        assert!(n < 60);
        // The NIC pads to 60 bytes; padding must not reach the payload.
        let padded = &buf[..60];
        assert_eq!(parse_udp_frame(padded).unwrap().payload, b"k");
    }

    #[test]
    fn parse_rejects_what_it_cannot_deliver() {
        let src = v4([10, 0, 0, 1], 1);
        let dst = v4([10, 0, 0, 2], 2);
        let mut buf = [0u8; 128];
        let n = build_udp_frame(&mut buf, &addrs(src, dst), b"payload", 1).unwrap();
        let good = buf[..n].to_vec();

        assert_eq!(parse_udp_frame(&good[..10]), Err(ParseError::Truncated));
        assert_eq!(parse_udp_frame(&good[..20]), Err(ParseError::Truncated));

        let mut arp = good.clone();
        arp[12..14].copy_from_slice(&0x0806u16.to_be_bytes());
        assert_eq!(parse_udp_frame(&arp), Err(ParseError::NotIp));

        let mut tcp = good.clone();
        tcp[14 + 9] = 6;
        fix_ipv4_csum(&mut tcp);
        assert_eq!(parse_udp_frame(&tcp), Err(ParseError::NotUdp));

        let mut frag = good.clone();
        frag[14 + 6..14 + 8].copy_from_slice(&0x2000u16.to_be_bytes()); // MF
        fix_ipv4_csum(&mut frag);
        assert_eq!(parse_udp_frame(&frag), Err(ParseError::Fragment));
        let mut later = good.clone();
        later[14 + 6..14 + 8].copy_from_slice(&0x0010u16.to_be_bytes()); // offset
        fix_ipv4_csum(&mut later);
        assert_eq!(parse_udp_frame(&later), Err(ParseError::Fragment));

        let mut long_ip = good.clone();
        long_ip[14 + 2..14 + 4].copy_from_slice(&999u16.to_be_bytes());
        assert_eq!(parse_udp_frame(&long_ip), Err(ParseError::BadLength));

        let mut bad_ihl = good.clone();
        bad_ihl[14] = 0x44;
        assert_eq!(parse_udp_frame(&bad_ihl), Err(ParseError::BadLength));

        let mut long_udp = good.clone();
        long_udp[34 + 4..34 + 6].copy_from_slice(&200u16.to_be_bytes());
        assert_eq!(parse_udp_frame(&long_udp), Err(ParseError::BadLength));

        let mut short_udp = good.clone();
        short_udp[34 + 4..34 + 6].copy_from_slice(&4u16.to_be_bytes());
        assert_eq!(parse_udp_frame(&short_udp), Err(ParseError::BadLength));

        // A flipped header bit (here in the TTL) breaks the header checksum.
        let mut bad_csum = good;
        bad_csum[14 + 8] ^= 1;
        assert_eq!(parse_udp_frame(&bad_csum), Err(ParseError::BadChecksum));
    }

    #[test]
    fn parse_honours_ipv4_options() {
        // IHL 6: one 4-byte option word between the header and UDP.
        let src = v4([10, 0, 0, 1], 1111);
        let dst = v4([10, 0, 0, 2], 2222);
        let mut buf = [0u8; 128];
        let n = build_udp_frame(&mut buf, &addrs(src, dst), b"opt", 1).unwrap();
        let mut f = buf[..34].to_vec();
        f.extend_from_slice(&[1, 1, 1, 0]); // NOP NOP NOP EOL
        f.extend_from_slice(&buf[34..n]);
        f[14] = 0x46;
        let total = be16(&f, 16) + 4;
        f[16..18].copy_from_slice(&total.to_be_bytes());
        fix_ipv4_csum(&mut f);
        let p = parse_udp_frame(&f).unwrap();
        assert_eq!(p.payload, b"opt");
        assert_eq!(p.src, src);
    }

    #[test]
    fn ipv6_extension_headers_are_not_udp() {
        let src: SocketAddr = "[2001:db8::1]:1".parse().unwrap();
        let dst: SocketAddr = "[2001:db8::2]:2".parse().unwrap();
        let mut buf = [0u8; 128];
        let n = build_udp_frame(&mut buf, &addrs(src, dst), b"x", 0).unwrap();
        buf[14 + 6] = 44; // Fragment header
        assert_eq!(parse_udp_frame(&buf[..n]), Err(ParseError::NotUdp));
    }

    #[test]
    fn build_refuses_bad_requests() {
        let v4a = v4([10, 0, 0, 1], 1);
        let v6a: SocketAddr = "[2001:db8::2]:2".parse().unwrap();
        let mut buf = [0u8; 64];
        assert_eq!(
            build_udp_frame(&mut buf, &addrs(v4a, v6a), b"x", 0),
            Err(BuildError::FamilyMismatch)
        );
        assert_eq!(
            build_udp_frame(&mut buf, &addrs(v4a, v4a), &[0u8; 64], 0),
            Err(BuildError::BufferTooSmall)
        );
        let mut big = vec![0u8; 70_000];
        let payload = vec![0u8; 65_600];
        assert_eq!(
            build_udp_frame(&mut big, &addrs(v4a, v4a), &payload, 0),
            Err(BuildError::PayloadTooLarge)
        );
    }

    /// RFC 1071 word by word, as `sum16` was before it summed 8 bytes at a
    /// time.
    fn sum16_reference(data: &[u8], mut acc: u32) -> u32 {
        let (words, rest) = data.as_chunks::<2>();
        for w in words {
            acc = acc.wrapping_add(u32::from(u16::from_be_bytes(*w)));
        }
        if let [last] = rest {
            acc = acc.wrapping_add(u32::from(*last) << 8);
        }
        acc
    }

    #[test]
    fn wide_checksum_matches_the_word_by_word_sum() {
        let mut x: u32 = 0x1234_5678;
        let data: Vec<u8> = (0..1600)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                x as u8
            })
            .collect();
        for len in (0..80).chain([1199, 1200, 1201, 1471, 1472, 1600]) {
            for start in [0, 1, 3] {
                let d = &data[start..(start + len).min(data.len())];
                assert_eq!(fold(sum16(d, 7)), fold(sum16_reference(d, 7)), "len {len}");
            }
        }
        let ones = [0xffu8; 64];
        assert_eq!(fold(sum16(&ones, 0)), fold(sum16_reference(&ones, 0)));
    }

    /// RFC 1071 the obvious way, independent of `sum16`/`fold`: sum
    /// big-endian 16-bit words (odd byte zero-padded) into a u64 that cannot
    /// overflow, fold with a loop until it fits 16 bits, complement.
    fn rfc1071_reference(data: &[u8], init: u64) -> u16 {
        let mut sum = init;
        for w in data.chunks(2) {
            let hi = u64::from(w[0]) << 8;
            let lo = w.get(1).copied().map_or(0, u64::from);
            sum += hi | lo;
        }
        while sum > 0xffff {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    /// The UDP checksum from scratch: build the pseudo-header as bytes
    /// (RFC 768 / RFC 8200 8.1) and checksum it with the segment.
    fn udp_checksum_reference(src: IpAddr, dst: IpAddr, udp: &[u8]) -> u16 {
        let mut bytes = Vec::new();
        match (src, dst) {
            (IpAddr::V4(s), IpAddr::V4(d)) => {
                bytes.extend_from_slice(&s.octets());
                bytes.extend_from_slice(&d.octets());
                bytes.extend_from_slice(&[0, IPPROTO_UDP]);
                bytes.extend_from_slice(&u16::try_from(udp.len()).unwrap().to_be_bytes());
            }
            (IpAddr::V6(s), IpAddr::V6(d)) => {
                bytes.extend_from_slice(&s.octets());
                bytes.extend_from_slice(&d.octets());
                bytes.extend_from_slice(&u32::try_from(udp.len()).unwrap().to_be_bytes());
                bytes.extend_from_slice(&[0, 0, 0, IPPROTO_UDP]);
            }
            _ => unreachable!(),
        }
        bytes.extend_from_slice(udp);
        match rfc1071_reference(&bytes, 0) {
            0 => 0xffff,
            c => c,
        }
    }

    fn xorshift_bytes(len: usize, mut x: u32) -> Vec<u8> {
        (0..len)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                x as u8
            })
            .collect()
    }

    #[test]
    fn fold_matches_the_reference_on_every_carry_pattern() {
        let mut cases = vec![
            0u32,
            1,
            0xfffe,
            0xffff,
            0x1_0000,
            0x1_0001,
            0x1_fffe,
            0x1_ffff,
            0x2_0000,
            0xfffe_ffff,
            0xffff_0000,
            0xffff_fffe,
            0xffff_ffff,
            0x8000_7fff,
            0x0001_fffe,
        ];
        let mut x: u32 = 0x9e37_79b9;
        for _ in 0..if cfg!(miri) { 64 } else { 100_000 } {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            cases.push(x);
        }
        for v in cases {
            let mut r = u64::from(v);
            while r > 0xffff {
                r = (r & 0xffff) + (r >> 16);
            }
            assert_eq!(fold16(v), r as u16, "fold16({v:#x})");
            assert_eq!(fold(v), !(r as u16), "fold({v:#x})");
        }
        // Spot values worked by hand.
        assert_eq!(fold16(0xffff_ffff), 0xffff);
        assert_eq!(fold16(0x1_fffe), 0xffff);
        assert_eq!(fold16(0x1_0000), 1);
        assert_eq!(fold(0), 0xffff);
    }

    #[test]
    fn checksum_matches_the_reference_on_worst_case_inputs() {
        let max = usize::from(u16::MAX);
        let lens: Vec<usize> = if cfg!(miri) {
            (0..24).chain([1473]).collect()
        } else {
            (0..200)
                .chain([1471, 1472, 1473, 8999, 9000, max - 8, max - 1, max])
                .collect()
        };
        let longest = lens.iter().copied().max().unwrap_or(0);
        let ones = vec![0xffu8; longest];
        let noise = xorshift_bytes(longest + 3, 0x1234_5678);
        for &len in &lens {
            let inits: &[u32] = if cfg!(miri) {
                &[0, 0x00ff_ffff]
            } else {
                &[0, 1, 0xffff, 0x1_0000, 0x00ff_ffff]
            };
            for &init in inits {
                let d = &ones[..len];
                assert_eq!(
                    fold(sum16(d, init)),
                    rfc1071_reference(d, u64::from(init)),
                    "0xff x {len}, init {init:#x}"
                );
                for start in [0, 1, 3] {
                    let d = &noise[start..start + len];
                    assert_eq!(
                        fold(sum16(d, init)),
                        rfc1071_reference(d, u64::from(init)),
                        "noise len {len} at {start}, init {init:#x}"
                    );
                }
            }
        }
    }

    #[test]
    fn wide_sum_carries_through_both_32_bit_folds() {
        // Native-endian lanes summing to 2 * 0xffff_ffff + 1 = 0x1_ffff_ffff:
        // the first 64->32 fold gives exactly 2^32, so the second fold's
        // carry is what brings it back under 2^32.
        let mut d = Vec::new();
        for lane in [0xffff_ffffu32, 0xffff_ffff, 1, 0] {
            d.extend_from_slice(&lane.to_ne_bytes());
        }
        assert_eq!(fold(sum16(&d, 0)), rfc1071_reference(&d, 0));
        // And a lane sum whose low 32 bits and carry are both large.
        let mut d = Vec::new();
        for lane in [0xffff_ffffu32, 0xffff_fffe, 0xffff_ffff, 0x0001_0002] {
            d.extend_from_slice(&lane.to_ne_bytes());
        }
        assert_eq!(fold(sum16(&d, 0)), rfc1071_reference(&d, 0));
        // A single block whose lanes overflow 16 bits individually.
        let d = 0x0001_ffff_0001_ffffu64.to_ne_bytes();
        assert_eq!(fold(sum16(&d, 0)), rfc1071_reference(&d, 0));
    }

    #[test]
    fn udp_checksum_matches_the_reference_for_both_families() {
        let v4s = IpAddr::V4(Ipv4Addr::new(255, 255, 255, 255));
        let v4d = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let v6s: IpAddr = "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff".parse().unwrap();
        let v6d: IpAddr = "2001:db8::2".parse().unwrap();
        let lens: &[usize] = if cfg!(miri) {
            &[8, 9, 10, 1208]
        } else {
            &[8, 9, 10, 11, 1208, 1480, 65_507, 65_535]
        };
        for &len in lens {
            for fill in [0x00u8, 0xff, 0x5a] {
                let mut udp = vec![fill; len];
                udp[6..8].fill(0);
                for (s, d) in [(v4s, v4d), (v4d, v4s), (v6s, v6d), (v6d, v6s)] {
                    assert_eq!(
                        udp_checksum(s, d, &udp),
                        udp_checksum_reference(s, d, &udp),
                        "{s} -> {d}, {len} bytes of {fill:#x}"
                    );
                }
            }
        }
        // IPv6 frames carry a checksum the reference agrees with.
        let src: SocketAddr = "[2001:db8::1]:4529".parse().unwrap();
        let dst: SocketAddr = "[2001:db8::2]:51820".parse().unwrap();
        let mut buf = [0u8; 256];
        let n = build_udp_frame(&mut buf, &addrs(src, dst), b"v6 payload", 0).unwrap();
        let mut udp = buf[54..n].to_vec();
        let wire = be16(&udp, 6);
        udp[6..8].fill(0);
        assert_eq!(wire, udp_checksum_reference(src.ip(), dst.ip(), &udp));
    }

    /// An Ethernet + IPv4 header (IHL 5, valid checksum) with `total` in the
    /// total-length field and `proto`, followed by `l4`.
    fn raw_ipv4(total: u16, proto: u8, l4: &[u8]) -> Vec<u8> {
        let mut f = vec![0u8; ETH_HLEN + IPV4_HLEN];
        f[12..14].copy_from_slice(&ETH_P_IP.to_be_bytes());
        f[14] = 0x45;
        f[16..18].copy_from_slice(&total.to_be_bytes());
        f[14 + 8] = DEFAULT_TTL;
        f[14 + 9] = proto;
        f[26..30].copy_from_slice(&[10, 0, 0, 1]);
        f[30..34].copy_from_slice(&[10, 0, 0, 2]);
        fix_ipv4_csum(&mut f);
        f.extend_from_slice(l4);
        f
    }

    /// An Ethernet + IPv6 header with `plen` and `next`, followed by `l4`.
    fn raw_ipv6(plen: u16, next: u8, l4: &[u8]) -> Vec<u8> {
        let mut f = vec![0u8; ETH_HLEN + IPV6_HLEN];
        f[12..14].copy_from_slice(&ETH_P_IPV6.to_be_bytes());
        f[14] = 0x60;
        f[18..20].copy_from_slice(&plen.to_be_bytes());
        f[20] = next;
        f[21] = DEFAULT_TTL;
        f[22 + 15] = 1;
        f[38 + 15] = 2;
        f.extend_from_slice(l4);
        f
    }

    /// Fill in the UDP checksum of `udp` (cut to its length) as sent from
    /// `::1` to `::2`, [`raw_ipv6`]'s addresses.
    fn sum6(udp: &mut [u8]) {
        udp[6..8].fill(0);
        let c = udp_checksum("::1".parse().unwrap(), "::2".parse().unwrap(), udp);
        udp[6..8].copy_from_slice(&c.to_be_bytes());
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn udp_checksums_are_verified_for_both_families() {
        let (s4, d4, s6, d6) = (
            ip("192.0.2.1"),
            ip("192.0.2.2"),
            ip("2001:db8::1"),
            ip("2001:db8::2"),
        );
        for (s, d) in [(s4, d4), (s6, d6)] {
            let mut u = vec![0u8; UDP_HLEN + 5];
            u[0..2].copy_from_slice(&4000u16.to_be_bytes());
            u[2..4].copy_from_slice(&4500u16.to_be_bytes());
            u[4..6].copy_from_slice(&13u16.to_be_bytes());
            u[8..].copy_from_slice(b"hello");
            let c = udp_checksum(s, d, &u);
            u[6..8].copy_from_slice(&c.to_be_bytes());
            assert!(udp_checksum_ok(s, d, &u), "{s}: correct");
            // One payload bit flipped.
            let mut bad = u.clone();
            bad[9] ^= 1;
            assert!(!udp_checksum_ok(s, d, &bad), "{s}: payload bit");
            // A pseudo-header field changed: another source.
            let other = if s.is_ipv4() {
                ip("192.0.2.9")
            } else {
                ip("2001:db8::9")
            };
            assert!(!udp_checksum_ok(other, d, &u), "{s}: other source");
            // The checksum field itself off by one.
            let mut off = u.clone();
            off[7] ^= 1;
            assert!(!udp_checksum_ok(s, d, &off), "{s}: field");
            // A CHECKSUM_PARTIAL buffer: the field holds the folded
            // pseudo-header sum.
            let mut partial = u.clone();
            let p = fold16(pseudo_sum(s, d, partial.len() as u32));
            partial[6..8].copy_from_slice(&p.to_be_bytes());
            assert!(udp_checksum_ok(s, d, &partial), "{s}: partial");
            // Its complement is not that.
            partial[6..8].copy_from_slice(&(!p).to_be_bytes());
            assert!(!udp_checksum_ok(s, d, &partial) || !p == c, "{s}: !partial");
            // A zero field: "no checksum" over IPv4, invalid over IPv6.
            let mut zero = u.clone();
            zero[6..8].fill(0);
            assert_eq!(udp_checksum_ok(s, d, &zero), s.is_ipv4(), "{s}: zero");
            // Shorter than a header.
            assert!(!udp_checksum_ok(s, d, &u[..7]));
        }
        // A frame with a bad UDP checksum is refused by the parser.
        let mut udp = [0u8; UDP_HLEN];
        udp[4..6].copy_from_slice(&8u16.to_be_bytes());
        udp[6..8].copy_from_slice(&0x1234u16.to_be_bytes());
        assert_eq!(
            parse_udp_frame(&raw_ipv4(28, IPPROTO_UDP, &udp)),
            Err(ParseError::BadUdpChecksum)
        );
        assert_eq!(
            parse_udp_frame(&raw_ipv6(8, IPPROTO_UDP, &udp)),
            Err(ParseError::BadUdpChecksum)
        );
        // Zero: fine over IPv4, refused over IPv6.
        udp[6..8].fill(0);
        assert!(parse_udp_frame(&raw_ipv4(28, IPPROTO_UDP, &udp)).is_ok());
        assert_eq!(
            parse_udp_frame(&raw_ipv6(8, IPPROTO_UDP, &udp)),
            Err(ParseError::BadUdpChecksum)
        );
    }

    #[test]
    fn martian_sources_are_recognised_for_both_families() {
        let (d4, d6) = (ip("192.0.2.2"), ip("2001:db8::2"));
        for m in [
            "0.0.0.0",
            "0.1.2.3",
            "127.0.0.1",
            "127.255.0.9",
            "224.0.0.1",
            "239.255.255.255",
            "240.0.0.1",
            "255.255.255.255",
            "169.254.1.1",
        ] {
            assert!(martian_source(ip(m), d4), "{m}");
        }
        for ok in [
            "1.0.0.0",
            "126.255.255.255",
            "128.0.0.1",
            "223.255.255.255",
            "169.253.0.1",
            "169.255.0.1",
            "10.0.0.1",
        ] {
            assert!(!martian_source(ip(ok), d4), "{ok}");
        }
        for m in [
            "::",
            "::1",
            "::10.0.0.1",
            "::ffff:10.0.0.1",
            "ff02::1",
            "ff0e::5",
            "fe80::1",
            "febf::1",
        ] {
            assert!(martian_source(ip(m), d6), "{m}");
        }
        for ok in [
            "2001:db8::1",
            "fec0::1",
            "fe7f::1",
            "1::",
            "::1:0:0:1",
            "0:0:0:0:0:fffe:a00:1",
            "0:0:0:0:1:ffff:a00:1",
            "fc00::1",
        ] {
            assert!(!martian_source(ip(ok), d6), "{ok}");
        }
        // Link-local sources are fine when sent to a link-local address.
        assert!(!martian_source(ip("169.254.1.1"), ip("169.254.9.9")));
        assert!(!martian_source(ip("fe80::1"), ip("fe80::2")));
        assert!(!martian_source(ip("fe80::1"), ip("febf::2")));
        assert!(martian_source(ip("fe80::1"), ip("fec0::2")));
        assert!(martian_source(ip("169.254.1.1"), ip("169.255.9.9")));
        // But loopback is martian even to a link-local destination.
        assert!(martian_source(ip("127.0.0.1"), ip("169.254.9.9")));
    }

    #[test]
    fn parse_boundaries_are_exact() {
        // Exactly an Ethernet header: classified by ethertype, not truncated.
        let mut eth = [0u8; ETH_HLEN];
        eth[12..14].copy_from_slice(&0x0806u16.to_be_bytes());
        assert_eq!(parse_udp_frame(&eth), Err(ParseError::NotIp));
        assert_eq!(
            parse_udp_frame(&eth[..ETH_HLEN - 1]),
            Err(ParseError::Truncated)
        );

        // Exactly a 20-byte IPv4 header (total 20, TCP): a whole header.
        assert_eq!(
            parse_udp_frame(&raw_ipv4(20, 6, &[])),
            Err(ParseError::NotUdp)
        );
        let short = raw_ipv4(20, 6, &[]);
        assert_eq!(
            parse_udp_frame(&short[..short.len() - 1]),
            Err(ParseError::Truncated)
        );
        // Total length equal to the IHL is allowed (UDP then finds nothing).
        assert_eq!(
            parse_udp_frame(&raw_ipv4(20, IPPROTO_UDP, &[])),
            Err(ParseError::Truncated)
        );
        // Total length one short of the IHL is not.
        assert_eq!(
            parse_udp_frame(&raw_ipv4(19, IPPROTO_UDP, &[0; 8])),
            Err(ParseError::BadLength)
        );

        // Exactly a 40-byte IPv6 header (payload length 0, TCP).
        let v6 = raw_ipv6(0, 6, &[]);
        assert_eq!(parse_udp_frame(&v6), Err(ParseError::NotUdp));
        assert_eq!(
            parse_udp_frame(&v6[..v6.len() - 1]),
            Err(ParseError::Truncated)
        );

        // A UDP header and nothing else: an empty datagram, over both
        // families (UDP length == 8 == what is left of the IP payload).
        let mut udp = [0u8; UDP_HLEN];
        udp[0..2].copy_from_slice(&1111u16.to_be_bytes());
        udp[2..4].copy_from_slice(&2222u16.to_be_bytes());
        udp[4..6].copy_from_slice(&8u16.to_be_bytes());
        let f4 = raw_ipv4(28, IPPROTO_UDP, &udp);
        let p = parse_udp_frame(&f4).unwrap();
        assert_eq!(p.payload, b"");
        assert_eq!(p.src, v4([10, 0, 0, 1], 1111));
        assert_eq!(p.dst, v4([10, 0, 0, 2], 2222));
        let mut udp6 = udp;
        sum6(&mut udp6);
        let f6 = raw_ipv6(8, IPPROTO_UDP, &udp6);
        let p = parse_udp_frame(&f6).unwrap();
        assert_eq!(p.payload, b"");
        assert_eq!(p.src.port(), 1111);
        // Seven bytes of UDP header: truncated.
        assert_eq!(
            parse_udp_frame(&raw_ipv4(27, IPPROTO_UDP, &udp[..7])),
            Err(ParseError::Truncated)
        );
        // UDP length 7: bad.
        let mut udp7 = udp;
        udp7[4..6].copy_from_slice(&7u16.to_be_bytes());
        assert_eq!(
            parse_udp_frame(&raw_ipv4(28, IPPROTO_UDP, &udp7)),
            Err(ParseError::BadLength)
        );
    }

    #[test]
    fn ipv6_payload_length_bounds_the_datagram() {
        let mut udp = vec![0u8; UDP_HLEN + 3];
        udp[0..2].copy_from_slice(&7u16.to_be_bytes());
        udp[2..4].copy_from_slice(&9u16.to_be_bytes());
        udp[4..6].copy_from_slice(&11u16.to_be_bytes());
        udp[8..].copy_from_slice(b"abc");
        sum6(&mut udp);
        // Exact fit.
        let f = raw_ipv6(11, IPPROTO_UDP, &udp);
        assert_eq!(parse_udp_frame(&f).unwrap().payload, b"abc");
        // Trailing Ethernet padding past the IPv6 payload is ignored.
        let mut padded = f.clone();
        padded.extend_from_slice(&[0xee; 16]);
        let p = parse_udp_frame(&padded).unwrap();
        assert_eq!(p.payload, b"abc");
        assert_eq!(p.src.port(), 7);
        assert_eq!(p.dst.port(), 9);
        // A payload length one past the frame.
        assert_eq!(
            parse_udp_frame(&raw_ipv6(12, IPPROTO_UDP, &udp)),
            Err(ParseError::BadLength)
        );
    }

    #[test]
    fn build_limits_are_exact() {
        let a4 = v4([10, 0, 0, 1], 1);
        let b4 = v4([10, 0, 0, 2], 2);
        let a6: SocketAddr = "[2001:db8::1]:1".parse().unwrap();
        let b6: SocketAddr = "[2001:db8::2]:2".parse().unwrap();
        let max = usize::from(u16::MAX);
        let payload = vec![0x5au8; max];
        let mut buf = vec![0u8; ETH_HLEN + IPV6_HLEN + max + 1];

        // IPv4: total length may be exactly 65535, not one more.
        let p4 = max - IPV4_HLEN - UDP_HLEN;
        let n = build_udp_frame(&mut buf, &addrs(a4, b4), &payload[..p4], 1).unwrap();
        assert_eq!(n, ETH_HLEN + max);
        let parsed = parse_udp_frame(&buf[..n]).unwrap();
        assert_eq!(parsed.payload.len(), p4);
        assert_eq!(
            build_udp_frame(&mut buf, &addrs(a4, b4), &payload[..p4 + 1], 1),
            Err(BuildError::PayloadTooLarge)
        );

        // IPv6: the payload length (UDP length) may be exactly 65535.
        let p6 = max - UDP_HLEN;
        let n = build_udp_frame(&mut buf, &addrs(a6, b6), &payload[..p6], 0).unwrap();
        assert_eq!(n, ETH_HLEN + IPV6_HLEN + max);
        let parsed = parse_udp_frame(&buf[..n]).unwrap();
        assert_eq!(parsed.payload.len(), p6);
        assert_eq!(
            build_udp_frame(&mut buf, &addrs(a6, b6), &payload[..p6 + 1], 0),
            Err(BuildError::PayloadTooLarge)
        );

        // A buffer of exactly the frame's size is enough; one byte less is not.
        let need = frame_overhead(false) + 5;
        let mut exact = vec![0u8; need];
        assert_eq!(
            build_udp_frame(&mut exact, &addrs(a4, b4), b"exact", 0),
            Ok(need)
        );
        assert_eq!(
            build_udp_frame(&mut exact[..need - 1], &addrs(a4, b4), b"exact", 0),
            Err(BuildError::BufferTooSmall)
        );
    }

    #[test]
    fn address_family_helpers_round_trip() {
        let mapped: SocketAddr = "[::ffff:198.51.100.2]:4529".parse().unwrap();
        let plain = v4([198, 51, 100, 2], 4529);
        assert_eq!(unmap_v4(mapped), plain);
        assert_eq!(unmap_v4(plain), plain);
        let real6: SocketAddr = "[2001:db8::2]:2".parse().unwrap();
        assert_eq!(unmap_v4(real6), real6);
        assert_eq!(as_socket_family(plain, true), mapped);
        assert_eq!(as_socket_family(plain, false), plain);
        assert_eq!(as_socket_family(real6, true), real6);
    }
}

#[cfg(kani)]
#[allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]
pub mod kani_proofs {
    use super::{parse_udp_frame, ParseError};

    #[kani::proof]
    #[kani::unwind(35)]
    pub fn verify_parse_udp_frame_bounds() {
        let buf: [u8; 64] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= buf.len());

        let res = parse_udp_frame(&buf[..len]);
        kani::cover!(matches!(res, Err(ParseError::Truncated)), "truncated frame");
        kani::cover!(matches!(res, Err(ParseError::NotIp)), "non-IP ethertype");
        kani::cover!(
            matches!(res, Err(ParseError::BadLength)),
            "bad length field"
        );
        kani::cover!(res.is_ok(), "valid parsed UDP frame");
        if let Ok(frame) = res {
            assert!(frame.payload.len() <= len);
        }
    }
}
