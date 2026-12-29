//! UDP delivery probe for a pair of local test namespaces sharing a clock.
//! Use the known send count to include leading and trailing losses. Reject
//! duplicate and altered datagrams when counting delivered application bytes.
#![forbid(unsafe_code)]

use socket2::SockRef;
use std::io::{self, ErrorKind};
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const LEN: usize = 1200;
const LIMIT: usize = 10_000_000;
const BUFFER: usize = 16 << 20;

fn patterns() -> Vec<[u8; LEN]> {
    // Avoid large runs of identical bytes on links which compress data.
    let mut word = 17u32;
    let mut blocks = vec![[0; LEN]; 256];
    for block in &mut blocks {
        for chunk in block[8..].as_chunks_mut::<4>().0 {
            word = word.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            chunk.copy_from_slice(&word.to_le_bytes());
        }
    }
    blocks
}

fn epoch_ns() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos()
}

fn send(socket: UdpSocket, count: usize, mbps: u64) -> io::Result<()> {
    SockRef::from(&socket).set_send_buffer_size(BUFFER)?;
    let mut blocks = patterns();
    let ns = u64::try_from(LEN).unwrap() * 8000;
    let start = epoch_ns();
    let clock = Instant::now();
    let mut offset = 0;
    for seq in 0..count {
        let id = u64::try_from(seq).unwrap();
        let deadline = Duration::from_nanos(id * ns / mbps + offset);
        while clock.elapsed() < deadline {
            std::hint::spin_loop();
        }
        // Do not turn a scheduler stall into an unlimited catch-up burst.
        let late = clock.elapsed().saturating_sub(deadline);
        let excess = late.saturating_sub(Duration::from_micros(100));
        offset += u64::try_from(excess.as_nanos()).unwrap();
        let packet = &mut blocks[seq % 256];
        packet[..8].copy_from_slice(&id.to_be_bytes());
        if socket.send(packet)? != LEN {
            return Err(io::Error::other("short UDP send"));
        }
    }
    println!("{count} {start} {} {offset}", epoch_ns());
    Ok(())
}

struct Delivered {
    seen: Vec<bool>,
    good: usize,
    duplicate: usize,
    malformed: usize,
}

impl Delivered {
    fn new(count: usize) -> Self {
        Self {
            seen: vec![false; count],
            good: 0,
            duplicate: 0,
            malformed: 0,
        }
    }

    fn add(&mut self, data: &[u8], templates: &[[u8; LEN]]) {
        if data.len() != LEN {
            self.malformed += 1;
            return;
        }
        let id = u64::from_be_bytes(data[..8].try_into().unwrap());
        let seq = usize::try_from(id).unwrap_or(usize::MAX);
        if seq >= self.seen.len() || data[8..] != templates[seq % 256][8..] {
            self.malformed += 1;
        } else if self.seen[seq] {
            self.duplicate += 1;
        } else {
            self.seen[seq] = true;
            self.good += 1;
        }
    }

    fn edge_losses(&self) -> (usize, usize) {
        let width = self.seen.len() / 100;
        let missing = |s: &[bool]| s.iter().filter(|b| !**b).count();
        (
            missing(&self.seen[..width]),
            missing(&self.seen[self.seen.len() - width..]),
        )
    }

    /// Report the same sequence ranges regardless of the duration. Each
    /// sender numbers its own stream, so these are per-flow counts.
    fn startup_losses(&self) -> [usize; 3] {
        let mut from = 0;
        [50, 256, 1024].map(|end| {
            let to = end.min(self.seen.len());
            let missing = self.seen[from..to].iter().filter(|&&seen| !seen).count();
            from = to;
            missing
        })
    }
}

fn receive(socket: UdpSocket, count: usize) -> io::Result<()> {
    let sock = SockRef::from(&socket);
    sock.set_recv_buffer_size(BUFFER)?;
    let blocks = patterns();
    let mut delivered = Delivered::new(count);
    let mut buf = [0; LEN + 1];
    socket.set_read_timeout(Some(Duration::from_secs(2)))?;
    let mut last = 0;
    eprintln!("listening {}", sock.recv_buffer_size()?);
    loop {
        match socket.recv(&mut buf) {
            Ok(len) => {
                let before = delivered.good;
                delivered.add(&buf[..len], &blocks);
                if delivered.good > before {
                    last = epoch_ns();
                }
            }
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => break,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    let (first, final_part) = delivered.edge_losses();
    let [opening, next, rest] = delivered.startup_losses();
    println!(
        "{} {} {} {last} {} {first} {final_part} {opening} {next} {rest}",
        delivered.good,
        delivered.duplicate,
        delivered.malformed,
        sock.recv_buffer_size()?
    );
    Ok(())
}

fn main() -> io::Result<()> {
    let args: Vec<_> = std::env::args().collect();
    if args.len() != 6 {
        return Err(io::Error::other(
            "send|recv bind:port peer:port count rate_mbps",
        ));
    }
    let count: usize = args[4].parse().expect("count");
    let mbps: u64 = args[5].parse().expect("rate in Mbit/s");
    assert!((1..=LIMIT).contains(&count) && (1..=100_000).contains(&mbps));
    let local: SocketAddr = args[2].parse().expect("bind address");
    let remote: SocketAddr = args[3].parse().expect("peer address");
    let s = UdpSocket::bind(local)?;
    // An application proxy delivers the datagram locally from a different
    // port. A wildcard receive peer is only used in that isolated setup.
    if args[1] != "recv" || !remote.ip().is_unspecified() {
        s.connect(remote)?;
    }
    match args[1].as_str() {
        "send" => send(s, count, mbps),
        "recv" => receive(s, count),
        _ => Err(io::Error::other("expected send or recv")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn count_missing_ends_per_flow() {
        let mut d = Delivered::new(250);
        assert_eq!(d.edge_losses(), (2, 2));
        d.seen[249] = true;
        d.seen[2] = true;
        assert_eq!(d.edge_losses(), (2, 1));
        assert_eq!(Delivered::new(10).edge_losses(), (0, 0));
    }

    #[test]
    fn startup_ranges_are_disjoint_and_clipped_to_short_flows() {
        let mut d = Delivered::new(1025);
        for i in [0, 49, 50, 255, 256, 1023, 1024] {
            d.seen[i] = true;
        }
        assert_eq!(d.startup_losses(), [48, 204, 766]);
        assert_eq!(Delivered::new(8).startup_losses(), [8, 0, 0]);
        assert_eq!(Delivered::new(51).startup_losses(), [50, 1, 0]);
    }

    #[test]
    fn only_distinct_intact_packets_count_in_any_order() {
        let p = patterns();
        let mut d = Delivered::new(4);
        for i in [2u64, 1, 1, 4, u64::MAX] {
            let mut block = p[usize::from(i.to_le_bytes()[0])];
            block[..8].copy_from_slice(&i.to_be_bytes());
            d.add(&block, &p);
        }
        let mut broken = p[0];
        broken[8] ^= 1;
        d.add(&broken, &p);
        d.add(&p[0][..LEN - 1], &p);
        assert_eq!((d.good, d.duplicate, d.malformed), (2, 1, 4));
        assert_eq!(d.seen, [false, true, true, false]);
    }
}
