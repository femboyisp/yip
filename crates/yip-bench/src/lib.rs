//! Shared fixtures for the yip hot-path micro-benchmarks.
#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use yip_crypto::{generate_keypair, Handshake, Session};

/// Build an established initiator/responder session pair for sealing/opening benches.
#[expect(
    clippy::expect_used,
    reason = "benchmark fixture helper; handshake failure aborts benchmark setup"
)]
pub fn established_pair() -> (Session, Session) {
    let rk = generate_keypair();
    let ik = generate_keypair();
    let mut res = Handshake::responder(&rk.private).expect("resp");
    let resp_ek = res.local_pq_ek().expect("ek");
    let mut ini =
        Handshake::initiator_with_remote_pq_ek(&ik.private, &rk.public, resp_ek.as_bytes())
            .expect("init");
    let m1 = ini.write_message(&[]).expect("m1");
    let _ = res.read_message(&m1).expect("read m1");
    let m2 = res.write_message(&[]).expect("m2");
    let _ = ini.read_message(&m2).expect("read m2");
    (
        ini.into_session().expect("a"),
        res.into_session().expect("b"),
    )
}

/// Build an established initiator/responder raw key pair for sharded session benchmarks.
#[expect(
    clippy::expect_used,
    reason = "benchmark fixture helper; handshake failure aborts benchmark setup"
)]
pub fn established_raw_keys() -> ([u8; 32], [u8; 32]) {
    let rk = generate_keypair();
    let ik = generate_keypair();
    let mut res = Handshake::responder(&rk.private).expect("resp");
    let resp_ek = res.local_pq_ek().expect("ek");
    let mut ini =
        Handshake::initiator_with_remote_pq_ek(&ik.private, &rk.public, resp_ek.as_bytes())
            .expect("init");
    let m1 = ini.write_message(&[]).expect("m1");
    let _ = res.read_message(&m1).expect("read m1");
    let m2 = res.write_message(&[]).expect("m2");
    let _ = ini.read_message(&m2).expect("read m2");
    ini.raw_split_keys()
}

/// A representative small inner packet (an IPv4 UDP datagram, DSCP EF).
pub fn sample_inner(len: usize) -> Vec<u8> {
    let mut p = vec![0u8; len.max(20)];
    p[0] = 0x45;
    p[1] = 46 << 2;
    p[9] = 17;
    p
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fixtures_build() {
        let (mut a, mut b) = established_pair();
        let s = a.seal(b"x").unwrap();
        assert_eq!(b.open(s.counter, &s.ciphertext).unwrap(), b"x");
        assert_eq!(sample_inner(64).len(), 64);

        let (k_send, k_recv) = established_raw_keys();
        let mut s_tx = Session::from_raw_keys(&k_send, &k_recv, 1, 2).unwrap();
        let mut s_rx = Session::from_raw_keys(&k_recv, &k_send, 0, 1).unwrap();
        let sealed = s_tx.seal(b"stride test").unwrap();
        assert_eq!(sealed.counter, 1);
        let opened = s_rx.open(sealed.counter, &sealed.ciphertext).unwrap();
        assert_eq!(opened, b"stride test");
    }
}
