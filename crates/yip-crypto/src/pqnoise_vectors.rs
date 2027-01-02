//! Known-answer tests for all three v3 handshake suites. The expected values
//! were calculated outside yip-crypto using the ML-KEM and X25519 primitives,
//! ring's ChaCha20-Poly1305 and direct BLAKE3 calls. The two wire digests
//! cover the full Noise messages, before outer framing and fragmentation.

use std::fmt::Write;
use x25519_dalek::{PublicKey, StaticSecret};

use crate::{
    generate_pq_keypair_from_seed_for_algo, rekey_transport_key, InitiatorHandshake,
    PqKemAlgorithm, ReplayWindow, ResponderHandshake, Session, HANDSHAKE_PROLOGUE,
};

const INIT_STATIC: [u8; 32] = [0x11; 32];
const RESP_STATIC: [u8; 32] = [0x22; 32];
const RESP_PQ_SEED: [u8; 64] = [0x33; 64];
const INIT_EPHEMERAL: [u8; 32] = [0x44; 32];
const INIT_ENCAP_SEED: [u8; 32] = [0x55; 32];
const RESP_EPHEMERAL: [u8; 32] = [0x66; 32];
const PSK: [u8; 32] = [0x77; 32];
const INIT_EPHEMERAL_PQ_SEED: [u8; 64] = [0x88; 64];
const RESP_ENCAP_SEED: [u8; 32] = [0x99; 32];
const PAYLOAD_1: &[u8] = b"initiator flight 1 payload message";
const PAYLOAD_2: &[u8] = b"responder flight 2 payload message";

struct Golden {
    initial_ck: &'static str,
    initial_h: &'static str,
    k1: &'static str,
    k2: &'static str,
    k3: &'static str,
    flight1_ck: &'static str,
    flight1_h: &'static str,
    flight1_wire: &'static str,
    flight2_ck: &'static str,
    flight2_h: &'static str,
    flight2_wire: &'static str,
    send: &'static str,
    recv: &'static str,
    send1: &'static str,
    recv1: &'static str,
    send2: &'static str,
    recv2: &'static str,
}

fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        write!(s, "{b:02x}").unwrap();
    }
    s
}

struct Exchange {
    initiator: InitiatorHandshake,
    responder: ResponderHandshake,
    msg1: Vec<u8>,
    msg2: Vec<u8>,
    initial_ck: [u8; 32],
    initial_h: [u8; 32],
    flight1_ck: [u8; 32],
    flight1_h: [u8; 32],
    k1: [u8; 32],
    k2: [u8; 32],
    k3: [u8; 32],
}

fn exchange(algo: PqKemAlgorithm, ephemeral_pq_seed: &[u8; 64]) -> Exchange {
    let public = PublicKey::from(&StaticSecret::from(RESP_STATIC)).to_bytes();
    let (ek, dk) = generate_pq_keypair_from_seed_for_algo(algo, &RESP_PQ_SEED);
    let mut initiator =
        InitiatorHandshake::new(&INIT_STATIC, &public, &ek.0, &PSK, HANDSHAKE_PROLOGUE)
            .expect("initiator initialization");
    let mut responder = ResponderHandshake::new(&RESP_STATIC, &ek.0, &PSK, HANDSHAKE_PROLOGUE)
        .expect("responder initialization");
    assert_eq!(initiator.algorithm(), algo);
    assert_eq!(responder.algorithm(), algo);
    let initial_ck = initiator.symmetric_state().ck;
    let initial_h = initiator.symmetric_state().h;
    assert_eq!(initial_ck, responder.symmetric_state().ck);
    assert_eq!(initial_h, responder.symmetric_state().h);

    let mut msg1 = vec![0; algo.flight_1_base_len() + PAYLOAD_1.len()];
    let n1 = initiator
        .write_message_1_with_seeds(
            PAYLOAD_1,
            &mut msg1,
            INIT_EPHEMERAL,
            &INIT_ENCAP_SEED,
            ephemeral_pq_seed,
        )
        .expect("write flight 1");
    assert_eq!(n1, msg1.len());
    let (k1, k2, k3) = initiator.flight_1_keys().expect("flight 1 keys");
    let mut payload = [0; PAYLOAD_1.len()];
    let received = responder
        .read_message_1(&msg1, &dk.to_bytes(), &mut payload)
        .expect("read flight 1");
    assert_eq!(received, PAYLOAD_1.len());
    assert_eq!(payload, PAYLOAD_1);
    let flight1_ck = initiator.symmetric_state().ck;
    let flight1_h = initiator.symmetric_state().h;
    assert_eq!(flight1_ck, responder.symmetric_state().ck);
    assert_eq!(flight1_h, responder.symmetric_state().h);

    let mut msg2 = vec![0; algo.flight_2_base_len() + PAYLOAD_2.len()];
    let n2 = responder
        .write_message_2_with_seeds(PAYLOAD_2, &mut msg2, RESP_EPHEMERAL, &RESP_ENCAP_SEED)
        .expect("write flight 2");
    assert_eq!(n2, msg2.len());
    let mut payload = [0; PAYLOAD_2.len()];
    let received = initiator
        .read_message_2(&msg2, &mut payload)
        .expect("read flight 2");
    assert_eq!(received, PAYLOAD_2.len());
    assert_eq!(payload, PAYLOAD_2);
    assert!(initiator.is_finished());
    assert!(responder.is_finished());
    assert_eq!(
        initiator.symmetric_state().ck,
        responder.symmetric_state().ck
    );
    assert_eq!(initiator.channel_binding(), responder.channel_binding());
    assert_eq!(initiator.split().unwrap(), responder.split().unwrap());

    Exchange {
        initiator,
        responder,
        msg1,
        msg2,
        initial_ck,
        initial_h,
        flight1_ck,
        flight1_h,
        k1,
        k2,
        k3,
    }
}

#[test]
fn ephemeral_mlkem_changes_both_directional_keys() {
    // Hold all long-term keys, X25519 ephemerals, PSK, payloads, and both
    // encapsulation seeds fixed. Only the initiator's ephemeral KEM key varies.
    // This checks key separation. Forward secrecy also requires erasure.
    for algo in [
        PqKemAlgorithm::MlKem512,
        PqKemAlgorithm::MlKem768,
        PqKemAlgorithm::MlKem1024,
    ] {
        let a = exchange(algo, &INIT_EPHEMERAL_PQ_SEED);
        let b = exchange(algo, &[0xaa; 64]);
        let start = 32 + 48 + algo.ciphertext_len();
        let end = start + algo.encaps_key_len();
        assert_eq!(a.msg1[..start], b.msg1[..start]);
        assert_ne!(a.msg1[start..end], b.msg1[start..end]);
        assert_eq!(a.k3, b.k3);
        assert_eq!(a.flight1_ck, b.flight1_ck);
        assert_ne!(a.flight1_h, b.flight1_h);
        assert_eq!(a.msg2[..32], b.msg2[..32]);
        assert_ne!(
            a.msg2[32..32 + algo.ciphertext_len()],
            b.msg2[32..32 + algo.ciphertext_len()]
        );
        let (send, recv) = a.initiator.transport_keys().unwrap();
        let (other_send, other_recv) = b.initiator.transport_keys().unwrap();
        assert_ne!(send, other_send);
        assert_ne!(recv, other_recv);
    }
}

fn check_vector(algo: PqKemAlgorithm, golden: &Golden) {
    let v = exchange(algo, &INIT_EPHEMERAL_PQ_SEED);
    assert_eq!(to_hex(&v.initial_ck), golden.initial_ck);
    assert_eq!(to_hex(&v.initial_h), golden.initial_h);
    assert_eq!(to_hex(&v.k1), golden.k1);
    assert_eq!(to_hex(&v.k2), golden.k2);
    assert_eq!(to_hex(&v.k3), golden.k3);
    assert_eq!(to_hex(&v.flight1_ck), golden.flight1_ck);
    assert_eq!(to_hex(&v.flight1_h), golden.flight1_h);
    assert_eq!(blake3::hash(&v.msg1).to_hex().as_str(), golden.flight1_wire);
    assert_eq!(blake3::hash(&v.msg2).to_hex().as_str(), golden.flight2_wire);

    let initiator = v.initiator;
    let responder = v.responder;
    assert_eq!(to_hex(&initiator.symmetric_state().ck), golden.flight2_ck);
    assert_eq!(to_hex(&initiator.symmetric_state().h), golden.flight2_h);
    let (ini_send, ini_recv) = initiator.transport_keys().unwrap();
    let (res_send, res_recv) = responder.transport_keys().unwrap();
    assert_eq!(ini_send, res_recv);
    assert_eq!(ini_recv, res_send);
    assert_eq!(to_hex(&ini_send), golden.send);
    assert_eq!(to_hex(&ini_recv), golden.recv);

    let ini_send_rekey1 = rekey_transport_key(&ini_send);
    let ini_recv_rekey1 = rekey_transport_key(&ini_recv);
    let res_send_rekey1 = rekey_transport_key(&res_send);
    let res_recv_rekey1 = rekey_transport_key(&res_recv);
    assert_eq!(ini_send_rekey1, res_recv_rekey1);
    assert_eq!(ini_recv_rekey1, res_send_rekey1);
    assert_ne!(ini_send_rekey1, ini_send);
    assert_ne!(ini_recv_rekey1, ini_recv);
    assert_eq!(to_hex(&ini_send_rekey1), golden.send1);
    assert_eq!(to_hex(&ini_recv_rekey1), golden.recv1);
    let ini_send_rekey2 = rekey_transport_key(&ini_send_rekey1);
    let ini_recv_rekey2 = rekey_transport_key(&ini_recv_rekey1);
    assert_ne!(ini_send_rekey2, ini_send_rekey1);
    assert_ne!(ini_recv_rekey2, ini_recv_rekey1);
    assert_eq!(to_hex(&ini_send_rekey2), golden.send2);
    assert_eq!(to_hex(&ini_recv_rekey2), golden.recv2);

    let mut ini_pair = initiator
        .into_session_pair()
        .expect("initiator session pair");
    let mut res_pair = responder
        .into_session_pair()
        .expect("responder session pair");

    let mut buf = [0u8; 128];
    let test_data = b"in-place packet payload over PQNoise transport session";
    buf[..test_data.len()].copy_from_slice(test_data);

    let sealed_len = ini_pair
        .send
        .seal_in_place(0, &mut buf, test_data.len())
        .expect("seal in place");

    let mut res_replay = ReplayWindow::new();
    let plain_len = res_pair
        .recv
        .open_in_place_with_window(0, &mut buf, sealed_len, &mut res_replay)
        .expect("open in place");
    assert_eq!(plain_len, test_data.len());
    assert_eq!(&buf[..plain_len], test_data);

    // Session-level 120s epoch rekey
    ini_pair.rekey();
    res_pair.rekey();
    assert_eq!(ini_pair.send_key(), &ini_send_rekey1);
    assert_eq!(ini_pair.recv_key(), &ini_recv_rekey1);
    assert_eq!(res_pair.send_key(), &res_send_rekey1);
    assert_eq!(res_pair.recv_key(), &res_recv_rekey1);

    // Data-plane communication succeeds on rekeyed epoch
    let post_rekey_data = b"epoch 1 rekeyed data payload";
    buf[..post_rekey_data.len()].copy_from_slice(post_rekey_data);

    let sealed_len2 = ini_pair
        .send
        .seal_in_place(0, &mut buf, post_rekey_data.len())
        .expect("seal after rekey");

    let mut res_replay2 = ReplayWindow::new();
    let plain_len2 = res_pair
        .recv
        .open_in_place_with_window(0, &mut buf, sealed_len2, &mut res_replay2)
        .expect("open after rekey");
    assert_eq!(plain_len2, post_rekey_data.len());
    assert_eq!(&buf[..plain_len2], post_rekey_data);

    // Session counters continue across a rekey.
    let mut session_sender =
        Session::from_raw_keys(&ini_send, &ini_recv, 0, 1).expect("session creation from raw keys");
    let mut session_receiver =
        Session::from_raw_keys(&ini_recv, &ini_send, 0, 1).expect("session creation from raw keys");

    let frame = session_sender
        .seal(b"monotonic counter frame")
        .expect("seal");
    assert_eq!(frame.counter, 0);
    let decrypted = session_receiver
        .open(frame.counter, &frame.ciphertext)
        .expect("open");
    assert_eq!(decrypted, b"monotonic counter frame");

    session_sender.rekey();
    session_receiver.rekey();
    assert_eq!(session_sender.send_key(), &ini_send_rekey1);
    assert_eq!(session_receiver.recv_key(), &ini_send_rekey1);

    let frame2 = session_sender.seal(b"post session rekey").expect("seal");
    assert_eq!(frame2.counter, 1);
    let decrypted2 = session_receiver
        .open(frame2.counter, &frame2.ciphertext)
        .expect("open");
    assert_eq!(decrypted2, b"post session rekey");
}

#[test]
fn mlkem512_v3() {
    check_vector(
        PqKemAlgorithm::MlKem512,
        &Golden {
            initial_ck: "e7434fd35b60d4773d7838d7ec6b909770e33cf9dc0f6eb293eb1897769be547",
            initial_h: "ca76e0c5a8d4e70c66173bce5337bf083dec07d8b766143e4a1a137ff6d4fdc3",
            k1: "f4d6236b763ddf7a7e93ca606e6b6828c69ca897b7a4fa121cd7100813ecda2d",
            k2: "b4346f18622f7c311ef9aa69cde073df9ba3c60517253cf6a1da5c8a18bc9485",
            k3: "ddda2344351f2948797d8b9a13c9819fb2cf139afc188c4bc98f2e3748e40c95",
            flight1_ck: "a3cbc9c852a68e78e659c68c395f938d8631ee011b18353484ba91b4a4177608",
            flight1_h: "44c3ed1c0a4999e0203720dda4f4d014063d42de34877a0406e8d5bda07ee086",
            flight1_wire: "f15ea3e6bde1ed7e272d99271c502bff4f52bb2ec4c359dd127bfc8709818972",
            flight2_ck: "449ee931c40b05b8cace2cc52caba5b5f61b62ecb6c5743fb945e7c644817e45",
            flight2_h: "1a2f34631f4c4663f2ea7dc9168d877343463d3c0c7f75bdfa7b43d2314b6cbf",
            flight2_wire: "04a768bfbd460c78a69e628878ace1abafbff50d854c13c6c5a46255ca6044b3",
            send: "7f194c58d133d2638c29810c91022d35f80a62ac68a52e549b59148a343e5925",
            recv: "dcc0f1cd19d4689bb0a0cd0f4a03f6c9fd0d809ecfc21bdb7af0b3ddb2aed164",
            send1: "5cfa1eac1be80165f99e3a9d4548d7b1eed84ee67dd9e85e423d289593f9860b",
            recv1: "8848362c6aad1a248a052a373ecbb2f26c64e46bc6c8785e31cacd379ad14b5c",
            send2: "33bdd02d51b5b2325b09ede843d7d79fe5f21d8e95f4679d1601d59f81c0e69b",
            recv2: "a59b0c6bbbb699b8e8dfaa2bb134620b1d41d0409a098ae73546c8035ed6750e",
        },
    );
}

#[test]
fn mlkem768_v3() {
    check_vector(
        PqKemAlgorithm::MlKem768,
        &Golden {
            initial_ck: "43b245288090f40564efaf3a530ad8ea3131f5f0068c247445e4bd3eb19a5970",
            initial_h: "48a66870fd73cda9d3880df76fee9aa1d588fec8e8f9b973f7fed4b45fcbc33c",
            k1: "0faef8d03c92fed6b19b8b78d6cdccce6933a56ca5a2a4c6461b4c9a778fcbcc",
            k2: "f09f340b3d08f73385eba345d3d919e57aced53f6436716334f774ac20ab1e2d",
            k3: "835f8f319467f7259fafe5449ad0a7a84d7c4ad86a15ee983778b7850b125c92",
            flight1_ck: "ebe1aaeb838682cf0c44abf511ddc90533691a850c5e2b70e465be4430261f99",
            flight1_h: "8ad2dac9ea7b32a6263f684127b383b9b29fa1a7865f7ab5adf7e8ee5619cb84",
            flight1_wire: "2a6cd1a238e99335dca075f4805884b597bbdfcf5d61b33c787caee741a33a49",
            flight2_ck: "797106c6de4cca23c2bdee08f82d9ff7384acd5a34354f818107b6647b662d12",
            flight2_h: "3f19e17cc86c3087733554b24794f1e03c4dab64f674ff73a2827b46105b065a",
            flight2_wire: "83517196f9e8f475db2223dc30b0253068b5b025d7894ec530cc3b2e898a91b0",
            send: "b08069bc3022a42dff072421fd35470cde5610e1adae0696bfbdf407d2568639",
            recv: "37b4234e811788944551c77ca4fd63c47b6e6e13da37c5e99807707335705716",
            send1: "2c36c8d9c51695eb564036d059473014253a22bb3697274fc8c087d567fd5a41",
            recv1: "37d3b168bb22a62580426f23dfaa2ec8b5b365f55111948dafddb9d9cd70c71a",
            send2: "e89a664f09303b282f62b70aa26147217aa80da040084911707b78cdb3f3c0b6",
            recv2: "654c7d084fb9077fec0a00b62c77e0229fe9ae0c48013d36dc088f2711e8acc8",
        },
    );
}

#[test]
fn mlkem1024_v3() {
    check_vector(
        PqKemAlgorithm::MlKem1024,
        &Golden {
            initial_ck: "180c2f6f7f093743c7def516fe6a1dfcdeb85b7f643be64c561e8a94ee208212",
            initial_h: "fde7443b890e0af44469ff9f75e532b8f805c3425695840e8a553fc976ea1065",
            k1: "1506b036a53774c151235f0310cf0e7caef3d53f0bd93485aa6f0335b43c6db9",
            k2: "e5a719037a83c32ce0c6a2c2df9c2437b916a87d8087be2f13fff6950aa2815f",
            k3: "a8b9a87ef6a746358474ee355e7b4ead6f980ae629e2a655fcdf509b2c8c82b4",
            flight1_ck: "914a76806364e1c7fa59a2da81c9ef0f0cbf280c29c7727bc4df2dd7da82e013",
            flight1_h: "dfa7ffd33ffa37c3b70aad41f226e5ede49f2095e76a728ea09a7033f3f63e4f",
            flight1_wire: "4ab2cf7a5703189bf1b98f22da25d26d805ad60578641acaca8a46354d2c4063",
            flight2_ck: "c7d35ea880dbee5194f4ea38e107d95eac99f1d851dda20fadab474e60c3e9a4",
            flight2_h: "d3355914efcf59a83fc34bc481af6313482e243bdd1a0f38caaacf652ecb49a9",
            flight2_wire: "6bf41a23effac97209f341aa3a56bd8942d740b5656a292e06c067a469f959d3",
            send: "467589bc947441d6ef45305aa338de486359b4d8bf321c44792d90bd2f3970a0",
            recv: "97b1fb8c486d6168307d2990808298bb08e8baa20cb9e840c56db20f39a334c6",
            send1: "7ce99ff4cfd0f0bae8456fba3f3d345520d90b77b31779e1c8bbc3f82fc827c8",
            recv1: "84a1de8f215ec731416d58181cdd1850dc9772d3c05c1c889a0754f42cd952f8",
            send2: "3c042222b26fda339213b8fe2d42d004f24a2bcb174df190abba28c64ce630fa",
            recv2: "cb7fca235a697a7268a4e18ae708aeccba655e178706db4db076b16d2453c2b9",
        },
    );
}
