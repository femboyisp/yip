//! Per-connection TLS handling for the relay Trojan front (3c.3): classify the
//! first framed message, then either upgrade to a relay tunnel or hand off to
//! the decoy. No `unsafe`; all TLS/socket work is via tokio-boring / tokio.
use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

use yip_rendezvous::obf_keys::ObfKeyRing;
use yip_rendezvous::{decode, Message, NodeId, RendezvousServer};

use crate::tls_front::TlsFrontCfg;
use crate::TLS_FRAME_CAP as MAX_FIRST_FRAME;

/// Result of inspecting a connection's first framed message.
pub enum Classify {
    /// A valid, fresh Register from a client that knows `obf_psk`. `reply` is
    /// the framed obfuscated response to write back before entering the pump.
    /// `network` is the verified record's `cert.network_id` in rooted mode,
    /// `None` for a rootless `RegisterAuth` client.
    Upgrade {
        node: NodeId,
        reply: Vec<u8>,
        network: Option<[u8; 16]>,
        obf_key: [u8; 16],
    },
    /// Rooted mode: the client sent `RegChallengeReq`. `reply` is the framed
    /// obfuscated `RegChallenge` bound to `conn_id`; the server writes `reply`
    /// and expects `RegisterSignedV2` as the next frame.
    Challenge {
        reply: Vec<u8>,
        conn_id: [u8; 16],
        obf_key: [u8; 16],
    },
    /// Anything else — proxy this connection to the decoy backend.
    Decoy,
}

/// Pure classification of the first frame. De-frames `[u16 len][obf env]`,
/// deobfuscates with `obf_key` (requiring RDV_TYPE), decodes, and:
/// - In rooted mesh mode (`server.is_rooted()`): requires `Message::RegChallengeReq`
///   and returns `Classify::Challenge` carrying a stateless `RegChallenge` bound
///   to `REG_TRANSPORT_TLS` and a fresh per-connection `conn_id`. Legacy unbound
///   `Message::RegisterSigned` and bare `Register` are rejected as decoy.
/// - In rootless mode (`!server.is_rooted()`): requires a verified
///   `Message::RegisterAuth` (valid MAC under `obf_key` and fresh on the TLS path).
///   Rejects bare `Register` as decoy (#64).
#[cfg(test)]
pub fn classify_first_frame(
    buf: &[u8],
    obf_key: &[u8; 16],
    server: &mut RendezvousServer,
    now_ms: u64,
) -> Classify {
    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    classify_first_frame_at(buf, obf_key, server, now_ms, now_secs)
}

/// Decode one `[u16 len][obf(RDV_TYPE, msg)]` frame from the front of `buf`.
fn decode_first_frame(buf: &[u8], obf_key: &[u8; 16]) -> Option<Message> {
    let len_bytes = buf.get(..2)?;
    let len = usize::from(u16::from_be_bytes([len_bytes[0], len_bytes[1]]));
    if len == 0 || len > MAX_FIRST_FRAME {
        return None;
    }
    let env = buf.get(2..2 + len)?;
    let (ptype, body) = yip_obf::deobfuscate(obf_key, env)?;
    if ptype != yip_obf::RDV_TYPE {
        return None;
    }
    decode(&body)
}

/// Decode one `[u16 len][obf(RDV_TYPE, msg)]` frame from the front of `buf`
/// trying every key in `ring` (subject to the global unknown-scan rate limit).
fn decode_first_frame_ring(
    buf: &[u8],
    ring: &mut ObfKeyRing,
    now_ms: u64,
) -> Option<(Message, [u8; 16])> {
    let len_bytes = buf.get(..2)?;
    let len = usize::from(u16::from_be_bytes([len_bytes[0], len_bytes[1]]));
    if len == 0 || len > MAX_FIRST_FRAME {
        return None;
    }
    let env = buf.get(2..2 + len)?;
    let (msg, key, _net) = ring.deobfuscate_tls_frame(env, now_ms)?;
    Some((msg, key))
}

/// Pure classification with explicit wall-clock `now_secs` for testing.
#[cfg(test)]
pub fn classify_first_frame_at(
    buf: &[u8],
    obf_key: &[u8; 16],
    server: &mut RendezvousServer,
    now_ms: u64,
    now_secs: u64,
) -> Classify {
    let mut ring = ObfKeyRing::new(Some(*obf_key));
    classify_first_frame_ring_at(buf, &mut ring, server, now_ms, now_secs)
}

/// Pure classification against a multi-network [`ObfKeyRing`] (#628).
#[cfg(test)]
pub fn classify_first_frame_ring_at(
    buf: &[u8],
    ring: &mut ObfKeyRing,
    server: &mut RendezvousServer,
    now_ms: u64,
    now_secs: u64,
) -> Classify {
    let Some((msg, obf_key)) = decode_first_frame_ring(buf, ring, now_ms) else {
        return Classify::Decoy;
    };
    classify_decoded_first_frame(msg, obf_key, server, now_ms, now_secs)
}

/// Pure classification of an already-deobfuscated first frame, so callers can
/// drop the `obf_keys` lock before acquiring `server.lock().await` (#628).
fn classify_decoded_first_frame(
    msg: Message,
    obf_key: [u8; 16],
    server: &mut RendezvousServer,
    now_ms: u64,
    _now_secs: u64,
) -> Classify {
    if server.is_rooted() {
        // Rooted mode: require `RegChallengeReq` first; refuse legacy unbound
        // `RegisterSigned` and bare `Register`.
        let Message::RegChallengeReq = msg else {
            return Classify::Decoy;
        };
        let mut conn_id = [0u8; 16];
        if getrandom::fill(&mut conn_id).is_err() {
            return Classify::Decoy;
        }
        let challenge = server.issue_tls_challenge(&conn_id, now_ms);
        let reply = crate::frame_obf(&obf_key, &challenge);
        Classify::Challenge {
            reply,
            conn_id,
            obf_key,
        }
    } else {
        // Rootless mode: require verified RegisterAuth with valid MAC.
        // Bare Register is intentionally rejected as Decoy (#64).
        let Message::RegisterAuth { node, counter, mac } = msg else {
            return Classify::Decoy;
        };
        if !yip_rendezvous::verify_register_auth_mac(&obf_key, &node, counter, &mac) {
            return Classify::Decoy;
        }
        if !server.register_if_fresh_tls(node, counter, now_ms) {
            return Classify::Decoy;
        }
        let reply = crate::frame_obf(&obf_key, &Message::RegisterAuth { node, counter, mac });
        Classify::Upgrade {
            node,
            reply,
            network: None,
            obf_key,
        }
    }
}

/// Pure classification of the second frame in rooted mode (`RegisterSignedV2`),
/// verified against `conn_id` from the preceding `Classify::Challenge`.
#[cfg(test)]
pub fn classify_register_v2(
    buf: &[u8],
    obf_key: &[u8; 16],
    server: &mut RendezvousServer,
    conn_id: &[u8; 16],
    now_ms: u64,
) -> Classify {
    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    classify_register_v2_at(buf, obf_key, server, conn_id, now_ms, now_secs)
}

/// Pure classification of `RegisterSignedV2` with explicit wall-clock `now_secs`.
#[cfg(test)]
pub fn classify_register_v2_at(
    buf: &[u8],
    obf_key: &[u8; 16],
    server: &mut RendezvousServer,
    conn_id: &[u8; 16],
    now_ms: u64,
    now_secs: u64,
) -> Classify {
    let ring = ObfKeyRing::new(Some(*obf_key));
    classify_register_v2_ring_at(buf, obf_key, &ring, server, conn_id, now_ms, now_secs)
}

/// Pure classification of `RegisterSignedV2` enforcing per-network key
/// isolation against `ring` (#628).
pub fn classify_register_v2_ring_at(
    buf: &[u8],
    obf_key: &[u8; 16],
    ring: &ObfKeyRing,
    server: &mut RendezvousServer,
    conn_id: &[u8; 16],
    now_ms: u64,
    now_secs: u64,
) -> Classify {
    if !server.is_rooted() {
        return Classify::Decoy;
    }
    let Some(Message::RegisterSignedV2 {
        record,
        relay_id,
        transport,
        nonce,
        reg_sig,
    }) = decode_first_frame(buf, obf_key)
    else {
        return Classify::Decoy;
    };
    let network_id = record.cert.network_id;
    if !ring.key_allowed_for_network(&network_id, Some(obf_key)) {
        return Classify::Decoy;
    }
    if !server.verify_tls_register_v2(
        &record, &relay_id, transport, &nonce, &reg_sig, conn_id, now_ms, now_secs,
    ) {
        return Classify::Decoy;
    }
    if !server.register_if_fresh_tls_in(network_id, record.node_id, record.seq, now_ms) {
        return Classify::Decoy;
    }
    let reply = crate::frame_obf(
        obf_key,
        &Message::RegisterSigned {
            record: (*record).clone(),
        },
    );
    Classify::Upgrade {
        node: record.node_id,
        reply,
        network: Some(network_id),
        obf_key: *obf_key,
    }
}

/// Short budget to decide tunnel-vs-decoy. NOT a connection lifetime: on the
/// decoy path we hand the stream to the backend and let ITS idle timeout
/// govern, so this classification window is never an observable close signature.
const CLASSIFY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);

/// Trial-read the first frame off a freshly-TLS-terminated connection and
/// route it: a fresh obfuscated Register upgrades to the relay tunnel;
/// anything else (a censor probe, a browser, garbage, silence) is
/// transparently reverse-proxied to the decoy backend, so the relay looks
/// like an ordinary web server to everyone but a real yip client.
pub async fn handle_connection<St>(mut stream: St, cfg: Arc<TlsFrontCfg>)
where
    St: AsyncRead + AsyncWrite + Unpin + Send,
{
    let now_ms = u64::try_from(cfg.base.elapsed().as_millis()).unwrap_or(u64::MAX);
    // The relay is blind to the real TCP peer identity, and the TLS-only
    // freshness gate (`register_if_fresh_tls`) no longer needs a source addr
    // (I4) — there is nothing left to key on this path.

    let mut buf = Vec::new();
    let (decision, backend_stream) = {
        let classify_fut = read_and_classify(&mut stream, &cfg, &mut buf, now_ms);
        tokio::pin!(classify_fut);

        if let Some(decoy_addr) = cfg.decoy.filter(|_| cfg.reality.is_none()) {
            let decoy_fut = TcpStream::connect(decoy_addr);
            tokio::pin!(decoy_fut);
            let mut backend_conn = None;
            let decision = loop {
                tokio::select! {
                    biased;
                    d = &mut classify_fut => {
                        break d;
                    }
                    res = &mut decoy_fut, if backend_conn.is_none() => {
                        backend_conn = Some(res);
                    }
                }
            };

            let backend = match decision {
                Some(Classify::Upgrade { .. } | Classify::Challenge { .. }) => None,
                _ => match backend_conn {
                    Some(res) => res.ok(),
                    None => decoy_fut.await.ok(),
                },
            };
            (decision, backend)
        } else {
            (classify_fut.await, None)
        }
    };

    match decision {
        Some(Classify::Upgrade {
            node,
            reply,
            network,
            obf_key,
        }) => {
            if stream.write_all(&reply).await.is_err() {
                return;
            }
            // Hand any bytes read past the first frame to the tunnel
            // (pipelined frames in the same TLS read must not be lost). The
            // first frame's length prefix is buf[0..2]; it consumed
            // 2+len bytes.
            let consumed = 2 + usize::from(u16::from_be_bytes([buf[0], buf[1]]));
            let prefix = if buf.len() > consumed {
                buf.split_off(consumed)
            } else {
                Vec::new()
            };
            super::conn_tunnel::run_tunnel(stream, cfg, node, network, obf_key, prefix).await;
        }
        Some(Classify::Challenge {
            reply,
            conn_id,
            obf_key,
        }) => {
            // Consume the `RegChallengeReq` frame, send `RegChallenge`, and
            // await the client's `RegisterSignedV2` proof.
            let consumed = 2 + usize::from(u16::from_be_bytes([buf[0], buf[1]]));
            buf.drain(..consumed);
            if stream.write_all(&reply).await.is_err() {
                return;
            }
            let now_ms2 = u64::try_from(cfg.base.elapsed().as_millis()).unwrap_or(u64::MAX);
            match read_and_classify_v2(&mut stream, &cfg, &mut buf, &conn_id, &obf_key, now_ms2)
                .await
            {
                Some(Classify::Upgrade {
                    node,
                    reply,
                    network,
                    obf_key,
                }) => {
                    if stream.write_all(&reply).await.is_err() {
                        return;
                    }
                    let consumed2 = 2 + usize::from(u16::from_be_bytes([buf[0], buf[1]]));
                    let prefix = if buf.len() > consumed2 {
                        buf.split_off(consumed2)
                    } else {
                        Vec::new()
                    };
                    super::conn_tunnel::run_tunnel(stream, cfg, node, network, obf_key, prefix)
                        .await;
                }
                _ => {
                    if cfg.reality.is_some() {
                        reality_reject(stream).await;
                    }
                }
            }
        }
        _ => {
            if cfg.reality.is_some() {
                // REALITY authed path: this connection already passed the seal
                // check, so only a key-holding own-peer with a malformed inner
                // frame reaches here. Do NOT proxy (spec §3) — reject generically.
                reality_reject(stream).await;
            } else if let Some(backend) = backend_stream {
                into_decoy_with_stream(stream, &cfg, buf, backend).await;
            } else {
                into_decoy(stream, &cfg, buf).await;
            }
        }
    }
}

/// REALITY authed-but-inner-fail response (spec §3): a minimal generic error,
/// then shut the write half (which flushes a TLS close_notify on an SslStream).
/// Best-effort behavior parity with a real origin rejecting a bad request —
/// NOT a bare RST, and NOT a proxy of decrypted bytes to dest (see spec §3).
async fn reality_reject<S>(mut stream: S)
where
    S: AsyncWrite + Unpin,
{
    const BODY: &[u8] = b"<!doctype html><title>400</title>";
    let header = format!(
        "HTTP/1.1 400 Bad Request\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        BODY.len()
    );
    let mut msg = header.into_bytes();
    msg.extend_from_slice(BODY);
    let _ = stream.write_all(&msg).await;
    let _ = stream.shutdown().await; // close_notify on SslStream
}

/// Read the first frame (up to CLASSIFY_TIMEOUT) and classify it. Returns
/// `None` on idle-timeout/read-error (caller treats as decoy). All bytes read
/// are accumulated in `buf` so they can be replayed to the decoy.
async fn read_and_classify<St>(
    stream: &mut St,
    cfg: &TlsFrontCfg,
    buf: &mut Vec<u8>,
    now_ms: u64,
) -> Option<Classify>
where
    St: AsyncRead + AsyncWrite + Unpin + Send,
{
    let deadline = tokio::time::sleep(CLASSIFY_TIMEOUT);
    tokio::pin!(deadline);
    let mut chunk = [0u8; 2048];
    loop {
        // Enough to read the length prefix and the full framed body?
        if buf.len() >= 2 {
            let len = usize::from(u16::from_be_bytes([buf[0], buf[1]]));
            if len > 0 && len <= MAX_FIRST_FRAME && buf.len() >= 2 + len {
                // Trial-scan the obfuscation key ring BEFORE acquiring
                // `cfg.server.lock().await` so an O(N) scan never stalls the
                // rendezvous server lock (#628).
                let decoded = {
                    let mut ring = cfg
                        .obf_keys
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    decode_first_frame_ring(buf, &mut ring, now_ms)
                };
                let Some((msg, obf_key)) = decoded else {
                    return Some(Classify::Decoy);
                };
                let mut server = cfg.server.lock().await;
                let now_secs = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                return Some(classify_decoded_first_frame(
                    msg,
                    obf_key,
                    &mut server,
                    now_ms,
                    now_secs,
                ));
            }
            if len == 0 || len > MAX_FIRST_FRAME {
                return Some(Classify::Decoy); // implausible length ⇒ decoy now
            }
        }
        tokio::select! {
            _ = &mut deadline => return None, // idle ⇒ decoy (empty/partial buf)
            r = stream.read(&mut chunk) => match r {
                Ok(0) => return Some(Classify::Decoy), // peer closed
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                Err(_) => return Some(Classify::Decoy),
            },
        }
    }
}

/// Read the second frame (`RegisterSignedV2`) within `CLASSIFY_TIMEOUT` and
/// verify it against `conn_id`.
async fn read_and_classify_v2<St>(
    stream: &mut St,
    cfg: &TlsFrontCfg,
    buf: &mut Vec<u8>,
    conn_id: &[u8; 16],
    obf_key: &[u8; 16],
    now_ms: u64,
) -> Option<Classify>
where
    St: AsyncRead + AsyncWrite + Unpin + Send,
{
    let deadline = tokio::time::sleep(CLASSIFY_TIMEOUT);
    tokio::pin!(deadline);
    let mut chunk = [0u8; 2048];
    loop {
        if buf.len() >= 2 {
            let len = usize::from(u16::from_be_bytes([buf[0], buf[1]]));
            if len > 0 && len <= MAX_FIRST_FRAME && buf.len() >= 2 + len {
                let mut server = cfg.server.lock().await;
                let now_secs = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let ring = cfg
                    .obf_keys
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                return Some(classify_register_v2_ring_at(
                    buf,
                    obf_key,
                    &ring,
                    &mut server,
                    conn_id,
                    now_ms,
                    now_secs,
                ));
            }
            if len == 0 || len > MAX_FIRST_FRAME {
                return Some(Classify::Decoy);
            }
        }
        tokio::select! {
            _ = &mut deadline => return None,
            r = stream.read(&mut chunk) => match r {
                Ok(0) => return Some(Classify::Decoy),
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                Err(_) => return Some(Classify::Decoy),
            },
        }
    }
}

/// Proxy this connection to the decoy backend: replay the buffered bytes, then
/// splice bidirectionally. The decoy's own behavior/timing governs from here.
pub(crate) async fn into_decoy<St>(mut stream: St, cfg: &TlsFrontCfg, buffered: Vec<u8>)
where
    St: AsyncRead + AsyncWrite + Unpin + Send,
{
    let Some(decoy_addr) = cfg.decoy else {
        // No decoy configured: minimal static fallback (documented weaker
        // path). The Content-Length is computed from the actual body bytes
        // so the two can never drift out of sync — a mismatched
        // Content-Length is itself a DPI fingerprint (M5).
        const FALLBACK_BODY: &[u8] = b"<!doctype html><title>OK</title><p>OK</p>";
        let header = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            FALLBACK_BODY.len()
        );
        let mut page = header.into_bytes();
        page.extend_from_slice(FALLBACK_BODY);
        let _ = stream.write_all(&page).await;
        return;
    };
    let Ok(backend) = TcpStream::connect(decoy_addr).await else {
        return;
    };
    into_decoy_with_stream(stream, cfg, buffered, backend).await;
}

pub(crate) async fn into_decoy_with_stream<St>(
    mut stream: St,
    _cfg: &TlsFrontCfg,
    buffered: Vec<u8>,
    mut backend: TcpStream,
) where
    St: AsyncRead + AsyncWrite + Unpin + Send,
{
    if !buffered.is_empty() && backend.write_all(&buffered).await.is_err() {
        return;
    }
    let _ = tokio::io::copy_bidirectional(&mut stream, &mut backend).await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use yip_rendezvous::{node_id, Message};

    fn framed_register_auth(obf_key: &[u8; 16], node: NodeId, counter: u64) -> Vec<u8> {
        let mac = yip_rendezvous::compute_register_auth_mac(obf_key, &node, counter);
        crate::frame_obf(obf_key, &Message::RegisterAuth { node, counter, mac })
    }

    #[test]
    fn fresh_register_upgrades() {
        let key = yip_obf::derive_key(&[4u8; 32]);
        let node = node_id(&[1u8; 32]);
        let mut s = RendezvousServer::new(0);
        let frame = framed_register_auth(&key, node, 1);
        match classify_first_frame(&frame, &key, &mut s, 0) {
            Classify::Upgrade {
                node: got, reply, ..
            } => {
                assert_eq!(got, node);
                assert!(!reply.is_empty());
                // The TLS-only freshness state (`register_if_fresh_tls`) must
                // NOT populate the UDP-servable `regs` map (I4) — a replay of
                // the same counter is rejected (proving the acceptance was
                // recorded), but `is_registered` (which reads `regs`) stays
                // false.
                assert!(!s.is_registered(&node, 0), "TLS path must not touch regs");
                assert!(matches!(
                    classify_first_frame(&frame, &key, &mut s, 0),
                    Classify::Decoy
                ));
            }
            Classify::Decoy | Classify::Challenge { .. } => {
                panic!("fresh Register must upgrade")
            }
        }
    }

    #[test]
    fn http_get_is_decoy() {
        let key = yip_obf::derive_key(&[4u8; 32]);
        let mut s = RendezvousServer::new(0);
        // A censor probe: raw HTTP, no length-prefixed obf envelope.
        let buf = b"GET / HTTP/1.1\r\nHost: relay.test\r\n\r\n";
        assert!(matches!(
            classify_first_frame(buf, &key, &mut s, 0),
            Classify::Decoy
        ));
    }

    #[test]
    fn wrong_obf_key_is_decoy() {
        let real = yip_obf::derive_key(&[4u8; 32]);
        let attacker = yip_obf::derive_key(&[5u8; 32]);
        let node = node_id(&[1u8; 32]);
        let mut s = RendezvousServer::new(0);
        let frame = framed_register_auth(&attacker, node, 1); // obf'd with the WRONG key
        assert!(matches!(
            classify_first_frame(&frame, &real, &mut s, 0),
            Classify::Decoy
        ));
    }

    #[test]
    fn stale_replayed_register_is_decoy() {
        let key = yip_obf::derive_key(&[4u8; 32]);
        let node = node_id(&[1u8; 32]);
        let mut s = RendezvousServer::new(0);
        let frame = framed_register_auth(&key, node, 7);
        assert!(matches!(
            classify_first_frame(&frame, &key, &mut s, 0),
            Classify::Upgrade { .. }
        ));
        // Replaying the identical frame (counter 7) must now be a decoy.
        assert!(matches!(
            classify_first_frame(&frame, &key, &mut s, 1),
            Classify::Decoy
        ));
    }

    /// End-to-end: a censor probe (`GET / HTTP/1.1`) hitting the real TLS front
    /// must be transparently reverse-proxied to the decoy backend — proving
    /// the "Trojan front" behavior, not just that `classify_first_frame`
    /// returns `Decoy` in isolation.
    #[tokio::test]
    async fn probe_is_proxied_to_decoy() {
        // Stub decoy: accept one connection, read whatever the probe sent, and
        // reply as an ordinary web server would.
        let decoy_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let decoy_addr = decoy_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _peer) = decoy_listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi")
                .await
                .unwrap();
        });

        let dir = crate::tls_front::unique_tmp_dir("conn-decoy");
        let (cert, key) = crate::tls_front::write_self_signed(&dir);
        let acceptor = std::sync::Arc::new(crate::tls_front::build_acceptor(&cert, &key).unwrap());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = RendezvousServer::new(0);
        let forwarded = server.forwarded_handle();
        let cfg = Arc::new(TlsFrontCfg {
            server: Arc::new(tokio::sync::Mutex::new(server)),
            forwarded,
            obf_keys: crate::tls_front::shared_obf_keys(Some(yip_obf::derive_key(&[4u8; 32]))),
            decoy: Some(decoy_addr),
            base: std::time::Instant::now(),
            routes: Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new())),
            reality: None,
            max_conns: 1024,
        });
        tokio::spawn(crate::tls_front::run_tls_front(listener, acceptor, cfg));

        let tcp = TcpStream::connect(addr).await.unwrap();
        let connector = crate::tls_front::build_test_client_connector();
        let config = connector.configure().unwrap();
        let mut client = tokio_boring::connect(config, "relay.test", tcp)
            .await
            .expect("client TLS handshake completes");

        client
            .write_all(b"GET / HTTP/1.1\r\nHost: relay.test\r\n\r\n")
            .await
            .unwrap();

        let mut got = Vec::new();
        // The decoy backend closes after writing its reply, so read-to-end
        // completes once the proxied response has been relayed back.
        client.read_to_end(&mut got).await.unwrap();
        let got = String::from_utf8_lossy(&got);
        assert!(
            got.contains("200 OK") && got.contains("hi"),
            "probe must be transparently proxied to the decoy backend, got: {got:?}"
        );
    }

    #[tokio::test]
    async fn silent_probe_initiates_decoy_connect_at_handshake_start() {
        let decoy_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let decoy_addr = decoy_listener.local_addr().unwrap();

        let dir = crate::tls_front::unique_tmp_dir("conn-decoy-silent");
        let (cert, key) = crate::tls_front::write_self_signed(&dir);
        let acceptor = std::sync::Arc::new(crate::tls_front::build_acceptor(&cert, &key).unwrap());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = RendezvousServer::new(0);
        let forwarded = server.forwarded_handle();
        let cfg = Arc::new(TlsFrontCfg {
            server: Arc::new(tokio::sync::Mutex::new(server)),
            forwarded,
            obf_keys: crate::tls_front::shared_obf_keys(Some(yip_obf::derive_key(&[4u8; 32]))),
            decoy: Some(decoy_addr),
            base: std::time::Instant::now(),
            routes: Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new())),
            reality: None,
            max_conns: 1024,
        });
        tokio::spawn(crate::tls_front::run_tls_front(listener, acceptor, cfg));

        let tcp = TcpStream::connect(addr).await.unwrap();
        let connector = crate::tls_front::build_test_client_connector();
        let config = connector.configure().unwrap();
        let _client = tokio_boring::connect(config, "relay.test", tcp)
            .await
            .expect("client TLS handshake completes");

        // The client stays completely silent.
        // Before #63 fix, relay waits CLASSIFY_TIMEOUT (3s) before connecting to decoy.
        // With #63 fix, relay speculatively initiates decoy connect right at handshake start.
        let start = std::time::Instant::now();
        let accept_res = tokio::time::timeout(
            std::time::Duration::from_millis(500),
            decoy_listener.accept(),
        )
        .await;
        assert!(
            accept_res.is_ok(),
            "decoy backend must receive connection immediately at handshake start, rather than waiting for 3s classify timeout"
        );
        let elapsed = start.elapsed();
        assert!(
            elapsed < std::time::Duration::from_millis(500),
            "decoy connect took too long: {elapsed:?}"
        );
    }

    #[tokio::test]
    async fn upgrade_aborts_speculative_decoy_connect() {
        let decoy_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let decoy_addr = decoy_listener.local_addr().unwrap();

        let dir = crate::tls_front::unique_tmp_dir("conn-decoy-upgrade");
        let (cert, key) = crate::tls_front::write_self_signed(&dir);
        let acceptor = std::sync::Arc::new(crate::tls_front::build_acceptor(&cert, &key).unwrap());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let obf_key = yip_obf::derive_key(&[4u8; 32]);
        let node = node_id(&[1u8; 32]);
        let server = RendezvousServer::new(0);
        let forwarded = server.forwarded_handle();
        let cfg = Arc::new(TlsFrontCfg {
            server: Arc::new(tokio::sync::Mutex::new(server)),
            forwarded,
            obf_keys: crate::tls_front::shared_obf_keys(Some(obf_key)),
            decoy: Some(decoy_addr),
            base: std::time::Instant::now(),
            routes: Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new())),
            reality: None,
            max_conns: 1024,
        });
        tokio::spawn(crate::tls_front::run_tls_front(listener, acceptor, cfg));

        let tcp = TcpStream::connect(addr).await.unwrap();
        let connector = crate::tls_front::build_test_client_connector();
        let config = connector.configure().unwrap();
        let mut client = tokio_boring::connect(config, "relay.test", tcp)
            .await
            .expect("client TLS handshake completes");

        // Send valid RegisterAuth frame immediately
        let frame = framed_register_auth(&obf_key, node, 1);
        client.write_all(&frame).await.unwrap();

        // Read upgrade reply from relay
        let mut reply_len_bytes = [0u8; 2];
        client.read_exact(&mut reply_len_bytes).await.unwrap();
        let reply_len = u16::from_be_bytes(reply_len_bytes) as usize;
        let mut reply_body = vec![0u8; reply_len];
        client.read_exact(&mut reply_body).await.unwrap();
        let (ptype, _) = yip_obf::deobfuscate(&obf_key, &reply_body).expect("valid reply");
        assert_eq!(ptype, yip_obf::RDV_TYPE);

        // If the decoy listener accepted a speculative connection, that connection
        // must be closed (reading returns EOF) because Upgrade aborted/dropped it.
        if let Ok(Ok((mut decoy_stream, _))) = tokio::time::timeout(
            std::time::Duration::from_millis(100),
            decoy_listener.accept(),
        )
        .await
        {
            let mut buf = [0u8; 16];
            let read_res = tokio::time::timeout(
                std::time::Duration::from_millis(200),
                decoy_stream.read(&mut buf),
            )
            .await;
            match read_res {
                Ok(Ok(0)) => { /* EOF: correctly closed/aborted */ }
                Ok(Ok(n)) => panic!("decoy backend received unexpected data: {n} bytes"),
                Ok(Err(_)) => { /* Connection reset/error: also closed */ }
                Err(_) => panic!("speculative decoy connection was not closed on upgrade"),
            }
        }
    }

    #[tokio::test]
    async fn reality_inner_fail_writes_generic_error_not_decoy() {
        // A duplex stand-in for the TLS stream.
        let (client, server) = tokio::io::duplex(4096);
        // reality_reject writes a generic error and shuts the write half.
        reality_reject(server).await;
        // The client side should read a 400 status line then EOF.
        let mut buf = Vec::new();
        let mut c = client;
        use tokio::io::AsyncReadExt;
        c.read_to_end(&mut buf).await.unwrap();
        let s = String::from_utf8_lossy(&buf);
        assert!(s.starts_with("HTTP/1.1 400"), "got: {s:?}");
    }

    #[test]
    fn same_ms_replay_is_decoy() {
        // A censor capturing a Register and replaying it within the SAME
        // millisecond must not be waved through as a tunnel client: the
        // discriminator must not rely on expiry-timestamp inference, which
        // cannot distinguish "accepted just now" from "already live" when
        // both accepts land on the same now_ms.
        let key = yip_obf::derive_key(&[4u8; 32]);
        let node = node_id(&[1u8; 32]);
        let mut s = RendezvousServer::new(0);
        let frame = framed_register_auth(&key, node, 7);
        assert!(matches!(
            classify_first_frame(&frame, &key, &mut s, 100),
            Classify::Upgrade { .. }
        ));
        assert!(matches!(
            classify_first_frame(&frame, &key, &mut s, 100),
            Classify::Decoy
        ));
    }

    fn frame_obf_message(obf_key: &[u8; 16], msg: &Message) -> Vec<u8> {
        crate::frame_obf(obf_key, msg)
    }

    fn valid_registration() -> (
        [u8; 32],
        [u8; 16],
        yip_membership::Record,
        std::net::SocketAddr,
    ) {
        const CA_PRIV: [u8; 32] = [0x42; 32];
        const CA_PUB: [u8; 32] = [
            33, 82, 248, 209, 155, 121, 29, 36, 69, 50, 66, 225, 95, 46, 171, 108, 183, 207, 250,
            123, 106, 94, 211, 0, 151, 150, 14, 6, 152, 129, 219, 18,
        ];
        const MEMBER_SIGN_PRIV: [u8; 32] = [0x43; 32];
        const MEMBER_SIGN_PUB: [u8; 32] = [
            34, 252, 41, 119, 146, 240, 182, 255, 192, 191, 207, 219, 126, 219, 12, 10, 161, 78, 2,
            90, 54, 94, 192, 227, 66, 232, 110, 56, 41, 203, 116, 182,
        ];
        let network_id = [7u8; 16];
        let member_pub = [1u8; 32];
        let mut cert = yip_membership::Cert {
            version: 1,
            member_pubkey: member_pub,
            member_sign_pubkey: MEMBER_SIGN_PUB,
            network_id,
            not_before: 0,
            not_after: u64::MAX,
            tags: vec![],
            ca_sig: [0u8; 64],
        };
        cert.ca_sig =
            yip_membership::record::sign(&yip_membership::cert::cert_signing_body(&cert), &CA_PRIV);

        let now_wall_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);

        let mut rec = yip_membership::Record {
            node_id: yip_rendezvous::node_id(&member_pub),
            cert,
            endpoints: vec!["192.0.2.1:9".parse().unwrap()],
            seq: now_wall_ms,
            tags: Vec::new(),
            sig: [0u8; 64],
        };
        rec.sig = yip_membership::record::sign(
            &yip_membership::record::record_signing_body(&rec),
            &MEMBER_SIGN_PRIV,
        );
        (
            CA_PUB,
            network_id,
            rec,
            "198.51.100.42:41000".parse().unwrap(),
        )
    }

    fn build_tls_v2_frame(
        obf_key: &[u8; 16],
        server: &mut RendezvousServer,
        rec: yip_membership::Record,
        sign_priv: &[u8; 32],
        now_ms: u64,
    ) -> ([u8; 16], Vec<u8>) {
        let req = frame_obf_message(obf_key, &Message::RegChallengeReq);
        let Classify::Challenge { reply, conn_id, .. } =
            classify_first_frame(&req, obf_key, server, now_ms)
        else {
            panic!("RegChallengeReq must yield Classify::Challenge in rooted mode");
        };
        let len = usize::from(u16::from_be_bytes([reply[0], reply[1]]));
        let (ptype, body) = yip_obf::deobfuscate(obf_key, &reply[2..2 + len]).unwrap();
        assert_eq!(ptype, yip_obf::RDV_TYPE);
        let Some(Message::RegChallenge {
            relay_id,
            transport,
            nonce,
        }) = decode(&body)
        else {
            panic!("expected RegChallenge reply");
        };
        assert_eq!(transport, yip_rendezvous::REG_TRANSPORT_TLS);
        let reg_sig = yip_rendezvous::sign_reg_v2(
            sign_priv,
            &relay_id,
            transport,
            &nonce,
            &rec.node_id,
            rec.seq,
        );
        let frame = frame_obf_message(
            obf_key,
            &Message::RegisterSignedV2 {
                record: Box::new(rec),
                relay_id,
                transport,
                nonce,
                reg_sig,
            },
        );
        (conn_id, frame)
    }

    #[test]
    fn classify_first_frame_refuses_legacy_register_signed_in_rooted_mode() {
        let (ca_pub, net_id, rec, _) = valid_registration();
        let mut server = RendezvousServer::new_with_roots(0, vec![ca_pub], net_id);
        let obf_key = yip_obf::derive_key(&[4u8; 32]);
        let buf = frame_obf_message(&obf_key, &Message::RegisterSigned { record: rec });
        assert!(
            matches!(
                classify_first_frame(&buf, &obf_key, &mut server, 0),
                Classify::Decoy
            ),
            "v0.3.0 TLS front must refuse legacy unbound RegisterSigned"
        );
    }

    #[test]
    fn classify_first_frame_accepts_valid_register_signed_in_rooted_mode() {
        const MEMBER_SIGN_PRIV: [u8; 32] = [0x43; 32];
        let (ca_pub, net_id, rec, _) = valid_registration();
        let mut server = RendezvousServer::new_with_roots(0, vec![ca_pub], net_id);
        let obf_key = yip_obf::derive_key(&[4u8; 32]);
        let (conn_id, buf) =
            build_tls_v2_frame(&obf_key, &mut server, rec.clone(), &MEMBER_SIGN_PRIV, 0);
        let classified = classify_register_v2(&buf, &obf_key, &mut server, &conn_id, 0);
        match classified {
            Classify::Upgrade {
                node,
                reply,
                network,
                ..
            } => {
                assert_eq!(node, rec.node_id);
                assert_eq!(network, Some(rec.cert.network_id));
                let len = usize::from(u16::from_be_bytes([reply[0], reply[1]]));
                let (ptype, body) = yip_obf::deobfuscate(&obf_key, &reply[2..2 + len]).unwrap();
                assert_eq!(ptype, yip_obf::RDV_TYPE);
                assert_eq!(decode(&body), Some(Message::RegisterSigned { record: rec }));
            }
            _ => panic!("valid RegisterSignedV2 must upgrade in rooted mode"),
        }
    }

    /// A tunnel registers once, when it opens, so the relay must remember that
    /// registration for as long as a copy of it would verify: a member who
    /// has the record could otherwise take the tunnel over a minute later.
    #[test]
    fn a_signed_registration_cannot_be_replayed_while_it_still_verifies() {
        const MEMBER_SIGN_PRIV: [u8; 32] = [0x43; 32];
        let (ca_pub, net_id, rec, _) = valid_registration();
        let mut server = RendezvousServer::new_with_roots(0, vec![ca_pub], net_id);
        let key = yip_obf::derive_key(&[4u8; 32]);
        let (seq_secs, node) = (rec.seq / 1000, rec.node_id);
        // Signed 299 s ahead of the relay's clock, so it verifies longest.
        let start = seq_secs - 299;
        let mut at = |secs: u64| {
            server.sweep(secs * 1000);
            let (conn_id, frame) = build_tls_v2_frame(
                &key,
                &mut server,
                rec.clone(),
                &MEMBER_SIGN_PRIV,
                secs * 1000,
            );
            let c = classify_register_v2_at(
                &frame,
                &key,
                &mut server,
                &conn_id,
                secs * 1000,
                start + secs,
            );
            matches!(c, Classify::Upgrade { node: n, .. } if n == node)
        };
        assert!(at(0), "the member's own registration");
        for secs in [1, 59, 61, 300, 600, 658, 659, 661, 700] {
            assert!(!at(secs), "replayed after {secs} s");
        }
    }

    /// Another network's CA can certify any public key, so its member can
    /// present the same node id. That must not use up the real member's
    /// freshness and lock it out of the relay.
    #[test]
    fn another_networks_member_cannot_block_a_registration() {
        use yip_membership::record::{record_signing_body, sign};
        const MEMBER_SIGN_PRIV: [u8; 32] = [0x43; 32];
        let (ca_pub, net_id, rec, _) = valid_registration();
        const OTHER_NET: [u8; 16] = [8; 16];
        let mut impostor = rec.clone();
        impostor.cert.network_id = OTHER_NET;
        impostor.cert.ca_sig = sign(
            &yip_membership::cert::cert_signing_body(&impostor.cert),
            &[0x42; 32],
        );
        impostor.seq = rec.seq + 60_000;
        impostor.sig = sign(&record_signing_body(&impostor), &MEMBER_SIGN_PRIV);

        let roots = [(net_id, vec![ca_pub]), (OTHER_NET, vec![ca_pub])].into();
        let mut server = RendezvousServer::new_multi_network(0, roots, false);
        let key = yip_obf::derive_key(&[4u8; 32]);
        for record in [impostor, rec] {
            let network = record.cert.network_id;
            let (conn_id, buf) =
                build_tls_v2_frame(&key, &mut server, record, &MEMBER_SIGN_PRIV, 0);
            match classify_register_v2(&buf, &key, &mut server, &conn_id, 0) {
                Classify::Upgrade { network: got, .. } => assert_eq!(got, Some(network)),
                _ => panic!("network {network:02x?} was refused"),
            }
        }
    }

    #[test]
    fn classify_first_frame_rejects_unsigned_register_in_rooted_mode() {
        let (ca_pub, net_id, _, _) = valid_registration();
        let mut server = RendezvousServer::new_with_roots(0, vec![ca_pub], net_id);
        let obf_key = yip_obf::derive_key(&[4u8; 32]);
        let buf = frame_obf_message(
            &obf_key,
            &Message::Register {
                node: [1u8; 16],
                counter: 1,
            },
        );
        let classified = classify_first_frame(&buf, &obf_key, &mut server, 0);
        assert!(matches!(classified, Classify::Decoy));
    }

    #[test]
    fn classify_first_frame_rejects_forged_signed_record_in_rooted_mode() {
        const MEMBER_SIGN_PRIV: [u8; 32] = [0x43; 32];
        let (ca_pub, net_id, rec, _) = valid_registration();
        let obf_key = yip_obf::derive_key(&[4u8; 32]);

        // 1. Corrupted signature
        let mut forged_sig = rec.clone();
        forged_sig.sig[0] ^= 0xff;
        let mut server = RendezvousServer::new_with_roots(0, vec![ca_pub], net_id);
        let (conn_id, buf) =
            build_tls_v2_frame(&obf_key, &mut server, forged_sig, &MEMBER_SIGN_PRIV, 0);
        assert!(matches!(
            classify_register_v2(&buf, &obf_key, &mut server, &conn_id, 0),
            Classify::Decoy
        ));

        // 2. Untrusted CA
        let other_ca = [99u8; 32];
        let mut server2 = RendezvousServer::new_with_roots(0, vec![other_ca], net_id);
        let (conn_id2, buf2) =
            build_tls_v2_frame(&obf_key, &mut server2, rec.clone(), &MEMBER_SIGN_PRIV, 0);
        assert!(matches!(
            classify_register_v2(&buf2, &obf_key, &mut server2, &conn_id2, 0),
            Classify::Decoy
        ));

        // 3. Squatting node_id
        let mut squatting = rec.clone();
        squatting.node_id = [99u8; 16];
        let mut server3 = RendezvousServer::new_with_roots(0, vec![ca_pub], net_id);
        let (conn_id3, buf3) =
            build_tls_v2_frame(&obf_key, &mut server3, squatting, &MEMBER_SIGN_PRIV, 0);
        assert!(matches!(
            classify_register_v2(&buf3, &obf_key, &mut server3, &conn_id3, 0),
            Classify::Decoy
        ));

        // 4. Stale sequence number (past expiry window)
        let mut stale = rec.clone();
        stale.seq = 1; // 1 ms since epoch is decades in the past
        stale.sig = yip_membership::record::sign(
            &yip_membership::record::record_signing_body(&stale),
            &MEMBER_SIGN_PRIV,
        );
        let mut server4 = RendezvousServer::new_with_roots(0, vec![ca_pub], net_id);
        let (conn_id4, buf4) =
            build_tls_v2_frame(&obf_key, &mut server4, stale, &MEMBER_SIGN_PRIV, 0);
        assert!(matches!(
            classify_register_v2(&buf4, &obf_key, &mut server4, &conn_id4, 0),
            Classify::Decoy
        ));
    }

    #[test]
    fn rootless_valid_register_auth_upgrades() {
        let key = yip_obf::derive_key(b"test-obf-psk");
        let node = node_id(&[1u8; 32]);
        let counter = 100u64;
        let mac = yip_rendezvous::compute_register_auth_mac(&key, &node, counter);
        let mut s = RendezvousServer::new(0);

        let frame = crate::frame_obf(&key, &Message::RegisterAuth { node, counter, mac });
        let class = classify_first_frame_at(&frame, &key, &mut s, 1000, 1000);
        assert!(matches!(class, Classify::Upgrade { node: n, .. } if n == node));
    }

    #[test]
    fn rootless_bare_register_is_decoy() {
        let key = yip_obf::derive_key(b"test-obf-psk");
        let node = node_id(&[1u8; 32]);
        let mut s = RendezvousServer::new(0);

        // An unauthenticated bare Register must be rejected as Decoy in rootless mode (#64)
        let frame = crate::frame_obf(&key, &Message::Register { node, counter: 1 });
        let class = classify_first_frame_at(&frame, &key, &mut s, 1000, 1000);
        assert!(matches!(class, Classify::Decoy));
    }

    #[test]
    fn rootless_bad_mac_register_auth_is_decoy() {
        let key = yip_obf::derive_key(b"test-obf-psk");
        let node = node_id(&[1u8; 32]);
        let counter = 100u64;
        let bad_mac = [0xffu8; 16];
        let mut s = RendezvousServer::new(0);

        let frame = crate::frame_obf(
            &key,
            &Message::RegisterAuth {
                node,
                counter,
                mac: bad_mac,
            },
        );
        let class = classify_first_frame_at(&frame, &key, &mut s, 1000, 1000);
        assert!(matches!(class, Classify::Decoy));
    }

    #[test]
    fn rootless_random_probe_resistance() {
        let key = yip_obf::derive_key(b"test-obf-psk");
        let mut s = RendezvousServer::new(0);
        let mut rng = yip_obf::XorShift64::from_getrandom();

        for _ in 0..10_000 {
            let len = (rng.next_u64() % 200 + 10) as usize;
            let mut probe = vec![0u8; len];
            for b in &mut probe {
                *b = rng.next_u64() as u8;
            }
            let class = classify_first_frame_at(&probe, &key, &mut s, 1000, 1000);
            assert!(matches!(class, Classify::Decoy));
        }
    }

    #[test]
    fn rootless_replay_is_decoy() {
        let key = yip_obf::derive_key(b"test-obf-psk");
        let node = node_id(&[1u8; 32]);
        let counter = 100u64;
        let mac = yip_rendezvous::compute_register_auth_mac(&key, &node, counter);
        let mut s = RendezvousServer::new(0);

        let frame = crate::frame_obf(&key, &Message::RegisterAuth { node, counter, mac });
        let class1 = classify_first_frame_at(&frame, &key, &mut s, 1000, 1000);
        assert!(matches!(class1, Classify::Upgrade { node: n, .. } if n == node));

        let class2 = classify_first_frame_at(&frame, &key, &mut s, 1001, 1000);
        assert!(matches!(class2, Classify::Decoy));
    }

    #[test]
    fn ring_enforces_per_network_key_isolation_on_tls_register_v2() {
        use yip_membership::record::{record_signing_body, sign};
        use yip_rendezvous::obf_keys::ObfKeyRing;
        const MEMBER_SIGN_PRIV: [u8; 32] = [0x43; 32];
        let (ca_pub, net_a, rec_a, _) = valid_registration();
        const NET_B: [u8; 16] = [0xbb; 16];
        let mut rec_b = rec_a.clone();
        rec_b.cert.network_id = NET_B;
        rec_b.cert.ca_sig = sign(
            &yip_membership::cert::cert_signing_body(&rec_b.cert),
            &[0x42; 32],
        );
        rec_b.seq = rec_a.seq + 60_000;
        rec_b.sig = sign(&record_signing_body(&rec_b), &MEMBER_SIGN_PRIV);

        let key_a = yip_obf::derive_key(&[0xaa; 32]);
        let key_b = yip_obf::derive_key(&[0xbb; 32]);
        let mut ring = ObfKeyRing::new(None);
        ring.set_network_keys(net_a, vec![key_a]);
        ring.set_network_keys(NET_B, vec![key_b]);

        let roots = [(net_a, vec![ca_pub]), (NET_B, vec![ca_pub])].into();
        let mut server = RendezvousServer::new_multi_network(0, roots, false);

        // Network A member speaking under network B's key must be rejected as Decoy.
        let req_b = frame_obf_message(&key_b, &Message::RegChallengeReq);
        let Classify::Challenge {
            reply: ch_reply,
            conn_id,
            obf_key: ch_key,
        } = classify_first_frame_ring_at(&req_b, &mut ring, &mut server, 0, rec_a.seq / 1000)
        else {
            panic!("expected challenge under key_b");
        };
        assert_eq!(ch_key, key_b);
        let len = usize::from(u16::from_be_bytes([ch_reply[0], ch_reply[1]]));
        let (_, body) = yip_obf::deobfuscate(&key_b, &ch_reply[2..2 + len]).unwrap();
        let Some(Message::RegChallenge {
            relay_id,
            transport,
            nonce,
        }) = decode(&body)
        else {
            panic!("expected RegChallenge");
        };
        let reg_sig_wrong = yip_rendezvous::sign_reg_v2(
            &MEMBER_SIGN_PRIV,
            &relay_id,
            transport,
            &nonce,
            &rec_a.node_id,
            rec_a.seq,
        );
        let frame_wrong = frame_obf_message(
            &key_b,
            &Message::RegisterSignedV2 {
                record: Box::new(rec_a.clone()),
                relay_id,
                transport,
                nonce,
                reg_sig: reg_sig_wrong,
            },
        );
        assert!(
            matches!(
                classify_register_v2_ring_at(
                    &frame_wrong,
                    &key_b,
                    &ring,
                    &mut server,
                    &conn_id,
                    1,
                    rec_a.seq / 1000,
                ),
                Classify::Decoy
            ),
            "network A member must not upgrade under network B's obfuscation key"
        );

        // Network A member speaking under network A's own key upgrades with key_a.
        let req_a = frame_obf_message(&key_a, &Message::RegChallengeReq);
        let Classify::Challenge {
            reply: ch_reply_a,
            conn_id: conn_id_a,
            obf_key: ch_key_a,
        } = classify_first_frame_ring_at(&req_a, &mut ring, &mut server, 2, rec_a.seq / 1000)
        else {
            panic!("expected challenge under key_a");
        };
        assert_eq!(ch_key_a, key_a);
        let len_a = usize::from(u16::from_be_bytes([ch_reply_a[0], ch_reply_a[1]]));
        let (_, body_a) = yip_obf::deobfuscate(&key_a, &ch_reply_a[2..2 + len_a]).unwrap();
        let Some(Message::RegChallenge {
            relay_id: rid_a,
            transport: tr_a,
            nonce: nonce_a,
        }) = decode(&body_a)
        else {
            panic!("expected RegChallenge");
        };
        let reg_sig_ok = yip_rendezvous::sign_reg_v2(
            &MEMBER_SIGN_PRIV,
            &rid_a,
            tr_a,
            &nonce_a,
            &rec_a.node_id,
            rec_a.seq,
        );
        let frame_ok = frame_obf_message(
            &key_a,
            &Message::RegisterSignedV2 {
                record: Box::new(rec_a.clone()),
                relay_id: rid_a,
                transport: tr_a,
                nonce: nonce_a,
                reg_sig: reg_sig_ok,
            },
        );
        assert!(matches!(
            classify_register_v2_ring_at(
                &frame_ok,
                &key_a,
                &ring,
                &mut server,
                &conn_id_a,
                3,
                rec_a.seq / 1000,
            ),
            Classify::Upgrade {
                network: Some(n),
                obf_key: k,
                ..
            } if n == net_a && k == key_a
        ));
    }
}
