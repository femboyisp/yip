//! The upgraded-client pump for a TLS-connected relay peer (3c.3): register a
//! delivery channel by NodeId, then read framed obf messages and route
//! RelaySend to the destination's TLS channel.
use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
#[cfg(test)]
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use yip_rendezvous::{decode, Message, NodeId};

use crate::tls_front::{TlsFrontCfg, TunnelRoute};
use crate::TLS_FRAME_CAP;

const CHANNEL_DEPTH: usize = 64;

/// Per-connection token bucket rate limiter to prevent TLS frame flooding (#65).
#[derive(Debug)]
pub(crate) struct FrameRateLimiter {
    capacity: f64,
    tokens: f64,
    replenish_rate: f64,
    last_update: std::time::Instant,
    violations: u32,
}

impl FrameRateLimiter {
    pub(crate) fn new(capacity: f64, replenish_rate: f64) -> Self {
        Self {
            capacity,
            tokens: capacity,
            replenish_rate,
            last_update: std::time::Instant::now(),
            violations: 0,
        }
    }

    pub(crate) fn acquire(&mut self, cost: f64, now: std::time::Instant) -> bool {
        let elapsed = now.saturating_duration_since(self.last_update);
        self.last_update = now;
        self.tokens =
            (self.tokens + elapsed.as_secs_f64() * self.replenish_rate).min(self.capacity);
        if self.tokens >= cost {
            self.tokens -= cost;
            true
        } else {
            false
        }
    }
}

impl Default for FrameRateLimiter {
    fn default() -> Self {
        Self::new(1000.0, 250.0)
    }
}

/// Drive one upgraded TLS connection to completion: register `node`'s
/// delivery channel, then pump reads/writes until the peer disconnects or a
/// malformed frame is seen (fail-closed teardown). `prefix` carries any bytes
/// already read past the first (Register) frame during classification — a
/// pipelined second frame in the same TLS read must not be lost.
pub async fn run_tunnel<St>(
    mut stream: St,
    cfg: Arc<TlsFrontCfg>,
    node: NodeId,
    network: Option<[u8; 16]>,
    obf_key: [u8; 16],
    prefix: Vec<u8>,
) where
    St: AsyncRead + AsyncWrite + Unpin + Send,
{
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(CHANNEL_DEPTH);
    // The routes map holds the only `Sender`: if this entry is replaced (the
    // node reconnected) or removed (its network was dropped), `rx` closes and
    // this tunnel ends. `route_id` identifies our entry at exit.
    let route = TunnelRoute::new(tx, obf_key);
    let route_id = route.id;
    cfg.routes.lock().await.insert((network, node), route);

    let mut limiter = FrameRateLimiter::default();
    let mut read_buf = prefix;
    // Drain any complete frame(s) already sitting in the prefix before ever
    // touching the socket — a client that pipelines Register + RelaySend in
    // one TLS write must not have the second frame silently dropped.
    let mut ok = drain_frames(&mut read_buf, &cfg, network, &obf_key, &mut limiter).await;

    let mut chunk = [0u8; 4096];
    while ok {
        tokio::select! {
            // Deliveries destined for THIS peer (framed already).
            frame = rx.recv() => match frame {
                Some(frame) => {
                    if stream.write_all(&frame).await.is_err() { break; }
                }
                // Every sender is gone: the route was removed (e.g. its
                // network was dropped from the relay). Close the tunnel.
                None => break,
            },
            r = stream.read(&mut chunk) => match r {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    read_buf.extend_from_slice(&chunk[..n]);
                    ok = drain_frames(&mut read_buf, &cfg, network, &obf_key, &mut limiter).await;
                }
            },
        }
    }
    // Only remove the route if it's still ours: if `node` reconnected while
    // this task was unwinding, a newer `run_tunnel` task has already
    // overwritten the map entry with its own sender, and removing it here
    // would black-hole all future deliveries to `node` until it reconnects
    // again.
    let mut routes = cfg.routes.lock().await;
    if routes
        .get(&(network, node))
        .is_some_and(|cur| cur.id == route_id)
    {
        routes.remove(&(network, node));
    }
}

/// Parse and act on every complete `[u16 len][obf Message]` frame in `buf`.
/// Returns false on a fail-closed condition (malformed frame ⇒ tear down).
async fn drain_frames(
    buf: &mut Vec<u8>,
    cfg: &TlsFrontCfg,
    self_network: Option<[u8; 16]>,
    obf_key: &[u8; 16],
    limiter: &mut FrameRateLimiter,
) -> bool {
    loop {
        if buf.len() < 2 {
            return true;
        }
        let len = usize::from(u16::from_be_bytes([buf[0], buf[1]]));
        if len == 0 || len > TLS_FRAME_CAP {
            return false;
        }
        if buf.len() < 2 + len {
            return true;
        }
        let env: Vec<u8> = buf[2..2 + len].to_vec();
        buf.drain(..2 + len);
        let Some((pt, body)) = yip_obf::deobfuscate(obf_key, &env) else {
            return false;
        };
        if pt != yip_obf::RDV_TYPE {
            return false;
        }
        let Some(msg) = decode(&body) else {
            return false;
        };
        if !limiter.acquire(1.0, std::time::Instant::now()) {
            limiter.violations = limiter.violations.saturating_add(1);
            if limiter.violations > 2000 {
                return false; // sustained abuse fail-closed disconnect
            }
            continue; // drop throttled frame
        }
        limiter.violations = 0;
        route(msg, cfg, self_network).await;
    }
}

/// Route one decoded message from a TLS-connected peer in `self_network`.
/// Relays only reach a destination in the same network (or, rootless, a
/// destination that is also rootless).
async fn route(msg: Message, cfg: &TlsFrontCfg, self_network: Option<[u8; 16]>) {
    if let Message::RelaySend { dst, payload, src } = msg {
        let deliver = Message::RelayDeliver { src, payload };
        // Prefer a TLS-connected destination; the framed delivery goes on its
        // channel. (UDP-connected destinations are served by the UDP task via
        // the shared RendezvousServer; a future refinement can bridge here.)
        let target = cfg
            .routes
            .lock()
            .await
            .get(&(self_network, dst))
            .map(|r| (r.tx.clone(), r.obf_key));
        if let Some((tx, dst_obf_key)) = target {
            let frame = crate::frame_obf(&dst_obf_key, &deliver);
            // Best-effort, non-blocking delivery — matches the UDP path's
            // drop-on-full/errored `send_to`. This is a blind relay; the
            // inner Noise/ARQ session handles loss. Blocking here (`.send`)
            // would park this task's OWN read loop (both ends of `select!`
            // live in the caller) whenever the destination's channel is
            // full, and if A and B relay to each other simultaneously that
            // is a mutual deadlock (I2, reproduced in review) — `try_send`
            // is drop-on-full/closed and can never wedge.
            let _ = tx.try_send(frame);
            // Count this hop on the SAME `forwarded` counter the UDP path's
            // `RendezvousServer::handle` increments — but via the lock-free
            // shared handle (`cfg.forwarded` is the identical `Arc<AtomicU64>`
            // as the server's own `forwarded`), so a relayed frame no longer
            // takes the global `server` mutex just to bump a `u64` (#68). This
            // path never calls `handle` at all, so without this the TLS-relay
            // hop would be invisible to `forwarded_count`.
            cfg.forwarded
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }
    // Register refreshes and other control messages on an established tunnel
    // are handled by the shared state machine in a later refinement; 3c.3's
    // money path is RelaySend A->B over TLS.
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::time::Instant;
    use tokio::sync::Mutex;
    use yip_rendezvous::{node_id, RendezvousServer};

    fn framed(obf_key: &[u8; 16], msg: &Message) -> Vec<u8> {
        crate::frame_obf(obf_key, msg)
    }

    fn test_cfg(obf_key: [u8; 16]) -> Arc<TlsFrontCfg> {
        // Extract the shared forward-count handle from the SAME server before
        // wrapping it in the mutex, so `cfg.forwarded` and the server's inner
        // `forwarded` are one allocation (#68) — this is exactly the property
        // `pipelined_prefix_frame_is_routed` asserts (a TLS route bumps
        // `cfg.forwarded`, and `server.forwarded_count()` must observe it).
        let server = RendezvousServer::new(0);
        let forwarded = server.forwarded_handle();
        Arc::new(TlsFrontCfg {
            server: Arc::new(Mutex::new(server)),
            obf_keys: crate::tls_front::shared_obf_keys(Some(obf_key)),
            decoy: None,
            base: Instant::now(),
            routes: Arc::new(Mutex::new(HashMap::new())),
            reality: None,
            max_conns: 1024,
            forwarded,
        })
    }

    /// A `RelaySend` fully contained in a `prefix` buffer handed to
    /// `run_tunnel` (i.e. bytes read past the classifying Register frame in
    /// the same TLS read) must still be routed — the pipelined-frame fix
    /// (F2). Drives `drain_frames` directly against a pre-registered
    /// destination channel, since that is the function `run_tunnel` seeds
    /// with `prefix` before ever touching the socket.
    #[tokio::test]
    async fn pipelined_prefix_frame_is_routed() {
        let key = yip_obf::derive_key(&[1u8; 32]);
        let cfg = test_cfg(key);
        let a = node_id(&[10u8; 32]);
        let b = node_id(&[11u8; 32]);

        // Register B's delivery channel as run_tunnel would on upgrade.
        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(CHANNEL_DEPTH);
        cfg.routes
            .lock()
            .await
            .insert((None, b), TunnelRoute::new(tx, key));

        // A's RelaySend, pre-framed, sitting in the "prefix" buffer.
        let mut prefix = framed(
            &key,
            &Message::RelaySend {
                src: a,
                dst: b,
                payload: b"hello".to_vec(),
            },
        );
        let mut limiter = FrameRateLimiter::default();
        assert!(drain_frames(&mut prefix, &cfg, None, &key, &mut limiter).await);
        assert!(prefix.is_empty(), "the complete frame must be consumed");

        let got_frame = rx.try_recv().expect("B's channel got a delivery");
        let (pt, body) = yip_obf::deobfuscate(&key, &got_frame[2..]).unwrap();
        assert_eq!(pt, yip_obf::RDV_TYPE);
        assert_eq!(
            decode(&body),
            Some(Message::RelayDeliver {
                src: a,
                payload: b"hello".to_vec(),
            })
        );
        // The TLS-tunnel relay path must be visible on the SAME shared
        // counter the UDP path's `RendezvousServer::handle` increments —
        // `route` never calls `handle` at all, so without an explicit
        // `record_relay_forward` call this would silently stay 0 forever
        // (the bug the netns money test caught: `relay-forwarded=0` even
        // while a TLS-relayed ping succeeded).
        assert_eq!(
            cfg.server.lock().await.forwarded_count(),
            1,
            "a TLS-tunnel relay hop must be counted on the shared forwarded_count"
        );
    }

    #[test]
    fn rate_limiter_permits_burst_and_throttles_excess() {
        let now = Instant::now();
        let mut limiter = FrameRateLimiter::new(1000.0, 250.0);

        // Burst of 1,000 frames should all succeed
        for _ in 0..1000 {
            assert!(limiter.acquire(1.0, now));
        }

        // 1001st frame without time elapsed must fail
        assert!(!limiter.acquire(1.0, now));

        // After 1 second, 250 tokens replenished
        let later = now + std::time::Duration::from_secs(1);
        for _ in 0..250 {
            assert!(limiter.acquire(1.0, later));
        }
        assert!(!limiter.acquire(1.0, later));
    }

    #[tokio::test]
    async fn drain_frames_throttles_excess_relay_sends() {
        let key = yip_obf::derive_key(&[1u8; 32]);
        let cfg = test_cfg(key);
        let a = node_id(&[10u8; 32]);
        let b = node_id(&[11u8; 32]);

        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(2000);
        cfg.routes
            .lock()
            .await
            .insert((None, b), TunnelRoute::new(tx, key));

        // Test with 0 replenish rate to test exact quota enforcement deterministically under high CPU load
        let mut limiter = FrameRateLimiter::new(1000.0, 0.0);
        let mut buf = Vec::new();
        // Frame 1,200 RelaySend messages into the buffer
        let msg = Message::RelaySend {
            src: a,
            dst: b,
            payload: b"spam".to_vec(),
        };
        let frame = framed(&key, &msg);
        for _ in 0..1200 {
            buf.extend_from_slice(&frame);
        }

        let ok = drain_frames(&mut buf, &cfg, None, &key, &mut limiter).await;
        assert!(
            ok,
            "drain_frames should not fail-closed on first 200 excess frames"
        );

        let mut count = 0;
        while rx.try_recv().is_ok() {
            count += 1;
        }
        assert_eq!(count, 1000, "only capacity quota should be routed");
        assert_eq!(limiter.violations, 200);
    }

    #[tokio::test]
    async fn drain_frames_disconnects_on_sustained_abuse() {
        let key = yip_obf::derive_key(&[1u8; 32]);
        let cfg = test_cfg(key);
        let a = node_id(&[10u8; 32]);
        let b = node_id(&[11u8; 32]);

        let (tx, _rx) = mpsc::channel::<Vec<u8>>(4000);
        cfg.routes
            .lock()
            .await
            .insert((None, b), TunnelRoute::new(tx, key));

        // FrameRateLimiter with no replenishment so violations accumulate deterministically
        let mut limiter = FrameRateLimiter::new(100.0, 0.0);
        let mut buf = Vec::new();
        // 100 capacity + 2001 violations = 2101 frames
        let msg = Message::RelaySend {
            src: a,
            dst: b,
            payload: b"flood".to_vec(),
        };
        let frame = framed(&key, &msg);
        for _ in 0..2102 {
            buf.extend_from_slice(&frame);
        }

        let ok = drain_frames(&mut buf, &cfg, None, &key, &mut limiter).await;
        assert!(
            !ok,
            "sustained abuse (>2000 violations) must fail-closed disconnect"
        );
    }

    /// Reconnect race (Fix 2): node X registers (tx1), then reconnects and
    /// registers again (tx2) before the old task's exit-removal runs. The
    /// old task's `same_channel`-guarded removal must NOT evict the newer
    /// registration — X's route must still resolve to tx2 afterward.
    #[tokio::test]
    async fn reconnect_does_not_evict_newer_route() {
        let cfg = test_cfg(yip_obf::derive_key(&[3u8; 32]));
        let x = node_id(&[30u8; 32]);

        let (tx1, _rx1) = mpsc::channel::<Vec<u8>>(CHANNEL_DEPTH);
        let tx1_id = tx1.clone();
        cfg.routes
            .lock()
            .await
            .insert((None, x), TunnelRoute::new(tx1, [0u8; 16]));

        // X reconnects: a new task registers a fresh sender, overwriting the
        // map entry before the old task's exit path runs.
        let (tx2, _rx2) = mpsc::channel::<Vec<u8>>(CHANNEL_DEPTH);
        cfg.routes
            .lock()
            .await
            .insert((None, x), TunnelRoute::new(tx2.clone(), [0u8; 16]));

        // Simulate the OLD task's exit-removal logic: only remove if the map
        // still holds *our* sender.
        {
            let mut routes = cfg.routes.lock().await;
            if routes
                .get(&(None, x))
                .is_some_and(|cur| cur.tx.same_channel(&tx1_id))
            {
                routes.remove(&(None, x));
            }
        }

        let routes = cfg.routes.lock().await;
        let current = routes
            .get(&(None, x))
            .expect("newer registration must survive");
        assert!(
            current.tx.same_channel(&tx2),
            "route for X must still point at the newer sender (tx2), not be evicted by the stale task"
        );
    }

    /// End-to-end: two TLS clients connect to the real front, each registers,
    /// then A sends a framed `RelaySend { dst: B }` and B reads back a framed
    /// `RelayDeliver { src: A }` carrying the same payload — the money path
    /// this task implements.
    #[tokio::test]
    async fn relay_over_tls() {
        let key = yip_obf::derive_key(&[2u8; 32]);
        let a = node_id(&[20u8; 32]);
        let b = node_id(&[21u8; 32]);

        let dir = crate::tls_front::unique_tmp_dir("tunnel");
        let (cert, key_path) = crate::tls_front::write_self_signed(&dir);
        let acceptor = Arc::new(crate::tls_front::build_acceptor(&cert, &key_path).unwrap());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let cfg = test_cfg(key);
        // No decoy needed: both clients send a fresh Register, so every
        // connection upgrades.
        tokio::spawn(crate::tls_front::run_tls_front(listener, acceptor, cfg));

        async fn connect(addr: std::net::SocketAddr) -> tokio_boring::SslStream<TcpStream> {
            let tcp = TcpStream::connect(addr).await.unwrap();
            let connector = crate::tls_front::build_test_client_connector();
            let config = connector.configure().unwrap();
            tokio_boring::connect(config, "relay.test", tcp)
                .await
                .expect("client TLS handshake completes")
        }

        let mut client_a = connect(addr).await;
        let mut client_b = connect(addr).await;

        // Each registers with a fresh counter to upgrade into the tunnel.
        let mac_a = yip_rendezvous::compute_register_auth_mac(&key, &a, 1);
        let mac_b = yip_rendezvous::compute_register_auth_mac(&key, &b, 1);
        client_a
            .write_all(&framed(
                &key,
                &Message::RegisterAuth {
                    node: a,
                    counter: 1,
                    mac: mac_a,
                },
            ))
            .await
            .unwrap();
        client_b
            .write_all(&framed(
                &key,
                &Message::RegisterAuth {
                    node: b,
                    counter: 1,
                    mac: mac_b,
                },
            ))
            .await
            .unwrap();

        // Consume each client's Register-ack reply before proceeding.
        let mut ack = [0u8; 256];
        let _ = client_a.read(&mut ack).await.unwrap();
        let _ = client_b.read(&mut ack).await.unwrap();

        // A relays a payload to B.
        client_a
            .write_all(&framed(
                &key,
                &Message::RelaySend {
                    src: a,
                    dst: b,
                    payload: b"hello".to_vec(),
                },
            ))
            .await
            .unwrap();

        // B reads the framed RelayDeliver.
        let mut buf = Vec::new();
        let mut chunk = [0u8; 512];
        loop {
            let n = client_b.read(&mut chunk).await.unwrap();
            assert!(n > 0, "connection closed before a full frame arrived");
            buf.extend_from_slice(&chunk[..n]);
            if buf.len() >= 2 {
                let len = usize::from(u16::from_be_bytes([buf[0], buf[1]]));
                if buf.len() >= 2 + len {
                    break;
                }
            }
        }
        let len = usize::from(u16::from_be_bytes([buf[0], buf[1]]));
        let env = &buf[2..2 + len];
        let (pt, body) = yip_obf::deobfuscate(&key, env).expect("valid obf envelope");
        assert_eq!(pt, yip_obf::RDV_TYPE);
        assert_eq!(
            decode(&body),
            Some(Message::RelayDeliver {
                src: a,
                payload: b"hello".to_vec(),
            }),
            "B must receive A's relayed payload"
        );
    }

    /// #382: a TLS peer in one network cannot relay to a TLS peer in
    /// another, while same-network relays still go through.
    #[tokio::test]
    async fn tls_relay_never_crosses_networks() {
        let key = yip_obf::derive_key(&[9u8; 32]);
        let cfg = test_cfg(key);
        let (net_a, net_b) = ([0xaa; 16], [0xbb; 16]);
        let (dst_a, dst_b) = (node_id(&[1u8; 32]), node_id(&[2u8; 32]));
        let (tx_a, mut rx_a) = mpsc::channel(4);
        let (tx_b, mut rx_b) = mpsc::channel(4);
        cfg.routes
            .lock()
            .await
            .insert((Some(net_a), dst_a), TunnelRoute::new(tx_a, key));
        cfg.routes
            .lock()
            .await
            .insert((Some(net_b), dst_b), TunnelRoute::new(tx_b, key));

        let send = |dst| Message::RelaySend {
            src: node_id(&[3u8; 32]),
            dst,
            payload: vec![7],
        };
        route(send(dst_a), &cfg, Some(net_a)).await;
        route(send(dst_b), &cfg, Some(net_a)).await;
        route(send(dst_a), &cfg, None).await;

        assert!(rx_a.try_recv().is_ok(), "same-network relay is delivered");
        assert!(
            rx_a.try_recv().is_err(),
            "a rootless sender cannot reach a mesh peer"
        );
        assert!(rx_b.try_recv().is_err(), "cross-network relay is dropped");
        assert_eq!(cfg.forwarded.load(std::sync::atomic::Ordering::Relaxed), 1);

        // Network B registering the same node id gets its own route; A's
        // route (and tunnel) for that id is untouched.
        let (tx_b2, mut rx_b2) = mpsc::channel(4);
        cfg.routes
            .lock()
            .await
            .insert((Some(net_b), dst_a), TunnelRoute::new(tx_b2, key));
        route(send(dst_a), &cfg, Some(net_a)).await;
        route(send(dst_a), &cfg, Some(net_b)).await;
        assert!(rx_a.try_recv().is_ok(), "A's member still reaches A's node");
        assert!(rx_b2.try_recv().is_ok(), "B's member reaches B's node");
    }

    #[tokio::test]
    async fn tls_relay_wraps_delivery_under_destination_members_own_key() {
        let key_primary = yip_obf::derive_key(&[0x11; 32]);
        let key_grace = yip_obf::derive_key(&[0x22; 32]);
        let cfg = test_cfg(key_primary);
        let net_a = [0xaa; 16];
        let src = node_id(&[1u8; 32]);
        let dst = node_id(&[2u8; 32]);
        let (tx_dst, mut rx_dst) = mpsc::channel(4);
        // Destination registered under the grace key during rotation.
        cfg.routes
            .lock()
            .await
            .insert((Some(net_a), dst), TunnelRoute::new(tx_dst, key_grace));

        route(
            Message::RelaySend {
                src,
                dst,
                payload: vec![42, 43],
            },
            &cfg,
            Some(net_a),
        )
        .await;

        let frame = rx_dst.try_recv().expect("delivery queued");
        let len = usize::from(u16::from_be_bytes([frame[0], frame[1]]));
        let env = &frame[2..2 + len];
        assert!(yip_obf::deobfuscate(&key_primary, env).is_none());
        let (pt, body) = yip_obf::deobfuscate(&key_grace, env).expect("encrypted under dst key");
        assert_eq!(pt, yip_obf::RDV_TYPE);
        assert_eq!(
            decode(&body),
            Some(Message::RelayDeliver {
                src,
                payload: vec![42, 43],
            })
        );
    }
}
