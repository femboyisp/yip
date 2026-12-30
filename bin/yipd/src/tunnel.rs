//! The yipd tunnel: binds a UDP socket, creates the TUN/TAP device, then
//! drives the data loop via a single-threaded epoll `PollDriver` (or
//! `UringDriver`, or with `pipeline = on` the threaded
//! [`yip_io::pipeline::run_pipeline`]) backed by [`PeerManager`].
//!
//! # Architecture (Task 5)
//!
//! There is no pre-loop blocking handshake and no `sock.connect` — every
//! peer starts `Idle` and [`PeerManager`] brings it up lazily, in-loop, the
//! first time a TUN packet needs to reach it (or an incoming
//! `HandshakeInit` arrives first). See `peer_manager.rs`'s module doc for
//! the full routing/handshake design. [`PeerManager`] implements
//! [`yip_io::poll::Dispatch`] and is driven by [`yip_io::poll::run_poll`],
//! which multiplexes UDP and TUN I/O via `epoll` from a single OS thread —
//! there are no locks, no channels, and no per-packet heap allocation beyond
//! what each peer's `DataPlane` already preallocates.
//!
//! # conn_tag
//!
//! Each wire frame carries an 8-byte `conn_tag` that the receiver uses to
//! select the right session / decoder. Both peers derive it identically
//! from `auth_key || hp_key` (computed from the Noise channel binding) once
//! their handshake completes — see `dataplane::conn_tag_from_keys`. M7+ will
//! rotate the tag every epoch for unlinkability.
//!
//! # Feedback loop
//!
//! The loss-feedback Control packet and ARQ retransmit logic live entirely
//! inside each peer's `DataPlane::tick` and `DataPlane::on_udp_datagram`;
//! the epoll loop calls `tick` at least every 10 ms, which is within the
//! 30 ms feedback interval.

use std::io;
use std::net::{ToSocketAddrs, UdpSocket};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixDatagram;

use yip_device::{DeviceKind, TunTap};
use yip_io::set_socket_buffers;

use crate::config::{Config, PipelineMode};
use crate::mode::TunnelMode;
use crate::peer_manager::PeerManager;

// ── public entry point ────────────────────────────────────────────────────────

/// Default TUN MTU: 1500 B Ethernet minus the exact 100 B IPv6 raw-UDP wire overhead.
pub(crate) const DEFAULT_TUN_MTU: u32 = 1400;

/// Exact fixed raw-UDP wire overhead for a single-symbol (`K = 1`) data packet:
/// 1 B PacketType + 15 B yip-wire header + 8 B wire_counter + 4 B object_size
/// + 16 B ChaCha20-Poly1305 tag + 8 B SipHash-1-3 wire tag = 52 B UDP payload overhead.
pub(crate) const RAW_UDP_PAYLOAD_OVERHEAD: usize = 52;
/// Exact fixed outer IPv4 + UDP + yip raw wire overhead (`20 + 8 + 52 = 80 B`):
/// a direct route's `margin` (#558).
pub(crate) const IPV4_WIRE_OVERHEAD: usize = 20 + 8 + RAW_UDP_PAYLOAD_OVERHEAD;
/// Exact fixed outer IPv6 + UDP + yip raw wire overhead (`40 + 8 + 52 = 100 B`).
pub(crate) const IPV6_WIRE_OVERHEAD: usize = 40 + 8 + RAW_UDP_PAYLOAD_OVERHEAD;

/// Why `pipeline = on` (or `auto`) keeps a raw-UDP, single-shard daemon on
/// `run_poll`, or `None` when the pipeline supports `config`. The pipeline
/// schedules `tick` differently from `run_poll`, so features that time egress
/// from it (scheduled junk and cover traffic) or drive the control plane
/// through it (obfuscation, rendezvous/relay/hole punching, mesh membership)
/// stay on today's loop.
fn pipeline_unsupported_reason(config: &Config) -> Option<&'static str> {
    if config.obf_psk.is_some() {
        Some("obf_psk")
    } else if config.rendezvous.is_some() {
        Some("rendezvous")
    } else if config.control_url.is_some() && !config.ca_public.is_empty() {
        // The controller may hand a CA-mesh node relays at any time (#386).
        Some("controller-assigned relays")
    } else if config.cert.is_some() {
        Some("mesh membership")
    } else if config.cover_traffic_ms.is_some() {
        Some("cover_traffic_ms")
    } else if config.traffic_defense.preset != yip_obf::TrafficDefensePreset::Off
        || config.traffic_defense.cover_interval_ms.is_some()
        || config.traffic_defense.jitter_max_ms != 0
        || config.traffic_defense.daita_profile != yip_obf::DaitaProfile::Off
    {
        Some("traffic_defense")
    } else {
        None
    }
}

/// Say once that `pipeline = on` does not apply to the path `config` takes
/// (`reason`), which keeps running `fallback`. Silent for `off` and `auto`.
fn note_pipeline_unsupported(config: &Config, reason: &str, fallback: &str) {
    if config.pipeline == PipelineMode::On {
        eprintln!("yipd: note: pipeline: not supported with {reason}, using {fallback}");
    }
}

/// Whether the TUN device is opened with `IFF_VNET_HDR` (kernel GSO/GRO):
/// only for the poll driver, as the uring driver and the QUIC pump have no
/// `virtio_net_hdr` framing.
fn wants_vnet_hdr(use_uring: bool, transport: crate::config::TransportMode) -> bool {
    !use_uring && transport != crate::config::TransportMode::Quic
}

/// Whether the io_uring driver runs: asked for (`driver=uring` or
/// `YIP_USE_URING`) and available on this kernel. Otherwise the poll driver.
fn uses_uring(asked: bool, available: bool) -> bool {
    asked && available
}

fn should_use_sharded(config: &Config, is_relay_tls_or_reality: bool) -> bool {
    config.transport == crate::config::TransportMode::RawUdp
        && !is_relay_tls_or_reality
        && (config.xdp || config.shards > 1)
}

fn should_use_pipeline(config: &Config, use_uring: bool) -> bool {
    !use_uring
        && matches!(config.pipeline, PipelineMode::On | PipelineMode::Auto)
        && match pipeline_unsupported_reason(config) {
            Some(reason) => {
                note_pipeline_unsupported(config, reason, "the poll loop");
                false
            }
            None => true,
        }
}
/// A configured relay's id (#386): its config value (`ip:port`,
/// `host:port`, `tls://host:port`, `reality://host:port`), the same form for
/// the primary and the secondary.
pub(crate) fn relay_id(r: &crate::config::Rendezvous) -> String {
    match r {
        crate::config::Rendezvous::Udp(addr) => addr.to_string(),
        crate::config::Rendezvous::HostUdp { host, port } => format!("{host}:{port}"),
        crate::config::Rendezvous::Tls { host, port } => format!("tls://{host}:{port}"),
        crate::config::Rendezvous::Reality { host, port, .. } => {
            format!("reality://{host}:{port}")
        }
    }
}

/// The addresses `rendezvous=` and `rendezvous_secondary=` resolve to
/// (#455). Resolved once at start ([`resolve_relays`]) and handed to every
/// shard, so round-robin DNS cannot give two shards different relays.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct RelayAddrs {
    pub primary: Option<std::net::SocketAddr>,
    pub secondary: Option<std::net::SocketAddr>,
}

/// The host of a configured relay, a name or an address.
fn relay_host(r: &crate::config::Rendezvous) -> String {
    use crate::config::Rendezvous;
    match r {
        Rendezvous::Udp(addr) => addr.ip().to_string(),
        Rendezvous::HostUdp { host, .. }
        | Rendezvous::Tls { host, .. }
        | Rendezvous::Reality { host, .. } => host.clone(),
    }
}

/// Where the `known` address cache is persisted (#573): beside
/// `control_state=` when configured, else `/run/yipd/known-<dev>.json` when
/// `require_exit=true` so static hostname relays survive `SIGKILL`.
pub(crate) fn known_addrs_path(config: &Config) -> Option<std::path::PathBuf> {
    if let Some(state) = &config.control_state {
        return Some(crate::ctrl_state::addrs_path(state));
    }
    if config.require_exit {
        let dev: String = config
            .device
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        return Some(std::path::PathBuf::from(format!(
            "/run/yipd/known-{dev}.json"
        )));
    }
    None
}

/// [`resolve_relays_with`] over the system resolver (its first address), or
/// what an earlier run knew: after a crash the resolver may be out of reach
/// until the tunnel is up again (#573).
pub(crate) fn resolve_relays(config: &Config) -> io::Result<RelayAddrs> {
    if let Some(path) = known_addrs_path(config) {
        crate::known::open(path);
    }
    for r in config.rendezvous.iter().chain(&config.rendezvous_secondary) {
        crate::known::need(crate::known::Role::Relay, &relay_host(r));
    }
    let look_up = || {
        resolve_relays_with(config, &|host: &str, port: u16| {
            let found = (host, port).to_socket_addrs().map(Iterator::collect);
            let addrs = crate::known::or_last_known(host, port, found)?;
            Ok(addrs.into_iter().next())
        })
    };
    // A yipd that was killed with an exit up, or with `require_exit`, can have
    // left the host unable to look anything up. Not done before a lookup has
    // failed: until then, what is left keeps blocking.
    again_if_cleared(look_up, || {
        let mut ip = crate::ctrl_routes::IpCommand::default();
        let done = crate::ctrl_routes::take_out_leftover(&mut ip, &config.device);
        if let Ok(true) = done {
            eprintln!("yipd: took out what an earlier yipd left of an exit, to look up the relays");
        }
        done.unwrap_or(false)
    })
}

/// `look_up`, and once more if it failed and `clear` found something in its way.
fn again_if_cleared<T>(
    look_up: impl Fn() -> io::Result<T>,
    clear: impl FnOnce() -> bool,
) -> io::Result<T> {
    look_up().or_else(|e| if clear() { look_up() } else { Err(e) })
}

/// Resolve `config`'s relays, each `host:port` once with `resolve` (`None`:
/// no address, an error). `ip:port` entries need no lookup.
pub(crate) fn resolve_relays_with(
    config: &Config,
    resolve: &dyn Fn(&str, u16) -> io::Result<Option<std::net::SocketAddr>>,
) -> io::Result<RelayAddrs> {
    use crate::config::Rendezvous;
    let lookup = |what: &str, host: &str, port: u16| -> io::Result<std::net::SocketAddr> {
        resolve(host, port)?.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("{what} {host}:{port} resolved to no addresses"),
            )
        })
    };
    let primary = match &config.rendezvous {
        None => None,
        Some(Rendezvous::Udp(addr)) => Some(*addr),
        Some(Rendezvous::HostUdp { host, port }) => Some(lookup("rendezvous host", host, *port)?),
        Some(Rendezvous::Tls { host, port } | Rendezvous::Reality { host, port, .. }) => {
            Some(lookup("rendezvous relay", host, *port)?)
        }
    };
    // The secondary is UDP only (config load rejects anything else).
    let secondary = match &config.rendezvous_secondary {
        Some(Rendezvous::Udp(addr)) => Some(*addr),
        Some(Rendezvous::HostUdp { host, port }) => {
            Some(lookup("rendezvous_secondary host", host, *port)?)
        }
        _ => None,
    };
    Ok(RelayAddrs { primary, secondary })
}

/// The `rendezvous=` relay client at its resolved address, or `None` if
/// none is configured: a UDP client, or a TLS/REALITY relay-dial one.
pub(crate) fn primary_relay(
    config: &Config,
    addrs: &RelayAddrs,
) -> Option<Box<dyn crate::rendezvous::Rendezvous>> {
    let addr = addrs.primary?;
    match config.rendezvous.as_ref()? {
        crate::config::Rendezvous::Udp(_) | crate::config::Rendezvous::HostUdp { .. } => Some(
            Box::new(crate::rendezvous::ConfiguredServerRendezvous::new(addr)),
        ),
        crate::config::Rendezvous::Tls { .. } | crate::config::Rendezvous::Reality { .. } => {
            Some(Box::new(crate::rendezvous::TlsRelayRendezvous::new(addr)))
        }
    }
}

/// The `rendezvous_secondary` relay client (#386) at its resolved address,
/// with its id (the config value, [`relay_id`]), or `None` if none is
/// configured.
pub(crate) fn secondary_relay(
    config: &Config,
    addrs: &RelayAddrs,
) -> Option<(String, Box<dyn crate::rendezvous::Rendezvous>)> {
    let addr = addrs.secondary?;
    let secondary = config.rendezvous_secondary.as_ref()?;
    Some((
        relay_id(secondary),
        Box::new(crate::rendezvous::ConfiguredServerRendezvous::new(addr)),
    ))
}

/// What in `config` keeps peers from reaching this node, for the log at start.
fn start_notes(config: &Config) -> Vec<String> {
    let mut notes = Vec::new();
    if let Some(cert_key) = config.cert.as_ref().and_then(|c| c.pq_encaps_key()) {
        if cert_key != config.local_pq_keypair(config.kem).0.as_bytes() {
            notes.push(
                "the ML-KEM key in this node's certificate is not the one it runs with \
                 (local_pq_seed= and kem=): peers cannot start a session with it. Enrol again \
                 for a certificate with the new key, or restore the earlier local_pq_seed= \
                 (none, if there was none)"
                    .into(),
            );
        }
    }
    if let Some((ip, _)) = config.node_ipv4 {
        if config.device_kind == TunnelMode::L3Tun && ip.is_link_local() {
            notes.push(format!(
                "ipv4={ip} is a link-local address: peers drop packets from it. Use a private \
                 or 100.64.0.0/10 address"
            ));
        }
    }
    notes
}

/// Run the tunnel event loop over `config`'s TUN/TAP device and selected
/// I/O driver, handshaking lazily in-loop as [`PeerManager`] needs to.
///
/// Returns on a fatal I/O error, or with `Ok(())` once the event loop has
/// stopped on SIGTERM or SIGINT. The handler is installed below for every
/// loop (sharded, epoll, io_uring, pipeline, TLS, QUIC and relay), so each
/// returns and what this process changed on the host is undone; with
/// `driver=xdp` that includes detaching the XDP program.
pub fn run(mut config: Config) -> io::Result<()> {
    if config.local_pq_seed.is_none() {
        eprintln!(
            "yipd: warning: local_pq_seed is not set; deriving ML-KEM static key from \
             local_private, as 0.2.x did. Generate an independent seed with \
             `yipd --genkey --kem {}`, add its local_pq_seed= line to your config (keep \
             local_private and local_public), and give its pq_public= to the peers \
             (pq_public_key=) or into a new certificate.",
            config.kem.as_str()
        );
    }
    for note in start_notes(&config) {
        eprintln!("yipd: warning: {note}");
    }
    // Regime B single-peer multi-core throughput scaling & AF_XDP kernel bypass:
    // When shards > 1 or AF_XDP kernel bypass is enabled on raw UDP (without TLS/REALITY relay-dial),
    // delegate to the sharded event loop which provides symmetric flow pinning (guaranteeing zero TCP
    // reordering), lock-free cross-shard SPSC routing, multi-port UDP egress pool selection, AF_XDP
    // ring processing, and 20 Hz coalesced timer ticks.
    let is_relay_tls_or_reality = matches!(
        config.rendezvous,
        Some(crate::config::Rendezvous::Tls { .. } | crate::config::Rendezvous::Reality { .. })
    );
    // AF_XDP settings without AF_XDP (#529): said once here, whichever event
    // loop runs, not only in the sharded one.
    if let Some(note) = crate::sharding::xdp_settings_ignored_note(
        config.xdp,
        config.xdp_ifname.as_deref(),
        std::env::var("YIP_XDP_IFNAME").ok().as_deref(),
        config.xdp_mode.as_deref(),
    ) {
        eprintln!("{note}");
    }
    if config.xdp
        && (config.transport != crate::config::TransportMode::RawUdp || is_relay_tls_or_reality)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "AF_XDP currently only supports raw UDP transport without TLS/REALITY relay-dial",
        ));
    }
    // From here on the first SIGTERM or SIGINT makes the event loop return, so
    // that what this process changed on the host is undone.
    if let Err(e) = yip_io::signal::install() {
        eprintln!("yipd: warning: cannot handle SIGTERM and SIGINT: {e}");
    }
    if should_use_sharded(&config, is_relay_tls_or_reality) {
        let shards = config.shards.max(1);
        if config.driver.as_deref() == Some("uring") && shards > 1 {
            eprintln!("yipd: note: driver 'uring' specified with shards > 1; io_uring operates in single-shard mode, using sharded epoll engine");
        }
        let reason = if config.xdp { "AF_XDP" } else { "shards > 1" };
        note_pipeline_unsupported(&config, reason, "the sharded loop");
        return crate::sharding::run_sharded(config, shards);
    }
    if config.shards > 1 {
        eprintln!(
            "yipd: note: shards={} falls back to single-shard event loop for TLS/REALITY relay or non-raw transport",
            config.shards
        );
    }

    // The data-plane UDP socket is bound up front when `needs_dataplane_udp` is
    // true (raw + quic) so membership self-cert addresses and controller
    // heartbeats advertise the actual bound port (#474). The TLS costume and
    // TLS/REALITY relay-dial paths open their own TCP sockets and never bind
    // UDP: with 3d's 443 default that would needlessly fail on a co-located
    // UDP:443 decoy (3d review finding I1).

    // ── build the peer manager ────────────────────────────────────────────────
    let mode = config.device_kind;
    // A configured rendezvous server enables lazy Direct→Punch→Relay peer
    // bring-up; with none, `PeerManager` is pure-2a (direct endpoints only).
    //
    // `Rendezvous::Tls { host, port }` (3c.4, rendezvous=tls://) resolves
    // `host:port` to a routing-key `SocketAddr` up front and builds
    // `TlsRelayRendezvous` against it; `relay_tls` carries `(host, port,
    // relay_addr)` forward to the transport dispatch below, which uses it to
    // spawn `relay_client::spawn` and enter `relay_client::run_relay_tls`
    // instead of a UDP-socket driver.
    let mut relay_tls: Option<(String, u16, std::net::SocketAddr)> = None;
    // `Rendezvous::Reality { host, port, pubkey, short_id, sni, verify }`
    // (REALITY.4a/4b, rendezvous=reality://) resolves `host:port` up front
    // exactly like the `Tls` arm above; `relay_reality` carries the full dial
    // parameters (including the `verify=on|off` policy) forward to the
    // transport dispatch below, which spawns `relay_client::spawn_reality`
    // and enters the byte-identical `relay_client::run_relay_tls` data-plane
    // loop.
    type RelayRealityParams = (
        String,
        u16,
        [u8; 32],
        [u8; 8],
        String,
        bool,
        std::net::SocketAddr,
    );
    let mut relay_reality: Option<RelayRealityParams> = None;
    let relay_addrs = resolve_relays(&config)?;
    if let Some(relay_addr) = relay_addrs.primary {
        match &config.rendezvous {
            Some(crate::config::Rendezvous::Tls { host, port }) => {
                relay_tls = Some((host.clone(), *port, relay_addr));
            }
            // `Rendezvous::Reality` (REALITY.4a, rendezvous=reality://...):
            // the `Tls` shape plus the pinned relay pubkey/short_id and the
            // borrowed SNI, for `relay_client::spawn_reality` below.
            Some(crate::config::Rendezvous::Reality {
                host,
                port,
                pubkey,
                short_id,
                sni,
                verify,
            }) => {
                relay_reality = Some((
                    host.clone(),
                    *port,
                    *pubkey,
                    *short_id,
                    sni.clone(),
                    *verify,
                    relay_addr,
                ));
            }
            Some(crate::config::Rendezvous::Udp(_) | crate::config::Rendezvous::HostUdp { .. })
            | None => {}
        }
    }
    let rendezvous = primary_relay(&config, &relay_addrs);
    // `relay_only` (rendezvous=tls:// or rendezvous=reality://) starts every
    // peer straight in Relaying and skips Direct/UDP-punch, since UDP is
    // blocked on that path.
    let relay_only = is_relay_only(relay_tls.is_some(), relay_reality.is_some());
    // Bind the data-plane UDP socket before building membership self-cert
    // addresses and starting the controller sync client (#474), so when the
    // 443 -> 8443 fallback fires (or port 0 is used), heartbeat `listen_port`,
    // `listen_addr`, and self-cert addresses advertise the actual bound port.
    // TLS-only and TLS/REALITY relay-dial paths never bind UDP (3d, I1).
    let configured_listen = config.listen;
    let tls_peers: Vec<([u8; 32], std::net::SocketAddr)> =
        if config.transport == crate::config::TransportMode::Tls {
            config
                .peers
                .iter()
                .filter_map(|p| p.endpoint.map(|ep| (p.public_key, ep)))
                .collect()
        } else {
            Vec::new()
        };
    let mut udp_sock = if needs_dataplane_udp(config.transport, relay_only) {
        let sock = bind_dataplane_udp(&config)?;
        config.listen = sock.local_addr()?;
        Some(sock)
    } else {
        None
    };
    let mut tls_listener = bind_dataplane_tls(&mut config, &tls_peers)?;
    // Build the mesh membership directory (2c) with our bound address.
    let membership = build_membership(&config)?;
    let signer = membership.as_ref().map(|m| m.registration_signer());
    // Declared first to be dropped last: `manager` restores the host's DNS
    // while the interface that it is set on still exists.
    let tun: TunTap;
    let mut manager = PeerManager::new(
        config.local_private,
        config.local_public,
        &config.peers,
        mode,
        rendezvous,
        membership,
        relay_only,
    );
    if let Some(primary) = &config.rendezvous {
        manager.set_primary_relay_id(relay_id(primary));
    }
    if let Some((id, rdv)) = secondary_relay(&config, &relay_addrs) {
        manager.add_relay(id, rdv);
    }
    configure_manager(&mut manager, &config, true)?;
    // `reload` compares the configured port; status, heartbeat, self-cert
    // addresses, and the own-address check use the bound one (#467, #474).
    manager.set_listen_addr(configured_listen);
    manager.set_bound_listen_addr(config.listen);
    let local_ipv4 = config
        .node_ipv4
        .or_else(|| config.cert.as_ref().and_then(|c| c.node_ipv4()));
    let control_handle = crate::control::ControlHandle::open_configured(&config)?;
    manager.set_control(
        control_handle,
        config.device.clone(),
        std::time::Instant::now(),
    );
    let metrics_registry = manager.metrics();
    let reg_for_stats = std::sync::Arc::clone(&metrics_registry);
    let _metrics_server = match config.metrics_listen {
        Some(addr) => Some(crate::metrics::MetricsHttpServer::start(
            addr,
            metrics_registry,
            Box::new(move || reg_for_stats.get_cached_peer_stats()),
        )?),
        None => None,
    };
    let local_addr = manager.local_addr();

    // ── create the tunnel device (TUN or TAP) ────────────────────────────────
    // The driver decision is made *before* opening the device: the poll
    // driver wants IFF_VNET_HDR + kernel GSO/GRO offload on the TUN fd (Task
    // 5); the uring driver (and the poll fallback inside it), and QUIC-mimicry
    // mode (whose `run_quic` pump has no vnet_hdr framing support), always
    // want a plain fd. `TunTap::create` degrades `want_vnet_hdr` gracefully —
    // if the kernel/driver doesn't support it, `tun.vnet_hdr_len()` comes
    // back `None` and `run_poll` below runs the byte-identical plain path.
    let device_kind = match mode {
        TunnelMode::L3Tun => DeviceKind::Tun,
        TunnelMode::L2Tap => DeviceKind::Tap,
    };
    let driver_is_uring = config
        .driver
        .as_deref()
        .map(|d| d.eq_ignore_ascii_case("uring"))
        .unwrap_or(false);
    let use_uring = uses_uring(
        driver_is_uring || std::env::var_os("YIP_USE_URING").is_some(),
        yip_io::uring::uring_available(),
    );
    let want_vnet_hdr = wants_vnet_hdr(use_uring, config.transport);
    tun = TunTap::create(&config.device, device_kind, want_vnet_hdr).map_err(io::Error::other)?;
    config.device = tun.name().to_owned();
    #[cfg(target_os = "freebsd")]
    if let Some(name) = tun.destroyed_on_close() {
        destroy_on_term(name.to_owned());
    }

    let mtu = config.mtu.unwrap_or(DEFAULT_TUN_MTU);
    if let Err(e) = tun.set_mtu(mtu) {
        eprintln!("warning: failed to set mtu {mtu} on {}: {e}", config.device);
    }
    let derived_symbol_size = u16::try_from(mtu.saturating_add(48)).unwrap_or(u16::MAX);
    if config.transport != crate::config::TransportMode::Quic {
        manager.set_data_symbol_size(derived_symbol_size);
    }
    // PLPMTUD needs probes that do not fit to be lost, not fragmented. Where
    // the socket cannot keep DF set (an IPv4 socket on OpenBSD), the size
    // stays at the PLPMTUD floor for life instead. Linux always keeps DF.
    if let Some(floor) = udp_sock
        .as_ref()
        .and_then(|s| symbol_floor_without_df(s, config.transport))
    {
        manager.pin_data_symbol_size(floor);
        eprintln!(
            "yipd: this system cannot keep the UDP socket's datagrams from fragmenting; \
             path MTU discovery is off and the symbol size stays at {floor}"
        );
    }

    // Assign this node's self-certifying mesh address, and its IPv4 one if it
    // has one. Best-effort: shelling out to `ip` (no unsafe,
    // no netlink code in this `forbid(unsafe_code)` binary) keeps this
    // simple, and a failure here (e.g. the address already present from a
    // prior run, or `ip` unavailable in some minimal test environment) must
    // not take down the tunnel — existing single-peer netns tests assign
    // their own (plain IPv4) tunnel addresses independently of this and do
    // not depend on it succeeding.
    assign_mesh_addresses(&config.device, local_addr, local_ipv4);
    manager.start_route_sync(
        &config.device,
        exit_listen(&config),
        should_install_mesh_prefix(&config),
    );
    start_dns_if_enabled(&mut manager, &config);
    start_mdns_if_enabled(&mut manager, &config);

    // Set TUN non-blocking before entering the epoll loop.  run_poll also
    // calls fcntl internally (belt-and-suspenders; idempotent).
    tun.set_nonblocking().map_err(io::Error::other)?;
    let tun_fd = tun.as_raw_fd();

    // ── run the selected event loop ───────────────────────────────────────────
    // `tun` is kept alive on the stack here, so `tun_fd` remains valid for the
    // duration of the selected driver loop. When `needs_dataplane_udp` is true,
    // `udp_sock` was bound up front and is taken by the raw/quic branches below;
    // the TLS costume and TLS/REALITY relay-dial paths never bind UDP.
    //
    // QUIC-mimicry mode (`transport=quic`, 3c.1): drive the dedicated
    // `run_quic` pump, which carries yip's UNCHANGED inner protocol inside QUIC
    // DATAGRAM frames. It takes ownership of `sock` (recvfrom/sendto) and the
    // raw `tun_fd`; the connection role for each peer is decided by static-key
    // order inside `run_quic`. QUIC provides its own wire obfuscation, so
    // `obf_psk`/`cover_traffic_ms` are rejected alongside it at config-parse.
    if config.transport == crate::config::TransportMode::Quic {
        let quic_peers: Vec<([u8; 32], std::net::SocketAddr)> = config
            .peers
            .iter()
            .filter_map(|p| p.endpoint.map(|ep| (p.public_key, ep)))
            .collect();
        note_pipeline_unsupported(&config, "transport=quic", "the QUIC loop");
        let sock = udp_sock
            .take()
            .expect("UDP socket bound up front for QUIC transport");
        return crate::quic::run_quic(sock, tun_fd, &mut manager, config.local_public, &quic_peers);
    }

    // TLS-mimicry mode (`transport=tls`, 3c.2): drive the dedicated `run_tls`
    // pump, which carries yip's UNCHANGED inner protocol length-prefixed over
    // a BoringSSL TLS-over-TCP byte-stream. It opens its own TCP socket(s)
    // (client-dials or server-`accept`s per `connection_role`) and the raw
    // `tun_fd`; it never binds a data-plane UDP socket — with 3d's 443 default
    // that would needlessly fail on a co-located UDP:443 decoy (3d, I1).
    if config.transport == crate::config::TransportMode::Tls {
        note_pipeline_unsupported(&config, "transport=tls", "the TLS loop");
        return crate::tls::run_tls(
            tun_fd,
            &mut manager,
            config.local_public,
            &tls_peers,
            tls_listener.take(),
            config.listen,
            config.listen_port_auto,
            &config.tls_sni,
        );
    }

    // TLS relay-dial (`rendezvous=tls://`, 3c.4): straight-to-relay, no
    // Direct/UDP-punch (`relay_only` above already put `manager` in that
    // mode). A dedicated thread (`relay_client::spawn`) owns the one
    // browser-parrot TLS connection to the relay and speaks obf'd
    // Register/RelaySend/RelayDeliver envelopes over it; this thread and
    // `run_relay_tls` communicate over a `SOCK_DGRAM` `UnixDatagram::pair()`
    // socketpair — one `send` is one already-obf'd envelope and one `recv`
    // reproduces it whole (datagram boundaries, not `crate::tls`'s `[u16 BE
    // len]` stream framing, which only the TLS byte-stream leg still needs).
    // This is deliberate (3c.4 final review): a `SOCK_STREAM` socketpair
    // cannot atomically drop a message under backpressure, so it either
    // blocked the data-plane thread or killed the whole process on a full
    // buffer; `SOCK_DGRAM`'s atomic `send` lets backpressure be handled the
    // same best-effort way as a dropped UDP packet — see
    // `relay_client::send_socketpair`. It never binds a data-plane UDP socket —
    // UDP is exactly what this path exists to avoid. The poll driver is forced (not
    // `YIP_USE_URING`-gated): `run_relay_tls` is a dedicated `Epoll`-based
    // pump, structurally the same class of loop as `run_quic`/`run_tls`, not
    // `yip_io::uring`/`yip_io::poll::run_poll`.
    if let Some((host, port, relay_addr)) = relay_tls {
        note_pipeline_unsupported(&config, "rendezvous=tls://", "the relay loop");
        let obf_key = yip_obf::derive_key(
            config
                .obf_psk
                .as_ref()
                .expect("rendezvous=tls:// requires obf_psk (enforced at config load)"),
        );
        let self_node = yip_rendezvous::node_id(&config.local_public);
        let (relay_thread_sock, data_plane_sock) = UnixDatagram::pair()?;
        let sni = host.clone();
        crate::relay_client::spawn(
            host,
            port,
            sni,
            obf_key,
            self_node,
            relay_thread_sock,
            signer,
        );
        return crate::relay_client::run_relay_tls(
            tun_fd,
            &mut manager,
            relay_addr,
            data_plane_sock,
        );
    }

    // REALITY relay-dial (`rendezvous=reality://`, REALITY.4a): same
    // straight-to-relay shape as the TLS relay-dial block above — `relay_only`
    // already put `manager` in Relaying-only mode. The only difference is the
    // outer dial itself: `relay_client::spawn_reality` drives a Chrome-faithful
    // REALITY ClientHello + TLS 1.3 handshake (`yip_utls::connect`) on a
    // confined tokio runtime, instead of `spawn`'s boring/browser-parrot dial.
    // The data-plane tail is byte-identical to the `Tls` path: the same
    // `SOCK_DGRAM` `UnixDatagram::pair()` socketpair convention and the same
    // `run_relay_tls` pump — the data plane is scheme-agnostic.
    if let Some((host, port, pubkey, short_id, sni, verify, relay_addr)) = relay_reality {
        note_pipeline_unsupported(&config, "rendezvous=reality://", "the relay loop");
        let obf_key = yip_obf::derive_key(
            config
                .obf_psk
                .as_ref()
                .expect("rendezvous=reality:// requires obf_psk (enforced at config load)"),
        );
        let self_node = yip_rendezvous::node_id(&config.local_public);
        let (relay_thread_sock, data_plane_sock) = UnixDatagram::pair()?;
        crate::relay_client::spawn_reality(
            host,
            port,
            pubkey,
            short_id,
            sni,
            verify,
            obf_key,
            self_node,
            relay_thread_sock,
            signer,
        );
        return crate::relay_client::run_relay_tls(
            tun_fd,
            &mut manager,
            relay_addr,
            data_plane_sock,
        );
    }

    // Raw-UDP mode. Default to the epoll `PollDriver`: on measurement it is the
    // faster path (lower tunnel RTT — the north-star metric) and is safe Rust.
    // The `UringDriver` currently regresses RTT with no throughput upside and is
    // the workspace's only `unsafe`, so it is opt-in via `YIP_USE_URING=1` for
    // A/B work until it beats epoll (SQPOLL / working GSO batching) and
    // re-benchmarks favourably. See crates/yip-bench/README.md "io_uring Phase B".
    let sock = udp_sock
        .take()
        .expect("UDP socket bound up front for raw UDP transport");
    let udp_fd = sock.as_raw_fd();
    // `sock` is held on the stack until `run()` returns, so `udp_fd` stays valid
    // for the whole driver loop below (which only returns on a fatal I/O error).
    // `pipeline = on` (or `auto`) swaps `run_poll` for the threaded data plane
    // (reader, writer and worker threads) on raw-UDP, single-shard epoll configs.
    let use_pipeline = should_use_pipeline(&config, use_uring);
    if use_uring {
        note_pipeline_unsupported(&config, "io_uring", "the io_uring loop");
        yip_io::uring::run_uring(udp_fd, tun_fd, &mut manager)
    } else if use_pipeline {
        let workers = config.pipeline_workers;
        eprintln!("yipd: note: pipeline: on (workers={workers})");
        yip_io::pipeline::run_pipeline(
            udp_fd,
            tun_fd,
            tun.vnet_hdr_len().is_some(),
            tun.has_uso(),
            &mut manager,
            &yip_io::pipeline::PipelineConfig { workers },
            std::sync::Arc::new(crate::pipeline_work::PipelineStageWork),
            yip_io::pipeline::Stop::new(),
        )
    } else {
        yip_io::poll::run_poll(
            udp_fd,
            tun_fd,
            tun.vnet_hdr_len().is_some(),
            tun.has_uso(),
            &mut manager,
        )
    }
}

/// Builds the mesh membership directory (2c) only when the full mesh config is
/// present (a trusted CA set, our cert, the signed root set, our record-
/// signing key, and the network id). Absent any of these, membership is
/// `None` and `PeerManager` is pure-2a/2b. `own_endpoints` seeds our own
/// gossip record with `config.listen`, so call this after binding. Both the
/// single-shard path ([`run`]) and the sharded path
/// (`sharding::create_peer_manager`) call this, so `advertise=` pins the
/// published endpoints on both (#527).
pub(crate) fn build_membership(
    config: &Config,
) -> io::Result<Option<crate::membership::Membership>> {
    match (
        &config.cert,
        &config.roots,
        config.member_sign_private,
        config.network_id,
    ) {
        (Some(cert), Some(roots), Some(sign_priv), Some(network_id))
            if !config.ca_public.is_empty() =>
        {
            let own_nid = yip_membership::node_id(&config.local_public);
            let resolved_name = config
                .resolve_local_device_name(Some(cert), &own_nid)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            let mut m = crate::membership::Membership::with_device_name(
                config.ca_public.clone(),
                network_id,
                cert.clone(),
                sign_priv,
                roots.clone(),
                crate::membership::own_endpoints(config.listen, cert, &config.advertise),
                Some(resolved_name),
            );
            // `advertise=` overrides any address learned from peers (#527).
            m.set_endpoints_fixed(!config.advertise.is_empty());
            Ok(Some(m))
        }
        _ => Ok(None),
    }
}

/// Port of the DNS stub where 53 can't be bound and only `systemd-resolved`,
/// which is told the port, has to find it. Not 5353 or 5355: mDNS and LLMNR.
const UNPRIVILEGED_DNS_PORT: u16 = 5354;

/// The DNS stub's address without a `dns_listen=`: port 53 of `ip`, unless
/// this process may not bind that (it runs without CAP_NET_BIND_SERVICE) and
/// another port does as well.
fn default_dns_listen(ip: std::net::IpAddr, mode: crate::config::DnsMode) -> std::net::SocketAddr {
    use crate::dns::os::{OsDnsBackend, OsDnsManager, RealOsDnsOps, DEFAULT_RESOLV_CONF_PATH};

    let addr = std::net::SocketAddr::new(ip, 53);
    let denied = matches!(std::net::UdpSocket::bind(addr),
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied);
    let path = std::path::Path::new(DEFAULT_RESOLV_CONF_PATH);
    if denied && OsDnsManager::detect(mode, &RealOsDnsOps, path) == OsDnsBackend::SystemdResolved {
        eprintln!(
            "yipd: port 53 needs CAP_NET_BIND_SERVICE; the DNS stub uses port \
             {UNPRIVILEGED_DNS_PORT} and systemd-resolved is told so"
        );
        return std::net::SocketAddr::new(ip, UNPRIVILEGED_DNS_PORT);
    }
    addr
}

/// Start the unified `yipd` DNS stub server on this manager (single-shard or
/// shard 0) when `config.effective_dns_enabled()` is true.
pub(crate) fn start_dns_if_enabled(manager: &mut PeerManager, config: &Config) {
    // After a stop there is no time to change the host and change it back.
    if !config.effective_dns_enabled() || yip_io::signal::stop_requested() {
        return;
    }
    let own_overlay_ipv6 = manager.local_addr();
    let listen_addr = config
        .dns_listen
        .unwrap_or_else(|| default_dns_listen(own_overlay_ipv6.into(), config.dns_mode));
    let mesh_domain = format!("{}.{}", manager.network_name(), manager.dns_suffix());
    let local_ipv4 = config
        .node_ipv4
        .or_else(|| config.cert.as_ref().and_then(|c| c.node_ipv4()));
    let split =
        yip_dns::split::SplitDnsTable::build(&config.split_dns, &manager.accepted_ctrl_split_dns());
    let initial = crate::dns::DnsSnapshot {
        names: manager.name_table(),
        mesh_domain,
        mesh_ipv4_cidr: local_ipv4,
        split,
        fallback_upstreams: Vec::new(),
        own_overlay_ipv6,
        allow_cidrs: config.dns_allow_cidrs.clone(),
        listen_addr,
    };
    let handle = std::sync::Arc::new(crate::dns::DnsHandle::start_with_metrics(
        initial,
        config.dns_mode,
        config.device.clone(),
        Some(manager.metrics()),
    ));
    manager.set_dns(
        handle,
        config.split_dns.clone(),
        config.dns_mode,
        config.dns_allow_cidrs.clone(),
        config.dns_listen,
    );
}

/// Start the opt-in `yipd` mDNS / DNS-SD mesh reflector on this manager
/// (single-shard or shard 0) when `config.mdns_enabled` is true, and wire its
/// shared `PeerServiceCatalog` into Track 2's `DnsHandle` for unicast DNS-SD.
pub(crate) fn start_mdns_if_enabled(manager: &mut PeerManager, config: &Config) {
    if !config.mdns_enabled {
        return;
    }
    let (bound_interfaces, local_host_ips) =
        crate::mdns::discover_local_interfaces(&config.mdns_interfaces, Some(&config.device));
    let own_node_id = yip_membership::node_id(&config.local_public);
    let names = manager.name_table();
    let resolved_node_name = names
        .by_node(&own_node_id)
        .map(|r| r.name.clone())
        .unwrap_or_else(|| yip_membership::names::fallback_device_name(&own_node_id));
    let local_ipv4 = config
        .node_ipv4
        .or_else(|| config.cert.as_ref().and_then(|c| c.node_ipv4()))
        .map(|(ip, _)| ip);

    let mdns_cfg = crate::mdns::MdnsReflectorConfig {
        services: config.mdns_services.clone(),
        bound_interfaces,
        local_host_ips,
        own_overlay_ipv6: manager.local_addr(),
        own_overlay_ipv4: local_ipv4,
        resolved_node_name,
    };
    let handle = std::sync::Arc::new(crate::mdns::MdnsHandle::start_with_metrics(
        mdns_cfg,
        names,
        Some(manager.metrics()),
    ));
    if let Some(dns) = manager.dns_handle() {
        dns.set_service_catalog(Some(handle.catalog()));
    }
    manager.set_mdns_handle(handle);
}

/// Applies every per-node setting from `config` to a `PeerManager`. Both
/// the single-shard path ([`run`]) and each shard of the sharded path
/// (`sharding::create_peer_manager`) call this, so a setting cannot reach
/// one and not the other (#431: `kem=` and `threshold_ca_server` used to
/// skip sharded nodes). `owns_membership` is true for the manager holding
/// the membership directory (shard 0): only it renews the certificate.
///
/// Fails if `device_name=` is refused: the node must not start under
/// another name than the one its operator set.
pub(crate) fn configure_manager(
    manager: &mut PeerManager,
    config: &Config,
    owns_membership: bool,
) -> io::Result<()> {
    manager.set_exit_options(config.exit_local.clone(), config.require_exit);
    // Enable anti-DPI obfuscation (3a) when the network `obf_psk` is configured.
    // `None` leaves the manager on the byte-identical 2a/2b/2c plaintext path.
    manager.set_obf_psk(config.obf_psk);
    // What `yipctl daita set` is checked against (#559).
    manager.set_transport_mode(config.transport);
    // quinn sizes QUIC datagrams itself: the raw-path MTU checks (#536,
    // #538) do not apply.
    manager.set_blackhole_check(config.transport != crate::config::TransportMode::Quic);
    // What `peers`, `routes` and `trace` show as the transport (#558).
    manager.set_carrier(match config.transport {
        crate::config::TransportMode::RawUdp => None,
        crate::config::TransportMode::Quic => Some("QUIC"),
        crate::config::TransportMode::Tls => Some("TLS"),
    });
    // Controllers assign relays only in CA meshes (#386); a `--control`
    // node has CA keys but no roots, hence no membership.
    manager.set_ca_keys_configured(!config.ca_public.is_empty());
    if !config.peer_allowed_ips.is_empty() {
        manager.set_peer_allowed_ips(config.peer_allowed_ips.clone());
    }
    manager.set_peer_allowed_ips_v6(config.peer_allowed_ips_v6.clone());
    let local_ipv4 = config
        .node_ipv4
        .or_else(|| config.cert.as_ref().and_then(|c| c.node_ipv4()));
    manager.set_local_ipv4(local_ipv4);
    let own_nid = yip_membership::node_id(&config.local_public);
    let resolved_name = config
        .resolve_local_device_name(config.cert.as_ref(), &own_nid)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    manager.set_mdns_config(
        owns_membership && config.mdns_enabled,
        config.mdns_rate_limit,
    );
    manager.set_naming_config(
        Some(resolved_name),
        config.network_name.clone(),
        config.dns_suffix.clone(),
    );
    if let Some(allow) = config.allow_plaintext_gossip {
        manager.allow_plaintext_gossip = allow;
    }
    manager.set_bert_policy(config.bert);
    manager.set_bert_bind(config.listen);
    manager.set_kem(config.kem);
    manager.set_local_pq_seed(config.local_pq_seed.as_ref());
    manager.set_learn_address(config.learn_address);
    manager.set_nat_port_prediction(config.nat_port_prediction);
    // Carries the legacy `cover_traffic_ms` too (folded in at parse): idle
    // cover traffic, a no-op unless obf is also on (`tick_dispatch`).
    manager.set_traffic_defense(config.traffic_defense.clone());
    manager.set_cert_override(config.cert_override.clone());
    manager.set_accept_dns(config.accept_dns);
    if owns_membership {
        manager.set_threshold_ca_server(config.threshold_ca_server);
        manager.set_cert_path(config.cert_path.clone());
        if let (Some(url), Some(mesh_id), Some(node_id), Some(sign_priv)) = (
            config.control_url.clone(),
            config.control_mesh_id.clone(),
            config.control_node_id.clone(),
            config.control_sign_private,
        ) {
            let sign_key = ed25519_dalek::SigningKey::from_bytes(&sign_priv);
            manager.set_ctrl_allow_exit(config.control_allow_exit);
            manager.set_ctrl_accept_routes(
                config.control_accept_v4.clone(),
                config.control_accept_v6.clone(),
            );
            manager.set_ctrl_accept_split_dns(config.control_accept_split_dns.clone());
            let opts = crate::ctrl_client::CtrlOptions {
                ca_file: config.control_ca.clone(),
                insecure: config.control_insecure,
                listen: Some(config.listen),
            };
            // The saved map is sealed to this node's static key (#371).
            let netmap =
                config
                    .control_state
                    .as_deref()
                    .map(|state| crate::ctrl_state::NetmapFile {
                        path: crate::ctrl_state::netmap_path(state),
                        seal: crate::ctrl_state::NetmapSeal::new(
                            &config.local_private,
                            &mesh_id,
                            &node_id,
                        ),
                    });
            match crate::ctrl_client::CtrlSyncClient::start(
                &url,
                &opts,
                mesh_id,
                node_id,
                sign_key,
                crate::ctrl_client::Advertise {
                    endpoint: config.control_endpoint.clone(),
                    listen_port: Some(config.listen.port()),
                    listen_addr: Some(config.listen),
                },
                netmap,
                // The map is checked against the controller's key (#464).
                crate::ctrl_client::NetmapPin {
                    key: config.control_public,
                    state: config.control_state.clone(),
                    require: config.control_require_signed_map,
                },
            ) {
                Ok(client) => manager.set_ctrl_sync(Some(client)),
                Err(e) => eprintln!("yipd: failed to start ctrl sync client: {e}"),
            }
        }
    }
    manager.set_listen_addr(config.listen);
    manager.set_config_path(config.config_path.clone());
    // A reload reports what it cannot apply against this (#567), and the
    // manager that owns the control socket (single-shard, or shard 0)
    // reloads on SIGHUP and tells the other shards.
    manager.set_running_config(config);
    if owns_membership {
        manager.set_reload_signal(Some(&crate::peer_manager::SIGHUP));
    }
    // The MTU the device was given, also when the config names none.
    manager.set_mtu(config.mtu.unwrap_or(DEFAULT_TUN_MTU));
    if let Some(fec) = config.fec {
        manager.set_fec_config(fec);
    }
    manager.set_crypto_workers(config.crypto_workers);
    Ok(())
}

/// Clamps the reactor poll timeout (in milliseconds) to the soonest scheduled micro-jitter
/// delivery time across all peers, ensuring the event loop wakes promptly (<= 2-4ms)
/// rather than waiting for coarse cadence ticks (20-50ms).
pub fn clamp_reactor_timeout_ms(
    default_timeout_ms: i32,
    next_scheduled_delay_ms: Option<u64>,
) -> i32 {
    match next_scheduled_delay_ms {
        Some(delay_ms) => {
            let clamped = i32::try_from(delay_ms).unwrap_or(default_timeout_ms);
            default_timeout_ms.min(clamped)
        }
        None => default_timeout_ms,
    }
}

/// Returns whether the node is in relay-only mode (`rendezvous=tls://` or
/// `rendezvous=reality://`), skipping Direct/UDP-punch paths.
pub(crate) fn is_relay_only(has_relay_tls: bool, has_relay_reality: bool) -> bool {
    has_relay_tls || has_relay_reality
}

/// Returns whether the single-shard event loop needs a data-plane UDP socket.
/// Raw UDP and QUIC bind UDP; TLS-only (`transport=tls`) and TLS/REALITY
/// relay-dial paths open their own TCP sockets and must never bind UDP (#474).
pub(crate) fn needs_dataplane_udp(
    transport: crate::config::TransportMode,
    relay_only: bool,
) -> bool {
    transport == crate::config::TransportMode::Quic
        || (transport != crate::config::TransportMode::Tls && !relay_only)
}

/// FreeBSD, an interface the kernel could not make transient: on SIGTERM
/// or SIGINT (`service yipd stop`), destroy it and exit, since a signal's
/// default action skips the device's drop and would leave it behind (and
/// the next start refuses a taken name). A second signal terminates as
/// usual. Elsewhere the kernel removes the interface with the process's
/// last close, so the default action is kept.
#[cfg(target_os = "freebsd")]
fn destroy_on_term(name: String) {
    static STOP: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if let Err(e) = yip_io::signal::stop_on_term(&STOP) {
        eprintln!("yipd: cannot handle SIGTERM ({e}); a signal will leave {name} behind");
        return;
    }
    let spawned = std::thread::Builder::new()
        .name("yipd-term".into())
        .spawn(move || {
            while !STOP.load(std::sync::atomic::Ordering::Relaxed) {
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            eprintln!("yipd: stopping: destroying {name}");
            yip_device::destroy_interface(&name);
            std::process::exit(0);
        });
    if let Err(e) = spawned {
        eprintln!("yipd: cannot watch for SIGTERM ({e}); a signal will leave the interface behind");
    }
}

/// The symbol size to pin a raw-UDP data plane at when `sock` may be
/// fragmented by the kernel (DF not set: [`yip_io::is_no_fragment`] false,
/// off Linux only): the PLPMTUD floor. `None` where PLPMTUD can run, on
/// Linux, and for QUIC, which sizes its own datagrams.
fn symbol_floor_without_df(
    sock: &UdpSocket,
    transport: crate::config::TransportMode,
) -> Option<u16> {
    (!cfg!(target_os = "linux")
        && transport != crate::config::TransportMode::Quic
        && !yip_io::is_no_fragment(sock).unwrap_or(false))
    .then_some(yip_transport::plpmtu::PLPMTU_LADDER[0])
}

/// Bind the data-plane UDP socket — used only by the raw and QUIC transports —
/// on the plausible port with the 3d 443→8443 fallback, raise its kernel
/// buffers to 4 MiB, and set it non-blocking. The TLS costume (`transport=tls`)
/// and TLS/REALITY relay-dial paths open their own TCP sockets and never call
/// this: binding UDP for them would, with 3d's 443 default, fail on a
/// co-located UDP:443 decoy (an HTTP/3 front is exactly the plausibility case
/// 443 exists for). See 3d review finding I1.
///
/// Unconnected (the addressed socket seam, #33): drivers use recvfrom/sendto
/// (poll.rs) or recvmsg/sendmsg (uring.rs) and carry the peer address on every
/// datagram; `PeerManager` routes by that address (and, once established, by the
/// per-peer `DataPlane`'s own stamped `dst`) instead of a fixed connected peer.
fn bind_dataplane_udp(config: &Config) -> io::Result<UdpSocket> {
    let sock = crate::port::bind_udp(config.listen, config.listen_port_auto)?;
    set_socket_buffers(&sock, yip_io::DEFAULT_SOCKET_BUFFER_BYTES)?;
    sock.set_nonblocking(true)?;
    Ok(sock)
}

pub(crate) fn should_install_mesh_prefix(config: &Config) -> bool {
    config.cert.is_some() || config.rendezvous.is_some() || config.roots.is_some()
}

/// The prefix length `ip addr add` gets for an IPv4 mesh address. The kernel
/// routes the whole prefix to the device, which for a very short one would be
/// a full tunnel by another way (#573): only the address itself then.
pub(crate) fn mesh_v4_prefix(prefix: u8) -> u8 {
    if prefix < 8 {
        32
    } else {
        prefix
    }
}

/// Pre-bind the TCP listener for `transport=tls` when this node acts as a
/// server peer so `config.listen` and `exit_listen(&config)` observe the real
/// bound port before route sync starts.
pub(crate) fn bind_dataplane_tls(
    config: &mut Config,
    tls_peers: &[([u8; 32], std::net::SocketAddr)],
) -> io::Result<Option<std::net::TcpListener>> {
    if config.transport != crate::config::TransportMode::Tls || tls_peers.is_empty() {
        return Ok(None);
    }
    let roles = crate::tls::assign_peer_roles(&config.local_public, tls_peers)?;
    if !roles
        .iter()
        .any(|(_, _, role)| *role == crate::tls::Role::Server)
    {
        return Ok(None);
    }
    let listener = crate::port::bind_tcp(config.listen, config.listen_port_auto)?;
    config.listen = listener.local_addr()?;
    Ok(Some(listener))
}

/// Where peers send to, for what an exit does about reverse-path checks.
pub(crate) fn exit_listen(config: &Config) -> crate::ctrl_routes::exit::Listen {
    crate::ctrl_routes::exit::Listen {
        tcp: config.transport == crate::config::TransportMode::Tls,
        port: config.listen.port(),
    }
}

/// Best-effort: assign this node's mesh addresses to `device` via the system's
/// tools (`ip` on Linux, `ifconfig`/`route` on the BSDs; see [`crate::netcfg`]).
/// The routes are [`crate::peer_manager::PeerManager::start_route_sync`]'s.
pub(crate) fn assign_mesh_addresses(
    device: &str,
    v6: std::net::Ipv6Addr,
    v4: Option<(std::net::Ipv4Addr, u8)>,
) {
    let os = crate::netcfg::Os::HOST;
    let local6 = std::net::IpAddr::V6(v6);
    crate::netcfg::run_logged(
        &crate::netcfg::add_addr(os, device, local6, 128),
        &format!("could not assign mesh address {v6}/128 to {device}"),
    );
    if let Some((ip, prefix)) = v4 {
        let len = mesh_v4_prefix(prefix);
        if len != prefix {
            eprintln!(
                "yipd: warning: mesh address {ip}/{prefix} assigned as {ip}/{len}: \
                 a route for a /{prefix} would take much of the internet into the tunnel"
            );
        }
        let local4 = std::net::IpAddr::V4(ip);
        crate::netcfg::run_logged(
            &crate::netcfg::add_addr(os, device, local4, len),
            &format!("could not assign mesh IPv4 {ip}/{len} to {device}"),
        );
        // A BSD tun is point-to-point: its subnet needs a route of its own.
        if let Some((net, slen)) = crate::netcfg::subnet_route(os, local4, len) {
            if let Err(e) = crate::netcfg::install_route(os, device, net, slen, Some(local4)) {
                if crate::netcfg::first_refusal(&e) {
                    eprintln!("yipd: could not route {net}/{slen} over {device}: {e}");
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn only_the_poll_driver_without_quic_asks_for_a_vnet_header() {
        use crate::config::TransportMode::{Quic, RawUdp, Tls};
        assert!(super::wants_vnet_hdr(false, RawUdp));
        assert!(super::wants_vnet_hdr(false, Tls));
        assert!(!super::wants_vnet_hdr(false, Quic));
        assert!(!super::wants_vnet_hdr(true, RawUdp));
        assert!(!super::wants_vnet_hdr(true, Quic));
    }

    /// The uring driver runs only when asked for and available: a kernel
    /// with io_uring does not move a node that did not ask off the poll
    /// driver, and one without it keeps a node that asked on poll.
    #[test]
    fn the_uring_driver_runs_only_when_asked_for_and_available() {
        assert!(super::uses_uring(true, true));
        assert!(!super::uses_uring(false, true));
        assert!(!super::uses_uring(true, false));
        assert!(!super::uses_uring(false, false));
    }

    #[test]
    fn a_relay_is_known_by_its_host_alone() {
        let obf = format!("obf_psk={}\n", "ab".repeat(32));
        for (line, host) in [
            ("198.51.100.1:7000", "198.51.100.1"),
            ("relay.test:7000", "relay.test"),
            ("tls://relay.test:443", "relay.test"),
        ] {
            let cfg = cfg_with(&format!("rendezvous={line}\n{obf}"));
            assert_eq!(relay_host(cfg.rendezvous.as_ref().unwrap()), host);
        }
    }

    /// Whichever side of a pair it would be with `transport=tls`.
    #[test]
    fn only_a_tls_node_binds_a_tcp_port() {
        let mut cfg = cfg_with("");
        for peer in [[0; 32], [0xff; 32]] {
            let peers = [(peer, std::net::SocketAddr::from(([127, 0, 0, 1], 1)))];
            assert!(super::bind_dataplane_tls(&mut cfg, &peers)
                .unwrap()
                .is_none());
        }
    }

    #[test]
    fn known_addresses_are_kept_beside_the_enrolment_or_by_device() {
        let mut cfg = crate::config::Config::parse(
            "local_private=0101010101010101010101010101010101010101010101010101010101010101\n\
             local_public=0202020202020202020202020202020202020202020202020202020202020202\n\
             peer_public=0303030303030303030303030303030303030303030303030303030303030303\n\
             peer_endpoint=127.0.0.1:51820\n\
             listen=127.0.0.1:51821\ndevice=yip0\n",
        )
        .expect("valid config");
        let path = |c: &crate::config::Config| {
            super::known_addrs_path(c).map(|p| p.to_string_lossy().into_owned())
        };
        assert_eq!(path(&cfg), None);
        cfg.require_exit = true;
        cfg.device = "a-b_c.d/0".into();
        assert_eq!(
            path(&cfg).as_deref(),
            Some("/run/yipd/known-a-b_c_d_0.json")
        );
        cfg.control_state = Some("/var/lib/yip/n.ctrl".into());
        assert_eq!(path(&cfg).as_deref(), Some("/var/lib/yip/n.ctrl.addrs"));
    }

    /// A `device_name=` this node may not use stops the start, whatever
    /// the mode: it does not run under another name instead.
    #[test]
    fn a_refused_device_name_stops_the_start() {
        let mut cfg = crate::config::Config::parse(
            "local_private=0101010101010101010101010101010101010101010101010101010101010101\n\
             local_public=0202020202020202020202020202020202020202020202020202020202020202\n\
             peer_public=0303030303030303030303030303030303030303030303030303030303030303\n\
             peer_endpoint=127.0.0.1:51820\n\
             listen=127.0.0.1:51821\ndevice=yip0\n",
        )
        .expect("valid config");
        let other = yip_membership::fallback_device_name(&[0xAB; 16]);
        for (name, ok) in [("front-desk", true), (other.as_str(), false)] {
            cfg.device_name = Some(name.to_owned());
            let mut pm = crate::peer_manager::testutil::test_peer_manager();
            let res = super::configure_manager(&mut pm, &cfg, true);
            assert_eq!(res.is_ok(), ok, "{name}: {res:?}");
            if let Err(e) = res {
                assert!(e.to_string().contains("invalid device_name"), "{e}");
            }
        }
    }

    use super::*;

    /// A resolver that answers each lookup with a new address (round-robin
    /// DNS at its worst) and logs the names it was asked for.
    fn rotating(
        log: &std::cell::RefCell<Vec<String>>,
    ) -> impl Fn(&str, u16) -> io::Result<Option<std::net::SocketAddr>> + '_ {
        move |host: &str, port: u16| {
            let mut l = log.borrow_mut();
            l.push(format!("{host}:{port}"));
            let n = u8::try_from(l.len()).unwrap();
            Ok((host != "nx.test").then(|| std::net::SocketAddr::from(([192, 0, 2, n], port))))
        }
    }

    fn cfg_with(lines: &str) -> Config {
        Config::parse(&format!(
            "local_private=0101010101010101010101010101010101010101010101010101010101010101\n\
             local_public=0202020202020202020202020202020202020202020202020202020202020202\n\
             peer_public=0303030303030303030303030303030303030303030303030303030303030303\n\
             peer_endpoint=127.0.0.1:51820\n\
             listen=127.0.0.1:51821\ndevice=yip0\n{lines}"
        ))
        .expect("valid config")
    }

    #[test]
    fn a_very_short_mesh_prefix_is_not_assigned() {
        let got = [0, 1, 7, 8, 16, 32].map(mesh_v4_prefix);
        assert_eq!(got, [32, 32, 32, 8, 16, 32]);
    }

    /// What is left of an earlier exit goes only if a lookup failed.
    #[test]
    fn a_failed_lookup_is_tried_again_once_the_way_is_clear() {
        use std::cell::Cell;
        let (lookups, clears) = (Cell::new(0), Cell::new(0));
        let run = |fails: u32, cleared: bool| {
            lookups.set(0);
            clears.set(0);
            let got = again_if_cleared(
                || {
                    lookups.set(lookups.get() + 1);
                    if lookups.get() > fails {
                        Ok(())
                    } else {
                        Err(io::Error::other("no answer"))
                    }
                },
                || {
                    clears.set(clears.get() + 1);
                    cleared
                },
            );
            (got.is_ok(), lookups.get(), clears.get())
        };
        assert_eq!(run(0, true), (true, 1, 0));
        assert_eq!(run(1, true), (true, 2, 1));
        assert_eq!(run(1, false), (false, 1, 1));
        assert_eq!(run(9, true), (false, 2, 1));
    }

    #[test]
    fn relay_hosts_are_resolved_once_each() {
        let log = std::cell::RefCell::new(Vec::new());
        let cfg =
            cfg_with("rendezvous=relay-a.test:7000\nrendezvous_secondary=relay-b.test:7001\n");
        let got = resolve_relays_with(&cfg, &rotating(&log)).unwrap();
        assert_eq!(
            got,
            RelayAddrs {
                primary: Some("192.0.2.1:7000".parse().unwrap()),
                secondary: Some("192.0.2.2:7001".parse().unwrap()),
            }
        );
        assert_eq!(
            *log.borrow(),
            vec!["relay-a.test:7000", "relay-b.test:7001"]
        );

        // `ip:port` entries need no lookup.
        let log = std::cell::RefCell::new(Vec::new());
        let cfg =
            cfg_with("rendezvous=198.51.100.1:7000\nrendezvous_secondary=198.51.100.2:7000\n");
        let got = resolve_relays_with(&cfg, &rotating(&log)).unwrap();
        assert_eq!(got.primary, Some("198.51.100.1:7000".parse().unwrap()));
        assert_eq!(got.secondary, Some("198.51.100.2:7000".parse().unwrap()));
        assert!(log.borrow().is_empty());

        // No relay: nothing.
        let got = resolve_relays_with(&cfg_with(""), &rotating(&log)).unwrap();
        assert_eq!(got, RelayAddrs::default());

        // A TLS relay resolves its host too.
        let log = std::cell::RefCell::new(Vec::new());
        let cfg = cfg_with(&format!(
            "rendezvous=tls://relay.test:443\nobf_psk={}\n",
            "ab".repeat(32)
        ));
        let got = resolve_relays_with(&cfg, &rotating(&log)).unwrap();
        assert_eq!(got.primary, Some("192.0.2.1:443".parse().unwrap()));
        assert_eq!(got.secondary, None);
    }

    #[test]
    fn a_relay_host_that_resolves_to_nothing_is_an_error() {
        let log = std::cell::RefCell::new(Vec::new());
        for (lines, want) in [
            ("rendezvous=nx.test:7000\n", "rendezvous host nx.test:7000"),
            (
                "rendezvous=tls://nx.test:443\n\
                 obf_psk=abababababababababababababababababababababababababababababababab\n",
                "rendezvous relay nx.test:443",
            ),
            (
                "rendezvous=198.51.100.1:7000\nrendezvous_secondary=nx.test:7000\n",
                "rendezvous_secondary host nx.test:7000",
            ),
        ] {
            let err = resolve_relays_with(&cfg_with(lines), &rotating(&log)).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::NotFound);
            assert!(err.to_string().contains(want), "{err}");
        }
        // A resolver error is passed on as it is.
        let failing = |_: &str, _: u16| -> io::Result<Option<std::net::SocketAddr>> {
            Err(io::Error::other("dns down"))
        };
        let err =
            resolve_relays_with(&cfg_with("rendezvous=relay-a.test:7000\n"), &failing).unwrap_err();
        assert_eq!(err.to_string(), "dns down");
    }

    #[test]
    fn the_relay_clients_use_the_resolved_addresses() {
        let cfg =
            cfg_with("rendezvous=relay-a.test:7000\nrendezvous_secondary=relay-b.test:7001\n");
        let addrs = RelayAddrs {
            primary: Some("192.0.2.7:7000".parse().unwrap()),
            secondary: Some("192.0.2.8:7001".parse().unwrap()),
        };
        let primary = primary_relay(&cfg, &addrs).expect("primary");
        assert_eq!(primary.server_addr(), addrs.primary.unwrap());
        let (id, secondary) = secondary_relay(&cfg, &addrs).expect("secondary");
        assert_eq!(id, "relay-b.test:7001");
        assert_eq!(secondary.server_addr(), addrs.secondary.unwrap());
        assert!(primary_relay(&cfg_with(""), &RelayAddrs::default()).is_none());
        assert!(secondary_relay(&cfg_with(""), &RelayAddrs::default()).is_none());
    }

    #[test]
    fn relay_ids_are_the_config_form() {
        use crate::config::Rendezvous;
        assert_eq!(
            relay_id(&Rendezvous::Udp("192.0.2.1:4000".parse().unwrap())),
            "192.0.2.1:4000"
        );
        assert_eq!(
            relay_id(&Rendezvous::HostUdp {
                host: "relay.example".into(),
                port: 4000
            }),
            "relay.example:4000"
        );
        assert_eq!(
            relay_id(&Rendezvous::Tls {
                host: "relay.example".into(),
                port: 443
            }),
            "tls://relay.example:443"
        );
    }

    #[test]
    fn pipeline_falls_back_for_control_plane_and_defense_features() {
        let base =
            "local_private=0101010101010101010101010101010101010101010101010101010101010101\n\
            local_public=0202020202020202020202020202020202020202020202020202020202020202\n\
            peer_public=0303030303030303030303030303030303030303030303030303030303030303\n\
            peer_endpoint=127.0.0.1:51820\n\
            listen=127.0.0.1:51821\ndevice=yip0\npipeline=on\n";
        let psk = "obf_psk=0404040404040404040404040404040404040404040404040404040404040404\n";
        let reason = |extra: &str| {
            let config = Config::parse(&format!("{base}{extra}")).expect("valid config");
            pipeline_unsupported_reason(&config)
        };
        assert_eq!(reason(""), None);
        assert_eq!(reason(psk), Some("obf_psk"));
        assert_eq!(reason("rendezvous=127.0.0.1:51822\n"), Some("rendezvous"));
        // A controller can assign relays (#386) to a node in a CA mesh, even
        // one started without `rendezvous=`; meshes without a CA get none.
        let mut ctrl = Config::parse(base).expect("valid config");
        ctrl.control_url = Some("https://ctrl.example".into());
        assert_eq!(pipeline_unsupported_reason(&ctrl), None);
        ctrl.ca_public = vec![[9; 32]];
        assert_eq!(
            pipeline_unsupported_reason(&ctrl),
            Some("controller-assigned relays")
        );
        // The same condition lets the manager take controller relays, on
        // every shard.
        for owns in [true, false] {
            let mut pm = crate::peer_manager::testutil::test_peer_manager();
            configure_manager(&mut pm, &ctrl, owns).unwrap();
            assert!(pm.ca_keys_configured(), "owns_membership={owns}");
        }
        let mut pm = crate::peer_manager::testutil::test_peer_manager();
        configure_manager(&mut pm, &Config::parse(base).unwrap(), true).unwrap();
        assert!(!pm.ca_keys_configured());
        // The raw-path MTU checks (#536): on for raw UDP, off under QUIC.
        assert!(pm.blackhole_check_enabled());
        let quic = Config::parse(&format!("{base}transport=quic\n")).expect("valid config");
        configure_manager(&mut pm, &quic, true).unwrap();
        assert!(!pm.blackhole_check_enabled());
        // The carrier shown as the transport (#558).
        assert_eq!(pm.carrier(), Some("QUIC"));
        let mut tls = Config::parse(&format!("{base}transport=quic\n")).expect("valid config");
        tls.transport = crate::config::TransportMode::Tls;
        configure_manager(&mut pm, &tls, true).unwrap();
        assert_eq!(pm.carrier(), Some("TLS"));
        configure_manager(&mut pm, &Config::parse(base).unwrap(), true).unwrap();
        assert_eq!(pm.carrier(), None);
        assert_eq!(reason("cover_traffic_ms=50\n"), Some("cover_traffic_ms"));
        let defense =
            Config::parse(&format!("{base}{psk}traffic_defense=balanced\n")).expect("valid config");
        assert_eq!(pipeline_unsupported_reason(&defense), Some("obf_psk"));
        let mut defense = defense;
        defense.obf_psk = None;
        assert_eq!(
            pipeline_unsupported_reason(&defense),
            Some("traffic_defense")
        );

        // Each individual traffic_defense knob must trigger fallback independently
        // (kills || -> && mutants in pipeline_unsupported_reason).
        let mut only_preset = Config::parse(base).expect("valid config");
        only_preset.traffic_defense.preset = yip_obf::TrafficDefensePreset::Balanced;
        only_preset.traffic_defense.cover_interval_ms = None;
        only_preset.traffic_defense.jitter_max_ms = 0;
        only_preset.traffic_defense.daita_profile = yip_obf::DaitaProfile::Off;
        assert_eq!(
            pipeline_unsupported_reason(&only_preset),
            Some("traffic_defense")
        );

        let mut only_cover = Config::parse(base).expect("valid config");
        only_cover.traffic_defense.cover_interval_ms = Some(50);
        assert_eq!(
            pipeline_unsupported_reason(&only_cover),
            Some("traffic_defense")
        );

        let mut only_jitter = Config::parse(base).expect("valid config");
        only_jitter.traffic_defense.jitter_max_ms = 10;
        assert_eq!(
            pipeline_unsupported_reason(&only_jitter),
            Some("traffic_defense")
        );

        let mut only_daita = Config::parse(base).expect("valid config");
        only_daita.traffic_defense.daita_profile = yip_obf::DaitaProfile::Balanced;
        assert_eq!(
            pipeline_unsupported_reason(&only_daita),
            Some("traffic_defense")
        );

        // Verify should_use_sharded and should_use_pipeline decision helpers.
        let mut cfg = Config::parse(base).expect("valid config");
        cfg.shards = 1;
        cfg.xdp = false;
        assert!(!should_use_sharded(&cfg, false));
        cfg.shards = 2;
        assert!(should_use_sharded(&cfg, false));
        assert!(!should_use_sharded(&cfg, true));
        cfg.transport = crate::config::TransportMode::Quic;
        assert!(!should_use_sharded(&cfg, false));
        cfg.transport = crate::config::TransportMode::RawUdp;
        cfg.shards = 1;
        cfg.xdp = true;
        assert!(should_use_sharded(&cfg, false));

        let mut pcfg = Config::parse(base).expect("valid config");
        pcfg.pipeline = PipelineMode::Auto;
        assert!(should_use_pipeline(&pcfg, false));
        assert!(!should_use_pipeline(&pcfg, true));
        pcfg.pipeline = PipelineMode::Off;
        assert!(!should_use_pipeline(&pcfg, false));
        pcfg.pipeline = PipelineMode::On;
        pcfg.obf_psk = Some([1u8; 32]);
        assert!(!should_use_pipeline(&pcfg, false));
    }

    #[test]
    fn test_tunnel_run_fails_on_invalid_device_name() {
        let config_text = r#"
local_private=0101010101010101010101010101010101010101010101010101010101010101
local_public=0202020202020202020202020202020202020202020202020202020202020202
peer_public=0303030303030303030303030303030303030303030303030303030303030303
peer_endpoint=127.0.0.1:51820
listen=127.0.0.1:51821
device=interface_name_that_is_way_too_long_for_linux_ifnamsiz
"#;
        let config = Config::parse(config_text).expect("valid config syntax");
        let res = run(config);
        assert!(res.is_err(), "tunnel run must return Err on invalid device");
    }

    #[test]
    fn should_install_mesh_prefix_only_when_dynamic_mesh_enabled() {
        let base = "\
local_private=0101010101010101010101010101010101010101010101010101010101010101
local_public=0202020202020202020202020202020202020202020202020202020202020202
peer_public=0303030303030303030303030303030303030303030303030303030303030303
peer_endpoint=127.0.0.1:51820
listen=127.0.0.1:51821
device=yip0
";
        let cfg = Config::parse(base).expect("valid static config");
        assert!(!should_install_mesh_prefix(&cfg));

        let with_rdv =
            Config::parse(&format!("{base}rendezvous=127.0.0.1:443\n")).expect("valid rdv config");
        assert!(should_install_mesh_prefix(&with_rdv));

        let mut with_roots = cfg.clone();
        with_roots.roots = Some(yip_membership::RootSet {
            pq_keys: Default::default(),
            roots: Vec::new(),
            version: 1,
            ca_sig: [0u8; 64],
        });
        assert!(should_install_mesh_prefix(&with_roots));

        let mut with_cert = cfg;
        with_cert.cert = Some(yip_membership::Cert {
            version: 1,
            member_pubkey: [0u8; 32],
            member_sign_pubkey: [0u8; 32],
            network_id: [0u8; 16],
            not_before: 0,
            not_after: 1,
            tags: Vec::new(),
            ca_sig: [0u8; 64],
        });
        assert!(should_install_mesh_prefix(&with_cert));
    }

    #[test]
    fn needs_dataplane_udp_skips_tls_and_relay_only_paths() {
        use crate::config::TransportMode;
        assert!(!is_relay_only(false, false));
        assert!(is_relay_only(true, false));
        assert!(is_relay_only(false, true));
        assert!(is_relay_only(true, true));
        assert!(needs_dataplane_udp(TransportMode::RawUdp, false));
        assert!(needs_dataplane_udp(TransportMode::Quic, false));
        assert!(needs_dataplane_udp(TransportMode::Quic, true));
        assert!(!needs_dataplane_udp(TransportMode::Tls, false));
        assert!(!needs_dataplane_udp(TransportMode::Tls, true));
        assert!(!needs_dataplane_udp(TransportMode::RawUdp, true));
    }

    /// The symbol size is pinned at the PLPMTUD floor only off Linux, only
    /// for raw UDP, and only on a socket whose datagrams may fragment.
    #[test]
    fn the_symbol_size_is_pinned_only_where_df_cannot_be_set() {
        use crate::config::TransportMode::{Quic, RawUdp};
        let floor = yip_transport::plpmtu::PLPMTU_LADDER[0];
        let data = crate::port::bind_udp("127.0.0.1:0".parse().unwrap(), false).unwrap();
        let want = cfg!(target_os = "openbsd").then_some(floor);
        assert_eq!(symbol_floor_without_df(&data, RawUdp), want);
        assert_eq!(symbol_floor_without_df(&data, Quic), None);
        // A socket left as the kernel makes it fragments, except on Linux,
        // which never pins.
        let plain = UdpSocket::bind("127.0.0.1:0").unwrap();
        let want = cfg!(not(target_os = "linux")).then_some(floor);
        assert_eq!(symbol_floor_without_df(&plain, RawUdp), want);
    }

    #[test]
    fn bind_dataplane_udp_returns_bound_non_zero_port() {
        let raw = "\
local_private=0101010101010101010101010101010101010101010101010101010101010101
local_public=0202020202020202020202020202020202020202020202020202020202020202
peer_public=0303030303030303030303030303030303030303030303030303030303030303
peer_endpoint=127.0.0.1:51820
listen=127.0.0.1:0
device=yip0
";
        let cfg = Config::parse(raw).expect("valid config");
        let sock = bind_dataplane_udp(&cfg).expect("bind UDP");
        let bound = sock.local_addr().expect("local_addr");
        assert_ne!(bound.port(), 0);
        assert_eq!(
            bound.ip(),
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
        );
    }

    #[test]
    fn start_dns_if_enabled_respects_effective_flag() {
        let base = "\
local_private=0101010101010101010101010101010101010101010101010101010101010101
local_public=0202020202020202020202020202020202020202020202020202020202020202
peer_public=0303030303030303030303030303030303030303030303030303030303030303
peer_endpoint=127.0.0.1:51820
listen=127.0.0.1:0
device=yip0
";
        let cfg_off = Config::parse(&format!("{base}dns=off\n")).expect("valid cfg");
        let mut pm_off = PeerManager::new(
            cfg_off.local_private,
            cfg_off.local_public,
            &[],
            TunnelMode::L3Tun,
            None,
            None,
            false,
        );
        start_dns_if_enabled(&mut pm_off, &cfg_off);
        assert!(pm_off.dns_handle().is_none());
        let cfg_default = Config::parse(base).expect("valid cfg");
        start_dns_if_enabled(&mut pm_off, &cfg_default);
        assert!(pm_off.dns_handle().is_none(), "off by default");

        // Without a backend that can be told a port, it is always 53.
        let ip = std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
        assert_eq!(
            default_dns_listen(ip, crate::config::DnsMode::ResolvConf).port(),
            53
        );

        let cfg_on = Config::parse(&format!(
            "{base}dns=on\ndns_listen=127.0.0.1:0\ndns_mode=none\n"
        ))
        .expect("valid cfg");
        let mut pm_on = PeerManager::new(
            cfg_on.local_private,
            cfg_on.local_public,
            &[],
            TunnelMode::L3Tun,
            None,
            None,
            false,
        );
        start_dns_if_enabled(&mut pm_on, &cfg_on);
        let handle = pm_on.dns_handle().expect("dns handle should be started");
        assert!(handle.actual_listen_addr().is_some());
        handle.shutdown();
    }

    /// The relay data-plane loop keeps running until it is asked to stop.
    #[test]
    fn the_relay_loop_runs_until_it_is_asked_to_stop() {
        static STOP: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let (tun, _app) = UnixDatagram::pair().unwrap();
            let (sock, _relay_end) = UnixDatagram::pair().unwrap();
            let mut m =
                PeerManager::new([1; 32], [2; 32], &[], TunnelMode::L3Tun, None, None, false);
            m.set_stop_flag(&STOP);
            let relay = "127.0.0.1:9".parse().unwrap();
            let res = crate::relay_client::run_relay_tls(tun.as_raw_fd(), &mut m, relay, sock);
            let _ = tx.send(res.map_err(|e| e.to_string()));
        });
        assert!(
            rx.recv_timeout(std::time::Duration::from_millis(300))
                .is_err(),
            "it keeps running"
        );
        STOP.store(true, std::sync::atomic::Ordering::Relaxed);
        assert_eq!(
            rx.recv_timeout(std::time::Duration::from_secs(10)),
            Ok(Ok(()))
        );
    }

    #[test]
    fn the_transports_own_loops_return_when_asked_to_stop() {
        static STOP: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);
        type Loop = fn(std::os::fd::RawFd, &mut PeerManager) -> io::Result<()>;
        let loops: [(&str, Loop); 3] = [
            ("quic", |tun, m| {
                let sock = UdpSocket::bind("127.0.0.1:0")?;
                let peer = ([9; 32], sock.local_addr()?);
                crate::quic::run_quic(sock, tun, m, [2; 32], &[peer])
            }),
            ("tls", |tun, m| {
                let peer = ([1; 32], "127.0.0.1:9".parse().unwrap());
                let listen = "127.0.0.1:0".parse().unwrap();
                crate::tls::run_tls(tun, m, [2; 32], &[peer], None, listen, false, "example.com")
            }),
            ("relay", |tun, m| {
                let (sock, _other) = UnixDatagram::pair()?;
                let relay = "127.0.0.1:9".parse().unwrap();
                crate::relay_client::run_relay_tls(tun, m, relay, sock)
            }),
        ];
        for (name, run) in loops {
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let (tun, _app) = UnixDatagram::pair().unwrap();
                let mut m =
                    PeerManager::new([1; 32], [2; 32], &[], TunnelMode::L3Tun, None, None, false);
                m.set_stop_flag(&STOP);
                let _ = tx.send(run(tun.as_raw_fd(), &mut m).map_err(|e| e.to_string()));
            });
            let got = rx.recv_timeout(std::time::Duration::from_secs(10));
            assert_eq!(got, Ok(Ok(())), "{name}");
        }
    }

    #[test]
    fn configure_manager_and_start_mdns_if_enabled_honor_flags() {
        let raw = "\
local_private=0101010101010101010101010101010101010101010101010101010101010101
local_public=0202020202020202020202020202020202020202020202020202020202020202
peer_public=0303030303030303030303030303030303030303030303030303030303030303
peer_endpoint=127.0.0.1:51820
listen=127.0.0.1:0
device=yip0
";
        let mut cfg = Config::parse(raw).expect("valid config");
        let new_mgr = || {
            PeerManager::new(
                cfg.local_private,
                cfg.local_public,
                &[],
                crate::mode::TunnelMode::L3Tun,
                None,
                None,
                false,
            )
        };

        // configure_manager: mdns_enabled requires BOTH owns_membership && config.mdns_enabled.
        cfg.mdns_enabled = true;
        let mut m_non_owner = new_mgr();
        configure_manager(&mut m_non_owner, &cfg, false).unwrap();
        assert!(!m_non_owner.mdns_enabled());

        cfg.mdns_enabled = false;
        let mut m_disabled = new_mgr();
        configure_manager(&mut m_disabled, &cfg, true).unwrap();
        assert!(!m_disabled.mdns_enabled());
        start_mdns_if_enabled(&mut m_disabled, &cfg);
        assert!(m_disabled.mdns_handle().is_none());

        cfg.mdns_enabled = true;
        cfg.mdns_services = vec!["_ssh._tcp".to_owned()];
        let mut m_enabled = new_mgr();
        configure_manager(&mut m_enabled, &cfg, true).unwrap();
        assert!(m_enabled.mdns_enabled());
        start_mdns_if_enabled(&mut m_enabled, &cfg);
        let handle = m_enabled.mdns_handle().expect("mdns handle started");
        handle.shutdown();
    }

    #[test]
    fn run_reports_a_config_it_can_not_run() {
        let mut cfg = Config::parse(NODE).unwrap();
        cfg.xdp = true;
        cfg.transport = crate::config::TransportMode::Quic;
        assert_eq!(run(cfg).unwrap_err().kind(), io::ErrorKind::InvalidInput);
    }

    /// The response code of the stub to a query for all service types.
    fn ask_for_services(stub: std::net::SocketAddr, domain: &str) -> u8 {
        let mut query = vec![0, 7, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in "_services._dns-sd._udp".split('.').chain(domain.split('.')) {
            query.push(u8::try_from(label.len()).unwrap());
            query.extend_from_slice(label.as_bytes());
        }
        query.extend_from_slice(&[0, 0, 12, 0, 1]);
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        sock.set_read_timeout(Some(std::time::Duration::from_secs(10)))
            .unwrap();
        sock.send_to(&query, stub).unwrap();
        let mut buf = [0u8; 1500];
        let n = sock.recv(&mut buf).unwrap();
        assert!(n >= 12 && buf[1] == 7);
        buf[3] & 0x0f
    }

    #[test]
    fn without_mdns_the_stub_knows_no_services() {
        let text = format!("{NODE}dns=on\ndns_listen=127.0.0.1:0\n");
        let mut cfg = Config::parse(&text).unwrap();
        // The file refuses `mdns_services` without `mdns=on` (#567).
        cfg.mdns_services = vec!["_ssh._tcp".to_owned()];
        let mut pm = PeerManager::new([1; 32], [2; 32], &[], TunnelMode::L3Tun, None, None, false);
        configure_manager(&mut pm, &cfg, true).unwrap();
        start_dns_if_enabled(&mut pm, &cfg);
        start_mdns_if_enabled(&mut pm, &cfg);
        assert!(pm.mdns_handle().is_none());
        let dns = pm.dns_handle().unwrap();
        assert!(!dns.has_service_catalog());
        let stub = dns.actual_listen_addr().unwrap();
        let domain = dns.snapshot().mesh_domain.clone();
        assert_eq!(ask_for_services(stub, &domain), 3, "NXDOMAIN");

        // With the reflector's catalog, even an empty one, the name exists.
        dns.set_service_catalog(Some(Default::default()));
        assert_eq!(ask_for_services(stub, &domain), 0, "NOERROR");
    }

    const NODE: &str = "\
local_private=0101010101010101010101010101010101010101010101010101010101010101
local_public=0202020202020202020202020202020202020202020202020202020202020202
peer_public=0303030303030303030303030303030303030303030303030303030303030303
peer_endpoint=127.0.0.1:51820
listen=127.0.0.1:0
device=yip0
";

    #[test]
    fn tls_prebound_listener_updates_exit_listen_port() {
        let raw = "\
local_private=0101010101010101010101010101010101010101010101010101010101010101
local_public=ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
peer_public=0303030303030303030303030303030303030303030303030303030303030303
peer_endpoint=127.0.0.1:51820
listen=127.0.0.1:0
transport=tls
device=yip0
";
        let mut cfg = Config::parse(raw).expect("valid tls config");
        let tls_peers: Vec<([u8; 32], std::net::SocketAddr)> = cfg
            .peers
            .iter()
            .filter_map(|p| p.endpoint.map(|ep| (p.public_key, ep)))
            .collect();
        let listener = bind_dataplane_tls(&mut cfg, &tls_peers)
            .expect("bind_dataplane_tls should succeed")
            .expect("server peer should pre-bind a TCP listener");
        let bound_port = listener.local_addr().unwrap().port();
        assert_ne!(bound_port, 0);
        let listen = exit_listen(&cfg);
        assert!(listen.tcp);
        assert_eq!(listen.port, bound_port);
    }

    #[test]
    fn known_cache_selected_for_require_exit_without_control_state_and_confirm_persists() {
        let mut cfg = cfg_with("require_exit=true\n");
        assert!(cfg.control_state.is_none());
        let path = known_addrs_path(&cfg)
            .expect("require_exit=true without control_state must select a fallback known cache");
        assert!(
            path.to_string_lossy().contains("yip0"),
            "fallback path should be scoped to device: {}",
            path.display()
        );

        // When require_exit=false and control_state=None, no cache file is needed.
        cfg.require_exit = false;
        assert!(known_addrs_path(&cfg).is_none());

        // Verify confirm() persists a resolved relay IP into an opened cache file.
        let dir = std::env::temp_dir().join(format!("yip-relay-known-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let file = dir.join("nested").join("known-yip0.json");
        crate::known::open(file.clone());
        let host = "relay-persist-test.invalid";
        let addr = std::net::SocketAddr::from(([192, 0, 2, 77], 443));
        crate::known::or_last_known(host, 443, Ok(vec![addr])).unwrap();
        crate::known::confirm(addr.ip());
        let saved = std::fs::read_to_string(&file).expect("known cache file should be written");
        assert!(saved.contains("192.0.2.77"), "{saved}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A certificate with another ML-KEM key than the node's own, and a
    /// link-local mesh address, are said at start.
    #[test]
    fn what_keeps_peers_away_is_said_at_start() {
        let base = "local_private=0101010101010101010101010101010101010101010101010101010101010101
local_public=0202020202020202020202020202020202020202020202020202020202020202
listen=127.0.0.1:51820
device=yip0
device_kind=tun
peer_public=0303030303030303030303030303030303030303030303030303030303030303
peer_endpoint=127.0.0.1:51821
";
        let mut cfg = Config::parse(base).unwrap();
        assert!(start_notes(&cfg).is_empty());

        let own = cfg.local_pq_keypair(cfg.kem).0.as_bytes().to_vec();
        cfg.cert = Some(yip_membership::Cert {
            version: 1,
            member_pubkey: cfg.local_public,
            member_sign_pubkey: [0; 32],
            network_id: [0; 16],
            not_before: 0,
            not_after: 1,
            tags: vec![(yip_membership::TAG_PQ_ENCAPS_KEY, own)],
            ca_sig: [0; 64],
        });
        assert!(start_notes(&cfg).is_empty());
        cfg.local_pq_seed = Some([7; 64]);
        let notes = start_notes(&cfg);
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(notes[0].contains("certificate"), "{notes:?}");

        cfg.cert = None;
        cfg.node_ipv4 = Some(("169.254.7.7".parse().unwrap(), 16));
        let notes = start_notes(&cfg);
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(notes[0].contains("169.254.7.7"), "{notes:?}");
        cfg.device_kind = TunnelMode::L2Tap;
        assert!(start_notes(&cfg).is_empty(), "a TAP carries the whole link");
        cfg.device_kind = TunnelMode::L3Tun;
        cfg.node_ipv4 = Some(("10.1.2.3".parse().unwrap(), 16));
        assert!(start_notes(&cfg).is_empty());
    }
}
