//! Full Windows data plane and service runner for `yipd` (#408, #555).
//!
//! Runs the complete `PeerManager` / `DataPlane` (PQNoise-IKpsk2 + ML-KEM,
//! ChaCha20-Poly1305, FEC/ARQ, obfuscation/DAITA, membership/CA, UDP
//! rendezvous, `yip-ctrl` netmap sync, Prometheus metrics, and named-pipe
//! control server) over a Wintun L3 adapter.

use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use yip_io::poll::{Dispatch, DispatchOut, EgressDatagram, MAX_TUN_READS_PER_WAKE};
use yip_io::{DEFAULT_SOCKET_BUFFER_BYTES, MAX_WIRE_DATAGRAM};

use crate::config::{Config, Rendezvous};
use crate::control::{ControlHandle, DEFAULT_CONTROL_PIPE};
use crate::membership::Membership;
use crate::mode::TunnelMode;
use crate::peer_manager::PeerManager;
use crate::rendezvous::ConfiguredServerRendezvous;
use crate::tunnel::{relay_id, DEFAULT_TUN_MTU};

pub use yip_windows::dll::WINTUN_DLL_ENV;

/// Process-wide hardening, first thing in `main`: DLLs loaded by name are
/// searched for in System32 only, never the current directory or `PATH`
/// (yipd runs as LocalSystem).
pub fn harden_process() -> io::Result<()> {
    yip_windows::device::harden_dll_search()
}

/// The pipe `config` asks for, else `\\.\pipe\yipd` (yip-client's
/// default): unlike the Unix socket, the pipe is always served, as it is
/// the only way to reach the daemon.
pub fn control_pipe(config: &Config) -> PathBuf {
    config
        .control_socket
        .clone()
        .unwrap_or_else(|| PathBuf::from(DEFAULT_CONTROL_PIPE))
}

/// The error for something yipd cannot do on Windows yet.
pub fn unsupported(what: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        format!("{what} is not supported on Windows yet"),
    )
}

/// Run as a Windows Service (`NT SERVICE\yipd`) under the Service Control Manager.
pub fn start_service(config: Config) -> io::Result<()> {
    yip_windows::service::run_as_service("yipd", move || start(config))
}

/// Start the daemon from a parsed config: install Ctrl-C handler and run the
/// full Wintun + UDP data plane.
pub fn start(config: Config) -> io::Result<()> {
    let _ = yip_windows::service::install_ctrl_c_handler();
    run(config)
}

fn resolve_udp_rendezvous(r: &Rendezvous) -> io::Result<SocketAddr> {
    match r {
        Rendezvous::Udp(addr) => Ok(*addr),
        Rendezvous::HostUdp { host, port } => (host.as_str(), *port)
            .to_socket_addrs()?
            .next()
            .ok_or_else(|| io::Error::other(format!("could not resolve rendezvous {host}:{port}"))),
        Rendezvous::Tls { .. } | Rendezvous::Reality { .. } => {
            Err(unsupported("TLS/REALITY rendezvous transport"))
        }
    }
}

fn build_membership(config: &Config) -> io::Result<Option<Membership>> {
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
            let mut m = Membership::with_device_name(
                config.ca_public.clone(),
                network_id,
                cert.clone(),
                sign_priv,
                roots.clone(),
                crate::membership::own_endpoints(config.listen, cert, &config.advertise),
                Some(resolved_name),
            );
            m.set_endpoints_fixed(!config.advertise.is_empty());
            Ok(Some(m))
        }
        _ => Ok(None),
    }
}

fn build_manager(
    config: &Config,
    configured_listen: SocketAddr,
    control: ControlHandle,
) -> io::Result<PeerManager> {
    let membership = build_membership(config)?;
    let rendezvous: Option<Box<dyn crate::rendezvous::Rendezvous>> = match &config.rendezvous {
        Some(r) => {
            let addr = resolve_udp_rendezvous(r)?;
            Some(Box::new(ConfiguredServerRendezvous::new(addr)))
        }
        None => None,
    };

    let mut manager = PeerManager::new(
        config.local_private,
        config.local_public,
        &config.peers,
        TunnelMode::L3Tun,
        rendezvous,
        membership,
        false,
    );
    if let Some(primary) = &config.rendezvous {
        manager.set_primary_relay_id(relay_id(primary));
    }
    if let Some(sec) = &config.rendezvous_secondary {
        if let Ok(addr) = resolve_udp_rendezvous(sec) {
            manager.add_relay(
                relay_id(sec),
                Box::new(ConfiguredServerRendezvous::new(addr)),
            );
        }
    }

    manager.set_obf_psk(config.obf_psk);
    manager.set_kem(config.kem);
    manager.set_local_pq_seed(config.local_pq_seed.as_ref());
    manager.set_traffic_defense(config.traffic_defense.clone());
    manager.set_learn_address(config.learn_address);
    manager.set_nat_port_prediction(config.nat_port_prediction);
    manager.set_cert_override(config.cert_override.clone());
    manager.set_peer_allowed_ips(config.peer_allowed_ips.clone());
    manager.set_peer_allowed_ips_v6(config.peer_allowed_ips_v6.clone());
    let local_ipv4 = config
        .node_ipv4
        .or_else(|| config.cert.as_ref().and_then(|c| c.node_ipv4()));
    manager.set_local_ipv4(local_ipv4);
    manager.set_listen_addr(configured_listen);
    manager.set_bound_listen_addr(config.listen);
    manager.set_config_path(config.config_path.clone());
    manager.set_running_config(config);
    manager.set_control(Some(control), config.device.clone(), Instant::now());

    manager.set_ca_keys_configured(!config.ca_public.is_empty());
    manager.set_exit_options(config.exit_local.clone(), config.require_exit);
    manager.set_bert_policy(config.bert);
    manager.set_mtu(config.mtu.unwrap_or(DEFAULT_TUN_MTU));
    if let Some(fec) = config.fec {
        manager.set_fec_config(fec);
    }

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
        let netmap = config
            .control_state
            .as_deref()
            .map(|state| crate::ctrl_state::NetmapFile {
                path: crate::ctrl_state::netmap_path(state),
                seal: crate::ctrl_state::NetmapSeal::new(&config.local_private, &mesh_id, &node_id),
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

    Ok(manager)
}

fn collect_initial_routes(config: &Config) -> Vec<(IpAddr, u8)> {
    let mut routes = Vec::new();
    let dynamic_mesh =
        config.cert.is_some() || config.rendezvous.is_some() || config.roots.is_some();
    if dynamic_mesh {
        routes.push((
            IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0)),
            crate::addr::MESH_PREFIX_LEN,
        ));
    }
    for p in &config.peers {
        routes.push((IpAddr::V6(crate::addr::node_addr(&p.public_key)), 128));
    }
    for v4s in config.peer_allowed_ips.values() {
        for &(net, pfx) in v4s {
            routes.push((IpAddr::V4(net), pfx));
        }
    }
    for v6s in config.peer_allowed_ips_v6.values() {
        for &(net, pfx) in v6s {
            routes.push((IpAddr::V6(net), pfx));
        }
    }
    routes
}

fn flush_udp(udp: &std::net::UdpSocket, tx: &mut Vec<EgressDatagram>) {
    for dg in tx.drain(..) {
        if let Err(e) = udp.send_to(&dg.bytes, dg.dst) {
            yip_io::send_error::note_dropped(&e, 1);
        }
    }
}

fn write_tun_out(device: &yip_windows::device::WintunDevice, out: DispatchOut<'_>) {
    match out {
        DispatchOut::None | DispatchOut::Udp(_) => {}
        DispatchOut::Tun(pkt) | DispatchOut::Both(pkt, _) => {
            let _ = device.send_packet(pkt);
        }
        DispatchOut::TunBatch(pkts) | DispatchOut::TunBatchThenUdp(pkts, _) => {
            for pkt in pkts {
                let _ = device.send_packet(pkt);
            }
        }
    }
}

/// Run the full Windows daemon: bind control pipe + UDP socket, open and
/// configure Wintun adapter, and drive `PeerManager` until Ctrl-C or SCM stop.
pub fn run(mut config: Config) -> io::Result<()> {
    let configured_listen = config.listen;
    let udp = crate::port::bind_udp(config.listen, config.listen_port_auto)?;
    config.listen = udp.local_addr()?;
    let _ = yip_io::set_socket_buffers(&udp, DEFAULT_SOCKET_BUFFER_BYTES);
    udp.set_nonblocking(true)?;

    let pipe = control_pipe(&config);
    let control = ControlHandle::bind_configured(&pipe, &config.control_roles)?;
    eprintln!("yipd: control: listening on {}", pipe.display());

    let dll = std::env::var_os(WINTUN_DLL_ENV).map(PathBuf::from);
    let device = yip_windows::device::WintunDevice::open(dll.as_deref(), &config.device)?;
    let if_name = device.name().unwrap_or_else(|_| config.device.clone());
    let if_index = device.index()?;
    eprintln!("yipd: opened Wintun adapter {if_name} (index {if_index})");

    let mut manager = build_manager(&config, configured_listen, control)?;
    let mtu = u16::try_from(config.mtu.unwrap_or(DEFAULT_TUN_MTU)).unwrap_or(1400);
    let derived_symbol_size = mtu.saturating_add(48);
    manager.set_data_symbol_size(derived_symbol_size);

    let local_ipv4 = config
        .node_ipv4
        .or_else(|| config.cert.as_ref().and_then(|c| c.node_ipv4()));
    let routes = collect_initial_routes(&config);
    yip_windows::netcfg::configure_adapter(
        if_index,
        mtu,
        manager.local_addr(),
        local_ipv4,
        &routes,
    )?;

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

    let (tun_tx, tun_rx) = mpsc::sync_channel::<Vec<u8>>(4096);
    let reader = device.reader();
    let reader_thread = std::thread::Builder::new()
        .name("yipd-wintun-rx".into())
        .spawn(move || {
            while !yip_windows::service::stop_requested() {
                match reader.receive_blocking() {
                    Ok(pkt) => {
                        if tun_tx.try_send(pkt).is_err() {
                            // Drop under backpressure like a full TUN queue.
                        }
                    }
                    Err(e) => {
                        if !yip_windows::service::stop_requested() {
                            eprintln!("yipd: wintun reader stopped: {e}");
                        }
                        break;
                    }
                }
            }
        })?;

    eprintln!(
        "yipd: Windows data plane running on {} (mesh {}/128, Wintun {if_name})",
        config.listen,
        manager.local_addr()
    );

    let start = Instant::now();
    let mut recv_buf = [0u8; MAX_WIRE_DATAGRAM];
    let mut tx: Vec<EgressDatagram> = Vec::with_capacity(128);
    let mut tun_drain: Vec<Vec<u8>> = Vec::with_capacity(64);
    let mut recv_errors = yip_io::send_error::RecvErrors::new();
    let mut last_tick_ms: u64 = 0;

    while !yip_windows::service::stop_requested()
        && !yip_io::signal::stop_requested()
        && !Dispatch::should_stop(&manager)
    {
        let now_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
        let mut did_work = false;

        // 1. Drain inbound UDP datagrams.
        for _ in 0..64 {
            match udp.recv_from(&mut recv_buf) {
                Ok((n, src)) => {
                    did_work = true;
                    recv_errors.received();
                    let out = Dispatch::on_udp(&mut manager, src, &recv_buf[..n], now_ms, &mut tx);
                    write_tun_out(&device, out);
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => {
                    if !recv_errors.soft(&e) {
                        eprintln!("yipd: fatal UDP recv error: {e}");
                        yip_windows::service::request_stop();
                    }
                    break;
                }
            }
        }
        flush_udp(&udp, &mut tx);
        Dispatch::recycle(&mut manager, &mut tx);

        // 2. Drain outbound packets from Wintun reader thread.
        let mut tun_count = 0usize;
        while tun_count < MAX_TUN_READS_PER_WAKE {
            match tun_rx.try_recv() {
                Ok(pkt) => {
                    did_work = true;
                    tun_count += 1;
                    Dispatch::on_tun(&mut manager, &pkt, now_ms, &mut tx);
                }
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => {
                    yip_windows::service::request_stop();
                    break;
                }
            }
        }
        if tun_count > 0 {
            Dispatch::finish_tun(&mut manager, now_ms, &mut tx);
            flush_udp(&udp, &mut tx);
            Dispatch::recycle(&mut manager, &mut tx);
        }

        // 3. Flush any delayed copies/FEC packets due now.
        if Dispatch::next_flush_ms(&manager, now_ms) == Some(0) {
            did_work = true;
            Dispatch::flush_due(&mut manager, now_ms, &mut tx);
            flush_udp(&udp, &mut tx);
            Dispatch::recycle(&mut manager, &mut tx);
        }

        // 4. Periodic tick (handshakes, rekeys, ARQ, ctrl_sync, named-pipe control).
        if now_ms.saturating_sub(last_tick_ms) >= 10 {
            last_tick_ms = now_ms;
            Dispatch::tick(&mut manager, now_ms, &mut tx);
            flush_udp(&udp, &mut tx);
            Dispatch::recycle(&mut manager, &mut tx);
            Dispatch::drain_tun(&mut manager, &mut tun_drain);
            for pkt in tun_drain.drain(..) {
                if let Err(e) = device.send_packet(&pkt) {
                    eprintln!("yipd: wintun send error: {e}");
                }
            }
        }

        if !did_work {
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    let _ = device.shutdown();
    let _ = reader_thread.join();
    Ok(())
}
