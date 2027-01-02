//! What a config reload can and cannot apply (#567).
//!
//! A reload (`SIGHUP`, or `yipctl reload`) re-reads the file and applies
//! what can change while running: peers, allowed IPs, FEC, DAITA, `kem`,
//! `learn_address`, `nat_port_prediction`, the mesh names and the DNS
//! stub's rules. Everything else is bound at start. [`not_applied`]
//! names each such key the new file changes, so the reload reports it as
//! `restart required` instead of taking it in silence. It destructures
//! [`Config`] and [`PeerConfig`] without `..`: a new field does not
//! compile until it is sorted here into applied or reported.

use std::sync::atomic::{AtomicBool, Ordering};

use crate::config::{Config, PeerConfig};

/// Set by the `SIGHUP` handler; the shard-0 (or single-shard) manager
/// reads and clears it on its next tick.
pub static SIGHUP: AtomicBool = AtomicBool::new(false);

/// Make `SIGHUP` ask for a reload instead of terminating yipd. Called at
/// the top of daemon start, before the config file is read, so a `SIGHUP`
/// during start is a reload request for the first tick, not a kill.
pub fn install_sighup() -> std::io::Result<()> {
    yip_io::signal::reload_on_hup(&SIGHUP)
}

impl super::PeerManager {
    /// Wire this manager to the `SIGHUP` flag (`None`: never reload on a
    /// signal). Only the manager that owns the control socket (shard 0)
    /// gets it; it broadcasts the reload to the other shards.
    pub fn set_reload_signal(&mut self, flag: Option<&'static AtomicBool>) {
        self.reload_signal = flag;
    }

    /// Whether this manager reloads on `SIGHUP`.
    pub fn reloads_on_signal(&self) -> bool {
        self.reload_signal.is_some()
    }

    /// The config this node runs: the file as read at start (with the
    /// command line's overrides), updated by each reload for what it
    /// applied. A reload compares against it.
    pub fn set_running_config(&mut self, config: &Config) {
        self.running_config = Some(Box::new(config.clone()));
    }

    /// Reload the config file if a `SIGHUP` came in since the last tick.
    /// The flag is cleared before the file is read: several signals in a
    /// row are one reload, and one arriving during it asks for another.
    pub(super) fn reload_if_signalled(&mut self) {
        let Some(flag) = self.reload_signal else {
            return;
        };
        if !flag.swap(false, Ordering::AcqRel) {
            return;
        }
        match self.reload_config(None) {
            Ok(report) => eprintln!("yipd: SIGHUP: {}", report.summary()),
            Err(e) => {
                eprintln!("yipd: SIGHUP: reload failed, the running configuration is kept: {e}")
            }
        }
    }
}

/// The interface IPv4 address a config gives: `ipv4=` / `overlay_ip=`, or
/// the certificate's.
fn effective_ipv4(c: &Config) -> Option<(std::net::Ipv4Addr, u8)> {
    c.node_ipv4
        .or_else(|| c.cert.as_ref().and_then(|cert| cert.node_ipv4()))
}

/// Whether the file's certificate is older than the one the node runs
/// with: a renewal that could not be saved over it (#567).
pub(super) fn holds_an_older_cert(running: &Config, new: &Config) -> bool {
    match (&running.cert, &new.cert) {
        (Some(run), Some(file)) => file.not_before < run.not_before,
        _ => false,
    }
}

/// The keys `new` changes that a running node cannot apply, in the order
/// they matter: what widens what the node accepts first.
///
/// `local_private`, `local_public`, `local_pq_seed`, `device`, the listen port, the
/// `control_*` roles, and (with membership) the `cert=` path and
/// `threshold_ca_server` are not here: `reload_config` refuses a file
/// that changes them. The certificate's contents are compared with the
/// one `running` holds.
pub(super) fn not_applied(running: &Config, new: &Config) -> Vec<&'static str> {
    let Config {
        // Refused by `reload_config` when changed.
        local_private: _,
        local_public: _,
        local_pq_seed: _,
        device: _,
        control_roles: _,
        cert_path: _,
        // Applied by `reload_config`.
        peers,
        learn_address: _,
        nat_port_prediction: _,
        cover_traffic_ms: _,
        traffic_defense: _,
        kem: _,
        peer_allowed_ips: _,
        peer_allowed_ips_v6: _,
        fec,
        network_name: _,
        dns_suffix: _,
        dns_mode: _,
        split_dns: _,
        dns_allow_cidrs: _,
        control_accept_split_dns: _,
        require_exit: _,
        exit_local: _,
        // The name comes from `device_name`, or with `publish_hostname=false`
        // from the node; without either the running name stays.
        device_name,
        publish_hostname,
        // Compared by `reload_config` with the DNS stub as it runs.
        dns_enabled: _,
        dns_listen: _,
        // Not a key: the command line's `--cert`, the file's own path, and
        // the overrides, which `reload_config` applies again.
        cert_override: _,
        config_path: _,
        cli_overrides: _,
        // `--accept-dns`, which `reload_config` applies again.
        accept_dns: _,
        control_socket_optional: _,
        // Compared with the certificate the node runs with, which
        // `reload_config` puts in `running` (a renewal replaces it).
        cert,
        // Spent at the first enrolment; a saved enrolment ignores it.
        control_ticket: _,
        // Bound at start.
        listen,
        listen_port_auto,
        advertise,
        device_kind,
        mdns_enabled,
        mdns_services,
        mdns_interfaces,
        mdns_rate_limit,
        rendezvous,
        rendezvous_secondary,
        ca_public,
        roots,
        member_sign_private,
        network_id,
        threshold_ca_server,
        obf_psk,
        transport,
        tls_sni,
        // Derived from the peers when left on auto: compared as set.
        shards: _,
        crypto_workers: _,
        shards_set,
        crypto_workers_set,
        shard_cpu_offset,
        pipeline,
        pipeline_workers,
        fec_codec,
        control_socket,
        mtu,
        metrics_listen,
        driver,
        xdp,
        xdp_ifname,
        xdp_mode,
        allow_plaintext_gossip,
        node_ipv4: _,
        advertise_routes_v4,
        control_url,
        control_mesh_id,
        control_node_id,
        control_sign_private,
        control_ca,
        control_insecure,
        control_public,
        control_allow_unsigned_map,
        control_require_signed_map,
        control_endpoint,
        control_state,
        control_max_offline,
        control_allow_exit,
        control_accept_v4,
        control_accept_v6,
        bert: _,
    } = new;
    let r = running;
    let mut out: Vec<&'static str> = Vec::new();
    let mut flag = |changed: bool, key: &'static str| {
        if changed && !out.contains(&key) {
            out.push(key);
        }
    };

    // What the node accepts, and from whom.
    flag(
        *control_allow_exit != r.control_allow_exit,
        "control_allow_exit",
    );
    flag(
        *control_accept_v4 != r.control_accept_v4 || *control_accept_v6 != r.control_accept_v6,
        "control_accept_routes",
    );
    flag(
        *allow_plaintext_gossip != r.allow_plaintext_gossip,
        "allow_plaintext_gossip",
    );
    flag(*ca_public != r.ca_public, "ca_public");
    flag(*roots != r.roots, "roots");
    flag(*network_id != r.network_id, "network_id");
    // An older certificate in the file is a renewal that was not saved:
    // `reload_config` says so instead of asking for a restart that would
    // load it.
    flag(*cert != r.cert && !holds_an_older_cert(r, new), "cert");
    for p in peers {
        let PeerConfig {
            public_key,
            endpoint: _,
            alias: _,
            kem,
            pq_public_key,
        } = p;
        if let Some(old) = r.peers.iter().find(|o| o.public_key == *public_key) {
            flag(*pq_public_key != old.pq_public_key, "pq_public_key");
            // A changed override applies; a removed one leaves the old.
            flag(kem.is_none() && old.kem.is_some(), "kem");
        }
    }
    flag(
        *member_sign_private != r.member_sign_private,
        "member_sign_private",
    );
    flag(*control_public != r.control_public, "control_public");
    flag(
        *control_require_signed_map != r.control_require_signed_map,
        "control_require_signed_map",
    );
    flag(
        *control_allow_unsigned_map != r.control_allow_unsigned_map,
        "control_allow_unsigned_map",
    );
    flag(*control_insecure != r.control_insecure, "control_insecure");
    flag(*control_ca != r.control_ca, "control_ca");
    flag(*obf_psk != r.obf_psk, "obf_psk");

    // The transport and the event loop.
    flag(*transport != r.transport, "transport");
    flag(*tls_sni != r.tls_sni, "tls_sni");
    flag(*shards_set != r.shards_set, "shards");
    flag(*shard_cpu_offset != r.shard_cpu_offset, "shard_cpu_offset");
    flag(
        *crypto_workers_set != r.crypto_workers_set,
        "crypto_workers",
    );
    flag(*pipeline != r.pipeline, "pipeline");
    flag(*pipeline_workers != r.pipeline_workers, "pipeline_workers");
    flag(*fec_codec != r.fec_codec, "fec_codec");
    flag(*driver != r.driver, "driver");
    flag(*xdp != r.xdp, "xdp");
    flag(*xdp_ifname != r.xdp_ifname, "xdp_ifname");
    flag(*xdp_mode != r.xdp_mode, "xdp_mode");
    flag(*metrics_listen != r.metrics_listen, "metrics_listen");
    flag(*control_socket != r.control_socket, "control_socket");
    // Effective values: no `mtu=` is the default the device got (#560).
    let device_mtu = |m: Option<u32>| m.unwrap_or(crate::tunnel::DEFAULT_TUN_MTU);
    flag(device_mtu(*mtu) != device_mtu(r.mtu), "mtu");
    // A preset that is set applies; one removed leaves the last.
    flag(fec.is_none() && r.fec.is_some(), "fec_preset");

    // Addresses and relays.
    flag(*rendezvous != r.rendezvous, "rendezvous");
    flag(
        *rendezvous_secondary != r.rendezvous_secondary,
        "rendezvous_secondary",
    );
    flag(effective_ipv4(new) != effective_ipv4(r), "ipv4");
    // The port is refused when changed; the bound address keeps the
    // configured IP.
    flag(
        listen.ip() != r.listen.ip() || *listen_port_auto != r.listen_port_auto,
        "listen",
    );
    flag(*advertise != r.advertise, "advertise");
    flag(
        *advertise_routes_v4 != r.advertise_routes_v4,
        "advertise_routes",
    );
    flag(*device_kind != r.device_kind, "device_kind");
    // Without `device_name`, and with `publish_hostname` on, a reload
    // leaves the running name: taking `device_name` away, or switching
    // `publish_hostname` on, needs a restart.
    let keeps_name = device_name.is_none() && *publish_hostname;
    flag(keeps_name && r.device_name.is_some(), "device_name");
    flag(keeps_name && !r.publish_hostname, "publish_hostname");
    flag(
        *mdns_enabled != r.mdns_enabled
            || *mdns_services != r.mdns_services
            || *mdns_interfaces != r.mdns_interfaces
            || *mdns_rate_limit != r.mdns_rate_limit,
        "mdns",
    );
    flag(
        *threshold_ca_server != r.threshold_ca_server,
        "threshold_ca_server",
    );

    // The controller connection.
    flag(*control_url != r.control_url, "control_url");
    flag(*control_endpoint != r.control_endpoint, "control_endpoint");
    flag(
        *control_state != r.control_state
            || *control_mesh_id != r.control_mesh_id
            || *control_node_id != r.control_node_id
            || *control_sign_private != r.control_sign_private,
        "control_state",
    );
    flag(
        *control_max_offline != r.control_max_offline,
        "control_max_offline",
    );
    out
}

/// After a reload, bring `running` up to what it applied: the peers (each
/// keeping the `pq_public_key`, and a removed `kem` override, it runs
/// with) and a set FEC preset. The keys [`not_applied`] reports stay at
/// their running values, so the next reload reports them again.
pub(super) fn carry_applied(running: &mut Config, new: &Config) {
    let peers = new
        .peers
        .iter()
        .map(|p| {
            let mut kept = p.clone();
            if let Some(old) = running.peers.iter().find(|o| o.public_key == p.public_key) {
                kept.pq_public_key.clone_from(&old.pq_public_key);
                if p.kem.is_none() {
                    kept.kem = old.kem;
                }
            }
            kept
        })
        .collect();
    running.peers = peers;
    if new.fec.is_some() {
        running.fec = new.fec;
    }
}

/// After a reload that set this node's name (from `device_name`, or with
/// `publish_hostname=false` without it), bring `running` up to it.
pub(super) fn carry_name(running: &mut Config, new: &Config) {
    running.device_name.clone_from(&new.device_name);
    running.publish_hostname = new.publish_hostname;
}
