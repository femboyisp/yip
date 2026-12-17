#![forbid(unsafe_code)]

//! `yip-ctrl` CLI and coordination service entrypoint (#370).
//!
//! Subcommands:
//! - `yip-ctrl serve --listen <addr> --db <path> --admin-token-file <path> [--trusted-proxy <ip,...>]
//!   [--netmap-signing-key <path>] [--netmap-previous-key <path>] [--netmap-new-key] [--relay-signing-key <path> [--relay-dwell-secs <s>] [--relay-hydrate-timeout-secs <s>]
//!   [--relay-max-moves <n>] [--relay-unhealthy-hold-secs <s>]]`
//! - `yip-ctrl mesh create --db <path> --name <name> [--ipv4-cidr <cidr>] [--ipv6-cidr <cidr>] [--ca-addr <addr>] [--ca-public <hex>]`
//! - `yip-ctrl ticket create --db <path> --mesh <mesh_id> [--max-uses <n>] [--ttl-secs <secs>] [--bootstrap-token <hex>]`

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

use tokio::net::TcpListener;
use tokio::sync::watch;
use yip_ctrl::http::{serve_http, CtrlServerState};
use yip_ctrl::netmap_sign::{
    default_key_path, load_checked_netmap_signer, rotation_report, spawn_rotation_reports,
    KeyRecord, NetmapSigner,
};
use yip_ctrl::presence::PresenceHub;
use yip_ctrl::relay_http::{
    load_or_create_relay_key, spawn_relay_reconciler, validate_timings, RECONCILE_INTERVAL,
    RELAY_LONG_POLL_TIMEOUT,
};
use yip_ctrl::relay_hub::RelayHub;
use yip_ctrl::relay_reconcile::MoveTimings;
use yip_ctrl::store::StoreHandle;
use yip_proto::ctrl::{CreateMeshRequest, CreateTicketRequest};

fn parse_flags(args: &[String]) -> HashMap<String, String> {
    let mut flags = HashMap::new();
    let mut i = 0;
    while i < args.len() {
        if let Some(key) = args[i].strip_prefix("--") {
            if let Some((k, v)) = key.split_once('=') {
                flags.insert(k.to_string(), v.to_string());
            } else if i + 1 < args.len() && !args[i + 1].starts_with("--") {
                flags.insert(key.to_string(), args[i + 1].clone());
                i += 1;
            } else {
                flags.insert(key.to_string(), "true".to_string());
            }
        }
        i += 1;
    }
    flags
}

/// A numeric `--flag`, or `default` when absent; exits on a bad value.
fn num_flag<T: std::str::FromStr>(flags: &HashMap<String, String>, name: &str, default: T) -> T {
    match flags.get(name) {
        None => default,
        Some(s) => s.parse().unwrap_or_else(|_| {
            eprintln!("error: invalid --{name} '{s}'");
            std::process::exit(2);
        }),
    }
}

/// A `--flag <path>`'s path, `None` when absent; exits when it has none.
fn path_flag(flags: &HashMap<String, String>, name: &str) -> Option<PathBuf> {
    flags.get(name).map(|p| {
        if p == "true" {
            eprintln!("error: --{name} needs a path");
            std::process::exit(2);
        }
        PathBuf::from(p)
    })
}

/// The network map signing key (#464): `--netmap-signing-key`, else
/// `<db>.netmap-key`, checked against the key the database's nodes pinned
/// ([`load_checked_netmap_signer`]), and the record to make once serving.
fn netmap_signer(
    flags: &HashMap<String, String>,
    db: &std::path::Path,
) -> Result<(NetmapSigner, KeyRecord), String> {
    let key = path_flag(flags, "netmap-signing-key").unwrap_or_else(|| default_key_path(db));
    let previous = path_flag(flags, "netmap-previous-key");
    let new_key = flags.contains_key("netmap-new-key");
    load_checked_netmap_signer(db, &key, previous.as_deref(), new_key)
}

/// How often a key rotation's progress is logged (#478).
const ROTATION_REPORT_INTERVAL: std::time::Duration = std::time::Duration::from_secs(3600);

/// The relay move timings from the `--relay-*` flags (spec defaults).
fn relay_timings(flags: &HashMap<String, String>) -> MoveTimings {
    let d = MoveTimings::default();
    let t = MoveTimings {
        dwell_secs: num_flag(flags, "relay-dwell-secs", d.dwell_secs),
        hydrate_timeout_secs: num_flag(flags, "relay-hydrate-timeout-secs", d.hydrate_timeout_secs),
        unhealthy_after_secs: d.unhealthy_after_secs,
        max_moves: num_flag(flags, "relay-max-moves", d.max_moves),
        unhealthy_hold_secs: num_flag(flags, "relay-unhealthy-hold-secs", d.unhealthy_hold_secs),
    };
    if let Err(e) = validate_timings(&t, RELAY_LONG_POLL_TIMEOUT) {
        eprintln!("error: {e}");
        std::process::exit(2);
    }
    t
}

fn print_usage() {
    eprintln!(
        "yip-ctrl — self-hosted yip coordination service\n\n\
         Usage:\n  \
           yip-ctrl serve --listen <ip:port> --db <sqlite-path> --admin-token-file <path> [--trusted-proxy <ip,...>]\n      \
             [--netmap-signing-key <path> (default <db>.netmap-key)] [--netmap-previous-key <path>] [--netmap-new-key]\n      \
             [--relay-signing-key <path> [--relay-dwell-secs 50] [--relay-hydrate-timeout-secs 60]\n      \
             [--relay-max-moves 50] [--relay-unhealthy-hold-secs 600]]\n  \
           yip-ctrl mesh create --db <sqlite-path> --name <name> [--ipv4-cidr 10.42.0.0/16] [--ipv6-cidr <cidr>] [--ca-addr <ip:port>] [--ca-public <hex64>]\n  \
           yip-ctrl ticket create --db <sqlite-path> --mesh <mesh_id> [--max-uses 1] [--ttl-secs 3600] [--bootstrap-token <hex>]"
    );
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args[0] == "--help" || args[0] == "-h" {
        print_usage();
        return;
    }

    match args[0].as_str() {
        "serve" => {
            let flags = parse_flags(&args[1..]);
            let listen = flags
                .get("listen")
                .cloned()
                .unwrap_or_else(|| "127.0.0.1:8080".into());
            let db = PathBuf::from(
                flags
                    .get("db")
                    .cloned()
                    .unwrap_or_else(|| "yip-ctrl.db".into()),
            );
            let admin_token = yip_ctrl::http::load_admin_token(
                flags.get("admin-token").map(String::as_str),
                flags.get("admin-token-file").map(String::as_str),
                std::env::var("YIP_CTRL_ADMIN_TOKEN").ok(),
            )
            .unwrap_or_else(|e| {
                eprintln!("error: {e}");
                std::process::exit(2);
            });
            if flags.contains_key("admin-token") && !flags.contains_key("admin-token-file") {
                eprintln!(
                    "warning: --admin-token is visible to other local users in the process list; \
                     prefer --admin-token-file or YIP_CTRL_ADMIN_TOKEN"
                );
            }

            let relay_key = flags.get("relay-signing-key").map(|path| {
                if path == "true" {
                    eprintln!("error: --relay-signing-key needs a path");
                    std::process::exit(2);
                }
                let key =
                    load_or_create_relay_key(std::path::Path::new(path)).unwrap_or_else(|e| {
                        eprintln!("error: {e}");
                        std::process::exit(2);
                    });
                let pk: String = key
                    .verifying_key()
                    .to_bytes()
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect();
                eprintln!("relay manifest key: {pk}");
                Arc::new(key)
            });
            let timings = relay_timings(&flags);
            let (netmap_key, key_record) = netmap_signer(&flags, &db).unwrap_or_else(|e| {
                eprintln!("error: {e}");
                std::process::exit(2);
            });
            if let Some(w) = key_record.warning() {
                eprintln!("{w}");
            }
            let netmap_key = Arc::new(netmap_key);
            // Nodes pin this (`control_public=` on a node enrolled earlier).
            eprintln!("netmap signing key: {}", netmap_key.public_hex());

            let presence = Arc::new(PresenceHub::new());
            let store =
                StoreHandle::open(&db, presence, Arc::new(RelayHub::new())).unwrap_or_else(|e| {
                    eprintln!("error: failed to open database {}: {e}", db.display());
                    std::process::exit(1);
                });
            let listener = TcpListener::bind(&listen).await.unwrap_or_else(|e| {
                eprintln!("error: failed to bind {listen}: {e}");
                std::process::exit(1);
            });
            eprintln!(
                "yip-ctrl listening on http://{listen} (db: {})",
                db.display()
            );

            let (shutdown_tx, shutdown_rx) = watch::channel(false);
            tokio::spawn(async move {
                let _ = tokio::signal::ctrl_c().await;
                let _ = shutdown_tx.send(true);
            });

            let trusted_proxies = flags
                .get("trusted-proxy")
                .map(|s| {
                    s.split(',')
                        .map(str::trim)
                        .filter(|p| !p.is_empty())
                        .map(|p| {
                            p.parse::<std::net::IpAddr>().unwrap_or_else(|e| {
                                eprintln!("error: invalid --trusted-proxy '{p}': {e}");
                                std::process::exit(2);
                            })
                        })
                        .collect()
                })
                .unwrap_or_default();
            let relay_nudge = Arc::new(tokio::sync::Notify::new());
            let relay_clock = yip_ctrl::clock::CtrlClock::monotonic();
            if relay_key.is_some() {
                spawn_relay_reconciler(
                    store.clone(),
                    relay_clock.clone(),
                    timings,
                    RECONCILE_INTERVAL,
                    std::time::Duration::from_secs(timings.unhealthy_after_secs),
                    relay_nudge.clone(),
                    shutdown_rx.clone(),
                );
            } else {
                eprintln!("relay API off: no --relay-signing-key");
            }
            let state = CtrlServerState {
                enroll_limiter: Default::default(),
                trusted_proxies: Arc::new(trusted_proxies),
                relay_hub: store.relay_hub().clone(),
                relay_nudge: relay_nudge.clone(),
                relay_poll_hold: RELAY_LONG_POLL_TIMEOUT,
                relay_clock,
                relay_key,
                netmap_key: Some(netmap_key.clone()),
                store,
                admin_token: Arc::new(admin_token),
            };
            // Recorded only now, with the listener bound (#478), and through
            // the store's own connection: a start that failed before this
            // leaves the recorded key as it was.
            match key_record.commit(&state.store).await {
                Ok(Some(line)) => eprintln!("{line}"),
                Ok(None) => {}
                Err(e) => {
                    eprintln!("error: recording the network map key: {e}");
                    std::process::exit(1);
                }
            }
            // A rotation's progress: read the enrolled nodes before
            // serving, so nothing is counted against an unread list.
            match rotation_report(&state.store, &netmap_key).await {
                Ok(Some(line)) => eprintln!("{line}"),
                Ok(None) => {}
                Err(e) => eprintln!("warning: network map key rotation report: {e}"),
            }
            spawn_rotation_reports(
                state.store.clone(),
                netmap_key.clone(),
                ROTATION_REPORT_INTERVAL,
                |line| eprintln!("{line}"),
            );
            if let Err(e) = serve_http(listener, state, shutdown_rx).await {
                eprintln!("error: server exited with error: {e}");
                std::process::exit(1);
            }
        }
        "mesh" if args.get(1).map(String::as_str) == Some("create") => {
            let flags = parse_flags(&args[2..]);
            let db = PathBuf::from(
                flags
                    .get("db")
                    .cloned()
                    .unwrap_or_else(|| "yip-ctrl.db".into()),
            );
            let name = flags.get("name").cloned().unwrap_or_else(|| {
                eprintln!("error: --name is required");
                std::process::exit(2);
            });
            let ca_pubkeys = flags
                .get("ca-public")
                .map(|s| {
                    s.split(',')
                        .map(|p| p.trim().to_string())
                        .filter(|p| !p.is_empty())
                        .collect()
                })
                .unwrap_or_default();
            let allow_all = flags.get("allow-all").map(|s| s != "false").unwrap_or(true);
            let store =
                StoreHandle::open(&db, Arc::new(PresenceHub::new()), Arc::new(RelayHub::new()))
                    .unwrap_or_else(|e| {
                        eprintln!("error: failed to open database: {e}");
                        std::process::exit(1);
                    });
            let resp = store
                .create_mesh(CreateMeshRequest {
                    name,
                    ipv4_cidr: flags.get("ipv4-cidr").cloned(),
                    ipv6_cidr: flags.get("ipv6-cidr").cloned(),
                    ca_addr: flags.get("ca-addr").cloned(),
                    ca_pubkeys,
                    allow_all,
                })
                .await
                .unwrap_or_else(|e| {
                    eprintln!("error: create mesh failed: {e}");
                    std::process::exit(1);
                });
            println!("{}", serde_json::to_string_pretty(&resp).unwrap());
        }
        "ticket" if args.get(1).map(String::as_str) == Some("create") => {
            let flags = parse_flags(&args[2..]);
            let db = PathBuf::from(
                flags
                    .get("db")
                    .cloned()
                    .unwrap_or_else(|| "yip-ctrl.db".into()),
            );
            let mesh_id = flags.get("mesh").cloned().unwrap_or_else(|| {
                eprintln!("error: --mesh is required");
                std::process::exit(2);
            });
            let max_uses: u32 = match flags.get("max-uses") {
                Some(s) => s.parse().unwrap_or_else(|_| {
                    eprintln!("error: invalid --max-uses '{s}'");
                    std::process::exit(2);
                }),
                None => 1,
            };
            let ttl_secs: u64 = match flags.get("ttl-secs") {
                Some(s) => s.parse().unwrap_or_else(|_| {
                    eprintln!("error: invalid --ttl-secs '{s}'");
                    std::process::exit(2);
                }),
                None => 3_600,
            };
            let store =
                StoreHandle::open(&db, Arc::new(PresenceHub::new()), Arc::new(RelayHub::new()))
                    .unwrap_or_else(|e| {
                        eprintln!("error: failed to open database: {e}");
                        std::process::exit(1);
                    });
            let resp = store
                .create_ticket(
                    mesh_id,
                    CreateTicketRequest {
                        max_uses,
                        ttl_secs,
                        bootstrap_token_hex: flags.get("bootstrap-token").cloned(),
                    },
                )
                .await
                .unwrap_or_else(|e| {
                    eprintln!("error: create ticket failed: {e}");
                    std::process::exit(1);
                });
            println!("{}", serde_json::to_string_pretty(&resp).unwrap());
        }
        _ => {
            print_usage();
            std::process::exit(2);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use yip_ctrl::netmap_sign::StreamSigner;
    use yip_proto::ctrl::NetmapDelta;

    fn flags(args: &[&str]) -> HashMap<String, String> {
        parse_flags(&args.iter().map(|s| s.to_string()).collect::<Vec<_>>())
    }

    fn rotation_of(signer: &NetmapSigner) -> Option<(String, String)> {
        let delta = NetmapDelta {
            rev: 1,
            full_snapshot: true,
            self_ipv4: None,
            self_ipv6: None,
            upsert_peers: vec![],
            remove_peers: vec![],
            keepalive: false,
            relays: None,
        };
        StreamSigner::new(Some(signer), "m", "n", "s", 0)
            .frame(delta)
            .rotate
            .map(|r| (r.from, r.to))
    }

    /// Records through a store on `db`, as `serve` does once bound.
    fn commit(db: &std::path::Path, record: KeyRecord) {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let store =
                    StoreHandle::open(db, Arc::new(PresenceHub::new()), Arc::new(RelayHub::new()))
                        .unwrap();
                record.commit(&store).await.unwrap();
            });
    }

    #[test]
    fn path_flags_are_read_when_given() {
        let f = flags(&["--netmap-signing-key", "/k", "--other", "x"]);
        assert_eq!(
            path_flag(&f, "netmap-signing-key"),
            Some(PathBuf::from("/k"))
        );
        assert_eq!(path_flag(&f, "netmap-previous-key"), None);
    }

    #[test]
    fn the_netmap_key_defaults_beside_the_database_and_flags_choose_others() {
        let dir = std::env::temp_dir().join(format!("yip-ctrl-main-key-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("ctrl.db");
        // One enrolled node, so the recorded key is enforced.
        yip_ctrl::store::netmap_key_record(&db).unwrap();
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.execute_batch(
            "INSERT INTO meshes (id, name, created_at) VALUES ('m', 'm', 0);
             INSERT INTO nodes (mesh_id, node_id, pubkey_hex, sign_pubkey_hex, ipv6, created_at)
             VALUES ('m', 'n', '', '', '', 0);",
        )
        .unwrap();

        let (default, record) = netmap_signer(&flags(&[]), &db).unwrap();
        commit(&db, record);
        assert!(dir.join("ctrl.db.netmap-key").exists());
        assert_eq!(rotation_of(&default), None);

        // Another key file, missing: refused, not created.
        let other = dir.join("other.key");
        let err = netmap_signer(
            &flags(&["--netmap-signing-key", other.to_str().unwrap()]),
            &db,
        )
        .unwrap_err();
        assert!(err.contains("is missing"), "{err}");
        assert!(!other.exists());

        // The default key retired in favour of `other`.
        let (rotating, record) = netmap_signer(
            &flags(&[
                "--netmap-signing-key",
                other.to_str().unwrap(),
                "--netmap-previous-key",
                dir.join("ctrl.db.netmap-key").to_str().unwrap(),
            ]),
            &db,
        )
        .unwrap();
        commit(&db, record);
        assert_ne!(rotating.public_hex(), default.public_hex());
        assert_eq!(
            rotation_of(&rotating),
            Some((default.public_hex(), rotating.public_hex()))
        );

        // Starting over with a third key needs --netmap-new-key.
        let third = dir.join("third.key");
        let args = ["--netmap-signing-key", third.to_str().unwrap()];
        assert!(netmap_signer(&flags(&args), &db).is_err());
        let (fresh, record) =
            netmap_signer(&flags(&[args[0], args[1], "--netmap-new-key"]), &db).unwrap();
        assert_eq!(rotation_of(&fresh), None);
        assert!(record.warning().is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
