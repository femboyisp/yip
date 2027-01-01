//! Single-writer SQLite persistence engine for `yip-ctrl` (#370).
//!
//! One dedicated OS thread owns the single `rusqlite::Connection` in WAL mode,
//! receiving commands over a bounded `tokio::sync::mpsc` channel and replying
//! over `tokio::sync::oneshot`. Serializing all durable writes through one
//! writer eliminates `SQLITE_BUSY` lock errors under 1,000+ concurrent nodes.

use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use rand::RngCore;
use rusqlite::{params, Connection, OptionalExtension};
use tokio::sync::{mpsc, oneshot};
use yip_dns::split::{
    parse_and_validate_upstream, validate_domain, MAX_SPLIT_DNS_RULES, MAX_SPLIT_DNS_UPSTREAMS,
};
use yip_membership::cert::{verify_cert, Cert};
use yip_membership::names::validate_label;
use yip_proto::ctrl::{
    CreateMeshRequest, CreateMeshResponse, CreateTicketRequest, CreateTicketResponse,
    CtrlDnsConfig, CtrlEnrollRequest, CtrlEnrollResponse, CtrlPeer, CtrlSplitDnsRule, NetmapDelta,
    UpdateRoutesRequest, UpdateVisibilityRequest,
};

use yip_proto::policy::Policy;

mod grants;

use crate::ipam::{allocate_ipv6, Ipv4Pool, Ipv6Pool};
use crate::presence::PresenceHub;
use crate::relay_hub::RelayHub;
use crate::relay_reconcile::{self, MoveTimings, ReconcileReport};
use crate::relay_store::{self, RelayCmd};

/// Maximum number of queued commands waiting for the SQLite writer thread.
const WRITER_QUEUE_CAP: usize = 4096;

/// Clock skew allowance when verifying uploaded `yip-ca` certificates.
const CERT_CLOCK_SKEW_SECS: u64 = 300;

/// Current Unix timestamp in seconds.
pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

const LOAD_MESH_POLICY: &str = "SELECT p.policy_json FROM meshes m LEFT JOIN mesh_policies p
                                ON p.mesh_id = m.id WHERE m.id = ?1";

/// Public error returned by store operations, mapped to HTTP status codes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StoreError {
    BadRequest(String),
    Unauthorized(String),
    NotFound(String),
    Conflict(String),
    Internal(String),
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BadRequest(s)
            | Self::Unauthorized(s)
            | Self::NotFound(s)
            | Self::Conflict(s)
            | Self::Internal(s) => f.write_str(s),
        }
    }
}

/// Auth metadata for a registered node.
#[derive(Clone, Debug)]
pub struct NodeAuthInfo {
    pub mesh_id: String,
    pub node_id: String,
    pub public_key_hex: String,
    pub sign_pubkey: [u8; 32],
}

/// Cheaply cloneable async handle to the single SQLite writer thread.
#[derive(Clone)]
pub struct StoreHandle {
    tx: mpsc::Sender<StoreCmd>,
    presence: Arc<PresenceHub>,
    relay_hub: Arc<RelayHub>,
}

enum StoreCmd {
    CreateMesh {
        req: CreateMeshRequest,
        reply: oneshot::Sender<Result<CreateMeshResponse, StoreError>>,
    },
    CreateTicket {
        mesh_id: String,
        req: CreateTicketRequest,
        reply: oneshot::Sender<Result<CreateTicketResponse, StoreError>>,
    },
    EnrollNode {
        req: CtrlEnrollRequest,
        reply: oneshot::Sender<Result<CtrlEnrollResponse, StoreError>>,
    },
    UploadCert {
        mesh_id: String,
        node_id: String,
        cert_hex: String,
        reply: oneshot::Sender<Result<(u64, bool), StoreError>>,
    },
    GetNodeAuth {
        mesh_id: String,
        node_id: String,
        reply: oneshot::Sender<Result<NodeAuthInfo, StoreError>>,
    },
    ComputeSyncDeltas {
        mesh_id: String,
        viewer_node_id: String,
        since_rev: u64,
        reply: oneshot::Sender<Result<Vec<NetmapDelta>, StoreError>>,
    },
    BuildPresenceDelta {
        mesh_id: String,
        viewer_node_id: String,
        target_node_id: String,
        rev: u64,
        reply: oneshot::Sender<Result<Option<NetmapDelta>, StoreError>>,
    },
    ListNodes {
        mesh_id: String,
        reply: oneshot::Sender<Result<Vec<CtrlPeer>, StoreError>>,
    },
    EnrolledNodes {
        reply: oneshot::Sender<Result<Vec<(String, String)>, StoreError>>,
    },
    NetmapKeyRecord {
        reply: oneshot::Sender<Result<(Option<String>, u64), StoreError>>,
    },
    RecordNetmapKey {
        public_hex: String,
        reply: oneshot::Sender<Result<(), StoreError>>,
    },
    DeleteNode {
        mesh_id: String,
        node_id: String,
        revoke: Option<Arc<crate::revocation::Authority>>,
        reply: oneshot::Sender<Result<u64, StoreError>>,
    },
    UpdateRoutes {
        mesh_id: String,
        node_id: String,
        req: UpdateRoutesRequest,
        reply: oneshot::Sender<Result<u64, StoreError>>,
    },
    UpdateVisibility {
        mesh_id: String,
        req: UpdateVisibilityRequest,
        reply: oneshot::Sender<Result<u64, StoreError>>,
    },
    UpdateMeshPolicy {
        mesh_id: String,
        policy: Policy,
        reply: oneshot::Sender<Result<u64, StoreError>>,
    },
    GetMeshPolicy {
        mesh_id: String,
        reply: oneshot::Sender<Result<Option<Policy>, StoreError>>,
    },

    UpdateMeshDns {
        mesh_id: String,
        dns: CtrlDnsConfig,
        reply: oneshot::Sender<Result<u64, StoreError>>,
    },
    GetMeshDns {
        mesh_id: String,
        reply: oneshot::Sender<Result<Option<CtrlDnsConfig>, StoreError>>,
    },
    Edge {
        mesh: String,
        action: crate::edge::Action,
        reply: oneshot::Sender<Result<Vec<yip_proto::edge::Route>, StoreError>>,
    },
    /// Relays, root set chains and relay manifests (#386).
    Relay(RelayCmd),
    /// One chunk of a relay reconcile pass (#386): up to `limit` meshes
    /// after `after`; replies with the cursor to continue from.
    Reconcile {
        now: u64,
        timings: MoveTimings,
        after: Option<String>,
        limit: usize,
        reply: oneshot::Sender<Result<(ReconcileReport, Option<String>), StoreError>>,
    },
}

impl StoreHandle {
    /// Opens (or creates) the SQLite database at `db_path` (use `":memory:"`
    /// for in-memory tests) and spawns the single writer thread.
    pub fn open(
        db_path: &Path,
        presence: Arc<PresenceHub>,
        relay_hub: Arc<RelayHub>,
    ) -> Result<Self, StoreError> {
        let conn = if db_path == Path::new(":memory:") {
            Connection::open_in_memory()
        } else {
            if let Some(parent) = db_path.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)
                        .map_err(|e| StoreError::Internal(format!("create db dir: {e}")))?;
                }
            }
            make_private(db_path)
                .map_err(|e| StoreError::Internal(format!("db file mode: {e}")))?;
            Connection::open(db_path)
        }
        .map_err(|e| StoreError::Internal(format!("open sqlite: {e}")))?;

        init_schema(&conn)?;

        let (tx, mut rx) = mpsc::channel::<StoreCmd>(WRITER_QUEUE_CAP);
        let presence_thread = Arc::clone(&presence);
        let relay_hub_thread = Arc::clone(&relay_hub);
        std::thread::Builder::new()
            .name("yip-ctrl-sqlite".into())
            .spawn(move || {
                let mut policies = PolicyCache::default();
                while let Some(cmd) = rx.blocking_recv() {
                    // A panic in one command drops its reply (the caller gets
                    // an error) without taking the writer down for everyone.
                    let run = std::panic::AssertUnwindSafe(|| {
                        dispatch_cmd(
                            &conn,
                            &presence_thread,
                            &relay_hub_thread,
                            &mut policies,
                            cmd,
                        );
                    });
                    if std::panic::catch_unwind(run).is_err() {
                        eprintln!("yip-ctrl: a store command panicked; continuing");
                    }
                }
            })
            .map_err(|e| StoreError::Internal(format!("spawn sqlite writer: {e}")))?;

        Ok(Self {
            tx,
            presence,
            relay_hub,
        })
    }

    pub fn presence(&self) -> &Arc<PresenceHub> {
        &self.presence
    }

    pub fn relay_hub(&self) -> &Arc<RelayHub> {
        &self.relay_hub
    }

    /// Send a relay command to the writer thread and wait for its reply.
    pub(crate) async fn relay_request<T>(
        &self,
        make: impl FnOnce(oneshot::Sender<Result<T, StoreError>>) -> RelayCmd,
    ) -> Result<T, StoreError> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(StoreCmd::Relay(make(reply)))
            .await
            .map_err(|_| StoreError::Internal("store writer closed".into()))?;
        rx.await
            .map_err(|_| StoreError::Internal("store writer dropped".into()))?
    }

    /// Advance every mesh's relay move by one step at time `now`. Relays and
    /// nodes are notified of each mesh's changes as soon as they commit.
    /// The pass is sent as one writer command per
    /// [`relay_reconcile::RECONCILE_CHUNK`] meshes, so other writer commands
    /// queue for at most one chunk.
    pub async fn reconcile(
        &self,
        now: u64,
        timings: MoveTimings,
    ) -> Result<ReconcileReport, StoreError> {
        self.reconcile_in_chunks(now, timings, relay_reconcile::RECONCILE_CHUNK)
            .await
    }

    /// [`StoreHandle::reconcile`] with `limit` meshes per writer command.
    pub(crate) async fn reconcile_in_chunks(
        &self,
        now: u64,
        timings: MoveTimings,
        limit: usize,
    ) -> Result<ReconcileReport, StoreError> {
        let mut total = ReconcileReport::default();
        let mut after = None;
        loop {
            let (reply, rx) = oneshot::channel();
            self.tx
                .send(StoreCmd::Reconcile {
                    now,
                    timings,
                    after: after.take(),
                    limit,
                    reply,
                })
                .await
                .map_err(|_| StoreError::Internal("store writer closed".into()))?;
            let (report, next) = rx
                .await
                .map_err(|_| StoreError::Internal("store writer dropped".into()))??;
            total.add(&report);
            match next {
                Some(n) => after = Some(n),
                None => return Ok(total),
            }
        }
    }

    /// Whether the writer thread is still running.
    pub fn is_healthy(&self) -> bool {
        !self.tx.is_closed()
    }

    pub async fn create_mesh(
        &self,
        req: CreateMeshRequest,
    ) -> Result<CreateMeshResponse, StoreError> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(StoreCmd::CreateMesh { req, reply })
            .await
            .map_err(|_| StoreError::Internal("store writer closed".into()))?;
        rx.await
            .map_err(|_| StoreError::Internal("store writer dropped".into()))?
    }

    pub async fn create_ticket(
        &self,
        mesh_id: String,
        req: CreateTicketRequest,
    ) -> Result<CreateTicketResponse, StoreError> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(StoreCmd::CreateTicket {
                mesh_id,
                req,
                reply,
            })
            .await
            .map_err(|_| StoreError::Internal("store writer closed".into()))?;
        rx.await
            .map_err(|_| StoreError::Internal("store writer dropped".into()))?
    }

    pub async fn enroll_node(
        &self,
        req: CtrlEnrollRequest,
    ) -> Result<CtrlEnrollResponse, StoreError> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(StoreCmd::EnrollNode { req, reply })
            .await
            .map_err(|_| StoreError::Internal("store writer closed".into()))?;
        let resp = rx
            .await
            .map_err(|_| StoreError::Internal("store writer dropped".into()))??;
        self.presence.notify_revision(&resp.mesh_id, resp.revision);
        Ok(resp)
    }

    pub async fn upload_cert(
        &self,
        mesh_id: String,
        node_id: String,
        cert_hex: String,
    ) -> Result<u64, StoreError> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(StoreCmd::UploadCert {
                mesh_id: mesh_id.clone(),
                node_id,
                cert_hex,
                reply,
            })
            .await
            .map_err(|_| StoreError::Internal("store writer closed".into()))?;
        let (rev, changed) = rx
            .await
            .map_err(|_| StoreError::Internal("store writer dropped".into()))??;
        if changed {
            self.presence.notify_revision(&mesh_id, rev);
        }
        Ok(rev)
    }

    pub async fn get_node_auth(
        &self,
        mesh_id: String,
        node_id: String,
    ) -> Result<NodeAuthInfo, StoreError> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(StoreCmd::GetNodeAuth {
                mesh_id,
                node_id,
                reply,
            })
            .await
            .map_err(|_| StoreError::Internal("store writer closed".into()))?;
        rx.await
            .map_err(|_| StoreError::Internal("store writer dropped".into()))?
    }

    pub async fn compute_sync_deltas(
        &self,
        mesh_id: String,
        viewer_node_id: String,
        since_rev: u64,
    ) -> Result<Vec<NetmapDelta>, StoreError> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(StoreCmd::ComputeSyncDeltas {
                mesh_id,
                viewer_node_id,
                since_rev,
                reply,
            })
            .await
            .map_err(|_| StoreError::Internal("store writer closed".into()))?;
        rx.await
            .map_err(|_| StoreError::Internal("store writer dropped".into()))?
    }

    pub async fn build_presence_delta(
        &self,
        mesh_id: String,
        viewer_node_id: String,
        target_node_id: String,
        rev: u64,
    ) -> Result<Option<NetmapDelta>, StoreError> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(StoreCmd::BuildPresenceDelta {
                mesh_id,
                viewer_node_id,
                target_node_id,
                rev,
                reply,
            })
            .await
            .map_err(|_| StoreError::Internal("store writer closed".into()))?;
        rx.await
            .map_err(|_| StoreError::Internal("store writer dropped".into()))?
    }

    pub async fn list_nodes(&self, mesh_id: String) -> Result<Vec<CtrlPeer>, StoreError> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(StoreCmd::ListNodes { mesh_id, reply })
            .await
            .map_err(|_| StoreError::Internal("store writer closed".into()))?;
        rx.await
            .map_err(|_| StoreError::Internal("store writer dropped".into()))?
    }

    /// Every enrolled node, as (mesh id, node id) (#478).
    pub async fn enrolled_nodes(&self) -> Result<Vec<(String, String)>, StoreError> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(StoreCmd::EnrolledNodes { reply })
            .await
            .map_err(|_| StoreError::Internal("store writer closed".into()))?;
        rx.await
            .map_err(|_| StoreError::Internal("store writer dropped".into()))?
    }

    /// The network map public key recorded in the database (#464), and how
    /// many nodes are enrolled (they pinned it).
    pub async fn netmap_key_record(&self) -> Result<(Option<String>, u64), StoreError> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(StoreCmd::NetmapKeyRecord { reply })
            .await
            .map_err(|_| StoreError::Internal("store writer closed".into()))?;
        rx.await
            .map_err(|_| StoreError::Internal("store writer dropped".into()))?
    }

    /// Records `public_hex` as the network map key nodes pin (#464), on
    /// the serving connection (#478).
    pub async fn record_netmap_key(&self, public_hex: String) -> Result<(), StoreError> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(StoreCmd::RecordNetmapKey { public_hex, reply })
            .await
            .map_err(|_| StoreError::Internal("store writer closed".into()))?;
        rx.await
            .map_err(|_| StoreError::Internal("store writer dropped".into()))?
    }

    pub async fn delete_node(&self, mesh_id: String, node_id: String) -> Result<u64, StoreError> {
        self.remove_node(mesh_id, node_id, None).await
    }

    pub(crate) async fn remove_node(
        &self,
        mesh_id: String,
        node_id: String,
        revoke: Option<Arc<crate::revocation::Authority>>,
    ) -> Result<u64, StoreError> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(StoreCmd::DeleteNode {
                revoke,
                mesh_id: mesh_id.clone(),
                node_id: node_id.clone(),
                reply,
            })
            .await
            .map_err(|_| StoreError::Internal("store writer closed".into()))?;
        let rev = rx
            .await
            .map_err(|_| StoreError::Internal("store writer dropped".into()))??;
        self.presence.remove_node(&mesh_id, &node_id);
        self.presence.notify_revision(&mesh_id, rev);
        Ok(rev)
    }

    pub async fn update_routes(
        &self,
        mesh_id: String,
        node_id: String,
        req: UpdateRoutesRequest,
    ) -> Result<u64, StoreError> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(StoreCmd::UpdateRoutes {
                mesh_id: mesh_id.clone(),
                node_id,
                req,
                reply,
            })
            .await
            .map_err(|_| StoreError::Internal("store writer closed".into()))?;
        let rev = rx
            .await
            .map_err(|_| StoreError::Internal("store writer dropped".into()))??;
        self.presence.notify_revision(&mesh_id, rev);
        Ok(rev)
    }

    pub async fn update_visibility(
        &self,
        mesh_id: String,
        req: UpdateVisibilityRequest,
    ) -> Result<u64, StoreError> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(StoreCmd::UpdateVisibility {
                mesh_id: mesh_id.clone(),
                req,
                reply,
            })
            .await
            .map_err(|_| StoreError::Internal("store writer closed".into()))?;
        let rev = rx
            .await
            .map_err(|_| StoreError::Internal("store writer dropped".into()))??;
        self.presence.notify_revision(&mesh_id, rev);
        Ok(rev)
    }

    pub async fn update_mesh_policy(
        &self,
        mesh_id: String,
        policy: Policy,
    ) -> Result<u64, StoreError> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(StoreCmd::UpdateMeshPolicy {
                mesh_id: mesh_id.clone(),
                policy,
                reply,
            })
            .await
            .map_err(|_| StoreError::Internal("store writer closed".into()))?;
        let rev = rx
            .await
            .map_err(|_| StoreError::Internal("store writer dropped".into()))??;
        self.presence.notify_revision(&mesh_id, rev);
        Ok(rev)
    }

    pub async fn get_mesh_policy(&self, mesh_id: String) -> Result<Option<Policy>, StoreError> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(StoreCmd::GetMeshPolicy { mesh_id, reply })
            .await
            .map_err(|_| StoreError::Internal("store writer closed".into()))?;
        rx.await
            .map_err(|_| StoreError::Internal("store writer dropped".into()))?
    }

    pub async fn update_mesh_dns(
        &self,
        mesh_id: String,
        dns: CtrlDnsConfig,
    ) -> Result<u64, StoreError> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(StoreCmd::UpdateMeshDns {
                mesh_id: mesh_id.clone(),
                dns,
                reply,
            })
            .await
            .map_err(|_| StoreError::Internal("store writer closed".into()))?;
        let rev = rx
            .await
            .map_err(|_| StoreError::Internal("store writer dropped".into()))??;
        self.presence.notify_revision(&mesh_id, rev);
        Ok(rev)
    }

    pub(crate) async fn edge(
        &self,
        mesh: String,
        action: crate::edge::Action,
    ) -> Result<Vec<yip_proto::edge::Route>, StoreError> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(StoreCmd::Edge {
                mesh,
                action,
                reply,
            })
            .await
            .map_err(|_| StoreError::Internal("store writer closed".into()))?;
        rx.await
            .map_err(|_| StoreError::Internal("store writer dropped".into()))?
    }

    pub async fn get_mesh_dns(&self, mesh_id: String) -> Result<Option<CtrlDnsConfig>, StoreError> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(StoreCmd::GetMeshDns { mesh_id, reply })
            .await
            .map_err(|_| StoreError::Internal("store writer closed".into()))?;
        rx.await
            .map_err(|_| StoreError::Internal("store writer dropped".into()))?
    }
}

/// The network map public key recorded in the database (#464), and how
/// many nodes are enrolled (they pinned it).
fn op_netmap_key_record(conn: &Connection) -> Result<(Option<String>, u64), StoreError> {
    let err = |e: rusqlite::Error| StoreError::Internal(format!("read netmap key: {e}"));
    let recorded = conn
        .query_row(
            "SELECT public_hex FROM ctrl_keys WHERE name = 'netmap'",
            [],
            |r| r.get(0),
        )
        .optional()
        .map_err(err)?;
    let nodes: i64 = conn
        .query_row("SELECT COUNT(*) FROM nodes", [], |r| r.get(0))
        .map_err(err)?;
    Ok((recorded, u64::try_from(nodes).unwrap_or(0)))
}

/// Every enrolled node, as (mesh id, node id) (#478).
fn op_enrolled_nodes(conn: &Connection) -> Result<Vec<(String, String)>, StoreError> {
    let err = |e: rusqlite::Error| StoreError::Internal(format!("read enrolled nodes: {e}"));
    let mut stmt = conn
        .prepare("SELECT mesh_id, node_id FROM nodes")
        .map_err(err)?;
    let rows = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .map_err(err)?;
    rows.collect::<Result<_, _>>().map_err(err)
}

/// Records `public_hex` as the network map key nodes pin (#464).
fn op_record_netmap_key(conn: &Connection, public_hex: &str) -> Result<(), StoreError> {
    conn.execute(
        "INSERT INTO ctrl_keys (name, public_hex) VALUES ('netmap', ?1)
         ON CONFLICT(name) DO UPDATE SET public_hex = excluded.public_hex",
        [public_hex],
    )
    .map(|_| ())
    .map_err(|e| StoreError::Internal(format!("record netmap key: {e}")))
}

/// Schema version kept in `PRAGMA user_version`.
pub const SCHEMA_VERSION: i64 = 2;

/// The database holds bootstrap tokens and ticket hashes: create it, and
/// tighten an existing one (with its WAL and shared-memory files, whose mode
/// SQLite copies from it), to 0600.
fn make_private(db_path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let create = |new: bool| {
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(new)
                .create(true)
                .truncate(false)
                .mode(0o600)
                .open(db_path)
        };
        // Created only when missing. An existing file is never opened here:
        // closing another descriptor on it would drop the POSIX locks a
        // connection holds on it (#478).
        // If that fails and there is still no file, the path may be a link
        // to a missing one: create that file, 0600, rather than leave SQLite
        // to create it with the umask's mode. It is new, so no connection
        // holds it. Any other failure shows here or when the mode is set.
        let missing =
            || std::fs::metadata(db_path).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound);
        if create(true).is_err() && missing() {
            create(false)?;
        }
        std::fs::set_permissions(db_path, std::fs::Permissions::from_mode(0o600))?;
        // SQLite follows a link and keeps these files beside its target.
        let real = std::fs::canonicalize(db_path)?;
        for suffix in ["-wal", "-shm"] {
            let mut p = real.as_os_str().to_owned();
            p.push(suffix);
            // Not checked first: SQLite removes these files when a
            // connection closes, at any moment.
            match std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
                _ => {}
            }
        }
    }
    #[cfg(not(unix))]
    let _ = db_path;
    Ok(())
}

pub(crate) fn init_schema(conn: &Connection) -> Result<(), StoreError> {
    let version: i64 = conn
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .map_err(|e| StoreError::Internal(format!("read schema version: {e}")))?;
    if version > SCHEMA_VERSION {
        return Err(StoreError::Internal(format!(
            "database schema {version} is newer than this yip-ctrl ({SCHEMA_VERSION}); upgrade yip-ctrl"
        )));
    }
    add_missing_columns(conn)?;
    create_tables(conn)?;
    crate::edge::create_table(conn)?;
    conn.execute_batch(&format!("PRAGMA user_version = {SCHEMA_VERSION};"))
        .map_err(|e| StoreError::Internal(format!("set schema version: {e}")))
}

/// Columns added to v2 tables after they first shipped on a development
/// branch (#456): `CREATE TABLE IF NOT EXISTS` leaves an existing table as
/// it is, so a database created before them gets them here.
const ADDED_COLUMNS: &[(&str, &str, &str)] = &[
    ("relays", "report_cursor", "TEXT"),
    ("relays", "report_cycle_full", "INTEGER NOT NULL DEFAULT 0"),
    ("relay_failures", "seen", "INTEGER NOT NULL DEFAULT 1"),
    ("mesh_roots", "obf_psks_json", "TEXT NOT NULL DEFAULT '[]'"),
];

fn add_missing_columns(conn: &Connection) -> Result<(), StoreError> {
    let err = |e: rusqlite::Error| StoreError::Internal(format!("upgrade schema: {e}"));
    for (table, column, decl) in ADDED_COLUMNS {
        let mut stmt = conn
            .prepare(&format!("SELECT name FROM pragma_table_info('{table}')"))
            .map_err(err)?;
        let names: Vec<String> = stmt
            .query_map([], |r| r.get(0))
            .map_err(err)?
            .collect::<Result<_, _>>()
            .map_err(err)?;
        // A table not created yet gets every column from `create_tables`.
        if !names.is_empty() && !names.iter().any(|n| n == column) {
            conn.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {column} {decl};"))
                .map_err(err)?;
        }
    }
    Ok(())
}

fn create_tables(conn: &Connection) -> Result<(), StoreError> {
    conn.execute_batch(
        "
        PRAGMA journal_mode = WAL;
        PRAGMA synchronous = NORMAL;
        PRAGMA foreign_keys = ON;
        PRAGMA busy_timeout = 5000;

        CREATE TABLE IF NOT EXISTS meshes (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            ipv4_cidr TEXT,
            ipv6_cidr TEXT,
            ca_addr TEXT,
            ca_pubkeys_json TEXT NOT NULL DEFAULT '[]',
            allow_all INTEGER NOT NULL DEFAULT 1,
            revision INTEGER NOT NULL DEFAULT 0,
            created_at INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS nodes (
            mesh_id TEXT NOT NULL REFERENCES meshes(id) ON DELETE CASCADE,
            node_id TEXT NOT NULL,
            name TEXT,
            pubkey_hex TEXT NOT NULL,
            sign_pubkey_hex TEXT NOT NULL,
            pq_pubkey_hex TEXT,
            cert_hex TEXT,
            ipv4 TEXT,
            ipv6 TEXT NOT NULL,
            routes_v4_json TEXT NOT NULL DEFAULT '[]',
            routes_v6_json TEXT NOT NULL DEFAULT '[]',
            endpoint TEXT,
            created_at INTEGER NOT NULL,
            PRIMARY KEY (mesh_id, node_id)
        );

        CREATE TABLE IF NOT EXISTS ip_leases (
            mesh_id TEXT NOT NULL REFERENCES meshes(id) ON DELETE CASCADE,
            family INTEGER NOT NULL,
            addr TEXT NOT NULL,
            node_id TEXT NOT NULL,
            PRIMARY KEY (mesh_id, family, addr)
        );

        CREATE TABLE IF NOT EXISTS tickets (
            token_hash TEXT PRIMARY KEY,
            mesh_id TEXT NOT NULL REFERENCES meshes(id) ON DELETE CASCADE,
            max_uses INTEGER NOT NULL,
            used_count INTEGER NOT NULL DEFAULT 0,
            expires_at INTEGER NOT NULL,
            bootstrap_token_hex TEXT
        );

        CREATE TABLE IF NOT EXISTS mesh_policies (
            mesh_id TEXT PRIMARY KEY REFERENCES meshes(id) ON DELETE CASCADE,
            policy_json TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS peer_visibility (
            mesh_id TEXT NOT NULL REFERENCES meshes(id) ON DELETE CASCADE,
            viewer_node_id TEXT NOT NULL,
            target_node_id TEXT NOT NULL,
            PRIMARY KEY (mesh_id, viewer_node_id, target_node_id)
        );

        CREATE TABLE IF NOT EXISTS revision_log (
            mesh_id TEXT NOT NULL REFERENCES meshes(id) ON DELETE CASCADE,
            rev INTEGER NOT NULL,
            kind TEXT NOT NULL,
            node_id TEXT NOT NULL,
            pubkey_hex TEXT NOT NULL DEFAULT '',
            PRIMARY KEY (mesh_id, rev)
        );

        -- v2 (#386): relays, root set chains, relay assignment, manifests.
        CREATE TABLE IF NOT EXISTS relays (
            id TEXT PRIMARY KEY,
            uri TEXT NOT NULL,
            region TEXT NOT NULL,
            asn INTEGER NOT NULL,
            weight INTEGER NOT NULL DEFAULT 1,
            status TEXT NOT NULL DEFAULT 'active',
            token_hash TEXT NOT NULL,
            manifest_rev INTEGER NOT NULL DEFAULT 0,
            applied_rev INTEGER NOT NULL DEFAULT 0,
            last_seen INTEGER NOT NULL DEFAULT 0,
            -- A failed hydrate holds the relay out of new slots until then.
            unhealthy_until INTEGER NOT NULL DEFAULT 0,
            -- The relay's last failure report left ids out: its acks prove
            -- nothing about any network until a complete report.
            report_truncated INTEGER NOT NULL DEFAULT 0,
            -- Truncated reports (#456): the last id of the last window, and
            -- whether the current cycle of windows began at the first id.
            report_cursor TEXT,
            report_cycle_full INTEGER NOT NULL DEFAULT 0,
            created_at INTEGER NOT NULL
        );

        -- A relay's bearer token is looked up by its hash (#456): no scan.
        CREATE UNIQUE INDEX IF NOT EXISTS relays_token ON relays(token_hash);

        CREATE TABLE IF NOT EXISTS mesh_roots (
            mesh_id TEXT PRIMARY KEY REFERENCES meshes(id) ON DELETE CASCADE,
            network_id TEXT NOT NULL,
            chain_json TEXT NOT NULL,
            obf_psks_json TEXT NOT NULL DEFAULT '[]',
            updated_at INTEGER NOT NULL
        );
        CREATE UNIQUE INDEX IF NOT EXISTS mesh_roots_network ON mesh_roots(network_id);

        CREATE TABLE IF NOT EXISTS mesh_relays (
            mesh_id TEXT PRIMARY KEY REFERENCES meshes(id) ON DELETE CASCADE,
            relays_json TEXT NOT NULL DEFAULT '[]',
            published INTEGER NOT NULL DEFAULT 0,
            pin_json TEXT,
            move_json TEXT,
            note TEXT
        );

        CREATE TABLE IF NOT EXISTS mesh_dns (
            mesh_id TEXT PRIMARY KEY REFERENCES meshes(id) ON DELETE CASCADE,
            dns_json TEXT NOT NULL
        );
        -- The reconciler counts moves in progress every chunk: only the
        -- few meshes that are moving.
        CREATE INDEX IF NOT EXISTS mesh_relays_moving ON mesh_relays(mesh_id)
            WHERE move_json IS NOT NULL;

        CREATE TABLE IF NOT EXISTS relay_manifest (
            relay_id TEXT NOT NULL REFERENCES relays(id) ON DELETE CASCADE,
            network_id TEXT NOT NULL,
            rev INTEGER NOT NULL,
            removed INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (relay_id, network_id)
        );
        CREATE INDEX IF NOT EXISTS relay_manifest_network ON relay_manifest(network_id);
        -- Pruning removals no delta can need (#456) reads only these.
        CREATE INDEX IF NOT EXISTS relay_manifest_removed ON relay_manifest(relay_id, rev)
            WHERE removed = 1;

        -- The random tag drawn when a relay's manifest rev was issued: a
        -- pull's `since` acknowledges only with it, so a database restored
        -- from a backup never takes a rev from a lost timeline as an ack.
        CREATE TABLE IF NOT EXISTS relay_rev_tags (
            relay_id TEXT NOT NULL REFERENCES relays(id) ON DELETE CASCADE,
            rev INTEGER NOT NULL,
            tag TEXT NOT NULL,
            PRIMARY KEY (relay_id, rev)
        );

        -- Networks a relay reported refused or not loaded, as of `rev`.
        CREATE TABLE IF NOT EXISTS relay_failures (
            relay_id TEXT NOT NULL REFERENCES relays(id) ON DELETE CASCADE,
            network_id TEXT NOT NULL,
            rev INTEGER NOT NULL,
            -- Reported during the current cycle of truncated reports.
            seen INTEGER NOT NULL DEFAULT 1,
            PRIMARY KEY (relay_id, network_id)
        );
        CREATE INDEX IF NOT EXISTS relay_failures_network ON relay_failures(network_id);

        -- A relay that failed a hydrate gets no new slot for that network
        -- until `until`.
        CREATE TABLE IF NOT EXISTS relay_holds (
            relay_id TEXT NOT NULL REFERENCES relays(id) ON DELETE CASCADE,
            network_id TEXT NOT NULL,
            until INTEGER NOT NULL,
            PRIMARY KEY (relay_id, network_id)
        );
        CREATE INDEX IF NOT EXISTS relay_holds_network ON relay_holds(network_id);

        -- The public half of the controller's keys nodes pin, by name
        -- (`netmap`: the network map key, #464), so a lost key file is
        -- noticed instead of silently replaced.
        CREATE TABLE IF NOT EXISTS ctrl_keys (
            name TEXT PRIMARY KEY,
            public_hex TEXT NOT NULL
        );
        ",
    )
    .map_err(|e| StoreError::Internal(format!("init schema: {e}")))
}

fn dispatch_cmd(
    conn: &Connection,
    presence: &PresenceHub,
    relay_hub: &RelayHub,
    policies: &mut PolicyCache,
    cmd: StoreCmd,
) {
    match cmd {
        StoreCmd::Relay(cmd) => relay_store::dispatch(conn, relay_hub, cmd),
        StoreCmd::Reconcile {
            now,
            timings,
            after,
            limit,
            reply,
        } => {
            let _ = reply.send(relay_reconcile::op_reconcile_chunk(
                conn,
                presence,
                relay_hub,
                now,
                timings,
                after.as_deref(),
                limit,
            ));
        }
        StoreCmd::CreateMesh { req, reply } => {
            let _ = reply.send(op_create_mesh(conn, req));
        }
        StoreCmd::CreateTicket {
            mesh_id,
            req,
            reply,
        } => {
            let _ = reply.send(op_create_ticket(conn, &mesh_id, req));
        }
        StoreCmd::EnrollNode { req, reply } => {
            let _ = reply.send(op_enroll_node(conn, req));
        }
        StoreCmd::UploadCert {
            mesh_id,
            node_id,
            cert_hex,
            reply,
        } => {
            let _ = reply.send(op_upload_cert(conn, &mesh_id, &node_id, &cert_hex));
        }
        StoreCmd::GetNodeAuth {
            mesh_id,
            node_id,
            reply,
        } => {
            let _ = reply.send(op_get_node_auth(conn, &mesh_id, &node_id));
        }
        StoreCmd::ComputeSyncDeltas {
            mesh_id,
            viewer_node_id,
            since_rev,
            reply,
        } => {
            let _ = reply.send(op_compute_sync_deltas(
                conn,
                presence,
                policies,
                &mesh_id,
                &viewer_node_id,
                since_rev,
            ));
        }
        StoreCmd::BuildPresenceDelta {
            mesh_id,
            viewer_node_id,
            target_node_id,
            rev,
            reply,
        } => {
            let _ = reply.send(op_build_presence_delta(
                conn,
                presence,
                policies,
                &mesh_id,
                &viewer_node_id,
                &target_node_id,
                rev,
            ));
        }
        StoreCmd::ListNodes { mesh_id, reply } => {
            let _ = reply.send(op_list_nodes(conn, presence, &mesh_id, None));
        }
        StoreCmd::EnrolledNodes { reply } => {
            let _ = reply.send(op_enrolled_nodes(conn));
        }
        StoreCmd::NetmapKeyRecord { reply } => {
            let _ = reply.send(op_netmap_key_record(conn));
        }
        StoreCmd::RecordNetmapKey { public_hex, reply } => {
            let _ = reply.send(op_record_netmap_key(conn, &public_hex));
        }
        StoreCmd::DeleteNode {
            mesh_id,
            node_id,
            revoke,
            reply,
        } => {
            let _ = reply.send(op_delete_node(conn, &mesh_id, &node_id, revoke.as_deref()));
        }
        StoreCmd::UpdateRoutes {
            mesh_id,
            node_id,
            req,
            reply,
        } => {
            let _ = reply.send(op_update_routes(conn, &mesh_id, &node_id, req));
        }
        StoreCmd::UpdateVisibility {
            mesh_id,
            req,
            reply,
        } => {
            let _ = reply.send(op_update_visibility(conn, &mesh_id, req));
        }
        StoreCmd::UpdateMeshPolicy {
            mesh_id,
            policy,
            reply,
        } => {
            let _ = reply.send(grants::update(conn, &mesh_id, policy));
        }
        StoreCmd::GetMeshPolicy { mesh_id, reply } => {
            let _ = reply.send(load_mesh_policy(conn, &mesh_id));
        }

        StoreCmd::UpdateMeshDns {
            mesh_id,
            dns,
            reply,
        } => {
            let _ = reply.send(op_update_mesh_dns(conn, &mesh_id, dns));
        }
        StoreCmd::Edge {
            mesh,
            action,
            reply,
        } => {
            let _ = reply.send(crate::edge::execute(conn, &mesh, action));
        }
        StoreCmd::GetMeshDns { mesh_id, reply } => {
            let _ = reply.send(op_get_mesh_dns(conn, &mesh_id));
        }
    }
}

pub(crate) fn random_hex(len_bytes: usize) -> String {
    let mut buf = vec![0u8; len_bytes];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    hex_encode(&buf)
}

pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(s, "{b:02x}");
    }
    s
}

pub(crate) fn decode_hex(hex: &str) -> Result<Vec<u8>, String> {
    let clean = hex.trim();
    if !clean.len().is_multiple_of(2) {
        return Err("hex string must have even length".into());
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    for chunk in clean.as_bytes().as_chunks::<2>().0 {
        let hi = hex_nibble(chunk[0])?;
        let lo = hex_nibble(chunk[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

pub(crate) fn decode_hex_32(hex: &str) -> Result<[u8; 32], String> {
    let bytes = decode_hex(hex)?;
    bytes
        .try_into()
        .map_err(|_| "expected 32-byte (64-char) hex key".to_string())
}

fn hex_nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err("invalid hex character".into()),
    }
}

/// Revisions of history kept per mesh for incremental sync.
pub const REVISION_LOG_KEEP: i64 = 10_000;
/// How often (in revisions) the log is pruned.
const REVISION_LOG_PRUNE_EVERY: i64 = 1_000;

/// Whether revisions after `since_rev` are no longer all in the log.
fn log_gap(conn: &Connection, mesh_id: &str, since_rev: u64) -> Result<bool, StoreError> {
    let oldest: Option<i64> = conn
        .query_row(
            "SELECT MIN(rev) FROM revision_log WHERE mesh_id = ?1",
            params![mesh_id],
            |r| r.get(0),
        )
        .map_err(|e| StoreError::Internal(e.to_string()))?;
    Ok(oldest.is_some_and(|o| (since_rev as i64).saturating_add(1) < o))
}

pub(crate) fn bump_revision(
    tx: &rusqlite::Transaction<'_>,
    mesh_id: &str,
    kind: &str,
    node_id: &str,
    pubkey_hex: &str,
) -> Result<u64, StoreError> {
    tx.execute(
        "UPDATE meshes SET revision = revision + 1 WHERE id = ?1",
        params![mesh_id],
    )
    .map_err(|e| StoreError::Internal(format!("bump revision: {e}")))?;
    let rev: i64 = tx
        .query_row(
            "SELECT revision FROM meshes WHERE id = ?1",
            params![mesh_id],
            |row| row.get(0),
        )
        .map_err(|e| StoreError::Internal(format!("read revision: {e}")))?;
    tx.execute(
        "INSERT INTO revision_log (mesh_id, rev, kind, node_id, pubkey_hex) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![mesh_id, rev, kind, node_id, pubkey_hex],
    )
    .map_err(|e| StoreError::Internal(format!("insert revision_log: {e}")))?;
    // Keep the log bounded; a client behind its oldest row gets a full
    // snapshot (see `log_gap`).
    if rev % REVISION_LOG_PRUNE_EVERY == 0 {
        tx.execute(
            "DELETE FROM revision_log WHERE mesh_id = ?1 AND rev <= ?2",
            params![mesh_id, rev - REVISION_LOG_KEEP],
        )
        .map_err(|e| StoreError::Internal(format!("prune revision_log: {e}")))?;
    }
    Ok(rev as u64)
}

fn op_create_mesh(
    conn: &Connection,
    req: CreateMeshRequest,
) -> Result<CreateMeshResponse, StoreError> {
    if req.name.trim().is_empty() {
        return Err(StoreError::BadRequest("mesh name must not be empty".into()));
    }
    if let Some(ref c) = req.ipv4_cidr {
        Ipv4Pool::parse(c).map_err(StoreError::BadRequest)?;
    }
    if let Some(ref c) = req.ipv6_cidr {
        Ipv6Pool::parse(c).map_err(StoreError::BadRequest)?;
    }
    for pk in &req.ca_pubkeys {
        decode_hex_32(pk).map_err(StoreError::BadRequest)?;
    }
    let mesh_id = random_hex(16);
    let ca_json =
        serde_json::to_string(&req.ca_pubkeys).map_err(|e| StoreError::Internal(e.to_string()))?;
    let now = now_unix() as i64;
    conn.execute(
        "INSERT INTO meshes (id, name, ipv4_cidr, ipv6_cidr, ca_addr, ca_pubkeys_json, allow_all, revision, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, ?8)",
        params![
            mesh_id,
            req.name.trim(),
            req.ipv4_cidr,
            req.ipv6_cidr,
            req.ca_addr,
            ca_json,
            i64::from(req.allow_all),
            now,
        ],
    )
    .map_err(|e| StoreError::Internal(format!("insert mesh: {e}")))?;
    Ok(CreateMeshResponse {
        mesh_id,
        name: req.name.trim().to_string(),
        ipv4_cidr: req.ipv4_cidr,
        ipv6_cidr: req.ipv6_cidr,
        allow_all: req.allow_all,
        revision: 0,
    })
}

fn op_create_ticket(
    conn: &Connection,
    mesh_id: &str,
    req: CreateTicketRequest,
) -> Result<CreateTicketResponse, StoreError> {
    let exists: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM meshes WHERE id = ?1",
            params![mesh_id],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| StoreError::Internal(e.to_string()))?;
    if exists.is_none() {
        return Err(StoreError::NotFound(format!("mesh '{mesh_id}' not found")));
    }
    if req.max_uses == 0 {
        return Err(StoreError::BadRequest("max_uses must be >= 1".into()));
    }
    // Expired tickets (and the bootstrap tokens they carry) are of no
    // further use: drop them. A spent one stays until it expires, so a node
    // that enrolled with it can retry idempotently.
    conn.execute(
        "DELETE FROM tickets WHERE expires_at < ?1",
        params![now_unix() as i64],
    )
    .map_err(|e| StoreError::Internal(format!("prune tickets: {e}")))?;
    let token = format!("yip-tkt-{}", random_hex(32));
    let token_hash = hex_encode(blake3::hash(token.as_bytes()).as_bytes());
    let expires_at = now_unix().saturating_add(req.ttl_secs.max(1));
    conn.execute(
        "INSERT INTO tickets (token_hash, mesh_id, max_uses, used_count, expires_at, bootstrap_token_hex)
         VALUES (?1, ?2, ?3, 0, ?4, ?5)",
        params![
            token_hash,
            mesh_id,
            i64::from(req.max_uses),
            expires_at as i64,
            req.bootstrap_token_hex,
        ],
    )
    .map_err(|e| StoreError::Internal(format!("insert ticket: {e}")))?;
    Ok(CreateTicketResponse {
        ticket: token,
        mesh_id: mesh_id.to_string(),
        max_uses: req.max_uses,
        expires_at,
    })
}

fn op_enroll_node(
    conn: &Connection,
    req: CtrlEnrollRequest,
) -> Result<CtrlEnrollResponse, StoreError> {
    let pubkey = decode_hex_32(&req.public_key).map_err(StoreError::BadRequest)?;
    let _sign_pk = decode_hex_32(&req.sign_pubkey).map_err(StoreError::BadRequest)?;
    let pubkey_hex = hex_encode(&pubkey);
    let sign_pubkey_hex = req.sign_pubkey.trim().to_ascii_lowercase();
    let node_id = hex_encode(blake3::hash(&pubkey).as_bytes());
    let token_hash = hex_encode(blake3::hash(req.ticket.trim().as_bytes()).as_bytes());
    let now = now_unix();

    let tx = conn
        .unchecked_transaction()
        .map_err(|e| StoreError::Internal(format!("begin tx: {e}")))?;

    let ticket_row: Option<(String, i64, i64, i64, Option<String>)> = tx
        .query_row(
            "SELECT mesh_id, max_uses, used_count, expires_at, bootstrap_token_hex
             FROM tickets WHERE token_hash = ?1",
            params![token_hash],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .optional()
        .map_err(|e| StoreError::Internal(e.to_string()))?;

    let (mesh_id, max_uses, used_count, expires_at, bootstrap_token_hex) =
        ticket_row.ok_or_else(|| StoreError::Unauthorized("invalid enrolment ticket".into()))?;
    if now > expires_at as u64 {
        return Err(StoreError::Unauthorized(
            "enrolment ticket has expired".into(),
        ));
    }
    let ticket_exhausted = used_count >= max_uses;

    let (ipv4_cidr, ipv6_cidr, ca_addr, ca_pubkeys_json): (
        Option<String>,
        Option<String>,
        Option<String>,
        String,
    ) = tx
        .query_row(
            "SELECT ipv4_cidr, ipv6_cidr, ca_addr, ca_pubkeys_json FROM meshes WHERE id = ?1",
            params![mesh_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .map_err(|e| StoreError::Internal(format!("load mesh: {e}")))?;
    let ca_pubkeys: Vec<String> = serde_json::from_str(&ca_pubkeys_json).unwrap_or_default();

    // Check if this node is already enrolled: require matching sign_pubkey to
    // prevent key-hijack via a multi-use ticket, and avoid double-charging used_count.
    let existing: Option<(Option<String>, String, String)> = tx
        .query_row(
            "SELECT ipv4, ipv6, sign_pubkey_hex FROM nodes WHERE mesh_id = ?1 AND node_id = ?2",
            params![mesh_id, node_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .map_err(|e| StoreError::Internal(e.to_string()))?;

    let is_new_node = existing.is_none();
    // Idempotent retries by an already-enrolled node (same sign_pubkey) do not
    // consume a use, so only brand-new nodes are blocked by an exhausted ticket.
    if is_new_node && ticket_exhausted {
        return Err(StoreError::Unauthorized(
            "enrolment ticket has been exhausted".into(),
        ));
    }
    let (ipv4_out, ipv6_out) = if let Some((v4, v6, existing_sign_pk)) = existing {
        if existing_sign_pk != sign_pubkey_hex {
            return Err(StoreError::Conflict(
                "node public_key is already registered with a different sign_pubkey".into(),
            ));
        }
        tx.execute(
            "UPDATE nodes SET name = COALESCE(?3, name),
             pq_pubkey_hex = COALESCE(?4, pq_pubkey_hex), endpoint = COALESCE(?5, endpoint)
             WHERE mesh_id = ?1 AND node_id = ?2",
            params![mesh_id, node_id, req.name, req.pq_public_key, req.endpoint],
        )
        .map_err(|e| StoreError::Internal(format!("update node: {e}")))?;
        (v4, v6)
    } else {
        // Allocate IPv4 if mesh has an ipv4_cidr pool.
        let ipv4_assigned = if let Some(ref cidr) = ipv4_cidr {
            let pool = Ipv4Pool::parse(cidr).map_err(StoreError::Internal)?;
            let mut used = HashSet::new();
            {
                let mut stmt = tx
                    .prepare("SELECT addr FROM ip_leases WHERE mesh_id = ?1 AND family = 4")
                    .map_err(|e| StoreError::Internal(e.to_string()))?;
                let rows = stmt
                    .query_map(params![mesh_id], |r| r.get::<_, String>(0))
                    .map_err(|e| StoreError::Internal(e.to_string()))?;
                for addr_s in rows.flatten() {
                    if let Ok(ip) = addr_s.parse::<Ipv4Addr>() {
                        used.insert(ip);
                    }
                }
            }
            let ip = pool.allocate(&used).map_err(StoreError::Conflict)?;
            tx.execute(
                "INSERT INTO ip_leases (mesh_id, family, addr, node_id) VALUES (?1, 4, ?2, ?3)",
                params![mesh_id, ip.to_string(), node_id],
            )
            .map_err(|e| StoreError::Internal(format!("insert ipv4 lease: {e}")))?;
            Some(format!("{ip}/{}", pool.prefix))
        } else {
            None
        };

        // Allocate IPv6 (pool if configured, otherwise cryptographic fd00::/8).
        let v6_pool = ipv6_cidr
            .as_deref()
            .map(Ipv6Pool::parse)
            .transpose()
            .map_err(StoreError::Internal)?;
        let mut used_v6 = HashSet::new();
        if v6_pool.is_some() {
            let mut stmt = tx
                .prepare("SELECT addr FROM ip_leases WHERE mesh_id = ?1 AND family = 6")
                .map_err(|e| StoreError::Internal(e.to_string()))?;
            let rows = stmt
                .query_map(params![mesh_id], |r| r.get::<_, String>(0))
                .map_err(|e| StoreError::Internal(e.to_string()))?;
            for addr_s in rows.flatten() {
                if let Ok(ip) = addr_s.parse::<Ipv6Addr>() {
                    used_v6.insert(ip);
                }
            }
        }
        let ipv6_ip =
            allocate_ipv6(v6_pool.as_ref(), &pubkey, &used_v6).map_err(StoreError::Conflict)?;
        tx.execute(
            "INSERT OR IGNORE INTO ip_leases (mesh_id, family, addr, node_id) VALUES (?1, 6, ?2, ?3)",
            params![mesh_id, ipv6_ip.to_string(), node_id],
        )
        .map_err(|e| StoreError::Internal(format!("insert ipv6 lease: {e}")))?;
        let ipv6_assigned = format!("{ipv6_ip}/128");

        tx.execute(
            "INSERT INTO nodes (mesh_id, node_id, name, pubkey_hex, sign_pubkey_hex, pq_pubkey_hex,
             ipv4, ipv6, endpoint, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                mesh_id,
                node_id,
                req.name,
                pubkey_hex,
                sign_pubkey_hex,
                req.pq_public_key,
                ipv4_assigned,
                ipv6_assigned,
                req.endpoint,
                now as i64,
            ],
        )
        .map_err(|e| StoreError::Internal(format!("insert node: {e}")))?;

        (ipv4_assigned, ipv6_assigned)
    };

    if is_new_node {
        tx.execute(
            "UPDATE tickets SET used_count = used_count + 1 WHERE token_hash = ?1",
            params![token_hash],
        )
        .map_err(|e| StoreError::Internal(format!("increment ticket: {e}")))?;
    }

    if let Some(policy) = load_mesh_policy(&tx, &mesh_id)? {
        grants::check_capacity(&tx, &mesh_id, &policy)?;
    }
    let revision = bump_revision(&tx, &mesh_id, "upsert", &node_id, &pubkey_hex)?;
    tx.commit()
        .map_err(|e| StoreError::Internal(format!("commit enroll: {e}")))?;

    Ok(CtrlEnrollResponse {
        mesh_id,
        node_id,
        ipv4: ipv4_out,
        ipv6: ipv6_out,
        revision,
        ca_addr,
        ca_pubkeys,
        bootstrap_token_hex,
        // Filled in by the HTTP layer, which holds the key.
        netmap_pubkey: None,
    })
}

/// The current revision and whether this upload changed it.
pub(crate) fn op_upload_cert(
    conn: &Connection,
    mesh_id: &str,
    node_id: &str,
    cert_hex: &str,
) -> Result<(u64, bool), StoreError> {
    let cert_bytes = decode_hex(cert_hex).map_err(StoreError::BadRequest)?;
    let cert = Cert::decode(&cert_bytes)
        .ok_or_else(|| StoreError::BadRequest("invalid encoded yip certificate".into()))?;

    let tx = conn
        .unchecked_transaction()
        .map_err(|e| StoreError::Internal(e.to_string()))?;

    let (ca_json, revision): (String, i64) = tx
        .query_row(
            "SELECT ca_pubkeys_json, revision FROM meshes WHERE id = ?1",
            params![mesh_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(|e| StoreError::Internal(e.to_string()))?
        .ok_or_else(|| StoreError::NotFound("mesh not found".into()))?;
    let ca_strs: Vec<String> = serde_json::from_str(&ca_json).unwrap_or_default();
    let ca_pks: Vec<[u8; 32]> = ca_strs
        .iter()
        .filter_map(|s| decode_hex_32(s).ok())
        .collect();
    if ca_pks.is_empty() {
        return Err(StoreError::BadRequest(
            "mesh has no configured ca_pubkeys".into(),
        ));
    }

    let (pubkey_hex, sign_pubkey_hex, previous): (String, String, Option<String>) = tx
        .query_row(
            "SELECT pubkey_hex, sign_pubkey_hex, cert_hex FROM nodes WHERE mesh_id = ?1 AND node_id = ?2",
            params![mesh_id, node_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .map_err(|e| StoreError::Internal(e.to_string()))?
        .ok_or_else(|| StoreError::NotFound("node not found".into()))?;
    let pubkey = decode_hex_32(&pubkey_hex).map_err(StoreError::Internal)?;
    let sign_pk = decode_hex_32(&sign_pubkey_hex).map_err(StoreError::Internal)?;

    if cert.member_pubkey != pubkey || cert.member_sign_pubkey != sign_pk {
        return Err(StoreError::BadRequest(
            "certificate keys do not match registered node".into(),
        ));
    }
    // Once the mesh has root sets, its network id is the one they were
    // uploaded for (#386); a cert for any other network would be silently
    // dropped by the relays, so refuse it here.
    let roots_net: Option<String> = tx
        .query_row(
            "SELECT network_id FROM mesh_roots WHERE mesh_id = ?1",
            params![mesh_id],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| StoreError::Internal(e.to_string()))?;
    if let Some(ref net) = roots_net {
        let cert_net = hex_encode(&cert.network_id);
        if cert_net != *net {
            return Err(StoreError::BadRequest(format!(
                "certificate is for network {cert_net}, mesh is network {net}"
            )));
        }
    }
    let net_hex = roots_net.unwrap_or_else(|| mesh_id.to_string());
    let net_id: [u8; 16] = decode_hex(&net_hex)
        .map_err(|_| StoreError::Internal("invalid network id hex".into()))?
        .try_into()
        .map_err(|_| StoreError::Internal("network id must be 16 bytes".into()))?;
    if verify_cert(
        &cert,
        &ca_pks,
        &net_id,
        &pubkey,
        now_unix(),
        CERT_CLOCK_SKEW_SECS,
    )
    .is_err()
    {
        return Err(StoreError::Unauthorized(
            "certificate failed verification against mesh CA public keys".into(),
        ));
    }

    // A node reconciles the current certificate after reconnecting. Do
    // not publish a mesh-wide update on every reconnect or let a delayed
    // upload replace a newer certificate for the same network.
    let encoded = cert_hex.trim().to_ascii_lowercase();
    if let Some(previous) = previous {
        if previous == encoded {
            let rev = u64::try_from(revision)
                .map_err(|_| StoreError::Internal("negative mesh revision".into()))?;
            return Ok((rev, false));
        }
        if let Some(old) = decode_hex(&previous).ok().and_then(|b| Cert::decode(&b)) {
            if old.network_id == cert.network_id && old.not_before > cert.not_before {
                return Err(StoreError::Conflict(
                    "a newer certificate is already registered".into(),
                ));
            }
        }
    }
    tx.execute(
        "UPDATE nodes SET cert_hex = ?3 WHERE mesh_id = ?1 AND node_id = ?2",
        params![mesh_id, node_id, encoded],
    )
    .map_err(|e| StoreError::Internal(e.to_string()))?;
    if let Some(policy) = load_mesh_policy(&tx, mesh_id)? {
        grants::check_capacity(&tx, mesh_id, &policy)?;
    }
    let rev = bump_revision(&tx, mesh_id, "upsert", node_id, &pubkey_hex)?;
    tx.commit()
        .map_err(|e| StoreError::Internal(e.to_string()))?;
    Ok((rev, true))
}

fn op_get_node_auth(
    conn: &Connection,
    mesh_id: &str,
    node_id: &str,
) -> Result<NodeAuthInfo, StoreError> {
    let row: Option<(String, String)> = conn
        .query_row(
            "SELECT pubkey_hex, sign_pubkey_hex FROM nodes WHERE mesh_id = ?1 AND node_id = ?2",
            params![mesh_id, node_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(|e| StoreError::Internal(e.to_string()))?;
    let (public_key_hex, sign_hex) =
        row.ok_or_else(|| StoreError::Unauthorized("unknown node".into()))?;
    let sign_pubkey = decode_hex_32(&sign_hex).map_err(StoreError::Internal)?;
    Ok(NodeAuthInfo {
        mesh_id: mesh_id.to_string(),
        node_id: node_id.to_string(),
        public_key_hex,
        sign_pubkey,
    })
}

/// Each sync and presence query already reads this mesh's current revision.
/// Share parsed grants across viewers on the SQLite thread. A replacement
/// bumps the revision in the same transaction, including the first install
/// after a cached absence. Bound the number of resident meshes.
#[derive(Default)]
pub(crate) struct PolicyCache {
    entries: HashMap<String, (u64, Option<Policy>)>,
}

impl PolicyCache {
    fn get(
        &mut self,
        conn: &Connection,
        mesh: &str,
        revision: u64,
    ) -> Result<Option<&Policy>, StoreError> {
        if self
            .entries
            .get(mesh)
            .is_none_or(|(rev, _)| *rev != revision)
        {
            let policy = load_mesh_policy(conn, mesh)?;
            if self.entries.len() >= 8 && !self.entries.contains_key(mesh) {
                if let Some(evict) = self.entries.keys().next().cloned() {
                    self.entries.remove(&evict);
                }
            }
            self.entries.insert(mesh.to_owned(), (revision, policy));
        }
        Ok(self.entries[mesh].1.as_ref())
    }
}

fn load_mesh_policy(
    conn: &Connection,
    mesh_id: &str,
) -> Result<Option<yip_proto::policy::Policy>, StoreError> {
    let json: Option<String> = conn
        .prepare_cached(LOAD_MESH_POLICY)
        .and_then(|mut q| q.query_row([mesh_id], |row| row.get(0)))
        .optional()
        .map_err(|e| StoreError::Internal(e.to_string()))?
        .ok_or_else(|| StoreError::NotFound("mesh not found".into()))?;
    json.map(|s| yip_proto::policy::Policy::parse(s.as_bytes()).map_err(StoreError::Internal))
        .transpose()
}

/// Additional ingress authorization for #376. The exact domain, nodes,
/// mesh and port always require a separate admin route grant. No mesh
/// policy adds no restriction. An installed policy requires an explicit
/// TCP grant. Some(true) requires OIDC in addition to the route grant.
pub fn policy_edge_access(
    conn: &Connection,
    mesh_id: &str,
    edge: &str,
    origin: &str,
    port: u16,
) -> Result<Option<bool>, StoreError> {
    Ok(EdgePolicy::load(conn, mesh_id)?.access(edge, origin, port))
}

/// One validated snapshot for all grants handled by a single edge operation.
pub(crate) struct EdgePolicy(Option<Policy>);

impl EdgePolicy {
    pub(crate) fn load(conn: &Connection, mesh_id: &str) -> Result<Self, StoreError> {
        load_mesh_policy(conn, mesh_id).map(Self)
    }

    pub(crate) fn access(&self, edge: &str, origin: &str, port: u16) -> Option<bool> {
        match &self.0 {
            None => Some(false),
            Some(policy) => policy.edge_access(edge, origin, port),
        }
    }
}

fn mesh_allows_all(conn: &Connection, mesh_id: &str) -> Result<bool, StoreError> {
    let allow_all_i: i64 = conn
        .query_row(
            "SELECT allow_all FROM meshes WHERE id = ?1",
            params![mesh_id],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| StoreError::Internal(e.to_string()))?
        .ok_or_else(|| StoreError::NotFound("mesh not found".into()))?;
    Ok(allow_all_i != 0)
}

fn load_visibility(
    conn: &Connection,
    mesh_id: &str,
    viewer_node_id: &str,
) -> Result<(bool, HashSet<String>), StoreError> {
    if mesh_allows_all(conn, mesh_id)? {
        return Ok((true, HashSet::new()));
    }
    let mut allowed = HashSet::new();
    let mut stmt = conn
        .prepare(
            "SELECT target_node_id FROM peer_visibility
             WHERE mesh_id = ?1 AND viewer_node_id = ?2",
        )
        .map_err(|e| StoreError::Internal(e.to_string()))?;
    let rows = stmt
        .query_map(params![mesh_id, viewer_node_id], |r| r.get::<_, String>(0))
        .map_err(|e| StoreError::Internal(e.to_string()))?;
    for id in rows.flatten() {
        allowed.insert(id);
    }
    Ok((false, allowed))
}

fn load_node_peer(
    conn: &Connection,
    presence: &PresenceHub,
    mesh_id: &str,
    node_id: &str,
    now: u64,
) -> Result<Option<CtrlPeer>, StoreError> {
    let row = conn
        .query_row(
            "SELECT node_id, name, pubkey_hex, sign_pubkey_hex, pq_pubkey_hex, cert_hex,
                    ipv4, ipv6, routes_v4_json, routes_v6_json, endpoint
             FROM nodes WHERE mesh_id = ?1 AND node_id = ?2",
            params![mesh_id, node_id],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Option<String>>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, Option<String>>(4)?,
                    r.get::<_, Option<String>>(5)?,
                    r.get::<_, Option<String>>(6)?,
                    r.get::<_, String>(7)?,
                    r.get::<_, String>(8)?,
                    r.get::<_, String>(9)?,
                    r.get::<_, Option<String>>(10)?,
                ))
            },
        )
        .optional()
        .map_err(|e| StoreError::Internal(e.to_string()))?;
    let Some((
        nid,
        name,
        public_key,
        sign_pubkey,
        pq_public_key,
        cert_hex,
        ipv4,
        ipv6,
        r4_json,
        r6_json,
        db_ep,
    )) = row
    else {
        return Ok(None);
    };
    let (online, live_ep) = presence.get_presence(mesh_id, &nid, now);
    let ipv4_host = ipv4.map(|s| {
        if let Some((ip, _)) = s.split_once('/') {
            format!("{ip}/32")
        } else {
            format!("{s}/32")
        }
    });
    Ok(Some(CtrlPeer {
        node_id: nid,
        name,
        public_key,
        sign_pubkey,
        pq_public_key,
        cert_hex,
        endpoint: live_ep.or(db_ep),
        ipv4: ipv4_host,
        ipv6,
        routes_v4: serde_json::from_str(&r4_json).unwrap_or_default(),
        routes_v6: serde_json::from_str(&r6_json).unwrap_or_default(),
        online,
    }))
}

fn op_list_nodes(
    conn: &Connection,
    presence: &PresenceHub,
    mesh_id: &str,
    viewer: Option<&str>,
) -> Result<Vec<CtrlPeer>, StoreError> {
    let now = now_unix();
    // None is the admin list. For a restricted snapshot, keep the viewer's
    // edges on the outside of the join so SQLite probes nodes by primary key.
    let sql = if viewer.is_some() && !mesh_allows_all(conn, mesh_id)? {
        "SELECT n.node_id, n.name, n.pubkey_hex, n.sign_pubkey_hex, n.pq_pubkey_hex, n.cert_hex,
                n.ipv4, n.ipv6, n.routes_v4_json, n.routes_v6_json, n.endpoint
         FROM peer_visibility v CROSS JOIN nodes n
           ON n.mesh_id = v.mesh_id AND n.node_id = v.target_node_id
         WHERE v.mesh_id = ?1 AND v.viewer_node_id = ?2 AND v.target_node_id <> ?2
         ORDER BY n.created_at, n.node_id"
    } else {
        "SELECT node_id, name, pubkey_hex, sign_pubkey_hex, pq_pubkey_hex, cert_hex,
                ipv4, ipv6, routes_v4_json, routes_v6_json, endpoint
         FROM nodes WHERE mesh_id = ?1 AND (?2 IS NULL OR node_id <> ?2)
         ORDER BY created_at, node_id"
    };
    let mut stmt = conn
        .prepare_cached(sql)
        .map_err(|e| StoreError::Internal(e.to_string()))?;
    let rows = stmt
        .query_map(params![mesh_id, viewer], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, Option<String>>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, Option<String>>(4)?,
                r.get::<_, Option<String>>(5)?,
                r.get::<_, Option<String>>(6)?,
                r.get::<_, String>(7)?,
                r.get::<_, String>(8)?,
                r.get::<_, String>(9)?,
                r.get::<_, Option<String>>(10)?,
            ))
        })
        .map_err(|e| StoreError::Internal(e.to_string()))?;
    let mut out = Vec::new();
    for row in rows {
        let (
            nid,
            name,
            public_key,
            sign_pubkey,
            pq_public_key,
            cert_hex,
            ipv4,
            ipv6,
            r4_json,
            r6_json,
            db_ep,
        ) = row.map_err(|e| StoreError::Internal(e.to_string()))?;
        let (online, live_ep) = presence.get_presence(mesh_id, &nid, now);
        let ipv4_host = ipv4.map(|s| {
            if let Some((ip, _)) = s.split_once('/') {
                format!("{ip}/32")
            } else {
                format!("{s}/32")
            }
        });
        out.push(CtrlPeer {
            node_id: nid,
            name,
            public_key,
            sign_pubkey,
            pq_public_key,
            cert_hex,
            endpoint: live_ep.or(db_ep),
            ipv4: ipv4_host,
            ipv6,
            routes_v4: serde_json::from_str(&r4_json).unwrap_or_default(),
            routes_v6: serde_json::from_str(&r6_json).unwrap_or_default(),
            online,
        });
    }
    Ok(out)
}

fn op_build_presence_delta(
    conn: &Connection,
    presence: &PresenceHub,
    policies: &mut PolicyCache,
    mesh_id: &str,
    viewer_node_id: &str,
    target_node_id: &str,
    rev: u64,
) -> Result<Option<NetmapDelta>, StoreError> {
    if viewer_node_id == target_node_id {
        return Ok(None);
    }
    // A presence event concerns just one peer. Probe the visibility primary key
    // instead of collecting every target this viewer can see.
    let (visible, current_rev) = conn
        .prepare_cached(
            "SELECT allow_all, EXISTS (
                 SELECT 1 FROM peer_visibility
                 WHERE mesh_id = ?1 AND viewer_node_id = ?2 AND target_node_id = ?3
             ), revision FROM meshes WHERE id = ?1",
        )
        .and_then(|mut stmt| {
            stmt.query_row(params![mesh_id, viewer_node_id, target_node_id], |r| {
                Ok((
                    r.get::<_, bool>(0)? || r.get::<_, bool>(1)?,
                    r.get::<_, i64>(2)?,
                ))
            })
        })
        .optional()
        .map_err(|e| StoreError::Internal(e.to_string()))?
        .ok_or_else(|| StoreError::NotFound("mesh not found".into()))?;
    if !visible {
        return Ok(None);
    }
    let current_rev = u64::try_from(current_rev)
        .map_err(|_| StoreError::Internal("invalid mesh revision".into()))?;
    let Some(mut peer) = load_node_peer(conn, presence, mesh_id, target_node_id, now_unix())?
    else {
        return Ok(None);
    };
    if let Some(policy) = policies.get(conn, mesh_id, current_rev)? {
        let viewer = grants::viewer(conn, presence, mesh_id, viewer_node_id)?;
        if !grants::project(policy, &viewer, &mut peer, &mut Vec::new())? {
            return Ok(None);
        }
    }
    Ok(Some(NetmapDelta {
        rev,
        revocations: Vec::new(),
        full_snapshot: false,
        self_ipv4: None,
        self_ipv6: None,
        upsert_peers: vec![peer],
        remove_peers: Vec::new(),
        keepalive: false,
        relays: None,
        dns: None,
        ingress: None,
    }))
}

fn visibility_changed(
    conn: &Connection,
    mesh_id: &str,
    since_rev: u64,
) -> Result<bool, StoreError> {
    let since_rev = i64::try_from(since_rev)
        .map_err(|_| StoreError::BadRequest("revision exceeds controller storage".into()))?;
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM revision_log WHERE mesh_id = ?1 AND rev > ?2 AND kind = 'visibility')",
        params![mesh_id, since_rev],
        |row| row.get(0),
    ).map_err(|e| StoreError::Internal(e.to_string()))
}

pub(crate) fn op_compute_sync_deltas(
    conn: &Connection,
    presence: &PresenceHub,
    policies: &mut PolicyCache,
    mesh_id: &str,
    viewer_node_id: &str,
    since_rev: u64,
) -> Result<Vec<NetmapDelta>, StoreError> {
    let now = now_unix();
    let current_rev: u64 =
        conn.query_row(
            "SELECT revision FROM meshes WHERE id = ?1",
            params![mesh_id],
            |r| r.get::<_, i64>(0),
        )
        .optional()
        .map_err(|e| StoreError::Internal(e.to_string()))?
        .ok_or_else(|| StoreError::NotFound("mesh not found".into()))? as u64;

    let self_addrs: Option<(Option<String>, String)> = conn
        .query_row(
            "SELECT ipv4, ipv6 FROM nodes WHERE mesh_id = ?1 AND node_id = ?2",
            params![mesh_id, viewer_node_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(|e| StoreError::Internal(e.to_string()))?;
    let (self_ipv4, self_ipv6) =
        self_addrs.ok_or_else(|| StoreError::Unauthorized("node removed from mesh".into()))?;

    // An up-to-date viewer still needs to see visibility read errors.
    // A zero base requests a full snapshot even on a new mesh.
    let initial_or_reset = match (since_rev, since_rev.cmp(&current_rev)) {
        (0, _) | (_, std::cmp::Ordering::Greater) => true,
        (_, std::cmp::Ordering::Equal) => {
            let _ = mesh_allows_all(conn, mesh_id)?;
            return Ok(Vec::new());
        }
        (_, std::cmp::Ordering::Less) => false,
    };
    // Membership, addresses and route changes can change grants in
    // both directions. Ship peers and rules in a single signed snapshot.
    let policy = policies.get(conn, mesh_id, current_rev)?;
    if initial_or_reset
        || policy.is_some()
        || visibility_changed(conn, mesh_id, since_rev)?
        || log_gap(conn, mesh_id, since_rev)?
    {
        let mut visible = op_list_nodes(conn, presence, mesh_id, Some(viewer_node_id))?;
        let ingress = if let Some(policy) = policy {
            let viewer = grants::viewer(conn, presence, mesh_id, viewer_node_id)?;
            Some(grants::snapshot(policy, &viewer, &mut visible)?)
        } else {
            None
        };
        return Ok(vec![NetmapDelta {
            rev: current_rev,
            revocations: Vec::new(),
            full_snapshot: true,
            self_ipv4,
            self_ipv6: Some(self_ipv6),
            upsert_peers: visible,
            remove_peers: Vec::new(),
            keepalive: false,
            relays: relay_reconcile::published_relays(conn, mesh_id)?,
            dns: load_mesh_dns(conn, mesh_id)?,
            ingress,
        }]);
    }

    let (allow_all, allowed_set) = load_visibility(conn, mesh_id, viewer_node_id)?;

    // Incremental delta projection for revisions in (since_rev, current_rev].
    let is_visible = |target_id: &str| -> bool {
        target_id != viewer_node_id && (allow_all || allowed_set.contains(target_id))
    };
    let mut stmt = conn
        .prepare(
            "SELECT rev, kind, node_id, pubkey_hex FROM revision_log
             WHERE mesh_id = ?1 AND rev > ?2 ORDER BY rev ASC",
        )
        .map_err(|e| StoreError::Internal(e.to_string()))?;
    let rows: Vec<(u64, String, String, String)> = stmt
        .query_map(params![mesh_id, since_rev as i64], |r| {
            Ok((
                r.get::<_, i64>(0)? as u64,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
            ))
        })
        .map_err(|e| StoreError::Internal(e.to_string()))?
        .flatten()
        .collect();

    // Collapse multiple mutations to the same peer into a single compact delta at `current_rev`.
    let mut upserted_ids: HashMap<String, ()> = HashMap::new();
    let mut removed_pks: HashSet<String> = HashSet::new();
    let relays_changed = rows.iter().any(|(_, kind, _, _)| kind == "relays");
    let dns_changed = rows.iter().any(|(_, kind, _, _)| kind == "dns");
    for (_rev, kind, target_id, pk_hex) in rows {
        if target_id == viewer_node_id {
            continue;
        }
        match kind.as_str() {
            "upsert" if is_visible(&target_id) => {
                removed_pks.remove(&pk_hex);
                upserted_ids.insert(target_id, ());
            }
            "remove" => {
                upserted_ids.remove(&target_id);
                // Always propagate removals (clients ignore unknown pubkeys) so
                // revoked peers are removed even after their visibility rows are deleted.
                if !pk_hex.is_empty() {
                    removed_pks.insert(pk_hex);
                }
            }
            _ => {}
        }
    }

    let mut upsert_peers = Vec::with_capacity(upserted_ids.len());
    for target_id in upserted_ids.keys() {
        if let Some(peer) = load_node_peer(conn, presence, mesh_id, target_id, now)? {
            upsert_peers.push(peer);
        }
    }
    let remove_peers: Vec<String> = removed_pks.into_iter().collect();

    Ok(vec![NetmapDelta {
        rev: current_rev,
        revocations: Vec::new(),
        full_snapshot: false,
        self_ipv4: None,
        self_ipv6: None,
        upsert_peers,
        remove_peers,
        keepalive: false,
        // The current list (not each intermediate one) when any revision in
        // range changed it.
        relays: if relays_changed {
            relay_reconcile::published_relays(conn, mesh_id)?
        } else {
            None
        },
        dns: if dns_changed {
            load_mesh_dns(conn, mesh_id)?
        } else {
            None
        },
        ingress: None,
    }])
}

fn op_delete_node(
    conn: &Connection,
    mesh_id: &str,
    node_id: &str,
    revoke: Option<&crate::revocation::Authority>,
) -> Result<u64, StoreError> {
    let tx = conn
        .unchecked_transaction()
        .map_err(|e| StoreError::Internal(e.to_string()))?;
    let pk_hex: Option<String> = tx
        .query_row(
            "SELECT pubkey_hex FROM nodes WHERE mesh_id = ?1 AND node_id = ?2",
            params![mesh_id, node_id],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| StoreError::Internal(e.to_string()))?;
    let Some(pubkey_hex) = pk_hex else {
        return Err(StoreError::NotFound("node not found".into()));
    };
    if let Some(authority) = revoke {
        let (cert, signing): (Option<String>, String) = tx
            .query_row(
                "SELECT cert_hex, sign_pubkey_hex FROM nodes WHERE mesh_id = ?1 AND node_id = ?2",
                params![mesh_id, node_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        authority.revoke(
            mesh_id,
            cert.as_deref()
                .ok_or_else(|| StoreError::BadRequest("node has no uploaded certificate".into()))?,
            decode_hex_32(&pubkey_hex).map_err(StoreError::Internal)?,
            decode_hex_32(&signing).map_err(StoreError::Internal)?,
        )?;
    }
    tx.execute(
        "DELETE FROM ip_leases WHERE mesh_id = ?1 AND node_id = ?2",
        params![mesh_id, node_id],
    )
    .map_err(|e| StoreError::Internal(e.to_string()))?;
    tx.execute(
        "DELETE FROM peer_visibility WHERE mesh_id = ?1 AND (viewer_node_id = ?2 OR target_node_id = ?2)",
        params![mesh_id, node_id],
    )
    .map_err(|e| StoreError::Internal(e.to_string()))?;
    tx.execute(
        "DELETE FROM nodes WHERE mesh_id = ?1 AND node_id = ?2",
        params![mesh_id, node_id],
    )
    .map_err(|e| StoreError::Internal(e.to_string()))?;
    let rev = bump_revision(&tx, mesh_id, "remove", node_id, &pubkey_hex)?;
    tx.commit()
        .map_err(|e| StoreError::Internal(e.to_string()))?;
    Ok(rev)
}

fn op_update_routes(
    conn: &Connection,
    mesh_id: &str,
    node_id: &str,
    req: UpdateRoutesRequest,
) -> Result<u64, StoreError> {
    for c in &req.routes_v4 {
        Ipv4Pool::parse(c).map_err(StoreError::BadRequest)?;
    }
    for c in &req.routes_v6 {
        Ipv6Pool::parse(c).map_err(StoreError::BadRequest)?;
    }
    let tx = conn
        .unchecked_transaction()
        .map_err(|e| StoreError::Internal(e.to_string()))?;
    let pk_hex: Option<String> = tx
        .query_row(
            "SELECT pubkey_hex FROM nodes WHERE mesh_id = ?1 AND node_id = ?2",
            params![mesh_id, node_id],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| StoreError::Internal(e.to_string()))?;
    let Some(pubkey_hex) = pk_hex else {
        return Err(StoreError::NotFound("node not found".into()));
    };
    let r4_json = serde_json::to_string(&req.routes_v4).unwrap_or_else(|_| "[]".into());
    let r6_json = serde_json::to_string(&req.routes_v6).unwrap_or_else(|_| "[]".into());
    tx.execute(
        "UPDATE nodes SET routes_v4_json = ?3, routes_v6_json = ?4
         WHERE mesh_id = ?1 AND node_id = ?2",
        params![mesh_id, node_id, r4_json, r6_json],
    )
    .map_err(|e| StoreError::Internal(e.to_string()))?;
    if let Some(policy) = load_mesh_policy(&tx, mesh_id)? {
        grants::check_capacity(&tx, mesh_id, &policy)?;
    }
    let rev = bump_revision(&tx, mesh_id, "upsert", node_id, &pubkey_hex)?;
    tx.commit()
        .map_err(|e| StoreError::Internal(e.to_string()))?;
    Ok(rev)
}

fn op_update_visibility(
    conn: &Connection,
    mesh_id: &str,
    req: UpdateVisibilityRequest,
) -> Result<u64, StoreError> {
    let tx = conn
        .unchecked_transaction()
        .map_err(|e| StoreError::Internal(e.to_string()))?;
    let exists: Option<i64> = tx
        .query_row(
            "SELECT 1 FROM meshes WHERE id = ?1",
            params![mesh_id],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| StoreError::Internal(e.to_string()))?;
    if exists.is_none() {
        return Err(StoreError::NotFound("mesh not found".into()));
    }
    tx.execute(
        "UPDATE meshes SET allow_all = ?2 WHERE id = ?1",
        params![mesh_id, i64::from(req.allow_all)],
    )
    .map_err(|e| StoreError::Internal(e.to_string()))?;
    tx.execute(
        "DELETE FROM peer_visibility WHERE mesh_id = ?1",
        params![mesh_id],
    )
    .map_err(|e| StoreError::Internal(e.to_string()))?;
    for (viewer, target) in req.pairs {
        tx.execute(
            "INSERT OR IGNORE INTO peer_visibility (mesh_id, viewer_node_id, target_node_id)
             VALUES (?1, ?2, ?3)",
            params![mesh_id, viewer, target],
        )
        .map_err(|e| StoreError::Internal(e.to_string()))?;
    }
    let rev = bump_revision(&tx, mesh_id, "visibility", "", "")?;
    tx.commit()
        .map_err(|e| StoreError::Internal(e.to_string()))?;
    Ok(rev)
}

/// Validates and normalizes controller-managed mesh DNS / split-DNS config (#375).
///
/// Enforces:
/// - Optional `mesh_name` is a valid DNS label (via [`validate_label`]).
/// - At most [`MAX_SPLIT_DNS_RULES`] (64) split-DNS rules.
/// - Each rule has a valid multi-label domain (≤ 253 bytes, normalized lowercase, unique).
/// - Each rule has 1..=[`MAX_SPLIT_DNS_UPSTREAMS`] (4) valid upstream `IpAddr` / `SocketAddr`
///   entries, rejecting port 0, unspecified (`0.0.0.0`, `::`), multicast, and IPv4-mapped
///   unspecified/multicast addresses.
pub fn validate_ctrl_dns_config(cfg: &CtrlDnsConfig) -> Result<CtrlDnsConfig, String> {
    let mesh_name = match cfg.mesh_name.as_deref() {
        Some(raw) => {
            Some(validate_label(raw).map_err(|e| format!("invalid mesh_name {raw:?}: {e}"))?)
        }
        None => None,
    };
    if cfg.split_dns.len() > MAX_SPLIT_DNS_RULES {
        return Err(format!(
            "split_dns exceeds maximum of {MAX_SPLIT_DNS_RULES} rules (got {})",
            cfg.split_dns.len()
        ));
    }
    let mut seen_domains = HashSet::with_capacity(cfg.split_dns.len());
    let mut normalized_rules = Vec::with_capacity(cfg.split_dns.len());
    for rule in &cfg.split_dns {
        let domain = validate_domain(&rule.domain)?;
        if !seen_domains.insert(domain.clone()) {
            return Err(format!("duplicate split-DNS domain {domain:?}"));
        }
        if rule.upstreams.is_empty() {
            return Err(format!(
                "split-DNS rule for {domain:?} must have at least one upstream"
            ));
        }
        if rule.upstreams.len() > MAX_SPLIT_DNS_UPSTREAMS {
            return Err(format!(
                "split-DNS rule for {domain:?} exceeds maximum of {MAX_SPLIT_DNS_UPSTREAMS} upstreams (got {})",
                rule.upstreams.len()
            ));
        }
        let mut upstreams = Vec::with_capacity(rule.upstreams.len());
        let mut seen_upstreams = HashSet::with_capacity(rule.upstreams.len());
        const FORBIDDEN_CTRL_UPSTREAMS: [std::net::IpAddr; 4] = [
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 53)),
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 54)),
        ];
        for raw in &rule.upstreams {
            let addr = parse_and_validate_upstream(raw, &FORBIDDEN_CTRL_UPSTREAMS)?;
            if seen_upstreams.insert(addr) {
                upstreams.push(addr.to_string());
            }
        }
        normalized_rules.push(CtrlSplitDnsRule { domain, upstreams });
    }
    Ok(CtrlDnsConfig {
        mesh_name,
        split_dns: normalized_rules,
    })
}

fn load_mesh_dns(conn: &Connection, mesh_id: &str) -> Result<Option<CtrlDnsConfig>, StoreError> {
    let json: Option<String> = conn
        .query_row(
            "SELECT dns_json FROM mesh_dns WHERE mesh_id = ?1",
            params![mesh_id],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| StoreError::Internal(e.to_string()))?;
    match json {
        Some(raw) => serde_json::from_str(&raw)
            .map(Some)
            .map_err(|e| StoreError::Internal(format!("decode mesh_dns: {e}"))),
        None => Ok(None),
    }
}

fn op_get_mesh_dns(conn: &Connection, mesh_id: &str) -> Result<Option<CtrlDnsConfig>, StoreError> {
    let exists: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM meshes WHERE id = ?1",
            params![mesh_id],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| StoreError::Internal(e.to_string()))?;
    if exists.is_none() {
        return Err(StoreError::NotFound("mesh not found".into()));
    }
    load_mesh_dns(conn, mesh_id)
}

fn op_update_mesh_dns(
    conn: &Connection,
    mesh_id: &str,
    dns: CtrlDnsConfig,
) -> Result<u64, StoreError> {
    let validated = validate_ctrl_dns_config(&dns).map_err(StoreError::BadRequest)?;
    let dns_json =
        serde_json::to_string(&validated).map_err(|e| StoreError::Internal(e.to_string()))?;
    let tx = conn
        .unchecked_transaction()
        .map_err(|e| StoreError::Internal(e.to_string()))?;
    let exists: Option<i64> = tx
        .query_row(
            "SELECT 1 FROM meshes WHERE id = ?1",
            params![mesh_id],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| StoreError::Internal(e.to_string()))?;
    if exists.is_none() {
        return Err(StoreError::NotFound("mesh not found".into()));
    }
    tx.execute(
        "INSERT INTO mesh_dns (mesh_id, dns_json) VALUES (?1, ?2)
         ON CONFLICT(mesh_id) DO UPDATE SET dns_json = excluded.dns_json",
        params![mesh_id, dns_json],
    )
    .map_err(|e| StoreError::Internal(e.to_string()))?;
    if let Some(policy) = load_mesh_policy(&tx, mesh_id)? {
        grants::check_capacity(&tx, mesh_id, &policy)?;
    }
    let rev = bump_revision(&tx, mesh_id, "dns", "", "")?;
    tx.commit()
        .map_err(|e| StoreError::Internal(e.to_string()))?;
    Ok(rev)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn edge_polls_load_policy_once_across_all_active_domains() {
        use crate::edge::{execute, Action};
        use rusqlite::StatementStatus;

        let db = mem();
        db.execute_batch(
            "INSERT INTO nodes(mesh_id,node_id,pubkey_hex,sign_pubkey_hex,ipv6,created_at)
            VALUES ('m','edge','a','a','fd00::1',0), ('m','web','b','b','fd00::2',0);",
        )
        .unwrap();
        let list = || execute(&db, "m", Action::List("edge".into())).unwrap();
        // SQLite keeps the run count on a statement across cache checkouts.
        let reads = || {
            db.prepare_cached(LOAD_MESH_POLICY)
                .unwrap()
                .reset_status(StatementStatus::Run)
        };
        assert!(list().is_empty());
        assert_eq!(reads(), 0);
        for i in 0..32 {
            db.execute(
                "INSERT INTO edge_grants (mesh, domain, edge, origin, port, passthrough, oidc, active)
                 VALUES ('m', ?1, 'edge', 'web', 8080, 0, 0, 1)",
                [format!("app{i}.test")],
            )
            .unwrap();
        }
        assert_eq!(list().len(), 32);
        assert_eq!(reads(), 1);
        db.execute(
            "INSERT INTO mesh_policies VALUES ('m', ?1)",
            [r#"{"grants":[]}"#],
        )
        .unwrap();
        assert!(list().is_empty());
        assert_eq!(reads(), 1);
    }

    #[test]
    fn edge_routes_respect_the_optional_mesh_policy() {
        let db = mem();
        let check = || policy_edge_access(&db, "m", "edge", "origin", 8080);
        assert_eq!(check(), Ok(Some(false)));
        assert!(policy_edge_access(&db, "missing", "edge", "origin", 8080).is_err());
        db.execute(
            "INSERT INTO mesh_policies VALUES ('m', ?1)",
            [r#"{"grants":[]}"#],
        )
        .unwrap();
        assert_eq!(check(), Ok(None));
        db.execute("UPDATE mesh_policies SET policy_json = ?1", [r#"{"grants":[{"src":["node:edge"],"dst":["node:origin"],"ip":["tcp:8080"],"oidc":true}]}"#]).unwrap();
        assert_eq!(check(), Ok(Some(true)));
        db.execute("UPDATE mesh_policies SET policy_json = 'bad'", [])
            .unwrap();
        assert!(check().is_err());
    }

    fn mem() -> Connection {
        let c = Connection::open_in_memory().unwrap();
        init_schema(&c).unwrap();
        c.execute(
            "INSERT INTO meshes (id, name, created_at) VALUES ('m', 'm', 0)",
            [],
        )
        .unwrap();
        c
    }

    fn log_row(c: &Connection, rev: i64) {
        c.execute(
            "INSERT INTO revision_log (mesh_id, rev, kind, node_id) VALUES ('m', ?1, 'upsert', 'n')",
            params![rev],
        )
        .unwrap();
    }

    #[tokio::test]
    async fn renewed_node_can_be_revoked_after_its_original_certificate_expires() {
        use crate::relay_http::load_or_create_signing_key;
        use crate::revocation::Authority;
        use ed25519_dalek::{Signer, SigningKey};
        use yip_membership::cert::cert_signing_body;
        use yip_membership::revocation::{Delegation, Revocations};

        let dir = std::env::temp_dir().join(format!("yip-revoke-renewed-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("delegate");
        let key = load_or_create_signing_key(&path, "delegate").unwrap();
        let ca = SigningKey::from_bytes(&[34; 32]);
        let ca_pk = ca.verifying_key().to_bytes();
        let network = [8; 16];
        let mesh = hex_encode(&network);
        let now = now_unix();
        let mut grant = Delegation {
            network,
            delegate: key.verifying_key().to_bytes(),
            valid_from: now - 60,
            valid_until: now + 600,
            signature: [0; 64],
        };
        grant.signature = ca.sign(&grant.signing_bytes()).to_bytes();
        std::fs::write(dir.join("delegation.bin"), grant.encode()).unwrap();
        let journal = dir.join("revoked.bin");
        std::fs::write(&journal, []).unwrap();
        let authority = Arc::new(
            Authority::open(mesh.clone(), dir.clone(), &path, &hex_encode(&ca_pk)).unwrap(),
        );
        assert!(authority.notices(true).await.unwrap().is_empty());

        let issue = |not_before, not_after| {
            let mut cert = Cert {
                version: 1,
                member_pubkey: [5; 32],
                member_sign_pubkey: [6; 32],
                network_id: network,
                not_before,
                not_after,
                tags: vec![],
                ca_sig: [0; 64],
            };
            cert.set_first_issued(now - 1500);
            cert.ca_sig = ca.sign(&cert_signing_body(&cert)).to_bytes();
            let mut bytes = Vec::new();
            cert.encode(&mut bytes);
            (cert, hex_encode(&bytes))
        };
        let (original, old) = issue(now - 1200, now - 400);
        let (renewed, current) = issue(now - 600, now + 600);
        let c = mem();
        c.execute(
            "INSERT INTO meshes (id, name, ca_pubkeys_json, created_at) VALUES (?1, 'renew', ?2, 0)",
            params![mesh, serde_json::to_string(&[hex_encode(&ca_pk)]).unwrap()],
        ).unwrap();
        c.execute(
            "INSERT INTO nodes (mesh_id, node_id, pubkey_hex, sign_pubkey_hex, cert_hex, ipv6, created_at)
             VALUES (?1, 'n', ?2, ?3, ?4, 'fd00::1/128', 0)",
            params![mesh, hex_encode(&original.member_pubkey), hex_encode(&original.member_sign_pubkey), old],
        ).unwrap();
        let revoke = || op_delete_node(&c, &mesh, "n", Some(&authority));
        // Both registered keys, the CA, and the network must still match.
        let replace = |hex: &str| {
            c.execute(
                "UPDATE nodes SET cert_hex = ?1 WHERE node_id = 'n'",
                params![hex],
            )
            .unwrap();
        };
        for i in 0..6 {
            let mut invalid = original.clone();
            match i {
                0 => invalid.member_pubkey = [7; 32],
                1 => invalid.member_sign_pubkey = [7; 32],
                2 => invalid.network_id = [7; 16],
                3 => invalid.not_before = invalid.not_after,
                4 => {
                    invalid.not_before = now + 300;
                    invalid.not_after = now + 600;
                }
                _ => {}
            }
            invalid.ca_sig = ca.sign(&cert_signing_body(&invalid)).to_bytes();
            if i == 5 {
                invalid.ca_sig[0] ^= 1;
            }
            let mut bytes = Vec::new();
            invalid.encode(&mut bytes);
            replace(&hex_encode(&bytes));
            assert!(matches!(revoke(), Err(StoreError::BadRequest(_))));
            assert!(std::fs::read(&journal).unwrap().is_empty());
        }
        replace(&old);
        let upload = |hex: &str| op_upload_cert(&c, &mesh, "n", hex);
        let (rev, changed) = upload(&current).unwrap();
        assert!(changed);
        assert_eq!(upload(&current.to_uppercase()).unwrap(), (rev, false));
        let (_, delayed) = issue(now - 700, now + 100);
        assert!(matches!(upload(&delayed), Err(StoreError::Conflict(_))));
        // A distinct cert with the same `not_before` (e.g. extended `not_after`)
        // is not older and must be accepted.
        let (_, same_start) = issue(renewed.not_before, renewed.not_after + 60);
        let (rev, changed) = upload(&same_start).unwrap();
        assert!(changed);
        // Simulate a controller that never received the renewal. Upload
        // still rejects expired certs. Administrative revocation must work.
        assert!(matches!(upload(&old), Err(StoreError::Unauthorized(_))));
        replace(&old);
        assert_eq!(revoke().unwrap(), rev + 1);
        assert_eq!(authority.notices(false).await.unwrap().len(), 1);
        let records = Revocations::restore(
            &std::fs::read(&journal).unwrap(),
            &[ca_pk],
            &network,
            now_unix(),
        )
        .unwrap();
        assert!(records.denies_cert(&original));
        assert!(records.denies_cert(&renewed));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn the_schema_version_is_set_and_a_newer_one_refused() {
        let c = mem();
        let v: i64 = c
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(v, SCHEMA_VERSION);
        init_schema(&c).unwrap();
        c.execute_batch(&format!("PRAGMA user_version = {};", SCHEMA_VERSION + 1))
            .unwrap();
        let err = init_schema(&c).unwrap_err();
        assert!(format!("{err:?}").contains("newer"), "{err:?}");
    }

    #[test]
    fn presence_checks_the_exact_mesh_viewer_and_target() {
        let c = mem();
        c.execute_batch(
            "UPDATE meshes SET allow_all = 0 WHERE id = 'm';
             INSERT INTO meshes (id, name, created_at) VALUES ('other', 'other', 0);
             INSERT INTO nodes (mesh_id, node_id, pubkey_hex, sign_pubkey_hex, ipv6, created_at)
             VALUES ('m', 'a', '11', '22', 'fd00::1/128', 0),
                    ('m', 'b', '33', '44', 'fd00::2/128', 0),
                    ('m', 'c', '55', '66', 'fd00::3/128', 0);
             INSERT INTO peer_visibility (mesh_id, viewer_node_id, target_node_id)
             VALUES ('m', 'a', 'b'), ('m', 'c', 'a'), ('other', 'a', 'c');",
        )
        .expect("seed visibility rules");
        let presence = PresenceHub::new();
        presence.record_heartbeat("m", "b", Some("127.0.0.1:1234".into()), now_unix());
        let delta = |viewer, target| {
            op_build_presence_delta(
                &c,
                &presence,
                &mut PolicyCache::default(),
                "m",
                viewer,
                target,
                7,
            )
            .expect("presence delta")
        };

        let update = delta("a", "b").expect("explicitly visible peer");
        assert_eq!(update.rev, 7);
        assert_eq!(update.upsert_peers.len(), 1);
        let peer = &update.upsert_peers[0];
        assert_eq!(peer.node_id, "b");
        assert_eq!(peer.endpoint.as_deref(), Some("127.0.0.1:1234"));
        assert!(delta("a", "c").is_none(), "edge belongs to another mesh");
        assert!(delta("c", "b").is_none(), "edge belongs to another viewer");
        assert!(delta("b", "a").is_none(), "visibility is directional");

        c.execute("UPDATE meshes SET allow_all = 1 WHERE id = 'm'", [])
            .expect("allow all peers");
        assert!(delta("a", "c").is_some(), "allow all needs no edge");
        assert!(delta("a", "b").is_some(), "an existing edge stays visible");
        assert!(delta("a", "a").is_none(), "never send self");
        assert!(delta("a", "gone").is_none(), "removed peer");
        assert!(matches!(
            op_build_presence_delta(
                &c,
                &presence,
                &mut PolicyCache::default(),
                "missing",
                "a",
                "b",
                7
            ),
            Err(StoreError::NotFound(_))
        ));
    }

    #[test]
    fn invalid_visibility_is_reported_for_presence_and_current_sync() {
        let c = restricted_mesh();
        c.execute("UPDATE meshes SET allow_all = 'invalid' WHERE id = 'm'", [])
            .expect("simulate a corrupt visibility setting");
        let presence = PresenceHub::new();
        assert!(matches!(
            op_build_presence_delta(
                &c,
                &presence,
                &mut PolicyCache::default(),
                "m",
                "viewer",
                "a",
                2
            ),
            Err(StoreError::Internal(_))
        ));
        assert!(matches!(
            op_compute_sync_deltas(&c, &presence, &mut PolicyCache::default(), "m", "viewer", 2),
            Err(StoreError::Internal(_))
        ));
    }

    #[test]
    fn a_client_behind_the_pruned_log_sees_a_gap() {
        let c = mem();
        assert!(!log_gap(&c, "m", 3).unwrap(), "an empty log has no gap");
        for rev in 5..=8 {
            log_row(&c, rev);
        }
        assert!(log_gap(&c, "m", 3).unwrap());
        assert!(!log_gap(&c, "m", 4).unwrap(), "rev 5 onwards is all there");
        assert!(!log_gap(&c, "m", 7).unwrap());
    }

    #[test]
    fn the_log_is_pruned_every_thousand_revisions() {
        let c = mem();
        let keep_from = 11_000 - REVISION_LOG_KEEP;
        log_row(&c, keep_from - 1);
        log_row(&c, keep_from);
        log_row(&c, keep_from + 1);
        c.execute("UPDATE meshes SET revision = 10998 WHERE id = 'm'", [])
            .unwrap();
        let count = |c: &Connection| -> i64 {
            c.query_row("SELECT COUNT(*) FROM revision_log", [], |r| r.get(0))
                .unwrap()
        };
        let tx = c.unchecked_transaction().unwrap();
        assert_eq!(bump_revision(&tx, "m", "upsert", "n", "").unwrap(), 10_999);
        tx.commit().unwrap();
        assert_eq!(count(&c), 4, "no prune off the boundary");
        let tx = c.unchecked_transaction().unwrap();
        assert_eq!(bump_revision(&tx, "m", "upsert", "n", "").unwrap(), 11_000);
        tx.commit().unwrap();
        let min: i64 = c
            .query_row("SELECT MIN(rev) FROM revision_log", [], |r| r.get(0))
            .unwrap();
        assert_eq!(min, keep_from + 1);
        assert_eq!(count(&c), 3);
    }

    #[test]
    fn expired_tickets_are_dropped_and_spent_ones_kept_until_expiry() {
        let c = mem();
        let now = now_unix() as i64;
        for (hash, max, used, exp) in [
            ("expired", 5, 0, now - 1),
            ("spent", 2, 2, now + 600),
            ("live", 2, 1, now + 600),
        ] {
            c.execute(
                "INSERT INTO tickets (token_hash, mesh_id, max_uses, used_count, expires_at)
                 VALUES (?1, 'm', ?2, ?3, ?4)",
                params![hash, max, used, exp],
            )
            .unwrap();
        }
        op_create_ticket(
            &c,
            "m",
            CreateTicketRequest {
                max_uses: 1,
                ttl_secs: 60,
                bootstrap_token_hex: None,
            },
        )
        .unwrap();
        let left: Vec<String> = c
            .prepare("SELECT token_hash FROM tickets ORDER BY token_hash")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .flatten()
            .collect();
        assert_eq!(left.len(), 3);
        assert!(left.contains(&"live".to_string()));
        assert!(
            left.contains(&"spent".to_string()),
            "kept for idempotent retries"
        );
        assert!(!left.iter().any(|h| h == "expired"));
    }

    #[cfg(unix)]
    #[test]
    fn the_database_files_are_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("yip-ctrl-db-mode-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("ctrl.db");
        let wal = dir.join("ctrl.db-wal");
        std::fs::write(&wal, b"").unwrap();
        std::fs::set_permissions(&wal, std::fs::Permissions::from_mode(0o644)).unwrap();
        make_private(&db).unwrap();
        for p in [&db, &wal] {
            let mode = std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{}", p.display());
        }
        // An existing database is tightened by path, its contents kept.
        std::fs::write(&db, b"kept").unwrap();
        std::fs::set_permissions(&db, std::fs::Permissions::from_mode(0o644)).unwrap();
        make_private(&db).unwrap();
        let mode = std::fs::metadata(&db).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(std::fs::read(&db).unwrap(), b"kept");
        // It is never opened (#478): closing another descriptor on it would
        // drop the serving connection's locks. A directory shows it, since
        // nobody, root included, can open one for writing.
        let unopenable = dir.join("unopenable.db");
        std::fs::create_dir(&unopenable).unwrap();
        make_private(&unopenable).unwrap();

        // A link to a missing database: its target is created 0600, not
        // left to SQLite and the umask.
        let target = dir.join("target.db");
        let link = dir.join("link.db");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        make_private(&link).unwrap();
        let mode = std::fs::metadata(&target).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        // And a link to an existing one is left as it is, tightened.
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).unwrap();
        make_private(&link).unwrap();
        let mode = std::fs::metadata(&target).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        // SQLite keeps the WAL files beside the target, not beside the
        // link: those are the ones tightened (#478).
        let conn = Connection::open(&link).unwrap();
        conn.execute_batch("PRAGMA journal_mode = WAL; CREATE TABLE t (x);")
            .unwrap();
        let beside = ["target.db-wal", "target.db-shm"].map(|n| dir.join(n));
        for p in &beside {
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o644)).unwrap();
        }
        make_private(&link).unwrap();
        for p in &beside {
            let mode = std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{}", p.display());
        }
        // A relative symlink and a chain of symlinks to the database (#484):
        // keep `conn` open so `-wal`/`-shm` stay live and we prove `canonicalize`
        // resolves them beside `target.db` too.
        let rel_dir = dir.join("nested");
        std::fs::create_dir(&rel_dir).unwrap();
        let rel_link = rel_dir.join("rel.db");
        std::os::unix::fs::symlink("../target.db", &rel_link).unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).unwrap();
        for p in &beside {
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o644)).unwrap();
        }
        make_private(&rel_link).unwrap();
        let mode = std::fs::metadata(&target).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        for p in &beside {
            let mode = std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{}", p.display());
        }

        let chain1 = dir.join("chain1.db");
        let chain2 = dir.join("chain2.db");
        std::os::unix::fs::symlink("target.db", &chain1).unwrap();
        std::os::unix::fs::symlink(&chain1, &chain2).unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).unwrap();
        for p in &beside {
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o644)).unwrap();
        }
        make_private(&chain2).unwrap();
        let mode = std::fs::metadata(&target).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        for p in &beside {
            let mode = std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{}", p.display());
        }
        drop(conn);

        // A path that is not a file is refused.
        assert!(make_private(&dir.join("no/such/dir/db")).is_err());
        // A WAL file that cannot be reached is an error; one that is gone
        // (SQLite removed it) is not.
        std::fs::remove_file(&wal).unwrap();
        make_private(&db).unwrap();
        std::os::unix::fs::symlink(&wal, &wal).unwrap();
        assert!(make_private(&db).is_err());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn validate_ctrl_dns_config_enforces_domains_upstreams_and_bounds() {
        let ok = validate_ctrl_dns_config(&CtrlDnsConfig {
            mesh_name: Some("Corp".into()),
            split_dns: vec![CtrlSplitDnsRule {
                domain: "Corp.Example.".into(),
                upstreams: vec!["10.0.0.53".into(), "[2001:db8::53]:5353".into()],
            }],
        })
        .expect("valid config");
        assert_eq!(ok.mesh_name.as_deref(), Some("corp"));
        assert_eq!(ok.split_dns.len(), 1);
        assert_eq!(ok.split_dns[0].domain, "corp.example");
        assert_eq!(
            ok.split_dns[0].upstreams,
            vec![
                "10.0.0.53:53".to_string(),
                "[2001:db8::53]:5353".to_string()
            ]
        );

        // Invalid mesh_name rejected.
        assert!(validate_ctrl_dns_config(&CtrlDnsConfig {
            mesh_name: Some("localhost".into()),
            split_dns: vec![],
        })
        .is_err());

        // Single-label and malformed domains rejected.
        for bad_domain in ["", "single", "bad..example", "-bad.example"] {
            assert!(
                validate_ctrl_dns_config(&CtrlDnsConfig {
                    mesh_name: None,
                    split_dns: vec![CtrlSplitDnsRule {
                        domain: bad_domain.into(),
                        upstreams: vec!["10.0.0.53".into()],
                    }],
                })
                .is_err(),
                "domain {bad_domain:?}"
            );
        }

        // Duplicate domains rejected.
        assert!(validate_ctrl_dns_config(&CtrlDnsConfig {
            mesh_name: None,
            split_dns: vec![
                CtrlSplitDnsRule {
                    domain: "corp.example".into(),
                    upstreams: vec!["10.0.0.53".into()],
                },
                CtrlSplitDnsRule {
                    domain: "CORP.EXAMPLE.".into(),
                    upstreams: vec!["10.0.0.54".into()],
                },
            ],
        })
        .is_err());

        // Invalid upstreams rejected: port 0, unspecified, multicast, IPv4-mapped unspecified/multicast,
        // loopback, and systemd-resolved stub addresses.
        for bad_up in [
            "10.0.0.53:0",
            "0.0.0.0",
            "::",
            "::ffff:0.0.0.0",
            "224.0.0.251",
            "ff02::fb",
            "::ffff:224.0.0.251",
            "127.0.0.1",
            "::1",
            "::ffff:127.0.0.1",
            "127.0.0.53",
            "127.0.0.54",
            "::ffff:127.0.0.53",
            "not-an-ip",
        ] {
            assert!(
                validate_ctrl_dns_config(&CtrlDnsConfig {
                    mesh_name: None,
                    split_dns: vec![CtrlSplitDnsRule {
                        domain: "corp.example".into(),
                        upstreams: vec![bad_up.into()],
                    }],
                })
                .is_err(),
                "upstream {bad_up:?}"
            );
        }

        // Exact MAX_SPLIT_DNS_UPSTREAMS (4) upstreams accepted (kills `>` -> `>=`).
        assert!(validate_ctrl_dns_config(&CtrlDnsConfig {
            mesh_name: None,
            split_dns: vec![CtrlSplitDnsRule {
                domain: "corp.example".into(),
                upstreams: (1..=MAX_SPLIT_DNS_UPSTREAMS)
                    .map(|i| format!("10.0.0.{i}"))
                    .collect(),
            }],
        })
        .is_ok());

        // Exact MAX_SPLIT_DNS_RULES (64) rules accepted (kills `>` -> `>=`).
        assert!(validate_ctrl_dns_config(&CtrlDnsConfig {
            mesh_name: None,
            split_dns: (0..MAX_SPLIT_DNS_RULES)
                .map(|i| CtrlSplitDnsRule {
                    domain: format!("d{i}.example"),
                    upstreams: vec!["10.0.0.53".into()],
                })
                .collect(),
        })
        .is_ok());

        // Empty upstreams rejected.
        assert!(validate_ctrl_dns_config(&CtrlDnsConfig {
            mesh_name: None,
            split_dns: vec![CtrlSplitDnsRule {
                domain: "corp.example".into(),
                upstreams: vec![],
            }],
        })
        .is_err());

        // >4 upstreams rejected.
        assert!(validate_ctrl_dns_config(&CtrlDnsConfig {
            mesh_name: None,
            split_dns: vec![CtrlSplitDnsRule {
                domain: "corp.example".into(),
                upstreams: (1..=5).map(|i| format!("10.0.0.{i}")).collect(),
            }],
        })
        .is_err());

        // >64 rules rejected.
        assert!(validate_ctrl_dns_config(&CtrlDnsConfig {
            mesh_name: None,
            split_dns: (0..=MAX_SPLIT_DNS_RULES)
                .map(|i| CtrlSplitDnsRule {
                    domain: format!("d{i}.example"),
                    upstreams: vec!["10.0.0.53".into()],
                })
                .collect(),
        })
        .is_err());
    }

    fn restricted_mesh() -> Connection {
        let c = mem();
        c.execute_batch(
            "UPDATE meshes SET allow_all = 0, revision = 2 WHERE id = 'm';
             INSERT INTO meshes (id, name, created_at) VALUES ('other', 'other', 0);
             INSERT INTO nodes (mesh_id, node_id, pubkey_hex, sign_pubkey_hex, ipv6, created_at)
             VALUES ('m', 'viewer', '11', '21', 'fd00::1/128', 0),
                    ('m', 'a', '12', '22', 'fd00::2/128', 2),
                    ('m', 'b', '13', '23', 'fd00::3/128', 1),
                    ('m', 'c', '14', '24', 'fd00::4/128', 1),
                    ('m', 'hidden', '15', '25', 'fd00::5/128', 3),
                    ('other', 'a', '16', '26', 'fd01::1/128', 0);
             INSERT INTO peer_visibility (mesh_id, viewer_node_id, target_node_id)
             VALUES ('m', 'viewer', 'viewer'), ('m', 'viewer', 'gone'),
                    ('m', 'viewer', 'c'), ('m', 'viewer', 'a'), ('m', 'viewer', 'b'),
                    ('m', 'a', 'hidden'), ('other', 'viewer', 'hidden');
             INSERT INTO revision_log (mesh_id, rev, kind, node_id)
             VALUES ('m', 2, 'visibility', '');",
        )
        .expect("seed restricted meshes");
        c
    }

    #[test]
    fn incremental_sync_filters_changed_peers_and_recovers_from_a_log_gap() {
        let c = restricted_mesh();
        c.execute_batch(
            "UPDATE meshes SET revision = 5 WHERE id = 'm';
             INSERT INTO revision_log (mesh_id, rev, kind, node_id)
             VALUES ('m', 3, 'upsert', 'viewer'), ('m', 4, 'upsert', 'a'),
                    ('m', 5, 'upsert', 'hidden');",
        )
        .expect("record changes since the visibility update");
        let presence = PresenceHub::new();
        let sync = |since| {
            op_compute_sync_deltas(
                &c,
                &presence,
                &mut PolicyCache::default(),
                "m",
                "viewer",
                since,
            )
            .unwrap()
        };
        assert!(sync(5).is_empty(), "already at the current revision");

        let check = |since, full, expected: &[&str]| {
            let deltas = sync(since);
            assert_eq!(deltas.len(), 1);
            let delta = &deltas[0];
            assert_eq!(delta.rev, 5);
            assert_eq!(delta.full_snapshot, full);
            let mut ids: Vec<_> = delta
                .upsert_peers
                .iter()
                .map(|p| p.node_id.as_str())
                .collect();
            ids.sort_unstable();
            assert_eq!(ids, expected);
        };
        check(2, false, &["a"]);
        c.execute("UPDATE meshes SET allow_all = 1 WHERE id = 'm'", [])
            .unwrap();
        check(2, false, &["a", "hidden"]);

        c.execute(
            "DELETE FROM revision_log WHERE mesh_id = 'm' AND rev <= 3",
            [],
        )
        .unwrap();
        check(3, false, &["a", "hidden"]);
        check(2, true, &["a", "b", "c", "hidden"]);
    }

    #[test]
    fn restricted_snapshots_keep_mesh_order_and_live_presence() {
        let c = restricted_mesh();
        let presence = PresenceHub::new();
        let endpoint = "192.0.2.1:1234";
        presence.record_heartbeat("m", "b", Some(endpoint.into()), now_unix());
        for since in [0, 1, 3] {
            let deltas = op_compute_sync_deltas(
                &c,
                &presence,
                &mut PolicyCache::default(),
                "m",
                "viewer",
                since,
            )
            .expect("load full snapshot");
            assert!(deltas[0].full_snapshot, "expected a snapshot since {since}");
            let peers = &deltas[0].upsert_peers;
            let ids: Vec<_> = peers.iter().map(|p| p.node_id.as_str()).collect();
            assert_eq!(ids, ["b", "c", "a"]);
            assert!(peers[0].online, "heartbeat should mark b online");
            assert_eq!(peers[0].endpoint.as_deref(), Some(endpoint));
        }
        let empty = op_compute_sync_deltas(&c, &presence, &mut PolicyCache::default(), "m", "b", 0)
            .expect("viewer with no outgoing edges");
        assert!(empty[0].upsert_peers.is_empty(), "no peers are visible");
        let (reply, mut rx) = oneshot::channel();
        dispatch_cmd(
            &c,
            &presence,
            &RelayHub::new(),
            &mut PolicyCache::default(),
            StoreCmd::ListNodes {
                mesh_id: "m".into(),
                reply,
            },
        );
        let admin = rx.try_recv().expect("admin reply").expect("admin list");
        assert_eq!(admin.len(), 5);
    }

    #[test]
    fn policy_snapshot_budget_includes_signed_frame_and_rewritten_routes() {
        let c = mem();
        for (n, id) in [(1_u8, "a"), (2, "b")] {
            c.execute(
                "INSERT INTO nodes (mesh_id,node_id,pubkey_hex,sign_pubkey_hex,ipv6,created_at)
                 VALUES ('m',?1,?2,?2,?3,0)",
                params![id, hex_encode(&[n; 32]), format!("fd00::{n}/128")],
            )
            .unwrap();
        }
        c.execute(
            "UPDATE nodes SET routes_v4_json = ?1 WHERE node_id='b'",
            [r#"["10.0.0.0/8"]"#],
        )
        .unwrap();
        // Bidirectional host access and one split route. Receiver a has
        // two inbound host rules, b has two hosts and two routed rules.
        let policy = Policy::parse(
            br#"{"grants":[
            {"src":["*"],"dst":["*"],"ip":["tcp:443"]},
            {"src":["node:a"],"dst":["10.1.0.0/16","10.2.0.0/16"],"ip":["tcp:80"],"route_via":true}
        ]}"#,
        )
        .unwrap();
        // Make peer b larger so the route bytes determine the limit.
        c.execute(
            "UPDATE nodes SET name = ?1 WHERE node_id='b'",
            ["x".repeat(1024)],
        )
        .unwrap();
        // Wire sizes with maximal addresses and rotation, including
        // the final newline and a separator for every list entry.
        // A full set of 4096 hex notices may be added by the signer.
        let notices = serde_json::to_vec(&vec!["0".repeat(528); 4096]).unwrap();
        let frame = 1877 + r#","revocations":"#.len() + notices.len();
        let peer = 285 + r#","name":"""#.len() + 1024;
        let routes = 30 + 2 * 46;
        let rules = 2 * 278;
        let limit = frame + peer + routes + rules;
        grants::check_snapshot_limit(&c, "m", &policy, limit).unwrap();
        assert!(
            matches!(grants::check_snapshot_limit(&c, "m", &policy, limit - 1),
             Err(StoreError::BadRequest(reason)) if reason.contains("signed snapshot for a"))
        );
    }

    #[test]
    fn policy_cache_keeps_other_meshes_on_replacement_and_bounds_growth() {
        let c = mem();
        let mut cache = PolicyCache::default();
        for n in 1..=9 {
            let mesh = n.to_string();
            c.execute(
                "INSERT INTO meshes (id, name, created_at) VALUES (?1, ?1, 0)",
                [&mesh],
            )
            .unwrap();
            cache.get(&c, &mesh, 0).unwrap();
            if n == 8 {
                assert_eq!(cache.entries.len(), 8);
                let revision = grants::update(&c, &mesh, Policy::default()).unwrap();
                assert!(cache.get(&c, &mesh, revision).unwrap().is_some());
                assert_eq!(cache.entries.len(), 8);
            }
        }
        assert!(cache.entries.len() <= 8);
        assert!(cache.entries.contains_key("9"));
    }

    #[test]
    fn policy_snapshot_budget_rolls_back_policy_and_enrollment() {
        let c = mem();
        // Long records stay under the one MiB request limit individually.
        // With a full journal, sixteen visible records fit in 16 MiB.
        // A seventeenth would exceed the budget only after signing.
        let large = "a".repeat(890_000);
        for n in 1_u8..=17 {
            c.execute(
                "INSERT INTO nodes (mesh_id,node_id,pubkey_hex,sign_pubkey_hex,ipv6,pq_pubkey_hex,created_at)
                 VALUES ('m',?1,?2,?2,?3,?4,0)",
                params![n.to_string(), hex_encode(&[n;32]), format!("fd00::{n}/128"), &large],
            ).unwrap();
        }
        let grant = |ip: Vec<&str>| {
            let spec = serde_json::json!({"grants":[{"src":["*"],"dst":["*"],"ip":ip}]});
            Policy::parse(spec.to_string().as_bytes()).unwrap()
        };
        let revision = grants::update(&c, "m", grant(vec!["tcp:443"])).unwrap();
        // Still well below 16,384 rules. Peer bytes and the new rules
        // together exceed the sync limit.
        let too_many_bytes = grant(vec!["tcp:443"; 250]);
        let too_large =
            |e| matches!(e, StoreError::BadRequest(reason) if reason.contains("byte sync limit"));
        assert!(too_large(
            grants::update(&c, "m", too_many_bytes).unwrap_err()
        ));
        let ticket = op_create_ticket(
            &c,
            "m",
            CreateTicketRequest {
                max_uses: 1,
                ttl_secs: 600,
                bootstrap_token_hex: None,
            },
        )
        .unwrap()
        .ticket;
        let req = CtrlEnrollRequest {
            ticket,
            public_key: hex_encode(&[99; 32]),
            sign_pubkey: hex_encode(&[99; 32]),
            pq_public_key: Some(large),
            endpoint: None,
            listen_port: None,
            name: None,
        };
        assert!(too_large(op_enroll_node(&c, req.clone()).unwrap_err()));
        let presence = PresenceHub::new();
        let mut cache = PolicyCache::default();
        assert!(
            op_compute_sync_deltas(&c, &presence, &mut cache, "m", "1", revision)
                .unwrap()
                .is_empty()
        );
        let view = op_compute_sync_deltas(&c, &presence, &mut cache, "m", "1", 0).unwrap();
        assert_eq!(view[0].upsert_peers.len(), 16);
        assert_eq!(view[0].ingress.as_ref().unwrap().len(), 32);
        // Deny-all needs no peer bytes, even in a large mesh. Failed
        // enrollment must not consume a ticket or leave behind a lease.
        grants::update(&c, "m", Policy::default()).unwrap();
        assert!(op_enroll_node(&c, req).is_ok());
    }

    #[test]
    fn presence_and_sync_reuse_grants_until_the_mesh_revision_changes() {
        let c = mem();
        let presence = PresenceHub::new();
        let mut policies = PolicyCache::default();
        let reads = || {
            c.prepare_cached(LOAD_MESH_POLICY)
                .unwrap()
                .reset_status(rusqlite::StatementStatus::Run)
        };
        for n in 1_u8..=33 {
            c.execute(
                "INSERT INTO nodes (mesh_id,node_id,pubkey_hex,sign_pubkey_hex,ipv6,created_at)
                 VALUES ('m',?1,?2,?2,?3,0)",
                params![
                    n.to_string(),
                    hex_encode(&[n; 32]),
                    format!("fd00::{n}/128")
                ],
            )
            .unwrap();
        }
        // A client may still report its old revision during a replacement.
        let fanout = |policies: &mut PolicyCache, expected| {
            for n in 2..=33 {
                let id = n.to_string();
                let delta =
                    op_build_presence_delta(&c, &presence, policies, "m", &id, "1", 0).unwrap();
                assert_eq!(delta.is_some(), expected);
            }
            let view = op_compute_sync_deltas(&c, &presence, policies, "m", "2", 0).unwrap();
            assert_eq!(!view[0].upsert_peers.is_empty(), expected);
        };
        fanout(&mut policies, true);
        assert_eq!(reads(), 1, "also cache the absence of policy");
        grants::update(&c, "m", Policy::default()).unwrap();
        fanout(&mut policies, false);
        assert_eq!(reads(), 1);
        let allow =
            Policy::parse(br#"{"grants":[{"src":["*"],"dst":["*"],"ip":["tcp:80"]}]}"#).unwrap();
        grants::update(&c, "m", allow).unwrap();
        fanout(&mut policies, true);
        fanout(&mut policies, true);
        assert_eq!(reads(), 1);
    }

    #[test]
    fn policy_updates_filter_snapshots_and_presence_and_bind_immutable_ids() {
        let c = mem();
        let presence = PresenceHub::new();
        for (n, id) in [(1_u8, "a"), (2, "b"), (3, "c")] {
            c.execute(
                "INSERT INTO nodes (mesh_id,node_id,pubkey_hex,sign_pubkey_hex,ipv4,ipv6,created_at)
                 VALUES ('m',?1,?2,?2,?3,?4,0)",
                params![id, hex_encode(&[n;32]), format!("10.20.0.{n}/24"), format!("fd00::{n}/128")],
            ).unwrap();
        }
        c.execute(
            "UPDATE nodes SET routes_v4_json = ?1 WHERE node_id='b'",
            [r#"["172.16.0.0/16","10.99.0.0/16"]"#],
        )
        .unwrap();
        let view = |id, since| {
            op_compute_sync_deltas(&c, &presence, &mut PolicyCache::default(), "m", id, since)
                .unwrap()
        };
        let event = |id, other| {
            op_build_presence_delta(
                &c,
                &presence,
                &mut PolicyCache::default(),
                "m",
                id,
                other,
                10,
            )
            .unwrap()
        };
        assert_eq!(view("a", 0)[0].upsert_peers.len(), 2);
        assert!(view("a", 0)[0].ingress.is_none());
        assert_eq!(
            policy_edge_access(&c, "m", "a", "b", 443).unwrap(),
            Some(false)
        );
        assert!(policy_edge_access(&c, "unknown", "a", "b", 443).is_err());
        let policy = Policy::parse(
            br#"{
            "identities":{"a":{"user":"alice"},"b":{"tags":["web"]}},
            "grants":[{"src":["user:alice"],"dst":["tag:web"],"ip":["tcp:443"],"oidc":true},
                      {"src":["node:a"],"dst":["172.16.1.5/24","172.16.1.0/24"],"ip":["udp:53"],"route_via":true}]
        }"#,
        )
        .unwrap();
        assert!(matches!(
            grants::update(&c, "other", policy.clone()),
            Err(StoreError::NotFound(_))
        ));
        let rev = grants::update(&c, "m", policy).unwrap();
        assert_eq!(
            policy_edge_access(&c, "m", "a", "b", 443).unwrap(),
            Some(true)
        );
        assert_eq!(policy_edge_access(&c, "m", "a", "b", 80).unwrap(), None);
        assert_eq!(policy_edge_access(&c, "m", "b", "a", 443).unwrap(), None);
        let a = view("a", 0).remove(0);
        assert_eq!(a.rev, rev);
        assert!(a.full_snapshot);
        assert_eq!(a.upsert_peers.len(), 1);
        assert_eq!(a.upsert_peers[0].node_id, "b");
        assert_eq!(a.upsert_peers[0].routes_v4, ["172.16.1.0/24"]);
        assert_eq!(a.ingress, Some(vec![]));
        assert_eq!(
            event("a", "b").unwrap().upsert_peers[0].routes_v4,
            ["172.16.1.0/24"]
        );
        assert!(event("a", "c").is_none());
        assert!(event("c", "a").is_none());
        assert!(view("c", 0)[0].upsert_peers.is_empty());
        let b = view("b", 0).remove(0);
        assert_eq!(b.upsert_peers.len(), 1);
        assert_eq!(b.upsert_peers[0].node_id, "a");
        let rules = b.ingress.unwrap();
        assert!(rules.iter().all(|r| r.source == [1; 32]));
        assert!(rules
            .iter()
            .any(|r| r.destination == "10.20.0.2/32".parse().unwrap()
                && r.service == "tcp:443".parse().unwrap()));
        assert!(rules
            .iter()
            .any(|r| r.destination == "172.16.1.0/24".parse().unwrap()
                && r.service == "udp:53".parse().unwrap()));
        // The receiver limit is inclusive. An extra rule must fail closed.
        let mut at_limit = vec![rules[0]; yip_proto::policy::MAX_INGRESS_RULES - rules.len()];
        let policy = load_mesh_policy(&c, "m").unwrap().unwrap();
        let viewer = grants::viewer(&c, &presence, "m", "b").unwrap();
        let mut sender = grants::viewer(&c, &presence, "m", "a").unwrap();
        assert!(grants::project(&policy, &viewer, &mut sender, &mut at_limit).unwrap());
        assert_eq!(at_limit.len(), yip_proto::policy::MAX_INGRESS_RULES);
        assert!(grants::project(&policy, &viewer, &mut sender, &mut at_limit).is_err());
        assert!(view("b", rev).is_empty());
        // A grant set that would overflow the receiving snapshot rolls
        // back, leaving the previous revision and edge decision intact.
        let too_many = serde_json::json!({"grants":[{"src":["*"],"dst":["*"],
            "ip":vec!["tcp:443";3000]}]});
        let oversized = Policy::parse(too_many.to_string().as_bytes()).unwrap();
        assert!(matches!(
            grants::update(&c, "m", oversized),
            Err(StoreError::BadRequest(_))
        ));
        assert!(view("b", rev).is_empty());
        assert_eq!(
            policy_edge_access(&c, "m", "a", "b", 443).unwrap(),
            Some(true)
        );
        // Changes to the routes or identities refresh both halves atomically.
        let tx = c.unchecked_transaction().unwrap();
        let next = bump_revision(&tx, "m", "upsert", "b", "").unwrap();
        tx.commit().unwrap();
        assert!(view("b", rev)[0].full_snapshot);
        let deny = grants::update(&c, "m", Policy::default()).unwrap();
        assert!(deny > next);
        let changed = view("b", next).remove(0);
        assert!(changed.full_snapshot);
        assert_eq!(changed.ingress, Some(vec![]));
        assert!(changed.upsert_peers.is_empty());
        assert!(event("a", "b").is_none());
        assert_eq!(op_list_nodes(&c, &presence, "m", None).unwrap().len(), 3);
    }

    #[test]
    fn update_mesh_dns_persists_and_emits_in_sync_deltas() {
        let c = mem();
        c.execute(
            "INSERT INTO meshes (id, name, revision, created_at) VALUES ('m1', 'm1', 1, 0)",
            [],
        )
        .unwrap();
        c.execute(
            "INSERT INTO nodes (mesh_id, node_id, pubkey_hex, sign_pubkey_hex, ipv6, created_at)
             VALUES ('m1', 'n1', '11', '22', 'fd00::1/128', 0)",
            [],
        )
        .unwrap();
        let presence = PresenceHub::new();

        // Initially no DNS config -> full snapshot has `dns: None`.
        let snap0 =
            op_compute_sync_deltas(&c, &presence, &mut PolicyCache::default(), "m1", "n1", 0)
                .unwrap();
        assert_eq!(snap0.len(), 1);
        assert_eq!(snap0[0].dns, None);

        // Update mesh DNS config -> rev bumps and incremental + full snapshots carry it.
        let cfg = CtrlDnsConfig {
            mesh_name: Some("acme".into()),
            split_dns: vec![CtrlSplitDnsRule {
                domain: "corp.example".into(),
                upstreams: vec!["10.0.0.53".into()],
            }],
        };
        let rev = op_update_mesh_dns(&c, "m1", cfg).unwrap();
        assert_eq!(rev, 2);

        let incr =
            op_compute_sync_deltas(&c, &presence, &mut PolicyCache::default(), "m1", "n1", 1)
                .unwrap();
        assert_eq!(incr.len(), 1);
        assert!(!incr[0].full_snapshot);
        let dns = incr[0].dns.as_ref().expect("incremental delta carries dns");
        assert_eq!(dns.mesh_name.as_deref(), Some("acme"));
        assert_eq!(dns.split_dns[0].upstreams, vec!["10.0.0.53:53"]);

        let snap1 =
            op_compute_sync_deltas(&c, &presence, &mut PolicyCache::default(), "m1", "n1", 0)
                .unwrap();
        assert_eq!(snap1[0].dns, incr[0].dns);
    }
}
