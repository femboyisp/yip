//! An administrator reserves an exact domain. Only its enrolled owner can
//! activate it. The assigned edge polls for its own active routes.
use std::net::{IpAddr, SocketAddr};

use rusqlite::{params, Connection};
use yip_proto::edge::{domain, Expose, Grant, Mode, Route};

use crate::http::{
    check_admin_auth, map_store_error, verify_node_auth, CtrlServerState, HttpRequest,
};
use crate::store::{EdgePolicy, StoreError};

pub(crate) enum Action {
    Reserve(String, Grant),
    Remove(String),
    Expose(String, Expose),
    List(String),
}

pub(crate) async fn request(
    state: &CtrlServerState,
    req: &HttpRequest,
    mesh: &str,
    segments: &[&str],
) -> Result<String, (u16, String)> {
    let invalid = |e: serde_json::Error| (400, e.to_string());
    let action = match (req.method.as_str(), segments) {
        ("PUT" | "DELETE", [_, "admin", _, _, _, name]) => {
            check_admin_auth(&req.headers, &state.admin_token)?;
            if req.method == "PUT" {
                Action::Reserve(
                    (*name).into(),
                    serde_json::from_slice(&req.body).map_err(invalid)?,
                )
            } else {
                Action::Remove((*name).into())
            }
        }
        ("POST", [_, _, _, "expose"]) => {
            let (origin, _) = verify_node_auth(state, mesh, req).await?;
            Action::Expose(origin, serde_json::from_slice(&req.body).map_err(invalid)?)
        }
        ("GET", [_, _, _, "edge-routes"]) => {
            let (edge, _) = verify_node_auth(state, mesh, req).await?;
            Action::List(edge)
        }
        _ => return Err((404, "unknown edge operation".into())),
    };
    let routes = state
        .store
        .edge(mesh.into(), action)
        .await
        .map_err(map_store_error)?;
    serde_json::to_string(&routes).map_err(|e| (500, e.to_string()))
}

fn db(e: rusqlite::Error) -> StoreError {
    StoreError::Internal(e.to_string())
}

pub(crate) fn create_table(conn: &Connection) -> Result<(), StoreError> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS edge_grants (
            domain TEXT PRIMARY KEY,
            mesh TEXT NOT NULL,
            edge TEXT NOT NULL,
            origin TEXT NOT NULL,
            port INTEGER NOT NULL,
            passthrough INTEGER NOT NULL,
            oidc INTEGER NOT NULL,
            active INTEGER NOT NULL DEFAULT 0,
            FOREIGN KEY (mesh, edge) REFERENCES nodes(mesh_id, node_id) ON DELETE CASCADE,
            FOREIGN KEY (mesh, origin) REFERENCES nodes(mesh_id, node_id) ON DELETE CASCADE
        );
        CREATE INDEX IF NOT EXISTS edge_lookup ON edge_grants(mesh, edge);
        CREATE INDEX IF NOT EXISTS origin_lookup ON edge_grants(mesh, origin);",
    )
    .map_err(db)
}

fn name(s: &str) -> Result<String, StoreError> {
    domain(s).map_err(|e| StoreError::BadRequest(e.into()))
}

/// Runs on the single SQLite writer, including both authorization and activation.
pub(crate) fn execute(
    conn: &Connection,
    mesh: &str,
    action: Action,
) -> Result<Vec<Route>, StoreError> {
    match action {
        Action::Reserve(host, grant) => {
            if grant.port == 0
                || grant.edge == grant.origin
                || (grant.mode == Mode::Tls && grant.oidc)
            {
                return Err(StoreError::BadRequest(
                    "expected distinct nodes, a nonzero port and HTTP for OIDC".into(),
                ));
            }
            let host = name(&host)?;
            let inserted = conn
                .execute(
                    "INSERT INTO edge_grants (domain,mesh,edge,origin,port,passthrough,oidc)
                 SELECT ?1,?2,?3,?4,?5,?6,?7
                 WHERE EXISTS (SELECT 1 FROM nodes WHERE mesh_id=?2 AND node_id=?3)
                   AND EXISTS (SELECT 1 FROM nodes WHERE mesh_id=?2 AND node_id=?4)
                 ON CONFLICT(domain) DO NOTHING",
                    params![
                        host,
                        mesh,
                        grant.edge,
                        grant.origin,
                        grant.port,
                        grant.mode == Mode::Tls,
                        grant.oidc
                    ],
                )
                .map_err(db)?;
            if inserted == 0 {
                let reserved = conn
                    .query_row(
                        "SELECT EXISTS(SELECT 1 FROM edge_grants WHERE domain=?1)",
                        [&host],
                        |row| row.get::<_, bool>(0),
                    )
                    .map_err(db)?;
                return Err(if reserved {
                    StoreError::Conflict("domain already reserved".into())
                } else {
                    StoreError::NotFound("unknown edge or origin node".into())
                });
            }
            Ok(vec![])
        }
        Action::Remove(host) => {
            if conn
                .execute(
                    "DELETE FROM edge_grants WHERE mesh=?1 AND domain=?2",
                    params![mesh, name(&host)?],
                )
                .map_err(db)?
                == 0
            {
                return Err(StoreError::NotFound("unknown grant".into()));
            }
            Ok(vec![])
        }
        Action::List(edge) => routes(conn, mesh, &edge, None),
        Action::Expose(origin, mut req) => {
            req.domain = req.domain.as_deref().map(name).transpose()?;
            let allowed = routes(conn, mesh, &origin, Some(&req))?;
            let [route] = allowed.as_slice() else {
                return Err(if allowed.is_empty() {
                    StoreError::Unauthorized("no matching edge grant".into())
                } else {
                    StoreError::Conflict("multiple grants, specify --domain".into())
                });
            };
            conn.execute(
                "UPDATE edge_grants SET active=1 WHERE domain=?1",
                [&route.domain],
            )
            .map_err(db)?;
            Ok(allowed)
        }
    }
}

fn address(addr: String) -> Result<IpAddr, StoreError> {
    addr.split_once('/')
        .map_or(addr.as_str(), |(host, _)| host)
        .parse()
        .map_err(|_| StoreError::Internal("invalid node address".into()))
}

fn routes(
    conn: &Connection,
    mesh: &str,
    actor: &str,
    expose: Option<&Expose>,
) -> Result<Vec<Route>, StoreError> {
    // Every poll rechecks current policy, including newly mandatory OIDC.
    // No address or authentication mode comes from the origin's request.
    let mut query = conn
        .prepare_cached(
            "SELECT g.domain,g.edge,g.origin,g.port,g.passthrough,g.oidc,COALESCE(n.ipv4,n.ipv6),COALESCE(e.ipv4,e.ipv6)
         FROM edge_grants g JOIN nodes n ON g.mesh=n.mesh_id AND g.origin=n.node_id
         JOIN nodes e ON g.mesh=e.mesh_id AND g.edge=e.node_id
         WHERE g.mesh=?1 AND ((?2 AND g.origin=?3) OR (NOT ?2 AND g.edge=?3 AND g.active))
         ORDER BY g.domain",
        )
        .map_err(db)?;
    let mut rows = query
        .query(params![mesh, expose.is_some(), actor])
        .map_err(db)?;
    // An idle edge with no grants should pay only for the route query.
    let mut policy = None;
    let mut result = Vec::new();
    while let Some(row) = rows.next().map_err(db)? {
        let host: String = row.get(0).map_err(db)?;
        let edge: String = row.get(1).map_err(db)?;
        let origin: String = row.get(2).map_err(db)?;
        let port = row.get(3).map_err(db)?;
        let mode = if row.get(4).map_err(db)? {
            Mode::Tls
        } else {
            Mode::Http
        };
        if expose.is_some_and(|r| {
            r.port != port || r.mode != mode || r.domain.as_ref().is_some_and(|d| d != &host)
        }) {
            continue;
        }
        let snapshot = match &policy {
            Some(snapshot) => snapshot,
            None => policy.insert(EdgePolicy::load(conn, mesh)?),
        };
        let Some(required) = snapshot.access(&edge, &origin, port) else {
            continue;
        };
        let oidc = required || row.get::<_, bool>(5).map_err(db)?;
        if oidc && mode == Mode::Tls {
            continue;
        }
        result.push(Route {
            domain: host,
            edge_ip: address(row.get(7).map_err(db)?)?,
            origin,
            upstream: SocketAddr::new(address(row.get(6).map_err(db)?)?, port),
            mode,
            oidc,
        });
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup() -> Connection {
        let c = Connection::open_in_memory().unwrap();
        crate::store::init_schema(&c).unwrap();
        c.execute_batch("INSERT INTO meshes(id,name,created_at) VALUES ('m','m',0),('other','other',0);
            INSERT INTO nodes(mesh_id,node_id,pubkey_hex,sign_pubkey_hex,ipv4,ipv6,created_at) VALUES
              ('m','edge','a','a',NULL,'fd00::a/128',0),
              ('m','web','b','b','10.0.0.2/24','fd00::b/128',0),
              ('m','other','c','c',NULL,'fd00::c/128',0),
              ('other','web','d','d',NULL,'fd00::d/128',0);").unwrap();
        c
    }

    fn grant() -> Grant {
        Grant {
            edge: "edge".into(),
            origin: "web".into(),
            port: 8080,
            mode: Mode::Http,
            oidc: false,
        }
    }

    fn expose() -> Expose {
        Expose {
            domain: None,
            port: 8080,
            mode: Mode::Http,
        }
    }

    #[test]
    fn only_owner_can_activate_and_only_designated_edge_can_read() {
        let conn = setup();
        let exec = |a| execute(&conn, "m", a);
        let list = || exec(Action::List("edge".into())).unwrap();
        let owner = |r| exec(Action::Expose("web".into(), r));
        assert!(owner(expose()).is_err());
        exec(Action::Reserve("Web.Test".into(), grant())).unwrap();
        assert!(list().is_empty());
        let duplicate = exec(Action::Reserve("web.test".into(), grant())).unwrap_err();
        assert_eq!(map_store_error(duplicate).0, 409);
        assert!(exec(Action::Expose("other".into(), expose())).is_err());
        assert!(execute(&conn, "other", Action::Expose("web".into(), expose())).is_err());
        assert!(owner(Expose {
            domain: Some("other.test".into()),
            ..expose()
        })
        .is_err());
        assert!(owner(Expose {
            mode: Mode::Tls,
            ..expose()
        })
        .is_err());
        assert!(owner(Expose {
            port: 80,
            ..expose()
        })
        .is_err());
        assert!(list().is_empty());
        let route = Route {
            edge_ip: "fd00::a".parse().unwrap(),
            domain: "web.test".into(),
            origin: "web".into(),
            mode: Mode::Http,
            upstream: "10.0.0.2:8080".parse().unwrap(),
            oidc: false,
        };
        assert_eq!(owner(expose()).unwrap(), std::slice::from_ref(&route));
        assert_eq!(list(), [route]);
        assert!(exec(Action::List("other".into())).unwrap().is_empty());
        assert!(execute(&conn, "other", Action::Remove("web.test".into())).is_err());
        exec(Action::Reserve(
            "Alt.test".into(),
            Grant {
                oidc: true,
                ..grant()
            },
        ))
        .unwrap();
        assert!(matches!(owner(expose()), Err(StoreError::Conflict(_))));
        let alt = owner(Expose {
            domain: Some("ALT.TEST".into()),
            ..expose()
        })
        .unwrap();
        assert_eq!(alt[0].domain, "alt.test");
        assert!(alt[0].oidc);
        assert_eq!(list().len(), 2);
        exec(Action::Remove("web.test".into())).unwrap();
        assert_eq!(list(), alt);
        conn.execute("DELETE FROM nodes WHERE node_id='web'", [])
            .unwrap();
        assert!(list().is_empty());
        assert!(exec(Action::Remove("alt.test".into())).is_err());
    }

    #[test]
    fn policy_changes_apply_at_poll_and_cannot_be_bypassed_by_passthrough() {
        let conn = setup();
        let exec = |a| execute(&conn, "m", a);
        let list = || exec(Action::List("edge".into())).unwrap();
        for bad in [
            Grant {
                edge: "unknown".into(),
                ..grant()
            },
            Grant {
                origin: "unknown".into(),
                ..grant()
            },
        ] {
            let unknown = exec(Action::Reserve("bad.test".into(), bad)).unwrap_err();
            assert_eq!(map_store_error(unknown).0, 404);
        }
        for bad in [
            Grant {
                origin: "edge".into(),
                ..grant()
            },
            Grant { port: 0, ..grant() },
            Grant {
                mode: Mode::Tls,
                oidc: true,
                ..grant()
            },
        ] {
            let invalid = exec(Action::Reserve("bad.test".into(), bad)).unwrap_err();
            assert_eq!(map_store_error(invalid).0, 400);
        }
        for (host, mode) in [("a.test", Mode::Http), ("b.test", Mode::Tls)] {
            exec(Action::Reserve(host.into(), Grant { mode, ..grant() })).unwrap();
            exec(Action::Expose("web".into(), Expose { mode, ..expose() })).unwrap();
        }
        assert_eq!(list().len(), 2);
        conn.execute(
            "INSERT INTO mesh_policies VALUES('m',?1)",
            [r#"{"grants":[]}"#],
        )
        .unwrap();
        assert!(list().is_empty());
        assert!(exec(Action::Expose("web".into(), expose())).is_err());
        conn.execute("UPDATE mesh_policies SET policy_json=?1",[r#"{"grants":[{"src":["node:edge"],"dst":["node:web"],"ip":["tcp:8080"],"oidc":true}]}"#]).unwrap();
        let active = list();
        assert_eq!(active.len(), 1);
        assert!(active[0].oidc);
        assert_eq!(active[0].domain, "a.test");
        assert!(exec(Action::Expose(
            "web".into(),
            Expose {
                mode: Mode::Tls,
                ..expose()
            }
        ))
        .is_err());
        conn.execute("DELETE FROM mesh_policies", []).unwrap();
        conn.execute("UPDATE nodes SET ipv4=NULL WHERE node_id='web'", [])
            .unwrap();
        assert_eq!(list()[0].upstream, "[fd00::b]:8080".parse().unwrap());
    }
}
