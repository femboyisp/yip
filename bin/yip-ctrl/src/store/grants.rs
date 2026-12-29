//! Per-viewer grants projection for signed snapshots and presence updates.
use super::{
    bump_revision, decode_hex_32, load_node_peer, now_unix, Connection, CtrlPeer, Policy,
    PresenceHub, StoreError,
};
use std::net::IpAddr;
use yip_proto::policy::{IngressRule, Network, MAX_INGRESS_RULES};

pub(super) fn update(conn: &Connection, mesh_id: &str, policy: Policy) -> Result<u64, StoreError> {
    policy.validate().map_err(StoreError::BadRequest)?;
    let json = serde_json::to_string(&policy).map_err(|e| StoreError::Internal(e.to_string()))?;
    let db = |e: rusqlite::Error| StoreError::Internal(e.to_string());
    let tx = conn.unchecked_transaction().map_err(db)?;
    let changed = tx
        .execute(
            "INSERT INTO mesh_policies (mesh_id, policy_json)
         SELECT id, ?2 FROM meshes WHERE id = ?1
         ON CONFLICT(mesh_id) DO UPDATE SET policy_json = excluded.policy_json",
            [mesh_id, &json],
        )
        .map_err(db)?;
    if changed == 0 {
        return Err(StoreError::NotFound("mesh not found".into()));
    }
    check_capacity(&tx, mesh_id, &policy)?;
    let rev = bump_revision(&tx, mesh_id, "visibility", "", "")?;
    tx.commit().map_err(db)?;
    Ok(rev)
}

/// A policy or topology change must not strand receivers on their
/// previous rules by creating an oversized projection.
pub(super) fn check_capacity(
    conn: &Connection,
    mesh_id: &str,
    policy: &Policy,
) -> Result<(), StoreError> {
    let peers = super::op_list_nodes(conn, &PresenceHub::new(), mesh_id, None)?;
    let mut nodes = Vec::with_capacity(peers.len());
    for peer in peers {
        let key = decode_hex_32(&peer.public_key).map_err(StoreError::Internal)?;
        nodes.push(yip_proto::policy::PolicyNode {
            hosts: hosts(&peer, &key),
            routes: routes(&peer),
            id: peer.node_id,
        });
    }
    policy
        .check_capacity(&nodes)
        .map_err(StoreError::BadRequest)
}

pub(super) fn viewer(
    conn: &Connection,
    presence: &PresenceHub,
    mesh: &str,
    id: &str,
) -> Result<CtrlPeer, StoreError> {
    load_node_peer(conn, presence, mesh, id, now_unix())?
        .ok_or_else(|| StoreError::Unauthorized("node removed from mesh".into()))
}

fn hosts(node: &CtrlPeer, key: &[u8; 32]) -> Vec<IpAddr> {
    let mut out = vec![IpAddr::V6(yip_proto::node_addr(key))];
    for value in node.ipv4.iter().chain([&node.ipv6]) {
        let ip = value.split_once('/').map_or(value.as_str(), |(ip, _)| ip);
        if let Ok(ip) = ip.parse() {
            if !out.contains(&ip) {
                out.push(ip);
            }
        }
    }
    out
}

fn routes(node: &CtrlPeer) -> Vec<Network> {
    node.routes_v4
        .iter()
        .chain(&node.routes_v6)
        .filter_map(|s| s.parse().ok())
        .collect()
}

/// Keep a peer if traffic is authorized in either direction. Only the
/// receiving peer gets the corresponding source-bound ingress rules.
/// Existing visibility ACLs run first and can still hide the pair.
pub(super) fn project(
    policy: &Policy,
    viewer: &CtrlPeer,
    peer: &mut CtrlPeer,
    ingress: &mut Vec<IngressRule>,
) -> Result<bool, StoreError> {
    let viewer_key = decode_hex_32(&viewer.public_key).map_err(StoreError::Internal)?;
    let peer_key = decode_hex_32(&peer.public_key).map_err(StoreError::Internal)?;
    let (src, dst) = (&viewer.node_id, &peer.node_id);
    let inbound = policy
        .rules(
            peer_key,
            dst,
            src,
            &hosts(viewer, &viewer_key),
            &routes(viewer),
        )
        .map_err(StoreError::BadRequest)?;
    let outbound = policy
        .rules(viewer_key, src, dst, &hosts(peer, &peer_key), &[])
        .map_err(StoreError::BadRequest)?;
    let via = policy
        .rules(viewer_key, src, dst, &[], &routes(peer))
        .map_err(StoreError::BadRequest)?;
    if inbound.is_empty() && outbound.is_empty() && via.is_empty() {
        return Ok(false);
    }
    if ingress.len().saturating_add(inbound.len()) > MAX_INGRESS_RULES {
        return Err(StoreError::BadRequest("too many ingress rules".into()));
    }
    ingress.extend(inbound);
    // Never advertise a route broader than the grant, even when the
    // authorized subnet is nested inside a larger administrative route.
    peer.routes_v4.clear();
    peer.routes_v6.clear();
    for rule in via {
        let Network { address, bits } = rule.destination;
        let list = if address.is_ipv4() {
            &mut peer.routes_v4
        } else {
            &mut peer.routes_v6
        };
        let route = format!("{address}/{bits}");
        if !list.contains(&route) {
            list.push(route);
        }
    }
    Ok(true)
}

pub(super) fn snapshot(
    policy: &Policy,
    viewer: &CtrlPeer,
    candidates: &mut Vec<CtrlPeer>,
) -> Result<Vec<IngressRule>, StoreError> {
    let mut ingress = Vec::new();
    for mut peer in std::mem::take(candidates) {
        if project(policy, viewer, &mut peer, &mut ingress)? {
            candidates.push(peer);
        }
    }
    Ok(ingress)
}
