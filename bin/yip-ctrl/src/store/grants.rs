//! Per-viewer grants projection for signed snapshots and presence updates.
use super::{
    bump_revision, decode_hex_32, load_node_peer, now_unix, Connection, CtrlPeer, Policy,
    PresenceHub, StoreError,
};
use std::net::IpAddr;
use yip_proto::ctrl::{
    CtrlKeyRotation, NetmapDelta, NetmapFrame, RelayEndpoint, MAX_CTRL_BODY_BYTES,
};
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
    check_snapshot_limit(conn, mesh_id, policy, MAX_CTRL_BODY_BYTES)
}

pub(super) fn check_snapshot_limit(
    conn: &Connection,
    mesh_id: &str,
    policy: &Policy,
    limit: usize,
) -> Result<(), StoreError> {
    let mut peers = super::op_list_nodes(conn, &PresenceHub::new(), mesh_id, None)?;
    let mut nodes = Vec::with_capacity(peers.len());
    for peer in &mut peers {
        let key = decode_hex_32(&peer.public_key).map_err(StoreError::Internal)?;
        nodes.push(yip_proto::policy::PolicyNode {
            hosts: hosts(peer, &key),
            routes: routes(peer),
            id: peer.node_id.clone(),
        });
        // A heartbeat can replace a stored endpoint without a revision.
        // Reserve the longest formatted IPv6 socket with a u32 scope ID.
        const ENDPOINT: &str = "[ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff%4294967295]:65535";
        peer.endpoint = Some(ENDPOINT.into());
        peer.routes_v4.clear();
        peer.routes_v6.clear();
    }
    let counts = policy
        .projection_counts(&nodes)
        .map_err(StoreError::BadRequest)?;
    let overhead = frame_overhead(conn, mesh_id)?;
    let mut peer_sizes = Vec::with_capacity(peers.len());
    for (peer, count) in peers.iter().zip(&counts) {
        // project() rewrites both route lists. Count each possible prefix
        // (even duplicates) as a full IPv6 CIDR plus quotes and a comma.
        let mut size = json_len(peer)?.saturating_add(1);
        if count.advertised_routes != 0 {
            let fields = r#","routes_v4":[],"routes_v6":[]"#.len();
            let prefix = r#""ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128","#.len();
            size = size
                .saturating_add(fields)
                .saturating_add(prefix.saturating_mul(count.advertised_routes));
        }
        peer_sizes.push(size);
    }
    // Count the largest k peers for a projection of at most k peers.
    // A node is never in its own list. This lets restrictive policies
    // (in particular deny-all) fit even on very large meshes without
    // materializing every sender/receiver pair.
    let mut largest = peer_sizes.clone();
    largest.sort_unstable_by(|a, b| b.cmp(a));
    let mut cumulative = vec![0_usize];
    for size in largest {
        cumulative.push(cumulative.last().copied().unwrap_or(0).saturating_add(size));
    }
    // Include a comma and the longest encoding of each wire field.
    let rule_bytes = json_len(&IngressRule {
        source: [u8::MAX; 32],
        destination: Network::host(IpAddr::V6(u128::MAX.into())),
        service: yip_proto::policy::Service {
            protocol: yip_proto::policy::Protocol::Icmp6,
            first: u16::MAX,
            last: u16::MAX,
        },
    })? + 1;
    for (i, count) in counts.iter().enumerate() {
        let others = cumulative[peers.len()].saturating_sub(peer_sizes[i]);
        let records = cumulative[count.peers.min(peers.len())].min(others);
        let upper = overhead
            .saturating_add(records)
            .saturating_add(count.ingress.saturating_mul(rule_bytes));
        if upper > limit {
            return Err(StoreError::BadRequest(format!(
                "signed snapshot for {} exceeds the {limit} byte sync limit",
                peers[i].node_id
            )));
        }
    }
    Ok(())
}

fn json_len(value: &impl serde::Serialize) -> Result<usize, StoreError> {
    serde_json::to_vec(value)
        .map(|bytes| bytes.len())
        .map_err(|e| StoreError::Internal(e.to_string()))
}

/// Reserve space for the complete NDJSON envelope, including the largest
/// rotation, sequence and address fields, and either relay assignment. DNS
/// is rechecked in its own transaction. Relay URIs may require JSON escaping.
fn frame_overhead(conn: &Connection, mesh: &str) -> Result<usize, StoreError> {
    use yip_membership::revocation::{MAX_REVOCATIONS, NOTICE_LEN};

    let frame = NetmapFrame {
        delta: NetmapDelta {
            rev: u64::MAX,
            revocations: Vec::new(),
            full_snapshot: true,
            self_ipv4: Some("255.255.255.255/32".into()),
            self_ipv6: Some("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128".into()),
            upsert_peers: vec![],
            remove_peers: vec![],
            keepalive: false,
            relays: Some(vec![
                RelayEndpoint {
                    id: "a".repeat(64),
                    uri: "a".repeat(2 * 255)
                };
                2
            ]),
            dns: super::load_mesh_dns(conn, mesh)?,
            ingress: Some(vec![]),
        },
        seq: u64::MAX,
        base_rev: u64::MAX,
        sig: Some("0".repeat(128)),
        rotate: Some(CtrlKeyRotation {
            from: "0".repeat(64),
            to: "0".repeat(64),
            sig: "0".repeat(128),
        }),
    };
    // The signer can add notices after projection, including on a
    // reconnect. Bound a full journal without allocating it here. Each
    // notice is hex inside JSON quotes, with commas between notices.
    let notices = r#","revocations":[]"#.len()
        + MAX_REVOCATIONS * (2 * NOTICE_LEN + 2)
        + MAX_REVOCATIONS.saturating_sub(1);
    // upsert_peers is skipped when empty. Include the final newline.
    Ok(json_len(&frame)? + notices + r#","upsert_peers":[]"#.len() + 1)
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
