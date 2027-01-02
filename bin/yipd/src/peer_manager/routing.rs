//! Path-SM driving for idle peers, inbound/outbound routing, and established-session dispatch.
use super::*;
use crate::sharding::{ShardMsg, SharedControlMsg};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RouteEntryV4 {
    addr: Ipv4Addr,
    net: u32,
    mask: u32,
    prefix: u8,
    pubkey: [u8; 32],
}

/// IPv4 L3 routing table combining static `[[peer]] allowed_ips` overrides and
/// cert-advertised `node_ipv4` / `advertised_routes_v4` claims.
///
/// Precedence:
/// 1. Static `allowed_ips` always beat cert-advertised routes.
/// 2. Within each tier, longest-prefix match (`prefix` descending) wins.
/// 3. Equal-prefix overlaps break deterministically by lowest `public_key`.
#[derive(Debug, Clone, Default)]
pub(super) struct RouteTableV4 {
    static_routes: HashMap<[u8; 32], Vec<(Ipv4Addr, u8)>>,
    cert_routes: HashMap<[u8; 32], Vec<(Ipv4Addr, u8)>>,
    compiled_static: Vec<RouteEntryV4>,
    compiled_cert: Vec<RouteEntryV4>,
    /// The membership's `v4_generation` these cert routes were last checked
    /// against ([`PeerManager::reconcile_v4_owners`]).
    v4_owner_gen: Option<u64>,
    /// Peers whose cert routes lost a mesh IPv4 to the directory's
    /// ownership check: IPv4 routing is in use for them, so the one-peer
    /// fallback must not hand them every address.
    withheld_cert: std::collections::HashSet<[u8; 32]>,
    /// The same for the controller's routes
    /// ([`PeerManager::refresh_allowed_ips`]).
    withheld_ctrl: std::collections::HashSet<[u8; 32]>,
    /// Bumped whenever [`Self::lookup`] or [`Self::routes_for`] may have
    /// changed.
    generation: u64,
    /// Each peer's cert routes as offered, before the ownership check:
    /// what [`PeerManager::reconcile_v4_owners`] checks again when owners
    /// change.
    offered_cert: HashMap<[u8; 32], Vec<(Ipv4Addr, u8)>>,
    /// The peers whose static routes are the controller's, not the
    /// operator's: a longer cert route (a mesh IPv4's owner) beats them.
    ctrl_static: std::collections::HashSet<[u8; 32]>,
    /// Every mesh IPv4 the directory gives a member other than this node,
    /// with that member (`None`: contested, two certificates tie). Where
    /// the longest match is a controller or a certificate route, such an address
    /// goes only to its owner's own route, or nowhere (contested, or the
    /// owner has no session yet). Kept whether or not a controller route
    /// covers it, so it changes only with the owners, not with routes.
    /// Shard 0 computes it; workers take shard 0's.
    ctrl_yield: crate::sharding::V4Owners,
    ctrl_yield_map: HashMap<Ipv4Addr, Option<[u8; 32]>>,
}

impl RouteTableV4 {
    /// Changes whenever a route does.
    pub(super) fn generation(&self) -> u64 {
        self.generation
    }

    fn mask_for(prefix: u8) -> u32 {
        if prefix == 0 {
            0
        } else if prefix >= 32 {
            u32::MAX
        } else {
            u32::MAX << (32 - prefix)
        }
    }

    fn compile_map(map: &HashMap<[u8; 32], Vec<(Ipv4Addr, u8)>>) -> Vec<RouteEntryV4> {
        let mut entries = Vec::new();
        for (&pubkey, cidrs) in map {
            for &(addr, prefix) in cidrs {
                let mask = Self::mask_for(prefix);
                let net = u32::from(addr) & mask;
                entries.push(RouteEntryV4 {
                    addr,
                    net,
                    mask,
                    prefix,
                    pubkey,
                });
            }
        }
        entries.sort_by(|a, b| {
            b.prefix
                .cmp(&a.prefix)
                .then_with(|| a.pubkey.cmp(&b.pubkey))
                .then_with(|| a.net.cmp(&b.net))
        });
        entries
    }

    pub(super) fn set_static_routes(&mut self, map: HashMap<[u8; 32], Vec<(Ipv4Addr, u8)>>) {
        if self.static_routes == map {
            return;
        }
        self.generation = self.generation.wrapping_add(1);
        self.static_routes = map;
        self.compiled_static = Self::compile_map(&self.static_routes);
    }

    /// Which peers' static routes come from the controller.
    pub(super) fn set_ctrl_static(&mut self, peers: std::collections::HashSet<[u8; 32]>) {
        // [`Self::lookup`] depends on it, and so do the names' IPv4 (#596).
        if self.ctrl_static != peers {
            self.generation = self.generation.wrapping_add(1);
            self.ctrl_static = peers;
        }
    }

    pub(super) fn set_ctrl_yield(&mut self, owners: crate::sharding::V4Owners) {
        let map: HashMap<Ipv4Addr, Option<[u8; 32]>> = owners.iter().copied().collect();
        // As for `set_ctrl_static`: a changed yield changes [`Self::lookup`].
        if map != self.ctrl_yield_map {
            self.generation = self.generation.wrapping_add(1);
        }
        self.ctrl_yield_map = map;
        self.ctrl_yield = owners;
    }

    pub(super) fn ctrl_yield(&self) -> &crate::sharding::V4Owners {
        &self.ctrl_yield
    }

    /// `pubkey`'s cert routes as offered, before the ownership check.
    pub(super) fn offered_cert_routes(&self, pubkey: &[u8; 32]) -> Vec<(Ipv4Addr, u8)> {
        self.offered_cert.get(pubkey).cloned().unwrap_or_default()
    }

    /// The peers the ownership check withheld a mesh IPv4 from.
    pub(super) fn cert_withheld_peers(&self) -> Vec<[u8; 32]> {
        self.withheld_cert.iter().copied().collect()
    }

    /// Install all of `cert`'s IPv4 claims, unfiltered: tests only. Daemon
    /// paths go through [`PeerManager::install_cert_routes`], which drops a
    /// mesh IPv4 the peer does not own.
    #[cfg(test)]
    fn set_cert_routes_from_cert(&mut self, pubkey: [u8; 32], cert: &Cert) {
        self.set_cert_routes(pubkey, Self::routes_from_cert(cert));
    }

    /// A verified cert's IPv4 claims: its `node_ipv4` as a `/32`, then its
    /// advertised subnets.
    pub(super) fn routes_from_cert(cert: &Cert) -> Vec<(Ipv4Addr, u8)> {
        let mut routes = Vec::new();
        if let Some((ip4, _prefix)) = cert.node_ipv4() {
            routes.push((ip4, 32));
        }
        for r in cert.advertised_routes_v4() {
            if !routes.contains(&r) {
                routes.push(r);
            }
        }
        routes
    }

    /// The peers holding cert routes.
    pub(super) fn cert_route_peers(&self) -> Vec<[u8; 32]> {
        self.cert_routes.keys().copied().collect()
    }

    /// Private to this module: everything else installs cert routes through
    /// [`PeerManager::install_cert_routes`] or
    /// [`PeerManager::install_owned_v4_routes`], so no path skips the mesh
    /// IPv4 ownership filter.
    fn set_cert_routes(&mut self, pubkey: [u8; 32], routes: Vec<(Ipv4Addr, u8)>) {
        if self.cert_routes.get(&pubkey).map_or(&[][..], Vec::as_slice) == routes {
            return;
        }
        self.generation = self.generation.wrapping_add(1);
        if routes.is_empty() {
            self.cert_routes.remove(&pubkey);
        } else {
            self.cert_routes.insert(pubkey, routes);
        }
        self.compiled_cert = Self::compile_map(&self.cert_routes);
    }

    /// Record whether the ownership check withheld a mesh IPv4 from
    /// `pubkey`'s cert routes.
    pub(super) fn set_cert_withheld(&mut self, pubkey: [u8; 32], withheld: bool) {
        if withheld {
            self.withheld_cert.insert(pubkey);
        } else {
            self.withheld_cert.remove(&pubkey);
        }
    }

    pub(super) fn cert_withheld(&self, pubkey: &[u8; 32]) -> bool {
        self.withheld_cert.contains(pubkey)
    }

    /// The controller peers whose listed routes lost a mesh IPv4 to the
    /// ownership check (or, on a worker, are not checked yet).
    pub(super) fn set_ctrl_withheld(&mut self, peers: std::collections::HashSet<[u8; 32]>) {
        self.withheld_ctrl = peers;
    }

    /// Whether IPv4 routing is in use: any route, or an address the
    /// ownership check withheld. Without either, a node with one peer
    /// sends it all IPv4 and takes any IPv4 source from it.
    pub(super) fn ipv4_in_use(&self) -> bool {
        self.has_any_routes() || !self.withheld_cert.is_empty() || !self.withheld_ctrl.is_empty()
    }

    pub(super) fn cert_routes_for(&self, pubkey: &[u8; 32]) -> Vec<(Ipv4Addr, u8)> {
        self.cert_routes.get(pubkey).cloned().unwrap_or_default()
    }

    pub(super) fn remove_peer(&mut self, pubkey: &[u8; 32]) {
        if self.static_routes.remove(pubkey).is_some() {
            self.generation = self.generation.wrapping_add(1);
            self.compiled_static = Self::compile_map(&self.static_routes);
        }
        if self.cert_routes.remove(pubkey).is_some() {
            self.generation = self.generation.wrapping_add(1);
            self.compiled_cert = Self::compile_map(&self.cert_routes);
        }
        self.withheld_cert.remove(pubkey);
        self.withheld_ctrl.remove(pubkey);
        self.offered_cert.remove(pubkey);
        self.ctrl_static.remove(pubkey);
    }

    pub(super) fn lookup(&self, dst: Ipv4Addr) -> Option<[u8; 32]> {
        self.decide(dst, &ScanV4(self))
    }

    /// The one routing decision, over the longest matches `m` finds: by
    /// scan ([`Self::lookup`]) or by hash ([`RouteIndexV4::lookup`]).
    fn decide(&self, dst: Ipv4Addr, m: &impl V4Matches) -> Option<[u8; 32]> {
        let dst_u32 = u32::from(dst);
        let Some((static_pk, static_prefix)) = m.longest_static(dst_u32) else {
            // A certificate's subnet does not take another member's mesh
            // IPv4 either: only its owner's own route does.
            let (pk, _) = m.longest_cert(dst_u32)?;
            return match self.ctrl_yield_map.get(&dst) {
                Some(Some(owner)) => m.cert_covers(owner, dst_u32).then_some(*owner),
                Some(None) => None,
                None => Some(pk),
            };
        };
        // The longest static match wins, unless it is the controller's:
        // then another member's mesh IPv4 goes only to that member's own
        // route, or nowhere (contested, or no session yet: the packet
        // waits for, or makes shard 0 dial, the owner), and otherwise a
        // longer cert route wins. The cert routes are looked at only then.
        if self.ctrl_static.contains(&static_pk) {
            match self.ctrl_yield_map.get(&dst) {
                // The controller route's own peer's address: no third
                // member's longer cert route takes it.
                Some(Some(owner)) if *owner == static_pk => return Some(static_pk),
                Some(Some(owner)) => return m.cert_covers(owner, dst_u32).then_some(*owner),
                Some(None) => return None,
                None => {}
            }
            if let Some((pk, _)) = m
                .longest_cert(dst_u32)
                .filter(|(_, prefix)| *prefix > static_prefix)
            {
                return Some(pk);
            }
        }
        Some(static_pk)
    }

    /// An index that answers [`Self::lookup`] without a scan, for looking
    /// up many addresses at once.
    pub(super) fn index(&self) -> RouteIndexV4<'_> {
        let routes = [&self.compiled_static, &self.compiled_cert].map(|entries| {
            // Sorted longest prefix first, so equal masks are adjacent; and
            // by key, so each net's first key is the one that wins a tie.
            let mut masks: Vec<u32> = entries.iter().map(|e| e.mask).collect();
            masks.dedup();
            let mut nets: HashMap<(u32, u32), Vec<[u8; 32]>> = HashMap::new();
            for e in entries {
                nets.entry((e.mask, e.net)).or_default().push(e.pubkey);
            }
            (masks, nets)
        });
        RouteIndexV4 {
            table: self,
            routes,
        }
    }

    pub(super) fn has_any_routes(&self) -> bool {
        !self.compiled_static.is_empty() || !self.compiled_cert.is_empty()
    }

    pub(super) fn routes_for(&self, pubkey: &[u8; 32]) -> Vec<(Ipv4Addr, u8)> {
        if let Some(r) = self.static_routes.get(pubkey) {
            if !r.is_empty() {
                return r.clone();
            }
        }
        self.cert_routes.get(pubkey).cloned().unwrap_or_default()
    }

    pub(super) fn all_routes(&self) -> Vec<(Ipv4Addr, u8, [u8; 32], bool)> {
        let mut out = Vec::with_capacity(self.compiled_static.len() + self.compiled_cert.len());
        for e in &self.compiled_static {
            out.push((e.addr, e.prefix, e.pubkey, true));
        }
        for e in &self.compiled_cert {
            if !self.static_routes.contains_key(&e.pubkey) {
                out.push((e.addr, e.prefix, e.pubkey, false));
            }
        }
        out
    }
}

/// The longest matches a [`RouteTableV4::decide`] needs.
trait V4Matches {
    /// The longest static route over `dst`: its peer (the lowest key of a
    /// tie) and prefix.
    fn longest_static(&self, dst: u32) -> Option<([u8; 32], u8)>;
    /// The same for the certificate routes.
    fn longest_cert(&self, dst: u32) -> Option<([u8; 32], u8)>;
    /// Whether one of `owner`'s certificate routes covers `dst`.
    fn cert_covers(&self, owner: &[u8; 32], dst: u32) -> bool;
}

/// [`RouteTableV4::lookup`]'s matches: a scan of the sorted entries.
struct ScanV4<'a>(&'a RouteTableV4);

impl V4Matches for ScanV4<'_> {
    fn longest_static(&self, dst: u32) -> Option<([u8; 32], u8)> {
        let e = self
            .0
            .compiled_static
            .iter()
            .find(|e| dst & e.mask == e.net)?;
        Some((e.pubkey, e.prefix))
    }

    fn longest_cert(&self, dst: u32) -> Option<([u8; 32], u8)> {
        let e = self
            .0
            .compiled_cert
            .iter()
            .find(|e| dst & e.mask == e.net)?;
        Some((e.pubkey, e.prefix))
    }

    fn cert_covers(&self, owner: &[u8; 32], dst: u32) -> bool {
        self.0
            .compiled_cert
            .iter()
            .any(|c| c.pubkey == *owner && dst & c.mask == c.net)
    }
}

/// Masks, longest first, and the peers of each `(mask, net)`, lowest key
/// first.
type IndexedRoutesV4 = (Vec<u32>, HashMap<(u32, u32), Vec<[u8; 32]>>);

/// [`RouteTableV4::index`]: static routes, then certificate routes, and the
/// table, whose [`RouteTableV4::decide`] it shares.
pub(super) struct RouteIndexV4<'a> {
    table: &'a RouteTableV4,
    routes: [IndexedRoutesV4; 2],
}

impl RouteIndexV4<'_> {
    pub(super) fn lookup(&self, dst: Ipv4Addr) -> Option<[u8; 32]> {
        self.table.decide(dst, self)
    }

    fn longest(&self, tier: usize, dst: u32) -> Option<([u8; 32], u8)> {
        let (masks, nets) = &self.routes[tier];
        masks.iter().find_map(|m| {
            let pk = nets.get(&(*m, dst & m))?.first()?;
            Some((*pk, u8::try_from(m.count_ones()).unwrap_or(32)))
        })
    }
}

impl V4Matches for RouteIndexV4<'_> {
    fn longest_static(&self, dst: u32) -> Option<([u8; 32], u8)> {
        self.longest(0, dst)
    }

    fn longest_cert(&self, dst: u32) -> Option<([u8; 32], u8)> {
        self.longest(1, dst)
    }

    fn cert_covers(&self, owner: &[u8; 32], dst: u32) -> bool {
        let (masks, nets) = &self.routes[1];
        masks.iter().any(|m| {
            nets.get(&(*m, dst & m))
                .is_some_and(|pks| pks.contains(owner))
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RouteEntryV6 {
    net: u128,
    mask: u128,
    prefix: u8,
    pubkey: [u8; 32],
}

#[derive(Debug, Clone)]
struct PrefixRoutesV6 {
    mask: u128,
    owners: FxHashMap<u128, [u8; 32]>,
}

#[derive(Debug, Clone)]
enum CompiledV6 {
    Scan(Vec<RouteEntryV6>),
    Index(Vec<PrefixRoutesV6>),
}

impl Default for CompiledV6 {
    fn default() -> Self {
        Self::Scan(Vec::new())
    }
}

/// IPv6 L3 routing table for static `[[peer]] allowed_ips` / `allowed_ips_v6`
/// prefixes routed behind a peer (in addition to its self-certifying `/128`).
///
/// Precedence:
/// 1. Longest-prefix match (`prefix` descending) wins.
/// 2. Equal-prefix overlaps break deterministically by lowest `public_key`.
#[derive(Debug, Clone, Default)]
pub(super) struct RouteTableV6 {
    static_routes: HashMap<[u8; 32], Vec<(Ipv6Addr, u8)>>,
    compiled_static: CompiledV6,
}

impl RouteTableV6 {
    fn mask_for(prefix: u8) -> u128 {
        if prefix == 0 {
            0
        } else if prefix >= 128 {
            u128::MAX
        } else {
            u128::MAX << (128 - prefix)
        }
    }

    fn compile_map(map: &HashMap<[u8; 32], Vec<(Ipv6Addr, u8)>>) -> CompiledV6 {
        let mut entries = Vec::new();
        for (&pubkey, cidrs) in map {
            for &(addr, prefix) in cidrs {
                let mask = Self::mask_for(prefix);
                let net = u128::from(addr) & mask;
                entries.push(RouteEntryV6 {
                    net,
                    mask,
                    prefix,
                    pubkey,
                });
            }
        }
        entries.sort_by(|a, b| {
            b.prefix
                .cmp(&a.prefix)
                .then_with(|| a.pubkey.cmp(&b.pubkey))
                .then_with(|| a.net.cmp(&b.net))
        });

        // A hash probe per prefix length costs more than scanning a few
        // entries, especially when almost every route has a different mask.
        let groups = || entries.chunk_by(|a, b| a.prefix == b.prefix);
        let lengths = groups().count();
        if entries.len() <= 8 * lengths {
            return CompiledV6::Scan(entries);
        }
        let mut index = Vec::with_capacity(lengths);
        for group in groups() {
            let mut owners = FxHashMap::with_capacity_and_hasher(group.len(), Default::default());
            for entry in group {
                // Equal prefixes are sorted by key, so the first owner wins.
                owners.entry(entry.net).or_insert(entry.pubkey);
            }
            index.push(PrefixRoutesV6 {
                mask: group[0].mask,
                owners,
            });
        }
        CompiledV6::Index(index)
    }

    pub(super) fn set_static_routes(&mut self, map: HashMap<[u8; 32], Vec<(Ipv6Addr, u8)>>) {
        if self.static_routes == map {
            return;
        }
        self.static_routes = map;
        self.compiled_static = Self::compile_map(&self.static_routes);
    }

    pub(super) fn remove_peer(&mut self, pubkey: &[u8; 32]) {
        if self.static_routes.remove(pubkey).is_some() {
            self.compiled_static = Self::compile_map(&self.static_routes);
        }
    }

    pub(super) fn lookup(&self, dst: Ipv6Addr) -> Option<[u8; 32]> {
        let dst_u128 = u128::from(dst);
        match &self.compiled_static {
            CompiledV6::Scan(entries) => entries
                .iter()
                .find(|e| (dst_u128 & e.mask) == e.net)
                .map(|e| e.pubkey),
            CompiledV6::Index(prefixes) => prefixes
                .iter()
                .find_map(|routes| routes.owners.get(&(dst_u128 & routes.mask)).copied()),
        }
    }

    pub(super) fn has_any_routes(&self) -> bool {
        match &self.compiled_static {
            CompiledV6::Scan(entries) => !entries.is_empty(),
            CompiledV6::Index(_) => true,
        }
    }

    pub(super) fn routes_for(&self, pubkey: &[u8; 32]) -> Vec<(Ipv6Addr, u8)> {
        self.static_routes.get(pubkey).cloned().unwrap_or_default()
    }
}

/// Puts `pk`'s entry into `updates` in place of the one it had, if any.
fn replace_update<R>(
    updates: &mut Vec<([u8; 32], R, bool)>,
    pk: [u8; 32],
    routes: R,
    withheld: bool,
) {
    updates.retain(|(u, ..)| *u != pk);
    updates.push((pk, routes, withheld));
}

/// The kind of a [`DispatchOut`], without its borrow of the scratch buffers:
/// a function that returns the borrow on one path only cannot use them on the
/// others.
#[derive(Clone, Copy)]
enum Shape {
    None,
    Tun,
    Udp,
    Both,
    TunBatch,
    TunBatchThenUdp,
}

impl Shape {
    fn of(out: &DispatchOut<'_>) -> Self {
        match out {
            DispatchOut::None => Self::None,
            DispatchOut::Tun(_) => Self::Tun,
            DispatchOut::Udp(_) => Self::Udp,
            DispatchOut::Both(..) => Self::Both,
            DispatchOut::TunBatch(_) => Self::TunBatch,
            DispatchOut::TunBatchThenUdp(..) => Self::TunBatchThenUdp,
        }
    }
}

impl PeerManager {
    /// `routes` without any `/32` to a mesh IPv4 that the membership
    /// directory gives to another member (or to nobody, when two certs
    /// tie): a handshake with a valid but superseded cert must not take a
    /// reassigned address's traffic. Without membership, unchanged.
    pub(super) fn owned_v4_routes(
        &self,
        pubkey: &[u8; 32],
        mut routes: Vec<(Ipv4Addr, u8)>,
    ) -> Vec<(Ipv4Addr, u8)> {
        if let Some(m) = self.membership.as_ref() {
            routes.retain(|(ip, len)| *len != 32 || m.may_route_v4(ip, pubkey));
        }
        routes
    }

    /// Install the IPv4 routes of a cert the handshake just verified,
    /// keeping only the mesh IPv4s `pubkey` owns ([`Self::owned_v4_routes`]).
    pub(super) fn install_cert_routes(&mut self, pubkey: [u8; 32], cert: &Cert) {
        if let Some(m) = self.membership.as_mut() {
            m.remember_admission(cert);
        }
        self.install_owned_v4_routes(pubkey, routing::RouteTableV4::routes_from_cert(cert));
        self.refresh_names();
    }

    /// Replace `pubkey`'s cert routes with `routes`, less any mesh IPv4 it
    /// does not own ([`Self::owned_v4_routes`]): the one way in for routes
    /// that do not come straight from a cert (a sibling shard's copy, the
    /// pre-handshake `/32`).
    pub(super) fn install_owned_v4_routes(
        &mut self,
        pubkey: [u8; 32],
        routes: Vec<(Ipv4Addr, u8)>,
    ) {
        let offered = routes.len();
        self.route_table_v4
            .offered_cert
            .insert(pubkey, routes.clone());
        let routes = self.owned_v4_routes(&pubkey, routes);
        self.route_table_v4
            .set_cert_withheld(pubkey, routes.len() < offered);
        self.route_table_v4.set_cert_routes(pubkey, routes);
    }

    /// Worker shard: replace `pubkey`'s cert routes with shard 0's
    /// ([`crate::sharding::ShardMsg::CertRoutesV4`]), unfiltered: a worker
    /// has no directory to check them against, and shard 0 already did.
    /// `withheld`: shard 0's check took a mesh IPv4 from them.
    pub(crate) fn set_shard_cert_routes(
        &mut self,
        pubkey: [u8; 32],
        routes: Vec<(Ipv4Addr, u8)>,
        withheld: bool,
    ) {
        self.route_table_v4.set_cert_withheld(pubkey, withheld);
        self.route_table_v4.set_cert_routes(pubkey, routes);
    }

    /// Shard 0: recompute [`RouteTableV4::ctrl_yield`] (every mesh IPv4
    /// the directory gives another member, or that is contested), and send
    /// the workers the result when it changed. No peer is added here: a member is admitted and dialled
    /// only once traffic is sent to it (the directory lookup in `on_tun`).
    /// A member whose certificate expires leaves the directory, so its
    /// address follows the controller route again.
    pub(super) fn refresh_ctrl_yield(&mut self) {
        if self.shard_id != 0 {
            return;
        }
        let Some(m) = self.membership.as_ref() else {
            return;
        };
        let mut owners: Vec<(Ipv4Addr, Option<[u8; 32]>)> = Vec::new();
        owners.extend(
            m.v4_owners()
                .into_iter()
                .filter(|(_, o)| *o != Some(self.local_pub)),
        );
        owners.sort_unstable();
        if owners == **self.route_table_v4.ctrl_yield() {
            return;
        }
        let owners = std::sync::Arc::new(owners);
        if self.num_shards > 1 {
            self.shard_msgs
                .push(ShardMsg::CtrlYieldV4(std::sync::Arc::clone(&owners)));
        }
        self.route_table_v4.set_ctrl_yield(owners);
    }

    /// Worker shard: shard 0's [`RouteTableV4::ctrl_yield`]
    /// ([`ShardMsg::CtrlYieldV4`]).
    pub(crate) fn set_shard_ctrl_yield(&mut self, owners: &crate::sharding::V4Owners) {
        self.route_table_v4
            .set_ctrl_yield(std::sync::Arc::clone(owners));
    }

    /// Bring the installed mesh-IPv4 routes in line with the directory
    /// after its owners changed (a newer cert arrived, the owner left): a
    /// route to a peer that no longer owns its address is dropped, and the
    /// owner, if it holds a session, gets its `/32` back.
    pub(super) fn reconcile_v4_owners(&mut self) {
        let Some(m) = self.membership.as_ref() else {
            return;
        };
        let generation = m.v4_generation();
        if self.route_table_v4.v4_owner_gen == Some(generation) {
            return;
        }
        // (peer, routes, whether a mesh IPv4 was withheld)
        let mut updates = Vec::new();
        for pk in self.route_table_v4.cert_route_peers() {
            let mut routes = self.route_table_v4.cert_routes_for(&pk);
            let before = routes.len();
            routes.retain(|(ip, len)| *len != 32 || m.may_route_v4(ip, &pk));
            if routes.len() != before {
                updates.push((pk, routes, true));
            }
        }
        // A peer the check withheld an address from gets back whichever of
        // its offered addresses are free again (with or without a record of
        // its own in the directory), and stays withheld while any is not.
        // Only a peer with a session and a valid certificate: its offered
        // routes are what that certificate claimed. This replaces what the
        // loop above computed for it.
        let now_s = now_secs();
        for pk in self.route_table_v4.cert_withheld_peers() {
            let live = self.index_of_pubkey(&pk).is_some_and(|i| {
                let p = &self.peers[i];
                matches!(p.state, PeerSessionState::Established(_))
                    && m.member_or_admitted_cert_valid(&pk, p.admitted_cert_not_after, now_s)
            });
            if !live {
                continue;
            }
            let mut routes = self.route_table_v4.offered_cert_routes(&pk);
            let offered = routes.len();
            routes.retain(|(ip, len)| *len != 32 || m.may_route_v4(ip, &pk));
            let withheld = routes.len() < offered;
            replace_update(&mut updates, pk, routes, withheld);
        }
        for peer in &self.peers {
            if !matches!(peer.state, PeerSessionState::Established(_)) {
                continue;
            }
            let Some((v4, _)) = m.record_for(&peer.pubkey).and_then(|r| r.cert.node_ipv4()) else {
                continue;
            };
            if m.v4_claim(&v4) != crate::membership::V4Claim::Owner(peer.pubkey) {
                continue;
            }
            // Its `/32` back, and still marked if another of its addresses
            // stays withheld.
            let (mut routes, withheld) =
                match updates.iter().position(|(pk, ..)| *pk == peer.pubkey) {
                    Some(i) => {
                        let (_, routes, withheld) = updates.swap_remove(i);
                        (routes, withheld)
                    }
                    None => (
                        self.route_table_v4.cert_routes_for(&peer.pubkey),
                        self.route_table_v4.cert_withheld(&peer.pubkey),
                    ),
                };
            if !routes.contains(&(v4, 32)) {
                routes.insert(0, (v4, 32));
            }
            updates.push((peer.pubkey, routes, withheld));
        }
        for (pk, routes, withheld) in updates {
            // An owner whose routes already hold its `/32` is re-pushed on
            // every generation bump; leave its table (and the workers') be.
            if routes == self.route_table_v4.cert_routes_for(&pk)
                && withheld == self.route_table_v4.cert_withheld(&pk)
            {
                continue;
            }
            // Worker shards hold no directory: they take shard 0's result.
            if self.num_shards > 1 && self.shard_id == 0 {
                self.shard_msgs.push(ShardMsg::CertRoutesV4 {
                    peer_pk: pk,
                    routes: routes.clone(),
                    withheld,
                });
            }
            self.route_table_v4.set_cert_withheld(pk, withheld);
            self.route_table_v4.set_cert_routes(pk, routes);
        }
        self.route_table_v4.v4_owner_gen = Some(generation);
        self.refresh_ctrl_yield();
        self.recheck_ctrl_v4_owners();
    }

    /// Map a path stage to the committed [`PathKind`] for a session that
    /// completes while in that stage. `Relayed` peers are committed
    /// explicitly (they never sit in the `Relaying` *stage* when admitted via
    /// a relayed handshake), so `Relaying`/`Failed` fall back to `Punched`.
    pub(super) fn kind_for_stage(stage: PathStage) -> PathKind {
        match stage {
            PathStage::Direct => PathKind::Direct,
            PathStage::Punching => PathKind::Punched,
            // Lossy fallback: only reached for a *non-relayed* completion (a
            // relayed completion commits `Relayed` explicitly, never routing
            // here), so mapping these residual stages to `Punched` is safe.
            PathStage::Relaying | PathStage::Failed => PathKind::Punched,
        }
    }

    /// Drive the path SM for a non-`Established`, non-`Handshaking` (i.e.
    /// `Idle`) peer `idx` and act on the resulting [`PathAction`], pushing any
    /// egress into `tick_egress`. Only called when a rendezvous is configured.
    pub(super) fn drive_path_idle(&mut self, idx: usize, now_ms: u64) {
        match self.peers[idx].path.advance(now_ms) {
            // The peer just looked us up: its Init is on the way (#568).
            PathAction::Probe(_) if self.nat_answer_wait(idx, now_ms) => {}
            PathAction::Probe(addr) => {
                if let Some(dgs) = self.begin_handshake(idx, addr, false, now_ms) {
                    self.nat_note_own_start(idx);
                    self.tick_egress.extend(dgs);
                }
            }
            PathAction::Relay => {
                if !self.has_server_budget(idx, now_ms, false) {
                    return; // paced; still Relaying, so asked again next pass
                }
                let server = self.server_addr();
                if let Some(dgs) = self.begin_handshake(idx, server, true, now_ms) {
                    self.charge_server_budget(false);
                    self.tick_egress.extend(dgs);
                }
            }
            PathAction::NeedLookup => {
                if let Some(dgs) = self.maybe_lookup(idx, now_ms) {
                    self.tick_egress.extend(dgs);
                }
            }
            PathAction::Idle | PathAction::Failed => {}
        }
    }

    // ── TUN routing ───────────────────────────────────────────────────────

    /// Which configured peer a TUN/TAP frame should go to, or `None` if it
    /// cannot be routed (ambiguous multi-peer destination). See the module
    /// doc for the L2/L3 routing rules.
    ///
    /// `L3Tun`'s single-peer fallback (`self.peers.len() == 1 => Some(0)`)
    /// splits into two cases (2c/Task 7 fix):
    /// - `ipv6_dst` returns `None` — not a recognizable mesh IPv6 packet at
    ///   all (2a/2b's plain, non-mesh tunnel addressing, ARP, etc.). There is
    ///   no `resolve` to try instead, so the sole-peer fallback applies
    ///   unconditionally, exactly as before — this keeps every pure-2a/2b
    ///   test (and any single-peer test that also happens to pass a
    ///   `Membership` for unrelated reasons, e.g. cert-handshake tests using
    ///   a non-IPv6 dummy TUN packet) byte-identical.
    /// - `ipv6_dst` returns `Some(dst)` but `dst` doesn't match any known
    ///   peer — a legitimate mesh address just not (yet) resolved. With
    ///   membership enabled this must fall through to `on_tun`'s
    ///   gossip-directory `resolve` fallback instead of being misrouted to
    ///   whichever one peer happens to already be known (the common
    ///   post-bootstrap state: just the seed root, before anyone else has
    ///   been resolved) — otherwise every not-yet-discovered destination
    ///   would be silently (and wrongly) routed to that one peer forever,
    ///   and dynamic discovery could never engage. Without membership this
    ///   case still falls back to the sole peer (byte-identical to 2a/2b:
    ///   there is no resolve path to try instead there either).
    pub(super) fn route_tun_index(&self, inner: &[u8]) -> Option<usize> {
        match self.mode {
            TunnelMode::L2Tap => {
                if self.peers.len() == 1 {
                    Some(0)
                } else {
                    None
                }
            }
            TunnelMode::L3Tun => {
                if let Some(dst) = ipv6_dst(inner) {
                    if let Some(&idx) = self.by_addr.get(&dst) {
                        return Some(idx);
                    }
                    if let Some(pk) = self.route_table_v6.lookup(dst) {
                        if let Some(&idx) = self.by_node.get(&node_id(&pk)) {
                            return Some(idx);
                        }
                    }
                    if !self.has_membership
                        && !self.route_table_v6.has_any_routes()
                        && self.peers.len() == 1
                    {
                        return Some(0);
                    }
                    return None;
                }
                if let Some(dst4) = ipv4_dst(inner) {
                    if let Some(pk) = self.route_table_v4.lookup(dst4) {
                        if let Some(&idx) = self.by_node.get(&node_id(&pk)) {
                            return Some(idx);
                        }
                    }
                    if (!self.has_membership || !self.route_table_v4.ipv4_in_use())
                        && self.peers.len() == 1
                    {
                        return Some(0);
                    }
                    return None;
                }
                if self.peers.len() == 1 {
                    Some(0)
                } else {
                    None
                }
            }
        }
    }

    /// Ingress IPv4 RPF check: in multi-peer mesh mode (or whenever IPv4 routes
    /// are configured), verify the inner packet's source IPv4 belongs to peer `idx`.
    pub(super) fn verify_ingress_ipv4(&self, idx: usize, inner: &[u8]) -> bool {
        if self.mode == TunnelMode::L2Tap {
            return true;
        }
        let Some(src4) = ipv4_src(inner) else {
            return true;
        };
        if src4.is_link_local() || src4.is_multicast() || src4.is_loopback() || src4.is_broadcast()
        {
            return false;
        }
        if self.peers.len() == 1 && !self.route_table_v4.ipv4_in_use() {
            return true;
        }
        self.route_table_v4.lookup(src4) == Some(self.peers[idx].pubkey)
    }

    /// Ingress IPv6 RPF check: allow packets sourced from the peer's own
    /// cryptographic `node_addr` unconditionally; reject any packet spoofing
    /// `self.local_addr` or another peer's cryptographic `/128`; when IPv6
    /// `allowed_ips` routes are configured, verify any other source IPv6 maps
    /// to peer `idx`.
    pub(super) fn verify_ingress_ipv6(&self, idx: usize, inner: &[u8]) -> bool {
        if self.mode == TunnelMode::L2Tap {
            return true;
        }
        let Some(src6) = ipv6_src(inner) else {
            return true;
        };
        if src6.is_unicast_link_local()
            || src6.is_multicast()
            || src6.is_loopback()
            || src6.to_ipv4_mapped().is_some()
        {
            return false;
        }
        if src6 == self.peers[idx].addr {
            return true;
        }
        if src6 == self.local_addr() || self.by_addr.contains_key(&src6) {
            return false;
        }
        if !self.route_table_v6.has_any_routes() {
            return true;
        }
        self.route_table_v6.lookup(src6) == Some(self.peers[idx].pubkey)
    }

    /// Validate source ownership before applying the receiving node’s grants.
    pub(super) fn verify_ingress_ip(&self, idx: usize, inner: &[u8]) -> bool {
        if self.ingress_closed {
            self.metrics.record_ingress_denied();
            return false;
        }
        self.verify_ingress_ipv4(idx, inner)
            && self.verify_ingress_ipv6(idx, inner)
            && self.ingress.as_ref().is_none_or(|filter| {
                let allowed =
                    self.mode == TunnelMode::L3Tun && filter.allows(&self.peers[idx].pubkey, inner);
                if !allowed {
                    self.metrics.record_ingress_denied();
                }
                allowed
            })
    }

    pub(super) fn filter_ingress_batch(&mut self, idx: usize, batch: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
        let mut kept = Vec::with_capacity(batch.len());
        for pkt in batch {
            if self.verify_ingress_ip(idx, &pkt) {
                kept.push(pkt);
            } else {
                self.metrics.record_drop(1);
            }
        }
        kept
    }

    // ── UDP demux ─────────────────────────────────────────────────────────

    /// Which `Established` peer a `Data`/`Control` datagram should be
    /// dispatched to, or `None` if none can be determined. Pure routing
    /// decision — does not touch any `DataPlane` state. See the module doc
    /// for why source-address matching is primary and the raw `dg[1..9]`
    /// `by_tag` hint is secondary. The address match is an index lookup
    /// (`endpoint_index`), not a scan, and decides only when one Established
    /// peer is there and did not roam there: otherwise the sender may be
    /// another peer behind the same NAT, and the caller tries their sessions.
    pub(super) fn route_data(&self, src: SocketAddr, dg: &[u8]) -> Option<usize> {
        if dg.len() >= 9 && dg[0] == PacketType::Data as u8 {
            let tag = u64::from_be_bytes([dg[1], dg[2], dg[3], dg[4], dg[5], dg[6], dg[7], dg[8]]);
            if let Some(&idx) = self.by_tag.get(&tag) {
                if matches!(self.peers[idx].state, PeerSessionState::Established(_)) {
                    return Some(idx);
                }
            }
        }
        let mut at = self
            .endpoint_index
            .get(&src)?
            .iter()
            .copied()
            .filter(|&i| self.is_established_at(i, src));
        let only = at.next().filter(|_| at.next().is_none())?;
        (!self.peers[only].has_roamed()).then_some(only)
    }

    /// Dispatch a `Data`/`Control` datagram to peer `idx`'s `EpochSet` (via
    /// `inbound_open`) and re-map its `EpochInbound` into a `DispatchOut`.
    /// Returns `DispatchOut::None` if `idx` is not (or no longer)
    /// `Established`.
    fn dispatch_established(
        &mut self,
        idx: usize,
        src: SocketAddr,
        dg: &[u8],
        now_ms: u64,
    ) -> DispatchOut<'_> {
        self.dispatch_opened(idx, src, now_ms, |epochs, tun_buf| {
            let out = epochs.inbound_open_into(dg, now_ms, tun_buf);
            if dg[0] != PacketType::Control as u8 {
                // It got past the header's MAC, so it is this peer's. Whose a
                // control packet is, only the caller can find out.
                epochs.count_failed_open(now_ms);
            }
            out
        })
    }

    /// The last datagram given to peer `idx` is its own, or nobody else's: if
    /// it did not open there, count that against the peer's step clock.
    fn count_failed_open(&mut self, idx: usize, now_ms: u64) {
        let PeerSessionState::Established(epochs) = &mut self.peers[idx].state else {
            return;
        };
        epochs.count_failed_open(now_ms);
        if epochs.take_desync_rekey() {
            self.rekey_desynced(idx);
        }
    }

    /// Whether `dg` is data whose header names a session of peer `idx`'s.
    pub(super) fn is_data_of(&self, idx: usize, dg: &[u8]) -> bool {
        match &self.peers[idx].state {
            PeerSessionState::Established(epochs) if dg[0] != PacketType::Control as u8 => {
                epochs.may_open(dg)
            }
            _ => false,
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "preopened worker result metadata"
    )]
    pub(super) fn dispatch_preopened(
        &mut self,
        idx: usize,
        src: SocketAddr,
        epoch: u64,
        counter: u64,
        phase: bool,
        class: yip_transport::FlowClass,
        plaintext: &[u8],
        now_ms: u64,
    ) -> DispatchOut<'_> {
        self.dispatch_opened(idx, src, now_ms, |epochs, tun_buf| {
            epochs.inbound_preopened_single_symbol_into(
                epoch, counter, phase, class, plaintext, now_ms, tun_buf,
            )
        })
    }

    /// Act on a control packet that another shard opened.
    pub fn on_shared_control(
        &mut self,
        msg: &crate::sharding::SharedControlMsg,
        now_ms: u64,
    ) -> DispatchOut<'_> {
        let Some(idx) = self.index_of_pubkey(&msg.peer_pk) else {
            return DispatchOut::None;
        };
        let open = |epochs: &mut crate::epoch::EpochSet, tun_buf: &mut Vec<u8>| {
            let out =
                epochs.inbound_shared_control(msg.conn_tag, msg.counter, &msg.payload, now_ms);
            crate::epoch::EpochSet::from_owned_into(out, tun_buf)
        };
        if self.obf_key.is_none() {
            return self.dispatch_opened(idx, msg.src, now_ms, open);
        }
        // What a shared control packet makes this shard send (a repair, say)
        // is wrapped like every other egress datagram.
        let (tun, tun_batch, udp) = own_dispatch(self.dispatch_opened(idx, msg.src, now_ms, open));
        self.finish_wrapped(tun, tun_batch, udp, now_ms)
    }

    /// Apply a path RTT/loss hint measured by another shard (#625).
    pub fn on_shared_path_hint(&mut self, msg: &crate::sharding::PathHintMsg, now_ms: u64) {
        let Some(idx) = self.index_of_pubkey(&msg.peer_pk) else {
            return;
        };
        if let PeerSessionState::Established(epochs) = &mut self.peers[idx].state {
            epochs.inbound_shared_path_hint(msg.conn_tag, &msg.hint, now_ms);
        }
    }

    /// Tell the other shards what they need to know after `epochs` of peer `idx`
    /// processed a datagram.
    fn share_with_shards(&mut self, idx: usize, src: SocketAddr, promoted: bool) {
        if self.num_shards <= 1 {
            return;
        }
        let direct = !self.rdv_server_addrs.contains(&src);
        let peer_pk = self.peers[idx].pubkey;
        let PeerSessionState::Established(epochs) = &mut self.peers[idx].state else {
            return;
        };
        if promoted {
            self.shard_msgs.push(ShardMsg::EpochConfirmed {
                peer_pk,
                conn_tag: epochs.conn_tag(),
                direct,
            });
        }
        // Each of the (at most three) epochs holds at most two: an opened
        // control packet and a learned `Capabilities`.
        for (conn_tag, counter, payload) in
            std::iter::from_fn(|| epochs.take_opened_control()).take(6)
        {
            self.shard_msgs
                .push(ShardMsg::SharedControl(SharedControlMsg {
                    peer_pk,
                    conn_tag,
                    counter,
                    payload,
                    src,
                }));
        }
        for (conn_tag, hint) in std::iter::from_fn(|| epochs.take_path_hint()).take(3) {
            self.shard_msgs
                .push(ShardMsg::PathHint(crate::sharding::PathHintMsg {
                    peer_pk,
                    conn_tag,
                    hint,
                }));
        }
    }

    /// Peer `idx`'s current epoch cannot open what the peer sends: its step
    /// clock is out of line with the peer's (a suspend, a paused VM). Ask for
    /// a new handshake, which starts both clocks again. Only shard 0 rekeys,
    /// so another shard asks it to.
    pub(super) fn rekey_desynced(&mut self, idx: usize) {
        let peer_pk = self.peers[idx].pubkey;
        let PeerSessionState::Established(epochs) = &mut self.peers[idx].state else {
            return;
        };
        let conn_tag = epochs.conn_tag();
        eprintln!("peer_manager: key steps out of line with the peer's; rekeying");
        // Only a sharded daemon has a shard other than 0.
        if self.shard_id != 0 {
            self.shard_msgs
                .push(ShardMsg::ForceRekey { peer_pk, conn_tag });
        } else {
            epochs.force_rekey = true;
            self.wake_peer(idx);
        }
    }

    /// Run `open` on peer `idx`'s epochs and re-map its `EpochInboundInto` into a
    /// `DispatchOut`. A datagram that did not authenticate (`self.opened`) is
    /// not counted as dropped: another peer may take it.
    fn dispatch_opened(
        &mut self,
        idx: usize,
        src: SocketAddr,
        now_ms: u64,
        open: impl FnOnce(&mut crate::epoch::EpochSet, &mut Vec<u8>) -> crate::epoch::EpochInboundInto,
    ) -> DispatchOut<'_> {
        self.egress_peer = Some(idx);
        let pubkey = self.peers[idx].pubkey;
        let PeerSessionState::Established(epochs) = &mut self.peers[idx].state else {
            return DispatchOut::None;
        };
        let prev_rec = epochs.fec_recovered_count();
        let prev_arq = epochs.arq_retransmit_count();
        let prev_burst = epochs.fec_unrecoverable_count();
        // `EpochInboundInto::Send`/`TunInBufThenSend` carry the full `EgressDatagram`
        // (real `dst` + `fate`), so no reconstruction from
        // `self.peers[idx].endpoint` is needed — that placeholder is wrong
        // for relay-established peers (their `DataPlane::peer_addr` is a
        // `server_addr()` stand-in; `endpoint` may hold an unconfirmed
        // candidate or `None`).
        let prev_epoch = epochs.epoch();
        let opened = open(epochs, &mut self.tun_scratch);
        let unproven = epochs.take_unproven();
        let proven = epochs.current().last_opened();
        let desync = epochs.take_desync_rekey();
        let heard = epochs.take_control_heard();
        let data = epochs.take_data_heard();
        self.opened = heard.is_some() || data;
        let promoted_epoch = if epochs.epoch() != prev_epoch {
            let ep = epochs.epoch();
            let obf = epochs.current_obf_key();
            Some((ep, obf))
        } else {
            None
        };
        if proven {
            self.proven_sender = Some(pubkey);
        }
        // A promotion mid-call restarts the count; saturating skips that one.
        let arq_diff = epochs.arq_retransmit_count().saturating_sub(prev_arq);
        if arq_diff > 0 {
            self.metrics.record_arq_retransmits(arq_diff);
        }
        let rec_diff = epochs.fec_recovered_count().saturating_sub(prev_rec);
        if rec_diff > 0 {
            self.metrics.record_fec_recovered(rec_diff);
        }
        let burst_diff = epochs.fec_unrecoverable_count().saturating_sub(prev_burst);
        if burst_diff > 0 {
            self.metrics.record_fec_burst_drop(burst_diff);
        }
        self.share_with_shards(idx, src, promoted_epoch.is_some());
        if desync {
            self.rekey_desynced(idx);
        }
        if let Some((ep, obf)) = promoted_epoch {
            self.peers[idx].clear_cached_resp();
            self.peers[idx].session_obf_key = obf;
            self.note_rekey();
            self.metrics.set_current_epoch(ep);
            let direct = !self.rdv_server_addrs.contains(&src);
            self.follow_next_path(idx, direct, now_ms);
        }
        if !unproven {
            if heard.is_some() || data {
                self.peers[idx].clear_cached_resp();
            }
            if let Some(heard) = heard {
                self.heard_from(idx, src, heard.path_ack, now_ms);
            }
            if data {
                self.heard_data(idx, src, now_ms);
            }
        }
        match opened {
            crate::epoch::EpochInboundInto::None => {
                if self.opened {
                    self.metrics.record_drop(1);
                }
                DispatchOut::None
            }
            crate::epoch::EpochInboundInto::TunInBuf => {
                if !self.verify_ingress_ip(idx, &self.tun_scratch) {
                    self.metrics.record_drop(1);
                    return DispatchOut::None;
                }
                let len = self.tun_scratch.len() as u64;
                self.peers[idx].rx_bytes += len;
                self.peers[idx].rx_packets += 1;
                self.metrics.record_rx(len, 1);
                DispatchOut::Tun(&self.tun_scratch)
            }
            crate::epoch::EpochInboundInto::Send(dgs) => {
                self.egress = dgs;
                DispatchOut::Udp(&self.egress)
            }
            crate::epoch::EpochInboundInto::TunInBufThenSend(dgs) => {
                if !self.verify_ingress_ip(idx, &self.tun_scratch) {
                    self.metrics.record_drop(1);
                    self.egress = dgs;
                    return if self.egress.is_empty() {
                        DispatchOut::None
                    } else {
                        DispatchOut::Udp(&self.egress)
                    };
                }
                let len = self.tun_scratch.len() as u64;
                self.peers[idx].rx_bytes += len;
                self.peers[idx].rx_packets += 1;
                self.metrics.record_rx(len, 1);
                self.egress = dgs;
                DispatchOut::Both(&self.tun_scratch, &self.egress)
            }
            crate::epoch::EpochInboundInto::TunBatch(batch) => {
                let batch = self.filter_ingress_batch(idx, batch);
                if batch.is_empty() {
                    return DispatchOut::None;
                }
                let total_bytes: u64 = batch.iter().map(|b| b.len() as u64).sum();
                self.peers[idx].rx_bytes += total_bytes;
                self.peers[idx].rx_packets += batch.len() as u64;
                self.metrics.record_rx(total_bytes, batch.len() as u64);
                self.tun_batch_scratch = batch;
                DispatchOut::TunBatch(&self.tun_batch_scratch)
            }
            crate::epoch::EpochInboundInto::TunBatchThenSend(batch, dgs) => {
                let batch = self.filter_ingress_batch(idx, batch);
                if batch.is_empty() {
                    self.egress = dgs;
                    return if self.egress.is_empty() {
                        DispatchOut::None
                    } else {
                        DispatchOut::Udp(&self.egress)
                    };
                }
                let total_bytes: u64 = batch.iter().map(|b| b.len() as u64).sum();
                self.peers[idx].rx_bytes += total_bytes;
                self.peers[idx].rx_packets += batch.len() as u64;
                self.metrics.record_rx(total_bytes, batch.len() as u64);
                self.tun_batch_scratch = batch;
                self.egress = dgs;
                DispatchOut::TunBatchThenUdp(&self.tun_batch_scratch, &self.egress)
            }
        }
    }

    /// The Established peer last found at `src` by trying sessions.
    pub(super) fn trial_hint(&self, src: SocketAddr) -> Option<usize> {
        self.trials.last_at(src).filter(|&i| {
            let state = self.peers.get(i).map(|p| &p.state);
            matches!(state, Some(PeerSessionState::Established(_)))
        })
    }

    pub(super) fn handle_data_or_control(
        &mut self,
        src: SocketAddr,
        dg: &[u8],
        now_ms: u64,
    ) -> DispatchOut<'_> {
        let mut tried = None;
        if let Some(idx) = self.route_data(src, dg) {
            let shape = Shape::of(&self.dispatch_established(idx, src, dg, now_ms));
            if self.opened {
                return self.shaped(shape);
            }
            if self.is_data_of(idx, dg) {
                // A copy or a corrupted packet: no other session opens it.
                self.metrics.record_drop(1);
                return DispatchOut::None;
            }
            // Not from the peer known there. Another one may have the address
            // now (a NAT gave it away), or a forged handshake put the known
            // one there.
            tried = Some(idx);
        }
        // The address and tag do not name one peer (it roamed, or shares the
        // address) — try every Established peer's codec once each, those at
        // `src` first. Safe (see module doc): a failed authentication is a
        // no-op, not corrupted state.
        //
        // This loop materializes owned copies of any hit rather than
        // returning a slice borrowed straight from `DataPlane::on_udp_datagram`:
        // a loop that calls a `&mut self`-borrowing method and conditionally
        // returns its (borrowed) result does not type-check under NLL — the
        // borrow from the *first* call is typed as lasting until the
        // function returns (because *some* branch escapes it), which then
        // conflicts with the *next* iteration's call needing its own `&mut
        // self`. Cloning decouples each attempt from any borrow so the loop
        // itself is unremarkable; the final hit (if any) is copied once into
        // `self.tun_scratch`/`self.egress` and returned borrowed from there.
        let mut known: Vec<usize> = self.all_established_at(src).collect();
        if let Some(i) = self.trial_hint(src).filter(|i| !known.contains(i)) {
            known.push(i);
        }
        // Anyone can make us search, so that is budgeted.
        let share = self
            .trials
            .begin(src, self.peers.len(), trial::cost(dg), now_ms);
        let others =
            (0..if share.is_some() { self.peers.len() } else { 0 }).filter(|i| !known.contains(i));
        for (n, idx) in known.iter().copied().chain(others).enumerate() {
            if tried == Some(idx)
                || !matches!(self.peers[idx].state, PeerSessionState::Established(_))
            {
                continue;
            }
            if let Some(share) = share.filter(|_| n >= known.len()) {
                self.trials.charge(share, trial::cost(dg));
            }
            let pubkey = self.peers[idx].pubkey;
            let (hit, unproven, heard, data, rec_diff, burst_diff, promoted_epoch) = {
                let PeerSessionState::Established(epochs) = &mut self.peers[idx].state else {
                    continue;
                };
                if !epochs.may_open(dg) {
                    continue;
                }
                let prev_rec = epochs.fec_recovered_count();
                let prev_burst = epochs.fec_unrecoverable_count();
                let prev_epoch = epochs.epoch();
                let opened = epochs.inbound_open(dg, now_ms);
                let unproven = epochs.take_unproven();
                if epochs.current().last_opened() {
                    self.proven_sender = Some(pubkey);
                }
                let promoted_epoch = if epochs.epoch() != prev_epoch {
                    let ep = epochs.epoch();
                    let obf = epochs.current_obf_key();
                    Some((ep, obf))
                } else {
                    None
                };
                let rec_diff = epochs.fec_recovered_count().saturating_sub(prev_rec);
                let burst_diff = epochs.fec_unrecoverable_count().saturating_sub(prev_burst);
                let h = match opened {
                    crate::epoch::EpochInbound::None => None,
                    crate::epoch::EpochInbound::Tun(buf) => Some((Some(buf), None, Vec::new())),
                    crate::epoch::EpochInbound::Send(dgs) => Some((None, None, dgs)),
                    crate::epoch::EpochInbound::TunThenSend(buf, dgs) => {
                        Some((Some(buf), None, dgs))
                    }
                    crate::epoch::EpochInbound::TunBatch(batch) => {
                        Some((None, Some(batch), Vec::new()))
                    }
                    crate::epoch::EpochInbound::TunBatchThenSend(batch, dgs) => {
                        Some((None, Some(batch), dgs))
                    }
                };
                (
                    h,
                    unproven,
                    epochs.take_control_heard(),
                    epochs.take_data_heard(),
                    rec_diff,
                    burst_diff,
                    promoted_epoch,
                )
            };
            self.share_with_shards(idx, src, promoted_epoch.is_some());
            if let Some((ep, obf)) = promoted_epoch {
                self.peers[idx].clear_cached_resp();
                self.peers[idx].session_obf_key = obf;
                self.note_rekey();
                self.metrics.set_current_epoch(ep);
                let direct = !self.rdv_server_addrs.contains(&src);
                self.follow_next_path(idx, direct, now_ms);
            }
            if rec_diff > 0 {
                self.metrics.record_fec_recovered(rec_diff);
            }
            if burst_diff > 0 {
                self.metrics.record_fec_burst_drop(burst_diff);
            }
            if !unproven && (heard.is_some() || data) {
                self.peers[idx].clear_cached_resp();
            }
            if heard.is_some() || data {
                self.trials.found(src, idx, self.peers.len());
            }
            if dg[0] != PacketType::Control as u8 {
                self.count_failed_open(idx, now_ms);
            }
            if !unproven && data {
                self.heard_data(idx, src, now_ms);
            }
            if let Some(heard) = heard {
                if !unproven {
                    self.heard_from(idx, src, heard.path_ack, now_ms);
                }
                if hit.is_none() {
                    // It was this peer's, and asks for nothing.
                    return DispatchOut::None;
                }
            }
            let Some((mut tun, mut tun_batch, udp)) = hit else {
                if dg[0] == PacketType::Control as u8 {
                    continue;
                }
                // Data names its session: no other one opens it.
                break;
            };
            self.egress_peer = Some(idx);
            if let Some(ref t) = tun {
                if !self.verify_ingress_ip(idx, t) {
                    self.metrics.record_drop(1);
                    tun = None;
                }
            }
            if let Some(b) = tun_batch {
                let filtered = self.filter_ingress_batch(idx, b);
                tun_batch = if filtered.is_empty() {
                    None
                } else {
                    Some(filtered)
                };
            }
            if let Some(ref t) = tun {
                self.peers[idx].rx_bytes += t.len() as u64;
                self.peers[idx].rx_packets += 1;
                self.metrics.record_rx(t.len() as u64, 1);
            }
            if let Some(ref b) = tun_batch {
                let total_bytes: u64 = b.iter().map(|pkt| pkt.len() as u64).sum();
                self.peers[idx].rx_bytes += total_bytes;
                self.peers[idx].rx_packets += b.len() as u64;
                self.metrics.record_rx(total_bytes, b.len() as u64);
            }
            // `udp` already carries each datagram's real `dst`/`fate` (see
            // `EpochInbound`); no reconstruction from `self.peers[idx].endpoint`
            // needed (that placeholder is wrong for relay-established peers).
            return match (tun, tun_batch, udp.is_empty()) {
                (Some(t), _, true) => {
                    self.tun_scratch = t;
                    DispatchOut::Tun(&self.tun_scratch)
                }
                (Some(t), _, false) => {
                    self.tun_scratch = t;
                    self.egress = udp;
                    DispatchOut::Both(&self.tun_scratch, &self.egress)
                }
                (_, Some(b), true) => {
                    self.tun_batch_scratch = b;
                    DispatchOut::TunBatch(&self.tun_batch_scratch)
                }
                (_, Some(b), false) => {
                    self.tun_batch_scratch = b;
                    self.egress = udp;
                    DispatchOut::TunBatchThenUdp(&self.tun_batch_scratch, &self.egress)
                }
                (None, None, false) => {
                    self.egress = udp;
                    DispatchOut::Udp(&self.egress)
                }
                (None, None, true) => DispatchOut::None,
            };
        }
        // Everyone was asked, and it is nobody else's: if the one peer known
        // at `src` sent it, our step clocks may be out of line. Several peers
        // there: no telling whose it is, and their data tells for itself.
        if let Some(idx) = tried.filter(|_| share.is_some()) {
            self.count_failed_open(idx, now_ms);
        }
        self.metrics.record_drop(1);
        DispatchOut::None
    }

    /// The [`DispatchOut`] of kind `shape` over what the last dispatch left.
    fn shaped(&self, shape: Shape) -> DispatchOut<'_> {
        match shape {
            Shape::None => DispatchOut::None,
            Shape::Tun => DispatchOut::Tun(&self.tun_scratch),
            Shape::Udp => DispatchOut::Udp(&self.egress),
            Shape::Both => DispatchOut::Both(&self.tun_scratch, &self.egress),
            Shape::TunBatch => DispatchOut::TunBatch(&self.tun_batch_scratch),
            Shape::TunBatchThenUdp => {
                DispatchOut::TunBatchThenUdp(&self.tun_batch_scratch, &self.egress)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::peer_manager::testutil::*;

    /// A peer's new entry takes the place of its old one, and leaves the
    /// other peers' alone.
    #[test]
    fn a_peers_update_replaces_only_its_own() {
        let (a, b) = ([1u8; 32], [2u8; 32]);
        let mut updates = vec![(a, "a's", true), (b, "b's", true)];
        replace_update(&mut updates, b, "b's new", false);
        assert_eq!(updates, vec![(a, "a's", true), (b, "b's new", false)]);
    }

    /// The names' IPv4 follow the routing decision (#596: through the
    /// index, which shares `lookup`'s), so whatever changes it bumps
    /// the generation: the controller's static peers and the yield (#597)
    /// too, and setting the same again does not.
    #[test]
    fn what_changes_lookup_bumps_the_generation() {
        let mut t = RouteTableV4::default();
        let g = t.generation();
        t.set_ctrl_static([[1; 32]].into_iter().collect());
        assert_ne!(t.generation(), g);
        let g = t.generation();
        t.set_ctrl_static([[1; 32]].into_iter().collect());
        assert_eq!(t.generation(), g);
        let owners: crate::sharding::V4Owners =
            std::sync::Arc::new(vec![(Ipv4Addr::new(10, 0, 0, 7), Some([2; 32]))]);
        t.set_ctrl_yield(std::sync::Arc::clone(&owners));
        assert_ne!(t.generation(), g);
        let g = t.generation();
        t.set_ctrl_yield(std::sync::Arc::new(owners.to_vec()));
        assert_eq!(t.generation(), g);
        t.set_ctrl_yield(std::sync::Arc::new(Vec::new()));
        assert_ne!(t.generation(), g);
    }

    /// The index says what `lookup` says: ties, a static `/32` over a
    /// certificate's, a wider static route over a certificate's `/32`, and
    /// addresses with no route of their own or none at all.
    #[test]
    fn the_route_index_agrees_with_lookup() {
        let ip = |d| Ipv4Addr::new(10, 0, 0, d);
        let other = |d| Ipv4Addr::new(10, 1, 0, d);
        let cert_only = |d| Ipv4Addr::new(10, 9, 0, d);
        let mut t = RouteTableV4::default();
        t.set_static_routes(
            [
                ([1; 32], vec![(ip(0), 24), (other(1), 32)]),
                ([2; 32], vec![(ip(5), 32), (other(1), 32)]),
                ([3; 32], vec![(ip(0), 16)]),
            ]
            .into(),
        );
        for (pk, routes) in [
            ([4; 32], vec![(ip(5), 32), (ip(6), 32), (other(7), 32)]),
            ([5; 32], vec![(other(1), 32), (other(7), 32)]),
            ([6; 32], vec![(cert_only(1), 32), (cert_only(0), 24)]),
            ([7; 32], vec![(cert_only(1), 32), (cert_only(2), 32)]),
        ] {
            t.set_cert_routes(pk, routes);
        }
        let index = t.index();
        for (dst, want) in [
            (ip(5), Some([2; 32])),
            (ip(6), Some([1; 32])), // the static /24, not the cert's /32
            (ip(99), Some([1; 32])),
            (Ipv4Addr::new(10, 0, 9, 1), Some([3; 32])),
            (other(1), Some([1; 32])), // the lower key
            (other(7), Some([4; 32])),
            (other(8), None),
            (cert_only(1), Some([6; 32])),
            (cert_only(2), Some([7; 32])), // the longer prefix
            (cert_only(3), Some([6; 32])),
        ] {
            assert_eq!(index.lookup(dst), want, "{dst}");
            assert_eq!(t.lookup(dst), want, "{dst}");
        }
        assert_eq!(RouteTableV4::default().index().lookup(ip(5)), None);

        // Controller routes: [10] has 0.0.0.0/0 and [11] 10.42.0.0/24.
        // Members [12] (10.42.0.7, with a session) and [13] (10.42.0.8, no
        // session yet: no cert route) own addresses in them; 10.42.0.9 is
        // contested; 10.42.0.1 is [11]'s own.
        let mesh = |d| Ipv4Addr::new(10, 42, 0, d);
        let mut t = RouteTableV4::default();
        t.set_static_routes(
            [
                ([10; 32], vec![(Ipv4Addr::UNSPECIFIED, 0)]),
                ([11; 32], vec![(mesh(0), 24)]),
            ]
            .into(),
        );
        t.set_ctrl_static([[10; 32], [11; 32]].into());
        t.set_cert_routes(
            [12; 32],
            vec![(mesh(7), 32), (Ipv4Addr::new(10, 50, 0, 1), 32)],
        );
        t.set_ctrl_yield(std::sync::Arc::new(vec![
            (mesh(1), Some([11; 32])),
            (mesh(7), Some([12; 32])),
            (mesh(8), Some([13; 32])),
            (mesh(9), None),
            (Ipv4Addr::new(10, 50, 0, 2), Some([12; 32])),
        ]));
        let index = t.index();
        for (dst, want) in [
            (mesh(7), Some([12; 32])),                     // the owner, over the /24
            (mesh(8), None),                               // the owner has no session yet
            (mesh(9), None),                               // contested
            (mesh(1), Some([11; 32])),                     // the controller route's own peer
            (mesh(20), Some([11; 32])),                    // nobody's: the /24
            (Ipv4Addr::new(10, 50, 0, 1), Some([12; 32])), // a longer cert route
            (Ipv4Addr::new(10, 50, 0, 2), None),           // owned, but not by that route
            (Ipv4Addr::new(192, 0, 2, 1), Some([10; 32])), // the /0
        ] {
            assert_eq!(index.lookup(dst), want, "{dst}");
            assert_eq!(t.lookup(dst), want, "{dst}");
        }
    }

    #[test]
    fn route_tun_index_picks_peer_owning_the_inner_ipv6_dst() {
        let peer_a = peer_cfg(1, "10.0.0.1:1000");
        let peer_b = peer_cfg(2, "10.0.0.2:2000");
        let pm = PeerManager::new(
            [9u8; 32],
            [8u8; 32],
            &[peer_a.clone(), peer_b.clone()],
            TunnelMode::L3Tun,
            None,
            None,
            false,
        );
        let addr_b = node_addr(&peer_b.public_key);

        // Build a minimal 40-byte IPv6 header addressed to peer B.
        let mut inner = vec![0u8; 40];
        inner[0] = 0x60; // version 6
        inner[24..40].copy_from_slice(&addr_b.octets());

        assert_eq!(pm.route_tun_index(&inner), Some(1));
    }

    #[test]
    fn route_tun_index_falls_back_to_sole_peer_for_unmatched_l3_traffic() {
        // Mirrors the existing single-peer netns tests, which assign plain
        // IPv4 addresses to the TUN device (not the IPv6 mesh address).
        let peer_a = peer_cfg(1, "10.0.0.1:1000");
        let pm = PeerManager::new(
            [9u8; 32],
            [8u8; 32],
            &[peer_a],
            TunnelMode::L3Tun,
            None,
            None,
            false,
        );

        // A bare IPv4 packet: first nibble is 4, not 6.
        let inner = vec![0x45u8; 40];
        assert_eq!(pm.route_tun_index(&inner), Some(0));
    }

    #[test]
    fn route_tun_index_l3_ambiguous_multi_peer_drops() {
        let peer_a = peer_cfg(1, "10.0.0.1:1000");
        let peer_b = peer_cfg(2, "10.0.0.2:2000");
        let pm = PeerManager::new(
            [9u8; 32],
            [8u8; 32],
            &[peer_a, peer_b],
            TunnelMode::L3Tun,
            None,
            None,
            false,
        );

        let inner = vec![0x45u8; 40]; // IPv4, matches no by_addr entry
        assert_eq!(pm.route_tun_index(&inner), None);
    }

    #[test]
    fn route_tun_index_l2_single_peer_forwards_regardless_of_inner() {
        let peer_a = peer_cfg(1, "10.0.0.1:1000");
        let pm = PeerManager::new(
            [9u8; 32],
            [8u8; 32],
            &[peer_a],
            TunnelMode::L2Tap,
            None,
            None,
            false,
        );

        // An arbitrary Ethernet-looking frame; L2 mode ignores its contents
        // entirely and forwards to the sole configured peer.
        let inner = vec![0xffu8; 14];
        assert_eq!(pm.route_tun_index(&inner), Some(0));
    }

    #[test]
    fn routes_inner_dst_to_owning_peer_and_demuxes_by_tag() {
        let peer_a = peer_cfg(1, "10.0.0.1:1000");
        let peer_b = peer_cfg(2, "10.0.0.2:2000");
        let mut pm = PeerManager::new(
            [9u8; 32],
            [8u8; 32],
            &[peer_a.clone(), peer_b.clone()],
            TunnelMode::L3Tun,
            None,
            None,
            false,
        );

        // by_addr maps each peer's node_addr to its index.
        assert_eq!(pm.by_addr.get(&node_addr(&peer_a.public_key)), Some(&0));
        assert_eq!(pm.by_addr.get(&node_addr(&peer_b.public_key)), Some(&1));

        // Splice in a fake Established peer at index 1 with a known conn_tag
        // (the "test seam": direct access to private fields from the child
        // `tests` module).
        const FAKE_TAG: u64 = 0xAAAA_BBBB_CCCC_DDDD;
        pm.peers[1].state = PeerSessionState::Established(Box::new(crate::epoch::EpochSet::new(
            Box::new(fake_established_dataplane(
                FAKE_TAG,
                peer_b.endpoint.unwrap(),
            )),
            0,
        )));
        pm.by_tag.insert(FAKE_TAG, 1);

        // A hand-built "Data" datagram carrying that conn_tag in dg[1..9]
        // (real wire traffic never has literal tag bytes here — see the
        // module doc — but route_data's by_tag fast path is still exercised
        // and verified this way).
        let mut dg = vec![PacketType::Data as u8];
        dg.extend_from_slice(&FAKE_TAG.to_be_bytes());
        dg.extend_from_slice(&[0u8; 8]);

        // Demuxes to peer 1 via the tag hint even from an unrelated source
        // address (proving the tag path, not the address-match fallback).
        let unrelated_src: SocketAddr = "203.0.113.9:9".parse().unwrap();
        assert_eq!(pm.route_data(unrelated_src, &dg), Some(1));

        // And also demuxes correctly by address alone (no tag hint) once
        // the datagram no longer carries the registered tag.
        let mut untagged_dg = vec![PacketType::Data as u8];
        untagged_dg.extend_from_slice(&0u64.to_be_bytes());
        untagged_dg.extend_from_slice(&[0u8; 8]);
        assert_eq!(
            pm.route_data(peer_b.endpoint.unwrap(), &untagged_dg),
            Some(1)
        );

        // Only `Data` carries the tag hint: a `Control` datagram with the
        // same bytes is routed by address alone.
        let mut control = dg.clone();
        control[0] = PacketType::Control as u8;
        assert_eq!(pm.route_data(unrelated_src, &control), None);
        assert_eq!(pm.route_data(peer_b.endpoint.unwrap(), &control), Some(1));
        // Too short to carry a tag: address only.
        assert_eq!(pm.route_data(unrelated_src, &dg[..8]), None);
    }

    #[test]
    fn relay_peer_endpoint_does_not_roam() {
        // A relay-established peer (`established_relay_pm`: `relay = true`,
        // `endpoint` is whatever placeholder the config left it as).
        // Hearing it from elsewhere asks nothing and moves nothing.
        let (mut pm, _local, _peer_kp, _old_tag) = established_relay_pm(100);
        assert!(pm.peers[0].relay);
        let placeholder = pm.peers[0].endpoint;

        pm.heard_from(0, "198.51.100.9:7000".parse().unwrap(), None, 0);
        assert!(!pm.peers[0].roam.pending());
        pm.move_endpoint(0, "198.51.100.9:7000".parse().unwrap());

        assert_eq!(
            pm.peers[0].endpoint, placeholder,
            "a relay peer's endpoint must never roam"
        );
    }

    #[test]
    fn authenticated_data_from_differing_port_preserves_endpoint_port() {
        let (mut pm_i, mut pm_r, old_ep) = established_pair_for_roaming();
        let data = pm_i.on_tun(&dummy_tun_pkt(), 0).to_vec();
        let dg = data[0].bytes.clone();

        // Datagram arrives from the SAME IP, but a different source port (e.g. from egress pool)
        let new_src = SocketAddr::new(old_ep.ip(), old_ep.port() + 50);
        let out = pm_r.on_udp(new_src, &dg, 1_000);
        assert!(!matches!(out, DispatchOut::None));
        assert_eq!(
            pm_r.peers[0].endpoint,
            Some(old_ep),
            "endpoint must preserve the configured/learned base port when only src port changes"
        );
    }

    fn make_ipv4_packet(src: Ipv4Addr, dst: Ipv4Addr) -> Vec<u8> {
        let mut pkt = vec![0u8; 20];
        pkt[0] = 0x45;
        pkt[12..16].copy_from_slice(&src.octets());
        pkt[16..20].copy_from_slice(&dst.octets());
        pkt
    }

    fn make_test_cert(
        subject: [u8; 32],
        node_ipv4: Option<(Ipv4Addr, u8)>,
        routes: &[(Ipv4Addr, u8)],
    ) -> Cert {
        let mut cert = Cert {
            version: 1,
            member_pubkey: subject,
            member_sign_pubkey: [0u8; 32],
            network_id: [0u8; 16],
            not_before: 0,
            not_after: u64::MAX,
            tags: Vec::new(),
            ca_sig: [0u8; 64],
        };
        if let Some((addr, prefix)) = node_ipv4 {
            cert.set_node_ipv4(addr, prefix);
        }
        if !routes.is_empty() {
            cert.set_advertised_routes_v4(routes);
        }
        cert
    }

    #[test]
    fn route_table_v4_precedence_and_tiebreak() {
        let mut table = RouteTableV4::default();
        let pk_low = [1u8; 32];
        let pk_high = [2u8; 32];

        // 1. Overlapping cert claims on exact same /32: lowest pubkey wins.
        let cert_high = make_test_cert(pk_high, Some((Ipv4Addr::new(10, 42, 0, 10), 32)), &[]);
        let cert_low = make_test_cert(pk_low, Some((Ipv4Addr::new(10, 42, 0, 10), 32)), &[]);
        table.set_cert_routes_from_cert(pk_high, &cert_high);
        table.set_cert_routes_from_cert(pk_low, &cert_low);
        assert_eq!(table.lookup(Ipv4Addr::new(10, 42, 0, 10)), Some(pk_low));

        // 2. Longest prefix match within cert routes: /32 beats /24 even if /24 has lower pubkey.
        let cert_low_subnet = make_test_cert(pk_low, None, &[(Ipv4Addr::new(10, 99, 0, 0), 24)]);
        let cert_high_host = make_test_cert(pk_high, Some((Ipv4Addr::new(10, 99, 0, 5), 32)), &[]);
        table.set_cert_routes_from_cert(pk_low, &cert_low_subnet);
        table.set_cert_routes_from_cert(pk_high, &cert_high_host);
        assert_eq!(table.lookup(Ipv4Addr::new(10, 99, 0, 5)), Some(pk_high));
        assert_eq!(table.lookup(Ipv4Addr::new(10, 99, 0, 6)), Some(pk_low));

        // 3. Static allowed_ips overrides cert-advertised routes even for broader prefix.
        let mut static_map = HashMap::new();
        static_map.insert(pk_high, vec![(Ipv4Addr::new(10, 42, 0, 10), 32)]);
        static_map.insert(pk_low, vec![(Ipv4Addr::new(10, 99, 0, 0), 24)]);
        table.set_static_routes(static_map);
        assert_eq!(table.lookup(Ipv4Addr::new(10, 42, 0, 10)), Some(pk_high));
        assert_eq!(table.lookup(Ipv4Addr::new(10, 99, 0, 5)), Some(pk_low));
    }

    #[test]
    fn mesh_ipv4_route_tun_index_and_rpf() {
        let peer_a = peer_cfg(1, "10.0.0.1:1000");
        let peer_b = peer_cfg(2, "10.0.0.2:2000");
        let mut pm = PeerManager::new(
            [9u8; 32],
            [8u8; 32],
            &[peer_a.clone(), peer_b.clone()],
            TunnelMode::L3Tun,
            None,
            None,
            false,
        );

        let cert_a = make_test_cert(
            peer_a.public_key,
            Some((Ipv4Addr::new(10, 42, 0, 1), 24)),
            &[],
        );
        let cert_b = make_test_cert(
            peer_b.public_key,
            Some((Ipv4Addr::new(10, 42, 0, 2), 24)),
            &[],
        );
        pm.route_table_v4
            .set_cert_routes_from_cert(peer_a.public_key, &cert_a);
        pm.route_table_v4
            .set_cert_routes_from_cert(peer_b.public_key, &cert_b);

        // Outbound routing selects owning peer, drops unknown IPv4.
        let to_a = make_ipv4_packet(Ipv4Addr::new(10, 42, 0, 99), Ipv4Addr::new(10, 42, 0, 1));
        let to_b = make_ipv4_packet(Ipv4Addr::new(10, 42, 0, 99), Ipv4Addr::new(10, 42, 0, 2));
        let to_unknown =
            make_ipv4_packet(Ipv4Addr::new(10, 42, 0, 99), Ipv4Addr::new(10, 42, 0, 55));
        assert_eq!(pm.route_tun_index(&to_a), Some(0));
        assert_eq!(pm.route_tun_index(&to_b), Some(1));
        assert_eq!(pm.route_tun_index(&to_unknown), None);

        // RPF allows genuine source, rejects spoofed source from peer_b claiming peer_a's IP.
        let from_a = make_ipv4_packet(Ipv4Addr::new(10, 42, 0, 1), Ipv4Addr::new(10, 42, 0, 99));
        assert!(pm.verify_ingress_ip(0, &from_a));
        assert!(!pm.verify_ingress_ip(1, &from_a));

        // Single-peer non-mesh without IPv4 routes preserves backward-compat fallback.
        let single_pm = PeerManager::new(
            [9u8; 32],
            [8u8; 32],
            &[peer_a],
            TunnelMode::L3Tun,
            None,
            None,
            false,
        );
        assert_eq!(single_pm.route_tun_index(&to_unknown), Some(0));
        assert!(single_pm.verify_ingress_ipv4(0, &from_a));
    }

    #[test]
    fn ipv6_lookup_uses_the_longest_matching_prefix_at_every_length() {
        let mut table = RouteTableV6::default();
        let routes = (0..=128)
            .map(|prefix| ([prefix; 32], vec![(Ipv6Addr::UNSPECIFIED, prefix)]))
            .collect();
        table.set_static_routes(routes);
        assert!(matches!(table.compiled_static, CompiledV6::Scan(_)));
        for prefix in 0..=128 {
            // Exactly this many leading zero bits match the all-zero network.
            let dst = u128::MAX.checked_shr(u32::from(prefix)).unwrap_or_default();
            assert_eq!(table.lookup(Ipv6Addr::from(dst)), Some([prefix; 32]));
        }
    }

    #[test]
    fn ipv6_table_scans_up_to_eight_routes_per_prefix_length() {
        let mut table = RouteTableV6::default();
        assert!(!table.has_any_routes());
        let mut routes: Vec<_> = (0..15u128).map(|i| (Ipv6Addr::from(i), 128)).collect();
        routes.push((Ipv6Addr::UNSPECIFIED, 64));
        let outside = Ipv6Addr::from(u128::MAX);
        table.set_static_routes(HashMap::from([([1; 32], routes.clone())]));
        assert!(matches!(table.compiled_static, CompiledV6::Scan(_)));
        assert_eq!(table.lookup(outside), None);
        routes.push((outside, 128));
        table.set_static_routes(HashMap::from([([1; 32], routes)]));
        assert!(matches!(table.compiled_static, CompiledV6::Index(_)));
        assert_eq!(table.lookup(outside), Some([1; 32]));
        assert_eq!(table.lookup(Ipv6Addr::from(u128::MAX - 1)), None);
    }

    #[test]
    fn ipv6_dense_index_preserves_ties_and_fallbacks_across_removal() {
        let mut table = RouteTableV6::default();
        let host = Ipv6Addr::LOCALHOST;
        let net = Ipv6Addr::UNSPECIFIED;
        let mut routes: Vec<_> = (0..24u128).map(|i| (Ipv6Addr::from(i << 64), 64)).collect();
        routes.push((net, 0));
        table.set_static_routes(HashMap::from([
            ([3; 32], routes),
            ([2; 32], vec![(host, 64)]),
            ([4; 32], vec![(host, 128)]),
        ]));
        assert!(matches!(table.compiled_static, CompiledV6::Index(_)));
        assert!(table.has_any_routes());
        assert_eq!(table.lookup(net), Some([2; 32]));
        assert_eq!(table.lookup(host), Some([4; 32]));
        assert_eq!(table.lookup(Ipv6Addr::from(u128::MAX)), Some([3; 32]));
        table.remove_peer(&[2; 32]);
        assert!(matches!(table.compiled_static, CompiledV6::Index(_)));
        assert_eq!(table.lookup(net), Some([3; 32]));
        table.remove_peer(&[3; 32]);
        assert!(matches!(table.compiled_static, CompiledV6::Scan(_)));
        assert_eq!(table.lookup(net), None);
        assert_eq!(table.lookup(host), Some([4; 32]));
    }

    #[test]
    fn ipv6_ties_ignore_host_bits_and_removing_the_winner_restores_the_next_peer() {
        let mut table = RouteTableV6::default();
        let a = [1; 32];
        let b = [2; 32];
        let host = Ipv6Addr::LOCALHOST;
        let net = Ipv6Addr::UNSPECIFIED;
        table.set_static_routes(HashMap::from([(b, vec![(net, 64)]), (a, vec![(host, 64)])]));
        assert_eq!(table.lookup(net), Some(a));
        assert_eq!(table.routes_for(&a), [(host, 64)]);
        table.remove_peer(&a);
        assert_eq!(table.lookup(host), Some(b));
        table.set_static_routes(HashMap::from([(a, vec![(host, 128)])]));
        assert_eq!(table.lookup(net), None);
        assert_eq!(table.lookup(host), Some(a));
        table.remove_peer(&a);
        assert!(!table.has_any_routes());
    }

    fn make_ipv6_packet(src: Ipv6Addr, dst: Ipv6Addr) -> Vec<u8> {
        let mut p = vec![0u8; 40];
        p[0] = 0x60;
        p[6] = 58; // ICMPv6
        p[8..24].copy_from_slice(&src.octets());
        p[24..40].copy_from_slice(&dst.octets());
        p
    }

    #[test]
    fn route_table_v6_and_multi_peer_ipv6_allowed_ips_and_rpf() {
        let peer_a = peer_cfg(1, "127.0.0.1:4001");
        let peer_b = peer_cfg(2, "127.0.0.1:4002");
        let mut pm = PeerManager::new(
            [9u8; 32],
            [8u8; 32],
            &[peer_a.clone(), peer_b.clone()],
            TunnelMode::L3Tun,
            None,
            None,
            false,
        );

        let mut v6_routes = HashMap::new();
        v6_routes.insert(
            peer_a.public_key,
            vec![
                ("fdcd:edcb:d76f::".parse().unwrap(), 64),
                ("fdcc:c99d:b6cf::".parse().unwrap(), 48),
            ],
        );
        v6_routes.insert(
            peer_b.public_key,
            vec![("fdcd:edcb:d76f::2".parse().unwrap(), 128)],
        );
        pm.set_peer_allowed_ips_v6(v6_routes);

        let local_src: Ipv6Addr = "fd00::1".parse().unwrap();
        // Peer A's /64 and /48 route to peer 0; Peer B's more-specific /128 beats /64 and routes to peer 1.
        let to_a_64 = make_ipv6_packet(local_src, "fdcd:edcb:d76f::10".parse().unwrap());
        let to_a_48 = make_ipv6_packet(local_src, "fdcc:c99d:b6cf:1234::5".parse().unwrap());
        let to_b_128 = make_ipv6_packet(local_src, "fdcd:edcb:d76f::2".parse().unwrap());
        let to_a_crypto = make_ipv6_packet(local_src, node_addr(&peer_a.public_key));
        let to_unknown = make_ipv6_packet(local_src, "2001:db8::99".parse().unwrap());

        assert_eq!(pm.route_tun_index(&to_a_64), Some(0));
        assert_eq!(pm.route_tun_index(&to_a_48), Some(0));
        assert_eq!(pm.route_tun_index(&to_b_128), Some(1));
        assert_eq!(pm.route_tun_index(&to_a_crypto), Some(0));
        assert_eq!(pm.route_tun_index(&to_unknown), None);

        // Ingress RPF allows each peer's own cryptographic /128 and its allowed_ips_v6,
        // and rejects spoofed sources belonging to another peer.
        let from_a_64 = make_ipv6_packet("fdcd:edcb:d76f::10".parse().unwrap(), local_src);
        let from_b_128 = make_ipv6_packet("fdcd:edcb:d76f::2".parse().unwrap(), local_src);
        let from_a_crypto = make_ipv6_packet(node_addr(&peer_a.public_key), local_src);
        assert!(pm.verify_ingress_ip(0, &from_a_64));
        assert!(!pm.verify_ingress_ip(1, &from_a_64));
        assert!(pm.verify_ingress_ip(1, &from_b_128));
        assert!(!pm.verify_ingress_ip(0, &from_b_128));
        assert!(pm.verify_ingress_ip(0, &from_a_crypto));
        assert!(!pm.verify_ingress_ip(1, &from_a_crypto));
        // Non-IPv6 packet passes verify_ingress_ipv6.
        assert!(pm.verify_ingress_ipv6(0, &[0x45u8; 20]));

        // Verify routes_for, default ::/0 route, and remove_peer cleanup.
        assert_eq!(pm.peer_routes_v6(&peer_b.public_key).len(), 1);
        pm.route_table_v6.remove_peer(&peer_b.public_key);
        assert!(pm.peer_routes_v6(&peer_b.public_key).is_empty());
        // With peer_b's /128 removed, fdcd:edcb:d76f::2 falls back to peer_a's /64.
        assert_eq!(pm.route_tun_index(&to_b_128), Some(0));

        // Verify ::/0 default route works and still blocks spoofing another peer's
        // cryptographic /128 or local_addr.
        let mut default_v6 = HashMap::new();
        default_v6.insert(peer_b.public_key, vec![(Ipv6Addr::UNSPECIFIED, 0)]);
        pm.set_peer_allowed_ips_v6(default_v6);
        assert_eq!(pm.route_tun_index(&to_unknown), Some(1));
        assert!(
            !pm.verify_ingress_ipv6(1, &from_a_crypto),
            "peer with ::/0 must not spoof another peer's cryptographic /128"
        );
        let from_local = make_ipv6_packet(pm.local_addr(), local_src);
        assert!(
            !pm.verify_ingress_ipv6(1, &from_local),
            "peer with ::/0 must not spoof local_addr"
        );

        // Equal-prefix overlap breaks deterministically by lowest public_key (peer_a < peer_b).
        let mut overlap_v6 = HashMap::new();
        overlap_v6.insert(peer_b.public_key, vec![("2001:db8::".parse().unwrap(), 32)]);
        overlap_v6.insert(peer_a.public_key, vec![("2001:db8::".parse().unwrap(), 32)]);
        pm.set_peer_allowed_ips_v6(overlap_v6);
        assert_eq!(pm.route_tun_index(&to_unknown), Some(0));

        // Single-peer fallback applies when no v6 routes are configured, and stops when they are.
        let mut single_pm = PeerManager::new(
            [9u8; 32],
            [8u8; 32],
            std::slice::from_ref(&peer_a),
            TunnelMode::L3Tun,
            None,
            None,
            false,
        );
        assert_eq!(single_pm.route_tun_index(&to_unknown), Some(0));
        let mut restricted_v6 = HashMap::new();
        restricted_v6.insert(
            peer_a.public_key,
            vec![("fdcd:edcb:d76f::".parse().unwrap(), 64)],
        );
        single_pm.set_peer_allowed_ips_v6(restricted_v6);
        assert_eq!(single_pm.route_tun_index(&to_unknown), None);
        assert_eq!(single_pm.route_tun_index(&to_a_64), Some(0));

        // L2Tap mode bypasses L3 IPv6 RPF.
        let tap_pm = PeerManager::new(
            [9u8; 32],
            [8u8; 32],
            &[peer_a],
            TunnelMode::L2Tap,
            None,
            None,
            false,
        );
        assert!(tap_pm.verify_ingress_ipv6(0, &from_local));
    }

    #[test]
    fn verify_ingress_ipv6_rejects_link_local_source() {
        let peer_a = PeerConfig {
            public_key: [1u8; 32],
            endpoint: None,
            alias: None,
            kem: Default::default(),
            pq_public_key: None,
        };
        let mut pm = PeerManager::new(
            [9u8; 32],
            [8u8; 32],
            std::slice::from_ref(&peer_a),
            TunnelMode::L3Tun,
            None,
            None,
            false,
        );
        let fe80_pkt = make_ipv6_packet("fe80::1".parse().unwrap(), "ff02::fb".parse().unwrap());
        assert!(
            !pm.verify_ingress_ipv6(0, &fe80_pkt),
            "L3Tun verify_ingress_ipv6 must reject fe80::/10 link-local sources even without v6 routes"
        );

        let mut default_v6 = HashMap::new();
        default_v6.insert(peer_a.public_key, vec![(Ipv6Addr::UNSPECIFIED, 0)]);
        pm.set_peer_allowed_ips_v6(default_v6);
        assert!(
            !pm.verify_ingress_ipv6(0, &fe80_pkt),
            "L3Tun verify_ingress_ipv6 must reject fe80::/10 link-local sources even with ::/0"
        );

        for special_v6 in [
            Ipv6Addr::LOCALHOST,
            "ff02::1".parse::<Ipv6Addr>().unwrap(),
            "::ffff:169.254.7.7".parse::<Ipv6Addr>().unwrap(),
        ] {
            let pkt = make_ipv6_packet(special_v6, "fd00::1".parse().unwrap());
            assert!(
                !pm.verify_ingress_ipv6(0, &pkt),
                "L3Tun verify_ingress_ipv6 must reject special-use source {special_v6}"
            );
        }

        let mut single_pm = PeerManager::new(
            [9u8; 32],
            [8u8; 32],
            std::slice::from_ref(&peer_a),
            TunnelMode::L3Tun,
            None,
            None,
            false,
        );
        for special_v4 in [
            Ipv4Addr::new(169, 254, 7, 7),
            Ipv4Addr::new(169, 254, 1, 2),
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::BROADCAST,
            Ipv4Addr::new(224, 0, 0, 251),
        ] {
            let pkt = make_ipv4_packet(special_v4, Ipv4Addr::new(10, 0, 0, 1));
            assert!(
                !single_pm.verify_ingress_ipv4(0, &pkt),
                "L3Tun verify_ingress_ipv4 must reject special-use source {special_v4}"
            );
        }
        let mut default_v4 = HashMap::new();
        default_v4.insert(peer_a.public_key, vec![(Ipv4Addr::UNSPECIFIED, 0)]);
        single_pm.route_table_v4.set_static_routes(default_v4);
        let ll_v4 = make_ipv4_packet(Ipv4Addr::new(169, 254, 7, 7), Ipv4Addr::new(10, 0, 0, 1));
        assert!(
            !single_pm.verify_ingress_ipv4(0, &ll_v4),
            "L3Tun verify_ingress_ipv4 must reject 169.254.0.0/16 even with 0.0.0.0/0"
        );
    }

    /// A packet the reorder buffer held for a gap that never closed gets the
    /// same source check as one delivered on arrival.
    #[test]
    fn packets_drained_after_a_gap_get_the_source_check() {
        let segment = |src: [u8; 4], port: u16, seq: u32| {
            let mut p = vec![0x45, 0, 0, 60, 0, 0, 0x40, 0, 64, 6, 0, 0];
            p.extend_from_slice(&src);
            p.extend_from_slice(&[10, 0, 0, 2]);
            p.extend_from_slice(&port.to_be_bytes());
            p.extend_from_slice(&443u16.to_be_bytes());
            p.extend_from_slice(&seq.to_be_bytes());
            p.extend_from_slice(&1u32.to_be_bytes());
            p.extend_from_slice(&[0x50, 0x18, 0xff, 0xff, 0, 0, 0, 0]);
            p.resize(60, 0);
            p
        };
        let (mut pm, _, _) = pm_with_established_peer([1; 32], [2; 32], u64::MAX);
        let (good, bad) = ([10, 0, 0, 1], [169, 254, 7, 7]);
        let PeerSessionState::Established(epochs) = &mut pm.peers[0].state else {
            panic!("established above");
        };
        let first = vec![segment(good, 1000, 100), segment(bad, 2000, 100)];
        assert_eq!(epochs.current_mut().reorder_inner(first, 1_000).len(), 2);
        let late = vec![segment(good, 1000, 140), segment(bad, 2000, 140)];
        assert!(epochs.current_mut().reorder_inner(late, 1_001).is_empty());

        let _ = pm.tick(5_000);
        let mut out = Vec::new();
        pm.drain_tun(&mut out);
        assert_eq!(out, [segment(good, 1000, 140)]);
    }
}
