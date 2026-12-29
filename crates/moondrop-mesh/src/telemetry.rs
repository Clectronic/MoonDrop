use crate::{config::NAME, MeshError, MeshState};
use easytier::proto::{
    api::{
        instance::{PeerConnInfo, PeerConnOrigin, PeerInfo, Route},
        manage::NetworkInstanceRunningInfo,
    },
    common::{Ipv4Inet, NatType, StunInfo},
};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    net::Ipv4Addr,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum MeshRouteKind {
    #[default]
    Unknown,
    DirectP2p,
    Relayed,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TunnelObservation {
    #[default]
    Unknown,
    Direct,
    Relayed,
}

impl From<MeshRouteKind> for TunnelObservation {
    fn from(kind: MeshRouteKind) -> Self {
        match kind {
            MeshRouteKind::Unknown => Self::Unknown,
            MeshRouteKind::DirectP2p => Self::Direct,
            MeshRouteKind::Relayed => Self::Relayed,
        }
    }
}

impl MeshPeerRoute {
    pub fn observation(&self) -> TunnelObservation {
        self.kind.into()
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct MeshPeerRoute {
    pub peer_id: u32,
    pub kind: MeshRouteKind,
    pub next_hop: Option<u32>,
    pub cost: Option<i32>,
    /// Raw route metric. Never substitute a first-hop RTT for an end-to-end sample.
    pub path_latency: Option<i32>,
    pub nat_type: Option<String>,
    pub lat_ms: Option<f64>,
    pub loss_pct: Option<f32>,
    pub rx_bytes: Option<u64>,
    pub tx_bytes: Option<u64>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct MeshSnapshot {
    pub generation: u64,
    pub state: MeshState,
    pub local_peer_id: Option<u32>,
    pub local_ipv4: Option<Ipv4Addr>,
    pub local_nat_type: Option<String>,
    /// Includes signaling-only peers, even when no target address can be mapped.
    pub remote_peer_count: usize,
    pub peers_by_ipv4: BTreeMap<Ipv4Addr, MeshPeerRoute>,
}
impl MeshSnapshot {
    pub fn observation(&self, ip: Ipv4Addr) -> TunnelObservation {
        if self.state != MeshState::Ready {
            return TunnelObservation::Unknown;
        }
        self.route(ip).into()
    }

    pub fn route(&self, ip: Ipv4Addr) -> MeshRouteKind {
        self.peers_by_ipv4
            .get(&ip)
            .map(|p| p.kind)
            .unwrap_or_default()
    }
}

fn nat(info: Option<&StunInfo>) -> Option<String> {
    let kind = NatType::try_from(info?.udp_nat_type).ok()?;
    (kind != NatType::Unknown).then(|| kind.as_str_name().to_owned())
}
fn addr(ip: Option<&Ipv4Inet>) -> Option<Ipv4Addr> {
    ip?.address.map(Into::into)
}

fn connection(peer: &PeerInfo, local: u32) -> Option<&PeerConnInfo> {
    // Upstream EasyTier omits hole-punched links from `directly_connected_conns`
    // while still permitting a measured lower-RTT hole-punched link to become
    // `default_conn_id`. Use explicit connection provenance (`origin`) so
    // hole-punched links coexisting with regular links remain DirectP2p.
    let live = |c: &&PeerConnInfo| {
        if c.is_closed || c.peer_id != peer.peer_id || c.my_peer_id != local || c.conn_id.is_empty()
        {
            return false;
        }
        let in_direct_list = peer
            .directly_connected_conns
            .iter()
            .any(|id| id.to_string() == c.conn_id);
        match PeerConnOrigin::try_from(c.origin).ok() {
            Some(PeerConnOrigin::TcpHolePunch | PeerConnOrigin::UdpHolePunch) => !in_direct_list,
            Some(
                PeerConnOrigin::Manual
                | PeerConnOrigin::Direct
                | PeerConnOrigin::Listener
                | PeerConnOrigin::Attached
                | PeerConnOrigin::OverlayRing,
            ) => in_direct_list,
            Some(PeerConnOrigin::Unknown) | None => {
                peer.directly_connected_conns.is_empty() || in_direct_list
            }
        }
    };
    let mut candidates = peer.conns.iter().filter(live);
    if let Some(id) = peer
        .default_conn_id
        .filter(|id| !uuid::Uuid::from(*id).is_nil())
    {
        candidates.find(|c| c.conn_id == id.to_string())
    } else {
        candidates.next()
    }
}

fn project(r: &Route, peer: Option<&PeerInfo>, local: u32) -> MeshPeerRoute {
    let (hop, cost, path) = match (
        r.next_hop_peer_id_latency_first,
        r.cost_latency_first,
        r.path_latency_latency_first,
    ) {
        (Some(h), Some(c), Some(p)) => (h, c, p),
        _ => (r.next_hop_peer_id, r.cost, r.path_latency),
    };
    let mut out = MeshPeerRoute {
        peer_id: r.peer_id,
        nat_type: nat(r.stun_info.as_ref()),
        next_hop: (hop != 0).then_some(hop),
        cost: (cost > 0).then_some(cost),
        path_latency: (path > 0).then_some(path),
        ..Default::default()
    };
    if hop == 0 || hop == local || cost <= 0 {
        return out;
    }
    if hop != r.peer_id {
        if cost > 1 {
            out.kind = MeshRouteKind::Relayed;
        }
        return out;
    }
    if cost != 1 {
        return out;
    }
    let Some(conn) = peer.and_then(|p| connection(p, local)) else {
        return out;
    };
    out.kind = MeshRouteKind::DirectP2p;
    if let Some(stats) = &conn.stats {
        out.rx_bytes = Some(stats.rx_bytes);
        out.tx_bytes = Some(stats.tx_bytes);
        if stats.latency_us > 0 {
            out.lat_ms = Some(stats.latency_us as f64 / 1000.);
            if (0.0..=1.0).contains(&conn.loss_rate) {
                out.loss_pct = Some(conn.loss_rate * 100.);
            }
        }
    }
    out
}

pub(crate) fn snapshot(
    info: &NetworkInstanceRunningInfo,
    ip: Ipv4Addr,
    prefix: u8,
) -> Result<MeshSnapshot, MeshError> {
    if info.error_msg.as_ref().is_some_and(|e| !e.is_empty()) {
        return Err(MeshError::StartFailed);
    }
    let node = info.my_node_info.as_ref().ok_or(MeshError::Unavailable)?;
    let local = node.peer_id;
    if !info.running
        || local == 0
        || info.dev_name != NAME
        || node.stun_info.is_none()
        || addr(node.virtual_ipv4.as_ref()) != Some(ip)
        || node.virtual_ipv4.as_ref().map(|v| v.network_length) != Some(prefix.into())
    {
        return Err(MeshError::Unavailable);
    }
    let mut out = MeshSnapshot {
        state: MeshState::Ready,
        local_peer_id: Some(local),
        local_ipv4: Some(ip),
        local_nat_type: nat(node.stun_info.as_ref()),
        ..Default::default()
    };
    let mut ids = HashSet::new();
    let mut peers = HashMap::new();
    let mut routes = HashMap::new();
    let mut conflicts = HashSet::new();
    for p in info.peers.iter().chain(
        info.peer_route_pairs
            .iter()
            .filter_map(|pair| pair.peer.as_ref()),
    ) {
        if p.peer_id == local {
            continue;
        }
        ids.insert(p.peer_id);
        if peers.insert(p.peer_id, p).is_some_and(|old| old != p) {
            conflicts.insert(p.peer_id);
        }
    }
    for r in info.routes.iter().chain(
        info.peer_route_pairs
            .iter()
            .filter_map(|pair| pair.route.as_ref()),
    ) {
        if r.peer_id == local {
            continue;
        }
        ids.insert(r.peer_id);
        if routes.insert(r.peer_id, r).is_some_and(|old| old != r) {
            conflicts.insert(r.peer_id);
        }
    }
    for pair in &info.peer_route_pairs {
        if let (Some(p), Some(r)) = (&pair.peer, &pair.route) {
            if p.peer_id != r.peer_id {
                conflicts.insert(r.peer_id);
                conflicts.insert(p.peer_id);
            }
        }
    }
    for (id, r) in routes {
        let Some(target) = addr(r.ipv4_addr.as_ref()) else {
            continue;
        };
        if target == ip
            || target.is_unspecified()
            || r.feature_flag.as_ref().is_some_and(|f| f.is_public_server)
        {
            continue;
        }
        let value = if conflicts.contains(&id) || id == 0 {
            MeshPeerRoute::default()
        } else {
            project(r, peers.get(&id).copied(), local)
        };
        out.peers_by_ipv4
            .entry(target)
            .and_modify(|p| *p = MeshPeerRoute::default())
            .or_insert(value);
    }
    out.remote_peer_count = ids.len();
    Ok(out)
}

#[cfg(test)]
mod tests;
