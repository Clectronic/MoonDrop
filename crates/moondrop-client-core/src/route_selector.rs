use crate::{
    endpoint::{RouteSession, TransportProvider, VerifiedPeerEndpoint},
    StreamRouteKind as Kind, TunnelObservation as Obs,
};
use moondrop_core::config::{resolve_relay_fps, resolve_stream_fec_percentage};
pub use moondrop_core::config::{RoutePolicy, StreamFecRouteTier};
use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
};

pub const QUIC_INITIAL: u16 = 1200;
/// Budget is UDP payload after all outer headers. None permits a 1200-byte probe.
pub fn quic_endpoint(peer: &VerifiedPeerEndpoint, budget: Option<u16>) -> Option<SocketAddr> {
    if budget.is_some_and(|n| n < QUIC_INITIAL) {
        return None;
    }
    Some(SocketAddr::new(peer.logical_ip, peer.quic_port?))
}
#[derive(Debug, Clone, Copy, thiserror::Error, PartialEq, Eq)]
pub enum Failure {
    #[error("transport unavailable")]
    TransportUnavailable,
    #[error("authentication failed")]
    AuthenticationFailed,
    #[error("protocol violation")]
    ProtocolViolation,
    #[error("request denied")]
    Denied,
    #[error("outcome unknown, reconciliation required")]
    OutcomeUnknown,
    #[error("route cancelled")]
    Cancelled,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operation {
    ReadOnly,
    BeforeWrite,
    WriteStarted,
}
impl Failure {
    pub fn permits_fallback(self, op: Operation) -> bool {
        self == Self::TransportUnavailable && op != Operation::WriteStarted
    }
}
#[derive(Clone, Copy, Debug)]
pub enum PathEvidence {
    Ipv6,
    Lan {
        interface: ipnet::Ipv4Net,
        same_link: bool,
        mtu_verified: bool,
    },
    Mesh {
        observation: Obs,
        udp_fec_active: bool,
    },
}
#[derive(Clone, Debug)]
pub struct Candidate {
    pub peer: VerifiedPeerEndpoint,
    pub evidence: PathEvidence,
}
#[derive(Clone, Copy, Debug)]
pub struct RouteSelector {
    pub policy: RoutePolicy,
    pub allow_relay: bool,
    pub force_relay: bool,
    pub relay_max_kbps: u32,
    pub manual_fec: Option<u8>,
}
#[derive(Clone, Debug)]
pub struct SelectedRoute {
    pub peer: VerifiedPeerEndpoint,
    pub kind: Kind,
    pub observation: Obs,
    pub tier: StreamFecRouteTier,
    pub fec_percentage: u8,
    pub max_kbps: u32,
    pub max_fps: u32,
}
impl SelectedRoute {
    pub fn verified_p2p(&self) -> bool {
        self.kind == Kind::DirectP2p && self.observation == Obs::Direct
    }
}
impl RouteSelector {
    pub fn select(&self, paths: &[Candidate], kbps: u32, fps: u32) -> Option<SelectedRoute> {
        use RoutePolicy::*;
        use StreamFecRouteTier as Tier;
        paths
            .iter()
            .filter_map(|c| {
                let ip = c.peer.logical_ip;
                let (rank, kind, observation, tier, fec) = match c.evidence {
                    PathEvidence::Ipv6
                        if !self.force_relay
                            && ip.is_ipv6()
                            && matches!(self.policy, Ipv6Only | Ipv6FirstThenMesh) =>
                    {
                        (0, Kind::DirectIpv6, Obs::Unknown, Tier::DirectIpv6, false)
                    }
                    PathEvidence::Lan {
                        interface,
                        same_link: true,
                        mtu_verified: true,
                    } if !self.force_relay
                        && matches!(self.policy, LanOnly | Ipv6FirstThenMesh)
                        && matches!(ip,IpAddr::V4(v) if interface.contains(&v)) =>
                    {
                        (1, Kind::DirectLan, Obs::Unknown, Tier::DirectLan, false)
                    }
                    PathEvidence::Mesh {
                        observation,
                        udp_fec_active,
                    } if ip.is_ipv4() && matches!(self.policy, MeshOnly | Ipv6FirstThenMesh) => {
                        match observation {
                            Obs::Direct if !self.force_relay => (
                                2,
                                Kind::DirectP2p,
                                observation,
                                Tier::MeshDirectP2p,
                                udp_fec_active,
                            ),
                            Obs::Relayed | Obs::Unknown
                                if self.allow_relay
                                    && self.relay_max_kbps > 0
                                    && (!self.force_relay || observation == Obs::Relayed) =>
                            {
                                (
                                    if observation == Obs::Relayed { 3 } else { 4 },
                                    Kind::RelayedEmergency,
                                    observation,
                                    Tier::RelayedOrUnknown,
                                    udp_fec_active,
                                )
                            }
                            _ => return None,
                        }
                    }
                    _ => return None,
                };
                let capped = tier == Tier::RelayedOrUnknown;
                Some((
                    rank,
                    SelectedRoute {
                        peer: c.peer.clone(),
                        kind,
                        observation,
                        tier,
                        fec_percentage: resolve_stream_fec_percentage(self.manual_fec, tier, fec),
                        max_kbps: if capped {
                            kbps.min(self.relay_max_kbps)
                        } else {
                            kbps
                        },
                        max_fps: if capped { resolve_relay_fps(fps) } else { fps },
                    },
                ))
            })
            .min_by_key(|(rank, _)| *rank)
            .map(|(_, r)| r)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Link {
    Wifi,
    Cellular,
    Other,
    Offline,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetworkState {
    pub network_id: u64,
    pub link: Link,
    pub vpn_active: Option<bool>,
    pub vpn_locked: Option<bool>,
    pub virtual_ip: Option<IpAddr>,
}
pub struct NetworkChangeTracker {
    state: NetworkState,
    generation: u64,
    active: Vec<Arc<dyn TransportProvider>>,
}
impl NetworkChangeTracker {
    pub fn new(state: NetworkState) -> Self {
        Self {
            state,
            generation: 1,
            active: vec![],
        }
    }
    pub fn route_generation(&self) -> u64 {
        self.generation
    }
    pub fn attach(
        &mut self,
        route: SelectedRoute,
        transport: Arc<dyn TransportProvider>,
    ) -> std::io::Result<RouteSession> {
        transport.cancellation(self.generation)?;
        if transport.is_mesh() != matches!(route.kind, Kind::DirectP2p | Kind::RelayedEmergency)
            || (route.kind == Kind::DirectP2p && route.observation != Obs::Direct)
        {
            return Err(std::io::ErrorKind::PermissionDenied.into());
        }
        // A native lease or SSH stream may outlive its RouteSession handle.
        self.active
            .retain(|p| p.cancellation(self.generation).is_ok());
        if !self.active.iter().any(|p| Arc::ptr_eq(p, &transport)) {
            self.active.push(transport.clone());
        }
        Ok(RouteSession {
            generation: self.generation,
            peer: route.peer,
            kind: route.kind,
            observation: route.observation,
            transport,
        })
    }
    pub fn update(&mut self, state: NetworkState) -> bool {
        if state == self.state {
            return false;
        }
        self.invalidate();
        self.state = state;
        self.generation = self
            .generation
            .checked_add(1)
            .expect("route generation exhausted");
        true
    }
    fn invalidate(&mut self) {
        for p in self.active.drain(..) {
            p.cancel_generation(self.generation);
        }
    }
    /// Only fresh authenticated probes/reads may be scheduled on the replacement route.
    pub fn can_replay(&self, old: u64, op: Operation) -> bool {
        old < self.generation && op == Operation::ReadOnly
    }
}
impl Drop for NetworkChangeTracker {
    fn drop(&mut self) {
        self.invalidate();
    }
}
