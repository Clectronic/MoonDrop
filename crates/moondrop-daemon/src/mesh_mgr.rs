//! In-process overlay mesh lifecycle and telemetry management backed by `moondrop-mesh`.
//!
//! Zero external mesh binaries, zero loopback RPC portals, zero plaintext secret files on disk,
//! and zero firewall rule mutations.

use anyhow::{ensure, Result};
use moondrop_core::{
    config::{DaemonConfig, RelayNodeConfig},
    protocol::{MeshConfig, PeerLinkTelemetry},
};
use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex},
};

#[cfg(windows)]
pub use moondrop_mesh::{MeshDesiredConfig, MeshEngine, MeshRelay, MeshRouteKind, MeshSnapshot};

pub const DOMESTIC_STUN_SERVERS: &[&str] = &[
    "stun.miwifi.com:3478",
    "stun.chat.bilibili.com:3478",
    "stun.hitv.com:3478",
    "stun.qq.com:3478",
];

pub const TCP_STUN_SERVERS: &[&str] = &[
    "stun.hot-chilli.net:3478",
    "stun.fitauto.ru:3478",
    "stun.f.haeder.net:3478",
    "stun.nextcloud.com:3478",
];

pub const IPV6_STUN_SERVERS: &[&str] = &[
    "stun.hitv.com:3478",
    "[240e:c2:1800:16:4000::13]:3478",
    "stun.hot-chilli.net:3478",
    "stun.nextcloud.com:3478",
    "stun.l.google.com:19302",
];

pub const DEFAULT_MESH_LISTEN_PORT: u16 = 11010;

pub(crate) fn relays<'a>(
    mesh: Option<&'a MeshConfig>,
    config: &'a DaemonConfig,
) -> &'a [RelayNodeConfig] {
    if config.mesh_relays_override.is_empty() {
        mesh.map_or(&[], |m| m.relays.as_slice())
    } else {
        &config.mesh_relays_override
    }
}

/// Validates and normalizes configured relay endpoints in priority order.
pub fn normalized_relays(mesh: &MeshConfig, config: &DaemonConfig) -> Result<Vec<(u32, String)>> {
    let mut entries = relays(Some(mesh), config).to_vec();
    entries.sort_by_key(|r| r.priority);
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for relay in entries {
        let trimmed = relay.url.trim();
        ensure!(!trimmed.is_empty(), "missing relay URL");
        let parsed = reqwest::Url::parse(trimmed)?;
        ensure!(
            matches!(parsed.scheme(), "udp" | "tcp"),
            "unsupported mesh relay transport scheme: {}",
            parsed.scheme()
        );
        ensure!(
            parsed.has_host() && parsed.port().is_some_and(|p| p != 0),
            "mesh relay URL requires host and port"
        );
        if seen.insert(trimmed.to_owned()) {
            out.push((u32::from(relay.priority), trimmed.to_owned()));
        }
    }
    Ok(out)
}

pub(crate) fn effective_stun(mesh_list: &[String], override_list: &[String]) -> Vec<String> {
    let source = if override_list.is_empty() {
        mesh_list
    } else {
        override_list
    };
    source
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

#[cfg(windows)]
pub fn build_desired_config(mesh: &MeshConfig, config: &DaemonConfig) -> Result<MeshDesiredConfig> {
    ensure!(
        !mesh.network_name.trim().is_empty() && !mesh.network_secret.is_empty(),
        "mesh credentials incomplete"
    );
    let relays = normalized_relays(mesh, config)?
        .into_iter()
        .map(|(priority, uri)| MeshRelay { priority, uri })
        .collect();
    let mut desired = MeshDesiredConfig::new(
        mesh.network_name.clone(),
        mesh.network_secret.clone(),
        mesh.assigned_ipv4.clone(),
    );
    desired.relays = relays;
    desired.transport_mode = match config.mesh_transport_mode {
        moondrop_core::config::MeshTransportMode::UdpPreferred => {
            moondrop_mesh::MeshTransportMode::UdpPreferred
        }
        moondrop_core::config::MeshTransportMode::TcpBgpAntiThrottle => {
            moondrop_mesh::MeshTransportMode::TcpBgpAntiThrottle
        }
    };
    desired.force_bgp_relay = config.mesh_force_bgp_relay
        && config.allow_cloud_relay_emergency
        && !desired.relays.is_empty();
    if config.mesh_force_bgp_relay && !desired.force_bgp_relay {
        tracing::warn!("Ignoring forced BGP relay: relay disabled or no relay configured");
    }
    desired.enable_kcp_proxy = config.effective_mesh_kcp_proxy();
    desired.enable_udp_fec = config.effective_mesh_udp_fec();
    desired.stun_udp = effective_stun(&mesh.stun_udp, &config.mesh_stun_udp_override);
    desired.stun_tcp = effective_stun(&mesh.stun_tcp, &config.mesh_stun_tcp_override);
    desired.stun_ipv6 = effective_stun(&mesh.stun_ipv6, &config.mesh_stun_ipv6_override);
    desired.allow_cloud_relay_emergency = config.allow_cloud_relay_emergency;
    desired.no_tun = false;
    desired.listen_port = DEFAULT_MESH_LISTEN_PORT;
    Ok(desired)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerTunnelState {
    DirectP2p,
    Relayed,
    Unknown,
}

#[derive(Clone, Debug, Default)]
pub struct MeshTelemetrySnapshot {
    pub state: String,
    pub local_ipv4: Option<String>,
    pub local_nat_type: Option<String>,
    pub peers_by_ipv4: HashMap<String, PeerTunnelState>,
    /// Reported NAT type per peer virtual IPv4.
    pub peer_nat_types: HashMap<String, String>,
    /// Live RTT, loss rate, NAT type, and relay state per peer virtual IPv4.
    pub peer_telemetry: HashMap<String, PeerLinkTelemetry>,
    /// Total non-local peers reported by the in-process mesh engine.
    pub remote_peer_count: usize,
    /// True when the in-process mesh engine reported a live local node identity.
    pub saw_local_row: bool,
}

#[cfg(windows)]
impl From<MeshSnapshot> for MeshTelemetrySnapshot {
    fn from(snap: MeshSnapshot) -> Self {
        let mut out = Self {
            state: format!("{:?}", snap.state),
            local_ipv4: snap.local_ipv4.map(|ip| ip.to_string()),
            local_nat_type: snap.local_nat_type,
            remote_peer_count: snap.remote_peer_count,
            saw_local_row: snap.local_peer_id.is_some(),
            ..Default::default()
        };
        for (ipv4, route) in snap.peers_by_ipv4 {
            let ip_str = ipv4.to_string();
            let state = match route.kind {
                MeshRouteKind::DirectP2p => PeerTunnelState::DirectP2p,
                MeshRouteKind::Relayed => PeerTunnelState::Relayed,
                MeshRouteKind::Unknown => PeerTunnelState::Unknown,
            };
            if let Some(ref nat) = route.nat_type {
                out.peer_nat_types.insert(ip_str.clone(), nat.clone());
            }
            out.peer_telemetry.insert(
                ip_str.clone(),
                PeerLinkTelemetry {
                    nat_type: route.nat_type,
                    lat_ms: route.lat_ms.map(|v| v as f32),
                    loss_pct: route.loss_pct,
                    relayed: state != PeerTunnelState::DirectP2p,
                },
            );
            out.peers_by_ipv4.insert(ip_str, state);
        }
        out
    }
}

/// Summary of the currently synchronized desired mesh config (secrets omitted).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MeshDesiredSummary {
    pub network_name: String,
    pub assigned_ipv4: Option<String>,
    pub relays: Vec<(u32, String)>,
    pub stun_udp: Vec<String>,
    pub stun_tcp: Vec<String>,
    pub stun_ipv6: Vec<String>,
    pub allow_cloud_relay_emergency: bool,
    pub listen_port: u16,
}

/// In-process mesh manager owning a lazily-started `moondrop_mesh::MeshEngine`.
#[derive(Clone)]
pub struct MeshManager {
    inner: Arc<MeshManagerInner>,
}

struct MeshManagerInner {
    live_engine_enabled: bool,
    #[cfg(windows)]
    engine: Mutex<Option<MeshEngine>>,
    #[cfg(windows)]
    desired: Mutex<Option<MeshDesiredConfig>>,
    desired_summary: Mutex<Option<MeshDesiredSummary>>,
    override_snapshot: Mutex<Option<MeshTelemetrySnapshot>>,
}

impl MeshManager {
    /// Creates an in-process mesh manager.
    ///
    /// Pass `live_engine_enabled = true` for production daemon runs (console/service)
    /// and `false` for embedded multi-instance test rigs so tests do not race on a single
    /// host WinTUN adapter.
    pub fn new(live_engine_enabled: bool) -> Self {
        Self {
            inner: Arc::new(MeshManagerInner {
                live_engine_enabled,
                #[cfg(windows)]
                engine: Mutex::new(None),
                #[cfg(windows)]
                desired: Mutex::new(None),
                desired_summary: Mutex::new(None),
                override_snapshot: Mutex::new(None),
            }),
        }
    }

    pub fn desired_summary(&self) -> Option<MeshDesiredSummary> {
        self.inner.desired_summary.lock().unwrap().clone()
    }

    #[cfg(windows)]
    fn ensure_engine(&self) -> Option<MeshEngine> {
        if !self.inner.live_engine_enabled {
            return None;
        }
        let mut slot = self.inner.engine.lock().unwrap();
        if let Some(existing) = slot.as_ref() {
            return Some(existing.clone());
        }
        if tokio::runtime::Handle::try_current().is_err() {
            return None;
        }
        let engine = MeshEngine::new();
        *slot = Some(engine.clone());
        Some(engine)
    }

    /// Synchronizes the authenticated in-memory mesh configuration and applies it
    /// to the in-process `MeshEngine` when live mode is active.
    pub async fn sync_config(&self, mesh: &MeshConfig, cfg: &DaemonConfig) -> Result<()> {
        let relays = normalized_relays(mesh, cfg)?;
        let stun_udp = effective_stun(&mesh.stun_udp, &cfg.mesh_stun_udp_override);
        let stun_tcp = effective_stun(&mesh.stun_tcp, &cfg.mesh_stun_tcp_override);
        let stun_ipv6 = effective_stun(&mesh.stun_ipv6, &cfg.mesh_stun_ipv6_override);
        let summary = MeshDesiredSummary {
            network_name: mesh.network_name.clone(),
            assigned_ipv4: mesh.assigned_ipv4.clone(),
            relays,
            stun_udp,
            stun_tcp,
            stun_ipv6,
            allow_cloud_relay_emergency: cfg.allow_cloud_relay_emergency,
            listen_port: DEFAULT_MESH_LISTEN_PORT,
        };
        #[cfg(windows)]
        {
            let desired = build_desired_config(mesh, cfg)?;
            *self.inner.desired.lock().unwrap() = Some(desired.clone());
            *self.inner.desired_summary.lock().unwrap() = Some(summary);
            if let Some(engine) = self.ensure_engine() {
                if let Err(err) = engine.reload(desired).await {
                    tracing::warn!("in-process mesh reload deferred/failed: {err}");
                }
            }
        }
        #[cfg(not(windows))]
        {
            *self.inner.desired_summary.lock().unwrap() = Some(summary);
        }
        Ok(())
    }

    /// Stops the in-process mesh engine (if running) and zeroizes/clears all stored
    /// in-memory credentials and desired configuration.
    pub async fn stop_and_zeroize(&self) {
        *self.inner.desired_summary.lock().unwrap() = None;
        *self.inner.override_snapshot.lock().unwrap() = None;
        #[cfg(windows)]
        {
            // Dropping `MeshDesiredConfig` invokes `Zeroizing<String>` drop on the secret.
            let _ = self.inner.desired.lock().unwrap().take();
            let engine = self.inner.engine.lock().unwrap().clone();
            if let Some(engine) = engine {
                if let Err(err) = engine.logout().await {
                    tracing::debug!("in-process mesh stop_and_zeroize: {err}");
                }
            }
        }
    }

    /// Signals a physical adapter / IP change so the in-process mesh immediately refreshes
    /// its sockets and peer routes.
    pub async fn notify_network_changed(&self) {
        #[cfg(windows)]
        {
            let engine = self.inner.engine.lock().unwrap().clone();
            if let Some(engine) = engine {
                if let Err(err) = engine.network_changed().await {
                    tracing::debug!("in-process mesh network_changed: {err}");
                }
            }
        }
    }

    /// Returns a live telemetry snapshot (cached or forced fresh).
    pub async fn telemetry_snapshot(&self, fresh: bool) -> MeshTelemetrySnapshot {
        if let Some(overridden) = self.inner.override_snapshot.lock().unwrap().clone() {
            return overridden;
        }
        #[cfg(windows)]
        {
            let engine = self.inner.engine.lock().unwrap().clone();
            if let Some(engine) = engine {
                let res = if fresh {
                    engine.fresh_snapshot().await
                } else {
                    engine.snapshot().await
                };
                match res {
                    Ok(snap) => return MeshTelemetrySnapshot::from(snap),
                    Err(err) => {
                        tracing::debug!("in-process mesh telemetry unavailable: {err}");
                    }
                }
            }
        }
        #[cfg(not(windows))]
        let _ = fresh;
        MeshTelemetrySnapshot::default()
    }

    /// Injects a synthetic telemetry snapshot for deterministic routing tests.
    pub fn set_test_snapshot(&self, snapshot: Option<MeshTelemetrySnapshot>) {
        *self.inner.override_snapshot.lock().unwrap() = snapshot;
    }
}

/// Collect sorted non-link-local IPv4/IPv6 addresses on physical (non-virtual/non-tunnel)
/// network adapters.
pub fn physical_network_ips(mesh: Option<&MeshConfig>) -> Vec<String> {
    use network_interface::{NetworkInterface, NetworkInterfaceConfig};
    use std::net::IpAddr;

    let assigned = crate::host_probe::assigned_ipv4(mesh);
    let mut ips = Vec::new();
    for adapter in NetworkInterface::show().unwrap_or_default() {
        if adapter.internal || !crate::host_probe::physical_adapter(&adapter.name) {
            continue;
        }
        let is_tunnel_or_proxy = adapter.addr.iter().any(|addr| {
            matches!(addr.ip(), IpAddr::V4(v) if assigned == Some(v)
                || crate::proxy_bypass::proxy_ip(v))
        });
        if is_tunnel_or_proxy {
            continue;
        }
        for addr in adapter.addr {
            match addr.ip() {
                IpAddr::V4(v)
                    if !v.is_loopback()
                        && !v.is_link_local()
                        && !v.is_unspecified()
                        && !v.is_multicast()
                        && !v.is_broadcast()
                        && !crate::proxy_bypass::proxy_ip(v) =>
                {
                    ips.push(v.to_string());
                }
                IpAddr::V6(v) if v.segments()[0] & 0xe000 == 0x2000 => {
                    ips.push(v.to_string());
                }
                _ => {}
            }
        }
    }
    ips.sort();
    ips.dedup();
    ips
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn normalized_relays_sorts_by_priority_and_rejects_unsupported_schemes() -> Result<()> {
        let relay = |url: &str, priority: u16| RelayNodeConfig {
            url: url.into(),
            priority,
            ..Default::default()
        };
        let mesh = MeshConfig {
            network_name: "moondrop-net".into(),
            network_secret: "secret-key".into(),
            assigned_ipv4: Some("10.126.1.3/24".into()),
            relays: vec![relay("tcp://backup.invalid:11010", 20)],
            stun_udp: vec![],
            stun_tcp: vec![],
            stun_ipv6: vec![],
            account_shared_secret: "never-leaked".into(),
        };
        let mut cfg = DaemonConfig {
            mesh_relays_override: vec![
                relay("tcp://second.invalid:11010", 10),
                relay("udp://first.invalid:11010", 1),
            ],
            ..Default::default()
        };
        let list = normalized_relays(&mesh, &cfg)?;
        assert_eq!(
            list,
            vec![
                (1, "udp://first.invalid:11010".into()),
                (10, "tcp://second.invalid:11010".into()),
            ]
        );

        #[cfg(windows)]
        {
            cfg.mesh_force_bgp_relay = true;
            cfg.allow_cloud_relay_emergency = true;
            cfg.mesh_enable_kcp_proxy = true;
            cfg.mesh_enable_udp_fec = true;
            let udp = build_desired_config(&mesh, &cfg)?;
            assert!(udp.force_bgp_relay && udp.enable_udp_fec && udp.enable_kcp_proxy);
            assert_eq!(
                udp.transport_mode,
                moondrop_mesh::MeshTransportMode::UdpPreferred
            );
            cfg.mesh_transport_mode = moondrop_core::config::MeshTransportMode::TcpBgpAntiThrottle;
            cfg.allow_cloud_relay_emergency = false;
            let tcp = build_desired_config(&mesh, &cfg)?;
            assert_eq!(
                tcp.transport_mode,
                moondrop_mesh::MeshTransportMode::TcpBgpAntiThrottle
            );
            assert!(!tcp.force_bgp_relay && !tcp.enable_udp_fec && !tcp.enable_kcp_proxy);
            cfg.allow_cloud_relay_emergency = true;
            cfg.mesh_relays_override.clear();
            let mut no_relays = mesh.clone();
            no_relays.relays.clear();
            assert!(!build_desired_config(&no_relays, &cfg)?.force_bgp_relay);
        }
        cfg.mesh_relays_override = vec![relay("ws://bad.invalid:80", 1)];
        assert!(normalized_relays(&mesh, &cfg).is_err());
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn converts_mesh_snapshot_into_daemon_telemetry() {
        let mut peers = std::collections::BTreeMap::new();
        peers.insert(
            Ipv4Addr::new(10, 126, 1, 2),
            moondrop_mesh::MeshPeerRoute {
                peer_id: 22,
                kind: MeshRouteKind::DirectP2p,
                nat_type: Some("FullCone".into()),
                lat_ms: Some(12.5),
                loss_pct: Some(0.2),
                ..Default::default()
            },
        );
        peers.insert(
            Ipv4Addr::new(10, 126, 1, 4),
            moondrop_mesh::MeshPeerRoute {
                peer_id: 44,
                kind: MeshRouteKind::Relayed,
                nat_type: Some("Symmetric".into()),
                lat_ms: Some(88.0),
                loss_pct: Some(1.5),
                ..Default::default()
            },
        );
        let raw = MeshSnapshot {
            generation: 1,
            state: moondrop_mesh::MeshState::Ready,
            local_peer_id: Some(11),
            local_ipv4: Some(Ipv4Addr::new(10, 126, 1, 3)),
            local_nat_type: Some("PortRestricted".into()),
            remote_peer_count: 2,
            peers_by_ipv4: peers,
        };
        let mapped = MeshTelemetrySnapshot::from(raw);
        assert!(mapped.saw_local_row);
        assert_eq!(mapped.local_ipv4.as_deref(), Some("10.126.1.3"));
        assert_eq!(mapped.local_nat_type.as_deref(), Some("PortRestricted"));
        assert_eq!(mapped.remote_peer_count, 2);
        assert_eq!(
            mapped.peers_by_ipv4["10.126.1.2"],
            PeerTunnelState::DirectP2p
        );
        assert_eq!(mapped.peers_by_ipv4["10.126.1.4"], PeerTunnelState::Relayed);
        assert_eq!(mapped.peer_telemetry["10.126.1.2"].lat_ms, Some(12.5));
        assert!(!mapped.peer_telemetry["10.126.1.2"].relayed);
        assert!(mapped.peer_telemetry["10.126.1.4"].relayed);
    }

    #[tokio::test]
    async fn mesh_manager_syncs_in_memory_and_zeroizes_on_stop() -> Result<()> {
        let mgr = MeshManager::new(false);
        let mesh = MeshConfig {
            network_name: "moondrop-test".into(),
            network_secret: "secret".into(),
            assigned_ipv4: Some("10.126.1.5/24".into()),
            relays: vec![RelayNodeConfig {
                url: "udp://111.229.111.14:11010".into(),
                priority: 1,
                ..Default::default()
            }],
            stun_udp: vec!["stun-udp.example.com:3478".into()],
            stun_tcp: vec!["stun-tcp.example.com:3478".into()],
            stun_ipv6: vec!["stun-v6.example.com:3478".into()],
            account_shared_secret: String::new(),
        };
        let mut cfg = DaemonConfig::default();
        mgr.sync_config(&mesh, &cfg).await?;
        let summary = mgr.desired_summary().expect("desired summary present");
        assert_eq!(summary.network_name, "moondrop-test");
        assert_eq!(summary.assigned_ipv4.as_deref(), Some("10.126.1.5/24"));
        assert!(summary.allow_cloud_relay_emergency);
        assert_eq!(summary.stun_udp, vec!["stun-udp.example.com:3478"]);
        assert_eq!(summary.stun_tcp, vec!["stun-tcp.example.com:3478"]);
        assert_eq!(summary.stun_ipv6, vec!["stun-v6.example.com:3478"]);

        // M-06: non-empty daemon STUN overrides take precedence over coord MeshConfig STUN lists.
        cfg.mesh_stun_udp_override = vec!["override-udp.example.com:3478".into()];
        cfg.mesh_stun_tcp_override = vec!["override-tcp.example.com:3478".into()];
        cfg.mesh_stun_ipv6_override = vec!["[240e:c2:1800:16:4000::13]:3478".into()];
        #[cfg(windows)]
        {
            let desired = build_desired_config(&mesh, &cfg)?;
            assert_eq!(desired.stun_udp, vec!["override-udp.example.com:3478"]);
            assert_eq!(desired.stun_tcp, vec!["override-tcp.example.com:3478"]);
            assert_eq!(desired.stun_ipv6, vec!["[240e:c2:1800:16:4000::13]:3478"]);
        }
        mgr.sync_config(&mesh, &cfg).await?;
        let overridden = mgr.desired_summary().expect("overridden summary present");
        assert_eq!(overridden.stun_udp, vec!["override-udp.example.com:3478"]);
        assert_eq!(overridden.stun_tcp, vec!["override-tcp.example.com:3478"]);
        assert_eq!(
            overridden.stun_ipv6,
            vec!["[240e:c2:1800:16:4000::13]:3478"]
        );

        mgr.stop_and_zeroize().await;
        assert!(mgr.desired_summary().is_none());
        Ok(())
    }
}
