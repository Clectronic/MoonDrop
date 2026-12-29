//! Temporary signaling routes. Never adopt or remove an existing user route.
use crate::state::AppState;
use network_interface::{NetworkInterface, NetworkInterfaceConfig};
use std::net::Ipv4Addr;

pub(crate) fn proxy_ip(ip: Ipv4Addr) -> bool {
    matches!(ip.octets(), [198, 18 | 19, ..])
}

fn proxy_adapter(interfaces: &[NetworkInterface]) -> Option<String> {
    for adapter in interfaces.iter().filter(|a| !a.internal) {
        for addr in &adapter.addr {
            if let std::net::IpAddr::V4(ip) = addr.ip() {
                if proxy_ip(ip) {
                    return Some(format!("{} ({ip})", adapter.name));
                }
            }
        }
    }
    None
}

pub fn detect_proxy_tun() -> Option<String> {
    proxy_adapter(&NetworkInterface::show().ok()?)
}

pub(crate) fn parse_public_ipv4(raw: &str) -> Option<Ipv4Addr> {
    raw.trim().parse::<Ipv4Addr>().ok()
}

impl AppState {
    pub async fn sync_proxy_bypass(&self) {
        #[cfg(windows)]
        {
            let routes = self.proxy_routes.clone();
            let stop = self.stop.clone();
            let cfg = self.config();
            let snap = self.snapshot();
            // Without the proxy TUN there is nothing to bypass: skip STUN DNS
            // lookups entirely (they cost seconds per round) and only run the
            // route sync below so routes we created earlier are released.
            let tun_up = cfg.bypass_proxy_tun
                && tokio::task::spawn_blocking(detect_proxy_tun)
                    .await
                    .ok()
                    .flatten()
                    .is_some();
            let (stun_v4, stun_v6, mesh_snap) = if tun_up
                && routes::has_public_endpoint(
                    &cfg,
                    snap.mesh_config.as_ref(),
                    &snap.cached_devices,
                ) {
                tokio::join!(
                    routes::cached_stun_ipv4s(),
                    routes::cached_stun_ipv6s(),
                    self.mesh.telemetry_snapshot(false),
                )
            } else {
                (
                    std::collections::BTreeSet::new(),
                    std::collections::BTreeSet::new(),
                    crate::mesh_mgr::MeshTelemetrySnapshot::default(),
                )
            };
            let local_public = self.local_public_ipv4();
            let targets_v4 = routes::bypass_routes_v4(
                &cfg,
                snap.mesh_config.as_ref(),
                &snap.cached_devices,
                &stun_v4,
                local_public,
                &mesh_snap,
            );
            let targets_v6 = routes::bypass_ipv6s(
                &cfg,
                snap.mesh_config.as_ref(),
                &snap.cached_devices,
                &stun_v6,
            );
            let _ = tokio::task::spawn_blocking(move || {
                routes.sync(targets_v4, targets_v6, &stop);
            })
            .await;
        }
    }
}

#[cfg(windows)]
pub(crate) use routes::ProxyRouteBypass;

#[cfg(any(windows, test))]
mod routes {
    use super::{parse_public_ipv4, proxy_ip};
    use moondrop_core::{
        config::DaemonConfig,
        protocol::{DeviceSummary, MeshConfig},
    };
    use std::{
        collections::{BTreeMap, BTreeSet},
        net::{Ipv4Addr, Ipv6Addr},
        time::{Duration, Instant},
    };

    #[cfg(windows)]
    use super::{NetworkInterface, NetworkInterfaceConfig};

    // STUN host names used to be resolved serially with a 2s timeout each, which
    // could stall startup and every heartbeat for up to 16s. Resolve them
    // concurrently under one shared deadline, keep serving the last successful
    // answer, and back off briefly after a failed round.
    #[cfg(windows)]
    const STUN_RESOLVE_BUDGET: Duration = Duration::from_secs(3);
    const STUN_CACHE_TTL: Duration = Duration::from_secs(600);
    const STUN_FAILURE_BACKOFF: Duration = Duration::from_secs(30);

    fn valid(ip: Ipv4Addr) -> bool {
        !ip.is_unspecified()
            && !ip.is_loopback()
            && !ip.is_multicast()
            && !ip.is_broadcast()
            && !ip.is_link_local()
            && !proxy_ip(ip)
    }

    fn valid_global_v6(ip: Ipv6Addr) -> bool {
        ip.segments()[0] & 0xe000 == 0x2000
    }

    fn valid_v6_gateway(ip: Ipv6Addr) -> bool {
        !ip.is_unspecified() && !ip.is_loopback() && !ip.is_multicast()
    }

    struct StunCache<T> {
        last_success: Option<(Instant, BTreeSet<T>)>,
        retry_after: Option<Instant>,
    }

    impl<T> StunCache<T> {
        const fn new() -> Self {
            Self {
                last_success: None,
                retry_after: None,
            }
        }
    }

    impl<T: Clone + Ord> StunCache<T> {
        /// Cached answer that makes a fresh lookup unnecessary right now.
        fn reusable(&self, now: Instant) -> Option<BTreeSet<T>> {
            if let Some((at, ips)) = &self.last_success {
                if !ips.is_empty() && now.saturating_duration_since(*at) < STUN_CACHE_TTL {
                    return Some(ips.clone());
                }
            }
            // Backoff window after a failed round: never pay for another
            // deadline-bound attempt on every heartbeat.
            self.retry_after.filter(|at| now < *at).map(|_| {
                self.last_success
                    .as_ref()
                    .map(|(_, ips)| ips.clone())
                    .unwrap_or_default()
            })
        }

        fn record(&mut self, resolved: BTreeSet<T>, now: Instant) -> BTreeSet<T> {
            if resolved.is_empty() {
                self.retry_after = Some(now + STUN_FAILURE_BACKOFF);
                return self
                    .last_success
                    .as_ref()
                    .map(|(_, ips)| ips.clone())
                    .unwrap_or_default();
            }
            self.retry_after = None;
            self.last_success = Some((now, resolved.clone()));
            resolved
        }
    }

    async fn lookup_cached<T, F, Fut>(
        slot: &tokio::sync::Mutex<StunCache<T>>,
        now: Instant,
        lookup: F,
    ) -> BTreeSet<T>
    where
        T: Clone + Ord,
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = BTreeSet<T>>,
    {
        let mut guard = slot.lock().await;
        if let Some(cached) = guard.reusable(now) {
            return cached;
        }
        let resolved = lookup().await;
        guard.record(resolved, now)
    }

    #[cfg(windows)]
    async fn resolve_concurrently<T, F>(servers: &[&str], map: F) -> BTreeSet<T>
    where
        T: Ord + Send + 'static,
        F: Fn(std::net::IpAddr) -> Option<T> + Copy + Send + 'static,
    {
        let deadline = tokio::time::Instant::now() + STUN_RESOLVE_BUDGET;
        let mut tasks = tokio::task::JoinSet::new();
        for &server in servers {
            let server = server.to_owned();
            tasks.spawn(async move {
                let mut found = BTreeSet::new();
                if let Ok(Ok(addrs)) =
                    tokio::time::timeout_at(deadline, tokio::net::lookup_host(server)).await
                {
                    for addr in addrs {
                        if let Some(value) = map(addr.ip().to_canonical()) {
                            found.insert(value);
                        }
                    }
                }
                found
            });
        }
        let mut resolved = BTreeSet::new();
        while let Some(joined) = tasks.join_next().await {
            if let Ok(found) = joined {
                resolved.extend(found);
            }
        }
        resolved
    }

    #[cfg(windows)]
    pub(super) async fn cached_stun_ipv4s() -> BTreeSet<Ipv4Addr> {
        static CACHE: tokio::sync::Mutex<StunCache<Ipv4Addr>> =
            tokio::sync::Mutex::const_new(StunCache::new());
        lookup_cached(&CACHE, Instant::now(), resolve_stun_ipv4s).await
    }

    #[cfg(windows)]
    async fn resolve_stun_ipv4s() -> BTreeSet<Ipv4Addr> {
        let servers: Vec<&str> = crate::mesh_mgr::DOMESTIC_STUN_SERVERS
            .iter()
            .chain(crate::mesh_mgr::TCP_STUN_SERVERS)
            .copied()
            .collect();
        resolve_concurrently(&servers, |ip| match ip {
            std::net::IpAddr::V4(v4) if valid(v4) && !v4.is_private() => Some(v4),
            _ => None,
        })
        .await
    }

    #[cfg(windows)]
    pub(super) async fn cached_stun_ipv6s() -> BTreeSet<Ipv6Addr> {
        static CACHE: tokio::sync::Mutex<StunCache<Ipv6Addr>> =
            tokio::sync::Mutex::const_new(StunCache::new());
        lookup_cached(&CACHE, Instant::now(), resolve_stun_ipv6s).await
    }

    #[cfg(windows)]
    async fn resolve_stun_ipv6s() -> BTreeSet<Ipv6Addr> {
        let mut resolved = BTreeSet::new();
        let mut hosts = Vec::new();
        for &server in crate::mesh_mgr::IPV6_STUN_SERVERS {
            match server.parse::<std::net::SocketAddrV6>() {
                Ok(sock) => {
                    if valid_global_v6(*sock.ip()) {
                        resolved.insert(*sock.ip());
                    }
                }
                Err(_) => hosts.push(server),
            }
        }
        resolved.extend(
            resolve_concurrently(&hosts, |ip| match ip {
                std::net::IpAddr::V6(v6) if valid_global_v6(v6) => Some(v6),
                _ => None,
            })
            .await,
        );
        resolved
    }

    pub(super) fn has_public_endpoint(
        cfg: &DaemonConfig,
        mesh: Option<&MeshConfig>,
        peers: &[DeviceSummary],
    ) -> bool {
        let non_local_url = cfg
            .coord_urls
            .iter()
            .chain(crate::mesh_mgr::relays(mesh, cfg).iter().map(|r| &r.url))
            .filter_map(|raw| reqwest::Url::parse(raw.trim()).ok())
            .filter_map(|url| url.host_str().map(str::to_owned))
            .any(|host| {
                let h = host.trim_matches(['[', ']']);
                if h.eq_ignore_ascii_case("localhost") {
                    return false;
                }
                match h.parse::<std::net::IpAddr>() {
                    Ok(std::net::IpAddr::V4(v4)) => valid(v4) && !v4.is_private(),
                    Ok(std::net::IpAddr::V6(v6)) => valid_global_v6(v6),
                    Err(_) => !h.is_empty(),
                }
            });
        if non_local_url {
            return true;
        }
        peers.iter().filter(|d| d.online).any(|peer| {
            peer.public_ipv4
                .as_deref()
                .and_then(parse_public_ipv4)
                .is_some_and(|ip| valid(ip) && !ip.is_private())
                || peer.ipv6_addrs.iter().any(|raw| {
                    raw.split('/')
                        .next()
                        .unwrap_or("")
                        .trim()
                        .trim_matches(['[', ']'])
                        .parse::<Ipv6Addr>()
                        .is_ok_and(valid_global_v6)
                })
        })
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
    pub(super) struct RouteTargetV4 {
        pub dest: Ipv4Addr,
        pub prefix: u8,
    }

    impl RouteTargetV4 {
        pub(super) const fn host(ip: Ipv4Addr) -> Self {
            Self {
                dest: ip,
                prefix: 32,
            }
        }

        pub(super) const fn slash16(ip: Ipv4Addr) -> Self {
            let o = ip.octets();
            Self {
                dest: Ipv4Addr::new(o[0], o[1], 0, 0),
                prefix: 16,
            }
        }

        pub(super) const fn mask(self) -> Ipv4Addr {
            match self.prefix {
                16 => Ipv4Addr::new(255, 255, 0, 0),
                _ => Ipv4Addr::new(255, 255, 255, 255),
            }
        }

        pub(super) fn contains(self, ip: Ipv4Addr) -> bool {
            let a = self.dest.octets();
            let b = ip.octets();
            match self.prefix {
                16 => a[0] == b[0] && a[1] == b[1],
                _ => a == b,
            }
        }
    }

    fn peer_needs_cgnat_slash16(
        peer: &DeviceSummary,
        mesh_snap: &crate::mesh_mgr::MeshTelemetrySnapshot,
    ) -> bool {
        let tunnel_ip = peer
            .mesh_ip
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(&peer.mesh_ipv4)
            .split('/')
            .next()
            .unwrap_or_default()
            .trim();
        if tunnel_ip.is_empty() {
            return false;
        }
        let is_relayed = mesh_snap.peers_by_ipv4.get(tunnel_ip)
            == Some(&crate::mesh_mgr::PeerTunnelState::Relayed);
        let is_symmetric = mesh_snap
            .peer_nat_types
            .get(tunnel_ip)
            .is_some_and(|nat| nat.to_ascii_lowercase().contains("sym"));
        is_relayed || is_symmetric
    }

    pub(super) fn bypass_routes_v4(
        cfg: &DaemonConfig,
        mesh: Option<&MeshConfig>,
        peers: &[DeviceSummary],
        stun_ips: &BTreeSet<Ipv4Addr>,
        local_public: Option<Ipv4Addr>,
        mesh_snap: &crate::mesh_mgr::MeshTelemetrySnapshot,
    ) -> BTreeSet<RouteTargetV4> {
        let base_hosts = bypass_ips(cfg, mesh, peers, stun_ips, local_public);
        if base_hosts.is_empty() {
            return BTreeSet::new();
        }
        let mut routes: BTreeSet<RouteTargetV4> =
            base_hosts.into_iter().map(RouteTargetV4::host).collect();
        // Collect infra IPs (coord + relays) so a peer's CGNAT /16 never overlaps a
        // cloud/VPS /16 that could also host the user's proxy node.
        let infra_ips: Vec<Ipv4Addr> = cfg
            .coord_urls
            .iter()
            .chain(crate::mesh_mgr::relays(mesh, cfg).iter().map(|r| &r.url))
            .filter_map(|url| {
                reqwest::Url::parse(url)
                    .ok()?
                    .host_str()?
                    .parse::<Ipv4Addr>()
                    .ok()
            })
            .filter(|&ip| valid(ip) && !ip.is_private())
            .collect();
        for peer in peers.iter().filter(|d| d.online) {
            let Some(ip) = peer.public_ipv4.as_deref().and_then(parse_public_ipv4) else {
                continue;
            };
            if !valid(ip) || ip.is_private() || Some(ip) == local_public {
                continue;
            }
            if !peer_needs_cgnat_slash16(peer, mesh_snap) {
                continue;
            }
            let net16 = RouteTargetV4::slash16(ip);
            let overlaps_local = local_public.is_some_and(|own| net16.contains(own));
            let overlaps_infra = infra_ips.iter().any(|&infra| net16.contains(infra));
            if !overlaps_local && !overlaps_infra {
                routes.insert(net16);
            }
        }
        routes
    }

    pub(super) fn bypass_ips(
        cfg: &DaemonConfig,
        mesh: Option<&MeshConfig>,
        peers: &[DeviceSummary],
        stun_ips: &BTreeSet<Ipv4Addr>,
        local_public: Option<Ipv4Addr>,
    ) -> BTreeSet<Ipv4Addr> {
        if !cfg.bypass_proxy_tun {
            return BTreeSet::new();
        }
        let mut ips: BTreeSet<Ipv4Addr> = cfg
            .coord_urls
            .iter()
            .chain(crate::mesh_mgr::relays(mesh, cfg).iter().map(|r| &r.url))
            .filter_map(|url| {
                reqwest::Url::parse(url)
                    .ok()?
                    .host_str()?
                    .parse::<Ipv4Addr>()
                    .ok()
            })
            .filter(|&ip| valid(ip) && !ip.is_private())
            .collect();
        for peer in peers.iter().filter(|d| d.online) {
            if let Some(ip) = peer.public_ipv4.as_deref().and_then(parse_public_ipv4) {
                // A peer behind our own NAT advertises our own egress /32;
                // bypassing it would hijack traffic to our public address. Only
                // this peer-derived copy is skipped: coord/relay/STUN entries
                // above stay, and an unknown local egress changes nothing.
                if valid(ip) && !ip.is_private() && Some(ip) != local_public {
                    ips.insert(ip);
                }
            }
        }
        if has_public_endpoint(cfg, mesh, peers) {
            for &ip in stun_ips {
                if valid(ip) && !ip.is_private() {
                    ips.insert(ip);
                }
            }
        }
        ips
    }

    pub(super) fn bypass_ipv6s(
        cfg: &DaemonConfig,
        mesh: Option<&MeshConfig>,
        peers: &[DeviceSummary],
        stun_ips: &BTreeSet<Ipv6Addr>,
    ) -> BTreeSet<Ipv6Addr> {
        if !cfg.bypass_proxy_tun {
            return BTreeSet::new();
        }
        let mut ips: BTreeSet<Ipv6Addr> = cfg
            .coord_urls
            .iter()
            .chain(crate::mesh_mgr::relays(mesh, cfg).iter().map(|r| &r.url))
            .filter_map(|url| {
                reqwest::Url::parse(url)
                    .ok()?
                    .host_str()?
                    .trim_matches(['[', ']'])
                    .parse::<Ipv6Addr>()
                    .ok()
            })
            .filter(|&ip| valid_global_v6(ip))
            .collect();
        for peer in peers.iter().filter(|d| d.online) {
            for raw in &peer.ipv6_addrs {
                if let Ok(ip) = raw
                    .split('/')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .trim_matches(['[', ']'])
                    .parse::<Ipv6Addr>()
                {
                    if valid_global_v6(ip) {
                        ips.insert(ip);
                    }
                }
            }
        }
        if has_public_endpoint(cfg, mesh, peers) {
            for &ip in stun_ips {
                if valid_global_v6(ip) {
                    ips.insert(ip);
                }
            }
        }
        ips
    }

    type RouteEntryV4 = (Option<Ipv4Addr>, Option<Ipv4Addr>);

    #[derive(Default)]
    struct Table {
        /// `(if_idx, gateway_ip, local_iface_ip)` of the lowest-metric physical default route.
        gateway: Option<(u32, Ipv4Addr, Ipv4Addr)>,
        /// Active `/32` and `/16` routes mapped to `(gateway, interface_ip)`.
        /// `gateway == None` denotes an on-link route.
        hosts: BTreeMap<RouteTargetV4, BTreeSet<RouteEntryV4>>,
    }

    // Active routes have five columns in both English and Chinese. Persistent
    // defaults have only four and must never be selected as a live interface.
    fn parse_table(text: &str, physical: &BTreeMap<Ipv4Addr, u32>) -> Table {
        let mut table = Table::default();
        let mut best = None;
        for line in text.lines() {
            let mut fields = line.split_whitespace();
            let (Some(dest), Some(mask), Some(next), Some(local), Some(cost)) = (
                fields.next(),
                fields.next(),
                fields.next(),
                fields.next(),
                fields.next(),
            ) else {
                continue;
            };
            if let Some(prefix) = match mask {
                "255.255.255.255" => Some(32u8),
                "255.255.0.0" => Some(16u8),
                _ => None,
            } {
                if let Ok(ip) = dest.parse::<Ipv4Addr>() {
                    table
                        .hosts
                        .entry(RouteTargetV4 { dest: ip, prefix })
                        .or_default()
                        .insert((next.parse().ok(), local.parse().ok()));
                }
            }
            if dest != "0.0.0.0" || mask != "0.0.0.0" {
                continue;
            }
            let (Ok(gw), Ok(iface), Ok(metric)) = (
                next.parse::<Ipv4Addr>(),
                local.parse::<Ipv4Addr>(),
                cost.parse::<u32>(),
            ) else {
                continue;
            };
            if let Some(&if_idx) = physical.get(&iface) {
                if valid(gw) && valid(iface) && best.is_none_or(|prev| metric < prev) {
                    best = Some(metric);
                    table.gateway = Some((if_idx, gw, iface));
                }
            }
        }
        table
    }

    #[derive(Default)]
    struct OwnedRoutes(BTreeMap<RouteTargetV4, (u32, Ipv4Addr, Ipv4Addr)>);

    impl OwnedRoutes {
        fn reconcile(
            &mut self,
            targets: &BTreeSet<RouteTargetV4>,
            mut table: Table,
            mut change: impl FnMut(&str, RouteTargetV4, Option<u32>, Ipv4Addr) -> bool,
        ) {
            self.0.retain(|&target, &mut (if_idx, gw, iface)| {
                // Windows can discard a temporary route on adapter reset or bind it
                // onto the proxy TUN if `IF` was missing. Forget missing routes rather
                // than deleting an unrelated owner's route.
                if table.gateway.is_some()
                    && !table
                        .hosts
                        .get(&target)
                        .is_some_and(|h| h.contains(&(Some(gw), Some(iface))))
                {
                    return false;
                }
                if targets.contains(&target) && table.gateway == Some((if_idx, gw, iface)) {
                    return true;
                }
                if !change("delete", target, Some(if_idx), gw) {
                    return true;
                }
                if let Some(hosts) = table.hosts.get_mut(&target) {
                    hosts.remove(&(Some(gw), Some(iface)));
                }
                false
            });
            if let Some((if_idx, gw, iface)) = table.gateway {
                for &target in targets {
                    // Self-heal broken routes previously bound to the proxy TUN
                    // (`198.18.0.0/15`, e.g. from older versions without `IF <idx>`)
                    // while leaving legitimate non-proxy user routes untouched.
                    if let Some(existing) = table.hosts.get_mut(&target) {
                        let bad_gws: Vec<(Ipv4Addr, Ipv4Addr)> = existing
                            .iter()
                            .filter_map(|&(g, i)| match (g, i) {
                                (Some(bad_gw), Some(bad_iface)) if proxy_ip(bad_iface) => {
                                    Some((bad_gw, bad_iface))
                                }
                                _ => None,
                            })
                            .collect();
                        for (bad_gw, bad_iface) in bad_gws {
                            if change("delete", target, None, bad_gw) {
                                existing.remove(&(Some(bad_gw), Some(bad_iface)));
                            }
                        }
                    }
                    if !self.0.contains_key(&target)
                        && table.hosts.get(&target).is_none_or(BTreeSet::is_empty)
                        && change("add", target, Some(if_idx), gw)
                    {
                        self.0.insert(target, (if_idx, gw, iface));
                    }
                }
            }
        }
    }

    #[derive(Default)]
    struct TableV6 {
        gateway: Option<(u32, Ipv6Addr)>,
        // None gateway denotes an on-link host route, which must also be left alone.
        hosts: BTreeMap<Ipv6Addr, BTreeSet<(u32, Option<Ipv6Addr>)>>,
    }

    // Parse `netsh interface ipv6 show route` output (identical 6-column layout in both
    // English and Chinese Windows: Publish Type Met Prefix Idx Gateway/Interface).
    fn parse_v6_table(text: &str, physical_indices: &BTreeSet<u32>) -> TableV6 {
        let mut table = TableV6::default();
        let mut best: Option<u32> = None;
        for line in text.lines() {
            let mut fields = line.split_whitespace();
            let (Some(_publish), Some(_kind), Some(met), Some(prefix), Some(idx), Some(next)) = (
                fields.next(),
                fields.next(),
                fields.next(),
                fields.next(),
                fields.next(),
                fields.next(),
            ) else {
                continue;
            };
            let (Ok(metric), Ok(if_idx)) = (met.parse::<u32>(), idx.parse::<u32>()) else {
                continue;
            };
            if let Some(host_str) = prefix.strip_suffix("/128") {
                if let Ok(ip) = host_str.parse::<Ipv6Addr>() {
                    let gw = next.parse::<Ipv6Addr>().ok();
                    table.hosts.entry(ip).or_default().insert((if_idx, gw));
                }
            }
            if prefix != "::/0" {
                continue;
            }
            let Ok(gw) = next.parse::<Ipv6Addr>() else {
                continue;
            };
            if valid_v6_gateway(gw)
                && physical_indices.contains(&if_idx)
                && best.is_none_or(|prev| metric < prev)
            {
                best = Some(metric);
                table.gateway = Some((if_idx, gw));
            }
        }
        table
    }

    #[derive(Default)]
    struct OwnedV6Routes(BTreeMap<Ipv6Addr, (u32, Ipv6Addr)>);

    impl OwnedV6Routes {
        fn reconcile(
            &mut self,
            targets: &BTreeSet<Ipv6Addr>,
            mut table: TableV6,
            mut change: impl FnMut(&str, Ipv6Addr, u32, Ipv6Addr) -> bool,
        ) {
            self.0.retain(|&ip, &mut (if_idx, gw)| {
                if table.gateway.is_some()
                    && !table
                        .hosts
                        .get(&ip)
                        .is_some_and(|h| h.contains(&(if_idx, Some(gw))))
                {
                    return false;
                }
                if targets.contains(&ip) && table.gateway == Some((if_idx, gw)) {
                    return true;
                }
                if !change("delete", ip, if_idx, gw) {
                    return true;
                }
                if let Some(hosts) = table.hosts.get_mut(&ip) {
                    hosts.remove(&(if_idx, Some(gw)));
                }
                false
            });
            if let Some((if_idx, gw)) = table.gateway {
                for &ip in targets {
                    if !self.0.contains_key(&ip)
                        && table.hosts.get(&ip).is_none_or(BTreeSet::is_empty)
                        && change("add", ip, if_idx, gw)
                    {
                        self.0.insert(ip, (if_idx, gw));
                    }
                }
            }
        }
    }

    #[cfg(windows)]
    fn command() -> std::process::Command {
        use std::os::windows::process::CommandExt;
        let mut cmd = std::process::Command::new(
            std::path::PathBuf::from(
                std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into()),
            )
            .join("System32/route.exe"),
        );
        cmd.creation_flags(windows::Win32::System::Threading::CREATE_NO_WINDOW.0);
        cmd
    }

    #[cfg(windows)]
    fn netsh_command() -> std::process::Command {
        use std::os::windows::process::CommandExt;
        let mut cmd = std::process::Command::new(
            std::path::PathBuf::from(
                std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into()),
            )
            .join("System32/netsh.exe"),
        );
        cmd.creation_flags(windows::Win32::System::Threading::CREATE_NO_WINDOW.0);
        cmd
    }

    #[cfg(windows)]
    fn change_route(
        action: &str,
        target: RouteTargetV4,
        if_idx: Option<u32>,
        gw: Ipv4Addr,
    ) -> bool {
        let mut cmd = command();
        let dest = target.dest.to_string();
        let mask = target.mask().to_string();
        let gw_str = gw.to_string();
        // Always pass `IF <physical_if_idx>` when adding so Windows never attaches
        // the bypass route onto a metric-0 Clash/Mihomo TUN adapter (`198.18.0.1`).
        cmd.args([action, &dest, "mask", &mask, &gw_str]);
        if action == "add" {
            cmd.args(["metric", "1"]);
        }
        let idx_str;
        if let Some(idx) = if_idx {
            idx_str = idx.to_string();
            cmd.args(["IF", &idx_str]);
        }
        let ok = cmd.output().is_ok_and(|o| o.status.success());
        if !ok {
            tracing::warn!(
                "route {action} {}/{} via {gw} if {:?} failed; check permissions",
                target.dest,
                target.prefix,
                if_idx
            );
        }
        ok
    }

    #[cfg(windows)]
    fn change_v6_route(action: &str, ip: Ipv6Addr, if_idx: u32, gw: Ipv6Addr) -> bool {
        let mut cmd = netsh_command();
        cmd.args([
            "interface",
            "ipv6",
            action,
            "route",
            &format!("{ip}/128"),
            &format!("interface={if_idx}"),
            &format!("nexthop={gw}"),
            "store=active",
        ]);
        if action == "add" {
            cmd.arg("metric=1");
        }
        let ok = cmd.output().is_ok_and(|o| o.status.success());
        if !ok {
            tracing::warn!(
                "ipv6 route {action} {ip}/128 via {gw} if {if_idx} failed; check permissions"
            );
        }
        ok
    }

    #[cfg(windows)]
    #[derive(Default)]
    pub(crate) struct ProxyRouteBypass {
        owned: std::sync::Mutex<OwnedRoutes>,
        owned_v6: std::sync::Mutex<OwnedV6Routes>,
    }

    #[cfg(windows)]
    impl Drop for ProxyRouteBypass {
        fn drop(&mut self) {
            self.clear();
        }
    }

    #[cfg(windows)]
    impl ProxyRouteBypass {
        pub(crate) fn clear(&self) {
            self.owned
                .lock()
                .unwrap()
                .reconcile(&BTreeSet::new(), Table::default(), change_route);
            self.owned_v6.lock().unwrap().reconcile(
                &BTreeSet::new(),
                TableV6::default(),
                change_v6_route,
            );
        }

        pub(super) fn sync(
            &self,
            targets: BTreeSet<RouteTargetV4>,
            targets_v6: BTreeSet<Ipv6Addr>,
            stop: &tokio_util::sync::CancellationToken,
        ) {
            if targets.is_empty() && targets_v6.is_empty() {
                self.clear();
                return;
            }
            let Ok(interfaces) = NetworkInterface::show() else {
                return;
            };
            if super::proxy_adapter(&interfaces).is_none() {
                self.clear();
                return;
            }
            let physical_adapters: Vec<_> = interfaces
                .iter()
                .filter(|a| !a.internal && crate::host_probe::physical_adapter(&a.name))
                .collect();
            let physical: BTreeMap<Ipv4Addr, u32> = physical_adapters
                .iter()
                .flat_map(|a| {
                    let idx = a.index;
                    a.addr.iter().filter_map(move |addr| match addr.ip() {
                        std::net::IpAddr::V4(v) => Some((v, idx)),
                        _ => None,
                    })
                })
                .collect();
            if let Ok(output) = command().args(["print", "-4"]).output() {
                if output.status.success() {
                    let table = parse_table(&String::from_utf8_lossy(&output.stdout), &physical);
                    let mut owned = self.owned.lock().unwrap();
                    if !stop.is_cancelled() {
                        owned.reconcile(&targets, table, change_route);
                    }
                }
            }
            let physical_indices: BTreeSet<u32> =
                physical_adapters.iter().map(|a| a.index).collect();
            if let Ok(output) = netsh_command()
                .args(["interface", "ipv6", "show", "route"])
                .output()
            {
                if output.status.success() {
                    let table_v6 =
                        parse_v6_table(&String::from_utf8_lossy(&output.stdout), &physical_indices);
                    let mut owned_v6 = self.owned_v6.lock().unwrap();
                    if !stop.is_cancelled() {
                        owned_v6.reconcile(&targets_v6, table_v6, change_v6_route);
                    }
                }
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn english_and_chinese_windows_gateways() {
            let physical: BTreeMap<Ipv4Addr, u32> = [
                ("192.168.1.7".parse().unwrap(), 21),
                ("10.0.1.5".parse().unwrap(), 35),
                ("198.18.0.1".parse().unwrap(), 39),
            ]
            .into();
            for text in [
                "Active Routes:\n Network Destination Netmask Gateway Interface Metric
                 0.0.0.0  0.0.0.0  198.18.0.2 198.18.0.1 0
                 0.0.0.0  0.0.0.0  On-link 198.18.0.1 1
                 0.0.0.0  0.0.0.0  192.168.1.1 192.168.1.7 45
                 0.0.0.0  0.0.0.0  10.0.1.1 10.0.1.5 15
                 Persistent Routes:\n 0.0.0.0 0.0.0.0 172.16.0.1 1",
                "活动路由:\r\n 网络目标 网络掩码 网关 接口 跃点数
                 0.0.0.0  0.0.0.0  在链路上 198.18.0.1 0
                 0.0.0.0  0.0.0.0  198.19.0.1 10.0.1.5 1
                 0.0.0.0  0.0.0.0  192.168.1.1 198.18.0.1 2
                 0.0.0.0  0.0.0.0  172.23.16.1 172.23.16.2 3
                 0.0.0.0  0.0.0.0  10.0.1.1 10.0.1.5 15
                 0.0.0.0  0.0.0.0  192.168.1.1 192.168.1.7 45",
            ] {
                assert_eq!(
                    parse_table(text, &physical).gateway,
                    Some((35, Ipv4Addr::new(10, 0, 1, 1), Ipv4Addr::new(10, 0, 1, 5)))
                );
            }
            assert!(
                parse_table("0.0.0.0 0.0.0.0 198.18.0.2 198.18.0.1 0", &physical)
                    .gateway
                    .is_none()
            );
        }

        #[test]
        fn only_successful_new_host_routes_are_removed() {
            let mut cfg = DaemonConfig {
                coord_urls: [
                    "https://203.0.113.1:443",
                    "http://127.0.0.1:1234",
                    "https://198.18.1.2",
                    "https://203.0.113.2",
                ]
                .map(String::from)
                .into(),
                mesh_relays_override: vec![moondrop_core::config::RelayNodeConfig {
                    url: "udp://203.0.113.3:11010".into(),
                    ..Default::default()
                }],
                ..Default::default()
            };
            let targets: BTreeSet<RouteTargetV4> =
                bypass_ips(&cfg, None, &[], &BTreeSet::new(), None)
                    .into_iter()
                    .map(RouteTargetV4::host)
                    .collect();
            assert_eq!(targets.len(), 3);
            let physical: BTreeMap<Ipv4Addr, u32> = [("10.0.0.3".parse().unwrap(), 12)].into();
            let table = parse_table(
                "0.0.0.0 0.0.0.0 10.0.0.1 10.0.0.3 10\n203.0.113.1 255.255.255.255 10.0.0.1 10.0.0.3 1",
                &physical,
            );
            let mut routes = OwnedRoutes::default();
            let mut ops = vec![];
            let mut record =
                |action: &str, target: RouteTargetV4, if_idx: Option<u32>, _: Ipv4Addr| {
                    ops.push((action.to_owned(), target.dest.octets()[3], if_idx));
                    target.dest.octets()[3] != 2
                };
            routes.reconcile(&targets, table, &mut record);
            cfg.bypass_proxy_tun = false;
            let disabled = bypass_routes_v4(
                &cfg,
                None,
                &[],
                &BTreeSet::new(),
                None,
                &crate::mesh_mgr::MeshTelemetrySnapshot::default(),
            );
            assert!(disabled.is_empty());
            routes.reconcile(&disabled, Table::default(), &mut record);
            assert_eq!(
                ops,
                [
                    ("add".into(), 2, Some(12)),
                    ("add".into(), 3, Some(12)),
                    ("delete".into(), 3, Some(12))
                ]
            );
            assert!(routes.0.is_empty());
        }

        #[test]
        fn proxy_tun_bound_routes_are_self_healed_onto_physical_if_and_cgnat_slash16_added() {
            let cfg = DaemonConfig {
                bypass_proxy_tun: true,
                coord_urls: vec!["https://111.229.111.14:29880".into()],
                ..Default::default()
            };
            let mut shanghai = peer("sh", Some("116.234.37.62"), &[]);
            shanghai.mesh_ipv4 = "10.126.3.3/24".into();
            shanghai.mesh_ip = Some("10.126.3.3".into());
            let mut mesh_snap = crate::mesh_mgr::MeshTelemetrySnapshot::default();
            mesh_snap.peers_by_ipv4.insert(
                "10.126.3.3".into(),
                crate::mesh_mgr::PeerTunnelState::Relayed,
            );
            mesh_snap
                .peer_nat_types
                .insert("10.126.3.3".into(), "Symmetric".into());
            let targets = bypass_routes_v4(
                &cfg,
                None,
                std::slice::from_ref(&shanghai),
                &BTreeSet::new(),
                Some("182.130.217.65".parse().unwrap()),
                &mesh_snap,
            );
            assert!(targets.contains(&RouteTargetV4::host("111.229.111.14".parse().unwrap())));
            assert!(targets.contains(&RouteTargetV4::host("116.234.37.62".parse().unwrap())));
            assert!(targets.contains(&RouteTargetV4::slash16("116.234.96.161".parse().unwrap())));

            // Simulate the real Windows bug where older `route add` bound the route to 198.18.0.1.
            let physical: BTreeMap<Ipv4Addr, u32> = [("192.168.5.9".parse().unwrap(), 35)].into();
            let broken = "\
                0.0.0.0          0.0.0.0          198.18.0.2   198.18.0.1   0\n\
                0.0.0.0          0.0.0.0          192.168.5.1  192.168.5.9  30\n\
                111.229.111.14   255.255.255.255  192.168.5.1  198.18.0.1   1\n\
                116.234.37.62    255.255.255.255  192.168.5.1  198.18.0.1   1\n";
            let table = parse_table(broken, &physical);
            let mut owned = OwnedRoutes::default();
            let mut ops = Vec::new();
            owned.reconcile(&targets, table, |act, target, if_idx, gw| {
                ops.push((act.to_owned(), target, if_idx, gw));
                true
            });
            let gw: Ipv4Addr = "192.168.5.1".parse().unwrap();
            assert!(ops.contains(&(
                "delete".into(),
                RouteTargetV4::host("111.229.111.14".parse().unwrap()),
                None,
                gw
            )));
            assert!(ops.contains(&(
                "add".into(),
                RouteTargetV4::host("111.229.111.14".parse().unwrap()),
                Some(35),
                gw
            )));
            assert!(ops.contains(&(
                "add".into(),
                RouteTargetV4::slash16("116.234.0.0".parse().unwrap()),
                Some(35),
                gw
            )));
        }

        #[test]
        fn online_peer_public_ipv4_and_stun_ips_are_bypassed_and_pruned_when_offline() {
            let cfg = DaemonConfig {
                bypass_proxy_tun: true,
                coord_urls: vec!["https://111.229.111.14:29880".into()],
                ..Default::default()
            };
            let mut peer = DeviceSummary {
                policy_gen: 0,
                proof_pubkey_b64: None,
                capabilities: None,
                device_id: "p1".into(),
                name: "Laptop".into(),
                os: "windows".into(),
                cert_sha256: String::new(),
                mesh_ipv4: "10.126.1.2/24".into(),
                mesh_ip: Some("10.126.1.2".into()),
                public_ipv4: Some("110.191.95.118".into()),
                ipv6_addrs: vec![],
                lan_addrs: vec![],
                mac_addrs: vec![],
                transfer_port: 29876,
                session_state: moondrop_core::protocol::SessionState::Active,
                capture_online: true,
                capture_port: 47989,
                capture_busy: false,
                active_controller_device_id: None,
                active_controller_name: None,
                terminal_ready: true,
                allow_control: true,
                allow_file_drop: true,
                wol_enabled: false,
                online: true,
                last_seen: 0,
            };
            let stun: BTreeSet<Ipv4Addr> = ["111.206.174.2".parse().unwrap()].into();
            let active = bypass_ips(&cfg, None, std::slice::from_ref(&peer), &stun, None);
            assert!(active.contains(&"110.191.95.118".parse().unwrap()));
            assert!(active.contains(&"111.206.174.2".parse().unwrap()));
            peer.online = false;
            let offline = bypass_ips(&cfg, None, &[peer], &stun, None);
            assert!(!offline.contains(&"110.191.95.118".parse().unwrap()));
            assert!(offline.contains(&"111.206.174.2".parse().unwrap()));
        }

        #[test]
        fn gateway_change_migrates_only_our_route_and_recovers_from_adapter_reset() {
            let ip = RouteTargetV4::host(Ipv4Addr::new(203, 0, 113, 7));
            let first = Ipv4Addr::new(192, 168, 1, 1);
            let first_if = Ipv4Addr::new(192, 168, 1, 3);
            let next = Ipv4Addr::new(192, 168, 5, 1);
            let next_if = Ipv4Addr::new(192, 168, 5, 9);
            let mut routes = OwnedRoutes([(ip, (21, first, first_if))].into());
            let mut ops = Vec::new();
            let mut change = |action: &str, _: RouteTargetV4, idx: Option<u32>, gw| {
                ops.push((action.to_owned(), idx, gw));
                true
            };
            for hosts in [
                [(ip, [(Some(first), Some(first_if))].into())].into(),
                [(ip, [(Some(next), Some(next_if))].into())].into(),
                BTreeMap::new(),
            ] {
                routes.reconcile(
                    &[ip].into(),
                    Table {
                        gateway: Some((35, next, next_if)),
                        hosts,
                    },
                    &mut change,
                );
            }
            assert_eq!(
                ops,
                [
                    ("delete".into(), Some(21), first),
                    ("add".into(), Some(35), next),
                    ("add".into(), Some(35), next)
                ]
            );
        }

        #[test]
        fn ipv6_table_and_bypass_reconcile_english_and_chinese_netsh() {
            let physical: BTreeSet<u32> = [17, 20].into();
            let en = "\
Publish  Type      Met  Prefix                    Idx  Gateway/Interface Name
-------  --------  ---  ------------------------  ---  ------------------------
No       Manual    1    ::/0                       45  fe80::2
No       Manual    256  ::/0                       20  fe80::1
No       System    256  240e:476:1e08:c7::1/128    20  fe80::1
";
            let zh = "\
发布     类型      跃点 前缀                      索引 网关/接口名称
-------  --------  ---  ------------------------  ---  ------------------------
否       手动      16   ::/0                       17  fe80::94e0:4cff:fef9:5f47
否       系统      256  ::1/128                     1  Loopback Pseudo-Interface 1
";
            let t_en = parse_v6_table(en, &physical);
            assert_eq!(t_en.gateway, Some((20, "fe80::1".parse().unwrap())));
            let existing: Ipv6Addr = "240e:476:1e08:c7::1".parse().unwrap();
            let added: Ipv6Addr = "240e:476:1e08:c7::2".parse().unwrap();
            assert!(t_en.hosts.contains_key(&existing));

            let t_zh = parse_v6_table(zh, &physical);
            assert_eq!(
                t_zh.gateway,
                Some((17, "fe80::94e0:4cff:fef9:5f47".parse().unwrap()))
            );

            let mut owned = OwnedV6Routes::default();
            let mut ops = Vec::new();
            let mut record = |act: &str, ip: Ipv6Addr, idx: u32, gw: Ipv6Addr| {
                ops.push((act.to_owned(), ip, idx, gw));
                true
            };
            // Pre-existing host route is never touched; only `added` is added and later deleted.
            owned.reconcile(&[existing, added].into(), t_en, &mut record);
            owned.reconcile(&BTreeSet::new(), TableV6::default(), &mut record);
            let gw: Ipv6Addr = "fe80::1".parse().unwrap();
            assert_eq!(
                ops,
                [
                    ("add".into(), added, 20, gw),
                    ("delete".into(), added, 20, gw),
                ]
            );
            assert!(owned.0.is_empty());
        }

        #[test]
        fn bypass_ipv6s_collects_online_peer_global_v6_and_stun() {
            let mut cfg = DaemonConfig {
                bypass_proxy_tun: true,
                ..Default::default()
            };
            let mut peer = DeviceSummary {
                policy_gen: 0,
                proof_pubkey_b64: None,
                capabilities: None,
                device_id: "p1".into(),
                name: "Laptop".into(),
                os: "windows".into(),
                cert_sha256: String::new(),
                mesh_ipv4: "10.126.1.2/24".into(),
                mesh_ip: Some("10.126.1.2".into()),
                public_ipv4: None,
                ipv6_addrs: vec![
                    "240e:476:1e08:c7:a1cb:b24f:8264:7278".into(),
                    "fe80::1".into(),
                ],
                lan_addrs: vec![],
                mac_addrs: vec![],
                transfer_port: 29876,
                session_state: moondrop_core::protocol::SessionState::Active,
                capture_online: true,
                capture_port: 47989,
                capture_busy: false,
                active_controller_device_id: None,
                active_controller_name: None,
                terminal_ready: true,
                allow_control: true,
                allow_file_drop: true,
                wol_enabled: false,
                online: true,
                last_seen: 0,
            };
            let stun: BTreeSet<Ipv6Addr> = ["240e:c2:1800:16:4000::13".parse().unwrap()].into();
            let got = bypass_ipv6s(&cfg, None, std::slice::from_ref(&peer), &stun);
            assert!(got.contains(&"240e:476:1e08:c7:a1cb:b24f:8264:7278".parse().unwrap()));
            assert!(got.contains(&"240e:c2:1800:16:4000::13".parse().unwrap()));
            assert!(!got.contains(&"fe80::1".parse().unwrap()));
            peer.online = false;
            let offline = bypass_ipv6s(&cfg, None, std::slice::from_ref(&peer), &stun);
            assert!(!offline.contains(&"240e:476:1e08:c7:a1cb:b24f:8264:7278".parse().unwrap()));
            // No public coord/relay left: STUN is not a bypass target at all.
            assert!(offline.is_empty());
            cfg.coord_urls = vec!["https://coord.example.test".into()];
            let with_endpoint = bypass_ipv6s(&cfg, None, &[peer], &stun);
            assert!(
                !with_endpoint.contains(&"240e:476:1e08:c7:a1cb:b24f:8264:7278".parse().unwrap())
            );
            assert!(with_endpoint.contains(&"240e:c2:1800:16:4000::13".parse().unwrap()));
            assert_eq!(with_endpoint, stun);
        }

        fn peer(id: &str, public_ipv4: Option<&str>, ipv6: &[&str]) -> DeviceSummary {
            DeviceSummary {
                policy_gen: 0,
                proof_pubkey_b64: None,
                capabilities: None,
                device_id: id.into(),
                name: "Peer".into(),
                os: "windows".into(),
                cert_sha256: String::new(),
                mesh_ipv4: "10.126.1.2/24".into(),
                mesh_ip: Some("10.126.1.2".into()),
                public_ipv4: public_ipv4.map(str::to_owned),
                ipv6_addrs: ipv6.iter().map(|s| (*s).to_owned()).collect(),
                lan_addrs: vec![],
                mac_addrs: vec![],
                transfer_port: 29876,
                session_state: moondrop_core::protocol::SessionState::Active,
                capture_online: true,
                capture_port: 47989,
                capture_busy: false,
                active_controller_device_id: None,
                active_controller_name: None,
                terminal_ready: true,
                allow_control: true,
                allow_file_drop: true,
                wol_enabled: false,
                online: true,
                last_seen: 0,
            }
        }

        #[test]
        fn same_public_peer_route_is_skipped_but_explicit_sources_survive() {
            let own: Ipv4Addr = "110.191.95.118".parse().unwrap();
            let mut cfg = DaemonConfig {
                bypass_proxy_tun: true,
                coord_urls: vec!["https://111.229.111.14:29880".into()],
                ..Default::default()
            };
            let peer = peer("p1", Some("110.191.95.118"), &[]);
            let stun: BTreeSet<Ipv4Addr> = ["111.206.174.2".parse().unwrap()].into();
            // Unknown local egress: nothing changes.
            assert!(
                bypass_ips(&cfg, None, std::slice::from_ref(&peer), &stun, None).contains(&own)
            );
            // Same public /32 from a peer only: skipped, other sources stay.
            let same = bypass_ips(&cfg, None, std::slice::from_ref(&peer), &stun, Some(own));
            assert!(!same.contains(&own));
            assert!(same.contains(&"111.206.174.2".parse().unwrap()));
            assert!(same.contains(&"111.229.111.14".parse().unwrap()));
            // Explicit overlap through coord, STUN or relay keeps the same /32.
            cfg.coord_urls.push("https://110.191.95.118:443".into());
            assert!(
                bypass_ips(&cfg, None, std::slice::from_ref(&peer), &stun, Some(own))
                    .contains(&own)
            );
            cfg.coord_urls.pop();
            let stun_overlap: BTreeSet<Ipv4Addr> = [own, "111.206.174.2".parse().unwrap()].into();
            assert!(bypass_ips(
                &cfg,
                None,
                std::slice::from_ref(&peer),
                &stun_overlap,
                Some(own)
            )
            .contains(&own));
            cfg.mesh_relays_override = vec![moondrop_core::config::RelayNodeConfig {
                url: "udp://110.191.95.118:11010".into(),
                ..Default::default()
            }];
            assert!(bypass_ips(&cfg, None, &[peer], &stun, Some(own)).contains(&own));
        }

        #[test]
        fn changed_egress_peer_public_or_offline_peer_rewrites_targets() {
            let cfg = DaemonConfig {
                bypass_proxy_tun: true,
                coord_urls: vec!["https://111.229.111.14:29880".into()],
                ..Default::default()
            };
            let peer = peer("p1", Some("110.191.95.118"), &[]);
            let stun = BTreeSet::new();
            let own: Ipv4Addr = "110.191.95.118".parse().unwrap();
            let skipped = bypass_ips(&cfg, None, std::slice::from_ref(&peer), &stun, Some(own));
            assert!(!skipped.contains(&own));
            let moved_own: Ipv4Addr = "110.191.95.200".parse().unwrap();
            let kept = bypass_ips(
                &cfg,
                None,
                std::slice::from_ref(&peer),
                &stun,
                Some(moved_own),
            );
            assert!(kept.contains(&own));
            let mut relocated = peer;
            relocated.public_ipv4 = Some("203.0.113.9".into());
            let moved_peer = bypass_ips(
                &cfg,
                None,
                std::slice::from_ref(&relocated),
                &stun,
                Some(own),
            );
            assert!(!moved_peer.contains(&own));
            assert!(moved_peer.contains(&"203.0.113.9".parse().unwrap()));
            relocated.online = false;
            let offline = bypass_ips(&cfg, None, &[relocated], &stun, Some(own));
            assert!(!offline.contains(&"203.0.113.9".parse().unwrap()));
            assert!(offline.contains(&"111.229.111.14".parse().unwrap()));
        }

        #[tokio::test]
        async fn stun_lookup_cache_serves_last_success_and_backs_off_after_failure() {
            use std::sync::atomic::{AtomicUsize, Ordering};
            let slot = tokio::sync::Mutex::new(StunCache::<Ipv4Addr>::new());
            let calls = AtomicUsize::new(0);
            let ok: BTreeSet<Ipv4Addr> = ["111.206.174.2".parse().unwrap()].into();
            let start = Instant::now();
            let first = lookup_cached(&slot, start, || async {
                calls.fetch_add(1, Ordering::SeqCst);
                ok.clone()
            })
            .await;
            assert_eq!(first, ok);
            let fresh = lookup_cached(&slot, start + Duration::from_secs(60), || async {
                calls.fetch_add(1, Ordering::SeqCst);
                BTreeSet::new()
            })
            .await;
            assert_eq!(fresh, ok);
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            // Expired cache with a failing round: last success survives, backoff starts.
            let stale_at = start + STUN_CACHE_TTL + Duration::from_secs(1);
            let stale = lookup_cached(&slot, stale_at, || async {
                calls.fetch_add(1, Ordering::SeqCst);
                BTreeSet::new()
            })
            .await;
            assert_eq!(stale, ok);
            assert_eq!(calls.load(Ordering::SeqCst), 2);
            let throttled = lookup_cached(&slot, stale_at + Duration::from_secs(1), || async {
                calls.fetch_add(1, Ordering::SeqCst);
                BTreeSet::new()
            })
            .await;
            assert_eq!(throttled, ok);
            assert_eq!(calls.load(Ordering::SeqCst), 2);
            let retry_at = stale_at + STUN_FAILURE_BACKOFF + Duration::from_secs(1);
            let replacement: BTreeSet<Ipv4Addr> = ["111.206.174.3".parse().unwrap()].into();
            let recovered = lookup_cached(&slot, retry_at, || async {
                calls.fetch_add(1, Ordering::SeqCst);
                replacement.clone()
            })
            .await;
            assert_eq!(recovered, replacement);
            assert_eq!(calls.load(Ordering::SeqCst), 3);
            // A cold cache also backs off instead of retrying on every heartbeat.
            let cold_slot = tokio::sync::Mutex::new(StunCache::<Ipv4Addr>::new());
            let cold = lookup_cached(&cold_slot, start, || async {
                calls.fetch_add(1, Ordering::SeqCst);
                BTreeSet::new()
            })
            .await;
            assert!(cold.is_empty());
            let backed_off = lookup_cached(&cold_slot, start + Duration::from_secs(1), || async {
                calls.fetch_add(1, Ordering::SeqCst);
                ok.clone()
            })
            .await;
            assert!(backed_off.is_empty());
            assert_eq!(calls.load(Ordering::SeqCst), 4);
        }
    }
}
