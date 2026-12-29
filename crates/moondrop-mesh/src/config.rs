use crate::MeshError;
use easytier::{
    common::config::{ConfigLoader, TomlConfigLoader},
    proto::common::CompressionAlgoPb,
};
use serde::Serialize;
use std::{collections::HashSet, fmt, net::Ipv4Addr};
use url::{Host, Url};
use zeroize::Zeroizing;

pub(crate) const NAME: &str = "MoonDrop";
const UDP: &[&str] = &[
    "stun.miwifi.com:3478",
    "stun.chat.bilibili.com:3478",
    "stun.hitv.com:3478",
    "stun.qq.com:3478",
];
const TCP: &[&str] = &[
    "stun.hot-chilli.net:3478",
    "stun.fitauto.ru:3478",
    "stun.f.haeder.net:3478",
    "stun.nextcloud.com:3478",
];
const V6: &[&str] = &[
    "stun.hitv.com:3478",
    "[240e:c2:1800:16:4000::13]:3478",
    "stun.hot-chilli.net:3478",
    "stun.nextcloud.com:3478",
    "stun.l.google.com:19302",
];

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum MeshExecutionMode {
    #[cfg_attr(windows, default)]
    WindowsTun,
    #[cfg_attr(not(windows), default)]
    AndroidUserspace,
    IsolatedLoopbackTest,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum MeshTransportMode {
    #[default]
    UdpPreferred,
    TcpBgpAntiThrottle,
}

#[derive(Clone, PartialEq, Eq)]
pub struct MeshRelay {
    pub priority: u32,
    pub uri: String,
}

/// Only the authenticated caller supplies the identity. No file-backed configuration.
#[derive(Clone, PartialEq, Eq)]
pub struct MeshDesiredConfig {
    pub network_name: String,
    secret: Zeroizing<String>,
    pub assigned_ipv4: Option<String>,
    pub relays: Vec<MeshRelay>,
    /// Optional IPv4 UDP STUN endpoints (`host:port`). Empty falls back to built-in defaults.
    pub stun_udp: Vec<String>,
    /// Optional IPv4 TCP STUN endpoints (`host:port`). Empty falls back to built-in defaults.
    pub stun_tcp: Vec<String>,
    /// Optional IPv6 STUN endpoints (`host:port` or `[ipv6]:port`). Empty falls back to built-in defaults.
    pub stun_ipv6: Vec<String>,
    pub allow_cloud_relay_emergency: bool,
    pub transport_mode: MeshTransportMode,
    pub force_bgp_relay: bool,
    pub enable_kcp_proxy: bool,
    pub enable_udp_fec: bool,
    /// None selects the platform default unless legacy no_tun requests isolation.
    pub execution_mode: Option<MeshExecutionMode>,
    /// Legacy isolation switch. Only explicit AndroidUserspace overrides it.
    pub no_tun: bool,
    pub listen_port: u16,
}

impl fmt::Debug for MeshDesiredConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MeshDesiredConfig")
            .field("execution_mode", &self.effective_execution_mode())
            .field("no_tun", &self.no_tun)
            .field("relay_count", &self.relays.len())
            .field("stun_udp_count", &self.stun_udp.len())
            .field("stun_tcp_count", &self.stun_tcp.len())
            .field("stun_ipv6_count", &self.stun_ipv6.len())
            .finish_non_exhaustive()
    }
}

#[derive(Serialize)]
struct Document<'a> {
    instance_name: &'static str,
    dhcp: bool,
    ipv4: &'a str,
    listeners: Vec<String>,
    stun_servers: Vec<String>,
    tcp_stun_servers: Vec<String>,
    stun_servers_v6: Vec<String>,
    peer: Vec<Peer>,
    network_identity: Identity<'a>,
    flags: Flags,
}
#[derive(Serialize)]
struct Identity<'a> {
    network_name: &'a str,
    network_secret: &'a str,
}
#[derive(Serialize)]
struct Peer {
    uri: String,
}

#[derive(Serialize)]
struct Flags {
    dev_name: &'static str,
    no_tun: bool,
    use_smoltcp: bool,
    enable_encryption: bool,
    encryption_algorithm: &'static str,
    default_protocol: &'static str,
    enable_ipv6: bool,
    latency_first: bool,
    need_p2p: bool,
    disable_p2p: bool,
    p2p_only: bool,
    bind_device: bool,
    multi_thread: bool,
    disable_udp_hole_punching: bool,
    disable_sym_hole_punching: bool,
    disable_tcp_hole_punching: bool,
    disable_upnp: bool,
    enable_kcp_proxy: bool,
    enable_udp_fec: bool,
    enable_quic_proxy: bool,
    disable_kcp_input: bool,
    disable_quic_input: bool,
    disable_relay_kcp: bool,
    disable_relay_quic: bool,
    enable_udp_broadcast_relay: bool,
}

struct ResolvedStun {
    udp: Vec<String>,
    tcp: Vec<String>,
    ipv6: Vec<String>,
}

#[derive(Clone, Copy)]
enum StunFamily {
    V4,
    V6,
}

fn is_valid_stun_domain(domain: &str) -> bool {
    if domain.is_empty()
        || domain.len() > 253
        || domain.starts_with('.')
        || domain.ends_with('.')
        || domain.contains("..")
        || !domain
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return false;
    }
    domain.split('.').all(|label| {
        !label.is_empty() && label.len() <= 63 && !label.starts_with('-') && !label.ends_with('-')
    })
}

fn resolve_stun_servers(
    configured: &[String],
    defaults: &[&str],
    family: StunFamily,
    isolated: bool,
) -> Result<Vec<String>, MeshError> {
    let mut validated = Vec::with_capacity(configured.len());
    let mut seen = HashSet::new();
    for entry in configured {
        let trimmed = entry.trim();
        if trimmed.is_empty()
            || trimmed.contains("://")
            || trimmed.starts_with("txt:")
            || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(MeshError::InvalidConfig);
        }
        let parsed =
            Url::parse(&format!("stun://{trimmed}")).map_err(|_| MeshError::InvalidConfig)?;
        let host = parsed.host().ok_or(MeshError::InvalidConfig)?;
        let port = parsed
            .port()
            .filter(|p| *p != 0)
            .ok_or(MeshError::InvalidConfig)?;
        if !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.query().is_some()
            || parsed.fragment().is_some()
            || !parsed.path().is_empty()
        {
            return Err(MeshError::InvalidConfig);
        }
        let ip_v4 = match &host {
            Host::Ipv4(ip) => Some(*ip),
            Host::Domain(d) => d.parse::<Ipv4Addr>().ok(),
            Host::Ipv6(_) => None,
        };
        match (family, &host, ip_v4) {
            (StunFamily::V4, Host::Ipv6(_), _) | (StunFamily::V6, _, Some(_)) => {
                return Err(MeshError::InvalidConfig);
            }
            (StunFamily::V4, _, Some(ip))
                if ip.is_unspecified()
                    || ip.is_loopback()
                    || ip.is_multicast()
                    || ip.is_broadcast() =>
            {
                return Err(MeshError::InvalidConfig);
            }
            (StunFamily::V6, Host::Ipv6(ip), _)
                if ip.is_unspecified()
                    || ip.is_loopback()
                    || ip.is_multicast()
                    || ip.to_ipv4_mapped().is_some() =>
            {
                return Err(MeshError::InvalidConfig);
            }
            _ => {}
        }
        let canonical_host = match &host {
            Host::Ipv4(ip) => ip.to_string(),
            Host::Ipv6(ip) => format!("[{ip}]"),
            Host::Domain(d) => {
                if !is_valid_stun_domain(d) {
                    return Err(MeshError::InvalidConfig);
                }
                d.to_ascii_lowercase()
            }
        };
        let canonical = format!("{canonical_host}:{port}");
        if seen.insert(canonical.clone()) {
            validated.push(canonical);
        }
    }
    if isolated {
        return Ok(Vec::new());
    }
    if validated.is_empty() {
        Ok(defaults.iter().map(|&s| s.to_owned()).collect())
    } else {
        Ok(validated)
    }
}

impl MeshDesiredConfig {
    pub fn new(
        name: impl Into<String>,
        secret: impl Into<String>,
        assigned_ipv4: Option<String>,
    ) -> Self {
        Self {
            network_name: name.into(),
            secret: Zeroizing::new(secret.into()),
            assigned_ipv4,
            relays: Vec::new(),
            stun_udp: Vec::new(),
            stun_tcp: Vec::new(),
            stun_ipv6: Vec::new(),
            allow_cloud_relay_emergency: false,
            transport_mode: MeshTransportMode::default(),
            force_bgp_relay: false,
            enable_kcp_proxy: false,
            enable_udp_fec: false,
            execution_mode: None,
            no_tun: false,
            listen_port: 11010,
        }
    }

    pub fn effective_execution_mode(&self) -> MeshExecutionMode {
        match self.execution_mode {
            Some(MeshExecutionMode::AndroidUserspace) => MeshExecutionMode::AndroidUserspace,
            _ if self.no_tun => MeshExecutionMode::IsolatedLoopbackTest,
            mode => mode.unwrap_or_default(),
        }
    }

    fn isolated(&self) -> bool {
        self.effective_execution_mode() == MeshExecutionMode::IsolatedLoopbackTest
    }

    fn prefer_tcp(&self) -> bool {
        !self.isolated() && self.transport_mode == MeshTransportMode::TcpBgpAntiThrottle
    }

    fn peers(&self) -> Result<Vec<Peer>, MeshError> {
        // Explicit relay URIs are dialed independently of the default protocol.
        let schemes: &[&str] = if self.prefer_tcp() {
            &["tcp"]
        } else {
            &["udp", "tcp"]
        };
        let mut relays: Vec<_> = self.relays.iter().collect();
        relays.sort_by_key(|r| r.priority);
        let mut seen = HashSet::new();
        let mut peers = Vec::new();
        for relay in relays {
            let url = Url::parse(relay.uri.trim()).map_err(|_| MeshError::InvalidConfig)?;
            if !matches!(url.scheme(), "udp" | "tcp") {
                return Err(MeshError::UnsupportedTransport);
            }
            let host = url.host().ok_or(MeshError::InvalidConfig)?;
            let port = url
                .port()
                .filter(|p| *p != 0)
                .ok_or(MeshError::InvalidConfig)?;
            if !url.username().is_empty()
                || url.password().is_some()
                || url.query().is_some()
                || url.fragment().is_some()
                || !matches!(url.path(), "" | "/")
                || (self.isolated() && host.to_string() != "127.0.0.1")
            {
                return Err(MeshError::InvalidConfig);
            }
            for scheme in schemes {
                let uri = format!("{scheme}://{host}:{port}");
                if seen.insert(uri.clone()) {
                    peers.push(Peer { uri });
                }
            }
        }
        Ok(peers)
    }

    fn resolved_stun(&self) -> Result<ResolvedStun, MeshError> {
        Ok(ResolvedStun {
            udp: resolve_stun_servers(&self.stun_udp, UDP, StunFamily::V4, self.isolated())?,
            tcp: resolve_stun_servers(&self.stun_tcp, TCP, StunFamily::V4, self.isolated())?,
            ipv6: resolve_stun_servers(&self.stun_ipv6, V6, StunFamily::V6, self.isolated())?,
        })
    }

    fn flags(&self) -> Result<Flags, MeshError> {
        let isolated = self.isolated();
        let no_tun = self.effective_execution_mode() != MeshExecutionMode::WindowsTun;
        if !cfg!(windows) && !no_tun {
            return Err(MeshError::InvalidConfig);
        }
        let force_relay = !isolated && self.force_bgp_relay;
        if force_relay && (!self.allow_cloud_relay_emergency || self.relays.is_empty()) {
            return Err(MeshError::InvalidConfig);
        }
        let tcp = self.prefer_tcp();
        let udp_options = !isolated && !tcp;
        let kcp = udp_options && self.enable_kcp_proxy;
        Ok(Flags {
            dev_name: NAME,
            no_tun,
            use_smoltcp: no_tun,
            enable_encryption: true,
            encryption_algorithm: "aes-gcm",
            default_protocol: if tcp { "tcp" } else { "udp" },
            enable_ipv6: !isolated,
            latency_first: true,
            need_p2p: !force_relay,
            disable_p2p: force_relay,
            p2p_only: isolated || !self.allow_cloud_relay_emergency,
            bind_device: false,
            multi_thread: true,
            disable_udp_hole_punching: isolated,
            disable_sym_hole_punching: isolated,
            disable_tcp_hole_punching: isolated,
            disable_upnp: no_tun,
            enable_kcp_proxy: kcp,
            enable_udp_fec: udp_options && self.enable_udp_fec,
            enable_quic_proxy: false,
            disable_kcp_input: !udp_options,
            disable_quic_input: true,
            disable_relay_kcp: !kcp,
            disable_relay_quic: true,
            enable_udp_broadcast_relay: false,
        })
    }

    fn document(&self) -> Result<Document<'_>, MeshError> {
        let flags = self.flags()?;
        let isolated = self.isolated();
        let port = self.listen_port;
        if port == 0 || self.network_name.trim().is_empty() || self.secret.is_empty() {
            return Err(MeshError::InvalidConfig);
        }
        let ipv4 = self
            .assigned_ipv4
            .as_deref()
            .ok_or(MeshError::MissingAddress)?;
        let listeners = if isolated {
            vec![format!("tcp://127.0.0.1:{port}")]
        } else {
            vec![
                format!("udp://0.0.0.0:{port}"),
                format!("tcp://0.0.0.0:{port}"),
                format!("udp://[::]:{port}"),
                format!("tcp://[::]:{port}"),
            ]
        };
        let stun = self.resolved_stun()?;
        Ok(Document {
            instance_name: NAME,
            dhcp: false,
            ipv4,
            listeners,
            stun_servers: stun.udp,
            tcp_stun_servers: stun.tcp,
            stun_servers_v6: stun.ipv6,
            peer: self.peers()?,
            network_identity: Identity {
                network_name: &self.network_name,
                network_secret: &self.secret,
            },
            flags,
        })
    }

    pub(crate) fn prepare(&self) -> Result<Prepared, MeshError> {
        let doc = self.document()?;
        let raw = Zeroizing::new(toml::to_string(&doc).map_err(|_| MeshError::InvalidConfig)?);
        let loader = TomlConfigLoader::new_from_str(&raw).map_err(|_| MeshError::InvalidConfig)?;
        self.check(loader)
    }

    fn check(&self, loader: TomlConfigLoader) -> Result<Prepared, MeshError> {
        let flags = loader.get_flags();
        let expected = self.flags()?;
        let address = loader.get_ipv4().ok_or(MeshError::InvalidConfig)?;
        let ip = address.address();
        let id = loader.get_network_identity();
        let stun = self.resolved_stun()?;
        if ip.is_unspecified()
            || ip.is_loopback()
            || ip.is_multicast()
            || ip.is_broadcast()
            || loader.get_dhcp()
            || loader.get_inst_name() != NAME
            || id.network_name != self.network_name
            || id.network_secret.as_deref() != Some(self.secret.as_str())
            || loader.get_stun_servers().as_deref() != Some(stun.udp.as_slice())
            || loader.get_tcp_stun_servers().as_deref() != Some(stun.tcp.as_slice())
            || loader.get_stun_servers_v6().as_deref() != Some(stun.ipv6.as_slice())
            || flags.data_compress_algo != CompressionAlgoPb::None as i32
            || flags.dev_name != expected.dev_name
            || flags.no_tun != expected.no_tun
            || flags.use_smoltcp != expected.use_smoltcp
            || (expected.no_tun
                && (flags.enable_exit_node
                    || flags.proxy_forward_by_system
                    || !loader.get_proxy_cidrs().is_empty()
                    || !loader.get_exit_nodes().is_empty()
                    || loader.get_routes().is_some_and(|routes| !routes.is_empty())))
            || flags.enable_encryption != expected.enable_encryption
            || flags.encryption_algorithm != expected.encryption_algorithm
            || flags.default_protocol != expected.default_protocol
            || flags.enable_ipv6 != expected.enable_ipv6
            || flags.latency_first != expected.latency_first
            || flags.need_p2p != expected.need_p2p
            || flags.disable_p2p != expected.disable_p2p
            || flags.p2p_only != expected.p2p_only
            || flags.bind_device != expected.bind_device
            || flags.multi_thread != expected.multi_thread
            || flags.disable_udp_hole_punching != expected.disable_udp_hole_punching
            || flags.disable_sym_hole_punching != expected.disable_sym_hole_punching
            || flags.disable_tcp_hole_punching != expected.disable_tcp_hole_punching
            || flags.disable_upnp != expected.disable_upnp
            || flags.enable_kcp_proxy != expected.enable_kcp_proxy
            || flags.enable_udp_fec != expected.enable_udp_fec
            || flags.enable_quic_proxy != expected.enable_quic_proxy
            || flags.disable_kcp_input != expected.disable_kcp_input
            || flags.disable_quic_input != expected.disable_quic_input
            || flags.disable_relay_kcp != expected.disable_relay_kcp
            || flags.disable_relay_quic != expected.disable_relay_quic
            || flags.enable_udp_broadcast_relay != expected.enable_udp_broadcast_relay
            || flags.enable_udp_fec_kcp
            || flags.enable_udp_fec_quic
        {
            return Err(MeshError::InvalidConfig);
        }
        Ok(Prepared {
            loader,
            ip,
            prefix: address.network_length(),
            #[cfg(windows)]
            headless: self.isolated(),
            #[cfg(windows)]
            port: self.listen_port,
        })
    }
}

pub(crate) struct Prepared {
    pub loader: TomlConfigLoader,
    pub ip: Ipv4Addr,
    pub prefix: u8,
    #[cfg(windows)]
    pub headless: bool,
    #[cfg(windows)]
    pub port: u16,
}

#[cfg(test)]
mod tests;
