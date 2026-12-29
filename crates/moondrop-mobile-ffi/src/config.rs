//! Cross-ISP anti-loss session configuration DTO validated via `moondrop_core` and `moondrop_mesh`.

use moondrop_core::config::{
    resolve_relay_fps, resolve_stream_fec_percentage, DaemonConfig, EncoderProfile,
    MeshTransportMode as CoreTransportMode, RoutePolicy, StreamConfig, StreamFecRouteTier,
    StreamPreset,
};
use moondrop_core::protocol::{CaptureFecConfigRequest, DeviceCapabilities};
use moondrop_mesh::{
    MeshDesiredConfig, MeshExecutionMode, MeshRelay, MeshTransportMode as MeshMode,
};
use serde::{Deserialize, Deserializer, Serialize};
use thiserror::Error;
use zeroize::Zeroizing;

#[derive(Clone, Default)]
pub struct SecretString(Zeroizing<String>);

impl SecretString {
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl std::fmt::Debug for SecretString {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl<'de> Deserialize<'de> for SecretString {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Ok(Self(Zeroizing::new(s)))
    }
}

pub const DEFAULT_RELAY_MAX_BITRATE_KBPS: u32 = 12_000;
pub const MIN_RELAY_MAX_BITRATE_KBPS: u32 = 2_000;
pub const MAX_RELAY_MAX_BITRATE_KBPS: u32 = 50_000;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("invalid json configuration")]
    InvalidJson,
    #[error("invalid mesh execution mode for mobile target")]
    UnsupportedExecutionMode,
    #[error("invalid relay bitrate cap")]
    InvalidRelayBitrate,
    #[error("forced relay requires relay permission and valid relay nodes")]
    InvalidForcedRelay,
    #[error("invalid device capabilities for android controller")]
    InvalidCapabilities,
    #[error("invalid mesh configuration")]
    InvalidMeshConfig,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum MobileTransportMode {
    #[default]
    #[serde(rename = "udp_preferred", alias = "UdpPreferred")]
    UdpPreferred,
    #[serde(rename = "tcp_bgp_anti_throttle", alias = "TcpBgpAntiThrottle")]
    TcpBgpAntiThrottle,
}

impl From<MobileTransportMode> for CoreTransportMode {
    fn from(value: MobileTransportMode) -> Self {
        match value {
            MobileTransportMode::UdpPreferred => CoreTransportMode::UdpPreferred,
            MobileTransportMode::TcpBgpAntiThrottle => CoreTransportMode::TcpBgpAntiThrottle,
        }
    }
}

impl From<MobileTransportMode> for MeshMode {
    fn from(value: MobileTransportMode) -> Self {
        match value {
            MobileTransportMode::UdpPreferred => MeshMode::UdpPreferred,
            MobileTransportMode::TcpBgpAntiThrottle => MeshMode::TcpBgpAntiThrottle,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum MobileExecutionMode {
    #[default]
    #[serde(rename = "android_userspace", alias = "AndroidUserspace")]
    AndroidUserspace,
    #[serde(rename = "isolated_loopback_test", alias = "IsolatedLoopbackTest")]
    IsolatedLoopbackTest,
    #[serde(rename = "windows_tun", alias = "WindowsTun")]
    WindowsTun,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelayDto {
    #[serde(default)]
    pub priority: u32,
    pub uri: String,
}

/// Session configuration payload passed to `md_mobile_start` or `transport` command.
/// Sensitive fields are wrapped in `Zeroizing` and omitted from logs.
#[derive(Clone, Deserialize)]
#[serde(default)]
pub struct SessionConfigDto {
    pub op: Option<String>,
    pub account: Option<String>,
    pub password: Option<SecretString>,
    pub key_ref: Option<String>,
    pub coord_url: Option<String>,
    pub coord_standby_url: Option<String>,
    pub coord_cert_pins: Vec<String>,
    pub device_capabilities: Option<DeviceCapabilities>,
    pub mesh_transport_mode: MobileTransportMode,
    pub mesh_execution_mode: MobileExecutionMode,
    pub mesh_force_bgp_relay: bool,
    pub mesh_enable_kcp_proxy: bool,
    pub mesh_enable_udp_fec: bool,
    pub allow_cloud_relay_emergency: Option<bool>,
    pub mesh_relays: Vec<RelayDto>,
    pub fec_percentage: Option<u8>,
    pub wan_yuv444: bool,
    pub yuv444: bool,
    pub cloud_relay_max_bitrate_kbps: u32,
    pub preset: StreamPreset,
    pub encoder_profile: EncoderProfile,
    pub route_policy: RoutePolicy,
    pub gcmap: u32,
    pub cycles: u32,
}

impl Default for SessionConfigDto {
    fn default() -> Self {
        Self {
            op: None,
            account: None,
            password: None,
            key_ref: None,
            coord_url: None,
            coord_standby_url: None,
            coord_cert_pins: Vec::new(),
            device_capabilities: None,
            mesh_transport_mode: MobileTransportMode::UdpPreferred,
            mesh_execution_mode: MobileExecutionMode::AndroidUserspace,
            mesh_force_bgp_relay: false,
            mesh_enable_kcp_proxy: false,
            mesh_enable_udp_fec: false,
            allow_cloud_relay_emergency: None,
            mesh_relays: Vec::new(),
            fec_percentage: None,
            wan_yuv444: false,
            yuv444: false,
            cloud_relay_max_bitrate_kbps: DEFAULT_RELAY_MAX_BITRATE_KBPS,
            preset: StreamPreset::Fhd60,
            encoder_profile: EncoderProfile::UltraSharp,
            route_policy: RoutePolicy::Ipv6FirstThenMesh,
            gcmap: 0,
            cycles: 1,
        }
    }
}

/// Validated, resolved cross-ISP policy computed exclusively through `moondrop_core` helpers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ResolvedTransportPolicy {
    pub execution_mode: &'static str,
    pub transport_mode: MobileTransportMode,
    pub force_bgp_relay: bool,
    pub allow_cloud_relay_emergency: bool,
    pub effective_kcp_proxy: bool,
    pub effective_udp_fec: bool,
    pub fec_percentage_override: Option<u8>,
    pub wan_yuv444: bool,
    pub effective_wan_yuv444: bool,
    pub effective_wan_encoder_profile: EncoderProfile,
    pub cloud_relay_max_bitrate_kbps: u32,
    pub wan_start_bitrate_kbps: u32,
    pub relay_fps_cap: u32,
    pub auto_fec_lan: u8,
    pub auto_fec_ipv6: u8,
    pub auto_fec_mesh_p2p: u8,
    pub auto_fec_relayed_or_unknown: u8,
}

impl ResolvedTransportPolicy {
    /// Computes the exact `CaptureFecConfigRequest` for a route tier and live UDP FEC state.
    pub fn capture_fec_request(
        &self,
        tier: StreamFecRouteTier,
        mesh_udp_fec_negotiated: bool,
    ) -> CaptureFecConfigRequest {
        let fec_percentage = resolve_stream_fec_percentage(
            self.fec_percentage_override,
            tier,
            mesh_udp_fec_negotiated,
        );
        CaptureFecConfigRequest { fec_percentage }
    }
}

impl SessionConfigDto {
    pub fn parse_and_validate(json: &str) -> Result<(Self, ResolvedTransportPolicy), ConfigError> {
        let dto: Self = serde_json::from_str(json).map_err(|_| ConfigError::InvalidJson)?;
        let resolved = dto.validate()?;
        Ok((dto, resolved))
    }

    pub fn validate(&self) -> Result<ResolvedTransportPolicy, ConfigError> {
        if self.mesh_execution_mode == MobileExecutionMode::WindowsTun {
            return Err(ConfigError::UnsupportedExecutionMode);
        }

        if let Some(ref caps) = self.device_capabilities {
            let expected = DeviceCapabilities::android_controller_v1();
            if caps != &expected {
                return Err(ConfigError::InvalidCapabilities);
            }
        }

        if self.cloud_relay_max_bitrate_kbps == 0
            || self.cloud_relay_max_bitrate_kbps > MAX_RELAY_MAX_BITRATE_KBPS
        {
            return Err(ConfigError::InvalidRelayBitrate);
        }
        let clamped_relay_kbps = self
            .cloud_relay_max_bitrate_kbps
            .clamp(MIN_RELAY_MAX_BITRATE_KBPS, MAX_RELAY_MAX_BITRATE_KBPS);

        let allow_relay = self.allow_cloud_relay_emergency.unwrap_or(true);
        if self.mesh_force_bgp_relay && !allow_relay {
            return Err(ConfigError::InvalidForcedRelay);
        }
        // If explicit relays were supplied (or forced relay with explicit empty relays check on mesh build),
        // validate relay URIs immediately via moondrop-mesh rules when present.
        if !self.mesh_relays.is_empty() {
            let _ = self.to_mesh_desired_config(
                "validation",
                "validation-secret",
                Some("10.144.0.2/24".to_string()),
            )?;
        }

        let daemon = DaemonConfig {
            mesh_transport_mode: self.mesh_transport_mode.into(),
            mesh_force_bgp_relay: self.mesh_force_bgp_relay,
            mesh_enable_kcp_proxy: self.mesh_enable_kcp_proxy,
            mesh_enable_udp_fec: self.mesh_enable_udp_fec,
            allow_cloud_relay_emergency: allow_relay,
            cloud_relay_max_bitrate_kbps: clamped_relay_kbps,
            route_policy: self.route_policy,
            stream: StreamConfig {
                preset: self.preset,
                fec_percentage: self.fec_percentage,
                encoder_profile: self.encoder_profile,
                yuv444: self.yuv444,
                wan_yuv444: self.wan_yuv444,
                ..StreamConfig::default()
            },
            ..DaemonConfig::default()
        };

        let isolated = self.mesh_execution_mode == MobileExecutionMode::IsolatedLoopbackTest;
        let effective_kcp_proxy = !isolated && daemon.effective_mesh_kcp_proxy();
        let effective_udp_fec = !isolated && daemon.effective_mesh_udp_fec();

        let auto_fec_lan = resolve_stream_fec_percentage(
            self.fec_percentage,
            StreamFecRouteTier::DirectLan,
            effective_udp_fec,
        );
        let auto_fec_ipv6 = resolve_stream_fec_percentage(
            self.fec_percentage,
            StreamFecRouteTier::DirectIpv6,
            effective_udp_fec,
        );
        let auto_fec_mesh_p2p = resolve_stream_fec_percentage(
            self.fec_percentage,
            StreamFecRouteTier::MeshDirectP2p,
            effective_udp_fec,
        );
        let auto_fec_relayed_or_unknown = resolve_stream_fec_percentage(
            self.fec_percentage,
            StreamFecRouteTier::RelayedOrUnknown,
            effective_udp_fec,
        );

        let execution_mode = match self.mesh_execution_mode {
            MobileExecutionMode::AndroidUserspace => "android_userspace",
            MobileExecutionMode::IsolatedLoopbackTest => "isolated_loopback_test",
            MobileExecutionMode::WindowsTun => unreachable!(),
        };

        Ok(ResolvedTransportPolicy {
            execution_mode,
            transport_mode: self.mesh_transport_mode,
            force_bgp_relay: !isolated && self.mesh_force_bgp_relay,
            allow_cloud_relay_emergency: allow_relay,
            effective_kcp_proxy,
            effective_udp_fec,
            fec_percentage_override: self.fec_percentage,
            wan_yuv444: self.wan_yuv444,
            effective_wan_yuv444: daemon.stream.effective_yuv444(false),
            effective_wan_encoder_profile: daemon.stream.effective_encoder_profile(false),
            cloud_relay_max_bitrate_kbps: clamped_relay_kbps,
            wan_start_bitrate_kbps: self.preset.wan_bitrate_kbps(),
            relay_fps_cap: resolve_relay_fps(self.preset.fps()),
            auto_fec_lan,
            auto_fec_ipv6,
            auto_fec_mesh_p2p,
            auto_fec_relayed_or_unknown,
        })
    }

    /// Constructs a validated `MeshDesiredConfig` for `UserspaceMeshEngine`.
    pub fn to_mesh_desired_config(
        &self,
        network_name: &str,
        network_secret: &str,
        assigned_ipv4: Option<String>,
    ) -> Result<MeshDesiredConfig, ConfigError> {
        let exec_mode = match self.mesh_execution_mode {
            MobileExecutionMode::AndroidUserspace => MeshExecutionMode::AndroidUserspace,
            MobileExecutionMode::IsolatedLoopbackTest => MeshExecutionMode::IsolatedLoopbackTest,
            MobileExecutionMode::WindowsTun => return Err(ConfigError::UnsupportedExecutionMode),
        };
        let allow_relay = self.allow_cloud_relay_emergency.unwrap_or(true);
        if exec_mode == MeshExecutionMode::AndroidUserspace
            && self.mesh_force_bgp_relay
            && (!allow_relay || self.mesh_relays.is_empty())
        {
            return Err(ConfigError::InvalidForcedRelay);
        }
        for relay in &self.mesh_relays {
            let trimmed = relay.uri.trim();
            if !(trimmed.starts_with("udp://") || trimmed.starts_with("tcp://")) {
                return Err(ConfigError::InvalidMeshConfig);
            }
        }
        let mut cfg = MeshDesiredConfig::new(network_name, network_secret, assigned_ipv4);
        cfg.execution_mode = Some(exec_mode);
        cfg.no_tun = true;
        cfg.transport_mode = self.mesh_transport_mode.into();
        cfg.allow_cloud_relay_emergency = allow_relay;
        cfg.force_bgp_relay = self.mesh_force_bgp_relay;
        cfg.enable_kcp_proxy = self.mesh_enable_kcp_proxy;
        cfg.enable_udp_fec = self.mesh_enable_udp_fec;
        cfg.relays = self
            .mesh_relays
            .iter()
            .map(|r| MeshRelay {
                priority: r.priority,
                uri: r.uri.clone(),
            })
            .collect();
        Ok(cfg)
    }
}
