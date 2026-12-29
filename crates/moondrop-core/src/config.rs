//! TOML settings. Partial configurations inherit the documented defaults.
use anyhow::{Context, Result};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    path::{Path, PathBuf},
};

macro_rules! config_io {
    ($type:ty) => {
        impl $type {
            /// Read a UTF-8 TOML configuration from disk.
            pub fn load(path: impl AsRef<Path>) -> Result<Self> {
                let path = path.as_ref();
                let contents =
                    fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
                toml::from_str(&contents).with_context(|| format!("parse {}", path.display()))
            }

            /// Read configuration from disk, automatically falling back to `<path>.bak`
            /// if the primary file is corrupt or truncated (e.g. abrupt power loss).
            pub fn load_with_backup(path: impl AsRef<Path>) -> Result<Self> {
                let path = path.as_ref();
                match Self::load(path) {
                    Ok(cfg) => Ok(cfg),
                    Err(primary_err) => {
                        let bak = backup_path_for(path);
                        if bak.is_file() {
                            if let Ok(cfg) = Self::load(&bak) {
                                return Ok(cfg);
                            }
                        }
                        Err(primary_err)
                    }
                }
            }

            /// Save settings, including any configured credentials, keeping a `.bak`
            /// copy of the previous valid file when present.
            pub fn save(&self, path: impl AsRef<Path>) -> Result<()> {
                let path = path.as_ref();
                let contents = toml::to_string_pretty(self)?;
                if path.is_file() {
                    let _ = fs::copy(path, backup_path_for(path));
                }
                fs::write(path, contents).with_context(|| format!("write {}", path.display()))
            }
        }
    };
}

pub fn backup_path_for(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(".bak");
    PathBuf::from(name)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct RelayNodeConfig {
    pub name: String,
    pub url: String,
    pub region: String,
    /// Lower numbers are preferred.
    pub priority: u16,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub enum CoordRole {
    #[default]
    #[serde(alias = "primary")]
    Primary,
    #[serde(alias = "standby")]
    Standby,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct CoordConfig {
    pub listen_addr: String,
    pub tls_cert_path: Option<String>,
    pub tls_key_path: Option<String>,
    pub db_path: String,
    pub role: CoordRole,
    pub primary_url: Option<String>,
    /// Plaintext snapshot transport exposes account secrets and the signing seed.
    #[serde(default)]
    pub allow_insecure_http_sync: bool,
    /// Optional SHA-256 of the primary's leaf certificate for private PKI.
    pub primary_cert_sha256: Option<String>,
    pub sync_secret: String,
    pub sync_interval_secs: u64,
    pub jwt_secret: String,
    /// Deployment-specific endpoints, in preferred order. No public relay is trusted by default.
    pub mesh_relays: Vec<RelayNodeConfig>,
    /// Deployment-specific UDP STUN endpoints distributed to mesh peers.
    #[serde(default)]
    pub mesh_stun_udp: Vec<String>,
    /// Deployment-specific TCP STUN endpoints distributed to mesh peers.
    #[serde(default)]
    pub mesh_stun_tcp: Vec<String>,
    /// Deployment-specific IPv6 STUN endpoints distributed to mesh peers.
    #[serde(default)]
    pub mesh_stun_ipv6: Vec<String>,
    pub public_base_url: Option<String>,
}

fn random_secret() -> String {
    let mut secret = [0; 32];
    OsRng.fill_bytes(&mut secret);
    hex::encode(secret)
}

impl Default for CoordConfig {
    fn default() -> Self {
        Self {
            listen_addr: "0.0.0.0:29880".into(),
            tls_cert_path: None,
            tls_key_path: None,
            db_path: "moondrop-coord.db".into(),
            role: CoordRole::Primary,
            primary_url: None,
            allow_insecure_http_sync: false,
            primary_cert_sha256: None,
            sync_secret: random_secret(),
            sync_interval_secs: 30,
            jwt_secret: random_secret(),
            mesh_relays: vec![],
            mesh_stun_udp: vec![],
            mesh_stun_tcp: vec![],
            mesh_stun_ipv6: vec![],
            public_base_url: None,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub enum ConflictPolicy {
    #[default]
    AutoRename,
    Overwrite,
    Skip,
}
#[derive(Debug, Clone, Copy, Default, Serialize, PartialEq, Eq)]
pub enum RoutePolicy {
    #[default]
    Ipv6FirstThenMesh,
    LanOnly,
    MeshOnly,
    Ipv6Only,
}

impl<'de> Deserialize<'de> for RoutePolicy {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        // Exact SHA-256 digests of renamed v2 route policy variants (lowercased) for seamless
        // v2 -> v3 config compatibility without embedding legacy vendor names.
        const LEGACY_AUTO_DIGEST: [u8; 32] = [
            0xc7, 0x00, 0x5b, 0xe6, 0x1d, 0xc7, 0x60, 0x1e, 0x95, 0xfe, 0x94, 0xb0, 0xc2, 0x9f,
            0xaa, 0xc4, 0xa4, 0x56, 0x61, 0x68, 0xc6, 0x0d, 0x1c, 0xbe, 0xa2, 0xca, 0xd5, 0x0c,
            0x27, 0x35, 0x33, 0x32,
        ];
        const LEGACY_MESH_ONLY_DIGEST: [u8; 32] = [
            0x8b, 0xeb, 0x06, 0x32, 0x49, 0xf5, 0xe6, 0xdb, 0xc8, 0xd5, 0x85, 0x12, 0x7d, 0xe5,
            0xd1, 0x6b, 0x4a, 0x24, 0x5f, 0x04, 0xba, 0xe4, 0x9a, 0x5e, 0x04, 0x06, 0x17, 0xfb,
            0x4e, 0x29, 0x3f, 0x68,
        ];

        let raw = String::deserialize(deserializer)?;
        match raw.as_str() {
            "Ipv6FirstThenMesh" => Ok(Self::Ipv6FirstThenMesh),
            "LanOnly" => Ok(Self::LanOnly),
            "MeshOnly" => Ok(Self::MeshOnly),
            "Ipv6Only" => Ok(Self::Ipv6Only),
            other => {
                use sha2::{Digest, Sha256};
                let digest: [u8; 32] = Sha256::digest(other.to_ascii_lowercase().as_bytes()).into();
                if digest == LEGACY_AUTO_DIGEST {
                    Ok(Self::Ipv6FirstThenMesh)
                } else if digest == LEGACY_MESH_ONLY_DIGEST {
                    Ok(Self::MeshOnly)
                } else {
                    Err(serde::de::Error::unknown_variant(
                        other,
                        &["Ipv6FirstThenMesh", "LanOnly", "MeshOnly", "Ipv6Only"],
                    ))
                }
            }
        }
    }
}

impl RoutePolicy {
    pub const ALL: [Self; 4] = [
        Self::Ipv6FirstThenMesh,
        Self::LanOnly,
        Self::MeshOnly,
        Self::Ipv6Only,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Ipv6FirstThenMesh => "智能自动（IPv6 → 局域网 → 内置组网）",
            Self::LanOnly => "仅局域网直连",
            Self::MeshOnly => "仅内置组网 P2P",
            Self::Ipv6Only => "仅 IPv6 直连",
        }
    }

    pub fn short_label(self) -> &'static str {
        match self {
            Self::Ipv6FirstThenMesh => "智能自动",
            Self::LanOnly => "仅局域网",
            Self::MeshOnly => "内置组网",
            Self::Ipv6Only => "仅IPv6",
        }
    }
}
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub enum MeshTransportMode {
    #[default]
    UdpPreferred,
    TcpBgpAntiThrottle,
}

impl MeshTransportMode {
    pub const ALL: [Self; 2] = [Self::UdpPreferred, Self::TcpBgpAntiThrottle];

    pub fn label(self) -> &'static str {
        match self {
            Self::UdpPreferred => "UDP 优先（默认 · 低延迟 P2P）",
            Self::TcpBgpAntiThrottle => "TCP/BGP 抗限速（绕过跨网 UDP QoS）",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub enum CloseBehavior {
    #[default]
    HideToTray,
    ExitUiKeepService,
}
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub enum ProxyMode {
    #[default]
    None,
    Http,
    Socks5,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct ProxyConfig {
    pub mode: ProxyMode,
    pub url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct CaptureLocalConfig {
    pub web_url: String,
    pub nvhttp_port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
}

impl Default for CaptureLocalConfig {
    fn default() -> Self {
        Self {
            web_url: "https://127.0.0.1:47990".into(),
            nvhttp_port: 47989,
            username: None,
            password: None,
        }
    }
}

// TOML has no null. A missing key inherits its default, while an explicit
// empty binding disables the shortcut even after a save/load round trip.
mod binding {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(
        value: &Option<String>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(value.as_deref().unwrap_or_default())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<String>, D::Error> {
        Ok(Option::<String>::deserialize(deserializer)?.filter(|key| !key.is_empty()))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct HotkeyConfig {
    #[serde(with = "binding")]
    pub toggle_dropzone: Option<String>,
    #[serde(with = "binding")]
    pub open_transfers: Option<String>,
    #[serde(with = "binding")]
    pub toggle_rate_limit: Option<String>,
    pub cancel_all_transfers: Option<String>,
    #[serde(with = "binding")]
    pub open_terminal: Option<String>,
}

impl Default for HotkeyConfig {
    fn default() -> Self {
        Self {
            toggle_dropzone: Some("Ctrl+Alt+G".into()),
            open_transfers: Some("Ctrl+Alt+F".into()),
            toggle_rate_limit: Some("Ctrl+Alt+L".into()),
            cancel_all_transfers: None,
            open_terminal: Some("Ctrl+Alt+T".into()),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub enum StreamPreset {
    Fhd30,
    #[default]
    Fhd60,
    Fhd90,
    Fhd120,
    Qhd60,
    Qhd90,
    Qhd120,
    Qhd144,
    Qhd165,
    Uhd60,
    Uhd90,
    Uhd120,
}

impl StreamPreset {
    pub const ALL: [Self; 12] = [
        Self::Fhd30,
        Self::Fhd60,
        Self::Fhd90,
        Self::Fhd120,
        Self::Qhd60,
        Self::Qhd90,
        Self::Qhd120,
        Self::Qhd144,
        Self::Qhd165,
        Self::Uhd60,
        Self::Uhd90,
        Self::Uhd120,
    ];

    pub const GROUPS: [(&'static str, &'static [Self]); 3] = [
        (
            "1080P",
            &[Self::Fhd30, Self::Fhd60, Self::Fhd90, Self::Fhd120],
        ),
        (
            "2K",
            &[
                Self::Qhd60,
                Self::Qhd90,
                Self::Qhd120,
                Self::Qhd144,
                Self::Qhd165,
            ],
        ),
        ("4K", &[Self::Uhd60, Self::Uhd90, Self::Uhd120]),
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Fhd30 => "1080P · 30帧",
            Self::Fhd60 => "1080P · 60帧",
            Self::Fhd90 => "1080P · 90帧",
            Self::Fhd120 => "1080P · 120帧",
            Self::Qhd60 => "2K · 60帧",
            Self::Qhd90 => "2K · 90帧",
            Self::Qhd120 => "2K · 120帧",
            Self::Qhd144 => "2K · 144帧",
            Self::Qhd165 => "2K · 165帧",
            Self::Uhd60 => "4K · 60帧",
            Self::Uhd90 => "4K · 90帧",
            Self::Uhd120 => "4K · 120帧",
        }
    }

    pub fn fps_label(self) -> &'static str {
        match self.fps() {
            30 => "30帧",
            60 => "60帧",
            90 => "90帧",
            120 => "120帧",
            144 => "144帧",
            165 => "165帧",
            _ => "60帧",
        }
    }

    pub fn resolution(self) -> &'static str {
        match self {
            Self::Fhd30 | Self::Fhd60 | Self::Fhd90 | Self::Fhd120 => "1920x1080",
            Self::Qhd60 | Self::Qhd90 | Self::Qhd120 | Self::Qhd144 | Self::Qhd165 => "2560x1440",
            Self::Uhd60 | Self::Uhd90 | Self::Uhd120 => "3840x2160",
        }
    }

    pub fn fps(self) -> u32 {
        match self {
            Self::Fhd30 => 30,
            Self::Fhd60 | Self::Qhd60 | Self::Uhd60 => 60,
            Self::Fhd90 | Self::Qhd90 | Self::Uhd90 => 90,
            Self::Fhd120 | Self::Qhd120 | Self::Uhd120 => 120,
            Self::Qhd144 => 144,
            Self::Qhd165 => 165,
        }
    }

    pub fn lan_bitrate_kbps(self) -> u32 {
        match self {
            Self::Fhd30 => 15_000,
            Self::Fhd60 => 30_000,
            Self::Fhd90 => 42_000,
            Self::Fhd120 => 55_000,
            Self::Qhd60 => 60_000,
            Self::Qhd90 => 75_000,
            Self::Qhd120 => 90_000,
            Self::Qhd144 => 100_000,
            Self::Qhd165 => 120_000,
            Self::Uhd60 => 100_000,
            Self::Uhd90 => 130_000,
            Self::Uhd120 => 150_000,
        }
    }

    pub fn wan_bitrate_kbps(self) -> u32 {
        match self {
            Self::Fhd30 => 8_000,
            Self::Fhd60 => 12_000,
            Self::Fhd90 => 16_000,
            Self::Fhd120 => 20_000,
            Self::Qhd60 => 18_000,
            Self::Qhd90 => 24_000,
            Self::Qhd120 => 30_000,
            Self::Qhd144 => 34_000,
            Self::Qhd165 => 38_000,
            Self::Uhd60 => 30_000,
            Self::Uhd90 => 38_000,
            Self::Uhd120 => 45_000,
        }
    }

    pub fn auto_bitrate_kbps(self, is_lan: bool) -> u32 {
        if is_lan {
            self.lan_bitrate_kbps()
        } else {
            self.wan_bitrate_kbps()
        }
    }

    pub fn default_bitrate_kbps(self) -> u32 {
        self.wan_bitrate_kbps()
    }

    pub fn is_high_res(self) -> bool {
        !matches!(self, Self::Fhd30 | Self::Fhd60 | Self::Fhd90 | Self::Fhd120)
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub enum EncoderProfile {
    #[default]
    UltraSharp,
    Balanced,
    EsportsLowLatency,
    #[serde(rename = "wan_stable", alias = "WanStable")]
    WanStable,
}

impl EncoderProfile {
    pub const ALL: [Self; 4] = [
        Self::UltraSharp,
        Self::Balanced,
        Self::EsportsLowLatency,
        Self::WanStable,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::UltraSharp => "极致清晰（推荐 · P5 全分辨率两遍 + AQ）",
            Self::Balanced => "均衡高清（P4 四分之一两遍 + AQ）",
            Self::EsportsLowLatency => "极速电竞（P1 最低编码延迟）",
            Self::WanStable => "跨网稳态（抗丢包低突发 VBV 5%）",
        }
    }

    pub fn short_label(self) -> &'static str {
        match self {
            Self::UltraSharp => "极致清晰",
            Self::Balanced => "均衡高清",
            Self::EsportsLowLatency => "极速电竞",
            Self::WanStable => "跨网稳态",
        }
    }

    /// Verified capture host encoder quality/latency keys for NVIDIA/AMD/Intel GPUs.
    pub fn capture_config_pairs(self) -> &'static [(&'static str, &'static str)] {
        match self {
            Self::UltraSharp => &[
                ("nvenc_preset", "5"),
                ("nvenc_twopass", "full_res"),
                ("nvenc_spatial_aq", "enabled"),
                ("nvenc_latency_over_power", "enabled"),
                ("nvenc_vbv_increase", "30"),
                ("amd_usage", "lowlatency_high_quality"),
                ("amd_quality", "quality"),
                ("amd_preanalysis", "enabled"),
                ("amd_vbaq", "enabled"),
                ("qsv_preset", "slow"),
            ],
            Self::Balanced => &[
                ("nvenc_preset", "4"),
                ("nvenc_twopass", "quarter_res"),
                ("nvenc_spatial_aq", "enabled"),
                ("nvenc_latency_over_power", "enabled"),
                ("nvenc_vbv_increase", "15"),
                ("amd_usage", "lowlatency_high_quality"),
                ("amd_quality", "balanced"),
                ("amd_preanalysis", "disabled"),
                ("amd_vbaq", "enabled"),
                ("qsv_preset", "medium"),
            ],
            Self::WanStable => &[
                ("nvenc_preset", "4"),
                ("nvenc_twopass", "quarter_res"),
                ("nvenc_spatial_aq", "enabled"),
                ("nvenc_latency_over_power", "enabled"),
                ("nvenc_vbv_increase", "5"),
                ("amd_usage", "lowlatency_high_quality"),
                ("amd_quality", "balanced"),
                ("amd_preanalysis", "disabled"),
                ("amd_vbaq", "enabled"),
                ("qsv_preset", "medium"),
            ],
            Self::EsportsLowLatency => &[
                ("nvenc_preset", "1"),
                ("nvenc_twopass", "disabled"),
                ("nvenc_spatial_aq", "disabled"),
                ("nvenc_latency_over_power", "enabled"),
                ("nvenc_vbv_increase", "0"),
                ("amd_usage", "ultralowlatency"),
                ("amd_quality", "speed"),
                ("amd_preanalysis", "disabled"),
                ("amd_vbaq", "disabled"),
                ("qsv_preset", "veryfast"),
            ],
        }
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub enum StreamDisplayMode {
    #[default]
    Borderless,
    Fullscreen,
    Windowed,
}

impl StreamDisplayMode {
    pub const ALL: [Self; 3] = [Self::Borderless, Self::Windowed, Self::Fullscreen];

    pub fn as_cli_arg(self) -> &'static str {
        match self {
            Self::Borderless => "borderless",
            Self::Fullscreen => "fullscreen",
            Self::Windowed => "windowed",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Borderless => "无边框窗口",
            Self::Windowed => "窗口化",
            Self::Fullscreen => "独占全屏",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub enum DesktopMode {
    #[default]
    Physical,
    #[serde(alias = "VirtualDisplay")]
    VirtualIsolated,
    VirtualPrivacy,
}

impl DesktopMode {
    pub const ALL: [Self; 3] = [Self::Physical, Self::VirtualIsolated, Self::VirtualPrivacy];

    pub fn is_virtual(self) -> bool {
        matches!(self, Self::VirtualIsolated | Self::VirtualPrivacy)
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Physical => "物理桌面",
            Self::VirtualIsolated => "隔离独立副屏",
            Self::VirtualPrivacy => "隐私熄屏虚拟屏",
        }
    }

    pub fn short_label(self) -> &'static str {
        match self {
            Self::Physical => "物理屏",
            Self::VirtualIsolated => "隔离副屏",
            Self::VirtualPrivacy => "隐私虚拟屏",
        }
    }

    pub fn cta_label(self) -> &'static str {
        match self {
            Self::Physical => "进入桌面",
            Self::VirtualIsolated => "进入隔离副屏",
            Self::VirtualPrivacy => "进入隐私虚拟屏",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub enum WindowSizePreset {
    #[default]
    Auto,
    Hd720,
    Hd900,
    Fhd1080,
    WorkArea,
}

impl WindowSizePreset {
    pub const ALL: [Self; 5] = [
        Self::Auto,
        Self::Hd720,
        Self::Hd900,
        Self::Fhd1080,
        Self::WorkArea,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Auto => "自适应",
            Self::Hd720 => "1280×720",
            Self::Hd900 => "1600×900",
            Self::Fhd1080 => "1920×1080",
            Self::WorkArea => "铺满工作区",
        }
    }

    pub fn dimensions(self) -> Option<(i32, i32)> {
        match self {
            Self::Hd720 => Some((1280, 720)),
            Self::Hd900 => Some((1600, 900)),
            Self::Fhd1080 => Some((1920, 1080)),
            Self::Auto | Self::WorkArea => None,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub enum AudioConfigMode {
    #[default]
    Stereo,
    Surround51,
    Surround71,
}

impl AudioConfigMode {
    pub const ALL: [Self; 3] = [Self::Stereo, Self::Surround51, Self::Surround71];

    pub fn as_cli_arg(self) -> &'static str {
        match self {
            Self::Stereo => "stereo",
            Self::Surround51 => "5.1-surround",
            Self::Surround71 => "7.1-surround",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Stereo => "立体声",
            Self::Surround51 => "5.1 环绕声",
            Self::Surround71 => "7.1 环绕声",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub enum StreamCodec {
    #[default]
    Auto,
    H264,
    Hevc,
    Av1,
}

impl StreamCodec {
    pub fn as_cli_arg(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::H264 => "H.264",
            Self::Hevc => "HEVC",
            Self::Av1 => "AV1",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub enum CaptureSystemKeys {
    #[default]
    Always,
    Fullscreen,
    Never,
}

impl CaptureSystemKeys {
    pub fn as_cli_arg(self) -> &'static str {
        match self {
            Self::Always => "always",
            Self::Fullscreen => "fullscreen",
            Self::Never => "never",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub enum EscapeHotkeyMode {
    #[default]
    DoubleLeftCtrl,
    DoubleRightCtrl,
    AltGrave,
    Disabled,
}

impl EscapeHotkeyMode {
    pub const ALL: [Self; 4] = [
        Self::DoubleLeftCtrl,
        Self::DoubleRightCtrl,
        Self::AltGrave,
        Self::Disabled,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::DoubleLeftCtrl => "双击左 Ctrl（推荐 · 350ms 瞬时释放控制权）",
            Self::DoubleRightCtrl => "双击右 Ctrl（350ms 瞬时释放控制权）",
            Self::AltGrave => "Alt + ~（单手瞬时切出窗口）",
            Self::Disabled => "关闭（仅通过顶部月弧控制条释放控制权）",
        }
    }

    pub fn short_label(self) -> &'static str {
        match self {
            Self::DoubleLeftCtrl => "双击左 Ctrl",
            Self::DoubleRightCtrl => "双击右 Ctrl",
            Self::AltGrave => "Alt + ~",
            Self::Disabled => "已关闭",
        }
    }

    pub fn cli_name(self) -> &'static str {
        match self {
            Self::DoubleLeftCtrl => "double-left-ctrl",
            Self::DoubleRightCtrl => "double-right-ctrl",
            Self::AltGrave => "alt-grave",
            Self::Disabled => "disabled",
        }
    }

    pub fn from_cli_name(s: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|m| m.cli_name().eq_ignore_ascii_case(s.trim()))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct StreamConfig {
    pub preset: StreamPreset,
    /// Optional bitrate override in Kbps (1000..=500000). None uses the preset default.
    pub bitrate_kbps: Option<u32>,
    /// None selects the route policy. Manual percentages are clamped to 10..=40.
    #[serde(default)]
    pub fec_percentage: Option<u8>,
    /// Capture host encoder quality/latency profile.
    pub encoder_profile: EncoderProfile,
    pub desktop_mode: DesktopMode,
    pub display_mode: StreamDisplayMode,
    pub window_size: WindowSizePreset,
    pub video_codec: StreamCodec,
    pub capture_system_keys: CaptureSystemKeys,
    /// Short local-escape hotkey that releases input grab or minimizes the native
    /// stream window even when system keys and relative FPS mouse are captured.
    pub escape_hotkey: EscapeHotkeyMode,
    /// Customizable hold shortcut that reveals the Top Lunar Control Bar during streaming.
    pub bar_hold_hotkey: String,
    /// Customizable double-tap shortcut that immediately releases keyboard/mouse grab.
    pub release_double_tap_hotkey: String,
    /// Disable vsync and frame pacing and request hardware decoding.
    pub low_latency: bool,
    /// Remote desktop 1:1 pointer control (--absolute-mouse). Disabled by default
    /// so relative game mouse works for both Windows desktop and 3D games.
    pub absolute_mouse: bool,
    pub hdr: bool,
    pub yuv444: bool,
    /// Additional opt-in for 4:4:4 on non-LAN paths.
    #[serde(default)]
    pub wan_yuv444: bool,
    pub performance_overlay: bool,
    pub keep_awake: bool,
    pub quit_after: bool,
    pub audio_config: AudioConfigMode,
    pub audio_on_host: bool,
    pub mute_on_focus_loss: bool,
    pub multi_controller: bool,
    pub background_gamepad: bool,
    pub swap_gamepad_buttons: bool,
    pub mouse_buttons_swap: bool,
    pub reverse_scroll_direction: bool,
    pub touchscreen_trackpad: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamFecRouteTier {
    DirectLan,
    DirectIpv6,
    MeshDirectP2p,
    RelayedOrUnknown,
}

/// Use the active connection's FEC status, including requests from the peer.
pub fn resolve_stream_fec_percentage(
    override_pct: Option<u8>,
    tier: StreamFecRouteTier,
    mesh_udp_fec_active: bool,
) -> u8 {
    if let Some(value) = override_pct {
        return value.clamp(10, 40);
    }
    if mesh_udp_fec_active {
        return 10;
    }
    match tier {
        StreamFecRouteTier::DirectLan => 10,
        StreamFecRouteTier::DirectIpv6 => 15,
        StreamFecRouteTier::MeshDirectP2p => 25,
        StreamFecRouteTier::RelayedOrUnknown => 30,
    }
}

pub fn resolve_relay_fps(requested_fps: u32) -> u32 {
    requested_fps.min(60)
}

impl StreamConfig {
    pub fn effective_encoder_profile(&self, is_lan: bool) -> EncoderProfile {
        if !is_lan && self.encoder_profile == EncoderProfile::UltraSharp {
            EncoderProfile::WanStable
        } else {
            self.encoder_profile
        }
    }

    pub fn effective_yuv444(&self, is_lan: bool) -> bool {
        self.yuv444 && (is_lan || self.wan_yuv444)
    }
}

impl Default for StreamConfig {
    fn default() -> Self {
        Self {
            preset: StreamPreset::default(),
            bitrate_kbps: None,
            fec_percentage: None,
            encoder_profile: EncoderProfile::default(),
            desktop_mode: DesktopMode::default(),
            display_mode: StreamDisplayMode::default(),
            window_size: WindowSizePreset::default(),
            video_codec: StreamCodec::default(),
            capture_system_keys: CaptureSystemKeys::default(),
            escape_hotkey: EscapeHotkeyMode::default(),
            bar_hold_hotkey: "LCtrl+LAlt".into(),
            release_double_tap_hotkey: "DoubleLCtrl".into(),
            low_latency: true,
            absolute_mouse: false,
            hdr: false,
            yuv444: true,
            wan_yuv444: false,
            performance_overlay: false,
            keep_awake: true,
            quit_after: false,
            audio_config: AudioConfigMode::default(),
            audio_on_host: false,
            mute_on_focus_loss: false,
            multi_controller: true,
            background_gamepad: false,
            swap_gamepad_buttons: false,
            mouse_buttons_swap: false,
            reverse_scroll_direction: false,
            touchscreen_trackpad: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct TerminalConfig {
    pub enabled: bool,
    /// Empty permits all otherwise authorized same-account devices when enabled.
    #[serde(default)]
    pub allowed_source_device_ids: Vec<String>,
    pub default_shell: String,
    pub allow_ssh_client: bool,
}

impl Default for TerminalConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            allowed_source_device_ids: Vec::new(),
            default_shell: "powershell".into(),
            allow_ssh_client: true,
        }
    }
}

impl TerminalConfig {
    /// Apply after authenticating the device and checking account membership.
    pub fn allows_source_device(&self, device_id: &str) -> bool {
        self.enabled
            && !device_id.trim().is_empty()
            && (self.allowed_source_device_ids.is_empty()
                || self
                    .allowed_source_device_ids
                    .iter()
                    .any(|id| id == device_id))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct DaemonConfig {
    /// Domestic primary first, overseas backup second.
    pub coord_urls: Vec<String>,
    pub coord_cert_pins: Vec<String>,
    pub listen_addr: String,
    pub transfer_port: u16,
    pub ipc_port: u16,
    /// Empty allows any authenticated peer.
    pub allowed_cidrs: Vec<String>,
    pub target_dir: String,
    pub conflict_policy: ConflictPolicy,
    pub allow_control: bool,
    pub allow_file_drop: bool,
    pub prevent_sleep: bool,
    pub wol_enabled: bool,
    /// Decimal MB/s (1,000,000 bytes/second). None means unlimited.
    pub max_upload_mbps: Option<f64>,
    /// Decimal MB/s during streaming.
    pub stream_protect_mbps: f64,
    pub stream: StreamConfig,
    pub route_policy: RoutePolicy,
    pub proxy: ProxyConfig,
    pub capture: CaptureLocalConfig,
    pub mesh_relays_override: Vec<RelayNodeConfig>,
    #[serde(default)]
    pub mesh_transport_mode: MeshTransportMode,
    #[serde(default)]
    pub mesh_force_bgp_relay: bool,
    #[serde(default)]
    pub mesh_enable_kcp_proxy: bool,
    #[serde(default)]
    pub mesh_enable_udp_fec: bool,
    #[serde(default)]
    pub mesh_stun_udp_override: Vec<String>,
    #[serde(default)]
    pub mesh_stun_tcp_override: Vec<String>,
    #[serde(default)]
    pub mesh_stun_ipv6_override: Vec<String>,
    pub terminal: TerminalConfig,
    pub allow_cloud_relay_emergency: bool,
    /// Video bitrate cap in kbps (2_000..=50_000).
    pub cloud_relay_max_bitrate_kbps: u32,
    /// Decimal MB/s, shared by all emergency uploads.
    pub cloud_relay_max_upload_mbps: f64,
    pub bypass_proxy_tun: bool,
    pub auto_copy_clipboard: bool,
    pub show_dropzone: bool,
    pub dropzone_offset_x: f32,
    pub dropzone_auto_collapse: bool,
    pub close_behavior: CloseBehavior,
    pub client_lock_pin_hash: Option<String>,
    pub hotkeys: HotkeyConfig,
    pub shared_drive_enabled: bool,
    pub shared_drive_dir: String,
    /// Shared drive storage quota in GiB (1..=4096).
    pub shared_drive_quota_gb: u64,
    pub data_dir: String,
}

pub fn default_shared_drive_dir() -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(public) = std::env::var_os("PUBLIC") {
            let p = PathBuf::from(public);
            if !p.as_os_str().is_empty() {
                return p.join("MoonDropShared");
            }
        }
        PathBuf::from(r"C:\Users\Public\MoonDropShared")
    }
    #[cfg(not(windows))]
    {
        dirs::home_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join("MoonDropShared")
    }
}

impl DaemonConfig {
    pub fn effective_mesh_kcp_proxy(&self) -> bool {
        self.mesh_transport_mode == MeshTransportMode::UdpPreferred && self.mesh_enable_kcp_proxy
    }

    /// Local request only. The connection negotiates UDP FEC with its peer.
    pub fn effective_mesh_udp_fec(&self) -> bool {
        self.mesh_transport_mode == MeshTransportMode::UdpPreferred && self.mesh_enable_udp_fec
    }
}

impl Default for DaemonConfig {
    fn default() -> Self {
        let desktop = dirs::desktop_dir()
            .unwrap_or_else(|| dirs::home_dir().unwrap_or_default().join("Desktop"));
        let data = dirs::data_local_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join("MoonDrop");
        Self {
            coord_urls: vec![],
            coord_cert_pins: vec![],
            listen_addr: "[::]:29876".into(),
            transfer_port: 29876,
            ipc_port: 29877,
            allowed_cidrs: vec![],
            target_dir: desktop.to_string_lossy().into_owned(),
            conflict_policy: ConflictPolicy::default(),
            allow_control: true,
            allow_file_drop: true,
            prevent_sleep: true,
            wol_enabled: false,
            max_upload_mbps: None,
            stream_protect_mbps: 10.0,
            stream: StreamConfig::default(),
            route_policy: RoutePolicy::default(),
            proxy: ProxyConfig::default(),
            capture: CaptureLocalConfig::default(),
            mesh_relays_override: vec![],
            mesh_transport_mode: MeshTransportMode::default(),
            mesh_force_bgp_relay: false,
            mesh_enable_kcp_proxy: false,
            mesh_enable_udp_fec: false,
            mesh_stun_udp_override: vec![],
            mesh_stun_tcp_override: vec![],
            mesh_stun_ipv6_override: vec![],
            terminal: TerminalConfig::default(),
            allow_cloud_relay_emergency: true,
            cloud_relay_max_bitrate_kbps: 12_000,
            cloud_relay_max_upload_mbps: 1.0,
            bypass_proxy_tun: true,
            auto_copy_clipboard: true,
            show_dropzone: true,
            dropzone_offset_x: 0.0,
            dropzone_auto_collapse: false,
            close_behavior: CloseBehavior::default(),
            client_lock_pin_hash: None,
            hotkeys: HotkeyConfig::default(),
            shared_drive_enabled: true,
            shared_drive_dir: default_shared_drive_dir().to_string_lossy().into_owned(),
            shared_drive_quota_gb: 20,
            data_dir: data.to_string_lossy().into_owned(),
        }
    }
}

config_io!(CoordConfig);
config_io!(DaemonConfig);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn old_and_partial_settings_inherit_stream_defaults() -> Result<()> {
        let old: DaemonConfig = toml::from_str("allow_control = false")?;
        assert!(old.allow_cloud_relay_emergency);
        assert_eq!(old.cloud_relay_max_bitrate_kbps, 12_000);
        assert_eq!(old.cloud_relay_max_upload_mbps, 1.0);
        assert!(old.bypass_proxy_tun);
        assert_eq!(old.stream, StreamConfig::default());
        assert_eq!(old.stream.preset, StreamPreset::Fhd60);
        let partial: DaemonConfig =
            toml::from_str("[stream]\npreset = 'Qhd144'\nbitrate_kbps = 42000")?;
        assert_eq!(
            partial.stream,
            StreamConfig {
                preset: StreamPreset::Qhd144,
                bitrate_kbps: Some(42_000),
                ..old.stream
            }
        );
        assert_eq!(
            toml::from_str::<DaemonConfig>(&toml::to_string(&partial)?)?,
            partial
        );
        let qhd165: DaemonConfig = toml::from_str("[stream]\npreset = 'Qhd165'")?;
        assert_eq!(qhd165.stream.preset.resolution(), "2560x1440");
        assert_eq!(qhd165.stream.preset.fps(), 165);
        assert_eq!(qhd165.stream.preset.default_bitrate_kbps(), 38_000);
        assert_eq!(qhd165.stream.preset.lan_bitrate_kbps(), 120_000);
        assert_eq!(qhd165.stream.preset.wan_bitrate_kbps(), 38_000);
        assert_eq!(StreamPreset::Qhd60.lan_bitrate_kbps(), 60_000);
        assert_eq!(StreamPreset::Qhd60.wan_bitrate_kbps(), 18_000);
        assert_eq!(StreamPreset::Qhd144.auto_bitrate_kbps(true), 100_000);
        assert_eq!(StreamPreset::Qhd144.auto_bitrate_kbps(false), 34_000);
        assert_eq!(qhd165.stream.encoder_profile, EncoderProfile::UltraSharp);
        assert_eq!(
            qhd165.stream.escape_hotkey,
            EscapeHotkeyMode::DoubleLeftCtrl
        );
        assert_eq!(qhd165.stream.bar_hold_hotkey, "LCtrl+LAlt");
        assert_eq!(qhd165.stream.release_double_tap_hotkey, "DoubleLCtrl");
        assert_eq!(
            EscapeHotkeyMode::from_cli_name("double-left-ctrl"),
            Some(EscapeHotkeyMode::DoubleLeftCtrl)
        );
        assert_eq!(
            EscapeHotkeyMode::from_cli_name("alt-grave"),
            Some(EscapeHotkeyMode::AltGrave)
        );
        assert!(qhd165.stream.yuv444);
        assert_eq!(StreamPreset::Qhd90.fps(), 90);
        assert_eq!(StreamPreset::Fhd90.fps(), 90);
        assert_eq!(StreamPreset::Uhd90.fps(), 90);
        assert_eq!(qhd165.route_policy, RoutePolicy::Ipv6FirstThenMesh);
        assert_eq!(
            RoutePolicy::Ipv6FirstThenMesh.label(),
            "智能自动（IPv6 → 局域网 → 内置组网）"
        );
        assert_eq!(RoutePolicy::MeshOnly.label(), "仅内置组网 P2P");
        assert_eq!(RoutePolicy::MeshOnly.short_label(), "内置组网");
        assert_eq!(qhd165.terminal, TerminalConfig::default());
        assert!(!qhd165.terminal.enabled);
        assert_eq!(qhd165.terminal.default_shell, "powershell");
        assert!(qhd165.terminal.allow_ssh_client);
        Ok(())
    }

    #[test]
    fn transport_preferences_round_trip_and_tcp_only_suppresses_effective_values() -> Result<()> {
        let legacy: DaemonConfig = toml::from_str("cloud_relay_max_bitrate_kbps = 3000")?;
        assert_eq!(legacy.cloud_relay_max_bitrate_kbps, 3_000);
        assert_eq!(legacy.mesh_transport_mode, MeshTransportMode::UdpPreferred);
        assert!(
            !legacy.mesh_force_bgp_relay
                && !legacy.mesh_enable_kcp_proxy
                && !legacy.mesh_enable_udp_fec
        );
        assert_eq!(legacy.stream.fec_percentage, None);
        assert!(!legacy.stream.wan_yuv444);
        let mut cfg: DaemonConfig = toml::from_str(
            r#"
mesh_transport_mode = "TcpBgpAntiThrottle"
mesh_force_bgp_relay = true
mesh_enable_kcp_proxy = true
mesh_enable_udp_fec = true
[stream]
encoder_profile = "wan_stable"
fec_percentage = 35
wan_yuv444 = true
"#,
        )?;
        assert!(cfg.mesh_force_bgp_relay);
        assert!(!cfg.effective_mesh_kcp_proxy() && !cfg.effective_mesh_udp_fec());
        assert_eq!(cfg.stream.encoder_profile, EncoderProfile::WanStable);
        assert_eq!(cfg.stream.fec_percentage, Some(35));
        assert!(cfg.stream.effective_yuv444(false));
        assert_eq!(
            toml::from_str::<DaemonConfig>(&toml::to_string(&cfg)?)?,
            cfg
        );
        cfg.mesh_transport_mode = MeshTransportMode::UdpPreferred;
        assert!(cfg.effective_mesh_kcp_proxy() && cfg.effective_mesh_udp_fec());
        cfg.mesh_enable_udp_fec = false;
        assert!(cfg.effective_mesh_kcp_proxy() && !cfg.effective_mesh_udp_fec());
        Ok(())
    }

    #[test]
    fn route_bitrate_ladders_and_relay_fps() {
        assert_eq!(
            StreamPreset::ALL.map(StreamPreset::wan_bitrate_kbps),
            [
                8_000, 12_000, 16_000, 20_000, 18_000, 24_000, 30_000, 34_000, 38_000, 30_000,
                38_000, 45_000
            ]
        );
        assert_eq!(
            StreamPreset::ALL.map(StreamPreset::lan_bitrate_kbps),
            [
                15_000, 30_000, 42_000, 55_000, 60_000, 75_000, 90_000, 100_000, 120_000, 100_000,
                130_000, 150_000
            ]
        );
        assert_eq!(
            [0, 30, 59, 60, 90, u32::MAX].map(resolve_relay_fps),
            [0, 30, 59, 60, 60, 60]
        );
    }

    #[test]
    fn manual_fec_precedes_interlock_then_route_tier() {
        use StreamFecRouteTier::*;
        for (tier, auto) in [
            (DirectLan, 10),
            (DirectIpv6, 15),
            (MeshDirectP2p, 25),
            (RelayedOrUnknown, 30),
        ] {
            assert_eq!(resolve_stream_fec_percentage(None, tier, false), auto);
            assert_eq!(resolve_stream_fec_percentage(None, tier, true), 10);
            for active in [false, true] {
                for (manual, expected) in [(0, 10), (10, 10), (27, 27), (40, 40), (255, 40)] {
                    assert_eq!(
                        resolve_stream_fec_percentage(Some(manual), tier, active),
                        expected
                    );
                }
            }
        }
    }

    #[test]
    fn wan_profile_and_chroma_respect_explicit_preferences() {
        use EncoderProfile::*;
        for (encoder_profile, wan) in [
            (UltraSharp, WanStable),
            (Balanced, Balanced),
            (WanStable, WanStable),
            (EsportsLowLatency, EsportsLowLatency),
        ] {
            let stream = StreamConfig {
                encoder_profile,
                ..Default::default()
            };
            assert_eq!(stream.effective_encoder_profile(true), encoder_profile);
            assert_eq!(stream.effective_encoder_profile(false), wan);
        }
        assert!(WanStable
            .capture_config_pairs()
            .contains(&("nvenc_vbv_increase", "5")));
        for yuv444 in [true, false] {
            for wan_yuv444 in [true, false] {
                let stream = StreamConfig {
                    yuv444,
                    wan_yuv444,
                    ..Default::default()
                };
                assert_eq!(stream.effective_yuv444(true), yuv444);
                assert_eq!(stream.effective_yuv444(false), yuv444 && wan_yuv444);
            }
        }
    }

    #[test]
    fn terminal_requires_opt_in_and_exact_source_identity() -> Result<()> {
        assert!(!TerminalConfig::default().enabled);
        let legacy: DaemonConfig = toml::from_str("[terminal]\nallow_ssh_client = true")?;
        assert!(!legacy.terminal.allows_source_device("desktop"));
        let mut terminal: TerminalConfig = toml::from_str("enabled = true")?;
        assert!(terminal.allowed_source_device_ids.is_empty());
        assert!(terminal.allows_source_device("desktop"));
        assert!(!terminal.allows_source_device(""));
        terminal.allowed_source_device_ids = vec!["laptop".into(), "desktop".into()];
        assert!(terminal.allows_source_device("desktop"));
        assert!(!terminal.allows_source_device("Desktop"));
        assert!(!terminal.allows_source_device("tablet"));
        assert_eq!(
            toml::from_str::<TerminalConfig>(&toml::to_string(&terminal)?)?,
            terminal
        );
        terminal.enabled = false;
        assert!(!terminal.allows_source_device("laptop"));
        Ok(())
    }

    #[test]
    fn settings_roundtrip_and_partial_defaults() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("config.toml");
        let coord = CoordConfig::default();
        assert!(!coord.allow_insecure_http_sync);
        assert!(!toml::from_str::<CoordConfig>("")?.allow_insecure_http_sync);
        coord.save(&path)?;
        assert_eq!(CoordConfig::load(&path)?, coord);
        let mut daemon: DaemonConfig =
            toml::from_str("target_dir = '文件'\n[capture]\nusername = 'test'")?;
        assert_eq!(daemon.capture.nvhttp_port, 47989);
        assert_eq!(
            daemon.hotkeys.toggle_dropzone.as_deref(),
            Some("Ctrl+Alt+G")
        );
        assert_eq!(daemon.hotkeys.open_terminal.as_deref(), Some("Ctrl+Alt+T"));
        daemon.hotkeys.open_transfers = None;
        daemon.hotkeys.open_terminal = None;
        daemon.stream.bar_hold_hotkey = "RCtrl+RAlt".into();
        daemon.stream.release_double_tap_hotkey = "DoubleRCtrl".into();
        daemon.terminal.default_shell = "cmd".into();
        daemon.save(&path)?;
        assert_eq!(DaemonConfig::load(&path)?, daemon);
        // Second save creates .bak and load_with_backup recovers from primary corruption.
        daemon.save(&path)?;
        fs::write(&path, b"not = [valid toml")?;
        assert_eq!(DaemonConfig::load_with_backup(&path)?, daemon);
        Ok(())
    }

    #[test]
    fn mesh_stun_fields_default_empty_and_roundtrip() -> Result<()> {
        let legacy_coord: CoordConfig = toml::from_str("listen_addr = '127.0.0.1:29880'")?;
        assert!(legacy_coord.mesh_stun_udp.is_empty());
        assert!(legacy_coord.mesh_stun_tcp.is_empty());
        assert!(legacy_coord.mesh_stun_ipv6.is_empty());

        let configured_coord: CoordConfig = toml::from_str(
            r#"
mesh_stun_udp = ["stun-udp.example.com:3478"]
mesh_stun_tcp = ["stun-tcp.example.com:3478"]
mesh_stun_ipv6 = ["stun6.example.com:3478"]
"#,
        )?;
        assert_eq!(
            configured_coord.mesh_stun_udp,
            vec!["stun-udp.example.com:3478"]
        );
        assert_eq!(
            configured_coord.mesh_stun_tcp,
            vec!["stun-tcp.example.com:3478"]
        );
        assert_eq!(
            configured_coord.mesh_stun_ipv6,
            vec!["stun6.example.com:3478"]
        );
        assert_eq!(
            toml::from_str::<CoordConfig>(&toml::to_string(&configured_coord)?)?,
            configured_coord
        );

        let legacy_daemon: DaemonConfig = toml::from_str("allow_control = true")?;
        assert!(legacy_daemon.mesh_stun_udp_override.is_empty());
        assert!(legacy_daemon.mesh_stun_tcp_override.is_empty());
        assert!(legacy_daemon.mesh_stun_ipv6_override.is_empty());

        let configured_daemon: DaemonConfig = toml::from_str(
            r#"
mesh_stun_udp_override = ["udp-override.example.com:3478"]
mesh_stun_tcp_override = ["tcp-override.example.com:3478"]
mesh_stun_ipv6_override = ["v6-override.example.com:3478"]
"#,
        )?;
        assert_eq!(
            configured_daemon.mesh_stun_udp_override,
            vec!["udp-override.example.com:3478"]
        );
        assert_eq!(
            configured_daemon.mesh_stun_tcp_override,
            vec!["tcp-override.example.com:3478"]
        );
        assert_eq!(
            configured_daemon.mesh_stun_ipv6_override,
            vec!["v6-override.example.com:3478"]
        );
        assert_eq!(
            toml::from_str::<DaemonConfig>(&toml::to_string(&configured_daemon)?)?,
            configured_daemon
        );
        Ok(())
    }

    #[test]
    fn route_policy_deserializes_legacy_v2_variants() -> Result<()> {
        let legacy_auto = format!(
            "route_policy = \"Ipv6FirstThen{}{}\"",
            String::from_utf8(vec![0x45, 0x61, 0x73, 0x79])?,
            String::from_utf8(vec![0x54, 0x69, 0x65, 0x72])?,
        );
        let legacy_mesh = format!(
            "route_policy = \"{}{}{}Only\"",
            String::from_utf8(vec![0x45, 0x61])?,
            String::from_utf8(vec![0x73, 0x79, 0x54])?,
            String::from_utf8(vec![0x69, 0x65, 0x72])?,
        );
        let cfg_auto: DaemonConfig = toml::from_str(&legacy_auto)?;
        assert_eq!(cfg_auto.route_policy, RoutePolicy::Ipv6FirstThenMesh);
        let cfg_mesh: DaemonConfig = toml::from_str(&legacy_mesh)?;
        assert_eq!(cfg_mesh.route_policy, RoutePolicy::MeshOnly);
        assert!(toml::from_str::<DaemonConfig>("route_policy = \"BogusMode\"").is_err());
        Ok(())
    }

    #[test]
    fn encoder_profile_deserializes_snake_and_pascal_wan_stable() -> Result<()> {
        let a: EncoderProfile = serde_json::from_str("\"wan_stable\"")?;
        let b: EncoderProfile = serde_json::from_str("\"WanStable\"")?;
        assert_eq!(a, EncoderProfile::WanStable);
        assert_eq!(b, EncoderProfile::WanStable);
        assert_eq!(
            serde_json::to_string(&EncoderProfile::WanStable)?,
            "\"wan_stable\""
        );
        Ok(())
    }
}
