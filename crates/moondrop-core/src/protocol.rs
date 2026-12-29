//! MoonDrop 3.0 wire types. All timestamps are Unix seconds. Device summaries
//! deliberately omit credentials and account secrets.
use crate::config::{
    ConflictPolicy, CoordRole, DaemonConfig, DesktopMode, EncoderProfile, RelayNodeConfig,
    WindowSizePreset,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

// Coordination API, /api/v1
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthResponse {
    pub status: String,
    pub role: CoordRole,
    pub server_time: i64,
    pub version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisterRequest {
    pub username: String,
    pub password: String,
    #[serde(default)]
    pub invite_code: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoginRequest {
    pub username: String,
    pub password: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RefreshRequest {
    pub refresh_token: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserInfo {
    pub id: String,
    pub username: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MeshConfig {
    pub network_name: String,
    pub network_secret: String,
    pub assigned_ipv4: Option<String>,
    pub relays: Vec<RelayNodeConfig>,
    #[serde(default)]
    pub stun_udp: Vec<String>,
    #[serde(default)]
    pub stun_tcp: Vec<String>,
    #[serde(default)]
    pub stun_ipv6: Vec<String>,
    pub account_shared_secret: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthResponse {
    pub access_token: String,
    pub refresh_token: String,
    pub user: UserInfo,
    pub mesh_config: MeshConfig,
    pub ticket_verify_public_key_b64: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SessionState {
    PreLogin,
    Locked,
    Active,
}

/// A scope is an exact operation, never a hierarchy of implied permissions.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum Capability {
    Probe,
    FileDrop,
    SharedRead,
    SharedWrite,
    ClipboardRead,
    ClipboardWrite,
    CapturePair,
    CaptureLaunch,
    CaptureTakeover,
    PowerControl,
    SystemHotkey,
    TerminalOpen,
}

impl Capability {
    pub const fn requires_online_authority(self) -> bool {
        !matches!(
            self,
            Self::Probe | Self::FileDrop | Self::SharedRead | Self::SharedWrite
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeviceCapabilities {
    pub version: u8,
    pub can_control: bool,
    pub can_host_capture: bool,
    pub can_host_terminal: bool,
    pub can_receive_drop: bool,
}

impl DeviceCapabilities {
    pub const fn windows_full_v1() -> Self {
        Self {
            version: 1,
            can_control: true,
            can_host_capture: true,
            can_host_terminal: true,
            can_receive_drop: true,
        }
    }

    pub const fn android_controller_v1() -> Self {
        Self {
            version: 1,
            can_control: true,
            can_host_capture: false,
            can_host_terminal: false,
            can_receive_drop: false,
        }
    }

    pub const fn is_pure_controller(&self) -> bool {
        self.version == 1
            && !self.can_host_capture
            && !self.can_host_terminal
            && !self.can_receive_drop
    }
}

impl Default for DeviceCapabilities {
    fn default() -> Self {
        Self::windows_full_v1()
    }
}

fn deserialize_proof_key<'de, D: serde::Deserializer<'de>>(
    de: D,
) -> Result<Option<String>, D::Error> {
    let key = Option::<String>::deserialize(de)?;
    if let Some(value) = &key {
        crate::crypto::validate_proof_pubkey_b64(value).map_err(serde::de::Error::custom)?;
    }
    Ok(key)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceRegisterRequest {
    #[serde(default, deserialize_with = "deserialize_proof_key")]
    pub proof_pubkey_b64: Option<String>,
    #[serde(default)]
    pub capabilities: Option<DeviceCapabilities>,
    pub device_id: Option<String>,
    pub name: String,
    pub os: String,
    pub cert_sha256: String,
    pub transfer_port: u16,
    pub allow_control: bool,
    pub allow_file_drop: bool,
    pub wol_enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceRegisterResponse {
    pub device_id: String,
    pub device_token: String,
    pub mesh_config: MeshConfig,
    pub ticket_verify_public_key_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceHeartbeatRequest {
    #[serde(default, deserialize_with = "deserialize_proof_key")]
    pub proof_pubkey_b64: Option<String>,
    #[serde(default)]
    pub capabilities: Option<DeviceCapabilities>,
    pub ipv6_addrs: Vec<String>,
    pub lan_addrs: Vec<String>,
    pub mac_addrs: Vec<String>,
    pub mesh_ip: Option<String>,
    pub transfer_port: u16,
    pub session_state: SessionState,
    pub capture_online: bool,
    pub capture_port: u16,
    pub capture_busy: bool,
    pub active_controller_device_id: Option<String>,
    pub active_controller_name: Option<String>,
    #[serde(default)]
    pub terminal_ready: bool,
    pub allow_control: bool,
    pub allow_file_drop: bool,
    pub wol_enabled: bool,
}

/// Optional heartbeat extension. Legacy heartbeats never opt in to clipboard access.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceHeartbeatWithPolicy {
    #[serde(flatten)]
    pub heartbeat: DeviceHeartbeatRequest,
    #[serde(default)]
    pub allow_clipboard_read: bool,
    #[serde(default)]
    pub allow_clipboard_write: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceSummary {
    #[serde(default)]
    pub policy_gen: u64,
    #[serde(default, deserialize_with = "deserialize_proof_key")]
    pub proof_pubkey_b64: Option<String>,
    #[serde(default)]
    pub capabilities: Option<DeviceCapabilities>,
    pub device_id: String,
    pub name: String,
    pub os: String,
    pub cert_sha256: String,
    /// Authoritative subnet assignment, independent of the reported tunnel state.
    pub mesh_ipv4: String,
    pub mesh_ip: Option<String>,
    /// Public IPv4 observed by the coordination server during this device's heartbeat.
    #[serde(default)]
    pub public_ipv4: Option<String>,
    pub ipv6_addrs: Vec<String>,
    pub lan_addrs: Vec<String>,
    pub mac_addrs: Vec<String>,
    pub transfer_port: u16,
    pub session_state: SessionState,
    pub capture_online: bool,
    pub capture_port: u16,
    pub capture_busy: bool,
    pub active_controller_device_id: Option<String>,
    pub active_controller_name: Option<String>,
    #[serde(default)]
    pub terminal_ready: bool,
    pub allow_control: bool,
    pub allow_file_drop: bool,
    pub wol_enabled: bool,
    pub online: bool,
    pub last_seen: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceListResponse {
    pub devices: Vec<DeviceSummary>,
    pub server_time: i64,
    #[serde(default)]
    pub revocation_gen: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferTicketRequest {
    pub target_device_id: String,
    /// Empty preserves legacy issuance. Non-empty requests use scoped v2.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<Capability>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CapabilityTicketRequest {
    pub target_device_id: String,
    pub scopes: Vec<Capability>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferTicketResponse {
    pub ticket: String,
    pub expires_at: i64,
}

pub type CapabilityTicketResponse = TransferTicketResponse;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TerminalTicketRequest {
    pub target_device_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TerminalTicketResponse {
    pub ticket: String,
    pub expires_at: i64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum TerminalShellKind {
    #[default]
    PowerShell,
    Cmd,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TerminalOpenRequest {
    pub shell: TerminalShellKind,
    pub cols: u16,
    pub rows: u16,
    pub ticket: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SshProfileDto {
    pub id: String,
    pub label: String,
    pub target_device_id: Option<String>,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub auth_kind: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SshConnectRequest {
    pub profile_id: Option<String>,
    pub target_device_id: Option<String>,
    pub host: Option<String>,
    pub port: u16,
    pub username: String,
    pub password: Option<String>,
    pub private_key_path: Option<String>,
    pub cols: u16,
    pub rows: u16,
    pub trust_host_fingerprint: Option<String>,
}

fn zeroize_string(secret: &mut String) {
    zeroize::Zeroize::zeroize(secret);
}

#[cfg(test)]
thread_local! {
    static SSH_CONNECT_REQUEST_DROPS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

impl SshConnectRequest {
    /// Overwrite any in-memory plaintext password bytes before release.
    pub fn zeroize_secrets(&mut self) {
        if let Some(password) = self.password.as_mut() {
            zeroize_string(password);
        }
    }
}

impl Drop for SshConnectRequest {
    fn drop(&mut self) {
        self.zeroize_secrets();
        #[cfg(test)]
        SSH_CONNECT_REQUEST_DROPS.with(|c| c.set(c.get() + 1));
    }
}

// Peer transfer and capture control, /p2p/v1
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransferKind {
    File,
    TarDir,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerPingResponse {
    pub device_id: String,
    pub device_name: String,
    pub session_state: SessionState,
    pub capture_online: bool,
    /// Only the host submits a PIN. Older hosts do not report readiness.
    #[serde(default)]
    pub capture_credentials_configured: Option<bool>,
    pub capture_busy: bool,
    #[serde(default)]
    pub terminal_ready: bool,
    pub active_controller_device_id: Option<String>,
    pub active_controller_name: Option<String>,
    #[serde(default)]
    pub gamepad_driver_ready: Option<bool>,
    #[serde(default)]
    pub virtual_display_ready: Option<bool>,
    #[serde(default)]
    pub shared_drive_enabled: Option<bool>,
    #[serde(default)]
    pub quic_port: Option<u16>,
    #[serde(default)]
    pub capture_server_id: Option<String>,
    pub allow_control: bool,
    pub allow_file_drop: bool,
    pub server_time: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateSessionRequest {
    pub transfer_id: String,
    pub kind: TransferKind,
    pub display_name: String,
    pub total_size: u64,
    pub chunk_size: u32,
    pub expected_sha256: Option<String>,
    pub conflict_policy: Option<ConflictPolicy>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateSessionResponse {
    pub session_id: String,
    pub received_offset: u64,
    pub chunk_size: u32,
    pub resumed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChunkUploadResponse {
    pub received_offset: u64,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompleteSessionRequest {
    pub sha256: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompleteSessionResponse {
    pub landed_path: String,
    pub sha256: String,
    pub bytes_written: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaptureAutoPairRequest {
    pub pin: String,
    pub client_device_id: String,
    pub client_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaptureAutoPairResponse {
    pub paired: bool,
    pub permissions_granted: bool,
    pub message: String,
    #[serde(default)]
    pub capture_server_id: Option<String>,
    #[serde(default)]
    pub capture_client_uuid: Option<String>,
}

/// Claims accept the takeover wire fields as well as legacy summary-only bodies.
/// Bind the requester to the authenticated peer before acting on either request.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CaptureClaimRequest {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub requester_device_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub requester_name: String,
    #[serde(default)]
    pub stream_summary: Option<String>,
    #[serde(default)]
    pub route_summary: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaptureTakeoverRequest {
    pub requester_device_id: String,
    pub requester_name: String,
    #[serde(default)]
    pub stream_summary: Option<String>,
    #[serde(default)]
    pub route_summary: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaptureTakeoverResponse {
    pub closed_previous: bool,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaptureUnpairRequest {
    pub client_name: String,
    /// Prefer this stable identifier over the legacy display name when present.
    #[serde(default)]
    pub client_uuid: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct RemoteAppEntry {
    pub id: u32,
    pub name: String,
    #[serde(default)]
    pub virtual_display: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct RemoteAppsResponse {
    pub apps: Vec<String>,
    #[serde(default)]
    pub app_entries: Vec<RemoteAppEntry>,
    #[serde(default)]
    pub virtual_display_ready: bool,
    #[serde(default)]
    pub gamepad_driver_ready: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RemotePowerAction {
    LockScreen,
    Restart,
    ForceRestart,
    Shutdown,
    ForceShutdown,
}

impl RemotePowerAction {
    pub fn label(self) -> &'static str {
        match self {
            Self::LockScreen => "远程锁屏",
            Self::Restart => "普通重启",
            Self::ForceRestart => "强制重启",
            Self::Shutdown => "普通关机",
            Self::ForceShutdown => "强制关机",
        }
    }

    pub fn is_reboot(self) -> bool {
        matches!(self, Self::Restart | Self::ForceRestart)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemotePowerRequest {
    pub action: RemotePowerAction,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RemoteHotkeyCombo {
    CtrlAltDel,
    CtrlShiftEsc,
    WinL,
    WinD,
    WinE,
    WinR,
    WinTab,
    AltTab,
    AltF4,
    WinShiftS,
    WinX,
    PrintScreen,
}

impl RemoteHotkeyCombo {
    pub const ALL: [Self; 12] = [
        Self::CtrlAltDel,
        Self::CtrlShiftEsc,
        Self::WinL,
        Self::WinD,
        Self::WinE,
        Self::WinR,
        Self::WinTab,
        Self::AltTab,
        Self::AltF4,
        Self::WinShiftS,
        Self::WinX,
        Self::PrintScreen,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::CtrlAltDel => "Ctrl+Alt+Del",
            Self::CtrlShiftEsc => "任务管理器",
            Self::WinL => "Win+L 锁屏",
            Self::WinD => "Win+D 桌面",
            Self::WinE => "Win+E 文件",
            Self::WinR => "Win+R 运行",
            Self::WinTab => "Win+Tab 视图",
            Self::AltTab => "Alt+Tab 切窗",
            Self::AltF4 => "Alt+F4 关闭",
            Self::WinShiftS => "Win+Shift+S 截图",
            Self::WinX => "Win+X 菜单",
            Self::PrintScreen => "PrtSc 截屏",
        }
    }

    pub fn cli_name(self) -> &'static str {
        match self {
            Self::CtrlAltDel => "ctrl-alt-del",
            Self::CtrlShiftEsc => "ctrl-shift-esc",
            Self::WinL => "win-l",
            Self::WinD => "win-d",
            Self::WinE => "win-e",
            Self::WinR => "win-r",
            Self::WinTab => "win-tab",
            Self::AltTab => "alt-tab",
            Self::AltF4 => "alt-f4",
            Self::WinShiftS => "win-shift-s",
            Self::WinX => "win-x",
            Self::PrintScreen => "print-screen",
        }
    }

    pub fn from_cli_name(s: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|c| c.cli_name().eq_ignore_ascii_case(s.trim()))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteHotkeyRequest {
    pub combo: RemoteHotkeyCombo,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaptureDisplayModeRequest {
    pub mode: DesktopMode,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaptureEncoderProfileRequest {
    pub profile: EncoderProfile,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct CaptureFecConfigRequest {
    #[serde(default)]
    pub fec_percentage: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClipboardTextPayload {
    pub text: String,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub enum LidCloseAction {
    #[default]
    DoNothing,
    Sleep,
    Hibernate,
    Shutdown,
}

impl LidCloseAction {
    pub const ALL: [Self; 4] = [
        Self::DoNothing,
        Self::Sleep,
        Self::Hibernate,
        Self::Shutdown,
    ];
    pub fn label(self) -> &'static str {
        match self {
            Self::DoNothing => "无操作（推荐）",
            Self::Sleep => "睡眠",
            Self::Hibernate => "休眠",
            Self::Shutdown => "关机",
        }
    }
    pub fn powercfg_index(self) -> u32 {
        match self {
            Self::DoNothing => 0,
            Self::Sleep => 1,
            Self::Hibernate => 2,
            Self::Shutdown => 3,
        }
    }
    pub fn from_powercfg_index(v: u32) -> Self {
        match v {
            0 => Self::DoNothing,
            1 => Self::Sleep,
            2 => Self::Hibernate,
            3 => Self::Shutdown,
            _ => Self::Sleep,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct DevicePowerPolicy {
    pub prevent_sleep: bool,
    /// Minutes until AC standby (0 = Never).
    pub ac_sleep_timeout_mins: u32,
    /// Minutes until DC standby (0 = Never).
    pub dc_sleep_timeout_mins: u32,
    /// Minutes until AC hibernate (0 = Never).
    pub ac_hibernate_timeout_mins: u32,
    /// Minutes until DC hibernate (0 = Never).
    pub dc_hibernate_timeout_mins: u32,
    /// Minutes until AC display off (0 = Never).
    pub display_timeout_ac_mins: u32,
    pub lid_close_ac_action: LidCloseAction,
    pub lid_close_dc_action: LidCloseAction,
    pub os_query_ok: bool,
    pub summary: String,
}

impl Default for DevicePowerPolicy {
    fn default() -> Self {
        Self {
            prevent_sleep: true,
            ac_sleep_timeout_mins: 0,
            dc_sleep_timeout_mins: 0,
            ac_hibernate_timeout_mins: 0,
            dc_hibernate_timeout_mins: 0,
            display_timeout_ac_mins: 10,
            lid_close_ac_action: LidCloseAction::DoNothing,
            lid_close_dc_action: LidCloseAction::Sleep,
            os_query_ok: false,
            summary: String::new(),
        }
    }
}

impl DevicePowerPolicy {
    pub fn never_sleep_recommended() -> Self {
        Self {
            prevent_sleep: true,
            ac_sleep_timeout_mins: 0,
            dc_sleep_timeout_mins: 0,
            ac_hibernate_timeout_mins: 0,
            dc_hibernate_timeout_mins: 0,
            display_timeout_ac_mins: 10,
            lid_close_ac_action: LidCloseAction::DoNothing,
            lid_close_dc_action: LidCloseAction::DoNothing,
            os_query_ok: true,
            summary: "永不休眠（插电/电池/合盖均保活）".into(),
        }
    }
    pub fn balanced_ac_only() -> Self {
        Self {
            prevent_sleep: true,
            ac_sleep_timeout_mins: 0,
            dc_sleep_timeout_mins: 30,
            ac_hibernate_timeout_mins: 0,
            dc_hibernate_timeout_mins: 0,
            display_timeout_ac_mins: 10,
            lid_close_ac_action: LidCloseAction::DoNothing,
            lid_close_dc_action: LidCloseAction::Sleep,
            os_query_ok: true,
            summary: "插电永不休眠 · 电池30分睡眠".into(),
        }
    }
    pub fn format_summary(&self) -> String {
        if self.ac_sleep_timeout_mins == 0
            && self.dc_sleep_timeout_mins == 0
            && self.ac_hibernate_timeout_mins == 0
            && self.prevent_sleep
        {
            if self.lid_close_ac_action == LidCloseAction::DoNothing {
                "永不休眠（插电/电池/合盖均保活）".into()
            } else {
                "插电/电池永不休眠".into()
            }
        } else {
            let ac = if self.ac_sleep_timeout_mins == 0 {
                "插电不睡".to_owned()
            } else {
                format!("插电{}分睡", self.ac_sleep_timeout_mins)
            };
            let dc = if self.dc_sleep_timeout_mins == 0 {
                "电池不睡".to_owned()
            } else {
                format!("电池{}分睡", self.dc_sleep_timeout_mins)
            };
            let lock = if self.prevent_sleep {
                "保活开"
            } else {
                "保活关"
            };
            format!("{ac} · {dc} · {lock}")
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct SharedDriveInfo {
    pub enabled: bool,
    pub root_dir: String,
    pub quota_bytes: u64,
    pub used_bytes: u64,
    pub free_bytes: u64,
    pub quic_available: bool,
    pub quic_port: Option<u16>,
    pub protocol_hint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SharedDriveEntry {
    pub name: String,
    pub rel_path: String,
    pub is_dir: bool,
    pub size: u64,
    pub modified_at: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct SharedDriveListResponse {
    pub path: String,
    pub entries: Vec<SharedDriveEntry>,
    pub info: SharedDriveInfo,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SharedDriveMkdirRequest {
    pub path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SharedDriveUploadRequest {
    pub local_paths: Vec<String>,
    #[serde(default)]
    pub remote_dir: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SharedDriveDownloadRequest {
    pub remote_path: String,
    #[serde(default)]
    pub local_dir: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SharedDriveTransferResponse {
    pub transfer_ids: Vec<String>,
    pub protocol: String,
}

// Local loopback IPC, /v1
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpcAuthFile {
    pub port: u16,
    pub token: String,
}

/// Identity observed during validation. Recheck against the open file before reading.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct VerifiedDropFileDto {
    pub path: String,
    pub volume_serial: u32,
    pub file_index_high: u32,
    pub file_index_low: u32,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DropRequest {
    pub paths: Vec<String>,
    /// Includes each validated file under a directory drop.
    #[serde(default)]
    pub verified_files: Vec<VerifiedDropFileDto>,
    pub target_device_id: Option<String>,
    pub active_host_hint: Option<String>,
    #[serde(default)]
    pub drop_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DropAcceptedResponse {
    pub batch_id: String,
    pub transfer_ids: Vec<String>,
    pub target_device_id: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConnectMode {
    Stream,
    Pair,
    Terminal,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectDeviceRequest {
    pub mode: ConnectMode,
    pub force_takeover: bool,
    #[serde(default)]
    pub app_name: Option<String>,
    #[serde(default)]
    pub app_id: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectDeviceResponse {
    pub launched: bool,
    pub route_used: Option<String>,
    pub rtt_ms: Option<u64>,
    pub busy_controller_name: Option<String>,
    pub message: String,
}

/// POST /v1/stream/stop. An omitted ID preserves the legacy unscoped request.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct StreamStopRequest {
    #[serde(default)]
    pub session_id: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum StreamWindowAction {
    Minimize,
    Restore,
    ToggleMinimize,
    Close,
    Resize(WindowSizePreset),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StreamWindowRequest {
    pub action: StreamWindowAction,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct StreamWindowResponse {
    pub acted: bool,
    pub running: bool,
    pub minimized: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ShutdownAllRequest {
    #[serde(default)]
    pub stop_capture: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct PeerLinkTelemetry {
    pub nat_type: Option<String>,
    pub lat_ms: Option<f32>,
    pub loss_pct: Option<f32>,
    pub relayed: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct ActiveStreamTelemetry {
    pub target_device_id: String,
    pub target_device_name: String,
    pub resolution: String,
    pub fps: u32,
    pub bitrate_kbps: u32,
    pub route_label: String,
    pub rtt_ms: Option<u64>,
    pub loss_pct: Option<f32>,
    pub relayed: bool,
    pub is_lan: bool,
    pub encoder_profile: EncoderProfile,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteProbeResult {
    pub endpoint: String,
    pub route_type: String,
    #[serde(default)]
    pub relayed: bool,
    pub reachable: bool,
    pub rtt_ms: Option<u64>,
    pub capture_busy: bool,
    pub active_controller_name: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransferDirection {
    Upload,
    Download,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransferStatus {
    Queued,
    Probing,
    Transferring,
    Verifying,
    Completed,
    Failed,
    Cancelled,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferRecord {
    pub transfer_id: String,
    pub batch_id: String,
    pub direction: TransferDirection,
    pub peer_device_id: String,
    pub peer_device_name: String,
    pub display_name: String,
    pub kind: TransferKind,
    pub total_bytes: u64,
    pub transferred_bytes: u64,
    pub speed_bps: u64,
    pub eta_secs: Option<u64>,
    pub route_label: Option<String>,
    pub status: TransferStatus,
    pub error: Option<String>,
    pub landed_path: Option<String>,
    pub started_at: i64,
    pub finished_at: Option<i64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Ipv6RepairResponse {
    pub checked_physical: usize,
    pub enabled_adapters: Vec<String>,
    pub already_enabled: usize,
    #[serde(default)]
    pub ipv6_addrs_after: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonStatusResponse {
    pub logged_in: bool,
    pub username: Option<String>,
    pub device_id: Option<String>,
    pub device_name: String,
    pub coord_connected: bool,
    pub active_coord_url: Option<String>,
    pub active_target_device_id: Option<String>,
    pub local_ipv6_addrs: Vec<String>,
    #[serde(default)]
    pub local_lan_addrs: Vec<String>,
    pub local_mesh_ip: Option<String>,
    #[serde(default)]
    pub proxy_tun_detected: Option<String>,
    #[serde(default)]
    pub mesh_nat_type: Option<String>,
    #[serde(default)]
    pub peer_telemetry: HashMap<String, PeerLinkTelemetry>,
    #[serde(default)]
    pub active_outbound_stream: Option<ActiveStreamTelemetry>,
    pub capture_online: bool,
    pub capture_busy: bool,
    #[serde(default)]
    pub terminal_ready: bool,
    #[serde(default)]
    pub native_stream_active: bool,
    #[serde(default)]
    pub active_controller_name: Option<String>,
    #[serde(default)]
    pub active_stream_summary: Option<String>,
    #[serde(default)]
    pub active_route_summary: Option<String>,
    #[serde(default)]
    pub gamepad_driver_ready: bool,
    #[serde(default)]
    pub virtual_display_ready: bool,
    #[serde(default)]
    pub shared_drive_used_bytes: u64,
    #[serde(default)]
    pub shared_drive_quota_bytes: u64,
    #[serde(default)]
    pub quic_listening: bool,
    pub session_state: SessionState,
    pub settings: DaemonConfig,
}

/// Adjacently tagged to support arrays as SSE event payloads.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", content = "data")]
pub enum IpcEvent {
    TransferUpdate(TransferRecord),
    FileReceived {
        display_name: String,
        landed_path: String,
        from_device_name: String,
        auto_copy_clipboard: bool,
    },
    DevicesUpdated(Vec<DeviceSummary>),
    StatusUpdated,
    TakeoverNotice {
        by_device_name: String,
    },
    ClipboardTextReceived {
        text: String,
        from_device_name: String,
    },
    Notification {
        level: String,
        title: String,
        body: String,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn directory_drop_preserves_file_identity_and_large_sizes() -> serde_json::Result<()> {
        let body = json!({
            "paths": ["dir"],
            "verified_files": [
                {"path":"dir/a", "volume_serial":7, "file_index_high":1,
                 "file_index_low":2, "size":0},
                {"path":"dir/b", "volume_serial":7, "file_index_high":3,
                 "file_index_low":u32::MAX, "size":u64::MAX}
            ]
        });
        let request: DropRequest = serde_json::from_value(body.clone())?;
        assert_eq!(request.verified_files.len(), 2);
        assert_eq!(request.verified_files[1].size, u64::MAX);
        assert_eq!(
            serde_json::to_value(request)?["verified_files"],
            body["verified_files"]
        );
        assert!(serde_json::from_value::<DropRequest>(json!({
            "paths":["dir"], "verified_files":[{"path":"dir/a"}]
        }))
        .is_err());
        Ok(())
    }

    #[test]
    fn stream_stop_accepts_legacy_and_scoped_bodies() -> serde_json::Result<()> {
        for body in [json!({}), json!({"session_id": null})] {
            assert_eq!(
                serde_json::from_value::<StreamStopRequest>(body)?,
                StreamStopRequest::default()
            );
        }
        let body = json!({"session_id":"stream-1"});
        let stop: StreamStopRequest = serde_json::from_value(body.clone())?;
        assert_eq!(stop.session_id.as_deref(), Some("stream-1"));
        assert_eq!(serde_json::to_value(stop)?, body);
        Ok(())
    }

    #[test]
    fn capture_fec_and_encoder_wire_values() -> serde_json::Result<()> {
        let request = CaptureFecConfigRequest { fec_percentage: 25 };
        let body = json!({"fec_percentage": 25});
        assert_eq!(serde_json::to_value(request)?, body);
        assert_eq!(
            serde_json::from_value::<CaptureFecConfigRequest>(body)?,
            request
        );
        assert_eq!(
            serde_json::from_value::<CaptureFecConfigRequest>(json!({}))?.fec_percentage,
            0
        );
        for (profile, wire) in [
            (EncoderProfile::UltraSharp, "UltraSharp"),
            (EncoderProfile::Balanced, "Balanced"),
            (EncoderProfile::EsportsLowLatency, "EsportsLowLatency"),
            (EncoderProfile::WanStable, "wan_stable"),
        ] {
            let request = CaptureEncoderProfileRequest { profile };
            assert_eq!(serde_json::to_value(request)?, json!({"profile": wire}));
        }
        Ok(())
    }

    #[test]
    fn capture_claim_preserves_requester_and_unpair_supports_stable_ids() -> serde_json::Result<()>
    {
        let legacy: CaptureClaimRequest = serde_json::from_value(json!({"stream_summary":"live"}))?;
        assert!(legacy.requester_device_id.is_empty());
        assert_eq!(legacy.stream_summary.as_deref(), Some("live"));
        assert!(serde_json::from_value::<CaptureTakeoverRequest>(json!({})).is_err());
        let body = json!({"requester_device_id":"dev", "requester_name":"Laptop",
                          "stream_summary":"live", "route_summary":"direct"});
        let claim: CaptureClaimRequest = serde_json::from_value(body.clone())?;
        let takeover: CaptureTakeoverRequest =
            serde_json::from_value(serde_json::to_value(claim)?)?;
        assert_eq!(serde_json::to_value(takeover)?, body);
        let old: CaptureUnpairRequest = serde_json::from_value(json!({"client_name":"Laptop"}))?;
        assert_eq!(old.client_uuid, None);
        let pair: CaptureAutoPairResponse = serde_json::from_value(json!({
            "paired":true, "permissions_granted":true, "message":"ok", "capture_client_uuid":"uuid-1"
        }))?;
        let unpair = CaptureUnpairRequest {
            client_name: old.client_name,
            client_uuid: pair.capture_client_uuid,
        };
        assert_eq!(
            serde_json::to_value(unpair)?,
            json!({"client_name":"Laptop","client_uuid":"uuid-1"})
        );
        Ok(())
    }

    #[test]
    fn earlier_daemons_may_omit_tunnel_diagnostics() -> serde_json::Result<()> {
        let probe: RouteProbeResult = serde_json::from_value(json!({
            "endpoint":"https://10.126.1.2:29876", "route_type":"Mesh",
            "reachable":true, "capture_busy":false
        }))?;
        assert!(!probe.relayed);
        let status: DaemonStatusResponse = serde_json::from_value(json!({
            "logged_in":false, "device_name":"PC", "coord_connected":false,
            "local_ipv6_addrs":[], "capture_online":false, "capture_busy":false,
            "session_state":"Active", "settings":{}
        }))?;
        assert_eq!(status.mesh_nat_type, None);
        assert_eq!(status.proxy_tun_detected, None);
        assert!(!status.terminal_ready);
        assert!(!status.native_stream_active);
        assert!(status.settings.allow_cloud_relay_emergency);
        Ok(())
    }

    #[test]
    fn sse_tags_are_stable_for_array_unit_and_object_payloads() -> serde_json::Result<()> {
        for event in [
            json!({"type":"DevicesUpdated","data":[]}),
            json!({"type":"StatusUpdated"}),
            json!({"type":"TakeoverNotice","data":{"by_device_name":"电脑"}}),
        ] {
            let decoded: IpcEvent = serde_json::from_value(event.clone())?;
            assert_eq!(serde_json::to_value(decoded)?, event);
        }
        Ok(())
    }

    #[test]
    fn wire_additions_remain_backwards_compatible_when_omitted() -> serde_json::Result<()> {
        let mesh: MeshConfig = serde_json::from_value(json!({
            "network_name": "moondrop-acct",
            "network_secret": "sec",
            "assigned_ipv4": "10.126.1.1/24",
            "relays": [],
            "account_shared_secret": "shared"
        }))?;
        assert!(mesh.stun_udp.is_empty());
        assert!(mesh.stun_tcp.is_empty());
        assert!(mesh.stun_ipv6.is_empty());

        let drop_legacy: DropRequest = serde_json::from_value(json!({
            "paths": ["C:\\temp\\a.txt"],
            "target_device_id": null,
            "active_host_hint": null
        }))?;
        assert_eq!(drop_legacy.drop_id, None);
        assert!(drop_legacy.verified_files.is_empty());
        let drop_with_id: DropRequest = serde_json::from_value(json!({
            "paths": ["C:\\temp\\a.txt"],
            "target_device_id": "dev-1",
            "active_host_hint": null,
            "drop_id": "drop-uuid-123"
        }))?;
        assert_eq!(drop_with_id.drop_id.as_deref(), Some("drop-uuid-123"));

        let apps_legacy: RemoteAppsResponse = serde_json::from_value(json!({
            "apps": ["Desktop"]
        }))?;
        assert!(apps_legacy.app_entries.is_empty());
        let apps_rich: RemoteAppsResponse = serde_json::from_value(json!({
            "apps": ["Desktop", "Virtual Desktop"],
            "app_entries": [
                {"id": 1001, "name": "Desktop"},
                {"id": 2002, "name": "Virtual Desktop", "virtual_display": true}
            ]
        }))?;
        assert_eq!(
            apps_rich.app_entries,
            vec![
                RemoteAppEntry {
                    id: 1001,
                    name: "Desktop".into(),
                    virtual_display: false,
                },
                RemoteAppEntry {
                    id: 2002,
                    name: "Virtual Desktop".into(),
                    virtual_display: true,
                },
            ]
        );

        let ping_legacy: PeerPingResponse = serde_json::from_value(json!({
            "device_id": "dev-1",
            "device_name": "Host",
            "session_state": "Active",
            "capture_online": true,
            "capture_busy": false,
            "active_controller_device_id": null,
            "active_controller_name": null,
            "allow_control": true,
            "allow_file_drop": true,
            "server_time": 123456
        }))?;
        assert_eq!(ping_legacy.capture_server_id, None);
        let ping_with_id: PeerPingResponse = serde_json::from_value(json!({
            "device_id": "dev-1",
            "device_name": "Host",
            "session_state": "Active",
            "capture_online": true,
            "capture_busy": false,
            "active_controller_device_id": null,
            "active_controller_name": null,
            "capture_server_id": "capture-uid-01",
            "allow_control": true,
            "allow_file_drop": true,
            "server_time": 123456
        }))?;
        assert_eq!(
            ping_with_id.capture_server_id.as_deref(),
            Some("capture-uid-01")
        );

        let pair_legacy: CaptureAutoPairResponse = serde_json::from_value(json!({
            "paired": true,
            "permissions_granted": true,
            "message": "ok"
        }))?;
        assert_eq!(pair_legacy.capture_server_id, None);
        assert_eq!(pair_legacy.capture_client_uuid, None);
        let pair_with_id: CaptureAutoPairResponse = serde_json::from_value(json!({
            "paired": true,
            "permissions_granted": true,
            "message": "ok",
            "capture_server_id": "capture-uid-02"
        }))?;
        assert_eq!(
            pair_with_id.capture_server_id.as_deref(),
            Some("capture-uid-02")
        );

        let connect_legacy: ConnectDeviceRequest = serde_json::from_value(json!({
            "mode": "Stream",
            "force_takeover": false
        }))?;
        assert_eq!(connect_legacy.app_id, None);
        let connect_with_id: ConnectDeviceRequest = serde_json::from_value(json!({
            "mode": "Stream",
            "force_takeover": false,
            "app_name": "Desktop",
            "app_id": 881448767
        }))?;
        assert_eq!(connect_with_id.app_id, Some(881_448_767));

        let devices_legacy: DeviceListResponse = serde_json::from_value(json!({
            "devices": [],
            "server_time": 1700000000
        }))?;
        assert_eq!(devices_legacy.revocation_gen, 0);
        let devices_with_gen: DeviceListResponse = serde_json::from_value(json!({
            "devices": [],
            "server_time": 1700000000,
            "revocation_gen": 7
        }))?;
        assert_eq!(devices_with_gen.revocation_gen, 7);
        Ok(())
    }

    #[test]
    fn ssh_connect_request_zeroizes_password_on_drop() {
        let mut secret = String::with_capacity(64);
        secret.push_str("super-secret-ssh-password-!@#");
        let cap = secret.capacity();
        assert!(cap >= 64);

        let mut req = SshConnectRequest {
            profile_id: None,
            target_device_id: None,
            host: Some("127.0.0.1".into()),
            port: 22,
            username: "local".into(),
            password: Some(secret),
            private_key_path: None,
            cols: 80,
            rows: 24,
            trust_host_fingerprint: None,
        };

        // Verify the exact zeroization routine called by Drop wipes and clears the secret buffer.
        req.zeroize_secrets();
        {
            let cleared = req.password.as_ref().expect("Option remains Some");
            assert!(cleared.is_empty());
            assert_eq!(cleared.capacity(), cap);
        }

        // Verify Drop::drop executes when SshConnectRequest goes out of scope.
        let before = SSH_CONNECT_REQUEST_DROPS.with(std::cell::Cell::get);
        drop(req);
        let after = SSH_CONNECT_REQUEST_DROPS.with(std::cell::Cell::get);
        assert_eq!(after, before + 1);

        // Dropping with None or empty password must also succeed cleanly.
        let none_req = SshConnectRequest {
            profile_id: None,
            target_device_id: None,
            host: None,
            port: 22,
            username: "local".into(),
            password: None,
            private_key_path: None,
            cols: 80,
            rows: 24,
            trust_host_fingerprint: None,
        };
        drop(none_req);
        let empty_req = SshConnectRequest {
            profile_id: None,
            target_device_id: None,
            host: None,
            port: 22,
            username: "local".into(),
            password: Some(String::new()),
            private_key_path: None,
            cols: 80,
            rows: 24,
            trust_host_fingerprint: None,
        };
        drop(empty_req);
        assert_eq!(
            SSH_CONNECT_REQUEST_DROPS.with(std::cell::Cell::get),
            before + 3
        );
    }
}
