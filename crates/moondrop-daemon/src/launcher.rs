//! Native MoonDrop 3.0 stream player host (`moondrop-player`), terminal launcher,
//! remote system controls, clipboard sync, and shared drive transfer orchestration.
//!
//! Zero external stream-client or rescue-client binary discovery or spawning.

use crate::{
    capture_ctrl::CaptureServerIdentity,
    state::{atomic_write, Shared},
    terminal_mgr::LocalTerminalOpenRequest,
    transfer_client::{probe_device_routes, PeerRoute, Probe},
    transfer_server::{LeaseAction, LeaseEvent},
};
use anyhow::{Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use moondrop_core::{
    config::{
        CaptureSystemKeys, DaemonConfig, DesktopMode, RoutePolicy, StreamConfig, StreamDisplayMode,
        WindowSizePreset as CoreWindowSizePreset,
    },
    protocol::*,
};
use moondrop_player::{
    dpapi_protect, dpapi_unprotect, ClientIdentity, ConnectionBackend, InputBindingConfig,
    LunarBarState, LunarTelemetrySnapshot, MonitorGeometry, NativeEvent, NativeStartParams,
    NvHttpClient, NvHttpTarget, PairCancelHandle, PairOutcomeError, PairedIdentity, PhysicalKey,
    RenderPath, RouteKind, SessionCoordinator, StreamPlan, TerminationReason, VideoFormat,
    WindowMode, WindowModeController, WindowSizePreset as PlayerWindowSizePreset,
};
use reqwest::{Method, StatusCode};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    path::{Path, PathBuf},
    process::Stdio,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::AsyncReadExt,
    time::{sleep, timeout},
};
use uuid::Uuid;

#[cfg(windows)]
#[doc(hidden)]
pub use crate::desktop_win::session_command;

const CAPTURE_OFFLINE: &str = "无法连接对方本地采集服务，请确认对方已启动 MoonDrop 采集服务";
const PAIR_FAILED: &str = "本地采集服务配对失败，请检查对方服务并重试";
const NO_ROUTE: &str = "无法连接对方设备，请检查对方是否在线及组网状态";
const VIDEO_RELAY_BLOCKED: &str =
    "当前跨网 P2P 直连打洞未成功，已阻止视频流走云中转；请检查防火墙直连放行，或在「设置→网络」手动开启「允许云中继应急」或改用应急终端";

// Only static, localized diagnostics may cross IPC. Never forward peer bodies or URLs.
type ConnectResult<T> = Result<T, &'static str>;

/// Serializable one-time `StreamPlan` DTO returned to `moondrop-ui` so it can launch the
/// native D3D11 streaming window without touching external client processes.
///
/// N2-01: Carries the decrypted paired mTLS identity (`client_cert_pem`, `client_key_pem`,
/// `client_unique_id`, `server_cert_pem`) over authenticated loopback IPC (`Cache-Control: no-store`)
/// so interactive `moondrop-ui` can authenticate even when `MoonDropService` runs as `LocalSystem`.
/// Custom `Debug` redacts `client_key_pem` and `Drop` volatile-zeroizes it in memory.
#[derive(Clone, Serialize, Deserialize)]
pub struct StreamPlanDto {
    pub session_id: String,
    pub device_id: String,
    pub device_alias: String,
    pub target_addr: String,
    pub http_port: u16,
    pub https_port: u16,
    pub rtsp_port: u16,
    pub expected_server_id: String,
    pub app_id: u32,
    pub app_name: String,
    pub route_kind: String,
    pub max_bitrate_kbps: u32,
    pub max_fps: u32,
    #[serde(default)]
    pub yuv444: bool,
    /// A legacy player receives RelayedEmergency for this route, keeping its budget conservative.
    #[serde(default)]
    pub mesh_route_unverified: bool,
    /// None means the older host did not confirm the setting.
    #[serde(default)]
    pub applied_encoder_profile: Option<moondrop_core::config::EncoderProfile>,
    #[serde(default)]
    pub applied_fec_percentage: Option<u8>,
    pub expires_at_ms: u64,
    pub quit_after: bool,
    pub authorized_to_quit: bool,
    pub bar_hold_hotkey: String,
    pub release_double_tap_hotkey: String,
    #[serde(default)]
    pub client_cert_pem: Option<String>,
    #[serde(default)]
    pub client_key_pem: Option<String>,
    #[serde(default)]
    pub client_unique_id: Option<String>,
    #[serde(default)]
    pub server_cert_pem: Option<String>,
}

impl std::fmt::Debug for StreamPlanDto {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StreamPlanDto")
            .field("session_id", &self.session_id)
            .field("device_id", &self.device_id)
            .field("device_alias", &self.device_alias)
            .field("target_addr", &self.target_addr)
            .field("http_port", &self.http_port)
            .field("https_port", &self.https_port)
            .field("rtsp_port", &self.rtsp_port)
            .field("expected_server_id", &self.expected_server_id)
            .field("app_id", &self.app_id)
            .field("app_name", &self.app_name)
            .field("route_kind", &self.route_kind)
            .field("max_bitrate_kbps", &self.max_bitrate_kbps)
            .field("max_fps", &self.max_fps)
            .field("expires_at_ms", &self.expires_at_ms)
            .field("quit_after", &self.quit_after)
            .field("authorized_to_quit", &self.authorized_to_quit)
            .field("bar_hold_hotkey", &self.bar_hold_hotkey)
            .field("release_double_tap_hotkey", &self.release_double_tap_hotkey)
            .field("has_client_cert", &self.client_cert_pem.is_some())
            .field(
                "client_key_pem",
                &self.client_key_pem.as_ref().map(|_| "<redacted>"),
            )
            .field("client_unique_id", &self.client_unique_id)
            .field("has_server_cert", &self.server_cert_pem.is_some())
            .finish()
    }
}

impl Drop for StreamPlanDto {
    fn drop(&mut self) {
        crate::state::wipe_opt_string(&mut self.client_key_pem);
    }
}

/// Decrypted paired mTLS credentials handed off once in `StreamPlanDto` (`N2-01`).
pub struct PairedStreamCredentials {
    pub client_cert_pem: String,
    pub client_key_pem: String,
    pub client_unique_id: String,
    pub server_cert_pem: Option<String>,
}

impl Drop for PairedStreamCredentials {
    fn drop(&mut self) {
        crate::state::wipe_string(&mut self.client_key_pem);
    }
}

fn route_kind_label(kind: RouteKind) -> &'static str {
    match kind {
        RouteKind::DirectLan => "DirectLan",
        RouteKind::DirectIpv6 => "DirectIpv6",
        RouteKind::DirectP2p => "DirectP2p",
        RouteKind::RelayedEmergency => "RelayedEmergency",
    }
}

fn map_window_size_preset(preset: CoreWindowSizePreset) -> PlayerWindowSizePreset {
    match preset {
        CoreWindowSizePreset::Auto => PlayerWindowSizePreset::Auto,
        CoreWindowSizePreset::Hd720 => PlayerWindowSizePreset::P720,
        CoreWindowSizePreset::Hd900 => PlayerWindowSizePreset::P900,
        CoreWindowSizePreset::Fhd1080 => PlayerWindowSizePreset::P1080,
        CoreWindowSizePreset::WorkArea => PlayerWindowSizePreset::WorkArea,
    }
}

fn parse_key_token(token: &str) -> Option<PhysicalKey> {
    match token.trim().to_ascii_lowercase().as_str() {
        "lctrl" | "leftctrl" | "ctrl" => Some(PhysicalKey::LCTRL),
        "rctrl" | "rightctrl" => Some(PhysicalKey::RCTRL),
        "lalt" | "leftalt" | "alt" => Some(PhysicalKey::LALT),
        "ralt" | "rightalt" => Some(PhysicalKey::RALT),
        "lshift" | "leftshift" | "shift" => Some(PhysicalKey::LSHIFT),
        "rshift" | "rightshift" => Some(PhysicalKey::RSHIFT),
        "lwin" | "leftwin" => Some(PhysicalKey::LWIN),
        "rwin" | "rightwin" => Some(PhysicalKey::RWIN),
        _ => None,
    }
}

/// Converts `StreamConfig` hotkey strings into a validated `moondrop_player::InputBindingConfig`.
pub fn build_input_binding_config(stream: &StreamConfig) -> InputBindingConfig {
    let mut cfg = InputBindingConfig {
        capture_system_keys: stream.capture_system_keys != CaptureSystemKeys::Never,
        relative_mouse: !stream.absolute_mouse,
        ..InputBindingConfig::default()
    };
    let parsed_hold: Vec<PhysicalKey> = stream
        .bar_hold_hotkey
        .split('+')
        .filter_map(parse_key_token)
        .collect();
    if !parsed_hold.is_empty() {
        cfg.hold_keys = parsed_hold;
    }
    let release_lower = stream.release_double_tap_hotkey.trim().to_ascii_lowercase();
    if let Some(key_name) = release_lower.strip_prefix("double") {
        if let Some(pk) = parse_key_token(key_name) {
            cfg.release_tap_key = pk;
        }
    } else if let Some(pk) = parse_key_token(&release_lower) {
        cfg.release_tap_key = pk;
    }
    if cfg.validate().is_err() {
        InputBindingConfig::default()
    } else {
        cfg
    }
}

fn parse_resolution(res: &str) -> (u32, u32) {
    res.split_once('x')
        .and_then(|(w, h)| Some((w.parse().ok()?, h.parse().ok()?)))
        .unwrap_or((1920, 1080))
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// Daemon-side control backend for `moondrop_player::SessionCoordinator`.
/// Actual D3D11/FFmpeg/WASAPI rendering runs in the interactive `moondrop-ui` process
/// using the one-time `StreamPlan` published here.
#[derive(Default)]
struct DaemonPlanBackend {
    neutralized: usize,
    stopped: usize,
}

impl ConnectionBackend for DaemonPlanBackend {
    fn start(
        &mut self,
        _params: &NativeStartParams,
        _sink: Arc<dyn Fn(u64, NativeEvent) + Send + Sync>,
    ) -> Result<(), i32> {
        Ok(())
    }

    fn wake_video_puller(&mut self, _generation: u64) {}

    fn stop(&mut self, _generation: u64) {
        self.stopped += 1;
    }

    fn neutralize_input(&mut self) {
        self.neutralized += 1;
    }

    fn quit_authorized_app(&mut self) -> Result<(), String> {
        Ok(())
    }
}

#[derive(Default)]
struct CaptureSettings {
    remote: Option<Arc<RemoteLease>>,
    mesh_route_unverified: bool,
    encoder: Option<moondrop_core::config::EncoderProfile>,
    fec: Option<u8>,
}

struct ActiveNativeSession {
    remote: Option<Arc<RemoteLease>>,
    coordinator: SessionCoordinator<DaemonPlanBackend>,
    plan_dto: StreamPlanDto,
    plan_claimed: bool,
    telemetry: ActiveStreamTelemetry,
    window_ctrl: WindowModeController,
    lunar_bar: LunarBarState,
    #[allow(dead_code)]
    input_bindings: InputBindingConfig,
    minimized: bool,
    _lease: Box<dyn Send + 'static>,
}

/// Thread-safe host tracking the live native `moondrop-player` session on this daemon.
#[derive(Default)]
pub struct NativePlayerHost {
    active: Mutex<Option<ActiveNativeSession>>,
}

struct RemoteLease {
    app: std::sync::Weak<crate::state::AppState>,
    device: String,
    route: PeerRoute,
    session: String,
    generation: String,
    released: AtomicBool,
}
impl RemoteLease {
    async fn release_now(&self) {
        if !self.released.swap(true, Ordering::AcqRel) {
            let _ = self.send(LeaseAction::Release).await;
        }
    }

    async fn send(&self, action: LeaseAction) -> ConnectResult<()> {
        let state = self.app.upgrade().ok_or(NO_ROUTE)?;
        send_lease(
            &state,
            &self.device,
            &self.route,
            LeaseEvent {
                session_id: self.session.clone(),
                auth_generation: self.generation.clone(),
                action,
            },
        )
        .await
    }
}
async fn send_lease(
    state: &Shared,
    device: &str,
    route: &PeerRoute,
    event: LeaseEvent,
) -> ConnectResult<()> {
    route
        .request(
            Method::POST,
            "capture/lease",
            &grant(state, device, Capability::CaptureLaunch).await?,
        )
        .timeout(Duration::from_secs(5))
        .json(&event)
        .send()
        .await
        .and_then(|r| r.error_for_status())
        .map_err(|_| "远程控制租约已失效")?;
    Ok(())
}
impl Drop for RemoteLease {
    fn drop(&mut self) {
        if *self.released.get_mut() {
            return;
        }
        if let Some(state) = self.app.upgrade() {
            let app = state.clone();
            let event = LeaseEvent {
                session_id: self.session.clone(),
                auth_generation: self.generation.clone(),
                action: LeaseAction::Release,
            };
            let device = self.device.clone();
            let route = self.route.clone();
            if tokio::runtime::Handle::try_current().is_ok() {
                state.tasks.spawn(async move {
                    let _ = send_lease(&app, &device, &route, event).await;
                });
            }
        }
    }
}
impl NativePlayerHost {
    pub(crate) async fn lease_signal(&self, id: &str, first: bool) -> ConnectResult<()> {
        let remote = self
            .active
            .lock()
            .unwrap()
            .as_ref()
            .filter(|s| s.plan_claimed && s.plan_dto.session_id == id)
            .and_then(|s| s.remote.clone())
            .ok_or("串流会话已失效")?;
        remote
            .send(if first {
                LeaseAction::FirstFrameConfirmed
            } else {
                LeaseAction::Renew
            })
            .await
    }

    pub fn is_active(&self) -> bool {
        self.active.lock().unwrap().is_some()
    }

    pub fn active_telemetry(&self) -> Option<ActiveStreamTelemetry> {
        self.active
            .lock()
            .unwrap()
            .as_ref()
            .map(|s| s.telemetry.clone())
    }

    pub fn active_target_device_id(&self) -> Option<String> {
        self.active
            .lock()
            .unwrap()
            .as_ref()
            .map(|s| s.plan_dto.device_id.clone())
    }

    /// Consumes the armed one-time `StreamPlan` for handoff to `moondrop-ui`, immediately
    /// wiping the stored `client_key_pem` inside `NativePlayerHost` after handoff (`N2-01`).
    pub fn claim_plan(&self, state: &Shared, id: Option<&str>) -> Option<StreamPlanDto> {
        let mut guard = self.active.lock().unwrap();
        let session = guard.as_mut()?;
        if session.plan_claimed || id.is_some_and(|id| id != session.plan_dto.session_id) {
            return None;
        }
        if now_ms() >= session.plan_dto.expires_at_ms {
            Self::release(&mut guard, state, TerminationReason::Cancelled);
            return None;
        }
        session.plan_claimed = true;
        let handoff = session.plan_dto.clone();
        crate::state::wipe_opt_string(&mut session.plan_dto.client_key_pem);
        session.plan_dto.client_key_pem = None;
        Some(handoff)
    }

    pub fn peek_stream_plan(&self) -> Option<StreamPlanDto> {
        self.active
            .lock()
            .unwrap()
            .as_ref()
            .map(|s| s.plan_dto.clone())
    }

    /// Arms a new exclusive `moondrop-player` session, releasing any prior session first.
    pub fn begin_session(
        &self,
        state: &Shared,
        plan: StreamPlan,
        app_name: String,
        stream_cfg: &StreamConfig,
        telemetry: ActiveStreamTelemetry,
        paired_creds: Option<PairedStreamCredentials>,
    ) -> ConnectResult<StreamPlanDto> {
        self.arm(
            state,
            plan,
            app_name,
            (stream_cfg, CaptureSettings::default()),
            telemetry,
            paired_creds,
        )
    }

    fn arm(
        &self,
        state: &Shared,
        plan: StreamPlan,
        app_name: String,
        (stream_cfg, applied): (&StreamConfig, CaptureSettings),
        telemetry: ActiveStreamTelemetry,
        paired_creds: Option<PairedStreamCredentials>,
    ) -> ConnectResult<StreamPlanDto> {
        let mut guard = self.active.lock().unwrap();
        Self::release(&mut guard, state, TerminationReason::Cancelled);
        let dto = StreamPlanDto {
            session_id: plan.session_id.clone(),
            device_id: plan.device_id.clone(),
            device_alias: plan.device_alias.clone(),
            target_addr: plan.target_addr.clone(),
            http_port: plan.http_port,
            https_port: plan.https_port,
            rtsp_port: plan.rtsp_port,
            expected_server_id: plan.expected_server_id.clone(),
            app_id: plan.app_id,
            app_name,
            route_kind: route_kind_label(plan.route_kind).to_owned(),
            mesh_route_unverified: applied.mesh_route_unverified,
            applied_encoder_profile: applied.encoder,
            applied_fec_percentage: applied.fec,
            max_bitrate_kbps: plan.max_bitrate_kbps,
            max_fps: plan.max_fps,
            yuv444: stream_cfg.effective_yuv444(telemetry.is_lan),
            expires_at_ms: plan.expires_at_ms,
            quit_after: plan.quit_after,
            authorized_to_quit: plan.authorized_to_quit,
            bar_hold_hotkey: stream_cfg.bar_hold_hotkey.clone(),
            release_double_tap_hotkey: stream_cfg.release_double_tap_hotkey.clone(),
            client_cert_pem: paired_creds.as_ref().map(|c| c.client_cert_pem.clone()),
            client_key_pem: paired_creds.as_ref().map(|c| c.client_key_pem.clone()),
            client_unique_id: paired_creds.as_ref().map(|c| c.client_unique_id.clone()),
            server_cert_pem: paired_creds
                .as_ref()
                .and_then(|c| c.server_cert_pem.clone()),
        };

        let mut coordinator = SessionCoordinator::new(DaemonPlanBackend::default());
        coordinator
            .begin_plan(plan.clone(), now_ms())
            .map_err(|_| "原生串流会话被占用或计划已过期，请重试")?;

        let (width, height) = parse_resolution(&telemetry.resolution);
        let monitor = MonitorGeometry {
            monitor_id: 1,
            adapter_luid: 1,
            dpi: 96,
            rc_monitor: (0, 0, width as i32, height as i32),
            rc_work: (0, 0, width as i32, (height as i32 - 40).max(360)),
        };
        let initial_preset = map_window_size_preset(stream_cfg.window_size);
        let mut window_ctrl = WindowModeController::new(
            initial_preset,
            monitor,
            (width, height),
            telemetry.fps,
            true,
        );
        let desired_mode = match stream_cfg.display_mode {
            StreamDisplayMode::Borderless => WindowMode::BorderlessFullscreen,
            StreamDisplayMode::Fullscreen => WindowMode::ExclusiveFullscreen,
            StreamDisplayMode::Windowed => WindowMode::Windowed(initial_preset),
        };
        let _ = window_ctrl.set_mode(desired_mode);

        let lunar_telem = LunarTelemetrySnapshot {
            device_alias: plan.device_alias,
            route_kind: plan.route_kind,
            rtt_ms: telemetry.rtt_ms.map(|v| v as f32),
            video_format: if stream_cfg.hdr {
                VideoFormat::HEVC_MAIN10
            } else {
                VideoFormat::HEVC_MAIN
            },
            width,
            height,
            stream_fps: telemetry.fps,
            display_hz: telemetry.fps as f32,
            render_path: RenderPath::DirectSample,
            hdr10_active: stream_cfg.hdr,
            hdr_error: None,
            drop_overlay_active: false,
            pending_drop_batches: 0,
        };
        let mut lunar_bar = LunarBarState::new(lunar_telem, window_ctrl.mode);
        lunar_bar.mute_on_focus_loss = stream_cfg.mute_on_focus_loss;
        lunar_bar.audio_on_host = stream_cfg.audio_on_host;

        let input_bindings = build_input_binding_config(stream_cfg);
        state
            .update(|p| p.active_target_device_id = Some(plan.device_id.clone()))
            .map_err(|_| "无法保存目标设备，请检查数据目录权限")?;
        let lease = Box::new(state.transfers.begin_stream());

        *guard = Some(ActiveNativeSession {
            remote: applied.remote,
            coordinator,
            plan_dto: dto.clone(),
            plan_claimed: false,
            telemetry,
            window_ctrl,
            lunar_bar,
            input_bindings,
            minimized: false,
            _lease: lease,
        });
        drop(guard);
        state.emit(IpcEvent::StatusUpdated);
        Ok(dto)
    }

    /// Applies a `StreamWindowAction` to the live native session state machine.
    pub fn apply_window_action(
        &self,
        state: &Shared,
        action: StreamWindowAction,
    ) -> StreamWindowResponse {
        let mut guard = self.active.lock().unwrap();
        let Some(session) = guard.as_mut() else {
            return StreamWindowResponse::default();
        };
        match action {
            StreamWindowAction::Minimize => {
                session.minimized = true;
                StreamWindowResponse {
                    acted: true,
                    running: true,
                    minimized: true,
                }
            }
            StreamWindowAction::Restore => {
                session.minimized = false;
                StreamWindowResponse {
                    acted: true,
                    running: true,
                    minimized: false,
                }
            }
            StreamWindowAction::ToggleMinimize => {
                session.minimized = !session.minimized;
                StreamWindowResponse {
                    acted: true,
                    running: true,
                    minimized: session.minimized,
                }
            }
            StreamWindowAction::Resize(preset) => {
                session.minimized = false;
                let mode = WindowMode::Windowed(map_window_size_preset(preset));
                let _ = session.window_ctrl.set_mode(mode);
                session.lunar_bar.window_mode = session.window_ctrl.mode;
                StreamWindowResponse {
                    acted: true,
                    running: true,
                    minimized: false,
                }
            }
            StreamWindowAction::Close => {
                Self::release(&mut guard, state, TerminationReason::UserDisconnect);
                StreamWindowResponse {
                    acted: true,
                    running: false,
                    minimized: false,
                }
            }
        }
    }

    fn release(
        active: &mut Option<ActiveNativeSession>,
        state: &Shared,
        reason: TerminationReason,
    ) -> Option<Arc<RemoteLease>> {
        if let Some(mut session) = active.take() {
            session.coordinator.stop(reason);
            // The window controller and outbound transfer lease are owned by this session.
            // The inbound capture controller belongs to an independent remote peer.
            if !session.plan_claimed
                && state.snapshot().active_target_device_id.as_ref()
                    == Some(&session.plan_dto.device_id)
            {
                if let Err(err) = state.update(|p| {
                    if p.active_target_device_id.as_ref() == Some(&session.plan_dto.device_id) {
                        p.active_target_device_id = None;
                    }
                }) {
                    tracing::warn!("clear expired stream target: {err:#}");
                }
            }
            let remote = session.remote.take();
            drop(session);
            state.emit(IpcEvent::StatusUpdated);
            return remote;
        }
        None
    }
    pub(crate) fn reap_expired(&self, state: &Shared) {
        let mut guard = self.active.lock().unwrap();
        if guard
            .as_ref()
            .is_some_and(|s| !s.plan_claimed && now_ms() >= s.plan_dto.expires_at_ms)
        {
            Self::release(&mut guard, state, TerminationReason::Cancelled);
        }
    }
    pub(crate) fn invalidate_pending(&self, state: &Shared) {
        let mut guard = self.active.lock().unwrap();
        if guard.as_ref().is_some_and(|s| !s.plan_claimed) {
            Self::release(&mut guard, state, TerminationReason::Cancelled);
        }
    }
    fn take_matching(
        &self,
        state: &Shared,
        id: Option<&str>,
        reason: TerminationReason,
    ) -> Option<Arc<RemoteLease>> {
        let mut guard = self.active.lock().unwrap();
        if id.is_none_or(|wanted| {
            guard
                .as_ref()
                .is_some_and(|s| s.plan_dto.session_id == wanted)
        }) {
            return Self::release(&mut guard, state, reason);
        }
        None
    }
    pub fn stop_matching(&self, state: &Shared, id: Option<&str>, reason: TerminationReason) {
        drop(self.take_matching(state, id, reason));
    }
    // Detach under the caller's IPC generation guard. Only wait for the network
    // after dropping both locks. A disconnected IPC client cannot cancel release.
    pub(crate) fn stop_matching_and_release(
        &self,
        state: &Shared,
        id: Option<&str>,
        reason: TerminationReason,
    ) -> impl std::future::Future<Output = ()> + 'static {
        let release = self
            .take_matching(state, id, reason)
            .map(|remote| state.tasks.spawn(async move { remote.release_now().await }));
        async move {
            if let Some(task) = release {
                let _ = timeout(Duration::from_secs(2), task).await;
            }
        }
    }
    pub fn stop_active_session(&self, state: &Shared, reason: TerminationReason) {
        self.stop_matching(state, None, reason);
    }
}

#[derive(Serialize, Deserialize)]
struct StoredPairIdentity {
    unique_id: String,
    cert_pem: String,
    key_dpapi_b64: String,
    server_id: String,
    server_cert_pem: Option<String>,
}

fn pair_identity_path(data_dir: &Path, device_id: &str) -> PathBuf {
    let safe: String = device_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    data_dir
        .join("player")
        .join("pairs")
        .join(format!("{safe}.json"))
}

pub fn save_paired_identity_for_device(
    data_dir: &Path,
    device_id: &str,
    paired: &PairedIdentity,
) -> Result<()> {
    save_paired_identity(data_dir, device_id, paired)
}

fn save_paired_identity(data_dir: &Path, device_id: &str, paired: &PairedIdentity) -> Result<()> {
    let protected = dpapi_protect(paired.client.key_pem.as_bytes())
        .map_err(|e| anyhow::anyhow!("DPAPI protect failed: {e}"))?;
    let record = StoredPairIdentity {
        unique_id: paired.client.unique_id.clone(),
        cert_pem: paired.client.cert_pem.clone(),
        key_dpapi_b64: STANDARD.encode(protected),
        server_id: paired.server_id.clone(),
        server_cert_pem: paired.server_cert_pem.clone(),
    };
    atomic_write(
        &pair_identity_path(data_dir, device_id),
        &serde_json::to_vec_pretty(&record)?,
    )
}

fn load_paired_identity(
    data_dir: &Path,
    device_id: &str,
) -> Option<(ClientIdentity, String, Option<String>)> {
    let bytes = fs::read(pair_identity_path(data_dir, device_id)).ok()?;
    let stored: StoredPairIdentity = serde_json::from_slice(&bytes).ok()?;
    let protected = STANDARD.decode(stored.key_dpapi_b64).ok()?;
    let key_bytes = dpapi_unprotect(&protected).ok()?;
    let key_pem = String::from_utf8(key_bytes.to_vec()).ok()?;
    Some((
        ClientIdentity {
            cert_pem: stored.cert_pem,
            key_pem,
            unique_id: stored.unique_id,
        },
        stored.server_id,
        stored.server_cert_pem,
    ))
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum OutputStream {
    StdoutOnly,
    Combined,
}

pub(crate) enum HiddenProcess {
    Console(Box<tokio::process::Child>),
    #[cfg(windows)]
    Service(crate::desktop_win::HiddenChild),
}

type CommandOutput = Box<dyn tokio::io::AsyncRead + Send + Unpin>;

impl HiddenProcess {
    pub(crate) async fn start(
        binary: &Path,
        args: &[&str],
        output: OutputStream,
        elevate: bool,
    ) -> Result<(Self, CommandOutput)> {
        #[cfg(windows)]
        if crate::desktop_win::service_session()? {
            let (child, stdout) =
                crate::desktop_win::HiddenChild::start(binary, args, output, elevate).await?;
            return Ok((Self::Service(child), Box::new(stdout)));
        }
        #[cfg(not(windows))]
        let _ = elevate;
        let mut command = tokio::process::Command::new(binary);
        if let Some(dir) = binary.parent().filter(|dir| !dir.as_os_str().is_empty()) {
            command.current_dir(dir);
        }
        #[cfg(windows)]
        command.creation_flags(windows::Win32::System::Threading::CREATE_NO_WINDOW.0);
        command.args(args).kill_on_drop(true).stdin(Stdio::null());
        match output {
            OutputStream::StdoutOnly => {
                let mut child = command
                    .stdout(Stdio::piped())
                    .stderr(Stdio::null())
                    .spawn()?;
                let stdout = child.stdout.take().context("missing child stdout")?;
                Ok((Self::Console(Box::new(child)), Box::new(stdout)))
            }
            OutputStream::Combined => {
                let (read, write) = std::io::pipe()?;
                let child = command
                    .stdout(Stdio::from(write.try_clone()?))
                    .stderr(Stdio::from(write))
                    .spawn()?;
                #[cfg(windows)]
                let read = std::os::windows::io::OwnedHandle::from(read);
                #[cfg(unix)]
                let read = std::os::fd::OwnedFd::from(read);
                let reader = tokio::fs::File::from_std(std::fs::File::from(read));
                Ok((Self::Console(Box::new(child)), Box::new(reader)))
            }
        }
    }

    pub(crate) async fn success(&mut self) -> Result<bool> {
        match self {
            Self::Console(child) => Ok(child.wait().await?.success()),
            #[cfg(windows)]
            Self::Service(child) => child.success().await,
        }
    }
}

pub async fn control_stream_window(
    state: &Shared,
    action: StreamWindowAction,
) -> Result<StreamWindowResponse> {
    let host_resp = state.native_player.apply_window_action(state, action);
    #[cfg(windows)]
    let os_resp = if crate::desktop_win::service_session()? {
        let exe = std::env::current_exe()?;
        let arg = crate::window_ctrl::window_action_cli_name(action);
        timeout(Duration::from_secs(4), async {
            let (mut child, stdout) = HiddenProcess::start(
                &exe,
                &["stream-window", arg],
                OutputStream::StdoutOnly,
                true,
            )
            .await?;
            let mut bytes = Vec::new();
            stdout.take(16 * 1024).read_to_end(&mut bytes).await?;
            anyhow::ensure!(child.success().await?, "控制串流窗口失败");
            Ok::<_, anyhow::Error>(serde_json::from_slice::<StreamWindowResponse>(&bytes)?)
        })
        .await
        .ok()
        .and_then(Result::ok)
        .unwrap_or_default()
    } else {
        tokio::task::spawn_blocking(move || crate::window_ctrl::control_local_stream_window(action))
            .await
            .unwrap_or_default()
    };
    #[cfg(not(windows))]
    let os_resp = StreamWindowResponse::default();

    Ok(StreamWindowResponse {
        acted: host_resp.acted || os_resp.acted,
        running: host_resp.running || os_resp.running,
        minimized: if os_resp.acted {
            os_resp.minimized
        } else {
            host_resp.minimized
        },
    })
}

#[cfg(windows)]
pub fn read_local_clipboard_text() -> Result<String> {
    crate::desktop_win::read_local_clipboard_text()
}

pub async fn read_session_clipboard_text() -> Result<String> {
    #[cfg(windows)]
    {
        if crate::desktop_win::service_session()? {
            let exe = std::env::current_exe()?;
            return timeout(Duration::from_secs(4), async {
                let (mut child, stdout) = HiddenProcess::start(
                    &exe,
                    &["read-clipboard"],
                    OutputStream::StdoutOnly,
                    false,
                )
                .await?;
                let mut bytes = Vec::new();
                stdout.take(1024 * 1024).read_to_end(&mut bytes).await?;
                anyhow::ensure!(child.success().await?, "读取远程剪贴板失败");
                Ok(String::from_utf8_lossy(&bytes).into_owned())
            })
            .await?;
        }
        tokio::task::spawn_blocking(crate::desktop_win::read_local_clipboard_text).await?
    }
    #[cfg(not(windows))]
    {
        anyhow::bail!("clipboard sync requires Windows")
    }
}

fn check_config_status(status: reqwest::StatusCode, endpoint: &str) -> ConnectResult<bool> {
    use reqwest::StatusCode;
    if status.is_success() {
        return Ok(true);
    }
    if status == StatusCode::NOT_FOUND
        && matches!(endpoint, "capture/encoder-profile" | "capture/fec")
    {
        tracing::warn!(
            endpoint,
            "older capture host lacks setting (404), actual value unknown"
        );
        return Ok(false);
    }
    tracing::warn!(endpoint, %status, "capture setting rejected");
    if status == StatusCode::UNAUTHORIZED {
        return Err("对方采集配置鉴权失败，请检查双方系统时间同步并重试");
    }
    let msg = match (endpoint, status) {
        ("capture/display-mode", StatusCode::FORBIDDEN) => "对方虚拟桌面控制租约已失效，请重试",
        ("capture/display-mode", StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY) => {
            "对方不支持所选虚拟桌面模式，已停止启动"
        }
        (
            "capture/display-mode",
            StatusCode::BAD_GATEWAY | StatusCode::SERVICE_UNAVAILABLE | StatusCode::GATEWAY_TIMEOUT,
        ) => "对方本地采集服务未响应虚拟桌面配置，已停止启动",
        ("capture/display-mode", _) => "对方虚拟桌面配置失败，已停止启动",
        ("capture/encoder-profile", StatusCode::FORBIDDEN) => {
            "对方编码档位配置被拒绝（租约或权限失效），请重试"
        }
        ("capture/encoder-profile", StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY) => {
            "对方不支持所选编码档位，已停止启动"
        }
        (
            "capture/encoder-profile",
            StatusCode::BAD_GATEWAY | StatusCode::SERVICE_UNAVAILABLE | StatusCode::GATEWAY_TIMEOUT,
        ) => "对方本地采集服务未响应编码配置，已停止启动",
        ("capture/encoder-profile", _) => "对方编码档位配置失败，已停止启动",
        ("capture/fec", StatusCode::FORBIDDEN) => {
            "对方抗丢包 FEC 配置被拒绝（租约或权限失效），请重试"
        }
        ("capture/fec", StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY) => {
            "对方不支持所选抗丢包 FEC 参数，已停止启动"
        }
        (
            "capture/fec",
            StatusCode::BAD_GATEWAY | StatusCode::SERVICE_UNAVAILABLE | StatusCode::GATEWAY_TIMEOUT,
        ) => "对方本地采集服务未响应 FEC 配置，已停止启动",
        ("capture/fec", _) => "对方抗丢包 FEC 配置失败，已停止启动",
        _ => "对方采集配置失败，已停止启动",
    };
    Err(msg)
}

async fn post_capture_setting(
    route: &PeerRoute,
    generation: &str,
    ticket: &str,
    endpoint: &str,
    body: &impl Serialize,
) -> ConnectResult<reqwest::StatusCode> {
    let res = route
        .request(Method::POST, endpoint, ticket)
        .header("x-lease-generation", generation)
        .timeout(Duration::from_secs(6))
        .json(body)
        .send()
        .await
        .map_err(|err| {
            tracing::warn!(endpoint, "capture configuration transport error: {err}");
            "采集配置请求失败，已停止启动"
        })?;
    Ok(res.status())
}

async fn apply_capture_setting(
    route: &PeerRoute,
    generation: &str,
    ticket: &str,
    endpoint: &str,
    body: &impl Serialize,
) -> ConnectResult<bool> {
    let status = post_capture_setting(route, generation, ticket, endpoint, body).await?;
    check_config_status(status, endpoint)
}

/// Applies the requested encoder profile. When an older host rejects `WanStable` with
/// `422` (unknown enum variant) or `400` (older capture engine without `wan_stable`),
/// gracefully retries once with `Balanced` so cross-version upgrades stay connected.
async fn apply_encoder_profile(
    state: &Shared,
    device_id: &str,
    route: &PeerRoute,
    generation: &str,
    requested: moondrop_core::config::EncoderProfile,
) -> ConnectResult<(bool, moondrop_core::config::EncoderProfile)> {
    use moondrop_core::config::EncoderProfile;
    let status = post_capture_setting(
        route,
        generation,
        &grant(state, device_id, Capability::CaptureLaunch).await?,
        "capture/encoder-profile",
        &CaptureEncoderProfileRequest { profile: requested },
    )
    .await?;
    if requested == EncoderProfile::WanStable
        && matches!(
            status,
            reqwest::StatusCode::UNPROCESSABLE_ENTITY | reqwest::StatusCode::BAD_REQUEST
        )
    {
        tracing::warn!(
            %status,
            "peer rejected wan_stable encoder profile; retrying with Balanced for older host compatibility"
        );
        let fallback = apply_capture_setting(
            route,
            generation,
            &grant(state, device_id, Capability::CaptureLaunch).await?,
            "capture/encoder-profile",
            &CaptureEncoderProfileRequest {
                profile: EncoderProfile::Balanced,
            },
        )
        .await?;
        return Ok((fallback, EncoderProfile::Balanced));
    }
    Ok((
        check_config_status(status, "capture/encoder-profile")?,
        requested,
    ))
}

fn route_fec(cfg: &DaemonConfig, route: &PeerRoute) -> u8 {
    use moondrop_core::config::StreamFecRouteTier as Tier;
    let tier = match classify_player_route(route) {
        RouteKind::DirectLan => Tier::DirectLan,
        RouteKind::DirectIpv6 => Tier::DirectIpv6,
        RouteKind::DirectP2p => Tier::MeshDirectP2p,
        RouteKind::RelayedEmergency => Tier::RelayedOrUnknown,
    };
    let mesh_udp_fec_active = route.is_tunnel() && cfg.effective_mesh_udp_fec();
    moondrop_core::config::resolve_stream_fec_percentage(
        cfg.stream.fec_percentage,
        tier,
        mesh_udp_fec_active,
    )
}

fn require_virtual_app(apps: &RemoteAppsResponse, id: u32) -> ConnectResult<()> {
    let mut candidates = apps.app_entries.iter().filter(|entry| entry.id == id);
    if !apps.virtual_display_ready
        || id == 0
        || !candidates.next().is_some_and(|entry| entry.virtual_display)
        || candidates.next().is_some()
    {
        return Err("未确认虚拟显示器或虚拟桌面应用，已停止启动");
    }
    Ok(())
}

fn select_desktop_app(apps: &[String], mode: DesktopMode, explicit_app: Option<&str>) -> String {
    let mut names = apps
        .iter()
        .map(|app| app.trim())
        .filter(|name| !name.is_empty());
    if let Some(requested) = explicit_app.map(str::trim).filter(|s| !s.is_empty()) {
        return names
            .clone()
            .find(|name| name.eq_ignore_ascii_case(requested))
            .unwrap_or(requested)
            .to_owned();
    }
    let (preferred, fallback) = if mode.is_virtual() {
        (
            ["Virtual Desktop", "Virtual Display", "Desktop"],
            "Virtual Desktop",
        )
    } else {
        (["Desktop", "Virtual Desktop", "Virtual Display"], "Desktop")
    };
    preferred
        .into_iter()
        .find_map(|target| names.clone().find(|name| name.eq_ignore_ascii_case(target)))
        .or_else(|| names.next())
        .unwrap_or(fallback)
        .to_owned()
}

/// Selects the target `(app_id, app_name)` from `RemoteAppsResponse`, preserving
/// exact `RemoteAppEntry.id` values from the host capture engine (`P-M01`).
fn select_desktop_app_entry(
    remote: &RemoteAppsResponse,
    mode: DesktopMode,
    explicit_app_name: Option<&str>,
    explicit_app_id: Option<u32>,
) -> (u32, String) {
    if let Some(req_id) = explicit_app_id.filter(|&id| id > 0) {
        if let Some(entry) = remote.app_entries.iter().find(|e| e.id == req_id) {
            return (entry.id, entry.name.clone());
        }
        let fallback_name = explicit_app_name
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("Desktop")
            .to_owned();
        return (req_id, fallback_name);
    }

    if !remote.app_entries.is_empty() {
        if let Some(requested) = explicit_app_name.map(str::trim).filter(|s| !s.is_empty()) {
            if let Some(entry) = remote
                .app_entries
                .iter()
                .find(|e| e.name.trim().eq_ignore_ascii_case(requested))
            {
                return (entry.id, entry.name.clone());
            }
        }
        if mode.is_virtual() {
            if let Some(entry) = remote.app_entries.iter().find(|e| {
                e.virtual_display || e.name.trim().eq_ignore_ascii_case("Virtual Desktop")
            }) {
                return (entry.id, entry.name.clone());
            }
        } else if let Some(entry) = remote
            .app_entries
            .iter()
            .find(|e| !e.virtual_display && e.name.trim().eq_ignore_ascii_case("Desktop"))
        {
            return (entry.id, entry.name.clone());
        }
        let preferred: &[&str] = if mode.is_virtual() {
            &["Virtual Desktop", "Virtual Display", "Desktop"]
        } else {
            &["Desktop", "Virtual Desktop", "Virtual Display"]
        };
        for target in preferred {
            if let Some(entry) = remote
                .app_entries
                .iter()
                .find(|e| e.name.trim().eq_ignore_ascii_case(target))
            {
                return (entry.id, entry.name.clone());
            }
        }
        let first = &remote.app_entries[0];
        return (first.id, first.name.clone());
    }

    let name = select_desktop_app(&remote.apps, mode, explicit_app_name);
    (1, name)
}
fn verified_server(route: &PeerRoute) -> ConnectResult<String> {
    route
        .ping
        .capture_server_id
        .as_deref()
        .and_then(CaptureServerIdentity::parse)
        .map(CaptureServerIdentity::into_string)
        .ok_or("对方采集服务未提供可信的证书身份")
}
async fn reconcile_pair(
    state: &Shared,
    route: &PeerRoute,
    peer: &str,
    attempt: &str,
    uuid: Option<String>,
    ticket: &str,
) -> ConnectResult<()> {
    // Reconciling is persisted before I/O. An ambiguous response can be recovered
    // by attempt ID; the host resolves only that attempt's real bound UUID.
    state
        .update(|p| {
            if p.peer(peer).is_ok() {
                p.reconciling.insert(peer.into(), attempt.into());
                p.paired_capture_devices.remove(peer);
                p.remote_capture_uuids.remove(peer);
            }
        })
        .map_err(|_| PAIR_FAILED)?;
    route
        .request(Method::POST, "capture/unpair", ticket)
        .header("x-pair-attempt", attempt)
        .timeout(Duration::from_secs(6))
        .json(&CaptureUnpairRequest {
            client_uuid: uuid,
            client_name: String::new(),
        })
        .send()
        .await
        .and_then(|r| r.error_for_status())
        .map_err(|_| PAIR_FAILED)?;
    state
        .update(|p| {
            if p.reconciling.get(peer).is_some_and(|a| a == attempt) {
                p.reconciling.remove(peer);
            }
        })
        .map_err(|_| PAIR_FAILED)
}

async fn join_pair_branches<N, P>(
    cancel: &PairCancelHandle,
    native: impl std::future::Future<Output = ConnectResult<N>>,
    pin: impl std::future::Future<Output = ConnectResult<P>>,
    interrupt: impl std::future::Future<Output = ()>,
) -> (ConnectResult<N>, ConnectResult<P>) {
    let native = async {
        let result = native.await;
        if result.is_err() {
            cancel.cancel();
        }
        result
    };
    let pin = async {
        let result = pin.await;
        if result.is_err() {
            cancel.cancel();
        }
        result
    };
    let both = async { tokio::join!(native, pin) };
    tokio::pin!(both);
    tokio::select! {
        result = &mut both => result,
        _ = interrupt => {
            cancel.cancel();
            both.await
        }
    }
}
struct PairAttempt {
    app: Shared,
    peer_id: String,
    peer_cert: String,
    route: PeerRoute,
    ticket: String,
    target_pair: NvHttpTarget,
    source: String,
    source_name: String,
    guard: Arc<tokio::sync::OwnedMutexGuard<()>>,
    generation: u64,
    cancelled: tokio_util::sync::CancellationToken,
    expected_server_id: String,
    cleanup: String,
}
impl PairAttempt {
    async fn run(self) -> ConnectResult<PairedIdentity> {
        let Self {
            app,
            peer_id,
            peer_cert,
            route,
            ticket,
            target_pair,
            source,
            guard,
            generation,
            cancelled,
            expected_server_id,
            cleanup,
            source_name,
        } = self;

        // Own the target lock through cancellation and cleanup, even on HTTP disconnect.
        let _guard = guard;
        let ipc_expired = {
            let ipc = app.ipc.read().unwrap();
            if ipc.generation != generation {
                return Err(PAIR_FAILED);
            }
            ipc.expired.clone()
        };
        let deadline = std::time::Instant::now() + Duration::from_secs(35);
        let attempt = Uuid::new_v4().to_string();
        let unique_id = hex::encode(&source.as_bytes()[..source.len().min(8)]);
        let cancel = PairCancelHandle::new();
        let worker_cancel = cancel.clone();
        let (tx, rx) = tokio::sync::oneshot::channel();
        let nv = tokio::task::spawn_blocking(move || {
            let mut tx = Some(tx);
            NvHttpClient::new(target_pair, Duration::from_secs(10)).pair(
                &unique_id,
                &expected_server_id,
                &worker_cancel,
                deadline,
                move |pin| {
                    tx.take()
                        .ok_or_else(|| "duplicate PIN".to_string())?
                        .send(pin.to_owned())
                        .map_err(|_| "cancelled".to_string())
                },
            )
        });
        let native = async {
            nv.await.map_err(|_| PAIR_FAILED).and_then(|r| {
                r.map_err(|e| match e {
                    PairOutcomeError::TimedOut { .. } => "采集服务配对超时，请重试",
                    _ => PAIR_FAILED,
                })
            })
        };
        let pin = async {
            let result = async {
                let pin = rx.await.map_err(|_| PAIR_FAILED)?;
                if cancel.is_canceled() {
                    return Err(PAIR_FAILED);
                }
                let res = route
                    .request(Method::POST, "capture/auto-pair", &ticket)
                    .header("x-pair-attempt", &attempt)
                    .timeout(
                        deadline
                            .saturating_duration_since(std::time::Instant::now())
                            .min(Duration::from_secs(20)),
                    )
                    .json(&CaptureAutoPairRequest {
                        pin,
                        client_device_id: source.clone(),
                        client_name: source_name,
                    })
                    .send()
                    .await
                    .map_err(|_| NO_ROUTE)?;
                match res.status() {
                    reqwest::StatusCode::UNPROCESSABLE_ENTITY => {
                        return Err("对方采集控制凭据不正确，请检查对方「设置→安全」")
                    }
                    reqwest::StatusCode::CONFLICT => return Err("采集服务配对冲突，请重试"),
                    reqwest::StatusCode::BAD_GATEWAY => return Err(CAPTURE_OFFLINE),
                    reqwest::StatusCode::FORBIDDEN => return Err("对方未允许远程控制"),
                    s if !s.is_success() => return Err(PAIR_FAILED),
                    _ => {}
                }
                res.json::<CaptureAutoPairResponse>()
                    .await
                    .map_err(|_| PAIR_FAILED)
            }
            .await;
            let reply = result?;
            if !reply.paired
                || !reply.permissions_granted
                || reply
                    .capture_client_uuid
                    .as_ref()
                    .is_none_or(|u| u.trim().is_empty())
            {
                return Err(PAIR_FAILED);
            }
            Ok(reply)
        };

        let interrupt = async {
            tokio::select! {
            _ = cancelled.cancelled()=>{},
            _ = ipc_expired.cancelled()=>{},
            _ = app.stop.cancelled()=>{},
            _ = tokio::time::sleep_until(deadline.into())=>{},
            }
        };
        let (nv_result, pin_result) = join_pair_branches(&cancel, native, pin, interrupt).await;
        let uuid = pin_result
            .as_ref()
            .ok()
            .and_then(|r| r.capture_client_uuid.clone());
        let commit = || -> ConnectResult<()> {
            let paired = nv_result.as_ref().map_err(|e| *e)?;
            let reply = pin_result.as_ref().map_err(|e| *e)?;
            let uuid = uuid.clone().ok_or(PAIR_FAILED)?;
            let ipc = app.ipc.read().unwrap();
            if cancel.is_canceled()
                || cancelled.is_cancelled()
                || app.stop.is_cancelled()
                || ipc.generation != generation
                || std::time::Instant::now() >= deadline
                || !reply.paired
                || !reply.permissions_granted
                || reply.capture_server_id.as_ref() != Some(&paired.server_id)
            {
                return Err(PAIR_FAILED);
            }
            let mut saved = false;
            app.update(|p| {
                if p.device_id.as_ref() == Some(&source)
                    && p.peer(&peer_id).is_ok_and(|d| d.cert_sha256 == peer_cert)
                {
                    p.remote_capture_uuids.insert(peer_id.clone(), uuid);
                    p.paired_capture_devices.insert(peer_id.clone());
                    saved = true;
                }
            })
            .map_err(|_| PAIR_FAILED)?;
            if !saved {
                return Err(PAIR_FAILED);
            }
            save_paired_identity(&app.data_dir, &peer_id, paired).map_err(|_| PAIR_FAILED)
        };
        let outcome = {
            let _account = app.account_lock.lock().await;
            commit()
        };
        if let Err(error) = outcome {
            cancel.cancel();
            if reconcile_pair(&app, &route, &peer_id, &attempt, uuid, &cleanup)
                .await
                .is_err()
            {
                tracing::warn!("capture grant reconciliation pending");
            }
            return Err(error);
        }
        nv_result
    }
}
fn verified_paired_identity(
    state: &Shared,
    device_id: &str,
    expected_server_id: &str,
) -> Option<(ClientIdentity, Option<String>)> {
    if state.snapshot().reconciling.contains_key(device_id) {
        return None;
    }
    let (client, stored_id, cert) = load_paired_identity(&state.data_dir, device_id)?;
    if stored_id != expected_server_id
        || cert.as_deref().is_some_and(|pem| {
            CaptureServerIdentity::from_cert(pem)
                .map(CaptureServerIdentity::into_string)
                .as_deref()
                != Some(expected_server_id)
        })
    {
        return None;
    }
    Some((client, cert))
}

/// Always establish a new host binding. An accepted capture certificate alone
/// cannot prove the host daemon still has a binding for this source device.
async fn auto_pair_capture(
    state: &Shared,
    peer: &DeviceSummary,
    route: &PeerRoute,
    guard: Arc<tokio::sync::OwnedMutexGuard<()>>,
    generation: u64,
) -> ConnectResult<(ClientIdentity, Option<String>)> {
    if !route.ping.allow_control {
        return Err("对方未允许远程控制");
    }
    if !route.ping.capture_online {
        return Err(CAPTURE_OFFLINE);
    }
    if route.ping.capture_credentials_configured == Some(false) {
        return Err("对方尚未配置本地采集控制凭据，请在对方「设置→安全」中填写");
    }
    let expected_server_id = verified_server(route)?;
    let local = state.snapshot();
    let source = local.device_id.ok_or("请先登录 MoonDrop")?;
    let device_id = &peer.device_id;
    if let Some(attempt) = local.reconciling.get(device_id) {
        let cleanup = grant(state, device_id, Capability::CapturePair).await?;
        reconcile_pair(state, route, device_id, attempt, None, &cleanup).await?;
    }

    // Grants are single-use, including the unpair used for reconciliation.
    let ticket = grant(state, device_id, Capability::CapturePair).await?;
    let cleanup = grant(state, device_id, Capability::CapturePair).await?;
    let cancelled = tokio_util::sync::CancellationToken::new();
    let _cancel_on_drop = cancelled.clone().drop_guard();
    let job = PairAttempt {
        app: state.clone(),
        peer_id: device_id.clone(),
        peer_cert: peer.cert_sha256.clone(),
        route: route.clone(),
        ticket,
        target_pair: NvHttpTarget {
            host: route.address.ip().to_string(),
            http_port: peer.capture_port,
            https_port: peer.capture_port.saturating_sub(5),
            expected_rtsp_port: peer.capture_port.saturating_add(21),
        },
        source,
        guard,
        generation,
        cancelled,
        expected_server_id: expected_server_id.clone(),
        cleanup,
        source_name: local.device_name,
    };
    state
        .tasks
        .spawn(job.run())
        .await
        .map_err(|_| PAIR_FAILED)??;
    let identity =
        verified_paired_identity(state, device_id, &expected_server_id).ok_or(PAIR_FAILED)?;
    state.clear_auto_pair_backoff(device_id);
    Ok(identity)
}

pub enum ConnectOutcome {
    BusyConflict(ConnectDeviceResponse),
    Ready(ConnectDeviceResponse),
}

fn video_route(probe: Probe, unavailable: &'static str) -> ConnectResult<PeerRoute> {
    if probe.blocked_by_relay_policy {
        return Err(VIDEO_RELAY_BLOCKED);
    }
    probe.best.ok_or(unavailable)
}

async fn select_capture_route(
    probe: Probe,
    capture_port: u16,
    capture_required: bool,
    unavailable: &'static str,
) -> ConnectResult<PeerRoute> {
    if probe.blocked_by_relay_policy {
        return Err(VIDEO_RELAY_BLOCKED);
    }
    if probe.routes.is_empty() {
        return Err(unavailable);
    }
    if capture_required || probe.routes.len() > 1 {
        let checks = futures_util::future::join_all(probe.routes.iter().map(|route| {
            let addr = std::net::SocketAddr::new(route.address.ip(), capture_port);
            async move {
                timeout(
                    Duration::from_millis(1200),
                    tokio::net::TcpStream::connect(addr),
                )
                .await
                .is_ok_and(|res| res.is_ok())
            }
        }))
        .await;
        if let Some((idx, _)) = checks.into_iter().enumerate().find(|(_, ok)| *ok) {
            return Ok(probe.routes[idx].clone());
        }
        if capture_required {
            return Err(CAPTURE_OFFLINE);
        }
    }
    probe
        .routes
        .into_iter()
        .next()
        .or(probe.best)
        .ok_or(unavailable)
}

async fn probe_for_action(
    state: &Shared,
    peer: &DeviceSummary,
    cfg: &DaemonConfig,
    ticket: &str,
) -> Result<Probe> {
    let first = probe_device_routes(
        peer,
        cfg,
        ticket,
        &state.mesh.telemetry_snapshot(false).await,
    )
    .await?;
    if first.best.is_some() || !peer.online {
        return Ok(first);
    }
    sleep(Duration::from_millis(1500)).await;
    let fresh = state.mesh.telemetry_snapshot(true).await;
    probe_device_routes(peer, cfg, ticket, &fresh).await
}

fn relay_cap(cfg: &DaemonConfig, relayed: bool) -> ConnectResult<Option<u32>> {
    if relayed && !cfg.allow_cloud_relay_emergency {
        return Err(VIDEO_RELAY_BLOCKED);
    }
    Ok(relayed.then_some(cfg.cloud_relay_max_bitrate_kbps))
}

fn format_stream_summary(
    stream: &StreamConfig,
    is_lan: bool,
    relay_cap: Option<u32>,
    effective_mode: DesktopMode,
) -> String {
    let bitrate = stream
        .bitrate_kbps
        .unwrap_or_else(|| stream.preset.auto_bitrate_kbps(is_lan));
    let bitrate = relay_cap.map_or(bitrate, |cap| bitrate.min(cap));
    let mbps = bitrate.div_ceil(1000);
    let source = effective_mode.short_label();
    format!("{} · {}M · {}", stream.preset.label(), mbps, source)
}

fn classify_player_route(route: &PeerRoute) -> RouteKind {
    if route.is_lan() {
        RouteKind::DirectLan
    } else if route.relayed || (route.is_tunnel() && !route.verified_p2p()) {
        RouteKind::RelayedEmergency
    } else if !route.is_tunnel() && route.address.ip().is_ipv6() {
        RouteKind::DirectIpv6
    } else {
        RouteKind::DirectP2p
    }
}

pub async fn connect_device(
    state: &Shared,
    device_id: &str,
    req: ConnectDeviceRequest,
) -> ConnectResult<ConnectOutcome> {
    let generation = state.ipc.read().unwrap().generation;
    connect_authorized(state, device_id, req, generation, true).await
}

pub(crate) async fn connect_authorized(
    state: &Shared,
    device_id: &str,
    req: ConnectDeviceRequest,
    generation: u64,
    force_rebind: bool,
) -> ConnectResult<ConnectOutcome> {
    if state.ipc.read().unwrap().generation != generation {
        return Err("IPC 会话已失效");
    }
    let cfg = state.config();
    let local = state.snapshot();
    let peer = local
        .peer(device_id)
        .map_err(|_| "找不到目标设备，请刷新设备列表")?;

    if req.mode == ConnectMode::Terminal {
        let opened = state
            .terminal
            .open_peer_terminal(state, device_id, LocalTerminalOpenRequest::default())
            .await
            .map_err(|err| match err {
                crate::terminal_mgr::TerminalApiError::Status(_, msg) => msg,
                _ => "打开远程应急终端失败",
            })?;
        return Ok(ConnectOutcome::Ready(ConnectDeviceResponse {
            launched: true,
            route_used: Some(opened.route_used),
            rtt_ms: None,
            busy_controller_name: None,
            message: format!("terminal:{}", opened.session_id),
        }));
    }

    if peer.transfer_port == 0
        || peer.capture_port == 0
        || peer
            .capabilities
            .as_ref()
            .is_some_and(|c| !c.can_host_capture)
    {
        return Err(CAPTURE_OFFLINE);
    }
    let _pairing = Arc::new(state.pairing.target(device_id).lock_owned().await);
    if state.ipc.read().unwrap().generation != generation {
        return Err("IPC 会话已失效");
    }
    if req.mode == ConnectMode::Stream
        && crate::capture_ctrl::probe_capture(&state.capture_config())
            .await
            .busy
    {
        return Err("本机当前正处于被控状态，为避免循环控屏，已禁止发起远程控制");
    }

    let mut response = ConnectDeviceResponse {
        launched: false,
        route_used: None,
        rtt_ms: None,
        busy_controller_name: None,
        message: String::new(),
    };

    let ticket = state
        .ticket(device_id)
        .await
        .map_err(|_| "获取连接凭证失败，请检查协调服务器连接或重新登录")?
        .ticket;
    let unavailable = if cfg.route_policy == RoutePolicy::LanOnly {
        "当前已锁定「仅局域网直连」模式，未探测到可达的局域网地址，请切换为「智能自动」或「内置组网」"
    } else {
        NO_ROUTE
    };
    let probe = probe_for_action(state, peer, &cfg, &ticket)
        .await
        .map_err(|_| unavailable)?;
    let capture_required = false;
    let mut route =
        select_capture_route(probe, peer.capture_port, capture_required, unavailable).await?;
    if !route.ping.allow_control {
        return Err("对方未允许远程控制");
    }
    response.rtt_ms = Some(route.rtt_ms);

    if req.mode == ConnectMode::Pair {
        response.route_used = Some(format!("{} {}", route.label, route.address));
        // A background pair may have waited behind a successful stream repair.
        // Never rotate its new credentials just because the task was queued earlier.
        if force_rebind
            || !state.snapshot().paired_capture_devices.contains(device_id)
            || verified_paired_identity(state, device_id, &verified_server(&route)?).is_none()
        {
            auto_pair_capture(state, peer, &route, _pairing.clone(), generation).await?;
        }
        response.launched = true;
        response.message = "paired".into();
        return Ok(ConnectOutcome::Ready(response));
    }

    route.refresh_tunnel(state).await;
    response.route_used = Some(format!("{} {}", route.label, route.address));
    let cap_preview = relay_cap(&cfg, route.relayed)?;
    let effective_mode = cfg.stream.desktop_mode;
    if effective_mode.is_virtual()
        && (route.ping.session_state == SessionState::PreLogin
            || peer.session_state == SessionState::PreLogin)
    {
        return Err("登录前无法确认虚拟桌面，已停止启动");
    }
    let controller = CaptureTakeoverRequest {
        requester_device_id: local.device_id.clone().ok_or("请先登录 MoonDrop")?,
        requester_name: local.device_name.clone(),
        stream_summary: Some(format_stream_summary(
            &cfg.stream,
            route.is_lan(),
            cap_preview,
            effective_mode,
        )),
        route_summary: Some(format!("{} · {}ms", route.label, route.rtt_ms)),
    };

    let recover_own_lease = !req.force_takeover
        && route.ping.capture_busy
        && route.ping.active_controller_device_id.as_deref()
            == Some(controller.requester_device_id.as_str())
        && !state.native_player.is_active();
    let effective_takeover = req.force_takeover || recover_own_lease;
    if route.ping.capture_busy && !effective_takeover {
        response.busy_controller_name = route
            .ping
            .active_controller_name
            .clone()
            .or_else(|| peer.active_controller_name.clone())
            .or_else(|| Some("Unknown controller".into()));
        response.message = "capture host is busy".into();
        return Ok(ConnectOutcome::BusyConflict(response));
    }
    let expected_server_id = verified_server(&route)?;
    let rebind = || auto_pair_capture(state, peer, &route, _pairing.clone(), generation);
    let mut identity = match verified_paired_identity(state, device_id, &expected_server_id) {
        Some(identity) => identity,
        None => rebind().await?,
    };
    let (path, scope) = if effective_takeover {
        ("capture/takeover", Capability::CaptureTakeover)
    } else {
        ("capture/claim", Capability::CaptureLaunch)
    };
    let mut retried = false;
    let claim = loop {
        let mut request = route
            .request(Method::POST, path, &grant(state, device_id, scope).await?)
            .header("x-desktop-mode", format!("{effective_mode:?}"));
        if recover_own_lease {
            request = request.header("x-recover-own-lease", "1");
        }
        let reply = request
            .timeout(Duration::from_secs(10))
            .json(&controller)
            .send()
            .await
            .map_err(|_| NO_ROUTE)?;
        match reply.status() {
            status if status.is_success() => break reply,
            StatusCode::CONFLICT => {
                let busy = reply
                    .json::<ConnectDeviceResponse>()
                    .await
                    .map_err(|_| "读取对方会话状态失败")?;
                return Ok(ConnectOutcome::BusyConflict(busy));
            }
            StatusCode::FORBIDDEN if !retried => identity = rebind().await?,
            StatusCode::UNAUTHORIZED if !retried => {
                let _account = state.account_lock.lock().await;
                let _ = state.sync_devices().await;
            }
            StatusCode::FORBIDDEN => {
                return Err("对方拒绝了控制会话，请确认对方已开启「允许远程控制」并登录同一账号")
            }
            StatusCode::UNAUTHORIZED => {
                return Err("远程控制凭证校验失败，请检查双方系统时间并刷新设备列表")
            }
            _ => return Err("建立远程控制会话失败，请检查对方 MoonDrop 服务状态"),
        }
        retried = true;
    };
    let (client, server_cert_pem) = identity;
    let header = |key: &str| {
        claim
            .headers()
            .get(key)
            .and_then(|h| h.to_str().ok())
            .and_then(|s| Uuid::parse_str(s).ok())
            .map(|u| u.to_string())
            .ok_or("对方不支持控制租约")
    };
    let remote = Arc::new(RemoteLease {
        app: Arc::downgrade(state),
        route: route.clone(),
        device: device_id.to_owned(),
        session: header("x-lease-session")?,
        generation: header("x-lease-generation")?,
        released: AtomicBool::new(false),
    });
    route.confirm_tunnel(state).await;
    let cfg = state.config();
    if cfg.stream.desktop_mode != effective_mode {
        return Err("桌面模式已更改，请重新连接");
    }
    let cap = relay_cap(&cfg, route.relayed)?;
    response.route_used = Some(format!("{} {}", route.label, route.address));

    let is_lan = route.is_lan();
    let effective_encoder = cfg.stream.effective_encoder_profile(is_lan);
    let effective_fec = route_fec(&cfg, &route);
    if effective_mode.is_virtual() {
        apply_capture_setting(
            &route,
            &remote.generation,
            &grant(state, device_id, Capability::CaptureLaunch).await?,
            "capture/display-mode",
            &CaptureDisplayModeRequest {
                mode: effective_mode,
            },
        )
        .await?;
    }
    let remote_apps = match request_apps(
        &route,
        &grant(state, device_id, Capability::CaptureLaunch).await?,
    )
    .await
    {
        Ok(apps) => apps,
        Err(err) if effective_mode.is_virtual() => return Err(err),
        Err(_) => RemoteAppsResponse {
            apps: vec!["Desktop".into()],
            app_entries: vec![],
            virtual_display_ready: false,
            gamepad_driver_ready: false,
        },
    };
    let (app_id, app_name) = select_desktop_app_entry(
        &remote_apps,
        effective_mode,
        req.app_name.as_deref(),
        req.app_id,
    );

    if effective_mode.is_virtual() {
        require_virtual_app(&remote_apps, app_id)?;
    }
    let (encoder_applied, effective_encoder) = apply_encoder_profile(
        state,
        device_id,
        &route,
        &remote.generation,
        effective_encoder,
    )
    .await?;
    let fec_applied = apply_capture_setting(
        &route,
        &remote.generation,
        &grant(state, device_id, Capability::CaptureLaunch).await?,
        "capture/fec",
        &CaptureFecConfigRequest {
            fec_percentage: effective_fec,
        },
    )
    .await?;
    let base_bitrate = cfg
        .stream
        .bitrate_kbps
        .unwrap_or_else(|| cfg.stream.preset.auto_bitrate_kbps(route.is_lan()));
    let effective_bitrate = cap.map_or(base_bitrate, |c| base_bitrate.min(c));
    let effective_fps = cap.map_or(cfg.stream.preset.fps(), |_| {
        moondrop_core::config::resolve_relay_fps(cfg.stream.preset.fps())
    });
    let loss_pct = if route.is_lan() {
        None
    } else {
        let mesh_ip = route.address.ip().to_string();
        state
            .mesh
            .telemetry_snapshot(false)
            .await
            .peer_telemetry
            .get(&mesh_ip)
            .and_then(|t| t.loss_pct)
    };
    let telemetry = ActiveStreamTelemetry {
        target_device_id: peer.device_id.clone(),
        target_device_name: peer.name.clone(),
        resolution: cfg.stream.preset.resolution().to_owned(),
        fps: effective_fps,
        bitrate_kbps: effective_bitrate,
        route_label: format!(
            "{}{}{}",
            route.label,
            if encoder_applied {
                ""
            } else {
                " · 编码档未知"
            },
            if fec_applied { "" } else { " · FEC 未知" }
        ),
        rtt_ms: Some(route.rtt_ms),
        loss_pct,
        relayed: route.relayed,
        is_lan: route.is_lan(),
        encoder_profile: effective_encoder,
    };

    remote.send(LeaseAction::Launch).await?;
    let paired_creds = Some(PairedStreamCredentials {
        client_cert_pem: client.cert_pem.clone(),
        client_key_pem: client.key_pem.clone(),
        client_unique_id: client.unique_id.clone(),
        server_cert_pem,
    });

    let plan = StreamPlan {
        session_id: remote.session.clone(),
        device_id: peer.device_id.clone(),
        device_alias: peer.name.clone(),
        target_addr: route.address.ip().to_string(),
        http_port: peer.capture_port,
        https_port: peer.capture_port.saturating_sub(5),
        rtsp_port: peer.capture_port.saturating_add(21),
        expected_server_id,
        app_id,
        route_kind: classify_player_route(&route),
        max_bitrate_kbps: effective_bitrate,
        max_fps: effective_fps,
        expires_at_ms: now_ms().saturating_add(30_000),
        quit_after: cfg.stream.quit_after,
        authorized_to_quit: true,
    };
    let ipc = state.ipc.read().unwrap();
    if ipc.generation != generation || state.snapshot().device_id != local.device_id {
        return Err("IPC 会话已失效");
    }
    let dto = state.native_player.arm(
        state,
        plan,
        app_name,
        (
            &cfg.stream,
            CaptureSettings {
                remote: Some(remote),
                mesh_route_unverified: route.unverified_tunnel(),
                encoder: encoder_applied.then_some(effective_encoder),
                fec: fec_applied.then_some(effective_fec),
            },
        ),
        telemetry,
        paired_creds,
    )?;
    response.launched = true;
    response.message = format!("stream:{}", dto.session_id);
    Ok(ConnectOutcome::Ready(response))
}

async fn grant(state: &Shared, target: &str, scope: Capability) -> ConnectResult<String> {
    state
        .scoped_ticket(target, scope)
        .await
        .map(|t| t.ticket)
        .map_err(|_| "协调服务未授权此操作")
}
async fn resolved_peer_route(
    state: &Shared,
    device_id: &str,
    scope: Capability,
) -> ConnectResult<(PeerRoute, String)> {
    let cfg = state.config();
    let local = state.snapshot();
    let peer = local
        .peer(device_id)
        .map_err(|_| "找不到目标设备，请刷新设备列表")?;
    let ticket = state
        .ticket(device_id)
        .await
        .map_err(|_| "获取连接凭证失败，请检查协调服务器连接或重新登录")?
        .ticket;
    let unavailable = if cfg.route_policy == RoutePolicy::LanOnly {
        "当前已锁定「仅局域网直连」模式，未探测到可达的局域网地址"
    } else {
        NO_ROUTE
    };
    let probe = probe_for_action(state, peer, &cfg, &ticket)
        .await
        .map_err(|_| unavailable)?;
    let route = video_route(probe, unavailable)?;
    Ok((route, grant(state, device_id, scope).await?))
}

pub async fn fetch_remote_apps(
    state: &Shared,
    device_id: &str,
) -> ConnectResult<RemoteAppsResponse> {
    let (route, ticket) = resolved_peer_route(state, device_id, Capability::CaptureLaunch).await?;
    request_apps(&route, &ticket).await
}

async fn request_apps(route: &PeerRoute, ticket: &str) -> ConnectResult<RemoteAppsResponse> {
    let res = route
        .request(Method::GET, "capture/apps", ticket)
        .timeout(Duration::from_secs(6))
        .send()
        .await
        .map_err(|_| NO_ROUTE)?;
    if res.status() == reqwest::StatusCode::FORBIDDEN {
        return Err("对方未允许远程控制");
    }
    res.error_for_status()
        .map_err(|_| "读取对方采集应用列表失败")?
        .json::<RemoteAppsResponse>()
        .await
        .map_err(|_| "对方返回了无效的应用列表")
}

pub async fn send_remote_power(
    state: &Shared,
    device_id: &str,
    action: RemotePowerAction,
) -> ConnectResult<()> {
    let (route, ticket) = resolved_peer_route(state, device_id, Capability::PowerControl).await?;
    let res = route
        .request(Method::POST, "system/power", &ticket)
        .timeout(Duration::from_secs(6))
        .json(&RemotePowerRequest { action })
        .send()
        .await
        .map_err(|_| NO_ROUTE)?;
    match res.status() {
        reqwest::StatusCode::FORBIDDEN => Err("对方未允许远程控制"),
        reqwest::StatusCode::NOT_FOUND => Err("对方 MoonDrop 版本较旧，请升级后使用远程电源控制"),
        s if s.is_success() => Ok(()),
        _ => Err("执行远程电源操作失败"),
    }
}

pub async fn send_remote_hotkey(
    state: &Shared,
    device_id: &str,
    combo: RemoteHotkeyCombo,
) -> ConnectResult<()> {
    let (route, ticket) = resolved_peer_route(state, device_id, Capability::SystemHotkey).await?;
    let res = route
        .request(Method::POST, "system/hotkey", &ticket)
        .timeout(Duration::from_secs(6))
        .json(&RemoteHotkeyRequest { combo })
        .send()
        .await
        .map_err(|_| NO_ROUTE)?;
    match res.status() {
        reqwest::StatusCode::FORBIDDEN => Err("对方未允许远程控制"),
        reqwest::StatusCode::NOT_FOUND => Err("对方 MoonDrop 版本较旧，请升级后使用远程快捷键"),
        s if s.is_success() => Ok(()),
        _ => Err("发送远程快捷键失败"),
    }
}

pub async fn push_remote_clipboard(
    state: &Shared,
    device_id: &str,
    text: String,
) -> ConnectResult<()> {
    if text.len() > 1024 * 1024 {
        return Err("剪贴板文本超过 1 MB 上限");
    }
    let (route, ticket) = resolved_peer_route(state, device_id, Capability::ClipboardWrite).await?;
    let res = route
        .request(Method::POST, "clipboard/text", &ticket)
        .timeout(Duration::from_secs(6))
        .json(&ClipboardTextPayload { text })
        .send()
        .await
        .map_err(|_| NO_ROUTE)?;
    match res.status() {
        reqwest::StatusCode::FORBIDDEN => Err("对方未允许远程控制或文件互传"),
        reqwest::StatusCode::NOT_FOUND => Err("对方 MoonDrop 版本较旧，请升级后使用剪贴板同步"),
        s if s.is_success() => Ok(()),
        _ => Err("发送剪贴板文本失败"),
    }
}

pub async fn pull_remote_clipboard(state: &Shared, device_id: &str) -> ConnectResult<String> {
    let (route, ticket) = resolved_peer_route(state, device_id, Capability::ClipboardRead).await?;
    let res = route
        .request(Method::GET, "clipboard/text", &ticket)
        .timeout(Duration::from_secs(6))
        .send()
        .await
        .map_err(|_| NO_ROUTE)?;
    match res.status() {
        reqwest::StatusCode::FORBIDDEN => Err("对方未允许远程控制或文件互传"),
        reqwest::StatusCode::NOT_FOUND => Err("对方 MoonDrop 版本较旧，请升级后使用剪贴板同步"),
        reqwest::StatusCode::NO_CONTENT => Err("对方剪贴板当前没有文本内容"),
        s if s.is_success() => Ok(res
            .json::<ClipboardTextPayload>()
            .await
            .map_err(|_| "读取对方剪贴板响应无效")?
            .text),
        _ => Err("拉取对方剪贴板失败"),
    }
}

pub async fn fetch_remote_power_policy(
    state: &Shared,
    device_id: &str,
) -> ConnectResult<DevicePowerPolicy> {
    let (route, ticket) = resolved_peer_route(state, device_id, Capability::PowerControl).await?;
    let res = route
        .request(Method::GET, "system/power-policy", &ticket)
        .timeout(Duration::from_secs(6))
        .send()
        .await
        .map_err(|_| NO_ROUTE)?;
    match res.status() {
        reqwest::StatusCode::FORBIDDEN => Err("对方未允许远程控制"),
        reqwest::StatusCode::NOT_FOUND => Err("对方 MoonDrop 版本较旧，请升级后管理休眠策略"),
        s if s.is_success() => res
            .json::<DevicePowerPolicy>()
            .await
            .map_err(|_| "读取对方休眠策略失败"),
        _ => Err("查询对方休眠策略失败"),
    }
}

pub async fn apply_remote_power_policy(
    state: &Shared,
    device_id: &str,
    policy: &DevicePowerPolicy,
) -> ConnectResult<DevicePowerPolicy> {
    let (route, ticket) = resolved_peer_route(state, device_id, Capability::PowerControl).await?;
    let res = route
        .request(Method::PUT, "system/power-policy", &ticket)
        .timeout(Duration::from_secs(10))
        .json(policy)
        .send()
        .await
        .map_err(|_| NO_ROUTE)?;
    match res.status() {
        reqwest::StatusCode::FORBIDDEN => Err("对方未允许远程控制"),
        reqwest::StatusCode::NOT_FOUND => Err("对方 MoonDrop 版本较旧，请升级后管理休眠策略"),
        s if s.is_success() => res
            .json::<DevicePowerPolicy>()
            .await
            .map_err(|_| "解析对方休眠策略响应失败"),
        _ => Err("应用对方休眠策略失败"),
    }
}

pub async fn list_remote_shared_drive(
    state: &Shared,
    device_id: &str,
    rel_path: &str,
) -> ConnectResult<SharedDriveListResponse> {
    let (route, ticket) = resolved_peer_route(state, device_id, Capability::SharedRead).await?;
    let res = route
        .request(Method::GET, "shared/list", &ticket)
        .query(&[("path", rel_path)])
        .timeout(Duration::from_secs(8))
        .send()
        .await
        .map_err(|_| NO_ROUTE)?;
    match res.status() {
        reqwest::StatusCode::FORBIDDEN => Err("对方未启用共享盘或未允许文件传输"),
        reqwest::StatusCode::NOT_FOUND => Err("对方 MoonDrop 版本较旧，请升级后使用共享盘"),
        s if s.is_success() => res
            .json::<SharedDriveListResponse>()
            .await
            .map_err(|_| "读取对方共享盘列表失败"),
        _ => Err("读取对方共享盘目录失败"),
    }
}

pub async fn mkdir_remote_shared_drive(
    state: &Shared,
    device_id: &str,
    rel_path: &str,
) -> ConnectResult<()> {
    let (route, ticket) = resolved_peer_route(state, device_id, Capability::SharedWrite).await?;
    let res = route
        .request(Method::POST, "shared/mkdir", &ticket)
        .json(&SharedDriveMkdirRequest {
            path: rel_path.to_owned(),
        })
        .timeout(Duration::from_secs(6))
        .send()
        .await
        .map_err(|_| NO_ROUTE)?;
    match res.status() {
        reqwest::StatusCode::FORBIDDEN => Err("对方未启用共享盘或未允许文件传输"),
        s if s.is_success() => Ok(()),
        _ => Err("创建共享盘文件夹失败"),
    }
}

pub async fn delete_remote_shared_drive(
    state: &Shared,
    device_id: &str,
    rel_path: &str,
) -> ConnectResult<()> {
    let (route, ticket) = resolved_peer_route(state, device_id, Capability::SharedWrite).await?;
    let res = route
        .request(Method::DELETE, "shared/entry", &ticket)
        .query(&[("path", rel_path)])
        .timeout(Duration::from_secs(8))
        .send()
        .await
        .map_err(|_| NO_ROUTE)?;
    match res.status() {
        reqwest::StatusCode::FORBIDDEN => Err("对方未启用共享盘或未允许文件传输"),
        s if s.is_success() => Ok(()),
        _ => Err("删除共享盘条目失败"),
    }
}

fn collect_local_files(
    base_remote_dir: &str,
    local_paths: &[String],
) -> Result<Vec<(PathBuf, String)>> {
    let mut items = Vec::new();
    fn walk(src: &Path, remote_prefix: &str, out: &mut Vec<(PathBuf, String)>) -> Result<()> {
        let meta = fs::symlink_metadata(src)?;
        if meta.file_type().is_symlink() {
            return Ok(());
        }
        let name = src
            .file_name()
            .context("invalid filename")?
            .to_string_lossy()
            .into_owned();
        let rel = if remote_prefix.is_empty() {
            name
        } else {
            format!("{remote_prefix}/{name}")
        };
        if meta.is_file() {
            out.push((src.to_path_buf(), rel));
        } else if meta.is_dir() {
            for entry in fs::read_dir(src)? {
                let entry = entry?;
                walk(&entry.path(), &rel, out)?;
            }
        }
        Ok(())
    }
    let clean_dir = base_remote_dir.trim().replace('\\', "/");
    let clean_dir = clean_dir.trim_matches('/');
    for p in local_paths {
        walk(Path::new(p), clean_dir, &mut items)?;
    }
    Ok(items)
}

#[allow(clippy::too_many_arguments)]
async fn http2_upload_shared_file(
    state: &Shared,
    route: &PeerRoute,
    ticket: &str,
    local_path: &Path,
    remote_rel: &str,
    total_size: u64,
    cancel: &tokio_util::sync::CancellationToken,
    on_progress: &std::sync::Arc<dyn Fn(u64) + Send + Sync>,
) -> Result<()> {
    const CHUNK: u64 = 4 * 1024 * 1024;
    if total_size == 0 {
        route
            .request(Method::PUT, "shared/file", ticket)
            .query(&[
                ("path", remote_rel.to_owned()),
                ("offset", "0".into()),
                ("total", "0".into()),
                ("preallocate", "true".into()),
            ])
            .body(Vec::new())
            .send()
            .await?
            .error_for_status()?;
        return Ok(());
    }
    let mut offset = 0u64;
    let mut done = 0u64;
    while offset < total_size {
        anyhow::ensure!(!cancel.is_cancelled(), "cancelled");
        let want = CHUNK.min(total_size - offset) as usize;
        let p = local_path.to_path_buf();
        let bytes =
            tokio::task::spawn_blocking(move || crate::shared_drive::read_at(&p, offset, want))
                .await??;
        let mut sub_offset = 0usize;
        while sub_offset < bytes.len() {
            let left = bytes.len() - sub_offset;
            let slice = tokio::select! {
                _ = cancel.cancelled() => anyhow::bail!("cancelled"),
                n = state.transfers.pace_slice(left, route.relayed) => n,
            };
            sub_offset += slice;
        }
        route
            .request(Method::PUT, "shared/file", ticket)
            .query(&[
                ("path", remote_rel.to_owned()),
                ("offset", offset.to_string()),
                ("total", total_size.to_string()),
                ("preallocate", (offset == 0).to_string()),
            ])
            .body(bytes.clone())
            .send()
            .await?
            .error_for_status()?;
        offset += bytes.len() as u64;
        done += bytes.len() as u64;
        on_progress(done);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn http2_download_shared_file(
    state: &Shared,
    route: &PeerRoute,
    ticket: &str,
    remote_rel: &str,
    total_size: u64,
    dest_path: &Path,
    cancel: &tokio_util::sync::CancellationToken,
    on_progress: &std::sync::Arc<dyn Fn(u64) + Send + Sync>,
) -> Result<PathBuf> {
    const CHUNK: u64 = 4 * 1024 * 1024;
    if let Some(parent) = dest_path.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }
    let part = dest_path.with_extension(format!(
        "{}.moondrop-dl",
        dest_path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("tmp")
    ));
    {
        let p = part.clone();
        tokio::task::spawn_blocking(move || -> Result<()> {
            let f = fs::OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&p)?;
            f.set_len(total_size)?;
            Ok(())
        })
        .await??;
    }
    let mut offset = 0u64;
    while offset < total_size {
        anyhow::ensure!(!cancel.is_cancelled(), "cancelled");
        let want = CHUNK.min(total_size - offset);
        let res = route
            .request(Method::GET, "shared/file", ticket)
            .query(&[
                ("path", remote_rel.to_owned()),
                ("offset", offset.to_string()),
                ("length", want.to_string()),
            ])
            .send()
            .await?
            .error_for_status()?;
        let data = res.bytes().await?;
        if route.relayed {
            tokio::select! {
                _ = cancel.cancelled() => anyhow::bail!("cancelled"),
                _ = state.transfers.pace(data.len(), true) => {}
            }
        }
        let p = part.clone();
        let bytes = data.to_vec();
        tokio::task::spawn_blocking(move || crate::shared_drive::write_at(&p, offset, &bytes))
            .await??;
        offset += data.len() as u64;
        on_progress(offset);
    }
    if dest_path.exists() {
        let _ = tokio::fs::remove_file(dest_path).await;
    }
    tokio::fs::rename(&part, dest_path).await?;
    Ok(dest_path.to_path_buf())
}

pub async fn upload_remote_shared_drive(
    state: &Shared,
    device_id: &str,
    req: SharedDriveUploadRequest,
) -> ConnectResult<SharedDriveTransferResponse> {
    let (route, ticket) = resolved_peer_route(state, device_id, Capability::SharedWrite).await?;
    if route.ping.shared_drive_enabled == Some(false) {
        return Err("对方未启用共享盘");
    }
    let peer = state
        .snapshot()
        .peer(device_id)
        .cloned()
        .map_err(|_| "找不到目标设备")?;
    let files = collect_local_files(&req.remote_dir, &req.local_paths)
        .map_err(|_| "选择的本地文件无效或无法读取")?;
    if files.is_empty() {
        return Err("未找到可上传的文件");
    }
    let quic_addr = route
        .ping
        .quic_port
        .map(|port| std::net::SocketAddr::new(route.address.ip(), port));
    let protocol = if quic_addr.is_some() {
        format!("QUIC UDP · {}", route.label)
    } else {
        format!("HTTP/2 · {}", route.label)
    };
    let batch_id = uuid::Uuid::new_v4().to_string();
    let mut transfer_ids = Vec::with_capacity(files.len());
    for (local_path, remote_rel) in files {
        let tid = uuid::Uuid::new_v4().to_string();
        transfer_ids.push(tid.clone());
        let total = fs::metadata(&local_path).map(|m| m.len()).unwrap_or(0);
        let cancel = state.stop.child_token();
        state.transfers.register_token(&tid, cancel.clone());
        let initial = TransferRecord {
            transfer_id: tid.clone(),
            batch_id: batch_id.clone(),
            direction: TransferDirection::Upload,
            peer_device_id: peer.device_id.clone(),
            peer_device_name: peer.name.clone(),
            display_name: format!("共享盘/{remote_rel}"),
            kind: TransferKind::File,
            total_bytes: total,
            transferred_bytes: 0,
            speed_bps: 0,
            eta_secs: None,
            route_label: Some(protocol.clone()),
            status: TransferStatus::Transferring,
            error: None,
            landed_path: None,
            started_at: crate::now(),
            finished_at: None,
        };
        state.transfers.publish(state, initial.clone());
        let st = state.clone();
        let r = route.clone();
        let tk = ticket.clone();
        let cert = peer.cert_sha256.clone();
        state.tasks.spawn(async move {
            let started = std::time::Instant::now();
            let last_emit = std::sync::Arc::new(std::sync::Mutex::new(std::time::Instant::now()));
            let rec_template = std::sync::Arc::new(initial);
            let st_cb = st.clone();
            let rec_cb = rec_template.clone();
            let emit_cb = last_emit.clone();
            let progress: std::sync::Arc<dyn Fn(u64) + Send + Sync> =
                std::sync::Arc::new(move |done| {
                    let mut guard = emit_cb.lock().unwrap();
                    if guard.elapsed() >= Duration::from_millis(120) || done >= rec_cb.total_bytes {
                        *guard = std::time::Instant::now();
                        let secs = started.elapsed().as_secs_f64().max(0.05);
                        let speed = (done as f64 / secs) as u64;
                        let mut rec = (*rec_cb).clone();
                        rec.transferred_bytes = done.min(rec.total_bytes);
                        rec.speed_bps = speed;
                        rec.eta_secs =
                            (speed > 0).then(|| rec.total_bytes.saturating_sub(done) / speed);
                        st_cb.transfers.publish(&st_cb, rec);
                    }
                });
            let outcome = if let Some(qaddr) = quic_addr {
                match crate::quic_transport::upload_shared_file(
                    &st,
                    qaddr,
                    &cert,
                    &tk,
                    &local_path,
                    &remote_rel,
                    r.relayed,
                    cancel.clone(),
                    progress.clone(),
                )
                .await
                {
                    Ok(()) => Ok(()),
                    Err(e) if !cancel.is_cancelled() => {
                        tracing::debug!("QUIC shared upload fallback to HTTP/2: {e:#}");
                        http2_upload_shared_file(
                            &st,
                            &r,
                            &tk,
                            &local_path,
                            &remote_rel,
                            total,
                            &cancel,
                            &progress,
                        )
                        .await
                    }
                    Err(e) => Err(e),
                }
            } else {
                http2_upload_shared_file(
                    &st,
                    &r,
                    &tk,
                    &local_path,
                    &remote_rel,
                    total,
                    &cancel,
                    &progress,
                )
                .await
            };
            st.transfers.finish_token(&tid);
            let mut final_rec = (*rec_template).clone();
            final_rec.finished_at = Some(crate::now());
            match outcome {
                Ok(()) => {
                    let secs = started.elapsed().as_secs_f64().max(0.01);
                    final_rec.transferred_bytes = final_rec.total_bytes;
                    final_rec.speed_bps = (final_rec.total_bytes as f64 / secs) as u64;
                    final_rec.eta_secs = Some(0);
                    final_rec.status = TransferStatus::Completed;
                    final_rec.landed_path = Some(format!("共享盘/{remote_rel}"));
                }
                Err(_) if cancel.is_cancelled() => {
                    final_rec.status = TransferStatus::Cancelled;
                }
                Err(e) => {
                    final_rec.status = TransferStatus::Failed;
                    final_rec.error = Some(format!("{e:#}"));
                }
            }
            st.transfers.publish(&st, final_rec);
        });
    }
    Ok(SharedDriveTransferResponse {
        transfer_ids,
        protocol,
    })
}

pub async fn download_remote_shared_drive(
    state: &Shared,
    device_id: &str,
    req: SharedDriveDownloadRequest,
) -> ConnectResult<SharedDriveTransferResponse> {
    let (route, ticket) = resolved_peer_route(state, device_id, Capability::SharedRead).await?;
    let peer = state
        .snapshot()
        .peer(device_id)
        .cloned()
        .map_err(|_| "找不到目标设备")?;
    let parent_rel = req
        .remote_path
        .rsplit_once('/')
        .map(|(p, _)| p)
        .unwrap_or("");
    let listing = list_remote_shared_drive(state, device_id, parent_rel).await?;
    let entry = listing
        .entries
        .into_iter()
        .find(|e| e.rel_path == req.remote_path.trim_matches('/'))
        .ok_or("共享盘中未找到该文件")?;
    if entry.is_dir {
        return Err("请进入文件夹后选择文件下载");
    }
    let cfg = state.config();
    let local_dir = req
        .local_dir
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(cfg.target_dir);
    let dest_path = moondrop_core::path_guard::resolve_collision_path(
        Path::new(&local_dir),
        &entry.name,
        cfg.conflict_policy,
    )
    .map_err(|_| "目标下载目录不可写")?
    .unwrap_or_else(|| PathBuf::from(&local_dir).join(&entry.name));

    let quic_addr = route
        .ping
        .quic_port
        .map(|port| std::net::SocketAddr::new(route.address.ip(), port));
    let protocol = if quic_addr.is_some() {
        format!("QUIC UDP · {}", route.label)
    } else {
        format!("HTTP/2 · {}", route.label)
    };
    let tid = uuid::Uuid::new_v4().to_string();
    let cancel = state.stop.child_token();
    state.transfers.register_token(&tid, cancel.clone());
    let initial = TransferRecord {
        transfer_id: tid.clone(),
        batch_id: tid.clone(),
        direction: TransferDirection::Download,
        peer_device_id: peer.device_id.clone(),
        peer_device_name: peer.name.clone(),
        display_name: format!("共享盘/{}", entry.name),
        kind: TransferKind::File,
        total_bytes: entry.size,
        transferred_bytes: 0,
        speed_bps: 0,
        eta_secs: None,
        route_label: Some(protocol.clone()),
        status: TransferStatus::Transferring,
        error: None,
        landed_path: None,
        started_at: crate::now(),
        finished_at: None,
    };
    state.transfers.publish(state, initial.clone());
    let st = state.clone();
    let remote_rel = entry.rel_path.clone();
    let total = entry.size;
    let cert = peer.cert_sha256.clone();
    let tid_bg = tid.clone();
    state.tasks.spawn(async move {
        let started = std::time::Instant::now();
        let last_emit = std::sync::Arc::new(std::sync::Mutex::new(std::time::Instant::now()));
        let rec_template = std::sync::Arc::new(initial);
        let st_cb = st.clone();
        let rec_cb = rec_template.clone();
        let emit_cb = last_emit.clone();
        let progress: std::sync::Arc<dyn Fn(u64) + Send + Sync> =
            std::sync::Arc::new(move |done| {
                let mut guard = emit_cb.lock().unwrap();
                if guard.elapsed() >= Duration::from_millis(120) || done >= rec_cb.total_bytes {
                    *guard = std::time::Instant::now();
                    let secs = started.elapsed().as_secs_f64().max(0.05);
                    let speed = (done as f64 / secs) as u64;
                    let mut rec = (*rec_cb).clone();
                    rec.transferred_bytes = done.min(rec.total_bytes);
                    rec.speed_bps = speed;
                    rec.eta_secs =
                        (speed > 0).then(|| rec.total_bytes.saturating_sub(done) / speed);
                    st_cb.transfers.publish(&st_cb, rec);
                }
            });
        let outcome = if let Some(qaddr) = quic_addr {
            match crate::quic_transport::download_shared_file(
                &st,
                qaddr,
                &cert,
                &ticket,
                &remote_rel,
                total,
                &dest_path,
                route.relayed,
                cancel.clone(),
                progress.clone(),
            )
            .await
            {
                Ok(p) => Ok(p),
                Err(e) if !cancel.is_cancelled() => {
                    tracing::debug!("QUIC shared download fallback to HTTP/2: {e:#}");
                    http2_download_shared_file(
                        &st,
                        &route,
                        &ticket,
                        &remote_rel,
                        total,
                        &dest_path,
                        &cancel,
                        &progress,
                    )
                    .await
                }
                Err(e) => Err(e),
            }
        } else {
            http2_download_shared_file(
                &st,
                &route,
                &ticket,
                &remote_rel,
                total,
                &dest_path,
                &cancel,
                &progress,
            )
            .await
        };
        st.transfers.finish_token(&tid_bg);
        let mut final_rec = (*rec_template).clone();
        final_rec.finished_at = Some(crate::now());
        match outcome {
            Ok(landed) => {
                let secs = started.elapsed().as_secs_f64().max(0.01);
                final_rec.transferred_bytes = final_rec.total_bytes;
                final_rec.speed_bps = (final_rec.total_bytes as f64 / secs) as u64;
                final_rec.eta_secs = Some(0);
                final_rec.status = TransferStatus::Completed;
                final_rec.landed_path = Some(landed.display().to_string());
            }
            Err(_) if cancel.is_cancelled() => {
                final_rec.status = TransferStatus::Cancelled;
            }
            Err(e) => {
                final_rec.status = TransferStatus::Failed;
                final_rec.error = Some(format!("{e:#}"));
            }
        }
        st.transfers.publish(&st, final_rec);
    });
    Ok(SharedDriveTransferResponse {
        transfer_ids: vec![tid],
        protocol,
    })
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn pair_interrupt_deadline_and_pin_conflict_cancel_and_join_both_workers() {
        for reason in ["cancel", "deadline", "409"] {
            let cancel = PairCancelHandle::new();
            let worker = cancel.clone();
            let native = tokio::task::spawn_blocking(move || {
                let end = std::time::Instant::now() + Duration::from_secs(2);
                while !worker.is_canceled() && std::time::Instant::now() < end {
                    std::thread::sleep(Duration::from_millis(1));
                }
                worker.is_canceled()
            });
            let pin = async {
                if reason == "409" {
                    return Err("409");
                }
                sleep(Duration::from_millis(15)).await;
                Ok("real-uuid")
            };
            let interrupt = async {
                match reason {
                    "deadline" => sleep(Duration::from_millis(2)).await,
                    "409" => std::future::pending().await,
                    _ => {}
                }
            };
            let (joined, reply) = join_pair_branches(
                &cancel,
                async { native.await.map_err(|_| PAIR_FAILED) },
                pin,
                interrupt,
            )
            .await;
            assert_eq!(joined, Ok(true));
            assert_eq!(
                reply,
                if reason == "409" {
                    Err("409")
                } else {
                    Ok("real-uuid")
                }
            );
            assert!(cancel.is_canceled());
        }
    }

    use super::*;
    use moondrop_core::config::StreamPreset;

    #[test]
    fn input_binding_config_parses_custom_hotkeys_and_falls_back_on_conflict() {
        let mut cfg = StreamConfig::default();
        let default_bind = build_input_binding_config(&cfg);
        assert_eq!(
            default_bind.hold_keys,
            vec![PhysicalKey::LCTRL, PhysicalKey::LALT]
        );
        assert_eq!(default_bind.release_tap_key, PhysicalKey::LCTRL);
        assert!(default_bind.validate().is_ok());

        cfg.bar_hold_hotkey = "RCtrl+RAlt".into();
        cfg.release_double_tap_hotkey = "DoubleRCtrl".into();
        let custom = build_input_binding_config(&cfg);
        assert_eq!(
            custom.hold_keys,
            vec![PhysicalKey::RCTRL, PhysicalKey::RALT]
        );
        assert_eq!(custom.release_tap_key, PhysicalKey::RCTRL);

        // Single-key hold conflicting with release key falls back to safe defaults.
        cfg.bar_hold_hotkey = "LCtrl".into();
        cfg.release_double_tap_hotkey = "DoubleLCtrl".into();
        let fallback = build_input_binding_config(&cfg);
        assert_eq!(
            fallback.hold_keys,
            vec![PhysicalKey::LCTRL, PhysicalKey::LALT]
        );
    }

    #[test]
    fn blocked_video_explains_relay_policy_and_caps_emergency_streams() {
        let blocked = Probe {
            results: vec![],
            best: None,
            routes: vec![],
            blocked_by_relay_policy: true,
        };
        assert_eq!(
            video_route(blocked, NO_ROUTE).err(),
            Some(VIDEO_RELAY_BLOCKED)
        );
        let strict = DaemonConfig {
            allow_cloud_relay_emergency: false,
            ..Default::default()
        };
        assert_eq!(relay_cap(&strict, true), Err(VIDEO_RELAY_BLOCKED));
        assert_eq!(
            relay_cap(&DaemonConfig::default(), true),
            Ok(Some(DaemonConfig::default().cloud_relay_max_bitrate_kbps))
        );

        let stream = StreamConfig {
            preset: StreamPreset::Fhd60,
            ..Default::default()
        };
        assert!(format_stream_summary(&stream, true, None, DesktopMode::Physical).contains("30M"));
        assert!(format_stream_summary(&stream, false, None, DesktopMode::Physical).contains("12M"));
        assert!(
            format_stream_summary(&stream, false, Some(3_000), DesktopMode::Physical)
                .contains("3M")
        );
    }

    #[test]
    fn select_desktop_app_supports_all_modes() {
        let mut apps = vec![
            " ".into(),
            "Steam Big Picture".into(),
            "Virtual Desktop".into(),
            "desktop".into(),
        ];
        assert_eq!(
            select_desktop_app(&apps, DesktopMode::Physical, None),
            "desktop"
        );
        assert_eq!(
            select_desktop_app(&apps, DesktopMode::VirtualIsolated, None),
            "Virtual Desktop"
        );
        assert_eq!(
            select_desktop_app(&apps, DesktopMode::VirtualPrivacy, None),
            "Virtual Desktop"
        );
        assert_eq!(
            select_desktop_app(&apps, DesktopMode::Physical, Some("steam big picture")),
            "Steam Big Picture"
        );
        apps.pop();
        assert_eq!(
            select_desktop_app(&apps, DesktopMode::Physical, None),
            "Virtual Desktop"
        );
        assert_eq!(
            select_desktop_app(&[], DesktopMode::VirtualIsolated, None),
            "Virtual Desktop"
        );

        // P-M01: Real RemoteAppEntry.id values are preserved instead of hardcoded 1.
        let rich = RemoteAppsResponse {
            apps: vec!["Desktop".into(), "Virtual Desktop".into(), "Blender".into()],
            app_entries: vec![
                RemoteAppEntry {
                    id: 881_448_767,
                    name: "Desktop".into(),
                    virtual_display: false,
                },
                RemoteAppEntry {
                    id: 100,
                    name: "Virtual Desktop".into(),
                    virtual_display: true,
                },
                RemoteAppEntry {
                    id: 2048,
                    name: "Blender".into(),
                    virtual_display: false,
                },
            ],
            virtual_display_ready: true,
            gamepad_driver_ready: true,
        };
        assert_eq!(
            select_desktop_app_entry(&rich, DesktopMode::Physical, None, None),
            (881_448_767, "Desktop".into())
        );
        assert_eq!(
            select_desktop_app_entry(&rich, DesktopMode::VirtualIsolated, None, None),
            (100, "Virtual Desktop".into())
        );
        assert_eq!(
            select_desktop_app_entry(&rich, DesktopMode::Physical, Some("blender"), None),
            (2048, "Blender".into())
        );
        assert_eq!(
            select_desktop_app_entry(&rich, DesktopMode::Physical, None, Some(2048)),
            (2048, "Blender".into())
        );
    }

    #[tokio::test]
    async fn select_capture_route_falls_back_when_top_candidate_blocks_capture_port() -> Result<()>
    {
        let open_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let capture_port = open_listener.local_addr()?.port();
        let blocked =
            crate::transfer_client::test_peer_route("127.0.0.2:29876".parse()?, "IPv6直连", false);
        let reachable =
            crate::transfer_client::test_peer_route("127.0.0.1:29876".parse()?, "P2P直连", false);
        let probe = Probe {
            results: vec![],
            best: Some(blocked.clone()),
            routes: vec![blocked, reachable],
            blocked_by_relay_policy: false,
        };
        let chosen = select_capture_route(probe, capture_port, true, NO_ROUTE)
            .await
            .unwrap();
        assert_eq!(chosen.label, "P2P直连");
        assert_eq!(chosen.address.ip().to_string(), "127.0.0.1");
        drop(open_listener);
        Ok(())
    }

    // SessionCoordinator enforces one process-wide player, including in unit tests.
    static PLAYER_TEST: Mutex<()> = Mutex::new(());

    #[test]
    fn native_player_host_lifecycle_window_actions_and_plan_claim() -> Result<()> {
        let _player = PLAYER_TEST.lock().unwrap();
        let (_tmp, state, peer) = crate::state::test_state_with_peer()?;
        let (plan, telem) = test_plan(&state, &peer);
        let dto = state
            .native_player
            .begin_session(
                &state,
                plan,
                "Desktop".into(),
                &state.config().stream,
                telem,
                Some(PairedStreamCredentials {
                    client_cert_pem: "-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----"
                        .into(),
                    client_key_pem:
                        "-----BEGIN PRIVATE KEY-----\nSECRET\n-----END PRIVATE KEY-----".into(),
                    client_unique_id: "0123456789abcdef".into(),
                    server_cert_pem: Some(
                        "-----BEGIN CERTIFICATE-----\nSRV\n-----END CERTIFICATE-----".into(),
                    ),
                }),
            )
            .map_err(anyhow::Error::msg)?;
        assert!(state.native_player.is_active());
        assert!(!format!("{dto:?}").contains("SECRET"));
        let claimed = state.native_player.claim_plan(&state, None).unwrap();
        assert_eq!(claimed.session_id, dto.session_id);
        assert!(claimed.client_cert_pem.is_some());
        assert!(claimed.client_key_pem.is_some());
        assert_eq!(
            claimed.client_unique_id.as_deref(),
            Some("0123456789abcdef")
        );
        assert!(claimed.server_cert_pem.is_some());
        // Private key material inside NativePlayerHost must be wiped immediately upon one-time claim.
        assert!(state
            .native_player
            .peek_stream_plan()
            .and_then(|p| p.client_key_pem.clone())
            .is_none());
        // One-time claim cannot be consumed twice.
        assert!(state.native_player.claim_plan(&state, None).is_none());

        let min = state
            .native_player
            .apply_window_action(&state, StreamWindowAction::Minimize);
        assert!(min.acted && min.running && min.minimized);
        let restored = state
            .native_player
            .apply_window_action(&state, StreamWindowAction::ToggleMinimize);
        assert!(restored.acted && restored.running && !restored.minimized);
        let closed = state
            .native_player
            .apply_window_action(&state, StreamWindowAction::Close);
        assert!(closed.acted && !closed.running);
        assert!(!state.native_player.is_active());
        Ok(())
    }

    fn test_plan(state: &Shared, peer: &DeviceSummary) -> (StreamPlan, ActiveStreamTelemetry) {
        let plan = StreamPlan {
            session_id: "sess-test-1".into(),
            device_id: peer.device_id.clone(),
            device_alias: peer.name.clone(),
            target_addr: "10.126.1.2".into(),
            http_port: 47989,
            https_port: 47984,
            rtsp_port: 48010,
            expected_server_id: peer.cert_sha256.clone(),
            app_id: 1,
            route_kind: RouteKind::DirectP2p,
            max_bitrate_kbps: 24_000,
            max_fps: 60,
            expires_at_ms: now_ms() + 30_000,
            quit_after: false,
            authorized_to_quit: true,
        };
        let telem = ActiveStreamTelemetry {
            target_device_id: peer.device_id.clone(),
            target_device_name: peer.name.clone(),
            resolution: "1920x1080".into(),
            fps: 60,
            bitrate_kbps: 24_000,
            route_label: "P2P直连".into(),
            rtt_ms: Some(8),
            loss_pct: Some(0.0),
            relayed: false,
            is_lan: false,
            encoder_profile: state.config().stream.encoder_profile,
        };

        (plan, telem)
    }

    #[test]
    fn pending_stream_expires_on_tick_or_claim_and_rotation_drops_only_unclaimed() -> Result<()> {
        let _player = PLAYER_TEST.lock().unwrap();
        let (_tmp, state, peer) = crate::state::test_state_with_peer()?;
        let host = &state.native_player;
        let arm = || {
            let (plan, telem) = test_plan(&state, &peer);
            host.begin_session(
                &state,
                plan,
                "Desktop".into(),
                &state.config().stream,
                telem,
                None,
            )
            .map_err(anyhow::Error::msg)
        };
        for by_claim in [false, true] {
            let dto = arm()?;
            assert_eq!(state.transfers.stream_leases(), 1);
            host.stop_matching(&state, Some("stale"), TerminationReason::Cancelled);
            assert!(host.claim_plan(&state, Some("stale")).is_none());
            assert!(host.is_active());
            host.active
                .lock()
                .unwrap()
                .as_mut()
                .unwrap()
                .plan_dto
                .expires_at_ms = 0;
            if by_claim {
                assert!(host.claim_plan(&state, Some(&dto.session_id)).is_none());
            } else {
                host.reap_expired(&state);
            }
            assert!(!host.is_active());
            assert_eq!(state.transfers.stream_leases(), 0);
            assert!(state.snapshot().active_target_device_id.is_none());
        }
        arm()?;
        state.rotate_ipc()?;
        assert!(!host.is_active());
        let dto = arm()?;
        assert!(host.claim_plan(&state, Some(&dto.session_id)).is_some());
        state.rotate_ipc()?;
        assert!(host.is_active());
        host.stop_matching(&state, Some(&dto.session_id), TerminationReason::Cancelled);
        assert!(!host.is_active());
        Ok(())
    }

    #[test]
    fn cross_isp_fec_and_color_follow_verified_route() -> Result<()> {
        use moondrop_core::config::EncoderProfile;
        let mut cfg = DaemonConfig::default();
        cfg.stream.yuv444 = true;
        cfg.mesh_enable_udp_fec = false;
        for (addr, label, cost, pct) in [
            ("127.0.0.1:1", "局域网", false, 10),
            ("[::1]:1", "IPv6直连", false, 15),
            ("10.0.0.1:1", "P2P直连", false, 25),
            ("10.0.0.1:1", "云中转应急", true, 30),
            ("10.0.0.1:1", "Mesh（未验证）", true, 30),
        ] {
            let route = crate::transfer_client::test_peer_route(addr.parse()?, label, cost);
            assert_eq!(route_fec(&cfg, &route), pct);
            assert_eq!(route.unverified_tunnel(), label == "Mesh（未验证）");
            if cost {
                assert_eq!(classify_player_route(&route), RouteKind::RelayedEmergency);
            }
            assert_eq!(cfg.stream.effective_yuv444(route.is_lan()), route.is_lan());
            assert_eq!(
                cfg.stream.effective_encoder_profile(route.is_lan()),
                if route.is_lan() {
                    EncoderProfile::UltraSharp
                } else {
                    EncoderProfile::WanStable
                }
            );
            cfg.mesh_enable_udp_fec = true;
            assert_eq!(
                route_fec(&cfg, &route),
                if route.is_tunnel() { 10 } else { pct }
            );
            cfg.stream.fec_percentage = Some(33);
            assert_eq!(route_fec(&cfg, &route), 33);
            cfg.stream.fec_percentage = None;
            cfg.mesh_enable_udp_fec = false;
        }
        cfg.stream.wan_yuv444 = true;
        assert!(cfg.stream.effective_yuv444(false));
        assert_eq!(moondrop_core::config::resolve_relay_fps(120), 60);
        assert_eq!(relay_cap(&cfg, true), Ok(Some(12000)));
        Ok(())
    }

    #[test]
    fn privacy_rejects_physical_or_unverified_apps_and_http_failures() {
        use reqwest::StatusCode;
        let mut apps = RemoteAppsResponse {
            apps: vec![],
            app_entries: vec![RemoteAppEntry {
                id: 1,
                name: "Desktop".into(),
                virtual_display: false,
            }],
            virtual_display_ready: true,
            gamepad_driver_ready: false,
        };
        assert!(require_virtual_app(&apps, 1).is_err());
        apps.app_entries[0].virtual_display = true;
        assert!(require_virtual_app(&apps, 1).is_ok());
        apps.virtual_display_ready = false;
        assert!(require_virtual_app(&apps, 1).is_err());
        for endpoint in [
            "capture/display-mode",
            "capture/encoder-profile",
            "capture/fec",
        ] {
            assert_eq!(
                check_config_status(StatusCode::NO_CONTENT, endpoint),
                Ok(true)
            );
            assert!(check_config_status(StatusCode::BAD_REQUEST, endpoint).is_err());
            assert!(check_config_status(StatusCode::BAD_GATEWAY, endpoint).is_err());
            assert!(check_config_status(StatusCode::FORBIDDEN, endpoint).is_err());
            assert!(check_config_status(StatusCode::UNAUTHORIZED, endpoint).is_err());
            assert_eq!(
                check_config_status(StatusCode::NOT_FOUND, endpoint).ok(),
                if endpoint.ends_with("display-mode") {
                    None
                } else {
                    Some(false)
                }
            );
        }
        // Distinct localized diagnostics separate endpoint and failure class cleanly.
        assert_ne!(
            check_config_status(StatusCode::BAD_REQUEST, "capture/encoder-profile").unwrap_err(),
            check_config_status(StatusCode::BAD_REQUEST, "capture/fec").unwrap_err()
        );
        assert_ne!(
            check_config_status(StatusCode::FORBIDDEN, "capture/encoder-profile").unwrap_err(),
            check_config_status(StatusCode::BAD_GATEWAY, "capture/encoder-profile").unwrap_err()
        );
    }
}
