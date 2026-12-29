//! End-to-end native stream player orchestration (`P-C01` & `P-C02`).
//!
//! Converts one-time `StreamPlanDto` from `GET /v1/stream/plan` into a verified
//! `moondrop_player::LiveStreamConfig`, loads/creates a persistent DPAPI-protected
//! `ClientIdentity`, launches `moondrop_player::LiveStreamRunner::start` off the UI
//! thread, and exposes non-blocking frame-by-frame state/telemetry polling plus direct
//! window controls (`Minimize` / `Restore` / `Resize` / `Close`).

use crate::{ipc_client::Command, theme::generate_app_icon_rgba};
use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use moondrop_core::config::{
    DaemonConfig, StreamCodec, StreamConfig, StreamDisplayMode,
    WindowSizePreset as CoreWindowSizePreset,
};
use moondrop_daemon::launcher::{build_input_binding_config, StreamPlanDto};
use moondrop_player::{
    dpapi_protect, dpapi_unprotect, AudioRoutingPolicy, ClientIdentity, ClientKeyPair,
    LiveStreamConfig, LiveStreamHandle, LiveStreamRunner, LiveStreamSummary,
    LunarTelemetrySnapshot, RouteKind, SessionState as PlayerSessionState, StreamPlan,
    TerminationReason, VideoCodec, VideoRequest, WindowMode,
    WindowSizePreset as PlayerWindowSizePreset,
};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc,
    },
    thread,
    time::{Duration, Instant},
};

#[derive(Serialize, Deserialize)]
struct StoredPairIdentity {
    unique_id: String,
    cert_pem: String,
    key_dpapi_b64: String,
    #[serde(default)]
    server_id: String,
    #[serde(default)]
    server_cert_pem: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct StoredLocalClientIdentity {
    unique_id: String,
    cert_pem: String,
    key_dpapi_b64: String,
}

fn sanitize_device_id(device_id: &str) -> String {
    device_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect()
}

pub fn local_player_dir() -> PathBuf {
    dirs::data_local_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("MoonDrop")
        .join("player")
}

fn load_pair_file(path: &Path) -> Option<(Option<ClientIdentity>, Option<String>)> {
    let bytes = fs::read(path).ok()?;
    let stored: StoredPairIdentity = serde_json::from_slice(&bytes).ok()?;
    let server_cert = stored.server_cert_pem.clone();
    let client = STANDARD
        .decode(&stored.key_dpapi_b64)
        .ok()
        .and_then(|blob| dpapi_unprotect(&blob).ok())
        .and_then(|plain| String::from_utf8(plain.to_vec()).ok())
        .map(|key_pem| ClientIdentity {
            cert_pem: stored.cert_pem,
            key_pem,
            unique_id: stored.unique_id,
        });
    Some((client, server_cert))
}

fn write_atomic(path: &Path, data: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, data)?;
    let _ = fs::remove_file(path);
    fs::rename(&tmp, path)?;
    Ok(())
}

/// Loads or creates a persistent DPAPI-protected `ClientIdentity` in `base_dir`
/// (never stores plaintext private keys on disk).
pub fn load_or_create_dpapi_client_identity(
    base_dir: &Path,
    local_device_id: Option<&str>,
) -> Result<ClientIdentity> {
    let id_path = base_dir.join("client_identity.dpapi.json");
    if let Ok(bytes) = fs::read(&id_path) {
        if let Ok(stored) = serde_json::from_slice::<StoredLocalClientIdentity>(&bytes) {
            if let Ok(blob) = STANDARD.decode(&stored.key_dpapi_b64) {
                if let Ok(plain) = dpapi_unprotect(&blob) {
                    if let Ok(key_pem) = String::from_utf8(plain.to_vec()) {
                        if !stored.cert_pem.is_empty() && !key_pem.is_empty() {
                            return Ok(ClientIdentity {
                                cert_pem: stored.cert_pem,
                                key_pem,
                                unique_id: stored.unique_id,
                            });
                        }
                    }
                }
            }
        }
    }

    let kp = ClientKeyPair::generate_rsa2048_moondrop()
        .map_err(|e| anyhow!("生成本地串流客户端证书失败：{e}"))?;
    let cert_pem = kp
        .cert_pem()
        .map_err(|e| anyhow!("读取客户端证书 PEM 失败：{e}"))?
        .to_owned();
    let key_pem = kp
        .key_pem()
        .map_err(|e| anyhow!("读取客户端私钥 PEM 失败：{e}"))?
        .to_owned();

    let unique_id = local_device_id
        .map(|id| hex::encode(&id.as_bytes()[..id.len().min(8)]))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            let mut raw = [0u8; 8];
            OsRng.fill_bytes(&mut raw);
            hex::encode(raw)
        });

    let protected =
        dpapi_protect(key_pem.as_bytes()).map_err(|e| anyhow!("DPAPI 加密客户端私钥失败：{e}"))?;
    let record = StoredLocalClientIdentity {
        unique_id: unique_id.clone(),
        cert_pem: cert_pem.clone(),
        key_dpapi_b64: STANDARD.encode(&protected),
    };
    write_atomic(&id_path, &serde_json::to_vec_pretty(&record)?)
        .with_context(|| format!("写入 {}", id_path.display()))?;

    Ok(ClientIdentity {
        cert_pem,
        key_pem,
        unique_id,
    })
}

/// Resolves `(ClientIdentity, Option<server_cert_pem>)` directly from the daemon-handed-off
/// `StreamPlanDto` (`N2-01`), avoiding cross-SID DPAPI decryption of `ProgramData\MoonDrop`.
///
/// Falls back to local interactive-user DPAPI storage ONLY when all 3 client identity fields
/// (`client_cert_pem`, `client_key_pem`, `client_unique_id`) are `None` (legacy tests).
pub fn resolve_client_identity_for_plan(
    dto: &StreamPlanDto,
    daemon_data_dir: &Path,
    local_dir: &Path,
    local_device_id: Option<&str>,
) -> Result<(ClientIdentity, Option<String>)> {
    let plan_server_cert = dto
        .server_cert_pem
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    match (
        dto.client_cert_pem.as_deref(),
        dto.client_key_pem.as_deref(),
        dto.client_unique_id.as_deref(),
    ) {
        (Some(cert), Some(key), Some(uid)) => {
            if cert.trim().is_empty() || key.trim().is_empty() || uid.trim().is_empty() {
                return Err(anyhow!("服务端下发的串流 mTLS 客户端凭据为空"));
            }
            Ok((
                ClientIdentity {
                    cert_pem: cert.to_owned(),
                    key_pem: key.to_owned(),
                    unique_id: uid.to_owned(),
                },
                plan_server_cert,
            ))
        }
        (None, None, None) => {
            let (client, disk_server_cert) = resolve_client_identity_for_device(
                daemon_data_dir,
                local_dir,
                &dto.device_id,
                local_device_id,
            )?;
            Ok((client, plan_server_cert.or(disk_server_cert)))
        }
        _ => Err(anyhow!("服务端下发的串流 mTLS 客户端凭据不完整")),
    }
}

/// Legacy fallback resolving `(ClientIdentity, Option<server_cert_pem>)` when `StreamPlanDto`
/// omits daemon-handed-off mTLS identity fields (all 3 client fields are `None`).
pub fn resolve_client_identity_for_device(
    daemon_data_dir: &Path,
    local_dir: &Path,
    device_id: &str,
    local_device_id: Option<&str>,
) -> Result<(ClientIdentity, Option<String>)> {
    let safe = sanitize_device_id(device_id);
    let mut server_cert_pem = None;
    for dir in [local_dir.to_path_buf(), daemon_data_dir.join("player")] {
        let candidate = dir.join("pairs").join(format!("{safe}.json"));
        if let Some((maybe_client, maybe_cert)) = load_pair_file(&candidate) {
            if server_cert_pem.is_none() {
                server_cert_pem = maybe_cert;
            }
            if let Some(client) = maybe_client {
                return Ok((client, server_cert_pem));
            }
        }
    }
    let client = load_or_create_dpapi_client_identity(local_dir, local_device_id)?;
    Ok((client, server_cert_pem))
}

pub fn parse_route_kind(label: &str) -> RouteKind {
    match label.trim() {
        "DirectLan" => RouteKind::DirectLan,
        "DirectIpv6" => RouteKind::DirectIpv6,
        "DirectP2p" => RouteKind::DirectP2p,
        _ => RouteKind::RelayedEmergency,
    }
}

pub fn map_window_size_preset(preset: CoreWindowSizePreset) -> PlayerWindowSizePreset {
    match preset {
        CoreWindowSizePreset::Auto => PlayerWindowSizePreset::Auto,
        CoreWindowSizePreset::Hd720 => PlayerWindowSizePreset::P720,
        CoreWindowSizePreset::Hd900 => PlayerWindowSizePreset::P900,
        CoreWindowSizePreset::Fhd1080 => PlayerWindowSizePreset::P1080,
        CoreWindowSizePreset::WorkArea => PlayerWindowSizePreset::WorkArea,
    }
}

pub fn map_window_mode(stream: &StreamConfig) -> WindowMode {
    match stream.display_mode {
        StreamDisplayMode::Borderless => WindowMode::BorderlessFullscreen,
        StreamDisplayMode::Fullscreen => WindowMode::ExclusiveFullscreen,
        StreamDisplayMode::Windowed => {
            WindowMode::Windowed(map_window_size_preset(stream.window_size))
        }
    }
}

pub fn build_video_request(stream: &StreamConfig, max_fps: u32) -> VideoRequest {
    let (width, height) = stream
        .preset
        .resolution()
        .split_once('x')
        .and_then(|(w, h)| Some((w.parse().ok()?, h.parse().ok()?)))
        .unwrap_or((1920, 1080));
    let preferred_codec = match stream.video_codec {
        StreamCodec::Auto => None,
        StreamCodec::H264 => Some(VideoCodec::H264),
        StreamCodec::Hevc => Some(VideoCodec::Hevc),
        StreamCodec::Av1 => Some(VideoCodec::Av1),
    };
    let fps = stream.preset.fps().min(max_fps.max(1));
    VideoRequest {
        preferred_codec,
        width,
        height,
        fps,
        want_10bit: stream.hdr,
        want_hdr10: stream.hdr,
        want_444: stream.yuv444,
        strict_444: false,
        strict_hdr: false,
        strict_hw: false,
        strict_zero_copy: false,
        allow_fallback: true,
    }
}

pub fn build_live_stream_config(
    dto: &StreamPlanDto,
    cfg: &DaemonConfig,
    client_identity: ClientIdentity,
    server_cert_pem: Option<String>,
    daemon_drop_addr: Option<String>,
    daemon_bearer_token: Option<String>,
) -> LiveStreamConfig {
    let plan = StreamPlan {
        session_id: dto.session_id.clone(),
        device_id: dto.device_id.clone(),
        device_alias: dto.device_alias.clone(),
        target_addr: dto.target_addr.clone(),
        http_port: dto.http_port,
        https_port: dto.https_port,
        rtsp_port: dto.rtsp_port,
        expected_server_id: dto.expected_server_id.clone(),
        app_id: dto.app_id,
        route_kind: if dto.mesh_route_unverified {
            RouteKind::RelayedEmergency
        } else {
            parse_route_kind(&dto.route_kind)
        },
        max_bitrate_kbps: dto.max_bitrate_kbps,
        max_fps: dto.max_fps,
        expires_at_ms: dto.expires_at_ms,
        quit_after: dto.quit_after,
        authorized_to_quit: dto.authorized_to_quit,
    };

    let mut effective_stream = cfg.stream.clone();
    effective_stream.yuv444 = dto.yuv444;
    if !dto.bar_hold_hotkey.trim().is_empty() {
        effective_stream.bar_hold_hotkey = dto.bar_hold_hotkey.clone();
    }
    if !dto.release_double_tap_hotkey.trim().is_empty() {
        effective_stream.release_double_tap_hotkey = dto.release_double_tap_hotkey.clone();
    }

    let video_request = build_video_request(&effective_stream, dto.max_fps);
    let input_bindings = build_input_binding_config(&effective_stream);
    let audio_policy = AudioRoutingPolicy {
        mute_on_focus_loss: effective_stream.mute_on_focus_loss,
        audio_on_host: effective_stream.audio_on_host,
    };
    let window_mode = map_window_mode(&effective_stream);
    let icon_rgba = Some((64, 64, generate_app_icon_rgba(64)));
    let effective_server_cert = server_cert_pem.or_else(|| {
        dto.server_cert_pem
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    });

    LiveStreamConfig {
        plan,
        client_identity,
        server_cert_pem: effective_server_cert,
        video_request,
        input_bindings,
        audio_policy,
        window_mode,
        daemon_drop_addr,
        daemon_bearer_token,
        icon_rgba,
        first_frame_timeout: Duration::from_secs(15),
    }
}

fn stream_details(dto: &StreamPlanDto) -> String {
    let mut details = Vec::new();
    if dto.mesh_route_unverified {
        details.push("路线未验证（按中继限速）".to_owned());
    }
    if let Some(profile) = dto.applied_encoder_profile {
        details.push(profile.short_label().to_owned());
    }
    if let Some(fec) = dto.applied_fec_percentage {
        details.push(format!("FEC {fec}%"));
    }
    details.push(
        if dto.yuv444 {
            "请求 4:4:4"
        } else {
            "请求 4:2:0"
        }
        .to_owned(),
    );
    details.join(" · ")
}

fn playback_progress(
    previous: PlayerSessionState,
    current: PlayerSessionState,
) -> NativeStreamPollOutcome {
    match current {
        PlayerSessionState::Playing if previous != current => NativeStreamPollOutcome::Started,
        PlayerSessionState::Playing | PlayerSessionState::Stopping => {
            NativeStreamPollOutcome::Running
        }
        _ => NativeStreamPollOutcome::StillStarting,
    }
}

pub enum NativeStreamPollOutcome {
    StillStarting,
    Started,
    Running,
    StartFailed(String),
    Ended(LiveStreamSummary),
}

enum NativeStreamPhase {
    Starting {
        rx: mpsc::Receiver<Result<LiveStreamHandle, String>>,
        cancel: Arc<AtomicBool>,
        handle: Option<thread::JoinHandle<()>>,
    },
    Running(LiveStreamHandle),
}

/// Keepalive interval for active native stream leases (`WA-09`, well inside the daemon's 15s TTL).
pub const STREAM_LEASE_RENEW_INTERVAL: Duration = Duration::from_secs(5);

/// Tracks per-session `WA-09` first-frame confirmation and periodic 5-second lease keepalive.
#[derive(Debug, Clone)]
pub(crate) struct StreamLeaseTracker {
    pub session_id: String,
    pub first_frame_presented: bool,
    pub first_frame_sent: bool,
    pub first_frame_acked: bool,
    pub renewals_sent: u64,
    pub renewals_acked: u64,
    pub last_sent_at: Option<Instant>,
    pub stopped: bool,
}

impl StreamLeaseTracker {
    pub fn new(session_id: String) -> Self {
        Self {
            session_id,
            first_frame_presented: false,
            first_frame_sent: false,
            first_frame_acked: false,
            renewals_sent: 0,
            renewals_acked: 0,
            last_sent_at: None,
            stopped: false,
        }
    }

    /// Marks real first frame presented and immediately returns `RenewStreamLease { first_frame_confirmed: true }`.
    pub fn on_first_frame_presented(&mut self, now: Instant) -> Option<Command> {
        if self.stopped {
            return None;
        }
        self.first_frame_presented = true;
        if self.first_frame_sent {
            return None;
        }
        self.first_frame_sent = true;
        self.last_sent_at = Some(now);
        Some(Command::RenewStreamLease {
            session_id: self.session_id.clone(),
            first_frame_confirmed: true,
        })
    }

    /// Returns a periodic `RenewStreamLease { first_frame_confirmed: false }` command every 5s once playing.
    pub fn poll_keepalive(&mut self, now: Instant) -> Option<Command> {
        if self.stopped || !self.first_frame_presented || !self.first_frame_sent {
            return None;
        }
        let due = self
            .last_sent_at
            .is_none_or(|last| now.saturating_duration_since(last) >= STREAM_LEASE_RENEW_INTERVAL);
        if !due {
            return None;
        }
        self.last_sent_at = Some(now);
        self.renewals_sent += 1;
        Some(Command::RenewStreamLease {
            session_id: self.session_id.clone(),
            first_frame_confirmed: false,
        })
    }

    /// Accepts a lease ack ONLY when `session_id` matches and the tracker is still active.
    pub fn on_ack(&mut self, session_id: &str, first_frame_confirmed: bool) -> bool {
        if self.stopped || self.session_id != session_id {
            return false;
        }
        if first_frame_confirmed {
            self.first_frame_acked = true;
        } else {
            self.renewals_acked += 1;
        }
        true
    }

    pub fn stop(&mut self) {
        self.stopped = true;
    }
}

/// Active native streaming session owned by `moondrop-ui` (`P-C01` & `P-C02`).
pub struct ActiveNativeStream {
    pub session_id: String,
    pub device_id: String,
    pub device_alias: String,
    pub app_name: String,
    pub bar_hold_hotkey: String,
    pub started_at: Instant,
    pub minimized: bool,
    pub mesh_route_unverified: bool,
    pub details: String,
    pub first_frame_presented: bool,
    pub last_state: PlayerSessionState,
    pub last_telemetry: Option<LunarTelemetrySnapshot>,
    phase: Option<NativeStreamPhase>,
}

impl ActiveNativeStream {
    /// Launches `LiveStreamRunner::start_cancellable(config, cancel)` on a non-blocking
    /// starter thread so the egui UI remains responsive while NVHTTP handshake & D3D11
    /// window creation complete, while guaranteeing cooperative teardown on cancel (`N2-11`).
    pub fn spawn(
        dto: StreamPlanDto,
        cfg: &DaemonConfig,
        local_device_id: Option<&str>,
        daemon_drop_addr: Option<String>,
        daemon_bearer_token: Option<String>,
        ctx: egui::Context,
    ) -> Result<Self> {
        let daemon_data_dir = PathBuf::from(&cfg.data_dir);
        let local_dir = local_player_dir();
        let (client_identity, server_cert_pem) =
            resolve_client_identity_for_plan(&dto, &daemon_data_dir, &local_dir, local_device_id)?;
        let config = build_live_stream_config(
            &dto,
            cfg,
            client_identity,
            server_cert_pem,
            daemon_drop_addr,
            daemon_bearer_token,
        );

        let (tx, rx) = mpsc::channel();
        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_bg = Arc::clone(&cancel);
        let session_id = dto.session_id.clone();
        let device_id = dto.device_id.clone();
        let device_alias = dto.device_alias.clone();
        let app_name = dto.app_name.clone();
        let bar_hold_hotkey = if dto.bar_hold_hotkey.trim().is_empty() {
            cfg.stream.bar_hold_hotkey.clone()
        } else {
            dto.bar_hold_hotkey.clone()
        };

        let handle = thread::Builder::new()
            .name("moondrop-native-stream-start".into())
            .spawn(move || {
                let res = LiveStreamRunner::start_cancellable(config, Arc::clone(&cancel_bg))
                    .map_err(|e| format_live_error(&e));
                let res = match res {
                    Ok(live) if cancel_bg.load(Ordering::SeqCst) => {
                        live.request_stop(TerminationReason::Cancelled);
                        let _ = live.join();
                        Err("原生串流启动已取消".into())
                    }
                    other => other,
                };
                if let Err(mpsc::SendError(Ok(live))) = tx.send(res) {
                    live.request_stop(TerminationReason::Cancelled);
                    let _ = live.join();
                }
                ctx.request_repaint_of(egui::ViewportId::ROOT);
            })
            .context("无法启动原生串流初始化线程")?;

        Ok(Self {
            session_id,
            device_id,
            device_alias,
            app_name,
            bar_hold_hotkey,
            started_at: Instant::now(),
            minimized: false,
            mesh_route_unverified: dto.mesh_route_unverified,
            details: stream_details(&dto),
            first_frame_presented: false,
            last_state: PlayerSessionState::Launching,
            last_telemetry: None,
            phase: Some(NativeStreamPhase::Starting {
                rx,
                cancel,
                handle: Some(handle),
            }),
        })
    }

    /// Non-blocking per-frame poll updating state/telemetry and detecting clean exit or errors.
    pub fn poll(&mut self) -> NativeStreamPollOutcome {
        let phase = match self.phase.take() {
            Some(p) => p,
            None => {
                return NativeStreamPollOutcome::Ended(LiveStreamSummary {
                    final_state: PlayerSessionState::Closed,
                    termination: Some(TerminationReason::Cancelled),
                    presented_frames: 0,
                    dropped_decoded_frames: 0,
                    audio_device_switches: 0,
                    drop_batches_submitted: 0,
                    overlay_draws: 0,
                    first_frame_pts_us: None,
                })
            }
        };
        match phase {
            NativeStreamPhase::Starting { rx, cancel, handle } => match rx.try_recv() {
                Ok(Ok(live)) => {
                    if let Some(h) = handle {
                        let _ = h.join();
                    }
                    if cancel.load(Ordering::SeqCst) {
                        live.request_stop(TerminationReason::Cancelled);
                        let summary = live.join();
                        self.last_state = PlayerSessionState::Closed;
                        return NativeStreamPollOutcome::Ended(summary);
                    }
                    self.poll_live(live)
                }
                Ok(Err(err)) => {
                    if let Some(h) = handle {
                        let _ = h.join();
                    }
                    self.last_state = PlayerSessionState::Closed;
                    NativeStreamPollOutcome::StartFailed(err)
                }
                Err(mpsc::TryRecvError::Empty) => {
                    self.phase = Some(NativeStreamPhase::Starting { rx, cancel, handle });
                    NativeStreamPollOutcome::StillStarting
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    if let Some(h) = handle {
                        let _ = h.join();
                    }
                    self.last_state = PlayerSessionState::Closed;
                    NativeStreamPollOutcome::StartFailed("原生串流启动线程异常中断".into())
                }
            },
            NativeStreamPhase::Running(handle) => self.poll_live(handle),
        }
    }

    fn poll_live(&mut self, handle: LiveStreamHandle) -> NativeStreamPollOutcome {
        let state = handle.state();
        let previous = std::mem::replace(&mut self.last_state, state);
        if state == PlayerSessionState::Playing {
            self.first_frame_presented = true;
        }
        if state == PlayerSessionState::Closed {
            return NativeStreamPollOutcome::Ended(handle.join());
        }
        self.last_telemetry = Some(handle.telemetry());
        self.phase = Some(NativeStreamPhase::Running(handle));
        playback_progress(previous, state)
    }

    pub fn is_running(&self) -> bool {
        matches!(self.phase, Some(NativeStreamPhase::Running(_)))
    }

    pub fn minimize(&mut self) -> bool {
        if let Some(NativeStreamPhase::Running(ref handle)) = self.phase {
            handle.minimize();
            self.minimized = true;
            true
        } else {
            false
        }
    }

    pub fn restore(&mut self) -> bool {
        if let Some(NativeStreamPhase::Running(ref handle)) = self.phase {
            handle.restore();
            self.minimized = false;
            true
        } else {
            false
        }
    }

    pub fn toggle_minimize(&mut self) -> bool {
        if self.minimized {
            self.restore()
        } else {
            self.minimize()
        }
    }

    pub fn set_window_mode(&mut self, mode: WindowMode) -> bool {
        if let Some(NativeStreamPhase::Running(ref handle)) = self.phase {
            handle.set_window_mode(mode);
            self.minimized = false;
            true
        } else {
            false
        }
    }

    pub fn request_stop(&mut self, reason: TerminationReason) {
        match self.phase {
            Some(NativeStreamPhase::Running(ref handle)) => {
                handle.request_stop(reason);
            }
            Some(NativeStreamPhase::Starting { ref cancel, .. }) => {
                cancel.store(true, Ordering::SeqCst);
            }
            None => {}
        }
    }

    pub fn stop_and_join(mut self, reason: TerminationReason) -> Option<LiveStreamSummary> {
        self.stop_inner(reason)
    }

    fn stop_inner(&mut self, reason: TerminationReason) -> Option<LiveStreamSummary> {
        match self.phase.take() {
            Some(NativeStreamPhase::Running(handle)) => {
                handle.request_stop(reason);
                Some(handle.join())
            }
            Some(NativeStreamPhase::Starting { rx, cancel, handle }) => {
                cancel.store(true, Ordering::SeqCst);
                if let Some(join_handle) = handle {
                    let _ = join_handle.join();
                }
                if let Ok(Ok(live)) = rx.try_recv() {
                    live.request_stop(reason);
                    return Some(live.join());
                }
                None
            }
            None => None,
        }
    }

    pub fn state_badge_text(&self) -> String {
        let phase_txt = match self.last_state {
            PlayerSessionState::Launching | PlayerSessionState::Planning => "正在启动原生串流…",
            PlayerSessionState::Connecting => "正在建立加密通道…",
            PlayerSessionState::AwaitingFirstFrame => "等待首帧画面…",
            PlayerSessionState::Playing => "原生串流中",
            PlayerSessionState::Stopping => "正在断开…",
            _ => "已结束",
        };
        let phase_txt = format!("{phase_txt} · {}", self.details);
        if let Some(ref t) = self.last_telemetry {
            format!(
                "{phase_txt} · {}×{} {}fps · {:?}",
                t.width, t.height, t.stream_fps, t.render_path
            )
        } else {
            phase_txt
        }
    }
}

impl Drop for ActiveNativeStream {
    fn drop(&mut self) {
        let _ = self.stop_inner(TerminationReason::Cancelled);
    }
}

fn format_live_error(err: &moondrop_player::LiveStreamError) -> String {
    use moondrop_player::{LiveStreamError, MediaLoadError};
    match err {
        LiveStreamError::MediaRuntime(m) => match m {
            MediaLoadError::MissingFile { dll, .. } => format!(
                "缺少媒体解码文件 {dll}。请检查安装目录下的 runtime/media 文件夹，或重新安装 MoonDrop。"
            ),
            MediaLoadError::HashMismatch { dll, .. } => format!(
                "媒体解码文件 {dll} 未通过完整性校验，请重新安装 MoonDrop。"
            ),
            MediaLoadError::LoadFailed { dll, .. } => format!(
                "无法加载媒体解码组件 {dll}，请检查安装文件和访问权限。"
            ),
            MediaLoadError::AbiMismatch | MediaLoadError::VersionMismatch =>
                "媒体解码组件版本不匹配，请重新安装 MoonDrop。".into(),
        },
        LiveStreamError::NvHttp(n) => {
            format!("采集服务握手失败（{n}），请尝试「修复连接授权」后重试")
        }
        LiveStreamError::Negotiation(n) => format!("视频编码规格协商失败（{n:?}）"),
        LiveStreamError::Session(s) => format!("原生串流会话冲突或无效（{s:?}）"),
        LiveStreamError::InputBinding(b) => format!("输入快捷键配置冲突（{b:?}）"),
        LiveStreamError::WindowCreation(w) => format!("创建串流窗口失败（{w}）"),
        LiveStreamError::Audio(a) => format!("音频输出初始化失败（{a}）"),
        LiveStreamError::FirstFrameTimeout => "等待首帧画面超时，请检查目标设备显示与网络".into(),
    }
}

pub fn format_summary_notice(alias: &str, summary: &LiveStreamSummary) -> Option<String> {
    match &summary.termination {
        Some(TerminationReason::UserDisconnect) | Some(TerminationReason::Cancelled) | None => {
            Some(format!(
                "已结束「{alias}」原生串流（共渲染 {} 帧）",
                summary.presented_frames
            ))
        }
        Some(TerminationReason::VideoTeardownTimeout) => {
            Some(format!("「{alias}」视频资源释放超时"))
        }
        Some(TerminationReason::HostExited) => Some(format!("「{alias}」远程会话已由主机端结束")),
        Some(TerminationReason::FirstFrameTimeout) => {
            Some(format!("「{alias}」等待首帧超时，已安全退出串流"))
        }
        Some(TerminationReason::TakenOver { by_device }) => {
            Some(format!("「{alias}」会话已被「{by_device}」接管"))
        }
        Some(TerminationReason::DeviceLost(hr)) => {
            Some(format!("显卡设备丢失（0x{hr:08X}），已安全结束串流"))
        }
        Some(TerminationReason::ProtocolError(code)) => {
            Some(format!("「{alias}」串流通道中断（错误码 {code}）"))
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use moondrop_core::config::StreamPreset;

    #[test]
    fn missing_media_error_names_file_and_install_folder_without_debug_details() {
        let err = moondrop_player::LiveStreamError::MediaRuntime(
            moondrop_player::MediaLoadError::MissingFile {
                dll: "avutil-61.dll".into(),
                detail: "internal path".into(),
            },
        );
        let message = format_live_error(&err);
        assert!(message.contains("avutil-61.dll") && message.contains("runtime/media"));
        assert!(!message.contains("internal path") && !message.contains("MissingFile"));
    }

    pub(crate) fn sample_dto() -> StreamPlanDto {
        StreamPlanDto {
            session_id: "sess-001".into(),
            device_id: "peer-dev-01".into(),
            device_alias: "主控工作站".into(),
            target_addr: "10.126.4.4".into(),
            http_port: 47989,
            https_port: 47984,
            rtsp_port: 48010,
            expected_server_id: "CAPTURE-SERVER-UID-01".into(),
            app_id: 881_448_767,
            app_name: "Desktop".into(),
            route_kind: "DirectIpv6".into(),
            max_bitrate_kbps: 60_000,
            max_fps: 144,
            yuv444: true,
            mesh_route_unverified: false,
            applied_encoder_profile: None,
            applied_fec_percentage: None,
            expires_at_ms: u64::MAX,
            quit_after: false,
            authorized_to_quit: true,
            bar_hold_hotkey: "RCtrl+RAlt".into(),
            release_double_tap_hotkey: "DoubleRCtrl".into(),
            client_cert_pem: None,
            client_key_pem: None,
            client_unique_id: None,
            server_cert_pem: None,
        }
    }

    #[test]
    fn unverified_plan_overrides_local_chroma_and_reports_only_confirmed_settings() {
        let mut dto = sample_dto();
        dto.route_kind = "DirectP2p".into();
        dto.mesh_route_unverified = true;
        dto.yuv444 = false;
        assert_eq!(
            stream_details(&dto),
            "路线未验证（按中继限速） · 请求 4:2:0"
        );
        dto.applied_encoder_profile = Some(moondrop_core::config::EncoderProfile::WanStable);
        dto.applied_fec_percentage = Some(30);
        assert!(stream_details(&dto).contains("跨网稳态 · FEC 30%"));
        let live = build_live_stream_config(
            &dto,
            &DaemonConfig::default(),
            ClientIdentity {
                cert_pem: "CERT".into(),
                key_pem: "KEY".into(),
                unique_id: "id".into(),
            },
            None,
            None,
            None,
        );
        assert!(!live.video_request.want_444);
        assert_eq!(live.plan.route_kind, RouteKind::RelayedEmergency);
        assert_eq!(parse_route_kind("unknown"), RouteKind::RelayedEmergency);
    }

    #[test]
    fn handshake_is_not_a_presented_frame() {
        use PlayerSessionState::*;
        assert!(matches!(
            playback_progress(Connecting, AwaitingFirstFrame),
            NativeStreamPollOutcome::StillStarting
        ));
        assert!(matches!(
            playback_progress(AwaitingFirstFrame, Playing),
            NativeStreamPollOutcome::Started
        ));
        assert!(matches!(
            playback_progress(Playing, Playing),
            NativeStreamPollOutcome::Running
        ));
    }

    #[test]
    fn stream_plan_dto_mtls_handoff_builds_live_config_directly() -> Result<()> {
        let daemon_tmp = tempfile::tempdir()?;
        let local_tmp = tempfile::tempdir()?;
        let mut dto = sample_dto();
        dto.client_cert_pem =
            Some("-----BEGIN CERTIFICATE-----\nHANDOFF-CERT\n-----END CERTIFICATE-----".into());
        dto.client_key_pem =
            Some("-----BEGIN PRIVATE KEY-----\nHANDOFF-KEY\n-----END PRIVATE KEY-----".into());
        dto.client_unique_id = Some("deadbeef01020304".into());
        dto.server_cert_pem =
            Some("-----BEGIN CERTIFICATE-----\nPINNED-SERVER\n-----END CERTIFICATE-----".into());

        let (client_id, server_cert) = resolve_client_identity_for_plan(
            &dto,
            daemon_tmp.path(),
            local_tmp.path(),
            Some("local-dev"),
        )?;
        assert_eq!(client_id.unique_id, "deadbeef01020304");
        assert!(client_id.cert_pem.contains("HANDOFF-CERT"));
        assert!(client_id.key_pem.contains("HANDOFF-KEY"));
        assert_eq!(
            server_cert.as_deref(),
            Some("-----BEGIN CERTIFICATE-----\nPINNED-SERVER\n-----END CERTIFICATE-----")
        );
        // Must NOT create local DPAPI identity file when daemon handed off paired credentials!
        assert!(!local_tmp.path().join("client_identity.dpapi.json").exists());

        let cfg = DaemonConfig::default();
        let live = build_live_stream_config(&dto, &cfg, client_id, server_cert, None, None);
        assert_eq!(live.client_identity.unique_id, "deadbeef01020304");
        assert!(live.client_identity.cert_pem.contains("HANDOFF-CERT"));
        assert!(live.client_identity.key_pem.contains("HANDOFF-KEY"));
        assert_eq!(
            live.server_cert_pem.as_deref(),
            Some("-----BEGIN CERTIFICATE-----\nPINNED-SERVER\n-----END CERTIFICATE-----")
        );

        // Partial mTLS handoff must fail explicitly rather than falling back silently.
        dto.client_key_pem = None;
        assert!(resolve_client_identity_for_plan(
            &dto,
            daemon_tmp.path(),
            local_tmp.path(),
            Some("local-dev"),
        )
        .is_err());
        Ok(())
    }

    #[test]
    fn starting_phase_cancel_and_stop_and_join_joins_starter_thread() {
        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_bg = Arc::clone(&cancel);
        let finished = Arc::new(AtomicBool::new(false));
        let finished_bg = Arc::clone(&finished);
        let (tx, rx) = mpsc::channel::<Result<LiveStreamHandle, String>>();

        let handle = thread::spawn(move || {
            while !cancel_bg.load(Ordering::SeqCst) {
                thread::sleep(Duration::from_millis(5));
            }
            finished_bg.store(true, Ordering::SeqCst);
            let _ = tx.send(Err("cancelled".into()));
        });

        let mut stream = ActiveNativeStream {
            session_id: "sess-cancel".into(),
            device_id: "peer-1".into(),
            device_alias: "测试主机".into(),
            app_name: "Desktop".into(),
            bar_hold_hotkey: "LCtrl+LAlt".into(),
            started_at: Instant::now(),
            minimized: false,
            mesh_route_unverified: false,
            details: String::new(),
            first_frame_presented: false,
            last_state: PlayerSessionState::Launching,
            last_telemetry: None,
            phase: Some(NativeStreamPhase::Starting {
                rx,
                cancel: Arc::clone(&cancel),
                handle: Some(handle),
            }),
        };

        assert!(!cancel.load(Ordering::SeqCst));
        stream.request_stop(TerminationReason::Cancelled);
        assert!(cancel.load(Ordering::SeqCst));
        let summary = stream.stop_and_join(TerminationReason::Cancelled);
        assert!(summary.is_none());
        assert!(
            finished.load(Ordering::SeqCst),
            "stop_and_join must wait for starter thread to finish before returning"
        );

        // Pre-cancelled LiveStreamRunner::start_cancellable must abort cleanly without holding ProcessSessionGuard.
        let dto = sample_dto();
        let cfg = DaemonConfig::default();
        let live_cfg = build_live_stream_config(
            &dto,
            &cfg,
            ClientIdentity {
                cert_pem: "C".into(),
                key_pem: "K".into(),
                unique_id: "u1".into(),
            },
            None,
            None,
            None,
        );
        let res = LiveStreamRunner::start_cancellable(live_cfg, Arc::new(AtomicBool::new(true)));
        assert!(matches!(
            res,
            Err(moondrop_player::LiveStreamError::Session(
                moondrop_player::SessionError::Cancelled
            ))
        ));
    }

    #[test]
    fn dpapi_client_identity_persists_without_plaintext_key() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let first = load_or_create_dpapi_client_identity(tmp.path(), Some("dev-local-123"))?;
        assert!(first.cert_pem.contains("BEGIN CERTIFICATE"));
        assert!(first.key_pem.contains("BEGIN"));
        let disk = fs::read_to_string(tmp.path().join("client_identity.dpapi.json"))?;
        assert!(
            !disk.contains("PRIVATE KEY"),
            "private key must be DPAPI-encrypted on disk"
        );
        let second = load_or_create_dpapi_client_identity(tmp.path(), Some("dev-local-123"))?;
        assert_eq!(first.unique_id, second.unique_id);
        assert_eq!(first.cert_pem, second.cert_pem);
        assert_eq!(first.key_pem, second.key_pem);
        Ok(())
    }

    #[test]
    fn build_live_stream_config_maps_plan_settings_and_drop_auth() {
        let dto = sample_dto();
        let mut cfg = DaemonConfig::default();
        cfg.stream.preset = StreamPreset::Qhd144;
        cfg.stream.video_codec = StreamCodec::Hevc;
        cfg.stream.hdr = true;
        cfg.stream.yuv444 = true;
        cfg.stream.audio_on_host = true;
        cfg.stream.mute_on_focus_loss = true;
        cfg.stream.display_mode = StreamDisplayMode::Windowed;
        cfg.stream.window_size = CoreWindowSizePreset::Hd900;

        let id = ClientIdentity {
            cert_pem: "CERT".into(),
            key_pem: "KEY".into(),
            unique_id: "0123456789abcdef".into(),
        };
        let live = build_live_stream_config(
            &dto,
            &cfg,
            id,
            Some("SERVER_CERT".into()),
            Some("127.0.0.1:29877".into()),
            Some("bearer-token-xyz".into()),
        );
        assert_eq!(live.plan.session_id, "sess-001");
        assert_eq!(live.plan.app_id, 881_448_767);
        assert_eq!(live.plan.route_kind, RouteKind::DirectIpv6);
        assert_eq!(live.video_request.width, 2560);
        assert_eq!(live.video_request.height, 1440);
        assert_eq!(live.video_request.fps, 144);
        assert_eq!(live.video_request.preferred_codec, Some(VideoCodec::Hevc));
        assert!(live.video_request.want_hdr10);
        assert!(live.video_request.want_444);
        assert!(live.audio_policy.audio_on_host);
        assert!(live.audio_policy.mute_on_focus_loss);
        assert_eq!(
            live.window_mode,
            WindowMode::Windowed(PlayerWindowSizePreset::P900)
        );
        assert_eq!(live.daemon_drop_addr.as_deref(), Some("127.0.0.1:29877"));
        assert_eq!(
            live.daemon_bearer_token.as_deref(),
            Some("bearer-token-xyz")
        );
        assert!(live
            .icon_rgba
            .as_ref()
            .is_some_and(|(w, h, buf)| *w == 64 && *h == 64 && buf.len() == 64 * 64 * 4));
    }

    #[test]
    fn stream_lease_tracker_confirms_first_frame_renews_every_5s_and_halts_on_stop() {
        let t0 = Instant::now();
        let mut tracker = StreamLeaseTracker::new("sess-wa09".into());

        // No keepalive before real first frame is presented.
        assert!(tracker
            .poll_keepalive(t0 + Duration::from_secs(10))
            .is_none());

        // Real first frame emits first_frame_confirmed = true immediately once.
        let first = tracker
            .on_first_frame_presented(t0)
            .expect("first frame must emit confirmation");
        assert!(matches!(
            first,
            Command::RenewStreamLease {
                ref session_id,
                first_frame_confirmed: true,
            } if session_id == "sess-wa09"
        ));
        assert!(tracker
            .on_first_frame_presented(t0 + Duration::from_secs(1))
            .is_none());

        // Before 5s elapsed, no renewal is due.
        assert!(tracker
            .poll_keepalive(t0 + Duration::from_millis(4999))
            .is_none());

        // At 5s and 10s, renewal emits first_frame_confirmed = false.
        let renew1 = tracker
            .poll_keepalive(t0 + STREAM_LEASE_RENEW_INTERVAL)
            .expect("5s renewal due");
        assert!(matches!(
            renew1,
            Command::RenewStreamLease {
                ref session_id,
                first_frame_confirmed: false,
            } if session_id == "sess-wa09"
        ));
        assert!(tracker
            .poll_keepalive(t0 + STREAM_LEASE_RENEW_INTERVAL + Duration::from_secs(4))
            .is_none());
        let renew2 = tracker
            .poll_keepalive(t0 + STREAM_LEASE_RENEW_INTERVAL * 2)
            .expect("10s renewal due");
        assert!(matches!(
            renew2,
            Command::RenewStreamLease {
                ref session_id,
                first_frame_confirmed: false,
            } if session_id == "sess-wa09"
        ));

        // Stale session_id acks are ignored; matching acks are recorded.
        assert!(!tracker.on_ack("other-session", true));
        assert!(!tracker.first_frame_acked);
        assert!(tracker.on_ack("sess-wa09", true));
        assert!(tracker.first_frame_acked);
        assert!(tracker.on_ack("sess-wa09", false));
        assert_eq!(tracker.renewals_acked, 1);

        // Stopping immediately halts renewals and ignores any late acks.
        tracker.stop();
        assert!(tracker
            .poll_keepalive(t0 + STREAM_LEASE_RENEW_INTERVAL * 4)
            .is_none());
        assert!(!tracker.on_ack("sess-wa09", false));
        assert_eq!(tracker.renewals_acked, 1);
    }
}
