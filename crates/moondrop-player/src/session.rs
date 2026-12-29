//! Process-exclusive streaming session state machine.
//!
//! Lifecycle:
//! `Disconnected -> Planning -> Pairing -> Launching -> Connecting -> AwaitingFirstFrame -> Playing -> Stopping -> Closed`
//!
//! Enforces:
//! - Single active `moonlight-common-c` session per process (`ProcessSessionGuard` + `SessionToken`, P-H03).
//! - Required non-empty `expected_server_id` in `StreamPlan` (P-H01).
//! - Canonicalized `rtspenc://` URL reconstruction (P-H02) and mandatory `ENCFLG_ALL`.
//! - Cross-thread generation-scoped `CancelToken` distinguishing `Connecting` vs `AwaitingFirstFrame` (P-H07).
//! - `Playing` begins ONLY when the first real HWND DXGI Present succeeds.
//! - Clean ordered teardown: neutralize input -> disallow/wake puller -> `LiStopConnection` once -> authorized quit -> Closed (P-H06).

use crate::{
    ffi::{
        NativeEvent, NativeStartParams, SessionToken, begin_pull_shutdown,
        interrupt_native_connection, start_native_connection, stop_native_connection,
    },
    nvhttp::validate_session_url,
    video::format::{ColorRange, ColorSpace, NegotiatedVideoMode},
};
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicU64, Ordering},
};

static ACTIVE_NATIVE_SESSION: AtomicBool = AtomicBool::new(false);
static NEXT_GENERATION: AtomicU64 = AtomicU64::new(1);

#[cfg(test)]
pub(crate) fn test_session_guard_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::OnceLock<std::sync::Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| std::sync::Mutex::new(()))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

const CANCEL_PHASE_IDLE: u8 = 0;
const CANCEL_PHASE_CONNECTING: u8 = 1;
const CANCEL_PHASE_AWAITING_FIRST_FRAME: u8 = 2;
const CANCEL_PHASE_ACTIVE_OR_CLOSED: u8 = 3;

/// Exclusive streaming session lifecycle states (P-H07 distinguishes Connecting vs AwaitingFirstFrame).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    Disconnected,
    Planning,
    Pairing,
    Launching,
    /// Blocking native connection handshake (`LiStartConnection`) is currently executing.
    Connecting,
    /// Native handshake succeeded; awaiting first confirmed non-occluded HWND DXGI Present.
    AwaitingFirstFrame,
    Playing,
    Stopping,
    Closed,
}

/// Authoritative route classification passed in from daemon `StreamPlan`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteKind {
    /// Verified same-L2 LAN link (may increase packet size per verified MTU).
    DirectLan,
    /// Direct IPv6 WAN link (`STREAM_CFG_REMOTE`, 1024 B initial packet size).
    DirectIpv6,
    /// Direct P2P overlay mesh (`STREAM_CFG_REMOTE`, 1024 B initial packet size).
    DirectP2p,
    /// Explicitly consented emergency cloud relay (capped at 30 fps / configured kbps).
    RelayedEmergency,
}

impl RouteKind {
    /// Only explicitly verified LAN uses `STREAM_CFG_LOCAL`; tunnels/IPv6/mesh/relay ALWAYS use
    /// `STREAM_CFG_REMOTE` (never inferred from RFC 1918 private IPs).
    pub fn is_remote(self) -> bool {
        !matches!(self, Self::DirectLan)
    }

    pub fn initial_packet_size(self) -> u32 {
        match self {
            Self::DirectLan => 1392,
            Self::DirectIpv6 | Self::DirectP2p | Self::RelayedEmergency => 1024,
        }
    }
}

/// One-time `StreamPlan` produced by `POST /v1/devices/{id}/connect` (Desktop mode).
#[derive(Debug, Clone)]
pub struct StreamPlan {
    pub session_id: String,
    pub device_id: String,
    pub device_alias: String,
    pub target_addr: String,
    pub http_port: u16,
    pub https_port: u16,
    pub rtsp_port: u16,
    pub expected_server_id: String,
    pub app_id: u32,
    pub route_kind: RouteKind,
    pub max_bitrate_kbps: u32,
    pub max_fps: u32,
    pub expires_at_ms: u64,
    pub quit_after: bool,
    pub authorized_to_quit: bool,
}

/// Reason a session ended or was aborted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TerminationReason {
    UserDisconnect,
    Cancelled,
    TakenOver { by_device: String },
    DeviceLost(i32),
    HostExited,
    FirstFrameTimeout,
    VideoTeardownTimeout,
    ProtocolError(i32),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionError {
    AlreadyActive,
    InvalidTransition {
        from: SessionState,
        to: SessionState,
    },
    PlanExpired,
    PlanAlreadyConsumed,
    PlaintextRejected,
    SessionUrlMismatch,
    Cancelled,
    StartFailed(i32),
    ProtocolError(String),
}

struct CancelTokenInner {
    generation: u64,
    phase: std::sync::Mutex<u8>,
    cancelled: AtomicBool,
    interrupt_fn: Arc<dyn Fn() + Send + Sync>,
}

/// Cross-thread, generation-scoped cancellation token (P-H07).
/// Safe to clone and invoke from another thread while `SessionCoordinator::start_stream()` is blocked.
/// Only invokes native `LiInterruptConnection()` while the session is in `Connecting`;
/// once `AwaitingFirstFrame` or `Playing` is reached, `cancel()` marks cancelled without interrupting
/// an already-established connection mid-stream (caller uses `stop()` instead).
#[derive(Clone)]
pub struct CancelToken {
    inner: Arc<CancelTokenInner>,
}

impl CancelToken {
    pub(crate) fn new(generation: u64, interrupt_fn: Arc<dyn Fn() + Send + Sync>) -> Self {
        Self {
            inner: Arc::new(CancelTokenInner {
                generation,
                phase: std::sync::Mutex::new(CANCEL_PHASE_IDLE),
                cancelled: AtomicBool::new(false),
                interrupt_fn,
            }),
        }
    }

    pub(crate) fn new_native(generation: u64) -> Self {
        Self::new(
            generation,
            Arc::new(move || interrupt_native_connection(generation)),
        )
    }

    pub fn generation(&self) -> u64 {
        self.inner.generation
    }

    pub fn is_cancelled(&self) -> bool {
        self.inner.cancelled.load(Ordering::Acquire)
    }

    pub fn is_connecting(&self) -> bool {
        *self.inner.phase.lock().unwrap() == CANCEL_PHASE_CONNECTING
    }

    /// Cancels a pending connection start concurrently from any thread.
    /// Returns `true` if `interrupt_fn` was actively dispatched for a `Connecting` handshake.
    pub fn cancel(&self) -> bool {
        let phase = self.inner.phase.lock().unwrap();
        self.inner.cancelled.store(true, Ordering::Release);
        if *phase == CANCEL_PHASE_CONNECTING {
            (self.inner.interrupt_fn)();
            true
        } else {
            false
        }
    }

    fn set_phase(&self, phase: u8) {
        *self.inner.phase.lock().unwrap() = phase;
    }

    pub(crate) fn set_phase_connecting(&self) {
        self.set_phase(CANCEL_PHASE_CONNECTING);
    }

    pub(crate) fn set_phase_awaiting_first_frame(&self) {
        self.set_phase(CANCEL_PHASE_AWAITING_FIRST_FRAME);
    }

    pub(crate) fn set_phase_active_or_closed(&self) {
        self.set_phase(CANCEL_PHASE_ACTIVE_OR_CLOSED);
    }
}

/// Injectable connection backend allowing deterministic unit tests and real native execution.
pub trait ConnectionBackend: Send {
    fn start(
        &mut self,
        params: &NativeStartParams,
        sink: Arc<dyn Fn(u64, NativeEvent) + Send + Sync>,
    ) -> Result<(), i32>;

    fn wake_video_puller(&mut self, _generation: u64);
    fn stop(&mut self, generation: u64);
    fn neutralize_input(&mut self);
    fn quit_authorized_app(&mut self) -> Result<(), String>;

    /// Returns a thread-safe interrupt hook for cross-thread `CancelToken::cancel()` (P-H07).
    fn interrupt_handle(&self, _generation: u64) -> Arc<dyn Fn() + Send + Sync> {
        Arc::new(|| {})
    }

    /// Token-gated start (P-H03). Defaults to delegating to `start()` for non-native mock backends.
    fn start_with_token(
        &mut self,
        _token: &mut SessionToken,
        params: &NativeStartParams,
        sink: Arc<dyn Fn(u64, NativeEvent) + Send + Sync>,
    ) -> Result<(), i32> {
        self.start(params, sink)
    }

    /// Token-gated stop (P-H03). Defaults to delegating to `stop()` for non-native mock backends.
    fn stop_with_token(&mut self, token: &mut SessionToken) {
        self.stop(token.generation());
    }
}

/// Production backend wired directly to `moonlight-common-c` FFI with mandatory `SessionToken` gating.
pub struct NativeConnectionBackend {
    endpoint_hook: Option<crate::ffi::EndpointHook>,
    neutralize_cb: Box<dyn FnMut() + Send>,
    quit_cb: Box<dyn FnMut() -> Result<(), String> + Send>,
}

impl NativeConnectionBackend {
    pub fn with_endpoint_hook(mut self, hook: crate::ffi::EndpointHook) -> Self {
        self.endpoint_hook = Some(hook);
        self
    }

    pub fn new(
        neutralize_cb: impl FnMut() + Send + 'static,
        quit_cb: impl FnMut() -> Result<(), String> + Send + 'static,
    ) -> Self {
        Self {
            endpoint_hook: None,
            neutralize_cb: Box::new(neutralize_cb),
            quit_cb: Box::new(quit_cb),
        }
    }
}

impl ConnectionBackend for NativeConnectionBackend {
    fn start(
        &mut self,
        _params: &NativeStartParams,
        _sink: Arc<dyn Fn(u64, NativeEvent) + Send + Sync>,
    ) -> Result<(), i32> {
        // P-H03: Native start MUST go through `start_with_token` holding exclusive `SessionToken`!
        Err(crate::ffi::MD_ERR_ALREADY_ACTIVE)
    }

    fn start_with_token(
        &mut self,
        token: &mut SessionToken,
        params: &NativeStartParams,
        sink: Arc<dyn Fn(u64, NativeEvent) + Send + Sync>,
    ) -> Result<(), i32> {
        if let Some(hook) = &self.endpoint_hook {
            token.set_endpoint_hook(hook.clone());
        }
        start_native_connection(token, params, sink)
    }

    fn interrupt_handle(&self, generation: u64) -> Arc<dyn Fn() + Send + Sync> {
        Arc::new(move || interrupt_native_connection(generation))
    }

    fn wake_video_puller(&mut self, generation: u64) {
        begin_pull_shutdown(generation);
    }

    fn stop(&mut self, _generation: u64) {
        // P-H03: Native stop MUST go through `stop_with_token` holding exclusive `SessionToken`!
    }

    fn stop_with_token(&mut self, token: &mut SessionToken) {
        stop_native_connection(token);
    }

    fn neutralize_input(&mut self) {
        (self.neutralize_cb)();
    }

    fn quit_authorized_app(&mut self) -> Result<(), String> {
        (self.quit_cb)()
    }
}

/// RAII process-global exclusivity guard for `moonlight-common-c` owning the exclusive `SessionToken` (P-H03).
pub struct ProcessSessionGuard {
    acquired: bool,
    token: SessionToken,
}

impl ProcessSessionGuard {
    pub fn try_acquire() -> Result<Self, SessionError> {
        let generation = NEXT_GENERATION.fetch_add(1, Ordering::Relaxed);
        Self::try_acquire_with_generation(generation)
    }

    pub fn try_acquire_with_generation(generation: u64) -> Result<Self, SessionError> {
        if generation == 0 {
            return Err(SessionError::ProtocolError("zero generation".into()));
        }
        if ACTIVE_NATIVE_SESSION
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            Ok(Self {
                acquired: true,
                token: SessionToken::new(generation),
            })
        } else {
            Err(SessionError::AlreadyActive)
        }
    }

    pub fn generation(&self) -> u64 {
        self.token.generation()
    }

    pub fn token_mut(&mut self) -> &mut SessionToken {
        &mut self.token
    }
}

impl Drop for ProcessSessionGuard {
    fn drop(&mut self) {
        if self.acquired {
            if self.token.is_connection_active() {
                stop_native_connection(&mut self.token);
            }
            ACTIVE_NATIVE_SESSION.store(false, Ordering::Release);
            self.acquired = false;
        }
    }
}

/// Thread-exclusive session coordinator enforcing the exact Track P state machine & teardown order.
pub struct SessionCoordinator<B: ConnectionBackend> {
    state: SessionState,
    generation: u64,
    cancel_token: CancelToken,
    plan: Option<StreamPlan>,
    plan_consumed: bool,
    native_started: bool,
    stop_called: bool,
    first_frame_pts_us: Option<u64>,
    termination: Option<TerminationReason>,
    guard: Option<ProcessSessionGuard>,
    backend: B,
}

impl<B: ConnectionBackend> SessionCoordinator<B> {
    pub fn new(backend: B) -> Self {
        let generation = NEXT_GENERATION.fetch_add(1, Ordering::Relaxed);
        let cancel_token = CancelToken::new(generation, backend.interrupt_handle(generation));
        Self {
            state: SessionState::Disconnected,
            generation,
            cancel_token,
            plan: None,
            plan_consumed: false,
            native_started: false,
            stop_called: false,
            first_frame_pts_us: None,
            termination: None,
            guard: None,
            backend,
        }
    }

    pub fn state(&self) -> SessionState {
        self.state
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Returns a cloneable cross-thread `CancelToken` scoped to this session's generation (P-H07).
    pub fn cancel_token(&self) -> CancelToken {
        self.cancel_token.clone()
    }

    pub fn first_frame_pts_us(&self) -> Option<u64> {
        self.first_frame_pts_us
    }

    pub fn termination(&self) -> Option<&TerminationReason> {
        self.termination.as_ref()
    }

    pub fn backend(&self) -> &B {
        &self.backend
    }

    pub fn backend_mut(&mut self) -> &mut B {
        &mut self.backend
    }

    /// Consumes a one-time `StreamPlan` (enforcing expiry, non-empty server ID, and single-session exclusivity).
    pub fn begin_plan(&mut self, plan: StreamPlan, now_ms: u64) -> Result<(), SessionError> {
        if self.state != SessionState::Disconnected {
            return Err(SessionError::InvalidTransition {
                from: self.state,
                to: SessionState::Planning,
            });
        }
        if self.plan_consumed {
            return Err(SessionError::PlanAlreadyConsumed);
        }
        if now_ms > plan.expires_at_ms {
            return Err(SessionError::PlanExpired);
        }
        if plan.expected_server_id.trim().is_empty() {
            return Err(SessionError::ProtocolError(
                "StreamPlan missing expected_server_id".into(),
            ));
        }
        let guard = ProcessSessionGuard::try_acquire_with_generation(self.generation)?;
        self.guard = Some(guard);
        self.plan = Some(plan);
        self.plan_consumed = true;
        self.state = SessionState::Planning;
        Ok(())
    }

    pub fn enter_pairing(&mut self) -> Result<(), SessionError> {
        if self.state != SessionState::Planning {
            return Err(SessionError::InvalidTransition {
                from: self.state,
                to: SessionState::Pairing,
            });
        }
        self.state = SessionState::Pairing;
        Ok(())
    }

    pub fn enter_launching(&mut self) -> Result<(), SessionError> {
        if !matches!(self.state, SessionState::Planning | SessionState::Pairing) {
            return Err(SessionError::InvalidTransition {
                from: self.state,
                to: SessionState::Launching,
            });
        }
        self.state = SessionState::Launching;
        Ok(())
    }

    /// Starts the native encrypted streaming connection after `/launch` or `/resume`.
    /// Uses the canonicalized `rtspenc://` URL (P-H02), passes explicit HDR/dynamicRangeMode (P-H13),
    /// gates native calls on exclusive `SessionToken` (P-H03), and honors concurrent `CancelToken` (P-H07).
    #[allow(clippy::too_many_arguments)]
    pub fn start_stream(
        &mut self,
        app_version: String,
        gfe_version: String,
        session_url0: String,
        scm: u32,
        mode: &NegotiatedVideoMode,
        bitrate_kbps: u32,
        refresh_hz_x100: u32,
        color_space: ColorSpace,
        color_range: ColorRange,
        aes_key: [u8; 16],
        aes_iv: [u8; 16],
        sink: Arc<dyn Fn(u64, NativeEvent) + Send + Sync>,
    ) -> Result<(), SessionError> {
        if self.state != SessionState::Launching {
            return Err(SessionError::InvalidTransition {
                from: self.state,
                to: SessionState::Connecting,
            });
        }
        if self.cancel_token.is_cancelled() {
            self.termination = Some(TerminationReason::Cancelled);
            self.state = SessionState::Closed;
            self.guard = None;
            return Err(SessionError::Cancelled);
        }
        let plan = self.plan.as_ref().ok_or(SessionError::InvalidTransition {
            from: self.state,
            to: SessionState::Connecting,
        })?;
        // P-H02: Always pass the RECONSTRUCTED canonical URL to C!
        let canonical_url = validate_session_url(&session_url0, &plan.target_addr, plan.rtsp_port)
            .map_err(|e| match e {
                crate::nvhttp::NvHttpError::PlaintextSessionRejected(_) => {
                    SessionError::PlaintextRejected
                }
                _ => SessionError::SessionUrlMismatch,
            })?;

        let capped_fps = mode.fps.min(plan.max_fps.max(1));
        let capped_kbps = bitrate_kbps.min(plan.max_bitrate_kbps.max(500));
        let params = NativeStartParams {
            address: plan.target_addr.clone(),
            app_version,
            gfe_version,
            rtsp_session_url: canonical_url,
            server_codec_mode_support: scm,
            negotiated_video_format: mode.video_format.bits(),
            width: mode.width,
            height: mode.height,
            fps: capped_fps,
            bitrate_kbps: capped_kbps,
            client_refresh_rate_x100: refresh_hz_x100,
            color_space: color_space.as_limelight(),
            color_range: color_range.as_limelight(),
            remote: plan.route_kind.is_remote(),
            hdr10: mode.hdr10,
            dynamic_range_mode: mode.dynamic_range_mode,
            packet_size: plan.route_kind.initial_packet_size(),
            aes_key,
            aes_iv,
            generation: self.generation,
        };

        self.state = SessionState::Connecting;
        self.cancel_token.set_phase(CANCEL_PHASE_CONNECTING);

        // If CancelToken was tripped right as phase entered Connecting, abort immediately!
        if self.cancel_token.is_cancelled() {
            self.cancel_token.set_phase(CANCEL_PHASE_ACTIVE_OR_CLOSED);
            self.backend.neutralize_input();
            self.termination = Some(TerminationReason::Cancelled);
            self.state = SessionState::Closed;
            self.guard = None;
            return Err(SessionError::Cancelled);
        }

        let start_res = {
            let guard = self.guard.as_mut().ok_or(SessionError::InvalidTransition {
                from: self.state,
                to: SessionState::Connecting,
            })?;
            self.backend
                .start_with_token(guard.token_mut(), &params, sink)
        };

        match start_res {
            Ok(()) => {
                self.native_started = true;
                self.cancel_token
                    .set_phase(CANCEL_PHASE_AWAITING_FIRST_FRAME);
                if self.cancel_token.is_cancelled() {
                    // Concurrent cancellation raced right as start succeeded -> cleanly stop!
                    self.state = SessionState::AwaitingFirstFrame;
                    self.stop(TerminationReason::Cancelled);
                    return Err(SessionError::Cancelled);
                }
                self.state = SessionState::AwaitingFirstFrame;
                Ok(())
            }
            Err(code) => {
                self.cancel_token.set_phase(CANCEL_PHASE_ACTIVE_OR_CLOSED);
                self.backend.neutralize_input();
                let was_cancelled = self.cancel_token.is_cancelled();
                self.termination = Some(if was_cancelled {
                    TerminationReason::Cancelled
                } else {
                    TerminationReason::ProtocolError(code)
                });
                self.state = SessionState::Closed;
                self.guard = None;
                if was_cancelled {
                    Err(SessionError::Cancelled)
                } else {
                    Err(SessionError::StartFailed(code))
                }
            }
        }
    }

    /// Confirms first real HWND DXGI frame Present — only NOW does the session transition
    /// `AwaitingFirstFrame -> Playing` (P-H07 / P-H10).
    pub fn confirm_first_frame_presented(&mut self, pts_us: u64) -> Result<(), SessionError> {
        if self.state == SessionState::Playing {
            return Ok(());
        }
        if self.state != SessionState::AwaitingFirstFrame {
            return Err(SessionError::InvalidTransition {
                from: self.state,
                to: SessionState::Playing,
            });
        }
        self.cancel_token.set_phase(CANCEL_PHASE_ACTIVE_OR_CLOSED);
        self.first_frame_pts_us = Some(pts_us);
        self.state = SessionState::Playing;
        Ok(())
    }

    /// Interrupts a pending `Connecting` start via the generation-scoped `CancelToken` (P-H07).
    /// Does NOT interrupt an already-connected `AwaitingFirstFrame` or `Playing` session!
    pub fn interrupt_pending_start(&mut self) {
        if self.state == SessionState::Connecting {
            let _ = self.cancel_token.cancel();
        }
    }

    /// Executes ordered, idempotent teardown (P-H06):
    /// 1) Neutralize input  2) Disallow/wake puller  3) `LiStopConnection` once (callbacks active)
    /// 4) Authorized quit  5) Closed & release exclusivity guard.
    pub fn stop(&mut self, reason: TerminationReason) {
        if self.state == SessionState::Closed {
            return;
        }
        self.cancel_token.set_phase(CANCEL_PHASE_ACTIVE_OR_CLOSED);
        if self.termination.is_none() {
            self.termination = Some(reason);
        }
        self.state = SessionState::Stopping;
        self.backend.neutralize_input();
        self.backend.wake_video_puller(self.generation);
        if self.native_started && !self.stop_called {
            self.stop_called = true;
            if let Some(ref mut guard) = self.guard {
                self.backend.stop_with_token(guard.token_mut());
            } else {
                self.backend.stop(self.generation);
            }
        }
        if let Some(plan) = &self.plan
            && plan.quit_after
            && plan.authorized_to_quit
        {
            let _ = self.backend.quit_authorized_app();
        }
        self.state = SessionState::Closed;
        self.guard = None;
    }
}

impl<B: ConnectionBackend> Drop for SessionCoordinator<B> {
    fn drop(&mut self) {
        if self.state != SessionState::Closed && self.state != SessionState::Disconnected {
            self.stop(TerminationReason::Cancelled);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::video::format::{PixelLayout, RenderPath, TransferFunction, VideoFormat};

    struct MockBackend {
        log: Vec<&'static str>,
        fail_start: Option<i32>,
        last_remote: Option<bool>,
        last_url: Option<String>,
        last_drm: Option<u8>,
        last_packet_size: Option<u32>,
        stop_count: usize,
        quit_count: usize,
        interrupted: Arc<AtomicBool>,
        block_until_interrupt: bool,
    }

    impl Default for MockBackend {
        fn default() -> Self {
            Self {
                log: Vec::new(),
                fail_start: None,
                last_remote: None,
                last_url: None,
                last_drm: None,
                last_packet_size: None,
                stop_count: 0,
                quit_count: 0,
                interrupted: Arc::new(AtomicBool::new(false)),
                block_until_interrupt: false,
            }
        }
    }

    impl ConnectionBackend for MockBackend {
        fn start(
            &mut self,
            params: &NativeStartParams,
            _sink: Arc<dyn Fn(u64, NativeEvent) + Send + Sync>,
        ) -> Result<(), i32> {
            self.log.push("start");
            self.last_remote = Some(params.remote);
            self.last_url = Some(params.rtsp_session_url.clone());
            self.last_drm = Some(params.dynamic_range_mode);
            self.last_packet_size = Some(params.packet_size);
            if self.block_until_interrupt {
                for _ in 0..200 {
                    if self.interrupted.load(Ordering::Acquire) {
                        return Err(-1);
                    }
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
            }
            if let Some(err) = self.fail_start {
                return Err(err);
            }
            Ok(())
        }
        fn interrupt_handle(&self, _generation: u64) -> Arc<dyn Fn() + Send + Sync> {
            let flag = Arc::clone(&self.interrupted);
            Arc::new(move || flag.store(true, Ordering::Release))
        }
        fn wake_video_puller(&mut self, _generation: u64) {
            self.log.push("wake");
        }
        fn stop(&mut self, _generation: u64) {
            self.log.push("stop");
            self.stop_count += 1;
        }
        fn neutralize_input(&mut self) {
            self.log.push("neutralize");
        }
        fn quit_authorized_app(&mut self) -> Result<(), String> {
            self.log.push("quit");
            self.quit_count += 1;
            Ok(())
        }
    }

    fn sample_plan(route: RouteKind, quit_after: bool, auth_quit: bool) -> StreamPlan {
        StreamPlan {
            session_id: "sess-1".into(),
            device_id: "dev-1".into(),
            device_alias: "HostPC".into(),
            target_addr: "10.126.1.2".into(),
            http_port: 47989,
            https_port: 47984,
            rtsp_port: 48010,
            expected_server_id: "spki-deadbeef".into(),
            app_id: 100,
            route_kind: route,
            max_bitrate_kbps: 20_000,
            max_fps: 144,
            expires_at_ms: 30_000,
            quit_after,
            authorized_to_quit: auth_quit,
        }
    }

    fn sample_mode() -> NegotiatedVideoMode {
        NegotiatedVideoMode {
            video_format: VideoFormat::HEVC_MAIN,
            width: 1920,
            height: 1080,
            fps: 60,
            bit_depth: 8,
            transfer_function: TransferFunction::Sdr,
            hdr10: false,
            dynamic_range_mode: 0,
            hardware_decode: true,
            render_path: RenderPath::DirectSample,
            pixel_layout: PixelLayout::Nv12,
            degradations: vec![],
        }
    }

    #[test]
    fn lifecycle_exclusivity_teardown_order_canonical_url_and_cancel_token() {
        let _guard_lock = test_session_guard_lock();
        let mut s1 = SessionCoordinator::new(MockBackend::default());
        s1.begin_plan(sample_plan(RouteKind::DirectP2p, true, false), 1000)
            .unwrap();
        let mut s2 = SessionCoordinator::new(MockBackend::default());
        assert_eq!(
            s2.begin_plan(sample_plan(RouteKind::DirectLan, false, false), 1000),
            Err(SessionError::AlreadyActive)
        );

        s1.enter_launching().unwrap();
        let tok1 = s1.cancel_token();
        s1.start_stream(
            "7.1.431.-1".into(),
            "3.23.0.74".into(),
            "rtspenc://10.126.1.2:48010/".into(),
            0x0101,
            &sample_mode(),
            15_000,
            6000,
            ColorSpace::Rec709,
            ColorRange::Limited,
            [1u8; 16],
            [0u8; 16],
            Arc::new(|_, _| {}),
        )
        .unwrap();
        assert_eq!(s1.backend().last_remote, Some(true));
        assert_eq!(
            s1.backend().last_packet_size,
            Some(1024),
            "N2-14: remote P2P route must pass 1024B initial packet_size"
        );
        // P-H02: Trailing slash stripped -> exact canonical URL passed to C!
        assert_eq!(
            s1.backend().last_url.as_deref(),
            Some("rtspenc://10.126.1.2:48010")
        );
        // P-H07: State is AwaitingFirstFrame, NOT Connecting; CancelToken does NOT interrupt established session!
        assert_eq!(s1.state(), SessionState::AwaitingFirstFrame);
        assert!(!tok1.cancel());

        s1.confirm_first_frame_presented(16_667).unwrap();
        assert_eq!(s1.state(), SessionState::Playing);

        s1.stop(TerminationReason::UserDisconnect);
        s1.stop(TerminationReason::Cancelled);
        assert_eq!(s1.state(), SessionState::Closed);
        assert_eq!(s1.backend().stop_count, 1);
        assert_eq!(s1.backend().quit_count, 0);
        assert_eq!(
            s1.backend().log,
            vec!["start", "neutralize", "wake", "stop"]
        );

        // P-H07: Cross-thread cancellation while start_stream() is blocked in Connecting!
        let blocking_backend = MockBackend {
            block_until_interrupt: true,
            ..Default::default()
        };
        let mut s3 = SessionCoordinator::new(blocking_backend);
        s3.begin_plan(sample_plan(RouteKind::DirectLan, false, false), 1000)
            .unwrap();
        s3.enter_launching().unwrap();
        let cancel_tok = s3.cancel_token();
        let cancel_thread = std::thread::spawn(move || {
            while !cancel_tok.is_connecting() {
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
            assert!(cancel_tok.cancel());
        });
        let res = s3.start_stream(
            "7.1.431.-1".into(),
            "3.23.0.74".into(),
            "rtspenc://10.126.1.2:48010".into(),
            0x0101,
            &sample_mode(),
            15_000,
            6000,
            ColorSpace::Rec709,
            ColorRange::Limited,
            [2u8; 16],
            [0u8; 16],
            Arc::new(|_, _| {}),
        );
        cancel_thread.join().unwrap();
        assert_eq!(res, Err(SessionError::Cancelled));
        assert_eq!(
            s3.backend().last_packet_size,
            Some(1392),
            "N2-14: DirectLan route must pass 1392B initial packet_size"
        );
        assert_eq!(s3.state(), SessionState::Closed);

        // Exclusivity released -> s2 can now acquire and quit authorized app.
        s2.begin_plan(sample_plan(RouteKind::DirectLan, true, true), 1000)
            .unwrap();
        s2.stop(TerminationReason::UserDisconnect);
        assert_eq!(s2.backend().quit_count, 1);
        assert_eq!(s2.backend().stop_count, 0);
    }
}
