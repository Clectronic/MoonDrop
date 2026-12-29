//! Production end-to-end native streaming runtime (`LiveStreamRunner`, `P-H20` & `P-C02` enabler).
//!
//! Wires together every real native Track P subsystem on dedicated threads:
//! 1. **STA Win32 Stream Window Thread**: real `CreateWindowExW` (`MoonDrop.StreamWindow.v3`),
//!    late-installed `WH_KEYBOARD_LL` hook (installed ONLY after off-STA connection succeeds while
//!    STA is actively pumping, `N2-02`), `RawInputMouseRegistration`, unified Win32 mouse-button
//!    ingress + `WM_MOUSEMOVE` absolute forwarding (`N2-07`), `InputStateMachine` single-sender
//!    dispatcher, `GamepadManager` + `XInput`, `OleInitialize` + `RegisterDragDrop(Win32OleDropTarget)`
//!    with real `on_drop_neutralize` (`N2-15`) & mutually-exclusive `WM_DROPFILES` fallback,
//!    real `SetWindowLongW`/`SetWindowPos` `WindowModeController` transitions (`N2-03`/`N2-07`),
//!    interactive Lunar Bar hit-testing & keyboard navigation (`N2-07`), and `MsgWaitForMultipleObjectsEx`
//!    pumping (`N2-03`/`N2-19`) with ordered `WM_CLOSE` teardown (`N2-08`).
//! 2. **Session & Video Thread**: verified `load_media_verified()`, `NvHttpClient::fetch_server_info`
//!    -> `negotiate_video_mode` -> `launch_or_resume` (fresh per-call `SessionKeys`),
//!    generation-scoped `CancelToken` + `start_cancellable` (`N2-02`/`N2-11`),
//!    `PulledVideoUnit::pull_verified` with genuine `unit.is_idr()` (`N2-16`),
//!    `VideoPipelineController<NativeD3d11Backend>` with single mode-aware `resize_for_mode` (`N2-03`),
//!    validated HDR10 metadata forwarding (`N2-07`), D3D11 same-surface Top Lunar Bar overlay
//!    composition, live telemetry refresh & `DeviceLost(hr)` propagation (`N2-13`).
//! 3. **Audio Thread**: real `AudioRenderEngine<LiveWasapiEndpoint>` driven by `wait_for_event` with
//!    non-spinning error recovery backoff, `AudioSetup` reconfiguration (`N2-05`), and ordered
//!    `NativeEvent::AudioPacket` / `NativeEvent::AudioPacketLost` (real Opus PLC!).
//! 4. **Drop Worker Thread**: off-UI `DropBatchProcessor<HttpDaemonDropTransport>` validating
//!    handle-based file identities and posting idempotent `POST /v1/drop` batches.

use crate::{
    audio::{
        opus_dec::{OpusStreamConfig, STREAM_SAMPLE_RATE},
        wasapi::{AudioFocusTarget, AudioRenderEngine, AudioRoutingPolicy, LiveWasapiEndpoint},
    },
    drop::{
        DropBatchProcessor, DropQueue, DropRegistrationManager, DropSecurityPolicy,
        HttpDaemonDropTransport, Win32HdropPayload,
    },
    ffi::{
        DR_NEED_IDR, DR_OK, MediaLoadError, NativeEvent, NativeEventReceiver, NativeStartParams,
        Ptr, PulledVideoUnit, VideoConfigRaw, begin_pull_shutdown, estimated_rtt_info,
        load_media_verified, probe_ffmpeg_codecs_for_luid, query_host_hdr_metadata,
        query_output_hdr, request_idr_frame, send_controller_arrival, send_keyboard,
        send_mouse_button, send_mouse_move, send_mouse_position, send_multi_controller,
        send_scroll, start_native_connection_channel, stop_native_connection,
    },
    input::{
        gamepad::{GamepadManager, apply_live_xinput_rumble, poll_live_xinput},
        state_machine::{
            BindingError, CaptureState, FocusFamily, HitRegion, InputBindingConfig, InputEvent,
            InputStateMachine, LocalEffect, MouseButton, PhysicalKey, RemoteAction,
        },
        win32::{
            RawInputMouseRegistration, SasDispatchOutcome, SasPolicyState, SasTransport,
            VideoViewport, VirtualDesktopRect, classify_ll_keyboard_event,
            dispatch_software_sas_via, map_client_pos_to_source, map_raw_absolute_to_source,
            normalize_wheel_delta, split_relative_delta,
        },
    },
    lunar_bar::{
        LUNAR_DANGER_RED, LunarBarCommand, LunarBarState, LunarControlId, LunarMenuKind,
        LunarTelemetrySnapshot, MouseMode,
    },
    nvhttp::{
        ClientIdentity, LaunchParams, NvHttpClient, NvHttpError, NvHttpTarget, validate_session_url,
    },
    session::{
        CancelToken, ProcessSessionGuard, SessionError, SessionState, StreamPlan, TerminationReason,
    },
    video::{
        d3d11::{
            DecodeUnitInput, E_OUTOFMEMORY, HresultClass, NativeD3d11Backend, NativeD3d11Player,
            PipelineAction, PresentOutcome, ResizeOutcome, VideoPipelineController,
        },
        format::{
            CapabilityProfile, ColorRange, ColorSpace, NegotiatedVideoMode, NegotiationError,
            RenderPath, ScmFlags, VideoFormat, VideoRequest, negotiate_video_mode,
        },
        hdr::{ValidatedHdr10Metadata, validate_hdr10_metadata},
    },
    window::{
        ModeTransitionOutcome, MonitorGeometry, STREAM_WINDOW_CLASS, WindowMode,
        WindowModeController, WindowSizePreset, WindowTransitionStep, capture_window_placement,
        compute_windowed_bounds, create_rgba_icon, format_stream_window_title,
    },
};
use std::{
    cell::RefCell,
    collections::BTreeSet,
    ffi::c_void,
    fmt,
    os::windows::ffi::OsStrExt,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicIsize, AtomicU8, AtomicU64, Ordering},
        mpsc::{self, Receiver, Sender},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
use windows::{
    Win32::{
        Foundation::{CloseHandle, HANDLE, HINSTANCE, HWND, LPARAM, LRESULT, POINT, RECT, WPARAM},
        Graphics::{
            Direct3D11::{ID3D11DeviceContext, ID3D11DeviceContext1, ID3D11RenderTargetView},
            Gdi::{
                ClientToScreen, GetMonitorInfoW, MONITOR_DEFAULTTONEAREST,
                MONITOR_DEFAULTTOPRIMARY, MONITORINFO, MonitorFromPoint, MonitorFromWindow,
            },
        },
        System::{
            LibraryLoader::GetModuleHandleW,
            Threading::{CreateEventW, SetEvent},
        },
        UI::{
            HiDpi::GetDpiForWindow,
            Input::{
                GetRawInputData, HRAWINPUT, KeyboardAndMouse::ReleaseCapture, MOUSE_MOVE_ABSOLUTE,
                MOUSE_VIRTUAL_DESKTOP, RAWINPUT, RAWINPUTHEADER, RID_INPUT, RIM_TYPEMOUSE,
            },
            Shell::HDROP,
            WindowsAndMessaging::{
                CallNextHookEx, ClipCursor, CreateWindowExW, DefWindowProcW, DestroyIcon,
                DestroyWindow, DispatchMessageW, GWL_STYLE, GetClientRect, GetSystemMetrics,
                GetWindowLongW, HHOOK, HICON, ICON_BIG, ICON_SMALL, KBDLLHOOKSTRUCT, MSG,
                MWMO_INPUTAVAILABLE, MsgWaitForMultipleObjectsEx, PM_REMOVE, PeekMessageW,
                PostMessageW, QS_ALLINPUT, RegisterClassExW, SM_CXVIRTUALSCREEN,
                SM_CYVIRTUALSCREEN, SM_XVIRTUALSCREEN, SM_YVIRTUALSCREEN, SW_HIDE, SW_MINIMIZE,
                SW_RESTORE, SW_SHOW, SWP_FRAMECHANGED, SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOSIZE,
                SWP_NOZORDER, SWP_SHOWWINDOW, SetForegroundWindow, SetWindowLongW, SetWindowPos,
                SetWindowsHookExW, ShowCursor, ShowWindow, TranslateMessage, UnhookWindowsHookEx,
                WH_KEYBOARD_LL, WINDOW_EX_STYLE, WM_ACTIVATEAPP, WM_APP, WM_CLOSE, WM_DESTROY,
                WM_DISPLAYCHANGE, WM_DPICHANGED, WM_DROPFILES, WM_INPUT, WM_KEYDOWN, WM_KEYUP,
                WM_KILLFOCUS, WM_LBUTTONDOWN, WM_LBUTTONUP, WM_MBUTTONDOWN, WM_MBUTTONUP,
                WM_MOUSEMOVE, WM_RBUTTONDOWN, WM_RBUTTONUP, WM_SETFOCUS, WM_SETICON, WM_SIZE,
                WM_SYSKEYDOWN, WM_SYSKEYUP, WM_XBUTTONDOWN, WM_XBUTTONUP, WNDCLASSEXW,
                WS_OVERLAPPEDWINDOW, WS_POPUP,
            },
        },
    },
    core::{Interface, PCWSTR},
};

const WM_MOONDROP_COMMAND: u32 = WM_APP + 101;
const RI_MOUSE_WHEEL: u16 = 0x0400;
const RI_MOUSE_HWHEEL: u16 = 0x0800;
const XBUTTON1_WORD: u16 = 0x0001;
const VK_SPACE_U16: u16 = 0x20;
const VK_LEFT_U16: u16 = 0x25;
const VK_RIGHT_U16: u16 = 0x27;

/// Full launch configuration consumed by `LiveStreamRunner::start` (`moondrop-ui` entry point).
#[derive(Clone)]
pub struct LiveStreamConfig {
    pub plan: StreamPlan,
    pub client_identity: ClientIdentity,
    pub server_cert_pem: Option<String>,
    pub video_request: VideoRequest,
    pub input_bindings: InputBindingConfig,
    pub audio_policy: AudioRoutingPolicy,
    pub window_mode: WindowMode,
    /// Optional local daemon HTTP address (`127.0.0.1:PORT`) for real `POST /v1/drop`.
    pub daemon_drop_addr: Option<String>,
    pub daemon_bearer_token: Option<String>,
    /// Optional RGBA8888 Columbina window/taskbar icon `(width, height, rgba_bytes)`.
    pub icon_rgba: Option<(u32, u32, Vec<u8>)>,
    /// Timeout before aborting if first real HWND DXGI Present does not arrive.
    pub first_frame_timeout: Duration,
}

impl fmt::Debug for LiveStreamConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LiveStreamConfig")
            .field("session_id", &self.plan.session_id)
            .field("device_id", &self.plan.device_id)
            .field("app_id", &self.plan.app_id)
            .field("window_mode", &self.window_mode)
            .field("first_frame_timeout", &self.first_frame_timeout)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LiveStreamError {
    MediaRuntime(MediaLoadError),
    NvHttp(NvHttpError),
    Negotiation(NegotiationError),
    Session(SessionError),
    InputBinding(BindingError),
    WindowCreation(String),
    Audio(String),
    FirstFrameTimeout,
}

impl fmt::Display for LiveStreamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for LiveStreamError {}

/// Runtime command sent from `moondrop-ui` to an active `LiveStreamHandle`.
#[derive(Debug, Clone)]
pub enum LiveStreamCommand {
    SetWindowMode(WindowMode),
    Minimize,
    Restore,
    RequestStop(TerminationReason),
}

/// Control messages sent from STA/control loop to `video_thread` (`N2-03`, `N2-07`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VideoThreadCmd {
    Resize { width: u32, height: u32, mode: i32 },
    SetHdr(Option<ValidatedHdr10Metadata>),
}

/// Control messages sent from STA/control loop to `audio_thread` (`N2-05`, `N2-07`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AudioThreadMsg {
    Setup(OpusStreamConfig),
    FocusChanged(AudioFocusTarget),
    SetMuted(bool),
    SetVolume(u8),
    SetMuteOnFocusLoss(bool),
}

/// Summary returned when a live stream finishes and all worker threads have joined.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveStreamSummary {
    pub final_state: SessionState,
    pub termination: Option<TerminationReason>,
    pub presented_frames: u64,
    pub dropped_decoded_frames: u64,
    pub audio_device_switches: u64,
    pub drop_batches_submitted: u64,
    pub overlay_draws: u64,
    pub first_frame_pts_us: Option<u64>,
}

/// Shared state rendered onto the D3D11 backbuffer RTV by `lunar_bar_d3d11_overlay_cb`.
pub struct LunarOverlayRenderContext {
    pub bar_state: Arc<Mutex<LunarBarState>>,
    pub viewport: Arc<Mutex<VideoViewport>>,
    pub overlay_draws: Arc<AtomicU64>,
}

// Five columns per glyph, low bit at the top. Render at integer pixel
// scales directly into the overlay region of the swap-chain texture.
fn glyph(ch: u8) -> [u8; 5] {
    match ch {
        b'A' => [126, 9, 9, 9, 126],
        b'B' => [127, 73, 73, 73, 54],
        b'C' => [62, 65, 65, 65, 34],
        b'D' => [127, 65, 65, 34, 28],
        b'E' => [127, 73, 73, 73, 65],
        b'F' => [127, 9, 9, 9, 1],
        b'G' => [62, 65, 73, 73, 122],
        b'H' => [127, 8, 8, 8, 127],
        b'I' => [65, 65, 127, 65, 65],
        b'J' => [32, 64, 65, 63, 1],
        b'K' => [127, 8, 20, 34, 65],
        b'L' => [127, 64, 64, 64, 64],
        b'M' => [127, 2, 12, 2, 127],
        b'N' => [127, 4, 8, 16, 127],
        b'O' => [62, 65, 65, 65, 62],
        b'P' => [127, 9, 9, 9, 6],
        b'Q' => [62, 65, 81, 33, 94],
        b'R' => [127, 9, 25, 41, 70],
        b'S' => [70, 73, 73, 73, 49],
        b'T' => [1, 1, 127, 1, 1],
        b'U' => [63, 64, 64, 64, 63],
        b'V' => [31, 32, 64, 32, 31],
        b'W' => [63, 64, 56, 64, 63],
        b'X' => [99, 20, 8, 20, 99],
        b'Y' => [7, 8, 112, 8, 7],
        b'Z' => [97, 81, 73, 69, 67],
        b'?' => [2, 1, 81, 9, 6],
        _ => [0; 5],
    }
}

fn label_pixels(label: &str, bounds: RECT, scale: f32) -> Vec<RECT> {
    let cols = label.len() as i32 * 6 - 1;
    let size = ((2.0 * scale).round() as i32)
        .min((bounds.right - bounds.left - 6) / cols.max(1))
        .min((bounds.bottom - bounds.top - 4) / 7);
    if size < 1 {
        return Vec::new();
    }
    let x = (bounds.left + bounds.right - cols * size) / 2;
    let y = (bounds.top + bounds.bottom - 7 * size) / 2;
    let mut pixels = Vec::with_capacity(label.len() * 16);
    for (i, ch) in label.bytes().enumerate() {
        for (column, bits) in glyph(ch).into_iter().enumerate() {
            let left = x + (6 * i + column) as i32 * size;
            for row in 0..7 {
                if bits & (1 << row) != 0 {
                    let top = y + row * size;
                    pixels.push(RECT {
                        left,
                        top,
                        right: left + size,
                        bottom: top + size,
                    });
                }
            }
        }
    }
    pixels
}

fn argb_to_rgba_f32(argb: u32) -> [f32; 4] {
    let a = ((argb >> 24) & 0xFF) as f32 / 255.0;
    let r = ((argb >> 16) & 0xFF) as f32 / 255.0;
    let g = ((argb >> 8) & 0xFF) as f32 / 255.0;
    let b = (argb & 0xFF) as f32 / 255.0;
    [r, g, b, a]
}

/// Real D3D11 same-surface Top Lunar Bar overlay callback invoked inside `md_present` (`P-H20`).
/// Draws ZERO pixels when `LunarBarState::layout` is `None` (hidden); when visible, paints
/// the exact physical-pixel bar background, control surfaces, and focused highlight directly
/// onto the swapchain RTV via `ID3D11DeviceContext1::ClearView` (works across Windowed,
/// Borderless, AND Exclusive Fullscreen!).
pub extern "C" fn lunar_bar_d3d11_overlay_cb(_device_ptr: Ptr, ctx_ptr: Ptr, user_ptr: Ptr) {
    let _ = std::panic::catch_unwind(|| {
        if ctx_ptr.is_null() || user_ptr.is_null() {
            return;
        }
        let overlay_ctx = unsafe { &*(user_ptr as *const LunarOverlayRenderContext) };
        let (vp_w, vp_h, dpi) = {
            let Ok(v) = overlay_ctx.viewport.lock() else {
                return;
            };
            (v.client_width.max(1), v.client_height.max(1), v.dpi.max(96))
        };
        let scale = f32::from(dpi as u16) / 96.0;
        let vp_w_dip = (vp_w as f32) / scale;
        let frame = {
            let Ok(bar) = overlay_ctx.bar_state.lock() else {
                return;
            };
            bar.layout(vp_w_dip, 0.0)
        };
        let Some(frame) = frame else {
            return;
        };

        // Borrow raw COM ID3D11DeviceContext without stealing ownership (AddRef via from_raw_borrowed).
        let Some(ctx_ref) = (unsafe { ID3D11DeviceContext::from_raw_borrowed(&ctx_ptr) }) else {
            return;
        };
        let Ok(ctx1) = ctx_ref.cast::<ID3D11DeviceContext1>() else {
            return;
        };
        let mut rtv_slot: [Option<ID3D11RenderTargetView>; 1] = [None];
        unsafe { ctx_ref.OMGetRenderTargets(Some(&mut rtv_slot), None) };
        let Some(rtv) = rtv_slot[0].take() else {
            return;
        };

        let to_rect = |x: f32, y: f32, w: f32, h: f32| -> Option<RECT> {
            let l = (x * scale).round() as i32;
            let t = (y * scale).round() as i32;
            let r = ((x + w) * scale).round() as i32;
            let b = ((y + h) * scale).round() as i32;
            let cl = l.clamp(0, vp_w);
            let ct = t.clamp(0, vp_h);
            let cr = r.clamp(cl, vp_w);
            let cb = b.clamp(ct, vp_h);
            if cr > cl && cb > ct {
                Some(RECT {
                    left: cl,
                    top: ct,
                    right: cr,
                    bottom: cb,
                })
            } else {
                None
            }
        };

        if let Some(bg_rect) = to_rect(
            frame.bar_bounds_dip.x,
            frame.bar_bounds_dip.y,
            frame.bar_bounds_dip.w,
            frame.bar_bounds_dip.h,
        ) {
            let bg = argb_to_rgba_f32(frame.bg_argb);
            unsafe { ctx1.ClearView(&rtv, &bg, Some(&[bg_rect])) };
        }

        for ctrl in &frame.visible_controls {
            if let Some(cr) = to_rect(
                ctrl.bounds_dip.x,
                ctrl.bounds_dip.y,
                ctrl.bounds_dip.w,
                ctrl.bounds_dip.h,
            ) {
                let stroke = if ctrl.focused {
                    frame.link_argb
                } else {
                    0xff51496f
                };
                unsafe { ctx1.ClearView(&rtv, &argb_to_rgba_f32(stroke), Some(&[cr])) };
                let inset = if ctrl.focused { 2 } else { 1 };
                let inner = RECT {
                    left: cr.left + inset,
                    top: cr.top + inset,
                    right: cr.right - inset,
                    bottom: cr.bottom - inset,
                };
                if inner.right <= inner.left || inner.bottom <= inner.top {
                    continue;
                }
                let col_argb = if ctrl.focused && ctrl.enabled {
                    if ctrl.id == LunarControlId::Disconnect {
                        LUNAR_DANGER_RED
                    } else {
                        frame.accent_argb
                    }
                } else {
                    frame.surface_argb
                };
                let rgba = argb_to_rgba_f32(col_argb);
                unsafe { ctx1.ClearView(&rtv, &rgba, Some(&[inner])) };
                let ink = argb_to_rgba_f32(if ctrl.enabled { 0xfff7f8ff } else { 0xff9893ac });
                let pixels = label_pixels(ctrl.bitmap_label, inner, scale);
                for batch in pixels.chunks(128) {
                    unsafe { ctx1.ClearView(&rtv, &ink, Some(batch)) };
                }
            }
        }
        overlay_ctx.overlay_draws.fetch_add(1, Ordering::Relaxed);
    });
}

/// Applies Win32 style and window rectangle steps produced by `WindowModeController` (`N2-07`),
/// suppressing re-entrant `WM_SIZE` emissions while applying style/rect atomically (`N2-03`).
fn apply_window_transition_steps(hwnd: HWND, steps: &[WindowTransitionStep]) {
    if hwnd.0.is_null() {
        return;
    }
    let mut pending_frame_changed = false;
    let mut saw_rect = false;
    for step in steps {
        match *step {
            WindowTransitionStep::ApplyWindowStyle {
                style,
                frame_changed,
            } => {
                unsafe {
                    SetWindowLongW(hwnd, GWL_STYLE, style as i32);
                }
                pending_frame_changed |= frame_changed;
            }
            WindowTransitionStep::SetWindowRect(left, top, right, bottom) => {
                let w = (right - left).max(1);
                let h = (bottom - top).max(1);
                let mut flags = SWP_NOZORDER | SWP_NOACTIVATE | SWP_SHOWWINDOW;
                if pending_frame_changed {
                    flags |= SWP_FRAMECHANGED;
                    pending_frame_changed = false;
                }
                let _ = unsafe { SetWindowPos(hwnd, None, left, top, w, h, flags) };
                saw_rect = true;
            }
            _ => {}
        }
    }
    if pending_frame_changed && !saw_rect {
        let _ = unsafe {
            SetWindowPos(
                hwnd,
                None,
                0,
                0,
                0,
                0,
                SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED,
            )
        };
    }
}

fn mode_to_c_int(mode: WindowMode) -> i32 {
    match mode {
        WindowMode::ExclusiveFullscreen => 2,
        WindowMode::BorderlessFullscreen => 1,
        WindowMode::Windowed(_) => 0,
    }
}

fn next_cycled_window_mode(current: WindowMode, last_preset: WindowSizePreset) -> WindowMode {
    match current {
        WindowMode::Windowed(_) => WindowMode::BorderlessFullscreen,
        WindowMode::BorderlessFullscreen => WindowMode::ExclusiveFullscreen,
        WindowMode::ExclusiveFullscreen => WindowMode::Windowed(last_preset),
    }
}

/// Thread-local STA window context powering `WndProc` and `WH_KEYBOARD_LL`.
struct StaWindowRuntime {
    hwnd: HWND,
    started_at: Instant,
    input_sm: InputStateMachine,
    sas: Option<Box<dyn SasTransport + Send>>,
    gamepad_mgr: GamepadManager,
    window_ctrl: WindowModeController,
    bar_state: Arc<Mutex<LunarBarState>>,
    viewport: Arc<Mutex<VideoViewport>>,
    drop_queue: Arc<DropQueue>,
    audio_ctrl_tx: Sender<AudioThreadMsg>,
    video_cmd_tx: Sender<VideoThreadCmd>,
    stop_flag: Arc<AtomicBool>,
    fullscreen_transitioning: Arc<AtomicBool>,
    deferred: std::collections::VecDeque<WindowOp>,
    suppress_resize_events: u32,
    tearing_down: bool,
    closed_by_user: bool,
    disconnect_quit_host: Option<bool>,
    cursor_hidden_by_us: bool,
    relative_mouse: bool,
    bar_consumed_keys: BTreeSet<PhysicalKey>,
    next_click_seq: u64,
    clicks: std::collections::BTreeMap<MouseButton, u64>,
    /// Test-only switch avoiding real `send_*` FFI calls when running unit tests without a host.
    send_remote_ffi: bool,
    #[cfg(test)]
    recorded_abs_moves: Vec<(i16, i16, i16, i16)>,
    #[cfg(test)]
    recorded_remote_actions: Vec<RemoteAction>,
}

impl StaWindowRuntime {
    fn now_ms(&self) -> u64 {
        self.started_at.elapsed().as_millis() as u64
    }

    fn refresh_viewport(&self) {
        if self.hwnd.0.is_null() {
            return;
        }
        let mut rc = RECT::default();
        if unsafe { GetClientRect(self.hwnd, &mut rc) }.is_ok() {
            let mut origin = POINT { x: 0, y: 0 };
            let _ = unsafe { ClientToScreen(self.hwnd, &mut origin) };
            let dpi = unsafe { GetDpiForWindow(self.hwnd) }.max(96);
            let cw = (rc.right - rc.left).max(1);
            let ch = (rc.bottom - rc.top).max(1);
            let (sw, sh) = self.window_ctrl.stream_size;
            let next = VideoViewport::fit_letterbox(origin.x, origin.y, cw, ch, sw, sh, dpi);
            if let Ok(mut vp) = self.viewport.lock() {
                *vp = next;
            }
        }
    }

    fn apply_step_effects(&mut self, effects: &[LocalEffect]) {
        for &eff in effects {
            match eff {
                LocalEffect::ClipCursorToCanvas => {
                    self.refresh_viewport();
                    if !self.hwnd.0.is_null()
                        && let Ok(vp) = self.viewport.lock()
                    {
                        let r = RECT {
                            left: vp.client_screen_x + vp.video_left,
                            top: vp.client_screen_y + vp.video_top,
                            right: vp.client_screen_x + vp.video_left + vp.video_width,
                            bottom: vp.client_screen_y + vp.video_top + vp.video_height,
                        };
                        self.deferred.push_back(WindowOp::Clip(Some(r)));
                    }
                }
                LocalEffect::UnclipCursor => {
                    if !self.hwnd.0.is_null() {
                        self.deferred.push_back(WindowOp::Clip(None));
                    }
                }
                LocalEffect::ReleaseMouseCapture => {
                    if !self.hwnd.0.is_null() {
                        self.deferred.push_back(WindowOp::Release);
                    }
                }
                LocalEffect::ShowLocalCursor => {
                    if self.cursor_hidden_by_us {
                        self.deferred.push_back(WindowOp::Cursor(true));
                        self.cursor_hidden_by_us = false;
                    }
                }
                LocalEffect::HideLocalCursor => {
                    if self.relative_mouse && !self.cursor_hidden_by_us && !self.hwnd.0.is_null() {
                        self.deferred.push_back(WindowOp::Cursor(false));
                        self.cursor_hidden_by_us = true;
                    }
                }
                LocalEffect::ShowLunarBar | LocalEffect::HideLunarBar => {
                    if let Ok(mut bar) = self.bar_state.lock() {
                        bar.sync_from_capture_state(self.input_sm.state());
                    }
                }
                LocalEffect::FocusLunarBar => {
                    let _ = self
                        .audio_ctrl_tx
                        .send(AudioThreadMsg::FocusChanged(AudioFocusTarget::LunarBar));
                }
                LocalEffect::FocusCanvas => {
                    let _ = self
                        .audio_ctrl_tx
                        .send(AudioThreadMsg::FocusChanged(AudioFocusTarget::StreamCanvas));
                }
                LocalEffect::ZeroAllRumble => {
                    for cmd in self.gamepad_mgr.zero_all_rumble() {
                        if self.send_remote_ffi {
                            let _ = apply_live_xinput_rumble(cmd.slot, 0, 0);
                        }
                    }
                }
                LocalEffect::SetRumble {
                    slot, low, high, ..
                } => {
                    if self.send_remote_ffi {
                        let _ = apply_live_xinput_rumble(slot, low, high);
                    }
                }
                LocalEffect::UnregisterHooksAndDrop => {
                    if !self.hwnd.0.is_null() {
                        self.deferred.push_back(WindowOp::Clip(None));
                    }
                    if self.cursor_hidden_by_us {
                        self.deferred.push_back(WindowOp::Cursor(true));
                        self.cursor_hidden_by_us = false;
                    }
                }
            }
        }
    }

    /// Single-sender remote input dispatcher draining `InputStateMachine.outbox` (`P-H20` / `P-M22`).
    fn flush_remote_outbox(&mut self) {
        let actions = self.input_sm.outbox.drain_all();
        if !self.input_sm.first_frame_authorized() {
            return;
        }
        for act in actions {
            #[cfg(test)]
            self.recorded_remote_actions.push(act);
            if !self.send_remote_ffi {
                continue;
            }
            match act {
                RemoteAction::KeyDown { key, modifiers, .. } => {
                    let _ = send_keyboard(key.vk as i16, true, modifiers, 0);
                }
                RemoteAction::KeyUp { key, modifiers, .. } => {
                    let _ = send_keyboard(key.vk as i16, false, modifiers, 0);
                }
                RemoteAction::MouseButtonDown { button, .. } => {
                    let _ = send_mouse_button(button.to_limelight(), true);
                }
                RemoteAction::MouseButtonUp { button, .. } => {
                    let _ = send_mouse_button(button.to_limelight(), false);
                }
                RemoteAction::MouseMove { dx, dy, .. } => {
                    for (sx, sy) in split_relative_delta(dx, dy) {
                        let _ = send_mouse_move(sx, sy);
                    }
                }
                RemoteAction::MouseWheel {
                    delta, horizontal, ..
                } => {
                    let _ = send_scroll(delta, horizontal);
                }
                RemoteAction::GamepadState { slot, state, .. } => {
                    let mask = self.gamepad_mgr.active_mask();
                    let _ = send_multi_controller(
                        slot,
                        mask,
                        state.buttons,
                        state.left_trigger,
                        state.right_trigger,
                        state.axes,
                    );
                }
                RemoteAction::GamepadZero { slot, .. } => {
                    let mask = self.gamepad_mgr.active_mask();
                    let _ = send_multi_controller(slot, mask, 0, 0, 0, [0; 4]);
                }
            }
        }
    }

    fn dispatch_input(&mut self, ev: InputEvent) -> bool {
        let step = self.input_sm.reduce(ev);
        self.apply_step_effects(&step.local_effects);
        self.flush_remote_outbox();
        step.consumed_locally
    }

    /// Applies `WindowModeController::set_mode` to the real Win32 HWND (`N2-03` / `N2-07`),
    /// suppressing re-entrant `WM_SIZE` and sending ONE mode-aware `VideoThreadCmd::Resize`.
    fn apply_window_mode(&mut self, mode: WindowMode) {
        let outcome = self.window_ctrl.set_mode(mode);
        let (applied_mode, steps) = match outcome {
            ModeTransitionOutcome::Applied { mode, steps } => (mode, steps),
            ModeTransitionOutcome::BorderlessFallback { steps, .. } => {
                (WindowMode::BorderlessFullscreen, steps)
            }
        };
        self.defer_transition(steps, applied_mode);
    }
    fn defer_transition(&mut self, steps: Vec<WindowTransitionStep>, mode: WindowMode) {
        if self.hwnd.0.is_null() {
            self.finish_transition(mode);
            return;
        }
        self.suppress_resize_events += 1;
        self.deferred.push_back(WindowOp::Transition(steps, mode));
    }
    fn finish_transition(&mut self, applied_mode: WindowMode) {
        self.refresh_viewport();
        if let Ok(mut bar) = self.bar_state.lock() {
            bar.window_mode = applied_mode;
        }
        let (rw, rh) = if applied_mode == WindowMode::ExclusiveFullscreen {
            self.window_ctrl.monitor.monitor_size()
        } else if let Ok(vp) = self.viewport.lock() {
            (
                vp.client_width.max(1) as u32,
                vp.client_height.max(1) as u32,
            )
        } else {
            self.window_ctrl.monitor.monitor_size()
        };
        let _ = self.video_cmd_tx.send(VideoThreadCmd::Resize {
            width: rw,
            height: rh,
            mode: mode_to_c_int(applied_mode),
        });
    }

    /// Syncs `WindowModeController` and HWND when DXGI exclusive fullscreen falls back to borderless.
    fn sync_borderless_fallback(&mut self) {
        if self.window_ctrl.mode == WindowMode::ExclusiveFullscreen {
            self.window_ctrl.exclusive_available = false;
            self.apply_window_mode(WindowMode::BorderlessFullscreen);
        }
    }

    fn current_viewport_dip(&self) -> (f32, f32) {
        if let Ok(vp) = self.viewport.lock() {
            let scale = f32::from(vp.dpi.max(96) as u16) / 96.0;
            ((vp.client_width.max(1) as f32) / scale, scale)
        } else {
            (1280.0, 1.0)
        }
    }

    fn current_bar_rect_px(&self) -> Option<(i32, i32, i32, i32)> {
        let vp = *self.viewport.lock().ok()?;
        let scale = f32::from(vp.dpi.max(96) as u16) / 96.0;
        let bar = self.bar_state.lock().ok()?;
        let frame = bar.layout((vp.client_width as f32) / scale, 0.0)?;
        Some((
            (frame.bar_bounds_dip.x * scale).round() as i32,
            (frame.bar_bounds_dip.y * scale).round() as i32,
            (frame.bar_bounds_dip.w * scale).round() as i32,
            (frame.bar_bounds_dip.h * scale).round() as i32,
        ))
    }

    fn hit_test_client_xy(&self, x: i32, y: i32) -> HitRegion {
        let bar_rect = self.current_bar_rect_px();
        if let Ok(vp) = self.viewport.lock() {
            vp.hit_test_client(x, y, bar_rect)
        } else {
            HitRegion::Outside
        }
    }

    /// Executes a `LunarBarCommand` produced by Lunar Bar click or keyboard activation (`N2-07`).
    fn execute_lunar_bar_command(&mut self, cmd: LunarBarCommand, ts_ms: u64) {
        match cmd {
            LunarBarCommand::SetWindowMode(mode) => {
                self.apply_window_mode(mode);
            }
            LunarBarCommand::ToggleMouseMode => {
                self.relative_mouse = !self.relative_mouse;
                if let Ok(mut bar) = self.bar_state.lock() {
                    bar.mouse_mode = if self.relative_mouse {
                        MouseMode::Relative
                    } else {
                        MouseMode::Absolute
                    };
                }
                if !self.relative_mouse && self.cursor_hidden_by_us {
                    self.deferred.push_back(WindowOp::Cursor(true));
                    self.cursor_hidden_by_us = false;
                }
            }
            LunarBarCommand::SetVolume(vol) => {
                let clamped = vol.min(100);
                if let Ok(mut bar) = self.bar_state.lock() {
                    bar.volume_percent = clamped;
                }
                let _ = self.audio_ctrl_tx.send(AudioThreadMsg::SetVolume(clamped));
            }
            LunarBarCommand::ToggleMute => {
                let muted = if let Ok(mut bar) = self.bar_state.lock() {
                    bar.muted = !bar.muted;
                    bar.muted
                } else {
                    false
                };
                let _ = self.audio_ctrl_tx.send(AudioThreadMsg::SetMuted(muted));
            }
            LunarBarCommand::ToggleMuteOnFocusLoss => {
                let enabled = if let Ok(mut bar) = self.bar_state.lock() {
                    bar.mute_on_focus_loss = !bar.mute_on_focus_loss;
                    bar.mute_on_focus_loss
                } else {
                    true
                };
                let _ = self
                    .audio_ctrl_tx
                    .send(AudioThreadMsg::SetMuteOnFocusLoss(enabled));
            }
            // Neither operation has a runtime transport. File drop remains available.
            LunarBarCommand::ToggleAudioOnHost | LunarBarCommand::TriggerFileDropPicker => {}
            LunarBarCommand::SendSystemHotkey(name) => {
                if self.send_remote_ffi && self.input_sm.first_frame_authorized() {
                    match name {
                        "Alt+Tab" => {
                            let _ = send_keyboard(PhysicalKey::LALT.vk as i16, true, 0x04, 0);
                            let _ = send_keyboard(PhysicalKey::TAB.vk as i16, true, 0x04, 0);
                            let _ = send_keyboard(PhysicalKey::TAB.vk as i16, false, 0x04, 0);
                            let _ = send_keyboard(PhysicalKey::LALT.vk as i16, false, 0, 0);
                        }
                        "Win" => {
                            let _ = send_keyboard(PhysicalKey::LWIN.vk as i16, true, 0x08, 0);
                            let _ = send_keyboard(PhysicalKey::LWIN.vk as i16, false, 0, 0);
                        }
                        _ => {}
                    }
                }
            }
            LunarBarCommand::RequestSoftwareSas => {
                if let Some(transport) = self.sas.take() {
                    self.deferred.push_back(WindowOp::Sas(transport));
                } else if let Ok(mut bar) = self.bar_state.lock() {
                    bar.sas_available = false;
                    bar.sas_outcome = Some(SasDispatchOutcome::UnavailableTransport);
                }
            }
            LunarBarCommand::ReleaseToLocalDesktop => {
                if let Ok(mut bar) = self.bar_state.lock() {
                    bar.open_menus.clear();
                }
                self.dispatch_input(InputEvent::ExplicitRelease { ts_ms });
            }
            LunarBarCommand::DisconnectSession { quit_host_app } => {
                self.disconnect_quit_host = Some(quit_host_app);
                self.closed_by_user = true;
                self.dispatch_input(InputEvent::Stop { ts_ms });
                self.stop_flag.store(true, Ordering::Release);
            }
        }
    }

    /// Activates the currently focused Lunar Bar control or confirms the active top menu (`N2-07`).
    fn activate_lunar_bar_focused(&mut self, vp_w_dip: f32, ts_ms: u64) {
        let (opened_menu, closed_menu, cmd) = {
            let Ok(mut bar) = self.bar_state.lock() else {
                return;
            };
            if !bar.visible {
                return;
            }
            // If a confirmation/action menu is already open for the active control, confirm & close it!
            if let Some(&top_menu) = bar.open_menus.last() {
                let confirmed = match (top_menu, bar.focused_control) {
                    (LunarMenuKind::ConfirmSendSas, LunarControlId::SoftwareSas)
                        if bar.sas_available =>
                    {
                        bar.close_top_menu();
                        Some(LunarBarCommand::RequestSoftwareSas)
                    }
                    (LunarMenuKind::ConfirmDisconnect, LunarControlId::Disconnect) => {
                        bar.open_menus.clear();
                        Some(LunarBarCommand::DisconnectSession {
                            quit_host_app: false,
                        })
                    }
                    (LunarMenuKind::WindowMode, LunarControlId::WindowModeMenu) => {
                        bar.close_top_menu();
                        let next = next_cycled_window_mode(
                            self.window_ctrl.mode,
                            self.window_ctrl.last_windowed_preset,
                        );
                        Some(LunarBarCommand::SetWindowMode(next))
                    }
                    (LunarMenuKind::Audio, LunarControlId::AudioMenu) => {
                        bar.close_top_menu();
                        Some(LunarBarCommand::ToggleMute)
                    }
                    (LunarMenuKind::SystemHotkeys, LunarControlId::SystemHotkeysMenu) => {
                        bar.close_top_menu();
                        Some(LunarBarCommand::SendSystemHotkey("Alt+Tab"))
                    }
                    (LunarMenuKind::MoreOverflow, LunarControlId::MoreOverflowMenu) => {
                        bar.close_top_menu();
                        Some(LunarBarCommand::ToggleMouseMode)
                    }
                    _ => None,
                };
                if let Some(c) = confirmed {
                    (false, true, Some(c))
                } else {
                    let before = bar.menu_depth();
                    let c = bar.activate_focused(vp_w_dip);
                    let after = bar.menu_depth();
                    (after > before, false, c)
                }
            } else {
                let before = bar.menu_depth();
                let c = bar.activate_focused(vp_w_dip);
                let after = bar.menu_depth();
                (after > before, false, c)
            }
        };

        if opened_menu {
            self.dispatch_input(InputEvent::MenuOpen { ts_ms });
        } else if closed_menu && self.input_sm.state() == CaptureState::BarMenuLocked {
            self.dispatch_input(InputEvent::MenuClose {
                ts_ms,
                click: None,
                release_requested: false,
            });
        }
        if let Some(c) = cmd {
            self.execute_lunar_bar_command(c, ts_ms);
        }
    }

    /// Handles a left click inside the visible Lunar Bar (`N2-07`).
    fn handle_lunar_bar_click(&mut self, client_x: i32, client_y: i32, ts_ms: u64) -> bool {
        let (vp_w_dip, scale) = self.current_viewport_dip();
        let x_dip = (client_x as f32) / scale;
        let y_dip = (client_y as f32) / scale;
        let hit_ctrl = {
            let Ok(mut bar) = self.bar_state.lock() else {
                return false;
            };
            let Some(frame) = bar.layout(vp_w_dip, 0.0) else {
                return false;
            };
            if !frame.bar_bounds_dip.contains(x_dip, y_dip) {
                return false;
            }
            if let Some(ctrl) = frame
                .visible_controls
                .iter()
                .find(|c| c.enabled && c.bounds_dip.contains(x_dip, y_dip))
            {
                let id = ctrl.id;
                bar.set_focused_control(id, vp_w_dip);
                Some(id)
            } else {
                None
            }
        };
        if hit_ctrl.is_some() {
            self.activate_lunar_bar_focused(vp_w_dip, ts_ms);
        }
        true
    }

    /// Handles keyboard navigation (`Tab`, `Shift+Tab`, `ArrowLeft`, `ArrowRight`, `Enter`, `Space`,
    /// `Esc`) while the Lunar Bar is visible (`N2-07`), otherwise delegates to `InputStateMachine`.
    fn handle_ll_key_event(
        &mut self,
        ts_ms: u64,
        key: PhysicalKey,
        down: bool,
        is_altgr_synthetic: bool,
    ) -> bool {
        if !down && self.bar_consumed_keys.remove(&key) {
            return true;
        }
        let bar_active = matches!(
            self.input_sm.state(),
            CaptureState::BarPeekHold | CaptureState::BarMenuLocked
        );
        if bar_active && down {
            let (vp_w_dip, _) = self.current_viewport_dip();
            match key.vk {
                vk if vk == PhysicalKey::TAB.vk => {
                    let shift_down = self.input_sm.physical_down().contains(&PhysicalKey::LSHIFT)
                        || self.input_sm.physical_down().contains(&PhysicalKey::RSHIFT);
                    if let Ok(mut bar) = self.bar_state.lock() {
                        bar.move_focus(vp_w_dip, !shift_down);
                    }
                    self.bar_consumed_keys.insert(key);
                    return true;
                }
                VK_LEFT_U16 => {
                    if let Ok(mut bar) = self.bar_state.lock() {
                        bar.move_focus(vp_w_dip, false);
                    }
                    self.bar_consumed_keys.insert(key);
                    return true;
                }
                VK_RIGHT_U16 => {
                    if let Ok(mut bar) = self.bar_state.lock() {
                        bar.move_focus(vp_w_dip, true);
                    }
                    self.bar_consumed_keys.insert(key);
                    return true;
                }
                vk if vk == PhysicalKey::ENTER.vk || vk == VK_SPACE_U16 => {
                    self.activate_lunar_bar_focused(vp_w_dip, ts_ms);
                    self.bar_consumed_keys.insert(key);
                    return true;
                }
                vk if vk == PhysicalKey::ESC.vk => {
                    let closed = self
                        .bar_state
                        .lock()
                        .is_ok_and(|mut bar| bar.close_top_menu());
                    if closed {
                        self.dispatch_input(InputEvent::MenuClose {
                            ts_ms,
                            click: None,
                            release_requested: false,
                        });
                    } else {
                        self.dispatch_input(InputEvent::ExplicitRelease { ts_ms });
                    }
                    self.bar_consumed_keys.insert(key);
                    return true;
                }
                _ => {}
            }
        }
        self.dispatch_input(InputEvent::Key {
            ts_ms,
            key,
            down,
            is_repeat: false,
            is_altgr_synthetic,
        })
    }

    /// Unified single Win32 mouse-button ingress (`N2-07` #2):
    /// Handles ALL 5 mouse buttons across `LocalReleased`, `BarPeekHold`, `BarMenuLocked`, and
    /// `Captured` so recapture clicks NEVER double-fire via `WM_INPUT`!
    fn handle_win32_mouse_button(
        &mut self,
        button: MouseButton,
        down: bool,
        client_x: i32,
        client_y: i32,
        ts_ms: u64,
    ) -> bool {
        let click_seq = if down {
            self.next_click_seq = self.next_click_seq.wrapping_add(1);
            self.clicks.insert(button, self.next_click_seq);
            self.next_click_seq
        } else {
            self.clicks.remove(&button).unwrap_or_default()
        };

        if !self.input_sm.gate_open() {
            let region = self.hit_test_client_xy(client_x, client_y);
            if region == HitRegion::LunarBar {
                if button == MouseButton::Left && down {
                    self.handle_lunar_bar_click(client_x, client_y, ts_ms);
                }
                return true;
            }
            if self.input_sm.state() == CaptureState::BarMenuLocked && down {
                if let Ok(mut bar) = self.bar_state.lock() {
                    bar.open_menus.clear();
                }
                self.dispatch_input(InputEvent::MenuClose {
                    ts_ms,
                    click: Some((button, click_seq)),
                    release_requested: false,
                });
                // Feed the closing click through InputStateMachine so P-H22 atomically swallows down+up!
                self.dispatch_input(InputEvent::MouseButton {
                    click_seq,
                    ts_ms,
                    button,
                    down: true,
                    region,
                });
                return true;
            }
            self.dispatch_input(InputEvent::MouseButton {
                click_seq,
                ts_ms,
                button,
                down,
                region,
            });
            return false;
        }
        self.dispatch_input(InputEvent::MouseButton {
            click_seq,
            ts_ms,
            button,
            down,
            region: HitRegion::VideoCanvas,
        });
        true
    }

    /// Handles `WM_MOUSEMOVE` absolute mouse positioning (`N2-07` #1).
    fn handle_wm_mouse_move(&mut self, client_x: i32, client_y: i32) {
        if self.relative_mouse || !self.input_sm.gate_open() {
            return;
        }
        if let Ok(vp) = self.viewport.lock() {
            let (sx, sy, rw, rh) =
                map_client_pos_to_source(f64::from(client_x), f64::from(client_y), &vp);
            #[cfg(test)]
            self.recorded_abs_moves.push((sx, sy, rw, rh));
            if self.send_remote_ffi {
                let _ = send_mouse_position(sx, sy, rw, rh);
            }
        }
    }

    fn handle_raw_input(&mut self, lparam: LPARAM) {
        let hraw = HRAWINPUT(lparam.0 as *mut c_void);
        let mut size = 0u32;
        let hdr_size = std::mem::size_of::<RAWINPUTHEADER>() as u32;
        if unsafe { GetRawInputData(hraw, RID_INPUT, None, &mut size, hdr_size) } != 0 || size == 0
        {
            return;
        }
        let mut buf = vec![0u8; size as usize];
        let got = unsafe {
            GetRawInputData(
                hraw,
                RID_INPUT,
                Some(buf.as_mut_ptr() as *mut c_void),
                &mut size,
                hdr_size,
            )
        };
        if got == u32::MAX || (got as usize) < std::mem::size_of::<RAWINPUTHEADER>() {
            return;
        }
        let raw = unsafe { std::ptr::read_unaligned(buf.as_ptr() as *const RAWINPUT) };
        if raw.header.dwType != RIM_TYPEMOUSE.0 {
            return;
        }
        let mouse = unsafe { raw.data.mouse };
        let ts_ms = self.now_ms();
        let flags = mouse.usFlags.0;
        let is_abs = (flags & MOUSE_MOVE_ABSOLUTE.0) != 0;
        if is_abs {
            if self.input_sm.gate_open() {
                let vdesk = if (flags & MOUSE_VIRTUAL_DESKTOP.0) != 0 {
                    VirtualDesktopRect {
                        left: unsafe { GetSystemMetrics(SM_XVIRTUALSCREEN) },
                        top: unsafe { GetSystemMetrics(SM_YVIRTUALSCREEN) },
                        width: unsafe { GetSystemMetrics(SM_CXVIRTUALSCREEN) }.max(1),
                        height: unsafe { GetSystemMetrics(SM_CYVIRTUALSCREEN) }.max(1),
                    }
                } else {
                    let vp = *self.viewport.lock().unwrap();
                    VirtualDesktopRect {
                        left: vp.client_screen_x,
                        top: vp.client_screen_y,
                        width: vp.client_width.max(1),
                        height: vp.client_height.max(1),
                    }
                };
                if let Ok(vp) = self.viewport.lock() {
                    let (sx, sy, rw, rh) =
                        map_raw_absolute_to_source(mouse.lLastX, mouse.lLastY, vdesk, &vp);
                    if self.send_remote_ffi {
                        let _ = send_mouse_position(sx, sy, rw, rh);
                    }
                }
            }
        } else if (mouse.lLastX != 0 || mouse.lLastY != 0) && self.relative_mouse {
            self.dispatch_input(InputEvent::MouseMove {
                ts_ms,
                dx: mouse.lLastX,
                dy: mouse.lLastY,
            });
        }

        // N2-07: Mouse buttons are routed exclusively through unified Win32 WM_*BUTTON* ingress;
        // WM_INPUT processes ONLY motion and high-res wheel/hwheel deltas!
        let btn_flags = unsafe { mouse.Anonymous.Anonymous.usButtonFlags };
        let btn_data = unsafe { mouse.Anonymous.Anonymous.usButtonData };
        if (btn_flags & RI_MOUSE_WHEEL) != 0 {
            let (delta, horiz) = normalize_wheel_delta(btn_data, false);
            self.dispatch_input(InputEvent::MouseWheel {
                ts_ms,
                delta,
                horizontal: horiz,
            });
        }
        if (btn_flags & RI_MOUSE_HWHEEL) != 0 {
            let (delta, horiz) = normalize_wheel_delta(btn_data, true);
            self.dispatch_input(InputEvent::MouseWheel {
                ts_ms,
                delta,
                horizontal: horiz,
            });
        }
    }
}

enum WindowOp {
    MonitorChanged,
    Sas(Box<dyn SasTransport + Send>),
    Hide,
    Release,
    Clip(Option<RECT>),
    Cursor(bool),
    Transition(Vec<WindowTransitionStep>, WindowMode),
}

// Synchronous Win32 callbacks append to the same FIFO. Only the outermost
// invocation drains it, always outside the runtime borrow.
fn with_sta<T>(f: impl FnOnce(&RefCell<Option<Box<StaWindowRuntime>>>) -> T) -> T {
    let value = STA_RUNTIME.with(f);
    DRAINING.with(|active| {
        if active.replace(true) {
            return;
        }
        while let Some((hwnd, op)) = STA_RUNTIME.with(|cell| {
            let mut slot = cell.borrow_mut();
            let rt = slot.as_deref_mut()?;
            Some((rt.hwnd, rt.deferred.pop_front()?))
        }) {
            match op {
                WindowOp::Sas(mut transport) => {
                    let authorized = STA_RUNTIME.with(|cell| {
                        cell.borrow().as_ref().is_some_and(|rt| {
                            rt.input_sm.first_frame_authorized()
                                && !rt.stop_flag.load(Ordering::Acquire)
                        })
                    });
                    let policy = if authorized {
                        SasPolicyState::AllowedByHostService
                    } else {
                        SasPolicyState::UnauthorizedSession
                    };
                    let outcome = dispatch_software_sas_via(policy, transport.as_mut());
                    STA_RUNTIME.with(|cell| {
                        if let Some(rt) = cell.borrow_mut().as_deref_mut() {
                            if let Ok(mut bar) = rt.bar_state.lock() {
                                bar.sas_outcome = Some(outcome);
                                bar.sas_available = outcome == SasDispatchOutcome::Requested;
                            }
                            rt.sas = Some(transport);
                        }
                    });
                }
                WindowOp::MonitorChanged => {
                    // DXGI factory creation may synchronously dispatch window messages.
                    if let Some(mon) = query_monitor_geometry(hwnd) {
                        STA_RUNTIME.with(|cell| {
                            if let Some(rt) = cell.borrow_mut().as_deref_mut()
                                && !rt.tearing_down
                            {
                                let steps = rt.window_ctrl.on_monitor_changed(mon);
                                rt.defer_transition(steps, rt.window_ctrl.mode);
                            }
                        });
                    }
                }
                WindowOp::Hide => {
                    let _ = unsafe { ShowWindow(hwnd, SW_HIDE) };
                }
                WindowOp::Release => {
                    let _ = unsafe { ReleaseCapture() };
                }
                WindowOp::Clip(rect) => {
                    let _ = unsafe { ClipCursor(rect.as_ref().map(std::ptr::from_ref)) };
                }
                WindowOp::Cursor(show) => {
                    unsafe { ShowCursor(show) };
                }
                WindowOp::Transition(steps, mode) => {
                    apply_window_transition_steps(hwnd, &steps);
                    STA_RUNTIME.with(|cell| {
                        if let Some(rt) = cell.borrow_mut().as_deref_mut() {
                            rt.suppress_resize_events -= 1;
                            if !rt.tearing_down && !rt.closed_by_user {
                                rt.finish_transition(mode);
                            }
                        }
                    });
                }
            }
        }
        active.set(false);
    });
    value
}

thread_local! {
 static DRAINING:std::cell::Cell<bool>=const {std::cell::Cell::new(false)};
    static STA_RUNTIME: RefCell<Option<Box<StaWindowRuntime>>> = const { RefCell::new(None) };
}

unsafe extern "system" fn ll_keyboard_proc(code: i32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    if code >= 0 && lparam.0 != 0 {
        let kb = unsafe { &*(lparam.0 as *const KBDLLHOOKSTRUCT) };
        let down = matches!(wparam.0 as u32, WM_KEYDOWN | WM_SYSKEYDOWN);
        let up = matches!(wparam.0 as u32, WM_KEYUP | WM_SYSKEYUP);
        if down || up {
            let (key, is_altgr_synthetic) =
                classify_ll_keyboard_event(kb.vkCode, kb.scanCode, kb.flags.0);
            let consumed = with_sta(|cell| {
                let mut borrow = cell.borrow_mut();
                let Some(rt) = borrow.as_deref_mut() else {
                    return false;
                };
                let ts_ms = rt.now_ms();
                rt.handle_ll_key_event(ts_ms, key, down, is_altgr_synthetic)
            });
            if consumed {
                return LRESULT(1);
            }
        }
    }
    unsafe { CallNextHookEx(None, code, wparam, lparam) }
}

unsafe extern "system" fn stream_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let handled = with_sta(|cell| {
        let mut borrow = cell.borrow_mut();
        let Some(rt) = borrow.as_deref_mut() else {
            return false;
        };
        if rt.hwnd != hwnd {
            return false;
        }
        let ts_ms = rt.now_ms();
        match msg {
            WM_INPUT => {
                rt.handle_raw_input(lparam);
                true
            }
            WM_MOUSEMOVE => {
                let x = (lparam.0 & 0xFFFF) as i16 as i32;
                let y = ((lparam.0 >> 16) & 0xFFFF) as i16 as i32;
                rt.handle_wm_mouse_move(x, y);
                false
            }
            WM_LBUTTONDOWN | WM_LBUTTONUP | WM_RBUTTONDOWN | WM_RBUTTONUP | WM_MBUTTONDOWN
            | WM_MBUTTONUP | WM_XBUTTONDOWN | WM_XBUTTONUP => {
                let (button, down) = match msg {
                    WM_LBUTTONDOWN => (MouseButton::Left, true),
                    WM_LBUTTONUP => (MouseButton::Left, false),
                    WM_RBUTTONDOWN => (MouseButton::Right, true),
                    WM_RBUTTONUP => (MouseButton::Right, false),
                    WM_MBUTTONDOWN => (MouseButton::Middle, true),
                    WM_MBUTTONUP => (MouseButton::Middle, false),
                    WM_XBUTTONDOWN => {
                        let xbtn = ((wparam.0 >> 16) & 0xFFFF) as u16;
                        (
                            if xbtn == XBUTTON1_WORD {
                                MouseButton::X1
                            } else {
                                MouseButton::X2
                            },
                            true,
                        )
                    }
                    _ => {
                        let xbtn = ((wparam.0 >> 16) & 0xFFFF) as u16;
                        (
                            if xbtn == XBUTTON1_WORD {
                                MouseButton::X1
                            } else {
                                MouseButton::X2
                            },
                            false,
                        )
                    }
                };
                let x = (lparam.0 & 0xFFFF) as i16 as i32;
                let y = ((lparam.0 >> 16) & 0xFFFF) as i16 as i32;
                rt.handle_win32_mouse_button(button, down, x, y, ts_ms)
            }
            WM_ACTIVATEAPP => {
                if wparam.0 == 0 {
                    rt.dispatch_input(InputEvent::ExternalFocusLost { ts_ms });
                    let _ = rt
                        .audio_ctrl_tx
                        .send(AudioThreadMsg::FocusChanged(AudioFocusTarget::ExternalApp));
                } else {
                    rt.dispatch_input(InputEvent::InternalFocusChanged {
                        ts_ms,
                        family: FocusFamily::Canvas,
                    });
                    let _ = rt
                        .audio_ctrl_tx
                        .send(AudioThreadMsg::FocusChanged(AudioFocusTarget::StreamCanvas));
                }
                false
            }
            WM_KILLFOCUS => {
                rt.dispatch_input(InputEvent::ExternalFocusLost { ts_ms });
                let _ = rt
                    .audio_ctrl_tx
                    .send(AudioThreadMsg::FocusChanged(AudioFocusTarget::ExternalApp));
                false
            }
            WM_SETFOCUS => {
                rt.dispatch_input(InputEvent::InternalFocusChanged {
                    ts_ms,
                    family: FocusFamily::Canvas,
                });
                let _ = rt
                    .audio_ctrl_tx
                    .send(AudioThreadMsg::FocusChanged(AudioFocusTarget::StreamCanvas));
                false
            }
            WM_SIZE => {
                rt.refresh_viewport();
                // N2-03: Suppress re-entrant DXGI / style-transition / teardown WM_SIZE forwarding!
                if rt.suppress_resize_events == 0
                    && !rt.tearing_down
                    && !rt.fullscreen_transitioning.load(Ordering::Acquire)
                {
                    let w = (lparam.0 & 0xFFFF) as u32;
                    let h = ((lparam.0 >> 16) & 0xFFFF) as u32;
                    let mode_i = mode_to_c_int(rt.window_ctrl.mode);
                    if w > 0
                        && h > 0
                        && let Some(snap) = capture_window_placement(
                            hwnd,
                            rt.window_ctrl.monitor,
                            unsafe { GetWindowLongW(hwnd, GWL_STYLE) } as u32,
                            0,
                        )
                    {
                        rt.window_ctrl.record_live_windowed_placement(snap);
                    }
                    let _ = rt.video_cmd_tx.send(VideoThreadCmd::Resize {
                        width: w,
                        height: h,
                        mode: mode_i,
                    });
                }
                false
            }
            WM_DPICHANGED | WM_DISPLAYCHANGE => {
                rt.refresh_viewport();
                rt.deferred.push_back(WindowOp::MonitorChanged);
                false
            }
            WM_DROPFILES => {
                rt.dispatch_input(InputEvent::ExplicitRelease { ts_ms });
                let mut payload = Win32HdropPayload::new(HDROP(wparam.0 as *mut c_void));
                let _ = rt.drop_queue.enqueue_on_ui_callback(&mut payload);
                true
            }
            WM_CLOSE => {
                // N2-08: Never call DestroyWindow(hwnd) inside WM_CLOSE! Signal stop + hide window
                // so ordered teardown joins video_thread (pumping messages!), revokes OLE drag-drop,
                // and THEN destroys the HWND cleanly.
                rt.dispatch_input(InputEvent::Stop { ts_ms });
                rt.closed_by_user = true;
                rt.stop_flag.store(true, Ordering::Release);
                rt.deferred.push_back(WindowOp::Hide);
                true
            }
            WM_DESTROY => {
                rt.dispatch_input(InputEvent::Stop { ts_ms });
                rt.stop_flag.store(true, Ordering::Release);
                true
            }
            WM_MOONDROP_COMMAND => true,
            _ => false,
        }
    });
    if handled {
        LRESULT(0)
    } else {
        unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
    }
}

fn query_primary_monitor_geometry() -> MonitorGeometry {
    let hmon = unsafe { MonitorFromPoint(POINT { x: 0, y: 0 }, MONITOR_DEFAULTTOPRIMARY) };
    if !hmon.0.is_null() {
        let mut mi = MONITORINFO {
            cbSize: std::mem::size_of::<MONITORINFO>() as u32,
            ..Default::default()
        };
        if unsafe { GetMonitorInfoW(hmon, &mut mi) }.as_bool() {
            return MonitorGeometry {
                monitor_id: hmon.0 as usize as u64,
                adapter_luid: 0,
                dpi: 96,
                rc_monitor: (
                    mi.rcMonitor.left,
                    mi.rcMonitor.top,
                    mi.rcMonitor.right,
                    mi.rcMonitor.bottom,
                ),
                rc_work: (
                    mi.rcWork.left,
                    mi.rcWork.top,
                    mi.rcWork.right,
                    mi.rcWork.bottom,
                ),
            };
        }
    }
    MonitorGeometry {
        monitor_id: 0,
        adapter_luid: 0,
        dpi: 96,
        rc_monitor: (0, 0, 1920, 1080),
        rc_work: (0, 0, 1920, 1040),
    }
}

fn query_monitor_geometry(hwnd: HWND) -> Option<MonitorGeometry> {
    let hmon = unsafe { MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST) };
    if hmon.0.is_null() {
        return None;
    }
    let mut mi = MONITORINFO {
        cbSize: std::mem::size_of::<MONITORINFO>() as u32,
        ..Default::default()
    };
    if !unsafe { GetMonitorInfoW(hmon, &mut mi) }.as_bool() {
        return None;
    }
    let dpi = unsafe { GetDpiForWindow(hwnd) }.max(96);
    Some(MonitorGeometry {
        monitor_id: hmon.0 as usize as u64,
        adapter_luid: query_output_hdr(hmon.0 as u64).ok()?.0,
        dpi,
        rc_monitor: (
            mi.rcMonitor.left,
            mi.rcMonitor.top,
            mi.rcMonitor.right,
            mi.rcMonitor.bottom,
        ),
        rc_work: (
            mi.rcWork.left,
            mi.rcWork.top,
            mi.rcWork.right,
            mi.rcWork.bottom,
        ),
    })
}

fn encode_wide(s: &str) -> Vec<u16> {
    std::ffi::OsStr::new(s).encode_wide().chain([0]).collect()
}

fn register_stream_window_class(hinstance: HINSTANCE) -> Result<Vec<u16>, String> {
    let class_w = encode_wide(STREAM_WINDOW_CLASS);
    let wc = WNDCLASSEXW {
        cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
        lpfnWndProc: Some(stream_wnd_proc),
        hInstance: hinstance,
        lpszClassName: PCWSTR(class_w.as_ptr()),
        ..Default::default()
    };
    let atom = unsafe { RegisterClassExW(&wc) };
    if atom == 0 {
        let err = std::io::Error::last_os_error();
        // ERROR_CLASS_ALREADY_EXISTS (1410) is benign across sessions in the same process.
        if err.raw_os_error() != Some(1410) {
            return Err(format!("RegisterClassExW failed: {err}"));
        }
    }
    Ok(class_w)
}

// A deadline reports a fault, never permission to block the STA.
fn pump_video_exit(
    event: Option<HANDLE>,
    done: &AtomicBool,
    worker: &JoinHandle<()>,
    budget: Duration,
    mut on_timeout: impl FnMut(),
) {
    let start = Instant::now();
    let mut reported = false;
    while !done.load(Ordering::Acquire) || !worker.is_finished() {
        if !reported && start.elapsed() >= budget {
            reported = true;
            on_timeout();
        }
        let mut msg = MSG::default();
        for _ in 0..64 {
            if !unsafe { PeekMessageW(&mut msg, None, 0, 0, PM_REMOVE) }.as_bool() {
                break;
            }
            let _ = unsafe { TranslateMessage(&msg) };
            unsafe { DispatchMessageW(&msg) };
        }
        let handles = event.as_ref().map(std::slice::from_ref);
        let _ =
            unsafe { MsgWaitForMultipleObjectsEx(handles, 10, QS_ALLINPUT, MWMO_INPUTAVAILABLE) };
    }
}

fn poll_connect<T>(spawned: bool, rx: &Receiver<T>) -> Option<Result<T, i32>> {
    if !spawned {
        return Some(Err(-730));
    }
    match rx.try_recv() {
        Ok(value) => Some(Ok(value)),
        Err(mpsc::TryRecvError::Disconnected) => Some(Err(-731)),
        Err(mpsc::TryRecvError::Empty) => None,
    }
}
struct EventSignaler(isize, Arc<AtomicBool>);

impl Drop for EventSignaler {
    fn drop(&mut self) {
        self.1.store(true, Ordering::Release);
        if self.0 != 0 {
            let _ = unsafe { SetEvent(HANDLE(self.0 as *mut c_void)) };
        }
    }
}

struct BoolResetGuard<'a>(&'a AtomicBool);

impl Drop for BoolResetGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// Active handle returned to `moondrop-ui` by `LiveStreamRunner::start` (`P-H20` / `P-C02`).
pub struct LiveStreamHandle {
    state_code: Arc<AtomicU8>,
    hwnd_raw: Arc<AtomicIsize>,
    stop_flag: Arc<AtomicBool>,
    external_cancel: Arc<AtomicBool>,
    cmd_tx: Sender<LiveStreamCommand>,
    telemetry: Arc<Mutex<LunarTelemetrySnapshot>>,
    cancel_token: Option<CancelToken>,
    worker: Option<JoinHandle<LiveStreamSummary>>,
}

impl LiveStreamHandle {
    pub fn state(&self) -> SessionState {
        decode_state(self.state_code.load(Ordering::Acquire))
    }

    pub fn hwnd(&self) -> isize {
        self.hwnd_raw.load(Ordering::Acquire)
    }

    pub fn cancel_token(&self) -> Option<CancelToken> {
        self.cancel_token.clone()
    }

    pub fn telemetry(&self) -> LunarTelemetrySnapshot {
        self.telemetry.lock().unwrap().clone()
    }

    pub fn set_window_mode(&self, mode: WindowMode) {
        let _ = self.cmd_tx.send(LiveStreamCommand::SetWindowMode(mode));
        self.wake_window();
    }

    pub fn minimize(&self) {
        let _ = self.cmd_tx.send(LiveStreamCommand::Minimize);
        self.wake_window();
    }

    pub fn restore(&self) {
        let _ = self.cmd_tx.send(LiveStreamCommand::Restore);
        self.wake_window();
    }

    pub fn request_stop(&self, reason: TerminationReason) {
        self.external_cancel.store(true, Ordering::Release);
        self.stop_flag.store(true, Ordering::Release);
        if let Some(ref tok) = self.cancel_token {
            let _ = tok.cancel();
            begin_pull_shutdown(tok.generation());
        }
        let _ = self.cmd_tx.send(LiveStreamCommand::RequestStop(reason));

        self.wake_window();
    }

    fn wake_window(&self) {
        let raw = self.hwnd_raw.load(Ordering::Acquire);
        if raw != 0 {
            let _ = unsafe {
                PostMessageW(
                    Some(HWND(raw as *mut c_void)),
                    WM_MOONDROP_COMMAND,
                    WPARAM(0),
                    LPARAM(0),
                )
            };
        }
    }

    /// Blocks until the stream window and all media/audio/drop worker threads exit cleanly.
    pub fn join(mut self) -> LiveStreamSummary {
        if let Some(h) = self.worker.take() {
            h.join().unwrap_or(LiveStreamSummary {
                final_state: SessionState::Closed,
                termination: Some(TerminationReason::Cancelled),
                presented_frames: 0,
                dropped_decoded_frames: 0,
                audio_device_switches: 0,
                drop_batches_submitted: 0,
                overlay_draws: 0,
                first_frame_pts_us: None,
            })
        } else {
            LiveStreamSummary {
                final_state: SessionState::Closed,
                termination: Some(TerminationReason::Cancelled),
                presented_frames: 0,
                dropped_decoded_frames: 0,
                audio_device_switches: 0,
                drop_batches_submitted: 0,
                overlay_draws: 0,
                first_frame_pts_us: None,
            }
        }
    }
}

impl Drop for LiveStreamHandle {
    fn drop(&mut self) {
        if self.worker.is_none() {
            return;
        }
        self.request_stop(TerminationReason::UserDisconnect);
        if let Some(h) = self.worker.take() {
            let _ = h.join();
        }
    }
}

fn encode_state(s: SessionState) -> u8 {
    match s {
        SessionState::Disconnected => 0,
        SessionState::Planning => 1,
        SessionState::Pairing => 2,
        SessionState::Launching => 3,
        SessionState::Connecting => 4,
        SessionState::AwaitingFirstFrame => 5,
        SessionState::Playing => 6,
        SessionState::Stopping => 7,
        SessionState::Closed => 8,
    }
}

fn decode_state(v: u8) -> SessionState {
    match v {
        0 => SessionState::Disconnected,
        1 => SessionState::Planning,
        2 => SessionState::Pairing,
        3 => SessionState::Launching,
        4 => SessionState::Connecting,
        5 => SessionState::AwaitingFirstFrame,
        6 => SessionState::Playing,
        7 => SessionState::Stopping,
        _ => SessionState::Closed,
    }
}

fn audio_event_wait_backoff(wait_res: Result<bool, crate::audio::wasapi::EndpointError>) -> bool {
    match wait_res {
        Ok(signaled) => signaled,
        Err(_) => {
            // N2-05: Sleep 10ms on event-handle error (e.g. headphone unplug) to avoid 100% CPU spin!
            thread::sleep(Duration::from_millis(10));
            false
        }
    }
}

/// Top-level native streaming orchestrator for `moondrop-ui` (`P-H20` & `P-C02`).
pub struct LiveStreamRunner;

impl LiveStreamRunner {
    /// Launches a full live native streaming session (delegates to `start_cancellable`).
    pub fn start(config: LiveStreamConfig) -> Result<LiveStreamHandle, LiveStreamError> {
        Self::start_cancellable(config, Arc::new(AtomicBool::new(false)))
    }

    /// Launches a full live native streaming session with cooperative pre-start and mid-connect
    /// cancellation (`N2-02`, `N2-11`), guaranteeing clean `ProcessSessionGuard` release on abort!
    pub fn start_cancellable(
        config: LiveStreamConfig,
        cancel: Arc<AtomicBool>,
    ) -> Result<LiveStreamHandle, LiveStreamError> {
        Self::start_with_sas(config, cancel, None)
    }
    /// Supply a session-bound, nonblocking host-service transport only when
    /// software SAS is authorized. The default runner has no such channel.
    pub fn start_with_sas(
        config: LiveStreamConfig,
        cancel: Arc<AtomicBool>,
        sas: Option<Box<dyn SasTransport + Send>>,
    ) -> Result<LiveStreamHandle, LiveStreamError> {
        if cancel.load(Ordering::Acquire) {
            return Err(LiveStreamError::Session(SessionError::Cancelled));
        }

        // 1. Validate inputs & verify FFmpeg runtime BEFORE opening any sockets or windows!
        config
            .input_bindings
            .validate()
            .map_err(LiveStreamError::InputBinding)?;
        let media_rt = load_media_verified().map_err(LiveStreamError::MediaRuntime)?;
        if config.plan.expected_server_id.trim().is_empty() {
            return Err(LiveStreamError::Session(SessionError::ProtocolError(
                "missing expected_server_id".into(),
            )));
        }
        if cancel.load(Ordering::Acquire) {
            return Err(LiveStreamError::Session(SessionError::Cancelled));
        }

        // 2. Acquire process-wide exclusivity guard (P-H03). Any early `?` / cancel cleanly drops it!
        let session_guard = ProcessSessionGuard::try_acquire().map_err(LiveStreamError::Session)?;
        let generation = session_guard.generation();
        let cancel_token = CancelToken::new_native(generation);

        // 3. Query host `/serverinfo`, probe local GPU/FFmpeg caps (N2-06), negotiate video mode,
        //    call `/launch` with FRESH per-call random `SessionKeys` (P-M07)!
        let nv = NvHttpClient::new(
            NvHttpTarget {
                host: config.plan.target_addr.clone(),
                http_port: config.plan.http_port,
                https_port: config.plan.https_port,
                expected_rtsp_port: config.plan.rtsp_port,
            },
            Duration::from_secs(10),
        );
        let srv_info = nv
            .fetch_server_info(
                true,
                Some(&config.client_identity),
                config.server_cert_pem.as_deref(),
            )
            .map_err(LiveStreamError::NvHttp)?;
        if cancel.load(Ordering::Acquire) {
            return Err(LiveStreamError::Session(SessionError::Cancelled));
        }

        // The initial HWND is placed on this same monitor. A topology change
        // must not silently select a different GPU after negotiation.
        let mut primary_mon = query_primary_monitor_geometry();
        let (adapter_luid, output_hdr10_supported) = query_output_hdr(primary_mon.monitor_id)
            .map_err(|hr| {
                LiveStreamError::WindowCreation(format!("DXGI output query failed {hr:#x}"))
            })?;
        primary_mon.adapter_luid = adapter_luid;
        let ffmpeg_caps = probe_ffmpeg_codecs_for_luid(adapter_luid)
            .map_err(|e| LiveStreamError::WindowCreation(format!("codec probe failed: {e}")))?;
        // N2-06: Map verified local ID3D11VideoDevice profiles accurately (HEVC Main vs Main10, AV1).
        let mut gpu_hw_formats = Vec::new();
        if ffmpeg_caps.h264_hw != 0 {
            gpu_hw_formats.push(VideoFormat::H264_420_8);
        }
        if ffmpeg_caps.hevc_hw != 0 {
            gpu_hw_formats.push(VideoFormat::HEVC_MAIN);
        }
        if ffmpeg_caps.hevc_main10_hw != 0 {
            gpu_hw_formats.push(VideoFormat::HEVC_MAIN10);
        }
        if ffmpeg_caps.av1_hw != 0 {
            gpu_hw_formats.push(VideoFormat::AV1_MAIN8);
            gpu_hw_formats.push(VideoFormat::AV1_MAIN10);
        }
        let host_verified_formats: Vec<VideoFormat> = VideoFormat::ALL
            .iter()
            .copied()
            .filter(|f| ScmFlags(srv_info.server_codec_mode_support).contains(f.scm_bit()))
            .collect();
        let cap_profile = CapabilityProfile {
            host_scm: ScmFlags(srv_info.server_codec_mode_support),
            host_verified_formats,
            gpu_hw_decode_formats: gpu_hw_formats,
            gpu_direct_sample_supported: true,
            ffmpeg_sw_h264: ffmpeg_caps.h264_sw != 0,
            ffmpeg_sw_hevc: ffmpeg_caps.hevc_sw != 0,
            ffmpeg_sw_libdav1d: ffmpeg_caps.libdav1d != 0,
            output_hdr10_supported,
            host_hdr_display_active: srv_info.hdr_display_active.unwrap_or(true),
            max_width: 3840,
            max_height: 2160,
            max_fps: config.plan.max_fps.max(30),
        };
        let negotiated = negotiate_video_mode(&config.video_request, &cap_profile)
            .map_err(LiveStreamError::Negotiation)?;

        if cancel.load(Ordering::Acquire) {
            return Err(LiveStreamError::Session(SessionError::Cancelled));
        }

        let launch_params = LaunchParams {
            app_id: config.plan.app_id,
            width: negotiated.width,
            height: negotiated.height,
            fps: negotiated.fps,
            audio_on_host: config.audio_policy.audio_on_host,
            resume: srv_info.current_game == config.plan.app_id && config.plan.app_id != 0,
            ..LaunchParams::default()
        };
        let (launch_resp, session_keys) = nv
            .launch_or_resume(
                &config.client_identity,
                config.server_cert_pem.as_deref(),
                &launch_params,
            )
            .map_err(LiveStreamError::NvHttp)?;
        if cancel.load(Ordering::Acquire) {
            return Err(LiveStreamError::Session(SessionError::Cancelled));
        }

        let canonical_url = validate_session_url(
            &launch_resp.session_url0,
            &config.plan.target_addr,
            config.plan.rtsp_port,
        )
        .map_err(LiveStreamError::NvHttp)?;

        let start_params = NativeStartParams {
            address: config.plan.target_addr.clone(),
            app_version: srv_info.app_version,
            gfe_version: srv_info.gfe_version,
            rtsp_session_url: canonical_url,
            server_codec_mode_support: srv_info.server_codec_mode_support,
            negotiated_video_format: negotiated.video_format.bits(),
            width: negotiated.width,
            height: negotiated.height,
            fps: negotiated.fps.min(config.plan.max_fps.max(1)),
            bitrate_kbps: config.plan.max_bitrate_kbps.max(500),
            client_refresh_rate_x100: negotiated.fps * 100,
            color_space: if negotiated.hdr10 {
                ColorSpace::Rec2020.as_limelight()
            } else {
                ColorSpace::Rec709.as_limelight()
            },
            color_range: ColorRange::Limited.as_limelight(),
            remote: config.plan.route_kind.is_remote(),
            hdr10: negotiated.hdr10,
            dynamic_range_mode: negotiated.dynamic_range_mode,
            packet_size: config.plan.route_kind.initial_packet_size(),
            aes_key: session_keys.rikey,
            aes_iv: session_keys.aes_iv(),
            generation,
        };

        let state_code = Arc::new(AtomicU8::new(encode_state(SessionState::Connecting)));
        let hwnd_raw = Arc::new(AtomicIsize::new(0));
        let stop_flag = Arc::new(AtomicBool::new(false));
        let (cmd_tx, cmd_rx) = mpsc::channel::<LiveStreamCommand>();

        let initial_telem = LunarTelemetrySnapshot {
            device_alias: config.plan.device_alias.clone(),
            route_kind: config.plan.route_kind,
            rtt_ms: None,
            video_format: negotiated.video_format,
            width: negotiated.width,
            height: negotiated.height,
            stream_fps: negotiated.fps,
            display_hz: negotiated.fps as f32,
            render_path: negotiated.render_path,
            hdr10_active: false,
            hdr_error: None,
            drop_overlay_active: false,
            pending_drop_batches: 0,
        };
        let telemetry = Arc::new(Mutex::new(initial_telem.clone()));

        let state_w = Arc::clone(&state_code);
        let hwnd_w = Arc::clone(&hwnd_raw);
        let stop_w = Arc::clone(&stop_flag);
        let cancel_w = Arc::clone(&cancel);
        let tok_w = cancel_token.clone();
        let telem_w = Arc::clone(&telemetry);

        let worker = thread::Builder::new()
            .name(format!("moondrop-live-{generation}"))
            .spawn(move || {
                run_live_sta_session(
                    config,
                    media_rt,
                    session_guard,
                    start_params,
                    negotiated,
                    initial_telem,
                    primary_mon,
                    state_w,
                    hwnd_w,
                    stop_w,
                    cancel_w,
                    tok_w,
                    cmd_rx,
                    telem_w,
                    sas,
                    nv,
                )
            })
            .map_err(|e| LiveStreamError::WindowCreation(e.to_string()))?;

        Ok(LiveStreamHandle {
            state_code,
            hwnd_raw,
            stop_flag,
            external_cancel: cancel,
            cmd_tx,
            telemetry,
            cancel_token: Some(cancel_token),
            worker: Some(worker),
        })
    }

    /// Creates a real STA Win32 stream window with `RawInputMouseRegistration`,
    /// `DropRegistrationManager` (real OLE `IDropTarget`), `NativeD3d11Player` + `lunar_bar_d3d11_overlay_cb`,
    /// decodes & presents a frame with Lunar Bar visible, and tears down cleanly.
    /// Useful for deterministic UI/CI verification of the live window + D3D11 overlay + OLE stack!
    pub fn smoke_test_live_window_and_overlay(
        h264_annex_b: &[u8],
        width: u32,
        height: u32,
    ) -> Result<(u64, u64), String> {
        let rt = load_media_verified().map_err(|e| e.to_string())?;
        let bytes = h264_annex_b.to_vec();
        let handle = thread::Builder::new()
            .name("moondrop-window-smoke".into())
            .spawn(move || -> Result<(u64, u64), String> {
                let hmod = unsafe { GetModuleHandleW(None) }.map_err(|e| e.to_string())?;
                let class_w = register_stream_window_class(HINSTANCE(hmod.0))?;
                let title_w = encode_wide(&format_stream_window_title("SmokeHost"));
                let hwnd = unsafe {
                    CreateWindowExW(
                        WINDOW_EX_STYLE(0),
                        PCWSTR(class_w.as_ptr()),
                        PCWSTR(title_w.as_ptr()),
                        WS_POPUP,
                        0,
                        0,
                        width as i32,
                        height as i32,
                        None,
                        None,
                        Some(HINSTANCE(hmod.0)),
                        None,
                    )
                }
                .map_err(|e| format!("CreateWindowExW: {e}"))?;

                let _ = unsafe {
                    windows::Win32::UI::WindowsAndMessaging::ShowWindow(
                        hwnd,
                        windows::Win32::UI::WindowsAndMessaging::SW_SHOWNOACTIVATE,
                    )
                };
                let drop_q = Arc::new(DropQueue::new("smoke-dev"));
                let mut drop_reg = DropRegistrationManager::default();
                let _ole = drop_reg.enable_ole_for_hwnd(hwnd, Arc::clone(&drop_q), None)?;
                let _raw_mouse = RawInputMouseRegistration::register_for_hwnd(hwnd)?;

                let telem = LunarTelemetrySnapshot {
                    device_alias: "SmokeHost".into(),
                    route_kind: crate::session::RouteKind::DirectLan,
                    rtt_ms: Some(1.0),
                    video_format: VideoFormat::H264_420_8,
                    width,
                    height,
                    stream_fps: 60,
                    display_hz: 60.0,
                    render_path: RenderPath::DirectSample,
                    hdr10_active: false,
                    hdr_error: None,
                    drop_overlay_active: false,
                    pending_drop_batches: 0,
                };
                let mut bar = LunarBarState::new(telem, WindowMode::BorderlessFullscreen);
                bar.sync_from_capture_state(CaptureState::BarPeekHold);
                let overlay_draws = Arc::new(AtomicU64::new(0));
                let overlay_ctx = Box::new(LunarOverlayRenderContext {
                    bar_state: Arc::new(Mutex::new(bar)),
                    viewport: Arc::new(Mutex::new(VideoViewport::fit_letterbox(
                        0,
                        0,
                        width as i32,
                        height as i32,
                        width,
                        height,
                        96,
                    ))),
                    overlay_draws: Arc::clone(&overlay_draws),
                });

                let cfg = VideoConfigRaw {
                    width,
                    height,
                    format: VideoFormat::H264_420_8.bits(),
                    hardware: 1,
                    strict: 0,
                    strict_zero_copy: 0,
                    hdr: 0,
                    space: 1,
                    full: 0,
                };
                let mut player = NativeD3d11Player::new_verified(rt, hwnd.0 as isize, &cfg)
                    .map_err(|e| format!("NativeD3d11Player::new_verified: {e}"))?;
                let dec = player
                    .decode(&bytes, 16_667)
                    .map_err(|e| format!("decode: {e}"))?;
                if dec < 1 {
                    return Err("decoded < 1 frame".into());
                }
                let out = unsafe {
                    player.present_with_overlay(
                        Some(lunar_bar_d3d11_overlay_cb),
                        (&*overlay_ctx as *const LunarOverlayRenderContext) as Ptr,
                    )
                };
                let presents = match out {
                    PresentOutcome::Presented(st) => st.presents,
                    other => return Err(format!("expected Presented on live HWND, got {other:?}")),
                };
                drop(player);
                drop(_raw_mouse);
                drop_reg.revoke_all();
                let _ = unsafe { DestroyWindow(hwnd) };
                Ok((presents, overlay_draws.load(Ordering::Acquire)))
            })
            .map_err(|e| e.to_string())?;
        handle
            .join()
            .map_err(|_| "smoke thread panicked".to_owned())?
    }
}

#[allow(clippy::too_many_arguments)]
fn run_live_sta_session(
    config: LiveStreamConfig,
    media_rt: crate::ffi::VerifiedMediaRuntime,
    session_guard: ProcessSessionGuard,
    start_params: NativeStartParams,
    negotiated: NegotiatedVideoMode,
    initial_telem: LunarTelemetrySnapshot,
    primary_mon: MonitorGeometry,
    state_code: Arc<AtomicU8>,
    hwnd_raw: Arc<AtomicIsize>,
    stop_flag: Arc<AtomicBool>,
    external_cancel: Arc<AtomicBool>,
    cancel_token: CancelToken,
    cmd_rx: Receiver<LiveStreamCommand>,
    telemetry_shared: Arc<Mutex<LunarTelemetrySnapshot>>,
    sas: Option<Box<dyn SasTransport + Send>>,
    nv_client: NvHttpClient,
) -> LiveStreamSummary {
    let mut termination: Option<TerminationReason> = None;

    // 1. Create real STA stream window (`MoonDrop.StreamWindow.v3`) honoring WindowSizePreset (N2-07)!
    let hmod = match unsafe { GetModuleHandleW(None) } {
        Ok(h) => HINSTANCE(h.0),
        Err(_) => {
            cancel_token.set_phase_active_or_closed();
            state_code.store(encode_state(SessionState::Closed), Ordering::Release);
            return LiveStreamSummary {
                final_state: SessionState::Closed,
                termination: Some(TerminationReason::ProtocolError(-1)),
                presented_frames: 0,
                dropped_decoded_frames: 0,
                audio_device_switches: 0,
                drop_batches_submitted: 0,
                overlay_draws: 0,
                first_frame_pts_us: None,
            };
        }
    };
    let Ok(class_w) = register_stream_window_class(hmod) else {
        cancel_token.set_phase_active_or_closed();
        state_code.store(encode_state(SessionState::Closed), Ordering::Release);
        return LiveStreamSummary {
            final_state: SessionState::Closed,
            termination: Some(TerminationReason::ProtocolError(-2)),
            presented_frames: 0,
            dropped_decoded_frames: 0,
            audio_device_switches: 0,
            drop_batches_submitted: 0,
            overlay_draws: 0,
            first_frame_pts_us: None,
        };
    };
    let title_w = encode_wide(&format_stream_window_title(&config.plan.device_alias));

    let (style, init_rect) = match config.window_mode {
        WindowMode::Windowed(preset) => (
            WS_OVERLAPPEDWINDOW,
            compute_windowed_bounds(preset, (negotiated.width, negotiated.height), &primary_mon),
        ),
        WindowMode::BorderlessFullscreen | WindowMode::ExclusiveFullscreen => {
            (WS_POPUP, primary_mon.rc_monitor)
        }
    };
    let init_x = init_rect.0;
    let init_y = init_rect.1;
    let init_w = (init_rect.2 - init_rect.0).max(320);
    let init_h = (init_rect.3 - init_rect.1).max(180);

    let Ok(hwnd) = (unsafe {
        CreateWindowExW(
            WINDOW_EX_STYLE(0),
            PCWSTR(class_w.as_ptr()),
            PCWSTR(title_w.as_ptr()),
            style,
            init_x,
            init_y,
            init_w,
            init_h,
            None,
            None,
            Some(hmod),
            None,
        )
    }) else {
        cancel_token.set_phase_active_or_closed();
        state_code.store(encode_state(SessionState::Closed), Ordering::Release);
        return LiveStreamSummary {
            final_state: SessionState::Closed,
            termination: Some(TerminationReason::ProtocolError(-3)),
            presented_frames: 0,
            dropped_decoded_frames: 0,
            audio_device_switches: 0,
            drop_batches_submitted: 0,
            overlay_draws: 0,
            first_frame_pts_us: None,
        };
    };
    hwnd_raw.store(hwnd.0 as isize, Ordering::Release);

    let mut owned_icon: Option<HICON> = None;
    if let Some((iw, ih, ref rgba)) = config.icon_rgba
        && let Ok(hicon) = create_rgba_icon(iw, ih, rgba)
    {
        unsafe {
            let _ = PostMessageW(
                Some(hwnd),
                WM_SETICON,
                WPARAM(ICON_BIG as usize),
                LPARAM(hicon.0 as isize),
            );
            let _ = PostMessageW(
                Some(hwnd),
                WM_SETICON,
                WPARAM(ICON_SMALL as usize),
                LPARAM(hicon.0 as isize),
            );
        }
        owned_icon = Some(hicon);
    }
    let _ = unsafe { ShowWindow(hwnd, SW_SHOW) };
    let _ = unsafe { SetForegroundWindow(hwnd) };

    let adapter_luid = primary_mon.adapter_luid;
    let monitor = query_monitor_geometry(hwnd).unwrap_or(primary_mon);
    let init_preset = match config.window_mode {
        WindowMode::Windowed(p) => p,
        _ => WindowSizePreset::Auto,
    };
    let mut window_ctrl = WindowModeController::new(
        init_preset,
        monitor,
        (negotiated.width, negotiated.height),
        negotiated.fps,
        true,
    );
    let init_outcome = window_ctrl.set_mode(config.window_mode);
    let init_steps = match init_outcome {
        ModeTransitionOutcome::Applied { steps, .. }
        | ModeTransitionOutcome::BorderlessFallback { steps, .. } => steps,
    };

    apply_window_transition_steps(hwnd, &init_steps);

    let bar_state = Arc::new(Mutex::new(LunarBarState::new(
        initial_telem,
        window_ctrl.mode,
    )));
    {
        let mut bar = bar_state.lock().unwrap();
        bar.sas_available = sas.is_some();
        bar.audio_on_host = config.audio_policy.audio_on_host;
    }
    let viewport = Arc::new(Mutex::new(VideoViewport::fit_letterbox(
        0,
        0,
        init_w,
        init_h,
        negotiated.width,
        negotiated.height,
        monitor.dpi,
    )));
    let drop_queue = Arc::new(DropQueue::new(config.plan.device_id.clone()));
    let (audio_ctrl_tx, audio_ctrl_rx) = mpsc::channel::<AudioThreadMsg>();
    let (video_cmd_tx, video_cmd_rx) = mpsc::channel::<VideoThreadCmd>();
    let fullscreen_transitioning = Arc::new(AtomicBool::new(false));
    let borderless_fallback_flag = Arc::new(AtomicBool::new(false));

    // Install STA thread-local runtime, RawInput, and OLE IDropTarget with real on_drop_neutralize!
    // N2-02: Do NOT install WH_KEYBOARD_LL until off-STA connection succeeds and STA is actively pumping!
    let input_sm = InputStateMachine::new(config.input_bindings.clone(), 64)
        .expect("validated input bindings");
    let sta_rt = Box::new(StaWindowRuntime {
        hwnd,
        started_at: Instant::now(),
        input_sm,
        sas,
        gamepad_mgr: GamepadManager::default(),
        window_ctrl,
        bar_state: Arc::clone(&bar_state),
        viewport: Arc::clone(&viewport),
        drop_queue: Arc::clone(&drop_queue),
        audio_ctrl_tx: audio_ctrl_tx.clone(),
        video_cmd_tx: video_cmd_tx.clone(),
        stop_flag: Arc::clone(&stop_flag),
        fullscreen_transitioning: Arc::clone(&fullscreen_transitioning),
        deferred: Default::default(),
        suppress_resize_events: 0,
        tearing_down: false,
        closed_by_user: false,
        disconnect_quit_host: None,
        cursor_hidden_by_us: false,
        relative_mouse: config.input_bindings.relative_mouse,
        bar_consumed_keys: BTreeSet::new(),
        next_click_seq: 0,
        clicks: Default::default(),
        send_remote_ffi: true,
        #[cfg(test)]
        recorded_abs_moves: Vec::new(),
        #[cfg(test)]
        recorded_remote_actions: Vec::new(),
    });
    sta_rt.refresh_viewport();
    with_sta(|c| *c.borrow_mut() = Some(sta_rt));

    let _raw_mouse = RawInputMouseRegistration::register_for_hwnd(hwnd).ok();

    // N2-15: Pass real on_drop_neutralize callback to enable_ole_for_hwnd so OLE drops neutralize
    // captured input on the STA thread before extracting CF_HDROP paths!
    let on_drop_neutralize: Arc<dyn Fn() + Send + Sync> = Arc::new(|| {
        with_sta(|c| {
            if let Some(rt) = c.borrow_mut().as_deref_mut() {
                let ts_ms = rt.now_ms();
                rt.dispatch_input(InputEvent::ExplicitRelease { ts_ms });
            }
        });
    });
    let mut drop_reg = DropRegistrationManager::default();
    if drop_reg
        .enable_ole_for_hwnd(hwnd, Arc::clone(&drop_queue), Some(on_drop_neutralize))
        .is_err()
    {
        let _ = drop_reg.enable_wm_fallback_for_hwnd(hwnd);
    }

    // 2. Start background drop worker off the STA UI thread (P-H25 / P-H27).
    let drop_submitted = Arc::new(AtomicU64::new(0));
    let drop_worker = {
        let q = Arc::clone(&drop_queue);
        let stop = Arc::clone(&stop_flag);
        let cnt = Arc::clone(&drop_submitted);
        let addr = config
            .daemon_drop_addr
            .clone()
            .unwrap_or_else(|| "127.0.0.1:47991".into());
        let tok = config.daemon_bearer_token.clone();
        thread::Builder::new()
            .name("moondrop-drop-worker".into())
            .spawn(move || {
                let transport = HttpDaemonDropTransport::new(addr, tok, Duration::from_secs(10));
                let mut proc = DropBatchProcessor::new(transport, DropSecurityPolicy::default());
                while !stop.load(Ordering::Acquire) {
                    if let Some(batch) = q.try_pop() {
                        if proc.process_batch(&q, &batch).is_ok() {
                            cnt.fetch_add(1, Ordering::Relaxed);
                        }
                    } else {
                        thread::sleep(Duration::from_millis(15));
                    }
                }
            })
            .ok()
    };

    // 3. N2-02: Run blocking `start_native_connection_channel` OFF the STA thread while STA pumps
    //    messages via MsgWaitForMultipleObjectsEx and monitors CancelToken / WM_CLOSE / Stop!
    let (conn_tx, conn_rx) =
        mpsc::channel::<(ProcessSessionGuard, Result<NativeEventReceiver, i32>)>();
    let connect_thread = {
        let mut guard = session_guard;
        let tok_c = cancel_token.clone();
        let stop_c = Arc::clone(&stop_flag);
        let ext_c = Arc::clone(&external_cancel);
        let hwnd_c = hwnd.0 as isize;
        let session_gen = guard.generation();
        thread::Builder::new()
            .name(format!("moondrop-connect-{session_gen}"))
            .spawn(move || {
                tok_c.set_phase_connecting();
                let res = if stop_c.load(Ordering::Acquire)
                    || ext_c.load(Ordering::Acquire)
                    || tok_c.is_cancelled()
                {
                    Err(-1)
                } else {
                    start_native_connection_channel(guard.token_mut(), &start_params)
                };
                if res.is_ok() {
                    tok_c.set_phase_awaiting_first_frame();
                } else {
                    tok_c.set_phase_active_or_closed();
                }
                let _ = conn_tx.send((guard, res));
                if hwnd_c != 0 {
                    let _ = unsafe {
                        PostMessageW(
                            Some(HWND(hwnd_c as *mut c_void)),
                            WM_MOONDROP_COMMAND,
                            WPARAM(0),
                            LPARAM(0),
                        )
                    };
                }
            })
    };
    let connection = loop {
        let mut msg = MSG::default();
        while unsafe { PeekMessageW(&mut msg, None, 0, 0, PM_REMOVE) }.as_bool() {
            let _ = unsafe { TranslateMessage(&msg) };
            unsafe { DispatchMessageW(&msg) };
        }
        while let Ok(cmd) = cmd_rx.try_recv() {
            match cmd {
                LiveStreamCommand::SetWindowMode(mode) => {
                    with_sta(|c| {
                        if let Some(rt) = c.borrow_mut().as_deref_mut() {
                            rt.apply_window_mode(mode);
                        }
                    });
                }
                LiveStreamCommand::Minimize => {
                    let _ = unsafe { ShowWindow(hwnd, SW_MINIMIZE) };
                }
                LiveStreamCommand::Restore => {
                    let _ = unsafe { ShowWindow(hwnd, SW_RESTORE) };
                }
                LiveStreamCommand::RequestStop(reason) => {
                    if termination.is_none() {
                        termination = Some(reason);
                    }
                    stop_flag.store(true, Ordering::Release);
                    let _ = cancel_token.cancel();
                }
            }
        }
        if stop_flag.load(Ordering::Acquire)
            || external_cancel.load(Ordering::Acquire)
            || cancel_token.is_cancelled()
        {
            stop_flag.store(true, Ordering::Release);
            let _ = cancel_token.cancel();
        }
        if let Some(result) = poll_connect(connect_thread.is_ok(), &conn_rx) {
            break result;
        }
        let _ = unsafe { MsgWaitForMultipleObjectsEx(None, 10, QS_ALLINPUT, MWMO_INPUTAVAILABLE) };
    };
    if let Ok(ct) = connect_thread {
        let _ = ct.join();
    }

    let cancelled_during_connect = stop_flag.load(Ordering::Acquire)
        || external_cancel.load(Ordering::Acquire)
        || cancel_token.is_cancelled();

    let (mut session_guard, ev_receiver) = match connection {
        Ok((guard, Ok(rx))) if !cancelled_during_connect => (guard, rx),
        Ok((mut session_guard, Ok(_rx))) => {
            cancel_token.set_phase_active_or_closed();
            stop_native_connection(session_guard.token_mut());
            if termination.is_none() {
                let user_closed =
                    with_sta(|c| c.borrow().as_ref().is_some_and(|r| r.closed_by_user));
                termination = Some(if user_closed {
                    TerminationReason::UserDisconnect
                } else {
                    TerminationReason::Cancelled
                });
            }
            drop_reg.revoke_all();
            with_sta(|c| *c.borrow_mut() = None);
            let _ = unsafe { DestroyWindow(hwnd) };
            hwnd_raw.store(0, Ordering::Release);
            if let Some(ic) = owned_icon {
                let _ = unsafe { DestroyIcon(ic) };
            }
            if let Some(dw) = drop_worker {
                let _ = dw.join();
            }
            state_code.store(encode_state(SessionState::Closed), Ordering::Release);
            return LiveStreamSummary {
                final_state: SessionState::Closed,
                termination,
                presented_frames: 0,
                dropped_decoded_frames: 0,
                audio_device_switches: 0,
                drop_batches_submitted: drop_submitted.load(Ordering::Acquire),
                overlay_draws: 0,
                first_frame_pts_us: None,
            };
        }
        Err(code) | Ok((_, Err(code))) => {
            cancel_token.set_phase_active_or_closed();
            if termination.is_none() {
                termination = Some(if cancelled_during_connect {
                    TerminationReason::Cancelled
                } else {
                    TerminationReason::ProtocolError(code)
                });
            }
            stop_flag.store(true, Ordering::Release);
            drop_reg.revoke_all();
            with_sta(|c| *c.borrow_mut() = None);
            let _ = unsafe { DestroyWindow(hwnd) };
            hwnd_raw.store(0, Ordering::Release);
            if let Some(ic) = owned_icon {
                let _ = unsafe { DestroyIcon(ic) };
            }
            if let Some(dw) = drop_worker {
                let _ = dw.join();
            }
            state_code.store(encode_state(SessionState::Closed), Ordering::Release);
            return LiveStreamSummary {
                final_state: SessionState::Closed,
                termination,
                presented_frames: 0,
                dropped_decoded_frames: 0,
                audio_device_switches: 0,
                drop_batches_submitted: drop_submitted.load(Ordering::Acquire),
                overlay_draws: 0,
                first_frame_pts_us: None,
            };
        }
    };

    // N2-02: Install WH_KEYBOARD_LL ONLY AFTER native connection succeeded and STA is pumping!
    let kbd_hook: Option<HHOOK> =
        unsafe { SetWindowsHookExW(WH_KEYBOARD_LL, Some(ll_keyboard_proc), None, 0) }.ok();

    state_code.store(
        encode_state(SessionState::AwaitingFirstFrame),
        Ordering::Release,
    );
    let (ctrl_rx, audio_rx) = ev_receiver.split();

    // 4. Spawn Audio Thread (real WASAPI + AudioSetup reconfiguration + non-spinning error recovery, N2-05).
    let audio_switches = Arc::new(AtomicU64::new(0));
    let audio_thread = {
        let stop = Arc::clone(&stop_flag);
        let policy = config.audio_policy;
        let sw_cnt = Arc::clone(&audio_switches);
        thread::Builder::new()
            .name("moondrop-audio".into())
            .spawn(move || {
                let Ok(ep) = LiveWasapiEndpoint::new() else {
                    return;
                };
                let Ok(mut engine) =
                    AudioRenderEngine::new(ep, OpusStreamConfig::default(), policy)
                else {
                    return;
                };
                let mut started = engine.start(128).is_ok();
                let origin = Instant::now();
                let mut last_recover_attempt = Instant::now();
                while !stop.load(Ordering::Acquire) {
                    while let Ok(msg) = audio_ctrl_rx.try_recv() {
                        match msg {
                            AudioThreadMsg::Setup(cfg) => {
                                let _ = engine.update_opus_config(cfg);
                            }
                            AudioThreadMsg::FocusChanged(focus) => {
                                engine.on_focus_changed(focus);
                            }
                            AudioThreadMsg::SetMuted(muted) => {
                                engine.set_user_muted(muted);
                            }
                            AudioThreadMsg::SetVolume(vol) => {
                                engine.set_volume_percent(vol);
                            }
                            AudioThreadMsg::SetMuteOnFocusLoss(enabled) => {
                                engine.set_mute_on_focus_loss(enabled);
                            }
                        }
                    }
                    while let Ok((_, ev)) = audio_rx.try_recv() {
                        match ev {
                            NativeEvent::AudioPacket(bytes) => {
                                let _ = engine.on_opus_packet(bytes);
                            }
                            NativeEvent::AudioPacketLost => {
                                let _ = engine.on_opus_packet_lost();
                            }
                            _ => {}
                        }
                    }
                    engine.pump_decode(false);

                    if !started {
                        thread::sleep(Duration::from_millis(10));
                        if last_recover_attempt.elapsed() >= Duration::from_millis(250) {
                            last_recover_attempt = Instant::now();
                            started = engine.start(128).is_ok();
                        }
                        continue;
                    }

                    let wait_res = engine.backend().wait_for_event(10);
                    let signaled = audio_event_wait_backoff(wait_res);
                    if wait_res.is_err() {
                        if last_recover_attempt.elapsed() >= Duration::from_millis(250) {
                            last_recover_attempt = Instant::now();
                            if engine.recover_endpoint(128).is_err() {
                                engine.stop();
                                started = false;
                            }
                        }
                        continue;
                    }
                    if signaled {
                        let now_us = origin.elapsed().as_micros() as u64;
                        if engine.service_render_period(now_us, 128).is_err() {
                            engine.stop();
                            started = false;
                            last_recover_attempt = Instant::now();
                            thread::sleep(Duration::from_millis(10));
                        }
                    }
                }
                sw_cnt.store(engine.device_switches, Ordering::Relaxed);
                engine.stop();
            })
            .ok()
    };

    // 5. Spawn Video Pull/Decode/Present Thread (N2-03, N2-04, N2-07, N2-13, N2-16).
    let presented_frames = Arc::new(AtomicU64::new(0));
    let dropped_frames = Arc::new(AtomicU64::new(0));
    let overlay_draws = Arc::new(AtomicU64::new(0));
    let first_frame_pts = Arc::new(Mutex::new(None::<u64>));
    let first_frame_ready = Arc::new(AtomicBool::new(false));
    let video_termination: Arc<Mutex<Option<TerminationReason>>> = Arc::new(Mutex::new(None));
    let video_done = Arc::new(AtomicBool::new(false));
    let video_done_event = unsafe { CreateEventW(None, true, false, None) }.ok();
    let video_done_raw = video_done_event.map_or(0isize, |h| h.0 as isize);

    // If initial mode is ExclusiveFullscreen, enqueue initial mode transition once!
    if !matches!(config.window_mode, WindowMode::Windowed(_)) {
        let (mw, mh) = monitor.monitor_size();
        let _ = video_cmd_tx.send(VideoThreadCmd::Resize {
            width: mw,
            height: mh,
            mode: mode_to_c_int(config.window_mode),
        });
    }

    let video_thread = {
        let done = video_done.clone();
        let stop = Arc::clone(&stop_flag);
        let state_v = Arc::clone(&state_code);
        let bar_v = Arc::clone(&bar_state);
        let vp_v = Arc::clone(&viewport);
        let telem_v = Arc::clone(&telemetry_shared);
        let pres_v = Arc::clone(&presented_frames);
        let drop_v = Arc::clone(&dropped_frames);
        let ov_v = Arc::clone(&overlay_draws);
        let ff_pts = Arc::clone(&first_frame_pts);
        let ff_ready = Arc::clone(&first_frame_ready);
        let term_v = Arc::clone(&video_termination);
        let fs_trans_v = Arc::clone(&fullscreen_transitioning);
        let fb_flag_v = Arc::clone(&borderless_fallback_flag);
        let hwnd_val = hwnd.0 as isize;
        let neg_v = negotiated.clone();
        let strict_zc = u32::from(config.video_request.strict_zero_copy);
        let strict_hw = u32::from(config.video_request.strict_hw);
        thread::Builder::new()
            .name("moondrop-video".into())
            .spawn(move || {
                let _exit_signal = EventSignaler(video_done_raw, done);
                let wake_sta = || {
                    if hwnd_val != 0 {
                        let _ = unsafe {
                            PostMessageW(
                                Some(HWND(hwnd_val as *mut c_void)),
                                WM_MOONDROP_COMMAND,
                                WPARAM(0),
                                LPARAM(0),
                            )
                        };
                    }
                };
                let overlay_ctx = Box::new(LunarOverlayRenderContext {
                    bar_state: Arc::clone(&bar_v),
                    viewport: Arc::clone(&vp_v),
                    overlay_draws: ov_v,
                });
                let vcfg = VideoConfigRaw {
                    width: neg_v.width,
                    height: neg_v.height,
                    format: neg_v.video_format.bits(),
                    hardware: u32::from(neg_v.hardware_decode),
                    strict: strict_hw,
                    strict_zero_copy: strict_zc,
                    hdr: u32::from(neg_v.hdr10),
                    space: if neg_v.hdr10 {
                        ColorSpace::Rec2020.as_limelight()
                    } else {
                        ColorSpace::Rec709.as_limelight()
                    },
                    full: 0,
                };
                let mut backend =
                    NativeD3d11Backend::new(hwnd_val, vcfg, true, || {}).with_adapter(adapter_luid);
                backend.set_overlay_callback(
                    Some(lunar_bar_d3d11_overlay_cb),
                    (&*overlay_ctx as *const LunarOverlayRenderContext) as Ptr,
                );
                let mut ctl = VideoPipelineController::new(backend, neg_v, 1);
                if let Err(cls) = ctl.init() {
                    let reason = match cls {
                        HresultClass::DeviceLost => {
                            TerminationReason::DeviceLost(ctl.last_device_removed_hr())
                        }
                        HresultClass::OutOfMemory => TerminationReason::DeviceLost(E_OUTOFMEMORY),
                        HresultClass::Fatal(hr) => TerminationReason::ProtocolError(hr),
                        _ => TerminationReason::ProtocolError(-1),
                    };
                    if let Ok(mut t) = term_v.lock() {
                        *t = Some(reason);
                    }
                    stop.store(true, Ordering::Release);
                    wake_sta();
                    return;
                }
                let start_t = Instant::now();
                let mut handle_seq = 0u64;
                let mut current_mode = 0i32;
                let mut last_hdr = None;
                let mut last_pull_error = None;
                let fail = |cls, removed| {
                    let reason = match cls {
                        HresultClass::DeviceLost => TerminationReason::DeviceLost(removed),
                        HresultClass::OutOfMemory => TerminationReason::DeviceLost(E_OUTOFMEMORY),
                        HresultClass::Fatal(hr) => TerminationReason::ProtocolError(hr),
                        _ => TerminationReason::ProtocolError(-1),
                    };
                    if let Ok(mut t) = term_v.lock() {
                        *t = Some(reason);
                    }
                    stop.store(true, Ordering::Release);
                    wake_sta();
                };

                while !stop.load(Ordering::Acquire) {
                    // Drain video commands (coalescing consecutive Resize requests; applying HDR metadata).
                    let mut pending_resize: Option<(u32, u32, i32)> = None;
                    let mut pending_hdr: Option<Option<ValidatedHdr10Metadata>> = None;
                    while let Ok(cmd) = video_cmd_rx.try_recv() {
                        match cmd {
                            VideoThreadCmd::Resize {
                                width,
                                height,
                                mode,
                            } => {
                                pending_resize = Some((width, height, mode));
                            }
                            VideoThreadCmd::SetHdr(meta) => {
                                pending_hdr = Some(meta);
                            }
                        }
                    }

                    if let Some((rw, rh, rmode)) = pending_resize {
                        let transitions_fs = rmode == 2 || current_mode == 2;
                        let _fs_guard = if transitions_fs {
                            fs_trans_v.store(true, Ordering::Release);
                            Some(BoolResetGuard(&fs_trans_v))
                        } else {
                            None
                        };
                        match ctl.resize_for_mode(rw, rh, rmode) {
                            Ok(ResizeOutcome::Applied) => {
                                current_mode = rmode;
                            }
                            Ok(ResizeOutcome::BorderlessFallback) => {
                                current_mode = 1;
                                fb_flag_v.store(true, Ordering::Release);
                                wake_sta();
                            }
                            Err(cls) => {
                                fail(cls, ctl.last_device_removed_hr());
                                break;
                            }
                        }
                    }
                    if let Some(meta) = pending_hdr
                        && let Err(cls) = ctl.set_runtime_hdr(meta)
                    {
                        fail(cls, ctl.last_device_removed_hr());
                        break;
                    }
                    let now_ms = start_t.elapsed().as_millis() as u64;
                    // Always service the presentation clock. Polling also bounds the latency
                    // for resize/HDR commands on an idle network.
                    let idle = match PulledVideoUnit::pull_verified(media_rt, false) {
                        Ok(Some(unit)) => {
                            handle_seq += 1;

                            let pts = unit.pts_us();
                            let decode_in = DecodeUnitInput {
                                handle_id: handle_seq,
                                generation: ctl.generation(),
                                frame_number: unit.frame_number().max(0) as u32,
                                // N2-16: Genuine FRAME_TYPE_IDR exported from DECODE_UNIT.frameType!
                                is_idr: unit.is_idr(),
                                declared_length: unit.data().len() as i64,
                                buffers: vec![unit.data().to_vec()],
                                pts_us: pts,
                            };
                            let dr = ctl.process_decode_unit(&decode_in, now_ms);
                            unit.complete(dr);
                            false
                        }
                        Ok(None) => true,
                        Err(_) => {
                            if last_pull_error.is_none_or(|last| now_ms.saturating_sub(last) >= 250)
                            {
                                request_idr_frame();
                                last_pull_error = Some(now_ms);
                            }
                            true
                        }
                    };
                    if stop.load(Ordering::Acquire) {
                        break;
                    }

                    match ctl.present_next(now_ms) {
                        PipelineAction::Rendered => {
                            if let Some(PresentOutcome::Presented(st)) =
                                ctl.backend().last_present_outcome()
                            {
                                pres_v.store(ctl.presented_frames, Ordering::Relaxed);
                                // N2-13: Refresh live RenderPath and exact D3D11 letterbox viewport!
                                let live_path = match st.last_path {
                                    1 => Some(RenderPath::DirectSample),
                                    2 => Some(RenderPath::GpuCopy),
                                    3 => Some(RenderPath::SoftwareUpload),
                                    _ => None,
                                };
                                if let Some(path) = live_path {
                                    if let Ok(mut t) = telem_v.lock() {
                                        t.render_path = path;
                                    }
                                    if let Ok(mut bar) = bar_v.lock() {
                                        bar.telemetry.render_path = path;
                                    }
                                }
                                if st.vp_w > 0
                                    && st.vp_h > 0
                                    && st.client_w > 0
                                    && st.client_h > 0
                                    && let Ok(mut vp) = vp_v.lock()
                                {
                                    vp.client_width = st.client_w as i32;
                                    vp.client_height = st.client_h as i32;
                                    vp.video_left = st.vp_x;
                                    vp.video_top = st.vp_y;
                                    vp.video_width = st.vp_w;
                                    vp.video_height = st.vp_h;
                                }
                                if !ff_ready.load(Ordering::Acquire) {
                                    *ff_pts.lock().unwrap() = ctl.first_frame_presented;
                                    ff_ready.store(true, Ordering::Release);
                                    state_v.store(
                                        encode_state(SessionState::Playing),
                                        Ordering::Release,
                                    );
                                    wake_sta();
                                }
                            }
                        }
                        PipelineAction::FatalSafeExit(cls) => {
                            fail(cls, ctl.last_device_removed_hr());
                            break;
                        }
                        _ => {}
                    }
                    if ctl.take_borderless_fallback() {
                        current_mode = 1;
                        fb_flag_v.store(true, Ordering::Release);
                        wake_sta();
                    }
                    let hdr = (ctl.hdr_active(), ctl.hdr_error());
                    if last_hdr != Some(hdr) {
                        last_hdr = Some(hdr);
                        if let Ok(mut t) = telem_v.lock() {
                            t.hdr10_active = hdr.0;
                            t.hdr_error = hdr.1;
                        }
                        if let Ok(mut bar) = bar_v.lock() {
                            bar.telemetry.hdr10_active = hdr.0;
                            bar.telemetry.hdr_error = hdr.1;
                        }
                    }
                    if idle {
                        thread::sleep(Duration::from_millis(2));
                    }
                }
                drop_v.store(ctl.dropped_decoded_frames, Ordering::Relaxed);
                ctl.destroy();
            })
            .ok()
    };

    // 6. Main STA Win32 Message Pump + Control Event Loop (`MsgWaitForMultipleObjectsEx`, N2-19)!
    if video_thread.is_none() {
        termination = Some(TerminationReason::ProtocolError(-732));
        stop_flag.store(true, Ordering::Release);
    }
    let wait_deadline = Instant::now() + config.first_frame_timeout;
    let mut authorized_input = false;
    let mut last_telem_refresh = Instant::now();
    while !stop_flag.load(Ordering::Acquire) {
        if video_done.load(Ordering::Acquire) && !stop_flag.load(Ordering::Acquire) {
            termination = Some(TerminationReason::ProtocolError(-733));
            stop_flag.store(true, Ordering::Release);
            break;
        }
        let mut msg = MSG::default();
        while unsafe { PeekMessageW(&mut msg, None, 0, 0, PM_REMOVE) }.as_bool() {
            let _ = unsafe { TranslateMessage(&msg) };
            unsafe { DispatchMessageW(&msg) };
        }

        if borderless_fallback_flag.swap(false, Ordering::AcqRel) {
            with_sta(|c| {
                if let Some(rt) = c.borrow_mut().as_deref_mut() {
                    rt.sync_borderless_fallback();
                }
            });
        }

        // Authorize input capture ONLY after first real HWND Present confirms Playing!
        if !authorized_input && first_frame_ready.load(Ordering::Acquire) {
            authorized_input = true;
            cancel_token.set_phase_active_or_closed();
            with_sta(|c| {
                if let Some(rt) = c.borrow_mut().as_deref_mut() {
                    let ts_ms = rt.now_ms();
                    rt.dispatch_input(InputEvent::FirstFrameAuthorized { ts_ms });
                }
            });
        } else if !authorized_input && Instant::now() > wait_deadline {
            termination = Some(TerminationReason::FirstFrameTimeout);
            stop_flag.store(true, Ordering::Release);
            break;
        }

        // Process UI commands.
        while let Ok(cmd) = cmd_rx.try_recv() {
            match cmd {
                LiveStreamCommand::SetWindowMode(mode) => {
                    with_sta(|c| {
                        if let Some(rt) = c.borrow_mut().as_deref_mut() {
                            rt.apply_window_mode(mode);
                        }
                    });
                }
                LiveStreamCommand::Minimize => {
                    let _ = unsafe { ShowWindow(hwnd, SW_MINIMIZE) };
                }
                LiveStreamCommand::Restore => {
                    let _ = unsafe { ShowWindow(hwnd, SW_RESTORE) };
                }
                LiveStreamCommand::RequestStop(reason) => {
                    if termination.is_none() {
                        termination = Some(reason);
                    }
                    stop_flag.store(true, Ordering::Release);
                }
            }
        }

        // Process control events from bounded FFI channel (AudioSetup, HDR, rumble, disconnects).
        while let Ok((_, ev)) = ctrl_rx.try_recv() {
            match ev {
                NativeEvent::ConnectionTerminated(err) => {
                    if termination.is_none() {
                        termination = Some(if err == 0 {
                            TerminationReason::HostExited
                        } else {
                            TerminationReason::ProtocolError(err)
                        });
                    }
                    stop_flag.store(true, Ordering::Release);
                }
                NativeEvent::AudioSetup {
                    samples_per_frame,
                    sample_rate,
                    channels,
                } => {
                    // N2-05: Forward negotiated Opus frame duration directly to audio_thread!
                    let cfg = OpusStreamConfig {
                        sample_rate,
                        channel_count: channels as u8,
                        samples_per_frame: samples_per_frame as usize,
                        ..OpusStreamConfig::default()
                    };
                    let _ = audio_ctrl_tx.send(AudioThreadMsg::Setup(cfg));
                }
                NativeEvent::HdrMode(enabled) => {
                    // N2-07 #4: Forward validated HDR10 metadata (or SDR clear) to video_thread!
                    if enabled {
                        if let Some(raw) = query_host_hdr_metadata()
                            && let Ok(valid) = validate_hdr10_metadata(&raw)
                        {
                            let _ = video_cmd_tx.send(VideoThreadCmd::SetHdr(Some(valid)));
                        }
                    } else {
                        let _ = video_cmd_tx.send(VideoThreadCmd::SetHdr(None));
                    }
                }
                NativeEvent::Rumble {
                    controller,
                    low,
                    high,
                } => {
                    with_sta(|c| {
                        if let Some(rt) = c.borrow_mut().as_deref_mut() {
                            let ep = rt.input_sm.epoch();
                            rt.dispatch_input(InputEvent::HostRumble {
                                epoch: ep,
                                slot: controller as u8,
                                low,
                                high,
                                trigger_l: 0,
                                trigger_r: 0,
                            });
                        }
                    });
                }
                _ => {}
            }
        }

        // N2-13: Refresh live RTT and drop overlay status periodically (~4 Hz).
        if last_telem_refresh.elapsed() >= Duration::from_millis(250) {
            last_telem_refresh = Instant::now();
            let rtt_ms = estimated_rtt_info().map(|(rtt, _)| rtt as f32);
            let drop_active = drop_queue.is_overlay_active();
            let drop_pending = drop_queue.len();
            if let Ok(mut t) = telemetry_shared.lock() {
                if rtt_ms.is_some() {
                    t.rtt_ms = rtt_ms;
                }
                t.drop_overlay_active = drop_active;
                t.pending_drop_batches = drop_pending;
            }
            if let Ok(mut bar) = bar_state.lock() {
                if rtt_ms.is_some() {
                    bar.telemetry.rtt_ms = rtt_ms;
                }
                bar.telemetry.drop_overlay_active = drop_active;
                bar.telemetry.pending_drop_batches = drop_pending;
            }
        }

        // Poll XInput gamepads & advance state machine timers.
        with_sta(|c| {
            if let Some(rt) = c.borrow_mut().as_deref_mut() {
                let ts_ms = rt.now_ms();
                rt.dispatch_input(InputEvent::Tick { ts_ms });
                if !rt.input_sm.first_frame_authorized() {
                    return;
                }
                let readings = poll_live_xinput();
                let gate = rt.input_sm.gate_open();
                let gp_events = rt.gamepad_mgr.poll_readings(&readings, gate);
                for gpe in gp_events {
                    match gpe {
                        crate::input::gamepad::GamepadHostEvent::Arrival { slot, active_mask } => {
                            let _ = send_controller_arrival(slot, active_mask);
                        }
                        crate::input::gamepad::GamepadHostEvent::State { slot, state, .. } => {
                            rt.dispatch_input(InputEvent::GamepadInput { ts_ms, slot, state });
                        }
                        crate::input::gamepad::GamepadHostEvent::RemovalNeutralize {
                            slot,
                            active_mask_with_slot,
                        } => {
                            let _ =
                                send_multi_controller(slot, active_mask_with_slot, 0, 0, 0, [0; 4]);
                        }
                        crate::input::gamepad::GamepadHostEvent::RemovalComplete { .. } => {}
                    }
                }
            }
        });

        // N2-19: Event-driven STA wait instead of unconditional 4ms sleep!
        if !stop_flag.load(Ordering::Acquire) {
            let _ =
                unsafe { MsgWaitForMultipleObjectsEx(None, 4, QS_ALLINPUT, MWMO_INPUTAVAILABLE) };
        }
    }

    // 7. Ordered teardown (P-H06 / N2-03 / N2-08):
    //    neutralize input -> disallow/wake puller -> pump STA messages while video_thread exits
    //    (preventing SetFullscreenState(FALSE) SendMessage deadlock!) -> join video & audio ->
    //    stop native connection -> optional authorized quit -> unhook LL hook -> revoke OLE ->
    //    THEN DestroyWindow(hwnd)!
    state_code.store(encode_state(SessionState::Stopping), Ordering::Release);
    cancel_token.set_phase_active_or_closed();
    let (user_closed, bar_quit_override) = with_sta(|c| {
        if let Some(rt) = c.borrow_mut().as_deref_mut() {
            rt.tearing_down = true;
            rt.suppress_resize_events = rt.suppress_resize_events.saturating_add(1);
            let ts_ms = rt.now_ms();
            rt.dispatch_input(InputEvent::Stop { ts_ms });
            (rt.closed_by_user, rt.disconnect_quit_host)
        } else {
            (false, None)
        }
    });
    begin_pull_shutdown(session_guard.generation());
    if let Some(vt) = video_thread {
        pump_video_exit(
            video_done_event,
            &video_done,
            &vt,
            Duration::from_secs(5),
            || {
                termination = Some(TerminationReason::VideoTeardownTimeout);
            },
        );
        if vt.join().is_err() {
            termination = Some(TerminationReason::ProtocolError(-733));
        }
    }
    if let Some(ev) = video_done_event {
        let _ = unsafe { CloseHandle(ev) };
    }
    if let Some(at) = audio_thread {
        let _ = at.join();
    }
    stop_native_connection(session_guard.token_mut());

    if termination.is_none()
        && let Ok(mut vt_term) = video_termination.lock()
    {
        termination = vt_term.take();
    }
    if termination.is_none() && user_closed {
        termination = Some(TerminationReason::UserDisconnect);
    }

    let should_quit = bar_quit_override.unwrap_or(config.plan.quit_after);
    if should_quit && config.plan.authorized_to_quit {
        let _ =
            nv_client.cancel_session(&config.client_identity, config.server_cert_pem.as_deref());
    }

    if let Some(h) = kbd_hook {
        let _ = unsafe { UnhookWindowsHookEx(h) };
    }
    // N2-08: Revoke OLE drag-drop BEFORE destroying HWND!
    drop_reg.revoke_all();
    with_sta(|c| *c.borrow_mut() = None);
    let _ = unsafe { DestroyWindow(hwnd) };
    hwnd_raw.store(0, Ordering::Release);
    if let Some(ic) = owned_icon {
        let _ = unsafe { DestroyIcon(ic) };
    }
    if let Some(dw) = drop_worker {
        let _ = dw.join();
    }

    state_code.store(encode_state(SessionState::Closed), Ordering::Release);
    let _ = STREAM_SAMPLE_RATE;
    let _ = (DR_OK, DR_NEED_IDR);
    LiveStreamSummary {
        final_state: SessionState::Closed,
        termination,
        presented_frames: presented_frames.load(Ordering::Acquire),
        dropped_decoded_frames: dropped_frames.load(Ordering::Acquire),
        audio_device_switches: audio_switches.load(Ordering::Acquire),
        drop_batches_submitted: drop_submitted.load(Ordering::Acquire),
        overlay_draws: overlay_draws.load(Ordering::Acquire),
        first_frame_pts_us: *first_frame_pts.lock().unwrap(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::RouteKind;
    use std::path::Path;
    use windows::Win32::UI::WindowsAndMessaging::{IsWindow, SendMessageW};

    #[test]
    fn c2_08_join_does_not_cancel_on_drop() {
        let (rt, _, _) = test_sta_runtime(HWND(std::ptr::null_mut()));
        let telemetry = rt.bar_state.lock().unwrap().telemetry.clone();
        let cancel = CancelToken::new(60, Arc::new(|| panic!("late interrupt")));
        let (cmd_tx, rx) = mpsc::channel();
        let external_cancel = Arc::new(AtomicBool::new(false));
        let handle = LiveStreamHandle {
            state_code: Arc::new(AtomicU8::new(encode_state(SessionState::Closed))),
            hwnd_raw: Arc::new(AtomicIsize::new(0)),
            stop_flag: rt.stop_flag.clone(),
            external_cancel: external_cancel.clone(),
            cmd_tx,
            telemetry: Arc::new(Mutex::new(telemetry)),
            cancel_token: Some(cancel.clone()),
            worker: Some(thread::spawn(|| LiveStreamSummary {
                final_state: SessionState::Closed,
                termination: None,
                presented_frames: 1,
                dropped_decoded_frames: 0,
                audio_device_switches: 0,
                drop_batches_submitted: 0,
                overlay_draws: 0,
                first_frame_pts_us: Some(1),
            })),
        };
        assert_eq!(handle.join().presented_frames, 1);
        assert!(!rt.stop_flag.load(Ordering::Acquire));
        assert!(!external_cancel.load(Ordering::Acquire));
        assert!(!cancel.is_cancelled());
        assert!(matches!(
            rx.try_recv(),
            Err(mpsc::TryRecvError::Disconnected)
        ));
    }
    #[test]
    fn c2_09_click_before_first_present_never_opens_input() {
        let (mut rt, _, _) = test_sta_runtime(HWND(std::ptr::null_mut()));
        for down in [true, false] {
            rt.handle_win32_mouse_button(MouseButton::Left, down, 640, 360, 1);
        }
        rt.dispatch_input(InputEvent::GamepadInput {
            ts_ms: 2,
            slot: 0,
            state: crate::input::state_machine::GamepadState {
                buttons: 1,
                ..Default::default()
            },
        });
        assert!(!rt.input_sm.gate_open());
        assert_eq!(rt.input_sm.state(), CaptureState::LocalReleased);
        assert!(rt.recorded_remote_actions.is_empty());
    }
    #[test]
    fn c2_07_failed_spawn_and_disconnected_connect_worker_are_terminal() {
        let (tx, rx) = mpsc::channel::<()>();
        assert_eq!(poll_connect(false, &rx), Some(Err(-730)));
        assert_eq!(poll_connect(true, &rx), None);
        drop(tx);
        assert_eq!(poll_connect(true, &rx), Some(Err(-731)));
    }
    #[test]
    fn c2_01_no_event_keeps_pumping_after_timeout() {
        let done = Arc::new(AtomicBool::new(false));
        let signal = done.clone();
        let (tx, rx) = mpsc::channel();
        let worker = thread::spawn(move || {
            let _sig = EventSignaler(0, signal);
            rx.recv_timeout(Duration::from_secs(2)).unwrap();
        });
        pump_video_exit(None, &done, &worker, Duration::ZERO, || {
            tx.send(()).unwrap()
        });
        assert!(worker.is_finished());
        worker.join().unwrap();
    }
    #[test]
    fn c2_17_bitmap_labels_disabled_actions_and_sas_outcome() {
        struct Denied;
        impl SasTransport for Denied {
            fn request_authorized_sas(&mut self) -> Result<(), SasPolicyState> {
                Err(SasPolicyState::RejectedByHostPolicy)
            }
            fn registry_writes(&self) -> u32 {
                0
            }
        }
        let (mut rt, _, _) = test_sta_runtime(HWND(std::ptr::null_mut()));
        rt.dispatch_input(InputEvent::FirstFrameAuthorized { ts_ms: 0 });
        let bar = rt.bar_state.clone();
        rt.execute_lunar_bar_command(LunarBarCommand::TriggerFileDropPicker, 1);
        rt.execute_lunar_bar_command(LunarBarCommand::ToggleAudioOnHost, 1);
        rt.execute_lunar_bar_command(LunarBarCommand::RequestSoftwareSas, 1);
        assert!(rt.input_sm.gate_open());
        {
            let mut state = bar.lock().unwrap();
            assert!(!state.audio_on_host);
            assert_eq!(
                state.sas_outcome,
                Some(SasDispatchOutcome::UnavailableTransport)
            );
            state.sync_from_capture_state(CaptureState::BarPeekHold);
            let frame = state.layout(1280.0, 0.0).unwrap();
            for node in frame.visible_controls {
                assert_eq!(
                    node.enabled,
                    !matches!(
                        node.id,
                        LunarControlId::FileDropTrigger | LunarControlId::SoftwareSas
                    )
                );
                let pixels = label_pixels(
                    node.bitmap_label,
                    RECT {
                        left: 0,
                        top: 0,
                        right: 68,
                        bottom: 28,
                    },
                    1.0,
                );
                assert!(pixels.len() > 20);
                assert!(
                    pixels
                        .iter()
                        .all(|p| p.left >= 0 && p.top >= 0 && p.right <= 68 && p.bottom <= 28)
                );
            }
            state.sas_available = true;
            state.set_focused_control(LunarControlId::SoftwareSas, 1280.0);
        }
        rt.sas = Some(Box::new(Denied));
        with_sta(|cell| *cell.borrow_mut() = Some(Box::new(rt)));
        with_sta(|cell| {
            cell.borrow_mut()
                .as_mut()
                .unwrap()
                .activate_lunar_bar_focused(1280.0, 2)
        });
        assert_eq!(
            bar.lock().unwrap().open_menus,
            vec![LunarMenuKind::ConfirmSendSas]
        );
        with_sta(|cell| {
            cell.borrow_mut()
                .as_mut()
                .unwrap()
                .activate_lunar_bar_focused(1280.0, 3)
        });
        assert_eq!(
            bar.lock().unwrap().sas_outcome,
            Some(SasDispatchOutcome::UnavailablePolicyRejected)
        );
        with_sta(|cell| *cell.borrow_mut() = None);
    }
    fn test_sta_runtime(
        hwnd: HWND,
    ) -> (
        StaWindowRuntime,
        Receiver<AudioThreadMsg>,
        Receiver<VideoThreadCmd>,
    ) {
        let monitor = MonitorGeometry {
            monitor_id: 1,
            adapter_luid: 1,
            dpi: 96,
            rc_monitor: (0, 0, 1920, 1080),
            rc_work: (0, 0, 1920, 1040),
        };
        let telem = LunarTelemetrySnapshot {
            device_alias: "TestHost".into(),
            route_kind: RouteKind::DirectLan,
            rtt_ms: Some(1.0),
            video_format: VideoFormat::H264_420_8,
            width: 1920,
            height: 1080,
            stream_fps: 60,
            display_hz: 60.0,
            render_path: RenderPath::DirectSample,
            hdr10_active: false,
            hdr_error: None,
            drop_overlay_active: false,
            pending_drop_batches: 0,
        };
        let (audio_ctrl_tx, audio_ctrl_rx) = mpsc::channel();
        let (video_cmd_tx, video_cmd_rx) = mpsc::channel();
        let rt = StaWindowRuntime {
            hwnd,
            started_at: Instant::now(),
            sas: None,
            input_sm: InputStateMachine::new(InputBindingConfig::default(), 64).unwrap(),
            gamepad_mgr: GamepadManager::default(),
            window_ctrl: WindowModeController::new(
                WindowSizePreset::P720,
                monitor,
                (1920, 1080),
                60,
                true,
            ),
            bar_state: Arc::new(Mutex::new(LunarBarState::new(
                telem,
                WindowMode::Windowed(WindowSizePreset::P720),
            ))),
            viewport: Arc::new(Mutex::new(VideoViewport::fit_letterbox(
                0, 0, 1280, 720, 1920, 1080, 96,
            ))),
            drop_queue: Arc::new(DropQueue::new("test-dev")),
            audio_ctrl_tx,
            video_cmd_tx,
            stop_flag: Arc::new(AtomicBool::new(false)),
            fullscreen_transitioning: Arc::new(AtomicBool::new(false)),
            deferred: Default::default(),
            suppress_resize_events: 0,
            tearing_down: false,
            closed_by_user: false,
            disconnect_quit_host: None,
            cursor_hidden_by_us: false,
            relative_mouse: true,
            bar_consumed_keys: BTreeSet::new(),
            next_click_seq: 0,
            clicks: Default::default(),
            send_remote_ffi: false,
            recorded_abs_moves: Vec::new(),
            recorded_remote_actions: Vec::new(),
        };
        (rt, audio_ctrl_rx, video_cmd_rx)
    }

    #[test]
    fn p_h20_live_stream_window_real_hwnd_ole_rawinput_d3d11_and_lunar_bar_overlay() {
        let bytes = std::fs::read(Path::new(
            r"F:\moondrop-build-cache\tmp-player\media\bars.h264",
        ))
        .expect("read pinned bars.h264");
        let (presents, overlay_draws) =
            LiveStreamRunner::smoke_test_live_window_and_overlay(&bytes, 640, 360)
                .expect("live window + OLE + RawInput + D3D11 + Lunar Bar overlay smoke");
        assert_eq!(presents, 1, "real HWND must present 1 frame");
        assert_eq!(
            overlay_draws, 1,
            "P-H20: Lunar Bar D3D11 overlay callback must execute when bar is visible"
        );
    }

    #[test]
    fn n2_02_n2_11_start_cancellable_aborts_cleanly_without_leaking_session_guard() {
        let _guard_lock = crate::session::test_session_guard_lock();
        let cfg = LiveStreamConfig {
            plan: StreamPlan {
                session_id: "cancel-sess".into(),
                device_id: "dev-cancel".into(),
                device_alias: "Host".into(),
                target_addr: "127.0.0.1".into(),
                http_port: 47989,
                https_port: 47984,
                rtsp_port: 48010,
                expected_server_id: "spki-test".into(),
                app_id: 1,
                route_kind: RouteKind::DirectLan,
                max_bitrate_kbps: 10_000,
                max_fps: 60,
                expires_at_ms: u64::MAX,
                quit_after: false,
                authorized_to_quit: false,
            },
            client_identity: ClientIdentity {
                cert_pem: String::new(),
                key_pem: String::new(),
                unique_id: "0123456789ABCDEF".into(),
            },
            server_cert_pem: None,
            video_request: VideoRequest::default(),
            input_bindings: InputBindingConfig::default(),
            audio_policy: AudioRoutingPolicy::default(),
            window_mode: WindowMode::Windowed(WindowSizePreset::P720),
            daemon_drop_addr: None,
            daemon_bearer_token: None,
            icon_rgba: None,
            first_frame_timeout: Duration::from_secs(5),
        };
        let cancel = Arc::new(AtomicBool::new(true));
        let err = LiveStreamRunner::start_cancellable(cfg, cancel)
            .err()
            .expect("pre-cancelled start_cancellable must fail");
        assert_eq!(err, LiveStreamError::Session(SessionError::Cancelled));
        // Exclusivity guard must remain free for subsequent sessions.
        let guard = ProcessSessionGuard::try_acquire().expect("session guard must not leak");
        drop(guard);
    }

    #[test]
    fn n2_07_unified_mouse_ingress_absolute_mousemove_and_lunar_bar_interaction() {
        let (mut rt, audio_rx, video_rx) = test_sta_runtime(HWND(std::ptr::null_mut()));

        // 1. Unified mouse button ingress: recapture click in LocalReleased MUST leak ZERO remote clicks!
        rt.dispatch_input(InputEvent::FirstFrameAuthorized { ts_ms: 0 });
        rt.dispatch_input(InputEvent::ExplicitRelease { ts_ms: 10 });
        rt.recorded_remote_actions.clear();
        assert_eq!(rt.input_sm.state(), CaptureState::LocalReleased);

        rt.handle_win32_mouse_button(MouseButton::Left, true, 640, 360, 20);
        rt.handle_win32_mouse_button(MouseButton::Left, false, 640, 360, 30);
        assert_eq!(rt.input_sm.state(), CaptureState::Captured);
        assert!(
            rt.recorded_remote_actions.is_empty(),
            "N2-07: recapture click down+up must NEVER leak MouseButtonDown/Up to remote: {:?}",
            rt.recorded_remote_actions
        );

        // 2. WM_MOUSEMOVE absolute forwarding: ignored in relative mode, forwarded in absolute mode!
        rt.handle_wm_mouse_move(640, 360);
        assert!(rt.recorded_abs_moves.is_empty());
        rt.execute_lunar_bar_command(LunarBarCommand::ToggleMouseMode, 35);
        assert!(!rt.relative_mouse);
        rt.handle_wm_mouse_move(640, 360);
        assert_eq!(rt.recorded_abs_moves.len(), 1);
        let (sx, sy, rw, rh) = rt.recorded_abs_moves[0];
        assert_eq!((rw, rh), (1920, 1080));
        assert!((i32::from(sx) - 960).abs() <= 2);
        assert!((i32::from(sy) - 540).abs() <= 2);

        // 3. Hold LCtrl + LAlt -> BarPeekHold -> keyboard nav (Tab/Right/Left/Enter/Esc) + mouse hit-test!
        rt.handle_ll_key_event(40, PhysicalKey::LCTRL, true, false);
        rt.handle_ll_key_event(50, PhysicalKey::LALT, true, false);
        assert_eq!(rt.input_sm.state(), CaptureState::BarPeekHold);
        assert!(rt.bar_state.lock().unwrap().visible);
        assert_eq!(
            rt.bar_state.lock().unwrap().focused_control,
            LunarControlId::WindowModeMenu
        );

        // Tab moves focus to MouseModeToggle; Enter toggles back to Relative!
        assert!(rt.handle_ll_key_event(60, PhysicalKey::TAB, true, false));
        assert!(rt.handle_ll_key_event(65, PhysicalKey::TAB, false, false));
        assert_eq!(
            rt.bar_state.lock().unwrap().focused_control,
            LunarControlId::MouseModeToggle
        );
        assert!(rt.handle_ll_key_event(70, PhysicalKey::ENTER, true, false));
        assert!(rt.handle_ll_key_event(75, PhysicalKey::ENTER, false, false));
        assert!(rt.relative_mouse);

        // ArrowRight moves to AudioMenu; Enter opens Audio menu (BarMenuLocked); Enter toggles mute!
        assert!(rt.handle_ll_key_event(80, PhysicalKey::new(VK_RIGHT_U16, true), true, false));
        assert_eq!(
            rt.bar_state.lock().unwrap().focused_control,
            LunarControlId::AudioMenu
        );
        assert!(rt.handle_ll_key_event(85, PhysicalKey::ENTER, true, false));
        assert_eq!(rt.input_sm.state(), CaptureState::BarMenuLocked);
        assert!(rt.handle_ll_key_event(90, PhysicalKey::ENTER, true, false));
        assert!(
            matches!(
                audio_rx.try_recv(),
                Ok(AudioThreadMsg::FocusChanged(_)) | Ok(AudioThreadMsg::SetMuted(true))
            ),
            "AudioMenu activation must dispatch audio command"
        );

        // Click directly on WindowModeMenu control bounds in Lunar Bar -> opens menu; 2nd click switches mode!
        let win_btn_center = {
            let bar = rt.bar_state.lock().unwrap();
            let frame = bar.layout(1280.0, 0.0).unwrap();
            let btn = frame
                .visible_controls
                .iter()
                .find(|c| c.id == LunarControlId::WindowModeMenu)
                .unwrap();
            (
                (btn.bounds_dip.x + btn.bounds_dip.w * 0.5) as i32,
                (btn.bounds_dip.y + btn.bounds_dip.h * 0.5) as i32,
            )
        };
        assert!(rt.handle_win32_mouse_button(
            MouseButton::Left,
            true,
            win_btn_center.0,
            win_btn_center.1,
            100
        ));
        assert_eq!(
            rt.bar_state.lock().unwrap().open_menus,
            vec![LunarMenuKind::WindowMode]
        );
        // Esc unwinds the open menu level without disconnecting!
        assert!(rt.handle_ll_key_event(105, PhysicalKey::ESC, true, false));
        assert!(rt.bar_state.lock().unwrap().open_menus.is_empty());

        // Click WindowModeMenu twice -> cycles Windowed -> BorderlessFullscreen and sends single Resize!
        rt.handle_win32_mouse_button(
            MouseButton::Left,
            true,
            win_btn_center.0,
            win_btn_center.1,
            110,
        );
        rt.handle_win32_mouse_button(
            MouseButton::Left,
            true,
            win_btn_center.0,
            win_btn_center.1,
            115,
        );
        assert_eq!(rt.window_ctrl.mode, WindowMode::BorderlessFullscreen);
        assert!(matches!(
            video_rx.try_recv(),
            Ok(VideoThreadCmd::Resize { mode: 1, .. })
        ));

        // Click Disconnect twice (open ConfirmDisconnect -> confirm) -> stops session!
        let disc_center = {
            let bar = rt.bar_state.lock().unwrap();
            let frame = bar.layout(1280.0, 0.0).unwrap();
            let btn = frame
                .visible_controls
                .iter()
                .find(|c| c.id == LunarControlId::Disconnect)
                .unwrap();
            (
                (btn.bounds_dip.x + btn.bounds_dip.w * 0.5) as i32,
                (btn.bounds_dip.y + btn.bounds_dip.h * 0.5) as i32,
            )
        };
        rt.handle_win32_mouse_button(MouseButton::Left, true, disc_center.0, disc_center.1, 120);
        assert!(!rt.stop_flag.load(Ordering::Acquire));
        rt.handle_win32_mouse_button(MouseButton::Left, true, disc_center.0, disc_center.1, 125);
        assert!(rt.stop_flag.load(Ordering::Acquire));
    }

    #[test]
    fn n2_03_n2_08_wm_close_defers_destroy_and_pump_messages_avoids_sendmessage_deadlock() {
        let handle = thread::spawn(|| {
            let hmod = unsafe { GetModuleHandleW(None) }.unwrap();
            let class_w = register_stream_window_class(HINSTANCE(hmod.0)).unwrap();
            let title_w = encode_wide("WMCloseAndDeadlockTest");
            let hwnd = unsafe {
                CreateWindowExW(
                    WINDOW_EX_STYLE(0),
                    PCWSTR(class_w.as_ptr()),
                    PCWSTR(title_w.as_ptr()),
                    WS_OVERLAPPEDWINDOW,
                    0,
                    0,
                    640,
                    360,
                    None,
                    None,
                    Some(HINSTANCE(hmod.0)),
                    None,
                )
            }
            .expect("create STA HWND");

            let (rt, _audio_rx, _video_rx) = test_sta_runtime(hwnd);
            let stop_flag = Arc::clone(&rt.stop_flag);
            let drop_q = Arc::clone(&rt.drop_queue);
            with_sta(|c| *c.borrow_mut() = Some(Box::new(rt)));

            let mut drop_reg = DropRegistrationManager::default();
            let _ole = drop_reg.enable_ole_for_hwnd(hwnd, drop_q, None).unwrap();

            // N2-08: Sending WM_CLOSE MUST set stop_flag WITHOUT destroying HWND!
            let _ = unsafe { ShowWindow(hwnd, SW_SHOW) };
            with_sta(|c| {
                c.borrow_mut()
                    .as_mut()
                    .unwrap()
                    .apply_window_mode(WindowMode::BorderlessFullscreen)
            });
            assert!(with_sta(|c| c
                .borrow()
                .as_ref()
                .unwrap()
                .deferred
                .is_empty()));
            let _ = unsafe { SendMessageW(hwnd, WM_CLOSE, Some(WPARAM(0)), Some(LPARAM(0))) };
            assert!(stop_flag.load(Ordering::Acquire));
            assert!(
                unsafe { IsWindow(Some(hwnd)) }.as_bool(),
                "N2-08: WM_CLOSE must NOT call DestroyWindow before ordered teardown!"
            );

            // N2-03: Simulate video_thread teardown invoking cross-thread SendMessageW(WM_SIZE)
            // (identical to DXGI SetFullscreenState(FALSE)) while STA runs pump_messages_until_event!
            let done_ev = unsafe { CreateEventW(None, true, false, None) }.unwrap();
            let done = Arc::new(AtomicBool::new(false));
            let signal = done.clone();
            let done_raw = done_ev.0 as isize;
            let hwnd_raw = hwnd.0 as isize;
            let worker = thread::spawn(move || {
                let _sig = EventSignaler(done_raw, signal);
                let _ = unsafe {
                    SendMessageW(
                        HWND(hwnd_raw as *mut c_void),
                        WM_SIZE,
                        Some(WPARAM(0)),
                        Some(LPARAM((360 << 16) | 640)),
                    )
                };
            });
            pump_video_exit(
                Some(done_ev),
                &done,
                &worker,
                Duration::from_secs(2),
                || panic!("STA pump timed out"),
            );
            worker.join().unwrap();
            let _ = unsafe { CloseHandle(done_ev) };

            // Ordered teardown: revoke OLE BEFORE DestroyWindow!
            drop_reg.revoke_all();
            with_sta(|c| *c.borrow_mut() = None);
            let _ = unsafe { DestroyWindow(hwnd) };
            assert!(!unsafe { IsWindow(Some(hwnd)) }.as_bool());
        });
        handle.join().unwrap();
    }

    #[test]
    fn n2_05_audio_wait_error_backoff_sleeps_without_tight_spin() {
        let t0 = Instant::now();
        let sig = audio_event_wait_backoff(Err(
            crate::audio::wasapi::EndpointError::EventHandleError(-1),
        ));
        let elapsed = t0.elapsed();
        assert!(!sig);
        assert!(
            elapsed >= Duration::from_millis(8),
            "N2-05: wait_for_event error backoff must sleep ~10ms, got {elapsed:?}"
        );
    }
}
