use crate::{
    icons::*,
    ipc_client::{Bridge, ClipboardPolicyDto, Command, Reply, StreamGeneration, Update},
    native_stream::{self, ActiveNativeStream, NativeStreamPollOutcome, StreamLeaseTracker},
    theme::*,
    tray::{self, Tray},
    views::{devices, dropzone, hud, login, settings, shared_drive, terminal, transfers},
    win32_overlay::{self as win, GlobalHotkeyManager, HotkeyAction},
};
use egui::*;
use moondrop_core::{
    config::{
        CloseBehavior, DaemonConfig, HotkeyConfig, RoutePolicy, StreamConfig, StreamDisplayMode,
        WindowSizePreset,
    },
    protocol::*,
};
use moondrop_player::{TerminationReason, WindowMode};
use std::{
    collections::{HashMap, VecDeque},
    time::{Duration, Instant},
};

#[derive(Default, PartialEq, Eq, Clone, Copy)]
#[allow(dead_code)]
pub(crate) enum Page {
    #[default]
    Device,
    All,
    Terminal,
    SharedDrive,
    Transfers,
    Settings,
}
#[derive(Clone)]
pub(crate) enum Protected {
    Security,
    Revoke(String),
    Control,
}
#[derive(Clone)]
pub(crate) enum Dialog {
    Takeover(String, ConnectMode, Option<String>, Option<u32>, String),
    Unlock(Protected),
    Revoke(String),
    Rotate,
    ConfirmPower(String, RemotePowerAction),
    ConfirmExitAll,
    ApnGuide {
        tab: usize,
    },
    PowerPolicy {
        device_id: Option<String>,
        device_name: String,
        draft: DevicePowerPolicy,
        loading: bool,
        error: Option<String>,
    },
}
#[derive(Clone)]
pub(crate) struct RebootWatch {
    pub device_id: String,
    pub device_name: String,
    pub started_at: Instant,
    pub saw_disconnect: bool,
}

#[derive(PartialEq, Eq)]
struct TargetProbeSig {
    device_id: String,
    online: bool,
    session_state: SessionState,
    capture_online: bool,
    mesh_ip: Option<String>,
    lan_addrs: Vec<String>,
    ipv6_addrs: Vec<String>,
}

const ROUTE_RETRY_INTERVAL: Duration = Duration::from_secs(4);
const PROBE_IN_FLIGHT_TIMEOUT: Duration = Duration::from_secs(15);
const REBOOT_PROBING_LABEL: &str = "重连探测中…";

pub(crate) fn is_pure_controller(d: &DeviceSummary) -> bool {
    d.capabilities
        .as_ref()
        .is_some_and(DeviceCapabilities::is_pure_controller)
        || (d.transfer_port == 0 && d.capture_port == 0)
}

pub(crate) fn can_host_capture(d: &DeviceSummary) -> bool {
    !is_pure_controller(d)
        && d.transfer_port != 0
        && d.capture_port != 0
        && d.capabilities.as_ref().is_none_or(|c| c.can_host_capture)
}

pub(crate) fn can_host_terminal(d: &DeviceSummary) -> bool {
    !is_pure_controller(d)
        && d.transfer_port != 0
        && d.capabilities.as_ref().is_none_or(|c| c.can_host_terminal)
}

pub(crate) fn can_receive_drop(d: &DeviceSummary) -> bool {
    !is_pure_controller(d)
        && d.transfer_port != 0
        && d.capabilities.as_ref().is_none_or(|c| c.can_receive_drop)
}

pub(crate) fn can_dial_peer(d: &DeviceSummary) -> bool {
    !is_pure_controller(d) && d.transfer_port != 0
}

fn route_needs_retry(label: Option<&str>) -> bool {
    matches!(
        label,
        None | Some("暂无可用路由") | Some(REBOOT_PROBING_LABEL) | Some(transfers::RELAY_BLOCKED)
    )
}

struct PendingReconnect {
    started_at: Instant,
    exited_at: Option<Instant>,
    target_id: String,
}

#[derive(Default)]
pub(crate) struct State {
    pub status: Option<Box<DaemonStatusResponse>>,
    pub cfg: DaemonConfig,
    pub saving: Option<DaemonConfig>,
    pub clipboard_policy: ClipboardPolicyDto,
    pub saving_clipboard: Option<ClipboardPolicyDto>,
    pub ipc_addr: Option<String>,
    pub ipc_token: Option<String>,
    pub active_native_stream: Option<ActiveNativeStream>,
    pub(crate) stream_lease: Option<StreamLeaseTracker>,
    reconnect_after_save: bool,
    reconnect_at: Option<PendingReconnect>,
    pending_window_resize: Option<(Instant, WindowSizePreset, u8)>,
    pub active_app: Option<String>,
    pub active_app_id: Option<u32>,
    pub devices: Vec<DeviceSummary>,
    pub selected: Option<String>,
    pub routes: HashMap<String, String>,
    pub remote_apps: HashMap<String, RemoteAppsResponse>,
    pub power_policies: HashMap<Option<String>, DevicePowerPolicy>,
    pub shared: shared_drive::Browser,
    pub terminal: terminal::TerminalWorkspace,
    probed_target: Option<String>,
    probed_sig: Option<TargetProbeSig>,
    last_probe_at: Option<Instant>,
    probe_in_flight: Option<(String, Instant)>,
    apps_fetched_for: Option<String>,
    pub local_gamepads: u8,
    gamepad_checked_at: Option<Instant>,
    pub transfers: Vec<TransferRecord>,
    pub notifications: VecDeque<String>,
    pub toast: Option<(String, Instant)>,
    pub dialog: Option<Dialog>,
    pub unlocked: bool,
    pub pin: String,
    pub pin_error: bool,
    pub page: Page,
    pub files_tab: usize,
    pub login: login::Login,
    pub settings: settings::Editor,
    pub commands: Vec<Command>,
    pub bar: dropzone::Bar,
    pub fingerprint: String,
    pub focus_main_requested: bool,
    pub service_stopped: bool,
    pub apn_hint_dismissed: bool,
    shutting_down_all: bool,
    pub reboot_watch: Option<RebootWatch>,
    pub exiting: bool,
    unread: bool,
    login_generation: u64,
    plan_claim_generation: u64,
    claiming_session: Option<(String, String)>,
    pending_stream_plan: Option<(StreamGeneration, moondrop_daemon::launcher::StreamPlanDto)>,
}

impl State {
    fn generation(&self) -> StreamGeneration {
        StreamGeneration {
            login: self.login_generation,
            claim: self.plan_claim_generation,
        }
    }

    pub fn send(&mut self, mut cmd: Command) {
        if matches!(cmd, Command::Logout) {
            self.leave_login();
        }
        if let Command::ConnectDevice {
            mode: ConnectMode::Stream,
            generation,
            ..
        } = &mut cmd
        {
            if self.exiting || self.shutting_down_all || self.login.switching || !self.logged_in() {
                return;
            }
            if let Some(id) = self.invalidate_claims() {
                self.commands.push(Command::StopNativeStream(Some(id)));
            }
            *generation = self.generation();
        }
        self.commands.push(cmd)
    }
    pub fn notify(&mut self, text: impl Into<String>) {
        let text = text.into();
        self.notifications.push_front(text.clone());
        self.notifications.truncate(30);
        self.unread = true;
        self.show_toast(text);
    }
    pub fn show_toast(&mut self, msg: impl Into<String>) {
        self.toast = Some((msg.into(), Instant::now() + Duration::from_secs(5)));
    }
    fn main_toast(&mut self, ctx: &Context) {
        let Some((message, until)) = &self.toast else {
            return;
        };
        let remaining = until.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            self.toast = None;
            return;
        }
        ctx.request_repaint_after(remaining);
        let mut closed = false;
        Area::new(Id::new("main-toast"))
            .order(Order::Foreground)
            .anchor(Align2::CENTER_BOTTOM, vec2(0., -24.))
            .movable(false)
            .fade_in(false)
            .show(ctx, |ui| {
                Frame::new()
                    .fill(STATUS_PILL_BG)
                    .corner_radius(24)
                    .inner_margin(Margin {
                        left: 18,
                        right: 10,
                        top: 8,
                        bottom: 8,
                    })
                    .shadow(Shadow {
                        offset: [0, 3],
                        blur: 14,
                        spread: 0,
                        color: Color32::from_black_alpha(45),
                    })
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            let width = (ctx.content_rect().width() - 130.).clamp(80., 610.);
                            let text = ui.painter().layout(
                                message.clone(),
                                FontId::proportional(14.),
                                Color32::WHITE,
                                width,
                            );
                            ui.label(text);
                            closed = ui
                                .add(
                                    Button::new(RichText::new("×").size(19.).color(Color32::WHITE))
                                        .frame(false)
                                        .min_size(Vec2::splat(26.)),
                                )
                                .on_hover_text("关闭提示")
                                .clicked();
                        });
                    });
            });
        if closed {
            self.toast = None;
        }
    }
    pub fn target(&self) -> Option<&DeviceSummary> {
        self.devices
            .iter()
            .find(|d| Some(&d.device_id) == self.selected.as_ref())
    }
    pub fn logged_in(&self) -> bool {
        self.status.as_ref().is_some_and(|s| s.logged_in)
    }
    pub fn is_being_controlled(&self) -> bool {
        self.status.as_ref().is_some_and(|s| s.capture_busy)
    }
    pub(crate) fn sync_controlled_state(&mut self) {
        self.bar.sync_controlled(self.is_being_controlled());
    }
    pub fn is_native_stream_active(&self) -> bool {
        self.active_native_stream.is_some()
            || win::is_stream_window_open()
            || self.status.as_ref().is_some_and(|s| s.native_stream_active)
    }
    pub fn is_native_stream_minimized(&self) -> bool {
        if let Some(ref stream) = self.active_native_stream {
            return stream.minimized;
        }
        win::stream_window_state(1.0) == win::StreamWindowState::Minimized
    }
    pub fn active_stream_telemetry(&self) -> Option<&ActiveStreamTelemetry> {
        self.status
            .as_ref()
            .and_then(|s| s.active_outbound_stream.as_ref())
    }
    pub fn target_peer_telemetry(&self) -> Option<&PeerLinkTelemetry> {
        let target = self.target()?;
        let st = self.status.as_ref()?;
        target
            .mesh_ip
            .as_deref()
            .and_then(|ip| st.peer_telemetry.get(ip))
            .or_else(|| st.peer_telemetry.get(&target.mesh_ipv4))
    }
    pub fn open_apn_guide(&mut self) {
        self.dialog = Some(Dialog::ApnGuide { tab: 0 });
        self.focus_main_requested = true;
    }
    pub fn open_device_terminal(&mut self, device_id: Option<String>) {
        if let Some(id) = device_id {
            if let Some(dev) = self.devices.iter().find(|d| d.device_id == id) {
                if !can_host_terminal(dev) {
                    self.notify("该设备为纯主控端，不支持应急终端服务");
                    return;
                }
            }
            self.selected = Some(id.clone());
            self.terminal.peer_device_id = Some(id);
        } else if self.terminal.peer_device_id.is_none() {
            self.terminal.peer_device_id = self
                .target()
                .filter(|d| can_host_terminal(d))
                .map(|d| d.device_id.clone())
                .or_else(|| {
                    self.devices
                        .iter()
                        .find(|d| d.online && can_host_terminal(d))
                        .or_else(|| self.devices.iter().find(|d| can_host_terminal(d)))
                        .map(|d| d.device_id.clone())
                });
        }
        self.terminal.mode = terminal::TerminalMode::ConPty;
        self.terminal.peer_shell =
            moondrop_daemon::terminal_mgr::parse_default_shell(&self.cfg.terminal.default_shell);
        self.page = Page::Terminal;
        self.focus_main_requested = true;
    }

    pub(crate) fn clear_stream_lease(&mut self) {
        if let Some(mut lease) = self.stream_lease.take() {
            lease.stop();
        }
        self.commands
            .retain(|cmd| !matches!(cmd, Command::RenewStreamLease { .. }));
    }

    fn finish_native_stream(&mut self, session_id: String) {
        self.clear_stream_lease();
        // Wait for the stop reply before requesting fresh status and devices.
        self.send(Command::StopNativeStream(Some(session_id)));
    }

    pub(crate) fn on_stream_first_frame_presented(&mut self, session_id: &str, now: Instant) {
        if self.exiting || self.shutting_down_all || !self.logged_in() || self.login.switching {
            self.clear_stream_lease();
            return;
        }
        if let Some(lease) = self.stream_lease.as_mut() {
            if lease.session_id == session_id {
                if let Some(cmd) = lease.on_first_frame_presented(now) {
                    self.send(cmd);
                }
            }
        }
    }

    pub(crate) fn tick_stream_lease(&mut self, now: Instant) {
        if self.exiting || self.shutting_down_all || !self.logged_in() || self.login.switching {
            self.clear_stream_lease();
            return;
        }
        if let Some(lease) = self.stream_lease.as_mut() {
            if let Some(cmd) = lease.poll_keepalive(now) {
                self.send(cmd);
            }
        }
    }
    fn invalidate_claims(&mut self) -> Option<String> {
        self.plan_claim_generation = self.plan_claim_generation.wrapping_add(1);
        self.pending_window_resize = None;
        self.commands.retain(|cmd| {
            !matches!(
                cmd,
                Command::ClaimStreamPlan(..)
                    | Command::ConnectDevice {
                        mode: ConnectMode::Stream,
                        ..
                    }
            )
        });
        let claim = self.claiming_session.take();
        self.pending_stream_plan
            .take()
            .map(|(_, plan)| plan.session_id.clone())
            .or_else(|| claim.map(|(_, id)| id))
    }

    pub(crate) fn stop_native_stream_sync(&mut self, reason: TerminationReason) {
        self.clear_stream_lease();
        let pending = self.invalidate_claims();
        self.cancel_reconnect();
        let daemon_active = self
            .status
            .as_ref()
            .is_some_and(|st| st.native_stream_active);
        let active = self.active_native_stream.take().map(|stream| {
            let id = stream.session_id.clone();
            let _ = stream.stop_and_join(reason);
            id
        });
        if let (Some(addr), Some(token)) = (self.ipc_addr.as_deref(), self.ipc_token.as_deref()) {
            let stop = |id| crate::ipc_client::notify_stream_stopped_blocking(addr, token, id);
            if daemon_active && active.is_none() && pending.is_none() {
                stop(None);
            }
            for id in active.into_iter().chain(pending) {
                stop(Some(id));
            }
        }
        if let Some(st) = self.status.as_mut() {
            st.native_stream_active = false;
            st.active_outbound_stream = None;
        }
    }

    fn leave_login(&mut self) {
        self.login_generation = self.login_generation.wrapping_add(1);
        self.stop_native_stream_sync(TerminationReason::Cancelled);
    }

    fn exit_ui(&mut self) {
        self.exiting = true;
        self.stop_native_stream_sync(TerminationReason::UserDisconnect);
    }

    pub fn confirm_exit_all(&mut self) {
        self.shutting_down_all = true;
        self.stop_native_stream_sync(TerminationReason::UserDisconnect);
        self.terminal.clear_all();
        self.send(Command::ShutdownAll { stop_capture: true });
    }
    pub fn control_stream_window(&mut self, action: StreamWindowAction) {
        if action == StreamWindowAction::Close {
            self.clear_stream_lease();
            win::hide_overlay_window("MoonDrop · 投放条");
            if let Some(id) = self.invalidate_claims() {
                self.send(Command::StopNativeStream(Some(id)));
                if self.active_native_stream.is_none() {
                    return;
                }
            }
        }
        // Prefer direct in-process `LiveStreamHandle` control when we own the native player!
        if let Some(ref mut stream) = self.active_native_stream {
            match action {
                StreamWindowAction::Minimize => {
                    stream.minimize();
                    return;
                }
                StreamWindowAction::Restore => {
                    stream.restore();
                    return;
                }
                StreamWindowAction::ToggleMinimize => {
                    stream.toggle_minimize();
                    return;
                }
                StreamWindowAction::Resize(preset) => {
                    let mode = WindowMode::Windowed(native_stream::map_window_size_preset(preset));
                    stream.set_window_mode(mode);
                    return;
                }
                StreamWindowAction::Close => {
                    stream.request_stop(TerminationReason::UserDisconnect);
                    let id = stream.session_id.clone();
                    self.send(Command::StopNativeStream(Some(id)));
                    return;
                }
            }
        }
        if self.status.is_some() {
            self.send(Command::StreamWindow(action));
            return;
        }
        match action {
            StreamWindowAction::Minimize => {
                win::minimize_stream_window();
            }
            StreamWindowAction::Restore => {
                win::restore_stream_window();
            }
            StreamWindowAction::ToggleMinimize => {
                if matches!(
                    win::stream_window_state(1.0),
                    win::StreamWindowState::Minimized
                ) {
                    win::restore_stream_window();
                } else {
                    win::minimize_stream_window();
                }
            }
            StreamWindowAction::Close => {
                win::close_stream_window();
            }
            StreamWindowAction::Resize(preset) => {
                win::resize_stream_window(preset, self.cfg.stream.display_mode);
            }
        }
    }
    pub fn open_power_policy_dialog(&mut self, device_id: Option<String>, device_name: String) {
        let existing = self
            .power_policies
            .get(&device_id)
            .cloned()
            .unwrap_or_default();
        self.dialog = Some(Dialog::PowerPolicy {
            device_id: device_id.clone(),
            device_name,
            draft: existing,
            loading: true,
            error: None,
        });
        self.send(Command::FetchPowerPolicy { device_id });
    }
    pub fn is_saving_settings(&self) -> bool {
        self.saving.is_some() || self.saving_clipboard.is_some()
    }

    pub fn save(&mut self, cfg: DaemonConfig) {
        if self.saving.is_some() || self.status.is_none() {
            self.notify("请等待本机服务就绪后重试");
            return;
        }
        self.saving = Some(cfg.clone());
        self.send(Command::SaveSettings(Box::new(cfg)));
    }

    pub fn save_clipboard_policy(&mut self, policy: ClipboardPolicyDto) {
        if self.saving_clipboard.is_some() || self.status.is_none() {
            self.notify("请等待本机服务就绪后重试");
            return;
        }
        self.saving_clipboard = Some(policy);
        self.send(Command::SaveClipboardPolicy(policy));
    }
    pub fn update_stream(&mut self, stream: StreamConfig, reconnect_if_streaming: bool) {
        if stream == self.cfg.stream || self.saving.is_some() {
            return;
        }
        let desktop_changed = stream.desktop_mode != self.cfg.stream.desktop_mode;
        let only_window_size = {
            let mut candidate = self.cfg.stream.clone();
            candidate.window_size = stream.window_size;
            candidate == stream
        };
        if desktop_changed {
            self.active_app = None;
            self.active_app_id = None;
        }
        let window_size = stream.window_size;
        let display_mode = stream.display_mode;
        let resizable = display_mode == StreamDisplayMode::Windowed;
        self.save(DaemonConfig {
            stream,
            ..self.cfg.clone()
        });
        if only_window_size
            && resizable
            && (self.active_native_stream.is_some() || win::find_stream_window().is_some())
        {
            self.control_stream_window(StreamWindowAction::Resize(window_size));
            self.reconnect_after_save = false;
            return;
        }
        self.reconnect_after_save = self.saving.is_some()
            && reconnect_if_streaming
            && self.selected.is_some()
            && self.is_native_stream_active();
    }
    pub fn update_route_policy(&mut self, policy: RoutePolicy, reconnect_if_streaming: bool) {
        if policy == self.cfg.route_policy || self.saving.is_some() {
            return;
        }
        self.save(DaemonConfig {
            route_policy: policy,
            ..self.cfg.clone()
        });
        self.reconnect_after_save = self.saving.is_some()
            && reconnect_if_streaming
            && self.selected.is_some()
            && self.is_native_stream_active();
    }
    pub fn cancel_reconnect(&mut self) {
        self.reconnect_after_save = false;
        self.reconnect_at = None;
    }
    fn poll_native_stream(&mut self, ctx: &Context) {
        if let Some((generation, dto)) = self.pending_stream_plan.take() {
            let session_id = dto.session_id.clone();
            let valid = !self.exiting
                && !self.shutting_down_all
                && !self.login.switching
                && self.logged_in()
                && generation == self.generation()
                && self.target().is_some_and(|d| {
                    d.online
                        && d.allow_control
                        && can_host_capture(d)
                        && d.device_id == dto.device_id
                });
            if !valid {
                self.send(Command::StopNativeStream(Some(session_id)));
                return;
            }
            let expired = || {
                !std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .is_ok_and(|d| d.as_millis() < u128::from(dto.expires_at_ms))
            };
            if !expired() {
                if let Some(old) = self.active_native_stream.take() {
                    let _ = old.stop_and_join(TerminationReason::Cancelled);
                }
            }
            // Joining the previous player can outlast the new plan's deadline.
            if expired() {
                self.notify("原生串流会话计划已过期，请重新连接");
                self.send(Command::StopNativeStream(Some(session_id)));
                return;
            }
            let local_dev_id = self.status.as_ref().and_then(|st| st.device_id.as_deref());
            match ActiveNativeStream::spawn(
                dto,
                &self.cfg,
                local_dev_id,
                self.ipc_addr.clone(),
                self.ipc_token.clone(),
                ctx.clone(),
            ) {
                Ok(stream) => {
                    self.clear_stream_lease();
                    self.stream_lease = Some(StreamLeaseTracker::new(stream.session_id.clone()));
                    self.active_native_stream = Some(stream);
                    ctx.request_repaint_after(Duration::from_millis(80));
                }
                Err(err) => {
                    self.notify(format!("启动原生串流失败：{err}"));
                    self.finish_native_stream(session_id);
                }
            }
        }

        let Some(mut stream) = self.active_native_stream.take() else {
            return;
        };
        match stream.poll() {
            NativeStreamPollOutcome::StillStarting => {
                self.active_native_stream = Some(stream);
                ctx.request_repaint_after(Duration::from_millis(80));
            }
            NativeStreamPollOutcome::Started => {
                let session_id = stream.session_id.clone();
                let msg = format!(
                    "原生串流已连接「{}」· 长按 {} 呼出顶部控制条",
                    stream.device_alias, stream.bar_hold_hotkey
                );
                self.active_native_stream = Some(stream);
                self.on_stream_first_frame_presented(&session_id, Instant::now());
                self.show_toast(msg);
                ctx.request_repaint_after(Duration::from_millis(120));
            }
            NativeStreamPollOutcome::Running => {
                let is_playing = stream.last_state == moondrop_player::SessionState::Playing
                    && stream.first_frame_presented;
                let is_stopping = stream.last_state == moondrop_player::SessionState::Stopping;
                self.active_native_stream = Some(stream);
                if is_stopping {
                    self.clear_stream_lease();
                } else if is_playing {
                    self.tick_stream_lease(Instant::now());
                }
                ctx.request_repaint_after(Duration::from_millis(250));
            }
            NativeStreamPollOutcome::StartFailed(err) => {
                self.notify(err);
                self.finish_native_stream(stream.session_id.clone());
            }
            NativeStreamPollOutcome::Ended(summary) => {
                if let Some(msg) =
                    native_stream::format_summary_notice(&stream.device_alias, &summary)
                {
                    self.notify(msg);
                }
                self.finish_native_stream(stream.session_id.clone());
            }
        }
    }
    fn process_reconnect(&mut self, ctx: &Context) {
        if let Some((next_try, preset, attempts)) = self.pending_window_resize {
            if self.cfg.stream.display_mode != StreamDisplayMode::Windowed {
                self.pending_window_resize = None;
            } else {
                let remaining = next_try.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    if self
                        .active_native_stream
                        .as_ref()
                        .is_some_and(|s| s.is_running())
                        || win::find_stream_window().is_some()
                    {
                        self.control_stream_window(StreamWindowAction::Resize(preset));
                        self.pending_window_resize = None;
                    } else if attempts >= 20 {
                        self.pending_window_resize = None;
                    } else {
                        let retry = Duration::from_millis(250);
                        self.pending_window_resize =
                            Some((Instant::now() + retry, preset, attempts + 1));
                        ctx.request_repaint_after(retry);
                    }
                } else {
                    ctx.request_repaint_after(remaining);
                }
            }
        }
        let logged_in = self.logged_in();
        let selected = self.selected.clone();
        let switching = self.login.switching;
        let Some(pending) = &mut self.reconnect_at else {
            return;
        };
        if selected.as_ref() != Some(&pending.target_id) || !logged_in || switching {
            self.cancel_reconnect();
            return;
        }
        const MAX_EXIT_WAIT: Duration = Duration::from_secs(6);
        const SETTLE_DELAY: Duration = Duration::from_millis(350);
        if pending.exited_at.is_none() {
            if (self.active_native_stream.is_none() && !win::is_stream_window_open())
                || pending.started_at.elapsed() >= MAX_EXIT_WAIT
            {
                pending.exited_at = Some(Instant::now());
            } else {
                ctx.request_repaint_after(Duration::from_millis(100));
                return;
            }
        }
        let settle_deadline = pending.exited_at.unwrap() + SETTLE_DELAY;
        let remaining = settle_deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            let app = self.active_app.clone();
            let app_id = self.active_app_id;
            self.connect_app_with_id(app, app_id);
        } else {
            ctx.request_repaint_after(remaining);
        }
    }
    fn poll_gamepads(&mut self) {
        let interval = if self.active_native_stream.is_some() || win::find_stream_window().is_some()
        {
            Duration::from_secs(6)
        } else {
            Duration::from_secs(2)
        };
        if self
            .gamepad_checked_at
            .is_some_and(|t| t.elapsed() < interval)
        {
            return;
        }
        self.gamepad_checked_at = Some(Instant::now());
        self.local_gamepads = win::connected_gamepad_count();
    }
    pub fn sync_push_clipboard(&mut self) {
        let Some(target) = self.target().cloned() else {
            self.notify("请先选择目标设备");
            return;
        };
        if !can_dial_peer(&target) {
            self.notify("该设备为纯主控端，不支持剪贴板同步");
            return;
        }
        let device_id = target.device_id;
        match win::get_clipboard_text() {
            Ok(text) if !text.is_empty() => {
                self.show_toast("正在同步本机剪贴板到对方…");
                self.send(Command::PushClipboard { device_id, text });
            }
            Ok(_) => self.notify("本机剪贴板为空"),
            Err(e) => self.notify(e.to_string()),
        }
    }
    pub fn sync_pull_clipboard(&mut self) {
        let Some(target) = self.target().cloned() else {
            self.notify("请先选择目标设备");
            return;
        };
        if !can_dial_peer(&target) {
            self.notify("该设备为纯主控端，不支持剪贴板同步");
            return;
        }
        self.show_toast("正在拉取对方剪贴板…");
        self.send(Command::PullClipboard(target.device_id));
    }
    pub fn trigger_power(&mut self, ctx: &Context, action: RemotePowerAction) {
        let Some(target) = self.target().cloned() else {
            self.notify("请先选择目标设备");
            return;
        };
        if !can_host_capture(&target) {
            self.notify("该设备为纯主控端，不支持远程电源控制");
            return;
        }
        let device_id = target.device_id;
        if action == RemotePowerAction::LockScreen {
            self.send(Command::RemotePower { device_id, action });
        } else {
            self.dialog = Some(Dialog::ConfirmPower(device_id, action));
            Self::show_main(ctx);
        }
    }
    pub fn confirm_power(&mut self, device_id: String, action: RemotePowerAction) {
        if action.is_reboot() {
            let name = self
                .devices
                .iter()
                .find(|d| d.device_id == device_id)
                .map(|d| d.name.clone())
                .unwrap_or_else(|| device_id.clone());
            self.reboot_watch = Some(RebootWatch {
                device_id: device_id.clone(),
                device_name: name,
                started_at: Instant::now(),
                saw_disconnect: false,
            });
            self.last_probe_at = None;
        }
        self.send(Command::RemotePower { device_id, action });
    }
    pub fn rate(&mut self, rate: Option<f64>) {
        self.save(DaemonConfig {
            max_upload_mbps: rate,
            ..self.cfg.clone()
        });
    }
    pub fn toggle_rate(&mut self) {
        let protect = Some(self.cfg.stream_protect_mbps);
        self.rate(if self.cfg.max_upload_mbps == protect {
            None
        } else {
            protect
        });
    }
    pub fn toggle_bar(&mut self) {
        if self.is_native_stream_active() || self.active_stream_telemetry().is_some() {
            let next = !self.cfg.show_dropzone;
            self.bar.manual_visible = next;
            self.save(DaemonConfig {
                show_dropzone: next,
                ..self.cfg.clone()
            });
            if !next {
                self.show_toast("悬浮条已最小化到右下角系统托盘，点击托盘图标可随时恢复");
            }
        } else if !self.cfg.show_dropzone {
            self.bar.manual_visible = true;
            self.save(DaemonConfig {
                show_dropzone: true,
                ..self.cfg.clone()
            });
        } else {
            self.bar.manual_visible = !self.bar.manual_visible;
            if self.bar.manual_visible {
                self.show_toast("已显示顶部控制栏");
            } else {
                self.show_toast("顶部控制栏已隐藏，可随时从托盘或快捷键恢复");
            }
        }
    }
    pub fn connect(&mut self, mode: ConnectMode) {
        if mode == ConnectMode::Stream {
            self.connect_app(None);
            return;
        }
        if mode == ConnectMode::Terminal {
            if self.is_being_controlled() {
                self.notify("本机正处于被控状态，暂不可控制其他主机");
                return;
            }
            let target = self.selected.clone();
            self.open_device_terminal(target);
            return;
        }
        if self.is_being_controlled() {
            self.notify("本机正处于被控状态，暂不可控制其他主机");
            return;
        }
        if let Some(target) = self.target().cloned() {
            if !can_host_capture(&target) {
                self.notify("该设备为纯主控端，不支持被远程控制");
                return;
            }
            let id = target.device_id;
            self.cancel_reconnect();
            self.show_toast("正在修复远程连接授权…");
            self.send(Command::ConnectDevice {
                generation: Default::default(),
                device_id: id,
                mode,
                force_takeover: false,
                app_name: None,
                app_id: None,
            });
        } else {
            self.notify("请先选择目标设备")
        }
    }
    pub fn connect_app(&mut self, app_name: Option<String>) {
        self.connect_app_with_id(app_name, None);
    }
    pub fn connect_app_with_id(&mut self, app_name: Option<String>, app_id: Option<u32>) {
        if self.is_being_controlled() {
            self.notify("本机正处于被控状态，暂不可控制其他主机");
            return;
        }
        if let Some(target) = self.target().cloned() {
            if !can_host_capture(&target) {
                self.notify("该设备为纯主控端，不支持被远程控制");
                return;
            }
            let id = target.device_id;
            self.cancel_reconnect();
            self.active_app = app_name.clone();
            self.active_app_id = app_id;
            let toast = match app_name.as_deref() {
                Some(name)
                    if name.eq_ignore_ascii_case("Virtual Display")
                        || name.eq_ignore_ascii_case("Virtual Desktop") =>
                {
                    "正在连接独立虚拟屏…".to_owned()
                }
                Some(name) => format!("正在启动远程应用 {name}…"),
                None => {
                    let effective_mode = self
                        .saving
                        .as_ref()
                        .map(|c| c.stream.desktop_mode)
                        .unwrap_or(self.cfg.stream.desktop_mode);
                    match effective_mode {
                        moondrop_core::config::DesktopMode::Physical => {
                            "正在连接物理桌面…".to_owned()
                        }
                        moondrop_core::config::DesktopMode::VirtualIsolated => {
                            "正在连接独立虚拟屏…".to_owned()
                        }
                        moondrop_core::config::DesktopMode::VirtualPrivacy => {
                            "正在连接防窥黑屏…".to_owned()
                        }
                    }
                }
            };
            self.show_toast(toast);
            self.send(Command::ConnectDevice {
                generation: Default::default(),
                device_id: id,
                mode: ConnectMode::Stream,
                force_takeover: false,
                app_name,
                app_id,
            });
        } else {
            self.notify("请先选择目标设备")
        }
    }
    pub fn drop_files(&mut self, paths: Vec<String>) {
        if paths.is_empty() {
            return;
        }
        let Some(target) = self.target() else {
            self.notify("请先选择目标设备");
            return;
        };
        if !can_receive_drop(target) {
            self.notify("该设备为纯主控端，不支持接收文件");
            return;
        }
        self.show_toast(format!("正在发送 {} 项文件…", paths.len()));
        self.send(Command::DropFiles {
            paths,
            target_device_id: self.selected.clone(),
        });
    }
    pub fn handle_drop(&mut self, ctx: &Context) {
        let files = ctx.input_mut(|i| std::mem::take(&mut i.raw.dropped_files));
        let paths: Vec<String> = files
            .into_iter()
            .filter_map(|f| f.path)
            .map(|p| p.display().to_string())
            .collect();
        if paths.is_empty() {
            return;
        }
        if self.page == Page::SharedDrive && self.files_tab == 0 {
            shared_drive::upload_paths(self, paths);
        } else {
            self.drop_files(paths);
        }
    }
    pub fn protected(&mut self, action: Protected) {
        if !self.unlocked && self.cfg.client_lock_pin_hash.is_some() {
            self.pin.clear();
            self.pin_error = false;
            self.dialog = Some(Dialog::Unlock(action));
            return;
        }
        match action {
            Protected::Security => {
                self.page = Page::Settings;
                self.settings.tab = 1;
            }
            Protected::Revoke(id) => self.dialog = Some(Dialog::Revoke(id)),
            Protected::Control => self.save(DaemonConfig {
                allow_control: !self.cfg.allow_control,
                ..self.cfg.clone()
            }),
        }
    }
    fn devices_updated(&mut self, devices: Vec<DeviceSummary>) {
        self.devices = devices;
        if let Some(watch) = &mut self.reboot_watch {
            if let Some(d) = self.devices.iter().find(|d| d.device_id == watch.device_id) {
                if !d.online || !d.capture_online {
                    watch.saw_disconnect = true;
                } else if watch.saw_disconnect && d.online && d.capture_online {
                    self.last_probe_at = None;
                }
            }
        }
        if self.target().is_none() {
            self.cancel_reconnect();
            self.selected = self
                .status
                .as_ref()
                .and_then(|s| s.active_target_device_id.clone())
                .filter(|id| self.devices.iter().any(|d| &d.device_id == id))
                .or_else(|| {
                    self.devices
                        .iter()
                        .find(|d| d.online && can_dial_peer(d))
                        .or_else(|| self.devices.iter().find(|d| d.online))
                        .or(self.devices.first())
                        .map(|d| d.device_id.clone())
                });
        }
    }
    pub fn route_label(&self, id: &str) -> Option<&str> {
        if self
            .active_native_stream
            .as_ref()
            .is_some_and(|st| st.device_id == id && st.mesh_route_unverified)
        {
            return Some(transfers::UNVERIFIED);
        }
        if self.transfers.iter().any(|r| {
            r.peer_device_id == id
                && transfers::active(r)
                && r.route_label
                    .as_deref()
                    .is_some_and(|label| label.starts_with("云中转"))
        }) {
            return Some("云中转应急");
        }
        self.routes.get(id).map(String::as_str)
    }
    fn probe_selection(&mut self, ctx: &Context) {
        if self
            .probe_in_flight
            .as_ref()
            .is_some_and(|(_, started)| started.elapsed() >= PROBE_IN_FLIGHT_TIMEOUT)
        {
            self.probe_in_flight = None;
        }
        let Some(dev) = self
            .target()
            .filter(|d| d.online && can_dial_peer(d))
            .cloned()
        else {
            self.probed_target = None;
            self.probed_sig = None;
            self.apps_fetched_for = None;
            return;
        };
        let id = dev.device_id.clone();
        let sig = TargetProbeSig {
            device_id: id.clone(),
            online: dev.online,
            session_state: dev.session_state,
            capture_online: dev.capture_online,
            mesh_ip: dev.mesh_ip.clone(),
            lan_addrs: dev.lan_addrs.clone(),
            ipv6_addrs: dev.ipv6_addrs.clone(),
        };
        let target_changed = self.probed_target.as_deref() != Some(id.as_str());
        let sig_changed = self.probed_sig.as_ref() != Some(&sig);
        let watching_reboot = self
            .reboot_watch
            .as_ref()
            .is_some_and(|w| w.device_id == id);
        let needs_retry =
            watching_reboot || route_needs_retry(self.routes.get(&id).map(String::as_str));
        let in_flight = self.probe_in_flight.as_ref().is_some_and(|(p, _)| p == &id);
        if in_flight {
            ctx.request_repaint_after(Duration::from_secs(1));
        } else if target_changed || sig_changed {
            self.probed_target = Some(id.clone());
            self.probed_sig = Some(sig);
            self.last_probe_at = Some(Instant::now());
            self.probe_in_flight = Some((id.clone(), Instant::now()));
            self.send(Command::ProbeDevice(id.clone()));
        } else if needs_retry {
            match self.last_probe_at {
                None => {
                    self.last_probe_at = Some(Instant::now());
                    self.probe_in_flight = Some((id.clone(), Instant::now()));
                    self.send(Command::ProbeDevice(id.clone()));
                }
                Some(last) => {
                    let elapsed = last.elapsed();
                    if elapsed >= ROUTE_RETRY_INTERVAL {
                        self.last_probe_at = Some(Instant::now());
                        self.probe_in_flight = Some((id.clone(), Instant::now()));
                        self.send(Command::ProbeDevice(id.clone()));
                    } else {
                        ctx.request_repaint_after(ROUTE_RETRY_INTERVAL.saturating_sub(elapsed));
                    }
                }
            }
        }
        if can_host_capture(&dev) && self.apps_fetched_for.as_deref() != Some(id.as_str()) {
            self.apps_fetched_for = Some(id.clone());
            self.send(Command::FetchRemoteApps(id));
        }
        if self.page == Page::SharedDrive
            && can_receive_drop(&dev)
            && self.shared.listing.is_none()
            && !self.shared.loading
        {
            shared_drive::refresh(self);
        }
    }
    fn apply_config(&mut self, cfg: DaemonConfig) {
        self.settings.refresh(&self.cfg, &cfg);
        if self.cfg.allow_cloud_relay_emergency != cfg.allow_cloud_relay_emergency
            || self.cfg.route_policy != cfg.route_policy
            || self.cfg.mesh_relays_override != cfg.mesh_relays_override
            || self.cfg.mesh_stun_udp_override != cfg.mesh_stun_udp_override
            || self.cfg.mesh_stun_tcp_override != cfg.mesh_stun_tcp_override
            || self.cfg.mesh_stun_ipv6_override != cfg.mesh_stun_ipv6_override
            || self.cfg.bypass_proxy_tun != cfg.bypass_proxy_tun
        {
            self.probed_target = None;
            self.probed_sig = None;
            self.last_probe_at = None;
            self.probe_in_flight = None;
            self.routes.clear();
        }
        if self.cfg.client_lock_pin_hash != cfg.client_lock_pin_hash {
            self.unlocked = false;
            self.dialog = None;
        }
        if self.cfg.data_dir != cfg.data_dir || self.fingerprint.is_empty() {
            self.fingerprint =
                std::fs::read_to_string(std::path::Path::new(&cfg.data_dir).join("cert.pem"))
                    .ok()
                    .and_then(|pem| moondrop_core::crypto::cert_pem_fingerprint_sha256(&pem).ok())
                    .unwrap_or_default();
        }
        self.cfg = cfg;
    }
    fn response(&mut self, reply: Reply) {
        match reply {
            Reply::Status(s) => {
                if self.status.as_ref().is_none_or(|old| {
                    old.device_id != s.device_id
                        || old.username != s.username
                        || old.logged_in != s.logged_in
                }) {
                    if self.status.is_some() {
                        self.leave_login();
                    }
                    self.unlocked = false;
                    self.dialog = None;
                    self.settings.reset();
                    self.clipboard_policy = ClipboardPolicyDto::default();
                    self.saving_clipboard = None;
                    self.cancel_reconnect();
                    self.selected = None;
                    self.probed_target = None;
                    self.probed_sig = None;
                    self.last_probe_at = None;
                    self.probe_in_flight = None;
                    self.reboot_watch = None;
                    self.apps_fetched_for = None;
                    self.devices.clear();
                    self.routes.clear();
                    self.remote_apps.clear();
                    self.terminal.clear_all();
                    self.terminal.ssh_profiles_loaded = false;
                    self.login.load(&s.settings);
                    if self.status.is_some() {
                        self.send(Command::FetchDevices);
                        self.send(Command::FetchClipboardPolicy);
                    }
                }
                if self.saving.is_none() {
                    self.apply_config(s.settings.clone())
                }
                self.status = Some(s);
                self.service_stopped = false;
                self.sync_controlled_state();
            }
            Reply::Devices(d) => self.devices_updated(d),
            Reply::Transfers(mut records) => {
                records.sort_by_key(|r| (!transfers::active(r), std::cmp::Reverse(r.started_at)));
                self.transfers = records;
            }
            Reply::Saved => {
                let reconnect = std::mem::take(&mut self.reconnect_after_save);
                if self.settings.submitted && self.saving_clipboard.is_none() {
                    self.settings.reset()
                }
                let hid_bar = self
                    .saving
                    .as_ref()
                    .is_some_and(|cfg| self.cfg.show_dropzone && !cfg.show_dropzone);
                if let Some(cfg) = self.saving.take() {
                    self.apply_config(cfg)
                }
                if let Some(auth) = self.login.after_save.take() {
                    self.send(auth)
                } else if reconnect
                    && self.logged_in()
                    && !self.login.switching
                    && self.is_native_stream_active()
                {
                    self.control_stream_window(StreamWindowAction::Close);
                    self.reconnect_at = self.selected.clone().map(|target_id| PendingReconnect {
                        started_at: Instant::now(),
                        exited_at: None,
                        target_id,
                    });
                    self.show_toast("串流设置已保存，正在等待旧串流退出后重连…")
                } else if hid_bar {
                    self.notify("顶部控制栏已隐藏，可随时从托盘或快捷键恢复")
                } else if self.saving_clipboard.is_none() {
                    self.notify("设置已保存")
                }
            }
            Reply::ClipboardPolicy(policy) => {
                let old = self.clipboard_policy;
                if self.saving_clipboard.is_none() {
                    self.settings.refresh_clipboard(old, policy);
                    self.clipboard_policy = policy;
                }
            }
            Reply::ClipboardPolicySaved(policy) => {
                let old = self.clipboard_policy;
                self.saving_clipboard = None;
                self.clipboard_policy = policy;
                self.settings.refresh_clipboard(old, policy);
                if self.saving.is_none() {
                    if self.settings.submitted {
                        self.settings.reset();
                    }
                    self.notify("设置已保存");
                }
            }
            Reply::Authenticated(_) | Reply::LoggedOut => {
                self.ipc_addr = None;
                self.ipc_token = None;
                self.leave_login();
                self.status = None;
                self.terminal.clear_all();
                self.login = Default::default();
                self.page = Page::Device;
                self.unlocked = false;
                // The bridge subscribes with the refreshed token before fetching snapshots.
            }
            Reply::Busy(generation, id, mode, app_name, app_id, result) => {
                if mode == ConnectMode::Stream && generation != self.generation() {
                    return;
                }
                self.toast = None;
                self.focus_main_requested = true;
                self.dialog = Some(Dialog::Takeover(
                    id,
                    mode,
                    app_name,
                    app_id,
                    result
                        .busy_controller_name
                        .unwrap_or_else(|| "其他设备".into()),
                ));
            }
            Reply::RemoteApps(id, info) => {
                self.remote_apps.insert(id, info);
            }
            Reply::ClipboardPulled(text) => {
                if win::set_clipboard_text(&text).is_ok() {
                    self.notify("已拉取对方剪贴板文本")
                } else {
                    self.notify("已拉取对方文本，但本机剪贴板暂不可用")
                }
            }
            Reply::PowerPolicyLoaded(device_id, policy) => {
                self.power_policies
                    .insert(device_id.clone(), policy.clone());
                if let Some(Dialog::PowerPolicy {
                    device_id: open_id,
                    draft,
                    loading,
                    error,
                    ..
                }) = &mut self.dialog
                {
                    if *open_id == device_id {
                        *draft = policy;
                        *loading = false;
                        *error = None;
                    }
                }
            }
            Reply::PowerPolicySaved(device_id, policy) => {
                self.power_policies
                    .insert(device_id.clone(), policy.clone());
                self.notify(format!("休眠策略已生效：{}", policy.summary));
                if device_id.is_none() {
                    self.send(Command::FetchStatus);
                }
            }
            Reply::SharedListed(device_id, listing) => {
                if self.shared.device_id.as_deref() == Some(device_id.as_str())
                    || self.selected.as_deref() == Some(device_id.as_str())
                {
                    self.shared.device_id = Some(device_id);
                    self.shared.current_path = listing.path.clone();
                    self.shared.listing = Some(listing);
                    self.shared.loading = false;
                }
            }
            Reply::SharedMutated(device_id, msg) => {
                self.notify(msg);
                if self.selected.as_deref() == Some(device_id.as_str()) {
                    shared_drive::refresh(self);
                }
            }
            Reply::SharedTransferStarted(res) => {
                self.notify(format!(
                    "已启动 {} 项共享空间高速传输（{}）",
                    res.transfer_ids.len(),
                    res.protocol
                ));
                self.send(Command::FetchTransfers);
            }
            Reply::Connected(generation, id, mode, result) => {
                let session = result
                    .message
                    .strip_prefix("stream:")
                    .filter(|s| !s.trim().is_empty());
                if mode == ConnectMode::Stream
                    && (generation != self.generation()
                        || self.exiting
                        || self.shutting_down_all
                        || !self.logged_in()
                        || self.login.switching
                        || self.selected.as_ref() != Some(&id))
                {
                    if let Some(session) = session {
                        self.send(Command::StopNativeStream(Some(session.to_owned())));
                    }
                    return;
                }
                if let Some(route) = result.route_used {
                    self.routes
                        .insert(id.clone(), transfers::route(&route, result.rtt_ms));
                }
                if mode == ConnectMode::Stream && result.launched {
                    if self.cfg.stream.display_mode == StreamDisplayMode::Windowed
                        && self.cfg.stream.window_size != WindowSizePreset::Auto
                    {
                        self.pending_window_resize = Some((
                            Instant::now() + Duration::from_millis(600),
                            self.cfg.stream.window_size,
                            0,
                        ));
                    }
                    let Some(session) = session else {
                        self.notify("串流服务未返回有效的会话 ID");
                        return;
                    };
                    self.claiming_session = Some((id, session.to_owned()));
                    self.send(Command::ClaimStreamPlan(
                        generation,
                        Some(session.to_owned()),
                    ));
                    self.show_toast("正在连接原生串流，等待首帧…");
                    return;
                }
                self.notify(match result.message.as_str() {
                    "paired" => "连接授权已完成",
                    m if m.starts_with("stream:") => "正在连接内置原生远程桌面",
                    m if m.starts_with("terminal:") => "已建立内置应急终端会话",
                    other => other,
                });
            }
            Reply::StreamPlan(generation, plan) => {
                if generation != self.generation() || self.exiting || self.shutting_down_all {
                    return;
                }
                let Some((device, session)) = self.claiming_session.take() else {
                    return;
                };
                match plan {
                    Some(plan) if plan.device_id == device && plan.session_id == session => {
                        self.pending_stream_plan = Some((generation, *plan));
                    }
                    _ => {
                        self.send(Command::StopNativeStream(Some(session)));
                        self.notify("原生串流会话计划已失效，请重新点击连接");
                    }
                }
            }
            Reply::StreamLeaseRenewed {
                session_id,
                first_frame_confirmed,
            } => {
                if let Some(lease) = self.stream_lease.as_mut() {
                    let _ = lease.on_ack(&session_id, first_frame_confirmed);
                }
            }
            Reply::NativeStreamStopped => {
                self.send(Command::FetchStatus);
                self.send(Command::FetchDevices);
            }
            Reply::Probed(id, results) => {
                if self
                    .probe_in_flight
                    .as_ref()
                    .is_some_and(|(pending, _)| pending == &id)
                {
                    self.probe_in_flight = None;
                }
                let best_usable = results
                    .iter()
                    .filter(|r| r.reachable && (!r.relayed || self.cfg.allow_cloud_relay_emergency))
                    .min_by_key(|r| r.relayed);
                let watching_this = self
                    .reboot_watch
                    .as_ref()
                    .is_some_and(|w| w.device_id == id);
                let label = if let Some(r) = best_usable {
                    transfers::route(&r.route_type, r.rtt_ms)
                } else if !self.cfg.allow_cloud_relay_emergency && results.iter().any(|r| r.relayed)
                {
                    transfers::RELAY_BLOCKED.into()
                } else if watching_this {
                    REBOOT_PROBING_LABEL.into()
                } else {
                    "暂无可用路由".into()
                };
                let was_unusable = route_needs_retry(self.routes.get(&id).map(String::as_str));
                self.routes.insert(id.clone(), label);
                if best_usable.is_some()
                    && was_unusable
                    && self.selected.as_deref() == Some(id.as_str())
                {
                    self.send(Command::FetchRemoteApps(id.clone()));
                }
                if let Some(watch) = &mut self.reboot_watch {
                    if watch.device_id == id {
                        if best_usable.is_none() {
                            if watch.started_at.elapsed() >= Duration::from_secs(3) {
                                watch.saw_disconnect = true;
                            }
                        } else if let Some(d) = self.devices.iter().find(|d| d.device_id == id) {
                            if d.online
                                && d.capture_online
                                && (watch.saw_disconnect
                                    || watch.started_at.elapsed() >= Duration::from_secs(20))
                            {
                                let name = if d.name.is_empty() {
                                    watch.device_name.clone()
                                } else {
                                    d.name.clone()
                                };
                                self.reboot_watch = None;
                                self.notify(format!(
                                    "主机 {name} 已重启上线（未登录界面可直接连接输入开机密码）"
                                ));
                            }
                        }
                    }
                }
            }
            Reply::Rotated(cert) => {
                self.fingerprint = cert;
                self.notify("本机 TLS 证书已重置")
            }
            Reply::Accepted(_) => self.send(Command::FetchTransfers),
            Reply::StreamWindow(_) => {}
            Reply::ShutdownComplete => {
                self.shutting_down_all = false;
                self.exiting = true;
            }
            Reply::LocalControlDisconnected => {
                self.notify("已断开当前远程控制连接");
                self.send(Command::FetchStatus);
                self.send(Command::FetchDevices);
            }
            Reply::Ipv6Repaired(report) => {
                let msg = if !report.enabled_adapters.is_empty() {
                    if !report.ipv6_addrs_after.is_empty() {
                        format!(
                            "已自动开启 {} 个物理网卡的 IPv6，并获取到 {} 个公网 IPv6 地址",
                            report.enabled_adapters.len(),
                            report.ipv6_addrs_after.len()
                        )
                    } else {
                        format!(
                            "已开启 {} 个物理网卡的 IPv6（等待路由器/光猫下发 IPv6 地址，约 10–60 秒）",
                            report.enabled_adapters.len()
                        )
                    }
                } else if !report.ipv6_addrs_after.is_empty() {
                    format!(
                        "本机物理网卡 IPv6 均已开启，当前可用 {} 个公网 IPv6 地址",
                        report.ipv6_addrs_after.len()
                    )
                } else {
                    "本机物理网卡 IPv6 已开启，但尚未获得公网 IPv6 地址（请检查路由器/光猫是否开启 IPv6）"
                        .into()
                };
                self.notify(msg);
                self.send(Command::FetchStatus);
                self.send(Command::FetchDevices);
            }
            Reply::PeerTerminalOpened(resp) => {
                self.terminal.on_peer_opened(resp);
            }
            Reply::TerminalIo {
                session_id,
                ssh,
                io,
            } => {
                self.terminal.on_terminal_io(&session_id, ssh, &io);
            }
            Reply::TerminalResized => {}
            Reply::TerminalClosed { session_id, ssh } => {
                self.terminal.on_terminal_closed(&session_id, ssh);
            }
            Reply::SshProfiles(profiles) => {
                self.terminal.ssh_profiles = profiles;
                self.terminal.ssh_profiles_loaded = true;
            }
            Reply::SshProfileSaved(dto) => {
                self.terminal.ssh_form.profile_id = Some(dto.id.clone());
                self.terminal.ssh_form.zeroize_secrets();
                if let Some(existing) = self
                    .terminal
                    .ssh_profiles
                    .iter_mut()
                    .find(|p| p.id == dto.id)
                {
                    *existing = dto;
                } else {
                    self.terminal.ssh_profiles.push(dto);
                }
                self.show_toast("SSH 配置已通过 DPAPI 加密保存");
            }
            Reply::SshProfileDeleted(id) => {
                self.terminal.ssh_profiles.retain(|p| p.id != id);
                self.show_toast("已删除 SSH 配置");
            }
            Reply::SshConnect(outcome) => {
                self.terminal.on_ssh_outcome(outcome);
            }
            Reply::Done(s) => self.notify(s),
        }
    }
    fn event(&mut self, event: IpcEvent) {
        match event {
            IpcEvent::StatusUpdated => {
                self.send(Command::FetchStatus);
                self.send(Command::FetchDevices);
                self.send(Command::FetchTransfers);
                self.send(Command::FetchClipboardPolicy);
            }
            IpcEvent::DevicesUpdated(d) => self.devices_updated(d),
            IpcEvent::TransferUpdate(r) => {
                if r.status == TransferStatus::Completed && r.direction == TransferDirection::Upload
                {
                    self.notify(format!("已发送  {}", r.display_name))
                }
                if r.status == TransferStatus::Failed {
                    self.notify(format!("传输失败  {}", r.display_name))
                }
                if let Some(entry) = self.transfers.iter_mut().find(|t| {
                    t.transfer_id == r.transfer_id
                        && t.direction == r.direction
                        && t.peer_device_id == r.peer_device_id
                }) {
                    *entry = r
                } else {
                    self.transfers.insert(0, r)
                }
            }
            IpcEvent::FileReceived {
                landed_path,
                from_device_name,
                display_name,
                auto_copy_clipboard,
            } => {
                let suffix = if auto_copy_clipboard {
                    if win::set_clipboard_text(&landed_path).is_ok() {
                        "，路径已复制"
                    } else {
                        "，剪贴板不可用"
                    }
                } else {
                    ""
                };
                self.notify(format!("收到 {from_device_name} 的 {display_name}{suffix}"));
            }
            IpcEvent::TakeoverNotice { by_device_name } => {
                self.notify(format!("会话已由 {by_device_name} 接管"))
            }
            IpcEvent::ClipboardTextReceived {
                text,
                from_device_name,
            } => {
                if win::set_clipboard_text(&text).is_ok() {
                    self.notify(format!("已同步 {from_device_name} 的剪贴板文本"))
                } else {
                    self.notify(format!("收到 {from_device_name} 的剪贴板文本，但写入失败"))
                }
            }
            IpcEvent::Notification { title, body, .. } => self.notify(format!("{title}  {body}")),
        }
    }
    fn update(&mut self, update: Update) {
        match update {
            Update::BridgeConnected { addr, token } => {
                self.ipc_addr = Some(addr);
                self.ipc_token = Some(token);
            }
            Update::Response(reply) => self.response(reply),
            Update::Event(event) => self.event(*event),
            Update::Disconnected {
                reason,
                service_stopped,
            } => {
                if self.shutting_down_all {
                    self.exiting = true;
                    return;
                }
                self.ipc_addr = None;
                self.ipc_token = None;
                self.leave_login();
                self.status = None;
                self.service_stopped = service_stopped;
                self.saving = None;
                self.saving_clipboard = None;
                self.clipboard_policy = ClipboardPolicyDto::default();
                self.probe_in_flight = None;
                self.shared.loading = false;
                self.unlocked = false;
                self.settings.reset();
                self.dialog = None;
                self.login.failed(reason);
                self.transfers.clear();
                self.terminal.clear_all();
            }
            Update::StreamLeaseError { session_id, reason } => {
                if self
                    .stream_lease
                    .as_ref()
                    .is_some_and(|l| l.session_id == session_id && !l.stopped)
                {
                    tracing::warn!(session_id, "stream lease renewal failed: {reason}");
                }
            }
            Update::Error {
                reason,
                settings,
                auth,
                terminal_poll,
                terminal_open,
            } => {
                if self.shutting_down_all {
                    self.exiting = true;
                    return;
                }
                if let Some((sid, ssh)) = terminal_poll {
                    self.terminal.on_poll_error(&sid, ssh, &reason);
                    return;
                }
                if let Some(ssh) = terminal_open {
                    self.terminal.on_open_error(ssh, reason);
                    return;
                }
                self.probe_in_flight = None;
                self.shared.loading = false;
                if let Some(Dialog::PowerPolicy { loading, error, .. }) = &mut self.dialog {
                    if *loading {
                        *loading = false;
                        *error = Some(reason.clone());
                    }
                }
                if settings {
                    self.cancel_reconnect();
                    self.saving = None;
                    self.saving_clipboard = None;
                    self.settings.submitted = false;
                }
                if auth || (settings && self.login.after_save.is_some()) {
                    self.login.failed(reason)
                } else {
                    self.notify(reason)
                }
            }
        }
    }
    pub fn show_main(ctx: &Context) {
        for command in [
            ViewportCommand::Visible(true),
            ViewportCommand::Minimized(false),
            ViewportCommand::Focus,
        ] {
            ctx.send_viewport_cmd_to(ViewportId::ROOT, command)
        }
    }
    fn close(&mut self, ctx: &Context) {
        if self.cfg.close_behavior == CloseBehavior::HideToTray {
            ctx.send_viewport_cmd(ViewportCommand::CancelClose);
            ctx.send_viewport_cmd(ViewportCommand::Visible(false));
            self.unlocked = false;
            self.settings.reset();
            self.dialog = None;
        } else {
            self.exit_ui();
        }
    }
    fn hotkey(&mut self, ctx: &Context, action: HotkeyAction) {
        if !self.logged_in() {
            Self::show_main(ctx);
            return;
        }
        match action {
            HotkeyAction::ToggleDropzone => self.toggle_bar(),
            HotkeyAction::OpenTransfers => {
                Self::show_main(ctx);
                self.page = Page::SharedDrive;
                self.files_tab = 1;
            }
            HotkeyAction::ToggleRateLimit => self.toggle_rate(),
            HotkeyAction::CancelAllTransfers => self.send(Command::CancelAllTransfers),
            HotkeyAction::OpenTerminal => {
                Self::show_main(ctx);
                let target = self.selected.clone();
                self.open_device_terminal(target);
            }
            HotkeyAction::SendRemoteCtrlAltDel => {
                if self.is_being_controlled() {
                    self.notify("本机正处于被控状态，暂不可控制其他主机");
                    return;
                }
                if let Some(target) = self.target().cloned() {
                    if !can_host_capture(&target) {
                        self.notify("该设备为纯主控端，不支持发送远程组合键");
                        return;
                    }
                    self.send(Command::SendRemoteHotkey {
                        device_id: target.device_id,
                        combo: RemoteHotkeyCombo::CtrlAltDel,
                    });
                    self.show_toast("已发送 Ctrl+Alt+Del 到远程主机");
                } else {
                    self.notify("请先选择目标设备");
                }
            }
        }
    }
}

pub struct Desktop {
    state: State,
    bridge: Bridge,
    tray: Tray,
    hotkeys: GlobalHotkeyManager,
    registered: Option<(HotkeyConfig, bool)>,
}

impl Drop for Desktop {
    fn drop(&mut self) {
        if self.state.ipc_addr.is_none() {
            if let Some((addr, token)) = self.bridge.endpoint() {
                self.state.ipc_addr = Some(addr);
                self.state.ipc_token = Some(token);
            }
        }
        self.state.exit_ui();
        self.state.terminal.clear_all();
    }
}

impl Desktop {
    pub fn new(ctx: &Context) -> anyhow::Result<Self> {
        install(ctx);
        if let Some(hwnd) = win::window("MoonDrop") {
            win::apply_dwm_rounded_corners(hwnd)
        }
        let mut state = State::default();
        state.settings.autostart = win::autostart_ui_enabled();
        state.settings.service = win::service_status();
        Ok(Self {
            state,
            bridge: Bridge::start(ctx.clone())?,
            tray: Tray::new(ctx.clone())?,
            hotkeys: GlobalHotkeyManager::start(ctx.clone())?,
            registered: None,
        })
    }
    fn actions(&mut self, ctx: &Context) {
        let s = &mut self.state;
        while let Some(event) = self.bridge.receive() {
            s.update(event)
        }
        while let Ok(action) = self.tray.events.try_recv() {
            match action {
                tray::Action::Exit => {
                    s.exit_ui();
                }
                tray::Action::ExitAll => {
                    s.dialog = Some(Dialog::ConfirmExitAll);
                    State::show_main(ctx);
                }
                tray::Action::Show => State::show_main(ctx),
                tray::Action::Dropzone => s.hotkey(ctx, HotkeyAction::ToggleDropzone),
                tray::Action::Rate => s.hotkey(ctx, HotkeyAction::ToggleRateLimit),
                tray::Action::Control => {
                    if s.status.is_some() {
                        s.protected(Protected::Control)
                    }
                    if s.dialog.is_some() || s.status.is_none() {
                        State::show_main(ctx)
                    }
                }
            }
        }
        while let Ok(event) = self.hotkeys.events.try_recv() {
            match event {
                Ok(action) if s.settings.recording.is_none() => s.hotkey(ctx, action),
                Err(reason) => s.notify(reason),
                _ => {}
            }
        }
        self.tray.sync(s.cfg.allow_control);
    }
}

impl eframe::App for Desktop {
    fn clear_color(&self, _: &Visuals) -> [f32; 4] {
        [
            0xF5 as f32 / 255.0,
            0xF4 as f32 / 255.0,
            0xFA as f32 / 255.0,
            1.0,
        ]
    }
    fn update(&mut self, ctx: &Context, _: &mut eframe::Frame) {
        self.actions(ctx);
        let s = &mut self.state;
        if std::mem::take(&mut s.focus_main_requested) {
            State::show_main(ctx);
        }
        if !s.exiting && ctx.input(|i| i.viewport().close_requested()) {
            s.close(ctx)
        }
        terminal::poll_sessions(s, ctx);
        let saving_target = s
            .selected
            .as_ref()
            .filter(|_| s.reconnect_after_save)
            .cloned();
        s.render(ctx);
        s.poll_native_stream(ctx);
        if saving_target.is_some() && saving_target != s.selected {
            s.cancel_reconnect();
        }
        if s.logged_in() && !s.login.switching {
            s.probe_selection(ctx);
            s.poll_gamepads();
        }
        if s.exiting {
            ctx.send_viewport_cmd(ViewportCommand::Close);
            return;
        }
        if s.page != Page::Settings || s.settings.tab != 2 {
            s.settings.recording = None
        }
        let enable_remote_cad =
            s.logged_in() && !s.login.switching && s.settings.recording.is_none();
        let mut bindings = s.cfg.hotkeys.clone();
        if !enable_remote_cad {
            for action in HotkeyAction::ALL {
                if let Some(slot) = action.binding(&mut bindings) {
                    *slot = None;
                }
            }
        }
        let desired = (bindings, enable_remote_cad);
        if self.registered.as_ref() != Some(&desired) {
            self.hotkeys.register(desired.0.clone(), desired.1);
            self.registered = Some(desired);
        }
        s.sync_controlled_state();
        if s.logged_in()
            && !s.login.switching
            && ((s.is_being_controlled() && !s.bar.host_hud_hidden)
                || (!s.is_being_controlled() && (s.cfg.show_dropzone || s.bar.manual_visible)))
        {
            dropzone::show(ctx, s)
        }
        s.process_reconnect(ctx);
        hud::show(ctx, s);
        for cmd in s.commands.drain(..) {
            self.bridge.send(cmd)
        }
    }
}

impl State {
    pub(crate) fn render(&mut self, ctx: &Context) {
        let login = !self.logged_in() || self.login.switching;
        TopBottomPanel::top("chrome")
            .exact_height(56.)
            .frame(
                Frame::new()
                    .fill(BG_TITLEBAR)
                    .stroke(Stroke::new(1.0_f32, BORDER_DIVIDER))
                    .inner_margin(Margin::symmetric(18, 0)),
            )
            .show(ctx, |ui| {
                let bar_rect = ui.max_rect();
                ui.horizontal_centered(|ui| {
                    // Left: Columbina Crescent Emblem + MoonDrop Wordmark
                    let (logo, _) = ui.allocate_exact_size(vec2(30., 30.), Sense::hover());
                    draw_brand_logo(ui.painter(), logo);
                    ui.add_space(2.);
                    ui.label(heading("MoonDrop", 17.5));
                    badge(ui, "空月互联 3.0", BG_KEYCAP, ACCENT_BLUE);

                    let right_reserve = if login { 78. } else { 222. };
                    let nav_w = if login { 0. } else { 408. };
                    let mid_space = (ui.available_width() - right_reserve - nav_w).max(8.);
                    let left_drag = (mid_space * 0.42).max(6.);
                    let (_, drag1) = ui.allocate_exact_size(vec2(left_drag, 52.), Sense::drag());
                    if drag1.drag_started() {
                        ctx.send_viewport_cmd(ViewportCommand::StartDrag);
                    }

                    // Center: Columbina Lunar-Arc Top Navigation (4 clean tabs including 应急终端)
                    if !login {
                        let nav_items = [
                            (
                                matches!(self.page, Page::Device | Page::All),
                                "设备",
                                draw_monitor_icon as Icon,
                                Page::Device,
                                84.,
                            ),
                            (
                                self.page == Page::Terminal,
                                "应急终端",
                                draw_terminal_icon as Icon,
                                Page::Terminal,
                                104.,
                            ),
                            (
                                matches!(self.page, Page::SharedDrive | Page::Transfers),
                                "文件空间",
                                draw_folder_icon as Icon,
                                Page::SharedDrive,
                                104.,
                            ),
                            (
                                self.page == Page::Settings,
                                "偏好设置",
                                draw_gear_icon as Icon,
                                Page::Settings,
                                104.,
                            ),
                        ];
                        for (active, label, icon, target_page, tab_w) in nav_items {
                            let (r, res) = ui.allocate_exact_size(vec2(tab_w, 38.), Sense::click());
                            let p = ui.painter();
                            if active {
                                p.rect(
                                    r,
                                    19,
                                    BG_ITEM_ACTIVE,
                                    Stroke::new(1.0_f32, ACCENT_BLUE.gamma_multiply(0.32)),
                                    StrokeKind::Inside,
                                );
                                let arc_y = bar_rect.bottom() - 2.0;
                                p.line_segment(
                                    [
                                        pos2(r.center().x - 18., arc_y),
                                        pos2(r.center().x + 4., arc_y),
                                    ],
                                    Stroke::new(2.5_f32, ACCENT_BLUE),
                                );
                                p.line_segment(
                                    [
                                        pos2(r.center().x + 4., arc_y),
                                        pos2(r.center().x + 18., arc_y),
                                    ],
                                    Stroke::new(2.5_f32, ACCENT_ROSE),
                                );
                            } else if res.hovered() {
                                p.rect_filled(r, 19, BG_ITEM_HOVER);
                            }
                            let fg = if active { ACCENT_BLUE } else { TEXT_SECONDARY };
                            icon(
                                p,
                                Rect::from_center_size(
                                    r.left_center() + vec2(20., 0.),
                                    Vec2::splat(16.),
                                ),
                                fg,
                            );
                            p.text(
                                r.left_center() + vec2(34., 0.),
                                Align2::LEFT_CENTER,
                                label,
                                if active {
                                    bold(13.5)
                                } else {
                                    FontId::proportional(13.5)
                                },
                                if active { TEXT_PRIMARY } else { TEXT_SECONDARY },
                            );
                            if res.on_hover_cursor(CursorIcon::PointingHand).clicked() {
                                self.page = target_page;
                                if target_page == Page::SharedDrive {
                                    shared_drive::refresh(self);
                                } else if target_page == Page::Settings {
                                    self.settings.service = win::service_status();
                                    if self.status.is_some() {
                                        self.send(Command::FetchClipboardPolicy);
                                    }
                                } else if target_page == Page::Terminal
                                    && !self.terminal.ssh_profiles_loaded
                                    && self.status.is_some()
                                {
                                    self.terminal.ssh_profiles_loaded = true;
                                    self.send(Command::ListSshProfiles);
                                }
                            }
                        }
                    }

                    let rest_drag = (ui.available_width() - right_reserve).max(6.);
                    let (_, drag2) = ui.allocate_exact_size(vec2(rest_drag, 52.), Sense::drag());
                    if drag2.drag_started() {
                        ctx.send_viewport_cmd(ViewportCommand::StartDrag);
                    }

                    // Right: Notifications + Unified Account/Exit Capsule + Window Controls
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if button(ui, draw_close_icon, "关闭").clicked() {
                            self.close(ctx)
                        }
                        if button(ui, draw_minimize_icon, "最小化").clicked() {
                            ctx.send_viewport_cmd(ViewportCommand::Minimized(true))
                        }
                        if login {
                            return;
                        }
                        ui.add_space(4.);
                        let uname = self
                            .status
                            .as_ref()
                            .and_then(|st| st.username.clone())
                            .filter(|u| !u.is_empty())
                            .unwrap_or_else(|| "账号".into());
                        let acct_btn = dropdown_pill(
                            ui,
                            &uname,
                            BG_SURFACE_SUBTLE,
                            TEXT_PRIMARY,
                            BORDER_SUBTLE,
                            vec2(84., 30.),
                        );
                        Popup::menu(&acct_btn).width(214.).show(|ui| {
                            if let Some(st) = &self.status {
                                ui.label(heading(st.username.clone().unwrap_or_default(), 14.5));
                                ui.colored_label(TEXT_MUTED, format!("本机：{}", st.device_name));
                                ui.separator();
                            }
                            if ui.button("切换账号").clicked() {
                                self.login.load(&self.cfg);
                                self.leave_login();
                                self.login.switching = true;
                                self.unlocked = false;
                                self.settings.reset();
                                ui.close()
                            }
                            if ui.button("退出登录").clicked() {
                                self.send(Command::Logout);
                                ui.close()
                            }
                            ui.separator();
                            if ui.button("退出界面（保持后台守护）").clicked() {
                                self.exit_ui();
                                ui.close()
                            }
                            if ui
                                .button(
                                    RichText::new("彻底退出 MoonDrop（关闭全部服务）")
                                        .color(DANGER_RED),
                                )
                                .clicked()
                            {
                                self.dialog = Some(Dialog::ConfirmExitAll);
                                ui.close()
                            }
                        });

                        let bell = button(ui, draw_bell_icon, "消息通知");
                        if self.unread {
                            ui.painter().circle_filled(
                                bell.rect.right_top() + vec2(-5., 5.),
                                3.5,
                                ACCENT_ROSE,
                            );
                        }
                        Popup::menu(&bell).width(284.).show(|ui| {
                            self.unread = false;
                            ui.label(heading("消息通知", 15.));
                            if self.notifications.is_empty() {
                                ui.colored_label(TEXT_MUTED, "暂无通知记录");
                            }
                            ScrollArea::vertical().max_height(280.).show(ui, |ui| {
                                for msg in &self.notifications {
                                    ui.separator();
                                    ui.label(msg);
                                }
                            });
                        });
                    });
                });
            });

        CentralPanel::default()
            .frame(
                Frame::new()
                    .fill(BG_WORKBENCH)
                    .inner_margin(Margin::symmetric(24, 18)),
            )
            .show(ctx, |ui| {
                if login {
                    login::page(ui, self);
                    return;
                }
                if self.dialog.is_none() {
                    self.handle_drop(ctx)
                }
                match self.page {
                    Page::Device | Page::All => devices::workbench(ui, self),
                    Page::Terminal => terminal::page(ui, self),
                    Page::SharedDrive => shared_drive::page(ui, self),
                    Page::Transfers => {
                        self.files_tab = 1;
                        shared_drive::page(ui, self)
                    }
                    Page::Settings => settings::page(ui, self),
                }
                if ctx.input(|i| !i.raw.hovered_files.is_empty()) && self.dialog.is_none() {
                    let r = ui.max_rect();
                    let p = ui.painter();
                    p.rect_filled(r, 16, Color32::from_rgba_unmultiplied(248, 246, 255, 236));
                    dashed_rounded_rect(p, r, 16., Stroke::new(2.0_f32, ACCENT_BLUE));
                    p.text(
                        r.center(),
                        Align2::CENTER_CENTER,
                        self.drop_label(),
                        bold(18.),
                        ACCENT_BLUE,
                    );
                }
            });
        login::dialog(ctx, self);
        self.main_toast(ctx);
    }
    pub fn drop_label(&self) -> String {
        self.target()
            .map(|d| {
                if !can_receive_drop(d) {
                    format!("「{}」为纯主控端，不支持接收文件", d.name)
                } else if self.page == Page::SharedDrive && self.files_tab == 0 {
                    format!("松开即可上传至「{}」共享空间", d.name)
                } else {
                    format!("松开即可快传至「{}」桌面", d.name)
                }
            })
            .unwrap_or_else(|| "请先选择目标设备".into())
    }
}
#[cfg(test)]
pub(crate) mod tests;
