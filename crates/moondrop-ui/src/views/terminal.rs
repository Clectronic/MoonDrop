//! Columbina Moon-Palace Dual-Mode Emergency Terminal & SSH View (`moondrop-terminal`).
//!
//! - **Mode A (设备应急终端 · 内置 ConPTY)**: Device picker, Shell picker (`PowerShell`/`CMD`),
//!   real-time ANSI 16/256/truecolor VT canvas powered by `moondrop_terminal::vt::VtTerminal`,
//!   interactive keyboard & multiline-safe paste, quick commands, Ctrl+C / Clear / Resize sync,
//!   and exact exit code banner.
//! - **Mode B (内置 SSH 客户端)**: Saved DPAPI profile sidebar (never showing plaintext secrets),
//!   device quick-pick or custom host/IP quick-connect form, strict TOFU / changed-host-key
//!   fingerprint confirmation modal blocking credentials until confirmed, and live VT terminal canvas.

use crate::{
    app::{can_dial_peer, can_host_terminal, is_pure_controller, State},
    icons::*,
    ipc_client::{Command, SshConnectOutcome},
    ssh_local::wipe_string,
    theme::*,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use egui::*;
use moondrop_core::protocol::{SshConnectRequest, SshProfileDto, TerminalShellKind};
use moondrop_daemon::terminal_mgr::{
    LocalTerminalOpenRequest, LocalTerminalOpenResponse, SaveSshProfileRequest, SshConnectResponse,
    TerminalIoResponse, TerminalWriteRequest,
};
use moondrop_terminal::{
    protocol::GridSize,
    ssh::Presented,
    vt::{Color as VtColor, Key as VtKey, VtTerminal},
};

// Columbina Moon-Palace Terminal Palette
const TERM_BG: Color32 = LUNAR_NIGHT_BG; // #131126 obsidian
const TERM_SURFACE: Color32 = LUNAR_NIGHT_SURFACE; // #1E1A38 mist indigo
const TERM_SURFACE_HI: Color32 = Color32::from_rgb(0x28, 0x23, 0x4A);
const TERM_BORDER: Color32 = Color32::from_rgb(0x36, 0x2F, 0x5E);
const TERM_VIOLET: Color32 = ACCENT_BLUE; // #6B5CE7 moonlit violet
const TERM_CRYO: Color32 = ACCENT_CYAN; // #43BEE8 cryo mist
const TERM_ROSE: Color32 = Color32::from_rgb(0xE8, 0x63, 0x96); // #E86396 rose coral
const TERM_FG: Color32 = Color32::from_rgb(0xEE, 0xEB, 0xFA);
const TERM_MUTED: Color32 = Color32::from_rgb(0x9C, 0x95, 0xBC);
const TERM_EMERALD: Color32 = Color32::from_rgb(0x34, 0xD3, 0x99);
const TERM_AMBER: Color32 = Color32::from_rgb(0xFB, 0xBF, 0x24);

#[derive(Default, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TerminalMode {
    #[default]
    ConPty,
    Ssh,
}

#[derive(Clone)]
pub(crate) struct HostKeyPrompt {
    pub changed: bool,
    pub presented: Presented,
    pub pending_req: SshConnectRequest,
}

pub(crate) struct LiveVtPane {
    pub session_id: String,
    pub title: String,
    pub subtitle: String,
    pub vt: VtTerminal,
    pub cols: u16,
    pub rows: u16,
    pub poll_in_flight: bool,
    pub exited: bool,
    pub exit_code: Option<u32>,
    pub input_line: String,
    pub pending_multiline_paste: Option<String>,
    pub focused: bool,
}

impl LiveVtPane {
    pub fn new(session_id: String, title: String, subtitle: String, cols: u16, rows: u16) -> Self {
        let grid = GridSize::new(cols.clamp(20, 300), rows.clamp(6, 120))
            .unwrap_or_else(|_| GridSize::new(100, 28).unwrap());
        Self {
            session_id,
            title,
            subtitle,
            vt: VtTerminal::new(grid),
            cols: grid.cols(),
            rows: grid.rows(),
            poll_in_flight: false,
            exited: false,
            exit_code: None,
            input_line: String::new(),
            pending_multiline_paste: None,
            focused: true,
        }
    }

    pub fn feed_io(&mut self, io: &TerminalIoResponse) {
        if !io.output_b64.is_empty() {
            if let Ok(raw) = STANDARD.decode(&io.output_b64) {
                self.vt.feed(&raw);
            }
        } else if !io.text.is_empty() {
            self.vt.feed(io.text.as_bytes());
        }
        if io.exited {
            self.exited = true;
            if io.exit_code.is_some() {
                self.exit_code = io.exit_code;
            }
        }
    }

    pub fn clear_screen(&mut self) {
        self.vt.feed(b"\x1b[2J\x1b[H");
    }

    pub fn resize_local(&mut self, cols: u16, rows: u16) -> bool {
        let cols = cols.clamp(40, 240);
        let rows = rows.clamp(12, 80);
        if cols == self.cols && rows == self.rows {
            return false;
        }
        if let Ok(grid) = GridSize::new(cols, rows) {
            self.vt.resize(grid);
            self.cols = cols;
            self.rows = rows;
            return true;
        }
        false
    }
}

impl Drop for LiveVtPane {
    fn drop(&mut self) {
        self.vt.reset_and_zeroize();
        wipe_string(&mut self.input_line);
        if let Some(ref mut pending) = self.pending_multiline_paste {
            wipe_string(pending);
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum SshAuthKind {
    #[default]
    Password,
    PrivateKey,
}

pub(crate) struct SshForm {
    pub profile_id: Option<String>,
    pub label: String,
    pub target_device_id: Option<String>,
    pub host: String,
    pub port: String,
    pub username: String,
    pub auth_kind: SshAuthKind,
    pub password: String,
    pub private_key_path: String,
    pub passphrase: String,
    pub save_secret: bool,
}

impl Default for SshForm {
    fn default() -> Self {
        Self {
            profile_id: None,
            label: String::new(),
            target_device_id: None,
            host: String::new(),
            port: "22".into(),
            username: "Administrator".into(),
            auth_kind: SshAuthKind::Password,
            password: String::new(),
            private_key_path: String::new(),
            passphrase: String::new(),
            save_secret: true,
        }
    }
}

impl SshForm {
    pub fn zeroize_secrets(&mut self) {
        wipe_string(&mut self.password);
        wipe_string(&mut self.passphrase);
    }

    pub fn load_profile(&mut self, p: &SshProfileDto) {
        self.profile_id = Some(p.id.clone());
        self.label = p.label.clone();
        self.target_device_id = p.target_device_id.clone();
        self.host = p.host.clone();
        self.port = p.port.to_string();
        self.username = p.username.clone();
        self.auth_kind = if p.auth_kind.eq_ignore_ascii_case("private_key") {
            SshAuthKind::PrivateKey
        } else {
            SshAuthKind::Password
        };
        // Security: never pre-populate or reveal plaintext secrets from disk!
        self.zeroize_secrets();
        self.private_key_path.clear();
    }

    pub fn parsed_port(&self) -> u16 {
        self.port
            .trim()
            .parse::<u16>()
            .ok()
            .filter(|&p| p > 0)
            .unwrap_or(22)
    }

    pub fn build_connect_request(
        &self,
        cols: u16,
        rows: u16,
        trust_host_fingerprint: Option<String>,
    ) -> SshConnectRequest {
        let host_trimmed = self.host.trim();
        SshConnectRequest {
            profile_id: self.profile_id.clone(),
            target_device_id: self.target_device_id.clone(),
            host: (!host_trimmed.is_empty()).then(|| host_trimmed.to_owned()),
            port: self.parsed_port(),
            username: self.username.trim().to_owned(),
            password: match self.auth_kind {
                SshAuthKind::Password if !self.password.is_empty() => Some(self.password.clone()),
                SshAuthKind::PrivateKey if !self.passphrase.is_empty() => {
                    Some(self.passphrase.clone())
                }
                _ => None,
            },
            private_key_path: match self.auth_kind {
                SshAuthKind::PrivateKey if !self.private_key_path.trim().is_empty() => {
                    Some(self.private_key_path.trim().to_owned())
                }
                _ => None,
            },
            cols,
            rows,
            trust_host_fingerprint,
        }
    }
}

impl Drop for SshForm {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

pub(crate) struct TerminalWorkspace {
    pub mode: TerminalMode,
    // Mode A (Peer ConPTY)
    pub peer_device_id: Option<String>,
    pub peer_shell: TerminalShellKind,
    pub peer_opening: bool,
    pub peer_session: Option<LiveVtPane>,
    // Mode B (SSH + DPAPI)
    pub ssh_profiles: Vec<SshProfileDto>,
    pub ssh_profiles_loaded: bool,
    pub ssh_form: SshForm,
    pub ssh_connecting: bool,
    pub ssh_session: Option<LiveVtPane>,
    pub host_key_prompt: Option<HostKeyPrompt>,
    pub last_pending_ssh_req: Option<SshConnectRequest>,
    pub banner_error: Option<String>,
}

impl Default for TerminalWorkspace {
    fn default() -> Self {
        Self {
            mode: TerminalMode::ConPty,
            peer_device_id: None,
            peer_shell: TerminalShellKind::PowerShell,
            peer_opening: false,
            peer_session: None,
            ssh_profiles: Vec::new(),
            ssh_profiles_loaded: false,
            ssh_form: SshForm::default(),
            ssh_connecting: false,
            ssh_session: None,
            host_key_prompt: None,
            last_pending_ssh_req: None,
            banner_error: None,
        }
    }
}

impl TerminalWorkspace {
    pub fn on_peer_opened(&mut self, resp: LocalTerminalOpenResponse) {
        self.peer_opening = false;
        self.banner_error = None;
        let shell_lbl = match resp.shell {
            TerminalShellKind::PowerShell => "PowerShell",
            TerminalShellKind::Cmd => "CMD",
        };
        let subtitle = format!(
            "{} · PID {} · {} · {}×{}",
            shell_lbl, resp.remote_pid, resp.route_used, resp.cols, resp.rows
        );
        self.peer_session = Some(LiveVtPane::new(
            resp.session_id,
            format!("{} · 内置 ConPTY", resp.peer_device_name),
            subtitle,
            resp.cols,
            resp.rows,
        ));
    }

    pub fn on_ssh_outcome(&mut self, outcome: SshConnectOutcome) {
        self.ssh_connecting = false;
        match outcome {
            SshConnectOutcome::Connected(SshConnectResponse {
                session_id,
                endpoint,
                route,
                cols,
                rows,
            }) => {
                self.banner_error = None;
                self.host_key_prompt = None;
                self.last_pending_ssh_req = None;
                let title = if !self.ssh_form.label.trim().is_empty() {
                    format!("{} ({endpoint})", self.ssh_form.label.trim())
                } else {
                    format!("SSH · {endpoint}")
                };
                self.ssh_session = Some(LiveVtPane::new(
                    session_id,
                    title,
                    format!("{} · {} · {}×{}", self.ssh_form.username, route, cols, rows),
                    cols,
                    rows,
                ));
            }
            SshConnectOutcome::UntrustedHostKey(presented) => {
                if let Some(pending_req) = self.last_pending_ssh_req.clone() {
                    self.host_key_prompt = Some(HostKeyPrompt {
                        changed: false,
                        presented: *presented,
                        pending_req,
                    });
                }
            }
            SshConnectOutcome::ChangedHostKey(presented) => {
                if let Some(pending_req) = self.last_pending_ssh_req.clone() {
                    self.host_key_prompt = Some(HostKeyPrompt {
                        changed: true,
                        presented: *presented,
                        pending_req,
                    });
                }
            }
        }
    }

    pub fn on_terminal_io(&mut self, session_id: &str, ssh: bool, io: &TerminalIoResponse) {
        let pane = if ssh {
            self.ssh_session.as_mut()
        } else {
            self.peer_session.as_mut()
        };
        if let Some(pane) = pane {
            if pane.session_id == session_id {
                pane.poll_in_flight = false;
                pane.feed_io(io);
            }
        }
    }

    pub fn on_terminal_closed(&mut self, session_id: &str, ssh: bool) {
        if ssh {
            if self
                .ssh_session
                .as_ref()
                .is_some_and(|p| p.session_id == session_id)
            {
                if let Some(mut p) = self.ssh_session.take() {
                    p.vt.reset_and_zeroize();
                }
            }
        } else if self
            .peer_session
            .as_ref()
            .is_some_and(|p| p.session_id == session_id)
        {
            if let Some(mut p) = self.peer_session.take() {
                p.vt.reset_and_zeroize();
            }
        }
    }

    pub fn on_poll_error(&mut self, session_id: &str, ssh: bool, reason: &str) {
        let pane = if ssh {
            self.ssh_session.as_mut()
        } else {
            self.peer_session.as_mut()
        };
        if let Some(pane) = pane {
            if pane.session_id == session_id {
                pane.poll_in_flight = false;
                pane.exited = true;
                self.banner_error = Some(reason.to_owned());
            }
        }
    }

    pub fn on_open_error(&mut self, ssh: bool, reason: String) {
        if ssh {
            self.ssh_connecting = false;
            self.last_pending_ssh_req = None;
            self.host_key_prompt = None;
        } else {
            self.peer_opening = false;
        }
        self.banner_error = Some(reason);
    }

    pub fn clear_all(&mut self) {
        if let Some(mut p) = self.peer_session.take() {
            p.vt.reset_and_zeroize();
        }
        if let Some(mut p) = self.ssh_session.take() {
            p.vt.reset_and_zeroize();
        }
        self.ssh_form.zeroize_secrets();
        self.last_pending_ssh_req = None;
        self.peer_opening = false;
        self.ssh_connecting = false;
        self.host_key_prompt = None;
        self.banner_error = None;
    }
}

/// Maps VT ANSI 16/256/truecolor indices into Columbina Moon-Palace harmonious colors.
pub(crate) fn vt_color_to_egui(color: VtColor, is_fg: bool, dim: bool) -> Color32 {
    let base = match color {
        VtColor::Default => {
            if is_fg {
                TERM_FG
            } else {
                TERM_BG
            }
        }
        VtColor::Rgb(r, g, b) => Color32::from_rgb(r, g, b),
        VtColor::Index(idx) => ansi_256_color(idx),
    };
    if dim {
        base.gamma_multiply(0.65)
    } else {
        base
    }
}

fn ansi_256_color(idx: u8) -> Color32 {
    // 0..16: Columbina Moon-Palace ANSI-16 palette (high legibility on #131126 obsidian)
    const ANSI16: [Color32; 16] = [
        Color32::from_rgb(0x1E, 0x1A, 0x38), // 0 black (mist indigo)
        Color32::from_rgb(0xE8, 0x63, 0x96), // 1 red (rose coral)
        Color32::from_rgb(0x34, 0xD3, 0x99), // 2 green (emerald)
        Color32::from_rgb(0xFB, 0xBF, 0x24), // 3 yellow (warm amber)
        Color32::from_rgb(0x8B, 0x7E, 0xF8), // 4 blue (moonlit violet)
        Color32::from_rgb(0xC0, 0x84, 0xFC), // 5 magenta (lavender)
        Color32::from_rgb(0x43, 0xBE, 0xE8), // 6 cyan (cryo mist)
        Color32::from_rgb(0xDC, 0xD7, 0xF4), // 7 white (pearl)
        Color32::from_rgb(0x6E, 0x67, 0x94), // 8 bright black
        Color32::from_rgb(0xFB, 0x71, 0x85), // 9 bright red
        Color32::from_rgb(0x6E, 0xE7, 0xB7), // 10 bright green
        Color32::from_rgb(0xFD, 0xE0, 0x47), // 11 bright yellow
        Color32::from_rgb(0xA7, 0x8B, 0xFA), // 12 bright blue
        Color32::from_rgb(0xF0, 0xAB, 0xFC), // 13 bright magenta
        Color32::from_rgb(0x7D, 0xD3, 0xFC), // 14 bright cyan
        Color32::from_rgb(0xFF, 0xFF, 0xFF), // 15 bright white
    ];
    if idx < 16 {
        return ANSI16[idx as usize];
    }
    if idx < 232 {
        let v = idx - 16;
        let r = v / 36;
        let g = (v % 36) / 6;
        let b = v % 6;
        let level = |c: u8| if c == 0 { 0 } else { 55 + c * 40 };
        return Color32::from_rgb(level(r), level(g), level(b));
    }
    let gray = 8 + (idx - 232) * 10;
    Color32::from_rgb(gray, gray, gray)
}

pub fn poll_sessions(s: &mut State, ctx: &Context) {
    let mut keep_polling = false;
    if let Some(pane) = s.terminal.peer_session.as_mut() {
        if !pane.exited {
            keep_polling = true;
            if !pane.poll_in_flight {
                pane.poll_in_flight = true;
                let sid = pane.session_id.clone();
                s.commands.push(Command::TerminalPoll {
                    session_id: sid,
                    wait_ms: 140,
                });
            }
        }
    }
    if let Some(pane) = s.terminal.ssh_session.as_mut() {
        if !pane.exited {
            keep_polling = true;
            if !pane.poll_in_flight {
                pane.poll_in_flight = true;
                let sid = pane.session_id.clone();
                s.commands.push(Command::SshPoll {
                    session_id: sid,
                    wait_ms: 140,
                });
            }
        }
    }
    if keep_polling {
        ctx.request_repaint_after(std::time::Duration::from_millis(60));
    }
}

pub fn page(ui: &mut Ui, s: &mut State) {
    if !s.terminal.ssh_profiles_loaded && s.status.is_some() {
        s.terminal.ssh_profiles_loaded = true;
        s.send(Command::ListSshProfiles);
    }
    if s.terminal.peer_device_id.is_none() {
        s.terminal.peer_device_id = s
            .target()
            .filter(|d| can_host_terminal(d))
            .map(|d| d.device_id.clone())
            .or_else(|| {
                s.devices
                    .iter()
                    .find(|d| d.online && can_host_terminal(d))
                    .or_else(|| s.devices.iter().find(|d| can_host_terminal(d)))
                    .map(|d| d.device_id.clone())
            })
            .or_else(|| s.selected.clone());
    }

    // Header bar with Columbina Mode Switcher pill
    ui.horizontal(|ui| {
        ui.label(heading("应急终端", 22.));
        ui.add_space(12.);
        Frame::new()
            .fill(BG_SURFACE_SUBTLE)
            .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
            .corner_radius(14)
            .inner_margin(Margin::same(3))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 4.;
                    for (mode, label) in [
                        (TerminalMode::ConPty, "设备应急终端（内置 ConPTY）"),
                        (TerminalMode::Ssh, "内置 SSH 客户端"),
                    ] {
                        let active = s.terminal.mode == mode;
                        let mut btn = Button::new(
                            RichText::new(label)
                                .font(if active {
                                    bold(13.)
                                } else {
                                    FontId::proportional(13.)
                                })
                                .color(if active { ACCENT_BLUE } else { TEXT_SECONDARY }),
                        )
                        .min_size(vec2(146., 28.))
                        .corner_radius(10);
                        btn = if active {
                            btn.fill(BG_CARD)
                                .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                        } else {
                            btn.fill(Color32::TRANSPARENT).stroke(Stroke::NONE)
                        };
                        if ui
                            .add(btn)
                            .on_hover_cursor(CursorIcon::PointingHand)
                            .clicked()
                        {
                            s.terminal.mode = mode;
                            s.terminal.banner_error = None;
                            if mode == TerminalMode::Ssh {
                                s.send(Command::ListSshProfiles);
                            }
                        }
                    }
                });
            });

        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            badge(ui, "零外部依赖 · 端到端加密", BG_KEYCAP, ACCENT_BLUE);
        });
    });

    if let Some(err) = s.terminal.banner_error.clone() {
        ui.add_space(6.);
        Frame::new()
            .fill(ACCENT_ROSE_SOFT)
            .stroke(Stroke::new(1.0_f32, ACCENT_ROSE.gamma_multiply(0.5)))
            .corner_radius(10)
            .inner_margin(Margin::symmetric(12, 7))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.colored_label(ACCENT_ROSE, err);
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if button(ui, draw_close_icon, "关闭提示").clicked() {
                            s.terminal.banner_error = None;
                        }
                    });
                });
            });
    }

    ui.add_space(10.);
    match s.terminal.mode {
        TerminalMode::ConPty => render_conpty_mode(ui, s),
        TerminalMode::Ssh => render_ssh_mode(ui, s),
    }

    // TOFU / Host Key Changed modal (strictly blocks credentials until confirmed!)
    render_host_key_modal(ui.ctx(), s);
}

fn render_conpty_mode(ui: &mut Ui, s: &mut State) {
    let devices = s.devices.clone();
    let selected_id = s
        .terminal
        .peer_device_id
        .clone()
        .or_else(|| s.selected.clone());
    let selected_dev = devices
        .iter()
        .find(|d| Some(&d.device_id) == selected_id.as_ref());
    let connected = s.terminal.peer_session.is_some();

    // Top control strip
    lunar_card(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = 10.;
            ui.label(RichText::new("目标设备").size(13.).color(TEXT_SECONDARY));
            let current_name = selected_dev
                .map(|d| d.name.as_str())
                .unwrap_or("请选择在线设备");
            ComboBox::from_id_salt("term-peer-device")
                .width(204.)
                .selected_text(current_name)
                .show_ui(ui, |ui| {
                    for d in &devices {
                        let hostable = can_host_terminal(d);
                        let suffix = if is_pure_controller(d) || !hostable {
                            "（纯主控端）"
                        } else if d.online {
                            ""
                        } else {
                            "（离线）"
                        };
                        let label = format!("{}{suffix}", d.name);
                        if ui
                            .add_enabled_ui(hostable, |ui| {
                                ui.selectable_label(
                                    s.terminal.peer_device_id.as_deref()
                                        == Some(d.device_id.as_str()),
                                    label,
                                )
                            })
                            .inner
                            .clicked()
                        {
                            s.terminal.peer_device_id = Some(d.device_id.clone());
                        }
                    }
                });
            if selected_dev.is_some_and(|d| is_pure_controller(d) || !can_host_terminal(d)) {
                badge(ui, "纯主控端", BG_KEYCAP, ACCENT_BLUE);
            }

            ui.label(RichText::new("Shell").size(13.).color(TEXT_SECONDARY));
            for (kind, label) in [
                (TerminalShellKind::PowerShell, "PowerShell"),
                (TerminalShellKind::Cmd, "CMD"),
            ] {
                let active = s.terminal.peer_shell == kind;
                let mut btn = Button::new(RichText::new(label).size(12.5).color(if active {
                    Color32::WHITE
                } else {
                    TEXT_PRIMARY
                }))
                .corner_radius(8)
                .min_size(vec2(76., 30.));
                btn = if active {
                    btn.fill(ACCENT_BLUE).stroke(Stroke::NONE)
                } else {
                    btn.fill(BG_SURFACE_SUBTLE)
                        .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                };
                if ui
                    .add_enabled(!connected, btn)
                    .on_hover_cursor(CursorIcon::PointingHand)
                    .clicked()
                {
                    s.terminal.peer_shell = kind;
                }
            }

            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if connected {
                    if ui
                        .add(
                            Button::new(
                                RichText::new("断开终端")
                                    .font(bold(13.))
                                    .color(Color32::WHITE),
                            )
                            .fill(DANGER_RED)
                            .stroke(Stroke::NONE)
                            .corner_radius(10)
                            .min_size(vec2(88., 32.)),
                        )
                        .on_hover_cursor(CursorIcon::PointingHand)
                        .clicked()
                    {
                        if let Some(mut pane) = s.terminal.peer_session.take() {
                            pane.vt.reset_and_zeroize();
                            s.send(Command::TerminalClose {
                                session_id: pane.session_id.clone(),
                            });
                        }
                    }
                } else {
                    // The local enabled flag governs incoming requests only.
                    let can_open = selected_dev.is_some_and(|d| {
                        can_host_terminal(d) && d.online && d.terminal_ready && d.allow_control
                    }) && !s.terminal.peer_opening;
                    let disabled_tip = if selected_dev.is_some_and(|d| !can_host_terminal(d)) {
                        "该设备为纯主控端，不提供应急终端服务。"
                    } else {
                        "请确认目标设备在线，并已允许远程控制和应急终端访问。"
                    };
                    let btn_label = if s.terminal.peer_opening {
                        "正在建立安全终端…"
                    } else {
                        "连接应急终端"
                    };
                    if ui
                        .add_enabled_ui(can_open, |ui| primary(ui, btn_label))
                        .inner
                        .on_disabled_hover_text(disabled_tip)
                        .clicked()
                    {
                        if let Some(dev) = selected_dev {
                            s.terminal.peer_opening = true;
                            s.terminal.banner_error = None;
                            s.send(Command::OpenPeerTerminal {
                                device_id: dev.device_id.clone(),
                                req: LocalTerminalOpenRequest {
                                    shell: Some(s.terminal.peer_shell),
                                    cols: Some(104),
                                    rows: Some(28),
                                },
                            });
                        }
                    }
                }
            });
        });
    });

    ui.add_space(10.);

    let mut pending_cmds: Vec<Command> = Vec::new();
    let mut reopen = false;
    if let Some(pane) = s.terminal.peer_session.as_mut() {
        render_vt_surface(
            ui,
            pane,
            false,
            &mut pending_cmds,
            &mut reopen,
            &[
                ("ipconfig", "ipconfig\r\n"),
                ("whoami", "whoami\r\n"),
                ("服务状态", "Get-Service MoonDrop*\r\n"),
            ],
        );
    } else {
        render_terminal_empty_stage(
            ui,
            "内置 ConPTY 应急终端就绪",
            "基于 QUIC / TLS 1.3 双向绑定与 Ed25519 一次性票据，无需开启远程桌面或安装任何外部工具，即可在毫秒级直接运维远端 PowerShell / CMD。",
            &[
                "严格非提权标准用户上下文运行（Job Object 退出即清理）",
                "完整支持 ANSI 16/256/真彩色、宽字符与交互式控制键",
                "当远端画面采集异常或需要排查网络时，可随时一键直达",
            ],
        );
    }
    for cmd in pending_cmds {
        s.send(cmd);
    }
    if reopen {
        if let Some(dev_id) = selected_id {
            s.terminal.peer_session = None;
            s.terminal.peer_opening = true;
            s.send(Command::OpenPeerTerminal {
                device_id: dev_id,
                req: LocalTerminalOpenRequest {
                    shell: Some(s.terminal.peer_shell),
                    cols: Some(104),
                    rows: Some(28),
                },
            });
        }
    }
}

fn render_ssh_mode(ui: &mut Ui, s: &mut State) {
    if !s.cfg.terminal.allow_ssh_client {
        lunar_card(ui, |ui| {
            ui.label(heading("内置 SSH 客户端已停用", 15.));
            ui.add_space(4.);
            ui.colored_label(
                TEXT_SECONDARY,
                "可在「偏好设置 → 本机与安全 → 应急终端设置」中重新启用内置 SSH 客户端。",
            );
        });
        return;
    }

    let total = ui.available_rect_before_wrap();
    let side_w = (total.width() * 0.255).clamp(218., 260.);
    let gap = 14.;
    let left_rect = Rect::from_min_size(total.min, vec2(side_w, total.height()));
    let right_rect = Rect::from_min_max(pos2(left_rect.right() + gap, total.top()), total.max);

    ui.scope_builder(UiBuilder::new().max_rect(left_rect), |ui| {
        render_ssh_profiles_sidebar(ui, s);
    });

    ui.scope_builder(UiBuilder::new().max_rect(right_rect), |ui| {
        render_ssh_workspace(ui, s);
    });
}

fn render_ssh_profiles_sidebar(ui: &mut Ui, s: &mut State) {
    Frame::new()
        .fill(BG_CARD)
        .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
        .corner_radius(16)
        .inner_margin(12)
        .show(ui, |ui| {
            ui.set_min_size(ui.available_size());
            ui.horizontal(|ui| {
                ui.label(heading("DPAPI 凭据库", 14.5));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui
                        .add(
                            Button::new(RichText::new("+ 新建").size(12.).color(ACCENT_BLUE))
                                .fill(BG_KEYCAP)
                                .stroke(Stroke::NONE)
                                .corner_radius(8),
                        )
                        .on_hover_cursor(CursorIcon::PointingHand)
                        .clicked()
                    {
                        s.terminal.ssh_form.zeroize_secrets();
                        s.terminal.ssh_form = SshForm::default();
                    }
                });
            });
            ui.colored_label(TEXT_MUTED, "凭据经 Windows DPAPI 加密，不显示明文");
            ui.add_space(6.);

            let profiles = s.terminal.ssh_profiles.clone();
            if profiles.is_empty() {
                Frame::new()
                    .fill(BG_SURFACE_SUBTLE)
                    .corner_radius(10)
                    .inner_margin(12)
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.colored_label(
                            TEXT_MUTED,
                            "暂无已保存的 SSH 配置。\n填写右侧连接信息并点击「保存配置」即可加密存档。",
                        );
                    });
                return;
            }

            ScrollArea::vertical()
                .id_salt("ssh-profiles-list")
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    ui.spacing_mut().item_spacing.y = 7.;
                    for p in &profiles {
                        let active = s.terminal.ssh_form.profile_id.as_deref() == Some(p.id.as_str());
                        Frame::new()
                            .fill(if active { BG_ITEM_ACTIVE } else { BG_SURFACE_SUBTLE })
                            .stroke(Stroke::new(
                                if active { 1.3_f32 } else { 1.0_f32 },
                                if active { ACCENT_BLUE } else { BORDER_SUBTLE },
                            ))
                            .corner_radius(12)
                            .inner_margin(Margin::symmetric(10, 8))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.horizontal(|ui| {
                                    let res = ui
                                        .add(
                                            Label::new(heading(&p.label, 13.))
                                                .truncate()
                                                .sense(Sense::click()),
                                        )
                                        .on_hover_cursor(CursorIcon::PointingHand);
                                    if res.clicked() {
                                        s.terminal.ssh_form.load_profile(p);
                                    }
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        let kind_lbl = if p.auth_kind.eq_ignore_ascii_case("private_key") {
                                            "私钥"
                                        } else {
                                            "密码"
                                        };
                                        badge(ui, kind_lbl, BG_CARD, ACCENT_BLUE);
                                    });
                                });
                                let addr = if p.host.is_empty() {
                                    format!("{}@同账号设备:{}", p.username, p.port)
                                } else {
                                    format!("{}@{}:{}", p.username, p.host, p.port)
                                };
                                ui.add(
                                    Label::new(RichText::new(addr).size(11.5).color(TEXT_SECONDARY))
                                        .truncate(),
                                );
                                ui.add_space(4.);
                                ui.horizontal(|ui| {
                                    if ui
                                        .small_button("载入")
                                        .on_hover_cursor(CursorIcon::PointingHand)
                                        .clicked()
                                    {
                                        s.terminal.ssh_form.load_profile(p);
                                    }
                                    if ui
                                        .add(
                                            Button::new(
                                                RichText::new("连接").size(11.5).color(Color32::WHITE),
                                            )
                                            .fill(ACCENT_BLUE)
                                            .stroke(Stroke::NONE)
                                            .corner_radius(6),
                                        )
                                        .on_hover_cursor(CursorIcon::PointingHand)
                                        .clicked()
                                    {
                                        s.terminal.ssh_form.load_profile(p);
                                        trigger_ssh_connect(s, None);
                                    }
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        if ui
                                            .add(
                                                Button::new(
                                                    RichText::new("删除").size(11.5).color(DANGER_RED),
                                                )
                                                .frame(false),
                                            )
                                            .on_hover_cursor(CursorIcon::PointingHand)
                                            .clicked()
                                        {
                                            if s.terminal.ssh_form.profile_id.as_deref()
                                                == Some(p.id.as_str())
                                            {
                                                s.terminal.ssh_form.profile_id = None;
                                            }
                                            s.send(Command::DeleteSshProfile(p.id.clone()));
                                        }
                                    });
                                });
                            });
                    }
                });
        });
}

fn trigger_ssh_connect(s: &mut State, trust_fp: Option<String>) {
    let req = s.terminal.ssh_form.build_connect_request(100, 26, trust_fp);
    if req.username.is_empty() {
        s.terminal.banner_error = Some("请填写 SSH 用户名".into());
        return;
    }
    if req.host.is_none() && req.target_device_id.is_none() && req.profile_id.is_none() {
        s.terminal.banner_error = Some("请选择目标设备或填写 SSH 主机地址/IP".into());
        return;
    }
    s.terminal.banner_error = None;
    s.terminal.ssh_connecting = true;
    s.terminal.ssh_form.zeroize_secrets();
    s.terminal.last_pending_ssh_req = Some(req.clone());
    s.send(Command::SshConnect(Box::new(req)));
}

fn render_ssh_workspace(ui: &mut Ui, s: &mut State) {
    let connected = s.terminal.ssh_session.is_some();

    if !connected {
        lunar_card(ui, |ui| {
            ui.spacing_mut().item_spacing.y = 7.;
            ui.horizontal(|ui| {
                ui.label(heading("快速连接 / 编辑 SSH 配置", 15.));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    badge(
                        ui,
                        "TOFU 指纹校验 · 防中间人",
                        ACCENT_CYAN_SOFT,
                        ACCENT_CYAN,
                    );
                });
            });

            // Quick device selector (optional IPv6 -> LAN -> Mesh racing)
            let devices = s.devices.clone();
            ui.horizontal(|ui| {
                ui.label(RichText::new("同账号设备").size(12.5).color(TEXT_SECONDARY));
                let dev_label = s
                    .terminal
                    .ssh_form
                    .target_device_id
                    .as_deref()
                    .and_then(|id| devices.iter().find(|d| d.device_id == id))
                    .map(|d| d.name.as_str())
                    .unwrap_or("自定义主机/IP");
                ComboBox::from_id_salt("ssh-device-pick")
                    .width(200.)
                    .selected_text(dev_label)
                    .show_ui(ui, |ui| {
                        if ui
                            .selectable_label(
                                s.terminal.ssh_form.target_device_id.is_none(),
                                "自定义主机/IP",
                            )
                            .clicked()
                        {
                            s.terminal.ssh_form.target_device_id = None;
                        }
                        for d in &devices {
                            let dialable = can_dial_peer(d);
                            let label = if dialable {
                                d.name.clone()
                            } else {
                                format!("{}（纯主控端）", d.name)
                            };
                            if ui
                                .add_enabled_ui(dialable, |ui| {
                                    ui.selectable_label(
                                        s.terminal.ssh_form.target_device_id.as_deref()
                                            == Some(d.device_id.as_str()),
                                        label,
                                    )
                                })
                                .inner
                                .clicked()
                            {
                                s.terminal.ssh_form.target_device_id = Some(d.device_id.clone());
                                if s.terminal.ssh_form.label.is_empty() {
                                    s.terminal.ssh_form.label = format!("{} SSH", d.name);
                                }
                                s.terminal.ssh_form.host.clear();
                            }
                        }
                    });
                ui.label(RichText::new("名称").size(12.5).color(TEXT_SECONDARY));
                ui.add(
                    TextEdit::singleline(&mut s.terminal.ssh_form.label)
                        .hint_text("配置名称（选填）")
                        .desired_width((ui.available_width() - 4.).max(110.)),
                );
            });

            ui.horizontal(|ui| {
                ui.label(RichText::new("主机 / IP").size(12.5).color(TEXT_SECONDARY));
                let host_edit = ui.add(
                    TextEdit::singleline(&mut s.terminal.ssh_form.host)
                        .hint_text(if s.terminal.ssh_form.target_device_id.is_some() {
                            "留空自动竞速 IPv6 → 局域网 → 内置组网"
                        } else {
                            "例如 10.126.4.4 或 [2409::1]"
                        })
                        .desired_width(220.),
                );
                if host_edit.changed() && !s.terminal.ssh_form.host.trim().is_empty() {
                    s.terminal.ssh_form.target_device_id = None;
                }
                ui.label(RichText::new("端口").size(12.5).color(TEXT_SECONDARY));
                ui.add(TextEdit::singleline(&mut s.terminal.ssh_form.port).desired_width(58.));
                ui.label(RichText::new("用户").size(12.5).color(TEXT_SECONDARY));
                ui.add(
                    TextEdit::singleline(&mut s.terminal.ssh_form.username)
                        .hint_text("root / Administrator")
                        .desired_width((ui.available_width() - 4.).max(90.)),
                );
            });

            ui.horizontal(|ui| {
                ui.label(RichText::new("认证方式").size(12.5).color(TEXT_SECONDARY));
                for (kind, lbl) in [
                    (SshAuthKind::Password, "密码认证"),
                    (SshAuthKind::PrivateKey, "私钥文件"),
                ] {
                    ui.selectable_value(&mut s.terminal.ssh_form.auth_kind, kind, lbl);
                }
                ui.add_space(10.);
                ui.checkbox(
                    &mut s.terminal.ssh_form.save_secret,
                    "加密保存凭据到本机 DPAPI",
                );
            });

            match s.terminal.ssh_form.auth_kind {
                SshAuthKind::Password => {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("登录密码").size(12.5).color(TEXT_SECONDARY));
                        ui.add(
                            TextEdit::singleline(&mut s.terminal.ssh_form.password)
                                .password(true)
                                .hint_text(if s.terminal.ssh_form.profile_id.is_some() {
                                    "留空则使用本机 DPAPI 已存密码"
                                } else {
                                    "输入 SSH 登录密码"
                                })
                                .desired_width((ui.available_width() - 4.).max(180.)),
                        );
                    });
                }
                SshAuthKind::PrivateKey => {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("私钥路径").size(12.5).color(TEXT_SECONDARY));
                        ui.add(
                            TextEdit::singleline(&mut s.terminal.ssh_form.private_key_path)
                                .hint_text(r"C:\Users\...\id_ed25519")
                                .desired_width((ui.available_width() - 180.).max(140.)),
                        );
                        if ui.button("浏览…").clicked() {
                            if let Some(p) = rfd::FileDialog::new().pick_file() {
                                s.terminal.ssh_form.private_key_path = p.display().to_string();
                            }
                        }
                        ui.add(
                            TextEdit::singleline(&mut s.terminal.ssh_form.passphrase)
                                .password(true)
                                .hint_text("密钥口令（选填）")
                                .desired_width(110.),
                        );
                    });
                }
            }

            ui.add_space(4.);
            ui.horizontal(|ui| {
                let connect_lbl = if s.terminal.ssh_connecting {
                    "正在握手 SSH…"
                } else {
                    "连接 SSH"
                };
                if ui
                    .add_enabled_ui(!s.terminal.ssh_connecting, |ui| primary(ui, connect_lbl))
                    .inner
                    .clicked()
                {
                    trigger_ssh_connect(s, None);
                }
                if subtle_pill(ui, "保存配置", vec2(96., 34.)).clicked() {
                    let f = &s.terminal.ssh_form;
                    let label = if f.label.trim().is_empty() {
                        if !f.host.trim().is_empty() {
                            format!("{}@{}", f.username.trim(), f.host.trim())
                        } else {
                            "未命名 SSH 主机".into()
                        }
                    } else {
                        f.label.trim().to_owned()
                    };
                    let auth_kind = match f.auth_kind {
                        SshAuthKind::Password => "password",
                        SshAuthKind::PrivateKey => "private_key",
                    }
                    .to_owned();
                    let req = SaveSshProfileRequest {
                        id: f.profile_id.clone(),
                        label,
                        target_device_id: f.target_device_id.clone(),
                        host: f.host.trim().to_owned(),
                        port: f.parsed_port(),
                        username: f.username.trim().to_owned(),
                        auth_kind,
                        password: (!f.password.is_empty()).then(|| f.password.clone()),
                        private_key_path: (!f.private_key_path.trim().is_empty())
                            .then(|| f.private_key_path.trim().to_owned()),
                        passphrase: (!f.passphrase.is_empty()).then(|| f.passphrase.clone()),
                        save_secret: f.save_secret,
                    };
                    s.terminal.ssh_form.zeroize_secrets();
                    s.send(Command::SaveSshProfile(req));
                }
            });
        });

        ui.add_space(10.);
        render_terminal_empty_stage(
            ui,
            "内置 SSH 客户端 · 支持 Windows OpenSSH / Linux",
            "纯 Rust `russh` 引擎，自动按 IPv6 → 局域网 → 内置组网竞速建连；首次连接弹出 SHA-256 主机指纹确认，密钥变更时严格阻断凭据发送。",
            &[
                "所有密码与私钥路径经当前 Windows 用户 SID + DPAPI 加密落盘",
                "禁用代理转发、X11 与端口转发，仅开放最小权限交互式 Shell",
            ],
        );
        return;
    }

    // Active SSH session header + VT surface
    let mut disconnect = false;
    lunar_card(ui, |ui| {
        ui.horizontal(|ui| {
            if let Some(ref pane) = s.terminal.ssh_session {
                ui.label(heading(&pane.title, 14.5));
                badge(ui, &pane.subtitle, BG_KEYCAP, ACCENT_BLUE);
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui
                    .add(
                        Button::new(
                            RichText::new("断开 SSH")
                                .font(bold(12.5))
                                .color(Color32::WHITE),
                        )
                        .fill(DANGER_RED)
                        .stroke(Stroke::NONE)
                        .corner_radius(9)
                        .min_size(vec2(82., 30.)),
                    )
                    .on_hover_cursor(CursorIcon::PointingHand)
                    .clicked()
                {
                    disconnect = true;
                }
            });
        });
    });

    if disconnect {
        if let Some(mut pane) = s.terminal.ssh_session.take() {
            pane.vt.reset_and_zeroize();
            s.send(Command::SshClose {
                session_id: pane.session_id.clone(),
            });
        }
        s.terminal.ssh_form.zeroize_secrets();
        s.terminal.last_pending_ssh_req = None;
        s.terminal.host_key_prompt = None;
        return;
    }

    ui.add_space(8.);
    let mut pending_cmds = Vec::new();
    let mut reopen = false;
    if let Some(pane) = s.terminal.ssh_session.as_mut() {
        render_vt_surface(
            ui,
            pane,
            true,
            &mut pending_cmds,
            &mut reopen,
            &[
                ("uname -a", "uname -a\n"),
                ("uptime", "uptime\n"),
                ("ip a", "ip a\n"),
            ],
        );
    }
    for cmd in pending_cmds {
        s.send(cmd);
    }
    if reopen {
        s.terminal.ssh_session = None;
        trigger_ssh_connect(s, None);
    }
}

fn render_host_key_modal(ctx: &Context, s: &mut State) {
    let Some(prompt) = s.terminal.host_key_prompt.clone() else {
        return;
    };
    let mut confirm = false;
    let mut cancel = false;
    let response = Modal::new(Id::new("ssh-tofu-host-key-modal"))
        .area(Modal::default_area(Id::new("ssh-tofu-host-key-modal")).fade_in(false))
        .frame(
            Frame::new()
                .fill(TERM_BG)
                .stroke(Stroke::new(
                    1.5_f32,
                    if prompt.changed { TERM_ROSE } else { TERM_VIOLET },
                ))
                .corner_radius(16)
                .inner_margin(22),
        )
        .show(ctx, |ui| {
            ui.set_width(470.);
            ui.horizontal(|ui| {
                let (tag, bg, fg) = if prompt.changed {
                    ("高危安全警告", Color32::from_rgb(0x42, 0x16, 0x26), TERM_ROSE)
                } else {
                    ("TOFU 主机指纹确认", TERM_SURFACE_HI, TERM_CRYO)
                };
                badge(ui, tag, bg, fg);
                ui.label(
                    RichText::new(if prompt.changed {
                        "SSH 主机密钥已发生变更！"
                    } else {
                        "首次连接 · 请核对主机指纹"
                    })
                    .font(bold(17.))
                    .color(Color32::WHITE),
                );
            });
            ui.add_space(8.);
            ui.label(
                RichText::new(if prompt.changed {
                    "检测到远端主机的公钥指纹与本机 DPAPI 记录不一致！这可能意味着中间人攻击或远端主机已重装。在您确认前，MoonDrop 已阻断所有密码与私钥发送。"
                } else {
                    "首次连接该 SSH 主机，MoonDrop 已暂停发送任何登录凭据。请确认下方 SHA-256 指纹与目标主机一致后再信任并继续。"
                })
                .size(12.5)
                .color(Color32::from_rgb(0xD8, 0xD2, 0xF0)),
            );
            ui.add_space(10.);
            Frame::new()
                .fill(TERM_SURFACE)
                .stroke(Stroke::new(1.0_f32, TERM_BORDER))
                .corner_radius(10)
                .inner_margin(12)
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.spacing_mut().item_spacing.y = 5.;
                    for (k, v) in [
                        ("目标标识", prompt.presented.device_id.as_str()),
                        ("连接端点", &prompt.presented.address.to_string()),
                        ("密钥算法", prompt.presented.algorithm.as_str()),
                    ] {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(k).size(12.).color(TERM_MUTED));
                            ui.label(
                                RichText::new(v)
                                    .font(FontId::monospace(12.5))
                                    .color(TERM_FG),
                            );
                        });
                    }
                    ui.add_space(3.);
                    ui.label(RichText::new("SHA-256 主机指纹").size(12.).color(TERM_CRYO));
                    ui.add(
                        Label::new(
                            RichText::new(&prompt.presented.fingerprint)
                                .font(FontId::monospace(12.5))
                                .color(if prompt.changed { TERM_ROSE } else { TERM_EMERALD }),
                        )
                        .wrap()
                        .selectable(true),
                    );
                });
            ui.add_space(14.);
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let accept_lbl = if prompt.changed {
                    "我已核实变更，信任并连接"
                } else {
                    "信任此指纹并继续连接"
                };
                let accept_btn = Button::new(
                    RichText::new(accept_lbl)
                        .font(bold(13.))
                        .color(Color32::WHITE),
                )
                .fill(if prompt.changed { TERM_ROSE } else { TERM_VIOLET })
                .stroke(Stroke::NONE)
                .corner_radius(10)
                .min_size(vec2(0., 34.));
                confirm = ui
                    .add(accept_btn)
                    .on_hover_cursor(CursorIcon::PointingHand)
                    .clicked();
                cancel = ui
                    .add(
                        Button::new(RichText::new("取消并中止").size(13.).color(TERM_FG))
                            .fill(TERM_SURFACE)
                            .stroke(Stroke::new(1.0_f32, TERM_BORDER))
                            .corner_radius(10)
                            .min_size(vec2(0., 34.)),
                    )
                    .on_hover_cursor(CursorIcon::PointingHand)
                    .clicked();
            });
        });

    if cancel || response.should_close() {
        s.terminal.host_key_prompt = None;
        s.terminal.last_pending_ssh_req = None;
        return;
    }
    if confirm {
        let mut next_req = prompt.pending_req;
        next_req.trust_host_fingerprint = Some(prompt.presented.fingerprint);
        s.terminal.host_key_prompt = None;
        s.terminal.ssh_connecting = true;
        s.terminal.last_pending_ssh_req = Some(next_req.clone());
        if prompt.changed {
            s.send(Command::SshConnectRetrust(Box::new(next_req)));
        } else {
            s.send(Command::SshConnect(Box::new(next_req)));
        }
    }
}

fn render_terminal_empty_stage(ui: &mut Ui, title: &str, desc: &str, bullets: &[&str]) {
    Frame::new()
        .fill(TERM_BG)
        .stroke(Stroke::new(1.0_f32, TERM_BORDER))
        .corner_radius(16)
        .inner_margin(24)
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.set_min_height((ui.available_height() - 12.).max(220.));
            ui.horizontal(|ui| {
                let (ir, _) = ui.allocate_exact_size(Vec2::splat(26.), Sense::hover());
                draw_terminal_icon(ui.painter(), ir, TERM_CRYO);
                ui.label(RichText::new(title).font(bold(17.)).color(Color32::WHITE));
            });
            ui.add_space(6.);
            ui.label(
                RichText::new(desc)
                    .size(13.)
                    .color(Color32::from_rgb(0xD2, 0xCC, 0xEC)),
            );
            ui.add_space(12.);
            for b in bullets {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("✦").size(12.).color(TERM_ROSE));
                    ui.label(
                        RichText::new(*b)
                            .font(FontId::monospace(12.5))
                            .color(TERM_CRYO),
                    );
                });
            }
        });
}

fn write_cmd(session_id: &str, ssh: bool, bytes: &[u8]) -> Command {
    let req = TerminalWriteRequest {
        data_b64: Some(STANDARD.encode(bytes)),
        text: None,
    };
    if ssh {
        Command::SshWrite {
            session_id: session_id.to_owned(),
            req,
        }
    } else {
        Command::TerminalWrite {
            session_id: session_id.to_owned(),
            req,
        }
    }
}

fn resize_cmd(session_id: &str, ssh: bool, cols: u16, rows: u16) -> Command {
    if ssh {
        Command::SshResize {
            session_id: session_id.to_owned(),
            cols,
            rows,
        }
    } else {
        Command::TerminalResize {
            session_id: session_id.to_owned(),
            cols,
            rows,
        }
    }
}

fn render_vt_surface(
    ui: &mut Ui,
    pane: &mut LiveVtPane,
    ssh: bool,
    out_cmds: &mut Vec<Command>,
    reopen: &mut bool,
    quick_cmds: &[(&str, &str)],
) {
    // Exit code banner when remote process exits
    if pane.exited {
        Frame::new()
            .fill(Color32::from_rgb(0x2A, 0x18, 0x2A))
            .stroke(Stroke::new(1.0_f32, TERM_ROSE.gamma_multiply(0.75)))
            .corner_radius(10)
            .inner_margin(Margin::symmetric(12, 7))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    let msg = match pane.exit_code {
                        Some(code) => format!("远端终端进程已退出 · 退出码 {code}"),
                        None => "远端终端会话已结束".into(),
                    };
                    ui.label(RichText::new(msg).font(bold(13.)).color(TERM_ROSE));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui
                            .add(
                                Button::new(
                                    RichText::new("重新连接").size(12.5).color(Color32::WHITE),
                                )
                                .fill(TERM_VIOLET)
                                .stroke(Stroke::NONE)
                                .corner_radius(8),
                            )
                            .on_hover_cursor(CursorIcon::PointingHand)
                            .clicked()
                        {
                            *reopen = true;
                        }
                    });
                });
            });
        ui.add_space(6.);
    }

    // Multiline paste safety confirmation banner
    if let Some(paste_text) = pane.pending_multiline_paste.clone() {
        Frame::new()
            .fill(Color32::from_rgb(0x2D, 0x22, 0x16))
            .stroke(Stroke::new(1.0_f32, TERM_AMBER))
            .corner_radius(10)
            .inner_margin(Margin::symmetric(12, 7))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    let lines = paste_text.lines().count();
                    ui.label(
                        RichText::new(format!(
                            "粘贴内容包含 {lines} 行命令，直接发送可能立即执行多条指令，是否确认粘贴？"
                        ))
                        .size(12.5)
                        .color(TERM_AMBER),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.button("取消").clicked() {
                            pane.pending_multiline_paste = None;
                        }
                        if ui
                            .add(
                                Button::new(
                                    RichText::new("确认粘贴").size(12.5).color(Color32::WHITE),
                                )
                                .fill(TERM_VIOLET)
                                .stroke(Stroke::NONE),
                            )
                            .clicked()
                        {
                            if let Some(encoded) = pane.vt.paste(&paste_text, true) {
                                out_cmds.push(write_cmd(&pane.session_id, ssh, &encoded));
                            }
                            pane.pending_multiline_paste = None;
                        }
                    });
                });
            });
        ui.add_space(6.);
    }

    // Obsidian Columbina VT Terminal Frame
    let footer_reserve = 82.;
    let canvas_h = (ui.available_height() - footer_reserve).max(200.);
    Frame::new()
        .fill(TERM_BG)
        .stroke(Stroke::new(
            1.2_f32,
            if pane.focused {
                TERM_VIOLET
            } else {
                TERM_BORDER
            },
        ))
        .corner_radius(14)
        .inner_margin(Margin::symmetric(12, 10))
        .show(ui, |ui| {
            let panel_w = ui.available_width();
            ui.set_width(panel_w);

            // Top mini status strip inside terminal frame
            ui.horizontal(|ui| {
                let (dot, _) = ui.allocate_exact_size(Vec2::splat(10.), Sense::hover());
                ui.painter().circle_filled(
                    dot.center(),
                    4.0,
                    if pane.exited { TERM_ROSE } else { TERM_EMERALD },
                );
                ui.label(RichText::new(&pane.title).font(bold(12.5)).color(TERM_FG));
                ui.label(RichText::new(&pane.subtitle).size(11.5).color(TERM_MUTED));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui
                        .add(
                            Button::new(RichText::new("清屏").size(11.5).color(TERM_FG))
                                .fill(TERM_SURFACE)
                                .stroke(Stroke::new(1.0_f32, TERM_BORDER))
                                .corner_radius(6),
                        )
                        .clicked()
                    {
                        pane.clear_screen();
                    }
                    if ui
                        .add(
                            Button::new(RichText::new("同步尺寸").size(11.5).color(TERM_CRYO))
                                .fill(TERM_SURFACE)
                                .stroke(Stroke::new(1.0_f32, TERM_BORDER))
                                .corner_radius(6),
                        )
                        .clicked()
                    {
                        let avail_w = panel_w.max(360.);
                        let cols = ((avail_w / 7.8) as u16).clamp(60, 200);
                        let rows = (((canvas_h - 46.) / 17.0) as u16).clamp(16, 60);
                        pane.resize_local(cols, rows);
                        out_cmds.push(resize_cmd(&pane.session_id, ssh, pane.cols, pane.rows));
                    }
                    if ui
                        .add(
                            Button::new(RichText::new("Ctrl+C").size(11.5).color(TERM_ROSE))
                                .fill(TERM_SURFACE)
                                .stroke(Stroke::new(1.0_f32, TERM_ROSE.gamma_multiply(0.5)))
                                .corner_radius(6),
                        )
                        .clicked()
                    {
                        let seq = pane.vt.encode_key(VtKey::CtrlC);
                        out_cmds.push(write_cmd(&pane.session_id, ssh, &seq));
                    }
                });
            });

            ui.add_space(6.);
            let (sep, _) = ui.allocate_exact_size(vec2(ui.available_width(), 1.), Sense::hover());
            ui.painter().hline(
                sep.x_range(),
                sep.center().y,
                Stroke::new(1.0_f32, TERM_BORDER),
            );
            ui.add_space(6.);

            // Interactive VT ANSI 16/256/truecolor grid canvas
            let font_size = 13.0_f32;
            let row_h = 17.0_f32;
            let (cx, cy, show_cursor) = pane.vt.cursor();
            let history_len = pane.vt.history().len();
            let active_rows = pane.vt.cells().len();

            let scroll_h = (canvas_h - 46.).max(140.);
            let canvas_resp = ScrollArea::vertical()
                .id_salt(("vt-canvas", &pane.session_id))
                .max_height(scroll_h)
                .stick_to_bottom(true)
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    ui.spacing_mut().item_spacing.y = 0.;
                    let render_row =
                        |ui: &mut Ui,
                         cells: &[moondrop_terminal::vt::Cell],
                         cursor_col: Option<usize>| {
                            let mut job = egui::text::LayoutJob::default();
                            job.wrap.max_width = f32::INFINITY;

                            // Find rightmost non-empty cell or cursor to avoid rendering excessive trailing spaces
                            let mut last_non_empty = 0usize;
                            for (idx, cell) in cells.iter().enumerate() {
                                if !cell.text.is_empty()
                                    || cell.style.bg != VtColor::Default
                                    || cell.style.inverse
                                    || cursor_col == Some(idx)
                                {
                                    last_non_empty = idx + 1;
                                }
                            }
                            let limit = last_non_empty.max(1).min(cells.len());

                            for (col, cell) in cells.iter().take(limit).enumerate() {
                                if cell.width == 0 {
                                    continue;
                                }
                                let is_cursor = cursor_col == Some(col);
                                let mut fg = vt_color_to_egui(cell.style.fg, true, cell.style.dim);
                                let mut bg = vt_color_to_egui(cell.style.bg, false, false);
                                if cell.style.inverse {
                                    std::mem::swap(&mut fg, &mut bg);
                                }
                                if is_cursor {
                                    bg = TERM_VIOLET;
                                    fg = Color32::WHITE;
                                }
                                let ch = if cell.text.is_empty() {
                                    " "
                                } else {
                                    cell.text.as_str()
                                };
                                let mut fmt = TextFormat {
                                    font_id: FontId::monospace(font_size),
                                    color: fg,
                                    background: if bg == TERM_BG {
                                        Color32::TRANSPARENT
                                    } else {
                                        bg
                                    },
                                    italics: cell.style.italic,
                                    underline: if cell.style.underline {
                                        Stroke::new(1.0_f32, fg)
                                    } else {
                                        Stroke::NONE
                                    },
                                    strikethrough: if cell.style.strike {
                                        Stroke::new(1.0_f32, fg)
                                    } else {
                                        Stroke::NONE
                                    },
                                    ..Default::default()
                                };
                                if cell.style.bold && fg == TERM_FG {
                                    fmt.color = Color32::WHITE;
                                }
                                job.append(ch, 0.0, fmt);
                            }
                            let (r, _) = ui.allocate_exact_size(
                                vec2(ui.available_width(), row_h),
                                Sense::click(),
                            );
                            let galley = ui.painter().layout_job(job);
                            ui.painter().galley(r.left_top(), galley, TERM_FG);
                        };

                    // Recent scrollback (capped for smooth 60fps painting)
                    let skip_hist = history_len.saturating_sub(240);
                    for row in pane.vt.history().iter().skip(skip_hist) {
                        render_row(ui, row, None);
                    }
                    for (y, row) in pane.vt.cells().iter().enumerate().take(active_rows) {
                        let ccol = (show_cursor && !pane.exited && y == cy).then_some(cx);
                        render_row(ui, row, ccol);
                    }
                });

            let click_rect = canvas_resp.inner_rect;
            if ui.input(|i| i.pointer.any_pressed()) {
                if let Some(pos) = ui.input(|i| i.pointer.interact_pos()) {
                    pane.focused = click_rect.contains(pos);
                }
            }

            // Capture direct keyboard input when canvas is focused and command box isn't focused
            if pane.focused && !pane.exited && !ui.ctx().wants_keyboard_input() {
                let events = ui.input(|i| i.events.clone());
                for ev in events {
                    match ev {
                        Event::Text(text) if !text.is_empty() => {
                            out_cmds.push(write_cmd(&pane.session_id, ssh, text.as_bytes()));
                        }
                        Event::Paste(text) if !text.is_empty() => {
                            if VtTerminal::multiline(&text) {
                                pane.pending_multiline_paste = Some(text);
                            } else if let Some(encoded) = pane.vt.paste(&text, false) {
                                out_cmds.push(write_cmd(&pane.session_id, ssh, &encoded));
                            }
                        }
                        Event::Key {
                            key,
                            modifiers,
                            pressed: true,
                            ..
                        } => {
                            if modifiers.ctrl && key == Key::C {
                                let seq = pane.vt.encode_key(VtKey::CtrlC);
                                out_cmds.push(write_cmd(&pane.session_id, ssh, &seq));
                            } else {
                                let mapped = match key {
                                    Key::Enter => Some(VtKey::Enter),
                                    Key::Backspace => Some(VtKey::Backspace),
                                    Key::Tab => Some(VtKey::Tab),
                                    Key::ArrowUp => Some(VtKey::Up),
                                    Key::ArrowDown => Some(VtKey::Down),
                                    Key::ArrowLeft => Some(VtKey::Left),
                                    Key::ArrowRight => Some(VtKey::Right),
                                    _ => None,
                                };
                                if let Some(k) = mapped {
                                    let seq = pane.vt.encode_key(k);
                                    out_cmds.push(write_cmd(&pane.session_id, ssh, &seq));
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
        });

    ui.add_space(8.);

    // Bottom command input + quick-command bar
    lunar_card(ui, |ui| {
        ui.horizontal(|ui| {
            let input_w = (ui.available_width() - 320.).max(160.);
            let resp = ui.add(
                TextEdit::singleline(&mut pane.input_line)
                    .font(FontId::monospace(13.))
                    .hint_text("输入命令后按 Enter 发送（也可直接点击上方终端画布实时键入）")
                    .desired_width(input_w)
                    .margin(Margin::symmetric(10, 6)),
            );
            let enter = resp.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
            if (primary(ui, "发送").clicked() || enter) && !pane.exited {
                let mut payload = std::mem::take(&mut pane.input_line);
                payload.push_str(if ssh { "\n" } else { "\r\n" });
                out_cmds.push(write_cmd(&pane.session_id, ssh, payload.as_bytes()));
                resp.request_focus();
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                for &(label, raw) in quick_cmds.iter().rev() {
                    if ui
                        .add_enabled(
                            !pane.exited,
                            Button::new(RichText::new(label).size(12.).color(ACCENT_BLUE))
                                .fill(BG_KEYCAP)
                                .stroke(Stroke::NONE)
                                .corner_radius(8),
                        )
                        .on_hover_cursor(CursorIcon::PointingHand)
                        .clicked()
                    {
                        out_cmds.push(write_cmd(&pane.session_id, ssh, raw.as_bytes()));
                    }
                }
            });
        });
    });
}

/// Populates realistic colored ANSI VT output for `--export-previews` (Mode A ConPTY).
pub(crate) fn populate_demo_conpty(ws: &mut TerminalWorkspace) {
    ws.mode = TerminalMode::ConPty;
    ws.peer_device_id = Some("studio-pc".into());
    let mut pane = LiveVtPane::new(
        "term-demo-conpty".into(),
        "主控工作站 · RTX4090 · 内置 ConPTY".into(),
        "PowerShell · PID 6412 · QUIC moondrop-terminal-v1 (IPv6 9ms) · 104×28".into(),
        104,
        28,
    );
    let sample = concat!(
        "\x1b[38;2;107;92;231m╭──────────────────────────────────────────────────────────────────────────────╮\r\n",
        "│ \x1b[1;38;2;67;190;232mMoonDrop 3.0 内置应急终端\x1b[0m  \x1b[38;2;232;99;150m✦\x1b[0m  QUIC + TLS 1.3 绑定 + Ed25519 一次性票据 │\r\n",
        "\x1b[38;2;107;92;231m╰──────────────────────────────────────────────────────────────────────────────╯\x1b[0m\r\n",
        "\x1b[36mPS C:\\Users\\Studio>\x1b[0m Get-Service MoonDrop*\r\n\r\n",
        "\x1b[1;37mStatus   Name               DisplayName\x1b[0m\r\n",
        "\x1b[90m------   ----               -----------\x1b[0m\r\n",
        "\x1b[32mRunning\x1b[0m  MoonDropService    MoonDrop 3.0 统一后台守护服务\r\n\r\n",
        "\x1b[36mPS C:\\Users\\Studio>\x1b[0m moondrop-cli status --mesh\r\n",
        "  \x1b[38;2;67;190;232m● 本地节点:\x1b[0m  主控工作站 · RTX4090  (10.126.4.4/24)\r\n",
        "  \x1b[32m● 组网链路:\x1b[0m  IPv6 直连 \x1b[1;32m9.2 ms\x1b[0m · 丢包 \x1b[32m0.0%\x1b[0m · NAT FullCone\r\n",
        "  \x1b[35m● 采集服务:\x1b[0m  HEVC 10-bit / AV1 就绪 · 虚拟屏驱动已就绪 · 144Hz\r\n",
        "  \x1b[33m● 终端权限:\x1b[0m  标准用户令牌（非提权）· Job Object 隔离有效\r\n\r\n",
        "\x1b[36mPS C:\\Users\\Studio>\x1b[0m "
    );
    pane.vt.feed(sample.as_bytes());
    ws.peer_session = Some(pane);
}

/// Populates realistic SSH + DPAPI profiles + TOFU host key confirmation preview (Mode B).
pub(crate) fn populate_demo_ssh(ws: &mut TerminalWorkspace) {
    ws.mode = TerminalMode::Ssh;
    ws.ssh_profiles_loaded = true;
    ws.ssh_profiles = vec![
        SshProfileDto {
            id: "prof-1".into(),
            label: "工作站 OpenSSH".into(),
            target_device_id: Some("studio-pc".into()),
            host: "10.126.4.4".into(),
            port: 22,
            username: "Studio".into(),
            auth_kind: "password".into(),
        },
        SshProfileDto {
            id: "prof-2".into(),
            label: "家庭 NAS · Ubuntu".into(),
            target_device_id: None,
            host: "192.168.5.20".into(),
            port: 2222,
            username: "ops".into(),
            auth_kind: "private_key".into(),
        },
        SshProfileDto {
            id: "prof-3".into(),
            label: "编译服务器".into(),
            target_device_id: None,
            host: "[2409:8a20:4210::88]".into(),
            port: 22,
            username: "builder".into(),
            auth_kind: "private_key".into(),
        },
    ];
    ws.ssh_form.load_profile(&ws.ssh_profiles[0]);
    ws.ssh_form.save_secret = true;
    let pending_req = ws.ssh_form.build_connect_request(100, 26, None);
    ws.host_key_prompt = Some(HostKeyPrompt {
        changed: false,
        presented: Presented {
            device_id: "主控工作站 · RTX4090 (studio-pc)".into(),
            address: "10.126.4.4:22".parse().unwrap(),
            fingerprint: "SHA256:9xK4mN2pQ7vR8wT1yZ3aB5cD6eF0gH2jL4mN6pQ8rS0".into(),
            algorithm: "ssh-ed25519".into(),
        },
        pending_req,
    });
}
