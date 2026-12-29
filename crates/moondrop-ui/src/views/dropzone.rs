use super::transfers;
use crate::{
    app::{can_dial_peer, can_host_capture, can_host_terminal, can_receive_drop, State},
    icons::*,
    ipc_client::Command,
    theme::*,
    win32_overlay as win,
};
use egui::*;
use moondrop_core::{
    config::{
        CaptureSystemKeys, DaemonConfig, DesktopMode, EncoderProfile, EscapeHotkeyMode,
        RoutePolicy, StreamDisplayMode, StreamPreset, WindowSizePreset,
    },
    protocol::{
        ActiveStreamTelemetry, PeerLinkTelemetry, RemoteHotkeyCombo, RemotePowerAction,
        StreamWindowAction,
    },
};
use std::time::{Duration, Instant};

// Columbina "Midnight Moon Veil" dark frosted palette (scoped strictly to the
// floating bar UI so the light main window visuals on the shared egui Context
// are never mutated).
const BAR_BG: Color32 = Color32::from_rgb(0x11, 0x10, 0x1E);
const BAR_PANEL_BG: Color32 = Color32::from_rgb(0x16, 0x14, 0x26);
const BAR_SURFACE: Color32 = Color32::from_rgb(0x20, 0x1D, 0x36);
const BAR_SURFACE_HOVER: Color32 = Color32::from_rgb(0x2A, 0x26, 0x47);
const BAR_BORDER: Color32 = Color32::from_rgb(0x38, 0x32, 0x5C);
const BAR_SEPARATOR: Color32 = Color32::from_rgb(0x34, 0x2E, 0x54);
const BAR_TEXT: Color32 = Color32::from_rgb(0xF3, 0xF1, 0xFC);
const BAR_TEXT_SOFT: Color32 = Color32::from_rgb(0xD5, 0xD0, 0xEA);
const BAR_MUTED: Color32 = Color32::from_rgb(0x9B, 0x94, 0xB8);
const BAR_ACCENT: Color32 = Color32::from_rgb(0x6F, 0xD8, 0xFF);
const BAR_ACCENT_FILL: Color32 = Color32::from_rgb(0x6C, 0x5C, 0xE7);
const BAR_ACCENT_FILL_HOVER: Color32 = Color32::from_rgb(0x5A, 0x4A, 0xD1);
const BAR_ACCENT_SUBTLE: Color32 = Color32::from_rgb(0x25, 0x1F, 0x47);
const BAR_ROSE: Color32 = Color32::from_rgb(0xE0, 0x5A, 0x8D);
const BAR_ROSE_SUBTLE: Color32 = Color32::from_rgb(0x36, 0x1B, 0x2F);
const BAR_GOOD: Color32 = Color32::from_rgb(0x22, 0xC5, 0x5E);
const BAR_GOOD_SUBTLE: Color32 = Color32::from_rgb(0x12, 0x2B, 0x22);
const BAR_WARN: Color32 = Color32::from_rgb(0xF5, 0x9E, 0x0B);
const BAR_WARN_SUBTLE: Color32 = Color32::from_rgb(0x2E, 0x23, 0x12);
const BAR_BAD: Color32 = Color32::from_rgb(0xEF, 0x44, 0x44);
const BAR_BAD_SUBTLE: Color32 = Color32::from_rgb(0x33, 0x18, 0x1E);

// Harmonious Columbina lunar pearl-violet / emerald tones for the read-only host HUD.
const HUD_BG: Color32 = Color32::from_rgb(0xF5, 0xF3, 0xFC);
const HUD_BORDER: Color32 = Color32::from_rgb(0xD8, 0xD1, 0xF2);
const HUD_CLOSE_HOVER: Color32 = Color32::from_rgb(0xE9, 0xE4, 0xFA);
const HUD_TEXT: Color32 = Color32::from_rgb(0x21, 0x1D, 0x38);
const HUD_MUTED: Color32 = Color32::from_rgb(0x61, 0x5A, 0x82);
const HUD_CHIP_BG: Color32 = Color32::from_rgb(0xEC, 0xE8, 0xF8);
const HUD_ACCENT_BG: Color32 = Color32::from_rgb(0xE8, 0xE3, 0xFC);
const HUD_ACCENT_FG: Color32 = Color32::from_rgb(0x5A, 0x4A, 0xD1);
const HUD_EMERALD_BG: Color32 = Color32::from_rgb(0xDE, 0xF7, 0xEC);
const HUD_EMERALD_FG: Color32 = Color32::from_rgb(0x0D, 0x8A, 0x5F);

#[derive(Clone, Copy, PartialEq, Eq)]
enum BarPanel {
    Drop,
    Quality,
    Window,
    Hotkeys,
    Route,
    Menu,
}

#[derive(Default)]
pub(crate) struct Bar {
    panel: Option<BarPanel>,
    collapsed: bool,
    hovered: bool,
    last_active: Option<Instant>,
    pub host_hud_hidden: bool,
    pub manual_visible: bool,
    was_being_controlled: bool,
    was_streaming_active: bool,
    was_shown: bool,
    was_host_hud_shown: bool,
}

impl Bar {
    pub fn sync_controlled(&mut self, controlled: bool) {
        if controlled && !self.was_being_controlled {
            self.host_hud_hidden = false;
        }
        self.was_being_controlled = controlled;
    }

    #[allow(dead_code)]
    pub fn is_collapsed(&self) -> bool {
        self.collapsed
    }

    #[allow(dead_code)]
    pub fn set_collapsed(&mut self, collapsed: bool) {
        self.collapsed = collapsed;
        if collapsed {
            self.panel = None;
        } else {
            self.last_active = Some(Instant::now());
        }
    }

    fn toggle(&mut self, panel: BarPanel) {
        self.panel = (self.panel != Some(panel)).then_some(panel);
        self.last_active = Some(Instant::now());
    }

    fn collapse(&mut self) {
        self.set_collapsed(true);
    }

    fn expand(&mut self) {
        self.set_collapsed(false);
    }

    fn visible_panel(&self) -> Option<BarPanel> {
        if self.hovered {
            Some(BarPanel::Drop)
        } else {
            self.panel
        }
    }
}

struct LiveMetrics {
    device_name: String,
    status_color: Color32,
    fps_str: String,
    bitrate_str: String,
    video_spec: String,
    route_pill_text: String,
    route_color: Color32,
    route_bg: Color32,
    route_border: Color32,
    rtt_str: String,
    loss_pct: Option<f32>,
    loss_str: String,
    loss_color: Color32,
    loss_bg: Color32,
    relayed: bool,
    route_blocked: bool,
    encoder_profile: EncoderProfile,
    nat_type: Option<String>,
    live_stream: bool,
}

fn short_res_label(resolution: &str) -> String {
    let trimmed = resolution.trim();
    if trimmed.starts_with("3840") || trimmed.eq_ignore_ascii_case("4K") {
        "4K".into()
    } else if trimmed.starts_with("2560") || trimmed.eq_ignore_ascii_case("2K") {
        "2K".into()
    } else if trimmed.starts_with("1920") || trimmed.eq_ignore_ascii_case("1080P") {
        "1080P".into()
    } else if trimmed.starts_with("1280") || trimmed.eq_ignore_ascii_case("720P") {
        "720P".into()
    } else if trimmed.is_empty() {
        "1080P".into()
    } else {
        trimmed.to_owned()
    }
}

fn format_bitrate(bitrate_kbps: u32) -> String {
    if bitrate_kbps >= 1000 && bitrate_kbps.is_multiple_of(1000) {
        format!("{}M", bitrate_kbps / 1000)
    } else if bitrate_kbps >= 1000 {
        format!("{:.1}M", bitrate_kbps as f32 / 1000.0)
    } else {
        format!("{bitrate_kbps}K")
    }
}

fn parse_route_rtt_ms(route: Option<&str>) -> Option<u64> {
    let (_, tail) = route?.split_once(" · ")?;
    tail.trim().strip_suffix("ms")?.trim().parse::<u64>().ok()
}

fn compact_route_kind(raw: &str) -> (&'static str, Color32, Color32) {
    let head = raw.split(" · ").next().unwrap_or(raw).trim();
    if head.starts_with(transfers::RELAY_BLOCKED) {
        ("中转拦截", BAR_BAD, BAR_BAD_SUBTLE)
    } else if head.starts_with("云中转") || head.eq_ignore_ascii_case("relay") {
        ("中转", BAR_WARN, BAR_WARN_SUBTLE)
    } else if head == "LAN" || head == "局域网" {
        ("局域网", BAR_GOOD, BAR_GOOD_SUBTLE)
    } else if head == "IPv6" || head == "IPv6直连" {
        ("IPv6", BAR_ACCENT, BAR_ACCENT_SUBTLE)
    } else if head == "P2P直连"
        || head == "P2P组网"
        || head == "内置组网"
        || head == "Mesh"
        || head == "P2P"
    {
        ("内置组网", BAR_GOOD, BAR_GOOD_SUBTLE)
    } else {
        ("待测速", BAR_MUTED, BAR_SURFACE)
    }
}

fn resolve_live_metrics(s: &State) -> LiveMetrics {
    let stream_tel: Option<&ActiveStreamTelemetry> = s.active_stream_telemetry();
    let peer_tel: Option<&PeerLinkTelemetry> = s.target_peer_telemetry();
    let target = s.target();
    let probe_route = target
        .filter(|d| d.online)
        .and_then(|d| s.route_label(&d.device_id));

    let device_name = stream_tel
        .map(|t| t.target_device_name.as_str())
        .filter(|n| !n.is_empty())
        .or_else(|| target.map(|d| d.name.as_str()))
        .unwrap_or("未选择设备")
        .to_owned();

    let (status_color, online_label) =
        target.map_or((BAR_MUTED, "离线"), |d| status(d.online, d.session_state));

    let unverified = s
        .active_native_stream
        .as_ref()
        .is_some_and(|st| st.mesh_route_unverified)
        || stream_tel
            .map(|t| t.route_label.as_str())
            .or(probe_route)
            .and_then(transfers::warning)
            == Some(transfers::UNVERIFIED);
    let relayed = unverified
        || stream_tel.map_or_else(
            || {
                peer_tel.is_some_and(|p| p.relayed)
                    || probe_route.is_some_and(|r| r.starts_with("云中转"))
            },
            |t| t.relayed,
        );
    let route_blocked = !relayed
        && probe_route
            .and_then(transfers::warning)
            .is_some_and(|w| w == transfers::RELAY_BLOCKED);

    let is_lan = stream_tel.map_or_else(
        || probe_route.is_some_and(|r| r.starts_with("局域网") || r.starts_with("LAN")),
        |t| t.is_lan,
    );

    let rtt_ms = stream_tel
        .and_then(|t| t.rtt_ms)
        .or_else(|| parse_route_rtt_ms(probe_route))
        .or_else(|| {
            peer_tel
                .and_then(|p| p.lat_ms)
                .filter(|v| v.is_finite() && *v >= 0.0)
                .map(|v| v.round() as u64)
        });
    let rtt_str = rtt_ms.map_or_else(|| "--".to_owned(), |ms| format!("{ms}ms"));

    let (route_kind, mut route_color, mut route_bg) = if route_blocked {
        ("中转已拦截", BAR_BAD, BAR_BAD_SUBTLE)
    } else if let Some(t) = stream_tel.filter(|t| !t.route_label.is_empty()) {
        compact_route_kind(&t.route_label)
    } else if let Some(r) = probe_route {
        compact_route_kind(r)
    } else if target.is_some_and(|d| !d.online) {
        (online_label, BAR_MUTED, BAR_SURFACE)
    } else {
        (s.cfg.route_policy.short_label(), BAR_MUTED, BAR_SURFACE)
    };

    if relayed && !route_blocked {
        route_color = BAR_WARN;
        route_bg = BAR_WARN_SUBTLE;
    }

    let route_pill_text = if unverified {
        transfers::UNVERIFIED.to_owned()
    } else if route_blocked {
        route_kind.to_owned()
    } else if let Some(ms) = rtt_ms {
        let display_kind = if relayed { "中转" } else { route_kind };
        format!("{display_kind} · {ms}ms")
    } else if relayed {
        "中转 · --".to_owned()
    } else {
        route_kind.to_owned()
    };

    let route_border = if route_color == BAR_MUTED {
        BAR_BORDER
    } else {
        route_color.gamma_multiply(0.45)
    };

    let loss_pct = stream_tel
        .and_then(|t| t.loss_pct)
        .or_else(|| peer_tel.and_then(|p| p.loss_pct))
        .filter(|v| v.is_finite() && *v >= 0.0);

    let loss_str = match loss_pct {
        Some(loss) if loss < 0.05 => "丢包0%".to_owned(),
        Some(loss) => format!("丢包{loss:.1}%"),
        None => "丢包--".to_owned(),
    };
    let (loss_color, loss_bg) = match loss_pct {
        Some(loss) if loss < 1.0 => (BAR_GOOD, BAR_GOOD_SUBTLE),
        Some(loss) if loss < 3.0 => (BAR_WARN, BAR_WARN_SUBTLE),
        Some(_) => (BAR_BAD, BAR_BAD_SUBTLE),
        None => (BAR_MUTED, BAR_SURFACE),
    };

    let res_label = stream_tel
        .map(|t| t.resolution.as_str())
        .filter(|r| !r.is_empty())
        .map(short_res_label)
        .unwrap_or_else(|| short_res_label(s.cfg.stream.preset.resolution()));
    let fps = stream_tel
        .map(|t| t.fps)
        .filter(|&f| f > 0)
        .unwrap_or_else(|| s.cfg.stream.preset.fps());
    let bitrate_kbps = stream_tel
        .map(|t| t.bitrate_kbps)
        .filter(|&b| b > 0)
        .unwrap_or_else(|| {
            s.cfg
                .stream
                .bitrate_kbps
                .unwrap_or_else(|| s.cfg.stream.preset.auto_bitrate_kbps(is_lan))
        });

    let fps_str = format!("{fps}fps");
    let bitrate_str = format_bitrate(bitrate_kbps);
    let video_spec = format!("{res_label} · {fps_str} · {bitrate_str}");
    let encoder_profile = stream_tel.map_or(s.cfg.stream.encoder_profile, |t| t.encoder_profile);
    let nat_type = peer_tel.and_then(|p| p.nat_type.clone());

    LiveMetrics {
        device_name,
        status_color: if stream_tel.is_some() {
            BAR_GOOD
        } else {
            status_color
        },
        fps_str,
        bitrate_str,
        video_spec,
        route_pill_text,
        route_color,
        route_bg,
        route_border,
        rtt_str,
        loss_pct,
        loss_str,
        loss_color,
        loss_bg,
        relayed,
        route_blocked,
        encoder_profile,
        nat_type,
        live_stream: stream_tel.is_some(),
    }
}

fn display_mode_short_label(mode: StreamDisplayMode) -> &'static str {
    match mode {
        StreamDisplayMode::Borderless => "无边框",
        StreamDisplayMode::Windowed => "窗口化",
        StreamDisplayMode::Fullscreen => "全屏",
    }
}

fn apply_dark_style(style: &mut Style) {
    let mut v = Visuals::dark();
    v.panel_fill = BAR_BG;
    v.window_fill = BAR_PANEL_BG;
    v.extreme_bg_color = BAR_BG;
    v.faint_bg_color = BAR_SURFACE;
    v.selection.bg_fill = BAR_ACCENT_FILL;
    v.selection.stroke = Stroke::new(1_f32, BAR_ACCENT);
    v.hyperlink_color = BAR_ACCENT;
    v.window_stroke = Stroke::new(1_f32, BAR_BORDER);
    v.window_corner_radius = 10.into();
    v.menu_corner_radius = 8.into();
    v.interact_cursor = Some(CursorIcon::PointingHand);
    for w in [
        &mut v.widgets.noninteractive,
        &mut v.widgets.inactive,
        &mut v.widgets.hovered,
        &mut v.widgets.active,
        &mut v.widgets.open,
    ] {
        w.corner_radius = 8.into();
        w.bg_stroke = Stroke::new(1_f32, BAR_BORDER);
        w.fg_stroke = Stroke::new(1_f32, BAR_TEXT);
        w.weak_bg_fill = BAR_SURFACE;
        w.bg_fill = BAR_SURFACE;
        w.expansion = 0.;
    }
    v.widgets.noninteractive.bg_fill = BAR_PANEL_BG;
    v.widgets.noninteractive.weak_bg_fill = BAR_PANEL_BG;
    v.widgets.noninteractive.bg_stroke = Stroke::new(1_f32, BAR_SEPARATOR);
    v.widgets.noninteractive.fg_stroke = Stroke::new(1_f32, BAR_TEXT);
    v.widgets.hovered.weak_bg_fill = BAR_SURFACE_HOVER;
    v.widgets.hovered.bg_fill = BAR_SURFACE_HOVER;
    v.widgets.hovered.bg_stroke = Stroke::new(1_f32, BAR_ACCENT);
    v.widgets.active.weak_bg_fill = BAR_ACCENT_SUBTLE;
    v.widgets.active.bg_fill = BAR_ACCENT_FILL;
    v.widgets.active.bg_stroke = Stroke::new(1_f32, BAR_ACCENT);
    style.visuals = v;
}

fn dark_heading(text: impl Into<String>, size: f32) -> RichText {
    RichText::new(text).font(bold(size)).color(BAR_TEXT)
}

fn dark_icon_button(
    ui: &mut Ui,
    icon: Icon,
    hint: &str,
    hover_fg: Color32,
    hover_bg: Color32,
) -> Response {
    let (r, res) = ui.allocate_exact_size(vec2(26., 26.), Sense::click());
    if res.hovered() {
        ui.painter().rect_filled(r, 6, hover_bg);
    }
    icon(
        ui.painter(),
        r.shrink(5.),
        if res.hovered() { hover_fg } else { BAR_MUTED },
    );
    res.on_hover_cursor(CursorIcon::PointingHand)
        .on_hover_text(hint)
}

fn dark_pill_button(
    ui: &mut Ui,
    label: &str,
    bg: Color32,
    fg: Color32,
    border: Color32,
    with_chevron: bool,
) -> Response {
    let galley = ui
        .painter()
        .layout_no_wrap(label.to_owned(), FontId::proportional(11.5), fg);
    let extra = if with_chevron { 28. } else { 18. };
    let (r, res) = ui.allocate_exact_size(vec2(galley.size().x + extra, 26.), Sense::click());
    let fill = if res.hovered() {
        Color32::from_rgb(
            bg.r().saturating_add(14),
            bg.g().saturating_add(16),
            bg.b().saturating_add(20),
        )
    } else {
        bg
    };
    let stroke_color = if res.hovered() { fg } else { border };
    ui.painter().rect(
        r,
        13,
        fill,
        Stroke::new(1_f32, stroke_color),
        StrokeKind::Inside,
    );
    let text_x = r.left() + 9.;
    ui.painter().galley(
        pos2(text_x, r.center().y - galley.size().y / 2.),
        galley,
        fg,
    );
    if with_chevron {
        let chev =
            Rect::from_center_size(pos2(r.right() - 10., r.center().y + 0.5), Vec2::splat(10.));
        draw_chevron_icon(ui.painter(), chev, fg);
    }
    res.on_hover_cursor(CursorIcon::PointingHand)
}

fn dark_pill_badge(ui: &mut Ui, label: &str, bg: Color32, fg: Color32) -> Response {
    let galley = ui
        .painter()
        .layout_no_wrap(label.to_owned(), FontId::proportional(11.5), fg);
    let (r, res) = ui.allocate_exact_size(vec2(galley.size().x + 14., 24.), Sense::hover());
    ui.painter().rect(
        r,
        12,
        bg,
        Stroke::new(
            1_f32,
            if fg == BAR_MUTED {
                BAR_BORDER
            } else {
                fg.gamma_multiply(0.35)
            },
        ),
        StrokeKind::Inside,
    );
    ui.painter()
        .galley(r.center() - galley.size() * 0.5, galley, fg);
    res
}

fn dark_toggle(ui: &mut Ui, value: &mut bool) -> Response {
    let (r, mut res) = ui.allocate_exact_size(vec2(62., 26.), Sense::click());
    if res.clicked() {
        *value = !*value;
        res.mark_changed();
    }
    let t = ui.ctx().animate_bool(res.id, *value);
    let pill = Rect::from_center_size(r.right_center() - vec2(18., 0.), vec2(34., 18.));
    let p = ui.painter();
    p.text(
        r.left_center(),
        Align2::LEFT_CENTER,
        if *value { "开" } else { "关" },
        FontId::proportional(12.),
        if *value { BAR_ACCENT } else { BAR_MUTED },
    );
    p.rect(
        pill,
        9,
        if *value { BAR_ACCENT_FILL } else { BAR_SURFACE },
        Stroke::new(1_f32, if *value { BAR_ACCENT } else { BAR_BORDER }),
        StrokeKind::Inside,
    );
    p.circle_filled(
        pill.left_center() + vec2(9. + t * 16., 0.),
        6.5,
        if *value { Color32::WHITE } else { BAR_MUTED },
    );
    res.on_hover_cursor(CursorIcon::PointingHand)
}

fn dark_quick_toggle(ui: &mut Ui, title: &str, value: &mut bool) -> Response {
    ui.horizontal(|ui| {
        ui.label(RichText::new(title).size(12.5).color(BAR_TEXT_SOFT));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            dark_toggle(ui, value)
        });
    })
    .response
}

fn dark_divider(ui: &mut Ui) {
    let (r, _) = ui.allocate_exact_size(vec2(ui.available_width(), 6.), Sense::hover());
    ui.painter().line_segment(
        [pos2(r.left(), r.center().y), pos2(r.right(), r.center().y)],
        Stroke::new(1_f32, BAR_SEPARATOR),
    );
}

// Keep light-friendly pill helpers available if reused by future compact controls.
#[allow(dead_code)]
pub(super) fn chevron_pill_button(
    ui: &mut Ui,
    label: &str,
    fill: Color32,
    fg: Color32,
    min_width: f32,
    height: f32,
    enabled: bool,
) -> Response {
    let galley = ui
        .painter()
        .layout_no_wrap(label.to_owned(), FontId::proportional(12.5), fg);
    let w = (galley.size().x + 32.).max(min_width);
    let (r, res) = ui.allocate_exact_size(
        vec2(w, height),
        if enabled {
            Sense::click()
        } else {
            Sense::hover()
        },
    );
    let bg = if enabled && res.hovered() {
        Color32::from_rgb(
            fill.r().saturating_sub(8),
            fill.g().saturating_sub(8),
            fill.b().saturating_sub(6),
        )
    } else {
        fill
    };
    let text_color = if enabled { fg } else { TEXT_MUTED };
    ui.painter().rect_filled(r, (height / 2.) as u8, bg);
    let text_pos = pos2(r.left() + 11., r.center().y - galley.size().y / 2.);
    ui.painter().galley(text_pos, galley, text_color);
    let chev = Rect::from_center_size(pos2(r.right() - 12., r.center().y + 0.5), Vec2::splat(11.));
    draw_chevron_icon(ui.painter(), chev, text_color);
    if enabled {
        res.on_hover_cursor(CursorIcon::PointingHand)
    } else {
        res
    }
}

#[allow(dead_code)]
pub(super) fn preset_button(ui: &mut Ui, preset: StreamPreset, enabled: bool) -> Response {
    chevron_pill_button(
        ui,
        preset.label(),
        BG_KEYCAP,
        ACCENT_BLUE,
        104.,
        28.,
        enabled,
    )
    .on_hover_text("画质与帧率预设")
}

pub fn overlay(title: &str, pos: Pos2, size: Vec2) -> ViewportBuilder {
    // Do not expose an activatable HWND even for the first frame. The viewport
    // callback makes it visible via SW_SHOWNOACTIVATE after applying EX styles.
    ViewportBuilder::default()
        .with_title(title)
        .with_decorations(false)
        .with_active(false)
        .with_visible(false)
        .with_taskbar(false)
        .with_always_on_top()
        .with_resizable(false)
        .with_position(pos)
        .with_inner_size(size)
        .with_drag_and_drop(true)
}

pub fn reveal(title: &str) {
    if let Some(hwnd) = win::window(title) {
        win::apply_dwm_rounded_corners(hwnd);
        win::apply_no_activate_overlay(hwnd)
    }
}

fn compact_tab(ui: &mut Ui, s: &mut State, metrics: &LiveMetrics, ml_minimized: bool) {
    let total = ui.available_rect_before_wrap();
    let restore_w = if ml_minimized { 68. } else { 0. };
    let expand_w = (total.width() - if ml_minimized { restore_w + 8. } else { 0. }).max(120.);
    let expand_rect = Rect::from_min_size(total.left_top(), vec2(expand_w, total.height()));
    let expand_res = ui
        .allocate_rect(expand_rect, Sense::click())
        .on_hover_cursor(CursorIcon::PointingHand)
        .on_hover_text("点击展开顶部控制与遥测条");

    let p = ui.painter();
    if expand_res.hovered() {
        p.rect_filled(expand_rect.shrink(2.), 10, BAR_SURFACE);
    }

    let dot_color = if metrics.route_blocked || metrics.loss_pct.is_some_and(|l| l >= 3.0) {
        BAR_BAD
    } else if metrics.relayed || metrics.loss_pct.is_some_and(|l| l >= 1.0) {
        BAR_WARN
    } else {
        metrics.status_color
    };

    let mut job = egui::text::LayoutJob::default();
    let font = FontId::proportional(11.5);
    if metrics.route_blocked {
        job.append(
            "中转拦截 · ",
            0.0,
            TextFormat {
                font_id: bold(11.5),
                color: BAR_BAD,
                ..Default::default()
            },
        );
    } else if metrics.relayed {
        job.append(
            if metrics.route_pill_text == transfers::UNVERIFIED {
                "未验证 · "
            } else {
                "中转 · "
            },
            0.0,
            TextFormat {
                font_id: bold(11.5),
                color: BAR_WARN,
                ..Default::default()
            },
        );
    }
    job.append(
        &format!(
            "{} · {} · {} · ",
            metrics.fps_str, metrics.bitrate_str, metrics.rtt_str
        ),
        0.0,
        TextFormat {
            font_id: font.clone(),
            color: BAR_TEXT,
            ..Default::default()
        },
    );
    job.append(
        &metrics.loss_str,
        0.0,
        TextFormat {
            font_id: font,
            color: metrics.loss_color,
            ..Default::default()
        },
    );

    let galley = p.layout_job(job);
    let content_w = 13. + galley.size().x + 14.;
    let start_x = (expand_rect.center().x - content_w / 2.).max(expand_rect.left() + 8.);
    let cy = expand_rect.center().y;
    p.circle_filled(pos2(start_x + 4., cy), 3.5, dot_color);
    let text_clip = Rect::from_min_max(
        pos2(expand_rect.left() + 18., expand_rect.top()),
        pos2(
            (expand_rect.right() - 18.).max(expand_rect.left() + 24.),
            expand_rect.bottom(),
        ),
    );
    p.with_clip_rect(text_clip).galley(
        pos2(start_x + 13., cy - galley.size().y / 2.),
        galley,
        BAR_TEXT,
    );
    let chev = Rect::from_center_size(pos2(expand_rect.right() - 11., cy + 0.5), Vec2::splat(10.));
    draw_chevron_icon(p, chev, BAR_MUTED);

    if expand_res.clicked() {
        s.bar.expand();
    }

    if ml_minimized {
        let btn_rect = Rect::from_center_size(
            pos2(total.right() - restore_w / 2. - 4., total.center().y),
            vec2(restore_w, 20.),
        );
        let res = ui
            .allocate_rect(btn_rect, Sense::click())
            .on_hover_cursor(CursorIcon::PointingHand)
            .on_hover_text("一键切回远程桌面窗口");
        let fill = if res.hovered() {
            BAR_ACCENT_FILL_HOVER
        } else {
            BAR_ACCENT_FILL
        };
        let p = ui.painter();
        p.rect(
            btn_rect,
            10,
            fill,
            Stroke::new(1_f32, BAR_ACCENT),
            StrokeKind::Inside,
        );
        p.text(
            btn_rect.center(),
            Align2::CENTER_CENTER,
            "切回远程",
            bold(11.5),
            Color32::WHITE,
        );
        if res.clicked() {
            s.control_stream_window(StreamWindowAction::Restore);
        }
    }
}

fn host_controlled_hud(ui: &mut Ui, s: &mut State) {
    ui.spacing_mut().item_spacing.x = 5.;
    ui.allocate_ui_with_layout(
        vec2(ui.available_width(), 24.),
        Layout::right_to_left(Align::Center),
        |ui| {
            let (close_r, close_res) = ui.allocate_exact_size(vec2(22., 22.), Sense::click());
            if close_res.hovered() {
                ui.painter().rect_filled(close_r, 6, HUD_CLOSE_HOVER);
            }
            draw_close_icon(
                ui.painter(),
                close_r.shrink(4.5),
                if close_res.hovered() {
                    HUD_ACCENT_FG
                } else {
                    HUD_MUTED
                },
            );
            if close_res
                .on_hover_cursor(CursorIcon::PointingHand)
                .on_hover_text("隐藏左上角受控信息（下次连接时自动恢复）")
                .clicked()
            {
                s.bar.host_hud_hidden = true;
            }
            let st = s.status.as_ref();
            let video_info = st
                .and_then(|x| x.active_stream_summary.as_deref())
                .unwrap_or("超清画面传输中");
            badge(ui, video_info, HUD_ACCENT_BG, HUD_ACCENT_FG);
            let net_info = st
                .and_then(|x| x.active_route_summary.as_deref())
                .map(str::to_owned)
                .unwrap_or_else(|| {
                    if st.and_then(|x| x.local_mesh_ip.as_deref()).is_some() {
                        "内置组网直连通道".into()
                    } else {
                        "直连通道".into()
                    }
                });
            badge(ui, &net_info, HUD_CHIP_BG, HUD_MUTED);
            ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                badge(ui, "被控中", HUD_EMERALD_BG, HUD_EMERALD_FG);
                let controller = st
                    .and_then(|x| x.active_controller_name.as_deref())
                    .unwrap_or("远端主控");
                ui.add(
                    Label::new(
                        RichText::new(format!("主控：{controller}"))
                            .size(12.)
                            .color(HUD_TEXT),
                    )
                    .truncate(),
                )
                .on_hover_text(format!("主控：{controller}"));
            });
        },
    );
}

fn header(ui: &mut Ui, s: &mut State, metrics: &LiveMetrics, ml_minimized: bool) {
    ui.spacing_mut().item_spacing.x = 5.;
    ui.spacing_mut().button_padding = vec2(7., 4.);
    ui.allocate_ui_with_layout(
        vec2(ui.available_width(), 32.),
        Layout::right_to_left(Align::Center),
        |ui| {
            // Right Zone: Utility icons -> Panel toggles -> Window mode -> Primary Escape CTA
            if dark_icon_button(
                ui,
                draw_close_icon,
                "隐藏浮条到托盘（断开串流请在控制中心点击）",
                BAR_ROSE,
                BAR_ROSE_SUBTLE,
            )
            .clicked()
            {
                s.bar.panel = None;
                s.toggle_bar();
            }
            if dark_icon_button(
                ui,
                draw_minimize_icon,
                "最小化远控窗口",
                BAR_ACCENT,
                BAR_SURFACE_HOVER,
            )
            .clicked()
            {
                s.bar.panel = None;
                s.control_stream_window(StreamWindowAction::Minimize);
            }
            let up: Icon = |p, r, color| {
                p.add(Shape::line(
                    vec![
                        r.center() + vec2(-5., 2.5),
                        r.center() - vec2(0., 2.5),
                        r.center() + vec2(5., 2.5),
                    ],
                    Stroke::new(1.6_f32, color),
                ));
            };
            if dark_icon_button(
                ui,
                up,
                "收起为极窄顶边胶囊",
                BAR_ACCENT,
                BAR_SURFACE_HOVER,
            )
            .clicked()
            {
                s.bar.collapse();
            }

            // Subtle vertical hairline separator with a delicate Columbina rose jewel dot
            let (sep_r, _) = ui.allocate_exact_size(vec2(5., 18.), Sense::hover());
            ui.painter().line_segment(
                [
                    pos2(sep_r.center().x, sep_r.top()),
                    pos2(sep_r.center().x, sep_r.bottom()),
                ],
                Stroke::new(1_f32, BAR_SEPARATOR),
            );
            ui.painter()
                .circle_filled(sep_r.center(), 1.6, BAR_ROSE.gamma_multiply(0.85));

            for (panel, label) in [
                (BarPanel::Menu, "控制中心"),
                (BarPanel::Drop, "传文件"),
                (BarPanel::Hotkeys, "组合键"),
            ] {
                let active = s.bar.visible_panel() == Some(panel);
                let color = if active { BAR_ACCENT } else { BAR_TEXT_SOFT };
                let btn = ui.add(
                    Button::new(RichText::new(label).size(12.).color(color))
                        .frame_when_inactive(active)
                        .fill(if active {
                            BAR_ACCENT_SUBTLE
                        } else {
                            Color32::TRANSPARENT
                        })
                        .stroke(if active {
                            Stroke::new(1_f32, BAR_ACCENT.gamma_multiply(0.6))
                        } else {
                            Stroke::NONE
                        })
                        .corner_radius(8)
                        .min_size(vec2(0., 26.)),
                );
                if btn.clicked() {
                    s.bar.toggle(panel);
                }
            }

            let win_active = s.bar.visible_panel() == Some(BarPanel::Window);
            if dark_pill_button(
                ui,
                display_mode_short_label(s.cfg.stream.display_mode),
                if win_active {
                    BAR_ACCENT_SUBTLE
                } else {
                    BAR_SURFACE
                },
                if win_active { BAR_ACCENT } else { BAR_TEXT },
                if win_active { BAR_ACCENT } else { BAR_BORDER },
                true,
            )
            .on_hover_text("切换无边框/窗口化/独占全屏、窗口尺寸与虚拟屏幕桌面")
            .clicked()
            {
                s.bar.toggle(BarPanel::Window);
            }

            // Prominent Primary Escape / Return Pill
            if ml_minimized {
                let restore = ui.add(
                    Button::new(RichText::new("切回远程").font(bold(12.)).color(Color32::WHITE))
                        .fill(BAR_ACCENT_FILL)
                        .stroke(Stroke::new(1_f32, BAR_ACCENT))
                        .corner_radius(13)
                        .min_size(vec2(72., 26.)),
                );
                if restore
                    .on_hover_cursor(CursorIcon::PointingHand)
                    .on_hover_text("恢复远程桌面窗口并继续串流")
                    .clicked()
                {
                    s.bar.panel = None;
                    s.control_stream_window(StreamWindowAction::Restore);
                }
            } else {
                let esc_tip = if s.cfg.stream.escape_hotkey == EscapeHotkeyMode::Disabled {
                    "最小化远控窗口并回到本地桌面（可在设置开启切回快捷键）".to_owned()
                } else {
                    format!(
                        "最小化远控窗口并回到本地桌面（快捷键：{}）",
                        s.cfg.stream.escape_hotkey.short_label()
                    )
                };
                let escape_btn = ui.add(
                    Button::new(RichText::new("切回本地").font(bold(12.)).color(BAR_ACCENT))
                        .fill(BAR_ACCENT_SUBTLE)
                        .stroke(Stroke::new(1_f32, BAR_ACCENT.gamma_multiply(0.75)))
                        .corner_radius(13)
                        .min_size(vec2(72., 26.)),
                );
                if escape_btn
                    .on_hover_cursor(CursorIcon::PointingHand)
                    .on_hover_text(esc_tip)
                    .clicked()
                {
                    s.bar.panel = None;
                    s.control_stream_window(StreamWindowAction::Minimize);
                }
            }

            // Left Zone: Identity + Real-time Telemetry (Route/RTT, Loss, Video Spec, Gamepads)
            ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                let (logo_r, _) = ui.allocate_exact_size(Vec2::splat(20.), Sense::hover());
                draw_brand_logo(ui.painter(), logo_r);

                let (dot_r, _) = ui.allocate_exact_size(vec2(8., 20.), Sense::hover());
                ui.painter()
                    .circle_filled(dot_r.center(), 3.5, metrics.status_color);

                let gap = ui.spacing().item_spacing.x;
                let measure = |text: &str| {
                    ui.painter()
                        .layout_no_wrap(text.to_owned(), FontId::proportional(11.5), BAR_TEXT)
                        .size()
                        .x
                };
                let route_w = measure(&metrics.route_pill_text) + 18.;
                let loss_w = measure(&metrics.loss_str) + 14.;
                let video_w = measure(&metrics.video_spec) + 28.;
                let gamepad_text = (s.local_gamepads > 0).then(|| format!("🎮{}", s.local_gamepads));
                let gamepad_w = gamepad_text
                    .as_deref()
                    .map_or(0., |t| measure(t) + 14. + gap);

                let reserved = route_w + loss_w + video_w + gamepad_w + gap * 4.;
                let name_w = (ui.available_width() - reserved).clamp(28., 92.);
                ui.add_sized(
                    [name_w, 24.],
                    Label::new(dark_heading(&metrics.device_name, 12.5)).truncate(),
                )
                .on_hover_text(&metrics.device_name);

                let route_tip = match metrics.nat_type.as_deref() {
                    Some(nat) => format!(
                        "当前链路：{} · 延迟 {} · NAT：{nat}\n点击切换局域网 / UDP P2P / 智能自动连接模式",
                        metrics.route_pill_text, metrics.rtt_str
                    ),
                    None => format!(
                        "当前链路：{} · 延迟 {}\n点击切换局域网 / UDP P2P / 智能自动连接模式",
                        metrics.route_pill_text, metrics.rtt_str
                    ),
                };
                if dark_pill_button(
                    ui,
                    &metrics.route_pill_text,
                    metrics.route_bg,
                    metrics.route_color,
                    metrics.route_border,
                    false,
                )
                .on_hover_text(route_tip)
                .clicked()
                {
                    s.bar.toggle(BarPanel::Route);
                }

                let loss_tip = match metrics.loss_pct {
                    Some(loss) => format!("内置组网隧道实时丢包率：{loss:.2}%"),
                    None => "内置组网隧道实时丢包率（直连局域网或探测中时暂不统计）".to_owned(),
                };
                dark_pill_badge(ui, &metrics.loss_str, metrics.loss_bg, metrics.loss_color)
                    .on_hover_text(loss_tip);

                let qual_active = s.bar.visible_panel() == Some(BarPanel::Quality);
                let video_tip = if let Some(stream) = &s.active_native_stream {
                    format!("{}\n点击调整串流画质", stream.state_badge_text())
                } else {
                    let source = if metrics.live_stream { "串流计划" } else { "当前目标视频预设" };
                    let profile = metrics.encoder_profile.short_label();
                    let chroma = if s.cfg.stream.yuv444 { "开" } else { "关" };
                    format!("{source} · 编码偏好：{profile} · 文字锐利增强：{chroma}\n点击调整分辨率、帧率、码率与编码画质")
                };
                if dark_pill_button(
                    ui,
                    &metrics.video_spec,
                    if qual_active {
                        BAR_ACCENT_FILL
                    } else {
                        BAR_ACCENT_SUBTLE
                    },
                    if qual_active {
                        Color32::WHITE
                    } else {
                        BAR_ACCENT
                    },
                    if qual_active {
                        BAR_ACCENT
                    } else {
                        BAR_ACCENT.gamma_multiply(0.45)
                    },
                    true,
                )
                .on_hover_text(video_tip)
                .clicked()
                {
                    s.bar.toggle(BarPanel::Quality);
                }

                if let Some(gp_label) = gamepad_text {
                    dark_pill_badge(ui, &gp_label, BAR_ACCENT_SUBTLE, BAR_ACCENT)
                        .on_hover_text(format!("已检测到 {} 个本地手柄", s.local_gamepads));
                }
            });
        },
    );
}

fn route_panel(ui: &mut Ui, s: &mut State, metrics: &LiveMetrics) {
    ui.spacing_mut().item_spacing.y = 6.;
    ui.horizontal(|ui| {
        ui.label(dark_heading("连接模式切换", 13.));
        ui.colored_label(
            BAR_MUTED,
            format!("当前策略：{}", s.cfg.route_policy.short_label()),
        );
        if let Some(nat) = metrics.nat_type.as_deref() {
            dark_pill_badge(ui, &format!("NAT: {nat}"), BAR_SURFACE, BAR_TEXT_SOFT);
        }
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if let Some(target) = s.target().filter(|d| can_dial_peer(d)).cloned() {
                if ui.button("立即测速").clicked() {
                    s.send(Command::ProbeDevice(target.device_id));
                }
            }
        });
    });
    ui.add_enabled_ui(s.saving.is_none(), |ui| {
        ui.columns(4, |cols| {
            for (col, policy) in cols.iter_mut().zip(RoutePolicy::ALL) {
                let active = s.cfg.route_policy == policy;
                let text = RichText::new(policy.short_label())
                    .size(12.5)
                    .color(if active { Color32::WHITE } else { BAR_TEXT });
                let mut btn = Button::new(text).min_size(vec2(col.available_width(), 32.));
                if active {
                    btn = btn
                        .fill(BAR_ACCENT_FILL)
                        .stroke(Stroke::new(1_f32, BAR_ACCENT));
                }
                if col.add(btn).on_hover_text(policy.label()).clicked() {
                    s.update_route_policy(policy, true);
                    s.bar.panel = None;
                }
            }
        });
    });
    ui.horizontal(|ui| {
        let mut relay = s.cfg.allow_cloud_relay_emergency;
        dark_quick_toggle(ui, "允许云中继应急（限速兜底或强制中继）", &mut relay);
        if relay != s.cfg.allow_cloud_relay_emergency && s.saving.is_none() {
            s.save(DaemonConfig {
                allow_cloud_relay_emergency: relay,
                ..s.cfg.clone()
            });
        }
    });
    if metrics.relayed || metrics.route_blocked {
        Frame::new()
            .fill(BAR_WARN_SUBTLE)
            .stroke(Stroke::new(1_f32, BAR_WARN.gamma_multiply(0.5)))
            .corner_radius(8)
            .inner_margin(Margin::symmetric(10, 6))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.allocate_ui_with_layout(
                    vec2(ui.available_width(), 24.),
                    Layout::right_to_left(Align::Center),
                    |ui| {
                        let apn_btn = ui.add(
                            Button::new(
                                RichText::new("查看移动网络 APN 方案")
                                    .size(12.)
                                    .color(Color32::WHITE),
                            )
                            .fill(BAR_ACCENT_FILL)
                            .stroke(Stroke::new(1_f32, BAR_ACCENT))
                            .corner_radius(6)
                            .min_size(vec2(0., 24.)),
                        );
                        if apn_btn.clicked() {
                            s.open_apn_guide();
                            State::show_main(ui.ctx());
                            s.bar.panel = None;
                        }
                        ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                            let msg = "当前走云中转/受限，使用手机热点或移动宽带时可调整 APN 显著提升直连率";
                            ui.add(
                                Label::new(RichText::new(msg).size(12.).color(BAR_WARN)).truncate(),
                            )
                            .on_hover_text(msg);
                        });
                    },
                );
            });
    }
}

fn window_panel(ui: &mut Ui, s: &mut State) {
    let mut stream = s.cfg.stream.clone();
    let mut resize_now: Option<WindowSizePreset> = None;
    ui.spacing_mut().item_spacing.y = 5.;
    ui.add_enabled_ui(s.saving.is_none(), |ui| {
        ui.horizontal(|ui| {
            ui.label(dark_heading("窗口模式", 13.));
            ui.colored_label(BAR_MUTED, "切换窗口模式将自动无感重连以适配画面缩放");
        });
        ui.columns(3, |cols| {
            for (col, mode) in cols.iter_mut().zip(StreamDisplayMode::ALL) {
                let active = stream.display_mode == mode;
                let text = RichText::new(mode.label())
                    .size(12.5)
                    .color(if active { Color32::WHITE } else { BAR_TEXT });
                let mut btn = Button::new(text).min_size(vec2(col.available_width(), 30.));
                if active {
                    btn = btn
                        .fill(BAR_ACCENT_FILL)
                        .stroke(Stroke::new(1_f32, BAR_ACCENT));
                }
                if col.add(btn).clicked() {
                    stream.display_mode = mode;
                }
            }
        });
        ui.horizontal(|ui| {
            ui.label(dark_heading("桌面源", 13.));
            let vda_ok = s
                .selected
                .as_ref()
                .and_then(|id| s.remote_apps.get(id))
                .is_none_or(|r| r.virtual_display_ready);
            ui.colored_label(
                if vda_ok { BAR_MUTED } else { BAR_WARN },
                if vda_ok {
                    "虚拟屏幕支持自动匹配本机分辨率与高刷"
                } else {
                    "对端未检测到虚拟屏驱动，将优先物理桌面"
                },
            );
        });
        ui.columns(DesktopMode::ALL.len(), |cols| {
            for (col, mode) in cols.iter_mut().zip(DesktopMode::ALL) {
                let active = stream.desktop_mode == mode;
                let text = RichText::new(mode.label())
                    .size(12.5)
                    .color(if active { Color32::WHITE } else { BAR_TEXT });
                let mut btn = Button::new(text).min_size(vec2(col.available_width(), 30.));
                if active {
                    btn = btn
                        .fill(BAR_ACCENT_FILL)
                        .stroke(Stroke::new(1_f32, BAR_ACCENT));
                }
                if col.add(btn).clicked() {
                    stream.desktop_mode = mode;
                }
            }
        });
        ui.colored_label(
            BAR_MUTED,
            RichText::new(
                "物理桌面不改动显示；隔离独立副屏保留主屏图标不动；隐私熄屏虚拟屏关闭物理屏防偷窥",
            )
            .size(11.5),
        );
        if stream.display_mode == StreamDisplayMode::Windowed {
            ui.horizontal(|ui| {
                ui.label(dark_heading("窗口尺寸", 13.));
                ui.colored_label(BAR_MUTED, "窗口化模式支持实时调整尺寸与居中");
            });
            ui.columns(WindowSizePreset::ALL.len(), |cols| {
                for (col, preset) in cols.iter_mut().zip(WindowSizePreset::ALL) {
                    let active = stream.window_size == preset;
                    let mut btn = Button::new(
                        RichText::new(preset.label())
                            .size(12.)
                            .color(if active { Color32::WHITE } else { BAR_TEXT }),
                    )
                    .min_size(vec2(col.available_width(), 28.));
                    if active {
                        btn = btn
                            .fill(BAR_ACCENT_FILL)
                            .stroke(Stroke::new(1_f32, BAR_ACCENT));
                    }
                    if col.add(btn).clicked() {
                        stream.window_size = preset;
                        resize_now = Some(preset);
                    }
                }
            });
            if stream.preset.is_high_res() && stream.window_size.dimensions().is_some() {
                ui.colored_label(
                    BAR_WARN,
                    RichText::new(
                        "2K/4K 在固定小窗口内会缩放采样影响文字锐度，建议切换「无边框窗口」或「自适应/铺满工作区」以保 1:1 清晰度",
                    )
                    .size(11.5),
                );
            }
        } else {
            let hint = if stream.display_mode == StreamDisplayMode::Borderless {
                "无边框窗口走 DXGI 独立翻转，同享零延迟且避免 Win11/N 卡退出黑屏（推荐）"
            } else {
                "独占全屏串流期间将自动隐藏悬浮条以防显卡退出黑屏（按 Ctrl+Alt+Shift+Q 退出）"
            };
            ui.colored_label(BAR_MUTED, RichText::new(hint).size(12.));
        }
    });
    if let Some(preset) = resize_now {
        s.control_stream_window(StreamWindowAction::Resize(preset));
    }
    if stream != s.cfg.stream {
        s.update_stream(stream, true);
    }
}

fn hotkeys_panel(ui: &mut Ui, s: &mut State) {
    let can_capture = s.target().is_some_and(can_host_capture);
    ui.spacing_mut().item_spacing.y = 6.;
    ui.horizontal(|ui| {
        ui.label(dark_heading("远程系统组合键", 13.));
        ui.colored_label(
            BAR_MUTED,
            "向被控端注入 Windows 快捷键（Ctrl+Alt+Del 支持锁屏/登录前界面，本机按 Ctrl+Alt+End 也可触发）",
        );
    });
    for row in RemoteHotkeyCombo::ALL.chunks(4) {
        ui.columns(4, |cols| {
            for (col, &combo) in cols.iter_mut().zip(row) {
                let is_cad = combo == RemoteHotkeyCombo::CtrlAltDel;
                let text = if is_cad {
                    RichText::new(combo.label())
                        .font(bold(12.5))
                        .color(BAR_ACCENT)
                } else {
                    RichText::new(combo.label()).size(12.5).color(BAR_TEXT)
                };
                let mut btn = Button::new(text).min_size(vec2(col.available_width(), 30.));
                if is_cad {
                    btn = btn
                        .fill(BAR_ACCENT_SUBTLE)
                        .stroke(Stroke::new(1_f32, BAR_ACCENT));
                }
                let res = col.add_enabled(can_capture, btn);
                let res = if is_cad {
                    res.on_hover_text(
                        "调用系统安全通道发送真 Ctrl+Alt+Del（支持锁屏/登录前界面，本机也可按 Ctrl+Alt+End 触发）",
                    )
                } else {
                    res
                };
                if res.clicked() {
                    if let Some(target) = s.target().filter(|d| can_host_capture(d)).cloned() {
                        s.send(Command::SendRemoteHotkey {
                            device_id: target.device_id,
                            combo,
                        });
                    } else {
                        s.notify("该设备不支持远程组合键操作");
                    }
                    s.bar.panel = None;
                }
            }
        });
    }
    ui.horizontal(|ui| {
        if s.cfg.stream.escape_hotkey == EscapeHotkeyMode::Disabled {
            ui.colored_label(
                BAR_MUTED,
                RichText::new(
                    "切回本地快捷键：已关闭（可在设置开启） · 原生解锁鼠标 Ctrl+Alt+Shift+Z",
                )
                .size(11.5),
            );
        } else {
            ui.colored_label(BAR_MUTED, RichText::new("切回本地快捷键").size(11.5));
            dark_pill_badge(
                ui,
                s.cfg.stream.escape_hotkey.short_label(),
                BAR_ROSE_SUBTLE,
                BAR_ROSE,
            );
            ui.colored_label(
                BAR_MUTED,
                RichText::new("· 原生解锁鼠标 Ctrl+Alt+Shift+Z").size(11.5),
            );
        }
    });
}

fn controls(ui: &mut Ui, s: &mut State, panel: BarPanel) {
    let mut stream = s.cfg.stream.clone();
    let mut forward = stream.capture_system_keys == CaptureSystemKeys::Always;
    let mut protect = s.cfg.max_upload_mbps == Some(s.cfg.stream_protect_mbps);
    let mut auto_collapse = s.cfg.dropzone_auto_collapse;
    ui.add_enabled_ui(s.saving.is_none(), |ui| {
        if panel == BarPanel::Quality {
            ui.spacing_mut().item_spacing.y = 5.;
            for &(res_label, presets) in &StreamPreset::GROUPS {
                ui.horizontal(|ui| {
                    ui.add_sized([48., 28.], Label::new(dark_heading(res_label, 12.5)));
                    let n = presets.len() as f32;
                    let gap = ui.spacing().item_spacing.x;
                    let btn_w = ((ui.available_width() - gap * (n - 1.)) / n).max(44.);
                    for &preset in presets {
                        let active = stream.preset == preset;
                        let label = RichText::new(preset.fps_label()).size(12.5).color(if active {
                            Color32::WHITE
                        } else {
                            BAR_TEXT
                        });
                        let mut button = Button::new(label).min_size(vec2(btn_w, 28.));
                        if active {
                            button = button
                                .fill(BAR_ACCENT_FILL)
                                .stroke(Stroke::new(1_f32, BAR_ACCENT));
                        }
                        if ui.add(button).on_hover_text(preset.label()).clicked() {
                            stream.preset = preset;
                        }
                    }
                });
            }
            ui.add_space(2.);
            ui.horizontal(|ui| {
                ui.add_sized([58., 26.], Label::new(dark_heading("编码画质", 12.5)));
                let n = EncoderProfile::ALL.len() as f32;
                let gap = ui.spacing().item_spacing.x;
                let btn_w = ((ui.available_width() - gap * (n - 1.)) / n).max(60.);
                for &profile in &EncoderProfile::ALL {
                    let active = stream.encoder_profile == profile;
                    let label = RichText::new(profile.short_label())
                        .size(12.5)
                        .color(if active { Color32::WHITE } else { BAR_TEXT });
                    let mut button = Button::new(label).min_size(vec2(btn_w, 26.));
                    if active {
                        button = button
                            .fill(BAR_ACCENT_FILL)
                            .stroke(Stroke::new(1_f32, BAR_ACCENT));
                    }
                    if ui.add(button).on_hover_text(profile.label()).clicked() {
                        stream.encoder_profile = profile;
                    }
                }
            });
            ui.horizontal(|ui| {
                let mut custom_br = stream.bitrate_kbps.is_some();
                let lan_m = stream.preset.lan_bitrate_kbps() / 1000;
                let wan_m = stream.preset.wan_bitrate_kbps() / 1000;
                ui.label(RichText::new("码率").size(12.5).color(BAR_MUTED));
                if ui
                    .selectable_label(!custom_br, format!("自动 ({lan_m}M/{wan_m}M)"))
                    .on_hover_text(format!(
                        "局域网直连自动 {lan_m} Mbps · 跨网 P2P 自动 {wan_m} Mbps"
                    ))
                    .clicked()
                {
                    stream.bitrate_kbps = None;
                    custom_br = false;
                }
                if ui.selectable_label(custom_br, "自定义").clicked() && !custom_br {
                    stream.bitrate_kbps = Some(stream.preset.default_bitrate_kbps());
                    custom_br = true;
                }
                if custom_br {
                    let mut mbps = (stream.bitrate_kbps.unwrap_or(20_000) / 1000).clamp(5, 200);
                    if ui
                        .add(Slider::new(&mut mbps, 5..=200).suffix(" Mbps"))
                        .changed()
                    {
                        stream.bitrate_kbps = Some(mbps * 1000);
                    }
                }
            });
            ui.add_space(4.);
            ui.columns(3, |cols| {
                dark_quick_toggle(&mut cols[0], "极速低延迟", &mut stream.low_latency);
                dark_quick_toggle(&mut cols[1], "文字锐利增强", &mut stream.yuv444);
                let mut game_mouse = !stream.absolute_mouse;
                dark_quick_toggle(&mut cols[2], "游戏相对鼠标", &mut game_mouse).on_hover_text(
                    "开启：游戏相对鼠标（默认，兼容桌面与 3D 视角游戏）\n关闭：办公绝对指针（1:1 远程桌面指针）\n画面内按 Ctrl+Alt+Shift+M 可实时热切换",
                );
                stream.absolute_mouse = !game_mouse;
            });
        } else {
            ui.spacing_mut().item_spacing.y = 6.;
            ui.columns(3, |cols| {
                dark_quick_toggle(&mut cols[0], "限速保护", &mut protect);
                dark_quick_toggle(&mut cols[1], "系统键转发", &mut forward);
                dark_quick_toggle(&mut cols[2], "性能浮层", &mut stream.performance_overlay);
            });
            ui.columns(3, |cols| {
                dark_quick_toggle(&mut cols[0], "被控端发声", &mut stream.audio_on_host);
                dark_quick_toggle(&mut cols[1], "失焦静音", &mut stream.mute_on_focus_loss);
                dark_quick_toggle(&mut cols[2], "后台手柄", &mut stream.background_gamepad);
            });
            let dialable = s.target().is_some_and(can_dial_peer);
            let host_capture = s.target().is_some_and(can_host_capture);
            let host_drop = s.target().is_some_and(can_receive_drop);
            let host_terminal = s.target().is_some_and(can_host_terminal);
            ui.columns(4, |cols| {
                let sz = vec2(cols[0].available_width(), 28.);
                if cols[0]
                    .add_enabled(dialable, Button::new("发送剪贴板").min_size(sz))
                    .clicked()
                {
                    s.sync_push_clipboard();
                    s.bar.panel = None;
                }
                if cols[1]
                    .add_enabled(dialable, Button::new("拉取剪贴板").min_size(sz))
                    .clicked()
                {
                    s.sync_pull_clipboard();
                    s.bar.panel = None;
                }
                let auto_lbl = if auto_collapse {
                    "自动收起：开"
                } else {
                    "自动收起：关"
                };
                if cols[2].add_sized(sz, Button::new(auto_lbl)).clicked() {
                    auto_collapse = !auto_collapse;
                }
                if cols[3].add_sized(sz, Button::new("隐藏浮条")).clicked() {
                    s.bar.panel = None;
                    s.toggle_bar();
                }
            });
            ui.columns(5, |cols| {
                let sz = vec2(cols[0].available_width(), 28.);
                for (col, action) in cols.iter_mut().zip([
                    RemotePowerAction::LockScreen,
                    RemotePowerAction::Restart,
                    RemotePowerAction::ForceRestart,
                    RemotePowerAction::Shutdown,
                    RemotePowerAction::ForceShutdown,
                ]) {
                    let danger = matches!(
                        action,
                        RemotePowerAction::ForceRestart | RemotePowerAction::ForceShutdown
                    );
                    let text = if danger {
                        RichText::new(action.label()).color(BAR_BAD)
                    } else {
                        RichText::new(action.label()).color(BAR_TEXT)
                    };
                    let mut btn = Button::new(text).min_size(sz);
                    if danger {
                        btn = btn
                            .fill(BAR_BAD_SUBTLE)
                            .stroke(Stroke::new(1_f32, BAR_BAD.gamma_multiply(0.45)));
                    }
                    if col.add_enabled(host_capture, btn).clicked() {
                        s.trigger_power(col.ctx(), action);
                        s.bar.panel = None;
                    }
                }
            });
            ui.columns(4, |cols| {
                let sz = vec2(cols[0].available_width(), 30.);
                if cols[0]
                    .add_enabled(host_drop, Button::new("共享空间").min_size(sz))
                    .clicked()
                {
                    s.page = crate::app::Page::SharedDrive;
                    s.files_tab = 0;
                    crate::views::shared_drive::refresh(s);
                    State::show_main(cols[0].ctx());
                    s.bar.panel = None;
                }
                if cols[1]
                    .add_enabled(host_terminal, Button::new("应急终端").min_size(sz))
                    .on_hover_text("直连远端内置 ConPTY 应急运维终端")
                    .clicked()
                {
                    let target = s.selected.clone();
                    s.open_device_terminal(target);
                    State::show_main(cols[1].ctx());
                    s.bar.panel = None;
                }
                if cols[2].add_sized(sz, Button::new("打开主界面")).clicked() {
                    State::show_main(cols[2].ctx());
                    s.bar.panel = None;
                }
                if cols[3]
                    .add_sized(
                        sz,
                        Button::new(
                            RichText::new("断开远程画面")
                                .font(bold(12.5))
                                .color(Color32::WHITE),
                        )
                        .fill(BAR_BAD)
                        .stroke(Stroke::NONE),
                    )
                    .on_hover_text("立即关闭远程串流会话")
                    .clicked()
                {
                    s.cancel_reconnect();
                    s.control_stream_window(StreamWindowAction::Close);
                    s.bar.panel = None;
                }
            });
        }
    });
    if forward != (stream.capture_system_keys == CaptureSystemKeys::Always) {
        stream.capture_system_keys = if forward {
            CaptureSystemKeys::Always
        } else {
            CaptureSystemKeys::Never
        };
    }
    if stream != s.cfg.stream {
        s.update_stream(stream, true);
    }
    if panel == BarPanel::Menu {
        let mut next_cfg = s.cfg.clone();
        let mut save_cfg = false;
        if protect != (s.cfg.max_upload_mbps == Some(s.cfg.stream_protect_mbps)) {
            next_cfg.max_upload_mbps = if protect {
                Some(s.cfg.stream_protect_mbps)
            } else {
                None
            };
            save_cfg = true;
        }
        if auto_collapse != s.cfg.dropzone_auto_collapse {
            next_cfg.dropzone_auto_collapse = auto_collapse;
            save_cfg = true;
        }
        if save_cfg && s.saving.is_none() {
            s.save(next_cfg);
        }
    }
}

fn drop_target(ui: &mut Ui, s: &State) {
    let r = ui.available_rect_before_wrap().shrink(3.);
    let p = ui.painter();
    p.rect_filled(r, 10, BAR_ACCENT_SUBTLE);
    dashed_rounded_rect(p, r, 10., Stroke::new(1.5_f32, BAR_ACCENT));
    p.with_clip_rect(r.shrink(6.)).text(
        r.center() - vec2(0., 9.),
        Align2::CENTER_CENTER,
        s.drop_label().replace("即可", "立即"),
        bold(14.5),
        BAR_ACCENT,
    );
    let can_drop = s.target().is_some_and(can_receive_drop);
    p.with_clip_rect(r.shrink(6.)).text(
        r.center() + vec2(0., 13.),
        Align2::CENTER_CENTER,
        if can_drop {
            "支持直接拖入任意文件或文件夹高速直传"
        } else {
            "该设备为纯主控端，不支持拖放传文件"
        },
        FontId::proportional(11.5),
        BAR_MUTED,
    );
}

pub fn show(ctx: &Context, s: &mut State) {
    const TITLE: &str = "MoonDrop · 投放条";
    const HOST_HUD_TITLE: &str = "MoonDrop · 受控状态";
    let controlled = s.is_being_controlled();
    s.bar.sync_controlled(controlled);
    if controlled {
        s.bar.panel = None;
        s.bar.was_streaming_active = false;
        if s.bar.was_shown {
            win::hide_overlay_window(TITLE);
            s.bar.was_shown = false;
        }
        if s.bar.host_hud_hidden {
            if s.bar.was_host_hud_shown {
                win::hide_overlay_window(HOST_HUD_TITLE);
                s.bar.was_host_hud_shown = false;
            }
            return;
        }
        let area = win::work_area(ctx.pixels_per_point());
        let pos = area.left_top() + vec2(12., 10.);
        let size = vec2(440., 34.);
        let hud_already_created = win::window(HOST_HUD_TITLE).is_some();
        s.bar.was_host_hud_shown = true;
        ctx.show_viewport_immediate(
            ViewportId::from_hash_of(HOST_HUD_TITLE),
            overlay(HOST_HUD_TITLE, pos, size).with_visible(hud_already_created),
            |ctx, _| {
                reveal(HOST_HUD_TITLE);
                if ctx.input(|i| i.viewport().close_requested()) {
                    s.bar.host_hud_hidden = true;
                }
                CentralPanel::default()
                    .frame(
                        Frame::new()
                            .fill(HUD_BG)
                            .stroke(Stroke::new(1_f32, HUD_BORDER))
                            .inner_margin(Margin::symmetric(10, 4)),
                    )
                    .show(ctx, |ui| {
                        host_controlled_hud(ui, s);
                    });
            },
        );
        return;
    }

    if s.bar.was_host_hud_shown {
        win::hide_overlay_window(HOST_HUD_TITLE);
        s.bar.was_host_hud_shown = false;
    }

    let area = win::work_area(ctx.pixels_per_point());
    let stream_state = win::stream_window_state(ctx.pixels_per_point());
    let streaming_active = s.active_native_stream.is_some()
        || stream_state != win::StreamWindowState::Absent
        || s.active_stream_telemetry().is_some();
    if streaming_active && !s.bar.was_streaming_active {
        s.bar.expand();
    }
    s.bar.was_streaming_active = streaming_active;

    // Smart auto-show: stay completely hidden while idle so browser tabs at the
    // top of the screen are never obstructed unless streaming, hovered, or explicitly opened.
    if !streaming_active && !s.bar.manual_visible && !s.bar.hovered {
        s.bar.panel = None;
        if s.bar.was_shown {
            win::hide_overlay_window(TITLE);
            s.bar.was_shown = false;
        }
        ctx.request_repaint_after(Duration::from_millis(1000));
        return;
    }

    // Never paint an external OpenGL WS_EX_TOPMOST overlay on top of a DXGI Exclusive
    // Fullscreen native stream window (MoonDrop.StreamWindow.v3 renders its own D3D11
    // same-surface Top Lunar Bar directly on the swapchain backbuffer).
    if s.cfg.stream.display_mode == StreamDisplayMode::Fullscreen
        && matches!(stream_state, win::StreamWindowState::Visible(_))
    {
        s.bar.panel = None;
        if s.bar.was_shown {
            win::hide_overlay_window(TITLE);
            s.bar.was_shown = false;
        }
        ctx.request_repaint_after(Duration::from_millis(500));
        return;
    }

    if streaming_active {
        ctx.request_repaint_after(Duration::from_millis(900));
    }

    let stream_minimized =
        s.is_native_stream_minimized() || stream_state == win::StreamWindowState::Minimized;
    let metrics = resolve_live_metrics(s);
    let compact = s.bar.collapsed && !s.bar.hovered;
    let panel = s.bar.visible_panel();
    let t = ctx.animate_bool_with_time(Id::new("expand-drop"), panel.is_some(), 0.16);

    let expanded_extra = match panel {
        Some(BarPanel::Menu) => 218.,
        Some(BarPanel::Hotkeys) => 184.,
        Some(BarPanel::Window) => {
            if s.cfg.stream.display_mode == StreamDisplayMode::Windowed {
                if s.cfg.stream.preset.is_high_res()
                    && s.cfg.stream.window_size.dimensions().is_some()
                {
                    276.
                } else {
                    248.
                }
            } else {
                186.
            }
        }
        Some(BarPanel::Quality) => 236.,
        Some(BarPanel::Route) => {
            if metrics.relayed || metrics.route_blocked {
                166.
            } else {
                128.
            }
        }
        Some(BarPanel::Drop) | None => 126.,
    };

    let width = if compact {
        if stream_minimized {
            360.
        } else {
            330.
        }
    } else {
        900.0_f32.min((area.width() - 16.).max(640.))
    };
    let size = if compact {
        vec2(width, 26.)
    } else {
        vec2(width, 44. + t * expanded_extra)
    };

    // Always pin strictly centered at the top of the primary monitor work area.
    let pos = pos2(
        (area.center().x - size.x / 2.).max(area.left() + 4.),
        area.top() + if compact { 0. } else { 6. },
    );

    let already_created = win::window(TITLE).is_some();
    s.bar.was_shown = true;

    ctx.show_viewport_immediate(
        ViewportId::from_hash_of(TITLE),
        overlay(TITLE, pos, size).with_visible(already_created),
        |ctx, _| {
            reveal(TITLE);
            let hovered_files = ctx.input(|i| !i.raw.hovered_files.is_empty());
            s.bar.hovered = hovered_files;
            let pointer_inside = ctx.input(|i| i.pointer.has_pointer());
            if pointer_inside || panel.is_some() || hovered_files {
                s.bar.last_active = Some(Instant::now());
            } else if s.cfg.dropzone_auto_collapse && !compact {
                let last = *s.bar.last_active.get_or_insert_with(Instant::now);
                let idle = Duration::from_secs(8);
                if last.elapsed() >= idle {
                    s.bar.collapse();
                } else {
                    ctx.request_repaint_after(idle - last.elapsed());
                }
            }
            if ctx.input(|i| i.viewport().close_requested()) {
                s.bar.panel = None;
                s.toggle_bar();
            }
            s.handle_drop(ctx);
            CentralPanel::default()
                .frame(
                    Frame::new()
                        .fill(if t > 0.5 { BAR_PANEL_BG } else { BAR_BG })
                        .stroke(Stroke::new(1_f32, BAR_BORDER))
                        .inner_margin(if compact {
                            Margin::ZERO
                        } else {
                            Margin::symmetric(10, 5)
                        }),
                )
                .show(ctx, |ui| {
                    ui.scope(|ui| {
                        apply_dark_style(ui.style_mut());
                        if compact {
                            compact_tab(ui, s, &metrics, stream_minimized);
                            return;
                        }
                        header(ui, s, &metrics, stream_minimized);
                        if t > 0.8 {
                            dark_divider(ui);
                            match s.bar.visible_panel() {
                                Some(BarPanel::Drop) => drop_target(ui, s),
                                Some(BarPanel::Route) => route_panel(ui, s, &metrics),
                                Some(BarPanel::Window) => window_panel(ui, s),
                                Some(BarPanel::Hotkeys) => hotkeys_panel(ui, s),
                                Some(panel) => controls(ui, s, panel),
                                None => {}
                            }
                        }
                    });
                });
            if panel != s.bar.visible_panel() || compact != (s.bar.collapsed && !s.bar.hovered) {
                ctx.request_repaint_of(ViewportId::ROOT);
            }
        },
    );
}

/// Renders an embedded real preview of the MoonDrop 3.0 top floating control bar
/// (compact capsule + full bar + expanded control center with emergency terminal + host HUD).
pub(crate) fn preview_showcase(ui: &mut Ui, s: &mut State) {
    let rect = ui.available_rect_before_wrap();
    let tex = crate::artwork::hero_lunar_texture(ui.ctx());
    crate::artwork::draw_cover_image(ui, &tex, rect, CornerRadius::same(16), 0.78, 0.44);
    ui.painter().rect_filled(
        rect,
        16,
        Color32::from_rgba_unmultiplied(0x0B, 0x0A, 0x18, 175),
    );
    let metrics = resolve_live_metrics(s);
    let inner = rect.shrink2(vec2(32., 24.));

    ui.painter().text(
        inner.left_top() + vec2(0., 8.),
        Align2::LEFT_CENTER,
        "MoonDrop 3.0 桌面悬窗 · 内置组网遥测胶囊 · 控制中心（应急终端入口）· 受控只读条",
        bold(14.5),
        Color32::from_rgb(0xEC, 0xE7, 0xFF),
    );

    let cap_rect =
        Rect::from_center_size(pos2(inner.center().x, inner.top() + 56.), vec2(360., 28.));
    ui.painter().rect(
        cap_rect,
        14,
        BAR_BG,
        Stroke::new(1.0_f32, BAR_BORDER),
        StrokeKind::Inside,
    );
    ui.scope_builder(
        UiBuilder::new().max_rect(cap_rect.shrink2(vec2(6., 1.))),
        |ui| {
            apply_dark_style(ui.style_mut());
            compact_tab(ui, s, &metrics, false);
        },
    );

    let bar_w = inner.width().min(900.);
    let bar_rect = Rect::from_min_size(
        pos2(inner.center().x - bar_w * 0.5, inner.top() + 98.),
        vec2(bar_w, 276.),
    );
    ui.painter().rect(
        bar_rect,
        14,
        BAR_PANEL_BG,
        Stroke::new(1.2_f32, ACCENT_BLUE.gamma_multiply(0.70)),
        StrokeKind::Inside,
    );
    ui.scope_builder(
        UiBuilder::new().max_rect(bar_rect.shrink2(vec2(14., 10.))),
        |ui| {
            ui.set_width(bar_w - 28.);
            apply_dark_style(ui.style_mut());
            header(ui, s, &metrics, false);
            dark_divider(ui);
            controls(ui, s, BarPanel::Menu);
        },
    );

    let hud_w = 480.;
    let hud_rect = Rect::from_center_size(
        pos2(inner.center().x, inner.bottom() - 42.),
        vec2(hud_w, 36.),
    );
    ui.painter().rect(
        hud_rect,
        12,
        HUD_BG,
        Stroke::new(1.0_f32, HUD_BORDER),
        StrokeKind::Inside,
    );
    ui.scope_builder(
        UiBuilder::new().max_rect(hud_rect.shrink2(vec2(10., 5.))),
        |ui| {
            ui.set_width(hud_w - 20.);
            host_controlled_hud(ui, s);
        },
    );
}
