use super::transfers::{limit_label, PRESETS};
use crate::{
    app::{can_host_capture, is_pure_controller, Dialog, Protected, State},
    icons::*,
    ipc_client::ClipboardPolicyDto,
    pin,
    theme::*,
    win32_overlay::{self as win, HotkeyAction, HotkeyParser},
};
use egui::*;
use moondrop_core::config::*;
use std::{
    collections::HashSet,
    net::{Ipv4Addr, Ipv6Addr},
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum StunFamily {
    V4,
    V6,
}

fn is_valid_stun_domain(domain: &str) -> bool {
    if domain.is_empty()
        || domain.len() > 253
        || domain.starts_with('.')
        || domain.ends_with('.')
        || domain.contains("..")
        || !domain
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return false;
    }
    domain.split('.').all(|label| {
        !label.is_empty() && label.len() <= 63 && !label.starts_with('-') && !label.ends_with('-')
    })
}

/// Parses and strictly validates comma/semicolon/newline-separated STUN override entries (`N3-06`).
pub(crate) fn validate_stun_list(
    raw: &str,
    family: StunFamily,
    label: &str,
) -> Result<Vec<String>, String> {
    let mut validated = Vec::new();
    let mut seen = HashSet::new();
    for entry in raw.split([',', ';', '\n']) {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.contains("://") {
            return Err(format!(
                "{label}中的「{trimmed}」不能包含协议前缀（://），请仅填写 host:port"
            ));
        }
        if trimmed
            .get(..4)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("txt:"))
        {
            return Err(format!("{label}不支持 txt: 记录格式：{trimmed}"));
        }
        if trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(format!(
                "{label}中的「{trimmed}」包含空白或控制字符，请使用逗号分隔多个地址"
            ));
        }
        let parsed = reqwest::Url::parse(&format!("stun://{trimmed}")).map_err(|_| {
            format!("{label}中的「{trimmed}」格式无效，请填写有效的 host:port（如 stun.example.com:3478）")
        })?;
        if !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.query().is_some()
            || parsed.fragment().is_some()
            || !parsed.path().is_empty()
        {
            return Err(format!(
                "{label}中的「{trimmed}」不能包含账号凭据、路径或查询参数"
            ));
        }
        let Some(host_str) = parsed.host_str().filter(|h| !h.is_empty()) else {
            return Err(format!("{label}中的「{trimmed}」缺少有效主机名"));
        };
        let Some(port) = parsed.port().filter(|p| *p != 0) else {
            return Err(format!(
                "{label}中的「{trimmed}」缺少有效端口（需为 1–65535）"
            ));
        };
        let canonical_host = if host_str.starts_with('[') && host_str.ends_with(']') {
            let inner = &host_str[1..host_str.len() - 1];
            let Ok(ip) = inner.parse::<Ipv6Addr>() else {
                return Err(format!("{label}中的 IPv6 地址无效：{trimmed}"));
            };
            if family == StunFamily::V4 {
                return Err(format!(
                    "{label}仅支持 IPv4 或域名地址，不能填写 IPv6 地址：{trimmed}"
                ));
            }
            if ip.is_unspecified()
                || ip.is_loopback()
                || ip.is_multicast()
                || ip.to_ipv4_mapped().is_some()
            {
                return Err(format!(
                    "{label}不能使用回环、未指定、多播或 IPv4 映射 IPv6 地址：{trimmed}"
                ));
            }
            format!("[{ip}]")
        } else if let Ok(ip) = host_str.parse::<Ipv4Addr>() {
            if family == StunFamily::V6 {
                return Err(format!(
                    "{label}仅支持 IPv6（[addr]:port）或域名地址，不能填写 IPv4 地址：{trimmed}"
                ));
            }
            if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() || ip.is_broadcast() {
                return Err(format!(
                    "{label}不能使用回环、未指定、多播或广播地址：{trimmed}"
                ));
            }
            ip.to_string()
        } else {
            if !is_valid_stun_domain(host_str) {
                return Err(format!(
                    "{label}中的域名「{host_str}」包含非法字符（仅允许字母、数字、连字符和点）"
                ));
            }
            host_str.to_ascii_lowercase()
        };
        let canonical = format!("{canonical_host}:{port}");
        if seen.insert(canonical.clone()) {
            validated.push(canonical);
        }
    }
    Ok(validated)
}

/// Validates coordination server URLs (must be non-empty valid `http://` or `https://` with host).
pub(crate) fn validate_coord_urls(raw_urls: &[String]) -> Result<Vec<String>, String> {
    let mut cleaned = Vec::new();
    let mut seen = HashSet::new();
    for raw in raw_urls {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let url = reqwest::Url::parse(trimmed).map_err(|_| {
            format!("协调节点 URL 格式无效：{trimmed}（请填写有效的 http:// 或 https:// 地址）")
        })?;
        if !matches!(url.scheme(), "http" | "https")
            || url.host_str().is_none_or(|h| h.trim().is_empty())
        {
            return Err(format!(
                "协调节点 URL 必须包含有效的 http:// 或 https:// 协议及主机名：{trimmed}"
            ));
        }
        if seen.insert(trimmed.to_owned()) {
            cleaned.push(trimmed.to_owned());
        }
    }
    if cleaned.is_empty() {
        return Err("请至少填写一个有效的协调节点 URL（http:// 或 https://）".into());
    }
    Ok(cleaned)
}

#[derive(Default)]
pub(crate) struct Editor {
    pub submitted: bool,
    pub tab: usize,
    pub autostart: bool,
    pub service: &'static str,
    pub recording: Option<HotkeyAction>,
    pub show_advanced_net: bool,
    pub show_security_cert: bool,
    draft: Option<DaemonConfig>,
    clipboard_draft: Option<ClipboardPolicyDto>,
    pin: String,
    confirm: String,
    lock: bool,
    custom: bool,
    pub(crate) terminal_sources_input: String,
    pub(crate) stun_udp_input: String,
    pub(crate) stun_tcp_input: String,
    pub(crate) stun_ipv6_input: String,
    pub(crate) error: String,
}

fn terminal_sources(input: &str) -> Result<Vec<String>, String> {
    if input.trim().is_empty() {
        return Ok(Vec::new());
    }
    let mut seen = HashSet::new();
    let mut ids = Vec::new();
    for id in input
        .split([',', '\n'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err(
                "来源设备 ID 只能包含英文字母、数字、点、短横线和下划线，请用逗号或换行分隔".into(),
            );
        }
        if seen.insert(id) {
            ids.push(id.to_owned());
        }
    }
    if ids.is_empty() {
        return Err("请填写有效的来源设备 ID，或清空列表以允许同账号设备".into());
    }
    Ok(ids)
}

impl Editor {
    pub(crate) fn sync_stun_inputs_from(&mut self, cfg: &DaemonConfig) {
        self.stun_udp_input = cfg.mesh_stun_udp_override.join(", ");
        self.stun_tcp_input = cfg.mesh_stun_tcp_override.join(", ");
        self.stun_ipv6_input = cfg.mesh_stun_ipv6_override.join(", ");
    }

    // Saving replaces the entire daemon config. Rebase unedited fields when
    // another surface (e.g. the tray) changes settings during a form edit.
    pub fn refresh(&mut self, old: &DaemonConfig, new: &DaemonConfig) {
        if old.client_lock_pin_hash != new.client_lock_pin_hash {
            self.reset();
            return;
        }
        if let Some(draft) = &mut self.draft {
            let mut updated = new.clone();
            macro_rules! retain_edits {
                ($($field:ident),*)=>{$(
                    if draft.$field!=old.$field {updated.$field.clone_from(&draft.$field);}
                )*}
            }
            if self.tab == 1 {
                if self.terminal_sources_input == old.terminal.allowed_source_device_ids.join(", ")
                {
                    self.terminal_sources_input = new.terminal.allowed_source_device_ids.join(", ");
                }
                retain_edits!(
                    allow_control,
                    allow_file_drop,
                    terminal,
                    capture,
                    wol_enabled,
                    prevent_sleep,
                    shared_drive_enabled,
                    shared_drive_dir,
                    shared_drive_quota_gb,
                    target_dir,
                    conflict_policy,
                    auto_copy_clipboard,
                    close_behavior
                );
            } else if self.tab == 3 {
                retain_edits!(
                    proxy,
                    max_upload_mbps,
                    route_policy,
                    allow_cloud_relay_emergency,
                    cloud_relay_max_bitrate_kbps,
                    cloud_relay_max_upload_mbps,
                    bypass_proxy_tun,
                    coord_urls,
                    mesh_relays_override,
                    mesh_transport_mode,
                    mesh_force_bgp_relay,
                    mesh_enable_kcp_proxy,
                    mesh_enable_udp_fec,
                    mesh_stun_udp_override,
                    mesh_stun_tcp_override,
                    mesh_stun_ipv6_override
                );
                if self.stun_udp_input == old.mesh_stun_udp_override.join(", ") {
                    self.stun_udp_input = new.mesh_stun_udp_override.join(", ");
                }
                if self.stun_tcp_input == old.mesh_stun_tcp_override.join(", ") {
                    self.stun_tcp_input = new.mesh_stun_tcp_override.join(", ");
                }
                if self.stun_ipv6_input == old.mesh_stun_ipv6_override.join(", ") {
                    self.stun_ipv6_input = new.mesh_stun_ipv6_override.join(", ");
                }
            }
            *draft = updated;
        }
    }

    pub fn refresh_clipboard(&mut self, old: ClipboardPolicyDto, new: ClipboardPolicyDto) {
        if let Some(draft) = &mut self.clipboard_draft {
            let mut updated = new;
            if draft.allow_clipboard_read != old.allow_clipboard_read {
                updated.allow_clipboard_read = draft.allow_clipboard_read;
            }
            if draft.allow_clipboard_write != old.allow_clipboard_write {
                updated.allow_clipboard_write = draft.allow_clipboard_write;
            }
            *draft = updated;
        }
    }

    pub fn reset(&mut self) {
        *self = Self {
            tab: self.tab,
            autostart: self.autostart,
            service: self.service,
            show_advanced_net: self.show_advanced_net,
            show_security_cert: self.show_security_cert,
            ..Default::default()
        }
    }
}

fn card(ui: &mut Ui, body: impl FnOnce(&mut Ui)) {
    lunar_card(ui, |ui| {
        ui.spacing_mut().item_spacing.y = 6.;
        body(ui);
    });
}

fn divider(ui: &mut Ui) {
    let (r, _) = ui.allocate_exact_size(vec2(ui.available_width(), 1.), Sense::hover());
    ui.painter().hline(
        r.x_range(),
        r.center().y,
        Stroke::new(1_f32, BORDER_DIVIDER),
    );
}

fn row(ui: &mut Ui, title: &str, hint: &str, control: impl FnOnce(&mut Ui)) {
    let h = if hint.is_empty() { 38. } else { 52. };
    ui.push_id(title, |ui| {
        ui.allocate_ui_with_layout(
            vec2(ui.available_width(), h),
            Layout::left_to_right(Align::Center),
            |ui| {
                let w = if hint.is_empty() {
                    ui.available_width() * 0.44
                } else {
                    (ui.available_width() - 120.).max(220.)
                };
                ui.allocate_ui_with_layout(vec2(w, h), Layout::top_down(Align::Min), |ui| {
                    ui.spacing_mut().item_spacing.y = 2.;
                    ui.add_space(if hint.is_empty() { 7. } else { 3. });
                    ui.add(
                        Label::new(RichText::new(title).size(14.).color(TEXT_PRIMARY)).truncate(),
                    )
                    .on_hover_text(title);
                    if !hint.is_empty() {
                        ui.add(
                            Label::new(RichText::new(hint).size(12.).color(TEXT_MUTED)).truncate(),
                        )
                        .on_hover_text(hint);
                    }
                });
                ui.with_layout(Layout::right_to_left(Align::Center), control);
            },
        );
    });
}

/// Horizontal settings row reserving an explicit `right_w` column so wide right-side controls
/// never overlap the title or hint text (`N3-07`).
fn row_wide(ui: &mut Ui, title: &str, hint: &str, right_w: f32, control: impl FnOnce(&mut Ui)) {
    let h = if hint.is_empty() { 38. } else { 52. };
    ui.push_id(title, |ui| {
        ui.allocate_ui_with_layout(
            vec2(ui.available_width(), h),
            Layout::left_to_right(Align::Center),
            |ui| {
                let w = (ui.available_width() - right_w).max(180.);
                ui.allocate_ui_with_layout(vec2(w, h), Layout::top_down(Align::Min), |ui| {
                    ui.spacing_mut().item_spacing.y = 2.;
                    ui.add_space(if hint.is_empty() { 7. } else { 3. });
                    ui.add(
                        Label::new(RichText::new(title).size(14.).color(TEXT_PRIMARY)).truncate(),
                    )
                    .on_hover_text(title);
                    if !hint.is_empty() {
                        ui.add(
                            Label::new(RichText::new(hint).size(12.).color(TEXT_MUTED)).truncate(),
                        )
                        .on_hover_text(hint);
                    }
                });
                ui.with_layout(Layout::right_to_left(Align::Center), control);
            },
        );
    });
}

/// Stacked settings row placing title + hint cleanly on top and full-width horizontal controls
/// directly below to eliminate widget-over-text overlap (`N3-07`).
fn row_stacked(ui: &mut Ui, title: &str, hint: &str, controls: impl FnOnce(&mut Ui)) {
    ui.push_id(title, |ui| {
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = 4.;
            ui.label(RichText::new(title).size(14.).color(TEXT_PRIMARY));
            if !hint.is_empty() {
                ui.label(RichText::new(hint).size(12.).color(TEXT_MUTED));
            }
            ui.add_space(2.);
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = vec2(8., 6.);
                controls(ui);
            });
        });
    });
}

fn toggle(ui: &mut Ui, title: &str, hint: &str, value: &mut bool) {
    row(ui, title, hint, |ui| {
        fluent_toggle(ui, value);
    });
}

fn choice<T: Copy + PartialEq>(ui: &mut Ui, title: &str, value: &mut T, options: &[(T, &str)]) {
    let current = options
        .iter()
        .find(|(v, _)| v == value)
        .map_or("", |(_, s)| *s);
    row(ui, title, "", |ui| {
        ComboBox::from_id_salt(title)
            .width(244.)
            .selected_text(current)
            .show_ui(ui, |ui| {
                for &(item, label) in options {
                    ui.selectable_value(value, item, label);
                }
            });
    });
}

fn edit(ui: &mut Ui, title: &str, text: &mut String, secret: bool) {
    row(ui, title, "", |ui| {
        ui.add(
            TextEdit::singleline(text)
                .password(secret)
                .desired_width((ui.available_width() - 12.).max(180.))
                .margin(Margin::symmetric(8, 5)),
        );
    });
}

fn optional(ui: &mut Ui, title: &str, target: &mut Option<String>, secret: bool) {
    let mut text = target.clone().unwrap_or_default();
    edit(ui, title, &mut text, secret);
    *target = (!text.is_empty()).then_some(text);
}

pub fn page(ui: &mut Ui, s: &mut State) {
    let mut apply = false;
    let mut revert = false;
    let tab = s.settings.tab;
    let locked = tab == 1 && s.cfg.client_lock_pin_hash.is_some() && !s.unlocked;
    let explicit = (tab == 1 && !locked) || tab == 3;

    ui.horizontal(|ui| {
        ui.label(heading("偏好设置", 22.));
        ui.add_space(12.);
        let mut selected = tab;
        Frame::new()
            .fill(BG_SURFACE_SUBTLE)
            .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
            .corner_radius(12)
            .inner_margin(Margin::same(3))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 3.;
                    for (i, text) in ["画面与声音", "本机与安全", "键鼠与手柄", "网络与诊断"]
                        .iter()
                        .enumerate()
                    {
                        let active = i == tab;
                        let mut btn = Button::new(
                            RichText::new(*text)
                                .font(if active {
                                    bold(13.)
                                } else {
                                    FontId::proportional(13.)
                                })
                                .color(if active { ACCENT_BLUE } else { TEXT_SECONDARY }),
                        )
                        .min_size(vec2(90., 28.))
                        .corner_radius(9);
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
                            selected = i;
                        }
                    }
                });
            });
        if explicit {
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                apply = ui
                    .add_enabled_ui(!s.is_saving_settings(), |ui| primary(ui, "保存更改"))
                    .inner
                    .clicked();
                revert = subtle_pill(ui, "还原", vec2(62., 32.)).clicked();
            });
        }
        if selected != tab || revert {
            s.settings.reset();
            s.settings.tab = selected;
            if selected == 1 && s.status.is_some() {
                s.send(crate::ipc_client::Command::FetchClipboardPolicy);
            }
            if selected == 3 {
                s.send(crate::ipc_client::Command::FetchStatus);
            }
            if selected == 1 && !s.unlocked && s.cfg.client_lock_pin_hash.is_some() {
                s.protected(Protected::Security)
            }
        }
    });
    if s.settings.tab != tab || revert {
        return;
    }

    if !s.settings.error.is_empty() {
        ui.add_space(6.);
        Frame::new()
            .fill(ACCENT_ROSE_SOFT)
            .corner_radius(10)
            .inner_margin(Margin::symmetric(12, 8))
            .show(ui, |ui| {
                ui.colored_label(ACCENT_ROSE, &s.settings.error);
            });
    }
    ui.add_space(10.);

    let mut cfg = s.settings.draft.take().unwrap_or_else(|| {
        s.settings.lock = s.cfg.client_lock_pin_hash.is_some();
        s.settings.custom = !PRESETS.iter().any(|(r, _)| *r == s.cfg.max_upload_mbps);
        s.settings.terminal_sources_input = s.cfg.terminal.allowed_source_device_ids.join(", ");
        s.settings.sync_stun_inputs_from(&s.cfg);
        s.cfg.clone()
    });
    let mut clipboard = s
        .settings
        .clipboard_draft
        .take()
        .unwrap_or(s.clipboard_policy);

    ScrollArea::vertical()
        .id_salt(("settings-v2", tab))
        .auto_shrink([false, true])
        .show(ui, |ui| {
            ui.set_width(ui.available_width() - 4.);
            ui.spacing_mut().item_spacing.y = 12.;
            ui.add_enabled_ui(!s.is_saving_settings(), |ui| match tab {
                0 => display_audio(ui, &mut cfg),
                1 if locked => card(ui, |ui| {
                    row_wide(
                        ui,
                        "偏好设置已锁定",
                        "验证本机安全 PIN 后可修改本机与安全设置。",
                        136.,
                        |ui| {
                            if primary(ui, "解锁设置").clicked() {
                                s.protected(Protected::Security)
                            }
                        },
                    );
                }),
                1 => host_security(ui, s, &mut cfg, &mut clipboard),
                2 => input_gamepad(ui, s, &mut cfg),
                _ => network_diagnostics(ui, s, &mut cfg),
            });
        });

    if explicit {
        if apply {
            s.settings.error.clear();
            if tab == 1 {
                match terminal_sources(&s.settings.terminal_sources_input) {
                    Ok(ids) => cfg.terminal.allowed_source_device_ids = ids,
                    Err(err) => {
                        s.settings.error = err;
                        s.settings.draft = Some(cfg);
                        s.settings.clipboard_draft = Some(clipboard);
                        return;
                    }
                }
                if !s.settings.lock {
                    cfg.client_lock_pin_hash = None
                } else if cfg.client_lock_pin_hash.is_none()
                    || !s.settings.pin.is_empty()
                    || !s.settings.confirm.is_empty()
                {
                    let pin = &s.settings.pin;
                    if !(4..=16).contains(&pin.len())
                        || !pin.bytes().all(|n| n.is_ascii_digit())
                        || pin != &s.settings.confirm
                    {
                        s.settings.error = "请两次输入相同的 4 至 16 位数字 PIN".into();
                        s.settings.draft = Some(cfg);
                        s.settings.clipboard_draft = Some(clipboard);
                        return;
                    }
                    cfg.client_lock_pin_hash = Some(pin::hash_pin(pin));
                }
            }
            if tab == 3 {
                match validate_coord_urls(&cfg.coord_urls) {
                    Ok(valid_urls) => cfg.coord_urls = valid_urls,
                    Err(err) => {
                        s.settings.error = err;
                        s.settings.draft = Some(cfg);
                        s.settings.clipboard_draft = Some(clipboard);
                        return;
                    }
                }
                if cfg.proxy.mode != ProxyMode::None
                    && cfg.proxy.url.as_deref().is_none_or(|s| s.trim().is_empty())
                {
                    s.settings.error = "请填写代理地址".into();
                    s.settings.draft = Some(cfg);
                    s.settings.clipboard_draft = Some(clipboard);
                    return;
                }
                let udp = match validate_stun_list(
                    &s.settings.stun_udp_input,
                    StunFamily::V4,
                    "STUN UDP 服务器列表",
                ) {
                    Ok(v) => v,
                    Err(err) => {
                        s.settings.error = err;
                        s.settings.draft = Some(cfg);
                        s.settings.clipboard_draft = Some(clipboard);
                        return;
                    }
                };
                let tcp = match validate_stun_list(
                    &s.settings.stun_tcp_input,
                    StunFamily::V4,
                    "STUN TCP 服务器列表",
                ) {
                    Ok(v) => v,
                    Err(err) => {
                        s.settings.error = err;
                        s.settings.draft = Some(cfg);
                        s.settings.clipboard_draft = Some(clipboard);
                        return;
                    }
                };
                let ipv6 = match validate_stun_list(
                    &s.settings.stun_ipv6_input,
                    StunFamily::V6,
                    "STUN IPv6 服务器列表",
                ) {
                    Ok(v) => v,
                    Err(err) => {
                        s.settings.error = err;
                        s.settings.draft = Some(cfg);
                        s.settings.clipboard_draft = Some(clipboard);
                        return;
                    }
                };
                cfg.mesh_stun_udp_override = udp;
                cfg.mesh_stun_tcp_override = tcp;
                cfg.mesh_stun_ipv6_override = ipv6;
                s.settings.sync_stun_inputs_from(&cfg);
            }
            s.settings.submitted = true;
            s.settings.draft = Some(cfg.clone());
            s.settings.clipboard_draft = Some(clipboard);
            if tab == 1 {
                let clipboard_changed = clipboard != s.clipboard_policy;
                let cfg_changed = cfg != s.cfg;
                if clipboard_changed && !cfg_changed {
                    s.save_clipboard_policy(clipboard);
                } else if clipboard_changed {
                    s.save(cfg);
                    s.save_clipboard_policy(clipboard);
                } else {
                    s.save(cfg);
                }
            } else {
                s.save(cfg);
            }
        } else {
            s.settings.draft = Some(cfg);
            s.settings.clipboard_draft = Some(clipboard);
        }
    } else if !locked && cfg != s.cfg && !s.is_saving_settings() {
        s.save(cfg)
    }
}

fn display_audio(ui: &mut Ui, c: &mut DaemonConfig) {
    card(ui, |ui| {
        ui.label(heading("画质与屏幕形态", 15.));
        let stream = &mut c.stream;
        choice(
            ui,
            "默认屏幕形态",
            &mut stream.desktop_mode,
            &[
                (DesktopMode::Physical, "物理桌面（直接显示主显示器）"),
                (
                    DesktopMode::VirtualIsolated,
                    "独立虚拟屏（保留原桌面布局不动）",
                ),
                (
                    DesktopMode::VirtualPrivacy,
                    "防窥黑屏（熄灭对方物理显示器）",
                ),
            ],
        );
        divider(ui);
        choice(
            ui,
            "默认画质与帧率",
            &mut stream.preset,
            &StreamPreset::ALL.map(|preset| (preset, preset.label())),
        );
        divider(ui);
        choice(
            ui,
            "画面锐度策略",
            &mut stream.encoder_profile,
            &[
                (
                    EncoderProfile::UltraSharp,
                    "超清画质（推荐 · 细节与文字最锐利）",
                ),
                (EncoderProfile::Balanced, "均衡流畅（清晰度与响应均衡）"),
                (
                    EncoderProfile::EsportsLowLatency,
                    "极速响应（极限压低编码耗时）",
                ),
                (EncoderProfile::WanStable, "跨网稳态 · 低突发 VBV 5%"),
            ],
        );
        ui.label(
            RichText::new("跨网时，默认的超清画质自动切换为跨网稳态，手动选择的其他档位保持不变。")
                .size(12.)
                .color(TEXT_MUTED),
        );
        divider(ui);
        toggle(
            ui,
            "文字锐利增强",
            "消除远程代码与文档彩边，清晰度接近本地显示；若硬件不支持将自动回落",
            &mut stream.yuv444,
        );
        toggle(
            ui,
            "跨网允许 YUV 4:4:4",
            "默认关闭，跨网 HEVC / AV1 使用 4:2:0。需同时开启文字锐利增强。",
            &mut stream.wan_yuv444,
        );
        divider(ui);
        row_stacked(
            ui,
            "串流抗丢包 FEC",
            "局域网、IPv6、组网直连、中继或未知路线依次提高冗余。手动设置优先。",
            |ui| {
                if ui
                    .selectable_label(stream.fec_percentage.is_none(), "自动按路由 10/15/25/30%")
                    .clicked()
                {
                    stream.fec_percentage = None;
                }
                if ui
                    .selectable_label(stream.fec_percentage.is_some(), "手动")
                    .clicked()
                {
                    stream.fec_percentage.get_or_insert(10);
                }
                if let Some(fec) = stream.fec_percentage.as_mut() {
                    ui.add(DragValue::new(fec).range(10..=40).suffix("%"));
                    ui.label(RichText::new("10%–40%").size(12.).color(TEXT_MUTED));
                }
            },
        );
        divider(ui);
        let bitrate_hint = format!(
            "默认按网络自动匹配最佳码率（局域网 {}M / 跨网 {}M），也可手动固定 5～200 Mbps",
            stream.preset.lan_bitrate_kbps() / 1000,
            stream.preset.wan_bitrate_kbps() / 1000
        );
        row_wide(ui, "自定义视频码率", &bitrate_hint, 210., |ui| {
            let mut custom = stream.bitrate_kbps.is_some();
            if custom {
                let mut mbps = (stream.bitrate_kbps.unwrap_or(20_000) / 1000).clamp(5, 200);
                if ui
                    .add(DragValue::new(&mut mbps).range(5..=200).suffix(" Mbps"))
                    .changed()
                {
                    stream.bitrate_kbps = Some(mbps * 1000);
                }
            }
            if fluent_toggle(ui, &mut custom).changed() {
                stream.bitrate_kbps = if custom {
                    Some(stream.preset.default_bitrate_kbps())
                } else {
                    None
                };
            }
        });
        divider(ui);
        choice(
            ui,
            "默认显示窗口",
            &mut stream.display_mode,
            &[
                (
                    StreamDisplayMode::Borderless,
                    "无边框全屏（推荐 · 防黑屏零延迟）",
                ),
                (StreamDisplayMode::Windowed, "独立窗口（带标题栏可缩放）"),
                (StreamDisplayMode::Fullscreen, "独占全屏（隐藏顶部控制栏）"),
            ],
        );
        if stream.display_mode == StreamDisplayMode::Windowed {
            divider(ui);
            choice(
                ui,
                "独立窗口默认尺寸",
                &mut stream.window_size,
                &WindowSizePreset::ALL.map(|p| (p, p.label())),
            );
            if stream.preset.is_high_res() && stream.window_size.dimensions().is_some() {
                ui.colored_label(
                    TEXT_AMBER,
                    RichText::new("提示：在小窗口中缩放 2K/4K 画面会让文字略显发虚，建议优先使用「无边框全屏」。")
                        .size(12.),
                );
            }
        }
        divider(ui);
        choice(
            ui,
            "视频编码格式",
            &mut stream.video_codec,
            &[
                (StreamCodec::Auto, "自动优选（推荐）"),
                (StreamCodec::H264, "H.264（兼容性最佳）"),
                (StreamCodec::Hevc, "H.265 / HEVC（高画质低码率）"),
                (StreamCodec::Av1, "AV1（新一代高压缩）"),
            ],
        );
        divider(ui);
        toggle(
            ui,
            "启用 HDR 高动态范围",
            "需要主控与被控端显示器均支持 HDR",
            &mut stream.hdr,
        );
        divider(ui);
        toggle(
            ui,
            "画面角落显示性能统计",
            "实时展示帧率、网络延迟与解码耗时",
            &mut stream.performance_overlay,
        );
        divider(ui);
        toggle(
            ui,
            "连接期间保持本机常亮",
            "避免远程观看或操作时本机自动息屏锁屏",
            &mut stream.keep_awake,
        );
        divider(ui);
        toggle(
            ui,
            "断开画面时关闭远程应用",
            "仅在直连特定游戏/应用时按需开启，桌面模式建议关闭",
            &mut stream.quit_after,
        );
    });

    card(ui, |ui| {
        ui.label(heading("声音与控制栏", 15.));
        choice(
            ui,
            "远程音频声道",
            &mut c.stream.audio_config,
            &AudioConfigMode::ALL.map(|a| (a, a.label())),
        );
        divider(ui);
        toggle(
            ui,
            "被控端同步发声",
            "默认关闭避免双机回音；需要远端扬声器同时发声时开启",
            &mut c.stream.audio_on_host,
        );
        divider(ui);
        toggle(
            ui,
            "切回本机时自动静音",
            "远程窗口失去焦点后自动静音，切回时自动恢复",
            &mut c.stream.mute_on_focus_loss,
        );
        divider(ui);
        toggle(
            ui,
            "顶部控制栏自动贴边收起",
            "8 秒无操作后自动收成极简胶囊，减少遮挡远程标签栏",
            &mut c.dropzone_auto_collapse,
        );
        divider(ui);
        row_wide(
            ui,
            "顶部控制栏停靠位置",
            "连接时将自动置顶居中，方便随时切换画质与切回本机",
            148.,
            |ui| {
                if subtle_pill(ui, "恢复默认居中", vec2(0., 28.)).clicked() {
                    c.dropzone_offset_x = 0.0;
                }
            },
        );
    });
}

fn host_security(
    ui: &mut Ui,
    s: &mut State,
    c: &mut DaemonConfig,
    clipboard: &mut ClipboardPolicyDto,
) {
    card(ui, |ui| {
        ui.label(heading("本机守护与权限", 15.));
        let previous = s.settings.autostart;
        toggle(
            ui,
            "开机自动启动",
            s.settings.service,
            &mut s.settings.autostart,
        );
        if previous != s.settings.autostart {
            if let Err(e) = win::set_autostart_ui(s.settings.autostart) {
                s.settings.autostart = previous;
                s.notify(e.to_string())
            }
        }
        divider(ui);
        toggle(
            ui,
            "允许同账号设备远程控制本机",
            "关闭后其他设备将无法连接本机桌面",
            &mut c.allow_control,
        );
        divider(ui);
        toggle(
            ui,
            "允许接收文件与共享访问",
            "允许同账号设备向本机发送文件或访问共享空间",
            &mut c.allow_file_drop,
        );
        divider(ui);
        toggle(
            ui,
            "允许远端读取本机剪贴板",
            "默认关闭。开启后，同账号设备可拉取本机剪贴板文本",
            &mut clipboard.allow_clipboard_read,
        );
        divider(ui);
        toggle(
            ui,
            "允许远端写入本机剪贴板",
            "默认关闭。开启后，同账号设备可向本机推送写入剪贴板文本",
            &mut clipboard.allow_clipboard_write,
        );
        divider(ui);
        toggle(
            ui,
            "允许远程网络唤醒 (WOL)",
            "需同时在主板 BIOS 与网卡属性中启用网络唤醒",
            &mut c.wol_enabled,
        );
        divider(ui);
        choice(
            ui,
            "关闭主窗口时",
            &mut c.close_behavior,
            &[
                (CloseBehavior::HideToTray, "隐藏至系统托盘（推荐）"),
                (
                    CloseBehavior::ExitUiKeepService,
                    "关闭界面（保持后台守护在线）",
                ),
            ],
        );
    });

    card(ui, |ui| {
        ui.label(heading("全账号设备休眠管理", 15.));
        toggle(
            ui,
            "本机防休眠保护",
            "防止电脑进入休眠导致无法远程连接（强烈推荐开启）",
            &mut c.prevent_sleep,
        );
        divider(ui);
        let self_name = s
            .status
            .as_ref()
            .map(|st| st.device_name.clone())
            .unwrap_or_else(|| "本机".into());
        let local_summary = s
            .power_policies
            .get(&None)
            .map(|p| p.format_summary())
            .unwrap_or_else(|| "配置插电/电池自动休眠与笔记本合盖动作".into());
        row_wide(
            ui,
            &format!("{self_name}（本机）"),
            &local_summary,
            148.,
            |ui| {
                if subtle_pill(ui, "配置休眠策略", vec2(0., 28.)).clicked() {
                    s.open_power_policy_dialog(None, format!("{self_name}（本机）"));
                }
            },
        );
        for dev in s.devices.clone() {
            divider(ui);
            let pure_ctrl = is_pure_controller(&dev) || !can_host_capture(&dev);
            let summary = if pure_ctrl {
                "纯主控端 · 仅发起控制，无需配置休眠策略".into()
            } else {
                s.power_policies
                    .get(&Some(dev.device_id.clone()))
                    .map(|p| p.format_summary())
                    .unwrap_or_else(|| {
                        if dev.online {
                            "在线 · 可直接远程调整该设备的休眠与合盖策略".into()
                        } else {
                            "离线 · 设备上线后可远程调整休眠策略".into()
                        }
                    })
            };
            row_wide(ui, &dev.name, &summary, 148., |ui| {
                if pure_ctrl {
                    badge(ui, "纯主控端", BG_KEYCAP, ACCENT_BLUE);
                } else if ui
                    .add_enabled(dev.online, Button::new("配置休眠策略").corner_radius(14))
                    .clicked()
                {
                    s.open_power_policy_dialog(Some(dev.device_id.clone()), dev.name.clone());
                }
            });
        }
    });

    card(ui, |ui| {
        ui.horizontal(|ui| {
            ui.label(heading("本机共享空间与收件目录", 15.));
            if s.status.as_ref().is_some_and(|st| st.quic_listening) {
                badge(ui, "高速通道就绪", ACCENT_EMERALD_SOFT, ACCENT_EMERALD);
            }
        });
        toggle(
            ui,
            "开放本机共享空间",
            "允许同账号设备直接高速浏览和读写本机共享目录",
            &mut c.shared_drive_enabled,
        );
        divider(ui);
        ui.horizontal(|ui| {
            ui.label("共享空间位置");
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if button(ui, draw_folder_icon, "打开共享目录").clicked() {
                    let _ = std::fs::create_dir_all(&c.shared_drive_dir);
                    if let Err(e) = win::open_folder_in_explorer(&c.shared_drive_dir) {
                        s.notify(e.to_string())
                    }
                }
                if button(ui, draw_pencil_icon, "更改共享目录").clicked() {
                    if let Some(dir) = rfd::FileDialog::new()
                        .set_directory(&c.shared_drive_dir)
                        .pick_folder()
                    {
                        c.shared_drive_dir = dir.display().to_string()
                    }
                }
                ui.add(
                    Label::new(RichText::new(&c.shared_drive_dir).color(TEXT_SECONDARY)).truncate(),
                )
                .on_hover_text(&c.shared_drive_dir);
            });
        });
        divider(ui);
        let used_hint = s
            .status
            .as_ref()
            .map(|st| {
                format!(
                    "当前已用 {:.2} GB / {} GB（防止远程写入占满磁盘）",
                    st.shared_drive_used_bytes as f64 / (1024.0 * 1024.0 * 1024.0),
                    c.shared_drive_quota_gb
                )
            })
            .unwrap_or_else(|| "限制共享空间最大占用容量（1～4096 GB）".into());
        row_stacked(ui, "共享空间容量上限", &used_hint, |ui| {
            for preset in [10u64, 20, 50, 100, 200] {
                if ui
                    .selectable_label(c.shared_drive_quota_gb == preset, format!("{preset}G"))
                    .clicked()
                {
                    c.shared_drive_quota_gb = preset;
                }
            }
            let mut gb = c.shared_drive_quota_gb.clamp(1, 4096);
            if ui
                .add(DragValue::new(&mut gb).range(1..=4096).suffix(" GB"))
                .changed()
            {
                c.shared_drive_quota_gb = gb;
            }
        });
        divider(ui);
        ui.horizontal(|ui| {
            ui.label("快传文件接收目录");
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if button(ui, draw_folder_icon, "打开接收目录").clicked() {
                    if let Err(e) = win::open_folder_in_explorer(&c.target_dir) {
                        s.notify(e.to_string())
                    }
                }
                if button(ui, draw_pencil_icon, "更改接收目录").clicked() {
                    if let Some(dir) = rfd::FileDialog::new()
                        .set_directory(&c.target_dir)
                        .pick_folder()
                    {
                        c.target_dir = dir.display().to_string()
                    }
                }
                ui.add(Label::new(RichText::new(&c.target_dir).color(TEXT_SECONDARY)).truncate())
                    .on_hover_text(&c.target_dir);
            });
        });
        divider(ui);
        choice(
            ui,
            "同名文件处理方式",
            &mut c.conflict_policy,
            &[
                (ConflictPolicy::AutoRename, "自动编号保留两份"),
                (ConflictPolicy::Overwrite, "覆盖已有文件"),
                (ConflictPolicy::Skip, "跳过同名文件"),
            ],
        );
        divider(ui);
        toggle(
            ui,
            "收件完成自动复制路径",
            "收到快传文件后自动将落盘路径写入本机剪贴板",
            &mut c.auto_copy_clipboard,
        );
    });

    card(ui, |ui| {
        ui.label(heading("应急终端设置", 15.));
        toggle(
            ui,
            "允许同账号设备打开本机应急终端 (ConPTY)",
            "默认关闭。启用后仅以标准用户权限运行 PowerShell / CMD",
            &mut c.terminal.enabled,
        );
        row_stacked(
            ui,
            "允许的来源设备 ID（可选）",
            "用逗号或换行分隔。留空时，启用终端后允许同账号的所有设备访问。",
            |ui| {
                ui.add(
                    TextEdit::multiline(&mut s.settings.terminal_sources_input)
                        .desired_rows(2)
                        .desired_width(ui.available_width())
                        .hint_text("设备 ID，区分大小写"),
                );
            },
        );
        divider(ui);
        row_wide(
            ui,
            "默认应急终端 Shell",
            "远端或本机打开应急终端时优先使用的命令行环境",
            184.,
            |ui| {
                let mut is_cmd = c.terminal.default_shell.eq_ignore_ascii_case("cmd");
                for (cmd_val, label) in [(true, "CMD"), (false, "PowerShell")] {
                    if ui.selectable_label(is_cmd == cmd_val, label).clicked() {
                        is_cmd = cmd_val;
                        c.terminal.default_shell =
                            if cmd_val { "cmd" } else { "powershell" }.into();
                    }
                }
            },
        );
        divider(ui);
        toggle(
            ui,
            "启用内置 SSH 客户端与 DPAPI 凭据库",
            "支持通过内置组网/IPv6 连接 OpenSSH / Linux 主机并校验 TOFU 指纹",
            &mut c.terminal.allow_ssh_client,
        );
    });

    card(ui, |ui| {
        ui.label(heading("安全锁与本机采集服务凭据", 15.));
        toggle(
            ui,
            "启用设置 PIN 锁定",
            "修改本机安全权限或解绑设备前需要验证数字 PIN",
            &mut s.settings.lock,
        );
        if s.settings.lock {
            divider(ui);
            edit(
                ui,
                if c.client_lock_pin_hash.is_some() {
                    "更改 PIN（留空保持）"
                } else {
                    "设置 PIN（4 至 16 位数字）"
                },
                &mut s.settings.pin,
                true,
            );
            edit(ui, "确认 PIN", &mut s.settings.confirm, true);
        }
        divider(ui);
        let cert_lbl = if s.settings.show_security_cert {
            "收起安全证书与本地采集凭据"
        } else {
            "展开安全证书与本地采集凭据"
        };
        if disclosure_link(ui, cert_lbl, s.settings.show_security_cert, TEXT_MUTED).clicked() {
            s.settings.show_security_cert = !s.settings.show_security_cert;
        }
        if s.settings.show_security_cert {
            ui.label(
                RichText::new("本机采集服务本地控制凭据（仅限 127.0.0.1 回环）")
                    .size(13.)
                    .color(TEXT_SECONDARY),
            );
            edit(ui, "本地采集管理地址", &mut c.capture.web_url, false);
            optional(ui, "管理账号", &mut c.capture.username, false);
            optional(ui, "管理密码", &mut c.capture.password, true);
            divider(ui);
            ui.horizontal(|ui| {
                ui.label("本机安全证书指纹");
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.button("重置证书").clicked() {
                        s.dialog = Some(Dialog::Rotate)
                    }
                });
            });
            let fingerprint = if s.fingerprint.is_empty() {
                "暂未读取到本机公开证书"
            } else {
                &s.fingerprint
            };
            ui.add(
                Label::new(RichText::new(fingerprint).size(11.5).color(TEXT_MUTED))
                    .wrap()
                    .selectable(true),
            );
        }
    });
}

fn keycaps(ui: &mut Ui, shortcut: &str) {
    ui.spacing_mut().item_spacing.x = 4.;
    for key in shortcut.split('+').rev() {
        keycap_badge(ui, key)
    }
}

fn input_gamepad(ui: &mut Ui, s: &mut State, c: &mut DaemonConfig) {
    card(ui, |ui| {
        ui.horizontal(|ui| {
            ui.label(heading("输入响应与切回热键", 15.));
            badge(
                ui,
                if c.stream.low_latency {
                    "电竞低延迟已开"
                } else {
                    "标准模式"
                },
                if c.stream.low_latency {
                    ACCENT_EMERALD_SOFT
                } else {
                    BG_SURFACE_SUBTLE
                },
                if c.stream.low_latency {
                    ACCENT_EMERALD
                } else {
                    TEXT_SECONDARY
                },
            );
        });
        toggle(
            ui,
            "电竞级低延迟输入",
            "优先保障键鼠与手柄回报率，并自动在串流时平滑传输流量避免操作卡顿",
            &mut c.stream.low_latency,
        );
        divider(ui);
        row_stacked(
            ui,
            "顶部控制条长按热键",
            "串流期间按住即可呼出哥伦比娅月弧控制条（默认 LCtrl+LAlt）",
            |ui| {
                for preset in ["LCtrl+LAlt", "RCtrl+RAlt", "LCtrl+LShift", "LAlt+LShift"] {
                    let active = c.stream.bar_hold_hotkey.eq_ignore_ascii_case(preset);
                    let mut btn = Button::new(RichText::new(preset).size(11.5).color(if active {
                        Color32::WHITE
                    } else {
                        TEXT_PRIMARY
                    }))
                    .corner_radius(7);
                    btn = if active {
                        btn.fill(ACCENT_BLUE).stroke(Stroke::NONE)
                    } else {
                        btn.fill(BG_SURFACE_SUBTLE)
                            .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                    };
                    if ui
                        .add(btn)
                        .on_hover_cursor(CursorIcon::PointingHand)
                        .clicked()
                    {
                        c.stream.bar_hold_hotkey = preset.to_owned();
                    }
                }
            },
        );
        divider(ui);
        row_stacked(
            ui,
            "双击释放控制热键",
            "原生串流窗口内快速双击立即释放键鼠独占（默认 DoubleLCtrl）",
            |ui| {
                for preset in ["DoubleLCtrl", "DoubleRCtrl", "DoubleLAlt", "DoubleRAlt"] {
                    let active = c
                        .stream
                        .release_double_tap_hotkey
                        .eq_ignore_ascii_case(preset);
                    let mut btn = Button::new(RichText::new(preset).size(11.5).color(if active {
                        Color32::WHITE
                    } else {
                        TEXT_PRIMARY
                    }))
                    .corner_radius(7);
                    btn = if active {
                        btn.fill(ACCENT_BLUE).stroke(Stroke::NONE)
                    } else {
                        btn.fill(BG_SURFACE_SUBTLE)
                            .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                    };
                    if ui
                        .add(btn)
                        .on_hover_cursor(CursorIcon::PointingHand)
                        .clicked()
                    {
                        c.stream.release_double_tap_hotkey = preset.to_owned();
                    }
                }
            },
        );
        divider(ui);
        choice(
            ui,
            "脱离远程切回本机热键",
            &mut c.stream.escape_hotkey,
            &EscapeHotkeyMode::ALL.map(|m| (m, m.label())),
        );
        ui.colored_label(
            TEXT_MUTED,
            RichText::new("即使远程窗口正在接管全屏鼠标或系统键，也可随时按下此热键一键最小化或切回远程画面。")
                .size(12.),
        );
        divider(ui);
        choice(
            ui,
            "系统组合键转发到远程主机",
            &mut c.stream.capture_system_keys,
            &[
                (
                    CaptureSystemKeys::Always,
                    "始终转发（推荐 · Win / Alt+Tab / Alt+F4 等）",
                ),
                (CaptureSystemKeys::Fullscreen, "仅全屏时转发"),
                (CaptureSystemKeys::Never, "保留给本机"),
            ],
        );
    });

    card(ui, |ui| {
        ui.label(heading("游戏手柄支持", 15.));
        let driver_ok = s.status.as_ref().is_some_and(|st| st.gamepad_driver_ready);
        ui.horizontal(|ui| {
            badge(
                ui,
                &format!("本机已连接手柄：{} 个", s.local_gamepads),
                BG_KEYCAP,
                ACCENT_BLUE,
            );
            badge(
                ui,
                if driver_ok {
                    "虚拟手柄驱动已就绪"
                } else {
                    "虚拟手柄驱动未安装"
                },
                if driver_ok {
                    ACCENT_EMERALD_SOFT
                } else {
                    BG_AMBER_SOFT
                },
                if driver_ok {
                    ACCENT_EMERALD
                } else {
                    TEXT_AMBER
                },
            );
        });
        divider(ui);
        toggle(
            ui,
            "多手柄同时控制",
            "支持 Xbox / PlayStation / Switch 多只手柄同时接入",
            &mut c.stream.multi_controller,
        );
        divider(ui);
        toggle(
            ui,
            "后台手柄输入",
            "远程窗口失去焦点时仍保持手柄控制响应",
            &mut c.stream.background_gamepad,
        );
        divider(ui);
        toggle(
            ui,
            "任天堂手柄按键互换 (A/B · X/Y)",
            "适配 Switch Pro / Joy-Con 按键布局",
            &mut c.stream.swap_gamepad_buttons,
        );
    });

    card(ui, |ui| {
        ui.label(heading("鼠标与触控", 15.));
        toggle(
            ui,
            "办公绝对指针模式",
            "默认关闭以完整兼容桌面与 3D 视角游戏；纯办公偏好 1:1 绝对指针时可开启（画面内按 Ctrl+Alt+Shift+M 切换）",
            &mut c.stream.absolute_mouse,
        );
        divider(ui);
        toggle(ui, "鼠标左右键互换", "", &mut c.stream.mouse_buttons_swap);
        divider(ui);
        toggle(
            ui,
            "自然滚轮方向",
            "开启后采用类似 macOS 的反转滚轮方向",
            &mut c.stream.reverse_scroll_direction,
        );
        divider(ui);
        toggle(
            ui,
            "触屏模拟触控板",
            "在触控屏上以触控板手势移动远程指针",
            &mut c.stream.touchscreen_trackpad,
        );
    });

    let c = &mut c.hotkeys;
    if let Some(action) = s.settings.recording {
        let input = ui.input(|i| {
            i.events.iter().find_map(|e| match e {
                Event::Key {
                    key,
                    modifiers,
                    pressed: true,
                    repeat: false,
                    ..
                } => Some((*key, *modifiers)),
                _ => None,
            })
        });
        if let Some((key, mods)) = input {
            s.settings.error.clear();
            if key == Key::Escape {
                s.settings.recording = None
            } else {
                match HotkeyParser::format(key, mods) {
                    Ok(value) => {
                        let duplicate = HotkeyAction::ALL.into_iter().any(|a| {
                            a != action
                                && a.binding(c)
                                    .as_deref()
                                    .and_then(|v| v.as_deref())
                                    .is_some_and(|v| v.eq_ignore_ascii_case(&value))
                        });
                        if duplicate {
                            s.settings.error = "此快捷键已分配给其他功能".into()
                        } else {
                            if let Some(slot) = action.binding(c) {
                                *slot = Some(value);
                            }
                            s.settings.recording = None
                        }
                    }
                    Err(e) => s.settings.error = e.to_string(),
                }
            }
        }
    }

    card(ui, |ui| {
        ui.horizontal(|ui| {
            ui.label(heading("全局快捷键", 15.));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if subtle_pill(ui, "恢复默认", vec2(0., 28.)).clicked() {
                    *c = HotkeyConfig::default();
                    s.settings.recording = None;
                    s.settings.error.clear()
                }
            });
        });
        for (action, title) in HotkeyAction::ALL.into_iter().zip([
            "呼出/隐藏顶部控制栏",
            "打开文件空间",
            "切换传输限速保护",
            "紧急取消全部传输",
            "打开应急终端",
        ]) {
            divider(ui);
            row(ui, title, "", |ui| {
                if button(ui, draw_close_icon, "清除快捷键").clicked() {
                    if let Some(slot) = action.binding(c) {
                        *slot = None;
                    }
                    s.settings.recording = None;
                    s.settings.error.clear()
                }
                if button(ui, draw_pencil_icon, "录制快捷键").clicked() {
                    s.settings.recording = Some(action);
                    s.settings.error.clear()
                }
                if s.settings.recording == Some(action) {
                    ui.colored_label(ACCENT_BLUE, "请按下组合键（Esc 取消）");
                } else if let Some(value) = action.binding(c).as_deref().and_then(|v| v.as_deref())
                {
                    keycaps(ui, value)
                } else {
                    ui.colored_label(TEXT_MUTED, "未设置");
                }
            });
        }
    });

    card(ui, |ui| {
        ui.label(heading("远程画面内置快捷键速查", 15.));
        for (key, title) in [
            ("Q", "退出当前远程画面"),
            ("Z", "释放鼠标捕获"),
            ("F", "切换全屏显示"),
            ("S", "开关性能统计浮层"),
        ] {
            divider(ui);
            row(ui, title, "", |ui| {
                keycaps(ui, &format!("Ctrl+Alt+Shift+{key}"))
            });
        }
    });
}

fn clash_rules(c: &DaemonConfig) -> String {
    let mut rules = String::from("rules:\n");
    for exe in ["MoonDrop.exe", "moondrop-capture.exe"] {
        rules.push_str(&format!("  - PROCESS-NAME,{exe},DIRECT\n"));
    }
    rules.push_str("  - IP-CIDR,10.126.0.0/16,DIRECT,no-resolve\n");
    let mut seen = std::collections::HashSet::new();
    for raw in c
        .coord_urls
        .iter()
        .chain(c.mesh_relays_override.iter().map(|r| &r.url))
    {
        let Ok(url) = reqwest::Url::parse(raw.trim()) else {
            continue;
        };
        let Some(host) = url.host_str() else { continue };
        if !seen.insert(host.to_owned()) {
            continue;
        }
        if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
            rules.push_str(&format!("  - IP-CIDR,{ip}/32,DIRECT,no-resolve\n"));
        } else if let Ok(ip) = host.trim_matches(['[', ']']).parse::<std::net::Ipv6Addr>() {
            rules.push_str(&format!("  - IP-CIDR6,{ip}/128,DIRECT,no-resolve\n"));
        } else if host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'))
        {
            rules.push_str(&format!("  - DOMAIN,{host},DIRECT\n"));
        }
    }
    rules
}

#[cfg(test)]
#[test]
fn clash_direct_rules_use_only_configured_hosts_and_local_processes() {
    let cfg = DaemonConfig {
        coord_urls: [
            "https://203.0.113.5:443",
            "https://203.0.113.5:80",
            "https://203.0.113.6/path",
            "https://coord.test:8080",
            "",
        ]
        .map(String::from)
        .into(),
        ..Default::default()
    };
    assert_eq!(
        clash_rules(&cfg),
        concat!(
            "rules:\n",
            "  - PROCESS-NAME,MoonDrop.exe,DIRECT\n",
            "  - PROCESS-NAME,moondrop-capture.exe,DIRECT\n",
            "  - IP-CIDR,10.126.0.0/16,DIRECT,no-resolve\n",
            "  - IP-CIDR,203.0.113.5/32,DIRECT,no-resolve\n",
            "  - IP-CIDR,203.0.113.6/32,DIRECT,no-resolve\n",
            "  - DOMAIN,coord.test,DIRECT\n"
        )
    );
}

#[cfg(test)]
#[test]
fn network_refresh_preserves_pending_policy_edits() {
    let old = DaemonConfig::default();
    let mut edited = DaemonConfig {
        allow_cloud_relay_emergency: true,
        mesh_transport_mode: MeshTransportMode::TcpBgpAntiThrottle,
        mesh_enable_kcp_proxy: true,
        mesh_enable_udp_fec: true,
        mesh_force_bgp_relay: true,
        cloud_relay_max_bitrate_kbps: 4500,
        cloud_relay_max_upload_mbps: 2.3,
        bypass_proxy_tun: false,
        ..old.clone()
    };
    let mut editor = Editor {
        tab: 3,
        draft: Some(edited.clone()),
        ..Default::default()
    };
    let new = DaemonConfig {
        max_upload_mbps: Some(0.5),
        ..old.clone()
    };
    editor.refresh(&old, &new);
    edited.max_upload_mbps = new.max_upload_mbps;
    assert_eq!(editor.draft, Some(edited));
}

fn mesh_transport(ui: &mut Ui, c: &mut DaemonConfig) {
    card(ui, |ui| {
        ui.label(heading("跨网传输与抗丢包", 15.));
        row_stacked(ui, "组网传输模式", "", |ui| {
            ui.selectable_value(
                &mut c.mesh_transport_mode,
                MeshTransportMode::UdpPreferred,
                "UDP 优先（默认）",
            );
            ui.selectable_value(
                &mut c.mesh_transport_mode,
                MeshTransportMode::TcpBgpAntiThrottle,
                "TCP/BGP 抗限速",
            );
        });
        toggle(
            ui,
            "强制走 BGP 中继",
            "需开启云中继并配置可用的中继节点。",
            &mut c.mesh_force_bgp_relay,
        );
        let udp = c.mesh_transport_mode == MeshTransportMode::UdpPreferred;
        ui.add_enabled_ui(udp, |ui| {
            toggle(
                ui,
                "KCP 文件加速代理",
                "仅用于文件传输，需组网组件支持 KCP。",
                &mut c.mesh_enable_kcp_proxy,
            );
            toggle(
                ui,
                "组网 UDP FEC（实验）",
                "生效时，自动串流 FEC 降至 10%，避免双重冗余。",
                &mut c.mesh_enable_udp_fec,
            );
        });
        if !udp {
            ui.label(
                RichText::new("TCP/BGP 模式暂停 KCP 与 UDP FEC，切回 UDP 后恢复原选择。")
                    .size(12.)
                    .color(TEXT_MUTED),
            );
        }
    });
}

fn network_diagnostics(ui: &mut Ui, s: &mut State, c: &mut DaemonConfig) {
    super::apn_guide::banner(ui, s);
    mesh_transport(ui, c);

    card(ui, |ui| {
        ui.label(heading("双向 P2P 直连与云中继策略", 15.));
        toggle(
            ui,
            "允许云中继应急",
            "直连不可用或强制中继时允许使用云节点，消耗中继带宽",
            &mut c.allow_cloud_relay_emergency,
        );
        if c.allow_cloud_relay_emergency {
            ui.colored_label(
                TEXT_AMBER,
                "中继默认上限 12 Mbps，自建 BGP 中继最高支持 60 帧/秒。",
            );
            row(ui, "应急中继视频码率上限", "", |ui| {
                let mut mbps = f64::from(c.cloud_relay_max_bitrate_kbps) / 1000.;
                if ui
                    .add(
                        DragValue::new(&mut mbps)
                            .range(1.0..=50.0)
                            .speed(0.1)
                            .max_decimals(3)
                            .suffix(" Mbps"),
                    )
                    .changed()
                {
                    c.cloud_relay_max_bitrate_kbps = (mbps * 1000.).round() as u32;
                }
            });
            row(ui, "应急中继文件限速上限", "", |ui| {
                ui.add(
                    DragValue::new(&mut c.cloud_relay_max_upload_mbps)
                        .range(0.1..=20.0)
                        .speed(0.1)
                        .suffix(" MB/s"),
                );
            });
        }
        divider(ui);
        toggle(
            ui,
            "自动绕过代理 TUN（Clash / Mihomo）",
            "检测到系统代理虚拟网卡时自动直连，避免远程流量绕路导致高延迟",
            &mut c.bypass_proxy_tun,
        );
        divider(ui);
        choice(
            ui,
            "默认连接路由偏好",
            &mut c.route_policy,
            &RoutePolicy::ALL.map(|p| (p, p.label())),
        );
        divider(ui);
        row(ui, "文件上传限速保护", "", |ui| {
            let current = if s.settings.custom {
                "自定义".into()
            } else {
                limit_label(c.max_upload_mbps)
            };
            ComboBox::from_id_salt("rate")
                .width(230.)
                .selected_text(current)
                .show_ui(ui, |ui| {
                    for (rate, label) in PRESETS {
                        if ui
                            .selectable_label(
                                !s.settings.custom && rate == c.max_upload_mbps,
                                label,
                            )
                            .clicked()
                        {
                            c.max_upload_mbps = rate;
                            s.settings.custom = false
                        }
                    }
                    if ui.selectable_label(s.settings.custom, "自定义").clicked() {
                        s.settings.custom = true;
                        c.max_upload_mbps.get_or_insert(10.);
                    }
                });
        });
        if s.settings.custom {
            row(ui, "自定义上传上限", "", |ui| {
                ui.add(
                    DragValue::new(c.max_upload_mbps.get_or_insert(10.))
                        .speed(0.1)
                        .range(0.01..=100000.)
                        .suffix(" MB/s"),
                );
            });
        }
    });

    card(ui, |ui| {
        ui.label(heading("本机网络自检与一键修复", 15.));
        if let Some(status) = &s.status {
            if !status.local_ipv6_addrs.is_empty() {
                ui.colored_label(
                    ACCENT_EMERALD,
                    format!(
                        "本机公网 IPv6：已就绪（{} 个地址，支持跨网无 NAT 高速直连）",
                        status.local_ipv6_addrs.len()
                    ),
                );
            } else {
                ui.colored_label(
                    TEXT_AMBER,
                    "本机公网 IPv6：暂未获取（跨网直连可点击下方「一键修复物理网卡 IPv6」或查看热点 APN 教程）",
                );
            }
            if let Some(nat) = &status.mesh_nat_type {
                let nat_desc = match nat.as_str() {
                    "OpenInternet" | "NoPat" => "开放公网 · 最佳",
                    "FullCone" => "NAT1 全锥型 · 极佳",
                    "Restricted" => "NAT2 受限锥型 · 良好",
                    "PortRestricted" => "NAT3 端口受限锥 · 跨热点优先 IPv6 直连",
                    "SymmetricEasyInc" | "SymmetricEasyDec" => "NAT4 对称递增 · 跨网优先 IPv6 直连",
                    "Symmetric" => "NAT4 严格对称 · 跨网需 IPv6 或对端开端口",
                    _ => "检测中",
                };
                ui.colored_label(
                    TEXT_SECONDARY,
                    format!("本机 NAT 类型：{nat}（{nat_desc}）"),
                );
            }
            if let Some(tun) = &status.proxy_tun_detected {
                ui.colored_label(
                    TEXT_SECONDARY,
                    format!("检测到代理 TUN：{tun}，已自动维护 IPv4/IPv6 物理网关直连旁路。"),
                );
            }
        }
        ui.add_space(4.);
        ui.horizontal_wrapped(|ui| {
            if primary(ui, "一键修复物理网卡 IPv6")
                .on_hover_text("自动重新开启被优化软件或 VPN 关闭的以太网/Wi-Fi TCP/IPv6 协议")
                .clicked()
            {
                s.show_toast("正在检查并修复物理网卡 IPv6 绑定…");
                s.send(crate::ipc_client::Command::RepairIpv6);
            }
            if subtle_pill(ui, "手机热点加速教程 (APN)", vec2(0., 34.)).clicked() {
                s.open_apn_guide();
            }
            if subtle_pill(ui, "复制 Clash 直连规则", vec2(0., 34.))
                .on_hover_text("复制后粘贴到 Clash / Mihomo 规则列表最上方")
                .clicked()
            {
                if win::set_clipboard_text(&clash_rules(c)).is_ok() {
                    s.notify("已复制代理直连规则到剪贴板");
                } else {
                    s.notify("剪贴板暂不可用");
                }
            }
        });
    });

    // Collapsible advanced node / engine diagnostics card (keeps primary UI pristine)
    card(ui, |ui| {
        ui.horizontal(|ui| {
            ui.label(heading("高级节点与底层诊断", 15.));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let adv_lbl = if s.settings.show_advanced_net {
                    "收起高级项"
                } else {
                    "展开高级项"
                };
                if disclosure_link(ui, adv_lbl, s.settings.show_advanced_net, ACCENT_BLUE).clicked()
                {
                    s.settings.show_advanced_net = !s.settings.show_advanced_net;
                }
            });
        });
        if !s.settings.show_advanced_net {
            ui.colored_label(
                TEXT_MUTED,
                "包含自定义协调节点、内置组网 STUN 覆盖、系统代理与本地传输端口，普通使用无需调整。",
            );
            return;
        }

        divider(ui);
        choice(
            ui,
            "信令代理模式",
            &mut c.proxy.mode,
            &[
                (ProxyMode::None, "不使用代理"),
                (ProxyMode::Http, "HTTP 代理"),
                (ProxyMode::Socks5, "SOCKS5 代理"),
            ],
        );
        if c.proxy.mode != ProxyMode::None {
            divider(ui);
            optional(ui, "代理地址", &mut c.proxy.url, false);
        }
        divider(ui);
        while c.coord_urls.len() < 2 {
            c.coord_urls.push(String::new())
        }
        edit(ui, "主协调节点 URL", &mut c.coord_urls[0], false);
        divider(ui);
        edit(ui, "备用协调节点 URL", &mut c.coord_urls[1], false);
        if let Some(status) = &s.status {
            ui.horizontal(|ui| {
                ui.colored_label(
                    if status.coord_connected {
                        ACCENT_EMERALD
                    } else {
                        STATUS_OFFLINE
                    },
                    if status.coord_connected {
                        "● 节点在线"
                    } else {
                        "○ 节点未连接"
                    },
                );
                if let Some(url) = &status.active_coord_url {
                    ui.colored_label(TEXT_SECONDARY, url);
                }
            });
        }
        divider(ui);
        row(
            ui,
            "本地传输监听端口",
            "如需更改请修改 daemon.toml 后重启服务",
            |ui| keycap_badge(ui, &c.transfer_port.to_string()),
        );
        divider(ui);
        ui.label(heading(
            "内置组网 STUN 服务器覆盖（留空使用协调节点下发配置）",
            13.5,
        ));
        for (title, hint, input) in [
            (
                "STUN UDP 服务器列表",
                "多个地址用逗号分隔，例如 stun1.example.com:3478, stun2.example.com:3478",
                &mut s.settings.stun_udp_input,
            ),
            (
                "STUN TCP 服务器列表",
                "TCP 打洞探测备用地址（逗号分隔）",
                &mut s.settings.stun_tcp_input,
            ),
            (
                "STUN IPv6 服务器列表",
                "IPv6 公网探测地址（逗号分隔，例如 [240e:c2:1800:16:4000::13]:3478）",
                &mut s.settings.stun_ipv6_input,
            ),
        ] {
            row_stacked(ui, title, hint, |ui| {
                ui.add(
                    TextEdit::singleline(input)
                        .hint_text("留空沿用默认")
                        .desired_width(f32::INFINITY)
                        .margin(Margin::symmetric(8, 5)),
                );
            });
        }
    });
}

#[cfg(test)]
#[test]
fn stun_rejects_non_ascii_prefixes_and_txt_records() {
    for entry in ["测试:3478", "中文", "TXT:foo:3478"] {
        assert!(validate_stun_list(entry, StunFamily::V4, "STUN").is_err());
    }
}
