//! Columbina 3.0 Two-Column Minimalist Device Workbench.
//!
//! - Left column (~276px): airy Moon-Phase Device Cards + a dedicated pinned bottom
//!   "本机守护" card (this PC never pollutes the connectable device list).
//! - Right column: Columbina Lunar Night Hero Stage + clean 3-column inline parameter
//!   strip + quiet remote quick-launch, emergency terminal, & device-care row.
use super::{shared_drive, transfers};
use crate::{
    app::{
        can_dial_peer, can_host_capture, can_host_terminal, can_receive_drop, is_pure_controller,
        Page, Protected, State,
    },
    artwork::{draw_cover_image, draw_horizontal_scrim, hero_lunar_texture},
    icons::*,
    ipc_client::Command,
    theme::*,
    win32_overlay,
};
use egui::*;
use moondrop_core::{
    config::{
        DesktopMode, EncoderProfile, RoutePolicy, StreamDisplayMode, StreamPreset, WindowSizePreset,
    },
    protocol::{ConnectMode, DeviceSummary, RemotePowerAction, SessionState},
};

fn friendly_desktop_label(mode: DesktopMode) -> &'static str {
    match mode {
        DesktopMode::Physical => "物理桌面",
        DesktopMode::VirtualIsolated => "独立虚拟屏",
        DesktopMode::VirtualPrivacy => "防窥黑屏",
    }
}

fn friendly_desktop_desc(mode: DesktopMode) -> &'static str {
    match mode {
        DesktopMode::Physical => "直接显示对方主显示器画面",
        DesktopMode::VirtualIsolated => "创建独立副屏，不打乱原桌面布局",
        DesktopMode::VirtualPrivacy => "熄灭对方物理显示器，防旁人窥屏",
    }
}

fn friendly_encoder_label(profile: EncoderProfile) -> &'static str {
    match profile {
        EncoderProfile::UltraSharp => "超清画质",
        EncoderProfile::Balanced => "均衡流畅",
        EncoderProfile::EsportsLowLatency => "极速响应",
        EncoderProfile::WanStable => "跨网稳态",
    }
}

fn friendly_display_mode(mode: StreamDisplayMode) -> &'static str {
    match mode {
        StreamDisplayMode::Borderless => "无边框全屏",
        StreamDisplayMode::Windowed => "独立窗口",
        StreamDisplayMode::Fullscreen => "独占全屏",
    }
}

fn show_capture_busy(s: &State, d: &DeviceSummary) -> bool {
    if !d.capture_busy {
        return false;
    }
    let local_id = s.status.as_ref().and_then(|st| st.device_id.as_deref());
    match d.active_controller_device_id.as_deref() {
        Some(id) if !id.trim().is_empty() && Some(id) == local_id => s.is_native_stream_active(),
        _ => true,
    }
}

fn moon_phase_for(d: &DeviceSummary, busy: bool) -> MoonPhaseState {
    if !d.online {
        MoonPhaseState::Offline
    } else if busy {
        MoonPhaseState::Controlled
    } else if matches!(
        d.session_state,
        SessionState::Locked | SessionState::PreLogin
    ) {
        MoonPhaseState::Standby
    } else {
        MoonPhaseState::Online
    }
}

fn route(s: &State, d: &DeviceSummary) -> String {
    if !d.online {
        return "离线".into();
    }
    s.route_label(&d.device_id)
        .map(str::to_owned)
        .unwrap_or_else(|| {
            if !d.ipv6_addrs.is_empty() {
                "IPv6直连"
            } else if d.mesh_ip.is_some() {
                "内置组网"
            } else {
                "检测链路中"
            }
            .into()
        })
}

fn device_menu(ui: &mut Ui, s: &mut State, d: &DeviceSummary) {
    let id = &d.device_id;
    let pure_ctrl = is_pure_controller(d);
    let mut had_host_actions = false;
    if can_receive_drop(d) {
        had_host_actions = true;
        if ui.button("打开共享空间").clicked() {
            s.selected = Some(id.clone());
            s.page = Page::SharedDrive;
            s.files_tab = 0;
            shared_drive::refresh(s);
            ui.close();
        }
    }
    if can_host_terminal(d) {
        had_host_actions = true;
        if ui
            .button("打开应急终端 (ConPTY)")
            .on_hover_text("直连远端内置 PowerShell / CMD 应急运维终端")
            .clicked()
        {
            s.open_device_terminal(Some(id.clone()));
            ui.close();
        }
    }
    if can_host_capture(d) {
        had_host_actions = true;
        if ui.button("休眠与电源策略").clicked() {
            s.open_power_policy_dialog(Some(id.clone()), d.name.clone());
            ui.close();
        }
    }
    if can_dial_peer(d) {
        had_host_actions = true;
        if ui.button("重新测速链路").clicked() {
            s.send(Command::ProbeDevice(id.clone()));
            ui.close();
        }
    }
    if !pure_ctrl && d.wol_enabled {
        had_host_actions = true;
        if ui.button("远程唤醒 (WOL)").clicked() {
            s.send(Command::SendWol(id.clone()));
            ui.close();
        }
    }
    if had_host_actions {
        ui.separator();
    }
    if can_host_capture(d) && ui.button("修复连接授权").clicked() {
        s.selected = Some(id.clone());
        s.connect(ConnectMode::Pair);
        ui.close();
    }
    if ui.button("复制设备连接地址").clicked() {
        let address = d
            .ipv6_addrs
            .first()
            .or(d.mesh_ip.as_ref())
            .or(d.lan_addrs.first())
            .unwrap_or(&d.mesh_ipv4);
        if address.is_empty() {
            s.notify("该设备暂未上报可用地址");
        } else if win32_overlay::set_clipboard_text(address).is_ok() {
            s.notify("已复制设备地址到剪贴板");
        } else {
            s.notify("剪贴板暂不可用");
        }
        ui.close();
    }
    if can_host_capture(d) {
        ui.separator();
        for action in [
            RemotePowerAction::LockScreen,
            RemotePowerAction::Restart,
            RemotePowerAction::ForceRestart,
            RemotePowerAction::Shutdown,
            RemotePowerAction::ForceShutdown,
        ] {
            let text = if matches!(
                action,
                RemotePowerAction::ForceRestart | RemotePowerAction::ForceShutdown
            ) {
                RichText::new(action.label()).color(DANGER_RED)
            } else {
                RichText::new(action.label())
            };
            if ui.button(text).clicked() {
                s.selected = Some(id.clone());
                s.trigger_power(ui.ctx(), action);
                ui.close();
            }
        }
    }
    ui.separator();
    if ui
        .button(RichText::new("从账号解绑此设备").color(DANGER_RED))
        .clicked()
    {
        s.protected(Protected::Revoke(id.clone()));
        ui.close();
    }
}

/// Primary MoonDrop 2.0 Devices Workbench (Two-Column Split Canvas).
pub fn workbench(ui: &mut Ui, s: &mut State) {
    let total = ui.available_rect_before_wrap();
    let left_w = (total.width() * 0.285).clamp(242., 286.);
    let gap = 20.;
    let left_rect = Rect::from_min_size(total.min, vec2(left_w, total.height()));
    let right_rect = Rect::from_min_max(pos2(left_rect.right() + gap, total.top()), total.max);

    ui.scope_builder(UiBuilder::new().max_rect(left_rect), |ui| {
        left_device_column(ui, s);
    });
    ui.scope_builder(UiBuilder::new().max_rect(right_rect), |ui| {
        if s.is_being_controlled() {
            host_controlled_stage(ui, s);
        } else if let Some(d) = s.target().cloned() {
            focal_device_stage(ui, s, &d);
        } else {
            empty_device_stage(ui, s);
        }
    });
}

fn left_device_column(ui: &mut Ui, s: &mut State) {
    let online_count = s.devices.iter().filter(|d| d.online).count();
    let total_count = s.devices.len();

    ui.horizontal(|ui| {
        ui.label(heading("我的设备", 17.));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            badge(
                ui,
                &format!("{online_count}/{total_count} 在线"),
                if online_count > 0 {
                    ACCENT_EMERALD_SOFT
                } else {
                    BG_SURFACE_SUBTLE
                },
                if online_count > 0 {
                    ACCENT_EMERALD
                } else {
                    TEXT_MUTED
                },
            );
        });
    });
    ui.add_space(6.);

    // Reserve fixed space at bottom for the dedicated Local Host Guardian Card
    let local_card_h = 92.;
    let list_h = (ui.available_height() - local_card_h - 12.).max(120.);

    ui.allocate_ui_with_layout(
        vec2(ui.available_width(), list_h),
        Layout::top_down(Align::Min),
        |ui| {
            if s.devices.is_empty() {
                Frame::new()
                    .fill(BG_CARD)
                    .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                    .corner_radius(16)
                    .inner_margin(16)
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(heading("等待设备加入", 14.5));
                        ui.add_space(4.);
                        ui.colored_label(
                            TEXT_SECONDARY,
                            "在其他电脑安装并登录同一 MoonDrop 账号，设备将自动出现在这里。",
                        );
                    });
                return;
            }
            ScrollArea::vertical()
                .id_salt("device-cards-col")
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    ui.spacing_mut().item_spacing.y = 8.;
                    let devices = s.devices.clone();
                    for d in &devices {
                        device_card(ui, s, d);
                    }
                });
        },
    );

    ui.add_space(10.);
    local_guardian_card(ui, s, local_card_h);
}

fn device_card(ui: &mut Ui, s: &mut State, d: &DeviceSummary) {
    let selected = !s.is_being_controlled() && s.selected.as_ref() == Some(&d.device_id);
    let (r, res) = ui.allocate_exact_size(vec2(ui.available_width(), 68.), Sense::click());
    let p = ui.painter();

    let fill = if selected {
        BG_CARD
    } else if res.hovered() {
        Color32::from_rgb(0xFB, 0xFA, 0xFF)
    } else {
        Color32::from_rgb(0xFD, 0xFC, 0xFF)
    };
    let stroke = if selected {
        Stroke::new(1.5_f32, ACCENT_BLUE)
    } else if res.hovered() {
        Stroke::new(1.0_f32, BORDER_DASHED)
    } else {
        Stroke::new(1.0_f32, BORDER_SUBTLE)
    };
    p.rect(r, 15, fill, stroke, StrokeKind::Inside);

    if selected {
        // Subtle Columbina violet-to-rose lunar glow indicator bar
        let bar = Rect::from_center_size(r.left_center() + vec2(4.5, 0.), vec2(3.5, 30.));
        p.rect_filled(bar, 2, ACCENT_BLUE);
        p.circle_filled(bar.center_bottom() - vec2(0., 2.), 2.0, ACCENT_ROSE);
    }

    let busy = show_capture_busy(s, d);
    let phase = moon_phase_for(d, busy);
    draw_moon_phase(p, r.left_center() + vec2(27., 0.), 10.5, phase);

    let pure_ctrl = is_pure_controller(d);
    let right_tag: Option<(&str, Color32, Color32, f32)> = if pure_ctrl {
        Some(("纯主控端", BG_KEYCAP, ACCENT_BLUE, 54.))
    } else if busy {
        Some(("受控", ACCENT_ROSE_SOFT, ACCENT_ROSE, 34.))
    } else if d.online && !d.ipv6_addrs.is_empty() {
        Some(("IPv6", ACCENT_CYAN_SOFT, ACCENT_CYAN, 34.))
    } else if d.online && d.mesh_ip.is_some() {
        Some(("组网", BG_KEYCAP, ACCENT_BLUE, 34.))
    } else {
        None
    };
    let tag_w = right_tag.map_or(10., |(_, _, _, w)| w + 12.);
    let text_x = r.left() + 50.;
    let text_w = (r.right() - text_x - tag_w).max(60.);

    let mut name_job = egui::text::LayoutJob::simple_singleline(
        d.name.clone(),
        if selected {
            bold(14.)
        } else {
            FontId::proportional(14.)
        },
        if d.online {
            TEXT_PRIMARY
        } else {
            TEXT_SECONDARY
        },
    );
    name_job.wrap = egui::text::TextWrapping::truncate_at_width(text_w);
    let name_galley = p.layout_job(name_job);
    p.galley(pos2(text_x, r.top() + 14.), name_galley, TEXT_PRIMARY);

    let sub_text = if pure_ctrl {
        if d.online {
            "在线 · 仅发起控制".to_owned()
        } else {
            "离线 · 仅发起控制".to_owned()
        }
    } else if !d.online {
        "离线".to_owned()
    } else if busy {
        match d
            .active_controller_name
            .as_deref()
            .filter(|n| !n.is_empty())
        {
            Some(c) => format!("正由 {c} 控制"),
            None => "正被其他设备控制".to_owned(),
        }
    } else {
        let state_txt = match d.session_state {
            SessionState::Active => "在线",
            SessionState::Locked => "锁屏待登录",
            SessionState::PreLogin => "未登录可直连",
        };
        let rt = route(s, d);
        format!("{state_txt} · {rt}")
    };
    let sub_color = if !d.online {
        TEXT_MUTED
    } else if transfers::warning(&sub_text).is_some() {
        TEXT_AMBER
    } else {
        TEXT_SECONDARY
    };
    let mut sub_job =
        egui::text::LayoutJob::simple_singleline(sub_text, FontId::proportional(11.5), sub_color);
    sub_job.wrap = egui::text::TextWrapping::truncate_at_width(text_w);
    let sub_galley = p.layout_job(sub_job);
    p.galley(pos2(text_x, r.top() + 38.), sub_galley, sub_color);

    if let Some((tag, bg, fg, pill_w)) = right_tag {
        let tr = Rect::from_center_size(
            pos2(r.right() - pill_w * 0.5 - 8., r.top() + 23.),
            vec2(pill_w, 18.),
        );
        p.rect_filled(tr, 9, bg);
        p.text(tr.center(), Align2::CENTER_CENTER, tag, bold(10.), fg);
    }

    if res.on_hover_cursor(CursorIcon::PointingHand).clicked() {
        s.selected = Some(d.device_id.clone());
        s.page = Page::Device;
    }
}

fn local_guardian_card(ui: &mut Ui, s: &mut State, height: f32) {
    let st = s.status.as_ref();
    let local_name = st
        .map(|x| x.device_name.as_str())
        .filter(|n| !n.is_empty())
        .unwrap_or("本机")
        .to_owned();
    let controlled = s.is_being_controlled();
    let allow_ctrl = s.cfg.allow_control;
    let prevent_sleep = s.cfg.prevent_sleep;

    Frame::new()
        .fill(if controlled {
            ACCENT_ROSE_SOFT
        } else {
            BG_SURFACE_SUBTLE
        })
        .stroke(Stroke::new(
            1.0_f32,
            if controlled {
                ACCENT_ROSE.gamma_multiply(0.55)
            } else {
                BORDER_SUBTLE
            },
        ))
        .corner_radius(16)
        .inner_margin(Margin::symmetric(14, 11))
        .show(ui, |ui| {
            ui.set_min_height(height - 22.);
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                let (mr, _) = ui.allocate_exact_size(Vec2::splat(20.), Sense::hover());
                draw_moon_phase(
                    ui.painter(),
                    mr.center(),
                    7.5,
                    if controlled {
                        MoonPhaseState::Controlled
                    } else if allow_ctrl {
                        MoonPhaseState::Online
                    } else {
                        MoonPhaseState::Offline
                    },
                );
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 1.;
                    ui.add(Label::new(heading(&local_name, 13.)).truncate())
                        .on_hover_text(&local_name);
                    let status_line = if controlled {
                        "本机正在受控中"
                    } else if allow_ctrl && prevent_sleep {
                        "本机守护运行中 · 防休眠已开"
                    } else if allow_ctrl {
                        "本机守护运行中 · 允许被控"
                    } else {
                        "本机已关闭远程被控"
                    };
                    ui.label(RichText::new(status_line).size(11.).color(if controlled {
                        ACCENT_ROSE
                    } else {
                        TEXT_SECONDARY
                    }));
                });
            });
            ui.add_space(6.);
            ui.horizontal(|ui| {
                if ui
                    .add(
                        Button::new(
                            RichText::new(if allow_ctrl {
                                "被控：开"
                            } else {
                                "被控：关"
                            })
                            .size(11.5)
                            .color(if allow_ctrl {
                                ACCENT_BLUE
                            } else {
                                TEXT_SECONDARY
                            }),
                        )
                        .fill(BG_CARD)
                        .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                        .corner_radius(8),
                    )
                    .on_hover_cursor(CursorIcon::PointingHand)
                    .clicked()
                {
                    s.protected(Protected::Control);
                }
                if ui
                    .add(
                        Button::new(RichText::new("本机休眠").size(11.5).color(TEXT_PRIMARY))
                            .fill(BG_CARD)
                            .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                            .corner_radius(8),
                    )
                    .on_hover_cursor(CursorIcon::PointingHand)
                    .clicked()
                {
                    s.open_power_policy_dialog(None, format!("{local_name}（本机）"));
                }
            });
        });
}

fn focal_device_stage(ui: &mut Ui, s: &mut State, d: &DeviceSummary) {
    let busy = show_capture_busy(s, d);
    let pure_ctrl = is_pure_controller(d);
    let host_capture = can_host_capture(d);
    let host_terminal = can_host_terminal(d);
    let host_drop = can_receive_drop(d);
    let dialable = can_dial_peer(d);
    ScrollArea::vertical()
        .id_salt("focal-stage")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            super::apn_guide::banner(ui, s);

            // 1. Columbina Lunar Night Hero Stage Card
            let hero_h = 268.;
            let (hero_rect, _) =
                ui.allocate_exact_size(vec2(ui.available_width(), hero_h), Sense::hover());
            let tex = hero_lunar_texture(ui.ctx());
            draw_cover_image(ui, &tex, hero_rect, CornerRadius::same(20), 0.85, 0.42);
            draw_horizontal_scrim(
                ui.painter(),
                hero_rect,
                Color32::from_rgba_unmultiplied(0x10, 0x0D, 0x22, 234),
                Color32::from_rgba_unmultiplied(0x15, 0x11, 0x2D, 152),
                Color32::from_rgba_unmultiplied(0x14, 0x10, 0x2A, 32),
                0.56,
            );
            ui.painter().rect_stroke(
                hero_rect,
                20,
                Stroke::new(
                    1.0_f32,
                    Color32::from_rgba_unmultiplied(0x8C, 0x7A, 0xEE, 95),
                ),
                StrokeKind::Inside,
            );

            let content_rect = hero_rect.shrink2(vec2(26., 22.));
            ui.scope_builder(UiBuilder::new().max_rect(content_rect), |ui| {
                // Top row: status + clickable route pill on left, clean `···` overflow menu on right
                ui.horizontal(|ui| {
                    let (st_color, st_text) = status(d.online, d.session_state);
                    Frame::new()
                        .fill(Color32::from_rgba_unmultiplied(0x16, 0x12, 0x2D, 195))
                        .stroke(Stroke::new(
                            1.0_f32,
                            Color32::from_rgba_unmultiplied(0xD6, 0xCE, 0xFA, 60),
                        ))
                        .corner_radius(13)
                        .inner_margin(Margin::symmetric(10, 4))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 6.;
                                let (dot, _) =
                                    ui.allocate_exact_size(Vec2::splat(8.), Sense::hover());
                                ui.painter().circle_filled(dot.center(), 3.8, st_color);
                                ui.label(
                                    RichText::new(st_text)
                                        .size(12.)
                                        .color(Color32::from_rgb(0xF5, 0xF3, 0xFF)),
                                );
                            });
                        });

                    if pure_ctrl {
                        Frame::new()
                            .fill(Color32::from_rgba_unmultiplied(0x1B, 0x17, 0x38, 210))
                            .stroke(Stroke::new(
                                1.0_f32,
                                Color32::from_rgba_unmultiplied(0x8C, 0x7A, 0xEE, 130),
                            ))
                            .corner_radius(13)
                            .inner_margin(Margin::symmetric(10, 4))
                            .show(ui, |ui| {
                                ui.label(
                                    RichText::new("纯主控端")
                                        .font(bold(12.))
                                        .color(Color32::from_rgb(0xD8, 0xCE, 0xFF)),
                                );
                            });
                    } else if dialable {
                        let route_label = route(s, d);
                        let route_warn = transfers::warning(&route_label).is_some();
                        let route_fg = if route_warn {
                            Color32::from_rgb(0xFD, 0xCE, 0x6E)
                        } else {
                            Color32::from_rgb(0xA6, 0xEB, 0xFF)
                        };
                        let route_btn = dropdown_pill(
                            ui,
                            &route_label,
                            Color32::from_rgba_unmultiplied(0x16, 0x12, 0x2D, 195),
                            route_fg,
                            if route_warn {
                                Color32::from_rgba_unmultiplied(0xF5, 0x9E, 0x0B, 130)
                            } else {
                                Color32::from_rgba_unmultiplied(0x6F, 0xD8, 0xFF, 95)
                            },
                            vec2(0., 28.),
                        )
                        .on_hover_text("链路测速与连接模式切换");
                        Popup::menu(&route_btn).width(228.).show(|ui| {
                            if ui.button("立即重新测速").clicked() {
                                s.send(Command::ProbeDevice(d.device_id.clone()));
                                ui.close();
                            }
                            if ui.button("手机热点加速教程 (APN)").clicked() {
                                s.open_apn_guide();
                                ui.close();
                            }
                            ui.separator();
                            for policy in RoutePolicy::ALL {
                                if ui
                                    .selectable_label(s.cfg.route_policy == policy, policy.label())
                                    .clicked()
                                {
                                    s.update_route_policy(policy, false);
                                    ui.close();
                                }
                            }
                        });
                    }

                    let native_live_txt = (!pure_ctrl).then(|| {
                        s.active_native_stream
                            .as_ref()
                            .filter(|st| st.device_id == d.device_id)
                            .map(|st| st.state_badge_text())
                            .or_else(|| {
                                s.active_stream_telemetry()
                                    .filter(|t| t.target_device_id == d.device_id)
                                    .map(|tel| {
                                        let mbps = tel.bitrate_kbps as f32 / 1000.0;
                                        format!(
                                            "连接中 · {} {}FPS · {:.1}M · {}",
                                            tel.resolution, tel.fps, mbps, tel.route_label
                                        )
                                    })
                            })
                    }).flatten();
                    if let Some(live_txt) = native_live_txt {
                        Frame::new()
                            .fill(Color32::from_rgba_unmultiplied(0x10, 0x3A, 0x2C, 210))
                            .stroke(Stroke::new(
                                1.0_f32,
                                Color32::from_rgba_unmultiplied(0x34, 0xD3, 0x99, 130),
                            ))
                            .corner_radius(13)
                            .inner_margin(Margin::symmetric(10, 4))
                            .show(ui, |ui| {
                                let width = (ui.available_width() - 56.).max(0.);
                                ui.add_sized(
                                    [width, 18.],
                                    Label::new(
                                        RichText::new(&live_txt)
                                            .size(11.5)
                                            .color(Color32::from_rgb(0xA7, 0xF3, 0xD0)),
                                    )
                                    .truncate(),
                                )
                                .on_hover_text(live_txt);
                            });
                    }

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let (mr, menu_res) = ui.allocate_exact_size(vec2(32., 32.), Sense::click());
                        ui.painter().rect(
                            mr,
                            16,
                            Color32::from_rgba_unmultiplied(
                                0x18,
                                0x14,
                                0x32,
                                if menu_res.hovered() { 225 } else { 165 },
                            ),
                            Stroke::new(
                                1.0_f32,
                                Color32::from_rgba_unmultiplied(0xDF, 0xD8, 0xFF, 80),
                            ),
                            StrokeKind::Inside,
                        );
                        draw_dots_vertical_icon(
                            ui.painter(),
                            mr.shrink(7.),
                            Color32::from_rgb(0xF0, 0xEC, 0xFF),
                        );
                        let menu_res = menu_res
                            .on_hover_cursor(CursorIcon::PointingHand)
                            .on_hover_text("更多设备操作与电源管理");
                        Popup::menu(&menu_res)
                            .width(176.)
                            .show(|ui| device_menu(ui, s, d));
                    });
                });

                ui.add_space(26.);
                ui.add(
                    Label::new(RichText::new(&d.name).font(bold(27.)).color(Color32::WHITE))
                        .truncate(),
                );
                ui.add_space(4.);
                let subtitle = if pure_ctrl {
                    format!(
                        "纯主控端（{}）· 仅用于发起远程控制与访问其他主机，不提供被控桌面、应急终端或文件接收",
                        if d.os.is_empty() { "移动端" } else { &d.os }
                    )
                } else if !d.online {
                    "当前处于离线状态 · 可通过网络唤醒或等待开机上线".to_owned()
                } else if busy {
                    match d
                        .active_controller_name
                        .as_deref()
                        .filter(|n| !n.is_empty())
                    {
                        Some(name) => format!("当前正由「{name}」连接中 · 点击下方可请求接管"),
                        None => "当前正被其他设备控制中 · 点击下方可请求接管".to_owned(),
                    }
                } else if matches!(
                    d.session_state,
                    SessionState::PreLogin | SessionState::Locked
                ) {
                    "系统停留在锁屏/登录界面 · 支持直接进入并输入开机密码".to_owned()
                } else {
                    format!(
                        "内置串流 · {} · {} · {}",
                        friendly_desktop_label(s.cfg.stream.desktop_mode),
                        s.cfg.stream.preset.label(),
                        friendly_encoder_label(s.cfg.stream.encoder_profile)
                    )
                };
                ui.label(
                    RichText::new(subtitle)
                        .size(13.)
                        .color(Color32::from_rgb(0xDC, 0xD5, 0xF5)),
                );

                ui.add_space(34.);
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 12.;
                    if pure_ctrl {
                        ui.add_enabled(
                            false,
                            Button::new(
                                RichText::new("纯主控端 · 不可被控")
                                    .font(bold(13.5))
                                    .color(Color32::from_rgb(0xA9, 0xA2, 0xC9)),
                            )
                            .fill(Color32::from_rgba_unmultiplied(0x1E, 0x19, 0x3C, 165))
                            .stroke(Stroke::new(
                                1.0_f32,
                                Color32::from_rgba_unmultiplied(0x8C, 0x7A, 0xEE, 90),
                            ))
                            .corner_radius(22)
                            .min_size(vec2(196., 44.)),
                        )
                        .on_disabled_hover_text("纯主控端不提供桌面串流、应急终端或文件接收服务");
                    } else {
                        let cta_label = if !d.online {
                            "尝试网络唤醒 (WOL)"
                        } else if busy {
                            "接管远程桌面  →"
                        } else {
                            match s.cfg.stream.desktop_mode {
                                DesktopMode::Physical => "连接远程桌面  →",
                                DesktopMode::VirtualIsolated => "连接独立虚拟屏  →",
                                DesktopMode::VirtualPrivacy => "连接防窥黑屏  →",
                            }
                        };
                        let can_cta = if !d.online { d.wol_enabled } else { host_capture };
                        if ui
                            .add_enabled_ui(can_cta, |ui| primary_pill(ui, cta_label, vec2(188., 44.)))
                            .inner
                            .on_disabled_hover_text("该设备当前不支持被远程控制")
                            .clicked()
                        {
                            if !d.online {
                                s.send(Command::SendWol(d.device_id.clone()));
                            } else {
                                s.connect(ConnectMode::Stream);
                            }
                        }

                        if d.online && host_capture {
                            let alt_mode =
                                if s.cfg.stream.desktop_mode == DesktopMode::VirtualIsolated {
                                    DesktopMode::Physical
                                } else {
                                    DesktopMode::VirtualIsolated
                                };
                            let alt_label = if alt_mode == DesktopMode::VirtualIsolated {
                                "独立虚拟屏"
                            } else {
                                "物理桌面"
                            };
                            if ui
                                .add(
                                    Button::new(
                                        RichText::new(alt_label)
                                            .size(13.5)
                                            .color(Color32::from_rgb(0xF3, 0xF0, 0xFF)),
                                    )
                                    .fill(Color32::from_rgba_unmultiplied(0x1E, 0x19, 0x3C, 190))
                                    .stroke(Stroke::new(
                                        1.0_f32,
                                        Color32::from_rgba_unmultiplied(0xDF, 0xD7, 0xFF, 110),
                                    ))
                                    .corner_radius(22)
                                    .min_size(vec2(116., 44.)),
                                )
                                .on_hover_cursor(CursorIcon::PointingHand)
                                .on_hover_text(friendly_desktop_desc(alt_mode))
                                .clicked()
                            {
                                let mut stream = s.cfg.stream.clone();
                                stream.desktop_mode = alt_mode;
                                s.update_stream(stream, false);
                                s.connect(ConnectMode::Stream);
                            }
                        }

                        if d.online
                            && host_terminal
                            && ui
                                .add(
                                    Button::new(
                                        RichText::new("应急终端")
                                            .size(13.5)
                                            .color(Color32::from_rgb(0xA6, 0xEB, 0xFF)),
                                    )
                                    .fill(Color32::from_rgba_unmultiplied(0x15, 0x1D, 0x3A, 195))
                                    .stroke(Stroke::new(
                                        1.0_f32,
                                        Color32::from_rgba_unmultiplied(0x43, 0xBE, 0xE8, 120),
                                    ))
                                    .corner_radius(22)
                                    .min_size(vec2(102., 44.)),
                                )
                                .on_hover_cursor(CursorIcon::PointingHand)
                                .on_hover_text("直连此设备的内置 ConPTY 应急运维终端")
                                .clicked()
                        {
                            s.open_device_terminal(Some(d.device_id.clone()));
                        }
                    }
                });
            });

            ui.add_space(16.);

            if pure_ctrl {
                lunar_card(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(heading("纯主控端设备信息", 15.));
                        badge(ui, "纯主控端", BG_KEYCAP, ACCENT_BLUE);
                    });
                    ui.add_space(6.);
                    ui.colored_label(
                        TEXT_SECONDARY,
                        "该设备未开放宿主服务端口，仅作为主控客户端连接账号下的其他主机。桌面串流、应急终端、文件快传与共享空间等被控操作已自动禁用。",
                    );
                    ui.add_space(10.);
                    ui.horizontal(|ui| {
                        if ui
                            .add(
                                Button::new(RichText::new("从账号解绑此设备").color(DANGER_RED))
                                    .fill(ACCENT_ROSE_SOFT)
                                    .stroke(Stroke::new(1.0_f32, ACCENT_ROSE.gamma_multiply(0.45)))
                                    .corner_radius(10)
                                    .min_size(vec2(0., 34.)),
                            )
                            .on_hover_cursor(CursorIcon::PointingHand)
                            .clicked()
                        {
                            s.protected(Protected::Revoke(d.device_id.clone()));
                        }
                    });
                });
                return;
            }

            // 2. Clean 3-Column Connection Preferences Card (Zero hardcoded offsets!)
            lunar_card(ui, |ui| {
                ui.columns(3, |cols| {
                    // Column 1: Screen Mode
                    cols[0].vertical(|ui| {
                        ui.label(RichText::new("屏幕形态").size(12.).color(TEXT_MUTED));
                        ui.add_space(4.);
                        let current = friendly_desktop_label(s.cfg.stream.desktop_mode);
                        let btn = dropdown_pill(
                            ui,
                            current,
                            BG_SURFACE_SUBTLE,
                            TEXT_PRIMARY,
                            BORDER_SUBTLE,
                            vec2(ui.available_width() - 6., 36.),
                        );
                        Popup::menu(&btn).width(210.).show(|ui| {
                            let mut stream = s.cfg.stream.clone();
                            for mode in DesktopMode::ALL {
                                if ui
                                    .selectable_label(
                                        stream.desktop_mode == mode,
                                        format!(
                                            "{} — {}",
                                            friendly_desktop_label(mode),
                                            friendly_desktop_desc(mode)
                                        ),
                                    )
                                    .clicked()
                                {
                                    stream.desktop_mode = mode;
                                    s.update_stream(stream, false);
                                    ui.close();
                                    break;
                                }
                            }
                        });
                    });

                    // Column 2: Quality & Frame Rate
                    cols[1].vertical(|ui| {
                        ui.label(RichText::new("画质与帧率").size(12.).color(TEXT_MUTED));
                        ui.add_space(4.);
                        let btn = dropdown_pill(
                            ui,
                            s.cfg.stream.preset.label(),
                            BG_KEYCAP,
                            ACCENT_BLUE,
                            ACCENT_BLUE.gamma_multiply(0.32),
                            vec2(ui.available_width() - 6., 36.),
                        );
                        Popup::menu(&btn).width(284.).show(|ui| {
                            let mut stream = s.cfg.stream.clone();
                            ui.spacing_mut().item_spacing.y = 5.;
                            for &(res_label, presets) in &StreamPreset::GROUPS {
                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 4.;
                                    ui.add_sized([44., 26.], Label::new(heading(res_label, 12.)));
                                    let n = presets.len() as f32;
                                    let bw = ((ui.available_width() - 4. * (n - 1.)) / n).max(38.);
                                    for &preset in presets {
                                        let active = stream.preset == preset;
                                        let mut b = Button::new(
                                            RichText::new(preset.fps_label()).size(12.).color(
                                                if active { Color32::WHITE } else { TEXT_PRIMARY },
                                            ),
                                        )
                                        .min_size(vec2(bw, 26.))
                                        .corner_radius(7);
                                        if active {
                                            b = b.fill(ACCENT_BLUE).stroke(Stroke::NONE);
                                        }
                                        if ui.add(b).clicked() {
                                            stream.preset = preset;
                                            s.update_stream(stream.clone(), false);
                                            ui.close();
                                            return;
                                        }
                                    }
                                });
                            }
                            ui.separator();
                            ui.label(RichText::new("画面锐度偏好").size(11.5).color(TEXT_MUTED));
                            ui.horizontal_wrapped(|ui| {
                                for profile in EncoderProfile::ALL {
                                    let active = stream.encoder_profile == profile;
                                    if ui
                                        .selectable_label(active, friendly_encoder_label(profile))
                                        .on_hover_text(profile.label())
                                        .clicked()
                                    {
                                        stream.encoder_profile = profile;
                                        s.update_stream(stream.clone(), false);
                                        ui.close();
                                        return;
                                    }
                                }
                            });
                        });
                    });

                    // Column 3: Window Mode
                    cols[2].vertical(|ui| {
                        ui.label(RichText::new("显示窗口").size(12.).color(TEXT_MUTED));
                        ui.add_space(4.);
                        let win_lbl = if s.cfg.stream.display_mode == StreamDisplayMode::Windowed
                            && s.cfg.stream.window_size != WindowSizePreset::Auto
                        {
                            format!(
                                "{} · {}",
                                friendly_display_mode(s.cfg.stream.display_mode),
                                s.cfg.stream.window_size.label()
                            )
                        } else {
                            friendly_display_mode(s.cfg.stream.display_mode).to_owned()
                        };
                        let btn = dropdown_pill(
                            ui,
                            &win_lbl,
                            BG_SURFACE_SUBTLE,
                            TEXT_PRIMARY,
                            BORDER_SUBTLE,
                            vec2(ui.available_width(), 36.),
                        );
                        Popup::menu(&btn).width(200.).show(|ui| {
                            let mut stream = s.cfg.stream.clone();
                            for mode in StreamDisplayMode::ALL {
                                if ui
                                    .selectable_label(
                                        stream.display_mode == mode,
                                        friendly_display_mode(mode),
                                    )
                                    .clicked()
                                {
                                    stream.display_mode = mode;
                                    s.update_stream(stream.clone(), false);
                                    ui.close();
                                    return;
                                }
                            }
                            if stream.display_mode == StreamDisplayMode::Windowed {
                                ui.separator();
                                ui.label(RichText::new("窗口尺寸").size(11.5).color(TEXT_MUTED));
                                for preset in WindowSizePreset::ALL {
                                    if ui
                                        .selectable_value(
                                            &mut stream.window_size,
                                            preset,
                                            preset.label(),
                                        )
                                        .clicked()
                                    {
                                        s.update_stream(stream, false);
                                        ui.close();
                                        break;
                                    }
                                }
                            }
                        });
                    });
                });
            });

            ui.add_space(14.);

            // 3. Quick Launch & Device Care Strip (No dashed file box cluttering home!)
            lunar_card(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(heading("快捷直达与设备管理", 14.));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui
                            .add(
                                Button::new(RichText::new("刷新列表").size(12.).color(TEXT_MUTED))
                                    .frame(false),
                            )
                            .on_hover_cursor(CursorIcon::PointingHand)
                            .clicked()
                        {
                            s.send(Command::FetchRemoteApps(d.device_id.clone()));
                        }
                    });
                });
                ui.add_space(8.);
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing = vec2(8., 8.);
                    let apps: Vec<(String, String, Option<u32>)> = s
                        .remote_apps
                        .get(&d.device_id)
                        .and_then(|info| {
                            if !info.app_entries.is_empty() {
                                Some(
                                    info.app_entries
                                        .iter()
                                        .take(5)
                                        .map(|e| {
                                            let display = if e.name.eq_ignore_ascii_case("Desktop")
                                            {
                                                "物理桌面".to_owned()
                                            } else if e.virtual_display
                                                || e.name.eq_ignore_ascii_case("Virtual Display")
                                                || e.name.eq_ignore_ascii_case("Virtual Desktop")
                                            {
                                                "独立虚拟屏".to_owned()
                                            } else {
                                                e.name.clone()
                                            };
                                            (display, e.name.clone(), Some(e.id))
                                        })
                                        .collect(),
                                )
                            } else if !info.apps.is_empty() {
                                Some(
                                    info.apps
                                        .iter()
                                        .take(5)
                                        .map(|a| {
                                            let display = if a.eq_ignore_ascii_case("Desktop") {
                                                "物理桌面".to_owned()
                                            } else if a.eq_ignore_ascii_case("Virtual Display")
                                                || a.eq_ignore_ascii_case("Virtual Desktop")
                                            {
                                                "独立虚拟屏".to_owned()
                                            } else {
                                                a.clone()
                                            };
                                            (display, a.clone(), None)
                                        })
                                        .collect(),
                                )
                            } else {
                                None
                            }
                        })
                        .unwrap_or_else(|| {
                            vec![
                                ("物理桌面".into(), "Desktop".into(), None),
                                ("独立虚拟屏".into(), "Virtual Display".into(), None),
                                ("Steam 大屏模式".into(), "Steam Big Picture".into(), None),
                            ]
                        });
                    for (display, app_name, app_id) in apps {
                        if ui
                            .add_enabled_ui(host_capture, |ui| subtle_pill(ui, &display, vec2(0., 32.)))
                            .inner
                            .clicked()
                        {
                            if d.online {
                                s.active_app = Some(app_name.clone());
                                s.active_app_id = app_id;
                                s.send(Command::ConnectDevice {
                                    generation: Default::default(),
                                    device_id: d.device_id.clone(),
                                    mode: ConnectMode::Stream,
                                    force_takeover: false,
                                    app_name: Some(app_name),
                                    app_id,
                                });
                            } else {
                                s.notify("该设备当前离线，请先唤醒或等待上线");
                            }
                        }
                    }
                });

                ui.add_space(10.);
                let (div_r, _) =
                    ui.allocate_exact_size(vec2(ui.available_width(), 10.), Sense::hover());
                draw_lunar_divider(ui.painter(), div_r, BORDER_DIVIDER, ACCENT_ROSE);
                ui.add_space(8.);

                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing = vec2(10., 8.);
                    if ui
                        .add_enabled_ui(host_drop, |ui| {
                            subtle_pill(ui, "打开共享文件空间", vec2(138., 34.))
                        })
                        .inner
                        .clicked()
                    {
                        s.page = Page::SharedDrive;
                        s.files_tab = 0;
                        shared_drive::refresh(s);
                    }
                    if ui
                        .add_enabled_ui(host_capture, |ui| {
                            subtle_pill(ui, "休眠与电源设置", vec2(124., 34.))
                        })
                        .inner
                        .clicked()
                    {
                        s.open_power_policy_dialog(Some(d.device_id.clone()), d.name.clone());
                    }
                    if host_capture {
                        let power_btn = dropdown_pill(
                            ui,
                            "远程锁屏 / 重启",
                            BG_SURFACE_SUBTLE,
                            TEXT_PRIMARY,
                            BORDER_SUBTLE,
                            vec2(142., 34.),
                        );
                        Popup::menu(&power_btn).width(156.).show(|ui| {
                            for action in [
                                RemotePowerAction::LockScreen,
                                RemotePowerAction::Restart,
                                RemotePowerAction::ForceRestart,
                                RemotePowerAction::Shutdown,
                            ] {
                                let text = if action == RemotePowerAction::ForceRestart {
                                    RichText::new(action.label()).color(DANGER_RED)
                                } else {
                                    RichText::new(action.label())
                                };
                                if ui.button(text).clicked() {
                                    s.selected = Some(d.device_id.clone());
                                    s.trigger_power(ui.ctx(), action);
                                    ui.close();
                                }
                            }
                        });
                    }
                });
                ui.add_space(8.);
                ui.horizontal_wrapped(|ui| {
                    let hotkey_hint = format!(
                        "浮栏：长按 {} · 释放：{}",
                        s.cfg.stream.bar_hold_hotkey, s.cfg.stream.release_double_tap_hotkey
                    );
                    badge(ui, &hotkey_hint, BG_KEYCAP, ACCENT_BLUE);
                });
            });
        });
}

fn host_controlled_stage(ui: &mut Ui, s: &mut State) {
    let st = s.status.as_ref();
    let local_name = st
        .map(|x| x.device_name.as_str())
        .filter(|n| !n.is_empty())
        .unwrap_or("本机")
        .to_owned();
    let controller = st
        .and_then(|x| x.active_controller_name.as_deref())
        .filter(|n| !n.is_empty())
        .unwrap_or("远端设备")
        .to_owned();
    let route_summary = st
        .and_then(|x| x.active_route_summary.as_deref())
        .filter(|n| !n.is_empty())
        .unwrap_or("高速直连通道")
        .to_owned();
    let stream_summary = st
        .and_then(|x| x.active_stream_summary.as_deref())
        .filter(|n| !n.is_empty())
        .unwrap_or("超清高刷画面传输中")
        .to_owned();

    // Columbina Eclipse Shield Banner
    let (hero_rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 220.), Sense::hover());
    let tex = hero_lunar_texture(ui.ctx());
    draw_cover_image(ui, &tex, hero_rect, CornerRadius::same(20), 0.85, 0.40);
    draw_horizontal_scrim(
        ui.painter(),
        hero_rect,
        Color32::from_rgba_unmultiplied(0x22, 0x0E, 0x20, 238),
        Color32::from_rgba_unmultiplied(0x1C, 0x10, 0x2B, 170),
        Color32::from_rgba_unmultiplied(0x16, 0x10, 0x28, 70),
        0.58,
    );
    ui.painter().rect_stroke(
        hero_rect,
        20,
        Stroke::new(1.2_f32, ACCENT_ROSE.gamma_multiply(0.75)),
        StrokeKind::Inside,
    );

    ui.scope_builder(
        UiBuilder::new().max_rect(hero_rect.shrink2(vec2(26., 22.))),
        |ui| {
            ui.horizontal(|ui| {
                let (mr, _) = ui.allocate_exact_size(Vec2::splat(24.), Sense::hover());
                draw_moon_phase(ui.painter(), mr.center(), 9., MoonPhaseState::Controlled);
                badge(ui, "蚀月守护 · 正在受控", ACCENT_ROSE, Color32::WHITE);
            });
            ui.add_space(18.);
            ui.label(
                RichText::new("本机当前正被远程控制")
                    .font(bold(24.))
                    .color(Color32::WHITE),
            );
            ui.add_space(4.);
            ui.label(
                RichText::new(format!(
                    "控制端：{controller}  ·  本机：{local_name}  ·  已暂时锁定发起控屏以防嵌套操控"
                ))
                .size(13.)
                .color(Color32::from_rgb(0xF6, 0xDB, 0xE6)),
            );
            ui.add_space(24.);
            ui.horizontal(|ui| {
                if ui
                    .add(
                        Button::new(
                            RichText::new("立即断开远程控制")
                                .font(bold(13.5))
                                .color(Color32::WHITE),
                        )
                        .fill(DANGER_RED)
                        .stroke(Stroke::NONE)
                        .corner_radius(20)
                        .min_size(vec2(162., 40.)),
                    )
                    .on_hover_cursor(CursorIcon::PointingHand)
                    .clicked()
                {
                    s.send(Command::DisconnectCapture);
                }
                if s.bar.host_hud_hidden
                    && ui
                        .add(
                            Button::new(
                                RichText::new("恢复左上角状态条")
                                    .size(13.)
                                    .color(Color32::WHITE),
                            )
                            .fill(Color32::from_rgba_unmultiplied(0x28, 0x1E, 0x42, 190))
                            .stroke(Stroke::new(
                                1.0_f32,
                                Color32::from_rgba_unmultiplied(0xE8, 0xDC, 0xFF, 95),
                            ))
                            .corner_radius(20)
                            .min_size(vec2(142., 40.)),
                        )
                        .on_hover_cursor(CursorIcon::PointingHand)
                        .clicked()
                {
                    s.bar.host_hud_hidden = false;
                }
            });
        },
    );

    ui.add_space(16.);
    lunar_card(ui, |ui| {
        ui.label(heading("当前连接概况", 15.));
        ui.add_space(8.);
        ui.columns(3, |cols| {
            for (col, (k, v)) in cols.iter_mut().zip([
                ("主控设备", controller.as_str()),
                ("连接通道", route_summary.as_str()),
                ("实时画面规格", stream_summary.as_str()),
            ]) {
                col.label(RichText::new(k).size(12.).color(TEXT_MUTED));
                col.add_space(3.);
                col.label(heading(v, 14.5));
            }
        });
        ui.add_space(8.);
        ui.colored_label(
            TEXT_SECONDARY,
            "受控期间您仍可正常浏览共享文件空间或调整本机偏好设置。",
        );
    });
}

fn empty_device_stage(ui: &mut Ui, _s: &mut State) {
    let (hero_rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 260.), Sense::hover());
    let tex = hero_lunar_texture(ui.ctx());
    draw_cover_image(ui, &tex, hero_rect, CornerRadius::same(20), 0.85, 0.42);
    draw_horizontal_scrim(
        ui.painter(),
        hero_rect,
        Color32::from_rgba_unmultiplied(0x10, 0x0D, 0x22, 228),
        Color32::from_rgba_unmultiplied(0x15, 0x11, 0x2D, 145),
        Color32::from_rgba_unmultiplied(0x14, 0x10, 0x2A, 38),
        0.56,
    );
    ui.scope_builder(
        UiBuilder::new().max_rect(hero_rect.shrink2(vec2(28., 28.))),
        |ui| {
            ui.add_space(30.);
            ui.label(
                RichText::new("月辉就绪，静候远方设备上线")
                    .font(bold(24.))
                    .color(Color32::WHITE),
            );
            ui.add_space(8.);
            ui.label(
                RichText::new(
                    "在另一台电脑安装 MoonDrop 并登录相同账号后，无需任何配对码即可自动发现并一键直连。",
                )
                .size(13.5)
                .color(Color32::from_rgb(0xDF, 0xD8, 0xF8)),
            );
        },
    );
}
