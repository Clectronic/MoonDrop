use crate::{
    app::{Dialog, State},
    artwork::{draw_cover_image, draw_vertical_scrim, hero_lunar_texture},
    icons::*,
    ipc_client::Command,
    pin,
    theme::*,
};
use egui::*;
use moondrop_core::{
    config::DaemonConfig,
    protocol::{
        DevicePowerPolicy, LidCloseAction, LoginRequest, RegisterRequest, RemotePowerAction,
    },
};

#[derive(Default)]
pub(crate) struct Login {
    pub switching: bool,
    pub after_save: Option<Command>,
    pub show_nodes: bool,
    register: bool,
    primary: String,
    backup: String,
    user: String,
    password: String,
    invite: String,
    error: String,
    pending: bool,
}

impl Login {
    pub fn load(&mut self, cfg: &DaemonConfig) {
        let primary = cfg.coord_urls.first().cloned().unwrap_or_default();
        let backup = cfg.coord_urls.get(1).cloned().unwrap_or_default();
        let show_nodes = primary.trim().is_empty();
        *self = Self {
            primary,
            backup,
            show_nodes,
            ..Default::default()
        };
    }

    pub fn failed(&mut self, reason: String) {
        self.error = reason;
        self.pending = false;
        self.after_save = None;
    }
}

fn field(ui: &mut Ui, title: &str, value: &mut String, hint: &str, password: bool) {
    ui.label(RichText::new(title).size(12.5).color(TEXT_SECONDARY));
    ui.add(
        TextEdit::singleline(value)
            .password(password)
            .hint_text(hint)
            .desired_width(f32::INFINITY)
            .margin(Margin::symmetric(12, 9)),
    );
}

pub fn page(ui: &mut Ui, s: &mut State) {
    let r = ui.available_rect_before_wrap();
    // Generous centered 2-column Columbina sanctuary card
    let card_w = r.width().min(960.);
    let card_h = r.height().min(560.);
    let card = Rect::from_center_size(r.center(), vec2(card_w, card_h));

    ui.painter().rect(
        card,
        22,
        BG_CARD,
        Stroke::new(1.0_f32, BORDER_SUBTLE),
        StrokeKind::Inside,
    );

    // Left 46% Columbina Lunar Showcase Art Panel
    let mut scene = card;
    scene.max.x = card.left() + card.width() * 0.47;
    let scene_corners = CornerRadius {
        nw: 22,
        sw: 22,
        ne: 0,
        se: 0,
    };
    let tex = hero_lunar_texture(ui.ctx());
    draw_cover_image(ui, &tex, scene, scene_corners, 0.96, 0.44);
    draw_vertical_scrim(
        ui.painter(),
        scene,
        Color32::from_rgba_unmultiplied(0x10, 0x0E, 0x22, 34),
        Color32::from_rgba_unmultiplied(0x13, 0x10, 0x28, 60),
        Color32::from_rgba_unmultiplied(0x11, 0x0D, 0x22, 224),
        0.54,
    );

    let p = ui.painter();
    let badge_rect = Rect::from_min_size(scene.left_top() + vec2(26., 24.), vec2(114., 26.));
    p.rect(
        badge_rect,
        13,
        Color32::from_rgba_unmultiplied(0x1B, 0x16, 0x36, 175),
        Stroke::new(
            1.0_f32,
            Color32::from_rgba_unmultiplied(0xD8, 0xCC, 0xFF, 95),
        ),
        StrokeKind::Inside,
    );
    p.text(
        badge_rect.center(),
        Align2::CENTER_CENTER,
        "空月互联 · v3.0",
        FontId::proportional(11.5),
        Color32::from_rgb(0xEF, 0xEC, 0xFF),
    );

    let origin = scene.left_bottom() + vec2(28., -106.);
    draw_brand_logo(p, Rect::from_min_size(origin, Vec2::splat(42.)));
    p.text(
        origin + vec2(52., 13.),
        Align2::LEFT_CENTER,
        "MoonDrop",
        bold(25.),
        Color32::WHITE,
    );
    p.text(
        origin + vec2(52., 35.),
        Align2::LEFT_CENTER,
        "轻盈月辉 · 一触直达",
        FontId::proportional(12.5),
        Color32::from_rgb(0xDB, 0xD4, 0xF5),
    );
    p.text(
        origin + vec2(0., 68.),
        Align2::LEFT_CENTER,
        "超清低延迟远程桌面  ·  极速共享空间  ·  一体化守护",
        FontId::proportional(12.5),
        Color32::from_rgb(0xE8, 0xE3, 0xFA),
    );

    // Right 53% Ultra-clean Minimalist Auth Form (zero distracting background ornament)
    let form = Rect::from_min_max(
        pos2(scene.right() + 44., card.top() + 26.),
        card.right_bottom() - vec2(44., 24.),
    );

    ui.scope_builder(UiBuilder::new().max_rect(form), |ui| {
        ScrollArea::vertical().show(ui, |ui| {
            let login = &mut s.login;
            ui.spacing_mut().item_spacing.y = 8.;
            let content_h =
                if login.register { 390. } else { 325. } + if login.show_nodes { 118. } else { 0. };
            ui.add_space(((form.height() - content_h) * 0.42).max(12.));

            ui.label(heading(
                if login.register {
                    "创建空月账号"
                } else {
                    "欢迎回到 MoonDrop"
                },
                23.,
            ));
            ui.colored_label(
                TEXT_SECONDARY,
                if login.register {
                    "同账号下所有已登录设备将自动完成安全配对。"
                } else {
                    "登录同一账号，即可直连你的全部在线设备。"
                },
            );
            ui.add_space(6.);

            // Clean segmented switcher
            Frame::new()
                .fill(BG_SURFACE_SUBTLE)
                .corner_radius(11)
                .inner_margin(Margin::same(3))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        let tab_w = ((ui.available_width() - 6.) * 0.5).max(80.);
                        for (is_reg, label) in [(false, "账号登录"), (true, "邀请码注册")]
                        {
                            let active = login.register == is_reg;
                            let mut btn = Button::new(
                                RichText::new(label)
                                    .font(if active {
                                        bold(13.5)
                                    } else {
                                        FontId::proportional(13.5)
                                    })
                                    .color(if active { ACCENT_BLUE } else { TEXT_SECONDARY }),
                            )
                            .min_size(vec2(tab_w, 30.))
                            .corner_radius(8);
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
                                login.register = is_reg;
                                login.error.clear();
                            }
                        }
                    });
                });

            ui.add_space(4.);
            field(ui, "账号", &mut login.user, "请输入账号名称", false);
            field(ui, "密码", &mut login.password, "请输入登录密码", true);
            if login.register {
                field(ui, "邀请码", &mut login.invite, "请输入注册邀请码", false);
            }

            ui.add_space(6.);
            let ready = s.status.is_some() && !login.pending && s.saving.is_none();
            let label = if s.status.is_none() {
                if s.service_stopped {
                    "本机守护服务未运行"
                } else {
                    "正在连接本机守护服务…"
                }
            } else if login.pending {
                "正在登录…"
            } else if login.register {
                "注册并进入工作台"
            } else {
                "登录"
            };
            let submit = ui
                .add_enabled_ui(ready, |ui| {
                    primary_pill(ui, label, vec2(ui.available_width(), 42.))
                })
                .inner
                .clicked();

            let mut start_service_clicked = false;
            if s.status.is_none() && s.service_stopped {
                ui.add_space(4.);
                Frame::new()
                    .fill(BG_AMBER_SOFT)
                    .stroke(Stroke::new(1.0_f32, BORDER_AMBER))
                    .corner_radius(12)
                    .inner_margin(Margin::symmetric(14, 10))
                    .show(ui, |ui| {
                        ui.label(
                            RichText::new("本机 MoonDrop 系统服务已停止")
                                .font(bold(13.5))
                                .color(TEXT_AMBER),
                        );
                        ui.label(
                            RichText::new(
                                "为保证网络直连与未登录连接能力完整生效，请授权启动本机系统服务。",
                            )
                            .size(12.)
                            .color(TEXT_SECONDARY),
                        );
                        ui.add_space(6.);
                        if ui
                            .add_sized(
                                [ui.available_width(), 34.],
                                Button::new(
                                    RichText::new("一键提权启动 MoonDrop 服务")
                                        .font(bold(13.))
                                        .color(Color32::WHITE),
                                )
                                .fill(ACCENT_BLUE)
                                .corner_radius(9),
                            )
                            .on_hover_cursor(CursorIcon::PointingHand)
                            .clicked()
                        {
                            start_service_clicked = true;
                        }
                    });
            }

            if !login.error.is_empty() && !(s.status.is_none() && s.service_stopped) {
                Frame::new()
                    .fill(ACCENT_ROSE_SOFT)
                    .stroke(Stroke::new(1.0_f32, ACCENT_ROSE.gamma_multiply(0.45)))
                    .corner_radius(10)
                    .inner_margin(Margin::symmetric(12, 8))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.colored_label(ACCENT_ROSE, &login.error);
                    });
            }

            if start_service_clicked {
                #[cfg(windows)]
                match crate::win32_overlay::start_daemon_service_elevated() {
                    Ok(()) => {
                        s.login.error.clear();
                        s.show_toast("已请求管理员启动 MoonDrop 系统服务，正在自动重连…");
                    }
                    Err(err) => {
                        s.login.failed(err.to_string());
                    }
                }
                return;
            }

            // Collapsible server node settings — hidden cleanly for everyday users
            ui.add_space(4.);
            ui.horizontal(|ui| {
                let toggle_label = if login.show_nodes {
                    "收起服务器节点设置"
                } else {
                    "自定义服务器节点"
                };
                if disclosure_link(ui, toggle_label, login.show_nodes, TEXT_MUTED).clicked() {
                    login.show_nodes = !login.show_nodes;
                }
                if login.switching && !login.pending {
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.link("返回当前账号").clicked() {
                            *login = Default::default();
                        }
                    });
                }
            });

            if login.show_nodes {
                Frame::new()
                    .fill(BG_SURFACE_SUBTLE)
                    .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                    .corner_radius(12)
                    .inner_margin(Margin::symmetric(12, 10))
                    .show(ui, |ui| {
                        ui.spacing_mut().item_spacing.y = 5.;
                        field(ui, "主协调节点", &mut login.primary, "https://…", false);
                        field(ui, "备用协调节点（选填）", &mut login.backup, "选填", false);
                    });
            }

            if ready && (submit || ui.input(|i| i.key_pressed(Key::Enter))) {
                if login.primary.trim().is_empty()
                    || login.user.trim().is_empty()
                    || login.password.is_empty()
                    || (login.register && login.invite.trim().is_empty())
                {
                    if login.primary.trim().is_empty() {
                        login.show_nodes = true;
                    }
                    login.failed("请填写完整的账号、密码与服务器节点信息".into());
                    return;
                }
                let mut cfg = s.cfg.clone();
                cfg.coord_urls = [&login.primary, &login.backup]
                    .iter()
                    .map(|u| u.trim().to_owned())
                    .filter(|u| !u.is_empty())
                    .collect();
                if cfg.coord_urls.iter().any(|u| {
                    reqwest::Url::parse(u).map_or(true, |url| {
                        !matches!(url.scheme(), "http" | "https") || !url.has_host()
                    })
                }) {
                    login.show_nodes = true;
                    login.failed("请输入有效的 HTTP 或 HTTPS 服务器地址".into());
                    return;
                }
                let username = login.user.trim().to_string();
                let password = std::mem::take(&mut login.password);
                let auth = if login.register {
                    Command::Register(RegisterRequest {
                        username,
                        password,
                        invite_code: login.invite.trim().to_string(),
                    })
                } else {
                    Command::Login(LoginRequest { username, password })
                };
                login.pending = true;
                login.error.clear();
                if cfg.coord_urls == s.cfg.coord_urls {
                    s.send(auth)
                } else {
                    login.after_save = Some(auth);
                    s.save(cfg)
                }
            }
        });
    });
}

pub fn dialog(ctx: &Context, s: &mut State) {
    if matches!(s.dialog, Some(Dialog::PowerPolicy { .. })) {
        power_policy_dialog(ctx, s);
        return;
    }
    if let Some(Dialog::ApnGuide { mut tab }) = s.dialog.clone() {
        let mut close = false;
        let response = Modal::new(Id::new("apn-guide-modal"))
            .area(Modal::default_area(Id::new("apn-guide-modal")).fade_in(false))
            .frame(Frame::window(&ctx.style()).inner_margin(22))
            .show(ctx, |ui| {
                close = super::apn_guide::modal(ui, &mut tab, s);
            });
        if close || response.should_close() {
            if matches!(s.dialog, Some(Dialog::ApnGuide { .. })) {
                s.dialog = None;
            }
        } else if matches!(s.dialog, Some(Dialog::ApnGuide { .. })) {
            s.dialog = Some(Dialog::ApnGuide { tab });
        }
        return;
    }
    let Some(dialog) = s.dialog.clone() else {
        return;
    };
    let name = |id: &str| {
        s.devices
            .iter()
            .find(|d| d.device_id == id)
            .map(|d| d.name.clone())
            .unwrap_or_else(|| id.into())
    };
    let (title, message, accept, danger) = match &dialog {
        Dialog::Takeover(id, _, _, _, controller) => (
            "确认接管控制",
            format!(
                "「{}」当前正由「{controller}」连接中，继续连接将断开对方会话并切换为本机控制，是否继续？",
                name(id)
            ),
            "确认接管",
            false,
        ),
        Dialog::Unlock(_) => (
            "解锁偏好设置",
            "请输入本机安全锁 PIN 以更改保护设置。".into(),
            "解锁",
            false,
        ),
        Dialog::Revoke(id) => (
            "解绑设备",
            format!("确认从当前账号移除「{}」？移除后该设备需重新登录。", name(id)),
            "确认解绑",
            false,
        ),
        Dialog::Rotate => (
            "重置本机安全证书",
            "重新生成本机加密凭证后，同账号其他设备将自动同步新指纹。".into(),
            "确认重置",
            false,
        ),
        Dialog::ConfirmPower(id, RemotePowerAction::Restart) => (
            "确认远程重启",
            format!(
                "确认立即重启「{}」？重启完成后即使停留在系统登录界面，MoonDrop 仍可直接连接并输入开机密码。",
                name(id)
            ),
            "确认重启",
            false,
        ),
        Dialog::ConfirmPower(id, RemotePowerAction::ForceRestart) => (
            "确认强制重启",
            format!(
                "注意：将强制关闭「{}」上的全部程序并立即重启，未保存的数据可能丢失。重启后仍可在未登录界面直接连接。",
                name(id)
            ),
            "确认强制重启",
            true,
        ),
        Dialog::ConfirmPower(id, RemotePowerAction::Shutdown) => (
            "确认远程关机",
            format!(
                "确认立即关闭「{}」？关机后需通过网络唤醒或手动开机。",
                name(id)
            ),
            "确认关机",
            false,
        ),
        Dialog::ConfirmPower(id, RemotePowerAction::ForceShutdown) => (
            "确认强制关机",
            format!(
                "注意：将强制结束「{}」上的全部程序并立即关机，未保存的数据可能丢失。",
                name(id)
            ),
            "确认强制关机",
            true,
        ),
        Dialog::ConfirmPower(id, RemotePowerAction::LockScreen) => (
            "确认远程锁屏",
            format!("确认立即锁定「{}」屏幕？", name(id)),
            "确认锁屏",
            false,
        ),
        Dialog::ConfirmExitAll => (
            "彻底退出 MoonDrop",
            "将关闭当前远程画面并停止本机 MoonDrop 一体化后台守护与全部子引擎，释放网络端口与系统资源。\n\n开机自启配置与个人数据不受影响，下次打开 MoonDrop 即可一键恢复。"
                .into(),
            "确认彻底退出",
            true,
        ),
        Dialog::PowerPolicy { .. } | Dialog::ApnGuide { .. } => unreachable!(),
    };
    let mut confirm = false;
    let mut cancel = false;
    let response = Modal::new(Id::new("confirmation"))
        .frame(Frame::window(&ctx.style()).inner_margin(24))
        .show(ctx, |ui| {
            ui.set_width(390.);
            ui.label(RichText::new(title).font(bold(18.5)).color(if danger {
                DANGER_RED
            } else {
                TEXT_PRIMARY
            }));
            ui.add_space(6.);
            ui.label(RichText::new(message).size(13.5).color(TEXT_SECONDARY));
            if matches!(dialog, Dialog::Unlock(_)) {
                ui.add_space(6.);
                ui.add(
                    TextEdit::singleline(&mut s.pin)
                        .password(true)
                        .hint_text("请输入 PIN")
                        .desired_width(f32::INFINITY)
                        .margin(Margin::symmetric(10, 8)),
                )
                .request_focus();
                if s.pin_error {
                    ui.colored_label(DANGER_RED, "PIN 不正确，请重试。");
                }
                confirm = ui.input(|i| i.key_pressed(Key::Enter));
            }
            ui.add_space(14.);
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let accept_btn = if danger {
                    ui.add(
                        Button::new(RichText::new(accept).font(bold(13.5)).color(Color32::WHITE))
                            .fill(DANGER_RED)
                            .stroke(Stroke::NONE)
                            .corner_radius(10)
                            .min_size(vec2(0., 34.)),
                    )
                    .on_hover_cursor(CursorIcon::PointingHand)
                } else {
                    primary(ui, accept)
                };
                confirm |= accept_btn.clicked();
                cancel = ui.button("取消").clicked();
            });
        });
    if cancel || response.should_close() {
        s.dialog = None;
        s.pin.clear();
        return;
    }
    if confirm {
        s.dialog = None;
        match dialog {
            Dialog::Takeover(device_id, mode, app_name, app_id, _) => {
                s.send(Command::ConnectDevice {
                    generation: Default::default(),
                    device_id,
                    mode,
                    force_takeover: true,
                    app_name,
                    app_id,
                })
            }
            Dialog::Revoke(id) => s.send(Command::RevokeDevice(id)),
            Dialog::Rotate => s.send(Command::RotateCert),
            Dialog::ConfirmPower(device_id, action) => s.confirm_power(device_id, action),
            Dialog::ConfirmExitAll => s.confirm_exit_all(),
            Dialog::PowerPolicy { .. } | Dialog::ApnGuide { .. } => {}
            Dialog::Unlock(action) => {
                let ok = s
                    .cfg
                    .client_lock_pin_hash
                    .as_deref()
                    .is_some_and(|hash| pin::verify_pin(&s.pin, hash));
                s.pin.clear();
                if ok {
                    s.unlocked = true;
                    s.protected(action)
                } else {
                    s.pin_error = true;
                    s.dialog = Some(Dialog::Unlock(action))
                }
            }
        }
    }
}

fn timeout_combo(ui: &mut Ui, id: &str, label: &str, mins: &mut u32, options: &[(u32, &str)]) {
    let current = options
        .iter()
        .find(|(v, _)| v == mins)
        .map(|(_, l)| (*l).to_owned())
        .unwrap_or_else(|| {
            if *mins == 0 {
                "永不".into()
            } else {
                format!("{mins} 分钟")
            }
        });
    ui.horizontal(|ui| {
        ui.label(RichText::new(label).size(13.).color(TEXT_PRIMARY));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ComboBox::from_id_salt(id)
                .width(154.)
                .selected_text(current)
                .show_ui(ui, |ui| {
                    for &(v, text) in options {
                        ui.selectable_value(mins, v, text);
                    }
                });
        });
    });
}

fn lid_combo(ui: &mut Ui, id: &str, label: &str, action: &mut LidCloseAction) {
    ui.horizontal(|ui| {
        ui.label(RichText::new(label).size(13.).color(TEXT_PRIMARY));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ComboBox::from_id_salt(id)
                .width(154.)
                .selected_text(action.label())
                .show_ui(ui, |ui| {
                    for opt in LidCloseAction::ALL {
                        ui.selectable_value(action, opt, opt.label());
                    }
                });
        });
    });
}

fn power_policy_dialog(ctx: &Context, s: &mut State) {
    let Some(Dialog::PowerPolicy {
        device_id,
        device_name,
        mut draft,
        loading,
        error,
    }) = s.dialog.clone()
    else {
        return;
    };
    let mut apply = false;
    let mut close = false;
    let sleep_opts = [
        (0, "永不（推荐）"),
        (15, "15 分钟"),
        (30, "30 分钟"),
        (60, "60 分钟"),
        (120, "120 分钟"),
    ];
    let disp_opts = [
        (0, "永不息屏"),
        (5, "5 分钟"),
        (10, "10 分钟（推荐）"),
        (15, "15 分钟"),
        (30, "30 分钟"),
    ];
    let response = Modal::new(Id::new("power-policy-modal"))
        .frame(Frame::window(&ctx.style()).inner_margin(22))
        .show(ctx, |ui| {
            ui.set_width(448.);
            ui.label(heading(format!("休眠与电源设置 · {device_name}"), 18.));
            ui.add_space(4.);
            if loading {
                ui.colored_label(ACCENT_BLUE, "正在读取该设备当前的电源策略…");
            } else if let Some(ref err) = error {
                ui.colored_label(
                    ACCENT_ROSE,
                    format!("读取失败：{err}（可手动调整后重试应用）"),
                );
            } else {
                ui.colored_label(
                    TEXT_SECONDARY,
                    format!("当前策略：{}", draft.format_summary()),
                );
            }
            ui.add_space(8.);
            ui.horizontal(|ui| {
                if ui.button("推荐方案：永不休眠（合盖不断网）").clicked() {
                    draft = DevicePowerPolicy::never_sleep_recommended();
                }
                if ui.button("仅插电不休眠").clicked() {
                    draft = DevicePowerPolicy::balanced_ac_only();
                }
            });
            ui.add_space(8.);
            ui.separator();
            ui.add_space(6.);
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("防休眠后台保活")
                        .size(13.)
                        .color(TEXT_PRIMARY),
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    fluent_toggle(ui, &mut draft.prevent_sleep);
                });
            });
            ui.add_space(4.);
            timeout_combo(
                ui,
                "pp-ac-sleep",
                "接通电源自动睡眠",
                &mut draft.ac_sleep_timeout_mins,
                &sleep_opts,
            );
            timeout_combo(
                ui,
                "pp-dc-sleep",
                "使用电池自动睡眠",
                &mut draft.dc_sleep_timeout_mins,
                &sleep_opts,
            );
            timeout_combo(
                ui,
                "pp-ac-hib",
                "接通电源自动休眠",
                &mut draft.ac_hibernate_timeout_mins,
                &sleep_opts,
            );
            timeout_combo(
                ui,
                "pp-dc-hib",
                "使用电池自动休眠",
                &mut draft.dc_hibernate_timeout_mins,
                &sleep_opts,
            );
            lid_combo(
                ui,
                "pp-lid-ac",
                "笔记本插电合盖动作",
                &mut draft.lid_close_ac_action,
            );
            lid_combo(
                ui,
                "pp-lid-dc",
                "笔记本电池合盖动作",
                &mut draft.lid_close_dc_action,
            );
            timeout_combo(
                ui,
                "pp-disp-ac",
                "接通电源自动息屏（主机保持在线）",
                &mut draft.display_timeout_ac_mins,
                &disp_opts,
            );
            ui.add_space(12.);
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                apply = ui
                    .add_enabled_ui(!loading, |ui| primary(ui, "应用到此设备"))
                    .inner
                    .clicked();
                close = ui.button("取消").clicked();
            });
        });

    if close || response.should_close() {
        s.dialog = None;
        return;
    }
    if apply {
        s.dialog = None;
        s.show_toast(format!("正在将休眠策略应用至「{device_name}」…"));
        s.send(Command::ApplyPowerPolicy {
            device_id,
            policy: draft,
        });
    } else {
        s.dialog = Some(Dialog::PowerPolicy {
            device_id,
            device_name,
            draft,
            loading,
            error,
        });
    }
}
