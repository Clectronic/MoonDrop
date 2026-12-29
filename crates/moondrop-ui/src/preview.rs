//! Built-in real GPU visual preview exporter (`MoonDrop.exe --export-previews <dir>`).
//!
//! Renders every MoonDrop 3.0 screen using the EXACT real egui/eframe code,
//! real fonts, real Columbina artwork, `moondrop_player::LunarBarState`, and
//! `moondrop_terminal::vt::VtTerminal` — without touching any installed service,
//! config file, or network socket.
use crate::{
    app::{Page, State},
    artwork::{draw_cover_image, draw_horizontal_scrim, hero_lunar_texture},
    icons::{draw_brand_logo, draw_terminal_icon},
    theme::*,
    views::{dropzone, terminal},
};
use anyhow::{anyhow, Context as _, Result};
use egui::*;
use moondrop_core::{
    config::{DaemonConfig, DesktopMode, EncoderProfile, EscapeHotkeyMode, StreamPreset},
    protocol::*,
};
use moondrop_player::{
    CaptureState, LunarBarState, LunarControlId, LunarTelemetrySnapshot, RenderPath, RouteKind,
    VideoFormat, WindowMode,
};
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::Arc,
};

#[derive(Clone, Copy)]
enum Shot {
    Login,
    Devices,
    NativeStreamLunarBar,
    TerminalConPty,
    TerminalSsh,
    SharedDrive,
    Transfers,
    Settings,
    Dropzone,
}

impl Shot {
    const ALL: [Self; 9] = [
        Self::Login,
        Self::Devices,
        Self::NativeStreamLunarBar,
        Self::TerminalConPty,
        Self::TerminalSsh,
        Self::SharedDrive,
        Self::Transfers,
        Self::Settings,
        Self::Dropzone,
    ];

    fn filename(self) -> &'static str {
        match self {
            Self::Login => "01_login.png",
            Self::Devices => "02_devices.png",
            Self::NativeStreamLunarBar => "03_native_stream_lunar_bar.png",
            Self::TerminalConPty => "04_terminal_conpty.png",
            Self::TerminalSsh => "05_terminal_ssh.png",
            Self::SharedDrive => "06_shared_drive.png",
            Self::Transfers => "07_transfers.png",
            Self::Settings => "08_settings.png",
            Self::Dropzone => "09_dropzone.png",
        }
    }
}

fn demo_state(shot: Shot) -> State {
    let mut cfg = DaemonConfig::default();
    cfg.stream.preset = StreamPreset::Qhd144;
    cfg.stream.encoder_profile = EncoderProfile::UltraSharp;
    cfg.stream.desktop_mode = DesktopMode::Physical;
    cfg.stream.escape_hotkey = EscapeHotkeyMode::DoubleLeftCtrl;
    cfg.stream.bar_hold_hotkey = "LCtrl+LAlt".into();
    cfg.stream.release_double_tap_hotkey = "DoubleLCtrl".into();
    cfg.coord_urls = vec!["https://coord.moondrop.example".into()];
    cfg.shared_drive_quota_gb = 50;

    let logged_in = !matches!(shot, Shot::Login);

    let mut peer_telemetry = HashMap::new();
    peer_telemetry.insert(
        "10.126.4.4".into(),
        PeerLinkTelemetry {
            lat_ms: Some(9.2),
            loss_pct: Some(0.0),
            relayed: false,
            nat_type: Some("FullCone".into()),
        },
    );

    let active_stream = matches!(shot, Shot::Dropzone | Shot::NativeStreamLunarBar).then(|| {
        ActiveStreamTelemetry {
            target_device_id: "studio-pc".into(),
            target_device_name: "主控工作站 · 2K".into(),
            resolution: "2560x1440".into(),
            fps: 144,
            bitrate_kbps: 60_000,
            route_label: "IPv6直连".into(),
            rtt_ms: Some(9),
            loss_pct: Some(0.0),
            relayed: false,
            is_lan: false,
            encoder_profile: EncoderProfile::UltraSharp,
        }
    });

    let status = DaemonStatusResponse {
        logged_in,
        username: logged_in.then(|| "Columbina".into()),
        device_id: Some("local-pc".into()),
        device_name: "DESKTOP-1MUGCDB".into(),
        coord_connected: true,
        active_coord_url: Some("https://coord.moondrop.example".into()),
        active_target_device_id: Some("studio-pc".into()),
        local_ipv6_addrs: vec!["2409:8a20:4210::18a".into()],
        local_lan_addrs: vec!["192.168.5.12".into()],
        local_mesh_ip: Some("10.126.4.1".into()),
        proxy_tun_detected: Some("Meta (198.18.0.1)".into()),
        mesh_nat_type: Some("PortRestricted".into()),
        peer_telemetry,
        active_outbound_stream: active_stream,
        capture_online: true,
        capture_busy: false,
        terminal_ready: true,
        native_stream_active: matches!(shot, Shot::Dropzone | Shot::NativeStreamLunarBar),
        active_controller_name: None,
        active_stream_summary: None,
        active_route_summary: None,
        gamepad_driver_ready: true,
        virtual_display_ready: true,
        shared_drive_used_bytes: 12_884_901_888,
        shared_drive_quota_bytes: 50 * 1024 * 1024 * 1024,
        quic_listening: true,
        session_state: SessionState::Active,
        settings: cfg.clone(),
    };

    let devices = vec![
        DeviceSummary {
            policy_gen: 0,
            proof_pubkey_b64: None,
            capabilities: Some(DeviceCapabilities::windows_full_v1()),
            device_id: "studio-pc".into(),
            name: "主控工作站 · RTX4090".into(),
            os: "Windows".into(),
            cert_sha256: String::new(),
            mesh_ipv4: "10.126.4.4".into(),
            mesh_ip: Some("10.126.4.4".into()),
            public_ipv4: None,
            ipv6_addrs: vec!["2409:8a20:4210::9c".into()],
            lan_addrs: vec!["192.168.5.9".into()],
            mac_addrs: vec![],
            transfer_port: 29876,
            session_state: SessionState::Active,
            capture_online: true,
            capture_port: 47989,
            capture_busy: false,
            active_controller_device_id: None,
            active_controller_name: None,
            terminal_ready: true,
            allow_control: true,
            allow_file_drop: true,
            wol_enabled: true,
            online: true,
            last_seen: 0,
        },
        DeviceSummary {
            policy_gen: 0,
            proof_pubkey_b64: None,
            capabilities: Some(DeviceCapabilities::windows_full_v1()),
            device_id: "laptop-01".into(),
            name: "轻薄笔记本 · TravelBook".into(),
            os: "Windows".into(),
            cert_sha256: String::new(),
            mesh_ipv4: "10.126.4.8".into(),
            mesh_ip: Some("10.126.4.8".into()),
            public_ipv4: None,
            ipv6_addrs: vec!["240e:3b2:1100::4f".into()],
            lan_addrs: vec![],
            mac_addrs: vec![],
            transfer_port: 29876,
            session_state: SessionState::PreLogin,
            capture_online: true,
            capture_port: 47989,
            capture_busy: false,
            active_controller_device_id: None,
            active_controller_name: None,
            terminal_ready: true,
            allow_control: true,
            allow_file_drop: true,
            wol_enabled: true,
            online: true,
            last_seen: 0,
        },
        DeviceSummary {
            policy_gen: 0,
            proof_pubkey_b64: None,
            capabilities: Some(DeviceCapabilities::windows_full_v1()),
            device_id: "living-room".into(),
            name: "客厅影音主机".into(),
            os: "Windows".into(),
            cert_sha256: String::new(),
            mesh_ipv4: "10.126.4.12".into(),
            mesh_ip: Some("10.126.4.12".into()),
            public_ipv4: None,
            ipv6_addrs: vec![],
            lan_addrs: vec![],
            mac_addrs: vec![],
            transfer_port: 29876,
            session_state: SessionState::Active,
            capture_online: false,
            capture_port: 47989,
            capture_busy: false,
            active_controller_device_id: None,
            active_controller_name: None,
            terminal_ready: false,
            allow_control: true,
            allow_file_drop: true,
            wol_enabled: true,
            online: false,
            last_seen: 0,
        },
    ];

    let mut s = State::default();
    s.status = Some(Box::new(status));
    s.cfg = cfg.clone();
    s.devices = devices;
    s.selected = Some("studio-pc".into());
    s.local_gamepads = 1;
    s.login.load(&cfg);
    s.routes.insert("studio-pc".into(), "IPv6直连 · 9ms".into());
    s.routes
        .insert("laptop-01".into(), "内置组网 · 14ms".into());
    s.settings.service = "MoonDrop 3.0 一体化后台服务运行中";
    s.settings.autostart = true;
    s.fingerprint = "E4:9A:21:7C:8B:44:0F:D3:A1:62:95:C0:4E:17:B8:55".into();

    s.shared.device_id = Some("studio-pc".into());
    s.shared.listing = Some(SharedDriveListResponse {
        path: String::new(),
        info: SharedDriveInfo {
            enabled: true,
            root_dir: r"D:\MoonDropShared".into(),
            used_bytes: 12 * 1024 * 1024 * 1024,
            quota_bytes: 50 * 1024 * 1024 * 1024,
            free_bytes: 38 * 1024 * 1024 * 1024,
            quic_port: Some(29876),
            quic_available: true,
            protocol_hint: "QUIC UDP · BBR".into(),
        },
        entries: vec![
            SharedDriveEntry {
                name: "渲染工程归档".into(),
                rel_path: "渲染工程归档".into(),
                is_dir: true,
                size: 0,
                modified_at: 1798000000,
            },
            SharedDriveEntry {
                name: "MoonDrop_3.0_Architecture.pdf".into(),
                rel_path: "MoonDrop_3.0_Architecture.pdf".into(),
                is_dir: false,
                size: 18_420_512,
                modified_at: 1798100000,
            },
            SharedDriveEntry {
                name: "Scene_Capture_2K144_HDR10.mp4".into(),
                rel_path: "Scene_Capture_2K144_HDR10.mp4".into(),
                is_dir: false,
                size: 1_942_200_320,
                modified_at: 1798120000,
            },
            SharedDriveEntry {
                name: "月夜素材包.zip".into(),
                rel_path: "月夜素材包.zip".into(),
                is_dir: false,
                size: 462_104_576,
                modified_at: 1798130000,
            },
        ],
    });

    s.transfers = vec![
        TransferRecord {
            transfer_id: "tx-1".into(),
            batch_id: "b-1".into(),
            direction: TransferDirection::Upload,
            peer_device_id: "studio-pc".into(),
            peer_device_name: "主控工作站 · RTX4090".into(),
            display_name: "4K_Trailer_Master.mov".into(),
            kind: TransferKind::File,
            total_bytes: 2_400_000_000,
            transferred_bytes: 1_536_000_000,
            speed_bps: 92_400_000,
            eta_secs: Some(9),
            status: TransferStatus::Transferring,
            route_label: Some("IPv6直连".into()),
            landed_path: None,
            error: None,
            started_at: 1798135000,
            finished_at: None,
        },
        TransferRecord {
            transfer_id: "tx-2".into(),
            batch_id: "b-2".into(),
            direction: TransferDirection::Upload,
            peer_device_id: "studio-pc".into(),
            peer_device_name: "主控工作站 · RTX4090".into(),
            display_name: "工程配置文件.zip".into(),
            kind: TransferKind::File,
            total_bytes: 48_500_000,
            transferred_bytes: 48_500_000,
            speed_bps: 0,
            eta_secs: None,
            status: TransferStatus::Completed,
            route_label: Some("内置组网".into()),
            landed_path: Some(r"C:\Users\Demo\Desktop\工程配置文件.zip".into()),
            error: None,
            started_at: 1798134000,
            finished_at: Some(1798134002),
        },
    ];

    match shot {
        Shot::Login | Shot::Devices | Shot::NativeStreamLunarBar | Shot::Dropzone => {
            s.page = Page::Device;
        }
        Shot::TerminalConPty => {
            s.page = Page::Terminal;
            terminal::populate_demo_conpty(&mut s.terminal);
        }
        Shot::TerminalSsh => {
            s.page = Page::Terminal;
            terminal::populate_demo_ssh(&mut s.terminal);
        }
        Shot::SharedDrive => {
            s.page = Page::SharedDrive;
            s.files_tab = 0;
        }
        Shot::Transfers => {
            s.page = Page::SharedDrive;
            s.files_tab = 1;
        }
        Shot::Settings => {
            s.page = Page::Settings;
            s.settings.tab = 2;
        }
    }
    s
}

/// Renders `03_native_stream_lunar_bar.png` showcasing the native `MoonDrop.StreamWindow.v3`
/// D3D11 viewport with the Columbina Top Lunar Bar revealed via holding `LCtrl+LAlt`!
fn render_native_stream_lunar_bar_preview(ctx: &Context) {
    let telem = LunarTelemetrySnapshot {
        device_alias: "主控工作站 · RTX4090".into(),
        route_kind: RouteKind::DirectIpv6,
        rtt_ms: Some(9.2),
        video_format: VideoFormat::HEVC_MAIN10,
        width: 2560,
        height: 1440,
        stream_fps: 144,
        display_hz: 144.0,
        render_path: RenderPath::DirectSample,
        hdr10_active: true,
        hdr_error: None,
        drop_overlay_active: false,
        pending_drop_batches: 0,
    };
    let mut bar_state = LunarBarState::new(telem, WindowMode::BorderlessFullscreen);
    bar_state.sync_from_capture_state(CaptureState::BarPeekHold);

    CentralPanel::default()
        .frame(Frame::new().fill(LUNAR_NIGHT_BG).inner_margin(Margin::same(18)))
        .show(ctx, |ui| {
            let full = ui.available_rect_before_wrap();
            // Outer native stream window frame (`MoonDrop.StreamWindow.v3`)
            let tex = hero_lunar_texture(ctx);
            draw_cover_image(ui, &tex, full, CornerRadius::same(16), 0.72, 0.45);
            draw_horizontal_scrim(
                ui.painter(),
                full,
                Color32::from_rgba_unmultiplied(0x10, 0x0D, 0x22, 168),
                Color32::from_rgba_unmultiplied(0x13, 0x11, 0x26, 90),
                Color32::from_rgba_unmultiplied(0x13, 0x11, 0x26, 140),
                0.50,
            );
            ui.painter().rect_stroke(
                full,
                16,
                Stroke::new(1.5_f32, ACCENT_BLUE.gamma_multiply(0.75)),
                StrokeKind::Inside,
            );

            // Real Top Lunar Bar geometry computed by `moondrop_player::LunarBarState::layout`
            let frame_opt = bar_state.layout(full.width(), 0.0);
            let layout_w = frame_opt
                .as_ref()
                .map(|f| f.bar_bounds_dip.w)
                .unwrap_or(960.0);
            let bar_w = layout_w.max(960.0).min(full.width() - 24.0);
            let bar_rect = Rect::from_min_size(
                pos2(full.center().x - bar_w * 0.5, full.top() + 18.0),
                vec2(bar_w, 48.0),
            );
            let p = ui.painter();
            p.rect(
                bar_rect,
                24,
                LUNAR_NIGHT_BG,
                Stroke::new(1.5_f32, ACCENT_BLUE.gamma_multiply(0.85)),
                StrokeKind::Inside,
            );
            // Delicate lunar violet-to-rose glow underline on Top Lunar Bar
            p.line_segment(
                [
                    pos2(bar_rect.center().x - 160., bar_rect.bottom() - 1.5),
                    pos2(bar_rect.center().x + 20., bar_rect.bottom() - 1.5),
                ],
                Stroke::new(2.0_f32, ACCENT_BLUE),
            );
            p.line_segment(
                [
                    pos2(bar_rect.center().x + 20., bar_rect.bottom() - 1.5),
                    pos2(bar_rect.center().x + 160., bar_rect.bottom() - 1.5),
                ],
                Stroke::new(2.0_f32, Color32::from_rgb(0xE8, 0x63, 0x96)),
            );

            ui.scope_builder(UiBuilder::new().max_rect(bar_rect.shrink2(vec2(12., 6.))), |ui| {
                ui.horizontal_centered(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.;
                    let (lr, _) = ui.allocate_exact_size(Vec2::splat(22.), Sense::hover());
                    draw_brand_logo(ui.painter(), lr);
                    ui.label(
                        RichText::new("主控工作站 · RTX4090")
                            .font(bold(13.))
                            .color(Color32::WHITE),
                    );
                    badge(
                        ui,
                        "IPv6直连 · 9ms",
                        Color32::from_rgb(0x16, 0x2A, 0x3E),
                        ACCENT_CYAN,
                    );
                    badge(
                        ui,
                        "HEVC 10-bit · 2K 144fps · Z0零拷贝",
                        LUNAR_NIGHT_SURFACE,
                        Color32::from_rgb(0xC8, 0xC1, 0xFA),
                    );

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.spacing_mut().item_spacing.x = 5.;
                        let controls = [
                            (LunarControlId::Disconnect, "断开", Color32::from_rgb(0xE8, 0x63, 0x96)),
                            (LunarControlId::SystemHotkeysMenu, "组合键", LUNAR_NIGHT_SURFACE),
                            (LunarControlId::MouseModeToggle, "相对鼠标", LUNAR_NIGHT_SURFACE),
                            (LunarControlId::AudioMenu, "音频", LUNAR_NIGHT_SURFACE),
                            (LunarControlId::WindowModeMenu, "无边框", ACCENT_BLUE),
                        ];
                        for (cid, lbl, bg) in controls {
                            let is_danger = cid == LunarControlId::Disconnect;
                            let btn_r = ui.add(
                                Button::new(
                                    RichText::new(lbl)
                                        .font(if is_danger { bold(12.) } else { FontId::proportional(12.) })
                                        .color(Color32::WHITE),
                                )
                                .fill(bg)
                                .stroke(Stroke::new(
                                    1.0_f32,
                                    if is_danger {
                                        Color32::from_rgb(0xE8, 0x63, 0x96)
                                    } else {
                                        Color32::from_rgb(0x3D, 0x35, 0x68)
                                    },
                                ))
                                .corner_radius(14)
                                .min_size(vec2(52., 28.)),
                            );
                            let _ = btn_r;
                        }
                    });
                });
            });

            // Floating Hold-Hotkey indicator pill right below the Top Lunar Bar
            let hint_rect = Rect::from_center_size(
                pos2(full.center().x, bar_rect.bottom() + 26.0),
                vec2(442., 30.),
            );
            ui.painter().rect(
                hint_rect,
                15,
                Color32::from_rgba_unmultiplied(0x13, 0x11, 0x26, 224),
                Stroke::new(1.0_f32, ACCENT_CYAN.gamma_multiply(0.75)),
                StrokeKind::Inside,
            );
            ui.painter().text(
                hint_rect.center(),
                Align2::CENTER_CENTER,
                "已按住 LCtrl+LAlt 呼出同表面 D3D11 月弧浮栏 · 双击左 Ctrl 立即释放控制权",
                FontId::proportional(12.),
                ACCENT_CYAN,
            );

            // Bottom-left native stream status & OLE drag-drop card inside stream window
            let card_rect = Rect::from_min_size(
                pos2(full.left() + 28., full.bottom() - 168.),
                vec2(520., 140.),
            );
            ui.painter().rect(
                card_rect,
                16,
                Color32::from_rgba_unmultiplied(0x13, 0x11, 0x26, 232),
                Stroke::new(1.0_f32, Color32::from_rgb(0x3E, 0x35, 0x6A)),
                StrokeKind::Inside,
            );
            ui.scope_builder(UiBuilder::new().max_rect(card_rect.shrink(16.)), |ui| {
                ui.horizontal(|ui| {
                    let (tr, _) = ui.allocate_exact_size(Vec2::splat(20.), Sense::hover());
                    draw_terminal_icon(ui.painter(), tr, ACCENT_CYAN);
                    ui.label(
                        RichText::new("MoonDrop 3.0 内置原生 D3D11VA + WASAPI 串流窗口")
                            .font(bold(15.))
                            .color(Color32::WHITE),
                    );
                });
                ui.add_space(6.);
                ui.label(
                    RichText::new(
                        "窗口类：MoonDrop.StreamWindow.v3 · 延迟加载 FFmpeg 9.1 · DirectSample Z0 零拷贝\n音频引擎：WASAPI IAudioClient3 共享低延迟 + Opus PLC · 输入：RawInput + XInput",
                    )
                    .size(12.)
                    .color(Color32::from_rgb(0xD8, 0xD2, 0xF4)),
                );
                ui.add_space(8.);
                ui.horizontal(|ui| {
                    badge(
                        ui,
                        "OLE 拖放直传已就绪",
                        Color32::from_rgb(0x14, 0x34, 0x2A),
                        Color32::from_rgb(0x34, 0xD3, 0x99),
                    );
                    badge(
                        ui,
                        "HDR10 PQ / BT.2020",
                        Color32::from_rgb(0x2B, 0x1A, 0x3B),
                        Color32::from_rgb(0xE8, 0x63, 0x96),
                    );
                    badge(
                        ui,
                        "全屏同表面合成",
                        LUNAR_NIGHT_SURFACE,
                        ACCENT_CYAN,
                    );
                });
            });
        });
}

fn save_color_image_png(image: &ColorImage, path: &Path) -> Result<()> {
    let rgba: Vec<u8> = image
        .pixels
        .iter()
        .flat_map(|c| c.to_srgba_unmultiplied())
        .collect();
    image::save_buffer(
        path,
        &rgba,
        image.size[0] as u32,
        image.size[1] as u32,
        image::ColorType::Rgba8,
    )
    .with_context(|| format!("failed to write preview {}", path.display()))
}

struct PreviewApp {
    out_dir: PathBuf,
    index: usize,
    settle_frames: u8,
    requested: bool,
    state: State,
    error: Option<String>,
    shared_error: Arc<std::sync::Mutex<Option<String>>>,
}

impl PreviewApp {
    fn new(
        ctx: &Context,
        out_dir: PathBuf,
        shared_error: Arc<std::sync::Mutex<Option<String>>>,
    ) -> Self {
        install(ctx);
        Self {
            out_dir,
            index: 0,
            settle_frames: 0,
            requested: false,
            state: demo_state(Shot::ALL[0]),
            error: None,
            shared_error,
        }
    }
}

impl eframe::App for PreviewApp {
    fn clear_color(&self, _: &Visuals) -> [f32; 4] {
        [
            BG_WORKBENCH.r() as f32 / 255.0,
            BG_WORKBENCH.g() as f32 / 255.0,
            BG_WORKBENCH.b() as f32 / 255.0,
            1.0,
        ]
    }

    fn update(&mut self, ctx: &Context, _: &mut eframe::Frame) {
        if self.index >= Shot::ALL.len() || self.error.is_some() {
            ctx.send_viewport_cmd(ViewportCommand::Close);
            return;
        }
        let shot = Shot::ALL[self.index];
        match shot {
            Shot::NativeStreamLunarBar => render_native_stream_lunar_bar_preview(ctx),
            Shot::Dropzone => {
                CentralPanel::default()
                    .frame(Frame::new().fill(BG_WORKBENCH).inner_margin(22))
                    .show(ctx, |ui| {
                        dropzone::preview_showcase(ui, &mut self.state);
                    });
            }
            _ => self.state.render(ctx),
        }

        let captured: Option<Arc<ColorImage>> = ctx.input(|i| {
            i.events.iter().find_map(|e| match e {
                Event::Screenshot { image, .. } => Some(image.clone()),
                _ => None,
            })
        });

        if let Some(img) = captured {
            let dest = self.out_dir.join(shot.filename());
            if let Err(e) = save_color_image_png(&img, &dest) {
                let msg = format!("{e:#}");
                self.error = Some(msg.clone());
                *self.shared_error.lock().unwrap() = Some(msg);
                ctx.send_viewport_cmd(ViewportCommand::Close);
                return;
            }
            self.index += 1;
            self.settle_frames = 0;
            self.requested = false;
            if self.index < Shot::ALL.len() {
                self.state = demo_state(Shot::ALL[self.index]);
                ctx.request_repaint();
            } else {
                ctx.send_viewport_cmd(ViewportCommand::Close);
            }
            return;
        }

        if !self.requested {
            self.settle_frames += 1;
            if self.settle_frames >= 3 {
                self.requested = true;
                ctx.send_viewport_cmd(ViewportCommand::Screenshot(UserData::default()));
            }
        }
        ctx.request_repaint();
    }
}

fn clear_stale_previews(out_dir: &Path) -> Result<()> {
    for shot in Shot::ALL {
        let p = out_dir.join(shot.filename());
        if p.exists() {
            std::fs::remove_file(&p)
                .with_context(|| format!("failed to clear stale preview {}", p.display()))?;
        }
    }
    Ok(())
}

pub fn export_all(out_dir: &Path) -> Result<()> {
    std::fs::create_dir_all(out_dir)
        .with_context(|| format!("failed to create preview dir {}", out_dir.display()))?;
    clear_stale_previews(out_dir)?;
    let dir = out_dir.to_path_buf();
    let export_error: Arc<std::sync::Mutex<Option<String>>> = Arc::new(std::sync::Mutex::new(None));
    let shared_err_cb = Arc::clone(&export_error);
    let options = eframe::NativeOptions {
        viewport: ViewportBuilder::default()
            .with_title("MoonDrop 3.0 · 预览导出")
            .with_inner_size([1080., 700.])
            .with_decorations(false)
            .with_icon(IconData {
                rgba: generate_app_icon_rgba(128),
                width: 128,
                height: 128,
            }),
        centered: true,
        renderer: eframe::Renderer::Glow,
        ..Default::default()
    };
    eframe::run_native(
        "MoonDrop 3.0 · 预览导出",
        options,
        Box::new(move |cc| Ok(Box::new(PreviewApp::new(&cc.egui_ctx, dir, shared_err_cb)))),
    )
    .map_err(|e| anyhow!("{e}"))?;

    if let Some(err) = export_error.lock().unwrap().take() {
        return Err(anyhow!("preview export failed: {err}"));
    }

    for shot in Shot::ALL {
        let p = out_dir.join(shot.filename());
        if !p.is_file() {
            return Err(anyhow!("missing exported preview {}", p.display()));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_stream_lunar_bar_preview_fits_all_pills_without_overlap() {
        let ctx = Context::default();
        install(&ctx);
        let screen = Rect::from_min_size(Pos2::ZERO, vec2(1080., 700.));
        let output = ctx.run(
            RawInput {
                screen_rect: Some(screen),
                ..Default::default()
            },
            render_native_stream_lunar_bar_preview,
        );
        let rect_of = |label: &str| {
            output
                .shapes
                .iter()
                .find_map(|shape| {
                    if let Shape::Text(t) = &shape.shape {
                        if t.galley.text() == label {
                            return Some(Rect::from_min_size(t.pos, t.galley.size()));
                        }
                    }
                    None
                })
                .unwrap_or_else(|| panic!("missing preview label {label}"))
        };
        let left_badge = rect_of("HEVC 10-bit · 2K 144fps · Z0零拷贝");
        let right_first = rect_of("无边框");
        let right_last = rect_of("断开");
        assert!(screen.contains_rect(left_badge));
        assert!(screen.contains_rect(right_first));
        assert!(screen.contains_rect(right_last));
        assert!(
            left_badge.right() < right_first.left(),
            "left badge {left_badge:?} overlaps right pill {right_first:?}"
        );
    }

    #[test]
    fn clear_stale_previews_removes_old_files() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let p = tmp.path().join(Shot::Login.filename());
        std::fs::write(&p, b"stale")?;
        assert!(p.is_file());
        clear_stale_previews(tmp.path())?;
        assert!(!p.exists());
        Ok(())
    }
}
