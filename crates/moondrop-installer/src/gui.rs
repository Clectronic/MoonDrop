//! Minimalist Columbina Lunar Sanctuary Installer UI (`MoonDrop-Setup-x64.exe`).
//!
//! MoonDrop 3.0 unified native architecture wizard:
//! - Built-in mesh networking / native streaming / white-label capture / dual-mode emergency terminal
//! - Collapsible custom path, quota, and capture-host toggle drawer
//! - Lunar-phase progress ring and built-in `--export-previews <dir>` GPU preview exporter
use crate::{
    config,
    engine::{self, InstallProgress},
    Options,
};
use eframe::egui::*;
use moondrop_ui::{
    artwork::{
        draw_cover_image, draw_lunar_progress_bar, draw_vertical_scrim, sanctuary_banner_texture,
    },
    icons::*,
    theme::*,
    win32_overlay as win,
};
use std::{
    path::{Path, PathBuf},
    process::ExitCode,
    sync::{
        mpsc::{Receiver, TryRecvError},
        Arc,
    },
    time::Duration,
};

const TITLE: &str = "MoonDrop 3.0 安装向导";
const WIDTH: f32 = 740.;
const HERO_HEIGHT: f32 = 212.;
const HEIGHT_COMPACT: f32 = 486.;
const HEIGHT_EXPANDED: f32 = 668.;

pub fn run(opts: Options) -> eframe::Result {
    let viewport = ViewportBuilder::default()
        .with_title(TITLE)
        .with_inner_size([WIDTH, HEIGHT_COMPACT])
        .with_resizable(false)
        .with_decorations(false)
        .with_icon(IconData {
            rgba: generate_app_icon_rgba(128),
            width: 128,
            height: 128,
        });
    eframe::run_native(
        TITLE,
        eframe::NativeOptions {
            viewport,
            centered: true,
            renderer: eframe::Renderer::Glow,
            ..Default::default()
        },
        Box::new(move |cc| {
            install(&cc.egui_ctx);
            if let Some(hwnd) = win::window(TITLE) {
                win::apply_dwm_rounded_corners(hwnd);
            }
            Ok(Box::new(Setup::new(opts)))
        }),
    )
}

struct Setup {
    opts: Options,
    rx: Option<Receiver<InstallProgress>>,
    progress: Option<InstallProgress>,
    log: Vec<String>,
    show_custom: bool,
    expanded_log: bool,
    warning: bool,
    last_height: f32,
}

impl Setup {
    fn new(mut opts: Options) -> Self {
        opts.target_dir = config::target(&opts).ok();
        opts.shared_drive_dir = Some(config::shared_drive_dir(&opts));
        opts.shared_drive_quota_gb = Some(config::shared_drive_quota_gb(&opts));
        Self {
            opts,
            rx: None,
            progress: None,
            log: Vec::new(),
            show_custom: false,
            expanded_log: false,
            warning: false,
            last_height: HEIGHT_COMPACT,
        }
    }

    fn receive(&mut self, ctx: &Context) {
        while let Some(rx) = &self.rx {
            let p = match rx.try_recv() {
                Ok(p) => p,
                Err(TryRecvError::Empty) => {
                    ctx.request_repaint_after(Duration::from_millis(40));
                    break;
                }
                Err(TryRecvError::Disconnected) => InstallProgress {
                    percent: 0.,
                    step_title: "安装中止".into(),
                    log_line: "安装线程意外中止".into(),
                    finished: true,
                    error: Some("请重新运行安装程序".into()),
                },
            };
            self.warning |= p.log_line.starts_with("警告");
            self.log.push(p.log_line.clone());
            if p.finished {
                self.rx = None;
                self.expanded_log = p.error.is_some() || self.warning;
            }
            self.progress = Some(p);
        }
    }

    fn desired_height(&self) -> f32 {
        if (self.progress.is_none() && self.show_custom)
            || (self.progress.is_some() && self.expanded_log)
        {
            HEIGHT_EXPANDED
        } else {
            HEIGHT_COMPACT
        }
    }

    fn render_hero_banner(&self, ui: &mut Ui, ctx: &Context, height: f32) {
        let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), height), Sense::hover());
        let tex = sanctuary_banner_texture(ctx);
        draw_cover_image(
            ui,
            &tex,
            rect,
            CornerRadius {
                nw: 16,
                ne: 16,
                sw: 0,
                se: 0,
            },
            0.90,
            0.46,
        );
        draw_vertical_scrim(
            ui.painter(),
            rect,
            Color32::from_rgba_unmultiplied(0xF9, 0xF8, 0xFE, 18),
            Color32::from_rgba_unmultiplied(0xF8, 0xF7, 0xFD, 48),
            BG_WORKBENCH,
            0.70,
        );

        let drag_rect = Rect::from_min_size(rect.min, vec2(rect.width() - 84., 42.));
        if ui
            .interact(drag_rect, Id::new("installer-drag-bar"), Sense::drag())
            .drag_started()
        {
            ctx.send_viewport_cmd(ViewportCommand::StartDrag);
        }
        let controls =
            Rect::from_min_size(pos2(rect.right() - 80., rect.top() + 10.), vec2(70., 30.));
        ui.scope_builder(UiBuilder::new().max_rect(controls), |ui| {
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui
                    .add_enabled_ui(self.rx.is_none(), |ui| button(ui, draw_close_icon, "关闭"))
                    .inner
                    .clicked()
                {
                    ctx.send_viewport_cmd(ViewportCommand::Close);
                }
                if button(ui, draw_minimize_icon, "最小化").clicked() {
                    ctx.send_viewport_cmd(ViewportCommand::Minimized(true));
                }
            });
        });

        let p = ui.painter();
        let origin = rect.left_top() + vec2(32., 42.);
        draw_brand_logo(p, Rect::from_min_size(origin, Vec2::splat(58.)));
        let title_rect = p.text(
            origin + vec2(74., 17.),
            Align2::LEFT_CENTER,
            "MoonDrop 3.0",
            bold(29.),
            TEXT_PRIMARY,
        );
        let ver_rect = Rect::from_min_size(
            pos2(title_rect.right() + 12., origin.y + 6.),
            vec2(84., 22.),
        );
        p.rect_filled(ver_rect, 11, BG_KEYCAP);
        p.text(
            ver_rect.center(),
            Align2::CENTER_CENTER,
            "v3.0 空月版",
            bold(11.),
            ACCENT_BLUE,
        );
        p.text(
            origin + vec2(74., 46.),
            Align2::LEFT_CENTER,
            "MoonDrop 3.0 空月互联 · 一体化原生架构：内置组网 / 原生串流 / 白标捕获 / 双模式应急终端",
            FontId::proportional(12.5),
            TEXT_SECONDARY,
        );

        let chips = [
            "内置组网引擎",
            "原生低延迟串流",
            "白标捕获引擎",
            "双模式应急终端",
        ];
        let mut x = origin.x;
        let y = rect.bottom() - 42.;
        for label in chips {
            let g = p.layout_no_wrap(label.to_owned(), FontId::proportional(11.5), TEXT_SECONDARY);
            let cr = Rect::from_min_size(pos2(x, y), vec2(g.size().x + 20., 24.));
            p.rect(
                cr,
                12,
                Color32::from_rgba_unmultiplied(255, 255, 255, 224),
                Stroke::new(1.0_f32, BORDER_SUBTLE),
                StrokeKind::Inside,
            );
            p.galley(cr.center() - g.size() * 0.5, g, TEXT_SECONDARY);
            x = cr.right() + 8.;
        }
    }

    fn render_ready(&mut self, ui: &mut Ui) {
        ui.add_space(6.);
        Frame::new()
            .fill(BG_CARD)
            .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
            .corner_radius(18)
            .inner_margin(Margin::symmetric(24, 20))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.vertical_centered(|ui| {
                    ui.label(heading("一键部署 MoonDrop 3.0 一体化原生架构", 17.));
                    ui.add_space(4.);
                    ui.colored_label(
                        TEXT_SECONDARY,
                        "自动完成内置组网、原生串流、白标捕获、双模式应急终端、开机服务与防火墙配置，零外部依赖。",
                    );
                    ui.add_space(16.);
                    if primary_pill(ui, "立即安装 MoonDrop 3.0", vec2(264., 46.)).clicked() {
                        self.rx = Some(engine::start(self.opts.clone()));
                        self.progress = Some(InstallProgress {
                            percent: 2.,
                            step_title: "准备安装".into(),
                            log_line: "正在校验安装包与运行环境".into(),
                            finished: false,
                            error: None,
                        });
                        ui.ctx().request_repaint();
                    }
                    ui.add_space(10.);
                    let toggle_lbl = if self.show_custom {
                        "收起自定义安装选项"
                    } else {
                        "自定义安装路径与选项"
                    };
                    if disclosure_link(ui, toggle_lbl, self.show_custom, TEXT_MUTED).clicked() {
                        self.show_custom = !self.show_custom;
                    }
                });

                if self.show_custom {
                    ui.add_space(10.);
                    let (dr, _) =
                        ui.allocate_exact_size(vec2(ui.available_width(), 1.), Sense::hover());
                    ui.painter().hline(
                        dr.x_range(),
                        dr.center().y,
                        Stroke::new(1.0_f32, BORDER_DIVIDER),
                    );
                    ui.add_space(10.);
                    ui.spacing_mut().item_spacing.y = 8.;

                    path_picker(ui, "安装位置", &mut self.opts.install_dir);
                    path_picker(
                        ui,
                        "共享空间目录",
                        self.opts
                            .shared_drive_dir
                            .get_or_insert_with(moondrop_core::config::default_shared_drive_dir),
                    );
                    path_picker(
                        ui,
                        "快传接收目录",
                        self.opts.target_dir.get_or_insert_with(PathBuf::new),
                    );

                    ui.horizontal(|ui| {
                        ui.add_sized(
                            [92., 28.],
                            Label::new(
                                RichText::new("共享空间配额").size(13.).color(TEXT_SECONDARY),
                            ),
                        );
                        let quota = self.opts.shared_drive_quota_gb.get_or_insert(20);
                        for preset in [10u64, 20, 50, 100, 200] {
                            let active = *quota == preset;
                            let mut btn = Button::new(
                                RichText::new(format!("{preset} GB")).size(12.).color(if active {
                                    Color32::WHITE
                                } else {
                                    TEXT_PRIMARY
                                }),
                            )
                            .min_size(vec2(58., 26.))
                            .corner_radius(8);
                            btn = if active {
                                btn.fill(ACCENT_BLUE).stroke(Stroke::NONE)
                            } else {
                                btn.fill(BG_SURFACE_SUBTLE)
                                    .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                            };
                            if ui.add(btn).on_hover_cursor(CursorIcon::PointingHand).clicked() {
                                *quota = preset;
                            }
                        }
                        let mut custom = (*quota).clamp(1, 4096);
                        if ui
                            .add(DragValue::new(&mut custom).range(1..=4096).suffix(" GB"))
                            .changed()
                        {
                            *quota = custom;
                        }
                    });

                    ui.add_space(2.);
                    ui.horizontal(|ui| {
                        ui.add_sized(
                            [92., 26.],
                            Label::new(RichText::new("捕获引擎").size(13.).color(TEXT_SECONDARY)),
                        );
                        let mut install_capture = !self.opts.skip_capture;
                        if ui
                            .checkbox(
                                &mut install_capture,
                                RichText::new("部署本机受控白标捕获引擎（默认开启，允许远程连接本机桌面）")
                                    .size(12.5)
                                    .color(TEXT_PRIMARY),
                            )
                            .changed()
                        {
                            self.opts.skip_capture = !install_capture;
                        }
                    });
                }
            });
    }

    fn render_status(&mut self, ui: &mut Ui) {
        let Some(p) = self.progress.clone() else {
            return;
        };
        let failed = p.error.is_some();

        ui.add_space(6.);
        Frame::new()
            .fill(BG_CARD)
            .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
            .corner_radius(18)
            .inner_margin(Margin::symmetric(24, 20))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                if p.finished {
                    let accent = if failed {
                        ACCENT_ROSE
                    } else if self.warning {
                        STATUS_LOCKED
                    } else {
                        ACCENT_EMERALD
                    };
                    ui.vertical_centered(|ui| {
                        let (r, _) = ui.allocate_exact_size(Vec2::splat(68.), Sense::hover());
                        let pt = ui.painter();
                        pt.circle_filled(r.center(), 32., accent.gamma_multiply(0.12));
                        pt.circle_filled(r.center(), 23., accent);
                        if failed || self.warning {
                            pt.text(
                                r.center(),
                                Align2::CENTER_CENTER,
                                "!",
                                bold(26.),
                                Color32::WHITE,
                            );
                        } else {
                            pt.add(Shape::line(
                                vec![
                                    r.center() + vec2(-10., 0.),
                                    r.center() + vec2(-3., 7.),
                                    r.center() + vec2(11., -7.),
                                ],
                                Stroke::new(3.5_f32, Color32::WHITE),
                            ));
                        }
                        ui.add_space(8.);
                        let title = if failed {
                            "安装未完成（已自动回滚）"
                        } else if self.warning {
                            "安装完成，部分项目需要关注"
                        } else {
                            &p.log_line
                        };
                        ui.label(heading(title, 19.));
                        ui.add_space(3.);
                        ui.colored_label(
                            TEXT_SECONDARY,
                            if failed {
                                "已完整恢复原有程序与配置，请展开下方安装详情核对原因后重试。"
                            } else {
                                "已完成内置组网、原生串流、白标捕获、双模式应急终端与开机服务配置。"
                            },
                        );
                    });
                } else {
                    let frac = (p.percent / 100.0).clamp(0.0, 1.0);
                    ui.horizontal(|ui| {
                        let (ring_r, _) = ui.allocate_exact_size(Vec2::splat(72.), Sense::hover());
                        draw_moon_progress_ring(ui.painter(), ring_r.center(), 30., frac);
                        ui.painter().text(
                            ring_r.center(),
                            Align2::CENTER_CENTER,
                            format!("{:.0}%", p.percent),
                            bold(16.),
                            TEXT_PRIMARY,
                        );
                        ui.add_space(12.);
                        ui.vertical(|ui| {
                            ui.add_space(6.);
                            ui.horizontal(|ui| {
                                badge(ui, &p.step_title, BG_KEYCAP, ACCENT_BLUE);
                            });
                            ui.add_space(6.);
                            ui.label(RichText::new(&p.log_line).size(13.5).color(TEXT_PRIMARY));
                        });
                    });
                    ui.add_space(14.);
                    let (track, _) =
                        ui.allocate_exact_size(vec2(ui.available_width(), 8.), Sense::hover());
                    draw_lunar_progress_bar(ui.painter(), track, frac);
                }

                ui.add_space(10.);
                ui.horizontal(|ui| {
                    let log_lbl = if self.expanded_log {
                        "收起安装详情"
                    } else {
                        "查看安装详情"
                    };
                    if disclosure_link(ui, log_lbl, self.expanded_log, TEXT_MUTED).clicked() {
                        self.expanded_log = !self.expanded_log;
                    }
                    if p.finished {
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            let label = if failed {
                                "返回重试"
                            } else if self.opts.no_launch {
                                "完成"
                            } else {
                                "立即开启 MoonDrop 3.0"
                            };
                            if primary_pill(ui, label, vec2(196., 38.)).clicked() {
                                if failed {
                                    let prev_height = self.last_height;
                                    *self = Self::new(self.opts.clone());
                                    self.last_height = prev_height;
                                    return;
                                }
                                if !self.opts.no_launch {
                                    if let Err(e) = engine::launch(&self.opts.install_dir) {
                                        self.log.push(format!("启动失败：{e}"));
                                        self.expanded_log = true;
                                        return;
                                    }
                                }
                                ui.ctx().send_viewport_cmd(ViewportCommand::Close);
                            }
                        });
                    }
                });

                if self.expanded_log {
                    ui.add_space(6.);
                    Frame::new()
                        .fill(BG_SURFACE_SUBTLE)
                        .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                        .corner_radius(10)
                        .inner_margin(10)
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ScrollArea::vertical()
                                .max_height(148.)
                                .stick_to_bottom(true)
                                .show(ui, |ui| {
                                    for line in &self.log {
                                        let color = if line.starts_with("安装失败") {
                                            ACCENT_ROSE
                                        } else if line.starts_with("警告") {
                                            TEXT_AMBER
                                        } else {
                                            TEXT_SECONDARY
                                        };
                                        ui.label(RichText::new(line).size(12.).color(color));
                                    }
                                });
                        });
                }
            });
    }

    fn render(&mut self, ctx: &Context, auto_resize: bool) {
        self.receive(ctx);
        let desired_h = self.desired_height();
        if auto_resize && (desired_h - self.last_height).abs() > 1.0 {
            self.last_height = desired_h;
            ctx.send_viewport_cmd(ViewportCommand::InnerSize(vec2(WIDTH, desired_h)));
        }

        TopBottomPanel::top("installer-hero-panel")
            .exact_height(HERO_HEIGHT)
            .show_separator_line(false)
            .frame(Frame::new().fill(BG_WORKBENCH).inner_margin(Margin::ZERO))
            .show(ctx, |ui| {
                self.render_hero_banner(ui, ctx, HERO_HEIGHT);
            });

        CentralPanel::default()
            .frame(Frame::new().fill(BG_WORKBENCH).inner_margin(Margin {
                left: 28,
                right: 28,
                top: 6,
                bottom: 22,
            }))
            .show(ctx, |ui| {
                if self.progress.is_some() {
                    self.render_status(ui);
                } else {
                    self.render_ready(ui);
                }
            });
    }
}

fn path_picker(ui: &mut Ui, label: &str, path: &mut PathBuf) {
    ui.horizontal(|ui| {
        ui.add_sized(
            [92., 28.],
            Label::new(RichText::new(label).size(13.).color(TEXT_SECONDARY)),
        );
        let mut text = path.to_string_lossy().into_owned();
        let edit_w = (ui.available_width() - 78.).max(180.);
        if ui
            .add(
                TextEdit::singleline(&mut text)
                    .desired_width(edit_w)
                    .margin(Margin::symmetric(9, 5)),
            )
            .changed()
        {
            *path = PathBuf::from(text);
        }
        if subtle_pill(ui, "浏览", vec2(64., 28.)).clicked() {
            let mut dialog = rfd::FileDialog::new();
            if path.is_dir() {
                dialog = dialog.set_directory(&*path);
            }
            if let Some(chosen) = dialog.pick_folder() {
                *path = chosen;
            }
        }
    });
}

impl eframe::App for Setup {
    fn clear_color(&self, _: &Visuals) -> [f32; 4] {
        [
            BG_WORKBENCH.r() as f32 / 255.0,
            BG_WORKBENCH.g() as f32 / 255.0,
            BG_WORKBENCH.b() as f32 / 255.0,
            1.0,
        ]
    }

    fn update(&mut self, ctx: &Context, _: &mut eframe::Frame) {
        self.render(ctx, true);
    }
}

// ---------------------------------------------------------------------------
// Built-in non-invasive real GPU preview exporter (`--export-previews <dir>`)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
enum InstallerShot {
    Welcome,
    Installing,
    Complete,
    Custom,
}

impl InstallerShot {
    const ALL: [Self; 4] = [
        Self::Welcome,
        Self::Installing,
        Self::Complete,
        Self::Custom,
    ];

    fn filename(self) -> &'static str {
        match self {
            Self::Welcome => "installer_01_welcome.png",
            Self::Installing => "installer_02_installing.png",
            Self::Complete => "installer_03_complete.png",
            Self::Custom => "installer_04_custom.png",
        }
    }

    fn height(self) -> f32 {
        match self {
            Self::Custom => HEIGHT_EXPANDED,
            _ => HEIGHT_COMPACT,
        }
    }

    fn make_setup(self, mut opts: Options) -> Setup {
        // Use clean illustrative paths in preview mode so host-specific paths never leak.
        opts.install_dir = PathBuf::from(r"C:\Program Files\MoonDrop");
        opts.shared_drive_dir = Some(PathBuf::from(r"D:\MoonDropShared"));
        opts.target_dir = Some(PathBuf::from(r"C:\Users\Demo\Desktop"));
        opts.shared_drive_quota_gb = Some(50);
        opts.skip_capture = false;
        let mut s = Setup {
            opts,
            rx: None,
            progress: None,
            log: Vec::new(),
            show_custom: false,
            expanded_log: false,
            warning: false,
            last_height: self.height(),
        };
        match self {
            Self::Welcome => {}
            Self::Custom => {
                s.show_custom = true;
            }
            Self::Installing => {
                s.progress = Some(InstallProgress {
                    percent: 68.,
                    step_title: "部署程序文件".into(),
                    log_line: "正在校验 SHA-256 清单并部署内置组网、原生串流与白标捕获引擎…".into(),
                    finished: false,
                    error: None,
                });
                s.log = vec![
                    "正在校验 manifest.sha256.json 摘要与白名单完整性".into(),
                    "正在原子切换 MoonDrop 3.0 主程序、媒体运行库与白标捕获引擎".into(),
                    "正在初始化捕获 mTLS 凭据、开机服务与防火墙规则组…".into(),
                ];
            }
            Self::Complete => {
                s.progress = Some(InstallProgress {
                    percent: 100.,
                    step_title: "安装完成".into(),
                    log_line: "安装完成！MoonDrop 3.0 已准备就绪".into(),
                    finished: true,
                    error: None,
                });
            }
        }
        s
    }
}

struct InstallerPreviewApp {
    opts: Options,
    out_dir: PathBuf,
    index: usize,
    settle_frames: u8,
    requested: bool,
    setup: Setup,
}

impl eframe::App for InstallerPreviewApp {
    fn clear_color(&self, _: &Visuals) -> [f32; 4] {
        [
            BG_WORKBENCH.r() as f32 / 255.0,
            BG_WORKBENCH.g() as f32 / 255.0,
            BG_WORKBENCH.b() as f32 / 255.0,
            1.0,
        ]
    }

    fn update(&mut self, ctx: &Context, _: &mut eframe::Frame) {
        if self.index >= InstallerShot::ALL.len() {
            ctx.send_viewport_cmd(ViewportCommand::Close);
            return;
        }
        let shot = InstallerShot::ALL[self.index];
        self.setup.render(ctx, false);

        let captured: Option<Arc<ColorImage>> = ctx.input(|i| {
            i.events.iter().find_map(|e| match e {
                Event::Screenshot { image, .. } => Some(image.clone()),
                _ => None,
            })
        });
        if let Some(img) = captured {
            let rgba: Vec<u8> = img
                .pixels
                .iter()
                .flat_map(|c| c.to_srgba_unmultiplied())
                .collect();
            let _ = image::save_buffer(
                self.out_dir.join(shot.filename()),
                &rgba,
                img.size[0] as u32,
                img.size[1] as u32,
                image::ColorType::Rgba8,
            );
            self.index += 1;
            self.settle_frames = 0;
            self.requested = false;
            if self.index < InstallerShot::ALL.len() {
                let next = InstallerShot::ALL[self.index];
                self.setup = next.make_setup(self.opts.clone());
                ctx.send_viewport_cmd(ViewportCommand::InnerSize(vec2(WIDTH, next.height())));
                ctx.request_repaint();
            } else {
                ctx.send_viewport_cmd(ViewportCommand::Close);
            }
            return;
        }
        if !self.requested {
            self.settle_frames += 1;
            if self.settle_frames >= 4 {
                self.requested = true;
                ctx.send_viewport_cmd(ViewportCommand::Screenshot(UserData::default()));
            }
        }
        ctx.request_repaint();
    }
}

pub fn export_previews(opts: Options, out_dir: &Path) -> ExitCode {
    if std::fs::create_dir_all(out_dir).is_err() {
        return ExitCode::FAILURE;
    }
    let dir = out_dir.to_path_buf();
    let initial_opts = opts.clone();
    let res = eframe::run_native(
        "MoonDrop 3.0 安装向导 · 预览导出",
        eframe::NativeOptions {
            viewport: ViewportBuilder::default()
                .with_title("MoonDrop 3.0 安装向导 · 预览导出")
                .with_inner_size([WIDTH, HEIGHT_COMPACT])
                .with_resizable(false)
                .with_decorations(false),
            centered: true,
            renderer: eframe::Renderer::Glow,
            ..Default::default()
        },
        Box::new(move |cc| {
            install(&cc.egui_ctx);
            Ok(Box::new(InstallerPreviewApp {
                setup: InstallerShot::ALL[0].make_setup(initial_opts.clone()),
                opts: initial_opts,
                out_dir: dir,
                index: 0,
                settle_frames: 0,
                requested: false,
            }))
        }),
    );
    if res.is_err() {
        return ExitCode::FAILURE;
    }
    if InstallerShot::ALL
        .iter()
        .all(|shot| out_dir.join(shot.filename()).is_file())
    {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn desired_height_expands_for_custom_drawer_and_expanded_log() {
        let tmp = tempfile::tempdir().unwrap();
        let opts = Options {
            data_dir: tmp.path().join("data"),
            target_dir: Some(tmp.path().join("inbox")),
            ..Options::parse_from(["setup"])
        };
        let mut setup = Setup::new(opts);

        assert_eq!(setup.desired_height(), HEIGHT_COMPACT);

        setup.show_custom = true;
        assert_eq!(setup.desired_height(), HEIGHT_EXPANDED);

        setup.progress = Some(InstallProgress {
            percent: 52.,
            step_title: "部署程序文件".into(),
            log_line: "正在部署 MoonDrop 3.0".into(),
            finished: false,
            error: None,
        });
        setup.expanded_log = false;
        assert_eq!(setup.desired_height(), HEIGHT_COMPACT);

        setup.expanded_log = true;
        assert_eq!(setup.desired_height(), HEIGHT_EXPANDED);

        setup.progress = Some(InstallProgress {
            percent: 88.,
            step_title: "安装失败".into(),
            log_line: "安装失败 · 详情测试".into(),
            finished: true,
            error: Some("测试错误".into()),
        });
        assert_eq!(setup.desired_height(), HEIGHT_EXPANDED);
    }

    #[test]
    #[ignore = "Manual real GPU preview exporter invoked via MOONDROP_PREVIEW_OUT_DIR"]
    fn export_installer_preview_snapshots() {
        let out = std::env::var_os("MOONDROP_PREVIEW_OUT_DIR")
            .map(PathBuf::from)
            .expect("set MOONDROP_PREVIEW_OUT_DIR");
        let opts = Options::parse_from(["setup"]);
        assert_eq!(export_previews(opts, &out), ExitCode::SUCCESS);
    }
}
