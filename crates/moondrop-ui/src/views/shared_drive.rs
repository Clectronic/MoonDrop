//! Unified `文件空间` Hub: combines high-speed remote Shared Space and Transfer History
//! cleanly under a single top-nav destination, replacing the fragmented two-page model.
use super::transfers;
use crate::{
    app::{can_receive_drop, is_pure_controller, State},
    artwork::draw_lunar_progress_bar,
    icons::*,
    ipc_client::Command,
    theme::*,
    win32_overlay as win,
};
use egui::*;
use moondrop_core::protocol::SharedDriveListResponse;

#[derive(Default)]
pub(crate) struct Browser {
    pub device_id: Option<String>,
    pub current_path: String,
    pub listing: Option<SharedDriveListResponse>,
    pub loading: bool,
    pub new_folder_name: String,
    pub creating_folder: bool,
}

impl Browser {
    pub fn reset_for(&mut self, device_id: Option<String>) {
        if self.device_id != device_id {
            self.device_id = device_id;
            self.current_path.clear();
            self.listing = None;
            self.loading = false;
            self.creating_folder = false;
            self.new_folder_name.clear();
        }
    }
}

fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;
    if bytes as f64 >= GB {
        format!("{:.2} GB", bytes as f64 / GB)
    } else if bytes as f64 >= MB {
        format!("{:.1} MB", bytes as f64 / MB)
    } else if bytes as f64 >= KB {
        format!("{:.1} KB", bytes as f64 / KB)
    } else {
        format!("{bytes} B")
    }
}

pub fn refresh(s: &mut State) {
    let Some(target) = s.target().cloned() else {
        return;
    };
    s.shared.reset_for(Some(target.device_id.clone()));
    if !can_receive_drop(&target) {
        s.shared.loading = false;
        return;
    }
    s.shared.loading = true;
    let path = s.shared.current_path.clone();
    s.send(Command::SharedList {
        device_id: target.device_id,
        path,
    });
}

pub fn upload_paths(s: &mut State, local_paths: Vec<String>) {
    if local_paths.is_empty() {
        return;
    }
    let Some(target) = s.target().cloned() else {
        s.notify("请先选择目标设备");
        return;
    };
    if !can_receive_drop(&target) {
        s.notify("该设备为纯主控端，不支持共享空间上传");
        return;
    }
    let remote_dir = s.shared.current_path.clone();
    s.show_toast(format!("正在高速上传 {} 项到共享空间…", local_paths.len()));
    s.send(Command::SharedUpload {
        device_id: target.device_id,
        local_paths,
        remote_dir,
    });
}

/// Unified `文件空间` view (Shared Space + Transfer Records).
pub fn page(ui: &mut Ui, s: &mut State) {
    let active_transfers = s.transfers.iter().filter(|r| transfers::active(r)).count();

    ui.horizontal(|ui| {
        ui.label(heading("文件空间", 22.));
        ui.add_space(12.);
        Frame::new()
            .fill(BG_SURFACE_SUBTLE)
            .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
            .corner_radius(12)
            .inner_margin(Margin::same(3))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 3.;
                    let transfer_label = if active_transfers > 0 {
                        format!("快传与记录 ({active_transfers})")
                    } else {
                        "快传与记录".to_owned()
                    };
                    for (idx, label) in [(0usize, "共享空间".to_owned()), (1usize, transfer_label)]
                    {
                        let active = s.files_tab == idx;
                        let mut btn = Button::new(
                            RichText::new(label)
                                .font(if active {
                                    bold(13.)
                                } else {
                                    FontId::proportional(13.)
                                })
                                .color(if active { ACCENT_BLUE } else { TEXT_SECONDARY }),
                        )
                        .min_size(vec2(96., 28.))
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
                            s.files_tab = idx;
                            if idx == 0 {
                                refresh(s);
                            }
                        }
                    }
                });
            });

        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if s.files_tab == 0 {
                if subtle_pill(ui, "打开本机共享目录", vec2(0., 30.)).clicked() {
                    let dir = s.cfg.shared_drive_dir.clone();
                    let _ = std::fs::create_dir_all(&dir);
                    if let Err(e) = win::open_folder_in_explorer(&dir) {
                        s.notify(format!("无法打开本机共享目录：{e}"));
                    }
                }
                let can_refresh = s.target().is_some_and(can_receive_drop);
                if ui
                    .add_enabled_ui(can_refresh, |ui| subtle_pill(ui, "刷新", vec2(60., 30.)))
                    .inner
                    .clicked()
                {
                    refresh(s);
                }
            } else {
                let limit = dropdown_pill(
                    ui,
                    &format!("限速：{}", transfers::limit_label(s.cfg.max_upload_mbps)),
                    BG_SURFACE_SUBTLE,
                    TEXT_PRIMARY,
                    BORDER_SUBTLE,
                    vec2(0., 30.),
                );
                Popup::menu(&limit).show(|ui| transfers::rate_choices(ui, s));
            }
            transfers::target_selector_compact(ui, s);
        });
    });

    ui.add_space(12.);
    if s.files_tab == 1 {
        transfers::body(ui, s);
        return;
    }

    shared_space_body(ui, s);
}

fn shared_space_body(ui: &mut Ui, s: &mut State) {
    let target = s.target().cloned();
    let target_id = target.as_ref().map(|d| d.device_id.clone());
    if s.shared.device_id != target_id {
        s.shared.reset_for(target_id);
    }

    let Some(dev) = target else {
        lunar_card(ui, |ui| {
            ui.label(heading("暂无目标设备", 15.));
            ui.add_space(4.);
            ui.colored_label(
                TEXT_SECONDARY,
                "请先在「设备」页选择一台在线设备，或等其他设备上线后即可直接访问共享空间。",
            );
        });
        return;
    };
    if is_pure_controller(&dev) || !can_receive_drop(&dev) {
        lunar_card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(heading(format!("{} · 不支持共享空间", dev.name), 15.));
                badge(ui, "纯主控端", BG_KEYCAP, ACCENT_BLUE);
            });
            ui.add_space(4.);
            ui.colored_label(
                TEXT_SECONDARY,
                "该设备为纯主控端，不提供共享空间或文件接收服务。请在右上角切换至可托管文件的设备。",
            );
        });
        return;
    }
    if !dev.online {
        lunar_card(ui, |ui| {
            ui.label(heading(format!("{} 当前离线", dev.name), 15.));
            ui.add_space(4.);
            ui.colored_label(
                TEXT_AMBER,
                "待该设备重新上线后，即可直接高速读写其共享空间文件。",
            );
        });
        return;
    }

    if let Some(listing) = s.shared.listing.clone() {
        let info = &listing.info;
        lunar_card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(heading(format!("{} · 共享空间", dev.name), 15.));
                let (proto_label, bg, fg) = if info.quic_available {
                    ("极速直传就绪", ACCENT_EMERALD_SOFT, ACCENT_EMERALD)
                } else {
                    ("加密通道就绪", BG_KEYCAP, ACCENT_BLUE)
                };
                badge(ui, proto_label, bg, fg);
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if primary(ui, "上传文件").clicked() {
                        if let Some(files) = rfd::FileDialog::new().pick_files() {
                            upload_paths(
                                s,
                                files.into_iter().map(|p| p.display().to_string()).collect(),
                            );
                        }
                    }
                    if subtle_pill(ui, "上传文件夹", vec2(0., 32.)).clicked() {
                        if let Some(folder) = rfd::FileDialog::new().pick_folder() {
                            upload_paths(s, vec![folder.display().to_string()]);
                        }
                    }
                    if subtle_pill(ui, "新建文件夹", vec2(0., 32.)).clicked() {
                        s.shared.creating_folder = !s.shared.creating_folder;
                        s.shared.new_folder_name.clear();
                    }
                });
            });
            ui.add_space(8.);
            let ratio = if info.quota_bytes > 0 {
                (info.used_bytes as f32 / info.quota_bytes as f32).clamp(0.0, 1.0)
            } else {
                0.0
            };
            let (bar, _) = ui.allocate_exact_size(vec2(ui.available_width(), 7.), Sense::hover());
            draw_lunar_progress_bar(ui.painter(), bar, ratio);
            ui.add_space(4.);
            ui.horizontal(|ui| {
                ui.colored_label(
                    TEXT_SECONDARY,
                    format!(
                        "已用 {} / {}（剩余可用 {}）",
                        format_bytes(info.used_bytes),
                        format_bytes(info.quota_bytes),
                        format_bytes(info.free_bytes)
                    ),
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.colored_label(TEXT_MUTED, "支持直接将本地文件拖入窗口上传");
                });
            });
        });
    }

    if s.shared.creating_folder {
        ui.add_space(8.);
        lunar_card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("新文件夹名称")
                        .size(13.)
                        .color(TEXT_SECONDARY),
                );
                let edit = ui.add(
                    TextEdit::singleline(&mut s.shared.new_folder_name)
                        .desired_width(240.)
                        .hint_text("例如：项目资料"),
                );
                let enter = edit.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
                if (primary(ui, "创建").clicked() || enter)
                    && !s.shared.new_folder_name.trim().is_empty()
                {
                    let name = s.shared.new_folder_name.trim().to_owned();
                    let full = if s.shared.current_path.is_empty() {
                        name
                    } else {
                        format!("{}/{name}", s.shared.current_path)
                    };
                    s.shared.creating_folder = false;
                    s.shared.new_folder_name.clear();
                    s.send(Command::SharedMkdir {
                        device_id: dev.device_id.clone(),
                        path: full,
                    });
                }
                if ui.button("取消").clicked() {
                    s.shared.creating_folder = false;
                }
            });
        });
    }

    ui.add_space(10.);
    let current = s.shared.current_path.clone();
    ui.horizontal(|ui| {
        if ui.selectable_label(current.is_empty(), "根目录").clicked() && !current.is_empty() {
            s.shared.current_path.clear();
            refresh(s);
        }
        let mut accum = String::new();
        for seg in current.split('/').filter(|p| !p.is_empty()) {
            ui.colored_label(TEXT_MUTED, "/");
            if !accum.is_empty() {
                accum.push('/');
            }
            accum.push_str(seg);
            let target_rel = accum.clone();
            if ui.selectable_label(target_rel == current, seg).clicked() && target_rel != current {
                s.shared.current_path = target_rel;
                refresh(s);
            }
        }
    });

    ui.add_space(6.);
    let Some(listing) = s.shared.listing.clone() else {
        lunar_card(ui, |ui| {
            if s.shared.loading {
                ui.colored_label(ACCENT_BLUE, "正在读取对端共享空间…");
            } else {
                ui.colored_label(TEXT_MUTED, "点击右上角「刷新」加载共享文件列表。");
            }
        });
        return;
    };

    lunar_card(ui, |ui| {
        if listing.entries.is_empty() {
            ui.add_space(16.);
            ui.vertical_centered(|ui| {
                ui.label(heading("此目录暂无文件", 15.));
                ui.add_space(4.);
                ui.colored_label(TEXT_MUTED, "可直接将本地文件或文件夹拖放到此处上传");
            });
            ui.add_space(16.);
            return;
        }

        ScrollArea::vertical()
            .id_salt("shared-entries-v2")
            .max_height((ui.available_height() - 8.).max(200.))
            .show(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 4.;
                for (idx, entry) in listing.entries.iter().enumerate() {
                    if idx > 0 {
                        let (dr, _) =
                            ui.allocate_exact_size(vec2(ui.available_width(), 1.), Sense::hover());
                        ui.painter().hline(
                            dr.x_range(),
                            dr.center().y,
                            Stroke::new(1.0_f32, BORDER_DIVIDER),
                        );
                    }
                    ui.horizontal(|ui| {
                        ui.set_min_height(36.);
                        let (ir, _) = ui.allocate_exact_size(Vec2::splat(20.), Sense::hover());
                        if entry.is_dir {
                            draw_folder_icon(ui.painter(), ir, ACCENT_BLUE);
                        } else {
                            draw_file_icon(ui.painter(), ir, TEXT_SECONDARY);
                        }
                        let name_w = (ui.available_width() - 250.).max(140.);
                        let mut clicked_dir = false;
                        ui.allocate_ui_with_layout(
                            vec2(name_w, 28.),
                            Layout::left_to_right(Align::Center),
                            |ui| {
                                let res = ui
                                    .add(
                                        Label::new(
                                            RichText::new(&entry.name)
                                                .size(13.5)
                                                .color(TEXT_PRIMARY),
                                        )
                                        .truncate()
                                        .sense(Sense::click()),
                                    )
                                    .on_hover_cursor(if entry.is_dir {
                                        CursorIcon::PointingHand
                                    } else {
                                        CursorIcon::Default
                                    });
                                clicked_dir = entry.is_dir && res.clicked();
                            },
                        );
                        if clicked_dir {
                            s.shared.current_path = entry.rel_path.clone();
                            refresh(s);
                        }
                        ui.add_sized(
                            [86., 24.],
                            Label::new(
                                RichText::new(if entry.is_dir {
                                    "文件夹".into()
                                } else {
                                    format_bytes(entry.size)
                                })
                                .size(12.)
                                .color(TEXT_MUTED),
                            ),
                        );
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui
                                .add(
                                    Button::new(RichText::new("删除").size(12.).color(DANGER_RED))
                                        .frame(false),
                                )
                                .on_hover_cursor(CursorIcon::PointingHand)
                                .clicked()
                            {
                                s.send(Command::SharedDelete {
                                    device_id: dev.device_id.clone(),
                                    path: entry.rel_path.clone(),
                                });
                            }
                            if !entry.is_dir
                                && ui
                                    .add(
                                        Button::new(
                                            RichText::new("下载").size(12.5).color(ACCENT_BLUE),
                                        )
                                        .fill(BG_KEYCAP)
                                        .stroke(Stroke::NONE)
                                        .corner_radius(7),
                                    )
                                    .on_hover_cursor(CursorIcon::PointingHand)
                                    .clicked()
                            {
                                s.show_toast(format!("正在高速下载「{}」…", entry.name));
                                s.send(Command::SharedDownload {
                                    device_id: dev.device_id.clone(),
                                    remote_path: entry.rel_path.clone(),
                                });
                            }
                            if entry.is_dir
                                && ui
                                    .add(
                                        Button::new(
                                            RichText::new("打开").size(12.5).color(ACCENT_BLUE),
                                        )
                                        .frame(false),
                                    )
                                    .on_hover_cursor(CursorIcon::PointingHand)
                                    .clicked()
                            {
                                s.shared.current_path = entry.rel_path.clone();
                                refresh(s);
                            }
                        });
                    });
                }
            });
    });
}
