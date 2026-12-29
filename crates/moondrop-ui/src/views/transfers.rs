use crate::{
    app::{can_receive_drop, is_pure_controller, State},
    icons::*,
    ipc_client::Command,
    theme::*,
    win32_overlay::open_folder_in_explorer,
};
use egui::*;
use moondrop_core::protocol::{TransferDirection, TransferRecord, TransferStatus};
use std::path::Path;

pub const PRESETS: [(Option<f64>, &str); 4] = [
    (None, "不限速"),
    (Some(50.), "50 MB/s"),
    (Some(20.), "20 MB/s"),
    (Some(10.), "10 MB/s 串流保护"),
];
pub fn limit_label(rate: Option<f64>) -> String {
    rate.map_or_else(|| "不限速".into(), |v| format!("{v} MB/s"))
}
pub fn rate_choices(ui: &mut Ui, s: &mut State) {
    for (value, label) in PRESETS {
        if ui
            .selectable_label(s.cfg.max_upload_mbps == value, label)
            .clicked()
        {
            s.rate(value);
            ui.close()
        }
    }
}
pub fn active(r: &TransferRecord) -> bool {
    matches!(
        r.status,
        TransferStatus::Queued
            | TransferStatus::Probing
            | TransferStatus::Transferring
            | TransferStatus::Verifying
    )
}
pub fn route(label: &str, ms: Option<u64>) -> String {
    let name = match label.split_whitespace().next().unwrap_or_default() {
        "IPv6" | "IPv6直连" => "IPv6直连",
        "LAN" | "局域网" => "局域网",
        "P2P直连" => "P2P直连",
        "Mesh（未验证）" => UNVERIFIED,
        "云中转应急" => "云中转应急",
        "Mesh" | "内置组网" | "P2P组网" => "内置组网",
        _ => label,
    };
    ms.map_or_else(|| name.to_owned(), |n| format!("{name} · {n}ms"))
}
pub const UNVERIFIED: &str = "路线未验证";
pub const RELAY_BLOCKED: &str = "仅云中转（已拦截）";
pub fn warning(label: &str) -> Option<&'static str> {
    if label.starts_with("云中转") {
        Some("云中转应急")
    } else if label.starts_with(UNVERIFIED) || label.starts_with("Mesh（未验证）") {
        Some(UNVERIFIED)
    } else if label.starts_with(RELAY_BLOCKED) {
        Some(RELAY_BLOCKED)
    } else {
        None
    }
}
pub fn route_colors(label: &str) -> (Color32, Color32) {
    if warning(label).is_some() {
        (BADGE_WARM_BG.gamma_multiply(0.22), TEXT_AMBER)
    } else {
        (BG_KEYCAP, ACCENT_BLUE)
    }
}
pub fn route_badge(ui: &mut Ui, label: &str) {
    let (bg, fg) = route_colors(label);
    badge(ui, label, bg, fg);
}
pub fn pick(s: &mut State, folder: bool) {
    let dialog = rfd::FileDialog::new();
    let paths = if folder {
        dialog.pick_folders()
    } else {
        dialog.pick_files()
    };
    if let Some(paths) = paths {
        s.drop_files(paths.iter().map(|p| p.display().to_string()).collect())
    }
}
pub fn picker_menu(ui: &mut Ui, s: &mut State) {
    for (folder, label) in [(false, "选择文件发送"), (true, "选择文件夹发送")] {
        if ui.button(label).clicked() {
            ui.close();
            pick(s, folder)
        }
    }
}
#[allow(dead_code)]
pub fn target_selector(ui: &mut Ui, s: &mut State) {
    ui.horizontal(|ui| {
        ui.colored_label(TEXT_SECONDARY, "目标设备");
        ComboBox::from_id_salt("recipient")
            .width(206.)
            .selected_text(s.target().map(|d| d.name.as_str()).unwrap_or("请选择设备"))
            .show_ui(ui, |ui| {
                for d in &s.devices {
                    let can_drop = can_receive_drop(d);
                    let label = if can_drop {
                        d.name.clone()
                    } else {
                        format!("{}（纯主控端）", d.name)
                    };
                    ui.add_enabled_ui(can_drop, |ui| {
                        ui.selectable_value(&mut s.selected, Some(d.device_id.clone()), label);
                    });
                }
            });
    });
}
pub fn target_selector_compact(ui: &mut Ui, s: &mut State) {
    ComboBox::from_id_salt("recipient-compact")
        .width(176.)
        .selected_text(
            s.target()
                .map(|d| d.name.as_str())
                .unwrap_or("选择目标设备"),
        )
        .show_ui(ui, |ui| {
            for d in &s.devices {
                let can_drop = can_receive_drop(d);
                let label = if can_drop {
                    d.name.clone()
                } else {
                    format!("{}（纯主控端）", d.name)
                };
                ui.add_enabled_ui(can_drop, |ui| {
                    ui.selectable_value(&mut s.selected, Some(d.device_id.clone()), label);
                });
            }
        });
}
pub fn body(ui: &mut Ui, s: &mut State) {
    let target_pure_ctrl = s
        .target()
        .is_some_and(|d| is_pure_controller(d) || !can_receive_drop(d));
    let can_drop = s.target().is_some_and(can_receive_drop);
    ui.horizontal(|ui| {
        if ui
            .add_enabled_ui(can_drop, |ui| primary(ui, "发送文件到对方桌面"))
            .inner
            .on_disabled_hover_text("纯主控端不支持接收快传文件")
            .clicked()
        {
            pick(s, false)
        }
        if ui
            .add_enabled_ui(can_drop, |ui| subtle_pill(ui, "发送文件夹", vec2(0., 34.)))
            .inner
            .on_disabled_hover_text("纯主控端不支持接收快传文件")
            .clicked()
        {
            pick(s, true)
        }
        if target_pure_ctrl {
            badge(ui, "纯主控端", BG_KEYCAP, ACCENT_BLUE);
        }
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if ui
                .add_enabled(
                    s.transfers.iter().any(active),
                    Button::new(RichText::new("取消全部").color(DANGER_RED)),
                )
                .clicked()
            {
                s.send(Command::CancelAllTransfers)
            }
        });
    });
    ui.add_space(8.);
    if target_pure_ctrl {
        lunar_card(ui, |ui| {
            ui.colored_label(
                TEXT_SECONDARY,
                "当前选中的设备为纯主控端，不支持接收快传文件。请在右上角切换至可托管文件的设备。",
            );
        });
    } else {
        drop_area(ui, s, 90.);
    }
    ui.add_space(10.);
    ui.label(heading("传输队列与历史", 15.));
    ui.add_space(4.);
    queue(ui, s, false);
}
#[allow(dead_code)]
pub fn page(ui: &mut Ui, s: &mut State) {
    ui.horizontal(|ui| {
        ui.label(heading("文件传输", 22.));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            let limit = ui.button(limit_label(s.cfg.max_upload_mbps));
            Popup::menu(&limit).show(|ui| rate_choices(ui, s));
            ui.colored_label(TEXT_SECONDARY, "上传带宽上限");
        });
    });
    ui.add_space(5.);
    target_selector(ui, s);
    body(ui, s);
}
pub fn drop_area(ui: &mut Ui, s: &mut State, height: f32) {
    let (r, res) = ui.allocate_exact_size(vec2(ui.available_width(), height), Sense::click());
    let res = res.on_hover_cursor(CursorIcon::PointingHand);
    let hover = res.hovered() || ui.input(|i| !i.raw.hovered_files.is_empty());
    let p = ui.painter();
    let c = if hover { ACCENT_BLUE } else { TEXT_SECONDARY };
    if hover {
        p.rect_filled(r, 10, BG_SURFACE_SUBTLE);
    }
    dashed_rounded_rect(
        p,
        r.shrink(1.),
        10.,
        Stroke::new(1.2_f32, if hover { ACCENT_BLUE } else { BORDER_DASHED }),
    );
    let center = r.center() - vec2(0., 13.);
    p.circle_filled(center, 16., Color32::from_rgb(235, 239, 245));
    for d in [vec2(8., 0.), vec2(0., 8.)] {
        p.line_segment([center - d, center + d], Stroke::new(1.8_f32, c));
    }
    p.text(
        center + vec2(0., 32.),
        Align2::CENTER_CENTER,
        "拖入文件或文件夹，或点击添加",
        FontId::proportional(14.),
        c,
    );
    Popup::menu(&res).show(|ui| picker_menu(ui, s));
}
pub fn progress(r: &TransferRecord) -> f32 {
    if r.status == TransferStatus::Completed {
        1.
    } else {
        (r.transferred_bytes as f32 / r.total_bytes.max(1) as f32).clamp(0., 1.)
    }
}
pub fn detail(r: &TransferRecord) -> String {
    let status = match r.status {
        TransferStatus::Queued => "等待中",
        TransferStatus::Probing => "探测路由",
        TransferStatus::Transferring => "传输中",
        TransferStatus::Verifying => "正在校验",
        TransferStatus::Completed => "已完成",
        TransferStatus::Failed => "失败",
        TransferStatus::Cancelled => "已取消",
    };
    if !active(r) {
        return format!("{status}  ·  {:.2} MB", r.transferred_bytes as f64 / 1e6);
    }
    let eta = r
        .eta_secs
        .map(|seconds| format!("{}:{:02}", seconds / 60, seconds % 60))
        .unwrap_or_else(|| "--:--".into());
    format!(
        "{status}  ·  {:.2} MB/s  ·  剩余 {eta}",
        r.speed_bps as f64 / 1e6
    )
}
pub fn meter(ui: &mut Ui, r: &TransferRecord) {
    let (bar, _) = ui.allocate_exact_size(vec2(ui.available_width(), 6.), Sense::hover());
    if r.status == TransferStatus::Failed {
        ui.painter().rect_filled(bar, 3, BG_ITEM_HOVER);
        let mut filled = bar;
        filled.set_width(bar.width() * progress(r));
        ui.painter().rect_filled(filled, 3, DANGER_RED);
    } else {
        crate::artwork::draw_lunar_progress_bar(ui.painter(), bar, progress(r));
    }
}
pub fn queue(ui: &mut Ui, s: &mut State, filtered: bool) {
    let mut cancel = None;
    let mut error = None;
    let list: Vec<_> = s
        .transfers
        .iter()
        .filter(|r| !filtered || Some(&r.peer_device_id) == s.selected.as_ref())
        .collect();
    if list.is_empty() {
        if filtered {
            drop_area(ui, s, ui.available_height().max(89.))
        } else {
            ui.colored_label(TEXT_MUTED, "暂无传输记录");
        }
        return;
    }
    if filtered {
        dashed_rounded_rect(
            ui.painter(),
            ui.available_rect_before_wrap().shrink(1.),
            10.,
            Stroke::new(1_f32, BORDER_DASHED),
        )
    }
    Frame::new()
        .fill(BG_CARD)
        .corner_radius(if filtered { 12 } else { 14 })
        .stroke(if filtered {
            Stroke::NONE
        } else {
            Stroke::new(1_f32, BORDER_SUBTLE)
        })
        .inner_margin(if filtered { 10 } else { 14 })
        .show(ui, |ui| {
            ScrollArea::vertical().id_salt("transfers").show(ui, |ui| {
                for (i, r) in list.into_iter().enumerate() {
                    if i != 0 {
                        ui.separator();
                    }
                    ui.horizontal(|ui| {
                        ui.allocate_ui_with_layout(
                            vec2((ui.available_width() - 135.).max(120.), 24.),
                            Layout::left_to_right(Align::Center),
                            |ui| {
                                ui.add(Label::new(heading(&r.display_name, 14.)).truncate())
                                    .on_hover_text(&r.display_name);
                            },
                        );
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if active(r) {
                                if button(ui, draw_close_icon, "取消").clicked() {
                                    cancel = Some(r.transfer_id.clone())
                                }
                            } else if let Some(path) = r
                                .landed_path
                                .as_deref()
                                .filter(|_| r.direction == TransferDirection::Download)
                            {
                                if ui.button("打开所在目录").clicked() {
                                    if let Some(dir) = Path::new(path).parent() {
                                        if let Err(e) =
                                            open_folder_in_explorer(&dir.display().to_string())
                                        {
                                            error = Some(e.to_string())
                                        }
                                    }
                                }
                            }
                        });
                    });
                    meter(ui, r);
                    ui.horizontal(|ui| {
                        route_badge(
                            ui,
                            &route(r.route_label.as_deref().unwrap_or("待选路"), None),
                        );
                        ui.label(RichText::new(detail(r)).color(TEXT_SECONDARY).size(12.));
                        if !filtered {
                            ui.add(
                                Label::new(
                                    RichText::new(format!(
                                        "{} {}",
                                        if r.direction == TransferDirection::Upload {
                                            "发送至"
                                        } else {
                                            "来自"
                                        },
                                        r.peer_device_name
                                    ))
                                    .size(12.)
                                    .color(TEXT_MUTED),
                                )
                                .truncate(),
                            );
                        }
                    });
                    if let Some(e) = &r.error {
                        ui.colored_label(DANGER_RED, e);
                    }
                }
            });
        });
    if let Some(id) = cancel {
        s.send(Command::CancelTransfer(id))
    }
    if let Some(msg) = error {
        s.notify(msg)
    }
}
