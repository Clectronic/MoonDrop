use super::{dropzone, transfers};
use crate::{app::State, icons::*, ipc_client::Command, theme::*, win32_overlay as win};
use egui::*;

pub fn show(ctx: &Context, s: &mut State) {
    const TITLE: &str = "MoonDrop · 传输进度";
    let current = s.transfers.iter().find(|r| transfers::active(r));
    if current.is_none() && s.toast.is_none() {
        return;
    }
    let size = vec2(
        372.,
        if current.is_some() { 112. } else { 20. } + if s.toast.is_some() { 42. } else { 0. },
    );
    let pos = win::work_area(ctx.pixels_per_point()).right_bottom() - size - Vec2::splat(18.);
    let already_exists = win::window(TITLE).is_some();
    let mut cancel = None;
    ctx.show_viewport_immediate(
        ViewportId::from_hash_of(TITLE),
        dropzone::overlay(TITLE, pos, size)
            .with_visible(already_exists)
            .with_drag_and_drop(false),
        |ctx, _| {
            dropzone::reveal(TITLE);
            CentralPanel::default()
                .frame(
                    Frame::new()
                        .fill(BG_CANVAS)
                        .stroke(Stroke::new(1_f32, Color32::from_rgb(226, 232, 240)))
                        .inner_margin(Margin::symmetric(15, 10)),
                )
                .show(ctx, |ui| {
                    if let Some(r) = current {
                        ui.horizontal(|ui| {
                            ui.add_sized(
                                [ui.available_width() - 45., 26.],
                                Label::new(heading(&r.display_name, 14.)).truncate(),
                            );
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if button(ui, draw_close_icon, "取消传输").clicked() {
                                    cancel = Some(r.transfer_id.clone())
                                }
                            });
                        });
                        transfers::meter(ui, r);
                        ui.horizontal(|ui| {
                            transfers::route_badge(
                                ui,
                                &transfers::route(
                                    r.route_label.as_deref().unwrap_or("待选路"),
                                    None,
                                ),
                            );
                            ui.label(
                                RichText::new(transfers::detail(r))
                                    .size(12.)
                                    .color(TEXT_SECONDARY),
                            );
                        });
                    }
                    if let Some((msg, _)) = &s.toast {
                        ui.horizontal(|ui| {
                            let (r, _) = ui.allocate_exact_size(Vec2::splat(24.), Sense::hover());
                            draw_brand_logo(ui.painter(), r);
                            ui.add(Label::new(RichText::new(msg).size(13.)).truncate())
                                .on_hover_text(msg);
                        });
                    }
                });
        },
    );
    if let Some(id) = cancel {
        s.send(Command::CancelTransfer(id))
    }
}
