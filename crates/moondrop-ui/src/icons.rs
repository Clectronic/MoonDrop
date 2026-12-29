//! Geometric paths share a 24-unit grid, independent of the display DPI.
use crate::theme::{ACCENT_BLUE, ACCENT_CYAN, ACCENT_ROSE, BG_CANVAS};
use egui::*;
pub type Icon = fn(&Painter, Rect, Color32);
struct Pen<'a>(&'a Painter, Rect, Color32);
impl Pen<'_> {
    fn pt(&self, x: f32, y: f32) -> Pos2 {
        self.1.min + self.1.size() * vec2(x / 24., y / 24.)
    }
    fn s(&self) -> Stroke {
        Stroke::new(1.5_f32, self.2)
    }
    fn line(&self, pts: &[(f32, f32)]) {
        self.0.add(Shape::line(
            pts.iter().map(|&(x, y)| self.pt(x, y)).collect(),
            self.s(),
        ));
    }
    fn circle(&self, x: f32, y: f32, r: f32) {
        self.0
            .circle_stroke(self.pt(x, y), r * self.1.width() / 24., self.s());
    }
    fn dot(&self, x: f32, y: f32, r: f32) {
        self.0
            .circle_filled(self.pt(x, y), r * self.1.width() / 24., self.2);
    }
    fn rect(&self, x: f32, y: f32, w: f32, h: f32, r: u8) {
        self.0.rect_stroke(
            Rect::from_min_max(self.pt(x, y), self.pt(x + w, y + h)),
            r,
            self.s(),
            StrokeKind::Middle,
        );
    }
}
fn draw_astroid_star(p: &Painter, b: &Pen<'_>, cx: f32, cy: f32, r: f32, fill: Color32) {
    let inner = r * 0.26;
    let pts = [
        (cx, cy - r),
        (cx + inner, cy - inner),
        (cx + r, cy),
        (cx + inner, cy + inner),
        (cx, cy + r),
        (cx - inner, cy + inner),
        (cx - r, cy),
        (cx - inner, cy - inner),
    ]
    .map(|(x, y)| b.pt(x, y))
    .to_vec();
    p.add(Shape::convex_polygon(pts, fill, Stroke::NONE));
}

pub fn draw_brand_logo(p: &Painter, r: Rect) {
    // Render the exact anti-aliased high-DPI Columbina crest texture so in-app chrome,
    // tray, floating bar, installer, and Windows .ico match pixel-for-pixel.
    let ctx = p.ctx();
    let id = Id::new("columbina-brand-emblem-v2");
    let tex = if let Some(t) = ctx.data(|d| d.get_temp::<TextureHandle>(id)) {
        t
    } else {
        let rgba = crate::theme::generate_app_icon_rgba(128);
        let img = ColorImage::from_rgba_unmultiplied([128, 128], &rgba);
        let t = ctx.load_texture("columbina-brand-emblem-v2", img, TextureOptions::LINEAR);
        ctx.data_mut(|d| d.insert_temp(id, t.clone()));
        t
    };
    let _ = (ACCENT_CYAN, ACCENT_ROSE);
    p.add(
        egui::epaint::RectShape::filled(r, CornerRadius::ZERO, Color32::WHITE)
            .with_texture(tex.id(), Rect::from_min_max(pos2(0.0, 0.0), pos2(1.0, 1.0))),
    );
}
pub fn draw_windows_badge(p: &Painter, r: Rect) {
    p.rect_filled(r, 5, ACCENT_BLUE);
    let b = Pen(p, r, BG_CANVAS);
    for x in [5., 12.7] {
        for y in [5., 12.7] {
            p.rect_filled(
                Rect::from_min_max(b.pt(x, y), b.pt(x + 6.3, y + 6.3)),
                0,
                BG_CANVAS,
            );
        }
    }
}
pub fn draw_all_devices_icon(p: &Painter, r: Rect) {
    let b = Pen(p, r, ACCENT_BLUE);
    for x in [6.5, 17.5] {
        for y in [6.5, 17.5] {
            b.dot(x, y, 4.);
        }
    }
}
macro_rules! glyph {
    ($name:ident,$b:ident,$body:block) => {
        pub fn $name(p: &Painter, r: Rect, c: Color32) {
            let $b = Pen(p, r, c);
            $body
        }
    };
}
glyph!(draw_monitor_icon, b, {
    b.rect(2., 3., 20., 14., 2);
    b.line(&[(12., 17.), (12., 21.)]);
    b.line(&[(7., 21.), (17., 21.)]);
});
glyph!(draw_terminal_icon, b, {
    b.rect(2., 3., 20., 18., 3);
    b.line(&[(6.5, 9.), (10.5, 12.2), (6.5, 15.5)]);
    b.line(&[(12.5, 15.5), (17.5, 15.5)]);
});
glyph!(draw_assist_icon, b, {
    b.circle(12., 12., 9.5);
    b.circle(12., 12., 4.5);
    for (x, y) in [(1., 1.), (1., -1.), (-1., 1.), (-1., -1.)] {
        b.line(&[(12. + x * 3., 12. + y * 3.), (12. + x * 6.7, 12. + y * 6.7)])
    }
});
glyph!(draw_gear_icon, b, {
    b.circle(12., 12., 3.4);
    let pts = (0..=32)
        .map(|i| {
            let a = std::f32::consts::TAU * (i as f32 - 0.5) / 32.;
            let radius = if i % 4 < 2 { 10.4 } else { 8.1 };
            (12. + radius * a.cos(), 12. + radius * a.sin())
        })
        .collect::<Vec<_>>();
    b.line(&pts);
});
glyph!(draw_transfer_icon, b, {
    b.line(&[(2., 7.), (21., 7.), (16., 2.)]);
    b.line(&[(22., 17.), (3., 17.), (8., 22.)]);
});
glyph!(draw_shield_icon, b, {
    b.line(&[
        (12., 2.),
        (21., 5.),
        (20., 14.),
        (17., 19.),
        (12., 22.),
        (7., 19.),
        (4., 14.),
        (3., 5.),
        (12., 2.),
    ]);
    b.line(&[(8., 12.), (11., 15.), (16., 9.)]);
});
glyph!(draw_bolt_icon, b, {
    b.line(&[
        (14., 1.),
        (4., 14.),
        (11., 14.),
        (10., 23.),
        (20., 10.),
        (13., 10.),
        (14., 1.),
    ]);
});
glyph!(draw_key_icon, b, {
    b.circle(16., 8., 6.);
    b.dot(18., 6., 1.2);
    b.line(&[(12., 13.), (4., 21.), (2., 19.), (4., 17.), (6., 19.)]);
});
glyph!(draw_grid_icon, b, {
    for x in [3., 14.] {
        for y in [3., 14.] {
            b.rect(x, y, 7., 7., 1)
        }
    }
});
glyph!(draw_bell_icon, b, {
    b.line(&[
        (3., 18.),
        (5., 14.),
        (5.5, 9.),
        (6.5, 6.),
        (9., 4.),
        (12., 3.5),
        (15., 4.),
        (17.5, 6.),
        (18.5, 9.),
        (19., 14.),
        (21., 18.),
        (3., 18.),
    ]);
    b.line(&[(10., 20.), (11., 21.), (13., 21.), (14., 20.)]);
    b.dot(12., 2., 1.);
});
glyph!(draw_user_icon, b, {
    b.circle(12., 8., 4.);
    b.line(&[
        (4., 21.),
        (5., 17.),
        (8., 15.),
        (12., 14.5),
        (16., 15.),
        (19., 17.),
        (20., 21.),
    ]);
});
glyph!(draw_menu_icon, b, {
    for y in [5., 12., 19.] {
        b.line(&[(3., y), (21., y)])
    }
});
glyph!(draw_minimize_icon, b, {
    b.line(&[(4., 12.), (20., 12.)]);
});
glyph!(draw_close_icon, b, {
    b.line(&[(5., 5.), (19., 19.)]);
    b.line(&[(5., 19.), (19., 5.)]);
});
glyph!(draw_pencil_icon, b, {
    b.line(&[
        (3., 21.),
        (4., 16.),
        (17., 3.),
        (21., 7.),
        (8., 20.),
        (3., 21.),
    ]);
    b.line(&[(14., 6.), (18., 10.)]);
});
glyph!(draw_folder_icon, b, {
    b.line(&[
        (2., 20.),
        (2., 4.),
        (9., 4.),
        (12., 7.),
        (22., 7.),
        (22., 20.),
        (2., 20.),
    ]);
    b.line(&[(2., 10.), (22., 10.)]);
});
glyph!(draw_chevron_icon, b, {
    b.line(&[(5., 9.), (12., 16.), (19., 9.)]);
});
glyph!(draw_chevron_up_icon, b, {
    b.line(&[(5., 15.), (12., 8.), (19., 15.)]);
});
glyph!(draw_file_icon, b, {
    b.line(&[
        (5., 2.),
        (14., 2.),
        (19., 7.),
        (19., 22.),
        (5., 22.),
        (5., 2.),
    ]);
    b.line(&[(14., 2.), (14., 7.), (19., 7.)]);
    b.line(&[(8., 12.), (16., 12.)]);
    b.line(&[(8., 16.), (14., 16.)]);
});
glyph!(draw_dots_vertical_icon, b, {
    for y in [5., 12., 19.] {
        b.dot(12., y, 1.8)
    }
});
glyph!(draw_lock_icon, b, {
    b.rect(4., 10., 16., 12., 2);
    b.line(&[
        (7., 10.),
        (7., 6.),
        (9., 3.),
        (12., 2.),
        (15., 3.),
        (17., 6.),
        (17., 10.),
    ]);
    b.line(&[(12., 14.), (12., 18.)]);
});
glyph!(draw_keyboard_icon, b, {
    b.rect(1., 5., 22., 14., 2);
    for x in [5., 9.5, 14., 18.5] {
        for y in [9., 12.] {
            b.dot(x, y, 1.)
        }
    }
    b.line(&[(7., 15.5), (17., 15.5)]);
});
glyph!(draw_network_icon, b, {
    b.circle(12., 12., 10.);
    b.line(&[(2., 12.), (22., 12.)]);
    for x in [-1., 1.] {
        b.line(&[
            (12., 2.),
            (12. + x * 3., 6.),
            (12. + x * 4., 12.),
            (12. + x * 3., 18.),
            (12., 22.),
        ]);
    }
});
glyph!(draw_plus_circle_icon, b, {
    b.circle(12., 12., 10.);
    b.line(&[(6., 12.), (18., 12.)]);
    b.line(&[(12., 6.), (12., 18.)]);
});
glyph!(draw_signal_bars_icon, b, {
    for i in 0..4 {
        let x = 4. + i as f32 * 5.;
        b.line(&[(x, 20.), (x, 16. - i as f32 * 4.)]);
    }
});
glyph!(draw_arrow_icon, b, {
    b.line(&[(2., 12.), (22., 12.)]);
    b.line(&[(15., 5.), (22., 12.), (15., 19.)]);
});

pub fn button(ui: &mut Ui, icon: Icon, hint: &str) -> Response {
    let (r, res) = ui.allocate_exact_size(vec2(28., 28.), Sense::click());
    if res.hovered() {
        ui.painter().rect_filled(r, 8, crate::theme::BG_ITEM_ACTIVE);
    }
    icon(
        ui.painter(),
        r.shrink(5.),
        if res.hovered() {
            ACCENT_BLUE
        } else {
            crate::theme::TEXT_SECONDARY
        },
    );
    res.on_hover_cursor(CursorIcon::PointingHand)
        .on_hover_text(hint)
}

glyph!(draw_power_icon, b, {
    b.line(&[(12., 3.), (12., 12.)]);
    let pts = (0..=24)
        .map(|i| {
            let a = (-55.0_f32 + 290.0 * i as f32 / 24.0).to_radians();
            (12. + 7.5 * a.cos(), 12.5 + 7.5 * a.sin())
        })
        .collect::<Vec<_>>();
    b.line(&pts);
});

glyph!(draw_sparkle_icon, b, {
    draw_astroid_star(b.0, &b, 12., 12., 8.5, b.2);
});

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum MoonPhaseState {
    Online,
    Standby,
    Controlled,
    Offline,
}

/// Columbina moon-phase status emblem:
/// - Online: luminous pearl full moon with soft emerald-cyan lunar corona
/// - Standby (locked / pre-login): warm golden waxing crescent moon
/// - Controlled (active session): twilight eclipse with crimson-rose corona
/// - Offline: quiet slate hollow new-moon outline
pub fn draw_moon_phase(p: &Painter, center: Pos2, radius: f32, state: MoonPhaseState) {
    match state {
        MoonPhaseState::Online => {
            p.circle_filled(
                center,
                radius * 1.38,
                Color32::from_rgba_unmultiplied(0x1C, 0xBE, 0x72, 34),
            );
            p.circle_stroke(
                center,
                radius * 1.15,
                Stroke::new(
                    1.0_f32,
                    Color32::from_rgba_unmultiplied(0x6B, 0x5C, 0xE7, 110),
                ),
            );
            p.circle_filled(center, radius * 0.82, Color32::from_rgb(0xEC, 0xFD, 0xF5));
            p.circle_stroke(
                center,
                radius * 0.82,
                Stroke::new(1.5_f32, crate::theme::STATUS_ONLINE),
            );
            p.circle_filled(
                center + vec2(-radius * 0.22, -radius * 0.22),
                radius * 0.22,
                Color32::WHITE,
            );
        }
        MoonPhaseState::Standby => {
            p.circle_filled(
                center,
                radius * 1.35,
                Color32::from_rgba_unmultiplied(0xF2, 0x9C, 0x18, 32),
            );
            p.circle_filled(center, radius * 0.85, crate::theme::STATUS_LOCKED);
            p.circle_filled(
                center + vec2(radius * 0.36, -radius * 0.16),
                radius * 0.68,
                Color32::from_rgb(0xFF, 0xF8, 0xEB),
            );
            p.circle_stroke(
                center,
                radius * 1.08,
                Stroke::new(
                    1.0_f32,
                    Color32::from_rgba_unmultiplied(0xF2, 0x9C, 0x18, 120),
                ),
            );
        }
        MoonPhaseState::Controlled => {
            p.circle_filled(
                center,
                radius * 1.42,
                Color32::from_rgba_unmultiplied(0xCF, 0x4E, 0x80, 44),
            );
            p.circle_filled(center, radius * 0.86, Color32::from_rgb(0x21, 0x16, 0x35));
            p.circle_stroke(center, radius * 0.86, Stroke::new(1.9_f32, ACCENT_ROSE));
            // Small crimson star sparkle on eclipse rim
            let r = Rect::from_center_size(
                center + vec2(radius * 0.72, -radius * 0.65),
                Vec2::splat(radius * 0.9),
            );
            let b = Pen(p, r, ACCENT_ROSE);
            draw_astroid_star(p, &b, 12., 12., 9., ACCENT_ROSE);
        }
        MoonPhaseState::Offline => {
            p.circle_filled(
                center,
                radius * 0.85,
                Color32::from_rgba_unmultiplied(0x9A, 0xA1, 0xB8, 22),
            );
            p.circle_stroke(
                center,
                radius * 0.82,
                Stroke::new(1.3_f32, crate::theme::STATUS_OFFLINE),
            );
        }
    }
}

/// Delicate Columbina hairline lunar orbital arc & dove-wing starlight flourish
/// placed unobtrusively in card corners to reinforce the aesthetic without clutter.
pub fn draw_columbina_ornament(p: &Painter, rect: Rect, dark_surface: bool) {
    let clipped = p.with_clip_rect(rect);
    let (arc_c, rose_c, cyan_c) = if dark_surface {
        (
            Color32::from_rgba_unmultiplied(0xDC, 0xD4, 0xFF, 42),
            Color32::from_rgba_unmultiplied(0xF0, 0x7A, 0xA8, 90),
            Color32::from_rgba_unmultiplied(0x7E, 0xE2, 0xFC, 80),
        )
    } else {
        (
            Color32::from_rgba_unmultiplied(0x6B, 0x5C, 0xE7, 28),
            Color32::from_rgba_unmultiplied(0xCF, 0x4E, 0x80, 56),
            Color32::from_rgba_unmultiplied(0x43, 0xBE, 0xE8, 48),
        )
    };
    let anchor = pos2(rect.right() - 26., rect.top() + 26.);
    clipped.circle_stroke(anchor, 52., Stroke::new(1.0_f32, arc_c));
    clipped.circle_stroke(anchor + vec2(12., 8.), 34., Stroke::new(0.8_f32, arc_c));

    // Twin delicate sweeping feather / silk-ribbon curves
    let ribbon: Vec<Pos2> = (0..=20)
        .map(|i| {
            let t = i as f32 / 20.0;
            pos2(
                rect.right() - 120. + t * 116.,
                rect.top() + 18. + (t * std::f32::consts::PI * 1.15).sin() * 14. + t * 20.,
            )
        })
        .collect();
    clipped.add(Shape::line(ribbon, Stroke::new(1.0_f32, arc_c)));

    // Crisp 4-point Columbina starlight diamonds
    let s1 = Rect::from_center_size(pos2(rect.right() - 22., rect.top() + 20.), Vec2::splat(13.));
    draw_astroid_star(&clipped, &Pen(&clipped, s1, rose_c), 12., 12., 10., rose_c);
    let s2 = Rect::from_center_size(pos2(rect.right() - 40., rect.top() + 34.), Vec2::splat(8.));
    draw_astroid_star(&clipped, &Pen(&clipped, s2, cyan_c), 12., 12., 10., cyan_c);
}

/// Minimalist horizontal lunar divider with a centered 4-point starlight diamond.
pub fn draw_lunar_divider(p: &Painter, rect: Rect, line_color: Color32, star_color: Color32) {
    let cy = rect.center().y;
    let cx = rect.center().x;
    if rect.width() > 36. {
        p.line_segment(
            [pos2(rect.left(), cy), pos2(cx - 10., cy)],
            Stroke::new(1.0_f32, line_color),
        );
        p.line_segment(
            [pos2(cx + 10., cy), pos2(rect.right(), cy)],
            Stroke::new(1.0_f32, line_color),
        );
    }
    let sr = Rect::from_center_size(pos2(cx, cy), Vec2::splat(9.));
    draw_astroid_star(p, &Pen(p, sr, star_color), 12., 12., 9.5, star_color);
}

/// Lunar phase circular progress halo used in the Columbina installer.
pub fn draw_moon_progress_ring(p: &Painter, center: Pos2, radius: f32, fraction: f32) {
    let frac = fraction.clamp(0.0, 1.0);
    p.circle_stroke(
        center,
        radius,
        Stroke::new(4.5_f32, Color32::from_rgb(0xEA, 0xE5, 0xF8)),
    );
    let steps = 48usize;
    let active_steps = ((steps as f32 * frac).round() as usize).max(usize::from(frac > 0.01));
    if active_steps > 0 {
        for i in 0..active_steps {
            let t0 = i as f32 / steps as f32;
            let t1 = (i + 1) as f32 / steps as f32;
            let a0 = -std::f32::consts::FRAC_PI_2 + t0 * std::f32::consts::TAU;
            let a1 = -std::f32::consts::FRAC_PI_2 + t1 * std::f32::consts::TAU;
            let c = if t0 < 0.5 {
                let k = t0 * 2.0;
                Color32::from_rgb(
                    (0x43 as f32 + (0x6B - 0x43) as f32 * k) as u8,
                    (0xBE as f32 + (0x5C - 0xBE) as f32 * k) as u8,
                    (0xE8 as f32 + (0xE7 - 0xE8) as f32 * k) as u8,
                )
            } else {
                let k = (t0 - 0.5) * 2.0;
                Color32::from_rgb(
                    (0x6B as f32 + (0xCF - 0x6B) as f32 * k) as u8,
                    (0x5C as f32 + (0x4E - 0x5C) as f32 * k) as u8,
                    (0xE7 as f32 + (0x80 - 0xE7) as f32 * k) as u8,
                )
            };
            p.line_segment(
                [
                    center + vec2(radius * a0.cos(), radius * a0.sin()),
                    center + vec2(radius * a1.cos(), radius * a1.sin()),
                ],
                Stroke::new(4.5_f32, c),
            );
        }
        let end_a = -std::f32::consts::FRAC_PI_2 + frac * std::f32::consts::TAU;
        let tip = center + vec2(radius * end_a.cos(), radius * end_a.sin());
        p.circle_filled(tip, 4.2, ACCENT_ROSE);
        p.circle_filled(tip, 2.0, Color32::WHITE);
    }
}
