use egui::*;
use moondrop_core::protocol::SessionState;
use std::f32::consts::FRAC_PI_2;

pub const BG_CANVAS: Color32 = Color32::WHITE;
pub const BG_WORKBENCH: Color32 = Color32::from_rgb(0xF7, 0xF6, 0xFC);
pub const BG_CARD: Color32 = Color32::WHITE;
pub const BG_SIDEBAR: Color32 = Color32::from_rgb(0xF1, 0xEE, 0xF9);
pub const BG_TITLEBAR: Color32 = Color32::from_rgb(0xFC, 0xFB, 0xFF);
pub const BG_SURFACE_SUBTLE: Color32 = Color32::from_rgb(0xF4, 0xF1, 0xFB);
pub const BG_ITEM_ACTIVE: Color32 = Color32::from_rgb(0xEB, 0xE6, 0xFB);
pub const BG_ITEM_HOVER: Color32 = Color32::from_rgb(0xF2, 0xEF, 0xFA);
pub const BG_KEYCAP: Color32 = Color32::from_rgb(0xF0, 0xEB, 0xFF);
pub const BORDER_SUBTLE: Color32 = Color32::from_rgb(0xE5, 0xE0, 0xF3);
pub const BORDER_DIVIDER: Color32 = Color32::from_rgb(0xEE, 0xEA, 0xF8);
pub const BORDER_DASHED: Color32 = Color32::from_rgb(0xC9, 0xC1, 0xE3);
pub const ACCENT_BLUE: Color32 = Color32::from_rgb(0x6B, 0x5C, 0xE7);
pub const ACCENT_BLUE_HOVER: Color32 = Color32::from_rgb(0x57, 0x47, 0xD4);
pub const ACCENT_CYAN: Color32 = Color32::from_rgb(0x43, 0xBE, 0xE8);
pub const ACCENT_CYAN_SOFT: Color32 = Color32::from_rgb(0xE7, 0xF7, 0xFD);
pub const ACCENT_ROSE: Color32 = Color32::from_rgb(0xCF, 0x4E, 0x80);
pub const ACCENT_ROSE_SOFT: Color32 = Color32::from_rgb(0xFC, 0xEB, 0xF2);
pub const ACCENT_EMERALD: Color32 = Color32::from_rgb(0x10, 0xA3, 0x74);
pub const ACCENT_EMERALD_SOFT: Color32 = Color32::from_rgb(0xE3, 0xF8, 0xEF);
pub const LUNAR_NIGHT_BG: Color32 = Color32::from_rgb(0x13, 0x11, 0x26);
pub const LUNAR_NIGHT_SURFACE: Color32 = Color32::from_rgb(0x1E, 0x1A, 0x38);
pub const BG_AMBER_SOFT: Color32 = Color32::from_rgb(0xFF, 0xF8, 0xEB);
pub const BORDER_AMBER: Color32 = Color32::from_rgb(0xF6, 0xD5, 0x8E);
pub const TEXT_PRIMARY: Color32 = Color32::from_rgb(0x1B, 0x17, 0x2B);
pub const TEXT_SECONDARY: Color32 = Color32::from_rgb(0x60, 0x59, 0x7A);
pub const TEXT_MUTED: Color32 = Color32::from_rgb(0x90, 0x89, 0xA8);
pub const STATUS_PILL_BG: Color32 = Color32::from_rgb(0x18, 0x14, 0x2A);
pub const STATUS_ONLINE: Color32 = Color32::from_rgb(0x1C, 0xBE, 0x72);
pub const STATUS_LOCKED: Color32 = Color32::from_rgb(0xF2, 0x9C, 0x18);
pub const STATUS_OFFLINE: Color32 = Color32::from_rgb(0x9A, 0xA1, 0xB8);
pub const BADGE_WARM_BG: Color32 = Color32::from_rgb(0xB8, 0x93, 0x65);
pub const TEXT_AMBER: Color32 = Color32::from_rgb(0x91, 0x50, 0x08);
pub const DANGER_RED: Color32 = Color32::from_rgb(0xE5, 0x45, 0x55);
pub fn bold(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name("bold".into()))
}
pub fn heading(s: impl Into<String>, size: f32) -> RichText {
    RichText::new(s).font(bold(size)).color(TEXT_PRIMARY)
}
pub fn install(ctx: &Context) {
    let mut fonts = FontDefinitions::default();
    let load = |name: &str| {
        std::fs::read(std::path::Path::new(r"C:\Windows\Fonts").join(name))
            .ok()
            .filter(|v| !v.is_empty())
    };
    if let Some(data) = ["msyh.ttc", "msyh.ttf", "simhei.ttf"]
        .into_iter()
        .find_map(load)
    {
        fonts
            .font_data
            .insert("yahei".into(), FontData::from_owned(data).into());
        fonts
            .families
            .get_mut(&FontFamily::Proportional)
            .unwrap()
            .insert(0, "yahei".into());
        fonts
            .families
            .get_mut(&FontFamily::Monospace)
            .unwrap()
            .push("yahei".into());
    }
    let mut strong = fonts.families[&FontFamily::Proportional].clone();
    if let Some(data) = load("msyhbd.ttc") {
        fonts
            .font_data
            .insert("yahei bold".into(), FontData::from_owned(data).into());
        strong.insert(0, "yahei bold".into());
    }
    fonts
        .families
        .insert(FontFamily::Name("bold".into()), strong);
    ctx.set_fonts(fonts);
    ctx.set_theme(Theme::Light);
    let mut v = Visuals::light();
    v.panel_fill = BG_CANVAS;
    v.window_fill = BG_CANVAS;
    v.extreme_bg_color = BG_CANVAS;
    v.faint_bg_color = BG_SURFACE_SUBTLE;
    v.selection.bg_fill = BG_KEYCAP;
    v.selection.stroke = Stroke::new(1_f32, ACCENT_BLUE);
    v.hyperlink_color = ACCENT_BLUE;
    v.window_stroke = Stroke::new(1_f32, BORDER_SUBTLE);
    v.window_corner_radius = 14.into();
    v.menu_corner_radius = 10.into();
    for w in [
        &mut v.widgets.noninteractive,
        &mut v.widgets.inactive,
        &mut v.widgets.hovered,
        &mut v.widgets.active,
        &mut v.widgets.open,
    ] {
        w.corner_radius = 9.into();
        w.bg_stroke = Stroke::new(1_f32, BORDER_SUBTLE);
        w.fg_stroke = Stroke::new(1_f32, TEXT_PRIMARY);
        w.weak_bg_fill = BG_CANVAS;
        w.bg_fill = BG_CANVAS;
        w.expansion = 0.;
    }
    v.widgets.hovered.weak_bg_fill = BG_ITEM_HOVER;
    v.widgets.hovered.bg_stroke = Stroke::new(1_f32, BORDER_DASHED);
    v.widgets.active.weak_bg_fill = BG_KEYCAP;
    v.widgets.active.bg_stroke = Stroke::new(1_f32, ACCENT_BLUE);
    ctx.set_visuals(v);
    ctx.style_mut(|s| {
        s.spacing.item_spacing = vec2(8., 8.);
        s.spacing.button_padding = vec2(12., 6.);
        s.spacing.interact_size.y = 28.;
        s.spacing.scroll = style::ScrollStyle::thin();
        s.text_styles
            .insert(TextStyle::Body, FontId::proportional(14.));
        s.text_styles
            .insert(TextStyle::Button, FontId::proportional(14.));
        s.text_styles.insert(TextStyle::Heading, bold(22.));
        s.visuals.interact_cursor = Some(CursorIcon::PointingHand);
    });
}
pub fn fluent_toggle(ui: &mut Ui, value: &mut bool) -> Response {
    let (r, mut res) = ui.allocate_exact_size(vec2(64., 28.), Sense::click());
    if res.clicked() {
        *value = !*value;
        res.mark_changed()
    }
    let t = ui.ctx().animate_bool(res.id, *value);
    let pill = Rect::from_center_size(r.right_center() - vec2(18., 0.), vec2(36., 20.));
    let p = ui.painter();
    p.text(
        r.left_center(),
        Align2::LEFT_CENTER,
        if *value { "开" } else { "关" },
        FontId::proportional(13.),
        TEXT_SECONDARY,
    );
    p.rect(
        pill,
        10,
        if *value { ACCENT_BLUE } else { BG_CANVAS },
        Stroke::new(1_f32, if *value { ACCENT_BLUE } else { STATUS_OFFLINE }),
        StrokeKind::Inside,
    );
    p.circle_filled(
        pill.left_center() + vec2(10. + t * 16., 0.),
        7.,
        if *value { BG_CANVAS } else { STATUS_OFFLINE },
    );
    res.on_hover_cursor(CursorIcon::PointingHand)
}
pub fn status(online: bool, session: SessionState) -> (Color32, &'static str) {
    if !online {
        (STATUS_OFFLINE, "离线")
    } else {
        match session {
            SessionState::Active => (STATUS_ONLINE, "在线"),
            SessionState::Locked => (STATUS_LOCKED, "锁屏待登录"),
            SessionState::PreLogin => (STATUS_LOCKED, "未登录·可直连"),
        }
    }
}
pub fn status_pill(ui: &mut Ui, online: bool, session: SessionState) {
    let (c, s) = status(online, session);
    let galley = ui
        .painter()
        .layout_no_wrap(s.to_owned(), FontId::proportional(12.5), BG_CANVAS);
    let (r, _) = ui.allocate_exact_size(vec2(galley.size().x + 34., 24.), Sense::hover());
    let p = ui.painter();
    p.rect_filled(r, 12, STATUS_PILL_BG);
    p.circle_filled(r.left_center() + vec2(13., 0.), 3.5, c);
    p.galley(
        r.left_center() + vec2(23., -galley.size().y / 2.),
        galley,
        BG_CANVAS,
    );
}
pub fn badge(ui: &mut Ui, text: &str, bg: Color32, color: Color32) {
    let galley = ui
        .painter()
        .layout_no_wrap(text.to_owned(), FontId::proportional(12.), color);
    let (r, _) = ui.allocate_exact_size(vec2(galley.size().x + 18., 25.), Sense::hover());
    ui.painter().rect_filled(r, 8, bg);
    ui.painter()
        .galley(r.center() - galley.size() * 0.5, galley, color);
}
pub fn keycap_badge(ui: &mut Ui, text: &str) {
    badge(ui, text, BG_KEYCAP, ACCENT_BLUE)
}
pub fn primary(ui: &mut Ui, label: &str) -> Response {
    let r = ui.add(
        Button::new(RichText::new(label).font(bold(13.5)).color(BG_CANVAS))
            .fill(ACCENT_BLUE)
            .stroke(Stroke::NONE)
            .corner_radius(10)
            .min_size(vec2(0., 34.)),
    );
    r.on_hover_cursor(CursorIcon::PointingHand)
}
pub fn primary_pill(ui: &mut Ui, label: &str, min_size: Vec2) -> Response {
    let galley = ui
        .painter()
        .layout_no_wrap(label.to_owned(), bold(14.5), Color32::WHITE);
    let w = (galley.size().x + 36.).max(min_size.x);
    let h = min_size.y.max(38.);
    let (r, res) = ui.allocate_exact_size(vec2(w, h), Sense::click());
    let enabled = ui.is_enabled();
    let fill = if !enabled {
        ACCENT_BLUE.gamma_multiply(0.45)
    } else if res.is_pointer_button_down_on() {
        Color32::from_rgb(0x4E, 0x3E, 0xC4)
    } else if res.hovered() {
        ACCENT_BLUE_HOVER
    } else {
        ACCENT_BLUE
    };
    let radius = (h * 0.5).round();
    ui.painter().rect(
        r,
        radius,
        fill,
        Stroke::new(
            1.0_f32,
            Color32::from_rgba_unmultiplied(0xE6, 0x9C, 0xC4, if enabled { 130 } else { 50 }),
        ),
        StrokeKind::Inside,
    );
    ui.painter()
        .galley(r.center() - galley.size() * 0.5, galley, Color32::WHITE);
    if enabled {
        res.on_hover_cursor(CursorIcon::PointingHand)
    } else {
        res
    }
}
pub fn dropdown_pill(
    ui: &mut Ui,
    label: &str,
    fill: Color32,
    fg: Color32,
    border: Color32,
    min_size: Vec2,
) -> Response {
    let galley = ui
        .painter()
        .layout_no_wrap(label.to_owned(), FontId::proportional(13.), fg);
    let w = (galley.size().x + 40.).max(min_size.x);
    let h = min_size.y.max(30.);
    let (r, res) = ui.allocate_exact_size(vec2(w, h), Sense::click());
    let bg = if res.hovered() {
        Color32::from_rgba_unmultiplied(
            fill.r().saturating_sub(6),
            fill.g().saturating_sub(6),
            fill.b().saturating_sub(4),
            fill.a(),
        )
    } else {
        fill
    };
    let radius = (h * 0.5).round();
    ui.painter().rect(
        r,
        radius,
        bg,
        Stroke::new(1.0_f32, if res.hovered() { ACCENT_BLUE } else { border }),
        StrokeKind::Inside,
    );
    let text_pos = pos2(r.left() + 14., r.center().y - galley.size().y * 0.5);
    ui.painter().galley(text_pos, galley, fg);
    let chev = Rect::from_center_size(pos2(r.right() - 14., r.center().y + 0.5), Vec2::splat(11.));
    crate::icons::draw_chevron_icon(ui.painter(), chev, fg);
    res.on_hover_cursor(CursorIcon::PointingHand)
}
pub fn disclosure_link(ui: &mut Ui, label: &str, expanded: bool, color: Color32) -> Response {
    let galley = ui
        .painter()
        .layout_no_wrap(label.to_owned(), FontId::proportional(12.5), color);
    let (r, res) = ui.allocate_exact_size(vec2(galley.size().x + 22., 24.), Sense::click());
    let fg = if res.hovered() { ACCENT_BLUE } else { color };
    ui.painter().galley(
        pos2(r.left(), r.center().y - galley.size().y * 0.5),
        galley,
        fg,
    );
    let chev = Rect::from_center_size(pos2(r.right() - 7., r.center().y), Vec2::splat(11.));
    if expanded {
        crate::icons::draw_chevron_up_icon(ui.painter(), chev, fg);
    } else {
        crate::icons::draw_chevron_icon(ui.painter(), chev, fg);
    }
    res.on_hover_cursor(CursorIcon::PointingHand)
}
pub fn subtle_pill(ui: &mut Ui, label: &str, min_size: Vec2) -> Response {
    let r = ui.add(
        Button::new(RichText::new(label).size(13.).color(TEXT_PRIMARY))
            .fill(BG_SURFACE_SUBTLE)
            .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
            .corner_radius(18)
            .min_size(min_size),
    );
    r.on_hover_cursor(CursorIcon::PointingHand)
}
pub fn lunar_card(ui: &mut Ui, body: impl FnOnce(&mut Ui)) {
    Frame::new()
        .fill(BG_CARD)
        .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
        .corner_radius(16)
        .inner_margin(Margin::symmetric(18, 14))
        .shadow(Shadow {
            offset: [0, 3],
            blur: 14,
            spread: 0,
            color: Color32::from_rgba_unmultiplied(0x28, 0x1E, 0x52, 12),
        })
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            body(ui);
        });
}
pub fn dashed_rounded_rect(p: &Painter, rect: Rect, radius: f32, stroke: Stroke) {
    let radius = radius.min(rect.width() * 0.5).min(rect.height() * 0.5);
    let r = rect.shrink(radius);
    let mut path = Vec::with_capacity(37);
    for (i, center) in [
        r.right_bottom(),
        r.left_bottom(),
        r.left_top(),
        r.right_top(),
    ]
    .into_iter()
    .enumerate()
    {
        for j in 0..=8 {
            path.push(center + Vec2::angled(FRAC_PI_2 * (i as f32 + j as f32 / 8.)) * radius)
        }
    }
    path.push(path[0]);
    p.extend(Shape::dashed_line(&path, stroke, 6., 4.));
}
fn lerp_rgb(a: [f32; 3], b: [f32; 3], t: f32) -> [f32; 3] {
    let t = t.clamp(0.0, 1.0);
    [
        a[0] + (b[0] - a[0]) * t,
        a[1] + (b[1] - a[1]) * t,
        a[2] + (b[2] - a[2]) * t,
    ]
}

fn alpha_blend(dst: [f32; 3], src: [f32; 3], a: f32) -> [f32; 3] {
    let a = a.clamp(0.0, 1.0);
    [
        dst[0] * (1.0 - a) + src[0] * a,
        dst[1] * (1.0 - a) + src[1] * a,
        dst[2] * (1.0 - a) + src[2] * a,
    ]
}

fn sample_columbina_emblem(u: f32, v: f32) -> Option<[u8; 3]> {
    // 1. Flagship squircle vessel with smooth SDF corner radius (24x24 virtual canvas)
    let dx = (u - 12.0).abs() - (11.2 - 5.4);
    let dy = (v - 12.0).abs() - (11.2 - 5.4);
    let dist = dx.max(0.0).hypot(dy.max(0.0)) + dx.max(dy).min(0.0) - 5.4;
    if dist > 0.0 {
        return None;
    }

    // Velvety midnight-iris backdrop with diagonal pearlescent sheen
    let bg_t = ((v - 0.8) / 22.4 * 0.78 + (u - 0.8) / 22.4 * 0.22).clamp(0.0, 1.0);
    let mut rgb = lerp_rgb([31.0, 25.0, 66.0], [13.0, 11.0, 30.0], bg_t);

    // Subtle atmospheric twilight-violet & crimson-rose nebula blooms
    let gd_v = (u - 9.8).hypot(v - 10.6);
    rgb = alpha_blend(
        rgb,
        [118.0, 100.0, 240.0],
        (-gd_v * gd_v / 52.0).exp() * 0.44,
    );
    let gd_c = (u - 8.0).hypot(v - 7.8);
    rgb = alpha_blend(
        rgb,
        [96.0, 218.0, 248.0],
        (-gd_c * gd_c / 34.0).exp() * 0.22,
    );
    let gd_r = (u - 17.6).hypot(v - 15.8);
    rgb = alpha_blend(
        rgb,
        [218.0, 84.0, 138.0],
        (-gd_r * gd_r / 42.0).exp() * 0.30,
    );

    // Delicate jewel rim highlight (cool pearl top-left -> soft rose-violet bottom-right)
    if dist > -0.78 {
        let rim_t = ((u + v) / 48.0).clamp(0.0, 1.0);
        let rim_rgb = lerp_rgb([188.0, 184.0, 255.0], [220.0, 106.0, 162.0], rim_t);
        let rim_a = (1.0 - (dist.abs() / 0.78)).clamp(0.0, 1.0) * 0.56;
        rgb = alpha_blend(rgb, rim_rgb, rim_a);
    }

    // Soft silver moonbeam halo behind the crescent
    let halo_d = (u - 10.6).hypot(v - 11.4);
    rgb = alpha_blend(
        rgb,
        [215.0, 222.0, 255.0],
        (-halo_d * halo_d / 34.0).exp() * 0.28,
    );

    // 2. Refined sculpted silver-pearl crescent moon (centered-left with graceful slender horns)
    let (ox, oy, or) = (10.8_f32, 11.6_f32, 6.7_f32);
    let (ix, iy, ir) = (13.6_f32, 9.7_f32, 5.55_f32);
    let d_outer = (u - ox).hypot(v - oy);
    let d_inner = (u - ix).hypot(v - iy);
    if d_outer <= or && d_inner > ir {
        // Directional pearl-silver shading: luminous frost-white inner edge -> lavender-silver outer curve
        let rim_in = ((d_inner - ir) / 2.2).clamp(0.0, 1.0);
        let top_lit = (1.0 - ((v - (oy - or)) / (2.0 * or)).clamp(0.0, 1.0)).powf(0.8);
        let base_moon = lerp_rgb([254.0, 254.0, 255.0], [202.0, 210.0, 252.0], rim_in * 0.85);
        let moon_rgb = lerp_rgb([194.0, 198.0, 245.0], base_moon, 0.35 + 0.65 * top_lit);
        // Whisper-soft crimson-rose warmth at the very lower horn tip
        let tip_d = (u - 14.5).hypot(v - 16.5);
        rgb = alpha_blend(
            moon_rgb,
            [248.0, 216.0, 236.0],
            (-tip_d * tip_d / 10.0).exp() * 0.32,
        );
    }

    // 3. Columbina minimalist dove-wing ribbon arc cradling the lower-right outside the crescent
    let wing_o = ((u - 12.8) / 8.8).hypot((v - 13.7) / 6.5);
    let wing_i = ((u - 12.0) / 8.1).hypot((v - 12.2) / 5.7);
    let wing_angle = (v - 13.7).atan2(u - 12.8);
    let near_moon = d_outer <= (or + 0.55) && d_inner > (ir - 0.35);
    if !near_moon && wing_o <= 1.0 && wing_i > 1.0 && wing_angle > -0.35 && wing_angle < 1.92 {
        let wt = ((wing_angle + 0.35) / (1.92 + 0.35)).clamp(0.0, 1.0);
        let taper = (wt * std::f32::consts::PI).sin().powf(0.82);
        let wing_rgb = if wt < 0.5 {
            lerp_rgb([244.0, 108.0, 160.0], [168.0, 150.0, 254.0], wt * 2.0)
        } else {
            lerp_rgb(
                [168.0, 150.0, 254.0],
                [108.0, 232.0, 252.0],
                (wt - 0.5) * 2.0,
            )
        };
        rgb = alpha_blend(rgb, wing_rgb, (0.96 * taper).clamp(0.0, 0.96));
    }

    // Secondary delicate silver-lavender inner feather wisp
    let w2_o = ((u - 13.2) / 7.3).hypot((v - 13.9) / 4.8);
    let w2_i = ((u - 12.6) / 6.9).hypot((v - 13.1) / 4.4);
    if !near_moon && w2_o <= 1.0 && w2_i > 1.0 && wing_angle > -0.10 && wing_angle < 1.15 {
        let wt = ((wing_angle + 0.10) / 1.25).clamp(0.0, 1.0);
        let taper = (wt * std::f32::consts::PI).sin().powf(0.85);
        rgb = alpha_blend(rgb, [242.0, 238.0, 255.0], 0.72 * taper);
    }

    // 4. Single jewel-like Columbina crimson-rose 4-point starlight nestled in crescent hollow
    let (scx, scy) = (15.7_f32, 8.2_f32);
    let sx = (u - scx).abs() / 2.65;
    let sy = (v - scy).abs() / 2.65;
    let star_d = (u - scx).hypot(v - scy);
    // Soft rose star aura
    rgb = alpha_blend(
        rgb,
        [242.0, 102.0, 152.0],
        (-star_d * star_d / 7.5).exp() * 0.42,
    );
    if sx.powf(0.52) + sy.powf(0.52) <= 1.0 {
        let core = (1.0 - (star_d / 1.25).clamp(0.0, 1.0)).powf(1.4);
        rgb = lerp_rgb([238.0, 96.0, 148.0], [255.0, 246.0, 251.0], core);
    }

    // One tiny glacial-cyan companion sparkle dot for delicate balance
    let d2 = (u - 18.2).hypot(v - 10.6);
    if d2 <= 0.72 {
        rgb = lerp_rgb(
            [116.0, 236.0, 255.0],
            [248.0, 253.0, 255.0],
            1.0 - d2 / 0.72,
        );
    }

    Some([
        rgb[0].round() as u8,
        rgb[1].round() as u8,
        rgb[2].round() as u8,
    ])
}

pub fn generate_app_icon_rgba(size: usize) -> Vec<u8> {
    let mut data = Vec::with_capacity(size * size * 4);
    for y in 0..size {
        for x in 0..size {
            let mut sum = [0u32; 3];
            let mut count = 0u32;
            for sy in 0..4 {
                for sx in 0..4 {
                    let u = (x as f32 + (sx as f32 + 0.5) / 4.) * 24. / size as f32;
                    let v = (y as f32 + (sy as f32 + 0.5) / 4.) * 24. / size as f32;
                    if let Some(rgb) = sample_columbina_emblem(u, v) {
                        for (s, value) in sum.iter_mut().zip(rgb) {
                            *s += u32::from(value);
                        }
                        count += 1;
                    }
                }
            }
            data.extend(sum.map(|s| (s / count.max(1)) as u8));
            data.push(((count * 255 + 8) / 16) as u8);
        }
    }
    data
}

fn noise(mut n: u32) -> f32 {
    n = (n ^ (n >> 16)).wrapping_mul(0x7feb352d);
    n = (n ^ (n >> 15)).wrapping_mul(0x846ca68b);
    (n ^ (n >> 16)) as f32 / u32::MAX as f32
}
fn ridge(x: f32) -> f32 {
    (0..8)
        .map(|i| {
            let k = (1 << i) as f32;
            let a = x * k * 9.;
            let n = a as u32;
            (lerp(noise(n)..=noise(n + 1), a.fract()) - 0.5) * 0.3 / k.powf(0.77)
        })
        .sum()
}
/// Columbina's "Song of the Welkin Moon" starry lunar night banner.
pub fn generate_aurora_banner(width: usize, height: usize) -> ColorImage {
    let mut img = ColorImage::filled([width, height], Color32::BLACK);
    let gauss = |x: f32| (-x * x).exp();
    let aspect = width as f32 / height.max(1) as f32;
    let moon_cx = 0.76_f32;
    let moon_cy = 0.28_f32;
    let moon_r = 0.135_f32;
    let cut_cx = moon_cx + 0.052 / aspect.max(1.0);
    let cut_cy = moon_cy - 0.032;
    let cut_r = 0.114_f32;

    for i in 0..width {
        let x = i as f32 / width as f32;
        let far = 0.70 + ridge(x + 3.) * 0.65 + 0.075 * (x * 11. + 1.).sin();
        let near = 0.85 + ridge(x + 7.) * 0.55 - 0.16 * (x * 2. - 1.).abs().powi(3);
        for j in 0..height {
            let y = j as f32 / height as f32;
            let star = noise((i + j * width) as u32);
            let water = y > 0.81;
            let h = if water {
                1.62 - y + 0.03 * (star - 0.5)
            } else {
                y
            };

            // Deep midnight indigo-plum sky (#0A0D22 -> #1B1438)
            let sky_t = (h / 0.81).clamp(0.0, 1.0);
            let mut rgb = lerp_rgb([10.0, 13.0, 34.0], [27.0, 20.0, 56.0], sky_t);

            // Flowing twilight-violet & crimson-rose aurora silk curtains + glacial hydro-blue mist
            let u = x + 0.17 * (h - 0.40) * (x - 0.65);
            let curve = 0.28
                + 0.13 * (u * 8.6 - 0.6).sin()
                + 0.048 * (u * 17. - 1.1).sin()
                + 0.024 * (u * 27.).cos();
            let d = h - curve;
            let strands =
                0.78 + 0.08 * (u * 310.).sin() + 0.05 * (u * 740.).sin() + 0.14 * (u * 72.).sin();
            let curtain = gauss(d / if d < 0. { 0.20 } else { 0.05 })
                * strands
                * (0.48 + 0.52 * gauss((x - 0.36) * 2.5));
            let rose_wave = gauss((h - 0.44 + 0.18 * (x * 5.8 + 1.1).cos()) / 0.095)
                * (0.55 + 0.45 * (x * 7.2).sin().abs());
            let cyan_mist = gauss((h - 0.54) * 3.2) * (0.5 + 0.5 * gauss((x - 0.68) * 2.2));

            rgb = alpha_blend(rgb, [120.0, 98.0, 240.0], (curtain * 0.76).min(0.88));
            rgb = alpha_blend(rgb, [218.0, 88.0, 146.0], (rose_wave * 0.46).min(0.65));
            rgb = alpha_blend(rgb, [76.0, 201.0, 240.0], (cyan_mist * 0.28).min(0.42));

            // Misty lunar halo & luminous silver-white crescent moon
            let mdx = (x - moon_cx) * aspect;
            let mdy = h - moon_cy;
            let md = mdx.hypot(mdy);
            let cdx = (x - cut_cx) * aspect;
            let cdy = h - cut_cy;
            let cd = cdx.hypot(cdy);
            let halo = gauss(md / 0.24) * 0.38;
            rgb = alpha_blend(rgb, [157.0, 139.0, 244.0], halo);
            rgb = alpha_blend(rgb, [103.0, 232.0, 249.0], gauss(md / 0.17) * 0.18);

            let mut moon_lit = false;
            if md <= moon_r && cd > cut_r {
                let mt = ((md / moon_r) * 0.45 + (h - moon_cy + moon_r) / (2.0 * moon_r) * 0.35)
                    .clamp(0.0, 1.0);
                rgb = lerp_rgb([252.0, 253.0, 254.0], [204.0, 212.0, 250.0], mt);
                moon_lit = !water;
            } else if star > 0.9968 && h < 0.66 {
                let twinkle = ((star - 0.9968) * 72000.0).min(240.0);
                let star_c = if star > 0.9990 {
                    [255.0, 224.0, 238.0]
                } else if star > 0.9980 {
                    [165.0, 240.0, 255.0]
                } else {
                    [245.0, 246.0, 255.0]
                };
                rgb = alpha_blend(rgb, star_c, (twinkle / 240.0).clamp(0.2, 1.0));
            }

            if h > far {
                let snow = gauss((h - far) * 28.)
                    * (0.18 + star)
                    * ((x * 220. + h * 65.).sin() + 1.)
                    * 14.;
                rgb = [18. + snow * 0.9, 18. + snow * 0.9, 44. + snow * 1.5];
                moon_lit = false;
            }
            if h > near {
                rgb = [10., 9., 24.];
                moon_lit = false;
            }

            let shade = if moon_lit {
                1.0
            } else {
                (1. - 0.34 * ((x - 0.5) * 2.).powi(2))
                    * (1. - 0.55 * y.powi(4))
                    * if water { 0.42 + 0.38 * star } else { 1. }
            };
            let [r, g, b] = rgb.map(|v| (v * shade + star * 1.4).clamp(0.0, 255.0) as u8);
            img[(i, j)] = Color32::from_rgb(r, g, b);
        }
    }
    img
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn aurora_texture() {
        let a = generate_aurora_banner(320, 120);
        assert_eq!(a.size, [320, 120]);
        assert_eq!(a.pixels.len(), 38400);
        // Deep midnight sky / silhouette pixels
        assert!(a
            .pixels
            .iter()
            .any(|p| p.r() < 25 && p.g() < 25 && p.b() < 45));
        // Luminous silver-white crescent moon pixels
        assert!(a
            .pixels
            .iter()
            .any(|p| p.r() > 220 && p.g() > 220 && p.b() > 235));
        // Twilight-violet / crimson-rose aurora pixels
        assert!(a
            .pixels
            .iter()
            .any(|p| p.b() > 140 && (p.r() > 100 || p.g() > 90)));
    }
    #[test]
    fn transparent_multicolor_icon() {
        for size in [16, 32, 128] {
            let data = generate_app_icon_rgba(size);
            assert_eq!(data.len(), 4 * size * size);
            for alpha in [0, 255] {
                assert!(data.as_chunks::<4>().0.iter().any(|p| p[3] == alpha));
            }
            // Silver-white crescent + twilight indigo/violet backdrop
            assert!(data
                .as_chunks::<4>()
                .0
                .iter()
                .any(|p| p[0] > 200 && p[1] > 205 && p[2] > 230));
            assert!(data
                .as_chunks::<4>()
                .0
                .iter()
                .any(|p| p[2] > p[0] && p[2] > 30 && p[3] == 255));
        }
        let hi = generate_app_icon_rgba(128);
        assert!(hi
            .as_chunks::<4>()
            .0
            .iter()
            .any(|p| p[0] > 200 && p[2] > 120 && p[1] < 160));
        assert!(hi
            .as_chunks::<4>()
            .0
            .iter()
            .any(|p| p[1] > 190 && p[2] > 220 && p[0] < 160));
    }
}
