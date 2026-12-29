//! Embedded Columbina lunar artwork textures, aspect-fill cover cropping, and
//! smooth GPU gradient scrims shared by both MoonDrop and the installer.
use crate::theme::{generate_aurora_banner, ACCENT_BLUE, ACCENT_CYAN, ACCENT_ROSE};
use egui::{
    epaint::{Mesh, Vertex},
    Color32, ColorImage, Context, CornerRadius, Painter, Pos2, Rect, TextureHandle, TextureOptions,
    Ui,
};

fn decode_image_bytes(bytes: &[u8]) -> Option<ColorImage> {
    let img = image::load_from_memory(bytes).ok()?.to_rgba8();
    let size = [img.width() as usize, img.height() as usize];
    Some(ColorImage::from_rgba_unmultiplied(size, img.as_raw()))
}

fn load_asset_image(
    rel_candidates: &[&str],
    embedded: Option<&[u8]>,
    fallback: impl FnOnce() -> ColorImage,
) -> ColorImage {
    if let Some(bytes) = embedded {
        if let Some(img) = decode_image_bytes(bytes) {
            return img;
        }
    }
    for rel in rel_candidates {
        let p = std::path::Path::new(rel);
        if let Ok(bytes) = std::fs::read(p) {
            if let Some(img) = decode_image_bytes(&bytes) {
                return img;
            }
        }
    }
    fallback()
}

/// High-key pearlescent frost-lavender sanctuary procedural fallback when custom
/// artwork has not been embedded yet.
pub fn generate_sanctuary_fallback(width: usize, height: usize) -> ColorImage {
    let mut img = ColorImage::filled([width, height], Color32::from_rgb(0xF5, 0xF3, 0xFC));
    let aspect = width as f32 / height.max(1) as f32;
    let moon_cx = 0.77_f32;
    let moon_cy = 0.44_f32;
    let moon_r = 0.23_f32;
    let cut_cx = moon_cx + 0.092 / aspect.max(1.0);
    let cut_cy = moon_cy - 0.045;
    let cut_r = 0.195_f32;

    for x_i in 0..width {
        let x = x_i as f32 / width as f32;
        for y_i in 0..height {
            let y = y_i as f32 / height as f32;
            let mut r = 247.0 - 16.0 * x - 8.0 * y;
            let mut g = 245.0 - 22.0 * x - 10.0 * y;
            let mut b = 253.0 - 6.0 * x + 2.0 * y;

            // Soft right-side lavender & blush-rose celestial bloom
            let dx = (x - moon_cx) * aspect;
            let dy = y - moon_cy;
            let d = dx.hypot(dy);
            let bloom_v = (-d * d / 0.19).exp() * 0.34;
            let bloom_r =
                (-((x - 0.86) * aspect).powi(2) / 0.25 - (y - 0.65).powi(2) / 0.14).exp() * 0.22;
            let bloom_c =
                (-((x - 0.64) * aspect).powi(2) / 0.18 - (y - 0.26).powi(2) / 0.12).exp() * 0.18;

            r = r * (1.0 - bloom_v) + 124.0 * bloom_v;
            g = g * (1.0 - bloom_v) + 106.0 * bloom_v;
            b = b * (1.0 - bloom_v) + 236.0 * bloom_v;

            r = r * (1.0 - bloom_r) + 225.0 * bloom_r;
            g = g * (1.0 - bloom_r) + 122.0 * bloom_r;
            b = b * (1.0 - bloom_r) + 166.0 * bloom_r;

            r = r * (1.0 - bloom_c) + 110.0 * bloom_c;
            g = g * (1.0 - bloom_c) + 214.0 * bloom_c;
            b = b * (1.0 - bloom_c) + 245.0 * bloom_c;

            // Luminous crescent silhouette
            let cdx = (x - cut_cx) * aspect;
            let cdy = y - cut_cy;
            let cd = cdx.hypot(cdy);
            if d <= moon_r && cd > cut_r {
                r = 253.0;
                g = 252.0;
                b = 255.0;
            }
            img[(x_i, y_i)] = Color32::from_rgb(
                r.clamp(0.0, 255.0) as u8,
                g.clamp(0.0, 255.0) as u8,
                b.clamp(0.0, 255.0) as u8,
            );
        }
    }
    img
}

/// Cached texture for the dark lunar night device focal hero stage.
pub fn hero_lunar_texture(ctx: &Context) -> TextureHandle {
    let id = egui::Id::new("columbina-hero-lunar-v2");
    if let Some(tex) = ctx.data(|d| d.get_temp::<TextureHandle>(id)) {
        return tex;
    }
    let img = load_asset_image(
        &[
            "crates/moondrop-ui/assets/columbina_hero_lunar.jpg",
            "crates/moondrop-ui/assets/columbina_hero_lunar.png",
        ],
        HERO_LUNAR_BYTES,
        || generate_aurora_banner(720, 405),
    );
    let tex = ctx.load_texture("columbina-hero-lunar", img, TextureOptions::LINEAR);
    ctx.data_mut(|d| d.insert_temp(id, tex.clone()));
    tex
}

/// Cached texture for the luminous pearlescent Columbina sanctuary banner
/// (used on Login and Installer headers).
pub fn sanctuary_banner_texture(ctx: &Context) -> TextureHandle {
    let id = egui::Id::new("columbina-sanctuary-banner-v2");
    if let Some(tex) = ctx.data(|d| d.get_temp::<TextureHandle>(id)) {
        return tex;
    }
    let img = load_asset_image(
        &[
            "crates/moondrop-ui/assets/columbina_sanctuary_banner.jpg",
            "crates/moondrop-ui/assets/columbina_sanctuary_banner.png",
        ],
        SANCTUARY_BANNER_BYTES,
        || generate_sanctuary_fallback(720, 405),
    );
    let tex = ctx.load_texture("columbina-sanctuary-banner", img, TextureOptions::LINEAR);
    ctx.data_mut(|d| d.insert_temp(id, tex.clone()));
    tex
}

const HERO_LUNAR_BYTES: Option<&[u8]> = Some(include_bytes!("../assets/columbina_hero_lunar.jpg"));
const SANCTUARY_BANNER_BYTES: Option<&[u8]> =
    Some(include_bytes!("../assets/columbina_sanctuary_banner.jpg"));

/// Aspect-fill ("object-fit: cover") image paint inside `rect` with clean corner clipping.
/// `anchor_x` / `anchor_y` in `0.0..=1.0` control which region of the artwork stays prioritized
/// when cropped (e.g. `anchor_x = 0.85` preserves right-side focal artwork in narrow containers).
pub fn draw_cover_image(
    ui: &Ui,
    tex: &TextureHandle,
    rect: Rect,
    rounding: CornerRadius,
    anchor_x: f32,
    anchor_y: f32,
) {
    let tex_size = tex.size_vec2();
    if tex_size.x <= 0.0 || tex_size.y <= 0.0 || rect.width() <= 0.0 || rect.height() <= 0.0 {
        return;
    }
    let tex_aspect = tex_size.x / tex_size.y;
    let dst_aspect = rect.width() / rect.height();
    let uv = if dst_aspect > tex_aspect {
        // Container is wider than artwork -> crop vertically
        let visible_v = (tex_aspect / dst_aspect).clamp(0.01, 1.0);
        let top = (1.0 - visible_v) * anchor_y.clamp(0.0, 1.0);
        Rect::from_min_max(Pos2::new(0.0, top), Pos2::new(1.0, top + visible_v))
    } else {
        // Container is taller/narrower than artwork -> crop horizontally
        let visible_u = (dst_aspect / tex_aspect).clamp(0.01, 1.0);
        let left = (1.0 - visible_u) * anchor_x.clamp(0.0, 1.0);
        Rect::from_min_max(Pos2::new(left, 0.0), Pos2::new(left + visible_u, 1.0))
    };
    ui.painter().add(
        egui::epaint::RectShape::filled(rect, rounding, Color32::WHITE).with_texture(tex.id(), uv),
    );
}

/// Smooth horizontal 3-stop gradient overlay (great for text readability over hero artwork).
pub fn draw_horizontal_scrim(
    p: &Painter,
    rect: Rect,
    left: Color32,
    mid: Color32,
    right: Color32,
    mid_stop: f32,
) {
    let mx = rect.left() + rect.width() * mid_stop.clamp(0.05, 0.95);
    let mut mesh = Mesh::default();
    let v = |pos: Pos2, color: Color32| Vertex {
        pos,
        uv: egui::epaint::WHITE_UV,
        color,
    };
    mesh.vertices.extend_from_slice(&[
        v(rect.left_top(), left),
        v(Pos2::new(mx, rect.top()), mid),
        v(rect.right_top(), right),
        v(rect.left_bottom(), left),
        v(Pos2::new(mx, rect.bottom()), mid),
        v(rect.right_bottom(), right),
    ]);
    mesh.indices
        .extend_from_slice(&[0, 1, 3, 1, 4, 3, 1, 2, 4, 2, 5, 4]);
    p.with_clip_rect(rect).add(egui::Shape::mesh(mesh));
}

/// Smooth vertical 3-stop gradient overlay (great for blending artwork seamlessly into frost cards).
pub fn draw_vertical_scrim(
    p: &Painter,
    rect: Rect,
    top: Color32,
    mid: Color32,
    bottom: Color32,
    mid_stop: f32,
) {
    let my = rect.top() + rect.height() * mid_stop.clamp(0.05, 0.95);
    let mut mesh = Mesh::default();
    let v = |pos: Pos2, color: Color32| Vertex {
        pos,
        uv: egui::epaint::WHITE_UV,
        color,
    };
    mesh.vertices.extend_from_slice(&[
        v(rect.left_top(), top),
        v(rect.right_top(), top),
        v(Pos2::new(rect.left(), my), mid),
        v(Pos2::new(rect.right(), my), mid),
        v(rect.left_bottom(), bottom),
        v(rect.right_bottom(), bottom),
    ]);
    mesh.indices
        .extend_from_slice(&[0, 1, 2, 1, 3, 2, 2, 3, 4, 3, 5, 4]);
    p.with_clip_rect(rect).add(egui::Shape::mesh(mesh));
}

/// Smooth Columbina violet-to-rose lunar progress bar fill.
pub fn draw_lunar_progress_bar(p: &Painter, track: Rect, fraction: f32) {
    let radius = (track.height() * 0.5).round();
    p.rect_filled(track, radius, Color32::from_rgb(0xE9, 0xE4, 0xF7));
    let frac = fraction.clamp(0.0, 1.0);
    if frac <= 0.005 {
        return;
    }
    let fill_w = (track.width() * frac).max(track.height());
    let fill_rect = Rect::from_min_size(
        track.min,
        egui::vec2(fill_w.min(track.width()), track.height()),
    );
    let mut mesh = Mesh::default();
    let c_left = ACCENT_CYAN;
    let c_mid = ACCENT_BLUE;
    let c_right = ACCENT_ROSE;
    let mx = fill_rect.left() + fill_rect.width() * 0.52;
    let v = |pos: Pos2, color: Color32| Vertex {
        pos,
        uv: egui::epaint::WHITE_UV,
        color,
    };
    mesh.vertices.extend_from_slice(&[
        v(fill_rect.left_top(), c_left),
        v(Pos2::new(mx, fill_rect.top()), c_mid),
        v(fill_rect.right_top(), c_right),
        v(fill_rect.left_bottom(), c_left),
        v(Pos2::new(mx, fill_rect.bottom()), c_mid),
        v(fill_rect.right_bottom(), c_right),
    ]);
    mesh.indices
        .extend_from_slice(&[0, 1, 3, 1, 4, 3, 1, 2, 4, 2, 5, 4]);
    p.with_clip_rect(fill_rect).add(egui::Shape::mesh(mesh));
    // Soft luminous tip pearl
    p.circle_filled(
        Pos2::new(fill_rect.right() - radius, fill_rect.center().y),
        (radius * 0.55).max(2.0),
        Color32::from_rgba_unmultiplied(255, 240, 248, 220),
    );
}
