use std::{
    env, fs,
    path::{Path, PathBuf},
    process::Command,
};

const ICON_SIZES: [usize; 4] = [16, 32, 48, 256];

fn main() {
    println!("cargo:rerun-if-changed=app.manifest");
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=RC");

    if env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows")
        && env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc")
    {
        // Delay-load FFmpeg DLLs across moondrop-installer and its tests/examples
        // because moondrop-installer depends on moondrop-ui / moondrop-daemon.
        println!("cargo:rustc-link-lib=delayimp");
        println!("cargo:rustc-link-arg=/DELAYLOAD:avcodec-63.dll");
        println!("cargo:rustc-link-arg=/DELAYLOAD:avutil-61.dll");

        // Scope elevation to the shipped binary. Library and integration tests run unprivileged.
        let manifest_path =
            PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").unwrap()).join("app.manifest");
        println!("cargo:rustc-link-arg-bin=moondrop-installer=/MANIFEST:EMBED");
        // Suppress link.exe's additional asInvoker snippet. app.manifest supplies the UAC level.
        println!("cargo:rustc-link-arg-bin=moondrop-installer=/MANIFESTUAC:NO");
        println!(
            "cargo:rustc-link-arg-bin=moondrop-installer=/MANIFESTINPUT:{}",
            manifest_path.display()
        );

        embed_icon_and_version_resources();
    }
}

fn embed_icon_and_version_resources() {
    let out_dir = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR not set"));
    let ico_path = out_dir.join("moondrop-setup.ico");
    let rc_path = out_dir.join("installer.rc");
    let res_path = out_dir.join("installer.res");

    let ico_bytes = build_moondrop_ico(&ICON_SIZES);
    fs::write(&ico_path, ico_bytes).expect("failed to write moondrop-setup.ico");

    let pkg_version = env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "3.0.0".into());
    let (raw_maj, raw_min, raw_pat) = parse_version_triple(&pkg_version);
    let (maj, min, pat) = if raw_maj < 3 {
        (3, 0, 0)
    } else {
        (raw_maj, raw_min, raw_pat)
    };
    let product_version = format!("{maj}.{min}.{pat}");
    let rc_source = format!(
        "#pragma code_page(65001)\r\n\
         \r\n\
         1 ICON \"moondrop-setup.ico\"\r\n\
         \r\n\
         1 VERSIONINFO\r\n\
         FILEVERSION {maj},{min},{pat},0\r\n\
         PRODUCTVERSION {maj},{min},{pat},0\r\n\
         FILEFLAGSMASK 0x3fL\r\n\
         FILEFLAGS 0x0L\r\n\
         FILEOS 0x40004L\r\n\
         FILETYPE 0x1L\r\n\
         FILESUBTYPE 0x0L\r\n\
         BEGIN\r\n\
             BLOCK \"StringFileInfo\"\r\n\
             BEGIN\r\n\
                 BLOCK \"080404b0\"\r\n\
                 BEGIN\r\n\
                     VALUE \"CompanyName\", \"MoonDrop\\0\"\r\n\
                     VALUE \"FileDescription\", \"MoonDrop 3.0 安装向导\\0\"\r\n\
                     VALUE \"FileVersion\", \"{maj}.{min}.{pat}.0\\0\"\r\n\
                     VALUE \"InternalName\", \"moondrop-installer\\0\"\r\n\
                     VALUE \"OriginalFilename\", \"moondrop-installer.exe\\0\"\r\n\
                     VALUE \"ProductName\", \"MoonDrop\\0\"\r\n\
                     VALUE \"ProductVersion\", \"{product_version}\\0\"\r\n\
                 END\r\n\
             END\r\n\
             BLOCK \"VarFileInfo\"\r\n\
             BEGIN\r\n\
                 VALUE \"Translation\", 0x0804, 1200\r\n\
             END\r\n\
         END\r\n"
    );
    fs::write(&rc_path, rc_source.as_bytes()).expect("failed to write installer.rc");

    let Some(rc_exe) = find_rc_exe() else {
        println!(
            "cargo:warning=Windows SDK rc.exe not found; skipping embedded icon and VERSIONINFO"
        );
        return;
    };

    // Run from OUT_DIR with relative ASCII filenames so rc.exe handles non-ASCII workspace paths.
    let output = Command::new(&rc_exe)
        .current_dir(&out_dir)
        .args(["/nologo", "/c65001", "/fo", "installer.res", "installer.rc"])
        .output()
        .unwrap_or_else(|e| panic!("failed to spawn {}: {e}", rc_exe.display()));

    if !output.status.success() {
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        panic!(
            "rc.exe ({}) failed with {}:\nstdout: {}\nstderr: {}",
            rc_exe.display(),
            output.status,
            stdout.trim(),
            stderr.trim()
        );
    }

    assert!(
        res_path.is_file(),
        "rc.exe succeeded but did not produce {}",
        res_path.display()
    );
    println!(
        "cargo:rustc-link-arg-bin=moondrop-installer={}",
        res_path.display()
    );
}

fn parse_version_triple(version: &str) -> (u16, u16, u16) {
    let core = version.split(['-', '+']).next().unwrap_or(version);
    let mut parts = core.split('.').map(|p| p.parse::<u16>().unwrap_or(0));
    let maj = parts.next().unwrap_or(0);
    let min = parts.next().unwrap_or(0);
    let pat = parts.next().unwrap_or(0);
    (maj, min, pat)
}

fn find_rc_exe() -> Option<PathBuf> {
    if let Some(rc_env) = env::var_os("RC") {
        if !rc_env.is_empty() {
            let candidate = PathBuf::from(&rc_env);
            if candidate.is_file() {
                return Some(candidate);
            }
            if let Some(found) = find_in_path(&candidate) {
                return Some(found);
            }
        }
    }

    if let Some(found) = find_in_path(Path::new("rc.exe")) {
        return Some(found);
    }

    let arch_dir = match env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
        Ok("aarch64") => "arm64",
        Ok("x86") => "x86",
        _ => "x64",
    };

    let mut kit_roots = Vec::new();
    for key in ["ProgramFiles(x86)", "ProgramFiles"] {
        if let Some(base) = env::var_os(key) {
            kit_roots.push(PathBuf::from(base).join(r"Windows Kits\10\bin"));
        }
    }
    kit_roots.push(PathBuf::from(r"C:\Program Files (x86)\Windows Kits\10\bin"));

    let mut candidates: Vec<(Vec<u32>, PathBuf)> = Vec::new();
    for root in kit_roots {
        let Ok(entries) = fs::read_dir(&root) else {
            continue;
        };
        for entry in entries.flatten() {
            let dir = entry.path();
            if !dir.is_dir() {
                continue;
            }
            let Some(name) = dir.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let Some(ver) = parse_sdk_version(name) else {
                continue;
            };
            let primary = dir.join(arch_dir).join("rc.exe");
            if primary.is_file() {
                candidates.push((ver, primary));
                continue;
            }
            let fallback = dir.join("x64").join("rc.exe");
            if fallback.is_file() {
                candidates.push((ver, fallback));
            }
        }
    }
    candidates.sort_by(|a, b| b.0.cmp(&a.0));
    candidates.into_iter().next().map(|(_, path)| path)
}

fn find_in_path(name: &Path) -> Option<PathBuf> {
    let path_var = env::var_os("PATH")?;
    for dir in env::split_paths(&path_var) {
        let full = dir.join(name);
        if full.is_file() {
            return Some(full);
        }
    }
    None
}

fn parse_sdk_version(name: &str) -> Option<Vec<u32>> {
    let parts: Option<Vec<u32>> = name.split('.').map(|s| s.parse::<u32>().ok()).collect();
    parts.filter(|v| !v.is_empty())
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
    let dx = (u - 12.0).abs() - (11.2 - 5.4);
    let dy = (v - 12.0).abs() - (11.2 - 5.4);
    let dist = dx.max(0.0).hypot(dy.max(0.0)) + dx.max(dy).min(0.0) - 5.4;
    if dist > 0.0 {
        return None;
    }

    let bg_t = ((v - 0.8) / 22.4 * 0.78 + (u - 0.8) / 22.4 * 0.22).clamp(0.0, 1.0);
    let mut rgb = lerp_rgb([31.0, 25.0, 66.0], [13.0, 11.0, 30.0], bg_t);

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

    if dist > -0.78 {
        let rim_t = ((u + v) / 48.0).clamp(0.0, 1.0);
        let rim_rgb = lerp_rgb([188.0, 184.0, 255.0], [220.0, 106.0, 162.0], rim_t);
        let rim_a = (1.0 - (dist.abs() / 0.78)).clamp(0.0, 1.0) * 0.56;
        rgb = alpha_blend(rgb, rim_rgb, rim_a);
    }

    let halo_d = (u - 10.6).hypot(v - 11.4);
    rgb = alpha_blend(
        rgb,
        [215.0, 222.0, 255.0],
        (-halo_d * halo_d / 34.0).exp() * 0.28,
    );

    let (ox, oy, or) = (10.8_f32, 11.6_f32, 6.7_f32);
    let (ix, iy, ir) = (13.6_f32, 9.7_f32, 5.55_f32);
    let d_outer = (u - ox).hypot(v - oy);
    let d_inner = (u - ix).hypot(v - iy);
    if d_outer <= or && d_inner > ir {
        let rim_in = ((d_inner - ir) / 2.2).clamp(0.0, 1.0);
        let top_lit = (1.0 - ((v - (oy - or)) / (2.0 * or)).clamp(0.0, 1.0)).powf(0.8);
        let base_moon = lerp_rgb([254.0, 254.0, 255.0], [202.0, 210.0, 252.0], rim_in * 0.85);
        let moon_rgb = lerp_rgb([194.0, 198.0, 245.0], base_moon, 0.35 + 0.65 * top_lit);
        let tip_d = (u - 14.5).hypot(v - 16.5);
        rgb = alpha_blend(
            moon_rgb,
            [248.0, 216.0, 236.0],
            (-tip_d * tip_d / 10.0).exp() * 0.32,
        );
    }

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

    let w2_o = ((u - 13.2) / 7.3).hypot((v - 13.9) / 4.8);
    let w2_i = ((u - 12.6) / 6.9).hypot((v - 13.1) / 4.4);
    if !near_moon && w2_o <= 1.0 && w2_i > 1.0 && wing_angle > -0.10 && wing_angle < 1.15 {
        let wt = ((wing_angle + 0.10) / 1.25).clamp(0.0, 1.0);
        let taper = (wt * std::f32::consts::PI).sin().powf(0.85);
        rgb = alpha_blend(rgb, [242.0, 238.0, 255.0], 0.72 * taper);
    }

    let (scx, scy) = (15.7_f32, 8.2_f32);
    let sx = (u - scx).abs() / 2.65;
    let sy = (v - scy).abs() / 2.65;
    let star_d = (u - scx).hypot(v - scy);
    rgb = alpha_blend(
        rgb,
        [242.0, 102.0, 152.0],
        (-star_d * star_d / 7.5).exp() * 0.42,
    );
    if sx.powf(0.52) + sy.powf(0.52) <= 1.0 {
        let core = (1.0 - (star_d / 1.25).clamp(0.0, 1.0)).powf(1.4);
        rgb = lerp_rgb([238.0, 96.0, 148.0], [255.0, 246.0, 251.0], core);
    }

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

/// Renders the unified flagship Columbina Lunar Crest on a 24x24 grid using 4x4 supersampling.
fn render_icon_rgba(size: usize) -> Vec<u8> {
    let mut rgba = Vec::with_capacity(size * size * 4);
    for y in 0..size {
        for x in 0..size {
            let mut sum = [0u32; 3];
            let mut count = 0u32;
            for sy in 0..4 {
                for sx in 0..4 {
                    let u = (x as f32 + (sx as f32 + 0.5) / 4.0) * 24.0 / size as f32;
                    let v = (y as f32 + (sy as f32 + 0.5) / 4.0) * 24.0 / size as f32;
                    if let Some(rgb) = sample_columbina_emblem(u, v) {
                        sum[0] += u32::from(rgb[0]);
                        sum[1] += u32::from(rgb[1]);
                        sum[2] += u32::from(rgb[2]);
                        count += 1;
                    }
                }
            }
            let denom = count.max(1);
            rgba.push((sum[0] / denom) as u8);
            rgba.push((sum[1] / denom) as u8);
            rgba.push((sum[2] / denom) as u8);
            rgba.push(((count * 255 + 8) / 16) as u8);
        }
    }
    rgba
}

/// Encodes a single `size x size` 32-bit BGRA DIB entry (BITMAPINFOHEADER + bottom-up XOR + AND).
fn encode_dib_entry(size: usize, rgba: &[u8]) -> Vec<u8> {
    let xor_len = size * size * 4;
    let and_stride = size.div_ceil(32) * 4;
    let and_len = and_stride * size;
    let mut dib = Vec::with_capacity(40 + xor_len + and_len);

    dib.extend_from_slice(&40u32.to_le_bytes());
    dib.extend_from_slice(&(size as i32).to_le_bytes());
    dib.extend_from_slice(&((size * 2) as i32).to_le_bytes());
    dib.extend_from_slice(&1u16.to_le_bytes());
    dib.extend_from_slice(&32u16.to_le_bytes());
    dib.extend_from_slice(&0u32.to_le_bytes());
    dib.extend_from_slice(&((xor_len + and_len) as u32).to_le_bytes());
    dib.extend_from_slice(&0i32.to_le_bytes());
    dib.extend_from_slice(&0i32.to_le_bytes());
    dib.extend_from_slice(&0u32.to_le_bytes());
    dib.extend_from_slice(&0u32.to_le_bytes());

    for y in (0..size).rev() {
        for x in 0..size {
            let idx = (y * size + x) * 4;
            dib.push(rgba[idx + 2]);
            dib.push(rgba[idx + 1]);
            dib.push(rgba[idx]);
            dib.push(rgba[idx + 3]);
        }
    }

    let mut and_row = vec![0u8; and_stride];
    for y in (0..size).rev() {
        and_row.fill(0);
        for x in 0..size {
            let alpha = rgba[(y * size + x) * 4 + 3];
            if alpha < 128 {
                and_row[x / 8] |= 1u8 << (7 - (x % 8));
            }
        }
        dib.extend_from_slice(&and_row);
    }

    dib
}

fn build_moondrop_ico(sizes: &[usize]) -> Vec<u8> {
    let entries: Vec<(usize, Vec<u8>)> = sizes
        .iter()
        .map(|&s| (s, encode_dib_entry(s, &render_icon_rgba(s))))
        .collect();

    let header_len = 6 + entries.len() * 16;
    let total_len = header_len + entries.iter().map(|(_, d)| d.len()).sum::<usize>();
    let mut ico = Vec::with_capacity(total_len);

    ico.extend_from_slice(&0u16.to_le_bytes());
    ico.extend_from_slice(&1u16.to_le_bytes());
    ico.extend_from_slice(&(entries.len() as u16).to_le_bytes());

    let mut offset = header_len as u32;
    for (size, data) in &entries {
        let dim = if *size >= 256 { 0u8 } else { *size as u8 };
        ico.push(dim);
        ico.push(dim);
        ico.push(0);
        ico.push(0);
        ico.extend_from_slice(&1u16.to_le_bytes());
        ico.extend_from_slice(&32u16.to_le_bytes());
        ico.extend_from_slice(&(data.len() as u32).to_le_bytes());
        ico.extend_from_slice(&offset.to_le_bytes());
        offset += data.len() as u32;
    }

    for (_, data) in entries {
        ico.extend_from_slice(&data);
    }
    ico
}
