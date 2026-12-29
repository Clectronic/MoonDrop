//! MoonDrop 3.0 schema v3 self-extracting bundle parser and strict SHA-256 verifier.
//!
//! Matches the exact bundle layout emitted by `scripts/windows/build-allinone-installer.ps1`
//! and `scripts/windows/MoonDrop.Common.ps1`:
//! - `manifest.sha256.json` (`schema_version == 3`, `product == "MoonDrop"`, `version == "3.0.0"`)
//! - `bundle_defaults.json` (`coord_urls`, `coord_cert_pins`, `transfer_port`, optional `mesh_port`)
//! - Core files: `MoonDrop.exe`, `uninstall-moondrop.ps1`, `MoonDrop.Common.ps1` (optional `install-moondrop.ps1`)
//! - Optional `wintun.dll` and optional `drivers/*` shared driver payloads
//! - Exact 36-file `runtime/capture/` whitelist (unless `skip_capture` is enabled)
//! - Exact 3-file `runtime/media/` whitelist (`avcodec-63.dll`, `avutil-61.dll`, `swresample-7.dll`)
//! - `THIRD_PARTY_LICENSES/*` compliance archive

use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    fs::{self, File},
    io::{BufReader, Read, Write},
    path::{Component, Path, PathBuf},
};
use zip::ZipArchive;

pub const MANIFEST_SCHEMA_VERSION: u32 = 3;
pub const MANIFEST_PRODUCT: &str = "MoonDrop";
pub const MANIFEST_VERSION: &str = "3.0.0";
pub const MANIFEST_FILE: &str = "manifest.sha256.json";
pub const DEFAULTS_FILE: &str = "bundle_defaults.json";

pub const MAX_SINGLE_FILE_BYTES: u64 = 512 * 1024 * 1024;
pub const MAX_TOTAL_BYTES: u64 = 2 * 1024 * 1024 * 1024;
pub const MAX_MANIFEST_ENTRIES: usize = 10_000;
pub const MAX_DEFAULTS_JSON_BYTES: u64 = 65_536;
pub const MAX_MANIFEST_JSON_BYTES: u64 = 4 * 1024 * 1024;

pub const CORE_REQUIRED: [&str; 3] = [
    "MoonDrop.exe",
    "uninstall-moondrop.ps1",
    "MoonDrop.Common.ps1",
];

pub const MEDIA_WHITELIST: [&str; 3] = [
    "runtime/media/avcodec-63.dll",
    "runtime/media/avutil-61.dll",
    "runtime/media/swresample-7.dll",
];

/// Exact 36-file capture engine whitelist matching `Get-MoonDropCaptureWhitelist`.
pub const CAPTURE_WHITELIST: [&str; 36] = [
    "runtime/capture/moondrop-capture.exe",
    "runtime/capture/assets/apps.json",
    "runtime/capture/assets/shaders/directx/convert_yuv420_packed_uv_type0_ps.hlsl",
    "runtime/capture/assets/shaders/directx/convert_yuv420_packed_uv_type0_ps_linear.hlsl",
    "runtime/capture/assets/shaders/directx/convert_yuv420_packed_uv_type0_ps_perceptual_quantizer.hlsl",
    "runtime/capture/assets/shaders/directx/convert_yuv420_packed_uv_type0_vs.hlsl",
    "runtime/capture/assets/shaders/directx/convert_yuv420_packed_uv_type0s_ps.hlsl",
    "runtime/capture/assets/shaders/directx/convert_yuv420_packed_uv_type0s_ps_linear.hlsl",
    "runtime/capture/assets/shaders/directx/convert_yuv420_packed_uv_type0s_ps_perceptual_quantizer.hlsl",
    "runtime/capture/assets/shaders/directx/convert_yuv420_packed_uv_type0s_vs.hlsl",
    "runtime/capture/assets/shaders/directx/convert_yuv420_planar_y_ps.hlsl",
    "runtime/capture/assets/shaders/directx/convert_yuv420_planar_y_ps_linear.hlsl",
    "runtime/capture/assets/shaders/directx/convert_yuv420_planar_y_ps_perceptual_quantizer.hlsl",
    "runtime/capture/assets/shaders/directx/convert_yuv420_planar_y_vs.hlsl",
    "runtime/capture/assets/shaders/directx/convert_yuv444_packed_ayuv_ps.hlsl",
    "runtime/capture/assets/shaders/directx/convert_yuv444_packed_ayuv_ps_linear.hlsl",
    "runtime/capture/assets/shaders/directx/convert_yuv444_packed_vs.hlsl",
    "runtime/capture/assets/shaders/directx/convert_yuv444_packed_y410_ps.hlsl",
    "runtime/capture/assets/shaders/directx/convert_yuv444_packed_y410_ps_linear.hlsl",
    "runtime/capture/assets/shaders/directx/convert_yuv444_packed_y410_ps_perceptual_quantizer.hlsl",
    "runtime/capture/assets/shaders/directx/convert_yuv444_planar_ps.hlsl",
    "runtime/capture/assets/shaders/directx/convert_yuv444_planar_ps_linear.hlsl",
    "runtime/capture/assets/shaders/directx/convert_yuv444_planar_ps_perceptual_quantizer.hlsl",
    "runtime/capture/assets/shaders/directx/convert_yuv444_planar_vs.hlsl",
    "runtime/capture/assets/shaders/directx/cursor_ps.hlsl",
    "runtime/capture/assets/shaders/directx/cursor_ps_normalize_white.hlsl",
    "runtime/capture/assets/shaders/directx/cursor_vs.hlsl",
    "runtime/capture/assets/shaders/directx/include/base_vs.hlsl",
    "runtime/capture/assets/shaders/directx/include/base_vs_types.hlsl",
    "runtime/capture/assets/shaders/directx/include/common.hlsl",
    "runtime/capture/assets/shaders/directx/include/convert_base.hlsl",
    "runtime/capture/assets/shaders/directx/include/convert_linear_base.hlsl",
    "runtime/capture/assets/shaders/directx/include/convert_perceptual_quantizer_base.hlsl",
    "runtime/capture/assets/shaders/directx/include/convert_yuv420_packed_uv_ps_base.hlsl",
    "runtime/capture/assets/shaders/directx/include/convert_yuv420_planar_y_ps_base.hlsl",
    "runtime/capture/assets/shaders/directx/include/convert_yuv444_ps_base.hlsl",
];

#[derive(Clone, Copy)]
struct TokenFingerprint {
    byte_len: usize,
    sha256: [u8; 32],
}

/// SHA-256 digests of forbidden lowercase filename substrings (zero plaintext leakage).
const FORBIDDEN_FILENAME_FINGERPRINTS: &[TokenFingerprint] = &[
    TokenFingerprint {
        byte_len: 3,
        sha256: [
            0xa3, 0x57, 0x7d, 0xb6, 0xa3, 0x21, 0x4b, 0x05, 0x2a, 0x50, 0x9b, 0x2a, 0xf4, 0x9a,
            0xd9, 0x3e, 0x61, 0xc9, 0x5a, 0x43, 0x4b, 0xfc, 0x7f, 0x5f, 0x34, 0xd5, 0x35, 0x9a,
            0x68, 0x5c, 0x84, 0x73,
        ],
    },
    TokenFingerprint {
        byte_len: 6,
        sha256: [
            0x8d, 0x3a, 0xa1, 0xa6, 0xf2, 0x27, 0xd7, 0x14, 0x69, 0x2a, 0x9d, 0x5a, 0x7f, 0xbb,
            0xda, 0x49, 0x6f, 0xb0, 0x9f, 0x17, 0xf7, 0x20, 0x7a, 0x11, 0xff, 0xd0, 0xa4, 0xcc,
            0xa6, 0xcf, 0x35, 0xb7,
        ],
    },
    TokenFingerprint {
        byte_len: 8,
        sha256: [
            0xa9, 0x41, 0xa4, 0xc4, 0xfd, 0x0c, 0x01, 0xcd, 0xde, 0xf6, 0x1b, 0x8b, 0xe9, 0x63,
            0xbf, 0x4c, 0x1e, 0x2b, 0x08, 0x11, 0xc0, 0x37, 0xce, 0x3f, 0x18, 0x35, 0xfd, 0xdf,
            0x6e, 0xf6, 0xc2, 0x23,
        ],
    },
    TokenFingerprint {
        byte_len: 8,
        sha256: [
            0xa4, 0xae, 0x71, 0x06, 0x81, 0xe3, 0xf5, 0x09, 0x4f, 0xef, 0xf7, 0xa3, 0x5b, 0x65,
            0x51, 0xfe, 0x4d, 0xdd, 0xaa, 0x9b, 0xd1, 0x1d, 0x50, 0x2d, 0xd9, 0x21, 0xff, 0x09,
            0xfb, 0xc3, 0x37, 0xd1,
        ],
    },
    TokenFingerprint {
        byte_len: 8,
        sha256: [
            0x30, 0x4c, 0xa1, 0x63, 0x8c, 0x5e, 0xff, 0xa6, 0x83, 0x2e, 0x0e, 0x15, 0xb9, 0x58,
            0xa8, 0xf7, 0x48, 0x47, 0xef, 0xe4, 0xdf, 0x9c, 0x3f, 0x31, 0x87, 0x21, 0x6e, 0x92,
            0x1c, 0x16, 0x8f, 0xed,
        ],
    },
    TokenFingerprint {
        byte_len: 9,
        sha256: [
            0xa2, 0x29, 0x25, 0xb9, 0xc3, 0x93, 0xad, 0x6c, 0xfb, 0x3d, 0xec, 0x39, 0x97, 0x00,
            0x0e, 0x06, 0xe3, 0x8a, 0x0e, 0xde, 0x0b, 0xad, 0x35, 0x16, 0x03, 0xda, 0xa6, 0x92,
            0x27, 0x13, 0xdf, 0xa5,
        ],
    },
    TokenFingerprint {
        byte_len: 9,
        sha256: [
            0xb8, 0x2e, 0xde, 0x71, 0x5f, 0xf9, 0x10, 0xe8, 0xca, 0x19, 0xfe, 0x4b, 0x6f, 0xc6,
            0x79, 0x75, 0xec, 0xc8, 0x52, 0x2f, 0x4d, 0x58, 0xc5, 0xd5, 0xec, 0xf6, 0xc3, 0x17,
            0xf6, 0x81, 0x5e, 0x7b,
        ],
    },
    TokenFingerprint {
        byte_len: 10,
        sha256: [
            0x0a, 0x71, 0x2d, 0x7a, 0xb2, 0x5e, 0xb4, 0xe7, 0x44, 0x01, 0x4b, 0xb7, 0x71, 0x71,
            0xd3, 0x2c, 0x56, 0x22, 0xae, 0xbb, 0xab, 0x17, 0x1a, 0x7a, 0xa5, 0x92, 0xd8, 0x74,
            0x9c, 0x69, 0xff, 0xbe,
        ],
    },
];

/// Additional UI/copy legacy phrase fingerprint checked on text surfaces.
const FORBIDDEN_TEXT_FINGERPRINTS: &[TokenFingerprint] = &[TokenFingerprint {
    byte_len: 18,
    sha256: [
        0x48, 0x47, 0x0c, 0x93, 0xaf, 0xc2, 0x73, 0xea, 0x54, 0x93, 0x38, 0xe8, 0x05, 0xbf, 0xcf,
        0x25, 0x0a, 0x36, 0x9f, 0x96, 0xa6, 0xd6, 0xff, 0xdf, 0x15, 0x52, 0x85, 0x90, 0xd9, 0x9c,
        0x6d, 0x4a,
    ],
}];

fn matches_any_fingerprint(bytes: &[u8], fingerprints: &[TokenFingerprint]) -> bool {
    for fp in fingerprints {
        if bytes.len() < fp.byte_len {
            continue;
        }
        for window in bytes.windows(fp.byte_len) {
            let digest: [u8; 32] = Sha256::digest(window).into();
            if digest == fp.sha256 {
                return true;
            }
        }
    }
    false
}

/// Returns `true` if a bundle path/filename contains any forbidden legacy component token.
pub fn contains_forbidden_filename(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    matches_any_fingerprint(lower.as_bytes(), FORBIDDEN_FILENAME_FINGERPRINTS)
}

/// Returns `true` if a text string contains any forbidden legacy brand token or phrase.
pub fn contains_forbidden_brand_token(text: &str) -> bool {
    let lower = text.to_lowercase();
    let bytes = lower.as_bytes();
    matches_any_fingerprint(bytes, FORBIDDEN_FILENAME_FINGERPRINTS)
        || matches_any_fingerprint(bytes, FORBIDDEN_TEXT_FINGERPRINTS)
}

fn default_mesh_port() -> u16 {
    11010
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BundleDefaults {
    pub coord_urls: Vec<String>,
    #[serde(default)]
    pub coord_cert_pins: Vec<String>,
    pub transfer_port: u16,
    #[serde(default = "default_mesh_port")]
    pub mesh_port: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ManifestEntry {
    pub path: String,
    pub size: u64,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ManifestV3 {
    pub schema_version: u32,
    pub product: String,
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generated_utc: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capture_file_count: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media_file_count: Option<usize>,
    #[serde(rename = "files", alias = "entries")]
    pub entries: Vec<ManifestEntry>,
}

#[derive(Debug, Clone)]
pub struct StagedBundle {
    pub manifest: ManifestV3,
    pub defaults: BundleDefaults,
    pub install_root: PathBuf,
    pub drivers_root: PathBuf,
    pub driver_files: Vec<PathBuf>,
    pub verified_files: usize,
}

pub struct Bundle(ZipArchive<BufReader<File>>);

/// Enforces exact canonical casing on reserved MoonDrop bundle prefixes and metadata files
/// so alternate-case paths cannot slip past whitelists on case-insensitive NTFS filesystems.
fn ensure_canonical_reserved_path(raw: &str) -> Result<()> {
    let lower = raw.to_ascii_lowercase();
    if lower == MANIFEST_FILE {
        ensure!(raw == MANIFEST_FILE, "安装包清单文件名大小写不规范：{raw}");
    }
    if lower == DEFAULTS_FILE {
        ensure!(
            raw == DEFAULTS_FILE,
            "安装包默认配置文件大小写不规范：{raw}"
        );
    }
    for (lower_prefix, canonical_prefix) in [
        ("runtime/", "runtime/"),
        ("runtime/capture/", "runtime/capture/"),
        ("runtime/media/", "runtime/media/"),
        ("third_party_licenses/", "THIRD_PARTY_LICENSES/"),
        ("drivers/", "drivers/"),
    ] {
        if lower.starts_with(lower_prefix) {
            ensure!(
                raw.starts_with(canonical_prefix),
                "安装包保留目录前缀大小写不规范：{raw}（期望 {canonical_prefix}）"
            );
        }
    }
    for (lower_dir, canonical_dir) in [
        ("runtime", "runtime"),
        ("runtime/capture", "runtime/capture"),
        ("runtime/media", "runtime/media"),
        ("third_party_licenses", "THIRD_PARTY_LICENSES"),
        ("drivers", "drivers"),
    ] {
        if lower == lower_dir {
            ensure!(
                raw == canonical_dir,
                "安装包保留目录大小写不规范：{raw}（期望 {canonical_dir}）"
            );
        }
    }
    Ok(())
}

pub fn validate_relative_bundle_path(raw: &str) -> Result<PathBuf> {
    ensure!(!raw.is_empty(), "安装包条目路径为空");
    ensure!(
        !raw.starts_with('/')
            && !raw.ends_with('/')
            && !raw.contains("//")
            && !raw.contains(['\\', ':', '\0'])
            && !raw.bytes().any(|b| b < 0x20),
        "安装包包含非法文件路径：{raw}"
    );
    ensure!(
        !contains_forbidden_filename(raw),
        "安装包包含禁止分发的旧版组件文件：{raw}"
    );
    ensure_canonical_reserved_path(raw)?;
    let path = Path::new(raw);
    ensure!(!path.is_absolute(), "安装包包含绝对路径：{raw}");
    let mut normalized = PathBuf::new();
    let mut count = 0usize;
    for comp in path.components() {
        match comp {
            Component::Normal(part) => {
                let segment = part.to_string_lossy();
                ensure!(
                    !segment.is_empty() && segment != "." && segment != "..",
                    "安装包包含非法路径段：{raw}"
                );
                normalized.push(part);
                count += 1;
            }
            _ => bail!("安装包包含路径穿越或非法前缀：{raw}"),
        }
    }
    ensure!(count > 0, "安装包路径无效：{raw}");
    Ok(normalized)
}

pub fn sha256_file_hex(path: &Path) -> Result<(u64, String)> {
    let mut file = File::open(path).with_context(|| format!("无法读取 {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total = total.checked_add(n as u64).context("文件体积溢出")?;
    }
    Ok((total, hex::encode(hasher.finalize())))
}

pub fn sha256_bytes_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn validate_sha256_hex(value: &str) -> Result<String> {
    ensure!(
        value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit()),
        "清单 SHA-256 格式无效：{value}"
    );
    Ok(value.to_ascii_lowercase())
}

fn ensure_not_reparse_point(path: &Path) -> Result<()> {
    if !path.try_exists()? {
        return Ok(());
    }
    let meta = fs::symlink_metadata(path)?;
    ensure!(
        !meta.file_type().is_symlink(),
        "暂存路径包含符号链接：{}",
        path.display()
    );
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        ensure!(
            meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0,
            "暂存路径包含重解析点：{}",
            path.display()
        );
    }
    Ok(())
}

pub fn verify_required_components(manifest: &ManifestV3, skip_capture: bool) -> Result<()> {
    let entry_set: HashSet<&str> = manifest.entries.iter().map(|e| e.path.as_str()).collect();

    for required in CORE_REQUIRED {
        ensure!(
            entry_set.contains(required),
            "安装包清单缺少核心文件：{required}"
        );
    }

    let media_allowed: HashSet<&str> = MEDIA_WHITELIST.into_iter().collect();
    for required in MEDIA_WHITELIST {
        ensure!(
            entry_set.contains(required),
            "安装包清单缺少媒体解码运行库：{required}"
        );
    }

    let capture_allowed: HashSet<&str> = CAPTURE_WHITELIST.into_iter().collect();
    if !skip_capture {
        for required in CAPTURE_WHITELIST {
            ensure!(
                entry_set.contains(required),
                "安装包清单缺少白标捕获组件文件：{required}"
            );
        }
    }

    let mut license_count = 0usize;
    let mut capture_count = 0usize;
    let mut media_count = 0usize;
    for entry in &manifest.entries {
        let p = entry.path.as_str();
        ensure_canonical_reserved_path(p)?;
        let lower = p.to_ascii_lowercase();
        if lower.starts_with("third_party_licenses/") {
            ensure!(
                p.starts_with("THIRD_PARTY_LICENSES/"),
                "安装包许可目录前缀大小写不规范：{p}"
            );
            license_count += 1;
        } else if lower.starts_with("runtime/capture/") {
            ensure!(
                p.starts_with("runtime/capture/") && capture_allowed.contains(p),
                "安装包包含白名单外的捕获引擎文件：{p}"
            );
            capture_count += 1;
        } else if lower.starts_with("runtime/media/") {
            ensure!(
                p.starts_with("runtime/media/") && media_allowed.contains(p),
                "安装包包含白名单外的媒体运行库文件：{p}"
            );
            media_count += 1;
        }
    }

    ensure!(
        license_count > 0,
        "安装包清单缺少 THIRD_PARTY_LICENSES/ 许可文件"
    );
    if let Some(declared_capture) = manifest.capture_file_count {
        ensure!(
            declared_capture == capture_count,
            "清单捕获文件计数不符：声明 {declared_capture}，实际 {capture_count}"
        );
    }
    if let Some(declared_media) = manifest.media_file_count {
        ensure!(
            declared_media == media_count,
            "清单媒体文件计数不符：声明 {declared_media}，实际 {media_count}"
        );
    }
    Ok(())
}

impl Bundle {
    pub fn open(path: &Path) -> Result<Self> {
        let file = File::open(path).with_context(|| format!("无法打开 {}", path.display()))?;
        let archive = ZipArchive::new(BufReader::new(file)).context("安装包损坏或缺少 ZIP 负载")?;
        ensure!(
            !archive.is_empty() && archive.len() <= MAX_MANIFEST_ENTRIES + 2,
            "安装包条目数量异常（{}）",
            archive.len()
        );
        Ok(Self(archive))
    }

    fn read_manifest_raw(&mut self) -> Result<(Vec<u8>, ManifestV3)> {
        let entry = self
            .0
            .by_name(MANIFEST_FILE)
            .context("安装包缺少 manifest.sha256.json")?;
        ensure!(
            entry.size() > 0 && entry.size() <= MAX_MANIFEST_JSON_BYTES,
            "manifest.sha256.json 大小异常"
        );
        let expected_size = entry.size();
        let mut raw = Vec::new();
        entry
            .take(MAX_MANIFEST_JSON_BYTES + 1)
            .read_to_end(&mut raw)?;
        ensure!(
            raw.len() as u64 == expected_size,
            "manifest.sha256.json 数据不完整"
        );
        let manifest: ManifestV3 =
            serde_json::from_slice(&raw).context("manifest.sha256.json 格式无效")?;
        self.validate_manifest_against_archive(&manifest)?;
        Ok((raw, manifest))
    }

    fn validate_manifest_against_archive(&mut self, manifest: &ManifestV3) -> Result<()> {
        ensure!(
            manifest.schema_version == MANIFEST_SCHEMA_VERSION,
            "不支持的清单版本：{}（期望 {}）",
            manifest.schema_version,
            MANIFEST_SCHEMA_VERSION
        );
        ensure!(
            manifest.product == MANIFEST_PRODUCT,
            "安装包产品标识不匹配：{}",
            manifest.product
        );
        ensure!(
            manifest.version == MANIFEST_VERSION,
            "安装包版本不匹配：{}（期望 {}）",
            manifest.version,
            MANIFEST_VERSION
        );
        ensure!(
            !manifest.entries.is_empty() && manifest.entries.len() <= MAX_MANIFEST_ENTRIES,
            "清单条目数量异常：{}",
            manifest.entries.len()
        );

        let mut seen_lower = HashSet::with_capacity(manifest.entries.len());
        let mut declared: HashMap<&str, &ManifestEntry> =
            HashMap::with_capacity(manifest.entries.len());
        let mut total_manifest_bytes = 0u64;

        for item in &manifest.entries {
            let lower = item.path.to_ascii_lowercase();
            ensure!(
                lower != MANIFEST_FILE,
                "清单不应自引用 manifest.sha256.json"
            );
            validate_relative_bundle_path(&item.path)?;
            ensure!(
                seen_lower.insert(lower),
                "清单存在重复或大小写冲突路径：{}",
                item.path
            );
            ensure!(
                item.size > 0 && item.size <= MAX_SINGLE_FILE_BYTES,
                "清单文件体积异常：{}（{} 字节）",
                item.path,
                item.size
            );
            total_manifest_bytes = total_manifest_bytes
                .checked_add(item.size)
                .filter(|&sum| sum <= MAX_TOTAL_BYTES)
                .context("清单声明总解压体积超过上限（2 GiB）")?;
            validate_sha256_hex(&item.sha256)?;
            declared.insert(item.path.as_str(), item);
        }

        let mut archive_seen_lower = HashSet::with_capacity(self.0.len());
        let mut found_in_archive = HashSet::with_capacity(manifest.entries.len());
        let mut archive_total_bytes = 0u64;

        for idx in 0..self.0.len() {
            let entry = self.0.by_index_raw(idx)?;
            let raw_name = entry.name().to_owned();
            let is_symlink = entry.is_symlink()
                || entry
                    .unix_mode()
                    .is_some_and(|mode| (mode & 0o170000) == 0o120000);
            ensure!(!is_symlink, "安装包包含禁止的符号链接条目：{raw_name}");

            if entry.is_dir() {
                let trimmed = raw_name.trim_end_matches('/');
                if !trimmed.is_empty() {
                    validate_relative_bundle_path(trimmed)?;
                }
                continue;
            }

            validate_relative_bundle_path(&raw_name)?;
            let lower = raw_name.to_ascii_lowercase();
            ensure!(
                archive_seen_lower.insert(lower),
                "安装包存在重复或大小写冲突条目：{raw_name}"
            );

            if raw_name == MANIFEST_FILE {
                continue;
            }

            let Some(spec) = declared.get(raw_name.as_str()) else {
                bail!("安装包包含未在 manifest.sha256.json 中声明的额外条目：{raw_name}");
            };
            ensure!(
                entry.size() == spec.size,
                "安装包条目大小与清单不一致：{raw_name}（压缩包 {}，清单 {}）",
                entry.size(),
                spec.size
            );
            archive_total_bytes = archive_total_bytes
                .checked_add(entry.size())
                .filter(|&sum| sum <= MAX_TOTAL_BYTES)
                .context("安装包总解压体积超过上限（2 GiB）")?;
            found_in_archive.insert(raw_name);
        }

        for item in &manifest.entries {
            ensure!(
                found_in_archive.contains(item.path.as_str()),
                "安装包缺少清单声明的文件：{}",
                item.path
            );
        }

        Ok(())
    }

    pub fn manifest(&mut self) -> Result<ManifestV3> {
        let (_, manifest) = self.read_manifest_raw()?;
        Ok(manifest)
    }

    pub fn defaults(&mut self) -> Result<BundleDefaults> {
        let entry = self
            .0
            .by_name(DEFAULTS_FILE)
            .context("缺少 bundle_defaults.json")?;
        ensure!(
            entry.size() > 0 && entry.size() <= MAX_DEFAULTS_JSON_BYTES,
            "安装配置大小异常"
        );
        let expected_size = entry.size();
        let mut buf = Vec::new();
        entry
            .take(MAX_DEFAULTS_JSON_BYTES + 1)
            .read_to_end(&mut buf)?;
        ensure!(buf.len() as u64 == expected_size, "安装配置数据不完整");
        let defaults: BundleDefaults = serde_json::from_slice(&buf).context("安装配置无效")?;
        ensure!(
            defaults.transfer_port != 0
                && defaults.mesh_port != 0
                && !defaults.coord_urls.is_empty(),
            "缺少协调服务器或传输端口"
        );
        ensure!(
            defaults
                .coord_cert_pins
                .iter()
                .all(|s| s.len() == 64 && s.bytes().all(|v| v.is_ascii_hexdigit())),
            "证书指纹无效"
        );
        Ok(defaults)
    }

    /// Extracts every file declared in `manifest.sha256.json`, verifying exact byte size and
    /// exact SHA-256 digest during streaming decompression, and writes `manifest.sha256.json`
    /// into `install_root`.
    pub fn stage(&mut self, stage_root: &Path, skip_capture: bool) -> Result<StagedBundle> {
        let (manifest_raw, manifest) = self.read_manifest_raw()?;
        verify_required_components(&manifest, skip_capture)?;
        let defaults = self.defaults()?;

        let install_root = stage_root.join("install");
        let drivers_root = stage_root.join("drivers");
        fs::create_dir_all(&install_root)?;

        let mut remaining_budget = MAX_TOTAL_BYTES;
        let mut driver_files = Vec::new();
        let mut verified_files = 0usize;

        for spec in &manifest.entries {
            let rel = validate_relative_bundle_path(&spec.path)?;
            let expected_hash = validate_sha256_hex(&spec.sha256)?;
            let mut entry = self
                .0
                .by_name(&spec.path)
                .with_context(|| format!("安装包缺少 {}", spec.path))?;

            let dest_opt = if spec.path == DEFAULTS_FILE
                || (skip_capture && spec.path.starts_with("runtime/capture/"))
            {
                None
            } else if let Some(sub) = spec.path.strip_prefix("drivers/") {
                let sub_rel = validate_relative_bundle_path(sub)?;
                let target = drivers_root.join(sub_rel);
                if let Some(parent) = target.parent() {
                    fs::create_dir_all(parent)?;
                    ensure_not_reparse_point(parent)?;
                }
                driver_files.push(target.clone());
                Some(target)
            } else {
                let target = install_root.join(&rel);
                if let Some(parent) = target.parent() {
                    fs::create_dir_all(parent)?;
                    ensure_not_reparse_point(parent)?;
                }
                Some(target)
            };

            let mut out_file = match &dest_opt {
                Some(path) => Some(
                    File::create_new(path)
                        .with_context(|| format!("创建暂存文件失败：{}", path.display()))?,
                ),
                None => None,
            };

            let read_cap = spec.size.min(remaining_budget).saturating_add(1);
            let mut reader = entry.by_ref().take(read_cap);
            let mut hasher = Sha256::new();
            let mut buf = [0u8; 64 * 1024];
            let mut written = 0u64;
            loop {
                let n = reader
                    .read(&mut buf)
                    .with_context(|| format!("解压 {} 失败", spec.path))?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
                if let Some(file) = out_file.as_mut() {
                    file.write_all(&buf[..n])?;
                }
                written = written.checked_add(n as u64).context("解压字节计数溢出")?;
                ensure!(
                    written <= spec.size,
                    "{} 实际解压体积超过清单声明（>{} 字节）",
                    spec.path,
                    spec.size
                );
            }
            if let Some(mut file) = out_file {
                file.flush()?;
            }
            ensure!(
                written == spec.size,
                "{} 数据不完整（期望 {} 字节，实际 {} 字节）",
                spec.path,
                spec.size,
                written
            );
            remaining_budget = remaining_budget
                .checked_sub(written)
                .context("安装包总解压体积超过上限（2 GiB）")?;

            let actual_hash = hex::encode(hasher.finalize());
            ensure!(
                actual_hash == expected_hash,
                "{} SHA-256 校验失败（期望 {}，实际 {}）",
                spec.path,
                expected_hash,
                actual_hash
            );
            verified_files += 1;
        }

        // Persist the verified manifest alongside staged install files.
        fs::write(install_root.join(MANIFEST_FILE), &manifest_raw)?;

        let staged = StagedBundle {
            manifest,
            defaults,
            install_root,
            drivers_root,
            driver_files,
            verified_files,
        };
        verify_staged_tree(&staged, skip_capture)?;
        Ok(staged)
    }
}

/// Independent on-disk post-stage verification: confirms every staged file in `install_root`
/// and `drivers_root` matches `manifest.sha256.json` exact byte size and SHA-256 digest.
pub fn verify_staged_tree(staged: &StagedBundle, skip_capture: bool) -> Result<()> {
    verify_required_components(&staged.manifest, skip_capture)?;
    for spec in &staged.manifest.entries {
        ensure_canonical_reserved_path(&spec.path)?;
        let lower = spec.path.to_ascii_lowercase();
        if lower == DEFAULTS_FILE {
            continue;
        }
        if skip_capture && lower.starts_with("runtime/capture/") {
            let skipped = staged
                .install_root
                .join(validate_relative_bundle_path(&spec.path)?);
            ensure!(
                !skipped.exists(),
                "已启用跳过捕获但仍存在暂存文件：{}",
                spec.path
            );
            continue;
        }
        let path = if let Some(sub) = spec.path.strip_prefix("drivers/") {
            let sub_rel = validate_relative_bundle_path(sub)?;
            let exact = staged.drivers_root.join(&sub_rel);
            ensure!(
                staged.driver_files.iter().any(|p| p == &exact),
                "暂存驱动文件缺失：{}",
                spec.path
            );
            exact
        } else {
            staged
                .install_root
                .join(validate_relative_bundle_path(&spec.path)?)
        };
        ensure_not_reparse_point(&path)?;
        ensure!(path.is_file(), "暂存文件缺失：{}", spec.path);
        let (size, actual_hash) = sha256_file_hex(&path)?;
        let expected_hash = validate_sha256_hex(&spec.sha256)?;
        ensure!(size == spec.size, "磁盘暂存文件大小校验失败：{}", spec.path);
        ensure!(
            actual_hash == expected_hash,
            "磁盘暂存文件 SHA-256 校验失败：{}",
            spec.path
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn whitelists_match_expected_v3_counts() {
        assert_eq!(CAPTURE_WHITELIST.len(), 36);
        assert_eq!(MEDIA_WHITELIST.len(), 3);
        assert_eq!(CORE_REQUIRED.len(), 3);
        let mut unique = HashSet::new();
        for path in CAPTURE_WHITELIST
            .into_iter()
            .chain(MEDIA_WHITELIST)
            .chain(CORE_REQUIRED)
        {
            assert!(validate_relative_bundle_path(path).is_ok(), "{path}");
            assert!(
                unique.insert(path.to_ascii_lowercase()),
                "duplicate whitelist entry: {path}"
            );
        }
    }

    #[test]
    fn clean_v3_paths_pass_forbidden_filename_check() {
        for path in [
            "MoonDrop.exe",
            "uninstall-moondrop.ps1",
            "MoonDrop.Common.ps1",
            "wintun.dll",
            "runtime/capture/moondrop-capture.exe",
            "runtime/media/avcodec-63.dll",
            "runtime/media/avutil-61.dll",
            "runtime/media/swresample-7.dll",
            "THIRD_PARTY_LICENSES/GPL-3.0-ONLY.txt",
            "drivers/ViGEmBus-1.22.0.exe",
        ] {
            assert!(!contains_forbidden_filename(path), "{path}");
            assert!(!contains_forbidden_brand_token(path), "{path}");
        }
    }
}
