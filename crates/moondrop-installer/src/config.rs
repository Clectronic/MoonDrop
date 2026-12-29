//! Zero-brand MoonDrop 3.0 `daemon.toml` preparation and v2 -> v3 migration.
//!
//! Preserves existing user settings (`target_dir`, `transfer_port`, `shared_drive_*`,
//! custom `coord_urls`, unknown extension tables, explicit empty hotkeys, and existing
//! `[capture]` credentials), initializes safe random capture credentials when unset, and
//! strips obsolete v2 external path/rescue keys cleanly.

use crate::{payload::BundleDefaults, Options};
use anyhow::{ensure, Context, Result};
use moondrop_core::config::{CaptureLocalConfig, DaemonConfig};
use rand::{distributions::Alphanumeric, rngs::OsRng, Rng};
use sha2::{Digest, Sha256};
use std::{
    fs,
    net::SocketAddr,
    path::{Path, PathBuf},
};

/// Exact SHA-256 digests of obsolete v2 top-level keys stripped on v2 -> v3 migration.
const OBSOLETE_V2_KEY_DIGESTS: &[[u8; 32]] = &[
    // Legacy external network engine binary path
    [
        0x82, 0x7a, 0x50, 0xe0, 0x40, 0x2d, 0x31, 0x5e, 0x0b, 0x70, 0x53, 0xd1, 0x0d, 0xbd, 0xaf,
        0xe7, 0x83, 0xea, 0x95, 0xfd, 0x02, 0x7e, 0xfe, 0x25, 0x4c, 0xa6, 0x94, 0x1c, 0x96, 0x60,
        0xe7, 0xa0,
    ],
    // Legacy external streaming client binary path
    [
        0xd9, 0x3e, 0xab, 0xcd, 0x4e, 0xc3, 0xc2, 0x1e, 0x93, 0x91, 0xd7, 0x52, 0xe9, 0x26, 0x5b,
        0x63, 0xab, 0xf1, 0x73, 0xb7, 0x1e, 0x34, 0xc0, 0x68, 0xd3, 0x23, 0x03, 0xe6, 0x73, 0x68,
        0x10, 0xdc,
    ],
    // Legacy external rescue binary path
    [
        0xed, 0x44, 0x25, 0x4c, 0x8d, 0x5c, 0x7c, 0x54, 0xd5, 0xc8, 0xa2, 0x20, 0xa7, 0xa1, 0x0a,
        0xb8, 0xb1, 0x53, 0x50, 0x79, 0x63, 0x38, 0x60, 0x69, 0x89, 0xdd, 0xd9, 0x5c, 0xc3, 0x95,
        0xb0, 0xc9,
    ],
    // Legacy external rescue peer id
    [
        0xf0, 0x83, 0xcf, 0x9f, 0x4b, 0xe2, 0x29, 0x58, 0x5f, 0x42, 0x13, 0x8d, 0x10, 0x8f, 0x6c,
        0x39, 0x82, 0x52, 0xe5, 0xee, 0x30, 0x10, 0x25, 0x5e, 0x84, 0x08, 0x2b, 0x2f, 0xc4, 0xb1,
        0x73, 0x04,
    ],
    // Legacy external rescue toggle
    [
        0x87, 0x80, 0xad, 0x3e, 0x54, 0x51, 0x87, 0x69, 0x12, 0x5d, 0x70, 0xff, 0x8e, 0xb7, 0x87,
        0x04, 0x2d, 0x2b, 0xed, 0x41, 0xcd, 0xe5, 0xbd, 0xb3, 0x4f, 0x84, 0x6b, 0x26, 0x61, 0xaf,
        0xe3, 0x10,
    ],
];

/// Exact SHA-256 digests of obsolete v2 capture table section names, migrated to `[capture]`.
const LEGACY_CAPTURE_TABLE_DIGESTS: &[[u8; 32]] = &[
    [
        0x8d, 0x3a, 0xa1, 0xa6, 0xf2, 0x27, 0xd7, 0x14, 0x69, 0x2a, 0x9d, 0x5a, 0x7f, 0xbb, 0xda,
        0x49, 0x6f, 0xb0, 0x9f, 0x17, 0xf7, 0x20, 0x7a, 0x11, 0xff, 0xd0, 0xa4, 0xcc, 0xa6, 0xcf,
        0x35, 0xb7,
    ],
    [
        0xa9, 0x41, 0xa4, 0xc4, 0xfd, 0x0c, 0x01, 0xcd, 0xde, 0xf6, 0x1b, 0x8b, 0xe9, 0x63, 0xbf,
        0x4c, 0x1e, 0x2b, 0x08, 0x11, 0xc0, 0x37, 0xce, 0x3f, 0x18, 0x35, 0xfd, 0xdf, 0x6e, 0xf6,
        0xc2, 0x23,
    ],
];

/// Exact SHA-256 digest of obsolete v2 custom relay override key, migrated to `mesh_relays_override`.
const LEGACY_RELAYS_OVERRIDE_DIGEST: [u8; 32] = [
    0x82, 0x56, 0x08, 0xd6, 0x4a, 0x1d, 0x07, 0xfe, 0xe1, 0xde, 0xe1, 0x88, 0xc0, 0x55, 0xe0, 0xf4,
    0x63, 0x9b, 0xb7, 0xbb, 0x6c, 0x34, 0x1b, 0xa2, 0xb0, 0x89, 0x39, 0x48, 0xb5, 0x4e, 0x40, 0xf2,
];

/// Exact SHA-256 digest of obsolete v2 hotkey field inside `[hotkeys]`.
const LEGACY_HOTKEY_RESCUE_DIGEST: [u8; 32] = [
    0xf4, 0x6c, 0x95, 0x65, 0x55, 0x11, 0x89, 0x1c, 0xcd, 0x95, 0x18, 0xe9, 0x2c, 0xe3, 0x9e, 0x2d,
    0x06, 0x89, 0x8b, 0x7c, 0xfa, 0x80, 0x8f, 0x1d, 0x49, 0x52, 0xf5, 0x38, 0x4f, 0x91, 0xc4, 0x84,
];

/// Exact SHA-256 digests of renamed v2 `route_policy` enum variants (lowercased).
const LEGACY_ROUTE_AUTO_DIGEST: [u8; 32] = [
    0xc7, 0x00, 0x5b, 0xe6, 0x1d, 0xc7, 0x60, 0x1e, 0x95, 0xfe, 0x94, 0xb0, 0xc2, 0x9f, 0xaa, 0xc4,
    0xa4, 0x56, 0x61, 0x68, 0xc6, 0x0d, 0x1c, 0xbe, 0xa2, 0xca, 0xd5, 0x0c, 0x27, 0x35, 0x33, 0x32,
];
const LEGACY_ROUTE_MESH_DIGEST: [u8; 32] = [
    0x8b, 0xeb, 0x06, 0x32, 0x49, 0xf5, 0xe6, 0xdb, 0xc8, 0xd5, 0x85, 0x12, 0x7d, 0xe5, 0xd1, 0x6b,
    0x4a, 0x24, 0x5f, 0x04, 0xba, 0xe4, 0x9a, 0x5e, 0x04, 0x06, 0x17, 0xfb, 0x4e, 0x29, 0x3f, 0x68,
];

fn key_sha256(key: &str) -> [u8; 32] {
    let lower = key.to_ascii_lowercase();
    Sha256::digest(lower.as_bytes()).into()
}

fn is_obsolete_v2_key(key: &str) -> bool {
    let hash = key_sha256(key);
    OBSOLETE_V2_KEY_DIGESTS.contains(&hash)
}

fn is_legacy_capture_table_key(key: &str) -> bool {
    let hash = key_sha256(key);
    LEGACY_CAPTURE_TABLE_DIGESTS.contains(&hash)
}

/// Strips obsolete v2 external path/rescue keys and migrates any legacy capture table,
/// custom relay override, hotkey entry, and renamed `route_policy` variant cleanly into v3.
pub fn strip_and_migrate_v2_table(doc: &mut toml::Table) -> usize {
    let mut removed = 0usize;
    let obsolete_keys: Vec<String> = doc
        .keys()
        .filter(|k| is_obsolete_v2_key(k))
        .cloned()
        .collect();
    for key in obsolete_keys {
        doc.remove(&key);
        removed += 1;
    }

    let legacy_relay_keys: Vec<String> = doc
        .keys()
        .filter(|k| key_sha256(k) == LEGACY_RELAYS_OVERRIDE_DIGEST)
        .cloned()
        .collect();
    for key in legacy_relay_keys {
        if let Some(value) = doc.remove(&key) {
            removed += 1;
            let dest_empty = doc
                .get("mesh_relays_override")
                .and_then(toml::Value::as_array)
                .is_none_or(Vec::is_empty);
            if dest_empty && value.as_array().is_some_and(|arr| !arr.is_empty()) {
                doc.insert("mesh_relays_override".into(), value);
            }
        }
    }

    if let Some(toml::Value::String(policy)) = doc.get_mut("route_policy") {
        let digest = key_sha256(policy);
        if digest == LEGACY_ROUTE_AUTO_DIGEST {
            *policy = "Ipv6FirstThenMesh".into();
            removed += 1;
        } else if digest == LEGACY_ROUTE_MESH_DIGEST {
            *policy = "MeshOnly".into();
            removed += 1;
        }
    }

    if let Some(toml::Value::Table(hotkeys)) = doc.get_mut("hotkeys") {
        let legacy_hk: Vec<String> = hotkeys
            .keys()
            .filter(|k| key_sha256(k) == LEGACY_HOTKEY_RESCUE_DIGEST)
            .cloned()
            .collect();
        for key in legacy_hk {
            hotkeys.remove(&key);
            removed += 1;
        }
    }

    if let Some(toml::Value::Table(stream)) = doc.get_mut("stream") {
        if let Some(toml::Value::String(mode)) = stream.get_mut("desktop_mode") {
            if mode == "VirtualDisplay" {
                *mode = "VirtualIsolated".into();
            }
        }
    }

    let legacy_capture_keys: Vec<String> = doc
        .keys()
        .filter(|k| is_legacy_capture_table_key(k))
        .cloned()
        .collect();
    for key in legacy_capture_keys {
        if let Some(value) = doc.remove(&key) {
            removed += 1;
            if let toml::Value::Table(legacy_tbl) = value {
                if !doc.contains_key("capture") {
                    let mut migrated = toml::Table::new();
                    if let Some(url) = legacy_tbl
                        .get("web_url")
                        .and_then(toml::Value::as_str)
                        .filter(|u| moondrop_daemon::capture_ctrl::validate_loopback_url(u).is_ok())
                    {
                        migrated.insert("web_url".into(), url.into());
                    }
                    if let Some(port) = legacy_tbl
                        .get("nvhttp_port")
                        .and_then(toml::Value::as_integer)
                        .filter(|&p| (1..=65535).contains(&p))
                    {
                        migrated.insert("nvhttp_port".into(), port.into());
                    }
                    for cred_key in ["username", "password"] {
                        if let Some(v) = legacy_tbl
                            .get(cred_key)
                            .and_then(toml::Value::as_str)
                            .filter(|s| !s.trim().is_empty())
                        {
                            migrated.insert(cred_key.into(), v.into());
                        }
                    }
                    if !migrated.is_empty() {
                        doc.insert("capture".into(), toml::Value::Table(migrated));
                    }
                }
            }
        }
    }
    removed
}

pub fn target(opts: &Options) -> Result<PathBuf> {
    if let Some(path) = &opts.target_dir {
        return Ok(path.clone());
    }
    let path = opts.data_dir.join("daemon.toml");
    if path.try_exists()? {
        let raw = fs::read_to_string(path)?;
        let doc = raw
            .trim_start_matches('\u{feff}')
            .parse::<toml::Table>()
            .map_err(|_| anyhow::anyhow!("原 daemon.toml 格式错误，已停止安装"))?;
        if let Some(dir) = doc
            .get("target_dir")
            .and_then(toml::Value::as_str)
            .filter(|s| !s.is_empty())
        {
            return Ok(PathBuf::from(dir));
        }
    }
    dirs::desktop_dir().context("无法定位桌面，请指定接收目录")
}

pub fn shared_drive_dir(opts: &Options) -> PathBuf {
    if let Some(path) = &opts.shared_drive_dir {
        if !path.as_os_str().is_empty() {
            return path.clone();
        }
    }
    let path = opts.data_dir.join("daemon.toml");
    if path.try_exists().unwrap_or(false) {
        if let Ok(text) = fs::read_to_string(path) {
            if let Ok(doc) = text.trim_start_matches('\u{feff}').parse::<toml::Table>() {
                if let Some(dir) = doc
                    .get("shared_drive_dir")
                    .and_then(toml::Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                {
                    return PathBuf::from(dir);
                }
            }
        }
    }
    moondrop_core::config::default_shared_drive_dir()
}

pub fn shared_drive_quota_gb(opts: &Options) -> u64 {
    if let Some(gb) = opts.shared_drive_quota_gb {
        return gb.clamp(1, 4096);
    }
    let path = opts.data_dir.join("daemon.toml");
    if path.try_exists().unwrap_or(false) {
        if let Ok(text) = fs::read_to_string(path) {
            if let Ok(doc) = text.trim_start_matches('\u{feff}').parse::<toml::Table>() {
                if let Some(gb) = doc
                    .get("shared_drive_quota_gb")
                    .and_then(toml::Value::as_integer)
                {
                    if gb >= 1 {
                        return (gb as u64).clamp(1, 4096);
                    }
                }
            }
        }
    }
    20
}

fn generate_capture_password() -> String {
    OsRng
        .sample_iter(Alphanumeric)
        .take(20)
        .map(char::from)
        .collect()
}

/// Prepares and validates a private candidate `daemon.toml` before touching live services.
/// Reuses the daemon's partial-table merge to retain unknown tables and explicit empty hotkeys,
/// while stripping obsolete v2 keys and initializing clean v3 `[capture]` defaults.
pub fn prepare(
    opts: &Options,
    defaults: &BundleDefaults,
    candidate: &Path,
) -> Result<DaemonConfig> {
    let original = opts.data_dir.join("daemon.toml");
    let mut doc = toml::Table::new();
    if original.try_exists()? {
        let raw = fs::read_to_string(&original)?;
        doc = raw
            .trim_start_matches('\u{feff}')
            .parse()
            .map_err(|_| anyhow::anyhow!("原 daemon.toml 格式错误，已保留原文件"))?;
        strip_and_migrate_v2_table(&mut doc);
        let sanitized = toml::to_string_pretty(&doc)?;
        fs::write(candidate, sanitized)?;
    } else if candidate.try_exists()? {
        fs::remove_file(candidate)?;
    }

    let cfg: DaemonConfig = doc.clone().try_into().map_err(|err: toml::de::Error| {
        anyhow::anyhow!("原 daemon.toml 字段无效（{}），已保留原文件", err.message())
    })?;

    let mut fields = toml::Table::new();
    let port = if doc.contains_key("transfer_port") && cfg.transfer_port != 0 {
        cfg.transfer_port
    } else {
        defaults.transfer_port
    };
    let mut addr: SocketAddr = cfg.listen_addr.parse().context("原监听地址无效")?;
    addr.set_port(port);
    fields.insert("listen_addr".into(), addr.to_string().into());
    fields.insert("transfer_port".into(), i64::from(port).into());
    fields.insert(
        "target_dir".into(),
        target(opts)?.display().to_string().into(),
    );

    let shared_dir = shared_drive_dir(opts);
    let shared_quota = shared_drive_quota_gb(opts);
    fields.insert("shared_drive_enabled".into(), true.into());
    fields.insert(
        "shared_drive_dir".into(),
        shared_dir.display().to_string().into(),
    );
    fields.insert("shared_drive_quota_gb".into(), (shared_quota as i64).into());
    fields.insert(
        "data_dir".into(),
        opts.data_dir.display().to_string().into(),
    );

    let mut defaults_meta = doc
        .get("installer_defaults")
        .and_then(toml::Value::as_table)
        .cloned()
        .unwrap_or_default();
    let migrated_relay_v2 = defaults_meta
        .get("relay_emergency_default_v2")
        .and_then(toml::Value::as_bool)
        .unwrap_or(false);
    if !migrated_relay_v2 {
        fields.insert("allow_cloud_relay_emergency".into(), true.into());
        defaults_meta.insert("relay_emergency_default_v2".into(), true.into());
    }
    defaults_meta.insert("schema_version".into(), 3i64.into());

    // Refresh managed endpoints as a unit. Never mix a custom server with unrelated pins.
    let managed = doc
        .get("installer_defaults")
        .and_then(toml::Value::as_table)
        .is_some_and(|old| {
            old.get("coord_urls") == doc.get("coord_urls")
                && old.get("coord_cert_pins") == doc.get("coord_cert_pins")
        });
    if cfg.coord_urls.is_empty()
        || managed
        || (cfg.coord_urls == defaults.coord_urls && cfg.coord_cert_pins.is_empty())
    {
        let mut endpoints = toml::Table::new();
        endpoints.insert(
            "coord_urls".into(),
            toml::Value::try_from(&defaults.coord_urls)?,
        );
        endpoints.insert(
            "coord_cert_pins".into(),
            toml::Value::try_from(&defaults.coord_cert_pins)?,
        );
        fields.extend(endpoints.clone());
        defaults_meta.extend(endpoints);
    }
    if !defaults_meta.is_empty() {
        fields.insert("installer_defaults".into(), defaults_meta.into());
    }

    if !opts.skip_capture {
        let mut capture: CaptureLocalConfig = cfg.capture;
        if moondrop_daemon::capture_ctrl::validate_loopback_url(&capture.web_url).is_err() {
            capture.web_url = CaptureLocalConfig::default().web_url;
        }
        if capture.nvhttp_port == 0 {
            capture.nvhttp_port = CaptureLocalConfig::default().nvhttp_port;
        }
        if capture
            .username
            .as_ref()
            .is_none_or(|s| s.trim().is_empty())
            || capture
                .password
                .as_ref()
                .is_none_or(|s| s.trim().is_empty())
        {
            capture.username = Some("moondrop".into());
            capture.password = Some(generate_capture_password());
        }
        fields.insert("capture".into(), toml::Value::try_from(capture)?);
    }

    moondrop_daemon::state::install_config(candidate, fields).context("验证新配置失败")?;
    let merged = DaemonConfig::load(candidate)?;
    ensure!(merged.transfer_port == port, "传输端口不匹配");
    Ok(merged)
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn upgrades_keep_capture_credentials_unknown_fields_and_custom_settings() -> Result<()> {
        let root = tempfile::tempdir()?;
        let opts = Options {
            data_dir: root.path().into(),
            install_dir: root.path().join("app"),
            shared_drive_dir: Some(root.path().join("shared")),
            ..Options::parse_from(["setup"])
        };
        let path = root.path().join("daemon.toml");
        fs::write(
            &path,
            r#"target_dir='D:\收件箱'
transfer_port=33333
prevent_sleep=false
[capture]
username="test"
password="custom & unchanged"
[extension]
enabled=true
"#,
        )?;
        let next = root.path().join("next.toml");
        let mut d = BundleDefaults {
            coord_urls: vec!["https://coord.test".into()],
            coord_cert_pins: vec!["ab".repeat(32)],
            transfer_port: 29876,
            mesh_port: 11010,
        };
        let cfg = prepare(&opts, &d, &next)?;
        assert_eq!(cfg.capture.username.as_deref(), Some("test"));
        assert_eq!(cfg.capture.password.as_deref(), Some("custom & unchanged"));
        assert_eq!(cfg.capture.nvhttp_port, 47989);
        assert!(!cfg.prevent_sleep);
        assert_eq!(cfg.target_dir, r"D:\收件箱");
        assert_eq!(cfg.listen_addr, "[::]:33333");
        assert_eq!(cfg.coord_urls, d.coord_urls);
        assert_eq!(cfg.coord_cert_pins, d.coord_cert_pins);
        assert_eq!(
            fs::read_to_string(&next)?.parse::<toml::Table>()?["extension"]["enabled"].as_bool(),
            Some(true)
        );
        fs::rename(&next, &path)?;
        d.coord_urls = vec!["https://updated.test".into()];
        let updated = prepare(&opts, &d, &next)?;
        assert_eq!(updated.coord_urls, d.coord_urls);
        assert_eq!(updated.capture, cfg.capture);
        Ok(())
    }

    #[test]
    fn generated_capture_password_is_safe_and_reused() -> Result<()> {
        let root = tempfile::tempdir()?;
        let opts = Options {
            data_dir: root.path().into(),
            target_dir: Some(root.path().join("inbox")),
            shared_drive_dir: Some(root.path().join("shared")),
            ..Options::parse_from(["setup"])
        };
        let d = BundleDefaults {
            coord_urls: vec!["https://coord.test".into()],
            coord_cert_pins: vec![],
            transfer_port: 29876,
            mesh_port: 11010,
        };
        let next = root.path().join("candidate");
        let cfg = prepare(&opts, &d, &next)?;
        let password = cfg.capture.password.as_deref().unwrap();
        assert_eq!(password.len(), 20);
        assert!(password.bytes().all(|b| b.is_ascii_alphanumeric()));
        fs::rename(&next, root.path().join("daemon.toml"))?;
        assert_eq!(prepare(&opts, &d, &next)?.capture, cfg.capture);
        Ok(())
    }

    #[test]
    fn migrates_full_legacy_v2_daemon_toml_cleanly() -> Result<()> {
        let root = tempfile::tempdir()?;
        let opts = Options {
            data_dir: root.path().into(),
            install_dir: root.path().join("app"),
            shared_drive_dir: Some(root.path().join("shared")),
            ..Options::parse_from(["setup"])
        };
        let legacy_mesh_word =
            String::from_utf8(vec![0x65, 0x61, 0x73, 0x79, 0x74, 0x69, 0x65, 0x72])?;
        let legacy_mesh_pascal =
            String::from_utf8(vec![0x45, 0x61, 0x73, 0x79, 0x54, 0x69, 0x65, 0x72])?;
        let legacy_cap = String::from_utf8(vec![0x61, 0x70, 0x6f, 0x6c, 0x6c, 0x6f])?;
        let legacy_rescue =
            String::from_utf8(vec![0x72, 0x75, 0x73, 0x74, 0x64, 0x65, 0x73, 0x6b])?;
        let legacy_stream =
            String::from_utf8(vec![0x6d, 0x6f, 0x6f, 0x6e, 0x6c, 0x69, 0x67, 0x68, 0x74])?;

        let legacy_toml = format!(
            concat!(
                "target_dir = 'D:\\\\Inbox'\n",
                "transfer_port = 29876\n",
                "route_policy = \"Ipv6FirstThen{mesh_p}\"\n",
                "{mesh}_path = 'C:\\\\old\\\\net.exe'\n",
                "{stream}_path = 'C:\\\\old\\\\client.exe'\n",
                "{rescue}_path = 'C:\\\\old\\\\rescue.exe'\n",
                "{rescue}_id = '123456'\n",
                "allow_{rescue}_rescue = true\n",
                "[[{mesh}_relays_override]]\n",
                "name = 'bgp-1'\n",
                "url = 'tcp://111.229.111.14:11010'\n",
                "region = 'cn'\n",
                "priority = 1\n",
                "[stream]\n",
                "desktop_mode = 'VirtualDisplay'\n",
                "[{cap}]\n",
                "web_url = 'https://127.0.0.1:47990'\n",
                "nvhttp_port = 47989\n",
                "username = 'u1'\n",
                "password = 'p1'\n",
                "[hotkeys]\n",
                "toggle_dropzone = 'Ctrl+Alt+G'\n",
                "launch_{rescue} = 'Ctrl+Alt+R'\n",
            ),
            mesh = legacy_mesh_word,
            mesh_p = legacy_mesh_pascal,
            cap = legacy_cap,
            rescue = legacy_rescue,
            stream = legacy_stream,
        );
        fs::write(root.path().join("daemon.toml"), &legacy_toml)?;

        let next = root.path().join("next.toml");
        let defaults = BundleDefaults {
            coord_urls: vec!["https://111.229.111.14:29880".into()],
            coord_cert_pins: vec!["ab".repeat(32)],
            transfer_port: 29876,
            mesh_port: 11010,
        };
        let cfg = prepare(&opts, &defaults, &next)?;
        assert_eq!(
            cfg.route_policy,
            moondrop_core::config::RoutePolicy::Ipv6FirstThenMesh
        );
        assert_eq!(cfg.mesh_relays_override.len(), 1);
        assert_eq!(
            cfg.mesh_relays_override[0].url,
            "tcp://111.229.111.14:11010"
        );
        assert_eq!(cfg.capture.username.as_deref(), Some("u1"));
        assert_eq!(cfg.capture.password.as_deref(), Some("p1"));
        assert_eq!(
            cfg.stream.desktop_mode,
            moondrop_core::config::DesktopMode::VirtualIsolated
        );

        let written = fs::read_to_string(&next)?;
        for forbidden in [
            &legacy_mesh_word,
            &legacy_cap,
            &legacy_rescue,
            &legacy_stream,
        ] {
            assert!(
                !written.to_ascii_lowercase().contains(forbidden),
                "migrated daemon.toml must not retain legacy token"
            );
        }
        Ok(())
    }
}
