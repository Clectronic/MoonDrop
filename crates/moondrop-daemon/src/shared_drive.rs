//! Safe quota-enforced shared drive filesystem for fast peer browsing & transfers.
use anyhow::{bail, ensure, Context, Result};
use moondrop_core::{
    config::DaemonConfig,
    path_guard::validate_single_name,
    protocol::{SharedDriveEntry, SharedDriveInfo, SharedDriveListResponse},
};
use std::{
    fs::{self, OpenOptions},
    path::{Path, PathBuf},
    time::UNIX_EPOCH,
};

pub const MIN_QUOTA_GB: u64 = 1;
pub const MAX_QUOTA_GB: u64 = 4096;
const GIB: u64 = 1024 * 1024 * 1024;
const MAX_WALK_DEPTH: usize = 32;

pub fn quota_bytes(cfg: &DaemonConfig) -> u64 {
    cfg.shared_drive_quota_gb
        .clamp(MIN_QUOTA_GB, MAX_QUOTA_GB)
        .saturating_mul(GIB)
}

fn is_reparse_or_symlink(meta: &fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return true;
        }
    }
    false
}

pub fn ensure_root(cfg: &DaemonConfig) -> Result<PathBuf> {
    ensure!(cfg.shared_drive_enabled, "对端未启用共享盘");
    let raw = cfg.shared_drive_dir.trim();
    ensure!(!raw.is_empty(), "未配置共享盘目录");
    let root = PathBuf::from(raw);
    fs::create_dir_all(&root).with_context(|| format!("无法创建共享盘目录 {}", root.display()))?;
    let meta = fs::symlink_metadata(&root)?;
    ensure!(
        meta.is_dir() && !is_reparse_or_symlink(&meta),
        "共享盘根目录无效或包含符号链接"
    );
    Ok(root)
}

pub fn resolve_shared_path(root: &Path, rel: &str) -> Result<(String, PathBuf)> {
    let normalized = rel.trim().replace('\\', "/");
    let trimmed = normalized.trim_matches('/');
    if trimmed.is_empty() {
        return Ok((String::new(), root.to_path_buf()));
    }
    let mut parts = Vec::new();
    let mut full = root.to_path_buf();
    for segment in trimmed.split('/') {
        ensure!(
            !segment.is_empty() && segment != "." && segment != "..",
            "非法共享盘路径"
        );
        validate_single_name(segment)?;
        full.push(segment);
        if let Ok(meta) = fs::symlink_metadata(&full) {
            ensure!(!is_reparse_or_symlink(&meta), "禁止访问符号链接或重解析点");
        }
        parts.push(segment);
    }
    Ok((parts.join("/"), full))
}

fn walk_size(dir: &Path, depth: usize) -> u64 {
    if depth > MAX_WALK_DEPTH {
        return 0;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    let mut total = 0u64;
    for entry in entries.flatten() {
        let Ok(meta) = fs::symlink_metadata(entry.path()) else {
            continue;
        };
        if is_reparse_or_symlink(&meta) {
            continue;
        }
        if meta.is_dir() {
            total = total.saturating_add(walk_size(&entry.path(), depth + 1));
        } else if meta.is_file() {
            total = total.saturating_add(meta.len());
        }
    }
    total
}

pub fn used_bytes(cfg: &DaemonConfig) -> u64 {
    let raw = cfg.shared_drive_dir.trim();
    if raw.is_empty() {
        return 0;
    }
    let root = Path::new(raw);
    if !root.is_dir() {
        return 0;
    }
    walk_size(root, 0)
}

pub fn info(cfg: &DaemonConfig, quic_port: Option<u16>) -> SharedDriveInfo {
    let quota = quota_bytes(cfg);
    let used = if cfg.shared_drive_enabled {
        let _ = fs::create_dir_all(cfg.shared_drive_dir.trim());
        used_bytes(cfg)
    } else {
        0
    };
    let free = quota.saturating_sub(used);
    SharedDriveInfo {
        enabled: cfg.shared_drive_enabled,
        root_dir: cfg.shared_drive_dir.clone(),
        quota_bytes: quota,
        used_bytes: used,
        free_bytes: free,
        quic_available: quic_port.is_some(),
        quic_port,
        protocol_hint: if quic_port.is_some() {
            "QUIC UDP (BBR · 4流并发)".into()
        } else {
            "HTTP/2 TLS1.3 (并发)".into()
        },
    }
}

pub fn list(
    cfg: &DaemonConfig,
    rel: &str,
    quic_port: Option<u16>,
) -> Result<SharedDriveListResponse> {
    let root = ensure_root(cfg)?;
    let (norm, target) = resolve_shared_path(&root, rel)?;
    ensure!(target.is_dir(), "共享盘目录不存在");
    let mut entries = Vec::new();
    for item in fs::read_dir(&target)? {
        let item = item?;
        let path = item.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if is_reparse_or_symlink(&meta) {
            continue;
        }
        let name = item.file_name().to_string_lossy().into_owned();
        if name.starts_with(".moondrop-part-") {
            continue;
        }
        let rel_path = if norm.is_empty() {
            name.clone()
        } else {
            format!("{norm}/{name}")
        };
        let modified_at = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        entries.push(SharedDriveEntry {
            name,
            rel_path,
            is_dir: meta.is_dir(),
            size: if meta.is_file() { meta.len() } else { 0 },
            modified_at,
        });
    }
    entries.sort_by(|a, b| {
        b.is_dir.cmp(&a.is_dir).then_with(|| {
            a.name
                .to_ascii_lowercase()
                .cmp(&b.name.to_ascii_lowercase())
        })
    });
    Ok(SharedDriveListResponse {
        path: norm,
        entries,
        info: info(cfg, quic_port),
    })
}

pub fn mkdir(cfg: &DaemonConfig, rel: &str) -> Result<String> {
    let root = ensure_root(cfg)?;
    let (norm, target) = resolve_shared_path(&root, rel)?;
    ensure!(!norm.is_empty(), "请输入文件夹名称");
    fs::create_dir_all(&target)?;
    Ok(norm)
}

pub fn delete_entry(cfg: &DaemonConfig, rel: &str) -> Result<()> {
    let root = ensure_root(cfg)?;
    let (norm, target) = resolve_shared_path(&root, rel)?;
    ensure!(!norm.is_empty(), "不能删除共享盘根目录");
    let meta = fs::symlink_metadata(&target).context("目标文件或目录不存在")?;
    ensure!(!is_reparse_or_symlink(&meta), "禁止操作符号链接");
    if meta.is_dir() {
        fs::remove_dir_all(&target)?;
    } else {
        fs::remove_file(&target)?;
    }
    Ok(())
}

pub fn prepare_write(cfg: &DaemonConfig, rel: &str, total_size: u64) -> Result<PathBuf> {
    let root = ensure_root(cfg)?;
    let (norm, target) = resolve_shared_path(&root, rel)?;
    ensure!(!norm.is_empty(), "文件路径不能为空");
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)?;
    }
    let existing = fs::symlink_metadata(&target)
        .ok()
        .filter(|m| m.is_file())
        .map(|m| m.len())
        .unwrap_or(0);
    let quota = quota_bytes(cfg);
    let current = used_bytes(cfg);
    let projected = current.saturating_sub(existing).saturating_add(total_size);
    if projected > quota {
        bail!(
            "共享盘空间不足：需要 {:.1} MB，剩余 {:.1} MB（容量上限 {} GB）",
            total_size as f64 / 1_048_576.0,
            quota.saturating_sub(current.saturating_sub(existing)) as f64 / 1_048_576.0,
            cfg.shared_drive_quota_gb
        );
    }
    let file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(&target)?;
    if existing != total_size {
        file.set_len(total_size)?;
    }
    Ok(target)
}

pub fn write_at(path: &Path, offset: u64, mut data: &[u8]) -> Result<()> {
    let file = OpenOptions::new().write(true).open(path)?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt;
        let mut pos = offset;
        while !data.is_empty() {
            let n = file.seek_write(data, pos)?;
            ensure!(n > 0, "写入共享盘文件返回 0 字节");
            pos += n as u64;
            data = &data[n..];
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        file.write_all_at(data, offset)?;
    }
    Ok(())
}

pub fn read_at(path: &Path, offset: u64, len: usize) -> Result<Vec<u8>> {
    let file = fs::File::open(path)?;
    let mut buf = vec![0u8; len];
    let mut filled = 0usize;
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt;
        while filled < len {
            let n = file.seek_read(&mut buf[filled..], offset + filled as u64)?;
            if n == 0 {
                break;
            }
            filled += n;
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        while filled < len {
            let n = file.read_at(&mut buf[filled..], offset + filled as u64)?;
            if n == 0 {
                break;
            }
            filled += n;
        }
    }
    buf.truncate(filled);
    Ok(buf)
}

pub fn resolve_existing_file(cfg: &DaemonConfig, rel: &str) -> Result<(String, PathBuf, u64)> {
    let root = ensure_root(cfg)?;
    let (norm, target) = resolve_shared_path(&root, rel)?;
    ensure!(!norm.is_empty(), "文件路径不能为空");
    let meta = fs::symlink_metadata(&target).context("共享盘文件不存在")?;
    ensure!(
        meta.is_file() && !is_reparse_or_symlink(&meta),
        "目标不是普通文件"
    );
    Ok((norm, target, meta.len()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_drive_enforces_traversal_and_quota_and_ranged_io() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let cfg = DaemonConfig {
            shared_drive_enabled: true,
            shared_drive_dir: dir.path().join("shared").to_string_lossy().into_owned(),
            shared_drive_quota_gb: 1,
            ..Default::default()
        };

        assert!(resolve_shared_path(dir.path(), "../escape.txt").is_err());
        assert!(resolve_shared_path(dir.path(), "a/../../b").is_err());

        mkdir(&cfg, "docs/sub")?;
        let path = prepare_write(&cfg, "docs/sub/data.bin", 16)?;
        write_at(&path, 8, b"WORLD!!!")?;
        write_at(&path, 0, b"HELLO___")?;
        assert_eq!(read_at(&path, 0, 16)?, b"HELLO___WORLD!!!");

        let listed = list(&cfg, "docs/sub", Some(29876))?;
        assert_eq!(listed.entries.len(), 1);
        assert_eq!(listed.entries[0].size, 16);
        assert_eq!(listed.info.used_bytes, 16);
        assert!(listed.info.quic_available);

        // Quota exceeded check (2 GiB > 1 GiB quota)
        assert!(prepare_write(&cfg, "docs/huge.bin", 2 * GIB).is_err());

        delete_entry(&cfg, "docs/sub/data.bin")?;
        assert!(list(&cfg, "docs/sub", None)?.entries.is_empty());
        Ok(())
    }
}
