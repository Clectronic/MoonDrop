//! Portable Windows-safe filenames and bounded extraction into private staging.
use crate::config::ConflictPolicy;
use anyhow::{bail, ensure, Context, Result};
use std::{
    cell::Cell,
    collections::BTreeSet,
    fs::{self, File, Metadata},
    io::{self, Read},
    path::{Path, PathBuf},
};
use tar::{Archive, EntryType};

fn check_component(name: &str) -> Result<()> {
    ensure!(
        !name.is_empty() && !name.ends_with(['.', ' ']),
        "empty or ambiguous filename"
    );
    ensure!(
        !name.contains(['/', '\\', ':', '<', '>', '"', '|', '?', '*'])
            && !name.bytes().any(|c| c.is_ascii_control()),
        "illegal filename character"
    );
    let stem = name
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end_matches(' ')
        .to_ascii_uppercase();
    let numbered = stem
        .strip_prefix("COM")
        .or_else(|| stem.strip_prefix("LPT"));
    ensure!(
        !matches!(
            stem.as_str(),
            "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
        ) && !matches!(
            numbered,
            Some("1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³")
        ),
        "reserved Windows device name"
    );
    Ok(())
}

/// Interpret both slash styles on every platform. A final slash denotes a directory.
pub fn validate_relative_path(raw: &str) -> Result<PathBuf> {
    let normalized = raw.replace('\\', "/");
    let path = normalized.trim_start_matches("./");
    let path = path.strip_suffix('/').unwrap_or(path);
    let mut relative = PathBuf::new();
    for component in path.split('/') {
        check_component(component)?;
        relative.push(component);
    }
    Ok(relative)
}

pub fn validate_single_name(name: &str) -> Result<String> {
    check_component(name)?;
    Ok(name.to_owned())
}

/// Choose a destination without mutating the filesystem. Callers must still
/// handle concurrent creations when committing a staged transfer.
pub fn resolve_collision_path(
    target_dir: &Path,
    name: &str,
    policy: ConflictPolicy,
) -> Result<Option<PathBuf>> {
    check_component(name)?;
    let path = target_dir.join(name);
    let existing = match fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Some(path)),
        Err(e) => return Err(e.into()),
    };
    match policy {
        ConflictPolicy::Skip => return Ok(None),
        ConflictPolicy::Overwrite => return Ok(Some(path)),
        ConflictPolicy::AutoRename => {}
    }
    let (stem, suffix) = match name.rfind('.') {
        Some(i) if i > 0 && !existing.is_dir() => name.split_at(i),
        _ => (name, ""),
    };
    for n in 1_u64.. {
        let candidate = target_dir.join(format!("{stem} ({n}){suffix}"));
        match fs::symlink_metadata(&candidate) {
            Ok(_) => continue,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Some(candidate)),
            Err(e) => return Err(e.into()),
        }
    }
    bail!("no free destination name")
}

#[derive(Clone, Debug)]
pub struct TarExtractLimits {
    pub max_entries: usize,
    pub max_total_bytes: u64,
}

impl Default for TarExtractLimits {
    fn default() -> Self {
        Self {
            max_entries: 100_000,
            max_total_bytes: 128 << 30,
        }
    }
}

/// Windows junctions and other reparse points can also redirect a traversal.
pub(crate) fn is_link(metadata: &Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        metadata.file_attributes() & 0x400 != 0
    }
    #[cfg(not(windows))]
    metadata.is_symlink()
}

fn ensure_directory(root: &Path, relative: &Path) -> Result<()> {
    let mut current = root.to_owned();
    for component in relative.iter() {
        current.push(component);
        match fs::create_dir(&current) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e.into()),
        }
        let meta = current.symlink_metadata()?;
        ensure!(
            meta.is_dir() && !is_link(&meta),
            "unsafe directory in staging path"
        );
        ensure!(
            current.canonicalize()?.starts_with(root),
            "path escaped staging"
        );
    }
    Ok(())
}

// tar::Archive buffers GNU/PAX extensions before yielding an entry. Limit
// that phase separately so a bogus metadata size cannot exhaust memory.
const MAX_HEADER_BYTES: u64 = 1024 * 1024;
struct ArchiveInput<'a> {
    file: File,
    remaining: &'a Cell<u64>,
}

impl Read for ArchiveInput<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let left = self.remaining.get();
        if left == 0 && !buf.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "tar metadata too large",
            ));
        }
        let cap = left.min(buf.len() as u64) as usize;
        let n = self.file.read(&mut buf[..cap])?;
        self.remaining.set(left - n as u64);
        Ok(n)
    }
}

/// Extract regular files and directories only. Use a private staging directory
/// and discard it on failure. Existing files are never followed or overwritten.
/// The result contains sorted top-level paths joined to the supplied directory.
pub fn extract_tar_safely(
    tar_path: &Path,
    staging_extract_dir: &Path,
    limits: &TarExtractLimits,
) -> Result<Vec<PathBuf>> {
    let budget = Cell::new(MAX_HEADER_BYTES);
    let mut archive = Archive::new(ArchiveInput {
        file: File::open(tar_path)?,
        remaining: &budget,
    });
    fs::create_dir_all(staging_extract_dir)?;
    ensure!(
        !is_link(&staging_extract_dir.symlink_metadata()?),
        "staging root is a link"
    );
    let root = staging_extract_dir.canonicalize()?;
    let mut tops = BTreeSet::new();
    let mut remaining = limits.max_total_bytes;
    for (idx, entry) in archive.entries()?.enumerate() {
        ensure!(idx < limits.max_entries, "tar entry count exceeds limit");
        let mut entry = entry?;
        let kind = entry.header().entry_type();
        ensure!(
            matches!(kind, EntryType::Regular | EntryType::Directory),
            "unsupported tar entry type"
        );
        let relative = validate_relative_path(std::str::from_utf8(&entry.path_bytes())?)?;
        let top = relative.iter().next().context("empty archive path")?;
        tops.insert(staging_extract_dir.join(top));
        let expected = entry.size(); // Includes PAX size overrides.
        if kind == EntryType::Directory {
            ensure!(expected == 0, "unexpected directory payload");
            ensure_directory(&root, &relative)?;
        } else {
            ensure!(expected <= remaining, "tar byte limit exceeded");
            ensure_directory(&root, relative.parent().context("missing parent")?)?;
            let dest = root.join(&relative);
            ensure!(dest.starts_with(&root), "invalid destination");
            let mut file = File::create_new(dest)?;
            // Bound actual writes even if the archive reports an inconsistent length.
            budget.set(expected);
            let copied = io::copy(&mut entry.by_ref().take(remaining), &mut file)?;
            remaining = remaining
                .checked_sub(copied)
                .context("tar byte limit exceeded")?;
            ensure!(
                copied == expected && entry.read(&mut [0])? == 0,
                "incorrect tar member size"
            );
        }
        budget.set(MAX_HEADER_BYTES);
    }
    Ok(tops.into_iter().collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_windows_and_unicode_names() -> Result<()> {
        for bad in [
            "",
            ".",
            "./",
            "../evil",
            r"C:\Windows\foo",
            "C:relative",
            "/etc/passwd",
            r"\\server\share",
            "foo:ads",
            "CON.txt",
            "nul",
            "PrN.a.b",
            "aux",
            "dir/sub/../../x",
            "com1",
            "LPT9.tar.gz",
            "a.",
            "bar /file",
            "end ",
            "a\0b",
            "a\u{1f}",
            ".//etc",
        ] {
            assert!(validate_relative_path(bad).is_err(), "{bad:?}");
        }
        assert_eq!(
            validate_relative_path(r"./资料\你好.txt")?,
            Path::new("资料").join("你好.txt")
        );
        for bad in ["./ok", "name/", "one/two", r"one\two"] {
            assert!(validate_single_name(bad).is_err());
        }
        assert_eq!(validate_single_name("照片.jpg")?, "照片.jpg");
        Ok(())
    }

    #[test]
    fn collisions_preserve_file_extensions_only() -> Result<()> {
        use ConflictPolicy::*;
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        fs::write(root.join("a.txt"), [])?;
        assert_eq!(resolve_collision_path(root, "a.txt", Skip)?, None);
        assert_eq!(
            resolve_collision_path(root, "a.txt", Overwrite)?,
            Some(root.join("a.txt"))
        );
        for n in 1..=2 {
            let next = resolve_collision_path(root, "a.txt", AutoRename)?.unwrap();
            assert_eq!(next, root.join(format!("a ({n}).txt")));
            fs::write(next, [])?;
        }
        for name in ["proj", "project.1"] {
            fs::create_dir(root.join(name))?;
            assert_eq!(
                resolve_collision_path(root, name, AutoRename)?,
                Some(root.join(format!("{name} (1)")))
            );
        }
        Ok(())
    }
}
