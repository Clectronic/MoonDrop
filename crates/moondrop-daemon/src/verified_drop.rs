//! Seekable drop archives. Payloads always come from the verified handles, even
//! after a resume. The legacy path-based tar reader is used only without a manifest.
use anyhow::{ensure, Context, Result};
use moondrop_core::{path_guard::validate_single_name, protocol::VerifiedDropFileDto};
use std::{
    collections::HashMap,
    fs::{self, File},
    io::{Read, Seek, SeekFrom},
    path::{Path, PathBuf},
};

pub(crate) type Manifest = HashMap<PathBuf, VerifiedDropFileDto>;

#[cfg(windows)]
fn identity(file: &File) -> Result<(u32, u32, u32, u64)> {
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::{
        Foundation::HANDLE,
        Storage::FileSystem::{
            GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_REPARSE_POINT,
        },
    };
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the borrowed File owns the handle and info is a writable output buffer.
    unsafe {
        GetFileInformationByHandle(HANDLE(file.as_raw_handle()), &mut info)?;
    }
    ensure!(
        info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0 == 0,
        "reparse point in drop"
    );
    Ok((
        info.dwVolumeSerialNumber,
        info.nFileIndexHigh,
        info.nFileIndexLow,
        (u64::from(info.nFileSizeHigh) << 32) | u64::from(info.nFileSizeLow),
    ))
}

pub(crate) fn open(path: &Path, manifest: &mut Manifest) -> Result<(File, u64)> {
    let expected = manifest.remove(path).context("unverified file in drop")?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows::Win32::Storage::FileSystem::{FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ};
        let file = File::options()
            .read(true)
            .share_mode(FILE_SHARE_READ.0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
            .open(path)?;
        ensure!(
            file.metadata()?.is_file()
                && identity(&file)?
                    == (
                        expected.volume_serial,
                        expected.file_index_high,
                        expected.file_index_low,
                        expected.size
                    ),
            "verified drop file changed"
        );
        Ok((file, expected.size))
    }
    #[cfg(not(windows))]
    {
        let _ = expected;
        anyhow::bail!("Windows file identity unavailable")
    }
}

enum Content {
    Bytes(Vec<u8>),
    Payload(File),
    Zero,
}
struct Span {
    start: u64,
    end: u64,
    content: Content,
}

#[derive(Default)]
pub(crate) struct Archive {
    spans: Vec<Span>,
    pub size: u64,
}

// POSIX ustar with PAX path/size records for long names and large files.
fn header(name: &str, kind: u8, size: u64) -> Vec<u8> {
    let mut h = vec![0u8; 512];
    h[..name.len()].copy_from_slice(name.as_bytes());
    h[100..108].copy_from_slice(if kind == b'5' {
        b"0000755\0"
    } else {
        b"0000644\0"
    });
    h[108..115].fill(b'0');
    h[116..123].fill(b'0');
    h[124..136].copy_from_slice(format!("{size:011o}\0").as_bytes());
    h[136..148].copy_from_slice(b"00000000000\0");
    h[148..156].fill(b' ');
    h[156] = kind;
    h[257..262].copy_from_slice(b"ustar");
    h[263..265].copy_from_slice(b"00");
    let sum: u32 = h.iter().map(|v| u32::from(*v)).sum();
    h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    h
}

fn pax(key: &str, value: &str) -> String {
    let tail = format!(" {key}={value}\n");
    let mut n = tail.len() + 1;
    loop {
        let entry = format!("{n}{tail}");
        if entry.len() == n {
            return entry;
        }
        n = entry.len();
    }
}

impl Archive {
    fn push(&mut self, content: Content, len: u64) -> Result<()> {
        let end = self.size.checked_add(len).context("archive too large")?;
        self.spans.push(Span {
            start: self.size,
            end,
            content,
        });
        self.size = end;
        Ok(())
    }
    fn member(&mut self, name: &str, kind: u8, size: u64) -> Result<()> {
        let mut records = String::new();
        let mut short = name;
        if !name.is_ascii() || name.len() > 100 {
            records += &pax("path", name);
            short = "PaxMember";
        }
        let mut encoded = size;
        if size >= 1 << 33 {
            records += &pax("size", &size.to_string());
            encoded = 0;
        }
        if !records.is_empty() {
            self.push(
                Content::Bytes(header("PaxHeaders/member", b'x', records.len() as u64)),
                512,
            )?;
            let mut bytes = records.into_bytes();
            bytes.resize(bytes.len().next_multiple_of(512), 0);
            let len = bytes.len() as u64;
            self.push(Content::Bytes(bytes), len)?;
        }
        self.push(Content::Bytes(header(short, kind, encoded)), 512)
    }
    pub fn new(root: &Path, manifest: &mut Manifest) -> Result<Self> {
        let mut archive = Self::default();
        let mut stack = vec![(root.to_owned(), String::new())];
        while let Some((path, prefix)) = stack.pop() {
            let leaf = validate_single_name(
                path.file_name()
                    .and_then(|s| s.to_str())
                    .context("invalid name")?,
            )?;
            let name = format!("{prefix}{leaf}");
            let meta = path.symlink_metadata()?;
            ensure!(!meta.is_symlink(), "symlink in drop");
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                ensure!(
                    meta.file_attributes()
                        & windows::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT.0
                        == 0,
                    "reparse point in drop"
                );
            }
            if meta.is_dir() {
                archive.member(&format!("{name}/"), b'5', 0)?;
                let mut children = fs::read_dir(path)?
                    .map(|r| r.map(|e| e.path()))
                    .collect::<std::io::Result<Vec<_>>>()?;
                children.sort();
                stack.extend(children.into_iter().rev().map(|p| (p, format!("{name}/"))));
            } else {
                let (file, size) = open(&path, manifest)?;
                archive.member(&name, b'0', size)?;
                archive.push(Content::Payload(file), size)?;
                archive.push(Content::Zero, (512 - size % 512) % 512)?;
            }
        }
        archive.push(Content::Zero, 1024)?;
        Ok(archive)
    }

    pub fn read_at(&mut self, mut offset: u64, mut bytes: &mut [u8]) -> Result<()> {
        let idx = self.spans.partition_point(|s| s.end <= offset);
        for span in &mut self.spans[idx..] {
            if bytes.is_empty() {
                break;
            }
            let n = (span.end - offset).min(bytes.len() as u64) as usize;
            let (chunk, tail) = bytes.split_at_mut(n);
            let pos = offset - span.start;
            match &mut span.content {
                Content::Bytes(data) => {
                    chunk.copy_from_slice(&data[pos as usize..pos as usize + n])
                }
                Content::Payload(file) => {
                    file.seek(SeekFrom::Start(pos))?;
                    file.read_exact(chunk)?;
                }
                Content::Zero => chunk.fill(0),
            }
            bytes = tail;
            offset += n as u64;
        }
        ensure!(bytes.is_empty(), "short archive read");
        Ok(())
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use crate::transfer_client::prepare_drop;
    use moondrop_core::path_guard::{extract_tar_safely, TarExtractLimits};

    fn dto(path: &Path) -> Result<VerifiedDropFileDto> {
        let (volume_serial, file_index_high, file_index_low, size) = identity(&File::open(path)?)?;
        Ok(VerifiedDropFileDto {
            path: path.display().to_string(),
            volume_serial,
            file_index_high,
            file_index_low,
            size,
        })
    }

    #[test]
    fn drop_rejects_each_changed_identity_component_and_keeps_legacy() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let path = tmp.path().join("data.txt");
        fs::write(&path, b"original")?;
        let original = dto(&path)?;
        for field in 0..4 {
            let mut bad = original.clone();
            match field {
                0 => bad.volume_serial ^= 1,
                1 => bad.file_index_high ^= 1,
                2 => bad.file_index_low ^= 1,
                _ => bad.size += 1,
            }
            assert!(prepare_drop(vec![original.path.clone()], vec![bad]).is_err());
        }
        assert!(prepare_drop(vec![original.path.clone()], vec![]).is_ok());
        let held = prepare_drop(vec![original.path.clone()], vec![original])?;
        assert!(fs::write(path, b"modified").is_err());
        drop(held);
        Ok(())
    }

    #[test]
    fn directory_manifest_is_exact_and_archive_reads_only_held_handles() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path().join("tree");
        fs::create_dir_all(root.join("sub"))?;
        let a = root.join("a.txt");
        let b = root.join("sub").join("测试.txt");
        fs::write(&a, b"one")?;
        fs::write(&b, b"two")?;
        let paths = vec![root.display().to_string()];
        let verified = vec![dto(&a)?, dto(&b)?];
        assert!(prepare_drop(paths.clone(), vec![verified[0].clone()]).is_err());
        let mut manifest = verified
            .clone()
            .into_iter()
            .map(|v| (PathBuf::from(&v.path), v))
            .collect();
        let mut tar = Archive::new(&root, &mut manifest)?;
        assert!(fs::write(&b, b"BAD").is_err());
        let mut bytes = vec![0; tar.size as usize];
        for (index, part) in bytes.chunks_mut(383).enumerate() {
            tar.read_at((index * 383) as u64, part)?;
        }
        let archive = tmp.path().join("out.tar");
        fs::write(&archive, bytes)?;
        let out = tmp.path().join("extracted");
        extract_tar_safely(&archive, &out, &TarExtractLimits::default())?;
        assert_eq!(fs::read(out.join("tree/sub/测试.txt"))?, b"two");
        drop(tar);
        fs::rename(&b, tmp.path().join("old"))?;
        fs::write(&b, b"BAD")?;
        assert!(prepare_drop(paths.clone(), verified.clone()).is_err());
        fs::remove_file(&b)?;
        assert!(prepare_drop(paths, verified).is_err());
        Ok(())
    }
}
