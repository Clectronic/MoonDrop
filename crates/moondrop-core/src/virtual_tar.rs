//! Seekable USTAR stream backed by source files. Keep the source tree stable
//! from indexing through the final read. No payload is cached in memory.
use crate::path_guard::{is_link, validate_single_name};
use anyhow::{ensure, Context, Result};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{self, Read, Seek, SeekFrom},
    path::{Path, PathBuf},
};
use tar::{EntryType, Header};

const BLOCK: usize = 512;
const USTAR_SIZE_LIMIT: u64 = 1 << 33;

enum Content {
    HeaderBytes(Vec<u8>),
    FilePayload { path: PathBuf, size: u64 },
    ZeroPad(usize),
}

struct TarSpan {
    start_offset: u64,
    end_offset: u64,
    content: Content,
}

pub struct VirtualTarStream {
    root: PathBuf,
    spans: Vec<TarSpan>,
}

fn padding(size: u64) -> usize {
    (BLOCK - (size % BLOCK as u64) as usize) % BLOCK
}

/// PAX counts the UTF-8 bytes of the entire record including the length itself.
fn pax_record(buf: &mut Vec<u8>, key: &str, value: &str) {
    let body = format!(" {key}={value}\n");
    let mut length = body.len() + 1;
    while length != body.len() + length.to_string().len() {
        length = body.len() + length.to_string().len();
    }
    buf.extend_from_slice(length.to_string().as_bytes());
    buf.extend_from_slice(body.as_bytes());
}

fn header(path: &str, kind: EntryType, size: u64) -> io::Result<Header> {
    let mut h = Header::new_ustar();
    h.set_path(path)?;
    h.set_entry_type(kind);
    h.set_mode(if kind == EntryType::Directory {
        0o755
    } else {
        0o644
    });
    h.set_size(size);
    h.set_uid(0);
    h.set_gid(0);
    h.set_mtime(0);
    h.set_cksum();
    Ok(h)
}

fn member_headers(path: &str, kind: EntryType, size: u64) -> io::Result<Vec<u8>> {
    let long = path.len() > 100 || !path.is_ascii();
    let large = size >= USTAR_SIZE_LIMIT;
    let mut result = Vec::new();
    if long || large {
        let mut records = Vec::new();
        if long {
            pax_record(&mut records, "path", path);
        }
        if large {
            pax_record(&mut records, "size", &size.to_string());
        }
        let n = records.len() as u64;
        result.extend_from_slice(header("PaxHeaders/member", EntryType::XHeader, n)?.as_bytes());
        result.extend_from_slice(&records);
        result.resize(result.len() + padding(n), 0);
    }
    // PAX overrides the placeholder fields of the immediately following USTAR member.
    let name = if long { "PaxMember" } else { path };
    let size = if large { 0 } else { size };
    result.extend_from_slice(header(name, kind, size)?.as_bytes());
    Ok(result)
}

impl VirtualTarStream {
    /// Index the root directory and descend in sorted UTF-8 filename order.
    pub fn from_dir(root_dir: &Path) -> Result<Self> {
        let meta = root_dir.symlink_metadata()?;
        ensure!(
            meta.is_dir() && !is_link(&meta),
            "expected a real source directory"
        );
        let root = root_dir.canonicalize()?;
        let prefix = validate_single_name(
            root.file_name()
                .and_then(|s| s.to_str())
                .context("missing UTF-8 root name")?,
        )?;
        let mut stream = Self {
            root: root.clone(),
            spans: Vec::new(),
        };
        stream.walk(root, prefix)?;
        stream.push(Content::ZeroPad(2 * BLOCK))?;
        Ok(stream)
    }

    fn walk(&mut self, path: PathBuf, name: String) -> Result<()> {
        let metadata = path.symlink_metadata()?;
        if is_link(&metadata) || !(metadata.is_dir() || metadata.is_file()) {
            return Ok(());
        }
        ensure!(
            path.canonicalize()?.starts_with(&self.root),
            "source escaped root"
        );
        if metadata.is_dir() {
            self.push(Content::HeaderBytes(member_headers(
                &format!("{name}/"),
                EntryType::Directory,
                0,
            )?))?;
            let mut children = Vec::new();
            for item in fs::read_dir(&path)? {
                let item = item?;
                if is_link(&item.path().symlink_metadata()?) {
                    continue;
                }
                let child = validate_single_name(
                    item.file_name().to_str().context("filename is not UTF-8")?,
                )?;
                children.push((child, item.path()));
            }
            children.sort_unstable_by(|a, b| a.0.cmp(&b.0));
            for (child, child_path) in children {
                self.walk(child_path, format!("{name}/{child}"))?;
            }
        } else {
            let size = metadata.len();
            self.push(Content::HeaderBytes(member_headers(
                &name,
                EntryType::Regular,
                size,
            )?))?;
            self.push(Content::FilePayload { path, size })?;
            self.push(Content::ZeroPad(padding(size)))?;
        }
        Ok(())
    }

    fn push(&mut self, content: Content) -> Result<()> {
        let size = match &content {
            Content::HeaderBytes(bytes) => bytes.len() as u64,
            Content::FilePayload { size, .. } => *size,
            Content::ZeroPad(n) => *n as u64,
        };
        if size != 0 {
            let start_offset = self.total_size();
            let end_offset = start_offset
                .checked_add(size)
                .context("archive size overflow")?;
            self.spans.push(TarSpan {
                start_offset,
                end_offset,
                content,
            });
        }
        Ok(())
    }

    pub fn total_size(&self) -> u64 {
        self.spans.last().map_or(0, |span| span.end_offset)
    }

    /// Read across span boundaries, returning a short read only at EOF.
    pub fn read_at(&self, mut offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let first = self.spans.partition_point(|span| span.end_offset <= offset);
        let mut written = 0;
        for span in &self.spans[first..] {
            if written == buf.len() {
                break;
            }
            let position = offset - span.start_offset;
            let n = (span.end_offset - offset).min((buf.len() - written) as u64) as usize;
            let dst = &mut buf[written..written + n];
            match &span.content {
                Content::HeaderBytes(data) => {
                    let start = position as usize;
                    dst.copy_from_slice(&data[start..start + n]);
                }
                Content::ZeroPad(_) => dst.fill(0),
                Content::FilePayload { path, size } => {
                    // A source may have been replaced by a link between indexing and resume.
                    if is_link(&path.symlink_metadata()?)
                        || !path.canonicalize()?.starts_with(&self.root)
                    {
                        return Err(io::Error::other("source path changed"));
                    }
                    let mut file = File::open(path)?;
                    if file.metadata()?.len() != *size {
                        return Err(io::Error::other("source size changed"));
                    }
                    file.seek(SeekFrom::Start(position))?;
                    file.read_exact(dst)?;
                }
            }
            written += n;
            offset += n as u64;
        }
        Ok(written)
    }

    pub fn read_exact_range(&self, offset: u64, len: usize) -> io::Result<Vec<u8>> {
        if offset > self.total_size() || len as u64 > self.total_size() - offset {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        let mut buf = vec![0; len];
        self.read_at(offset, &mut buf)?;
        Ok(buf)
    }

    pub fn compute_sha256(&self) -> io::Result<String> {
        let mut digest = Sha256::new();
        let mut buf = vec![0; 256 * 1024];
        let mut offset = 0;
        while offset < self.total_size() {
            let n = self.read_at(offset, &mut buf)?;
            digest.update(&buf[..n]);
            offset += n as u64;
        }
        Ok(hex::encode(digest.finalize()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pax_size_is_exact_at_and_above_eight_gib() -> Result<()> {
        for size in [
            USTAR_SIZE_LIMIT - 1,
            USTAR_SIZE_LIMIT,
            USTAR_SIZE_LIMIT + 123,
        ] {
            let bytes = member_headers("file", EntryType::Regular, size)?;
            assert_eq!(
                bytes[156],
                if size < USTAR_SIZE_LIMIT { b'0' } else { b'x' }
            );
            let mut archive = tar::Archive::new(&bytes[..]);
            let entry = archive.entries()?.next().unwrap()?;
            assert_eq!(entry.size(), size);
        }
        Ok(())
    }
}
