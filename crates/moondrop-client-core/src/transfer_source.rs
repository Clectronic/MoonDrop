//! Blocking provider methods belong on a cancellable SAF worker. The adapter
//! must interrupt an in-flight provider read when the caller revokes access.
use anyhow::{bail, ensure, Result};
use moondrop_core::path_guard;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    io::{self, Read, Write},
    sync::LazyLock,
    time::Instant,
};
use tokio_util::sync::CancellationToken;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SourceCapabilities {
    pub seekable: bool,
    pub reopenable: bool,
    pub stable_version: bool,
}
pub type SourceReader = Box<dyn Read + Send>;
pub trait TransferSource: Send + Sync {
    fn capabilities(&self) -> SourceCapabilities;
    fn size(&self) -> Option<u64>;
    fn version(&self) -> Option<String> {
        None
    }
    fn open(&self) -> io::Result<SourceReader>;
    fn read_at(&self, _offset: u64, _buf: &mut [u8]) -> io::Result<usize> {
        Err(io::ErrorKind::Unsupported.into())
    }
}
#[derive(Debug, Clone, Copy)]
pub struct StagingBudget {
    pub permitted: bool,
    pub max_bytes: u64,
    pub free_bytes: u64,
}
#[derive(Debug, PartialEq, Eq)]
pub enum TransferResumeDecision {
    Chunked { offset: u64 },
    Sequential,
    ReopenAndVerifyPrefix { offset: u64 },
    CountAndVerifyReopen,
    Stage { limit: u64 },
    RestartRequired,
    Reject,
    Directory { manifest_id: String },
}
impl TransferResumeDecision {
    pub fn decide(
        source: &dyn TransferSource,
        confirmed: u64,
        same_version: bool,
        budget: Option<StagingBudget>,
    ) -> Self {
        use TransferResumeDecision::*;
        let c = source.capabilities();
        match source.size() {
            Some(n) if confirmed > n => Reject,
            Some(_) if confirmed > 0 && !same_version => RestartRequired,
            Some(_) if c.seekable => Chunked { offset: confirmed },
            Some(_) if confirmed == 0 => Sequential,
            Some(_) if c.reopenable => ReopenAndVerifyPrefix { offset: confirmed },
            Some(_) => RestartRequired,
            None if c.reopenable => CountAndVerifyReopen,
            None => match budget {
                Some(b) if b.permitted && b.max_bytes > 0 && b.free_bytes >= b.max_bytes => {
                    Stage { limit: b.max_bytes }
                }
                _ => Reject,
            },
        }
    }
    pub fn directory(current: &FrozenDirectoryManifest, previous: Option<&str>) -> Self {
        if previous.is_some_and(|id| id != current.id) {
            Self::RestartRequired
        } else {
            Self::Directory {
                manifest_id: current.id.clone(),
            }
        }
    }
}
pub struct ScanLimits {
    pub max_bytes: u64,
    pub deadline: Instant,
    pub cancel: CancellationToken,
}
impl ScanLimits {
    fn check(&self) -> Result<()> {
        ensure!(
            !self.cancel.is_cancelled() && Instant::now() < self.deadline,
            "source scan interrupted"
        );
        Ok(())
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceDigest {
    pub size: u64,
    pub sha256: [u8; 32],
    pub version: Option<String>,
}
fn scan(
    mut src: SourceReader,
    mut sink: impl Write,
    limit: u64,
    limits: &ScanLimits,
) -> Result<(u64, [u8; 32])> {
    let mut buf = [0; 32768];
    let mut hash = Sha256::new();
    let mut size = 0;
    loop {
        limits.check()?;
        let cap = limit
            .saturating_sub(size)
            .saturating_add(1)
            .min(buf.len() as u64) as usize;
        let n = src.read(&mut buf[..cap])?;
        limits.check()?;
        if n == 0 {
            break;
        }
        size = size
            .checked_add(n as u64)
            .filter(|s| *s <= limit)
            .ok_or_else(|| anyhow::anyhow!("source over budget"))?;
        hash.update(&buf[..n]);
        sink.write_all(&buf[..n])?;
    }
    sink.flush()?;
    Ok((size, hash.finalize().into()))
}
/// Two bounded passes for lengthless reopenable sources. The upload also
/// checks this digest before completion to catch a change on the final open.
pub fn count_and_verify(source: &dyn TransferSource, limits: &ScanLimits) -> Result<SourceDigest> {
    ensure!(source.capabilities().reopenable, "not reopenable");
    limits.check()?;
    let version = source.version();
    let first = scan(source.open()?, io::sink(), limits.max_bytes, limits)?;
    ensure!(version == source.version(), "version changed");
    let second = scan(source.open()?, io::sink(), first.0, limits)?;
    ensure!(
        first == second && version == source.version(),
        "source changed on reopen"
    );
    Ok(SourceDigest {
        size: first.0,
        sha256: first.1,
        version,
    })
}
/// The adapter owns the private temporary document and deletes it on error.
pub fn stage(
    source: &dyn TransferSource,
    sink: impl Write,
    budget: StagingBudget,
    limits: &ScanLimits,
) -> Result<SourceDigest> {
    let TransferResumeDecision::Stage { limit } =
        TransferResumeDecision::decide(source, 0, false, Some(budget))
    else {
        bail!("staging denied")
    };
    limits.check()?;
    let (size, sha256) = scan(source.open()?, sink, limit.min(limits.max_bytes), limits)?;
    Ok(SourceDigest {
        size,
        sha256,
        version: None,
    })
}
struct PositionedReader<'a> {
    source: &'a dyn TransferSource,
    pos: u64,
}
impl Read for PositionedReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.source.read_at(self.pos, buf)?;
        if n > buf.len() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        self.pos = self
            .pos
            .checked_add(n as u64)
            .ok_or(io::ErrorKind::InvalidData)?;
        Ok(n)
    }
}
/// Rebuild the digest state from the actual prefix, leaving the returned
/// reader positioned at the first unacknowledged byte. Positional reads
/// never disturb a shared descriptor's cursor.
pub fn verified_prefix<'a>(
    source: &'a dyn TransferSource,
    offset: u64,
    expected: [u8; 32],
    limits: &ScanLimits,
) -> Result<(Box<dyn Read + Send + 'a>, Sha256)> {
    let caps = source.capabilities();
    ensure!(
        offset <= limits.max_bytes
            && source.size().is_none_or(|n| offset <= n)
            && (offset == 0 || caps.reopenable || caps.seekable),
        "prefix unavailable"
    );
    limits.check()?;
    let version = source.version();
    let mut reader: Box<dyn Read + Send + 'a> = if caps.seekable {
        Box::new(PositionedReader { source, pos: 0 })
    } else {
        source.open()?
    };
    let mut hash = Sha256::new();
    let mut left = offset;
    let mut buf = [0; 32768];
    while left > 0 {
        limits.check()?;
        let n = left.min(buf.len() as u64) as usize;
        reader.read_exact(&mut buf[..n])?;
        hash.update(&buf[..n]);
        left -= n as u64;
    }
    limits.check()?;
    ensure!(
        version == source.version(),
        "source changed during prefix verification"
    );
    ensure!(hash.clone().finalize()[..] == expected, "stale prefix");
    Ok((reader, hash))
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct ManifestEntry {
    pub path: String,
    pub size: u64,
    pub version: String,
    pub sha256: [u8; 32],
}
#[derive(Debug)]
pub struct FrozenDirectoryManifest {
    entries: Vec<ManifestEntry>,
    id: String,
}
impl FrozenDirectoryManifest {
    pub fn entries(&self) -> &[ManifestEntry] {
        &self.entries
    }
    pub fn id(&self) -> &str {
        &self.id
    }
    pub fn freeze(
        entries: impl IntoIterator<Item = ManifestEntry>,
        max_entries: usize,
        max_depth: usize,
        limits: &ScanLimits,
    ) -> Result<Self> {
        let mut paths = HashMap::new();
        let mut sorted = Vec::new();
        let mut left = limits.max_bytes;
        let mut metadata = 16usize << 20;
        for mut entry in entries {
            limits.check()?;
            ensure!(
                sorted.len() < max_entries
                    && entry.path.len() <= 4096
                    && entry.version.len() <= 4096,
                "manifest limit"
            );
            metadata = metadata
                .checked_sub(entry.path.len() + entry.version.len() + 64)
                .ok_or_else(|| anyhow::anyhow!("manifest too large"))?;
            left = left
                .checked_sub(entry.size)
                .ok_or_else(|| anyhow::anyhow!("directory over budget"))?;
            entry.path = entry.path.replace('\\', "/");
            path_guard::validate_relative_path(&entry.path)?;
            let mut parent = 0usize;
            let mut parts = entry.path.split('/').enumerate().peekable();
            while let Some((depth, part)) = parts.next() {
                ensure!(
                    depth < max_depth && !part.is_empty() && part != ".",
                    "invalid directory member"
                );
                let file = parts.peek().is_none();
                let next = paths.len() + 1;
                let node = paths
                    .entry((parent, collision_key(part)))
                    .or_insert_with(|| (next, part.to_owned(), false));
                ensure!(
                    node.1 == part && !node.2 && (!file || node.0 == next),
                    "ambiguous file or directory"
                );
                node.2 = file;
                parent = node.0;
            }
            sorted.push(entry);
        }
        sorted.sort_by(|a, b| a.path.cmp(&b.path));
        limits.check()?;
        let id = hex::encode(Sha256::digest(serde_json::to_vec(&sorted)?));
        limits.check()?;
        Ok(Self {
            entries: sorted,
            id,
        })
    }
}

// The frozen dependency set has no public normalization API. canonical.txt
// contains Unicode 15 canonical caseless mappings and combining classes for
// non-identity scalars, generated from unicodedata. Compare keys only, never
// change the original document name in the manifest.
fn collision_key(name: &str) -> String {
    static TABLE: LazyLock<HashMap<char, (u8, &str)>> = LazyLock::new(|| {
        include_str!("canonical.txt")
            .lines()
            .skip(1)
            .map(|line| {
                let mut row = line.splitn(3, ';');
                let scalar = u32::from_str_radix(row.next().unwrap(), 16).unwrap();
                (
                    char::from_u32(scalar).unwrap(),
                    (row.next().unwrap().parse().unwrap(), row.next().unwrap()),
                )
            })
            .collect()
    });
    let mut key = Vec::new();
    for c in name.chars() {
        if ('가'..='힣').contains(&c) {
            let n = c as u32 - 0xac00;
            key.push(char::from_u32(0x1100 + n / 588).unwrap());
            key.push(char::from_u32(0x1161 + (n % 588) / 28).unwrap());
            if !n.is_multiple_of(28) {
                key.push(char::from_u32(0x11a7 + n % 28).unwrap());
            }
        } else if let Some((_, s)) = TABLE.get(&c) {
            key.extend(s.chars())
        } else {
            key.push(c)
        }
    }
    let class = |c: &char| TABLE.get(c).map_or(0, |v| v.0);
    for group in key.split_mut(|c| class(c) == 0) {
        group.sort_by_key(class)
    }
    key.into_iter().collect()
}
