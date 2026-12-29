use anyhow::Result;
use moondrop_core::{
    path_guard::{extract_tar_safely, TarExtractLimits},
    virtual_tar::VirtualTarStream,
};
use rand::{rngs::StdRng, Rng, SeedableRng};
use sha2::{Digest, Sha256};
use std::fs;
use tar::{Builder, EntryType, Header};

#[test]
fn odd_chunks_random_resume_and_safe_round_trip() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().join("project");
    let nested = format!("{}/{}", "a".repeat(70), "b".repeat(65));
    fs::create_dir_all(root.join(&nested))?;
    fs::create_dir_all(root.join("子目录/空文件夹"))?;
    let mut rng = StdRng::seed_from_u64(523);
    let mut binary = vec![0; 512 * 1024 + 19];
    rng.fill(&mut binary[..]);
    let files = [
        (format!("{nested}/file.bin"), binary),
        (
            "子目录/中文名.txt".into(),
            "你好，MoonDrop".as_bytes().to_vec(),
        ),
        ("blank".into(), vec![]),
        ("aligned".into(), vec![0xfe; 1024]),
    ];
    for (name, data) in &files {
        fs::write(root.join(name), data)?;
    }
    let tar = VirtualTarStream::from_dir(&root)?;
    assert_eq!(fs::read_dir(tmp.path())?.count(), 1);
    assert_eq!(tar.total_size() % 512, 0);
    let mut bytes = Vec::new();
    let mut buf = [0; 3001];
    loop {
        let n = tar.read_at(bytes.len() as u64, &mut buf)?;
        if n == 0 {
            break;
        }
        bytes.extend_from_slice(&buf[..n]);
    }
    assert_eq!(tar.total_size(), bytes.len() as u64);
    assert_eq!(&bytes[bytes.len() - 1024..], &[0; 1024]);
    for _ in 0..96 {
        let start = rng.gen_range(0..bytes.len());
        let len = rng.gen_range(1..=8191.min(bytes.len() - start));
        assert_eq!(
            tar.read_exact_range(start as u64, len)?,
            bytes[start..start + len]
        );
    }
    assert!(tar.read_exact_range(tar.total_size() - 1, 2).is_err());
    assert_eq!(tar.compute_sha256()?, hex::encode(Sha256::digest(&bytes)));
    let fresh = VirtualTarStream::from_dir(&root)?;
    assert_eq!(fresh.read_exact_range(0, bytes.len())?, bytes);
    let archive = tmp.path().join("tree.tar");
    fs::write(&archive, bytes)?;
    let out = tmp.path().join("out");
    let tops = extract_tar_safely(&archive, &out, &TarExtractLimits::default())?;
    assert_eq!(tops, [out.join("project")]);
    assert!(tops[0].join("子目录/空文件夹").is_dir());
    for (name, data) in &files {
        assert_eq!(fs::read(tops[0].join(name))?, *data);
    }
    Ok(())
}

fn append(builder: &mut Builder<Vec<u8>>, kind: EntryType, name: &str, bytes: &[u8]) -> Result<()> {
    let mut header = Header::new_ustar();
    // Bypass the writer's path protection to exercise the actual reader.
    header.as_mut_bytes()[..name.len()].copy_from_slice(name.as_bytes());
    header.set_entry_type(kind);
    if matches!(kind, EntryType::Link | EntryType::Symlink) {
        header.set_link_name("../outside")?;
    }
    header.set_size(bytes.len() as u64);
    header.set_cksum();
    builder.append(&header, bytes)?;
    Ok(())
}

#[test]
fn refuses_links_special_files_traversal_and_pax_traversal() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let tar = tmp.path().join("bad.tar");
    let out = tmp.path().join("out");
    let limits = TarExtractLimits::default();
    for kind in [
        EntryType::Symlink,
        EntryType::Link,
        EntryType::Fifo,
        EntryType::Char,
        EntryType::Block,
        EntryType::Continuous,
    ] {
        let mut builder = Builder::new(Vec::new());
        append(&mut builder, kind, "unsafe", &[])?;
        fs::write(&tar, builder.into_inner()?)?;
        assert!(extract_tar_safely(&tar, &out, &limits).is_err());
    }
    for pax in [true, false] {
        let mut builder = Builder::new(Vec::new());
        if pax {
            builder.append_pax_extensions([("path", &b"../escaped"[..])])?;
        }
        append(
            &mut builder,
            EntryType::Regular,
            if pax { "ok" } else { "../escaped" },
            b"blocked",
        )?;
        fs::write(&tar, builder.into_inner()?)?;
        assert!(extract_tar_safely(&tar, &out, &limits).is_err());
    }
    assert!(!tmp.path().join("escaped").exists());
    assert_eq!(fs::read_dir(out)?.count(), 0);
    Ok(())
}

#[test]
fn counts_entries_and_cumulative_bytes_including_pax_override() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let tar = tmp.path().join("archive.tar");
    let mut builder = Builder::new(Vec::new());
    append(&mut builder, EntryType::Regular, "first", b"1234")?;
    builder.append_pax_extensions([("size", &b"5"[..])])?;
    append(&mut builder, EntryType::Regular, "second", b"12")?;
    fs::write(&tar, builder.into_inner()?)?;
    for (max_entries, max_total_bytes) in [(1, 9), (2, 8)] {
        let out = tmp.path().join(max_entries.to_string());
        let limits = TarExtractLimits {
            max_entries,
            max_total_bytes,
        };
        assert!(extract_tar_safely(&tar, &out, &limits).is_err());
        assert!(!out.join("second").exists());
    }
    Ok(())
}

#[test]
fn truncated_payload_and_oversized_metadata_are_rejected() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let archive = tmp.path().join("broken.tar");
    let limits = TarExtractLimits::default();
    let mut truncated = Builder::new(Vec::new());
    append(&mut truncated, EntryType::Regular, "short", b"123456")?;
    fs::write(&archive, &truncated.into_inner()?[..515])?;
    assert!(extract_tar_safely(&archive, &tmp.path().join("a"), &limits).is_err());

    let mut huge = Builder::new(Vec::new());
    let data = vec![b'a'; 2 * 1024 * 1024];
    huge.append_pax_extensions([("comment", &data[..])])?;
    append(&mut huge, EntryType::Regular, "target", b"contents")?;
    fs::write(&archive, huge.into_inner()?)?;
    let out = tmp.path().join("b");
    let error = extract_tar_safely(&archive, &out, &limits).unwrap_err();
    assert!(format!("{error:#}").contains("metadata too large"));
    assert!(!out.join("target").exists());
    Ok(())
}

#[test]
fn staging_never_overwrites_a_preexisting_hard_link() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let out = tmp.path().join("stage");
    fs::create_dir(&out)?;
    let outside = tmp.path().join("original");
    fs::write(&outside, b"keep")?;
    fs::hard_link(&outside, out.join("victim"))?;
    let mut builder = Builder::new(Vec::new());
    append(&mut builder, EntryType::Regular, "victim", b"replace")?;
    let archive = tmp.path().join("test.tar");
    fs::write(&archive, builder.into_inner()?)?;
    assert!(extract_tar_safely(&archive, &out, &TarExtractLimits::default()).is_err());
    assert_eq!(fs::read(outside)?, b"keep");
    Ok(())
}
