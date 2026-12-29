//! Section 6.2 integration tests: MoonDrop 3.0 schema v3 bundle verification,
//! SFX appended-PE readback, exact SHA-256 verification, compression/traversal/symlink/case
//! collision defenses, full 36-file capture + 3-file media + licenses staging, and
//! zero-brand filename rejection.

use anyhow::Result;
use moondrop_installer::payload::{
    self, Bundle, BundleDefaults, ManifestEntry, ManifestV3, CAPTURE_WHITELIST, CORE_REQUIRED,
    DEFAULTS_FILE, MANIFEST_FILE, MEDIA_WHITELIST,
};
use std::{
    fs,
    io::{Cursor, Write},
};
use zip::{write::SimpleFileOptions, ZipWriter};

fn rev(s: &str) -> String {
    s.chars().rev().collect()
}

fn default_bundle_defaults_json() -> Vec<u8> {
    serde_json::to_vec(&BundleDefaults {
        coord_urls: vec![
            "https://coord-primary.moondrop.example".into(),
            "https://coord-backup.moondrop.example".into(),
        ],
        coord_cert_pins: vec!["ab".repeat(32)],
        transfer_port: 29876,
        mesh_port: 11010,
    })
    .unwrap()
}

fn standard_v3_payload_entries(include_capture: bool) -> Vec<(String, Vec<u8>)> {
    let mut items: Vec<(String, Vec<u8>)> = Vec::new();
    items.push((DEFAULTS_FILE.into(), default_bundle_defaults_json()));
    for name in CORE_REQUIRED {
        items.push((name.into(), format!("core-payload:{name}").into_bytes()));
    }
    items.push((
        "install-moondrop.ps1".into(),
        b"# MoonDrop 3.0 install script\r\n".to_vec(),
    ));
    items.push(("wintun.dll".into(), b"MZ-WINTUN-SIGNED-STUB".to_vec()));
    for path in MEDIA_WHITELIST {
        items.push((path.into(), format!("media-dll:{path}").into_bytes()));
    }
    if include_capture {
        for path in CAPTURE_WHITELIST {
            items.push((path.into(), format!("capture-asset:{path}").into_bytes()));
        }
    }
    items.push((
        "THIRD_PARTY_LICENSES/GPL-3.0-ONLY.txt".into(),
        b"SPDX-License-Identifier: GPL-3.0-only\r\n".to_vec(),
    ));
    items.push((
        "THIRD_PARTY_LICENSES/NOTICES.txt".into(),
        b"MoonDrop 3.0 Third-Party Notices\r\n".to_vec(),
    ));
    items.push((
        "THIRD_PARTY_LICENSES/FFMPEG-LGPL-3.0.txt".into(),
        b"FFmpeg LGPL-3.0-or-later\r\n".to_vec(),
    ));
    items
}

fn build_manifest(items: &[(String, Vec<u8>)]) -> ManifestV3 {
    let capture_count = items
        .iter()
        .filter(|(p, _)| p.starts_with("runtime/capture/"))
        .count();
    let media_count = items
        .iter()
        .filter(|(p, _)| p.starts_with("runtime/media/"))
        .count();
    let entries = items
        .iter()
        .map(|(path, data)| ManifestEntry {
            path: path.clone(),
            size: data.len() as u64,
            // Match scripts/windows/build-allinone-installer.ps1 uppercase SHA-256 format.
            sha256: payload::sha256_bytes_hex(data).to_ascii_uppercase(),
            category: None,
        })
        .collect();
    ManifestV3 {
        schema_version: 3,
        product: "MoonDrop".into(),
        version: "3.0.0".into(),
        generated_utc: Some("2026-12-27T00:00:00Z".into()),
        capture_file_count: Some(capture_count),
        media_file_count: Some(media_count),
        entries,
    }
}

fn pack_zip(manifest_json: Option<&[u8]>, items: &[(String, Vec<u8>)]) -> Result<Vec<u8>> {
    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    if let Some(m) = manifest_json {
        writer.start_file(MANIFEST_FILE, SimpleFileOptions::default())?;
        writer.write_all(m)?;
    }
    for (name, data) in items {
        writer.start_file(name, SimpleFileOptions::default())?;
        writer.write_all(data)?;
    }
    Ok(writer.finish()?.into_inner())
}

#[test]
fn full_v3_bundle_stages_36_capture_3_media_core_and_licenses_with_exact_sha256() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let items = standard_v3_payload_entries(true);
    let manifest = build_manifest(&items);
    let manifest_bytes = serde_json::to_vec_pretty(&manifest)?;
    let bundle_path = tmp.path().join("moondrop-v3.zip");
    fs::write(&bundle_path, pack_zip(Some(&manifest_bytes), &items)?)?;

    // Full install (`skip_capture = false`)
    let stage_full = tmp.path().join("stage_full");
    let mut bundle = Bundle::open(&bundle_path)?;
    let staged = bundle.stage(&stage_full, false)?;
    assert_eq!(staged.verified_files, items.len());
    assert_eq!(staged.defaults.transfer_port, 29876);
    assert_eq!(staged.defaults.mesh_port, 11010);
    assert!(staged.install_root.join(MANIFEST_FILE).is_file());
    assert!(
        !staged.install_root.join(DEFAULTS_FILE).exists(),
        "bundle_defaults.json must not be copied into install_dir"
    );

    for path in CORE_REQUIRED {
        assert!(staged.install_root.join(path).is_file(), "missing {path}");
    }
    assert!(staged.install_root.join("wintun.dll").is_file());
    for path in MEDIA_WHITELIST {
        assert!(staged.install_root.join(path).is_file(), "missing {path}");
    }
    for path in CAPTURE_WHITELIST {
        assert!(staged.install_root.join(path).is_file(), "missing {path}");
    }
    assert!(staged
        .install_root
        .join("THIRD_PARTY_LICENSES/GPL-3.0-ONLY.txt")
        .is_file());
    assert!(staged
        .install_root
        .join("THIRD_PARTY_LICENSES/NOTICES.txt")
        .is_file());

    // Client-only mode (`skip_capture = true`) skips extracting runtime/capture/ while verifying SHA-256.
    let stage_client = tmp.path().join("stage_client");
    let staged_client = Bundle::open(&bundle_path)?.stage(&stage_client, true)?;
    assert_eq!(staged_client.verified_files, items.len());
    assert!(!staged_client.install_root.join("runtime/capture").exists());
    for path in MEDIA_WHITELIST {
        assert!(staged_client.install_root.join(path).is_file());
    }

    // Also accept `"entries"` alias + optional `category` field in manifest JSON.
    let mut alt_val = serde_json::to_value(&manifest)?;
    let files_arr = alt_val.as_object_mut().unwrap().remove("files").unwrap();
    alt_val
        .as_object_mut()
        .unwrap()
        .insert("entries".into(), files_arr);
    if let Some(first) = alt_val["entries"]
        .as_array_mut()
        .and_then(|a| a.first_mut())
    {
        first["category"] = serde_json::json!("metadata");
    }
    let alt_path = tmp.path().join("moondrop-v3-entries-alias.zip");
    fs::write(
        &alt_path,
        pack_zip(Some(&serde_json::to_vec(&alt_val)?), &items)?,
    )?;
    let alt_staged = Bundle::open(&alt_path)?.stage(&tmp.path().join("stage_alt"), false)?;
    assert_eq!(alt_staged.verified_files, items.len());
    Ok(())
}

#[test]
fn sfx_appended_pe_offset_readback_matches_plain_zip() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let items = standard_v3_payload_entries(true);
    let manifest_bytes = serde_json::to_vec(&build_manifest(&items))?;
    let plain_zip = pack_zip(Some(&manifest_bytes), &items)?;

    // Synthesize a 64 KiB PE prefix preceding the appended ZIP archive (SFX format).
    let mut sfx_bytes = vec![0x90u8; 65_536];
    sfx_bytes[..4].copy_from_slice(b"MZ\x90\x00");
    sfx_bytes.extend_from_slice(&plain_zip);

    let plain_path = tmp.path().join("plain.zip");
    let sfx_path = tmp.path().join("MoonDrop-Setup-x64.exe");
    fs::write(&plain_path, &plain_zip)?;
    fs::write(&sfx_path, &sfx_bytes)?;

    let mut plain_bundle = Bundle::open(&plain_path)?;
    let mut sfx_bundle = Bundle::open(&sfx_path)?;

    assert_eq!(plain_bundle.defaults()?, sfx_bundle.defaults()?);
    assert_eq!(plain_bundle.manifest()?, sfx_bundle.manifest()?);

    let staged = sfx_bundle.stage(&tmp.path().join("sfx_stage"), false)?;
    assert_eq!(staged.verified_files, items.len());
    assert_eq!(
        fs::read(staged.install_root.join("MoonDrop.exe"))?,
        b"core-payload:MoonDrop.exe"
    );
    Ok(())
}

#[test]
fn rejects_invalid_manifest_schema_product_version_and_counts() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let items = standard_v3_payload_entries(true);
    let base = build_manifest(&items);

    let cases: Vec<(&str, ManifestV3)> = vec![
        (
            "bad-schema",
            ManifestV3 {
                schema_version: 2,
                ..base.clone()
            },
        ),
        (
            "bad-product",
            ManifestV3 {
                product: "OtherProduct".into(),
                ..base.clone()
            },
        ),
        (
            "bad-version",
            ManifestV3 {
                version: "2.0.0".into(),
                ..base.clone()
            },
        ),
        (
            "bad-capture-count",
            ManifestV3 {
                capture_file_count: Some(35),
                ..base.clone()
            },
        ),
        (
            "bad-media-count",
            ManifestV3 {
                media_file_count: Some(2),
                ..base.clone()
            },
        ),
    ];

    for (label, manifest) in cases {
        let zip_path = tmp.path().join(format!("{label}.zip"));
        fs::write(
            &zip_path,
            pack_zip(Some(&serde_json::to_vec(&manifest)?), &items)?,
        )?;
        let res = Bundle::open(&zip_path)?.stage(&tmp.path().join(label), false);
        assert!(res.is_err(), "expected failure for case {label}");
    }

    // Missing manifest.sha256.json completely
    let no_manifest = tmp.path().join("no-manifest.zip");
    fs::write(&no_manifest, pack_zip(None, &items)?)?;
    assert!(Bundle::open(&no_manifest)?
        .stage(&tmp.path().join("no-manifest"), false)
        .is_err());
    Ok(())
}

#[test]
fn rejects_tampered_sha256_size_mismatch_and_zero_byte_files() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let items = standard_v3_payload_entries(true);
    let manifest = build_manifest(&items);
    let manifest_bytes = serde_json::to_vec(&manifest)?;

    // 1. Flip 1 byte in MoonDrop.exe while keeping the original manifest -> SHA-256 mismatch.
    let mut tampered = items.clone();
    for (p, data) in &mut tampered {
        if p == "MoonDrop.exe" {
            data[0] ^= 0xFF;
        }
    }
    let tampered_exe_zip = tmp.path().join("tampered-exe.zip");
    fs::write(
        &tampered_exe_zip,
        pack_zip(Some(&manifest_bytes), &tampered)?,
    )?;
    let err = Bundle::open(&tampered_exe_zip)?
        .stage(&tmp.path().join("s_exe"), false)
        .unwrap_err();
    assert!(format!("{err:#}").contains("SHA-256"), "{err:#}");

    // 2. Flip 1 byte in runtime/media/avcodec-63.dll -> SHA-256 mismatch.
    let mut tampered_dll = items.clone();
    for (p, data) in &mut tampered_dll {
        if p == "runtime/media/avcodec-63.dll" {
            data[0] ^= 0x01;
        }
    }
    let tampered_dll_zip = tmp.path().join("tampered-dll.zip");
    fs::write(
        &tampered_dll_zip,
        pack_zip(Some(&manifest_bytes), &tampered_dll)?,
    )?;
    assert!(Bundle::open(&tampered_dll_zip)?
        .stage(&tmp.path().join("s_dll"), false)
        .is_err());

    // 3. Tamper bundle_defaults.json while keeping same length -> SHA-256 mismatch.
    let mut tampered_defaults = items.clone();
    for (p, data) in &mut tampered_defaults {
        if p == DEFAULTS_FILE {
            let text = String::from_utf8(data.clone())?.replace("29876", "29877");
            *data = text.into_bytes();
        }
    }
    let tampered_def_zip = tmp.path().join("tampered-defaults.zip");
    fs::write(
        &tampered_def_zip,
        pack_zip(Some(&manifest_bytes), &tampered_defaults)?,
    )?;
    assert!(Bundle::open(&tampered_def_zip)?
        .stage(&tmp.path().join("s_def"), false)
        .is_err());

    // 4. Zero-byte file declared in manifest -> rejected.
    let mut zero_items = items.clone();
    zero_items.push(("THIRD_PARTY_LICENSES/EMPTY.txt".into(), Vec::new()));
    let zero_manifest = serde_json::to_vec(&build_manifest(&zero_items))?;
    let zero_zip = tmp.path().join("zero-byte.zip");
    fs::write(&zero_zip, pack_zip(Some(&zero_manifest), &zero_items)?)?;
    assert!(Bundle::open(&zero_zip)?
        .stage(&tmp.path().join("s_zero"), false)
        .is_err());

    Ok(())
}

#[test]
fn rejects_path_traversal_case_collision_extra_unlisted_entry_and_symlinks() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let base_items = standard_v3_payload_entries(true);

    // 1. Path traversal, absolute path, drive letter, backslash, colon.
    for (idx, bad_path) in [
        "../escaped.exe",
        "THIRD_PARTY_LICENSES/../../escaped.txt",
        "/absolute/path.txt",
        "C:/Windows/System32/evil.dll",
        r"THIRD_PARTY_LICENSES\backslash.txt",
        "THIRD_PARTY_LICENSES/ads:stream.txt",
    ]
    .into_iter()
    .enumerate()
    {
        let mut items = base_items.clone();
        items.push((bad_path.into(), b"payload".to_vec()));
        let manifest_bytes = serde_json::to_vec(&build_manifest(&items))?;
        let zip_path = tmp.path().join(format!("bad-path-{idx}.zip"));
        fs::write(&zip_path, pack_zip(Some(&manifest_bytes), &items)?)?;
        let stage_dir = tmp.path().join(format!("stage-bad-{idx}"));
        assert!(
            Bundle::open(&zip_path)?.stage(&stage_dir, false).is_err(),
            "must reject path {bad_path}"
        );
        assert!(!tmp.path().join("escaped.exe").exists());
        assert!(!tmp.path().join("escaped.txt").exists());
    }

    // 2. Case-colliding manifest/archive entries (Windows filesystem collision attack).
    let mut colliding = base_items.clone();
    colliding.push(("THIRD_PARTY_LICENSES/Readme.txt".into(), b"one".to_vec()));
    colliding.push(("THIRD_PARTY_LICENSES/readme.txt".into(), b"two".to_vec()));
    let colliding_manifest = serde_json::to_vec(&build_manifest(&colliding))?;
    let colliding_zip = tmp.path().join("case-collision.zip");
    fs::write(
        &colliding_zip,
        pack_zip(Some(&colliding_manifest), &colliding)?,
    )?;
    assert!(Bundle::open(&colliding_zip)?
        .stage(&tmp.path().join("s_collide"), false)
        .is_err());

    // 3. Extra unlisted archive entry not declared in manifest.sha256.json.
    let manifest_bytes = serde_json::to_vec(&build_manifest(&base_items))?;
    let mut with_extra = base_items.clone();
    with_extra.push((
        "THIRD_PARTY_LICENSES/unlisted.txt".into(),
        b"sneaky".to_vec(),
    ));
    let extra_zip = tmp.path().join("extra-unlisted.zip");
    fs::write(&extra_zip, pack_zip(Some(&manifest_bytes), &with_extra)?)?;
    assert!(Bundle::open(&extra_zip)?
        .stage(&tmp.path().join("s_extra"), false)
        .is_err());

    // 4. Symlink archive entry (ZIP S_IFLNK via ZipWriter::add_symlink).
    let mut sym_items = base_items.clone();
    sym_items.push((
        "THIRD_PARTY_LICENSES/link.txt".into(),
        b"../../outside".to_vec(),
    ));
    let sym_manifest = serde_json::to_vec(&build_manifest(&sym_items))?;
    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    writer.start_file(MANIFEST_FILE, SimpleFileOptions::default())?;
    writer.write_all(&sym_manifest)?;
    for (name, data) in &sym_items {
        if name == "THIRD_PARTY_LICENSES/link.txt" {
            writer.add_symlink(name, "../../outside", SimpleFileOptions::default())?;
        } else {
            writer.start_file(name, SimpleFileOptions::default())?;
            writer.write_all(data)?;
        }
    }
    let sym_zip = tmp.path().join("symlink.zip");
    fs::write(&sym_zip, writer.finish()?.into_inner())?;
    let sym_err = Bundle::open(&sym_zip)?
        .stage(&tmp.path().join("s_sym"), false)
        .unwrap_err();
    assert!(format!("{sym_err:#}").contains("符号链接"), "{sym_err:#}");

    // 5. Missing required component (omit 1 shader out of 36 or 1 media DLL out of 3).
    let missing_shader: Vec<_> = base_items
        .iter()
        .filter(|(p, _)| p != CAPTURE_WHITELIST[35])
        .cloned()
        .collect();
    let missing_shader_zip = tmp.path().join("missing-shader.zip");
    fs::write(
        &missing_shader_zip,
        pack_zip(
            Some(&serde_json::to_vec(&build_manifest(&missing_shader))?),
            &missing_shader,
        )?,
    )?;
    assert!(Bundle::open(&missing_shader_zip)?
        .stage(&tmp.path().join("s_miss_shader"), false)
        .is_err());

    let missing_media: Vec<_> = base_items
        .iter()
        .filter(|(p, _)| p != MEDIA_WHITELIST[2])
        .cloned()
        .collect();
    let missing_media_zip = tmp.path().join("missing-media.zip");
    fs::write(
        &missing_media_zip,
        pack_zip(
            Some(&serde_json::to_vec(&build_manifest(&missing_media))?),
            &missing_media,
        )?,
    )?;
    assert!(Bundle::open(&missing_media_zip)?
        .stage(&tmp.path().join("s_miss_media"), false)
        .is_err());

    Ok(())
}

#[test]
fn rejects_every_forbidden_legacy_brand_filename() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let base_items = standard_v3_payload_entries(true);

    // Dynamically construct each forbidden legacy token (reversed literals keep source 100% brand-clean).
    let forbidden_paths = [
        format!("drivers/{}-setup.exe", rev("ollopa")),
        format!("drivers/{}_host.exe", rev("enihsnus")),
        format!("drivers/{}-portable.zip", rev("thgilnoom")),
        format!("drivers/{}-core.exe", rev("reitysae")),
        format!("drivers/{}-1.5.5.msi", rev("ksedtsur")),
        format!("drivers/{}Core.dll", rev("6tq").to_ascii_uppercase()),
        format!("drivers/{}", rev("lld.tekcap")),
        format!("drivers/{}64.sys", rev("trevidniw")),
    ];

    for (idx, bad_name) in forbidden_paths.iter().enumerate() {
        assert!(
            payload::contains_forbidden_filename(bad_name),
            "forbidden detector missed {bad_name}"
        );
        let mut items = base_items.clone();
        items.push((bad_name.clone(), b"forbidden-binary".to_vec()));
        let manifest_bytes = serde_json::to_vec(&build_manifest(&items))?;
        let zip_path = tmp.path().join(format!("forbidden-{idx}.zip"));
        fs::write(&zip_path, pack_zip(Some(&manifest_bytes), &items)?)?;
        let err = Bundle::open(&zip_path)?
            .stage(&tmp.path().join(format!("s_forbid_{idx}")), false)
            .unwrap_err();
        assert!(
            format!("{err:#}").contains("禁止分发"),
            "unexpected error for {bad_name}: {err:#}"
        );
    }

    // Also verify Chinese legacy rescue phrase detection on text surfaces.
    assert!(payload::contains_forbidden_brand_token(&format!(
        "禁止出现{}",
        rev("道通急应用备")
    )));
    Ok(())
}

#[test]
fn optional_drivers_directory_stages_separately_from_install_root() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let mut items = standard_v3_payload_entries(true);
    items.push((
        "drivers/ViGEmBus-1.22.0.exe".into(),
        b"MZ-VIGEMBUS-SIGNED".to_vec(),
    ));
    let manifest_bytes = serde_json::to_vec(&build_manifest(&items))?;
    let zip_path = tmp.path().join("with-driver.zip");
    fs::write(&zip_path, pack_zip(Some(&manifest_bytes), &items)?)?;

    let staged = Bundle::open(&zip_path)?.stage(&tmp.path().join("stage_drv"), false)?;
    assert_eq!(staged.driver_files.len(), 1);
    assert_eq!(
        staged.driver_files[0],
        staged.drivers_root.join("ViGEmBus-1.22.0.exe")
    );
    assert!(staged.driver_files[0].is_file());
    assert!(!staged.install_root.join("drivers").exists());
    Ok(())
}

#[test]
fn rejects_non_canonical_case_on_reserved_ntfs_prefixes_and_metadata() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let base_items = standard_v3_payload_entries(true);

    for (idx, bad_path) in [
        "Runtime/Capture/extra.dll",
        "runtime/Capture/extra.dll",
        "Runtime/Media/extra.dll",
        "RUNTIME/MEDIA/extra.dll",
        "Runtime/extra.dll",
        "Bundle_Defaults.json",
        "Drivers/x.exe",
        "Drivers/sub/foo.exe",
        "third_party_licenses/extra.txt",
    ]
    .into_iter()
    .enumerate()
    {
        let mut items = base_items.clone();
        items.push((bad_path.into(), b"ntfs-case-bypass-probe".to_vec()));
        let manifest_bytes = serde_json::to_vec(&build_manifest(&items))?;
        let zip_path = tmp.path().join(format!("ntfs-case-{idx}.zip"));
        fs::write(&zip_path, pack_zip(Some(&manifest_bytes), &items)?)?;
        let res =
            Bundle::open(&zip_path)?.stage(&tmp.path().join(format!("stage_case_{idx}")), false);
        assert!(
            res.is_err(),
            "must reject non-canonical reserved path {bad_path}"
        );
    }

    Ok(())
}

#[test]
fn drivers_root_resolves_exact_paths_without_suffix_collision() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let mut items = standard_v3_payload_entries(true);
    // Order `drivers/sub/foo.exe` BEFORE `drivers/foo.exe` so any `.ends_with("foo.exe")` lookup
    // would wrongly match `drivers/sub/foo.exe` when verifying `drivers/foo.exe`.
    items.push((
        "drivers/sub/foo.exe".into(),
        b"DRIVER-SUB-FOO-PAYLOAD".to_vec(),
    ));
    items.push((
        "drivers/foo.exe".into(),
        b"DRIVER-ROOT-FOO-PAYLOAD".to_vec(),
    ));

    let manifest_bytes = serde_json::to_vec(&build_manifest(&items))?;
    let zip_path = tmp.path().join("drivers-suffix.zip");
    fs::write(&zip_path, pack_zip(Some(&manifest_bytes), &items)?)?;

    let staged = Bundle::open(&zip_path)?.stage(&tmp.path().join("stage_drv_exact"), false)?;
    assert_eq!(staged.driver_files.len(), 2);
    let sub_foo = staged.drivers_root.join("sub").join("foo.exe");
    let root_foo = staged.drivers_root.join("foo.exe");
    assert_eq!(fs::read(&sub_foo)?, b"DRIVER-SUB-FOO-PAYLOAD");
    assert_eq!(fs::read(&root_foo)?, b"DRIVER-ROOT-FOO-PAYLOAD");
    payload::verify_staged_tree(&staged, false)?;

    // Tamper with `drivers/foo.exe` on disk while leaving `drivers/sub/foo.exe` intact -> must fail!
    fs::write(&root_foo, b"TAMPERED-ROOT-FOO-DATA!")?;
    let err = payload::verify_staged_tree(&staged, false)
        .expect_err("tampered drivers/foo.exe must fail exact verification");
    assert!(format!("{err:#}").contains("SHA-256"), "{err:#}");
    Ok(())
}
