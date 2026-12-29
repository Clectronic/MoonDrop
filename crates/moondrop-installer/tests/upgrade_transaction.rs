//! Section 6.2 integration tests: MoonDrop 3.0 clean install, v2 -> v3 config migration,
//! atomic file swap with deterministic rollback on injected failure at every phase,
//! and embedded `machine.ps1` PowerShell AST + zero-brand verification.

use anyhow::{bail, Result};
use clap::Parser;
use moondrop_core::config::DaemonConfig;
use moondrop_installer::{
    config,
    engine::{NoopHooks, TransactionHooks, TransactionPhase, UpgradeTransaction},
    payload::{
        self, BundleDefaults, ManifestEntry, ManifestV3, CAPTURE_WHITELIST, CORE_REQUIRED,
        DEFAULTS_FILE, MANIFEST_FILE, MEDIA_WHITELIST,
    },
    Options,
};
use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{Cursor, Write},
    path::{Path, PathBuf},
};
use zip::{write::SimpleFileOptions, ZipWriter};

fn rev(s: &str) -> String {
    s.chars().rev().collect()
}

fn build_v3_bundle(dest: &Path, coord_url: &str) -> Result<usize> {
    let mut items: Vec<(String, Vec<u8>)> = Vec::new();
    let defaults = BundleDefaults {
        coord_urls: vec![coord_url.into()],
        coord_cert_pins: vec!["cd".repeat(32)],
        transfer_port: 29876,
        mesh_port: 11010,
    };
    items.push((DEFAULTS_FILE.into(), serde_json::to_vec(&defaults)?));
    for name in CORE_REQUIRED {
        items.push((name.into(), format!("v3-binary:{name}").into_bytes()));
    }
    items.push(("wintun.dll".into(), b"v3-wintun".to_vec()));
    for path in MEDIA_WHITELIST {
        items.push((path.into(), format!("v3-media:{path}").into_bytes()));
    }
    for path in CAPTURE_WHITELIST {
        items.push((path.into(), format!("v3-capture:{path}").into_bytes()));
    }
    items.push((
        "THIRD_PARTY_LICENSES/GPL-3.0-ONLY.txt".into(),
        b"GPL-3.0-only\r\n".to_vec(),
    ));
    items.push((
        "THIRD_PARTY_LICENSES/NOTICES.txt".into(),
        b"MoonDrop 3.0 Notices\r\n".to_vec(),
    ));

    let manifest = ManifestV3 {
        schema_version: 3,
        product: "MoonDrop".into(),
        version: "3.0.0".into(),
        generated_utc: Some("2026-12-27T00:00:00Z".into()),
        capture_file_count: Some(CAPTURE_WHITELIST.len()),
        media_file_count: Some(MEDIA_WHITELIST.len()),
        entries: items
            .iter()
            .map(|(path, data)| ManifestEntry {
                path: path.clone(),
                size: data.len() as u64,
                sha256: payload::sha256_bytes_hex(data).to_ascii_uppercase(),
                category: None,
            })
            .collect(),
    };

    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    writer.start_file(MANIFEST_FILE, SimpleFileOptions::default())?;
    writer.write_all(&serde_json::to_vec_pretty(&manifest)?)?;
    for (name, data) in &items {
        writer.start_file(name, SimpleFileOptions::default())?;
        writer.write_all(data)?;
    }
    fs::write(dest, writer.finish()?.into_inner())?;
    Ok(items.len())
}

fn snapshot_tree_sha256(root: &Path) -> Result<BTreeMap<String, String>> {
    fn walk(base: &Path, cur: &Path, out: &mut BTreeMap<String, String>) -> Result<()> {
        if !cur.exists() {
            return Ok(());
        }
        for entry in fs::read_dir(cur)? {
            let entry = entry?;
            let path = entry.path();
            let rel = path
                .strip_prefix(base)?
                .to_string_lossy()
                .replace('\\', "/");
            if entry.file_type()?.is_dir() {
                walk(base, &path, out)?;
            } else {
                let (_, hash) = payload::sha256_file_hex(&path)?;
                out.insert(rel, hash);
            }
        }
        Ok(())
    }
    let mut map = BTreeMap::new();
    walk(root, root, &mut map)?;
    Ok(map)
}

#[test]
fn clean_install_initializes_v3_files_and_config_atomically() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let install_dir = tmp.path().join("install");
    let data_dir = tmp.path().join("data");
    let target_dir = tmp.path().join("inbox");
    let shared_dir = tmp.path().join("shared");
    fs::create_dir_all(&target_dir)?;

    let bundle_path = tmp.path().join("v3.zip");
    let expected_entries = build_v3_bundle(&bundle_path, "https://coord.moondrop.example")?;

    let opts = Options {
        install_dir: install_dir.clone(),
        data_dir: data_dir.clone(),
        target_dir: Some(target_dir.clone()),
        shared_drive_dir: Some(shared_dir.clone()),
        shared_drive_quota_gb: Some(64),
        ..Options::parse_from(["setup", "--silent", "--no-launch"])
    };

    let mut hooks = NoopHooks;
    let report = UpgradeTransaction::execute(&opts, &bundle_path, &mut hooks)?;
    assert_eq!(report.completed_phases, TransactionPhase::ALL);
    assert_eq!(report.verified_files, expected_entries);

    // Verify all v3 binaries/assets landed cleanly.
    for path in CORE_REQUIRED
        .into_iter()
        .chain(MEDIA_WHITELIST)
        .chain(CAPTURE_WHITELIST)
    {
        assert!(install_dir.join(path).is_file(), "missing {path}");
    }
    assert!(install_dir.join(MANIFEST_FILE).is_file());
    assert!(install_dir.join("wintun.dll").is_file());

    // Verify v3 daemon.toml without .bak on fresh install.
    let cfg_path = data_dir.join("daemon.toml");
    assert!(cfg_path.is_file());
    assert!(!data_dir.join("daemon.toml.bak").exists());
    let raw_cfg = fs::read_to_string(&cfg_path)?;
    assert!(!payload::contains_forbidden_brand_token(&raw_cfg));
    let loaded = DaemonConfig::load(&cfg_path)?;
    assert_eq!(loaded.transfer_port, 29876);
    assert_eq!(loaded.shared_drive_quota_gb, 64);
    assert_eq!(loaded.target_dir, target_dir.display().to_string());
    assert_eq!(loaded.capture.username.as_deref(), Some("moondrop"));
    let pass = loaded.capture.password.as_deref().unwrap();
    assert_eq!(pass.len(), 20);
    assert!(pass.bytes().all(|b| b.is_ascii_alphanumeric()));
    Ok(())
}

#[test]
fn v2_to_v3_migration_preserves_user_settings_and_strips_obsolete_legacy_keys() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let install_dir = tmp.path().join("install");
    let data_dir = tmp.path().join("data");
    let shared_dir = tmp.path().join("shared");
    fs::create_dir_all(&install_dir)?;
    fs::create_dir_all(&data_dir)?;

    let k_net = rev("htap_reitysae");
    let k_client = rev("htap_thgilnoom");
    let k_rescue_path = rev("htap_ksedtsur");
    let k_rescue_id = rev("di_ksedtsur");
    let k_rescue_allow = rev("eucser_ksedtsur_wolla");
    let k_legacy_cap = rev("ollopa");

    let original_v2_toml = format!(
        r#"target_dir = 'D:\我的收件箱'
transfer_port = 33333
prevent_sleep = false
shared_drive_quota_gb = 88
{k_net} = 'C:\Program Files\MoonDrop\runtime\network\legacy.exe'
{k_client} = 'C:\Program Files\MoonDrop\runtime\legacy\client.exe'
{k_rescue_path} = 'C:\Program Files\Legacy\rescue.exe'
{k_rescue_id} = '123456789'
{k_rescue_allow} = true

[hotkeys]
open_transfers = ""

[{k_legacy_cap}]
web_url = "https://127.0.0.1:47990"
nvhttp_port = 47989
username = "preserved-admin"
password = "PreservedSecret12345"

[extension]
custom_flag = true
"#
    );
    fs::write(data_dir.join("daemon.toml"), &original_v2_toml)?;

    let bundle_path = tmp.path().join("v3.zip");
    build_v3_bundle(&bundle_path, "https://v3-coord.moondrop.example")?;

    let opts = Options {
        install_dir: install_dir.clone(),
        data_dir: data_dir.clone(),
        shared_drive_dir: Some(shared_dir),
        ..Options::parse_from(["setup", "--silent", "--no-launch"])
    };

    let mut hooks = NoopHooks;
    let report = UpgradeTransaction::execute(&opts, &bundle_path, &mut hooks)?;
    assert_eq!(report.completed_phases, TransactionPhase::ALL);

    // Backup preserves the exact pre-upgrade v2 file.
    assert_eq!(
        fs::read_to_string(data_dir.join("daemon.toml.bak"))?,
        original_v2_toml
    );

    let migrated_text = fs::read_to_string(data_dir.join("daemon.toml"))?;
    assert!(
        !payload::contains_forbidden_brand_token(&migrated_text),
        "migrated daemon.toml leaked legacy token:\n{migrated_text}"
    );
    let table: toml::Table = migrated_text.parse()?;
    for gone in [
        &k_net,
        &k_client,
        &k_rescue_path,
        &k_rescue_id,
        &k_rescue_allow,
        &k_legacy_cap,
    ] {
        assert!(!table.contains_key(gone), "obsolete key still present");
    }
    assert_eq!(table["extension"]["custom_flag"].as_bool(), Some(true));

    let cfg = DaemonConfig::load(data_dir.join("daemon.toml"))?;
    assert_eq!(cfg.target_dir, r"D:\我的收件箱");
    assert_eq!(cfg.transfer_port, 33333);
    assert_eq!(cfg.listen_addr, "[::]:33333");
    assert!(!cfg.prevent_sleep);
    assert_eq!(cfg.shared_drive_quota_gb, 88);
    assert_eq!(cfg.hotkeys.open_transfers, None);
    assert_eq!(cfg.capture.username.as_deref(), Some("preserved-admin"));
    assert_eq!(
        cfg.capture.password.as_deref(),
        Some("PreservedSecret12345")
    );
    assert_eq!(cfg.coord_urls, vec!["https://v3-coord.moondrop.example"]);

    // Subsequent managed upgrade updates coord_urls while preserving capture creds & custom settings.
    let bundle2 = tmp.path().join("v3-next.zip");
    build_v3_bundle(&bundle2, "https://v3-coord-2.moondrop.example")?;
    let report2 = UpgradeTransaction::execute(&opts, &bundle2, &mut hooks)?;
    assert_eq!(
        report2.merged_config.coord_urls,
        vec!["https://v3-coord-2.moondrop.example"]
    );
    assert_eq!(report2.merged_config.capture, cfg.capture);
    Ok(())
}

struct FailingHook {
    fail_on: TransactionPhase,
    rolled_back: Option<TransactionPhase>,
}

impl TransactionHooks for FailingHook {
    fn on_phase_start(&mut self, phase: TransactionPhase) -> Result<()> {
        if phase == self.fail_on {
            bail!("injected failure at {phase:?}");
        }
        Ok(())
    }

    fn on_rollback(&mut self, failed_phase: TransactionPhase) -> Result<()> {
        self.rolled_back = Some(failed_phase);
        Ok(())
    }
}

#[test]
fn deterministic_rollback_restores_binaries_and_config_bit_for_bit_at_every_phase() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let bundle_path = tmp.path().join("v3.zip");
    build_v3_bundle(&bundle_path, "https://coord.moondrop.example")?;

    for fail_phase in TransactionPhase::ALL {
        let case_root = tmp.path().join(format!("phase_{fail_phase:?}"));
        let install_dir = case_root.join("install");
        let data_dir = case_root.join("data");
        let target_dir = case_root.join("inbox");
        let shared_dir = case_root.join("shared");
        fs::create_dir_all(install_dir.join("runtime/media"))?;
        fs::create_dir_all(&data_dir)?;
        fs::create_dir_all(&target_dir)?;

        // Seed existing pre-upgrade installation and configuration.
        fs::write(install_dir.join("MoonDrop.exe"), b"ORIGINAL-V2-EXE-BYTES")?;
        fs::write(
            install_dir.join("uninstall-moondrop.ps1"),
            b"# ORIGINAL UNINSTALL",
        )?;
        fs::write(
            install_dir.join("MoonDrop.Common.ps1"),
            b"# ORIGINAL COMMON",
        )?;
        fs::write(
            install_dir.join("runtime/media/avcodec-63.dll"),
            b"ORIGINAL-AVCODEC-BYTES",
        )?;
        fs::write(install_dir.join("user_marker.txt"), b"keep-me-intact")?;
        fs::write(
            data_dir.join("daemon.toml"),
            "target_dir = 'C:\\\\OriginalInbox'\ntransfer_port = 29999\n",
        )?;
        fs::write(
            data_dir.join("daemon.toml.bak"),
            "target_dir = 'C:\\\\PreviousBackup'\ntransfer_port = 29876\n",
        )?;

        let before_install = snapshot_tree_sha256(&install_dir)?;
        let before_data = snapshot_tree_sha256(&data_dir)?;

        let opts = Options {
            install_dir: install_dir.clone(),
            data_dir: data_dir.clone(),
            target_dir: Some(target_dir),
            shared_drive_dir: Some(shared_dir),
            ..Options::parse_from(["setup", "--silent", "--no-launch"])
        };

        let mut hook = FailingHook {
            fail_on: fail_phase,
            rolled_back: None,
        };
        let err = UpgradeTransaction::execute(&opts, &bundle_path, &mut hook)
            .expect_err("injected failure must abort transaction");
        assert!(format!("{err:#}").contains("injected failure"), "{err:#}");
        assert_eq!(hook.rolled_back, Some(fail_phase));

        let after_install = snapshot_tree_sha256(&install_dir)?;
        let after_data = snapshot_tree_sha256(&data_dir)?;
        assert_eq!(
            after_install, before_install,
            "install_dir mismatch after rollback at {fail_phase:?}"
        );
        assert_eq!(
            after_data, before_data,
            "data_dir mismatch after rollback at {fail_phase:?}"
        );
        assert!(!install_dir.join("runtime/capture").exists());
        assert!(!install_dir.join("THIRD_PARTY_LICENSES").exists());
    }

    Ok(())
}

#[test]
fn mid_swap_filesystem_collision_rolls_back_partially_swapped_files() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let install_dir = tmp.path().join("install");
    let data_dir = tmp.path().join("data");
    let target_dir = tmp.path().join("inbox");
    let shared_dir = tmp.path().join("shared");
    fs::create_dir_all(&install_dir)?;
    fs::create_dir_all(&data_dir)?;
    fs::create_dir_all(&target_dir)?;

    // Place original files plus a directory colliding with a target DLL so SwapFiles fails midway.
    fs::write(install_dir.join("MoonDrop.exe"), b"OLD-MOONDROP-EXE")?;
    fs::write(install_dir.join("MoonDrop.Common.ps1"), b"OLD-COMMON")?;
    fs::create_dir_all(install_dir.join("runtime/media/swresample-7.dll"))?;
    fs::write(
        install_dir.join("runtime/media/swresample-7.dll/blocker.txt"),
        b"collision",
    )?;
    fs::write(
        data_dir.join("daemon.toml"),
        "target_dir = 'C:\\\\Inbox'\ntransfer_port = 29876\n",
    )?;

    let before_install = snapshot_tree_sha256(&install_dir)?;
    let before_data = snapshot_tree_sha256(&data_dir)?;

    let bundle_path = tmp.path().join("v3.zip");
    build_v3_bundle(&bundle_path, "https://coord.moondrop.example")?;

    let opts = Options {
        install_dir: install_dir.clone(),
        data_dir: data_dir.clone(),
        target_dir: Some(target_dir),
        shared_drive_dir: Some(shared_dir),
        ..Options::parse_from(["setup", "--silent", "--no-launch"])
    };

    let mut hooks = NoopHooks;
    assert!(UpgradeTransaction::execute(&opts, &bundle_path, &mut hooks).is_err());

    assert_eq!(snapshot_tree_sha256(&install_dir)?, before_install);
    assert_eq!(snapshot_tree_sha256(&data_dir)?, before_data);
    Ok(())
}

struct RegisterFailureOrderHook {
    install_dir: PathBuf,
    events: Vec<&'static str>,
    locked_exe: Option<File>,
}

impl TransactionHooks for RegisterFailureOrderHook {
    fn register_service(
        &mut self,
        install_dir: &Path,
        _data_dir: &Path,
        _cfg: &DaemonConfig,
        _mesh_port: u16,
    ) -> Result<()> {
        // Hold an open handle on the newly swapped MoonDrop.exe (blocks delete/rename on Windows
        // just like a running service) before failing RegisterService.
        let exe_path = install_dir.join("MoonDrop.exe");
        assert_eq!(fs::read(&exe_path)?, b"v3-binary:MoonDrop.exe");
        self.locked_exe = Some(File::open(&exe_path)?);
        self.events.push("register_service_fail");
        bail!("simulated Start-MoonDropService failure");
    }

    fn before_rollback(&mut self, failed_phase: TransactionPhase) -> Result<()> {
        assert_eq!(failed_phase, TransactionPhase::RegisterService);
        // Must execute STRICTLY BEFORE journal.restore(): new v3 binary is still on disk.
        let current = fs::read(self.install_dir.join("MoonDrop.exe"))?;
        assert_eq!(
            current, b"v3-binary:MoonDrop.exe",
            "before_rollback must run before journal.restore() restores MoonDrop.exe"
        );
        self.events.push("before_rollback");
        // Release the handle (simulating `machine("stop")` unlocking MoonDrop.exe).
        self.locked_exe.take();
        Ok(())
    }

    fn on_rollback(&mut self, failed_phase: TransactionPhase) -> Result<()> {
        assert_eq!(failed_phase, TransactionPhase::RegisterService);
        // By on_rollback, journal.restore() must have already restored original v2 binary.
        let restored = fs::read(self.install_dir.join("MoonDrop.exe"))?;
        assert_eq!(
            restored, b"ORIGINAL-V2-EXE-LOCK-TEST",
            "journal.restore() must complete before on_rollback"
        );
        self.events.push("on_rollback");
        Ok(())
    }
}

#[test]
fn before_rollback_runs_strictly_before_journal_restore_on_register_service_failure() -> Result<()>
{
    let tmp = tempfile::tempdir()?;
    let install_dir = tmp.path().join("install");
    let data_dir = tmp.path().join("data");
    let target_dir = tmp.path().join("inbox");
    let shared_dir = tmp.path().join("shared");
    fs::create_dir_all(install_dir.join("runtime/media"))?;
    fs::create_dir_all(&data_dir)?;
    fs::create_dir_all(&target_dir)?;

    fs::write(
        install_dir.join("MoonDrop.exe"),
        b"ORIGINAL-V2-EXE-LOCK-TEST",
    )?;
    fs::write(
        install_dir.join("runtime/media/avcodec-63.dll"),
        b"ORIGINAL-AVCODEC",
    )?;
    fs::write(
        data_dir.join("daemon.toml"),
        "target_dir = 'C:\\\\OriginalInbox'\ntransfer_port = 29876\n",
    )?;

    let before_install = snapshot_tree_sha256(&install_dir)?;
    let before_data = snapshot_tree_sha256(&data_dir)?;

    let bundle_path = tmp.path().join("v3.zip");
    build_v3_bundle(&bundle_path, "https://coord.moondrop.example")?;

    let opts = Options {
        install_dir: install_dir.clone(),
        data_dir: data_dir.clone(),
        target_dir: Some(target_dir),
        shared_drive_dir: Some(shared_dir),
        ..Options::parse_from(["setup", "--silent", "--no-launch"])
    };

    let mut hook = RegisterFailureOrderHook {
        install_dir: install_dir.clone(),
        events: Vec::new(),
        locked_exe: None,
    };
    let err = UpgradeTransaction::execute(&opts, &bundle_path, &mut hook)
        .expect_err("RegisterService failure must abort and roll back");
    assert!(
        format!("{err:#}").contains("simulated Start-MoonDropService failure"),
        "{err:#}"
    );
    assert_eq!(
        hook.events,
        vec!["register_service_fail", "before_rollback", "on_rollback"]
    );
    assert_eq!(snapshot_tree_sha256(&install_dir)?, before_install);
    assert_eq!(snapshot_tree_sha256(&data_dir)?, before_data);
    Ok(())
}

#[test]
fn utf8_bom_daemon_toml_upgrades_cleanly_and_phase3_failure_never_creates_shared_dir() -> Result<()>
{
    let tmp = tempfile::tempdir()?;
    let install_dir = tmp.path().join("install");
    let data_dir = tmp.path().join("data");
    let shared_dir = tmp.path().join("deferred_shared_drive");
    fs::create_dir_all(&install_dir)?;
    fs::create_dir_all(&data_dir)?;

    let bom_toml = format!(
        "\u{feff}target_dir = 'D:\\BOM收件箱'\n\
         transfer_port = 31234\n\
         shared_drive_dir = '{}'\n\
         shared_drive_quota_gb = 75\n\
         [capture]\n\
         username = 'bom-admin'\n\
         password = 'BomPassword123456789'\n",
        shared_dir.display()
    );
    fs::write(data_dir.join("daemon.toml"), bom_toml.as_bytes())?;

    let opts = Options {
        install_dir: install_dir.clone(),
        data_dir: data_dir.clone(),
        ..Options::parse_from(["setup", "--silent", "--no-launch"])
    };

    // All three config readers must tolerate UTF-8 BOM cleanly.
    assert_eq!(config::target(&opts)?, PathBuf::from(r"D:\BOM收件箱"));
    assert_eq!(config::shared_drive_dir(&opts), shared_dir);
    assert_eq!(config::shared_drive_quota_gb(&opts), 75);

    let bundle_path = tmp.path().join("v3.zip");
    build_v3_bundle(&bundle_path, "https://bom-coord.moondrop.example")?;

    // 1. Failing at Phase 3 (VerifyManifest) must NEVER create `shared_dir` during Phase 2 Stage.
    let mut fail_phase3 = FailingHook {
        fail_on: TransactionPhase::VerifyManifest,
        rolled_back: None,
    };
    assert!(UpgradeTransaction::execute(&opts, &bundle_path, &mut fail_phase3).is_err());
    assert!(
        !shared_dir.exists(),
        "Phase 3 VerifyManifest failure must not leave a prematurely created shared_dir on disk"
    );

    // 2. Full valid upgrade succeeds on UTF-8 BOM daemon.toml and creates shared_dir in Phase 5.
    let mut ok_hooks = NoopHooks;
    let report = UpgradeTransaction::execute(&opts, &bundle_path, &mut ok_hooks)?;
    assert_eq!(report.completed_phases, TransactionPhase::ALL);
    assert!(
        shared_dir.is_dir(),
        "Phase 5 after_config_commit must create shared_dir on committed install"
    );
    let committed_raw = fs::read_to_string(data_dir.join("daemon.toml"))?;
    assert!(!committed_raw.starts_with('\u{feff}'));
    let loaded = DaemonConfig::load(data_dir.join("daemon.toml"))?;
    assert_eq!(loaded.target_dir, r"D:\BOM收件箱");
    assert_eq!(loaded.transfer_port, 31234);
    assert_eq!(loaded.shared_drive_dir, shared_dir.display().to_string());
    assert_eq!(loaded.shared_drive_quota_gb, 75);
    assert_eq!(loaded.capture.username.as_deref(), Some("bom-admin"));
    assert_eq!(
        loaded.capture.password.as_deref(),
        Some("BomPassword123456789")
    );
    Ok(())
}

#[cfg(windows)]
#[test]
fn embedded_machine_ps1_passes_powershell_ast_and_has_zero_brand_or_wmi_hits() -> Result<()> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let machine_path = manifest_dir.join("src").join("machine.ps1");
    let uninstall_path = manifest_dir
        .join("..")
        .join("..")
        .join("scripts")
        .join("windows")
        .join("uninstall-moondrop.ps1");

    let machine_bytes = fs::read(&machine_path)?;
    assert!(
        machine_bytes.starts_with(&[0xEF, 0xBB, 0xBF]),
        "src/machine.ps1 must preserve UTF-8 BOM for PowerShell 5.1"
    );

    for script_path in [&machine_path, &uninstall_path] {
        let (mut cmd, script_stdin) = moondrop_installer::engine::powershell(
            r#"
$tokens = $null
$errors = $null
$text = [IO.File]::ReadAllText($env:MD_TEST_SCRIPT, [Text.UTF8Encoding]::new($true))
[void][System.Management.Automation.Language.Parser]::ParseInput($text, [ref]$tokens, [ref]$errors)
if ($errors -and $errors.Count -gt 0) {
    throw (($errors | ForEach-Object { $_.Message }) -join '; ')
}
"#,
        );
        cmd.env("MD_TEST_SCRIPT", script_path);
        moondrop_installer::engine::execute_with_stdin(&mut cmd, Some(&script_stdin), 15, true)?;
    }

    let machine_src = fs::read_to_string(&machine_path)?;
    assert!(
        !payload::contains_forbidden_brand_token(&machine_src),
        "machine.ps1 must have 0 brand hits"
    );
    let lower = machine_src.to_ascii_lowercase();
    for forbidden_wmi in [
        "get-wmiobject",
        "get-ciminstance",
        "win32_service",
        "win32_process",
        "portable.dat",
    ] {
        assert!(
            !lower.contains(forbidden_wmi),
            "machine.ps1 must not contain {forbidden_wmi}"
        );
    }

    for required in [
        "MoonDrop.exe",
        "MoonDropService",
        "MoonDrop 后台服务",
        "Initialize-MoonDropCaptureDataDirectory",
        "Enable-MoonDropSoftwareSas",
        "enable-ipv6",
        "Set-MoonDropFirewall",
        "CommonPrograms",
        "MoonDrop.lnk",
        "卸载 MoonDrop.lnk",
        r"HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\MoonDrop",
        "DisplayVersion",
        "3.0.0",
        "$InstallDir = Get-MoonDropDirectory $env:MD_INSTALL",
        "$DataDir = Get-MoonDropDirectory $env:MD_DATA",
        "$uninstallShortcut.WorkingDirectory = $env:SystemRoot",
        r#"-InstallDir "{1}" -DataDir "{2}""#,
        "$lnkBytes[0x15] = [byte]($lnkBytes[0x15] -bor 0x20)",
        "'cleanup'",
        "'rollback-clean'",
    ] {
        assert!(
            machine_src.contains(required),
            "machine.ps1 missing required MoonDrop 3.0 snippet: {required}"
        );
    }

    // Verify N3-01 atomic ordering inside 'register': Start-MoonDropService comes AFTER
    // Set-MoonDropService, Set-MoonDropFirewall, shortcuts, and Uninstall registry writes,
    // and destructive v2 cleanup lives strictly in 'cleanup' (never in 'register').
    let switch_idx = machine_src
        .find("switch ($env:MD_STEP)")
        .expect("switch block");
    let norm_idx = machine_src
        .find("$InstallDir = Get-MoonDropDirectory $env:MD_INSTALL")
        .expect("entry normalization");
    assert!(
        norm_idx < switch_idx,
        "InstallDir/DataDir normalization must happen once at script entry before switch"
    );

    let reg_start = machine_src.find("'register' {").expect("register branch");
    let cleanup_start = machine_src.find("'cleanup' {").expect("cleanup branch");
    let rollback_clean_start = machine_src
        .find("'rollback-clean' {")
        .expect("rollback-clean branch");
    let register_block = &machine_src[reg_start..cleanup_start];
    let cleanup_block = &machine_src[cleanup_start..rollback_clean_start];

    assert!(
        !register_block.contains("MoonDropDaemon")
            && !register_block.contains("moondrop-ui.exe")
            && !register_block.contains("moondrop-daemon.exe"),
        "register block must not perform destructive v2 cleanup before commit"
    );
    assert!(
        cleanup_block.contains("MoonDropDaemon")
            && cleanup_block.contains("moondrop-ui.exe")
            && cleanup_block.contains("moondrop-daemon.exe"),
        "cleanup block must perform post-commit v2 cleanup"
    );

    let start_svc_idx = register_block
        .find("Start-MoonDropService MoonDropService")
        .expect("Start-MoonDropService in register");
    for before_start in [
        "Set-MoonDropService MoonDropService",
        "Set-MoonDropFirewall",
        "MoonDrop.lnk",
        "卸载 MoonDrop.lnk",
        "UninstallString",
    ] {
        let pos = register_block
            .find(before_start)
            .unwrap_or_else(|| panic!("missing {before_start} in register"));
        assert!(
            pos < start_svc_idx,
            "{before_start} must execute BEFORE Start-MoonDropService MoonDropService"
        );
    }
    assert!(
        !register_block.contains("$uninstallShortcut.WorkingDirectory = $InstallDir"),
        "uninstall shortcut must never lock CWD to $InstallDir"
    );

    // Live verification of Shell Link SLDF_RUNAS_USER (byte[0x15] |= 0x20) and SystemRoot CWD.
    let lnk_tmp = tempfile::tempdir()?;
    let lnk_path = lnk_tmp.path().join("卸载 MoonDrop.lnk");
    let (mut lnk_cmd, lnk_stdin) = moondrop_installer::engine::powershell(
        r#"
$shell = New-Object -ComObject WScript.Shell
$psExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$args = '-NoProfile -ExecutionPolicy Bypass -File "D:\CustomApp\uninstall-moondrop.ps1" -InstallDir "D:\CustomApp" -DataDir "E:\CustomData"'
$sc = $shell.CreateShortcut($env:MD_TEST_LNK)
$sc.TargetPath = $psExe
$sc.Arguments = $args
$sc.WorkingDirectory = $env:SystemRoot
$sc.Save()
$bytes = [IO.File]::ReadAllBytes($env:MD_TEST_LNK)
if ($bytes.Length -le 0x15) { throw 'invalid lnk header' }
$bytes[0x15] = [byte]($bytes[0x15] -bor 0x20)
[IO.File]::WriteAllBytes($env:MD_TEST_LNK, $bytes)
$verifyBytes = [IO.File]::ReadAllBytes($env:MD_TEST_LNK)
if (($verifyBytes[0x15] -band 0x20) -ne 0x20) { throw 'SLDF_RUNAS_USER bit not set' }
$readback = $shell.CreateShortcut($env:MD_TEST_LNK)
if ($readback.WorkingDirectory -ine $env:SystemRoot) { throw "bad cwd: $($readback.WorkingDirectory)" }
if (-not $readback.Arguments.Contains('-InstallDir "D:\CustomApp" -DataDir "E:\CustomData"')) {
    throw "missing custom path args: $($readback.Arguments)"
}
"#,
    );
    lnk_cmd.env("MD_TEST_LNK", &lnk_path);
    moondrop_installer::engine::execute_with_stdin(&mut lnk_cmd, Some(&lnk_stdin), 15, true)?;

    Ok(())
}
