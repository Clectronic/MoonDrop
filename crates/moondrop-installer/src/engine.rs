//! MoonDrop 3.0 atomic upgrade transaction engine and Windows service registration.
//!
//! Transaction phases (`Backup -> Stage -> VerifyManifest -> SwapFiles -> CommitConfig -> RegisterService`)
//! execute deterministically with full rollback restoring original binaries and `daemon.toml`
//! on failure at any stage.

use crate::{
    config,
    payload::{self, Bundle},
    Options,
};
use anyhow::{ensure, Context, Result};
use moondrop_core::config::DaemonConfig;
use std::{
    fs,
    path::{Path, PathBuf},
};

#[cfg(windows)]
use anyhow::bail;
#[cfg(windows)]
use std::{
    fs::File,
    io::{self, Read, Write},
    os::windows::process::CommandExt,
    process::{Command, ExitCode, Stdio},
    sync::mpsc::{self, Receiver, Sender},
    thread,
    time::{Duration, Instant},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransactionPhase {
    Backup,
    Stage,
    VerifyManifest,
    SwapFiles,
    CommitConfig,
    RegisterService,
}

impl TransactionPhase {
    pub const ALL: [Self; 6] = [
        Self::Backup,
        Self::Stage,
        Self::VerifyManifest,
        Self::SwapFiles,
        Self::CommitConfig,
        Self::RegisterService,
    ];
}

#[derive(Debug, Clone)]
pub struct TransactionReport {
    pub completed_phases: Vec<TransactionPhase>,
    pub merged_config: DaemonConfig,
    pub verified_files: usize,
    pub driver_files: Vec<PathBuf>,
}

/// Extensible hooks allowing production Windows installs to coordinate SCM/firewall/drivers
/// while integration tests can observe phases and inject deterministic failures.
pub trait TransactionHooks {
    fn on_phase_start(&mut self, _phase: TransactionPhase) -> Result<()> {
        Ok(())
    }

    fn before_swap(&mut self, _install_dir: &Path, _data_dir: &Path) -> Result<()> {
        Ok(())
    }

    fn after_config_commit(
        &mut self,
        _install_dir: &Path,
        _data_dir: &Path,
        cfg: &DaemonConfig,
        _driver_files: &[PathBuf],
    ) -> Result<()> {
        if cfg.shared_drive_enabled && !cfg.shared_drive_dir.trim().is_empty() {
            let _ = fs::create_dir_all(&cfg.shared_drive_dir);
        }
        Ok(())
    }

    fn register_service(
        &mut self,
        _install_dir: &Path,
        _data_dir: &Path,
        _cfg: &DaemonConfig,
        _mesh_port: u16,
    ) -> Result<()> {
        Ok(())
    }

    fn before_rollback(&mut self, _failed_phase: TransactionPhase) -> Result<()> {
        Ok(())
    }

    fn on_rollback(&mut self, _failed_phase: TransactionPhase) -> Result<()> {
        Ok(())
    }
}

#[derive(Default)]
pub struct NoopHooks;

impl TransactionHooks for NoopHooks {}

struct RollbackJournal {
    install_dir: PathBuf,
    data_dir: PathBuf,
    swapped_files: Vec<(PathBuf, Option<PathBuf>)>,
    created_dirs: Vec<PathBuf>,
    original_config_backup: Option<PathBuf>,
    original_config_bak_backup: Option<PathBuf>,
    config_touched: bool,
}

impl RollbackJournal {
    fn new(install_dir: PathBuf, data_dir: PathBuf) -> Self {
        Self {
            install_dir,
            data_dir,
            swapped_files: Vec::new(),
            created_dirs: Vec::new(),
            original_config_backup: None,
            original_config_bak_backup: None,
            config_touched: false,
        }
    }

    fn ensure_dir_tracked(&mut self, dir: &Path) -> Result<()> {
        if dir.is_dir() {
            return Ok(());
        }
        let mut missing = Vec::new();
        let mut cursor = dir.to_path_buf();
        while !cursor.exists() {
            missing.push(cursor.clone());
            if cursor == self.install_dir {
                break;
            }
            let Some(parent) = cursor.parent() else {
                break;
            };
            cursor = parent.to_path_buf();
        }
        for target in missing.into_iter().rev() {
            fs::create_dir(&target)?;
            self.created_dirs.push(target);
        }
        Ok(())
    }

    fn restore(&mut self) -> Result<()> {
        let mut first_err: Option<anyhow::Error> = None;

        if self.config_touched {
            let live_cfg = self.data_dir.join("daemon.toml");
            let live_bak = self.data_dir.join("daemon.toml.bak");
            match &self.original_config_backup {
                Some(orig) => {
                    if let Err(err) = fs::copy(orig, &live_cfg) {
                        first_err.get_or_insert_with(|| err.into());
                    }
                }
                None => {
                    if live_cfg.is_file() {
                        if let Err(err) = fs::remove_file(&live_cfg) {
                            first_err.get_or_insert_with(|| err.into());
                        }
                    }
                }
            }
            match &self.original_config_bak_backup {
                Some(orig_bak) => {
                    if let Err(err) = fs::copy(orig_bak, &live_bak) {
                        first_err.get_or_insert_with(|| err.into());
                    }
                }
                None => {
                    if live_bak.is_file() {
                        if let Err(err) = fs::remove_file(&live_bak) {
                            first_err.get_or_insert_with(|| err.into());
                        }
                    }
                }
            }
        }

        for (live_path, saved) in self.swapped_files.drain(..).rev() {
            if let Some(previous) = saved {
                if live_path.is_file() {
                    let _ = fs::remove_file(&live_path);
                }
                if let Err(err) = fs::rename(&previous, &live_path) {
                    first_err.get_or_insert_with(|| err.into());
                }
            } else if live_path.is_file() {
                if let Err(err) = fs::remove_file(&live_path) {
                    first_err.get_or_insert_with(|| err.into());
                }
            }
        }

        for dir in self.created_dirs.drain(..).rev() {
            let _ = fs::remove_dir(&dir);
        }

        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(())
    }
}

/// Pure testable MoonDrop 3.0 upgrade & clean-install transaction coordinator.
pub struct UpgradeTransaction;

impl UpgradeTransaction {
    pub fn execute<H: TransactionHooks>(
        opts: &Options,
        bundle_path: &Path,
        hooks: &mut H,
    ) -> Result<TransactionReport> {
        let mut completed_phases = Vec::with_capacity(TransactionPhase::ALL.len());
        fs::create_dir_all(&opts.install_dir)?;
        fs::create_dir_all(&opts.data_dir)?;

        let install_tx_dir = tempfile::Builder::new()
            .prefix(".setup-tx-")
            .tempdir_in(&opts.install_dir)
            .context("无法创建安装暂存目录")?;
        let data_tx_dir = tempfile::Builder::new()
            .prefix(".setup-cfg-")
            .tempdir_in(&opts.data_dir)
            .context("无法创建配置暂存目录")?;

        let mut journal = RollbackJournal::new(opts.install_dir.clone(), opts.data_dir.clone());
        let mut current_phase = TransactionPhase::Backup;

        let outcome: Result<TransactionReport> = (|| {
            // Phase 1: Backup existing configuration snapshot before mutating anything.
            current_phase = TransactionPhase::Backup;
            hooks.on_phase_start(TransactionPhase::Backup)?;
            let live_cfg = opts.data_dir.join("daemon.toml");
            if live_cfg.is_file() {
                let snap = data_tx_dir.path().join("daemon.toml.orig");
                fs::copy(&live_cfg, &snap).context("无法备份原有 daemon.toml")?;
                journal.original_config_backup = Some(snap);
            }
            let live_bak = opts.data_dir.join("daemon.toml.bak");
            if live_bak.is_file() {
                let snap_bak = data_tx_dir.path().join("daemon.toml.bak.orig");
                fs::copy(&live_bak, &snap_bak).context("无法备份原有 daemon.toml.bak")?;
                journal.original_config_bak_backup = Some(snap_bak);
            }
            completed_phases.push(TransactionPhase::Backup);

            // Phase 2: Stage archive & build validated candidate daemon.toml in private temp dirs.
            current_phase = TransactionPhase::Stage;
            hooks.on_phase_start(TransactionPhase::Stage)?;
            let mut bundle = Bundle::open(bundle_path)?;
            let staged = bundle.stage(install_tx_dir.path(), opts.skip_capture)?;
            let candidate = data_tx_dir.path().join("daemon.toml.candidate");
            let merged_config = config::prepare(opts, &staged.defaults, &candidate)?;
            completed_phases.push(TransactionPhase::Stage);

            // Phase 3: Independent on-disk manifest & SHA-256 verification before swapping live files.
            current_phase = TransactionPhase::VerifyManifest;
            hooks.on_phase_start(TransactionPhase::VerifyManifest)?;
            payload::verify_staged_tree(&staged, opts.skip_capture)?;
            completed_phases.push(TransactionPhase::VerifyManifest);

            // Phase 4: Atomically swap staged files into install_dir with full rollback journal.
            current_phase = TransactionPhase::SwapFiles;
            hooks.on_phase_start(TransactionPhase::SwapFiles)?;
            hooks.before_swap(&opts.install_dir, &opts.data_dir)?;
            let backup_root = install_tx_dir.path().join("previous");
            swap_files_with_journal(
                &staged.install_root,
                &opts.install_dir,
                &backup_root,
                &mut journal,
            )?;
            completed_phases.push(TransactionPhase::SwapFiles);

            // Phase 5: Commit validated v3 daemon.toml and run post-config provisioning.
            current_phase = TransactionPhase::CommitConfig;
            hooks.on_phase_start(TransactionPhase::CommitConfig)?;
            journal.config_touched = true;
            commit_daemon_config(&candidate, &opts.data_dir)?;
            hooks.after_config_commit(
                &opts.install_dir,
                &opts.data_dir,
                &merged_config,
                &staged.driver_files,
            )?;
            completed_phases.push(TransactionPhase::CommitConfig);

            // Phase 6: Register & start Windows service, firewall, and shortcuts.
            current_phase = TransactionPhase::RegisterService;
            hooks.on_phase_start(TransactionPhase::RegisterService)?;
            hooks.register_service(
                &opts.install_dir,
                &opts.data_dir,
                &merged_config,
                staged.defaults.mesh_port,
            )?;
            completed_phases.push(TransactionPhase::RegisterService);

            Ok(TransactionReport {
                completed_phases,
                merged_config,
                verified_files: staged.verified_files,
                driver_files: staged.driver_files,
            })
        })();

        match outcome {
            Ok(report) => {
                drop(install_tx_dir);
                drop(data_tx_dir);
                Ok(report)
            }
            Err(err) => {
                let before_rb_res = hooks.before_rollback(current_phase);
                let rollback_res = journal.restore();
                let hook_res = hooks.on_rollback(current_phase);
                drop(install_tx_dir);
                drop(data_tx_dir);
                let mut final_err = err;
                if let Err(brb_err) = before_rb_res {
                    final_err = final_err.context(format!("回滚前置清理失败：{brb_err:#}"));
                }
                if let Err(rb_err) = rollback_res {
                    final_err = final_err.context(format!("事务回滚时发生附加错误：{rb_err:#}"));
                }
                if let Err(hk_err) = hook_res {
                    final_err = final_err.context(format!("恢复回调失败：{hk_err:#}"));
                }
                Err(final_err)
            }
        }
    }
}

/// Atomically replaces `daemon.toml`, preserving a `.bak` copy only when upgrading.
pub fn commit_daemon_config(candidate: &Path, data_dir: &Path) -> Result<()> {
    let dest = data_dir.join("daemon.toml");
    if dest.is_file() {
        fs::copy(&dest, data_dir.join("daemon.toml.bak"))
            .context("无法写入 daemon.toml.bak 备份")?;
    }
    fs::rename(candidate, &dest).context("无法原子更新 daemon.toml")?;
    Ok(())
}

/// Replaces shipped files inside `dest` while journaling every move so failures roll back cleanly.
fn swap_files_with_journal(
    source: &Path,
    dest: &Path,
    backup: &Path,
    journal: &mut RollbackJournal,
) -> Result<()> {
    journal.ensure_dir_tracked(dest)?;
    let mut items: Vec<_> = fs::read_dir(source)?.collect::<std::io::Result<Vec<_>>>()?;
    items.sort_by_key(|e| e.file_name());
    for entry in items {
        let path = dest.join(entry.file_name());
        let old = backup.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            if path.try_exists()? {
                ensure!(path.is_dir(), "目标路径不是目录：{}", path.display());
            }
            swap_files_with_journal(&entry.path(), &path, &old, journal)?;
            continue;
        }
        let saved = if path.try_exists()? {
            ensure!(path.is_file(), "目标路径不是文件：{}", path.display());
            fs::create_dir_all(backup)?;
            fs::rename(&path, &old)
                .with_context(|| format!("文件被占用，请退出后重试：{}", path.display()))?;
            Some(old)
        } else {
            None
        };
        journal.swapped_files.push((path.clone(), saved));
        fs::rename(entry.path(), &path)
            .with_context(|| format!("部署文件失败：{}", path.display()))?;
    }
    Ok(())
}

#[cfg(windows)]
#[derive(Clone)]
pub struct InstallProgress {
    pub percent: f32,
    pub step_title: String,
    pub log_line: String,
    pub finished: bool,
    pub error: Option<String>,
}

#[cfg(windows)]
struct Reporter {
    tx: Sender<InstallProgress>,
    percent: f32,
    warnings: usize,
}

#[cfg(windows)]
impl Reporter {
    fn step(&mut self, percent: f32, title: &str, line: &str) {
        self.percent = percent;
        let _ = self.tx.send(InstallProgress {
            percent,
            step_title: title.into(),
            log_line: line.into(),
            finished: false,
            error: None,
        });
    }

    fn warn(&mut self, name: &str, error: anyhow::Error) {
        self.warnings += 1;
        self.step(
            self.percent,
            name,
            &format!("警告 · {name} 需要检查，{error:#}"),
        );
    }
}

#[cfg(windows)]
pub fn start(opts: Options) -> Receiver<InstallProgress> {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut progress = Reporter {
            tx,
            percent: 0.,
            warnings: 0,
        };
        let result = install(opts, &mut progress);
        let error = result.err().map(|e| format!("{e:#}"));
        let line = match &error {
            Some(e) => format!("安装失败 · {e}"),
            None if progress.warnings > 0 => format!(
                "核心服务已启动，有 {} 项警告，请查看安装记录。",
                progress.warnings
            ),
            None => "安装完成！MoonDrop 3.0 已准备就绪".into(),
        };
        let _ = progress.tx.send(InstallProgress {
            percent: if error.is_some() {
                progress.percent
            } else {
                100.
            },
            step_title: if error.is_some() {
                "安装失败"
            } else {
                "安装完成"
            }
            .into(),
            log_line: line,
            finished: true,
            error,
        });
    });
    rx
}

#[cfg(windows)]
pub fn silent(opts: Options) -> ExitCode {
    let mut log = tempfile::Builder::new()
        .prefix("MoonDrop-Setup-")
        .suffix(".log")
        .tempfile()
        .and_then(|f| f.keep().map_err(|e| e.error))
        .ok();
    if let Some((_, path)) = &log {
        let _ = writeln!(std::io::stdout(), "安装日志 {}", path.display());
    }
    let ui = (!opts.no_launch).then(|| opts.install_dir.clone());
    let mut output = |line: &str| {
        let _ = writeln!(std::io::stdout(), "{line}");
        if let Some((file, _)) = &mut log {
            let _ = writeln!(file, "{line}");
        }
    };
    for event in start(opts) {
        output(&format!(
            "[{:3.0}%] {}  {}",
            event.percent, event.step_title, event.log_line
        ));
        if event.finished {
            if event.error.is_some() {
                return ExitCode::FAILURE;
            }
            if let Some(dir) = ui {
                if let Err(e) = launch(&dir) {
                    output(&format!("请手动打开 MoonDrop，{e}"));
                }
            }
            return ExitCode::SUCCESS;
        }
    }
    output("安装线程意外中止");
    ExitCode::FAILURE
}

#[cfg(windows)]
fn system_root() -> PathBuf {
    PathBuf::from(std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into()))
}

#[cfg(windows)]
pub fn launch(dir: &Path) -> Result<()> {
    Command::new(system_root().join("explorer.exe"))
        .arg(dir.join("MoonDrop.exe"))
        .spawn()?;
    Ok(())
}

#[cfg(windows)]
pub fn execute(cmd: &mut Command, seconds: u64, capture: bool) -> Result<i32> {
    execute_with_stdin(cmd, None, seconds, capture)
}

#[cfg(windows)]
pub fn execute_with_stdin(
    cmd: &mut Command,
    stdin_bytes: Option<&[u8]>,
    seconds: u64,
    capture: bool,
) -> Result<i32> {
    let mut child = cmd
        .creation_flags(0x08000000)
        .stdin(if stdin_bytes.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::null())
        .stderr(if capture {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .spawn()?;
    let stdin_writer = if let Some(bytes) = stdin_bytes {
        let payload = bytes.to_vec();
        child.stdin.take().map(|mut pipe| {
            thread::spawn(move || {
                let _ = pipe.write_all(&payload);
                let _ = pipe.flush();
                drop(pipe);
            })
        })
    } else {
        None
    };
    let stderr = child.stderr.take().map(|mut pipe| {
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let mut prefix = Vec::new();
            let _ = pipe.by_ref().take(4096).read_to_end(&mut prefix);
            let _ = tx.send(prefix);
            let _ = io::copy(&mut pipe, &mut io::sink());
        });
        rx
    });
    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait()? {
            if let Some(writer) = stdin_writer {
                let _ = writer.join();
            }
            if !status.success() {
                if let Some(rx) = stderr {
                    let buf = rx.recv_timeout(Duration::from_secs(1)).unwrap_or_default();
                    let msg = String::from_utf8_lossy(&buf);
                    bail!("Windows 配置失败（{status}）{}", msg.trim());
                }
            }
            return status.code().context("子进程未返回退出码");
        }
        if start.elapsed() >= Duration::from_secs(seconds) {
            let _ = child.kill();
            let _ = child.wait();
            if let Some(writer) = stdin_writer {
                let _ = writer.join();
            }
            bail!("等待超过 {seconds} 秒，请检查服务状态");
        }
        thread::sleep(Duration::from_millis(120));
    }
}

#[cfg(windows)]
fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        let triple = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Prepares an elevated-safe Windows PowerShell 5.1 command that feeds the combined
/// `MoonDrop.Common.ps1 + body` script directly via `stdin` (`-Command -`) with zero
/// temporary `.ps1` file staging in `%TEMP%`.
#[cfg(windows)]
pub fn powershell(body: &str) -> (Command, Vec<u8>) {
    let combined = format!(
        "{}\r\n{}\r\n",
        include_str!("../../../scripts/windows/MoonDrop.Common.ps1").trim_start_matches('\u{feff}'),
        body.trim_start_matches('\u{feff}'),
    );
    let b64 = encode_base64(combined.as_bytes());
    // Pure-ASCII single-line bootstrap over stdin avoids OEM codepage mojibake and
    // PowerShell 5.1 `-Command -` multiline REPL flush quirks while preserving exact
    // UTF-8 strings, `$ErrorActionPreference = 'Stop'`, and explicit exit codes.
    let stdin_script = format!(
        "[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false); \
         $ErrorActionPreference='Stop'; \
         try {{ & ([ScriptBlock]::Create([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{b64}')))) }} \
         catch {{ [Console]::Error.WriteLine($_.Exception.Message); exit 1 }}; \
         exit 0\r\n"
    );
    let mut cmd =
        Command::new(system_root().join(r"System32\WindowsPowerShell\v1.0\powershell.exe"));
    cmd.args([
        "-NoLogo",
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-Command",
        "-",
    ]);
    (cmd, stdin_script.into_bytes())
}

#[cfg(windows)]
fn windows_service_exists(name: &str) -> bool {
    let mut cmd = Command::new(system_root().join(r"System32\sc.exe"));
    cmd.args(["query", name]);
    matches!(execute(&mut cmd, 15, false), Ok(0))
}

#[cfg(windows)]
fn machine(opts: &Options, step: &str, transfer_port: u16, mesh_port: u16) -> Result<()> {
    let (mut cmd, script_stdin) = powershell(include_str!("machine.ps1"));
    let display_version = if env!("CARGO_PKG_VERSION").starts_with("0.") {
        "3.0.0"
    } else {
        env!("CARGO_PKG_VERSION")
    };
    cmd.env("MD_STEP", step)
        .env("MD_INSTALL", &opts.install_dir)
        .env("MD_DATA", &opts.data_dir)
        .env(
            "MD_TARGET",
            opts.target_dir.as_ref().context("缺少接收目录")?,
        )
        .env("MD_PORT", transfer_port.to_string())
        .env("MD_MESH_PORT", mesh_port.to_string())
        .env("MD_VERSION", display_version);
    execute_with_stdin(&mut cmd, Some(&script_stdin), 120, true)?;
    Ok(())
}

/// Installs optional bundled shared system drivers from `drivers/` (e.g., ViGEmBus) when present.
#[cfg(windows)]
fn install_optional_shared_drivers(driver_files: &[PathBuf], progress: &mut Reporter) {
    for path in driver_files {
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let lower = name.to_ascii_lowercase();
        if lower.starts_with("vigembus") && lower.ends_with(".exe") {
            if moondrop_daemon::host_probe::gamepad_driver_ready() {
                continue;
            }
            let dir = path.parent().unwrap_or_else(|| Path::new("."));
            let res = execute(
                Command::new(path)
                    .args(["/exenoui", "/qn", "/norestart"])
                    .current_dir(dir),
                180,
                false,
            )
            .and_then(|code| {
                ensure!(
                    matches!(code, 0 | 3010 | 1641),
                    "虚拟手柄驱动安装失败，退出码 {code}"
                );
                Ok(())
            });
            if let Err(err) = res {
                progress.warn("虚拟手柄驱动", err);
            }
        }
    }
}

#[cfg(windows)]
struct ProductionHooks<'a> {
    opts: &'a Options,
    progress: &'a mut Reporter,
    had_v3_service: bool,
}

#[cfg(windows)]
impl TransactionHooks for ProductionHooks<'_> {
    fn on_phase_start(&mut self, phase: TransactionPhase) -> Result<()> {
        match phase {
            TransactionPhase::Backup => {
                self.progress
                    .step(8., "备份既有配置", "正在快照原有配置以支持原子回滚");
            }
            TransactionPhase::Stage => {
                self.progress.step(
                    18.,
                    "展开核心组件",
                    "正在解压 MoonDrop 3.0 主程序、媒体解码库与白标捕获引擎",
                );
            }
            TransactionPhase::VerifyManifest => {
                self.progress.step(
                    36.,
                    "校验 SHA-256 清单",
                    "正在逐文件核验 manifest.sha256.json 摘要与白名单完整性",
                );
            }
            TransactionPhase::SwapFiles => {
                self.progress.step(
                    52.,
                    "部署程序文件",
                    "正在安全停止旧版服务并原子切换 MoonDrop 3.0 程序文件",
                );
            }
            TransactionPhase::CommitConfig => {
                self.progress.step(
                    74.,
                    "保存系统配置",
                    "正在原子更新 daemon.toml 并初始化捕获 mTLS 凭据",
                );
            }
            TransactionPhase::RegisterService => {
                self.progress.step(
                    88.,
                    "注册开机服务",
                    "正在注册 MoonDropService、防火墙规则组与快捷方式",
                );
            }
        }
        Ok(())
    }

    fn before_swap(&mut self, _install_dir: &Path, _data_dir: &Path) -> Result<()> {
        machine(self.opts, "stop", 0, 11010)
    }

    fn after_config_commit(
        &mut self,
        _install_dir: &Path,
        data_dir: &Path,
        cfg: &DaemonConfig,
        driver_files: &[PathBuf],
    ) -> Result<()> {
        if cfg.shared_drive_enabled && !cfg.shared_drive_dir.trim().is_empty() {
            if let Err(err) = fs::create_dir_all(&cfg.shared_drive_dir) {
                self.progress.warn("初始化共享空间目录", err.into());
            }
        }
        if !self.opts.skip_capture {
            if let Err(err) =
                moondrop_daemon::capture_ctrl::ensure_capture_credentials(&data_dir.join("capture"))
            {
                self.progress.warn("捕获 mTLS 凭据预置", err);
            }
            if !driver_files.is_empty() {
                self.progress
                    .step(82., "配置可选共享驱动", "正在检查并安装可选共享驱动组件");
                install_optional_shared_drivers(driver_files, self.progress);
            }
        }
        Ok(())
    }

    fn register_service(
        &mut self,
        _install_dir: &Path,
        _data_dir: &Path,
        cfg: &DaemonConfig,
        mesh_port: u16,
    ) -> Result<()> {
        machine(self.opts, "register", cfg.transfer_port, mesh_port)
    }

    fn before_rollback(&mut self, failed_phase: TransactionPhase) -> Result<()> {
        if failed_phase == TransactionPhase::RegisterService {
            // Stop MoonDropService and processes FIRST so MoonDrop.exe and runtime/media/*.dll
            // are unlocked before journal.restore() restores the original files.
            if let Err(err) = machine(self.opts, "stop", 0, 11010) {
                self.progress.warn("停止新服务以准备回滚", err);
            }
            // If MoonDropService did not exist prior to this install, delete the newly created
            // service so rollback does not leave an orphaned service behind.
            if !self.had_v3_service {
                if let Err(err) = machine(self.opts, "rollback-clean", 0, 11010) {
                    self.progress.warn("清理未完成的服务注册", err);
                }
            }
        }
        Ok(())
    }

    fn on_rollback(&mut self, _failed_phase: TransactionPhase) -> Result<()> {
        if let Err(err) = machine(self.opts, "recover", 0, 11010) {
            self.progress.warn("恢复原服务", err);
        }
        Ok(())
    }
}

#[cfg(windows)]
fn install(mut opts: Options, progress: &mut Reporter) -> Result<()> {
    progress.step(2., "准备安装", "正在校验安装包与运行环境");
    let bundle_path = match &opts.bundle {
        Some(p) => p.clone(),
        None => std::env::current_exe()?,
    };
    // Verify bundle opens cleanly before touching protected directories.
    let _ = Bundle::open(&bundle_path)?;
    opts.target_dir = Some(config::target(&opts)?);
    machine(&opts, "prepare", 0, 11010)?;

    let lock = File::open(opts.install_dir.join(".moondrop-install"))?;
    lock.try_lock().context("已有安装程序正在运行")?;

    let had_v3_service = windows_service_exists("MoonDropService");
    let mut hooks = ProductionHooks {
        opts: &opts,
        progress,
        had_v3_service,
    };
    UpgradeTransaction::execute(&opts, &bundle_path, &mut hooks)?;
    progress.step(96., "清理旧版残留", "正在清理旧版服务与过期运行库");
    if let Err(err) = machine(&opts, "cleanup", 0, 11010) {
        progress.warn("清理旧版残留", err);
    }
    progress.step(98., "清理临时文件", "正在完成收尾清理");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[cfg(windows)]
    #[test]
    fn firewall_parser_only_accepts_exact_localized_v3_rule_names() -> Result<()> {
        let (mut cmd, script_stdin) = powershell(
            r#"
$rules = @'
Rule Name:       MoonDrop P2P Transfer (TCP 29876)
规则名称:        MoonDrop P2P Transfer (UDP 1234)
Rule Name:       MoonDrop Mesh Transport (TCP 11010)
规则名称:        MoonDrop Mesh Transport (UDP 11010)
Rule Name:       MoonDrop Capture Stream (TCP)
规则名称:        MoonDrop Capture Stream (UDP)
Rule Name:       MoonDrop P2P Transfer (TCP 1234) copy
Description:     MoonDrop P2P Transfer (TCP 1234)
规则名称:        MoonDrop P2P Transfer (TCP *)
Rule Name:       MoonDrop P2P Transfer (ICMP 1234)
'@
$names = @(Select-MoonDropFirewallRuleNames $rules)
if ($names.Count -ne 6 -or
    $names[0] -cne 'MoonDrop P2P Transfer (TCP 29876)' -or
    $names[1] -cne 'MoonDrop P2P Transfer (UDP 1234)' -or
    $names[2] -cne 'MoonDrop Mesh Transport (TCP 11010)' -or
    $names[3] -cne 'MoonDrop Mesh Transport (UDP 11010)' -or
    $names[4] -cne 'MoonDrop Capture Stream (TCP)' -or
    $names[5] -cne 'MoonDrop Capture Stream (UDP)') {
    throw "unexpected firewall match: $($names -join ', ')"
}
"#,
        );
        execute_with_stdin(&mut cmd, Some(&script_stdin), 15, true)?;
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn powershell_uses_stdin_with_zero_temp_ps1_staging_and_propagates_exit_codes() -> Result<()> {
        // Verify production code in engine.rs never stages temporary .ps1 files in %TEMP%.
        let src = include_str!("engine.rs");
        let prod_src = src
            .split("\n#[cfg(test)]")
            .next()
            .expect("engine.rs must contain test module marker");
        assert!(
            !prod_src.contains("moondrop-step-")
                && !prod_src.contains(".suffix(\".ps1\")")
                && !prod_src.contains("into_temp_path")
                && !prod_src.contains("\"-File\""),
            "engine.rs production code must never stage temporary .ps1 files"
        );

        // RFC 4648 base64 vector check.
        assert_eq!(encode_base64(b""), "");
        assert_eq!(encode_base64(b"f"), "Zg==");
        assert_eq!(encode_base64(b"fo"), "Zm8=");
        assert_eq!(encode_base64(b"foo"), "Zm9v");
        assert_eq!(encode_base64(b"foobar"), "Zm9vYmFy");

        // 1. Success over stdin with Unicode/Chinese content and Common.ps1 helpers available.
        let (mut ok_cmd, ok_stdin) = powershell(
            r#"
$norm = Get-MoonDropDirectory 'C:/Program Files/MoonDrop/'
if ($norm -cne 'C:\Program Files\MoonDrop') { throw "bad norm: $norm" }
"#,
        );
        assert_eq!(
            execute_with_stdin(&mut ok_cmd, Some(&ok_stdin), 15, true)?,
            0
        );

        // 2. Non-zero exit code propagation via `exit 7`.
        let (mut exit_cmd, exit_stdin) = powershell("exit 7");
        assert_eq!(
            execute_with_stdin(&mut exit_cmd, Some(&exit_stdin), 15, false)?,
            7
        );
        let (mut exit_cap_cmd, exit_cap_stdin) =
            powershell("[Console]::Error.WriteLine('非零退出码探测'); exit 7");
        let exit_err = execute_with_stdin(&mut exit_cap_cmd, Some(&exit_cap_stdin), 15, true)
            .expect_err("exit 7 must fail when capture=true");
        assert!(
            exit_err.to_string().contains("非零退出码探测"),
            "{exit_err:#}"
        );

        // 3. Thrown Chinese error propagates cleanly with non-zero exit code.
        let (mut throw_cmd, throw_stdin) = powershell("throw '标准输入中文异常测试'");
        let throw_err = execute_with_stdin(&mut throw_cmd, Some(&throw_stdin), 15, true)
            .expect_err("thrown exception must fail");
        assert!(
            throw_err.to_string().contains("标准输入中文异常测试"),
            "{throw_err:#}"
        );

        // 4. `$ErrorActionPreference = 'Stop'` turns non-terminating cmdlet error into failure.
        let (mut cmdlet_cmd, cmdlet_stdin) =
            powershell(r#"Get-Item -LiteralPath 'C:\__moondrop_definitely_absent_path__'"#);
        assert!(
            execute_with_stdin(&mut cmdlet_cmd, Some(&cmdlet_stdin), 15, true).is_err(),
            "non-terminating cmdlet error must fail under ErrorActionPreference=Stop"
        );
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn verbose_stderr_does_not_block_success_or_failure() {
        for code in [0, 7] {
            let mut cmd =
                Command::new(system_root().join(r"System32\WindowsPowerShell\v1.0\powershell.exe"));
            cmd.args(["-NoProfile", "-NonInteractive", "-Command"])
                .arg(format!(
                    "[Console]::Error.Write('stderr-probe' + ('x' * 1048576)); exit {code}"
                ));
            let result = execute(&mut cmd, 15, true);
            if code == 0 {
                assert_eq!(result.unwrap(), 0);
            } else {
                let error = result.unwrap_err().to_string();
                assert!(error.contains("stderr-probe"), "{error}");
                assert!(error.len() < 4500);
            }
        }
    }

    #[cfg(windows)]
    #[test]
    fn embedded_windows_helper_handles_unicode_without_installing() {
        let opts = Options::parse_from(["setup", "--target-dir", r"C:\文件 & 收件箱"]);
        let err = machine(&opts, "invalid-test-step", 0, 11010).unwrap_err();
        assert!(err.to_string().contains("未知安装步骤"), "{err:#}");
    }

    #[test]
    fn commit_daemon_config_creates_backup_only_when_upgrading() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let data = dir.path();
        let c1 = data.join("candidate1.toml");
        fs::write(&c1, "transfer_port = 29876\n")?;
        commit_daemon_config(&c1, data)?;
        assert_eq!(
            fs::read_to_string(data.join("daemon.toml"))?,
            "transfer_port = 29876\n"
        );
        assert!(!data.join("daemon.toml.bak").exists());

        let c2 = data.join("candidate2.toml");
        fs::write(&c2, "transfer_port = 31000\n")?;
        commit_daemon_config(&c2, data)?;
        assert_eq!(
            fs::read_to_string(data.join("daemon.toml"))?,
            "transfer_port = 31000\n"
        );
        assert_eq!(
            fs::read_to_string(data.join("daemon.toml.bak"))?,
            "transfer_port = 29876\n"
        );
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn invalid_bundle_finishes_with_error_before_setup() -> Result<()> {
        let root = tempfile::tempdir()?;
        let opts = Options {
            bundle: Some(root.path().join("absent.zip")),
            ..Options::parse_from(["setup", "--silent", "--no-launch"])
        };
        let last = start(opts).into_iter().last().unwrap();
        assert!(last.finished && last.error.is_some());
        assert!(last.percent < 100.);
        Ok(())
    }
}
