//! Command-line and Windows Service Control Manager entry points for the MoonDrop daemon.
use crate::{ipc_server::discovery_paths, Daemon};
use anyhow::{bail, ensure, Context, Result};
use clap::{error::ErrorKind, Parser, Subcommand};
use futures_util::TryStreamExt;
use moondrop_core::{config::DaemonConfig, protocol::*};
use std::{
    collections::HashSet,
    ffi::OsString,
    fs,
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio_util::io::StreamReader;

#[derive(Parser)]
#[command(version, about = "MoonDrop file transfer and desktop service")]
struct Cli {
    #[arg(long, global = true)]
    config: Option<PathBuf>,
    /// Internal interactive non-elevated user-session ConPTY agent entry point (T-01).
    #[cfg(windows)]
    #[arg(long = "terminal-agent", hide = true)]
    terminal_agent: bool,
    #[cfg(windows)]
    #[arg(long, hide = true)]
    channel: Option<uuid::Uuid>,
    #[cfg(windows)]
    #[arg(long, hide = true)]
    parent: Option<u32>,
    #[cfg(windows)]
    #[arg(long, hide = true)]
    shell: Option<String>,
    #[cfg(windows)]
    #[arg(long, hide = true)]
    cols: Option<u16>,
    #[cfg(windows)]
    #[arg(long, hide = true)]
    rows: Option<u16>,
    #[command(subcommand)]
    action: Option<Action>,
}

#[derive(Subcommand)]
enum Action {
    Run {
        #[arg(long, conflicts_with = "service")]
        console: bool,
        #[arg(long)]
        service: bool,
        #[arg(long, default_value = crate::DEFAULT_SERVICE_NAME)]
        service_name: String,
    },
    InitConfig,
    /// Merge installer settings from UTF-8 JSON on stdin, keeping secrets off argv.
    InstallConfig,
    #[cfg(windows)]
    #[command(hide = true)]
    SessionCommand {
        channel: uuid::Uuid,
        parent: u32,
        #[arg(long)]
        combined: bool,
        program: PathBuf,
        #[arg(last = true, required = true)]
        args: Vec<String>,
    },
    #[cfg(windows)]
    #[command(hide = true)]
    ReadClipboard,
    #[cfg(windows)]
    #[command(hide = true)]
    SendHotkey {
        combo: String,
    },
    #[cfg(windows)]
    #[command(hide = true)]
    EnableIpv6,
    #[cfg(windows)]
    #[command(hide = true)]
    StreamWindow {
        action: String,
    },
    #[cfg(windows)]
    #[command(hide = true)]
    EscapeWatch {
        target_pid: u32,
        mode: String,
    },
    Send {
        #[arg(long)]
        to: String,
        #[arg(required = true, num_args = 1..)]
        paths: Vec<PathBuf>,
    },
}

/// Returns `true` when `arg` (typically `argv[1]`) belongs to the daemon CLI
/// rather than the interactive GUI application.
pub fn is_daemon_cli_arg(arg: &str) -> bool {
    matches!(
        arg,
        "run"
            | "init-config"
            | "install-config"
            | "session-command"
            | "read-clipboard"
            | "send-hotkey"
            | "enable-ipv6"
            | "stream-window"
            | "escape-watch"
            | "send"
            | "--terminal-agent"
            | "--config"
            | "-h"
            | "--help"
            | "-V"
            | "--version"
    ) || arg.starts_with("--config=")
}

pub(crate) fn load_config(path: &Path, defaults: DaemonConfig) -> Result<DaemonConfig> {
    if path.try_exists()? || moondrop_core::config::backup_path_for(path).try_exists()? {
        DaemonConfig::load_with_backup(path)
    } else {
        Ok(defaults)
    }
}

const MAX_DAEMON_LOG_BYTES: u64 = 2 * 1024 * 1024;

#[derive(Clone)]
struct RollingLogMakeWriter {
    path: PathBuf,
    lock: std::sync::Arc<std::sync::Mutex<()>>,
}

struct RollingLogGuard {
    path: PathBuf,
    lock: std::sync::Arc<std::sync::Mutex<()>>,
}

impl std::io::Write for RollingLogGuard {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let _ = std::io::stderr().write_all(buf);
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        if let Ok(meta) = fs::metadata(&self.path) {
            if meta.len() >= MAX_DAEMON_LOG_BYTES {
                let mut rotated = self.path.as_os_str().to_os_string();
                rotated.push(".1");
                let rotated = PathBuf::from(rotated);
                let _ = fs::remove_file(&rotated);
                let _ = fs::rename(&self.path, &rotated);
            }
        }
        if let Ok(mut file) = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
        {
            let _ = file.write_all(buf);
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        let _ = std::io::stderr().flush();
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for RollingLogMakeWriter {
    type Writer = RollingLogGuard;

    fn make_writer(&'a self) -> Self::Writer {
        RollingLogGuard {
            path: self.path.clone(),
            lock: self.lock.clone(),
        }
    }
}

fn init_daemon_tracing(log_file: Option<PathBuf>) {
    if let Some(path) = log_file {
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let writer = RollingLogMakeWriter {
            path,
            lock: std::sync::Arc::new(std::sync::Mutex::new(())),
        };
        let _ = tracing_subscriber::fmt()
            .with_target(false)
            .with_ansi(false)
            .with_writer(writer)
            .try_init();
        return;
    }
    let _ = tracing_subscriber::fmt()
        .with_target(false)
        .with_writer(std::io::stderr)
        .try_init();
}

pub fn run_from_env() -> Result<()> {
    run_from_args(std::env::args_os())
}

pub fn run_from_args<I, T>(args: I) -> Result<()>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let cli = match Cli::try_parse_from(args) {
        Ok(cli) => cli,
        Err(err)
            if matches!(
                err.kind(),
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
            ) =>
        {
            err.print()?;
            return Ok(());
        }
        Err(err) => return Err(err.into()),
    };
    let is_long_lived_run = matches!(cli.action, None | Some(Action::Run { .. }));
    if !is_long_lived_run {
        init_daemon_tracing(None);
    }
    #[cfg(windows)]
    if cli.terminal_agent {
        // N1-07: Prefer private environment variable `MOONDROP_TERM_AGENT_CHANNEL` so channel
        // tokens never appear in process `argv`; accept `--channel` only if explicitly passed.
        let env_channel = std::env::var(crate::desktop_win::TERM_AGENT_CHANNEL_ENV)
            .ok()
            .and_then(|v| uuid::Uuid::parse_str(v.trim()).ok());
        // Scrub the channel token from our process environment before spawning any child shell.
        std::env::remove_var(crate::desktop_win::TERM_AGENT_CHANNEL_ENV);
        let channel = env_channel
            .or(cli.channel)
            .context("missing terminal agent channel (env or --channel)")?;
        let parent = cli
            .parent
            .context("missing --parent for --terminal-agent")?;
        let shell =
            crate::terminal_mgr::parse_default_shell(cli.shell.as_deref().unwrap_or("powershell"));
        let cols = cli.cols.unwrap_or(120);
        let rows = cli.rows.unwrap_or(36);
        return tokio::runtime::Runtime::new()?.block_on(crate::terminal_mgr::run_terminal_agent(
            channel, parent, shell, cols, rows,
        ));
    }
    #[cfg(windows)]
    if let Some(Action::SessionCommand {
        channel,
        parent,
        combined,
        program,
        args,
    }) = cli.action
    {
        return crate::launcher::session_command(channel, parent, combined, &program, &args);
    }
    #[cfg(windows)]
    if matches!(cli.action, Some(Action::ReadClipboard)) {
        let text = crate::launcher::read_local_clipboard_text()?;
        use std::io::Write;
        std::io::stdout().write_all(text.as_bytes())?;
        return Ok(());
    }
    #[cfg(windows)]
    if let Some(Action::SendHotkey { combo }) = cli.action {
        let combo = RemoteHotkeyCombo::from_cli_name(&combo)
            .with_context(|| format!("unknown hotkey combo: {combo}"))?;
        return crate::remote_input::send_local_hotkey(combo);
    }
    #[cfg(windows)]
    if matches!(cli.action, Some(Action::EnableIpv6)) {
        let report = crate::ipv6_win::ensure_physical_adapters_ipv6_enabled()?;
        println!(
            "checked={} enabled={} already_enabled={}",
            report.checked_physical,
            report.enabled_adapters.len(),
            report.already_enabled
        );
        return Ok(());
    }
    #[cfg(windows)]
    if let Some(Action::StreamWindow { action }) = cli.action {
        let action = crate::window_ctrl::parse_window_action(&action)
            .with_context(|| format!("unknown window action: {action}"))?;
        let resp = crate::window_ctrl::control_local_stream_window(action);
        println!("{}", serde_json::to_string(&resp)?);
        return Ok(());
    }
    #[cfg(windows)]
    if let Some(Action::EscapeWatch { target_pid, mode }) = cli.action {
        let mode = moondrop_core::config::EscapeHotkeyMode::from_cli_name(&mode)
            .with_context(|| format!("unknown escape hotkey mode: {mode}"))?;
        return crate::escape_hotkey::run_escape_watcher(target_pid, mode);
    }
    let mut defaults = DaemonConfig::default();
    let service_name = match &cli.action {
        Some(Action::Run {
            service: true,
            service_name,
            ..
        }) => Some(service_name.clone()),
        _ => None,
    };
    if service_name.is_some() {
        if let Some(base) = std::env::var_os("PROGRAMDATA") {
            defaults.data_dir = PathBuf::from(base)
                .join("MoonDrop")
                .to_string_lossy()
                .into_owned();
        }
    }
    let custom = cli.config.is_some();
    let path = cli
        .config
        .unwrap_or_else(|| PathBuf::from(&defaults.data_dir).join("daemon.toml"));
    if is_long_lived_run {
        let log_root = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from(&defaults.data_dir));
        init_daemon_tracing(Some(log_root.join("logs").join("daemon.log")));
    }
    if let Some(service_name) = service_name {
        #[cfg(windows)]
        return crate::service_win::dispatch(path, defaults, custom, service_name);
        #[cfg(not(windows))]
        {
            let _ = service_name;
            bail!("SCM service mode requires Windows");
        }
    }
    if matches!(cli.action, Some(Action::InitConfig)) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?
        }
        let mut file = fs::File::create_new(&path)?;
        std::io::Write::write_all(&mut file, toml::to_string_pretty(&defaults)?.as_bytes())?;
        println!("{}", path.display());
        return Ok(());
    }
    if matches!(cli.action, Some(Action::InstallConfig)) {
        ensure!(custom, "install-config requires --config");
        let changes = serde_json::from_reader(std::io::stdin().lock())?;
        return crate::state::install_config(&path, changes);
    }
    ensure!(
        !custom || path.try_exists()?,
        "missing config {}",
        path.display()
    );
    let cfg = load_config(&path, defaults)?;
    tokio::runtime::Runtime::new()?.block_on(async {
        if let Some(Action::Send { to, paths }) = cli.action {
            return send(cfg, to, paths).await;
        }
        let daemon = Daemon::run(cfg, path).await?;
        tracing::info!(
            "P2P {} | IPC 127.0.0.1:{}",
            daemon.state.bind,
            daemon.state.ipc_auth().port
        );
        tokio::select! {
            res = tokio::signal::ctrl_c() => res?,
            _ = daemon.stopped() => {}
        }
        daemon.shutdown().await;
        Ok(())
    })
}

fn progress(r: TransferRecord, remaining: &mut HashSet<String>, failed: &mut bool) {
    if r.direction != TransferDirection::Upload || !remaining.contains(&r.transfer_id) {
        return;
    }
    println!(
        "{} {:?} {}/{} B  {} B/s  {}",
        r.display_name,
        r.status,
        r.transferred_bytes,
        r.total_bytes,
        r.speed_bps,
        r.error.or(r.landed_path).unwrap_or_default()
    );
    if matches!(
        r.status,
        TransferStatus::Completed | TransferStatus::Cancelled | TransferStatus::Failed
    ) {
        remaining.remove(&r.transfer_id);
        *failed |= r.status != TransferStatus::Completed;
    }
}

async fn send(cfg: DaemonConfig, to: String, paths: Vec<PathBuf>) -> Result<()> {
    let http = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(2))
        .build()?;
    let mut service = None;
    for path in discovery_paths(cfg.data_dir.into()) {
        let Some(auth) = fs::read(path)
            .ok()
            .and_then(|v| serde_json::from_slice::<IpcAuthFile>(&v).ok())
        else {
            continue;
        };
        let base = format!("http://127.0.0.1:{}/v1", auth.port);
        // Subscribe first so even a zero-byte upload cannot outrun the CLI.
        let stream = http
            .get(format!("{base}/events"))
            .bearer_auth(&auth.token)
            .send()
            .await;
        if let Ok(response) = stream {
            if response.status().is_success() {
                service = Some((base, auth.token, response));
                break;
            }
        }
    }
    let (base, token, stream) = service.context("MoonDrop daemon unavailable")?;
    let paths = paths
        .into_iter()
        .map(|p| Ok(std::path::absolute(p)?.to_string_lossy().into_owned()))
        .collect::<Result<_>>()?;
    let req = DropRequest {
        verified_files: vec![],
        paths,
        target_device_id: Some(to),
        active_host_hint: None,
        drop_id: Some(uuid::Uuid::new_v4().to_string()),
    };
    let batch = http
        .post(format!("{base}/drop"))
        .bearer_auth(&token)
        .json(&req)
        .send()
        .await?
        .error_for_status()?
        .json::<DropAcceptedResponse>()
        .await?;
    let mut remaining: HashSet<_> = batch.transfer_ids.into_iter().collect();
    let mut failed = false;
    let reader = StreamReader::new(stream.bytes_stream().map_err(std::io::Error::other));
    let mut lines = BufReader::new(reader).lines();
    while !remaining.is_empty() {
        let line = lines.next_line().await?.context("daemon disconnected")?;
        let Some(data) = line.strip_prefix("data:") else {
            continue;
        };
        match serde_json::from_str::<IpcEvent>(data.trim())? {
            IpcEvent::TransferUpdate(record) => progress(record, &mut remaining, &mut failed),
            IpcEvent::StatusUpdated => {
                let records = http
                    .get(format!("{base}/transfers"))
                    .bearer_auth(&token)
                    .send()
                    .await?
                    .error_for_status()?
                    .json::<Vec<TransferRecord>>()
                    .await?;
                for r in records {
                    progress(r, &mut remaining, &mut failed)
                }
            }
            _ => {}
        }
    }
    if failed {
        bail!("some uploads failed or were cancelled")
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_daemon_cli_arg_recognizes_all_daemon_subcommands_and_flags() {
        for arg in [
            "run",
            "init-config",
            "install-config",
            "session-command",
            "read-clipboard",
            "send-hotkey",
            "enable-ipv6",
            "stream-window",
            "escape-watch",
            "send",
            "--terminal-agent",
            "--config",
            "--config=C:\\ProgramData\\MoonDrop\\daemon.toml",
            "-h",
            "--help",
            "-V",
            "--version",
        ] {
            assert!(is_daemon_cli_arg(arg), "expected daemon arg: {arg}");
        }

        for arg in [
            "",
            "--background",
            "--minimized",
            "--tray",
            "--config-dir",
            "-v",
            "Run",
            "SEND",
            "ui",
            "C:\\Users\\demo\\file.txt",
        ] {
            assert!(!is_daemon_cli_arg(arg), "unexpected daemon arg: {arg}");
        }
    }

    #[test]
    fn run_action_defaults_to_unified_service_name_and_accepts_legacy_override() -> Result<()> {
        let default_cli = Cli::try_parse_from(["MoonDrop.exe", "run", "--service"])?;
        match default_cli.action {
            Some(Action::Run {
                console,
                service,
                service_name,
            }) => {
                assert!(!console);
                assert!(service);
                assert_eq!(service_name, crate::DEFAULT_SERVICE_NAME);
            }
            _ => bail!("expected Action::Run"),
        }

        let legacy_cli = Cli::try_parse_from([
            "MoonDrop.exe",
            "--config",
            r"C:\ProgramData\MoonDrop\daemon.toml",
            "run",
            "--service",
            "--service-name",
            crate::LEGACY_SERVICE_NAME,
        ])?;
        assert_eq!(
            legacy_cli.config,
            Some(PathBuf::from(r"C:\ProgramData\MoonDrop\daemon.toml"))
        );
        match legacy_cli.action {
            Some(Action::Run {
                console,
                service,
                service_name,
            }) => {
                assert!(!console);
                assert!(service);
                assert_eq!(service_name, crate::LEGACY_SERVICE_NAME);
            }
            _ => bail!("expected Action::Run"),
        }

        let console_cli = Cli::try_parse_from(["MoonDrop.exe", "run", "--console"])?;
        assert!(matches!(
            console_cli.action,
            Some(Action::Run {
                console: true,
                service: false,
                ..
            })
        ));
        #[cfg(windows)]
        {
            let chan = uuid::Uuid::new_v4();
            let agent_cli = Cli::try_parse_from([
                "MoonDrop.exe",
                "--terminal-agent",
                "--channel",
                &chan.to_string(),
                "--parent",
                "1234",
                "--shell",
                "cmd",
                "--cols",
                "100",
                "--rows",
                "30",
            ])?;
            assert!(agent_cli.terminal_agent);
            assert_eq!(agent_cli.channel, Some(chan));
            assert_eq!(agent_cli.parent, Some(1234));
            assert_eq!(agent_cli.shell.as_deref(), Some("cmd"));
            assert_eq!(agent_cli.cols, Some(100));
            assert_eq!(agent_cli.rows, Some(30));
        }
        Ok(())
    }

    #[test]
    fn run_from_args_handles_help_and_init_config_without_exiting_process() -> Result<()> {
        run_from_args(["MoonDrop.exe", "--help"])?;
        run_from_args(["MoonDrop.exe", "--version"])?;

        let tmp = tempfile::tempdir()?;
        let cfg_path = tmp.path().join("daemon.toml");
        run_from_args([
            "MoonDrop.exe",
            "--config",
            cfg_path.to_str().unwrap(),
            "init-config",
        ])?;
        DaemonConfig::load(&cfg_path)?;
        Ok(())
    }
}
