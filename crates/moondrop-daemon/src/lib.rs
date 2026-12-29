//! MoonDrop 3.0 background service and authenticated local and peer APIs.
pub mod capture_ctrl;
pub mod capture_supervisor;
pub mod cli;
pub mod coord_client;
#[cfg(windows)]
mod desktop_win;
pub mod escape_hotkey;
pub mod host_probe;
pub mod ipc_server;
pub mod ipv6_win;
pub mod launcher;
pub mod mesh_mgr;
pub mod power_policy;
pub mod proxy_bypass;
pub mod quic_transport;
pub mod remote_input;
#[cfg(windows)]
pub mod service_win;
pub mod shared_drive;
pub mod state;
pub mod terminal_mgr;
pub mod transfer_client;
pub mod transfer_server;
mod verified_drop;
pub mod window_ctrl;

pub use cli::{is_daemon_cli_arg, run_from_args, run_from_env};

/// Unified Windows service name used by MoonDrop single-binary installations.
pub const DEFAULT_SERVICE_NAME: &str = "MoonDropService";
/// Legacy Windows service name retained for backwards-compatible upgrade/dispatch.
pub const LEGACY_SERVICE_NAME: &str = "MoonDropDaemon";

use anyhow::{ensure, Result};
use axum::{
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use moondrop_core::config::DaemonConfig;
use socket2::{Domain, Socket, Type};
use state::{AppState, Shared};
use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{net::TcpListener, task::JoinHandle};

/// Candidate paths for a managed runtime binary under `base_dir`, ordered by preference:
/// 1. `<base_dir>/runtime/<subdir>/<file_name>` (unified private runtime layout)
/// 2. `<base_dir>/<file_name>` (legacy flat layout compatibility)
pub fn runtime_binary_candidates_in(
    base_dir: &Path,
    subdir: &str,
    file_name: &str,
) -> Vec<PathBuf> {
    let mut candidates = Vec::with_capacity(2);
    if !subdir.is_empty() {
        candidates.push(base_dir.join("runtime").join(subdir).join(file_name));
    }
    candidates.push(base_dir.join(file_name));
    candidates
}

/// Resolve a managed runtime binary inside an explicit root directory, preferring
/// `<base_dir>/runtime/<subdir>/<file_name>` over `<base_dir>/<file_name>`.
pub fn resolve_runtime_binary_in(
    base_dir: &Path,
    subdir: &str,
    file_name: &str,
) -> Option<PathBuf> {
    runtime_binary_candidates_in(base_dir, subdir, file_name)
        .into_iter()
        .find(|p| p.is_file())
}

/// Resolve a managed runtime binary relative to the current executable's directory:
/// 1. `<current_exe_dir>/runtime/<subdir>/<file_name>`
/// 2. `<current_exe_dir>/<file_name>` (legacy flat layout compatibility)
pub fn resolve_runtime_binary(subdir: &str, file_name: &str) -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let base_dir = exe.parent()?;
    resolve_runtime_binary_in(base_dir, subdir, file_name)
}

pub(crate) fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

pub(crate) fn bearer(headers: &HeaderMap) -> Option<&str> {
    let (scheme, value) = headers
        .get("authorization")?
        .to_str()
        .ok()?
        .split_once(' ')?;
    scheme.eq_ignore_ascii_case("bearer").then_some(value)
}

#[derive(Debug)]
pub(crate) struct ApiError(pub(crate) StatusCode, pub(crate) &'static str);
impl From<anyhow::Error> for ApiError {
    fn from(e: anyhow::Error) -> Self {
        tracing::warn!("request failed: {e:#}");
        let status = e
            .chain()
            .find_map(|cause| cause.downcast_ref::<reqwest::Error>())
            .and_then(|e| e.status())
            .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        Self(status, "operation failed")
    }
}
impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(serde_json::json!({"error":self.1}))).into_response()
    }
}
pub(crate) type Reply<T> = Result<Json<T>, ApiError>;
pub(crate) fn bad_request(message: &'static str) -> ApiError {
    ApiError(StatusCode::BAD_REQUEST, message)
}

pub struct Daemon {
    pub state: Shared,
    handles: Vec<JoinHandle<()>>,
}

impl Daemon {
    /// Embedded daemons keep discovery files private to their data directory and disable
    /// host WinTUN mutation so multiple test instances can run concurrently in one process.
    pub async fn start(cfg: DaemonConfig, chunk_size: u32) -> Result<Self> {
        let path = PathBuf::from(&cfg.data_dir).join("daemon.toml");
        Self::listen(cfg, path, chunk_size, false).await
    }
    pub async fn run(cfg: DaemonConfig, path: PathBuf) -> Result<Self> {
        Self::listen(cfg, path, 4 * 1024 * 1024, true).await
    }
    async fn listen(
        cfg: DaemonConfig,
        path: PathBuf,
        chunk_size: u32,
        mirror: bool,
    ) -> Result<Self> {
        ensure!(
            (1..=transfer_server::MAX_CHUNK).contains(&chunk_size),
            "invalid chunk size"
        );
        let mut addr: SocketAddr = cfg.listen_addr.parse()?;
        if addr.port() == 29876 || cfg.transfer_port != 29876 {
            addr.set_port(cfg.transfer_port);
        }
        let socket = Socket::new(Domain::for_address(addr), Type::STREAM, None)?;
        if addr.ip().is_unspecified() && addr.is_ipv6() {
            socket.set_only_v6(false)?
        }
        socket.set_nonblocking(true)?;
        socket.bind(&addr.into())?;
        socket.listen(128)?;
        let peer = TcpListener::from_std(socket.into())?;
        let peer_addr = peer.local_addr()?;
        let local = TcpListener::bind(("127.0.0.1", cfg.ipc_port)).await?;
        let ipc = ipc_server::new_auth(local.local_addr()?.port());
        let state = AppState::new_with_mode(cfg, path, peer_addr, ipc, chunk_size, mirror)?;
        if let Err(err) = state.sync_mesh_config().await {
            tracing::warn!("initial in-process mesh sync: {err:#}");
        }
        let mut handles = Vec::new();
        if let Ok(quic_cfg) = state.quic_server_config() {
            match quic_transport::bind_server(peer_addr, quic_cfg) {
                Ok(ep) => {
                    state.set_quic_endpoint(ep.clone(), peer_addr.port());
                    handles.push(tokio::spawn(quic_transport::serve(state.clone(), ep)));
                }
                Err(e) => {
                    tracing::warn!("QUIC UDP server unavailable on {peer_addr}: {e:#}");
                }
            }
        }
        state.sync_proxy_bypass().await;
        ipc_server::publish(&state, mirror, &state.ipc_auth())?;
        handles.extend([
            tokio::spawn(transfer_server::serve(state.clone(), peer)),
            tokio::spawn(ipc_server::serve(state.clone(), local)),
            tokio::spawn(transfer_client::TransferManager::monitor_host(
                state.clone(),
            )),
            tokio::spawn(coord_client::heartbeat_loop(state.clone())),
            tokio::spawn(watch_terminal_sessions(state.clone())),
            tokio::spawn(state.clone().watch_controller()),
        ]);
        Ok(Self { state, handles })
    }
    pub async fn stopped(&self) {
        self.state.stop.cancelled().await
    }
    pub async fn shutdown(mut self) {
        self.stop();
        self.state
            .native_player
            .stop_active_session(&self.state, moondrop_player::TerminationReason::Cancelled);
        self.state.revoke_controller(None).await;
        self.state.terminal.close_all().await;
        self.state.capture_supervisor.stop().await;
        self.state.mesh.stop_and_zeroize().await;
        let _ = tokio::time::timeout(Duration::from_secs(8), async {
            for handle in &mut self.handles {
                let _ = handle.await;
            }
            self.state.tasks.wait().await;
        })
        .await;
    }
    fn stop(&self) {
        self.state.stop.cancel();
        #[cfg(windows)]
        self.state.proxy_routes.clear();
        self.state.transfers.cancel_all();
        self.state.tasks.close();
        self.state.power.set(false);
    }
}
impl Drop for Daemon {
    fn drop(&mut self) {
        self.stop();
        for handle in &self.handles {
            handle.abort()
        }
    }
}

/// N1-01: Lightweight 1-second desktop-session & timeout watcher.
/// Immediately tears down all active host ConPTY sessions whenever the desktop locks or
/// disconnects, and reaps sessions exceeding `IDLE` (15m) or `MAX_DURATION` (8h).
async fn watch_terminal_sessions(state: Shared) {
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = state.stop.cancelled() => break,
            _ = tick.tick() => {
                state.native_player.reap_expired(&state);
                if state.terminal.has_host_sessions() {
                    if host_probe::session_state() != moondrop_core::protocol::SessionState::Active {
                        state.terminal.close_host_sessions();
                    } else {
                        state.terminal.reap_expired_and_idle_host_sessions();
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn resolve_runtime_binary_prefers_private_runtime_dir_over_legacy_sibling() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path();
        let legacy = root.join("moondrop-capture.exe");
        let nested = root
            .join("runtime")
            .join("capture")
            .join("moondrop-capture.exe");

        assert_eq!(
            resolve_runtime_binary_in(root, "capture", "moondrop-capture.exe"),
            None
        );

        fs::write(&legacy, b"legacy")?;
        assert_eq!(
            resolve_runtime_binary_in(root, "capture", "moondrop-capture.exe"),
            Some(legacy.clone())
        );

        fs::create_dir_all(nested.parent().unwrap())?;
        fs::write(&nested, b"v3-runtime")?;
        assert_eq!(
            resolve_runtime_binary_in(root, "capture", "moondrop-capture.exe"),
            Some(nested.clone())
        );

        fs::remove_file(&legacy)?;
        assert_eq!(
            resolve_runtime_binary_in(root, "capture", "moondrop-capture.exe"),
            Some(nested)
        );

        // Directories at candidate paths are ignored (must be a file).
        fs::create_dir_all(root.join("runtime").join("media").join("decoder.dll"))?;
        assert_eq!(
            resolve_runtime_binary_in(root, "media", "decoder.dll"),
            None
        );

        assert_eq!(
            runtime_binary_candidates_in(root, "", "helper.exe"),
            vec![root.join("helper.exe")]
        );

        assert_eq!(
            resolve_runtime_binary("capture", "__moondrop_nonexistent_binary__.exe"),
            None
        );
        Ok(())
    }
}
