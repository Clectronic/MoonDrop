//! Interactive user-session Mode B SSH client (`N1-02` & `N1-11`).
//!
//! Runs strictly inside the interactive `moondrop-ui` process (never inside the
//! `LocalSystem` / Session 0 daemon):
//! - Uses `moondrop_terminal::cred_store::CredentialStore` under `%LOCALAPPDATA%\MoonDrop\terminal\`
//!   for user-SID Windows DPAPI secret storage (never writing plaintext secrets to JSON).
//! - Maintains ONE shared `moondrop_terminal::ssh::HostKeys` instance per process so concurrent
//!   connections can never clobber `.pins`.
//! - Resolves peer routes (`IPv6 -> LAN -> Mesh IP`) from cached `DeviceSummary` snapshots or
//!   connects directly to a user-supplied `host:port`.
//! - Passes approved host-key fingerprints into `Session::connect_with_options` via
//!   `SshOptions::trust_tofu` / `SshOptions::retrust` so `.pins` is written ONLY after
//!   `Handler::check_server_key` confirms an exact match against the server's presented key.
//! - Pumps raw bytes via `Session::recv_raw()` through a bounded output queue preserving
//!   `Eof -> Exit(code) -> Closed` ordering and 3-phase exit/drain/reclaim semantics.

use crate::ipc_client::SshConnectOutcome;
use anyhow::{anyhow, bail, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use moondrop_core::protocol::{DeviceSummary, SshConnectRequest, SshProfileDto};
use moondrop_daemon::terminal_mgr::{
    SaveSshProfileRequest, SshConnectResponse, TerminalIoResponse, TerminalResizeRequest,
    TerminalWriteRequest,
};
use moondrop_terminal::{
    protocol::{GridSize, DATA_LIMIT, QUEUE_LIMIT, WRITE_STALL},
    ssh::{self, Auth, Candidate, HostKeys, RawEvent, SshOptions},
};
use rand::{rngs::OsRng, RngCore};
use std::{
    collections::{HashMap, VecDeque},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::sync::{mpsc, oneshot, Notify};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

const MAX_POLL_WAIT_MS: u64 = 2000;
const EXIT_RETAIN_TTL: Duration = Duration::from_secs(30);
const SSH_EOF_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);

/// Volatile-zeroizes the in-memory bytes of a secret `String` and clears it.
pub(crate) fn wipe_string(secret: &mut String) {
    // SAFETY: We write zero bytes within the string's valid length and immediately
    // clear it so no invalid UTF-8 is ever observed.
    unsafe {
        let bytes = secret.as_bytes_mut();
        for b in bytes.iter_mut() {
            std::ptr::write_volatile(b, 0);
        }
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    }
    secret.clear();
}

pub fn default_terminal_dir() -> PathBuf {
    dirs::data_local_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("MoonDrop")
        .join("terminal")
}

fn atomic_write_json(path: &Path, data: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut rnd = [0u8; 8];
    OsRng.fill_bytes(&mut rnd);
    let tmp = path.with_extension(format!("{}.tmp", hex::encode(rnd)));
    let write_res = (|| -> Result<()> {
        let mut f = std::fs::File::create(&tmp)?;
        std::io::Write::write_all(&mut f, data)?;
        f.sync_all()?;
        drop(f);
        #[cfg(windows)]
        {
            use std::os::windows::ffi::OsStrExt;
            use windows::{
                core::PCWSTR,
                Win32::Storage::FileSystem::{
                    MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
                },
            };
            let from: Vec<u16> = tmp.as_os_str().encode_wide().chain([0]).collect();
            let to: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
            unsafe {
                MoveFileExW(
                    PCWSTR(from.as_ptr()),
                    PCWSTR(to.as_ptr()),
                    MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
                )?;
            }
        }
        #[cfg(not(windows))]
        {
            std::fs::rename(&tmp, path)?;
        }
        Ok(())
    })();
    if write_res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    write_res
}

fn decode_write_payload(req: &TerminalWriteRequest) -> Result<Vec<u8>> {
    let bytes = if let Some(b64) = req.data_b64.as_deref() {
        STANDARD
            .decode(b64)
            .map_err(|_| anyhow!("无效的终端输入编码"))?
    } else if let Some(text) = req.text.as_deref() {
        text.as_bytes().to_vec()
    } else {
        bail!("缺少终端输入数据");
    };
    if bytes.is_empty() || bytes.len() > DATA_LIMIT {
        bail!("终端输入长度超出限制");
    }
    Ok(bytes)
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct DrainedOutput {
    bytes: Vec<u8>,
    exited: bool,
    exit_code: Option<u32>,
}

struct OutputQueueState {
    bytes: VecDeque<u8>,
    capacity: usize,
    exited: bool,
    exit_code: Option<u32>,
    exited_at: Option<Instant>,
    final_delivered: bool,
    closed: bool,
}

/// Byte-bounded async output queue with backpressure and 3-phase exit/drain/reclaim.
struct BoundedOutputQueue {
    inner: Mutex<OutputQueueState>,
    data_notify: Arc<Notify>,
    space_notify: Arc<Notify>,
}

impl BoundedOutputQueue {
    fn new(capacity: usize) -> Self {
        Self {
            inner: Mutex::new(OutputQueueState {
                bytes: VecDeque::new(),
                capacity: capacity.max(1),
                exited: false,
                exit_code: None,
                exited_at: None,
                final_delivered: false,
                closed: false,
            }),
            data_notify: Arc::new(Notify::new()),
            space_notify: Arc::new(Notify::new()),
        }
    }

    async fn push_async(
        &self,
        mut data: &[u8],
        stall_timeout: Duration,
        cancel: &CancellationToken,
    ) -> Result<(), &'static str> {
        let deadline = tokio::time::Instant::now() + stall_timeout;
        while !data.is_empty() {
            if cancel.is_cancelled() {
                return Err("cancelled");
            }
            let space_waiter = self.space_notify.notified();
            tokio::pin!(space_waiter);
            space_waiter.as_mut().enable();

            let pushed = {
                let mut state = self.inner.lock().unwrap();
                if state.closed {
                    return Err("closed");
                }
                let avail = state.capacity.saturating_sub(state.bytes.len());
                if avail > 0 {
                    let take = avail.min(data.len());
                    state.bytes.extend(&data[..take]);
                    self.data_notify.notify_waiters();
                    take
                } else {
                    0
                }
            };
            if pushed > 0 {
                data = &data[pushed..];
                continue;
            }
            tokio::select! {
                biased;
                _ = cancel.cancelled() => return Err("cancelled"),
                res = tokio::time::timeout_at(deadline, space_waiter) => {
                    if res.is_err() {
                        self.mark_exited(None);
                        return Err("output consumer stalled");
                    }
                }
            }
        }
        Ok(())
    }

    fn mark_exited(&self, exit_code: Option<u32>) {
        let mut state = self.inner.lock().unwrap();
        state.exited = true;
        if exit_code.is_some() {
            state.exit_code = exit_code;
        }
        state.exited_at.get_or_insert_with(Instant::now);
        self.data_notify.notify_waiters();
    }

    fn close_consumer(&self) {
        let mut state = self.inner.lock().unwrap();
        state.closed = true;
        state.bytes.clear();
        state.exited = true;
        state.final_delivered = true;
        self.space_notify.notify_waiters();
        self.data_notify.notify_waiters();
    }

    fn drain_chunk(&self, max_bytes: usize) -> DrainedOutput {
        let mut state = self.inner.lock().unwrap();
        let take = state.bytes.len().min(max_bytes);
        let bytes: Vec<u8> = state.bytes.drain(..take).collect();
        if !bytes.is_empty() {
            self.space_notify.notify_waiters();
        }
        let fully_drained_exit = state.exited && state.bytes.is_empty();
        if fully_drained_exit {
            state.final_delivered = true;
        }
        DrainedOutput {
            bytes,
            exited: fully_drained_exit,
            exit_code: if fully_drained_exit {
                state.exit_code
            } else {
                None
            },
        }
    }

    fn should_reclaim(&self, ttl: Duration) -> bool {
        let state = self.inner.lock().unwrap();
        state.final_delivered || state.closed || state.exited_at.is_some_and(|t| t.elapsed() >= ttl)
    }
}

enum SshActorCmd {
    Write(Vec<u8>, oneshot::Sender<Result<(), String>>),
    Resize(GridSize, oneshot::Sender<Result<(), String>>),
    Close(oneshot::Sender<()>),
}

struct LocalSshSession {
    cmd_tx: mpsc::UnboundedSender<SshActorCmd>,
    queue: Arc<BoundedOutputQueue>,
    cancel: CancellationToken,
}

/// Interactive-user-process Mode B SSH manager (lives inside `moondrop-ui`).
pub struct LocalSshManager {
    base_dir: PathBuf,
    profiles_lock: Mutex<()>,
    host_keys: Mutex<Option<HostKeys>>,
    sessions: Arc<tokio::sync::Mutex<HashMap<String, Arc<LocalSshSession>>>>,
}

impl Default for LocalSshManager {
    fn default() -> Self {
        Self::new()
    }
}

impl LocalSshManager {
    pub fn new() -> Self {
        Self::with_dir(default_terminal_dir())
    }

    pub fn with_dir(base_dir: PathBuf) -> Self {
        Self {
            base_dir,
            profiles_lock: Mutex::new(()),
            host_keys: Mutex::new(None),
            sessions: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
        }
    }

    fn profiles_path(&self) -> PathBuf {
        self.base_dir.join("ssh_profiles.json")
    }

    fn creds_dir(&self) -> Result<PathBuf> {
        let dir = std::path::absolute(self.base_dir.join("creds"))?;
        std::fs::create_dir_all(&dir)?;
        Ok(dir)
    }

    /// Opens and caches ONE shared `HostKeys` store per process (`N1-11`).
    pub fn shared_host_keys(&self) -> Result<HostKeys> {
        let mut guard = self.host_keys.lock().unwrap();
        if let Some(existing) = guard.as_ref() {
            return Ok(existing.clone());
        }
        #[cfg(windows)]
        let opened = {
            let dir = self.creds_dir()?;
            HostKeys::open(&dir).map_err(|_| anyhow!("无法打开本机 SSH 主机密钥库"))?
        };
        #[cfg(not(windows))]
        let opened = HostKeys::default();
        *guard = Some(opened.clone());
        Ok(opened)
    }

    pub fn list_profiles(&self) -> Result<Vec<SshProfileDto>> {
        let _guard = self.profiles_lock.lock().unwrap();
        let path = self.profiles_path();
        if !path.try_exists()? {
            return Ok(Vec::new());
        }
        let bytes = std::fs::read(&path)?;
        Ok(serde_json::from_slice(&bytes)?)
    }

    pub fn save_profile(&self, mut req: SaveSshProfileRequest) -> Result<SshProfileDto> {
        if req.label.trim().is_empty()
            || req.username.trim().is_empty()
            || req.port == 0
            || (req.host.trim().is_empty() && req.target_device_id.is_none())
        {
            bail!("SSH 配置参数不完整，请检查名称、主机、端口和用户名");
        }
        let auth_kind = match req.auth_kind.trim().to_ascii_lowercase().as_str() {
            "private_key" | "key" | "privatekey" => "private_key".to_owned(),
            _ => "password".to_owned(),
        };
        let id = req
            .id
            .take()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| Uuid::new_v4().to_string());
        let dto = SshProfileDto {
            id: id.clone(),
            label: req.label.trim().to_owned(),
            target_device_id: req.target_device_id.take().filter(|s| !s.trim().is_empty()),
            host: req.host.trim().to_owned(),
            port: req.port,
            username: req.username.trim().to_owned(),
            auth_kind: auth_kind.clone(),
        };

        // Persist secret ONLY via interactive user-SID Windows DPAPI CredentialStore.
        #[cfg(windows)]
        if req.save_secret {
            let creds_dir = self.creds_dir()?;
            let store = moondrop_terminal::cred_store::CredentialStore::new(&creds_dir)
                .map_err(|_| anyhow!("无法打开本机 DPAPI 凭据库"))?;
            if auth_kind == "private_key" {
                if let Some(key_path) = req
                    .private_key_path
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    let cred = moondrop_terminal::cred_store::Credential::PrivateKey {
                        username: dto.username.clone(),
                        path: key_path.to_owned(),
                        passphrase: req.passphrase.take().filter(|s| !s.is_empty()),
                    };
                    store
                        .save(&dto.id, dto.port, &cred)
                        .map_err(|_| anyhow!("保存 SSH 私钥凭据到 DPAPI 失败"))?;
                }
            } else if let Some(password) = req.password.take().filter(|s| !s.is_empty()) {
                let cred = moondrop_terminal::cred_store::Credential::Password {
                    username: dto.username.clone(),
                    password,
                };
                store
                    .save(&dto.id, dto.port, &cred)
                    .map_err(|_| anyhow!("保存 SSH 密码凭据到 DPAPI 失败"))?;
            }
        }

        let _guard = self.profiles_lock.lock().unwrap();
        let path = self.profiles_path();
        let mut profiles: Vec<SshProfileDto> = if path.exists() {
            std::fs::read(&path)
                .ok()
                .and_then(|b| serde_json::from_slice(&b).ok())
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        if let Some(existing) = profiles.iter_mut().find(|p| p.id == dto.id) {
            *existing = dto.clone();
        } else {
            profiles.push(dto.clone());
        }
        let encoded = serde_json::to_vec_pretty(&profiles)?;
        atomic_write_json(&path, &encoded)?;
        Ok(dto)
    }

    pub fn delete_profile(&self, id: &str) -> Result<()> {
        let removed_port = {
            let _guard = self.profiles_lock.lock().unwrap();
            let path = self.profiles_path();
            if !path.exists() {
                bail!("未找到指定的 SSH 配置");
            }
            let mut profiles: Vec<SshProfileDto> = std::fs::read(&path)
                .ok()
                .and_then(|b| serde_json::from_slice(&b).ok())
                .unwrap_or_default();
            let Some(pos) = profiles.iter().position(|p| p.id == id) else {
                bail!("未找到指定的 SSH 配置");
            };
            let removed = profiles.remove(pos);
            let encoded = serde_json::to_vec_pretty(&profiles)?;
            atomic_write_json(&path, &encoded)?;
            removed.port
        };

        #[cfg(windows)]
        if let Ok(creds_dir) = self.creds_dir() {
            if let Ok(store) = moondrop_terminal::cred_store::CredentialStore::new(&creds_dir) {
                let _ = store.forget(
                    id,
                    removed_port,
                    moondrop_terminal::cred_store::AuthMode::Password,
                );
                let _ = store.forget(
                    id,
                    removed_port,
                    moondrop_terminal::cred_store::AuthMode::PrivateKey,
                );
            }
        }
        #[cfg(not(windows))]
        let _ = removed_port;
        Ok(())
    }

    pub async fn connect(
        &self,
        req: SshConnectRequest,
        allow_retrust: bool,
        devices: &[DeviceSummary],
        local_lan_addrs: &[String],
        allow_ssh_client: bool,
    ) -> Result<SshConnectOutcome> {
        if !allow_ssh_client {
            bail!("内置 SSH 客户端已在偏好设置中停用");
        }
        let grid = GridSize::new(req.cols, req.rows).map_err(|_| anyhow!("无效的终端网格尺寸"))?;
        let profile = if let Some(ref pid) = req.profile_id {
            self.list_profiles()
                .ok()
                .and_then(|list| list.into_iter().find(|p| &p.id == pid))
        } else {
            None
        };
        let port = if req.port != 0 {
            req.port
        } else {
            profile.as_ref().map_or(ssh::DEFAULT_PORT, |p| p.port)
        };
        let username = if !req.username.trim().is_empty() {
            req.username.trim().to_owned()
        } else {
            profile
                .as_ref()
                .map(|p| p.username.clone())
                .unwrap_or_default()
        };
        if username.is_empty() {
            bail!("请填写 SSH 用户名");
        }

        let auth = self.resolve_auth(&req, profile.as_ref(), port)?;

        let target_device_id = req
            .target_device_id
            .clone()
            .or_else(|| profile.as_ref().and_then(|p| p.target_device_id.clone()));
        let manual_host = req
            .host
            .clone()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                profile
                    .as_ref()
                    .map(|p| p.host.clone())
                    .filter(|s| !s.trim().is_empty())
            });

        let (device_key, options) = if let Some(ref dev_id) = target_device_id {
            let peer = devices
                .iter()
                .find(|d| d.device_id == *dev_id)
                .ok_or_else(|| anyhow!("未找到目标 SSH 设备信息，请先刷新设备列表"))?;
            let cands = resolve_device_candidates(peer, local_lan_addrs, port)?;
            (dev_id.clone(), cands)
        } else if let Some(host_str) = manual_host {
            let addr = resolve_manual_socket_addr(&host_str, port)
                .await
                .map_err(|_| anyhow!("无法解析 SSH 主机地址：{host_str}"))?;
            let cands = ssh::candidates(port, Some(addr), &[], &[], &[])
                .map_err(|_| anyhow!("无效的 SSH 连接端点"))?;
            let key = req
                .profile_id
                .clone()
                .unwrap_or_else(|| format!("host:{host_str}"));
            (key, cands)
        } else {
            bail!("请选择目标设备或填写 SSH 主机地址/IP");
        };

        let host_keys = self.shared_host_keys()?;
        let ssh_options = match req
            .trust_host_fingerprint
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(fp) if allow_retrust => SshOptions::retrust(fp),
            Some(fp) => SshOptions::trust_tofu(fp),
            None => SshOptions::default(),
        };

        let session = match ssh::Session::connect_with_options(
            &device_key,
            &options,
            &host_keys,
            &username,
            auth,
            grid,
            ssh_options,
        )
        .await
        {
            Ok(s) => s,
            Err(ssh::Error::Untrusted(p)) => {
                return Ok(SshConnectOutcome::UntrustedHostKey(p));
            }
            Err(ssh::Error::Changed(p)) => {
                return Ok(SshConnectOutcome::ChangedHostKey(p));
            }
            Err(ssh::Error::Authentication) => bail!("SSH 用户名或凭据认证失败"),
            Err(ssh::Error::PrivateKey) => bail!("无法读取 SSH 私钥文件或密钥口令不正确"),
            Err(ssh::Error::Offline) => bail!("无法连接到 SSH 主机，请检查网络或端口"),
            Err(ssh::Error::Store) => bail!("SSH 主机密钥库不可用"),
            Err(_) => bail!("SSH 连接建立失败"),
        };

        let endpoint = session.endpoint.addr.to_string();
        let route = format!("{:?}", session.endpoint.route);
        let sid = Uuid::new_v4().to_string();
        let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<SshActorCmd>();
        let queue = Arc::new(BoundedOutputQueue::new(QUEUE_LIMIT));
        let cancel = CancellationToken::new();

        let queue_bg = queue.clone();
        let cancel_bg = cancel.clone();
        let sessions_bg = self.sessions.clone();
        let sid_bg = sid.clone();
        tokio::spawn(async move {
            let mut ssh_session = session;
            let mut exit_code: Option<u32> = None;
            let mut eof_deadline: Option<tokio::time::Instant> = None;

            loop {
                tokio::select! {
                    biased;
                    _ = cancel_bg.cancelled() => {
                        let _ = ssh_session.close().await;
                        break;
                    }
                    cmd = cmd_rx.recv() => match cmd {
                        Some(SshActorCmd::Write(data, reply)) => {
                            let res = ssh_session.send(&data).await.map_err(|e| e.to_string());
                            let _ = reply.send(res);
                        }
                        Some(SshActorCmd::Resize(sz, reply)) => {
                            let res = ssh_session.resize(sz).await.map_err(|e| e.to_string());
                            let _ = reply.send(res);
                        }
                        Some(SshActorCmd::Close(reply)) => {
                            let _ = ssh_session.close().await;
                            let _ = reply.send(());
                            break;
                        }
                        None => {
                            let _ = ssh_session.close().await;
                            break;
                        }
                    },
                    _ = async {
                        if let Some(deadline) = eof_deadline {
                            tokio::time::sleep_until(deadline).await;
                        } else {
                            std::future::pending::<()>().await;
                        }
                    } => {
                        let _ = ssh_session.close().await;
                        break;
                    }
                    ev = ssh_session.recv_raw() => match ev {
                        Ok(RawEvent::Output(bytes)) => {
                            if !bytes.is_empty()
                                && queue_bg
                                    .push_async(&bytes, WRITE_STALL, &cancel_bg)
                                    .await
                                    .is_err()
                            {
                                let _ = ssh_session.close().await;
                                break;
                            }
                        }
                        Ok(RawEvent::Exit(code)) => {
                            exit_code = Some(code);
                            eof_deadline.get_or_insert_with(|| {
                                tokio::time::Instant::now() + SSH_EOF_DRAIN_TIMEOUT
                            });
                        }
                        Ok(RawEvent::Eof) => {
                            // Keep draining until Exit(code) -> Closed arrives.
                            eof_deadline.get_or_insert_with(|| {
                                tokio::time::Instant::now() + SSH_EOF_DRAIN_TIMEOUT
                            });
                        }
                        Ok(RawEvent::Closed) | Err(_) => {
                            let _ = ssh_session.close().await;
                            break;
                        }
                    }
                }
            }

            queue_bg.mark_exited(exit_code);
            tokio::spawn(async move {
                tokio::time::sleep(EXIT_RETAIN_TTL).await;
                if queue_bg.should_reclaim(EXIT_RETAIN_TTL) {
                    sessions_bg.lock().await.remove(&sid_bg);
                }
            });
        });

        self.sessions.lock().await.insert(
            sid.clone(),
            Arc::new(LocalSshSession {
                cmd_tx,
                queue,
                cancel,
            }),
        );

        Ok(SshConnectOutcome::Connected(SshConnectResponse {
            session_id: sid,
            endpoint,
            route,
            cols: grid.cols(),
            rows: grid.rows(),
        }))
    }

    pub async fn write(&self, sid: &str, req: TerminalWriteRequest) -> Result<TerminalIoResponse> {
        let bytes = decode_write_payload(&req)?;
        let written = bytes.len();
        let session = self
            .sessions
            .lock()
            .await
            .get(sid)
            .cloned()
            .ok_or_else(|| anyhow!("SSH 会话已关闭"))?;
        let (tx, rx) = oneshot::channel();
        session
            .cmd_tx
            .send(SshActorCmd::Write(bytes, tx))
            .map_err(|_| anyhow!("SSH 会话已关闭"))?;
        rx.await
            .map_err(|_| anyhow!("SSH 会话已关闭"))?
            .map_err(|_| anyhow!("SSH 写入失败"))?;
        let drained = session.queue.drain_chunk(DATA_LIMIT);
        if drained.exited {
            self.sessions.lock().await.remove(sid);
        }
        let text = String::from_utf8_lossy(&drained.bytes).into_owned();
        Ok(TerminalIoResponse {
            written,
            output_b64: STANDARD.encode(&drained.bytes),
            text,
            exited: drained.exited,
            exit_code: drained.exit_code,
        })
    }

    pub async fn poll(&self, sid: &str, wait_ms: u64) -> Result<TerminalIoResponse> {
        let session = self
            .sessions
            .lock()
            .await
            .get(sid)
            .cloned()
            .ok_or_else(|| anyhow!("SSH 会话已关闭"))?;
        let deadline = Instant::now() + Duration::from_millis(wait_ms.min(MAX_POLL_WAIT_MS));
        loop {
            let notified = session.queue.data_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            let drained = session.queue.drain_chunk(DATA_LIMIT);
            if !drained.bytes.is_empty() || drained.exited || Instant::now() >= deadline {
                if drained.exited {
                    self.sessions.lock().await.remove(sid);
                }
                let text = String::from_utf8_lossy(&drained.bytes).into_owned();
                return Ok(TerminalIoResponse {
                    written: 0,
                    output_b64: STANDARD.encode(&drained.bytes),
                    text,
                    exited: drained.exited,
                    exit_code: drained.exit_code,
                });
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            let _ = tokio::time::timeout(remaining, notified).await;
        }
    }

    pub async fn resize(&self, sid: &str, req: TerminalResizeRequest) -> Result<()> {
        let grid = GridSize::new(req.cols, req.rows).map_err(|_| anyhow!("无效的终端网格尺寸"))?;
        let session = self
            .sessions
            .lock()
            .await
            .get(sid)
            .cloned()
            .ok_or_else(|| anyhow!("SSH 会话已关闭"))?;
        let (tx, rx) = oneshot::channel();
        session
            .cmd_tx
            .send(SshActorCmd::Resize(grid, tx))
            .map_err(|_| anyhow!("SSH 会话已关闭"))?;
        rx.await
            .map_err(|_| anyhow!("SSH 会话已关闭"))?
            .map_err(|_| anyhow!("SSH 尺寸调整失败"))?;
        Ok(())
    }

    pub async fn close(&self, sid: &str) -> Result<()> {
        let Some(session) = self.sessions.lock().await.remove(sid) else {
            return Ok(());
        };
        let (tx, rx) = oneshot::channel();
        let _ = session.cmd_tx.send(SshActorCmd::Close(tx));
        session.cancel.cancel();
        session.queue.close_consumer();
        let _ = tokio::time::timeout(Duration::from_secs(2), rx).await;
        Ok(())
    }

    pub async fn close_all(&self) {
        let list: Vec<_> = {
            let mut map = self.sessions.lock().await;
            map.drain().map(|(_, s)| s).collect()
        };
        for session in list {
            let (tx, rx) = oneshot::channel();
            let _ = session.cmd_tx.send(SshActorCmd::Close(tx));
            session.cancel.cancel();
            session.queue.close_consumer();
            let _ = tokio::time::timeout(Duration::from_secs(1), rx).await;
        }
    }

    fn resolve_auth(
        &self,
        req: &SshConnectRequest,
        profile: Option<&SshProfileDto>,
        port: u16,
    ) -> Result<Auth> {
        if let Some(key_path) = req
            .private_key_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Ok(Auth::PrivateKey {
                path: PathBuf::from(key_path),
                passphrase: req
                    .password
                    .clone()
                    .filter(|p| !p.is_empty())
                    .map(Into::into),
            });
        }
        if let Some(pass) = req.password.clone().filter(|s| !s.is_empty()) {
            return Ok(Auth::Password(pass.into()));
        }
        #[cfg(windows)]
        if let Some(prof) = profile {
            if let Ok(creds_dir) = self.creds_dir() {
                if let Ok(store) = moondrop_terminal::cred_store::CredentialStore::new(&creds_dir) {
                    if prof.auth_kind == "private_key" {
                        if let Some(moondrop_terminal::cred_store::Credential::PrivateKey {
                            ref path,
                            ref passphrase,
                            ..
                        }) = store.load(
                            &prof.id,
                            port,
                            moondrop_terminal::cred_store::AuthMode::PrivateKey,
                        ) {
                            return Ok(Auth::PrivateKey {
                                path: PathBuf::from(path),
                                passphrase: passphrase.clone().map(Into::into),
                            });
                        }
                    }
                    if let Some(moondrop_terminal::cred_store::Credential::Password {
                        ref password,
                        ..
                    }) = store.load(
                        &prof.id,
                        port,
                        moondrop_terminal::cred_store::AuthMode::Password,
                    ) {
                        return Ok(Auth::Password(password.clone().into()));
                    }
                }
            }
        }
        #[cfg(not(windows))]
        let _ = (profile, port);
        bail!("请提供 SSH 登录密码、私钥路径或先通过 DPAPI 保存凭据")
    }
}

/// Resolves ordered `IPv6 -> LAN -> Mesh IP` TCP racing candidates for a peer device.
pub(crate) fn resolve_device_candidates(
    peer: &DeviceSummary,
    local_lan_addrs: &[String],
    port: u16,
) -> Result<Vec<Candidate>> {
    if peer.transfer_port == 0
        || peer
            .capabilities
            .as_ref()
            .is_some_and(|c| c.is_pure_controller())
    {
        bail!("该设备为纯主控端，不支持作为 SSH 托管设备连接");
    }
    let v6: Vec<Ipv6Addr> = peer
        .ipv6_addrs
        .iter()
        .filter_map(|s| {
            s.split('/')
                .next()?
                .trim()
                .trim_matches(['[', ']'])
                .parse()
                .ok()
        })
        .collect();
    let local_v4s: Vec<Ipv4Addr> = local_lan_addrs
        .iter()
        .filter_map(|s| s.split('/').next()?.trim().parse().ok())
        .collect();
    let mut lan = Vec::new();
    for raw in &peer.lan_addrs {
        let mut parts = raw.split('/');
        let Ok(peer_ip) = parts.next().unwrap_or("").trim().parse::<Ipv4Addr>() else {
            continue;
        };
        let prefix = parts
            .next()
            .and_then(|p| p.trim().parse::<u8>().ok())
            .filter(|p| (1..=31).contains(p))
            .unwrap_or(24u8);
        for &local_ip in &local_v4s {
            lan.push((peer_ip, local_ip, prefix));
        }
    }
    let mesh_ip = peer
        .mesh_ip
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(&peer.mesh_ipv4);
    let mesh: Vec<IpAddr> = mesh_ip
        .split('/')
        .next()
        .and_then(|s| s.trim().parse().ok())
        .into_iter()
        .collect();
    ssh::candidates(port, None, &v6, &lan, &mesh)
        .map_err(|_| anyhow!("该设备当前无可用的 SSH 网络路由"))
}

async fn resolve_manual_socket_addr(host: &str, port: u16) -> Result<SocketAddr> {
    let trimmed = host.trim();
    if let Ok(sock) = trimmed.parse::<SocketAddr>() {
        return Ok(sock);
    }
    let bare = trimmed.trim_matches(['[', ']']);
    if let Ok(ip) = bare.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }
    tokio::net::lookup_host((bare, port))
        .await?
        .next()
        .ok_or_else(|| anyhow!("no addresses resolved for {bare}:{port}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use moondrop_core::protocol::SessionState;

    fn sample_peer() -> DeviceSummary {
        DeviceSummary {
            policy_gen: 0,
            proof_pubkey_b64: None,
            capabilities: Some(moondrop_core::protocol::DeviceCapabilities::windows_full_v1()),
            device_id: "peer-1".into(),
            name: "测试主机".into(),
            os: "Windows".into(),
            cert_sha256: String::new(),
            mesh_ipv4: "10.126.4.4".into(),
            mesh_ip: Some("10.126.4.4".into()),
            public_ipv4: None,
            ipv6_addrs: vec!["2409:8a20:4210::9c".into()],
            lan_addrs: vec!["192.168.5.9/24".into()],
            mac_addrs: vec![],
            transfer_port: 29876,
            session_state: SessionState::Active,
            capture_online: true,
            capture_port: 47989,
            capture_busy: false,
            active_controller_device_id: None,
            active_controller_name: None,
            terminal_ready: true,
            allow_control: true,
            allow_file_drop: true,
            wol_enabled: true,
            online: true,
            last_seen: 0,
        }
    }

    #[test]
    fn resolves_ipv6_lan_mesh_order_from_cached_device_summary() {
        let peer = sample_peer();
        let cands =
            resolve_device_candidates(&peer, &["192.168.5.12".into()], 2222).expect("candidates");
        assert_eq!(
            cands.iter().map(|c| c.route).collect::<Vec<_>>(),
            vec![ssh::Route::GlobalV6, ssh::Route::Lan, ssh::Route::Mesh]
        );
        assert_eq!(cands[0].addr.to_string(), "[2409:8a20:4210::9c]:2222");
        assert_eq!(cands[1].addr.to_string(), "192.168.5.9:2222");
        assert_eq!(cands[2].addr.to_string(), "10.126.4.4:2222");
    }

    #[test]
    fn local_profile_crud_keeps_secrets_out_of_json_and_in_dpapi() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let mgr = LocalSshManager::with_dir(tmp.path().to_path_buf());
        assert!(mgr.list_profiles()?.is_empty());

        let saved = mgr.save_profile(SaveSshProfileRequest {
            id: None,
            label: "工作站 SSH".into(),
            target_device_id: Some("peer-1".into()),
            host: String::new(),
            port: 22,
            username: "studio".into(),
            auth_kind: "password".into(),
            password: Some("SuperSecretPass!99".into()),
            private_key_path: None,
            passphrase: None,
            save_secret: true,
        })?;
        assert_eq!(saved.label, "工作站 SSH");
        let json_text = std::fs::read_to_string(tmp.path().join("ssh_profiles.json"))?;
        assert!(
            !json_text.contains("SuperSecretPass!99"),
            "plaintext password must never appear in ssh_profiles.json"
        );

        let list = mgr.list_profiles()?;
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].id, saved.id);

        #[cfg(windows)]
        {
            let store = moondrop_terminal::cred_store::CredentialStore::new(&std::path::absolute(
                tmp.path().join("creds"),
            )?)?;
            let loaded = store
                .load(
                    &saved.id,
                    22,
                    moondrop_terminal::cred_store::AuthMode::Password,
                )
                .expect("DPAPI password must be stored");
            match &loaded {
                moondrop_terminal::cred_store::Credential::Password { username, password } => {
                    assert_eq!(username, "studio");
                    assert_eq!(password, "SuperSecretPass!99");
                }
                _ => panic!("expected password credential"),
            }
        }

        mgr.delete_profile(&saved.id)?;
        assert!(mgr.list_profiles()?.is_empty());
        Ok(())
    }

    #[test]
    fn shared_host_keys_instance_reused_across_calls() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let mgr = LocalSshManager::with_dir(tmp.path().to_path_buf());
        let first = mgr.shared_host_keys()?;
        let pin = ssh::Presented {
            device_id: "peer-1".into(),
            address: "10.126.4.4:22".parse().unwrap(),
            fingerprint: "SHA256:testfingerprint0000000000000000000000000000".into(),
            algorithm: "ssh-ed25519".into(),
        };
        first.confirm(pin.clone())?;
        let second = mgr.shared_host_keys()?;
        assert_eq!(second.snapshot()?, vec![pin]);
        Ok(())
    }

    #[tokio::test]
    async fn bounded_queue_drains_all_bytes_before_exited_and_exit_code() {
        let q = BoundedOutputQueue::new(64);
        let cancel = CancellationToken::new();
        q.push_async(b"hello world", Duration::from_secs(1), &cancel)
            .await
            .unwrap();
        q.mark_exited(Some(37));

        let chunk1 = q.drain_chunk(5);
        assert_eq!(chunk1.bytes, b"hello");
        assert!(!chunk1.exited);
        assert_eq!(chunk1.exit_code, None);

        let chunk2 = q.drain_chunk(64);
        assert_eq!(chunk2.bytes, b" world");
        assert!(chunk2.exited);
        assert_eq!(chunk2.exit_code, Some(37));
    }

    #[test]
    fn wipe_string_clears_secret_buffer() {
        let mut s = String::from("top-secret-ssh-passphrase");
        let cap = s.capacity();
        wipe_string(&mut s);
        assert!(s.is_empty());
        assert_eq!(s.capacity(), cap);
    }

    #[test]
    fn resolve_device_candidates_rejects_pure_controller_and_zero_port() {
        let mut pure = sample_peer();
        pure.capabilities =
            Some(moondrop_core::protocol::DeviceCapabilities::android_controller_v1());
        pure.transfer_port = 0;
        pure.capture_port = 0;
        assert!(resolve_device_candidates(&pure, &[], 22).is_err());

        let mut zero_port = sample_peer();
        zero_port.capabilities = None;
        zero_port.transfer_port = 0;
        assert!(resolve_device_candidates(&zero_port, &[], 22).is_err());
    }
}
