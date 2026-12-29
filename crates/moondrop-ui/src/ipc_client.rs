//! Authenticated loopback transport. Only discovery and snapshots are retried.
//! In particular a lost reply must never replay a drop, takeover or key rotation.
use crate::ssh_local::LocalSshManager;
use anyhow::{anyhow, bail, ensure, Context, Result};
use futures_util::TryStreamExt;
use moondrop_core::{config::DaemonConfig, protocol::*};
use moondrop_daemon::{
    launcher::StreamPlanDto,
    terminal_mgr::{
        LocalTerminalOpenRequest, LocalTerminalOpenResponse, SaveSshProfileRequest,
        SshConnectResponse, TerminalIoResponse, TerminalResizeRequest, TerminalWriteRequest,
    },
};
use moondrop_terminal::ssh::Presented;
use reqwest::{Client, Method, StatusCode, Url};
use serde::Deserialize;
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    path::{Path, PathBuf},
    sync::{mpsc, Arc, Mutex, RwLock},
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    sync::Notify,
    time::{sleep, timeout},
};
use tokio_util::{io::StreamReader, sync::CancellationToken};
use uuid::Uuid;

/// Request body for `POST /v1/stream/lease` (`WA-09`).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct StreamLeaseRequest {
    pub session_id: String,
    pub first_frame_confirmed: bool,
}

/// Request/response body for `GET`/`PUT /v1/settings/clipboard` (`WA-01`).
#[derive(Debug, Default, Clone, Copy, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ClipboardPolicyDto {
    pub allow_clipboard_read: bool,
    pub allow_clipboard_write: bool,
}

/// Typed outcome for `POST /v1/ssh/connect` distinguishing normal connect from TOFU/MITM conflicts.
#[derive(Debug, Clone)]
pub enum SshConnectOutcome {
    Connected(SshConnectResponse),
    UntrustedHostKey(Box<Presented>),
    ChangedHostKey(Box<Presented>),
}

/// Local correlation only. Never serialized into the daemon protocol.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StreamGeneration {
    pub login: u64,
    pub claim: u64,
}

#[derive(Debug)]
struct RefreshIpc;

impl std::fmt::Display for RefreshIpc {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("本机服务凭据已更新，正在重新连接")
    }
}

impl std::error::Error for RefreshIpc {}

pub enum Command {
    FetchStatus,
    FetchDevices,
    FetchTransfers,
    Login(LoginRequest),
    Register(RegisterRequest),
    Logout,
    ProbeDevice(String),
    FetchRemoteApps(String),
    ConnectDevice {
        generation: StreamGeneration,
        device_id: String,
        mode: ConnectMode,
        force_takeover: bool,
        app_name: Option<String>,
        app_id: Option<u32>,
    },
    ClaimStreamPlan(StreamGeneration, Option<String>),
    RenewStreamLease {
        session_id: String,
        first_frame_confirmed: bool,
    },
    StopNativeStream(Option<String>),
    RemotePower {
        device_id: String,
        action: RemotePowerAction,
    },
    SendRemoteHotkey {
        device_id: String,
        combo: RemoteHotkeyCombo,
    },
    PushClipboard {
        device_id: String,
        text: String,
    },
    PullClipboard(String),
    FetchPowerPolicy {
        /// None = local machine; Some(device_id) = remote peer.
        device_id: Option<String>,
    },
    ApplyPowerPolicy {
        device_id: Option<String>,
        policy: DevicePowerPolicy,
    },
    SharedList {
        device_id: String,
        path: String,
    },
    SharedMkdir {
        device_id: String,
        path: String,
    },
    SharedDelete {
        device_id: String,
        path: String,
    },
    SharedUpload {
        device_id: String,
        local_paths: Vec<String>,
        remote_dir: String,
    },
    SharedDownload {
        device_id: String,
        remote_path: String,
    },
    SendWol(String),
    RevokeDevice(String),
    DropFiles {
        paths: Vec<String>,
        target_device_id: Option<String>,
    },
    CancelTransfer(String),
    CancelAllTransfers,
    DisconnectCapture,
    RepairIpv6,
    StreamWindow(StreamWindowAction),
    ShutdownAll {
        stop_capture: bool,
    },
    SaveSettings(Box<DaemonConfig>),
    FetchClipboardPolicy,
    SaveClipboardPolicy(ClipboardPolicyDto),
    RotateCert,
    // Mode A: Peer Emergency Terminal (ConPTY)
    OpenPeerTerminal {
        device_id: String,
        req: LocalTerminalOpenRequest,
    },
    TerminalWrite {
        session_id: String,
        req: TerminalWriteRequest,
    },
    TerminalPoll {
        session_id: String,
        wait_ms: u64,
    },
    TerminalResize {
        session_id: String,
        cols: u16,
        rows: u16,
    },
    TerminalClose {
        session_id: String,
    },
    // Mode B: Local SSH Client + DPAPI Profiles (executed in-process inside interactive moondrop-ui)
    ListSshProfiles,
    SaveSshProfile(SaveSshProfileRequest),
    DeleteSshProfile(String),
    SshConnect(Box<SshConnectRequest>),
    SshConnectRetrust(Box<SshConnectRequest>),
    SshWrite {
        session_id: String,
        req: TerminalWriteRequest,
    },
    SshPoll {
        session_id: String,
        wait_ms: u64,
    },
    SshResize {
        session_id: String,
        cols: u16,
        rows: u16,
    },
    SshClose {
        session_id: String,
    },
}

pub enum Reply {
    Status(Box<DaemonStatusResponse>),
    Devices(Vec<DeviceSummary>),
    Transfers(Vec<TransferRecord>),
    Authenticated(UserInfo),
    LoggedOut,
    Probed(String, Vec<RouteProbeResult>),
    RemoteApps(String, RemoteAppsResponse),
    Connected(StreamGeneration, String, ConnectMode, ConnectDeviceResponse),
    Busy(
        StreamGeneration,
        String,
        ConnectMode,
        Option<String>,
        Option<u32>,
        ConnectDeviceResponse,
    ),
    StreamPlan(StreamGeneration, Option<Box<StreamPlanDto>>),
    StreamLeaseRenewed {
        session_id: String,
        first_frame_confirmed: bool,
    },
    NativeStreamStopped,
    ClipboardPolicy(ClipboardPolicyDto),
    ClipboardPolicySaved(ClipboardPolicyDto),
    ClipboardPulled(String),
    PowerPolicyLoaded(Option<String>, DevicePowerPolicy),
    PowerPolicySaved(Option<String>, DevicePowerPolicy),
    SharedListed(String, SharedDriveListResponse),
    SharedMutated(String, &'static str),
    SharedTransferStarted(SharedDriveTransferResponse),
    Accepted(DropAcceptedResponse),
    Saved,
    Rotated(String),
    LocalControlDisconnected,
    Ipv6Repaired(Ipv6RepairResponse),
    StreamWindow(StreamWindowResponse),
    ShutdownComplete,
    Done(&'static str),
    // Terminal Mode A & Mode B replies
    PeerTerminalOpened(LocalTerminalOpenResponse),
    TerminalIo {
        session_id: String,
        ssh: bool,
        io: TerminalIoResponse,
    },
    TerminalResized,
    TerminalClosed {
        session_id: String,
        ssh: bool,
    },
    SshProfiles(Vec<SshProfileDto>),
    SshProfileSaved(SshProfileDto),
    SshProfileDeleted(String),
    SshConnect(SshConnectOutcome),
}

#[derive(Deserialize)]
struct Certificate {
    cert_sha256: String,
}

#[derive(Deserialize)]
struct SshHostKeyConflictBody {
    code: String,
    presented: Presented,
}

pub struct IpcClient {
    http: Client,
    base: Url,
    addr: String,
    token: String,
}

pub fn discovery_paths(data_dir: &Path) -> Vec<PathBuf> {
    let local_default =
        std::env::var_os("LOCALAPPDATA").map(|dir| PathBuf::from(dir).join("MoonDrop"));
    let program_data =
        std::env::var_os("PROGRAMDATA").map(|dir| PathBuf::from(dir).join("MoonDrop/ipc.json"));
    let mut paths = Vec::new();
    let mut push = |p: PathBuf| {
        if !paths.contains(&p) {
            paths.push(p);
        }
    };
    let is_local_default = local_default.as_deref() == Some(data_dir);
    if is_local_default {
        // Installed system service writes to %PROGRAMDATA%\MoonDrop\ipc.json.
        // Check it ahead of %LOCALAPPDATA% so a stale dev/user ipc.json can
        // never shadow the real LocalSystem daemon.
        if let Some(p) = program_data.clone() {
            push(p);
        }
    }
    push(data_dir.join("ipc.json"));
    if let Some(p) = program_data {
        push(p);
    }
    if let Some(dir) = local_default {
        push(dir.join("ipc.json"));
    }
    paths
}

impl IpcClient {
    pub async fn discover(data_dir: &Path) -> Result<Self> {
        let http = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(2))
            .build()?;
        for path in discovery_paths(data_dir) {
            let Some(auth) = std::fs::read(path)
                .ok()
                .and_then(|bytes| serde_json::from_slice::<IpcAuthFile>(&bytes).ok())
            else {
                continue;
            };
            if auth.token.is_empty() || auth.port == 0 {
                continue;
            }
            let addr = format!("127.0.0.1:{}", auth.port);
            let client = Self {
                http: http.clone(),
                base: Url::parse(&format!("http://{addr}/v1/"))?,
                addr,
                token: auth.token,
            };
            if matches!(
                timeout(Duration::from_secs(6), client.execute(Command::FetchStatus)).await,
                Ok(Ok(Reply::Status(_)))
            ) {
                return Ok(client);
            }
        }
        bail!("未连接到本机 MoonDrop 服务，正在重试")
    }

    pub fn addr(&self) -> &str {
        &self.addr
    }

    pub fn token(&self) -> &str {
        &self.token
    }

    // Ergonomic typed MoonDrop 3.0 IPC helpers
    pub async fn disconnect_capture(&self) -> Result<()> {
        self.execute(Command::DisconnectCapture).await?;
        Ok(())
    }

    pub async fn claim_stream_plan(
        &self,
        session_id: Option<String>,
    ) -> Result<Option<StreamPlanDto>> {
        match self
            .execute(Command::ClaimStreamPlan(
                StreamGeneration::default(),
                session_id,
            ))
            .await?
        {
            Reply::StreamPlan(_, plan) => Ok(plan.map(|b| *b)),
            _ => unreachable!(),
        }
    }

    pub async fn renew_stream_lease(
        &self,
        session_id: impl Into<String>,
        first_frame_confirmed: bool,
    ) -> Result<()> {
        self.execute(Command::RenewStreamLease {
            session_id: session_id.into(),
            first_frame_confirmed,
        })
        .await?;
        Ok(())
    }

    pub async fn clipboard_policy(&self) -> Result<ClipboardPolicyDto> {
        match self.execute(Command::FetchClipboardPolicy).await? {
            Reply::ClipboardPolicy(policy) => Ok(policy),
            _ => unreachable!(),
        }
    }

    pub async fn save_clipboard_policy(&self, policy: ClipboardPolicyDto) -> Result<()> {
        self.execute(Command::SaveClipboardPolicy(policy)).await?;
        Ok(())
    }

    pub async fn stop_native_stream(&self, session_id: Option<String>) -> Result<()> {
        self.execute(Command::StopNativeStream(session_id)).await?;
        Ok(())
    }

    pub async fn connect_device(
        &self,
        device_id: impl Into<String>,
        mode: ConnectMode,
        force_takeover: bool,
        app_name: Option<String>,
        app_id: Option<u32>,
    ) -> Result<Reply> {
        self.execute(Command::ConnectDevice {
            generation: StreamGeneration::default(),
            device_id: device_id.into(),
            mode,
            force_takeover,
            app_name,
            app_id,
        })
        .await
    }

    pub async fn drop_files(
        &self,
        paths: Vec<String>,
        target_device_id: Option<String>,
    ) -> Result<DropAcceptedResponse> {
        match self
            .execute(Command::DropFiles {
                paths,
                target_device_id,
            })
            .await?
        {
            Reply::Accepted(res) => Ok(res),
            _ => unreachable!(),
        }
    }

    pub async fn shutdown_all(&self, stop_capture: bool) -> Result<()> {
        self.execute(Command::ShutdownAll { stop_capture }).await?;
        Ok(())
    }

    pub async fn open_peer_terminal(
        &self,
        device_id: impl Into<String>,
        req: LocalTerminalOpenRequest,
    ) -> Result<LocalTerminalOpenResponse> {
        match self
            .execute(Command::OpenPeerTerminal {
                device_id: device_id.into(),
                req,
            })
            .await?
        {
            Reply::PeerTerminalOpened(res) => Ok(res),
            _ => unreachable!(),
        }
    }

    pub async fn terminal_write(
        &self,
        session_id: impl Into<String>,
        req: TerminalWriteRequest,
    ) -> Result<TerminalIoResponse> {
        match self
            .execute(Command::TerminalWrite {
                session_id: session_id.into(),
                req,
            })
            .await?
        {
            Reply::TerminalIo { io, .. } => Ok(io),
            _ => unreachable!(),
        }
    }

    pub async fn terminal_poll(
        &self,
        session_id: impl Into<String>,
        wait_ms: u64,
    ) -> Result<TerminalIoResponse> {
        match self
            .execute(Command::TerminalPoll {
                session_id: session_id.into(),
                wait_ms,
            })
            .await?
        {
            Reply::TerminalIo { io, .. } => Ok(io),
            _ => unreachable!(),
        }
    }

    pub async fn terminal_resize(
        &self,
        session_id: impl Into<String>,
        cols: u16,
        rows: u16,
    ) -> Result<()> {
        self.execute(Command::TerminalResize {
            session_id: session_id.into(),
            cols,
            rows,
        })
        .await?;
        Ok(())
    }

    pub async fn terminal_close(&self, session_id: impl Into<String>) -> Result<()> {
        self.execute(Command::TerminalClose {
            session_id: session_id.into(),
        })
        .await?;
        Ok(())
    }

    pub async fn list_ssh_profiles(&self) -> Result<Vec<SshProfileDto>> {
        match self.execute(Command::ListSshProfiles).await? {
            Reply::SshProfiles(list) => Ok(list),
            _ => unreachable!(),
        }
    }

    pub async fn save_ssh_profile(&self, req: SaveSshProfileRequest) -> Result<SshProfileDto> {
        match self.execute(Command::SaveSshProfile(req)).await? {
            Reply::SshProfileSaved(dto) => Ok(dto),
            _ => unreachable!(),
        }
    }

    pub async fn delete_ssh_profile(&self, id: impl Into<String>) -> Result<()> {
        self.execute(Command::DeleteSshProfile(id.into())).await?;
        Ok(())
    }

    pub async fn ssh_connect(&self, req: SshConnectRequest) -> Result<SshConnectOutcome> {
        match self.execute(Command::SshConnect(Box::new(req))).await? {
            Reply::SshConnect(outcome) => Ok(outcome),
            _ => unreachable!(),
        }
    }

    pub async fn ssh_write(
        &self,
        session_id: impl Into<String>,
        req: TerminalWriteRequest,
    ) -> Result<TerminalIoResponse> {
        match self
            .execute(Command::SshWrite {
                session_id: session_id.into(),
                req,
            })
            .await?
        {
            Reply::TerminalIo { io, .. } => Ok(io),
            _ => unreachable!(),
        }
    }

    pub async fn ssh_poll(
        &self,
        session_id: impl Into<String>,
        wait_ms: u64,
    ) -> Result<TerminalIoResponse> {
        match self
            .execute(Command::SshPoll {
                session_id: session_id.into(),
                wait_ms,
            })
            .await?
        {
            Reply::TerminalIo { io, .. } => Ok(io),
            _ => unreachable!(),
        }
    }

    pub async fn ssh_resize(
        &self,
        session_id: impl Into<String>,
        cols: u16,
        rows: u16,
    ) -> Result<()> {
        self.execute(Command::SshResize {
            session_id: session_id.into(),
            cols,
            rows,
        })
        .await?;
        Ok(())
    }

    pub async fn ssh_close(&self, session_id: impl Into<String>) -> Result<()> {
        self.execute(Command::SshClose {
            session_id: session_id.into(),
        })
        .await?;
        Ok(())
    }

    fn request(&self, method: Method, parts: &[&str]) -> reqwest::RequestBuilder {
        let mut url = self.base.clone();
        url.path_segments_mut()
            .unwrap()
            .pop_if_empty()
            .extend(parts);
        self.http
            .request(method, url)
            .bearer_auth(&self.token)
            .timeout(Duration::from_secs(100))
    }

    pub async fn execute(&self, cmd: Command) -> Result<Reply> {
        use Command::*;
        let get = |path| self.request(Method::GET, &[path]);
        let post = |parts: &[&str]| self.request(Method::POST, parts);
        let req = match &cmd {
            FetchStatus => get("status"),
            FetchDevices => get("devices"),
            FetchTransfers => get("transfers"),
            Login(body) => post(&["auth", "login"]).json(body),
            Register(body) => post(&["auth", "register"]).json(body),
            Logout => post(&["auth", "logout"]),
            ProbeDevice(id) => post(&["devices", id, "probe"]),
            FetchRemoteApps(id) => self.request(Method::GET, &["devices", id, "apps"]),
            ConnectDevice {
                device_id,
                mode,
                force_takeover,
                app_name,
                app_id,
                ..
            } => post(&["devices", device_id, "connect"]).json(&ConnectDeviceRequest {
                mode: *mode,
                force_takeover: *force_takeover,
                app_name: app_name.clone(),
                app_id: *app_id,
            }),
            ClaimStreamPlan(_, session_id) => {
                self.request(Method::GET, &["stream", "plan"])
                    .query(&StreamStopRequest {
                        session_id: session_id.clone(),
                    })
            }
            RenewStreamLease {
                session_id,
                first_frame_confirmed,
            } => post(&["stream", "lease"]).json(&StreamLeaseRequest {
                session_id: session_id.clone(),
                first_frame_confirmed: *first_frame_confirmed,
            }),
            StopNativeStream(session_id) => post(&["stream", "stop"]).json(&StreamStopRequest {
                session_id: session_id.clone(),
            }),
            RemotePower { device_id, action } => {
                post(&["devices", device_id, "power"]).json(&RemotePowerRequest { action: *action })
            }
            SendRemoteHotkey { device_id, combo } => {
                post(&["devices", device_id, "hotkey"]).json(&RemoteHotkeyRequest { combo: *combo })
            }
            PushClipboard { device_id, text } => post(&["devices", device_id, "clipboard", "push"])
                .json(&ClipboardTextPayload { text: text.clone() }),
            PullClipboard(id) => post(&["devices", id, "clipboard", "pull"]),
            FetchPowerPolicy { device_id: None } => {
                self.request(Method::GET, &["system", "power-policy"])
            }
            FetchPowerPolicy {
                device_id: Some(id),
            } => self.request(Method::GET, &["devices", id, "power-policy"]),
            ApplyPowerPolicy {
                device_id: None,
                policy,
            } => self
                .request(Method::PUT, &["system", "power-policy"])
                .json(policy),
            ApplyPowerPolicy {
                device_id: Some(id),
                policy,
            } => self
                .request(Method::PUT, &["devices", id, "power-policy"])
                .json(policy),
            SharedList { device_id, path } => self
                .request(Method::GET, &["devices", device_id, "shared", "list"])
                .query(&[("path", path.as_str())]),
            SharedMkdir { device_id, path } => post(&["devices", device_id, "shared", "mkdir"])
                .json(&SharedDriveMkdirRequest { path: path.clone() }),
            SharedDelete { device_id, path } => self
                .request(Method::DELETE, &["devices", device_id, "shared", "entry"])
                .query(&[("path", path.as_str())]),
            SharedUpload {
                device_id,
                local_paths,
                remote_dir,
            } => {
                post(&["devices", device_id, "shared", "upload"]).json(&SharedDriveUploadRequest {
                    local_paths: local_paths.clone(),
                    remote_dir: remote_dir.clone(),
                })
            }
            SharedDownload {
                device_id,
                remote_path,
            } => post(&["devices", device_id, "shared", "download"]).json(
                &SharedDriveDownloadRequest {
                    remote_path: remote_path.clone(),
                    local_dir: None,
                },
            ),
            SendWol(id) => post(&["devices", id, "wol"]),
            RevokeDevice(id) => self.request(Method::DELETE, &["devices", id]),
            DropFiles {
                paths,
                target_device_id,
            } => post(&["drop"]).json(&DropRequest {
                paths: paths.clone(),
                target_device_id: target_device_id.clone(),
                active_host_hint: None,
                verified_files: Vec::new(),
                drop_id: Some(Uuid::new_v4().to_string()),
            }),
            CancelTransfer(id) => post(&["transfers", id, "cancel"]),
            CancelAllTransfers => post(&["transfers", "cancel-all"]),
            DisconnectCapture => post(&["capture", "disconnect"]),
            RepairIpv6 => post(&["network", "repair-ipv6"]),
            StreamWindow(action) => {
                post(&["stream", "window"]).json(&StreamWindowRequest { action: *action })
            }
            ShutdownAll { stop_capture } => {
                post(&["system", "shutdown-all"]).json(&ShutdownAllRequest {
                    stop_capture: *stop_capture,
                })
            }
            SaveSettings(cfg) => self.request(Method::PUT, &["settings"]).json(cfg),
            FetchClipboardPolicy => self.request(Method::GET, &["settings", "clipboard"]),
            SaveClipboardPolicy(policy) => self
                .request(Method::PUT, &["settings", "clipboard"])
                .json(policy),
            RotateCert => post(&["security", "rotate-cert"]),
            // Mode A: Peer Emergency Terminal
            OpenPeerTerminal { device_id, req } => {
                post(&["devices", device_id, "terminal", "open"]).json(req)
            }
            TerminalWrite { session_id, req } => post(&["terminal", session_id, "write"]).json(req),
            TerminalPoll {
                session_id,
                wait_ms,
            } => self
                .request(Method::GET, &["terminal", session_id, "poll"])
                .query(&[("wait_ms", wait_ms.to_string())]),
            TerminalResize {
                session_id,
                cols,
                rows,
            } => post(&["terminal", session_id, "resize"]).json(&TerminalResizeRequest {
                cols: *cols,
                rows: *rows,
            }),
            TerminalClose { session_id } => self.request(Method::DELETE, &["terminal", session_id]),
            // Mode B: Local SSH Client
            ListSshProfiles => self.request(Method::GET, &["ssh", "profiles"]),
            SaveSshProfile(req) => post(&["ssh", "profiles"]).json(req),
            DeleteSshProfile(id) => self.request(Method::DELETE, &["ssh", "profiles", id]),
            SshConnect(req) | SshConnectRetrust(req) => post(&["ssh", "connect"]).json(req),
            SshWrite { session_id, req } => post(&["ssh", session_id, "write"]).json(req),
            SshPoll {
                session_id,
                wait_ms,
            } => self
                .request(Method::GET, &["ssh", session_id, "poll"])
                .query(&[("wait_ms", wait_ms.to_string())]),
            SshResize {
                session_id,
                cols,
                rows,
            } => post(&["ssh", session_id, "resize"]).json(&TerminalResizeRequest {
                cols: *cols,
                rows: *rows,
            }),
            SshClose { session_id } => self.request(Method::DELETE, &["ssh", session_id]),
        };

        let res = req.send().await.context("本机服务请求失败")?;
        let status = res.status();

        if status == StatusCode::UNAUTHORIZED {
            return Err(RefreshIpc.into());
        }
        if status == StatusCode::NOT_FOUND {
            if let ClaimStreamPlan(generation, _) = cmd {
                return Ok(Reply::StreamPlan(generation, None));
            }
        }

        if status == StatusCode::CONFLICT {
            if let ConnectDevice {
                generation,
                device_id,
                mode,
                app_name,
                app_id,
                ..
            } = cmd
            {
                return Ok(Reply::Busy(
                    generation,
                    device_id,
                    mode,
                    app_name,
                    app_id,
                    res.json().await.context("设备冲突响应无效")?,
                ));
            }
            if matches!(cmd, SshConnect(_) | SshConnectRetrust(_)) {
                let conflict: SshHostKeyConflictBody =
                    res.json().await.context("SSH 主机密钥冲突响应无效")?;
                return Ok(Reply::SshConnect(match conflict.code.as_str() {
                    "changed_host_key" => {
                        SshConnectOutcome::ChangedHostKey(Box::new(conflict.presented))
                    }
                    _ => SshConnectOutcome::UntrustedHostKey(Box::new(conflict.presented)),
                }));
            }
        }

        if !status.is_success() {
            if matches!(
                cmd,
                ConnectDevice { .. }
                    | RenewStreamLease { .. }
                    | FetchRemoteApps(_)
                    | RemotePower { .. }
                    | SendRemoteHotkey { .. }
                    | PushClipboard { .. }
                    | PullClipboard(_)
                    | FetchPowerPolicy { .. }
                    | ApplyPowerPolicy { .. }
                    | SharedList { .. }
                    | SharedMkdir { .. }
                    | SharedDelete { .. }
                    | SharedUpload { .. }
                    | SharedDownload { .. }
                    | DisconnectCapture
                    | RepairIpv6
                    | StreamWindow(_)
                    | ShutdownAll { .. }
                    | OpenPeerTerminal { .. }
                    | TerminalWrite { .. }
                    | TerminalPoll { .. }
                    | TerminalResize { .. }
                    | TerminalClose { .. }
                    | ListSshProfiles
                    | SaveSshProfile(_)
                    | DeleteSshProfile(_)
                    | SshConnect(_)
                    | SshConnectRetrust(_)
                    | SshWrite { .. }
                    | SshPoll { .. }
                    | SshResize { .. }
                    | SshClose { .. }
            ) {
                if let Ok(body) = res.json::<serde_json::Value>().await {
                    if let Some(reason) = body["error"]
                        .as_str()
                        .filter(|s| !s.is_empty() && *s != "operation failed")
                    {
                        bail!("{reason}")
                    }
                }
            }
            let error = match cmd {
                Login(_) => "登录失败，请检查账号、密码和协调服务器地址",
                Register(_) => "注册失败，请检查邀请码、账号和服务器地址",
                SaveSettings(_) => "保存失败，请检查协调节点、代理和本地采集服务地址等配置",
                FetchClipboardPolicy => "读取剪贴板权限设置失败",
                SaveClipboardPolicy(_) => "保存剪贴板权限设置失败",
                SendWol(_) => "远程开机不可用，请检查对端 WOL 设置及网卡地址",
                DropFiles { .. } => "发送失败，请检查文件路径和目标设备",
                ConnectDevice { .. } => "连接失败，请检查目标设备、链路状态和本地采集服务",
                ClaimStreamPlan(..) => "获取原生串流会话计划失败",
                RenewStreamLease { .. } => "续租原生串流控制权失败",
                StopNativeStream(_) => "通知停止原生串流会话失败",
                FetchRemoteApps(_) => "读取远程应用列表失败",
                RemotePower { .. } => "执行远程电源操作失败",
                SendRemoteHotkey { .. } => "发送远程组合键失败",
                PushClipboard { .. } => "发送剪贴板文本失败",
                PullClipboard(_) => "拉取对方剪贴板失败",
                FetchPowerPolicy { .. } => "读取设备休眠设置失败",
                ApplyPowerPolicy { .. } => "保存设备休眠设置失败",
                SharedList { .. } => "读取远程共享盘失败",
                SharedMkdir { .. } => "创建共享盘文件夹失败",
                SharedDelete { .. } => "删除共享盘文件失败",
                SharedUpload { .. } => "上传到共享盘失败",
                SharedDownload { .. } => "从共享盘下载失败",
                DisconnectCapture => "断开当前远程控制失败",
                RepairIpv6 => "修复物理网卡 IPv6 失败",
                StreamWindow(_) => "控制原生串流窗口失败",
                ShutdownAll { .. } => "彻底退出 MoonDrop 失败",
                OpenPeerTerminal { .. } => "打开远程应急终端失败",
                TerminalWrite { .. } | SshWrite { .. } => "终端输入发送失败",
                TerminalPoll { .. } | SshPoll { .. } => "终端输出轮询中断",
                TerminalResize { .. } | SshResize { .. } => "同步终端窗口尺寸失败",
                TerminalClose { .. } | SshClose { .. } => "关闭终端会话失败",
                ListSshProfiles => "读取 SSH 配置文件列表失败",
                SaveSshProfile(_) => "保存 SSH 配置失败",
                DeleteSshProfile(_) => "删除 SSH 配置失败",
                SshConnect(_) | SshConnectRetrust(_) => "建立 SSH 连接失败",
                _ => "本机服务未能完成操作",
            };
            bail!("{error}（HTTP {}）", status.as_u16())
        }

        Ok(match cmd {
            FetchStatus => Reply::Status(res.json().await?),
            FetchDevices => Reply::Devices(res.json().await?),
            FetchTransfers => Reply::Transfers(res.json().await?),
            Login(_) | Register(_) => Reply::Authenticated(res.json().await?),
            Logout => Reply::LoggedOut,
            ProbeDevice(id) => Reply::Probed(id, res.json().await?),
            FetchRemoteApps(id) => Reply::RemoteApps(id, res.json().await?),
            ConnectDevice {
                generation,
                device_id,
                mode,
                ..
            } => Reply::Connected(generation, device_id, mode, res.json().await?),
            ClaimStreamPlan(generation, _) => {
                Reply::StreamPlan(generation, Some(Box::new(res.json().await?)))
            }
            RenewStreamLease {
                session_id,
                first_frame_confirmed,
            } => Reply::StreamLeaseRenewed {
                session_id,
                first_frame_confirmed,
            },
            StopNativeStream(_) => Reply::NativeStreamStopped,
            RemotePower { action, .. } => Reply::Done(match action {
                RemotePowerAction::LockScreen => "已锁定对方屏幕",
                RemotePowerAction::Restart => "已发送普通重启指令（约 3 秒后重启）",
                RemotePowerAction::ForceRestart => "已发送强制重启指令（立即强制重启）",
                RemotePowerAction::Shutdown => "已发送普通关机指令（约 3 秒后关机）",
                RemotePowerAction::ForceShutdown => "已发送强制关机指令（立即强制关机）",
            }),
            SendRemoteHotkey { combo, .. } => Reply::Done(match combo {
                RemoteHotkeyCombo::CtrlAltDel => "已发送 Ctrl+Alt+Del 到远程主机",
                RemoteHotkeyCombo::CtrlShiftEsc => "已发送任务管理器快捷键 (Ctrl+Shift+Esc)",
                RemoteHotkeyCombo::WinL => "已发送锁屏快捷键 (Win+L)",
                RemoteHotkeyCombo::WinD => "已发送显示桌面快捷键 (Win+D)",
                RemoteHotkeyCombo::WinE => "已发送文件资源管理器快捷键 (Win+E)",
                RemoteHotkeyCombo::WinR => "已发送运行窗口快捷键 (Win+R)",
                RemoteHotkeyCombo::WinTab => "已发送任务视图快捷键 (Win+Tab)",
                RemoteHotkeyCombo::AltTab => "已发送切换窗口快捷键 (Alt+Tab)",
                RemoteHotkeyCombo::AltF4 => "已发送关闭窗口快捷键 (Alt+F4)",
                RemoteHotkeyCombo::WinShiftS => "已发送区域截图快捷键 (Win+Shift+S)",
                RemoteHotkeyCombo::WinX => "已发送快捷菜单快捷键 (Win+X)",
                RemoteHotkeyCombo::PrintScreen => "已发送截屏键 (PrtSc)",
            }),
            PushClipboard { .. } => Reply::Done("已同步本机剪贴板到对方设备"),
            PullClipboard(_) => {
                Reply::ClipboardPulled(res.json::<ClipboardTextPayload>().await?.text)
            }
            FetchPowerPolicy { device_id } => {
                Reply::PowerPolicyLoaded(device_id, res.json().await?)
            }
            ApplyPowerPolicy { device_id, .. } => {
                Reply::PowerPolicySaved(device_id, res.json().await?)
            }
            SharedList { device_id, .. } => Reply::SharedListed(device_id, res.json().await?),
            SharedMkdir { device_id, .. } => Reply::SharedMutated(device_id, "已创建共享盘文件夹"),
            SharedDelete { device_id, .. } => Reply::SharedMutated(device_id, "已从共享盘删除"),
            SharedUpload { .. } | SharedDownload { .. } => {
                Reply::SharedTransferStarted(res.json().await?)
            }
            DropFiles { .. } => Reply::Accepted(res.json().await?),
            SaveSettings(_) => Reply::Saved,
            FetchClipboardPolicy => Reply::ClipboardPolicy(res.json().await?),
            SaveClipboardPolicy(policy) => Reply::ClipboardPolicySaved(policy),
            RotateCert => Reply::Rotated(res.json::<Certificate>().await?.cert_sha256),
            SendWol(_) => Reply::Done("已发送远程开机请求"),
            RevokeDevice(_) => Reply::Done("已解绑设备"),
            CancelTransfer(_) | CancelAllTransfers => Reply::Done("已请求取消传输"),
            DisconnectCapture => Reply::LocalControlDisconnected,
            RepairIpv6 => Reply::Ipv6Repaired(res.json().await?),
            StreamWindow(_) => Reply::StreamWindow(res.json().await?),
            ShutdownAll { .. } => Reply::ShutdownComplete,
            OpenPeerTerminal { .. } => Reply::PeerTerminalOpened(res.json().await?),
            TerminalWrite { session_id, .. } | TerminalPoll { session_id, .. } => {
                Reply::TerminalIo {
                    session_id,
                    ssh: false,
                    io: res.json().await?,
                }
            }
            TerminalResize { .. } | SshResize { .. } => Reply::TerminalResized,
            TerminalClose { session_id } => Reply::TerminalClosed {
                session_id,
                ssh: false,
            },
            ListSshProfiles => Reply::SshProfiles(res.json().await?),
            SaveSshProfile(_) => Reply::SshProfileSaved(res.json().await?),
            DeleteSshProfile(id) => Reply::SshProfileDeleted(id),
            SshConnect(_) | SshConnectRetrust(_) => {
                Reply::SshConnect(SshConnectOutcome::Connected(res.json().await?))
            }
            SshWrite { session_id, .. } | SshPoll { session_id, .. } => Reply::TerminalIo {
                session_id,
                ssh: true,
                io: res.json().await?,
            },
            SshClose { session_id } => Reply::TerminalClosed {
                session_id,
                ssh: true,
            },
        })
    }

    pub async fn events(&self) -> Result<Events> {
        let req = self
            .http
            .get(self.base.join("events")?)
            .query(&[("token", &self.token)])
            .send();
        let response = timeout(Duration::from_secs(6), req)
            .await?
            .map_err(|e| e.without_url())?;
        if response.status() == StatusCode::UNAUTHORIZED {
            return Err(RefreshIpc.into());
        }
        ensure!(response.status() == StatusCode::OK, "无法订阅本机服务事件");
        let bytes = response
            .bytes_stream()
            .map_err(|e| std::io::Error::other(e.without_url()));
        Ok(Events {
            reader: Box::new(BufReader::new(StreamReader::new(bytes))),
            line: String::new(),
            data: String::new(),
        })
    }
}

pub struct Events {
    reader: Box<dyn tokio::io::AsyncBufRead + Unpin + Send>,
    line: String,
    data: String,
}

impl Events {
    pub async fn next_event(&mut self) -> Result<IpcEvent> {
        loop {
            self.line.clear();
            let n = timeout(
                Duration::from_secs(45),
                self.reader.read_line(&mut self.line),
            )
            .await??;
            ensure!(n > 0, "事件流已断开");
            let line = self.line.trim_end_matches(['\r', '\n']);
            if line.is_empty() && !self.data.is_empty() {
                let event = serde_json::from_str(&self.data);
                self.data.clear();
                return Ok(event?);
            }
            if let Some(value) = line.strip_prefix("data:") {
                self.data.push_str(value.strip_prefix(' ').unwrap_or(value));
                self.data.push('\n');
            }
        }
    }
}

pub enum Update {
    BridgeConnected {
        addr: String,
        token: String,
    },
    Response(Reply),
    Event(Box<IpcEvent>),
    Disconnected {
        reason: String,
        service_stopped: bool,
    },
    StreamLeaseError {
        session_id: String,
        reason: String,
    },
    Error {
        reason: String,
        settings: bool,
        auth: bool,
        terminal_poll: Option<(String, bool)>,
        terminal_open: Option<bool>,
    },
}

/// Sends a short-timeout (`<= 500ms`) synchronous `POST /v1/stream/stop` over loopback HTTP/1.1
/// so `moondrop-daemon` immediately releases its bandwidth throttle lease and clears
/// `native_stream_active` even during UI close, tray exit, `Drop`, or logout (`N2-10`).
pub fn notify_stream_stopped_blocking(addr: &str, token: &str, session_id: Option<String>) -> bool {
    if token.trim().is_empty() {
        return false;
    }
    let Ok(sock) = addr.trim().parse::<SocketAddr>() else {
        return false;
    };
    if !sock.ip().is_loopback() {
        return false;
    }
    let Ok(mut stream) = TcpStream::connect_timeout(&sock, Duration::from_millis(250)) else {
        return false;
    };
    let _ = stream.set_write_timeout(Some(Duration::from_millis(250)));
    let _ = stream.set_read_timeout(Some(Duration::from_millis(250)));
    let Ok(body) = serde_json::to_string(&StreamStopRequest { session_id }) else {
        return false;
    };
    let req = format!(
        "POST /v1/stream/stop HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()
    );
    if stream.write_all(req.as_bytes()).is_err() {
        return false;
    }
    let _ = stream.flush();
    let mut buf = [0u8; 128];
    match stream.read(&mut buf) {
        Ok(n) if n > 0 => {
            let head = String::from_utf8_lossy(&buf[..n]);
            head.starts_with("HTTP/1.1 2") || head.starts_with("HTTP/1.0 2")
        }
        _ => false,
    }
}

struct LocalSshPeerState {
    devices: Vec<DeviceSummary>,
    local_lan_addrs: Vec<String>,
    allow_ssh_client: bool,
}

impl Default for LocalSshPeerState {
    fn default() -> Self {
        Self {
            devices: Vec::new(),
            local_lan_addrs: Vec::new(),
            allow_ssh_client: true,
        }
    }
}

pub struct Bridge {
    normal: Outbox,
    urgent: Outbox,
    snapshots: Outbox,
    terminal_poll: Outbox,
    ssh_normal: Outbox,
    ssh_urgent: Outbox,
    ssh_poll: Outbox,
    endpoint: Arc<Mutex<Option<(String, String)>>>,
    shutdown: CancellationToken,
    rx: mpsc::Receiver<Update>,
}

struct Outbox {
    tx: mpsc::Sender<Command>,
    wake: Arc<Notify>,
}

struct Inbox {
    rx: mpsc::Receiver<Command>,
    wake: Arc<Notify>,
}

fn mailbox() -> (Outbox, Inbox) {
    let (tx, rx) = mpsc::channel();
    let wake = Arc::new(Notify::new());
    (
        Outbox {
            tx,
            wake: wake.clone(),
        },
        Inbox { rx, wake },
    )
}

impl Drop for Bridge {
    fn drop(&mut self) {
        self.shutdown.cancel();
    }
}

impl Bridge {
    pub fn start(ctx: egui::Context) -> Result<Self> {
        let (normal, commands) = mailbox();
        let (urgent, interrupts) = mailbox();
        let (snapshots, snapshot_commands) = mailbox();
        let (terminal_poll, polls) = mailbox();
        let (ssh_normal, ssh_commands) = mailbox();
        let (ssh_urgent, ssh_interrupts) = mailbox();
        let (ssh_poll, ssh_polls) = mailbox();
        let (sender, rx) = mpsc::channel();
        let endpoint = Arc::new(Mutex::new(None));
        let endpoint_bg = Arc::clone(&endpoint);
        let shutdown = CancellationToken::new();
        let shutdown_bg = shutdown.clone();
        let local_ssh = Arc::new(LocalSshManager::new());
        let peer_state = Arc::new(RwLock::new(LocalSshPeerState::default()));
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        std::thread::Builder::new()
            .name("moondrop-ipc".into())
            .spawn(move || {
                let emit = |event: Update| {
                    match &event {
                        Update::BridgeConnected { addr, token } => {
                            *endpoint_bg.lock().unwrap() = Some((addr.clone(), token.clone()));
                        }
                        Update::Disconnected { .. } => {
                            *endpoint_bg.lock().unwrap() = None;
                        }
                        Update::Response(Reply::Status(st)) => {
                            if let Ok(mut guard) = peer_state.write() {
                                guard.local_lan_addrs = st.local_lan_addrs.clone();
                                guard.allow_ssh_client = st.settings.terminal.allow_ssh_client;
                            }
                        }
                        Update::Response(Reply::Devices(devs)) => {
                            if let Ok(mut guard) = peer_state.write() {
                                guard.devices = devs.clone();
                            }
                        }
                        Update::Event(ev) => {
                            if let IpcEvent::DevicesUpdated(devs) = ev.as_ref() {
                                if let Ok(mut guard) = peer_state.write() {
                                    guard.devices = devs.clone();
                                }
                            }
                        }
                        _ => {}
                    }
                    let _ = sender.send(event);
                    ctx.request_repaint_of(egui::ViewportId::ROOT);
                };
                rt.block_on(async {
                    tokio::join!(
                        bridge_loop(
                            [commands, interrupts, polls, snapshot_commands],
                            &local_ssh,
                            &shutdown_bg,
                            &emit,
                            ipc_directory
                        ),
                        ssh_bridge_loop(
                            ssh_commands,
                            ssh_interrupts,
                            ssh_polls,
                            &local_ssh,
                            &peer_state,
                            &shutdown_bg,
                            &emit,
                        ),
                    );
                    local_ssh.close_all().await;
                });
            })?;
        Ok(Self {
            normal,
            urgent,
            snapshots,
            terminal_poll,
            ssh_normal,
            ssh_urgent,
            ssh_poll,
            endpoint,
            shutdown,
            rx,
        })
    }

    pub(crate) fn endpoint(&self) -> Option<(String, String)> {
        self.endpoint.lock().unwrap().clone()
    }

    pub fn send(&self, cmd: Command) {
        // Mode B SSH executes directly inside the interactive user `moondrop-ui` process (`N1-02`).
        let queue = match &cmd {
            Command::ListSshProfiles
            | Command::SaveSshProfile(_)
            | Command::DeleteSshProfile(_)
            | Command::SshConnect(_)
            | Command::SshConnectRetrust(_) => &self.ssh_normal,
            Command::SshWrite { .. } | Command::SshResize { .. } | Command::SshClose { .. } => {
                &self.ssh_urgent
            }
            Command::SshPoll { .. } => &self.ssh_poll,
            Command::TerminalPoll { .. } => &self.terminal_poll,
            // One FIFO for lease release and its snapshots, including refreshes from SSE.
            // Keep both long-running connects and urgent input on independent queues.
            Command::StopNativeStream(_) | Command::FetchStatus | Command::FetchDevices => {
                &self.snapshots
            }
            Command::CancelTransfer(_)
            | Command::CancelAllTransfers
            | Command::StreamWindow(_)
            | Command::ClaimStreamPlan(..)
            | Command::RenewStreamLease { .. }
            | Command::ShutdownAll { .. }
            | Command::TerminalWrite { .. }
            | Command::TerminalResize { .. }
            | Command::TerminalClose { .. } => &self.urgent,
            _ => &self.normal,
        };
        let _ = queue.tx.send(cmd);
        queue.wake.notify_one();
    }

    pub fn receive(&self) -> Option<Update> {
        self.rx.try_recv().ok()
    }
}

fn launch_daemon() -> Result<()> {
    let exe = std::env::current_exe()?;
    let file = if exe
        .file_stem()
        .and_then(|s| s.to_str())
        .is_some_and(|s| s.eq_ignore_ascii_case("moondrop-ui"))
    {
        let sibling = exe.with_file_name("moondrop-daemon.exe");
        if sibling.is_file() {
            sibling
        } else {
            exe
        }
    } else {
        exe
    };
    ensure!(file.is_file(), "找不到 MoonDrop 主程序文件");
    let mut cmd = std::process::Command::new(file);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(windows::Win32::System::Threading::CREATE_NO_WINDOW.0);
    }
    let mut child = cmd.args(["run", "--console"]).spawn()?;
    tracing::info!(pid = child.id(), "已启动 MoonDrop 本机后台守护");
    std::thread::spawn(move || {
        let _ = child.wait();
    });
    Ok(())
}

fn should_allow_console_fallback(service_installed: bool) -> bool {
    !service_installed
}

fn ipc_directory(service_installed: bool) -> PathBuf {
    let base = dirs::data_local_dir().unwrap_or_default().join("MoonDrop");
    if service_installed {
        std::env::var_os("PROGRAMDATA")
            .map(|p| PathBuf::from(p).join("MoonDrop"))
            .unwrap_or(base)
    } else {
        DaemonConfig::load(base.join("daemon.toml"))
            .map(|c| PathBuf::from(c.data_dir))
            .unwrap_or(base)
    }
}

async fn bridge_loop(
    queues: [Inbox; 4],
    local_ssh: &LocalSshManager,
    shutdown: &CancellationToken,
    emit: &(impl Fn(Update) + Sync),
    directory: impl Fn(bool) -> PathBuf,
) {
    const BACKOFF_MS: [u64; 4] = [400, 800, 1500, 3000];
    let mut first = true;
    let mut backoff_idx = 0usize;
    let mut was_connected = false;
    let mut last_disconnect: Option<(String, bool)> = None;
    loop {
        if shutdown.is_cancelled() {
            break;
        }
        #[cfg(windows)]
        let svc_state = crate::win32_overlay::service_install_state();
        #[cfg(windows)]
        let service_installed = crate::win32_overlay::daemon_service_installed();
        #[cfg(not(windows))]
        let service_installed = false;

        let dir = directory(service_installed);
        let client = IpcClient::discover(&dir).await;
        if client.is_err() && first && should_allow_console_fallback(service_installed) {
            if let Err(e) = launch_daemon() {
                emit(Update::Disconnected {
                    reason: e.to_string(),
                    service_stopped: false,
                })
            }
        }
        first = false;
        let result = match client {
            Ok(client) => {
                session(&client, &queues, local_ssh, shutdown, emit, || {
                    backoff_idx = 0;
                    was_connected = true;
                    last_disconnect = None;
                })
                .await
            }
            Err(e) => Err(e),
        };
        let Err(e) = result else { break };
        if shutdown.is_cancelled() {
            break;
        }
        #[cfg(windows)]
        let (reason, service_stopped) = if service_installed {
            match svc_state {
                crate::win32_overlay::ServiceInstallState::Stopped => (
                    "本机 MoonDrop 系统服务已停止（已阻止回落普通用户态，避免组网与代理旁路失效）"
                        .to_owned(),
                    true,
                ),
                crate::win32_overlay::ServiceInstallState::Running => {
                    ("正在等待本机 MoonDrop 系统服务就绪…".to_owned(), false)
                }
                _ => (e.to_string(), false),
            }
        } else {
            (e.to_string(), false)
        };
        #[cfg(not(windows))]
        let (reason, service_stopped) = (e.to_string(), false);

        let reason = if e.is::<RefreshIpc>() {
            String::new()
        } else {
            reason
        };
        let key = (reason.clone(), service_stopped);
        if was_connected || last_disconnect.as_ref() != Some(&key) {
            last_disconnect = Some(key);
            was_connected = false;
            emit(Update::Disconnected {
                reason,
                service_stopped,
            });
        }
        for queue in &queues {
            loop {
                match queue.rx.try_recv() {
                    Ok(cmd) => emit(failed(&cmd, anyhow!("服务已断开，请稍后重试"))),
                    Err(mpsc::TryRecvError::Empty) => break,
                    Err(mpsc::TryRecvError::Disconnected) => return,
                }
            }
        }
        let delay = BACKOFF_MS[backoff_idx.min(BACKOFF_MS.len() - 1)];
        backoff_idx = (backoff_idx + 1).min(BACKOFF_MS.len() - 1);
        tokio::select! {
            _ = shutdown.cancelled() => break,
            _ = sleep(Duration::from_millis(delay)) => {}
        }
    }
}

fn failed(cmd: &Command, err: anyhow::Error) -> Update {
    if let Command::RenewStreamLease { session_id, .. } = cmd {
        return Update::StreamLeaseError {
            session_id: session_id.clone(),
            reason: err.to_string(),
        };
    }
    let terminal_poll = match cmd {
        Command::TerminalPoll { session_id, .. } => Some((session_id.clone(), false)),
        Command::SshPoll { session_id, .. } => Some((session_id.clone(), true)),
        _ => None,
    };
    let terminal_open = match cmd {
        Command::OpenPeerTerminal { .. } => Some(false),
        Command::SshConnect(_) | Command::SshConnectRetrust(_) => Some(true),
        _ => None,
    };
    Update::Error {
        reason: err.to_string(),
        settings: matches!(
            cmd,
            Command::SaveSettings(_) | Command::SaveClipboardPolicy(_)
        ),
        auth: matches!(cmd, Command::Login(_) | Command::Register(_)),
        terminal_poll,
        terminal_open,
    }
}

async fn ssh_bridge_loop(
    normal: Inbox,
    urgent: Inbox,
    polls: Inbox,
    local_ssh: &LocalSshManager,
    peer_state: &RwLock<LocalSshPeerState>,
    shutdown: &CancellationToken,
    emit: &(impl Fn(Update) + Sync),
) {
    tokio::join!(
        process_ssh(&normal, local_ssh, peer_state, shutdown, emit),
        process_ssh(&urgent, local_ssh, peer_state, shutdown, emit),
        process_ssh(&polls, local_ssh, peer_state, shutdown, emit),
    );
}

async fn process_ssh(
    inbox: &Inbox,
    local_ssh: &LocalSshManager,
    peer_state: &RwLock<LocalSshPeerState>,
    shutdown: &CancellationToken,
    emit: &(impl Fn(Update) + Sync),
) {
    loop {
        if shutdown.is_cancelled() {
            return;
        }
        let cmd = match inbox.rx.try_recv() {
            Ok(cmd) => cmd,
            Err(mpsc::TryRecvError::Disconnected) => return,
            Err(mpsc::TryRecvError::Empty) => {
                tokio::select! {
                    _ = shutdown.cancelled() => return,
                    _ = inbox.wake.notified() => continue,
                }
            }
        };
        let terminal_poll = match &cmd {
            Command::SshPoll { session_id, .. } => Some((session_id.clone(), true)),
            _ => None,
        };
        let terminal_open = match &cmd {
            Command::SshConnect(_) | Command::SshConnectRetrust(_) => Some(true),
            _ => None,
        };
        let result = execute_local_ssh(cmd, local_ssh, peer_state).await;
        match result {
            Ok(reply) => emit(Update::Response(reply)),
            Err(err) => emit(Update::Error {
                reason: err.to_string(),
                settings: false,
                auth: false,
                terminal_poll,
                terminal_open,
            }),
        }
    }
}

async fn execute_local_ssh(
    cmd: Command,
    local_ssh: &LocalSshManager,
    peer_state: &RwLock<LocalSshPeerState>,
) -> Result<Reply> {
    match cmd {
        Command::ListSshProfiles => Ok(Reply::SshProfiles(local_ssh.list_profiles()?)),
        Command::SaveSshProfile(req) => Ok(Reply::SshProfileSaved(local_ssh.save_profile(req)?)),
        Command::DeleteSshProfile(id) => {
            local_ssh.delete_profile(&id)?;
            Ok(Reply::SshProfileDeleted(id))
        }
        Command::SshConnect(req) => {
            let (devices, local_lan, allow_ssh) = {
                let guard = peer_state.read().unwrap();
                (
                    guard.devices.clone(),
                    guard.local_lan_addrs.clone(),
                    guard.allow_ssh_client,
                )
            };
            let outcome = local_ssh
                .connect(*req, false, &devices, &local_lan, allow_ssh)
                .await?;
            Ok(Reply::SshConnect(outcome))
        }
        Command::SshConnectRetrust(req) => {
            let (devices, local_lan, allow_ssh) = {
                let guard = peer_state.read().unwrap();
                (
                    guard.devices.clone(),
                    guard.local_lan_addrs.clone(),
                    guard.allow_ssh_client,
                )
            };
            let outcome = local_ssh
                .connect(*req, true, &devices, &local_lan, allow_ssh)
                .await?;
            Ok(Reply::SshConnect(outcome))
        }
        Command::SshWrite { session_id, req } => {
            let io = local_ssh.write(&session_id, req).await?;
            Ok(Reply::TerminalIo {
                session_id,
                ssh: true,
                io,
            })
        }
        Command::SshPoll {
            session_id,
            wait_ms,
        } => {
            let io = local_ssh.poll(&session_id, wait_ms).await?;
            Ok(Reply::TerminalIo {
                session_id,
                ssh: true,
                io,
            })
        }
        Command::SshResize {
            session_id,
            cols,
            rows,
        } => {
            local_ssh
                .resize(&session_id, TerminalResizeRequest { cols, rows })
                .await?;
            Ok(Reply::TerminalResized)
        }
        Command::SshClose { session_id } => {
            local_ssh.close(&session_id).await?;
            Ok(Reply::TerminalClosed {
                session_id,
                ssh: true,
            })
        }
        _ => bail!("不支持的本地 SSH 命令"),
    }
}

async fn session(
    client: &IpcClient,
    [commands, interrupts, polls, snapshots]: &[Inbox; 4],
    local_ssh: &LocalSshManager,
    shutdown: &CancellationToken,
    emit: &(impl Fn(Update) + Sync),
    mut on_healthy: impl FnMut(),
) -> Result<()> {
    // Subscribe before snapshots. Keep reading SSE even during long capture pairing calls.
    let mut events = client.events().await?;
    emit(Update::BridgeConnected {
        addr: client.addr().to_owned(),
        token: client.token().to_owned(),
    });
    for cmd in [
        Command::FetchStatus,
        Command::FetchDevices,
        Command::FetchTransfers,
        Command::FetchClipboardPolicy,
    ] {
        emit(Update::Response(client.execute(cmd).await?));
    }
    on_healthy();
    let stream = async {
        loop {
            emit(Update::Event(Box::new(events.next_event().await?)))
        }
    };
    tokio::select! {
        _ = shutdown.cancelled() => Ok(()),
        r = stream => r,
        r = process(client, commands, local_ssh, emit) => r,
        r = process(client, interrupts, local_ssh, emit) => r,
        r = process(client, polls, local_ssh, emit) => r,
        r = process(client, snapshots, local_ssh, emit) => r,
    }
}

async fn process(
    client: &IpcClient,
    commands: &Inbox,
    local_ssh: &LocalSshManager,
    emit: &(impl Fn(Update) + Sync),
) -> Result<()> {
    loop {
        let cmd = match commands.rx.try_recv() {
            Ok(cmd) => cmd,
            Err(mpsc::TryRecvError::Disconnected) => return Ok(()),
            Err(mpsc::TryRecvError::Empty) => {
                commands.wake.notified().await;
                continue;
            }
        };
        let closes_ssh = matches!(cmd, Command::Logout | Command::ShutdownAll { .. });
        let lease_session = match &cmd {
            Command::RenewStreamLease { session_id, .. } => Some(session_id.clone()),
            _ => None,
        };
        let settings = matches!(
            cmd,
            Command::SaveSettings(_) | Command::SaveClipboardPolicy(_)
        );
        let auth = matches!(cmd, Command::Login(_) | Command::Register(_));
        let terminal_poll = match &cmd {
            Command::TerminalPoll { session_id, .. } => Some((session_id.clone(), false)),
            Command::SshPoll { session_id, .. } => Some((session_id.clone(), true)),
            _ => None,
        };
        let terminal_open = match &cmd {
            Command::OpenPeerTerminal { .. } => Some(false),
            Command::SshConnect(_) | Command::SshConnectRetrust(_) => Some(true),
            _ => None,
        };
        if closes_ssh {
            local_ssh.close_all().await;
        }
        match client.execute(cmd).await {
            // End this session so select! drops the old SSE and the other request
            // lanes. The bridge rediscovers ipc.json and replays only snapshots.
            Ok(reply @ (Reply::LoggedOut | Reply::Authenticated(_))) => {
                emit(Update::Response(reply));
                return Err(RefreshIpc.into());
            }
            Ok(reply) => emit(Update::Response(reply)),
            Err(err) if err.is::<RefreshIpc>() => return Err(err),
            Err(err) => {
                if let Some(session_id) = lease_session {
                    emit(Update::StreamLeaseError {
                        session_id,
                        reason: err.to_string(),
                    });
                } else {
                    emit(Update::Error {
                        reason: err.to_string(),
                        settings,
                        auth,
                        terminal_poll,
                        terminal_open,
                    });
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stream_stop_and_snapshots_share_one_fifo() {
        let (snapshots, inbox) = mailbox();
        let bridge = Bridge {
            normal: mailbox().0,
            urgent: mailbox().0,
            snapshots,
            terminal_poll: mailbox().0,
            ssh_normal: mailbox().0,
            ssh_urgent: mailbox().0,
            ssh_poll: mailbox().0,
            endpoint: Default::default(),
            shutdown: CancellationToken::new(),
            rx: mpsc::channel().1,
        };
        bridge.send(Command::StopNativeStream(Some("failed".into())));
        bridge.send(Command::FetchStatus);
        bridge.send(Command::FetchDevices);
        assert!(matches!(
            inbox.rx.try_recv(),
            Ok(Command::StopNativeStream(Some(id))) if id == "failed"
        ));
        assert!(matches!(inbox.rx.try_recv(), Ok(Command::FetchStatus)));
        assert!(matches!(inbox.rx.try_recv(), Ok(Command::FetchDevices)));
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn unauthorized_command_rediscovers_token_and_restarts_sse_without_replay() -> Result<()>
    {
        use axum::{
            extract::Query,
            response::{sse::Event, Sse},
            routing::{get, post},
            Json, Router,
        };
        use futures_util::{stream, StreamExt};
        use std::sync::atomic::{AtomicUsize, Ordering};

        let dir = tempfile::tempdir()?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        let path = dir.path().join("ipc.json");
        let publish = move |token: &str| {
            std::fs::write(
                &path,
                serde_json::to_vec(&IpcAuthFile {
                    port,
                    token: token.into(),
                })
                .unwrap(),
            )
            .unwrap();
        };
        publish("old");
        let stops = Arc::new(AtomicUsize::new(0));
        let calls = stops.clone();
        let status = crate::app::tests::test_state().status.unwrap();
        let app = Router::new()
            .route("/v1/status", get(move || async move { Json(status) }))
            .route("/v1/devices", get(|| async { "[]" }))
            .route("/v1/transfers", get(|| async { "[]" }))
            .route(
                "/v1/settings/clipboard",
                get(|| async { Json(ClipboardPolicyDto::default()) }),
            )
            .route(
                "/v1/events",
                get(
                    |Query(q): Query<std::collections::HashMap<String, String>>| async move {
                        let event = (q["token"] == "new").then(|| {
                            Ok::<_, std::convert::Infallible>(
                                Event::default().json_data(IpcEvent::StatusUpdated).unwrap(),
                            )
                        });
                        Sse::new(stream::iter(event).chain(stream::pending()))
                    },
                ),
            )
            .route(
                "/v1/stream/stop",
                post(move || async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    publish("new");
                    StatusCode::UNAUTHORIZED
                }),
            );
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let (_normal, normal) = mailbox();
        let (tx, snapshots) = mailbox();
        let (_urgent, interrupts) = mailbox();
        let (_poll, polls) = mailbox();
        tx.tx
            .send(Command::StopNativeStream(Some("old-session".into())))
            .unwrap();
        let shutdown = CancellationToken::new();
        let tokens = Mutex::new(Vec::new());
        let emit = |update| match update {
            Update::BridgeConnected { token, .. } => tokens.lock().unwrap().push(token),
            Update::Event(event) if matches!(*event, IpcEvent::StatusUpdated) => shutdown.cancel(),
            _ => {}
        };
        timeout(
            Duration::from_secs(8),
            bridge_loop(
                [normal, interrupts, polls, snapshots],
                &LocalSshManager::new(),
                &shutdown,
                &emit,
                |_| dir.path().to_owned(),
            ),
        )
        .await?;
        server.abort();
        assert!(shutdown.is_cancelled());
        assert_eq!(*tokens.lock().unwrap(), ["old", "new"]);
        assert_eq!(stops.load(Ordering::SeqCst), 1);
        Ok(())
    }

    #[test]
    fn installed_windows_service_never_falls_back_to_console_daemon() {
        assert!(!should_allow_console_fallback(true));
        assert!(should_allow_console_fallback(false));
    }

    #[test]
    fn discovery_prefers_programdata_over_localappdata_default() {
        if let (Some(local), Some(prog)) = (
            std::env::var_os("LOCALAPPDATA"),
            std::env::var_os("PROGRAMDATA"),
        ) {
            let local_dir = PathBuf::from(local).join("MoonDrop");
            let paths = discovery_paths(&local_dir);
            assert_eq!(paths[0], PathBuf::from(&prog).join("MoonDrop/ipc.json"));
            assert_eq!(paths[1], local_dir.join("ipc.json"));

            let custom = PathBuf::from(r"C:\Temp\MoonDropTestCustom");
            let custom_paths = discovery_paths(&custom);
            assert_eq!(custom_paths[0], custom.join("ipc.json"));
        }
    }

    #[test]
    fn notify_stream_stopped_blocking_sends_authenticated_loopback_post() {
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let server = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut buf = [0u8; 512];
            let n = sock.read(&mut buf).unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).into_owned();
            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .unwrap();
            req
        });
        assert!(notify_stream_stopped_blocking(
            &addr,
            "secret-ipc-tok",
            Some("old-id".into())
        ));
        let captured = server.join().unwrap();
        assert!(captured.starts_with("POST /v1/stream/stop HTTP/1.1\r\n"));
        assert!(captured.contains("Authorization: Bearer secret-ipc-tok\r\n"));
        assert!(captured.ends_with(r#"{"session_id":"old-id"}"#));
        // Reject non-loopback or empty token without connecting.
        assert!(!notify_stream_stopped_blocking(
            "192.0.2.1:29877",
            "tok",
            None
        ));
        assert!(!notify_stream_stopped_blocking(&addr, "", None));
    }

    #[tokio::test]
    async fn stream_lease_and_clipboard_policy_wire_round_trip() -> Result<()> {
        use axum::{
            routing::{get, post},
            Json, Router,
        };
        let dir = tempfile::tempdir()?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        std::fs::write(
            dir.path().join("ipc.json"),
            serde_json::to_vec(&IpcAuthFile {
                port,
                token: "tok-wire".into(),
            })?,
        )?;

        let lease_log = Arc::new(Mutex::new(Vec::<StreamLeaseRequest>::new()));
        let lease_log_srv = Arc::clone(&lease_log);
        let clip_state = Arc::new(Mutex::new(ClipboardPolicyDto::default()));
        let clip_get = Arc::clone(&clip_state);
        let clip_put = Arc::clone(&clip_state);
        let status = crate::app::tests::test_state().status.unwrap();

        let app = Router::new()
            .route("/v1/status", get(move || async move { Json(status) }))
            .route(
                "/v1/stream/lease",
                post(move |Json(req): Json<StreamLeaseRequest>| {
                    let log = Arc::clone(&lease_log_srv);
                    async move {
                        if req.session_id != "sess-active" {
                            return (
                                StatusCode::CONFLICT,
                                Json(serde_json::json!({"error": "串流会话已失效"})),
                            );
                        }
                        log.lock().unwrap().push(req);
                        (StatusCode::NO_CONTENT, Json(serde_json::json!({})))
                    }
                }),
            )
            .route(
                "/v1/settings/clipboard",
                get(move || {
                    let state = Arc::clone(&clip_get);
                    async move { Json(*state.lock().unwrap()) }
                })
                .put(move |Json(policy): Json<ClipboardPolicyDto>| {
                    let state = Arc::clone(&clip_put);
                    async move {
                        *state.lock().unwrap() = policy;
                        StatusCode::NO_CONTENT
                    }
                }),
            );
        let srv = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let client = IpcClient::discover(dir.path()).await?;

        // WA-09 stream lease wire payloads
        client.renew_stream_lease("sess-active", true).await?;
        client.renew_stream_lease("sess-active", false).await?;
        assert!(client
            .renew_stream_lease("sess-stale", false)
            .await
            .is_err());
        assert_eq!(
            *lease_log.lock().unwrap(),
            vec![
                StreamLeaseRequest {
                    session_id: "sess-active".into(),
                    first_frame_confirmed: true,
                },
                StreamLeaseRequest {
                    session_id: "sess-active".into(),
                    first_frame_confirmed: false,
                },
            ]
        );

        // WA-01 clipboard policy GET / PUT round-trip
        assert_eq!(
            client.clipboard_policy().await?,
            ClipboardPolicyDto {
                allow_clipboard_read: false,
                allow_clipboard_write: false,
            }
        );
        let updated = ClipboardPolicyDto {
            allow_clipboard_read: true,
            allow_clipboard_write: false,
        };
        client.save_clipboard_policy(updated).await?;
        assert_eq!(client.clipboard_policy().await?, updated);

        srv.abort();
        Ok(())
    }
}
