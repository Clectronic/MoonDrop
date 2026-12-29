//! Dual-mode emergency terminal & SSH session manager (`moondrop-terminal`).
//!
//! - **Mode A (Peer Emergency Terminal)**:
//!   - Host side: single-use challenge + RFC 5705/8446 TLS 1.3 exporter binding, Ed25519
//!     `moondrop-terminal-v1` ticket verification (`verify_terminal_ticket`, <=60s TTL,
//!     `jti` replay protection, `revocation_gen` enforcement, NEVER accepts transfer/HMAC
//!     tickets), strictly non-elevated Windows ConPTY (`powershell.exe -NoLogo -NoProfile`
//!     or `cmd.exe /D`) with Job Object kill-on-close teardown.
//!   - Session 0 delegation (`T-01`): when running in Windows Service Session 0, launches the
//!     interactive non-elevated user agent (`--terminal-agent`) in the active console session
//!     via `WTSQueryUserToken` (NEVER elevating or falling back to SYSTEM, keeping
//!     `AgentUser::verify()` intact) bridged over a PID-verified duplex named pipe.
//!   - Backpressure & 3-phase exit/drain/reclaim (`T-02`, `T-03`, `T-04`): byte-bounded
//!     `ConPtyInput::write_async` stdin (1 MiB, 10s stall timeout), byte-bounded async
//!     output queues (1 MiB, 10s stall timeout, ZERO silent byte drops), and 3-phase
//!     exit/drain/reclaim so trailing output & exact exit codes are never lost.
//!   - Client side (`T-09`): prefers official framed bidirectional QUIC (`moondrop-terminal-v1`
//!     ALPN + `moondrop_terminal::protocol::{Codec, TerminalFrame}`), with pinned TLS 1.3
//!     HTTP/2 fallback when UDP is blocked.
//! - **Mode B (Local SSH Client)** (`T-03`, `T-04`, `T-06`, `T-07`):
//!   - Direct `moondrop_terminal::ssh` client with IPv6 -> LAN -> Mesh TCP racing,
//!     DPAPI-protected `CredentialStore` & `HostKeys`, raw byte stream forwarding via
//!     `session.recv_raw()` (NEVER appending `take_dirty()` screen snapshots), and proper
//!     `EOF -> ExitStatus -> Closed` lifecycle ordering.

use crate::{
    host_probe, now,
    quic_transport::QuicFramedTerminalClient,
    state::{atomic_write, ring_provider, wipe_opt_string, wipe_string, Shared},
    transfer_client::probe_device_routes,
};
use anyhow::{anyhow, bail, ensure, Result};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use moondrop_core::{
    crypto::{verify_terminal_ticket, PinnedCertVerifier},
    protocol::{SessionState, SshConnectRequest, SshProfileDto, TerminalShellKind},
};
use moondrop_terminal::{
    protocol::{
        GridSize, DATA_LIMIT, IDLE, MAX_DURATION, MAX_SESSIONS_PER_TARGET, QUEUE_LIMIT, WRITE_STALL,
    },
    ssh::{self, Auth, HostKeys, Presented, RawEvent, SshOptions},
    ticket::{Challenge, Shell},
    vt::VtTerminal,
};
use rand::{rngs::OsRng, RngCore};
use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::{mpsc, oneshot, watch, Notify, OwnedSemaphorePermit, Semaphore},
};
use tokio_rustls::{
    client::TlsStream,
    rustls::{
        self,
        pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer, ServerName},
        ProtocolVersion,
    },
    TlsConnector,
};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

#[cfg(windows)]
#[doc(hidden)]
pub use crate::desktop_win::{
    accept_verified_terminal_agent_pipe, create_terminal_agent_pipe_server, current_user_sid,
    TERM_AGENT_CHANNEL_ENV,
};

pub const TLS_EXPORTER_LABEL: &[u8] = b"EXPORTER-moondrop-terminal-v1";
const CHALLENGE_TTL_SECS: i64 = 30;
const MAX_PENDING_CHALLENGES: usize = 256;
const MAX_PENDING_CHALLENGES_PER_CONN: usize = 4;
const MAX_PENDING_CHALLENGES_PER_SOURCE: usize = 16;
const MAX_POLL_WAIT_MS: u64 = 2000;
const MAX_HTTP_HEADER_BYTES: usize = 32 * 1024;
const MAX_HTTP_BODY_BYTES: usize = 1024 * 1024;
/// Retention TTL for exited sessions awaiting final consumer drain before reclamation (`T-04`).
const EXIT_RETAIN_TTL: Duration = Duration::from_secs(30);
/// Bounded wait after SSH `Eof` or `Exit` for final `Closed` / `ExitStatus` arrival (`T-06`).
const SSH_EOF_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);

/// Per-connection TLS 1.3 metadata injected directly from the authenticated TLS 1.3 or QUIC
/// transport. Never derived from peer payloads.
#[derive(Clone, Debug)]
pub struct PeerTlsBinding {
    pub conn_id: Uuid,
    pub peer_ip: IpAddr,
    pub is_tls13: bool,
    pub exporter: [u8; 32],
    pub client_cert_sha256: Option<String>,
}

/// Client mTLS + Ed25519 identity used to cryptographically bind terminal open handshakes
/// to the source device's coord-registered certificate and TLS 1.3 exporter (`N1-06`).
#[derive(Clone)]
pub struct TerminalClientIdentity {
    pub cert_pem: String,
    pub key_pem: String,
    pub cert_sha256: String,
    pub proof_signing_key: SigningKey,
}

impl TerminalClientIdentity {
    pub fn from_state(state: &Shared) -> Self {
        let (cert_pem, key_pem) = state.peer_client_tls_identity();
        Self {
            cert_pem,
            key_pem,
            cert_sha256: state.fingerprint(),
            proof_signing_key: state.terminal_proof_signing_key(),
        }
    }
}

impl Drop for TerminalClientIdentity {
    fn drop(&mut self) {
        wipe_string(&mut self.key_pem);
    }
}

impl std::fmt::Debug for TerminalClientIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TerminalClientIdentity")
            .field("cert_sha256", &self.cert_sha256)
            .field("key_pem", &"<redacted>")
            .finish()
    }
}

/// Stack-local single-use terminal challenge for QUIC streams (`N1-04`), never touching
/// the global HTTPS `pending_challenges` map.
pub struct LocalChallenge {
    pub(crate) challenge_id: String,
    pub(crate) conn_id: Uuid,
    pub(crate) exporter: [u8; 32],
    pub(crate) nonce: [u8; 32],
    pub(crate) nonce_b64: String,
    pub(crate) tls_binding_b64: String,
    pub(crate) expires_at: i64,
}

/// Wire response for `POST /p2p/v1/terminal/challenge` and QUIC `Kind::Challenge`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PeerTerminalChallengeResponse {
    pub challenge_id: String,
    pub nonce_b64: String,
    pub tls_binding_b64: String,
    pub expires_at: i64,
}

/// Wire request for `POST /p2p/v1/terminal/open` and QUIC `Kind::Open`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PeerTerminalOpenRequest {
    pub ticket: String,
    pub challenge_id: String,
    pub nonce_b64: String,
    pub tls_binding_b64: String,
    #[serde(default)]
    pub open_binding_b64: String,
    #[serde(default)]
    pub proof_pubkey_b64: String,
    #[serde(default)]
    pub proof_sig_b64: String,
    pub shell: TerminalShellKind,
    pub cols: u16,
    pub rows: u16,
}

/// Wire response for `POST /p2p/v1/terminal/open` and QUIC `Kind::Ready`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PeerTerminalOpenResponse {
    pub session_id: String,
    pub session_token: String,
    pub shell: TerminalShellKind,
    pub cols: u16,
    pub rows: u16,
    pub pid: u32,
}

/// Wire request for `POST /p2p/v1/terminal/{sid}/io`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PeerTerminalIoRequest {
    #[serde(default)]
    pub input_b64: Option<String>,
    #[serde(default)]
    pub wait_ms: Option<u64>,
}

/// Wire response for `POST /p2p/v1/terminal/{sid}/io`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PeerTerminalIoResponse {
    pub output_b64: String,
    pub exited: bool,
    pub exit_code: Option<u32>,
}

/// Wire request for resize endpoints (`/p2p/v1/terminal/{sid}/resize`, `/v1/terminal/{sid}/resize`, `/v1/ssh/{sid}/resize`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TerminalResizeRequest {
    pub cols: u16,
    pub rows: u16,
}

/// Local IPC request for `POST /v1/devices/{id}/terminal/open`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct LocalTerminalOpenRequest {
    #[serde(default)]
    pub shell: Option<TerminalShellKind>,
    #[serde(default)]
    pub cols: Option<u16>,
    #[serde(default)]
    pub rows: Option<u16>,
}

/// Local IPC response for `POST /v1/devices/{id}/terminal/open`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LocalTerminalOpenResponse {
    pub session_id: String,
    pub peer_device_id: String,
    pub peer_device_name: String,
    pub shell: TerminalShellKind,
    pub cols: u16,
    pub rows: u16,
    pub route_used: String,
    pub remote_pid: u32,
}

/// Local IPC request for `POST /v1/terminal/{sid}/write` and `POST /v1/ssh/{sid}/write`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct TerminalWriteRequest {
    #[serde(default)]
    pub data_b64: Option<String>,
    #[serde(default)]
    pub text: Option<String>,
}

/// Local IPC response for write / poll operations.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct TerminalIoResponse {
    pub written: usize,
    pub output_b64: String,
    pub text: String,
    pub exited: bool,
    pub exit_code: Option<u32>,
}

/// Local IPC request for `POST /v1/ssh/profiles`.
///
/// N1-12: Redacts secret fields in `Debug` and volatile-zeroizes `password` & `passphrase` on `Drop`.
#[derive(Clone, Serialize, Deserialize)]
pub struct SaveSshProfileRequest {
    #[serde(default)]
    pub id: Option<String>,
    pub label: String,
    #[serde(default)]
    pub target_device_id: Option<String>,
    #[serde(default)]
    pub host: String,
    #[serde(default = "default_ssh_port")]
    pub port: u16,
    pub username: String,
    #[serde(default = "default_auth_kind")]
    pub auth_kind: String,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub private_key_path: Option<String>,
    #[serde(default)]
    pub passphrase: Option<String>,
    #[serde(default)]
    pub save_secret: bool,
}

impl std::fmt::Debug for SaveSshProfileRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SaveSshProfileRequest")
            .field("id", &self.id)
            .field("label", &self.label)
            .field("target_device_id", &self.target_device_id)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("auth_kind", &self.auth_kind)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("private_key_path", &self.private_key_path)
            .field(
                "passphrase",
                &self.passphrase.as_ref().map(|_| "<redacted>"),
            )
            .field("save_secret", &self.save_secret)
            .finish()
    }
}

impl Drop for SaveSshProfileRequest {
    fn drop(&mut self) {
        wipe_opt_string(&mut self.password);
        wipe_opt_string(&mut self.passphrase);
    }
}

fn default_ssh_port() -> u16 {
    ssh::DEFAULT_PORT
}

fn default_auth_kind() -> String {
    "password".into()
}

/// Local IPC response for `POST /v1/ssh/connect`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SshConnectResponse {
    pub session_id: String,
    pub endpoint: String,
    pub route: String,
    pub cols: u16,
    pub rows: u16,
}

/// Structured error returned by terminal and SSH operations so HTTP status codes stay exact.
#[derive(Debug)]
pub enum TerminalApiError {
    Status(StatusCode, &'static str),
    HostKeyUntrusted(Box<Presented>),
    HostKeyChanged(Box<Presented>),
}

impl TerminalApiError {
    pub fn unauthorized(msg: &'static str) -> Self {
        Self::Status(StatusCode::UNAUTHORIZED, msg)
    }
    pub fn forbidden(msg: &'static str) -> Self {
        Self::Status(StatusCode::FORBIDDEN, msg)
    }
    pub fn bad_request(msg: &'static str) -> Self {
        Self::Status(StatusCode::BAD_REQUEST, msg)
    }
    pub fn not_found(msg: &'static str) -> Self {
        Self::Status(StatusCode::NOT_FOUND, msg)
    }
    pub fn conflict(msg: &'static str) -> Self {
        Self::Status(StatusCode::CONFLICT, msg)
    }
}

/// Result of draining a chunk from a `BoundedOutputQueue` (`T-03`, `T-04`).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct DrainedOutput {
    pub bytes: Vec<u8>,
    pub exited: bool,
    pub exit_code: Option<u32>,
    pub error: Option<String>,
}

struct OutputQueueState {
    bytes: VecDeque<u8>,
    capacity: usize,
    exited: bool,
    exit_code: Option<u32>,
    error: Option<String>,
    exited_at: Option<Instant>,
    final_delivered: bool,
    closed: bool,
}

/// Byte-bounded async output queue with strict backpressure and 3-phase exit/drain/reclaim
/// (`T-03`, `T-04`). NEVER silently drops or overwrites unconsumed bytes!
pub(crate) struct BoundedOutputQueue {
    inner: Mutex<OutputQueueState>,
    pub(crate) data_notify: Arc<Notify>,
    space_notify: Arc<Notify>,
}

impl BoundedOutputQueue {
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            inner: Mutex::new(OutputQueueState {
                bytes: VecDeque::new(),
                capacity: capacity.max(1),
                exited: false,
                exit_code: None,
                error: None,
                exited_at: None,
                final_delivered: false,
                closed: false,
            }),
            data_notify: Arc::new(Notify::new()),
            space_notify: Arc::new(Notify::new()),
        }
    }

    /// Pushes every byte in `data` into the queue, awaiting consumer space up to
    /// `stall_timeout` (10s `WRITE_STALL`) instead of dropping bytes (`T-03`).
    pub(crate) async fn push_async(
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
                        self.mark_exited(None, Some("terminal output consumer stalled".into()));
                        return Err("output consumer stalled");
                    }
                }
            }
        }
        Ok(())
    }

    /// Phase 1: Records process exit & optional error while retaining all buffered bytes for drain (`T-04`).
    pub(crate) fn mark_exited(&self, exit_code: Option<u32>, error: Option<String>) {
        let mut state = self.inner.lock().unwrap();
        state.exited = true;
        if exit_code.is_some() {
            state.exit_code = exit_code;
        }
        if error.is_some() && state.error.is_none() {
            state.error = error;
        }
        state.exited_at.get_or_insert_with(Instant::now);
        self.data_notify.notify_waiters();
    }

    /// Aborts consumer side (e.g., explicit DELETE / disconnect), unblocking any stalled producer.
    pub(crate) fn close_consumer(&self) {
        let mut state = self.inner.lock().unwrap();
        state.closed = true;
        state.bytes.clear();
        state.exited = true;
        state.final_delivered = true;
        self.space_notify.notify_waiters();
        self.data_notify.notify_waiters();
    }

    /// Phase 2: Drains up to `max_bytes`. Only reports `exited: true` + `exit_code` once
    /// ALL buffered bytes have been drained, marking the session eligible for Phase 3 reclaim (`T-04`).
    pub(crate) fn drain_chunk(&self, max_bytes: usize) -> DrainedOutput {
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
            error: if fully_drained_exit {
                state.error.clone()
            } else {
                None
            },
        }
    }

    pub(crate) fn is_exited(&self) -> bool {
        self.inner.lock().unwrap().exited
    }

    pub(crate) fn should_reclaim(&self, ttl: Duration) -> bool {
        let state = self.inner.lock().unwrap();
        state.final_delivered || state.closed || state.exited_at.is_some_and(|t| t.elapsed() >= ttl)
    }

    #[cfg(test)]
    fn queued_len(&self) -> usize {
        self.inner.lock().unwrap().bytes.len()
    }
}

struct PendingChallenge {
    seq: u64,
    conn_id: Uuid,
    peer_ip: IpAddr,
    exporter: [u8; 32],
    nonce: [u8; 32],
    nonce_b64: String,
    tls_binding_b64: String,
    expires_at: i64,
}

#[cfg(windows)]
enum AgentInMsg {
    Stdin(Vec<u8>, tokio::sync::OwnedSemaphorePermit),
    Resize(GridSize),
    Close,
}

enum HostInputHandle {
    #[cfg(windows)]
    Direct(moondrop_terminal::conpty::ConPtyInput),
    #[cfg(windows)]
    AgentPipe {
        tx: mpsc::UnboundedSender<AgentInMsg>,
        budget: Arc<Semaphore>,
    },
}

pub(crate) struct HostPtySession {
    session_token: String,
    source_device_id: String,
    exporter: [u8; 32],
    revocation_gen: u64,
    opened_at: Instant,
    last_activity: Mutex<Instant>,
    epochs: TerminalEpochs,
    pub(crate) pid: u32,
    input: HostInputHandle,
    pub(crate) queue: Arc<BoundedOutputQueue>,
    pub(crate) cancel: CancellationToken,
    close_tx: mpsc::UnboundedSender<()>,
}

impl HostPtySession {
    pub(crate) fn touch_activity(&self) {
        *self.last_activity.lock().unwrap() = Instant::now();
    }

    pub(crate) fn is_idle_or_expired(&self, now_inst: Instant) -> bool {
        self.is_idle_or_expired_with_limits(now_inst, IDLE, MAX_DURATION)
    }

    pub(crate) fn is_idle_or_expired_with_limits(
        &self,
        now_inst: Instant,
        idle_limit: Duration,
        max_duration: Duration,
    ) -> bool {
        now_inst.saturating_duration_since(self.opened_at) >= max_duration
            || now_inst.saturating_duration_since(*self.last_activity.lock().unwrap()) >= idle_limit
    }

    /// Writes `bytes` into the ConPTY with strict 1 MiB byte-bounded async backpressure
    /// and 10-second `WRITE_STALL` timeout (`T-02`). Terminates cleanly on stall/error.
    pub(crate) async fn write_stdin(&self, bytes: &[u8]) -> Result<usize, TerminalApiError> {
        if bytes.is_empty() || bytes.len() > DATA_LIMIT {
            return Err(TerminalApiError::bad_request("invalid stdin chunk size"));
        }
        if self.cancel.is_cancelled() || self.queue.is_exited() {
            return Err(TerminalApiError::Status(
                StatusCode::GONE,
                "terminal exited",
            ));
        }
        self.touch_activity();
        #[cfg(windows)]
        match &self.input {
            HostInputHandle::Direct(pty_in) => match pty_in.write_async(bytes).await {
                Ok(()) => Ok(bytes.len()),
                Err(err) if err.kind() == std::io::ErrorKind::TimedOut => {
                    self.terminate_with_error("terminal stdin stalled");
                    Err(TerminalApiError::Status(
                        StatusCode::GATEWAY_TIMEOUT,
                        "terminal stdin stalled",
                    ))
                }
                Err(_) => {
                    self.terminate_with_error("terminal stdin closed");
                    Err(TerminalApiError::Status(
                        StatusCode::GONE,
                        "terminal exited",
                    ))
                }
            },
            HostInputHandle::AgentPipe { tx, budget } => {
                let permits = match tokio::time::timeout(
                    WRITE_STALL,
                    budget.clone().acquire_many_owned(bytes.len() as u32),
                )
                .await
                {
                    Ok(Ok(p)) => p,
                    Ok(Err(_)) => {
                        self.terminate_with_error("terminal agent pipe closed");
                        return Err(TerminalApiError::Status(
                            StatusCode::GONE,
                            "terminal exited",
                        ));
                    }
                    Err(_) => {
                        self.terminate_with_error("terminal stdin stalled");
                        return Err(TerminalApiError::Status(
                            StatusCode::GATEWAY_TIMEOUT,
                            "terminal stdin stalled",
                        ));
                    }
                };
                if tx.send(AgentInMsg::Stdin(bytes.to_vec(), permits)).is_err() {
                    self.terminate_with_error("terminal agent pipe closed");
                    return Err(TerminalApiError::Status(
                        StatusCode::GONE,
                        "terminal exited",
                    ));
                }
                Ok(bytes.len())
            }
        }
        #[cfg(not(windows))]
        Err(TerminalApiError::forbidden(
            "ConPTY emergency terminal requires Windows",
        ))
    }

    pub(crate) fn resize(&self, grid: GridSize) -> Result<(), TerminalApiError> {
        if self.cancel.is_cancelled() || self.queue.is_exited() {
            return Err(TerminalApiError::Status(
                StatusCode::GONE,
                "terminal exited",
            ));
        }
        self.touch_activity();
        #[cfg(windows)]
        match &self.input {
            HostInputHandle::Direct(pty_in) => pty_in
                .resize(grid)
                .map_err(|_| TerminalApiError::Status(StatusCode::GONE, "terminal exited")),
            HostInputHandle::AgentPipe { tx, .. } => tx
                .send(AgentInMsg::Resize(grid))
                .map_err(|_| TerminalApiError::Status(StatusCode::GONE, "terminal exited")),
        }
        #[cfg(not(windows))]
        Err(TerminalApiError::forbidden(
            "ConPTY emergency terminal requires Windows",
        ))
    }

    pub(crate) fn close(&self) {
        let _ = self.close_tx.send(());
        #[cfg(windows)]
        if let HostInputHandle::AgentPipe { tx, .. } = &self.input {
            let _ = tx.send(AgentInMsg::Close);
        }
        self.cancel.cancel();
        self.queue.close_consumer();
    }

    fn terminate_with_error(&self, reason: &str) {
        let _ = self.close_tx.send(());
        self.cancel.cancel();
        self.queue.mark_exited(None, Some(reason.to_owned()));
    }
}

/// Dedicated single-connection pinned TLS 1.3 HTTP/1.1 client built directly on
/// `tokio_rustls::client::TlsStream` (`N1-06`).
///
/// Guarantees:
/// - Pins the peer's exact leaf SHA-256 certificate and enforces TLS 1.3 only.
/// - Presents the local device's coord-registered leaf certificate + private key (mTLS).
/// - Exports the 32-byte RFC 8446 TLS 1.3 exporter directly from the live TLS session so the
///   client verifies `challenge.tls_binding_b64` and computes `open_binding_b64` + Ed25519
///   proof BEFORE sending `POST /p2p/v1/terminal/open` (never blindly echoing server fields!).
/// - Pins `/challenge`, `/open`, `/io`, `/resize`, and `DELETE` onto the EXACT same TLS 1.3
///   connection with zero hidden pool reconnects.
pub struct PinnedTlsHttpClient {
    addr: SocketAddr,
    host_header: String,
    exporter: [u8; 32],
    stream: TlsStream<TcpStream>,
    read_buf: Vec<u8>,
}

impl PinnedTlsHttpClient {
    pub async fn connect(
        addr: SocketAddr,
        server_cert_sha256: &str,
        client_identity: Option<&TerminalClientIdentity>,
    ) -> Result<Self> {
        let verifier = PinnedCertVerifier::new([server_cert_sha256])?;
        let builder = rustls::ClientConfig::builder_with_provider(ring_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier));
        let mut tls_cfg = if let Some(id) = client_identity {
            let chain = CertificateDer::pem_slice_iter(id.cert_pem.as_bytes())
                .collect::<Result<Vec<_>, _>>()?;
            let key = PrivateKeyDer::from_pem_slice(id.key_pem.as_bytes())?;
            builder.with_client_auth_cert(chain, key)?
        } else {
            builder.with_no_client_auth()
        };
        tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];

        let tcp = tokio::time::timeout(Duration::from_secs(4), TcpStream::connect(addr))
            .await
            .map_err(|_| anyhow!("TLS terminal TCP connect timeout"))??;
        let _ = tcp.set_nodelay(true);
        let connector = TlsConnector::from(Arc::new(tls_cfg));
        let stream = tokio::time::timeout(
            Duration::from_secs(6),
            connector.connect(ServerName::from(addr.ip()), tcp),
        )
        .await
        .map_err(|_| anyhow!("TLS 1.3 terminal handshake timeout"))??;
        let exporter = {
            let conn = stream.get_ref().1;
            ensure!(
                conn.protocol_version() == Some(ProtocolVersion::TLSv1_3),
                "peer did not negotiate TLS 1.3"
            );
            let mut out = [0u8; 32];
            conn.export_keying_material(&mut out, TLS_EXPORTER_LABEL, None)
                .map_err(|_| anyhow!("TLS 1.3 exporter unavailable"))?;
            ensure!(out != [0u8; 32], "zero TLS 1.3 exporter");
            out
        };
        Ok(Self {
            addr,
            host_header: addr.to_string(),
            exporter,
            stream,
            read_buf: Vec::new(),
        })
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn exporter(&self) -> [u8; 32] {
        self.exporter
    }

    pub async fn request_json(
        &mut self,
        method: &str,
        path: &str,
        bearer_token: Option<&str>,
        body: Option<&[u8]>,
        timeout_dur: Duration,
    ) -> Result<(StatusCode, Vec<u8>)> {
        ensure!(
            path.starts_with('/') && !path.contains(['\r', '\n', '\0']),
            "invalid HTTP request path"
        );
        let payload = body.unwrap_or(&[]);
        let mut req = Vec::with_capacity(256 + payload.len());
        req.extend_from_slice(
            format!(
                "{method} {path} HTTP/1.1\r\nHost: {}\r\nConnection: keep-alive\r\n",
                self.host_header
            )
            .as_bytes(),
        );
        if let Some(tok) = bearer_token {
            ensure!(!tok.contains(['\r', '\n', '\0']), "invalid bearer token");
            req.extend_from_slice(format!("Authorization: Bearer {tok}\r\n").as_bytes());
        }
        if body.is_some() {
            req.extend_from_slice(
                format!(
                    "Content-Type: application/json\r\nContent-Length: {}\r\n",
                    payload.len()
                )
                .as_bytes(),
            );
        } else {
            req.extend_from_slice(b"Content-Length: 0\r\n");
        }
        req.extend_from_slice(b"\r\n");
        req.extend_from_slice(payload);

        tokio::time::timeout(timeout_dur, async {
            self.stream.write_all(&req).await?;
            self.stream.flush().await?;
            self.read_http_response().await
        })
        .await
        .map_err(|_| anyhow!("TLS terminal HTTP request timeout"))?
    }

    async fn read_more(&mut self) -> Result<usize> {
        let mut chunk = [0u8; 8192];
        let n = self.stream.read(&mut chunk).await?;
        if n > 0 {
            self.read_buf.extend_from_slice(&chunk[..n]);
        }
        Ok(n)
    }

    async fn read_http_response(&mut self) -> Result<(StatusCode, Vec<u8>)> {
        let header_end = loop {
            if let Some(pos) = self.read_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos;
            }
            ensure!(
                self.read_buf.len() <= MAX_HTTP_HEADER_BYTES,
                "HTTP response headers too large"
            );
            let n = self.read_more().await?;
            ensure!(n > 0, "TLS terminal peer closed connection before headers");
        };

        let header_bytes = self.read_buf[..header_end].to_vec();
        self.read_buf.drain(..header_end + 4);
        let header_text = std::str::from_utf8(&header_bytes)?;
        let mut lines = header_text.split("\r\n");
        let status_line = lines
            .next()
            .ok_or_else(|| anyhow!("missing HTTP status line"))?;
        let mut status_parts = status_line.split_whitespace();
        let _proto = status_parts.next().ok_or_else(|| anyhow!("bad status"))?;
        let code_u16: u16 = status_parts
            .next()
            .ok_or_else(|| anyhow!("missing status code"))?
            .parse()?;
        let status = StatusCode::from_u16(code_u16)?;

        let mut content_length: Option<usize> = None;
        let mut is_chunked = false;
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                let k_low = k.trim().to_ascii_lowercase();
                let v_trim = v.trim();
                if k_low == "content-length" {
                    content_length = Some(v_trim.parse()?);
                } else if k_low == "transfer-encoding"
                    && v_trim.to_ascii_lowercase().contains("chunked")
                {
                    is_chunked = true;
                }
            }
        }

        if status == StatusCode::NO_CONTENT || status == StatusCode::NOT_MODIFIED {
            return Ok((status, Vec::new()));
        }

        if is_chunked {
            let body = self.read_chunked_body().await?;
            return Ok((status, body));
        }

        if let Some(len) = content_length {
            ensure!(len <= MAX_HTTP_BODY_BYTES, "HTTP response body too large");
            while self.read_buf.len() < len {
                let n = self.read_more().await?;
                ensure!(n > 0, "truncated HTTP response body");
            }
            let body: Vec<u8> = self.read_buf.drain(..len).collect();
            return Ok((status, body));
        }

        Ok((status, Vec::new()))
    }

    async fn read_chunked_body(&mut self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        loop {
            let line_end = loop {
                if let Some(pos) = self.read_buf.windows(2).position(|w| w == b"\r\n") {
                    break pos;
                }
                ensure!(
                    self.read_buf.len() <= MAX_HTTP_HEADER_BYTES,
                    "chunk header too large"
                );
                let n = self.read_more().await?;
                ensure!(n > 0, "truncated chunk size line");
            };
            let line_bytes: Vec<u8> = self.read_buf.drain(..line_end + 2).collect();
            let line_str = std::str::from_utf8(&line_bytes[..line_end])?;
            let size_hex = line_str.split(';').next().unwrap_or("").trim();
            let sz = usize::from_str_radix(size_hex, 16)?;
            if sz == 0 {
                // Consume terminating CRLF (or trailing headers ending in CRLFCRLF).
                loop {
                    if self.read_buf.starts_with(b"\r\n") {
                        self.read_buf.drain(..2);
                        break;
                    }
                    if let Some(pos) = self.read_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        self.read_buf.drain(..pos + 4);
                        break;
                    }
                    let n = self.read_more().await?;
                    ensure!(n > 0, "truncated chunked terminator");
                }
                break;
            }
            let next_len = out
                .len()
                .checked_add(sz)
                .ok_or_else(|| anyhow!("chunk size overflow"))?;
            ensure!(next_len <= MAX_HTTP_BODY_BYTES, "chunked body too large");
            while self.read_buf.len() < sz + 2 {
                let n = self.read_more().await?;
                ensure!(n > 0, "truncated chunk payload");
            }
            let data: Vec<u8> = self.read_buf.drain(..sz).collect();
            let crlf: Vec<u8> = self.read_buf.drain(..2).collect();
            ensure!(crlf.as_slice() == b"\r\n", "missing chunk CRLF");
            out.extend_from_slice(&data);
        }
        Ok(out)
    }
}

enum PeerTerminalTransport {
    Quic(QuicFramedTerminalClient),
    TlsHttp {
        client: Box<PinnedTlsHttpClient>,
        remote_sid: String,
        session_token: String,
    },
}

struct PeerClientSession {
    transport: PeerTerminalTransport,
    #[allow(dead_code)]
    peer_device_id: String,
    #[allow(dead_code)]
    peer_device_name: String,
    #[allow(dead_code)]
    shell: TerminalShellKind,
    vt: VtTerminal,
    pending_out: Vec<u8>,
    exited: bool,
    exit_code: Option<u32>,
}

enum SshActorCmd {
    Write(Vec<u8>, oneshot::Sender<Result<(), String>>),
    Resize(GridSize, oneshot::Sender<Result<(), String>>),
    Close(oneshot::Sender<()>),
}

struct SshClientSession {
    cmd_tx: mpsc::UnboundedSender<SshActorCmd>,
    queue: Arc<BoundedOutputQueue>,
    cancel: CancellationToken,
}

#[cfg(any(windows, test))]
async fn send_agent_output<T>(tx: &mpsc::Sender<T>, msg: T, cancel: &CancellationToken) -> bool {
    tokio::select! {biased; _=cancel.cancelled()=>false, sent=tx.send(msg)=>sent.is_ok()}
}

#[derive(Default, Clone, Copy, PartialEq, Eq)]
struct TerminalEpochs {
    account_epoch: u64,
    policy_epoch: u64,
    desktop_epoch: u64,
}

struct Opening {
    source: String,
    revocation_gen: u64,
    epochs: TerminalEpochs,
    cancel: CancellationToken,
}

#[derive(Default)]
struct Openings {
    epochs: TerminalEpochs,
    pending: HashMap<String, Opening>,
}
impl Openings {
    fn cancel_if(&mut self, predicate: impl Fn(&Opening) -> bool) {
        self.pending.retain(|_, opening| {
            if predicate(opening) {
                opening.cancel.cancel();
                false
            } else {
                true
            }
        });
    }
}

// Rust drops fields in declaration order, even on cancelled startup or worker panic.
#[cfg(any(windows, test))]
struct ProcessSlot<T> {
    process: T,
    _permit: OwnedSemaphorePermit,
}

struct OpeningGuard<'a> {
    registry: &'a Mutex<Openings>,
    sid: String,
}
impl Drop for OpeningGuard<'_> {
    fn drop(&mut self) {
        if let Some(pending) = self.registry.lock().unwrap().pending.remove(&self.sid) {
            pending.cancel.cancel();
        }
    }
}

pub struct TerminalManager {
    openings: Mutex<Openings>,
    data_dir: PathBuf,
    min_revocation_gen: AtomicU64,
    revocation_tx: watch::Sender<u64>,
    challenge_seq: AtomicU64,
    pending_challenges: Mutex<HashMap<String, PendingChallenge>>,
    host_session_slots: Arc<Semaphore>,
    host_sessions: Mutex<HashMap<String, Arc<HostPtySession>>>,
    peer_sessions: tokio::sync::Mutex<HashMap<String, Arc<tokio::sync::Mutex<PeerClientSession>>>>,
    ssh_sessions: tokio::sync::Mutex<HashMap<String, Arc<SshClientSession>>>,
    ssh_host_keys: Mutex<Option<HostKeys>>,
    ssh_profiles_lock: Mutex<()>,
}

fn to_terminal_shell(kind: TerminalShellKind) -> Shell {
    match kind {
        TerminalShellKind::PowerShell => Shell::PowerShell,
        TerminalShellKind::Cmd => Shell::Cmd,
    }
}

pub fn parse_default_shell(raw: &str) -> TerminalShellKind {
    if raw.trim().eq_ignore_ascii_case("cmd") {
        TerminalShellKind::Cmd
    } else {
        TerminalShellKind::PowerShell
    }
}

pub(crate) fn compute_tls_binding(
    exporter: &[u8; 32],
    server_cert_sha256: &str,
    nonce: &[u8; 32],
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"moondrop-terminal-v1\0tls-bind\0");
    hasher.update(exporter);
    hasher.update(server_cert_sha256.as_bytes());
    hasher.update(nonce);
    URL_SAFE_NO_PAD.encode(hasher.finalize())
}

fn shell_wire_tag(shell: TerminalShellKind) -> u8 {
    match shell {
        TerminalShellKind::PowerShell => 1,
        TerminalShellKind::Cmd => 2,
    }
}

/// Cryptographic client-side binding tying the live TLS 1.3 exporter, server challenge nonce,
/// exact Ed25519 ticket digest, shell kind, and grid size together (`N1-06`).
pub fn compute_open_binding(
    exporter: &[u8; 32],
    nonce: &[u8; 32],
    ticket: &str,
    shell: TerminalShellKind,
    cols: u16,
    rows: u16,
) -> String {
    let ticket_sha256 = Sha256::digest(ticket.as_bytes());
    let mut hasher = Sha256::new();
    hasher.update(b"moondrop-terminal-open-v1\0");
    hasher.update(nonce);
    hasher.update(exporter);
    hasher.update(ticket_sha256);
    hasher.update([shell_wire_tag(shell)]);
    hasher.update(cols.to_be_bytes());
    hasher.update(rows.to_be_bytes());
    URL_SAFE_NO_PAD.encode(hasher.finalize())
}

fn open_proof_message(
    nonce: &[u8; 32],
    exporter: &[u8; 32],
    ticket: &str,
    client_cert_sha256: &str,
    shell: TerminalShellKind,
    cols: u16,
    rows: u16,
) -> Vec<u8> {
    let ticket_sha256 = Sha256::digest(ticket.as_bytes());
    let mut msg = Vec::with_capacity(160);
    msg.extend_from_slice(b"moondrop-terminal-open-v1\0proof\0");
    msg.extend_from_slice(nonce);
    msg.extend_from_slice(exporter);
    msg.extend_from_slice(&ticket_sha256);
    msg.extend_from_slice(client_cert_sha256.as_bytes());
    msg.push(shell_wire_tag(shell));
    msg.extend_from_slice(&cols.to_be_bytes());
    msg.extend_from_slice(&rows.to_be_bytes());
    msg
}

#[allow(clippy::too_many_arguments)]
pub fn sign_terminal_open_proof(
    signing_key: &SigningKey,
    nonce: &[u8; 32],
    exporter: &[u8; 32],
    ticket: &str,
    client_cert_sha256: &str,
    shell: TerminalShellKind,
    cols: u16,
    rows: u16,
) -> (String, String) {
    let msg = open_proof_message(
        nonce,
        exporter,
        ticket,
        client_cert_sha256,
        shell,
        cols,
        rows,
    );
    let sig = signing_key.sign(&msg);
    (
        URL_SAFE_NO_PAD.encode(signing_key.verifying_key().to_bytes()),
        URL_SAFE_NO_PAD.encode(sig.to_bytes()),
    )
}

fn reject_ssh_when_service_session(
    is_service: anyhow::Result<bool>,
) -> Result<(), TerminalApiError> {
    if is_service.map_err(|_| TerminalApiError::forbidden("无法确认 Windows 交互会话"))? {
        return Err(TerminalApiError::forbidden(
            "SSH 客户端需在交互式用户进程中运行",
        ));
    }
    Ok(())
}

fn ensure_not_service_session_for_ssh() -> Result<(), TerminalApiError> {
    #[cfg(windows)]
    let is_service = crate::desktop_win::service_session();
    #[cfg(not(windows))]
    let is_service = Ok(false);
    reject_ssh_when_service_session(is_service)
}

fn random_hex_token() -> String {
    let mut raw = [0u8; 32];
    OsRng.fill_bytes(&mut raw);
    hex::encode(raw)
}

fn ct_str_eq(a: &str, b: &str) -> bool {
    a.len() == b.len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

fn decode_write_payload(req: &TerminalWriteRequest) -> Result<Vec<u8>, TerminalApiError> {
    let bytes = if let Some(b64) = req.data_b64.as_deref() {
        STANDARD
            .decode(b64)
            .map_err(|_| TerminalApiError::bad_request("invalid base64 input"))?
    } else if let Some(text) = req.text.as_deref() {
        text.as_bytes().to_vec()
    } else {
        return Err(TerminalApiError::bad_request("missing terminal input"));
    };
    if bytes.is_empty() || bytes.len() > DATA_LIMIT {
        return Err(TerminalApiError::bad_request("invalid terminal input size"));
    }
    Ok(bytes)
}

fn is_transfer_or_hmac_token(token: &str) -> bool {
    token.starts_with("ed25519.") || token.starts_with("hmac.")
}

impl TerminalManager {
    pub fn new(data_dir: PathBuf) -> Self {
        let (revocation_tx, _) = watch::channel(0u64);
        Self {
            data_dir,
            openings: Mutex::default(),
            min_revocation_gen: AtomicU64::new(0),
            revocation_tx,
            challenge_seq: AtomicU64::new(0),
            pending_challenges: Mutex::default(),
            host_session_slots: Arc::new(Semaphore::new(MAX_SESSIONS_PER_TARGET)),
            host_sessions: Mutex::default(),
            peer_sessions: tokio::sync::Mutex::default(),
            ssh_sessions: tokio::sync::Mutex::default(),
            ssh_host_keys: Mutex::default(),
            ssh_profiles_lock: Mutex::default(),
        }
    }

    pub fn min_revocation_gen(&self) -> u64 {
        self.min_revocation_gen.load(Ordering::Acquire)
    }

    pub fn has_host_sessions(&self) -> bool {
        !self.openings.lock().unwrap().pending.is_empty()
            || !self.host_sessions.lock().unwrap().is_empty()
    }

    pub fn pending_challenge_count(&self) -> usize {
        self.pending_challenges.lock().unwrap().len()
    }

    /// Advances the minimum required `revocation_gen`, immediately terminating any active
    /// host terminal sessions created under an older generation. Returns `true` if advanced.
    pub fn set_min_revocation_gen(&self, next: u64) -> bool {
        let prev = self.min_revocation_gen.fetch_max(next, Ordering::AcqRel);
        if next > prev {
            self.revocation_tx.send_if_modified(|value| {
                if *value < next {
                    *value = next;
                    true
                } else {
                    false
                }
            });
            self.prune_revoked_host_sessions(next);
            true
        } else {
            false
        }
    }

    /// Monotonically bumps `min_revocation_gen` by 1 and tears down all active host terminals.
    pub fn bump_revocation_gen(&self) -> u64 {
        let next = self.min_revocation_gen.fetch_add(1, Ordering::AcqRel) + 1;
        self.revocation_tx.send_if_modified(|value| {
            if *value < next {
                *value = next;
                true
            } else {
                false
            }
        });
        self.prune_revoked_host_sessions(next);
        next
    }

    fn prune_revoked_host_sessions(&self, min_gen: u64) {
        self.openings
            .lock()
            .unwrap()
            .cancel_if(|o| o.revocation_gen < min_gen);
        let mut sessions = self.host_sessions.lock().unwrap();
        let mut revoked = Vec::new();
        sessions.retain(|_, s| {
            if s.revocation_gen < min_gen {
                revoked.push(s.clone());
                false
            } else {
                true
            }
        });
        drop(sessions);
        for s in revoked {
            s.close();
        }
    }

    /// N1-01: Immediately terminates any live host ConPTY session whose `source_device_id`
    /// is not present in the authoritative unrevoked `active_device_ids` set from coord.
    pub fn close_host_sessions_not_in(&self, active_device_ids: &HashSet<String>) {
        self.openings
            .lock()
            .unwrap()
            .cancel_if(|o| !active_device_ids.contains(&o.source));
        let mut sessions = self.host_sessions.lock().unwrap();
        let mut removed = Vec::new();
        sessions.retain(|_, s| {
            if !active_device_ids.contains(&s.source_device_id) {
                removed.push(s.clone());
                false
            } else {
                true
            }
        });
        drop(sessions);
        for s in removed {
            s.close();
        }
    }

    /// Immediately terminates any live host ConPTY session belonging to `source_device_id`.
    pub fn close_host_sessions_for_source(&self, source_device_id: &str) {
        self.openings
            .lock()
            .unwrap()
            .cancel_if(|o| o.source == source_device_id);
        let mut sessions = self.host_sessions.lock().unwrap();
        let mut removed = Vec::new();
        sessions.retain(|_, s| {
            if s.source_device_id == source_device_id {
                removed.push(s.clone());
                false
            } else {
                true
            }
        });
        drop(sessions);
        for s in removed {
            s.close();
        }
    }

    /// N1-01: Enforces `IDLE` (15m) and `MAX_DURATION` (8h) deadlines on all active host
    /// ConPTY sessions and reaps abandoned exited sessions past `EXIT_RETAIN_TTL`.
    pub fn reap_expired_and_idle_host_sessions(&self) {
        self.reap_expired_and_idle_host_sessions_with_limits(Instant::now(), IDLE, MAX_DURATION);
    }

    pub(crate) fn reap_expired_and_idle_host_sessions_with_limits(
        &self,
        now_inst: Instant,
        idle_limit: Duration,
        max_duration: Duration,
    ) {
        let mut sessions = self.host_sessions.lock().unwrap();
        let mut timed_out = Vec::new();
        sessions.retain(|_, s| {
            if s.queue.should_reclaim(EXIT_RETAIN_TTL) {
                return false;
            }
            if !s.queue.is_exited()
                && s.is_idle_or_expired_with_limits(now_inst, idle_limit, max_duration)
            {
                timed_out.push(s.clone());
                return false;
            }
            true
        });
        drop(sessions);
        for s in timed_out {
            s.terminate_with_error("terminal session timed out");
            s.close();
        }
    }

    /// Immediately terminates all active host ConPTY sessions and clears pending challenges
    /// without altering the account's `min_revocation_gen` floor.
    pub fn close_host_sessions(&self) {
        {
            let mut registry = self.openings.lock().unwrap();
            registry.epochs.desktop_epoch += 1;
            registry.cancel_if(|_| true);
        }
        self.pending_challenges.lock().unwrap().clear();
        let host_list: Vec<_> = {
            let mut map = self.host_sessions.lock().unwrap();
            map.drain().map(|(_, v)| v).collect()
        };
        for s in host_list {
            s.close();
        }
    }

    /// Immediately terminates all host ConPTY sessions, remote peer terminal sessions,
    /// and local SSH sessions (called on logout, account switch, and daemon shutdown).
    pub async fn close_all(&self) {
        self.close_host_sessions();
        let peer_list: Vec<_> = {
            let mut map = self.peer_sessions.lock().await;
            map.drain().map(|(_, v)| v).collect()
        };
        for s in peer_list {
            let mut guard = s.lock().await;
            match &mut guard.transport {
                PeerTerminalTransport::Quic(q) => {
                    q.close().await;
                }
                PeerTerminalTransport::TlsHttp {
                    client,
                    remote_sid,
                    session_token,
                } => {
                    let path = format!("/p2p/v1/terminal/{remote_sid}");
                    let _ = client
                        .request_json(
                            "DELETE",
                            &path,
                            Some(session_token.as_str()),
                            None,
                            Duration::from_secs(2),
                        )
                        .await;
                }
            }
            guard.vt.reset_and_zeroize();
        }
        let ssh_list: Vec<_> = {
            let mut map = self.ssh_sessions.lock().await;
            map.drain().map(|(_, v)| v).collect()
        };
        for s in ssh_list {
            let (tx, rx) = oneshot::channel();
            let _ = s.cmd_tx.send(SshActorCmd::Close(tx));
            s.cancel.cancel();
            s.queue.close_consumer();
            let _ = tokio::time::timeout(Duration::from_secs(2), rx).await;
        }
    }

    /// Invalidate every pending and active authorization after a settings change.
    pub(crate) fn policy_changed(&self) {
        self.openings.lock().unwrap().epochs.policy_epoch += 1;
        self.close_host_sessions();
    }
    pub async fn reset_account_state(&self) {
        self.openings.lock().unwrap().epochs.account_epoch += 1;
        self.close_all().await;
        *self.ssh_host_keys.lock().unwrap() = None;
        self.min_revocation_gen.store(0, Ordering::Release);
        self.revocation_tx.send_replace(0);
    }

    // -------------------------------------------------------------------------
    // Mode A — Host side (`/p2p/v1/terminal/*` AND QUIC `moondrop-terminal-v1`)
    // -------------------------------------------------------------------------

    /// Generates a fresh single-use TLS-exporter-bound challenge strictly on the stack
    /// (`N1-04`: used directly by QUIC streams without touching `pending_challenges`).
    pub fn issue_local_challenge(
        &self,
        state: &Shared,
        binding: &PeerTlsBinding,
        auth_header: Option<&str>,
    ) -> Result<(PeerTerminalChallengeResponse, LocalChallenge), TerminalApiError> {
        let cfg = state.config();
        if !cfg.terminal.enabled || !cfg.allow_control {
            return Err(TerminalApiError::forbidden("terminal disabled by host"));
        }
        self.transport_challenge(state, binding, auth_header)
    }

    // The framed protocol can carry Denied only after Challenge/Open.
    pub(crate) fn transport_challenge(
        &self,
        state: &Shared,
        binding: &PeerTlsBinding,
        auth_header: Option<&str>,
    ) -> Result<(PeerTerminalChallengeResponse, LocalChallenge), TerminalApiError> {
        if !binding.is_tls13 || binding.exporter == [0u8; 32] {
            return Err(TerminalApiError::unauthorized("TLS 1.3 binding required"));
        }
        if let Some(tok) = auth_header {
            let scoped_valid = || -> Option<()> {
                let p = state.snapshot();
                let bytes = STANDARD
                    .decode(p.ticket_verify_public_key_b64?)
                    .ok()?
                    .try_into()
                    .ok()?;
                let key = VerifyingKey::from_bytes(&bytes).ok()?;
                let ticket = moondrop_core::crypto::verify_capability_ticket(
                    &key,
                    tok,
                    p.account_id.as_deref()?,
                    p.device_id.as_deref()?,
                    moondrop_core::protocol::Capability::TerminalOpen,
                    self.min_revocation_gen(),
                    now(),
                )
                .ok()?;
                (ticket.policy_gen == p.policy_gen).then_some(())
            };
            if is_transfer_or_hmac_token(tok)
                || tok.starts_with("moondrop-offline-file-v1.")
                || (tok.starts_with("moondrop-cap-v2.") && scoped_valid().is_none())
            {
                return Err(TerminalApiError::unauthorized(
                    "transfer or HMAC tickets are forbidden for terminal",
                ));
            }
        }
        let challenge = Challenge::fresh().map_err(|_| {
            TerminalApiError::Status(StatusCode::INTERNAL_SERVER_ERROR, "rng error")
        })?;
        let nonce_b64 = URL_SAFE_NO_PAD.encode(challenge.random);
        let tls_binding_b64 =
            compute_tls_binding(&binding.exporter, &state.fingerprint(), &challenge.random);
        let ts = now();
        let expires_at = ts + CHALLENGE_TTL_SECS;
        let challenge_id = Uuid::new_v4().to_string();
        let resp = PeerTerminalChallengeResponse {
            challenge_id: challenge_id.clone(),
            nonce_b64: nonce_b64.clone(),
            tls_binding_b64: tls_binding_b64.clone(),
            expires_at,
        };
        let local = LocalChallenge {
            challenge_id,
            conn_id: binding.conn_id,
            exporter: binding.exporter,
            nonce: challenge.random,
            nonce_b64,
            tls_binding_b64,
            expires_at,
        };
        Ok((resp, local))
    }

    /// Issues an HTTPS terminal challenge with per-connection (4), per-source IP (16),
    /// and bounded global LRU (256) eviction instead of failing all callers with 429 (`N1-04`).
    pub fn issue_challenge(
        &self,
        state: &Shared,
        binding: &PeerTlsBinding,
        auth_header: Option<&str>,
    ) -> Result<PeerTerminalChallengeResponse, TerminalApiError> {
        let (resp, local) = self.issue_local_challenge(state, binding, auth_header)?;
        let ts = now();
        let seq = self.challenge_seq.fetch_add(1, Ordering::Relaxed);
        let mut pending = self.pending_challenges.lock().unwrap();
        pending.retain(|_, c| c.expires_at > ts);

        // Enforce per-connection cap (evict oldest for this conn_id).
        while pending
            .values()
            .filter(|c| c.conn_id == binding.conn_id)
            .count()
            >= MAX_PENDING_CHALLENGES_PER_CONN
        {
            let Some(oldest) = pending
                .iter()
                .filter(|(_, c)| c.conn_id == binding.conn_id)
                .min_by_key(|(_, c)| c.seq)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            pending.remove(&oldest);
        }

        // Enforce per-source-IP cap (evict oldest for this peer_ip so one attacker IP can
        // never evict legitimate peers from other IPs!).
        while pending
            .values()
            .filter(|c| c.peer_ip == binding.peer_ip)
            .count()
            >= MAX_PENDING_CHALLENGES_PER_SOURCE
        {
            let Some(oldest) = pending
                .iter()
                .filter(|(_, c)| c.peer_ip == binding.peer_ip)
                .min_by_key(|(_, c)| c.seq)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            pending.remove(&oldest);
        }

        // Enforce bounded global LRU cap (evict oldest entry instead of global DoS 429).
        while pending.len() >= MAX_PENDING_CHALLENGES {
            let Some(oldest) = pending
                .iter()
                .min_by_key(|(_, c)| c.seq)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            pending.remove(&oldest);
        }

        pending.insert(
            local.challenge_id,
            PendingChallenge {
                seq,
                conn_id: local.conn_id,
                peer_ip: binding.peer_ip,
                exporter: local.exporter,
                nonce: local.nonce,
                nonce_b64: local.nonce_b64,
                tls_binding_b64: local.tls_binding_b64,
                expires_at: local.expires_at,
            },
        );
        Ok(resp)
    }

    pub async fn open_host_session(
        &self,
        state: &Shared,
        binding: &PeerTlsBinding,
        auth_header: Option<&str>,
        req: PeerTerminalOpenRequest,
    ) -> Result<PeerTerminalOpenResponse, TerminalApiError> {
        let ts = now();
        // Atomically consume single-use challenge before verifying ticket so replays never succeed.
        let consumed = {
            let mut pending = self.pending_challenges.lock().unwrap();
            pending.retain(|_, c| c.expires_at > ts);
            pending.remove(&req.challenge_id)
        }
        .ok_or_else(|| TerminalApiError::unauthorized("unknown or replayed terminal challenge"))?;

        let local = LocalChallenge {
            challenge_id: req.challenge_id.clone(),
            conn_id: consumed.conn_id,
            exporter: consumed.exporter,
            nonce: consumed.nonce,
            nonce_b64: consumed.nonce_b64,
            tls_binding_b64: consumed.tls_binding_b64,
            expires_at: consumed.expires_at,
        };
        self.open_host_session_with_local_challenge(state, binding, auth_header, local, req)
            .await
    }

    pub async fn open_host_session_with_local_challenge(
        &self,
        state: &Shared,
        binding: &PeerTlsBinding,
        auth_header: Option<&str>,
        consumed: LocalChallenge,
        req: PeerTerminalOpenRequest,
    ) -> Result<PeerTerminalOpenResponse, TerminalApiError> {
        let epochs = self.openings.lock().unwrap().epochs;
        let cfg = state.config();
        if !cfg.terminal.enabled || !cfg.allow_control {
            return Err(TerminalApiError::forbidden("terminal disabled by host"));
        }
        if host_probe::session_state() != SessionState::Active {
            return Err(TerminalApiError::forbidden(
                "interactive desktop session must be unlocked",
            ));
        }
        if !binding.is_tls13 || binding.exporter == [0u8; 32] {
            return Err(TerminalApiError::unauthorized("TLS 1.3 binding required"));
        }
        if is_transfer_or_hmac_token(&req.ticket) {
            return Err(TerminalApiError::unauthorized(
                "transfer or HMAC tickets are rejected for terminal",
            ));
        }
        if let Some(tok) = auth_header {
            if is_transfer_or_hmac_token(tok) || !ct_str_eq(tok, &req.ticket) {
                return Err(TerminalApiError::unauthorized(
                    "invalid terminal authorization header",
                ));
            }
        }
        let grid = GridSize::new(req.cols, req.rows)
            .map_err(|_| TerminalApiError::bad_request("invalid terminal grid size"))?;

        let ts = now();
        let binding_ok = consumed.expires_at > ts
            && consumed.conn_id == binding.conn_id
            && ct_str_eq(&consumed.challenge_id, &req.challenge_id)
            && bool::from(consumed.exporter.ct_eq(&binding.exporter))
            && ct_str_eq(&consumed.nonce_b64, &req.nonce_b64)
            && ct_str_eq(&consumed.tls_binding_b64, &req.tls_binding_b64);
        if !binding_ok {
            return Err(TerminalApiError::unauthorized(
                "terminal challenge or TLS binding mismatch",
            ));
        }

        // N1-06: Verify client computed the exporter-and-ticket-bound open binding (proving
        // real TLS 1.3 exporter possession instead of blindly echoing server's tls_binding_b64!).
        let expected_open_binding = compute_open_binding(
            &binding.exporter,
            &consumed.nonce,
            &req.ticket,
            req.shell,
            grid.cols(),
            grid.rows(),
        );
        if !ct_str_eq(&expected_open_binding, &req.open_binding_b64) {
            return Err(TerminalApiError::unauthorized(
                "terminal open exporter/ticket binding mismatch",
            ));
        }

        // Verify scoped TerminalOpen or a dedicated legacy terminal ticket.
        let persisted = state.snapshot();
        let verify_key_b64 = persisted
            .ticket_verify_public_key_b64
            .as_deref()
            .ok_or_else(|| TerminalApiError::unauthorized("missing ticket verifying key"))?;
        let key_bytes: [u8; 32] = STANDARD
            .decode(verify_key_b64)
            .ok()
            .and_then(|v| v.try_into().ok())
            .ok_or_else(|| TerminalApiError::unauthorized("invalid ticket verifying key"))?;
        let verifying_key = VerifyingKey::from_bytes(&key_bytes)
            .map_err(|_| TerminalApiError::unauthorized("invalid ticket verifying key"))?;
        let account_id = persisted
            .account_id
            .as_deref()
            .ok_or_else(|| TerminalApiError::unauthorized("host logged out"))?;
        let device_id = persisted
            .device_id
            .as_deref()
            .ok_or_else(|| TerminalApiError::unauthorized("host unregistered"))?;
        let min_gen = self.min_revocation_gen();
        let invalid =
            || TerminalApiError::unauthorized("invalid, expired, or revoked terminal ticket");
        let (claims, ticket_key) = if req.ticket.starts_with("moondrop-cap-v2.") {
            let c = moondrop_core::crypto::verify_capability_ticket(
                &verifying_key,
                &req.ticket,
                account_id,
                device_id,
                moondrop_core::protocol::Capability::TerminalOpen,
                min_gen,
                ts,
            )
            .map_err(|_| invalid())?;
            if c.policy_gen != persisted.policy_gen {
                return Err(invalid());
            }
            (
                moondrop_core::crypto::TerminalTicketClaims {
                    purpose: "terminal".into(),
                    user_id: c.account_id,
                    source_device_id: c.source_device_id,
                    target_device_id: c.target_device_id,
                    jti: c.jti,
                    iat: c.iat,
                    exp: c.exp,
                    revocation_gen: c.revocation_gen,
                },
                c.source_proof_pubkey_b64,
            )
        } else {
            (
                verify_terminal_ticket(
                    &verifying_key,
                    &req.ticket,
                    account_id,
                    device_id,
                    min_gen,
                    ts,
                )
                .map_err(|_| invalid())?,
                None,
            )
        };
        let registered = if claims.source_device_id == device_id {
            Some(state.proof_pubkey_b64())
        } else {
            persisted
                .peer(&claims.source_device_id)
                .ok()
                .and_then(|d| d.proof_pubkey_b64.clone())
        };
        if registered.is_some() && ticket_key.is_some() && registered != ticket_key {
            return Err(invalid());
        }
        let trusted = registered.or(ticket_key).ok_or_else(invalid)?;
        let raw: [u8; 32] = STANDARD
            .decode(trusted)
            .ok()
            .and_then(|v| v.try_into().ok())
            .ok_or_else(invalid)?;
        let trusted = VerifyingKey::from_bytes(&raw).map_err(|_| invalid())?;
        if !cfg.terminal.allows_source_device(&claims.source_device_id) {
            return Err(TerminalApiError::forbidden("terminal source device denied"));
        }

        // N1-01 + N1-06: Require `claims.source_device_id` to match either an unrevoked peer
        // in `cached_devices` OR the local `device_id`, AND require the verified TLS 1.3 client
        // certificate SHA-256 to match that device's coord-registered `cert_sha256`!
        let expected_source_cert_sha256 = if claims.source_device_id == device_id {
            state.fingerprint()
        } else if let Some(peer) = persisted
            .cached_devices
            .iter()
            .find(|d| d.device_id == claims.source_device_id)
        {
            peer.cert_sha256.clone()
        } else {
            return Err(TerminalApiError::unauthorized(
                "unknown or revoked source device",
            ));
        };
        let actual_client_cert = binding
            .client_cert_sha256
            .as_deref()
            .ok_or_else(|| TerminalApiError::unauthorized("peer client certificate required"))?;
        if !ct_str_eq(actual_client_cert, &expected_source_cert_sha256) {
            return Err(TerminalApiError::unauthorized(
                "source device certificate mismatch",
            ));
        }

        // N1-06: Verify client's Ed25519 open-proof signature over
        // `b"moondrop-terminal-open-v1\0proof\0" || nonce || exporter || ticket_sha256 || cert_sha256 || shell || cols || rows`.
        if !moondrop_terminal::auth::verify_terminal_open_proof_with_trusted_key(
            &trusted,
            &req.proof_pubkey_b64,
            &req.proof_sig_b64,
            &consumed.nonce,
            &binding.exporter,
            &req.ticket,
            actual_client_cert,
            shell_wire_tag(req.shell),
            grid.cols(),
            grid.rows(),
        ) {
            return Err(TerminalApiError::unauthorized(
                "invalid terminal Ed25519 open proof signature",
            ));
        }

        // Serialize JTI/floor updates with account replacement. Never hold this
        // guard while awaiting the agent or creating the shell.
        let account_guard = state.account_lock.lock().await;
        if self.openings.lock().unwrap().epochs != epochs
            || state.snapshot().policy_gen != persisted.policy_gen
            || claims.revocation_gen < self.min_revocation_gen()
            || claims.exp <= now()
            || consumed.expires_at <= now()
        {
            return Err(TerminalApiError::forbidden(
                "terminal authorization changed",
            ));
        }
        state
            .consume_control_jti(&claims.jti, claims.exp)
            .map_err(|_| TerminalApiError::unauthorized("replayed terminal ticket"))?;
        state.advance_revocation_gen(claims.revocation_gen);
        drop(account_guard);

        // Reclaim any already-expired exited sessions before checking semaphore capacity.
        self.reap_expired_and_idle_host_sessions();

        // N1-05: Atomically acquire one of the `MAX_SESSIONS_PER_TARGET` (2) semaphore permits
        // BEFORE spawning ConPTY / user agent (eliminates TOCTOU race!).
        let slot_permit = self
            .host_session_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| TerminalApiError::conflict("terminal session capacity full"))?;

        let sid = Uuid::new_v4().to_string();
        let session_token = random_hex_token();
        let cancelled = state.stop.child_token();
        let stale = || TerminalApiError::forbidden("terminal authorization changed");
        {
            let mut registry = self.openings.lock().unwrap();
            if registry.epochs != epochs
                || claims.revocation_gen < self.min_revocation_gen()
                || host_probe::session_state() != SessionState::Active
            {
                return Err(stale());
            }
            registry.pending.insert(
                sid.clone(),
                Opening {
                    source: claims.source_device_id.clone(),
                    revocation_gen: claims.revocation_gen,
                    epochs,
                    cancel: cancelled.clone(),
                },
            );
        }
        let _opening = OpeningGuard {
            registry: &self.openings,
            sid: sid.clone(),
        };
        let spawn = spawn_host_conpty_session(
            state,
            sid.clone(),
            session_token.clone(),
            claims.source_device_id,
            binding.exporter,
            claims.revocation_gen,
            req.shell,
            grid,
            epochs,
            slot_permit,
            self.revocation_tx.subscribe(),
        );
        let session = tokio::select! {
            biased;
            _ = cancelled.cancelled() => return Err(stale()),
            result = spawn => result?,
        };
        let pid = session.pid;
        {
            let mut registry = self.openings.lock().unwrap();
            let mut sessions = self.host_sessions.lock().unwrap();
            if !registry
                .pending
                .remove(&sid)
                .is_some_and(|o| o.epochs == registry.epochs && !o.cancel.is_cancelled())
                || claims.exp <= now()
                || !self.can_publish(state, &session, registry.epochs)
                || state.snapshot().account_id.as_deref() != Some(account_id)
            {
                session.close();
                return Err(stale());
            }
            sessions.insert(sid.clone(), session);
        }

        Ok(PeerTerminalOpenResponse {
            session_id: sid,
            session_token,
            shell: req.shell,
            cols: grid.cols(),
            rows: grid.rows(),
            pid,
        })
    }

    fn can_publish(
        &self,
        state: &Shared,
        session: &HostPtySession,
        epochs: TerminalEpochs,
    ) -> bool {
        let cfg = state.config();
        let snapshot = state.snapshot();
        session.epochs == epochs
            && session.revocation_gen >= self.min_revocation_gen()
            && cfg.allow_control
            && cfg.terminal.allows_source_device(&session.source_device_id)
            && snapshot.account_id.is_some()
            && (snapshot.device_id.as_ref() == Some(&session.source_device_id)
                || snapshot
                    .cached_devices
                    .iter()
                    .any(|p| p.device_id == session.source_device_id))
            && !state.stop.is_cancelled()
            && host_probe::session_state() == SessionState::Active
    }

    pub(crate) fn ready_session(&self, state: &Shared, sid: &str) -> Option<Arc<HostPtySession>> {
        let registry = self.openings.lock().unwrap();
        self.get_host_session_by_id(sid)
            .filter(|s| self.can_publish(state, s, registry.epochs))
    }

    pub(crate) fn get_host_session_by_id(&self, sid: &str) -> Option<Arc<HostPtySession>> {
        self.host_sessions.lock().unwrap().get(sid).cloned()
    }

    #[cfg(all(test, windows))]
    pub(crate) fn register_test_session(&self, sid: &str) -> Arc<HostPtySession> {
        let session = Arc::new(HostPtySession {
            session_token: "test".into(),
            source_device_id: "peer".into(),
            exporter: [1; 32],
            revocation_gen: self.min_revocation_gen(),
            opened_at: Instant::now(),
            last_activity: Mutex::new(Instant::now()),
            epochs: self.openings.lock().unwrap().epochs,
            pid: 0,
            input: HostInputHandle::AgentPipe {
                tx: mpsc::unbounded_channel().0,
                budget: Arc::new(Semaphore::new(1)),
            },
            queue: Arc::new(BoundedOutputQueue::new(QUEUE_LIMIT)),
            cancel: CancellationToken::new(),
            close_tx: mpsc::unbounded_channel().0,
        });
        self.host_sessions
            .lock()
            .unwrap()
            .insert(sid.into(), session.clone());
        session
    }

    pub(crate) fn reclaim_host_session(&self, sid: &str) {
        if let Some(session) = self.host_sessions.lock().unwrap().remove(sid) {
            session.close();
        }
    }

    fn lookup_host_session(
        &self,
        binding: &PeerTlsBinding,
        sid: &str,
        token: Option<&str>,
    ) -> Result<Arc<HostPtySession>, TerminalApiError> {
        let token = token.ok_or_else(|| TerminalApiError::unauthorized("missing session token"))?;
        if is_transfer_or_hmac_token(token) {
            return Err(TerminalApiError::unauthorized(
                "transfer tickets are rejected for terminal sessions",
            ));
        }
        let session = self
            .host_sessions
            .lock()
            .unwrap()
            .get(sid)
            .cloned()
            .ok_or_else(|| TerminalApiError::not_found("unknown terminal session"))?;
        let token_ok = ct_str_eq(&session.session_token, token);
        let tls_ok = binding.is_tls13 && bool::from(session.exporter.ct_eq(&binding.exporter));
        if !token_ok || !tls_ok {
            return Err(TerminalApiError::unauthorized(
                "terminal session authentication mismatch",
            ));
        }
        if session.revocation_gen < self.min_revocation_gen() {
            session.close();
            return Err(TerminalApiError::unauthorized("terminal session revoked"));
        }
        Ok(session)
    }

    pub async fn host_io(
        &self,
        binding: &PeerTlsBinding,
        sid: &str,
        token: Option<&str>,
        req: PeerTerminalIoRequest,
    ) -> Result<PeerTerminalIoResponse, TerminalApiError> {
        let session = self.lookup_host_session(binding, sid, token)?;
        if let Some(b64) = req.input_b64.as_deref() {
            let bytes = STANDARD
                .decode(b64)
                .map_err(|_| TerminalApiError::bad_request("invalid base64 stdin"))?;
            session.write_stdin(&bytes).await?;
        }
        let wait_ms = req.wait_ms.unwrap_or(0).min(MAX_POLL_WAIT_MS);
        let deadline = Instant::now() + Duration::from_millis(wait_ms);
        loop {
            let notified = session.queue.data_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            let drained = session.queue.drain_chunk(DATA_LIMIT);
            if !drained.bytes.is_empty() || drained.exited || Instant::now() >= deadline {
                // T-04 Phase 3: Remove session ONLY AFTER all buffered bytes have been drained
                // and the final `exited: true` payload is being returned!
                if drained.exited {
                    self.host_sessions.lock().unwrap().remove(sid);
                }
                return Ok(PeerTerminalIoResponse {
                    output_b64: STANDARD.encode(drained.bytes),
                    exited: drained.exited,
                    exit_code: drained.exit_code,
                });
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            let _ = tokio::time::timeout(remaining, notified).await;
        }
    }

    pub fn host_resize(
        &self,
        binding: &PeerTlsBinding,
        sid: &str,
        token: Option<&str>,
        req: TerminalResizeRequest,
    ) -> Result<(), TerminalApiError> {
        let session = self.lookup_host_session(binding, sid, token)?;
        let grid = GridSize::new(req.cols, req.rows)
            .map_err(|_| TerminalApiError::bad_request("invalid terminal grid size"))?;
        session.resize(grid)
    }

    pub fn host_close(
        &self,
        binding: &PeerTlsBinding,
        sid: &str,
        token: Option<&str>,
    ) -> Result<(), TerminalApiError> {
        let session = self.lookup_host_session(binding, sid, token)?;
        self.host_sessions.lock().unwrap().remove(sid);
        session.close();
        Ok(())
    }

    // -------------------------------------------------------------------------
    // Mode A — Client side (IPC `/v1/devices/{id}/terminal/open`, `/v1/terminal/{sid}/*`)
    // -------------------------------------------------------------------------

    pub async fn open_peer_terminal(
        &self,
        state: &Shared,
        device_id: &str,
        req: LocalTerminalOpenRequest,
    ) -> Result<LocalTerminalOpenResponse, TerminalApiError> {
        let cfg = state.config();
        let peer = state
            .snapshot()
            .peer(device_id)
            .cloned()
            .map_err(|_| TerminalApiError::not_found("unknown target device"))?;
        if peer.transfer_port == 0
            || peer
                .capabilities
                .as_ref()
                .is_some_and(|c| !c.can_host_terminal)
        {
            return Err(TerminalApiError::forbidden("目标设备不提供终端服务"));
        }
        let shell = req
            .shell
            .unwrap_or_else(|| parse_default_shell(&cfg.terminal.default_shell));
        let cols = req.cols.unwrap_or(120);
        let rows = req.rows.unwrap_or(36);
        let grid = GridSize::new(cols, rows)
            .map_err(|_| TerminalApiError::bad_request("invalid terminal grid size"))?;

        // Obtain an online terminal grant from the coordinator.
        let term_ticket = state.terminal_ticket(device_id).await.map_err(|e| {
            tracing::warn!("request terminal ticket failed: {e:#}");
            TerminalApiError::Status(
                StatusCode::BAD_GATEWAY,
                "无法从协调服务器获取应急终端票据，请确认协调服务在线且已登录",
            )
        })?;

        // Probe reachable peer routes using a normal route-probe transfer ticket.
        let probe_ticket = state.ticket(device_id).await.map_err(|_| {
            TerminalApiError::Status(StatusCode::BAD_GATEWAY, "获取设备探测凭证失败")
        })?;
        let probe = probe_device_routes(
            &peer,
            &cfg,
            &probe_ticket.ticket,
            &state.mesh.telemetry_snapshot(false).await,
        )
        .await
        .map_err(|_| TerminalApiError::Status(StatusCode::BAD_GATEWAY, "无法探测目标设备路由"))?;
        let route = probe.best.ok_or(TerminalApiError::Status(
            StatusCode::BAD_GATEWAY,
            "无法连接目标设备，请检查在线状态",
        ))?;
        if !route.ping.allow_control {
            return Err(TerminalApiError::forbidden("对方未允许远程控制"));
        }

        // T-09 + N1-06: Prefer official framed bidirectional QUIC (`moondrop-terminal-v1` ALPN +
        // `moondrop_terminal::protocol::{Codec, TerminalFrame}`) with mTLS client-cert auth and
        // Ed25519 open-proof whenever peer advertises QUIC.
        let client_identity = TerminalClientIdentity::from_state(state);
        if let Some(qport) = route.ping.quic_port {
            let quic_addr = SocketAddr::new(route.address.ip(), qport);
            match crate::quic_transport::open_framed_terminal(
                quic_addr,
                &peer.cert_sha256,
                &client_identity,
                &term_ticket.ticket,
                shell,
                grid,
            )
            .await
            {
                Ok((opened, quic_client)) => {
                    let local_sid = Uuid::new_v4().to_string();
                    let session = PeerClientSession {
                        transport: PeerTerminalTransport::Quic(quic_client),
                        peer_device_id: peer.device_id.clone(),
                        peer_device_name: peer.name.clone(),
                        shell: opened.shell,
                        vt: VtTerminal::new(grid),
                        pending_out: Vec::new(),
                        exited: false,
                        exit_code: None,
                    };
                    self.peer_sessions.lock().await.insert(
                        local_sid.clone(),
                        Arc::new(tokio::sync::Mutex::new(session)),
                    );
                    return Ok(LocalTerminalOpenResponse {
                        session_id: local_sid,
                        peer_device_id: peer.device_id,
                        peer_device_name: peer.name,
                        shell: opened.shell,
                        cols: opened.cols,
                        rows: opened.rows,
                        route_used: format!("QUIC {} {}", route.label, quic_addr),
                        remote_pid: opened.pid,
                    });
                }
                Err(crate::quic_transport::QuicTerminalOpenError::Denied(reason)) => {
                    tracing::debug!("QUIC framed terminal denied by host: {reason}");
                    return Err(TerminalApiError::forbidden("对方拒绝了应急终端会话请求"));
                }
                Err(err) if err.permits_fallback() => {
                    tracing::debug!(
                        "QUIC framed terminal unavailable on {quic_addr}, falling back to pinned TLS 1.3 HTTP: {err:?}"
                    );
                }
                Err(err) => {
                    tracing::warn!("terminal QUIC open failed without retry: {err:?}");
                    return Err(TerminalApiError::forbidden(
                        "终端认证、协议或会话确认失败，已停止重试",
                    ));
                }
            }
        }

        // N1-06: Dedicated pinned TLS 1.3 connection (`tokio_rustls`) so we directly extract
        // the RFC 8446 TLS 1.3 exporter, verify the host's challenge binding BEFORE sending
        // `/open`, prove mTLS client identity + Ed25519 signature, and keep `/challenge`,
        // `/open`, `/io`, `/resize`, and `DELETE` strictly on the same TLS 1.3 session!
        let mut client =
            PinnedTlsHttpClient::connect(route.address, &peer.cert_sha256, Some(&client_identity))
                .await
                .map_err(|e| {
                    tracing::debug!("pinned TLS 1.3 terminal connect failed: {e:#}");
                    TerminalApiError::Status(StatusCode::BAD_GATEWAY, "终端 TLS 1.3 握手失败")
                })?;

        let (ch_status, ch_body) = client
            .request_json(
                "POST",
                "/p2p/v1/terminal/challenge",
                Some(&term_ticket.ticket),
                None,
                Duration::from_secs(6),
            )
            .await
            .map_err(|_| TerminalApiError::Status(StatusCode::BAD_GATEWAY, "终端握手失败"))?;
        if ch_status == StatusCode::FORBIDDEN {
            return Err(TerminalApiError::forbidden(
                "对方未启用应急终端或已禁止远程控制",
            ));
        }
        if !ch_status.is_success() {
            return Err(TerminalApiError::unauthorized("终端挑战握手被拒绝"));
        }
        let challenge: PeerTerminalChallengeResponse = serde_json::from_slice(&ch_body)
            .map_err(|_| TerminalApiError::Status(StatusCode::BAD_GATEWAY, "无效的终端挑战响应"))?;

        // N1-06: Strictly verify non-empty 32-byte nonce & exact TLS 1.3 exporter binding
        // locally BEFORE transmitting the terminal ticket in `/open`!
        if challenge.nonce_b64.is_empty() || challenge.tls_binding_b64.is_empty() {
            return Err(TerminalApiError::unauthorized("无效的空终端挑战"));
        }
        let nonce_raw = URL_SAFE_NO_PAD
            .decode(&challenge.nonce_b64)
            .map_err(|_| TerminalApiError::unauthorized("终端挑战随机数解码失败"))?;
        let nonce: [u8; 32] = nonce_raw
            .try_into()
            .map_err(|_| TerminalApiError::unauthorized("终端挑战随机数长度无效"))?;
        if nonce == [0u8; 32] {
            return Err(TerminalApiError::unauthorized("拒绝全零终端挑战随机数"));
        }
        let exporter = client.exporter();
        let expected_binding = compute_tls_binding(&exporter, &peer.cert_sha256, &nonce);
        if !ct_str_eq(&expected_binding, &challenge.tls_binding_b64) {
            return Err(TerminalApiError::unauthorized(
                "TLS 1.3 终端信道绑定校验失败",
            ));
        }

        let open_binding_b64 = compute_open_binding(
            &exporter,
            &nonce,
            &term_ticket.ticket,
            shell,
            grid.cols(),
            grid.rows(),
        );
        let (proof_pubkey_b64, proof_sig_b64) = sign_terminal_open_proof(
            &client_identity.proof_signing_key,
            &nonce,
            &exporter,
            &term_ticket.ticket,
            &client_identity.cert_sha256,
            shell,
            grid.cols(),
            grid.rows(),
        );
        let open_payload = serde_json::to_vec(&PeerTerminalOpenRequest {
            ticket: term_ticket.ticket.clone(),
            challenge_id: challenge.challenge_id,
            nonce_b64: challenge.nonce_b64,
            tls_binding_b64: challenge.tls_binding_b64,
            open_binding_b64,
            proof_pubkey_b64,
            proof_sig_b64,
            shell,
            cols: grid.cols(),
            rows: grid.rows(),
        })
        .map_err(|_| TerminalApiError::Status(StatusCode::INTERNAL_SERVER_ERROR, "序列化失败"))?;

        let (open_status, open_body) = client
            .request_json(
                "POST",
                "/p2p/v1/terminal/open",
                Some(&term_ticket.ticket),
                Some(&open_payload),
                Duration::from_secs(8),
            )
            .await
            .map_err(|_| TerminalApiError::Status(StatusCode::BAD_GATEWAY, "打开远程终端失败"))?;
        match open_status {
            StatusCode::FORBIDDEN => {
                return Err(TerminalApiError::forbidden(
                    "对方未启用应急终端或当前桌面已锁屏",
                ))
            }
            StatusCode::UNAUTHORIZED => {
                return Err(TerminalApiError::unauthorized("远程终端鉴权未通过"))
            }
            StatusCode::CONFLICT => {
                return Err(TerminalApiError::conflict("对方应急终端会话数已达上限"))
            }
            s if !s.is_success() => {
                return Err(TerminalApiError::Status(
                    StatusCode::BAD_GATEWAY,
                    "远程终端启动失败",
                ))
            }
            _ => {}
        }
        let opened: PeerTerminalOpenResponse = serde_json::from_slice(&open_body)
            .map_err(|_| TerminalApiError::Status(StatusCode::BAD_GATEWAY, "无效的终端启动响应"))?;

        let local_sid = Uuid::new_v4().to_string();
        let session = PeerClientSession {
            transport: PeerTerminalTransport::TlsHttp {
                client: Box::new(client),
                remote_sid: opened.session_id,
                session_token: opened.session_token,
            },
            peer_device_id: peer.device_id.clone(),
            peer_device_name: peer.name.clone(),
            shell: opened.shell,
            vt: VtTerminal::new(grid),
            pending_out: Vec::new(),
            exited: false,
            exit_code: None,
        };
        self.peer_sessions.lock().await.insert(
            local_sid.clone(),
            Arc::new(tokio::sync::Mutex::new(session)),
        );

        Ok(LocalTerminalOpenResponse {
            session_id: local_sid,
            peer_device_id: peer.device_id,
            peer_device_name: peer.name,
            shell: opened.shell,
            cols: opened.cols,
            rows: opened.rows,
            route_used: format!("{} {}", route.label, route.address),
            remote_pid: opened.pid,
        })
    }

    pub async fn peer_terminal_write(
        &self,
        sid: &str,
        req: TerminalWriteRequest,
    ) -> Result<TerminalIoResponse, TerminalApiError> {
        let bytes = decode_write_payload(&req)?;
        let handle = self
            .peer_sessions
            .lock()
            .await
            .get(sid)
            .cloned()
            .ok_or_else(|| TerminalApiError::not_found("unknown terminal session"))?;
        let mut s = handle.lock().await;
        let (written, raw_bytes, exited, exit_code) = match &mut s.transport {
            PeerTerminalTransport::Quic(quic) => {
                let written = quic.write_stdin(&bytes).await.map_err(|_| {
                    TerminalApiError::Status(StatusCode::BAD_GATEWAY, "写入 QUIC 远程终端失败")
                })?;
                let drained = quic.poll_output(50).await;
                (written, drained.bytes, drained.exited, drained.exit_code)
            }
            PeerTerminalTransport::TlsHttp {
                client,
                remote_sid,
                session_token,
            } => {
                let written = bytes.len();
                let path = format!("/p2p/v1/terminal/{remote_sid}/io");
                let payload = serde_json::to_vec(&PeerTerminalIoRequest {
                    input_b64: Some(STANDARD.encode(bytes)),
                    wait_ms: Some(50),
                })
                .map_err(|_| {
                    TerminalApiError::Status(StatusCode::INTERNAL_SERVER_ERROR, "序列化失败")
                })?;
                let (status, resp_body) = client
                    .request_json(
                        "POST",
                        &path,
                        Some(session_token.as_str()),
                        Some(&payload),
                        Duration::from_secs(12),
                    )
                    .await
                    .map_err(|_| {
                        TerminalApiError::Status(StatusCode::BAD_GATEWAY, "终端传输中断")
                    })?;
                if matches!(
                    status,
                    StatusCode::UNAUTHORIZED | StatusCode::NOT_FOUND | StatusCode::GONE
                ) {
                    // N1-06: Clean up local peer session & zeroize VT state on 401/404/410!
                    s.vt.reset_and_zeroize();
                    drop(s);
                    self.peer_sessions.lock().await.remove(sid);
                    return Err(TerminalApiError::Status(status, "远程终端会话已失效"));
                }
                if !status.is_success() {
                    return Err(TerminalApiError::Status(status, "写入远程终端失败"));
                }
                let body: PeerTerminalIoResponse =
                    serde_json::from_slice(&resp_body).map_err(|_| {
                        TerminalApiError::Status(StatusCode::BAD_GATEWAY, "无效的终端输出响应")
                    })?;
                let raw = STANDARD.decode(&body.output_b64).unwrap_or_default();
                (written, raw, body.exited, body.exit_code)
            }
        };
        let mut combined = std::mem::take(&mut s.pending_out);
        if !raw_bytes.is_empty() {
            s.vt.feed(&raw_bytes);
            combined.extend_from_slice(&raw_bytes);
        }
        s.exited = exited;
        s.exit_code = exit_code;
        // N1-12: Clean up `peer_sessions` and zeroize VT state immediately when `exited == true`!
        if exited {
            s.vt.reset_and_zeroize();
            drop(s);
            self.peer_sessions.lock().await.remove(sid);
        }
        let text = String::from_utf8_lossy(&combined).into_owned();
        let out_b64 = STANDARD.encode(&combined);
        Ok(TerminalIoResponse {
            written,
            output_b64: out_b64,
            text,
            exited,
            exit_code,
        })
    }

    pub async fn peer_terminal_poll(
        &self,
        sid: &str,
        wait_ms: u64,
    ) -> Result<TerminalIoResponse, TerminalApiError> {
        let handle = self
            .peer_sessions
            .lock()
            .await
            .get(sid)
            .cloned()
            .ok_or_else(|| TerminalApiError::not_found("unknown terminal session"))?;
        let mut s = handle.lock().await;
        let (raw_bytes, exited, exit_code) = match &mut s.transport {
            PeerTerminalTransport::Quic(quic) => {
                let drained = quic.poll_output(wait_ms.min(MAX_POLL_WAIT_MS)).await;
                (drained.bytes, drained.exited, drained.exit_code)
            }
            PeerTerminalTransport::TlsHttp {
                client,
                remote_sid,
                session_token,
            } => {
                let path = format!("/p2p/v1/terminal/{remote_sid}/io");
                let payload = serde_json::to_vec(&PeerTerminalIoRequest {
                    input_b64: None,
                    wait_ms: Some(wait_ms.min(MAX_POLL_WAIT_MS)),
                })
                .map_err(|_| {
                    TerminalApiError::Status(StatusCode::INTERNAL_SERVER_ERROR, "序列化失败")
                })?;
                let (status, resp_body) = client
                    .request_json(
                        "POST",
                        &path,
                        Some(session_token.as_str()),
                        Some(&payload),
                        Duration::from_secs(6),
                    )
                    .await
                    .map_err(|_| {
                        TerminalApiError::Status(StatusCode::BAD_GATEWAY, "终端拉取中断")
                    })?;
                if matches!(
                    status,
                    StatusCode::UNAUTHORIZED | StatusCode::NOT_FOUND | StatusCode::GONE
                ) {
                    // N1-06: Clean up local peer session & zeroize VT state on 401/404/410!
                    s.vt.reset_and_zeroize();
                    drop(s);
                    self.peer_sessions.lock().await.remove(sid);
                    return Err(TerminalApiError::Status(status, "terminal session closed"));
                }
                if !status.is_success() {
                    return Err(TerminalApiError::Status(status, "拉取远程终端输出失败"));
                }
                let body: PeerTerminalIoResponse =
                    serde_json::from_slice(&resp_body).map_err(|_| {
                        TerminalApiError::Status(StatusCode::BAD_GATEWAY, "无效的终端输出响应")
                    })?;
                let raw = STANDARD.decode(&body.output_b64).unwrap_or_default();
                (raw, body.exited, body.exit_code)
            }
        };
        let mut combined = std::mem::take(&mut s.pending_out);
        if !raw_bytes.is_empty() {
            s.vt.feed(&raw_bytes);
            combined.extend_from_slice(&raw_bytes);
        }
        s.exited = exited;
        s.exit_code = exit_code;
        if exited {
            s.vt.reset_and_zeroize();
            drop(s);
            self.peer_sessions.lock().await.remove(sid);
        }
        let text = String::from_utf8_lossy(&combined).into_owned();
        let out_b64 = STANDARD.encode(&combined);
        Ok(TerminalIoResponse {
            written: 0,
            output_b64: out_b64,
            text,
            exited,
            exit_code,
        })
    }

    pub async fn peer_terminal_resize(
        &self,
        sid: &str,
        req: TerminalResizeRequest,
    ) -> Result<(), TerminalApiError> {
        let grid = GridSize::new(req.cols, req.rows)
            .map_err(|_| TerminalApiError::bad_request("invalid terminal grid size"))?;
        let handle = self
            .peer_sessions
            .lock()
            .await
            .get(sid)
            .cloned()
            .ok_or_else(|| TerminalApiError::not_found("unknown terminal session"))?;
        let mut s = handle.lock().await;
        match &mut s.transport {
            PeerTerminalTransport::Quic(quic) => {
                quic.resize(grid).await.map_err(|_| {
                    TerminalApiError::Status(StatusCode::BAD_GATEWAY, "调整 QUIC 终端尺寸失败")
                })?;
            }
            PeerTerminalTransport::TlsHttp {
                client,
                remote_sid,
                session_token,
            } => {
                let path = format!("/p2p/v1/terminal/{remote_sid}/resize");
                let payload = serde_json::to_vec(&req).map_err(|_| {
                    TerminalApiError::Status(StatusCode::INTERNAL_SERVER_ERROR, "序列化失败")
                })?;
                let (status, _) = client
                    .request_json(
                        "POST",
                        &path,
                        Some(session_token.as_str()),
                        Some(&payload),
                        Duration::from_secs(4),
                    )
                    .await
                    .map_err(|_| {
                        TerminalApiError::Status(StatusCode::BAD_GATEWAY, "终端尺寸同步失败")
                    })?;
                if matches!(
                    status,
                    StatusCode::UNAUTHORIZED | StatusCode::NOT_FOUND | StatusCode::GONE
                ) {
                    s.vt.reset_and_zeroize();
                    drop(s);
                    self.peer_sessions.lock().await.remove(sid);
                    return Err(TerminalApiError::Status(status, "远程终端会话已失效"));
                }
                if !status.is_success() {
                    return Err(TerminalApiError::Status(status, "调整终端尺寸失败"));
                }
            }
        }
        s.vt.resize(grid);
        Ok(())
    }

    pub async fn peer_terminal_close(&self, sid: &str) -> Result<(), TerminalApiError> {
        let handle = self
            .peer_sessions
            .lock()
            .await
            .remove(sid)
            .ok_or_else(|| TerminalApiError::not_found("unknown terminal session"))?;
        let mut s = handle.lock().await;
        match &mut s.transport {
            PeerTerminalTransport::Quic(quic) => {
                quic.close().await;
            }
            PeerTerminalTransport::TlsHttp {
                client,
                remote_sid,
                session_token,
            } => {
                let path = format!("/p2p/v1/terminal/{remote_sid}");
                let _ = client
                    .request_json(
                        "DELETE",
                        &path,
                        Some(session_token.as_str()),
                        None,
                        Duration::from_secs(3),
                    )
                    .await;
            }
        }
        s.vt.reset_and_zeroize();
        Ok(())
    }

    // -------------------------------------------------------------------------
    // Mode B — Local SSH profiles (DPAPI) & live SSH sessions (`/v1/ssh/*`)
    // -------------------------------------------------------------------------

    fn ssh_profiles_path(&self) -> PathBuf {
        self.data_dir.join("terminal").join("ssh_profiles.json")
    }

    fn ssh_creds_dir(&self) -> Result<PathBuf> {
        let dir = std::path::absolute(self.data_dir.join("terminal").join("creds"))?;
        std::fs::create_dir_all(&dir)?;
        Ok(dir)
    }

    fn shared_host_keys(&self) -> Result<HostKeys, TerminalApiError> {
        let mut guard = self.ssh_host_keys.lock().unwrap();
        if let Some(existing) = guard.as_ref() {
            return Ok(existing.clone());
        }
        #[cfg(windows)]
        let opened = {
            let creds_dir = self.ssh_creds_dir().map_err(|_| {
                TerminalApiError::Status(StatusCode::INTERNAL_SERVER_ERROR, "SSH 目录初始化失败")
            })?;
            HostKeys::open(&creds_dir).map_err(|_| {
                TerminalApiError::Status(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "无法打开 SSH 主机密钥库",
                )
            })?
        };
        #[cfg(not(windows))]
        let opened = HostKeys::default();
        *guard = Some(opened.clone());
        Ok(opened)
    }

    pub fn list_ssh_profiles_api(&self) -> Result<Vec<SshProfileDto>, TerminalApiError> {
        ensure_not_service_session_for_ssh()?;
        self.list_ssh_profiles().map_err(|_| {
            TerminalApiError::Status(StatusCode::INTERNAL_SERVER_ERROR, "读取 SSH 配置失败")
        })
    }

    pub fn list_ssh_profiles(&self) -> Result<Vec<SshProfileDto>> {
        if ensure_not_service_session_for_ssh().is_err() {
            bail!("SSH 客户端需在交互式用户进程中运行");
        }
        let _guard = self.ssh_profiles_lock.lock().unwrap();
        let path = self.ssh_profiles_path();
        if !path.try_exists()? {
            return Ok(Vec::new());
        }
        let bytes = std::fs::read(&path)?;
        Ok(serde_json::from_slice(&bytes)?)
    }

    pub fn save_ssh_profile(
        &self,
        mut req: SaveSshProfileRequest,
    ) -> Result<SshProfileDto, TerminalApiError> {
        ensure_not_service_session_for_ssh()?;
        if req.label.trim().is_empty()
            || req.username.trim().is_empty()
            || req.port == 0
            || (req.host.trim().is_empty() && req.target_device_id.is_none())
        {
            return Err(TerminalApiError::bad_request("invalid SSH profile fields"));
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

        // Persist secret ONLY via Windows DPAPI CredentialStore (never written to JSON).
        #[cfg(windows)]
        {
            let should_store = req.save_secret
                || req.password.as_deref().is_some_and(|p| !p.is_empty())
                || req
                    .private_key_path
                    .as_deref()
                    .is_some_and(|p| !p.trim().is_empty());
            if should_store {
                let creds_dir = self.ssh_creds_dir().map_err(|_| {
                    TerminalApiError::Status(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "SSH 凭据目录初始化失败",
                    )
                })?;
                let store = moondrop_terminal::cred_store::CredentialStore::new(&creds_dir)
                    .map_err(|_| {
                        TerminalApiError::Status(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "无法打开 DPAPI 凭据库",
                        )
                    })?;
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
                        store.save(&dto.id, dto.port, &cred).map_err(|_| {
                            TerminalApiError::Status(
                                StatusCode::INTERNAL_SERVER_ERROR,
                                "保存 SSH 私钥凭据失败",
                            )
                        })?;
                    }
                } else if let Some(password) = req.password.take().filter(|s| !s.is_empty()) {
                    let cred = moondrop_terminal::cred_store::Credential::Password {
                        username: dto.username.clone(),
                        password,
                    };
                    store.save(&dto.id, dto.port, &cred).map_err(|_| {
                        TerminalApiError::Status(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "保存 SSH 密码凭据失败",
                        )
                    })?;
                }
            }
        }

        let _guard = self.ssh_profiles_lock.lock().unwrap();
        let path = self.ssh_profiles_path();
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
        let encoded = serde_json::to_vec_pretty(&profiles).map_err(|_| {
            TerminalApiError::Status(StatusCode::INTERNAL_SERVER_ERROR, "序列化 SSH 配置失败")
        })?;
        atomic_write(&path, &encoded).map_err(|_| {
            TerminalApiError::Status(StatusCode::INTERNAL_SERVER_ERROR, "写入 SSH 配置失败")
        })?;
        Ok(dto)
    }

    pub fn delete_ssh_profile(&self, id: &str) -> Result<(), TerminalApiError> {
        ensure_not_service_session_for_ssh()?;
        let removed_port = {
            let _guard = self.ssh_profiles_lock.lock().unwrap();
            let path = self.ssh_profiles_path();
            if !path.exists() {
                return Err(TerminalApiError::not_found("SSH profile not found"));
            }
            let mut profiles: Vec<SshProfileDto> = std::fs::read(&path)
                .ok()
                .and_then(|b| serde_json::from_slice(&b).ok())
                .unwrap_or_default();
            let Some(pos) = profiles.iter().position(|p| p.id == id) else {
                return Err(TerminalApiError::not_found("SSH profile not found"));
            };
            let removed = profiles.remove(pos);
            let encoded = serde_json::to_vec_pretty(&profiles).map_err(|_| {
                TerminalApiError::Status(StatusCode::INTERNAL_SERVER_ERROR, "序列化 SSH 配置失败")
            })?;
            atomic_write(&path, &encoded).map_err(|_| {
                TerminalApiError::Status(StatusCode::INTERNAL_SERVER_ERROR, "写入 SSH 配置失败")
            })?;
            removed.port
        };
        #[cfg(windows)]
        if let Ok(creds_dir) = self.ssh_creds_dir() {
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
        Ok(())
    }

    #[cfg(windows)]
    pub fn has_saved_ssh_secret(&self, profile_id: &str, port: u16) -> bool {
        let Ok(creds_dir) = self.ssh_creds_dir() else {
            return false;
        };
        let Ok(store) = moondrop_terminal::cred_store::CredentialStore::new(&creds_dir) else {
            return false;
        };
        store
            .load(
                profile_id,
                port,
                moondrop_terminal::cred_store::AuthMode::Password,
            )
            .is_some()
            || store
                .load(
                    profile_id,
                    port,
                    moondrop_terminal::cred_store::AuthMode::PrivateKey,
                )
                .is_some()
    }

    pub async fn connect_ssh(
        &self,
        state: &Shared,
        req: SshConnectRequest,
    ) -> Result<SshConnectResponse, TerminalApiError> {
        ensure_not_service_session_for_ssh()?;
        let cfg = state.config();
        if !cfg.terminal.allow_ssh_client {
            return Err(TerminalApiError::forbidden(
                "SSH client disabled in settings",
            ));
        }
        let grid = GridSize::new(req.cols, req.rows)
            .map_err(|_| TerminalApiError::bad_request("invalid terminal grid size"))?;
        let profile = if let Some(ref pid) = req.profile_id {
            self.list_ssh_profiles()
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
            return Err(TerminalApiError::bad_request("missing SSH username"));
        }

        let auth = resolve_ssh_auth(&self.data_dir, &req, profile.as_ref(), port)?;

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
            let persisted = state.snapshot();
            let peer = persisted
                .peer(dev_id)
                .map_err(|_| TerminalApiError::not_found("unknown SSH target device"))?;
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
            let local_ifaces =
                host_probe::interfaces(persisted.mesh_config.as_ref(), state.bind.ip());
            let local_v4s: Vec<Ipv4Addr> = local_ifaces
                .lan
                .iter()
                .filter_map(|s| s.parse().ok())
                .collect();
            let mut lan = Vec::new();
            for raw in &peer.lan_addrs {
                if let Ok(peer_ip) = raw
                    .split('/')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .parse::<Ipv4Addr>()
                {
                    for &local_ip in &local_v4s {
                        lan.push((peer_ip, local_ip, 24u8));
                    }
                }
            }
            let mesh_ip = peer
                .mesh_ip
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or(&peer.mesh_ipv4);
            let mesh: Vec<IpAddr> = mesh_ip
                .split('/')
                .next()
                .and_then(|s| s.trim().parse().ok())
                .into_iter()
                .collect();
            let cands = ssh::candidates(port, None, &v6, &lan, &mesh)
                .map_err(|_| TerminalApiError::bad_request("no usable SSH route for device"))?;
            (dev_id.clone(), cands)
        } else if let Some(host_str) = manual_host {
            let addr = resolve_manual_socket_addr(&host_str, port)
                .await
                .map_err(|_| TerminalApiError::bad_request("invalid or unresolvable SSH host"))?;
            let cands = ssh::candidates(port, Some(addr), &[], &[], &[])
                .map_err(|_| TerminalApiError::bad_request("invalid SSH endpoint"))?;
            let key = req
                .profile_id
                .clone()
                .unwrap_or_else(|| format!("host:{host_str}"));
            (key, cands)
        } else {
            return Err(TerminalApiError::bad_request(
                "either target_device_id or host is required",
            ));
        };

        // N1-11: Reuse ONE shared HostKeys handle on TerminalManager (eliminating concurrent
        // `.pins` clobber races) and pass `trust_host_fingerprint` directly into
        // `Session::connect_with_options` so `Handler::check_server_key` verifies the server's
        // actually presented key BEFORE persisting any pin (NEVER pre-confirming before connect!).
        let host_keys = self.shared_host_keys()?;
        let ssh_options = match req
            .trust_host_fingerprint
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(fp) => SshOptions::trust_tofu(fp),
            None => SshOptions::default(),
        };

        let session = ssh::Session::connect_with_options(
            &device_key,
            &options,
            &host_keys,
            &username,
            auth,
            grid,
            ssh_options,
        )
        .await
        .map_err(|err| match err {
            ssh::Error::Untrusted(p) => TerminalApiError::HostKeyUntrusted(p),
            ssh::Error::Changed(p) => TerminalApiError::HostKeyChanged(p),
            ssh::Error::Authentication => {
                TerminalApiError::unauthorized("SSH 用户名或凭据认证失败")
            }
            ssh::Error::PrivateKey => TerminalApiError::bad_request("无法读取 SSH 私钥文件"),
            ssh::Error::Offline => {
                TerminalApiError::Status(StatusCode::BAD_GATEWAY, "无法连接到 SSH 主机")
            }
            _ => TerminalApiError::Status(StatusCode::BAD_GATEWAY, "SSH 连接建立失败"),
        })?;

        let endpoint = session.endpoint.addr.to_string();
        let route = format!("{:?}", session.endpoint.route);
        let sid = Uuid::new_v4().to_string();
        let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<SshActorCmd>();
        let queue = Arc::new(BoundedOutputQueue::new(QUEUE_LIMIT));
        let cancel = state.stop.child_token();

        let queue_bg = queue.clone();
        let cancel_bg = cancel.clone();
        let state_bg = state.clone();
        let sid_bg = sid.clone();
        state.tasks.spawn(async move {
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
                    // T-06: Bounded drain deadline after Eof/Exit if remote never sends Close.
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
                    // T-06 & T-07: Use `recv_raw()` to forward authentic raw bytes with backpressure
                    // and keep reading through `Eof -> ExitStatus -> Closed`!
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
                            // T-06: Do NOT close on Eof; keep reading so ExitStatus(37) -> Close arrives!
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
            // T-04 Phase 1: Mark exited while keeping session in map for consumer drain!
            queue_bg.mark_exited(exit_code, None);
            // T-04 Phase 3: Reap abandoned SSH session after bounded TTL.
            let st_reap = state_bg.clone();
            let sid_reap = sid_bg.clone();
            let q_reap = queue_bg.clone();
            state_bg.tasks.spawn(async move {
                tokio::time::sleep(EXIT_RETAIN_TTL).await;
                if q_reap.should_reclaim(EXIT_RETAIN_TTL) {
                    st_reap.terminal.ssh_sessions.lock().await.remove(&sid_reap);
                }
            });
        });

        self.ssh_sessions.lock().await.insert(
            sid.clone(),
            Arc::new(SshClientSession {
                cmd_tx,
                queue,
                cancel,
            }),
        );

        Ok(SshConnectResponse {
            session_id: sid,
            endpoint,
            route,
            cols: grid.cols(),
            rows: grid.rows(),
        })
    }

    pub async fn ssh_write(
        &self,
        sid: &str,
        req: TerminalWriteRequest,
    ) -> Result<TerminalIoResponse, TerminalApiError> {
        ensure_not_service_session_for_ssh()?;
        let bytes = decode_write_payload(&req)?;
        let written = bytes.len();
        let session = self
            .ssh_sessions
            .lock()
            .await
            .get(sid)
            .cloned()
            .ok_or_else(|| TerminalApiError::not_found("unknown SSH session"))?;
        let (tx, rx) = oneshot::channel();
        session
            .cmd_tx
            .send(SshActorCmd::Write(bytes, tx))
            .map_err(|_| TerminalApiError::Status(StatusCode::GONE, "SSH session closed"))?;
        rx.await
            .map_err(|_| TerminalApiError::Status(StatusCode::GONE, "SSH session closed"))?
            .map_err(|_| TerminalApiError::Status(StatusCode::BAD_GATEWAY, "SSH 写入失败"))?;
        let drained = session.queue.drain_chunk(DATA_LIMIT);
        if drained.exited {
            self.ssh_sessions.lock().await.remove(sid);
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

    pub async fn ssh_poll(
        &self,
        sid: &str,
        wait_ms: u64,
    ) -> Result<TerminalIoResponse, TerminalApiError> {
        ensure_not_service_session_for_ssh()?;
        let session = self
            .ssh_sessions
            .lock()
            .await
            .get(sid)
            .cloned()
            .ok_or_else(|| TerminalApiError::not_found("unknown SSH session"))?;
        let deadline = Instant::now() + Duration::from_millis(wait_ms.min(MAX_POLL_WAIT_MS));
        loop {
            let notified = session.queue.data_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            let drained = session.queue.drain_chunk(DATA_LIMIT);
            if !drained.bytes.is_empty() || drained.exited || Instant::now() >= deadline {
                // T-04 Phase 3: Remove session ONLY AFTER all buffered output is drained
                // and the final `exited: true` payload has been delivered!
                if drained.exited {
                    self.ssh_sessions.lock().await.remove(sid);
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

    pub async fn ssh_resize(
        &self,
        sid: &str,
        req: TerminalResizeRequest,
    ) -> Result<(), TerminalApiError> {
        ensure_not_service_session_for_ssh()?;
        let grid = GridSize::new(req.cols, req.rows)
            .map_err(|_| TerminalApiError::bad_request("invalid terminal grid size"))?;
        let session = self
            .ssh_sessions
            .lock()
            .await
            .get(sid)
            .cloned()
            .ok_or_else(|| TerminalApiError::not_found("unknown SSH session"))?;
        let (tx, rx) = oneshot::channel();
        session
            .cmd_tx
            .send(SshActorCmd::Resize(grid, tx))
            .map_err(|_| TerminalApiError::Status(StatusCode::GONE, "SSH session closed"))?;
        rx.await
            .map_err(|_| TerminalApiError::Status(StatusCode::GONE, "SSH session closed"))?
            .map_err(|_| TerminalApiError::Status(StatusCode::BAD_GATEWAY, "SSH 尺寸调整失败"))?;
        Ok(())
    }

    pub async fn ssh_close(&self, sid: &str) -> Result<(), TerminalApiError> {
        ensure_not_service_session_for_ssh()?;
        let session = self
            .ssh_sessions
            .lock()
            .await
            .remove(sid)
            .ok_or_else(|| TerminalApiError::not_found("unknown SSH session"))?;
        let (tx, rx) = oneshot::channel();
        let _ = session.cmd_tx.send(SshActorCmd::Close(tx));
        session.cancel.cancel();
        session.queue.close_consumer();
        let _ = tokio::time::timeout(Duration::from_secs(2), rx).await;
        Ok(())
    }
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

fn resolve_ssh_auth(
    data_dir: &Path,
    req: &SshConnectRequest,
    profile: Option<&SshProfileDto>,
    port: u16,
) -> Result<Auth, TerminalApiError> {
    if let Some(key_path) = req
        .private_key_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Ok(Auth::PrivateKey {
            path: PathBuf::from(key_path),
            passphrase: req.password.clone().map(Into::into),
        });
    }
    if let Some(pass) = req.password.clone().filter(|s| !s.is_empty()) {
        return Ok(Auth::Password(pass.into()));
    }
    #[cfg(windows)]
    if let Some(prof) = profile {
        let creds_dir =
            std::path::absolute(data_dir.join("terminal").join("creds")).map_err(|_| {
                TerminalApiError::Status(StatusCode::INTERNAL_SERVER_ERROR, "path error")
            })?;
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
                ref password, ..
            }) = store.load(
                &prof.id,
                port,
                moondrop_terminal::cred_store::AuthMode::Password,
            ) {
                return Ok(Auth::Password(password.clone().into()));
            }
        }
    }
    #[cfg(not(windows))]
    let _ = (data_dir, profile, port);
    Err(TerminalApiError::bad_request(
        "SSH authentication credentials required",
    ))
}

// -----------------------------------------------------------------------------
// T-01: Interactive Non-Elevated User-Session Terminal Agent (`--terminal-agent`)
// -----------------------------------------------------------------------------

#[cfg(windows)]
const AGENT_TAG_PID: u8 = 0;
#[cfg(windows)]
const AGENT_TAG_OUTPUT: u8 = 1;
#[cfg(windows)]
const AGENT_TAG_EXIT: u8 = 2;
#[cfg(windows)]
const AGENT_TAG_ERROR: u8 = 3;
#[cfg(windows)]
const AGENT_TAG_STDIN: u8 = 4;
#[cfg(windows)]
const AGENT_TAG_RESIZE: u8 = 5;
#[cfg(windows)]
const AGENT_TAG_CLOSE: u8 = 6;

#[cfg(windows)]
async fn write_agent_frame(
    w: &mut (impl tokio::io::AsyncWrite + Unpin),
    tag: u8,
    payload: &[u8],
) -> Result<()> {
    use tokio::io::AsyncWriteExt;
    ensure!(payload.len() <= DATA_LIMIT, "agent frame too large");
    let mut header = [0u8; 5];
    header[0] = tag;
    header[1..5].copy_from_slice(&(payload.len() as u32).to_be_bytes());
    tokio::time::timeout(WRITE_STALL, async {
        w.write_all(&header).await?;
        if !payload.is_empty() {
            w.write_all(payload).await?;
        }
        w.flush().await
    })
    .await
    .map_err(|_| anyhow!("terminal agent pipe write stalled"))??;
    Ok(())
}

#[cfg(windows)]
async fn read_agent_frame(
    r: &mut (impl tokio::io::AsyncRead + Unpin),
) -> Result<Option<(u8, Vec<u8>)>> {
    use tokio::io::AsyncReadExt;
    let mut header = [0u8; 5];
    if r.read(&mut header[..1]).await? == 0 {
        return Ok(None);
    }
    r.read_exact(&mut header[1..]).await?;
    let tag = header[0];
    let len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
    ensure!(len <= DATA_LIMIT, "invalid agent frame length");
    let mut payload = vec![0u8; len];
    if len > 0 {
        r.read_exact(&mut payload).await?;
    }
    Ok(Some((tag, payload)))
}

/// Interactive non-elevated user-session ConPTY agent entry point (`--terminal-agent`, `T-01`).
///
/// Spawned in the active console session via `WTSQueryUserToken` when the daemon runs
/// inside Windows Service Session 0. Preserves `AgentUser::verify()` intact (NEVER runs
/// in Session 0, NEVER elevates, NEVER falls back to LocalSystem).
#[cfg(windows)]
pub async fn run_terminal_agent(
    channel: Uuid,
    parent_pid: u32,
    shell: TerminalShellKind,
    cols: u16,
    rows: u16,
) -> Result<()> {
    use moondrop_terminal::conpty::{AgentUser, ConPty, Event as ConPtyEvent};

    ensure!(
        !crate::desktop_win::service_session()?,
        "terminal agent must run in an interactive non-elevated user session"
    );
    let grid = GridSize::new(cols, rows).map_err(|_| anyhow!("invalid grid size"))?;
    // N1-07: Daemon owns the locked pipe server; agent connects as client with SECURITY_ANONYMOUS
    // verifying `GetNamedPipeServerProcessId == parent_pid`!
    let pipe =
        crate::desktop_win::connect_terminal_agent_pipe_as_client(channel, parent_pid).await?;
    let (mut pipe_rd, mut pipe_wr) = tokio::io::split(pipe);

    let user = match AgentUser::current() {
        Ok(u) => u,
        Err(err) => {
            let _ =
                write_agent_frame(&mut pipe_wr, AGENT_TAG_ERROR, err.to_string().as_bytes()).await;
            return Err(err.into());
        }
    };
    let mut pty = match ConPty::spawn(&user, to_terminal_shell(shell), grid) {
        Ok(p) => p,
        Err(err) => {
            let _ =
                write_agent_frame(&mut pipe_wr, AGENT_TAG_ERROR, err.to_string().as_bytes()).await;
            return Err(err.into());
        }
    };
    let pty_input = pty.input_handle()?;
    let pid = pty.pid();
    write_agent_frame(&mut pipe_wr, AGENT_TAG_PID, &pid.to_be_bytes()).await?;

    enum AgentOutMsg {
        Output(Vec<u8>),
        Exit(u32),
        Error(String),
    }

    let (out_tx, mut out_rx) = mpsc::channel::<AgentOutMsg>(32);
    let cancel = CancellationToken::new();
    let cancel_pty = cancel.clone();

    let rt = tokio::runtime::Handle::current();
    let pty_thread = std::thread::Builder::new()
        .name("moondrop-term-agent-pty".into())
        .spawn(move || {
            loop {
                if cancel_pty.is_cancelled() {
                    let _ = pty.cancel();
                    break;
                }
                match pty.recv(Duration::from_millis(25)) {
                    Ok(ConPtyEvent::Output(bytes)) => {
                        if !rt.block_on(send_agent_output(
                            &out_tx,
                            AgentOutMsg::Output(bytes.to_vec()),
                            &cancel_pty,
                        )) {
                            let _ = pty.cancel();
                            break;
                        }
                    }
                    Ok(ConPtyEvent::Exit(code)) => {
                        let _ = rt.block_on(send_agent_output(
                            &out_tx,
                            AgentOutMsg::Exit(code),
                            &cancel_pty,
                        ));
                        break;
                    }
                    Ok(ConPtyEvent::Timeout) => {}
                    Err(err) => {
                        let _ = rt.block_on(send_agent_output(
                            &out_tx,
                            AgentOutMsg::Error(err.to_string()),
                            &cancel_pty,
                        ));
                        break;
                    }
                }
            }
            let _ = pty.cancel();
        })?;

    let cancel_in = cancel.clone();
    let inbound_task = tokio::spawn(async move {
        loop {
            let frame = tokio::select! {
                _ = cancel_in.cancelled() => break,
                res = read_agent_frame(&mut pipe_rd) => match res {
                    Ok(Some(f)) => f,
                    _ => break,
                },
            };
            match frame.0 {
                AGENT_TAG_STDIN => {
                    // T-02: Byte-bounded async ConPTY input with 10s WRITE_STALL backpressure.
                    if pty_input.write_async(&frame.1).await.is_err() {
                        break;
                    }
                }
                AGENT_TAG_RESIZE => {
                    if let Ok(sz) = GridSize::decode(&frame.1) {
                        if pty_input.resize(sz).is_err() {
                            break;
                        }
                    }
                }
                AGENT_TAG_CLOSE => break,
                _ => break,
            }
        }
        cancel_in.cancel();
    });

    // N1-10: Label outer loop `'pump:` so a dead-pipe write failure immediately exits the
    // pump instead of stalling up to 32 * WRITE_STALL (320s) draining queued output!
    'pump: while let Some(msg) = out_rx.recv().await {
        match msg {
            AgentOutMsg::Output(bytes) => {
                for chunk in bytes.chunks(DATA_LIMIT) {
                    if write_agent_frame(&mut pipe_wr, AGENT_TAG_OUTPUT, chunk)
                        .await
                        .is_err()
                    {
                        cancel.cancel();
                        break 'pump;
                    }
                }
            }
            AgentOutMsg::Exit(code) => {
                let _ = write_agent_frame(&mut pipe_wr, AGENT_TAG_EXIT, &code.to_be_bytes()).await;
                break 'pump;
            }
            AgentOutMsg::Error(err) => {
                let _ = write_agent_frame(&mut pipe_wr, AGENT_TAG_ERROR, err.as_bytes()).await;
                break 'pump;
            }
        }
    }

    drop(out_rx);
    cancel.cancel();
    inbound_task.abort();
    let _ = inbound_task.await;
    let _ = tokio::task::spawn_blocking(move || pty_thread.join()).await;
    Ok(())
}

#[cfg(windows)]
#[allow(clippy::too_many_arguments)]
async fn spawn_host_conpty_via_user_agent(
    state: &Shared,
    sid: String,
    session_token: String,
    source_device_id: String,
    exporter: [u8; 32],
    revocation_gen: u64,
    shell: TerminalShellKind,
    grid: GridSize,
    epochs: TerminalEpochs,
    slot_permit: OwnedSemaphorePermit,
    mut revocation_rx: watch::Receiver<u64>,
) -> Result<Arc<HostPtySession>, TerminalApiError> {
    let channel = Uuid::new_v4();
    let shell_arg = match shell {
        TerminalShellKind::PowerShell => "powershell",
        TerminalShellKind::Cmd => "cmd",
    };
    // N1-07: Daemon creates locked `SY + target_user_sid` pipe BEFORE spawning child with
    // private env var `MOONDROP_TERM_AGENT_CHANNEL` (never in argv), then loops accepting
    // until `expected_agent_pid` connects.
    let (agent, pipe_server) = crate::desktop_win::NonElevatedAgentChild::spawn(
        channel,
        std::process::id(),
        shell_arg,
        grid.cols(),
        grid.rows(),
    )
    .map_err(|e| {
        tracing::warn!("failed to spawn non-elevated terminal agent: {e:#}");
        TerminalApiError::forbidden("terminal requires logged-in non-elevated interactive user")
    })?;
    let agent = ProcessSlot {
        process: agent,
        _permit: slot_permit,
    };
    let agent_pid = agent.process.pid();
    let pipe = crate::desktop_win::accept_verified_terminal_agent_pipe(pipe_server, agent_pid)
        .await
        .map_err(|e| {
            tracing::warn!("terminal agent pipe handshake failed: {e:#}");
            TerminalApiError::forbidden("failed to connect to interactive terminal agent")
        })?;
    let (mut pipe_rd, mut pipe_wr) = tokio::io::split(pipe);

    // Receive initial PID (or AgentUser::verify failure error) from the non-elevated agent.
    let first = tokio::time::timeout(Duration::from_secs(6), read_agent_frame(&mut pipe_rd))
        .await
        .map_err(|_| TerminalApiError::forbidden("terminal agent startup timeout"))?
        .map_err(|_| TerminalApiError::forbidden("terminal agent startup failed"))?
        .ok_or_else(|| TerminalApiError::forbidden("terminal agent exited before ready"))?;
    let pid = match first.0 {
        AGENT_TAG_PID if first.1.len() == 4 => {
            u32::from_be_bytes([first.1[0], first.1[1], first.1[2], first.1[3]])
        }
        AGENT_TAG_ERROR => {
            tracing::warn!(
                "non-elevated terminal agent rejected spawn: {}",
                String::from_utf8_lossy(&first.1)
            );
            return Err(TerminalApiError::forbidden(
                "failed to spawn non-elevated ConPTY shell",
            ));
        }
        _ => {
            return Err(TerminalApiError::forbidden(
                "unexpected startup frame from terminal agent",
            ));
        }
    };

    let (in_tx, mut in_rx) = mpsc::unbounded_channel::<AgentInMsg>();
    let budget = Arc::new(Semaphore::new(QUEUE_LIMIT));
    let queue = Arc::new(BoundedOutputQueue::new(QUEUE_LIMIT));
    let cancel = state.stop.child_token();
    let (close_tx, mut close_rx) = mpsc::unbounded_channel::<()>();

    let queue_bg = queue.clone();
    let cancel_bg = cancel.clone();
    let state_bg = state.clone();
    let sid_bg = sid.clone();

    state.tasks.spawn(async move {
        let agent_guard = agent;
        let writer_cancel = cancel_bg.clone();
        let writer_task = tokio::spawn(async move {
            loop {
                let msg = tokio::select! {
                    biased;
                    _ = writer_cancel.cancelled() => break,
                    _ = close_rx.recv() => {
                        let _ = write_agent_frame(&mut pipe_wr, AGENT_TAG_CLOSE, &[]).await;
                        break;
                    }
                    item = in_rx.recv() => match item {
                        Some(m) => m,
                        None => break,
                    },
                };
                match msg {
                    AgentInMsg::Stdin(data, _permit) => {
                        if write_agent_frame(&mut pipe_wr, AGENT_TAG_STDIN, &data)
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                    AgentInMsg::Resize(sz) => {
                        if write_agent_frame(&mut pipe_wr, AGENT_TAG_RESIZE, &sz.encode())
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                    AgentInMsg::Close => {
                        let _ = write_agent_frame(&mut pipe_wr, AGENT_TAG_CLOSE, &[]).await;
                        break;
                    }
                }
            }
        });

        let mut exit_code: Option<u32> = None;
        let mut exit_err: Option<String> = None;
        loop {
            tokio::select! {
                biased;
                _ = cancel_bg.cancelled() => break,
                changed = revocation_rx.changed() => {
                    if changed.is_ok() && *revocation_rx.borrow() > revocation_gen {
                        cancel_bg.cancel();
                        break;
                    }
                }
                frame = read_agent_frame(&mut pipe_rd) => match frame {
                    Ok(Some((AGENT_TAG_OUTPUT, bytes))) => {
                        if queue_bg
                            .push_async(&bytes, WRITE_STALL, &cancel_bg)
                            .await
                            .is_err()
                        {
                            cancel_bg.cancel();
                            break;
                        }
                    }
                    Ok(Some((AGENT_TAG_EXIT, bytes))) => {
                        if bytes.len() == 4 {
                            exit_code = Some(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]));
                        }
                        break;
                    }
                    Ok(Some((AGENT_TAG_ERROR, bytes))) => {
                        exit_err = Some(String::from_utf8_lossy(&bytes).into_owned());
                        break;
                    }
                    _ => break,
                }
            }
        }
        cancel_bg.cancel();
        let _ = writer_task.await;
        // N1-05: Release capacity semaphore slot as soon as the agent process exits!
        drop(agent_guard);
        // T-04 Phase 1: Keep session in map until drained or TTL expires!
        queue_bg.mark_exited(exit_code, exit_err);
        let st_reap = state_bg.clone();
        let sid_reap = sid_bg.clone();
        let q_reap = queue_bg.clone();
        state_bg.tasks.spawn(async move {
            tokio::time::sleep(EXIT_RETAIN_TTL).await;
            if q_reap.should_reclaim(EXIT_RETAIN_TTL) {
                st_reap
                    .terminal
                    .host_sessions
                    .lock()
                    .unwrap()
                    .remove(&sid_reap);
            }
        });
    });

    let now_inst = Instant::now();
    Ok(Arc::new(HostPtySession {
        session_token,
        source_device_id,
        exporter,
        revocation_gen,
        opened_at: now_inst,
        last_activity: Mutex::new(now_inst),
        epochs,
        pid,
        input: HostInputHandle::AgentPipe { tx: in_tx, budget },
        queue,
        cancel,
        close_tx,
    }))
}

#[allow(clippy::too_many_arguments)]
async fn spawn_host_conpty_session(
    state: &Shared,
    sid: String,
    session_token: String,
    source_device_id: String,
    exporter: [u8; 32],
    revocation_gen: u64,
    shell: TerminalShellKind,
    grid: GridSize,
    epochs: TerminalEpochs,
    slot_permit: OwnedSemaphorePermit,
    revocation_rx: watch::Receiver<u64>,
) -> Result<Arc<HostPtySession>, TerminalApiError> {
    #[cfg(windows)]
    {
        // T-01: When running inside Windows Service Session 0, delegate ConPTY lifecycle
        // to the non-elevated interactive user-session agent via WTSQueryUserToken!
        if crate::desktop_win::service_session()
            .map_err(|_| TerminalApiError::forbidden("无法确认 Windows 会话"))?
        {
            return spawn_host_conpty_via_user_agent(
                state,
                sid,
                session_token,
                source_device_id,
                exporter,
                revocation_gen,
                shell,
                grid,
                epochs,
                slot_permit,
                revocation_rx,
            )
            .await;
        }

        use moondrop_terminal::conpty::{AgentUser, ConPty, Event as ConPtyEvent};
        let user = AgentUser::current().map_err(|_| {
            TerminalApiError::forbidden("terminal requires non-elevated interactive user session")
        })?;
        let pty = ConPty::spawn(&user, to_terminal_shell(shell), grid).map_err(|e| {
            tracing::warn!("ConPty::spawn rejected/failed: {e}");
            TerminalApiError::forbidden("failed to spawn non-elevated ConPTY shell")
        })?;
        let mut child = ProcessSlot {
            process: pty,
            _permit: slot_permit,
        };
        let pty_input = child.process.input_handle().map_err(|_| {
            TerminalApiError::Status(
                StatusCode::INTERNAL_SERVER_ERROR,
                "failed to obtain ConPTY input handle",
            )
        })?;
        let pid = child.process.pid();
        let queue = Arc::new(BoundedOutputQueue::new(QUEUE_LIMIT));
        let cancel = state.stop.child_token();
        let (close_tx, mut close_rx) = mpsc::unbounded_channel::<()>();

        let queue_bg = queue.clone();
        let cancel_bg = cancel.clone();
        let state_bg = state.clone();
        let sid_bg = sid.clone();

        let rt_handle = tokio::runtime::Handle::current();

        std::thread::Builder::new()
            .name(format!("moondrop-pty-{}", &sid[..8.min(sid.len())]))
            .spawn(move || {
                let pty = &mut child.process;
                let mut exit_code: Option<u32> = None;
                let mut exit_err: Option<String> = None;
                loop {
                    if cancel_bg.is_cancelled()
                        || *revocation_rx.borrow() > revocation_gen
                        || close_rx.try_recv().is_ok()
                    {
                        let _ = pty.cancel();
                        break;
                    }
                    match pty.recv(Duration::from_millis(25)) {
                        Ok(ConPtyEvent::Output(bytes)) => {
                            // T-03: Bounded async backpressure (NEVER drops earliest bytes!).
                            if let Err(err) = rt_handle.block_on(queue_bg.push_async(
                                &bytes,
                                WRITE_STALL,
                                &cancel_bg,
                            )) {
                                exit_err = Some(err.to_owned());
                                let _ = pty.cancel();
                                break;
                            }
                        }
                        Ok(ConPtyEvent::Exit(code)) => {
                            exit_code = Some(code);
                            break;
                        }
                        Ok(ConPtyEvent::Timeout) => {}
                        Err(err) => {
                            exit_err = Some(err.to_string());
                            break;
                        }
                    }
                }
                let _ = pty.cancel();
                // N1-05: Release capacity slot as soon as the OS ConPTY process has exited!
                drop(child);
                // T-04 Phase 1: Keep session in map until all buffered bytes are drained
                // and final exit payload is delivered (with bounded TTL reaper for abandonment)!
                queue_bg.mark_exited(exit_code, exit_err);
                let st_reap = state_bg.clone();
                let sid_reap = sid_bg.clone();
                let q_reap = queue_bg.clone();
                rt_handle.spawn(async move {
                    tokio::time::sleep(EXIT_RETAIN_TTL).await;
                    if q_reap.should_reclaim(EXIT_RETAIN_TTL) {
                        st_reap
                            .terminal
                            .host_sessions
                            .lock()
                            .unwrap()
                            .remove(&sid_reap);
                    }
                });
            })
            .map_err(|_| {
                TerminalApiError::Status(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "failed to start terminal worker thread",
                )
            })?;

        let now_inst = Instant::now();
        Ok(Arc::new(HostPtySession {
            session_token,
            source_device_id,
            exporter,
            revocation_gen,
            opened_at: now_inst,
            last_activity: Mutex::new(now_inst),
            epochs,
            pid,
            input: HostInputHandle::Direct(pty_input),
            queue,
            cancel,
            close_tx,
        }))
    }
    #[cfg(not(windows))]
    {
        let _ = (
            state,
            sid,
            session_token,
            source_device_id,
            exporter,
            revocation_gen,
            shell,
            grid,
            epochs,
            slot_permit,
            revocation_rx,
        );
        Err(TerminalApiError::forbidden(
            "ConPTY emergency terminal requires Windows",
        ))
    }
}

/// Checks if a live OS process with `pid` is still running (used by tests & supervision).
#[cfg(windows)]
pub fn is_pid_alive(pid: u32) -> bool {
    use windows::Win32::{
        Foundation::CloseHandle,
        System::Threading::{GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION},
    };
    const STILL_ACTIVE: u32 = 259;
    unsafe {
        let Ok(handle) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) else {
            return false;
        };
        let mut code = 0u32;
        let alive = GetExitCodeProcess(handle, &mut code).is_ok() && code == STILL_ACTIVE;
        let _ = CloseHandle(handle);
        alive
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssh_profile_dpapi_crud_never_stores_plaintext_secrets_in_json() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let mgr = TerminalManager::new(tmp.path().to_path_buf());
        let saved = mgr
            .save_ssh_profile(SaveSshProfileRequest {
                id: None,
                label: "Lab Server".into(),
                target_device_id: None,
                host: "192.168.10.25".into(),
                port: 2222,
                username: "ops".into(),
                auth_kind: "password".into(),
                password: Some("SuperSecretPassword!99".into()),
                private_key_path: None,
                passphrase: None,
                save_secret: true,
            })
            .map_err(|e| anyhow!("{e:?}"))?;
        let profiles = mgr.list_ssh_profiles()?;
        assert_eq!(profiles.len(), 1);
        assert_eq!(profiles[0].id, saved.id);
        assert_eq!(profiles[0].port, 2222);

        let json_text = std::fs::read_to_string(mgr.ssh_profiles_path())?;
        assert!(!json_text.contains("SuperSecretPassword!99"));

        #[cfg(windows)]
        assert!(mgr.has_saved_ssh_secret(&saved.id, 2222));

        mgr.delete_ssh_profile(&saved.id)
            .map_err(|e| anyhow!("{e:?}"))?;
        assert!(mgr.list_ssh_profiles()?.is_empty());
        #[cfg(windows)]
        assert!(!mgr.has_saved_ssh_secret(&saved.id, 2222));
        Ok(())
    }

    #[tokio::test]
    async fn t03_and_t04_bounded_output_queue_backpressures_without_drops_and_drains_before_exit(
    ) -> Result<()> {
        let q = Arc::new(BoundedOutputQueue::new(16));
        let cancel = CancellationToken::new();

        // Fill capacity completely (16 bytes).
        q.push_async(b"0123456789ABCDEF", Duration::from_secs(2), &cancel)
            .await
            .map_err(anyhow::Error::msg)?;
        assert_eq!(q.queued_len(), 16);

        // Producer pushing 8 more bytes MUST wait for consumer space rather than dropping earliest bytes!
        let q_prod = q.clone();
        let cancel_prod = cancel.clone();
        let prod = tokio::spawn(async move {
            q_prod
                .push_async(b"GHIJKLMN", Duration::from_secs(2), &cancel_prod)
                .await
        });
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(!prod.is_finished(), "producer must block on full queue");

        // Drain first 8 bytes -> earliest bytes intact, producer unblocks and pushes remainder!
        let c1 = q.drain_chunk(8);
        assert_eq!(c1.bytes, b"01234567");
        assert!(!c1.exited);
        prod.await?.map_err(anyhow::Error::msg)?;

        // Phase 1: Mark exited with code 37 while 16 bytes remain buffered!
        q.mark_exited(Some(37), None);
        assert!(!q.should_reclaim(Duration::from_secs(30)));

        // Phase 2: Partial drain delivers bytes with exited=false, keeping exit_code intact!
        let c2 = q.drain_chunk(10);
        assert_eq!(c2.bytes, b"89ABCDEFGH");
        assert!(!c2.exited);
        assert_eq!(c2.exit_code, None);
        assert!(!q.should_reclaim(Duration::from_secs(30)));

        // Final drain delivers remaining 6 bytes + exited=true + exact exit_code=Some(37)!
        let c3 = q.drain_chunk(10);
        assert_eq!(c3.bytes, b"IJKLMN");
        assert!(c3.exited);
        assert_eq!(c3.exit_code, Some(37));
        assert!(q.should_reclaim(Duration::from_secs(30)));

        // Stalled consumer times out cleanly with explicit error instead of dropping bytes.
        let q_stall = BoundedOutputQueue::new(4);
        q_stall
            .push_async(b"abcd", Duration::from_millis(200), &cancel)
            .await
            .map_err(anyhow::Error::msg)?;
        let err = q_stall
            .push_async(b"efgh", Duration::from_millis(60), &cancel)
            .await
            .unwrap_err();
        assert_eq!(err, "output consumer stalled");
        let drained = q_stall.drain_chunk(16);
        assert_eq!(drained.bytes, b"abcd");
        assert!(drained.exited);
        assert!(drained.error.is_some());
        Ok(())
    }

    #[test]
    fn n1_02_n1_12_ssh_service_session_guard_and_secret_redaction() {
        assert!(reject_ssh_when_service_session(Ok(false)).is_ok());
        assert!(reject_ssh_when_service_session(Err(anyhow::anyhow!("query failed"))).is_err());
        match reject_ssh_when_service_session(Ok(true)) {
            Err(TerminalApiError::Status(StatusCode::FORBIDDEN, msg)) => {
                assert_eq!(msg, "SSH 客户端需在交互式用户进程中运行");
            }
            other => panic!("expected 403 Forbidden in Session 0, got {other:?}"),
        }

        let req = SaveSshProfileRequest {
            id: None,
            label: "Prod".into(),
            target_device_id: None,
            host: "10.0.0.1".into(),
            port: 22,
            username: "ops".into(),
            auth_kind: "password".into(),
            password: Some("PlaintextSecretPw!42".into()),
            private_key_path: None,
            passphrase: Some("KeyPassphrase!99".into()),
            save_secret: true,
        };
        let dbg = format!("{req:?}");
        assert!(!dbg.contains("PlaintextSecretPw!42"));
        assert!(!dbg.contains("KeyPassphrase!99"));
        assert!(dbg.contains("<redacted>"));
        drop(req);
    }

    #[tokio::test]
    async fn n1_04_https_challenge_bounded_lru_prevents_global_dos_and_quic_stays_local(
    ) -> Result<()> {
        let (_tmp, state, _peer) = crate::state::test_state_with_peer()?;
        let mut cfg = state.config();
        cfg.terminal.enabled = true;
        state.settings(cfg).await?;
        let attacker_ip: IpAddr = "198.51.100.10".parse()?;
        let legit_ip: IpAddr = "203.0.113.5".parse()?;

        // 1. Stack-local QUIC challenges NEVER touch the global pending_challenges map.
        for i in 0..300u32 {
            let mut exp = [1u8; 32];
            exp[0] = (i & 0xff) as u8;
            let b = PeerTlsBinding {
                conn_id: Uuid::new_v4(),
                peer_ip: attacker_ip,
                is_tls13: true,
                exporter: exp,
                client_cert_sha256: None,
            };
            let (_resp, _local) = state
                .terminal
                .issue_local_challenge(&state, &b, None)
                .map_err(|e| anyhow!("{e:?}"))?;
        }
        assert_eq!(state.terminal.pending_challenge_count(), 0);

        // 2. Legitimate HTTPS peer issues a challenge.
        let legit_binding = PeerTlsBinding {
            conn_id: Uuid::new_v4(),
            peer_ip: legit_ip,
            is_tls13: true,
            exporter: [7u8; 32],
            client_cert_sha256: None,
        };
        let legit_ch = state
            .terminal
            .issue_challenge(&state, &legit_binding, None)
            .map_err(|e| anyhow!("{e:?}"))?;

        // 3. Attacker floods 300 unauthenticated HTTPS challenges from attacker_ip.
        for i in 0..300u32 {
            let mut exp = [2u8; 32];
            exp[0] = (i & 0xff) as u8;
            let b = PeerTlsBinding {
                conn_id: Uuid::new_v4(),
                peer_ip: attacker_ip,
                is_tls13: true,
                exporter: exp,
                client_cert_sha256: None,
            };
            // Must evict attacker's oldest entry cleanly instead of global 429 DoS!
            state
                .terminal
                .issue_challenge(&state, &b, None)
                .map_err(|e| anyhow!("{e:?}"))?;
        }

        // Attacker capped to MAX_PENDING_CHALLENGES_PER_SOURCE (16) + 1 legit entry = 17!
        assert!(
            state.terminal.pending_challenge_count() <= MAX_PENDING_CHALLENGES_PER_SOURCE + 1,
            "count={}",
            state.terminal.pending_challenge_count()
        );
        // Legitimate peer's challenge is STILL intact in pending_challenges!
        assert!(state
            .terminal
            .pending_challenges
            .lock()
            .unwrap()
            .contains_key(&legit_ch.challenge_id));
        Ok(())
    }

    #[tokio::test]
    async fn n1_11_shared_host_keys_and_no_pre_connect_pin_poisoning() -> Result<()> {
        let (_tmp, state, _peer) = crate::state::test_state_with_peer()?;
        let k1 = state
            .terminal
            .shared_host_keys()
            .map_err(|e| anyhow!("{e:?}"))?;
        let k2 = state
            .terminal
            .shared_host_keys()
            .map_err(|e| anyhow!("{e:?}"))?;

        // Bind & immediately drop a loopback listener so the port is guaranteed unreachable.
        let closed = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let dead_port = closed.local_addr()?.port();
        drop(closed);

        // Attempting connect_ssh with `trust_host_fingerprint` against an offline host MUST NOT
        // pre-populate `.pins` or shared `HostKeys`!
        let err = state
            .terminal
            .connect_ssh(
                &state,
                SshConnectRequest {
                    profile_id: None,
                    target_device_id: None,
                    host: Some("127.0.0.1".into()),
                    port: dead_port,
                    username: "ops".into(),
                    password: Some("pass".into()),
                    private_key_path: None,
                    cols: 80,
                    rows: 24,
                    trust_host_fingerprint: Some("SHA256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into()),
                },
            )
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            TerminalApiError::Status(StatusCode::BAD_GATEWAY, _)
        ));
        assert!(k1.snapshot().unwrap().is_empty());
        assert!(k2.snapshot().unwrap().is_empty());

        // Confirming on k1 is immediately visible on k2 (proving one shared HostKeys store!).
        k1.confirm(Presented {
            device_id: "dev-shared".into(),
            address: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 2222),
            fingerprint: "SHA256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into(),
            algorithm: "ssh-ed25519".into(),
        })
        .map_err(|e| anyhow!("{e}"))?;
        assert_eq!(k2.snapshot().unwrap().len(), 1);
        Ok(())
    }

    #[tokio::test]
    async fn opening_is_revoked_before_commit_by_each_security_boundary() -> Result<()> {
        let (_tmp, state, _) = crate::state::test_state_with_peer()?;
        let mgr = &state.terminal;
        for action in 0..6 {
            let cancel = CancellationToken::new();
            let before = {
                let mut reg = mgr.openings.lock().unwrap();
                let epochs = reg.epochs;
                reg.pending.insert(
                    "opening".into(),
                    Opening {
                        source: "peer".into(),
                        revocation_gen: mgr.min_revocation_gen(),
                        epochs,
                        cancel: cancel.clone(),
                    },
                );
                epochs
            };
            assert!(mgr.has_host_sessions());
            match action {
                0 => mgr.close_host_sessions(),
                1 => mgr.policy_changed(),
                2 => mgr.reset_account_state().await,
                3 => mgr.close_host_sessions_for_source("peer"),
                4 => mgr.close_host_sessions_not_in(&HashSet::new()),
                _ => {
                    mgr.bump_revocation_gen();
                }
            }
            assert!(cancel.is_cancelled());
            assert!(!mgr.has_host_sessions());
            let after = mgr.openings.lock().unwrap().epochs;
            match action {
                0 => assert!(after.desktop_epoch > before.desktop_epoch),
                1 => assert!(after.policy_epoch > before.policy_epoch),
                2 => assert!(after.account_epoch > before.account_epoch),
                _ => {}
            }
        }
        Ok(())
    }

    #[test]
    fn process_permit_is_held_until_child_cleanup_completes() {
        struct Child(Arc<Semaphore>);
        impl Drop for Child {
            fn drop(&mut self) {
                assert_eq!(self.0.available_permits(), 0);
            }
        }
        let slots = Arc::new(Semaphore::new(1));
        let guard = ProcessSlot {
            process: Child(slots.clone()),
            _permit: slots.clone().try_acquire_owned().unwrap(),
        };
        assert!(slots.clone().try_acquire_owned().is_err());
        drop(guard);
        assert_eq!(slots.available_permits(), 1);
    }

    #[tokio::test]
    async fn full_agent_output_channel_unblocks_on_cancel_or_pipe_drop() {
        for close in [false, true] {
            let (tx, rx) = mpsc::channel(32);
            for _ in 0..32 {
                tx.try_send(1).unwrap();
            }
            let cancel = CancellationToken::new();
            let pending = send_agent_output(&tx, 2, &cancel);
            tokio::pin!(pending);
            assert!(futures_util::poll!(&mut pending).is_pending());
            if close {
                drop(rx);
            } else {
                cancel.cancel();
            }
            assert!(!tokio::time::timeout(Duration::from_secs(1), pending)
                .await
                .unwrap());
        }
    }
}
