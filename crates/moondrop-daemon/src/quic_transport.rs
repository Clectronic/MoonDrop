//! High-throughput QUIC (UDP + BBR + TLS 1.3 leaf-pinned) multi-stream transport
//! for MoonDrop Shared Drive transfers (`moondrop-quic-v1`) AND official framed
//! bidirectional emergency terminal streams (`moondrop-terminal-v1`, `T-09`).
use crate::{
    shared_drive,
    state::{build_peer_server_tls_config_optional_mtls, ring_provider, Shared},
    terminal_mgr::{
        compute_open_binding, compute_tls_binding, sign_terminal_open_proof, BoundedOutputQueue,
        DrainedOutput, PeerTerminalChallengeResponse, PeerTerminalOpenRequest,
        PeerTerminalOpenResponse, PeerTlsBinding, TerminalApiError, TerminalClientIdentity,
        TLS_EXPORTER_LABEL,
    },
    transfer_server,
};
use anyhow::{anyhow, bail, ensure, Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use futures_util::future::try_join_all;
use moondrop_core::{
    crypto::{build_pinned_peer_tls_config, PinnedCertVerifier},
    protocol::TerminalShellKind,
};
use moondrop_terminal::{
    protocol::{
        write_queue, Codec, DeniedPayload, ErrorPayload, ExitPayload, GridSize, Kind, Side,
        DATA_LIMIT, HEARTBEAT, HEARTBEAT_TIMEOUT, QUEUE_LIMIT, WRITE_STALL,
    },
    TERMINAL_ALPN,
};
use quinn::{
    congestion::BbrConfig,
    crypto::rustls::{HandshakeData, QuicClientConfig, QuicServerConfig},
    ClientConfig, Endpoint, EndpointConfig, ServerConfig, TransportConfig, VarInt,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    fs::OpenOptions,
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
    sync::{mpsc, oneshot, Notify},
    time::timeout,
};
use tokio_rustls::rustls::{
    self,
    pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer},
};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

pub const ALPN: &[u8] = b"moondrop-quic-v1";
const IO_CHUNK: usize = 1024 * 1024;
const MAX_HEADER_BYTES: usize = 16 * 1024;
const PARALLEL_STREAMS: usize = 4;
const MIN_PARALLEL_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
enum QuicOp {
    SharedPut {
        rel_path: String,
        offset: u64,
        length: u64,
        total_size: u64,
        preallocate: bool,
    },
    SharedGet {
        rel_path: String,
        offset: u64,
        length: u64,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct QuicStreamHeader {
    ticket: String,
    op: QuicOp,
}

fn tuned_transport() -> Arc<TransportConfig> {
    let mut transport = TransportConfig::default();
    transport.congestion_controller_factory(Arc::new(BbrConfig::default()));
    transport.max_concurrent_bidi_streams(VarInt::from_u32(32));
    transport.max_concurrent_uni_streams(VarInt::from_u32(4));
    transport.stream_receive_window(VarInt::from_u32(32 * 1024 * 1024));
    transport.receive_window(VarInt::from_u32(64 * 1024 * 1024));
    transport.send_window(64 * 1024 * 1024);
    transport.initial_mtu(1200);
    transport.keep_alive_interval(Some(Duration::from_secs(4)));
    transport.max_idle_timeout(Some(
        Duration::from_secs(30)
            .try_into()
            .expect("valid idle timeout"),
    ));
    Arc::new(transport)
}

pub fn build_server_config(cert_pem: &str, key_pem: &str) -> Result<ServerConfig> {
    // T-09 + N1-06: Advertise both shared-drive ALPN and official terminal framed ALPN
    // with optional TLS 1.3 client-cert auth so terminal peers cryptographically prove
    // possession of their coord-registered leaf certificate!
    let tls = build_peer_server_tls_config_optional_mtls(
        cert_pem,
        key_pem,
        vec![ALPN.to_vec(), TERMINAL_ALPN.to_vec()],
    )?;
    let quic_crypto = QuicServerConfig::try_from(tls)?;
    let mut cfg = ServerConfig::with_crypto(Arc::new(quic_crypto));
    cfg.transport_config(tuned_transport());
    Ok(cfg)
}

pub fn build_client_config(cert_sha256: &str) -> Result<ClientConfig> {
    build_client_config_with_alpn(cert_sha256, ALPN)
}

pub fn build_terminal_client_config(
    cert_sha256: &str,
    client_cert_pem: &str,
    client_key_pem: &str,
) -> Result<ClientConfig> {
    let verifier = PinnedCertVerifier::new([cert_sha256])?;
    let chain = CertificateDer::pem_slice_iter(client_cert_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_slice(client_key_pem.as_bytes())?;
    let mut tls = rustls::ClientConfig::builder_with_provider(ring_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_client_auth_cert(chain, key)?;
    tls.alpn_protocols = vec![TERMINAL_ALPN.to_vec()];
    let quic_crypto = QuicClientConfig::try_from(tls)?;
    let mut cfg = ClientConfig::new(Arc::new(quic_crypto));
    cfg.transport_config(tuned_transport());
    Ok(cfg)
}

fn build_client_config_with_alpn(cert_sha256: &str, alpn: &[u8]) -> Result<ClientConfig> {
    let mut tls = build_pinned_peer_tls_config([cert_sha256])?;
    tls.alpn_protocols = vec![alpn.to_vec()];
    let quic_crypto = QuicClientConfig::try_from(tls)?;
    let mut cfg = ClientConfig::new(Arc::new(quic_crypto));
    cfg.transport_config(tuned_transport());
    Ok(cfg)
}

pub fn bind_server(addr: SocketAddr, server_config: ServerConfig) -> Result<Endpoint> {
    let socket = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
    if addr.ip().is_unspecified() && addr.is_ipv6() {
        socket.set_only_v6(false)?;
    }
    let _ = socket.set_recv_buffer_size(8 * 1024 * 1024);
    let _ = socket.set_send_buffer_size(8 * 1024 * 1024);
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    let std_udp: std::net::UdpSocket = socket.into();
    let runtime = quinn::default_runtime().context("no tokio runtime for QUIC")?;
    let endpoint = Endpoint::new(
        EndpointConfig::default(),
        Some(server_config),
        std_udp,
        runtime,
    )?;
    Ok(endpoint)
}

fn negotiated_alpn(conn: &quinn::Connection) -> Option<Vec<u8>> {
    conn.handshake_data()?
        .downcast::<HandshakeData>()
        .ok()?
        .protocol
}

fn export_terminal_keying(conn: &quinn::Connection) -> Result<[u8; 32]> {
    let mut out = [0u8; 32];
    conn.export_keying_material(&mut out, TLS_EXPORTER_LABEL, b"")
        .map_err(|_| anyhow!("QUIC TLS 1.3 keying material export failed"))?;
    Ok(out)
}

fn extract_quic_client_cert_sha256(conn: &quinn::Connection) -> Option<String> {
    let certs = conn
        .peer_identity()?
        .downcast::<Vec<CertificateDer<'static>>>()
        .ok()?;
    let leaf = certs.first()?;
    Some(hex::encode(Sha256::digest(leaf.as_ref())))
}

pub(crate) async fn serve(state: Shared, endpoint: Endpoint) {
    loop {
        let incoming = tokio::select! {
            _ = state.stop.cancelled() => break,
            inc = endpoint.accept() => match inc {
                Some(v) => v,
                None => break,
            },
        };
        let remote = incoming.remote_address();
        if !transfer_server::allowed(remote.ip(), &state.config().allowed_cidrs) {
            continue;
        }
        let state_clone = state.clone();
        state.tasks.spawn(async move {
            let Ok(conn) = incoming.await else {
                return;
            };
            let is_terminal = negotiated_alpn(&conn).as_deref() == Some(TERMINAL_ALPN);
            let conn_id = Uuid::new_v4();
            let exporter = if is_terminal {
                match export_terminal_keying(&conn) {
                    Ok(exp) => exp,
                    Err(e) => {
                        tracing::debug!("QUIC terminal exporter unavailable: {e:#}");
                        conn.close(1u32.into(), b"tls-exporter");
                        return;
                    }
                }
            } else {
                [0u8; 32]
            };

            if is_terminal {
                let peer_ip = conn.remote_address().ip();
                let client_cert_sha256 = extract_quic_client_cert_sha256(&conn);
                // T-09: `moondrop-terminal-v1` is server-speaks-first (`Challenge -> Open -> Ready`).
                // In QUIC, a bidirectional stream is not advertised to the peer until the opener
                // writes data, so the server opens the stream and immediately sends `Challenge`.
                let Ok((send, recv)) = conn.open_bi().await else {
                    return;
                };
                if let Err(e) = handle_terminal_stream(
                    state_clone.clone(),
                    conn_id,
                    peer_ip,
                    exporter,
                    client_cert_sha256,
                    send,
                    recv,
                )
                .await
                {
                    tracing::debug!("quic terminal stream error: {e:#}");
                }
                // Let the peer receive any final `Exit`/`Denied`/`Close` frame before closing.
                let _ = timeout(Duration::from_secs(2), conn.closed()).await;
                return;
            }

            loop {
                let stream = tokio::select! {
                    _ = state_clone.stop.cancelled() => break,
                    res = conn.accept_bi() => match res {
                        Ok(pair) => pair,
                        Err(_) => break,
                    },
                };
                let st = state_clone.clone();
                state_clone.tasks.spawn(async move {
                    if let Err(e) = handle_stream(st, stream.0, stream.1).await {
                        tracing::debug!("quic stream error: {e:#}");
                    }
                });
            }
        });
    }
    endpoint.close(0u32.into(), b"shutdown");
}

// -----------------------------------------------------------------------------
// T-09: Official Framed Bidirectional QUIC Terminal (`moondrop-terminal-v1`)
// -----------------------------------------------------------------------------

fn terminal_api_err_reason(err: &TerminalApiError) -> String {
    match err {
        TerminalApiError::Status(_, msg) => (*msg).to_owned(),
        TerminalApiError::HostKeyUntrusted(_) => "host key untrusted".into(),
        TerminalApiError::HostKeyChanged(_) => "host key changed".into(),
    }
}

struct HostSessionGuard {
    state: Shared,
    sid: String,
}

impl Drop for HostSessionGuard {
    fn drop(&mut self) {
        self.state.terminal.reclaim_host_session(&self.sid);
    }
}

fn terminal_timeout(last_pong: Instant, now: Instant, idle: bool) -> Option<&'static str> {
    if now.saturating_duration_since(last_pong) >= HEARTBEAT_TIMEOUT {
        Some("terminal heartbeat timeout")
    } else if idle {
        Some("terminal session timed out")
    } else {
        None
    }
}

async fn handle_terminal_stream(
    state: Shared,
    conn_id: Uuid,
    peer_ip: IpAddr,
    exporter: [u8; 32],
    client_cert_sha256: Option<String>,
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
) -> Result<()> {
    let mut codec = Codec::new(Side::Server);
    let binding = PeerTlsBinding {
        conn_id,
        peer_ip,
        is_tls13: true,
        exporter,
        client_cert_sha256,
    };

    // N1-04 & N1-06: Issue a strictly stack-local challenge (NEVER inserting into global
    // `pending_challenges`), and never emit an empty dummy challenge when terminal is disabled!
    let (challenge, local_challenge) =
        match state.terminal.transport_challenge(&state, &binding, None) {
            Ok(pair) => pair,
            Err(_) => {
                let _ = send.reset(0u32.into());
                return Ok(());
            }
        };

    codec
        .write_json(&mut send, Kind::Challenge, &challenge)
        .await
        .map_err(|e| anyhow!("{e}"))?;

    let open_frame = match timeout(Duration::from_secs(10), codec.read(&mut recv)).await {
        Ok(Ok(Some(f))) => f,
        _ => {
            let _ = send.finish();
            return Ok(());
        }
    };
    if open_frame.kind != Kind::Open {
        let _ = send.finish();
        return Ok(());
    }
    let open_req: PeerTerminalOpenRequest = match open_frame.json() {
        Ok(r) => r,
        Err(_) => {
            let _ = codec
                .write_json(
                    &mut send,
                    Kind::Denied,
                    &DeniedPayload {
                        reason: "malformed Open payload".into(),
                    },
                )
                .await;
            let _ = send.finish();
            return Ok(());
        }
    };

    let ticket_copy = open_req.ticket.clone();
    let opened = match state
        .terminal
        .open_host_session_with_local_challenge(
            &state,
            &binding,
            Some(&ticket_copy),
            local_challenge,
            open_req,
        )
        .await
    {
        Ok(resp) => resp,
        Err(err) => {
            let _ = codec
                .write_json(
                    &mut send,
                    Kind::Denied,
                    &DeniedPayload {
                        reason: terminal_api_err_reason(&err),
                    },
                )
                .await;
            let _ = send.finish();
            return Ok(());
        }
    };

    let guard = HostSessionGuard {
        state: state.clone(),
        sid: opened.session_id.clone(),
    };
    let Some(session) = state.terminal.ready_session(&state, &opened.session_id) else {
        let _ = codec
            .write_json(
                &mut send,
                Kind::Denied,
                &DeniedPayload {
                    reason: "terminal session unavailable".into(),
                },
            )
            .await;
        let _ = send.finish();
        return Ok(());
    };

    tokio::select! {
        biased;
        _=session.cancel.cancelled()=>return Ok(()),
        result=codec.write_json(&mut send, Kind::Ready, &opened)=>result.map_err(|e|anyhow!("{e}"))?,
    }

    let (mut inbound, mut outbound) = codec.split_ready().map_err(|e| anyhow!("{e}"))?;
    let (mut outbox, writer) = write_queue();
    let mut writer_task = tokio::spawn(writer.pump(send));

    let pong_notify = Arc::new(Notify::new());
    let last_pong = Arc::new(Mutex::new(Instant::now()));
    let stream_stop = CancellationToken::new();
    let (err_tx, mut err_rx) = mpsc::unbounded_channel::<String>();

    let session_in = session.clone();
    let pong_in = pong_notify.clone();
    let last_pong_in = last_pong.clone();
    let stop_in = stream_stop.clone();
    let err_in = err_tx.clone();
    let inbound_task = tokio::spawn(async move {
        loop {
            let frame = tokio::select! {
                biased;
                _ = stop_in.cancelled() => break,
                res = inbound.read(&mut recv) => match res {
                    Ok(Some(f)) => f,
                    Ok(None) => break,
                    Err(e) => {
                        let _ = err_in.send(e.to_string());
                        break;
                    }
                },
            };
            match frame.kind {
                Kind::Stdin => {
                    if let Err(err) = session_in.write_stdin(&frame.payload).await {
                        let _ = err_in.send(terminal_api_err_reason(&err));
                        break;
                    }
                }
                Kind::Resize => {
                    if let Ok(sz) = frame.resize() {
                        if let Err(err) = session_in.resize(sz) {
                            let _ = err_in.send(terminal_api_err_reason(&err));
                            break;
                        }
                    }
                }
                Kind::Ping => {
                    *last_pong_in.lock().unwrap() = Instant::now();
                    pong_in.notify_one();
                }
                Kind::Pong => {
                    *last_pong_in.lock().unwrap() = Instant::now();
                }
                Kind::Close | Kind::Error => break,
                _ => break,
            }
        }
        stop_in.cancel();
    });

    let mut heartbeat = tokio::time::interval(HEARTBEAT);
    heartbeat.tick().await;
    let mut watchdog = tokio::time::interval(Duration::from_secs(1));
    watchdog.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    watchdog.tick().await;
    loop {
        let now = Instant::now();
        let last = *last_pong.lock().unwrap();
        if let Some(reason) = terminal_timeout(last, now, session.is_idle_or_expired(now)) {
            let _ = outbound
                .send_json(
                    &mut outbox,
                    Kind::Error,
                    &ErrorPayload {
                        message: reason.into(),
                    },
                )
                .await;
            break;
        }
        let notified = session.queue.data_notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();

        let drained = session.queue.drain_chunk(DATA_LIMIT);
        let sent_chunk = !drained.bytes.is_empty();
        if sent_chunk
            && outbound
                .send(&mut outbox, Kind::Output, &drained.bytes)
                .await
                .is_err()
        {
            break;
        }
        if drained.exited {
            if let Some(err_msg) = drained.error {
                let _ = outbound
                    .send_json(&mut outbox, Kind::Error, &ErrorPayload { message: err_msg })
                    .await;
            } else {
                let _ = outbound
                    .send_exit(&mut outbox, drained.exit_code.unwrap_or(0))
                    .await;
            }
            break;
        }
        tokio::select! {
            biased;
            _ = state.stop.cancelled() => {
                let _ = outbound.send(&mut outbox, Kind::Close, b"{}").await;
                break;
            }
            Some(err_msg) = err_rx.recv() => {
                let _ = outbound
                    .send_json(&mut outbox, Kind::Error, &ErrorPayload { message: err_msg })
                    .await;
                break;
            }
            _ = stream_stop.cancelled() => {
                let _ = outbound.send(&mut outbox, Kind::Close, b"{}").await;
                break;
            }
            _ = heartbeat.tick() => {
                if outbound.send(&mut outbox, Kind::Ping, b"{}").await.is_err() {
                    break;
                }
            }
            _ = watchdog.tick() => {}
            _ = pong_notify.notified() => {
                if outbound.send(&mut outbox, Kind::Pong, b"{}").await.is_err() {
                    break;
                }
            }
            // Continuous output is the lowest-priority ready branch.
            _ = std::future::ready(()), if sent_chunk => {}
            _ = notified => {}
        }
    }

    stream_stop.cancel();
    // Request process cleanup before awaiting network tasks. The worker retains the slot.
    drop(guard);
    drop(outbox);
    inbound_task.abort();
    let _ = timeout(Duration::from_secs(1), inbound_task).await;
    if timeout(Duration::from_secs(2), &mut writer_task)
        .await
        .is_err()
    {
        writer_task.abort();
        let _ = writer_task.await;
    }
    Ok(())
}

/// Structured error returned when opening a framed QUIC terminal stream (`T-09`).
#[derive(Debug)]
pub enum QuicTerminalOpenError {
    Denied(String),
    TransportUnavailable(anyhow::Error),
    AuthenticationFailed(anyhow::Error),
    ProtocolViolation(anyhow::Error),
    OutcomeUnknown(anyhow::Error),
}

impl QuicTerminalOpenError {
    pub(crate) fn permits_fallback(&self) -> bool {
        matches!(self, Self::TransportUnavailable(_))
    }
}

fn classify_handshake(err: quinn::ConnectionError) -> QuicTerminalOpenError {
    match err {
        quinn::ConnectionError::TimedOut => QuicTerminalOpenError::TransportUnavailable(err.into()),
        quinn::ConnectionError::VersionMismatch => {
            QuicTerminalOpenError::ProtocolViolation(err.into())
        }
        _ => QuicTerminalOpenError::AuthenticationFailed(err.into()),
    }
}

enum ClientOutCmd {
    Stdin(Vec<u8>, oneshot::Sender<Result<usize>>),
    Resize(GridSize, oneshot::Sender<Result<()>>),
    Pong,
    Close(oneshot::Sender<()>),
}

/// Live client handle for an authenticated framed bidirectional QUIC terminal stream (`T-09`).
pub struct QuicFramedTerminalClient {
    cmd_tx: mpsc::UnboundedSender<ClientOutCmd>,
    queue: Arc<BoundedOutputQueue>,
    cancel: CancellationToken,
    conn: quinn::Connection,
    endpoint: Endpoint,
}

impl QuicFramedTerminalClient {
    pub async fn write_stdin(&self, bytes: &[u8]) -> Result<usize> {
        ensure!(
            !bytes.is_empty() && bytes.len() <= DATA_LIMIT,
            "invalid stdin size"
        );
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(ClientOutCmd::Stdin(bytes.to_vec(), tx))
            .map_err(|_| anyhow!("QUIC terminal writer closed"))?;
        rx.await
            .map_err(|_| anyhow!("QUIC terminal writer dropped"))?
    }

    pub async fn resize(&self, size: GridSize) -> Result<()> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(ClientOutCmd::Resize(size, tx))
            .map_err(|_| anyhow!("QUIC terminal writer closed"))?;
        rx.await
            .map_err(|_| anyhow!("QUIC terminal writer dropped"))?
    }

    pub(crate) async fn poll_output(&self, wait_ms: u64) -> DrainedOutput {
        let deadline = Instant::now() + Duration::from_millis(wait_ms);
        loop {
            let notified = self.queue.data_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            let drained = self.queue.drain_chunk(DATA_LIMIT);
            if !drained.bytes.is_empty() || drained.exited || Instant::now() >= deadline {
                return drained;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            let _ = tokio::time::timeout(remaining, notified).await;
        }
    }

    /// Public helper for framed QUIC terminal integration tests (`T-09`): returns
    /// `(raw_bytes, exited, exit_code)` from the bounded output queue.
    pub async fn recv_output(&self, wait_ms: u64) -> (Vec<u8>, bool, Option<u32>) {
        let d = self.poll_output(wait_ms).await;
        (d.bytes, d.exited, d.exit_code)
    }

    pub async fn close(&self) {
        let (tx, rx) = oneshot::channel();
        let _ = self.cmd_tx.send(ClientOutCmd::Close(tx));
        let _ = timeout(Duration::from_secs(2), rx).await;
        self.cancel.cancel();
        self.queue.close_consumer();
        self.conn.close(0u32.into(), b"terminal-close");
        let _ = timeout(Duration::from_secs(1), self.endpoint.wait_idle()).await;
    }
}

/// Connects to a peer's QUIC endpoint with `TERMINAL_ALPN` (`moondrop-terminal-v1`),
/// executes the official `Codec` framed handshake (`Challenge -> Open -> Ready/Denied`)
/// with mutual TLS 1.3 client-cert authentication, mandatory exporter verification,
/// and Ed25519 open-proof signing, returning a live full-duplex client (`T-09`, `N1-06`).
pub async fn open_framed_terminal(
    addr: SocketAddr,
    cert_sha256: &str,
    client_identity: &TerminalClientIdentity,
    ticket: &str,
    shell: TerminalShellKind,
    grid: GridSize,
) -> std::result::Result<(PeerTerminalOpenResponse, QuicFramedTerminalClient), QuicTerminalOpenError>
{
    let bind_addr = match addr.ip() {
        IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    };
    let mut endpoint = Endpoint::client(bind_addr)
        .map_err(|e| QuicTerminalOpenError::TransportUnavailable(e.into()))?;
    let client_cfg = build_terminal_client_config(
        cert_sha256,
        &client_identity.cert_pem,
        &client_identity.key_pem,
    )
    .map_err(QuicTerminalOpenError::AuthenticationFailed)?;
    endpoint.set_default_client_config(client_cfg);
    let connecting = endpoint
        .connect(addr, "localhost")
        .map_err(|e| QuicTerminalOpenError::ProtocolViolation(e.into()))?;
    let conn = timeout(Duration::from_secs(3), connecting)
        .await
        .map_err(|_| {
            QuicTerminalOpenError::TransportUnavailable(anyhow!("QUIC terminal handshake timeout"))
        })?
        .map_err(classify_handshake)?;

    let exporter =
        export_terminal_keying(&conn).map_err(QuicTerminalOpenError::AuthenticationFailed)?;
    let (mut send, mut recv) = timeout(Duration::from_secs(5), conn.accept_bi())
        .await
        .map_err(|_| {
            QuicTerminalOpenError::ProtocolViolation(anyhow!("QUIC Challenge stream timeout"))
        })?
        .map_err(|e| QuicTerminalOpenError::ProtocolViolation(e.into()))?;
    let mut codec = Codec::new(Side::Client);

    // 1. Read Server Challenge
    let ch_frame = timeout(Duration::from_secs(5), codec.read(&mut recv))
        .await
        .map_err(|_| QuicTerminalOpenError::ProtocolViolation(anyhow!("QUIC Challenge timeout")))?
        .map_err(|e| QuicTerminalOpenError::ProtocolViolation(anyhow!("{e}")))?
        .ok_or_else(|| QuicTerminalOpenError::ProtocolViolation(anyhow!("EOF before Challenge")))?;
    if ch_frame.kind != Kind::Challenge {
        return Err(QuicTerminalOpenError::ProtocolViolation(anyhow!(
            "unexpected initial terminal frame"
        )));
    }
    let challenge: PeerTerminalChallengeResponse = ch_frame
        .json()
        .map_err(|e| QuicTerminalOpenError::ProtocolViolation(anyhow!("{e}")))?;

    // N1-06: UNCONDITIONALLY reject empty/malformed/zero nonce or mismatched TLS 1.3 exporter
    // binding BEFORE transmitting the ticket in `Kind::Open`!
    if challenge.nonce_b64.is_empty() || challenge.tls_binding_b64.is_empty() {
        conn.close(1u32.into(), b"empty-challenge");
        return Err(QuicTerminalOpenError::AuthenticationFailed(anyhow!(
            "QUIC server sent empty terminal challenge"
        )));
    }
    let nonce_bytes = URL_SAFE_NO_PAD.decode(&challenge.nonce_b64).map_err(|e| {
        conn.close(1u32.into(), b"bad-nonce");
        QuicTerminalOpenError::AuthenticationFailed(e.into())
    })?;
    let nonce: [u8; 32] = nonce_bytes.try_into().map_err(|_| {
        conn.close(1u32.into(), b"bad-nonce");
        QuicTerminalOpenError::AuthenticationFailed(anyhow!("invalid challenge nonce length"))
    })?;
    if nonce == [0u8; 32] {
        conn.close(1u32.into(), b"zero-nonce");
        return Err(QuicTerminalOpenError::AuthenticationFailed(anyhow!(
            "QUIC server sent zero challenge nonce"
        )));
    }
    let expected_binding = compute_tls_binding(&exporter, cert_sha256, &nonce);
    if !bool::from(
        expected_binding
            .as_bytes()
            .ct_eq(challenge.tls_binding_b64.as_bytes()),
    ) {
        conn.close(1u32.into(), b"tls-binding");
        return Err(QuicTerminalOpenError::AuthenticationFailed(anyhow!(
            "QUIC TLS 1.3 exporter binding mismatch"
        )));
    }

    // 2. Compute exporter-and-ticket-bound open proof & Ed25519 signature, then send Open.
    let open_binding_b64 =
        compute_open_binding(&exporter, &nonce, ticket, shell, grid.cols(), grid.rows());
    let (proof_pubkey_b64, proof_sig_b64) = sign_terminal_open_proof(
        &client_identity.proof_signing_key,
        &nonce,
        &exporter,
        ticket,
        &client_identity.cert_sha256,
        shell,
        grid.cols(),
        grid.rows(),
    );
    let open_req = PeerTerminalOpenRequest {
        ticket: ticket.to_owned(),
        challenge_id: challenge.challenge_id,
        nonce_b64: challenge.nonce_b64,
        tls_binding_b64: challenge.tls_binding_b64,
        open_binding_b64,
        proof_pubkey_b64,
        proof_sig_b64,
        shell,
        cols: grid.cols(),
        rows: grid.rows(),
    };
    codec
        .write_json(&mut send, Kind::Open, &open_req)
        .await
        .map_err(|e| QuicTerminalOpenError::OutcomeUnknown(anyhow!("{e}")))?;

    // 3. Read Ready or Denied
    let decision = timeout(Duration::from_secs(8), codec.read(&mut recv))
        .await
        .map_err(|_| QuicTerminalOpenError::OutcomeUnknown(anyhow!("QUIC Ready timeout")))?
        .map_err(|e| QuicTerminalOpenError::OutcomeUnknown(anyhow!("{e}")))?
        .ok_or_else(|| QuicTerminalOpenError::OutcomeUnknown(anyhow!("EOF before Ready")))?;
    match decision.kind {
        Kind::Ready => {}
        Kind::Denied => {
            let denied = decision
                .json::<DeniedPayload>()
                .map(|d| d.reason)
                .unwrap_or_else(|_| "terminal denied".into());
            conn.close(0u32.into(), b"denied");
            return Err(QuicTerminalOpenError::Denied(denied));
        }
        _ => {
            conn.close(1u32.into(), b"protocol");
            return Err(QuicTerminalOpenError::ProtocolViolation(anyhow!(
                "unexpected handshake decision frame"
            )));
        }
    }
    let opened: PeerTerminalOpenResponse = decision
        .json()
        .map_err(|e| QuicTerminalOpenError::ProtocolViolation(anyhow!("{e}")))?;

    let (mut inbound, mut outbound) = codec
        .split_ready()
        .map_err(|e| QuicTerminalOpenError::ProtocolViolation(anyhow!("{e}")))?;
    let (mut outbox, writer) = write_queue();
    let writer_pump = tokio::spawn(writer.pump(send));

    let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<ClientOutCmd>();
    let queue = Arc::new(BoundedOutputQueue::new(QUEUE_LIMIT));
    let cancel = CancellationToken::new();

    // Client outbound command task (single producer on `outbound` + `outbox`).
    let cancel_out = cancel.clone();
    tokio::spawn(async move {
        loop {
            let cmd = tokio::select! {
                biased;
                _ = cancel_out.cancelled() => {
                    let _ = outbound.send(&mut outbox, Kind::Close, b"{}").await;
                    break;
                }
                item = cmd_rx.recv() => match item {
                    Some(c) => c,
                    None => break,
                },
            };
            match cmd {
                ClientOutCmd::Stdin(data, reply) => {
                    let len = data.len();
                    let res = outbound
                        .send(&mut outbox, Kind::Stdin, &data)
                        .await
                        .map(|()| len)
                        .map_err(|e| anyhow!("{e}"));
                    let failed = res.is_err();
                    let _ = reply.send(res);
                    if failed {
                        break;
                    }
                }
                ClientOutCmd::Resize(size, reply) => {
                    let res = outbound
                        .send_resize(&mut outbox, size)
                        .await
                        .map_err(|e| anyhow!("{e}"));
                    let failed = res.is_err();
                    let _ = reply.send(res);
                    if failed {
                        break;
                    }
                }
                ClientOutCmd::Pong => {
                    if outbound.send(&mut outbox, Kind::Pong, b"{}").await.is_err() {
                        break;
                    }
                }
                ClientOutCmd::Close(reply) => {
                    let _ = outbound.send(&mut outbox, Kind::Close, b"{}").await;
                    let _ = reply.send(());
                    break;
                }
            }
        }
        drop(outbox);
        let _ = writer_pump.await;
    });

    // Client inbound reader task pumping `Output` into `BoundedOutputQueue` (T-03) and
    // preserving exact `Exit(ExitPayload)` codes (T-04).
    let queue_in = queue.clone();
    let cancel_in = cancel.clone();
    let cmd_in = cmd_tx.clone();
    tokio::spawn(async move {
        let mut exit_code: Option<u32> = None;
        let mut exit_err: Option<String> = None;
        loop {
            let frame = tokio::select! {
                biased;
                _ = cancel_in.cancelled() => break,
                res = inbound.read(&mut recv) => match res {
                    Ok(Some(f)) => f,
                    Ok(None) => break,
                    Err(e) => {
                        exit_err = Some(e.to_string());
                        break;
                    }
                },
            };
            match frame.kind {
                Kind::Output => {
                    if queue_in
                        .push_async(&frame.payload, WRITE_STALL, &cancel_in)
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                Kind::Exit => {
                    if let Ok(payload) = frame.json::<ExitPayload>() {
                        exit_code = Some(payload.code);
                    }
                    break;
                }
                Kind::Error => {
                    exit_err = frame
                        .json::<ErrorPayload>()
                        .ok()
                        .map(|p| p.message)
                        .or_else(|| Some("remote terminal error".into()));
                    break;
                }
                Kind::Ping => {
                    let _ = cmd_in.send(ClientOutCmd::Pong);
                }
                Kind::Pong => {}
                Kind::Close => break,
                _ => break,
            }
        }
        queue_in.mark_exited(exit_code, exit_err);
        cancel_in.cancel();
    });

    Ok((
        opened,
        QuicFramedTerminalClient {
            cmd_tx,
            queue,
            cancel,
            conn,
            endpoint,
        },
    ))
}

// -----------------------------------------------------------------------------
// Shared Drive QUIC Transfer Streams (`moondrop-quic-v1`)
// -----------------------------------------------------------------------------

async fn write_status(send: &mut quinn::SendStream, ok: bool, msg: &str) -> Result<()> {
    let bytes = msg.as_bytes();
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    let mut header = Vec::with_capacity(5 + bytes.len());
    header.push(u8::from(!ok));
    header.extend_from_slice(&len.to_be_bytes());
    header.extend_from_slice(bytes);
    send.write_all(&header).await?;
    Ok(())
}

async fn read_status(recv: &mut quinn::RecvStream) -> Result<()> {
    let mut prefix = [0u8; 5];
    recv.read_exact(&mut prefix).await?;
    let err = prefix[0] != 0;
    let len = u32::from_be_bytes([prefix[1], prefix[2], prefix[3], prefix[4]]) as usize;
    ensure!(len <= MAX_HEADER_BYTES, "status message too large");
    let mut buf = vec![0u8; len];
    if len > 0 {
        recv.read_exact(&mut buf).await?;
    }
    if err {
        bail!("{}", String::from_utf8_lossy(&buf));
    }
    Ok(())
}

async fn handle_stream(
    state: Shared,
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
) -> Result<()> {
    let mut len_buf = [0u8; 4];
    recv.read_exact(&mut len_buf).await?;
    let header_len = u32::from_be_bytes(len_buf) as usize;
    ensure!(
        header_len > 0 && header_len <= MAX_HEADER_BYTES,
        "invalid quic header size"
    );
    let mut header_bytes = vec![0u8; header_len];
    recv.read_exact(&mut header_bytes).await?;
    let header: QuicStreamHeader = serde_json::from_slice(&header_bytes)?;
    use moondrop_core::protocol::Capability;
    let scope = match &header.op {
        QuicOp::SharedPut { .. } => Capability::SharedWrite,
        QuicOp::SharedGet { .. } => Capability::SharedRead,
    };
    if let Err(e) = transfer_server::verify_ticket_str(&state, &header.ticket, scope) {
        let _ = write_status(&mut send, false, &format!("unauthorized: {e}")).await;
        let _ = send.finish();
        return Ok(());
    }
    let cfg = state.config();
    if !cfg.allow_file_drop || !cfg.shared_drive_enabled {
        let _ = write_status(&mut send, false, "共享盘已关闭或禁止文件传输").await;
        let _ = send.finish();
        return Ok(());
    }

    match header.op {
        QuicOp::SharedPut {
            rel_path,
            offset,
            length,
            total_size,
            preallocate,
        } => {
            if offset.saturating_add(length) > total_size {
                let _ = write_status(&mut send, false, "写入区间越界").await;
                let _ = send.finish();
                return Ok(());
            }
            let target = match if preallocate {
                let c = cfg.clone();
                let r = rel_path.clone();
                tokio::task::spawn_blocking(move || shared_drive::prepare_write(&c, &r, total_size))
                    .await?
            } else {
                let c = cfg.clone();
                let r = rel_path.clone();
                tokio::task::spawn_blocking(move || {
                    let root = shared_drive::ensure_root(&c)?;
                    let (_, p) = shared_drive::resolve_shared_path(&root, &r)?;
                    ensure!(p.is_file(), "目标文件尚未初始化");
                    Ok(p)
                })
                .await?
            } {
                Ok(p) => p,
                Err(e) => {
                    let _ = write_status(&mut send, false, &format!("{e:#}")).await;
                    let _ = send.finish();
                    return Ok(());
                }
            };

            let mut remaining = length;
            let mut pos = offset;
            let mut buf = vec![0u8; IO_CHUNK];
            while remaining > 0 {
                let want = remaining.min(buf.len() as u64) as usize;
                let Some(n) = recv.read(&mut buf[..want]).await? else {
                    let _ = write_status(&mut send, false, "QUIC 数据流提前结束").await;
                    let _ = send.finish();
                    return Ok(());
                };
                if n == 0 {
                    continue;
                }
                let data = buf[..n].to_vec();
                let p = target.clone();
                if let Err(e) =
                    tokio::task::spawn_blocking(move || shared_drive::write_at(&p, pos, &data))
                        .await?
                {
                    let _ = write_status(&mut send, false, &format!("{e:#}")).await;
                    let _ = send.finish();
                    return Ok(());
                }
                pos += n as u64;
                remaining -= n as u64;
            }
            write_status(&mut send, true, "ok").await?;
            let _ = send.finish();
        }
        QuicOp::SharedGet {
            rel_path,
            offset,
            length,
        } => {
            let resolved = {
                let c = cfg.clone();
                let r = rel_path.clone();
                tokio::task::spawn_blocking(move || shared_drive::resolve_existing_file(&c, &r))
                    .await?
            };
            let (_, target, total) = match resolved {
                Ok(v) => v,
                Err(e) => {
                    let _ = write_status(&mut send, false, &format!("{e:#}")).await;
                    let _ = send.finish();
                    return Ok(());
                }
            };
            if offset > total {
                let _ = write_status(&mut send, false, "读取偏移越界").await;
                let _ = send.finish();
                return Ok(());
            }
            let mut remaining = length.min(total - offset);
            let mut pos = offset;
            write_status(&mut send, true, "ok").await?;
            while remaining > 0 {
                let want = remaining.min(IO_CHUNK as u64) as usize;
                let p = target.clone();
                let chunk =
                    tokio::task::spawn_blocking(move || shared_drive::read_at(&p, pos, want))
                        .await??;
                if chunk.is_empty() {
                    break;
                }
                send.write_all(&chunk).await?;
                pos += chunk.len() as u64;
                remaining -= chunk.len() as u64;
            }
            let _ = send.finish();
        }
    }
    Ok(())
}

async fn connect_client(
    addr: SocketAddr,
    cert_sha256: &str,
) -> Result<(Endpoint, quinn::Connection)> {
    let bind_addr = match addr.ip() {
        IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    };
    let mut endpoint = Endpoint::client(bind_addr)?;
    endpoint.set_default_client_config(build_client_config(cert_sha256)?);
    let conn = timeout(Duration::from_secs(3), endpoint.connect(addr, "localhost")?)
        .await
        .map_err(|_| anyhow!("QUIC handshake timeout"))??;
    Ok((endpoint, conn))
}

async fn send_header(send: &mut quinn::SendStream, header: &QuicStreamHeader) -> Result<()> {
    let bytes = serde_json::to_vec(header)?;
    let len = u32::try_from(bytes.len())?;
    send.write_all(&len.to_be_bytes()).await?;
    send.write_all(&bytes).await?;
    Ok(())
}

fn split_ranges(total_size: u64) -> Vec<(u64, u64)> {
    if total_size == 0 {
        return vec![(0, 0)];
    }
    if total_size < MIN_PARALLEL_BYTES {
        return vec![(0, total_size)];
    }
    let streams = PARALLEL_STREAMS as u64;
    let slice = total_size.div_ceil(streams);
    let mut out = Vec::with_capacity(PARALLEL_STREAMS);
    let mut offset = 0u64;
    while offset < total_size {
        let len = slice.min(total_size - offset);
        out.push((offset, len));
        offset += len;
    }
    out
}

/// Uploads a local file to the remote shared drive via parallel BBR QUIC streams.
#[allow(clippy::too_many_arguments)]
pub async fn upload_shared_file(
    state: &Shared,
    addr: SocketAddr,
    cert_sha256: &str,
    ticket: &str,
    local_path: &Path,
    remote_rel_path: &str,
    relayed: bool,
    cancel: CancellationToken,
    on_progress: Arc<dyn Fn(u64) + Send + Sync>,
) -> Result<()> {
    let total_size = tokio::fs::metadata(local_path).await?.len();
    let (endpoint, conn) = connect_client(addr, cert_sha256).await?;
    let ranges = split_ranges(total_size);
    let transferred = Arc::new(AtomicU64::new(0));

    if ranges.len() > 1 {
        let (mut send, mut recv) = conn.open_bi().await?;
        send_header(
            &mut send,
            &QuicStreamHeader {
                ticket: ticket.to_owned(),
                op: QuicOp::SharedPut {
                    rel_path: remote_rel_path.to_owned(),
                    offset: 0,
                    length: 0,
                    total_size,
                    preallocate: true,
                },
            },
        )
        .await?;
        send.finish()?;
        read_status(&mut recv).await?;
    }

    let prealloc_inline = ranges.len() == 1;
    let tasks = ranges.into_iter().map(|(start, len)| {
        let state = state.clone();
        let conn = conn.clone();
        let ticket = ticket.to_owned();
        let rel = remote_rel_path.to_owned();
        let path = local_path.to_path_buf();
        let cancel = cancel.clone();
        let transferred = transferred.clone();
        let on_progress = on_progress.clone();
        async move {
            let (mut send, mut recv) = conn.open_bi().await?;
            send_header(
                &mut send,
                &QuicStreamHeader {
                    ticket,
                    op: QuicOp::SharedPut {
                        rel_path: rel,
                        offset: start,
                        length: len,
                        total_size,
                        preallocate: prealloc_inline,
                    },
                },
            )
            .await?;
            let mut pos = start;
            let mut remaining = len;
            while remaining > 0 {
                ensure!(!cancel.is_cancelled(), "cancelled");
                let want = remaining.min(IO_CHUNK as u64) as usize;
                let p = path.clone();
                let chunk =
                    tokio::task::spawn_blocking(move || shared_drive::read_at(&p, pos, want))
                        .await??;
                ensure!(!chunk.is_empty(), "unexpected EOF reading local file");
                let mut offset_in_chunk = 0usize;
                while offset_in_chunk < chunk.len() {
                    let left = chunk.len() - offset_in_chunk;
                    let slice_len = tokio::select! {
                        _ = cancel.cancelled() => bail!("cancelled"),
                        n = state.transfers.pace_slice(left, relayed) => n,
                    };
                    send.write_all(&chunk[offset_in_chunk..offset_in_chunk + slice_len])
                        .await?;
                    offset_in_chunk += slice_len;
                }
                pos += chunk.len() as u64;
                remaining -= chunk.len() as u64;
                let done = transferred.fetch_add(chunk.len() as u64, Ordering::Relaxed)
                    + chunk.len() as u64;
                on_progress(done);
            }
            send.finish()?;
            read_status(&mut recv).await?;
            Ok::<_, anyhow::Error>(())
        }
    });

    let res = try_join_all(tasks).await;
    conn.close(0u32.into(), b"done");
    endpoint.wait_idle().await;
    res?;
    Ok(())
}

/// Downloads a remote shared drive file via parallel BBR QUIC streams into an atomic temp file.
#[allow(clippy::too_many_arguments)]
pub async fn download_shared_file(
    state: &Shared,
    addr: SocketAddr,
    cert_sha256: &str,
    ticket: &str,
    remote_rel_path: &str,
    total_size: u64,
    dest_path: &Path,
    relayed: bool,
    cancel: CancellationToken,
    on_progress: Arc<dyn Fn(u64) + Send + Sync>,
) -> Result<PathBuf> {
    let (endpoint, conn) = connect_client(addr, cert_sha256).await?;
    if let Some(parent) = dest_path.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }
    let part_path = dest_path.with_extension(format!(
        "{}.moondrop-dl",
        dest_path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("tmp")
    ));
    {
        let p = part_path.clone();
        tokio::task::spawn_blocking(move || -> Result<()> {
            let f = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&p)?;
            f.set_len(total_size)?;
            Ok(())
        })
        .await??;
    }

    let ranges = split_ranges(total_size);
    let transferred = Arc::new(AtomicU64::new(0));
    let tasks = ranges.into_iter().map(|(start, len)| {
        let state = state.clone();
        let conn = conn.clone();
        let ticket = ticket.to_owned();
        let rel = remote_rel_path.to_owned();
        let part = part_path.clone();
        let cancel = cancel.clone();
        let transferred = transferred.clone();
        let on_progress = on_progress.clone();
        async move {
            let (mut send, mut recv) = conn.open_bi().await?;
            send_header(
                &mut send,
                &QuicStreamHeader {
                    ticket,
                    op: QuicOp::SharedGet {
                        rel_path: rel,
                        offset: start,
                        length: len,
                    },
                },
            )
            .await?;
            send.finish()?;
            read_status(&mut recv).await?;
            let mut pos = start;
            let mut remaining = len;
            let mut buf = vec![0u8; IO_CHUNK];
            while remaining > 0 {
                ensure!(!cancel.is_cancelled(), "cancelled");
                let want = remaining.min(buf.len() as u64) as usize;
                let Some(n) = recv.read(&mut buf[..want]).await? else {
                    bail!("QUIC 下载流提前中断");
                };
                if n == 0 {
                    continue;
                }
                if relayed {
                    tokio::select! {
                        _ = cancel.cancelled() => bail!("cancelled"),
                        _ = state.transfers.pace(n, true) => {}
                    }
                }
                let data = buf[..n].to_vec();
                let p = part.clone();
                tokio::task::spawn_blocking(move || shared_drive::write_at(&p, pos, &data))
                    .await??;
                pos += n as u64;
                remaining -= n as u64;
                let done = transferred.fetch_add(n as u64, Ordering::Relaxed) + n as u64;
                on_progress(done);
            }
            Ok::<_, anyhow::Error>(())
        }
    });

    let res = try_join_all(tasks).await;
    conn.close(0u32.into(), b"done");
    endpoint.wait_idle().await;
    if let Err(e) = res {
        let _ = tokio::fs::remove_file(&part_path).await;
        return Err(e);
    }
    if dest_path.exists() {
        let _ = tokio::fs::remove_file(dest_path).await;
    }
    tokio::fs::rename(&part_path, dest_path).await?;
    Ok(dest_path.to_path_buf())
}

#[cfg(test)]
mod security_tests {
    use super::*;

    #[test]
    fn only_unavailable_transport_allows_retry() {
        use QuicTerminalOpenError::*;
        assert!(classify_handshake(quinn::ConnectionError::TimedOut).permits_fallback());
        for failure in [
            classify_handshake(quinn::ConnectionError::VersionMismatch),
            AuthenticationFailed(anyhow!("certificate or exporter")),
            ProtocolViolation(anyhow!("malformed challenge")),
            Denied("policy".into()),
            OutcomeUnknown(anyhow!("Ready timeout")),
        ] {
            assert!(!failure.permits_fallback());
        }
    }

    #[test]
    fn continuous_output_cannot_refresh_heartbeat_or_idle_deadline() {
        let last = Instant::now();
        for ms in 0..HEARTBEAT_TIMEOUT.as_millis() as u64 {
            assert!(terminal_timeout(last, last + Duration::from_millis(ms), false).is_none());
        }
        assert_eq!(
            terminal_timeout(last, last + HEARTBEAT_TIMEOUT, false),
            Some("terminal heartbeat timeout")
        );
        assert!(terminal_timeout(last, last, true).is_some());
    }

    #[cfg(windows)]
    #[test]
    fn failed_ready_reclaims_registered_host_and_cancels_child() -> Result<()> {
        let (_tmp, state, _) = crate::state::test_state_with_peer()?;
        let session = state.terminal.register_test_session("pending");
        let failed = (|| -> Result<()> {
            let _guard = HostSessionGuard {
                state: state.clone(),
                sid: "pending".into(),
            };
            Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe))?;
            Ok(())
        })();
        assert!(failed.is_err());
        assert!(session.cancel.is_cancelled());
        assert!(!state.terminal.has_host_sessions());
        Ok(())
    }
}
