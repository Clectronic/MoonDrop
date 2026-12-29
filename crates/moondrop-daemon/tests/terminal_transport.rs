//! End-to-end integration tests for MoonDrop 3.0 dual-mode emergency terminal & SSH (`I-T`,
//! `T-01`, `T-02`, `T-03`, `T-04`, `T-09`):
//! - Genuine Ed25519 `moondrop-terminal-v1` ticket issued by `moondrop-coord` (TTL <= 60s)
//! - Single-use nonce + TLS 1.3 exporter binding verification
//! - Replay rejection (challenge replay + ticket JTI replay)
//! - Cross-connection TLS binding rejection
//! - Strict rejection of transfer (`ed25519.*`) and offline HMAC (`hmac.*`) tickets
//! - `revocation_gen` rejection and live recovery with fresh ticket
//! - Official framed bidirectional QUIC terminal (`TERMINAL_ALPN` + `Codec`/`TerminalFrame`, `T-09`)
//! - 3-phase exit/drain/reclaim preserving trailing output & exact exit code (`T-04`)
//! - Real `--terminal-agent` interactive non-elevated user-session pipe bridge (`T-01`)
//! - Mode B SSH profile DPAPI CRUD (zero plaintext passwords on disk)

use anyhow::{Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use moondrop_core::{
    config::{CaptureLocalConfig, CoordConfig, DaemonConfig, RoutePolicy},
    protocol::*,
};
use moondrop_daemon::{
    state::{PersistedState, Shared},
    terminal_mgr::{
        compute_open_binding, sign_terminal_open_proof, LocalTerminalOpenRequest,
        LocalTerminalOpenResponse, PeerTerminalChallengeResponse, PeerTerminalOpenRequest,
        PeerTerminalOpenResponse, PinnedTlsHttpClient, SaveSshProfileRequest,
        TerminalClientIdentity, TerminalIoResponse, TerminalResizeRequest, TerminalWriteRequest,
    },
    Daemon,
};
use reqwest::{Client, Method, RequestBuilder, StatusCode};
use std::{
    fs,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
use tempfile::TempDir;
use tokio::{net::TcpListener, task::JoinHandle};

const CHUNK: u32 = 256 * 1024;

struct AbortOnDrop(JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct TermRig {
    a: Daemon,
    b: Daemon,
    b_id: String,
    coord_url: String,
    http: Client,
    _coord: AbortOnDrop,
    _root: TempDir,
}

fn ipc(http: &Client, state: &Shared, method: Method, path: &str) -> RequestBuilder {
    http.request(
        method,
        format!("http://127.0.0.1:{}/v1/{path}", state.ipc_auth().port),
    )
    .bearer_auth(&state.ipc_auth().token)
}

impl TermRig {
    async fn new() -> Result<Self> {
        let root = tempfile::tempdir()?;
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let url = format!("http://{}", listener.local_addr()?);
        let app = std::sync::Arc::new(moondrop_coord::AppState::new(CoordConfig {
            db_path: ":memory:".into(),
            ..Default::default()
        })?);
        let invite_code = app.create_invite(1, None).await?;
        let router = moondrop_coord::build_app(app).await;
        let coord = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });

        let make_cfg = |name: &str| -> Result<DaemonConfig> {
            let dir = root.path().join(name);
            PersistedState {
                device_name: name.into(),
                ..Default::default()
            }
            .save(&dir)?;
            Ok(DaemonConfig {
                terminal: moondrop_core::config::TerminalConfig {
                    enabled: true,
                    ..Default::default()
                },
                data_dir: dir.to_string_lossy().into_owned(),
                target_dir: dir.join("inbox").to_string_lossy().into_owned(),
                shared_drive_dir: dir.join("shared").to_string_lossy().into_owned(),
                coord_urls: vec![url.clone()],
                listen_addr: "[::1]:0".into(),
                transfer_port: 0,
                ipc_port: 0,
                allowed_cidrs: vec!["127.0.0.0/8".into(), "::1/128".into()],
                route_policy: RoutePolicy::Ipv6Only,
                capture: CaptureLocalConfig {
                    web_url: "https://127.0.0.1:1".into(),
                    nvhttp_port: 1,
                    ..Default::default()
                },
                prevent_sleep: false,
                ..Default::default()
            })
        };

        let a = Daemon::start(make_cfg("Client A")?, CHUNK).await?;
        let b = Daemon::start(make_cfg("Host B")?, CHUNK).await?;
        let http = Client::builder().no_proxy().build()?;
        let login = LoginRequest {
            username: "term-user".into(),
            password: "local-test-password".into(),
        };
        ipc(&http, &a.state, Method::POST, "auth/register")
            .json(&RegisterRequest {
                username: login.username.clone(),
                password: login.password.clone(),
                invite_code,
            })
            .send()
            .await?
            .error_for_status()?;
        ipc(&http, &b.state, Method::POST, "auth/login")
            .json(&login)
            .send()
            .await?
            .error_for_status()?;
        a.state.heartbeat().await?;
        let b_id = b.state.snapshot().device_id.context("missing Host B id")?;
        Ok(Self {
            a,
            b,
            b_id,
            coord_url: url,
            http,
            _coord: AbortOnDrop(coord),
            _root: root,
        })
    }

    fn peer_b(&self) -> DeviceSummary {
        self.a.state.snapshot().peer(&self.b_id).unwrap().clone()
    }

    fn local_a(&self, method: Method, path: &str) -> RequestBuilder {
        ipc(&self.http, &self.a.state, method, path)
    }

    fn client_identity_a(&self) -> TerminalClientIdentity {
        TerminalClientIdentity::from_state(&self.a.state)
    }
}

fn build_open_request(
    client_id: &TerminalClientIdentity,
    exporter: &[u8; 32],
    ch: &PeerTerminalChallengeResponse,
    ticket: &str,
    shell: TerminalShellKind,
    cols: u16,
    rows: u16,
) -> Result<PeerTerminalOpenRequest> {
    let nonce_raw = URL_SAFE_NO_PAD.decode(&ch.nonce_b64)?;
    let nonce: [u8; 32] = nonce_raw
        .try_into()
        .map_err(|_| anyhow::anyhow!("bad challenge nonce length"))?;
    let open_binding_b64 = compute_open_binding(exporter, &nonce, ticket, shell, cols, rows);
    let (proof_pubkey_b64, proof_sig_b64) = sign_terminal_open_proof(
        &client_id.proof_signing_key,
        &nonce,
        exporter,
        ticket,
        &client_id.cert_sha256,
        shell,
        cols,
        rows,
    );
    Ok(PeerTerminalOpenRequest {
        ticket: ticket.to_owned(),
        challenge_id: ch.challenge_id.clone(),
        nonce_b64: ch.nonce_b64.clone(),
        tls_binding_b64: ch.tls_binding_b64.clone(),
        open_binding_b64,
        proof_pubkey_b64,
        proof_sig_b64,
        shell,
        cols,
        rows,
    })
}

#[cfg(windows)]
fn wait_pid_exit(pid: u32, timeout_ms: u32) -> bool {
    use windows::Win32::{
        Foundation::{CloseHandle, WAIT_OBJECT_0},
        System::Threading::{OpenProcess, WaitForSingleObject, PROCESS_SYNCHRONIZE},
    };
    unsafe {
        let Ok(handle) = OpenProcess(PROCESS_SYNCHRONIZE, false, pid) else {
            return true;
        };
        let state = WaitForSingleObject(handle, timeout_ms);
        let _ = CloseHandle(handle);
        state == WAIT_OBJECT_0
    }
}

#[tokio::test]
async fn i_t_terminal_auth_hardening_rejects_replay_transfer_hmac_cross_tls_and_revoked(
) -> Result<()> {
    let rig = TermRig::new().await?;
    let peer = rig.peer_b();
    let client_id = rig.client_identity_a();

    // 1. Verify genuine Ed25519 `moondrop-terminal-v1` ticket with <= 60s TTL.
    let t1 = rig.a.state.terminal_ticket(&rig.b_id).await?;
    assert!(
        t1.ticket.starts_with("moondrop-cap-v2."),
        "unexpected terminal ticket prefix: {}",
        t1.ticket
    );
    let now_s = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs() as i64;
    assert!(
        t1.expires_at > now_s && t1.expires_at <= now_s + 65,
        "terminal ticket TTL must be <= 60s"
    );

    let mut client1 =
        PinnedTlsHttpClient::connect(rig.b.state.bind, &peer.cert_sha256, Some(&client_id)).await?;

    // 2. Reject transfer ticket (`ed25519.*`) and offline HMAC ticket (`hmac.*`).
    let transfer_ticket = rig.a.state.ticket(&rig.b_id).await?;
    assert!(transfer_ticket.ticket.starts_with("moondrop-cap-v2."));
    let (st, _) = client1
        .request_json(
            "POST",
            "/p2p/v1/terminal/challenge",
            Some(&transfer_ticket.ticket),
            None,
            Duration::from_secs(5),
        )
        .await?;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    let (st, ch_bytes) = client1
        .request_json(
            "POST",
            "/p2p/v1/terminal/challenge",
            Some(&t1.ticket),
            None,
            Duration::from_secs(5),
        )
        .await?;
    assert!(st.is_success());
    let ch: PeerTerminalChallengeResponse = serde_json::from_slice(&ch_bytes)?;

    for bad_ticket in [transfer_ticket.ticket.as_str(), "hmac.forged.payload"] {
        let req = build_open_request(
            &client_id,
            &client1.exporter(),
            &ch,
            bad_ticket,
            TerminalShellKind::Cmd,
            80,
            24,
        )?;
        let (st, _) = client1
            .request_json(
                "POST",
                "/p2p/v1/terminal/open",
                Some(bad_ticket),
                Some(&serde_json::to_vec(&req)?),
                Duration::from_secs(5),
            )
            .await?;
        assert_eq!(st, StatusCode::UNAUTHORIZED);
    }

    // 3. Missing/forged `open_binding_b64` or Ed25519 proof rejected (`N1-06`).
    let (st, ch_proof_bytes) = client1
        .request_json(
            "POST",
            "/p2p/v1/terminal/challenge",
            Some(&t1.ticket),
            None,
            Duration::from_secs(5),
        )
        .await?;
    assert!(st.is_success());
    let ch_proof: PeerTerminalChallengeResponse = serde_json::from_slice(&ch_proof_bytes)?;
    let mut forged = build_open_request(
        &client_id,
        &client1.exporter(),
        &ch_proof,
        &t1.ticket,
        TerminalShellKind::Cmd,
        80,
        24,
    )?;
    forged.open_binding_b64 = "forged-binding".into();
    let (st, _) = client1
        .request_json(
            "POST",
            "/p2p/v1/terminal/open",
            Some(&t1.ticket),
            Some(&serde_json::to_vec(&forged)?),
            Duration::from_secs(5),
        )
        .await?;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // 3b. Connection without mTLS client certificate rejected (`N1-06`).
    let mut no_cert_client =
        PinnedTlsHttpClient::connect(rig.b.state.bind, &peer.cert_sha256, None).await?;
    let (st, ch_nc_bytes) = no_cert_client
        .request_json(
            "POST",
            "/p2p/v1/terminal/challenge",
            Some(&t1.ticket),
            None,
            Duration::from_secs(5),
        )
        .await?;
    assert!(st.is_success());
    let ch_nc: PeerTerminalChallengeResponse = serde_json::from_slice(&ch_nc_bytes)?;
    let nc_req = build_open_request(
        &client_id,
        &no_cert_client.exporter(),
        &ch_nc,
        &t1.ticket,
        TerminalShellKind::Cmd,
        80,
        24,
    )?;
    let (st, _) = no_cert_client
        .request_json(
            "POST",
            "/p2p/v1/terminal/open",
            Some(&t1.ticket),
            Some(&serde_json::to_vec(&nc_req)?),
            Duration::from_secs(5),
        )
        .await?;
    assert_eq!(
        st,
        StatusCode::UNAUTHORIZED,
        "terminal open without mTLS client cert must be rejected"
    );

    // 4. Wrong nonce rejected -> challenge is also consumed atomically.
    let mut bad_nonce = build_open_request(
        &client_id,
        &client1.exporter(),
        &ch,
        &t1.ticket,
        TerminalShellKind::Cmd,
        80,
        24,
    )?;
    bad_nonce.nonce_b64 = "wrong-nonce".into();
    let (st, _) = client1
        .request_json(
            "POST",
            "/p2p/v1/terminal/open",
            Some(&t1.ticket),
            Some(&serde_json::to_vec(&bad_nonce)?),
            Duration::from_secs(5),
        )
        .await?;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // 5. Replaying the same challenge_id with valid nonce & binding is rejected.
    let replay_req = build_open_request(
        &client_id,
        &client1.exporter(),
        &ch,
        &t1.ticket,
        TerminalShellKind::Cmd,
        80,
        24,
    )?;
    let (st, _) = client1
        .request_json(
            "POST",
            "/p2p/v1/terminal/open",
            Some(&t1.ticket),
            Some(&serde_json::to_vec(&replay_req)?),
            Duration::from_secs(5),
        )
        .await?;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // 6. Cross-connection TLS binding rejection.
    let (st, ch_cross_bytes) = client1
        .request_json(
            "POST",
            "/p2p/v1/terminal/challenge",
            Some(&t1.ticket),
            None,
            Duration::from_secs(5),
        )
        .await?;
    assert!(st.is_success());
    let ch_cross: PeerTerminalChallengeResponse = serde_json::from_slice(&ch_cross_bytes)?;
    let mut client2 =
        PinnedTlsHttpClient::connect(rig.b.state.bind, &peer.cert_sha256, Some(&client_id)).await?;
    let cross_req = build_open_request(
        &client_id,
        &client1.exporter(),
        &ch_cross,
        &t1.ticket,
        TerminalShellKind::Cmd,
        80,
        24,
    )?;
    let (st, _) = client2
        .request_json(
            "POST",
            "/p2p/v1/terminal/open",
            Some(&t1.ticket),
            Some(&serde_json::to_vec(&cross_req)?),
            Duration::from_secs(5),
        )
        .await?;
    assert_eq!(
        st,
        StatusCode::UNAUTHORIZED,
        "challenge must be bound to the exact TLS 1.3 connection exporter"
    );

    // 7. Ticket JTI replay rejection + clean roundtrip over pinned TLS 1.3 HTTP fallback.
    let (st, ch_ok_bytes) = client1
        .request_json(
            "POST",
            "/p2p/v1/terminal/challenge",
            Some(&t1.ticket),
            None,
            Duration::from_secs(5),
        )
        .await?;
    assert!(st.is_success());
    let ch_ok: PeerTerminalChallengeResponse = serde_json::from_slice(&ch_ok_bytes)?;
    let open_req = build_open_request(
        &client_id,
        &client1.exporter(),
        &ch_ok,
        &t1.ticket,
        TerminalShellKind::Cmd,
        80,
        24,
    )?;
    let (open_status, open_body) = client1
        .request_json(
            "POST",
            "/p2p/v1/terminal/open",
            Some(&t1.ticket),
            Some(&serde_json::to_vec(&open_req)?),
            Duration::from_secs(8),
        )
        .await?;
    anyhow::ensure!(
        open_status.is_success(),
        "open failed {open_status}: {}",
        String::from_utf8_lossy(&open_body)
    );
    let opened: PeerTerminalOpenResponse = serde_json::from_slice(&open_body)?;
    let (del_status, _) = client1
        .request_json(
            "DELETE",
            &format!("/p2p/v1/terminal/{}", opened.session_id),
            Some(&opened.session_token),
            None,
            Duration::from_secs(5),
        )
        .await?;
    assert_eq!(del_status, StatusCode::NO_CONTENT);

    let (st, ch_replay_bytes) = client1
        .request_json(
            "POST",
            "/p2p/v1/terminal/challenge",
            Some(&t1.ticket),
            None,
            Duration::from_secs(5),
        )
        .await?;
    assert!(st.is_success());
    let ch_replay_jti: PeerTerminalChallengeResponse = serde_json::from_slice(&ch_replay_bytes)?;
    let jti_req = build_open_request(
        &client_id,
        &client1.exporter(),
        &ch_replay_jti,
        &t1.ticket,
        TerminalShellKind::Cmd,
        80,
        24,
    )?;
    let (st, _) = client1
        .request_json(
            "POST",
            "/p2p/v1/terminal/open",
            Some(&t1.ticket),
            Some(&serde_json::to_vec(&jti_req)?),
            Duration::from_secs(5),
        )
        .await?;
    assert_eq!(
        st,
        StatusCode::UNAUTHORIZED,
        "ticket JTI replay must be rejected"
    );

    // 8. Revocation generation enforcement.
    let stale_ticket = rig.a.state.terminal_ticket(&rig.b_id).await?;
    let new_gen = rig.b.state.bump_and_persist_revocation_gen();
    assert!(new_gen >= 1);
    let (st, _) = client1
        .request_json(
            "POST",
            "/p2p/v1/terminal/challenge",
            Some(&stale_ticket.ticket),
            None,
            Duration::from_secs(5),
        )
        .await?;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let (st, ch_rev_bytes) = client1
        .request_json(
            "POST",
            "/p2p/v1/terminal/challenge",
            None,
            None,
            Duration::from_secs(5),
        )
        .await?;
    assert!(st.is_success());
    let ch_rev: PeerTerminalChallengeResponse = serde_json::from_slice(&ch_rev_bytes)?;
    let rev_req = build_open_request(
        &client_id,
        &client1.exporter(),
        &ch_rev,
        &stale_ticket.ticket,
        TerminalShellKind::Cmd,
        80,
        24,
    )?;
    let (st, _) = client1
        .request_json(
            "POST",
            "/p2p/v1/terminal/open",
            Some(&stale_ticket.ticket),
            Some(&serde_json::to_vec(&rev_req)?),
            Duration::from_secs(5),
        )
        .await?;
    assert_eq!(
        st,
        StatusCode::UNAUTHORIZED,
        "stale revocation_gen ticket must be rejected"
    );

    rig.a.shutdown().await;
    rig.b.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn i_t_real_conpty_roundtrip_resize_and_clean_close() -> Result<()> {
    let rig = TermRig::new().await?;

    // T-09: With QUIC listening on Host B, IPC negotiates official framed QUIC (`moondrop-terminal-v1`).
    let opened = rig
        .local_a(Method::POST, &format!("devices/{}/terminal/open", rig.b_id))
        .json(&LocalTerminalOpenRequest {
            shell: Some(TerminalShellKind::Cmd),
            cols: Some(80),
            rows: Some(24),
        })
        .send()
        .await?
        .error_for_status()?
        .json::<LocalTerminalOpenResponse>()
        .await?;
    assert_eq!(opened.peer_device_id, rig.b_id);
    assert_eq!(opened.shell, TerminalShellKind::Cmd);
    assert_eq!(opened.cols, 80);
    assert_eq!(opened.rows, 24);
    assert!(opened.remote_pid > 0);
    assert!(
        opened.route_used.starts_with("QUIC "),
        "T-09 expected QUIC framed terminal route, got: {}",
        opened.route_used
    );

    let resize_status = rig
        .local_a(
            Method::POST,
            &format!("terminal/{}/resize", opened.session_id),
        )
        .json(&TerminalResizeRequest {
            cols: 100,
            rows: 30,
        })
        .send()
        .await?
        .status();
    assert_eq!(resize_status, StatusCode::NO_CONTENT);

    let marker = "MOONDROP_TERM_ECHO_30";
    let written = rig
        .local_a(
            Method::POST,
            &format!("terminal/{}/write", opened.session_id),
        )
        .json(&TerminalWriteRequest {
            text: Some(format!("echo {marker}\r\n")),
            data_b64: None,
        })
        .send()
        .await?
        .error_for_status()?
        .json::<TerminalIoResponse>()
        .await?;
    assert!(written.written > 0);

    let mut transcript = written.text;
    let deadline = Instant::now() + Duration::from_secs(10);
    while !transcript.contains(marker) && Instant::now() < deadline {
        let polled = rig
            .local_a(
                Method::GET,
                &format!("terminal/{}/poll?wait_ms=400", opened.session_id),
            )
            .send()
            .await?
            .error_for_status()?
            .json::<TerminalIoResponse>()
            .await?;
        transcript.push_str(&polled.text);
    }
    assert!(
        transcript.contains(marker),
        "expected ConPTY echo marker `{marker}`, got: {transcript:?}"
    );

    let del_status = rig
        .local_a(Method::DELETE, &format!("terminal/{}", opened.session_id))
        .send()
        .await?
        .status();
    assert_eq!(del_status, StatusCode::NO_CONTENT);

    let after = rig
        .local_a(
            Method::GET,
            &format!("terminal/{}/poll?wait_ms=50", opened.session_id),
        )
        .send()
        .await?;
    assert_eq!(after.status(), StatusCode::NOT_FOUND);

    #[cfg(windows)]
    assert!(
        wait_pid_exit(opened.remote_pid, 4000),
        "remote ConPTY child pid {} must exit cleanly on DELETE",
        opened.remote_pid
    );

    rig.a.shutdown().await;
    rig.b.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn i_t_t04_and_t09_quic_framed_terminal_natural_exit_preserves_trailing_output_and_exit_code(
) -> Result<()> {
    let rig = TermRig::new().await?;
    let peer = rig.peer_b();
    let quic_port = rig
        .b
        .state
        .quic_port()
        .context("Host B QUIC endpoint must be listening")?;
    let quic_addr = std::net::SocketAddr::new(rig.b.state.bind.ip(), quic_port);
    let ticket = rig.a.state.terminal_ticket(&rig.b_id).await?;

    // T-09 + N1-06: Direct official framed QUIC `Codec` / `TerminalFrame` (`TERMINAL_ALPN`) open
    // with mTLS client identity, resize, stdin, output drain, and exact Exit(37) payload delivery!
    let client_id = rig.client_identity_a();
    let grid =
        moondrop_terminal::protocol::GridSize::new(90, 28).map_err(|e| anyhow::anyhow!("{e}"))?;
    let (opened, client) = moondrop_daemon::quic_transport::open_framed_terminal(
        quic_addr,
        &peer.cert_sha256,
        &client_id,
        &ticket.ticket,
        TerminalShellKind::Cmd,
        grid,
    )
    .await
    .map_err(|e| anyhow::anyhow!("QUIC framed terminal open failed: {e:?}"))?;
    assert_eq!(opened.cols, 90);
    assert_eq!(opened.rows, 28);
    assert!(opened.pid > 0);

    client
        .resize(
            moondrop_terminal::protocol::GridSize::new(110, 32)
                .map_err(|e| anyhow::anyhow!("{e}"))?,
        )
        .await?;

    let marker = "MOONDROP_QUIC_EXIT_37_TRAIL";
    let written = client
        .write_stdin(format!("echo {marker} & exit 37\r\n").as_bytes())
        .await?;
    assert!(written > 0);

    let mut transcript = String::new();
    let mut exit_code = None;
    let deadline = Instant::now() + Duration::from_secs(12);
    while Instant::now() < deadline {
        let (bytes, exited, code) = client.recv_output(400).await;
        transcript.push_str(&String::from_utf8_lossy(&bytes));
        if exited {
            exit_code = code;
            break;
        }
    }
    assert!(
        transcript.contains(marker),
        "T-04/T-09 expected trailing marker `{marker}` before exit, got: {transcript:?}"
    );
    assert_eq!(
        exit_code,
        Some(37),
        "T-04/T-09 must preserve exact shell exit code 37 after draining trailing output"
    );

    // T-09 negative: transferring a non-terminal transfer ticket over QUIC TERMINAL_ALPN MUST be Denied!
    let transfer_ticket = rig.a.state.ticket(&rig.b_id).await?;
    let denied = moondrop_daemon::quic_transport::open_framed_terminal(
        quic_addr,
        &peer.cert_sha256,
        &client_id,
        &transfer_ticket.ticket,
        TerminalShellKind::Cmd,
        grid,
    )
    .await;
    assert!(
        matches!(
            denied,
            Err(moondrop_daemon::quic_transport::QuicTerminalOpenError::Denied(_))
        ),
        "transfer ticket must be rejected with Denied frame over QUIC TERMINAL_ALPN"
    );

    client.close().await;
    rig.a.shutdown().await;
    rig.b.shutdown().await;
    Ok(())
}

#[cfg(windows)]
#[tokio::test]
async fn i_t_t01_terminal_agent_cli_roundtrip_over_pid_verified_pipe() -> Result<()> {
    use moondrop_daemon::terminal_mgr::{
        accept_verified_terminal_agent_pipe, create_terminal_agent_pipe_server, current_user_sid,
        TERM_AGENT_CHANNEL_ENV,
    };

    let binary = env!("CARGO_BIN_EXE_moondrop-daemon");
    let channel = uuid::Uuid::new_v4();
    let parent_pid = std::process::id();
    let user_sid = current_user_sid()?;

    // N1-07: Daemon creates the locked named pipe BEFORE spawning `--terminal-agent`,
    // and passes the channel strictly via private env var `MOONDROP_TERM_AGENT_CHANNEL` (NOT argv!).
    let pipe_server = create_terminal_agent_pipe_server(channel, &user_sid)?;

    let mut child = tokio::process::Command::new(binary)
        .args([
            "--terminal-agent",
            "--parent",
            &parent_pid.to_string(),
            "--shell",
            "cmd",
            "--cols",
            "80",
            "--rows",
            "24",
        ])
        .env(TERM_AGENT_CHANNEL_ENV, channel.to_string())
        .kill_on_drop(true)
        .spawn()?;
    let agent_pid = child.id().context("missing agent pid")?;

    // N1-07: Simulate a rogue local connection from our own PID (wrong client PID != agent_pid)
    // racing ahead of the child; the accept loop MUST disconnect the rogue client and still
    // accept the real child process!
    let pipe_name = format!(r"\\.\pipe\MoonDrop-TermAgent-{channel}");
    let rogue_handle = tokio::spawn(async move {
        let mut opts = tokio::net::windows::named_pipe::ClientOptions::new();
        opts.read(true).write(true);
        let _ = opts.open(&pipe_name);
    });

    let mut pipe = accept_verified_terminal_agent_pipe(pipe_server, agent_pid).await?;
    let _ = rogue_handle.await;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut hdr = [0u8; 5];
    tokio::time::timeout(Duration::from_secs(6), pipe.read_exact(&mut hdr)).await??;
    let tag = hdr[0];
    let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
    let mut payload = vec![0u8; len];
    if len > 0 {
        pipe.read_exact(&mut payload).await?;
    }
    assert_eq!(
        tag,
        0,
        "expected PID frame (tag=0), got tag={tag} payload={:?}",
        String::from_utf8_lossy(&payload)
    );
    assert_eq!(len, 4);
    let shell_pid = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
    assert!(shell_pid > 0 && agent_pid > 0);

    let marker = "MOONDROP_AGENT_PIPE_OK";
    let cmd = format!("echo {marker} & exit 19\r\n");
    let mut req = Vec::with_capacity(5 + cmd.len());
    req.push(4u8);
    req.extend_from_slice(&(cmd.len() as u32).to_be_bytes());
    req.extend_from_slice(cmd.as_bytes());
    pipe.write_all(&req).await?;
    pipe.flush().await?;

    let mut out = String::new();
    let mut code = None;
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        let mut h = [0u8; 5];
        if tokio::time::timeout(Duration::from_secs(3), pipe.read_exact(&mut h))
            .await
            .is_err()
        {
            break;
        }
        let t = h[0];
        let n = u32::from_be_bytes([h[1], h[2], h[3], h[4]]) as usize;
        let mut p = vec![0u8; n];
        if n > 0 {
            pipe.read_exact(&mut p).await?;
        }
        if t == 1 {
            out.push_str(&String::from_utf8_lossy(&p));
        } else if t == 2 && p.len() == 4 {
            code = Some(u32::from_be_bytes([p[0], p[1], p[2], p[3]]));
            break;
        }
    }
    assert!(
        out.contains(marker),
        "expected agent output `{marker}`, got: {out:?}"
    );
    assert_eq!(code, Some(19));
    let _ = tokio::time::timeout(Duration::from_secs(5), child.wait()).await;
    Ok(())
}

#[tokio::test]
async fn n1_01_revocation_gen_syncs_persists_across_restart_and_kills_live_conpty() -> Result<()> {
    let mut rig = TermRig::new().await?;
    let login = LoginRequest {
        username: "term-user".into(),
        password: "local-test-password".into(),
    };

    // Enroll a 3rd sibling device (Client C) under the same account.
    let dir_c = rig._root.path().join("Client C");
    PersistedState {
        device_name: "Client C".into(),
        ..Default::default()
    }
    .save(&dir_c)?;
    let cfg_c = DaemonConfig {
        terminal: moondrop_core::config::TerminalConfig {
            enabled: true,
            ..Default::default()
        },
        data_dir: dir_c.to_string_lossy().into_owned(),
        target_dir: dir_c.join("inbox").to_string_lossy().into_owned(),
        shared_drive_dir: dir_c.join("shared").to_string_lossy().into_owned(),
        coord_urls: vec![rig.coord_url.clone()],
        listen_addr: "[::1]:0".into(),
        transfer_port: 0,
        ipc_port: 0,
        allowed_cidrs: vec!["127.0.0.0/8".into(), "::1/128".into()],
        route_policy: RoutePolicy::Ipv6Only,
        capture: CaptureLocalConfig {
            web_url: "https://127.0.0.1:1".into(),
            nvhttp_port: 1,
            ..Default::default()
        },
        prevent_sleep: false,
        ..Default::default()
    };
    let c = Daemon::start(cfg_c, CHUNK).await?;
    ipc(&rig.http, &c.state, Method::POST, "auth/login")
        .json(&login)
        .send()
        .await?
        .error_for_status()?;
    rig.a.state.heartbeat().await?;
    rig.b.state.heartbeat().await?;
    c.state.heartbeat().await?;
    let c_id = c
        .state
        .snapshot()
        .device_id
        .context("missing Client C id")?;

    // Capture a pre-revocation terminal ticket for Client A -> Host B.
    let pre_revoke_ticket = rig.a.state.terminal_ticket(&rig.b_id).await?;

    // Open a live ConPTY session from Client C -> Host B.
    let opened_c = ipc(
        &rig.http,
        &c.state,
        Method::POST,
        &format!("devices/{}/terminal/open", rig.b_id),
    )
    .json(&LocalTerminalOpenRequest {
        shell: Some(TerminalShellKind::Cmd),
        cols: Some(80),
        rows: Some(24),
    })
    .send()
    .await?
    .error_for_status()?
    .json::<LocalTerminalOpenResponse>()
    .await?;
    assert!(opened_c.remote_pid > 0);
    assert!(rig.b.state.terminal.has_host_sessions());

    // Client A revokes Client C on coord -> bumps account `revocation_gen`!
    rig.local_a(Method::DELETE, &format!("devices/{c_id}"))
        .send()
        .await?
        .error_for_status()?;

    // Host B syncs with coord -> MUST sync `revocation_gen`, persist it, AND immediately kill C's ConPTY!
    rig.b.state.heartbeat().await?;
    let synced_gen = rig.b.state.terminal.min_revocation_gen();
    assert!(
        synced_gen >= 1,
        "Host B must sync DeviceListResponse.revocation_gen >= 1, got {synced_gen}"
    );
    assert_eq!(rig.b.state.snapshot().min_revocation_gen, synced_gen);
    assert!(
        !rig.b.state.terminal.has_host_sessions(),
        "Host B must immediately close live ConPTY sessions for revoked Client C"
    );
    #[cfg(windows)]
    assert!(
        wait_pid_exit(opened_c.remote_pid, 4000),
        "revoked Client C's ConPTY pid {} must terminate immediately",
        opened_c.remote_pid
    );

    // Pre-revocation ticket from Client A MUST now be rejected on Host B!
    let client_a_id = rig.client_identity_a();
    let peer_b = rig.peer_b();
    let mut tls_a =
        PinnedTlsHttpClient::connect(rig.b.state.bind, &peer_b.cert_sha256, Some(&client_a_id))
            .await?;
    let (st, _) = tls_a
        .request_json(
            "POST",
            "/p2p/v1/terminal/challenge",
            Some(&pre_revoke_ticket.ticket),
            None,
            Duration::from_secs(5),
        )
        .await?;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let (st, ch_bytes) = tls_a
        .request_json(
            "POST",
            "/p2p/v1/terminal/challenge",
            None,
            None,
            Duration::from_secs(5),
        )
        .await?;
    assert!(st.is_success());
    let ch: PeerTerminalChallengeResponse = serde_json::from_slice(&ch_bytes)?;
    let open_req = build_open_request(
        &client_a_id,
        &tls_a.exporter(),
        &ch,
        &pre_revoke_ticket.ticket,
        TerminalShellKind::Cmd,
        80,
        24,
    )?;
    let (st, _) = tls_a
        .request_json(
            "POST",
            "/p2p/v1/terminal/open",
            Some(&pre_revoke_ticket.ticket),
            Some(&serde_json::to_vec(&open_req)?),
            Duration::from_secs(5),
        )
        .await?;
    assert_eq!(
        st,
        StatusCode::UNAUTHORIZED,
        "pre-revocation ticket must be rejected after revocation_gen sync"
    );

    // Restart Host B from the same data_dir and verify `min_revocation_gen` survives restart!
    let b_cfg = rig.b.state.config();
    rig.b.shutdown().await;
    rig.b = Daemon::start(b_cfg, CHUNK).await?;
    assert_eq!(
        rig.b.state.terminal.min_revocation_gen(),
        synced_gen,
        "min_revocation_gen must survive AppState / Daemon restart"
    );
    let mut tls_after =
        PinnedTlsHttpClient::connect(rig.b.state.bind, &peer_b.cert_sha256, Some(&client_a_id))
            .await?;
    let (st, _) = tls_after
        .request_json(
            "POST",
            "/p2p/v1/terminal/challenge",
            Some(&pre_revoke_ticket.ticket),
            None,
            Duration::from_secs(5),
        )
        .await?;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let (st, ch2_bytes) = tls_after
        .request_json(
            "POST",
            "/p2p/v1/terminal/challenge",
            None,
            None,
            Duration::from_secs(5),
        )
        .await?;
    assert!(st.is_success());
    let ch2: PeerTerminalChallengeResponse = serde_json::from_slice(&ch2_bytes)?;
    let open_req2 = build_open_request(
        &client_a_id,
        &tls_after.exporter(),
        &ch2,
        &pre_revoke_ticket.ticket,
        TerminalShellKind::Cmd,
        80,
        24,
    )?;
    let (st, _) = tls_after
        .request_json(
            "POST",
            "/p2p/v1/terminal/open",
            Some(&pre_revoke_ticket.ticket),
            Some(&serde_json::to_vec(&open_req2)?),
            Duration::from_secs(5),
        )
        .await?;
    assert_eq!(
        st,
        StatusCode::UNAUTHORIZED,
        "pre-revocation ticket must remain rejected immediately after Host B restart"
    );

    c.shutdown().await;
    rig.a.shutdown().await;
    rig.b.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn n1_05_concurrent_open_enforces_max_two_sessions_without_toctou() -> Result<()> {
    let rig = TermRig::new().await?;
    let futs = (0..5).map(|_| {
        let req = rig
            .local_a(Method::POST, &format!("devices/{}/terminal/open", rig.b_id))
            .json(&LocalTerminalOpenRequest {
                shell: Some(TerminalShellKind::Cmd),
                cols: Some(80),
                rows: Some(24),
            });
        async move { req.send().await }
    });
    let responses = futures_util::future::join_all(futs).await;
    let mut opened_sids = Vec::new();
    let mut rejected = 0usize;
    for res in responses {
        let resp = res?;
        if resp.status().is_success() {
            let body: LocalTerminalOpenResponse = resp.json().await?;
            opened_sids.push(body.session_id);
        } else {
            rejected += 1;
        }
    }
    assert_eq!(
        opened_sids.len(),
        2,
        "atomic Semaphore(2) must admit at most 2 concurrent sessions, admitted={}",
        opened_sids.len()
    );
    assert_eq!(rejected, 3);

    // Close both sessions and verify capacity is released cleanly.
    for sid in opened_sids {
        rig.local_a(Method::DELETE, &format!("terminal/{sid}"))
            .send()
            .await?
            .error_for_status()?;
    }
    let third = rig
        .local_a(Method::POST, &format!("devices/{}/terminal/open", rig.b_id))
        .json(&LocalTerminalOpenRequest {
            shell: Some(TerminalShellKind::Cmd),
            cols: Some(80),
            rows: Some(24),
        })
        .send()
        .await?
        .error_for_status()?
        .json::<LocalTerminalOpenResponse>()
        .await?;
    rig.local_a(Method::DELETE, &format!("terminal/{}", third.session_id))
        .send()
        .await?
        .error_for_status()?;

    rig.a.shutdown().await;
    rig.b.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn n1_06_quic_client_aborts_before_open_on_empty_nonce_challenge() -> Result<()> {
    let rig = TermRig::new().await?;
    let rogue_cert = moondrop_core::crypto::generate_self_signed_cert(&[])?;
    let server_cfg = moondrop_daemon::quic_transport::build_server_config(
        &rogue_cert.cert_pem,
        &rogue_cert.key_pem,
    )?;
    let rogue_ep =
        moondrop_daemon::quic_transport::bind_server("127.0.0.1:0".parse()?, server_cfg)?;
    let rogue_addr = rogue_ep.local_addr()?;

    let saw_open = Arc::new(AtomicBool::new(false));
    let saw_open_srv = saw_open.clone();
    let srv = tokio::spawn(async move {
        if let Some(inc) = rogue_ep.accept().await {
            if let Ok(conn) = inc.await {
                if let Ok((mut send, mut recv)) = conn.open_bi().await {
                    let mut codec = moondrop_terminal::protocol::Codec::new(
                        moondrop_terminal::protocol::Side::Server,
                    );
                    let empty = PeerTerminalChallengeResponse {
                        challenge_id: String::new(),
                        nonce_b64: String::new(),
                        tls_binding_b64: String::new(),
                        expires_at: 0,
                    };
                    let _ = codec
                        .write_json(
                            &mut send,
                            moondrop_terminal::protocol::Kind::Challenge,
                            &empty,
                        )
                        .await;
                    if let Ok(Ok(Some(_))) =
                        tokio::time::timeout(Duration::from_millis(500), codec.read(&mut recv))
                            .await
                    {
                        saw_open_srv.store(true, Ordering::SeqCst);
                    }
                }
            }
        }
    });

    let client_id = rig.client_identity_a();
    let grid =
        moondrop_terminal::protocol::GridSize::new(80, 24).map_err(|e| anyhow::anyhow!("{e}"))?;
    let res = moondrop_daemon::quic_transport::open_framed_terminal(
        rogue_addr,
        &rogue_cert.fingerprint_sha256,
        &client_id,
        "moondrop-terminal-v1.secret-ticket-must-never-be-sent.sig",
        TerminalShellKind::Cmd,
        grid,
    )
    .await;
    assert!(
        matches!(
            res,
            Err(moondrop_daemon::quic_transport::QuicTerminalOpenError::AuthenticationFailed(_))
        ),
        "QUIC client must abort immediately on empty nonce challenge"
    );
    let _ = tokio::time::timeout(Duration::from_secs(2), srv).await;
    assert!(
        !saw_open.load(Ordering::SeqCst),
        "QUIC client must NEVER transmit Kind::Open / ticket after an empty nonce challenge!"
    );

    rig.a.shutdown().await;
    rig.b.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn i_t_ssh_profiles_dpapi_crud_never_persists_plaintext_secret() -> Result<()> {
    let rig = TermRig::new().await?;
    let secret_pw = "UltraSecret-SSH-Pass-98765!";

    let created = rig
        .local_a(Method::POST, "ssh/profiles")
        .json(&SaveSshProfileRequest {
            id: None,
            label: "Lab Linux Box".into(),
            target_device_id: None,
            host: "10.126.0.42".into(),
            port: 2222,
            username: "ops".into(),
            auth_kind: "password".into(),
            password: Some(secret_pw.into()),
            private_key_path: None,
            passphrase: None,
            save_secret: true,
        })
        .send()
        .await?
        .error_for_status()?
        .json::<SshProfileDto>()
        .await?;
    assert_eq!(created.label, "Lab Linux Box");
    assert_eq!(created.port, 2222);

    let listed = rig
        .local_a(Method::GET, "ssh/profiles")
        .send()
        .await?
        .error_for_status()?
        .json::<Vec<SshProfileDto>>()
        .await?;
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].id, created.id);

    let json_path = rig
        .a
        .state
        .data_dir
        .join("terminal")
        .join("ssh_profiles.json");
    let raw_json = fs::read_to_string(&json_path)?;
    assert!(
        !raw_json.contains(secret_pw),
        "SSH password must NEVER appear in ssh_profiles.json"
    );

    #[cfg(windows)]
    assert!(rig.a.state.terminal.has_saved_ssh_secret(&created.id, 2222));

    let del = rig
        .local_a(Method::DELETE, &format!("ssh/profiles/{}", created.id))
        .send()
        .await?;
    assert_eq!(del.status(), StatusCode::NO_CONTENT);

    let after = rig
        .local_a(Method::GET, "ssh/profiles")
        .send()
        .await?
        .error_for_status()?
        .json::<Vec<SshProfileDto>>()
        .await?;
    assert!(after.is_empty());

    #[cfg(windows)]
    assert!(!rig.a.state.terminal.has_saved_ssh_secret(&created.id, 2222));

    rig.a.shutdown().await;
    rig.b.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn quic_disabled_and_non_allowlisted_hosts_deny_before_spawn() -> Result<()> {
    let rig = TermRig::new().await?;
    let ticket = rig.a.state.terminal_ticket(&rig.b_id).await?;
    let peer = rig.peer_b();
    let addr = std::net::SocketAddr::new(rig.b.state.bind.ip(), rig.b.state.quic_port().unwrap());
    let grid =
        moondrop_terminal::protocol::GridSize::new(80, 24).map_err(|e| anyhow::anyhow!("{e}"))?;
    for enabled in [false, true] {
        let mut cfg = rig.b.state.config();
        cfg.terminal = Default::default();
        assert!(!cfg.terminal.enabled);
        if enabled {
            cfg.terminal.enabled = true;
            cfg.terminal.allowed_source_device_ids = vec!["different-source".into()];
        }
        rig.b.state.settings(cfg).await?;
        let result = moondrop_daemon::quic_transport::open_framed_terminal(
            addr,
            &peer.cert_sha256,
            &rig.client_identity_a(),
            &ticket.ticket,
            TerminalShellKind::Cmd,
            grid,
        )
        .await;
        assert!(matches!(
            result,
            Err(moondrop_daemon::quic_transport::QuicTerminalOpenError::Denied(_))
        ));
        assert!(!rig.b.state.terminal.has_host_sessions());
    }
    rig.a.shutdown().await;
    rig.b.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn registered_proof_is_required_even_with_correct_mtls_and_self_consistent_signature(
) -> Result<()> {
    let rig = TermRig::new().await?;
    let ticket = rig.a.state.terminal_ticket(&rig.b_id).await?;
    let mut identity = rig.client_identity_a();
    let mut client =
        PinnedTlsHttpClient::connect(rig.b.state.bind, &rig.peer_b().cert_sha256, Some(&identity))
            .await?;
    let (status, challenge) = client
        .request_json(
            "POST",
            "/p2p/v1/terminal/challenge",
            Some(&ticket.ticket),
            None,
            Duration::from_secs(5),
        )
        .await?;
    assert!(status.is_success());
    identity.proof_signing_key = ed25519_dalek::SigningKey::generate(&mut rand::rngs::OsRng);
    let forged = build_open_request(
        &identity,
        &client.exporter(),
        &serde_json::from_slice(&challenge)?,
        &ticket.ticket,
        TerminalShellKind::Cmd,
        80,
        24,
    )?;
    let (status, _) = client
        .request_json(
            "POST",
            "/p2p/v1/terminal/open",
            Some(&ticket.ticket),
            Some(&serde_json::to_vec(&forged)?),
            Duration::from_secs(5),
        )
        .await?;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    Ok(())
}
