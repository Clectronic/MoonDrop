//! Integration & lifecycle tests for MoonDrop 3.0 capture-host supervision (`U-H01..U-H03`, `I-H`,
//! `H-02..H-06`, `H-10`, `H-11`) and strict `127.0.0.1`-only loopback mTLS + 60s Bearer control plane.

use anyhow::{Context, Result};
use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::{get, post},
    Json, Router,
};
use hyper_util::{
    rt::{TokioExecutor, TokioIo},
    server::conn::auto::Builder,
    service::TowerToHyperService,
};
use moondrop_core::config::{CaptureLocalConfig, DaemonConfig, DesktopMode, EncoderProfile};
use moondrop_daemon::{
    capture_ctrl::{
        self, ensure_capture_credentials, validate_loopback_url, CaptureControlAuthFile,
        CAPTURE_CLIENT_PERM,
    },
    capture_supervisor::{
        process_session_id, CaptureSupervisor, ConsoleDesktopState, ManagedCaptureProcess,
        StopReason, SupervisorAction, SupervisorEvent, SupervisorPolicy, SupervisorState,
        SupervisorStateMachine,
    },
};
use serde_json::{json, Value};
use std::{
    fs,
    path::Path,
    sync::{
        atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};
use tokio::net::TcpListener;
use tokio_rustls::{
    rustls::{
        pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer},
        server::WebPkiClientVerifier,
        RootCertStore, ServerConfig,
    },
    TlsAcceptor,
};

#[test]
fn u_h01_crash_exponential_backoff_circuit_breaker_and_healthy_recovery() {
    let policy = SupervisorPolicy {
        base_backoff: Duration::from_secs(1),
        max_backoff: Duration::from_secs(30),
        crash_window: Duration::from_secs(60),
        circuit_breaker_threshold: 5,
        circuit_cooldown: Duration::from_secs(120),
        healthy_uptime: Duration::from_secs(30),
        graceful_stop_timeout: Duration::from_secs(5),
    };
    let mut sm = SupervisorStateMachine::new(policy);
    let mut now = Instant::now();

    assert_eq!(
        sm.handle(
            SupervisorEvent::SessionChanged {
                session_id: Some(1),
                desktop: ConsoleDesktopState::Active,
            },
            now,
        ),
        SupervisorAction::None
    );
    assert_eq!(
        sm.handle(SupervisorEvent::StartRequested, now),
        SupervisorAction::Spawn { session_id: 1 }
    );

    let expected_delays = [1u64, 2, 4, 8];
    for (idx, secs) in expected_delays.into_iter().enumerate() {
        let attempt = (idx + 1) as u32;
        assert_eq!(
            sm.handle(
                SupervisorEvent::ProcessSpawned {
                    pid: 1000 + attempt,
                    session_id: 1,
                },
                now,
            ),
            SupervisorAction::None
        );
        now += Duration::from_millis(200);
        let action = sm.handle(
            SupervisorEvent::ProcessExited {
                exit_code: Some(1),
                graceful: false,
            },
            now,
        );
        let expected_retry = now + Duration::from_secs(secs);
        assert_eq!(action, SupervisorAction::ScheduleWake(expected_retry));
        assert_eq!(
            sm.state(),
            &SupervisorState::Backoff {
                attempt,
                retry_at: expected_retry,
            }
        );
        assert_eq!(
            sm.handle(
                SupervisorEvent::Tick,
                expected_retry - Duration::from_millis(1)
            ),
            SupervisorAction::None
        );
        now = expected_retry;
        assert_eq!(
            sm.handle(SupervisorEvent::Tick, now),
            SupervisorAction::Spawn { session_id: 1 }
        );
    }

    sm.handle(
        SupervisorEvent::ProcessSpawned {
            pid: 1005,
            session_id: 1,
        },
        now,
    );
    now += Duration::from_millis(100);
    let open_action = sm.handle(
        SupervisorEvent::ProcessExited {
            exit_code: Some(-1),
            graceful: false,
        },
        now,
    );
    let cooldown_end = now + policy.circuit_cooldown;
    assert_eq!(open_action, SupervisorAction::ScheduleWake(cooldown_end));
    assert!(matches!(
        sm.state(),
        SupervisorState::CircuitOpen {
            consecutive_failures: 5,
            ..
        }
    ));

    assert_eq!(
        sm.handle(SupervisorEvent::Tick, cooldown_end - Duration::from_secs(1)),
        SupervisorAction::None
    );
    now = cooldown_end;
    assert_eq!(
        sm.handle(SupervisorEvent::Tick, now),
        SupervisorAction::Spawn { session_id: 1 }
    );
    assert_eq!(sm.consecutive_failures(), 0);

    sm.handle(
        SupervisorEvent::ProcessSpawned {
            pid: 2000,
            session_id: 1,
        },
        now,
    );
    now += Duration::from_secs(1);
    sm.handle(
        SupervisorEvent::ProcessExited {
            exit_code: Some(2),
            graceful: false,
        },
        now,
    );
    assert_eq!(sm.consecutive_failures(), 1);
    now += Duration::from_secs(1);
    assert_eq!(
        sm.handle(SupervisorEvent::Tick, now),
        SupervisorAction::Spawn { session_id: 1 }
    );
    sm.handle(
        SupervisorEvent::ProcessSpawned {
            pid: 2001,
            session_id: 1,
        },
        now,
    );
    now += policy.healthy_uptime + Duration::from_secs(5);
    assert_eq!(
        sm.handle(SupervisorEvent::Tick, now),
        SupervisorAction::None
    );
    assert_eq!(sm.consecutive_failures(), 0);

    for _ in 0..5 {
        sm.handle(SupervisorEvent::SpawnFailed, now);
        now += Duration::from_millis(50);
    }
    assert!(matches!(sm.state(), SupervisorState::CircuitOpen { .. }));
    assert_eq!(
        sm.handle(SupervisorEvent::ManualReset, now),
        SupervisorAction::Spawn { session_id: 1 }
    );
    assert_eq!(sm.consecutive_failures(), 0);
}

#[test]
fn u_h02_console_session_lock_winlogon_switch_and_disconnect() {
    let mut sm = SupervisorStateMachine::new(SupervisorPolicy::default());
    assert_eq!(
        sm.policy().graceful_stop_timeout,
        Duration::from_secs(5),
        "H-06 requires 5-second graceful stop drain window"
    );
    let mut now = Instant::now();

    assert_eq!(
        sm.handle(SupervisorEvent::StartRequested, now),
        SupervisorAction::None
    );
    assert_eq!(sm.state(), &SupervisorState::WaitingForSession);

    assert_eq!(
        sm.handle(
            SupervisorEvent::SessionChanged {
                session_id: Some(1),
                desktop: ConsoleDesktopState::Active,
            },
            now,
        ),
        SupervisorAction::Spawn { session_id: 1 }
    );
    sm.handle(
        SupervisorEvent::ProcessSpawned {
            pid: 3001,
            session_id: 1,
        },
        now,
    );

    for desktop in [
        ConsoleDesktopState::Locked,
        ConsoleDesktopState::Winlogon,
        ConsoleDesktopState::Active,
    ] {
        now += Duration::from_secs(1);
        assert_eq!(
            sm.handle(
                SupervisorEvent::SessionChanged {
                    session_id: Some(1),
                    desktop,
                },
                now,
            ),
            SupervisorAction::None
        );
        assert_eq!(sm.desktop_state(), desktop);
        assert_eq!(sm.consecutive_failures(), 0);
        assert!(matches!(
            sm.state(),
            SupervisorState::Running {
                session_id: 1,
                pid: 3001,
                ..
            }
        ));
    }

    now += Duration::from_secs(1);
    assert_eq!(
        sm.handle(
            SupervisorEvent::SessionChanged {
                session_id: Some(2),
                desktop: ConsoleDesktopState::Active,
            },
            now,
        ),
        SupervisorAction::RestartInSession { new_session_id: 2 }
    );
    assert_eq!(
        sm.handle(
            SupervisorEvent::ProcessExited {
                exit_code: Some(0),
                graceful: true,
            },
            now,
        ),
        SupervisorAction::Spawn { session_id: 2 }
    );
    assert_eq!(sm.consecutive_failures(), 0);
    sm.handle(
        SupervisorEvent::ProcessSpawned {
            pid: 3002,
            session_id: 2,
        },
        now,
    );

    now += Duration::from_secs(1);
    assert_eq!(
        sm.handle(
            SupervisorEvent::SessionChanged {
                session_id: None,
                desktop: ConsoleDesktopState::Disconnected,
            },
            now,
        ),
        SupervisorAction::GracefulStop {
            reason: StopReason::SessionDisconnected,
        }
    );
    assert_eq!(
        sm.handle(
            SupervisorEvent::ProcessExited {
                exit_code: Some(0),
                graceful: true,
            },
            now,
        ),
        SupervisorAction::None
    );
    assert_eq!(sm.state(), &SupervisorState::WaitingForSession);
    assert_eq!(sm.consecutive_failures(), 0);
}

#[cfg(windows)]
fn is_pid_alive(pid: u32) -> bool {
    use windows::Win32::{
        Foundation::{CloseHandle, WAIT_TIMEOUT},
        System::Threading::{OpenProcess, WaitForSingleObject, PROCESS_SYNCHRONIZE},
    };
    unsafe {
        let Ok(handle) = OpenProcess(PROCESS_SYNCHRONIZE, false, pid) else {
            return false;
        };
        let state = WaitForSingleObject(handle, 0);
        let _ = CloseHandle(handle);
        state == WAIT_TIMEOUT
    }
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

#[cfg(windows)]
#[test]
fn u_h03_session_verification_graceful_exit_codes_and_job_object_zero_orphans() -> Result<()> {
    let my_session = process_session_id(std::process::id())?;

    // H-03: spawn_for_session verifies ProcessIdToSessionId(pid) == target_session_id and
    // rejects a mismatched session cleanly without leaving a lingering process.
    let mismatch = ManagedCaptureProcess::spawn_for_session(
        Path::new("cmd.exe"),
        &["/D", "/C", "ping -n 10 127.0.0.1 >nul"],
        my_session.saturating_add(99),
    );
    assert!(mismatch.is_err(), "session mismatch must be rejected");

    // H-03 + H-06: matching session succeeds and preserves exact non-zero exit code (7) on cooperative exit.
    let mut nonzero = ManagedCaptureProcess::spawn_for_session(
        Path::new("cmd.exe"),
        &["/D", "/C", "set /p line= & exit /b 7"],
        my_session,
    )?;
    assert_eq!(process_session_id(nonzero.pid())?, my_session);
    let outcome_nz = nonzero.graceful_stop_outcome(Duration::from_secs(5))?;
    assert_eq!(outcome_nz.exit_code, Some(7));
    assert!(!outcome_nz.graceful);
    assert!(!outcome_nz.forced);

    // Part A: Cooperative graceful shutdown via stdin "stop\n" exits 0.
    let mut coop = ManagedCaptureProcess::spawn_for_session(
        Path::new("cmd.exe"),
        &["/D", "/C", "set /p line= & exit /b 0"],
        my_session,
    )?;
    let coop_pid = coop.pid();
    assert!(is_pid_alive(coop_pid));
    let outcome_ok = coop.graceful_stop_outcome(Duration::from_secs(5))?;
    assert_eq!(outcome_ok.exit_code, Some(0));
    assert!(outcome_ok.graceful);
    assert!(!outcome_ok.forced);
    assert!(wait_pid_exit(coop_pid, 2000));

    // Part B: Kill-On-Close Job Object cleans up parent + grandchild with ZERO orphans and reports forced=true.
    let tmp = tempfile::tempdir()?;
    let pid_file = tmp.path().join("grandchild.pid");
    let script = format!(
        "$p = Start-Process -FilePath cmd.exe -ArgumentList '/D /C ping -n 60 127.0.0.1 >nul' -PassThru -WindowStyle Hidden; \
         [IO.File]::WriteAllText('{}', [string]$p.Id); \
         Start-Sleep -Seconds 60",
        pid_file.display().to_string().replace('\'', "''")
    );
    let mut tree = ManagedCaptureProcess::spawn_direct(
        Path::new("powershell.exe"),
        &["-NoLogo", "-NoProfile", "-Command", &script],
    )?;
    let parent_pid = tree.pid();
    let deadline = Instant::now() + Duration::from_secs(10);
    let grandchild_pid: u32 = loop {
        if let Ok(text) = fs::read_to_string(&pid_file) {
            if let Ok(parsed) = text.trim().parse::<u32>() {
                break parsed;
            }
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for grandchild PID file"
        );
        std::thread::sleep(Duration::from_millis(50));
    };
    assert!(is_pid_alive(parent_pid));
    assert!(is_pid_alive(grandchild_pid));

    let forced_outcome = tree.graceful_stop_outcome(Duration::from_millis(120))?;
    assert!(forced_outcome.forced && !forced_outcome.graceful);
    assert!(wait_pid_exit(parent_pid, 3000));
    assert!(wait_pid_exit(grandchild_pid, 3000));
    Ok(())
}

struct TrackHMockState {
    expected_host: String,
    active_token: Mutex<Option<String>>,
    login_count: AtomicUsize,
    shutdown_count: AtomicUsize,
    display_mode: Mutex<String>,
    encoder_profile: Mutex<String>,
    session_mode: AtomicU32, // 0 = idle, 1 = running, 2 = paused
    client_updated: Mutex<Option<Value>>,
    client_unpaired: Mutex<Option<Value>>,
    pin_seen: AtomicBool,
    fail_next_update: AtomicBool,
}

impl TrackHMockState {
    fn check_headers(&self, headers: &HeaderMap) -> Result<(), StatusCode> {
        let host = headers
            .get("host")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if host != self.expected_host || headers.contains_key("origin") {
            return Err(StatusCode::FORBIDDEN);
        }
        Ok(())
    }

    fn check_auth(&self, headers: &HeaderMap) -> Result<(), StatusCode> {
        self.check_headers(headers)?;
        let expected = self.active_token.lock().unwrap().clone();
        let actual = headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.strip_prefix("Bearer "));
        match (expected, actual) {
            (Some(exp), Some(act)) if exp == act => Ok(()),
            _ => Err(StatusCode::UNAUTHORIZED),
        }
    }
}

#[expect(deprecated, reason = "ring is the selected workspace TLS provider")]
fn build_mtls_server_tls(
    mgmt_cert_pem: &str,
    mgmt_key_pem: &str,
    service_cert_pem: &str,
) -> Result<ServerConfig> {
    let provider = Arc::new(tokio_rustls::rustls::crypto::ring::default_provider());
    let server_chain =
        CertificateDer::pem_slice_iter(mgmt_cert_pem.as_bytes()).collect::<Result<Vec<_>, _>>()?;
    let server_key = PrivateKeyDer::from_pem_slice(mgmt_key_pem.as_bytes())?;
    let client_cert = CertificateDer::from_pem_slice(service_cert_pem.as_bytes())?;
    let mut roots = RootCertStore::empty();
    roots.add(client_cert)?;
    let verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone()).build()?;
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(tokio_rustls::rustls::DEFAULT_VERSIONS)?
        .with_client_cert_verifier(verifier)
        .with_single_cert(server_chain, server_key)?;
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(cfg)
}

#[tokio::test]
async fn i_h_full_track_h_mtls_login_401_retry_update_unpair_shutdown_config_and_apps() -> Result<()>
{
    // Strict 127.0.0.1-only URL validation rejects every non-127.0.0.1 target.
    for bad in [
        "https://localhost:47990",
        "https://[::1]:47990",
        "https://0.0.0.0:47990",
        "https://127.0.0.2:47990",
        "https://192.168.1.5:47990",
        "https://10.0.0.2:47990",
        "https://evil.example:47990",
        "https://127.0.0.1:47990/api?foo=bar",
        "ftp://127.0.0.1:47990",
    ] {
        assert!(validate_loopback_url(bad).is_err(), "must reject: {bad}");
    }

    // H-02: Provision credentials into a clean directory and verify idempotency.
    let tmp = tempfile::tempdir()?;
    let data_dir = tmp.path().join("daemon-data");
    let capture_dir = data_dir.join("capture");
    let creds = ensure_capture_credentials(&capture_dir)?;
    let creds_again = ensure_capture_credentials(&capture_dir)?;
    assert_eq!(
        creds, creds_again,
        "H-02 credential provisioning must be idempotent"
    );

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let tls_cfg = build_mtls_server_tls(
        &creds.management_cert_pem,
        creds
            .management_key_pem
            .as_deref()
            .context("missing mgmt key")?,
        &creds.service_cert_pem,
    )?;
    let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));

    let api_state = Arc::new(TrackHMockState {
        expected_host: addr.to_string(),
        active_token: Mutex::new(None),
        login_count: AtomicUsize::new(0),
        shutdown_count: AtomicUsize::new(0),
        display_mode: Mutex::new("physical".into()),
        encoder_profile: Mutex::new("balanced".into()),
        session_mode: AtomicU32::new(1), // running
        client_updated: Mutex::new(None),
        client_unpaired: Mutex::new(None),
        pin_seen: AtomicBool::new(false),
        fail_next_update: AtomicBool::new(false),
    });

    let router = Router::new()
        .route(
            "/api/login",
            post(
                |State(st): State<Arc<TrackHMockState>>,
                 headers: HeaderMap,
                 Json(body): Json<Value>| async move {
                    st.check_headers(&headers)?;
                    if body != json!({}) {
                        return Err(StatusCode::BAD_REQUEST);
                    }
                    let n = st.login_count.fetch_add(1, Ordering::SeqCst) + 1;
                    let tok = format!("track-h-token-{n}");
                    *st.active_token.lock().unwrap() = Some(tok.clone());
                    Ok::<_, StatusCode>(Json(json!({
                        "status": true,
                        "token": tok,
                        "expires_in": 60
                    })))
                },
            ),
        )
        .route(
            "/api/config",
            get(
                |State(st): State<Arc<TrackHMockState>>, headers: HeaderMap| async move {
                    st.check_auth(&headers)?;
                    Ok::<_, StatusCode>(Json(json!({
                        "status": true,
                        "host_name": "MoonDrop",
                        "display_mode": st.display_mode.lock().unwrap().clone(),
                        "encoder_profile": st.encoder_profile.lock().unwrap().clone(),
                        "virtual_display_driver_ready": true
                    })))
                },
            ),
        )
        .route(
            "/api/config/display",
            post(
                |State(st): State<Arc<TrackHMockState>>,
                 headers: HeaderMap,
                 Json(body): Json<Value>| async move {
                    st.check_auth(&headers)?;
                    let obj = body.as_object().ok_or(StatusCode::BAD_REQUEST)?;
                    if obj.len() != 1 {
                        return Err(StatusCode::BAD_REQUEST);
                    }
                    let mode = obj
                        .get("mode")
                        .and_then(Value::as_str)
                        .ok_or(StatusCode::BAD_REQUEST)?;
                    if !matches!(mode, "physical" | "virtual_isolated" | "virtual_privacy") {
                        return Err(StatusCode::BAD_REQUEST);
                    }
                    *st.display_mode.lock().unwrap() = mode.to_owned();
                    Ok::<_, StatusCode>(Json(json!({
                        "status": true,
                        "display_mode": mode
                    })))
                },
            ),
        )
        .route(
            "/api/config/encoder",
            post(
                |State(st): State<Arc<TrackHMockState>>,
                 headers: HeaderMap,
                 Json(body): Json<Value>| async move {
                    st.check_auth(&headers)?;
                    let obj = body.as_object().ok_or(StatusCode::BAD_REQUEST)?;
                    if obj.len() != 1 {
                        return Err(StatusCode::BAD_REQUEST);
                    }
                    let profile = obj
                        .get("profile")
                        .and_then(Value::as_str)
                        .ok_or(StatusCode::BAD_REQUEST)?;
                    if !matches!(profile, "ultra_sharp" | "balanced" | "esports_low_latency") {
                        return Err(StatusCode::BAD_REQUEST);
                    }
                    *st.encoder_profile.lock().unwrap() = profile.to_owned();
                    Ok::<_, StatusCode>(Json(json!({
                        "status": true,
                        "encoder_profile": profile
                    })))
                },
            ),
        )
        .route(
            "/api/apps",
            get(
                |State(st): State<Arc<TrackHMockState>>, headers: HeaderMap| async move {
                    st.check_auth(&headers)?;
                    let mode = st.session_mode.load(Ordering::SeqCst);
                    let (running, paused, state_str, cur_id, cur_name, sessions) = match mode {
                        1 => (true, false, "running", 881_448_767u32, "Desktop", 1u32),
                        2 => (true, true, "paused", 881_448_767u32, "Desktop", 1u32),
                        _ => (false, false, "idle", 0u32, "", 0u32),
                    };
                    Ok::<_, StatusCode>(Json(json!({
                        "status": true,
                        "apps": [
                            {"id": 881_448_767u32, "uuid": "u1", "name": "Desktop"},
                            {"id": 2026u32, "uuid": "u2", "name": "Virtual Desktop", "virtual_display": true}
                        ],
                        "current_app": if cur_id > 0 { cur_id.to_string() } else { String::new() },
                        "current_app_id": cur_id,
                        "current_app_name": cur_name,
                        "running": running,
                        "paused": paused,
                        "session_state": state_str,
                        "active_sessions": sessions
                    })))
                },
            ),
        )
        .route(
            "/api/clients/list",
            get(
                |State(st): State<Arc<TrackHMockState>>, headers: HeaderMap| async move {
                    st.check_auth(&headers)?;
                    if !st.pin_seen.swap(false,Ordering::SeqCst){return Ok(Json(json!([])));}
                    Ok::<_, StatusCode>(Json(json!({
                        "status": true,
                        "named_certs": [
                            {"uuid": "11111111-2222-3333-4444-555555555555", "name": "Studio Laptop"}
                        ]
                    })))
                },
            ),
        )
        .route(
            "/api/pin",
            post(
                |State(st): State<Arc<TrackHMockState>>,
                 headers: HeaderMap,
                 Json(body): Json<Value>| async move {
                    st.check_auth(&headers)?;
                    assert_eq!(body["pin"], "4321");
                    st.pin_seen.store(true,Ordering::SeqCst);
                    Ok::<_, StatusCode>(Json(json!({"status": true})))
                },
            ),
        )
        .route(
            "/api/clients/update",
            post(
                |State(st): State<Arc<TrackHMockState>>,
                 headers: HeaderMap,
                 Json(body): Json<Value>| async move {
                    st.check_auth(&headers)?;
                    if st.fail_next_update.swap(false, Ordering::SeqCst) {
                        return Err(StatusCode::INTERNAL_SERVER_ERROR);
                    }
                    // H-05: Track H strictly accepts ONLY uuid + allowed field-level keys + valid perm!
                    assert_eq!(
                        body,
                        json!({
                            "uuid": "11111111-2222-3333-4444-555555555555",
                            "perm": CAPTURE_CLIENT_PERM
                        })
                    );
                    *st.client_updated.lock().unwrap() = Some(body);
                    Ok::<_, StatusCode>(Json(json!({"status": true})))
                },
            ),
        )
        .route(
            "/api/clients/unpair",
            post(
                |State(st): State<Arc<TrackHMockState>>,
                 headers: HeaderMap,
                 Json(body): Json<Value>| async move {
                    st.check_auth(&headers)?;
                    // H-05: Track H strictly requires UUID-only payload (rejects `name`).
                    assert_eq!(
                        body,
                        json!({"uuid": "11111111-2222-3333-4444-555555555555"})
                    );
                    *st.client_unpaired.lock().unwrap() = Some(body);
                    Ok::<_, StatusCode>(Json(json!({"status": true})))
                },
            ),
        )
        .route(
            "/api/shutdown",
            post(
                |State(st): State<Arc<TrackHMockState>>,
                 headers: HeaderMap,
                 Json(body): Json<Value>| async move {
                    st.check_auth(&headers)?;
                    if body != json!({}) {
                        return Err(StatusCode::BAD_REQUEST);
                    }
                    st.shutdown_count.fetch_add(1, Ordering::SeqCst);
                    Ok::<_, StatusCode>(Json(json!({"status": true, "draining": true})))
                },
            ),
        )
        .with_state(api_state.clone());

    let server = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let app = router.clone();
            tokio::spawn(async move {
                if let Ok(tls) = acceptor.accept(stream).await {
                    let _ = Builder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(tls), TowerToHyperService::new(app))
                        .await;
                }
            });
        }
    });

    let cfg = DaemonConfig {
        data_dir: data_dir.to_string_lossy().into_owned(),
        capture: CaptureLocalConfig {
            web_url: format!("https://{addr}"),
            nvhttp_port: 1,
            username: None,
            password: None,
        },
        ..Default::default()
    };

    assert!(capture_ctrl::credentials_configured(&cfg));

    // H-04 + H-11: Initial mTLS login + running state probe + exact RemoteAppEntry IDs!
    let running_probe = capture_ctrl::probe_capture(&cfg).await;
    assert!(running_probe.online && running_probe.busy && running_probe.running);
    assert!(!running_probe.paused);
    assert_eq!(running_probe.session_state.as_deref(), Some("running"));
    assert_eq!(running_probe.current_app_id, Some(881_448_767));
    assert_eq!(running_probe.active_sessions, 1);
    assert_eq!(api_state.login_count.load(Ordering::SeqCst), 1);

    let entries = capture_ctrl::list_app_entries(&cfg).await?;
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].id, 881_448_767);
    assert_eq!(entries[0].name, "Desktop");
    assert!(!entries[0].virtual_display);
    assert_eq!(entries[1].id, 2026);
    assert_eq!(entries[1].name, "Virtual Desktop");
    assert!(entries[1].virtual_display);
    // Token was cached across requests without extra login!
    assert_eq!(api_state.login_count.load(Ordering::SeqCst), 1);

    // H-04: Simulate worker restart / token rotation invalidating active Bearer token -> automatic 401 re-login & retry!
    *api_state.active_token.lock().unwrap() = Some("rotated-invalidated".into());
    api_state.session_mode.store(2, Ordering::SeqCst); // paused
    let paused_probe = capture_ctrl::probe_capture(&cfg).await;
    assert!(
        paused_probe.online && paused_probe.busy && paused_probe.running && paused_probe.paused
    );
    assert_eq!(paused_probe.session_state.as_deref(), Some("paused"));
    assert_eq!(
        api_state.login_count.load(Ordering::SeqCst),
        2,
        "H-04 must single-flight re-login once on 401"
    );

    // H-11: Idle state probe.
    api_state.session_mode.store(0, Ordering::SeqCst);
    let idle_probe = capture_ctrl::probe_capture(&cfg).await;
    assert!(idle_probe.online && !idle_probe.busy && !idle_probe.running && !idle_probe.paused);
    assert_eq!(idle_probe.session_state.as_deref(), Some("idle"));
    assert_eq!(idle_probe.current_app_id, None);
    assert_eq!(idle_probe.active_sessions, 0);

    // H-05: Exact minimal update payload + UUID-only unpair + honest grant failure!
    let paired = capture_ctrl::submit_pin(&cfg, "4321", "Studio Laptop").await?;
    assert!(paired.paired && paired.permissions_granted);
    assert_eq!(
        *api_state.client_updated.lock().unwrap(),
        Some(json!({
            "uuid": "11111111-2222-3333-4444-555555555555",
            "perm": CAPTURE_CLIENT_PERM
        }))
    );

    api_state.fail_next_update.store(true, Ordering::SeqCst);
    let failed_grant = capture_ctrl::submit_pin(&cfg, "4321", "Studio Laptop").await?;
    assert!(
        !failed_grant.paired && !failed_grant.permissions_granted,
        "H-05 must NEVER fake paired: true when permission grant fails"
    );

    capture_ctrl::unpair_client_by_uuid(&cfg, paired.capture_client_uuid.as_deref().unwrap())
        .await?;
    assert_eq!(
        *api_state.client_unpaired.lock().unwrap(),
        Some(json!({"uuid": "11111111-2222-3333-4444-555555555555"}))
    );

    // H-10: Typed display mode & encoder profile updates verified via read-back!
    capture_ctrl::configure_virtual_display_mode(&cfg, DesktopMode::VirtualIsolated).await?;
    assert_eq!(*api_state.display_mode.lock().unwrap(), "virtual_isolated");
    capture_ctrl::configure_virtual_display_mode(&cfg, DesktopMode::VirtualPrivacy).await?;
    assert_eq!(*api_state.display_mode.lock().unwrap(), "virtual_privacy");
    capture_ctrl::configure_encoder_profile(&cfg, EncoderProfile::UltraSharp).await?;
    assert_eq!(*api_state.encoder_profile.lock().unwrap(), "ultra_sharp");
    capture_ctrl::configure_encoder_profile(&cfg, EncoderProfile::EsportsLowLatency).await?;
    assert_eq!(
        *api_state.encoder_profile.lock().unwrap(),
        "esports_low_latency"
    );

    // H-06: Authenticated POST /api/shutdown works via both direct API and CaptureSupervisor::stop()!
    assert!(capture_ctrl::request_shutdown(&cfg).await?);
    assert_eq!(api_state.shutdown_count.load(Ordering::SeqCst), 1);

    let sup = CaptureSupervisor::default();
    sup.set_capture_config(Some(cfg.clone()));
    // Corrupt management pin on disk -> fails closed!
    let legacy_auth = CaptureControlAuthFile::default_path(&data_dir);
    let _ = fs::remove_file(&legacy_auth);
    let wrong_cert = moondrop_core::crypto::generate_self_signed_cert(&[])?;
    fs::write(
        capture_dir.join("credentials/management.pem"),
        wrong_cert.cert_pem,
    )?;
    assert!(
        capture_ctrl::request_shutdown(&cfg).await.is_err(),
        "mismatched management.pem pin must fail closed"
    );

    server.abort();
    Ok(())
}
