//! Run a private coordination server and two real loopback peers. No user
//! profile, service installation, mock transport or interactive desktop needed.
use anyhow::{ensure, Result};
use moondrop_core::{
    config::{CaptureLocalConfig, CoordConfig, DaemonConfig, RoutePolicy},
    protocol::*,
};
use moondrop_daemon::{terminal_mgr::SaveSshProfileRequest, Daemon};
use moondrop_ui::ipc_client::{ClipboardPolicyDto, Command, IpcClient, Reply};
use std::{sync::Arc, time::Duration};
use tokio::{net::TcpListener, time::timeout};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn authenticated_snapshots_settings_stream_plan_ssh_profiles_upload_and_sse() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}", listener.local_addr()?);
    let coord = Arc::new(moondrop_coord::AppState::new(CoordConfig {
        db_path: ":memory:".into(),
        ..Default::default()
    })?);
    let invite_code = coord.create_invite(1, None).await?;
    let app = moondrop_coord::build_app(coord).await;
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    // Local mock capture host exposing loopback NVHTTP `/serverinfo` and control API endpoints.
    let capture_listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = capture_listener.local_addr()?;
    let busy = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let active = busy.clone();
    let paired_pin = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let paired_pin_post = paired_pin.clone();
    let paired_pin_list = paired_pin.clone();
    let api = axum::Router::new()
        .route("/", axum::routing::get(|| async { "ok" }))
        .route(
            "/serverinfo",
            axum::routing::get(move || {
                let running = active.load(std::sync::atomic::Ordering::SeqCst);
                async move {
                    if running {
                        "<root><state>MOONDROP_SERVER_BUSY</state><currentgame>42</currentgame><uniqueid>CAPTURE-UID-TEST-01</uniqueid></root>"
                    } else {
                        "<root><state>MOONDROP_SERVER_FREE</state><currentgame>0</currentgame><uniqueid>CAPTURE-UID-TEST-01</uniqueid></root>"
                    }
                }
            }),
        )
        .route(
            "/api/apps",
            axum::routing::get(|| async {
                axum::Json(serde_json::json!({
                    "status": true,
                    "apps": [{"id": 42, "name": "Desktop"}],
                    "current_app": "",
                    "current_app_id": 0,
                    "running": false,
                    "paused": false,
                    "session_state": "idle",
                    "active_sessions": 0
                }))
            }),
        )
        .route(
            "/api/pin",
            axum::routing::post(move || {
                let flag = paired_pin_post.clone();
                async move {
                    flag.store(true, std::sync::atomic::Ordering::SeqCst);
                    axum::Json(serde_json::json!({"status": true}))
                }
            }),
        )
        .route(
            "/api/clients/list",
            axum::routing::get(move || {
                let flag = paired_pin_list.clone();
                async move {
                    let clients = if flag.load(std::sync::atomic::Ordering::SeqCst) {
                        vec![serde_json::json!({"uuid": "ipc-test-uuid-1", "name": "sender"})]
                    } else {
                        vec![]
                    };
                    axum::Json(serde_json::json!({ "named_certs": clients }))
                }
            }),
        )
        .route(
            "/api/clients/update",
            axum::routing::post(|| async { axum::Json(serde_json::json!({"status": true})) }),
        )
        .route(
            "/api/config",
            axum::routing::get(|| async {
                axum::Json(serde_json::json!({"encoder_profile": "wan_stable", "fec_percentage": 15}))
            }),
        )
        .route(
            "/api/config/encoder",
            axum::routing::post(|| async { axum::Json(serde_json::json!({"status": true})) }),
        )
        .route(
            "/api/config/fec",
            axum::routing::post(|| async { axum::Json(serde_json::json!({"status": true})) }),
        );
    let capture_srv =
        tokio::spawn(async move { axum::serve(capture_listener, api).await.unwrap() });

    let config = |name: &str, with_capture: bool| {
        let dir = tmp.path().join(name);
        DaemonConfig {
            data_dir: dir.display().to_string(),
            target_dir: dir.join("inbox").display().to_string(),
            shared_drive_dir: dir.join("shared").display().to_string(),
            coord_urls: vec![url.clone()],
            listen_addr: "[::1]:0".into(),
            transfer_port: 0,
            ipc_port: 0,
            allowed_cidrs: vec!["::1/128".into()],
            route_policy: RoutePolicy::Ipv6Only,
            prevent_sleep: false,
            capture: if with_capture {
                CaptureLocalConfig {
                    web_url: format!("http://{addr}"),
                    nvhttp_port: addr.port(),
                    ..Default::default()
                }
            } else {
                CaptureLocalConfig {
                    web_url: "https://127.0.0.1:1".into(),
                    nvhttp_port: 1,
                    ..Default::default()
                }
            },
            ..Default::default()
        }
    };

    let a = Daemon::start(config("sender", false), 65536).await?;
    let b = Daemon::start(config("recipient", true), 65536).await?;

    // Seed genuine SPKI capture certificate on host `b` (`WA-17`).
    let server_kp = moondrop_player::ClientKeyPair::generate_rsa2048_moondrop()
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let server_cert_pem = server_kp
        .cert_pem()
        .map_err(|e| anyhow::anyhow!("{e}"))?
        .to_owned();
    let (_, genuine_spki_id) =
        moondrop_player::ffi::compute_server_identity_from_cert(&server_cert_pem, None, 0)
            .map_err(|e| anyhow::anyhow!("compute spki id: {e}"))?;
    let b_creds_dir = b.state.data_dir.join("capture").join("credentials");
    std::fs::create_dir_all(&b_creds_dir)?;
    std::fs::write(b_creds_dir.join("cacert.pem"), &server_cert_pem)?;

    let client = IpcClient::discover(&a.state.data_dir).await?;
    let peer = IpcClient::discover(&b.state.data_dir).await?;
    let mut events = client.events().await?;

    let Reply::Status(initial) = client.execute(Command::FetchStatus).await? else {
        unreachable!()
    };
    assert!(!initial.logged_in);
    assert_eq!(initial.settings.data_dir, a.state.config().data_dir);

    let mut cfg = initial.settings;
    cfg.max_upload_mbps = Some(20.);
    assert!(matches!(
        client.execute(Command::SaveSettings(Box::new(cfg))).await?,
        Reply::Saved
    ));
    assert!(matches!(
        timeout(Duration::from_secs(5), events.next_event()).await??,
        IpcEvent::StatusUpdated
    ));

    let Reply::Status(updated) = client.execute(Command::FetchStatus).await? else {
        unreachable!()
    };
    assert_eq!(updated.settings.max_upload_mbps, Some(20.));

    // WA-01: Separate clipboard read/write policy defaults to false and round-trips via daemon IPC.
    assert_eq!(
        client.clipboard_policy().await?,
        ClipboardPolicyDto {
            allow_clipboard_read: false,
            allow_clipboard_write: false,
        }
    );
    let read_only = ClipboardPolicyDto {
        allow_clipboard_read: true,
        allow_clipboard_write: false,
    };
    client.save_clipboard_policy(read_only).await?;
    assert_eq!(client.clipboard_policy().await?, read_only);
    let write_only = ClipboardPolicyDto {
        allow_clipboard_read: false,
        allow_clipboard_write: true,
    };
    client.save_clipboard_policy(write_only).await?;
    assert_eq!(client.clipboard_policy().await?, write_only);
    client
        .save_clipboard_policy(ClipboardPolicyDto::default())
        .await?;

    // Mode B SSH DPAPI profile CRUD over IPC
    assert!(client.list_ssh_profiles().await?.is_empty());
    let saved_profile = client
        .save_ssh_profile(SaveSshProfileRequest {
            id: None,
            label: "Loopback SSH".into(),
            target_device_id: None,
            host: "10.126.4.4".into(),
            port: 22,
            username: "ops".into(),
            auth_kind: "password".into(),
            password: None,
            private_key_path: None,
            passphrase: None,
            save_secret: false,
        })
        .await?;
    assert_eq!(saved_profile.label, "Loopback SSH");
    assert_eq!(client.list_ssh_profiles().await?.len(), 1);
    client.delete_ssh_profile(&saved_profile.id).await?;
    assert!(client.list_ssh_profiles().await?.is_empty());

    let login = LoginRequest {
        username: "uitest".into(),
        password: "test-secret".into(),
    };
    client
        .execute(Command::Register(RegisterRequest {
            username: login.username.clone(),
            password: login.password.clone(),
            invite_code,
        }))
        .await?;
    peer.execute(Command::Login(login)).await?;
    a.state.heartbeat().await?;
    b.state.heartbeat().await?;
    let id = b.state.snapshot().device_id.unwrap();
    let sender_id = a.state.snapshot().device_id.unwrap();
    let Reply::Devices(devices) = client.execute(Command::FetchDevices).await? else {
        unreachable!()
    };
    assert!(devices.iter().any(|d| d.device_id == id));

    // Bind `a` on host `b` via genuine scoped `CapturePair` auto-pair so `capture/claim` succeeds.
    let pair_ticket = a.state.scoped_ticket(&id, Capability::CapturePair).await?;
    let peer_summary = a.state.snapshot().peer(&id)?.clone();
    let pair_resp: CaptureAutoPairResponse =
        moondrop_daemon::transfer_client::pinned_client(&peer_summary)?
            .post(format!("https://{}/p2p/v1/capture/auto-pair", b.state.bind))
            .bearer_auth(pair_ticket.ticket)
            .json(&CaptureAutoPairRequest {
                client_device_id: sender_id,
                pin: "0123".into(),
                client_name: "sender".into(),
            })
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
    assert!(pair_resp.paired && pair_resp.permissions_granted);

    let connect = || Command::ConnectDevice {
        generation: Default::default(),
        device_id: id.clone(),
        mode: ConnectMode::Stream,
        force_takeover: false,
        app_name: None,
        app_id: None,
    };
    let Reply::Busy(_, device, ConnectMode::Stream, _, _, response) =
        client.execute(connect()).await?
    else {
        anyhow::bail!("expected a 409 busy response")
    };
    assert_eq!(device, id);
    assert!(response.busy_controller_name.is_some());
    assert!(a.state.snapshot().active_target_device_id.is_none());

    // Seed paired client mTLS identity on `a` pinned to host `b`'s genuine SPKI identity.
    let client_kp = moondrop_player::ClientKeyPair::generate_rsa2048_moondrop()
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let paired = moondrop_player::PairedIdentity {
        client: moondrop_player::ClientIdentity {
            cert_pem: client_kp
                .cert_pem()
                .map_err(|e| anyhow::anyhow!("{e}"))?
                .to_owned(),
            key_pem: client_kp
                .key_pem()
                .map_err(|e| anyhow::anyhow!("{e}"))?
                .to_owned(),
            unique_id: "0123456789abcdef".into(),
        },
        server_id: genuine_spki_id.clone(),
        server_trust: moondrop_player::ffi::ServerIdentityTrust::SelfSignedSpki,
        server_cert_pem: Some(server_cert_pem),
    };
    moondrop_daemon::launcher::save_paired_identity_for_device(&a.state.data_dir, &id, &paired)?;

    // Once free, ConnectMode::Stream arms a one-time StreamPlan retrievable via GET /v1/stream/plan!
    busy.store(false, std::sync::atomic::Ordering::SeqCst);
    let Reply::Connected(_, _, ConnectMode::Stream, selected) = client.execute(connect()).await?
    else {
        anyhow::bail!("expected a 200 ready response")
    };
    assert!(selected.launched);
    assert!(selected.rtt_ms.is_some());
    assert!(selected.message.starts_with("stream:"));

    let session = selected.message.strip_prefix("stream:").unwrap().to_owned();
    assert!(client
        .claim_stream_plan(Some("stale".into()))
        .await?
        .is_none());
    let plan = client
        .claim_stream_plan(Some(session.clone()))
        .await?
        .expect("one-time StreamPlanDto must be available after ConnectMode::Stream");
    assert_eq!(plan.device_id, id);
    assert_eq!(plan.expected_server_id, genuine_spki_id);
    // Second claim must return None (strictly one-time).
    assert!(client
        .claim_stream_plan(Some(session.clone()))
        .await?
        .is_none());

    // WA-09: Confirm first frame and renew active stream lease; stale session is rejected.
    client.renew_stream_lease(&session, true).await?;
    client.renew_stream_lease(&session, false).await?;
    assert!(client.renew_stream_lease("stale", false).await.is_err());

    client.stop_native_stream(Some("stale".into())).await?;
    let Reply::Status(st) = client.execute(Command::FetchStatus).await? else {
        unreachable!()
    };
    assert!(st.native_stream_active);
    client.stop_native_stream(Some(session.clone())).await?;
    // After stopping, lease renewals for the ended session must fail.
    assert!(client.renew_stream_lease(&session, false).await.is_err());
    let Reply::Status(st) = client.execute(Command::FetchStatus).await? else {
        unreachable!()
    };
    assert!(!st.native_stream_active);

    // File drop with fresh random drop_id (`P-M26`)
    let mut incoming = peer.events().await?;
    let file = tmp.path().join("测试.txt");
    let bytes = "MoonDrop 文件投放".repeat(8192);
    std::fs::write(&file, &bytes)?;
    let batch = client
        .drop_files(vec![file.display().to_string()], Some(id))
        .await?;
    let transfer = &batch.transfer_ids[0];
    timeout(Duration::from_secs(30), async {
        loop {
            if let IpcEvent::TransferUpdate(r) = events.next_event().await? {
                if r.transfer_id == *transfer {
                    ensure!(
                        !matches!(r.status, TransferStatus::Failed | TransferStatus::Cancelled),
                        "{:?}",
                        r.error
                    );
                    if r.status == TransferStatus::Completed {
                        break;
                    }
                }
            }
        }
        loop {
            if let IpcEvent::FileReceived {
                landed_path,
                auto_copy_clipboard,
                ..
            } = incoming.next_event().await?
            {
                assert!(auto_copy_clipboard);
                assert_eq!(std::fs::read_to_string(landed_path)?, bytes);
                break;
            }
        }
        Ok::<_, anyhow::Error>(())
    })
    .await??;

    let Reply::Transfers(records) = client.execute(Command::FetchTransfers).await? else {
        unreachable!()
    };
    assert!(records
        .iter()
        .any(|r| r.transfer_id == *transfer && r.status == TransferStatus::Completed));

    drop((events, incoming));
    assert!(matches!(
        client.execute(Command::Logout).await?,
        Reply::LoggedOut
    ));
    assert!(client.execute(Command::FetchStatus).await.is_err());
    assert!(client.events().await.is_err());
    let refreshed = IpcClient::discover(&a.state.data_dir).await?;
    assert!(client.token() != refreshed.token());
    let Reply::Status(status) = refreshed.execute(Command::FetchStatus).await? else {
        unreachable!()
    };
    assert!(!status.logged_in);
    drop(refreshed.events().await?);
    a.shutdown().await;
    b.shutdown().await;
    server.abort();
    capture_srv.abort();
    Ok(())
}
