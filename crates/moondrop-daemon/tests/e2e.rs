//! Real coord database, sockets, TLS 1.3, HTTP/2, pinned peer clients and IPC.
//! Only the local capture host is a stand-in. All files and discovery tokens are per-fixture.
use anyhow::{ensure, Context, Result};
use axum::{
    extract::State,
    routing::{get, post},
    Json, Router,
};
use futures_util::TryStreamExt;
use moondrop_core::{
    config::{CaptureLocalConfig, CoordConfig, DaemonConfig, RoutePolicy},
    protocol::*,
};
use moondrop_daemon::{
    launcher::StreamPlanDto,
    state::{PersistedState, Shared},
    transfer_client::{pinned_client, probe_device_routes},
    Daemon,
};
use reqwest::{Client, Method, RequestBuilder, StatusCode, Version};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};
use tempfile::TempDir;
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    net::TcpListener,
    task::JoinHandle,
    time::timeout,
};
use tokio_util::io::StreamReader;

const CHUNK: u32 = 256 * 1024;

async fn lock_native_stream_test() -> tokio::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
        .lock()
        .await
}

fn hash(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}
fn input(path: &Path, size: usize) -> Result<Vec<u8>> {
    let bytes = (0..size)
        .map(|i| (i.wrapping_mul(139) ^ (i >> 10)) as u8)
        .collect::<Vec<_>>();
    fs::write(path, &bytes)?;
    Ok(bytes)
}

#[derive(Default)]
struct MockCapture {
    busy: AtomicBool,
    closed: AtomicUsize,
    pins: Mutex<Vec<Value>>,
    pin_ready: tokio::sync::Notify,
    config: Mutex<Value>,
    unpaired: Mutex<Vec<Value>>,
}

async fn mock_capture() -> Result<(Arc<MockCapture>, CaptureLocalConfig, JoinHandle<()>)> {
    let state = Arc::new(MockCapture::default());
    let api = Router::new()
        .route("/", get(|| async { "ok" }))
        .route(
            "/serverinfo",
            get(|State(s): State<Arc<MockCapture>>| async move {
                if s.busy.load(Ordering::SeqCst) {
                    "<root><uniqueid>mock-capture-uid-1</uniqueid><state>CAPTURE_SERVER_BUSY</state><currentgame>4242</currentgame></root>"
                } else {
                    "<root><uniqueid>mock-capture-uid-1</uniqueid><state>CAPTURE_SERVER_FREE</state><currentgame>0</currentgame></root>"
                }
            }),
        )
        .route(
            "/api/apps",
            get(|| async {
                Json(json!({
                    "status": true,
                    "apps": [
                        {"id": 4242, "name": "Desktop"},
                        {"id": 8484, "name": "Virtual Desktop", "virtual_display": true}
                    ],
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
            "/api/apps/close",
            post(|State(s): State<Arc<MockCapture>>| async move {
                s.busy.store(false, Ordering::SeqCst);
                s.closed.fetch_add(1, Ordering::SeqCst);
                Json(json!({"status":true}))
            }),
        )
        .route(
            "/api/pin",
            post(
                |State(s): State<Arc<MockCapture>>, Json(pin): Json<Value>| async move {
                    s.pins.lock().unwrap().push(pin);
                    s.pin_ready.notify_one();
                    Json(json!({"status":true}))
                },
            ),
        )
        .route("/api/config/encoder", post(|State(s): State<Arc<MockCapture>>, Json(body): Json<Value>| async move {
            s.config.lock().unwrap()["encoder_profile"] = body["profile"].clone();
            Json(json!({"status":true}))
        }))
        .route("/api/config/fec", post(|State(s): State<Arc<MockCapture>>, Json(body): Json<Value>| async move {
            s.config.lock().unwrap()["fec_percentage"] = body["fec_percentage"].clone();
            Json(json!({"status":true}))
        }))
        .route("/api/config", get(|State(s): State<Arc<MockCapture>>| async move {
            Json(s.config.lock().unwrap().clone())
        }))
        .route(
            "/api/clients/list",
            get(|State(s):State<Arc<MockCapture>>| async move {
                let mut clients=vec![json!({"uuid":"old","name":"Client A"})];
                for (index, pin) in s.pins.lock().unwrap().iter().enumerate() {
                    let name = &pin["name"];
                    let uuid = if name == "Old PC" { "old-pc".to_owned() } else { (123 + index).to_string() };
                    clients.push(json!({"uuid":uuid,"name":name}));
                }
 Json(json!({"named_certs":clients}))
            }),
        )
        .route(
            "/api/clients/update",
            post(|Json(body): Json<Value>| async move {
                assert!(matches!(body["uuid"].as_str(), Some("old-pc" | "123" | "124")));
                assert_eq!(body, json!({"uuid":body["uuid"], "perm": moondrop_daemon::capture_ctrl::CAPTURE_CLIENT_PERM}));
                Json(json!({"status": true}))
            }),
        )
        .route(
            "/api/clients/unpair",
            post(
                |State(s): State<Arc<MockCapture>>, Json(body): Json<Value>| async move {
                    assert_eq!(body, json!({"uuid": "123"}));
                    s.unpaired.lock().unwrap().push(body);
                    Json(json!({"status":true}))
                },
            ),
        )
        .with_state(state.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let config = CaptureLocalConfig {
        web_url: format!("http://{addr}"),
        nvhttp_port: addr.port(),
        ..Default::default()
    };
    Ok((
        state,
        config,
        tokio::spawn(async move { axum::serve(listener, api).await.unwrap() }),
    ))
}

struct NativeStreamCleanup(Shared, Shared);

impl Drop for NativeStreamCleanup {
    fn drop(&mut self) {
        self.0
            .native_player
            .stop_active_session(&self.0, moondrop_player::TerminationReason::Cancelled);
        self.1
            .native_player
            .stop_active_session(&self.1, moondrop_player::TerminationReason::Cancelled);
    }
}

struct Rig {
    a: Daemon,
    b: Daemon,
    id: String,
    http: Client,
    coord: JoinHandle<()>,
    capture: Arc<MockCapture>,
    _mock: JoinHandle<()>,
    _native_cleanup: NativeStreamCleanup,
    root: TempDir,
}

fn ipc(http: &Client, state: &Shared, method: Method, path: &str) -> RequestBuilder {
    http.request(
        method,
        format!("http://127.0.0.1:{}/v1/{path}", state.ipc_auth().port),
    )
    .bearer_auth(&state.ipc_auth().token)
}

impl Rig {
    async fn new() -> Result<Self> {
        Self::with_host("[::1]:0").await
    }
    async fn with_host(host: &str) -> Result<Self> {
        Self::with_coord(host, |router, _| router).await
    }
    async fn with_coord(
        host: &str,
        configure: impl FnOnce(Router, Arc<MockCapture>) -> Router,
    ) -> Result<Self> {
        let root = tempfile::tempdir()?;
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let url = format!("http://{}", listener.local_addr()?);
        let app = Arc::new(moondrop_coord::AppState::new(CoordConfig {
            db_path: ":memory:".into(),
            ..Default::default()
        })?);
        let invite_code = app.create_invite(1, None).await?;
        let (capture, capture_cfg, server) = mock_capture().await?;
        let router = configure(moondrop_coord::build_app(app).await, capture.clone());
        let coord = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let config = |name: &str, with_capture: bool| -> Result<DaemonConfig> {
            let dir = root.path().join(name);
            PersistedState {
                device_name: name.into(),
                ..Default::default()
            }
            .save(&dir)?;
            let mut capture_for_node = CaptureLocalConfig::default();
            if with_capture {
                capture_for_node = capture_cfg.clone();
            } else {
                capture_for_node.nvhttp_port = 1;
                capture_for_node.web_url = "https://127.0.0.1:1".into();
            }
            Ok(DaemonConfig {
                data_dir: dir.to_string_lossy().into_owned(),
                target_dir: dir.join("inbox").to_string_lossy().into_owned(),
                shared_drive_dir: dir.join("shared").to_string_lossy().into_owned(),
                shared_drive_quota_gb: 2,
                coord_urls: vec![url.clone()],
                listen_addr: host.into(),
                transfer_port: 0,
                ipc_port: 0,
                allowed_cidrs: vec!["127.0.0.0/8".into(), "::1/128".into()],
                route_policy: if host.starts_with('[') {
                    RoutePolicy::Ipv6Only
                } else {
                    RoutePolicy::Ipv6FirstThenMesh
                },
                capture: capture_for_node,
                prevent_sleep: false,
                ..Default::default()
            })
        };
        let a = Daemon::start(config("Client A", false)?, CHUNK).await?;
        let b = Daemon::start(config("Host B", true)?, CHUNK).await?;
        let http = Client::builder().no_proxy().build()?;
        let login = LoginRequest {
            username: "test".into(),
            password: "local-test".into(),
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
        let id = b.state.snapshot().device_id.unwrap();
        assert_eq!(
            a.state.snapshot().peer(&id)?.cert_sha256,
            b.state.fingerprint()
        );
        let native_cleanup = NativeStreamCleanup(a.state.clone(), b.state.clone());
        Ok(Self {
            a,
            b,
            id,
            http,
            coord,
            capture,
            _mock: server,
            _native_cleanup: native_cleanup,
            root,
        })
    }
    fn peer(&self) -> DeviceSummary {
        self.a.state.snapshot().peer(&self.id).unwrap().clone()
    }
    fn source(&self, name: &str) -> PathBuf {
        self.root.path().join(name)
    }
    fn target(&self, name: &str) -> PathBuf {
        PathBuf::from(self.b.state.config().target_dir).join(name)
    }
    fn staging(&self) -> PathBuf {
        self.target(".moondrop-staging")
    }
    fn clean(&self) -> Result<()> {
        assert_eq!(fs::read_dir(self.staging())?.count(), 0);
        Ok(())
    }
    fn local(&self, method: Method, path: &str) -> RequestBuilder {
        ipc(&self.http, &self.a.state, method, path)
    }
    fn connect(&self, mode: ConnectMode) -> RequestBuilder {
        self.local(Method::POST, &format!("devices/{}/connect", self.id))
            .json(&ConnectDeviceRequest {
                mode,
                force_takeover: false,
                app_name: None,
                app_id: None,
            })
    }
    async fn remote(&self, method: Method, path: &str) -> Result<RequestBuilder> {
        let scope = match path {
            "ping" => Capability::Probe,
            "capture/claim" | "capture/lease" => Capability::CaptureLaunch,
            "capture/takeover" => Capability::CaptureTakeover,
            "capture/auto-pair" | "capture/unpair" => Capability::CapturePair,
            _ => Capability::FileDrop,
        };
        let ticket = self.a.state.scoped_ticket(&self.id, scope).await?;
        Ok(pinned_client(&self.peer())?
            .request(
                method,
                format!("https://{}/p2p/v1/{path}", self.b.state.bind),
            )
            .bearer_auth(ticket.ticket))
    }
    async fn bind_capture(&self) -> Result<CaptureAutoPairResponse> {
        let dir = self.b.state.data_dir.join("capture/credentials");
        fs::create_dir_all(&dir)?;
        let key = moondrop_player::ClientKeyPair::generate_rsa2048_moondrop()
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        fs::write(
            dir.join("cacert.pem"),
            key.cert_pem().map_err(|e| anyhow::anyhow!("{e}"))?,
        )?;
        let pair = CaptureAutoPairRequest {
            client_device_id: self.a.state.snapshot().device_id.unwrap(),
            pin: "0123".into(),
            client_name: "Client A".into(),
        };
        let result = self
            .remote(Method::POST, "capture/auto-pair")
            .await?
            .json(&pair)
            .send()
            .await?
            .error_for_status()?
            .json::<CaptureAutoPairResponse>()
            .await?;
        assert!(result.paired && result.permissions_granted);
        assert_eq!(result.capture_client_uuid.as_deref(), Some("123"));
        assert_eq!(
            self.b
                .state
                .snapshot()
                .capture_bindings
                .get(&pair.client_device_id),
            Some(&"123".to_owned())
        );
        assert_eq!(
            self.capture.pins.lock().unwrap()[0],
            json!({"pin":"0123","name":"Client A"})
        );
        let client = moondrop_player::ClientKeyPair::generate_rsa2048_moondrop()
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        moondrop_daemon::launcher::save_paired_identity_for_device(
            &self.a.state.data_dir,
            &self.id,
            &moondrop_player::PairedIdentity {
                client: moondrop_player::ClientIdentity {
                    cert_pem: client
                        .cert_pem()
                        .map_err(|e| anyhow::anyhow!("{e}"))?
                        .into(),
                    key_pem: client.key_pem().map_err(|e| anyhow::anyhow!("{e}"))?.into(),
                    unique_id: "fixture-client".into(),
                },
                server_id: result.capture_server_id.clone().context("SPKI")?,
                server_trust: moondrop_player::ffi::ServerIdentityTrust::SelfSignedSpki,
                server_cert_pem: Some(fs::read_to_string(dir.join("cacert.pem"))?),
            },
        )?;
        Ok(result)
    }
    fn enqueue(&self, path: &Path) -> Result<String> {
        let batch = self.a.state.transfers.enqueue(
            &self.a.state,
            &self.peer(),
            vec![path.to_string_lossy().into_owned()],
        )?;
        Ok(batch.transfer_ids[0].clone())
    }
    async fn wait(&self, id: &str, expected: TransferStatus) -> Result<TransferRecord> {
        let mut events = self.a.state.subscribe();
        timeout(Duration::from_secs(35), async {
            loop {
                if let Some(record) = self
                    .a
                    .state
                    .transfers
                    .records()
                    .into_iter()
                    .find(|r| r.transfer_id == id)
                {
                    if record.status == expected {
                        return Ok(record);
                    }
                    ensure!(
                        record.finished_at.is_none(),
                        "unexpected transfer result {record:?}"
                    );
                }
                events.recv().await?;
            }
        })
        .await
        .context("transfer deadline")?
    }
    async fn upload(&self, path: &Path) -> Result<TransferRecord> {
        self.wait(&self.enqueue(path)?, TransferStatus::Completed)
            .await
    }
    async fn limit(&self, mbps: Option<f64>) -> Result<()> {
        let cfg = DaemonConfig {
            max_upload_mbps: mbps,
            ..self.a.state.config()
        };
        self.local(Method::PUT, "settings")
            .json(&cfg)
            .send()
            .await?
            .error_for_status()?;
        Ok(())
    }
}

#[tokio::test]
async fn file_over_pinned_h2_with_sse_and_clean_staging() -> Result<()> {
    let rig = Rig::new().await?;
    let source = rig.source("multi.bin");
    let bytes = input(&source, CHUNK as usize * 10 + 17)?;
    let ping = rig
        .remote(Method::GET, "ping")
        .await?
        .send()
        .await?
        .error_for_status()?;
    assert_eq!(ping.version(), Version::HTTP_2);
    let auth = &rig.b.state.ipc_auth();
    let sse = rig
        .http
        .get(format!(
            "http://127.0.0.1:{}/v1/events?token={}",
            auth.port, auth.token
        ))
        .send()
        .await?
        .error_for_status()?;
    assert_eq!(sse.headers()["content-type"], "text/event-stream");
    let mut lines = BufReader::new(StreamReader::new(
        sse.bytes_stream().map_err(std::io::Error::other),
    ))
    .lines();
    let r = rig.upload(&source).await?;
    assert!(r.route_label.unwrap().contains("[::1]"));
    assert_eq!(hash(&bytes), hash(&fs::read(rig.target("multi.bin"))?));
    timeout(Duration::from_secs(3), async {
        while let Some(line) = lines.next_line().await? {
            if let Some(data) = line.strip_prefix("data:") {
                if let IpcEvent::FileReceived {
                    display_name,
                    landed_path,
                    from_device_name,
                    ..
                } = serde_json::from_str(data)?
                {
                    assert_eq!(display_name, "multi.bin");
                    assert_eq!(from_device_name, "Client A");
                    assert_eq!(PathBuf::from(landed_path), rig.target("multi.bin"));
                    return Ok::<_, anyhow::Error>(());
                }
            }
        }
        anyhow::bail!("missing FileReceived")
    })
    .await??;
    let history = ipc(&rig.http, &rig.b.state, Method::GET, "transfers")
        .send()
        .await?
        .json::<Vec<TransferRecord>>()
        .await?;
    assert_eq!(history[0].direction, TransferDirection::Download);
    assert_eq!(history[0].total_bytes, bytes.len() as u64);
    rig.clean()
}

#[tokio::test]
async fn virtual_tar_unicode_tree_and_collision() -> Result<()> {
    let rig = Rig::new().await?;
    let source = rig.source("目录.v1");
    fs::create_dir_all(source.join("照片/嵌套"))?;
    fs::create_dir(source.join("空目录"))?;
    let data = input(&source.join("照片/嵌套/你好.jpg"), 420_009)?;
    fs::write(source.join("说明.txt"), "原始")?;
    let first = rig.upload(&source).await?;
    assert_eq!(first.kind, TransferKind::TarDir);
    fs::write(source.join("说明.txt"), "第二份")?;
    rig.upload(&source).await?;
    for (name, expected) in [("目录.v1", "原始"), ("目录.v1 (1)", "第二份")] {
        let root = rig.target(name);
        assert_eq!(fs::read_dir(&root)?.count(), 3);
        assert_eq!(fs::read_dir(root.join("空目录"))?.count(), 0);
        assert_eq!(fs::read(root.join("照片/嵌套/你好.jpg"))?, data);
        assert_eq!(fs::read_to_string(root.join("说明.txt"))?, expected);
    }
    rig.clean()
}

#[tokio::test]
async fn disconnect_restart_and_resume_with_409_and_uncommitted_tail() -> Result<()> {
    let mut rig = Rig::new().await?;
    let source = rig.source("resume.bin");
    let bytes = input(&source, 762_088)?;
    let req = CreateSessionRequest {
        transfer_id: "known-id".into(),
        kind: TransferKind::File,
        display_name: "resume.bin".into(),
        total_size: bytes.len() as u64,
        chunk_size: CHUNK,
        expected_sha256: None,
        conflict_policy: None,
    };
    let session = rig
        .remote(Method::POST, "sessions")
        .await?
        .json(&req)
        .send()
        .await?
        .error_for_status()?
        .json::<CreateSessionResponse>()
        .await?;
    assert!(!session.resumed);
    let id = session.session_id;
    let chunks = format!("sessions/{id}/chunks?offset=0");
    let bad = rig
        .remote(Method::PUT, &chunks)
        .await?
        .header("x-chunk-sha256", "bad")
        .body("invalid")
        .send()
        .await?;
    assert_eq!(bad.status(), StatusCode::BAD_REQUEST);
    let prefix = &bytes[..CHUNK as usize];
    rig.remote(Method::PUT, &chunks)
        .await?
        .header("x-chunk-sha256", hash(prefix))
        .body(prefix.to_vec())
        .send()
        .await?
        .error_for_status()?;
    let conflict = rig
        .remote(Method::PUT, &chunks)
        .await?
        .body("again")
        .send()
        .await?;
    assert_eq!(conflict.status(), StatusCode::CONFLICT);
    assert_eq!(
        conflict
            .json::<ChunkUploadResponse>()
            .await?
            .received_offset,
        u64::from(CHUNK)
    );
    let part = rig.staging().join(format!("{id}.part"));
    assert!(rig.staging().join(format!("{id}.meta.json")).is_file());
    assert_eq!(fs::read(&part)?, prefix);
    let cfg = rig.b.state.config();
    let pin = rig.b.state.fingerprint();
    rig.b.shutdown().await;
    fs::OpenOptions::new()
        .append(true)
        .open(&part)?
        .write_all(b"not acknowledged")?;
    rig.b = Daemon::start(cfg, CHUNK).await?;
    rig.b.state.heartbeat().await?;
    rig.a.state.heartbeat().await?;
    assert_eq!(rig.b.state.fingerprint(), pin);
    let resume = rig
        .remote(Method::POST, "sessions")
        .await?
        .json(&req)
        .send()
        .await?
        .error_for_status()?
        .json::<CreateSessionResponse>()
        .await?;
    assert!(resume.resumed);
    assert_eq!(resume.session_id, id);
    assert_eq!(resume.received_offset, u64::from(CHUNK));
    assert_eq!(fs::metadata(&part)?.len(), u64::from(CHUNK));
    rig.a.state.transfers.enqueue_with_id(
        &rig.a.state,
        &rig.peer(),
        source,
        "retry",
        &req.transfer_id,
    )?;
    rig.wait(&req.transfer_id, TransferStatus::Completed)
        .await?;
    assert_eq!(hash(&bytes), hash(&fs::read(rig.target("resume.bin"))?));
    rig.clean()
}

#[tokio::test]
async fn cancel_an_in_flight_request_removes_staging() -> Result<()> {
    let rig = Rig::new().await?;
    let source = rig.source("slow.bin");
    input(&source, 2_000_000)?;
    rig.limit(Some(0.40)).await?;
    let mut events = rig.a.state.subscribe();
    let id = rig.enqueue(&source)?;
    timeout(Duration::from_secs(8), async {
        while let Ok(event) = events.recv().await {
            if let IpcEvent::TransferUpdate(r) = event {
                if r.transfer_id == id
                    && r.transferred_bytes >= u64::from(CHUNK)
                    && r.status == TransferStatus::Transferring
                {
                    assert!(r.speed_bps > 0 && r.eta_secs.is_some());
                    return;
                }
            }
        }
        panic!("no progress")
    })
    .await?;
    assert_eq!(fs::read_dir(rig.staging())?.count(), 2);
    rig.local(Method::POST, &format!("transfers/{id}/cancel"))
        .send()
        .await?
        .error_for_status()?;
    rig.wait(&id, TransferStatus::Cancelled).await?;
    assert!(!rig.target("slow.bin").exists());
    rig.clean()
}

#[tokio::test]
async fn decimal_upload_limit_and_hot_update() -> Result<()> {
    let rig = Rig::new().await?;
    let source = rig.source("paced.bin");
    input(&source, 400 * 1024)?;
    rig.limit(Some(1.0)).await?;
    let start = Instant::now();
    rig.upload(&source).await?;
    assert!(start.elapsed() >= Duration::from_millis(360));
    rig.limit(Some(0.001)).await?;
    let id = rig.enqueue(&source)?;
    rig.wait(&id, TransferStatus::Transferring).await?;
    rig.limit(None).await?;
    timeout(
        Duration::from_secs(4),
        rig.wait(&id, TransferStatus::Completed),
    )
    .await??;
    assert!(rig.target("paced (1).bin").exists());
    rig.clean()
}

#[tokio::test]
async fn pinned_peer_probe_enforces_the_reported_tunnel_cost() -> Result<()> {
    use moondrop_daemon::mesh_mgr::{MeshTelemetrySnapshot, PeerTunnelState};
    // Reuse the loopback TLS peer as the tunnel endpoint without changing system routes.
    let rig = Rig::with_host("127.0.0.1:0").await?;
    let mut peer = rig.peer();
    peer.mesh_ip = Some("127.0.0.1/32".into());
    let mut cfg = rig.a.state.config();
    cfg.allow_cloud_relay_emergency = false;
    let ticket = rig.a.state.ticket(&rig.id).await?;
    let mut snapshot = MeshTelemetrySnapshot::default();
    let key = "127.0.0.1".to_string();
    snapshot
        .peers_by_ipv4
        .insert(key.clone(), PeerTunnelState::Relayed);
    let probe = probe_device_routes(&peer, &cfg, &ticket.ticket, &snapshot).await?;
    assert!(probe.best.is_none() && probe.blocked_by_relay_policy);
    assert_eq!(probe.results.len(), 1);
    assert!(probe.results[0].reachable && probe.results[0].relayed);
    assert_eq!(probe.results[0].route_type, "云中转应急");
    cfg.allow_cloud_relay_emergency = true;
    let probe = probe_device_routes(&peer, &cfg, &ticket.ticket, &snapshot).await?;
    assert!(probe.best.unwrap().relayed && !probe.blocked_by_relay_policy);
    cfg.allow_cloud_relay_emergency = false;
    snapshot
        .peers_by_ipv4
        .insert(key, PeerTunnelState::DirectP2p);
    let direct = probe_device_routes(&peer, &cfg, &ticket.ticket, &snapshot)
        .await?
        .best
        .unwrap();
    assert_eq!(direct.label, "P2P直连");
    assert!(!direct.relayed);
    assert!(
        !rig.staging().try_exists()?,
        "probes must not open file sessions"
    );
    Ok(())
}

#[tokio::test]
async fn ipc_hint_routes_immediately_and_ipv4_h2_works() -> Result<()> {
    let rig = Rig::with_host("127.0.0.1:0").await?;
    let source = rig.source("hint.bin");
    let bytes = input(&source, 420_004)?;
    let req = DropRequest {
        verified_files: vec![],
        paths: vec![source.to_string_lossy().into_owned()],
        active_host_hint: Some("Host B".into()),
        target_device_id: None,
        drop_id: Some("e2e-drop-id-001".into()),
    };
    let mut snapshot = rig.a.state.snapshot();
    let mut other = rig.peer();
    other.name = "other".into();
    other.device_id = "other-id".into();
    other.lan_addrs = vec!["10.0.0.1".into()];
    snapshot.active_target_device_id = Some(other.device_id.clone());
    snapshot.cached_devices.push(other);
    for hint in ["Host B", "127.0.0.1"] {
        let hinted = DropRequest {
            active_host_hint: Some(hint.into()),
            ..req.clone()
        };
        assert_eq!(
            moondrop_daemon::ipc_server::resolve_target(&snapshot, &hinted)?.device_id,
            rig.id
        );
    }
    rig.limit(Some(0.5)).await?;
    let start = Instant::now();
    let res = rig.local(Method::POST, "drop").json(&req).send().await?;
    assert_eq!(res.status(), StatusCode::ACCEPTED);
    let accepted = res.json::<DropAcceptedResponse>().await?;
    assert!(start.elapsed() < Duration::from_millis(500));
    assert_eq!(accepted.target_device_id, rig.id);
    // P-M26: Retrying POST /v1/drop with the exact same drop_id returns the prior batch atomically.
    let retry = rig
        .local(Method::POST, "drop")
        .json(&req)
        .send()
        .await?
        .error_for_status()?
        .json::<DropAcceptedResponse>()
        .await?;
    assert_eq!(retry.batch_id, accepted.batch_id);
    assert_eq!(retry.transfer_ids, accepted.transfer_ids);
    assert_eq!(rig.a.state.transfers.records().len(), 1);
    assert!(!rig.target("hint.bin").exists());
    let r = rig
        .wait(&accepted.transfer_ids[0], TransferStatus::Completed)
        .await?;
    assert!(r.route_label.unwrap().contains("127.0.0.1"));
    assert_eq!(bytes, fs::read(rig.target("hint.bin"))?);
    rig.clean()
}

#[cfg(windows)]
mod capture_repair {
    use super::*;
    use axum::extract::Query;
    use hyper_util::{
        rt::{TokioExecutor, TokioIo},
        server::conn::auto::Builder,
        service::TowerToHyperService,
    };
    use moondrop_daemon::capture_ctrl::CaptureControlAuthFile;
    use moondrop_player::{
        ClientKeyPair, ExternalPairingSigner, NvHttpClient, NvHttpTarget, PemPairingSigner,
    };
    use std::collections::HashMap;
    use tokio_rustls::{
        rustls::{
            pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer},
            ServerConfig,
        },
        TlsAcceptor,
    };
    use windows::Security::Cryptography::{
        Core::{CryptographicEngine, SymmetricAlgorithmNames, SymmetricKeyAlgorithmProvider},
        CryptographicBuffer as Buffer,
    };

    // Minimal capture peer for the real native pairing state machine. The PIN
    // must arrive through the host daemon's authenticated auto-pair endpoint.
    struct PairHost {
        capture: Arc<MockCapture>,
        signer: PemPairingSigner,
        cert_signature: Vec<u8>,
        pin_key: Mutex<[u8; 16]>,
    }

    impl PairHost {
        fn challenge(&self, encrypted: &str) -> Result<String> {
            let aes =
                SymmetricKeyAlgorithmProvider::OpenAlgorithm(&SymmetricAlgorithmNames::AesEcb()?)?;
            let key = aes.CreateSymmetricKey(&Buffer::CreateFromByteArray(
                &*self.pin_key.lock().unwrap(),
            )?)?;
            let challenge = CryptographicEngine::Decrypt(
                &key,
                &Buffer::CreateFromByteArray(&hex::decode(encrypted)?)?,
                None,
            )?;
            let mut plain = windows::core::Array::new();
            Buffer::CopyToByteArray(&challenge, &mut plain)?;
            let mut answer = Sha256::new()
                .chain_update(&*plain)
                .chain_update(&self.cert_signature)
                .chain_update(SERVER_SECRET)
                .finalize()
                .to_vec();
            answer.extend_from_slice(&[7; 16]);
            let response =
                CryptographicEngine::Encrypt(&key, &Buffer::CreateFromByteArray(&answer)?, None)?;
            Ok(Buffer::EncodeToHexString(&response)?.to_string())
        }
    }

    const SERVER_SECRET: [u8; 16] = [42; 16];
    async fn pair(
        State(host): State<Arc<PairHost>>,
        Query(q): Query<HashMap<String, String>>,
    ) -> String {
        let payload = if let Some(salt) = q.get("salt") {
            timeout(Duration::from_secs(5), host.capture.pin_ready.notified())
                .await
                .unwrap();
            let pins = host.capture.pins.lock().unwrap();
            let pin = pins.last().unwrap()["pin"].as_str().unwrap();
            let digest = Sha256::new()
                .chain_update(hex::decode(salt).unwrap())
                .chain_update(pin)
                .finalize();
            host.pin_key.lock().unwrap().copy_from_slice(&digest[..16]);
            format!(
                "<plaincert>{}</plaincert>",
                hex::encode(host.signer.certificate_pem())
            )
        } else if let Some(challenge) = q.get("clientchallenge") {
            format!(
                "<challengeresponse>{}</challengeresponse>",
                host.challenge(challenge).unwrap()
            )
        } else if q.contains_key("serverchallengeresp") {
            let mut proof = SERVER_SECRET.to_vec();
            proof.extend(host.signer.sign_sha256_pkcs1v15(&SERVER_SECRET).unwrap());
            format!("<pairingsecret>{}</pairingsecret>", hex::encode(proof))
        } else {
            assert!(q.contains_key("clientpairingsecret"));
            String::new()
        };
        format!(r#"<root status_code="200"><paired>1</paired>{payload}</root>"#)
    }

    async fn start_pair_host(
        rig: &Rig,
        key: &ClientKeyPair,
    ) -> Result<(NvHttpTarget, JoinHandle<()>, JoinHandle<()>)> {
        let cert = key.cert_pem().unwrap();
        let pem = key.key_pem().unwrap();
        let der = CertificateDer::from_pem_slice(cert.as_bytes())?;
        let host = Arc::new(PairHost {
            capture: rig.capture.clone(),
            signer: PemPairingSigner::new(cert, pem).unwrap(),
            // The generated RSA-2048 certificate ends with its 256-byte signature.
            cert_signature: der[der.len() - 256..].to_vec(),
            pin_key: Mutex::default(),
        });
        #[expect(deprecated, reason = "match the daemon's workspace TLS provider")]
        let tls = ServerConfig::builder_with_provider(Arc::new(
            tokio_rustls::rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(tokio_rustls::rustls::DEFAULT_VERSIONS)?
        .with_no_client_auth()
        .with_single_cert(vec![der], PrivateKeyDer::from_pem_slice(pem.as_bytes())?)?;
        let acceptor = TlsAcceptor::from(Arc::new(tls));
        let (http, https, port) = loop {
            let http = TcpListener::bind("127.0.0.1:0").await?;
            let port = http.local_addr()?.port();
            if let Ok(https) = TcpListener::bind(("127.0.0.1", port - 5)).await {
                break (http, https, port);
            }
        };
        let api = Router::new()
            .route("/serverinfo", get(move || async move {
                format!(r#"<root status_code="200"><hostname>Host B</hostname><appversion>7.1.431.-1</appversion><uniqueid>fixture</uniqueid><HttpsPort>{}</HttpsPort><PairStatus>1</PairStatus><state>CAPTURE_SERVER_FREE</state><currentgame>0</currentgame></root>"#, port-5)
            }))
            .route("/pair", get(pair))
            .with_state(host);
        let server = tokio::spawn(async move { axum::serve(http, api).await.unwrap() });
        let secure = Router::new()
            .route("/pair", get(|| async {r#"<root status_code="200"><paired>1</paired></root>"#}))
            .route("/applist", get(|| async {r#"<root status_code="200"><App><ID>4242</ID><AppTitle>Desktop</AppTitle></App></root>"#}));
        let tls_server = tokio::spawn(async move {
            while let Ok((socket, _)) = https.accept().await {
                let Ok(stream) = acceptor.accept(socket).await else {
                    continue;
                };
                let service = TowerToHyperService::new(secure.clone());
                let _ = Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            }
        });
        let dir = &rig.b.state.data_dir;
        fs::create_dir_all(dir.join("capture/credentials"))?;
        fs::write(dir.join("capture/credentials/cacert.pem"), cert)?;
        fs::write(
            CaptureControlAuthFile::default_path(dir),
            serde_json::to_vec(&CaptureControlAuthFile {
                bearer_token: "fixture-repair".into(),
                server_cert_sha256: None,
                client_cert_pem: None,
                client_key_pem: None,
            })?,
        )?;
        let mut cfg = rig.b.state.config();
        cfg.capture.nvhttp_port = port;
        rig.b.state.settings(cfg).await?;
        rig.b.state.heartbeat().await?;
        rig.a.state.heartbeat().await?;
        Ok((
            NvHttpTarget {
                host: "127.0.0.1".into(),
                http_port: port,
                https_port: port - 5,
                expected_rtsp_port: port.saturating_add(21),
            },
            server,
            tls_server,
        ))
    }

    #[tokio::test]
    async fn stream_repairs_missing_host_binding_on_403_and_pair_forces_rebind() -> Result<()> {
        let _stream_guard = super::lock_native_stream_test().await;
        let rig = Rig::with_host("127.0.0.1:0").await?;
        let source = rig.a.state.snapshot().device_id.unwrap();
        let key = ClientKeyPair::generate_rsa2048_moondrop().unwrap();
        let (target, server, tls_server) = start_pair_host(&rig, &key).await?;
        let cert = key.cert_pem().unwrap();
        let (trust, id) =
            moondrop_player::ffi::compute_server_identity_from_cert(cert, None, 0).unwrap();
        let old = ClientKeyPair::generate_rsa2048_moondrop().unwrap();
        let identity = moondrop_player::PairedIdentity {
            client: moondrop_player::ClientIdentity {
                cert_pem: old.cert_pem().unwrap().into(),
                key_pem: old.key_pem().unwrap().into(),
                unique_id: "previous".into(),
            },
            server_id: id,
            server_trust: trust,
            server_cert_pem: Some(cert.into()),
        };
        moondrop_daemon::launcher::save_paired_identity_for_device(
            &rig.a.state.data_dir,
            &rig.id,
            &identity,
        )?;
        // Prove that the old certificate fast path would succeed even though
        // the authenticated host has no binding and denies the initial claim.
        let client = identity.client.clone();
        let pin = identity.server_cert_pem.clone();
        tokio::task::spawn_blocking(move || {
            let apps = NvHttpClient::new(target, Duration::from_secs(5))
                .fetch_app_list(&client, pin.as_deref())
                .unwrap();
            assert_eq!(apps[0].id, 4242);
        })
        .await?;
        assert!(!rig
            .b
            .state
            .snapshot()
            .capture_bindings
            .contains_key(&source));
        let denied = rig
            .remote(Method::POST, "capture/claim")
            .await?
            .json(&json!({"requester_device_id":source,"requester_name":"Client A"}))
            .send()
            .await?;
        assert_eq!(denied.status(), StatusCode::FORBIDDEN);
        let result = rig.connect(ConnectMode::Stream).send().await?;
        ensure!(
            result.status().is_success(),
            "connect failed: {}",
            result.text().await?
        );
        assert!(result.json::<ConnectDeviceResponse>().await?.launched);
        assert_eq!(rig.capture.pins.lock().unwrap().len(), 1);
        assert_eq!(rig.b.state.snapshot().capture_bindings[&source], "123");
        let plan = rig
            .a
            .state
            .native_player
            .peek_stream_plan()
            .context("missing stream plan")?;
        assert_ne!(
            plan.client_cert_pem.as_ref(),
            Some(&identity.client.cert_pem)
        );
        assert_eq!(plan.expected_server_id, identity.server_id);
        rig.local(Method::POST, "stream/stop")
            .send()
            .await?
            .error_for_status()?;
        let repaired = rig
            .connect(ConnectMode::Pair)
            .send()
            .await?
            .error_for_status()?
            .json::<ConnectDeviceResponse>()
            .await?;
        assert!(repaired.launched);
        assert_eq!(rig.capture.pins.lock().unwrap().len(), 2);
        assert_eq!(rig.b.state.snapshot().capture_bindings[&source], "124");
        assert_eq!(rig.capture.unpaired.lock().unwrap()[0]["uuid"], "123");
        server.abort();
        tls_server.abort();
        Ok(())
    }
}

#[tokio::test]
async fn unauthorized_claim_refreshes_once_and_preserves_retry_conflicts() -> Result<()> {
    let _stream_guard = lock_native_stream_test().await;
    use axum::{
        body::{to_bytes, Body},
        extract::Request,
        middleware::{from_fn, Next},
        response::IntoResponse,
    };
    // Only the launch grant is stale. Probes and pairing still use real tickets.
    let attempts = Arc::new(AtomicUsize::new(0));
    let issued = attempts.clone();
    let rig = Rig::with_coord("[::1]:0", move |router, capture| {
        router.layer(from_fn(move |request: Request, next: Next| {
            let issued = issued.clone();
            let capture = capture.clone();
            async move {
                if !request.uri().path().ends_with("/tickets/capability") {
                    return next.run(request).await;
                }
                let (parts, body) = request.into_parts();
                let bytes = to_bytes(body, 4096).await.unwrap();
                let grant: CapabilityTicketRequest = serde_json::from_slice(&bytes).unwrap();
                if grant.scopes == [Capability::CaptureLaunch] {
                    let index = issued.fetch_add(1, Ordering::SeqCst);
                    if index == 0 {
                        // Occupied after ping. The retry must surface the host's 409.
                        capture.busy.store(true, Ordering::SeqCst);
                    }
                    // Simulate stale/valid, stale/stale, then stale/valid.
                    if matches!(index, 0 | 2..=4) {
                        return Json(TransferTicketResponse {
                            ticket: "invalid-fixture-grant".into(),
                            expires_at: i64::MAX,
                        })
                        .into_response();
                    }
                }
                next.run(Request::from_parts(parts, Body::from(bytes)))
                    .await
            }
        }))
    })
    .await?;
    rig.bind_capture().await?;
    let conflict = rig.connect(ConnectMode::Stream).send().await?;
    assert_eq!(conflict.status(), StatusCode::CONFLICT);
    assert!(!conflict.json::<ConnectDeviceResponse>().await?.launched);
    assert_eq!(attempts.load(Ordering::SeqCst), 2);
    rig.capture.busy.store(false, Ordering::SeqCst);
    let denied = rig.connect(ConnectMode::Stream).send().await?;
    assert_eq!(denied.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        denied.json::<Value>().await?["error"],
        "远程控制凭证校验失败，请检查双方系统时间并刷新设备列表"
    );
    assert_eq!(attempts.load(Ordering::SeqCst), 4);
    let result = rig
        .connect(ConnectMode::Stream)
        .send()
        .await?
        .error_for_status()?
        .json::<ConnectDeviceResponse>()
        .await?;
    assert!(result.launched);
    assert_eq!(rig.capture.pins.lock().unwrap().len(), 1);
    rig.local(Method::POST, "stream/stop")
        .send()
        .await?
        .error_for_status()?;
    Ok(())
}

#[tokio::test]
async fn orphaned_own_lease_is_recovered_and_stop_releases_before_reply() -> Result<()> {
    let _stream_guard = lock_native_stream_test().await;
    let rig = Rig::new().await?;
    rig.bind_capture().await?;
    let source = rig.a.state.snapshot().device_id.unwrap();
    let orphan = rig
        .remote(Method::POST, "capture/claim")
        .await?
        .json(&json!({"requester_device_id":source,"requester_name":"Client A"}))
        .send()
        .await?
        .error_for_status()?;
    let old_session = orphan.headers()["x-lease-session"].to_str()?;
    assert!(!rig.a.state.native_player.is_active());
    let ping = rig
        .remote(Method::GET, "ping")
        .await?
        .send()
        .await?
        .error_for_status()?
        .json::<PeerPingResponse>()
        .await?;
    assert!(ping.capture_busy);
    assert_eq!(ping.active_controller_device_id.as_ref(), Some(&source));

    let result = rig
        .connect(ConnectMode::Stream)
        .send()
        .await?
        .error_for_status()?
        .json::<ConnectDeviceResponse>()
        .await?;
    assert!(result.launched);
    let session = result
        .message
        .strip_prefix("stream:")
        .context("stream ID")?;
    assert_ne!(session, old_session);
    assert_eq!(rig.capture.closed.load(Ordering::SeqCst), 1);
    assert_eq!(
        rig.connect(ConnectMode::Stream).send().await?.status(),
        StatusCode::CONFLICT
    );
    let journal = rig.b.state.data_dir.join("capture-lease.json");
    assert!(journal.exists());
    let stopped = rig
        .local(Method::POST, "stream/stop")
        .json(&json!({"session_id":session}))
        .send()
        .await?;
    assert_eq!(stopped.status(), StatusCode::NO_CONTENT);
    // No intervening requests or wait loop to mask asynchronous cleanup.
    assert!(!journal.exists());
    assert_eq!(rig.capture.closed.load(Ordering::SeqCst), 2);
    assert!(!rig.a.state.native_player.is_active());
    let ping = rig
        .remote(Method::GET, "ping")
        .await?
        .send()
        .await?
        .error_for_status()?
        .json::<PeerPingResponse>()
        .await?;
    assert!(!ping.capture_busy);
    assert!(ping.active_controller_device_id.is_none());
    Ok(())
}

#[tokio::test]
async fn capture_busy_conflict_takeover_pair_and_unpair() -> Result<()> {
    let _stream_guard = lock_native_stream_test().await;
    let rig = Rig::new().await?;
    let local = rig.a.state.snapshot();
    let coord = rig.a.state.coord();
    let result = rig.bind_capture().await?;
    let previous = coord
        .register_device(
            local.access_token.as_deref().unwrap(),
            &DeviceRegisterRequest {
                proof_pubkey_b64: Some(rig.a.state.proof_pubkey_b64()),
                capabilities: Some(DeviceCapabilities::windows_full_v1()),
                device_id: None,
                name: "Old PC".into(),
                os: "windows".into(),
                cert_sha256: rig.a.state.fingerprint(),
                transfer_port: rig.a.state.bind.port(),
                allow_control: true,
                allow_file_drop: true,
                wol_enabled: false,
            },
        )
        .await?;
    let other = PersistedState {
        device_id: Some(previous.device_id.clone()),
        device_token: Some(previous.device_token),
        ..local.clone()
    };
    rig.b.state.heartbeat().await?;
    let ticket = coord.request_transfer_ticket(&other, &rig.id).await?;
    let route = probe_device_routes(
        &rig.peer(),
        &rig.a.state.config(),
        &ticket.ticket,
        &Default::default(),
    )
    .await?
    .best
    .context("no IPv6 route")?;
    route
        .request(
            Method::POST,
            "capture/auto-pair",
            &coord
                .request_capability(&other, &rig.id, Capability::CapturePair)
                .await?
                .ticket,
        )
        .json(&CaptureAutoPairRequest {
            client_device_id: previous.device_id.clone(),
            pin: "0123".into(),
            client_name: "Old PC".into(),
        })
        .send()
        .await?
        .error_for_status()?;
    route
        .request(
            Method::POST,
            "capture/claim",
            &coord
                .request_capability(&other, &rig.id, Capability::CaptureLaunch)
                .await?
                .ticket,
        )
        .json(&CaptureTakeoverRequest {
            requester_device_id: previous.device_id,
            requester_name: "Old PC".into(),
            stream_summary: None,
            route_summary: None,
        })
        .send()
        .await?
        .error_for_status()?;
    assert_eq!(rig.capture.closed.load(Ordering::SeqCst), 0);
    let racing = rig
        .remote(Method::POST, "capture/claim")
        .await?
        .json(&CaptureTakeoverRequest {
            requester_device_id: local.device_id.clone().unwrap(),
            requester_name: local.device_name.clone(),
            stream_summary: None,
            route_summary: None,
        })
        .send()
        .await?;
    assert_eq!(racing.status(), StatusCode::CONFLICT);
    // A stale probe from A must not silently evict the new controller.
    let recovery = rig
        .remote(Method::POST, "capture/takeover")
        .await?
        .header("x-recover-own-lease", "1")
        .json(&json!({"requester_device_id":local.device_id,"requester_name":"Client A"}))
        .send()
        .await?;
    assert_eq!(recovery.status(), StatusCode::CONFLICT);
    assert_eq!(
        recovery
            .json::<ConnectDeviceResponse>()
            .await?
            .busy_controller_name
            .as_deref(),
        Some("Old PC")
    );
    rig.capture.busy.store(true, Ordering::SeqCst);
    let connect = |force_takeover| {
        rig.local(Method::POST, &format!("devices/{}/connect", rig.id))
            .json(&ConnectDeviceRequest {
                mode: ConnectMode::Stream,
                force_takeover,
                app_name: None,
                app_id: None,
            })
    };
    let res = connect(false).send().await?;
    assert_eq!(res.status(), StatusCode::CONFLICT);
    let conflict = res.json::<ConnectDeviceResponse>().await?;
    assert!(!conflict.launched);
    assert_eq!(conflict.busy_controller_name.as_deref(), Some("Old PC"));
    assert_eq!(rig.capture.closed.load(Ordering::SeqCst), 0);
    let mut events = rig.b.state.subscribe();
    let res = connect(true)
        .send()
        .await?
        .error_for_status()?
        .json::<ConnectDeviceResponse>()
        .await?;
    assert!(
        res.launched,
        "native player host must arm stream plan without external binaries"
    );
    assert!(res.message.starts_with("stream:"));
    assert_eq!(rig.capture.closed.load(Ordering::SeqCst), 1);

    // Verify native stream state, one-time StreamPlan handoff, and clean stop.
    let status = rig
        .local(Method::GET, "status")
        .send()
        .await?
        .error_for_status()?
        .json::<DaemonStatusResponse>()
        .await?;
    assert!(status.native_stream_active);
    let plan = rig
        .local(Method::GET, "stream/plan")
        .send()
        .await?
        .error_for_status()?
        .json::<StreamPlanDto>()
        .await?;
    assert_eq!(plan.device_id, rig.id);
    // P-H01: expected_server_id must come from genuine capture service identity, never daemon cert SHA-256.
    assert_eq!(
        Some(&plan.expected_server_id),
        result.capture_server_id.as_ref()
    );
    assert_ne!(plan.expected_server_id, rig.b.state.fingerprint());
    // P-M01: Real RemoteAppEntry.id (4242) must be preserved in StreamPlanDto instead of hardcoded 1.
    assert_eq!(plan.app_id, 4242);
    assert_eq!(plan.app_name, "Desktop");
    for first in [true, false] {
        rig.local(Method::POST, "stream/lease")
            .json(&json!({"session_id":plan.session_id,"first_frame_confirmed":first}))
            .send()
            .await?
            .error_for_status()?;
    }
    assert!(!plan.yuv444);
    assert_eq!(
        plan.applied_encoder_profile,
        Some(moondrop_core::config::EncoderProfile::WanStable)
    );
    assert_eq!(plan.applied_fec_percentage, Some(15));
    assert!(!plan.mesh_route_unverified);
    assert_eq!(
        rig.local(Method::GET, "stream/plan").send().await?.status(),
        StatusCode::NOT_FOUND,
        "one-time stream plan must not be claimable twice"
    );
    rig.local(Method::POST, "stream/stop")
        .json(&json!({"session_id":"previous"}))
        .send()
        .await?
        .error_for_status()?;
    assert!(rig.a.state.native_player.is_active());
    rig.local(Method::POST, "stream/stop")
        .send()
        .await?
        .error_for_status()?;
    assert_eq!(rig.capture.closed.load(Ordering::SeqCst), 2);
    assert!(!rig.b.state.data_dir.join("capture-lease.json").exists());
    let after_stop = rig
        .local(Method::GET, "status")
        .send()
        .await?
        .error_for_status()?
        .json::<DaemonStatusResponse>()
        .await?;
    assert!(!after_stop.native_stream_active);

    timeout(Duration::from_secs(3), async {
        loop {
            if let Ok(IpcEvent::TakeoverNotice { by_device_name }) = events.recv().await {
                assert_eq!(by_device_name, "Client A");
                break;
            }
        }
    })
    .await?;
    assert_eq!(
        rig.a.state.snapshot().active_target_device_id.as_ref(),
        Some(&rig.id)
    );
    let ping = rig
        .remote(Method::GET, "ping")
        .await?
        .send()
        .await?
        .json::<PeerPingResponse>()
        .await?;
    assert!(ping.active_controller_device_id.is_none());
    assert!(!ping.capture_busy);
    rig.remote(Method::POST, "capture/unpair")
        .await?
        .json(&CaptureUnpairRequest {
            client_uuid: result.capture_client_uuid,
            client_name: "renamed".into(),
        })
        .send()
        .await?
        .error_for_status()?;
    assert_eq!(rig.capture.unpaired.lock().unwrap()[0]["uuid"], "123");
    Ok(())
}

#[tokio::test]
async fn coord_outage_sender_restart_cached_pin_and_offline_file_lease() -> Result<()> {
    let mut rig = Rig::new().await?;
    let ticket = rig.a.state.ticket(&rig.id).await?;
    assert!(ticket.ticket.starts_with("moondrop-cap-v2."));
    let cfg = rig.a.state.config();
    let old = rig.a.state.ipc_auth().token.clone();
    rig.coord.abort();
    let _ = (&mut rig.coord).await;
    rig.a.shutdown().await;
    rig.a = Daemon::start(cfg, CHUNK).await?;
    assert_ne!(rig.a.state.ipc_auth().token, old);
    assert_eq!(rig.peer().cert_sha256, rig.b.state.fingerprint());
    let ticket = rig.a.state.ticket(&rig.id).await?;
    assert!(ticket.ticket.starts_with("moondrop-offline-file-v1."));
    assert!(!rig.a.state.coord().coord_connected());
    for scope in [
        Capability::CaptureLaunch,
        Capability::CapturePair,
        Capability::CaptureTakeover,
        Capability::ClipboardRead,
        Capability::ClipboardWrite,
        Capability::SystemHotkey,
        Capability::TerminalOpen,
        Capability::PowerControl,
    ] {
        assert!(rig.a.state.scoped_ticket(&rig.id, scope).await.is_err());
    }
    let source = rig.source("offline.bin");
    let bytes = input(&source, 550_000)?;
    rig.upload(&source).await?;
    assert_eq!(bytes, fs::read(rig.target("offline.bin"))?);
    rig.clean()
}

#[tokio::test]
async fn token_isolation_cert_rotation_and_no_fallback_on_revocation() -> Result<()> {
    let rig = Rig::new().await?;
    let base = format!("http://127.0.0.1:{}", rig.a.state.ipc_auth().port);
    let token = &rig.a.state.ipc_auth().token;
    assert_eq!(token.len(), 64);
    assert_eq!(
        rig.http
            .get(format!("{base}/v1/status?token={token}"))
            .send()
            .await?
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        rig.http
            .get(format!("{base}/v1/events"))
            .bearer_auth("bad")
            .send()
            .await?
            .status(),
        StatusCode::UNAUTHORIZED
    );
    let peer = rig.peer();
    let url = format!("https://{}/p2p/v1/ping", rig.b.state.bind);
    assert_eq!(
        pinned_client(&peer)?.get(&url).send().await?.status(),
        StatusCode::UNAUTHORIZED
    );
    let response = ipc(
        &rig.http,
        &rig.b.state,
        Method::POST,
        "security/rotate-cert",
    )
    .send()
    .await?
    .error_for_status()?
    .json::<Value>()
    .await?;
    assert_ne!(response["cert_sha256"], peer.cert_sha256);
    assert!(pinned_client(&peer)?.get(&url).send().await.is_err());
    rig.a.state.heartbeat().await?;
    assert_eq!(rig.peer().cert_sha256, rig.b.state.fingerprint());
    rig.remote(Method::GET, "ping")
        .await?
        .send()
        .await?
        .error_for_status()?;
    let stale = rig.a.state.snapshot();
    rig.local(Method::DELETE, &format!("devices/{}", rig.id))
        .send()
        .await?
        .error_for_status()?;
    assert!(rig
        .a
        .state
        .coord()
        .request_transfer_ticket(&stale, &rig.id)
        .await
        .is_err());
    assert!(rig.a.state.coord().coord_connected());
    Ok(())
}

#[tokio::test]
async fn cli_init_and_send_wait_for_reported_completion() -> Result<()> {
    let rig = Rig::new().await?;
    let path = rig.source("cli.toml");
    let binary = env!("CARGO_BIN_EXE_moondrop-daemon");
    let init = tokio::process::Command::new(binary)
        .args(["init-config", "--config"])
        .arg(&path)
        .output()
        .await?;
    ensure!(
        init.status.success(),
        "{}",
        String::from_utf8_lossy(&init.stderr)
    );
    DaemonConfig::load(&path)?;
    rig.a.state.config().save(&path)?;
    let file = rig.source("零字节.txt");
    fs::write(&file, [])?;
    let other = rig.source("cli-file.bin");
    let payload = input(&other, 740_003)?;
    let result = timeout(
        Duration::from_secs(10),
        tokio::process::Command::new(binary)
            .arg("--config")
            .arg(&path)
            .args(["send", "--to", &rig.id])
            .arg(&file)
            .arg(&other)
            .kill_on_drop(true)
            .output(),
    )
    .await??;
    ensure!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&result.stdout)
            .matches("Completed")
            .count(),
        2
    );
    assert_eq!(fs::metadata(rig.target("零字节.txt"))?.len(), 0);
    assert_eq!(fs::read(rig.target("cli-file.bin"))?, payload);
    rig.clean()
}

#[tokio::test]
async fn failover_to_pinned_coord_and_sorted_relay_config() -> Result<()> {
    use moondrop_core::{config::RelayNodeConfig, crypto::load_or_generate_cert};
    use moondrop_daemon::{
        coord_client::CoordClient,
        mesh_mgr::{normalized_relays, MeshManager},
    };
    let dir = tempfile::tempdir()?;
    let cert = dir.path().join("cert.pem");
    let key = dir.path().join("key.pem");
    let id = load_or_generate_cert(&cert, &key)?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("https://{}", listener.local_addr()?);
    let app = Arc::new(moondrop_coord::AppState::new(CoordConfig {
        db_path: ":memory:".into(),
        tls_cert_path: Some(cert.to_string_lossy().into_owned()),
        tls_key_path: Some(key.to_string_lossy().into_owned()),
        ..Default::default()
    })?);
    let service = tokio::spawn(moondrop_coord::routes::serve_on(app, listener));
    let first = TcpListener::bind("127.0.0.1:0").await?;
    let dead = format!("https://{}", first.local_addr()?);
    drop(first);
    let relay = |url: &str, priority| RelayNodeConfig {
        url: url.into(),
        priority,
        ..Default::default()
    };
    let mut cfg = DaemonConfig {
        data_dir: dir.path().to_string_lossy().into_owned(),
        coord_urls: vec![dead, url.clone()],
        coord_cert_pins: vec![id.fingerprint_sha256],
        mesh_relays_override: vec![relay("tcp://backup:10", 10), relay("tcp://primary:20", 1)],
        ..Default::default()
    };
    let client = CoordClient::new(&cfg)?;
    assert_eq!(client.health().await?.status, "ok");
    assert_eq!(client.active_coord_url(), Some(url.clone()));
    cfg.coord_urls = vec![url];
    cfg.coord_cert_pins = vec!["00".repeat(32)];
    let bad = CoordClient::new(&cfg)?;
    let pin_failure = bad.health().await.unwrap_err();
    assert!(
        pin_failure.is::<reqwest::Error>(),
        "pin mismatch misclassified as outage: {pin_failure}"
    );
    assert!(!bad.coord_connected());
    service.abort();

    let mesh = MeshConfig {
        network_name: "网".into(),
        network_secret: "secret".into(),
        assigned_ipv4: Some("10.126.1.1/24".into()),
        relays: vec![relay("tcp://ignored:9", 0)],
        stun_udp: vec![],
        stun_tcp: vec![],
        stun_ipv6: vec![],
        account_shared_secret: "never-export".into(),
    };
    let ordered = normalized_relays(&mesh, &cfg)?;
    assert_eq!(
        ordered,
        vec![
            (1, "tcp://primary:20".to_string()),
            (10, "tcp://backup:10".to_string()),
        ]
    );
    // In-process mesh sync writes ZERO plaintext mesh config/secret files on disk.
    let mgr = MeshManager::new(false);
    mgr.sync_config(&mesh, &cfg).await?;
    for entry in fs::read_dir(dir.path())? {
        let name = entry?.file_name().to_string_lossy().into_owned();
        assert!(
            !name.ends_with(".toml"),
            "in-process mesh must not write plaintext toml secret files: {name}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn simultaneous_same_name_and_retry_after_offset_conflict() -> Result<()> {
    let rig = Rig::new().await?;
    let file = rig.source("same.bin");
    let payload = input(&file, 500_000)?;
    let a = rig.enqueue(&file)?;
    let b = rig.enqueue(&file)?;
    let (first, second) = tokio::try_join!(
        rig.wait(&a, TransferStatus::Completed),
        rig.wait(&b, TransferStatus::Completed)
    )?;
    assert_ne!(first.landed_path, second.landed_path);
    for name in ["same.bin", "same (1).bin"] {
        assert_eq!(fs::read(rig.target(name))?, payload)
    }
    rig.clean()?;

    // A second writer advances this transfer while the first PUT is paced.
    // That PUT must get a 409 and renegotiate the new prefix.
    rig.limit(Some(0.20)).await?;
    let id = rig.enqueue(&file)?;
    rig.wait(&id, TransferStatus::Transferring).await?;
    let req = CreateSessionRequest {
        transfer_id: id.clone(),
        kind: TransferKind::File,
        display_name: "same.bin".into(),
        total_size: payload.len() as u64,
        chunk_size: CHUNK,
        expected_sha256: None,
        conflict_policy: None,
    };
    let session = rig
        .remote(Method::POST, "sessions")
        .await?
        .json(&req)
        .send()
        .await?
        .error_for_status()?
        .json::<CreateSessionResponse>()
        .await?;
    assert!(session.resumed);
    assert_eq!(session.received_offset, 0);
    let path = format!("sessions/{}/chunks?offset=0", session.session_id);
    rig.remote(Method::PUT, &path)
        .await?
        .body(payload[..61_357].to_vec())
        .send()
        .await?
        .error_for_status()?;
    rig.limit(None).await?;
    rig.wait(&id, TransferStatus::Completed).await?;
    assert_eq!(fs::read(rig.target("same (2).bin"))?, payload);
    rig.clean()
}

#[tokio::test]
async fn tls13_alpn_route_policy_and_live_peer_permissions() -> Result<()> {
    use moondrop_daemon::transfer_client::candidates;
    use tokio_rustls::{rustls::ProtocolVersion, TlsConnector};
    let rig = Rig::new().await?;
    let mut peer = rig.peer();
    peer.lan_addrs = vec!["127.0.0.1".into()];
    peer.mesh_ip = Some("10.126.1.8/24".into());
    let routes = candidates(&peer, RoutePolicy::Ipv6FirstThenMesh);
    assert_eq!(routes.iter().map(|r| r.0).collect::<Vec<_>>(), [0, 1, 2]);
    assert_eq!(candidates(&peer, RoutePolicy::MeshOnly), routes[2..]);
    assert_eq!(candidates(&peer, RoutePolicy::Ipv6Only), routes[..1]);

    let tls = moondrop_core::crypto::build_pinned_client_tls_config([peer.cert_sha256])?;
    let socket = tokio::net::TcpStream::connect(rig.b.state.bind).await?;
    let stream = TlsConnector::from(Arc::new(tls))
        .connect(rig.b.state.bind.ip().into(), socket)
        .await?;
    assert_eq!(
        stream.get_ref().1.protocol_version(),
        Some(ProtocolVersion::TLSv1_3)
    );
    assert_eq!(stream.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
    drop(stream);

    let ticket = rig.a.state.ticket(&rig.id).await?;
    let peer = rig.peer();
    let route = probe_device_routes(
        &peer,
        &rig.a.state.config(),
        &ticket.ticket,
        &Default::default(),
    )
    .await?
    .best
    .unwrap();
    let state = &rig.b.state;
    let cfg = DaemonConfig {
        allow_control: false,
        allow_file_drop: false,
        ..state.config()
    };
    ipc(&rig.http, state, Method::PUT, "settings")
        .json(&cfg)
        .send()
        .await?
        .error_for_status()?;
    let ping = route
        .request(Method::GET, "ping", &ticket.ticket)
        .send()
        .await?
        .json::<PeerPingResponse>()
        .await?;
    assert!(!ping.allow_control && !ping.allow_file_drop);
    for path in ["sessions", "capture/auto-pair", "capture/takeover"] {
        assert_eq!(
            route
                .request(Method::POST, path, &ticket.ticket)
                .json(&json!({}))
                .send()
                .await?
                .status(),
            StatusCode::FORBIDDEN
        );
    }
    assert!(rig.capture.pins.lock().unwrap().is_empty());
    assert_eq!(rig.capture.closed.load(Ordering::SeqCst), 0);
    Ok(())
}

#[tokio::test]
async fn invalid_names_overflow_hash_fail_closed_and_delete_cleans_up() -> Result<()> {
    let rig = Rig::new().await?;
    let mut req = CreateSessionRequest {
        transfer_id: "check".into(),
        kind: TransferKind::File,
        display_name: "good.txt".into(),
        total_size: 3,
        chunk_size: 16,
        expected_sha256: Some(hash(b"abc")),
        conflict_policy: None,
    };
    for bad in ["../escape.txt", "NUL.txt", ".moondrop-staging"] {
        req.display_name = bad.into();
        assert_eq!(
            rig.remote(Method::POST, "sessions")
                .await?
                .json(&req)
                .send()
                .await?
                .status(),
            StatusCode::BAD_REQUEST
        );
    }
    req.display_name = "good.txt".into();
    let session = rig
        .remote(Method::POST, "sessions")
        .await?
        .json(&req)
        .send()
        .await?
        .error_for_status()?
        .json::<CreateSessionResponse>()
        .await?;
    let path = format!("sessions/{}", session.session_id);
    let put = format!("{path}/chunks?offset=0");
    let complete = format!("{path}/complete");
    assert_eq!(
        rig.remote(Method::POST, &complete)
            .await?
            .json(&CompleteSessionRequest {
                sha256: hash(b"abc")
            })
            .send()
            .await?
            .status(),
        StatusCode::CONFLICT
    );
    assert_eq!(
        rig.remote(Method::PUT, &put)
            .await?
            .body("abcd")
            .send()
            .await?
            .status(),
        StatusCode::BAD_REQUEST
    );
    rig.remote(Method::PUT, &put)
        .await?
        .body("def")
        .send()
        .await?
        .error_for_status()?;
    for sha256 in [hash(b"def"), hash(b"abc")] {
        assert_eq!(
            rig.remote(Method::POST, &complete)
                .await?
                .json(&CompleteSessionRequest { sha256 })
                .send()
                .await?
                .status(),
            StatusCode::UNPROCESSABLE_ENTITY
        );
    }
    assert!(!rig.target("good.txt").exists());
    rig.remote(Method::DELETE, &path)
        .await?
        .send()
        .await?
        .error_for_status()?;
    rig.clean()
}

#[tokio::test]
async fn connect_diagnostics_survive_ipc_and_peer_probes() -> Result<()> {
    let _stream_guard = lock_native_stream_test().await;
    let rig = Rig::new().await?;
    let connect = |mode| {
        rig.local(Method::POST, &format!("devices/{}/connect", rig.id))
            .json(&ConnectDeviceRequest {
                mode,
                force_takeover: false,
                app_name: None,
                app_id: None,
            })
            .send()
    };

    // Host B has no capture control credentials configured yet -> Pair reports clear localized diagnostic.
    let res = connect(ConnectMode::Pair).await?;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    assert!(res.json::<Value>().await?["error"]
        .as_str()
        .unwrap()
        .contains("本地采集控制凭据"));

    assert_eq!(
        connect(ConnectMode::Stream).await?.status(),
        StatusCode::BAD_REQUEST,
        "uniqueid alone is untrusted"
    );
    rig.bind_capture().await?;
    // Stream mode arms the native player host cleanly without external client binaries.
    let response = connect(ConnectMode::Stream).await?;
    ensure!(
        response.status().is_success(),
        "stream diagnostics: {}",
        response.text().await?
    );
    let selected = response.json::<ConnectDeviceResponse>().await?;
    assert!(selected.launched);
    assert!(selected.message.starts_with("stream:"));
    rig.local(Method::POST, "stream/stop")
        .json(&json!({"session_id":"previous"}))
        .send()
        .await?
        .error_for_status()?;
    assert!(rig.a.state.native_player.is_active());
    rig.local(Method::POST, "stream/stop")
        .send()
        .await?
        .error_for_status()?;

    // Once the capture host goes offline, Pair reports offline capture diagnostic cleanly.
    rig._mock.abort();
    let res = connect(ConnectMode::Pair).await?;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    assert!(res.json::<Value>().await?["error"]
        .as_str()
        .unwrap()
        .contains("无法连接对方本地采集服务"));
    Ok(())
}

#[tokio::test]
async fn quic_shared_drive_multistream_upload_list_download_delete() -> Result<()> {
    let rig = Rig::new().await?;
    // 5 MiB payload triggers 4-stream parallel QUIC BBR transfer (> 4 MiB threshold).
    let payload: Vec<u8> = (0..(5 * 1024 * 1024))
        .map(|i| ((i * 31 + 17) & 0xff) as u8)
        .collect();
    let src = rig.source("fast-quic.bin");
    fs::write(&src, &payload)?;

    // Create subfolder in Host B's shared drive via IPC -> P2P.
    rig.local(Method::POST, &format!("devices/{}/shared/mkdir", rig.id))
        .json(&SharedDriveMkdirRequest {
            path: "projects".into(),
        })
        .send()
        .await?
        .error_for_status()?;

    // Upload via QUIC UDP BBR 4-stream parallel pipeline.
    let up = rig
        .local(Method::POST, &format!("devices/{}/shared/upload", rig.id))
        .json(&SharedDriveUploadRequest {
            local_paths: vec![src.display().to_string()],
            remote_dir: "projects".into(),
        })
        .send()
        .await?
        .error_for_status()?
        .json::<SharedDriveTransferResponse>()
        .await?;
    assert!(
        up.protocol.starts_with("QUIC UDP"),
        "expected QUIC UDP protocol, got {}",
        up.protocol
    );
    rig.wait(&up.transfer_ids[0], TransferStatus::Completed)
        .await?;

    // List subfolder and verify entry + quota accounting.
    let listed = rig
        .local(
            Method::GET,
            &format!("devices/{}/shared/list?path=projects", rig.id),
        )
        .send()
        .await?
        .error_for_status()?
        .json::<SharedDriveListResponse>()
        .await?;
    assert!(listed.info.quic_available);
    assert_eq!(listed.entries.len(), 1);
    assert_eq!(listed.entries[0].rel_path, "projects/fast-quic.bin");
    assert_eq!(listed.entries[0].size, payload.len() as u64);

    // Download back to Client A via QUIC UDP BBR 4-stream parallel pipeline and verify bit-exact match.
    let dl_dir = rig.root.path().join("downloaded");
    let dl = rig
        .local(Method::POST, &format!("devices/{}/shared/download", rig.id))
        .json(&SharedDriveDownloadRequest {
            remote_path: "projects/fast-quic.bin".into(),
            local_dir: Some(dl_dir.display().to_string()),
        })
        .send()
        .await?
        .error_for_status()?
        .json::<SharedDriveTransferResponse>()
        .await?;
    assert!(dl.protocol.starts_with("QUIC UDP"));
    let rec = rig
        .wait(&dl.transfer_ids[0], TransferStatus::Completed)
        .await?;
    let downloaded = fs::read(rec.landed_path.context("missing landed_path")?)?;
    assert_eq!(downloaded.len(), payload.len());
    assert_eq!(downloaded, payload);

    // Delete entry cleanly.
    rig.local(
        Method::DELETE,
        &format!(
            "devices/{}/shared/entry?path=projects/fast-quic.bin",
            rig.id
        ),
    )
    .send()
    .await?
    .error_for_status()?;
    let after = rig
        .local(
            Method::GET,
            &format!("devices/{}/shared/list?path=projects", rig.id),
        )
        .send()
        .await?
        .error_for_status()?
        .json::<SharedDriveListResponse>()
        .await?;
    assert!(after.entries.is_empty());
    Ok(())
}

#[tokio::test]
async fn n2_01_stream_first_connect_auto_pairs_and_hands_off_mtls_identity() -> Result<()> {
    let _stream_guard = lock_native_stream_test().await;
    // Part A: Verify first `ConnectMode::Stream` automatically invokes `auto_pair_capture`
    // when capture control credentials are configured and no local paired identity exists yet!
    let rig = Rig::with_host("127.0.0.1:0").await?;
    let pair_hits = Arc::new(AtomicUsize::new(0));
    let pair_hits_srv = pair_hits.clone();
    let pin_submitted = Arc::new(AtomicUsize::new(0));
    let pin_submitted_srv = pin_submitted.clone();
    let unpaired = Arc::new(AtomicUsize::new(0));
    let cleaned = unpaired.clone();
    let registered = pin_submitted.clone();
    let removed = unpaired.clone();

    let server_kp = moondrop_player::ClientKeyPair::generate_rsa2048_moondrop()
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let server_cert_pem = server_kp
        .cert_pem()
        .map_err(|e| anyhow::anyhow!("{e}"))?
        .to_owned();
    let (_, genuine_spki_id) =
        moondrop_player::ffi::compute_server_identity_from_cert(&server_cert_pem, None, 0)
            .map_err(|e| anyhow::anyhow!("compute spki id: {e}"))?;

    // Write genuine `cacert.pem` + `CaptureControlAuthFile` on Host B so `credentials_configured`
    // is `true` and `resolve_capture_server_id` returns the real SPKI `capture_server_id`.
    let b_creds_dir = rig.b.state.data_dir.join("capture").join("credentials");
    fs::create_dir_all(&b_creds_dir)?;
    fs::write(b_creds_dir.join("cacert.pem"), &server_cert_pem)?;
    let auth_path =
        moondrop_daemon::capture_ctrl::CaptureControlAuthFile::default_path(&rig.b.state.data_dir);
    fs::write(
        &auth_path,
        serde_json::to_vec(&moondrop_daemon::capture_ctrl::CaptureControlAuthFile {
            bearer_token: "e2e-n201-bearer".into(),
            server_cert_sha256: None,
            client_cert_pem: None,
            client_key_pem: None,
        })?,
    )?;

    let pair_listener = TcpListener::bind("127.0.0.1:0").await?;
    let pair_addr = pair_listener.local_addr()?;
    let mock_https_port = pair_addr.port().saturating_sub(5);
    let pair_api = Router::new()
        .route(
            "/serverinfo",
            get(move || async move {
                format!(
                    "<?xml version=\"1.0\" encoding=\"utf-8\"?><root status_code=\"200\"><hostname>MoonDropHost</hostname><appversion>7.1.431.-1</appversion><GfeVersion>3.23.0.74</GfeVersion><uniqueid>mock-capture-uid-1</uniqueid><HttpsPort>{mock_https_port}</HttpsPort><PairStatus>0</PairStatus><ServerCodecModeSupport>8323329</ServerCodecModeSupport><state>CAPTURE_SERVER_FREE</state><currentgame>0</currentgame></root>"
                )
            }),
        )
        .route(
            "/pair",
            get(move || {
                let hits = pair_hits_srv.clone();
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    // Hold briefly so `on_pin_ready` dispatches `POST /p2p/v1/capture/auto-pair`,
                    // then return clean failure XML so auto_pair returns fast without needing full RSA mock.
                    tokio::time::sleep(Duration::from_millis(250)).await;
                    "<root status_code=\"200\"><paired>0</paired></root>"
                }
            }),
        )
        .route(
            "/api/pin",
            post(move |Json(body): Json<Value>| {
                let pins = pin_submitted_srv.clone();
                async move {
                    assert!(body["pin"]
                        .as_str()
                        .is_some_and(|p| p.len() == 4 && p.bytes().all(|b| b.is_ascii_digit())));
                    pins.fetch_add(1, Ordering::SeqCst);
                    Json(json!({"status": true}))
                }
            }),
        )
        .route("/api/config/encoder",post(||async {Json(json!({"status":true}))}))
        .route("/api/config/fec",post(||async {Json(json!({"status":true}))}))
        .route("/api/config",get(||async {Json(json!({"encoder_profile":"ultra_sharp","fec_percentage":10}))}))
        .route(
            "/api/clients/list",
            get(move || {let registered=registered.clone();async move {
                if registered.load(Ordering::SeqCst)<=removed.load(Ordering::SeqCst) {return Json(json!([]));}
                Json(json!({"named_certs": [{"uuid": "u-1", "name": "Client A"}]}))
            }}),
        )
        .route(
            "/api/clients/update",
            post(|| async { Json(json!({"status": true})) }),
        )
        .route(
            "/api/apps",
            get(|| async {
                Json(json!({
                    "status": true,
                    "apps": [{"id": 4242, "name": "Desktop"}],
                    "current_app": "",
                    "current_app_id": 0,
                    "running": false,
                    "paused": false,
                    "session_state": "idle",
                    "active_sessions": 0
                }))
            }),
        );
    let pair_api = pair_api.route(
        "/api/clients/unpair",
        post(move |Json(body): Json<Value>| {
            let cleaned = cleaned.clone();
            async move {
                assert_eq!(body, json!({"uuid":"u-1"}));
                cleaned.fetch_add(1, Ordering::SeqCst);
                Json(json!({"status":true}))
            }
        }),
    );
    let pair_srv = tokio::spawn(async move { axum::serve(pair_listener, pair_api).await.unwrap() });

    let mut b_cfg = rig.b.state.config();
    b_cfg.capture.web_url = format!("http://{pair_addr}");
    b_cfg.capture.nvhttp_port = pair_addr.port();
    ipc(&rig.http, &rig.b.state, Method::PUT, "settings")
        .json(&b_cfg)
        .send()
        .await?
        .error_for_status()?;
    rig.b.state.heartbeat().await?;
    rig.a.state.heartbeat().await?;

    // First `ConnectMode::Stream` without a local paired identity MUST automatically invoke
    // `auto_pair_capture` (hitting `/pair` AND submitting the 4-digit PIN to Host B `/api/pin`)!
    let auto_pair_resp = rig
        .local(Method::POST, &format!("devices/{}/connect", rig.id))
        .json(&ConnectDeviceRequest {
            mode: ConnectMode::Stream,
            force_takeover: false,
            app_name: None,
            app_id: None,
        })
        .send()
        .await?;
    let auto_pair_status = auto_pair_resp.status();
    let auto_pair_body = auto_pair_resp.text().await?;
    assert!(
        pair_hits.load(Ordering::SeqCst) >= 1,
        "N2-01: ConnectMode::Stream must automatically invoke auto_pair_capture on first connect (status={auto_pair_status}, body={auto_pair_body})"
    );
    assert!(
        pin_submitted.load(Ordering::SeqCst) >= 1,
        "N2-01: auto_pair_capture must deliver 4-digit PIN via /p2p/v1/capture/auto-pair (status={auto_pair_status}, body={auto_pair_body})"
    );

    assert_eq!(unpaired.load(Ordering::SeqCst), 1);
    assert!(rig.b.state.snapshot().capture_bindings.is_empty());
    assert!(rig.a.state.snapshot().remote_capture_uuids.is_empty());
    assert!(!rig
        .a
        .state
        .data_dir
        .join("player/pairs")
        .join(format!("{}.json", rig.id))
        .is_file());
    rig.remote(Method::POST, "capture/auto-pair")
        .await?
        .json(&CaptureAutoPairRequest {
            client_device_id: rig.a.state.snapshot().device_id.unwrap(),
            pin: "0123".into(),
            client_name: "Client A".into(),
        })
        .send()
        .await?
        .error_for_status()?;
    // Part B: Persist a genuine DPAPI-protected PairedIdentity (as auto_pair_capture writes on
    // completion) and verify `GET /v1/stream/plan` hands off the decrypted mTLS identity cleanly
    // with `Cache-Control: no-store`, zero private-key Debug leakage, and immediate post-claim wipe!
    let client_kp = moondrop_player::ClientKeyPair::generate_rsa2048_moondrop()
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let expected_client_cert = client_kp
        .cert_pem()
        .map_err(|e| anyhow::anyhow!("{e}"))?
        .to_owned();
    let expected_client_key = client_kp
        .key_pem()
        .map_err(|e| anyhow::anyhow!("{e}"))?
        .to_owned();
    let expected_unique_id = "0123456789abcdef".to_owned();
    let paired = moondrop_player::PairedIdentity {
        client: moondrop_player::ClientIdentity {
            cert_pem: expected_client_cert.clone(),
            key_pem: expected_client_key.clone(),
            unique_id: expected_unique_id.clone(),
        },
        server_id: genuine_spki_id.clone(),
        server_trust: moondrop_player::ffi::ServerIdentityTrust::SelfSignedSpki,
        server_cert_pem: Some(server_cert_pem.clone()),
    };
    moondrop_daemon::launcher::save_paired_identity_for_device(
        &rig.a.state.data_dir,
        &rig.id,
        &paired,
    )?;

    let connected = rig
        .local(Method::POST, &format!("devices/{}/connect", rig.id))
        .json(&ConnectDeviceRequest {
            mode: ConnectMode::Stream,
            force_takeover: false,
            app_name: None,
            app_id: None,
        })
        .send()
        .await?
        .error_for_status()?
        .json::<ConnectDeviceResponse>()
        .await?;
    assert!(connected.launched);

    let plan_resp = rig
        .local(Method::GET, "stream/plan")
        .send()
        .await?
        .error_for_status()?;
    assert_eq!(
        plan_resp
            .headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let plan: StreamPlanDto = plan_resp.json().await?;
    assert_eq!(plan.expected_server_id, genuine_spki_id);
    assert_ne!(plan.expected_server_id, rig.b.state.fingerprint());
    assert_eq!(
        plan.client_cert_pem.as_deref(),
        Some(expected_client_cert.as_str())
    );
    assert_eq!(
        plan.client_key_pem.as_deref(),
        Some(expected_client_key.as_str())
    );
    assert_eq!(
        plan.client_unique_id.as_deref(),
        Some(expected_unique_id.as_str())
    );
    assert_eq!(
        plan.server_cert_pem.as_deref(),
        Some(server_cert_pem.as_str())
    );
    assert!(
        !format!("{plan:?}").contains("PRIVATE KEY"),
        "StreamPlanDto Debug must redact client_key_pem"
    );
    assert!(
        rig.a
            .state
            .native_player
            .peek_stream_plan()
            .and_then(|p| p.client_key_pem.clone())
            .is_none(),
        "NativePlayerHost must wipe stored client_key_pem immediately after one-time claim"
    );
    assert_eq!(
        rig.local(Method::GET, "stream/plan").send().await?.status(),
        StatusCode::NOT_FOUND
    );

    pair_srv.abort();
    rig.a.shutdown().await;
    rig.b.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn logout_expires_bearer_and_open_sse() -> Result<()> {
    let rig = Rig::new().await?;
    let old = rig.local(Method::GET, "status");
    let mut sse = rig
        .local(Method::GET, "events")
        .send()
        .await?
        .error_for_status()?;
    rig.local(Method::POST, "auth/logout")
        .send()
        .await?
        .error_for_status()?;
    assert_eq!(old.send().await?.status(), StatusCode::UNAUTHORIZED);
    rig.local(Method::GET, "status")
        .send()
        .await?
        .error_for_status()?;
    timeout(Duration::from_secs(2), async {
        while let Ok(Some(_)) = sse.chunk().await {}
    })
    .await?;
    Ok(())
}

#[cfg(windows)]
#[tokio::test]
async fn verified_drop_ipc_rejects_swapped_directory_before_enqueue() -> Result<()> {
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::{
        Foundation::HANDLE,
        Storage::FileSystem::{GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION},
    };
    let rig = Rig::new().await?;
    let root = rig.a.state.data_dir.join("verified");
    fs::create_dir(&root)?;
    let file = root.join("entry.txt");
    fs::write(&file, b"file")?;
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    {
        let opened = fs::File::open(&file)?;
        // SAFETY: opened owns this handle and info is a valid output buffer.
        unsafe {
            GetFileInformationByHandle(HANDLE(opened.as_raw_handle()), &mut info)?;
        }
    }
    let req = DropRequest {
        paths: vec![root.display().to_string()],
        verified_files: vec![VerifiedDropFileDto {
            path: file.display().to_string(),
            volume_serial: info.dwVolumeSerialNumber,
            file_index_high: info.nFileIndexHigh,
            file_index_low: info.nFileIndexLow,
            size: 4,
        }],
        drop_id: Some("verified-dir".into()),
        active_host_hint: None,
        target_device_id: Some(rig.id.clone()),
    };
    let original = rig.a.state.data_dir.join("original");
    fs::rename(&file, &original)?;
    fs::write(&file, b"swap")?;
    let send = || rig.local(Method::POST, "drop").json(&req).send();
    assert_eq!(send().await?.status(), StatusCode::BAD_REQUEST);
    assert!(rig.a.state.transfers.records().is_empty());
    fs::remove_file(&file)?;
    fs::rename(original, &file)?;
    let accepted = send()
        .await?
        .error_for_status()?
        .json::<DropAcceptedResponse>()
        .await?;
    rig.wait(&accepted.transfer_ids[0], TransferStatus::Completed)
        .await?;
    assert_eq!(
        fs::read(
            std::path::Path::new(&rig.b.state.config().target_dir).join("verified/entry.txt")
        )?,
        b"file"
    );
    Ok(())
}

#[tokio::test]
async fn failed_registration_preserves_tls_proof_and_old_pins_after_restart() -> Result<()> {
    let mut rig = Rig::new().await?;
    let host = &rig.b.state;
    let fp = host.fingerprint();
    let proof = host.proof_pubkey_b64();
    let cfg = host.config();
    let key = fs::read(host.data_dir.join("tls/key.pem"))?;
    rig.coord.abort();
    let _ = (&mut rig.coord).await;
    assert!(host.rotate_tls_identity().await.is_err());
    assert_eq!(fp, host.fingerprint());
    assert_eq!(key, fs::read(host.data_dir.join("tls/key.pem"))?);
    rig.remote(Method::GET, "ping")
        .await?
        .send()
        .await?
        .error_for_status()?;
    rig.b.shutdown().await;
    rig.b = Daemon::start(cfg, CHUNK).await?;
    assert_eq!(rig.b.state.fingerprint(), fp);
    assert_eq!(rig.b.state.proof_pubkey_b64(), proof);
    Ok(())
}
#[tokio::test]
async fn scoped_replay_clipboard_and_unpair_policy_over_pinned_http() -> Result<()> {
    let rig = Rig::new().await?;
    let host = &rig.b.state;
    let token = rig
        .a
        .state
        .scoped_ticket(&rig.id, Capability::CaptureLaunch)
        .await?
        .ticket;
    let peer = pinned_client(&rig.peer())?;
    let url = |path: &str| format!("https://{}/p2p/v1/{path}", host.bind);
    assert_eq!(
        peer.post(url("capture/unpair"))
            .bearer_auth(&token)
            .json(&json!({}))
            .send()
            .await?
            .status(),
        StatusCode::UNAUTHORIZED
    );
    peer.get(url("capture/apps"))
        .bearer_auth(&token)
        .send()
        .await?
        .error_for_status()?;
    assert_eq!(
        peer.get(url("capture/apps"))
            .bearer_auth(&token)
            .send()
            .await?
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert!(rig
        .a
        .state
        .scoped_ticket(&rig.id, Capability::ClipboardRead)
        .await
        .is_err());
    let stale = rig
        .a
        .state
        .scoped_ticket(&rig.id, Capability::CaptureLaunch)
        .await?;
    ipc(&rig.http, host, Method::PUT, "settings/clipboard")
        .json(&json!({"allow_clipboard_read":false,"allow_clipboard_write":true}))
        .send()
        .await?
        .error_for_status()?;
    host.heartbeat().await?;
    assert_eq!(
        peer.get(url("capture/apps"))
            .bearer_auth(&stale.ticket)
            .send()
            .await?
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert!(rig
        .a
        .state
        .scoped_ticket(&rig.id, Capability::ClipboardRead)
        .await
        .is_err());
    rig.a
        .state
        .scoped_ticket(&rig.id, Capability::ClipboardWrite)
        .await?;
    let pair = rig
        .a
        .state
        .scoped_ticket(&rig.id, Capability::CapturePair)
        .await?;
    host.settings(DaemonConfig {
        allow_control: false,
        ..host.config()
    })
    .await?;
    assert_eq!(
        peer.post(url("capture/unpair"))
            .bearer_auth(&pair.ticket)
            .json(&json!({"client_uuid":"123","client_name":"test"}))
            .send()
            .await?
            .status(),
        StatusCode::FORBIDDEN
    );
    assert!(rig.capture.unpaired.lock().unwrap().is_empty());
    Ok(())
}
#[tokio::test]
async fn stale_release_cannot_close_takeover_and_policy_revokes_live_lease() -> Result<()> {
    let rig = Rig::new().await?;
    rig.bind_capture().await?;
    let body =
        json!({"requester_device_id":rig.a.state.snapshot().device_id,"requester_name":"Client A"});
    let claim = rig
        .remote(Method::POST, "capture/claim")
        .await?
        .json(&body)
        .send()
        .await?
        .error_for_status()?;
    let stale = json!({"session_id":claim.headers()["x-lease-session"].to_str()?,"auth_generation":claim.headers()["x-lease-generation"].to_str()?,"action":"release"});
    let takeover = rig
        .remote(Method::POST, "capture/takeover")
        .await?
        .json(&body)
        .send()
        .await?
        .error_for_status()?;
    assert_ne!(
        claim.headers()["x-lease-generation"],
        takeover.headers()["x-lease-generation"]
    );
    assert_eq!(
        rig.remote(Method::POST, "capture/lease")
            .await?
            .json(&stale)
            .send()
            .await?
            .status(),
        StatusCode::CONFLICT
    );
    assert_eq!(rig.capture.closed.load(Ordering::SeqCst), 1);
    let host = &rig.b.state;
    host.settings(DaemonConfig {
        allow_control: false,
        ..host.config()
    })
    .await?;
    assert_eq!(rig.capture.closed.load(Ordering::SeqCst), 2);
    assert!(!host.data_dir.join("capture-lease.json").exists());
    Ok(())
}

#[tokio::test]
async fn account_logout_and_peer_revoke_close_the_bound_capture() -> Result<()> {
    for logout in [true, false] {
        let rig = Rig::new().await?;
        rig.bind_capture().await?;
        let source = rig.a.state.snapshot().device_id.unwrap();
        rig.remote(Method::POST, "capture/claim")
            .await?
            .json(&json!({"requester_device_id":source}))
            .send()
            .await?
            .error_for_status()?;
        if logout {
            rig.b.state.logout().await?;
        } else {
            rig.b.state.revoke(&source).await?;
        }
        assert_eq!(rig.capture.closed.load(Ordering::SeqCst), 1);
        assert!(!rig.b.state.data_dir.join("capture-lease.json").exists());
    }
    Ok(())
}

#[tokio::test]
async fn wan_stable_falls_back_to_balanced_when_capture_host_rejects_wan_stable() -> Result<()> {
    let _stream_guard = lock_native_stream_test().await;
    let rig = Rig::new().await?;
    let profiles_seen: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let profiles_srv = profiles_seen.clone();
    let current_profile: Arc<Mutex<String>> = Arc::new(Mutex::new("ultra_sharp".into()));
    let current_set = current_profile.clone();
    let current_get = current_profile.clone();

    let server_kp = moondrop_player::ClientKeyPair::generate_rsa2048_moondrop()
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let server_cert_pem = server_kp
        .cert_pem()
        .map_err(|e| anyhow::anyhow!("{e}"))?
        .to_owned();
    let (_, genuine_spki_id) =
        moondrop_player::ffi::compute_server_identity_from_cert(&server_cert_pem, None, 0)
            .map_err(|e| anyhow::anyhow!("compute spki id: {e}"))?;
    let b_creds_dir = rig.b.state.data_dir.join("capture").join("credentials");
    fs::create_dir_all(&b_creds_dir)?;
    fs::write(b_creds_dir.join("cacert.pem"), &server_cert_pem)?;

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let pin_registered = Arc::new(AtomicBool::new(false));
    let pin_set = pin_registered.clone();
    let pin_check = pin_registered.clone();
    let api = Router::new()
        .route(
            "/serverinfo",
            get(|| async {
                "<root><uniqueid>legacy-cap-1</uniqueid><state>CAPTURE_SERVER_FREE</state><currentgame>0</currentgame></root>"
            }),
        )
        .route(
            "/api/apps",
            get(|| async {
                Json(json!({
                    "status": true,
                    "apps": [{"id": 1, "name": "Desktop"}],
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
            "/api/apps/close",
            post(|| async { Json(json!({"status": true})) }),
        )
        .route(
            "/api/pin",
            post(move || {
                let pin_set = pin_set.clone();
                async move {
                    pin_set.store(true, Ordering::SeqCst);
                    Json(json!({"status": true}))
                }
            }),
        )
        .route(
            "/api/clients/update",
            post(|| async { Json(json!({"status": true})) }),
        )
        .route(
            "/api/clients/list",
            get(move || {
                let pin_check = pin_check.clone();
                async move {
                    if !pin_check.load(Ordering::SeqCst) {
                        return Json(json!({"named_certs": []}));
                    }
                    Json(json!({"named_certs": [{"uuid": "u-fallback", "name": "Client A"}]}))
                }
            }),
        )
        .route(
            "/api/config/encoder",
            post(move |Json(body): Json<Value>| {
                let seen = profiles_srv.clone();
                let cur = current_set.clone();
                async move {
                    let profile = body["profile"].as_str().unwrap_or_default().to_owned();
                    seen.lock().unwrap().push(profile.clone());
                    if profile == "wan_stable" {
                        return (StatusCode::BAD_REQUEST, Json(json!({"status": false})));
                    }
                    *cur.lock().unwrap() = profile.clone();
                    (
                        StatusCode::OK,
                        Json(json!({"status": true, "encoder_profile": profile})),
                    )
                }
            }),
        )
        .route(
            "/api/config/fec",
            post(|| async { (StatusCode::NOT_FOUND, Json(json!({"status": false}))) }),
        )
        .route(
            "/api/config",
            get(move || {
                let cur = current_get.clone();
                async move {
                    let profile = cur.lock().unwrap().clone();
                    Json(json!({
                        "status": true,
                        "encoder_profile": profile,
                        "fec_percentage": 20,
                        "virtual_display_driver_ready": false
                    }))
                }
            }),
        );
    let srv = tokio::spawn(async move { axum::serve(listener, api).await.unwrap() });

    let mut b_cfg = rig.b.state.config();
    b_cfg.capture.web_url = format!("http://{addr}");
    b_cfg.capture.nvhttp_port = addr.port();
    ipc(&rig.http, &rig.b.state, Method::PUT, "settings")
        .json(&b_cfg)
        .send()
        .await?
        .error_for_status()?;
    rig.b.state.heartbeat().await?;
    rig.a.state.heartbeat().await?;
    rig.remote(Method::POST, "capture/auto-pair")
        .await?
        .json(&CaptureAutoPairRequest {
            client_device_id: rig.a.state.snapshot().device_id.unwrap(),
            pin: "0123".into(),
            client_name: "Client A".into(),
        })
        .send()
        .await?
        .error_for_status()?;
    let client_kp = moondrop_player::ClientKeyPair::generate_rsa2048_moondrop()
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    moondrop_daemon::launcher::save_paired_identity_for_device(
        &rig.a.state.data_dir,
        &rig.id,
        &moondrop_player::PairedIdentity {
            client: moondrop_player::ClientIdentity {
                cert_pem: client_kp
                    .cert_pem()
                    .map_err(|e| anyhow::anyhow!("{e}"))?
                    .into(),
                key_pem: client_kp
                    .key_pem()
                    .map_err(|e| anyhow::anyhow!("{e}"))?
                    .into(),
                unique_id: "fallback-client".into(),
            },
            server_id: genuine_spki_id,
            server_trust: moondrop_player::ffi::ServerIdentityTrust::SelfSignedSpki,
            server_cert_pem: Some(server_cert_pem),
        },
    )?;

    // Rig::new() uses IPv6 `[::1]` (non-LAN), so UltraSharp maps to WanStable; host returns 400
    // on wan_stable and 404 on /api/config/fec -> client must fall back cleanly to Balanced!
    let connected = rig
        .local(Method::POST, &format!("devices/{}/connect", rig.id))
        .json(&ConnectDeviceRequest {
            mode: ConnectMode::Stream,
            force_takeover: false,
            app_name: None,
            app_id: None,
        })
        .send()
        .await?
        .error_for_status()?
        .json::<ConnectDeviceResponse>()
        .await?;
    assert!(connected.launched);
    assert_eq!(
        *profiles_seen.lock().unwrap(),
        vec!["wan_stable".to_owned(), "balanced".to_owned()]
    );
    let plan: StreamPlanDto = rig
        .local(Method::GET, "stream/plan")
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    assert_eq!(
        plan.applied_encoder_profile,
        Some(moondrop_core::config::EncoderProfile::Balanced)
    );
    assert_eq!(plan.applied_fec_percentage, None);
    srv.abort();
    Ok(())
}
