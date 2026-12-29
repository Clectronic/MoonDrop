//! End-to-end v1 API tests use actual sockets and temporary SQLite databases.
use anyhow::Result;
use base64::{engine::general_purpose::STANDARD, Engine};
use ed25519_dalek::VerifyingKey;
use moondrop_coord::{build_app, now, routes::serve_on, sync_once, AppState};
use moondrop_core::{
    config::{CoordConfig, CoordRole, RelayNodeConfig},
    crypto::{
        build_pinned_client_tls_config, load_or_generate_cert, verify_capability_ticket,
        verify_terminal_ticket, verify_transfer_ticket_ed25519, TERMINAL_TICKET_DOMAIN,
        TERMINAL_TICKET_MAX_TTL_SECS, TERMINAL_TICKET_PURPOSE,
    },
    protocol::*,
};
use reqwest::{Client, RequestBuilder, StatusCode};
use serde_json::json;
use std::{sync::Arc, time::Duration};
use tokio::{net::TcpListener, task::JoinHandle};

struct Server {
    state: Arc<AppState>,
    base: String,
    client: Client,
    task: JoinHandle<()>,
}

impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn config() -> CoordConfig {
    let relay = |name: &str, region: &str, priority| RelayNodeConfig {
        name: name.to_owned(),
        region: region.to_owned(),
        priority,
        url: format!("tcp://{region}.example.com:11010"),
    };
    CoordConfig {
        listen_addr: "127.0.0.1:0".into(),
        db_path: ":memory:".into(),
        mesh_relays: vec![
            relay("Overseas Backup", "Overseas", 2),
            relay("Domestic Primary", "Domestic", 1),
        ],
        ..Default::default()
    }
}

impl Server {
    async fn start(cfg: CoordConfig) -> Result<Self> {
        let state = Arc::new(AppState::new(cfg)?);
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let base = format!("http://{}", listener.local_addr()?);
        let app = build_app(state.clone()).await;
        let task = tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await
            .unwrap()
        });
        let client = Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(20))
            .build()?;
        Ok(Self {
            state,
            base,
            client,
            task,
        })
    }

    fn url(&self, path: &str) -> String {
        format!("{}/api/v1/{path}", self.base)
    }

    fn register(&self, user: &str, code: &str) -> RequestBuilder {
        self.client
            .post(self.url("auth/register"))
            .json(&RegisterRequest {
                username: user.into(),
                password: "test password".into(),
                invite_code: code.into(),
            })
    }

    fn login(&self, name: &str, password: &str) -> RequestBuilder {
        self.client
            .post(self.url("auth/login"))
            .json(&LoginRequest {
                username: name.into(),
                password: password.into(),
            })
    }

    fn refresh(&self, token: &str) -> RequestBuilder {
        self.client
            .post(self.url("auth/refresh"))
            .json(&RefreshRequest {
                refresh_token: token.into(),
            })
    }

    async fn new_user(&self, user: &str) -> Result<AuthResponse> {
        let code = self.state.create_invite(1, None).await?;
        Ok(self
            .register(user, &code)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?)
    }

    fn enroll(&self, jwt: &str, name: &str, id: Option<&str>) -> RequestBuilder {
        self.client
            .post(self.url("devices/register"))
            .bearer_auth(jwt)
            .json(&DeviceRegisterRequest {
                proof_pubkey_b64: None,
                capabilities: None,
                name: name.into(),
                device_id: id.map(str::to_owned),
                os: "Windows".into(),
                cert_sha256: "ab".repeat(32),
                transfer_port: 29876,
                allow_control: true,
                allow_file_drop: true,
                wol_enabled: false,
            })
    }

    async fn add(&self, user: &AuthResponse, name: &str) -> Result<DeviceRegisterResponse> {
        Ok(self
            .enroll(&user.access_token, name, None)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?)
    }

    fn heartbeat(&self, token: &str, id: &str, enabled: bool) -> RequestBuilder {
        self.client
            .post(self.url(&format!("devices/{id}/heartbeat")))
            .bearer_auth(token)
            .json(&DeviceHeartbeatRequest {
                proof_pubkey_b64: None,
                capabilities: None,
                ipv6_addrs: vec!["2001:db8::1".into()],
                lan_addrs: vec!["192.168.1.5".into()],
                mac_addrs: vec!["aa:bb:cc:dd:ee:ff".into()],
                mesh_ip: Some("10.126.1.1".into()),
                transfer_port: 30001,
                session_state: SessionState::PreLogin,
                capture_online: true,
                capture_port: 47989,
                capture_busy: true,
                active_controller_device_id: Some("controller".into()),
                active_controller_name: Some("Laptop".into()),
                terminal_ready: true,
                allow_control: enabled,
                allow_file_drop: false,
                wol_enabled: true,
            })
    }

    fn ticket(&self, token: &str, target: &str) -> RequestBuilder {
        self.client
            .post(self.url("tickets/transfer"))
            .bearer_auth(token)
            .json(&TransferTicketRequest {
                scopes: vec![],
                target_device_id: target.into(),
            })
    }

    fn scoped(&self, token: &str, target: &str, scopes: &[Capability]) -> RequestBuilder {
        self.client
            .post(self.url("tickets/capability"))
            .bearer_auth(token)
            .json(&CapabilityTicketRequest {
                target_device_id: target.into(),
                scopes: scopes.to_vec(),
            })
    }

    fn terminal_ticket(&self, token: &str, target: &str) -> RequestBuilder {
        self.client
            .post(self.url("terminal/ticket"))
            .bearer_auth(token)
            .json(&TerminalTicketRequest {
                target_device_id: target.into(),
            })
    }

    fn revoke(&self, token: &str, device: &str) -> RequestBuilder {
        self.client
            .delete(self.url(&format!("devices/{device}")))
            .bearer_auth(token)
    }

    async fn list_response(&self, token: &str) -> Result<DeviceListResponse> {
        Ok(self
            .client
            .get(self.url("devices"))
            .bearer_auth(token)
            .send()
            .await?
            .error_for_status()?
            .json::<DeviceListResponse>()
            .await?)
    }

    async fn list(&self, token: &str) -> Result<Vec<DeviceSummary>> {
        Ok(self.list_response(token).await?.devices)
    }
}

#[tokio::test]
async fn private_invite_is_required_and_consumed_exactly_once() -> Result<()> {
    let server = Server::start(config()).await?;
    let missing = server
        .client
        .post(server.url("auth/register"))
        .json(&json!({"username":"test","password":"pw"}));
    assert_eq!(missing.send().await?.status(), StatusCode::FORBIDDEN);
    let expired = server.state.create_invite(1, Some(now() - 1)).await?;
    for code in ["", "invalid", &expired] {
        assert_eq!(
            server.register("test", code).send().await?.status(),
            StatusCode::FORBIDDEN
        );
    }
    let invite = server.state.create_invite(1, Some(now() + 600)).await?;
    let (a, b) = tokio::join!(
        server.register("one", &invite).send(),
        server.register("two", &invite).send()
    );
    let statuses = [a?.status(), b?.status()];
    assert!(statuses.contains(&StatusCode::OK));
    assert!(statuses.contains(&StatusCode::FORBIDDEN));
    assert_eq!(
        server.register("extra", &invite).send().await?.status(),
        StatusCode::FORBIDDEN
    );
    let winner = if statuses[0].is_success() {
        "one"
    } else {
        "two"
    };
    let second = server.state.create_invite(1, None).await?;
    assert_eq!(
        server.register(winner, &second).send().await?.status(),
        StatusCode::CONFLICT
    );
    // A rolled-back duplicate registration must not consume the last use.
    server
        .register("extra", &second)
        .send()
        .await?
        .error_for_status()?;
    Ok(())
}

#[tokio::test]
async fn login_rotating_refresh_and_device_heartbeat_are_account_scoped() -> Result<()> {
    let server = Server::start(config()).await?;
    let initial = server.new_user("alice").await?;
    assert_eq!(
        server.login("alice", "bad").send().await?.status(),
        StatusCode::UNAUTHORIZED
    );
    let login: AuthResponse = server
        .login("alice", "test password")
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    assert_eq!(login.user.id, initial.user.id);
    assert_eq!(
        login.mesh_config.account_shared_secret,
        initial.mesh_config.account_shared_secret
    );
    assert!(login.mesh_config.assigned_ipv4.is_none());
    let rotated: AuthResponse = server
        .refresh(&login.refresh_token)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    assert_ne!(rotated.refresh_token, login.refresh_token);
    assert_eq!(
        server.refresh(&login.refresh_token).send().await?.status(),
        StatusCode::UNAUTHORIZED
    );

    let a = server.add(&login, "A").await?;
    let b = server.add(&rotated, "B").await?;
    assert_eq!(
        a.mesh_config.assigned_ipv4.as_deref(),
        Some("10.126.1.1/24")
    );
    assert_eq!(
        b.mesh_config.assigned_ipv4.as_deref(),
        Some("10.126.1.2/24")
    );
    assert_eq!(a.mesh_config.network_name, b.mesh_config.network_name);
    assert_eq!(a.mesh_config.network_secret, b.mesh_config.network_secret);
    assert_eq!(a.mesh_config.relays[0].name, "Domestic Primary");
    assert_eq!(a.mesh_config.relays[1].name, "Overseas Backup");
    for wrong in [&b.device_token, &login.access_token] {
        assert_eq!(
            server
                .heartbeat(wrong, &a.device_id, true)
                .send()
                .await?
                .status(),
            StatusCode::UNAUTHORIZED
        );
    }
    server
        .heartbeat(&a.device_token, &a.device_id, true)
        .send()
        .await?
        .error_for_status()?;
    let list = server.list(&b.device_token).await?;
    assert_eq!(list.len(), 2);
    let info = list.iter().find(|d| d.device_id == a.device_id).unwrap();
    assert_eq!(info.mesh_ipv4, "10.126.1.1/24");
    assert_eq!(info.mesh_ip.as_deref(), Some("10.126.1.1"));
    assert!(
        info.online
            && info.capture_online
            && info.capture_busy
            && info.terminal_ready
            && info.wol_enabled
    );
    assert_eq!(info.mac_addrs, ["aa:bb:cc:dd:ee:ff"]);
    assert_eq!(info.lan_addrs, ["192.168.1.5"]);
    assert_eq!(info.ipv6_addrs, ["2001:db8::1"]);
    assert_eq!(info.session_state, SessionState::PreLogin);
    assert_eq!(info.active_controller_name.as_deref(), Some("Laptop"));
    assert_eq!(
        info.active_controller_device_id.as_deref(),
        Some("controller")
    );
    assert_eq!(info.transfer_port, 30001);
    assert!(!info.allow_file_drop && info.allow_control);
    assert_eq!(server.list(&login.access_token).await?.len(), 2);
    assert!(server.list(&login.refresh_token).await.is_err());
    let other = server.new_user("bob").await?;
    assert!(server.list(&other.access_token).await?.is_empty());
    let c = server.add(&other, "C").await?;
    assert_eq!(
        c.mesh_config.assigned_ipv4.as_deref(),
        Some("10.126.2.1/24")
    );
    assert_ne!(
        c.mesh_config.account_shared_secret,
        a.mesh_config.account_shared_secret
    );
    assert_eq!(
        server
            .ticket(&a.device_token, &c.device_id)
            .send()
            .await?
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        server
            .enroll(&other.access_token, "stolen", Some(&a.device_id))
            .send()
            .await?
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        server
            .revoke(&other.access_token, &a.device_id)
            .send()
            .await?
            .status(),
        StatusCode::NOT_FOUND
    );
    Ok(())
}

async fn verify_ticket(
    server: &Server,
    user: &AuthResponse,
    a: &DeviceRegisterResponse,
    b: &DeviceRegisterResponse,
) -> Result<()> {
    let response: TransferTicketResponse = server
        .ticket(&a.device_token, &b.device_id)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let key = VerifyingKey::from_bytes(
        &STANDARD
            .decode(&a.ticket_verify_public_key_b64)?
            .try_into()
            .unwrap(),
    )?;
    let claims =
        verify_transfer_ticket_ed25519(&key, &response.ticket, &user.user.id, &b.device_id, now())?;
    assert_eq!(claims.source_device_id, a.device_id);
    assert_eq!(claims.exp, response.expires_at);
    assert!((590..=600).contains(&(claims.exp - now())));
    Ok(())
}

#[tokio::test]
async fn offline_ticket_verification_permissions_rotation_and_revocation() -> Result<()> {
    let server = Server::start(config()).await?;
    let user = server.new_user("owner").await?;
    let a = server.add(&user, "A").await?;
    let b = server.add(&user, "B").await?;
    verify_ticket(&server, &user, &a, &b).await?;
    server
        .heartbeat(&b.device_token, &b.device_id, false)
        .send()
        .await?
        .error_for_status()?;
    assert_eq!(
        server
            .ticket(&a.device_token, &b.device_id)
            .send()
            .await?
            .status(),
        StatusCode::FORBIDDEN
    );
    server
        .heartbeat(&b.device_token, &b.device_id, true)
        .send()
        .await?
        .error_for_status()?;
    verify_ticket(&server, &user, &a, &b).await?;
    assert_eq!(
        server
            .revoke(&a.device_token, &b.device_id)
            .send()
            .await?
            .status(),
        StatusCode::UNAUTHORIZED
    );
    server
        .revoke(&user.access_token, &b.device_id)
        .send()
        .await?
        .error_for_status()?;
    assert_eq!(
        server
            .heartbeat(&b.device_token, &b.device_id, true)
            .send()
            .await?
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        server
            .ticket(&b.device_token, &a.device_id)
            .send()
            .await?
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        server
            .ticket(&a.device_token, &b.device_id)
            .send()
            .await?
            .status(),
        StatusCode::FORBIDDEN
    );
    assert!(server.list(&b.device_token).await.is_err());
    assert_eq!(server.list(&a.device_token).await?.len(), 1);
    let again: DeviceRegisterResponse = server
        .enroll(&user.access_token, "B2", Some(&b.device_id))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    assert_eq!(again.mesh_config.assigned_ipv4, b.mesh_config.assigned_ipv4);
    assert_ne!(again.device_token, b.device_token);
    assert!(server.list(&b.device_token).await.is_err());
    assert_eq!(server.list(&again.device_token).await?.len(), 2);
    Ok(())
}

#[tokio::test]
async fn standby_rejects_writes_before_authentication_or_body_parsing() -> Result<()> {
    let standby = Server::start(CoordConfig {
        role: CoordRole::Standby,
        ..config()
    })
    .await?;
    for request in [
        standby.register("owner", "invalid"),
        standby.client.post(standby.url("devices/register")),
        standby.client.delete(standby.url("devices/test")),
        standby.client.post(standby.url("invites")),
    ] {
        let response = request.send().await?;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            response.json::<serde_json::Value>().await?,
            json!({"error":"standby coordinator is read-only"})
        );
    }
    assert!(standby.state.create_invite(1, None).await.is_err());
    assert!(standby
        .state
        .create_user("owner".into(), "pw".into())
        .await
        .is_err());
    standby
        .client
        .get(standby.url("health"))
        .send()
        .await?
        .error_for_status()?;
    Ok(())
}

#[tokio::test]
async fn http_snapshot_requires_explicit_opt_in_and_cannot_bypass_pinning() -> Result<()> {
    let primary = Server::start(config()).await?;
    let cfg = CoordConfig {
        role: CoordRole::Standby,
        primary_url: Some(primary.base.clone()),
        sync_secret: primary.state.config.sync_secret.clone(),
        ..config()
    };
    let err = sync_once(Arc::new(AppState::new(cfg.clone())?))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("requires HTTPS"));
    let insecure = CoordConfig {
        allow_insecure_http_sync: true,
        ..cfg
    };
    sync_once(Arc::new(AppState::new(insecure.clone())?)).await?;
    let pinned = CoordConfig {
        primary_cert_sha256: Some("00".repeat(32)),
        ..insecure
    };
    let err = sync_once(Arc::new(AppState::new(pinned)?))
        .await
        .unwrap_err();
    assert!(err
        .to_string()
        .contains("primary_cert_sha256 requires HTTPS"));
    Ok(())
}

fn sequence(path: &str) -> Result<u64> {
    let conn = rusqlite::Connection::open(path)?;
    let raw: String =
        conn.query_row("SELECT value FROM meta WHERE key='snapshot_seq'", [], |r| {
            r.get(0)
        })?;
    Ok(raw.parse()?)
}

#[tokio::test]
async fn older_signed_primary_cannot_roll_back_a_persisted_revocation() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let path = |name: &str| tmp.path().join(name).to_string_lossy().into_owned();
    let primary = Server::start(CoordConfig {
        db_path: path("primary.db"),
        ..config()
    })
    .await?;
    let db = &primary.state.config.db_path;
    assert_eq!(sequence(db)?, 0);
    let owner = primary.new_user("owner").await?;
    assert_eq!(sequence(db)?, 2); // Invite and registration are independent commits.
    let a = primary.add(&owner, "A").await?;
    let b = primary.add(&owner, "B").await?;
    assert_eq!(sequence(db)?, 4);
    primary
        .heartbeat(&a.device_token, &a.device_id, true)
        .send()
        .await?
        .error_for_status()?;
    assert_eq!(sequence(db)?, 5);

    // A real older copy has the same signing identity and can answer a fresh nonce.
    let old_path = path("previous.db");
    rusqlite::Connection::open(db)?.execute("VACUUM INTO ?1", [&old_path])?;
    let previous = Server::start(CoordConfig {
        db_path: old_path,
        ..primary.state.config.clone()
    })
    .await?;
    primary
        .revoke(&owner.access_token, &b.device_id)
        .send()
        .await?
        .error_for_status()?;
    assert_eq!(sequence(db)?, 6);
    assert_eq!(
        primary
            .revoke(&owner.access_token, &b.device_id)
            .send()
            .await?
            .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(sequence(db)?, 6);

    let mut replica = CoordConfig {
        db_path: path("standby.db"),
        role: CoordRole::Standby,
        primary_url: Some(primary.base.clone()),
        allow_insecure_http_sync: true,
        sync_secret: primary.state.config.sync_secret.clone(),
        ..config()
    };
    {
        let standby = AppState::new(replica.clone())?;
        sync_once(Arc::new(standby)).await?;
    }
    assert_eq!(sequence(&replica.db_path)?, 6);
    replica.primary_url = Some(previous.base.clone());
    let standby = Server::start(replica).await?;
    let failure = sync_once(standby.state.clone()).await.unwrap_err();
    assert!(failure.to_string().contains("stale snapshot_seq"));
    assert_eq!(sequence(&standby.state.config.db_path)?, 6);
    let list = standby.list_response(&a.device_token).await?;
    assert_eq!(list.revocation_gen, 1);
    assert_eq!(list.devices.len(), 1);
    assert!(standby.list(&b.device_token).await.is_err());
    assert_stale_tickets(&standby, &a, &b).await?;
    Ok(())
}

async fn assert_stale_tickets(
    server: &Server,
    a: &DeviceRegisterResponse,
    b: &DeviceRegisterResponse,
) -> Result<()> {
    for request in [
        server.ticket(&a.device_token, &b.device_id),
        server.terminal_ticket(&a.device_token, &b.device_id),
        server.scoped(&a.device_token, &b.device_id, &[Capability::Probe]),
    ] {
        let response = request.send().await?;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            response.json::<serde_json::Value>().await?,
            json!({"error":"standby snapshot is stale"})
        );
    }
    Ok(())
}

#[tokio::test]
async fn standby_tickets_require_recent_sync_and_equal_sequence_restores_service() -> Result<()> {
    let primary = Server::start(config()).await?;
    let user = primary.new_user("owner").await?;
    let a = primary.add(&user, "A").await?;
    let b = primary.add(&user, "B").await?;
    let standby = Server::start(CoordConfig {
        role: CoordRole::Standby,
        primary_url: Some(primary.base.clone()),
        allow_insecure_http_sync: true,
        sync_interval_secs: 1,
        sync_secret: primary.state.config.sync_secret.clone(),
        ..config()
    })
    .await?;
    assert_stale_tickets(&standby, &a, &b).await?;
    sync_once(standby.state.clone()).await?;
    standby
        .heartbeat(&b.device_token, &b.device_id, false)
        .send()
        .await?
        .error_for_status()?;
    let list = standby.list(&a.device_token).await?;
    let host = list.iter().find(|d| d.device_id == b.device_id).unwrap();
    assert!(host.capture_busy && host.allow_control && host.allow_file_drop);
    verify_ticket(&standby, &user, &a, &b).await?;
    standby
        .terminal_ticket(&a.device_token, &b.device_id)
        .send()
        .await?
        .error_for_status()?;
    tokio::time::sleep(Duration::from_millis(3100)).await;
    assert_stale_tickets(&standby, &a, &b).await?;
    standby
        .client
        .get(standby.url("health"))
        .send()
        .await?
        .error_for_status()?;
    sync_once(standby.state.clone()).await?;
    verify_ticket(&standby, &user, &a, &b).await?;
    Ok(())
}

#[tokio::test]
async fn live_standby_replicates_accounts_keys_devices_and_later_revocation() -> Result<()> {
    let primary = Server::start(config()).await?;
    let user = primary.new_user("alice").await?;
    let a = primary.add(&user, "A").await?;
    let b = primary.add(&user, "B").await?;
    primary
        .heartbeat(&a.device_token, &a.device_id, true)
        .send()
        .await?
        .error_for_status()?;
    for secret in [None, Some("wrong")] {
        let mut req = primary.client.get(primary.url("sync/snapshot"));
        if let Some(secret) = secret {
            req = req.header("X-Sync-Secret", secret);
        }
        assert_eq!(req.send().await?.status(), StatusCode::UNAUTHORIZED);
    }
    let standby = Server::start(CoordConfig {
        role: CoordRole::Standby,
        primary_url: Some(primary.base.clone()),
        allow_insecure_http_sync: true,
        sync_secret: primary.state.config.sync_secret.clone(),
        ..config()
    })
    .await?;
    sync_once(standby.state.clone()).await?;
    let login: AuthResponse = standby
        .login("alice", "test password")
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    assert_eq!(user.user.id, login.user.id);
    assert_eq!(
        user.ticket_verify_public_key_b64,
        login.ticket_verify_public_key_b64
    );
    assert_eq!(
        user.mesh_config.account_shared_secret,
        login.mesh_config.account_shared_secret
    );
    let list = standby.list(&login.access_token).await?;
    assert_eq!(list.len(), 2);
    assert!(list
        .iter()
        .any(|d| d.device_id == a.device_id && d.capture_busy && d.terminal_ready));
    verify_ticket(&standby, &login, &a, &b).await?;
    assert_eq!(
        standby.refresh(&user.refresh_token).send().await?.status(),
        StatusCode::UNAUTHORIZED
    );
    primary
        .revoke(&user.access_token, &b.device_id)
        .send()
        .await?
        .error_for_status()?;
    sync_once(standby.state.clone()).await?;
    assert_eq!(standby.list(&a.device_token).await?.len(), 1);
    assert!(standby.list(&b.device_token).await.is_err());
    standby
        .refresh(&login.refresh_token)
        .send()
        .await?
        .error_for_status()?;
    Ok(())
}

#[tokio::test]
async fn persisted_seed_survives_restart_and_builtin_https_serves_health() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let cert = tmp.path().join("cert.pem");
    let key = tmp.path().join("key.pem");
    let id = load_or_generate_cert(&cert, &key)?;
    let cfg = CoordConfig {
        db_path: tmp.path().join("coord.db").to_string_lossy().into(),
        tls_cert_path: Some(cert.to_string_lossy().into()),
        tls_key_path: Some(key.to_string_lossy().into()),
        ..config()
    };
    let original = Server::start(cfg.clone()).await?;
    let user = original.new_user("owner").await?;
    drop(original);
    let state = Arc::new(AppState::new(cfg)?);
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let base = format!("https://{}/api/v1", listener.local_addr()?);
    let task = tokio::spawn(serve_on(state, listener));
    let client = Client::builder()
        .no_proxy()
        .use_preconfigured_tls(build_pinned_client_tls_config([id.fingerprint_sha256])?)
        .timeout(Duration::from_secs(15))
        .build()?;
    let health: HealthResponse = client
        .get(format!("{base}/health"))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    assert_eq!(health.role, CoordRole::Primary);
    let login: AuthResponse = client
        .post(format!("{base}/auth/login"))
        .json(&json!({"username":"owner","password":"test password"}))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    assert_eq!(
        login.ticket_verify_public_key_b64,
        user.ticket_verify_public_key_b64
    );
    task.abort();
    let _ = task.await;
    Ok(())
}

#[tokio::test]
async fn standby_server_starts_and_repeats_sync_without_manual_trigger() -> Result<()> {
    use axum::{middleware, response::Response};
    let master = Arc::new(AppState::new(config())?);
    let master_listener = TcpListener::bind("127.0.0.1:0").await?;
    let backup = Arc::new(AppState::new(CoordConfig {
        role: CoordRole::Standby,
        primary_url: Some(format!("http://{}", master_listener.local_addr()?)),
        allow_insecure_http_sync: true,
        sync_interval_secs: 1,
        sync_secret: master.config.sync_secret.clone(),
        ..config()
    })?);
    let account = master
        .create_user("owner".into(), "test password".into())
        .await?;
    let (notify, mut requests) = tokio::sync::mpsc::unbounded_channel();
    let app = build_app(master)
        .await
        .layer(middleware::map_response(move |res: Response| {
            let notify = notify.clone();
            async move {
                let _ = notify.send(res.status());
                res
            }
        }));
    let primary = tokio::spawn(async move { axum::serve(master_listener, app).await.unwrap() });
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let base = format!("http://{}/api/v1", listener.local_addr()?);
    let replica = tokio::spawn(serve_on(backup, listener));
    // A second request proves the first sync cycle has exited and the loop
    // is still alive. Use events from the primary instead of a startup sleep.
    for _ in 0..2 {
        let observed = tokio::time::timeout(Duration::from_secs(8), requests.recv()).await?;
        assert_eq!(observed, Some(StatusCode::OK));
    }
    let client = Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(10))
        .build()?;
    let health: HealthResponse = client
        .get(format!("{base}/health"))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    assert_eq!(health.role, CoordRole::Standby);
    let login: AuthResponse = client
        .post(format!("{base}/auth/login"))
        .json(&json!({"username":"owner","password":"test password"}))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    assert_eq!(login.user.id, account);
    replica.abort();
    primary.abort();
    Ok(())
}

#[tokio::test]
async fn heartbeat_records_observed_public_ipv4_and_replicates_to_standby() -> Result<()> {
    let primary = Server::start(config()).await?;
    let invite = primary.state.create_invite(1, None).await?;
    let auth: AuthResponse = primary
        .register("owner", &invite)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let dev: DeviceRegisterResponse = primary
        .enroll(&auth.access_token, "Laptop", None)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    primary
        .heartbeat(&dev.device_token, &dev.device_id, true)
        .header("x-real-ip", "110.191.95.118")
        .send()
        .await?
        .error_for_status()?;
    let list = primary.list(&dev.device_token).await?;
    assert_eq!(list[0].public_ipv4.as_deref(), Some("110.191.95.118"));

    let standby = Server::start(CoordConfig {
        role: CoordRole::Standby,
        primary_url: Some(primary.base.clone()),
        allow_insecure_http_sync: true,
        sync_secret: primary.state.config.sync_secret.clone(),
        ..config()
    })
    .await?;
    moondrop_coord::sync::sync_once(standby.state.clone()).await?;
    let replicated = standby.list(&dev.device_token).await?;
    assert_eq!(replicated[0].public_ipv4.as_deref(), Some("110.191.95.118"));
    Ok(())
}

#[tokio::test]
async fn terminal_ticket_enforces_domain_ttl_ownership_and_revocation_gen() -> Result<()> {
    let primary = Server::start(config()).await?;
    let alice = primary.new_user("alice").await?;
    let bob = primary.new_user("bob").await?;
    let a = primary.add(&alice, "A").await?;
    let b = primary.add(&alice, "B").await?;
    let c = primary.add(&bob, "C").await?;

    let key = VerifyingKey::from_bytes(
        &STANDARD
            .decode(&a.ticket_verify_public_key_b64)?
            .try_into()
            .unwrap(),
    )?;

    // Account JWT cannot mint device-scoped terminal tickets.
    assert_eq!(
        primary
            .terminal_ticket(&alice.access_token, &b.device_id)
            .send()
            .await?
            .status(),
        StatusCode::UNAUTHORIZED
    );

    // Cross-account target is forbidden.
    assert_eq!(
        primary
            .terminal_ticket(&a.device_token, &c.device_id)
            .send()
            .await?
            .status(),
        StatusCode::FORBIDDEN
    );

    // Issue a valid terminal ticket from A to B.
    let resp: TerminalTicketResponse = primary
        .terminal_ticket(&a.device_token, &b.device_id)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    assert!(resp
        .ticket
        .starts_with(&format!("{TERMINAL_TICKET_DOMAIN}.")));
    let claims =
        verify_terminal_ticket(&key, &resp.ticket, &alice.user.id, &b.device_id, 0, now())?;
    assert_eq!(claims.purpose, TERMINAL_TICKET_PURPOSE);
    assert_eq!(claims.user_id, alice.user.id);
    assert_eq!(claims.source_device_id, a.device_id);
    assert_eq!(claims.target_device_id, b.device_id);
    assert!(!claims.jti.is_empty());
    assert_eq!(claims.exp, resp.expires_at);
    assert_eq!(claims.exp - claims.iat, TERMINAL_TICKET_MAX_TTL_SECS);
    assert_eq!(claims.revocation_gen, 0);

    // Domain separation: terminal ticket cannot verify as transfer ticket and vice versa.
    assert!(verify_transfer_ticket_ed25519(
        &key,
        &resp.ticket,
        &alice.user.id,
        &b.device_id,
        now()
    )
    .is_err());
    let transfer_resp: TransferTicketResponse = primary
        .ticket(&a.device_token, &b.device_id)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    assert!(verify_terminal_ticket(
        &key,
        &transfer_resp.ticket,
        &alice.user.id,
        &b.device_id,
        0,
        now()
    )
    .is_err());

    // Disabling allow_control on target rejects terminal tickets even if file drop is on.
    primary
        .client
        .post(primary.url(&format!("devices/{}/heartbeat", b.device_id)))
        .bearer_auth(&b.device_token)
        .json(&DeviceHeartbeatRequest {
            proof_pubkey_b64: None,
            capabilities: None,
            ipv6_addrs: vec![],
            lan_addrs: vec![],
            mac_addrs: vec![],
            mesh_ip: None,
            transfer_port: 29876,
            session_state: SessionState::Active,
            capture_online: true,
            capture_port: 47989,
            capture_busy: false,
            active_controller_device_id: None,
            active_controller_name: None,
            terminal_ready: true,
            allow_control: false,
            allow_file_drop: true,
            wol_enabled: false,
        })
        .send()
        .await?
        .error_for_status()?;
    assert_eq!(
        primary
            .terminal_ticket(&a.device_token, &b.device_id)
            .send()
            .await?
            .status(),
        StatusCode::FORBIDDEN
    );
    primary
        .heartbeat(&b.device_token, &b.device_id, true)
        .send()
        .await?
        .error_for_status()?;

    // Revoking another device bumps account revocation_gen, invalidating older tickets.
    let d = primary.add(&alice, "D").await?;
    primary
        .revoke(&alice.access_token, &d.device_id)
        .send()
        .await?
        .error_for_status()?;
    let after_revoke: TerminalTicketResponse = primary
        .terminal_ticket(&a.device_token, &b.device_id)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let next_claims = verify_terminal_ticket(
        &key,
        &after_revoke.ticket,
        &alice.user.id,
        &b.device_id,
        1,
        now(),
    )?;
    assert_eq!(next_claims.revocation_gen, 1);
    assert!(
        verify_terminal_ticket(&key, &resp.ticket, &alice.user.id, &b.device_id, 1, now()).is_err()
    );

    // Standby replicates revocation_gen and issues verifiable terminal tickets.
    let standby = Server::start(CoordConfig {
        role: CoordRole::Standby,
        primary_url: Some(primary.base.clone()),
        allow_insecure_http_sync: true,
        sync_secret: primary.state.config.sync_secret.clone(),
        ..config()
    })
    .await?;
    sync_once(standby.state.clone()).await?;
    let standby_resp: TerminalTicketResponse = standby
        .terminal_ticket(&a.device_token, &b.device_id)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let standby_claims = verify_terminal_ticket(
        &key,
        &standby_resp.ticket,
        &alice.user.id,
        &b.device_id,
        1,
        now(),
    )?;
    assert_eq!(standby_claims.revocation_gen, 1);
    Ok(())
}

#[tokio::test]
async fn mesh_stun_endpoints_propagate_across_auth_and_device_registration() -> Result<()> {
    let mut cfg = config();
    cfg.mesh_stun_udp = vec![
        " stun-udp-1.example.com:3478 ".into(),
        "".into(),
        "stun-udp-2.example.com:3478".into(),
    ];
    cfg.mesh_stun_tcp = vec!["stun-tcp.example.com:3478".into()];
    cfg.mesh_stun_ipv6 = vec!["stun6.example.com:3478".into()];

    let server = Server::start(cfg).await?;
    let expected_udp = vec![
        "stun-udp-1.example.com:3478".to_owned(),
        "stun-udp-2.example.com:3478".to_owned(),
    ];
    let expected_tcp = vec!["stun-tcp.example.com:3478".to_owned()];
    let expected_ipv6 = vec!["stun6.example.com:3478".to_owned()];

    let registered = server.new_user("stun-user").await?;
    assert_eq!(registered.mesh_config.stun_udp, expected_udp);
    assert_eq!(registered.mesh_config.stun_tcp, expected_tcp);
    assert_eq!(registered.mesh_config.stun_ipv6, expected_ipv6);

    let logged_in: AuthResponse = server
        .login("stun-user", "test password")
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    assert_eq!(logged_in.mesh_config.stun_udp, expected_udp);
    assert_eq!(logged_in.mesh_config.stun_tcp, expected_tcp);
    assert_eq!(logged_in.mesh_config.stun_ipv6, expected_ipv6);

    let refreshed: AuthResponse = server
        .refresh(&logged_in.refresh_token)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    assert_eq!(refreshed.mesh_config.stun_udp, expected_udp);
    assert_eq!(refreshed.mesh_config.stun_tcp, expected_tcp);
    assert_eq!(refreshed.mesh_config.stun_ipv6, expected_ipv6);

    let device = server.add(&refreshed, "Workstation").await?;
    assert_eq!(device.mesh_config.stun_udp, expected_udp);
    assert_eq!(device.mesh_config.stun_tcp, expected_tcp);
    assert_eq!(device.mesh_config.stun_ipv6, expected_ipv6);

    // Default config without STUN endpoints keeps all lists empty.
    let plain_server = Server::start(config()).await?;
    let plain_user = plain_server.new_user("plain-user").await?;
    assert!(plain_user.mesh_config.stun_udp.is_empty());
    assert!(plain_user.mesh_config.stun_tcp.is_empty());
    assert!(plain_user.mesh_config.stun_ipv6.is_empty());
    Ok(())
}

#[tokio::test]
async fn device_list_propagates_authoritative_revocation_gen() -> Result<()> {
    let primary = Server::start(config()).await?;
    let alice = primary.new_user("alice").await?;
    let a = primary.add(&alice, "Desktop").await?;
    let b = primary.add(&alice, "Laptop").await?;

    // Initially revocation_gen is 0 for both account JWT and device tokens.
    let initial_user = primary.list_response(&alice.access_token).await?;
    assert_eq!(initial_user.revocation_gen, 0);
    assert_eq!(initial_user.devices.len(), 2);
    let initial_dev = primary.list_response(&a.device_token).await?;
    assert_eq!(initial_dev.revocation_gen, 0);

    // Revoking device B increments revocation_gen to 1.
    primary
        .revoke(&alice.access_token, &b.device_id)
        .send()
        .await?
        .error_for_status()?;
    let after_revoke = primary.list_response(&a.device_token).await?;
    assert_eq!(after_revoke.revocation_gen, 1);
    assert_eq!(after_revoke.devices.len(), 1);
    assert_eq!(
        primary
            .list_response(&alice.access_token)
            .await?
            .revocation_gen,
        1
    );

    // Re-enrolling device B increments revocation_gen again to 2.
    let re_enrolled: DeviceRegisterResponse = primary
        .enroll(&alice.access_token, "Laptop-Reenrolled", Some(&b.device_id))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let after_reenroll = primary.list_response(&re_enrolled.device_token).await?;
    assert_eq!(after_reenroll.revocation_gen, 2);
    assert_eq!(after_reenroll.devices.len(), 2);

    // Standby replication preserves and serves the authoritative revocation_gen.
    let standby = Server::start(CoordConfig {
        role: CoordRole::Standby,
        primary_url: Some(primary.base.clone()),
        allow_insecure_http_sync: true,
        sync_secret: primary.state.config.sync_secret.clone(),
        ..config()
    })
    .await?;
    sync_once(standby.state.clone()).await?;
    let standby_list = standby.list_response(&a.device_token).await?;
    assert_eq!(standby_list.revocation_gen, 2);
    assert_eq!(standby_list.devices.len(), 2);
    Ok(())
}

fn proof_key(seed: u8) -> String {
    STANDARD.encode(
        ed25519_dalek::SigningKey::from_bytes(&[seed; 32])
            .verifying_key()
            .to_bytes(),
    )
}

fn issuer_key(device: &DeviceRegisterResponse) -> Result<VerifyingKey> {
    Ok(VerifyingKey::from_bytes(
        &STANDARD
            .decode(&device.ticket_verify_public_key_b64)?
            .try_into()
            .unwrap(),
    )?)
}

/// Override selected wire fields while keeping the existing legacy fixtures.
fn fields(request: RequestBuilder, changes: serde_json::Value) -> RequestBuilder {
    let original = request.try_clone().unwrap().build().unwrap();
    let mut body: serde_json::Value =
        serde_json::from_slice(original.body().unwrap().as_bytes().unwrap()).unwrap();
    body.as_object_mut()
        .unwrap()
        .extend(changes.as_object().unwrap().clone());
    request.json(&body)
}

#[tokio::test]
async fn pure_controller_has_no_inbound_services_and_cannot_lose_its_pin() -> Result<()> {
    use Capability::*;
    let server = Server::start(config()).await?;
    let user = server.new_user("owner").await?;
    let enroll = || server.enroll(&user.access_token, "phone", None);
    let role = DeviceCapabilities::android_controller_v1();
    let unknown = DeviceCapabilities {
        version: 2,
        ..role.clone()
    };
    for patch in [
        json!({"transfer_port":0}),
        json!({"transfer_port":0,"capabilities":DeviceCapabilities::default()}),
        json!({"capabilities":unknown}),
        json!({"transfer_port":0,"capabilities":unknown}),
        json!({"proof_pubkey_b64":"oops"}),
        json!({"proof_pubkey_b64":STANDARD.encode([0;32])}),
    ] {
        assert!(fields(enroll(), patch)
            .send()
            .await?
            .status()
            .is_client_error());
    }
    assert!(server.list(&user.access_token).await?.is_empty());
    let phone: DeviceRegisterResponse = fields(
        enroll(),
        json!({"transfer_port":0,"os":"Android",
        "capabilities":role,"proof_pubkey_b64":proof_key(1)}),
    )
    .send()
    .await?
    .error_for_status()?
    .json()
    .await?;
    let heartbeat = || server.heartbeat(&phone.device_token, &phone.device_id, true);
    for patch in [
        json!({"transfer_port":0,"capabilities":DeviceCapabilities::default()}),
        json!({"capabilities":unknown}),
        json!({"proof_pubkey_b64":"oops"}),
        json!({"proof_pubkey_b64":proof_key(2)}),
    ] {
        assert!(fields(heartbeat(), patch)
            .send()
            .await?
            .status()
            .is_client_error());
    }
    for patch in [
        json!({"transfer_port":0,"proof_pubkey_b64":proof_key(1),"capabilities":role}),
        json!({"transfer_port":0,"allow_file_drop":true,"allow_clipboard_read":true}),
    ] {
        fields(heartbeat(), patch)
            .send()
            .await?
            .error_for_status()?;
    }
    let info = server.list(&user.access_token).await?.remove(0);
    assert_eq!(info.transfer_port, 0);
    assert_eq!(info.proof_pubkey_b64, Some(proof_key(1)));
    assert_eq!(info.capabilities, Some(role));
    assert!(
        !info.allow_control
            && !info.allow_file_drop
            && !info.capture_online
            && !info.terminal_ready
    );
    let host = server.add(&user, "host").await?;
    assert!(fields(
        server.heartbeat(&host.device_token, &host.device_id, true),
        json!({"transfer_port":0})
    )
    .send()
    .await?
    .status()
    .is_client_error());
    for req in [
        server.ticket(&host.device_token, &phone.device_id),
        server.terminal_ticket(&host.device_token, &phone.device_id),
        server.scoped(&host.device_token, &phone.device_id, &[Probe]),
        server.scoped(&host.device_token, &phone.device_id, &[FileDrop]),
    ] {
        assert_eq!(req.send().await?.status(), StatusCode::FORBIDDEN);
    }
    let resp: CapabilityTicketResponse = server
        .scoped(&phone.device_token, &host.device_id, &[CapturePair])
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let claims = verify_capability_ticket(
        &issuer_key(&phone)?,
        &resp.ticket,
        &user.user.id,
        &host.device_id,
        CapturePair,
        0,
        now(),
    )?;
    assert_eq!(claims.source_device_id, phone.device_id);
    assert_eq!(claims.source_proof_pubkey_b64, Some(proof_key(1)));
    Ok(())
}

#[tokio::test]
async fn scoped_permissions_are_independent_all_or_nothing_and_generation_bound() -> Result<()> {
    use Capability::*;
    let server = Server::start(config()).await?;
    let user = server.new_user("owner").await?;
    let a = server.add(&user, "a").await?;
    let b = server.add(&user, "b").await?;
    let key = issuer_key(&a)?;
    let request = |scopes: &[Capability]| server.scoped(&a.device_token, &b.device_id, scopes);
    let beat = || server.heartbeat(&b.device_token, &b.device_id, true);
    for scopes in [vec![], vec![Probe, Probe]] {
        assert_eq!(
            request(&scopes).send().await?.status(),
            StatusCode::BAD_REQUEST
        );
    }
    assert_eq!(
        request(&[CapturePair]).send().await?.status(),
        StatusCode::FORBIDDEN
    );
    // A legacy device may establish its first pin on a primary heartbeat.
    fields(
        server.heartbeat(&a.device_token, &a.device_id, true),
        json!({"proof_pubkey_b64":proof_key(3)}),
    )
    .send()
    .await?
    .error_for_status()?;
    let files = [FileDrop, SharedRead, SharedWrite];
    let controls = [
        CapturePair,
        CaptureLaunch,
        CaptureTakeover,
        PowerControl,
        SystemHotkey,
    ];
    for scope in [ClipboardRead, ClipboardWrite, TerminalOpen] {
        assert_eq!(
            request(&[Probe, scope]).send().await?.status(),
            StatusCode::FORBIDDEN
        );
    }
    assert_eq!(
        server
            .terminal_ticket(&a.device_token, &b.device_id)
            .send()
            .await?
            .status(),
        StatusCode::FORBIDDEN
    );
    fields(
        beat(),
        json!({"allow_control":false,"allow_file_drop":true,"allow_clipboard_read":true}),
    )
    .send()
    .await?
    .error_for_status()?;
    for scope in controls.into_iter().chain([TerminalOpen, ClipboardWrite]) {
        assert_eq!(
            request(&[FileDrop, scope]).send().await?.status(),
            StatusCode::FORBIDDEN
        );
    }
    let response: CapabilityTicketResponse =
        request(&[Probe, FileDrop, SharedRead, SharedWrite, ClipboardRead])
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
    for scope in files.into_iter().chain([Probe, ClipboardRead]) {
        let claims = verify_capability_ticket(
            &key,
            &response.ticket,
            &user.user.id,
            &b.device_id,
            scope,
            0,
            now(),
        )?;
        assert_eq!(claims.policy_gen, 1);
        assert_eq!(claims.exp, response.expires_at);
        assert_eq!(claims.source_proof_pubkey_b64, Some(proof_key(3)));
    }
    // A repeated identical heartbeat must not invalidate existing tickets.
    for _ in 0..2 {
        fields(beat(), json!({"allow_clipboard_write":true}))
            .send()
            .await?
            .error_for_status()?;
    }
    for scope in files.into_iter().chain([ClipboardRead]) {
        assert_eq!(
            request(&[scope]).send().await?.status(),
            StatusCode::FORBIDDEN
        );
    }
    let resp: CapabilityTicketResponse = request(&controls)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    for scope in controls {
        let claims = verify_capability_ticket(
            &key,
            &resp.ticket,
            &user.user.id,
            &b.device_id,
            scope,
            0,
            now(),
        )?;
        assert_eq!(claims.policy_gen, 2);
        assert_eq!(claims.scopes, controls);
    }
    request(&[ClipboardWrite])
        .send()
        .await?
        .error_for_status()?;
    let terminal: TerminalTicketResponse = server
        .terminal_ticket(&a.device_token, &b.device_id)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let claims = verify_capability_ticket(
        &key,
        &terminal.ticket,
        &user.user.id,
        &b.device_id,
        TerminalOpen,
        0,
        now(),
    )?;
    assert_eq!(claims.exp - claims.iat, 60);
    assert_eq!(claims.source_proof_pubkey_b64, Some(proof_key(3)));
    assert_eq!(claims.scopes, [TerminalOpen]);
    assert!(verify_terminal_ticket(
        &key,
        &terminal.ticket,
        &user.user.id,
        &b.device_id,
        0,
        now()
    )
    .is_err());
    let scoped_transfer: TransferTicketResponse = fields(
        server.ticket(&a.device_token, &b.device_id),
        json!({"scopes":["probe"]}),
    )
    .send()
    .await?
    .error_for_status()?
    .json()
    .await?;
    verify_capability_ticket(
        &key,
        &scoped_transfer.ticket,
        &user.user.id,
        &b.device_id,
        Probe,
        0,
        now(),
    )?;
    assert_eq!(
        fields(
            server.ticket(&a.device_token, &b.device_id),
            json!({"scopes":["file_drop"]})
        )
        .send()
        .await?
        .status(),
        StatusCode::FORBIDDEN
    );
    Ok(())
}

#[tokio::test]
async fn capability_issuance_rejects_wrong_principal_cross_account_and_revoked_members(
) -> Result<()> {
    use Capability::*;
    let server = Server::start(config()).await?;
    let alice = server.new_user("alice").await?;
    let bob = server.new_user("bob").await?;
    let a = server.add(&alice, "a").await?;
    let b = server.add(&alice, "b").await?;
    let c = server.add(&bob, "c").await?;
    for (token, target, status) in [
        (&alice.access_token, &b.device_id, StatusCode::UNAUTHORIZED),
        (&a.device_token, &c.device_id, StatusCode::FORBIDDEN),
    ] {
        assert_eq!(
            server
                .scoped(token, target, &[Probe])
                .send()
                .await?
                .status(),
            status
        );
    }
    let no_control = DeviceCapabilities {
        can_control: false,
        ..DeviceCapabilities::default()
    };
    fields(
        server.heartbeat(&a.device_token, &a.device_id, true),
        json!({"capabilities":no_control}),
    )
    .send()
    .await?
    .error_for_status()?;
    assert_eq!(
        server
            .scoped(&a.device_token, &b.device_id, &[Probe])
            .send()
            .await?
            .status(),
        StatusCode::FORBIDDEN
    );
    server
        .revoke(&alice.access_token, &a.device_id)
        .send()
        .await?
        .error_for_status()?;
    assert_eq!(
        server
            .scoped(&a.device_token, &b.device_id, &[Probe])
            .send()
            .await?
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        server
            .scoped(&b.device_token, &a.device_id, &[Probe])
            .send()
            .await?
            .status(),
        StatusCode::FORBIDDEN
    );
    Ok(())
}

#[tokio::test]
async fn signed_replica_preserves_controller_identity_and_primary_policy() -> Result<()> {
    use Capability::*;
    let primary = Server::start(config()).await?;
    let user = primary.new_user("owner").await?;
    let role = DeviceCapabilities::android_controller_v1();
    let register = |seed| {
        fields(
            primary.enroll(&user.access_token, "phone", Some("phone")),
            json!({"proof_pubkey_b64":proof_key(seed),"transfer_port":0,"capabilities":role}),
        )
    };
    let first: DeviceRegisterResponse =
        register(4).send().await?.error_for_status()?.json().await?;
    let a: DeviceRegisterResponse = register(5).send().await?.error_for_status()?.json().await?;
    let b = primary.add(&user, "b").await?;
    fields(
        primary.heartbeat(&b.device_token, &b.device_id, true),
        json!({"allow_clipboard_read":true}),
    )
    .send()
    .await?
    .error_for_status()?;
    let standby = Server::start(CoordConfig {
        role: CoordRole::Standby,
        primary_url: Some(primary.base.clone()),
        allow_insecure_http_sync: true,
        sync_secret: primary.state.config.sync_secret.clone(),
        ..config()
    })
    .await?;
    sync_once(standby.state.clone()).await?;
    assert!(standby.list(&first.device_token).await.is_err());
    let role_change = fields(
        standby.heartbeat(&a.device_token, &a.device_id, true),
        json!({"capabilities":DeviceCapabilities::default()}),
    );
    role_change.send().await?.error_for_status()?;
    fields(
        standby.heartbeat(&b.device_token, &b.device_id, false),
        json!({"terminal_ready":false,"allow_clipboard_write":true}),
    )
    .send()
    .await?
    .error_for_status()?;
    let list = standby.list_response(&a.device_token).await?;
    assert_eq!(list.revocation_gen, 1);
    let phone = list
        .devices
        .iter()
        .find(|d| d.device_id == a.device_id)
        .unwrap();
    assert_eq!(phone.proof_pubkey_b64, Some(proof_key(5)));
    assert_eq!(phone.capabilities, Some(role));
    let request = |scope| standby.scoped(&a.device_token, &b.device_id, &[scope]);
    assert_eq!(
        request(ClipboardWrite).send().await?.status(),
        StatusCode::FORBIDDEN
    );
    for scope in [ClipboardRead, TerminalOpen, CaptureLaunch] {
        let response: CapabilityTicketResponse = request(scope)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        let claims = verify_capability_ticket(
            &issuer_key(&a)?,
            &response.ticket,
            &user.user.id,
            &b.device_id,
            scope,
            1,
            now(),
        )?;
        assert_eq!(claims.revocation_gen, 1);
        assert_eq!(claims.policy_gen, 1);
        assert_eq!(claims.source_proof_pubkey_b64, Some(proof_key(5)));
    }
    Ok(())
}
