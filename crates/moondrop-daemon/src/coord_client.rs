//! Ordered coordination failover. HTTP denials never turn into offline tickets.
//! Terminal tickets ALWAYS require online coord issuance (zero offline HMAC fallback).
use crate::{
    capture_ctrl, host_probe, launcher, now,
    state::{AppState, PersistedState, Shared},
};
use anyhow::{bail, ensure, Context, Result};
use moondrop_core::{
    config::{DaemonConfig, ProxyMode},
    crypto::{self, OfflineFileLeaseClaims},
    protocol::*,
};
use reqwest::{Client, Method, Response, StatusCode, Url};
use serde::Serialize;
use std::{
    collections::HashSet,
    sync::{Arc, RwLock},
    time::{Duration, Instant},
};
use uuid::Uuid;

#[derive(Clone)]
pub struct CoordClient {
    client: Client,
    urls: Vec<String>,
    active: Arc<RwLock<Option<String>>>,
}

#[derive(Debug)]
struct Unreachable;
impl std::fmt::Display for Unreachable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("coordination servers unreachable")
    }
}
impl std::error::Error for Unreachable {}

fn unavailable(e: &reqwest::Error) -> bool {
    use std::{
        error::Error,
        io::{self, ErrorKind},
    };
    if e.is_timeout() {
        return true;
    }
    let mut network_failure = false;
    let mut source = e.source();
    while let Some(cause) = source {
        if cause.is::<tokio_rustls::rustls::Error>() {
            return false;
        }
        if let Some(io) = cause.downcast_ref::<io::Error>() {
            if io.kind() == ErrorKind::InvalidData
                || io
                    .get_ref()
                    .is_some_and(|inner| inner.is::<tokio_rustls::rustls::Error>())
            {
                return false;
            }
            network_failure |= matches!(
                io.kind(),
                ErrorKind::ConnectionRefused
                    | ErrorKind::ConnectionReset
                    | ErrorKind::ConnectionAborted
                    | ErrorKind::HostUnreachable
                    | ErrorKind::NetworkUnreachable
                    | ErrorKind::NetworkDown
                    | ErrorKind::NotConnected
                    | ErrorKind::TimedOut
                    | ErrorKind::AddrNotAvailable
                    | ErrorKind::BrokenPipe
            );
            network_failure |= e.is_connect() && io.raw_os_error().is_some();
        }
        source = cause.source();
    }
    network_failure
}

impl CoordClient {
    pub fn new(cfg: &DaemonConfig) -> Result<Self> {
        let mut builder = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .pool_max_idle_per_host(0)
            .connect_timeout(Duration::from_secs(3))
            .timeout(Duration::from_secs(20));
        for base in &cfg.coord_urls {
            let url = Url::parse(base)?;
            ensure!(
                matches!(url.scheme(), "https" | "http")
                    && url.has_host()
                    && url.query().is_none()
                    && url.fragment().is_none(),
                "invalid coord URL"
            );
            ensure!(
                cfg.coord_cert_pins.is_empty() || url.scheme() == "https",
                "coord pins require HTTPS"
            );
        }
        if !cfg.coord_cert_pins.is_empty() {
            builder = builder.use_preconfigured_tls(crypto::build_pinned_client_tls_config(
                &cfg.coord_cert_pins,
            )?);
        }
        if cfg.proxy.mode != ProxyMode::None {
            let proxy = cfg.proxy.url.as_ref().context("missing proxy URL")?;
            let scheme = match cfg.proxy.mode {
                ProxyMode::Socks5 => "socks5h",
                _ => "http",
            };
            let url = if proxy.contains("://") {
                Url::parse(proxy)?
            } else {
                Url::parse(&format!("{scheme}://{proxy}"))?
            };
            ensure!(
                match cfg.proxy.mode {
                    ProxyMode::Http => matches!(url.scheme(), "http" | "https"),
                    ProxyMode::Socks5 => matches!(url.scheme(), "socks5" | "socks5h"),
                    _ => false,
                },
                "wrong proxy scheme"
            );
            builder = builder.proxy(reqwest::Proxy::all(url)?);
        }
        Ok(Self {
            client: builder.build()?,
            urls: cfg.coord_urls.clone(),
            active: Arc::default(),
        })
    }
    pub fn active_coord_url(&self) -> Option<String> {
        self.active.read().unwrap().clone()
    }
    pub fn coord_connected(&self) -> bool {
        self.active_coord_url().is_some()
    }

    async fn request(
        &self,
        method: Method,
        path: &str,
        token: Option<&str>,
        body: Option<&impl Serialize>,
    ) -> Result<Response> {
        let mut failure = None;
        for base in &self.urls {
            let mut req = self.client.request(
                method.clone(),
                format!("{}/api/v1/{path}", base.trim_end_matches('/')),
            );
            if let Some(auth) = token {
                req = req.bearer_auth(auth)
            }
            if let Some(value) = body {
                req = req.json(value)
            }
            match req.send().await {
                Ok(res) if !res.status().is_server_error() => {
                    *self.active.write().unwrap() = Some(base.clone());
                    ensure!(!res.status().is_redirection(), "unexpected coord redirect");
                    return Ok(res.error_for_status()?);
                }
                Ok(res) => failure = res.error_for_status().err(),
                Err(err) if !unavailable(&err) => failure = Some(err),
                Err(_) => {}
            }
        }
        *self.active.write().unwrap() = None;
        if let Some(e) = failure {
            return Err(e.into());
        }
        Err(Unreachable.into())
    }
    pub async fn health(&self) -> Result<HealthResponse> {
        Ok(self
            .request(Method::GET, "health", None, None::<&()>)
            .await?
            .json()
            .await?)
    }
    pub async fn register(&self, req: &RegisterRequest) -> Result<AuthResponse> {
        Ok(self
            .request(Method::POST, "auth/register", None, Some(req))
            .await?
            .json()
            .await?)
    }
    pub async fn login(&self, req: &LoginRequest) -> Result<AuthResponse> {
        Ok(self
            .request(Method::POST, "auth/login", None, Some(req))
            .await?
            .json()
            .await?)
    }
    pub async fn refresh(&self, req: &RefreshRequest) -> Result<AuthResponse> {
        Ok(self
            .request(Method::POST, "auth/refresh", None, Some(req))
            .await?
            .json()
            .await?)
    }
    pub async fn register_device(
        &self,
        access: &str,
        req: &DeviceRegisterRequest,
    ) -> Result<DeviceRegisterResponse> {
        Ok(self
            .request(Method::POST, "devices/register", Some(access), Some(req))
            .await?
            .json()
            .await?)
    }
    pub async fn heartbeat(
        &self,
        token: &str,
        id: &str,
        req: &DeviceHeartbeatRequest,
    ) -> Result<()> {
        self.request(
            Method::POST,
            &format!("devices/{id}/heartbeat"),
            Some(token),
            Some(req),
        )
        .await?;
        Ok(())
    }
    pub async fn list_devices(&self, token: &str) -> Result<DeviceListResponse> {
        Ok(self
            .request(Method::GET, "devices", Some(token), None::<&()>)
            .await?
            .json()
            .await?)
    }
    pub async fn delete_device(&self, access: &str, id: &str) -> Result<()> {
        self.request(
            Method::DELETE,
            &format!("devices/{id}"),
            Some(access),
            None::<&()>,
        )
        .await?;
        Ok(())
    }
    pub async fn request_transfer_ticket(
        &self,
        state: &PersistedState,
        target: &str,
    ) -> Result<TransferTicketResponse> {
        self.request_capability(state, target, Capability::Probe)
            .await
    }
    pub async fn request_capability(
        &self,
        state: &PersistedState,
        target: &str,
        scope: Capability,
    ) -> Result<TransferTicketResponse> {
        let token = state.device_token.as_deref().context("not enrolled")?;
        if let Ok(peer) = state.peer(target) {
            ensure!(peer.transfer_port != 0, "peer has no listener");
            if let Some(c) = &peer.capabilities {
                ensure!(
                    c.version == 1
                        && !c.is_pure_controller()
                        && match scope {
                            Capability::Probe => true,
                            Capability::FileDrop
                            | Capability::SharedRead
                            | Capability::SharedWrite => c.can_receive_drop,
                            Capability::TerminalOpen => c.can_host_terminal,
                            _ => c.can_host_capture,
                        },
                    "unsupported peer role"
                );
            }
        }
        let req = CapabilityTicketRequest {
            scopes: vec![scope],
            target_device_id: target.into(),
        };
        match self
            .request(Method::POST, "tickets/capability", Some(token), Some(&req))
            .await
        {
            Ok(res) => Ok(res.json().await?),
            Err(e) if e.is::<Unreachable>() && !scope.requires_online_authority() => {
                let peer = state.peer(target)?;
                ensure!(
                    peer.allow_file_drop || (scope == Capability::Probe && peer.allow_control),
                    "disabled target"
                );
                let mesh = state.mesh_config.as_ref().context("missing mesh")?;
                ensure!(
                    !mesh.account_shared_secret.is_empty(),
                    "missing account secret"
                );
                let claims = OfflineFileLeaseClaims {
                    scopes: vec![scope],
                    iat: now(),
                    revocation_gen: state.min_revocation_gen,
                    account_id: state.account_id.clone().context("missing account")?,
                    source_device_id: state.device_id.clone().context("missing device")?,
                    target_device_id: target.into(),
                    exp: now() + 300,
                    nonce: Uuid::new_v4().to_string(),
                };
                Ok(TransferTicketResponse {
                    ticket: crypto::sign_offline_file_lease(&mesh.account_shared_secret, &claims)?,
                    expires_at: claims.exp,
                })
            }
            Err(e) => Err(e),
        }
    }

    /// Requests a short-lived (<=60s) Ed25519 domain-separated `moondrop-terminal-v1` ticket.
    /// NEVER falls back to offline HMAC tickets.
    pub async fn request_terminal_ticket(
        &self,
        state: &PersistedState,
        target: &str,
    ) -> Result<TerminalTicketResponse> {
        let token = state.device_token.as_deref().context("not enrolled")?;
        let req = TerminalTicketRequest {
            target_device_id: target.into(),
        };
        Ok(self
            .request(Method::POST, "terminal/ticket", Some(token), Some(&req))
            .await?
            .json()
            .await?)
    }
}

fn unauthorized(e: &anyhow::Error) -> bool {
    e.downcast_ref::<reqwest::Error>()
        .is_some_and(|e| e.status() == Some(StatusCode::UNAUTHORIZED))
}

fn own_public_ipv4(id: &str, devices: &[DeviceSummary]) -> Option<std::net::Ipv4Addr> {
    devices
        .iter()
        .find(|d| d.device_id == id)
        .and_then(|d| d.public_ipv4.as_deref())
        .and_then(crate::proxy_bypass::parse_public_ipv4)
}

fn peer_bypass_key(peer: &DeviceSummary) -> (String, bool, Option<String>, Vec<String>) {
    (
        peer.device_id.clone(),
        peer.online,
        peer.public_ipv4.clone(),
        peer.ipv6_addrs.clone(),
    )
}

impl AppState {
    pub async fn scoped_ticket(
        &self,
        target: &str,
        scope: Capability,
    ) -> Result<TransferTicketResponse> {
        self.coord()
            .request_capability(&self.snapshot(), target, scope)
            .await
    }
    pub async fn ticket(&self, target: &str) -> Result<TransferTicketResponse> {
        self.coord()
            .request_transfer_ticket(&self.snapshot(), target)
            .await
    }
    pub async fn terminal_ticket(&self, target: &str) -> Result<TerminalTicketResponse> {
        self.coord()
            .request_terminal_ticket(&self.snapshot(), target)
            .await
    }
    pub async fn authenticate(self: &Shared, auth: AuthResponse) -> Result<()> {
        let _guard = self.account_lock.lock().await;
        let mut next = self.snapshot();
        if next.account_id.as_ref() != Some(&auth.user.id) {
            self.transfers.cancel_all();
            self.revoke_controller(None).await;
            let cleared = self.reset_persisted_account();
            self.terminal.reset_account_state().await;
            self.native_player
                .stop_active_session(self, moondrop_player::TerminationReason::Cancelled);
            self.forget_local_public_ipv4();
            cleared?;
            if next.account_id.is_some() {
                self.rotate_ipc()?;
            }
            next = self.snapshot();
        }
        next.account_id = Some(auth.user.id);
        next.username = Some(auth.user.username);
        next.access_token = Some(auth.access_token);
        next.refresh_token = Some(auth.refresh_token);
        self.enroll(next).await?;
        if let Err(e) = self.sync_devices().await {
            tracing::warn!("initial heartbeat: {e}")
        }
        Ok(())
    }
    async fn refresh_access(&self) -> Result<String> {
        let s = self.snapshot();
        let auth = self
            .coord()
            .refresh(&RefreshRequest {
                refresh_token: s.refresh_token.context("login required")?,
            })
            .await?;
        ensure!(Some(auth.user.id) == s.account_id, "unexpected account");
        self.update(|p| {
            p.access_token = Some(auth.access_token.clone());
            p.refresh_token = Some(auth.refresh_token);
            p.ticket_verify_public_key_b64 = Some(auth.ticket_verify_public_key_b64);
        })?;
        Ok(auth.access_token)
    }
    pub(crate) async fn register_identity(
        &self,
        s: &PersistedState,
        fingerprint: String,
    ) -> Result<DeviceRegisterResponse> {
        let cfg = self.config();
        let req = DeviceRegisterRequest {
            proof_pubkey_b64: Some(self.proof_pubkey_b64()),
            capabilities: Some(DeviceCapabilities::windows_full_v1()),
            device_id: s.device_id.clone(),
            name: s.device_name.clone(),
            os: std::env::consts::OS.into(),
            cert_sha256: fingerprint,
            transfer_port: self.bind.port(),
            allow_control: cfg.allow_control,
            allow_file_drop: cfg.allow_file_drop,
            wol_enabled: cfg.wol_enabled,
        };
        let res = self
            .coord()
            .register_device(s.access_token.as_deref().context("login required")?, &req)
            .await?;
        Ok(res)
    }
    async fn enroll(&self, mut s: PersistedState) -> Result<()> {
        let cfg = self.config();
        let res = self.register_identity(&s, self.fingerprint()).await?;
        s.device_id = Some(res.device_id);
        s.device_token = Some(res.device_token);
        s.ticket_verify_public_key_b64 = Some(res.ticket_verify_public_key_b64);
        s.mesh_config = Some(res.mesh_config.clone());
        self.update(|p| {
            // Registration spans network I/O. Preserve concurrently committed security state.
            if p.account_id == s.account_id {
                s.min_revocation_gen = s.min_revocation_gen.max(p.min_revocation_gen);
                s.capture_bindings = std::mem::take(&mut p.capture_bindings);
                s.binding_attempts = std::mem::take(&mut p.binding_attempts);
                s.reconciling = std::mem::take(&mut p.reconciling);
                s.remote_capture_uuids = std::mem::take(&mut p.remote_capture_uuids);
            }
            *p = s;
        })?;
        self.mesh.sync_config(&res.mesh_config, &cfg).await?;
        self.sync_proxy_bypass().await;
        self.emit(IpcEvent::StatusUpdated);
        Ok(())
    }
    pub(crate) async fn reregister(&self) -> Result<()> {
        match self.enroll(self.snapshot()).await {
            Err(e) if unauthorized(&e) => {
                self.refresh_access().await?;
                self.enroll(self.snapshot()).await
            }
            result => result,
        }
    }
    pub async fn logout(self: &Shared) -> Result<()> {
        let _guard = self.account_lock.lock().await;
        self.clear_account().await
    }
    async fn clear_account(self: &Shared) -> Result<()> {
        self.transfers.cancel_all();
        let cleared = self.reset_persisted_account();
        let rotated = self.rotate_ipc();
        self.terminal.reset_account_state().await;
        self.native_player
            .stop_active_session(self, moondrop_player::TerminationReason::Cancelled);
        self.forget_local_public_ipv4();
        self.revoke_controller(None).await;
        self.mesh.stop_and_zeroize().await;
        self.sync_proxy_bypass().await;
        self.emit(IpcEvent::DevicesUpdated(vec![]));
        self.emit(IpcEvent::StatusUpdated);
        cleared?;
        rotated
    }
    pub async fn revoke(&self, id: &str) -> Result<()> {
        let _guard = self.account_lock.lock().await;
        let s = self.snapshot();
        let peer = s.peer(id)?;
        let client = self.coord();
        let access = s.access_token.as_deref().context("login required")?;
        if let Err(e) = client.delete_device(access, id).await {
            if !unauthorized(&e) {
                return Err(e);
            }
            client
                .delete_device(&self.refresh_access().await?, id)
                .await?;
        }
        self.bump_and_persist_revocation_gen();
        self.terminal.close_host_sessions_for_source(id);
        self.revoke_controller(Some(id)).await;
        self.update(|p| {
            p.cached_devices.retain(|d| d.device_id != id);
            p.paired_capture_devices.remove(id);
            p.remote_capture_uuids.remove(id);
            if p.active_target_device_id.as_deref() == Some(id) {
                p.active_target_device_id = None
            }
        })?;
        self.clear_auto_pair_backoff(id);
        self.emit(IpcEvent::DevicesUpdated(self.snapshot().cached_devices));
        self.remove_capture_binding(id, Some(&peer.name)).await;
        Ok(())
    }

    async fn remove_capture_binding(&self, id: &str, name: Option<&str>) {
        let _pair = self.capture_pairing.lock().await;
        let cfg = self.capture_config();
        let result = if let Some(uuid) = self.snapshot().capture_bindings.get(id) {
            capture_ctrl::unpair_client_by_uuid(&cfg, uuid).await
        } else if let Some(name) = name {
            capture_ctrl::unpair_client(&cfg, name).await
        } else {
            return;
        };
        if let Err(err) = result.and_then(|()| {
            self.update(|p| {
                p.capture_bindings.remove(id);
                p.binding_attempts.remove(id);
            })
        }) {
            tracing::warn!("capture revocation for {id} failed: {err:#}");
        }
    }

    pub async fn host_status(&self) -> DeviceHeartbeatRequest {
        self.host_status_with_details().await.0
    }

    pub(crate) async fn host_status_with_details(
        &self,
    ) -> (
        DeviceHeartbeatRequest,
        Option<(String, String, Option<String>, Option<String>)>,
    ) {
        let cfg = self.capture_config();
        let mesh = self.snapshot().mesh_config;
        let bind = self.bind.ip();
        let local = tokio::task::spawn_blocking(move || {
            (
                host_probe::interfaces(mesh.as_ref(), bind),
                host_probe::session_state(),
            )
        });
        let (capture, mesh_snap) = tokio::join!(
            capture_ctrl::probe_capture(&cfg),
            self.mesh.telemetry_snapshot(false)
        );
        self.transfers.observe_host(capture.busy);
        let (net, session_state) = local
            .await
            .unwrap_or_else(|_| (Default::default(), SessionState::Active));
        let (effective_busy, controller) = self.effective_busy_and_controller(&capture).await;
        let terminal_ready =
            cfg.terminal.enabled && cfg.allow_control && session_state == SessionState::Active;
        let req = DeviceHeartbeatRequest {
            proof_pubkey_b64: Some(self.proof_pubkey_b64()),
            capabilities: Some(DeviceCapabilities::windows_full_v1()),
            ipv6_addrs: net.ipv6,
            lan_addrs: net.lan,
            mac_addrs: net.macs,
            mesh_ip: net.mesh.or(mesh_snap.local_ipv4),
            transfer_port: self.bind.port(),
            session_state,
            capture_online: capture.online,
            capture_port: cfg.capture.nvhttp_port,
            capture_busy: effective_busy,
            active_controller_device_id: controller
                .as_ref()
                .map(|v| v.0.clone())
                .filter(|id| !id.is_empty()),
            active_controller_name: controller.as_ref().map(|v| v.1.clone()),
            terminal_ready,
            allow_control: cfg.allow_control,
            allow_file_drop: cfg.allow_file_drop,
            wol_enabled: cfg.wol_enabled,
        };
        (req, controller)
    }

    pub async fn heartbeat(self: &Shared) -> Result<()> {
        let _guard = self.account_lock.lock().await;
        self.sync_proxy_bypass().await;
        if self.snapshot().device_id.is_none() {
            return Ok(());
        }
        let pending = self.data_dir.join("tls/pending.json");
        if pending.try_exists()? {
            self.recover_pending_registration().await?;
            std::fs::remove_file(pending)?;
        }
        self.sync_devices().await
    }
    pub(crate) async fn sync_devices(self: &Shared) -> Result<()> {
        self.retry_revocation_persistence();
        let s = self.snapshot();
        let id = s.device_id.as_deref().context("not enrolled")?;
        let token = s.device_token.as_deref().context("device token missing")?;
        let local = self.host_status().await;
        let client = self.coord();
        let update = DeviceHeartbeatWithPolicy {
            heartbeat: local,
            allow_clipboard_read: s.clipboard.allow_clipboard_read,
            allow_clipboard_write: s.clipboard.allow_clipboard_write,
        };
        if let Err(e) = client
            .request(
                Method::POST,
                &format!("devices/{id}/heartbeat"),
                Some(token),
                Some(&update),
            )
            .await
        {
            if unauthorized(&e) {
                self.clear_account().await?;
            }
            return Err(e);
        }
        let list = client.list_devices(token).await?;
        // N1-01: Sync authoritative coord `revocation_gen` (persisting monotonic increases)
        // AND immediately terminate any live host ConPTY session whose source device was removed!
        self.advance_revocation_gen(list.revocation_gen);
        let active_device_ids: HashSet<String> =
            list.devices.iter().map(|d| d.device_id.clone()).collect();
        self.terminal.close_host_sessions_not_in(&active_device_ids);
        for removed in s
            .cached_devices
            .iter()
            .filter(|d| !active_device_ids.contains(&d.device_id))
        {
            self.revoke_controller(Some(&removed.device_id)).await;
        }

        let mut devices = list.devices;
        if !devices.iter().any(|d| d.device_id == id) {
            bail!("missing local registration")
        }
        if devices
            .iter()
            .any(|d| d.device_id == id && d.cert_sha256 != self.fingerprint())
        {
            self.reregister().await?;
        }
        let local_public_changed = self.set_local_public_ipv4(own_public_ipv4(id, &devices));
        let policy_gen = devices
            .iter()
            .find(|d| d.device_id == id)
            .context("local device missing")?
            .policy_gen;
        devices.retain(|d| d.device_id != id);
        let prev_peer_ips: Vec<_> = s.cached_devices.iter().map(peer_bypass_key).collect();
        self.update(|p| {
            p.remote_capture_uuids
                .retain(|id, _| active_device_ids.contains(id));
            p.paired_capture_devices
                .retain(|id| devices.iter().any(|d| d.device_id == *id));
            if p.active_target_device_id
                .as_ref()
                .is_some_and(|id| !devices.iter().any(|d| d.device_id == *id))
            {
                p.active_target_device_id = None
            }
            p.policy_gen = policy_gen;
            p.cached_devices = devices.clone()
        })?;
        let next_peer_ips: Vec<_> = devices.iter().map(peer_bypass_key).collect();
        if local_public_changed || prev_peer_ips != next_peer_ips {
            self.sync_proxy_bypass().await;
        }
        self.emit(IpcEvent::DevicesUpdated(devices.clone()));
        let cfg = self.capture_config();
        for removed in s
            .cached_devices
            .iter()
            .filter(|d| !active_device_ids.contains(&d.device_id))
        {
            self.clear_auto_pair_backoff(&removed.device_id);
            if !s.capture_bindings.contains_key(&removed.device_id) {
                self.remove_capture_binding(&removed.device_id, Some(&removed.name))
                    .await;
            }
        }
        for id in s
            .capture_bindings
            .keys()
            .filter(|id| !active_device_ids.contains(*id))
        {
            self.remove_capture_binding(id, None).await;
        }
        self.queue_auto_pairs(devices, capture_ctrl::credentials_configured(&cfg));
        Ok(())
    }

    // Keep spawning separate from the sync future: a stream claim can itself
    // await sync_devices when the host rejects a stale capability.
    fn queue_auto_pairs(self: &Shared, devices: Vec<DeviceSummary>, auto_pair_enabled: bool) {
        let now = Instant::now();
        for peer in devices {
            if !self.try_queue_auto_pair(&peer, auto_pair_enabled, now) {
                continue;
            }
            let app = self.clone();
            self.tasks.spawn(async move {
                let req = ConnectDeviceRequest {
                    mode: ConnectMode::Pair,
                    force_takeover: false,
                    app_name: None,
                    app_id: None,
                };
                let generation = app.ipc.read().unwrap().generation;
                let error = tokio::select! {
                    _ = app.stop.cancelled() => None,
                    result = launcher::connect_authorized(&app, &peer.device_id, req, generation, false) => result.err(),
                };
                app.finish_auto_pair(&peer, error.is_some(), Instant::now());
                if let Some(e) = error {
                    tracing::debug!("auto-pair: {e}");
                }
            });
        }
    }
}

const HEARTBEAT_OK_INTERVAL: Duration = Duration::from_secs(15);
const HEARTBEAT_FAIL_INTERVAL: Duration = Duration::from_secs(3);

pub(crate) async fn heartbeat_loop(state: Shared) {
    loop {
        let ok = tokio::select! {
            _=state.stop.cancelled()=>break,
            res=state.heartbeat()=>match res {
                Ok(()) => true,
                Err(e) => {
                    tracing::warn!("heartbeat: {e}");
                    false
                }
            }
        };
        let wait = if ok {
            HEARTBEAT_OK_INTERVAL
        } else {
            HEARTBEAT_FAIL_INTERVAL
        };
        tokio::select! {
            _=state.stop.cancelled()=>break,
            _=tokio::time::sleep(wait)=>{},
            _=state.heartbeat_now.notified()=>{}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn device(id: &str, online: bool, public: Option<&str>, ipv6: &[&str]) -> DeviceSummary {
        DeviceSummary {
            policy_gen: 0,
            proof_pubkey_b64: None,
            capabilities: None,
            device_id: id.into(),
            name: "Peer".into(),
            os: "windows".into(),
            cert_sha256: "cert".into(),
            mesh_ipv4: "10.126.1.2/24".into(),
            mesh_ip: Some("10.126.1.2".into()),
            public_ipv4: public.map(str::to_owned),
            ipv6_addrs: ipv6.iter().map(|s| (*s).to_owned()).collect(),
            lan_addrs: vec![],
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
            wol_enabled: false,
            online,
            last_seen: 0,
        }
    }

    #[test]
    fn peer_bypass_key_tracks_online_public_and_ipv6_changes() {
        let base = device("p1", true, Some("110.191.95.118"), &["240e:476:1::1"]);
        let key = peer_bypass_key(&base);
        assert_eq!(key, peer_bypass_key(&base.clone()));
        let mut offline = base.clone();
        offline.online = false;
        assert_ne!(key, peer_bypass_key(&offline));
        let mut moved = base.clone();
        moved.public_ipv4 = Some("110.191.95.119".into());
        assert_ne!(key, peer_bypass_key(&moved));
        let mut v6 = base.clone();
        v6.ipv6_addrs.push("240e:476:1::2".into());
        assert_ne!(key, peer_bypass_key(&v6));
        let mut unrelated = base.clone();
        unrelated.name = "Renamed".into();
        unrelated.last_seen = 42;
        assert_eq!(key, peer_bypass_key(&unrelated));
    }

    #[test]
    fn own_public_ipv4_comes_from_the_entry_removed_as_self() {
        let own = device("self", true, Some(" 110.191.95.118 "), &[]);
        let peer = device("p1", true, Some("203.0.113.9"), &[]);
        let devices = [peer.clone(), own.clone()];
        assert_eq!(
            own_public_ipv4("self", &devices),
            Some("110.191.95.118".parse().unwrap())
        );
        let mut dropping = own;
        dropping.public_ipv4 = Some("not-an-ip".into());
        assert_eq!(own_public_ipv4("self", &[peer, dropping]), None);
        assert_eq!(own_public_ipv4("self", &[]), None);
    }
}
