//! Versioned HTTP API and optional in-process TLS.
use crate::{
    auth::{self, unauthorized, Bearer},
    db, now, reject, sync, ApiError, AppState,
};
use anyhow::{Context, Result};
use axum::{
    extract::{ConnectInfo, Extension, FromRequestParts, Path, State},
    http::{header, request::Parts, HeaderMap, HeaderValue, StatusCode},
    middleware,
    response::Response,
    routing::{delete, get, post},
    Json, Router,
};
use hyper_util::{
    rt::{TokioExecutor, TokioIo},
    server::conn::auto::Builder,
    service::TowerToHyperService,
};
use moondrop_core::{
    config::CoordRole,
    crypto::{
        build_server_tls_config, load_or_generate_cert, sign_capability_ticket,
        sign_terminal_ticket, sign_transfer_ticket_ed25519, ScopedTicketClaims,
        TerminalTicketClaims, TransferTicketClaims, TERMINAL_TICKET_MAX_TTL_SECS,
        TERMINAL_TICKET_PURPOSE,
    },
    protocol::*,
};
use rusqlite::{params, OptionalExtension, TransactionBehavior::Immediate};
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use uuid::Uuid;

#[derive(Clone, Copy)]
struct PeerSocketAddr(SocketAddr);

struct ObservedPeer(Option<SocketAddr>);

impl<S: Send + Sync> FromRequestParts<S> for ObservedPeer {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let addr = parts
            .extensions
            .get::<PeerSocketAddr>()
            .map(|p| p.0)
            .or_else(|| {
                parts
                    .extensions
                    .get::<ConnectInfo<SocketAddr>>()
                    .map(|c| c.0)
            });
        Ok(Self(addr))
    }
}

fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    !ip.is_private()
        && !ip.is_loopback()
        && !ip.is_link_local()
        && !ip.is_unspecified()
        && !ip.is_multicast()
        && !ip.is_broadcast()
        && !matches!(ip.octets(), [198, 18 | 19, ..])
}

fn observed_public_ipv4(peer: Option<SocketAddr>, headers: &HeaderMap) -> Option<String> {
    if let Some(addr) = peer {
        let canonical = addr.ip().to_canonical();
        if let IpAddr::V4(v4) = canonical {
            if is_public_ipv4(v4) {
                return Some(v4.to_string());
            }
        }
        // Only trust forwarding headers from a local reverse proxy on loopback.
        if canonical.is_loopback() {
            for key in ["x-real-ip", "x-forwarded-for"] {
                if let Some(raw) = headers.get(key).and_then(|v| v.to_str().ok()) {
                    for part in raw.split(',') {
                        let candidate = part.trim().trim_matches(['[', ']']);
                        if let Ok(ip) = candidate.parse::<IpAddr>() {
                            if let IpAddr::V4(v4) = ip.to_canonical() {
                                if is_public_ipv4(v4) {
                                    return Some(v4.to_string());
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    None
}

type App = State<Arc<AppState>>;
type Reply<T> = Result<Json<T>, ApiError>;

async fn standby_read_only() -> ApiError {
    db::read_only().into()
}

pub async fn build_app(state: Arc<AppState>) -> Router {
    // Reject writes before body parsing, authentication or password hashing.
    // On the primary, invitations remain a local administrator operation.
    let writes = match state.config.role {
        CoordRole::Primary => Router::new()
            .route("/auth/register", post(register))
            .route("/devices/register", post(register_device))
            .route("/devices/{id}", delete(revoke)),
        CoordRole::Standby => Router::new()
            .route("/auth/register", post(standby_read_only))
            .route("/devices/register", post(standby_read_only))
            .route("/devices/{id}", delete(standby_read_only))
            .route("/invites", post(standby_read_only)),
    };
    let api = writes
        .route("/health", get(health))
        .route("/auth/login", post(login))
        .route("/auth/refresh", post(refresh))
        .route("/devices/{id}/heartbeat", post(heartbeat))
        .route("/devices", get(devices))
        .route("/tickets/transfer", post(ticket))
        .route("/tickets/capability", post(capability_ticket))
        .route("/terminal/ticket", post(terminal_ticket))
        .route("/sync/snapshot", get(sync::snapshot))
        .layer(middleware::map_response(
            |mut response: Response| async move {
                // Account credentials and snapshot contents must not be cached by proxies.
                response
                    .headers_mut()
                    .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
                response
            },
        ));
    Router::new().nest("/api/v1", api).with_state(state)
}

/// Serve HTTP behind a trusted proxy, or terminate TLS when both PEM paths are set.
pub async fn serve(state: Arc<AppState>) -> Result<()> {
    let listener = TcpListener::bind(&state.config.listen_addr).await?;
    serve_on(state, listener).await
}

/// As with serve, but with a pre-bound socket for embedding or ephemeral ports.
pub async fn serve_on(state: Arc<AppState>, listener: TcpListener) -> Result<()> {
    let cfg = &state.config;
    let app = build_app(state.clone()).await;
    let tls = match (&cfg.tls_cert_path, &cfg.tls_key_path) {
        (Some(cert), Some(key)) => {
            let identity = load_or_generate_cert(cert, key)?;
            let server = build_server_tls_config(&identity.cert_pem, &identity.key_pem)?;
            Some(TlsAcceptor::from(Arc::new(server)))
        }
        _ => None,
    };
    eprintln!(
        "MoonDrop {:?} listening on {}",
        cfg.role,
        listener.local_addr()?
    );
    let serving = serve_connections(listener, app, tls);
    if cfg.role == CoordRole::Standby {
        sync::validate_settings(cfg)?;
        // Tie the replication loop to the lifetime of this server.
        tokio::select! {
            result = serving => result,
            _ = sync::run(state) => anyhow::bail!("replication loop stopped"),
        }
    } else {
        serving.await
    }
}

async fn serve_connections(
    listener: TcpListener,
    app: Router,
    tls: Option<TlsAcceptor>,
) -> Result<()> {
    let Some(acceptor) = tls else {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await?;
        return Ok(());
    };
    loop {
        let (socket, peer_addr) = listener.accept().await?;
        let acceptor = acceptor.clone();
        let peer_app = app.clone().layer(Extension(PeerSocketAddr(peer_addr)));
        let service = TowerToHyperService::new(peer_app);
        tokio::spawn(async move {
            if let Ok(Ok(stream)) =
                tokio::time::timeout(Duration::from_secs(10), acceptor.accept(socket)).await
            {
                if let Err(error) = Builder::new(TokioExecutor::new())
                    .serve_connection_with_upgrades(TokioIo::new(stream), service)
                    .await
                {
                    eprintln!("TLS connection failed: {error}");
                }
            }
        });
    }
}

async fn health(State(state): App) -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok".into(),
        role: state.config.role,
        server_time: now(),
        version: env!("CARGO_PKG_VERSION").into(),
    })
}

fn invalid_invite() -> anyhow::Error {
    reject(
        StatusCode::FORBIDDEN,
        "invalid, expired or exhausted invite",
    )
}

async fn register(State(state): App, Json(req): Json<RegisterRequest>) -> Reply<AuthResponse> {
    let RegisterRequest {
        username,
        password,
        invite_code,
    } = req;
    auth::validate_credentials(&username, &password)?;
    if invite_code.trim().is_empty() {
        return Err(invalid_invite().into());
    }
    // Avoid expensive password hashing for arbitrary requests. Only the
    // conditional UPDATE below is authoritative under concurrent registration.
    let invite = state
        .with_db(move |db, _| {
            let valid: bool = db.query_row(
                "SELECT EXISTS(SELECT 1 FROM invites WHERE code=?1
            AND used_count < max_uses AND (expires_at IS NULL OR expires_at > ?2))",
                params![invite_code, now()],
                |row| row.get(0),
            )?;
            if !valid {
                return Err(invalid_invite());
            }
            Ok(invite_code)
        })
        .await?;
    let hash = state
        .password_task(move || auth::hash_password(&password))
        .await?;
    Ok(Json(
        state
            .with_db(move |conn, cfg| {
                let tx = conn.transaction_with_behavior(Immediate)?;
                let used = tx.execute(
                    "UPDATE invites SET used_count=used_count+1 WHERE code=?1
            AND used_count < max_uses AND (expires_at IS NULL OR expires_at > ?2)",
                    params![invite, now()],
                )?;
                if used != 1 {
                    return Err(invalid_invite());
                }
                let account = db::insert_user(&tx, &username, &hash)?;
                let response = auth::issue(&tx, cfg, &account)?;
                db::commit_primary(tx)?;
                Ok(response)
            })
            .await?,
    ))
}

async fn login(State(state): App, Json(req): Json<LoginRequest>) -> Reply<AuthResponse> {
    auth::validate_credentials(&req.username, &req.password)?;
    let (id, hash): (String, String) = state
        .with_db(move |db, _| {
            db.query_row(
                "SELECT id,password_hash FROM users WHERE username=?1",
                [req.username],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?
            .ok_or_else(unauthorized)
        })
        .await?;
    let checked = state
        .password_task(move || {
            if !auth::verify_password(&req.password, &hash) {
                return Err(unauthorized());
            }
            Ok(hash)
        })
        .await?;
    Ok(Json(
        state
            .with_db(move |db, cfg| {
                let tx = db.transaction_with_behavior(Immediate)?;
                // A standby may have installed a new snapshot during password verification.
                let unchanged: bool = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM users WHERE id=?1 AND password_hash=?2)",
                    params![id, checked],
                    |r| r.get(0),
                )?;
                if !unchanged {
                    return Err(unauthorized());
                }
                let response = auth::issue(&tx, cfg, &id)?;
                tx.commit()?;
                Ok(response)
            })
            .await?,
    ))
}

async fn refresh(State(state): App, Json(req): Json<RefreshRequest>) -> Reply<AuthResponse> {
    Ok(Json(
        state
            .with_db(move |db, cfg| {
                let tx = db.transaction_with_behavior(Immediate)?;
                let account: String = tx
                    .query_row(
                        "UPDATE refresh_tokens SET revoked=1 WHERE token_hash=?1
            AND revoked=0 AND expires_at>?2 RETURNING user_id",
                        params![auth::token_hash(&req.refresh_token), now()],
                        |row| row.get(0),
                    )
                    .optional()?
                    .ok_or_else(unauthorized)?;
                let response = auth::issue(&tx, cfg, &account)?;
                tx.commit()?;
                Ok(response)
            })
            .await?,
    ))
}

fn validated_role(
    capabilities: Option<&DeviceCapabilities>,
    port: u16,
) -> Result<DeviceCapabilities> {
    let role = capabilities.cloned().unwrap_or_default();
    if role.version != 1 || (port == 0 && !role.is_pure_controller()) {
        return Err(reject(
            StatusCode::BAD_REQUEST,
            "invalid device capabilities or transfer port",
        ));
    }
    Ok(role)
}

async fn register_device(
    State(state): App,
    caller: Bearer,
    Json(req): Json<DeviceRegisterRequest>,
) -> Reply<DeviceRegisterResponse> {
    if req.name.trim().is_empty()
        || req.os.trim().is_empty()
        || req.cert_sha256.len() != 64
        || !req.cert_sha256.bytes().all(|c| c.is_ascii_hexdigit())
    {
        return Err(reject(StatusCode::BAD_REQUEST, "invalid device information").into());
    }
    Ok(Json(state.with_db(move |conn, cfg| {
        let tx = conn.transaction_with_behavior(Immediate)?;
        let user = caller.user(&tx)?;
        let id = req.device_id.unwrap_or_else(|| Uuid::new_v4().to_string());
        if id.is_empty() || id.len() > 128 || !id.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_')) {
            return Err(reject(StatusCode::BAD_REQUEST, "invalid device id"));
        }
        let existing: Option<(String, String, Option<String>)> = tx.query_row(
            "SELECT user_id,mesh_ipv4,capabilities_json FROM devices WHERE id=?1",
            [&id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).optional()?;
        let re_enrolled = existing.is_some();
        let (ip, previous) = match existing {
            Some((owner, ip, previous)) if owner == user => (ip, previous),
            Some(_) => return Err(reject(StatusCode::FORBIDDEN, "device belongs to another account")),
            None => (db::next_ip(&tx, &user)?, None),
        };
        let capabilities = req.capabilities.or(db::decode_capabilities(previous.as_deref())?);
        let role = validated_role(capabilities.as_ref(), req.transfer_port)?;
        let token = auth::random_token();
        let ts = now();
        tx.execute("INSERT INTO devices(id,user_id,name,os,cert_sha256,device_token_hash,mesh_ipv4,
            transfer_port,allow_control,allow_file_drop,wol_enabled,last_seen,created_at,updated_at,
            proof_pubkey_b64,capabilities_json)
            VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?12,?12,?13,?14)
            ON CONFLICT(id) DO UPDATE SET name=excluded.name,os=excluded.os,cert_sha256=excluded.cert_sha256,
            device_token_hash=excluded.device_token_hash,transfer_port=excluded.transfer_port,
            allow_control=excluded.allow_control,allow_file_drop=excluded.allow_file_drop,
            proof_pubkey_b64=COALESCE(excluded.proof_pubkey_b64,devices.proof_pubkey_b64),
            capabilities_json=excluded.capabilities_json,policy_gen=devices.policy_gen+1,
            terminal_ready=0,capture_online=0,capture_busy=0,allow_clipboard_read=0,allow_clipboard_write=0,
            active_controller_device_id=NULL,active_controller_name=NULL,
            wol_enabled=excluded.wol_enabled,last_seen=excluded.last_seen,updated_at=excluded.updated_at,revoked=0",
            params![id, user, req.name, req.os, req.cert_sha256.to_ascii_lowercase(), auth::token_hash(&token),
                ip, req.transfer_port, req.allow_control && (role.can_host_capture || role.can_host_terminal),
                req.allow_file_drop && role.can_receive_drop, req.wol_enabled, ts, req.proof_pubkey_b64,
                capabilities.as_ref().map(serde_json::to_string).transpose()?])?;
        if re_enrolled {
            tx.execute(
                "UPDATE users SET revocation_gen=revocation_gen+1,updated_at=?1 WHERE id=?2",
                params![ts, user],
            )?;
        }
        let (_, mesh_config) = db::account_config(&tx, cfg, &user, Some(ip))?;
        let ticket_verify_public_key_b64 = db::public_key(&tx)?;
        db::commit_primary(tx)?;
        Ok(DeviceRegisterResponse { device_id: id, device_token: token, mesh_config, ticket_verify_public_key_b64 })
    }).await?))
}

async fn heartbeat(
    State(state): App,
    Path(id): Path<String>,
    caller: Bearer,
    ObservedPeer(peer_addr): ObservedPeer,
    headers: HeaderMap,
    Json(update): Json<DeviceHeartbeatWithPolicy>,
) -> Result<StatusCode, ApiError> {
    let observed_ip = observed_public_ipv4(peer_addr, &headers);
    state.with_db(move |db, cfg| {
        let tx = db.transaction_with_behavior(Immediate)?;
        let (user, device) = caller.device(&tx)?;
        if device != id { return Err(unauthorized()); }
        let req = update.heartbeat;
        let old = db::device_policy(&tx, &user, &id)?;
        let primary = cfg.role == CoordRole::Primary;
        // An authenticated primary heartbeat may pin a legacy device's first
        // key. Rotation requires account re-enrollment and a revocation bump.
        if let Some(key) = &req.proof_pubkey_b64 {
            if old.proof_key.as_ref().is_some_and(|k| k != key) || (!primary && old.proof_key.is_none()) {
                return Err(reject(StatusCode::FORBIDDEN, "device proof key mismatch"));
            }
        }
        if req.capabilities.as_ref().is_some_and(|c| c.version != 1) {
            return Err(reject(StatusCode::BAD_REQUEST, "unknown capability version"));
        }
        let capabilities = if primary {
            req.capabilities.or_else(|| old.capabilities.clone())
        } else {
            old.capabilities.clone()
        };
        let role = validated_role(capabilities.as_ref(), req.transfer_port)?;
        let session = serde_json::to_value(req.session_state)?;
        // Standby heartbeats may only update presence. In particular,
        // terminal readiness now authorizes issuance and is primary-owned.
        if primary {
            let control = req.allow_control && (role.can_host_capture || role.can_host_terminal);
            let files = req.allow_file_drop && role.can_receive_drop;
            let read = update.allow_clipboard_read && !role.is_pure_controller();
            let write = update.allow_clipboard_write && !role.is_pure_controller();
            let terminal = req.terminal_ready && role.can_host_terminal;
            let changed = old.capabilities != capabilities || old.allow_control != control
                || old.allow_file_drop != files || old.allow_clipboard_read != read
                || old.allow_clipboard_write != write || old.terminal_ready != terminal;
            tx.execute("UPDATE devices SET allow_control=?1,allow_file_drop=?2,wol_enabled=?3,
                allow_clipboard_read=?4,allow_clipboard_write=?5,terminal_ready=?6,
                proof_pubkey_b64=COALESCE(proof_pubkey_b64,?7),capabilities_json=?8,
                policy_gen=policy_gen+?9,transfer_port=?10 WHERE id=?11",
                params![control,files,req.wol_enabled,read,write,terminal,req.proof_pubkey_b64,
                    capabilities.as_ref().map(serde_json::to_string).transpose()?,changed,req.transfer_port,id])?;
        }
        tx.execute("UPDATE devices SET ipv6_addrs_json=?1,lan_addrs_json=?2,mac_addrs_json=?3,mesh_ip=?4,
            transfer_port=?5,session_state=?6,capture_online=?7,capture_port=?8,capture_busy=?9,
            active_controller_device_id=?10,active_controller_name=?11,last_seen=?12,updated_at=?12,
            public_ipv4=COALESCE(?13, public_ipv4)
            WHERE id=?14 AND revoked=0",
            params![serde_json::to_string(&req.ipv6_addrs)?, serde_json::to_string(&req.lan_addrs)?,
                serde_json::to_string(&req.mac_addrs)?, req.mesh_ip, req.transfer_port,
                session.as_str().context("invalid session state")?, req.capture_online && role.can_host_capture,
                if role.can_host_capture {req.capture_port} else {0}, req.capture_busy && role.can_host_capture,
                req.active_controller_device_id.filter(|_| role.can_host_capture),
                req.active_controller_name.filter(|_| role.can_host_capture), now(), observed_ip, id])?;
        if primary {
            db::commit_primary(tx)?;
        } else {
            tx.commit()?;
        }
        Ok(())
    }).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn devices(State(state): App, caller: Bearer) -> Reply<DeviceListResponse> {
    Ok(Json(
        state
            .with_db(move |conn, _| {
                let tx = conn.transaction()?;
                let user = caller.account(&tx)?;
                let time = now();
                let devices = db::list_devices(&tx, &user, time)?;
                let revocation_gen = db::user_revocation_gen(&tx, &user)?;
                tx.commit()?;
                Ok(DeviceListResponse {
                    devices,
                    server_time: time,
                    revocation_gen,
                })
            })
            .await?,
    ))
}

async fn revoke(
    State(state): App,
    Path(id): Path<String>,
    caller: Bearer,
) -> Result<StatusCode, ApiError> {
    state.with_db(move |db, _| {
        let tx = db.transaction_with_behavior(Immediate)?;
        let user = caller.user(&tx)?;
        let ts = now();
        let n = tx.execute("UPDATE devices SET revoked=1,updated_at=?1 WHERE id=?2 AND user_id=?3 AND revoked=0",
            params![ts, id, user])?;
        if n == 0 { return Err(reject(StatusCode::NOT_FOUND, "device not found")); }
        tx.execute(
            "UPDATE users SET revocation_gen=revocation_gen+1,updated_at=?1 WHERE id=?2",
            params![ts, user],
        )?;
        db::commit_primary(tx)?;
        Ok(())
    }).await?;
    Ok(StatusCode::NO_CONTENT)
}

impl db::DevicePolicy {
    fn allows(&self, scope: Capability) -> bool {
        use Capability::*;
        let role = self.capabilities.clone().unwrap_or_default();
        if role.version != 1 || role.is_pure_controller() {
            return false;
        }
        match scope {
            Probe => {
                self.allow_control
                    || self.allow_file_drop
                    || self.allow_clipboard_read
                    || self.allow_clipboard_write
            }
            FileDrop | SharedRead | SharedWrite => self.allow_file_drop && role.can_receive_drop,
            ClipboardRead => self.allow_clipboard_read,
            ClipboardWrite => self.allow_clipboard_write,
            CapturePair | CaptureLaunch | CaptureTakeover | PowerControl | SystemHotkey => {
                self.allow_control && role.can_host_capture
            }
            TerminalOpen => self.allow_control && role.can_host_terminal && self.terminal_ready,
        }
    }
}

enum TicketKind {
    LegacyTransfer,
    Terminal,
    Scoped(Vec<Capability>),
}

async fn ticket(
    State(state): App,
    caller: Bearer,
    Json(req): Json<TransferTicketRequest>,
) -> Reply<TransferTicketResponse> {
    let kind = if req.scopes.is_empty() {
        TicketKind::LegacyTransfer
    } else {
        TicketKind::Scoped(req.scopes)
    };
    issue_ticket(state, caller, req.target_device_id, kind)
        .await
        .map(Json)
}

async fn capability_ticket(
    State(state): App,
    caller: Bearer,
    Json(req): Json<CapabilityTicketRequest>,
) -> Reply<CapabilityTicketResponse> {
    issue_ticket(
        state,
        caller,
        req.target_device_id,
        TicketKind::Scoped(req.scopes),
    )
    .await
    .map(Json)
}

async fn terminal_ticket(
    State(state): App,
    caller: Bearer,
    Json(req): Json<TerminalTicketRequest>,
) -> Reply<TerminalTicketResponse> {
    let response = issue_ticket(state, caller, req.target_device_id, TicketKind::Terminal).await?;
    Ok(Json(TerminalTicketResponse {
        ticket: response.ticket,
        expires_at: response.expires_at,
    }))
}

/// Resolve membership, policy, identity and signing key against one snapshot.
/// A scoped request never falls back to a less restrictive ticket format.
async fn issue_ticket(
    state: Arc<AppState>,
    caller: Bearer,
    target_device_id: String,
    kind: TicketKind,
) -> Result<TransferTicketResponse, ApiError> {
    let issuer = state.clone();
    Ok(state
        .with_db(move |conn, _| {
            let tx = conn.transaction()?;
            sync::require_fresh(&issuer)?;
            let (account_id, source_device_id) = caller.device(&tx)?;
            let source = db::device_policy(&tx, &account_id, &source_device_id)?;
            let target = db::device_policy(&tx, &account_id, &target_device_id)?;
            let denied = || reject(StatusCode::FORBIDDEN, "requested operation unavailable");
            if !source.capabilities.unwrap_or_default().can_control {
                return Err(denied());
            }
            let revocation_gen = db::user_revocation_gen(&tx, &account_id)?;
            let key = db::signing_key(&tx)?;
            let iat = now();
            // Terminal v1 denies unknown fields. Proof-aware sources always use
            // the explicitly versioned, signed TerminalOpen scope instead.
            let kind = match kind {
                TicketKind::Terminal if source.proof_key.is_some() => {
                    TicketKind::Scoped(vec![Capability::TerminalOpen])
                }
                other => other,
            };
            let (ticket, expires_at) = match kind {
                TicketKind::LegacyTransfer => {
                    if !(target.allow_file_drop || target.allow_control)
                        || target.capabilities.unwrap_or_default().is_pure_controller()
                    {
                        return Err(denied());
                    }
                    let exp = iat + 600;
                    let claims = TransferTicketClaims {
                        account_id,
                        source_device_id,
                        target_device_id,
                        exp,
                        nonce: auth::random_token(),
                    };
                    (sign_transfer_ticket_ed25519(&key, &claims), exp)
                }
                TicketKind::Terminal => {
                    if !target.allow_control
                        || !target.capabilities.unwrap_or_default().can_host_terminal
                    {
                        return Err(denied());
                    }
                    let exp = iat + TERMINAL_TICKET_MAX_TTL_SECS;
                    let claims = TerminalTicketClaims {
                        purpose: TERMINAL_TICKET_PURPOSE.into(),
                        user_id: account_id,
                        source_device_id,
                        target_device_id,
                        jti: Uuid::new_v4().to_string(),
                        iat,
                        exp,
                        revocation_gen,
                    };
                    (sign_terminal_ticket(&key, &claims), exp)
                }
                TicketKind::Scoped(scopes) => {
                    if scopes.is_empty()
                        || scopes
                            .iter()
                            .enumerate()
                            .any(|(i, s)| scopes[..i].contains(s))
                    {
                        return Err(reject(StatusCode::BAD_REQUEST, "empty or duplicate scopes"));
                    }
                    if scopes.iter().any(|s| {
                        !target.allows(*s)
                            || (s.requires_online_authority() && source.proof_key.is_none())
                    }) {
                        return Err(denied());
                    }
                    let exp = iat + ScopedTicketClaims::max_ttl_secs(&scopes);
                    let claims = ScopedTicketClaims {
                        version: 2,
                        account_id,
                        source_device_id,
                        target_device_id,
                        scopes,
                        iat,
                        exp,
                        jti: Uuid::new_v4().to_string(),
                        revocation_gen,
                        policy_gen: target.policy_gen,
                        source_proof_pubkey_b64: source.proof_key,
                    };
                    (sign_capability_ticket(&key, &claims)?, exp)
                }
            };
            tx.commit()?;
            Ok(TransferTicketResponse { ticket, expires_at })
        })
        .await?)
}
