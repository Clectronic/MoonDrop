//! Authenticated peer transport, durable per-transfer staging, capture control,
//! and domain-separated TLS 1.3 emergency terminal endpoints (`/p2p/v1/*`).
use crate::{
    bad_request, bearer, capture_ctrl, host_probe, now, power_policy, shared_drive,
    state::{atomic_write, Controller, LeasePhase, Shared},
    terminal_mgr::{
        PeerTerminalChallengeResponse, PeerTerminalIoRequest, PeerTerminalIoResponse,
        PeerTerminalOpenRequest, PeerTerminalOpenResponse, PeerTlsBinding, TerminalApiError,
        TerminalResizeRequest, TLS_EXPORTER_LABEL,
    },
    ApiError, Reply,
};
use anyhow::{ensure, Context, Result};
use axum::{
    body::Bytes,
    extract::{DefaultBodyLimit, MatchedPath, Path, Query, Request, State},
    http::{HeaderMap, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{delete, get, post, put},
    Extension, Json, Router,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use ed25519_dalek::VerifyingKey;
use hyper_util::{
    rt::{TokioExecutor, TokioIo},
    server::conn::auto::Builder,
    service::TowerToHyperService,
};
use ipnet::IpNet;
use moondrop_core::{
    config::{ConflictPolicy, DaemonConfig},
    crypto::{self, verify_transfer_ticket, TransferTicketClaims},
    path_guard::{
        extract_tar_safely, resolve_collision_path, validate_single_name, TarExtractLimits,
    },
    protocol::*,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fs::{self, File, OpenOptions},
    io::{self, Write},
    net::IpAddr,
    path::{Path as FsPath, PathBuf},
    sync::{Arc, Mutex, Weak},
    time::Duration,
};
use tokio::{net::TcpListener, sync::Mutex as AsyncMutex, time::timeout};
use tokio_rustls::rustls::ProtocolVersion;
use uuid::Uuid;

pub const MAX_CHUNK: u32 = 16 * 1024 * 1024;

pub fn allowed(ip: IpAddr, rules: &[String]) -> bool {
    rules.is_empty()
        || rules.iter().any(|s| {
            s.parse::<IpNet>()
                .is_ok_and(|net| net.contains(&ip.to_canonical()) || net.contains(&ip))
        })
}

fn terminal_err(err: TerminalApiError) -> Response {
    match err {
        TerminalApiError::Status(code, msg) => {
            (code, Json(serde_json::json!({"error": msg}))).into_response()
        }
        TerminalApiError::HostKeyUntrusted(_) | TerminalApiError::HostKeyChanged(_) => (
            StatusCode::CONFLICT,
            Json(serde_json::json!({"error": "host key conflict"})),
        )
            .into_response(),
    }
}

pub(crate) async fn serve(state: Shared, listener: TcpListener) {
    let transfer_routes = Router::new()
        .route("/p2p/v1/ping", get(ping))
        .route("/p2p/v1/sessions", post(create))
        .route(
            "/p2p/v1/sessions/{id}/chunks",
            put(chunk).layer(DefaultBodyLimit::max(MAX_CHUNK as usize)),
        )
        .route("/p2p/v1/sessions/{id}/complete", post(complete))
        .route("/p2p/v1/sessions/{id}", delete(cancel))
        .route("/p2p/v1/capture/auto-pair", post(pair))
        .route("/p2p/v1/capture/claim", post(claim))
        .route("/p2p/v1/capture/lease", post(lease_event))
        .route("/p2p/v1/capture/fec", post(capture_fec))
        .route("/p2p/v1/capture/takeover", post(takeover))
        .route("/p2p/v1/capture/unpair", post(unpair))
        .route("/p2p/v1/capture/apps", get(capture_apps))
        .route("/p2p/v1/capture/display-mode", post(capture_display_mode))
        .route(
            "/p2p/v1/capture/encoder-profile",
            post(capture_encoder_profile),
        )
        .route("/p2p/v1/power", post(system_power))
        .route(
            "/p2p/v1/power/policy",
            get(get_power_policy).put(put_power_policy),
        )
        .route("/p2p/v1/shared/download", get(shared_get_file))
        .route(
            "/p2p/v1/shared/upload",
            put(shared_put_file).layer(DefaultBodyLimit::max(MAX_CHUNK as usize)),
        )
        .route(
            "/p2p/v1/clipboard",
            get(get_clipboard_text)
                .post(set_clipboard_text)
                .layer(DefaultBodyLimit::max(1024 * 1024 + 4096)),
        )
        .route("/p2p/v1/system/power", post(system_power))
        .route("/p2p/v1/system/hotkey", post(system_hotkey))
        .route(
            "/p2p/v1/system/power-policy",
            get(get_power_policy).put(put_power_policy),
        )
        .route("/p2p/v1/shared/info", get(shared_info))
        .route("/p2p/v1/shared/list", get(shared_list))
        .route("/p2p/v1/shared/mkdir", post(shared_mkdir))
        .route("/p2p/v1/shared/entry", delete(shared_delete))
        .route(
            "/p2p/v1/shared/file",
            get(shared_get_file)
                .put(shared_put_file)
                .layer(DefaultBodyLimit::max(MAX_CHUNK as usize)),
        )
        .route(
            "/p2p/v1/clipboard/text",
            get(get_clipboard_text)
                .post(set_clipboard_text)
                .layer(DefaultBodyLimit::max(1024 * 1024 + 4096)),
        )
        .layer(middleware::from_fn_with_state(state.clone(), authenticate))
        .with_state(state.clone());

    // TerminalOpen has a separate challenge, TLS exporter and trusted proof verifier.
    let terminal_routes = Router::new()
        .route("/p2p/v1/terminal/challenge", post(terminal_challenge))
        .route("/p2p/v1/terminal/open", post(terminal_open))
        .route(
            "/p2p/v1/terminal/{sid}/io",
            post(terminal_io).layer(DefaultBodyLimit::max(128 * 1024)),
        )
        .route("/p2p/v1/terminal/{sid}/resize", post(terminal_resize))
        .route("/p2p/v1/terminal/{sid}", delete(terminal_delete))
        .with_state(state.clone());

    let app = transfer_routes.merge(terminal_routes);

    loop {
        let accepted = tokio::select! {
            _=state.stop.cancelled()=>break,
            res=listener.accept()=>res
        };
        let (socket, peer) = match accepted {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!("accept: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        if !allowed(peer.ip(), &state.config().allowed_cidrs) {
            continue;
        }
        let tls = state.acceptor();
        let stop = state.stop.clone();
        let base_app = app.clone();
        state.tasks.spawn(async move {
            let _ = socket.set_nodelay(true);
            let connection = async {
                if let Ok(Ok(stream)) = timeout(Duration::from_secs(8), tls.accept(socket)).await {
                    let (is_tls13, exporter, client_cert_sha256) = {
                        let conn = stream.get_ref().1;
                        let is_v13 = conn.protocol_version() == Some(ProtocolVersion::TLSv1_3);
                        let mut out = [0u8; 32];
                        let ok = is_v13
                            && conn
                                .export_keying_material(&mut out, TLS_EXPORTER_LABEL, None)
                                .is_ok();
                        let client_fp = conn
                            .peer_certificates()
                            .and_then(|certs| certs.first())
                            .map(|der| hex::encode(Sha256::digest(der.as_ref())));
                        (ok, out, client_fp)
                    };
                    let binding = PeerTlsBinding {
                        conn_id: Uuid::new_v4(),
                        peer_ip: peer.ip(),
                        is_tls13,
                        exporter,
                        client_cert_sha256,
                    };
                    let peer_app = base_app.layer(Extension(binding));
                    let service = TowerToHyperService::new(peer_app);
                    if let Err(e) = Builder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), service)
                        .await
                    {
                        tracing::debug!("peer connection: {e}");
                    }
                }
            };
            tokio::select! {_=stop.cancelled()=>{},_=connection=>{}}
        });
    }
}

pub(crate) fn verify_ticket_str(
    state: &Shared,
    token: &str,
    scope: Capability,
) -> Result<TransferTicketClaims> {
    let s = state.snapshot();
    let key = s
        .ticket_verify_public_key_b64
        .as_deref()
        .map(|raw| -> Result<_> {
            let bytes: [u8; 32] = STANDARD
                .decode(raw)?
                .try_into()
                .map_err(|_| anyhow::anyhow!("invalid signing key"))?;
            Ok(VerifyingKey::from_bytes(&bytes)?)
        })
        .transpose()?;
    let secret = s
        .mesh_config
        .as_ref()
        .map(|m| m.account_shared_secret.as_str());
    ensure!(token.len() <= 16384, "ticket too large");
    let target = s.device_id.as_deref().context("unregistered")?;
    let account = s.account_id.as_deref().context("logged out")?;
    let ts = now();
    let floor = state
        .terminal
        .min_revocation_gen()
        .max(s.min_revocation_gen);
    let (source, nonce, exp, domain) = if token.starts_with("moondrop-cap-v2.") {
        let c = crypto::verify_capability_ticket(
            key.as_ref().context("missing authority")?,
            token,
            account,
            target,
            scope,
            floor,
            ts,
        )?;
        ensure!(c.policy_gen == s.policy_gen, "policy changed");
        let peer = s.peer(&c.source_device_id)?;
        if scope.requires_online_authority() {
            ensure!(
                c.source_proof_pubkey_b64.is_some()
                    && c.source_proof_pubkey_b64 == peer.proof_pubkey_b64,
                "source binding changed"
            );
        }
        (c.source_device_id, c.jti, c.exp, "online")
    } else if token.starts_with("moondrop-offline-file-v1.") {
        ensure!(
            !scope.requires_online_authority(),
            "online authority required"
        );
        let c = crypto::verify_offline_file_lease(
            secret.context("no account secret")?,
            token,
            account,
            target,
            scope,
            floor,
            ts,
        )?;
        s.peer(&c.source_device_id)?;
        (c.source_device_id, c.nonce, c.exp, "offline")
    } else {
        // Unscoped legacy signatures can only discover a peer. No legacy shared secret.
        ensure!(
            scope == Capability::Probe && token.starts_with("ed25519."),
            "legacy scope denied"
        );
        let c = verify_transfer_ticket(key.as_ref(), None, token, account, target, ts)?;
        s.peer(&c.source_device_id)?;
        ensure!(c.exp <= ts + 300, "legacy ticket too long");
        (c.source_device_id, c.nonce, c.exp, "legacy")
    };
    // File ranges and simultaneous address probes share a bounded grant. Control actions
    // each consume one fresh JTI, across all HTTP connections.
    if scope.requires_online_authority() {
        state.consume_control_jti(&nonce, exp)?;
    } else {
        let limit = match scope {
            Capability::Probe => 64,
            Capability::FileDrop | Capability::SharedRead | Capability::SharedWrite => 65536,
            _ => 1,
        };
        ensure!(nonce.len() <= 128, "oversized ticket id");
        let mut used = state.used_tickets.lock().unwrap();
        let id = format!("{domain}/{nonce}");
        if used.len() >= 8192 {
            used.retain(|_, (until, _)| *until > ts);
        }
        ensure!(
            used.len() < 8192 || used.contains_key(&id),
            "replay cache full"
        );
        let entry = used.entry(id).or_insert((exp, 0));
        ensure!(entry.0 == exp && entry.1 < limit, "ticket replay");
        entry.1 += 1;
    }
    Ok(TransferTicketClaims {
        source_device_id: source,
        account_id: account.into(),
        target_device_id: target.into(),
        exp,
        nonce,
    })
}

fn route_scope(method: &axum::http::Method, path: &str) -> Option<Capability> {
    use Capability::*;
    Some(match (method.as_str(), path) {
        ("GET", "/p2p/v1/ping") => Probe,
        ("POST", "/p2p/v1/sessions" | "/p2p/v1/sessions/{id}/complete")
        | ("PUT", "/p2p/v1/sessions/{id}/chunks")
        | ("DELETE", "/p2p/v1/sessions/{id}") => FileDrop,
        (
            "GET",
            "/p2p/v1/shared/info"
            | "/p2p/v1/shared/list"
            | "/p2p/v1/shared/file"
            | "/p2p/v1/shared/download",
        ) => SharedRead,
        ("POST", "/p2p/v1/shared/mkdir")
        | ("PUT", "/p2p/v1/shared/file" | "/p2p/v1/shared/upload")
        | ("DELETE", "/p2p/v1/shared/entry") => SharedWrite,
        ("GET", "/p2p/v1/clipboard/text" | "/p2p/v1/clipboard") => ClipboardRead,
        ("POST", "/p2p/v1/clipboard/text" | "/p2p/v1/clipboard") => ClipboardWrite,
        ("POST", "/p2p/v1/capture/auto-pair" | "/p2p/v1/capture/unpair") => CapturePair,
        (
            "POST",
            "/p2p/v1/capture/claim"
            | "/p2p/v1/capture/display-mode"
            | "/p2p/v1/capture/encoder-profile"
            | "/p2p/v1/capture/fec"
            | "/p2p/v1/capture/lease",
        )
        | ("GET", "/p2p/v1/capture/apps") => CaptureLaunch,
        ("POST", "/p2p/v1/capture/takeover") => CaptureTakeover,
        ("POST", "/p2p/v1/system/power" | "/p2p/v1/power")
        | ("GET" | "PUT", "/p2p/v1/system/power-policy" | "/p2p/v1/power/policy") => PowerControl,
        ("POST", "/p2p/v1/system/hotkey") => SystemHotkey,
        _ => return None,
    })
}
fn enabled(
    scope: Capability,
    cfg: &DaemonConfig,
    clipboard: crate::state::ClipboardPolicy,
) -> bool {
    use Capability::*;
    match scope {
        Probe => true,
        FileDrop => cfg.allow_file_drop,
        SharedRead | SharedWrite => cfg.allow_file_drop && cfg.shared_drive_enabled,
        ClipboardRead => clipboard.allow_clipboard_read,
        ClipboardWrite => clipboard.allow_clipboard_write,
        CaptureLaunch | CapturePair | CaptureTakeover | PowerControl | SystemHotkey => {
            cfg.allow_control
        }
        TerminalOpen => false,
    }
}
async fn authenticate(
    State(state): State<Shared>,
    mut request: Request,
    next: Next,
) -> Result<Response, ApiError> {
    let scope = request
        .extensions()
        .get::<MatchedPath>()
        .and_then(|p| route_scope(request.method(), p.as_str()))
        .ok_or(ApiError(StatusCode::FORBIDDEN, "unclassified operation"))?;
    if !enabled(scope, &state.config(), state.snapshot().clipboard) {
        return Err(ApiError(StatusCode::FORBIDDEN, "disabled by host"));
    }
    let token = bearer(request.headers())
        .ok_or(ApiError(StatusCode::UNAUTHORIZED, "missing capability"))?
        .to_owned();
    // Read small privileged payloads before locking the capture generation.
    // A stalled sender cannot hold up expiry or policy revocation.
    if scope.requires_online_authority() {
        let (parts, body) = request.into_parts();
        let body = timeout(
            Duration::from_secs(5),
            axum::body::to_bytes(body, 1024 * 1024 + 4096),
        )
        .await
        .map_err(|_| bad_request("control request timed out"))?
        .map_err(|_| bad_request("invalid control payload"))?;
        request = Request::from_parts(parts, body.into());
    }
    let auth = verify_ticket_str(&state, &token, scope)
        .map_err(|_| ApiError(StatusCode::UNAUTHORIZED, "invalid capability"))?;
    if scope.requires_online_authority() {
        let current = state.snapshot();
        if auth.exp <= now()
            || current.account_id.as_ref() != Some(&auth.account_id)
            || current.peer(&auth.source_device_id).is_err()
            || !enabled(scope, &state.config(), current.clipboard)
        {
            return Err(ApiError(StatusCode::FORBIDDEN, "authorization changed"));
        }
    }
    request.extensions_mut().insert(auth);
    Ok(next.run(request).await)
}

// -----------------------------------------------------------------------------
// Peer Emergency Terminal Handlers (`/p2p/v1/terminal/*`)
// -----------------------------------------------------------------------------

async fn terminal_challenge(
    State(state): State<Shared>,
    Extension(binding): Extension<PeerTlsBinding>,
    headers: HeaderMap,
) -> Response {
    match state
        .terminal
        .issue_challenge(&state, &binding, bearer(&headers))
    {
        Ok(resp) => Json::<PeerTerminalChallengeResponse>(resp).into_response(),
        Err(err) => terminal_err(err),
    }
}

async fn terminal_open(
    State(state): State<Shared>,
    Extension(binding): Extension<PeerTlsBinding>,
    headers: HeaderMap,
    Json(req): Json<PeerTerminalOpenRequest>,
) -> Response {
    match state
        .terminal
        .open_host_session(&state, &binding, bearer(&headers), req)
        .await
    {
        Ok(resp)
            if state
                .terminal
                .ready_session(&state, &resp.session_id)
                .is_some() =>
        {
            Json::<PeerTerminalOpenResponse>(resp).into_response()
        }
        Ok(resp) => {
            state.terminal.reclaim_host_session(&resp.session_id);
            StatusCode::FORBIDDEN.into_response()
        }
        Err(err) => terminal_err(err),
    }
}

async fn terminal_io(
    State(state): State<Shared>,
    Extension(binding): Extension<PeerTlsBinding>,
    Path(sid): Path<String>,
    headers: HeaderMap,
    Json(req): Json<PeerTerminalIoRequest>,
) -> Response {
    match state
        .terminal
        .host_io(&binding, &sid, bearer(&headers), req)
        .await
    {
        Ok(resp) => Json::<PeerTerminalIoResponse>(resp).into_response(),
        Err(err) => terminal_err(err),
    }
}

async fn terminal_resize(
    State(state): State<Shared>,
    Extension(binding): Extension<PeerTlsBinding>,
    Path(sid): Path<String>,
    headers: HeaderMap,
    Json(req): Json<TerminalResizeRequest>,
) -> Response {
    match state
        .terminal
        .host_resize(&binding, &sid, bearer(&headers), req)
    {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(err) => terminal_err(err),
    }
}

async fn terminal_delete(
    State(state): State<Shared>,
    Extension(binding): Extension<PeerTlsBinding>,
    Path(sid): Path<String>,
    headers: HeaderMap,
) -> Response {
    match state.terminal.host_close(&binding, &sid, bearer(&headers)) {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(err) => terminal_err(err),
    }
}

type Auth = Extension<TransferTicketClaims>;

async fn ping(State(state): State<Shared>, Extension(auth): Auth) -> Json<PeerPingResponse> {
    let s = state.snapshot();
    let cfg = state.capture_config();
    let capture = capture_ctrl::probe_capture(&cfg).await;
    state.transfers.observe_host(capture.busy);
    let (busy, controller) = state.effective_busy_and_controller(&capture).await;
    let credentials = capture_ctrl::credentials_configured(&cfg);
    let capture_server_id = capture_ctrl::resolve_capture_server_id(&cfg, Some(&capture));
    let session_state = host_probe::session_state();
    Json(PeerPingResponse {
        device_id: s.device_id.unwrap_or_default(),
        device_name: s.device_name,
        session_state,
        capture_online: capture.online,
        capture_credentials_configured: Some(credentials),
        capture_busy: busy,
        terminal_ready: cfg.terminal.allows_source_device(&auth.source_device_id)
            && cfg.allow_control
            && session_state == SessionState::Active,
        active_controller_device_id: controller
            .as_ref()
            .map(|c| c.0.clone())
            .filter(|id| !id.is_empty()),
        active_controller_name: controller.map(|c| c.1),
        gamepad_driver_ready: Some(host_probe::gamepad_driver_ready()),
        virtual_display_ready: Some(host_probe::virtual_display_driver_ready()),
        shared_drive_enabled: Some(cfg.shared_drive_enabled),
        quic_port: state.quic_port(),
        capture_server_id,
        allow_control: cfg.allow_control,
        allow_file_drop: cfg.allow_file_drop,
        server_time: now(),
    })
}

async fn pair(
    State(state): State<Shared>,
    Extension(auth): Auth,
    headers: HeaderMap,
    Json(req): Json<CaptureAutoPairRequest>,
) -> Reply<CaptureAutoPairResponse> {
    if auth.source_device_id != req.client_device_id {
        return Err(ApiError(StatusCode::FORBIDDEN, "wrong client"));
    }
    let app = state.clone();
    state
        .tasks
        .spawn(async move { complete_pair(app, auth, headers, req).await })
        .await
        .context("capture grant task")?
}
async fn complete_pair(
    state: Shared,
    auth: TransferTicketClaims,
    headers: HeaderMap,
    req: CaptureAutoPairRequest,
) -> Reply<CaptureAutoPairResponse> {
    let _pair = state.capture_pairing.lock().await;
    if auth.exp <= now()
        || !state.config().allow_control
        || state.snapshot().peer(&auth.source_device_id).is_err()
    {
        return Err(ApiError(StatusCode::FORBIDDEN, "control disabled"));
    }
    let attempt = headers
        .get("x-pair-attempt")
        .and_then(|h| h.to_str().ok())
        .and_then(|v| Uuid::parse_str(v).ok())
        .unwrap_or_else(Uuid::new_v4)
        .to_string();
    let result = capture_ctrl::submit_pin(&state.capture_config(), &req.pin, &req.client_name)
        .await
        .map_err(|error| match error.downcast_ref::<reqwest::Error>() {
            Some(e)
                if matches!(
                    e.status(),
                    Some(StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN)
                ) =>
            {
                ApiError(StatusCode::UNPROCESSABLE_ENTITY, "本地采集控制凭据不正确")
            }
            Some(e) if e.is_connect() || e.is_timeout() => {
                ApiError(StatusCode::BAD_GATEWAY, "无法连接本机采集服务")
            }
            _ => bad_request("采集服务拒绝了配对请求，请重新配对"),
        })?;
    if let Some(uuid) = &result.capture_client_uuid {
        let snapshot = state.snapshot();
        if !state.config().allow_control
            || snapshot
                .capture_bindings
                .iter()
                .any(|(k, v)| k != &auth.source_device_id && v == uuid)
        {
            if !snapshot.capture_bindings.values().any(|v| v == uuid) {
                capture_ctrl::unpair_client_by_uuid(&state.capture_config(), uuid).await?;
            }
            return Err(ApiError(StatusCode::FORBIDDEN, "binding rejected"));
        }
        if let Some(previous) = snapshot
            .capture_bindings
            .get(&auth.source_device_id)
            .filter(|old| *old != uuid)
        {
            // Do not lose the only revocation handle for a previous pairing.
            let cfg = state.capture_config();
            if let Err(error) = capture_ctrl::unpair_client_by_uuid(&cfg, previous).await {
                capture_ctrl::unpair_client_by_uuid(&cfg, uuid).await?;
                return Err(error.into());
            }
        }
        let mut bound = false;
        let saved = state.update(|p| {
            if p.account_id.as_ref() == Some(&auth.account_id)
                && p.cached_devices
                    .iter()
                    .any(|d| d.device_id == auth.source_device_id)
            {
                p.capture_bindings
                    .insert(auth.source_device_id.clone(), uuid.clone());
                p.binding_attempts
                    .insert(auth.source_device_id.clone(), attempt);
                bound = true;
            }
        });
        if saved.is_err() || !bound {
            capture_ctrl::unpair_client_by_uuid(&state.capture_config(), uuid).await?;
            return Err(ApiError(StatusCode::FORBIDDEN, "capture binding rejected"));
        }
    }
    Ok(Json(result))
}

#[derive(Deserialize, Serialize, Clone, Copy, Debug)]
#[serde(rename_all = "snake_case")]
pub(crate) enum LeaseAction {
    Launch,
    FirstFrameConfirmed,
    Renew,
    Release,
}
#[derive(Deserialize, Serialize)]
pub(crate) struct LeaseEvent {
    pub session_id: String,
    pub auth_generation: String,
    pub action: LeaseAction,
}
async fn lease_event(
    State(state): State<Shared>,
    Extension(auth): Auth,
    Json(event): Json<LeaseEvent>,
) -> Result<StatusCode, ApiError> {
    let mut slot = state.controller.lock().await;
    let invalid = || ApiError(StatusCode::CONFLICT, "stale control lease");
    let c = slot
        .as_mut()
        .filter(|c| {
            c.matches(
                &auth.source_device_id,
                &event.session_id,
                &event.auth_generation,
            )
        })
        .ok_or_else(invalid)?;
    if !state.config().allow_control
        || state.snapshot().capture_bindings.get(&c.id) != Some(&c.capture_client_uuid)
    {
        return Err(invalid());
    }
    match event.action {
        LeaseAction::Launch => c.advance(LeasePhase::Launch).map_err(|_| invalid())?,
        LeaseAction::FirstFrameConfirmed => {
            c.advance(LeasePhase::FirstFrameConfirmed)
                .map_err(|_| invalid())?;
            c.advance(LeasePhase::Active)?;
        }
        LeaseAction::Renew if c.phase == LeasePhase::Active => {
            c.advance(LeasePhase::Active).map_err(|_| invalid())?
        }
        LeaseAction::Renew => return Err(invalid()),
        LeaseAction::Release => state.close_locked(&mut slot).await?,
    }
    Ok(StatusCode::NO_CONTENT)
}
fn reserve(
    state: &Shared,
    auth: &TransferTicketClaims,
    req: CaptureTakeoverRequest,
    headers: &HeaderMap,
) -> Result<Controller, ApiError> {
    let p = state.snapshot();
    let denied = || ApiError(StatusCode::FORBIDDEN, "missing capture binding");
    if !state.config().allow_control
        || p.device_id.as_ref() != Some(&auth.target_device_id)
        || p.account_id.as_ref() != Some(&auth.account_id)
        || p.peer(&auth.source_device_id).is_err()
    {
        return Err(denied());
    }
    let mut lease = Controller::new(req);
    lease.target_device_id = auth.target_device_id.clone();
    lease.capture_client_uuid = p
        .capture_bindings
        .get(&auth.source_device_id)
        .filter(|v| !v.is_empty())
        .cloned()
        .ok_or_else(denied)?;
    if let Some(mode) = headers.get("x-desktop-mode") {
        lease.desktop_mode =
            serde_json::from_str(&format!("\"{}\"", mode.to_str().map_err(|_| denied())?))
                .map_err(|_| denied())?;
    }
    lease.advance(LeasePhase::Reserve)?;
    Ok(lease)
}
fn configure(
    state: &Shared,
    mut lease: Controller,
    slot: &mut Option<Controller>,
    mut res: Response,
) -> Result<Response, ApiError> {
    lease.advance(LeasePhase::Configure)?;
    state.journal_lease(&lease)?;
    res.headers_mut()
        .insert("x-lease-generation", lease.auth_generation.parse().unwrap());
    res.headers_mut()
        .insert("x-lease-session", lease.session_id.parse().unwrap());
    *slot = Some(lease);
    state.transfers.host_starting();
    state.emit(IpcEvent::StatusUpdated);
    state.trigger_heartbeat();
    Ok(res)
}

fn busy_conflict(controller: Option<&Controller>) -> Response {
    let conflict = ConnectDeviceResponse {
        launched: false,
        route_used: None,
        rtt_ms: None,
        busy_controller_name: Some(
            controller.map_or_else(|| "Unknown controller".into(), |c| c.name.clone()),
        ),
        message: "capture host is busy".into(),
    };
    (StatusCode::CONFLICT, Json(conflict)).into_response()
}

async fn claim(
    State(state): State<Shared>,
    Extension(auth): Auth,
    headers: HeaderMap,
    Json(body): Json<CaptureClaimRequest>,
) -> Result<Response, ApiError> {
    if !body.requester_device_id.is_empty() && auth.source_device_id != body.requester_device_id {
        return Err(ApiError(StatusCode::FORBIDDEN, "wrong controller"));
    }
    let req = CaptureTakeoverRequest {
        requester_name: state
            .snapshot()
            .peer(&auth.source_device_id)
            .map(|peer| peer.name.clone())
            .unwrap_or(body.requester_name),
        requester_device_id: auth.source_device_id.clone(),
        stream_summary: body.stream_summary,
        route_summary: body.route_summary,
    };
    let mut controller = state.controller.lock().await;
    let busy = capture_ctrl::probe_capture(&state.capture_config())
        .await
        .busy;
    if busy || controller.is_some() {
        return Ok(busy_conflict(controller.as_ref()));
    }
    let lease = reserve(&state, &auth, req, &headers)?;
    configure(
        &state,
        lease,
        &mut controller,
        StatusCode::NO_CONTENT.into_response(),
    )
}
async fn takeover(
    State(state): State<Shared>,
    Extension(auth): Auth,
    headers: HeaderMap,
    Json(req): Json<CaptureTakeoverRequest>,
) -> Result<Response, ApiError> {
    if auth.source_device_id != req.requester_device_id {
        return Err(ApiError(StatusCode::FORBIDDEN, "wrong controller"));
    }
    let mut slot = state.controller.lock().await;
    // The controller may have changed after ping, especially during re-pair.
    // Only an explicit takeover may evict a different or unidentified source.
    if headers.contains_key("x-recover-own-lease")
        && match slot.as_ref() {
            Some(c) => c.id != auth.source_device_id,
            None => {
                capture_ctrl::probe_capture(&state.capture_config())
                    .await
                    .busy
            }
        }
    {
        return Ok(busy_conflict(slot.as_ref()));
    }
    let mut req = req;
    req.requester_name = state.snapshot().peer(&auth.source_device_id)?.name.clone();
    let name = req.requester_name.clone();
    let lease = reserve(&state, &auth, req, &headers)?;
    state.close_locked(&mut slot).await?;
    let res = configure(
        &state,
        lease,
        &mut slot,
        Json(CaptureTakeoverResponse {
            closed_previous: true,
            message: "controller updated".into(),
        })
        .into_response(),
    )?;
    state.emit(IpcEvent::TakeoverNotice {
        by_device_name: name,
    });
    Ok(res)
}

async fn unpair(
    State(state): State<Shared>,
    Extension(auth): Auth,
    headers: HeaderMap,
    Json(req): Json<CaptureUnpairRequest>,
) -> Result<StatusCode, ApiError> {
    let _pair = state.capture_pairing.lock().await;
    if !state.config().allow_control {
        return Err(ApiError(StatusCode::FORBIDDEN, "control disabled"));
    }
    let snapshot = state.snapshot();
    let attempt = headers.get("x-pair-attempt").and_then(|h| h.to_str().ok());
    if attempt.is_some()
        && snapshot
            .binding_attempts
            .get(&auth.source_device_id)
            .map(String::as_str)
            != attempt
    {
        return Ok(StatusCode::NO_CONTENT);
    }
    let uuid = snapshot
        .capture_bindings
        .get(&auth.source_device_id)
        .filter(|u| {
            req.client_uuid.as_ref() == Some(*u) || (attempt.is_some() && req.client_uuid.is_none())
        })
        .ok_or(ApiError(StatusCode::FORBIDDEN, "wrong capture client"))?;
    let mut slot = state.controller.lock().await;
    if slot.as_ref().is_some_and(|c| c.id == auth.source_device_id) {
        state.close_locked(&mut slot).await?;
    }
    capture_ctrl::unpair_client_by_uuid(&state.capture_config(), uuid).await?;
    state.update(|p| {
        p.binding_attempts.remove(&auth.source_device_id);
        p.capture_bindings.remove(&auth.source_device_id);
    })?;
    Ok(StatusCode::NO_CONTENT)
}

async fn capture_apps(State(state): State<Shared>) -> Reply<RemoteAppsResponse> {
    let cfg = state.capture_config();
    let host_vdisplay = host_probe::virtual_display_driver_ready();
    let gamepad_driver_ready = host_probe::gamepad_driver_ready();
    let (apps_res, capture_vdisplay) = tokio::join!(
        capture_ctrl::list_app_entries(&cfg),
        capture_ctrl::query_virtual_display_driver_ready(&cfg),
    );
    let virtual_display_ready = host_vdisplay || capture_vdisplay.unwrap_or(false);
    let mut app_entries = apps_res.unwrap_or_else(|_| {
        vec![RemoteAppEntry {
            id: 1,
            name: "Desktop".into(),
            virtual_display: false,
        }]
    });
    if app_entries.is_empty() {
        app_entries.push(RemoteAppEntry {
            id: 1,
            name: "Desktop".into(),
            virtual_display: false,
        });
    }
    let apps = app_entries.iter().map(|entry| entry.name.clone()).collect();
    Ok(Json(RemoteAppsResponse {
        apps,
        app_entries,
        virtual_display_ready,
        gamepad_driver_ready,
    }))
}

fn capture_config_error(endpoint: &'static str, err: anyhow::Error) -> ApiError {
    tracing::warn!(
        endpoint,
        error = %format!("{err:#}"),
        "local capture configuration failed"
    );
    if let Some(req_err) = err
        .chain()
        .find_map(|cause| cause.downcast_ref::<reqwest::Error>())
    {
        if req_err.is_connect() || req_err.is_timeout() {
            return ApiError(StatusCode::BAD_GATEWAY, "capture host unreachable");
        }
        if let Some(status) = req_err.status() {
            return ApiError(status, "capture configuration failed");
        }
    }
    ApiError(
        StatusCode::INTERNAL_SERVER_ERROR,
        "capture configuration failed",
    )
}

async fn configuration_guard<'a>(
    state: &'a Shared,
    auth: &TransferTicketClaims,
    headers: &HeaderMap,
) -> Result<tokio::sync::MutexGuard<'a, Option<Controller>>, ApiError> {
    let mut slot = state.controller.lock().await;
    let generation = headers
        .get("x-lease-generation")
        .and_then(|v| v.to_str().ok());
    if !state.config().allow_control
        || !slot.as_ref().is_some_and(|c| {
            c.pending()
                && c.phase == LeasePhase::Configure
                && c.id == auth.source_device_id
                && Some(c.auth_generation.as_str()) == generation
                && state.snapshot().capture_bindings.get(&c.id) == Some(&c.capture_client_uuid)
        })
    {
        return Err(ApiError(
            StatusCode::FORBIDDEN,
            "configuration outside lease",
        ));
    }
    if let Some(c) = slot.as_mut() {
        c.refresh_configure();
    }
    Ok(slot)
}
async fn capture_display_mode(
    State(state): State<Shared>,
    Extension(auth): Auth,
    headers: HeaderMap,
    Json(req): Json<CaptureDisplayModeRequest>,
) -> Result<StatusCode, ApiError> {
    let guard = configuration_guard(&state, &auth, &headers).await?;
    if guard.as_ref().map(|c| c.desktop_mode) != Some(req.mode) {
        return Err(bad_request("lease desktop mode mismatch"));
    }
    capture_ctrl::configure_virtual_display_mode(&state.capture_config(), req.mode)
        .await
        .map_err(|err| capture_config_error("capture/display-mode", err))?;
    Ok(StatusCode::NO_CONTENT)
}

async fn capture_encoder_profile(
    State(state): State<Shared>,
    Extension(auth): Auth,
    headers: HeaderMap,
    Json(req): Json<CaptureEncoderProfileRequest>,
) -> Result<StatusCode, ApiError> {
    let cfg = state.config();
    if !cfg.allow_control {
        return Err(ApiError(StatusCode::FORBIDDEN, "disabled by host"));
    }
    let _guard = configuration_guard(&state, &auth, &headers).await?;
    capture_ctrl::configure_encoder_profile(&state.capture_config(), req.profile)
        .await
        .map_err(|err| capture_config_error("capture/encoder-profile", err))?;
    Ok(StatusCode::NO_CONTENT)
}

async fn capture_fec(
    State(state): State<Shared>,
    Extension(auth): Auth,
    headers: HeaderMap,
    Json(req): Json<CaptureFecConfigRequest>,
) -> Result<StatusCode, ApiError> {
    let cfg = state.capture_config();
    if !cfg.allow_control {
        return Err(ApiError(StatusCode::FORBIDDEN, "disabled by host"));
    }
    if !(10..=40).contains(&req.fec_percentage) {
        return Err(bad_request("FEC outside 10..=40"));
    }
    let _guard = configuration_guard(&state, &auth, &headers).await?;
    capture_ctrl::configure_fec_percentage(&cfg, req.fec_percentage)
        .await
        .map_err(|err| capture_config_error("capture/fec", err))?;
    Ok(StatusCode::NO_CONTENT)
}

async fn system_power(Json(req): Json<RemotePowerRequest>) -> Result<StatusCode, ApiError> {
    tokio::task::spawn_blocking(move || host_probe::power_action(req.action))
        .await
        .context("power worker failed")??;
    Ok(StatusCode::NO_CONTENT)
}

async fn system_hotkey(Json(req): Json<RemoteHotkeyRequest>) -> Result<StatusCode, ApiError> {
    crate::remote_input::execute_remote_hotkey(req.combo).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn get_power_policy(State(state): State<Shared>) -> Json<DevicePowerPolicy> {
    let cfg = state.config();
    Json(power_policy::query_local_power_policy(cfg.prevent_sleep).await)
}

async fn put_power_policy(
    State(state): State<Shared>,
    Json(req): Json<DevicePowerPolicy>,
) -> Reply<DevicePowerPolicy> {
    let applied = power_policy::apply_local_power_policy(&req).await?;
    let mut cfg = state.config();
    if cfg.prevent_sleep != req.prevent_sleep {
        cfg.prevent_sleep = req.prevent_sleep;
        state.settings(cfg).await?;
    }
    Ok(Json(applied))
}

#[derive(Deserialize)]
struct SharedPathQuery {
    #[serde(default)]
    path: String,
}

#[derive(Deserialize)]
struct SharedPutQuery {
    path: String,
    #[serde(default)]
    offset: u64,
    total: u64,
    #[serde(default)]
    preallocate: bool,
}

#[derive(Deserialize)]
struct SharedGetQuery {
    path: String,
    #[serde(default)]
    offset: u64,
    #[serde(default)]
    length: Option<u64>,
}

async fn shared_info(State(state): State<Shared>) -> Json<SharedDriveInfo> {
    let cfg = state.config();
    let quic_port = state.quic_port();
    let info = tokio::task::spawn_blocking(move || shared_drive::info(&cfg, quic_port))
        .await
        .unwrap_or_default();
    Json(info)
}

async fn shared_list(
    State(state): State<Shared>,
    Query(q): Query<SharedPathQuery>,
) -> Reply<SharedDriveListResponse> {
    let cfg = state.config();
    let quic_port = state.quic_port();
    let res = tokio::task::spawn_blocking(move || shared_drive::list(&cfg, &q.path, quic_port))
        .await
        .context("shared list worker failed")??;
    Ok(Json(res))
}

async fn shared_mkdir(
    State(state): State<Shared>,
    Json(req): Json<SharedDriveMkdirRequest>,
) -> Result<StatusCode, ApiError> {
    let cfg = state.config();
    tokio::task::spawn_blocking(move || shared_drive::mkdir(&cfg, &req.path))
        .await
        .context("shared mkdir worker failed")??;
    Ok(StatusCode::NO_CONTENT)
}

async fn shared_delete(
    State(state): State<Shared>,
    Query(q): Query<SharedPathQuery>,
) -> Result<StatusCode, ApiError> {
    let cfg = state.config();
    tokio::task::spawn_blocking(move || shared_drive::delete_entry(&cfg, &q.path))
        .await
        .context("shared delete worker failed")??;
    Ok(StatusCode::NO_CONTENT)
}

async fn shared_put_file(
    State(state): State<Shared>,
    Query(q): Query<SharedPutQuery>,
    body: Bytes,
) -> Result<StatusCode, ApiError> {
    if q.offset.saturating_add(body.len() as u64) > q.total {
        return Err(bad_request("写入偏移超出文件总长度"));
    }
    let cfg = state.config();
    tokio::task::spawn_blocking(move || -> Result<()> {
        let target = if q.preallocate || q.offset == 0 {
            shared_drive::prepare_write(&cfg, &q.path, q.total)?
        } else {
            let root = shared_drive::ensure_root(&cfg)?;
            let (_, p) = shared_drive::resolve_shared_path(&root, &q.path)?;
            if !p.is_file() {
                shared_drive::prepare_write(&cfg, &q.path, q.total)?
            } else {
                p
            }
        };
        if !body.is_empty() {
            shared_drive::write_at(&target, q.offset, &body)?;
        }
        Ok(())
    })
    .await
    .context("shared put worker failed")??;
    Ok(StatusCode::NO_CONTENT)
}

async fn shared_get_file(
    State(state): State<Shared>,
    Query(q): Query<SharedGetQuery>,
) -> Result<Response, ApiError> {
    let cfg = state.config();
    let data = tokio::task::spawn_blocking(move || -> Result<Vec<u8>> {
        let (_, target, total) = shared_drive::resolve_existing_file(&cfg, &q.path)?;
        ensure!(q.offset <= total, "读取偏移越界");
        let len = q
            .length
            .unwrap_or(total - q.offset)
            .min(total - q.offset)
            .min(MAX_CHUNK as u64) as usize;
        shared_drive::read_at(&target, q.offset, len)
    })
    .await
    .context("shared get worker failed")??;
    Ok((StatusCode::OK, data).into_response())
}

async fn set_clipboard_text(
    State(state): State<Shared>,
    Extension(auth): Auth,
    Json(req): Json<ClipboardTextPayload>,
) -> Result<StatusCode, ApiError> {
    if req.text.len() > 1024 * 1024 {
        return Err(bad_request("clipboard text too large"));
    }
    let from_device_name = state
        .snapshot()
        .peer(&auth.source_device_id)
        .map(|p| p.name.clone())
        .unwrap_or_else(|_| "远程设备".into());
    state.emit(IpcEvent::ClipboardTextReceived {
        text: req.text,
        from_device_name,
    });
    Ok(StatusCode::NO_CONTENT)
}

async fn get_clipboard_text() -> Result<Response, ApiError> {
    match crate::launcher::read_session_clipboard_text().await {
        Ok(text) if !text.is_empty() => Ok(Json(ClipboardTextPayload { text }).into_response()),
        Ok(_) => Ok(StatusCode::NO_CONTENT.into_response()),
        Err(_) => Ok(StatusCode::NO_CONTENT.into_response()),
    }
}

#[derive(Default)]
pub(crate) struct SessionLocks(Mutex<HashMap<String, Weak<AsyncMutex<()>>>>);
impl SessionLocks {
    pub(crate) fn target(&self, id: &str) -> Arc<AsyncMutex<()>> {
        let mut map = self.0.lock().unwrap();
        map.retain(|_, v| v.strong_count() > 0);
        let lock = map.get(id).and_then(Weak::upgrade).unwrap_or_default();
        map.insert(id.to_owned(), Arc::downgrade(&lock));
        lock
    }
    async fn run<T: Send + 'static>(
        &self,
        cfg: DaemonConfig,
        id: String,
        f: impl FnOnce(Paths) -> Result<T, ApiError> + Send + 'static,
    ) -> Result<T, ApiError> {
        if id.len() != 64
            || !id
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            return Err(bad_request("invalid session id"));
        }
        let guard = self.target(&id).lock_owned().await;
        tokio::task::spawn_blocking(move || {
            let _guard = guard;
            f(Paths::new(cfg, &id)?)
        })
        .await
        .context("staging worker failed")?
    }
}

#[derive(Serialize, Deserialize)]
struct Session {
    source: String,
    account: String,
    request: CreateSessionRequest,
    received_offset: u64,
    started_at: i64,
}
struct Paths {
    cfg: DaemonConfig,
    meta: PathBuf,
    part: PathBuf,
    extract: PathBuf,
}
fn real_path(path: &FsPath) -> Result<()> {
    let meta = path.symlink_metadata()?;
    ensure!(!meta.is_symlink(), "unexpected staging link");
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        ensure!(
            meta.file_attributes() & 0x400 == 0,
            "unexpected reparse point"
        );
    }
    Ok(())
}
impl Paths {
    fn new(cfg: DaemonConfig, id: &str) -> Result<Self> {
        let root = FsPath::new(&cfg.target_dir).join(".moondrop-staging");
        fs::create_dir_all(&root)?;
        real_path(&root)?;
        #[cfg(windows)]
        {
            use windows::{core::HSTRING, Win32::Storage::FileSystem::*};
            unsafe {
                SetFileAttributesW(&HSTRING::from(root.as_os_str()), FILE_ATTRIBUTE_HIDDEN)?;
            }
        }
        Ok(Self {
            cfg,
            meta: root.join(format!("{id}.meta.json")),
            part: root.join(format!("{id}.part")),
            extract: root.join(format!("{id}_extracted")),
        })
    }
    fn load(&self, auth: &TransferTicketClaims) -> Result<Session, ApiError> {
        if !self.meta.exists() {
            return Err(ApiError(StatusCode::NOT_FOUND, "unknown session"));
        }
        real_path(&self.meta)?;
        let session: Session =
            serde_json::from_slice(&fs::read(&self.meta).context("read session")?)
                .context("decode session")?;
        if session.source != auth.source_device_id || session.account != auth.account_id {
            return Err(ApiError(StatusCode::FORBIDDEN, "wrong session owner"));
        }
        Ok(session)
    }
    fn save(&self, s: &Session) -> Result<()> {
        atomic_write(&self.meta, &serde_json::to_vec(s)?)
    }
    fn reconcile(&self, s: &Session) -> Result<()> {
        real_path(&self.part)?;
        let len = self.part.metadata()?.len();
        ensure!(len >= s.received_offset, "staged data truncated");
        if len > s.received_offset {
            OpenOptions::new()
                .write(true)
                .open(&self.part)?
                .set_len(s.received_offset)?
        }
        Ok(())
    }
    fn cleanup(&self) -> Result<()> {
        if self.extract.try_exists()? {
            real_path(&self.extract)?;
            fs::remove_dir_all(&self.extract)?
        }
        for file in [&self.part, &self.meta] {
            if file.try_exists()? {
                fs::remove_file(file)?
            }
        }
        Ok(())
    }
}

async fn create(
    State(state): State<Shared>,
    Extension(auth): Auth,
    Json(req): Json<CreateSessionRequest>,
) -> Reply<CreateSessionResponse> {
    if validate_single_name(&req.display_name).is_err()
        || req.display_name.eq_ignore_ascii_case(".moondrop-staging")
        || req.transfer_id.is_empty()
        || req.transfer_id.len() > 256
        || req.chunk_size == 0
        || req
            .expected_sha256
            .as_ref()
            .is_some_and(|s| !valid_digest(s))
    {
        return Err(bad_request("invalid transfer parameters"));
    }
    let key = serde_json::to_vec(&(&auth.account_id, &auth.source_device_id, &req.transfer_id))
        .context("session key")?;
    let id = hex::encode(Sha256::digest(key));
    state
        .sessions
        .run(state.config(), id.clone(), move |paths| {
            let resumed = paths.meta.exists();
            let session = if resumed {
                let s = paths.load(&auth)?;
                let old = &s.request;
                if old.kind != req.kind
                    || old.display_name != req.display_name
                    || old.total_size != req.total_size
                    || (req.expected_sha256.is_some() && old.expected_sha256 != req.expected_sha256)
                {
                    return Err(ApiError(StatusCode::CONFLICT, "session parameters changed"));
                }
                paths.reconcile(&s)?;
                s
            } else {
                let s = Session {
                    source: auth.source_device_id,
                    account: auth.account_id,
                    request: CreateSessionRequest {
                        chunk_size: req.chunk_size.min(MAX_CHUNK),
                        ..req
                    },
                    received_offset: 0,
                    started_at: now(),
                };
                if paths.part.exists() {
                    fs::remove_file(&paths.part).context("discard orphan")?
                }
                File::create_new(&paths.part).context("create staging file")?;
                if let Err(e) = paths.save(&s) {
                    let _ = paths.cleanup();
                    return Err(e.into());
                }
                s
            };
            Ok(Json(CreateSessionResponse {
                session_id: id,
                received_offset: session.received_offset,
                chunk_size: session.request.chunk_size,
                resumed,
            }))
        })
        .await
}

#[derive(Deserialize)]
struct Offset {
    offset: u64,
}
fn valid_digest(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|c| c.is_ascii_hexdigit())
}

async fn chunk(
    State(state): State<Shared>,
    Extension(auth): Auth,
    Path(id): Path<String>,
    Query(query): Query<Offset>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    state
        .sessions
        .run(state.config(), id, move |paths| {
            let mut s = paths.load(&auth)?;
            let offset = s.received_offset;
            if query.offset != offset {
                return Ok((
                    StatusCode::CONFLICT,
                    Json(ChunkUploadResponse {
                        received_offset: offset,
                    }),
                )
                    .into_response());
            }
            if body.is_empty()
                || body.len() > s.request.chunk_size as usize
                || body.len() as u64 > s.request.total_size.saturating_sub(offset)
            {
                return Err(bad_request("chunk exceeds session size"));
            }
            if let Some(hash) = headers.get("x-chunk-sha256") {
                if !hash
                    .as_bytes()
                    .eq_ignore_ascii_case(hex::encode(Sha256::digest(&body)).as_bytes())
                {
                    return Err(bad_request("invalid chunk hash"));
                }
            }
            paths.reconcile(&s)?;
            let mut file = OpenOptions::new()
                .append(true)
                .open(&paths.part)
                .context("open part")?;
            file.write_all(&body).context("write part")?;
            file.flush().context("flush part")?;
            file.sync_data().context("sync part")?;
            s.received_offset += body.len() as u64;
            paths.save(&s)?;
            Ok(Json(ChunkUploadResponse {
                received_offset: s.received_offset,
            })
            .into_response())
        })
        .await
}

async fn cancel(
    State(state): State<Shared>,
    Extension(auth): Auth,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    state
        .sessions
        .run(state.config(), id, move |paths| {
            paths.load(&auth)?;
            paths.cleanup()?;
            Ok(StatusCode::NO_CONTENT)
        })
        .await
}

#[cfg(windows)]
fn rename_new(src: &FsPath, dst: &FsPath) -> io::Result<()> {
    use windows::{core::HSTRING, Win32::Storage::FileSystem::*};
    unsafe {
        MoveFileExW(
            &HSTRING::from(src.as_os_str()),
            &HSTRING::from(dst.as_os_str()),
            MOVE_FILE_FLAGS(0),
        )
    }
    .map_err(Into::into)
}
#[cfg(target_os = "linux")]
fn rename_new(src: &FsPath, dst: &FsPath) -> io::Result<()> {
    use rustix::fs::{renameat_with, RenameFlags, CWD};
    Ok(renameat_with(CWD, src, CWD, dst, RenameFlags::NOREPLACE)?)
}
#[cfg(not(any(target_os = "linux", windows)))]
fn rename_new(src: &FsPath, dst: &FsPath) -> io::Result<()> {
    if dst.try_exists()? {
        return Err(io::ErrorKind::AlreadyExists.into());
    }
    fs::rename(src, dst)
}

fn commit(paths: &Paths, s: &Session) -> Result<PathBuf, ApiError> {
    let req = &s.request;
    let target = FsPath::new(&paths.cfg.target_dir);
    let policy = req.conflict_policy.unwrap_or(paths.cfg.conflict_policy);
    let source = match req.kind {
        TransferKind::File => paths.part.clone(),
        TransferKind::TarDir => {
            if paths.extract.exists() {
                real_path(&paths.extract)?;
                fs::remove_dir_all(&paths.extract).context("reset extraction")?;
            }
            let tops =
                extract_tar_safely(&paths.part, &paths.extract, &TarExtractLimits::default())
                    .map_err(|_| bad_request("unsafe or corrupt archive"))?;
            if tops.len() != 1
                || !tops[0].is_dir()
                || tops[0] != paths.extract.join(&req.display_name)
            {
                return Err(bad_request("wrong archive root"));
            }
            tops[0].clone()
        }
    };
    loop {
        let Some(dest) = resolve_collision_path(target, &req.display_name, policy)? else {
            paths.cleanup()?;
            return Err(ApiError(StatusCode::CONFLICT, "destination exists"));
        };
        if policy == ConflictPolicy::Overwrite {
            if dest.is_dir() && source.is_dir() {
                real_path(&dest)?;
                let backup = paths
                    .extract
                    .join(format!("previous-{}", uuid::Uuid::new_v4()));
                rename_new(&dest, &backup).context("stage previous directory")?;
                if let Err(e) = rename_new(&source, &dest) {
                    rename_new(&backup, &dest).context("restore previous directory")?;
                    return Err(anyhow::Error::from(e).into());
                }
            } else {
                fs::rename(&source, &dest).context("replace file")?;
            }
            return Ok(dest);
        }
        match rename_new(&source, &dest) {
            Ok(()) => return Ok(dest),
            Err(e)
                if policy == ConflictPolicy::AutoRename
                    && (e.kind() == io::ErrorKind::AlreadyExists || dest.exists()) =>
            {
                continue
            }
            Err(e) => return Err(anyhow::Error::from(e).into()),
        }
    }
}

async fn complete(
    State(state): State<Shared>,
    Extension(auth): Auth,
    Path(id): Path<String>,
    Json(req): Json<CompleteSessionRequest>,
) -> Reply<CompleteSessionResponse> {
    let app = state.clone();
    state
        .sessions
        .run(state.config(), id, move |paths| {
            let s = paths.load(&auth)?;
            if s.received_offset != s.request.total_size {
                return Err(ApiError(StatusCode::CONFLICT, "incomplete upload"));
            }
            paths.reconcile(&s)?;
            let mut digest = Sha256::new();
            io::copy(
                &mut File::open(&paths.part).context("read part")?,
                &mut digest,
            )
            .context("hash part")?;
            let sha256 = hex::encode(digest.finalize());
            if !sha256.eq_ignore_ascii_case(&req.sha256)
                || s.request
                    .expected_sha256
                    .as_ref()
                    .is_some_and(|expected| !sha256.eq_ignore_ascii_case(expected))
            {
                return Err(ApiError(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "whole-file hash mismatch",
                ));
            }
            let dest = commit(&paths, &s)?;
            let landed_path = dest.to_string_lossy().into_owned();
            paths.cleanup()?;
            let name = app
                .snapshot()
                .peer(&s.source)
                .map(|d| d.name.clone())
                .unwrap_or_else(|_| s.source.clone());
            let record = TransferRecord {
                transfer_id: s.request.transfer_id,
                batch_id: String::new(),
                direction: TransferDirection::Download,
                peer_device_id: s.source,
                peer_device_name: name.clone(),
                display_name: s.request.display_name.clone(),
                kind: s.request.kind,
                total_bytes: s.received_offset,
                transferred_bytes: s.received_offset,
                speed_bps: 0,
                eta_secs: Some(0),
                route_label: None,
                status: TransferStatus::Completed,
                error: None,
                landed_path: Some(landed_path.clone()),
                started_at: s.started_at,
                finished_at: Some(now()),
            };
            app.transfers.publish(&app, record);
            app.emit(IpcEvent::FileReceived {
                display_name: s.request.display_name,
                landed_path: landed_path.clone(),
                from_device_name: name,
                auto_copy_clipboard: paths.cfg.auto_copy_clipboard,
            });
            Ok(Json(CompleteSessionResponse {
                landed_path,
                sha256,
                bytes_written: s.received_offset,
            }))
        })
        .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::test_state_with_peer;

    #[test]
    fn scoped_handlers_are_exact_and_clipboard_is_independent() {
        use axum::http::Method;
        use Capability::*;
        for (method, path, scope) in [
            (Method::GET, "ping", Probe),
            (Method::POST, "sessions", FileDrop),
            (Method::DELETE, "sessions/{id}", FileDrop),
            (Method::PUT, "sessions/{id}/chunks", FileDrop),
            (Method::POST, "sessions/{id}/complete", FileDrop),
            (Method::GET, "shared/file", SharedRead),
            (Method::PUT, "shared/file", SharedWrite),
            (Method::POST, "shared/mkdir", SharedWrite),
            (Method::GET, "clipboard/text", ClipboardRead),
            (Method::POST, "clipboard/text", ClipboardWrite),
            (Method::POST, "capture/unpair", CapturePair),
            (Method::POST, "capture/auto-pair", CapturePair),
            (Method::POST, "capture/takeover", CaptureTakeover),
            (Method::POST, "capture/claim", CaptureLaunch),
            (Method::POST, "capture/fec", CaptureLaunch),
            (Method::GET, "capture/apps", CaptureLaunch),
            (Method::POST, "system/hotkey", SystemHotkey),
            (Method::PUT, "system/power-policy", PowerControl),
        ] {
            assert_eq!(
                route_scope(&method, &format!("/p2p/v1/{path}")),
                Some(scope)
            );
        }
        assert_eq!(route_scope(&Method::GET, "/p2p/v1/capture/unpair"), None);
        assert_eq!(
            route_scope(&Method::POST, "/p2p/v1/sessions/../capture/claim"),
            None
        );
        let mut cfg = DaemonConfig::default();
        let mut policy = crate::state::ClipboardPolicy::default();
        assert!(!enabled(ClipboardRead, &cfg, policy) && !enabled(ClipboardWrite, &cfg, policy));
        policy.allow_clipboard_write = true;
        assert!(enabled(ClipboardWrite, &cfg, policy) && !enabled(ClipboardRead, &cfg, policy));
        cfg.allow_control = false;
        assert!(!enabled(CapturePair, &cfg, policy));
    }
    #[test]
    fn signed_scope_policy_floor_and_jti_are_all_required() -> Result<()> {
        use Capability::*;
        let (_tmp, state, mut peer) = test_state_with_peer()?;
        let key = ed25519_dalek::SigningKey::generate(&mut rand::rngs::OsRng);
        let proof = state.proof_pubkey_b64();
        peer.proof_pubkey_b64 = Some(proof.clone());
        state.update(|p| {
            p.ticket_verify_public_key_b64 = Some(STANDARD.encode(key.verifying_key().as_bytes()));
            p.device_id = Some("target".into());
            p.account_id = Some("account".into());
            p.cached_devices = vec![peer];
            p.policy_gen = 4;
            p.mesh_config = Some(MeshConfig {
                network_name: "test".into(),
                network_secret: String::new(),
                assigned_ipv4: None,
                relays: vec![],
                stun_udp: vec![],
                stun_tcp: vec![],
                stun_ipv6: vec![],
                account_shared_secret: "test-offline-secret".into(),
            });
        })?;
        state.advance_revocation_gen(3);
        let mut c = crypto::ScopedTicketClaims {
            version: 2,
            account_id: "account".into(),
            source_device_id: "peer".into(),
            target_device_id: "target".into(),
            scopes: vec![CaptureLaunch],
            iat: now(),
            exp: now() + 30,
            jti: Uuid::new_v4().to_string(),
            revocation_gen: 2,
            policy_gen: 4,
            source_proof_pubkey_b64: Some(proof),
        };
        let check = |c: &crypto::ScopedTicketClaims, scope| {
            verify_ticket_str(&state, &crypto::sign_capability_ticket(&key, c)?, scope)
        };
        assert!(check(&c, CaptureLaunch).is_err());
        c.revocation_gen = 3;
        c.policy_gen = 3;
        assert!(check(&c, CaptureLaunch).is_err());
        c.policy_gen = 4;
        assert!(check(&c, CaptureTakeover).is_err());
        let legacy = check(&c, CaptureLaunch)?;
        assert!(check(&c, CaptureLaunch).is_err());
        let hmac = crypto::sign_transfer_ticket_hmac("test-offline-secret", &legacy);
        let old = crypto::sign_transfer_ticket_ed25519(&key, &legacy);
        let mut lease = crypto::OfflineFileLeaseClaims {
            account_id: c.account_id,
            source_device_id: c.source_device_id,
            target_device_id: c.target_device_id,
            iat: c.iat,
            exp: c.exp,
            nonce: Uuid::new_v4().to_string(),
            revocation_gen: 2,
            scopes: vec![Probe, FileDrop, SharedRead, SharedWrite],
        };
        let offline = |l: &crypto::OfflineFileLeaseClaims| {
            crypto::sign_offline_file_lease("test-offline-secret", l)
        };
        assert!(verify_ticket_str(&state, &offline(&lease)?, FileDrop).is_err());
        lease.revocation_gen = 3;
        let token = offline(&lease)?;
        for scope in &lease.scopes {
            verify_ticket_str(&state, &token, *scope)?;
        }
        for scope in [
            ClipboardRead,
            ClipboardWrite,
            CapturePair,
            CaptureLaunch,
            CaptureTakeover,
            PowerControl,
            SystemHotkey,
            TerminalOpen,
        ] {
            for denied in [&hmac, &old, &token] {
                assert!(verify_ticket_str(&state, denied, scope).is_err());
            }
        }
        assert!(verify_ticket_str(&state, &hmac, Probe).is_err());
        verify_ticket_str(&state, &old, Probe)?;
        Ok(())
    }
    #[test]
    fn mapped_cidr() {
        let ip = "::ffff:192.168.1.2".parse().unwrap();
        assert!(allowed(ip, &["192.168.1.0/24".into()]));
        assert!(!allowed(ip, &["10.0.0.0/8".into()]));
    }

    #[tokio::test]
    async fn takeover_closes_previous_updates_controller_and_emits_notice() -> Result<()> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let closed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let closed_srv = closed.clone();
        tokio::spawn(async move {
            let app = Router::new()
                .route(
                    "/api/login",
                    post(|| async { [(axum::http::header::SET_COOKIE, "auth=tok; Path=/")] }),
                )
                .route(
                    "/api/apps/close",
                    post(move || {
                        let closed = closed_srv.clone();
                        async move {
                            closed.store(true, std::sync::atomic::Ordering::SeqCst);
                            StatusCode::OK
                        }
                    }),
                );
            axum::serve(listener, app).await.unwrap();
        });

        let (_tmp, state, _peer) = test_state_with_peer()?;
        let mut cfg = state.config();
        cfg.capture.web_url = format!("http://{addr}");
        cfg.capture.username = Some("admin".into());
        cfg.capture.password = Some("secret".into());
        cfg.capture.nvhttp_port = 1;
        state.settings(cfg).await?;

        state.update(|p| {
            p.account_id = Some("acct".into());
            p.device_id = Some("local".into());
            for (id, name) in [("dev-1", "First PC"), ("dev-2", "Second PC")] {
                let mut d = _peer.clone();
                d.name = name.into();
                d.device_id = id.into();
                p.cached_devices.push(d);
                p.capture_bindings.insert(id.into(), format!("uuid-{id}"));
            }
        })?;
        let mut rx = state.subscribe();
        let first_auth = TransferTicketClaims {
            nonce: "j1".into(),
            account_id: "acct".into(),
            source_device_id: "dev-1".into(),
            target_device_id: "local".into(),
            exp: now() + 60,
        };
        let first_req = CaptureClaimRequest {
            requester_device_id: "dev-1".into(),
            requester_name: "First PC".into(),
            stream_summary: Some("1080P · 60帧 · 20M · 物理屏".into()),
            route_summary: None,
        };
        let res = claim(
            State(state.clone()),
            Extension(first_auth),
            HeaderMap::new(),
            Json(first_req),
        )
        .await
        .map_err(|e| anyhow::anyhow!("{} {}", e.0, e.1))?;
        assert_eq!(res.status(), StatusCode::NO_CONTENT);

        let second_auth = TransferTicketClaims {
            nonce: "j2".into(),
            account_id: "acct".into(),
            source_device_id: "dev-2".into(),
            target_device_id: "local".into(),
            exp: now() + 60,
        };
        let second_req = CaptureTakeoverRequest {
            requester_device_id: "dev-2".into(),
            requester_name: "Second PC".into(),
            stream_summary: None,
            route_summary: None,
        };
        let conflict = claim(
            State(state.clone()),
            Extension(second_auth.clone()),
            HeaderMap::new(),
            Json(serde_json::from_value(serde_json::to_value(&second_req)?)?),
        )
        .await
        .map_err(|e| anyhow::anyhow!("{} {}", e.0, e.1))?;
        assert_eq!(conflict.status(), StatusCode::CONFLICT);

        let reply = takeover(
            State(state.clone()),
            Extension(second_auth),
            HeaderMap::new(),
            Json(second_req),
        )
        .await
        .map_err(|e| anyhow::anyhow!("{} {}", e.0, e.1))?;
        assert_eq!(reply.status(), StatusCode::OK);
        assert!(closed.load(std::sync::atomic::Ordering::SeqCst));
        let active = state.controller.lock().await;
        assert_eq!(active.as_ref().map(|c| c.id.as_str()), Some("dev-2"));
        assert_eq!(active.as_ref().map(|c| c.name.as_str()), Some("Second PC"));
        drop(active);

        let mut saw_notice = false;
        while let Ok(event) = rx.try_recv() {
            if let IpcEvent::TakeoverNotice { by_device_name } = event {
                assert_eq!(by_device_name, "Second PC");
                saw_notice = true;
            }
        }
        assert!(saw_notice, "expected TakeoverNotice event");
        Ok(())
    }

    #[tokio::test]
    async fn fec_validation_and_control_auth_precede_capture_io() -> Result<()> {
        let auth = TransferTicketClaims {
            account_id: "acct".into(),
            source_device_id: "peer".into(),
            target_device_id: "local".into(),
            nonce: "n".into(),
            exp: now() + 60,
        };
        let (_tmp, state, _) = crate::state::test_state_with_peer()?;
        for pct in [9, 41] {
            assert!(matches!(
                capture_fec(
                    State(state.clone()),
                    Extension(auth.clone()),
                    HeaderMap::new(),
                    Json(CaptureFecConfigRequest {
                        fec_percentage: pct
                    })
                )
                .await,
                Err(ApiError(StatusCode::BAD_REQUEST, _))
            ));
        }
        let mut cfg = state.config();
        cfg.allow_control = false;
        state.settings(cfg).await?;
        assert!(matches!(
            capture_fec(
                State(state),
                Extension(auth.clone()),
                HeaderMap::new(),
                Json(CaptureFecConfigRequest { fec_percentage: 25 })
            )
            .await,
            Err(ApiError(StatusCode::FORBIDDEN, _))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn claim_legacy_body_uses_ticket_and_spoof_is_rejected() -> Result<()> {
        let (_tmp, state, peer) = crate::state::test_state_with_peer()?;
        state.update(|p| {
            p.account_id = Some("acct".into());
            p.device_id = Some("local".into());
            p.capture_bindings
                .insert(peer.device_id.clone(), "uuid".into());
            p.cached_devices = vec![peer.clone()]
        })?;
        let auth = TransferTicketClaims {
            nonce: "n".into(),
            account_id: "acct".into(),
            source_device_id: peer.device_id.clone(),
            target_device_id: "local".into(),
            exp: now() + 60,
        };
        let spoof = serde_json::from_str(r#"{"requester_device_id":"other"}"#)?;
        assert!(matches!(
            claim(
                State(state.clone()),
                Extension(auth.clone()),
                HeaderMap::new(),
                Json(spoof)
            )
            .await,
            Err(ApiError(StatusCode::FORBIDDEN, _))
        ));
        let res = claim(
            State(state.clone()),
            Extension(auth),
            HeaderMap::new(),
            Json(serde_json::from_str("{}")?),
        )
        .await
        .map_err(|e| anyhow::anyhow!("{}", e.1))?;
        assert_eq!(res.status(), StatusCode::NO_CONTENT);
        let lock = state.controller.lock().await;
        assert_eq!(lock.as_ref().unwrap().id, peer.device_id);
        assert_eq!(lock.as_ref().unwrap().name, peer.name);
        Ok(())
    }

    #[tokio::test]
    async fn configuration_guard_refreshes_lease_and_maps_unreachable_capture_to_502() -> Result<()>
    {
        let (_tmp, state, peer) = crate::state::test_state_with_peer()?;
        let mut cfg = state.config();
        // Closed loopback port so capture_ctrl hits a real connection refusal -> 502 Bad Gateway.
        let closed = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let dead_port = closed.local_addr()?.port();
        drop(closed);
        cfg.capture.web_url = format!("http://127.0.0.1:{dead_port}");
        cfg.capture.nvhttp_port = 1;
        state.settings(cfg).await?;

        state.update(|p| {
            p.account_id = Some("acct".into());
            p.device_id = Some("local".into());
            p.capture_bindings
                .insert(peer.device_id.clone(), "uuid".into());
            p.cached_devices = vec![peer.clone()];
        })?;
        let auth = TransferTicketClaims {
            nonce: "n1".into(),
            account_id: "acct".into(),
            source_device_id: peer.device_id.clone(),
            target_device_id: "local".into(),
            exp: now() + 60,
        };
        let claimed = claim(
            State(state.clone()),
            Extension(auth.clone()),
            HeaderMap::new(),
            Json(serde_json::from_str("{}")?),
        )
        .await
        .map_err(|e| anyhow::anyhow!("{} {}", e.0, e.1))?;
        let gen = claimed.headers()["x-lease-generation"].to_str()?.to_owned();
        // Artificially age expires_at near expiry and confirm configuration_guard refreshes it.
        {
            let mut slot = state.controller.lock().await;
            slot.as_mut().unwrap().expires_at = now() + 1;
        }
        let mut headers = HeaderMap::new();
        headers.insert("x-lease-generation", gen.parse()?);
        let res = capture_encoder_profile(
            State(state.clone()),
            Extension(auth),
            headers,
            Json(CaptureEncoderProfileRequest {
                profile: moondrop_core::config::EncoderProfile::WanStable,
            }),
        )
        .await;
        assert!(
            matches!(res, Err(ApiError(StatusCode::BAD_GATEWAY, _))),
            "expected 502 when local capture host is unreachable, got {res:?}"
        );
        let refreshed_exp = state.controller.lock().await.as_ref().unwrap().expires_at;
        assert!(
            refreshed_exp >= now() + 10,
            "expected configuration_guard to refresh lease expiry, got {refreshed_exp}"
        );
        Ok(())
    }
}
