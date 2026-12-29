//! Loopback-only bearer-authenticated IPC and live events.
#[cfg(not(windows))]
use crate::state::atomic_write;
use crate::{
    bad_request, bearer, host_probe,
    launcher::{self, ConnectOutcome, StreamPlanDto},
    state::{PersistedState, Shared},
    terminal_mgr::{
        LocalTerminalOpenRequest, LocalTerminalOpenResponse, SaveSshProfileRequest,
        SshConnectResponse, TerminalApiError, TerminalIoResponse, TerminalResizeRequest,
        TerminalWriteRequest,
    },
    transfer_client::probe_device_routes,
    ApiError, Reply,
};
use anyhow::{ensure, Context, Result};
use axum::{
    extract::{Path, Query, Request, State},
    http::{Method, StatusCode},
    middleware::{self, Next},
    response::{
        sse::{Event, KeepAlive, Sse},
        IntoResponse, Response,
    },
    routing::{delete, get, post, put},
    Extension, Json, Router,
};
use futures_util::{stream, Stream};
use moondrop_core::{config::DaemonConfig, protocol::*};
use rand::{rngs::OsRng, RngCore};
use std::{
    collections::HashMap,
    convert::Infallible,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
};
use subtle::ConstantTimeEq;
use tokio::{net::TcpListener, sync::broadcast::error::RecvError};

pub(crate) fn new_auth(port: u16) -> IpcAuthFile {
    let mut key = [0; 32];
    OsRng.fill_bytes(&mut key);
    IpcAuthFile {
        port,
        token: hex::encode(key),
    }
}

pub fn discovery_paths(data_dir: PathBuf) -> Vec<PathBuf> {
    let mut paths = vec![data_dir.join("ipc.json")];
    #[cfg(windows)]
    for var in ["LOCALAPPDATA", "PROGRAMDATA"] {
        if let Some(base) = std::env::var_os(var) {
            let path = PathBuf::from(base).join("MoonDrop/ipc.json");
            if !paths.contains(&path) {
                paths.push(path)
            }
        }
    }
    paths
}
fn write_ipc_discovery_file(path: &std::path::Path, bytes: &[u8]) -> Result<()> {
    #[cfg(windows)]
    {
        crate::desktop_win::write_private_ipc_file(path, bytes)
    }
    #[cfg(not(windows))]
    {
        atomic_write(path, bytes)
    }
}

pub(crate) fn publish(state: &Shared, mirror: bool, auth: &IpcAuthFile) -> Result<()> {
    let bytes = serde_json::to_vec_pretty(auth)?;
    let paths = discovery_paths(state.data_dir.clone());
    write_ipc_discovery_file(&paths[0], &bytes)?;
    if mirror {
        for path in &paths[1..] {
            if let Err(e) = write_ipc_discovery_file(path, &bytes) {
                tracing::debug!("IPC mirror unavailable: {e}")
            }
        }
    }
    Ok(())
}

async fn authorize(
    State(s): State<Shared>,
    mut request: Request,
    next: Next,
) -> Result<Response, ApiError> {
    let query = if request.method() == Method::GET && request.uri().path() == "/v1/events" {
        Query::<HashMap<String, String>>::try_from_uri(request.uri())
            .ok()
            .and_then(|mut q| q.remove("token"))
    } else {
        None
    };
    {
        let ipc = s.ipc.read().unwrap();
        let valid = bearer(request.headers())
            .or(query.as_deref())
            .is_some_and(|v| bool::from(v.as_bytes().ct_eq(ipc.auth.token.as_bytes())));
        if !valid {
            return Err(ApiError(StatusCode::UNAUTHORIZED, "invalid IPC token"));
        }
        request.extensions_mut().insert(ipc.generation);
        request.extensions_mut().insert(ipc.expired.clone());
    }
    let mut response = next.run(request).await;
    response.headers_mut().insert(
        "cache-control",
        axum::http::HeaderValue::from_static("no-store"),
    );
    Ok(response)
}

fn terminal_error_response(err: TerminalApiError) -> Response {
    match err {
        TerminalApiError::Status(code, msg) => {
            (code, Json(serde_json::json!({"error": msg}))).into_response()
        }
        TerminalApiError::HostKeyUntrusted(presented) => (
            StatusCode::CONFLICT,
            Json(serde_json::json!({
                "error": "host fingerprint confirmation required",
                "code": "untrusted_host_key",
                "presented": presented,
            })),
        )
            .into_response(),
        TerminalApiError::HostKeyChanged(presented) => (
            StatusCode::CONFLICT,
            Json(serde_json::json!({
                "error": "SSH host key changed",
                "code": "changed_host_key",
                "presented": presented,
            })),
        )
            .into_response(),
    }
}

pub(crate) async fn serve(state: Shared, listener: TcpListener) {
    let app = Router::new()
        .route("/v1/status", get(status))
        .route("/v1/capture/disconnect", post(disconnect_capture))
        .route("/v1/stream/window", post(stream_window))
        .route("/v1/stream/plan", get(take_stream_plan))
        .route("/v1/stream/stop", post(stop_stream))
        .route("/v1/stream/lease", post(stream_lease))
        .route("/v1/system/shutdown-all", post(shutdown_all))
        .route("/v1/network/repair-ipv6", post(repair_ipv6))
        .route("/v1/auth/login", post(login))
        .route("/v1/auth/register", post(register))
        .route("/v1/auth/logout", post(logout))
        .route("/v1/devices", get(devices))
        .route("/v1/devices/{id}/probe", post(probe))
        .route("/v1/devices/{id}/connect", post(connect))
        .route("/v1/devices/{id}/apps", get(remote_apps))
        .route("/v1/devices/{id}/power", post(remote_power))
        .route("/v1/devices/{id}/hotkey", post(remote_hotkey))
        .route(
            "/v1/devices/{id}/power-policy",
            get(remote_power_policy_get).put(remote_power_policy_put),
        )
        .route(
            "/v1/system/power-policy",
            get(local_power_policy_get).put(local_power_policy_put),
        )
        .route("/v1/devices/{id}/shared/list", get(remote_shared_list))
        .route("/v1/devices/{id}/shared/mkdir", post(remote_shared_mkdir))
        .route(
            "/v1/devices/{id}/shared/entry",
            delete(remote_shared_delete),
        )
        .route("/v1/devices/{id}/shared/upload", post(remote_shared_upload))
        .route(
            "/v1/devices/{id}/shared/download",
            post(remote_shared_download),
        )
        .route("/v1/devices/{id}/clipboard/push", post(push_clipboard))
        .route("/v1/devices/{id}/clipboard/pull", post(pull_clipboard))
        .route("/v1/devices/{id}/wol", post(wol))
        .route("/v1/devices/{id}", delete(revoke))
        // Mode A: Peer Emergency Terminal
        .route("/v1/devices/{id}/terminal/open", post(terminal_open))
        .route("/v1/terminal/{sid}/write", post(terminal_write))
        .route("/v1/terminal/{sid}/poll", get(terminal_poll))
        .route("/v1/terminal/{sid}/resize", post(terminal_resize))
        .route("/v1/terminal/{sid}", delete(terminal_close))
        // Mode B: Local SSH Client + DPAPI Profiles
        .route(
            "/v1/ssh/profiles",
            get(ssh_profiles_list).post(ssh_profiles_save),
        )
        .route("/v1/ssh/profiles/{id}", delete(ssh_profiles_delete))
        .route("/v1/ssh/connect", post(ssh_connect))
        .route("/v1/ssh/{sid}/write", post(ssh_write))
        .route("/v1/ssh/{sid}/poll", get(ssh_poll))
        .route("/v1/ssh/{sid}/resize", post(ssh_resize))
        .route("/v1/ssh/{sid}", delete(ssh_close))
        .route("/v1/drop", post(drop_files))
        .route("/v1/transfers", get(transfers))
        .route("/v1/transfers/{id}/cancel", post(cancel))
        .route("/v1/transfers/cancel-all", post(cancel_all))
        .route("/v1/settings", put(settings))
        .route(
            "/v1/settings/clipboard",
            get(clipboard_policy).put(set_clipboard_policy),
        )
        .route("/v1/security/rotate-cert", post(rotate))
        .route("/v1/events", get(events))
        .layer(middleware::from_fn_with_state(state.clone(), authorize))
        .with_state(state.clone());
    if let Err(e) = axum::serve(listener, app)
        .with_graceful_shutdown(state.stop.clone().cancelled_owned())
        .await
    {
        tracing::error!("IPC server: {e}");
        state.stop.cancel();
    }
}

type App = State<Shared>;

async fn status(State(s): App) -> Json<DaemonStatusResponse> {
    let cfg = s.config();
    let cfg_disk = cfg.clone();
    let ((host, controller), tunnel, proxy, shared_used) = tokio::join!(
        s.host_status_with_details(),
        s.mesh.telemetry_snapshot(false),
        tokio::task::spawn_blocking(crate::proxy_bypass::detect_proxy_tun),
        tokio::task::spawn_blocking(move || crate::shared_drive::used_bytes(&cfg_disk)),
    );
    let p = s.snapshot();
    let active_coord_url = s.coord().active_coord_url();
    let shared_quota = crate::shared_drive::quota_bytes(&cfg);
    let mut active_outbound_stream = s.native_player.active_telemetry();
    if let Some(stream) = active_outbound_stream.as_mut() {
        if !stream.is_lan {
            if let Some(peer) = p
                .cached_devices
                .iter()
                .find(|d| d.device_id == stream.target_device_id)
            {
                let mesh_ip = peer
                    .mesh_ip
                    .as_deref()
                    .filter(|ip| !ip.is_empty())
                    .unwrap_or(&peer.mesh_ipv4)
                    .split('/')
                    .next()
                    .unwrap_or_default()
                    .trim();
                if let Some(telem) = tunnel.peer_telemetry.get(mesh_ip) {
                    if let Some(lat) = telem.lat_ms {
                        stream.rtt_ms = Some(lat.round() as u64);
                    }
                    if telem.loss_pct.is_some() {
                        stream.loss_pct = telem.loss_pct;
                    }
                }
            }
        }
    }
    Json(DaemonStatusResponse {
        logged_in: p.device_id.is_some(),
        username: p.username,
        device_id: p.device_id,
        device_name: p.device_name,
        coord_connected: active_coord_url.is_some(),
        active_coord_url,
        active_target_device_id: p.active_target_device_id,
        local_ipv6_addrs: host.ipv6_addrs,
        local_lan_addrs: host.lan_addrs,
        local_mesh_ip: host.mesh_ip,
        proxy_tun_detected: proxy.ok().flatten(),
        mesh_nat_type: tunnel.local_nat_type,
        peer_telemetry: tunnel.peer_telemetry,
        active_outbound_stream,
        capture_online: host.capture_online,
        capture_busy: host.capture_busy,
        terminal_ready: host.terminal_ready,
        native_stream_active: s.native_player.is_active(),
        active_controller_name: controller.as_ref().map(|(_, n, _, _)| n.clone()),
        active_stream_summary: controller.as_ref().and_then(|(_, _, st, _)| st.clone()),
        active_route_summary: controller.and_then(|(_, _, _, rt)| rt),
        gamepad_driver_ready: host_probe::gamepad_driver_ready(),
        virtual_display_ready: host_probe::virtual_display_driver_ready(),
        shared_drive_used_bytes: shared_used.unwrap_or(0),
        shared_drive_quota_bytes: shared_quota,
        quic_listening: s.quic_port().is_some(),
        session_state: host.session_state,
        settings: cfg,
    })
}

async fn disconnect_capture(State(s): App) -> Result<StatusCode, ApiError> {
    let mut slot = s.controller.lock().await;
    s.close_locked(&mut slot)
        .await
        .map_err(|_| bad_request("断开本机采集串流会话失败，请确认本机采集服务和凭据正常"))?;
    Ok(StatusCode::NO_CONTENT)
}

async fn stream_window(
    State(s): App,
    Json(req): Json<StreamWindowRequest>,
) -> Result<Json<StreamWindowResponse>, ApiError> {
    Ok(Json(
        launcher::control_stream_window(&s, req.action)
            .await
            .map_err(|e| {
                tracing::warn!("stream window control failed: {e:#}");
                bad_request("控制原生串流窗口失败")
            })?,
    ))
}

async fn take_stream_plan(
    State(s): App,
    Extension(generation): Extension<u64>,
    Query(query): Query<StreamStopRequest>,
) -> Result<Json<StreamPlanDto>, ApiError> {
    let ipc = s.ipc.read().unwrap();
    if ipc.generation != generation {
        return Err(ApiError(StatusCode::UNAUTHORIZED, "expired IPC token"));
    }
    s.native_player
        .claim_plan(&s, query.session_id.as_deref())
        .map(Json)
        .ok_or(ApiError(StatusCode::NOT_FOUND, "no pending stream plan"))
}

fn stop_id(body: &[u8]) -> Result<Option<String>, ApiError> {
    if body.iter().all(u8::is_ascii_whitespace) {
        return Ok(None);
    }
    serde_json::from_slice::<StreamStopRequest>(body)
        .map(|req| req.session_id)
        .map_err(|_| bad_request("invalid stream stop request"))
}

#[derive(serde::Deserialize)]
struct StreamLeaseSignal {
    session_id: String,
    first_frame_confirmed: bool,
}
async fn stream_lease(
    State(s): App,
    Extension(generation): Extension<u64>,
    Json(signal): Json<StreamLeaseSignal>,
) -> Result<StatusCode, ApiError> {
    if s.ipc.read().unwrap().generation != generation {
        return Err(ApiError(StatusCode::UNAUTHORIZED, "expired IPC token"));
    }
    s.native_player
        .lease_signal(&signal.session_id, signal.first_frame_confirmed)
        .await
        .map_err(|e| ApiError(StatusCode::CONFLICT, e))?;
    Ok(StatusCode::NO_CONTENT)
}
async fn stop_stream(
    State(s): App,
    Extension(generation): Extension<u64>,
    body: axum::body::Bytes,
) -> Result<StatusCode, ApiError> {
    let release = {
        let ipc = s.ipc.read().unwrap();
        if ipc.generation != generation {
            return Err(ApiError(StatusCode::UNAUTHORIZED, "expired IPC token"));
        }
        s.native_player.stop_matching_and_release(
            &s,
            stop_id(&body)?.as_deref(),
            moondrop_player::TerminationReason::UserDisconnect,
        )
    };
    release.await;
    Ok(StatusCode::NO_CONTENT)
}

async fn shutdown_all(State(s): App, Json(req): Json<ShutdownAllRequest>) -> StatusCode {
    let state = s.clone();
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(120)).await;
        let _ = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            launcher::control_stream_window(&state, StreamWindowAction::Close),
        )
        .await;
        state.terminal.close_all().await;
        if req.stop_capture {
            state.capture_supervisor.stop().await;
        }
        state.mesh.stop_and_zeroize().await;
        state.stop.cancel();
    });
    StatusCode::NO_CONTENT
}

async fn repair_ipv6(State(s): App) -> Result<Json<Ipv6RepairResponse>, ApiError> {
    let mut report =
        tokio::task::spawn_blocking(crate::ipv6_win::ensure_physical_adapters_ipv6_enabled)
            .await
            .map_err(|_| bad_request("执行物理网卡 IPv6 修复任务失败"))?
            .map_err(|e| {
                tracing::warn!("repair-ipv6 failed: {e:#}");
                bad_request("无法修改物理网卡 IPv6 绑定，请确认 MoonDrop 后台服务以管理员权限运行")
            })?;
    if !report.enabled_adapters.is_empty() {
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    }
    let mesh = s.snapshot().mesh_config;
    let bind = s.bind.ip();
    let ifaces = tokio::task::spawn_blocking(move || host_probe::interfaces(mesh.as_ref(), bind))
        .await
        .unwrap_or_default();
    report.ipv6_addrs_after = ifaces.ipv6;
    s.mesh.notify_network_changed().await;
    s.sync_proxy_bypass().await;
    s.emit(IpcEvent::StatusUpdated);
    s.trigger_heartbeat();
    Ok(Json(report))
}

async fn register(State(s): App, Json(req): Json<RegisterRequest>) -> Reply<UserInfo> {
    let auth = s.coord().register(&req).await?;
    let user = auth.user.clone();
    s.authenticate(auth).await?;
    Ok(Json(user))
}
async fn login(State(s): App, Json(req): Json<LoginRequest>) -> Reply<UserInfo> {
    let auth = s.coord().login(&req).await?;
    let user = auth.user.clone();
    s.authenticate(auth).await?;
    Ok(Json(user))
}
async fn logout(State(s): App) -> Result<StatusCode, ApiError> {
    s.logout().await?;
    Ok(StatusCode::NO_CONTENT)
}
async fn devices(State(s): App) -> Json<Vec<DeviceSummary>> {
    Json(s.snapshot().cached_devices)
}
async fn probe(State(s): App, Path(id): Path<String>) -> Reply<Vec<RouteProbeResult>> {
    let p = s.snapshot();
    let peer = p.peer(&id)?;
    let ticket = s.ticket(&id).await?;
    Ok(Json(
        probe_device_routes(
            peer,
            &s.config(),
            &ticket.ticket,
            &s.mesh.telemetry_snapshot(true).await,
        )
        .await?
        .results,
    ))
}
async fn connect(
    State(s): App,
    Extension(generation): Extension<u64>,
    Path(id): Path<String>,
    Json(req): Json<ConnectDeviceRequest>,
) -> Result<Response, ApiError> {
    if matches!(req.mode, ConnectMode::Pair | ConnectMode::Stream) {
        s.clear_auto_pair_backoff(&id);
    }
    Ok(
        match launcher::connect_authorized(&s, &id, req, generation, true)
            .await
            .map_err(bad_request)?
        {
            ConnectOutcome::Ready(res) => Json(res).into_response(),
            ConnectOutcome::BusyConflict(res) => (StatusCode::CONFLICT, Json(res)).into_response(),
        },
    )
}
async fn remote_apps(
    State(s): App,
    Path(id): Path<String>,
) -> Result<Json<RemoteAppsResponse>, ApiError> {
    Ok(Json(
        launcher::fetch_remote_apps(&s, &id)
            .await
            .map_err(bad_request)?,
    ))
}
async fn remote_power(
    State(s): App,
    Path(id): Path<String>,
    Json(req): Json<RemotePowerRequest>,
) -> Result<StatusCode, ApiError> {
    launcher::send_remote_power(&s, &id, req.action)
        .await
        .map_err(bad_request)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn remote_hotkey(
    State(s): App,
    Path(id): Path<String>,
    Json(req): Json<RemoteHotkeyRequest>,
) -> Result<StatusCode, ApiError> {
    launcher::send_remote_hotkey(&s, &id, req.combo)
        .await
        .map_err(bad_request)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn local_power_policy_get(State(s): App) -> Json<DevicePowerPolicy> {
    let cfg = s.config();
    Json(crate::power_policy::query_local_power_policy(cfg.prevent_sleep).await)
}

async fn local_power_policy_put(
    State(s): App,
    Json(req): Json<DevicePowerPolicy>,
) -> Reply<DevicePowerPolicy> {
    let applied = crate::power_policy::apply_local_power_policy(&req).await?;
    let mut cfg = s.config();
    if cfg.prevent_sleep != req.prevent_sleep {
        cfg.prevent_sleep = req.prevent_sleep;
        s.settings(cfg).await?;
    }
    Ok(Json(applied))
}

async fn remote_power_policy_get(
    State(s): App,
    Path(id): Path<String>,
) -> Result<Json<DevicePowerPolicy>, ApiError> {
    Ok(Json(
        launcher::fetch_remote_power_policy(&s, &id)
            .await
            .map_err(bad_request)?,
    ))
}

async fn remote_power_policy_put(
    State(s): App,
    Path(id): Path<String>,
    Json(req): Json<DevicePowerPolicy>,
) -> Result<Json<DevicePowerPolicy>, ApiError> {
    Ok(Json(
        launcher::apply_remote_power_policy(&s, &id, &req)
            .await
            .map_err(bad_request)?,
    ))
}

#[derive(serde::Deserialize)]
struct PathParam {
    #[serde(default)]
    path: String,
}

#[derive(serde::Deserialize)]
struct PollParam {
    #[serde(default = "default_poll_wait_ms")]
    wait_ms: u64,
}

fn default_poll_wait_ms() -> u64 {
    200
}

// -----------------------------------------------------------------------------
// Mode A — Peer Emergency Terminal IPC Handlers
// -----------------------------------------------------------------------------

async fn terminal_open(
    State(s): App,
    Path(id): Path<String>,
    req: Option<Json<LocalTerminalOpenRequest>>,
) -> Response {
    let payload = req.map(|Json(v)| v).unwrap_or_default();
    match s.terminal.open_peer_terminal(&s, &id, payload).await {
        Ok(resp) => Json::<LocalTerminalOpenResponse>(resp).into_response(),
        Err(err) => terminal_error_response(err),
    }
}

async fn terminal_write(
    State(s): App,
    Path(sid): Path<String>,
    Json(req): Json<TerminalWriteRequest>,
) -> Response {
    match s.terminal.peer_terminal_write(&sid, req).await {
        Ok(resp) => Json::<TerminalIoResponse>(resp).into_response(),
        Err(err) => terminal_error_response(err),
    }
}

async fn terminal_poll(
    State(s): App,
    Path(sid): Path<String>,
    Query(q): Query<PollParam>,
) -> Response {
    match s.terminal.peer_terminal_poll(&sid, q.wait_ms).await {
        Ok(resp) => Json::<TerminalIoResponse>(resp).into_response(),
        Err(err) => terminal_error_response(err),
    }
}

async fn terminal_resize(
    State(s): App,
    Path(sid): Path<String>,
    Json(req): Json<TerminalResizeRequest>,
) -> Response {
    match s.terminal.peer_terminal_resize(&sid, req).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(err) => terminal_error_response(err),
    }
}

async fn terminal_close(State(s): App, Path(sid): Path<String>) -> Response {
    match s.terminal.peer_terminal_close(&sid).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(err) => terminal_error_response(err),
    }
}

// -----------------------------------------------------------------------------
// Mode B — Local SSH Client & DPAPI Profile IPC Handlers
// -----------------------------------------------------------------------------

async fn ssh_profiles_list(State(s): App) -> Response {
    match s.terminal.list_ssh_profiles_api() {
        Ok(list) => Json::<Vec<SshProfileDto>>(list).into_response(),
        Err(err) => terminal_error_response(err),
    }
}

async fn ssh_profiles_save(State(s): App, Json(req): Json<SaveSshProfileRequest>) -> Response {
    match s.terminal.save_ssh_profile(req) {
        Ok(dto) => Json::<SshProfileDto>(dto).into_response(),
        Err(err) => terminal_error_response(err),
    }
}

async fn ssh_profiles_delete(State(s): App, Path(id): Path<String>) -> Response {
    match s.terminal.delete_ssh_profile(&id) {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(err) => terminal_error_response(err),
    }
}

async fn ssh_connect(State(s): App, Json(req): Json<SshConnectRequest>) -> Response {
    match s.terminal.connect_ssh(&s, req).await {
        Ok(resp) => Json::<SshConnectResponse>(resp).into_response(),
        Err(err) => terminal_error_response(err),
    }
}

async fn ssh_write(
    State(s): App,
    Path(sid): Path<String>,
    Json(req): Json<TerminalWriteRequest>,
) -> Response {
    match s.terminal.ssh_write(&sid, req).await {
        Ok(resp) => Json::<TerminalIoResponse>(resp).into_response(),
        Err(err) => terminal_error_response(err),
    }
}

async fn ssh_poll(State(s): App, Path(sid): Path<String>, Query(q): Query<PollParam>) -> Response {
    match s.terminal.ssh_poll(&sid, q.wait_ms).await {
        Ok(resp) => Json::<TerminalIoResponse>(resp).into_response(),
        Err(err) => terminal_error_response(err),
    }
}

async fn ssh_resize(
    State(s): App,
    Path(sid): Path<String>,
    Json(req): Json<TerminalResizeRequest>,
) -> Response {
    match s.terminal.ssh_resize(&sid, req).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(err) => terminal_error_response(err),
    }
}

async fn ssh_close(State(s): App, Path(sid): Path<String>) -> Response {
    match s.terminal.ssh_close(&sid).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(err) => terminal_error_response(err),
    }
}

async fn remote_shared_list(
    State(s): App,
    Path(id): Path<String>,
    Query(q): Query<PathParam>,
) -> Result<Json<SharedDriveListResponse>, ApiError> {
    Ok(Json(
        launcher::list_remote_shared_drive(&s, &id, &q.path)
            .await
            .map_err(bad_request)?,
    ))
}

async fn remote_shared_mkdir(
    State(s): App,
    Path(id): Path<String>,
    Json(req): Json<SharedDriveMkdirRequest>,
) -> Result<StatusCode, ApiError> {
    launcher::mkdir_remote_shared_drive(&s, &id, &req.path)
        .await
        .map_err(bad_request)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn remote_shared_delete(
    State(s): App,
    Path(id): Path<String>,
    Query(q): Query<PathParam>,
) -> Result<StatusCode, ApiError> {
    launcher::delete_remote_shared_drive(&s, &id, &q.path)
        .await
        .map_err(bad_request)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn remote_shared_upload(
    State(s): App,
    Path(id): Path<String>,
    Json(req): Json<SharedDriveUploadRequest>,
) -> Result<(StatusCode, Json<SharedDriveTransferResponse>), ApiError> {
    let res = launcher::upload_remote_shared_drive(&s, &id, req)
        .await
        .map_err(bad_request)?;
    Ok((StatusCode::ACCEPTED, Json(res)))
}

async fn remote_shared_download(
    State(s): App,
    Path(id): Path<String>,
    Json(req): Json<SharedDriveDownloadRequest>,
) -> Result<(StatusCode, Json<SharedDriveTransferResponse>), ApiError> {
    let res = launcher::download_remote_shared_drive(&s, &id, req)
        .await
        .map_err(bad_request)?;
    Ok((StatusCode::ACCEPTED, Json(res)))
}
async fn push_clipboard(
    State(s): App,
    Path(id): Path<String>,
    Json(req): Json<ClipboardTextPayload>,
) -> Result<StatusCode, ApiError> {
    launcher::push_remote_clipboard(&s, &id, req.text)
        .await
        .map_err(bad_request)?;
    Ok(StatusCode::NO_CONTENT)
}
async fn pull_clipboard(
    State(s): App,
    Path(id): Path<String>,
) -> Result<Json<ClipboardTextPayload>, ApiError> {
    let text = launcher::pull_remote_clipboard(&s, &id)
        .await
        .map_err(bad_request)?;
    Ok(Json(ClipboardTextPayload { text }))
}
async fn wol(State(s): App, Path(id): Path<String>) -> Result<StatusCode, ApiError> {
    let p = s.snapshot();
    let peer = p.peer(&id)?;
    if !peer.wol_enabled || peer.mac_addrs.is_empty() {
        return Err(bad_request("WOL unavailable"));
    }
    let macs = peer.mac_addrs.clone();
    tokio::task::spawn_blocking(move || {
        for mac in macs {
            host_probe::send_wol_magic_packet(&mac)?;
        }
        Ok::<_, anyhow::Error>(())
    })
    .await
    .context("WOL worker failed")??;
    Ok(StatusCode::NO_CONTENT)
}
async fn revoke(State(s): App, Path(id): Path<String>) -> Result<StatusCode, ApiError> {
    s.revoke(&id).await?;
    Ok(StatusCode::NO_CONTENT)
}

fn address(hint: &str) -> Option<IpAddr> {
    let host = hint.split('/').next()?.trim();
    host.parse::<SocketAddr>()
        .map(|s| s.ip())
        .or_else(|_| host.trim_matches(['[', ']']).parse::<IpAddr>())
        .ok()
        .map(|ip| ip.to_canonical())
}
pub fn resolve_target<'a>(s: &'a PersistedState, req: &DropRequest) -> Result<&'a DeviceSummary> {
    let receiver = |d: &DeviceSummary| {
        d.transfer_port != 0 && d.capabilities.as_ref().is_none_or(|c| c.can_receive_drop)
    };
    if let Some(id) = &req.target_device_id {
        let target = s.peer(id)?;
        ensure!(receiver(target), "no receiver");
        return Ok(target);
    }
    let siblings = || {
        s.cached_devices
            .iter()
            .filter(|d| Some(&d.device_id) != s.device_id.as_ref() && receiver(d))
    };
    if let Some(hint) = req
        .active_host_hint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let ip = address(hint);
        let mut matches = siblings().filter(|d| {
            d.name.eq_ignore_ascii_case(hint)
                || ip.is_some()
                    && d.ipv6_addrs
                        .iter()
                        .chain(&d.lan_addrs)
                        .chain(&d.mesh_ip)
                        .chain([&d.mesh_ipv4])
                        .any(|v| address(v) == ip)
        });
        if let Some(peer) = matches.next() {
            ensure!(matches.next().is_none(), "ambiguous host");
            return Ok(peer);
        }
    }
    if let Some(peer) = s
        .active_target_device_id
        .as_deref()
        .and_then(|id| s.peer(id).ok())
        .filter(|d| receiver(d))
    {
        return Ok(peer);
    }
    let mut online = siblings().filter(|d| d.online);
    let peer = online.next().context("no target")?;
    ensure!(online.next().is_none(), "ambiguous target");
    Ok(peer)
}
async fn drop_files(
    State(s): App,
    Json(mut req): Json<DropRequest>,
) -> Result<(StatusCode, Json<DropAcceptedResponse>), ApiError> {
    // Direct file drop handoff from the active native streaming window.
    if req.target_device_id.is_none() && req.active_host_hint.is_none() {
        req.target_device_id = s.native_player.active_target_device_id();
    }
    let p = s.snapshot();
    let peer = resolve_target(&p, &req).map_err(|_| bad_request("select a target device"))?;
    if let Some(prior) = s.prior_drop(peer, req.drop_id.as_deref()) {
        return Ok((StatusCode::ACCEPTED, Json(prior)));
    }
    let sources = tokio::task::spawn_blocking(move || {
        crate::transfer_client::prepare_drop(req.paths, req.verified_files)
    })
    .await
    .context("drop verification task")?
    .map_err(|_| bad_request("drop identity verification failed"))?;
    let response = s
        .enqueue_drop_idempotent(peer, sources, req.drop_id.as_deref())
        .map_err(|_| bad_request("invalid paths"))?;
    Ok((StatusCode::ACCEPTED, Json(response)))
}
async fn transfers(State(s): App) -> Json<Vec<TransferRecord>> {
    Json(s.transfers.records())
}
async fn cancel(State(s): App, Path(id): Path<String>) -> StatusCode {
    if s.transfers.cancel_transfer(&id) {
        StatusCode::NO_CONTENT
    } else {
        StatusCode::NOT_FOUND
    }
}
async fn cancel_all(State(s): App) -> StatusCode {
    s.transfers.cancel_all();
    StatusCode::NO_CONTENT
}
async fn clipboard_policy(State(s): App) -> Json<crate::state::ClipboardPolicy> {
    Json(s.snapshot().clipboard)
}
async fn set_clipboard_policy(
    State(s): App,
    Json(policy): Json<crate::state::ClipboardPolicy>,
) -> Result<StatusCode, ApiError> {
    let _guard = s.account_lock.lock().await;
    s.update(|p| p.clipboard = policy)?;
    s.trigger_heartbeat();
    Ok(StatusCode::NO_CONTENT)
}
async fn settings(State(s): App, Json(cfg): Json<DaemonConfig>) -> Result<StatusCode, ApiError> {
    s.settings(cfg)
        .await
        .map_err(|_| bad_request("invalid or immutable settings"))?;
    Ok(StatusCode::NO_CONTENT)
}
async fn rotate(State(s): App) -> Reply<serde_json::Value> {
    Ok(Json(
        serde_json::json!({"cert_sha256":s.rotate_tls_identity().await?}),
    ))
}
async fn events(
    State(s): App,
    Extension(expired): Extension<tokio_util::sync::CancellationToken>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let stream = stream::unfold(
        (s.subscribe(), s.stop.clone(), expired),
        |(mut rx, stop, expired)| async move {
            let event = tokio::select! {
                biased;
                _=expired.cancelled()=>return None,
                _=stop.cancelled()=>return None,
                result=rx.recv()=>match result{
                    Ok(event)=>event,
                    Err(RecvError::Closed)=>return None,
                    Err(RecvError::Lagged(_))=>IpcEvent::StatusUpdated
                }
            };
            Some((
                Ok(Event::default().json_data(event).ok()?),
                (rx, stop, expired),
            ))
        },
    );
    Sse::new(stream).keep_alive(KeepAlive::default())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::test_state_with_peer;
    use std::time::Instant;

    #[tokio::test]
    async fn only_manual_pair_and_stream_connections_reset_backoff() -> Result<()> {
        for mode in [
            ConnectMode::Terminal,
            ConnectMode::Pair,
            ConnectMode::Stream,
        ] {
            let (_tmp, state, peer) = test_state_with_peer()?;
            state.update(|p| p.cached_devices = vec![peer.clone()])?;
            let now = Instant::now();
            assert!(state.try_queue_auto_pair(&peer, true, now));
            state.finish_auto_pair(&peer, true, now);
            assert!(!state.try_queue_auto_pair(&peer, true, now));
            let result = connect(
                State(state.clone()),
                Extension(0),
                Path(peer.device_id.clone()),
                Json(ConnectDeviceRequest {
                    mode,
                    force_takeover: false,
                    app_name: None,
                    app_id: None,
                }),
            )
            .await;
            assert!(result.is_err());
            assert_eq!(
                state.try_queue_auto_pair(&peer, true, now),
                mode != ConnectMode::Terminal
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn disconnect_capture_closes_session_clears_controller_and_emits_status_updated(
    ) -> Result<()> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let closed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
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

        *state.controller.lock().await =
            Some(crate::state::Controller::new(CaptureTakeoverRequest {
                requester_device_id: "dev-1".into(),
                requester_name: "DESKTOP-1MUGCDB".into(),
                stream_summary: None,
                route_summary: None,
            }));
        let mut rx = state.subscribe();
        let status = disconnect_capture(State(state.clone()))
            .await
            .map_err(|e| anyhow::anyhow!("{} {}", e.0, e.1))?;
        assert_eq!(status, StatusCode::NO_CONTENT);
        assert!(closed.load(std::sync::atomic::Ordering::SeqCst));
        assert!(state.controller.lock().await.is_none());

        let mut saw_status = false;
        while let Ok(event) = rx.try_recv() {
            if matches!(event, IpcEvent::StatusUpdated) {
                saw_status = true;
            }
        }
        assert!(saw_status, "expected StatusUpdated event");
        Ok(())
    }

    #[tokio::test]
    async fn shutdown_all_cancels_daemon_stop_token() -> Result<()> {
        let (_tmp, state, _peer) = test_state_with_peer()?;
        assert!(!state.stop.is_cancelled());
        let status = shutdown_all(
            State(state.clone()),
            Json(ShutdownAllRequest {
                stop_capture: false,
            }),
        )
        .await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        tokio::time::timeout(std::time::Duration::from_secs(4), state.stop.cancelled()).await?;
        assert!(state.stop.is_cancelled());
        Ok(())
    }

    #[tokio::test]
    async fn p_m26_drop_id_deduplicates_retries_atomically_per_target() -> Result<()> {
        let (tmp, state, peer) = test_state_with_peer()?;
        let mut peer2 = peer.clone();
        peer2.device_id = "peer-2".into();
        peer2.name = "B".into();
        state.update(|p| p.cached_devices = vec![peer.clone(), peer2.clone()])?;

        let sample = tmp.path().join("dedup.txt");
        std::fs::write(&sample, b"hello drop dedup")?;

        let req = DropRequest {
            verified_files: vec![],
            paths: vec![sample.display().to_string()],
            target_device_id: Some(peer.device_id.clone()),
            active_host_hint: None,
            drop_id: Some("drop-idem-001".into()),
        };
        let (st1, Json(first)) = drop_files(State(state.clone()), Json(req.clone()))
            .await
            .map_err(|e| anyhow::anyhow!("{} {}", e.0, e.1))?;
        assert_eq!(st1, StatusCode::ACCEPTED);
        assert_eq!(first.transfer_ids.len(), 1);

        // Retrying with the same (target, drop_id) returns the EXACT prior batch without new transfers.
        let (st2, Json(retry)) = drop_files(State(state.clone()), Json(req.clone()))
            .await
            .map_err(|e| anyhow::anyhow!("{} {}", e.0, e.1))?;
        assert_eq!(st2, StatusCode::ACCEPTED);
        assert_eq!(retry.batch_id, first.batch_id);
        assert_eq!(retry.transfer_ids, first.transfer_ids);
        assert_eq!(state.transfers.records().len(), 1);

        // Same drop_id targeting a different device is NOT conflated.
        let (_, Json(other_target)) = drop_files(
            State(state.clone()),
            Json(DropRequest {
                target_device_id: Some(peer2.device_id.clone()),
                ..req.clone()
            }),
        )
        .await
        .map_err(|e| anyhow::anyhow!("{} {}", e.0, e.1))?;
        assert_ne!(other_target.batch_id, first.batch_id);
        assert_eq!(state.transfers.records().len(), 2);

        // Different drop_id on the same target creates a fresh batch.
        let (_, Json(fresh)) = drop_files(
            State(state.clone()),
            Json(DropRequest {
                drop_id: Some("drop-idem-002".into()),
                ..req
            }),
        )
        .await
        .map_err(|e| anyhow::anyhow!("{} {}", e.0, e.1))?;
        assert_ne!(fresh.batch_id, first.batch_id);
        assert_eq!(state.transfers.records().len(), 3);
        Ok(())
    }

    #[test]
    fn stop_accepts_empty_or_scoped_body_and_rejects_malformed() {
        assert!(matches!(stop_id(b""), Ok(None)));
        assert!(matches!(stop_id(b"{}"), Ok(None)));
        assert_eq!(
            stop_id(br#"{"session_id":"old"}"#)
                .ok()
                .flatten()
                .as_deref(),
            Some("old")
        );
        assert!(stop_id(b"{").is_err());
    }
}
