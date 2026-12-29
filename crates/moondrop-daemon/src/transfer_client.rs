//! Pinned peer routing and concurrent resumable uploads.
use crate::{
    mesh_mgr::{MeshTelemetrySnapshot, PeerTunnelState},
    now,
    state::Shared,
    transfer_server::MAX_CHUNK,
};
use anyhow::{ensure, Context, Result};
use axum::body::Bytes;
use futures_util::{future::join_all, stream};
use moondrop_core::{
    config::{DaemonConfig, RoutePolicy},
    crypto::build_pinned_peer_tls_config,
    path_guard::validate_single_name,
    protocol::*,
    rate_limit::RateLimiter,
    virtual_tar::VirtualTarStream,
};
use reqwest::{Client, Method, RequestBuilder, StatusCode};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fs::File,
    io::{Read, Seek, SeekFrom},
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

pub fn pinned_client(peer: &DeviceSummary) -> Result<Client> {
    let mut tls = build_pinned_peer_tls_config([&peer.cert_sha256])?;
    tls.alpn_protocols = vec![b"h2".to_vec()];
    Ok(Client::builder()
        .https_only(true)
        .http2_prior_knowledge()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(4))
        .use_preconfigured_tls(tls)
        .build()?)
}

pub fn candidates(
    peer: &DeviceSummary,
    policy: RoutePolicy,
) -> Vec<(u8, SocketAddr, &'static str)> {
    let mut list = Vec::new();
    if peer.transfer_port == 0
        || peer
            .capabilities
            .as_ref()
            .is_some_and(|c| c.is_pure_controller())
    {
        return list;
    }
    let tunnel = peer
        .mesh_ip
        .as_deref()
        .filter(|ip| !ip.is_empty())
        .unwrap_or(&peer.mesh_ipv4);
    let tunnel_ip = tunnel
        .split('/')
        .next()
        .and_then(|s| s.parse::<IpAddr>().ok());
    let mut add = |raw: &str, tier, label| {
        let host = raw.split('/').next().unwrap_or("").trim_matches(['[', ']']);
        if let Ok(ip) = host.parse::<IpAddr>() {
            let ip = ip.to_canonical();
            if (tier == 0) == ip.is_ipv6()
                && !ip.is_unspecified()
                && !ip.is_multicast()
                && (tier != 1 || Some(ip) != tunnel_ip)
            {
                list.push((tier, SocketAddr::new(ip, peer.transfer_port), label));
            }
        }
    };
    if matches!(
        policy,
        RoutePolicy::Ipv6FirstThenMesh | RoutePolicy::Ipv6Only
    ) {
        for ip in &peer.ipv6_addrs {
            add(ip, 0, "IPv6直连")
        }
    }
    if matches!(
        policy,
        RoutePolicy::Ipv6FirstThenMesh | RoutePolicy::LanOnly
    ) {
        for ip in &peer.lan_addrs {
            add(ip, 1, "局域网")
        }
    }
    if matches!(
        policy,
        RoutePolicy::Ipv6FirstThenMesh | RoutePolicy::MeshOnly
    ) {
        add(tunnel, 2, "Mesh")
    }
    list.sort_unstable();
    list.dedup();
    list
}

const TUNNEL_RECONFIRM_DELAY: Duration = Duration::from_millis(800);

#[derive(Clone)]
pub struct PeerRoute {
    pub address: SocketAddr,
    pub label: String,
    pub relayed: bool,
    pub rtt_ms: u64,
    pub ping: PeerPingResponse,
    tunnel: Option<PeerTunnelState>,
    client: Client,
}
impl PeerRoute {
    pub fn is_lan(&self) -> bool {
        !self.is_tunnel() && self.label == "局域网"
    }

    pub(crate) fn verified_p2p(&self) -> bool {
        self.tunnel == Some(PeerTunnelState::DirectP2p)
    }
    pub(crate) fn unverified_tunnel(&self) -> bool {
        self.tunnel == Some(PeerTunnelState::Unknown)
    }

    pub fn is_tunnel(&self) -> bool {
        self.tunnel.is_some()
    }

    fn apply_tunnel(&mut self, snapshot: &MeshTelemetrySnapshot) -> bool {
        if self.is_tunnel() {
            self.tunnel = Some(tunnel_state(self.address, snapshot));
            let (_, label, relayed) = classify(2, "Mesh", self.address, snapshot);
            self.label = label.into();
            self.relayed = relayed;
        }
        self.relayed
    }

    pub(crate) async fn refresh_tunnel(&mut self, state: &Shared) {
        if self.is_tunnel() {
            let snapshot = state.mesh.telemetry_snapshot(false).await;
            self.apply_tunnel(&snapshot);
        }
    }

    pub(crate) async fn confirm_tunnel(&mut self, state: &Shared) {
        self.confirm_tunnel_with(|| state.mesh.telemetry_snapshot(true))
            .await
    }

    async fn confirm_tunnel_with<F, Fut>(&mut self, mut sample: F)
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = MeshTelemetrySnapshot>,
    {
        if self.is_tunnel() && self.apply_tunnel(&sample().await) {
            tokio::time::sleep(TUNNEL_RECONFIRM_DELAY).await;
            self.apply_tunnel(&sample().await);
        }
    }

    pub fn request(&self, method: Method, path: &str, ticket: &str) -> RequestBuilder {
        self.client
            .request(method, format!("https://{}/p2p/v1/{path}", self.address))
            .bearer_auth(ticket)
    }
}

pub struct Probe {
    pub results: Vec<RouteProbeResult>,
    pub best: Option<PeerRoute>,
    pub routes: Vec<PeerRoute>,
    pub blocked_by_relay_policy: bool,
}

fn tunnel_state(addr: SocketAddr, snapshot: &MeshTelemetrySnapshot) -> PeerTunnelState {
    snapshot
        .peers_by_ipv4
        .get(&addr.ip().to_string())
        .copied()
        .unwrap_or(PeerTunnelState::Unknown)
}

fn classify(
    tier: u8,
    label: &'static str,
    addr: SocketAddr,
    snapshot: &MeshTelemetrySnapshot,
) -> (u8, &'static str, bool) {
    if tier == 2 {
        match tunnel_state(addr, snapshot) {
            PeerTunnelState::DirectP2p => return (2, "P2P直连", false),
            PeerTunnelState::Relayed => return (3, "云中转应急", true),
            // The bool is a cost/policy flag. Only explicit P2P telemetry lifts the cap.
            _ => return (3, "Mesh（未验证）", true),
        }
    }
    (tier, label, false)
}

fn select_routes(mut all: Vec<(u8, RouteProbeResult, Option<PeerRoute>)>, allow: bool) -> Probe {
    all.sort_by_key(|(tier, result, _)| (*tier, result.rtt_ms.unwrap_or(u64::MAX)));
    let routes: Vec<PeerRoute> = all
        .iter_mut()
        .filter_map(|(_, _, route)| route.take().filter(|r| allow || !r.relayed))
        .collect();
    let best = routes.first().cloned();
    let blocked_by_relay_policy = !allow && best.is_none() && all.iter().any(|(_, r, _)| r.relayed);
    Probe {
        results: all.into_iter().map(|(_, r, _)| r).collect(),
        best,
        routes,
        blocked_by_relay_policy,
    }
}

pub async fn probe_device_routes(
    peer: &DeviceSummary,
    cfg: &DaemonConfig,
    ticket: &str,
    snapshot: &MeshTelemetrySnapshot,
) -> Result<Probe> {
    let client = pinned_client(peer)?;
    let probes = candidates(peer, cfg.route_policy)
        .into_iter()
        .map(|(tier, addr, label)| {
            let (tier, label, relayed) = classify(tier, label, addr, snapshot);
            let http = client.clone();
            async move {
                let start = Instant::now();
                let endpoint = format!("https://{addr}");
                let ping_url = format!("{endpoint}/p2p/v1/ping");
                let response = async {
                    let r = http
                        .get(&ping_url)
                        .bearer_auth(ticket)
                        .timeout(Duration::from_millis(2500))
                        .send()
                        .await?
                        .error_for_status()?;
                    ensure!(r.version() == reqwest::Version::HTTP_2, "expected HTTP/2");
                    let ping = r.json::<PeerPingResponse>().await?;
                    ensure!(ping.device_id == peer.device_id, "wrong peer");
                    Ok::<_, anyhow::Error>(ping)
                }
                .await
                .ok();
                let cold_rtt_ms = start.elapsed().as_millis() as u64;
                let rtt_ms = if response.is_some() {
                    let warm_start = Instant::now();
                    let warm_ok = http
                        .get(&ping_url)
                        .bearer_auth(ticket)
                        .timeout(Duration::from_millis(1200))
                        .send()
                        .await
                        .and_then(reqwest::Response::error_for_status)
                        .is_ok();
                    if warm_ok {
                        (warm_start.elapsed().as_millis() as u64).min(cold_rtt_ms)
                    } else {
                        cold_rtt_ms
                    }
                } else {
                    cold_rtt_ms
                };
                let route = response.map(|ping| PeerRoute {
                    address: addr,
                    label: label.into(),
                    relayed,
                    tunnel: (tier >= 2).then(|| tunnel_state(addr, snapshot)),
                    rtt_ms,
                    ping,
                    client: http,
                });
                let result = RouteProbeResult {
                    endpoint,
                    route_type: label.into(),
                    relayed,
                    reachable: route.is_some(),
                    rtt_ms: route.as_ref().map(|r| r.rtt_ms),
                    capture_busy: route.as_ref().is_some_and(|r| r.ping.capture_busy),
                    active_controller_name: route
                        .as_ref()
                        .and_then(|r| r.ping.active_controller_name.clone()),
                };
                (tier, result, route)
            }
        });
    Ok(select_routes(
        join_all(probes).await,
        cfg.allow_cloud_relay_emergency,
    ))
}

const FILE_RELAY_BLOCKED: &str = "当前跨网 P2P 直连打洞未成功，已阻止文件传输走云中转；请在「设置→网络」开启「允许云中继应急」或检查直连网络";

fn upload_route(probe: Probe) -> Result<PeerRoute> {
    ensure!(!probe.blocked_by_relay_policy, FILE_RELAY_BLOCKED);
    probe.best.context("no reachable peer route")
}

type Prepared = (Arc<Source>, TransferKind, u64);

pub(crate) struct DropSource {
    path: PathBuf,
    prepared: Option<Prepared>,
}

pub(crate) fn prepare_drop(
    paths: Vec<String>,
    verified_files: Vec<VerifiedDropFileDto>,
) -> Result<Vec<DropSource>> {
    let verified = !verified_files.is_empty();
    let mut manifest = crate::verified_drop::Manifest::new();
    for item in verified_files {
        ensure!(
            manifest.insert(PathBuf::from(&item.path), item).is_none(),
            "duplicate verified path"
        );
    }
    let mut sources = Vec::new();
    for raw in paths {
        ensure!(!raw.is_empty(), "missing path");
        let path = PathBuf::from(raw);
        let prepared = if !verified {
            None
        } else if path.is_dir() {
            let archive = crate::verified_drop::Archive::new(&path, &mut manifest)?;
            let size = archive.size;
            Some((
                Arc::new(Source::VerifiedTar(Mutex::new(archive))),
                TransferKind::TarDir,
                size,
            ))
        } else {
            let (file, size) = crate::verified_drop::open(&path, &mut manifest)?;
            Some((
                Arc::new(Source::File(Mutex::new(file))),
                TransferKind::File,
                size,
            ))
        };
        sources.push(DropSource { path, prepared });
    }
    ensure!(manifest.is_empty(), "missing verified drop file");
    Ok(sources)
}

enum Source {
    VerifiedTar(Mutex<crate::verified_drop::Archive>),
    File(Mutex<File>),
    Tar(VirtualTarStream),
}
impl Source {
    fn open(path: PathBuf) -> Result<(Arc<Self>, TransferKind, u64)> {
        if path.is_dir() {
            let stream = VirtualTarStream::from_dir(&path)?;
            let size = stream.total_size();
            Ok((Arc::new(Self::Tar(stream)), TransferKind::TarDir, size))
        } else {
            let file = File::open(path)?;
            let meta = file.metadata()?;
            ensure!(meta.is_file(), "not a regular file");
            Ok((
                Arc::new(Self::File(Mutex::new(file))),
                TransferKind::File,
                meta.len(),
            ))
        }
    }
    async fn read(self: &Arc<Self>, offset: u64, len: usize) -> Result<Bytes> {
        let source = self.clone();
        tokio::task::spawn_blocking(move || {
            let mut bytes = vec![0; len];
            match &*source {
                Source::File(file) => {
                    let mut file = file.lock().unwrap();
                    file.seek(SeekFrom::Start(offset))?;
                    file.read_exact(&mut bytes)?;
                }
                Source::VerifiedTar(stream) => {
                    stream.lock().unwrap().read_at(offset, &mut bytes)?
                }
                Source::Tar(stream) => ensure!(
                    stream.read_at(offset, &mut bytes)? == len,
                    "short archive read"
                ),
            }
            Ok(Bytes::from(bytes))
        })
        .await?
    }
}

struct UploadPolicy {
    limiter: RateLimiter,
    manual: Option<f64>,
    protect: f64,
    clients: usize,
    hosting: bool,
    claim_until: Option<Instant>,
}

impl UploadPolicy {
    fn apply(&self) {
        let active = self.clients != 0 || self.hosting || self.claim_until.is_some();
        let manual = self.manual.filter(|v| *v > 0.);
        let rate = if active && self.protect > 0. {
            Some(manual.map_or(self.protect, |v| v.min(self.protect)))
        } else {
            manual
        };
        self.limiter.set_limit_mb_per_sec(rate);
    }

    fn observe_host(&mut self, busy: bool, now: Instant) {
        self.hosting = busy;
        if busy || self.claim_until.is_some_and(|until| now >= until) {
            self.claim_until = None;
        }
        self.apply();
    }
}

struct StreamLease(Arc<Mutex<UploadPolicy>>);

impl Drop for StreamLease {
    fn drop(&mut self) {
        let mut policy = self.0.lock().unwrap();
        policy.clients -= 1;
        policy.apply();
    }
}

pub struct TransferManager {
    pub limiter: RateLimiter,
    relay_limiter: RateLimiter,
    policy: Arc<Mutex<UploadPolicy>>,
    check_host: tokio::sync::Notify,
    chunk_size: u32,
    records: Mutex<Vec<TransferRecord>>,
    tokens: Mutex<HashMap<String, CancellationToken>>,
    slots: Arc<tokio::sync::Semaphore>,
}
impl TransferManager {
    fn relay_limit(cfg: &DaemonConfig) -> f64 {
        cfg.max_upload_mbps
            .filter(|v| *v > 0.0)
            .map_or(cfg.cloud_relay_max_upload_mbps, |v| {
                v.min(cfg.cloud_relay_max_upload_mbps)
            })
    }
    pub(crate) fn update_limits(&self, cfg: &DaemonConfig) {
        let mut policy = self.policy.lock().unwrap();
        policy.manual = cfg.max_upload_mbps;
        policy.protect = cfg.stream_protect_mbps;
        policy.apply();
        self.relay_limiter
            .set_limit_mb_per_sec(Some(Self::relay_limit(cfg)));
    }

    #[cfg(test)]
    pub(crate) fn stream_leases(&self) -> usize {
        self.policy.lock().unwrap().clients
    }
    #[must_use]
    pub(crate) fn begin_stream(&self) -> impl Send + 'static {
        let mut policy = self.policy.lock().unwrap();
        policy.clients += 1;
        policy.apply();
        StreamLease(self.policy.clone())
    }

    pub(crate) fn host_starting(&self) {
        let mut policy = self.policy.lock().unwrap();
        policy.claim_until = Some(Instant::now() + crate::state::Controller::LAUNCH_GRACE);
        policy.apply();
        self.check_host.notify_one();
    }

    pub(crate) fn observe_host(&self, busy: bool) {
        self.policy
            .lock()
            .unwrap()
            .observe_host(busy, Instant::now());
        if busy {
            self.check_host.notify_one();
        }
    }

    pub(crate) async fn monitor_host(state: Shared) {
        let manager = &state.transfers;
        let mut prev_busy = false;
        let mut offline_failures = 0u8;
        let monitor = async {
            loop {
                let sample = crate::capture_ctrl::probe_capture(&state.capture_config()).await;
                if sample.online {
                    offline_failures = 0;
                    manager.observe_host(sample.busy);
                    if sample.busy != prev_busy {
                        prev_busy = sample.busy;
                        state.emit(IpcEvent::StatusUpdated);
                        state.heartbeat_now.notify_one();
                    }
                } else {
                    offline_failures = offline_failures.saturating_add(1);
                    if offline_failures >= 3 {
                        offline_failures = 0;
                        manager.observe_host(false);
                        if prev_busy {
                            prev_busy = false;
                            state.emit(IpcEvent::StatusUpdated);
                            state.heartbeat_now.notify_one();
                        }
                    }
                }
                let active = prev_busy || {
                    let policy = manager.policy.lock().unwrap();
                    policy.hosting || policy.claim_until.is_some()
                };
                let wait = if active {
                    Duration::from_secs(1)
                } else {
                    Duration::from_secs(2)
                };
                tokio::time::sleep(wait).await;
            }
        };
        tokio::select! {
            _ = state.stop.cancelled() => {},
            _ = monitor => {},
        }
    }

    pub(crate) async fn pace_slice(&self, remaining: usize, relayed: bool) -> usize {
        self.check_host.notify_one();
        let mut len = self.limiter.write_size(remaining);
        if relayed {
            len = self.relay_limiter.write_size(len);
        }
        self.pace(len, relayed).await;
        len
    }

    pub(crate) async fn pace(&self, bytes: usize, relayed: bool) {
        if relayed {
            tokio::join!(
                self.limiter.acquire(bytes),
                self.relay_limiter.acquire(bytes)
            );
        } else {
            self.limiter.acquire(bytes).await;
        }
    }
    pub(crate) fn new(cfg: &DaemonConfig, chunk_size: u32) -> Self {
        let limiter = RateLimiter::new(cfg.max_upload_mbps);
        Self {
            policy: Arc::new(Mutex::new(UploadPolicy {
                limiter: limiter.clone(),
                manual: cfg.max_upload_mbps,
                protect: cfg.stream_protect_mbps,
                clients: 0,
                hosting: false,
                claim_until: None,
            })),
            check_host: tokio::sync::Notify::new(),
            limiter,
            relay_limiter: RateLimiter::new(Some(Self::relay_limit(cfg))),
            chunk_size,
            records: Mutex::default(),
            tokens: Mutex::default(),
            slots: Arc::new(tokio::sync::Semaphore::new(4)),
        }
    }
    pub fn records(&self) -> Vec<TransferRecord> {
        self.records.lock().unwrap().clone()
    }
    pub(crate) fn publish(&self, state: &Shared, record: TransferRecord) {
        let mut history = self.records.lock().unwrap();
        if let Some(old) = history.iter_mut().find(|r| {
            r.direction == record.direction
                && r.transfer_id == record.transfer_id
                && r.peer_device_id == record.peer_device_id
        }) {
            *old = record.clone()
        } else {
            history.push(record.clone())
        }
        state.emit(IpcEvent::TransferUpdate(record));
    }
    pub(crate) fn register_token(&self, id: &str, token: CancellationToken) {
        self.tokens.lock().unwrap().insert(id.to_owned(), token);
    }
    pub(crate) fn finish_token(&self, id: &str) {
        self.tokens.lock().unwrap().remove(id);
    }
    pub fn cancel_transfer(&self, id: &str) -> bool {
        if let Some(t) = self.tokens.lock().unwrap().get(id) {
            t.cancel();
            true
        } else {
            false
        }
    }
    pub fn cancel_all(&self) {
        for t in self.tokens.lock().unwrap().values() {
            t.cancel()
        }
    }
    pub fn enqueue(
        &self,
        state: &Shared,
        peer: &DeviceSummary,
        paths: Vec<String>,
    ) -> Result<DropAcceptedResponse> {
        self.enqueue_prepared(state, peer, prepare_drop(paths, vec![])?)
    }
    pub(crate) fn enqueue_prepared(
        &self,
        state: &Shared,
        peer: &DeviceSummary,
        paths: Vec<DropSource>,
    ) -> Result<DropAcceptedResponse> {
        ensure!(!paths.is_empty(), "missing paths");
        let batch_id = Uuid::new_v4().to_string();
        let mut transfer_ids = Vec::new();
        for path in paths {
            let id = Uuid::new_v4().to_string();
            self.enqueue_source(state, peer, path, &batch_id, &id)?;
            transfer_ids.push(id)
        }
        Ok(DropAcceptedResponse {
            batch_id,
            transfer_ids,
            target_device_id: peer.device_id.clone(),
        })
    }
    pub fn enqueue_with_id(
        &self,
        state: &Shared,
        peer: &DeviceSummary,
        path: PathBuf,
        batch: &str,
        id: &str,
    ) -> Result<()> {
        self.enqueue_source(
            state,
            peer,
            DropSource {
                path,
                prepared: None,
            },
            batch,
            id,
        )
    }
    fn enqueue_source(
        &self,
        state: &Shared,
        peer: &DeviceSummary,
        source: DropSource,
        batch: &str,
        id: &str,
    ) -> Result<()> {
        ensure!(
            peer.transfer_port != 0
                && peer
                    .capabilities
                    .as_ref()
                    .is_none_or(|c| c.can_receive_drop),
            "target does not accept drops"
        );
        let path = &source.path;
        let token = state.stop.child_token();
        {
            let mut tokens = self.tokens.lock().unwrap();
            ensure!(!tokens.contains_key(id), "transfer already active");
            tokens.insert(id.to_owned(), token.clone());
        }
        let record = TransferRecord {
            transfer_id: id.into(),
            batch_id: batch.into(),
            direction: TransferDirection::Upload,
            peer_device_id: peer.device_id.clone(),
            peer_device_name: peer.name.clone(),
            display_name: path
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned(),
            kind: TransferKind::File,
            total_bytes: 0,
            transferred_bytes: 0,
            speed_bps: 0,
            eta_secs: None,
            route_label: None,
            status: TransferStatus::Queued,
            error: None,
            landed_path: None,
            started_at: now(),
            finished_at: None,
        };
        self.publish(state, record.clone());
        let mut job = Upload {
            state: state.clone(),
            peer: peer.clone(),
            record,
            remote: None,
        };
        state.tasks.spawn(async move {
            let result = tokio::select! {
                biased;
                _=token.cancelled()=>None,
                res=job.send(source)=>Some(res),
            };
            match result {
                None => {
                    if let Some(remote) = job.remote {
                        let _ = remote
                            .request(Method::DELETE, "")
                            .timeout(Duration::from_secs(3))
                            .send()
                            .await;
                    }
                    job.record.status = TransferStatus::Cancelled;
                }
                Some(Err(e)) => {
                    job.record.error = Some(format!("{e:#}"));
                    job.record.status = TransferStatus::Failed;
                }
                Some(Ok(result)) => {
                    job.record.status = TransferStatus::Completed;
                    job.record.landed_path = Some(result.landed_path);
                    job.record.eta_secs = Some(0);
                }
            }
            job.record.speed_bps = 0;
            job.record.finished_at = Some(now());
            let mgr = &job.state.transfers;
            mgr.tokens.lock().unwrap().remove(&job.record.transfer_id);
            mgr.publish(&job.state, job.record);
        });
        Ok(())
    }
}

struct Remote {
    route: PeerRoute,
    ticket: TransferTicketResponse,
    session: CreateSessionResponse,
}
impl Remote {
    fn request(&self, method: Method, suffix: &str) -> RequestBuilder {
        self.route.request(
            method,
            &format!("sessions/{}{suffix}", self.session.session_id),
            &self.ticket.ticket,
        )
    }
}

struct Upload {
    state: Shared,
    peer: DeviceSummary,
    record: TransferRecord,
    remote: Option<Remote>,
}

struct Progress {
    start: Instant,
    initial: u64,
    last: Instant,
}
impl Progress {
    fn new(offset: u64) -> Self {
        Self {
            start: Instant::now(),
            initial: offset,
            last: Instant::now(),
        }
    }
    fn update(&mut self, state: &Shared, r: &mut TransferRecord, offset: u64) {
        r.transferred_bytes = offset;
        r.speed_bps = (offset.saturating_sub(self.initial) as f64
            / self.start.elapsed().as_secs_f64().max(0.001)) as u64;
        r.eta_secs =
            (r.speed_bps > 0).then(|| r.total_bytes.saturating_sub(offset).div_ceil(r.speed_bps));
        if self.last.elapsed() >= Duration::from_millis(150) || offset == r.total_bytes {
            self.last = Instant::now();
            state.transfers.publish(state, r.clone());
        }
    }
}

fn paced_body(
    bytes: Bytes,
    state: Shared,
    relayed: bool,
    record: TransferRecord,
    progress: Arc<Mutex<Progress>>,
) -> reqwest::Body {
    let start = record.transferred_bytes;
    let chunks = stream::unfold((0, bytes), move |(pos, bytes)| {
        let state = state.clone();
        let progress = progress.clone();
        let mut record = record.clone();
        async move {
            if pos == bytes.len() {
                return None;
            }
            let end = (pos + 64 * 1024).min(bytes.len());
            state.transfers.pace(end - pos, relayed).await;
            if relayed && !state.cloud_relay_allowed() {
                return Some((
                    Err(std::io::Error::other(FILE_RELAY_BLOCKED)),
                    (bytes.len(), bytes),
                ));
            }
            progress
                .lock()
                .unwrap()
                .update(&state, &mut record, start + end as u64);
            Some((Ok(bytes.slice(pos..end)), (end, bytes)))
        }
    });
    reqwest::Body::wrap_stream(chunks)
}

fn transient(e: &reqwest::Error) -> bool {
    e.status().is_none_or(|code| {
        code == StatusCode::CONFLICT
            || code == StatusCode::REQUEST_TIMEOUT
            || code.is_server_error()
    })
}

impl Upload {
    fn stage(&mut self, status: TransferStatus) {
        self.record.status = status;
        self.state
            .transfers
            .publish(&self.state, self.record.clone())
    }

    async fn negotiate(
        &mut self,
        route: &PeerRoute,
        req: &CreateSessionRequest,
        mut ticket: TransferTicketResponse,
    ) -> Result<()> {
        for attempt in 0..=3 {
            if ticket.expires_at <= now() + 15 {
                ticket = self
                    .state
                    .scoped_ticket(&self.peer.device_id, Capability::FileDrop)
                    .await?
            }
            let result = async {
                route
                    .request(Method::POST, "sessions", &ticket.ticket)
                    .timeout(Duration::from_secs(15))
                    .json(req)
                    .send()
                    .await?
                    .error_for_status()?
                    .json::<CreateSessionResponse>()
                    .await
            }
            .await;
            match result {
                Ok(session) => {
                    ensure!(
                        session.received_offset <= req.total_size
                            && (1..=MAX_CHUNK).contains(&session.chunk_size),
                        "invalid session response"
                    );
                    self.record.transferred_bytes = session.received_offset;
                    self.remote = Some(Remote {
                        route: route.clone(),
                        ticket,
                        session,
                    });
                    return Ok(());
                }
                Err(e) if attempt < 3 && transient(&e) => {
                    tokio::time::sleep(Duration::from_millis(150 << attempt)).await
                }
                Err(e) => return Err(e.into()),
            }
        }
        unreachable!()
    }
    async fn renew(&mut self) -> Result<()> {
        let remote = self.remote.as_mut().context("session missing")?;
        if remote.ticket.expires_at <= now() + 15 {
            remote.ticket = self
                .state
                .scoped_ticket(&self.peer.device_id, Capability::FileDrop)
                .await?
        }
        Ok(())
    }
    async fn send(&mut self, input: DropSource) -> Result<CompleteSessionResponse> {
        let _permit = self.state.transfers.slots.clone().acquire_owned().await?;
        self.stage(TransferStatus::Probing);
        validate_single_name(&self.record.display_name)?;
        let (source, kind, total) = match input.prepared {
            Some(prepared) => prepared,
            None => tokio::task::spawn_blocking(move || Source::open(input.path)).await??,
        };
        self.record.kind = kind;
        self.record.total_bytes = total;
        let ticket = self
            .state
            .scoped_ticket(&self.peer.device_id, Capability::FileDrop)
            .await?;
        let snapshot = self.state.mesh.telemetry_snapshot(false).await;
        let mut route = upload_route(
            probe_device_routes(
                &self.peer,
                &self.state.config(),
                &self.state.ticket(&self.peer.device_id).await?.ticket,
                &snapshot,
            )
            .await?,
        )?;
        ensure!(
            !route.relayed || self.state.cloud_relay_allowed(),
            FILE_RELAY_BLOCKED
        );
        ensure!(route.ping.allow_file_drop, "peer disabled file drops");
        self.record.route_label = Some(format!("{} {}", route.label, route.address));
        let req = CreateSessionRequest {
            transfer_id: self.record.transfer_id.clone(),
            kind,
            display_name: self.record.display_name.clone(),
            total_size: total,
            chunk_size: self.state.transfers.chunk_size,
            expected_sha256: None,
            conflict_policy: None,
        };
        self.negotiate(&route, &req, ticket).await?;
        self.stage(TransferStatus::Transferring);
        let progress = Arc::new(Mutex::new(Progress::new(self.record.transferred_bytes)));
        let mut digest = Sha256::new();
        let mut hashed = 0;
        let mut retries = 0;
        loop {
            let offset = self.record.transferred_bytes;
            if hashed > offset {
                digest = Sha256::new();
                hashed = 0;
            }
            while hashed < offset {
                let prefix = source
                    .read(hashed, (offset - hashed).min(1024 * 1024) as usize)
                    .await?;
                digest.update(&prefix);
                hashed += prefix.len() as u64;
            }
            self.renew().await?;
            if offset == total {
                break;
            }
            let remote = self.remote.as_ref().context("session missing")?;
            let len = (total - offset).min(remote.session.chunk_size as u64) as usize;
            let bytes = source.read(offset, len).await?;
            let sha = hex::encode(Sha256::digest(&bytes));
            route.refresh_tunnel(&self.state).await;
            ensure!(
                !route.relayed || self.state.cloud_relay_allowed(),
                FILE_RELAY_BLOCKED
            );
            self.record.route_label = Some(format!("{} {}", route.label, route.address));
            let body = paced_body(
                bytes.clone(),
                self.state.clone(),
                route.relayed,
                self.record.clone(),
                progress.clone(),
            );
            let result = async {
                remote
                    .request(Method::PUT, &format!("/chunks?offset={offset}"))
                    .header("content-length", len)
                    .header("x-chunk-sha256", sha)
                    .body(body)
                    .send()
                    .await?
                    .error_for_status()?
                    .json::<ChunkUploadResponse>()
                    .await
            }
            .await;
            ensure!(
                !route.relayed || self.state.cloud_relay_allowed(),
                FILE_RELAY_BLOCKED
            );
            match result {
                Ok(ack) => {
                    ensure!(
                        ack.received_offset == offset + len as u64,
                        "invalid chunk acknowledgement"
                    );
                    digest.update(&bytes);
                    hashed = ack.received_offset;
                    progress
                        .lock()
                        .unwrap()
                        .update(&self.state, &mut self.record, hashed);
                    retries = 0;
                }
                Err(e) if retries < 4 && transient(&e) => {
                    let ticket = remote.ticket.clone();
                    tokio::time::sleep(Duration::from_millis(120 << retries)).await;
                    retries += 1;
                    self.negotiate(&route, &req, ticket).await?;
                }
                Err(e) => return Err(e.into()),
            }
        }
        self.stage(TransferStatus::Verifying);
        let sha256 = hex::encode(digest.finalize());
        let result = self
            .remote
            .as_ref()
            .context("session missing")?
            .request(Method::POST, "/complete")
            .json(&CompleteSessionRequest {
                sha256: sha256.clone(),
            })
            .send()
            .await?
            .error_for_status()?
            .json::<CompleteSessionResponse>()
            .await?;
        ensure!(
            result.sha256 == sha256 && result.bytes_written == total,
            "invalid completion receipt"
        );
        Ok(result)
    }
}

#[cfg(test)]
pub(crate) fn test_peer_route(address: SocketAddr, label: &str, relayed: bool) -> PeerRoute {
    PeerRoute {
        address,
        label: label.into(),
        relayed,
        rtt_ms: 10,
        ping: PeerPingResponse {
            device_id: "peer".into(),
            device_name: "Peer".into(),
            session_state: SessionState::Active,
            capture_online: true,
            capture_credentials_configured: Some(true),
            capture_busy: false,
            terminal_ready: true,
            active_controller_device_id: None,
            active_controller_name: None,
            gamepad_driver_ready: Some(true),
            virtual_display_ready: Some(true),
            shared_drive_enabled: Some(true),
            quic_port: Some(29876),
            capture_server_id: Some("spki-test-peer".into()),
            allow_control: true,
            allow_file_drop: true,
            server_time: 0,
        },
        tunnel: match label {
            "局域网" | "IPv6直连" => None,
            "P2P直连" => Some(PeerTunnelState::DirectP2p),
            "云中转应急" => Some(PeerTunnelState::Relayed),
            _ => Some(PeerTunnelState::Unknown),
        },
        client: Client::builder().no_proxy().build().unwrap(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reachable(tier: u8, label: &str, rtt_ms: u64) -> (u8, RouteProbeResult, Option<PeerRoute>) {
        let address = "10.126.1.2:29876".parse().unwrap();
        let relayed = tier == 3;
        let result = RouteProbeResult {
            endpoint: format!("https://{address}"),
            route_type: label.into(),
            relayed,
            reachable: true,
            rtt_ms: Some(rtt_ms),
            capture_busy: false,
            active_controller_name: None,
        };
        let route = PeerRoute {
            address,
            label: label.into(),
            relayed,
            tunnel: (tier >= 2).then_some(if tier == 3 {
                PeerTunnelState::Relayed
            } else {
                PeerTunnelState::DirectP2p
            }),
            rtt_ms,
            ping: PeerPingResponse {
                device_id: "target".into(),
                device_name: "peer".into(),
                session_state: SessionState::Active,
                capture_online: true,
                capture_credentials_configured: None,
                capture_busy: false,
                terminal_ready: true,
                active_controller_device_id: None,
                active_controller_name: None,
                gamepad_driver_ready: Some(true),
                virtual_display_ready: Some(true),
                shared_drive_enabled: Some(true),
                quic_port: Some(29876),
                capture_server_id: Some("spki-test-target".into()),
                allow_control: true,
                allow_file_drop: true,
                server_time: 0,
            },
            client: Client::builder().no_proxy().build().unwrap(),
        };
        (tier, result, Some(route))
    }

    #[test]
    fn only_relay_is_blocked_unless_explicitly_enabled() {
        let relay = reachable(3, "云中转应急", 9);
        let denied = select_routes(vec![relay.clone()], false);
        assert!(denied.best.is_none() && denied.blocked_by_relay_policy);
        assert!(denied.results[0].relayed && denied.results[0].reachable);
        assert_eq!(
            upload_route(denied).err().unwrap().to_string(),
            FILE_RELAY_BLOCKED
        );
        let allowed = select_routes(vec![relay], true);
        assert!(!allowed.blocked_by_relay_policy);
        assert!(upload_route(allowed).unwrap().relayed);
        assert!(!select_routes(vec![], false).blocked_by_relay_policy);
    }

    #[test]
    fn direct_routes_win_even_with_a_slower_ping() {
        let mut choices = vec![reachable(3, "云中转应急", 1)];
        for (tier, label, ms) in [(2, "P2P直连", 25), (1, "局域网", 50), (0, "IPv6直连", 80)]
        {
            choices.push(reachable(tier, label, ms));
            for allow in [false, true] {
                let selected = upload_route(select_routes(choices.clone(), allow)).unwrap();
                assert_eq!(selected.label, label);
                assert!(!selected.relayed);
            }
        }
    }

    #[test]
    fn tunnel_classification_and_no_duplicate_lan_bypass() -> Result<()> {
        let (_tmp, _state, mut peer) = crate::state::test_state_with_peer()?;
        peer.mesh_ip = Some("10.126.1.2/24".into());
        peer.lan_addrs = vec!["10.126.1.2".into()];
        peer.ipv6_addrs = vec!["::ffff:10.126.1.2".into()];
        let routes = candidates(&peer, RoutePolicy::default());
        assert_eq!(routes.len(), 1);
        let (tier, addr, label) = routes[0];
        let mut snapshot = MeshTelemetrySnapshot::default();
        assert_eq!(
            classify(tier, label, addr, &snapshot),
            (3, "Mesh（未验证）", true)
        );
        for (state, expected) in [
            (PeerTunnelState::DirectP2p, (2, "P2P直连", false)),
            (PeerTunnelState::Relayed, (3, "云中转应急", true)),
            (PeerTunnelState::Unknown, (3, "Mesh（未验证）", true)),
        ] {
            snapshot.peers_by_ipv4.insert("10.126.1.2".into(), state);
            assert_eq!(classify(tier, label, addr, &snapshot), expected);
        }
        peer.lan_addrs.push("192.168.5.9".into());
        peer.ipv6_addrs.push("2001:db8::9".into());
        assert_eq!(
            candidates(&peer, RoutePolicy::LanOnly),
            vec![(1, "192.168.5.9:29876".parse()?, "局域网")]
        );
        assert_eq!(
            candidates(&peer, RoutePolicy::MeshOnly),
            vec![(2, "10.126.1.2:29876".parse()?, "Mesh")]
        );
        assert_eq!(
            candidates(&peer, RoutePolicy::Ipv6Only),
            vec![(0, "[2001:db8::9]:29876".parse()?, "IPv6直连")]
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_tunnel_cost_change_reapplies_the_cap_and_missing_data_keeps_it() -> Result<()> {
        let (_tmp, state, _) = crate::state::test_state_with_peer()?;
        let mut route = reachable(2, "P2P直连", 10).2.unwrap();
        for (cost, relayed) in [
            (PeerTunnelState::Relayed, true),
            (PeerTunnelState::Unknown, true),
            (PeerTunnelState::DirectP2p, false),
        ] {
            let mut snapshot = MeshTelemetrySnapshot::default();
            snapshot
                .peers_by_ipv4
                .insert(route.address.ip().to_string(), cost);
            state.mesh.set_test_snapshot(Some(snapshot));
            route.refresh_tunnel(&state).await;
            assert_eq!(route.relayed, relayed);
            assert_eq!(
                route.label,
                if cost == PeerTunnelState::Unknown {
                    "Mesh（未验证）"
                } else if relayed {
                    "云中转应急"
                } else {
                    "P2P直连"
                }
            );
        }
        Ok(())
    }

    fn sample(cost: Option<PeerTunnelState>) -> MeshTelemetrySnapshot {
        let mut snapshot = MeshTelemetrySnapshot::default();
        if let Some(cost) = cost {
            snapshot.peers_by_ipv4.insert("10.126.1.2".into(), cost);
        }
        snapshot
    }

    #[tokio::test]
    async fn confirm_tunnel_rechecks_a_lone_relay_after_a_bounded_delay() -> Result<()> {
        for (second, relayed, label) in [
            (Some(PeerTunnelState::DirectP2p), false, "P2P直连"),
            (Some(PeerTunnelState::Relayed), true, "云中转应急"),
            (Some(PeerTunnelState::Unknown), true, "Mesh（未验证）"),
            (None, true, "Mesh（未验证）"),
        ] {
            let samples = [sample(Some(PeerTunnelState::Relayed)), sample(second)];
            let mut taken = 0;
            let mut route = reachable(2, "P2P直连", 10).2.unwrap();
            let start = Instant::now();
            route
                .confirm_tunnel_with(|| {
                    let snapshot = samples[taken].clone();
                    taken += 1;
                    std::future::ready(snapshot)
                })
                .await;
            assert_eq!(taken, 2, "{second:?}");
            assert_eq!(route.relayed, relayed, "{second:?}");
            assert_eq!(route.label, label, "{second:?}");
            assert!(start.elapsed() >= TUNNEL_RECONFIRM_DELAY, "{second:?}");
            assert!(start.elapsed() < Duration::from_secs(2), "{second:?}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn confirm_tunnel_samples_a_direct_tunnel_once_and_others_never() -> Result<()> {
        let mut taken = 0;
        let mut route = reachable(2, "P2P直连", 10).2.unwrap();
        let start = Instant::now();
        route
            .confirm_tunnel_with(|| {
                taken += 1;
                std::future::ready(sample(Some(PeerTunnelState::DirectP2p)))
            })
            .await;
        assert_eq!(taken, 1);
        assert!(start.elapsed() < TUNNEL_RECONFIRM_DELAY);
        assert!(!route.relayed && route.label == "P2P直连");

        let mut lan = reachable(1, "局域网", 10).2.unwrap();
        lan.confirm_tunnel_with(|| -> std::future::Ready<MeshTelemetrySnapshot> {
            panic!("non-tunnel routes never read mesh telemetry")
        })
        .await;
        assert!(!lan.relayed && lan.label == "局域网");
        Ok(())
    }

    #[tokio::test]
    async fn relay_uploads_share_the_lower_limit_and_direct_is_uncapped() {
        let mut cfg = DaemonConfig {
            allow_cloud_relay_emergency: true,
            cloud_relay_max_upload_mbps: 0.5,
            ..Default::default()
        };
        let mgr = TransferManager::new(&cfg, 4096);
        assert_eq!(mgr.relay_limiter.limit_bytes_per_sec(), Some(500_000.));
        let start = Instant::now();
        tokio::join!(mgr.pace(50_000, true), mgr.pace(50_000, true));
        assert!(start.elapsed() >= Duration::from_millis(175));
        tokio::select! {
            biased;
            _ = mgr.pace(1_000_000, false) => {},
            _ = std::future::ready(()) => panic!("unexpected cap on direct traffic"),
        }
        for (rate, expected) in [(0.2, 200_000.), (0., 500_000.), (2., 500_000.)] {
            cfg.max_upload_mbps = Some(rate);
            mgr.update_limits(&cfg);
            assert_eq!(mgr.relay_limiter.limit_bytes_per_sec(), Some(expected));
        }
    }
}
