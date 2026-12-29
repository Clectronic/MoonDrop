//! Strict loopback-only (`127.0.0.1`) local capture host control client.
//!
//! Enforces:
//! - Hard `127.0.0.1` host check on every control URL (never connects to LAN, public IP,
//!   `0.0.0.0`, `localhost`, or `[::1]`, and never follows redirects).
//! - Idempotent first-run provisioning (`H-02`) of `credentials/management.{pem,key}` and
//!   `credentials/service.{pem,key}` with reparse-point checks and restrictive ACLs.
//! - Unified MoonDrop 3.0 mTLS + 60-second Bearer session client (`H-04`): pins
//!   `management.pem`, presents `service.pem`/`service.key`, acquires short-lived Bearer
//!   tokens via `POST /api/login` (`{}`) with single-flight lock, and retries once on `401`.
//! - Exact Track H wire contracts (`H-05`, `H-06`, `H-10`, `H-11`): minimal field-level
//!   `/api/clients/update`, UUID-only `/api/clients/unpair`, cooperative `POST /api/shutdown`,
//!   typed `/api/config/display` and `/api/config/encoder` with read-back verification, and
//!   authoritative `GET /api/apps` state & `RemoteAppEntry` parsing.

#[cfg(not(windows))]
use crate::state::atomic_write;
use anyhow::{bail, ensure, Context, Result};
use moondrop_core::{
    config::{DaemonConfig, DesktopMode, EncoderProfile},
    crypto::{
        build_server_tls_config, cert_pem_fingerprint_sha256, generate_self_signed_cert,
        PinnedCertVerifier,
    },
    protocol::{CaptureAutoPairResponse, RemoteAppEntry},
};
use reqwest::{
    header::{HeaderValue, CONTENT_TYPE, COOKIE, SET_COOKIE},
    Client, Method, RequestBuilder, StatusCode, Url,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    fs,
    net::Ipv4Addr,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio_rustls::rustls::{
    pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer},
    ClientConfig,
};

/// Exact Track H capture client permission bitmask (`crypto::PERM::capture`, `H-05`).
/// Excludes forbidden `server_cmd` bits (`119_480_064` is strictly rejected by Track H).
pub const CAPTURE_CLIENT_PERM: u32 = 117_448_448;

#[derive(Default, Debug, Clone, PartialEq, Eq)]
pub struct CaptureProbe {
    pub online: bool,
    pub busy: bool,
    pub current_app: Option<String>,
    pub current_app_id: Option<u32>,
    pub running: bool,
    pub paused: bool,
    pub session_state: Option<String>,
    pub active_sessions: u32,
    pub active_client_name: Option<String>,
    pub server_id: Option<String>,
}

/// Provisioned MoonDrop 3.0 capture management mTLS credentials (`H-02`, `H-04`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaptureMtlsCredentials {
    pub credentials_dir: PathBuf,
    pub management_cert_pem: String,
    pub management_key_pem: Option<String>,
    pub management_pin_sha256: String,
    pub service_cert_pem: String,
    pub service_key_pem: String,
    pub service_pin_sha256: String,
}

impl CaptureMtlsCredentials {
    pub fn capture_dir(data_dir: &Path) -> PathBuf {
        data_dir.join("capture")
    }

    pub fn credentials_dir(capture_data_dir: &Path) -> PathBuf {
        capture_data_dir.join("credentials")
    }

    fn cache_tag(&self) -> String {
        format!(
            "mtls:{}:{}",
            self.management_pin_sha256, self.service_pin_sha256
        )
    }
}

/// Legacy optional MoonDrop 3.0 local capture control credentials file (`<data_dir>/capture/control.json`).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CaptureControlAuthFile {
    pub bearer_token: String,
    #[serde(default)]
    pub server_cert_sha256: Option<String>,
    #[serde(default)]
    pub client_cert_pem: Option<String>,
    #[serde(default)]
    pub client_key_pem: Option<String>,
}

impl CaptureControlAuthFile {
    pub fn default_path(data_dir: &Path) -> PathBuf {
        data_dir.join("capture").join("control.json")
    }

    pub fn load_if_present(data_dir: &Path) -> Option<Self> {
        let path = Self::default_path(data_dir);
        let bytes = fs::read(path).ok()?;
        let parsed: Self = serde_json::from_slice(&bytes).ok()?;
        (!parsed.bearer_token.trim().is_empty()).then_some(parsed)
    }
}

fn ensure_not_reparse_point(path: &Path) -> Result<()> {
    if !path.try_exists()? {
        return Ok(());
    }
    let meta = fs::symlink_metadata(path)?;
    ensure!(
        !meta.file_type().is_symlink(),
        "refusing symlink in capture credential path: {}",
        path.display()
    );
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        ensure!(
            meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0,
            "refusing reparse point in capture credential path: {}",
            path.display()
        );
    }
    Ok(())
}

#[cfg(windows)]
fn current_process_is_elevated_or_system() -> Result<bool> {
    use windows::{
        core::Owned,
        Win32::{
            Foundation::HANDLE,
            Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY},
            System::Threading::{GetCurrentProcess, OpenProcessToken},
        },
    };
    if crate::desktop_win::service_session()? {
        return Ok(true);
    }
    unsafe {
        let mut raw = HANDLE::default();
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw)?;
        let token = Owned::new(raw);
        let mut elev = TOKEN_ELEVATION::default();
        let mut ret = 0u32;
        GetTokenInformation(
            *token,
            TokenElevation,
            Some(std::ptr::from_mut(&mut elev).cast()),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret,
        )?;
        Ok(elev.TokenIsElevated != 0)
    }
}

#[cfg(windows)]
fn capture_private_sddl(is_dir: bool) -> Result<String> {
    let elevated = current_process_is_elevated_or_system()?;
    let inherit = if is_dir { "OICI" } else { "" };
    if elevated {
        Ok(format!("D:P(A;{inherit};FA;;;SY)(A;{inherit};FA;;;BA)"))
    } else {
        let sid = crate::desktop_win::current_user_sid()?;
        if crate::desktop_win::is_service_sid(&sid) {
            Ok(format!("D:P(A;{inherit};FA;;;SY)(A;{inherit};FA;;;BA)"))
        } else {
            Ok(format!(
                "D:P(A;{inherit};FA;;;SY)(A;{inherit};FA;;;BA)(A;{inherit};FA;;;{sid})"
            ))
        }
    }
}

#[cfg(windows)]
fn write_capture_private_file(path: &Path, bytes: &[u8]) -> Result<()> {
    let sddl = capture_private_sddl(false)?;
    crate::desktop_win::write_private_file_with_sddl(path, bytes, &sddl)
}

#[cfg(not(windows))]
fn write_capture_private_file(path: &Path, bytes: &[u8]) -> Result<()> {
    atomic_write(path, bytes)?;
    apply_private_capture_acl(path, false)?;
    Ok(())
}

#[cfg(windows)]
fn apply_private_capture_acl(path: &Path, is_dir: bool) -> Result<()> {
    ensure!(
        is_dir,
        "capture files must be created pre-locked via CreateFileW"
    );
    let sddl = capture_private_sddl(true)?;
    crate::desktop_win::apply_and_verify_dir_private_acl(path, &sddl)
}

#[cfg(not(windows))]
fn apply_private_capture_acl(path: &Path, is_dir: bool) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = if is_dir { 0o700 } else { 0o600 };
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    let _ = (path, is_dir);
    Ok(())
}

fn read_capture_text_file(path: &Path) -> Result<String> {
    #[cfg(windows)]
    let bytes = crate::desktop_win::read_file_no_reparse_single_link(path)?;
    #[cfg(not(windows))]
    let bytes = {
        ensure_not_reparse_point(path)?;
        fs::read(path)?
    };
    Ok(String::from_utf8(bytes)?)
}

fn read_valid_cert_pair(
    cert_path: &Path,
    key_path: &Path,
) -> Result<Option<(String, String, String)>> {
    ensure_not_reparse_point(cert_path)?;
    ensure_not_reparse_point(key_path)?;
    if !(cert_path.is_file() && key_path.is_file()) {
        return Ok(None);
    }
    let cert_pem = read_capture_text_file(cert_path)?;
    let key_pem = read_capture_text_file(key_path)?;
    if build_server_tls_config(&cert_pem, &key_pem).is_err() {
        return Ok(None);
    }
    let fp = cert_pem_fingerprint_sha256(&cert_pem)?;
    Ok(Some((cert_pem, key_pem, fp)))
}

fn ensure_cert_pair(cert_path: &Path, key_path: &Path) -> Result<(String, String, String)> {
    if let Some(existing) = read_valid_cert_pair(cert_path, key_path)? {
        return Ok(existing);
    }
    let generated = generate_self_signed_cert(&[])?;
    // N1-03: Create key & cert atomically with pre-locked SECURITY_ATTRIBUTES so ZERO
    // window ever exists where private keys inherit `Users:R`!
    write_capture_private_file(key_path, generated.key_pem.as_bytes())?;
    write_capture_private_file(cert_path, generated.cert_pem.as_bytes())?;
    Ok((
        generated.cert_pem,
        generated.key_pem,
        generated.fingerprint_sha256,
    ))
}

/// Idempotently provisions `management.{pem,key}` and `service.{pem,key}` under
/// `<capture_data_dir>/credentials/` with pre-locked atomic ACLs, ancestor ownership/reparse
/// validation, and zero reparse points (`H-02`, `N1-03`).
/// Existing valid credentials are left completely untouched.
pub fn ensure_capture_credentials(capture_data_dir: &Path) -> Result<CaptureMtlsCredentials> {
    ensure!(
        !capture_data_dir.as_os_str().is_empty(),
        "missing capture data directory"
    );

    // N1-03: Validate EVERY ancestor component against reparse points (and trusted admin/SYSTEM
    // ownership when elevated/service) BEFORE creating directories or generating key material!
    #[cfg(windows)]
    let require_admin_owner = current_process_is_elevated_or_system()?;
    if let Some(parent) = capture_data_dir
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
    {
        for ancestor in parent.ancestors() {
            if ancestor.as_os_str().is_empty() {
                continue;
            }
            if ancestor.try_exists()? {
                ensure_not_reparse_point(ancestor)?;
            }
        }
        if parent.try_exists()? {
            #[cfg(windows)]
            crate::desktop_win::verify_dir_no_reparse_and_owner(parent, require_admin_owner)?;
            #[cfg(not(windows))]
            ensure_not_reparse_point(parent)?;
        }
    }

    ensure_not_reparse_point(capture_data_dir)?;
    fs::create_dir_all(capture_data_dir)?;
    #[cfg(windows)]
    crate::desktop_win::verify_dir_no_reparse_and_owner(capture_data_dir, require_admin_owner)?;
    #[cfg(not(windows))]
    ensure_not_reparse_point(capture_data_dir)?;
    apply_private_capture_acl(capture_data_dir, true)?;

    let credentials_dir = CaptureMtlsCredentials::credentials_dir(capture_data_dir);
    let logs_dir = capture_data_dir.join("logs");
    for dir in [&credentials_dir, &logs_dir] {
        ensure_not_reparse_point(dir)?;
        fs::create_dir_all(dir)?;
        #[cfg(windows)]
        crate::desktop_win::verify_dir_no_reparse_and_owner(dir, require_admin_owner)?;
        #[cfg(not(windows))]
        ensure_not_reparse_point(dir)?;
        apply_private_capture_acl(dir, true)?;
    }

    let mgmt_cert = credentials_dir.join("management.pem");
    let mgmt_key = credentials_dir.join("management.key");
    let svc_cert = credentials_dir.join("service.pem");
    let svc_key = credentials_dir.join("service.key");

    let (management_cert_pem, management_key_pem, management_pin_sha256) =
        ensure_cert_pair(&mgmt_cert, &mgmt_key)?;
    let (service_cert_pem, service_key_pem, service_pin_sha256) =
        ensure_cert_pair(&svc_cert, &svc_key)?;

    Ok(CaptureMtlsCredentials {
        credentials_dir,
        management_cert_pem,
        management_key_pem: Some(management_key_pem),
        management_pin_sha256,
        service_cert_pem,
        service_key_pem,
        service_pin_sha256,
    })
}

/// Loads provisioned MoonDrop 3.0 mTLS credentials from `<data_dir>/capture/credentials/`.
pub fn load_capture_mtls_credentials(data_dir: &Path) -> Option<CaptureMtlsCredentials> {
    let capture_dir = CaptureMtlsCredentials::capture_dir(data_dir);
    let credentials_dir = CaptureMtlsCredentials::credentials_dir(&capture_dir);
    let mgmt_cert_path = credentials_dir.join("management.pem");
    let mgmt_key_path = credentials_dir.join("management.key");
    let svc_cert_path = credentials_dir.join("service.pem");
    let svc_key_path = credentials_dir.join("service.key");

    if !(mgmt_cert_path.is_file() && svc_cert_path.is_file() && svc_key_path.is_file()) {
        return None;
    }
    ensure_not_reparse_point(&capture_dir).ok()?;
    ensure_not_reparse_point(&credentials_dir).ok()?;
    ensure_not_reparse_point(&mgmt_cert_path).ok()?;
    ensure_not_reparse_point(&svc_cert_path).ok()?;
    ensure_not_reparse_point(&svc_key_path).ok()?;

    let management_cert_pem = read_capture_text_file(&mgmt_cert_path).ok()?;
    let management_pin_sha256 = cert_pem_fingerprint_sha256(&management_cert_pem).ok()?;
    let service_cert_pem = read_capture_text_file(&svc_cert_path).ok()?;
    let service_key_pem = read_capture_text_file(&svc_key_path).ok()?;
    build_server_tls_config(&service_cert_pem, &service_key_pem).ok()?;
    let service_pin_sha256 = cert_pem_fingerprint_sha256(&service_cert_pem).ok()?;
    let management_key_pem = read_capture_text_file(&mgmt_key_path).ok();

    Some(CaptureMtlsCredentials {
        credentials_dir,
        management_cert_pem,
        management_key_pem,
        management_pin_sha256,
        service_cert_pem,
        service_key_pem,
        service_pin_sha256,
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CaptureServerIdentity {
    Spki(String),
}
impl CaptureServerIdentity {
    pub fn parse(value: &str) -> Option<Self> {
        let digest = value.strip_prefix("spki-")?;
        (digest.len() == 64 && digest.bytes().all(|c| c.is_ascii_hexdigit()))
            .then(|| Self::Spki(value.to_owned()))
    }
    pub fn from_cert(pem: &str) -> Option<Self> {
        let (_, id) = moondrop_player::ffi::compute_server_identity_from_cert(pem, None, 0).ok()?;
        Self::parse(&id)
    }
    pub fn into_string(self) -> String {
        let Self::Spki(id) = self;
        id
    }
}
/// Only the protected capture certificate establishes the announcement.
pub fn resolve_capture_server_id(
    cfg: &DaemonConfig,
    _probe: Option<&CaptureProbe>,
) -> Option<String> {
    let path = CaptureMtlsCredentials::credentials_dir(&CaptureMtlsCredentials::capture_dir(
        Path::new(&cfg.data_dir),
    ))
    .join("cacert.pem");
    Some(CaptureServerIdentity::from_cert(&fs::read_to_string(path).ok()?)?.into_string())
}

/// Strictly validates that a capture control URL targets `127.0.0.1` ONLY.
pub fn validate_loopback_url(raw: &str) -> Result<Url> {
    let url = Url::parse(raw.trim()).context("invalid capture control URL")?;
    ensure!(
        matches!(url.scheme(), "https" | "http"),
        "capture control URL must use https or http"
    );
    ensure!(
        url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none(),
        "capture control URL must not include credentials, query, or fragment"
    );
    let host = url.host_str().context("capture control URL missing host")?;
    let parsed_v4: Ipv4Addr = host
        .parse()
        .map_err(|_| anyhow::anyhow!("capture control host must be literal 127.0.0.1"))?;
    ensure!(
        parsed_v4 == Ipv4Addr::LOCALHOST,
        "capture control host must be strictly 127.0.0.1, got {parsed_v4}"
    );
    ensure!(
        url.port_or_known_default().is_some_and(|p| p != 0),
        "capture control URL missing valid port"
    );
    Ok(url)
}

#[derive(Clone, PartialEq, Eq)]
struct ProbeSessionKey {
    web_url: String,
    auth_tag: String,
}

#[derive(Clone)]
struct CachedMtlsToken {
    token: String,
    expires_at: Instant,
    generation: u64,
}

struct SingleFlightMtlsSession {
    key: ProbeSessionKey,
    client: Client,
    url: Url,
    login_lock: tokio::sync::Mutex<()>,
    token: Mutex<Option<CachedMtlsToken>>,
    next_generation: std::sync::atomic::AtomicU64,
}

impl SingleFlightMtlsSession {
    fn new(key: ProbeSessionKey, client: Client, url: Url) -> Self {
        Self {
            key,
            client,
            url,
            login_lock: tokio::sync::Mutex::new(()),
            token: Mutex::new(None),
            next_generation: std::sync::atomic::AtomicU64::new(0),
        }
    }

    fn current_valid(&self, stale_gen: Option<u64>) -> Option<(String, u64)> {
        let guard = self.token.lock().unwrap();
        let entry = guard.as_ref()?;
        if Instant::now() < entry.expires_at
            && stale_gen.is_none_or(|stale| entry.generation > stale)
        {
            Some((entry.token.clone(), entry.generation))
        } else {
            None
        }
    }

    async fn login_inner(self: Arc<Self>, stale_gen: Option<u64>) -> Result<(String, u64)> {
        let _guard = self.login_lock.lock().await;
        if let Some(valid) = self.current_valid(stale_gen) {
            return Ok(valid);
        }
        let body = b"{}".to_vec();
        let resp = self
            .client
            .post(self.url.join("/api/login")?)
            .timeout(DEFAULT_CONTROL_TIMEOUT)
            .header(CONTENT_TYPE, "application/json")
            .body(body)
            .send()
            .await?
            .error_for_status()?;
        ensure!(resp.status().is_success(), "capture redirected login");
        let parsed: Value = resp.json().await?;
        ensure!(
            parsed["status"] != false && parsed["status"] != "false",
            CaptureRejected
        );
        let token = parsed
            .get("token")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .context("capture /api/login returned no Bearer token")?
            .to_owned();
        let expires_in = parsed
            .get("expires_in")
            .and_then(Value::as_u64)
            .unwrap_or(60);
        // Renew proactively 5 seconds before server-side 60s expiry (keeping short test TTLs usable).
        let margin = if expires_in > 10 { 5 } else { 0 };
        let ttl = Duration::from_secs(expires_in.saturating_sub(margin).max(1));
        let mut slot = self.token.lock().unwrap();
        let next_gen = self
            .next_generation
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
            + 1;
        *slot = Some(CachedMtlsToken {
            token: token.clone(),
            expires_at: Instant::now() + ttl,
            generation: next_gen,
        });
        Ok((token, next_gen))
    }

    async fn get_token(
        self: &Arc<Self>,
        stale_gen: Option<u64>,
        timeout: Duration,
    ) -> Result<(String, u64)> {
        if let Some(valid) = self.current_valid(stale_gen) {
            return Ok(valid);
        }
        // Detach `/api/login` on the runtime so a short probe budget (450ms) never cancels
        // login mid-flight after the capture server already rotated its single active token.
        let handle = tokio::spawn(Arc::clone(self).login_inner(stale_gen));
        match tokio::time::timeout(timeout, handle).await {
            Ok(Ok(res)) => res,
            Ok(Err(join_err)) => Err(anyhow::anyhow!("capture login task failed: {join_err}")),
            Err(_) => bail!("capture login timed out"),
        }
    }

    fn invalidate_if_generation(&self, gen: u64) {
        let mut slot = self.token.lock().unwrap();
        if slot.as_ref().is_some_and(|t| t.generation == gen) {
            *slot = None;
        }
    }

    async fn send_with_retry(
        self: &Arc<Self>,
        method: Method,
        path: &str,
        body: Option<&Value>,
        timeout: Duration,
    ) -> Result<reqwest::Response> {
        let payload = match body {
            Some(v) => Some(serde_json::to_vec(v)?),
            None => None,
        };
        let idempotent_retry = method == Method::GET || path.starts_with("/api/config/");
        let mut stale_gen = None;
        let mut transport_retried = false;
        for attempt in 0..3 {
            let (token, gen) = self.get_token(stale_gen, timeout).await?;
            let mut req = self
                .client
                .request(method.clone(), self.url.join(path)?)
                .timeout(timeout)
                .bearer_auth(&token);
            if let Some(ref bytes) = payload {
                req = req
                    .header(CONTENT_TYPE, "application/json")
                    .body(bytes.clone());
            }
            let resp = match req.send().await {
                Ok(resp) => resp,
                Err(err)
                    if idempotent_retry
                        && !transport_retried
                        && !err.is_timeout()
                        && (err.is_connect() || err.is_request() || err.is_body()) =>
                {
                    transport_retried = true;
                    tracing::debug!(
                        path,
                        "retrying idempotent capture request after transient socket error: {err}"
                    );
                    tokio::time::sleep(Duration::from_millis(30)).await;
                    continue;
                }
                Err(err) => return Err(err.into()),
            };
            if resp.status() == StatusCode::UNAUTHORIZED && attempt < 2 {
                self.invalidate_if_generation(gen);
                stale_gen = Some(gen);
                continue;
            }
            return Ok(resp);
        }
        bail!("capture mTLS Bearer authentication failed after retry")
    }
}

#[derive(Clone, PartialEq, Eq)]
enum CachedAuth {
    Bearer(String),
    Basic(String, String),
    Cookie(HeaderValue),
}

#[derive(Clone)]
struct CachedProbeSession {
    key: ProbeSessionKey,
    client: Client,
    url: Url,
    auth: CachedAuth,
}

impl CachedProbeSession {
    fn request(&self, method: Method, path: &str) -> Result<RequestBuilder> {
        let req = self.client.request(method, self.url.join(path)?);
        Ok(match &self.auth {
            CachedAuth::Bearer(tok) => req.bearer_auth(tok),
            CachedAuth::Basic(user, pass) => req.basic_auth(user, Some(pass)),
            CachedAuth::Cookie(cookie) => req.header(COOKIE, cookie),
        })
    }
}

static MTLS_SESSIONS: Mutex<Vec<Arc<SingleFlightMtlsSession>>> = Mutex::new(Vec::new());
static PROBE_SESSIONS: tokio::sync::Mutex<Vec<CachedProbeSession>> =
    tokio::sync::Mutex::const_new(Vec::new());

const MAX_CACHED_PROBE_SESSIONS: usize = 64;

const PROBE_TOTAL_BUDGET: Duration = Duration::from_millis(900);
const PROBE_HARD_BUDGET: Duration = Duration::from_millis(2000);
const PROBE_NVHTTP_TIMEOUT: Duration = Duration::from_millis(650);
const PROBE_WEB_TIMEOUT: Duration = Duration::from_millis(450);
const DEFAULT_CONTROL_TIMEOUT: Duration = Duration::from_secs(4);
const ZERO_UUID: &str = "00000000-0000-0000-0000-000000000000";

#[derive(Clone, Copy)]
struct Deadline {
    at: tokio::time::Instant,
}

impl Deadline {
    fn in_budget(budget: Duration) -> Self {
        Self {
            at: tokio::time::Instant::now() + budget,
        }
    }

    fn remaining(&self) -> Duration {
        self.at
            .saturating_duration_since(tokio::time::Instant::now())
    }

    fn clamp(&self, want: Duration) -> Duration {
        self.remaining().min(want)
    }

    fn expired(&self) -> bool {
        self.remaining().is_zero()
    }
}

#[expect(deprecated, reason = "ring is the selected workspace TLS provider")]
fn ring_provider() -> Arc<tokio_rustls::rustls::crypto::CryptoProvider> {
    Arc::new(tokio_rustls::rustls::crypto::ring::default_provider())
}

fn build_mtls_pinned_client_config(
    server_pin_sha256: &str,
    client_cert_pem: Option<&str>,
    client_key_pem: Option<&str>,
    http1_only: bool,
) -> Result<ClientConfig> {
    let verifier = PinnedCertVerifier::new([server_pin_sha256])?;
    let builder = ClientConfig::builder_with_provider(ring_provider())
        .with_protocol_versions(tokio_rustls::rustls::DEFAULT_VERSIONS)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier));
    let mut tls = match (client_cert_pem, client_key_pem) {
        (Some(cert_pem), Some(key_pem)) => {
            let chain = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
                .collect::<Result<Vec<_>, _>>()?;
            let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes())?;
            builder.with_client_auth_cert(chain, key)?
        }
        (None, None) => builder.with_no_client_auth(),
        _ => bail!("both client_cert_pem and client_key_pem must be supplied together"),
    };
    tls.alpn_protocols = if http1_only {
        vec![b"http/1.1".to_vec()]
    } else {
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    };
    Ok(tls)
}

fn get_or_create_mtls_session(
    cfg: &DaemonConfig,
    creds: &CaptureMtlsCredentials,
) -> Result<Arc<SingleFlightMtlsSession>> {
    let url = validate_loopback_url(&cfg.capture.web_url)?;
    ensure!(
        url.scheme() == "https",
        "MoonDrop 3.0 capture mTLS control plane requires https://127.0.0.1:<port>"
    );
    let key = ProbeSessionKey {
        web_url: cfg.capture.web_url.clone(),
        auth_tag: creds.cache_tag(),
    };
    let mut list = MTLS_SESSIONS.lock().unwrap();
    if let Some(existing) = list.iter().find(|s| s.key == key) {
        return Ok(existing.clone());
    }
    let tls = build_mtls_pinned_client_config(
        &creds.management_pin_sha256,
        Some(&creds.service_cert_pem),
        Some(&creds.service_key_pem),
        true,
    )?;
    let client = Client::builder()
        .no_proxy()
        .http1_only()
        .pool_max_idle_per_host(0)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(DEFAULT_CONTROL_TIMEOUT)
        .use_preconfigured_tls(tls)
        .build()?;
    let session = Arc::new(SingleFlightMtlsSession::new(key.clone(), client, url));
    list.retain(|s| s.key.web_url != key.web_url);
    list.insert(0, session.clone());
    list.truncate(MAX_CACHED_PROBE_SESSIONS);
    Ok(session)
}

fn web(cfg: &DaemonConfig, control_auth: Option<&CaptureControlAuthFile>) -> Result<(Client, Url)> {
    let url = validate_loopback_url(&cfg.capture.web_url)?;
    let mut builder = Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(DEFAULT_CONTROL_TIMEOUT);
    if url.scheme() == "https" {
        if let Some(pin) = control_auth.and_then(|a| a.server_cert_sha256.as_deref()) {
            let tls = build_mtls_pinned_client_config(
                pin,
                control_auth.and_then(|a| a.client_cert_pem.as_deref()),
                control_auth.and_then(|a| a.client_key_pem.as_deref()),
                false,
            )?;
            builder = builder.use_preconfigured_tls(tls);
        } else {
            // N1-08: Unpinned HTTPS is strictly forbidden in production; pinned
            // `CaptureMtlsCredentials` or explicit `server_cert_sha256` is mandatory.
            #[cfg(test)]
            {
                builder = builder.danger_accept_invalid_certs(true);
            }
            #[cfg(not(test))]
            {
                bail!("capture HTTPS control plane requires pinned CaptureMtlsCredentials");
            }
        }
    }
    let client = builder.build()?;
    Ok((client, url))
}

enum AuthMode {
    None,
    Bearer(String),
    Basic(String, String),
    Cookie(HeaderValue),
}

enum CaptureSession {
    Mtls(Arc<SingleFlightMtlsSession>),
    Legacy {
        key: Option<ProbeSessionKey>,
        client: Client,
        url: Url,
        auth: AuthMode,
    },
}

impl CaptureSession {
    async fn send_json_request(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
        timeout: Duration,
    ) -> Result<reqwest::Response> {
        match self {
            Self::Mtls(mtls) => mtls.send_with_retry(method, path, body, timeout).await,
            Self::Legacy {
                client, url, auth, ..
            } => {
                let mut req = client.request(method, url.join(path)?).timeout(timeout);
                req = match auth {
                    AuthMode::None => req,
                    AuthMode::Bearer(token) => req.bearer_auth(token),
                    AuthMode::Basic(user, pass) => req.basic_auth(user, Some(pass)),
                    AuthMode::Cookie(cookie) => req.header(COOKIE, cookie),
                };
                if let Some(v) = body {
                    let bytes = serde_json::to_vec(v)?;
                    req = req.header(CONTENT_TYPE, "application/json").body(bytes);
                }
                let resp = req.send().await?;
                if resp.status() == StatusCode::UNAUTHORIZED {
                    self.forget_shared().await;
                }
                Ok(resp)
            }
        }
    }

    async fn get_json(&self, path: &str, timeout: Duration) -> Result<Value> {
        let resp = self
            .send_json_request(Method::GET, path, None, timeout)
            .await?
            .error_for_status()?;
        ensure!(resp.status().is_success(), "capture redirected request");
        Ok(resp.json().await?)
    }

    async fn post_json(&self, path: &str, body: Value, timeout: Duration) -> Result<Value> {
        let resp = self
            .send_json_request(Method::POST, path, Some(&body), timeout)
            .await?
            .error_for_status()?;
        ensure!(resp.status().is_success(), "capture redirected request");
        let bytes = resp.bytes().await?;
        if bytes.is_empty() {
            return Ok(json!({"status": true}));
        }
        let value: Value = serde_json::from_slice(&bytes)?;
        ensure!(
            value["status"] != false && value["success"] != false && value["status"] != "false",
            CaptureRejected
        );
        Ok(value)
    }

    fn shared_auth(&self) -> Option<(&ProbeSessionKey, CachedAuth, &Client, &Url)> {
        let Self::Legacy {
            key: Some(key),
            client,
            url,
            auth,
        } = self
        else {
            return None;
        };
        let cached = match auth {
            AuthMode::Bearer(tok) => CachedAuth::Bearer(tok.clone()),
            AuthMode::Basic(user, pass) => CachedAuth::Basic(user.clone(), pass.clone()),
            AuthMode::Cookie(cookie) => CachedAuth::Cookie(cookie.clone()),
            AuthMode::None => return None,
        };
        Some((key, cached, client, url))
    }

    async fn forget_shared(&self) {
        if let Some((key, auth, _, _)) = self.shared_auth() {
            if matches!(auth, CachedAuth::Cookie(_) | CachedAuth::Bearer(_)) {
                invalidate_probe_session(key, &auth).await;
            }
        }
    }
}

pub fn credentials_configured(cfg: &DaemonConfig) -> bool {
    let data_dir = Path::new(&cfg.data_dir);
    if load_capture_mtls_credentials(data_dir).is_some() {
        return true;
    }
    if CaptureControlAuthFile::load_if_present(data_dir).is_some() {
        return true;
    }
    [&cfg.capture.username, &cfg.capture.password]
        .into_iter()
        .all(|field| field.as_ref().is_some_and(|s| !s.trim().is_empty()))
}

fn parse_login_cookie(response: &reqwest::Response) -> Result<HeaderValue> {
    let cookies = response
        .headers()
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok()?.split(';').next())
        .map(str::trim)
        .filter(|pair| {
            pair.split_once('=')
                .is_some_and(|(name, _)| !name.is_empty())
        })
        .collect::<Vec<_>>()
        .join("; ");
    ensure!(!cookies.is_empty(), "capture login returned no cookie");
    let mut cookie = HeaderValue::from_str(&cookies)?;
    cookie.set_sensitive(true);
    Ok(cookie)
}

fn probe_session_key(
    cfg: &DaemonConfig,
    control_auth: Option<&CaptureControlAuthFile>,
) -> Option<ProbeSessionKey> {
    if let Some(auth) = control_auth {
        return Some(ProbeSessionKey {
            web_url: cfg.capture.web_url.clone(),
            auth_tag: format!(
                "bearer:{}:{}",
                auth.bearer_token,
                auth.server_cert_sha256.as_deref().unwrap_or("")
            ),
        });
    }
    let username = cfg
        .capture
        .username
        .as_deref()
        .filter(|s| !s.trim().is_empty())?;
    let password = cfg
        .capture
        .password
        .as_deref()
        .filter(|s| !s.trim().is_empty())?;
    Some(ProbeSessionKey {
        web_url: cfg.capture.web_url.clone(),
        auth_tag: format!("user:{username}:{password}"),
    })
}

async fn authenticate(cfg: &DaemonConfig) -> Result<CaptureSession> {
    let data_dir = Path::new(&cfg.data_dir);
    if let Some(creds) = load_capture_mtls_credentials(data_dir) {
        if validate_loopback_url(&cfg.capture.web_url).is_ok_and(|u| u.scheme() == "https") {
            return Ok(CaptureSession::Mtls(get_or_create_mtls_session(
                cfg, &creds,
            )?));
        }
    }
    let control_auth = CaptureControlAuthFile::load_if_present(data_dir);
    let (client, url) = web(cfg, control_auth.as_ref())?;
    let auth = if let Some(ref token_auth) = control_auth {
        AuthMode::Bearer(token_auth.bearer_token.clone())
    } else if let (Some(user), Some(pass)) = (&cfg.capture.username, &cfg.capture.password) {
        let response = client
            .post(url.join("/api/login")?)
            .json(&json!({"username": user, "password": pass}))
            .send()
            .await?;
        match response.status() {
            StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED => {
                AuthMode::Basic(user.clone(), pass.clone())
            }
            _ => {
                let response = response.error_for_status()?;
                ensure!(response.status().is_success(), "capture redirected login");
                AuthMode::Cookie(parse_login_cookie(&response)?)
            }
        }
    } else {
        AuthMode::None
    };
    let session = CaptureSession::Legacy {
        key: probe_session_key(cfg, control_auth.as_ref()),
        client,
        url,
        auth,
    };
    publish_session(&session).await;
    Ok(session)
}

fn tag<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    Some(
        text.split_once(&format!("<{key}>"))?
            .1
            .split_once(&format!("</{key}>"))?
            .0
            .trim(),
    )
}

pub(crate) async fn probe_serverinfo(port: u16, timeout: Duration) -> Result<CaptureProbe> {
    ensure!(port != 0, "invalid NVHTTP port");
    let url = format!("http://127.0.0.1:{port}/serverinfo");
    let text = Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(timeout)
        .build()?
        .get(url)
        .send()
        .await?
        .error_for_status()?
        .text()
        .await?;
    let game = tag(&text, "currentgame").filter(|v| !v.is_empty() && *v != "0");
    let state = tag(&text, "state");
    let uniqueid = tag(&text, "uniqueid").filter(|v| !v.is_empty());
    ensure!(
        state.is_some() || tag(&text, "currentgame").is_some(),
        "invalid serverinfo"
    );
    let busy = state.is_some_and(|s| s.ends_with("_BUSY")) || game.is_some();
    Ok(CaptureProbe {
        online: true,
        busy,
        current_app: game.map(str::to_owned),
        current_app_id: game
            .and_then(|g| g.parse::<u32>().ok())
            .filter(|id| *id > 0),
        running: busy,
        paused: false,
        session_state: Some(if busy { "running" } else { "idle" }.into()),
        active_sessions: u32::from(busy),
        active_client_name: None,
        server_id: uniqueid.map(str::to_owned),
    })
}

fn find_session(
    sessions: &[CachedProbeSession],
    key: &ProbeSessionKey,
) -> Option<CachedProbeSession> {
    sessions.iter().find(|s| &s.key == key).cloned()
}

fn store_session(sessions: &mut Vec<CachedProbeSession>, session: CachedProbeSession) {
    sessions.retain(|s| s.key.web_url != session.key.web_url);
    sessions.insert(0, session);
    sessions.truncate(MAX_CACHED_PROBE_SESSIONS);
}

async fn publish_session(session: &CaptureSession) {
    let Some((key, auth, client, url)) = session.shared_auth() else {
        return;
    };
    let mut sessions = PROBE_SESSIONS.lock().await;
    store_session(
        &mut sessions,
        CachedProbeSession {
            key: key.clone(),
            client: client.clone(),
            url: url.clone(),
            auth,
        },
    );
}

async fn control_session(cfg: &DaemonConfig) -> Result<CaptureSession> {
    let data_dir = Path::new(&cfg.data_dir);
    if let Some(creds) = load_capture_mtls_credentials(data_dir) {
        if validate_loopback_url(&cfg.capture.web_url).is_ok_and(|u| u.scheme() == "https") {
            return Ok(CaptureSession::Mtls(get_or_create_mtls_session(
                cfg, &creds,
            )?));
        }
    }
    let control_auth = CaptureControlAuthFile::load_if_present(data_dir);
    if let Some(key) = probe_session_key(cfg, control_auth.as_ref()) {
        let sessions = PROBE_SESSIONS.lock().await;
        if let Some(cached) = find_session(&sessions, &key) {
            return Ok(CaptureSession::Legacy {
                key: Some(key),
                client: cached.client,
                url: cached.url,
                auth: match cached.auth {
                    CachedAuth::Bearer(tok) => AuthMode::Bearer(tok),
                    CachedAuth::Basic(user, pass) => AuthMode::Basic(user, pass),
                    CachedAuth::Cookie(cookie) => AuthMode::Cookie(cookie),
                },
            });
        }
    }
    authenticate(cfg).await
}

async fn cached_probe_session(
    cfg: &DaemonConfig,
    control_auth: Option<&CaptureControlAuthFile>,
    key: &ProbeSessionKey,
    budget: Deadline,
) -> Result<CachedProbeSession> {
    let mut sessions = tokio::time::timeout_at(budget.at, PROBE_SESSIONS.lock())
        .await
        .context("capture probe budget exhausted")?;
    if let Some(cached) = find_session(&sessions, key) {
        return Ok(cached);
    }
    let (client, url) = web(cfg, control_auth)?;
    if budget.expired() {
        bail!("capture probe budget exhausted");
    }
    let auth = if let Some(token_auth) = control_auth {
        CachedAuth::Bearer(token_auth.bearer_token.clone())
    } else {
        let username = cfg
            .capture
            .username
            .as_deref()
            .context("missing capture username")?;
        let password = cfg
            .capture
            .password
            .as_deref()
            .context("missing capture password")?;
        let response = client
            .post(url.join("/api/login")?)
            .timeout(budget.clamp(PROBE_WEB_TIMEOUT))
            .json(&json!({"username": username, "password": password}))
            .send()
            .await?;
        match response.status() {
            StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED => {
                CachedAuth::Basic(username.to_owned(), password.to_owned())
            }
            _ => {
                let response = response.error_for_status()?;
                ensure!(response.status().is_success(), "capture redirected login");
                CachedAuth::Cookie(parse_login_cookie(&response)?)
            }
        }
    };
    let session = CachedProbeSession {
        key: key.clone(),
        client,
        url,
        auth,
    };
    store_session(&mut sessions, session.clone());
    Ok(session)
}

async fn invalidate_probe_session(key: &ProbeSessionKey, stale: &CachedAuth) {
    let mut sessions = PROBE_SESSIONS.lock().await;
    sessions.retain(|s| !(&s.key == key && &s.auth == stale));
}

fn parse_connected_client(value: &Value) -> Option<(bool, Option<String>, bool)> {
    let clients = value
        .get("named_certs")
        .or_else(|| value.get("clients"))
        .unwrap_or(value)
        .as_array()?;
    let has_connected_field = clients
        .iter()
        .any(|c| c.get("connected").and_then(Value::as_bool).is_some());
    let connected = clients
        .iter()
        .find(|c| c.get("connected").and_then(Value::as_bool) == Some(true));
    match connected {
        Some(client) => {
            let name = client
                .get("name")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            Some((true, name, has_connected_field))
        }
        None => Some((false, None, has_connected_field)),
    }
}

#[derive(Default, Debug)]
struct ParsedAppsState {
    current_app: Option<String>,
    current_app_id: Option<u32>,
    running: bool,
    paused: bool,
    session_state: Option<String>,
    active_sessions: u32,
    has_explicit_state: bool,
}

fn parse_apps_state(value: &Value) -> ParsedAppsState {
    let mut out = ParsedAppsState::default();
    let raw_id = value
        .get("current_app_id")
        .and_then(|v| {
            v.as_u64()
                .or_else(|| v.as_i64().and_then(|n| u64::try_from(n).ok()))
                .or_else(|| v.as_str().and_then(|s| s.trim().parse::<u64>().ok()))
        })
        .filter(|id| *id > 0)
        .and_then(|id| u32::try_from(id).ok());
    let raw_current = value
        .get("current_app")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|app| !app.is_empty() && *app != "0" && *app != ZERO_UUID)
        .map(str::to_owned);
    let raw_name = value
        .get("current_app_name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    out.current_app_id = raw_id.or_else(|| {
        raw_current
            .as_deref()
            .and_then(|s| s.parse::<u32>().ok())
            .filter(|id| *id > 0)
    });
    out.current_app = raw_current
        .or(raw_name)
        .or_else(|| out.current_app_id.map(|id| id.to_string()));

    let has_running = value.get("running").and_then(Value::as_bool);
    let has_paused = value.get("paused").and_then(Value::as_bool);
    let has_session_state = value
        .get("session_state")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let has_active_sessions = value
        .get("active_sessions")
        .and_then(|v| {
            v.as_u64()
                .or_else(|| v.as_i64().and_then(|n| u64::try_from(n).ok()))
        })
        .and_then(|n| u32::try_from(n).ok());

    out.has_explicit_state = has_running.is_some()
        || has_paused.is_some()
        || has_session_state.is_some()
        || has_active_sessions.is_some();

    out.paused = has_paused.unwrap_or_else(|| {
        has_session_state
            .as_deref()
            .is_some_and(|s| s.eq_ignore_ascii_case("paused"))
    });
    out.running = has_running.unwrap_or_else(|| {
        has_session_state
            .as_deref()
            .is_some_and(|s| s.eq_ignore_ascii_case("running") || s.eq_ignore_ascii_case("paused"))
            || out.current_app.is_some()
    });
    out.active_sessions = has_active_sessions.unwrap_or(u32::from(out.running));
    out.session_state = has_session_state.or_else(|| {
        if out.paused {
            Some("paused".into())
        } else if out.running {
            Some("running".into())
        } else {
            Some("idle".into())
        }
    });
    out
}

fn combine_web_probe(
    clients_body: Option<&Value>,
    apps_body: Option<&Value>,
) -> Option<CaptureProbe> {
    let mut saw_endpoint = false;
    let mut busy = false;
    let mut clients_authoritative = false;
    let mut active_client_name = None;
    let mut apps_state = ParsedAppsState::default();

    if let Some(body) = clients_body {
        saw_endpoint = true;
        if let Some((is_connected, name, has_field)) = parse_connected_client(body) {
            clients_authoritative = has_field;
            busy |= is_connected;
            active_client_name = name;
        }
    }
    if let Some(body) = apps_body {
        saw_endpoint = true;
        apps_state = parse_apps_state(body);
        if apps_state.has_explicit_state {
            busy |= apps_state.running || apps_state.paused || apps_state.active_sessions > 0;
        } else if apps_state.current_app.is_some() && !clients_authoritative {
            busy = true;
        }
    }
    saw_endpoint.then_some(CaptureProbe {
        online: true,
        busy,
        current_app: apps_state.current_app,
        current_app_id: apps_state.current_app_id,
        running: apps_state.running,
        paused: apps_state.paused,
        session_state: apps_state.session_state,
        active_sessions: apps_state.active_sessions,
        active_client_name,
        server_id: None,
    })
}

enum WebRead {
    Skipped,
    Body(Value),
    Unauthorized,
    Forbidden,
    Failed,
}

async fn read_endpoint(
    session: &CachedProbeSession,
    path: &str,
    want: bool,
    timeout: Duration,
) -> WebRead {
    if !want || timeout.is_zero() {
        return WebRead::Skipped;
    }
    let Ok(request) = session.request(Method::GET, path) else {
        return WebRead::Failed;
    };
    let Ok(response) = request.timeout(timeout).send().await else {
        return WebRead::Failed;
    };
    match response.status() {
        StatusCode::UNAUTHORIZED => WebRead::Unauthorized,
        StatusCode::FORBIDDEN => WebRead::Forbidden,
        status if status.is_success() => match response.json::<Value>().await {
            Ok(body) => WebRead::Body(body),
            Err(_) => WebRead::Failed,
        },
        _ => WebRead::Failed,
    }
}

async fn probe_web_api_mtls(
    cfg: &DaemonConfig,
    creds: &CaptureMtlsCredentials,
    budget: Deadline,
) -> Option<CaptureProbe> {
    let session = get_or_create_mtls_session(cfg, creds).ok()?;
    let timeout = budget.clamp(PROBE_WEB_TIMEOUT);
    if timeout.is_zero() {
        return None;
    }
    // Single-flight login warms the 60s token before firing both concurrent GETs so
    // the second request never invalidates the first token!
    if session.get_token(None, timeout).await.is_err() {
        return None;
    }
    let req_timeout = budget.clamp(PROBE_WEB_TIMEOUT);
    let (clients_res, apps_res) = tokio::join!(
        async {
            let resp = session
                .send_with_retry(Method::GET, "/api/clients/list", None, req_timeout)
                .await
                .ok()?;
            resp.status()
                .is_success()
                .then_some(resp)?
                .json::<Value>()
                .await
                .ok()
        },
        async {
            let resp = session
                .send_with_retry(Method::GET, "/api/apps", None, req_timeout)
                .await
                .ok()?;
            resp.status()
                .is_success()
                .then_some(resp)?
                .json::<Value>()
                .await
                .ok()
        }
    );
    combine_web_probe(clients_res.as_ref(), apps_res.as_ref())
}

async fn probe_web_api(cfg: &DaemonConfig, budget: Deadline) -> Option<CaptureProbe> {
    let data_dir = Path::new(&cfg.data_dir);
    if let Some(creds) = load_capture_mtls_credentials(data_dir) {
        if validate_loopback_url(&cfg.capture.web_url).is_ok_and(|u| u.scheme() == "https") {
            return probe_web_api_mtls(cfg, &creds, budget).await;
        }
    }
    let control_auth = CaptureControlAuthFile::load_if_present(data_dir);
    let key = probe_session_key(cfg, control_auth.as_ref())?;
    let mut clients_body: Option<Value> = None;
    let mut apps_body: Option<Value> = None;
    let mut want_clients = true;
    let mut want_apps = true;
    for attempt in 0..2 {
        let Ok(session) = cached_probe_session(cfg, control_auth.as_ref(), &key, budget).await
        else {
            break;
        };
        let timeout = budget.clamp(PROBE_WEB_TIMEOUT);
        let (clients_read, apps_read) = tokio::join!(
            read_endpoint(&session, "/api/clients/list", want_clients, timeout),
            read_endpoint(&session, "/api/apps", want_apps, timeout),
        );
        let refreshable = matches!(session.auth, CachedAuth::Cookie(_));
        want_clients = false;
        want_apps = false;
        let mut expired = false;
        let mut rejected = false;
        for (read, slot, want) in [
            (clients_read, &mut clients_body, &mut want_clients),
            (apps_read, &mut apps_body, &mut want_apps),
        ] {
            match read {
                WebRead::Body(body) => {
                    if slot.is_none() {
                        *slot = Some(body)
                    }
                }
                WebRead::Unauthorized if refreshable => {
                    expired = true;
                    *want = true;
                }
                WebRead::Forbidden if refreshable => rejected = true,
                _ => {}
            }
        }
        if expired || rejected {
            invalidate_probe_session(&key, &session.auth).await;
        }
        if attempt == 1 || !expired {
            break;
        }
        tracing::debug!("capture probe cookie expired, re-logging in once");
    }
    combine_web_probe(clients_body.as_ref(), apps_body.as_ref())
}

pub async fn probe_capture(cfg: &DaemonConfig) -> CaptureProbe {
    let budget = Deadline::in_budget(PROBE_TOTAL_BUDGET);
    tokio::time::timeout(PROBE_HARD_BUDGET, probe_capture_budgeted(cfg, budget))
        .await
        .unwrap_or_default()
}

async fn probe_capture_budgeted(cfg: &DaemonConfig, budget: Deadline) -> CaptureProbe {
    if validate_loopback_url(&cfg.capture.web_url).is_err() {
        return CaptureProbe::default();
    }
    let (info, web_api) = tokio::join!(
        probe_serverinfo(cfg.capture.nvhttp_port, budget.clamp(PROBE_NVHTTP_TIMEOUT)),
        async {
            tokio::time::timeout_at(budget.at, probe_web_api(cfg, budget))
                .await
                .ok()
                .flatten()
        }
    );
    match (info, web_api) {
        (Ok(nv), Some(web)) => CaptureProbe {
            online: true,
            busy: nv.busy || web.busy,
            current_app: web.current_app.or(nv.current_app),
            current_app_id: web.current_app_id.or(nv.current_app_id),
            running: web.running || nv.running,
            paused: web.paused,
            session_state: web.session_state.or(nv.session_state),
            active_sessions: web.active_sessions.max(nv.active_sessions),
            active_client_name: web.active_client_name.or(nv.active_client_name),
            server_id: web.server_id.or(nv.server_id),
        },
        (Ok(nv), None) => nv,
        (Err(_), Some(web)) => web,
        // N1-08: Never fall back to an unpinned, spoofable `GET /` probe!
        (Err(_), None) => CaptureProbe::default(),
    }
}

#[derive(Debug)]
struct CaptureRejected;

impl std::fmt::Display for CaptureRejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("capture host rejected request")
    }
}

impl std::error::Error for CaptureRejected {}

async fn post(session: &CaptureSession, path: &str, body: Value) -> Result<Value> {
    session.post_json(path, body, DEFAULT_CONTROL_TIMEOUT).await
}

async fn capture_clients(session: &CaptureSession) -> Result<Vec<Value>> {
    let list = session
        .get_json("/api/clients/list", DEFAULT_CONTROL_TIMEOUT)
        .await?;
    let clients = list
        .get("named_certs")
        .or_else(|| list.get("clients"))
        .unwrap_or(&list)
        .as_array()
        .context("missing client list")?;
    Ok(clients.clone())
}

fn client_uuid(client: &Value) -> Result<&str> {
    client["uuid"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .context("missing capture client UUID")
}

async fn client_by_name(session: &CaptureSession, name: &str) -> Result<Option<Value>> {
    let mut matches = capture_clients(session)
        .await?
        .into_iter()
        .filter(|c| c["name"] == name);
    let client = matches.next();
    ensure!(matches.next().is_none(), "ambiguous capture client name");
    Ok(client)
}

/// Grants exact Track H capture permissions using ONLY `{"uuid", "perm"}` (`H-05`, `H-09`),
/// preserving any existing display/virtual-display client preferences.
async fn grant_client(session: &CaptureSession, uuid: &str) -> Result<()> {
    let body = json!({
        "uuid": uuid,
        "perm": CAPTURE_CLIENT_PERM,
    });
    post(session, "/api/clients/update", body).await?;
    Ok(())
}

async fn grant(
    session: &CaptureSession,
    before: &std::collections::HashSet<String>,
) -> Result<String> {
    for attempt in 0..16 {
        if attempt > 0 {
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        let mut added = None;
        for client in capture_clients(session).await? {
            let uuid = client_uuid(&client)?.to_owned();
            if !before.contains(&uuid) {
                ensure!(added.is_none(), "ambiguous new capture clients");
                added = Some(uuid);
            }
        }
        if let Some(uuid) = added {
            if let Err(err) = grant_client(session, &uuid).await {
                if let Err(cleanup) =
                    post(session, "/api/clients/unpair", json!({"uuid":uuid})).await
                {
                    tracing::warn!("failed to roll back incomplete capture grant: {cleanup:#}");
                }
                return Err(err);
            }
            return Ok(uuid);
        }
    }
    bail!("capture client not registered")
}

pub async fn submit_pin(
    cfg: &DaemonConfig,
    pin: &str,
    client_name: &str,
) -> Result<CaptureAutoPairResponse> {
    ensure!(
        pin.len() == 4 && pin.bytes().all(|c| c.is_ascii_digit()),
        "expected four-digit PIN"
    );
    let session = control_session(cfg).await?;
    let before = capture_clients(&session)
        .await?
        .iter()
        .map(|c| client_uuid(c).map(str::to_owned))
        .collect::<Result<std::collections::HashSet<_>>>()?;
    const MAX_ATTEMPTS: usize = 5;
    for attempt in 1..=MAX_ATTEMPTS {
        let Err(error) = post(
            &session,
            "/api/pin",
            json!({"pin": pin, "name": client_name}),
        )
        .await
        else {
            break;
        };
        let rejected = error.is::<CaptureRejected>()
            || error.downcast_ref::<reqwest::Error>().is_some_and(|e| {
                e.status() == Some(StatusCode::BAD_REQUEST) && !e.is_connect() && !e.is_timeout()
            });
        if !rejected || attempt == MAX_ATTEMPTS {
            return Err(error);
        }
        tokio::time::sleep(Duration::from_millis(400)).await;
    }

    let capture_server_id = resolve_capture_server_id(cfg, None);
    // H-05: Never report `paired: true` when granting capture permissions fails!
    match grant(&session, &before).await {
        Ok(uuid) => Ok(CaptureAutoPairResponse {
            capture_client_uuid: Some(uuid),
            paired: true,
            permissions_granted: true,
            message: "paired with permissions".into(),
            capture_server_id,
        }),
        Err(err) => Ok(CaptureAutoPairResponse {
            capture_client_uuid: None,
            paired: false,
            permissions_granted: false,
            message: format!("permission grant failed: {err:#}"),
            capture_server_id,
        }),
    }
}

pub async fn close_active_session(cfg: &DaemonConfig) -> Result<bool> {
    let session = control_session(cfg).await?;
    post(&session, "/api/apps/close", json!({})).await?;
    Ok(true)
}

/// Requests cooperative drain/shutdown from the local capture engine (`POST /api/shutdown`, `H-06`).
pub async fn request_shutdown(cfg: &DaemonConfig) -> Result<bool> {
    let session = control_session(cfg).await?;
    let resp = session
        .post_json("/api/shutdown", json!({}), Duration::from_secs(2))
        .await?;
    Ok(resp
        .get("draining")
        .and_then(Value::as_bool)
        .unwrap_or(true))
}

/// Unpairs a client strictly by `{"uuid": ...}` (`H-05`, never sending `"name"`).
pub async fn unpair_client_by_uuid(cfg: &DaemonConfig, uuid: &str) -> Result<()> {
    let trimmed = uuid.trim();
    ensure!(!trimmed.is_empty(), "missing capture client UUID");
    let session = control_session(cfg).await?;
    post(&session, "/api/clients/unpair", json!({"uuid": trimmed})).await?;
    Ok(())
}

/// Looks up `client_name` on the local capture host and unpairs strictly via `{"uuid": ...}` (`H-05`).
pub async fn unpair_client(cfg: &DaemonConfig, client_name: &str) -> Result<()> {
    let session = control_session(cfg).await?;
    let Some(client) = client_by_name(&session, client_name).await? else {
        return Ok(());
    };
    let uuid = client
        .get("uuid")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .context("capture client entry missing uuid")?;
    post(&session, "/api/clients/unpair", json!({"uuid": uuid})).await?;
    Ok(())
}

fn parse_app_id(app: &Value) -> Option<u32> {
    if let Some(id) = app.get("id").and_then(|v| {
        v.as_u64()
            .or_else(|| v.as_i64().and_then(|n| u64::try_from(n).ok()))
            .or_else(|| v.as_str().and_then(|s| s.trim().parse::<u64>().ok()))
    }) {
        if let Ok(parsed) = u32::try_from(id) {
            if parsed > 0 {
                return Some(parsed);
            }
        }
    }
    None
}

/// Lists remote apps preserving exact numeric `RemoteAppEntry { id, name, virtual_display }` (`H-11`, `P-M01`).
pub async fn list_app_entries(cfg: &DaemonConfig) -> Result<Vec<RemoteAppEntry>> {
    let session = control_session(cfg).await?;
    let body = session
        .get_json("/api/apps", DEFAULT_CONTROL_TIMEOUT)
        .await?;
    let apps = body
        .get("apps")
        .and_then(Value::as_array)
        .context("missing capture apps list")?;
    let mut entries = Vec::new();
    for (idx, app) in apps.iter().enumerate() {
        let Some(name) = app
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        if entries
            .iter()
            .any(|existing: &RemoteAppEntry| existing.name.eq_ignore_ascii_case(name))
        {
            continue;
        }
        let app_id = parse_app_id(app);
        let virtual_display = app_id.is_some()
            && app
                .get("virtual_display")
                .or_else(|| app.get("virtual-display"))
                .and_then(Value::as_bool)
                .unwrap_or(false);
        entries.push(RemoteAppEntry {
            id: app_id.unwrap_or_else(|| (idx as u32).saturating_add(1)),
            name: name.to_owned(),
            virtual_display,
        });
    }
    Ok(entries)
}

pub async fn list_apps(cfg: &DaemonConfig) -> Result<Vec<String>> {
    Ok(list_app_entries(cfg)
        .await?
        .into_iter()
        .map(|entry| entry.name)
        .collect())
}

/// Queries `GET /api/config` on the local capture host for its authoritative
/// `virtual_display_driver_ready` flag (bounded timeout; returns `None` if unavailable).
pub async fn query_virtual_display_driver_ready(cfg: &DaemonConfig) -> Option<bool> {
    let session = control_session(cfg).await.ok()?;
    let body = session
        .get_json("/api/config", Duration::from_millis(800))
        .await
        .ok()?;
    body.get("virtual_display_driver_ready")
        .and_then(Value::as_bool)
}

pub fn desktop_mode_wire_value(mode: DesktopMode) -> &'static str {
    match mode {
        DesktopMode::Physical => "physical",
        DesktopMode::VirtualIsolated => "virtual_isolated",
        DesktopMode::VirtualPrivacy => "virtual_privacy",
    }
}

pub fn encoder_profile_wire_value(profile: EncoderProfile) -> &'static str {
    match profile {
        EncoderProfile::UltraSharp => "ultra_sharp",
        EncoderProfile::WanStable => "wan_stable",
        EncoderProfile::Balanced => "balanced",
        EncoderProfile::EsportsLowLatency => "esports_low_latency",
    }
}

/// Updates capture display mode via typed `POST /api/config/display` and verifies via
/// read-back `GET /api/config` (`H-10`). Never swallows HTTP 4xx/5xx or 404 as success!
pub async fn configure_virtual_display_mode(cfg: &DaemonConfig, mode: DesktopMode) -> Result<()> {
    let session = control_session(cfg).await?;
    let expected = desktop_mode_wire_value(mode);
    let updated = post(&session, "/api/config/display", json!({"mode": expected})).await?;
    if let Some(actual) = updated.get("display_mode").and_then(Value::as_str) {
        ensure!(
            actual == expected,
            "capture display mode update mismatch: expected {expected}, got {actual}"
        );
    }
    let readback = session
        .get_json("/api/config", DEFAULT_CONTROL_TIMEOUT)
        .await?;
    let confirmed = readback
        .get("display_mode")
        .and_then(Value::as_str)
        .context("capture /api/config read-back missing display_mode")?;
    ensure!(
        confirmed == expected,
        "capture display mode read-back mismatch: expected {expected}, got {confirmed}"
    );
    Ok(())
}

pub async fn configure_fec_percentage(cfg: &DaemonConfig, fec_percentage: u8) -> Result<u8> {
    let expected = fec_percentage.clamp(10, 40);
    let session = control_session(cfg).await?;
    post(
        &session,
        "/api/config/fec",
        json!({"fec_percentage": expected}),
    )
    .await?;
    let readback = session
        .get_json("/api/config", DEFAULT_CONTROL_TIMEOUT)
        .await?;
    let value = &readback["fec_percentage"];
    let actual = value.as_u64().or_else(|| value.as_str()?.parse().ok());
    ensure!(
        actual == Some(u64::from(expected)),
        "capture FEC read-back mismatch, expected {expected}"
    );
    Ok(expected)
}

/// Updates capture encoder profile via typed `POST /api/config/encoder` and verifies via
/// read-back `GET /api/config` (`H-10`). Never swallows HTTP 4xx/5xx or 404 as success!
pub async fn configure_encoder_profile(cfg: &DaemonConfig, profile: EncoderProfile) -> Result<()> {
    let session = control_session(cfg).await?;
    let expected = encoder_profile_wire_value(profile);
    let updated = post(
        &session,
        "/api/config/encoder",
        json!({"profile": expected}),
    )
    .await?;
    if let Some(actual) = updated.get("encoder_profile").and_then(Value::as_str) {
        ensure!(
            actual == expected,
            "capture encoder profile update mismatch: expected {expected}, got {actual}"
        );
    }
    let readback = session
        .get_json("/api/config", DEFAULT_CONTROL_TIMEOUT)
        .await?;
    let confirmed = readback
        .get("encoder_profile")
        .and_then(Value::as_str)
        .context("capture /api/config read-back missing encoder_profile")?;
    ensure!(
        confirmed == expected,
        "capture encoder profile read-back mismatch: expected {expected}, got {confirmed}"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        http::{header::AUTHORIZATION, HeaderMap},
        routing::{get, post},
        Json, Router,
    };
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };

    async fn server(router: Router) -> Result<(tempfile::TempDir, DaemonConfig)> {
        let dir = tempfile::tempdir()?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let mut cfg = DaemonConfig {
            data_dir: dir.path().display().to_string(),
            ..Default::default()
        };
        cfg.capture.web_url = format!("http://{}", listener.local_addr()?);
        cfg.capture.username = Some("user".into());
        cfg.capture.password = Some("pass".into());
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        Ok((dir, cfg))
    }

    fn capture_login() -> Router {
        Router::new().route(
            "/api/login",
            post(|Json(body): Json<Value>| async move {
                assert_eq!(body, json!({"username":"user","password":"pass"}));
                [(SET_COOKIE, "auth=testcookie; Secure; Path=/")]
            }),
        )
    }

    #[test]
    fn loopback_validator_allows_only_literal_127_0_0_1() {
        assert!(validate_loopback_url("https://127.0.0.1:47990").is_ok());
        assert!(validate_loopback_url("http://127.0.0.1:47990").is_ok());
        for bad in [
            "https://localhost:47990",
            "https://[::1]:47990",
            "https://127.0.0.2:47990",
            "https://0.0.0.0:47990",
            "https://192.168.1.10:47990",
            "https://10.126.1.2:47990",
            "https://example.com:47990",
            "ftp://127.0.0.1:47990",
            "https://user:pass@127.0.0.1:47990",
            "https://127.0.0.1:47990/?x=1",
        ] {
            assert!(
                validate_loopback_url(bad).is_err(),
                "expected rejection for {bad}"
            );
        }
    }

    #[test]
    fn h02_ensure_capture_credentials_provisions_and_is_idempotent() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let capture_dir = tmp.path().join("capture");
        let first = ensure_capture_credentials(&capture_dir)?;
        assert!(capture_dir.join("credentials/management.pem").is_file());
        assert!(capture_dir.join("credentials/management.key").is_file());
        assert!(capture_dir.join("credentials/service.pem").is_file());
        assert!(capture_dir.join("credentials/service.key").is_file());
        assert!(capture_dir.join("logs").is_dir());

        let second = ensure_capture_credentials(&capture_dir)?;
        assert_eq!(first, second, "re-running provisioning must be idempotent");
        let loaded = load_capture_mtls_credentials(tmp.path())
            .context("loaded credentials must match provisioned credentials")?;
        assert_eq!(loaded.management_pin_sha256, first.management_pin_sha256);
        assert_eq!(loaded.service_pin_sha256, first.service_pin_sha256);

        // N1-03: Verify directories and private key files have protected explicit DACLs
        // with zero BUILTIN\Users or Everyone ACEs!
        #[cfg(windows)]
        {
            for dir in [
                capture_dir.clone(),
                capture_dir.join("credentials"),
                capture_dir.join("logs"),
            ] {
                let dacl = crate::desktop_win::read_path_dacl_sddl(&dir, true)?;
                crate::desktop_win::ensure_dacl_not_world_readable(&dacl, &dir)?;
            }
            for file in [
                capture_dir.join("credentials/management.pem"),
                capture_dir.join("credentials/management.key"),
                capture_dir.join("credentials/service.pem"),
                capture_dir.join("credentials/service.key"),
            ] {
                let dacl = crate::desktop_win::read_path_dacl_sddl(&file, false)?;
                crate::desktop_win::ensure_dacl_not_world_readable(&dacl, &file)?;
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn n1_08_probe_rejects_unpinned_root_fallback_spoofing() -> Result<()> {
        // A rogue loopback server answering only `GET / -> 200 OK` (with no valid
        // `/serverinfo` and no authenticated `/api/apps` / `/api/clients/list`) MUST
        // NOT mark capture online!
        let (_dir, mut cfg) = server(Router::new().route("/", get(|| async { "ok" }))).await?;
        cfg.capture.nvhttp_port = 1;
        cfg.capture.username = None;
        cfg.capture.password = None;
        let probe = probe_capture(&cfg).await;
        assert!(
            !probe.online,
            "spoofable GET / must never mark capture online"
        );
        Ok(())
    }

    #[tokio::test]
    async fn rotating_bearer_token_and_pinned_mtls_authenticate_capture_control() -> Result<()> {
        let (_dir, mut cfg) = server(
            Router::new()
                .route(
                    "/api/apps",
                    get(|headers: HeaderMap| async move {
                        assert_eq!(headers[AUTHORIZATION], "Bearer rotating-secret-1");
                        Json(json!({"apps":[
                            {"id": 100, "name":"Desktop"},
                            {"id": 200, "name":"Virtual Desktop","virtual_display":true}
                        ]}))
                    }),
                )
                .route(
                    "/api/apps/close",
                    post(|headers: HeaderMap| async move {
                        assert_eq!(headers[AUTHORIZATION], "Bearer rotating-secret-1");
                        StatusCode::OK
                    }),
                ),
        )
        .await?;
        cfg.capture.username = None;
        cfg.capture.password = None;
        let auth_path = CaptureControlAuthFile::default_path(Path::new(&cfg.data_dir));
        fs::create_dir_all(auth_path.parent().unwrap())?;
        fs::write(
            &auth_path,
            serde_json::to_vec(&CaptureControlAuthFile {
                bearer_token: "rotating-secret-1".into(),
                server_cert_sha256: None,
                client_cert_pem: None,
                client_key_pem: None,
            })?,
        )?;
        assert!(credentials_configured(&cfg));
        let entries = list_app_entries(&cfg).await?;
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].id, 100);
        assert_eq!(entries[1].id, 200);
        assert!(entries[1].virtual_display);
        assert!(close_active_session(&cfg).await?);
        Ok(())
    }

    #[tokio::test]
    async fn h05_cookie_pair_grants_exact_minimal_payload_and_uuid_only_unpair() -> Result<()> {
        let polls = Arc::new(AtomicUsize::new(0));
        let count = polls.clone();
        let unpaired = Arc::new(Mutex::new(Vec::<Value>::new()));
        let unpaired_srv = unpaired.clone();
        let (_dir, cfg) = server(
            capture_login()
                .route(
                    "/api/pin",
                    post(|headers: HeaderMap, Json(body): Json<Value>| async move {
                        assert_eq!(headers[COOKIE], "auth=testcookie");
                        assert_eq!(body, json!({"pin":"0123","name":"Moon PC"}));
                        Json(json!({"status": true}))
                    }),
                )
                .route(
                    "/api/clients/list",
                    get(move |headers: HeaderMap| {
                        let count = count.clone();
                        async move {
                            assert_eq!(headers[COOKIE], "auth=testcookie");
                            if count.fetch_add(1, Ordering::SeqCst) == 0 {
                                return Json(
                                    json!({"named_certs":[{"uuid":"other","name":"Other"}]}),
                                );
                            }
                            Json(json!({"named_certs":[
                                {"uuid":"other","name":"Other"},
                                {"uuid":"abc","name":"Moon PC","display_mode":"1080p",
                                 "enable_legacy_ordering":true,"always_use_virtual_display":true,
                                 "perm":0,"certificate":"must not be sent"}
                            ]}))
                        }
                    }),
                )
                .route(
                    "/api/clients/update",
                    post(|headers: HeaderMap, Json(body): Json<Value>| async move {
                        assert_eq!(headers[COOKIE], "auth=testcookie");
                        assert_eq!(body, json!({"uuid": "abc", "perm": CAPTURE_CLIENT_PERM}));
                        Json(json!({"status": true}))
                    }),
                )
                .route(
                    "/api/clients/unpair",
                    post(move |headers: HeaderMap, Json(body): Json<Value>| {
                        let unpaired = unpaired_srv.clone();
                        async move {
                            assert_eq!(headers[COOKIE], "auth=testcookie");
                            assert_eq!(body, json!({"uuid": "abc"}));
                            unpaired.lock().unwrap().push(body);
                            Json(json!({"status": true}))
                        }
                    }),
                ),
        )
        .await?;
        let result = submit_pin(&cfg, "0123", "Moon PC").await?;
        assert!(result.paired && result.permissions_granted);
        assert_eq!(result.capture_client_uuid.as_deref(), Some("abc"));
        assert_eq!(polls.load(Ordering::SeqCst), 2);
        unpair_client(&cfg, "Moon PC").await?;
        assert_eq!(
            unpaired.lock().unwrap().as_slice(),
            &[json!({"uuid": "abc"})]
        );
        Ok(())
    }

    #[tokio::test]
    async fn pin_caps_bad_request_retries_and_fails_fast_on_other_http_errors() -> Result<()> {
        for (status, expected) in [
            (StatusCode::BAD_REQUEST, 5),
            (StatusCode::UNAUTHORIZED, 1),
            (StatusCode::FORBIDDEN, 1),
            (StatusCode::INTERNAL_SERVER_ERROR, 1),
        ] {
            let calls = Arc::new(AtomicUsize::new(0));
            let count = calls.clone();
            let (_dir, cfg) = server(
                capture_login()
                    .route("/api/clients/list", get(|| async { Json(json!([])) }))
                    .route(
                        "/api/pin",
                        post(move || async move {
                            count.fetch_add(1, Ordering::SeqCst);
                            status
                        }),
                    ),
            )
            .await?;
            let err = submit_pin(&cfg, "0123", "PC").await.unwrap_err();
            assert_eq!(
                err.downcast_ref::<reqwest::Error>().unwrap().status(),
                Some(status)
            );
            assert_eq!(calls.load(Ordering::SeqCst), expected);
        }
        Ok(())
    }

    #[tokio::test]
    async fn h05_and_h10_grant_failure_is_honest_and_typed_config_readback_verifies() -> Result<()>
    {
        // Grant failure (404 on /api/clients/update) MUST report paired: false.
        let attempts = Arc::new(AtomicUsize::new(0));
        let (_dir, cfg) = server(
            Router::new()
                .route("/api/login", post(|| async { StatusCode::NOT_FOUND }))
                .route(
                    "/api/pin",
                    post(|headers: HeaderMap| async move {
                        assert_eq!(headers[AUTHORIZATION], "Basic dXNlcjpwYXNz");
                        StatusCode::OK
                    }),
                )
                .route(
                    "/api/clients/list",
                    get(move || {
                        let first = attempts.fetch_add(1, Ordering::SeqCst) == 0;
                        async move {
                            if first {
                                Json(json!([]))
                            } else {
                                Json(json!({"clients":[{"name":"PC","uuid":"abc"}]}))
                            }
                        }
                    }),
                ),
        )
        .await?;
        let result = submit_pin(&cfg, "1111", "PC").await?;
        assert!(!result.paired && !result.permissions_granted);
        // 404 on typed display/encoder endpoints MUST fail explicitly (never swallowed as 204).
        assert!(
            configure_virtual_display_mode(&cfg, DesktopMode::VirtualIsolated)
                .await
                .is_err()
        );
        assert!(configure_encoder_profile(&cfg, EncoderProfile::UltraSharp)
            .await
            .is_err());

        // Typed POST /api/config/display & POST /api/config/encoder + read-back verification.
        let state = Arc::new(Mutex::new(json!({
            "status": true,
            "display_mode": "physical",
            "encoder_profile": "balanced",
        })));
        let st_get = state.clone();
        let st_disp = state.clone();
        let st_enc = state.clone();
        let (_dir2, cfg2) = server(
            capture_login()
                .route(
                    "/api/config",
                    get(move || {
                        let st = st_get.clone();
                        async move { Json(st.lock().unwrap().clone()) }
                    }),
                )
                .route(
                    "/api/config/display",
                    post(move |Json(body): Json<Value>| {
                        let st = st_disp.clone();
                        async move {
                            let mode = body["mode"].as_str().unwrap().to_owned();
                            st.lock().unwrap()["display_mode"] = json!(mode);
                            Json(json!({"status": true, "display_mode": mode}))
                        }
                    }),
                )
                .route(
                    "/api/config/encoder",
                    post(move |Json(body): Json<Value>| {
                        let st = st_enc.clone();
                        async move {
                            let profile = body["profile"].as_str().unwrap().to_owned();
                            st.lock().unwrap()["encoder_profile"] = json!(profile);
                            Json(json!({"status": true, "encoder_profile": profile}))
                        }
                    }),
                ),
        )
        .await?;

        configure_virtual_display_mode(&cfg2, DesktopMode::VirtualIsolated).await?;
        assert_eq!(state.lock().unwrap()["display_mode"], "virtual_isolated");

        configure_virtual_display_mode(&cfg2, DesktopMode::VirtualPrivacy).await?;
        assert_eq!(state.lock().unwrap()["display_mode"], "virtual_privacy");

        configure_encoder_profile(&cfg2, EncoderProfile::UltraSharp).await?;
        assert_eq!(state.lock().unwrap()["encoder_profile"], "ultra_sharp");
        Ok(())
    }

    #[tokio::test]
    async fn probe_stays_inside_budget_and_handles_masked_serverinfo() -> Result<()> {
        let nv_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let nv_port = nv_listener.local_addr()?.port();
        tokio::spawn(async move {
            let app = Router::new().route(
                "/serverinfo",
                get(|| async {
                    "<root><uniqueid>cap-uid-99</uniqueid><state>CAPTURE_SERVER_BUSY</state><currentgame>42</currentgame></root>"
                }),
            );
            axum::serve(nv_listener, app).await.unwrap();
        });
        let (_dir, mut cfg) = server(
            Router::new()
                .route(
                    "/api/login",
                    post(|| async {
                        tokio::time::sleep(Duration::from_secs(5)).await;
                        [(SET_COOKIE, "auth=slow; Path=/")]
                    }),
                )
                .route("/api/clients/list", get(|| async { StatusCode::OK }))
                .route("/api/apps", get(|| async { StatusCode::OK })),
        )
        .await?;
        cfg.capture.nvhttp_port = nv_port;
        let start = Instant::now();
        let probe = probe_capture(&cfg).await;
        assert!(start.elapsed() < Duration::from_millis(1200));
        assert!(probe.online && probe.busy);
        assert_eq!(probe.current_app.as_deref(), Some("42"));
        assert_eq!(probe.current_app_id, Some(42));
        assert_eq!(probe.server_id.as_deref(), Some("cap-uid-99"));
        Ok(())
    }

    #[tokio::test]
    async fn wan_stable_wire_and_clamped_fec_must_match_readback() -> Result<()> {
        assert_eq!(
            encoder_profile_wire_value(EncoderProfile::WanStable),
            "wan_stable"
        );
        let (_tmp, cfg) = server(
            capture_login()
                .route(
                    "/api/config/fec",
                    post(|Json(body): Json<Value>| async move {
                        assert!(matches!(body["fec_percentage"].as_u64(), Some(10 | 40)));
                        Json(json!({"status":true}))
                    }),
                )
                .route(
                    "/api/config",
                    get(|| async { Json(json!({"fec_percentage":"40"})) }),
                ),
        )
        .await?;
        assert_eq!(configure_fec_percentage(&cfg, 90).await?, 40);
        assert!(configure_fec_percentage(&cfg, 0).await.is_err());
        Ok(())
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn real_capture_binary_mtls_display_encoder_and_fec_roundtrip() -> Result<()> {
        let Ok(exe) = std::env::var("MOONDROP_CAPTURE_TEST_EXE") else {
            return Ok(());
        };
        let exe_path = PathBuf::from(exe);
        if !exe_path.is_file() {
            return Ok(());
        }
        let tmp = tempfile::tempdir()?;
        let probe_root = tmp.path().join("management-probe");
        fs::create_dir_all(&probe_root)?;
        fs::write(probe_root.join("capture.conf"), "")?;
        if let Some(assets_apps) = exe_path
            .parent()
            .map(|d| d.join("assets").join("apps.json"))
        {
            if assets_apps.is_file() {
                fs::copy(&assets_apps, probe_root.join("apps.json"))?;
            }
        }
        // Provision real rcgen mTLS certs into <data_dir>/capture/credentials AND copy to management-probe!
        let data_dir = tmp.path().join("data");
        let capture_dir = data_dir.join("capture");
        let creds = ensure_capture_credentials(&capture_dir)?;
        for name in [
            "management.pem",
            "management.key",
            "service.pem",
            "service.key",
        ] {
            fs::copy(creds.credentials_dir.join(name), probe_root.join(name))?;
        }
        let mut child = std::process::Command::new(&exe_path)
            .arg("--check-management")
            .current_dir(exe_path.parent().unwrap())
            .env("TEMP", tmp.path())
            .env("TMP", tmp.path())
            .env("TMPDIR", tmp.path())
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()?;

        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(status) = child.try_wait()? {
                bail!("moondrop-capture --check-management exited early: {status}");
            }
            if std::net::TcpStream::connect("127.0.0.1:49990").is_ok() {
                break;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                bail!("moondrop-capture --check-management did not listen on 49990");
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        let mut cfg = DaemonConfig {
            data_dir: data_dir.display().to_string(),
            ..Default::default()
        };
        cfg.capture.web_url = "https://127.0.0.1:49990".into();

        let res: Result<()> = async {
            let apps = list_app_entries(&cfg).await.context("list_app_entries")?;
            assert!(!apps.is_empty());
            assert_eq!(query_virtual_display_driver_ready(&cfg).await, Some(false));
            // Exercise concurrent probe + configuration calls against the single-threaded mTLS worker.
            let (probe_res, disp_res) = tokio::join!(
                probe_capture(&cfg),
                configure_virtual_display_mode(&cfg, DesktopMode::VirtualIsolated),
            );
            assert!(probe_res.online);
            disp_res.context("configure_virtual_display_mode")?;
            configure_encoder_profile(&cfg, EncoderProfile::WanStable)
                .await
                .context("configure_encoder_profile(WanStable)")?;
            let applied_fec = configure_fec_percentage(&cfg, 25)
                .await
                .context("configure_fec_percentage(25)")?;
            assert_eq!(applied_fec, 25);
            configure_encoder_profile(&cfg, EncoderProfile::UltraSharp)
                .await
                .context("configure_encoder_profile(UltraSharp)")?;
            Ok(())
        }
        .await;

        let _ = child.kill();
        let _ = child.wait();
        res
    }
}
