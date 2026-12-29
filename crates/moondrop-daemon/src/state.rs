use crate::{
    capture_supervisor::CaptureSupervisor, coord_client::CoordClient, host_probe::SleepManager,
    launcher::NativePlayerHost, mesh_mgr::MeshManager, terminal_mgr::TerminalManager,
    transfer_client::TransferManager, transfer_server::SessionLocks,
};
use anyhow::{ensure, Context, Result};
use ed25519_dalek::SigningKey;
use moondrop_core::{
    config::DaemonConfig,
    crypto::{self, GeneratedCert},
    protocol::*,
};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeSet, HashMap, VecDeque},
    fs,
    io::Write,
    net::{Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, RwLock},
    time::{Duration, Instant},
};
use tokio::sync::{broadcast, Mutex as AsyncMutex, Notify};
use tokio_rustls::{
    rustls::{
        self,
        client::danger::HandshakeSignatureValid,
        crypto::{verify_tls12_signature, verify_tls13_signature, WebPkiSupportedAlgorithms},
        pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer, UnixTime},
        server::danger::{ClientCertVerified, ClientCertVerifier},
        DigitallySignedStruct, DistinguishedName, Error as RustlsError, ServerConfig,
        SignatureScheme,
    },
    TlsAcceptor,
};
use tokio_util::{sync::CancellationToken, task::TaskTracker};

/// Volatile-zeroizes the entire heap capacity of `secret` and clears its length.
pub(crate) fn wipe_string(secret: &mut String) {
    // SAFETY: writing zero bytes across the allocated Vec<u8> capacity and then setting
    // len=0 preserves String's UTF-8 invariant while preventing compiler dead-store elimination.
    unsafe {
        let vec = secret.as_mut_vec();
        let ptr = vec.as_mut_ptr();
        let cap = vec.capacity();
        for i in 0..cap {
            std::ptr::write_volatile(ptr.add(i), 0);
        }
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
        vec.set_len(0);
    }
}

/// Volatile-zeroizes an optional secret string in place.
pub(crate) fn wipe_opt_string(secret: &mut Option<String>) {
    if let Some(inner) = secret.as_mut() {
        wipe_string(inner);
    }
}

#[expect(deprecated, reason = "ring is the selected v1 TLS provider")]
pub(crate) fn ring_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Optional TLS 1.3 client-certificate verifier for peer listeners (`N1-06`).
///
/// - Non-terminal peer routes (`/p2p/v1/ping`, file transfers) do not require a client cert
///   (`client_auth_mandatory() == false`).
/// - Terminal peer handshakes require the client to present its coord-registered TLS leaf
///   certificate; `verify_tls13_signature` cryptographically proves key possession during the
///   TLS 1.3 handshake, and `TerminalManager` matches `SHA256(leaf_der)` against coord's
///   authoritative `DeviceSummary.cert_sha256` for `claims.source_device_id`.
#[derive(Debug)]
struct OptionalPeerClientCertVerifier {
    algorithms: WebPkiSupportedAlgorithms,
}

impl OptionalPeerClientCertVerifier {
    fn new() -> Self {
        Self {
            algorithms: ring_provider().signature_verification_algorithms,
        }
    }
}

impl ClientCertVerifier for OptionalPeerClientCertVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        false
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, RustlsError> {
        if end_entity.as_ref().is_empty() {
            return Err(RustlsError::NoCertificatesPresented);
        }
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

pub(crate) fn build_peer_server_tls_config_optional_mtls(
    cert_pem: &str,
    key_pem: &str,
    alpn_protocols: Vec<Vec<u8>>,
) -> Result<ServerConfig> {
    let chain =
        CertificateDer::pem_slice_iter(cert_pem.as_bytes()).collect::<Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes())?;
    let verifier = Arc::new(OptionalPeerClientCertVerifier::new());
    let mut cfg = ServerConfig::builder_with_provider(ring_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(verifier)
        .with_single_cert(chain, key)?;
    cfg.alpn_protocols = alpn_protocols;
    Ok(cfg)
}

pub(crate) fn atomic_write(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::create_dir_all(parent)?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    tmp.write_all(bytes)?;
    tmp.as_file().sync_all()?;
    tmp.persist(path).map_err(|e| e.error)?;
    Ok(())
}

/// Atomically replaces `path` while preserving the previous file at `<path>.bak`.
pub(crate) fn atomic_write_with_backup(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::create_dir_all(parent)?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    tmp.write_all(bytes)?;
    tmp.as_file().sync_all()?;
    if path.is_file() {
        let bak = moondrop_core::config::backup_path_for(path);
        let _ = fs::copy(path, bak);
    }
    tmp.persist(path).map_err(|e| e.error)?;
    Ok(())
}

/// Merge only supplied fields, including partial `[capture]` updates. Keep unknown
/// tables and reject malformed configurations before replacing the original.
pub fn install_config(path: &Path, changes: toml::Table) -> Result<()> {
    let mut doc = if path.try_exists()? {
        fs::read_to_string(path)?
            .parse::<toml::Table>()
            .map_err(|_| anyhow::anyhow!("invalid daemon.toml"))?
    } else {
        toml::Table::try_from(DaemonConfig::default())?
    };
    for (key, value) in changes {
        match (doc.get_mut(&key), value) {
            (Some(toml::Value::Table(table)), toml::Value::Table(fields)) => table.extend(fields),
            (_, value) => {
                doc.insert(key, value);
            }
        }
    }
    let output = toml::to_string_pretty(&doc)?;
    let cfg: DaemonConfig = toml::from_str(&output).map_err(|err| {
        anyhow::anyhow!(
            "invalid daemon settings ({}), check daemon.toml",
            err.message()
        )
    })?;
    ensure!(
        cfg.transfer_port != cfg.ipc_port,
        "transfer and IPC port conflict"
    );
    validate(&cfg)?;
    atomic_write_with_backup(path, output.as_bytes())
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct PersistedState {
    pub account_id: Option<String>,
    pub username: Option<String>,
    pub device_id: Option<String>,
    pub device_name: String,
    pub device_token: Option<String>,
    pub access_token: Option<String>,
    pub refresh_token: Option<String>,
    pub mesh_config: Option<MeshConfig>,
    pub ticket_verify_public_key_b64: Option<String>,
    pub cached_devices: Vec<DeviceSummary>,
    pub paired_capture_devices: BTreeSet<String>,
    pub capture_bindings: HashMap<String, String>,
    pub binding_attempts: HashMap<String, String>,
    pub reconciling: HashMap<String, String>,
    pub remote_capture_uuids: HashMap<String, String>,
    pub active_target_device_id: Option<String>,
    #[serde(default)]
    pub min_revocation_gen: u64,
    pub policy_gen: u64,
    pub clipboard: ClipboardPolicy,
}

impl Default for PersistedState {
    fn default() -> Self {
        Self {
            account_id: None,
            username: None,
            device_id: None,
            device_name: hostname::get()
                .unwrap_or_else(|_| "MoonDrop".into())
                .to_string_lossy()
                .into_owned(),
            device_token: None,
            access_token: None,
            refresh_token: None,
            mesh_config: None,
            ticket_verify_public_key_b64: None,
            cached_devices: Vec::new(),
            paired_capture_devices: BTreeSet::new(),
            capture_bindings: HashMap::new(),
            binding_attempts: Default::default(),
            reconciling: Default::default(),
            remote_capture_uuids: HashMap::new(),
            active_target_device_id: None,
            min_revocation_gen: 0,
            policy_gen: 0,
            clipboard: Default::default(),
        }
    }
}
fn migrate_legacy_state_json(value: &mut serde_json::Value) {
    use sha2::{Digest, Sha256};

    const LEGACY_PAIRED_CAPTURE_DIGEST: [u8; 32] = [
        0xc9, 0x70, 0xf2, 0x31, 0x98, 0xe5, 0xfd, 0x08, 0xd0, 0xe3, 0x19, 0xbf, 0x1b, 0x45, 0x8b,
        0xce, 0x88, 0x01, 0x20, 0xb0, 0x26, 0x3d, 0x29, 0xf5, 0xbb, 0x1f, 0x70, 0x5d, 0xa6, 0xc9,
        0x37, 0x04,
    ];
    const LEGACY_MESH_IPV4_DIGEST: [u8; 32] = [
        0xb0, 0xeb, 0x59, 0x10, 0xca, 0xa9, 0xa4, 0xe0, 0xaf, 0xd0, 0x65, 0x32, 0x38, 0xa1, 0x45,
        0xde, 0x1e, 0x21, 0xb5, 0x4e, 0xeb, 0xfd, 0x17, 0xf3, 0xbe, 0xab, 0x29, 0x42, 0x9f, 0xa9,
        0xb8, 0x3a,
    ];
    const LEGACY_MESH_IP_DIGEST: [u8; 32] = [
        0xa7, 0x55, 0x9f, 0xd6, 0x75, 0x3a, 0xcb, 0x22, 0xd3, 0x33, 0x71, 0x8f, 0x64, 0x9e, 0x58,
        0x0f, 0xc3, 0x1a, 0xed, 0xd4, 0x37, 0xde, 0x4d, 0xcc, 0xa1, 0x39, 0xe7, 0x02, 0x16, 0x3b,
        0x75, 0x03,
    ];
    const LEGACY_CAPTURE_ONLINE_DIGEST: [u8; 32] = [
        0x30, 0xad, 0x2b, 0xe1, 0x9d, 0x66, 0xf5, 0x85, 0x43, 0xa9, 0xdb, 0x01, 0xb5, 0x37, 0x45,
        0xba, 0x2a, 0xe3, 0x28, 0x19, 0xb0, 0x19, 0xbc, 0xa4, 0x3d, 0x81, 0xf8, 0x27, 0xa3, 0xdc,
        0xe9, 0x7e,
    ];
    const LEGACY_CAPTURE_PORT_DIGEST: [u8; 32] = [
        0xed, 0x5f, 0xa9, 0x71, 0xd7, 0x30, 0x8f, 0xf3, 0x01, 0x95, 0x6b, 0x60, 0x31, 0xbe, 0xee,
        0x02, 0x6a, 0x6e, 0x14, 0x20, 0xfe, 0xc3, 0xc8, 0x04, 0xf9, 0xdf, 0xaa, 0x56, 0x4d, 0xe2,
        0xda, 0x5e,
    ];
    const LEGACY_CAPTURE_BUSY_DIGEST: [u8; 32] = [
        0x37, 0x2b, 0x8b, 0x2c, 0x23, 0xd4, 0x3c, 0x5f, 0x28, 0xb7, 0x92, 0x5a, 0xf4, 0x0f, 0xf7,
        0x30, 0x0e, 0x9b, 0xd3, 0x7f, 0xea, 0xe6, 0xf0, 0x19, 0x8b, 0x61, 0x41, 0x5b, 0x9a, 0x4f,
        0x4b, 0x1b,
    ];
    const LEGACY_RESCUE_ID_DIGEST: [u8; 32] = [
        0xf0, 0x83, 0xcf, 0x9f, 0x4b, 0xe2, 0x29, 0x58, 0x5f, 0x42, 0x13, 0x8d, 0x10, 0x8f, 0x6c,
        0x39, 0x82, 0x52, 0xe5, 0xee, 0x30, 0x10, 0x25, 0x5e, 0x84, 0x08, 0x2b, 0x2f, 0xc4, 0xb1,
        0x73, 0x04,
    ];

    let hash_key =
        |k: &str| -> [u8; 32] { Sha256::digest(k.to_ascii_lowercase().as_bytes()).into() };
    let rename_if_missing =
        |map: &mut serde_json::Map<String, serde_json::Value>, digest: [u8; 32], target: &str| {
            let found = map.keys().find(|k| hash_key(k) == digest).cloned();
            if let Some(old_key) = found {
                if let Some(val) = map.remove(&old_key) {
                    if !map.contains_key(target) {
                        map.insert(target.into(), val);
                    }
                }
            }
        };

    let Some(root) = value.as_object_mut() else {
        return;
    };
    rename_if_missing(root, LEGACY_PAIRED_CAPTURE_DIGEST, "paired_capture_devices");

    if let Some(serde_json::Value::Array(devices)) = root.get_mut("cached_devices") {
        for dev in devices.iter_mut() {
            let Some(obj) = dev.as_object_mut() else {
                continue;
            };
            rename_if_missing(obj, LEGACY_MESH_IPV4_DIGEST, "mesh_ipv4");
            rename_if_missing(obj, LEGACY_MESH_IP_DIGEST, "mesh_ip");
            rename_if_missing(obj, LEGACY_CAPTURE_ONLINE_DIGEST, "capture_online");
            rename_if_missing(obj, LEGACY_CAPTURE_PORT_DIGEST, "capture_port");
            rename_if_missing(obj, LEGACY_CAPTURE_BUSY_DIGEST, "capture_busy");
            if let Some(old_rescue) = obj
                .keys()
                .find(|k| hash_key(k) == LEGACY_RESCUE_ID_DIGEST)
                .cloned()
            {
                obj.remove(&old_rescue);
            }
        }
    }
}

fn deserialize_persisted_state(bytes: &[u8]) -> std::io::Result<PersistedState> {
    let mut val: serde_json::Value =
        serde_json::from_slice(bytes).map_err(std::io::Error::other)?;
    migrate_legacy_state_json(&mut val);
    serde_json::from_value(val).map_err(std::io::Error::other)
}

impl PersistedState {
    pub fn load(dir: &Path) -> Result<Self> {
        let path = dir.join("state.json");
        let bak = moondrop_core::config::backup_path_for(&path);
        if path.try_exists()? {
            match fs::read(&path).and_then(|bytes| deserialize_persisted_state(&bytes)) {
                Ok(state) => return Ok(state),
                Err(primary_err) => {
                    if bak.is_file() {
                        if let Ok(state) = fs::read(&bak)
                            .ok()
                            .and_then(|bytes| deserialize_persisted_state(&bytes).ok())
                            .ok_or(())
                        {
                            tracing::warn!(
                                "recovered state.json from backup after read/parse error: {primary_err}"
                            );
                            return Ok(state);
                        }
                    }
                    return Err(primary_err.into());
                }
            }
        }
        if bak.is_file() {
            if let Ok(bytes) = fs::read(&bak) {
                if let Ok(state) = deserialize_persisted_state(&bytes) {
                    tracing::warn!("recovered missing state.json from state.json.bak");
                    return Ok(state);
                }
            }
        }
        Ok(Self::default())
    }
    pub fn save(&self, dir: &Path) -> Result<()> {
        atomic_write_with_backup(&dir.join("state.json"), &serde_json::to_vec_pretty(self)?)
    }
    pub fn peer(&self, id: &str) -> Result<&DeviceSummary> {
        self.cached_devices
            .iter()
            .find(|d| d.device_id == id && self.device_id.as_deref() != Some(id))
            .context("unknown sibling device")
    }
}

// A pending file is never installed on startup. Only a successful registration
// can promote it to the crash-recoverable rotation journal.
struct PendingRotation {
    identity: Identity,
    quic: quinn::ServerConfig,
}
struct Registered(PendingRotation);
struct Activated(Identity);
struct Retired;

struct Identity {
    fingerprint: String,
    acceptor: TlsAcceptor,
    cert_pem: String,
    key_pem: String,
    terminal_proof_key: SigningKey,
}
impl Identity {
    fn load_or_generate_proof_key(dir: &Path) -> Result<SigningKey> {
        let path = dir.join("terminal_proof.key");
        if path.try_exists()? {
            let bytes = fs::read(&path)?;
            ensure!(bytes.len() == 32, "invalid device proof key");
            let raw: [u8; 32] = bytes.try_into().unwrap();
            return Ok(SigningKey::from_bytes(&raw));
        }
        let key = SigningKey::generate(&mut OsRng);
        let secret = key.to_bytes();
        #[cfg(windows)]
        {
            let cur_sid = crate::desktop_win::current_user_sid().ok();
            let sddl = match cur_sid.as_deref() {
                Some(sid) if !crate::desktop_win::is_service_sid(sid) => {
                    format!("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;{sid})")
                }
                _ => "D:P(A;;FA;;;SY)(A;;FA;;;BA)".to_owned(),
            };
            crate::desktop_win::write_private_file_with_sddl(&path, &secret, &sddl)?;
        }
        #[cfg(not(windows))]
        {
            atomic_write(&path, &secret)?;
        }
        Ok(key)
    }

    fn new(cert: GeneratedCert, terminal_proof_key: SigningKey) -> Result<Self> {
        let tls = build_peer_server_tls_config_optional_mtls(
            &cert.cert_pem,
            &cert.key_pem,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        )?;
        Ok(Self {
            fingerprint: cert.fingerprint_sha256,
            acceptor: TlsAcceptor::from(Arc::new(tls)),
            cert_pem: cert.cert_pem,
            key_pem: cert.key_pem,
            terminal_proof_key,
        })
    }
    fn load(dir: &Path) -> Result<Self> {
        let cert = dir.join("cert.pem");
        let key = dir.join("key.pem");
        let journal = dir.join("rotation.json");
        if journal.try_exists()? {
            let (leaf, private): (String, String) = serde_json::from_slice(&fs::read(&journal)?)?;
            crypto::build_peer_server_tls_config(&leaf, &private)?;
            atomic_write(&key, private.as_bytes())?;
            atomic_write(&cert, leaf.as_bytes())?;
            fs::remove_file(journal)?;
        }
        let proof_key = Self::load_or_generate_proof_key(dir)?;
        Self::new(crypto::load_or_generate_cert(cert, key)?, proof_key)
    }
}

pub type Shared = Arc<AppState>;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum LeasePhase {
    Authorize,
    Reserve,
    Configure,
    Launch,
    FirstFrameConfirmed,
    Active,
    Revoking,
    Released,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct CaptureControlLease {
    #[serde(rename = "source_device_id")]
    pub id: String,
    pub name: String,
    pub stream_summary: Option<String>,
    pub route_summary: Option<String>,
    pub target_device_id: String,
    pub capture_client_uuid: String,
    pub session_id: String,
    pub auth_generation: String,
    pub desktop_mode: moondrop_core::config::DesktopMode,
    pub expires_at: i64,
    #[serde(skip, default = "Instant::now")]
    deadline: Instant,
    pub phase: LeasePhase,
}
pub(crate) type Controller = CaptureControlLease;
impl CaptureControlLease {
    pub(crate) const LAUNCH_GRACE: Duration = Duration::from_secs(15);
    pub fn new(request: CaptureTakeoverRequest) -> Self {
        Self {
            id: request.requester_device_id,
            name: request.requester_name,
            stream_summary: request.stream_summary,
            route_summary: request.route_summary,
            capture_client_uuid: String::new(),
            target_device_id: String::new(),
            session_id: uuid::Uuid::new_v4().to_string(),
            auth_generation: uuid::Uuid::new_v4().to_string(),
            desktop_mode: Default::default(),
            expires_at: crate::now() + 15,
            deadline: Instant::now() + Self::LAUNCH_GRACE,
            phase: LeasePhase::Authorize,
        }
    }
    pub fn pending(&self) -> bool {
        self.phase != LeasePhase::Revoking
            && self.phase != LeasePhase::Released
            && self.deadline > Instant::now()
            && self.expires_at > crate::now()
    }
    pub fn advance(&mut self, to: LeasePhase) -> Result<()> {
        use LeasePhase::*;
        ensure!(
            self.pending()
                && matches!(
                    (self.phase, to),
                    (Authorize, Reserve)
                        | (Reserve, Configure)
                        | (Configure, Launch)
                        | (Launch, FirstFrameConfirmed)
                        | (FirstFrameConfirmed, Active)
                        | (Active, Active)
                ),
            "invalid lease transition"
        );
        self.phase = to;
        let ttl = if to == Launch { 45 } else { 15 };
        self.deadline = Instant::now() + Duration::from_secs(ttl);
        self.expires_at = crate::now() + ttl as i64;
        Ok(())
    }
    pub fn refresh_configure(&mut self) {
        if self.phase == LeasePhase::Configure && self.pending() {
            self.deadline = Instant::now() + Self::LAUNCH_GRACE;
            self.expires_at = crate::now() + Self::LAUNCH_GRACE.as_secs() as i64;
        }
    }
    pub fn matches(&self, source: &str, sid: &str, generation: &str) -> bool {
        self.id == source && self.session_id == sid && self.auth_generation == generation
    }
}
impl AppState {
    /// Privileged tickets (including terminal Open) share a crash-safe single-use
    /// ledger. Never evict a still-valid entry to accommodate a new grant.
    pub(crate) fn consume_control_jti(&self, jti: &str, expires: i64) -> Result<()> {
        let mut consumed = self.consumed_control.lock().unwrap();
        let now = crate::now();
        ensure!(
            !jti.is_empty() && jti.len() <= 128 && expires > now,
            "invalid control grant"
        );
        consumed.retain(|_, exp| *exp > now);
        ensure!(
            consumed.len() < 8192 && !consumed.contains_key(jti),
            "control grant replay or capacity reached"
        );
        consumed.insert(jti.to_owned(), expires);
        atomic_write(
            &self.data_dir.join("consumed-control.json"),
            &serde_json::to_vec(&*consumed)?,
        )
    }
    pub(crate) fn journal_lease(&self, lease: &Controller) -> Result<()> {
        atomic_write(
            &self.data_dir.join("capture-lease.json"),
            &serde_json::to_vec(lease)?,
        )
    }
    // Caller holds the same lock as reserve, takeover and configuration for the
    // entire close. No delayed close may cross a subsequent generation.
    pub(crate) async fn close_locked(&self, slot: &mut Option<Controller>) -> Result<()> {
        if let Some(c) = slot.as_mut() {
            c.phase = LeasePhase::Revoking;
            if let Err(e) = self.journal_lease(c) {
                tracing::warn!("lease journal: {e}");
            }
        }
        crate::capture_ctrl::close_active_session(&self.capture_config()).await?;
        if let Some(c) = slot.as_mut() {
            c.phase = LeasePhase::Released;
            let path = self.data_dir.join("capture-lease.json");
            if path.try_exists()? {
                fs::remove_file(path)?;
            }
        }
        *slot = None;
        self.transfers.observe_host(false);
        self.emit(IpcEvent::StatusUpdated);
        self.trigger_heartbeat();
        Ok(())
    }
    pub(crate) async fn revoke_controller(&self, source: Option<&str>) {
        let mut slot = self.controller.lock().await;
        if slot
            .as_ref()
            .is_some_and(|c| source.is_none_or(|s| s == c.id))
        {
            if let Err(e) = self.close_locked(&mut slot).await {
                tracing::warn!("capture close pending: {e:#}");
            }
        }
    }
    pub(crate) async fn reap_controller(&self) {
        let mut slot = self.controller.lock().await;
        if slot.as_ref().is_some_and(|c| {
            !c.pending()
                || !self.config().allow_control
                || self.snapshot().capture_bindings.get(&c.id) != Some(&c.capture_client_uuid)
        }) {
            if let Err(e) = self.close_locked(&mut slot).await {
                tracing::warn!("retrying capture close: {e:#}");
            }
        }
    }
    pub(crate) async fn watch_controller(self: Shared) {
        loop {
            tokio::select! {_=self.stop.cancelled()=>break,_=tokio::time::sleep(Duration::from_secs(1))=>self.reap_controller().await}
        }
    }
}

const AUTO_PAIR_DELAYS: [Duration; 3] = [
    Duration::from_secs(60),
    Duration::from_secs(300),
    Duration::from_secs(1800),
];

struct AutoPairBackoff {
    failures: u32,
    next_retry_at: Instant,
    cert_sha256: String,
    capture_online: bool,
}

const MAX_DROP_DEDUP_ENTRIES: usize = 512;
const DROP_DEDUP_TTL: Duration = Duration::from_secs(600);

#[derive(Default)]
struct DropDedupCache {
    entries: HashMap<(String, String), (DropAcceptedResponse, Instant)>,
    order: VecDeque<(String, String)>,
}

impl DropDedupCache {
    fn prune_expired(&mut self, now: Instant) {
        self.entries
            .retain(|_, (_, ts)| now.saturating_duration_since(*ts) < DROP_DEDUP_TTL);
        self.order.retain(|k| self.entries.contains_key(k));
    }

    fn get(&mut self, key: &(String, String), now: Instant) -> Option<DropAcceptedResponse> {
        self.prune_expired(now);
        self.entries.get(key).map(|(resp, _)| resp.clone())
    }

    fn insert(&mut self, key: (String, String), resp: DropAcceptedResponse, now: Instant) {
        self.prune_expired(now);
        if self.entries.contains_key(&key) {
            self.order.retain(|k| k != &key);
        }
        self.entries.insert(key.clone(), (resp, now));
        self.order.push_back(key);
        while self.entries.len() > MAX_DROP_DEDUP_ENTRIES {
            if let Some(oldest) = self.order.pop_front() {
                self.entries.remove(&oldest);
            } else {
                break;
            }
        }
    }
}

pub(crate) struct IpcCredentials {
    pub auth: IpcAuthFile,
    pub generation: u64,
    pub expired: CancellationToken,
}

#[derive(Default, Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClipboardPolicy {
    pub allow_clipboard_read: bool,
    pub allow_clipboard_write: bool,
}

pub struct AppState {
    consumed_control: Mutex<HashMap<String, i64>>,
    pub(crate) used_tickets: Mutex<HashMap<String, (i64, u32)>>,
    runtime: RwLock<(DaemonConfig, CoordClient)>,
    persisted: Mutex<PersistedState>,
    identity: RwLock<Identity>,
    pub bind: SocketAddr,
    pub(crate) ipc: RwLock<IpcCredentials>,
    mirror_ipc: bool,
    pub data_dir: PathBuf,
    config_path: PathBuf,
    pub transfers: TransferManager,
    pub mesh: MeshManager,
    pub terminal: TerminalManager,
    pub capture_supervisor: CaptureSupervisor,
    pub native_player: NativePlayerHost,
    #[cfg(windows)]
    pub(crate) proxy_routes: Arc<crate::proxy_bypass::ProxyRouteBypass>,
    local_public_ipv4: Mutex<Option<Ipv4Addr>>,
    pub(crate) sessions: SessionLocks,
    pub(crate) account_lock: AsyncMutex<()>,
    pub(crate) pairing: SessionLocks,
    pub(crate) capture_pairing: AsyncMutex<()>,
    queued_pairs: Mutex<BTreeSet<String>>,
    auto_pair_backoff: Mutex<HashMap<String, AutoPairBackoff>>,
    drop_dedup: Mutex<DropDedupCache>,
    pub(crate) controller: AsyncMutex<Option<Controller>>,
    quic_endpoint: Mutex<Option<(quinn::Endpoint, u16)>>,
    pub(crate) power: SleepManager,
    pub(crate) heartbeat_now: Notify,
    pub(crate) tasks: TaskTracker,
    pub(crate) stop: CancellationToken,
    events: broadcast::Sender<IpcEvent>,
}

pub(crate) fn validate(cfg: &DaemonConfig) -> Result<CoordClient> {
    ensure!(
        !cfg.target_dir.trim().is_empty() && !cfg.data_dir.trim().is_empty(),
        "missing directories"
    );
    cfg.listen_addr.parse::<SocketAddr>()?;
    for rule in &cfg.allowed_cidrs {
        rule.parse::<ipnet::IpNet>()?;
    }
    for rate in [cfg.max_upload_mbps, Some(cfg.stream_protect_mbps)]
        .into_iter()
        .flatten()
    {
        ensure!(
            rate.is_finite() && rate >= 0. && (rate * 1e6).is_finite(),
            "invalid bandwidth"
        );
    }
    if let Some(kbps) = cfg.stream.bitrate_kbps {
        ensure!((1_000..=500_000).contains(&kbps), "invalid stream bitrate");
    }
    ensure!(
        (1_000..=50_000).contains(&cfg.cloud_relay_max_bitrate_kbps),
        "invalid cloud relay bitrate"
    );
    ensure!(
        cfg.cloud_relay_max_upload_mbps.is_finite()
            && (0.1..=20.0).contains(&cfg.cloud_relay_max_upload_mbps),
        "invalid cloud relay upload rate"
    );
    ensure!(cfg.dropzone_offset_x.is_finite(), "invalid dropzone offset");
    ensure!(
        (crate::shared_drive::MIN_QUOTA_GB..=crate::shared_drive::MAX_QUOTA_GB)
            .contains(&cfg.shared_drive_quota_gb),
        "invalid shared drive quota"
    );
    if cfg.shared_drive_enabled {
        ensure!(
            !cfg.shared_drive_dir.trim().is_empty(),
            "missing shared drive directory"
        );
    }
    crate::capture_ctrl::validate_loopback_url(&cfg.capture.web_url)?;
    ensure!(
        cfg.capture.nvhttp_port != 0,
        "invalid capture control NVHTTP port"
    );
    for relay in &cfg.mesh_relays_override {
        let parsed = reqwest::Url::parse(relay.url.trim())?;
        ensure!(
            matches!(parsed.scheme(), "udp" | "tcp")
                && parsed.has_host()
                && parsed.port().is_some_and(|p| p != 0),
            "invalid mesh relay override URL"
        );
    }
    CoordClient::new(cfg)
}

impl AppState {
    #[allow(dead_code)]
    pub(crate) fn new(
        cfg: DaemonConfig,
        config_path: PathBuf,
        bind: SocketAddr,
        ipc: IpcAuthFile,
        chunk: u32,
    ) -> Result<Shared> {
        Self::new_with_mode(cfg, config_path, bind, ipc, chunk, false)
    }

    pub(crate) fn new_with_mode(
        cfg: DaemonConfig,
        config_path: PathBuf,
        bind: SocketAddr,
        ipc: IpcAuthFile,
        chunk: u32,
        live_mesh: bool,
    ) -> Result<Shared> {
        let coord = validate(&cfg)?;
        let data_dir = PathBuf::from(&cfg.data_dir);
        let identity = Identity::load(&data_dir.join("tls"))?;
        let path = data_dir.join("capture-lease.json");
        let replay_path = data_dir.join("consumed-control.json");
        let consumed_control = if replay_path.try_exists()? {
            serde_json::from_slice(&fs::read(replay_path)?)?
        } else {
            HashMap::new()
        };
        let pending = if path.try_exists()? {
            let mut c: Controller = serde_json::from_slice(&fs::read(path)?)?;
            c.phase = LeasePhase::Revoking;
            Some(c)
        } else {
            None
        };
        let persisted = PersistedState::load(&data_dir)?;
        persisted.save(&data_dir)?;
        let events = broadcast::channel(512).0;
        let capture_supervisor = CaptureSupervisor::default();
        if !live_mesh {
            capture_supervisor.set_capture_data_dir(Some(data_dir.join("capture")));
        }
        capture_supervisor.set_capture_config(Some(cfg.clone()));
        let terminal = TerminalManager::new(data_dir.clone());
        // N1-01: Hydrate persisted monotonic revocation floor on startup so restarts never
        // re-accept pre-revocation terminal tickets!
        terminal.set_min_revocation_gen(persisted.min_revocation_gen);
        Ok(Arc::new(Self {
            transfers: TransferManager::new(&cfg, chunk),
            mesh: MeshManager::new(live_mesh),
            terminal,
            capture_supervisor,
            native_player: NativePlayerHost::default(),
            #[cfg(windows)]
            proxy_routes: Default::default(),
            local_public_ipv4: Mutex::new(None),
            power: SleepManager::new(cfg.prevent_sleep)?,
            runtime: RwLock::new((cfg, coord)),
            persisted: Mutex::new(persisted),
            used_tickets: Default::default(),
            consumed_control: Mutex::new(consumed_control),
            identity: RwLock::new(identity),
            bind,
            ipc: RwLock::new(IpcCredentials {
                auth: ipc,
                generation: 0,
                expired: CancellationToken::new(),
            }),
            mirror_ipc: live_mesh,
            data_dir,
            config_path,
            account_lock: AsyncMutex::default(),
            pairing: Default::default(),
            capture_pairing: AsyncMutex::default(),
            queued_pairs: Mutex::default(),
            auto_pair_backoff: Mutex::default(),
            drop_dedup: Mutex::default(),
            controller: AsyncMutex::new(pending),
            quic_endpoint: Mutex::default(),
            heartbeat_now: Notify::new(),
            tasks: TaskTracker::new(),
            stop: CancellationToken::new(),
            events,
            sessions: SessionLocks::default(),
        }))
    }

    pub(crate) fn prior_drop(
        &self,
        peer: &DeviceSummary,
        drop_id: Option<&str>,
    ) -> Option<DropAcceptedResponse> {
        let id = drop_id?.trim();
        self.drop_dedup
            .lock()
            .unwrap()
            .get(&(peer.device_id.clone(), id.to_owned()), Instant::now())
    }

    /// Atomically deduplicates direct-drop submissions carrying a `drop_id` (`P-M26`),
    /// returning the exact prior `DropAcceptedResponse` on retry without creating duplicate transfers.
    pub(crate) fn enqueue_drop_idempotent(
        self: &Shared,
        peer: &DeviceSummary,
        paths: Vec<crate::transfer_client::DropSource>,
        drop_id: Option<&str>,
    ) -> Result<DropAcceptedResponse> {
        let Some(id) = drop_id.map(str::trim).filter(|s| !s.is_empty()) else {
            return self.transfers.enqueue_prepared(self, peer, paths);
        };
        let key = (peer.device_id.clone(), id.to_owned());
        let mut cache = self.drop_dedup.lock().unwrap();
        let now = Instant::now();
        if let Some(existing) = cache.get(&key, now) {
            return Ok(existing);
        }
        let accepted = self.transfers.enqueue_prepared(self, peer, paths)?;
        cache.insert(key, accepted.clone(), now);
        Ok(accepted)
    }

    pub async fn sync_mesh_config(&self) -> Result<()> {
        let cfg = self.config();
        let mesh = self.snapshot().mesh_config;
        match mesh {
            Some(mesh) => self.mesh.sync_config(&mesh, &cfg).await,
            None => {
                self.mesh.stop_and_zeroize().await;
                Ok(())
            }
        }
    }

    pub(crate) fn capture_config(&self) -> DaemonConfig {
        let mut cfg = self.config();
        if self.mirror_ipc {
            cfg.data_dir = crate::capture_supervisor::managed_capture_root(&cfg)
                .display()
                .to_string();
        }
        cfg
    }
    pub fn config(&self) -> DaemonConfig {
        self.runtime.read().unwrap().0.clone()
    }
    pub(crate) fn cloud_relay_allowed(&self) -> bool {
        self.runtime.read().unwrap().0.allow_cloud_relay_emergency
    }

    pub(crate) fn try_queue_auto_pair(
        &self,
        peer: &DeviceSummary,
        enabled: bool,
        now: Instant,
    ) -> bool {
        let mut queued = self.queued_pairs.lock().unwrap();
        let mut backoffs = self.auto_pair_backoff.lock().unwrap();
        if let Some(entry) = backoffs.get_mut(&peer.device_id) {
            if entry.cert_sha256 != peer.cert_sha256
                || (!entry.capture_online && peer.capture_online)
            {
                backoffs.remove(&peer.device_id);
            } else {
                entry.capture_online = peer.capture_online;
                if entry.failures >= AUTO_PAIR_DELAYS.len() as u32 || now < entry.next_retry_at {
                    return false;
                }
            }
        }
        if !enabled
            || peer.transfer_port == 0
            || peer
                .capabilities
                .as_ref()
                .is_some_and(|c| !c.can_host_capture)
            || !peer.online
            || !peer.allow_control
            || !peer.capture_online
            || queued.contains(&peer.device_id)
            || self
                .persisted
                .lock()
                .unwrap()
                .paired_capture_devices
                .contains(&peer.device_id)
        {
            return false;
        }
        backoffs
            .entry(peer.device_id.clone())
            .or_insert_with(|| AutoPairBackoff {
                failures: 0,
                next_retry_at: now,
                cert_sha256: peer.cert_sha256.clone(),
                capture_online: peer.capture_online,
            });
        queued.insert(peer.device_id.clone())
    }

    pub(crate) fn finish_auto_pair(&self, peer: &DeviceSummary, failed: bool, now: Instant) {
        let mut queued = self.queued_pairs.lock().unwrap();
        if queued.remove(&peer.device_id) && failed {
            if let Some(entry) = self
                .auto_pair_backoff
                .lock()
                .unwrap()
                .get_mut(&peer.device_id)
            {
                entry.next_retry_at = now + AUTO_PAIR_DELAYS[entry.failures as usize];
                entry.failures += 1;
            }
        }
    }

    pub(crate) fn clear_auto_pair_backoff(&self, device_id: &str) {
        self.auto_pair_backoff.lock().unwrap().remove(device_id);
    }

    pub(crate) async fn effective_busy_and_controller(
        &self,
        capture: &crate::capture_ctrl::CaptureProbe,
    ) -> (
        bool,
        Option<(String, String, Option<String>, Option<String>)>,
    ) {
        let controller = self.controller.lock().await;
        let busy = capture.busy || controller.as_ref().is_some_and(Controller::pending);
        let details = controller
            .as_ref()
            .filter(|c| c.pending())
            .map(|c| {
                (
                    c.id.clone(),
                    c.name.clone(),
                    c.stream_summary.clone(),
                    c.route_summary.clone(),
                )
            })
            .or_else(|| {
                capture.busy.then(|| {
                    capture
                        .active_client_name
                        .clone()
                        .map(|name| (String::new(), name, None, None))
                })?
            });
        (busy, details)
    }

    pub(crate) fn quic_server_config(&self) -> Result<quinn::ServerConfig> {
        let id = self.identity.read().unwrap();
        crate::quic_transport::build_server_config(&id.cert_pem, &id.key_pem)
    }

    pub(crate) fn set_quic_endpoint(&self, endpoint: quinn::Endpoint, port: u16) {
        *self.quic_endpoint.lock().unwrap() = Some((endpoint, port));
    }

    pub fn quic_port(&self) -> Option<u16> {
        self.quic_endpoint.lock().unwrap().as_ref().map(|(_, p)| *p)
    }
    pub fn coord(&self) -> CoordClient {
        self.runtime.read().unwrap().1.clone()
    }
    pub(crate) fn local_public_ipv4(&self) -> Option<Ipv4Addr> {
        *self.local_public_ipv4.lock().unwrap()
    }
    pub(crate) fn set_local_public_ipv4(&self, ip: Option<Ipv4Addr>) -> bool {
        let mut slot = self.local_public_ipv4.lock().unwrap();
        let changed = *slot != ip;
        *slot = ip;
        changed
    }
    pub(crate) fn forget_local_public_ipv4(&self) {
        *self.local_public_ipv4.lock().unwrap() = None;
    }
    pub fn ipc_auth(&self) -> IpcAuthFile {
        self.ipc.read().unwrap().auth.clone()
    }

    pub(crate) fn rotate_ipc(self: &Shared) -> Result<()> {
        let mut ipc = self.ipc.write().unwrap();
        ipc.expired.cancel();
        ipc.generation += 1;
        ipc.expired = CancellationToken::new();
        ipc.auth = crate::ipc_server::new_auth(ipc.auth.port);
        self.native_player.invalidate_pending(self);
        crate::ipc_server::publish(self, self.mirror_ipc, &ipc.auth)
    }

    pub fn snapshot(&self) -> PersistedState {
        self.persisted.lock().unwrap().clone()
    }
    pub(crate) fn update(&self, f: impl FnOnce(&mut PersistedState)) -> Result<()> {
        let mut current = self.persisted.lock().unwrap();
        let mut next = current.clone();
        f(&mut next);
        next.save(&self.data_dir)?;
        *current = next;
        Ok(())
    }
    pub fn proof_pubkey_b64(&self) -> String {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD.encode(
            self.identity
                .read()
                .unwrap()
                .terminal_proof_key
                .verifying_key()
                .as_bytes(),
        )
    }
    pub fn fingerprint(&self) -> String {
        self.identity.read().unwrap().fingerprint.clone()
    }
    pub(crate) fn peer_client_tls_identity(&self) -> (String, String) {
        let id = self.identity.read().unwrap();
        (id.cert_pem.clone(), id.key_pem.clone())
    }
    pub(crate) fn terminal_proof_signing_key(&self) -> SigningKey {
        self.identity.read().unwrap().terminal_proof_key.clone()
    }
    pub(crate) fn acceptor(&self) -> TlsAcceptor {
        self.identity.read().unwrap().acceptor.clone()
    }
    /// Monotonically advances `min_revocation_gen` on `TerminalManager` and persists it to
    /// `state.json` whenever the floor increases (`N1-01`).
    pub fn advance_revocation_gen(&self, next: u64) -> bool {
        let advanced = self.terminal.set_min_revocation_gen(next);
        self.retry_revocation_persistence();
        advanced
    }

    // Only publish a persisted snapshot after atomic write succeeds. The difference
    // from the live floor remains pending even on equal-generation arrivals.
    pub(crate) fn retry_revocation_persistence(&self) {
        let mut current = self.persisted.lock().unwrap();
        let persisted_revocation_gen = current.min_revocation_gen;
        let revocation_gen = self.terminal.min_revocation_gen();
        if persisted_revocation_gen < revocation_gen {
            let mut next = current.clone();
            next.min_revocation_gen = revocation_gen;
            match next.save(&self.data_dir) {
                Ok(()) => *current = next,
                Err(err) => tracing::warn!("pending revocation floor {revocation_gen}: {err:#}"),
            }
        }
    }

    pub fn bump_and_persist_revocation_gen(&self) -> u64 {
        let next = self.terminal.bump_revocation_gen();
        self.retry_revocation_persistence();
        next
    }

    pub(crate) fn reset_persisted_account(&self) -> Result<()> {
        let mut current = self.persisted.lock().unwrap();
        *current = PersistedState {
            device_name: current.device_name.clone(),
            ..Default::default()
        };
        let path = self.data_dir.join("state.json");
        let bak = moondrop_core::config::backup_path_for(&path);
        // Never copy the outgoing account into a new backup.
        let remove = fs::remove_file(&bak);
        if let Err(err) = atomic_write(&path, &serde_json::to_vec_pretty(&*current)?) {
            let _ = fs::remove_file(&path);
            return Err(err);
        }
        if let Err(err) = remove {
            if err.kind() != std::io::ErrorKind::NotFound {
                return Err(err.into());
            }
        }
        Ok(())
    }
    pub fn subscribe(&self) -> broadcast::Receiver<IpcEvent> {
        self.events.subscribe()
    }
    pub(crate) fn emit(&self, event: IpcEvent) {
        let _ = self.events.send(event);
    }
    pub fn trigger_heartbeat(&self) {
        self.heartbeat_now.notify_one();
    }
    pub async fn rotate_tls_identity(self: &Shared) -> Result<String> {
        // Keep a disconnected IPC caller from cancelling between registration and commit.
        let state = self.clone();
        self.tasks
            .spawn(async move { state.rotate_under_lock().await })
            .await?
    }
    async fn rotate_under_lock(self: &Shared) -> Result<String> {
        let _guard = self.account_lock.lock().await;
        let dir = self.data_dir.join("tls");
        let staged = dir.join("pending.json");
        let journal = dir.join("rotation.json");
        if staged.try_exists()? && self.snapshot().device_id.is_some() {
            self.recover_pending_registration().await?;
        }
        let identity = Identity::new(
            crypto::generate_self_signed_cert(&[])?,
            self.terminal_proof_signing_key(),
        )?;
        let pending = PendingRotation {
            quic: crate::quic_transport::build_server_config(
                &identity.cert_pem,
                &identity.key_pem,
            )?,
            identity,
        };
        atomic_write(
            &staged,
            &serde_json::to_vec(&(&pending.identity.cert_pem, &pending.identity.key_pem))?,
        )?;
        let candidate_pem = pending.identity.cert_pem.clone();
        let s = self.snapshot();
        let enrolled = s.device_id.is_some();
        let commit = async {
            if enrolled {
                let registration = self
                    .register_identity(&s, pending.identity.fingerprint.clone())
                    .await?;
                self.update(|p| {
                    p.device_token = Some(registration.device_token);
                    p.mesh_config = Some(registration.mesh_config);
                    p.ticket_verify_public_key_b64 =
                        Some(registration.ticket_verify_public_key_b64);
                    p.policy_gen = p.policy_gen.saturating_add(1);
                })?;
            }
            fs::rename(&staged, &journal)?;
            Ok::<_, anyhow::Error>(Registered(pending))
        }
        .await;
        let Registered(candidate) = match commit {
            Ok(r) => r,
            Err(e) => {
                // A response can be lost after a coordinator commit. Restore the old
                // registration if it changed, and retain a recovery marker on failure.
                if !enrolled || self.recover_pending_registration().await.is_ok() {
                    let _ = fs::remove_file(&staged);
                } else {
                    // A failed registration only needs a public certificate for subsequent reconciliation.
                    atomic_write(&staged, &serde_json::to_vec(&(candidate_pem, ""))?)?;
                }
                return Err(e);
            }
        };
        let activated = Activated(std::mem::replace(
            &mut *self.identity.write().unwrap(),
            candidate.identity,
        ));
        if let Some((ep, _)) = self.quic_endpoint.lock().unwrap().as_ref() {
            ep.set_server_config(Some(candidate.quic));
        }
        let _retired = self.retire_identity(activated, &dir)?;
        if enrolled {
            self.bump_and_persist_revocation_gen();
            if let Err(e) = self.sync_devices().await {
                tracing::warn!("post-rotation heartbeat: {e:#}");
                self.trigger_heartbeat();
            }
        }
        Ok(self.fingerprint())
    }
    fn retire_identity(&self, Activated(mut old): Activated, dir: &Path) -> Result<Retired> {
        wipe_string(&mut old.key_pem);
        let id = self.identity.read().unwrap();
        atomic_write(&dir.join("key.pem"), id.key_pem.as_bytes())?;
        atomic_write(&dir.join("cert.pem"), id.cert_pem.as_bytes())?;
        fs::remove_file(dir.join("rotation.json"))?;
        Ok(Retired)
    }
    pub(crate) async fn recover_pending_registration(&self) -> Result<()> {
        let s = self.snapshot();
        let token = s.device_token.as_deref().context("not registered")?;
        match self.coord().list_devices(token).await {
            Ok(list)
                if list.devices.iter().any(|d| {
                    Some(&d.device_id) == s.device_id.as_ref()
                        && d.cert_sha256 == self.fingerprint()
                }) =>
            {
                Ok(())
            }
            Ok(list)
                if list
                    .devices
                    .iter()
                    .any(|d| Some(&d.device_id) == s.device_id.as_ref()) =>
            {
                self.reregister().await
            }
            Ok(_) => anyhow::bail!("local registration removed"),
            Err(e)
                if e.downcast_ref::<reqwest::Error>().and_then(|e| e.status())
                    == Some(reqwest::StatusCode::UNAUTHORIZED) =>
            {
                // Only repair a live device whose fingerprint matches this staged candidate.
                let (pem, _): (String, String) =
                    serde_json::from_slice(&fs::read(self.data_dir.join("tls/pending.json"))?)?;
                let der = CertificateDer::from_pem_slice(pem.as_bytes())?;
                use sha2::Digest;
                let fp = hex::encode(sha2::Sha256::digest(der.as_ref()));
                let list = self
                    .coord()
                    .list_devices(s.access_token.as_deref().context("login required")?)
                    .await?;
                ensure!(
                    list.devices
                        .iter()
                        .any(|d| Some(&d.device_id) == s.device_id.as_ref() && d.cert_sha256 == fp),
                    "registration no longer owned"
                );
                self.reregister().await
            }
            Err(e) => Err(e),
        }
    }
    pub async fn settings(&self, cfg: DaemonConfig) -> Result<()> {
        let _guard = self.account_lock.lock().await;
        let old = self.config();
        ensure!(
            old.data_dir == cfg.data_dir
                && old.listen_addr == cfg.listen_addr
                && old.transfer_port == cfg.transfer_port
                && old.ipc_port == cfg.ipc_port,
            "change listener addresses or data directory in the config file and restart"
        );
        let coord = validate(&cfg)?;
        let tunnel_changed = old.allow_cloud_relay_emergency != cfg.allow_cloud_relay_emergency
            || old.mesh_transport_mode != cfg.mesh_transport_mode
            || old.mesh_enable_kcp_proxy != cfg.mesh_enable_kcp_proxy
            || old.mesh_enable_udp_fec != cfg.mesh_enable_udp_fec
            || old.mesh_force_bgp_relay != cfg.mesh_force_bgp_relay
            || old.mesh_relays_override != cfg.mesh_relays_override
            || old.mesh_stun_udp_override != cfg.mesh_stun_udp_override
            || old.mesh_stun_tcp_override != cfg.mesh_stun_tcp_override
            || old.mesh_stun_ipv6_override != cfg.mesh_stun_ipv6_override
            || old.bypass_proxy_tun != cfg.bypass_proxy_tun;
        let routes_changed = tunnel_changed || old.coord_urls != cfg.coord_urls;
        let encoded = toml::to_string_pretty(&cfg)?;
        let mesh = self.snapshot().mesh_config.filter(|_| tunnel_changed);
        if let Some(mesh) = &mesh {
            self.mesh.sync_config(mesh, &cfg).await?;
        }
        if let Err(err) = atomic_write_with_backup(&self.config_path, encoded.as_bytes()) {
            if let Some(mesh) = &mesh {
                let _ = self.mesh.sync_config(mesh, &old).await;
            }
            return Err(err);
        }
        self.transfers.update_limits(&cfg);
        self.power.set(cfg.prevent_sleep);
        self.capture_supervisor
            .set_capture_config(Some(cfg.clone()));
        let encoder_changed = old.stream.encoder_profile != cfg.stream.encoder_profile;
        let revoke_terminal = old.terminal.enabled != cfg.terminal.enabled
            || old.terminal.allowed_source_device_ids != cfg.terminal.allowed_source_device_ids
            || old.allow_control != cfg.allow_control;
        *self.runtime.write().unwrap() = (cfg, coord);
        if !self.config().allow_control {
            self.revoke_controller(None).await;
        }
        if revoke_terminal {
            self.terminal.policy_changed();
        }
        if routes_changed {
            self.sync_proxy_bypass().await;
        }
        if encoder_changed {
            let sync_cfg = self.capture_config();
            self.tasks.spawn(async move {
                if let Err(err) = crate::capture_ctrl::configure_encoder_profile(
                    &sync_cfg,
                    sync_cfg.stream.encoder_profile,
                )
                .await
                {
                    tracing::warn!("capture encoder update failed: {err:#}");
                }
            });
        }
        self.emit(IpcEvent::StatusUpdated);
        self.heartbeat_now.notify_one();
        Ok(())
    }
}

#[cfg(test)]
pub(crate) fn test_state_with_peer() -> Result<(tempfile::TempDir, Shared, DeviceSummary)> {
    let tmp = tempfile::tempdir()?;
    let cfg = DaemonConfig {
        data_dir: tmp.path().display().to_string(),
        prevent_sleep: false,
        ..Default::default()
    };
    let state = AppState::new(
        cfg,
        tmp.path().join("daemon.toml"),
        "127.0.0.1:0".parse()?,
        crate::ipc_server::new_auth(0),
        4096,
    )?;
    let peer = DeviceSummary {
        policy_gen: 0,
        proof_pubkey_b64: None,
        capabilities: None,
        device_id: "peer".into(),
        name: "A".into(),
        os: "Windows".into(),
        cert_sha256: "cert1".into(),
        mesh_ipv4: String::new(),
        mesh_ip: None,
        public_ipv4: None,
        ipv6_addrs: vec![],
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
        online: true,
        last_seen: 0,
    };
    Ok((tmp, state, peer))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn consumed_control_cannot_replay_after_daemon_restart() -> Result<()> {
        let (tmp, state, _) = test_state_with_peer()?;
        state.consume_control_jti("once", crate::now() + 60)?;
        let restored = AppState::new(
            state.config(),
            tmp.path().join("daemon.toml"),
            state.bind,
            crate::ipc_server::new_auth(0),
            4096,
        )?;
        assert!(restored
            .consume_control_jti("once", crate::now() + 60)
            .is_err());
        Ok(())
    }
    #[test]
    fn pure_controller_has_no_capture_or_network_candidates() -> Result<()> {
        let (_tmp, state, mut peer) = test_state_with_peer()?;
        peer.lan_addrs.push("127.0.0.1".into());
        for port in [0, 29876] {
            peer.transfer_port = port;
            peer.capabilities = Some(DeviceCapabilities::android_controller_v1());
            assert!(!state.try_queue_auto_pair(&peer, true, Instant::now()));
            assert!(crate::transfer_client::candidates(
                &peer,
                moondrop_core::config::RoutePolicy::LanOnly
            )
            .is_empty());
        }
        Ok(())
    }
    #[tokio::test]
    async fn pairing_target_locks_are_independent() -> Result<()> {
        let (_tmp, state, _) = test_state_with_peer()?;
        let lock = state.pairing.target("slow").lock_owned().await;
        assert!(state.pairing.target("slow").try_lock_owned().is_err());
        assert!(state.pairing.target("other").try_lock_owned().is_ok());
        drop(lock);
        assert!(state.pairing.target("slow").try_lock_owned().is_ok());
        Ok(())
    }
    #[tokio::test]
    async fn lease_expiry_persists_failed_disconnect_and_fences_generations() -> Result<()> {
        use LeasePhase::*;
        let (tmp, state, _) = test_state_with_peer()?;
        let req = CaptureTakeoverRequest {
            requester_device_id: "peer".into(),
            requester_name: "pc".into(),
            stream_summary: None,
            route_summary: None,
        };
        let stale = Controller::new(req.clone());
        let mut lease = Controller::new(req);
        assert!(!lease.matches("peer", &stale.session_id, &stale.auth_generation));
        assert!(lease.advance(Active).is_err());
        for step in [
            Reserve,
            Configure,
            Launch,
            FirstFrameConfirmed,
            Active,
            Active,
        ] {
            lease.advance(step)?;
        }
        lease.expires_at = crate::now() - 1;
        assert!(lease.advance(Active).is_err());
        let mut cfg = state.config();
        cfg.capture.web_url = "http://127.0.0.1:1".into();
        state.settings(cfg.clone()).await?;
        *state.controller.lock().await = Some(lease);
        state.reap_controller().await;
        let file = tmp.path().join("capture-lease.json");
        let pending: Controller = serde_json::from_slice(&fs::read(file)?)?;
        assert_eq!(pending.phase, Revoking);
        let restored = AppState::new(
            cfg,
            tmp.path().join("daemon.toml"),
            state.bind,
            crate::ipc_server::new_auth(0),
            4096,
        )?;
        assert_eq!(
            restored
                .controller
                .lock()
                .await
                .as_ref()
                .unwrap()
                .auth_generation,
            pending.auth_generation
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let mut cfg = restored.config();
        cfg.capture.web_url = format!("http://{}", listener.local_addr()?);
        let server = tokio::spawn(async move {
            let router = axum::Router::new().route(
                "/api/apps/close",
                axum::routing::post(|| async { axum::Json(serde_json::json!({"status":true})) }),
            );
            axum::serve(listener, router).await.unwrap();
        });
        restored.settings(cfg).await?;
        restored.reap_controller().await;
        assert!(restored.controller.lock().await.is_none());
        assert!(!tmp.path().join("capture-lease.json").exists());
        server.abort();
        Ok(())
    }
    #[test]
    fn stream_bitrate_limits_are_inclusive() {
        let mut cfg = DaemonConfig::default();
        for kbps in [None, Some(1_000), Some(500_000)] {
            cfg.stream.bitrate_kbps = kbps;
            assert!(validate(&cfg).is_ok());
        }
        for kbps in [0, 999, 500_001, u32::MAX] {
            cfg.stream.bitrate_kbps = Some(kbps);
            assert!(validate(&cfg).is_err());
        }
    }

    #[test]
    fn cloud_relay_bounds_are_inclusive_and_finite() {
        let mut cfg = DaemonConfig::default();
        for kbps in [999, 1_000, 15_000, 50_000, 50_001] {
            cfg.cloud_relay_max_bitrate_kbps = kbps;
            assert_eq!(
                validate(&cfg).is_ok(),
                matches!(kbps, 1_000 | 15_000 | 50_000)
            );
        }
        cfg.cloud_relay_max_bitrate_kbps = 3_000;
        for rate in [0.09, 0.1, 20.0, 20.01, f64::NAN, f64::INFINITY] {
            cfg.cloud_relay_max_upload_mbps = rate;
            assert_eq!(validate(&cfg).is_ok(), rate == 0.1 || rate == 20.0);
        }
    }

    #[test]
    fn local_public_ipv4_is_memory_only_and_reports_changes() -> Result<()> {
        let (tmp, state, _) = test_state_with_peer()?;
        assert_eq!(state.local_public_ipv4(), None);
        let ip: Ipv4Addr = "110.191.95.118".parse().unwrap();
        assert!(state.set_local_public_ipv4(Some(ip)));
        assert!(!state.set_local_public_ipv4(Some(ip)));
        assert_eq!(state.local_public_ipv4(), Some(ip));
        state.snapshot().save(tmp.path())?;
        assert!(!fs::read_to_string(tmp.path().join("state.json"))?.contains("110.191.95.118"));
        assert!(state.set_local_public_ipv4(Some("110.191.95.119".parse().unwrap())));
        assert_eq!(
            state.local_public_ipv4(),
            Some("110.191.95.119".parse().unwrap())
        );
        assert!(state.set_local_public_ipv4(None));
        assert_eq!(state.local_public_ipv4(), None);
        state.set_local_public_ipv4(Some(ip));
        state.forget_local_public_ipv4();
        assert_eq!(state.local_public_ipv4(), None);
        Ok(())
    }

    #[tokio::test]
    async fn policy_changes_update_in_process_mesh_without_disk_secrets() -> Result<()> {
        let (_tmp, state, _) = test_state_with_peer()?;
        let relay = |url: &str| moondrop_core::config::RelayNodeConfig {
            url: url.into(),
            ..Default::default()
        };
        state.update(|p| {
            p.mesh_config = Some(MeshConfig {
                network_name: "test".into(),
                network_secret: "secret".into(),
                assigned_ipv4: Some("10.126.1.2/24".into()),
                relays: vec![
                    relay("udp://test.invalid:11010"),
                    relay("tcp://test.invalid:11010"),
                ],
                stun_udp: vec!["stun-coord.example.com:3478".into()],
                stun_tcp: vec![],
                stun_ipv6: vec![],
                account_shared_secret: String::new(),
            })
        })?;
        let mut cfg = state.config();
        cfg.bypass_proxy_tun = false;
        state.settings(cfg.clone()).await?;
        let summary = state.mesh.desired_summary().expect("mesh summary synced");
        assert_eq!(summary.network_name, "test");
        assert!(summary.allow_cloud_relay_emergency);
        assert_eq!(summary.relays.len(), 2);
        assert_eq!(summary.stun_udp, vec!["stun-coord.example.com:3478"]);

        cfg.mesh_stun_udp_override = vec!["stun-local.example.com:3478".into()];
        state.settings(cfg.clone()).await?;
        assert_eq!(
            state.mesh.desired_summary().unwrap().stun_udp,
            vec!["stun-local.example.com:3478"]
        );

        cfg.allow_cloud_relay_emergency = false;
        state.settings(cfg.clone()).await?;
        assert!(
            !state
                .mesh
                .desired_summary()
                .unwrap()
                .allow_cloud_relay_emergency
        );

        cfg.mesh_relays_override = vec![relay("tcp://override.invalid:42")];
        state.settings(cfg.clone()).await?;
        assert_eq!(
            state.mesh.desired_summary().unwrap().relays,
            vec![(0, "tcp://override.invalid:42".into())]
        );

        cfg.allow_cloud_relay_emergency = true;
        state.settings(cfg).await?;
        assert!(
            state
                .mesh
                .desired_summary()
                .unwrap()
                .allow_cloud_relay_emergency
        );
        Ok(())
    }

    #[test]
    fn auto_pair_backs_off_per_peer_and_stops_after_three_failures() -> Result<()> {
        let (_tmp, state, peer) = test_state_with_peer()?;
        let mut other = peer.clone();
        other.device_id = "other".into();
        let mut now = Instant::now();
        for (index, seconds) in [60, 300, 1800].into_iter().enumerate() {
            assert!(state.try_queue_auto_pair(&peer, true, now));
            state.finish_auto_pair(&peer, true, now);
            assert!(!state.try_queue_auto_pair(&peer, true, now));
            assert!(state.try_queue_auto_pair(&other, true, now));
            state.finish_auto_pair(&other, false, now);
            now += Duration::from_secs(seconds);
            assert!(!state.try_queue_auto_pair(&peer, true, now - Duration::from_millis(1)));
            let backoffs = state.auto_pair_backoff.lock().unwrap();
            let entry = &backoffs[&peer.device_id];
            assert_eq!(entry.failures, index as u32 + 1);
            assert_eq!(entry.next_retry_at, now);
        }
        assert!(!state.try_queue_auto_pair(&peer, true, now));
        assert!(!state.try_queue_auto_pair(&peer, true, now + Duration::from_secs(86_400)));
        Ok(())
    }

    #[test]
    fn auto_pair_resets_on_cert_change_capture_recovery_or_explicit_clear() -> Result<()> {
        let (_tmp, state, mut peer) = test_state_with_peer()?;
        let exhaust_retries = |peer: &DeviceSummary, mut now: Instant| {
            for delay in [60, 300, 1800] {
                assert!(state.try_queue_auto_pair(peer, true, now));
                state.finish_auto_pair(peer, true, now);
                now += Duration::from_secs(delay);
            }
            assert!(!state.try_queue_auto_pair(peer, true, now));
            now
        };
        let now = exhaust_retries(&peer, Instant::now());
        peer.cert_sha256 = "cert2".into();
        let now = exhaust_retries(&peer, now);
        peer.capture_online = false;
        assert!(!state.try_queue_auto_pair(&peer, true, now));
        peer.capture_online = true;
        let now = exhaust_retries(&peer, now);
        state.clear_auto_pair_backoff(&peer.device_id);
        assert!(state.try_queue_auto_pair(&peer, true, now));
        Ok(())
    }

    #[test]
    fn reset_during_pairing_ignores_stale_failure_without_queueing_twice() -> Result<()> {
        let (_tmp, state, peer) = test_state_with_peer()?;
        let now = Instant::now();
        assert!(state.try_queue_auto_pair(&peer, true, now));
        state.clear_auto_pair_backoff(&peer.device_id);
        assert!(!state.try_queue_auto_pair(&peer, true, now));
        state.finish_auto_pair(&peer, true, now);
        assert!(state.try_queue_auto_pair(&peer, true, now));
        Ok(())
    }

    #[test]
    fn persisted_state_recovers_from_backup_when_primary_is_corrupted() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let original = PersistedState {
            device_name: "SavedHost".into(),
            device_id: Some("dev-123".into()),
            ..Default::default()
        };
        original.save(dir.path())?;
        let mut updated = original.clone();
        updated.device_name = "UpdatedHost".into();
        updated.save(dir.path())?;
        let state_path = dir.path().join("state.json");
        assert!(moondrop_core::config::backup_path_for(&state_path).is_file());
        fs::write(&state_path, b"{truncated")?;
        let recovered = PersistedState::load(dir.path())?;
        assert_eq!(recovered.device_name, "SavedHost");
        assert_eq!(recovered.device_id.as_deref(), Some("dev-123"));
        Ok(())
    }

    #[test]
    fn equal_generation_retries_failed_state_write() -> Result<()> {
        let (tmp, state, _) = test_state_with_peer()?;
        let path = tmp.path().join("state.json");
        fs::remove_file(&path)?;
        fs::create_dir(&path)?;
        assert!(state.advance_revocation_gen(37));
        assert_eq!(state.terminal.min_revocation_gen(), 37);
        assert_eq!(state.snapshot().min_revocation_gen, 0);
        fs::remove_dir(&path)?;
        assert!(!state.advance_revocation_gen(37));
        assert_eq!(PersistedState::load(tmp.path())?.min_revocation_gen, 37);
        Ok(())
    }

    #[tokio::test]
    async fn logout_invalidates_backup_and_ipc_generation() -> Result<()> {
        let (tmp, state, _) = test_state_with_peer()?;
        state.update(|p| p.access_token = Some("previous".into()))?;
        state.update(|p| p.refresh_token = Some("secret".into()))?;
        let path = tmp.path().join("state.json");
        let bak = moondrop_core::config::backup_path_for(&path);
        assert!(bak.exists());
        let old = state.ipc_auth();
        let expired = state.ipc.read().unwrap().expired.clone();
        state.logout().await?;
        assert!(expired.is_cancelled());
        let new: IpcAuthFile = serde_json::from_slice(&fs::read(tmp.path().join("ipc.json"))?)?;
        assert_ne!(new.token, old.token);
        assert_eq!(new.token, state.ipc_auth().token);
        assert!(!bak.exists());
        fs::remove_file(path)?;
        assert!(PersistedState::load(tmp.path())?.access_token.is_none());
        Ok(())
    }

    #[test]
    fn loads_legacy_v2_state_json_seamlessly() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let legacy_mesh = String::from_utf8(vec![0x65, 0x61, 0x73, 0x79, 0x74, 0x69, 0x65, 0x72])?;
        let legacy_cap = String::from_utf8(vec![0x61, 0x70, 0x6f, 0x6c, 0x6c, 0x6f])?;
        let legacy_rescue =
            String::from_utf8(vec![0x72, 0x75, 0x73, 0x74, 0x64, 0x65, 0x73, 0x6b])?;
        let legacy_json = serde_json::json!({
            "account_id": "acc-1",
            "username": "alice",
            "device_id": "dev-self",
            "device_name": "HostA",
            "device_token": "tok-1",
            format!("paired_{legacy_cap}_devices"): ["dev-peer"],
            "cached_devices": [{
                "device_id": "dev-peer",
                "name": "PeerB",
                "os": "windows",
                "cert_sha256": "aa",
                format!("{legacy_mesh}_ipv4"): "10.126.126.2",
                format!("{legacy_mesh}_ip"): "10.126.126.2",
                "ipv6_addrs": [],
                "lan_addrs": ["192.168.1.2"],
                "mac_addrs": [],
                "transfer_port": 29876,
                "session_state": "Active",
                format!("{legacy_cap}_online"): true,
                format!("{legacy_cap}_port"): 47989,
                format!("{legacy_cap}_busy"): false,
                "active_controller_device_id": null,
                "active_controller_name": null,
                format!("{legacy_rescue}_id"): "999999",
                "allow_control": true,
                "allow_file_drop": true,
                "wol_enabled": false,
                "online": true,
                "last_seen": 12345
            }]
        });
        fs::write(
            dir.path().join("state.json"),
            serde_json::to_vec_pretty(&legacy_json)?,
        )?;
        let loaded = PersistedState::load(dir.path())?;
        assert_eq!(loaded.account_id.as_deref(), Some("acc-1"));
        assert!(loaded.paired_capture_devices.contains("dev-peer"));
        assert_eq!(loaded.cached_devices.len(), 1);
        let peer = &loaded.cached_devices[0];
        assert_eq!(peer.mesh_ipv4, "10.126.126.2");
        assert_eq!(peer.mesh_ip.as_deref(), Some("10.126.126.2"));
        assert!(peer.capture_online);
        assert_eq!(peer.capture_port, 47989);
        Ok(())
    }
}
