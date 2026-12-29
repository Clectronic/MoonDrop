//! Pinned HTTP/HTTPS NVHTTP client for MoonDrop 3.0 pairing, `/serverinfo`, `/applist`,
//! `/launch`, `/resume`, and `/cancel`.
//!
//! Security guarantees:
//! - Strictly targets a single authorized host & port (zero proxies, zero HTTP redirects).
//! - Mandatory non-empty `expected_server_id` verification on first pair and re-pair (P-H01).
//! - Structured IP+port parsing & single canonical `rtspenc://` URL reconstruction (P-H02).
//! - Enforces mTLS client cert/key on HTTPS with either exact self-signed leaf certificate pinning
//!   (`unverifiedCertPem`) or OS CA + hostname validation.
//! - Rejects plaintext `rtsp://`, host/port mismatched `sessionUrl0`, truncated HTTP framing,
//!   oversized XML (>1 MiB), path traversal / CRLF injection, and zeroizes all sensitive copies.

use crate::ffi::{
    ClientKeyPair, LI_PS_INCORRECT_PIN, LI_PS_SERVER_ID_MISMATCH, NativePairingContext, PairingPin,
    PairingStep, ServerIdentityTrust, compute_server_identity_from_cert, core_query,
};
use openssl::{
    hash::MessageDigest,
    pkey::{PKey, Private},
    rand::rand_bytes,
    rsa::Padding,
    sign::Signer,
    ssl::{SslConnector, SslMethod, SslVerifyMode},
    x509::X509,
};
use quick_xml::{Reader, events::Event};
use std::{
    fmt,
    io::{Read, Write},
    net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs},
    os::windows::io::{AsRawSocket, FromRawSocket},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    time::{Duration, Instant},
};
use windows::Win32::{
    Foundation::LocalFree,
    Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
    },
};
use zeroize::{Zeroize, Zeroizing};

/// Maximum permitted XML response body size (1 MiB).
pub const MAX_XML_BODY_BYTES: usize = 1024 * 1024;
/// Maximum HTTP header block size (32 KiB).
pub const MAX_HTTP_HEADER_BYTES: usize = 32 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NvHttpError {
    InvalidPath(String),
    RedirectRejected {
        status: u16,
        location: Option<String>,
    },
    HttpStatus {
        status: u16,
        path: String,
    },
    XmlTooLarge(usize),
    InvalidXml(String),
    TlsPinMismatch,
    TlsError(String),
    Io(String),
    PairingFailed(i32),
    IncorrectPin,
    ServerIdMismatch,
    PlaintextSessionRejected(String),
    SessionUrlMismatch {
        expected: String,
        actual: String,
    },
    BusyOrRejected(String),
    Dpapi(String),
}

impl fmt::Display for NvHttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for NvHttpError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PairOutcomeError {
    Canceled { needs_reconcile: bool },
    TimedOut { needs_reconcile: bool },
    Failed(NvHttpError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairRecovery {
    NoRemoteChange,
    Reconciling,
}

impl PairOutcomeError {
    /// Reconciling requires checking this attempt's host and client identity
    /// before issuing another PIN. Never auto-replay a possibly committed request.
    pub fn recovery(&self) -> Option<PairRecovery> {
        match self {
            Self::Canceled { needs_reconcile } | Self::TimedOut { needs_reconcile } => {
                Some(if *needs_reconcile {
                    PairRecovery::Reconciling
                } else {
                    PairRecovery::NoRemoteChange
                })
            }
            Self::Failed(_) => None,
        }
    }
}
impl fmt::Display for PairOutcomeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for PairOutcomeError {}

unsafe extern "C" {
    fn md_pair_transfer(sock: usize, event: usize, bytes: *mut u8, len: i32, writing: i32) -> i32;
    fn md_pair_io_begin() -> usize;
    fn md_pair_io_end(event: usize);
    fn md_pair_connect(host: *const u16, port: u16, event: usize) -> usize;
}

#[derive(Default)]
struct PairIo {
    event: usize,
    socket: Option<TcpStream>,
}

#[derive(Default)]
struct PairState {
    claimed: AtomicBool,
    canceled: AtomicBool,
    timed_out: AtomicBool,
    sent: AtomicBool,
    io: Mutex<PairIo>,
}

/// One attempt per handle. Clones may cancel from any thread without holding
/// the pairing worker's locks while it waits for network data.
#[derive(Default, Clone)]
pub struct PairCancelHandle(Arc<PairState>);

impl PairCancelHandle {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn cancel(&self) {
        self.0.canceled.store(true, Ordering::Release);
        self.abort_io();
    }
    pub fn is_canceled(&self) -> bool {
        self.0.canceled.load(Ordering::Acquire)
    }

    fn abort_io(&self) {
        let io = self.0.io.lock().unwrap();
        if io.event != 0 {
            // The event lives under the same mutex until the attempt drops.
            let _ = unsafe {
                windows::Win32::System::Threading::SetEvent(windows::Win32::Foundation::HANDLE(
                    io.event as _,
                ))
            };
        }
        if let Some(socket) = &io.socket {
            let _ = socket.shutdown(std::net::Shutdown::Both);
        }
    }

    fn stopped(&self, deadline: Instant) -> Option<PairOutcomeError> {
        let needs_reconcile = self.0.sent.load(Ordering::Acquire);
        if self.is_canceled() {
            Some(PairOutcomeError::Canceled { needs_reconcile })
        } else if self.0.timed_out.load(Ordering::Acquire) || Instant::now() >= deadline {
            Some(PairOutcomeError::TimedOut { needs_reconcile })
        } else {
            None
        }
    }
}

/// Owned connection borrowing its cancellation event for the duration of one
/// exchange. TLS uses this same interruptible transport, including the handshake.
pub struct PairingSocket<'a> {
    tcp: TcpStream,
    run: Option<&'a PairRun<'a>>,
}

impl fmt::Debug for PairingSocket<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PairingSocket")
    }
}

impl PairingSocket<'_> {
    // SAFETY: the caller must supply a live buffer, writable for reads.
    unsafe fn transfer(
        &self,
        run: &PairRun<'_>,
        ptr: *mut u8,
        len: usize,
        writing: bool,
    ) -> std::io::Result<usize> {
        if len == 0 {
            return Ok(0);
        }
        let event = run.cancel.0.io.lock().unwrap().event;
        let n = unsafe {
            md_pair_transfer(
                self.tcp.as_raw_socket() as usize,
                event,
                ptr,
                len.min(i32::MAX as usize) as i32,
                writing.into(),
            )
        };
        usize::try_from(n).map_err(|_| std::io::Error::other("pair socket interrupted or closed"))
    }
}
impl Read for PairingSocket<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self.run {
            Some(run) => unsafe { self.transfer(run, buf.as_mut_ptr(), buf.len(), false) },
            None => self.tcp.read(buf),
        }
    }
}
impl Write for PairingSocket<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self.run {
            Some(run) => unsafe { self.transfer(run, buf.as_ptr().cast_mut(), buf.len(), true) },
            None => self.tcp.write(buf),
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.tcp.flush()
    }
}

struct PairRun<'a> {
    cancel: &'a PairCancelHandle,
    deadline: Instant,
}

impl Drop for PairRun<'_> {
    fn drop(&mut self) {
        let mut io = self.cancel.0.io.lock().unwrap();
        io.socket = None;
        if io.event != 0 {
            unsafe { md_pair_io_end(std::mem::take(&mut io.event)) };
        }
    }
}

impl PairRun<'_> {
    fn execute<T>(
        cancel: &PairCancelHandle,
        deadline: Instant,
        run: impl FnOnce(&PairRun<'_>) -> Result<T, NvHttpError>,
    ) -> Result<T, PairOutcomeError> {
        if cancel.0.claimed.swap(true, Ordering::AcqRel) {
            return Err(PairOutcomeError::Failed(NvHttpError::BusyOrRejected(
                "pair handle already used".into(),
            )));
        }
        if let Some(error) = cancel.stopped(deadline) {
            return Err(error);
        }
        let attempt = PairRun { cancel, deadline };
        let event = unsafe { md_pair_io_begin() };
        if event == 0 {
            return Err(PairOutcomeError::Failed(NvHttpError::Io(
                "pair I/O initialization".into(),
            )));
        }
        cancel.0.io.lock().unwrap().event = event;
        let result = attempt.check().and_then(|()| run(&attempt));
        if let Some(error) = cancel.stopped(deadline) {
            return Err(error);
        }
        result.map_err(PairOutcomeError::Failed)
    }

    fn check(&self) -> Result<(), NvHttpError> {
        if self.cancel.stopped(self.deadline).is_some() {
            return Err(NvHttpError::Io("pair interrupted".into()));
        }
        Ok(())
    }

    // The watchdog owns no protocol state. Disconnecting the sender on every exit
    // (including unwind) wakes it, and scope joins it before the next exchange.
    fn exchange<T>(
        &self,
        timeout: Duration,
        work: impl FnOnce() -> Result<T, NvHttpError>,
    ) -> Result<T, NvHttpError> {
        self.check()?;
        let end = Instant::now()
            .checked_add(timeout)
            .unwrap_or(self.deadline)
            .min(self.deadline);
        let result = std::thread::scope(|scope| {
            let (done, stop) = mpsc::channel::<()>();
            let timer = std::thread::Builder::new()
                .name("pair-deadline".into())
                .spawn_scoped(scope, move || {
                    if matches!(
                        stop.recv_timeout(end.saturating_duration_since(Instant::now())),
                        Err(mpsc::RecvTimeoutError::Timeout)
                    ) {
                        self.cancel.0.timed_out.store(true, Ordering::Release);
                        self.cancel.abort_io();
                    }
                })
                .map_err(|e| NvHttpError::Io(e.to_string()))?;
            let result = work();
            drop(done);
            timer.join().expect("pair timer");
            result
        });
        self.cancel.0.io.lock().unwrap().socket = None;
        if Instant::now() >= end {
            self.cancel.0.timed_out.store(true, Ordering::Release);
        }
        self.check()?;
        result
    }

    fn connect(&self, host: &str, port: u16) -> Result<TcpStream, NvHttpError> {
        if host.contains(['\0', '\r', '\n']) {
            return Err(NvHttpError::Io("invalid host".into()));
        }
        let host: Vec<_> = host
            .trim_matches(['[', ']'])
            .encode_utf16()
            .chain([0])
            .collect();
        let event = self.cancel.0.io.lock().unwrap().event;
        self.check()?;
        let socket = unsafe { md_pair_connect(host.as_ptr(), port, event) };
        if socket == usize::MAX {
            return Err(NvHttpError::Io("pair connection failed".into()));
        }
        // SAFETY: successful connect transfers the sole owned Winsock handle.
        let tcp = unsafe { TcpStream::from_raw_socket(socket as _) };
        let duplicate = tcp
            .try_clone()
            .map_err(|e| NvHttpError::Io(e.to_string()))?;
        let mut io = self.cancel.0.io.lock().unwrap();
        self.check()?;
        io.socket = Some(duplicate);
        Ok(tcp)
    }
}

/// Fresh per-launch random AES-128 remote input / RTSP encryption keys.
#[derive(Clone)]
pub struct SessionKeys {
    pub rikey: [u8; 16],
    pub rikeyid: u32,
}

impl Zeroize for SessionKeys {
    fn zeroize(&mut self) {
        self.rikey.zeroize();
        self.rikeyid.zeroize();
    }
}

impl Drop for SessionKeys {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl SessionKeys {
    pub fn generate_random() -> Result<Self, NvHttpError> {
        let mut rikey = [0u8; 16];
        let mut id_bytes = [0u8; 4];
        rand_bytes(&mut rikey).map_err(|e| NvHttpError::TlsError(e.to_string()))?;
        rand_bytes(&mut id_bytes).map_err(|e| NvHttpError::TlsError(e.to_string()))?;
        let rikeyid = u32::from_be_bytes(id_bytes);
        Ok(Self { rikey, rikeyid })
    }

    pub fn from_parts(rikey: [u8; 16], rikeyid: u32) -> Self {
        Self { rikey, rikeyid }
    }

    /// Hex-encoded uppercase 16-byte `rikey` for NVHTTP `/launch` & `/resume`.
    pub fn rikey_hex(&self) -> Zeroizing<String> {
        let mut out = String::with_capacity(32);
        for b in self.rikey {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "{b:02X}");
        }
        Zeroizing::new(out)
    }

    /// 16-byte IV with big-endian `rikeyid` in bytes `0..4` and zeros in `4..16`.
    pub fn aes_iv(&self) -> [u8; 16] {
        let mut iv = [0u8; 16];
        iv[..4].copy_from_slice(&self.rikeyid.to_be_bytes());
        iv
    }
}

impl fmt::Debug for SessionKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionKeys")
            .field("rikey", &"<redacted>")
            .field("rikeyid", &self.rikeyid)
            .finish()
    }
}

/// Pairing signs the raw protocol secret exactly once. TLS CertificateVerify is
/// negotiated independently by the TLS provider. Bind one signer to one identity.
pub trait ExternalPairingSigner: Send + Sync {
    /// Cheap, nonblocking validity check before certificate and signature operations.
    fn is_active(&self) -> bool {
        true
    }
    fn certificate_pem(&self) -> &str;
    fn sign_sha256_pkcs1v15(&self, data: &[u8]) -> Result<Vec<u8>, NvHttpError>;
}

pub struct PemPairingSigner {
    certificate: String,
    key: PKey<Private>,
}

impl PemPairingSigner {
    pub fn new(certificate: &str, key_pem: &str) -> Result<Self, NvHttpError> {
        let public = pairing_public_key(certificate)?;
        let key = PKey::private_key_from_pem(key_pem.as_bytes()).map_err(crypto_error)?;
        if !key.public_eq(&public) {
            return Err(NvHttpError::TlsError("pairing key mismatch".into()));
        }
        Ok(Self {
            certificate: certificate.to_owned(),
            key,
        })
    }
}

fn crypto_error(err: openssl::error::ErrorStack) -> NvHttpError {
    NvHttpError::TlsError(err.to_string())
}

pub(crate) fn pairing_public_key(pem: &str) -> Result<PKey<openssl::pkey::Public>, NvHttpError> {
    let key = X509::from_pem(pem.as_bytes())
        .and_then(|x| x.public_key())
        .map_err(crypto_error)?;
    if key.id() != openssl::pkey::Id::RSA || key.bits() != 2048 {
        return Err(NvHttpError::TlsError("pairing requires RSA-2048".into()));
    }
    Ok(key)
}

impl ExternalPairingSigner for PemPairingSigner {
    fn certificate_pem(&self) -> &str {
        &self.certificate
    }
    fn sign_sha256_pkcs1v15(&self, data: &[u8]) -> Result<Vec<u8>, NvHttpError> {
        let mut signer = Signer::new(MessageDigest::sha256(), &self.key).map_err(crypto_error)?;
        signer
            .set_rsa_padding(Padding::PKCS1)
            .map_err(crypto_error)?;
        signer.sign_oneshot_to_vec(data).map_err(crypto_error)
    }
}

struct CheckedSigner {
    inner: Arc<dyn ExternalPairingSigner>,
    cancel: PairCancelHandle,
    deadline: Instant,
}

impl ExternalPairingSigner for CheckedSigner {
    fn is_active(&self) -> bool {
        self.cancel.stopped(self.deadline).is_none() && self.inner.is_active()
    }
    fn certificate_pem(&self) -> &str {
        self.inner.certificate_pem()
    }
    fn sign_sha256_pkcs1v15(&self, data: &[u8]) -> Result<Vec<u8>, NvHttpError> {
        if self.cancel.stopped(self.deadline).is_some() {
            return Err(NvHttpError::Io("pair interrupted".into()));
        }
        let signature = self.inner.sign_sha256_pkcs1v15(data)?;
        if self.cancel.stopped(self.deadline).is_some() {
            return Err(NvHttpError::Io("pair interrupted".into()));
        }
        Ok(signature)
    }
}

/// Platform mTLS uses the same client identity on the supplied socket. Implementations
/// must authenticate the chain and hostname when no pin is supplied. A pinned leaf
/// is compared again in Rust before writing any HTTP bytes.
pub trait PairingTlsProvider {
    fn connect<'a>(
        &self,
        tcp: PairingSocket<'a>,
        host: &str,
        client_cert_pem: &str,
        pin_der: Option<&[u8]>,
        deadline: Instant,
    ) -> Result<Box<dyn PairingTlsStream + 'a>, NvHttpError>;
}
pub trait PairingTlsStream: Read + Write {
    fn peer_certificate_der(&self) -> Result<Vec<u8>, NvHttpError>;
}

impl PairingTlsStream for openssl::ssl::SslStream<PairingSocket<'_>> {
    fn peer_certificate_der(&self) -> Result<Vec<u8>, NvHttpError> {
        self.ssl()
            .peer_certificate()
            .ok_or(NvHttpError::TlsPinMismatch)?
            .to_der()
            .map_err(crypto_error)
    }
}

#[derive(Debug)]
pub struct PairedServer {
    pub server_id: String,
    pub server_trust: ServerIdentityTrust,
    pub server_cert_pem: Option<String>,
}

enum PairTransport<'a> {
    Pem(&'a ClientIdentity),
    External {
        tls: &'a dyn PairingTlsProvider,
        certificate: &'a str,
    },
}

/// Client mTLS identity (certificate + private key PEM) persisted only after `LI_PS_OK`.
#[derive(Clone)]
pub struct ClientIdentity {
    pub cert_pem: String,
    pub key_pem: String,
    pub unique_id: String,
}

impl Zeroize for ClientIdentity {
    fn zeroize(&mut self) {
        self.cert_pem.zeroize();
        self.key_pem.zeroize();
        self.unique_id.zeroize();
    }
}

impl Drop for ClientIdentity {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for ClientIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientIdentity")
            .field("unique_id", &self.unique_id)
            .field("cert_len", &self.cert_pem.len())
            .field("key_pem", &"<redacted>")
            .finish()
    }
}

/// Paired host identity returned ONLY when `LiNextPairingStep` completes with `LI_PS_OK`.
#[derive(Clone)]
pub struct PairedIdentity {
    pub client: ClientIdentity,
    pub server_id: String,
    pub server_trust: ServerIdentityTrust,
    pub server_cert_pem: Option<String>,
}

impl fmt::Debug for PairedIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PairedIdentity")
            .field("client", &self.client)
            .field("server_id", &self.server_id)
            .field("server_trust", &self.server_trust)
            .field("has_server_cert", &self.server_cert_pem.is_some())
            .finish()
    }
}

/// Parsed `/serverinfo` XML payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerInfo {
    pub hdr_display_active: Option<bool>,
    pub status_code: u16,
    pub unique_id: String,
    pub app_version: String,
    pub gfe_version: String,
    pub https_port: u16,
    pub pair_status: bool,
    pub server_codec_mode_support: u32,
    pub current_game: u32,
    pub hostname: String,
}

/// Parsed application entry from `/applist` preserving real host `id` (P-M01).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteApp {
    pub id: u32,
    pub title: String,
    pub is_hdr_supported: bool,
}

/// Selects a `RemoteApp` preserving its real `RemoteApp.id` instead of discarding IDs (P-M01).
pub fn select_remote_app<'a>(
    apps: &'a [RemoteApp],
    explicit_title: Option<&str>,
    prefer_virtual: bool,
) -> Option<&'a RemoteApp> {
    if let Some(req) = explicit_title.map(str::trim).filter(|s| !s.is_empty())
        && let Some(found) = apps
            .iter()
            .find(|a| a.title.trim().eq_ignore_ascii_case(req))
    {
        return Some(found);
    }
    let order: [&str; 3] = if prefer_virtual {
        ["Virtual Desktop", "Virtual Display", "Desktop"]
    } else {
        ["Desktop", "Virtual Desktop", "Virtual Display"]
    };
    for candidate in order {
        if let Some(found) = apps
            .iter()
            .find(|a| a.title.trim().eq_ignore_ascii_case(candidate))
        {
            return Some(found);
        }
    }
    apps.first()
}

/// Parsed `/launch` or `/resume` XML response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchResponse {
    pub status_code: u16,
    pub session_url0: String,
    pub game_session: bool,
}

/// Launch / resume request configuration.
#[derive(Debug, Clone)]
pub struct LaunchParams {
    pub app_id: u32,
    pub width: u32,
    pub height: u32,
    pub fps: u32,
    pub audio_on_host: bool,
    pub surround_audio_info: u32,
    pub sops: bool,
    pub gamepad_mask: u16,
    pub resume: bool,
}

impl Default for LaunchParams {
    fn default() -> Self {
        Self {
            app_id: 1,
            width: 1920,
            height: 1080,
            fps: 60,
            audio_on_host: false,
            surround_audio_info: 0x0003_0002, // stereo (mask 0x3 << 16 | 2)
            sops: false,
            gamepad_mask: 0x0001,
            resume: false,
        }
    }
}

/// Structured, canonicalized `rtspenc://` endpoint guaranteed to parse identically in Rust and C (P-H02).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalRtspUrl {
    pub ip: Option<IpAddr>,
    pub host: String,
    pub port: u16,
}

impl CanonicalRtspUrl {
    /// Emits the single canonical `rtspenc://` URL string with ZERO path/query/userinfo smuggling.
    pub fn to_canonical_url(&self) -> String {
        match self.ip {
            Some(IpAddr::V6(v6)) => format!("rtspenc://[{v6}]:{}", self.port),
            Some(IpAddr::V4(v4)) => format!("rtspenc://{v4}:{}", self.port),
            None => format!("rtspenc://{}:{}", self.host, self.port),
        }
    }
}

impl fmt::Display for CanonicalRtspUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_canonical_url())
    }
}

/// Validates a relative NVHTTP path/query against traversal, scheme injection, and CRLF smuggling.
pub fn validate_relative_target(path: &str, query: &str) -> Result<Zeroizing<String>, NvHttpError> {
    if !path.starts_with('/') || path.starts_with("//") {
        return Err(NvHttpError::InvalidPath(format!(
            "path must be single-leading-slash relative: {path}"
        )));
    }
    if path.contains("..")
        || path.contains("://")
        || path.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
        || query.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
    {
        return Err(NvHttpError::InvalidPath(
            "forbidden characters or traversal in path/query".into(),
        ));
    }
    if query.is_empty() {
        Ok(Zeroizing::new(path.to_owned()))
    } else {
        Ok(Zeroizing::new(format!("{path}?{query}")))
    }
}

/// Builds the `/launch` or `/resume` query string, always preserving `localAudioPlayMode` and
/// verbatim `LiGetLaunchUrlQueryParameters()` (`&corever=1`).
pub fn build_launch_query(
    params: &LaunchParams,
    unique_id: &str,
    keys: &SessionKeys,
) -> Zeroizing<String> {
    let rikey_hex = keys.rikey_hex();
    let local_audio = u8::from(params.audio_on_host);
    let sops = u8::from(params.sops);
    let suffix = core_query();
    Zeroizing::new(format!(
        "uniqueid={unique_id}&appid={}&mode={}x{}x{}&additionalStates=1&sops={sops}&rikey={}&rikeyid={}&localAudioPlayMode={local_audio}&surroundAudioInfo={}&gcmap={}{suffix}",
        params.app_id,
        params.width,
        params.height,
        params.fps,
        *rikey_hex,
        keys.rikeyid,
        params.surround_audio_info,
        params.gamepad_mask,
    ))
}

/// Parses and canonicalizes `sessionUrl0` returned by `/launch` or `/resume` (P-H02):
/// - MUST use `rtspenc://` (no silent plaintext `rtsp://` downgrade).
/// - Rejects userinfo (`@`), query (`?`), fragment (`#`), control chars, and path/port smuggling
///   such as `rtspenc://127.0.0.1:48010/foo:9999` where C `strrchr(':')` would pick port 9999!
/// - Parses into structured `IpAddr` + `u16` port and reconstructs a single canonical URL.
pub fn parse_and_canonicalize_session_url(
    session_url0: &str,
    expected_host: &str,
    expected_rtsp_port: u16,
) -> Result<CanonicalRtspUrl, NvHttpError> {
    let trimmed = session_url0.trim();
    if trimmed.starts_with("rtsp://") || !trimmed.starts_with("rtspenc://") {
        return Err(NvHttpError::PlaintextSessionRejected(trimmed.to_owned()));
    }
    let expected_norm = expected_host.trim().trim_matches(['[', ']']);
    let mismatch = || NvHttpError::SessionUrlMismatch {
        expected: format!("{expected_norm}:{expected_rtsp_port}"),
        actual: trimmed.to_owned(),
    };

    let rest = &trimmed["rtspenc://".len()..];
    if rest.is_empty()
        || rest
            .bytes()
            .any(|b| b <= 0x20 || matches!(b, b'@' | b'?' | b'#' | b'\\'))
    {
        return Err(mismatch());
    }
    // Only allow bare authority or authority with a single trailing '/'.
    let authority = match rest.find('/') {
        None => rest,
        Some(idx) if idx + 1 == rest.len() => &rest[..idx],
        Some(_) => return Err(mismatch()),
    };

    let (host_str, port_str) = if let Some(after_open) = authority.strip_prefix('[') {
        let close = after_open.find(']').ok_or_else(mismatch)?;
        let h = &after_open[..close];
        let tail = &after_open[close + 1..];
        let p = tail.strip_prefix(':').ok_or_else(mismatch)?;
        (h, p)
    } else {
        // IPv4 or hostname must have exactly one ':' separating host and port.
        let (h, p) = authority.split_once(':').ok_or_else(mismatch)?;
        if p.contains(':') {
            return Err(mismatch());
        }
        (h, p)
    };

    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(mismatch());
    }
    let port: u16 = port_str.parse().map_err(|_| mismatch())?;
    if port == 0 || port != expected_rtsp_port {
        return Err(mismatch());
    }

    if let Ok(expected_ip) = expected_norm.parse::<IpAddr>() {
        let actual_ip = host_str.parse::<IpAddr>().map_err(|_| mismatch())?;
        if actual_ip != expected_ip {
            return Err(mismatch());
        }
        return Ok(CanonicalRtspUrl {
            ip: Some(actual_ip),
            host: actual_ip.to_string(),
            port,
        });
    }

    if host_str.is_empty()
        || !host_str
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
        || !host_str.eq_ignore_ascii_case(expected_norm)
    {
        return Err(mismatch());
    }
    Ok(CanonicalRtspUrl {
        ip: None,
        host: host_str.to_ascii_lowercase(),
        port,
    })
}

/// Validates and returns the single reconstructed canonical `rtspenc://` URL string (P-H02).
pub fn validate_session_url(
    session_url0: &str,
    expected_host: &str,
    expected_rtsp_port: u16,
) -> Result<String, NvHttpError> {
    parse_and_canonicalize_session_url(session_url0, expected_host, expected_rtsp_port)
        .map(|u| u.to_canonical_url())
}

/// Target endpoint for pinned NVHTTP requests.
#[derive(Debug, Clone)]
pub struct NvHttpTarget {
    pub host: String,
    pub http_port: u16,
    pub https_port: u16,
    pub expected_rtsp_port: u16,
}

impl NvHttpTarget {
    fn format_host_header(&self, port: u16) -> String {
        if self.host.contains(':') && !self.host.starts_with('[') {
            format!("[{}]:{port}", self.host)
        } else {
            format!("{}:{port}", self.host)
        }
    }

    fn resolve_addr(&self, port: u16) -> Result<SocketAddr, NvHttpError> {
        let bare = self.host.trim_matches(['[', ']']);
        if let Ok(ip) = bare.parse::<IpAddr>() {
            return Ok(SocketAddr::new(ip, port));
        }
        (bare, port)
            .to_socket_addrs()
            .map_err(|e| NvHttpError::Io(format!("resolve {bare}:{port}: {e}")))?
            .next()
            .ok_or_else(|| NvHttpError::Io(format!("no socket addr for {bare}:{port}")))
    }
}

/// Pinned HTTP/HTTPS client bound strictly to one target host/port with zero redirect/proxy.
#[derive(Debug, Clone)]
pub struct NvHttpClient {
    target: NvHttpTarget,
    default_timeout: Duration,
}

impl NvHttpClient {
    pub fn new(target: NvHttpTarget, default_timeout: Duration) -> Self {
        Self {
            target,
            default_timeout,
        }
    }

    pub fn target(&self) -> &NvHttpTarget {
        &self.target
    }

    /// Sends one direct HTTP or mTLS HTTPS request without redirects or proxies.
    /// Zeroizes request wire buffers containing keys/PINs on every exit path (P-M06).
    #[allow(clippy::too_many_arguments)]
    pub fn send_raw(
        &self,
        use_https: bool,
        path: &str,
        query: &str,
        client_identity: Option<&ClientIdentity>,
        pinned_cert_pem: Option<&str>,
        timeout_ms: u32,
        content_type: Option<&str>,
        post_body: Option<&[u8]>,
    ) -> Result<Vec<u8>, NvHttpError> {
        self.send_raw_with_hook(
            use_https,
            path,
            query,
            client_identity,
            pinned_cert_pem,
            timeout_ms,
            content_type,
            post_body,
            None,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn send_raw_with_hook(
        &self,
        use_https: bool,
        path: &str,
        query: &str,
        client_identity: Option<&ClientIdentity>,
        pinned_cert_pem: Option<&str>,
        timeout_ms: u32,
        content_type: Option<&str>,
        post_body: Option<&[u8]>,
        on_request_sent: Option<&mut dyn FnMut() -> Result<(), String>>,
        pairing: Option<(&PairRun<'_>, &PairTransport<'_>)>,
    ) -> Result<Vec<u8>, NvHttpError> {
        let req_target = validate_relative_target(path, query)?;
        let port = if use_https {
            self.target.https_port
        } else {
            self.target.http_port
        };
        let run = pairing.map(|(run, _)| run);
        let check = || run.map_or(Ok(()), PairRun::check);
        let timeout = if timeout_ms == 0 {
            self.default_timeout
        } else {
            Duration::from_millis(u64::from(timeout_ms))
        };

        let tcp = if let Some(run) = run {
            run.connect(&self.target.host, port)?
        } else {
            let addr = self.target.resolve_addr(port)?;
            let tcp = TcpStream::connect_timeout(&addr, timeout)
                .map_err(|e| NvHttpError::Io(format!("connect {addr}: {e}")))?;
            tcp.set_read_timeout(Some(timeout))
                .map_err(|e| NvHttpError::Io(e.to_string()))?;
            tcp.set_write_timeout(Some(timeout))
                .map_err(|e| NvHttpError::Io(e.to_string()))?;
            tcp
        };
        let _ = tcp.set_nodelay(true);
        let tcp = PairingSocket { tcp, run };

        let method = if post_body.is_some() { "POST" } else { "GET" };
        let host_hdr = self.target.format_host_header(port);
        let mut req_buf = Zeroizing::new(Vec::with_capacity(
            512 + req_target.len() + post_body.map_or(0, <[u8]>::len),
        ));
        {
            use std::io::Write as _;
            let _ = write!(
                &mut *req_buf,
                "{method} {} HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: MoonDrop/3.0\r\nConnection: close\r\n",
                *req_target
            );
            if let Some(body) = post_body {
                let ct = content_type.unwrap_or("application/octet-stream");
                let _ = write!(
                    &mut *req_buf,
                    "Content-Type: {ct}\r\nContent-Length: {}\r\n",
                    body.len()
                );
            }
            req_buf.extend_from_slice(b"\r\n");
            if let Some(body) = post_body {
                req_buf.extend_from_slice(body);
            }
        }

        if use_https {
            check()?;
            let domain = self.target.host.trim_matches(['[', ']']);
            let expected_pin_der = pinned_cert_pem
                .map(|pem| {
                    X509::from_pem(pem.as_bytes())
                        .and_then(|cert| cert.to_der())
                        .map_err(crypto_error)
                })
                .transpose()?;
            if let Some((run, PairTransport::External { tls, certificate })) = pairing {
                run.check()?;
                let mut stream = tls.connect(
                    tcp,
                    domain,
                    certificate,
                    expected_pin_der.as_deref(),
                    run.deadline,
                )?;
                run.check()?;
                if let Some(pin) = expected_pin_der
                    && pin != stream.peer_certificate_der()?
                {
                    return Err(NvHttpError::TlsPinMismatch);
                }
                return exchange_http(&mut *stream, &req_buf, path, on_request_sent, Some(run));
            }
            check()?;
            let identity = client_identity.ok_or_else(|| {
                NvHttpError::TlsError("HTTPS request requires client mTLS certificate".into())
            })?;
            let mut builder = SslConnector::builder(SslMethod::tls_client())
                .map_err(|e| NvHttpError::TlsError(e.to_string()))?;
            check()?;
            let client_cert = X509::from_pem(identity.cert_pem.as_bytes())
                .map_err(|e| NvHttpError::TlsError(format!("client cert PEM: {e}")))?;
            let client_key = PKey::private_key_from_pem(identity.key_pem.as_bytes())
                .map_err(|e| NvHttpError::TlsError(format!("client key PEM: {e}")))?;
            builder
                .set_certificate(&client_cert)
                .map_err(|e| NvHttpError::TlsError(e.to_string()))?;
            builder
                .set_private_key(&client_key)
                .map_err(|e| NvHttpError::TlsError(e.to_string()))?;
            check()?;
            builder
                .check_private_key()
                .map_err(|e| NvHttpError::TlsError(e.to_string()))?;

            if expected_pin_der.is_some() {
                builder.set_verify(SslVerifyMode::NONE);
            } else {
                builder.set_default_verify_paths().map_err(crypto_error)?;
                builder.set_verify(SslVerifyMode::PEER);
            }

            let connector = builder.build();
            let mut cfg = connector
                .configure()
                .map_err(|e| NvHttpError::TlsError(e.to_string()))?;
            cfg.set_verify_hostname(expected_pin_der.is_none());
            check()?;
            let mut tls = cfg
                .connect(domain, tcp)
                .map_err(|e| NvHttpError::TlsError(format!("TLS handshake failed: {e}")))?;

            check()?;
            if let Some(expected_der) = expected_pin_der {
                let peer_cert = tls
                    .ssl()
                    .peer_certificate()
                    .ok_or(NvHttpError::TlsPinMismatch)?;
                let peer_der = peer_cert
                    .to_der()
                    .map_err(|e| NvHttpError::TlsError(e.to_string()))?;
                if peer_der != expected_der {
                    return Err(NvHttpError::TlsPinMismatch);
                }
            }
            exchange_http(&mut tls, &req_buf, path, on_request_sent, run)
        } else {
            let mut stream = tcp;
            exchange_http(&mut stream, &req_buf, path, on_request_sent, run)
        }
    }

    pub fn fetch_server_info(
        &self,
        use_https: bool,
        identity: Option<&ClientIdentity>,
        pinned_cert_pem: Option<&str>,
    ) -> Result<ServerInfo, NvHttpError> {
        let query = identity
            .map(|id| format!("uniqueid={}", id.unique_id))
            .unwrap_or_default();
        let body = self.send_raw(
            use_https,
            "/serverinfo",
            &query,
            identity,
            pinned_cert_pem,
            5_000,
            None,
            None,
        )?;
        parse_server_info(&body)
    }

    pub fn fetch_app_list(
        &self,
        identity: &ClientIdentity,
        pinned_cert_pem: Option<&str>,
    ) -> Result<Vec<RemoteApp>, NvHttpError> {
        let query = format!("uniqueid={}", identity.unique_id);
        let body = self.send_raw(
            true,
            "/applist",
            &query,
            Some(identity),
            pinned_cert_pem,
            5_000,
            None,
            None,
        )?;
        parse_app_list(&body)
    }

    /// Launches or resumes an application with FRESH per-call random `SessionKeys` (P-M07)
    /// and returns both the canonicalized `LaunchResponse` and the freshly generated `SessionKeys`.
    pub fn launch_or_resume(
        &self,
        identity: &ClientIdentity,
        pinned_cert_pem: Option<&str>,
        params: &LaunchParams,
    ) -> Result<(LaunchResponse, SessionKeys), NvHttpError> {
        let keys = SessionKeys::generate_random()?;
        let path = if params.resume { "/resume" } else { "/launch" };
        let query = build_launch_query(params, &identity.unique_id, &keys);
        let body = self.send_raw(
            true,
            path,
            &query,
            Some(identity),
            pinned_cert_pem,
            15_000,
            None,
            None,
        )?;
        let mut resp = parse_launch_response(&body)?;
        resp.session_url0 = validate_session_url(
            &resp.session_url0,
            &self.target.host,
            self.target.expected_rtsp_port,
        )?;
        Ok((resp, keys))
    }

    pub fn cancel_session(
        &self,
        identity: &ClientIdentity,
        pinned_cert_pem: Option<&str>,
    ) -> Result<(), NvHttpError> {
        let query = format!("uniqueid={}", identity.unique_id);
        let body = self.send_raw(
            true,
            "/cancel",
            &query,
            Some(identity),
            pinned_cert_pem,
            5_000,
            None,
            None,
        )?;
        let code = parse_root_status(&body)?;
        if code == 200 {
            Ok(())
        } else {
            Err(NvHttpError::HttpStatus {
                status: code,
                path: "/cancel".into(),
            })
        }
    }

    /// Runs the full `moonlight-common-c` pairing state machine (`LiGenerateClientKeyPair`,
    /// `LiGeneratePairingPin`, `LiAllocatePairingContext`, `LiNextPairingStep`).
    ///
    /// - **P-H01**: `expected_server_id` is MANDATORY and non-empty on first pair and re-pair!
    /// - **P-M02**: `on_pin_ready` is invoked AFTER the `/pair?...&clientcert=...` HTTP request
    ///   has been written and flushed to the wire (never prematurely before sending!).
    pub fn run_pairing<F>(
        &self,
        unique_id: &str,
        expected_server_id: &str,
        on_pin_ready: F,
    ) -> Result<PairedIdentity, NvHttpError>
    where
        F: FnMut(&str) -> Result<(), String>,
    {
        let deadline = Instant::now()
            .checked_add(self.default_timeout)
            .ok_or_else(|| NvHttpError::Io("invalid pair deadline".into()))?;
        self.pair(
            unique_id,
            expected_server_id,
            &PairCancelHandle::new(),
            deadline,
            on_pin_ready,
        )
        .map_err(|e| match e {
            PairOutcomeError::Failed(err) => err,
            other => NvHttpError::Io(other.to_string()),
        })
    }

    /// Run synchronously on the caller's worker. PIN dispatch must return promptly.
    /// The absolute deadline covers the entire attempt, including cleanup.
    pub fn pair(
        &self,
        unique_id: &str,
        expected_server_id: &str,
        cancel: &PairCancelHandle,
        deadline: Instant,
        on_pin_ready: impl FnMut(&str) -> Result<(), String>,
    ) -> Result<PairedIdentity, PairOutcomeError> {
        PairRun::execute(cancel, deadline, |run| {
            if expected_server_id.trim().is_empty() {
                return Err(NvHttpError::ServerIdMismatch);
            }
            let keypair =
                ClientKeyPair::generate_rsa2048_moondrop().map_err(NvHttpError::TlsError)?;
            run.check()?;
            let identity = ClientIdentity {
                cert_pem: keypair
                    .cert_pem()
                    .map_err(NvHttpError::TlsError)?
                    .to_owned(),
                key_pem: keypair.key_pem().map_err(NvHttpError::TlsError)?.to_owned(),
                unique_id: unique_id.to_owned(),
            };
            drop(keypair);
            run.check()?;
            let signer = Arc::new(PemPairingSigner::new(
                &identity.cert_pem,
                &identity.key_pem,
            )?);
            let server = self.pair_inner(
                unique_id,
                expected_server_id,
                run,
                signer,
                PairTransport::Pem(&identity),
                on_pin_ready,
            )?;
            Ok(PairedIdentity {
                client: identity,
                server_id: server.server_id,
                server_trust: server.server_trust,
                server_cert_pem: server.server_cert_pem,
            })
        })
    }

    /// External identities never enter ClientIdentity or an OpenSSL PEM private-key parser.
    #[allow(clippy::too_many_arguments)]
    pub fn pair_with_signer(
        &self,
        unique_id: &str,
        expected_server_id: &str,
        cancel: &PairCancelHandle,
        deadline: Instant,
        signer: Arc<dyn ExternalPairingSigner>,
        tls: &dyn PairingTlsProvider,
        on_pin_ready: impl FnMut(&str) -> Result<(), String>,
    ) -> Result<PairedServer, PairOutcomeError> {
        PairRun::execute(cancel, deadline, |run| {
            let transport = PairTransport::External {
                tls,
                certificate: signer.certificate_pem(),
            };
            self.pair_inner(
                unique_id,
                expected_server_id,
                run,
                signer.clone(),
                transport,
                on_pin_ready,
            )
        })
    }

    fn pair_inner(
        &self,
        unique_id: &str,
        expected_id: &str,
        run: &PairRun<'_>,
        signer: Arc<dyn ExternalPairingSigner>,
        transport: PairTransport<'_>,
        mut on_pin_ready: impl FnMut(&str) -> Result<(), String>,
    ) -> Result<PairedServer, NvHttpError> {
        let expected_id = expected_id.trim();
        if expected_id.is_empty() {
            return Err(NvHttpError::ServerIdMismatch);
        }
        run.check()?;
        let pin = PairingPin::generate().map_err(NvHttpError::TlsError)?;
        let signer = Arc::new(CheckedSigner {
            inner: signer,
            cancel: run.cancel.clone(),
            deadline: run.deadline,
        });
        let host = self.target.host.trim_matches(['[', ']']);
        run.check()?;
        let mut ctx = NativePairingContext::new_with_signer(
            pin.as_str(),
            signer,
            Some(unique_id),
            None,
            expected_id,
            Some(host),
            self.target.https_port,
        )
        .map_err(NvHttpError::TlsError)?;
        let mut prev_response: Option<Zeroizing<Vec<u8>>> = None;
        let mut pinned_server_cert = None;
        let mut pin_dispatched = false;
        for _ in 0..32 {
            run.check()?;
            let step = ctx.next_step(prev_response.as_ref().map(|v| v.as_slice()));
            run.check()?;
            match step {
                PairingStep::Completed => {
                    let (trust, computed_id) = if let Some(pem) = pinned_server_cert.as_deref() {
                        run.check()?;
                        compute_server_identity_from_cert(pem, Some(host), self.target.https_port)
                            .map_err(NvHttpError::PairingFailed)?
                    } else {
                        (
                            ServerIdentityTrust::CaIssuedVerifyTrust,
                            expected_id.to_owned(),
                        )
                    };
                    if computed_id != expected_id {
                        return Err(NvHttpError::ServerIdMismatch);
                    }
                    return Ok(PairedServer {
                        server_id: computed_id,
                        server_trust: trust,
                        server_cert_pem: pinned_server_cert,
                    });
                }
                PairingStep::SendRequest(req) => {
                    if let Some(cert) = &req.unverified_cert_pem {
                        pinned_server_cert = Some(cert.clone());
                    }
                    let dispatch =
                        !pin_dispatched && req.path == "/pair" && req.query.contains("clientcert=");
                    pin_dispatched |= dispatch;
                    let mut hook = || on_pin_ready(pin.as_str());
                    match self.pair_request(
                        run,
                        &transport,
                        req,
                        if dispatch { Some(&mut hook) } else { None },
                    ) {
                        Ok(body) => prev_response = Some(Zeroizing::new(body)),
                        Err(err) => {
                            // Never send cleanup or replay a PIN after cancellation. The native
                            // machine can request exactly one /unpair on ordinary I/O failure.
                            run.check()?;
                            if let PairingStep::SendRequest(mut cleanup) = ctx.next_step(None)
                                && cleanup.path == "/unpair"
                            {
                                cleanup.timeout_ms = 2000;
                                let _ = self.pair_request(run, &transport, cleanup, None);
                            }
                            return Err(err);
                        }
                    }
                }
                PairingStep::Failed(code) => {
                    return Err(match code {
                        LI_PS_INCORRECT_PIN => NvHttpError::IncorrectPin,
                        LI_PS_SERVER_ID_MISMATCH => NvHttpError::ServerIdMismatch,
                        other => NvHttpError::PairingFailed(other),
                    });
                }
            }
        }
        Err(NvHttpError::PairingFailed(-1))
    }

    fn pair_request(
        &self,
        run: &PairRun<'_>,
        transport: &PairTransport<'_>,
        req: crate::ffi::PairingHttpRequest,
        hook: Option<&mut dyn FnMut() -> Result<(), String>>,
    ) -> Result<Vec<u8>, NvHttpError> {
        let identity = match transport {
            PairTransport::Pem(id) => Some(*id),
            PairTransport::External { .. } => None,
        };
        let query = Zeroizing::new(req.query);
        let timeout = if req.timeout_ms == 0 {
            self.default_timeout
        } else {
            Duration::from_millis(req.timeout_ms.into())
        };
        run.exchange(timeout, || {
            self.send_raw_with_hook(
                req.use_https,
                &req.path,
                &query,
                identity,
                req.unverified_cert_pem.as_deref(),
                req.timeout_ms,
                req.content_type.as_deref(),
                req.post_body.as_deref(),
                hook,
                Some((run, transport)),
            )
        })
    }
}

fn exchange_http<S: Read + Write + ?Sized>(
    stream: &mut S,
    request: &[u8],
    path: &str,
    on_request_sent: Option<&mut dyn FnMut() -> Result<(), String>>,
    run: Option<&PairRun<'_>>,
) -> Result<Vec<u8>, NvHttpError> {
    if let Some(run) = run {
        run.check()?;
        if path == "/pair" {
            // A partial write may already have changed remote state.
            run.cancel.0.sent.store(true, Ordering::Release);
        }
    }
    stream
        .write_all(request)
        .map_err(|e| NvHttpError::Io(format!("write {path}: {e}")))?;
    stream
        .flush()
        .map_err(|e| NvHttpError::Io(format!("flush {path}: {e}")))?;

    if let Some(run) = run {
        run.check()?;
    }
    // P-M02: Invoke synchronized callback strictly AFTER the request has been flushed to the wire!
    if let Some(cb) = on_request_sent
        && let Err(e) = cb()
    {
        return Err(NvHttpError::BusyOrRejected(e));
    }

    let mut raw = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let header_end;
    loop {
        let n = stream
            .read(&mut chunk)
            .map_err(|e| NvHttpError::Io(format!("read headers {path}: {e}")))?;
        if n == 0 {
            return Err(NvHttpError::Io(format!(
                "EOF before HTTP headers completed for {path}"
            )));
        }
        raw.extend_from_slice(&chunk[..n]);
        if let Some(pos) = find_header_end(&raw) {
            header_end = pos;
            break;
        }
        if raw.len() > MAX_HTTP_HEADER_BYTES {
            return Err(NvHttpError::XmlTooLarge(raw.len()));
        }
    }

    let header_text = String::from_utf8_lossy(&raw[..header_end]);
    let mut lines = header_text.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| NvHttpError::Io("empty HTTP status line".into()))?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| NvHttpError::Io(format!("malformed status line: {status_line}")))?;

    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    let mut location: Option<String> = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim();
            let val = v.trim();
            if key.eq_ignore_ascii_case("content-length") {
                // P-M03: Strictly validate Content-Length and reject malformed/conflicting duplicates.
                let parsed = val.parse::<usize>().map_err(|_| {
                    NvHttpError::Io(format!("malformed Content-Length header: {val}"))
                })?;
                if let Some(prev) = content_length
                    && prev != parsed
                {
                    return Err(NvHttpError::Io(
                        "conflicting duplicate Content-Length headers".into(),
                    ));
                }
                content_length = Some(parsed);
            } else if key.eq_ignore_ascii_case("transfer-encoding")
                && val.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            } else if key.eq_ignore_ascii_case("location") {
                location = Some(val.to_owned());
            }
        }
    }

    if (300..400).contains(&status) {
        return Err(NvHttpError::RedirectRejected { status, location });
    }
    if status != 200 {
        return Err(NvHttpError::HttpStatus {
            status,
            path: path.to_owned(),
        });
    }
    if is_chunked && content_length.is_some() {
        return Err(NvHttpError::Io(
            "ambiguous HTTP framing: both Content-Length and Transfer-Encoding: chunked".into(),
        ));
    }
    if let Some(cl) = content_length
        && cl > MAX_XML_BODY_BYTES
    {
        return Err(NvHttpError::XmlTooLarge(cl));
    }

    let mut body = raw[header_end + 4..].to_vec();
    if let Some(cl) = content_length {
        if body.len() > cl && body.len() > MAX_XML_BODY_BYTES {
            return Err(NvHttpError::XmlTooLarge(body.len()));
        }
        while body.len() < cl {
            let n = stream
                .read(&mut chunk)
                .map_err(|e| NvHttpError::Io(format!("read body {path}: {e}")))?;
            if n == 0 {
                // P-M03: Strict EOF rejection on truncated Content-Length body!
                return Err(NvHttpError::Io(format!(
                    "truncated HTTP body for {path}: expected {cl} bytes, got {}",
                    body.len()
                )));
            }
            body.extend_from_slice(&chunk[..n]);
            if body.len() > MAX_XML_BODY_BYTES {
                return Err(NvHttpError::XmlTooLarge(body.len()));
            }
        }
        body.truncate(cl);
    } else {
        loop {
            let n = stream
                .read(&mut chunk)
                .map_err(|e| NvHttpError::Io(format!("read body {path}: {e}")))?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&chunk[..n]);
            if body.len() > MAX_XML_BODY_BYTES {
                return Err(NvHttpError::XmlTooLarge(body.len()));
            }
        }
        if is_chunked {
            body = decode_chunked(&body)?;
        }
    }
    Ok(body)
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

// P-M03: Strict chunked transfer decoder rejecting missing CRLFs, truncated chunks,
// overflow, or missing final 0-length terminator + trailing CRLF.
fn decode_chunked(input: &[u8]) -> Result<Vec<u8>, NvHttpError> {
    let mut out = Vec::new();
    let mut i = 0usize;
    let mut saw_terminator = false;
    while i < input.len() {
        let Some(rel_end) = input[i..].windows(2).position(|w| w == b"\r\n") else {
            return Err(NvHttpError::Io("truncated chunk size line".into()));
        };
        let size_line = std::str::from_utf8(&input[i..i + rel_end])
            .map_err(|e| NvHttpError::Io(e.to_string()))?;
        let size_str = size_line.split(';').next().unwrap_or("").trim();
        if size_str.is_empty() || !size_str.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(NvHttpError::Io("invalid chunk size".into()));
        }
        let sz = usize::from_str_radix(size_str, 16)
            .map_err(|_| NvHttpError::Io("chunk size overflow".into()))?;
        i = i
            .checked_add(rel_end)
            .and_then(|v| v.checked_add(2))
            .ok_or_else(|| NvHttpError::Io("chunk offset overflow".into()))?;
        if sz == 0 {
            // Require terminating CRLF (immediately or after optional trailer headers).
            let rest = &input[i..];
            if rest.starts_with(b"\r\n") || rest.windows(4).any(|w| w == b"\r\n\r\n") {
                saw_terminator = true;
                break;
            }
            return Err(NvHttpError::Io("truncated chunked terminator CRLF".into()));
        }
        let end = i
            .checked_add(sz)
            .ok_or_else(|| NvHttpError::Io("chunk end overflow".into()))?;
        let after_crlf = end
            .checked_add(2)
            .ok_or_else(|| NvHttpError::Io("chunk trailer overflow".into()))?;
        if after_crlf > input.len() {
            return Err(NvHttpError::Io("truncated chunk payload".into()));
        }
        if &input[end..after_crlf] != b"\r\n" {
            return Err(NvHttpError::Io("missing CRLF after chunk payload".into()));
        }
        let new_len = out
            .len()
            .checked_add(sz)
            .ok_or(NvHttpError::XmlTooLarge(usize::MAX))?;
        if new_len > MAX_XML_BODY_BYTES {
            return Err(NvHttpError::XmlTooLarge(new_len));
        }
        out.extend_from_slice(&input[i..end]);
        i = after_crlf;
    }
    if !saw_terminator {
        return Err(NvHttpError::Io("missing terminating 0-length chunk".into()));
    }
    Ok(out)
}

/// Decodes a quick-xml `Event::GeneralRef` entity reference (`&amp;`, `&#x26;`, etc.) (P-M05).
fn decode_xml_general_ref(raw: &str) -> Result<String, NvHttpError> {
    match raw {
        "amp" => Ok("&".to_owned()),
        "lt" => Ok("<".to_owned()),
        "gt" => Ok(">".to_owned()),
        "quot" => Ok("\"".to_owned()),
        "apos" => Ok("'".to_owned()),
        other => {
            if let Some(num) = other.strip_prefix('#') {
                let code = if let Some(hex) =
                    num.strip_prefix('x').or_else(|| num.strip_prefix('X'))
                {
                    u32::from_str_radix(hex, 16)
                } else {
                    num.parse::<u32>()
                }
                .map_err(|_| NvHttpError::InvalidXml(format!("bad numeric XML ref &{other};")))?;
                let ch = char::from_u32(code).ok_or_else(|| {
                    NvHttpError::InvalidXml(format!("invalid unicode scalar in XML ref &{other};"))
                })?;
                Ok(ch.to_string())
            } else {
                Err(NvHttpError::InvalidXml(format!(
                    "unsupported XML entity reference &{other};"
                )))
            }
        }
    }
}

fn parse_root_status(xml: &[u8]) -> Result<u16, NvHttpError> {
    if xml.len() > MAX_XML_BODY_BYTES {
        return Err(NvHttpError::XmlTooLarge(xml.len()));
    }
    let text = std::str::from_utf8(xml).map_err(|e| NvHttpError::InvalidXml(e.to_string()))?;
    let mut reader = Reader::from_str(text);
    reader.config_mut().trim_text(false);
    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) | Ok(Event::Empty(e)) if e.name().as_ref() == b"root" => {
                for attr in e.attributes().flatten() {
                    if attr.key.as_ref() == b"status_code" {
                        let v = attr
                            .unescape_value()
                            .map_err(|err| NvHttpError::InvalidXml(err.to_string()))?;
                        return v
                            .trim()
                            .parse::<u16>()
                            .map_err(|_| NvHttpError::InvalidXml("bad status_code".into()));
                    }
                }
                return Err(NvHttpError::InvalidXml("missing status_code".into()));
            }
            Ok(Event::Eof) => return Err(NvHttpError::InvalidXml("missing <root>".into())),
            Err(e) => return Err(NvHttpError::InvalidXml(e.to_string())),
            _ => {}
        }
    }
}

/// Strict `/serverinfo` XML parser with entity/CDATA accumulation (P-M04 / P-M05).
pub fn parse_server_info(xml: &[u8]) -> Result<ServerInfo, NvHttpError> {
    if xml.len() > MAX_XML_BODY_BYTES {
        return Err(NvHttpError::XmlTooLarge(xml.len()));
    }
    let text = std::str::from_utf8(xml).map_err(|e| NvHttpError::InvalidXml(e.to_string()))?;
    let mut reader = Reader::from_str(text);
    reader.config_mut().trim_text(false);

    let mut status_code: Option<u16> = None;
    let mut unique_id: Option<String> = None;
    let mut app_version: Option<String> = None;
    let mut gfe_version = String::new();
    let mut https_port: Option<u16> = None;
    let mut pair_status: Option<bool> = None;
    let mut scm: Option<u32> = None;
    let mut current_game: Option<u32> = None;
    let mut hdr_display_active = None;
    let mut hostname = String::new();

    let mut tag = String::new();
    let mut buf = String::new();

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let name = String::from_utf8_lossy(e.name().as_ref()).into_owned();
                if name == "root" {
                    for attr in e.attributes().flatten() {
                        if attr.key.as_ref() == b"status_code" {
                            let v = attr
                                .unescape_value()
                                .map_err(|err| NvHttpError::InvalidXml(err.to_string()))?;
                            status_code = Some(v.trim().parse().map_err(|_| {
                                NvHttpError::InvalidXml("bad root status_code".into())
                            })?);
                        }
                    }
                }
                tag = name;
                buf.clear();
            }
            Ok(Event::Text(e)) if !tag.is_empty() => {
                let piece = e
                    .decode()
                    .map_err(|err| NvHttpError::InvalidXml(err.to_string()))?;
                buf.push_str(&piece);
            }
            Ok(Event::CData(e)) if !tag.is_empty() => {
                let piece = e
                    .decode()
                    .map_err(|err| NvHttpError::InvalidXml(err.to_string()))?;
                buf.push_str(&piece);
            }
            Ok(Event::GeneralRef(e)) if !tag.is_empty() => {
                let name = e
                    .decode()
                    .map_err(|err| NvHttpError::InvalidXml(err.to_string()))?;
                buf.push_str(&decode_xml_general_ref(&name)?);
            }
            Ok(Event::End(_)) => {
                let val = buf.trim().to_owned();
                match tag.as_str() {
                    "uniqueid" if !val.is_empty() => unique_id = Some(val),
                    "appversion" if !val.is_empty() => app_version = Some(val),
                    "GfeVersion" => gfe_version = val,
                    "HttpsPort" => {
                        let p: u16 = val
                            .parse()
                            .map_err(|_| NvHttpError::InvalidXml("bad HttpsPort".into()))?;
                        if p == 0 {
                            return Err(NvHttpError::InvalidXml("zero HttpsPort".into()));
                        }
                        https_port = Some(p);
                    }
                    "PairStatus" => {
                        pair_status = Some(match val.as_str() {
                            "0" => false,
                            "1" => true,
                            _ => {
                                return Err(NvHttpError::InvalidXml(format!(
                                    "bad PairStatus: {val}"
                                )));
                            }
                        });
                    }
                    "ServerCodecModeSupport" => {
                        scm = Some(val.parse().map_err(|_| {
                            NvHttpError::InvalidXml("bad ServerCodecModeSupport".into())
                        })?);
                    }
                    "currentgame" => {
                        current_game = Some(
                            val.parse()
                                .map_err(|_| NvHttpError::InvalidXml("bad currentgame".into()))?,
                        );
                    }
                    "HdrDisplayActive" | "HDRDisplayActive" => {
                        hdr_display_active = match val.as_str() {
                            "1" => Some(true),
                            "0" => Some(false),
                            _ => None,
                        }
                    }
                    "hostname" => hostname = val,
                    _ => {}
                }
                tag.clear();
                buf.clear();
            }
            Ok(Event::Eof) => break,
            Err(e) => return Err(NvHttpError::InvalidXml(e.to_string())),
            _ => {}
        }
    }

    let status_code =
        status_code.ok_or_else(|| NvHttpError::InvalidXml("missing status_code".into()))?;
    if status_code != 200 {
        return Err(NvHttpError::HttpStatus {
            status: status_code,
            path: "/serverinfo".into(),
        });
    }
    let unique_id = unique_id.ok_or_else(|| NvHttpError::InvalidXml("missing uniqueid".into()))?;
    let app_version =
        app_version.ok_or_else(|| NvHttpError::InvalidXml("missing appversion".into()))?;
    let https_port =
        https_port.ok_or_else(|| NvHttpError::InvalidXml("missing HttpsPort".into()))?;
    let pair_status =
        pair_status.ok_or_else(|| NvHttpError::InvalidXml("missing PairStatus".into()))?;
    let server_codec_mode_support =
        scm.ok_or_else(|| NvHttpError::InvalidXml("missing ServerCodecModeSupport".into()))?;
    let current_game =
        current_game.ok_or_else(|| NvHttpError::InvalidXml("missing currentgame".into()))?;

    Ok(ServerInfo {
        hdr_display_active,
        status_code,
        unique_id,
        app_version,
        gfe_version,
        https_port,
        pair_status,
        server_codec_mode_support,
        current_game,
        hostname,
    })
}

/// `/applist` XML parser properly accumulating `Text`, `CData`, and XML entity references (P-M05).
pub fn parse_app_list(xml: &[u8]) -> Result<Vec<RemoteApp>, NvHttpError> {
    if xml.len() > MAX_XML_BODY_BYTES {
        return Err(NvHttpError::XmlTooLarge(xml.len()));
    }
    let text = std::str::from_utf8(xml).map_err(|e| NvHttpError::InvalidXml(e.to_string()))?;
    let mut reader = Reader::from_str(text);
    reader.config_mut().trim_text(false);

    let mut status_code = 0u16;
    let mut apps = Vec::new();
    let mut in_app = false;
    let mut cur_id: Option<u32> = None;
    let mut cur_title = String::new();
    let mut cur_hdr = false;
    let mut tag = String::new();
    let mut buf = String::new();

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let name = String::from_utf8_lossy(e.name().as_ref()).into_owned();
                if name == "root" {
                    for attr in e.attributes().flatten() {
                        if attr.key.as_ref() == b"status_code"
                            && let Ok(v) = attr.unescape_value()
                        {
                            status_code = v.trim().parse().unwrap_or(0);
                        }
                    }
                } else if name == "App" {
                    in_app = true;
                    cur_id = None;
                    cur_title.clear();
                    cur_hdr = false;
                }
                tag = name;
                buf.clear();
            }
            Ok(Event::Text(e)) if in_app && !tag.is_empty() => {
                let piece = e
                    .decode()
                    .map_err(|err| NvHttpError::InvalidXml(err.to_string()))?;
                buf.push_str(&piece);
            }
            Ok(Event::CData(e)) if in_app && !tag.is_empty() => {
                let piece = e
                    .decode()
                    .map_err(|err| NvHttpError::InvalidXml(err.to_string()))?;
                buf.push_str(&piece);
            }
            Ok(Event::GeneralRef(e)) if in_app && !tag.is_empty() => {
                let name = e
                    .decode()
                    .map_err(|err| NvHttpError::InvalidXml(err.to_string()))?;
                buf.push_str(&decode_xml_general_ref(&name)?);
            }
            Ok(Event::End(e)) => {
                if in_app {
                    let val = buf.trim().to_owned();
                    match tag.as_str() {
                        "ID" => cur_id = val.parse().ok(),
                        "AppTitle" => cur_title = val,
                        "IsHdrSupported" => cur_hdr = val == "1",
                        _ => {}
                    }
                }
                if e.name().as_ref() == b"App" {
                    if let Some(id) = cur_id {
                        apps.push(RemoteApp {
                            id,
                            title: std::mem::take(&mut cur_title),
                            is_hdr_supported: cur_hdr,
                        });
                    }
                    in_app = false;
                }
                tag.clear();
                buf.clear();
            }
            Ok(Event::Eof) => break,
            Err(e) => return Err(NvHttpError::InvalidXml(e.to_string())),
            _ => {}
        }
    }
    if status_code != 200 {
        return Err(NvHttpError::HttpStatus {
            status: status_code,
            path: "/applist".into(),
        });
    }
    Ok(apps)
}

/// Strict `/launch` / `/resume` XML parser requiring `status_code == 200`, `game_session == true`,
/// and non-empty `sessionUrl0` (P-M04 / P-M05).
pub fn parse_launch_response(xml: &[u8]) -> Result<LaunchResponse, NvHttpError> {
    if xml.len() > MAX_XML_BODY_BYTES {
        return Err(NvHttpError::XmlTooLarge(xml.len()));
    }
    let text = std::str::from_utf8(xml).map_err(|e| NvHttpError::InvalidXml(e.to_string()))?;
    let mut reader = Reader::from_str(text);
    reader.config_mut().trim_text(false);

    let mut status_code = 0u16;
    let mut session_url0 = String::new();
    let mut game_session = false;
    let mut tag = String::new();
    let mut buf = String::new();

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let name = String::from_utf8_lossy(e.name().as_ref()).into_owned();
                if name == "root" {
                    for attr in e.attributes().flatten() {
                        if attr.key.as_ref() == b"status_code"
                            && let Ok(v) = attr.unescape_value()
                        {
                            status_code = v.trim().parse().unwrap_or(0);
                        }
                    }
                }
                tag = name;
                buf.clear();
            }
            Ok(Event::Text(e)) if !tag.is_empty() => {
                let piece = e
                    .decode()
                    .map_err(|err| NvHttpError::InvalidXml(err.to_string()))?;
                buf.push_str(&piece);
            }
            Ok(Event::CData(e)) if !tag.is_empty() => {
                let piece = e
                    .decode()
                    .map_err(|err| NvHttpError::InvalidXml(err.to_string()))?;
                buf.push_str(&piece);
            }
            Ok(Event::GeneralRef(e)) if !tag.is_empty() => {
                let name = e
                    .decode()
                    .map_err(|err| NvHttpError::InvalidXml(err.to_string()))?;
                buf.push_str(&decode_xml_general_ref(&name)?);
            }
            Ok(Event::End(_)) => {
                let val = buf.trim().to_owned();
                match tag.as_str() {
                    "sessionUrl0" => session_url0 = val,
                    "gamesession" | "resume" => game_session = val == "1",
                    _ => {}
                }
                tag.clear();
                buf.clear();
            }
            Ok(Event::Eof) => break,
            Err(e) => return Err(NvHttpError::InvalidXml(e.to_string())),
            _ => {}
        }
    }
    if status_code != 200 {
        return Err(NvHttpError::HttpStatus {
            status: status_code,
            path: "/launch".into(),
        });
    }
    if !game_session {
        return Err(NvHttpError::BusyOrRejected(
            "host did not confirm gamesession/resume=1".into(),
        ));
    }
    if session_url0.is_empty() {
        return Err(NvHttpError::InvalidXml(
            "launch/resume missing sessionUrl0".into(),
        ));
    }
    Ok(LaunchResponse {
        status_code,
        session_url0,
        game_session,
    })
}

/// Protects user-scoped pairing secrets with Windows DPAPI (`CryptProtectData`).
pub fn dpapi_protect(plaintext: &[u8]) -> Result<Vec<u8>, NvHttpError> {
    let input = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(plaintext.len())
            .map_err(|_| NvHttpError::Dpapi("input too large".into()))?,
        pbData: plaintext.as_ptr() as *mut u8,
    };
    let mut output = CRYPT_INTEGER_BLOB::default();
    unsafe {
        CryptProtectData(
            &input,
            None,
            None,
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
    }
    .map_err(|e| NvHttpError::Dpapi(e.to_string()))?;
    let bytes =
        unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize) }.to_vec();
    unsafe {
        let _ = LocalFree(Some(windows::Win32::Foundation::HLOCAL(
            output.pbData as *mut _,
        )));
    }
    Ok(bytes)
}

/// Unprotects user-scoped pairing secrets with Windows DPAPI (`CryptUnprotectData`).
pub fn dpapi_unprotect(ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>, NvHttpError> {
    let input = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(ciphertext.len())
            .map_err(|_| NvHttpError::Dpapi("ciphertext too large".into()))?,
        pbData: ciphertext.as_ptr() as *mut u8,
    };
    let mut output = CRYPT_INTEGER_BLOB::default();
    unsafe {
        CryptUnprotectData(
            &input,
            None,
            None,
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
    }
    .map_err(|e| NvHttpError::Dpapi(e.to_string()))?;
    let bytes =
        unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize) }.to_vec();
    unsafe {
        std::ptr::write_bytes(output.pbData, 0, output.cbData as usize);
        let _ = LocalFree(Some(windows::Win32::Foundation::HLOCAL(
            output.pbData as *mut _,
        )));
    }
    Ok(Zeroizing::new(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stalled_client(port: u16) -> NvHttpClient {
        NvHttpClient::new(
            NvHttpTarget {
                host: "127.0.0.1".into(),
                http_port: port,
                https_port: port,
                expected_rtsp_port: 48010,
            },
            Duration::from_secs(30),
        )
    }

    #[test]
    fn pair_preflight_never_dispatches_pin_or_marks_remote_change() {
        let client = stalled_client(0);
        let cancel = PairCancelHandle::new();
        cancel.cancel();
        assert_eq!(
            client
                .pair(
                    "id",
                    "expected",
                    &cancel,
                    Instant::now() + Duration::from_secs(1),
                    |_| panic!()
                )
                .unwrap_err(),
            PairOutcomeError::Canceled {
                needs_reconcile: false
            }
        );
        assert_eq!(
            client
                .pair(
                    "id",
                    "expected",
                    &PairCancelHandle::new(),
                    Instant::now(),
                    |_| panic!()
                )
                .unwrap_err(),
            PairOutcomeError::TimedOut {
                needs_reconcile: false
            }
        );
    }

    fn stalled_pair(cancel_now: bool, after_pin: bool) {
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = stalled_client(listener.local_addr().unwrap().port());
        let cancel = PairCancelHandle::new();
        let worker_cancel = cancel.clone();
        let (pin_tx, pin_rx) = mpsc::channel();
        let deadline =
            Instant::now() + Duration::from_millis(if cancel_now { 15000 } else { 1000 });
        let worker = std::thread::spawn(move || {
            client.pair(
                "0123456789ABCDEF",
                "spki-test",
                &worker_cancel,
                deadline,
                |_| {
                    pin_tx.send(()).unwrap();
                    Ok(())
                },
            )
        });
        let accept = || {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut bytes = Vec::new();
            while !bytes.ends_with(b"\r\n\r\n") {
                let mut b = [0];
                socket.read_exact(&mut b).unwrap();
                bytes.push(b[0]);
            }
            (socket, bytes)
        };
        let (mut socket, request) = accept();
        assert!(request.starts_with(b"GET /serverinfo"));
        if after_pin {
            let body = r#"<root status_code="200"><appversion>7.1.431.-1</appversion></root>"#;
            write!(
                socket,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
            drop(socket);
            let (next, request) = accept();
            assert!(request.starts_with(b"GET /pair?"));
            socket = next;
            pin_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        }
        let start = if cancel_now {
            let start = Instant::now();
            cancel.cancel();
            start
        } else {
            deadline
        };
        // No response or peer close until the client aborts its own blocked read.
        let mut byte = [0];
        let closed = socket.read(&mut byte);
        drop(socket);
        let err = worker.join().unwrap().unwrap_err();
        assert!(
            matches!(closed, Ok(0))
                || closed.is_err_and(|e| e.kind() == std::io::ErrorKind::ConnectionReset)
        );
        assert!(
            start.elapsed() < Duration::from_millis(750),
            "slow abort: {:?}",
            start.elapsed()
        );
        assert_eq!(
            err,
            if cancel_now {
                PairOutcomeError::Canceled {
                    needs_reconcile: after_pin,
                }
            } else {
                PairOutcomeError::TimedOut {
                    needs_reconcile: after_pin,
                }
            }
        );
        assert_eq!(
            err.recovery(),
            Some(if after_pin {
                PairRecovery::Reconciling
            } else {
                PairRecovery::NoRemoteChange
            })
        );
        let io = cancel.0.io.lock().unwrap();
        assert!(io.socket.is_none() && io.event == 0);
    }

    #[test]
    fn cancel_unblocks_serverinfo_without_reconciliation() {
        stalled_pair(true, false);
    }
    #[test]
    fn cancel_unblocks_pair_and_requires_reconciliation() {
        stalled_pair(true, true);
    }
    #[test]
    fn absolute_deadline_interrupts_pair_before_socket_timeout() {
        stalled_pair(false, true);
    }

    #[test]
    fn cancel_unblocks_tls_handshake() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let cancel = PairCancelHandle::new();
        let handle = cancel.clone();
        let worker = std::thread::spawn(move || {
            PairRun::execute(&handle, Instant::now() + Duration::from_secs(15), |run| {
                run.exchange(Duration::from_secs(10), || {
                    let tcp = PairingSocket {
                        tcp: run.connect("127.0.0.1", port)?,
                        run: Some(run),
                    };
                    SslConnector::builder(SslMethod::tls_client())
                        .unwrap()
                        .build()
                        .connect("localhost", tcp)
                        .map(|_| ())
                        .map_err(|_| NvHttpError::TlsPinMismatch)
                })
            })
        });
        let (mut peer, _) = listener.accept().unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let mut buf = [0; 4096];
        assert!(peer.read(&mut buf).unwrap() > 0);
        let now = Instant::now();
        cancel.cancel();
        let _ = peer.read_to_end(&mut Vec::new());
        drop(peer);
        assert_eq!(
            worker.join().unwrap(),
            Err(PairOutcomeError::Canceled {
                needs_reconcile: false
            })
        );
        assert!(now.elapsed() < Duration::from_millis(750));
    }

    #[test]
    fn launch_query_and_canonical_session_url_validation() {
        let keys = SessionKeys::from_parts([0xAB; 16], 0x1122_3344);
        assert_eq!(keys.aes_iv()[..4], [0x11, 0x22, 0x33, 0x44]);
        assert_eq!(keys.aes_iv()[4..], [0u8; 12]);
        assert!(!format!("{keys:?}").contains("ABAB"));

        let q = build_launch_query(
            &LaunchParams {
                audio_on_host: true,
                width: 2560,
                height: 1440,
                fps: 144,
                ..Default::default()
            },
            "0123456789abcdef",
            &keys,
        );
        assert!(q.contains("mode=2560x1440x144"));
        assert!(q.contains("localAudioPlayMode=1"));
        assert!(q.ends_with("&corever=1"));

        // P-H02: Canonical IPv4/IPv6 reconstruction and rejection of port-smuggling URLs!
        assert_eq!(
            validate_session_url("rtspenc://127.0.0.1:48010/", "127.0.0.1", 48010).unwrap(),
            "rtspenc://127.0.0.1:48010"
        );
        assert_eq!(
            validate_session_url("rtspenc://[0:0::1]:48010", "::1", 48010).unwrap(),
            "rtspenc://[::1]:48010"
        );
        assert!(matches!(
            validate_session_url("rtspenc://127.0.0.1:48010/smuggle:9999", "127.0.0.1", 48010),
            Err(NvHttpError::SessionUrlMismatch { .. })
        ));
        assert!(matches!(
            validate_session_url("rtspenc://user@127.0.0.1:48010", "127.0.0.1", 48010),
            Err(NvHttpError::SessionUrlMismatch { .. })
        ));
        assert!(matches!(
            validate_session_url("rtsp://127.0.0.1:48010", "127.0.0.1", 48010),
            Err(NvHttpError::PlaintextSessionRejected(_))
        ));
        assert!(matches!(
            validate_session_url("rtspenc://10.0.0.9:48010", "127.0.0.1", 48010),
            Err(NvHttpError::SessionUrlMismatch { .. })
        ));
        assert!(matches!(
            validate_session_url("rtspenc://127.0.0.1:48099", "127.0.0.1", 48010),
            Err(NvHttpError::SessionUrlMismatch { .. })
        ));
    }

    #[test]
    fn p_m03_p_m04_p_m05_http_framing_strict_xml_and_entity_accumulation() {
        // P-M03: Chunked decoder rejects missing terminator, truncated chunk, missing CRLF.
        assert_eq!(
            decode_chunked(b"5\r\nhello\r\n0\r\n\r\n").unwrap(),
            b"hello"
        );
        assert!(decode_chunked(b"5\r\nhello\r\n").is_err());
        assert!(decode_chunked(b"5\r\nhel").is_err());
        assert!(decode_chunked(b"5\r\nhelloXX0\r\n\r\n").is_err());
        assert!(decode_chunked(b"5\r\nhello\r\n0\r\n").is_err());

        // P-M03: Truncated Content-Length on EOF must return Err!
        struct TruncatedStream {
            resp: Vec<u8>,
            pos: usize,
        }
        impl Read for TruncatedStream {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                let rem = &self.resp[self.pos..];
                let n = rem.len().min(buf.len());
                buf[..n].copy_from_slice(&rem[..n]);
                self.pos += n;
                Ok(n)
            }
        }
        impl Write for TruncatedStream {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let mut s = TruncatedStream {
            resp: b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n<root/>".to_vec(),
            pos: 0,
        };
        assert!(
            exchange_http(
                &mut s,
                b"GET /serverinfo HTTP/1.1\r\n\r\n",
                "/serverinfo",
                None,
                None
            )
            .is_err()
        );

        // P-M04: Missing required /serverinfo fields & gamesession=0 launch MUST fail!
        let missing_fields = b"<root status_code=\"200\"><uniqueid>A</uniqueid><appversion>7.1.431.-1</appversion></root>";
        assert!(parse_server_info(missing_fields).is_err());
        let bad_launch = b"<root status_code=\"200\"><gamesession>0</gamesession><sessionUrl0>rtspenc://127.0.0.1:48010</sessionUrl0></root>";
        assert!(matches!(
            parse_launch_response(bad_launch),
            Err(NvHttpError::BusyOrRejected(_))
        ));

        // P-M05: Entities + CDATA in AppTitle accumulate cleanly!
        let xml = b"<root status_code=\"200\"><App><ID>100</ID><AppTitle>Tom &amp; Jerry &lt;4K&gt; <![CDATA[[HDR]]]></AppTitle><IsHdrSupported>1</IsHdrSupported></App></root>";
        let apps = parse_app_list(xml).unwrap();
        assert_eq!(apps.len(), 1);
        assert_eq!(apps[0].id, 100);
        assert_eq!(apps[0].title, "Tom & Jerry <4K> [HDR]");

        // P-M01: select_remote_app preserves real RemoteApp.id!
        let chosen = select_remote_app(&apps, Some("Tom & Jerry <4K> [HDR]"), false).unwrap();
        assert_eq!(chosen.id, 100);
    }

    #[test]
    fn c2_14_server_display_state_is_optional_and_conservative() {
        for (tag, expected) in [
            ("", None),
            ("<HdrDisplayActive>0</HdrDisplayActive>", Some(false)),
            ("<HdrDisplayActive>1</HdrDisplayActive>", Some(true)),
            ("<HdrDisplayActive>unknown</HdrDisplayActive>", None),
        ] {
            let xml = format!(
                r#"<root status_code="200"><uniqueid>A</uniqueid><appversion>7.1</appversion><HttpsPort>47984</HttpsPort><PairStatus>1</PairStatus><ServerCodecModeSupport>769</ServerCodecModeSupport><currentgame>0</currentgame>{tag}</root>"#
            );
            assert_eq!(
                parse_server_info(xml.as_bytes())
                    .unwrap()
                    .hdr_display_active,
                expected
            );
        }
    }
    #[test]
    fn dpapi_roundtrip_and_path_guards() {
        let secret = b"moondrop-v3-client-key";
        let enc = dpapi_protect(secret).expect("dpapi protect");
        assert_ne!(enc.as_slice(), secret);
        let dec = dpapi_unprotect(&enc).expect("dpapi unprotect");
        assert_eq!(dec.as_slice(), secret);

        assert!(validate_relative_target("/pair", "devicename=MoonDrop").is_ok());
        assert!(validate_relative_target("//evil.host/pair", "").is_err());
        assert!(validate_relative_target("/../etc", "").is_err());
        assert!(validate_relative_target("/pair\r\nX-Injected: 1", "").is_err());
    }
}
