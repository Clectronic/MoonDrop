//! SSH connects directly from the UI. Only TCP establishment may change routes.
//! No agent, X11 or forwarding requests. russh rejects all incoming channel
//! opens by default. The only channel we create is an interactive session.
use crate::{
    protocol::{DATA_LIMIT, GridSize, QUEUE_LIMIT},
    vt::VtTerminal,
};
use russh::{
    Channel, ChannelMsg, client,
    keys::{Algorithm, HashAlg, PrivateKeyWithHashAlg, PublicKeyOrCertificate, decode_secret_key},
};
use std::{
    collections::{HashMap, VecDeque},
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    net::TcpStream,
    task::JoinSet,
    time::{Instant, sleep_until, timeout},
};
use zeroize::Zeroizing;

pub const DEFAULT_PORT: u16 = 22;
const STAGGER: Duration = Duration::from_millis(250);
const PER_ROUTE: Duration = Duration::from_secs(2);
const OVERALL: Duration = Duration::from_secs(5);
const HANDSHAKE: Duration = Duration::from_secs(15);

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid SSH endpoint")]
    Endpoint,
    #[error("SSH unavailable")]
    Offline,
    #[error("SSH transport failure")]
    Transport,
    #[error("host fingerprint confirmation required")]
    Untrusted(Box<Presented>),
    #[error("SSH host key changed")]
    Changed(Box<Presented>),
    #[error("authentication rejected")]
    Authentication,
    #[error("private key unavailable")]
    PrivateKey,
    #[error("pty or shell rejected")]
    Request,
    #[error("host key store unavailable")]
    Store,
    #[error("logical host key confirmation required")]
    Unpinned(HostKey),
    #[error("SSH host key mismatch")]
    Mismatch(HostKey),
}
impl From<russh::Error> for Error {
    fn from(_: russh::Error) -> Self {
        Self::Transport
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Route {
    Manual,
    GlobalV6,
    Lan,
    Mesh,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Candidate {
    pub addr: SocketAddr,
    pub route: Route,
}
fn usable(addr: SocketAddr) -> bool {
    if addr.port() == 0 || addr.ip().is_unspecified() || addr.ip().is_multicast() {
        return false;
    }
    match addr {
        SocketAddr::V4(a) => {
            !a.ip().is_broadcast() && !a.ip().is_link_local() && a.ip().octets()[0] != 0
        }
        SocketAddr::V6(a) => {
            a.ip().to_ipv4_mapped().is_none()
                && (!a.ip().is_unicast_link_local() || a.scope_id() != 0)
        }
    }
}
/// LAN entries are (authenticated peer, local adapter, prefix length).
/// An explicit override is exclusive to avoid surprising the operator.
pub fn candidates(
    port: u16,
    manual: Option<SocketAddr>,
    v6: &[Ipv6Addr],
    lan: &[(Ipv4Addr, Ipv4Addr, u8)],
    mesh: &[IpAddr],
) -> Result<Vec<Candidate>, Error> {
    if let Some(addr) = manual {
        if !usable(addr) {
            return Err(Error::Endpoint);
        }
        return Ok(vec![Candidate {
            addr,
            route: Route::Manual,
        }]);
    }
    if port == 0 {
        return Err(Error::Endpoint);
    }
    let mut out = Vec::<Candidate>::new();
    let mut add = |ip, route| {
        let addr = SocketAddr::new(ip, port);
        if usable(addr) && !ip.is_loopback() && !out.iter().any(|c| c.addr == addr) {
            out.push(Candidate { addr, route })
        }
    };
    for &ip in v6 {
        if ip.segments()[0] & 0xe000 == 0x2000
            && ip.segments()[..2] != [0x2001, 0xdb8]
            && ip.segments()[0] & 0xfff0 != 0x3ff0
        {
            add(ip.into(), Route::GlobalV6)
        }
    }
    for &(peer, local, prefix) in lan {
        if !(1..=31).contains(&prefix) || peer == local || local.is_unspecified() {
            continue;
        }
        let mask = u32::MAX << (32 - prefix);
        let host = u32::from(peer) & !mask;
        if (prefix == 31 || host != 0 && host != !mask)
            && u32::from(peer) & mask == u32::from(local) & mask
        {
            add(peer.into(), Route::Lan)
        }
    }
    for &ip in mesh {
        add(ip, Route::Mesh)
    }
    if out.is_empty() {
        return Err(Error::Endpoint);
    }
    Ok(out)
}
async fn race<T, F, Fut>(options: &[Candidate], dial: F) -> Result<(Candidate, T), Error>
where
    T: Send + 'static,
    F: Fn(SocketAddr) -> Fut + Send + Copy + 'static,
    Fut: Future<Output = io::Result<T>> + Send + 'static,
{
    let Some(first) = options.first() else {
        return Err(Error::Endpoint);
    };
    if options
        .iter()
        .any(|c| !usable(c.addr) || c.addr.port() != first.addr.port())
    {
        return Err(Error::Endpoint);
    }
    let mut list = options.to_vec();
    list.sort_by_key(|c| c.route);
    let mut seen = std::collections::HashSet::new();
    list.retain(|c| seen.insert(c.addr));
    let mut tasks = JoinSet::new();
    let start = Instant::now();
    let overall_deadline = start + OVERALL;
    let mut pending = HashMap::new();
    for (i, c) in list.into_iter().take(20).enumerate() {
        let launch = start + STAGGER * i as u32;
        pending.insert(i, (c.route, launch));
        tasks.spawn(async move {
            sleep_until(launch).await;
            let sent = Instant::now();
            let result = timeout(PER_ROUTE, dial(c.addr)).await;
            (i, c, sent.elapsed(), result)
        });
    }
    let mut best: Option<((Route, Duration), Candidate, T)> = None;
    let handle_outcome = |idx: usize,
                          c: Candidate,
                          rtt: Duration,
                          result: Result<io::Result<T>, tokio::time::error::Elapsed>,
                          pending: &mut HashMap<usize, (Route, Instant)>,
                          best: &mut Option<((Route, Duration), Candidate, T)>|
     -> Result<(), Error> {
        pending.remove(&idx);
        match result {
            Ok(Ok(stream)) => {
                if best
                    .as_ref()
                    .is_none_or(|(rank, _, _)| *rank > (c.route, rtt))
                {
                    *best = Some(((c.route, rtt), c, stream));
                }
                Ok(())
            }
            Err(_) => Ok(()),
            Ok(Err(e))
                if matches!(
                    e.kind(),
                    io::ErrorKind::TimedOut | io::ErrorKind::ConnectionRefused
                ) =>
            {
                Ok(())
            }
            Ok(Err(_)) if best.is_some() => Ok(()),
            Ok(Err(_)) => Err(Error::Transport),
        }
    };

    while !pending.is_empty() {
        let deadline = if let Some(((best_route, best_rtt), _, _)) = &best {
            if best_rtt.is_zero() {
                break;
            }
            let now = Instant::now();
            let Some(cutoff) = pending
                .values()
                .filter(|(route, _)| *route == *best_route)
                .map(|(_, launch)| {
                    (*launch + *best_rtt)
                        .min(*launch + PER_ROUTE)
                        .min(overall_deadline)
                })
                .filter(|&cutoff| cutoff > now)
                .max()
            else {
                break;
            };
            cutoff
        } else {
            overall_deadline
        };

        let result = tokio::time::timeout_at(deadline, tasks.join_next()).await;
        let Ok(Some(Ok((idx, c, rtt, outcome)))) = result else {
            break;
        };
        handle_outcome(idx, c, rtt, outcome, &mut pending, &mut best)?;
        while let Some(Ok((idx, c, rtt, outcome))) = tasks.try_join_next() {
            handle_outcome(idx, c, rtt, outcome, &mut pending, &mut best)?;
        }
    }
    // JoinSet drop aborts pending sockets before any SSH handshake starts.
    drop(tasks);
    best.map(|(_, c, s)| (c, s)).ok_or(Error::Offline)
}
pub async fn race_tcp(options: &[Candidate]) -> Result<(Candidate, TcpStream), Error> {
    race(options, TcpStream::connect).await
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct Presented {
    pub device_id: String,
    pub address: SocketAddr,
    pub fingerprint: String,
    pub algorithm: String,
}
/// Logical destination before routing. A connector may use a local bridge
/// internally, but must never substitute its address or port here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshTargetEndpoint {
    pub device_id: Option<String>,
    pub host: String,
    pub port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum HostKeyIdentity {
    MoonDropDevice {
        device_id: String,
        ssh_port: u16,
    },
    DirectHost {
        canonical_host: String,
        ssh_port: u16,
    },
}

fn canonical_host(raw: &str) -> Result<String, Error> {
    let host = raw.strip_suffix('.').unwrap_or(raw).to_ascii_lowercase();
    let literal = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(&host);
    if let Ok(ip) = literal.parse::<IpAddr>() {
        let ip = ip.to_canonical();
        if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
            return Err(Error::Endpoint);
        }
        return Ok(ip.to_string());
    }
    if host.len() > 253
        || host == "localhost"
        || host.ends_with(".localhost")
        || host
            .split('.')
            .all(|s| s.parse::<u32>().is_ok() || s.starts_with("0x"))
        || host.split('.').any(|s| {
            s.is_empty()
                || s.len() > 63
                || s.starts_with('-')
                || s.ends_with('-')
                || !s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err(Error::Endpoint);
    }
    Ok(host)
}

impl HostKeyIdentity {
    pub fn validate(&self) -> Result<(), Error> {
        match self {
            Self::MoonDropDevice {
                device_id,
                ssh_port,
            } => {
                if *ssh_port == 0
                    || device_id.is_empty()
                    || device_id.contains([':', '\0'])
                    || device_id.chars().any(char::is_whitespace)
                    || device_id.parse::<IpAddr>().is_ok()
                    || device_id
                        .trim_end_matches('.')
                        .eq_ignore_ascii_case("localhost")
                {
                    return Err(Error::Endpoint);
                }
            }
            Self::DirectHost {
                canonical_host: host,
                ssh_port,
            } => {
                if *ssh_port == 0 || canonical_host(host)? != *host {
                    return Err(Error::Endpoint);
                }
            }
        }
        Ok(())
    }
}
impl SshTargetEndpoint {
    pub fn identity(&self) -> Result<HostKeyIdentity, Error> {
        let host = canonical_host(&self.host)?;
        let id = match &self.device_id {
            Some(device_id) => HostKeyIdentity::MoonDropDevice {
                device_id: device_id.clone(),
                ssh_port: self.port,
            },
            None => HostKeyIdentity::DirectHost {
                canonical_host: host,
                ssh_port: self.port,
            },
        };
        id.validate()?;
        Ok(id)
    }
}

pub trait SshStream: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> SshStream for T {}
pub type ConnectFuture<'a> =
    std::pin::Pin<Box<dyn Future<Output = Result<Box<dyn SshStream>, Error>> + Send + 'a>>;

/// Dropping the future must cancel the dial and release any bridge.
pub trait StreamConnector: Send + Sync {
    fn connect<'a>(&'a self, target: &'a SshTargetEndpoint) -> ConnectFuture<'a>;
}

/// Direct TCP adapter over prevalidated candidates for this one logical target.
pub struct TcpConnector {
    pub target: SshTargetEndpoint,
    pub candidates: Vec<Candidate>,
}
impl StreamConnector for TcpConnector {
    fn connect<'a>(&'a self, target: &'a SshTargetEndpoint) -> ConnectFuture<'a> {
        Box::pin(async move {
            target.identity()?;
            if target != &self.target
                || self
                    .candidates
                    .iter()
                    .any(|c| c.addr.port() != target.port || c.addr.ip().is_loopback())
            {
                return Err(Error::Endpoint);
            }
            let (_, stream) = race_tcp(&self.candidates).await?;
            Ok(Box::new(stream) as Box<dyn SshStream>)
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct HostKey {
    pub algorithm: String,
    pub fingerprint: String,
}

/// Persistent, account-scoped TOFU. A missing entry is distinct from an I/O
/// error. Compare and write atomically. None means first use only. A different
/// key requires explicit retrust with the exact previously observed key.
pub trait HostKeyStore: Send + Sync {
    fn lookup(&self, identity: &HostKeyIdentity) -> Result<Option<HostKey>, Error>;
    fn pin(
        &self,
        identity: &HostKeyIdentity,
        key: &HostKey,
        previous: Option<&HostKey>,
    ) -> Result<(), Error>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CredentialKind {
    Password,
    PrivateKey,
}

pub enum SshCredential {
    Password(Zeroizing<String>),
    PrivateKey {
        bytes: Zeroizing<Vec<u8>>,
        passphrase: Option<Zeroizing<String>>,
    },
}

/// Only requested after checking the host key. Providers must scope secrets
/// to the active account, target, username and explicitly selected method.
pub trait SshCredentialProvider: Send + Sync {
    fn credential(
        &self,
        identity: &HostKeyIdentity,
        user: &str,
        kind: CredentialKind,
    ) -> Result<SshCredential, Error>;
}

// Keep reading and writing existing Windows records. A logical pin has no
// transport address, so it never needs a synthetic IP or bridge port.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub(crate) enum StoredPin {
    Addressed(Presented),
    Logical {
        identity: HostKeyIdentity,
        key: HostKey,
    },
}

impl Presented {
    fn identity(&self) -> Result<HostKeyIdentity, Error> {
        windows_identity(&self.device_id, self.address.port())
    }
    fn key(&self) -> HostKey {
        HostKey {
            algorithm: self.algorithm.clone(),
            fingerprint: self.fingerprint.clone(),
        }
    }
}
impl StoredPin {
    fn key(&self) -> HostKey {
        match self {
            Self::Addressed(p) => p.key(),
            Self::Logical { key, .. } => key.clone(),
        }
    }
}
type Pins = HashMap<HostKeyIdentity, StoredPin>;
#[derive(Default, Clone)]
pub struct HostKeys(
    Arc<Mutex<Pins>>,
    #[cfg(windows)] Option<Arc<crate::cred_store::CredentialStore>>,
);
impl HostKeys {
    /// Open once per user process, then clone the shared store. A corrupted
    /// store is a hard error, never an implicit first-use reset.
    #[cfg(windows)]
    pub fn open(dir: &std::path::Path) -> Result<Self, Error> {
        let store = crate::cred_store::CredentialStore::new(dir).map_err(|_| Error::Store)?;
        let mut result = Self::default();
        for record in store.read_pins().map_err(|_| Error::Store)? {
            match record {
                StoredPin::Addressed(p) => result.confirm(p)?,
                StoredPin::Logical { identity, key } => result.pin(&identity, &key, None)?,
            }
        }
        result.1 = Some(Arc::new(store));
        Ok(result)
    }
    fn commit(
        &self,
        id: &HostKeyIdentity,
        record: StoredPin,
        previous: Option<&HostKey>,
    ) -> Result<(), Error> {
        id.validate()?;
        let key = record.key();
        if key.algorithm.trim().is_empty()
            || !key.fingerprint.starts_with("SHA256:")
            || key.fingerprint.len() <= 7
        {
            return Err(Error::Store);
        }
        let mut pins = self.0.lock().map_err(|_| Error::Store)?;
        let old = pins.get(id).map(StoredPin::key);
        if old.as_ref() == Some(&key) {
            return Ok(());
        }
        if old.as_ref() != previous {
            return Err(Error::Mismatch(key));
        }
        #[cfg(windows)]
        if let Some(store) = &self.1 {
            let mut next: Vec<_> = pins
                .iter()
                .filter_map(|(k, v)| (k != id).then_some(v))
                .collect();
            next.push(&record);
            store.write_pins(&next).map_err(|_| Error::Store)?;
        }
        pins.insert(id.clone(), record);
        Ok(())
    }
    /// Compatibility view of Windows records with concrete socket addresses.
    pub fn snapshot(&self) -> Result<Vec<Presented>, Error> {
        Ok(self
            .0
            .lock()
            .map_err(|_| Error::Store)?
            .values()
            .filter_map(|p| match p {
                StoredPin::Addressed(p) => Some(p.clone()),
                StoredPin::Logical { .. } => None,
            })
            .collect())
    }
    fn save_presented(&self, p: Presented, previous: Option<&HostKey>) -> Result<(), Error> {
        if !usable(p.address) {
            return Err(Error::Store);
        }
        self.commit(&p.identity()?, StoredPin::Addressed(p.clone()), previous)
            .map_err(|err| match err {
                Error::Mismatch(_) => Error::Changed(Box::new(p)),
                other => other,
            })
    }
    /// Restore from trusted local state or call after independent confirmation.
    pub fn confirm(&self, p: Presented) -> Result<(), Error> {
        self.save_presented(p, None)
    }
    pub fn explicit_retrust(&self, old_fingerprint: &str, p: Presented) -> Result<(), Error> {
        let old = self.lookup(&p.identity()?)?.ok_or(Error::Store)?;
        if old.fingerprint != old_fingerprint {
            return Err(Error::Store);
        }
        self.save_presented(p, Some(&old))
    }
    #[cfg(test)]
    fn check(&self, p: Presented) -> Result<(), Error> {
        match self.lookup(&p.identity()?)? {
            None => Err(Error::Untrusted(Box::new(p))),
            Some(old) if old == p.key() => Ok(()),
            Some(_) => Err(Error::Changed(Box::new(p))),
        }
    }
}
impl HostKeyStore for HostKeys {
    fn lookup(&self, id: &HostKeyIdentity) -> Result<Option<HostKey>, Error> {
        id.validate()?;
        Ok(self
            .0
            .lock()
            .map_err(|_| Error::Store)?
            .get(id)
            .map(StoredPin::key))
    }
    fn pin(
        &self,
        id: &HostKeyIdentity,
        key: &HostKey,
        previous: Option<&HostKey>,
    ) -> Result<(), Error> {
        self.commit(
            id,
            StoredPin::Logical {
                identity: id.clone(),
                key: key.clone(),
            },
            previous,
        )
    }
}
/// Per-connection SSH host-key confirmation options.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SshOptions {
    /// Approved host key fingerprint (`SHA256:...`) verified for an exact match
    /// against the server's actually presented host key inside
    /// `Handler::check_server_key` before writing `.pins`.
    pub expected_fingerprint: Option<String>,
    /// When `true`, allows replacing an already-pinned differing host key only
    /// when `expected_fingerprint` matches the server's presented key exactly.
    /// Defaults to `false` (first-use TOFU confirmation only).
    pub allow_retrust: bool,
}

impl SshOptions {
    /// Confirm a first-use (TOFU) host key only if the server's presented
    /// fingerprint matches `fingerprint` exactly.
    pub fn trust_tofu(fingerprint: impl Into<String>) -> Self {
        Self {
            expected_fingerprint: Some(fingerprint.into()),
            allow_retrust: false,
        }
    }

    /// Confirm replacing a changed host key only if the server's presented
    /// fingerprint matches `fingerprint` exactly.
    pub fn retrust(fingerprint: impl Into<String>) -> Self {
        Self {
            expected_fingerprint: Some(fingerprint.into()),
            allow_retrust: true,
        }
    }
}

fn windows_identity(device: &str, port: u16) -> Result<HostKeyIdentity, Error> {
    if let Some(host) = device.strip_prefix("host:") {
        return Ok(HostKeyIdentity::DirectHost {
            canonical_host: canonical_host(host)?,
            ssh_port: port,
        });
    }
    Ok(HostKeyIdentity::MoonDropDevice {
        device_id: device.to_owned(),
        ssh_port: port,
    })
}

#[derive(Clone)]
struct Handler {
    previous: Option<HostKey>,
    approved: Arc<std::sync::OnceLock<HostKey>>,
    options: SshOptions,
    // Only the existing direct TCP API exposes a socket address to Windows UI.
    direct: Option<(String, SocketAddr)>,
}
impl Handler {
    // A concurrent confirmation may have invalidated the pre-dial snapshot.
    fn check_current(
        &self,
        store: &dyn HostKeyStore,
        id: &HostKeyIdentity,
        key: HostKey,
    ) -> Result<(), Error> {
        let current = store.lookup(id)?;
        if current != self.previous && current.as_ref() != Some(&key) {
            return Err(match self.presented(&key) {
                Some(p) => Error::Changed(Box::new(p)),
                None => Error::Mismatch(key),
            });
        }
        Ok(())
    }
    fn presented(&self, key: &HostKey) -> Option<Presented> {
        self.direct.as_ref().map(|(device, address)| Presented {
            device_id: device.clone(),
            address: *address,
            algorithm: key.algorithm.clone(),
            fingerprint: key.fingerprint.clone(),
        })
    }
    fn reject(&self, key: HostKey) -> Error {
        match (self.previous.is_some(), self.presented(&key)) {
            (true, Some(p)) => Error::Changed(Box::new(p)),
            (false, Some(p)) => Error::Untrusted(Box::new(p)),
            (true, None) => Error::Mismatch(key),
            (false, None) => Error::Unpinned(key),
        }
    }
}

impl client::Handler for Handler {
    type Error = Error;
    async fn check_server_key(&mut self, key: &PublicKeyOrCertificate) -> Result<bool, Error> {
        let PublicKeyOrCertificate::PublicKey { key, .. } = key else {
            return Err(Error::Transport);
        };
        let key = HostKey {
            fingerprint: key.fingerprint(HashAlg::Sha256).to_string(),
            algorithm: key.algorithm().to_string(),
        };
        let expected = self
            .options
            .expected_fingerprint
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let accepted = match &self.previous {
            Some(old) if old == &key => expected.is_none_or(|fp| fp == key.fingerprint),
            previous => {
                (previous.is_none() || self.options.allow_retrust)
                    && expected == Some(&key.fingerprint)
            }
        };
        // Rekeying must never switch the key accepted during the handshake.
        if !accepted || self.approved.get_or_init(|| key.clone()) != &key {
            return Err(self.reject(key));
        }
        Ok(true)
    }
}
pub enum Auth {
    Password(Zeroizing<String>),
    PrivateKey {
        path: PathBuf,
        passphrase: Option<Zeroizing<String>>,
    },
}
// Allocate once so growing the buffer cannot leave old plaintext allocations.
pub(crate) fn read_private_key(path: &std::path::Path) -> Result<Zeroizing<Vec<u8>>, Error> {
    use std::io::Read;
    const LIMIT: usize = 1024 * 1024;
    let file = std::fs::File::open(path).map_err(|_| Error::PrivateKey)?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(LIMIT + 1));
    file.take((LIMIT + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::PrivateKey)?;
    if bytes.is_empty() || bytes.len() > LIMIT {
        return Err(Error::PrivateKey);
    }
    Ok(bytes)
}

pub struct Session<E = Candidate> {
    handle: client::Handle<Handler>,
    channel: Channel<client::Msg>,
    pub endpoint: E,
    pub terminal: VtTerminal,
    initial_output: VecDeque<Zeroizing<Vec<u8>>>,
}
#[derive(Debug, PartialEq, Eq)]
pub enum Event {
    Output,
    Exit(u32),
    Eof,
    Closed,
}
#[derive(Debug, PartialEq, Eq)]
pub enum RawEvent {
    Output(Zeroizing<Vec<u8>>),
    Exit(u32),
    Eof,
    Closed,
}
async fn response(
    ch: &mut Channel<client::Msg>,
    vt: &mut VtTerminal,
    initial: &mut VecDeque<Zeroizing<Vec<u8>>>,
    initial_bytes: &mut usize,
) -> Result<(), Error> {
    loop {
        match ch.wait().await {
            Some(ChannelMsg::Success) => return Ok(()),
            Some(ChannelMsg::Data { data } | ChannelMsg::ExtendedData { data, .. }) => {
                if !data.is_empty() {
                    let next_total = initial_bytes
                        .checked_add(data.len())
                        .ok_or(Error::Request)?;
                    if next_total > QUEUE_LIMIT {
                        initial.clear();
                        vt.reset_and_zeroize();
                        return Err(Error::Request);
                    }
                    *initial_bytes = next_total;
                    vt.feed(&data);
                    initial.push_back(Zeroizing::new(data.to_vec()));
                }
            }
            Some(ChannelMsg::WindowAdjusted { .. }) => continue,
            _ => return Err(Error::Request),
        }
    }
}
impl Session {
    /// On Untrusted show the returned fingerprint, then reconnect via
    /// `Session::connect_with_options` with `SshOptions::trust_tofu(...)` (or
    /// confirm with `HostKeys::confirm` after an independent check). No retries.
    pub async fn connect(
        device: &str,
        options: &[Candidate],
        pins: &HostKeys,
        user: &str,
        auth: Auth,
        size: GridSize,
    ) -> Result<Self, Error> {
        Self::connect_with_options(
            device,
            options,
            pins,
            user,
            auth,
            size,
            SshOptions::default(),
        )
        .await
    }

    /// Connect with explicit per-connection `SshOptions`. When
    /// `ssh_options.expected_fingerprint` is supplied, the server's presented
    /// host key is verified for an exact match inside `check_server_key` before
    /// persisting to `HostKeys` (`.pins`).
    pub async fn connect_with_options(
        device: &str,
        options: &[Candidate],
        pins: &HostKeys,
        user: &str,
        auth: Auth,
        size: GridSize,
        ssh_options: SshOptions,
    ) -> Result<Self, Error> {
        if device.trim().is_empty() || user.trim().is_empty() {
            return Err(Error::Endpoint);
        }
        let (endpoint, stream) = race_tcp(options).await?;
        let id = windows_identity(device, endpoint.addr.port())?;
        let handler = Handler {
            previous: pins.lookup(&id)?,
            approved: Arc::default(),
            options: ssh_options,
            direct: Some((device.to_owned(), endpoint.addr)),
        };
        Self::establish(
            endpoint,
            Box::new(stream),
            handler,
            user,
            size,
            |h, key| async move {
                h.check_current(pins, &id, key)?;
                match auth {
                    Auth::Password(p) => Ok(SshCredential::Password(p)),
                    Auth::PrivateKey { path, passphrase } => {
                        let bytes = tokio::task::spawn_blocking(move || read_private_key(&path))
                            .await
                            .map_err(|_| Error::PrivateKey)??;
                        Ok(SshCredential::PrivateKey { bytes, passphrase })
                    }
                }
            },
            |h, key| {
                pins.save_presented(h.presented(key).ok_or(Error::Store)?, h.previous.as_ref())
            },
        )
        .await
    }

    /// Inject a logical transport and per-account stores. The connector controls
    /// routing; the endpoint and host-key identity always describe the remote.
    #[allow(clippy::too_many_arguments)]
    pub async fn connect_with_provider(
        target: SshTargetEndpoint,
        connector: &dyn StreamConnector,
        pins: &dyn HostKeyStore,
        user: &str,
        credentials: Arc<dyn SshCredentialProvider>,
        kind: CredentialKind,
        size: GridSize,
        options: SshOptions,
    ) -> Result<Session<SshTargetEndpoint>, Error> {
        if user.trim().is_empty() {
            return Err(Error::Endpoint);
        }
        let id = target.identity()?;
        let handler = Handler {
            previous: pins.lookup(&id)?,
            approved: Arc::default(),
            options,
            direct: None,
        };
        let stream = timeout(OVERALL, connector.connect(&target))
            .await
            .map_err(|_| Error::Offline)??;
        let requested = id.clone();
        let name = user.to_owned();
        Session::establish(
            target,
            stream,
            handler,
            user,
            size,
            |h, key| async move {
                h.check_current(pins, &requested, key)?;
                let secret = tokio::task::spawn_blocking(move || {
                    credentials.credential(&requested, &name, kind)
                })
                .await
                .map_err(|_| Error::Store)??;
                match (kind, &secret) {
                    (CredentialKind::Password, SshCredential::Password(_))
                    | (CredentialKind::PrivateKey, SshCredential::PrivateKey { .. }) => Ok(secret),
                    _ => Err(Error::Authentication),
                }
            },
            |h, key| pins.pin(&id, key, h.previous.as_ref()),
        )
        .await
    }
}

impl<E> Session<E> {
    async fn establish<F: Future<Output = Result<SshCredential, Error>>>(
        endpoint: E,
        stream: Box<dyn SshStream>,
        handler: Handler,
        user: &str,
        size: GridSize,
        credential: impl FnOnce(Handler, HostKey) -> F,
        persist: impl FnOnce(&Handler, &HostKey) -> Result<(), Error>,
    ) -> Result<Self, Error> {
        let mut config = client::Config::default();
        config
            .preferred
            .key
            .to_mut()
            .retain(|a| !matches!(a, Algorithm::Rsa { hash: None }));
        let mut handle = timeout(
            HANDSHAKE,
            client::connect_stream(Arc::new(config), stream, handler.clone()),
        )
        .await
        .map_err(|_| Error::Transport)??;
        let approved = handler.approved.get().ok_or(Error::Store)?;
        let authorized = timeout(HANDSHAKE, async {
            match credential(handler.clone(), approved.clone()).await? {
                SshCredential::Password(p) => Ok::<_, Error>(
                    handle
                        .authenticate_password(user, p.as_str())
                        .await?
                        .success(),
                ),
                SshCredential::PrivateKey { bytes, passphrase } => {
                    let key = tokio::task::spawn_blocking(move || {
                        decode_secret_key(
                            std::str::from_utf8(&bytes).map_err(|_| Error::PrivateKey)?,
                            passphrase.as_ref().map(|p| p.as_str()),
                        )
                        .map_err(|_| Error::PrivateKey)
                    })
                    .await
                    .map_err(|_| Error::PrivateKey)??;
                    let hash = if matches!(key.algorithm(), Algorithm::Rsa { .. }) {
                        Some(
                            handle
                                .best_supported_rsa_hash()
                                .await?
                                .flatten()
                                .ok_or(Error::PrivateKey)?,
                        )
                    } else {
                        None
                    };
                    Ok(handle
                        .authenticate_publickey(
                            user,
                            PrivateKeyWithHashAlg::new(Arc::new(key), hash),
                        )
                        .await?
                        .success())
                }
            }
        })
        .await
        .map_err(|_| Error::Transport)??;
        if !authorized {
            return Err(Error::Authentication);
        }
        persist(&handler, approved)?;
        let mut terminal = VtTerminal::new(size);
        let mut initial_output = VecDeque::new();
        let mut initial_output_bytes = 0usize;
        let channel = timeout(HANDSHAKE, async {
            let mut ch = handle.channel_open_session().await?;
            ch.request_pty(
                true,
                "xterm-256color",
                size.cols().into(),
                size.rows().into(),
                0,
                0,
                &[],
            )
            .await?;
            response(
                &mut ch,
                &mut terminal,
                &mut initial_output,
                &mut initial_output_bytes,
            )
            .await?;
            ch.request_shell(true).await?;
            response(
                &mut ch,
                &mut terminal,
                &mut initial_output,
                &mut initial_output_bytes,
            )
            .await?;
            Ok::<_, Error>(ch)
        })
        .await
        .map_err(|_| Error::Request)??;
        Ok(Self {
            handle,
            channel,
            endpoint,
            terminal,
            initial_output,
        })
    }
    pub async fn send(&self, data: &[u8]) -> Result<(), Error> {
        if data.is_empty() || data.len() > DATA_LIMIT {
            return Err(Error::Request);
        }
        self.channel.data(data).await?;
        Ok(())
    }
    pub async fn resize(&mut self, size: GridSize) -> Result<(), Error> {
        self.channel
            .window_change(size.cols().into(), size.rows().into(), 0, 0)
            .await?;
        self.terminal.resize(size);
        Ok(())
    }
    pub async fn recv(&mut self) -> Result<Event, Error> {
        self.initial_output.clear();
        loop {
            match self.channel.wait().await {
                Some(ChannelMsg::Data { data } | ChannelMsg::ExtendedData { data, .. }) => {
                    self.terminal.feed(&data);
                    return Ok(Event::Output);
                }
                Some(ChannelMsg::ExitStatus { exit_status }) => {
                    return Ok(Event::Exit(exit_status));
                }
                Some(ChannelMsg::Eof) => return Ok(Event::Eof),
                Some(ChannelMsg::Close) | None => return Ok(Event::Closed),
                Some(ChannelMsg::Failure) => return Err(Error::Request),
                _ => continue,
            }
        }
    }
    /// Receives raw stdout/stderr bytes alongside Exit/Eof/Closed events so
    /// downstream transports forward authentic byte streams instead of screen snapshots.
    pub async fn recv_raw(&mut self) -> Result<RawEvent, Error> {
        if let Some(bytes) = self.initial_output.pop_front() {
            return Ok(RawEvent::Output(bytes));
        }
        loop {
            match self.channel.wait().await {
                Some(ChannelMsg::Data { data } | ChannelMsg::ExtendedData { data, .. }) => {
                    self.terminal.feed(&data);
                    return Ok(RawEvent::Output(Zeroizing::new(data.to_vec())));
                }
                Some(ChannelMsg::ExitStatus { exit_status }) => {
                    return Ok(RawEvent::Exit(exit_status));
                }
                Some(ChannelMsg::Eof) => return Ok(RawEvent::Eof),
                Some(ChannelMsg::Close) | None => return Ok(RawEvent::Closed),
                Some(ChannelMsg::Failure) => return Err(Error::Request),
                _ => continue,
            }
        }
    }
    pub async fn eof(&self) -> Result<(), Error> {
        self.channel.eof().await?;
        Ok(())
    }
    pub async fn close(mut self) -> Result<(), Error> {
        self.initial_output.clear();
        self.terminal.reset_and_zeroize();
        let _ = self.channel.close().await;
        self.handle
            .disconnect(russh::Disconnect::ByApplication, "", "")
            .await?;
        Ok(())
    }
}

#[cfg(test)]
mod u_t04 {
    use super::*;
    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }
    fn options() -> [Candidate; 3] {
        [
            Candidate {
                route: Route::GlobalV6,
                addr: addr("[::1]:22"),
            },
            Candidate {
                route: Route::Lan,
                addr: addr("127.0.0.2:22"),
            },
            Candidate {
                route: Route::Mesh,
                addr: addr("127.0.0.3:22"),
            },
        ]
    }
    #[test]
    fn ordering_dedup_subnet_and_override() {
        let v = "2606:4700::1".parse().unwrap();
        let peer = Ipv4Addr::new(192, 168, 0, 2);
        let local = Ipv4Addr::new(192, 168, 0, 1);
        let list = candidates(
            22,
            None,
            &[v, v, Ipv6Addr::UNSPECIFIED, Ipv6Addr::LOCALHOST],
            &[
                (peer, local, 24),
                (Ipv4Addr::new(192, 168, 7, 3), local, 24),
            ],
            &[peer.into(), IpAddr::V4(Ipv4Addr::new(100, 81, 0, 2))],
        )
        .unwrap();
        assert_eq!(
            list.iter().map(|c| c.route).collect::<Vec<_>>(),
            [Route::GlobalV6, Route::Lan, Route::Mesh]
        );
        assert_eq!(list[0].addr.to_string(), "[2606:4700::1]:22");
        let override_addr = addr("[::1]:2222");
        assert_eq!(
            candidates(22, Some(override_addr), &[v], &[], &[]).unwrap(),
            [Candidate {
                route: Route::Manual,
                addr: override_addr
            }]
        );
        for bad in [
            "0.0.0.0:22",
            "[::]:22",
            "[fe80::1]:22",
            "[ff02::2]:22",
            "224.0.0.1:22",
            "127.0.0.1:0",
        ] {
            assert!(candidates(22, Some(addr(bad)), &[], &[], &[]).is_err())
        }
    }
    #[tokio::test(start_paused = true)]
    async fn same_priority_racing_selects_lowest_rtt_within_deadline() {
        let a = Candidate {
            route: Route::Lan,
            addr: addr("127.0.0.10:22"),
        };
        let b = Candidate {
            route: Route::Lan,
            addr: addr("127.0.0.11:22"),
        };
        let c = Candidate {
            route: Route::Lan,
            addr: addr("127.0.0.12:22"),
        };

        // Audit T-05 boundary: A starts at 0ms with 300ms RTT (finishes 300ms),
        // B starts at 250ms with 60ms RTT (finishes 310ms) -> must select B at 310ms.
        let start = Instant::now();
        let (winner, _) = race(&[a, b], |target| async move {
            let rtt = if target.ip() == IpAddr::V4(Ipv4Addr::new(127, 0, 0, 10)) {
                Duration::from_millis(300)
            } else {
                Duration::from_millis(60)
            };
            tokio::time::sleep(rtt).await;
            Ok(())
        })
        .await
        .unwrap();
        assert_eq!(winner, b);
        assert_eq!(start.elapsed(), Duration::from_millis(310));

        // When B cannot beat A's 100ms RTT (starts at 250ms, cutoff = 350ms, B needs 500ms),
        // stop waiting at cutoff (350ms) and return A without waiting until 750ms.
        let start = Instant::now();
        let (winner, _) = race(&[a, b], |target| async move {
            let rtt = if target.ip() == IpAddr::V4(Ipv4Addr::new(127, 0, 0, 10)) {
                Duration::from_millis(100)
            } else {
                Duration::from_millis(500)
            };
            tokio::time::sleep(rtt).await;
            Ok(())
        })
        .await
        .unwrap();
        assert_eq!(winner, a);
        assert_eq!(start.elapsed(), Duration::from_millis(350));

        // Three same-tier candidates: A(0ms/400ms), B(250ms/200ms), C(500ms/50ms) -> C at 550ms.
        let start = Instant::now();
        let (winner, _) = race(&[a, b, c], |target| async move {
            let rtt = match target.ip() {
                IpAddr::V4(ip) if ip.octets()[3] == 10 => Duration::from_millis(400),
                IpAddr::V4(ip) if ip.octets()[3] == 11 => Duration::from_millis(200),
                _ => Duration::from_millis(50),
            };
            tokio::time::sleep(rtt).await;
            Ok(())
        })
        .await
        .unwrap();
        assert_eq!(winner, c);
        assert_eq!(start.elapsed(), Duration::from_millis(550));

        // Respect overall 5-second cap even when many stalled same-tier candidates remain.
        let list: Vec<_> = (10..30)
            .map(|i| Candidate {
                route: Route::Lan,
                addr: SocketAddr::from(([127, 0, 0, i], 22)),
            })
            .collect();
        let start = Instant::now();
        let (winner, _) = race(&list, |target| async move {
            if target.ip() == IpAddr::V4(Ipv4Addr::new(127, 0, 0, 10)) {
                tokio::time::sleep(Duration::from_millis(1900)).await;
                Ok(())
            } else {
                std::future::pending().await
            }
        })
        .await
        .unwrap();
        assert_eq!(winner, list[0]);
        assert_eq!(start.elapsed(), OVERALL);
    }

    #[tokio::test(start_paused = true)]
    async fn ipv6_stalled_lan_refused_mesh_connected() {
        let start = Instant::now();
        let (c, _) = race(&options(), |a| async move {
            if a.is_ipv6() {
                return std::future::pending().await;
            }
            if a == options()[1].addr {
                return Err(io::ErrorKind::ConnectionRefused.into());
            }
            Ok(())
        })
        .await
        .unwrap();
        assert_eq!(c.route, Route::Mesh);
        assert_eq!(start.elapsed(), STAGGER * 2)
    }
    #[tokio::test(start_paused = true)]
    async fn timeouts_and_fatal_transport() {
        let forever = |_| std::future::pending::<io::Result<()>>();
        let start = Instant::now();
        assert!(matches!(
            race(&options(), forever).await,
            Err(Error::Offline)
        ));
        assert_eq!(start.elapsed(), PER_ROUTE + STAGGER * 2);
        let list: Vec<_> = (1..=30)
            .map(|i| Candidate {
                route: Route::Lan,
                addr: SocketAddr::from(([127, 0, 0, i], 22)),
            })
            .collect();
        let start = Instant::now();
        assert!(race(&list, forever).await.is_err());
        assert_eq!(start.elapsed(), OVERALL);
        assert!(matches!(
            race(&options(), |_| async {
                Err::<(), _>(io::ErrorKind::PermissionDenied.into())
            })
            .await,
            Err(Error::Transport)
        ));
        assert!(matches!(
            race::<(), _, _>(&[], forever).await,
            Err(Error::Endpoint)
        ))
    }
    #[test]
    #[cfg(windows)]
    fn protected_host_key_persistence() {
        let dir = tempfile::tempdir().unwrap();
        let p = Presented {
            device_id: "device".into(),
            address: options()[0].addr,
            fingerprint: "SHA256:stored".into(),
            algorithm: "ssh-ed25519".into(),
        };
        HostKeys::open(dir.path())
            .unwrap()
            .confirm(p.clone())
            .unwrap();
        let db = HostKeys::open(dir.path()).unwrap();
        assert!(db.check(p.clone()).is_ok());
        let mut changed = p.clone();
        changed.fingerprint = "SHA256:new".into();
        assert!(matches!(
            db.confirm(changed.clone()),
            Err(Error::Changed(_))
        ));
        db.explicit_retrust(&p.fingerprint, changed.clone())
            .unwrap();
        assert!(HostKeys::open(dir.path()).unwrap().check(changed).is_ok());
        let file = dir
            .path()
            .read_dir()
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        std::fs::write(file, b"tampered").unwrap();
        assert!(matches!(HostKeys::open(dir.path()), Err(Error::Store)))
    }
    #[test]
    fn trust_identity_across_aliases_and_port_isolation() {
        let pins = HostKeys::default();
        let mut p = Presented {
            device_id: "d".into(),
            address: options()[0].addr,
            fingerprint: "SHA256:test".into(),
            algorithm: "ssh-ed25519".into(),
        };
        assert!(matches!(pins.check(p.clone()), Err(Error::Untrusted(_))));
        pins.confirm(p.clone()).unwrap();
        p.address = options()[1].addr;
        assert!(pins.check(p.clone()).is_ok());
        p.address.set_port(2222);
        assert!(matches!(pins.check(p.clone()), Err(Error::Untrusted(_))));
        p.address.set_port(22);
        p.fingerprint = "SHA256:other".into();
        assert!(matches!(pins.check(p.clone()), Err(Error::Changed(_))));
        assert!(pins.explicit_retrust("wrong", p).is_err())
    }
}
