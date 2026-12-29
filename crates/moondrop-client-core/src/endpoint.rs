use crate::{StreamRouteKind, TunnelObservation};
use anyhow::{ensure, Result};
use futures_util::future::BoxFuture;
use moondrop_core::{
    crypto,
    protocol::{DeviceSummary, PeerPingResponse},
};
use moondrop_mesh::{
    BridgeEndpoint, SessionTcpBridge, SessionUdpBridge, UserspaceDataPlane, UserspaceUdpSocket,
};
use moondrop_terminal::ssh::SshStream;
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    ops::Deref,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{TcpStream, UdpSocket},
    time::timeout,
};
use tokio_util::sync::CancellationToken;

pub(crate) const DIAL: Duration = Duration::from_secs(8);
pub(crate) fn valid_port(port: u16) -> bool {
    !matches!(port, 0 | 47990)
}
fn invalid() -> io::Error {
    io::ErrorKind::PermissionDenied.into()
}
fn stale() -> io::Error {
    io::ErrorKind::ConnectionAborted.into()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct CapturePorts {
    pub nvhttp: u16,
    pub nvhttps: u16,
    pub video: u16,
    pub enet: u16,
    pub audio: u16,
    pub rtsp: u16,
}
impl CapturePorts {
    pub fn new(base: u16) -> Result<Self> {
        let port = |offset: i16| {
            base.checked_add_signed(offset)
                .filter(|p| valid_port(*p))
                .ok_or_else(invalid)
        };
        Ok(Self {
            nvhttp: port(0)?,
            nvhttps: port(-5)?,
            video: port(9)?,
            enet: port(10)?,
            audio: port(11)?,
            rtsp: port(21)?,
        })
    }
}

/// Read-only projection. No mutable dereference or unchecked constructor.
#[derive(Clone, Debug)]
pub struct PeerIdentity {
    pub device_id: String,
    pub logical_ip: IpAddr,
    pub transfer_port: u16,
    pub quic_port: Option<u16>,
    pub capture_ports: CapturePorts,
    pub daemon_cert_sha256: String,
    pub capture_server_id: Option<String>,
    pub capture_cert_pin: Option<String>,
    pub proof_pubkey_b64: Option<String>,
}
#[derive(Clone, Debug)]
pub struct VerifiedPeerEndpoint(Arc<PeerIdentity>);
impl Deref for VerifiedPeerEndpoint {
    type Target = PeerIdentity;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
impl VerifiedPeerEndpoint {
    /// Only use an authenticated directory entry. Until pinned ping completes
    /// neither capture nor UDP service discovery is available.
    pub fn from_summary(device: &DeviceSummary, ip: IpAddr, ports: CapturePorts) -> Result<Self> {
        ensure!(
            !device.device_id.trim().is_empty() && valid_port(device.transfer_port),
            "invalid peer"
        );
        ensure!(
            !ip.is_unspecified()
                && !ip.is_loopback()
                && !ip.is_multicast()
                && ip.to_canonical() == ip,
            "invalid logical host"
        );
        ensure!(
            CapturePorts::new(ports.nvhttp)? == ports,
            "inconsistent capture offsets"
        );
        crypto::PinnedCertVerifier::new([&device.cert_sha256])?;
        if let Some(key) = &device.proof_pubkey_b64 {
            crypto::validate_proof_pubkey_b64(key)?;
        }
        Ok(Self(Arc::new(PeerIdentity {
            device_id: device.device_id.clone(),
            logical_ip: ip,
            transfer_port: device.transfer_port,
            daemon_cert_sha256: device.cert_sha256.to_ascii_lowercase(),
            quic_port: None,
            capture_ports: ports,
            capture_server_id: None,
            capture_cert_pin: None,
            proof_pubkey_b64: device.proof_pubkey_b64.clone(),
        })))
    }
    pub fn with_pinned_ping(&self, ping: &PeerPingResponse) -> Result<Self> {
        ensure!(ping.device_id == self.device_id, "wrong ping target");
        let mut target = (**self).clone();
        target.quic_port = ping.quic_port.filter(|p| valid_port(*p));
        target.capture_server_id = ping
            .capture_server_id
            .clone()
            .filter(|id| !id.trim().is_empty());
        ensure!(
            self.capture_server_id.is_none() || self.capture_server_id == target.capture_server_id,
            "capture identity changed"
        );
        Ok(Self(Arc::new(target)))
    }
    /// The pairing delegate has verified the SPKI from this capture certificate.
    pub fn with_capture_pin(&self, verified_spki: &str, leaf_pin: &str) -> Result<Self> {
        ensure!(
            self.capture_server_id.as_deref() == Some(verified_spki)
                && verified_spki
                    .strip_prefix("spki-")
                    .is_some_and(|digest| digest.len() == 64
                        && digest
                            .bytes()
                            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())),
            "capture identity mismatch"
        );
        crypto::PinnedCertVerifier::new([leaf_pin])?;
        let pin = leaf_pin.to_ascii_lowercase();
        ensure!(
            pin != self.daemon_cert_sha256
                && self.capture_cert_pin.as_ref().is_none_or(|p| p == &pin),
            "invalid capture pin"
        );
        let mut target = (**self).clone();
        target.capture_cert_pin = Some(pin);
        Ok(Self(Arc::new(target)))
    }
    pub fn transfer_addr(&self) -> SocketAddr {
        SocketAddr::new(self.logical_ip, self.transfer_port)
    }
}

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub enum Channel {
    Rtsp,
    Video,
    Audio,
    Enet,
    Quic(u16),
}
/// The native caller retains the pre-bound socket for the life of the lease.
#[derive(Clone, Copy, Debug)]
pub struct NativeChannel {
    pub channel: Channel,
    pub local_socket: SocketAddr,
}
enum Bridge {
    Direct,
    Tcp(SessionTcpBridge),
    Udp(SessionUdpBridge),
}
impl Bridge {
    fn addr(&self, remote: SocketAddr) -> SocketAddr {
        match self {
            Self::Direct => remote,
            Self::Tcp(b) => b.local_addr(),
            Self::Udp(b) => b.local_addr(),
        }
    }
}
struct Binding {
    remote: SocketAddr,
    local: SocketAddr,
    _bridge: Bridge,
}
type Bindings = Arc<Mutex<HashMap<Channel, Binding>>>;
pub struct NativeEndpointLease {
    generation: u64,
    channel: Channel,
    logical_remote: SocketAddr,
    dial: SocketAddr,
    cancel: CancellationToken,
    bindings: Bindings,
}
impl NativeEndpointLease {
    pub fn generation(&self) -> u64 {
        self.generation
    }
    pub fn channel(&self) -> Channel {
        self.channel
    }
    pub fn logical_remote(&self) -> SocketAddr {
        self.logical_remote
    }
    #[cfg(test)]
    pub(crate) fn redirect_for_test(&mut self, addr: SocketAddr) {
        self.dial = addr;
    }
    pub fn dial_addr(&self) -> io::Result<SocketAddr> {
        if self.cancel.is_cancelled() {
            Err(stale())
        } else {
            Ok(self.dial)
        }
    }
}
impl Drop for NativeEndpointLease {
    fn drop(&mut self) {
        if let Ok(mut map) = self.bindings.lock() {
            map.remove(&self.channel);
        }
    }
}

pub type TcpIo = Box<dyn SshStream>;
pub trait TransportProvider: Send + Sync {
    fn is_mesh(&self) -> bool;
    fn cancellation(&self, generation: u64) -> io::Result<CancellationToken>;
    fn connect_tcp(&self, generation: u64, remote: SocketAddr) -> BoxFuture<'_, io::Result<TcpIo>>;
    fn bind_udp(
        &self,
        generation: u64,
        local: SocketAddr,
    ) -> BoxFuture<'_, io::Result<RouteUdpSocket>>;
    fn prepare_native_endpoint(
        &self,
        generation: u64,
        channel: NativeChannel,
        logical_remote: SocketAddr,
    ) -> BoxFuture<'_, io::Result<NativeEndpointLease>>;
    fn cancel_generation(&self, generation: u64);
}

struct GuardedStream {
    io: TcpIo,
    token: CancellationToken,
    read_cancel: BoxFuture<'static, ()>,
    write_cancel: BoxFuture<'static, ()>,
}
impl AsyncRead for GuardedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.token.is_cancelled() || self.read_cancel.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(stale()));
        }
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}
impl AsyncWrite for GuardedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.token.is_cancelled() || self.write_cancel.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(stale()));
        }
        Pin::new(&mut self.io).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.token.is_cancelled() || self.write_cancel.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(stale()));
        }
        Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

enum UdpBackend {
    Os(UdpSocket),
    Mesh(UserspaceUdpSocket),
}
pub struct RouteUdpSocket {
    inner: UdpBackend,
    cancel: CancellationToken,
}
impl RouteUdpSocket {
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        match &self.inner {
            UdpBackend::Os(s) => s.local_addr(),
            UdpBackend::Mesh(s) => s.local_addr(),
        }
    }
    pub async fn send_to(&self, bytes: &[u8], dst: SocketAddr) -> io::Result<usize> {
        if !valid_port(dst.port()) {
            return Err(invalid());
        }
        tokio::select! {biased; _=self.cancel.cancelled()=>Err(stale()),r=async{ match &self.inner{
            UdpBackend::Os(s)=>s.send_to(bytes,dst).await,UdpBackend::Mesh(s)=>s.send_to(bytes,dst).await
        }}=>r}
    }
    pub async fn recv_from(&self, bytes: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        tokio::select! {biased;_=self.cancel.cancelled()=>Err(stale()),r=async{match &self.inner{
            UdpBackend::Os(s)=>s.recv_from(bytes).await,UdpBackend::Mesh(s)=>s.recv_from(bytes).await
        }}=>r}
    }
}

pub struct Direct;
pub struct Provider<B> {
    generation: u64,
    backend: B,
    cancel: CancellationToken,
    bindings: Bindings,
}
pub type DirectTransportProvider = Provider<Direct>;
pub type MeshDataPlaneTransportProvider = Provider<UserspaceDataPlane>;
impl DirectTransportProvider {
    pub fn new(generation: u64) -> Self {
        Self::init(generation, Direct)
    }
}
impl MeshDataPlaneTransportProvider {
    pub fn new(generation: u64, plane: UserspaceDataPlane) -> Self {
        Self::init(generation, plane)
    }
}
trait Backend: Send + Sync {
    fn mesh(&self) -> Option<&UserspaceDataPlane>;
}
impl Backend for Direct {
    fn mesh(&self) -> Option<&UserspaceDataPlane> {
        None
    }
}
impl Backend for UserspaceDataPlane {
    fn mesh(&self) -> Option<&UserspaceDataPlane> {
        Some(self)
    }
}
impl<B> Provider<B> {
    fn init(generation: u64, backend: B) -> Self {
        Self {
            generation,
            backend,
            cancel: CancellationToken::new(),
            bindings: Default::default(),
        }
    }
}
impl<B: Backend> TransportProvider for Provider<B> {
    fn is_mesh(&self) -> bool {
        self.backend.mesh().is_some()
    }
    fn cancellation(&self, g: u64) -> io::Result<CancellationToken> {
        if g != self.generation || self.cancel.is_cancelled() {
            Err(stale())
        } else {
            Ok(self.cancel.child_token())
        }
    }
    fn cancel_generation(&self, g: u64) {
        if g == self.generation {
            self.cancel.cancel();
            if let Ok(mut map) = self.bindings.lock() {
                map.clear();
            }
        }
    }
    fn connect_tcp(&self, g: u64, dst: SocketAddr) -> BoxFuture<'_, io::Result<TcpIo>> {
        Box::pin(async move {
            let token = self.cancellation(g)?;
            if !valid_port(dst.port()) {
                return Err(invalid());
            }
            let io: TcpIo = tokio::select! {biased;_=token.cancelled()=>return Err(stale()),r=timeout(DIAL,async{
                Ok::<TcpIo,io::Error>(match self.backend.mesh(){
                    Some(plane)=>Box::new(plane.connect_tcp(dst,DIAL).await?),
                    None=>Box::new(TcpStream::connect(dst).await?)
                })
            })=>r??};
            Ok(Box::new(GuardedStream {
                io,
                token: token.clone(),
                read_cancel: Box::pin(token.clone().cancelled_owned()),
                write_cancel: Box::pin(token.cancelled_owned()),
            }) as TcpIo)
        })
    }
    fn bind_udp(&self, g: u64, local: SocketAddr) -> BoxFuture<'_, io::Result<RouteUdpSocket>> {
        Box::pin(async move {
            let cancel = self.cancellation(g)?;
            let inner = tokio::select! {biased;_=cancel.cancelled()=>return Err(stale()),r=async{match self.backend.mesh(){
                Some(plane) if local.ip().is_unspecified()=>Ok(UdpBackend::Mesh(plane.bind_udp(local.port(),DIAL).await?)),
                Some(_)=>Err(invalid()),
                None=>Ok(UdpBackend::Os(UdpSocket::bind(local).await?))
            }}=>r?};
            Ok(RouteUdpSocket { inner, cancel })
        })
    }
    fn prepare_native_endpoint(
        &self,
        g: u64,
        native: NativeChannel,
        remote: SocketAddr,
    ) -> BoxFuture<'_, io::Result<NativeEndpointLease>> {
        Box::pin(async move {
            let cancel = self.cancellation(g)?;
            let NativeChannel {
                channel,
                local_socket: local,
            } = native;
            if !valid_port(remote.port())
                || remote.ip().is_loopback()
                || remote.ip().is_unspecified()
                || remote.ip().is_multicast()
                || !valid_port(local.port())
            {
                return Err(invalid());
            }
            // Reserve before the first await. Dropping the future releases the slot.
            {
                let mut map = self.bindings.lock().map_err(|_| stale())?;
                if cancel.is_cancelled() {
                    return Err(stale());
                }
                if map.contains_key(&channel)
                    || map.iter().any(|(c, b)| {
                        b.local == local
                            || (b.remote == remote
                                && !matches!((c, channel), (Channel::Quic(_), Channel::Quic(_))))
                    })
                {
                    return Err(io::ErrorKind::AddrInUse.into());
                }
                map.insert(
                    channel,
                    Binding {
                        local,
                        remote,
                        _bridge: Bridge::Direct,
                    },
                );
            }
            let mut lease = NativeEndpointLease {
                generation: g,
                channel,
                logical_remote: remote,
                dial: remote,
                cancel: cancel.clone(),
                bindings: self.bindings.clone(),
            };
            let bridge = if let Some(plane) = self.backend.mesh() {
                // The plane owns a separate lifetime. Allocate a unique plane-wide
                // slot, and keep the route identity in this generation's table.
                static SLOT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(1);
                let ep = BridgeEndpoint {
                    session_generation: plane.generation(),
                    channel: SLOT.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
                    local_socket: local,
                    logical_remote: remote,
                };
                tokio::select! {biased;_=cancel.cancelled()=>return Err(stale()),r=timeout(DIAL,async{
                    if channel==Channel::Rtsp {SessionTcpBridge::bind(plane,ep,DIAL).await.map(Bridge::Tcp)}
                    else {SessionUdpBridge::bind(plane,ep,DIAL).await.map(Bridge::Udp)}
                })=>r??}
            } else {
                Bridge::Direct
            };
            lease.dial = bridge.addr(remote);
            {
                let mut map = self.bindings.lock().map_err(|_| stale())?;
                if cancel.is_cancelled() {
                    return Err(stale());
                }
                map.get_mut(&channel).ok_or_else(stale)?._bridge = bridge;
            }
            Ok(lease)
        })
    }
}
#[derive(Clone)]
pub struct RouteSession {
    pub generation: u64,
    pub peer: VerifiedPeerEndpoint,
    pub kind: StreamRouteKind,
    pub observation: TunnelObservation,
    pub transport: Arc<dyn TransportProvider>,
}
impl RouteSession {
    pub fn token(&self) -> io::Result<CancellationToken> {
        self.transport.cancellation(self.generation)
    }
    pub fn cancel(&self) {
        self.transport.cancel_generation(self.generation)
    }
    pub async fn prepare_native_endpoint(
        &self,
        native: NativeChannel,
        remote: SocketAddr,
        session_url: Option<&str>,
    ) -> Result<NativeEndpointLease> {
        let result = async {
            self.token()?;
            ensure!(
                remote.ip() == self.peer.logical_ip && valid_port(remote.port()),
                "unauthorized destination"
            );
            match native.channel {
                Channel::Quic(p) => ensure!(
                    p == native.local_socket.port() && self.peer.quic_port == Some(remote.port()),
                    "unannounced QUIC"
                ),
                media => {
                    ensure!(
                        self.peer.capture_server_id.is_some()
                            && self.peer.capture_cert_pin.is_some(),
                        "unpaired capture"
                    );
                    let ports = self.peer.capture_ports;
                    if media == Channel::Rtsp {
                        ensure!(remote.port() == ports.rtsp, "unexpected RTSP port");
                        crate::nvhttp::validate_session_url(
                            session_url.unwrap_or_default(),
                            &self.peer.logical_ip.to_string(),
                            ports.rtsp,
                        )?;
                    } else {
                        ensure!(
                            ![
                                ports.nvhttp,
                                ports.nvhttps,
                                ports.rtsp,
                                self.peer.transfer_port
                            ]
                            .contains(&remote.port())
                                && self.peer.quic_port != Some(remote.port()),
                            "conflicting media port"
                        );
                    }
                }
            }
            Ok(self
                .transport
                .prepare_native_endpoint(self.generation, native, remote)
                .await?)
        }
        .await;
        if result.is_err() && !matches!(native.channel, Channel::Quic(_)) {
            self.cancel()
        }
        result
    }
    pub(crate) fn quic_bind_ip(&self) -> IpAddr {
        if self.transport.is_mesh() {
            Ipv4Addr::LOCALHOST.into()
        } else if self.peer.logical_ip.is_ipv6() {
            Ipv6Addr::UNSPECIFIED.into()
        } else {
            Ipv4Addr::UNSPECIFIED.into()
        }
    }
}
