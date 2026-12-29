use crate::{
    endpoint::{Channel, NativeChannel, NativeEndpointLease, RouteSession, DIAL},
    route_selector::{
        quic_endpoint,
        Failure::{self, *},
        QUIC_INITIAL,
    },
};
use anyhow::{ensure, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use moondrop_core::{crypto, protocol::PeerPingResponse};
use reqwest::{Client, Method, Version};
use rustls::{
    pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer},
    ClientConfig,
};
use std::{
    io::{self, IoSliceMut},
    net::{Ipv4Addr, SocketAddr},
    pin::Pin,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    time::timeout,
};
use uuid::Uuid;
use zeroize::Zeroizing;

pub(crate) fn safe_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 256
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}
pub struct DeviceIdentity {
    cert: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    fingerprint: String,
}
impl Drop for DeviceIdentity {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.key);
    }
}
impl DeviceIdentity {
    pub fn from_pem(cert: &str, key: &str) -> Result<Self> {
        let fingerprint = crypto::cert_pem_fingerprint_sha256(cert)?;
        let cert =
            CertificateDer::pem_slice_iter(cert.as_bytes()).collect::<Result<Vec<_>, _>>()?;
        let key = PrivateKeyDer::from_pem_slice(key.as_bytes())?;
        Ok(Self {
            cert,
            key,
            fingerprint,
        })
    }
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }
}
pub fn pinned_tls(
    route: &RouteSession,
    alpn: &[u8],
    identity: Option<&DeviceIdentity>,
) -> Result<ClientConfig> {
    let pins = [&route.peer.daemon_cert_sha256];
    let mut config = if let Some(id) = identity {
        #[allow(deprecated)]
        let provider = rustls::crypto::ring::default_provider();
        ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(crypto::PinnedCertVerifier::new(pins)?))
            .with_client_auth_cert(id.cert.clone(), id.key.clone_key())?
    } else {
        crypto::build_pinned_peer_tls_config(pins)?
    };
    config.alpn_protocols = vec![alpn.to_vec()];
    Ok(config)
}

#[derive(Clone)]
pub struct PeerClient {
    pub(crate) route: RouteSession,
}
impl PeerClient {
    pub fn new(route: RouteSession) -> Self {
        Self { route }
    }
    pub fn route(&self) -> &RouteSession {
        &self.route
    }
    pub async fn ping(&self, ticket: &str) -> Result<(Self, PeerPingResponse)> {
        let bytes = self
            .h2(ticket, Method::GET, "/p2p/v1/ping", None, 65536)
            .await?;
        let ping = serde_json::from_slice(&bytes)?;
        let peer = self.route.peer.with_pinned_ping(&ping)?;
        Ok((
            Self::new(RouteSession {
                peer,
                ..self.route.clone()
            }),
            ping,
        ))
    }
    pub(crate) async fn h2(
        &self,
        ticket: &str,
        method: Method,
        path: &str,
        body: Option<Vec<u8>>,
        limit: usize,
    ) -> Result<Vec<u8>> {
        let route = &self.route;
        let token = route.token()?;
        ensure!(
            path.starts_with("/p2p/v1/") && !ticket.trim().is_empty(),
            "invalid request"
        );
        let dst = route.peer.transfer_addr();
        let url = format!("https://{dst}{path}");
        let mut builder = Client::builder()
            .use_preconfigured_tls(pinned_tls(route, b"h2", None)?)
            .http2_prior_knowledge()
            .https_only(true)
            .no_proxy()
            .retry(reqwest::retry::never())
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(DIAL)
            .timeout(Duration::from_secs(30))
            .http2_initial_stream_window_size(512 * 1024)
            .http2_initial_connection_window_size(2 << 20);
        // reqwest has no stream injection API. A single-use authenticated CONNECT
        // hands only the TLS byte stream to the plane, never the bearer token.
        let relay = if route.transport.is_mesh() {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
            let secret = Uuid::new_v4().to_string();
            builder = builder.proxy(
                reqwest::Proxy::https(format!("http://{}", listener.local_addr()?))?
                    .basic_auth("route", &secret),
            );
            Some(forward_tls(route, dst, listener, secret))
        } else {
            None
        };
        let send = async move {
            let client = builder.build()?;
            let mut request = client
                .request(method, url)
                .version(Version::HTTP_2)
                .bearer_auth(ticket);
            if let Some(bytes) = body {
                if path.contains("/chunks?") {
                    use sha2::{Digest, Sha256};
                    request = request.header("x-chunk-sha256", hex::encode(Sha256::digest(&bytes)));
                } else if !path.contains("/shared/file?") {
                    request = request.header("content-type", "application/json");
                }
                request = request.body(bytes);
            }
            let response = request.send().await.map_err(|e| e.without_url())?;
            ensure!(
                response.version() == Version::HTTP_2 && response.status().is_success(),
                "peer status {}",
                response.status()
            );
            crate::coord_client::bounded(response, limit).await
        };
        tokio::select! {biased;_=token.cancelled()=>Err(Cancelled.into()),r=async{
            if let Some(fwd)=relay{
                tokio::select!{r=send=>r,r=fwd=>{r?;anyhow::bail!("tunnel closed")}}
            }else{send.await}
        }=>r}
    }
}

async fn forward_tls(
    route: &RouteSession,
    dst: SocketAddr,
    listener: TcpListener,
    secret: String,
) -> Result<()> {
    let (mut socket, _) = listener.accept().await?;
    drop(listener);
    let mut raw = Zeroizing::new(Vec::new());
    while !raw.ends_with(b"\r\n\r\n") {
        ensure!(raw.len() < 4096, "CONNECT too long");
        raw.push(socket.read_u8().await?);
    }
    let mut lines = std::str::from_utf8(&raw)?.split("\r\n");
    ensure!(
        lines.next() == Some(&format!("CONNECT {dst} HTTP/1.1")),
        "wrong CONNECT target"
    );
    let expected = format!("Basic {}", STANDARD.encode(format!("route:{secret}")));
    ensure!(
        lines.any(|s| s.split_once(':').is_some_and(|(k, v)| k
            .eq_ignore_ascii_case("proxy-authorization")
            && v.trim() == expected)),
        "unauthorized CONNECT"
    );
    let mut upstream = route.transport.connect_tcp(route.generation, dst).await?;
    socket
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await?;
    tokio::io::copy_bidirectional(&mut socket, &mut upstream).await?;
    Ok(())
}

/// Even malformed or incomplete responses rule out a silent network timeout.
/// A revoked socket cannot emit queued packets while the driver shuts down.
#[derive(Debug)]
struct DialSocket {
    inner: Arc<dyn quinn::AsyncUdpSocket>,
    remote: SocketAddr,
    answered: AtomicBool,
    cancel: tokio_util::sync::CancellationToken,
}
impl DialSocket {
    fn timeout_failure(&self) -> Failure {
        if self.cancel.is_cancelled() {
            Cancelled
        } else if self.answered.load(Ordering::Acquire) {
            ProtocolViolation
        } else {
            TransportUnavailable
        }
    }
}
impl quinn::AsyncUdpSocket for DialSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn quinn::UdpPoller>> {
        self.inner.clone().create_io_poller()
    }
    fn try_send(&self, packet: &quinn::udp::Transmit<'_>) -> io::Result<()> {
        if self.cancel.is_cancelled() || packet.destination != self.remote {
            return Err(io::ErrorKind::ConnectionAborted.into());
        }
        self.inner.try_send(packet)
    }
    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        buf: &mut [IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let received = self.inner.poll_recv(cx, buf, meta);
        if let Poll::Ready(Ok(n)) = &received {
            if meta[..*n].iter().any(|m| m.addr == self.remote) {
                self.answered.store(true, Ordering::Release);
            }
        }
        received
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }
    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }
}

pub(crate) struct QuicSession {
    pub connection: quinn::Connection,
    watcher: tokio::task::JoinHandle<()>,
    _endpoint: quinn::Endpoint,
    _lease: NativeEndpointLease,
}
impl Drop for QuicSession {
    fn drop(&mut self) {
        self.watcher.abort();
        self.connection.close(0u32.into(), b"");
    }
}
pub(crate) async fn connect_quic(
    route: &RouteSession,
    alpn: &[u8],
    identity: Option<&DeviceIdentity>,
    budget: Option<u16>,
) -> Result<QuicSession, Failure> {
    let token = route.token().map_err(|_| Cancelled)?;
    let dst = quic_endpoint(&route.peer, budget).ok_or(TransportUnavailable)?;
    let tls = pinned_tls(route, alpn, identity).map_err(|_| AuthenticationFailed)?;
    let crypto =
        quinn::crypto::rustls::QuicClientConfig::try_from(tls).map_err(|_| ProtocolViolation)?;
    let mut cfg = quinn::ClientConfig::new(Arc::new(crypto));
    let mut transport = quinn::TransportConfig::default();
    transport
        .initial_mtu(QUIC_INITIAL)
        .mtu_discovery_config(None)
        .stream_receive_window((512 * 1024u32).into())
        .receive_window((2u32 << 20).into())
        .send_window(2 << 20)
        .max_concurrent_bidi_streams(1u32.into())
        .max_concurrent_uni_streams(0u32.into());
    cfg.transport_config(Arc::new(transport));
    let socket =
        std::net::UdpSocket::bind((route.quic_bind_ip(), 0)).map_err(|_| TransportUnavailable)?;
    socket
        .set_nonblocking(true)
        .map_err(|_| ProtocolViolation)?;
    let local_socket = socket.local_addr().map_err(|_| TransportUnavailable)?;
    let native = NativeChannel {
        channel: Channel::Quic(local_socket.port()),
        local_socket,
    };
    let lease = route
        .prepare_native_endpoint(native, dst, None)
        .await
        .map_err(|_| Cancelled)?;
    let remote = lease.dial_addr().map_err(|_| Cancelled)?;
    let socket = Arc::new(DialSocket {
        inner: quinn::Runtime::wrap_udp_socket(&quinn::TokioRuntime, socket)
            .map_err(|_| TransportUnavailable)?,
        remote,
        answered: AtomicBool::new(false),
        cancel: token.clone(),
    });
    let endpoint = quinn::Endpoint::new_with_abstract_socket(
        Default::default(),
        None,
        socket.clone(),
        Arc::new(quinn::TokioRuntime),
    )
    .map_err(|_| TransportUnavailable)?;
    let mut connecting = endpoint
        .connect_with(cfg, remote, &route.peer.logical_ip.to_string())
        .map_err(|_| ProtocolViolation)?;
    let handshake = async {
        let data = timeout(DIAL, connecting.handshake_data())
            .await
            .map_err(|_| socket.timeout_failure())?
            .map_err(|e| match e {
                quinn::ConnectionError::TimedOut => socket.timeout_failure(),
                quinn::ConnectionError::TransportError(_) => AuthenticationFailed,
                _ => ProtocolViolation,
            })?;
        let handshake = data
            .downcast::<quinn::crypto::rustls::HandshakeData>()
            .map_err(|_| ProtocolViolation)?;
        if handshake.protocol.as_deref() != Some(alpn) {
            return Err(ProtocolViolation);
        }
        let connection = timeout(DIAL, connecting)
            .await
            .map_err(|_| ProtocolViolation)?
            .map_err(|_| AuthenticationFailed)?;
        let close = connection.clone();
        let cancelled = token.clone();
        let watcher = tokio::spawn(async move {
            tokio::select! {
                _ = cancelled.cancelled() => close.close(0u32.into(), b""),
                _ = close.closed() => {}
            }
        });
        Ok(QuicSession {
            connection,
            watcher,
            _endpoint: endpoint,
            _lease: lease,
        })
    };
    tokio::select! {
        biased;
        _ = token.cancelled() => Err(Cancelled),
        result = handshake => result,
    }
}
