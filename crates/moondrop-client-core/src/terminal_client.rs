use crate::{
    endpoint::{RouteSession, TcpIo, DIAL},
    peer_client::{connect_quic, pinned_tls, safe_id, DeviceIdentity, QuicSession},
    route_selector::{
        Failure::{self, *},
        Operation,
    },
};
use moondrop_terminal::{
    auth::{PeerTerminalChallengeResponse, PeerTerminalOpenRequest, EXPORTER_LABEL},
    protocol::{self, Codec, Frame, GridSize, Kind, Side},
    ssh,
    ticket::Shell,
};
use serde::Deserialize;
use std::{
    net::SocketAddr,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::timeout,
};
use tokio_rustls::{client::TlsStream, TlsConnector};
use zeroize::Zeroizing;

pub struct SshConnector {
    route: RouteSession,
    target: ssh::SshTargetEndpoint,
}
impl SshConnector {
    pub fn new(route: RouteSession, real_ssh_port: u16) -> Result<Self, ssh::Error> {
        if !crate::endpoint::valid_port(real_ssh_port) {
            return Err(ssh::Error::Endpoint);
        }
        let target = ssh::SshTargetEndpoint {
            device_id: Some(route.peer.device_id.clone()),
            host: route.peer.logical_ip.to_string(),
            port: real_ssh_port,
        };
        target.identity()?;
        Ok(Self { route, target })
    }
    pub fn target(&self) -> &ssh::SshTargetEndpoint {
        &self.target
    }
    pub async fn connect_session(
        &self,
        pins: &dyn ssh::HostKeyStore,
        user: &str,
        credentials: Arc<dyn ssh::SshCredentialProvider>,
        kind: ssh::CredentialKind,
        size: GridSize,
        options: ssh::SshOptions,
    ) -> Result<ssh::Session<ssh::SshTargetEndpoint>, ssh::Error> {
        ssh::Session::connect_with_provider(
            self.target.clone(),
            self,
            pins,
            user,
            credentials,
            kind,
            size,
            options,
        )
        .await
    }
}
impl ssh::StreamConnector for SshConnector {
    fn connect<'a>(&'a self, target: &'a ssh::SshTargetEndpoint) -> ssh::ConnectFuture<'a> {
        Box::pin(async move {
            if target != &self.target {
                return Err(ssh::Error::Endpoint);
            }
            self.route
                .transport
                .connect_tcp(
                    self.route.generation,
                    SocketAddr::new(self.route.peer.logical_ip, target.port),
                )
                .await
                .map_err(|_| ssh::Error::Offline)
        })
    }
}

#[derive(Deserialize)]
pub struct Ready {
    pub session_id: String,
    session_token: String,
    pub shell: Shell,
    pub cols: u16,
    pub rows: u16,
    pub pid: u32,
}
impl Drop for Ready {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.session_token)
    }
}
pub struct OpenOptions<'a> {
    pub ticket: &'a str,
    pub proof_seed: &'a [u8; 32],
    pub identity: &'a DeviceIdentity,
    pub shell: Shell,
    pub size: GridSize,
    pub udp_payload_budget: Option<u16>,
}
impl OpenOptions<'_> {
    fn proof(
        &self,
        challenge: PeerTerminalChallengeResponse,
        exporter: &[u8; 32],
        pin: &str,
    ) -> Result<PeerTerminalOpenRequest, Failure> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| AuthenticationFailed)?
            .as_secs() as i64;
        challenge
            .into_open(
                now,
                exporter,
                pin,
                self.ticket.into(),
                &self.proof_seed.into(),
                self.identity.fingerprint(),
                self.shell,
                self.size,
            )
            .map_err(|_| AuthenticationFailed)
    }
    fn check_ready(&self, r: Ready) -> Result<Ready, Failure> {
        if !safe_id(&r.session_id)
            || !valid_token(&r.session_token)
            || r.shell != self.shell
            || r.cols != self.size.cols()
            || r.rows != self.size.rows()
            || r.pid == 0
        {
            return Err(ProtocolViolation);
        }
        Ok(r)
    }
}
fn valid_token(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= protocol::CONTROL_LIMIT
        && token.bytes().all(|b| b.is_ascii_graphic())
}

pub enum TerminalSession {
    Quic(Box<FramedSession>),
    Tls(Box<HttpSession>),
}
pub struct FramedSession {
    pub ready: Ready,
    codec: Codec,
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    quic: QuicSession,
}
impl FramedSession {
    /// Retains both handshake sequence counters. A cancelled frame poisons this stream.
    pub async fn send(&mut self, kind: Kind, bytes: &[u8]) -> Result<(), Failure> {
        let guard = CloseOnDrop(Some(&self.quic.connection));
        self.codec
            .write_frame(&mut self.send, kind, bytes)
            .await
            .map_err(|_| ProtocolViolation)?;
        guard.disarm();
        Ok(())
    }
    pub async fn receive(&mut self) -> Result<Frame, Failure> {
        let guard = CloseOnDrop(Some(&self.quic.connection));
        let frame = timeout(protocol::HEARTBEAT_TIMEOUT, self.codec.read(&mut self.recv))
            .await
            .map_err(|_| Cancelled)?
            .map_err(|_| ProtocolViolation)?
            .ok_or(Cancelled)?;
        guard.disarm();
        Ok(frame)
    }
}
struct CloseOnDrop<'a>(Option<&'a quinn::Connection>);
impl CloseOnDrop<'_> {
    fn disarm(mut self) {
        self.0 = None;
    }
}
impl Drop for CloseOnDrop<'_> {
    fn drop(&mut self) {
        if let Some(c) = self.0 {
            c.close(0u32.into(), b"");
        }
    }
}

/// The pinned ping used here is obtained immediately before opening. Only a
/// pre-Open QUIC dial failure may dispatch the alternative handshake.
pub async fn open(
    client: &crate::peer_client::PeerClient,
    probe_ticket: &str,
    authority: &crate::coord_client::TicketAuthority<'_>,
    options: OpenOptions<'_>,
) -> Result<TerminalSession, Failure> {
    if !valid_token(options.ticket) {
        return Err(AuthenticationFailed);
    }
    let (client, ping) = client
        .ping(probe_ticket)
        .await
        .map_err(|_| AuthenticationFailed)?;
    if !ping.terminal_ready || !ping.allow_control {
        return Err(Denied);
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| AuthenticationFailed)?
        .as_secs() as i64;
    authority
        .verify_terminal(options.ticket, &client.route().peer.device_id, now)
        .map_err(|_| AuthenticationFailed)?;
    open_verified(client.route(), options).await
}
pub(crate) async fn open_verified(
    route: &RouteSession,
    options: OpenOptions<'_>,
) -> Result<TerminalSession, Failure> {
    let token = route.token().map_err(|_| Cancelled)?;
    let quic = connect_quic(
        route,
        protocol::ALPN,
        Some(options.identity),
        options.udp_payload_budget,
    )
    .await;
    let pin = &route.peer.daemon_cert_sha256;
    match quic {
        Ok(quic) => {
            let conn = &quic.connection;
            let (mut send, mut recv) = timeout(DIAL, conn.accept_bi())
                .await
                .map_err(|_| ProtocolViolation)?
                .map_err(|_| ProtocolViolation)?;
            let mut codec = Codec::new(Side::Client);
            let challenge = timeout(DIAL, codec.read(&mut recv))
                .await
                .map_err(|_| ProtocolViolation)?
                .map_err(|_| ProtocolViolation)?
                .ok_or(ProtocolViolation)?
                .json()
                .map_err(|_| ProtocolViolation)?;
            let mut exporter = Zeroizing::new([0u8; 32]);
            conn.export_keying_material(exporter.as_mut(), EXPORTER_LABEL, b"")
                .map_err(|_| AuthenticationFailed)?;
            let proof = options.proof(challenge, &exporter, pin)?;
            if token.is_cancelled() {
                return Err(Cancelled);
            }
            let frame = tokio::select! {biased;
                _=token.cancelled()=>return Err(OutcomeUnknown),
                r=timeout(protocol::WRITE_STALL,async{
                    codec.write_json(&mut send,Kind::Open,&proof).await.map_err(|_|OutcomeUnknown)?;
                    codec.read(&mut recv).await.map_err(|e|match e{protocol::Error::Invalid|protocol::Error::State=>ProtocolViolation,_=>OutcomeUnknown})?.ok_or(OutcomeUnknown)
                })=>r.map_err(|_|OutcomeUnknown)??
            };
            if frame.kind == Kind::Denied {
                return Err(Denied);
            }
            let ready = options.check_ready(frame.json().map_err(|_| ProtocolViolation)?)?;
            Ok(TerminalSession::Quic(Box::new(FramedSession {
                ready,
                codec,
                send,
                recv,
                quic,
            })))
        }
        Err(e) if e.permits_fallback(Operation::BeforeWrite) => {
            let mut http = HttpConnection::dial(route, options.identity).await?;
            let mut exporter = Zeroizing::new([0u8; 32]);
            http.stream
                .get_ref()
                .1
                .export_keying_material(&mut *exporter, EXPORTER_LABEL, None)
                .map_err(|_| AuthenticationFailed)?;
            let bytes = http
                .request("POST", "challenge", options.ticket, &[])
                .await?;
            let proof = options.proof(
                serde_json::from_slice(&bytes).map_err(|_| ProtocolViolation)?,
                &exporter,
                pin,
            )?;
            let body = Zeroizing::new(serde_json::to_vec(&proof).map_err(|_| ProtocolViolation)?);
            let reply = http.request("POST", "open", options.ticket, &body).await?;
            let ready = options
                .check_ready(serde_json::from_slice(&reply).map_err(|_| ProtocolViolation)?)?;
            Ok(TerminalSession::Tls(Box::new(HttpSession { ready, http })))
        }
        Err(e) => Err(e),
    }
}

struct HttpConnection {
    stream: TlsStream<TcpIo>,
    host: SocketAddr,
    usable: bool,
}
impl HttpConnection {
    async fn dial(route: &RouteSession, id: &DeviceIdentity) -> Result<Self, Failure> {
        let host = route.peer.transfer_addr();
        let tls = pinned_tls(route, b"http/1.1", Some(id)).map_err(|_| AuthenticationFailed)?;
        let io = route
            .transport
            .connect_tcp(route.generation, host)
            .await
            .map_err(|_| TransportUnavailable)?;
        let stream = timeout(
            DIAL,
            TlsConnector::from(Arc::new(tls)).connect(host.ip().into(), io),
        )
        .await
        .map_err(|_| AuthenticationFailed)?
        .map_err(|_| AuthenticationFailed)?;
        if stream.get_ref().1.alpn_protocol() != Some(b"http/1.1") {
            return Err(ProtocolViolation);
        }
        Ok(Self {
            stream,
            host,
            usable: true,
        })
    }
    async fn request(
        &mut self,
        method: &str,
        path: &str,
        token: &str,
        body: &[u8],
    ) -> Result<Vec<u8>, Failure> {
        if !self.usable || !valid_token(token) || !path.split('/').all(safe_id) {
            return Err(ProtocolViolation);
        }
        self.usable = false;
        let header=Zeroizing::new(format!("{method} /p2p/v1/terminal/{path} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",self.host,body.len()));
        let stream = &mut self.stream;
        let result = timeout(protocol::WRITE_STALL, async {
            stream
                .write_all(header.as_bytes())
                .await
                .map_err(|_| OutcomeUnknown)?;
            stream.write_all(body).await.map_err(|_| OutcomeUnknown)?;
            stream.flush().await.map_err(|_| OutcomeUnknown)?;
            let mut buf = Vec::new();
            while !buf.ends_with(b"\r\n\r\n") {
                if buf.len() >= protocol::CONTROL_LIMIT {
                    return Err(ProtocolViolation);
                }
                buf.push(stream.read_u8().await.map_err(|_| OutcomeUnknown)?);
            }
            let size = parse_response(&buf)?;
            let mut data = vec![0; size];
            stream
                .read_exact(&mut data)
                .await
                .map_err(|_| OutcomeUnknown)?;
            Ok(data)
        })
        .await
        .map_err(|_| OutcomeUnknown)??;
        self.usable = true;
        Ok(result)
    }
}
fn parse_response(buf: &[u8]) -> Result<usize, Failure> {
    let mut lines = std::str::from_utf8(buf)
        .map_err(|_| ProtocolViolation)?
        .split("\r\n");
    let code = lines
        .next()
        .and_then(|l| l.strip_prefix("HTTP/1.1 "))
        .and_then(|l| l.split_whitespace().next())
        .ok_or(ProtocolViolation)?;
    match code {
        "401" => return Err(AuthenticationFailed),
        "403" | "409" | "429" => return Err(Denied),
        "200" | "204" => {}
        _ => return Err(OutcomeUnknown),
    }
    let mut length = None;
    for line in lines.take_while(|l| !l.is_empty()) {
        let (key, val) = line.split_once(':').ok_or(ProtocolViolation)?;
        if key.eq_ignore_ascii_case("transfer-encoding") {
            return Err(ProtocolViolation);
        }
        if key.eq_ignore_ascii_case("content-length") {
            if length.is_some() {
                return Err(ProtocolViolation);
            }
            length = Some(val.trim().parse::<usize>().map_err(|_| ProtocolViolation)?);
        }
    }
    match (code, length) {
        ("204", None | Some(0)) => Ok(0),
        ("200", Some(n)) if n <= 256 * 1024 => Ok(n),
        _ => Err(ProtocolViolation),
    }
}
pub struct HttpSession {
    pub ready: Ready,
    http: HttpConnection,
}
#[derive(Deserialize)]
pub struct IoReply {
    pub output_b64: String,
    pub exited: bool,
    pub exit_code: Option<u32>,
}
impl HttpSession {
    pub async fn io(&mut self, input: &[u8], wait_ms: u32) -> Result<IoReply, Failure> {
        use base64::{engine::general_purpose::STANDARD, Engine};
        if input.len() > protocol::DATA_LIMIT || wait_ms > 5000 {
            return Err(ProtocolViolation);
        }
        let body = serde_json::to_vec(
            &serde_json::json!({"input_b64":STANDARD.encode(input),"wait_ms":wait_ms}),
        )
        .map_err(|_| ProtocolViolation)?;
        let bytes = self
            .http
            .request(
                "POST",
                &format!("{}/io", self.ready.session_id),
                &self.ready.session_token,
                &body,
            )
            .await?;
        serde_json::from_slice(&bytes).map_err(|_| ProtocolViolation)
    }
    pub async fn resize(&mut self, size: GridSize) -> Result<(), Failure> {
        self.http
            .request(
                "POST",
                &format!("{}/resize", self.ready.session_id),
                &self.ready.session_token,
                &serde_json::to_vec(&size).map_err(|_| ProtocolViolation)?,
            )
            .await?;
        Ok(())
    }
    pub async fn close(mut self) -> Result<(), Failure> {
        self.http
            .request(
                "DELETE",
                &self.ready.session_id,
                &self.ready.session_token,
                &[],
            )
            .await?;
        Ok(())
    }
}
