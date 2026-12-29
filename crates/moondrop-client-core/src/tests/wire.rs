use super::*;
use crate::{
    coord_client::*,
    peer_client::{DeviceIdentity, PeerClient},
    terminal_client::{open_verified, OpenOptions, TerminalSession},
    transfer_client::ResumeProtocol,
};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use futures_util::future::BoxFuture;
use moondrop_core::crypto::{self, GeneratedCert, OfflineFileLeaseClaims};
use moondrop_terminal::{
    auth,
    protocol::{self, Codec, GridSize, Kind as FrameKind, Side},
    ticket::Shell,
};
use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
use std::{
    io,
    sync::atomic::{AtomicUsize, Ordering},
};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

#[test]
fn pure_controller_registration_and_invalid_keys() {
    let key = STANDARD.encode(
        hex::decode("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a").unwrap(),
    );
    let req = android_registration("phone".into(), None, "aa".repeat(32), key.clone()).unwrap();
    assert_eq!(req.transfer_port, 0);
    assert_eq!(req.proof_pubkey_b64, Some(key));
    assert_eq!(
        req.capabilities,
        Some(DeviceCapabilities::android_controller_v1())
    );
    assert!(!req.allow_control && !req.allow_file_drop && !req.wol_enabled);
    for invalid in [String::new(), STANDARD.encode([0; 32]), "bad".into()] {
        assert!(android_registration("phone".into(), None, "aa".repeat(32), invalid).is_err())
    }
}
fn claims() -> OfflineFileLeaseClaims {
    OfflineFileLeaseClaims {
        account_id: "acct".into(),
        source_device_id: "phone".into(),
        target_device_id: "pc".into(),
        scopes: vec![
            Capability::Probe,
            Capability::FileDrop,
            Capability::SharedRead,
            Capability::SharedWrite,
        ],
        iat: 1,
        exp: 601,
        nonce: String::new(),
        revocation_gen: 5,
    }
}
#[test]
fn offline_lease_roundtrip_nonce_and_ttl() {
    let a = OfflineFileLease::issue("secret", claims()).unwrap();
    assert_ne!(
        a.token,
        OfflineFileLease::issue("secret", claims()).unwrap().token
    );
    for scope in claims().scopes {
        crypto::verify_offline_file_lease("secret", &a.token, "acct", "pc", scope, 5, 600).unwrap();
    }
    for exp in [0, 1, 602, i64::MAX] {
        assert!(
            OfflineFileLease::issue("secret", OfflineFileLeaseClaims { exp, ..claims() }).is_err()
        )
    }
    assert!(OfflineFileLease::issue("", claims()).is_err());
}
#[test]
fn offline_denies_mixed_control_scopes() {
    use Capability::*;
    for s in [
        ClipboardRead,
        ClipboardWrite,
        CapturePair,
        CaptureLaunch,
        CaptureTakeover,
        PowerControl,
        SystemHotkey,
        TerminalOpen,
        Probe,
    ] {
        let mut c = claims();
        c.scopes.push(s);
        assert!(OfflineFileLease::issue("secret", c).is_err());
    }
}
fn cert() -> GeneratedCert {
    crypto::generate_self_signed_cert(&[]).unwrap()
}
#[test]
fn coordinator_requires_pins_https_and_unique_sites() {
    let pins = vec!["12".repeat(32)];
    assert!(CoordClient::new("https://a", None, &[]).is_err());
    for url in [
        "http://a",
        "https://a/foo",
        "https://x:y@a",
        "https://a?x=1",
    ] {
        assert!(CoordClient::new(url, None, &pins).is_err())
    }
    assert!(CoordClient::new("https://a", Some("https://a/"), &pins).is_err())
}
async fn request(stream: &mut (impl tokio::io::AsyncRead + Unpin)) -> (String, Vec<u8>) {
    let mut buf = vec![];
    while !buf.ends_with(b"\r\n\r\n") {
        buf.push(stream.read_u8().await.unwrap());
    }
    let s = String::from_utf8(buf).unwrap();
    let n = s
        .lines()
        .find_map(|l| {
            l.to_lowercase()
                .strip_prefix("content-length: ")?
                .parse()
                .ok()
        })
        .unwrap_or(0);
    let mut body = vec![0; n];
    stream.read_exact(&mut body).await.unwrap();
    (s, body)
}
async fn reply(stream: &mut (impl tokio::io::AsyncWrite + Unpin), code: u16, body: &[u8]) {
    stream
        .write_all(
            format!(
                "HTTP/1.1 {code} status\r\nContent-Length: {}\r\n\r\n",
                body.len()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    stream.write_all(body).await.unwrap();
    stream.flush().await.unwrap();
}
async fn coord_server(
    role: &'static str,
    status: u16,
) -> (CoordClient, tokio::task::JoinHandle<String>, TcpListener) {
    let primary = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let standby = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let c = cert();
    let client = CoordClient::new(
        &format!("https://{}", primary.local_addr().unwrap()),
        Some(&format!("https://{}", standby.local_addr().unwrap())),
        &[c.fingerprint_sha256],
    )
    .unwrap();
    let task = tokio::spawn(async move {
        let mut tls = crypto::build_server_tls_config(&c.cert_pem, &c.key_pem).unwrap();
        tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        let mut s = tokio_rustls::TlsAcceptor::from(Arc::new(tls))
            .accept(primary.accept().await.unwrap().0)
            .await
            .unwrap();
        assert!(request(&mut s).await.0.starts_with("GET /api/v1/health "));
        reply(
            &mut s,
            200,
            format!(r#"{{"status":"ok","role":"{role}","server_time":10,"version":"3"}}"#)
                .as_bytes(),
        )
        .await;
        if role != "Primary" {
            return String::new();
        }
        let (head, body) = request(&mut s).await;
        reply(
            &mut s,
            status,
            br#"{"ticket":"moondrop-cap-v2.aa.bb","expires_at":300}"#,
        )
        .await;
        head + &String::from_utf8(body).unwrap()
    });
    (client, task, standby)
}
#[tokio::test]
async fn primary_503_never_replays_to_standby() {
    let (c, task, standby) = coord_server("Primary", 503).await;
    assert!(c.revoke("token", "peer").await.is_err());
    assert!(task
        .await
        .unwrap()
        .starts_with("DELETE /api/v1/devices/peer "));
    assert!(
        tokio::time::timeout(Duration::from_millis(50), standby.accept())
            .await
            .is_err()
    );
}
#[tokio::test]
async fn refuses_primary_reporting_standby() {
    let (c, task, _standby) = coord_server("Standby", 200).await;
    let e = c.invite("t", &serde_json::json!({})).await.unwrap_err();
    assert!(e.to_string().contains("role"));
    task.await.unwrap();
}
#[tokio::test]
async fn capability_ticket_explicit_json() {
    let (c, task, _) = coord_server("Primary", 200).await;
    c.capability_ticket("token", "pc".into(), vec![Capability::SharedRead])
        .await
        .unwrap();
    let wire = task.await.unwrap();
    assert!(wire.starts_with("POST /api/v1/tickets/capability "));
    assert!(wire.contains(r#""scopes":["shared_read"]"#));
}
#[tokio::test]
async fn terminal_ticket_separate_endpoint() {
    let (c, task, _) = coord_server("Primary", 200).await;
    c.terminal_ticket("token", "pc".into()).await.unwrap();
    assert!(task
        .await
        .unwrap()
        .starts_with("POST /api/v1/terminal/ticket "));
}

// Dial test servers on loopback while retaining an unrelated logical identity.
struct TestTransport {
    inner: DirectTransportProvider,
    tcp: SocketAddr,
    dials: Arc<AtomicUsize>,
}
impl TransportProvider for TestTransport {
    fn is_mesh(&self) -> bool {
        true
    }
    fn cancellation(&self, g: u64) -> io::Result<CancellationToken> {
        self.inner.cancellation(g)
    }
    fn cancel_generation(&self, g: u64) {
        self.inner.cancel_generation(g)
    }
    fn bind_udp(&self, g: u64, dst: SocketAddr) -> BoxFuture<'_, io::Result<RouteUdpSocket>> {
        self.inner.bind_udp(g, dst)
    }
    fn connect_tcp(&self, g: u64, dst: SocketAddr) -> BoxFuture<'_, io::Result<TcpIo>> {
        assert_eq!(dst, addr("10.0.0.2:3555"));
        self.dials.fetch_add(1, Ordering::SeqCst);
        self.inner.connect_tcp(g, self.tcp)
    }
    fn prepare_native_endpoint(
        &self,
        g: u64,
        c: NativeChannel,
        dst: SocketAddr,
    ) -> BoxFuture<'_, io::Result<NativeEndpointLease>> {
        Box::pin(async move {
            let mut lease = self.inner.prepare_native_endpoint(g, c, dst).await?;
            lease.redirect_for_test(([127, 0, 0, 1], dst.port()).into());
            Ok(lease)
        })
    }
}
fn mapped(pin: &str, udp: Option<u16>, tcp: SocketAddr) -> (RouteSession, Arc<AtomicUsize>) {
    let dials = Arc::new(AtomicUsize::new(0));
    let r = RouteSession {
        peer: peer("10.0.0.2", pin).with_pinned_ping(&ping(udp)).unwrap(),
        transport: Arc::new(TestTransport {
            inner: DirectTransportProvider::new(1),
            tcp,
            dials: dials.clone(),
        }),
        kind: Kind::DirectP2p,
        observation: Obs::Direct,
        generation: 1,
    };
    (r, dials)
}
fn mtls(server: &GeneratedCert, client: &GeneratedCert, alpn: &[u8]) -> rustls::ServerConfig {
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let leaf = |c: &GeneratedCert| CertificateDer::from_pem_slice(c.cert_pem.as_bytes()).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(leaf(client)).unwrap();
    let auth = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        provider.clone(),
    )
    .build()
    .unwrap();
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_client_cert_verifier(auth)
        .with_single_cert(
            vec![leaf(server)],
            PrivateKeyDer::from_pem_slice(server.key_pem.as_bytes()).unwrap(),
        )
        .unwrap();
    cfg.alpn_protocols = vec![alpn.to_vec()];
    cfg
}
fn challenge(exporter: &[u8; 32], pin: &str) -> auth::PeerTerminalChallengeResponse {
    auth::PeerTerminalChallengeResponse {
        challenge_id: "once".into(),
        nonce_b64: URL_SAFE_NO_PAD.encode([3; 32]),
        tls_binding_b64: auth::compute_tls_binding(exporter, pin, &[3; 32]),
        expires_at: i64::MAX,
    }
}
fn options(identity: &DeviceIdentity) -> OpenOptions<'_> {
    OpenOptions {
        ticket: "ticket",
        proof_seed: &[7; 32],
        identity,
        shell: Shell::Cmd,
        size: GridSize::new(80, 25).unwrap(),
        udp_payload_budget: None,
    }
}
const READY: &[u8] =
    br#"{"session_id":"sid","session_token":"secret","shell":"Cmd","cols":80,"rows":25,"pid":123}"#;
#[tokio::test]
async fn absent_quic_uses_same_connection_mtls_exporter() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = cert();
    let client = cert();
    let identity = DeviceIdentity::from_pem(&client.cert_pem, &client.key_pem).unwrap();
    let (r, dials) = mapped(&server.fingerprint_sha256, None, l.local_addr().unwrap());
    let task = tokio::spawn(async move {
        let tls = mtls(&server, &client, b"http/1.1");
        let mut s = tokio_rustls::TlsAcceptor::from(Arc::new(tls))
            .accept(l.accept().await.unwrap().0)
            .await
            .unwrap();
        let exporter = s
            .get_ref()
            .1
            .export_keying_material([0; 32], auth::EXPORTER_LABEL, None)
            .unwrap();
        let (head, _) = request(&mut s).await;
        assert!(head.starts_with("POST /p2p/v1/terminal/challenge "));
        assert!(head.contains("Host: 10.0.0.2:3555"));
        let ch = challenge(&exporter, &server.fingerprint_sha256);
        reply(&mut s, 200, &serde_json::to_vec(&ch).unwrap()).await;
        let (head, body) = request(&mut s).await;
        assert!(head.starts_with("POST /p2p/v1/terminal/open "));
        let req: auth::PeerTerminalOpenRequest = serde_json::from_slice(&body).unwrap();
        assert_eq!(req.tls_binding_b64, ch.tls_binding_b64);
        assert_eq!(
            req.open_binding_b64,
            auth::compute_open_binding(&[3; 32], &exporter, "ticket", 2, 80, 25)
        );
        reply(&mut s, 200, READY).await;
    });
    let session = open_verified(&r, options(&identity)).await;
    task.await.unwrap();
    assert!(matches!(session.unwrap(), TerminalSession::Tls(_)));
    assert_eq!(dials.load(Ordering::SeqCst), 1);
}

fn quic_server(tls: rustls::ServerConfig) -> quinn::Endpoint {
    let cfg = quinn::ServerConfig::with_crypto(Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap(),
    ));
    quinn::Endpoint::server(cfg, addr("127.0.0.1:0")).unwrap()
}
#[derive(Clone, Copy)]
enum Scenario {
    Ready,
    Denied,
    InvalidBinding,
    Lost,
}
async fn quic_scenario(scenario: Scenario) -> Result<(), Failure> {
    let server = cert();
    let client = cert();
    let identity = DeviceIdentity::from_pem(&client.cert_pem, &client.key_pem).unwrap();
    let host = quic_server(mtls(&server, &client, protocol::ALPN));
    let (r, dials) = mapped(
        &server.fingerprint_sha256,
        Some(host.local_addr().unwrap().port()),
        addr("127.0.0.1:1"),
    );
    let task = tokio::spawn(async move {
        let conn = host.accept().await.unwrap().await.unwrap();
        let mut exporter = [0; 32];
        conn.export_keying_material(&mut exporter, auth::EXPORTER_LABEL, b"")
            .unwrap();
        let (mut tx, mut rx) = conn.open_bi().await.unwrap();
        let mut codec = Codec::new(Side::Server);
        let mut ch = challenge(&exporter, &server.fingerprint_sha256);
        if matches!(scenario, Scenario::InvalidBinding) {
            ch.nonce_b64 = URL_SAFE_NO_PAD.encode([4; 32]);
        }
        codec
            .write_json(&mut tx, FrameKind::Challenge, &ch)
            .await
            .unwrap();
        if !matches!(scenario, Scenario::InvalidBinding) {
            let proof: auth::PeerTerminalOpenRequest =
                codec.read(&mut rx).await.unwrap().unwrap().json().unwrap();
            assert_eq!(proof.tls_binding_b64, ch.tls_binding_b64);
            let expected = auth::sign_terminal_open_proof(
                &[7; 32].into(),
                &[3; 32],
                &exporter,
                "ticket",
                &client.fingerprint_sha256,
                2,
                80,
                25,
            );
            assert_eq!((proof.proof_pubkey_b64, proof.proof_sig_b64), expected);
            match scenario {
                Scenario::Ready => {
                    codec
                        .write_frame(&mut tx, FrameKind::Ready, READY)
                        .await
                        .unwrap();
                    let stdin = codec.read(&mut rx).await.unwrap().unwrap();
                    assert_eq!(stdin.kind, FrameKind::Stdin);
                    assert_eq!(&stdin.payload[..], b"abc");
                    codec
                        .write_frame(&mut tx, FrameKind::Output, b"ok")
                        .await
                        .unwrap();
                }
                Scenario::Denied => codec
                    .write_frame(&mut tx, FrameKind::Denied, br#"{"reason":"policy"}"#)
                    .await
                    .unwrap(),
                Scenario::Lost => {
                    conn.close(0u32.into(), b"");
                    host.wait_idle().await;
                    return;
                }
                _ => unreachable!(),
            }
        }
        conn.closed().await;
    });
    let result = async {
        let TerminalSession::Quic(mut s) = open_verified(&r, options(&identity)).await? else {
            panic!("unexpected fallback")
        };
        s.send(FrameKind::Stdin, b"abc").await?;
        assert_eq!(&s.receive().await?.payload[..], b"ok");
        Ok(())
    }
    .await;
    assert_eq!(dials.load(Ordering::SeqCst), 0);
    tokio::time::timeout(Duration::from_secs(3), task)
        .await
        .unwrap()
        .unwrap();
    result
}
#[tokio::test]
async fn quic_host_opens_first_and_codec_sequences_continue() {
    quic_scenario(Scenario::Ready).await.unwrap()
}
#[tokio::test]
async fn wrong_nonce_never_falls_back() {
    assert_eq!(
        quic_scenario(Scenario::InvalidBinding).await,
        Err(Failure::AuthenticationFailed)
    )
}
#[tokio::test]
async fn lost_ready_requires_reconciliation() {
    assert_eq!(
        quic_scenario(Scenario::Lost).await,
        Err(Failure::OutcomeUnknown)
    )
}
#[tokio::test]
async fn denied_is_final() {
    assert_eq!(quic_scenario(Scenario::Denied).await, Err(Failure::Denied))
}
#[tokio::test]
async fn wrong_daemon_pin_no_tls_retry() {
    let server = cert();
    let client = cert();
    let identity = DeviceIdentity::from_pem(&client.cert_pem, &client.key_pem).unwrap();
    let host = quic_server(mtls(&server, &client, protocol::ALPN));
    let (mut r, dials) = mapped(
        &"00".repeat(32),
        Some(host.local_addr().unwrap().port()),
        addr("127.0.0.1:1"),
    );
    r.peer = r
        .peer
        .with_capture_pin(
            r.peer.capture_server_id.as_ref().unwrap(),
            &server.fingerprint_sha256,
        )
        .unwrap();
    let task = tokio::spawn(async move {
        assert!(host.accept().await.unwrap().await.is_err());
    });
    assert!(matches!(
        open_verified(&r, options(&identity)).await,
        Err(Failure::AuthenticationFailed)
    ));
    assert_eq!(dials.load(Ordering::SeqCst), 0);
    task.await.unwrap();
}
#[tokio::test]
async fn shared_quic_ranges_and_no_port_fallback() {
    let server = cert();
    let mut tls = crypto::build_peer_server_tls_config(&server.cert_pem, &server.key_pem).unwrap();
    tls.alpn_protocols = vec![crate::transfer_client::SHARED_ALPN.to_vec()];
    let host = quic_server(tls);
    let (r, _) = mapped(
        &server.fingerprint_sha256,
        Some(host.local_addr().unwrap().port()),
        addr("127.0.0.1:1"),
    );
    let task = tokio::spawn(async move {
        let conn = host.accept().await.unwrap().await.unwrap();
        for op in ["SharedPut", "SharedGet"] {
            let (mut tx, mut rx) = conn.accept_bi().await.unwrap();
            let len = rx.read_u32().await.unwrap() as usize;
            let mut buf = vec![0; len];
            rx.read_exact(&mut buf).await.unwrap();
            let json: serde_json::Value = serde_json::from_slice(&buf).unwrap();
            assert_eq!(json["op"][op]["length"], 3);
            assert_eq!(json["op"][op]["rel_path"], "a/b");
            let data = rx.read_to_end(3).await.unwrap();
            if op == "SharedPut" {
                assert_eq!(data, b"abc")
            }
            tx.write_all(b"\0\0\0\0\x02ok").await.unwrap();
            if op == "SharedGet" {
                tx.write_all(b"abc").await.unwrap()
            }
            tx.finish().unwrap();
        }
        conn.closed().await;
    });
    let peer = PeerClient::new(r);
    let drive = peer.shared_drive(Some(1200)).await.unwrap();
    assert_eq!(drive.protocol(), ResumeProtocol::SharedQuic);
    assert_eq!(
        drive.write_at("ticket", "a/b", 0, 3, b"abc").await.unwrap(),
        3
    );
    assert_eq!(drive.read_at("ticket", "a/b", 0, 3).await.unwrap(), b"abc");
    drop(drive);
    task.await.unwrap();
    assert_eq!(
        peer.shared_drive(Some(1199)).await.unwrap().protocol(),
        ResumeProtocol::SharedH2
    );
    assert_eq!(
        PeerClient::new(route())
            .shared_drive(None)
            .await
            .unwrap()
            .protocol(),
        ResumeProtocol::SharedH2
    );
}

/// Minimal test fixture. Wait for request HEADERS and return an indexed
/// :status 200 plus one DATA frame. No production HTTP framing lives here.
async fn h2_fixture(payload: Vec<u8>) -> (PeerClient, tokio::task::JoinHandle<()>) {
    let server = cert();
    let mut config =
        crypto::build_peer_server_tls_config(&server.cert_pem, &server.key_pem).unwrap();
    config.alpn_protocols = vec![b"h2".to_vec()];
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (r, _) = mapped(
        &server.fingerprint_sha256,
        None,
        listener.local_addr().unwrap(),
    );
    let task = tokio::spawn(async move {
        let mut io = tokio_rustls::TlsAcceptor::from(Arc::new(config))
            .accept(listener.accept().await.unwrap().0)
            .await
            .unwrap();
        assert_eq!(io.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
        let mut preface = [0; 24];
        io.read_exact(&mut preface).await.unwrap();
        assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
        io.write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0]).await.unwrap();
        io.flush().await.unwrap();
        loop {
            let mut header = [0; 9];
            io.read_exact(&mut header).await.unwrap();
            let n = u32::from_be_bytes([0, header[0], header[1], header[2]]) as usize;
            io.read_exact(&mut vec![0; n]).await.unwrap();
            if matches!(header[3], 0 | 1) && header[4] & 1 != 0 {
                break;
            }
        }
        io.write_all(&[0, 0, 1, 1, 4, 0, 0, 0, 1, 0x88])
            .await
            .unwrap();
        io.write_all(&(payload.len() as u32).to_be_bytes()[1..])
            .await
            .unwrap();
        io.write_all(&[0, 1, 0, 0, 0, 1]).await.unwrap();
        io.write_all(&payload).await.unwrap();
        io.flush().await.unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(1), io.read_u8()).await;
    });
    (PeerClient::new(r), task)
}
#[tokio::test]
async fn pinned_h2_ping_through_injected_tcp() {
    let (client, task) = h2_fixture(serde_json::to_vec(&ping(Some(9000))).unwrap()).await;
    let (verified, _) = client.ping("probe").await.unwrap();
    assert_eq!(verified.route().peer.quic_port, Some(9000));
    task.await.unwrap();
}
#[tokio::test]
async fn shared_h2_read_checks_exact_length() {
    let (client, task) = h2_fixture(b"abc".to_vec()).await;
    let drive = client.shared_drive(None).await.unwrap();
    assert_eq!(drive.read_at("ticket", "a b", 0, 3).await.unwrap(), b"abc");
    task.await.unwrap();
}
#[tokio::test]
async fn drop_h2_advances_only_acknowledged_offsets() {
    use crate::transfer_client::{DropSession, ResumeStore};
    let req = CreateSessionRequest {
        transfer_id: "file".into(),
        kind: TransferKind::File,
        display_name: "a".into(),
        total_size: 3,
        chunk_size: 3,
        expected_sha256: None,
        conflict_policy: None,
    };
    let mut drop = DropSession::from_response(
        "device-a",
        &req,
        CreateSessionResponse {
            session_id: "s".into(),
            received_offset: 0,
            chunk_size: 3,
            resumed: false,
        },
        "1",
        &ResumeStore::default(),
        Default::default(),
    )
    .unwrap();
    for n in [4, 2, 3] {
        let (client, task) =
            h2_fixture(serde_json::to_vec(&ChunkUploadResponse { received_offset: n }).unwrap())
                .await;
        let result = client.upload_chunk("ticket", &mut drop, b"abc").await;
        assert_eq!(result.is_ok(), n == 3);
        assert_eq!(drop.checkpoint().offset, if n == 3 { 3 } else { 0 });
        task.await.unwrap();
    }
    let receipt = CompleteSessionResponse {
        bytes_written: 3,
        landed_path: "dir/a".into(),
        sha256: hex::encode(drop.checkpoint().prefix_sha256),
    };
    let (client, task) = h2_fixture(serde_json::to_vec(&receipt).unwrap()).await;
    assert_eq!(
        client
            .complete_drop("ticket", drop)
            .await
            .unwrap()
            .bytes_written,
        3
    );
    task.await.unwrap();
}

#[test]
fn ticket_authority_checks_legacy_and_scoped_source_policy_and_proof() {
    let seed: [u8; 32] =
        hex::decode("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
            .unwrap()
            .try_into()
            .unwrap();
    let key = STANDARD.encode(
        hex::decode("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a").unwrap(),
    );
    let proof = STANDARD.encode(
        hex::decode("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c").unwrap(),
    );
    let mut authority = TicketAuthority {
        ticket_verify_public_key_b64: &key,
        account_id: "a",
        source_device_id: "s",
        source_proof_pubkey_b64: &proof,
        min_revocation_gen: 4,
        min_policy_gen: 0,
    };
    let old = crypto::sign_terminal_ticket(
        &seed.into(),
        &crypto::TerminalTicketClaims {
            purpose: "terminal".into(),
            user_id: "a".into(),
            source_device_id: "s".into(),
            target_device_id: "t".into(),
            jti: "id".into(),
            iat: 100,
            exp: 160,
            revocation_gen: 4,
        },
    );
    authority.verify_terminal(&old, "t", 100).unwrap();
    authority.min_policy_gen = 2;
    assert!(authority.verify_terminal(&old, "t", 101).is_err());
    let token = crypto::sign_capability_ticket(
        &seed.into(),
        &crypto::ScopedTicketClaims {
            version: 2,
            account_id: "a".into(),
            source_device_id: "s".into(),
            target_device_id: "t".into(),
            scopes: vec![Capability::TerminalOpen],
            iat: 100,
            exp: 160,
            jti: "j".into(),
            revocation_gen: 4,
            policy_gen: 2,
            source_proof_pubkey_b64: Some(proof.clone()),
        },
    )
    .unwrap();
    authority.verify_terminal(&token, "t", 159).unwrap();
    assert!(authority.verify_terminal(&token, "t", 160).is_err());
    assert!(authority.verify_terminal(&token, "other", 101).is_err());
    assert!(authority
        .verify_scoped(&token, "t", Capability::SharedWrite, 101)
        .is_err());
    authority.source_device_id = "wrong";
    assert!(authority.verify_terminal(&token, "t", 101).is_err());
    authority.source_device_id = "s";
    authority.source_proof_pubkey_b64 = &key;
    assert!(authority.verify_terminal(&token, "t", 101).is_err());
}
