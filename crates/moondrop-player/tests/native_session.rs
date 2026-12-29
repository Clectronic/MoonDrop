//! Track P integration tests (`I-P` / G3):
//! - P1: Genuine cryptographic HTTP + mTLS HTTPS loopback server (`/serverinfo -> /pair -> /applist
//!   -> /launch / /resume -> /cancel`) with parallel PIN admin channel, strict P-H01/P-H02/P-M02/
//!   P-M04/P-M07/P-L03 checks, and negative security cases.
//! - P2/P3: Real `moonlight-common-c` encrypted `rtspenc://` (AES-128-GCM) handshake driven through
//!   `SessionCoordinator<NativeConnectionBackend>` + cross-thread `CancelToken` (P-H03/P-H07),
//!   mandatory encryption enforcement (`-701` rejection on plaintext downgrade), `U-P01` SDP
//!   `dynamicRangeMode` verification (P-H13), and real HWND FFmpeg D3D11VA + libdav1d decoding &
//!   non-occluded DXGI `PresentOutcome::Presented` verification (P-H08/P-H10/P-H12/P-H16).

use moondrop_player::{
    ClientIdentity, ClientKeyPair, ColorRange, ColorSpace, EndpointChannel, EndpointHook,
    EndpointRequest, ExternalPairingSigner, LaunchParams, NativeConnectionBackend, NativeEvent,
    NegotiatedVideoMode, NvHttpClient, NvHttpError, NvHttpTarget, PairCancelHandle,
    PairOutcomeError, PairingTlsProvider, PairingTlsStream, PixelLayout, PresentOutcome,
    RenderPath, RouteKind, SessionCoordinator, SessionError, SessionState, StreamPlan,
    TransferFunction, VideoConfigRaw, VideoFormat, abi_valid, core_query,
    ffi::{compute_server_identity_from_cert, load_media_verified, probe_ffmpeg_codecs},
    nvhttp::PairingSocket,
    video::d3d11::NativeD3d11Player,
};
use openssl::{
    hash::MessageDigest,
    pkey::PKey,
    sign::{Signer, Verifier},
    ssl::{SslAcceptor, SslMethod, SslVerifyMode},
    symm::{Cipher, Crypter, Mode, decrypt_aead, encrypt_aead},
    x509::X509,
};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fs,
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream, UdpSocket},
    path::Path,
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};
use windows::{
    Win32::{
        Foundation::{HWND, LPARAM, LRESULT, WPARAM},
        System::LibraryLoader::GetModuleHandleW,
        UI::WindowsAndMessaging::{
            CreateWindowExW, DefWindowProcW, DestroyWindow, RegisterClassExW, WINDOW_EX_STYLE,
            WNDCLASSEXW, WS_OVERLAPPEDWINDOW,
        },
    },
    core::PCWSTR,
};

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn hex_decode(hex: &str) -> Option<Vec<u8>> {
    if !hex.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    for pair in hex.as_bytes().as_chunks::<2>().0 {
        let s = std::str::from_utf8(pair).ok()?;
        out.push(u8::from_str_radix(s, 16).ok()?);
    }
    Some(out)
}

fn aes128_ecb_nopad(key: &[u8; 16], data: &[u8], encrypt: bool) -> Vec<u8> {
    let mode = if encrypt {
        Mode::Encrypt
    } else {
        Mode::Decrypt
    };
    let mut c = Crypter::new(Cipher::aes_128_ecb(), mode, key, None).unwrap();
    c.pad(false);
    let mut out = vec![0u8; data.len() + 16];
    let n = c.update(data, &mut out).unwrap();
    let f = c.finalize(&mut out[n..]).unwrap();
    out.truncate(n + f);
    out
}

fn parse_query(q: &str) -> HashMap<String, String> {
    q.split('&')
        .filter_map(|pair| pair.split_once('='))
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect()
}

struct MockHostState {
    server_cert_pem: String,
    server_key_pem: String,
    rtsp_port: u16,
    override_session_url: Option<String>,
    force_game_session_zero: bool,
    redirect_all: bool,
    oversized_xml: bool,
    force_wrong_pin: bool,

    // Parallel admin PIN delivery channel (mirrors authorized daemon PIN submit!)
    awaiting_admin_pin: bool,
    admin_pin: Option<String>,
    // Pairing crypto state
    aes_key: [u8; 16],
    client_cert_pem: Option<String>,
    server_challenge: [u8; 16],
    server_secret: [u8; 16],
    expected_client_hash: [u8; 32],
    paired: bool,
    events: Vec<String>,
}

struct LoopbackNvHttpServer {
    http_port: u16,
    https_port: u16,
    server_id: String,
    state: Arc<(Mutex<MockHostState>, Condvar)>,
    stop: Arc<AtomicBool>,
    threads: Vec<thread::JoinHandle<()>>,
}

impl LoopbackNvHttpServer {
    fn start(rtsp_port: u16) -> Self {
        let server_kp =
            ClientKeyPair::generate_rsa2048_moondrop().expect("server RSA-2048 keypair");
        let server_cert_pem = server_kp.cert_pem().unwrap().to_owned();
        let server_key_pem = server_kp.key_pem().unwrap().to_owned();
        let (_, server_id) = compute_server_identity_from_cert(&server_cert_pem, None, 0)
            .expect("compute server spki id");

        let http_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        http_listener.set_nonblocking(true).unwrap();
        let http_port = http_listener.local_addr().unwrap().port();

        let https_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        https_listener.set_nonblocking(true).unwrap();
        let https_port = https_listener.local_addr().unwrap().port();

        let state = Arc::new((
            Mutex::new(MockHostState {
                server_cert_pem: server_cert_pem.clone(),
                server_key_pem: server_key_pem.clone(),
                rtsp_port,
                override_session_url: None,
                force_game_session_zero: false,
                redirect_all: false,
                oversized_xml: false,
                force_wrong_pin: false,
                awaiting_admin_pin: false,
                admin_pin: None,
                aes_key: [0u8; 16],
                client_cert_pem: None,
                server_challenge: [0x33u8; 16],
                server_secret: [0x77u8; 16],
                expected_client_hash: [0u8; 32],
                paired: false,
                events: Vec::new(),
            }),
            Condvar::new(),
        ));
        let stop = Arc::new(AtomicBool::new(false));

        let mut acceptor_builder =
            SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server()).unwrap();
        let cert = X509::from_pem(server_cert_pem.as_bytes()).unwrap();
        let pkey = PKey::private_key_from_pem(server_key_pem.as_bytes()).unwrap();
        acceptor_builder.set_certificate(&cert).unwrap();
        acceptor_builder.set_private_key(&pkey).unwrap();
        acceptor_builder.check_private_key().unwrap();
        acceptor_builder.set_verify_callback(SslVerifyMode::PEER, |_, _| true);
        let acceptor = Arc::new(acceptor_builder.build());

        let s_http = Arc::clone(&state);
        let stop_http = Arc::clone(&stop);
        let t_http = thread::spawn(move || {
            while !stop_http.load(Ordering::Acquire) {
                match http_listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                        handle_http_conn(&mut stream, None, false, &s_http, https_port);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        let s_https = Arc::clone(&state);
        let stop_https = Arc::clone(&stop);
        let t_https = thread::spawn(move || {
            while !stop_https.load(Ordering::Acquire) {
                match https_listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                        if let Ok(mut tls) = acceptor.accept(stream) {
                            let peer_der =
                                tls.ssl().peer_certificate().and_then(|c| c.to_der().ok());
                            handle_http_conn(
                                &mut tls,
                                peer_der.as_deref(),
                                true,
                                &s_https,
                                https_port,
                            );
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            http_port,
            https_port,
            server_id,
            state,
            stop,
            threads: vec![t_http, t_https],
        }
    }

    fn submit_admin_pin(&self, pin: &str) {
        let (lock, cvar) = &*self.state;
        let mut st = lock.lock().unwrap();
        // P-M02: Wait for server to have ACTUALLY received `GET /pair?phrase=getservercert`!
        // Under the old buggy ordering (on_pin_ready BEFORE /pair transmit), this would time out
        // and fail because /pair had not been sent yet!
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while !st.awaiting_admin_pin {
            let rem = deadline.saturating_duration_since(std::time::Instant::now());
            if rem.is_zero() {
                panic!("P-M02 violation: on_pin_ready fired before /pair request arrived on host");
            }
            let (guard, timeout) = cvar.wait_timeout(st, rem).unwrap();
            st = guard;
            if timeout.timed_out() && !st.awaiting_admin_pin {
                panic!("P-M02 violation: on_pin_ready fired before /pair request arrived on host");
            }
        }
        st.awaiting_admin_pin = false;
        st.admin_pin = Some(pin.to_owned());
        st.events.push("admin:pin_submitted".into());
        cvar.notify_all();
    }

    fn target(&self, rtsp_port: u16) -> NvHttpTarget {
        NvHttpTarget {
            host: "127.0.0.1".into(),
            http_port: self.http_port,
            https_port: self.https_port,
            expected_rtsp_port: rtsp_port,
        }
    }
}

impl Drop for LoopbackNvHttpServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let (_, cvar) = &*self.state;
        cvar.notify_all();
        for t in self.threads.drain(..) {
            let _ = t.join();
        }
    }
}

fn handle_http_conn<S: Read + Write>(
    stream: &mut S,
    peer_cert_der: Option<&[u8]>,
    is_https: bool,
    state: &Arc<(Mutex<MockHostState>, Condvar)>,
    https_port: u16,
) {
    let mut buf = vec![0u8; 32 * 1024];
    let mut used = 0usize;
    loop {
        match stream.read(&mut buf[used..]) {
            Ok(0) => break,
            Ok(n) => {
                used += n;
                if buf[..used].windows(4).any(|w| w == b"\r\n\r\n") || used == buf.len() {
                    break;
                }
            }
            Err(_) => return,
        }
    }
    let req_str = String::from_utf8_lossy(&buf[..used]);
    let first_line = req_str.lines().next().unwrap_or("");
    let target = first_line.split_whitespace().nth(1).unwrap_or("/");
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let params = parse_query(query);

    let (lock, cvar) = &**state;
    let (status_line, extra_hdr, body) = {
        let mut st = lock.lock().unwrap();
        st.events.push(format!(
            "{}:{}",
            if is_https { "https" } else { "http" },
            path
        ));

        if st.redirect_all {
            (
                "HTTP/1.1 302 Found",
                "Location: https://evil.example.invalid/steal\r\n",
                String::new(),
            )
        } else if st.oversized_xml {
            let huge = format!("<root status_code=\"200\">{}</root>", "A".repeat(1_200_000));
            ("HTTP/1.1 200 OK", "", huge)
        } else {
            match path {
                "/serverinfo" => {
                    let paired = u8::from(st.paired);
                    (
                        "HTTP/1.1 200 OK",
                        "",
                        format!(
                            "<?xml version=\"1.0\" encoding=\"utf-8\"?><root status_code=\"200\"><hostname>MoonDropHost</hostname><appversion>7.1.431.-1</appversion><GfeVersion>3.23.0.74</GfeVersion><uniqueid>HOST00112233</uniqueid><HttpsPort>{https_port}</HttpsPort><PairStatus>{paired}</PairStatus><ServerCodecModeSupport>8323329</ServerCodecModeSupport><currentgame>0</currentgame></root>"
                        ),
                    )
                }
                "/unpair" => {
                    st.paired = false;
                    st.awaiting_admin_pin = false;
                    st.admin_pin = None;
                    (
                        "HTTP/1.1 200 OK",
                        "",
                        "<root status_code=\"200\"></root>".into(),
                    )
                }
                "/pair" => {
                    if let Some(phrase) = params.get("phrase") {
                        if phrase == "getservercert" {
                            let salt = hex_decode(params.get("salt").map_or("", String::as_str))
                                .unwrap_or_default();
                            let client_pem_bytes =
                                hex_decode(params.get("clientcert").map_or("", String::as_str))
                                    .unwrap_or_default();
                            st.client_cert_pem =
                                Some(String::from_utf8_lossy(&client_pem_bytes).into_owned());
                            st.awaiting_admin_pin = true;
                            cvar.notify_all();
                            while st.admin_pin.is_none() {
                                let (guard, timeout) =
                                    cvar.wait_timeout(st, Duration::from_secs(3)).unwrap();
                                st = guard;
                                if timeout.timed_out() {
                                    break;
                                }
                            }
                            // P-L03: Derive a guaranteed-different 4-digit PIN (never hardcoded "0000"
                            // which could collide 1/10000 with the random PIN).
                            let real_pin = st.admin_pin.clone().unwrap_or_else(|| "9999".into());
                            let pin = if st.force_wrong_pin {
                                let n = real_pin.parse::<u32>().unwrap_or(0);
                                format!("{:04}", (n + 1) % 10_000)
                            } else {
                                real_pin
                            };
                            let mut h = Sha256::new();
                            h.update(&salt);
                            h.update(pin.as_bytes());
                            let digest = h.finalize();
                            st.aes_key.copy_from_slice(&digest[..16]);
                            let cert_hex = hex_encode(st.server_cert_pem.as_bytes());
                            (
                                "HTTP/1.1 200 OK",
                                "",
                                format!(
                                    "<root status_code=\"200\"><paired>1</paired><plaincert>{cert_hex}</plaincert></root>"
                                ),
                            )
                        } else if phrase == "pairchallenge" {
                            let ok = is_https
                                && peer_cert_der.is_some()
                                && st.client_cert_pem.as_ref().is_some_and(|pem| {
                                    X509::from_pem(pem.as_bytes())
                                        .ok()
                                        .and_then(|c| c.to_der().ok())
                                        .as_deref()
                                        == peer_cert_der
                                });
                            if ok {
                                st.paired = true;
                                (
                                    "HTTP/1.1 200 OK",
                                    "",
                                    "<root status_code=\"200\"><paired>1</paired></root>".into(),
                                )
                            } else {
                                (
                                    "HTTP/1.1 200 OK",
                                    "",
                                    "<root status_code=\"200\"><paired>0</paired></root>".into(),
                                )
                            }
                        } else {
                            (
                                "HTTP/1.1 200 OK",
                                "",
                                "<root status_code=\"200\"><paired>0</paired></root>".into(),
                            )
                        }
                    } else if let Some(ch_hex) = params.get("clientchallenge") {
                        let enc_ch = hex_decode(ch_hex).unwrap_or_default();
                        let client_ch = aes128_ecb_nopad(&st.aes_key, &enc_ch, false);
                        let srv_cert = X509::from_pem(st.server_cert_pem.as_bytes()).unwrap();
                        let mut h = Sha256::new();
                        h.update(&client_ch[..16]);
                        h.update(srv_cert.signature().as_slice());
                        h.update(&st.server_secret);
                        let srv_resp = h.finalize();
                        let mut plain = Vec::with_capacity(48);
                        plain.extend_from_slice(&srv_resp);
                        plain.extend_from_slice(&st.server_challenge);
                        let enc_resp = aes128_ecb_nopad(&st.aes_key, &plain, true);
                        (
                            "HTTP/1.1 200 OK",
                            "",
                            format!(
                                "<root status_code=\"200\"><paired>1</paired><challengeresponse>{}</challengeresponse></root>",
                                hex_encode(&enc_resp)
                            ),
                        )
                    } else if let Some(resp_hex) = params.get("serverchallengeresp") {
                        let enc = hex_decode(resp_hex).unwrap_or_default();
                        let dec = aes128_ecb_nopad(&st.aes_key, &enc, false);
                        st.expected_client_hash.copy_from_slice(&dec[..32]);
                        let srv_key = PKey::private_key_from_pem(st.server_key_pem.as_bytes()).unwrap();
                        let mut signer = Signer::new(MessageDigest::sha256(), &srv_key).unwrap();
                        signer.update(&st.server_secret).unwrap();
                        let sig = signer.sign_to_vec().unwrap();
                        let mut payload = Vec::with_capacity(16 + sig.len());
                        payload.extend_from_slice(&st.server_secret);
                        payload.extend_from_slice(&sig);
                        (
                            "HTTP/1.1 200 OK",
                            "",
                            format!(
                                "<root status_code=\"200\"><paired>1</paired><pairingsecret>{}</pairingsecret></root>",
                                hex_encode(&payload)
                            ),
                        )
                    } else if let Some(csec_hex) = params.get("clientpairingsecret") {
                        let raw = hex_decode(csec_hex).unwrap_or_default();
                        let c_secret = &raw[..16];
                        let c_sig = &raw[16..];
                        let cli_cert =
                            X509::from_pem(st.client_cert_pem.as_deref().unwrap().as_bytes())
                                .unwrap();
                        let cli_pub = cli_cert.public_key().unwrap();
                        let mut ver = Verifier::new(MessageDigest::sha256(), &cli_pub).unwrap();
                        ver.update(c_secret).unwrap();
                        let sig_ok = ver.verify(c_sig).unwrap_or(false);
                        let mut h = Sha256::new();
                        h.update(&st.server_challenge);
                        h.update(cli_cert.signature().as_slice());
                        h.update(c_secret);
                        let digest = h.finalize();
                        let hash_ok = digest[..] == st.expected_client_hash;
                        let paired = u8::from(sig_ok && hash_ok);
                        (
                            "HTTP/1.1 200 OK",
                            "",
                            format!("<root status_code=\"200\"><paired>{paired}</paired></root>"),
                        )
                    } else {
                        ("HTTP/1.1 400 Bad Request", "", String::new())
                    }
                }
                "/applist" if is_https && st.paired => (
                    "HTTP/1.1 200 OK",
                    "",
                    "<root status_code=\"200\"><App><ID>100</ID><AppTitle>Desktop &amp; Apps</AppTitle><IsHdrSupported>1</IsHdrSupported></App></root>".into(),
                ),
                "/launch" | "/resume" if is_https && st.paired => {
                    assert!(query.contains("corever=1"), "launch/resume must carry &corever=1");
                    assert!(query.contains("localAudioPlayMode="));
                    let url = st
                        .override_session_url
                        .clone()
                        .unwrap_or_else(|| format!("rtspenc://127.0.0.1:{}", st.rtsp_port));
                    let gs = if st.force_game_session_zero { 0 } else { 1 };
                    (
                        "HTTP/1.1 200 OK",
                        "",
                        format!(
                            "<root status_code=\"200\"><gamesession>{gs}</gamesession><sessionUrl0>{url}</sessionUrl0></root>"
                        ),
                    )
                }
                "/cancel" if is_https && st.paired => (
                    "HTTP/1.1 200 OK",
                    "",
                    "<root status_code=\"200\"><cancel>1</cancel></root>".into(),
                ),
                _ => ("HTTP/1.1 404 Not Found", "", String::new()),
            }
        }
    };

    let resp = format!(
        "{status_line}\r\n{extra_hdr}Content-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

// The external integration test creates the key inside the provider. Only the
// certificate leaves it, and CertificateVerify is negotiated separately by TLS.
struct TestKeyStore {
    key: PKey<openssl::pkey::Private>,
    cert: String,
    calls: Mutex<Vec<Vec<u8>>>,
    corrupt: bool,
}

impl TestKeyStore {
    fn new(corrupt: bool) -> Self {
        let key = PKey::from_rsa(openssl::rsa::Rsa::generate(2048).unwrap()).unwrap();
        let mut cert = X509::builder().unwrap();
        let mut subject = openssl::x509::X509NameBuilder::new().unwrap();
        subject.append_entry_by_text("CN", "Test Identity").unwrap();
        let subject = subject.build();
        cert.set_subject_name(&subject).unwrap();
        cert.set_issuer_name(&subject).unwrap();
        cert.set_pubkey(&key).unwrap();
        cert.set_not_before(&openssl::asn1::Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        cert.set_not_after(&openssl::asn1::Asn1Time::days_from_now(1).unwrap())
            .unwrap();
        cert.sign(&key, MessageDigest::sha256()).unwrap();
        Self {
            key,
            cert: String::from_utf8(cert.build().to_pem().unwrap()).unwrap(),
            calls: Mutex::new(Vec::new()),
            corrupt,
        }
    }
}

impl ExternalPairingSigner for TestKeyStore {
    fn certificate_pem(&self) -> &str {
        &self.cert
    }
    fn sign_sha256_pkcs1v15(&self, data: &[u8]) -> Result<Vec<u8>, NvHttpError> {
        self.calls.lock().unwrap().push(data.to_vec());
        let mut signer = Signer::new(MessageDigest::sha256(), &self.key).unwrap();
        signer.update(data).unwrap();
        let mut signature = signer.sign_to_vec().unwrap();
        if self.corrupt {
            signature[0] ^= 1;
        }
        Ok(signature)
    }
}

impl PairingTlsProvider for TestKeyStore {
    fn connect<'a>(
        &self,
        tcp: PairingSocket<'a>,
        host: &str,
        cert: &str,
        pin: Option<&[u8]>,
        deadline: std::time::Instant,
    ) -> Result<Box<dyn PairingTlsStream + 'a>, NvHttpError> {
        assert!(deadline > std::time::Instant::now());
        assert_eq!(cert, self.cert);
        assert!(pin.is_some());
        let mut builder = openssl::ssl::SslConnector::builder(SslMethod::tls_client()).unwrap();
        builder.set_verify(SslVerifyMode::NONE);
        builder
            .set_certificate(&X509::from_pem(cert.as_bytes()).unwrap())
            .unwrap();
        builder.set_private_key(&self.key).unwrap();
        let mut config = builder.build().configure().unwrap();
        config.set_verify_hostname(false);
        Ok(Box::new(config.connect(host, tcp).unwrap()))
    }
}

#[test]
fn ad09_external_signer_without_key_pem_pairs_and_rejects_bad_signature() {
    for corrupt in [false, true] {
        let srv = LoopbackNvHttpServer::start(48010);
        let client = NvHttpClient::new(srv.target(48010), Duration::from_secs(5));
        let provider = Arc::new(TestKeyStore::new(corrupt));
        let result = client.pair_with_signer(
            "0123456789ABCDEF",
            &srv.server_id,
            &PairCancelHandle::new(),
            std::time::Instant::now() + Duration::from_secs(5),
            provider.clone(),
            &*provider,
            |pin| {
                srv.submit_admin_pin(pin);
                Ok(())
            },
        );
        assert_eq!(Arc::strong_count(&provider), 1);
        let calls = provider.calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].len(), 16);
        let state = srv.state.0.lock().unwrap();
        if corrupt {
            assert!(matches!(
                result,
                Err(PairOutcomeError::Failed(NvHttpError::PairingFailed(-3)))
            ));
            assert!(!state.paired);
            assert!(state.events.iter().any(|s| s == "http:/unpair"));
        } else {
            let paired = result.unwrap();
            assert_eq!(paired.server_id, srv.server_id);
            assert!(state.paired);
        }
    }
}

#[test]
fn ad09_raw_secret_signature_matches_platform_and_golden_digest_info() {
    use std::ffi::{CString, c_char, c_void};
    unsafe extern "C" {
        fn PltParsePemPrivateKey(pem: *const c_char, len: usize) -> *mut c_void;
        fn PltSignData(
            key: *mut c_void,
            data: *const u8,
            len: usize,
            sig: *mut *mut u8,
            size: *mut usize,
        ) -> bool;
        fn PltFreePrivateKey(key: *mut c_void);
        fn free(ptr: *mut c_void);
    }
    // A separate exportable fixture is used only for parity against the locked C implementation.
    let provider = TestKeyStore::new(false);
    let pem = zeroize::Zeroizing::new(provider.key.private_key_to_pem_pkcs8().unwrap());
    let signer =
        moondrop_player::PemPairingSigner::new(&provider.cert, std::str::from_utf8(&pem).unwrap())
            .unwrap();
    let raw: [u8; 16] = std::array::from_fn(|i| i as u8);
    let expected = unsafe {
        let c = CString::new(pem.as_slice()).unwrap();
        let key = PltParsePemPrivateKey(c.as_ptr(), pem.len());
        assert!(!key.is_null());
        let mut sig = std::ptr::null_mut();
        let mut len = 0;
        assert!(PltSignData(
            key,
            raw.as_ptr(),
            raw.len(),
            &mut sig,
            &mut len
        ));
        let bytes = std::slice::from_raw_parts(sig, len).to_vec();
        free(sig.cast());
        PltFreePrivateKey(key);
        bytes
    };
    assert_eq!(expected.len(), 256);
    assert_eq!(signer.sign_sha256_pkcs1v15(&raw).unwrap(), expected);
    assert_eq!(provider.sign_sha256_pkcs1v15(&raw).unwrap(), expected);
    // Fixed RFC 8017 encoded message for 00..0f, independent of the generated modulus.
    let mut em = [0; 256];
    let n = provider
        .key
        .rsa()
        .unwrap()
        .public_decrypt(&expected, &mut em, openssl::rsa::Padding::PKCS1)
        .unwrap();
    assert_eq!(
        hex_encode(&em[..n]),
        "3031300d060960864801650304020105000420be45cb2605bf36bebde684841a28f0fd43c69850a3dce5fedba69928ee3a8991"
    );
}

#[test]
fn ad10_protocol_manifest_covers_pinned_inputs_and_six_invariants() {
    let manifest = moondrop_player::protocol_patch_manifest();
    assert_eq!(
        manifest
            .lines()
            .filter_map(|l| l.strip_prefix("verified "))
            .collect::<Vec<_>>(),
        [
            "no-preframe-mouse",
            "frozen-generation",
            "termination-drain",
            "encrypted-rtsp",
            "all-encryption",
            "explicit-hdr"
        ]
    );
    for (kind, count) in [("input ", 8), ("output ", 7)] {
        let hashes = manifest
            .lines()
            .filter_map(|l| l.strip_prefix(kind))
            .collect::<Vec<_>>();
        assert_eq!(hashes.len(), count);
        for row in hashes {
            let (_, digest) = row.split_once(' ').unwrap();
            assert_eq!(hex_decode(digest).unwrap().len(), 32);
        }
    }
}

#[test]
fn i_p1_loopback_pairing_launch_resume_cancel_and_negative_security_cases() {
    assert!(abi_valid());
    assert_eq!(core_query(), "&corever=1");

    let srv = LoopbackNvHttpServer::start(48010);
    let client = NvHttpClient::new(srv.target(48010), Duration::from_secs(5));

    // 0. P-H01: Empty expected_server_id MUST be rejected immediately before any network traffic!
    let pin_called = Arc::new(AtomicBool::new(false));
    let pin_called_c = Arc::clone(&pin_called);
    let empty_err = client.run_pairing("0123456789ABCDEF", "", move |_| {
        pin_called_c.store(true, Ordering::Release);
        Ok(())
    });
    assert_eq!(empty_err.unwrap_err(), NvHttpError::ServerIdMismatch);
    assert!(!pin_called.load(Ordering::Acquire));

    // 1. Positive end-to-end cryptographic pairing with concurrent admin PIN submission!
    let info = client.fetch_server_info(false, None, None).unwrap();
    assert_eq!(info.app_version, "7.1.431.-1");
    assert_eq!(info.https_port, srv.https_port);
    assert!(!info.pair_status);

    let paired = client
        .run_pairing("0123456789ABCDEF", &srv.server_id, |pin| {
            srv.submit_admin_pin(pin);
            Ok(())
        })
        .expect("genuine cryptographic pairing must succeed with LI_PS_OK");
    assert_eq!(paired.server_id, srv.server_id);
    assert!(paired.server_cert_pem.is_some());

    // P-M02: Verify `/pair` HTTP request arrived BEFORE `admin:pin_submitted`!
    {
        let evs = &srv.state.0.lock().unwrap().events;
        let pair_idx = evs.iter().position(|e| e == "http:/pair");
        let pin_idx = evs.iter().position(|e| e == "admin:pin_submitted");
        assert!(
            matches!((pair_idx, pin_idx), (Some(p), Some(a)) if p < a),
            "P-M02: /pair must be transmitted before admin PIN submit; events={evs:?}"
        );
    }

    // 2. `/applist` (including entity decode P-M05) -> `/launch` -> `/resume` -> `/cancel`!
    let apps = client
        .fetch_app_list(&paired.client, paired.server_cert_pem.as_deref())
        .unwrap();
    assert_eq!(apps.len(), 1);
    assert_eq!(apps[0].id, 100);
    assert_eq!(apps[0].title, "Desktop & Apps");
    assert!(apps[0].is_hdr_supported);

    // P-M07: launch_or_resume generates fresh per-call SessionKeys internally!
    let (launch, launch_keys) = client
        .launch_or_resume(
            &paired.client,
            paired.server_cert_pem.as_deref(),
            &LaunchParams {
                app_id: 100,
                audio_on_host: true,
                resume: false,
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(launch.session_url0, "rtspenc://127.0.0.1:48010");

    let (resume, resume_keys) = client
        .launch_or_resume(
            &paired.client,
            paired.server_cert_pem.as_deref(),
            &LaunchParams {
                app_id: 100,
                audio_on_host: false,
                resume: true,
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(resume.session_url0, "rtspenc://127.0.0.1:48010");
    assert_ne!(
        launch_keys.rikey, resume_keys.rikey,
        "P-M07: every launch/resume must mint fresh AES rikey"
    );
    assert_ne!(
        launch_keys.rikeyid, resume_keys.rikeyid,
        "P-M07: every launch/resume must mint fresh rikeyid"
    );
    client
        .cancel_session(&paired.client, paired.server_cert_pem.as_deref())
        .unwrap();

    // 3. Negative: plaintext rtsp://, mismatched port, parser-differential path/userinfo (P-H02),
    //    and gamesession=0 (P-M04) MUST ALL be rejected!
    {
        let mut st = srv.state.0.lock().unwrap();
        st.override_session_url = Some("rtsp://127.0.0.1:48010".into());
    }
    assert!(matches!(
        client.launch_or_resume(
            &paired.client,
            paired.server_cert_pem.as_deref(),
            &LaunchParams::default(),
        ),
        Err(NvHttpError::PlaintextSessionRejected(_))
    ));
    for evil_url in [
        "rtspenc://127.0.0.1:48099",
        "rtspenc://127.0.0.1:48010/evil:9999",
        "rtspenc://user@127.0.0.1:48010",
        "rtspenc://127.0.0.1:48010?x=:9999",
    ] {
        {
            let mut st = srv.state.0.lock().unwrap();
            st.override_session_url = Some(evil_url.into());
        }
        assert!(
            matches!(
                client.launch_or_resume(
                    &paired.client,
                    paired.server_cert_pem.as_deref(),
                    &LaunchParams::default(),
                ),
                Err(NvHttpError::SessionUrlMismatch { .. })
            ),
            "P-H02: evil URL `{evil_url}` must be rejected"
        );
    }
    {
        let mut st = srv.state.0.lock().unwrap();
        st.override_session_url = None;
        st.force_game_session_zero = true;
    }
    assert!(matches!(
        client.launch_or_resume(
            &paired.client,
            paired.server_cert_pem.as_deref(),
            &LaunchParams::default(),
        ),
        Err(NvHttpError::BusyOrRejected(_))
    ));
    {
        let mut st = srv.state.0.lock().unwrap();
        st.force_game_session_zero = false;
    }

    // 4. Negative: cross-target 302 redirect & oversized XML (> 1 MiB) MUST be rejected!
    {
        let mut st = srv.state.0.lock().unwrap();
        st.redirect_all = true;
    }
    assert!(matches!(
        client.fetch_server_info(false, None, None),
        Err(NvHttpError::RedirectRejected { status: 302, .. })
    ));
    {
        let mut st = srv.state.0.lock().unwrap();
        st.redirect_all = false;
        st.oversized_xml = true;
    }
    assert!(matches!(
        client.fetch_server_info(false, None, None),
        Err(NvHttpError::XmlTooLarge(_))
    ));
    {
        let mut st = srv.state.0.lock().unwrap();
        st.oversized_xml = false;
        st.admin_pin = None;
        st.awaiting_admin_pin = false;
    }

    // 5. Negative: wrong expected_server_id MUST abort with ServerIdMismatch and emit /unpair!
    let err_id = client.run_pairing("0123456789ABCDEF", "spki-00000000", |pin| {
        srv.submit_admin_pin(pin);
        Ok(())
    });
    assert_eq!(err_id.unwrap_err(), NvHttpError::ServerIdMismatch);
    assert!(
        srv.state
            .0
            .lock()
            .unwrap()
            .events
            .iter()
            .any(|e| e == "http:/unpair")
    );

    // 6. Negative: wrong PIN (guaranteed distinct from real PIN, P-L03) MUST abort with IncorrectPin!
    {
        let mut st = srv.state.0.lock().unwrap();
        st.admin_pin = None;
        st.force_wrong_pin = true;
    }
    let err_pin = client.run_pairing("0123456789ABCDEF", &srv.server_id, |pin| {
        srv.submit_admin_pin(pin);
        Ok(())
    });
    assert_eq!(err_pin.unwrap_err(), NvHttpError::IncorrectPin);

    // 7. Negative: wrong client cert / TLS pin mismatch rejected before HTTP body!
    let wrong_kp = ClientKeyPair::generate_rsa2048_moondrop().unwrap();
    let bad_id = ClientIdentity {
        cert_pem: paired.client.cert_pem.clone(),
        key_pem: paired.client.key_pem.clone(),
        unique_id: "0123456789ABCDEF".into(),
    };
    assert!(matches!(
        client.fetch_server_info(true, Some(&bad_id), Some(wrong_kp.cert_pem().unwrap())),
        Err(NvHttpError::TlsPinMismatch)
    ));
}

fn read_sealed_rtsp(stream: &mut TcpStream, key: &[u8; 16]) -> Option<(u32, String)> {
    let mut hdr = [0u8; 24];
    stream.read_exact(&mut hdr).ok()?;
    let type_and_len = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
    assert_ne!(
        type_and_len & 0x8000_0000,
        0,
        "client RTSP request MUST be encrypted!"
    );
    let len = (type_and_len & !0x8000_0000) as usize;
    let seq = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
    let tag = &hdr[8..24];
    let mut ct = vec![0u8; len];
    stream.read_exact(&mut ct).ok()?;
    let mut iv = [0u8; 12];
    iv[..4].copy_from_slice(&seq.to_le_bytes());
    iv[10] = b'C';
    iv[11] = b'R';
    let pt = decrypt_aead(Cipher::aes_128_gcm(), key, Some(&iv), &[], &ct, tag).ok()?;
    Some((seq, String::from_utf8_lossy(&pt).into_owned()))
}

fn write_sealed_rtsp(stream: &mut TcpStream, key: &[u8; 16], seq: u32, payload: &str) {
    let mut iv = [0u8; 12];
    iv[..4].copy_from_slice(&seq.to_le_bytes());
    iv[10] = b'H';
    iv[11] = b'R';
    let mut tag = [0u8; 16];
    let ct = encrypt_aead(
        Cipher::aes_128_gcm(),
        key,
        Some(&iv),
        &[],
        payload.as_bytes(),
        &mut tag,
    )
    .unwrap();
    let mut out = Vec::with_capacity(24 + ct.len());
    out.extend_from_slice(&(0x8000_0000u32 | (payload.len() as u32)).to_be_bytes());
    out.extend_from_slice(&seq.to_be_bytes());
    out.extend_from_slice(&tag);
    out.extend_from_slice(&ct);
    let _ = stream.write_all(&out);
    let _ = stream.flush();
}

fn make_plan(rtsp_port: u16) -> StreamPlan {
    StreamPlan {
        session_id: "sess-i-p".into(),
        device_id: "dev-i-p".into(),
        device_alias: "TestHost".into(),
        target_addr: "127.0.0.1".into(),
        http_port: 47989,
        https_port: 47984,
        rtsp_port,
        expected_server_id: "spki-test-host".into(),
        app_id: 100,
        route_kind: RouteKind::DirectP2p,
        max_bitrate_kbps: 20_000,
        max_fps: 60,
        expires_at_ms: 999_999,
        quit_after: false,
        authorized_to_quit: false,
    }
}

fn run_rtsp_handshake_and_capture_announce(
    mode: &NegotiatedVideoMode,
    scm: u32,
) -> (Vec<String>, String, Result<(), SessionError>, SessionState) {
    rtsp_with_transport(mode, scm, None, [48000, 47998, 47999], |_| None)
}

fn rtsp_with_transport(
    mode: &NegotiatedVideoMode,
    scm: u32,
    enet_peer: Option<UdpSocket>,
    ports: [u16; 3],
    make_hook: impl FnOnce(SocketAddr) -> Option<EndpointHook>,
) -> (Vec<String>, String, Result<(), SessionError>, SessionState) {
    let key = [0x42u8; 16];
    let iv = [0u8; 16];

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let rtsp = listener.local_addr().unwrap();
    let mut backend = NativeConnectionBackend::new(|| {}, || Ok(()));
    if let Some(hook) = make_hook(rtsp) {
        backend = backend.with_endpoint_hook(hook);
    }
    let logical = if enet_peer.is_some() {
        "192.0.2.17:46010".parse().unwrap()
    } else {
        rtsp
    };
    let saw_rtsp_flow = Arc::new(Mutex::new(Vec::<String>::new()));
    let announce_body = Arc::new(Mutex::new(String::new()));
    let flow_c = Arc::clone(&saw_rtsp_flow);
    let ann_c = Arc::clone(&announce_body);
    let stop_srv = Arc::new(AtomicBool::new(false));
    let stop_srv_c = Arc::clone(&stop_srv);

    let mut coord = SessionCoordinator::new(backend);
    let mut plan = make_plan(logical.port());
    plan.target_addr = logical.ip().to_string();
    coord.begin_plan(plan, 100).unwrap();
    coord.enter_launching().unwrap();
    let cancel_token = coord.cancel_token();
    let srv = thread::spawn(move || {
        let mut count = 0u32;
        while count < 7 && !stop_srv_c.load(Ordering::Acquire) {
            let mut s = match listener.accept() {
                Ok((s, _)) => s,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                    continue;
                }
                Err(_) => break,
            };
            count += 1;
            let _ = s.set_nonblocking(false);
            let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
            let Some((seq, req)) = read_sealed_rtsp(&mut s, &key) else {
                break;
            };
            let first = req.lines().next().unwrap_or("");
            let method = first.split_whitespace().next().unwrap_or("").to_owned();
            let cseq = req
                .lines()
                .find_map(|l| l.strip_prefix("CSeq:").map(|v| v.trim().to_owned()))
                .unwrap_or_else(|| "1".into());
            flow_c.lock().unwrap().push(method.clone());

            let resp = match method.as_str() {
                "OPTIONS" => format!("RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\n\r\n"),
                "DESCRIBE" => {
                    let sdp = concat!(
                        "a=x-ss-general.featureFlags:1\r\n",
                        "a=x-ss-general.encryptionSupported:7\r\n",
                        "a=x-ss-general.encryptionRequested:7\r\n",
                        "sprop-parameter-sets=AAAAAU\r\n",
                        "a=fmtp:97 surround-params=21101\r\n"
                    );
                    format!(
                        "RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nContent-Length: {}\r\n\r\n{sdp}",
                        sdp.len()
                    )
                }
                "SETUP" => {
                    let port = if first.contains("audio") {
                        ports[0]
                    } else if first.contains("video") {
                        ports[1]
                    } else {
                        ports[2]
                    };
                    format!(
                        "RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nSession: DEADBEEF;timeout=90\r\nTransport: unicast;server_port={port}\r\nX-SS-Ping-Payload: 0123456789ABCDEF\r\nX-SS-Connect-Data: 12345\r\n\r\n"
                    )
                }
                "ANNOUNCE" => {
                    *ann_c.lock().unwrap() = req.clone();
                    format!("RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nSession: DEADBEEF\r\n\r\n")
                }
                "PLAY" => {
                    // Cancel from the peer thread while the client is still awaiting PLAY.
                    // A timer can expire after a fast local handshake has already returned.
                    if enet_peer.is_none() {
                        assert!(cancel_token.is_connecting());
                        assert!(cancel_token.cancel());
                    }
                    format!("RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nSession: DEADBEEF\r\n\r\n")
                }
                _ => format!("RTSP/1.0 400 Bad Request\r\nCSeq: {cseq}\r\n\r\n"),
            };
            write_sealed_rtsp(&mut s, &key, seq, &resp);
            if method == "PLAY"
                && let Some(peer) = &enet_peer
            {
                drop(s);
                let mut packet = [0; 1024];
                let n = peer.recv(&mut packet).unwrap();
                assert!(cancel_token.cancel());
                assert!(
                    packet[..n]
                        .windows(4)
                        .any(|bytes| bytes == 12345u32.to_be_bytes())
                );
            }
        }
    });

    let start_res = coord.start_stream(
        "7.1.431.-1".into(),
        "3.23.0.74".into(),
        format!("rtspenc://{logical}"),
        scm,
        mode,
        4000,
        6000,
        ColorSpace::Rec709,
        ColorRange::Limited,
        key,
        iv,
        Arc::new(|_, _| {}),
    );

    stop_srv.store(true, Ordering::Release);
    srv.join().unwrap();
    let final_state = coord.state();
    (
        saw_rtsp_flow.lock().unwrap().clone(),
        announce_body.lock().unwrap().clone(),
        start_res,
        final_state,
    )
}

static RTSP_SERIAL: Mutex<()> = Mutex::new(());
fn rtsp_test_mode() -> NegotiatedVideoMode {
    NegotiatedVideoMode {
        video_format: VideoFormat::HEVC_MAIN,
        width: 640,
        height: 360,
        fps: 60,
        bit_depth: 8,
        transfer_function: TransferFunction::Sdr,
        hdr10: false,
        dynamic_range_mode: 0,
        hardware_decode: true,
        render_path: RenderPath::DirectSample,
        pixel_layout: PixelLayout::Nv12,
        degradations: Vec::new(),
    }
}

#[test]
fn ad05_encrypted_setup_waits_for_ready_and_routes_first_ping() {
    let _serial = RTSP_SERIAL.lock().unwrap();
    let audio = UdpSocket::bind("127.0.0.1:0").unwrap();
    audio
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mapped = audio.local_addr().unwrap();
    let enet = UdpSocket::bind("127.0.0.1:0").unwrap();
    enet.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let control = enet.local_addr().unwrap();
    let (rtsp_tx, rtsp_rx) = std::sync::mpsc::channel();
    let logical = UdpSocket::bind("127.0.0.1:0").unwrap();
    logical.set_nonblocking(true).unwrap();
    let ports = [logical.local_addr().unwrap().port(), 41002, 41003];
    let (tx, rx) = std::sync::mpsc::channel::<EndpointRequest>();
    let (close_tx, close_rx) = std::sync::mpsc::channel();
    let worker = thread::spawn(move || {
        let first = rx.recv_timeout(Duration::from_secs(3)).unwrap();
        assert_eq!(first.channel, EndpointChannel::Rtsp);
        let generation = first.generation;
        let remote = first.remote;
        assert_eq!(remote, "192.0.2.17:46010".parse().unwrap());
        assert!(first.ready(Some(rtsp_rx.recv().unwrap())));
        for (channel, port) in [
            EndpointChannel::Audio,
            EndpointChannel::Video,
            EndpointChannel::ControlEnet,
        ]
        .into_iter()
        .zip(ports)
        {
            let request = rx.recv_timeout(Duration::from_secs(3)).unwrap();
            assert_eq!(request.generation, generation);
            assert_eq!(request.channel, channel);
            assert_eq!(request.remote, SocketAddr::new(remote.ip(), port));
            if channel == EndpointChannel::Audio {
                assert!(logical.recv(&mut [0; 64]).is_err());
                assert!(request.ready(Some(mapped)));
                let mut packet = [0; 64];
                let n = audio.recv(&mut packet).unwrap();
                assert!(packet[..n].windows(16).any(|x| x == b"0123456789ABCDEF"));
            } else if channel == EndpointChannel::ControlEnet {
                assert!(request.ready(Some(control)));
            } else {
                assert!(request.ready(Some("127.0.0.1:41002".parse().unwrap())));
            }
        }
        assert!(logical.recv(&mut [0; 64]).is_err());
        generation
    });
    let (flow, announce, result, state) =
        rtsp_with_transport(&rtsp_test_mode(), 0x0101, Some(enet), ports, |rtsp| {
            rtsp_tx.send(rtsp).unwrap();
            Some(EndpointHook::new(
                Duration::from_secs(3),
                move |req| tx.send(req).unwrap(),
                move |generation| close_tx.send(generation).unwrap(),
            ))
        });
    let generation = worker.join().unwrap();
    assert_eq!(close_rx.into_iter().collect::<Vec<_>>(), [generation]);
    assert_eq!(
        flow,
        [
            "OPTIONS", "DESCRIBE", "SETUP", "SETUP", "SETUP", "ANNOUNCE", "PLAY"
        ]
    );
    assert!(announce.contains("41002"));
    assert!(announce.contains("192.0.2.17"));
    assert!(matches!(result, Err(SessionError::Cancelled)));
    assert_eq!(state, SessionState::Closed);
}

#[test]
fn ad05_failed_ready_aborts_before_audio_notify_and_next_generation_is_clean() {
    let _serial = RTSP_SERIAL.lock().unwrap();
    let audio = UdpSocket::bind("127.0.0.1:0").unwrap();
    audio.set_nonblocking(true).unwrap();
    let ports = [audio.local_addr().unwrap().port(), 41102, 41103];
    let (tx, rx) = std::sync::mpsc::channel();
    let (flow, _, result, state) =
        rtsp_with_transport(&rtsp_test_mode(), 0x0101, None, ports, |_| {
            Some(EndpointHook::new(
                Duration::from_secs(2),
                |req| {
                    if req.channel == EndpointChannel::Rtsp {
                        req.ready(None);
                    } else {
                        req.reject();
                    }
                },
                move |generation| tx.send(generation).unwrap(),
            ))
        });
    assert_eq!(flow, ["OPTIONS", "DESCRIBE", "SETUP"]);
    assert_eq!(state, SessionState::Closed);
    assert!(matches!(result, Err(SessionError::StartFailed(-704))));
    assert!(audio.recv(&mut [0; 64]).is_err());
    let old = rx.recv().unwrap();
    assert!(rx.try_recv().is_err());
    let (tx, rx) = std::sync::mpsc::channel();
    let (flow, _, result, _) = rtsp_with_transport(&rtsp_test_mode(), 0x0101, None, ports, |_| {
        Some(EndpointHook::new(
            Duration::from_secs(2),
            |req| {
                req.ready(None);
            },
            move |generation| tx.send(generation).unwrap(),
        ))
    });
    assert_ne!(rx.recv().unwrap(), old);
    assert_eq!(flow.last().unwrap(), "PLAY");
    assert!(matches!(result, Err(SessionError::Cancelled)));
    assert!(audio.recv(&mut [0; 64]).unwrap() > 0);
}

#[test]
fn ad05_rejects_management_conflicts_invalid_overrides_and_late_ready() {
    let _serial = RTSP_SERIAL.lock().unwrap();
    for ports in [
        [47990, 41002, 41003],
        [0, 41002, 41003],
        [41001, 41001, 41003],
        [41001, 41002, 41001],
    ] {
        let (_, _, result, _) = rtsp_with_transport(&rtsp_test_mode(), 0x0101, None, ports, |_| {
            Some(EndpointHook::new(
                Duration::from_secs(2),
                |req| {
                    req.ready(None);
                },
                |_| {},
            ))
        });
        assert!(matches!(result, Err(SessionError::StartFailed(-704))));
    }
    let (tx, rx) = std::sync::mpsc::channel();
    let (flow, _, result, _) =
        rtsp_with_transport(&rtsp_test_mode(), 0x0101, None, [1, 2, 3], |_| {
            Some(EndpointHook::new(
                Duration::from_millis(35),
                move |req| tx.send(req).unwrap(),
                |_| {},
            ))
        });
    assert!(flow.is_empty());
    assert!(matches!(result, Err(SessionError::StartFailed(-704))));
    assert!(!rx.recv().unwrap().ready(None));
    let (flow, _, result, _) =
        rtsp_with_transport(&rtsp_test_mode(), 0x0101, None, [1, 2, 3], |_| {
            Some(EndpointHook::new(
                Duration::from_secs(2),
                |req| {
                    req.ready(Some("192.0.2.1:1234".parse().unwrap()));
                },
                |_| {},
            ))
        });
    assert!(flow.is_empty());
    assert!(matches!(result, Err(SessionError::StartFailed(-704))));
}

#[test]
fn i_p2_and_p3_real_moonlight_rtspenc_mandatory_encryption_cancel_token_and_sdp_dynamic_range() {
    let key = [0x42u8; 16];
    let iv = [0u8; 16];

    let _serial = RTSP_SERIAL.lock().unwrap();
    let sdr8_mode = rtsp_test_mode();
    // 1. Plaintext rtsp:// MUST be rejected by SessionCoordinator before touching C!
    {
        let mut coord = SessionCoordinator::new(NativeConnectionBackend::new(|| {}, || Ok(())));
        coord.begin_plan(make_plan(48010), 100).unwrap();
        coord.enter_launching().unwrap();
        let err = coord
            .start_stream(
                "7.1.431.-1".into(),
                "3.23.0.74".into(),
                "rtsp://127.0.0.1:48010".into(),
                0x0101,
                &sdr8_mode,
                4000,
                6000,
                ColorSpace::Rec709,
                ColorRange::Limited,
                key,
                iv,
                Arc::new(|_, _| {}),
            )
            .unwrap_err();
        assert_eq!(err, SessionError::PlaintextRejected);
    }

    // 2. Encrypted rtspenc:// server advertising incomplete encryptionSupported (only 0x01)
    //    MUST be rejected by patched md_rtsp.c with -701 BEFORE SETUP!
    {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let rtsp_port = listener.local_addr().unwrap().port();
        let saw_methods = Arc::new(Mutex::new(Vec::<String>::new()));
        let saw_clone = Arc::clone(&saw_methods);
        let stop1 = Arc::new(AtomicBool::new(false));
        let stop1_c = Arc::clone(&stop1);

        let srv_thread = thread::spawn(move || {
            let mut expected_tx = 0u32;
            while expected_tx < 2 && !stop1_c.load(Ordering::Acquire) {
                let mut s = match listener.accept() {
                    Ok((s, _)) => s,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                        continue;
                    }
                    Err(_) => break,
                };
                expected_tx += 1;
                let _ = s.set_nonblocking(false);
                let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                let Some((seq, req)) = read_sealed_rtsp(&mut s, &key) else {
                    break;
                };
                let method = req.split_whitespace().next().unwrap_or("").to_owned();
                let cseq = req
                    .lines()
                    .find_map(|l| l.strip_prefix("CSeq:").map(|v| v.trim().to_owned()))
                    .unwrap_or_else(|| expected_tx.to_string());
                saw_clone.lock().unwrap().push(method.clone());

                let resp = if method == "OPTIONS" {
                    format!(
                        "RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nPublic: OPTIONS, DESCRIBE, SETUP, ANNOUNCE, PLAY\r\n\r\n"
                    )
                } else {
                    let sdp = concat!(
                        "sprop-parameter-sets=AAAAAU\r\n",
                        "a=fmtp:97 surround-params=21101\r\n",
                        "a=x-ss-general.encryptionSupported:1\r\n"
                    );
                    format!(
                        "RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nContent-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{sdp}",
                        sdp.len()
                    )
                };
                write_sealed_rtsp(&mut s, &key, seq, &resp);
            }
        });

        let events = Arc::new(Mutex::new(Vec::<String>::new()));
        let ev_clone = Arc::clone(&events);
        let mut coord = SessionCoordinator::new(NativeConnectionBackend::new(|| {}, || Ok(())));
        coord.begin_plan(make_plan(rtsp_port), 100).unwrap();
        coord.enter_launching().unwrap();
        let rc = coord.start_stream(
            "7.1.431.-1".into(),
            "3.23.0.74".into(),
            format!("rtspenc://127.0.0.1:{rtsp_port}"),
            0x0101,
            &sdr8_mode,
            4000,
            6000,
            ColorSpace::Rec709,
            ColorRange::Limited,
            key,
            iv,
            Arc::new(move |_gen, ev| {
                if let NativeEvent::StageFailed { stage, error } = ev {
                    ev_clone
                        .lock()
                        .unwrap()
                        .push(format!("failed:{stage}:{error}"));
                }
            }),
        );
        stop1.store(true, Ordering::Release);
        srv_thread.join().unwrap();
        assert_eq!(
            rc,
            Err(SessionError::StartFailed(-701)),
            "missing mandatory encryption bits must fail with -701"
        );
        assert_eq!(coord.state(), SessionState::Closed);
        assert_eq!(*saw_methods.lock().unwrap(), vec!["OPTIONS", "DESCRIBE"]);
    }

    // 3. Full encrypted rtspenc:// handshake via SessionCoordinator + cross-thread CancelToken (P-H07)
    //    verifying encryptionEnabled:7 AND dynamicRangeMode:0 for 8-bit SDR (U-P01)!
    let (flow_sdr, ann_sdr, res_sdr, state_sdr) =
        run_rtsp_handshake_and_capture_announce(&sdr8_mode, 0x0101);
    assert_eq!(
        flow_sdr,
        vec![
            "OPTIONS", "DESCRIBE", "SETUP", "SETUP", "SETUP", "ANNOUNCE", "PLAY"
        ]
    );
    assert_eq!(
        res_sdr,
        Err(SessionError::Cancelled),
        "P-H07: cross-thread CancelToken must return SessionError::Cancelled"
    );
    assert_eq!(state_sdr, SessionState::Closed);
    assert!(
        ann_sdr.contains("x-ss-general.encryptionEnabled:7"),
        "ANNOUNCE SDP must negotiate encryptionEnabled:7"
    );
    assert!(
        ann_sdr.contains("x-nv-video[0].dynamicRangeMode:0"),
        "U-P01/P-H13: 8-bit SDR ANNOUNCE SDP must emit dynamicRangeMode:0"
    );

    // 4. U-P01 / P-H13: 10-bit HDR10 (dynamic_range_mode=1) vs 10-bit format with explicit dynamic_range_mode=0!
    let hdr10_mode = NegotiatedVideoMode {
        video_format: VideoFormat::HEVC_MAIN10,
        width: 640,
        height: 360,
        fps: 60,
        bit_depth: 10,
        transfer_function: TransferFunction::PqHdr10,
        hdr10: true,
        dynamic_range_mode: 1,
        hardware_decode: true,
        render_path: RenderPath::DirectSample,
        pixel_layout: PixelLayout::P010,
        degradations: Vec::new(),
    };
    let (flow_hdr, ann_hdr, res_hdr, state_hdr) =
        run_rtsp_handshake_and_capture_announce(&hdr10_mode, 0x0301);
    assert_eq!(
        flow_hdr,
        vec![
            "OPTIONS", "DESCRIBE", "SETUP", "SETUP", "SETUP", "ANNOUNCE", "PLAY"
        ]
    );
    assert_eq!(res_hdr, Err(SessionError::Cancelled));
    assert_eq!(state_hdr, SessionState::Closed);
    assert!(
        ann_hdr.contains("x-nv-video[0].dynamicRangeMode:1"),
        "U-P01/P-H13: HDR10 ANNOUNCE SDP must emit dynamicRangeMode:1"
    );

    // Explicitly verify patched md_sdp.c decouples VIDEO_FORMAT_MASK_10BIT from dynamicRangeMode!
    let sdr10_mode_dr0 = NegotiatedVideoMode {
        video_format: VideoFormat::HEVC_MAIN10,
        width: 640,
        height: 360,
        fps: 60,
        bit_depth: 10,
        transfer_function: TransferFunction::Sdr,
        hdr10: false,
        dynamic_range_mode: 0,
        hardware_decode: true,
        render_path: RenderPath::DirectSample,
        pixel_layout: PixelLayout::P010,
        degradations: Vec::new(),
    };
    let (_, ann_dr0, res_dr0, _) = run_rtsp_handshake_and_capture_announce(&sdr10_mode_dr0, 0x0301);
    assert_eq!(res_dr0, Err(SessionError::Cancelled));
    assert!(
        ann_dr0.contains("x-nv-video[0].dynamicRangeMode:0"),
        "P-H13: patched md_sdp.c must obey explicit dynamic_range_mode=0 even on 10-bit HEVC_MAIN10"
    );
}

struct TestHwndGuard(HWND);

impl TestHwndGuard {
    fn create(width: i32, height: i32) -> Self {
        unsafe extern "system" fn wndproc(
            hwnd: HWND,
            msg: u32,
            wparam: WPARAM,
            lparam: LPARAM,
        ) -> LRESULT {
            unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
        }
        let class_name: Vec<u16> = "MoonDropNativeSessionTestWnd\0".encode_utf16().collect();
        let hinst = unsafe { GetModuleHandleW(None) }.unwrap_or_default();
        let wc = WNDCLASSEXW {
            cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
            lpfnWndProc: Some(wndproc),
            hInstance: hinst.into(),
            lpszClassName: PCWSTR(class_name.as_ptr()),
            ..Default::default()
        };
        let _ = unsafe { RegisterClassExW(&wc) };
        let hwnd = unsafe {
            CreateWindowExW(
                WINDOW_EX_STYLE(0),
                PCWSTR(class_name.as_ptr()),
                PCWSTR(class_name.as_ptr()),
                WS_OVERLAPPEDWINDOW,
                16,
                16,
                width,
                height,
                None,
                None,
                Some(hinst.into()),
                None,
            )
        }
        .expect("CreateWindowExW for I-P2 real HWND test");
        let _ = unsafe {
            windows::Win32::UI::WindowsAndMessaging::ShowWindow(
                hwnd,
                windows::Win32::UI::WindowsAndMessaging::SW_SHOWNOACTIVATE,
            )
        };
        Self(hwnd)
    }

    fn raw(&self) -> isize {
        self.0.0 as isize
    }
}

impl Drop for TestHwndGuard {
    fn drop(&mut self) {
        if !self.0.0.is_null() {
            let _ = unsafe { DestroyWindow(self.0) };
        }
    }
}

#[test]
fn i_p2_real_ffmpeg_d3d11va_and_dav1d_decode_pinned_bitstreams() {
    // Stage the pinned FFmpeg runtime DLLs alongside the integration-test executable so
    // non-test `load_media_verified()` verifies SHA-256 strictly from `current_exe().parent()`.
    let exe_dir = std::env::current_exe()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    let ffmpeg_bin = Path::new(r"F:\moondrop-build-cache\deps\ffmpeg\bin");
    for dll in ["avutil-61.dll", "swresample-7.dll", "avcodec-63.dll"] {
        let dst = exe_dir.join(dll);
        if !dst.is_file() {
            fs::copy(ffmpeg_bin.join(dll), &dst).expect("stage pinned FFmpeg DLL next to test exe");
        }
    }

    // P-H08: Acquire VerifiedMediaRuntime proof token!
    let verified = load_media_verified().expect("load verified FFmpeg 9.1 DLLs");
    let caps = probe_ffmpeg_codecs().expect("probe codecs");
    assert!(caps.libdav1d != 0);

    let media_dir = Path::new(r"F:\moondrop-build-cache\tmp-player\media");
    assert!(
        media_dir.is_dir(),
        "pinned media fixtures missing at {} — cannot silently skip decode test",
        media_dir.display()
    );

    // 1. Hardware D3D11VA decode of H.264 4:2:0 8-bit and HEVC 4:2:0 8-bit on a REAL HWND!
    //    P-H10 / P-H12 / P-H16: Must produce PresentOutcome::Presented(stats) with presents == 1,
    //    non-empty letterbox viewport, and strictly hardware path (DirectSample | GpuCopy, NEVER SoftwareUpload!).
    for (file, vf) in [
        ("bars.h264", VideoFormat::H264_420_8),
        ("bars.hevc", VideoFormat::HEVC_MAIN),
    ] {
        let hwnd = TestHwndGuard::create(800, 500);
        let bytes = fs::read(media_dir.join(file)).expect("read pinned color bars");
        let cfg = VideoConfigRaw {
            width: 640,
            height: 360,
            format: vf.bits(),
            hardware: 1,
            strict: 0,
            strict_zero_copy: 0,
            hdr: 0,
            space: 1,
            full: 0,
        };
        let mut player = NativeD3d11Player::new_verified(verified, hwnd.raw(), &cfg)
            .expect("create real-HWND D3D11VA player");
        let decoded = player.decode(&bytes, 16_667).expect("decode pinned stream");
        assert!(
            decoded >= 1,
            "{file} should decode >= 1 frame, got {decoded}"
        );
        let outcome = player.present();
        let stats = match outcome {
            PresentOutcome::Presented(s) => s,
            other => {
                panic!("{file} expected PresentOutcome::Presented on real HWND, got {other:?}")
            }
        };
        assert_eq!(stats.presents, 1, "{file} must record 1 real DXGI present");
        assert!(stats.vp_w > 0 && stats.vp_h > 0, "P-H16 viewport recorded");
        let path = player.last_render_path().expect("render path recorded");
        assert!(
            matches!(path, RenderPath::DirectSample | RenderPath::GpuCopy),
            "I-P2: hardware D3D11VA {file} must NOT silently pass as SoftwareUpload, got {path:?}"
        );
    }

    // 1b. P-H10 negative check: Headless (hwnd=0) MUST return PresentOutcome::Headless with presents == 0!
    {
        let bytes = fs::read(media_dir.join("bars.h264")).unwrap();
        let cfg = VideoConfigRaw {
            width: 640,
            height: 360,
            format: VideoFormat::H264_420_8.bits(),
            hardware: 1,
            strict: 0,
            strict_zero_copy: 0,
            hdr: 0,
            space: 1,
            full: 0,
        };
        let mut headless =
            NativeD3d11Player::new_verified(verified, 0, &cfg).expect("create headless player");
        assert!(headless.decode(&bytes, 16_667).unwrap() >= 1);
        match headless.present() {
            PresentOutcome::Headless(stats) => {
                assert_eq!(
                    stats.presents, 0,
                    "P-H10: headless draw must NEVER increment presents"
                );
            }
            other => panic!("expected PresentOutcome::Headless for hwnd=0, got {other:?}"),
        }
    }

    // 2. Software libdav1d decode of AV1 4:4:4 8-bit and 10-bit on a REAL HWND (NEVER falsely claiming HW decode!).
    for (file, vf) in [
        ("yuv444p.obu", VideoFormat::AV1_HIGH8_444),
        ("yuv444p10le.obu", VideoFormat::AV1_HIGH10_444),
    ] {
        let hwnd = TestHwndGuard::create(800, 500);
        let bytes = fs::read(media_dir.join(file)).expect("read pinned AV1 444 stream");
        let cfg = VideoConfigRaw {
            width: 640,
            height: 360,
            format: vf.bits(),
            hardware: 0,
            strict: 0,
            strict_zero_copy: 0,
            hdr: 0,
            space: 1,
            full: 0,
        };
        let mut player = NativeD3d11Player::new_verified(verified, hwnd.raw(), &cfg)
            .expect("create AV1 444 software player");
        let decoded = player.decode(&bytes, 33_333).expect("decode AV1 444");
        assert!(decoded >= 1, "{file} should decode >= 1 frame");
        let outcome = player.present();
        let stats = match outcome {
            PresentOutcome::Presented(s) => s,
            other => panic!("{file} expected Presented on real HWND, got {other:?}"),
        };
        assert_eq!(stats.uploads, 1);
        assert_eq!(stats.presents, 1);
        assert_eq!(player.last_render_path(), Some(RenderPath::SoftwareUpload));
        assert!(!RenderPath::SoftwareUpload.is_zero_copy());
    }
}
