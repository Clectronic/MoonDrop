use moondrop_terminal::{
    protocol::{GridSize, QUEUE_LIMIT},
    ssh::{
        Auth, Candidate, Error, Event, HostKeys, RawEvent, Route, Session, SshOptions, race_tcp,
    },
    vt::VtTerminal,
};
use russh::{
    Channel, ChannelId, Pty,
    keys::{Algorithm, PrivateKey, PublicKey, ssh_key::LineEnding},
    server::{self, Auth as Decision, VerifiedPublicKey},
};
use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering::SeqCst},
    },
    time::Duration,
};
use tokio::{net::TcpListener, task::JoinHandle, time::timeout};
use zeroize::Zeroizing;

fn key() -> PrivateKey {
    PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap()
}
#[derive(Clone, Default)]
struct Mock {
    passwords: Arc<AtomicUsize>,
    keys: Arc<AtomicUsize>,
    expected: Option<PublicKey>,
    reject_pty: bool,
    reject_shell: bool,
    reject_channel: bool,
    eof_before_exit: bool,
    pre_pty_output: Vec<Vec<u8>>,
    pre_shell_output: Vec<Vec<u8>>,
}
type R<T = ()> = Result<T, russh::Error>;
impl server::Handler for Mock {
    type Error = russh::Error;
    async fn auth_password(&mut self, user: &str, password: &str) -> R<Decision> {
        self.passwords.fetch_add(1, SeqCst);
        Ok(if user == "local" && password == "only-a-test" {
            Decision::Accept
        } else {
            Decision::reject()
        })
    }
    async fn auth_publickey(&mut self, user: &str, k: VerifiedPublicKey<'_>) -> R<Decision> {
        self.keys.fetch_add(1, SeqCst);
        Ok(
            if user == "local" && Some(k.public_key) == self.expected.as_ref() {
                Decision::Accept
            } else {
                Decision::reject()
            },
        )
    }
    async fn channel_open_session(
        &mut self,
        _ch: Channel<server::Msg>,
        reply: server::ChannelOpenHandle,
        _s: &mut server::Session,
    ) -> R {
        if !self.reject_channel {
            reply.accept().await;
        }
        Ok(())
    }
    async fn pty_request(
        &mut self,
        id: ChannelId,
        term: &str,
        w: u32,
        h: u32,
        _pw: u32,
        _ph: u32,
        _m: &[(Pty, u32)],
        s: &mut server::Session,
    ) -> R {
        if self.reject_pty || term != "xterm-256color" || (w, h) != (80, 24) {
            s.channel_failure(id)
        } else {
            for chunk in &self.pre_pty_output {
                s.data(id, chunk.clone())?;
            }
            s.channel_success(id)
        }
    }
    async fn shell_request(&mut self, id: ChannelId, s: &mut server::Session) -> R {
        if self.reject_shell {
            s.channel_failure(id)
        } else {
            for chunk in &self.pre_shell_output {
                s.data(id, chunk.clone())?;
            }
            s.channel_success(id)
        }
    }
    async fn data(&mut self, id: ChannelId, b: &[u8], s: &mut server::Session) -> R {
        s.data(id, b.to_vec())?;
        s.extended_data(id, 1, b"stderr\r\n".to_vec())
    }
    async fn window_change_request(
        &mut self,
        id: ChannelId,
        w: u32,
        h: u32,
        _pw: u32,
        _ph: u32,
        s: &mut server::Session,
    ) -> R {
        s.data(id, format!("{w}x{h}\r\n").into_bytes())
    }
    async fn channel_eof(&mut self, id: ChannelId, s: &mut server::Session) -> R {
        if self.eof_before_exit {
            s.eof(id)?;
            s.exit_status_request(id, 37)?;
            s.close(id)
        } else {
            s.exit_status_request(id, 37)?;
            s.eof(id)?;
            s.close(id)
        }
    }
}
struct Server {
    c: Candidate,
    task: JoinHandle<()>,
}
impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort()
    }
}
async fn server(address: &str, mock: &Mock, host: PrivateKey) -> Server {
    let listener = TcpListener::bind(address).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut config = server::Config::default();
    config.keys.push(host);
    config.auth_rejection_time = Duration::ZERO;
    config.auth_rejection_time_initial = Some(Duration::ZERO);
    let config = Arc::new(config);
    let m = mock.clone();
    let task = tokio::spawn(async move {
        while let Ok((stream, peer)) = listener.accept().await {
            assert!(peer.ip().is_loopback());
            let (config, m) = (config.clone(), m.clone());
            tokio::spawn(async move {
                if let Ok(r) = server::run_stream(config, stream, m).await {
                    let _ = r.await;
                }
            });
        }
    });
    Server {
        c: Candidate {
            addr,
            route: if addr.is_ipv6() {
                Route::GlobalV6
            } else {
                Route::Lan
            },
        },
        task,
    }
}
fn password(p: &str) -> Auth {
    Auth::Password(Zeroizing::new(p.into()))
}
async fn connect(opts: &[Candidate], pins: &HostKeys, auth: Auth) -> Result<Session, Error> {
    connect_with_options(opts, pins, auth, SshOptions::default()).await
}
async fn connect_with_options(
    opts: &[Candidate],
    pins: &HostKeys,
    auth: Auth,
    ssh_options: SshOptions,
) -> Result<Session, Error> {
    timeout(
        Duration::from_secs(20),
        Session::connect_with_options(
            "device",
            opts,
            pins,
            "local",
            auth,
            GridSize::new(80, 24).unwrap(),
            ssh_options,
        ),
    )
    .await
    .unwrap()
}
async fn trust(c: Candidate, pins: &HostKeys) {
    match connect(&[c], pins, password("must-not-send")).await {
        Err(Error::Untrusted(p)) => {
            assert!(p.fingerprint.starts_with("SHA256:"));
            assert_eq!(p.address, c.addr);
            assert_eq!(p.algorithm, "ssh-ed25519");
            pins.confirm(*p).unwrap()
        }
        Err(e) => panic!("unexpected {e}"),
        Ok(_) => panic!("untrusted host"),
    }
}
#[tokio::test]
async fn password_pty_echo_resize_eof() {
    let mock = Mock::default();
    let srv = server("127.0.0.1:0", &mock, key()).await;
    let pins = HostKeys::default();
    trust(srv.c, &pins).await;
    assert_eq!(mock.passwords.load(SeqCst), 0);
    let mut client = connect(&[srv.c], &pins, password("only-a-test"))
        .await
        .unwrap();
    client.send("hi中\r\n".as_bytes()).await.unwrap();
    client
        .resize(GridSize::new(132, 43).unwrap())
        .await
        .unwrap();
    client.eof().await.unwrap();
    let (mut exit, mut eof) = (None, false);
    loop {
        match timeout(Duration::from_secs(4), client.recv())
            .await
            .unwrap()
            .unwrap()
        {
            Event::Output => {}
            Event::Exit(c) => exit = Some(c),
            Event::Eof => eof = true,
            Event::Closed => break,
        }
    }
    assert!(eof);
    assert_eq!(exit, Some(37));
    for text in ["hi中", "stderr", "132x43"] {
        assert!(!client.terminal.search_rows(text).is_empty())
    }
    assert_eq!(mock.passwords.load(SeqCst), 1)
}
#[tokio::test]
async fn recv_raw_preserves_bytes_and_eof_before_exit_status() {
    let mock = Mock {
        eof_before_exit: true,
        ..Default::default()
    };
    let srv = server("127.0.0.1:0", &mock, key()).await;
    let pins = HostKeys::default();
    trust(srv.c, &pins).await;
    let mut client = connect(&[srv.c], &pins, password("only-a-test"))
        .await
        .unwrap();
    client.send("ab\r\n".as_bytes()).await.unwrap();
    client.eof().await.unwrap();

    let mut raw = Vec::new();
    let mut order = Vec::new();
    let mut exit = None;
    loop {
        match timeout(Duration::from_secs(4), client.recv_raw())
            .await
            .unwrap()
            .unwrap()
        {
            RawEvent::Output(bytes) => raw.extend_from_slice(&bytes),
            RawEvent::Eof => order.push("eof"),
            RawEvent::Exit(code) => {
                exit = Some(code);
                order.push("exit");
            }
            RawEvent::Closed => {
                order.push("closed");
                break;
            }
        }
    }
    assert_eq!(exit, Some(37));
    assert_eq!(order, ["eof", "exit", "closed"]);
    let raw_str = String::from_utf8_lossy(&raw);
    assert_eq!(raw_str.matches("ab\r\n").count(), 1);
    assert_eq!(raw_str.matches("stderr\r\n").count(), 1);

    let mut mirror = VtTerminal::new(GridSize::new(80, 24).unwrap());
    mirror.feed(&raw);
    assert_eq!(mirror.cells(), client.terminal.cells());
}
#[tokio::test]
async fn ipv6_changed_key_and_wrong_password_never_retry() {
    let a = Mock::default();
    let b = Mock::default();
    let first = server("[::1]:0", &a, key()).await;
    let second = server(&format!("127.0.0.1:{}", first.c.addr.port()), &b, key()).await;
    let pins = HostKeys::default();
    trust(second.c, &pins).await;
    let opts = [second.c, first.c];
    let Err(Error::Changed(p)) = connect(&opts, &pins, password("only-a-test")).await else {
        panic!("changed pin accepted")
    };
    assert_eq!(a.passwords.load(SeqCst) + b.passwords.load(SeqCst), 0);
    assert!(pins.confirm(*p.clone()).is_err());
    pins.explicit_retrust(&pins.snapshot().unwrap()[0].fingerprint, *p)
        .unwrap();
    assert!(matches!(
        connect(&opts, &pins, password("incorrect")).await,
        Err(Error::Authentication)
    ));
    assert_eq!(a.passwords.load(SeqCst), 1);
    assert_eq!(b.passwords.load(SeqCst), 0)
}
#[tokio::test]
async fn encrypted_key() {
    let private = key();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("temporary-key");
    private
        .encrypt(&mut rand::rng(), "demo")
        .unwrap()
        .write_openssh_file(&path, LineEnding::LF)
        .unwrap();
    let m = Mock {
        expected: Some(private.public_key().clone()),
        ..Default::default()
    };
    let srv = server("127.0.0.1:0", &m, key()).await;
    let pins = HostKeys::default();
    trust(srv.c, &pins).await;
    let auth = |s: &str| Auth::PrivateKey {
        path: path.clone(),
        passphrase: Some(Zeroizing::new(s.into())),
    };
    assert!(matches!(
        connect(&[srv.c], &pins, auth("wrong")).await,
        Err(Error::PrivateKey)
    ));
    assert_eq!(m.keys.load(SeqCst), 0);
    let client = connect(&[srv.c], &pins, auth("demo")).await.unwrap();
    client.close().await.unwrap();
    assert_eq!(m.keys.load(SeqCst), 1);
    assert_eq!(m.passwords.load(SeqCst), 0)
}
#[tokio::test]
async fn rejected_pty_or_shell() {
    for reject_pty in [true, false] {
        let m = Mock {
            reject_pty,
            reject_shell: !reject_pty,
            ..Default::default()
        };
        let srv = server("127.0.0.1:0", &m, key()).await;
        let pins = HostKeys::default();
        trust(srv.c, &pins).await;
        assert!(matches!(
            connect(&[srv.c], &pins, password("only-a-test")).await,
            Err(Error::Request)
        ));
        assert_eq!(m.passwords.load(SeqCst), 1)
    }
}
#[tokio::test]
async fn refused_channel_and_cancelled_handshake() {
    use tokio::io::AsyncReadExt;
    let m = Mock {
        reject_channel: true,
        ..Default::default()
    };
    let srv = server("127.0.0.1:0", &m, key()).await;
    let pins = HostKeys::default();
    trust(srv.c, &pins).await;
    assert!(
        connect(&[srv.c], &pins, password("only-a-test"))
            .await
            .is_err()
    );
    assert_eq!(m.passwords.load(SeqCst), 1);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let c = Candidate {
        route: Route::Manual,
        addr: listener.local_addr().unwrap(),
    };
    let connect =
        tokio::spawn(async move { connect(&[c], &pins, password("must-not-send")).await });
    let (mut stream, _) = timeout(Duration::from_secs(3), listener.accept())
        .await
        .unwrap()
        .unwrap();
    let mut banner = [0; 4];
    stream.read_exact(&mut banner).await.unwrap();
    assert_eq!(&banner, b"SSH-");
    connect.abort();
    assert!(connect.await.is_err());
    let mut rest = Vec::new();
    timeout(Duration::from_secs(3), stream.read_to_end(&mut rest))
        .await
        .unwrap()
        .unwrap();
    assert!(!String::from_utf8_lossy(&rest).contains("must-not-send"))
}
#[tokio::test]
async fn tcp_fallback_to_mesh_and_offline() {
    let srv = server("127.0.0.1:0", &Mock::default(), key()).await;
    let port = srv.c.addr.port();
    let mesh = Candidate {
        route: Route::Mesh,
        addr: srv.c.addr,
    };
    let v6 = Candidate {
        route: Route::GlobalV6,
        addr: SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, port)),
    };
    let lan = Candidate {
        route: Route::Lan,
        addr: SocketAddr::from(([127, 0, 0, 2], port)),
    };
    assert_eq!(race_tcp(&[mesh, lan, v6]).await.unwrap().0, mesh);
    assert!(matches!(race_tcp(&[v6]).await, Err(Error::Offline)))
}
#[cfg(windows)]
#[test]
fn dpapi_roundtrip() {
    use moondrop_terminal::cred_store::{AuthMode, Credential, CredentialStore};
    let dir = tempfile::tempdir().unwrap();
    let db = CredentialStore::new(dir.path()).unwrap();
    let value = Credential::Password {
        username: "dummy".into(),
        password: "secret-marker-1234".into(),
    };
    for _ in 0..2 {
        db.save("device", 22, &value).unwrap()
    }
    assert!(
        matches!(db.load("device",22,AuthMode::Password),Some(Credential::Password{ref password,..}) if password=="secret-marker-1234")
    );
    for (id, port, mode) in [
        ("other", 22, AuthMode::Password),
        ("device", 23, AuthMode::Password),
        ("device", 22, AuthMode::PrivateKey),
    ] {
        assert!(db.load(id, port, mode).is_none())
    }
    let path = dir
        .path()
        .read_dir()
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let bytes = std::fs::read(&path).unwrap();
    assert!(!String::from_utf8_lossy(&bytes).contains("secret-marker"));
    // A copied authentic ciphertext with only inherited filesystem permissions
    // must not autofill, even though this same SID could decrypt it.
    std::fs::remove_file(&path).unwrap();
    std::fs::write(&path, &bytes).unwrap();
    assert!(db.load("device", 22, AuthMode::Password).is_none());
    db.save("device", 22, &value).unwrap();
    std::fs::write(&path, b"corrupt").unwrap();
    assert!(db.load("device", 22, AuthMode::Password).is_none());
    db.save("device", 22, &value).unwrap();
    db.forget("device", 22, AuthMode::Password).unwrap();
    assert!(db.load("device", 22, AuthMode::Password).is_none());
    assert!(!path.exists())
}

#[tokio::test]
async fn mistyped_expected_fingerprint_rejects_without_modifying_pins() {
    let mock = Mock::default();
    let srv = server("127.0.0.1:0", &mock, key()).await;
    #[cfg(windows)]
    let dir = tempfile::tempdir().unwrap();
    #[cfg(windows)]
    let pins = HostKeys::open(dir.path()).unwrap();
    #[cfg(not(windows))]
    let pins = HostKeys::default();

    // Mistyped TOFU fingerprint must reject with Untrusted and leave .pins untouched.
    let err = connect_with_options(
        &[srv.c],
        &pins,
        password("must-not-send"),
        SshOptions::trust_tofu("SHA256:mistyped-fingerprint-value"),
    )
    .await
    .err()
    .expect("mistyped expected_fingerprint must be rejected");
    let presented = match err {
        Error::Untrusted(p) => p,
        other => panic!("expected Untrusted, got {other}"),
    };
    assert_eq!(mock.passwords.load(SeqCst), 0);
    assert!(pins.snapshot().unwrap().is_empty());
    #[cfg(windows)]
    {
        assert_eq!(dir.path().read_dir().unwrap().count(), 0);
        assert!(
            HostKeys::open(dir.path())
                .unwrap()
                .snapshot()
                .unwrap()
                .is_empty()
        );
    }

    // Confirm real fingerprint via exact match, then simulate host key change on same port.
    let session = connect_with_options(
        &[srv.c],
        &pins,
        password("only-a-test"),
        SshOptions::trust_tofu(presented.fingerprint.clone()),
    )
    .await
    .unwrap();
    session.close().await.unwrap();
    assert_eq!(mock.passwords.load(SeqCst), 1);

    let replacement_mock = Mock::default();
    let srv2 = server(
        &format!("[::1]:{}", srv.c.addr.port()),
        &replacement_mock,
        key(),
    )
    .await;

    // Mistyped fingerprint against a changed key (even with allow_retrust: true)
    // must reject with Changed and preserve the original pin untouched.
    for allow_retrust in [false, true] {
        let err = connect_with_options(
            &[srv2.c],
            &pins,
            password("must-not-send"),
            SshOptions {
                expected_fingerprint: Some("SHA256:mistyped-replacement".into()),
                allow_retrust,
            },
        )
        .await
        .err()
        .expect("mistyped replacement fingerprint must fail");
        assert!(matches!(err, Error::Changed(_)));
        assert_eq!(replacement_mock.passwords.load(SeqCst), 0);
        let snap = pins.snapshot().unwrap();
        assert_eq!(snap.len(), 1);
        assert_eq!(snap[0].fingerprint, presented.fingerprint);
        #[cfg(windows)]
        {
            let disk = HostKeys::open(dir.path()).unwrap().snapshot().unwrap();
            assert_eq!(disk.len(), 1);
            assert_eq!(disk[0].fingerprint, presented.fingerprint);
        }
    }

    // Matching new fingerprint with allow_retrust: false must STILL reject Changed
    // and preserve the original pin.
    let new_fp = match connect(&[srv2.c], &pins, password("must-not-send")).await {
        Err(Error::Changed(p)) => p.fingerprint,
        Err(other) => panic!("expected Changed, got {other}"),
        Ok(_) => panic!("changed key must fail"),
    };
    assert_ne!(new_fp, presented.fingerprint);
    assert!(matches!(
        connect_with_options(
            &[srv2.c],
            &pins,
            password("must-not-send"),
            SshOptions::trust_tofu(new_fp),
        )
        .await,
        Err(Error::Changed(_))
    ));
    assert_eq!(replacement_mock.passwords.load(SeqCst), 0);
    assert_eq!(
        pins.snapshot().unwrap()[0].fingerprint,
        presented.fingerprint
    );
}

#[tokio::test]
async fn matching_expected_fingerprint_confirms_pins_and_connects() {
    let mock = Mock::default();
    let srv = server("127.0.0.1:0", &mock, key()).await;
    #[cfg(windows)]
    let dir = tempfile::tempdir().unwrap();
    #[cfg(windows)]
    let pins = HostKeys::open(dir.path()).unwrap();
    #[cfg(not(windows))]
    let pins = HostKeys::default();

    // First probe returns the server's presented key without persisting anything.
    let presented = match connect(&[srv.c], &pins, password("must-not-send")).await {
        Err(Error::Untrusted(p)) => *p,
        Err(other) => panic!("expected Untrusted, got {other}"),
        Ok(_) => panic!("untrusted host must not connect"),
    };
    assert_eq!(mock.passwords.load(SeqCst), 0);
    assert!(pins.snapshot().unwrap().is_empty());

    // Exact match confirms .pins with the server's authentic algorithm & address and connects.
    let mut client = connect_with_options(
        &[srv.c],
        &pins,
        password("only-a-test"),
        SshOptions::trust_tofu(presented.fingerprint.clone()),
    )
    .await
    .unwrap();
    assert_eq!(mock.passwords.load(SeqCst), 1);
    let snap = pins.snapshot().unwrap();
    assert_eq!(snap.len(), 1);
    assert_eq!(snap[0].fingerprint, presented.fingerprint);
    assert_eq!(snap[0].algorithm, "ssh-ed25519");
    assert_eq!(snap[0].address, srv.c.addr);
    #[cfg(windows)]
    {
        let reloaded = HostKeys::open(dir.path()).unwrap().snapshot().unwrap();
        assert_eq!(reloaded, snap);
    }

    client.send(b"ok\r\n").await.unwrap();
    client.eof().await.unwrap();
    let mut received = Vec::new();
    loop {
        match timeout(Duration::from_secs(4), client.recv_raw())
            .await
            .unwrap()
            .unwrap()
        {
            RawEvent::Output(bytes) => received.extend_from_slice(&bytes),
            RawEvent::Closed => break,
            RawEvent::Eof | RawEvent::Exit(_) => {}
        }
    }
    assert!(String::from_utf8_lossy(&received).contains("ok\r\n"));

    // Subsequent plain connect succeeds using the persisted pin without expected_fingerprint.
    #[cfg(windows)]
    let pins_reloaded = HostKeys::open(dir.path()).unwrap();
    #[cfg(not(windows))]
    let pins_reloaded = pins.clone();
    let second = connect(&[srv.c], &pins_reloaded, password("only-a-test"))
        .await
        .unwrap();
    second.close().await.unwrap();
    assert_eq!(mock.passwords.load(SeqCst), 2);

    // Explicit retrust with matching replacement fingerprint updates .pins and connects.
    let srv2 = server(&format!("[::1]:{}", srv.c.addr.port()), &mock, key()).await;
    let changed = match connect(&[srv2.c], &pins_reloaded, password("must-not-send")).await {
        Err(Error::Changed(p)) => *p,
        Err(other) => panic!("expected Changed, got {other}"),
        Ok(_) => panic!("changed key must fail"),
    };
    let retrusted = connect_with_options(
        &[srv2.c],
        &pins_reloaded,
        password("only-a-test"),
        SshOptions::retrust(changed.fingerprint.clone()),
    )
    .await
    .unwrap();
    retrusted.close().await.unwrap();
    let updated = pins_reloaded.snapshot().unwrap();
    assert_eq!(updated.len(), 1);
    assert_eq!(updated[0].fingerprint, changed.fingerprint);
    assert_eq!(updated[0].algorithm, "ssh-ed25519");
    #[cfg(windows)]
    assert_eq!(
        HostKeys::open(dir.path()).unwrap().snapshot().unwrap()[0].fingerprint,
        changed.fingerprint
    );
}

#[tokio::test]
async fn pre_shell_initial_output_enforces_queue_limit_cap() {
    // Pre-shell output within QUEUE_LIMIT succeeds and is delivered via recv_raw.
    let ok_mock = Mock {
        pre_pty_output: vec![b"banner-1\r\n".to_vec()],
        pre_shell_output: vec![b"banner-2\r\n".to_vec()],
        ..Default::default()
    };
    let ok_srv = server("127.0.0.1:0", &ok_mock, key()).await;
    let pins = HostKeys::default();
    trust(ok_srv.c, &pins).await;
    let mut client = connect(&[ok_srv.c], &pins, password("only-a-test"))
        .await
        .unwrap();
    let mut pre = Vec::new();
    for _ in 0..2 {
        match timeout(Duration::from_secs(4), client.recv_raw())
            .await
            .unwrap()
            .unwrap()
        {
            RawEvent::Output(bytes) => pre.extend_from_slice(&bytes),
            other => panic!("unexpected event before banners drained: {other:?}"),
        }
    }
    assert_eq!(pre, b"banner-1\r\nbanner-2\r\n");
    client.close().await.unwrap();

    // Cumulative pre-shell output exceeding QUEUE_LIMIT (1 MiB) across PTY + shell
    // requests must fail cleanly with Error::Request instead of growing unboundedly.
    let chunk = vec![b'A'; 32 * 1024];
    let half_chunks = (QUEUE_LIMIT / 2) / chunk.len();
    assert_eq!(half_chunks * 2 * chunk.len(), QUEUE_LIMIT);
    let mut overflow_shell = vec![chunk.clone(); half_chunks];
    overflow_shell.push(vec![b'Z']); // QUEUE_LIMIT + 1 bytes cumulative
    let overflow_mock = Mock {
        pre_pty_output: vec![chunk; half_chunks],
        pre_shell_output: overflow_shell,
        ..Default::default()
    };
    let overflow_srv = server("127.0.0.1:0", &overflow_mock, key()).await;
    let overflow_pins = HostKeys::default();
    trust(overflow_srv.c, &overflow_pins).await;
    let err = connect(&[overflow_srv.c], &overflow_pins, password("only-a-test"))
        .await
        .err()
        .expect("pre-shell output > QUEUE_LIMIT must fail");
    assert!(matches!(err, Error::Request), "expected Request, got {err}");
}

mod injected {
    use super::*;
    use moondrop_terminal::ssh::{
        ConnectFuture, CredentialKind, HostKey, HostKeyIdentity, HostKeyStore, SshCredential,
        SshCredentialProvider, SshStream, SshTargetEndpoint, StreamConnector,
    };

    fn target() -> SshTargetEndpoint {
        SshTargetEndpoint {
            device_id: Some("peer".into()),
            host: "peer.example".into(),
            port: 2222,
        }
    }

    struct Bridge(SocketAddr);
    impl StreamConnector for Bridge {
        fn connect<'a>(&'a self, endpoint: &'a SshTargetEndpoint) -> ConnectFuture<'a> {
            Box::pin(async move {
                assert_eq!(endpoint, &target());
                let stream = tokio::net::TcpStream::connect(self.0)
                    .await
                    .map_err(|_| Error::Offline)?;
                Ok(Box::new(stream) as Box<dyn SshStream>)
            })
        }
    }
    struct Secrets {
        reads: AtomicUsize,
        password: &'static str,
        private_key: Option<Zeroizing<Vec<u8>>>,
    }
    impl Secrets {
        fn password(password: &'static str) -> Arc<Self> {
            Arc::new(Self {
                reads: AtomicUsize::new(0),
                password,
                private_key: None,
            })
        }
    }
    impl SshCredentialProvider for Secrets {
        fn credential(
            &self,
            id: &HostKeyIdentity,
            user: &str,
            kind: CredentialKind,
        ) -> Result<SshCredential, Error> {
            assert_eq!(id, &target().identity()?);
            assert_eq!(user, "local");
            self.reads.fetch_add(1, SeqCst);
            match kind {
                CredentialKind::Password => Ok(SshCredential::Password(Zeroizing::new(
                    self.password.to_owned(),
                ))),
                CredentialKind::PrivateKey => Ok(SshCredential::PrivateKey {
                    bytes: self.private_key.clone().unwrap(),
                    passphrase: Some(Zeroizing::new("pass".into())),
                }),
            }
        }
    }
    async fn dial(
        connector: &dyn StreamConnector,
        pins: &dyn HostKeyStore,
        secrets: Arc<Secrets>,
        options: SshOptions,
    ) -> Result<Session<SshTargetEndpoint>, Error> {
        let kind = if secrets.private_key.is_some() {
            CredentialKind::PrivateKey
        } else {
            CredentialKind::Password
        };
        Session::connect_with_provider(
            target(),
            connector,
            pins,
            "local",
            secrets,
            kind,
            GridSize::new(80, 24).unwrap(),
            options,
        )
        .await
    }
    #[test]
    fn identities_are_typed_canonical_and_remote_only() {
        let mut t = target();
        let id = t.identity().unwrap();
        assert_eq!(
            id,
            HostKeyIdentity::MoonDropDevice {
                device_id: "peer".into(),
                ssh_port: 2222
            }
        );
        t.host = "192.0.2.1".into();
        assert_eq!(t.identity().unwrap(), id);
        t.port = 22;
        assert_ne!(t.identity().unwrap(), id);
        t.port = 2222;
        for host in [
            "127.0.0.1",
            "127.1",
            "127.0.0.1:49153",
            "localhost.",
            "[::1]",
            "::ffff:127.0.0.1",
            "[::1]:49153",
            "0.0.0.0",
            "",
        ] {
            t.host = host.into();
            assert!(matches!(t.identity(), Err(Error::Endpoint)), "{host}");
        }
        t.host = "Peer.Example.".into();
        for name in ["", "  ", "127.0.0.1:45000", "::1", "127.0.0.1"] {
            t.device_id = Some(name.to_owned());
            assert!(t.identity().is_err());
        }
        t.device_id = None;
        assert_eq!(
            t.identity().unwrap(),
            HostKeyIdentity::DirectHost {
                canonical_host: "peer.example".into(),
                ssh_port: 2222
            }
        );
        t.host = "[2001:db8:0:0:0:0:0:1]".into();
        assert_eq!(
            t.identity().unwrap(),
            HostKeyIdentity::DirectHost {
                canonical_host: "2001:db8::1".into(),
                ssh_port: 2222
            }
        );
        t.port = 0;
        assert!(t.identity().is_err());
    }

    #[test]
    fn pin_compare_and_set_prevents_stale_retrust_and_alias_collision() {
        let db = HostKeys::default();
        let id = target().identity().unwrap();
        let host = HostKeyIdentity::DirectHost {
            canonical_host: "peer".into(),
            ssh_port: 2222,
        };
        let key = |s: &str| HostKey {
            algorithm: "ssh-ed25519".into(),
            fingerprint: format!("SHA256:{s}"),
        };
        let (a, b, c) = (key("a"), key("b"), key("c"));
        db.pin(&id, &a, None).unwrap();
        assert_eq!(db.lookup(&host).unwrap(), None);
        db.pin(&host, &b, None).unwrap();
        assert!(matches!(db.pin(&id, &b, None), Err(Error::Mismatch(_))));
        db.pin(&id, &c, Some(&a)).unwrap();
        assert!(matches!(db.pin(&id, &b, Some(&a)), Err(Error::Mismatch(_))));
        assert_eq!(db.lookup(&id).unwrap(), Some(c));
        assert_eq!(db.lookup(&host).unwrap(), Some(b));
        for id in [
            HostKeyIdentity::DirectHost {
                canonical_host: "127.0.0.1".into(),
                ssh_port: 55555,
            },
            HostKeyIdentity::MoonDropDevice {
                device_id: "127.0.0.1:55555".into(),
                ssh_port: 22,
            },
        ] {
            assert!(db.pin(&id, &a, None).is_err());
        }
    }

    #[tokio::test]
    async fn bridge_authentication_precedes_commit_and_mismatch_blocks_credentials() {
        let mock = Mock::default();
        let server1 = server("127.0.0.1:0", &mock, key()).await;
        let server2 = server("127.0.0.1:0", &mock, key()).await;
        let bridge = Bridge(server1.c.addr);
        let pins = HostKeys::default();
        let id = target().identity().unwrap();
        let secrets = Secrets::password("only-a-test");
        let Err(Error::Unpinned(first)) =
            dial(&bridge, &pins, secrets.clone(), SshOptions::default()).await
        else {
            panic!("missing TOFU prompt")
        };
        assert_eq!(secrets.reads.load(SeqCst), 0);
        let approved = SshOptions::trust_tofu(first.fingerprint.clone());
        assert!(matches!(
            dial(&bridge, &pins, Secrets::password("wrong"), approved.clone()).await,
            Err(Error::Authentication)
        ));
        assert!(pins.lookup(&id).unwrap().is_none());
        let session = dial(&bridge, &pins, secrets.clone(), approved)
            .await
            .unwrap();
        assert_eq!(session.endpoint, target());
        session.close().await.unwrap();
        assert_eq!(pins.lookup(&id).unwrap(), Some(first.clone()));
        let replacement = Bridge(server2.c.addr);
        let Err(Error::Mismatch(new)) =
            dial(&replacement, &pins, secrets.clone(), SshOptions::default()).await
        else {
            panic!("changed key accepted")
        };
        assert_eq!(secrets.reads.load(SeqCst), 1);
        assert_eq!(mock.passwords.load(SeqCst), 2);
        assert!(matches!(
            dial(
                &replacement,
                &pins,
                Secrets::password("wrong"),
                SshOptions::retrust(&new.fingerprint)
            )
            .await,
            Err(Error::Authentication)
        ));
        assert_eq!(pins.lookup(&id).unwrap(), Some(first));
        dial(
            &replacement,
            &pins,
            secrets,
            SshOptions::retrust(&new.fingerprint),
        )
        .await
        .unwrap()
        .close()
        .await
        .unwrap();
        assert_eq!(pins.lookup(&id).unwrap(), Some(new));
    }

    #[tokio::test]
    async fn concurrent_first_use_during_dial_blocks_secret_release() {
        struct RacingDial(Bridge, HostKeys);
        impl StreamConnector for RacingDial {
            fn connect<'a>(&'a self, target: &'a SshTargetEndpoint) -> ConnectFuture<'a> {
                Box::pin(async move {
                    self.1.pin(
                        &target.identity()?,
                        &HostKey {
                            algorithm: "ssh-ed25519".into(),
                            fingerprint: "SHA256:concurrently-approved".into(),
                        },
                        None,
                    )?;
                    self.0.connect(target).await
                })
            }
        }
        let mock = Mock::default();
        let host = key();
        let fp = host
            .public_key()
            .fingerprint(russh::keys::HashAlg::Sha256)
            .to_string();
        let srv = server("127.0.0.1:0", &mock, host).await;
        let pins = HostKeys::default();
        let secrets = Secrets::password("unused");
        let connector = RacingDial(Bridge(srv.c.addr), pins.clone());
        assert!(matches!(
            dial(
                &connector,
                &pins,
                secrets.clone(),
                SshOptions::trust_tofu(fp)
            )
            .await,
            Err(Error::Mismatch(_))
        ));
        assert_eq!(secrets.reads.load(SeqCst), 0);
        assert_eq!(mock.passwords.load(SeqCst), 0);
    }

    #[tokio::test]
    async fn private_key_is_decoded_from_controlled_memory() {
        let private = key();
        let encrypted = private
            .encrypt(&mut rand::rng(), "pass")
            .unwrap()
            .to_openssh(LineEnding::LF)
            .unwrap();
        let secrets = Arc::new(Secrets {
            reads: AtomicUsize::new(0),
            password: "",
            private_key: Some(Zeroizing::new(encrypted.as_bytes().to_vec())),
        });
        let mock = Mock {
            expected: Some(private.public_key().clone()),
            ..Default::default()
        };
        let srv = server("127.0.0.1:0", &mock, key()).await;
        let bridge = Bridge(srv.c.addr);
        let pins = HostKeys::default();
        let Err(Error::Unpinned(first)) =
            dial(&bridge, &pins, secrets.clone(), SshOptions::default()).await
        else {
            panic!("missing TOFU prompt")
        };
        dial(
            &bridge,
            &pins,
            secrets.clone(),
            SshOptions::trust_tofu(first.fingerprint),
        )
        .await
        .unwrap()
        .close()
        .await
        .unwrap();
        assert_eq!(secrets.reads.load(SeqCst), 1);
        assert_eq!(mock.keys.load(SeqCst), 1);
        assert_eq!(mock.passwords.load(SeqCst), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn connector_timeout_drops_pending_dial_before_credential_access() {
        struct Stalled(Arc<AtomicUsize>);
        impl StreamConnector for Stalled {
            fn connect<'a>(&'a self, _: &'a SshTargetEndpoint) -> ConnectFuture<'a> {
                Box::pin(async move {
                    let _guard = self.0.clone();
                    std::future::pending().await
                })
            }
        }
        let connector = Stalled(Arc::default());
        let secrets = Secrets::password("unused");
        assert!(matches!(
            dial(
                &connector,
                &HostKeys::default(),
                secrets.clone(),
                SshOptions::default()
            )
            .await,
            Err(Error::Offline)
        ));
        assert_eq!(Arc::strong_count(&connector.0), 1);
        assert_eq!(secrets.reads.load(SeqCst), 0);
    }

    #[cfg(windows)]
    #[test]
    fn windows_logical_and_existing_pins_survive_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let db = HostKeys::open(dir.path()).unwrap();
        let id = target().identity().unwrap();
        let key = HostKey {
            algorithm: "ssh-ed25519".into(),
            fingerprint: "SHA256:logical".into(),
        };
        let direct = moondrop_terminal::ssh::Presented {
            device_id: "host:Host.Example.".into(),
            address: "192.0.2.1:22".parse().unwrap(),
            algorithm: "ssh-ed25519".into(),
            fingerprint: "SHA256:direct".into(),
        };
        db.confirm(direct.clone()).unwrap();
        db.pin(&id, &key, None).unwrap();
        let db = HostKeys::open(dir.path()).unwrap();
        assert_eq!(db.lookup(&id).unwrap(), Some(key));
        assert_eq!(db.snapshot().unwrap(), [direct]);
        assert!(
            db.lookup(&HostKeyIdentity::DirectHost {
                canonical_host: "host.example".into(),
                ssh_port: 22
            })
            .unwrap()
            .is_some()
        );
    }

    #[cfg(windows)]
    #[test]
    fn dpapi_provider_scopes_user_target_method_and_returns_key_bytes() {
        use moondrop_terminal::cred_store::{Credential, CredentialStore};
        let dir = tempfile::tempdir().unwrap();
        let db = CredentialStore::new(dir.path()).unwrap();
        let id = target().identity().unwrap();
        db.save(
            "peer",
            2222,
            &Credential::Password {
                username: "user".into(),
                password: "sample".into(),
            },
        )
        .unwrap();
        assert!(
            matches!(db.credential(&id,"user",CredentialKind::Password),Ok(SshCredential::Password(p)) if p.as_str()=="sample")
        );
        assert!(
            db.credential(&id, "other", CredentialKind::Password)
                .is_err()
        );
        assert!(
            db.credential(&id, "user", CredentialKind::PrivateKey)
                .is_err()
        );
        let path = dir.path().join("key");
        std::fs::write(&path, b"test-key").unwrap();
        db.save(
            "peer",
            2222,
            &Credential::PrivateKey {
                username: "user".into(),
                path: path.to_str().unwrap().into(),
                passphrase: Some("pw".into()),
            },
        )
        .unwrap();
        assert!(
            matches!(db.credential(&id,"user",CredentialKind::PrivateKey),Ok(SshCredential::PrivateKey{bytes,passphrase:Some(p)}) if *bytes==b"test-key" && p.as_str()=="pw")
        );
    }
}
