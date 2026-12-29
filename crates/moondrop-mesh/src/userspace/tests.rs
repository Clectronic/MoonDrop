use super::*;
use crate::{MeshRelay, TunnelObservation};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpSocket,
};

const LIMIT: Duration = Duration::from_secs(8);
const A: Ipv4Addr = Ipv4Addr::new(10, 78, 0, 2);
const B: Ipv4Addr = Ipv4Addr::new(10, 78, 0, 3);

fn node(name: &str, ip: Ipv4Addr, seed: Option<u16>) -> MeshDesiredConfig {
    let mut config = MeshDesiredConfig::new(name, "test-key", Some(format!("{ip}/24")));
    config.execution_mode = Some(MeshExecutionMode::IsolatedLoopbackTest);
    config.listen_port = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    if let Some(port) = seed {
        config.relays.push(MeshRelay {
            priority: 1,
            uri: format!("tcp://127.0.0.1:{port}"),
        });
    }
    config
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restart_revokes_pending_udp_and_releases_bridge_before_return() {
    let config = node(&Uuid::new_v4().to_string(), A, None);
    let mut engine = UserspaceMeshEngine::new();
    let old = engine.start(config.clone()).await.unwrap();
    let socket = old.bind_udp(0, LIMIT).await.unwrap();
    let local = socket.local_addr().unwrap();
    assert_eq!(local.ip(), A);
    assert_ne!(local.port(), 0);
    assert!(old.bind_udp(local.port(), LIMIT).await.is_err());
    assert!(old.connect_tcp(local, LIMIT).await.is_err());
    assert!(old.bind_udp(0, Duration::ZERO).await.is_err());
    let endpoint = BridgeEndpoint {
        session_generation: old.generation(),
        channel: 1,
        local_socket: (Ipv4Addr::LOCALHOST, 32123).into(),
        logical_remote: (B, 1234).into(),
    };
    let bridge = SessionUdpBridge::bind(&old, endpoint, LIMIT).await.unwrap();
    let mut buf = [0u8; 10];
    let mut pending = std::pin::pin!(socket.recv_from(&mut buf));
    assert!(timeout(Duration::from_millis(50), &mut pending)
        .await
        .is_err());
    let current = engine.start(config).await.unwrap();
    assert!(current.generation() > old.generation());
    assert_eq!(
        current.snapshot().await.unwrap().generation,
        engine.generation()
    );
    assert_eq!(
        timeout(LIMIT, pending).await.unwrap().unwrap_err().kind(),
        io::ErrorKind::ConnectionAborted
    );
    assert!(socket.send_to(b"x", endpoint.logical_remote).await.is_err());
    assert!(socket.local_addr().is_err());
    assert!(old.bind_udp(0, LIMIT).await.is_err());
    assert!(old
        .connect_tcp(endpoint.logical_remote, LIMIT)
        .await
        .is_err());
    assert_eq!(old.snapshot().await, Err(MeshError::Revoked));
    std::net::UdpSocket::bind(bridge.local_addr()).unwrap();
    assert!(SessionUdpBridge::bind(&current, endpoint, LIMIT)
        .await
        .is_err());
    let new_socket = current.bind_udp(local.port(), LIMIT).await.unwrap();
    engine.stop().await.unwrap();
    assert!(new_socket.local_addr().is_err());
    assert!(engine.data_plane().is_err());
    engine.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_stream_and_single_client_bridge_are_generation_bound() {
    let network = Uuid::new_v4().to_string();
    let mut a = UserspaceMeshEngine::new();
    let mut b = UserspaceMeshEngine::new();
    let config = node(&network, A, None);
    let seed = config.listen_port;
    let client = a.start(config).await.unwrap();
    let server = b.start(node(&network, B, Some(seed))).await.unwrap();
    timeout(LIMIT, async {
        while client.snapshot().await.unwrap().observation(B) != TunnelObservation::Direct
            || server.snapshot().await.unwrap().observation(A) != TunnelObservation::Direct
        {
            sleep(Duration::from_millis(30)).await;
        }
    })
    .await
    .unwrap();

    // Only the test peer opens a virtual listener.
    let mut listener = server
        .manager()
        .unwrap()
        .data_plane_tcp_bind(&server.id, 45012, LIMIT)
        .await
        .unwrap();
    let remote = listener.local_addr();
    let mut stream = client.connect_tcp(remote, LIMIT).await.unwrap();
    let (mut peer, src) = timeout(LIMIT, listener.accept()).await.unwrap().unwrap();
    assert_eq!(stream.local_addr().unwrap(), src);
    assert_eq!(stream.generation(), client.generation());
    stream.write_all(b"ping").await.unwrap();
    let mut buf = [0; 4];
    timeout(LIMIT, peer.read_exact(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf, b"ping");

    let local = TcpSocket::new_v4().unwrap();
    local.bind((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
    let endpoint = BridgeEndpoint {
        session_generation: client.generation(),
        channel: 7,
        local_socket: local.local_addr().unwrap(),
        logical_remote: remote,
    };
    let bridge = SessionTcpBridge::bind(&client, endpoint, LIMIT)
        .await
        .unwrap();
    let mut intruder = tokio::net::TcpStream::connect(bridge.local_addr())
        .await
        .unwrap();
    assert!(!matches!(
        timeout(LIMIT, intruder.read(&mut buf)).await.unwrap(),
        Ok(1..)
    ));
    let mut native = local.connect(bridge.local_addr()).await.unwrap();
    let (mut second, _) = timeout(LIMIT, listener.accept()).await.unwrap().unwrap();
    second.write_all(b"pong").await.unwrap();
    timeout(LIMIT, native.read_exact(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf, b"pong");
    let read = async { stream.read(&mut buf).await };
    let (result, stopped) = timeout(LIMIT, async { tokio::join!(read, a.stop()) })
        .await
        .unwrap();
    stopped.unwrap();
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::ConnectionAborted);
    assert!(stream.write_all(b"stale").await.is_err());
    assert!(stream.flush().await.is_err());
    assert!(stream.shutdown().await.is_err());
    b.stop().await.unwrap();
}

#[tokio::test]
async fn userspace_never_starts_a_windows_tunnel() {
    let mut cfg = node("isolated", A, None);
    cfg.execution_mode = Some(MeshExecutionMode::WindowsTun);
    let mut engine = UserspaceMeshEngine::new();
    assert_eq!(
        engine.start(cfg).await.err(),
        Some(MeshError::InvalidConfig)
    );
    assert_eq!(engine.generation(), 0);
}

#[tokio::test]
async fn dropping_owner_wakes_all_readers_and_releases_idle_tcp_bridge() {
    let mut engine = UserspaceMeshEngine::new();
    let plane = engine
        .start(node(&Uuid::new_v4().to_string(), A, None))
        .await
        .unwrap();
    let socket = Arc::new(plane.bind_udp(0, LIMIT).await.unwrap());
    let endpoint = BridgeEndpoint {
        session_generation: plane.generation(),
        channel: 8,
        local_socket: (Ipv4Addr::LOCALHOST, 32124).into(),
        logical_remote: (B, 55001).into(),
    };
    let bridge = SessionTcpBridge::bind(&plane, endpoint, LIMIT)
        .await
        .unwrap();
    let readers = [(); 2].map(|_| {
        let socket = socket.clone();
        tokio::spawn(async move { socket.recv_from(&mut [0; 64]).await })
    });
    tokio::task::yield_now().await;
    assert!(readers.iter().all(|task| !task.is_finished()));
    let cleanup = engine.running.as_ref().unwrap().cleanup.abort_handle();
    drop(engine);
    timeout(LIMIT, async {
        plane.closed().await;
        for reader in readers {
            assert_eq!(
                reader.await.unwrap().unwrap_err().kind(),
                io::ErrorKind::ConnectionAborted
            );
        }
        while !cleanup.is_finished() {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    std::net::TcpListener::bind(bridge.local_addr()).unwrap();
}

#[cfg(windows)]
#[tokio::test]
async fn windows_engine_rejects_userspace_even_with_legacy_flag() {
    let mut cfg = node("isolated", A, None);
    cfg.execution_mode = Some(MeshExecutionMode::AndroidUserspace);
    cfg.no_tun = true;
    let engine = crate::MeshEngine::new();
    assert_eq!(engine.start(cfg).await, Err(MeshError::InvalidConfig));
    assert_eq!(engine.subscribe().borrow().generation, 0);
    engine.stop().await.unwrap();
}
