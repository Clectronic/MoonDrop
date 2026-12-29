//! Real virtual datagrams between isolated instances. No external seed or STUN.
use moondrop_mesh::{
    BridgeEndpoint, MeshDesiredConfig, MeshExecutionMode, MeshRelay, SessionUdpBridge,
    TunnelObservation, UserspaceDataPlane, UserspaceMeshEngine,
};
use std::{
    net::{Ipv4Addr, TcpListener},
    time::Duration,
};
use tokio::{
    net::UdpSocket,
    time::{sleep, timeout},
};

const LOCAL: Ipv4Addr = Ipv4Addr::LOCALHOST;
const A: Ipv4Addr = Ipv4Addr::new(10, 79, 0, 2);
const B: Ipv4Addr = Ipv4Addr::new(10, 79, 0, 3);
const C: Ipv4Addr = Ipv4Addr::new(10, 79, 0, 4);
const LIMIT: Duration = Duration::from_secs(10);

async fn start(
    engine: &mut UserspaceMeshEngine,
    network: &str,
    ip: Ipv4Addr,
    seed: Option<u16>,
) -> (UserspaceDataPlane, u16) {
    let mut cfg = MeshDesiredConfig::new(network, "test-key", Some(format!("{ip}/24")));
    cfg.execution_mode = Some(MeshExecutionMode::IsolatedLoopbackTest);
    let port = TcpListener::bind((LOCAL, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    cfg.listen_port = port;
    if let Some(seed) = seed {
        cfg.relays.push(MeshRelay {
            priority: 1,
            uri: format!("tcp://127.0.0.1:{seed}"),
        });
    }
    (engine.start(cfg).await.unwrap(), port)
}

async fn visible(plane: &UserspaceDataPlane, remote: Ipv4Addr) {
    timeout(LIMIT, async {
        while plane.snapshot().await.unwrap().observation(remote) != TunnelObservation::Direct {
            sleep(Duration::from_millis(30)).await;
        }
    })
    .await
    .expect("direct route");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn udp_bridge_pins_both_sources_preserves_datagrams_and_releases_sockets() {
    let network = uuid::Uuid::new_v4().to_string();
    let [mut a, mut b, mut c] = [(); 3].map(|_| UserspaceMeshEngine::new());
    let (plane, seed) = start(&mut a, &network, A, None).await;
    let (peer, _) = start(&mut b, &network, B, Some(seed)).await;
    let (other, _) = start(&mut c, &network, C, Some(seed)).await;
    tokio::join!(
        visible(&plane, B),
        visible(&peer, A),
        visible(&plane, C),
        visible(&other, A)
    );

    let native = UdpSocket::bind((LOCAL, 0)).await.unwrap();
    let intruder = UdpSocket::bind((LOCAL, 0)).await.unwrap();
    let authorized = peer.bind_udp(41001, LIMIT).await.unwrap();
    let wrong_port = peer.bind_udp(41002, LIMIT).await.unwrap();
    let wrong_ip = other.bind_udp(41001, LIMIT).await.unwrap();
    let endpoint = BridgeEndpoint {
        session_generation: plane.generation(),
        channel: 5,
        local_socket: native.local_addr().unwrap(),
        logical_remote: authorized.local_addr().unwrap(),
    };
    for bad in [
        BridgeEndpoint {
            local_socket: (LOCAL, 0).into(),
            ..endpoint
        },
        BridgeEndpoint {
            local_socket: (Ipv4Addr::UNSPECIFIED, 1234).into(),
            ..endpoint
        },
        BridgeEndpoint {
            logical_remote: (A, 41001).into(),
            ..endpoint
        },
        BridgeEndpoint {
            logical_remote: (B, 0).into(),
            ..endpoint
        },
        BridgeEndpoint {
            session_generation: plane.generation() + 1,
            ..endpoint
        },
    ] {
        assert!(SessionUdpBridge::bind(&plane, bad, LIMIT).await.is_err());
    }
    let bridge = SessionUdpBridge::bind(&plane, endpoint, LIMIT)
        .await
        .unwrap();
    assert!(SessionUdpBridge::bind(&plane, endpoint, LIMIT)
        .await
        .is_err());
    let local = bridge.local_addr();
    let virtual_src = bridge.virtual_source();
    assert_eq!(local.ip(), LOCAL);
    assert_ne!(local.port(), 0);
    assert_eq!(virtual_src.ip(), A);
    assert_ne!(virtual_src.port(), 0);

    let mut buf = [0; 2048];
    intruder.send_to(b"unauthorized", local).await.unwrap();
    wrong_port
        .send_to(b"wrong-port", virtual_src)
        .await
        .unwrap();
    wrong_ip.send_to(b"wrong-ip", virtual_src).await.unwrap();
    let quiet = Duration::from_millis(180);
    assert!(timeout(quiet, authorized.recv_from(&mut buf))
        .await
        .is_err());
    assert!(timeout(quiet, native.recv_from(&mut buf)).await.is_err());

    let payloads: &[&[u8]] = &[b"one", &[42; 1024], b"two"];
    for payload in payloads {
        native.send_to(payload, local).await.unwrap();
    }
    for payload in payloads {
        let (len, src) = timeout(LIMIT, authorized.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(src, virtual_src);
        assert_eq!(&buf[..len], *payload);
        authorized.send_to(payload, src).await.unwrap();
    }
    for payload in payloads {
        let (len, src) = timeout(LIMIT, native.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(src, local);
        assert_eq!(&buf[..len], *payload);
    }

    bridge.close().await.unwrap();
    UdpSocket::bind(local).await.unwrap();
    plane.bind_udp(virtual_src.port(), LIMIT).await.unwrap();
    let replacement = SessionUdpBridge::bind(&plane, endpoint, LIMIT)
        .await
        .unwrap();
    let addr = replacement.local_addr();
    drop(replacement);
    timeout(LIMIT, async {
        while UdpSocket::bind(addr).await.is_err() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    c.stop().await.unwrap();
    b.stop().await.unwrap();
    a.stop().await.unwrap();
}
