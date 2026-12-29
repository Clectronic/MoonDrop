use super::{endpoint::*, route_selector::*, StreamRouteKind as Kind, TunnelObservation as Obs};
use moondrop_core::protocol::*;
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
mod files;
mod wire;

fn peer(ip: &str, cert: &str) -> VerifiedPeerEndpoint {
    let summary: DeviceSummary = serde_json::from_value(serde_json::json!({
        "device_id":"device-a","name":"peer","os":"test","cert_sha256":cert,"mesh_ipv4":"10.0.0.2",
        "ipv6_addrs":[],"lan_addrs":[],"mac_addrs":[],"transfer_port":3555,"session_state":"Active",
        "capture_online":true,"capture_port":47989,"capture_busy":false,"allow_control":true,
        "allow_file_drop":true,"wol_enabled":false,"online":true,"last_seen":1
    }))
    .unwrap();
    VerifiedPeerEndpoint::from_summary(
        &summary,
        ip.parse().unwrap(),
        CapturePorts::new(47989).unwrap(),
    )
    .unwrap()
}
fn ping(port: Option<u16>) -> PeerPingResponse {
    serde_json::from_value(serde_json::json!({
        "device_id":"device-a","device_name":"peer","session_state":"Active","capture_online":true,
        "capture_busy":false,"terminal_ready":true,"quic_port":port,"capture_server_id":format!("spki-{}","ab".repeat(32)),
        "allow_control":true,"allow_file_drop":true,"server_time":5
    })).unwrap()
}
fn endpoint() -> VerifiedPeerEndpoint {
    peer("10.0.0.2", &"aa".repeat(32))
}
fn route() -> RouteSession {
    RouteSession {
        generation: 1,
        peer: endpoint(),
        kind: Kind::DirectLan,
        observation: Obs::Unknown,
        transport: Arc::new(DirectTransportProvider::new(1)),
    }
}
fn addr(s: &str) -> SocketAddr {
    s.parse().unwrap()
}
fn native(channel: Channel, port: u16) -> NativeChannel {
    NativeChannel {
        channel,
        local_socket: ([127, 0, 0, 1], port).into(),
    }
}
#[test]
fn port_offsets_and_all_reserved_aliases() {
    let p = CapturePorts::new(47989).unwrap();
    assert_eq!(
        [p.nvhttp, p.nvhttps, p.video, p.enet, p.audio, p.rtsp],
        [47989, 47984, 47998, 47999, 48000, 48010]
    );
    for b in [
        0, 1, 5, 47990, 47995, 47981, 47980, 47979, 47969, 65515, 65535,
    ] {
        assert!(CapturePorts::new(b).is_err(), "{b}")
    }
    assert_eq!(CapturePorts::new(65514).unwrap().rtsp, 65535);
}
#[test]
fn ping_pins_and_immutable_identity() {
    let old = endpoint();
    let mut p = ping(None);
    p.device_id = "other".into();
    assert!(old.with_pinned_ping(&p).is_err());
    let new = old.with_pinned_ping(&ping(Some(443))).unwrap();
    assert_eq!(old.quic_port, None);
    let spki = new.capture_server_id.as_ref().unwrap();
    assert!(new.with_capture_pin(spki, &old.daemon_cert_sha256).is_err());
    let bound = new.with_capture_pin(spki, &"22".repeat(32)).unwrap();
    assert!(bound.with_capture_pin(spki, &"11".repeat(32)).is_err());
    let mut changed = ping(None);
    changed.capture_server_id = None;
    assert!(bound.with_pinned_ping(&changed).is_err());
}
#[test]
fn quic_requires_announced_port_and_payload() {
    for p in [None, Some(0), Some(47990)] {
        assert!(quic_endpoint(&endpoint().with_pinned_ping(&ping(p)).unwrap(), None).is_none())
    }
    let peer = endpoint().with_pinned_ping(&ping(Some(8443))).unwrap();
    assert_eq!(
        quic_endpoint(&peer, Some(1200)),
        Some(addr("10.0.0.2:8443"))
    );
    assert!(quic_endpoint(&peer, Some(1199)).is_none());
}
#[tokio::test]
async fn direct_lease_is_exclusive_and_revocable() {
    let p = DirectTransportProvider::new(9);
    let c = native(Channel::Audio, 4000);
    let dst = addr("10.0.0.2:6000");
    let lease = p.prepare_native_endpoint(9, c, dst).await.unwrap();
    assert_eq!(lease.dial_addr().unwrap(), dst);
    for (g, ch, to) in [
        (8, c, dst),
        (9, c, dst),
        (9, native(Channel::Enet, 4001), dst),
        (9, c, addr("10.0.0.2:5000")),
    ] {
        assert!(p.prepare_native_endpoint(g, ch, to).await.is_err())
    }
    p.cancel_generation(10);
    assert!(lease.dial_addr().is_ok());
    p.cancel_generation(9);
    assert!(lease.dial_addr().is_err());
    assert!(p.prepare_native_endpoint(9, c, dst).await.is_err());
}
#[tokio::test]
async fn negotiated_media_ports_and_rtsp_barrier() {
    let mut r = route();
    let p = r.peer.with_pinned_ping(&ping(None)).unwrap();
    r.peer = p
        .with_capture_pin(p.capture_server_id.as_ref().unwrap(), &"11".repeat(32))
        .unwrap();
    let rtsp = r
        .prepare_native_endpoint(
            native(Channel::Rtsp, 4020),
            addr("10.0.0.2:48010"),
            Some("rtspenc://10.0.0.2:48010/"),
        )
        .await
        .unwrap();
    let audio = r
        .prepare_native_endpoint(native(Channel::Audio, 4021), addr("10.0.0.2:5511"), None)
        .await
        .unwrap();
    assert_eq!(audio.dial_addr().unwrap().port(), 5511);
    assert!(r
        .prepare_native_endpoint(native(Channel::Video, 4022), addr("10.0.0.2:47990"), None)
        .await
        .is_err());
    assert!(rtsp.dial_addr().is_err() && audio.dial_addr().is_err());
}
#[tokio::test]
async fn wrong_host_aborts_generation() {
    let r = route();
    assert!(r
        .prepare_native_endpoint(native(Channel::Audio, 4001), addr("10.0.0.4:123"), None)
        .await
        .is_err());
    assert!(r.token().is_err());
}
#[tokio::test]
async fn direct_udp_io_and_pending_cancel() {
    let p = Arc::new(DirectTransportProvider::new(1));
    let s = p.bind_udp(1, addr("127.0.0.1:0")).await.unwrap();
    s.send_to(b"ok", s.local_addr().unwrap()).await.unwrap();
    let mut bytes = [0; 2];
    assert_eq!(s.recv_from(&mut bytes).await.unwrap().0, 2);
    assert_eq!(&bytes, b"ok");
    let pending = tokio::spawn(async move { s.recv_from(&mut bytes).await });
    tokio::task::yield_now().await;
    p.cancel_generation(1);
    assert!(tokio::time::timeout(Duration::from_secs(1), pending)
        .await
        .unwrap()
        .unwrap()
        .is_err());
}
#[tokio::test]
async fn direct_tcp_live_io_revoked() {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p = DirectTransportProvider::new(5);
    let mut io = p.connect_tcp(5, l.local_addr().unwrap()).await.unwrap();
    let (mut remote, _) = l.accept().await.unwrap();
    io.write_all(b"x").await.unwrap();
    assert_eq!(remote.read_u8().await.unwrap(), b'x');
    p.cancel_generation(5);
    assert!(io.read_u8().await.is_err());
    assert!(io.write_all(b"x").await.is_err());
}
fn selector() -> RouteSelector {
    RouteSelector {
        policy: RoutePolicy::Ipv6FirstThenMesh,
        allow_relay: true,
        force_relay: false,
        relay_max_kbps: 4000,
        manual_fec: None,
    }
}
fn mesh(observation: Obs, udp_fec_active: bool) -> Candidate {
    Candidate {
        peer: endpoint(),
        evidence: PathEvidence::Mesh {
            observation,
            udp_fec_active,
        },
    }
}
fn lan(ok: bool) -> Candidate {
    Candidate {
        peer: endpoint(),
        evidence: PathEvidence::Lan {
            interface: "10.0.0.0/24".parse().unwrap(),
            same_link: true,
            mtu_verified: ok,
        },
    }
}
#[test]
fn route_policy_order_and_evidence() {
    let v6 = Candidate {
        peer: peer("2001:db8::2", &"aa".repeat(32)),
        evidence: PathEvidence::Ipv6,
    };
    let options = [
        mesh(Obs::Relayed, false),
        mesh(Obs::Direct, false),
        lan(true),
        v6,
    ];
    let mut s = selector();
    for (policy, kind, fec) in [
        (RoutePolicy::Ipv6FirstThenMesh, Kind::DirectIpv6, 15),
        (RoutePolicy::MeshOnly, Kind::DirectP2p, 25),
        (RoutePolicy::Ipv6Only, Kind::DirectIpv6, 15),
        (RoutePolicy::LanOnly, Kind::DirectLan, 10),
    ] {
        s.policy = policy;
        let r = s.select(&options, 10000, 120).unwrap();
        assert_eq!((r.kind, r.fec_percentage), (kind, fec));
    }
    assert!(s.select(&[lan(false)], 1, 1).is_none());
    assert_eq!(
        selector().select(&options[..3], 1, 1).unwrap().kind,
        Kind::DirectLan
    );
}
#[test]
fn unknown_is_conservative_and_interlocks_fec() {
    for active in [false, true] {
        let r = selector()
            .select(&[mesh(Obs::Unknown, active)], 12000, 120)
            .unwrap();
        assert!(!r.verified_p2p());
        assert_eq!(r.tier, StreamFecRouteTier::RelayedOrUnknown);
        assert_eq!(
            (r.fec_percentage, r.max_kbps, r.max_fps),
            (if active { 10 } else { 30 }, 4000, 60)
        );
    }
    let mut s = selector();
    s.manual_fec = Some(65);
    assert_eq!(
        s.select(&[mesh(Obs::Direct, true)], 5000, 90)
            .unwrap()
            .fec_percentage,
        40
    );
}
#[test]
fn no_unproven_relay_or_force_downgrade() {
    let mut s = selector();
    s.allow_relay = false;
    assert!(s
        .select(
            &[mesh(Obs::Unknown, false), mesh(Obs::Relayed, false)],
            1,
            1
        )
        .is_none());
    s.force_relay = true;
    s.allow_relay = true;
    assert!(s
        .select(
            &[
                lan(true),
                mesh(Obs::Direct, false),
                mesh(Obs::Unknown, false)
            ],
            1,
            1
        )
        .is_none());
    assert!(s.select(&[mesh(Obs::Relayed, false)], 1, 1).is_some());
}
#[test]
fn network_changes_invalidate_without_replay() {
    let mut n = NetworkState {
        network_id: 1,
        link: Link::Wifi,
        vpn_active: None,
        vpn_locked: None,
        virtual_ip: None,
    };
    let mut tracker = NetworkChangeTracker::new(n);
    assert!(!tracker.update(n));
    for i in 1..=4 {
        let r = tracker
            .attach(
                selector().select(&[lan(true)], 1, 1).unwrap(),
                Arc::new(DirectTransportProvider::new(i)),
            )
            .unwrap();
        match i {
            1 => n.link = Link::Cellular,
            2 => n.vpn_active = Some(true),
            3 => n.vpn_locked = Some(true),
            _ => n.virtual_ip = Some("10.0.0.1".parse().unwrap()),
        }
        assert!(tracker.update(n));
        assert!(r.token().is_err());
        assert_eq!(tracker.route_generation(), i + 1);
        assert!(tracker.can_replay(i, Operation::ReadOnly));
        assert!(!tracker.can_replay(i, Operation::WriteStarted));
        assert!(!tracker.can_replay(i, Operation::BeforeWrite));
    }
}
#[test]
fn fallback_is_typed_and_never_after_write() {
    use Failure::*;
    for e in [
        AuthenticationFailed,
        ProtocolViolation,
        Denied,
        OutcomeUnknown,
        Cancelled,
    ] {
        assert!(!e.permits_fallback(Operation::BeforeWrite));
        assert!(!e.permits_fallback(Operation::ReadOnly));
    }
    assert!(TransportUnavailable.permits_fallback(Operation::BeforeWrite));
    assert!(!TransportUnavailable.permits_fallback(Operation::WriteStarted));
}
#[tokio::test]
async fn ssh_pins_real_port_and_rejects_bridge_substitution() {
    use moondrop_terminal::ssh::{HostKeyIdentity, StreamConnector};
    let c = crate::terminal_client::SshConnector::new(route(), 2222).unwrap();
    assert_eq!(
        c.target().identity().unwrap(),
        HostKeyIdentity::MoonDropDevice {
            device_id: "device-a".into(),
            ssh_port: 2222
        }
    );
    let mut wrong = c.target().clone();
    wrong.host = "127.0.0.1".into();
    wrong.port = 5656;
    assert!(c.connect(&wrong).await.is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mesh_bridge_real_datagrams_and_independent_route_generation() {
    use moondrop_mesh::{MeshDesiredConfig, MeshExecutionMode, MeshRelay, UserspaceMeshEngine};
    use tokio::{net::UdpSocket, time::timeout};
    let network = uuid::Uuid::new_v4().to_string();
    let config = |ip: &str| {
        let mut cfg = MeshDesiredConfig::new(&network, "test-key", Some(format!("{ip}/24")));
        cfg.execution_mode = Some(MeshExecutionMode::IsolatedLoopbackTest);
        cfg.listen_port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        cfg
    };
    let mut a = UserspaceMeshEngine::new();
    let mut b = UserspaceMeshEngine::new();
    let first = config("10.80.0.2");
    let seed = first.listen_port;
    let local = a.start(first).await.unwrap();
    let mut second = config("10.80.0.3");
    second.relays.push(MeshRelay {
        priority: 1,
        uri: format!("tcp://127.0.0.1:{seed}"),
    });
    let remote = b.start(second).await.unwrap();
    let limit = Duration::from_secs(12);
    timeout(limit, async {
        while local
            .snapshot()
            .await
            .unwrap()
            .observation([10, 80, 0, 3].into())
            != Obs::Direct
            || remote
                .snapshot()
                .await
                .unwrap()
                .observation([10, 80, 0, 2].into())
                != Obs::Direct
        {
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
    })
    .await
    .unwrap();
    let dst = remote.bind_udp(41003, limit).await.unwrap();
    let provider = MeshDataPlaneTransportProvider::new(17, local);
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let request = NativeChannel {
        channel: Channel::Video,
        local_socket: socket.local_addr().unwrap(),
    };
    let lease = provider
        .prepare_native_endpoint(17, request, dst.local_addr().unwrap())
        .await
        .unwrap();
    let dial = lease.dial_addr().unwrap();
    assert!(dial.ip().is_loopback());
    assert!(provider
        .prepare_native_endpoint(16, request, dst.local_addr().unwrap())
        .await
        .is_err());
    assert!(provider
        .prepare_native_endpoint(17, request, dst.local_addr().unwrap())
        .await
        .is_err());
    let bad = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    bad.send_to(b"bad", dial).await.unwrap();
    socket.send_to(b"video", dial).await.unwrap();
    let mut buf = [0; 64];
    let (n, src) = timeout(limit, dst.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], b"video");
    dst.send_to(b"reply", src).await.unwrap();
    let (n, from) = timeout(limit, socket.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!((&buf[..n], from), (b"reply".as_slice(), dial));
    let rtsp = provider
        .prepare_native_endpoint(17, native(Channel::Rtsp, 41201), addr("10.80.0.3:48010"))
        .await
        .unwrap();
    provider.cancel_generation(17);
    assert!(lease.dial_addr().is_err() && rtsp.dial_addr().is_err());
    timeout(limit, async {
        while UdpSocket::bind(dial).await.is_err() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    b.stop().await.unwrap();
    a.stop().await.unwrap();
}
