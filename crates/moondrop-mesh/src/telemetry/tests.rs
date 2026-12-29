use super::*;
use easytier::proto::api::{
    instance::{PeerConnStats, PeerRoutePair},
    manage::MyNodeInfo,
};
use uuid::Uuid;
use MeshRouteKind::*;

const LOCAL: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 2);
const REMOTE: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 3);

fn inet(ip: Ipv4Addr) -> Ipv4Inet {
    Ipv4Inet {
        address: Some(ip.into()),
        network_length: 24,
    }
}
fn row() -> NetworkInstanceRunningInfo {
    NetworkInstanceRunningInfo {
        running: true,
        dev_name: NAME.into(),
        my_node_info: Some(MyNodeInfo {
            peer_id: 1,
            virtual_ipv4: Some(inet(LOCAL)),
            stun_info: Some(StunInfo {
                udp_nat_type: NatType::PortRestricted as i32,
                ..Default::default()
            }),
            ..Default::default()
        }),
        ..Default::default()
    }
}
fn direct() -> NetworkInstanceRunningInfo {
    let mut data = row();
    let id = Uuid::new_v4();
    data.routes.push(Route {
        peer_id: 2,
        ipv4_addr: Some(inet(REMOTE)),
        next_hop_peer_id: 2,
        cost: 1,
        path_latency: 17,
        stun_info: Some(StunInfo {
            udp_nat_type: NatType::FullCone as i32,
            ..Default::default()
        }),
        ..Default::default()
    });
    data.peers.push(PeerInfo {
        peer_id: 2,
        default_conn_id: Some(id.into()),
        directly_connected_conns: vec![id.into()],
        conns: vec![PeerConnInfo {
            my_peer_id: 1,
            peer_id: 2,
            conn_id: id.to_string(),
            stats: Some(PeerConnStats {
                latency_us: 12345,
                rx_bytes: 123,
                tx_bytes: 456,
                ..Default::default()
            }),
            loss_rate: 0.025,
            ..Default::default()
        }],
    });
    data
}
fn route(info: &NetworkInstanceRunningInfo) -> MeshPeerRoute {
    snapshot(info, LOCAL, 24).unwrap().peers_by_ipv4[&REMOTE].clone()
}

#[test]
fn u_m02_unready_local_and_signaling_only() {
    let mut info = row();
    info.peers.push(PeerInfo {
        peer_id: 3,
        ..Default::default()
    });
    info.routes.push(Route {
        peer_id: 1,
        ipv4_addr: Some(inet(LOCAL)),
        ..Default::default()
    });
    let snap = snapshot(&info, LOCAL, 24).unwrap();
    assert_eq!(snap.remote_peer_count, 1);
    assert_eq!(snap.local_nat_type.as_deref(), Some("PortRestricted"));
    assert!(snap.peers_by_ipv4.is_empty());
    assert_eq!(snap.route(REMOTE), Unknown);
    info.my_node_info = None;
    assert_eq!(snapshot(&info, LOCAL, 24), Err(MeshError::Unavailable));
    assert!(snapshot(&row(), REMOTE, 24).is_err());
}

#[test]
fn u_m02_default_connection_switch_closed_and_no_stats() {
    let mut info = direct();
    let first = route(&info);
    assert_eq!(first.kind, DirectP2p);
    assert_eq!((first.lat_ms, first.loss_pct), (Some(12.345), Some(2.5)));
    assert_eq!((first.rx_bytes, first.tx_bytes), (Some(123), Some(456)));
    assert_eq!(first.nat_type.as_deref(), Some("FullCone"));
    let id = Uuid::new_v4();
    let mut conn = info.peers[0].conns[0].clone();
    conn.conn_id = id.to_string();
    conn.stats.as_mut().unwrap().latency_us = 3000;
    conn.loss_rate = 1.2;
    info.peers[0].conns.push(conn);
    info.peers[0].default_conn_id = Some(id.into());
    assert_eq!(route(&info).kind, Unknown);
    info.peers[0].directly_connected_conns.push(id.into());
    assert_eq!(route(&info).lat_ms, Some(3.0));
    assert_eq!(route(&info).loss_pct, None);
    info.peers[0].conns[1].stats = None;
    let empty = route(&info);
    assert_eq!(
        (empty.kind, empty.lat_ms, empty.loss_pct),
        (DirectP2p, None, None)
    );
    info.peers[0].conns[1].is_closed = true;
    assert_eq!(route(&info).kind, Unknown);
}

#[test]
fn u_m02_latency_first_route_is_atomic_and_no_first_hop_rtt() {
    let mut info = direct();
    info.routes[0].next_hop_peer_id_latency_first = Some(3);
    info.routes[0].cost_latency_first = Some(2);
    assert_eq!(route(&info).kind, DirectP2p);
    info.routes[0].path_latency_latency_first = Some(22);
    let via = route(&info);
    assert_eq!(
        (via.kind, via.path_latency, via.cost),
        (Relayed, Some(22), Some(2))
    );
    assert_eq!((via.lat_ms, via.loss_pct), (None, None));
    info.routes[0].cost_latency_first = Some(1);
    assert_eq!(route(&info).kind, Unknown);
    let mut info = direct();
    info.routes[0].next_hop_peer_id = 3;
    info.routes[0].cost = 2;
    assert_eq!(route(&info).kind, Relayed);
}

#[test]
fn u_m02_pairs_join_by_id_and_conflicts_fail_closed() {
    let mut info = direct();
    info.peer_route_pairs.push(PeerRoutePair {
        peer: info.peers.pop(),
        route: info.routes.pop(),
    });
    assert_eq!(route(&info).kind, DirectP2p);
    // Add a valid second peer (peer_id=4) and mismatch pair.peer.peer_id=4 with pair.route.peer_id=2.
    // Both peer_id=2 and peer_id=4 must fail closed symmetrically.
    let other_ip = Ipv4Addr::new(10, 77, 0, 4);
    let other_conn = Uuid::new_v4();
    info.routes.push(Route {
        peer_id: 4,
        ipv4_addr: Some(inet(other_ip)),
        next_hop_peer_id: 4,
        cost: 1,
        path_latency: 11,
        ..Default::default()
    });
    info.peers.push(PeerInfo {
        peer_id: 4,
        default_conn_id: Some(other_conn.into()),
        directly_connected_conns: vec![other_conn.into()],
        conns: vec![PeerConnInfo {
            my_peer_id: 1,
            peer_id: 4,
            conn_id: other_conn.to_string(),
            origin: PeerConnOrigin::Direct as i32,
            stats: Some(PeerConnStats {
                latency_us: 4000,
                rx_bytes: 10,
                tx_bytes: 20,
                ..Default::default()
            }),
            ..Default::default()
        }],
    });
    info.peer_route_pairs[0].peer.as_mut().unwrap().peer_id = 4;
    let snap = snapshot(&info, LOCAL, 24).unwrap();
    assert_eq!(snap.route(REMOTE), Unknown);
    assert_eq!(snap.route(other_ip), Unknown);

    let mut info = direct();
    let mut duplicate = info.routes[0].clone();
    duplicate.peer_id = 7;
    info.routes.push(duplicate);
    assert_eq!(route(&info).kind, Unknown);
}

#[test]
fn u_m02_hole_punched_and_regular_coexistence_and_default_switch() {
    for punched_origin in [PeerConnOrigin::UdpHolePunch, PeerConnOrigin::TcpHolePunch] {
        let mut info = direct();
        let regular_id = Uuid::parse_str(&info.peers[0].conns[0].conn_id).unwrap();
        info.peers[0].conns[0].origin = PeerConnOrigin::Direct as i32;

        // Add a lower-RTT hole-punched connection omitted from `directly_connected_conns`,
        // matching upstream EasyTier's `Peer::get_directly_connections()` semantics.
        let punched_id = Uuid::new_v4();
        info.peers[0].conns.push(PeerConnInfo {
            my_peer_id: 1,
            peer_id: 2,
            conn_id: punched_id.to_string(),
            origin: punched_origin as i32,
            stats: Some(PeerConnStats {
                latency_us: 4250,
                rx_bytes: 999,
                tx_bytes: 1888,
                ..Default::default()
            }),
            loss_rate: 0.015,
            ..Default::default()
        });

        // Default = regular connection A.
        let a = route(&info);
        assert_eq!(a.kind, DirectP2p);
        assert_eq!((a.lat_ms, a.loss_pct), (Some(12.345), Some(2.5)));
        assert_eq!((a.rx_bytes, a.tx_bytes), (Some(123), Some(456)));

        // Default switches to hole-punched connection B: must stay DirectP2p with B's stats!
        info.peers[0].default_conn_id = Some(punched_id.into());
        let b = route(&info);
        assert_eq!(b.kind, DirectP2p, "{punched_origin:?}");
        assert_eq!(b.lat_ms, Some(4.25));
        assert_eq!(b.loss_pct, Some(1.5));
        assert_eq!((b.rx_bytes, b.tx_bytes), (Some(999), Some(1888)));

        // Closing the active default hole-punched connection fails closed to Unknown.
        info.peers[0].conns[1].is_closed = true;
        assert_eq!(route(&info).kind, Unknown);

        // Switching default back to regular connection A restores DirectP2p with A's stats.
        info.peers[0].default_conn_id = Some(regular_id.into());
        let back = route(&info);
        assert_eq!(back.kind, DirectP2p);
        assert_eq!(back.lat_ms, Some(12.345));

        // An uncorroborated non-hole-punched connection must still fail closed.
        let rogue_id = Uuid::new_v4();
        info.peers[0].conns.push(PeerConnInfo {
            my_peer_id: 1,
            peer_id: 2,
            conn_id: rogue_id.to_string(),
            origin: PeerConnOrigin::Direct as i32,
            stats: Some(PeerConnStats {
                latency_us: 2000,
                rx_bytes: 1,
                tx_bytes: 2,
                ..Default::default()
            }),
            ..Default::default()
        });
        info.peers[0].default_conn_id = Some(rogue_id.into());
        assert_eq!(route(&info).kind, Unknown);
    }
}

#[test]
fn observations_require_live_unambiguous_route_evidence() {
    let mut info = direct();
    let mut snap = snapshot(&info, LOCAL, 24).unwrap();
    assert_eq!(snap.observation(REMOTE), TunnelObservation::Direct);
    assert_eq!(snap.observation(LOCAL), TunnelObservation::Unknown);
    snap.state = MeshState::Stopped;
    assert_eq!(snap.observation(REMOTE), TunnelObservation::Unknown);
    info.peers.clear();
    assert_eq!(route(&info).observation(), TunnelObservation::Unknown);
    info.routes[0].next_hop_peer_id = 3;
    info.routes[0].cost = 2;
    assert_eq!(route(&info).observation(), TunnelObservation::Relayed);
}
