#![cfg(windows)]

use moondrop_mesh::{
    MeshDesiredConfig, MeshEngine, MeshRelay, MeshRouteKind, MeshSnapshot, MeshState,
};
use std::{
    net::{Ipv4Addr, TcpListener},
    time::Duration,
};
use tokio::time::{sleep, timeout, Instant};

const A: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 2);
const B: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 3);
const C: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 4);
const LIMIT: Duration = Duration::from_secs(15);

fn node(network: &str, ip: Ipv4Addr, port: u16, seed: Option<u16>) -> MeshDesiredConfig {
    let key = if ip == C {
        "different-test-key"
    } else {
        "shared-test-key"
    };
    let mut cfg = MeshDesiredConfig::new(network, key, Some(format!("{ip}/24")));
    cfg.no_tun = true;
    cfg.listen_port = port;
    if let Some(p) = seed {
        cfg.relays.push(MeshRelay {
            priority: 10,
            uri: format!("tcp://127.0.0.1:{p}"),
        });
    }
    cfg
}

// Experimental IP protocol 253. These frames enter the library's normal packet plane.
fn frame(src: Ipv4Addr, dst: Ipv4Addr, round: u32, seq: u32) -> [u8; 28] {
    let mut bytes = [0; 28];
    bytes[0] = 0x45;
    bytes[3] = 28;
    bytes[8] = 64;
    bytes[9] = 253;
    bytes[12..16].copy_from_slice(&src.octets());
    bytes[16..20].copy_from_slice(&dst.octets());
    bytes[20..24].copy_from_slice(&round.to_be_bytes());
    bytes[24..].copy_from_slice(&seq.to_be_bytes());
    let mut sum: u32 = bytes[..20]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|w| u16::from_be_bytes(*w) as u32)
        .sum();
    while sum > 65535 {
        sum = (sum & 65535) + (sum >> 16);
    }
    bytes[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    bytes
}

async fn visible(engine: &MeshEngine, target: Ipv4Addr) -> MeshSnapshot {
    let started = Instant::now();
    loop {
        let snap = engine.fresh_snapshot().await.unwrap();
        if let Some(route) = snap.peers_by_ipv4.get(&target) {
            if route.kind == MeshRouteKind::DirectP2p
                && route.lat_ms.is_some_and(|ms| ms > 0. && ms < 15000.)
            {
                assert!(route.loss_pct.is_some_and(|p| (0.0..=100.0).contains(&p)));
                return snap;
            }
        }
        assert!(started.elapsed() < LIMIT, "visibility timeout {snap:?}");
        sleep(Duration::from_millis(20)).await;
    }
}

async fn round(index: u32) {
    let guards = [(); 3].map(|_| TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap());
    let ports = guards.each_ref().map(|g| g.local_addr().unwrap().port());
    drop(guards);
    let network = format!("moondrop-m1-{}", uuid::Uuid::new_v4());
    let [a, b, c] = [(); 3].map(|_| MeshEngine::new());
    let begin = Instant::now();
    a.start(node(&network, A, ports[0], None)).await.unwrap();
    let (rb, rc) = tokio::join!(
        b.start(node(&network, B, ports[1], Some(ports[0]))),
        c.start(node(&network, C, ports[2], Some(ports[0]))),
    );
    rb.unwrap();
    rc.unwrap();
    let (sa, sb) = tokio::join!(visible(&a, B), visible(&b, A));
    assert!(begin.elapsed() <= LIMIT);
    assert_eq!(Some(sa.peers_by_ipv4[&B].peer_id), sb.local_peer_id);
    assert_eq!(Some(sb.peers_by_ipv4[&A].peer_id), sa.local_peer_id);
    let mut arx = a.headless_packets().await.unwrap();
    let mut brx = b.headless_packets().await.unwrap();
    let mut crx = c.headless_packets().await.unwrap();
    let mut buckets = [0u32; 4];
    timeout(LIMIT, async {
        for seq in 0..100 {
            let start = Instant::now();
            let request = frame(A, B, index, seq);
            a.send_headless_packet(&request).await.unwrap();
            assert_eq!(brx.recv().await.unwrap(), request);
            let reply = frame(B, A, index, seq);
            b.send_headless_packet(&reply).await.unwrap();
            assert_eq!(arx.recv().await.unwrap(), reply);
            buckets[match start.elapsed().as_millis() {
                0 => 0,
                1..=9 => 1,
                10..=99 => 2,
                _ => 3,
            }] += 1;
        }
    })
    .await
    .expect("100 round trips");
    assert_eq!(buckets.iter().sum::<u32>(), 100);
    assert_eq!(c.fresh_snapshot().await.unwrap().local_ipv4, Some(C));
    for seq in 0..3 {
        // A missing route may fail at injection or drop inside the packet plane.
        for outcome in [
            c.send_headless_packet(&frame(C, A, index, seq)).await,
            a.send_headless_packet(&frame(A, C, index, seq)).await,
        ] {
            assert!(matches!(
                outcome,
                Ok(()) | Err(moondrop_mesh::MeshError::Unavailable)
            ));
        }
    }
    assert!(timeout(Duration::from_millis(120), async {
        tokio::select! { p = arx.recv() => p, p = crx.recv() => p }
    })
    .await
    .is_err());
    assert!(!a
        .fresh_snapshot()
        .await
        .unwrap()
        .peers_by_ipv4
        .contains_key(&C));
    assert!(!c
        .fresh_snapshot()
        .await
        .unwrap()
        .peers_by_ipv4
        .contains_key(&A));
    c.stop().await.unwrap();
    a.stop().await.unwrap();
    timeout(LIMIT, async {
        loop {
            let snap = b.fresh_snapshot().await.unwrap();
            if !snap.peers_by_ipv4.contains_key(&A) && snap.remote_peer_count == 0 {
                break;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("B must observe A offline");
    b.stop().await.unwrap();
    for engine in [&a, &b, &c] {
        assert_eq!(engine.subscribe().borrow().state, MeshState::Stopped);
    }
    let _bound = ports.map(|port| TcpListener::bind((Ipv4Addr::LOCALHOST, port)).unwrap());
    eprintln!(
        "M1 round {index}: RTT bins <1/10/100/>=100 ms {buckets:?}, elapsed {:?}",
        begin.elapsed()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn i_m1_mesh_loopback() {
    for index in 1..=100 {
        round(index).await;
    }
}
