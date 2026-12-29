use super::*;
use easytier::common::config::ConfigLoader;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc, Mutex,
};
use tokio::time::{advance, sleep};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn u_m03_live_port_conflict_rollback_and_logout() {
    use std::net::{Ipv4Addr, TcpListener};
    let reserve = || TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let occupied = reserve();
    let port = reserve().local_addr().unwrap().port();
    let mut good = cfg(port);
    good.no_tun = true;
    let engine = MeshEngine::new();
    let updates = engine.subscribe();
    engine.start(good.clone()).await.unwrap();
    let initial = engine.snapshot().await.unwrap();
    engine.reload(good.clone()).await.unwrap();
    assert_eq!(updates.borrow().generation, initial.generation);
    let mut bad = good;
    bad.listen_port = occupied.local_addr().unwrap().port();
    assert_eq!(engine.reload(bad).await, Err(MeshError::StartFailed));
    let after = engine.fresh_snapshot().await.unwrap();
    assert_eq!(after.generation, initial.generation + 2);
    assert_eq!(after.local_ipv4, initial.local_ipv4);
    engine.network_changed().await.unwrap();
    assert_eq!(updates.borrow().generation, after.generation + 1);
    engine.logout().await.unwrap();
    assert_eq!(updates.borrow().state, MeshState::Stopped);
    assert_eq!(engine.snapshot().await, Err(MeshError::Unavailable));
    assert!(TcpListener::bind((Ipv4Addr::LOCALHOST, port)).is_ok());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn u_m03_toctou_third_party_port_occupation_rolls_back_cleanly() {
    use std::net::{Ipv4Addr, TcpListener};
    let port_a = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let port_b = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let third_party_holder: Arc<Mutex<Option<TcpListener>>> = Arc::new(Mutex::new(None));
    let holder_for_hook = third_party_holder.clone();
    let engine = MeshEngine::with_backend(Native::with_after_precheck(move |port| {
        if port == port_b {
            // Simulate a third-party process occupying `port_b` strictly AFTER
            // `ports_available()` precheck passed and BEFORE EasyTier binds it.
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port_b)).unwrap();
            *holder_for_hook.lock().unwrap() = Some(listener);
        }
    }));

    let mut good = cfg(port_a);
    good.no_tun = true;
    engine.start(good.clone()).await.unwrap();
    let initial = engine.fresh_snapshot().await.unwrap();

    let mut toctou = good.clone();
    toctou.listen_port = port_b;
    let started = Instant::now();
    assert_eq!(engine.reload(toctou).await, Err(MeshError::StartFailed));
    // Must never hang waiting for the 10-second stop deadline on a third-party port.
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "TOCTOU rollback took {:?}",
        started.elapsed()
    );
    assert!(third_party_holder.lock().unwrap().is_some());

    // Rollback to `port_a` must be live and Ready while `port_b` stays occupied by third party.
    let restored = engine.fresh_snapshot().await.unwrap();
    assert_eq!(restored.state, MeshState::Ready);
    assert_eq!(restored.generation, initial.generation + 2);
    assert_eq!(restored.local_ipv4, initial.local_ipv4);

    engine.logout().await.unwrap();
    assert_eq!(engine.subscribe().borrow().state, MeshState::Stopped);
    assert!(TcpListener::bind((Ipv4Addr::LOCALHOST, port_a)).is_ok());
    // Third party still owns `port_b` until dropped.
    assert!(TcpListener::bind((Ipv4Addr::LOCALHOST, port_b)).is_err());
    drop(third_party_holder);
}

#[derive(Default)]
struct Fake {
    calls: Vec<u16>,
    live: bool,
    stall_stop: bool,
    stall_stop_once: bool,
    stop_delay: Duration,
    stall_start: bool,
    stall_start_port: Option<u16>,
    delay: Duration,
    peers: usize,
    fail: bool,
    network: Vec<PhysicalAddr>,
    probes: AtomicUsize,
    stop_calls: Arc<AtomicUsize>,
    start_entered: Option<Arc<tokio::sync::Notify>>,
    last_stun: Option<(Vec<String>, Vec<String>, Vec<String>)>,
}

impl Fake {
    fn snapshot(&self) -> MeshSnapshot {
        MeshSnapshot {
            state: MeshState::Ready,
            local_peer_id: Some(1),
            remote_peer_count: self.peers,
            ..Default::default()
        }
    }
}

impl Backend for Fake {
    async fn start(&mut self, cfg: Prepared) -> Result<MeshSnapshot> {
        assert!(!self.live, "overlapping generations");
        self.live = true;
        self.calls.push(cfg.port);
        self.last_stun = Some((
            cfg.loader.get_stun_servers().unwrap_or_default(),
            cfg.loader.get_tcp_stun_servers().unwrap_or_default(),
            cfg.loader.get_stun_servers_v6().unwrap_or_default(),
        ));
        if self.stall_start || self.stall_start_port == Some(cfg.port) {
            if let Some(notify) = &self.start_entered {
                notify.notify_waiters();
            }
            sleep(Duration::from_secs(60)).await;
        }
        if cfg.port == 9000 {
            return Err(MeshError::StartFailed);
        }
        Ok(self.snapshot())
    }
    async fn stop(&mut self) -> Result<()> {
        let n = self.stop_calls.fetch_add(1, Ordering::SeqCst);
        if self.stall_stop || (self.stall_stop_once && n == 0) {
            sleep(Duration::from_secs(60)).await;
        }
        if !self.stop_delay.is_zero() {
            sleep(self.stop_delay).await;
        }
        self.calls.push(0);
        self.live = false;
        Ok(())
    }
    async fn sample(&self) -> Result<MeshSnapshot> {
        self.probes.fetch_add(1, Ordering::SeqCst);
        if !self.delay.is_zero() {
            sleep(self.delay).await;
        }
        if self.fail {
            Err(MeshError::Unavailable)
        } else {
            Ok(self.snapshot())
        }
    }
    fn network(&self) -> Result<Vec<PhysicalAddr>> {
        Ok(self.network.clone())
    }
}

fn cfg(port: u16) -> MeshDesiredConfig {
    let mut input =
        MeshDesiredConfig::new("moondrop-unit", "synthetic", Some("10.77.0.2/24".into()));
    input.listen_port = port;
    input
}
async fn setup() -> (Actor<Fake>, watch::Sender<u64>) {
    let (tx, rx) = watch::channel(0);
    let mut actor = Actor::new(
        Fake::default(),
        watch::channel(MeshSnapshot::default()).0,
        rx,
    );
    actor.apply(0, cfg(8000), false).await.unwrap();
    (actor, tx)
}

#[tokio::test(start_paused = true)]
async fn u_m03_timeout_and_cache_edges() {
    let (mut a, _tx) = setup().await;
    advance(Duration::from_millis(2999)).await;
    a.sample(false).await.unwrap();
    assert_eq!(a.backend.probes.load(Ordering::SeqCst), 0);
    advance(Duration::from_millis(1)).await;
    a.sample(false).await.unwrap();
    assert_eq!(a.backend.probes.load(Ordering::SeqCst), 1);
    a.backend.delay = Duration::from_secs(8);
    let now = Instant::now();
    assert_eq!(a.sample(true).await, Err(MeshError::Timeout));
    assert_eq!(now.elapsed(), PROBE);
    assert_eq!(a.publish.borrow().state, MeshState::Unknown);
    a.backend.delay = Duration::ZERO;
    advance(Duration::from_millis(1999)).await;
    assert_eq!(a.sample(false).await, Err(MeshError::Timeout));
    assert_eq!(a.backend.probes.load(Ordering::SeqCst), 2);
    advance(Duration::from_millis(1)).await;
    a.sample(false).await.unwrap();
    assert_eq!(a.backend.probes.load(Ordering::SeqCst), 3);
}

#[tokio::test(start_paused = true)]
async fn u_m03_trusted_zero_debounce_and_physical_change() {
    let (mut a, _tx) = setup().await;
    advance(Duration::from_secs(17)).await;
    for _ in 0..3 {
        a.monitor().await.unwrap();
    }
    assert_eq!(a.zeros, 0);
    advance(Duration::from_secs(1)).await;
    a.monitor().await.unwrap();
    assert_eq!(a.zeros, 1);
    a.backend.fail = true;
    assert_eq!(a.monitor().await, Err(MeshError::Unavailable));
    assert_eq!(a.zeros, 0);
    a.backend.fail = false;
    a.monitor().await.unwrap();
    assert!(a.retry.is_none());
    advance(PERIOD).await;
    a.monitor().await.unwrap();
    assert_eq!(a.retry, Some(Instant::now() + BACKOFF));
    a.backend.peers = 1;
    advance(PERIOD).await;
    a.monitor().await.unwrap();
    assert!(a.retry.is_none());
    assert_eq!(a.backend.calls, [8000]);
    a.backend.network.push(PhysicalAddr {
        luid: 1,
        addr: "192.0.2.7".parse().unwrap(),
    });
    a.monitor().await.unwrap();
    a.monitor().await.unwrap();
    assert_eq!(a.backend.calls, [8000, 0, 8000]);
    assert_eq!(a.publish.borrow().generation, 2);
}

#[tokio::test(start_paused = true)]
async fn u_m03_ipv6_temporary_rotation_does_not_restart_mesh() {
    let (mut a, _tx) = setup().await;
    a.backend.peers = 1;
    a.backend.network = vec![
        PhysicalAddr {
            luid: 42,
            addr: "192.168.5.9".parse().unwrap(),
        },
        PhysicalAddr {
            luid: 42,
            addr: "240e:476:1e08:c7::1111".parse().unwrap(),
        },
    ];
    a.monitor().await.unwrap();
    assert_eq!(a.backend.calls, [8000, 0, 8000]);
    let gen_after_initial = a.publish.borrow().generation;

    // Rotating RFC 4941 temporary IPv6 suffixes on the same /64 and adapter must NOT restart.
    a.backend.network = vec![
        PhysicalAddr {
            luid: 42,
            addr: "192.168.5.9".parse().unwrap(),
        },
        PhysicalAddr {
            luid: 42,
            addr: "240e:476:1e08:c7::2222".parse().unwrap(),
        },
        PhysicalAddr {
            luid: 42,
            addr: "240e:476:1e08:c7:abcd:ef01:2345:6789".parse().unwrap(),
        },
    ];
    a.monitor().await.unwrap();
    assert_eq!(a.backend.calls, [8000, 0, 8000]);
    assert_eq!(a.publish.borrow().generation, gen_after_initial);

    // Changing the /64 prefix MUST trigger restart.
    a.backend.network[1].addr = "240e:476:1e08:c8::2222".parse().unwrap();
    a.backend.network.truncate(2);
    a.monitor().await.unwrap();
    assert_eq!(a.backend.calls, [8000, 0, 8000, 0, 8000]);
    assert_eq!(a.publish.borrow().generation, gen_after_initial + 1);

    // Switching to another physical adapter (different LUID) even on same prefix MUST restart.
    a.backend.network[1].luid = 99;
    a.monitor().await.unwrap();
    assert_eq!(a.backend.calls, [8000, 0, 8000, 0, 8000, 0, 8000]);
    assert_eq!(a.publish.borrow().generation, gen_after_initial + 2);
}

#[tokio::test(start_paused = true)]
async fn u_m03_stun_endpoint_change_triggers_hot_reload() {
    let (mut a, _tx) = setup().await;
    assert_eq!(a.backend.calls, [8000]);
    let mut updated = cfg(8000);
    updated.stun_udp = vec!["custom-udp.example.com:3478".into()];
    updated.stun_tcp = vec!["custom-tcp.example.com:3478".into()];
    updated.stun_ipv6 = vec!["[2001:db8::44]:3478".into()];
    a.apply(0, updated.clone(), false).await.unwrap();
    assert_eq!(a.backend.calls, [8000, 0, 8000]);
    assert_eq!(
        a.backend.last_stun.as_ref().unwrap(),
        &(
            vec!["custom-udp.example.com:3478".to_owned()],
            vec!["custom-tcp.example.com:3478".to_owned()],
            vec!["[2001:db8::44]:3478".to_owned()],
        )
    );
    // Applying the identical STUN configuration again is a no-op.
    a.apply(0, updated, false).await.unwrap();
    assert_eq!(a.backend.calls, [8000, 0, 8000]);
}

#[tokio::test(start_paused = true)]
async fn u_m03_same_config_invalid_config_and_rollback_once() {
    let (mut a, _tx) = setup().await;
    a.apply(0, cfg(8000), false).await.unwrap();
    assert_eq!(
        a.apply(0, cfg(0), false).await,
        Err(MeshError::InvalidConfig)
    );
    assert_eq!(a.backend.calls, [8000]);
    a.apply(0, cfg(8100), false).await.unwrap();
    assert_eq!(a.backend.calls, [8000, 0, 8100]);
    assert_eq!(
        a.apply(0, cfg(9000), false).await,
        Err(MeshError::StartFailed)
    );
    assert_eq!(a.backend.calls, [8000, 0, 8100, 0, 9000, 0, 8100]);
    assert_eq!(a.active.as_ref().unwrap().listen_port, 8100);
    assert_eq!(a.publish.borrow().generation, 4);
    let mut missing = cfg(8100);
    missing.assigned_ipv4 = None;
    a.apply(0, missing, false).await.unwrap();
    assert_eq!(a.publish.borrow().state, MeshState::WaitingConfig);
    assert!(a.active.is_none() && !a.backend.live);
}

#[tokio::test(start_paused = true)]
async fn u_m03_logout_during_reload_never_restores_old_secret() {
    let (mut a, tx) = setup().await;
    a.backend.stall_start = true;
    let (result, ()) = tokio::join!(a.apply(0, cfg(9000), false), async {
        sleep(Duration::from_millis(20)).await;
        tx.send_replace(1);
    });
    assert_eq!(result, Err(MeshError::Revoked));
    assert_eq!(a.backend.calls, [8000, 0, 9000, 0]);
    assert_eq!(a.apply(0, cfg(8000), false).await, Err(MeshError::Revoked));
    assert!(a.active.is_none() && !a.backend.live && a.cache.is_none());
    assert_eq!(a.publish.borrow().state, MeshState::Stopped);
}

#[tokio::test(start_paused = true)]
async fn u_m03_stop_timeout_blocks_new_generation() {
    let (mut a, _tx) = setup().await;
    a.backend.stall_stop = true;
    let begin = Instant::now();
    assert_eq!(
        a.apply(0, cfg(8100), false).await,
        Err(MeshError::StopFailed)
    );
    assert_eq!(begin.elapsed(), STOP);
    assert_eq!(a.publish.borrow().state, MeshState::Faulted);
    assert_eq!(
        a.apply(0, cfg(8200), false).await,
        Err(MeshError::StopFailed)
    );
    assert_eq!(a.backend.calls, [8000]);
}

#[tokio::test(start_paused = true)]
async fn u_m03_public_stop_concurrent_stall_shares_single_deadline_and_preserves_faulted() {
    let stop_calls = Arc::new(AtomicUsize::new(0));
    let start_entered = Arc::new(tokio::sync::Notify::new());
    let fake = Fake {
        stall_start_port: Some(8100),
        // Only the 1st stop stalls: if a 2nd stop were erroneously invoked, it would
        // succeed and overwrite MeshState::Faulted with MeshState::Stopped!
        stall_stop_once: true,
        stop_calls: stop_calls.clone(),
        start_entered: Some(start_entered.clone()),
        ..Default::default()
    };
    let engine = MeshEngine::with_backend(fake);
    let updates = engine.subscribe();

    // Launch stalled start on 8100; wait until Actor is inside `backend.start(8100)`.
    let start_handle = tokio::spawn({
        let engine = engine.clone();
        async move { engine.start(cfg(8100)).await }
    });
    start_entered.notified().await;

    // Trigger two concurrent public `MeshEngine::stop()` calls during the in-flight start.
    let begin = Instant::now();
    let (stop1, stop2, start_res) = tokio::join!(engine.stop(), engine.stop(), start_handle);
    assert_eq!(begin.elapsed(), STOP);
    assert_eq!(stop1, Err(MeshError::StopFailed));
    assert_eq!(stop2, Err(MeshError::StopFailed));
    assert_eq!(start_res.unwrap(), Err(MeshError::StopFailed));
    assert_eq!(stop_calls.load(Ordering::SeqCst), 1);
    assert_eq!(updates.borrow().state, MeshState::Faulted);

    // Another subsequent stop must also never re-run cleanup or clear Faulted.
    let extra = Instant::now();
    assert_eq!(engine.stop().await, Err(MeshError::StopFailed));
    assert_eq!(extra.elapsed(), Duration::ZERO);
    assert_eq!(stop_calls.load(Ordering::SeqCst), 1);
    assert_eq!(updates.borrow().state, MeshState::Faulted);
}

#[tokio::test(start_paused = true)]
async fn u_m03_public_stop_concurrent_ready_deduplicates_cleanup() {
    let stop_calls = Arc::new(AtomicUsize::new(0));
    let fake = Fake {
        stop_delay: Duration::from_millis(500),
        stop_calls: stop_calls.clone(),
        ..Default::default()
    };
    let engine = MeshEngine::with_backend(fake);
    let updates = engine.subscribe();
    engine.start(cfg(8000)).await.unwrap();
    assert_eq!(updates.borrow().state, MeshState::Ready);

    let begin = Instant::now();
    let (r1, r2, r3) = tokio::join!(engine.stop(), engine.stop(), engine.stop());
    assert_eq!((r1, r2, r3), (Ok(()), Ok(()), Ok(())));
    assert_eq!(begin.elapsed(), Duration::from_millis(500));
    assert_eq!(stop_calls.load(Ordering::SeqCst), 1);
    assert_eq!(updates.borrow().state, MeshState::Stopped);
}
