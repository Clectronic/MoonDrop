use crate::{
    adapter::{normalize_physical_endpoints, PhysicalAddr},
    config::Prepared,
    native::Native,
    MeshDesiredConfig, MeshError, MeshSnapshot, MeshState,
};
use std::{future::Future, time::Duration};
use tokio::{
    sync::{broadcast, mpsc, oneshot, watch},
    time::{interval_at, timeout, Instant, MissedTickBehavior},
};

const PROBE: Duration = Duration::from_millis(1500);
const PERIOD: Duration = Duration::from_secs(3);
const FAILURE_TTL: Duration = Duration::from_secs(2);
const GRACE: Duration = Duration::from_secs(18);
const BACKOFF: Duration = Duration::from_secs(5);
const STOP: Duration = Duration::from_secs(10);
type Result<T> = std::result::Result<T, MeshError>;
type Reply<T> = oneshot::Sender<Result<T>>;

pub(super) trait Backend: Send + 'static {
    fn start(&mut self, config: Prepared) -> impl Future<Output = Result<MeshSnapshot>> + Send;
    fn sample(&self) -> impl Future<Output = Result<MeshSnapshot>> + Send;
    fn stop(&mut self) -> impl Future<Output = Result<()>> + Send;
    fn network(&self) -> Result<Vec<PhysicalAddr>>;
    fn subscribe(&self) -> Result<broadcast::Receiver<Vec<u8>>> {
        Err(MeshError::Unavailable)
    }
    fn send(&self, _packet: &[u8]) -> impl Future<Output = Result<()>> + Send {
        async { Err(MeshError::Unavailable) }
    }
}

enum Command {
    Apply(u64, MeshDesiredConfig, Reply<()>),
    NetworkChanged(Reply<()>),
    Stop(u64, Reply<()>),
    Sample(bool, Reply<MeshSnapshot>),
    Subscribe(Reply<broadcast::Receiver<Vec<u8>>>),
    Packet(u64, Vec<u8>, Reply<()>),
}

/// Cloneable handle to a single serialized Tokio owner. Create inside a runtime.
#[derive(Clone)]
pub struct MeshEngine {
    tx: mpsc::Sender<Command>,
    updates: watch::Receiver<MeshSnapshot>,
    revoke: watch::Sender<u64>,
}

impl MeshEngine {
    pub fn new() -> Self {
        Self::with_backend(Native::new())
    }

    fn with_backend<B: Backend>(backend: B) -> Self {
        let (tx, rx) = mpsc::channel(32);
        let (publish, updates) = watch::channel(MeshSnapshot::default());
        let (revoke, epoch) = watch::channel(0);
        let actor = Actor::new(backend, publish, epoch);
        tokio::spawn(actor.run(rx));
        Self {
            tx,
            updates,
            revoke,
        }
    }

    pub fn subscribe(&self) -> watch::Receiver<MeshSnapshot> {
        self.updates.clone()
    }

    async fn request<T>(&self, command: impl FnOnce(Reply<T>) -> Command) -> Result<T> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(command(tx))
            .await
            .map_err(|_| MeshError::Closed)?;
        rx.await.map_err(|_| MeshError::Closed)?
    }

    pub async fn start(&self, config: MeshDesiredConfig) -> Result<()> {
        self.reload(config).await
    }

    pub async fn reload(&self, config: MeshDesiredConfig) -> Result<()> {
        let epoch = *self.revoke.borrow();
        self.request(|tx| Command::Apply(epoch, config, tx)).await
    }

    /// The caller can signal a physical adapter change between watchdog ticks.
    pub async fn network_changed(&self) -> Result<()> {
        self.request(Command::NetworkChanged).await
    }

    pub async fn stop(&self) -> Result<()> {
        // Invalidate queued changes and any in-flight rollback before awaiting the actor.
        let mut stop_epoch = 0;
        self.revoke.send_modify(|epoch| {
            *epoch = epoch.wrapping_add(1);
            stop_epoch = *epoch;
        });
        self.request(|tx| Command::Stop(stop_epoch, tx)).await
    }

    pub async fn logout(&self) -> Result<()> {
        self.stop().await
    }
    pub async fn snapshot(&self) -> Result<MeshSnapshot> {
        self.request(|tx| Command::Sample(false, tx)).await
    }
    pub async fn fresh_snapshot(&self) -> Result<MeshSnapshot> {
        self.request(|tx| Command::Sample(true, tx)).await
    }

    /// The no-TUN IP boundary. Only available with numeric loopback listeners.
    pub async fn headless_packets(&self) -> Result<broadcast::Receiver<Vec<u8>>> {
        self.request(Command::Subscribe).await
    }
    pub async fn send_headless_packet(&self, packet: &[u8]) -> Result<()> {
        let generation = self.updates.borrow().generation;
        self.request(|tx| Command::Packet(generation, packet.to_vec(), tx))
            .await
    }
}

impl Default for MeshEngine {
    fn default() -> Self {
        Self::new()
    }
}

struct Actor<B> {
    backend: B,
    publish: watch::Sender<MeshSnapshot>,
    epoch: watch::Receiver<u64>,
    authorized: u64,
    generation: u64,
    active: Option<MeshDesiredConfig>,
    cache: Option<(Instant, Result<MeshSnapshot>)>,
    boot: Instant,
    zeros: u8,
    retry: Option<Instant>,
    physical: Vec<PhysicalAddr>,
    dirty_backend: bool,
    blocked: bool,
}

impl<B: Backend> Actor<B> {
    fn new(backend: B, publish: watch::Sender<MeshSnapshot>, epoch: watch::Receiver<u64>) -> Self {
        Self {
            backend,
            publish,
            epoch,
            authorized: 0,
            generation: 0,
            active: None,
            cache: None,
            boot: Instant::now(),
            zeros: 0,
            retry: None,
            physical: Vec::new(),
            dirty_backend: false,
            blocked: false,
        }
    }
    fn state(&self, state: MeshState) {
        self.publish.send_replace(MeshSnapshot {
            generation: self.generation,
            state,
            ..Default::default()
        });
    }
    fn valid(&self) -> bool {
        self.authorized == *self.epoch.borrow()
    }

    async fn shutdown(&mut self) -> Result<()> {
        // Once a stop has failed to release resources, preserve Faulted and
        // share the same StopFailed outcome without running another 10s stop.
        if self.blocked {
            return Err(MeshError::StopFailed);
        }
        self.active = None;
        self.retry = None;
        self.cache = None;
        self.zeros = 0;
        if !self.dirty_backend {
            self.state(MeshState::Stopped);
            return Ok(());
        }
        self.state(MeshState::Stopping);
        self.blocked = true;
        if !matches!(timeout(STOP, self.backend.stop()).await, Ok(Ok(()))) {
            self.state(MeshState::Faulted);
            return Err(MeshError::StopFailed);
        }
        self.dirty_backend = false;
        self.blocked = false;
        self.state(MeshState::Stopped);
        Ok(())
    }

    async fn handle_stop(&mut self, stop_epoch: u64) -> Result<()> {
        if self.blocked {
            return Err(MeshError::StopFailed);
        }
        // If a newer Apply with epoch >= stop_epoch has already replaced the
        // pre-stop generation, do not tear down that newer generation.
        if self.active.is_some() && self.authorized >= stop_epoch {
            return Ok(());
        }
        self.shutdown().await
    }

    fn record(&mut self, result: Result<MeshSnapshot>) -> Result<MeshSnapshot> {
        let result = result.map(|mut snap| {
            snap.generation = self.generation;
            snap
        });
        if let Ok(snap) = &result {
            if snap.remote_peer_count > 0 || snap.local_peer_id.is_none() {
                self.zeros = 0;
                self.retry = None;
            }
            self.publish.send_replace(snap.clone());
        } else {
            self.state(MeshState::Unknown);
            self.zeros = 0;
            self.retry = None;
        }
        self.cache = Some((Instant::now(), result.clone()));
        result
    }

    async fn launch(&mut self, config: MeshDesiredConfig, prepared: Prepared) -> Result<()> {
        if self.blocked {
            return Err(MeshError::StopFailed);
        }
        if self.authorized != *self.epoch.borrow_and_update() {
            return Err(MeshError::Revoked);
        }
        self.generation += 1;
        self.dirty_backend = true;
        self.state(MeshState::Starting);
        let limit = Duration::from_secs(if prepared.headless { 10 } else { 35 });
        let result = tokio::select! {
            biased;
            _ = self.epoch.changed() => Err(MeshError::Revoked),
            res = timeout(limit, self.backend.start(prepared)) => res.unwrap_or(Err(MeshError::Timeout)),
        };
        match result {
            Ok(sample) if self.valid() => {
                self.physical = self
                    .backend
                    .network()
                    .map(|raw| normalize_physical_endpoints(&raw))
                    .unwrap_or_default();
                self.active = Some(config);
                self.boot = Instant::now();
                self.record(Ok(sample))?;
                Ok(())
            }
            other => {
                self.shutdown().await?;
                let err = other.err().unwrap_or(MeshError::Revoked);
                if err != MeshError::Revoked && self.valid() {
                    self.state(MeshState::Faulted);
                }
                Err(err)
            }
        }
    }

    async fn apply(&mut self, epoch: u64, cfg: MeshDesiredConfig, force: bool) -> Result<()> {
        if epoch != *self.epoch.borrow() {
            return Err(MeshError::Revoked);
        }
        if self.blocked {
            return Err(MeshError::StopFailed);
        }
        if self.active.is_some() && !self.valid() {
            self.shutdown().await?;
        }
        self.authorized = epoch;
        if !force && self.active.as_ref() == Some(&cfg) {
            return Ok(());
        }
        if cfg.effective_execution_mode() == crate::MeshExecutionMode::AndroidUserspace {
            return Err(MeshError::InvalidConfig);
        }
        if cfg
            .assigned_ipv4
            .as_deref()
            .is_none_or(|s| s.trim().is_empty())
        {
            self.shutdown().await?;
            self.state(MeshState::WaitingConfig);
            return Ok(());
        }
        let prepared = cfg.prepare()?;
        let old = self.active.take();
        if old.is_some() {
            self.shutdown().await?;
        }
        if let Err(error) = self.launch(cfg, prepared).await {
            if self.valid() && !self.blocked && !force {
                if let Some(previous) = old {
                    let restore = previous.prepare()?;
                    self.launch(previous, restore).await?;
                }
            }
            return Err(error);
        }
        Ok(())
    }

    async fn sample(&mut self, fresh: bool) -> Result<MeshSnapshot> {
        if self.active.is_none() || !self.valid() {
            return Err(MeshError::Unavailable);
        }
        if let Some((at, value)) = &self.cache {
            let ttl = if value.is_ok() { PERIOD } else { FAILURE_TTL };
            if !fresh && at.elapsed() < ttl {
                return value.clone();
            }
        }
        let result = timeout(PROBE, self.backend.sample())
            .await
            .unwrap_or(Err(MeshError::Timeout));
        if !self.valid() {
            return Err(MeshError::Revoked);
        }
        self.record(result)
    }

    async fn restart(&mut self) -> Result<()> {
        let Some(cfg) = self.active.clone() else {
            return Ok(());
        };
        self.apply(self.authorized, cfg, true).await
    }

    async fn monitor(&mut self) -> Result<()> {
        if self.active.is_none() || !self.valid() {
            return Ok(());
        }
        if self
            .backend
            .network()
            .is_ok_and(|raw| normalize_physical_endpoints(&raw) != self.physical)
        {
            return self.restart().await;
        }
        let snap = self.sample(true).await?;
        if snap.local_peer_id.is_none() || snap.remote_peer_count > 0 || self.boot.elapsed() < GRACE
        {
            self.zeros = 0;
            self.retry = None;
        } else {
            self.zeros = self.zeros.saturating_add(1);
            if self.zeros >= 2 && self.retry.is_none() {
                self.retry = Some(Instant::now() + BACKOFF);
            }
        }
        Ok(())
    }

    async fn run(mut self, mut rx: mpsc::Receiver<Command>) {
        let mut ticker = interval_at(Instant::now() + PERIOD, PERIOD);
        ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);
        loop {
            let retry = self.retry;
            tokio::select! {
                result = self.epoch.changed() => {
                    if result.is_err() {
                        let _ = self.shutdown().await;
                        break;
                    }
                    if self.active.is_some() && !self.valid() {
                        let _ = self.shutdown().await;
                    }
                }
                cmd = rx.recv() => match cmd {
                    Some(Command::Apply(epoch, cfg, tx)) => { let _ = tx.send(self.apply(epoch, cfg, false).await); }
                    Some(Command::NetworkChanged(tx)) => { let _ = tx.send(self.restart().await); }
                    Some(Command::Stop(stop_epoch, tx)) => { let _ = tx.send(self.handle_stop(stop_epoch).await); }
                    Some(Command::Sample(fresh, tx)) => { let _ = tx.send(self.sample(fresh).await); }
                    Some(Command::Subscribe(tx)) => {
                        let result = if self.valid() && self.active.is_some() {
                            self.backend.subscribe()
                        } else { Err(MeshError::Revoked) };
                        let _ = tx.send(result);
                    }
                    Some(Command::Packet(g, data, tx)) => {
                        let result = if g == self.generation && self.valid() && self.active.is_some() {
                            timeout(PROBE, self.backend.send(&data)).await.unwrap_or(Err(MeshError::Timeout))
                        } else { Err(MeshError::Revoked) };
                        let _ = tx.send(result);
                    }
                    None => { let _ = self.shutdown().await; break; }
                },
                _ = ticker.tick() => { let _ = self.monitor().await; }
                _ = tokio::time::sleep_until(retry.unwrap_or_else(Instant::now)), if retry.is_some() => {
                    self.retry = None;
                    let _ = self.restart().await;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;
