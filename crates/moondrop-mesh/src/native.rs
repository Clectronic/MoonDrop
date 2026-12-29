use crate::{
    adapter::{self, PhysicalAddr},
    config::Prepared,
    telemetry, MeshError, MeshSnapshot,
};
use easytier::{
    common::config::ConfigFileControl,
    instance::factory::{self, NativeCoreInstance, NativeInstanceManager},
};
use std::{
    collections::BTreeSet,
    net::{Ipv4Addr, Ipv6Addr, TcpListener, UdpSocket},
    sync::{Arc, Mutex, Weak},
    time::Duration,
};
use tokio::{
    sync::broadcast,
    time::{sleep, Instant},
};
use url::{Host, Url};
use uuid::Uuid;

struct Running {
    id: Uuid,
    ip: Ipv4Addr,
    prefix: u8,
    headless: bool,
    port: u16,
    acquired_listeners: Mutex<BTreeSet<String>>,
    instance: Weak<NativeCoreInstance>,
}

impl Running {
    fn record_listeners<'a>(&self, uris: impl IntoIterator<Item = &'a str>) {
        let mut acquired = self.acquired_listeners.lock().unwrap();
        for uri in uris {
            let trimmed = uri.trim_end_matches('/');
            if !trimmed.starts_with("ring://") && !trimmed.is_empty() {
                acquired.insert(trimmed.to_owned());
            }
        }
    }

    fn snapshot_acquired(&self) -> BTreeSet<String> {
        if let Some(inst) = self.instance.upgrade() {
            let live: Vec<String> = inst
                .running_listeners()
                .into_iter()
                .map(|u| u.to_string())
                .collect();
            self.record_listeners(live.iter().map(String::as_str));
        }
        self.acquired_listeners.lock().unwrap().clone()
    }
}

pub(super) struct Native {
    manager: NativeInstanceManager,
    running: Option<Running>,
    #[cfg(test)]
    after_precheck: Option<Box<dyn Fn(u16) + Send + Sync>>,
}

impl Native {
    pub fn new() -> Self {
        Self {
            manager: crate::instance_manager(),
            running: None,
            #[cfg(test)]
            after_precheck: None,
        }
    }

    #[cfg(test)]
    pub fn with_after_precheck(hook: impl Fn(u16) + Send + Sync + 'static) -> Self {
        let mut native = Self::new();
        native.after_precheck = Some(Box::new(hook));
        native
    }

    pub fn subscribe(&self) -> Result<broadcast::Receiver<Vec<u8>>, MeshError> {
        let active = self
            .running
            .as_ref()
            .filter(|r| r.headless)
            .ok_or(MeshError::Unavailable)?;
        let instance = self
            .manager
            .instance(active.id)
            .ok_or(MeshError::Unavailable)?;
        factory::headless_packets(&instance).ok_or(MeshError::Unavailable)
    }

    pub async fn send(&self, packet: &[u8]) -> Result<(), MeshError> {
        let active = self
            .running
            .as_ref()
            .filter(|r| r.headless)
            .ok_or(MeshError::Unavailable)?;
        let instance = self
            .manager
            .instance(active.id)
            .ok_or(MeshError::Unavailable)?;
        factory::send_headless_packet(&instance, packet)
            .await
            .map_err(|_| MeshError::Unavailable)
    }
}

fn ports_available(headless: bool, port: u16) -> bool {
    if headless {
        return TcpListener::bind((Ipv4Addr::LOCALHOST, port)).is_ok();
    }
    TcpListener::bind((Ipv4Addr::UNSPECIFIED, port)).is_ok()
        && TcpListener::bind((Ipv6Addr::UNSPECIFIED, port)).is_ok()
        && UdpSocket::bind((Ipv4Addr::UNSPECIFIED, port)).is_ok()
        && UdpSocket::bind((Ipv6Addr::UNSPECIFIED, port)).is_ok()
}

fn listener_available(uri: &str) -> bool {
    let Ok(url) = Url::parse(uri) else {
        return true;
    };
    let Some(port) = url.port() else {
        return true;
    };
    match (url.scheme(), url.host()) {
        ("tcp", Some(Host::Ipv4(ip))) => TcpListener::bind((ip, port)).is_ok(),
        ("tcp", Some(Host::Ipv6(ip))) => TcpListener::bind((ip, port)).is_ok(),
        ("udp", Some(Host::Ipv4(ip))) => UdpSocket::bind((ip, port)).is_ok(),
        ("udp", Some(Host::Ipv6(ip))) => UdpSocket::bind((ip, port)).is_ok(),
        _ => true,
    }
}

fn released(node: &Running, acquired_listeners: &BTreeSet<String>) -> Result<bool, MeshError> {
    // Confirm the stopped instance and its dedicated runtime executor have fully
    // dropped so none of our generation's sockets or tasks can linger.
    if node.instance.strong_count() > 0 {
        return Ok(false);
    }
    if !node.headless && adapter::inspect(node.ip)?.present {
        return Ok(false);
    }
    // Only require release of listeners actually acquired by this generation; a
    // third-party occupation discovered in a TOCTOU race after precheck must
    // never block rollback to the previous working configuration.
    Ok(acquired_listeners.iter().all(|uri| listener_available(uri)))
}

impl crate::engine::Backend for Native {
    async fn start(&mut self, config: Prepared) -> Result<MeshSnapshot, MeshError> {
        let Prepared {
            loader,
            ip,
            prefix,
            headless,
            port,
        } = config;
        if self.running.is_some() {
            return Err(MeshError::StopFailed);
        }
        if !headless {
            let deadline = Instant::now() + Duration::from_secs(25);
            while adapter::inspect(ip)?.physical.is_empty() && Instant::now() < deadline {
                sleep(Duration::from_millis(250)).await;
            }
        }
        // A port already occupied by someone else must not be treated as our
        // pending cleanup, which would unnecessarily block rollback.
        if !ports_available(headless, port) {
            return Err(MeshError::StartFailed);
        }
        #[cfg(test)]
        if let Some(hook) = self.after_precheck.as_ref() {
            hook(port);
        }
        let id = self
            .manager
            .run_network_instance(loader, ConfigFileControl::STATIC_CONFIG)
            .map_err(|_| MeshError::StartFailed)?;
        let instance = self
            .manager
            .instance(id)
            .map(|inst| Arc::downgrade(&inst))
            .unwrap_or_default();
        self.running = Some(Running {
            id,
            ip,
            prefix,
            headless,
            port,
            acquired_listeners: Mutex::new(BTreeSet::new()),
            instance,
        });
        loop {
            match self.sample().await {
                Err(MeshError::Unavailable) => sleep(Duration::from_millis(10)).await,
                result => return result,
            }
        }
    }

    fn network(&self) -> Result<Vec<PhysicalAddr>, MeshError> {
        if let Some(node) = self.running.as_ref().filter(|n| !n.headless) {
            return Ok(adapter::inspect(node.ip)?.physical);
        }
        Ok(Vec::new())
    }

    async fn sample(&self) -> Result<MeshSnapshot, MeshError> {
        let r = self.running.as_ref().ok_or(MeshError::Unavailable)?;
        let info = self
            .manager
            .network_info(r.id)
            .await
            .ok_or(MeshError::Unavailable)?;
        if let Some(node) = &info.my_node_info {
            r.record_listeners(node.listeners.iter().map(|u| u.url.as_str()));
        }
        let snap = telemetry::snapshot(&info, r.ip, r.prefix)?;
        let listeners = &info
            .my_node_info
            .as_ref()
            .ok_or(MeshError::Unavailable)?
            .listeners;
        let listening = |uri: &str| listeners.iter().any(|u| u.url.trim_end_matches('/') == uri);
        if r.headless {
            if !listening(&format!("tcp://127.0.0.1:{}", r.port)) {
                return Err(MeshError::Unavailable);
            }
        } else if !adapter::inspect(r.ip)?.assigned
            || !["udp://0.0.0.0", "tcp://0.0.0.0", "udp://[::]", "tcp://[::]"]
                .iter()
                .all(|host| listening(&format!("{host}:{}", r.port)))
        {
            return Err(MeshError::Unavailable);
        }
        Ok(snap)
    }

    async fn stop(&mut self) -> Result<(), MeshError> {
        if let Some(node) = self.running.as_ref() {
            let acquired_listeners = node.snapshot_acquired();
            let remaining = self
                .manager
                .delete_network_instances([node.id])
                .await
                .map_err(|_| MeshError::StopFailed)?;
            if !remaining.is_empty() {
                return Err(MeshError::StopFailed);
            }
            self.manager.wait().await;
            while !released(node, &acquired_listeners)? {
                sleep(Duration::from_millis(20)).await;
            }
            self.running = None;
        }
        Ok(())
    }

    fn subscribe(&self) -> Result<broadcast::Receiver<Vec<u8>>, MeshError> {
        Native::subscribe(self)
    }

    async fn send(&self, packet: &[u8]) -> Result<(), MeshError> {
        Native::send(self, packet).await
    }
}
