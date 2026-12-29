//! Controller-side transport. All logical traffic goes through the instance's
//! data plane. Only the opt-in native bridges create local application sockets.
use crate::{telemetry, MeshDesiredConfig, MeshError, MeshExecutionMode, MeshSnapshot};
use easytier::{common::config::ConfigFileControl, instance::factory::NativeInstanceManager};
use std::{
    any::Any,
    collections::HashSet,
    future::Future,
    io,
    net::{Ipv4Addr, SocketAddr},
    pin::Pin,
    sync::{Arc, Mutex, Weak},
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::{watch, RwLock},
    task::JoinHandle,
    time::{sleep, timeout, Instant},
};
use uuid::Uuid;

mod bridge;
pub use bridge::{BridgeEndpoint, SessionTcpBridge, SessionUdpBridge};

type Cleanup = JoinHandle<Result<(), MeshError>>;

struct Running {
    plane: UserspaceDataPlane,
    // Dropping the only receiver synchronously revokes all copies of the plane.
    lifetime: watch::Receiver<()>,
    cleanup: Cleanup,
}

/// A single owner serializes starts and stops. Hand out clones of the plane to callers.
#[derive(Default)]
pub struct UserspaceMeshEngine {
    generation: u64,
    running: Option<Running>,
    stopping: Option<Cleanup>,
}

impl UserspaceMeshEngine {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn data_plane(&self) -> Result<UserspaceDataPlane, MeshError> {
        self.running
            .as_ref()
            .map(|r| r.plane.clone())
            .ok_or(MeshError::Closed)
    }

    /// A successful start always gives the caller a fresh generation, even
    /// when the same addresses are reused after a physical network change.
    pub async fn start(
        &mut self,
        config: MeshDesiredConfig,
    ) -> Result<UserspaceDataPlane, MeshError> {
        if config.effective_execution_mode() == MeshExecutionMode::WindowsTun {
            return Err(MeshError::InvalidConfig);
        }
        let prepared = config.prepare()?;
        self.stop().await?;
        self.generation = self.generation.checked_add(1).ok_or(MeshError::Closed)?;
        let manager = Arc::new(crate::instance_manager());
        let id = manager
            .run_network_instance(prepared.loader, ConfigFileControl::STATIC_CONFIG)
            .map_err(|_| MeshError::StartFailed)?;
        let (cancel, lifetime) = watch::channel(());
        let bridges = Arc::new(RwLock::new(()));
        // Also runs if the owner or the start future is dropped. No handle
        // returned to the application owns the instance manager.
        let cleanup = tokio::spawn({
            let cancel = cancel.clone();
            let manager = manager.clone();
            let bridges = bridges.clone();
            async move {
                cancel.closed().await;
                let _drained = bridges.write().await;
                let remaining = manager
                    .delete_network_instances([id])
                    .await
                    .map_err(|_| MeshError::StopFailed)?;
                if !remaining.is_empty() {
                    return Err(MeshError::StopFailed);
                }
                manager.wait().await;
                Ok(())
            }
        });
        self.stopping = Some(cleanup);
        let ready = timeout(Duration::from_secs(10), async {
            let instance = manager.instance(id).ok_or(MeshError::StartFailed)?;
            while !instance.is_ready() {
                if instance.latest_error().is_some() {
                    return Err(MeshError::StartFailed);
                }
                sleep(Duration::from_millis(10)).await;
            }
            let session: Arc<dyn Any + Send + Sync> = manager
                .data_plane_session(&id)
                .ok_or(MeshError::StartFailed)?;
            let plane = UserspaceDataPlane {
                generation: self.generation,
                manager: Arc::downgrade(&manager),
                session: Arc::downgrade(&session),
                id,
                ip: prepared.ip,
                prefix: prepared.prefix,
                cancel,
                bridges,
                channels: Arc::default(),
            };
            plane.snapshot().await?;
            Ok(plane)
        })
        .await
        .unwrap_or(Err(MeshError::Timeout));
        match ready {
            Ok(plane) => {
                self.running = Some(Running {
                    plane: plane.clone(),
                    lifetime,
                    cleanup: self.stopping.take().ok_or(MeshError::StopFailed)?,
                });
                Ok(plane)
            }
            Err(error) => {
                drop(lifetime);
                self.stop().await?;
                Err(error)
            }
        }
    }

    pub async fn stop(&mut self) -> Result<(), MeshError> {
        if let Some(active) = self.running.take() {
            drop(active.lifetime);
            self.stopping = Some(active.cleanup);
        }
        if let Some(task) = &mut self.stopping {
            let result = timeout(Duration::from_secs(10), task)
                .await
                .map_err(|_| MeshError::StopFailed)?;
            self.stopping = None;
            result.map_err(|_| MeshError::StopFailed)??;
        }
        Ok(())
    }
}

/// An immutable capability for one instance and one engine generation.
#[derive(Clone)]
pub struct UserspaceDataPlane {
    generation: u64,
    manager: Weak<NativeInstanceManager>,
    // The facade exposes the session and I/O objects through return type
    // inference only. Keep the actual session as an opaque identity token.
    session: Weak<dyn Any + Send + Sync>,
    id: Uuid,
    ip: Ipv4Addr,
    prefix: u8,
    cancel: watch::Sender<()>,
    bridges: Arc<RwLock<()>>,
    channels: Arc<Mutex<HashSet<u32>>>,
}

fn revoked() -> io::Error {
    io::ErrorKind::ConnectionAborted.into()
}

fn ensure_live(cancel: &watch::Sender<()>) -> io::Result<()> {
    if cancel.is_closed() {
        Err(revoked())
    } else {
        Ok(())
    }
}

impl UserspaceDataPlane {
    pub fn generation(&self) -> u64 {
        self.generation
    }

    fn manager(&self) -> Result<Arc<NativeInstanceManager>, MeshError> {
        let manager = self.manager.upgrade().ok_or(MeshError::Revoked)?;
        let session: Arc<dyn Any + Send + Sync> = manager
            .data_plane_session(&self.id)
            .ok_or(MeshError::Revoked)?;
        if self.cancel.is_closed() || !Weak::ptr_eq(&self.session, &Arc::downgrade(&session)) {
            return Err(MeshError::Revoked);
        }
        Ok(manager)
    }

    pub async fn snapshot(&self) -> Result<MeshSnapshot, MeshError> {
        let manager = self.manager()?;
        let info = tokio::select! {
            biased;
            _ = self.cancel.closed() => return Err(MeshError::Revoked),
            info = manager.network_info(self.id) => info.ok_or(MeshError::Unavailable)?,
        };
        let mut snapshot = telemetry::snapshot(&info, self.ip, self.prefix)?;
        snapshot.generation = self.generation;
        Ok(snapshot)
    }

    /// Resolves on stop, replacement or owner drop. Safe to await after revocation.
    pub async fn closed(&self) {
        self.cancel.closed().await;
    }

    async fn open<T, E>(
        &self,
        limit: Duration,
        operation: impl Future<Output = Result<T, E>>,
    ) -> io::Result<T> {
        let started = Instant::now();
        if limit.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        tokio::select! {
            biased;
            _ = self.cancel.closed() => Err(revoked()),
            result = timeout(limit, operation) => {
                ensure_live(&self.cancel)?;
                match result {
                    Ok(Ok(value)) => Ok(value),
                    Ok(Err(_)) if started.elapsed() < limit => Err(io::ErrorKind::NotConnected.into()),
                    _ => Err(io::ErrorKind::TimedOut.into()),
                }
            }
        }
    }

    pub async fn connect_tcp(
        &self,
        dst: SocketAddr,
        timeout: Duration,
    ) -> io::Result<UserspaceTcpStream> {
        let manager = self.manager().map_err(|_| revoked())?;
        check_destination(self.ip, dst)?;
        let stream = self
            .open(
                timeout,
                manager.data_plane_tcp_connect(&self.id, dst, timeout),
            )
            .await?;
        Ok(UserspaceTcpStream {
            generation: self.generation,
            local: stream.local_addr(),
            inner: Box::new(stream),
            cancel: self.cancel.clone(),
            read_closed: closed(self.cancel.clone()),
            write_closed: closed(self.cancel.clone()),
        })
    }

    pub async fn bind_udp(
        &self,
        local_port: u16,
        timeout: Duration,
    ) -> io::Result<UserspaceUdpSocket> {
        let manager = self.manager().map_err(|_| revoked())?;
        let socket = Arc::new(
            self.open(
                timeout,
                manager.data_plane_udp_bind(&self.id, local_port, timeout),
            )
            .await?,
        );
        let sender = socket.clone();
        Ok(UserspaceUdpSocket {
            generation: self.generation,
            local: socket.local_addr(),
            cancel: self.cancel.clone(),
            send_lock: tokio::sync::Mutex::new(()),
            recv_lock: tokio::sync::Mutex::new(()),
            send: Box::new(move |buf, addr| {
                let socket = sender.clone();
                Box::pin(async move { socket.send_to(buf, addr).await })
            }),
            recv: Box::new(move |buf| {
                let socket = socket.clone();
                Box::pin(async move { socket.recv_from(buf).await })
            }),
        })
    }
}

// The virtual network is IPv4. A connection to the local virtual address
// could otherwise select a host socket instead of the overlay.
fn check_destination(local: Ipv4Addr, dst: SocketAddr) -> io::Result<()> {
    match dst {
        SocketAddr::V4(addr)
            if addr.port() != 0
                && *addr.ip() != local
                && !addr.ip().is_loopback()
                && !addr.ip().is_unspecified()
                && !addr.ip().is_multicast()
                && !addr.ip().is_broadcast() =>
        {
            Ok(())
        }
        _ => Err(io::ErrorKind::InvalidInput.into()),
    }
}

type IoFuture<'a, T> = Pin<Box<dyn Future<Output = io::Result<T>> + Send + 'a>>;
type SendDatagram = dyn for<'a> Fn(&'a [u8], SocketAddr) -> IoFuture<'a, usize> + Send + Sync;
type ReceiveDatagram =
    dyn for<'a> Fn(&'a mut [u8]) -> IoFuture<'a, (usize, SocketAddr)> + Send + Sync;

/// One virtual UDP binding. Each operation corresponds to exactly one datagram.
pub struct UserspaceUdpSocket {
    generation: u64,
    local: SocketAddr,
    cancel: watch::Sender<()>,
    // The underlying UDP reactor stores only the last waker in each direction.
    // Queue competing calls without serializing sends against receives.
    send_lock: tokio::sync::Mutex<()>,
    recv_lock: tokio::sync::Mutex<()>,
    send: Box<SendDatagram>,
    recv: Box<ReceiveDatagram>,
}

impl UserspaceUdpSocket {
    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        ensure_live(&self.cancel)?;
        Ok(self.local)
    }

    pub async fn send_to(&self, buf: &[u8], dst: SocketAddr) -> io::Result<usize> {
        ensure_live(&self.cancel)?;
        if let SocketAddr::V4(local) = self.local {
            check_destination(*local.ip(), dst)?;
        }
        tokio::select! {
            biased;
            _ = self.cancel.closed() => Err(revoked()),
            result = async {
                let _writer = self.send_lock.lock().await;
                ensure_live(&self.cancel)?;
                (self.send)(buf, dst).await
            } => result,
        }
    }

    pub async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        tokio::select! {
            biased;
            _ = self.cancel.closed() => Err(revoked()),
            result = async {
                let _reader = self.recv_lock.lock().await;
                ensure_live(&self.cancel)?;
                (self.recv)(buf).await
            } => result,
        }
    }
}

trait Stream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Stream for T {}
type Closed = Pin<Box<dyn Future<Output = ()> + Send>>;

fn closed(cancel: watch::Sender<()>) -> Closed {
    Box::pin(async move { cancel.closed().await })
}

pub struct UserspaceTcpStream {
    generation: u64,
    local: SocketAddr,
    inner: Box<dyn Stream>,
    cancel: watch::Sender<()>,
    read_closed: Closed,
    write_closed: Closed,
}

impl UserspaceTcpStream {
    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        ensure_live(&self.cancel)?;
        Ok(self.local)
    }

    fn poll_open(&mut self, cx: &mut Context<'_>, read: bool) -> io::Result<Pin<&mut dyn Stream>> {
        ensure_live(&self.cancel)?;
        let signal = if read {
            &mut self.read_closed
        } else {
            &mut self.write_closed
        };
        if signal.as_mut().poll(cx).is_ready() {
            return Err(revoked());
        }
        Ok(Pin::new(&mut *self.inner))
    }
}

impl AsyncRead for UserspaceTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.poll_open(cx, true)?.poll_read(cx, buf)
    }
}

impl AsyncWrite for UserspaceTcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.poll_open(cx, false)?.poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_open(cx, false)?.poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_open(cx, false)?.poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests;
