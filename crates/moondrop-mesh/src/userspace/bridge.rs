use super::{ensure_live, revoked, UserspaceDataPlane};
use std::{
    collections::HashSet,
    future::Future,
    io,
    net::{Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::copy_bidirectional,
    net::{TcpListener, UdpSocket},
    sync::OwnedRwLockReadGuard,
    task::JoinHandle,
};

/// Authorize a pre-bound native client and one verified logical peer.
/// Channels are unique within the plane's generation, across both protocols.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BridgeEndpoint {
    pub session_generation: u64,
    pub channel: u32,
    pub local_socket: SocketAddr,
    pub logical_remote: SocketAddr,
}

struct Reservation {
    channels: Arc<Mutex<HashSet<u32>>>,
    channel: u32,
    _active: OwnedRwLockReadGuard<()>,
}

impl Reservation {
    fn acquire(plane: &UserspaceDataPlane, endpoint: BridgeEndpoint) -> io::Result<Self> {
        let active = plane
            .bridges
            .clone()
            .try_read_owned()
            .map_err(|_| revoked())?;
        ensure_live(&plane.cancel)?;
        if endpoint.session_generation != plane.generation() {
            return Err(revoked());
        }
        if endpoint.local_socket.ip() != Ipv4Addr::LOCALHOST || endpoint.local_socket.port() == 0 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        super::check_destination(plane.ip, endpoint.logical_remote)?;
        if !plane
            .channels
            .lock()
            .map_err(|_| revoked())?
            .insert(endpoint.channel)
        {
            return Err(io::ErrorKind::AddrInUse.into());
        }
        Ok(Self {
            channels: plane.channels.clone(),
            channel: endpoint.channel,
            _active: active,
        })
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        if let Ok(mut channels) = self.channels.lock() {
            channels.remove(&self.channel);
        }
    }
}

struct Forwarder {
    addr: SocketAddr,
    task: JoinHandle<io::Result<()>>,
}

impl Forwarder {
    fn spawn(
        plane: &UserspaceDataPlane,
        addr: SocketAddr,
        reservation: Reservation,
        forward: impl Future<Output = io::Result<()>> + Send + 'static,
    ) -> io::Result<Self> {
        ensure_live(&plane.cancel)?;
        let cancel = plane.cancel.clone();
        let task = tokio::spawn(async move {
            let _reservation = reservation;
            tokio::select! {
                biased;
                _ = cancel.closed() => Err(revoked()),
                result = forward => result,
            }
        });
        Ok(Self { addr, task })
    }

    async fn close(mut self) -> io::Result<()> {
        self.task.abort();
        match (&mut self.task).await {
            Ok(result) => result,
            Err(e) if e.is_cancelled() => Ok(()),
            Err(_) => Err(io::ErrorKind::Other.into()),
        }
    }
}

impl Drop for Forwarder {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// One per media flow. The application cannot select a destination by sending
/// a datagram, and the first sender cannot claim the client binding.
pub struct SessionUdpBridge {
    forwarder: Forwarder,
    virtual_source: SocketAddr,
}

impl SessionUdpBridge {
    pub async fn bind(
        plane: &UserspaceDataPlane,
        endpoint: BridgeEndpoint,
        timeout: Duration,
    ) -> io::Result<Self> {
        let reservation = Reservation::acquire(plane, endpoint)?;
        let socket = plane.bind_udp(0, timeout).await?;
        let virtual_source = socket.local_addr()?;
        let local = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let addr = local.local_addr()?;
        let forwarder = Forwarder::spawn(plane, addr, reservation, async move {
            let outgoing = async {
                let mut buf = vec![0; 65535];
                loop {
                    let (len, src) = local.recv_from(&mut buf).await?;
                    if src == endpoint.local_socket {
                        socket.send_to(&buf[..len], endpoint.logical_remote).await?;
                    }
                }
            };
            let incoming = async {
                let mut buf = vec![0; 65535];
                loop {
                    let (len, src) = socket.recv_from(&mut buf).await?;
                    if src == endpoint.logical_remote {
                        local.send_to(&buf[..len], endpoint.local_socket).await?;
                    }
                }
            };
            tokio::select! {
                result = outgoing => result,
                result = incoming => result,
            }
        })?;
        Ok(Self {
            forwarder,
            virtual_source,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.forwarder.addr
    }
    pub fn virtual_source(&self) -> SocketAddr {
        self.virtual_source
    }

    /// Wait for both bindings to be released before reusing this channel.
    pub async fn close(self) -> io::Result<()> {
        self.forwarder.close().await
    }
}

/// Accepts exactly one authorized client. The listener closes before dialing.
pub struct SessionTcpBridge(Forwarder);

impl SessionTcpBridge {
    pub async fn bind(
        plane: &UserspaceDataPlane,
        endpoint: BridgeEndpoint,
        timeout: Duration,
    ) -> io::Result<Self> {
        let reservation = Reservation::acquire(plane, endpoint)?;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let addr = listener.local_addr()?;
        let dialer = plane.clone();
        let forwarder = Forwarder::spawn(plane, addr, reservation, async move {
            loop {
                let (mut client, src) = listener.accept().await?;
                if src == endpoint.local_socket {
                    drop(listener);
                    let mut peer = dialer.connect_tcp(endpoint.logical_remote, timeout).await?;
                    copy_bidirectional(&mut client, &mut peer).await?;
                    return Ok(());
                }
            }
        })?;
        Ok(Self(forwarder))
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.0.addr
    }

    pub async fn close(self) -> io::Result<()> {
        self.0.close().await
    }
}
