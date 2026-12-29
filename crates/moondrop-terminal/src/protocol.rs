//! One codec per authenticated bidirectional stream. Any framing error is fatal.
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{io, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::{OwnedSemaphorePermit, Semaphore, mpsc},
    time::timeout,
};
use zeroize::Zeroizing;

pub const ALPN: &[u8] = b"moondrop-terminal-v1";
pub const TERMINAL_ALPN: &[u8] = ALPN;
pub const VERSION: u8 = 1;
pub const HEADER: usize = 16;
pub const CONTROL_LIMIT: usize = 16 * 1024;
pub const DATA_LIMIT: usize = 64 * 1024;
pub const QUEUE_LIMIT: usize = 1024 * 1024;
pub const WRITE_STALL: Duration = Duration::from_secs(10);
pub const HEARTBEAT: Duration = Duration::from_secs(10);
pub const HEARTBEAT_TIMEOUT: Duration = Duration::from_secs(30);
pub const IDLE: Duration = Duration::from_secs(15 * 60);
pub const MAX_DURATION: Duration = Duration::from_secs(8 * 3600);
pub const MAX_SESSIONS_PER_TARGET: usize = 2;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid terminal frame")]
    Invalid,
    #[error("truncated terminal frame")]
    Truncated,
    #[error("invalid direction or handshake state")]
    State,
    #[error("terminal writer stalled")]
    Stalled,
    #[error("closed")]
    Closed,
    #[error("terminal transport failure")]
    Io(#[from] io::Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct GridSize {
    cols: u16,
    rows: u16,
}
impl GridSize {
    pub fn new(cols: u16, rows: u16) -> Result<Self, Error> {
        if !(2..=500).contains(&cols) || !(1..=300).contains(&rows) {
            return Err(Error::Invalid);
        }
        Ok(Self { cols, rows })
    }
    pub fn cols(self) -> u16 {
        self.cols
    }
    pub fn rows(self) -> u16 {
        self.rows
    }
    pub fn encode(self) -> [u8; 4] {
        let [a, b] = self.cols.to_be_bytes();
        let [c, d] = self.rows.to_be_bytes();
        [a, b, c, d]
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let &[a, b, c, d] = bytes else {
            return Err(Error::Invalid);
        };
        Self::new(u16::from_be_bytes([a, b]), u16::from_be_bytes([c, d]))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    Challenge = 1,
    Open,
    Ready,
    Denied,
    Stdin = 0x10,
    Output,
    Resize,
    Exit,
    Close,
    Ping,
    Pong,
    Error,
}
impl Kind {
    fn parse(b: u8) -> Result<Self, Error> {
        use Kind::*;
        [
            Challenge, Open, Ready, Denied, Stdin, Output, Resize, Exit, Close, Ping, Pong, Error,
        ]
        .into_iter()
        .find(|k| *k as u8 == b)
        .ok_or(self::Error::Invalid)
    }
    fn data(self) -> bool {
        matches!(self, Self::Stdin | Self::Output)
    }
    fn check_len(self, len: usize) -> Result<(), Error> {
        if len == 0
            || len
                > if self.data() {
                    DATA_LIMIT
                } else {
                    CONTROL_LIMIT
                }
            || self == Self::Resize && len != 4
        {
            Err(Error::Invalid)
        } else {
            Ok(())
        }
    }
    fn validate(self, b: &[u8]) -> Result<(), Error> {
        self.check_len(b.len())?;
        if self == Self::Resize {
            GridSize::decode(b)?;
        } else if !self.data()
            && !matches!(serde_json::from_slice(b), Ok(serde_json::Value::Object(_)))
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Side {
    Client,
    Server,
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Phase {
    Challenge,
    Open,
    Decision,
    Live,
    Done,
}
pub struct Codec {
    side: Side,
    phase: Phase,
    tx: u64,
    rx: u64,
}
pub struct Frame {
    pub kind: Kind,
    pub payload: Zeroizing<Vec<u8>>,
}
pub type TerminalFrame = Frame;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExitPayload {
    pub code: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ErrorPayload {
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeniedPayload {
    pub reason: String,
}

impl Frame {
    pub fn json<T: DeserializeOwned>(&self) -> Result<T, Error> {
        if self.kind.data() || self.kind == Kind::Resize {
            return Err(Error::Invalid);
        }
        serde_json::from_slice(&self.payload).map_err(|_| Error::Invalid)
    }
    pub fn resize(&self) -> Result<GridSize, Error> {
        if self.kind != Kind::Resize {
            return Err(Error::Invalid);
        }
        GridSize::decode(&self.payload)
    }
}
impl Codec {
    pub fn new(side: Side) -> Self {
        Self {
            side,
            phase: Phase::Challenge,
            tx: 0,
            rx: 0,
        }
    }
    pub fn ready(&self) -> bool {
        self.phase == Phase::Live
    }
    /// Consume the handshake state to allow independent reader and writer tasks.
    /// A terminal event in either task must cancel its sibling and close the stream.
    pub fn split_ready(self) -> Result<(Inbound, Outbound), Error> {
        if !self.ready() {
            return Err(Error::State);
        }
        let receive = Codec {
            side: self.side,
            phase: self.phase,
            rx: self.rx,
            tx: 0,
        };
        Ok((Inbound(receive), Outbound(self)))
    }
    fn transition(&self, outgoing: bool, kind: Kind) -> Result<Phase, Error> {
        let server = (self.side == Side::Server) == outgoing;
        match (self.phase, server, kind) {
            (Phase::Challenge, true, Kind::Challenge) => Ok(Phase::Open),
            (Phase::Open, false, Kind::Open) => Ok(Phase::Decision),
            (Phase::Decision, true, Kind::Ready) => Ok(Phase::Live),
            (Phase::Decision, true, Kind::Denied)
            | (Phase::Live, true, Kind::Exit)
            | (Phase::Live, _, Kind::Close | Kind::Error) => Ok(Phase::Done),
            (Phase::Live, true, Kind::Output)
            | (Phase::Live, false, Kind::Stdin | Kind::Resize)
            | (Phase::Live, _, Kind::Ping | Kind::Pong) => Ok(Phase::Live),
            _ => Err(Error::State),
        }
    }
    pub fn encode(&mut self, kind: Kind, payload: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
        let next = self.transition(true, kind)?;
        kind.validate(payload)?;
        let mut frame = Zeroizing::new(Vec::with_capacity(HEADER + payload.len()));
        frame.extend([VERSION, kind as u8, 0, 0]);
        frame.extend((payload.len() as u32).to_be_bytes());
        frame.extend(self.tx.to_be_bytes());
        frame.extend_from_slice(payload);
        self.tx = self.tx.checked_add(1).ok_or(Error::Invalid)?;
        self.phase = next;
        Ok(frame)
    }
    pub fn encode_json<T: Serialize>(
        &mut self,
        kind: Kind,
        value: &T,
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        let payload = Zeroizing::new(serde_json::to_vec(value).map_err(|_| Error::Invalid)?);
        self.encode(kind, &payload)
    }
    pub async fn write_frame(
        &mut self,
        w: &mut (impl AsyncWrite + Unpin),
        kind: Kind,
        payload: &[u8],
    ) -> Result<(), Error> {
        let bytes = self.encode(kind, payload)?;
        timeout(WRITE_STALL, async {
            w.write_all(&bytes).await?;
            w.flush().await
        })
        .await
        .map_err(|_| Error::Stalled)??;
        Ok(())
    }
    pub async fn write_json<T: Serialize>(
        &mut self,
        w: &mut (impl AsyncWrite + Unpin),
        kind: Kind,
        value: &T,
    ) -> Result<(), Error> {
        let payload = Zeroizing::new(serde_json::to_vec(value).map_err(|_| Error::Invalid)?);
        self.write_frame(w, kind, &payload).await
    }
    fn header(&self, h: &[u8; HEADER]) -> Result<(Kind, usize, Phase), Error> {
        if h[0] != VERSION || h[2..4] != [0, 0] || h[8..] != self.rx.to_be_bytes() {
            return Err(Error::Invalid);
        }
        let k = Kind::parse(h[1])?;
        let n = u32::from_be_bytes(h[4..8].try_into().unwrap()) as usize;
        k.check_len(n)?;
        Ok((k, n, self.transition(false, k)?))
    }
    /// Do not cancel mid-frame and reuse this transport.
    pub async fn read(&mut self, r: &mut (impl AsyncRead + Unpin)) -> Result<Option<Frame>, Error> {
        let result = self.read_inner(r).await;
        if !matches!(result, Ok(Some(_))) {
            self.phase = Phase::Done
        }
        result
    }
    async fn read_inner(
        &mut self,
        r: &mut (impl AsyncRead + Unpin),
    ) -> Result<Option<Frame>, Error> {
        let mut h = [0; HEADER];
        if r.read(&mut h[..1]).await? == 0 {
            return Ok(None);
        }
        r.read_exact(&mut h[1..]).await.map_err(read_error)?;
        let (kind, n, next) = self.header(&h)?;
        let mut payload = Zeroizing::new(vec![0; n]);
        r.read_exact(&mut payload).await.map_err(read_error)?;
        kind.validate(&payload)?;
        self.rx = self.rx.checked_add(1).ok_or(Error::Invalid)?;
        self.phase = next;
        Ok(Some(Frame { kind, payload }))
    }
}
pub struct Inbound(Codec);
impl Inbound {
    pub async fn read(&mut self, r: &mut (impl AsyncRead + Unpin)) -> Result<Option<Frame>, Error> {
        self.0.read(r).await
    }
}
pub struct Outbound(Codec);
impl Outbound {
    pub async fn send(&mut self, q: &mut Outbox, kind: Kind, payload: &[u8]) -> Result<(), Error> {
        q.send(&mut self.0, kind, payload).await
    }
    pub async fn send_json<T: Serialize>(
        &mut self,
        q: &mut Outbox,
        kind: Kind,
        value: &T,
    ) -> Result<(), Error> {
        q.send_json(&mut self.0, kind, value).await
    }
    pub async fn send_resize(&mut self, q: &mut Outbox, size: GridSize) -> Result<(), Error> {
        self.send(q, Kind::Resize, &size.encode()).await
    }
    pub async fn send_exit(&mut self, q: &mut Outbox, code: u32) -> Result<(), Error> {
        self.send_json(q, Kind::Exit, &ExitPayload { code }).await
    }
}
fn read_error(e: io::Error) -> Error {
    if e.kind() == io::ErrorKind::UnexpectedEof {
        Error::Truncated
    } else {
        Error::Io(e)
    }
}

struct Pending {
    bytes: Zeroizing<Vec<u8>>,
    _permit: OwnedSemaphorePermit,
}
/// A single producer keeps frame sequence order. Separate credits reserve one
/// maximum control frame even during a flood of data. FIFO includes in-flight bytes.
pub struct Outbox {
    data: Arc<Semaphore>,
    control: Arc<Semaphore>,
    tx: mpsc::UnboundedSender<Pending>,
}
pub struct Writer(mpsc::UnboundedReceiver<Pending>);
pub fn write_queue() -> (Outbox, Writer) {
    let (tx, rx) = mpsc::unbounded_channel();
    let reserved = HEADER + CONTROL_LIMIT;
    (
        Outbox {
            tx,
            data: Arc::new(Semaphore::new(QUEUE_LIMIT - reserved)),
            control: Arc::new(Semaphore::new(reserved)),
        },
        Writer(rx),
    )
}
impl Outbox {
    pub async fn send(&mut self, codec: &mut Codec, kind: Kind, body: &[u8]) -> Result<(), Error> {
        kind.check_len(body.len())?;
        let credits = if kind.data() {
            &self.data
        } else {
            &self.control
        };
        let permits = credits
            .clone()
            .acquire_many_owned((body.len() + HEADER) as u32);
        let permit = timeout(WRITE_STALL, permits)
            .await
            .map_err(|_| Error::Stalled)?
            .map_err(|_| Error::Closed)?;
        self.tx
            .send(Pending {
                bytes: codec.encode(kind, body)?,
                _permit: permit,
            })
            .map_err(|_| Error::Closed)
    }
    pub async fn send_json<T: Serialize>(
        &mut self,
        codec: &mut Codec,
        kind: Kind,
        value: &T,
    ) -> Result<(), Error> {
        let body = Zeroizing::new(serde_json::to_vec(value).map_err(|_| Error::Invalid)?);
        self.send(codec, kind, &body).await
    }
}
impl Writer {
    pub async fn pump(mut self, mut w: impl AsyncWrite + Unpin) -> Result<(), Error> {
        while let Some(frame) = self.0.recv().await {
            timeout(WRITE_STALL, async {
                w.write_all(&frame.bytes).await?;
                w.flush().await
            })
            .await
            .map_err(|_| Error::Stalled)??;
        }
        timeout(WRITE_STALL, w.shutdown())
            .await
            .map_err(|_| Error::Stalled)??;
        Ok(())
    }
}

#[derive(Serialize, Deserialize, Clone, Copy)]
pub enum Route {
    Quic,
    H2,
    Ssh,
}
#[derive(Serialize, Clone, Copy)]
pub enum Outcome {
    Denied,
    Exit,
    Revoked,
    Disconnected,
    Timeout,
}
/// Only opaque, pseudonymized IDs and counters are accepted.
#[derive(Serialize)]
pub struct Audit {
    pub session_hash: [u8; 16],
    pub principal_hash: [u8; 16],
    pub route: Route,
    pub started: u64,
    pub ended: u64,
    pub outcome: Outcome,
    pub bytes_in: u64,
    pub bytes_out: u64,
}

#[cfg(test)]
mod u_t03 {
    use super::*;
    #[tokio::test]
    async fn injected_io_failures() {
        use std::{
            pin::Pin,
            task::{Context, Poll},
        };
        struct Fault(u8);
        impl AsyncWrite for Fault {
            fn poll_write(
                self: Pin<&mut Self>,
                _: &mut Context<'_>,
                b: &[u8],
            ) -> Poll<io::Result<usize>> {
                Poll::Ready(if self.0 == 0 {
                    Err(io::ErrorKind::BrokenPipe.into())
                } else {
                    Ok(b.len())
                })
            }
            fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(if self.0 == 1 {
                    Err(io::ErrorKind::WriteZero.into())
                } else {
                    Ok(())
                })
            }
            fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()))
            }
        }
        impl AsyncRead for Fault {
            fn poll_read(
                self: Pin<&mut Self>,
                _: &mut Context<'_>,
                _: &mut tokio::io::ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()))
            }
        }
        for stage in 0..3 {
            let (mut q, w) = write_queue();
            q.send(&mut live(Side::Server), Kind::Output, b"data")
                .await
                .unwrap();
            drop(q);
            assert!(matches!(w.pump(Fault(stage)).await, Err(Error::Io(_))))
        }
        let mut server = live(Side::Server);
        assert!(matches!(
            server.read(&mut Fault(0)).await,
            Err(Error::Io(_))
        ));
        assert!(!server.ready())
    }
    #[test]
    fn audit_only_exposes_allowlisted_metadata() {
        let audit = Audit {
            session_hash: [1; 16],
            principal_hash: [2; 16],
            route: Route::Quic,
            started: 10,
            ended: 20,
            outcome: Outcome::Revoked,
            bytes_in: 50,
            bytes_out: 80,
        };
        let v = serde_json::to_value(audit).unwrap();
        let fields = v.as_object().unwrap();
        assert_eq!(fields.len(), 8);
        for k in [
            "session_hash",
            "principal_hash",
            "route",
            "started",
            "ended",
            "outcome",
            "bytes_in",
            "bytes_out",
        ] {
            assert!(fields.contains_key(k))
        }
    }
    #[tokio::test]
    async fn full_duplex_post_ready() {
        let (mut c, mut s) = (Codec::new(Side::Client), Codec::new(Side::Server));
        assert!(Codec::new(Side::Client).split_ready().is_err());
        exchange(&mut s, &mut c, Kind::Challenge).await;
        exchange(&mut c, &mut s, Kind::Open).await;
        exchange(&mut s, &mut c, Kind::Ready).await;
        let (mut cr, mut cw) = c.split_ready().unwrap();
        let (mut sr, mut sw) = s.split_ready().unwrap();
        let (a, b) = tokio::io::duplex(4);
        let (mut ca, cb) = tokio::io::split(a);
        let (mut sa, sb) = tokio::io::split(b);
        let (mut cq, cp) = write_queue();
        let (mut sq, sp) = write_queue();
        let client = tokio::spawn(cp.pump(cb));
        let server = tokio::spawn(sp.pump(sb));
        cw.send(&mut cq, Kind::Stdin, b"test").await.unwrap();
        sw.send(&mut sq, Kind::Ping, b"{}").await.unwrap();
        assert_eq!(sr.read(&mut sa).await.unwrap().unwrap().kind, Kind::Stdin);
        assert_eq!(cr.read(&mut ca).await.unwrap().unwrap().kind, Kind::Ping);
        sw.send(&mut sq, Kind::Exit, br#"{"code":37}"#)
            .await
            .unwrap();
        drop((cq, sq));
        assert_eq!(cr.read(&mut ca).await.unwrap().unwrap().kind, Kind::Exit);
        assert!(cr.read(&mut ca).await.unwrap().is_none());
        client.await.unwrap().unwrap();
        server.await.unwrap().unwrap()
    }
    fn live(side: Side) -> Codec {
        Codec {
            phase: Phase::Live,
            ..Codec::new(side)
        }
    }
    async fn exchange(a: &mut Codec, b: &mut Codec, k: Kind) {
        let data = a.encode(k, b"{}").unwrap();
        assert_eq!(b.read(&mut &data[..]).await.unwrap().unwrap().kind, k)
    }
    #[tokio::test]
    async fn header_and_directional_order() {
        let (mut c, mut s) = (Codec::new(Side::Client), Codec::new(Side::Server));
        assert!(c.encode(Kind::Stdin, b"x").is_err());
        assert!(s.encode(Kind::Ready, b"{}").is_err());
        let h = s.encode(Kind::Challenge, b"{}").unwrap();
        assert_eq!(
            &h[..HEADER],
            &[1, 1, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0]
        );
        c.read(&mut &h[..]).await.unwrap();
        exchange(&mut c, &mut s, Kind::Open).await;
        assert!(c.encode(Kind::Open, b"{}").is_err());
        assert!(s.encode(Kind::Output, b"early").is_err());
        exchange(&mut s, &mut c, Kind::Ready).await;
        assert!(c.ready() && s.ready());
        exchange(&mut c, &mut s, Kind::Stdin).await;
        exchange(&mut s, &mut c, Kind::Output).await;
        assert!(s.encode(Kind::Stdin, b"x").is_err());
        exchange(&mut s, &mut c, Kind::Exit).await;
        assert!(!c.ready() && !s.ready())
    }
    #[tokio::test]
    async fn malformed_header_half_frames_and_replay() {
        let frame = live(Side::Client).encode(Kind::Stdin, b"x").unwrap();
        for i in 1..frame.len() {
            assert!(matches!(
                live(Side::Server).read(&mut &frame[..i]).await,
                Err(Error::Truncated)
            ))
        }
        for (i, val) in [(0, 0), (1, 0xff), (2, 1), (3, 1), (7, 0), (4, 1), (15, 1)] {
            let mut bad = frame.to_vec();
            bad[i] = val;
            assert!(matches!(
                live(Side::Server).read(&mut &bad[..]).await,
                Err(Error::Invalid)
            ))
        }
        let mut s = live(Side::Server);
        assert!(s.read(&mut &frame[..]).await.is_ok());
        assert!(s.read(&mut &frame[..]).await.is_err());
        assert!(!s.ready());
        assert!(
            Codec::new(Side::Server)
                .read(&mut &frame[..])
                .await
                .is_err()
        );
        assert!(
            live(Side::Server)
                .read(&mut &[][..])
                .await
                .unwrap()
                .is_none()
        )
    }
    #[test]
    fn lengths_resize_json() {
        for (k, n) in [
            (Kind::Ping, CONTROL_LIMIT),
            (Kind::Stdin, DATA_LIMIT),
            (Kind::Output, DATA_LIMIT),
        ] {
            assert!(k.check_len(0).is_err());
            assert!(k.check_len(n + 1).is_err());
            let mut b = vec![b' '; n];
            b[0] = b'{';
            b[n - 1] = b'}';
            assert!(k.validate(&b).is_ok())
        }
        for b in [&b"\xff"[..], b"[", b"null"] {
            assert!(Kind::Ping.validate(b).is_err())
        }
        for (cols, rows) in [(1, 1), (2, 0), (501, 1), (2, 301)] {
            assert!(GridSize::new(cols, rows).is_err())
        }
        for s in [
            GridSize::new(2, 1).unwrap(),
            GridSize::new(500, 300).unwrap(),
        ] {
            assert_eq!(GridSize::decode(&s.encode()).unwrap(), s)
        }
        assert!(Kind::Resize.validate(&[0; 4]).is_err());
        assert!(Kind::Resize.validate(&[0; 5]).is_err())
    }
    #[tokio::test(start_paused = true)]
    async fn bounded_queue_reserves_control_and_stalls() {
        let (mut q, w) = write_queue();
        let mut s = live(Side::Client);
        let data = vec![0; DATA_LIMIT];
        for _ in 0..15 {
            q.send(&mut s, Kind::Stdin, &data).await.unwrap()
        }
        assert!(matches!(
            q.send(&mut s, Kind::Stdin, &data).await,
            Err(Error::Stalled)
        ));
        q.send(&mut s, Kind::Close, b"{}").await.unwrap();
        let (stream, _remote) = tokio::io::duplex(1);
        let start = tokio::time::Instant::now();
        assert!(matches!(w.pump(stream).await, Err(Error::Stalled)));
        assert_eq!(start.elapsed(), WRITE_STALL)
    }
    #[tokio::test]
    async fn denied_final_and_broken_pipe() {
        let (mut c, mut s) = (Codec::new(Side::Client), Codec::new(Side::Server));
        exchange(&mut s, &mut c, Kind::Challenge).await;
        exchange(&mut c, &mut s, Kind::Open).await;
        exchange(&mut s, &mut c, Kind::Denied).await;
        assert!(s.encode(Kind::Ready, b"{}").is_err());
        let (mut q, w) = write_queue();
        q.send(&mut live(Side::Server), Kind::Output, b"test")
            .await
            .unwrap();
        let (a, b) = tokio::io::duplex(20);
        drop(b);
        assert!(matches!(w.pump(a).await, Err(Error::Io(_))));
        assert!(matches!(
            q.send(&mut live(Side::Server), Kind::Ping, b"{}").await,
            Err(Error::Closed)
        ))
    }
    #[tokio::test]
    async fn ergonomic_handshake_and_typed_frames() {
        assert_eq!(TERMINAL_ALPN, ALPN);
        let (mut c, mut s) = (Codec::new(Side::Client), Codec::new(Side::Server));
        let (mut a, mut b) = tokio::io::duplex(4096);
        let empty = serde_json::json!({});
        s.write_json(&mut b, Kind::Challenge, &empty).await.unwrap();
        let ch: TerminalFrame = c.read(&mut a).await.unwrap().unwrap();
        assert_eq!(ch.kind, Kind::Challenge);
        c.write_json(&mut a, Kind::Open, &empty).await.unwrap();
        assert_eq!(s.read(&mut b).await.unwrap().unwrap().kind, Kind::Open);
        s.write_json(&mut b, Kind::Ready, &empty).await.unwrap();
        assert_eq!(c.read(&mut a).await.unwrap().unwrap().kind, Kind::Ready);

        let (mut cr, mut cw) = c.split_ready().unwrap();
        let (mut sr, mut sw) = s.split_ready().unwrap();
        let (mut ca, cb) = tokio::io::split(a);
        let (mut sa, sb) = tokio::io::split(b);
        let (mut cq, cp) = write_queue();
        let (mut sq, sp) = write_queue();
        let client_writer = tokio::spawn(cp.pump(cb));
        let server_writer = tokio::spawn(sp.pump(sb));

        let size = GridSize::new(120, 40).unwrap();
        cw.send_resize(&mut cq, size).await.unwrap();
        let resize_frame = sr.read(&mut sa).await.unwrap().unwrap();
        assert_eq!(resize_frame.resize().unwrap(), size);
        assert!(resize_frame.json::<ExitPayload>().is_err());

        sw.send_exit(&mut sq, 42).await.unwrap();
        let exit_frame = cr.read(&mut ca).await.unwrap().unwrap();
        assert_eq!(
            exit_frame.json::<ExitPayload>().unwrap(),
            ExitPayload { code: 42 }
        );
        assert!(exit_frame.resize().is_err());

        drop((cq, sq));
        client_writer.await.unwrap().unwrap();
        server_writer.await.unwrap().unwrap();
    }
}
