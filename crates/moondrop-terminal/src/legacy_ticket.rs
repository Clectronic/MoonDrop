//! Incompatible prototype kept only for historical regression tests.
use crate::protocol::{self, GridSize};
use crate::ticket::{Challenge, Denied, Shell};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Instant,
};
use tokio::sync::watch;

pub const AUDIENCE: &str = "moondrop-terminal-v1";
pub const SCOPE: &str = "terminal.open";
const TICKET_DOMAIN: &[u8] = b"moondrop-terminal-v1\0ticket\0";
const PROOF_DOMAIN: &[u8] = b"moondrop-terminal-v1\0open-proof\0";

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TerminalTicketV1 {
    pub audience: String,
    pub account_id: String,
    pub source_device_id: String,
    pub target_device_id: String,
    pub scope: String,
    pub target_sid_ref: String,
    pub shell: Shell,
    pub session_id: String,
    pub iat: u64,
    pub exp: u64,
    pub nonce: [u8; 32],
    pub source_pubkey_id: String,
    pub generation: u64,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedTicket {
    pub ticket: TerminalTicketV1,
    pub signature: Vec<u8>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Open {
    pub signed: SignedTicket,
    pub proof: Vec<u8>,
    pub cols: u16,
    pub rows: u16,
    pub shell: Shell,
}

fn message(domain: &[u8], value: &impl Serialize) -> zeroize::Zeroizing<Vec<u8>> {
    let mut bytes = zeroize::Zeroizing::new(domain.to_vec());
    serde_json::to_writer(&mut *bytes, value).expect("typed fields only");
    bytes
}
fn verify(key: &VerifyingKey, msg: &[u8], sig: &[u8]) -> Result<(), Denied> {
    let s = Signature::from_slice(sig).map_err(|_| Denied::Signature)?;
    key.verify_strict(msg, &s).map_err(|_| Denied::Signature)
}
impl TerminalTicketV1 {
    pub fn sign(self, issuer: &SigningKey) -> SignedTicket {
        let signature = issuer.sign(&message(TICKET_DOMAIN, &self)).to_vec();
        SignedTicket {
            ticket: self,
            signature,
        }
    }
}
impl Open {
    fn binding(&self, c: &Challenge, exporter: &[u8; 32]) -> zeroize::Zeroizing<Vec<u8>> {
        message(
            PROOF_DOMAIN,
            &(c, exporter, &self.signed, self.cols, self.rows, self.shell),
        )
    }
    pub fn prove(
        signed: SignedTicket,
        key: &SigningKey,
        c: &Challenge,
        exporter: &[u8; 32],
        size: GridSize,
    ) -> Self {
        let mut open = Self {
            shell: signed.ticket.shell,
            signed,
            proof: Vec::new(),
            cols: size.cols(),
            rows: size.rows(),
        };
        open.proof = key.sign(&open.binding(c, exporter)).to_vec();
        open
    }
}
/// Trusted snapshot obtained again immediately before spawning the user agent.
pub struct Policy<'a> {
    pub account_id: &'a str,
    pub source_device_id: &'a str,
    pub source_pubkey_id: &'a str,
    pub source_key: &'a VerifyingKey,
    pub target_sid_ref: &'a str,
    pub session_id: &'a str,
    pub allowed_shell: Shell,
    pub allow_terminal: bool,
    pub unlocked_interactive: bool,
    pub generation: u64,
}
impl Policy<'_> {
    fn matches(&self, t: &TerminalTicketV1) -> bool {
        self.allow_terminal
            && self.unlocked_interactive
            && self.generation == t.generation
            && self.account_id == t.account_id
            && self.source_device_id == t.source_device_id
            && self.source_pubkey_id == t.source_pubkey_id
            && self.target_sid_ref == t.target_sid_ref
            && self.session_id == t.session_id
            && self.allowed_shell == t.shell
    }
}
/// Metadata obtained from the authenticated TLS stack, never from a peer frame.
/// The caller must derive the exporter on this exact connection and disable
/// early data before passing the handshake to the terminal dispatcher.
pub struct Connection<'a> {
    pub route: protocol::Route,
    pub alpn: &'a [u8],
    pub pinned_tls13: bool,
    pub early_data: bool,
    pub exporter: [u8; 32],
}
pub struct Handshake {
    challenge: Challenge,
    exporter: zeroize::Zeroizing<[u8; 32]>,
}
impl Handshake {
    pub fn begin(connection: Connection<'_>) -> Result<Self, Denied> {
        let alpn = match connection.route {
            protocol::Route::Quic => protocol::ALPN,
            protocol::Route::H2 => b"h2",
            protocol::Route::Ssh => return Err(Denied::Policy),
        };
        if connection.alpn != alpn
            || !connection.pinned_tls13
            || connection.early_data
            || connection.exporter == [0; 32]
        {
            return Err(Denied::Policy);
        }
        Ok(Self {
            challenge: Challenge::fresh()?,
            exporter: zeroize::Zeroizing::new(connection.exporter),
        })
    }
    pub fn challenge(&self) -> &Challenge {
        &self.challenge
    }
    /// The consuming receiver prevents a second Open on the same connection.
    pub fn accept(
        self,
        authority: &Authority,
        frame: &protocol::Frame,
        policy: &Policy<'_>,
        now: u64,
    ) -> Result<Lease, Denied> {
        if frame.kind != protocol::Kind::Open || frame.payload.len() > protocol::CONTROL_LIMIT {
            return Err(Denied::Policy);
        }
        let open = serde_json::from_slice(&frame.payload).map_err(|_| Denied::Policy)?;
        authority.authorize(&open, &self.challenge, &self.exporter, policy, now)
    }
}
struct State {
    nonces: HashMap<[u8; 32], u64>,
    sessions: usize,
    generation: watch::Sender<u64>,
    clock: u64,
}
/// Share a single authority for the target across all transports and accounts.
/// Rotate generation on restart if nonce state is not persisted.
#[derive(Clone)]
pub struct Authority {
    target: String,
    issuer: VerifyingKey,
    state: Arc<Mutex<State>>,
}
impl Authority {
    pub fn new(target: String, issuer: VerifyingKey, generation: u64) -> Self {
        Self {
            target,
            issuer,
            state: Arc::new(Mutex::new(State {
                nonces: HashMap::new(),
                sessions: 0,
                generation: watch::channel(generation).0,
                clock: 0,
            })),
        }
    }
    /// Lock, logout, permission or SID changes must advance this generation.
    pub fn revoke(&self, next: u64) -> Result<(), Denied> {
        let state = self.state.lock().map_err(|_| Denied::Policy)?;
        if next <= *state.generation.borrow() {
            return Err(Denied::Policy);
        }
        state.generation.send_replace(next);
        Ok(())
    }
    pub fn authorize(
        &self,
        open: &Open,
        challenge: &Challenge,
        exporter: &[u8; 32],
        policy: &Policy<'_>,
        now: u64,
    ) -> Result<Lease, Denied> {
        let size = GridSize::new(open.cols, open.rows).map_err(|_| Denied::Grid)?;
        let t = &open.signed.ticket;
        if exporter == &[0; 32]
            || challenge.random == [0; 32]
            || t.nonce == [0; 32]
            || t.audience != AUDIENCE
            || t.scope != SCOPE
            || t.target_device_id != self.target
            || [
                &t.account_id,
                &t.source_device_id,
                &t.target_device_id,
                &t.target_sid_ref,
                &t.session_id,
                &t.source_pubkey_id,
            ]
            .iter()
            .any(|s| s.trim().is_empty())
            || !policy.matches(t)
            || t.shell != open.shell
        {
            return Err(Denied::Policy);
        }
        if t.iat > now || t.exp <= now || t.exp - t.iat > 60 {
            return Err(Denied::Time);
        }
        verify(
            &self.issuer,
            &message(TICKET_DOMAIN, t),
            &open.signed.signature,
        )?;
        verify(
            policy.source_key,
            &open.binding(challenge, exporter),
            &open.proof,
        )?;
        let mut state = self.state.lock().map_err(|_| Denied::Policy)?;
        if *state.generation.borrow() != t.generation {
            return Err(Denied::Policy);
        }
        if now < state.clock {
            return Err(Denied::Time);
        }
        state.clock = now;
        state.nonces.retain(|_, exp| *exp > now);
        if state.nonces.contains_key(&t.nonce) {
            return Err(Denied::Replay);
        }
        if state.sessions >= protocol::MAX_SESSIONS_PER_TARGET {
            return Err(Denied::Busy);
        }
        state.nonces.insert(t.nonce, t.exp);
        state.sessions += 1;
        let start = Instant::now();
        Ok(Lease {
            state: self.state.clone(),
            generation: state.generation.subscribe(),
            ticket: t.clone(),
            source_key: *policy.source_key,
            size,
            start,
            pong: start,
            input: start,
            ping: start,
            destroyed: false,
        })
    }
}

pub struct Lease {
    state: Arc<Mutex<State>>,
    generation: watch::Receiver<u64>,
    ticket: TerminalTicketV1,
    source_key: VerifyingKey,
    size: GridSize,
    start: Instant,
    pong: Instant,
    input: Instant,
    ping: Instant,
    destroyed: bool,
}
#[derive(Debug, PartialEq, Eq)]
pub enum Action {
    Continue,
    Ping,
    Destroy,
}
#[derive(Clone, Copy)]
pub enum Activity {
    Input,
    Pong,
}
impl Lease {
    pub fn shell(&self) -> Shell {
        self.ticket.shell
    }
    pub fn size(&self) -> GridSize {
        self.size
    }
    pub fn session_id(&self) -> &str {
        &self.ticket.session_id
    }
    pub fn recheck(&self, policy: &Policy<'_>) -> Result<(), Denied> {
        if !self.expired(Instant::now())
            && policy.matches(&self.ticket)
            && policy.source_key == &self.source_key
            && *self.generation.borrow() == self.ticket.generation
        {
            Ok(())
        } else {
            Err(Denied::Policy)
        }
    }
    pub fn revocation(&self) -> watch::Receiver<u64> {
        self.generation.clone()
    }
    pub fn received_pong(&mut self, now: Instant) {
        self.destroyed |= self.expired(now);
        self.pong = now
    }
    pub fn received_input(&mut self, now: Instant) {
        self.destroyed |= self.expired(now);
        self.input = now
    }
    fn expired(&self, now: Instant) -> bool {
        self.destroyed
            || *self.generation.borrow() != self.ticket.generation
            || now.duration_since(self.start) >= protocol::MAX_DURATION
            || now.duration_since(self.pong) >= protocol::HEARTBEAT_TIMEOUT
            || now.duration_since(self.input) >= protocol::IDLE
    }
    /// Drive one session. The supplied future must own a cancellation-safe
    /// agent connection whose Drop closes the session, never a detached task.
    /// Losing the activity channel is a disconnect. Only authenticated input
    /// and Pong frames belong there, never output or untrusted notifications.
    pub async fn supervise<T>(
        mut self,
        mut activity: tokio::sync::mpsc::Receiver<Activity>,
        ping: tokio::sync::mpsc::Sender<()>,
        session: impl Future<Output = T>,
    ) -> Result<T, Denied> {
        let mut revocation = self.revocation();
        let mut timer = tokio::time::interval(std::time::Duration::from_secs(1));
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        tokio::pin!(session);
        loop {
            match self.tick(tokio::time::Instant::now().into_std()) {
                Action::Destroy => return Err(Denied::Policy),
                Action::Ping => ping.try_send(()).map_err(|_| Denied::Policy)?,
                Action::Continue => {}
            }
            tokio::select! {
                biased;
                _=revocation.changed()=>return Err(Denied::Policy),
                _=timer.tick()=>{},
                result=&mut session=>return Ok(result),
                message=activity.recv()=>match message{
                    Some(Activity::Input)=>self.received_input(tokio::time::Instant::now().into_std()),
                    Some(Activity::Pong)=>self.received_pong(tokio::time::Instant::now().into_std()),
                    None=>return Err(Denied::Policy),
                }
            }
        }
    }
    pub fn tick(&mut self, now: Instant) -> Action {
        if self.expired(now) {
            self.destroyed = true;
            Action::Destroy
        } else if now.duration_since(self.ping) >= protocol::HEARTBEAT {
            self.ping = now;
            Action::Ping
        } else {
            Action::Continue
        }
    }
}
impl Drop for Lease {
    fn drop(&mut self) {
        if let Ok(mut state) = self.state.lock() {
            state.sessions -= 1
        }
    }
}

#[cfg(test)]
mod u_t03 {
    use super::*;
    use std::time::Duration;
    fn issuer() -> SigningKey {
        SigningKey::from_bytes(&[1; 32])
    }
    fn device() -> SigningKey {
        SigningKey::from_bytes(&[2; 32])
    }
    fn authority() -> Authority {
        Authority::new("target".into(), issuer().verifying_key(), 7)
    }
    fn challenge() -> Challenge {
        Challenge { random: [3; 32] }
    }
    fn policy(key: &VerifyingKey) -> Policy<'_> {
        Policy {
            account_id: "account",
            source_device_id: "source",
            source_key: key,
            source_pubkey_id: "source-key",
            target_sid_ref: "sid",
            session_id: "session",
            allowed_shell: Shell::Cmd,
            allow_terminal: true,
            unlocked_interactive: true,
            generation: 7,
        }
    }
    fn ticket() -> TerminalTicketV1 {
        TerminalTicketV1 {
            audience: AUDIENCE.into(),
            scope: SCOPE.into(),
            account_id: "account".into(),
            source_device_id: "source".into(),
            source_pubkey_id: "source-key".into(),
            target_sid_ref: "sid".into(),
            target_device_id: "target".into(),
            shell: Shell::Cmd,
            session_id: "session".into(),
            iat: 100,
            exp: 160,
            nonce: [4; 32],
            generation: 7,
        }
    }
    fn open(t: TerminalTicketV1) -> Open {
        Open::prove(
            t.sign(&issuer()),
            &device(),
            &challenge(),
            &[5; 32],
            GridSize::new(80, 24).unwrap(),
        )
    }
    fn admit(a: &Authority, o: &Open) -> Result<Lease, Denied> {
        a.authorize(
            o,
            &challenge(),
            &[5; 32],
            &policy(&device().verifying_key()),
            120,
        )
    }
    #[test]
    fn transport_binding_and_single_open() {
        let a = authority();
        let conn = || Connection {
            alpn: protocol::ALPN,
            route: protocol::Route::Quic,
            pinned_tls13: true,
            early_data: false,
            exporter: [5; 32],
        };
        for bad in [
            Connection {
                early_data: true,
                ..conn()
            },
            Connection {
                pinned_tls13: false,
                ..conn()
            },
            Connection {
                alpn: b"moondrop-quic-v1",
                ..conn()
            },
            Connection {
                route: protocol::Route::Ssh,
                ..conn()
            },
            Connection {
                exporter: [0; 32],
                ..conn()
            },
        ] {
            assert!(Handshake::begin(bad).is_err())
        }
        assert!(
            Handshake::begin(Connection {
                route: protocol::Route::H2,
                alpn: b"h2",
                ..conn()
            })
            .is_ok()
        );
        let hs = Handshake::begin(conn()).unwrap();
        let o = Open::prove(
            ticket().sign(&issuer()),
            &device(),
            hs.challenge(),
            &[5; 32],
            GridSize::new(80, 24).unwrap(),
        );
        let frame = protocol::Frame {
            kind: protocol::Kind::Open,
            payload: zeroize::Zeroizing::new(serde_json::to_vec(&o).unwrap()),
        };
        let key = device().verifying_key();
        let p = policy(&key);
        assert!(
            Handshake::begin(conn())
                .unwrap()
                .accept(&a, &frame, &p, 120)
                .is_err()
        );
        let lease = hs.accept(&a, &frame, &p, 120).unwrap();
        assert!(lease.recheck(&policy(&issuer().verifying_key())).is_err());
        assert!(lease.recheck(&p).is_ok())
    }
    #[test]
    fn typed_ticket_fail_closed() {
        let a = authority();
        let mut shell_count = 0;
        for change in 0..16 {
            let mut t = ticket();
            match change {
                0 => t.scope = "transfer".into(),
                1 => t.audience = "moondrop-quic-v1".into(),
                2 => t.target_sid_ref = "other".into(),
                3 => t.exp = 120,
                4 => t.iat = 121,
                5 => t.exp = 161,
                6 => t.source_device_id = "other".into(),
                7 => t.target_device_id = "other".into(),
                8 => t.account_id = "other".into(),
                9 => t.generation = 6,
                10 => t.source_pubkey_id = "other".into(),
                11 => t.shell = Shell::PowerShell,
                12 => t.session_id = "other".into(),
                13 => t.nonce = [0; 32],
                _ => {}
            }
            let mut o = open(t);
            if change == 14 {
                o.signed.signature = vec![0; 32]
            }
            if change == 15 {
                o.cols = 501
            }
            if admit(&a, &o).is_ok() {
                shell_count += 1
            }
        }
        assert_eq!(shell_count, 0);
        assert!(serde_json::from_str::<Open>(r#"{"ticket":"transfer","hmac":"bogus"}"#).is_err())
    }
    #[test]
    fn tls_challenge_proof_and_live_policy() {
        let a = authority();
        let o = open(ticket());
        let key = device().verifying_key();
        let mut p = policy(&key);
        assert!(a.authorize(&o, &challenge(), &[6; 32], &p, 120).is_err());
        assert!(
            a.authorize(&o, &Challenge::fresh().unwrap(), &[5; 32], &p, 120)
                .is_err()
        );
        assert!(
            a.authorize(
                &o,
                &challenge(),
                &[5; 32],
                &policy(&issuer().verifying_key()),
                120
            )
            .is_err()
        );
        p.unlocked_interactive = false;
        assert!(a.authorize(&o, &challenge(), &[5; 32], &p, 120).is_err());
        p.unlocked_interactive = true;
        p.allow_terminal = false;
        assert!(a.authorize(&o, &challenge(), &[5; 32], &p, 120).is_err());
        let mut changed = o.clone();
        changed.cols = 81;
        assert!(admit(&a, &changed).is_err());
        let mut bad = o.clone();
        bad.signed.signature[0] ^= 1;
        assert!(admit(&a, &bad).is_err());
        assert!(admit(&a, &o).is_ok())
    }
    #[test]
    fn concurrent_single_use_100() {
        let a = authority();
        let o = open(ticket());
        let accepted = std::thread::scope(|scope| {
            let jobs: Vec<_> = (0..100)
                .map(|_| scope.spawn(|| admit(&a, &o).is_ok()))
                .collect();
            jobs.into_iter()
                .map(|j| usize::from(j.join().unwrap()))
                .sum::<usize>()
        });
        assert_eq!(accepted, 1)
    }
    #[test]
    fn revocation_and_capacity() {
        let a = authority();
        let mut one = admit(&a, &open(ticket())).unwrap();
        let mut t = ticket();
        t.nonce = [8; 32];
        let two = admit(&a, &open(t.clone())).unwrap();
        t.nonce = [9; 32];
        let o = open(t);
        assert!(matches!(admit(&a, &o), Err(Denied::Busy)));
        drop(two);
        let three = admit(&a, &o).unwrap();
        let watcher = three.revocation();
        a.revoke(8).unwrap();
        assert!(watcher.has_changed().unwrap());
        assert!(one.recheck(&policy(&device().verifying_key())).is_err());
        assert_eq!(one.tick(Instant::now()), Action::Destroy);
        assert!(matches!(admit(&a, &open(ticket())), Err(Denied::Policy)));
        assert!(a.revoke(7).is_err())
    }
    #[test]
    fn idle_and_absolute_deadlines_cannot_be_refreshed_late() {
        for limit in [protocol::IDLE, protocol::MAX_DURATION] {
            let mut lease = admit(&authority(), &open(ticket())).unwrap();
            let start = lease.start;
            let mut t = protocol::HEARTBEAT;
            while t < limit {
                lease.received_pong(start + t);
                if limit == protocol::MAX_DURATION {
                    lease.received_input(start + t)
                }
                assert_eq!(lease.tick(start + t), Action::Ping);
                t += protocol::HEARTBEAT
            }
            lease.received_input(start + t);
            assert_eq!(lease.tick(start + t), Action::Destroy)
        }
    }
    #[tokio::test(start_paused = true)]
    async fn supervisor_disconnect_and_missing_pong() {
        let lease = admit(&authority(), &open(ticket())).unwrap();
        let (_feedback, rx) = tokio::sync::mpsc::channel(8);
        let (ping, mut pings) = tokio::sync::mpsc::channel(8);
        let start = tokio::time::Instant::now();
        assert!(
            lease
                .supervise(rx, ping, std::future::pending::<()>())
                .await
                .is_err()
        );
        assert!(start.elapsed() >= protocol::HEARTBEAT_TIMEOUT);
        assert_eq!(pings.recv().await, Some(()));
        assert_eq!(pings.recv().await, Some(()));
        assert_eq!(pings.recv().await, None);
        let lease = admit(&authority(), &open(ticket())).unwrap();
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        drop(tx);
        let (ping, _) = tokio::sync::mpsc::channel(1);
        assert!(
            lease
                .supervise(rx, ping, std::future::pending::<()>())
                .await
                .is_err()
        );
    }
    #[cfg(windows)]
    #[tokio::test]
    async fn revoke_closes_live_shell() {
        use crate::conpty::{AgentUser, ConPty};
        use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
        use windows::Win32::{
            Foundation::{HANDLE, WAIT_OBJECT_0},
            System::Threading::{OpenProcess, PROCESS_SYNCHRONIZE, WaitForSingleObject},
        };
        let auth = authority();
        let lease = admit(&auth, &open(ticket())).unwrap();
        let host =
            ConPty::spawn(&AgentUser::current().unwrap(), lease.shell(), lease.size()).unwrap();
        let process = unsafe {
            OwnedHandle::from_raw_handle(
                OpenProcess(PROCESS_SYNCHRONIZE, false, host.pid())
                    .unwrap()
                    .0,
            )
        };
        let (_tx, rx) = tokio::sync::mpsc::channel(1);
        let (ping, _pings) = tokio::sync::mpsc::channel(1);
        let start = Instant::now();
        let result = lease
            .supervise(rx, ping, async move {
                let _host = host;
                auth.revoke(8).unwrap();
                std::future::pending::<()>().await
            })
            .await;
        assert_eq!(result, Err(Denied::Policy));
        assert_eq!(
            unsafe { WaitForSingleObject(HANDLE(process.as_raw_handle()), 0) },
            WAIT_OBJECT_0
        );
        assert!(start.elapsed() < Duration::from_secs(3))
    }
    #[test]
    fn heartbeat_idle_and_maximum() {
        let mut lease = admit(&authority(), &open(ticket())).unwrap();
        let start = lease.start;
        assert_eq!(lease.tick(start + Duration::from_secs(9)), Action::Continue);
        assert_eq!(lease.tick(start + protocol::HEARTBEAT), Action::Ping);
        assert_eq!(
            lease.tick(start + protocol::HEARTBEAT_TIMEOUT),
            Action::Destroy
        );
        lease.received_pong(start + protocol::IDLE);
        assert_eq!(lease.tick(start + protocol::IDLE), Action::Destroy);
        lease.received_pong(start + protocol::MAX_DURATION);
        lease.received_input(start + protocol::MAX_DURATION);
        assert_eq!(lease.tick(start + protocol::MAX_DURATION), Action::Destroy)
    }
}
