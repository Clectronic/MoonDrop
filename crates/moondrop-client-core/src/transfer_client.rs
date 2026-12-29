use crate::{
    peer_client::{connect_quic, safe_id, PeerClient, QuicSession},
    route_selector::{
        Failure::{self, *},
        Operation,
    },
};
use anyhow::{ensure, Result};
use moondrop_core::{path_guard, protocol::*};
use reqwest::Method;
use sha2::{Digest, Sha256};
use std::{collections::HashMap, time::Duration};
use tokio::time::timeout;

pub const SHARED_ALPN: &[u8] = b"moondrop-quic-v1";
pub const SESSIONS: &str = "/p2p/v1/sessions";
const MAX_CHUNK: usize = 16 << 20;
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ResumeProtocol {
    DropH2,
    SharedQuic,
    SharedH2,
}
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ResumeKey {
    pub peer: String,
    pub protocol: ResumeProtocol,
    pub object: String,
    pub version: String,
    pub session: String,
}
#[derive(Clone, Debug)]
pub struct Checkpoint {
    pub offset: u64,
    pub total: u64,
    pub prefix_sha256: [u8; 32],
}
#[derive(Default)]
pub struct ResumeStore(HashMap<ResumeKey, Checkpoint>);
impl ResumeStore {
    pub fn record(&mut self, key: ResumeKey, ack: Checkpoint) -> Result<()> {
        ensure!(
            [&key.peer, &key.object, &key.version, &key.session]
                .iter()
                .all(|s| !s.trim().is_empty()),
            "incomplete resume key"
        );
        ensure!(ack.offset <= ack.total, "bad offset");
        if let Some(old) = self.0.get(&key) {
            ensure!(
                old.total == ack.total
                    && (old.offset < ack.offset
                        || old.offset == ack.offset && old.prefix_sha256 == ack.prefix_sha256),
                "inconsistent checkpoint"
            );
        }
        self.0.insert(key, ack);
        Ok(())
    }
    pub fn get(&self, key: &ResumeKey) -> Option<&Checkpoint> {
        self.0.get(key)
    }
    pub fn forget(&mut self, key: &ResumeKey) {
        self.0.remove(key);
    }
}

pub struct DropSession {
    key: ResumeKey,
    confirmed: u64,
    total: u64,
    chunk_size: u32,
    expected: Option<String>,
    hash: Sha256,
}
impl DropSession {
    pub fn checkpoint(&self) -> Checkpoint {
        Checkpoint {
            offset: self.confirmed,
            total: self.total,
            prefix_sha256: self.hash.clone().finalize().into(),
        }
    }
    pub fn key(&self) -> &ResumeKey {
        &self.key
    }
    pub fn chunk_size(&self) -> u32 {
        self.chunk_size
    }
    pub fn from_response(
        peer: &str,
        request: &CreateSessionRequest,
        response: CreateSessionResponse,
        version: &str,
        store: &ResumeStore,
        prefix: Sha256,
    ) -> Result<Self> {
        validate_request(request)?;
        ensure!(
            !peer.is_empty() && !version.trim().is_empty() && safe_id(&response.session_id),
            "missing resume identity"
        );
        ensure!(
            response.chunk_size > 0
                && response.chunk_size <= request.chunk_size
                && response.received_offset <= request.total_size,
            "invalid negotiation"
        );
        let key = ResumeKey {
            peer: peer.into(),
            protocol: ResumeProtocol::DropH2,
            object: request.transfer_id.clone(),
            version: version.into(),
            session: response.session_id,
        };
        let confirmed = response.received_offset;
        if confirmed > 0 {
            let saved = store
                .get(&key)
                .ok_or_else(|| anyhow::anyhow!("no matching checkpoint"))?;
            ensure!(
                response.resumed
                    && saved.total == request.total_size
                    && saved.offset == confirmed
                    && prefix.clone().finalize()[..] == saved.prefix_sha256,
                "stale resume"
            );
        } else {
            ensure!(
                prefix.clone().finalize() == Sha256::digest([]),
                "unexpected prefix"
            )
        }
        Ok(Self {
            key,
            confirmed,
            total: request.total_size,
            chunk_size: response.chunk_size,
            expected: request.expected_sha256.clone(),
            hash: prefix,
        })
    }
    fn acknowledge(&mut self, bytes: &[u8], ack: u64) -> Result<()> {
        ensure!(
            !bytes.is_empty()
                && bytes.len() <= self.chunk_size as usize
                && ack <= self.total
                && self.confirmed.checked_add(bytes.len() as u64) == Some(ack),
            "invalid acknowledgement"
        );
        self.hash.update(bytes);
        self.confirmed = ack;
        Ok(())
    }
    fn final_digest(&self) -> Result<String> {
        let hash = hex::encode(self.hash.clone().finalize());
        ensure!(
            self.confirmed == self.total
                && self
                    .expected
                    .as_ref()
                    .is_none_or(|v| v.eq_ignore_ascii_case(&hash)),
            "incomplete or changed source"
        );
        Ok(hash)
    }
}
fn validate_request(req: &CreateSessionRequest) -> Result<()> {
    path_guard::validate_single_name(&req.display_name)?;
    ensure!(
        !req.display_name.eq_ignore_ascii_case(".moondrop-staging")
            && !req.transfer_id.trim().is_empty()
            && req.transfer_id.len() <= 256
            && (1..=MAX_CHUNK).contains(&(req.chunk_size as usize)),
        "invalid transfer parameters"
    );
    ensure!(
        req.expected_sha256
            .as_ref()
            .is_none_or(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit())),
        "bad SHA-256"
    );
    Ok(())
}

impl PeerClient {
    pub async fn create_drop(
        &self,
        ticket: &str,
        request: &CreateSessionRequest,
        version: &str,
        store: &ResumeStore,
        prefix: Sha256,
    ) -> Result<DropSession> {
        validate_request(request)?;
        ensure!(!version.trim().is_empty(), "missing version");
        let reply = self
            .h2(
                ticket,
                Method::POST,
                SESSIONS,
                Some(serde_json::to_vec(request)?),
                65536,
            )
            .await?;
        DropSession::from_response(
            &self.route.peer.device_id,
            request,
            serde_json::from_slice(&reply)?,
            version,
            store,
            prefix,
        )
    }
    pub async fn upload_chunk(
        &self,
        ticket: &str,
        session: &mut DropSession,
        bytes: &[u8],
    ) -> Result<Checkpoint> {
        ensure!(
            session.key.peer == self.route.peer.device_id
                && !bytes.is_empty()
                && bytes.len() <= session.chunk_size as usize
                && bytes.len() as u64 <= session.total - session.confirmed,
            "invalid chunk"
        );
        let path = format!(
            "{SESSIONS}/{}/chunks?offset={}",
            session.key.session, session.confirmed
        );
        let reply = self
            .h2(ticket, Method::PUT, &path, Some(bytes.to_vec()), 65536)
            .await?;
        let ack: ChunkUploadResponse = serde_json::from_slice(&reply)?;
        session.acknowledge(bytes, ack.received_offset)?;
        Ok(session.checkpoint())
    }
    pub async fn complete_drop(
        &self,
        ticket: &str,
        session: DropSession,
    ) -> Result<CompleteSessionResponse> {
        ensure!(
            session.key.peer == self.route.peer.device_id,
            "wrong target"
        );
        let sha256 = session.final_digest()?;
        let path = format!("{SESSIONS}/{}/complete", session.key.session);
        let body = serde_json::to_vec(&CompleteSessionRequest {
            sha256: sha256.clone(),
        })?;
        let result: CompleteSessionResponse = serde_json::from_slice(
            &self
                .h2(ticket, Method::POST, &path, Some(body), 65536)
                .await?,
        )?;
        ensure!(
            result.bytes_written == session.total
                && result.sha256.eq_ignore_ascii_case(&sha256)
                && !result.landed_path.trim().is_empty(),
            "landing verification failed"
        );
        Ok(result)
    }
    pub async fn shared_list(&self, ticket: &str, path: &str) -> Result<SharedDriveListResponse> {
        if !path.is_empty() {
            path_guard::validate_relative_path(path)?;
        }
        let url = format!("/p2p/v1/shared/list?{}", query(path));
        Ok(serde_json::from_slice(
            &self.h2(ticket, Method::GET, &url, None, 2 << 20).await?,
        )?)
    }
    pub async fn shared_mkdir(&self, ticket: &str, path: &str) -> Result<()> {
        path_guard::validate_relative_path(path)?;
        let body = serde_json::to_vec(&SharedDriveMkdirRequest { path: path.into() })?;
        self.h2(
            ticket,
            Method::POST,
            "/p2p/v1/shared/mkdir",
            Some(body),
            65536,
        )
        .await?;
        Ok(())
    }
    /// Select transport before looking up a checkpoint. No stream operation
    /// can switch transports or repeat a partially delivered write.
    pub async fn shared_drive(&self, budget: Option<u16>) -> Result<SharedDriveClient, Failure> {
        let quic = match connect_quic(&self.route, SHARED_ALPN, None, budget).await {
            Ok(q) => Some(q),
            Err(e) if e.permits_fallback(Operation::BeforeWrite) => None,
            Err(e) => return Err(e),
        };
        Ok(SharedDriveClient {
            peer: self.clone(),
            quic,
        })
    }
}
fn query(path: &str) -> String {
    url::form_urlencoded::Serializer::new(String::new())
        .append_pair("path", path)
        .finish()
}
pub struct SharedDriveClient {
    peer: PeerClient,
    quic: Option<QuicSession>,
}
impl SharedDriveClient {
    pub fn protocol(&self) -> ResumeProtocol {
        if self.quic.is_some() {
            ResumeProtocol::SharedQuic
        } else {
            ResumeProtocol::SharedH2
        }
    }
    pub fn resume_key(&self, path: &str, version: &str, session: &str) -> ResumeKey {
        ResumeKey {
            peer: self.peer.route.peer.device_id.clone(),
            protocol: self.protocol(),
            object: path.into(),
            version: version.into(),
            session: session.into(),
        }
    }
    pub async fn read_at(
        &self,
        ticket: &str,
        path: &str,
        offset: u64,
        length: usize,
    ) -> Result<Vec<u8>, Failure> {
        if length == 0
            || length > MAX_CHUNK
            || offset.checked_add(length as u64).is_none()
            || path_guard::validate_relative_path(path).is_err()
        {
            return Err(ProtocolViolation);
        }
        let data = if let Some(q) = &self.quic {
            let op =
                serde_json::json!({"SharedGet":{"rel_path":path,"offset":offset,"length":length}});
            self.exchange(q, ticket, op, None, length).await?
        } else {
            let url = format!(
                "/p2p/v1/shared/file?{}&offset={offset}&length={length}",
                query(path)
            );
            self.peer
                .h2(ticket, Method::GET, &url, None, length)
                .await
                .map_err(|_| ProtocolViolation)?
        };
        if data.len() != length {
            return Err(ProtocolViolation);
        }
        Ok(data)
    }
    pub async fn write_at(
        &self,
        ticket: &str,
        path: &str,
        offset: u64,
        total: u64,
        bytes: &[u8],
    ) -> Result<u64, Failure> {
        let end = offset
            .checked_add(bytes.len() as u64)
            .ok_or(ProtocolViolation)?;
        if end > total
            || bytes.len() > MAX_CHUNK
            || (bytes.is_empty() && total != 0)
            || path_guard::validate_relative_path(path).is_err()
        {
            return Err(ProtocolViolation);
        }
        let preallocate = offset == 0;
        if let Some(q) = &self.quic {
            let op = serde_json::json!({"SharedPut":{"rel_path":path,"offset":offset,"length":bytes.len(),"total_size":total,"preallocate":preallocate}});
            self.exchange(q, ticket, op, Some(bytes), 0).await?;
        } else {
            let url = format!(
                "/p2p/v1/shared/file?{}&offset={offset}&total={total}&preallocate={preallocate}",
                query(path)
            );
            self.peer
                .h2(ticket, Method::PUT, &url, Some(bytes.to_vec()), 65536)
                .await
                .map_err(|_| OutcomeUnknown)?;
        }
        Ok(end)
    }
    async fn exchange(
        &self,
        q: &QuicSession,
        ticket: &str,
        op: serde_json::Value,
        body: Option<&[u8]>,
        limit: usize,
    ) -> Result<Vec<u8>, Failure> {
        let token = self.peer.route.token().map_err(|_| Cancelled)?;
        let header = serde_json::to_vec(&serde_json::json!({"ticket":ticket,"op":op}))
            .map_err(|_| ProtocolViolation)?;
        if ticket.is_empty() || header.len() > 16384 {
            return Err(ProtocolViolation);
        }
        let lost = if body.is_some() {
            OutcomeUnknown
        } else {
            TransportUnavailable
        };
        let transfer = async {
            let (mut tx, mut rx) = q
                .connection
                .open_bi()
                .await
                .map_err(|_| ProtocolViolation)?;
            tx.write_all(&(header.len() as u32).to_be_bytes())
                .await
                .map_err(|_| lost)?;
            tx.write_all(&header).await.map_err(|_| lost)?;
            if let Some(data) = body {
                tx.write_all(data).await.map_err(|_| lost)?;
            }
            tx.finish().map_err(|_| lost)?;
            let mut status = [0; 5];
            rx.read_exact(&mut status).await.map_err(|_| lost)?;
            let len = u32::from_be_bytes(status[1..].try_into().unwrap()) as usize;
            if len > 16384 || status[0] > 1 {
                return Err(ProtocolViolation);
            }
            rx.read_exact(&mut vec![0; len]).await.map_err(|_| lost)?;
            if status[0] != 0 {
                return Err(if body.is_some() {
                    OutcomeUnknown
                } else {
                    Denied
                });
            }
            rx.read_to_end(limit).await.map_err(|_| lost)
        };
        tokio::select! {biased;_=token.cancelled()=>Err(lost),r=timeout(Duration::from_secs(30),transfer)=>r.map_err(|_|lost)?}
    }
}
