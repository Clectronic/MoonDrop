//! Production Mode A v1. The host owns replay state, mTLS identity and policy.
//! Consume the challenge and JTI atomically before admitting a session.
use crate::{protocol::GridSize, ticket::Shell};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use russh::keys::ssh_encoding::base64::{Base64Unpadded, Encoding};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub const TERMINAL_TICKET_DOMAIN: &str = "moondrop-terminal-v1";
pub const TERMINAL_TICKET_PURPOSE: &str = "terminal";
pub const TERMINAL_TICKET_MAX_TTL_SECS: i64 = 60;
pub const EXPORTER_LABEL: &[u8] = b"EXPORTER-moondrop-terminal-v1";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ProductionTerminalTicketClaims {
    pub purpose: String,
    pub user_id: String,
    pub source_device_id: String,
    pub target_device_id: String,
    pub jti: String,
    pub iat: i64,
    pub exp: i64,
    pub revocation_gen: u64,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    #[error("malformed terminal ticket")]
    Malformed,
    #[error("invalid terminal ticket signature")]
    Signature,
    #[error("invalid terminal ticket purpose or identity")]
    Identity,
    #[error("invalid terminal ticket lifetime")]
    Lifetime,
    #[error("terminal ticket revoked")]
    Revoked,
    #[error("invalid terminal challenge")]
    Challenge,
}

// Use the locked base64ct codec via russh. Only translate the URL alphabet.
fn encode(bytes: &[u8]) -> String {
    Base64Unpadded::encode_string(bytes)
        .replace('+', "-")
        .replace('/', "_")
}

fn decode(input: &str) -> Result<Vec<u8>, Error> {
    if input.is_empty() || input.contains(['+', '/', '=']) {
        return Err(Error::Malformed);
    }
    Base64Unpadded::decode_vec(&input.replace('-', "+").replace('_', "/"))
        .map_err(|_| Error::Malformed)
}

fn signing_bytes(payload: &[u8]) -> Vec<u8> {
    [TERMINAL_TICKET_DOMAIN.as_bytes(), &[0], payload].concat()
}

fn sign_payload(key: &SigningKey, payload: &[u8]) -> String {
    let sig = key.sign(&signing_bytes(payload));
    format!(
        "{TERMINAL_TICKET_DOMAIN}.{}.{}",
        encode(payload),
        encode(&sig.to_bytes())
    )
}

pub fn sign_terminal_ticket(key: &SigningKey, claims: &ProductionTerminalTicketClaims) -> String {
    let payload = serde_json::to_vec(claims).expect("ticket fields are JSON scalars");
    sign_payload(key, &payload)
}

/// Verify the issuer signature over the exact received bytes. Bind the returned
/// source_device_id to the registered mTLS peer before looking up its proof key.
pub fn verify_terminal_ticket(
    key: &VerifyingKey,
    token: &str,
    expected_user_id: &str,
    expected_target_device_id: &str,
    min_revocation_gen: u64,
    now: i64,
) -> Result<ProductionTerminalTicketClaims, Error> {
    let mut parts = token.split('.');
    let (Some(TERMINAL_TICKET_DOMAIN), Some(data), Some(sig), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(Error::Malformed);
    };
    let payload = decode(data)?;
    let signature = Signature::from_slice(&decode(sig)?).map_err(|_| Error::Signature)?;
    key.verify_strict(&signing_bytes(&payload), &signature)
        .map_err(|_| Error::Signature)?;
    let claims: ProductionTerminalTicketClaims =
        serde_json::from_slice(&payload).map_err(|_| Error::Malformed)?;
    if claims.purpose != TERMINAL_TICKET_PURPOSE
        || claims.user_id != expected_user_id
        || claims.target_device_id != expected_target_device_id
        || [
            &claims.user_id,
            &claims.source_device_id,
            &claims.target_device_id,
            &claims.jti,
        ]
        .iter()
        .any(|s| s.trim().is_empty())
    {
        return Err(Error::Identity);
    }
    if claims.iat > now
        || now >= claims.exp
        || !claims
            .exp
            .checked_sub(claims.iat)
            .is_some_and(|ttl| (1..=TERMINAL_TICKET_MAX_TTL_SECS).contains(&ttl))
    {
        return Err(Error::Lifetime);
    }
    if claims.revocation_gen < min_revocation_gen {
        return Err(Error::Revoked);
    }
    Ok(claims)
}

pub fn compute_tls_binding(
    exporter: &[u8; 32],
    server_cert_sha256: &str,
    nonce: &[u8; 32],
) -> String {
    encode(
        &Sha256::new()
            .chain_update(b"moondrop-terminal-v1\0tls-bind\0")
            .chain_update(exporter)
            .chain_update(server_cert_sha256.as_bytes())
            .chain_update(nonce)
            .finalize(),
    )
}

pub fn compute_open_binding(
    nonce: &[u8; 32],
    exporter: &[u8; 32],
    ticket_raw: &str,
    shell_tag: u8,
    cols: u16,
    rows: u16,
) -> String {
    encode(
        &Sha256::new()
            .chain_update(b"moondrop-terminal-open-v1\0")
            .chain_update(nonce)
            .chain_update(exporter)
            .chain_update(Sha256::digest(ticket_raw.as_bytes()))
            .chain_update([shell_tag])
            .chain_update(cols.to_be_bytes())
            .chain_update(rows.to_be_bytes())
            .finalize(),
    )
}

fn proof_message(
    nonce: &[u8; 32],
    exporter: &[u8; 32],
    ticket_raw: &str,
    client_cert_sha256: &str,
    shell_tag: u8,
    cols: u16,
    rows: u16,
) -> Zeroizing<Vec<u8>> {
    let mut msg = Zeroizing::new(Vec::with_capacity(160 + client_cert_sha256.len()));
    msg.extend_from_slice(b"moondrop-terminal-open-v1\0proof\0");
    msg.extend_from_slice(nonce);
    msg.extend_from_slice(exporter);
    msg.extend_from_slice(&Sha256::digest(ticket_raw.as_bytes()));
    msg.extend_from_slice(client_cert_sha256.as_bytes());
    msg.push(shell_tag);
    msg.extend_from_slice(&cols.to_be_bytes());
    msg.extend_from_slice(&rows.to_be_bytes());
    msg
}

/// Returns (proof_pubkey_b64, proof_sig_b64).
#[allow(clippy::too_many_arguments)]
pub fn sign_terminal_open_proof(
    key: &SigningKey,
    nonce: &[u8; 32],
    exporter: &[u8; 32],
    ticket_raw: &str,
    client_cert_sha256: &str,
    shell_tag: u8,
    cols: u16,
    rows: u16,
) -> (String, String) {
    let msg = proof_message(
        nonce,
        exporter,
        ticket_raw,
        client_cert_sha256,
        shell_tag,
        cols,
        rows,
    );
    (
        encode(key.verifying_key().as_bytes()),
        encode(&key.sign(&msg).to_bytes()),
    )
}

/// The first argument MUST come from the authenticated device registry.
/// The peer's public key field is only an assertion checked against that key.
#[allow(clippy::too_many_arguments)]
pub fn verify_terminal_open_proof_with_trusted_key(
    trusted_proof_pubkey: &VerifyingKey,
    proof_pubkey_b64: &str,
    proof_sig_b64: &str,
    nonce: &[u8; 32],
    exporter: &[u8; 32],
    ticket_raw: &str,
    client_cert_sha256: &str,
    shell_tag: u8,
    cols: u16,
    rows: u16,
) -> bool {
    if proof_pubkey_b64 != encode(trusted_proof_pubkey.as_bytes())
        || proof_sig_b64.len() != 86
        || *exporter == [0; 32]
        || client_cert_sha256.trim().is_empty()
        || ticket_raw.is_empty()
        || !matches!(shell_tag, 1 | 2)
        || GridSize::new(cols, rows).is_err()
    {
        return false;
    }
    let Ok(raw) = decode(proof_sig_b64) else {
        return false;
    };
    let Ok(sig) = Signature::from_slice(&raw) else {
        return false;
    };
    let msg = proof_message(
        nonce,
        exporter,
        ticket_raw,
        client_cert_sha256,
        shell_tag,
        cols,
        rows,
    );
    trusted_proof_pubkey.verify_strict(&msg, &sig).is_ok()
}

#[derive(Serialize, Deserialize)]
pub struct PeerTerminalChallengeResponse {
    pub challenge_id: String,
    pub nonce_b64: String,
    pub tls_binding_b64: String,
    pub expires_at: i64,
}

#[derive(Serialize, Deserialize)]
pub struct PeerTerminalOpenRequest {
    pub ticket: String,
    pub challenge_id: String,
    pub nonce_b64: String,
    pub tls_binding_b64: String,
    pub open_binding_b64: String,
    pub proof_pubkey_b64: String,
    pub proof_sig_b64: String,
    pub shell: Shell,
    pub cols: u16,
    pub rows: u16,
}

impl PeerTerminalChallengeResponse {
    /// Build Open only after checking the live connection against the pinned server.
    #[allow(clippy::too_many_arguments)]
    pub fn into_open(
        self,
        now: i64,
        exporter: &[u8; 32],
        server_cert_sha256: &str,
        ticket: String,
        key: &SigningKey,
        client_cert_sha256: &str,
        shell: Shell,
        size: GridSize,
    ) -> Result<PeerTerminalOpenRequest, Error> {
        if self.expires_at <= now
            || self.challenge_id.trim().is_empty()
            || *exporter == [0; 32]
            || ticket.is_empty()
            || server_cert_sha256.trim().is_empty()
            || client_cert_sha256.trim().is_empty()
        {
            return Err(Error::Challenge);
        }
        let nonce: [u8; 32] = decode(&self.nonce_b64)
            .ok()
            .and_then(|v| v.try_into().ok())
            .ok_or(Error::Challenge)?;
        let tls_binding_b64 = compute_tls_binding(exporter, server_cert_sha256, &nonce);
        if self.tls_binding_b64 != tls_binding_b64 {
            return Err(Error::Challenge);
        }
        let (cols, rows) = (size.cols(), size.rows());
        let open_binding_b64 =
            compute_open_binding(&nonce, exporter, &ticket, shell.wire_tag(), cols, rows);
        let (proof_pubkey_b64, proof_sig_b64) = sign_terminal_open_proof(
            key,
            &nonce,
            exporter,
            &ticket,
            client_cert_sha256,
            shell.wire_tag(),
            cols,
            rows,
        );
        Ok(PeerTerminalOpenRequest {
            ticket,
            challenge_id: self.challenge_id,
            nonce_b64: self.nonce_b64,
            tls_binding_b64,
            open_binding_b64,
            proof_pubkey_b64,
            proof_sig_b64,
            shell,
            cols,
            rows,
        })
    }
}
