//! TLS identities, exact leaf certificate pins, and account-scoped transfer & terminal tickets.
pub use crate::protocol::Capability;
use anyhow::{anyhow, bail, ensure, Context, Result};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD as B64},
    Engine,
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hmac::{Hmac, Mac};
use rustls::{
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{verify_tls12_signature, verify_tls13_signature, WebPkiSupportedAlgorithms},
    pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer, ServerName, UnixTime},
    CertificateError, ClientConfig, DigitallySignedStruct, Error, ServerConfig, SignatureScheme,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{fs, io::Write, path::Path, sync::Arc};
use subtle::{Choice, ConstantTimeEq};

// rustls 0.23.48 deprecated the ring provider for lack of post-quantum
// key exchange. MoonDrop v1 explicitly uses ring on both sides.
#[expect(deprecated, reason = "ring is the selected v1 TLS provider")]
fn ring_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

pub struct GeneratedCert {
    pub cert_pem: String,
    pub key_pem: String,
    pub fingerprint_sha256: String,
}

/// Issue a self-signed leaf for the loopback aliases and additional DNS or IP SANs.
pub fn generate_self_signed_cert(extra_sans: &[String]) -> Result<GeneratedCert> {
    let mut sans = vec!["localhost".into(), "127.0.0.1".into(), "::1".into()];
    sans.extend_from_slice(extra_sans);
    let identity = rcgen::generate_simple_self_signed(sans)?;
    Ok(GeneratedCert {
        cert_pem: identity.cert.pem(),
        key_pem: identity.signing_key.serialize_pem(),
        fingerprint_sha256: hex::encode(Sha256::digest(identity.cert.der())),
    })
}

pub fn cert_pem_fingerprint_sha256(cert_pem: &str) -> Result<String> {
    let leaf = CertificateDer::from_pem_slice(cert_pem.as_bytes())?;
    Ok(hex::encode(Sha256::digest(leaf.as_ref())))
}

/// Never silently replace a partial or mismatched identity (it may already be pinned).
pub fn load_or_generate_cert(
    cert_path: impl AsRef<Path>,
    key_path: impl AsRef<Path>,
) -> Result<GeneratedCert> {
    let (cert_path, key_path) = (cert_path.as_ref(), key_path.as_ref());
    ensure!(
        cert_path != key_path,
        "certificate and key paths must differ"
    );
    if cert_path.try_exists()? || key_path.try_exists()? {
        let cert_pem = fs::read_to_string(cert_path)?;
        let key_pem = fs::read_to_string(key_path)?;
        build_server_tls_config(&cert_pem, &key_pem)?;
        return Ok(GeneratedCert {
            fingerprint_sha256: cert_pem_fingerprint_sha256(&cert_pem)?,
            cert_pem,
            key_pem,
        });
    }
    for parent in [cert_path.parent(), key_path.parent()]
        .into_iter()
        .flatten()
    {
        fs::create_dir_all(parent)?;
    }
    let identity = generate_self_signed_cert(&[])?;
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(key_path)?
        .write_all(identity.key_pem.as_bytes())?;
    opts.open(cert_path)?
        .write_all(identity.cert_pem.as_bytes())?;
    Ok(identity)
}

/// Trust only out-of-band leaf pins. Proof of key possession is still verified by ring.
#[derive(Debug)]
pub struct PinnedCertVerifier {
    pins: Vec<[u8; 32]>,
    algorithms: WebPkiSupportedAlgorithms,
}

impl PinnedCertVerifier {
    pub fn new(fingerprints: impl IntoIterator<Item = impl AsRef<str>>) -> Result<Self> {
        let mut pins = Vec::new();
        for fp in fingerprints {
            let mut digest = [0; 32];
            hex::decode_to_slice(fp.as_ref(), &mut digest).context("invalid SHA-256 pin")?;
            pins.push(digest);
        }
        ensure!(!pins.is_empty(), "at least one certificate pin is required");
        let algorithms = ring_provider().signature_verification_algorithms;
        Ok(Self { pins, algorithms })
    }
}

impl ServerCertVerifier for PinnedCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let actual = Sha256::digest(end_entity.as_ref());
        let matched = self.pins.iter().fold(Choice::from(0), |ok, pin| {
            ok | pin.as_slice().ct_eq(&actual[..])
        });
        if bool::from(matched) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(msg, cert, sig, &self.algorithms)
    }
    fn verify_tls13_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(msg, cert, sig, &self.algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

fn alpn() -> Vec<Vec<u8>> {
    vec![b"h2".to_vec(), b"http/1.1".to_vec()]
}

pub fn build_server_tls_config(cert_pem: &str, key_pem: &str) -> Result<ServerConfig> {
    server_tls(cert_pem, key_pem, rustls::DEFAULT_VERSIONS)
}

/// Peer transfers require TLS 1.3 even when other workspace clients enable TLS 1.2.
pub fn build_peer_server_tls_config(cert_pem: &str, key_pem: &str) -> Result<ServerConfig> {
    server_tls(cert_pem, key_pem, &[&rustls::version::TLS13])
}

fn server_tls(
    cert_pem: &str,
    key_pem: &str,
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> Result<ServerConfig> {
    let chain =
        CertificateDer::pem_slice_iter(cert_pem.as_bytes()).collect::<Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes())?;
    let mut server = ServerConfig::builder_with_provider(ring_provider())
        .with_protocol_versions(versions)?
        .with_no_client_auth()
        .with_single_cert(chain, key)?;
    server.alpn_protocols = alpn();
    Ok(server)
}

pub fn build_pinned_client_tls_config(
    fingerprints: impl IntoIterator<Item = impl AsRef<str>>,
) -> Result<ClientConfig> {
    pinned_tls(fingerprints, rustls::DEFAULT_VERSIONS)
}

/// A peer client must never negotiate an older version with a pinned server.
pub fn build_pinned_peer_tls_config(
    fingerprints: impl IntoIterator<Item = impl AsRef<str>>,
) -> Result<ClientConfig> {
    pinned_tls(fingerprints, &[&rustls::version::TLS13])
}

fn pinned_tls(
    fingerprints: impl IntoIterator<Item = impl AsRef<str>>,
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> Result<ClientConfig> {
    let verifier = PinnedCertVerifier::new(fingerprints)?;
    let mut client = ClientConfig::builder_with_provider(ring_provider())
        .with_protocol_versions(versions)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    client.alpn_protocols = alpn();
    Ok(client)
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TransferTicketClaims {
    pub account_id: String,
    pub source_device_id: String,
    pub target_device_id: String,
    pub exp: i64,
    pub nonce: String,
}

type Hmac256 = Hmac<Sha256>;

fn ticket_payload(claims: &TransferTicketClaims) -> Vec<u8> {
    serde_json::to_vec(claims).expect("ticket fields are infallible JSON scalars")
}

/// Sign the raw JSON payload. Both wire components use unpadded base64url.
pub fn sign_transfer_ticket_ed25519(key: &SigningKey, claims: &TransferTicketClaims) -> String {
    let payload = ticket_payload(claims);
    let sig = key.sign(&payload);
    format!(
        "ed25519.{}.{}",
        B64.encode(payload),
        B64.encode(sig.to_bytes())
    )
}

/// Offline mode requires a high-entropy, account-specific shared secret.
pub fn sign_transfer_ticket_hmac(secret: &str, claims: &TransferTicketClaims) -> String {
    let payload = ticket_payload(claims);
    let mut mac = Hmac256::new_from_slice(secret.as_bytes()).expect("HMAC accepts any key length");
    mac.update(&payload);
    format!(
        "hmac.{}.{}",
        B64.encode(payload),
        B64.encode(mac.finalize().into_bytes())
    )
}

pub fn verify_transfer_ticket_ed25519(
    key: &VerifyingKey,
    token: &str,
    account: &str,
    target: &str,
    now: i64,
) -> Result<TransferTicketClaims> {
    verify_transfer_ticket(Some(key), None, token, account, target, now)
}

pub fn verify_transfer_ticket_hmac(
    secret: &str,
    token: &str,
    account: &str,
    target: &str,
    now: i64,
) -> Result<TransferTicketClaims> {
    verify_transfer_ticket(None, Some(secret), token, account, target, now)
}

/// Pass None for the shared secret to disable offline tickets. An invalid
/// Ed25519 signature never causes a retry under a different algorithm.
pub fn verify_transfer_ticket(
    key: Option<&VerifyingKey>,
    secret: Option<&str>,
    token: &str,
    expected_account_id: &str,
    expected_target_device_id: &str,
    now: i64,
) -> Result<TransferTicketClaims> {
    let mut parts = token.split('.');
    let (Some(alg), Some(data), Some(sig), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        bail!("malformed ticket")
    };
    let payload = B64.decode(data)?;
    let signature = B64.decode(sig)?;
    match alg {
        "ed25519" => key
            .context("missing ticket key")?
            .verify_strict(&payload, &Signature::from_slice(&signature)?)?,
        "hmac" => {
            let secret = secret
                .filter(|s| !s.is_empty())
                .context("offline tickets disabled")?;
            let mut mac = Hmac256::new_from_slice(secret.as_bytes())?;
            mac.update(&payload);
            mac.verify_slice(&signature)
                .map_err(|_| anyhow!("invalid ticket MAC"))?;
        }
        _ => bail!("unsupported ticket algorithm"),
    }
    let claims: TransferTicketClaims = serde_json::from_slice(&payload)?;
    ensure!(claims.exp > now, "expired ticket");
    ensure!(
        claims.account_id == expected_account_id
            && claims.target_device_id == expected_target_device_id,
        "ticket account or target mismatch"
    );
    ensure!(
        !claims.source_device_id.is_empty() && !claims.nonce.is_empty(),
        "incomplete ticket"
    );
    Ok(claims)
}

/// Cryptographic domain separator for Ed25519 terminal tickets.
pub const TERMINAL_TICKET_DOMAIN: &str = "moondrop-terminal-v1";
pub const TERMINAL_TICKET_PURPOSE: &str = "terminal";
pub const TERMINAL_TICKET_MAX_TTL_SECS: i64 = 60;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TerminalTicketClaims {
    pub purpose: String,
    pub user_id: String,
    pub source_device_id: String,
    pub target_device_id: String,
    pub jti: String,
    pub iat: i64,
    pub exp: i64,
    pub revocation_gen: u64,
}

fn terminal_ticket_payload(claims: &TerminalTicketClaims) -> Vec<u8> {
    serde_json::to_vec(claims).expect("terminal ticket fields are infallible JSON scalars")
}

fn signing_bytes(domain: &str, payload: &[u8]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(domain.len() + 1 + payload.len());
    msg.extend_from_slice(domain.as_bytes());
    msg.push(0);
    msg.extend_from_slice(payload);
    msg
}

/// Sign a domain-separated Ed25519 terminal ticket. Both the wire prefix and
/// signed message bytes are bound to `TERMINAL_TICKET_DOMAIN` so a transfer
/// ticket can never verify as a terminal ticket or vice versa.
pub fn sign_terminal_ticket(key: &SigningKey, claims: &TerminalTicketClaims) -> String {
    let payload = terminal_ticket_payload(claims);
    let signing_bytes = signing_bytes(TERMINAL_TICKET_DOMAIN, &payload);
    let sig = key.sign(&signing_bytes);
    format!(
        "{TERMINAL_TICKET_DOMAIN}.{}.{}",
        B64.encode(&payload),
        B64.encode(sig.to_bytes())
    )
}

/// Verify a domain-separated Ed25519 terminal ticket, enforcing:
/// - exact `TERMINAL_TICKET_DOMAIN` prefix and domain-separated signature
/// - `purpose == "terminal"`
/// - matching `user_id` and `target_device_id` and non-empty `source_device_id` / `jti`
/// - `iat <= now < exp` with bounded lifetime `1..=60` seconds
/// - `revocation_gen >= min_revocation_gen`
pub fn verify_terminal_ticket(
    key: &VerifyingKey,
    token: &str,
    expected_user_id: &str,
    expected_target_device_id: &str,
    min_revocation_gen: u64,
    now: i64,
) -> Result<TerminalTicketClaims> {
    let (payload, signature) = decode_ticket(token, TERMINAL_TICKET_DOMAIN)?;
    let signing_bytes = signing_bytes(TERMINAL_TICKET_DOMAIN, &payload);
    key.verify_strict(&signing_bytes, &Signature::from_slice(&signature)?)?;
    let claims: TerminalTicketClaims = serde_json::from_slice(&payload)?;
    ensure!(
        claims.purpose == TERMINAL_TICKET_PURPOSE,
        "invalid terminal ticket purpose"
    );
    ensure!(
        claims.user_id == expected_user_id && claims.target_device_id == expected_target_device_id,
        "terminal ticket user or target mismatch"
    );
    ensure!(
        !claims.user_id.trim().is_empty()
            && !claims.source_device_id.trim().is_empty()
            && !claims.target_device_id.trim().is_empty()
            && !claims.jti.trim().is_empty(),
        "incomplete terminal ticket"
    );
    ensure!(claims.iat <= now, "terminal ticket issued in the future");
    ensure!(claims.exp > now, "expired terminal ticket");
    let ttl = claims
        .exp
        .checked_sub(claims.iat)
        .context("invalid terminal ticket lifetime")?;
    ensure!(
        (1..=TERMINAL_TICKET_MAX_TTL_SECS).contains(&ttl),
        "terminal ticket TTL exceeds 60s limit"
    );
    ensure!(
        claims.revocation_gen >= min_revocation_gen,
        "terminal ticket revoked"
    );
    Ok(claims)
}

/// Device keys use standard padded base64, unlike the two ticket segments.
pub fn validate_proof_pubkey_b64(encoded: &str) -> Result<()> {
    ensure!(encoded.len() == 44, "invalid proof key length");
    let bytes: [u8; 32] = STANDARD
        .decode(encoded)?
        .try_into()
        .map_err(|_| anyhow!("invalid proof key length"))?;
    let key = VerifyingKey::from_bytes(&bytes)?;
    ensure!(!key.is_weak(), "weak proof key");
    Ok(())
}

pub const CAPABILITY_TICKET_DOMAIN: &str = "moondrop-cap-v2";
pub const CAPABILITY_TICKET_MAX_TTL_SECS: i64 = 300;
pub const OFFLINE_FILE_LEASE_DOMAIN: &str = "moondrop-offline-file-v1";
pub const OFFLINE_FILE_LEASE_MAX_TTL_SECS: i64 = 600;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ScopedTicketClaims {
    pub version: u8,
    pub account_id: String,
    pub source_device_id: String,
    pub target_device_id: String,
    pub scopes: Vec<Capability>,
    pub iat: i64,
    pub exp: i64,
    pub jti: String,
    pub revocation_gen: u64,
    pub policy_gen: u64,
    #[serde(default)]
    pub source_proof_pubkey_b64: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OfflineFileLeaseClaims {
    pub account_id: String,
    pub source_device_id: String,
    pub target_device_id: String,
    pub scopes: Vec<Capability>,
    pub iat: i64,
    pub exp: i64,
    pub nonce: String,
    pub revocation_gen: u64,
}

fn validate_fields(
    ids: [&str; 4],
    scopes: &[Capability],
    iat: i64,
    exp: i64,
    max_ttl: i64,
) -> Result<()> {
    ensure!(
        ids.iter().all(|s| !s.trim().is_empty()),
        "incomplete ticket"
    );
    ensure!(!scopes.is_empty(), "empty ticket scopes");
    ensure!(
        scopes
            .iter()
            .enumerate()
            .all(|(i, s)| !scopes[..i].contains(s)),
        "duplicate ticket scope"
    );
    let ttl = exp.checked_sub(iat).context("invalid ticket lifetime")?;
    ensure!((1..=max_ttl).contains(&ttl), "invalid ticket lifetime");
    Ok(())
}

impl ScopedTicketClaims {
    /// A mixed ticket inherits the shortest permitted lifetime.
    pub fn max_ttl_secs(scopes: &[Capability]) -> i64 {
        if scopes.contains(&Capability::TerminalOpen) {
            TERMINAL_TICKET_MAX_TTL_SECS
        } else {
            CAPABILITY_TICKET_MAX_TTL_SECS
        }
    }

    fn validate(&self) -> Result<()> {
        ensure!(self.version == 2, "invalid capability ticket version");
        if let Some(key) = &self.source_proof_pubkey_b64 {
            validate_proof_pubkey_b64(key)?;
        } else {
            ensure!(
                !self.scopes.iter().any(|s| s.requires_online_authority()),
                "online scope requires a registered proof key"
            );
        }
        validate_fields(
            [
                &self.account_id,
                &self.source_device_id,
                &self.target_device_id,
                &self.jti,
            ],
            &self.scopes,
            self.iat,
            self.exp,
            Self::max_ttl_secs(&self.scopes),
        )
    }
}

impl OfflineFileLeaseClaims {
    fn validate(&self) -> Result<()> {
        ensure!(
            self.scopes.iter().all(|s| !s.requires_online_authority()),
            "online-only scope in offline lease"
        );
        validate_fields(
            [
                &self.account_id,
                &self.source_device_id,
                &self.target_device_id,
                &self.nonce,
            ],
            &self.scopes,
            self.iat,
            self.exp,
            OFFLINE_FILE_LEASE_MAX_TTL_SECS,
        )
    }
}

fn decode_ticket(token: &str, domain: &str) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut parts = token.split('.');
    let (Some(prefix), Some(data), Some(sig), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        bail!("malformed ticket")
    };
    ensure!(prefix == domain, "invalid ticket domain");
    Ok((B64.decode(data)?, B64.decode(sig)?))
}

pub fn sign_capability_ticket(key: &SigningKey, claims: &ScopedTicketClaims) -> Result<String> {
    claims.validate()?;
    let payload = serde_json::to_vec(claims)?;
    let sig = key.sign(&signing_bytes(CAPABILITY_TICKET_DOMAIN, &payload));
    Ok(format!(
        "{CAPABILITY_TICKET_DOMAIN}.{}.{}",
        B64.encode(payload),
        B64.encode(sig.to_bytes())
    ))
}

/// The caller must also match the authenticated source, current host policy
/// and proof, and consume the JTI for operations requiring replay protection.
pub fn verify_capability_ticket(
    key: &VerifyingKey,
    token: &str,
    expected_account_id: &str,
    expected_target_device_id: &str,
    required_scope: Capability,
    min_revocation_gen: u64,
    now: i64,
) -> Result<ScopedTicketClaims> {
    let (payload, sig) = decode_ticket(token, CAPABILITY_TICKET_DOMAIN)?;
    key.verify_strict(
        &signing_bytes(CAPABILITY_TICKET_DOMAIN, &payload),
        &Signature::from_slice(&sig)?,
    )?;
    let claims: ScopedTicketClaims = serde_json::from_slice(&payload)?;
    claims.validate()?;
    ensure!(
        claims.account_id == expected_account_id
            && claims.target_device_id == expected_target_device_id,
        "ticket account or target mismatch"
    );
    ensure!(
        claims.iat <= now && now < claims.exp,
        "ticket outside validity period"
    );
    ensure!(
        claims.revocation_gen >= min_revocation_gen,
        "ticket revoked"
    );
    ensure!(
        claims.scopes.contains(&required_scope),
        "missing capability"
    );
    Ok(claims)
}

fn lease_mac(secret: &str, payload: &[u8]) -> Result<Hmac256> {
    ensure!(!secret.trim().is_empty(), "offline leases disabled");
    let mut mac = Hmac256::new_from_slice(secret.as_bytes())?;
    mac.update(OFFLINE_FILE_LEASE_DOMAIN.as_bytes());
    mac.update(&[0]);
    mac.update(payload);
    Ok(mac)
}

pub fn sign_offline_file_lease(secret: &str, claims: &OfflineFileLeaseClaims) -> Result<String> {
    claims.validate()?;
    let payload = serde_json::to_vec(claims)?;
    let mac = lease_mac(secret, &payload)?.finalize().into_bytes();
    Ok(format!(
        "{OFFLINE_FILE_LEASE_DOMAIN}.{}.{}",
        B64.encode(payload),
        B64.encode(mac)
    ))
}

/// An account MAC alone does not authenticate an individual device. Check
/// the live peer identity, active membership and local file policy separately.
pub fn verify_offline_file_lease(
    secret: &str,
    token: &str,
    expected_account_id: &str,
    expected_target_device_id: &str,
    required_scope: Capability,
    min_revocation_gen: u64,
    now: i64,
) -> Result<OfflineFileLeaseClaims> {
    let (payload, sig) = decode_ticket(token, OFFLINE_FILE_LEASE_DOMAIN)?;
    lease_mac(secret, &payload)?
        .verify_slice(&sig)
        .map_err(|_| anyhow!("invalid lease MAC"))?;
    let claims: OfflineFileLeaseClaims = serde_json::from_slice(&payload)?;
    claims.validate()?;
    ensure!(
        claims.account_id == expected_account_id
            && claims.target_device_id == expected_target_device_id,
        "lease account or target mismatch"
    );
    ensure!(
        claims.iat <= now && now < claims.exp,
        "lease outside validity period"
    );
    ensure!(claims.revocation_gen >= min_revocation_gen, "lease revoked");
    ensure!(
        claims.scopes.contains(&required_scope),
        "missing capability"
    );
    Ok(claims)
}
