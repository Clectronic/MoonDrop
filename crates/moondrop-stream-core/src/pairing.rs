//! Transaction policy. A single owner serializes events per target. Transport,
//! interruptible I/O and atomic binding storage belong to the caller.
use crate::nvhttp::NvHttpError;
use base64::{engine::general_purpose::STANDARD, Engine};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Decode exactly one PEM leaf for the certificate provider. The provider
/// validates X.509 and extracts the original SubjectPublicKeyInfo DER.
pub fn decode_server_certificate(pem: &[u8]) -> Result<Vec<u8>, NvHttpError> {
    let invalid = || NvHttpError::ServerIdMismatch;
    let payload = std::str::from_utf8(pem)
        .map_err(|_| invalid())?
        .trim()
        .strip_prefix("-----BEGIN CERTIFICATE-----")
        .and_then(|s| s.strip_suffix("-----END CERTIFICATE-----"))
        .ok_or_else(invalid)?;
    let der = STANDARD
        .decode(payload.split_ascii_whitespace().collect::<String>())
        .map_err(|_| invalid())?;
    if der.is_empty() {
        return Err(invalid());
    }
    Ok(der)
}

/// Fields from the authenticated daemon's automatic pairing response.
#[derive(serde::Deserialize)]
pub struct HostPairResponse {
    pub paired: bool,
    pub permissions_granted: bool,
    pub capture_server_id: Option<String>,
}
impl HostPairResponse {
    pub fn parse(json: &[u8]) -> Result<Self, serde_json::Error> {
        serde_json::from_slice(json)
    }
    pub fn event(&self) -> PairEvent<'_> {
        PairEvent::HostComplete {
            paired: self.paired,
            permissions_granted: self.permissions_granted,
            capture_server_id: self.capture_server_id.as_deref(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignAlgorithm {
    RsaPkcs1v15Sha256,
    RsaPssSha256,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignPurpose {
    NvhttpPairChallenge,
    NvhttpsTlsHandshake,
}

/// Raw protocol bytes. The signer applies the selected digest exactly once.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SignRequest {
    pub key_ref: String,
    #[zeroize(skip)]
    pub purpose: SignPurpose,
    #[zeroize(skip)]
    pub algorithm: SignAlgorithm,
    pub message: Vec<u8>,
    pub generation: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SignerError {
    #[error("key unavailable")]
    KeyUnavailable,
    #[error("unsupported signing algorithm")]
    UnsupportedAlgorithm,
    #[error("authorization revoked or stale")]
    Unauthorized,
    #[error("signature failed")]
    Failed,
}

pub trait IdentitySigner: Send + Sync {
    fn certificate_chain_der(&self) -> Vec<Vec<u8>>;
    fn supported_algorithms(&self) -> Vec<SignAlgorithm>;
    fn sign(&self, req: &SignRequest) -> Result<Vec<u8>, SignerError>;
}

impl SignRequest {
    /// Invoke on the signing worker after checking the transaction deadline.
    /// The binding and purpose are supplied by the trusted session owner.
    pub fn delegate(
        &self,
        signer: &dyn IdentitySigner,
        key_ref: &str,
        purpose: SignPurpose,
        generation: u64,
    ) -> Result<Vec<u8>, SignerError> {
        if self.generation != generation
            || self.key_ref != key_ref
            || key_ref.is_empty()
            || self.purpose != purpose
        {
            return Err(SignerError::Unauthorized);
        }
        if (purpose == SignPurpose::NvhttpPairChallenge
            && self.algorithm != SignAlgorithm::RsaPkcs1v15Sha256)
            || !signer.supported_algorithms().contains(&self.algorithm)
        {
            return Err(SignerError::UnsupportedAlgorithm);
        }
        let signature = signer.sign(self)?;
        if signature.is_empty() {
            return Err(SignerError::Failed);
        }
        Ok(signature)
    }
}

/// Input must be the SubjectPublicKeyInfo DER of the actual peer leaf, as
/// extracted by the certificate provider. Never hash the entire certificate.
pub fn spki_server_id(spki_der: &[u8]) -> Result<String, NvHttpError> {
    if spki_der.is_empty() {
        return Err(NvHttpError::ServerIdMismatch);
    }
    Ok(format!("spki-{}", hex::encode(Sha256::digest(spki_der))))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairingState {
    Idle,
    Preflight,
    PairInitiated,
    DualBranchInFlight,
    Committing,
    Paired,
    Reconciling,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairFailure {
    Cancelled,
    Timeout,
    Conflict,
    IdentityMismatch,
    Denied,
    Protocol,
    Commit,
    ClockRegression,
}

/// Events carry the generation captured before dispatch. Preflight must come
/// from a pinned daemon after matching the target and checking authorization.
pub enum PairEvent<'a> {
    Start,
    Preflight {
        authorized: bool,
        capture_online: bool,
        credentials_configured: bool,
        capture_server_id: &'a str,
    },
    /// Only report this after write_all AND flush of /pair?phrase=getservercert.
    GetServerCertFlushed,
    ServerSpki(&'a [u8]),
    ProtocolComplete(bool),
    HostComplete {
        paired: bool,
        permissions_granted: bool,
        capture_server_id: Option<&'a str>,
    },
    CommitComplete(bool),
    HttpError(u16),
    Cancel,
    /// Guard before each exchange, signature, and storage operation, and at expiry.
    Check,
    /// All I/O joined, this transaction's partial grants reconciled and temporary keys removed.
    Reconciled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub enum PairAction {
    None,
    CheckPreflight,
    WriteGetServerCert,
    DispatchPinOnce,
    ContinueChallenge,
    Commit,
    /// Interrupt I/O, join both branches and reconcile by UUID/certificate.
    /// Conflict must never revoke another client's pending pairing.
    Reconcile(PairFailure),
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum PairStepError {
    StaleGeneration,
    InvalidTransition,
}

pub struct PairingStateMachine {
    state: PairingState,
    generation: u64,
    deadline_ms: u64,
    last_ms: u64,
    expected_id: String,
    verified: bool,
    protocol_ok: bool,
    host_ok: bool,
    failure: Option<PairFailure>,
}

impl PairingStateMachine {
    pub fn new(generation: u64, deadline_ms: u64) -> Self {
        Self {
            state: PairingState::Idle,
            generation,
            deadline_ms,
            last_ms: 0,
            expected_id: String::new(),
            verified: false,
            protocol_ok: false,
            host_ok: false,
            failure: None,
        }
    }
    pub fn state(&self) -> PairingState {
        self.state
    }
    pub fn failure(&self) -> Option<PairFailure> {
        self.failure
    }

    fn fail(&mut self, reason: PairFailure) -> PairAction {
        self.state = PairingState::Reconciling;
        self.failure = Some(reason);
        PairAction::Reconcile(reason)
    }

    fn join(&mut self) -> PairAction {
        if self.protocol_ok && self.host_ok {
            self.state = PairingState::Committing;
            PairAction::Commit
        } else {
            PairAction::None
        }
    }

    /// Check is only a permit when the result is Ok(PairAction::None).
    /// Cleanup remains possible after the original operation deadline.
    pub fn step(
        &mut self,
        generation: u64,
        now_ms: u64,
        event: PairEvent<'_>,
    ) -> Result<PairAction, PairStepError> {
        use PairEvent::*;
        use PairingState::*;
        if generation != self.generation {
            return Err(PairStepError::StaleGeneration);
        }
        if self.state == Reconciling && matches!(event, Reconciled) {
            self.state = Failed;
            return Ok(PairAction::None);
        }
        if matches!(self.state, Paired | Failed | Reconciling) {
            return Err(PairStepError::InvalidTransition);
        }
        if now_ms >= self.deadline_ms {
            return Ok(self.fail(PairFailure::Timeout));
        }
        if now_ms < self.last_ms {
            return Ok(self.fail(PairFailure::ClockRegression));
        }
        self.last_ms = now_ms;
        Ok(match (self.state, event) {
            (_, Cancel) => self.fail(PairFailure::Cancelled),
            (_, HttpError(409)) => self.fail(PairFailure::Conflict),
            (_, HttpError(_)) => self.fail(PairFailure::Protocol),
            (_, Check) => PairAction::None,
            (Idle, Start) => {
                self.state = PairingState::Preflight;
                PairAction::CheckPreflight
            }
            (
                PairingState::Preflight,
                PairEvent::Preflight {
                    authorized,
                    capture_online,
                    credentials_configured,
                    capture_server_id,
                },
            ) => {
                if !(authorized && capture_online && credentials_configured) {
                    self.fail(PairFailure::Denied)
                } else if !capture_server_id.strip_prefix("spki-").is_some_and(|id| {
                    id.len() == 64
                        && id
                            .bytes()
                            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
                }) {
                    self.fail(PairFailure::IdentityMismatch)
                } else {
                    self.expected_id = capture_server_id.into();
                    self.state = PairInitiated;
                    PairAction::WriteGetServerCert
                }
            }
            (PairInitiated, GetServerCertFlushed) => {
                self.state = DualBranchInFlight;
                PairAction::DispatchPinOnce
            }
            (DualBranchInFlight, ServerSpki(der)) if !self.verified => {
                if spki_server_id(der).is_ok_and(|id| id == self.expected_id) {
                    self.verified = true;
                    PairAction::ContinueChallenge
                } else {
                    self.fail(PairFailure::IdentityMismatch)
                }
            }
            (DualBranchInFlight, ProtocolComplete(ok)) if !self.protocol_ok => {
                if !ok || !self.verified {
                    self.fail(PairFailure::Protocol)
                } else {
                    self.protocol_ok = true;
                    self.join()
                }
            }
            (
                DualBranchInFlight,
                HostComplete {
                    paired,
                    permissions_granted,
                    capture_server_id,
                },
            ) if !self.host_ok => {
                if capture_server_id.is_some_and(|id| id != self.expected_id) {
                    self.fail(PairFailure::IdentityMismatch)
                } else if !(paired && permissions_granted) {
                    self.fail(PairFailure::Denied)
                } else {
                    self.host_ok = true;
                    self.join()
                }
            }
            (Committing, CommitComplete(true)) => {
                self.state = Paired;
                PairAction::None
            }
            (Committing, CommitComplete(false)) => self.fail(PairFailure::Commit),
            _ => return Err(PairStepError::InvalidTransition),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use PairEvent::*;
    fn begin() -> PairingStateMachine {
        let mut s = PairingStateMachine::new(1, 100);
        assert_eq!(
            s.step(1, 1, GetServerCertFlushed),
            Err(PairStepError::InvalidTransition)
        );
        assert_eq!(s.step(1, 1, Start), Ok(PairAction::CheckPreflight));
        let id = spki_server_id(b"abc").unwrap();
        assert_eq!(
            id,
            "spki-ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            s.step(
                1,
                2,
                Preflight {
                    authorized: true,
                    capture_online: true,
                    credentials_configured: true,
                    capture_server_id: &id
                }
            ),
            Ok(PairAction::WriteGetServerCert)
        );
        assert_eq!(
            s.step(1, 3, GetServerCertFlushed),
            Ok(PairAction::DispatchPinOnce)
        );
        assert_eq!(
            s.step(1, 4, GetServerCertFlushed),
            Err(PairStepError::InvalidTransition)
        );
        s
    }
    fn host(grant: bool) -> PairEvent<'static> {
        HostComplete {
            paired: true,
            permissions_granted: grant,
            capture_server_id: None,
        }
    }

    #[test]
    fn external_signer_receives_original_message_only_for_authorized_use() {
        struct Mock;
        impl IdentitySigner for Mock {
            fn certificate_chain_der(&self) -> Vec<Vec<u8>> {
                vec![vec![1]]
            }
            fn supported_algorithms(&self) -> Vec<SignAlgorithm> {
                vec![
                    SignAlgorithm::RsaPkcs1v15Sha256,
                    SignAlgorithm::RsaPssSha256,
                ]
            }
            fn sign(&self, req: &SignRequest) -> Result<Vec<u8>, SignerError> {
                assert_eq!(req.message, b"original");
                Ok(vec![1])
            }
        }
        let pair = SignPurpose::NvhttpPairChallenge;
        let tls = SignPurpose::NvhttpsTlsHandshake;
        let mut req = SignRequest {
            key_ref: "binding".into(),
            purpose: pair,
            algorithm: SignAlgorithm::RsaPkcs1v15Sha256,
            message: b"original".to_vec(),
            generation: 1,
        };
        assert_eq!(req.delegate(&Mock, "binding", pair, 1), Ok(vec![1]));
        assert_eq!(
            req.delegate(&Mock, "binding", tls, 1),
            Err(SignerError::Unauthorized)
        );
        assert_eq!(
            req.delegate(&Mock, "other", pair, 1),
            Err(SignerError::Unauthorized)
        );
        assert_eq!(
            req.delegate(&Mock, "binding", pair, 2),
            Err(SignerError::Unauthorized)
        );
        req.algorithm = SignAlgorithm::RsaPssSha256;
        assert_eq!(
            req.delegate(&Mock, "binding", pair, 1),
            Err(SignerError::UnsupportedAlgorithm)
        );
        req.purpose = tls;
        assert_eq!(req.delegate(&Mock, "binding", tls, 1), Ok(vec![1]));
    }

    #[test]
    fn preflight_and_grants_fail_closed() {
        let mut s = PairingStateMachine::new(1, 100);
        assert_eq!(s.step(1, 1, Start), Ok(PairAction::CheckPreflight));
        assert_eq!(
            s.step(
                1,
                2,
                Preflight {
                    authorized: true,
                    capture_online: true,
                    credentials_configured: true,
                    capture_server_id: ""
                }
            ),
            Ok(PairAction::Reconcile(PairFailure::IdentityMismatch))
        );
        assert!(HostPairResponse::parse(br#"{"paired":true}"#).is_err());
        let host =
            HostPairResponse::parse(br#"{"paired":true,"permissions_granted":false}"#).unwrap();
        assert_eq!(
            begin().step(1, 5, host.event()),
            Ok(PairAction::Reconcile(PairFailure::Denied))
        );
        assert!(decode_server_certificate(b"-----BEGIN CERTIFICATE-----YQ==-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----Yg==-----END CERTIFICATE-----").is_err());
    }

    #[test]
    fn joins_in_both_orders_after_identity_proof() {
        for host_first in [false, true] {
            let mut s = begin();
            if host_first {
                assert_eq!(s.step(1, 5, host(true)), Ok(PairAction::None));
            }
            assert_eq!(
                s.step(1, 6, ServerSpki(b"abc")),
                Ok(PairAction::ContinueChallenge)
            );
            let mut action = s.step(1, 7, ProtocolComplete(true));
            if !host_first {
                assert_eq!(action, Ok(PairAction::None));
                action = s.step(1, 8, host(true));
            }
            assert_eq!(action, Ok(PairAction::Commit));
            assert_eq!(s.step(1, 9, CommitComplete(true)), Ok(PairAction::None));
            assert_eq!(s.state(), PairingState::Paired);
            assert!(s.step(1, 10, Cancel).is_err());
        }
    }

    #[test]
    fn partial_failure_conflict_timeout_and_cancel_reconcile_once() {
        for (time, event, reason) in [
            (7, Cancel, PairFailure::Cancelled),
            (100, Check, PairFailure::Timeout),
            (7, HttpError(409), PairFailure::Conflict),
            (7, host(false), PairFailure::Denied),
            (
                7,
                HostComplete {
                    paired: false,
                    permissions_granted: true,
                    capture_server_id: None,
                },
                PairFailure::Denied,
            ),
            (
                7,
                HostComplete {
                    paired: true,
                    permissions_granted: true,
                    capture_server_id: Some("other"),
                },
                PairFailure::IdentityMismatch,
            ),
        ] {
            let mut s = begin();
            assert_eq!(
                s.step(1, 5, ServerSpki(b"abc")),
                Ok(PairAction::ContinueChallenge)
            );
            assert_eq!(s.step(1, 6, ProtocolComplete(true)), Ok(PairAction::None));
            assert_eq!(s.step(2, 111, Cancel), Err(PairStepError::StaleGeneration));
            assert_eq!(s.step(1, time, event), Ok(PairAction::Reconcile(reason)));
            assert_eq!(s.state(), PairingState::Reconciling);
            assert!(s.step(1, 120, Start).is_err());
            assert_eq!(s.step(1, 121, Reconciled), Ok(PairAction::None));
            assert_eq!(s.state(), PairingState::Failed);
        }
    }

    #[test]
    fn no_identity_bypass_or_late_commit() {
        let mut s = begin();
        assert_eq!(
            s.step(1, 5, ServerSpki(b"wrong")),
            Ok(PairAction::Reconcile(PairFailure::IdentityMismatch))
        );
        let mut s = begin();
        assert_eq!(
            s.step(1, 5, ProtocolComplete(true)),
            Ok(PairAction::Reconcile(PairFailure::Protocol))
        );
        let mut s = begin();
        assert_eq!(
            s.step(1, 5, ServerSpki(b"abc")),
            Ok(PairAction::ContinueChallenge)
        );
        assert_eq!(s.step(1, 6, host(true)), Ok(PairAction::None));
        assert_eq!(s.step(1, 7, ProtocolComplete(true)), Ok(PairAction::Commit));
        assert_eq!(
            s.step(1, 100, CommitComplete(true)),
            Ok(PairAction::Reconcile(PairFailure::Timeout))
        );
    }
}
