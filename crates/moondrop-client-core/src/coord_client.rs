use anyhow::{ensure, Result};
use moondrop_core::{
    config::CoordRole,
    crypto::{self, OfflineFileLeaseClaims},
    protocol::*,
};
use reqwest::{Client, Method, Response};
use serde::de::DeserializeOwned;
use std::time::Duration;
use url::Url;
use uuid::Uuid;

pub fn android_registration(
    name: String,
    id: Option<String>,
    cert_sha256: String,
    proof_pubkey_b64: String,
) -> Result<DeviceRegisterRequest> {
    crypto::validate_proof_pubkey_b64(&proof_pubkey_b64)?;
    crypto::PinnedCertVerifier::new([&cert_sha256])?;
    ensure!(!name.trim().is_empty(), "missing name");
    Ok(DeviceRegisterRequest {
        device_id: id,
        name,
        os: "Android".into(),
        cert_sha256,
        proof_pubkey_b64: Some(proof_pubkey_b64),
        capabilities: Some(DeviceCapabilities::android_controller_v1()),
        transfer_port: 0,
        allow_control: false,
        allow_file_drop: false,
        wol_enabled: false,
    })
}

pub struct OfflineFileLease {
    pub claims: OfflineFileLeaseClaims,
    pub token: String,
}
impl OfflineFileLease {
    pub fn issue(secret: &str, mut claims: OfflineFileLeaseClaims) -> Result<Self> {
        ensure!(
            claims.scopes.iter().all(|s| !s.requires_online_authority()),
            "online scope"
        );
        claims.nonce = Uuid::new_v4().to_string();
        // Shared validator enforces both TTL bounds, unique scopes and non-empty identities.
        let token = crypto::sign_offline_file_lease(secret, &claims)?;
        Ok(Self { claims, token })
    }
}

pub(crate) async fn bounded(mut response: Response, limit: usize) -> Result<Vec<u8>> {
    ensure!(
        response.content_length().is_none_or(|n| n <= limit as u64),
        "response too large"
    );
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|e| e.without_url())? {
        ensure!(chunk.len() <= limit - body.len(), "response too large");
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}
async fn decode<T: DeserializeOwned>(r: Response) -> Result<T> {
    ensure!(r.status().is_success(), "coordinator status {}", r.status());
    Ok(serde_json::from_slice(&bounded(r, 2 << 20).await?)?)
}
#[derive(serde::Deserialize)]
struct Health {
    #[serde(flatten)]
    info: HealthResponse,
    cluster_id: Option<String>,
    leader_epoch: Option<u64>,
}
pub struct CoordClient {
    http: Client,
    primary: Url,
    standby: Option<Url>,
    cluster: Option<(String, u64)>,
}
fn origin(s: &str) -> Result<Url> {
    let mut url = Url::parse(s)?;
    ensure!(
        url.scheme() == "https"
            && url.has_host()
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none()
            && url.path() == "/",
        "expected HTTPS origin"
    );
    url.set_path("/api/v1/");
    Ok(url)
}
impl CoordClient {
    pub fn new(primary: &str, standby: Option<&str>, coord_cert_pins: &[String]) -> Result<Self> {
        let primary = origin(primary)?;
        let standby = standby.map(origin).transpose()?;
        ensure!(standby.as_ref() != Some(&primary), "duplicate site");
        let tls = crypto::build_pinned_client_tls_config(coord_cert_pins)?;
        let http = Client::builder()
            .use_preconfigured_tls(tls)
            .https_only(true)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .timeout(Duration::from_secs(15))
            .build()?;
        Ok(Self {
            http,
            primary,
            standby,
            cluster: None,
        })
    }
    /// Require both fields even when a legacy site omits them.
    pub fn require_cluster(mut self, cluster_id: String, min_epoch: u64) -> Self {
        self.cluster = Some((cluster_id, min_epoch));
        self
    }
    pub async fn health(&self, role: CoordRole) -> Result<HealthResponse> {
        let site = match role {
            CoordRole::Primary => &self.primary,
            CoordRole::Standby => self
                .standby
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("no standby"))?,
        };
        let h: Health = decode(self.http.get(site.join("health")?).send().await?).await?;
        ensure!(
            h.info.status == "ok" && h.info.role == role,
            "unexpected coordinator role"
        );
        if let Some((id, epoch)) = &self.cluster {
            ensure!(
                !id.is_empty()
                    && h.cluster_id.as_ref() == Some(id)
                    && h.leader_epoch.is_some_and(|n| n >= *epoch),
                "unverified cluster or stale epoch"
            );
        }
        Ok(h.info)
    }
    async fn primary(
        &self,
        method: Method,
        path: &str,
        token: &str,
    ) -> Result<reqwest::RequestBuilder> {
        ensure!(!token.trim().is_empty(), "missing bearer token");
        self.health(CoordRole::Primary).await?;
        Ok(self
            .http
            .request(method, self.primary.join(path)?)
            .bearer_auth(token))
    }
    pub async fn register(
        &self,
        access: &str,
        request: &DeviceRegisterRequest,
    ) -> Result<DeviceRegisterResponse> {
        decode(
            self.primary(Method::POST, "devices/register", access)
                .await?
                .json(request)
                .send()
                .await?,
        )
        .await
    }
    pub async fn revoke(&self, access: &str, device_id: &str) -> Result<()> {
        ensure!(crate::peer_client::safe_id(device_id), "invalid device id");
        let r = self
            .primary(Method::DELETE, &format!("devices/{device_id}"), access)
            .await?
            .send()
            .await?;
        ensure!(r.status().is_success(), "revoke status {}", r.status());
        Ok(())
    }
    /// Current primary installations may restrict invites to the local administrator.
    pub async fn invite(
        &self,
        access: &str,
        request: &serde_json::Value,
    ) -> Result<serde_json::Value> {
        decode(
            self.primary(Method::POST, "invites", access)
                .await?
                .json(request)
                .send()
                .await?,
        )
        .await
    }
    pub async fn devices(&self, token: &str) -> Result<DeviceListResponse> {
        decode(
            self.primary(Method::GET, "devices", token)
                .await?
                .send()
                .await?,
        )
        .await
    }
    pub async fn capability_ticket(
        &self,
        device_token: &str,
        target_device_id: String,
        scopes: Vec<Capability>,
    ) -> Result<CapabilityTicketResponse> {
        ensure!(
            !target_device_id.trim().is_empty()
                && !scopes.is_empty()
                && scopes
                    .iter()
                    .enumerate()
                    .all(|(i, s)| !scopes[..i].contains(s)),
            "invalid scope request"
        );
        let req = CapabilityTicketRequest {
            target_device_id,
            scopes,
        };
        let ticket: CapabilityTicketResponse = decode(
            self.primary(Method::POST, "tickets/capability", device_token)
                .await?
                .json(&req)
                .send()
                .await?,
        )
        .await?;
        ensure!(
            ticket.ticket.starts_with("moondrop-cap-v2."),
            "unexpected ticket domain"
        );
        Ok(ticket)
    }
    pub async fn terminal_ticket(
        &self,
        device_token: &str,
        target_device_id: String,
    ) -> Result<TerminalTicketResponse> {
        ensure!(!target_device_id.trim().is_empty(), "missing target");
        let req = TerminalTicketRequest { target_device_id };
        decode(
            self.primary(Method::POST, "terminal/ticket", device_token)
                .await?
                .json(&req)
                .send()
                .await?,
        )
        .await
    }
}

/// Account-scoped trust material from registration and the latest authenticated
/// directory. The ticket signing key and the device proof key are independent.
pub struct TicketAuthority<'a> {
    pub ticket_verify_public_key_b64: &'a str,
    pub account_id: &'a str,
    pub source_device_id: &'a str,
    pub source_proof_pubkey_b64: &'a str,
    pub min_revocation_gen: u64,
    pub min_policy_gen: u64,
}
impl TicketAuthority<'_> {
    fn key(&self) -> Result<Vec<u8>> {
        use base64::{engine::general_purpose::STANDARD, Engine};
        crypto::validate_proof_pubkey_b64(self.ticket_verify_public_key_b64)?;
        Ok(STANDARD.decode(self.ticket_verify_public_key_b64)?)
    }
    pub fn verify_scoped(
        &self,
        token: &str,
        target: &str,
        required: Capability,
        now: i64,
    ) -> Result<crypto::ScopedTicketClaims> {
        let claims = crypto::verify_capability_ticket(
            &self.key()?.as_slice().try_into()?,
            token,
            self.account_id,
            target,
            required,
            self.min_revocation_gen,
            now,
        )?;
        ensure!(
            claims.source_device_id == self.source_device_id
                && claims.policy_gen >= self.min_policy_gen,
            "wrong source or stale policy"
        );
        if let Some(proof) = &claims.source_proof_pubkey_b64 {
            ensure!(
                proof == self.source_proof_pubkey_b64,
                "wrong proof identity"
            );
        }
        Ok(claims)
    }
    pub fn verify_terminal(&self, token: &str, target: &str, now: i64) -> Result<()> {
        if token.split('.').next() == Some(crypto::TERMINAL_TICKET_DOMAIN) {
            let claims = crypto::verify_terminal_ticket(
                &self.key()?.as_slice().try_into()?,
                token,
                self.account_id,
                target,
                self.min_revocation_gen,
                now,
            )?;
            ensure!(
                claims.source_device_id == self.source_device_id && self.min_policy_gen == 0,
                "legacy ticket cannot establish source or policy"
            );
        } else {
            self.verify_scoped(token, target, Capability::TerminalOpen, now)?;
        }
        Ok(())
    }
}
