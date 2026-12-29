//! Authenticated primary snapshots require HTTPS by default: the signed
//! snapshot includes the private signing seed.
use crate::{auth, db, now, reject, ApiError, AppState};
use anyhow::{bail, ensure, Context, Result};
use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    Json,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use hmac::{Hmac, Mac};
use moondrop_core::{
    config::{CoordConfig, CoordRole},
    crypto::{build_pinned_client_tls_config, validate_proof_pubkey_b64},
};
use rusqlite::{
    params_from_iter,
    types::{Value, ValueRef},
    Connection, TransactionBehavior,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    sync::Arc,
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;

const SECRET: &str = "x-sync-secret";
const NONCE: &str = "x-sync-nonce";

// Only the three scalar types used by our STRICT tables are representable.
// Sorted keys make signing independent of JSON object field order.
#[derive(Serialize, Deserialize)]
#[serde(untagged)]
enum Field {
    Integer(i64),
    Text(String),
    Null,
}
type Record = BTreeMap<String, Field>;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Payload {
    version: u32,
    issued_at: i64,
    nonce: String,
    meta: Vec<Record>,
    users: Vec<Record>,
    invites: Vec<Record>,
    devices: Vec<Record>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SignedSnapshot {
    payload: Payload,
    signature: String,
}

impl Payload {
    fn mac(&self, secret: &str) -> Result<Hmac<Sha256>> {
        let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes())?;
        mac.update(b"MoonDrop/snapshot/v1\0");
        mac.update(&serde_json::to_vec(self)?);
        Ok(mac)
    }

    fn sign(self, secret: &str) -> Result<SignedSnapshot> {
        let signature = STANDARD.encode(self.mac(secret)?.finalize().into_bytes());
        Ok(SignedSnapshot {
            payload: self,
            signature,
        })
    }
}

/// Only local table constants and column names from our own schema enter SQL.
/// Incoming names and values never become SQL text.
fn records(conn: &Connection, table: &'static str) -> Result<Vec<Record>> {
    let mut stmt = conn.prepare(&format!("SELECT * FROM {table} ORDER BY 1"))?;
    let names: Vec<_> = stmt.column_names().into_iter().map(str::to_owned).collect();
    let mut rows = stmt.query([])?;
    let mut result = Vec::new();
    while let Some(row) = rows.next()? {
        let mut item = Record::new();
        for (i, key) in names.iter().enumerate() {
            let value = match row.get_ref(i)? {
                ValueRef::Null => Field::Null,
                ValueRef::Text(s) => Field::Text(std::str::from_utf8(s)?.to_owned()),
                ValueRef::Integer(n) => Field::Integer(n),
                _ => bail!("unsupported snapshot column"),
            };
            item.insert(key.clone(), value);
        }
        result.push(item);
    }
    Ok(result)
}

fn read_snapshot(conn: &mut Connection, nonce: String) -> Result<Payload> {
    let tx = conn.transaction()?;
    let payload = Payload {
        version: 1,
        issued_at: now(),
        nonce,
        meta: records(&tx, "meta")?,
        users: records(&tx, "users")?,
        invites: records(&tx, "invites")?,
        devices: records(&tx, "devices")?,
    };
    tx.commit()?;
    Ok(payload)
}

pub(crate) async fn snapshot(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<SignedSnapshot>, ApiError> {
    // A stale replica must not serve as another standby's freshness authority.
    if state.config.role != CoordRole::Primary {
        return Err(db::read_only().into());
    }
    let secret = &state.config.sync_secret;
    let supplied = headers
        .get(SECRET)
        .map_or(&[][..], |value| value.as_bytes());
    let matches = Sha256::digest(supplied).ct_eq(&Sha256::digest(secret.as_bytes()));
    if secret.trim().is_empty() || !bool::from(matches) {
        return Err(reject(StatusCode::UNAUTHORIZED, "invalid sync secret").into());
    }
    let nonce = headers
        .get(NONCE)
        .and_then(|h| h.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    Ok(Json(
        state
            .with_db(move |db, cfg| read_snapshot(db, nonce)?.sign(&cfg.sync_secret))
            .await?,
    ))
}

fn restore(conn: &Connection, table: &'static str, records: Vec<Record>) -> Result<()> {
    let schema = conn.prepare(&format!("SELECT * FROM {table} LIMIT 0"))?;
    let names = schema.column_names();
    let placeholders = vec!["?"; names.len()].join(",");
    let mut insert = conn.prepare(&format!("INSERT INTO {table} VALUES ({placeholders})"))?;
    for mut row in records {
        // Authenticate the exact original map first. Only v4 additions have
        // defaults when restoring signed v1 snapshots from a v3 primary.
        if table == "devices" {
            for name in ["proof_pubkey_b64", "capabilities_json"] {
                row.entry(name.to_owned()).or_insert(Field::Null);
            }
            for name in [
                "allow_clipboard_read",
                "allow_clipboard_write",
                "policy_gen",
            ] {
                row.entry(name.to_owned()).or_insert(Field::Integer(0));
            }
            match &row["proof_pubkey_b64"] {
                Field::Text(key) => validate_proof_pubkey_b64(key)?,
                Field::Null => (),
                _ => bail!("invalid device proof key"),
            }
            match &row["capabilities_json"] {
                Field::Text(json) => {
                    db::decode_capabilities(Some(json))?;
                }
                Field::Null => (),
                _ => bail!("invalid device capabilities"),
            }
        }
        ensure!(row.len() == names.len(), "unexpected {table} column count");
        let values = names
            .iter()
            .map(|name| {
                Ok(
                    match row.remove(*name).context("missing snapshot column")? {
                        Field::Integer(i) => Value::Integer(i),
                        Field::Text(s) => Value::Text(s),
                        Field::Null => Value::Null,
                    },
                )
            })
            .collect::<Result<Vec<_>>>()?;
        insert.execute(params_from_iter(values))?;
    }
    Ok(())
}

fn apply(conn: &mut Connection, snapshot: SignedSnapshot, secret: &str, nonce: &str) -> Result<()> {
    let data = snapshot.payload;
    data.mac(secret)?
        .verify_slice(&STANDARD.decode(snapshot.signature)?)
        .map_err(|_| anyhow::anyhow!("snapshot authentication failed"))?;
    ensure!(
        data.version == 1 && !nonce.is_empty() && data.nonce == nonce,
        "unexpected snapshot version or nonce"
    );
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let local_seq = db::snapshot_seq(&tx)?;
    // Validate the signed v1 metadata before touching any account or device.
    // A failed check rolls the metadata back with the rest of this transaction.
    tx.execute("DELETE FROM meta", [])?;
    restore(&tx, "meta", data.meta)?;
    ensure!(
        db::snapshot_seq(&tx)? >= local_seq,
        "stale snapshot_seq: refusing snapshot rollback"
    );
    db::signing_key(&tx).context("invalid snapshot signing identity")?;
    tx.execute_batch("DELETE FROM devices; DELETE FROM invites; DELETE FROM users;")?;
    restore(&tx, "users", data.users)?;
    restore(&tx, "invites", data.invites)?;
    restore(&tx, "devices", data.devices)?;
    // Refresh tokens are local. Preserve them only for accounts still present.
    tx.execute(
        "DELETE FROM refresh_tokens WHERE user_id NOT IN (SELECT id FROM users)",
        [],
    )?;
    tx.commit()?;
    Ok(())
}

pub(crate) fn validate_settings(config: &CoordConfig) -> Result<()> {
    ensure!(
        config.role == CoordRole::Standby,
        "only a standby may import a snapshot"
    );
    ensure!(
        !config.sync_secret.trim().is_empty(),
        "sync_secret is required"
    );
    ensure!(
        config.sync_interval_secs > 0,
        "sync interval must be positive"
    );
    let url = reqwest::Url::parse(
        config
            .primary_url
            .as_deref()
            .context("primary_url is required")?,
    )?;
    ensure!(
        matches!(url.scheme(), "http" | "https")
            && url.host().is_some()
            && url.query().is_none()
            && url.fragment().is_none(),
        "invalid primary URL"
    );
    ensure!(
        url.scheme() == "https" || config.allow_insecure_http_sync,
        "primary_url requires HTTPS unless allow_insecure_http_sync is enabled"
    );
    ensure!(
        config.primary_cert_sha256.is_none() || url.scheme() == "https",
        "primary_cert_sha256 requires HTTPS"
    );
    Ok(())
}

/// Called under the database lock, against the same generation used to sign.
/// Permit three polling intervals without a successful, authenticated pull.
pub(crate) fn require_fresh(state: &AppState) -> Result<()> {
    let cfg = &state.config;
    if cfg.role == CoordRole::Standby && cfg.primary_url.is_some() {
        let max_age = Duration::from_secs(cfg.sync_interval_secs.saturating_mul(3));
        let last = state
            .last_sync
            .lock()
            .map_err(|_| anyhow::anyhow!("sync clock poisoned"))?;
        if last.is_none_or(|at| at.elapsed() > max_age) {
            return Err(reject(
                StatusCode::SERVICE_UNAVAILABLE,
                "standby snapshot is stale",
            ));
        }
    }
    Ok(())
}

/// Pull one complete snapshot. The signed request nonce prevents an old
/// snapshot from being replayed over a newer revocation.
pub async fn sync_once(state: Arc<AppState>) -> Result<()> {
    let _guard = state.sync_lock.lock().await;
    validate_settings(&state.config)?;
    let primary = state
        .config
        .primary_url
        .as_deref()
        .context("missing primary_url")?;
    let nonce = auth::random_token();
    // Include network time in the age bound, independent of wall-clock skew.
    let requested_at = Instant::now();
    let mut client = reqwest::Client::builder()
        .timeout(Duration::from_secs(60))
        .redirect(reqwest::redirect::Policy::none());
    if let Some(pin) = &state.config.primary_cert_sha256 {
        client = client.use_preconfigured_tls(build_pinned_client_tls_config([pin])?);
    }
    let snapshot = client
        .build()?
        .get(format!(
            "{}/api/v1/sync/snapshot",
            primary.trim_end_matches('/')
        ))
        .header(SECRET, &state.config.sync_secret)
        .header(NONCE, &nonce)
        .send()
        .await?
        .error_for_status()?
        .json::<SignedSnapshot>()
        .await?;
    let standby = state.clone();
    state
        .with_db(move |conn, cfg| {
            apply(conn, snapshot, &cfg.sync_secret, &nonce)?;
            *standby
                .last_sync
                .lock()
                .map_err(|_| anyhow::anyhow!("sync clock poisoned"))? = Some(requested_at);
            Ok(())
        })
        .await
}

pub(crate) async fn run(state: Arc<AppState>) {
    let interval = Duration::from_secs(state.config.sync_interval_secs);
    loop {
        if let Err(error) = sync_once(state.clone()).await {
            eprintln!("standby sync failed: {error:#}");
        }
        tokio::time::sleep(interval).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signed_v3_snapshot_defaults_only_new_fields_and_rejects_invalid_identity() -> Result<()> {
        let mut primary = Connection::open_in_memory()?;
        primary.execute_batch(include_str!("../tests/fixtures/schema_v3.sql"))?;
        primary.execute_batch("
            INSERT INTO meta VALUES('snapshot_seq','11');
            INSERT INTO users VALUES('u','owner','hash','net','secret','shared',9,13,10,20);
            INSERT INTO devices(id,user_id,name,os,cert_sha256,device_token_hash,mesh_ipv4,
                transfer_port,allow_control,allow_file_drop,wol_enabled,last_seen,created_at,updated_at)
            VALUES ('d','u','pc','Windows','cert','token','10.126.9.1/24',9,1,1,1,11,12,13);")?;
        primary.execute(
            "INSERT INTO meta VALUES('ed25519_seed_b64',?1)",
            [STANDARD.encode([8; 32])],
        )?;
        let mut standby = db::open(":memory:")?;
        let snapshot = read_snapshot(&mut primary, "nonce".into())?.sign("secret")?;
        apply(&mut standby, snapshot, "secret", "nonce")?;
        let policy = db::device_policy(&standby, "u", "d")?;
        assert!(policy.proof_key.is_none() && policy.capabilities.is_none());
        assert!(!policy.allow_clipboard_read && !policy.allow_clipboard_write);
        for field in [
            "proof_pubkey_b64",
            "capabilities_json",
            "unexpected",
            "cert_sha256",
        ] {
            let mut data = read_snapshot(&mut primary, "nonce".into())?;
            let row = &mut data.devices[0];
            if field == "cert_sha256" {
                row.remove(field);
            } else {
                row.insert(field.into(), Field::Text("invalid".into()));
            }
            assert!(apply(&mut standby, data.sign("secret")?, "secret", "nonce").is_err());
            assert_eq!(db::snapshot_seq(&standby)?, 11);
            assert_eq!(db::list_devices(&standby, "u", 20)?[0].cert_sha256, "cert");
        }
        Ok(())
    }

    #[test]
    fn missing_or_malformed_sequence_cannot_replace_identity() -> Result<()> {
        let mut primary = db::open(":memory:")?;
        let mut standby = db::open(":memory:")?;
        let identity = db::public_key(&standby)?;
        for sql in [
            "UPDATE meta SET value='-1' WHERE key='snapshot_seq'",
            "UPDATE meta SET value='invalid' WHERE key='snapshot_seq'",
            "DELETE FROM meta WHERE key='snapshot_seq'",
        ] {
            primary.execute(sql, [])?;
            let snapshot = read_snapshot(&mut primary, "nonce".into())?.sign("secret")?;
            assert!(apply(&mut standby, snapshot, "secret", "nonce").is_err());
            assert_eq!(db::public_key(&standby)?, identity);
            assert_eq!(db::snapshot_seq(&standby)?, 0);
        }
        Ok(())
    }

    #[test]
    fn bad_signature_replay_and_invalid_rows_leave_standby_untouched() -> Result<()> {
        let mut primary = db::open(":memory:")?;
        let mut standby = db::open(":memory:")?;
        let original = db::public_key(&standby)?;
        let mut forged = read_snapshot(&mut primary, "nonce".into())?.sign("secret")?;
        forged.payload.issued_at += 1;
        assert!(apply(&mut standby, forged, "secret", "nonce").is_err());
        let replay = read_snapshot(&mut primary, "old".into())?.sign("secret")?;
        assert!(apply(&mut standby, replay, "secret", "nonce").is_err());
        let mut invalid = read_snapshot(&mut primary, "nonce".into())?;
        invalid.devices.push(Record::new());
        assert!(apply(&mut standby, invalid.sign("secret")?, "secret", "nonce").is_err());
        assert_eq!(db::public_key(&standby)?, original);
        Ok(())
    }
}
