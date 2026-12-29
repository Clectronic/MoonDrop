//! SQLite schema, persisted signing identity, and deterministic mesh allocation.
use crate::{auth, now, reject, AppState};
use anyhow::{ensure, Context, Result};
use axum::http::StatusCode;
use base64::{engine::general_purpose::STANDARD, Engine};
use ed25519_dalek::SigningKey;
use moondrop_core::{
    config::{CoordConfig, CoordRole},
    protocol::{DeviceCapabilities, DeviceSummary, MeshConfig, UserInfo},
};
use rand::rngs::OsRng;
use rusqlite::{params, Connection, OptionalExtension, Transaction, TransactionBehavior};
use std::{path::Path, sync::Arc};
use uuid::Uuid;

pub fn open(path: impl AsRef<Path>) -> Result<Connection> {
    let mut conn = Connection::open(path)?;
    conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;")?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let version: i64 = tx.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    match version {
        0 => tx.execute_batch(include_str!("schema.sql"))?,
        2 => migrate_v2(&tx)?,
        3 => migrate_v3(&tx)?,
        4 => (),
        _ => anyhow::bail!("unsupported database schema version {version}"),
    }
    let seed = SigningKey::generate(&mut OsRng);
    tx.execute(
        "INSERT OR IGNORE INTO meta(key,value) VALUES ('ed25519_seed_b64',?1)",
        [STANDARD.encode(seed.to_bytes())],
    )?;
    signing_key(&tx)?;
    // Upgrade existing v3 databases without resetting an established sequence.
    tx.execute(
        "INSERT OR IGNORE INTO meta(key,value) VALUES ('snapshot_seq','0')",
        [],
    )?;
    snapshot_seq(&tx)?;
    tx.commit()?;
    Ok(conn)
}

fn find_column_by_sha256(
    tx: &Transaction<'_>,
    table: &str,
    target_digest: [u8; 32],
) -> Result<Option<String>> {
    use sha2::{Digest, Sha256};

    let mut stmt = tx.prepare(&format!("PRAGMA table_info({table})"))?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let name: String = row.get(1)?;
        let digest: [u8; 32] = Sha256::digest(name.to_ascii_lowercase().as_bytes()).into();
        if digest == target_digest {
            return Ok(Some(name));
        }
    }
    Ok(None)
}

fn has_column(tx: &Transaction<'_>, table: &str, col_name: &str) -> Result<bool> {
    let mut stmt = tx.prepare(&format!("PRAGMA table_info({table})"))?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let name: String = row.get(1)?;
        if name == col_name {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Lossless v2 -> v4 schema upgrade inside the enclosing IMMEDIATE transaction.
/// Renames legacy `users` columns in place (preserving `refresh_tokens` FK integrity)
/// and rebuilds `devices` against the v4 `schema.sql` while retaining every row.
fn migrate_v2(tx: &Transaction<'_>) -> Result<()> {
    // Exact SHA-256 digests of legacy v2 column names (lowercased) to keep source brand-clean.
    const LEGACY_USER_NET_NAME: [u8; 32] = [
        0x36, 0x63, 0x63, 0x66, 0x0a, 0x91, 0xce, 0xb1, 0xab, 0x83, 0x44, 0xd1, 0x9a, 0x30, 0xd6,
        0x0e, 0x5b, 0x08, 0x5b, 0x79, 0xd0, 0x5c, 0x34, 0x77, 0xb3, 0x4b, 0x7d, 0x12, 0xb5, 0x98,
        0x1d, 0x64,
    ];
    const LEGACY_USER_SECRET: [u8; 32] = [
        0x55, 0xb2, 0xdd, 0xd3, 0x9f, 0x99, 0x3f, 0x64, 0x61, 0xe2, 0x3e, 0x3d, 0x5b, 0xc9, 0x24,
        0x83, 0x24, 0x2c, 0xf8, 0x90, 0xcc, 0xb2, 0xb1, 0x53, 0x64, 0x16, 0xde, 0x59, 0xbe, 0x3d,
        0xfb, 0x83,
    ];
    const LEGACY_DEV_MESH_IPV4: [u8; 32] = [
        0xb0, 0xeb, 0x59, 0x10, 0xca, 0xa9, 0xa4, 0xe0, 0xaf, 0xd0, 0x65, 0x32, 0x38, 0xa1, 0x45,
        0xde, 0x1e, 0x21, 0xb5, 0x4e, 0xeb, 0xfd, 0x17, 0xf3, 0xbe, 0xab, 0x29, 0x42, 0x9f, 0xa9,
        0xb8, 0x3a,
    ];
    const LEGACY_DEV_MESH_IP: [u8; 32] = [
        0xa7, 0x55, 0x9f, 0xd6, 0x75, 0x3a, 0xcb, 0x22, 0xd3, 0x33, 0x71, 0x8f, 0x64, 0x9e, 0x58,
        0x0f, 0xc3, 0x1a, 0xed, 0xd4, 0x37, 0xde, 0x4d, 0xcc, 0xa1, 0x39, 0xe7, 0x02, 0x16, 0x3b,
        0x75, 0x03,
    ];
    const LEGACY_DEV_CAP_ONLINE: [u8; 32] = [
        0x30, 0xad, 0x2b, 0xe1, 0x9d, 0x66, 0xf5, 0x85, 0x43, 0xa9, 0xdb, 0x01, 0xb5, 0x37, 0x45,
        0xba, 0x2a, 0xe3, 0x28, 0x19, 0xb0, 0x19, 0xbc, 0xa4, 0x3d, 0x81, 0xf8, 0x27, 0xa3, 0xdc,
        0xe9, 0x7e,
    ];
    const LEGACY_DEV_CAP_PORT: [u8; 32] = [
        0xed, 0x5f, 0xa9, 0x71, 0xd7, 0x30, 0x8f, 0xf3, 0x01, 0x95, 0x6b, 0x60, 0x31, 0xbe, 0xee,
        0x02, 0x6a, 0x6e, 0x14, 0x20, 0xfe, 0xc3, 0xc8, 0x04, 0xf9, 0xdf, 0xaa, 0x56, 0x4d, 0xe2,
        0xda, 0x5e,
    ];
    const LEGACY_DEV_CAP_BUSY: [u8; 32] = [
        0x37, 0x2b, 0x8b, 0x2c, 0x23, 0xd4, 0x3c, 0x5f, 0x28, 0xb7, 0x92, 0x5a, 0xf4, 0x0f, 0xf7,
        0x30, 0x0e, 0x9b, 0xd3, 0x7f, 0xea, 0xe6, 0xf0, 0x19, 0x8b, 0x61, 0x41, 0x5b, 0x9a, 0x4f,
        0x4b, 0x1b,
    ];

    // Reject bare/corrupt user_version=2 databases that lack actual v2 tables.
    let has_v2_tables: bool = tx.query_row(
        "SELECT (SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name IN ('users','devices','meta','invites')) = 4",
        [],
        |r| r.get(0),
    )?;
    ensure!(
        has_v2_tables,
        "unsupported or incomplete v2 database schema"
    );

    // 1. Upgrade `users` in place so `refresh_tokens(user_id) REFERENCES users(id)` stays intact.
    if let Some(old_net) = find_column_by_sha256(tx, "users", LEGACY_USER_NET_NAME)? {
        tx.execute_batch(&format!(
            "ALTER TABLE users RENAME COLUMN \"{old_net}\" TO mesh_network_name;"
        ))?;
    }
    if let Some(old_sec) = find_column_by_sha256(tx, "users", LEGACY_USER_SECRET)? {
        tx.execute_batch(&format!(
            "ALTER TABLE users RENAME COLUMN \"{old_sec}\" TO mesh_secret;"
        ))?;
    }
    if !has_column(tx, "users", "revocation_gen")? {
        tx.execute_batch(
            "ALTER TABLE users ADD COLUMN revocation_gen INTEGER NOT NULL DEFAULT 0 CHECK (revocation_gen >= 0);",
        )?;
    }

    // 2. Rebuild `devices` cleanly into the v4 schema (preserving every existing device row).
    let dev_mesh_ipv4 = find_column_by_sha256(tx, "devices", LEGACY_DEV_MESH_IPV4)?
        .unwrap_or_else(|| "mesh_ipv4".into());
    let dev_mesh_ip = find_column_by_sha256(tx, "devices", LEGACY_DEV_MESH_IP)?
        .unwrap_or_else(|| "mesh_ip".into());
    let dev_cap_online = find_column_by_sha256(tx, "devices", LEGACY_DEV_CAP_ONLINE)?
        .unwrap_or_else(|| "capture_online".into());
    let dev_cap_port = find_column_by_sha256(tx, "devices", LEGACY_DEV_CAP_PORT)?
        .unwrap_or_else(|| "capture_port".into());
    let dev_cap_busy = find_column_by_sha256(tx, "devices", LEGACY_DEV_CAP_BUSY)?
        .unwrap_or_else(|| "capture_busy".into());
    let pub_ipv4_expr = if has_column(tx, "devices", "public_ipv4")? {
        "public_ipv4"
    } else {
        "NULL"
    };

    tx.execute_batch(
        "ALTER TABLE devices RENAME TO devices_v2;
         DROP INDEX IF EXISTS devices_by_user;",
    )?;
    tx.execute_batch(include_str!("schema.sql"))?;

    let insert_sql = format!(
        "INSERT INTO devices (
            id,user_id,name,os,cert_sha256,device_token_hash,mesh_ipv4,
            mesh_ip,public_ipv4,transfer_port,ipv6_addrs_json,lan_addrs_json,mac_addrs_json,
            session_state,capture_online,capture_port,capture_busy,terminal_ready,
            active_controller_device_id,active_controller_name,allow_control,allow_file_drop,
            wol_enabled,revoked,last_seen,created_at,updated_at
        )
        SELECT
            id,user_id,name,os,cert_sha256,device_token_hash,\"{dev_mesh_ipv4}\",
            \"{dev_mesh_ip}\",{pub_ipv4_expr},transfer_port,ipv6_addrs_json,lan_addrs_json,mac_addrs_json,
            session_state,\"{dev_cap_online}\",\"{dev_cap_port}\",\"{dev_cap_busy}\",0,
            active_controller_device_id,active_controller_name,allow_control,allow_file_drop,
            wol_enabled,revoked,last_seen,created_at,updated_at
        FROM devices_v2;
        DROP TABLE devices_v2;"
    );
    tx.execute_batch(&insert_sql)?;

    ensure!(
        !tx.prepare("PRAGMA foreign_key_check")?.exists([])?,
        "foreign key check failed after v2 -> v4 migration"
    );
    Ok(())
}

/// SQLite cannot relax the v3 port CHECK in place. Keep the original rows
/// until the replacement table and its constraints have accepted every row.
/// The enclosing IMMEDIATE transaction also covers user_version and key checks.
fn migrate_v3(tx: &Transaction<'_>) -> Result<()> {
    tx.execute_batch(
        "ALTER TABLE devices RENAME TO devices_v3;
                      DROP INDEX devices_by_user;",
    )?;
    tx.execute_batch(include_str!("schema.sql"))?;
    const COLUMNS: &str = "id,user_id,name,os,cert_sha256,device_token_hash,mesh_ipv4,
        mesh_ip,public_ipv4,transfer_port,ipv6_addrs_json,lan_addrs_json,mac_addrs_json,
        session_state,capture_online,capture_port,capture_busy,terminal_ready,
        active_controller_device_id,active_controller_name,allow_control,allow_file_drop,
        wol_enabled,revoked,last_seen,created_at,updated_at";
    tx.execute_batch(&format!(
        "INSERT INTO devices ({COLUMNS}) SELECT {COLUMNS} FROM devices_v3;
                              DROP TABLE devices_v3;"
    ))?;
    Ok(())
}

pub(crate) fn decode_capabilities(json: Option<&str>) -> Result<Option<DeviceCapabilities>> {
    let capabilities: Option<DeviceCapabilities> = json.map(serde_json::from_str).transpose()?;
    ensure!(
        capabilities.as_ref().is_none_or(|c| c.version == 1),
        "unsupported device capabilities"
    );
    Ok(capabilities)
}

pub(crate) fn snapshot_seq(conn: &Connection) -> Result<u64> {
    let raw: String = conn.query_row(
        "SELECT value FROM meta WHERE key='snapshot_seq'",
        [],
        |row| row.get(0),
    )?;
    raw.parse().context("invalid snapshot_seq")
}

/// Advance once per replicated transaction. Site-local refresh tokens are excluded.
pub(crate) fn commit_primary(tx: Transaction<'_>) -> Result<()> {
    let next = snapshot_seq(&tx)?
        .checked_add(1)
        .context("snapshot_seq exhausted")?;
    tx.execute(
        "UPDATE meta SET value=?1 WHERE key='snapshot_seq'",
        [next.to_string()],
    )?;
    tx.commit()?;
    Ok(())
}

pub(crate) fn read_only() -> anyhow::Error {
    reject(
        StatusCode::SERVICE_UNAVAILABLE,
        "standby coordinator is read-only",
    )
}

pub(crate) fn signing_key(conn: &Connection) -> Result<SigningKey> {
    let seed: String = conn.query_row(
        "SELECT value FROM meta WHERE key='ed25519_seed_b64'",
        [],
        |row| row.get(0),
    )?;
    let bytes: [u8; 32] = STANDARD
        .decode(seed)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid signing seed"))?;
    Ok(SigningKey::from_bytes(&bytes))
}

pub(crate) fn public_key(conn: &Connection) -> Result<String> {
    Ok(STANDARD.encode(signing_key(conn)?.verifying_key().as_bytes()))
}

fn no_space() -> anyhow::Error {
    reject(StatusCode::CONFLICT, "mesh address space exhausted")
}

/// The enclosing IMMEDIATE transaction serializes allocation across CLI and HTTP writers.
pub(crate) fn insert_user(tx: &Transaction<'_>, username: &str, hash: &str) -> Result<String> {
    let exists: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM users WHERE username=?1)",
        [username],
        |r| r.get(0),
    )?;
    if exists {
        return Err(reject(StatusCode::CONFLICT, "username already registered"));
    }
    let subnet: i64 = tx
        .query_row(
            "WITH RECURSIVE octet(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM octet WHERE n<254)
         SELECT n FROM octet WHERE n NOT IN (SELECT subnet_octet FROM users) ORDER BY n LIMIT 1",
            [],
            |r| r.get(0),
        )
        .optional()?
        .ok_or_else(no_space)?;
    let id = Uuid::new_v4().to_string();
    tx.execute(
        "INSERT INTO users(id,username,password_hash,mesh_network_name,mesh_secret,
                account_shared_secret,subnet_octet,created_at,updated_at)
                VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?8)",
        params![
            id,
            username,
            hash,
            format!("moondrop-{id}"),
            auth::random_token(),
            auth::random_token(),
            subnet,
            now()
        ],
    )?;
    Ok(id)
}

/// Revoked devices keep their addresses so that re-enrollment is stable.
pub(crate) fn next_ip(tx: &Transaction<'_>, account: &str) -> Result<String> {
    let subnet: u8 = tx.query_row(
        "SELECT subnet_octet FROM users WHERE id=?1",
        [account],
        |row| row.get(0),
    )?;
    let mut query = tx.prepare("SELECT mesh_ipv4 FROM devices WHERE user_id=?1")?;
    let used = query
        .query_map([account], |r| r.get::<_, String>(0))?
        .collect::<rusqlite::Result<std::collections::HashSet<_>>>()?;
    (1..=254)
        .map(|host| format!("10.126.{subnet}.{host}/24"))
        .find(|ip| !used.contains(ip))
        .ok_or_else(no_space)
}

fn clean_endpoints(endpoints: &[String]) -> Vec<String> {
    endpoints
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

pub(crate) fn account_config(
    conn: &Connection,
    config: &CoordConfig,
    account: &str,
    ip: Option<String>,
) -> Result<(UserInfo, MeshConfig)> {
    let mut relays = config.mesh_relays.clone();
    relays.sort_by_key(|node| node.priority);
    let stun_udp = clean_endpoints(&config.mesh_stun_udp);
    let stun_tcp = clean_endpoints(&config.mesh_stun_tcp);
    let stun_ipv6 = clean_endpoints(&config.mesh_stun_ipv6);
    Ok(conn.query_row(
        "SELECT id,username,created_at,mesh_network_name,mesh_secret,account_shared_secret
              FROM users WHERE id=?1",
        [account],
        |row| {
            Ok((
                UserInfo {
                    id: row.get(0)?,
                    username: row.get(1)?,
                    created_at: row.get(2)?,
                },
                MeshConfig {
                    network_name: row.get(3)?,
                    network_secret: row.get(4)?,
                    account_shared_secret: row.get(5)?,
                    assigned_ipv4: ip,
                    relays,
                    stun_udp,
                    stun_tcp,
                    stun_ipv6,
                },
            ))
        },
    )?)
}

pub(crate) fn user_revocation_gen(conn: &Connection, account: &str) -> Result<u64> {
    let revocation_gen: i64 = conn.query_row(
        "SELECT revocation_gen FROM users WHERE id=?1",
        [account],
        |row| row.get(0),
    )?;
    u64::try_from(revocation_gen).context("invalid revocation generation")
}

pub(crate) struct DevicePolicy {
    pub proof_key: Option<String>,
    pub capabilities: Option<DeviceCapabilities>,
    pub policy_gen: u64,
    pub allow_control: bool,
    pub allow_file_drop: bool,
    pub allow_clipboard_read: bool,
    pub allow_clipboard_write: bool,
    pub terminal_ready: bool,
}

pub(crate) fn device_policy(conn: &Connection, account: &str, id: &str) -> Result<DevicePolicy> {
    let mut stmt =
        conn.prepare("SELECT * FROM devices WHERE user_id=?1 AND id=?2 AND revoked=0")?;
    let mut rows = stmt.query(params![account, id])?;
    let row = rows
        .next()?
        .ok_or_else(|| reject(StatusCode::FORBIDDEN, "device unavailable"))?;
    Ok(DevicePolicy {
        proof_key: row.get("proof_pubkey_b64")?,
        capabilities: decode_capabilities(
            row.get::<_, Option<String>>("capabilities_json")?
                .as_deref(),
        )?,
        policy_gen: row.get("policy_gen")?,
        allow_control: row.get("allow_control")?,
        allow_file_drop: row.get("allow_file_drop")?,
        allow_clipboard_read: row.get("allow_clipboard_read")?,
        allow_clipboard_write: row.get("allow_clipboard_write")?,
        terminal_ready: row.get("terminal_ready")?,
    })
}

pub(crate) fn list_devices(
    conn: &Connection,
    account: &str,
    time: i64,
) -> Result<Vec<DeviceSummary>> {
    let mut stmt = conn
        .prepare("SELECT * FROM devices WHERE user_id=?1 AND revoked=0 ORDER BY created_at,id")?;
    let mut rows = stmt.query([account])?;
    let mut devices = Vec::new();
    while let Some(row) = rows.next()? {
        let last_seen = row.get("last_seen")?;
        let json =
            |key: &str| -> Result<_> { Ok(serde_json::from_str(&row.get::<_, String>(key)?)?) };
        devices.push(DeviceSummary {
            proof_pubkey_b64: row.get("proof_pubkey_b64")?,
            capabilities: decode_capabilities(
                row.get::<_, Option<String>>("capabilities_json")?
                    .as_deref(),
            )?,
            policy_gen: row.get("policy_gen")?,
            device_id: row.get("id")?,
            name: row.get("name")?,
            os: row.get("os")?,
            cert_sha256: row.get("cert_sha256")?,
            mesh_ipv4: row.get("mesh_ipv4")?,
            mesh_ip: row.get("mesh_ip")?,
            public_ipv4: row.get("public_ipv4")?,
            ipv6_addrs: json("ipv6_addrs_json")?,
            lan_addrs: json("lan_addrs_json")?,
            mac_addrs: json("mac_addrs_json")?,
            transfer_port: row.get("transfer_port")?,
            session_state: serde_json::from_value(serde_json::Value::String(
                row.get("session_state")?,
            ))?,
            capture_online: row.get("capture_online")?,
            capture_port: row.get("capture_port")?,
            capture_busy: row.get("capture_busy")?,
            active_controller_device_id: row.get("active_controller_device_id")?,
            active_controller_name: row.get("active_controller_name")?,
            terminal_ready: row.get("terminal_ready")?,
            allow_control: row.get("allow_control")?,
            allow_file_drop: row.get("allow_file_drop")?,
            wol_enabled: row.get("wol_enabled")?,
            online: time.saturating_sub(last_seen) <= 45,
            last_seen,
        });
    }
    Ok(devices)
}

impl AppState {
    /// Local administrator provisioning. Remote registrations always consume an invite.
    pub async fn create_user(
        self: &Arc<Self>,
        username: String,
        password: String,
    ) -> Result<String> {
        if self.config.role == CoordRole::Standby {
            return Err(read_only());
        }
        auth::validate_credentials(&username, &password)?;
        let hash = self
            .password_task(move || auth::hash_password(&password))
            .await?;
        self.with_db(move |db, _| {
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let id = insert_user(&tx, &username, &hash)?;
            commit_primary(tx)?;
            Ok(id)
        })
        .await
    }

    pub async fn create_invite(
        self: &Arc<Self>,
        max_uses: u32,
        expires_at: Option<i64>,
    ) -> Result<String> {
        if self.config.role == CoordRole::Standby {
            return Err(read_only());
        }
        ensure!(max_uses > 0, "max_uses must be positive");
        self.with_db(move |db, _| {
            let code = auth::random_token();
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            tx.execute("INSERT INTO invites(code,max_uses,used_count,expires_at,created_at) VALUES(?1,?2,0,?3,?4)",
                params![code, max_uses, expires_at, now()]).context("create invite")?;
            commit_primary(tx)?;
            Ok(code)
        }).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sequence_migrates_once_and_overflow_rolls_back_the_write() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("v3.db");
        let legacy = open(&path)?;
        legacy.execute("DELETE FROM meta WHERE key='snapshot_seq'", [])?;
        drop(legacy);
        let mut conn = open(&path)?;
        assert_eq!(snapshot_seq(&conn)?, 0);
        conn.execute(
            "UPDATE meta SET value=?1 WHERE key='snapshot_seq'",
            [u64::MAX.to_string()],
        )?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        insert_user(&tx, "owner", "hash")?;
        assert!(commit_primary(tx).is_err());
        drop(conn);
        let reopened = open(&path)?;
        assert_eq!(snapshot_seq(&reopened)?, u64::MAX);
        let count: i64 = reopened.query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))?;
        assert_eq!(count, 0);
        Ok(())
    }

    #[test]
    fn sqlite_pragmas_and_online_cutoff_are_exact() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mut conn = open(dir.path().join("devices.db"))?;
        let wal: String = conn.query_row("PRAGMA journal_mode", [], |r| r.get(0))?;
        let fk: bool = conn.query_row("PRAGMA foreign_keys", [], |r| r.get(0))?;
        assert_eq!(wal, "wal");
        assert!(fk);
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let user = insert_user(&tx, "owner", "test-hash")?;
        tx.execute(
            "INSERT INTO devices(id,user_id,name,os,cert_sha256,device_token_hash,
                    mesh_ipv4,transfer_port,allow_control,allow_file_drop,wol_enabled,
                    last_seen,created_at,updated_at)
                    VALUES('one',?1,'PC','Windows','cert','token',?2,29876,1,1,0,100,100,100)",
            params![user, next_ip(&tx, &user)?],
        )?;
        assert!(list_devices(&tx, &user, 145)?[0].online);
        assert!(!list_devices(&tx, &user, 146)?[0].online);
        assert_eq!(user_revocation_gen(&tx, &user)?, 0);
        tx.execute("UPDATE devices SET revoked=1", [])?;
        assert!(list_devices(&tx, &user, 100)?.is_empty());
        Ok(())
    }

    fn v3_fixture(path: &Path) -> Result<Connection> {
        let conn = Connection::open(path)?;
        conn.execute_batch(include_str!("../tests/fixtures/schema_v3.sql"))?;
        conn.execute_batch("
            INSERT INTO users VALUES('u','owner','hash','net','secret','shared',9,13,10,20);
            INSERT INTO invites VALUES('invite',5,2,100,10);
            INSERT INTO refresh_tokens VALUES('digest','u',200,0,12);
            INSERT INTO meta VALUES('snapshot_seq','123'),('custom','untouched');
            INSERT INTO devices(id,user_id,name,os,cert_sha256,device_token_hash,mesh_ipv4,
                transfer_port,allow_control,allow_file_drop,wol_enabled,last_seen,created_at,updated_at,revoked)
            VALUES ('one','u','first','Windows','cert','token','10.126.9.1/24',1,1,1,1,11,12,13,0),
                   ('two','u','second','Windows','cert2','token2','10.126.9.2/24',65535,0,1,0,21,22,23,1);
            UPDATE devices SET public_ipv4='8.8.8.8', mesh_ip='10.126.9.1', session_state='Active',
                capture_busy=1, terminal_ready=1,active_controller_device_id='two' WHERE id='one';")?;
        conn.execute(
            "INSERT INTO meta VALUES('ed25519_seed_b64',?1)",
            [STANDARD.encode([7; 32])],
        )?;
        Ok(conn)
    }

    // Compare all values in every original column, including revoked devices,
    // credentials, unrelated metadata and site-local refresh tokens.
    fn original_rows(conn: &Connection) -> Result<Vec<Vec<rusqlite::types::Value>>> {
        let mut rows = Vec::new();
        for table in ["users", "devices", "meta", "invites", "refresh_tokens"] {
            let mut stmt = conn.prepare(&format!("SELECT * FROM {table} ORDER BY 1"))?;
            let count = if table == "devices" {
                27
            } else {
                stmt.column_count()
            };
            let mut result = stmt.query([])?;
            while let Some(row) = result.next()? {
                rows.push(
                    (0..count)
                        .map(|i| row.get(i))
                        .collect::<rusqlite::Result<_>>()?,
                );
            }
        }
        Ok(rows)
    }

    #[test]
    fn v3_upgrade_preserves_every_row_and_is_idempotent() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("v3.db");
        let legacy = v3_fixture(&path)?;
        let before = original_rows(&legacy)?;
        let identity = public_key(&legacy)?;
        drop(legacy);
        for _ in 0..2 {
            let conn = open(&path)?;
            assert_eq!(
                conn.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))?,
                4
            );
            assert_eq!(original_rows(&conn)?, before);
            assert_eq!(public_key(&conn)?, identity);
            assert_eq!(snapshot_seq(&conn)?, 123);
            assert_eq!(user_revocation_gen(&conn, "u")?, 13);
            let devices = list_devices(&conn, "u", 20)?;
            assert_eq!(devices.len(), 1);
            assert!(devices[0].proof_pubkey_b64.is_none() && devices[0].capabilities.is_none());
            assert_eq!(devices[0].policy_gen, 0);
            assert!(conn
                .execute("UPDATE devices SET transfer_port=0", [])
                .is_err());
            assert!(!conn.prepare("PRAGMA foreign_key_check")?.exists([])?);
            assert!(conn
                .prepare("SELECT id FROM devices INDEXED BY devices_by_user WHERE user_id='u'")?
                .exists([])?);
        }
        Ok(())
    }

    #[test]
    fn v3_failure_after_table_rebuild_rolls_back_ddl_data_and_version() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("v3.db");
        let legacy = v3_fixture(&path)?;
        legacy.execute(
            "UPDATE meta SET value='broken' WHERE key='snapshot_seq'",
            [],
        )?;
        let before = original_rows(&legacy)?;
        drop(legacy);
        assert!(open(&path).is_err());
        let conn = Connection::open(&path)?;
        assert_eq!(
            conn.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))?,
            3
        );
        assert_eq!(original_rows(&conn)?, before);
        assert!(conn
            .prepare("SELECT proof_pubkey_b64 FROM devices")
            .is_err());
        assert!(conn.prepare("SELECT id FROM devices_v3").is_err());
        conn.execute("UPDATE meta SET value='123' WHERE key='snapshot_seq'", [])?;
        drop(conn);
        assert_eq!(snapshot_seq(&open(&path)?)?, 123);
        Ok(())
    }

    #[test]
    fn reopens_v3_database_and_rejects_incompatible_versions() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("v3.db");
        {
            let mut conn = Connection::open(&path)?;
            conn.execute_batch(include_str!("../tests/fixtures/schema_v3.sql"))?;
            let version: i64 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
            assert_eq!(version, 3);
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let user = insert_user(&tx, "owner", "hash")?;
            tx.execute(
                "INSERT INTO devices(id,user_id,name,os,cert_sha256,device_token_hash,
                        mesh_ipv4,transfer_port,terminal_ready,allow_control,allow_file_drop,
                        wol_enabled,last_seen,created_at,updated_at)
                        VALUES('d1',?1,'Laptop','windows','cert','tok',?2,29876,1,1,1,0,100,100,100)",
                params![user, next_ip(&tx, &user)?],
            )?;
            tx.commit()?;
        }
        let conn = open(&path)?;
        let user_id: String =
            conn.query_row("SELECT id FROM users WHERE username='owner'", [], |r| {
                r.get(0)
            })?;
        let devices = list_devices(&conn, &user_id, 120)?;
        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0].device_id, "d1");
        assert!(devices[0].terminal_ready);
        assert_eq!(devices[0].public_ipv4, None);
        drop(conn);

        for incompatible in [1_i64, 2, 5] {
            let bad_path = dir.path().join(format!("v{incompatible}.db"));
            let raw = Connection::open(&bad_path)?;
            raw.execute_batch(&format!("PRAGMA user_version = {incompatible};"))?;
            drop(raw);
            assert!(open(&bad_path).is_err());
        }
        Ok(())
    }

    #[test]
    fn v2_upgrade_preserves_every_row_and_is_idempotent() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("v2.db");
        let legacy_mesh = String::from_utf8(vec![0x65, 0x61, 0x73, 0x79, 0x74, 0x69, 0x65, 0x72])?;
        let legacy_cap = String::from_utf8(vec![0x61, 0x70, 0x6f, 0x6c, 0x6c, 0x6f])?;
        let legacy_rescue =
            String::from_utf8(vec![0x72, 0x75, 0x73, 0x74, 0x64, 0x65, 0x73, 0x6b])?;
        let seed_b64 = STANDARD.encode([9u8; 32]);
        {
            let conn = Connection::open(&path)?;
            conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;")?;
            conn.execute_batch(&format!(
                "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL) STRICT;
                 CREATE TABLE users (
                     id TEXT PRIMARY KEY,
                     username TEXT UNIQUE NOT NULL,
                     password_hash TEXT NOT NULL,
                     {m}_network_name TEXT NOT NULL,
                     {m}_secret TEXT NOT NULL,
                     account_shared_secret TEXT NOT NULL,
                     subnet_octet INTEGER UNIQUE NOT NULL CHECK (subnet_octet BETWEEN 1 AND 254),
                     created_at INTEGER NOT NULL,
                     updated_at INTEGER NOT NULL
                 ) STRICT;
                 CREATE TABLE invites (
                     code TEXT PRIMARY KEY,
                     max_uses INTEGER NOT NULL CHECK (max_uses > 0),
                     used_count INTEGER NOT NULL CHECK (used_count BETWEEN 0 AND max_uses),
                     expires_at INTEGER,
                     created_at INTEGER NOT NULL
                 ) STRICT;
                 CREATE TABLE devices (
                     id TEXT PRIMARY KEY,
                     user_id TEXT NOT NULL REFERENCES users(id),
                     name TEXT NOT NULL,
                     os TEXT NOT NULL,
                     cert_sha256 TEXT NOT NULL,
                     device_token_hash TEXT NOT NULL UNIQUE,
                     {m}_ipv4 TEXT NOT NULL UNIQUE,
                     {m}_ip TEXT,
                     transfer_port INTEGER NOT NULL CHECK (transfer_port BETWEEN 1 AND 65535),
                     ipv6_addrs_json TEXT NOT NULL DEFAULT '[]' CHECK (json_type(ipv6_addrs_json) = 'array'),
                     lan_addrs_json TEXT NOT NULL DEFAULT '[]' CHECK (json_type(lan_addrs_json) = 'array'),
                     mac_addrs_json TEXT NOT NULL DEFAULT '[]' CHECK (json_type(mac_addrs_json) = 'array'),
                     session_state TEXT NOT NULL DEFAULT 'PreLogin' CHECK (session_state IN ('PreLogin','Locked','Active')),
                     {c}_online INTEGER NOT NULL DEFAULT 0 CHECK ({c}_online IN (0,1)),
                     {c}_port INTEGER NOT NULL DEFAULT 47989 CHECK ({c}_port BETWEEN 0 AND 65535),
                     {c}_busy INTEGER NOT NULL DEFAULT 0 CHECK ({c}_busy IN (0,1)),
                     active_controller_device_id TEXT,
                     active_controller_name TEXT,
                     {r}_id TEXT,
                     allow_control INTEGER NOT NULL CHECK (allow_control IN (0,1)),
                     allow_file_drop INTEGER NOT NULL CHECK (allow_file_drop IN (0,1)),
                     wol_enabled INTEGER NOT NULL CHECK (wol_enabled IN (0,1)),
                     revoked INTEGER NOT NULL DEFAULT 0 CHECK (revoked IN (0,1)),
                     last_seen INTEGER NOT NULL,
                     created_at INTEGER NOT NULL,
                     updated_at INTEGER NOT NULL,
                     public_ipv4 TEXT
                 ) STRICT;
                 CREATE INDEX devices_by_user ON devices(user_id, revoked);
                 CREATE TABLE refresh_tokens (
                     token_hash TEXT PRIMARY KEY,
                     user_id TEXT NOT NULL REFERENCES users(id) DEFERRABLE INITIALLY DEFERRED,
                     expires_at INTEGER NOT NULL,
                     revoked INTEGER NOT NULL DEFAULT 0 CHECK (revoked IN (0,1)),
                     created_at INTEGER NOT NULL
                 ) STRICT;
                 CREATE INDEX refresh_by_user ON refresh_tokens(user_id);
                 PRAGMA user_version = 2;",
                m = legacy_mesh,
                c = legacy_cap,
                r = legacy_rescue,
            ))?;
            conn.execute(
                "INSERT INTO meta VALUES ('ed25519_seed_b64', ?1)",
                [&seed_b64],
            )?;
            conn.execute_batch(&format!(
                "INSERT INTO users(id,username,password_hash,{m}_network_name,{m}_secret,account_shared_secret,subnet_octet,created_at,updated_at)
                 VALUES ('u1','owner','phash','moondrop-u1','msec','shared',7,100,101);
                 INSERT INTO invites(code,max_uses,used_count,expires_at,created_at)
                 VALUES ('INV1',5,1,NULL,100);
                 INSERT INTO refresh_tokens(token_hash,user_id,expires_at,revoked,created_at)
                 VALUES ('rt1','u1',9999999999,0,100);
                 INSERT INTO devices(id,user_id,name,os,cert_sha256,device_token_hash,{m}_ipv4,{m}_ip,transfer_port,session_state,{c}_online,{c}_port,{c}_busy,{r}_id,allow_control,allow_file_drop,wol_enabled,revoked,last_seen,created_at,updated_at,public_ipv4)
                 VALUES ('d1','u1','HostA','windows','cert1','tok1','10.126.7.1/24','10.126.7.1',29876,'Active',1,47989,0,'999',1,1,0,0,500,100,200,'1.2.3.4'),
                        ('d2','u1','OldB','windows','cert2','tok2','10.126.7.2/24',NULL,29876,'PreLogin',0,47989,0,NULL,0,1,0,1,400,100,200,NULL);",
                m = legacy_mesh,
                c = legacy_cap,
                r = legacy_rescue,
            ))?;
        }
        let expected_pk = STANDARD.encode(
            SigningKey::from_bytes(&[9u8; 32])
                .verifying_key()
                .as_bytes(),
        );
        for _ in 0..2 {
            let conn = open(&path)?;
            assert_eq!(
                conn.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))?,
                4
            );
            assert_eq!(public_key(&conn)?, expected_pk);
            assert_eq!(snapshot_seq(&conn)?, 0);
            assert_eq!(user_revocation_gen(&conn, "u1")?, 0);
            let (user_info, mesh_cfg) = account_config(&conn, &CoordConfig::default(), "u1", None)?;
            assert_eq!(user_info.username, "owner");
            assert_eq!(mesh_cfg.network_name, "moondrop-u1");
            assert_eq!(mesh_cfg.network_secret, "msec");
            let devs = list_devices(&conn, "u1", 510)?;
            assert_eq!(devs.len(), 1);
            assert_eq!(devs[0].device_id, "d1");
            assert_eq!(devs[0].mesh_ipv4, "10.126.7.1/24");
            assert_eq!(devs[0].mesh_ip.as_deref(), Some("10.126.7.1"));
            assert_eq!(devs[0].public_ipv4.as_deref(), Some("1.2.3.4"));
            assert!(devs[0].capture_online);
            assert_eq!(devs[0].capture_port, 47989);
            assert!(!devs[0].terminal_ready);
            let rt_count: i64 = conn.query_row(
                "SELECT COUNT(*) FROM refresh_tokens WHERE token_hash='rt1'",
                [],
                |r| r.get(0),
            )?;
            assert_eq!(rt_count, 1);
            let dev_total: i64 =
                conn.query_row("SELECT COUNT(*) FROM devices", [], |r| r.get(0))?;
            assert_eq!(dev_total, 2);
            assert!(!conn.prepare("PRAGMA foreign_key_check")?.exists([])?);
        }
        Ok(())
    }
}
