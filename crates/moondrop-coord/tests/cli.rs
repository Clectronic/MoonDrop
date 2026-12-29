//! Smoke-test the actual command line against an isolated working directory.
use anyhow::{ensure, Result};
use moondrop_coord::{auth::verify_password, db, routes::serve_on, AppState};
use moondrop_core::{
    config::{CoordConfig, CoordRole},
    crypto::load_or_generate_cert,
};
use std::{fs, path::Path, process::Command, sync::Arc};
use tokio::net::TcpListener;

fn cli(dir: &Path, args: &[&str]) -> Result<String> {
    let result = Command::new(env!("CARGO_BIN_EXE_moondrop-coord"))
        .current_dir(dir)
        .env("MOONDROP_PASSWORD", "cli-test")
        .args(args)
        .output()?;
    ensure!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    Ok(String::from_utf8(result.stdout)?.trim().into())
}

#[test]
fn init_config_and_local_provisioning_preserve_secrets() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    let path = dir.join("coord.toml");
    cli(dir, &["init-config"])?;
    let initial = fs::read(&path)?;
    assert!(cli(dir, &["init-config"]).is_err());
    assert_eq!(initial, fs::read(&path)?);
    let config = CoordConfig::load(&path)?;
    assert_ne!(config.sync_secret, config.jwt_secret);
    assert_eq!(config.role, CoordRole::Primary);
    let id = cli(dir, &["user", "create", "--username", "cli-user"])?;
    let code = cli(
        dir,
        &[
            "invite",
            "create",
            "--max-uses",
            "3",
            "--expires-in-secs",
            "600",
        ],
    )?;
    let conn = db::open(dir.join(&config.db_path))?;
    let hash: String =
        conn.query_row("SELECT password_hash FROM users WHERE id=?1", [&id], |r| {
            r.get(0)
        })?;
    assert!(hash.starts_with("$argon2id$"));
    assert!(verify_password("cli-test", &hash));
    let uses: u32 = conn.query_row(
        "SELECT max_uses FROM invites WHERE code=?1 AND expires_at IS NOT NULL",
        [&code],
        |r| r.get(0),
    )?;
    assert_eq!(uses, 3);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sync_now_imports_into_configured_standby_only() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let cert = tmp.path().join("coord.pem");
    let key = tmp.path().join("coord-key.pem");
    let identity = load_or_generate_cert(&cert, &key)?;
    let primary = Arc::new(AppState::new(CoordConfig {
        db_path: ":memory:".into(),
        tls_cert_path: Some(cert.to_string_lossy().into()),
        tls_key_path: Some(key.to_string_lossy().into()),
        ..Default::default()
    })?);
    let invite = primary.create_invite(2, None).await?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let config = CoordConfig {
        db_path: "replica.db".into(),
        role: CoordRole::Standby,
        primary_url: Some(format!("https://{}", listener.local_addr()?)),
        primary_cert_sha256: Some(identity.fingerprint_sha256),
        sync_secret: primary.config.sync_secret.clone(),
        ..Default::default()
    };
    config.save(tmp.path().join("backup.toml"))?;
    let task = tokio::spawn(serve_on(primary, listener));
    cli(tmp.path(), &["sync-now", "--config", "backup.toml"])?;
    task.abort();
    let conn = db::open(tmp.path().join(&config.db_path))?;
    let code: String = conn.query_row("SELECT code FROM invites", [], |r| r.get(0))?;
    assert_eq!(code, invite);
    assert!(!tmp.path().join("moondrop-coord.db").exists());
    Ok(())
}
