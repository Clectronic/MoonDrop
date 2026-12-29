use anyhow::Result;
use moondrop_coord::{routes::serve_on, sync_once, AppState};
use moondrop_core::{
    config::{CoordConfig, CoordRole},
    crypto::load_or_generate_cert,
};
use std::{path::Path, sync::Arc};
use tokio::net::TcpListener;

fn example(site: &str) -> Result<CoordConfig> {
    CoordConfig::load(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../deploy/linux")
            .join(site)
            .join("coord.toml.example"),
    )
}

#[test]
fn both_site_examples_match_the_deployment_contract() -> Result<()> {
    let primary = example("cn-primary")?;
    let backup = example("overseas-backup")?;
    assert_eq!(primary.role, CoordRole::Primary);
    assert_eq!(backup.role, CoordRole::Standby);
    assert_eq!(backup.primary_url, primary.public_base_url);
    assert_eq!(backup.sync_interval_secs, 30);
    assert_eq!(backup.sync_secret, primary.sync_secret);
    assert_eq!(backup.jwt_secret, primary.jwt_secret);
    assert_eq!(backup.mesh_relays, primary.mesh_relays);
    for cfg in [primary, backup] {
        assert_eq!(cfg.listen_addr, "0.0.0.0:29880");
        assert_eq!(cfg.db_path, "/var/lib/moondrop/coord.db");
        assert!(cfg.tls_cert_path.is_some() && cfg.tls_key_path.is_some());
        if !cfg.mesh_relays.is_empty() {
            assert_eq!(cfg.mesh_relays.len(), 2);
            for (relay, (priority, region)) in cfg
                .mesh_relays
                .iter()
                .zip([(10, "Domestic"), (20, "Overseas")])
            {
                assert_eq!(relay.priority, priority);
                assert_eq!(relay.region, region);
                assert_eq!(reqwest::Url::parse(&relay.url)?.port(), Some(11010));
            }
        }
    }
    Ok(())
}

#[test]
fn v3_mesh_relays_deployment_toml_parses_cleanly() -> Result<()> {
    let primary: CoordConfig = toml::from_str(
        r#"
role = "Primary"
listen_addr = "0.0.0.0:29880"
db_path = "/var/lib/moondrop/coord.db"
public_base_url = "https://cn.example.com:29880"
tls_cert_path = "/var/lib/moondrop/coord.pem"
tls_key_path = "/var/lib/moondrop/coord-key.pem"

[[mesh_relays]]
name = "Domestic Primary"
region = "Domestic"
url = "tcp://cn.example.com:11010"
priority = 10

[[mesh_relays]]
name = "Overseas Backup"
region = "Overseas"
url = "tcp://os.example.com:11010"
priority = 20
"#,
    )?;
    assert_eq!(primary.role, CoordRole::Primary);
    assert_eq!(primary.mesh_relays.len(), 2);
    for (relay, (priority, region)) in primary
        .mesh_relays
        .iter()
        .zip([(10, "Domestic"), (20, "Overseas")])
    {
        assert_eq!(relay.priority, priority);
        assert_eq!(relay.region, region);
        assert_eq!(reqwest::Url::parse(&relay.url)?.port(), Some(11010));
    }
    Ok(())
}

#[tokio::test]
async fn self_signed_snapshot_requires_matching_primary_pin() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let cert = dir.path().join("coord.pem");
    let key = dir.path().join("coord-key.pem");
    let identity = load_or_generate_cert(&cert, &key)?;
    let mut primary = example("cn-primary")?;
    primary.db_path = ":memory:".into();
    primary.tls_cert_path = Some(cert.to_string_lossy().into());
    primary.tls_key_path = Some(key.to_string_lossy().into());
    let secrets = CoordConfig::default();
    primary.jwt_secret = secrets.jwt_secret;
    primary.sync_secret = secrets.sync_secret;
    let mut backup = example("overseas-backup")?;
    backup.db_path = ":memory:".into();
    backup.jwt_secret = primary.jwt_secret.clone();
    backup.sync_secret = primary.sync_secret.clone();
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let task = tokio::spawn(serve_on(Arc::new(AppState::new(primary)?), listener));
    backup.primary_url = Some(format!("https://{addr}"));
    backup.primary_cert_sha256 = Some("00".repeat(32));
    assert!(sync_once(Arc::new(AppState::new(backup.clone())?))
        .await
        .is_err());
    backup.primary_cert_sha256 = Some(identity.fingerprint_sha256);
    sync_once(Arc::new(AppState::new(backup.clone())?)).await?;
    backup.primary_url = Some(format!("http://{addr}"));
    let err = sync_once(Arc::new(AppState::new(backup)?))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("requires HTTPS"));
    task.abort();
    Ok(())
}
