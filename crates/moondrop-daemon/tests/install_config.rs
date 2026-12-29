use anyhow::Result;
use moondrop_core::config::DaemonConfig;
use moondrop_daemon::state::install_config;
use serde_json::json;
use std::fs;

#[test]
fn install_merges_secrets_and_rejects_invalid_updates_atomically() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let path = tmp.path().join("daemon.toml");
    let password = "中文\"\\\n#test";
    install_config(
        &path,
        serde_json::from_value(json!({
            "target_dir": r"C:\测试\桌面",
            "data_dir": tmp.path(),
            "coord_urls": ["https://cn.example.com:29880","https://os.example.com:29880"],
            "capture": {"username":"local","password":password},
            "client_lock_pin_hash": "keep",
            "coord_cert_pins": ["33".repeat(32)],
            "future_settings": {"value": "keep"}
        }))?,
    )?;
    install_config(
        &path,
        serde_json::from_value(json!({
            "transfer_port": 31111, "listen_addr": "[::]:31111",
            "capture": {"web_url":"https://127.0.0.1:47990"}
        }))?,
    )?;
    let cfg = DaemonConfig::load(&path)?;
    assert_eq!(cfg.capture.password.as_deref(), Some(password));
    assert_eq!(cfg.capture.username.as_deref(), Some("local"));
    assert_eq!(cfg.capture.web_url, "https://127.0.0.1:47990");
    assert_eq!(cfg.transfer_port, 31111);
    assert_eq!(cfg.coord_urls.len(), 2);
    assert_eq!(cfg.coord_cert_pins, ["33".repeat(32)]);
    assert_eq!(cfg.client_lock_pin_hash.as_deref(), Some("keep"));
    let text = fs::read_to_string(&path)?;
    assert!(text.contains("[future_settings]"));

    let bad = serde_json::from_value(json!({"transfer_port":cfg.ipc_port}))?;
    assert!(install_config(&path, bad).is_err());
    assert_eq!(fs::read_to_string(&path)?, text);

    for bad_url in [
        "https://localhost:47990",
        "https://192.168.1.2:47990",
        "https://[::1]:47990",
    ] {
        let bad = serde_json::from_value(json!({
            "capture": {"web_url": bad_url}
        }))?;
        assert!(
            install_config(&path, bad).is_err(),
            "non-127.0.0.1 capture web_url must be rejected: {bad_url}"
        );
        assert_eq!(fs::read_to_string(&path)?, text);
    }
    Ok(())
}
