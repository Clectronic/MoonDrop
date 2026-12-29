use anyhow::Result;
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD as B64},
    Engine,
};
use ed25519_dalek::{Signer, SigningKey};
use hmac::{Hmac, Mac};
use moondrop_core::{
    crypto::*,
    protocol::{DeviceCapabilities, DeviceRegisterRequest, TransferTicketRequest},
};
use serde_json::{json, Value};
use sha2::Sha256;
use Capability::*;

const ONLINE: [Capability; 8] = [
    ClipboardRead,
    ClipboardWrite,
    CapturePair,
    CaptureLaunch,
    CaptureTakeover,
    PowerControl,
    SystemHotkey,
    TerminalOpen,
];
const OFFLINE: [Capability; 4] = [Probe, FileDrop, SharedRead, SharedWrite];

fn signing_key() -> SigningKey {
    SigningKey::from_bytes(&[7; 32])
}

fn scoped() -> ScopedTicketClaims {
    ScopedTicketClaims {
        version: 2,
        account_id: "a".into(),
        source_device_id: "s".into(),
        target_device_id: "t".into(),
        scopes: vec![Probe, SharedRead],
        iat: 100,
        exp: 400,
        jti: "unique".into(),
        revocation_gen: 5,
        policy_gen: 9,
        source_proof_pubkey_b64: Some(
            STANDARD.encode(SigningKey::from_bytes(&[8; 32]).verifying_key().to_bytes()),
        ),
    }
}

fn lease() -> OfflineFileLeaseClaims {
    OfflineFileLeaseClaims {
        account_id: "a".into(),
        source_device_id: "s".into(),
        target_device_id: "t".into(),
        scopes: OFFLINE.to_vec(),
        iat: 100,
        exp: 700,
        nonce: "unique".into(),
        revocation_gen: 5,
    }
}

// Independent wire encoders exercise validation even with a valid signature or MAC.
fn signed(bytes: &[u8], domain: &[u8]) -> String {
    let signature = signing_key().sign(&[domain, bytes].concat());
    format!(
        "moondrop-cap-v2.{}.{}",
        B64.encode(bytes),
        B64.encode(signature.to_bytes())
    )
}

fn mac(bytes: &[u8], domain: &[u8]) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(b"secret").unwrap();
    mac.update(domain);
    mac.update(bytes);
    format!(
        "moondrop-offline-file-v1.{}.{}",
        B64.encode(bytes),
        B64.encode(mac.finalize().into_bytes())
    )
}

#[test]
fn canonical_scopes_and_legacy_device_defaults() -> Result<()> {
    assert_eq!(
        serde_json::to_value(OFFLINE)?,
        json!(["probe", "file_drop", "shared_read", "shared_write"])
    );
    assert_eq!(
        serde_json::to_value(ONLINE)?,
        json!([
            "clipboard_read",
            "clipboard_write",
            "capture_pair",
            "capture_launch",
            "capture_takeover",
            "power_control",
            "system_hotkey",
            "terminal_open"
        ])
    );
    assert!(ONLINE.iter().all(|s| s.requires_online_authority()));
    assert!(OFFLINE.iter().all(|s| !s.requires_online_authority()));
    let req: TransferTicketRequest = serde_json::from_value(json!({"target_device_id":"t"}))?;
    assert!(req.scopes.is_empty());
    assert_eq!(serde_json::to_value(req)?, json!({"target_device_id":"t"}));
    let mut raw = json!({"name":"pc","os":"windows","cert_sha256":"cert","transfer_port":1,
        "allow_control":true,"allow_file_drop":true,"wol_enabled":false});
    let legacy: DeviceRegisterRequest = serde_json::from_value(raw.clone())?;
    assert_eq!(legacy.proof_pubkey_b64, None);
    assert_eq!(
        legacy.capabilities.unwrap_or_default(),
        DeviceCapabilities::windows_full_v1()
    );
    assert!(DeviceCapabilities::android_controller_v1().is_pure_controller());
    for key in [
        "bad".to_owned(),
        STANDARD.encode([0; 32]),
        STANDARD.encode([1; 31]),
        STANDARD.encode([1; 33]),
    ] {
        raw["proof_pubkey_b64"] = json!(key);
        assert!(serde_json::from_value::<DeviceRegisterRequest>(raw.clone()).is_err());
    }
    Ok(())
}

#[test]
fn capability_exact_scope_identity_time_and_revocation() -> Result<()> {
    let key = signing_key();
    let vk = key.verifying_key();
    let claims = scoped();
    let token = sign_capability_ticket(&key, &claims)?;
    let payload = serde_json::to_vec(&claims)?;
    assert_eq!(token, signed(&payload, b"moondrop-cap-v2\0"));
    let verify = |token: &str, scope, floor, now| {
        verify_capability_ticket(&vk, token, "a", "t", scope, floor, now)
    };
    assert_eq!(verify(&token, Probe, 5, 100)?, claims);
    assert_eq!(verify(&token, SharedRead, 4, 399)?, claims);
    for (scope, floor, now) in [
        (Probe, 6, 100),
        (Probe, 5, 99),
        (Probe, 5, 400),
        (SharedWrite, 5, 110),
        (FileDrop, 5, 110),
    ] {
        assert!(verify(&token, scope, floor, now).is_err());
    }
    for (a, t) in [("x", "t"), ("a", "x")] {
        assert!(verify_capability_ticket(&vk, &token, a, t, Probe, 5, 100).is_err());
    }
    for bad in [
        signed(&payload, b""),
        signed(&payload, b"moondrop-terminal-v1\0"),
        token.replace("moondrop-cap-v2", "moondrop-terminal-v1"),
        format!("{token}.extra"),
        format!("{token}="),
    ] {
        assert!(verify(&bad, Probe, 5, 100).is_err());
    }
    assert!(verify_terminal_ticket(&vk, &token, "a", "t", 5, 100).is_err());
    assert!(verify_transfer_ticket_ed25519(&vk, &token, "a", "t", 100).is_err());
    Ok(())
}

#[test]
fn valid_signatures_cannot_override_strict_claim_validation() -> Result<()> {
    for (field, value) in [
        ("version", json!(1)),
        ("iat", json!(i64::MIN)),
        ("exp", json!(401)),
        ("exp", json!(100)),
        ("jti", json!(" ")),
        ("source_device_id", json!("")),
        ("source_proof_pubkey_b64", json!("bad")),
        ("scopes", json!([])),
        ("scopes", json!(["probe", "probe"])),
        ("scopes", json!(["probe", "admin"])),
        ("unknown", json!(true)),
    ] {
        let mut raw = serde_json::to_value(scoped())?;
        raw[field] = value;
        if let Ok(claims) = serde_json::from_value::<ScopedTicketClaims>(raw.clone()) {
            assert!(
                sign_capability_ticket(&signing_key(), &claims).is_err(),
                "{field}"
            );
        }
        let token = signed(&serde_json::to_vec(&raw)?, b"moondrop-cap-v2\0");
        assert!(
            verify_capability_ticket(
                &signing_key().verifying_key(),
                &token,
                "a",
                "t",
                Probe,
                5,
                100
            )
            .is_err(),
            "{field}"
        );
    }
    Ok(())
}

#[test]
fn offline_lease_is_exact_bounded_and_domain_separated() -> Result<()> {
    let claims = lease();
    let token = sign_offline_file_lease("secret", &claims)?;
    let payload = serde_json::to_vec(&claims)?;
    assert_eq!(token, mac(&payload, b"moondrop-offline-file-v1\0"));
    let verify = |token: &str, scope, floor, now| {
        verify_offline_file_lease("secret", token, "a", "t", scope, floor, now)
    };
    for scope in OFFLINE {
        assert_eq!(verify(&token, scope, 5, 100)?, claims);
        assert_eq!(verify(&token, scope, 4, 699)?, claims);
    }
    for (floor, now) in [(6, 100), (5, 99), (5, 700)] {
        assert!(verify(&token, Probe, floor, now).is_err());
    }
    for (secret, a, t) in [
        ("wrong", "a", "t"),
        ("", "a", "t"),
        ("secret", "b", "t"),
        ("secret", "a", "z"),
    ] {
        assert!(verify_offline_file_lease(secret, &token, a, t, Probe, 5, 100).is_err());
    }
    assert!(sign_offline_file_lease("", &claims).is_err());
    assert!(verify(&mac(&payload, b""), Probe, 5, 100).is_err());
    assert!(verify(
        &token.replace("moondrop-offline-file-v1", "hmac"),
        Probe,
        5,
        100
    )
    .is_err());
    assert!(verify_transfer_ticket_hmac("secret", &token, "a", "t", 100).is_err());
    let only_probe = sign_offline_file_lease(
        "secret",
        &OfflineFileLeaseClaims {
            scopes: vec![Probe],
            ..claims
        },
    )?;
    assert!(verify(&only_probe, SharedRead, 5, 100).is_err());
    Ok(())
}

#[test]
fn even_an_account_secret_holder_cannot_authorize_online_scopes() -> Result<()> {
    for scope in ONLINE {
        let mut claims = lease();
        claims.scopes.push(scope);
        assert!(sign_offline_file_lease("secret", &claims).is_err());
        let token = mac(&serde_json::to_vec(&claims)?, b"moondrop-offline-file-v1\0");
        for required in [Probe, scope] {
            assert!(
                verify_offline_file_lease("secret", &token, "a", "t", required, 5, 100).is_err()
            );
        }
    }
    Ok(())
}

#[test]
fn authenticated_invalid_leases_are_rejected() -> Result<()> {
    for (field, value) in [
        ("nonce", json!(" ")),
        ("iat", json!(i64::MIN)),
        ("exp", json!(701)),
        ("exp", json!(99)),
        ("scopes", json!([])),
        ("source_device_id", json!("")),
        ("extra", Value::Null),
    ] {
        let mut raw = serde_json::to_value(lease())?;
        raw[field] = value;
        if let Ok(claims) = serde_json::from_value::<OfflineFileLeaseClaims>(raw.clone()) {
            assert!(
                sign_offline_file_lease("secret", &claims).is_err(),
                "{field}"
            );
        }
        let token = mac(&serde_json::to_vec(&raw)?, b"moondrop-offline-file-v1\0");
        assert!(
            verify_offline_file_lease("secret", &token, "a", "t", Probe, 5, 100).is_err(),
            "{field}"
        );
    }
    Ok(())
}

#[test]
fn terminal_scope_bounds_the_whole_ticket_and_online_scopes_require_a_pin() -> Result<()> {
    let key = signing_key();
    let mut claims = scoped();
    claims.scopes.push(TerminalOpen);
    claims.exp = claims.iat + 60;
    let token = sign_capability_ticket(&key, &claims)?;
    assert_eq!(
        verify_capability_ticket(&key.verifying_key(), &token, "a", "t", TerminalOpen, 5, 159)?,
        claims
    );
    claims.exp += 1;
    assert!(sign_capability_ticket(&key, &claims).is_err());
    let invalid = signed(&serde_json::to_vec(&claims)?, b"moondrop-cap-v2\0");
    assert!(
        verify_capability_ticket(&key.verifying_key(), &invalid, "a", "t", Probe, 5, 100).is_err()
    );

    claims.exp = claims.iat + 1;
    claims.source_proof_pubkey_b64 = None;
    for scope in ONLINE {
        claims.scopes = vec![Probe, scope];
        assert!(sign_capability_ticket(&key, &claims).is_err());
        let invalid = signed(&serde_json::to_vec(&claims)?, b"moondrop-cap-v2\0");
        assert!(
            verify_capability_ticket(&key.verifying_key(), &invalid, "a", "t", scope, 5, 100)
                .is_err()
        );
    }
    claims.scopes = vec![FileDrop];
    let token = sign_capability_ticket(&key, &claims)?;
    assert_eq!(
        verify_capability_ticket(&key.verifying_key(), &token, "a", "t", FileDrop, 5, 100)?,
        claims
    );
    Ok(())
}
