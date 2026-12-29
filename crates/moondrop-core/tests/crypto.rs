use anyhow::Result;
use ed25519_dalek::SigningKey;
use moondrop_core::crypto::*;
use rand::rngs::OsRng;
use rustls::{pki_types::ServerName, ProtocolVersion};
use std::sync::Arc;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

#[test]
fn persisted_identity_is_stable_and_partial_identity_fails_closed() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let cert = dir.path().join("tls/cert.pem");
    let key = dir.path().join("tls/key.pem");
    let first = load_or_generate_cert(&cert, &key)?;
    let second = load_or_generate_cert(&cert, &key)?;
    assert_eq!(first.fingerprint_sha256, second.fingerprint_sha256);
    assert_eq!(first.key_pem, second.key_pem);
    std::fs::remove_file(&key)?;
    assert!(load_or_generate_cert(cert, key).is_err());
    Ok(())
}

#[tokio::test]
async fn real_tls13_handshake_requires_a_matching_leaf_pin() -> Result<()> {
    let id = generate_self_signed_cert(&["test.local".into(), "192.0.2.3".into()])?;
    assert_eq!(
        cert_pem_fingerprint_sha256(&id.cert_pem)?,
        id.fingerprint_sha256
    );
    let server = TlsAcceptor::from(Arc::new(build_server_tls_config(
        &id.cert_pem,
        &id.key_pem,
    )?));
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    for valid in [true, false] {
        let mut pins = vec!["00".repeat(32)];
        if valid {
            pins.push(id.fingerprint_sha256.to_uppercase());
        }
        let client = TlsConnector::from(Arc::new(build_pinned_client_tls_config(&pins)?));
        let peer = TcpStream::connect(address).await?;
        let (stream, _) = listener.accept().await?;
        let (accepted, connected) = tokio::join!(
            server.accept(stream),
            client.connect(ServerName::try_from("localhost")?, peer)
        );
        if valid {
            let connected = connected?;
            assert!(accepted.is_ok());
            assert_eq!(
                connected.get_ref().1.protocol_version(),
                Some(ProtocolVersion::TLSv1_3)
            );
            assert_eq!(connected.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
        } else {
            assert!(connected.is_err());
            assert!(accepted.is_err());
        }
    }
    assert!(build_pinned_client_tls_config(["invalid"]).is_err());
    assert!(build_pinned_client_tls_config(Vec::<String>::new()).is_err());
    Ok(())
}

#[test]
fn both_ticket_formats_enforce_identity_expiry_and_authenticity() -> Result<()> {
    let key = SigningKey::generate(&mut OsRng);
    let public = key.verifying_key();
    let claims = TransferTicketClaims {
        account_id: "acct".into(),
        source_device_id: "src".into(),
        target_device_id: "dst".into(),
        exp: 1000,
        nonce: "nonce".into(),
    };
    let ed = sign_transfer_ticket_ed25519(&key, &claims);
    let mac = sign_transfer_ticket_hmac("shared", &claims);
    assert_eq!(
        verify_transfer_ticket_ed25519(&public, &ed, "acct", "dst", 999)?,
        claims
    );
    assert_eq!(
        verify_transfer_ticket_hmac("shared", &mac, "acct", "dst", 999)?,
        claims
    );
    assert!(verify_transfer_ticket_hmac("wrong", &mac, "acct", "dst", 999).is_err());
    assert!(verify_transfer_ticket_ed25519(&public, &mac, "acct", "dst", 999).is_err());
    for token in [&ed, &mac] {
        let verify = |t: &str, acct: &str, dest: &str, now| {
            verify_transfer_ticket(Some(&public), Some("shared"), t, acct, dest, now)
        };
        assert_eq!(verify(token, "acct", "dst", 999)?, claims);
        assert!(verify(token, "acct", "dst", 1000).is_err());
        assert!(verify(token, "acct", "dst", 1001).is_err());
        assert!(verify(token, "acct", "other", 999).is_err());
        assert!(verify(token, "other", "dst", 999).is_err());
        let mut changed = token.clone();
        let i = changed.rfind('.').unwrap() + 1;
        let byte = if changed.as_bytes()[i] == b'A' {
            "B"
        } else {
            "A"
        };
        changed.replace_range(i..i + 1, byte);
        assert!(verify(&changed, "acct", "dst", 999).is_err());
    }
    Ok(())
}

#[test]
fn terminal_tickets_are_domain_separated_ttl_bounded_and_revocation_checked() -> Result<()> {
    let key = SigningKey::generate(&mut OsRng);
    let public = key.verifying_key();
    let other_key = SigningKey::generate(&mut OsRng);
    let claims = TerminalTicketClaims {
        purpose: TERMINAL_TICKET_PURPOSE.into(),
        user_id: "user-1".into(),
        source_device_id: "src-dev".into(),
        target_device_id: "dst-dev".into(),
        jti: "jti-1234".into(),
        iat: 1_000,
        exp: 1_060,
        revocation_gen: 3,
    };
    let terminal_token = sign_terminal_ticket(&key, &claims);
    assert!(terminal_token.starts_with(&format!("{TERMINAL_TICKET_DOMAIN}.")));

    // Valid at iat and just before exp, with revocation_gen >= min_revocation_gen.
    assert_eq!(
        verify_terminal_ticket(&public, &terminal_token, "user-1", "dst-dev", 0, 1_000)?,
        claims
    );
    assert_eq!(
        verify_terminal_ticket(&public, &terminal_token, "user-1", "dst-dev", 3, 1_059)?,
        claims
    );

    // Wrong key, user, target, expiry, future iat, revoked generation.
    assert!(verify_terminal_ticket(
        &other_key.verifying_key(),
        &terminal_token,
        "user-1",
        "dst-dev",
        3,
        1_000
    )
    .is_err());
    assert!(
        verify_terminal_ticket(&public, &terminal_token, "user-2", "dst-dev", 3, 1_000).is_err()
    );
    assert!(
        verify_terminal_ticket(&public, &terminal_token, "user-1", "other-dev", 3, 1_000).is_err()
    );
    assert!(
        verify_terminal_ticket(&public, &terminal_token, "user-1", "dst-dev", 3, 1_060).is_err()
    );
    assert!(verify_terminal_ticket(&public, &terminal_token, "user-1", "dst-dev", 3, 999).is_err());
    assert!(
        verify_terminal_ticket(&public, &terminal_token, "user-1", "dst-dev", 4, 1_010).is_err()
    );

    // TTL > 60s or <= 0s must be rejected even with a valid signature.
    let too_long = TerminalTicketClaims {
        exp: 1_061,
        ..claims.clone()
    };
    let too_long_token = sign_terminal_ticket(&key, &too_long);
    assert!(
        verify_terminal_ticket(&public, &too_long_token, "user-1", "dst-dev", 0, 1_005).is_err()
    );

    let zero_ttl = TerminalTicketClaims {
        exp: 1_000,
        ..claims.clone()
    };
    let zero_ttl_token = sign_terminal_ticket(&key, &zero_ttl);
    assert!(verify_terminal_ticket(&public, &zero_ttl_token, "user-1", "dst-dev", 0, 999).is_err());

    // Wrong purpose must be rejected.
    let bad_purpose = TerminalTicketClaims {
        purpose: "transfer".into(),
        ..claims.clone()
    };
    let bad_purpose_token = sign_terminal_ticket(&key, &bad_purpose);
    assert!(
        verify_terminal_ticket(&public, &bad_purpose_token, "user-1", "dst-dev", 0, 1_010).is_err()
    );

    // Strict domain separation: transfer ticket CANNOT verify as terminal ticket,
    // and terminal ticket CANNOT verify as transfer ticket — even if prefix is swapped!
    let transfer_claims = TransferTicketClaims {
        account_id: "user-1".into(),
        source_device_id: "src-dev".into(),
        target_device_id: "dst-dev".into(),
        exp: 1_060,
        nonce: "nonce-1".into(),
    };
    let transfer_ed = sign_transfer_ticket_ed25519(&key, &transfer_claims);
    let transfer_hmac = sign_transfer_ticket_hmac("shared-secret", &transfer_claims);

    assert!(verify_terminal_ticket(&public, &transfer_ed, "user-1", "dst-dev", 0, 1_010).is_err());
    assert!(
        verify_terminal_ticket(&public, &transfer_hmac, "user-1", "dst-dev", 0, 1_010).is_err()
    );
    assert!(
        verify_transfer_ticket_ed25519(&public, &terminal_token, "user-1", "dst-dev", 1_010)
            .is_err()
    );
    assert!(verify_transfer_ticket(
        Some(&public),
        Some("shared-secret"),
        &terminal_token,
        "user-1",
        "dst-dev",
        1_010
    )
    .is_err());

    // Prefix swap attacks must fail strict Ed25519 signature verification due to domain bytes.
    let swapped_to_terminal = format!(
        "{TERMINAL_TICKET_DOMAIN}.{}",
        transfer_ed.split_once('.').unwrap().1
    );
    assert!(
        verify_terminal_ticket(&public, &swapped_to_terminal, "user-1", "dst-dev", 0, 1_010)
            .is_err()
    );

    let swapped_to_transfer = format!("ed25519.{}", terminal_token.split_once('.').unwrap().1);
    assert!(verify_transfer_ticket_ed25519(
        &public,
        &swapped_to_transfer,
        "user-1",
        "dst-dev",
        1_010
    )
    .is_err());

    Ok(())
}
