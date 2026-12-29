use ed25519_dalek::{Signer, SigningKey};
use moondrop_terminal::{
    auth::*,
    protocol::{GridSize, TERMINAL_ALPN},
    ticket::Shell,
};
use russh::keys::ssh_encoding::base64::{Base64Unpadded, Encoding};

// Independent OpenSSL Ed25519 + SHA-256 vectors, network-order >BHH.
const TICKET: &str = "moondrop-terminal-v1.eyJwdXJwb3NlIjoidGVybWluYWwiLCJ1c2VyX2lkIjoidXNlci03Iiwic291cmNlX2RldmljZV9pZCI6InNyYyIsInRhcmdldF9kZXZpY2VfaWQiOiJkc3QiLCJqdGkiOiJqdGktNDIiLCJpYXQiOjE3MDAwMDAwMDAsImV4cCI6MTcwMDAwMDA2MCwicmV2b2NhdGlvbl9nZW4iOjl9.uwXgN32CLaPbd7lfj0vAt2y15Id4Bk_qlgBbowgzikReQn5-RGFJW23fK_96N_Wy2cb7VPcjjFaRDo3rBsfCCw";
const TLS: &str = "YRkBwZD6wLv4cuUxxvuUdqADwrjtqWlA1WYu6atlpoU";
const PUB: &str = "oJql9HpnWYAv-VX43C0qFKXJnSO-l_hkEn_5ODRVpPA";
const NOW: i64 = 1_700_000_000;
const SERVER: &str = "abababababababababababababababababababababababababababababababab";
const CLIENT: &str = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";
fn issuer() -> SigningKey {
    SigningKey::from_bytes(&[0x11; 32])
}
fn device() -> SigningKey {
    SigningKey::from_bytes(&[0x22; 32])
}
fn nonce() -> [u8; 32] {
    std::array::from_fn(|i| i as u8)
}
fn exporter() -> [u8; 32] {
    std::array::from_fn(|i| i as u8 + 32)
}
fn claims() -> ProductionTerminalTicketClaims {
    ProductionTerminalTicketClaims {
        purpose: "terminal".into(),
        user_id: "user-7".into(),
        source_device_id: "src".into(),
        target_device_id: "dst".into(),
        jti: "jti-42".into(),
        iat: NOW,
        exp: NOW + 60,
        revocation_gen: 9,
    }
}
fn verify(token: &str, now: i64) -> Result<ProductionTerminalTicketClaims, Error> {
    verify_terminal_ticket(&issuer().verifying_key(), token, "user-7", "dst", 9, now)
}
fn challenge() -> PeerTerminalChallengeResponse {
    PeerTerminalChallengeResponse {
        challenge_id: "cid".into(),
        nonce_b64: "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8".into(),
        tls_binding_b64: TLS.into(),
        expires_at: NOW + 1,
    }
}
#[test]
fn production_v1_golden_vectors() {
    assert_eq!(TERMINAL_ALPN, TERMINAL_TICKET_DOMAIN.as_bytes());
    assert_eq!(EXPORTER_LABEL, b"EXPORTER-moondrop-terminal-v1");
    assert_eq!(sign_terminal_ticket(&issuer(), &claims()), TICKET);
    assert_eq!(verify(TICKET, NOW).unwrap(), claims());
    assert_eq!(compute_tls_binding(&exporter(), SERVER, &nonce()), TLS);
    for (shell, cols, rows, binding, sig) in [
        (
            Shell::PowerShell,
            345,
            267,
            "ecOhRrj5J1PII5940L9Ty5LXCDJHwjS5DxIP8AcOz7M",
            "ZfzhAc7UcH95Rrg9yFC6maIQy1crfXWZen7YdiZZr2oOidlX4Tjskg4CE65v-o6f_6_1dwYhSV1E6qAaLpL5AA",
        ),
        (
            Shell::Cmd,
            80,
            24,
            "Psw5nM-jZbOzQouz3CvL_ELa-71vbt1-fz7oPiAecFg",
            "g89Jj3nAiEFAHD5-qva_sIEPRItLYmShV5C1RLgsPhLtevEbHa0LH8IZLgfkCfaVuZNosj1J72hmhMLY1rDuBA",
        ),
    ] {
        let req = challenge()
            .into_open(
                NOW,
                &exporter(),
                SERVER,
                TICKET.into(),
                &device(),
                CLIENT,
                shell,
                GridSize::new(cols, rows).unwrap(),
            )
            .unwrap();
        assert_eq!(req.open_binding_b64, binding);
        assert_eq!(req.tls_binding_b64, TLS);
        assert_eq!(req.proof_pubkey_b64, PUB);
        assert_eq!(req.proof_sig_b64, sig);
        assert!(verify_terminal_open_proof_with_trusted_key(
            &device().verifying_key(),
            PUB,
            sig,
            &nonce(),
            &exporter(),
            TICKET,
            CLIENT,
            shell.wire_tag(),
            cols,
            rows
        ));
    }
}
#[test]
fn lifetime_identity_and_revocation() {
    assert!(verify(TICKET, NOW + 59).is_ok());
    for now in [NOW - 1, NOW + 60] {
        assert_eq!(verify(TICKET, now), Err(Error::Lifetime));
    }
    for (iat, exp) in [
        (NOW, NOW),
        (NOW, NOW - 1),
        (NOW, NOW + 61),
        (i64::MIN, i64::MAX),
    ] {
        let c = ProductionTerminalTicketClaims {
            iat,
            exp,
            ..claims()
        };
        assert_eq!(
            verify(&sign_terminal_ticket(&issuer(), &c), NOW),
            Err(Error::Lifetime)
        );
    }
    let mut c = claims();
    c.exp = NOW + 1;
    assert!(verify(&sign_terminal_ticket(&issuer(), &c), NOW).is_ok());
    c.revocation_gen = 8;
    assert_eq!(
        verify(&sign_terminal_ticket(&issuer(), &c), NOW),
        Err(Error::Revoked)
    );
    for field in [
        "purpose",
        "source_device_id",
        "target_device_id",
        "user_id",
        "jti",
    ] {
        let mut value = serde_json::to_value(claims()).unwrap();
        value[field] = " \t".into();
        let c = serde_json::from_value(value).unwrap();
        assert_eq!(
            verify(&sign_terminal_ticket(&issuer(), &c), NOW),
            Err(Error::Identity)
        );
    }
    for (user, target) in [("other", "dst"), ("user-7", "other")] {
        assert_eq!(
            verify_terminal_ticket(&issuer().verifying_key(), TICKET, user, target, 9, NOW),
            Err(Error::Identity)
        );
    }
}
#[test]
fn raw_json_is_signed_and_unknown_or_duplicate_fields_fail() {
    let raw = serde_json::to_string_pretty(&claims()).unwrap();
    let b64 = |v: &[u8]| {
        Base64Unpadded::encode_string(v)
            .replace('+', "-")
            .replace('/', "_")
    };
    let sign = |data: &str| {
        let sig = issuer().sign(format!("moondrop-terminal-v1\0{data}").as_bytes());
        format!(
            "moondrop-terminal-v1.{}.{}",
            b64(data.as_bytes()),
            b64(&sig.to_bytes())
        )
    };
    assert_eq!(verify(&sign(&raw), NOW).unwrap(), claims());
    for extra in [r#""scope":"terminal.open","#, r#""jti":"other","#] {
        let json = format!("{{{extra}{}", &raw[1..]);
        assert_eq!(verify(&sign(&json), NOW), Err(Error::Malformed));
    }
    let altered = TICKET.replace(TICKET.split('.').nth(1).unwrap(), &b64(raw.as_bytes()));
    assert_eq!(verify(&altered, NOW), Err(Error::Signature));
}
#[test]
fn strict_domain_and_url_encoding() {
    for bad in [
        format!("{TICKET}."),
        format!("{TICKET}="),
        TICKET.replace('_', "/"),
        TICKET.replace('-', "+"),
        TICKET.replace("v1.", "v2."),
        TICKET.replace("v1.", "v1. "),
        TICKET.replace("CCw", "CCx"),
        sign_terminal_ticket(&device(), &claims()),
    ] {
        assert!(verify(&bad, NOW).is_err());
    }
}
#[test]
fn unregistered_key_and_replayed_proof_fail() {
    let trusted = device().verifying_key();
    let (pk, sig) =
        sign_terminal_open_proof(&device(), &nonce(), &exporter(), TICKET, CLIENT, 2, 80, 24);
    let (other, forged) =
        sign_terminal_open_proof(&issuer(), &nonce(), &exporter(), TICKET, CLIENT, 2, 80, 24);
    let check = |p: &str, s: &str, n, e, t: &str, c: &str, tag, x, y| {
        verify_terminal_open_proof_with_trusted_key(&trusted, p, s, &n, &e, t, c, tag, x, y)
    };
    for (p, s) in [
        (&other, &forged),
        (&pk, &forged),
        (&other, &sig),
        (&pk, &String::new()),
    ] {
        assert!(!check(p, s, nonce(), exporter(), TICKET, CLIENT, 2, 80, 24));
    }
    for (n, e, t, c, tag, x, y) in [
        (exporter(), nonce(), TICKET, CLIENT, 2, 80, 24),
        (nonce(), [5; 32], TICKET, CLIENT, 2, 80, 24),
        ([5; 32], exporter(), TICKET, CLIENT, 2, 80, 24),
        (nonce(), exporter(), "other", CLIENT, 2, 80, 24),
        (nonce(), exporter(), TICKET, SERVER, 2, 80, 24),
        (nonce(), exporter(), TICKET, CLIENT, 1, 80, 24),
        (nonce(), exporter(), TICKET, CLIENT, 2, 81, 24),
        (nonce(), exporter(), TICKET, CLIENT, 2, 80, 25),
    ] {
        assert!(!check(&pk, &sig, n, e, t, c, tag, x, y));
    }
}
#[test]
fn challenge_must_match_connection_and_time() {
    let open = |ch: PeerTerminalChallengeResponse, now, e, server: &str| {
        ch.into_open(
            now,
            &e,
            server,
            TICKET.into(),
            &device(),
            CLIENT,
            Shell::Cmd,
            GridSize::new(80, 24).unwrap(),
        )
    };
    for (now, e, server) in [
        (NOW + 1, exporter(), SERVER),
        (NOW, exporter(), CLIENT),
        (NOW, [0; 32], SERVER),
        (NOW, nonce(), SERVER),
    ] {
        assert!(matches!(
            open(challenge(), now, e, server),
            Err(Error::Challenge)
        ));
    }
    let mut bad = challenge();
    bad.nonce_b64 = "AA".into();
    assert!(open(bad, NOW, exporter(), SERVER).is_err());
}
