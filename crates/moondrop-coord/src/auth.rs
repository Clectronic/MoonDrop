//! Argon2id credentials, account JWTs, and opaque refresh and device tokens.
use crate::{db, now, reject, ApiError, AppState};
use anyhow::{anyhow, Result};
use argon2::{
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Algorithm, Argon2, Params, Version,
};
use axum::{
    extract::FromRequestParts,
    http::{header::AUTHORIZATION, request::Parts, StatusCode},
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use jsonwebtoken::{
    decode, encode, Algorithm as JwtAlg, DecodingKey, EncodingKey, Header, Validation,
};
use moondrop_core::{config::CoordConfig, protocol::AuthResponse};
use rand::{rngs::OsRng, RngCore};
use rusqlite::{params, Connection, OptionalExtension, Transaction};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::Arc;

const DAY: i64 = 86_400;

pub(crate) fn unauthorized() -> anyhow::Error {
    reject(StatusCode::UNAUTHORIZED, "invalid or expired credentials")
}

pub(crate) fn validate_credentials(username: &str, password: &str) -> Result<()> {
    if username.trim().is_empty()
        || username.len() > 128
        || username.trim() != username
        || password.is_empty()
        || password.len() > 1024
    {
        return Err(reject(
            StatusCode::BAD_REQUEST,
            "invalid username or password",
        ));
    }
    Ok(())
}

pub fn hash_password(password: &str) -> Result<String> {
    let salt = SaltString::generate(&mut OsRng);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, Params::default())
        .hash_password(password.as_bytes(), &salt)
        .map(|hash| hash.to_string())
        .map_err(|e| anyhow!("password hashing failed: {e}"))
}

pub fn verify_password(password: &str, hash: &str) -> bool {
    PasswordHash::new(hash).is_ok_and(|parsed| {
        Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok()
    })
}

pub(crate) fn random_token() -> String {
    let mut bytes = [0; 32];
    OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

pub(crate) fn token_hash(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

#[derive(Serialize, Deserialize)]
struct Claims {
    sub: String,
    iat: i64,
    exp: i64,
}

/// Issue credentials inside the account creation or refresh transaction.
pub(crate) fn issue(
    tx: &Transaction<'_>,
    cfg: &CoordConfig,
    account: &str,
) -> Result<AuthResponse> {
    let (user, mesh_config) = db::account_config(tx, cfg, account, None)?;
    let time = now();
    let claims = Claims {
        sub: account.to_owned(),
        iat: time,
        exp: time + DAY,
    };
    let access_token = encode(
        &Header::new(JwtAlg::HS256),
        &claims,
        &EncodingKey::from_secret(cfg.jwt_secret.as_bytes()),
    )?;
    let refresh_token = random_token();
    tx.execute(
        "INSERT INTO refresh_tokens(token_hash,user_id,expires_at,created_at) VALUES(?1,?2,?3,?4)",
        params![token_hash(&refresh_token), account, time + 30 * DAY, time],
    )?;
    Ok(AuthResponse {
        access_token,
        refresh_token,
        user,
        mesh_config,
        ticket_verify_public_key_b64: db::public_key(tx)?,
    })
}

/// The HTTP extractor checks JWT signatures and hashes opaque tokens. Resolve
/// identity inside the operation's transaction to avoid a revocation race.
pub(crate) enum Bearer {
    Account(String),
    DeviceHash(String),
}

impl FromRequestParts<Arc<AppState>> for Bearer {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<AppState>,
    ) -> Result<Self, Self::Rejection> {
        let token = parts
            .headers
            .get(AUTHORIZATION)
            .and_then(|h| h.to_str().ok())
            .and_then(|h| h.split_once(' '))
            .filter(|(scheme, token)| scheme.eq_ignore_ascii_case("Bearer") && !token.is_empty())
            .map(|(_, token)| token)
            .ok_or_else(unauthorized)?;
        if token.contains('.') {
            let mut validation = Validation::new(JwtAlg::HS256);
            validation.leeway = 0;
            let claims = decode::<Claims>(
                token,
                &DecodingKey::from_secret(state.config.jwt_secret.as_bytes()),
                &validation,
            )
            .map_err(|_| unauthorized())?
            .claims;
            if claims.exp <= now() {
                return Err(unauthorized().into());
            }
            Ok(Self::Account(claims.sub))
        } else {
            Ok(Self::DeviceHash(token_hash(token)))
        }
    }
}

impl Bearer {
    /// A device principal cannot create, replace, or revoke device credentials.
    pub(crate) fn user(self, db: &Connection) -> Result<String> {
        let Self::Account(id) = self else {
            return Err(unauthorized());
        };
        db.query_row("SELECT id FROM users WHERE id=?1", [id], |r| r.get(0))
            .optional()?
            .ok_or_else(unauthorized)
    }

    /// Returns (account id, device id) for an active device only.
    pub(crate) fn device(self, db: &Connection) -> Result<(String, String)> {
        let Self::DeviceHash(hash) = self else {
            return Err(unauthorized());
        };
        db.query_row(
            "SELECT user_id,id FROM devices WHERE device_token_hash=?1 AND revoked=0",
            [hash],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?
        .ok_or_else(unauthorized)
    }

    pub(crate) fn account(self, db: &Connection) -> Result<String> {
        match self {
            Self::Account(_) => self.user(db),
            Self::DeviceHash(_) => Ok(self.device(db)?.0),
        }
    }
}
