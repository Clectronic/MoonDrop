//! Self-hosted MoonDrop coordination service.
#![forbid(unsafe_code)]
pub mod auth;
pub mod db;
pub mod routes;
pub mod sync;

pub use routes::{build_app, serve};
pub use sync::sync_once;

use anyhow::{ensure, Context, Result};
use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use moondrop_core::config::CoordConfig;
use rusqlite::Connection;
use std::{
    fmt,
    sync::{Arc, Mutex},
    time::{Instant, SystemTime, UNIX_EPOCH},
};
use tokio::sync::Semaphore;

pub struct AppState {
    pub config: CoordConfig,
    db: Mutex<Connection>,
    password_slots: Arc<Semaphore>,
    sync_lock: tokio::sync::Mutex<()>,
    // Process-local and monotonic: a restarted standby must sync before issuing tickets.
    last_sync: Mutex<Option<Instant>>,
}

impl AppState {
    pub fn new(config: CoordConfig) -> Result<Self> {
        ensure!(
            !config.jwt_secret.trim().is_empty(),
            "jwt_secret is required"
        );
        ensure!(
            config.tls_cert_path.is_some() == config.tls_key_path.is_some(),
            "configure both TLS paths or neither"
        );
        let db = db::open(&config.db_path)?;
        Ok(Self {
            config,
            db: Mutex::new(db),
            password_slots: Arc::new(Semaphore::new(4)),
            sync_lock: tokio::sync::Mutex::new(()),
            last_sync: Mutex::new(None),
        })
    }

    /// Run synchronous SQLite work off the async reactor. Each operation sees
    /// one database generation, including the signing key for that generation.
    pub(crate) async fn with_db<T, F>(self: &Arc<Self>, task: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&mut Connection, &CoordConfig) -> Result<T> + Send + 'static,
    {
        let state = self.clone();
        tokio::task::spawn_blocking(move || {
            let mut db = state
                .db
                .lock()
                .map_err(|_| anyhow::anyhow!("database lock poisoned"))?;
            task(&mut db, &state.config)
        })
        .await
        .context("database worker failed")?
    }

    /// Bound concurrent Argon2 memory use without holding the SQLite lock.
    pub(crate) async fn password_task<T, F>(&self, task: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce() -> Result<T> + Send + 'static,
    {
        let permit = self.password_slots.clone().acquire_owned().await?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            task()
        })
        .await?
    }
}

pub fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

#[derive(Debug)]
struct PublicError(StatusCode, &'static str);

impl fmt::Display for PublicError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.1)
    }
}
impl std::error::Error for PublicError {}

fn reject(status: StatusCode, message: &'static str) -> anyhow::Error {
    PublicError(status, message).into()
}

/// Restrict HTTP error details to deliberately public messages.
pub(crate) struct ApiError(anyhow::Error);
impl From<anyhow::Error> for ApiError {
    fn from(error: anyhow::Error) -> Self {
        Self(error)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, message) = match self.0.downcast_ref::<PublicError>() {
            Some(PublicError(code, message)) => (*code, *message),
            None => {
                eprintln!("coord request failed: {:#}", self.0);
                (StatusCode::INTERNAL_SERVER_ERROR, "internal error")
            }
        };
        (status, Json(serde_json::json!({"error": message}))).into_response()
    }
}
