//! Administrative CLI. Database commands operate on the configured local file.
#![forbid(unsafe_code)]
use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use moondrop_coord::{now, serve, sync_once, AppState};
use moondrop_core::config::CoordConfig;
use std::{
    fs::OpenOptions,
    io::Write,
    path::{Path, PathBuf},
    sync::Arc,
};

#[derive(Parser)]
#[command(version, about = "MoonDrop account and device coordination server")]
struct Cli {
    #[arg(long, global = true, default_value = "coord.toml")]
    config: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the API server and, for a standby, the replication loop.
    Serve,
    /// Provision local accounts.
    #[command(subcommand)]
    User(User),
    /// Issue private registration codes.
    #[command(subcommand)]
    Invite(Invite),
    /// Import a single snapshot into the configured standby.
    SyncNow,
    /// Create a new configuration with random secrets, refusing to overwrite.
    InitConfig,
}

#[derive(Subcommand)]
enum User {
    Create {
        #[arg(long)]
        username: String,
        /// Defaults to the MOONDROP_PASSWORD environment variable.
        #[arg(long)]
        password: Option<String>,
    },
}

#[derive(Subcommand)]
enum Invite {
    Create {
        #[arg(long, default_value_t = 1)]
        max_uses: u32,
        /// Lifetime in seconds. Omit to create a non-expiring invite.
        #[arg(long)]
        expires_in_secs: Option<u32>,
    },
}

fn init_config(path: &Path) -> Result<()> {
    let mut config = toml::to_string_pretty(&CoordConfig::default())?;
    // Replace the empty list with an optional array-of-tables example.
    config = config.replace(
        "mesh_relays = []",
        r#"# Replace these examples with your actual relay endpoints.
# [[mesh_relays]]
# name = "Domestic Primary"
# url = "tcp://domestic.example.com:11010"
# region = "Domestic"
# priority = 1
#
# [[mesh_relays]]
# name = "Overseas Backup"
# url = "tcp://overseas.example.com:11010"
# region = "Overseas"
# priority = 2"#,
    );
    let mut opts = OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(path)
        .with_context(|| format!("create {}", path.display()))?;
    writeln!(
        file,
        "# Protect this file and use TLS or a trusted reverse proxy."
    )?;
    writeln!(
        file,
        "# tls_cert_path = \"coord.pem\"\n# tls_key_path = \"coord-key.pem\""
    )?;
    writeln!(
        file,
        "# For Standby set role, primary_url and the primary's sync_secret."
    )?;
    writeln!(file, "# primary_url = \"https://primary.example.com\"")?;
    file.write_all(config.as_bytes())?;
    println!("Created {}", path.display());
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    if matches!(cli.command, Command::InitConfig) {
        return init_config(&cli.config);
    }
    let state = Arc::new(AppState::new(CoordConfig::load(cli.config)?)?);
    match cli.command {
        Command::Serve => serve(state).await?,
        Command::SyncNow => {
            sync_once(state).await?;
            println!("Snapshot applied");
        }
        Command::User(User::Create { username, password }) => {
            let password = password
                .or_else(|| std::env::var("MOONDROP_PASSWORD").ok())
                .context("provide MOONDROP_PASSWORD or --password")?;
            println!("{}", state.create_user(username, password).await?);
        }
        Command::Invite(Invite::Create {
            max_uses,
            expires_in_secs,
        }) => {
            let expiration = expires_in_secs.map(|seconds| now() + i64::from(seconds));
            println!("{}", state.create_invite(max_uses, expiration).await?);
        }
        Command::InitConfig => unreachable!(),
    }
    Ok(())
}
