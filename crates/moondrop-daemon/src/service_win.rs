//! Windows Service Control Manager entry point for MoonDrop 3.0.
//!
//! Supervises:
//! - In-process overlay mesh physical-network change notifications (ZERO external mesh binaries).
//! - Managed white-label capture host (`runtime/capture/moondrop-capture.exe`) via `CaptureSupervisor`.

use crate::{state::AppState, Daemon};
use anyhow::{ensure, Context, Result};
use moondrop_core::config::DaemonConfig;
use std::{
    ffi::OsString,
    path::PathBuf,
    sync::{Arc, Mutex, OnceLock, Weak},
    time::Duration,
};
use tokio_util::sync::CancellationToken;
use windows_service::{
    define_windows_service,
    service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
        ServiceType, SessionChangeReason,
    },
    service_control_handler::{self, ServiceControlHandlerResult},
    service_dispatcher,
};

pub use crate::{DEFAULT_SERVICE_NAME, LEGACY_SERVICE_NAME};

const NET_WATCH_INTERVAL: Duration = Duration::from_secs(3);

struct ServiceOptions {
    path: PathBuf,
    defaults: DaemonConfig,
    custom: bool,
    service_name: String,
}

static OPTIONS: OnceLock<ServiceOptions> = OnceLock::new();
define_windows_service!(ffi_main, service_main);

fn normalize_service_name(service_name: &str) -> String {
    let trimmed = service_name.trim();
    if trimmed.is_empty() {
        DEFAULT_SERVICE_NAME.to_owned()
    } else {
        trimmed.to_owned()
    }
}

pub fn dispatch(
    path: PathBuf,
    defaults: DaemonConfig,
    custom: bool,
    service_name: impl Into<String>,
) -> Result<()> {
    let service_name = normalize_service_name(&service_name.into());
    ensure!(
        OPTIONS
            .set(ServiceOptions {
                path,
                defaults,
                custom,
                service_name: service_name.clone(),
            })
            .is_ok(),
        "dispatcher already started"
    );
    service_dispatcher::start(&service_name, ffi_main)?;
    Ok(())
}

fn service_main(arguments: Vec<OsString>) {
    let scm_name = arguments
        .first()
        .and_then(|arg| arg.to_str())
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(str::to_owned);
    if let Err(e) = run(scm_name) {
        tracing::error!("service: {e:#}")
    }
}

#[derive(Default)]
struct NetworkWatchState {
    last_physical_ips: Vec<String>,
}

#[derive(Debug, PartialEq, Eq)]
struct NetworkWatchDecision {
    notify_mesh_changed: bool,
    trigger_heartbeat: bool,
}

/// Computes physical network identities by reusing `moondrop_mesh::physical_network_identity`
/// (M-05) so service-level watching and mesh-internal monitoring follow one single rule:
/// IPv4 addresses are preserved verbatim while IPv6 addresses are masked to `/64` prefixes.
fn network_identities(ips: &[String]) -> Vec<std::net::IpAddr> {
    let parsed: Vec<std::net::IpAddr> = ips.iter().filter_map(|ip| ip.parse().ok()).collect();
    moondrop_mesh::physical_network_identity(&parsed)
}

impl NetworkWatchState {
    fn on_poll(&mut self, physical_ips: Vec<String>) -> NetworkWatchDecision {
        let net_came_up = self.last_physical_ips.is_empty() && !physical_ips.is_empty();
        let net_changed = !self.last_physical_ips.is_empty()
            && !physical_ips.is_empty()
            && self.last_physical_ips != physical_ips;
        let net_moved = !self.last_physical_ips.is_empty()
            && !physical_ips.is_empty()
            && network_identities(&self.last_physical_ips) != network_identities(&physical_ips);
        self.last_physical_ips = physical_ips;
        NetworkWatchDecision {
            notify_mesh_changed: net_came_up || net_moved,
            trigger_heartbeat: net_came_up || net_changed,
        }
    }
}

async fn sample_physical_ips(daemon: &Daemon) -> Vec<String> {
    let mesh = daemon.state.snapshot().mesh_config;
    tokio::task::spawn_blocking(move || crate::mesh_mgr::physical_network_ips(mesh.as_ref()))
        .await
        .unwrap_or_default()
}

async fn watch_network_and_mesh(daemon: &Daemon, stop: CancellationToken) {
    let mut watch = NetworkWatchState {
        last_physical_ips: sample_physical_ips(daemon).await,
    };
    let mut tick = tokio::time::interval(NET_WATCH_INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = stop.cancelled() => break,
            _ = tick.tick() => {
                let ips = sample_physical_ips(daemon).await;
                let decision = watch.on_poll(ips);
                if decision.trigger_heartbeat {
                    daemon.state.sync_proxy_bypass().await;
                    daemon.state.trigger_heartbeat();
                }
                if decision.notify_mesh_changed {
                    tracing::info!("physical network interface changed; notifying in-process mesh");
                    daemon.state.mesh.notify_network_changed().await;
                }
            }
        }
    }
}

async fn watch_capture_host(daemon: &Daemon, stop: CancellationToken) {
    if crate::capture_supervisor::resolve_capture_binary().is_none() {
        stop.cancelled().await;
        return;
    }
    daemon.state.capture_supervisor.run_loop(stop).await;
}

fn run(scm_name: Option<String>) -> Result<()> {
    let opts = OPTIONS.get().context("missing service options")?;
    let service_name = scm_name.as_deref().unwrap_or(opts.service_name.as_str());
    let stop = CancellationToken::new();
    let signal = stop.clone();
    let active_state: Arc<Mutex<Option<Weak<AppState>>>> = Arc::new(Mutex::new(None));
    let state_for_scm = active_state.clone();
    let handle = service_control_handler::register(service_name, move |control| {
        match control {
            ServiceControl::Stop | ServiceControl::Shutdown => signal.cancel(),
            ServiceControl::SessionChange(param) => {
                // N1-01: Immediately terminate all host ConPTY sessions on desktop lock,
                // disconnect, logoff, or session termination!
                // N1-02: Refresh `ipc.json` DACL when an interactive console user logs on/unlocks!
                let live = state_for_scm
                    .lock()
                    .ok()
                    .and_then(|g| g.as_ref().and_then(Weak::upgrade));
                if let Some(st) = live {
                    match param.reason {
                        SessionChangeReason::SessionLogon
                        | SessionChangeReason::SessionLogoff
                        | SessionChangeReason::ConsoleConnect
                        | SessionChangeReason::ConsoleDisconnect
                        | SessionChangeReason::SessionTerminate
                        | SessionChangeReason::RemoteConnect
                        | SessionChangeReason::RemoteDisconnect => {
                            st.terminal.close_host_sessions();
                            if let Err(err) = st.rotate_ipc() {
                                tracing::error!(
                                    "IPC credential rotation publication failed: {err:#}"
                                );
                            }
                        }
                        SessionChangeReason::SessionUnlock => {
                            if let Err(err) =
                                crate::ipc_server::publish(&st, true, &st.ipc.read().unwrap().auth)
                            {
                                tracing::warn!("refresh ipc.json DACL on session change: {err:#}");
                            }
                        }
                        SessionChangeReason::SessionLock => st.terminal.close_host_sessions(),
                        _ if crate::host_probe::session_state()
                            != moondrop_core::protocol::SessionState::Active =>
                        {
                            st.terminal.close_host_sessions()
                        }
                        _ => {}
                    }
                }
            }
            ServiceControl::Interrogate => {}
            _ => return ServiceControlHandlerResult::NotImplemented,
        }
        ServiceControlHandlerResult::NoError
    })?;
    let report = |current_state, code| {
        let pending = matches!(
            current_state,
            ServiceState::StartPending | ServiceState::StopPending
        );
        handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state,
            controls_accepted: if current_state == ServiceState::Running {
                ServiceControlAccept::STOP
                    | ServiceControlAccept::SHUTDOWN
                    | ServiceControlAccept::SESSION_CHANGE
            } else {
                ServiceControlAccept::empty()
            },
            exit_code: ServiceExitCode::Win32(code),
            checkpoint: u32::from(pending),
            wait_hint: Duration::from_secs(if pending { 15 } else { 0 }),
            process_id: None,
        })
    };
    report(ServiceState::StartPending, 0)?;
    let result = (|| -> Result<()> {
        ensure!(
            !opts.custom || opts.path.try_exists()?,
            "missing service config"
        );
        let cfg = crate::cli::load_config(&opts.path, opts.defaults.clone())?;
        let runtime = tokio::runtime::Runtime::new()?;
        let result: Result<()> = runtime.block_on(async {
            let daemon = Daemon::run(cfg, opts.path.clone()).await?;
            *active_state.lock().unwrap() = Some(Arc::downgrade(&daemon.state));
            report(ServiceState::Running, 0)?;
            let (pending, (), ()) = tokio::join!(
                async {
                    tokio::select! {
                        _ = stop.cancelled() => {},
                        _ = daemon.stopped() => stop.cancel(),
                    }
                    report(ServiceState::StopPending, 0)
                },
                watch_network_and_mesh(&daemon, stop.clone()),
                watch_capture_host(&daemon, stop.clone()),
            );
            *active_state.lock().unwrap() = None;
            daemon.shutdown().await;
            pending?;
            Ok(())
        });
        runtime.shutdown_timeout(Duration::from_secs(3));
        result
    })();
    report(ServiceState::Stopped, u32::from(result.is_err()))?;
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv6_temporary_rotation_triggers_heartbeat_without_mesh_reset() {
        let mut w = NetworkWatchState::default();
        assert_eq!(
            w.on_poll(vec!["192.168.5.9".into(), "240e:476:1e08:c7::1111".into(),]),
            NetworkWatchDecision {
                notify_mesh_changed: true,
                trigger_heartbeat: true,
            }
        );
        assert_eq!(
            w.on_poll(vec!["192.168.5.9".into(), "240e:476:1e08:c7::2222".into(),]),
            NetworkWatchDecision {
                notify_mesh_changed: false,
                trigger_heartbeat: true,
            }
        );
        // Switching physical IPv4 interface notifies mesh immediately.
        assert_eq!(
            w.on_poll(vec!["192.168.1.3".into(), "240e:476:1e08:c7::2222".into(),]),
            NetworkWatchDecision {
                notify_mesh_changed: true,
                trigger_heartbeat: true,
            }
        );
        // Switching IPv6 /64 prefix also notifies mesh immediately.
        assert_eq!(
            w.on_poll(vec!["192.168.1.3".into(), "240e:476:1e08:c8::2222".into(),]),
            NetworkWatchDecision {
                notify_mesh_changed: true,
                trigger_heartbeat: true,
            }
        );
    }

    #[test]
    fn service_name_normalization_falls_back_to_default() {
        assert_eq!(normalize_service_name(""), DEFAULT_SERVICE_NAME);
        assert_eq!(normalize_service_name("   "), DEFAULT_SERVICE_NAME);
        assert_eq!(
            normalize_service_name(LEGACY_SERVICE_NAME),
            LEGACY_SERVICE_NAME
        );
    }
}
