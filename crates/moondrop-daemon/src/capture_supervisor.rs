//! Pure testable state machine and Windows Session 0 -> active interactive console
//! supervisor for `runtime/capture/moondrop-capture.exe`.
//!
//! Guarantees:
//! - Idempotent first-run credential provisioning (`H-02`) before every spawn.
//! - Cross-session Windows Session 0 -> active interactive console spawn (`H-03`) with
//!   `ProcessIdToSessionId(pid) == target_session_id` verification before entering `Running`.
//! - Kill-On-Close Windows Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) on every
//!   spawned capture host process so zero orphan processes survive crashes or shutdowns.
//! - Exponential crash backoff + circuit breaker with healthy-uptime recovery (`U-H01`).
//! - Session lock / Winlogon / fast-user-switch (`WTSGetActiveConsoleSessionId`) handling
//!   without spurious crash counting (`U-H02`).
//! - Cooperative shutdown (`H-06`) via authenticated `POST /api/shutdown` + stdin `"stop\n"`
//!   with 5-second drain deadline, real exit-code preservation, and Job Object fallback (`U-H03`).

use anyhow::{Context, Result};
use moondrop_core::config::DaemonConfig;
use std::{
    collections::VecDeque,
    io::Write,
    path::{Path, PathBuf},
    process::{Child, ChildStdin, Command, Stdio},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio_util::sync::CancellationToken;

#[cfg(windows)]
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};

pub const CAPTURE_SUBDIR: &str = "capture";
pub const CAPTURE_BINARY_NAME: &str = "moondrop-capture.exe";

/// Resolves `runtime/capture/moondrop-capture.exe` relative to `base_dir`.
pub fn resolve_capture_binary_in(base_dir: &Path) -> Option<PathBuf> {
    crate::resolve_runtime_binary_in(base_dir, CAPTURE_SUBDIR, CAPTURE_BINARY_NAME)
}

/// Resolves `runtime/capture/moondrop-capture.exe` relative to the current executable.
pub fn resolve_capture_binary() -> Option<PathBuf> {
    crate::resolve_runtime_binary(CAPTURE_SUBDIR, CAPTURE_BINARY_NAME)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsoleDesktopState {
    Active,
    Locked,
    Winlogon,
    Disconnected,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopReason {
    Shutdown,
    SessionSwitch { next_session_id: u32 },
    SessionDisconnected,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SupervisorState {
    Stopped,
    WaitingForSession,
    Starting {
        session_id: u32,
    },
    Running {
        session_id: u32,
        pid: u32,
        started_at: Instant,
    },
    Backoff {
        attempt: u32,
        retry_at: Instant,
    },
    CircuitOpen {
        opened_at: Instant,
        retry_at: Instant,
        consecutive_failures: u32,
    },
    Stopping {
        reason: StopReason,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SupervisorEvent {
    StartRequested,
    ProcessSpawned {
        pid: u32,
        session_id: u32,
    },
    SpawnFailed,
    ProcessExited {
        exit_code: Option<i32>,
        graceful: bool,
    },
    SessionChanged {
        session_id: Option<u32>,
        desktop: ConsoleDesktopState,
    },
    Tick,
    StopRequested,
    ManualReset,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SupervisorAction {
    None,
    Spawn { session_id: u32 },
    GracefulStop { reason: StopReason },
    RestartInSession { new_session_id: u32 },
    ScheduleWake(Instant),
}

#[derive(Debug, Clone, Copy)]
pub struct SupervisorPolicy {
    pub base_backoff: Duration,
    pub max_backoff: Duration,
    pub crash_window: Duration,
    pub circuit_breaker_threshold: u32,
    pub circuit_cooldown: Duration,
    pub healthy_uptime: Duration,
    pub graceful_stop_timeout: Duration,
}

impl Default for SupervisorPolicy {
    fn default() -> Self {
        Self {
            base_backoff: Duration::from_secs(1),
            max_backoff: Duration::from_secs(30),
            crash_window: Duration::from_secs(60),
            circuit_breaker_threshold: 5,
            circuit_cooldown: Duration::from_secs(120),
            healthy_uptime: Duration::from_secs(30),
            graceful_stop_timeout: Duration::from_secs(5),
        }
    }
}

/// Exact outcome of stopping a managed capture child process (`H-06`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StopOutcome {
    pub exit_code: Option<i32>,
    pub graceful: bool,
    pub forced: bool,
}

/// Pure deterministic state machine for capture-host lifecycle supervision (`U-H01`, `U-H02`).
pub struct SupervisorStateMachine {
    policy: SupervisorPolicy,
    state: SupervisorState,
    active_console_session: Option<u32>,
    desktop_state: ConsoleDesktopState,
    recent_crashes: VecDeque<Instant>,
    consecutive_failures: u32,
    pending_session_switch: Option<u32>,
}

impl SupervisorStateMachine {
    pub fn new(policy: SupervisorPolicy) -> Self {
        Self {
            policy,
            state: SupervisorState::Stopped,
            active_console_session: None,
            desktop_state: ConsoleDesktopState::Disconnected,
            recent_crashes: VecDeque::new(),
            consecutive_failures: 0,
            pending_session_switch: None,
        }
    }

    pub fn state(&self) -> &SupervisorState {
        &self.state
    }

    pub fn desktop_state(&self) -> ConsoleDesktopState {
        self.desktop_state
    }

    pub fn active_console_session(&self) -> Option<u32> {
        self.active_console_session
    }

    pub fn consecutive_failures(&self) -> u32 {
        self.consecutive_failures
    }

    pub fn policy(&self) -> SupervisorPolicy {
        self.policy
    }

    fn prune_crashes(&mut self, now: Instant) {
        while let Some(&ts) = self.recent_crashes.front() {
            if now.saturating_duration_since(ts) > self.policy.crash_window {
                self.recent_crashes.pop_front();
            } else {
                break;
            }
        }
    }

    fn compute_backoff(&self, failure_count: u32) -> Duration {
        let shift = failure_count.saturating_sub(1).min(10);
        let factor = 1u32.checked_shl(shift).unwrap_or(u32::MAX);
        self.policy
            .base_backoff
            .saturating_mul(factor)
            .min(self.policy.max_backoff)
    }

    fn record_failure(&mut self, now: Instant) -> SupervisorAction {
        self.prune_crashes(now);
        self.recent_crashes.push_back(now);
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        if self.recent_crashes.len() as u32 >= self.policy.circuit_breaker_threshold {
            let retry_at = now + self.policy.circuit_cooldown;
            self.state = SupervisorState::CircuitOpen {
                opened_at: now,
                retry_at,
                consecutive_failures: self.consecutive_failures,
            };
            SupervisorAction::ScheduleWake(retry_at)
        } else {
            let delay = self.compute_backoff(self.consecutive_failures);
            let retry_at = now + delay;
            self.state = SupervisorState::Backoff {
                attempt: self.consecutive_failures,
                retry_at,
            };
            SupervisorAction::ScheduleWake(retry_at)
        }
    }

    pub fn handle(&mut self, event: SupervisorEvent, now: Instant) -> SupervisorAction {
        match event {
            SupervisorEvent::ManualReset => {
                self.recent_crashes.clear();
                self.consecutive_failures = 0;
                self.pending_session_switch = None;
                if matches!(
                    self.state,
                    SupervisorState::CircuitOpen { .. } | SupervisorState::Backoff { .. }
                ) {
                    if let Some(sid) = self.active_console_session {
                        self.state = SupervisorState::Starting { session_id: sid };
                        return SupervisorAction::Spawn { session_id: sid };
                    }
                    self.state = SupervisorState::WaitingForSession;
                }
                SupervisorAction::None
            }
            SupervisorEvent::StartRequested => match self.state {
                SupervisorState::Stopped => {
                    if let Some(sid) = self.active_console_session {
                        self.state = SupervisorState::Starting { session_id: sid };
                        SupervisorAction::Spawn { session_id: sid }
                    } else {
                        self.state = SupervisorState::WaitingForSession;
                        SupervisorAction::None
                    }
                }
                _ => SupervisorAction::None,
            },
            SupervisorEvent::StopRequested => {
                self.pending_session_switch = None;
                match self.state {
                    SupervisorState::Running { .. } | SupervisorState::Starting { .. } => {
                        self.state = SupervisorState::Stopping {
                            reason: StopReason::Shutdown,
                        };
                        SupervisorAction::GracefulStop {
                            reason: StopReason::Shutdown,
                        }
                    }
                    _ => {
                        self.state = SupervisorState::Stopped;
                        SupervisorAction::None
                    }
                }
            }
            SupervisorEvent::ProcessSpawned { pid, session_id } => {
                self.state = SupervisorState::Running {
                    session_id,
                    pid,
                    started_at: now,
                };
                SupervisorAction::None
            }
            SupervisorEvent::SpawnFailed => {
                if matches!(
                    self.state,
                    SupervisorState::Stopping { .. } | SupervisorState::Stopped
                ) {
                    self.state = SupervisorState::Stopped;
                    return SupervisorAction::None;
                }
                self.record_failure(now)
            }
            SupervisorEvent::ProcessExited {
                exit_code: _,
                graceful,
            } => {
                if let SupervisorState::Stopping { reason } = self.state {
                    match reason {
                        StopReason::Shutdown => {
                            self.state = SupervisorState::Stopped;
                            return SupervisorAction::None;
                        }
                        StopReason::SessionDisconnected => {
                            if let Some(sid) = self.active_console_session {
                                self.state = SupervisorState::Starting { session_id: sid };
                                return SupervisorAction::Spawn { session_id: sid };
                            }
                            self.state = SupervisorState::WaitingForSession;
                            return SupervisorAction::None;
                        }
                        StopReason::SessionSwitch { next_session_id } => {
                            let target = self
                                .pending_session_switch
                                .take()
                                .or(self.active_console_session)
                                .unwrap_or(next_session_id);
                            self.state = SupervisorState::Starting { session_id: target };
                            return SupervisorAction::Spawn { session_id: target };
                        }
                    }
                }
                if let SupervisorState::Running { started_at, .. } = self.state {
                    if now.saturating_duration_since(started_at) >= self.policy.healthy_uptime {
                        self.recent_crashes.clear();
                        self.consecutive_failures = 0;
                    }
                }
                if graceful {
                    self.state = SupervisorState::Stopped;
                    return SupervisorAction::None;
                }
                self.record_failure(now)
            }
            SupervisorEvent::SessionChanged {
                session_id,
                desktop,
            } => {
                self.active_console_session = session_id;
                self.desktop_state = desktop;
                match (&self.state, session_id) {
                    (SupervisorState::Stopped, _) => SupervisorAction::None,
                    (SupervisorState::WaitingForSession, Some(sid)) => {
                        self.state = SupervisorState::Starting { session_id: sid };
                        SupervisorAction::Spawn { session_id: sid }
                    }
                    (
                        SupervisorState::Running {
                            session_id: cur, ..
                        },
                        Some(next_sid),
                    ) if *cur == next_sid => {
                        // Lock screen / Winlogon / unlock inside the SAME active console
                        // session keeps the capture host alive cleanly without counting crashes.
                        SupervisorAction::None
                    }
                    (
                        SupervisorState::Running {
                            session_id: cur, ..
                        },
                        Some(next_sid),
                    ) if *cur != next_sid => {
                        // Fast user switch to a different console session: cleanly migrate.
                        self.pending_session_switch = Some(next_sid);
                        self.state = SupervisorState::Stopping {
                            reason: StopReason::SessionSwitch {
                                next_session_id: next_sid,
                            },
                        };
                        SupervisorAction::RestartInSession {
                            new_session_id: next_sid,
                        }
                    }
                    (SupervisorState::Running { .. }, None) => {
                        self.state = SupervisorState::Stopping {
                            reason: StopReason::SessionDisconnected,
                        };
                        SupervisorAction::GracefulStop {
                            reason: StopReason::SessionDisconnected,
                        }
                    }
                    (
                        SupervisorState::Stopping {
                            reason: StopReason::SessionSwitch { .. },
                        },
                        Some(next_sid),
                    ) => {
                        self.pending_session_switch = Some(next_sid);
                        SupervisorAction::None
                    }
                    _ => SupervisorAction::None,
                }
            }
            SupervisorEvent::Tick => match self.state {
                SupervisorState::Running { started_at, .. } => {
                    if now.saturating_duration_since(started_at) >= self.policy.healthy_uptime {
                        self.recent_crashes.clear();
                        self.consecutive_failures = 0;
                    }
                    SupervisorAction::None
                }
                SupervisorState::Backoff { retry_at, .. } if now >= retry_at => {
                    if let Some(sid) = self.active_console_session {
                        self.state = SupervisorState::Starting { session_id: sid };
                        SupervisorAction::Spawn { session_id: sid }
                    } else {
                        self.state = SupervisorState::WaitingForSession;
                        SupervisorAction::None
                    }
                }
                SupervisorState::CircuitOpen { retry_at, .. } if now >= retry_at => {
                    self.recent_crashes.clear();
                    self.consecutive_failures = 0;
                    if let Some(sid) = self.active_console_session {
                        self.state = SupervisorState::Starting { session_id: sid };
                        SupervisorAction::Spawn { session_id: sid }
                    } else {
                        self.state = SupervisorState::WaitingForSession;
                        SupervisorAction::None
                    }
                }
                _ => SupervisorAction::None,
            },
        }
    }
}

/// Returns the OS Terminal Services session ID for `pid` (`H-03`).
#[cfg(windows)]
pub fn process_session_id(pid: u32) -> Result<u32> {
    crate::desktop_win::process_session_id(pid)
}

#[cfg(not(windows))]
pub fn process_session_id(_pid: u32) -> Result<u32> {
    Ok(1)
}

/// Real child process bound to a Windows Kill-On-Close Job Object with optional stdin
/// pipe for cooperative `"stop\n"` shutdown (`U-H03`, `H-03`, `H-06`).
pub struct ManagedCaptureProcess {
    pid: u32,
    child: Option<Child>,
    #[cfg(windows)]
    process_handle: Option<OwnedHandle>,
    stdin: Option<ChildStdin>,
    #[cfg(windows)]
    job: Option<OwnedHandle>,
}

impl ManagedCaptureProcess {
    /// Spawns `program` with `args` inside a Kill-On-Close Job Object and piped stdin
    /// under the current session (ideal for console mode and integration tests).
    pub fn spawn_direct(program: &Path, args: &[&str]) -> Result<Self> {
        let mut cmd = Command::new(program);
        if let Some(dir) = program.parent().filter(|p| !p.as_os_str().is_empty()) {
            cmd.current_dir(dir);
        }
        cmd.args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            use windows::Win32::System::Threading::{CREATE_NO_WINDOW, CREATE_SUSPENDED};
            cmd.creation_flags(CREATE_NO_WINDOW.0 | CREATE_SUSPENDED.0);
        }
        let mut child = cmd
            .spawn()
            .with_context(|| format!("spawn capture process {}", program.display()))?;
        let pid = child.id();
        let stdin = child.stdin.take();

        #[cfg(windows)]
        let job = {
            let job = create_kill_on_close_job()?;
            let raw_proc = child.as_raw_handle();
            // SAFETY: `job` and `raw_proc` are live kernel handles; child is suspended
            // until assigned to the Job Object so it can never spawn untracked children.
            let assigned = unsafe {
                use windows::Win32::{
                    Foundation::HANDLE, System::JobObjects::AssignProcessToJobObject,
                };
                AssignProcessToJobObject(HANDLE(job.as_raw_handle()), HANDLE(raw_proc))
            };
            if let Err(err) = assigned {
                let _ = child.kill();
                let _ = child.wait();
                return Err(err.into());
            }
            resume_primary_thread(pid)?;
            Some(job)
        };

        Ok(Self {
            pid,
            child: Some(child),
            #[cfg(windows)]
            process_handle: None,
            stdin,
            #[cfg(windows)]
            job,
        })
    }

    /// Spawns `program` targeting `target_session_id` and verifies
    /// `ProcessIdToSessionId(pid) == target_session_id` before returning (`H-03`).
    ///
    /// - In Windows Service Session 0 (`desktop_win::service_session()`), spawns across
    ///   sessions into `target_session_id` via `desktop_win::spawn_capture_in_session_suspended`
    ///   attached to a Kill-On-Close Job Object.
    /// - In non-service dev/test mode, spawns directly and still enforces exact session match.
    pub fn spawn_for_session(
        program: &Path,
        args: &[&str],
        target_session_id: u32,
    ) -> Result<Self> {
        #[cfg(windows)]
        if crate::desktop_win::service_session()? {
            let suspended = crate::desktop_win::spawn_capture_in_session_suspended(
                target_session_id,
                program,
                args,
            )?;
            let job = create_kill_on_close_job()?;
            let pid = suspended.pid;
            let raw_proc = suspended.process.as_raw_handle();
            // SAFETY: process is suspended; bind to Job Object and verify session ID before resume.
            let assigned = unsafe {
                use windows::Win32::{
                    Foundation::HANDLE, System::JobObjects::AssignProcessToJobObject,
                };
                AssignProcessToJobObject(HANDLE(job.as_raw_handle()), HANDLE(raw_proc))
            };
            if let Err(err) = assigned {
                unsafe {
                    use windows::Win32::{Foundation::HANDLE, System::Threading::TerminateProcess};
                    let _ = TerminateProcess(HANDLE(raw_proc), 1);
                }
                return Err(err.into());
            }
            let actual_session = process_session_id(pid)?;
            if actual_session != target_session_id {
                unsafe {
                    use windows::Win32::{Foundation::HANDLE, System::Threading::TerminateProcess};
                    let _ = TerminateProcess(HANDLE(raw_proc), 1);
                }
                anyhow::bail!(
                    "capture host session mismatch: expected {target_session_id}, got {actual_session}"
                );
            }
            // SAFETY: primary thread handle is valid and exclusively owned here.
            unsafe {
                use windows::Win32::{Foundation::HANDLE, System::Threading::ResumeThread};
                if ResumeThread(HANDLE(suspended.thread.as_raw_handle())) == u32::MAX {
                    use windows::Win32::System::Threading::TerminateProcess;
                    let _ = TerminateProcess(HANDLE(raw_proc), 1);
                    return Err(windows::core::Error::from_win32().into());
                }
            }
            return Ok(Self {
                pid,
                child: None,
                process_handle: Some(suspended.process),
                stdin: None,
                job: Some(job),
            });
        }

        let mut proc = Self::spawn_direct(program, args)?;
        let actual_session = process_session_id(proc.pid())?;
        if actual_session != target_session_id {
            proc.force_terminate();
            anyhow::bail!(
                "capture host session mismatch: expected {target_session_id}, got {actual_session}"
            );
        }
        Ok(proc)
    }

    pub fn pid(&self) -> u32 {
        self.pid
    }

    pub fn try_wait(&mut self) -> Result<Option<i32>> {
        if let Some(child) = self.child.as_mut() {
            return Ok(child.try_wait()?.map(|s| s.code().unwrap_or(-1)));
        }
        #[cfg(windows)]
        if let Some(handle) = self.process_handle.as_ref() {
            use windows::Win32::{
                Foundation::{HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT},
                System::Threading::{GetExitCodeProcess, WaitForSingleObject},
            };
            // SAFETY: `handle` is exclusively owned by this struct.
            unsafe {
                let raw = HANDLE(handle.as_raw_handle());
                match WaitForSingleObject(raw, 0) {
                    WAIT_TIMEOUT => return Ok(None),
                    WAIT_OBJECT_0 => {
                        let mut code = 0u32;
                        GetExitCodeProcess(raw, &mut code)?;
                        return Ok(Some(code as i32));
                    }
                    _ => return Err(windows::core::Error::from_win32().into()),
                }
            }
        }
        Ok(Some(0))
    }

    /// Sends `"stop\n"` over piped stdin (if attached), closes stdin, waits up to `grace`
    /// for cooperative exit, and unconditionally terminates the entire Job Object process tree
    /// if the grace period expires — preserving actual exit code vs forced termination (`H-06`).
    pub fn graceful_stop_outcome(&mut self, grace: Duration) -> Result<StopOutcome> {
        self.graceful_stop_until(Instant::now() + grace)
    }

    fn graceful_stop_until(&mut self, deadline: Instant) -> Result<StopOutcome> {
        if let Some(mut stdin) = self.stdin.take() {
            let _ = stdin.write_all(b"stop\n");
            let _ = stdin.flush();
            drop(stdin);
        }
        loop {
            if let Some(code) = self.try_wait()? {
                self.terminate_job();
                self.child = None;
                #[cfg(windows)]
                {
                    self.process_handle = None;
                }
                return Ok(StopOutcome {
                    exit_code: Some(code),
                    graceful: code == 0,
                    forced: false,
                });
            }
            if Instant::now() >= deadline {
                break;
            }
            std::thread::sleep(
                Duration::from_millis(20).min(deadline.saturating_duration_since(Instant::now())),
            );
        }
        self.force_terminate();
        Ok(StopOutcome {
            exit_code: None,
            graceful: false,
            forced: true,
        })
    }

    /// Compatibility helper returning `true` iff the child exited cleanly with code 0 within `grace`.
    pub fn graceful_stop(&mut self, grace: Duration) -> Result<bool> {
        Ok(self.graceful_stop_outcome(grace)?.graceful)
    }

    fn terminate_job(&mut self) {
        #[cfg(windows)]
        if let Some(job) = self.job.take() {
            // SAFETY: `job` is exclusively owned by this struct.
            unsafe {
                use windows::Win32::{Foundation::HANDLE, System::JobObjects::TerminateJobObject};
                let _ = TerminateJobObject(HANDLE(job.as_raw_handle()), 1);
            }
            drop(job);
        }
    }

    pub fn force_terminate(&mut self) {
        self.stdin.take();
        self.terminate_job();
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        #[cfg(windows)]
        if let Some(handle) = self.process_handle.take() {
            use windows::Win32::{
                Foundation::{HANDLE, WAIT_TIMEOUT},
                System::Threading::{TerminateProcess, WaitForSingleObject},
            };
            // SAFETY: terminate our own cross-session child handle cleanly.
            unsafe {
                let raw = HANDLE(handle.as_raw_handle());
                if WaitForSingleObject(raw, 0) == WAIT_TIMEOUT {
                    let _ = TerminateProcess(raw, 1);
                    let _ = WaitForSingleObject(raw, 2000);
                }
            }
            drop(handle);
        }
    }
}

impl Drop for ManagedCaptureProcess {
    fn drop(&mut self) {
        self.force_terminate();
    }
}

#[cfg(windows)]
fn create_kill_on_close_job() -> Result<OwnedHandle> {
    use windows::{
        core::PCWSTR,
        Win32::{
            Foundation::HANDLE,
            System::JobObjects::{
                CreateJobObjectW, JobObjectExtendedLimitInformation, SetInformationJobObject,
                JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            },
        },
    };
    // SAFETY: creates an unnamed Job Object owned by the returned `OwnedHandle`.
    unsafe {
        let job = OwnedHandle::from_raw_handle(CreateJobObjectW(None, PCWSTR::null())?.0);
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        SetInformationJobObject(
            HANDLE(job.as_raw_handle()),
            JobObjectExtendedLimitInformation,
            std::ptr::from_ref(&limits).cast(),
            size_of_val(&limits) as u32,
        )?;
        Ok(job)
    }
}

#[cfg(windows)]
fn resume_primary_thread(pid: u32) -> Result<()> {
    use windows::{
        core::Owned,
        Win32::System::{
            Diagnostics::ToolHelp::{
                CreateToolhelp32Snapshot, Thread32First, Thread32Next, TH32CS_SNAPTHREAD,
                THREADENTRY32,
            },
            Threading::{OpenThread, ResumeThread, THREAD_SUSPEND_RESUME},
        },
    };
    // SAFETY: enumerates threads of the newly created suspended process and resumes them.
    unsafe {
        let snap = Owned::new(CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0)?);
        let mut entry = THREADENTRY32 {
            dwSize: size_of::<THREADENTRY32>() as u32,
            ..Default::default()
        };
        if Thread32First(*snap, &mut entry).is_ok() {
            loop {
                if entry.th32OwnerProcessID == pid {
                    if let Ok(thread) = OpenThread(THREAD_SUSPEND_RESUME, false, entry.th32ThreadID)
                    {
                        let thread = Owned::new(thread);
                        let _ = ResumeThread(*thread);
                    }
                }
                if Thread32Next(*snap, &mut entry).is_err() {
                    break;
                }
            }
        }
    }
    Ok(())
}

#[cfg(windows)]
pub fn query_active_console_session() -> (Option<u32>, ConsoleDesktopState) {
    use windows::Win32::System::RemoteDesktop::WTSGetActiveConsoleSessionId;
    // In non-service dev/test mode, anchor to the current process's session when valid
    // so direct spawn matches the target session cleanly; in Session 0 service mode,
    // strictly track `WTSGetActiveConsoleSessionId`.
    let Ok(service) = crate::desktop_win::service_session() else {
        return (None, ConsoleDesktopState::Disconnected);
    };
    if !service {
        if let Ok(cur) = process_session_id(std::process::id()) {
            if cur != 0 && cur != u32::MAX {
                let desktop = match crate::host_probe::session_state() {
                    moondrop_core::protocol::SessionState::Active => ConsoleDesktopState::Active,
                    moondrop_core::protocol::SessionState::Locked => ConsoleDesktopState::Locked,
                    moondrop_core::protocol::SessionState::PreLogin => {
                        ConsoleDesktopState::Winlogon
                    }
                };
                return (Some(cur), desktop);
            }
        }
    }
    // SAFETY: WTSGetActiveConsoleSessionId takes no pointers.
    let sid = unsafe { WTSGetActiveConsoleSessionId() };
    if sid == u32::MAX {
        return (None, ConsoleDesktopState::Disconnected);
    }
    let desktop = match crate::host_probe::session_state() {
        moondrop_core::protocol::SessionState::Active => ConsoleDesktopState::Active,
        moondrop_core::protocol::SessionState::Locked => ConsoleDesktopState::Locked,
        moondrop_core::protocol::SessionState::PreLogin => ConsoleDesktopState::Winlogon,
    };
    (Some(sid), desktop)
}

#[cfg(not(windows))]
pub fn query_active_console_session() -> (Option<u32>, ConsoleDesktopState) {
    (Some(1), ConsoleDesktopState::Active)
}

/// High-level supervisor handle stored in `AppState` and driven by the Windows service loop.
#[derive(Clone)]
pub struct CaptureSupervisor {
    inner: Arc<Mutex<SupervisorInner>>,
}

struct SupervisorInner {
    machine: SupervisorStateMachine,
    process: Option<ManagedCaptureProcess>,
    binary_override: Option<PathBuf>,
    capture_data_dir: Option<PathBuf>,
    capture_cfg: Option<DaemonConfig>,
    last_stop_outcome: Option<StopOutcome>,
}

impl Default for CaptureSupervisor {
    fn default() -> Self {
        Self::new(SupervisorPolicy::default())
    }
}

pub(crate) fn managed_capture_root(_cfg: &DaemonConfig) -> PathBuf {
    #[cfg(windows)]
    {
        PathBuf::from(std::env::var_os("ProgramData").unwrap_or_else(|| r"C:\ProgramData".into()))
            .join("MoonDrop")
    }
    #[cfg(not(windows))]
    {
        PathBuf::from(&_cfg.data_dir)
    }
}

impl CaptureSupervisor {
    pub fn new(policy: SupervisorPolicy) -> Self {
        Self {
            inner: Arc::new(Mutex::new(SupervisorInner {
                machine: SupervisorStateMachine::new(policy),
                process: None,
                binary_override: None,
                capture_data_dir: None,
                capture_cfg: None,
                last_stop_outcome: None,
            })),
        }
    }

    pub fn set_binary_override(&self, path: Option<PathBuf>) {
        self.inner.lock().unwrap().binary_override = path;
    }

    pub fn set_capture_data_dir(&self, dir: Option<PathBuf>) {
        self.inner.lock().unwrap().capture_data_dir = dir;
    }

    pub fn set_capture_config(&self, cfg: Option<DaemonConfig>) {
        let mut guard = self.inner.lock().unwrap();
        guard.capture_cfg = cfg.map(|mut c| {
            let root = guard
                .capture_data_dir
                .get_or_insert_with(|| managed_capture_root(&c).join("capture"));
            if let Some(parent) = root.parent() {
                c.data_dir = parent.display().to_string();
            }
            c
        });
    }

    pub fn last_stop_outcome(&self) -> Option<StopOutcome> {
        self.inner.lock().unwrap().last_stop_outcome
    }

    pub fn state(&self) -> SupervisorState {
        self.inner.lock().unwrap().machine.state().clone()
    }

    pub fn running_pid(&self) -> Option<u32> {
        self.inner
            .lock()
            .unwrap()
            .process
            .as_ref()
            .map(ManagedCaptureProcess::pid)
    }

    async fn drain_and_stop(
        proc_opt: Option<ManagedCaptureProcess>,
        cfg_opt: Option<DaemonConfig>,
        deadline: Instant,
    ) -> StopOutcome {
        let Some(mut proc) = proc_opt else {
            return StopOutcome {
                exit_code: Some(0),
                graceful: true,
                forced: false,
            };
        };
        // H-06: Signal cooperative drain via authenticated POST /api/shutdown first,
        // then also write "stop\n" over stdin and wait up to `grace` (5s) before Job kill.
        if let Some(cfg) = cfg_opt {
            let _ = tokio::time::timeout(
                Duration::from_millis(1500).min(deadline.saturating_duration_since(Instant::now())),
                crate::capture_ctrl::request_shutdown(&cfg),
            )
            .await;
        }
        match tokio::task::spawn_blocking(move || proc.graceful_stop_until(deadline)).await {
            Ok(Ok(outcome)) => outcome,
            _ => StopOutcome {
                exit_code: None,
                graceful: false,
                forced: true,
            },
        }
    }

    /// Gracefully stops the managed capture child process (if running) with guaranteed
    /// Job Object cleanup, preserving actual exit code vs forced termination (`H-06`).
    pub async fn stop(&self) -> StopOutcome {
        let start = Instant::now();
        let (proc_opt, cfg_opt, grace) = {
            let mut guard = self.inner.lock().unwrap();
            let grace = guard.machine.policy().graceful_stop_timeout;
            let _ = guard
                .machine
                .handle(SupervisorEvent::StopRequested, Instant::now());
            (guard.process.take(), guard.capture_cfg.clone(), grace)
        };
        let outcome =
            Self::drain_and_stop(proc_opt, cfg_opt, start + grace.min(Duration::from_secs(5)))
                .await;
        let mut guard = self.inner.lock().unwrap();
        guard.last_stop_outcome = Some(outcome);
        let _ = guard.machine.handle(
            SupervisorEvent::ProcessExited {
                exit_code: outcome.exit_code,
                graceful: outcome.graceful,
            },
            Instant::now(),
        );
        outcome
    }

    /// Drives the supervision loop until `stop` is cancelled.
    pub async fn run_loop(&self, stop: CancellationToken) {
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        {
            let (sid, desktop) = query_active_console_session();
            let action = {
                let mut guard = self.inner.lock().unwrap();
                let now = Instant::now();
                guard.machine.handle(
                    SupervisorEvent::SessionChanged {
                        session_id: sid,
                        desktop,
                    },
                    now,
                );
                guard.machine.handle(SupervisorEvent::StartRequested, now)
            };
            self.execute_action(action).await;
        }
        loop {
            tokio::select! {
                _ = stop.cancelled() => break,
                _ = tick.tick() => {
                    let exited = {
                        let mut guard = self.inner.lock().unwrap();
                        if let Some(proc) = guard.process.as_mut() {
                            match proc.try_wait() {
                                Ok(Some(code)) => {
                                    guard.process = None;
                                    Some(Some(code))
                                }
                                Ok(None) => None,
                                Err(_) => {
                                    guard.process = None;
                                    Some(None)
                                }
                            }
                        } else {
                            None
                        }
                    };
                    if let Some(code) = exited {
                        let action = self.inner.lock().unwrap().machine.handle(
                            SupervisorEvent::ProcessExited {
                                exit_code: code,
                                graceful: false,
                            },
                            Instant::now(),
                        );
                        self.execute_action(action).await;
                    }
                    let (sid, desktop) = query_active_console_session();
                    let session_action = self.inner.lock().unwrap().machine.handle(
                        SupervisorEvent::SessionChanged {
                            session_id: sid,
                            desktop,
                        },
                        Instant::now(),
                    );
                    self.execute_action(session_action).await;
                    let tick_action = self
                        .inner
                        .lock()
                        .unwrap()
                        .machine
                        .handle(SupervisorEvent::Tick, Instant::now());
                    self.execute_action(tick_action).await;
                }
            }
        }
        self.stop().await;
    }

    async fn execute_action(&self, action: SupervisorAction) {
        match action {
            SupervisorAction::None | SupervisorAction::ScheduleWake(_) => {}
            SupervisorAction::Spawn { session_id } => {
                let (binary, data_dir) = {
                    let guard = self.inner.lock().unwrap();
                    (
                        guard
                            .binary_override
                            .clone()
                            .or_else(resolve_capture_binary),
                        guard.capture_data_dir.clone(),
                    )
                };
                let Some(path) = binary else {
                    tracing::debug!("managed capture binary not installed yet; deferring spawn");
                    let mut guard = self.inner.lock().unwrap();
                    guard
                        .machine
                        .handle(SupervisorEvent::SpawnFailed, Instant::now());
                    return;
                };
                let spawned =
                    tokio::task::spawn_blocking(move || -> Result<ManagedCaptureProcess> {
                        // H-02: Provision credentials idempotently before spawning moondrop-capture.exe.
                        if let Some(dir) = data_dir {
                            crate::capture_ctrl::ensure_capture_credentials(&dir)
                                .context("provision capture mTLS credentials")?;
                        }
                        // H-03: Spawn into target session and verify ProcessIdToSessionId(pid) == session_id.
                        ManagedCaptureProcess::spawn_for_session(&path, &[], session_id)
                    })
                    .await;
                let mut guard = self.inner.lock().unwrap();
                match spawned {
                    Ok(Ok(proc)) => {
                        let pid = proc.pid();
                        guard.process = Some(proc);
                        guard.machine.handle(
                            SupervisorEvent::ProcessSpawned { pid, session_id },
                            Instant::now(),
                        );
                    }
                    Ok(Err(err)) => {
                        tracing::warn!("capture host spawn failed: {err:#}");
                        guard
                            .machine
                            .handle(SupervisorEvent::SpawnFailed, Instant::now());
                    }
                    Err(_) => {
                        guard
                            .machine
                            .handle(SupervisorEvent::SpawnFailed, Instant::now());
                    }
                }
            }
            SupervisorAction::GracefulStop { .. } => {
                let start = Instant::now();
                let (proc_opt, cfg_opt, grace) = {
                    let mut guard = self.inner.lock().unwrap();
                    (
                        guard.process.take(),
                        guard.capture_cfg.clone(),
                        guard.machine.policy().graceful_stop_timeout,
                    )
                };
                let outcome = Self::drain_and_stop(
                    proc_opt,
                    cfg_opt,
                    start + grace.min(Duration::from_secs(5)),
                )
                .await;
                let next = {
                    let mut guard = self.inner.lock().unwrap();
                    guard.last_stop_outcome = Some(outcome);
                    guard.machine.handle(
                        SupervisorEvent::ProcessExited {
                            exit_code: outcome.exit_code,
                            graceful: outcome.graceful,
                        },
                        Instant::now(),
                    )
                };
                if matches!(next, SupervisorAction::Spawn { .. }) {
                    Box::pin(self.execute_action(next)).await;
                }
            }
            SupervisorAction::RestartInSession { .. } => {
                let start = Instant::now();
                let (proc_opt, cfg_opt, grace) = {
                    let mut guard = self.inner.lock().unwrap();
                    (
                        guard.process.take(),
                        guard.capture_cfg.clone(),
                        guard.machine.policy().graceful_stop_timeout,
                    )
                };
                let outcome = Self::drain_and_stop(
                    proc_opt,
                    cfg_opt,
                    start + grace.min(Duration::from_secs(5)),
                )
                .await;
                let next = {
                    let mut guard = self.inner.lock().unwrap();
                    guard.last_stop_outcome = Some(outcome);
                    guard.machine.handle(
                        SupervisorEvent::ProcessExited {
                            exit_code: outcome.exit_code,
                            graceful: outcome.graceful,
                        },
                        Instant::now(),
                    )
                };
                Box::pin(self.execute_action(next)).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn u_h01_crash_exponential_backoff_circuit_breaker_and_healthy_reset() {
        let policy = SupervisorPolicy {
            base_backoff: Duration::from_secs(1),
            max_backoff: Duration::from_secs(8),
            crash_window: Duration::from_secs(60),
            circuit_breaker_threshold: 4,
            circuit_cooldown: Duration::from_secs(120),
            healthy_uptime: Duration::from_secs(30),
            graceful_stop_timeout: Duration::from_secs(3),
        };
        let mut sm = SupervisorStateMachine::new(policy);
        let mut now = Instant::now();
        sm.handle(
            SupervisorEvent::SessionChanged {
                session_id: Some(1),
                desktop: ConsoleDesktopState::Active,
            },
            now,
        );
        assert_eq!(
            sm.handle(SupervisorEvent::StartRequested, now),
            SupervisorAction::Spawn { session_id: 1 }
        );

        // Crashes 1..3 produce exponential backoff: 1s, 2s, 4s.
        for (attempt, expected_delay_secs) in [(1u32, 1u64), (2, 2), (3, 4)] {
            sm.handle(
                SupervisorEvent::ProcessSpawned {
                    pid: 100 + attempt,
                    session_id: 1,
                },
                now,
            );
            now += Duration::from_secs(2);
            let act = sm.handle(
                SupervisorEvent::ProcessExited {
                    exit_code: Some(1),
                    graceful: false,
                },
                now,
            );
            assert_eq!(
                act,
                SupervisorAction::ScheduleWake(now + Duration::from_secs(expected_delay_secs))
            );
            assert!(matches!(
                sm.state(),
                SupervisorState::Backoff { attempt: a, .. } if *a == attempt
            ));
            now += Duration::from_secs(expected_delay_secs);
            assert_eq!(
                sm.handle(SupervisorEvent::Tick, now),
                SupervisorAction::Spawn { session_id: 1 }
            );
        }

        // 4th rapid crash within window opens the circuit breaker!
        sm.handle(
            SupervisorEvent::ProcessSpawned {
                pid: 104,
                session_id: 1,
            },
            now,
        );
        now += Duration::from_secs(1);
        let open = sm.handle(
            SupervisorEvent::ProcessExited {
                exit_code: Some(1),
                graceful: false,
            },
            now,
        );
        assert_eq!(
            open,
            SupervisorAction::ScheduleWake(now + Duration::from_secs(120))
        );
        assert!(matches!(sm.state(), SupervisorState::CircuitOpen { .. }));

        // Ticking before cooldown does NOT spawn.
        assert_eq!(
            sm.handle(SupervisorEvent::Tick, now + Duration::from_secs(60)),
            SupervisorAction::None
        );

        // After cooldown expires, circuit closes and restarts cleanly.
        now += Duration::from_secs(120);
        assert_eq!(
            sm.handle(SupervisorEvent::Tick, now),
            SupervisorAction::Spawn { session_id: 1 }
        );
        sm.handle(
            SupervisorEvent::ProcessSpawned {
                pid: 200,
                session_id: 1,
            },
            now,
        );
        // Staying healthy >= 30s clears crash streak so a future crash restarts at 1s backoff.
        now += Duration::from_secs(35);
        sm.handle(SupervisorEvent::Tick, now);
        assert_eq!(sm.consecutive_failures(), 0);
        let post_healthy = sm.handle(
            SupervisorEvent::ProcessExited {
                exit_code: Some(2),
                graceful: false,
            },
            now,
        );
        assert_eq!(
            post_healthy,
            SupervisorAction::ScheduleWake(now + Duration::from_secs(1))
        );
    }

    #[test]
    fn u_h02_session_lock_winlogon_and_fast_user_switch_transitions() {
        let mut sm = SupervisorStateMachine::new(SupervisorPolicy::default());
        let mut now = Instant::now();
        assert_eq!(
            sm.handle(SupervisorEvent::StartRequested, now),
            SupervisorAction::None
        );
        assert_eq!(*sm.state(), SupervisorState::WaitingForSession);

        // Console session 1 arrives -> spawns capture host.
        assert_eq!(
            sm.handle(
                SupervisorEvent::SessionChanged {
                    session_id: Some(1),
                    desktop: ConsoleDesktopState::Active,
                },
                now,
            ),
            SupervisorAction::Spawn { session_id: 1 }
        );
        sm.handle(
            SupervisorEvent::ProcessSpawned {
                pid: 42,
                session_id: 1,
            },
            now,
        );

        // Lock screen and Winlogon in the same session keep capture running with zero crash count.
        now += Duration::from_secs(5);
        assert_eq!(
            sm.handle(
                SupervisorEvent::SessionChanged {
                    session_id: Some(1),
                    desktop: ConsoleDesktopState::Locked,
                },
                now,
            ),
            SupervisorAction::None
        );
        assert_eq!(
            sm.handle(
                SupervisorEvent::SessionChanged {
                    session_id: Some(1),
                    desktop: ConsoleDesktopState::Winlogon,
                },
                now,
            ),
            SupervisorAction::None
        );
        assert_eq!(sm.consecutive_failures(), 0);

        // Fast user switch to Session 2 -> migrates cleanly without recording a crash.
        assert_eq!(
            sm.handle(
                SupervisorEvent::SessionChanged {
                    session_id: Some(2),
                    desktop: ConsoleDesktopState::Active,
                },
                now,
            ),
            SupervisorAction::RestartInSession { new_session_id: 2 }
        );
        assert_eq!(
            sm.handle(
                SupervisorEvent::ProcessExited {
                    exit_code: Some(0),
                    graceful: true,
                },
                now,
            ),
            SupervisorAction::Spawn { session_id: 2 }
        );
        assert_eq!(sm.consecutive_failures(), 0);

        // Session disconnect stops capture gracefully and waits for next session.
        sm.handle(
            SupervisorEvent::ProcessSpawned {
                pid: 99,
                session_id: 2,
            },
            now,
        );
        assert_eq!(
            sm.handle(
                SupervisorEvent::SessionChanged {
                    session_id: None,
                    desktop: ConsoleDesktopState::Disconnected,
                },
                now,
            ),
            SupervisorAction::GracefulStop {
                reason: StopReason::SessionDisconnected,
            }
        );
        assert_eq!(
            sm.handle(
                SupervisorEvent::ProcessExited {
                    exit_code: Some(0),
                    graceful: true,
                },
                now,
            ),
            SupervisorAction::None
        );
        assert_eq!(*sm.state(), SupervisorState::WaitingForSession);
    }

    #[cfg(windows)]
    #[test]
    fn u_h03_graceful_stdin_stop_and_job_object_reap() -> Result<()> {
        let system =
            PathBuf::from(std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into()));
        let cmd = system.join(r"System32\cmd.exe");
        // Child reads one line from stdin (`set /p`) and exits 0 upon receiving `stop\n`.
        let mut graceful =
            ManagedCaptureProcess::spawn_direct(&cmd, &["/D", "/C", "set /p line= & exit /b 0"])?;
        assert!(graceful.graceful_stop(Duration::from_secs(3))?);

        // Unresponsive child ignores stdin; Job Object terminates it immediately after grace.
        let mut stubborn =
            ManagedCaptureProcess::spawn_direct(&cmd, &["/D", "/C", "ping -n 30 127.0.0.1 >nul"])?;
        let pid = stubborn.pid();
        let exited_gracefully = stubborn.graceful_stop(Duration::from_millis(150))?;
        assert!(!exited_gracefully);

        // Confirm process is gone at OS level.
        use windows::Win32::{
            Foundation::{CloseHandle, WAIT_OBJECT_0},
            System::Threading::{OpenProcess, WaitForSingleObject, PROCESS_SYNCHRONIZE},
        };
        unsafe {
            if let Ok(h) = OpenProcess(PROCESS_SYNCHRONIZE, false, pid) {
                let wait = WaitForSingleObject(h, 500);
                let _ = CloseHandle(h);
                assert_eq!(wait, WAIT_OBJECT_0, "child process must not linger");
            }
        }
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn managed_credentials_ignore_custom_daemon_dir_but_support_explicit_override() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let cfg = DaemonConfig {
            data_dir: tmp.path().display().to_string(),
            ..Default::default()
        };
        let supervisor = CaptureSupervisor::default();
        supervisor.set_capture_config(Some(cfg.clone()));
        let expected = PathBuf::from(std::env::var_os("ProgramData").unwrap())
            .join("MoonDrop")
            .join("capture");
        assert_eq!(
            supervisor.inner.lock().unwrap().capture_data_dir.as_ref(),
            Some(&expected)
        );
        let path = tmp.path().join("capture");
        supervisor.set_capture_data_dir(Some(path.clone()));
        supervisor.set_capture_config(Some(cfg));
        assert_eq!(
            supervisor.inner.lock().unwrap().capture_data_dir.as_ref(),
            Some(&path)
        );
        Ok(())
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn shutdown_http_cannot_restart_process_wait_budget() -> Result<()> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let tmp = tempfile::tempdir()?;
        let mut cfg = DaemonConfig {
            data_dir: tmp.path().display().to_string(),
            ..Default::default()
        };
        cfg.capture.web_url = format!("http://{}", listener.local_addr()?);
        cfg.capture.username = Some("test".into());
        cfg.capture.password = Some("test".into());
        let cmd = PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join(r"System32\cmd.exe");
        let child =
            ManagedCaptureProcess::spawn_direct(&cmd, &["/D", "/C", "ping -n 30 127.0.0.1 >nul"])?;
        let start = Instant::now();
        let outcome = CaptureSupervisor::drain_and_stop(
            Some(child),
            Some(cfg),
            start + Duration::from_millis(600),
        )
        .await;
        assert!(outcome.forced);
        assert!(start.elapsed() < Duration::from_millis(1100));
        Ok(())
    }
}
