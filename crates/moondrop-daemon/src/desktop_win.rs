//! SCM runs in session zero. Launch visible clients on the console user's
//! desktop and run noninteractive client commands with that user's profile.
use crate::launcher::OutputStream;
use anyhow::{ensure, Context, Result};
use std::{
    ffi::OsStr,
    fs::{self, File},
    io::{Read, Write},
    os::windows::{
        ffi::OsStrExt,
        fs::MetadataExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::Path,
    time::Duration,
};
use tokio::net::windows::named_pipe::{
    ClientOptions, NamedPipeClient, NamedPipeServer, ServerOptions,
};
use uuid::Uuid;
use windows::{
    core::{Owned, HSTRING, PCWSTR, PWSTR},
    Win32::{
        Foundation::{
            LocalFree, SetHandleInformation, ERROR_PIPE_CONNECTED, GENERIC_READ, GENERIC_WRITE,
            HANDLE, HANDLE_FLAG_INHERIT, HGLOBAL, HLOCAL, WAIT_OBJECT_0, WAIT_TIMEOUT,
        },
        Security::{
            Authorization::{
                ConvertSecurityDescriptorToStringSecurityDescriptorW, ConvertSidToStringSidW,
                ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo,
                SetSecurityInfo, SDDL_REVISION_1, SE_FILE_OBJECT,
            },
            DuplicateTokenEx, GetSecurityDescriptorDacl, GetTokenInformation,
            SecurityImpersonation, SetTokenInformation, TokenElevationType,
            TokenElevationTypeLimited, TokenLinkedToken, TokenPrimary, TokenSessionId, TokenUser,
            ACL, DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION,
            PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES,
            TOKEN_ACCESS_MASK, TOKEN_ADJUST_DEFAULT, TOKEN_ADJUST_SESSIONID, TOKEN_ASSIGN_PRIMARY,
            TOKEN_DUPLICATE, TOKEN_ELEVATION_TYPE, TOKEN_LINKED_TOKEN, TOKEN_QUERY, TOKEN_USER,
        },
        Storage::FileSystem::{
            CreateFileW, GetFileInformationByHandle, MoveFileExW, BY_HANDLE_FILE_INFORMATION,
            CREATE_NEW, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT,
            FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_FIRST_PIPE_INSTANCE,
            FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_NONE, FILE_SHARE_READ,
            MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, OPEN_EXISTING, PIPE_ACCESS_OUTBOUND,
            READ_CONTROL, SECURITY_ANONYMOUS, WRITE_DAC,
        },
        System::{
            DataExchange::{CloseClipboard, GetClipboardData, OpenClipboard},
            Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock},
            JobObjects::*,
            Memory::{GlobalLock, GlobalUnlock},
            Ole::CF_UNICODETEXT,
            Pipes::{
                ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeClientProcessId,
                GetNamedPipeServerProcessId, PIPE_REJECT_REMOTE_CLIENTS,
            },
            RemoteDesktop::{
                ProcessIdToSessionId, WTSGetActiveConsoleSessionId, WTSQueryUserToken,
            },
            Threading::*,
        },
    },
};

pub fn process_session_id(pid: u32) -> Result<u32> {
    let mut id = 0u32;
    // SAFETY: the output points to an initialized DWORD.
    unsafe {
        ProcessIdToSessionId(pid, &mut id)?;
    }
    Ok(id)
}

pub fn service_session() -> Result<bool> {
    Ok(process_session_id(std::process::id())? == 0)
}

/// Private environment variable carrying the single-use named pipe token to `--terminal-agent`
/// so the channel UUID never appears in process `argv` (`N1-07`).
pub const TERM_AGENT_CHANNEL_ENV: &str = "MOONDROP_TERM_AGENT_CHANNEL";

struct LocalMem(*mut std::ffi::c_void);
impl Drop for LocalMem {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: pointer was allocated by LocalAlloc via Win32 Security APIs.
            unsafe {
                let _ = LocalFree(Some(HLOCAL(self.0)));
            }
        }
    }
}

fn wide_os(s: &OsStr) -> Result<Vec<u16>> {
    let mut out: Vec<u16> = s.encode_wide().collect();
    ensure!(!out.contains(&0), "unexpected NUL in Win32 path/string");
    out.push(0);
    Ok(out)
}

fn wide_str(s: &str) -> Result<Vec<u16>> {
    wide_os(OsStr::new(s))
}

pub(crate) fn is_service_sid(sid: &str) -> bool {
    let trimmed = sid.trim();
    trimmed.eq_ignore_ascii_case("S-1-5-18")
        || trimmed.eq_ignore_ascii_case("S-1-5-19")
        || trimmed.eq_ignore_ascii_case("S-1-5-20")
}

pub(crate) fn is_trusted_admin_owner_sid(sid: &str) -> bool {
    let trimmed = sid.trim();
    trimmed.eq_ignore_ascii_case("S-1-5-18")
        || trimmed.eq_ignore_ascii_case("S-1-5-32-544")
        || trimmed
            .eq_ignore_ascii_case("S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464")
}

/// Extracts the string SID (`S-1-...`) of the user owning `token`.
pub(crate) fn token_user_sid(token: HANDLE) -> Result<String> {
    // SAFETY: queries TokenUser into an aligned buffer and frees ConvertSidToStringSidW output.
    unsafe {
        let mut needed = 0u32;
        let _ = GetTokenInformation(token, TokenUser, None, 0, &mut needed);
        ensure!(needed > 0, "failed to size TokenUser buffer");
        let mut buf = vec![0usize; (needed as usize).div_ceil(size_of::<usize>())];
        GetTokenInformation(
            token,
            TokenUser,
            Some(buf.as_mut_ptr().cast()),
            needed,
            &mut needed,
        )?;
        let user = &*buf.as_ptr().cast::<TOKEN_USER>();
        let mut raw_sid = PWSTR::null();
        ConvertSidToStringSidW(user.User.Sid, &mut raw_sid)?;
        let _mem = LocalMem(raw_sid.0.cast());
        let sid = raw_sid.to_string()?;
        ensure!(!sid.trim().is_empty(), "empty token user SID");
        Ok(sid)
    }
}

/// Returns the string SID of the current process's primary token user.
pub fn current_user_sid() -> Result<String> {
    // SAFETY: opens the current process token read-only and closes via Owned.
    unsafe {
        let mut raw = HANDLE::default();
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw)?;
        let token = Owned::new(raw);
        token_user_sid(*token)
    }
}

/// Returns the string SID of the currently logged-in active console session user (if any).
pub(crate) fn active_console_user_sid() -> Option<String> {
    // SAFETY: queries the active console session token and releases it immediately.
    unsafe {
        let session = WTSGetActiveConsoleSessionId();
        if session == u32::MAX || session == 0 {
            return None;
        }
        let mut raw = HANDLE::default();
        WTSQueryUserToken(session, &mut raw).ok()?;
        let token = Owned::new(raw);
        token_user_sid(*token).ok()
    }
}

/// Parses an SDDL string into an owned `LocalMem` security descriptor.
fn sddl_to_security_descriptor(sddl: &str) -> Result<(PSECURITY_DESCRIPTOR, LocalMem)> {
    let w = wide_str(sddl)?;
    let mut sd = PSECURITY_DESCRIPTOR::default();
    // SAFETY: `w` is NUL-terminated UTF-16 and `sd` is freed by returned `LocalMem`.
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(w.as_ptr()),
            SDDL_REVISION_1,
            &mut sd,
            None,
        )?;
    }
    ensure!(!sd.0.is_null(), "null security descriptor from SDDL");
    Ok((sd, LocalMem(sd.0)))
}

fn ensure_path_not_reparse(path: &Path) -> Result<()> {
    if !path.try_exists()? {
        return Ok(());
    }
    let meta = fs::symlink_metadata(path)?;
    ensure!(
        !meta.file_type().is_symlink(),
        "refusing symlink at {}",
        path.display()
    );
    ensure!(
        meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 == 0,
        "refusing reparse point at {}",
        path.display()
    );
    Ok(())
}

/// Atomically writes `bytes` to `path` with an explicit protected Win32 DACL applied at
/// `CreateFileW` creation time (`CREATE_NEW | FILE_FLAG_OPEN_REPARSE_POINT`), verifying
/// `FILE_ATTRIBUTE_REPARSE_POINT == 0` and `nNumberOfLinks == 1` BEFORE writing any bytes!
pub(crate) fn write_private_file_with_sddl(path: &Path, bytes: &[u8], sddl: &str) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::create_dir_all(parent)?;
    ensure_path_not_reparse(parent)?;
    ensure_path_not_reparse(path)?;

    let (sd, _sd_mem) = sddl_to_security_descriptor(sddl)?;
    let tmp_name = format!(
        ".{}.{}.tmp",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("moondrop"),
        Uuid::new_v4().simple()
    );
    let tmp_path = parent.join(tmp_name);
    let tmp_w = wide_os(tmp_path.as_os_str())?;
    let dst_w = wide_os(path.as_os_str())?;

    let mut file = unsafe {
        let sa = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.0,
            bInheritHandle: false.into(),
        };
        let h = CreateFileW(
            PCWSTR(tmp_w.as_ptr()),
            GENERIC_READ.0 | GENERIC_WRITE.0,
            FILE_SHARE_NONE,
            Some(&sa),
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            None,
        )?;
        File::from_raw_handle(h.0)
    };

    let write_res = (|| -> Result<()> {
        // SAFETY: verify open file handle before writing a single secret byte.
        unsafe {
            let mut info = BY_HANDLE_FILE_INFORMATION::default();
            GetFileInformationByHandle(HANDLE(file.as_raw_handle()), &mut info)?;
            ensure!(
                info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0 == 0,
                "refusing reparse point on temp handle"
            );
            ensure!(
                info.nNumberOfLinks == 1,
                "refusing hard-linked temp handle (links={})",
                info.nNumberOfLinks
            );
        }
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        ensure_path_not_reparse(path)?;
        // SAFETY: both paths are NUL-terminated UTF-16 strings in the same directory.
        unsafe {
            MoveFileExW(
                PCWSTR(tmp_w.as_ptr()),
                PCWSTR(dst_w.as_ptr()),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )?;
        }
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

/// Builds the protected SDDL for `ipc.json` (`N1-02`):
/// - In Session 0 service mode: `D:P(A;;FA;;;SY)(A;;FA;;;BA)` plus `(A;;FR;;;{console_user_sid})`
///   for the active logged-in interactive console user (NEVER `BUILTIN\Users` world-read!).
/// - In non-service user mode: `D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;{current_user_sid})`.
pub(crate) fn build_ipc_file_sddl(
    is_service: bool,
    console_user_sid: Option<&str>,
    current_sid: Option<&str>,
) -> String {
    let mut sddl = String::from("D:P(A;;FA;;;SY)(A;;FA;;;BA)");
    if is_service {
        if let Some(sid) = console_user_sid
            .map(str::trim)
            .filter(|s| !s.is_empty() && !is_service_sid(s))
        {
            sddl.push_str(&format!("(A;;FR;;;{sid})"));
        }
    } else if let Some(sid) = current_sid
        .map(str::trim)
        .filter(|s| !s.is_empty() && !is_service_sid(s))
    {
        sddl.push_str(&format!("(A;;FA;;;{sid})"));
    }
    sddl
}

/// Writes `ipc.json` atomically with a restrictive explicit DACL (`N1-02`).
pub(crate) fn write_private_ipc_file(path: &Path, bytes: &[u8]) -> Result<()> {
    let is_service = service_session()?;
    let console_sid = if is_service {
        active_console_user_sid()
    } else {
        None
    };
    let cur_sid = if !is_service {
        current_user_sid().ok()
    } else {
        None
    };
    let sddl = build_ipc_file_sddl(is_service, console_sid.as_deref(), cur_sid.as_deref());
    write_private_file_with_sddl(path, bytes, &sddl)
}

/// Opens an existing file without following reparse points, verifies it is not a reparse
/// point and has `nNumberOfLinks == 1`, and reads its contents (`N1-03`).
pub(crate) fn read_file_no_reparse_single_link(path: &Path) -> Result<Vec<u8>> {
    let w = wide_os(path.as_os_str())?;
    let mut file = unsafe {
        let h = CreateFileW(
            PCWSTR(w.as_ptr()),
            GENERIC_READ.0,
            FILE_SHARE_READ,
            None,
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,
            None,
        )?;
        File::from_raw_handle(h.0)
    };
    unsafe {
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        GetFileInformationByHandle(HANDLE(file.as_raw_handle()), &mut info)?;
        ensure!(
            info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0 == 0,
            "refusing reparse point at {}",
            path.display()
        );
        ensure!(
            info.nNumberOfLinks == 1,
            "refusing hard-linked file at {}",
            path.display()
        );
    }
    let mut out = Vec::new();
    file.read_to_end(&mut out)?;
    Ok(out)
}

/// Verifies a directory is not a reparse point (via an open handle), and when
/// `require_trusted_owner` is true, ensures its owner SID is SYSTEM/Administrators/TrustedInstaller.
pub(crate) fn verify_dir_no_reparse_and_owner(
    dir: &Path,
    require_trusted_owner: bool,
) -> Result<()> {
    ensure_path_not_reparse(dir)?;
    let w = wide_os(dir.as_os_str())?;
    let handle = unsafe {
        let h = CreateFileW(
            PCWSTR(w.as_ptr()),
            READ_CONTROL.0,
            FILE_SHARE_READ,
            None,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            None,
        )?;
        OwnedHandle::from_raw_handle(h.0)
    };
    unsafe {
        let raw = HANDLE(handle.as_raw_handle());
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        GetFileInformationByHandle(raw, &mut info)?;
        ensure!(
            info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0 == 0,
            "refusing reparse point directory: {}",
            dir.display()
        );
        if require_trusted_owner {
            let mut sd = PSECURITY_DESCRIPTOR::default();
            let mut owner = PSID::default();
            GetSecurityInfo(
                raw,
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION,
                Some(&mut owner),
                None,
                None,
                None,
                Some(&mut sd),
            )
            .ok()?;
            let _sd = LocalMem(sd.0);
            let mut sid_str = PWSTR::null();
            ConvertSidToStringSidW(owner, &mut sid_str)?;
            let _sid_mem = LocalMem(sid_str.0.cast());
            let owner_sid = sid_str.to_string()?;
            ensure!(
                is_trusted_admin_owner_sid(&owner_sid),
                "untrusted owner SID {owner_sid} on directory {}",
                dir.display()
            );
        }
    }
    Ok(())
}

/// Applies a protected explicit DACL from `sddl` directly on an opened directory handle
/// (zero `icacls.exe` subprocess and zero path TOCTOU) and reads back the handle DACL
/// to verify `BUILTIN\Users` (`BU` / `S-1-5-32-545`) and `Everyone` (`WD` / `S-1-1-0`) are absent!
pub(crate) fn apply_and_verify_dir_private_acl(dir: &Path, sddl: &str) -> Result<()> {
    ensure_path_not_reparse(dir)?;
    let (sd, _sd_mem) = sddl_to_security_descriptor(sddl)?;
    let w = wide_os(dir.as_os_str())?;
    let handle = unsafe {
        let h = CreateFileW(
            PCWSTR(w.as_ptr()),
            READ_CONTROL.0 | WRITE_DAC.0,
            FILE_SHARE_READ,
            None,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            None,
        )?;
        OwnedHandle::from_raw_handle(h.0)
    };
    unsafe {
        let raw = HANDLE(handle.as_raw_handle());
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        GetFileInformationByHandle(raw, &mut info)?;
        ensure!(
            info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0 == 0,
            "refusing reparse point directory: {}",
            dir.display()
        );
        let mut dacl_present = windows::core::BOOL(0);
        let mut dacl_defaulted = windows::core::BOOL(0);
        let mut dacl_ptr: *mut ACL = std::ptr::null_mut();
        GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut dacl_ptr, &mut dacl_defaulted)?;
        ensure!(
            dacl_present.as_bool() && !dacl_ptr.is_null(),
            "missing DACL in SDDL"
        );
        SetSecurityInfo(
            raw,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            None,
            None,
            Some(dacl_ptr.cast_const()),
            None,
        )
        .ok()?;
        let actual_dacl = read_handle_dacl_sddl(raw)?;
        ensure_dacl_not_world_readable(&actual_dacl, dir)?;
    }
    Ok(())
}

unsafe fn read_handle_dacl_sddl(handle: HANDLE) -> Result<String> {
    let mut sd = PSECURITY_DESCRIPTOR::default();
    GetSecurityInfo(
        handle,
        SE_FILE_OBJECT,
        DACL_SECURITY_INFORMATION,
        None,
        None,
        None,
        None,
        Some(&mut sd),
    )
    .ok()?;
    let _sd = LocalMem(sd.0);
    let mut s = PWSTR::null();
    ConvertSecurityDescriptorToStringSecurityDescriptorW(
        sd,
        SDDL_REVISION_1,
        DACL_SECURITY_INFORMATION,
        &mut s,
        None,
    )?;
    let _mem = LocalMem(s.0.cast());
    Ok(s.to_string()?)
}

#[cfg(test)]
pub(crate) fn read_path_dacl_sddl(path: &Path, is_dir: bool) -> Result<String> {
    let w = wide_os(path.as_os_str())?;
    let flags = if is_dir {
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT
    } else {
        FILE_FLAG_OPEN_REPARSE_POINT
    };
    let handle = unsafe {
        let h = CreateFileW(
            PCWSTR(w.as_ptr()),
            READ_CONTROL.0,
            FILE_SHARE_READ,
            None,
            OPEN_EXISTING,
            flags,
            None,
        )?;
        OwnedHandle::from_raw_handle(h.0)
    };
    unsafe { read_handle_dacl_sddl(HANDLE(handle.as_raw_handle())) }
}

pub(crate) fn ensure_dacl_not_world_readable(dacl_sddl: &str, path: &Path) -> Result<()> {
    ensure!(
        dacl_sddl.starts_with("D:P"),
        "expected protected DACL (D:P) on {}, got: {dacl_sddl}",
        path.display()
    );
    for forbidden in [
        ";;;BU)",
        ";;;S-1-5-32-545)",
        ";;;WD)",
        ";;;S-1-1-0)",
        ";;;AU)",
        ";;;S-1-5-11)",
    ] {
        ensure!(
            !dacl_sddl.contains(forbidden),
            "forbidden broad ACE {forbidden} present on {}: {dacl_sddl}",
            path.display()
        );
    }
    Ok(())
}

/// Handle pair returned when spawning a cross-session capture worker suspended so
/// the supervisor can assign it to a Kill-On-Close Job Object and verify its session ID
/// before resuming execution (`H-03`).
pub struct SuspendedSessionProcess {
    pub process: OwnedHandle,
    pub thread: OwnedHandle,
    pub pid: u32,
}

/// Spawns `program` suspended in `target_session_id` (`winsta0\default`) from Session 0.
/// Uses a duplicated primary token bound to `target_session_id` (falling back to the
/// active console user token when not running as LocalSystem) so pre-login/Winlogon and
/// active desktop sessions are both supported cleanly.
pub fn spawn_capture_in_session_suspended(
    target_session_id: u32,
    program: &Path,
    args: &[&str],
) -> Result<SuspendedSessionProcess> {
    ensure!(
        target_session_id != u32::MAX,
        "invalid target console session id"
    );
    let program = std::path::absolute(program)?;
    let mut cmd: Vec<u16> = vec![34];
    cmd.extend(program.as_os_str().encode_wide());
    cmd.push(34);
    for arg in args {
        ensure!(!arg.contains(['"', '\0']), "invalid capture argument");
        cmd.extend(format!(" \"{arg}\"").encode_utf16());
    }
    cmd.push(0);
    let app = HSTRING::from(program.as_os_str());
    let cwd = HSTRING::from(
        program
            .parent()
            .context("missing capture binary directory")?
            .as_os_str(),
    );
    let mut desktop: Vec<u16> = "winsta0\\default\0".encode_utf16().collect();
    let si = STARTUPINFOW {
        cb: size_of::<STARTUPINFOW>() as u32,
        lpDesktop: PWSTR(desktop.as_mut_ptr()),
        dwFlags: STARTF_USESHOWWINDOW,
        wShowWindow: 0,
        ..Default::default()
    };
    let mut pi = PROCESS_INFORMATION::default();
    // SAFETY: all handles, tokens, and UTF-16 buffers outlive CreateProcessAsUserW.
    unsafe {
        let token = duplicate_token_for_session(target_session_id)?;
        let mut env = std::ptr::null_mut();
        CreateEnvironmentBlock(&mut env, Some(*token), false)?;
        let result = CreateProcessAsUserW(
            Some(*token),
            &app,
            Some(PWSTR(cmd.as_mut_ptr())),
            None,
            None,
            false,
            CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW | CREATE_SUSPENDED,
            Some(env),
            &cwd,
            &si,
            &mut pi,
        );
        let _ = DestroyEnvironmentBlock(env);
        result?;
        Ok(SuspendedSessionProcess {
            process: OwnedHandle::from_raw_handle(pi.hProcess.0),
            thread: OwnedHandle::from_raw_handle(pi.hThread.0),
            pid: pi.dwProcessId,
        })
    }
}

unsafe fn duplicate_token_for_session(target_session_id: u32) -> Result<Owned<HANDLE>> {
    // Prefer duplicating the service's own SYSTEM primary token and retargeting its
    // session ID so capture works across PreLogin, Winlogon, Locked, and Active desktops
    // while retaining private-tree access to `credentials/management.*`.
    let mut self_tok = HANDLE::default();
    if OpenProcessToken(
        GetCurrentProcess(),
        TOKEN_DUPLICATE
            | TOKEN_QUERY
            | TOKEN_ASSIGN_PRIMARY
            | TOKEN_ADJUST_DEFAULT
            | TOKEN_ADJUST_SESSIONID,
        &mut self_tok,
    )
    .is_ok()
    {
        let self_tok = Owned::new(self_tok);
        let mut dup = HANDLE::default();
        if DuplicateTokenEx(
            *self_tok,
            TOKEN_ACCESS_MASK(0x0200_0000), // MAXIMUM_ALLOWED
            None,
            SecurityImpersonation,
            TokenPrimary,
            &mut dup,
        )
        .is_ok()
        {
            let dup = Owned::new(dup);
            let sid = target_session_id;
            if SetTokenInformation(
                *dup,
                TokenSessionId,
                std::ptr::from_ref(&sid).cast(),
                size_of::<u32>() as u32,
            )
            .is_ok()
            {
                return Ok(dup);
            }
        }
    }
    // Fallback when running as a privileged non-SYSTEM user: use the active console user's token.
    let mut user_tok = HANDLE::default();
    WTSQueryUserToken(target_session_id, &mut user_tok)
        .context("failed to acquire session token for capture host")?;
    let base = Owned::new(user_tok);
    Ok(match elevate_console_token(*base) {
        Some(elevated) => elevated,
        None => base,
    })
}

fn terminal_agent_pipe_name(channel: Uuid) -> String {
    format!(r"\\.\pipe\MoonDrop-TermAgent-{channel}")
}

/// Creates the daemon-owned terminal agent named pipe BEFORE spawning `--terminal-agent`
/// (`N1-07`) with `FILE_FLAG_FIRST_PIPE_INSTANCE | PIPE_REJECT_REMOTE_CLIENTS` and an explicit
/// protected DACL granting `SY` full access and ONLY `target_user_sid` read/write access.
pub fn create_terminal_agent_pipe_server(
    channel: Uuid,
    target_user_sid: &str,
) -> Result<NamedPipeServer> {
    let target_sid = target_user_sid.trim();
    ensure!(!target_sid.is_empty(), "missing target user SID for pipe");
    let sddl = if service_session()? {
        format!("D:P(A;;GA;;;SY)(A;;GRGW;;;{target_sid})")
    } else {
        match current_user_sid() {
            Ok(cur) if !cur.eq_ignore_ascii_case(target_sid) && !is_service_sid(&cur) => {
                format!("D:P(A;;GA;;;SY)(A;;GA;;;{cur})(A;;GRGW;;;{target_sid})")
            }
            _ => format!("D:P(A;;GA;;;SY)(A;;GA;;;{target_sid})"),
        }
    };
    let (sd, _sd_mem) = sddl_to_security_descriptor(&sddl)?;
    let mut sa = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.0,
        bInheritHandle: false.into(),
    };
    let name = terminal_agent_pipe_name(channel);
    // SAFETY: `sa` points to a live, valid `SECURITY_DESCRIPTOR` for the duration of this call.
    let server = unsafe {
        ServerOptions::new()
            .first_pipe_instance(true)
            .reject_remote_clients(true)
            .in_buffer_size(65_536)
            .out_buffer_size(65_536)
            .create_with_security_attributes_raw(
                &name,
                (&mut sa as *mut SECURITY_ATTRIBUTES).cast(),
            )?
    };
    Ok(server)
}

/// Loops accepting connections on the daemon-owned terminal agent pipe within the startup timeout,
/// disconnecting any rogue process whose PID != `expected_agent_pid` instead of aborting (`N1-07`).
pub async fn accept_verified_terminal_agent_pipe(
    server: NamedPipeServer,
    expected_agent_pid: u32,
) -> Result<NamedPipeServer> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        tokio::time::timeout_at(deadline, server.connect()).await??;
        let mut client_pid = 0u32;
        // SAFETY: validates the connected pipe client's OS PID.
        unsafe {
            GetNamedPipeClientProcessId(HANDLE(server.as_raw_handle()), &mut client_pid)?;
        }
        if client_pid == expected_agent_pid {
            return Ok(server);
        }
        tracing::warn!(
            "rejected unexpected terminal agent pipe client pid={client_pid} (expected {expected_agent_pid}); disconnecting and waiting"
        );
        server.disconnect()?;
    }
}

/// Connects from `--terminal-agent` as a named-pipe client using `SECURITY_ANONYMOUS` and
/// verifies `GetNamedPipeServerProcessId == expected_parent_pid` (`N1-07`).
pub async fn connect_terminal_agent_pipe_as_client(
    channel: Uuid,
    expected_parent_pid: u32,
) -> Result<NamedPipeClient> {
    const ERROR_PIPE_BUSY: i32 = 231;
    let name = terminal_agent_pipe_name(channel);
    let mut opts = ClientOptions::new();
    opts.read(true)
        .write(true)
        .security_qos_flags(SECURITY_ANONYMOUS.0);
    let pipe = tokio::time::timeout(Duration::from_secs(6), async {
        loop {
            match opts.open(&name) {
                Ok(pipe) => return Ok(pipe),
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied
                    ) || e.raw_os_error() == Some(ERROR_PIPE_BUSY) =>
                {
                    tokio::time::sleep(Duration::from_millis(15)).await;
                }
                Err(e) => return Err(e),
            }
        }
    })
    .await??;
    // SAFETY: validates the pipe server PID against our spawning parent daemon.
    unsafe {
        let mut server_pid = 0u32;
        GetNamedPipeServerProcessId(HANDLE(pipe.as_raw_handle()), &mut server_pid)?;
        ensure!(
            server_pid == expected_parent_pid,
            "unexpected terminal agent pipe server pid"
        );
    }
    Ok(pipe)
}

/// Spawns the non-elevated interactive user-session terminal agent (`--terminal-agent`)
/// from Session 0 using strictly `WTSQueryUserToken` — NEVER elevating via linked admin
/// token and NEVER falling back to LocalSystem (`T-01`, `N1-07`).
///
/// Creates the daemon-owned locked named pipe BEFORE `CreateProcessAsUserW` and passes the
/// channel UUID strictly via private child environment variable `MOONDROP_TERM_AGENT_CHANNEL`
/// (NEVER via `argv`).
pub struct NonElevatedAgentChild {
    process: OwnedHandle,
    _job: OwnedHandle,
    pid: u32,
}

impl NonElevatedAgentChild {
    pub fn pid(&self) -> u32 {
        self.pid
    }

    pub fn spawn(
        channel: Uuid,
        parent_pid: u32,
        shell: &str,
        cols: u16,
        rows: u16,
    ) -> Result<(Self, NamedPipeServer)> {
        let exe = std::env::current_exe()?;
        let mut cmd: Vec<u16> = vec![34];
        cmd.extend(exe.as_os_str().encode_wide());
        cmd.push(34);
        // N1-07: Channel UUID is passed strictly via private environment variable, NEVER argv!
        cmd.extend(
            format!(
                " --terminal-agent --parent {parent_pid} --shell {shell} --cols {cols} --rows {rows}"
            )
            .encode_utf16(),
        );
        cmd.push(0);
        let app = HSTRING::from(exe.as_os_str());
        let cwd = HSTRING::from(exe.parent().context("missing exe directory")?.as_os_str());
        let mut desktop: Vec<u16> = "winsta0\\default\0".encode_utf16().collect();
        let si = STARTUPINFOW {
            cb: size_of::<STARTUPINFOW>() as u32,
            lpDesktop: PWSTR(desktop.as_mut_ptr()),
            dwFlags: STARTF_USESHOWWINDOW,
            wShowWindow: 0,
            ..Default::default()
        };
        let mut pi = PROCESS_INFORMATION::default();
        // SAFETY: strictly queries the active console user's non-elevated token without
        // elevation or SYSTEM fallback; creates daemon-owned locked pipe BEFORE process spawn;
        // attaches to a Kill-On-Close Job Object before resume.
        unsafe {
            let session = WTSGetActiveConsoleSessionId();
            ensure!(
                session != u32::MAX && session != 0,
                "no active interactive user session for terminal agent"
            );
            let mut raw_token = HANDLE::default();
            WTSQueryUserToken(session, &mut raw_token)
                .context("no logged-in interactive console user for terminal agent")?;
            let token = Owned::new(raw_token);
            let target_user_sid = token_user_sid(*token)?;
            let pipe_server = create_terminal_agent_pipe_server(channel, &target_user_sid)?;

            let job = OwnedHandle::from_raw_handle(CreateJobObjectW(None, None)?.0);
            let job_handle = HANDLE(job.as_raw_handle());
            let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
            limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            SetInformationJobObject(
                job_handle,
                JobObjectExtendedLimitInformation,
                std::ptr::from_ref(&limits).cast(),
                size_of_val(&limits) as u32,
            )?;

            let mut env = std::ptr::null_mut();
            CreateEnvironmentBlock(&mut env, Some(*token), false)?;
            let channel_str = channel.to_string();
            let merged_env = merge_utf16_env(env, &[(TERM_AGENT_CHANNEL_ENV, &channel_str)]);
            let env_ptr = merged_env.as_ptr().cast::<std::ffi::c_void>().cast_mut();
            let created = CreateProcessAsUserW(
                Some(*token),
                &app,
                Some(PWSTR(cmd.as_mut_ptr())),
                None,
                None,
                false,
                CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW | CREATE_SUSPENDED,
                Some(env_ptr),
                &cwd,
                &si,
                &mut pi,
            );
            let _ = DestroyEnvironmentBlock(env);
            created?;

            let process = OwnedHandle::from_raw_handle(pi.hProcess.0);
            let thread = OwnedHandle::from_raw_handle(pi.hThread.0);
            if let Err(err) = AssignProcessToJobObject(job_handle, HANDLE(process.as_raw_handle()))
            {
                let _ = TerminateProcess(HANDLE(process.as_raw_handle()), 1);
                return Err(err.into());
            }
            if process_session_id(pi.dwProcessId)? != session {
                let _ = TerminateProcess(HANDLE(process.as_raw_handle()), 1);
                anyhow::bail!("terminal agent session mismatch");
            }
            if ResumeThread(HANDLE(thread.as_raw_handle())) == u32::MAX {
                let _ = TerminateProcess(HANDLE(process.as_raw_handle()), 1);
                return Err(windows::core::Error::from_win32().into());
            }
            Ok((
                Self {
                    process,
                    _job: job,
                    pid: pi.dwProcessId,
                },
                pipe_server,
            ))
        }
    }
}

impl Drop for NonElevatedAgentChild {
    fn drop(&mut self) {
        // SAFETY: terminate only the supervised non-elevated terminal agent on drop.
        unsafe {
            let handle = HANDLE(self.process.as_raw_handle());
            if WaitForSingleObject(handle, 0) == WAIT_TIMEOUT {
                let _ = TerminateProcess(handle, 1);
                WaitForSingleObject(handle, INFINITE);
            }
        }
    }
}

fn inherit(file: &impl AsRawHandle) -> Result<HANDLE> {
    let handle = HANDLE(file.as_raw_handle());
    // SAFETY: the owner keeps this handle open until process creation.
    unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT.0, HANDLE_FLAG_INHERIT)? }
    Ok(handle)
}

enum Startup {
    Interactive { high_priority: bool },
    Relay(Uuid, OutputStream),
    Redirected(HANDLE, HANDLE, OutputStream),
}

/// Merge key=value overrides into a double-NUL-terminated UTF-16 Windows environment block.
fn merge_utf16_env(base: *const std::ffi::c_void, extra: &[(&str, &str)]) -> Vec<u16> {
    let mut entries: Vec<(String, String)> = Vec::new();
    if !base.is_null() {
        let mut ptr = base.cast::<u16>();
        // SAFETY: CreateEnvironmentBlock returns a valid double-NUL-terminated UTF-16 block.
        unsafe {
            while *ptr != 0 {
                let mut len = 0usize;
                while *ptr.add(len) != 0 {
                    len += 1;
                }
                let entry = String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len));
                if let Some((k, v)) = entry.split_once('=') {
                    entries.push((k.to_owned(), v.to_owned()));
                }
                ptr = ptr.add(len + 1);
            }
        }
    }
    for &(k, v) in extra {
        if let Some(existing) = entries
            .iter_mut()
            .find(|(ek, _)| ek.eq_ignore_ascii_case(k))
        {
            existing.1 = v.to_owned();
        } else {
            entries.push((k.to_owned(), v.to_owned()));
        }
    }
    entries.sort_by_key(|a| a.0.to_ascii_uppercase());
    let mut out = Vec::new();
    for (k, v) in entries {
        out.extend(k.encode_utf16());
        out.push(b'=' as u16);
        out.extend(v.encode_utf16());
        out.push(0);
    }
    out.push(0);
    out
}

/// When running as LocalSystem and the active console user is a split-token
/// administrator (`TokenElevationTypeLimited`), resolve and duplicate their
/// linked full elevated primary token so internal session helpers (`send-hotkey`,
/// `stream-window`) run elevated with zero UAC prompt (fixing UIPI input drops on
/// elevated windows). Non-admin accounts and already-elevated tokens fall back
/// cleanly to the original token.
unsafe fn elevate_console_token(base: HANDLE) -> Option<Owned<HANDLE>> {
    let mut elevation_type = TOKEN_ELEVATION_TYPE::default();
    let mut returned = 0u32;
    GetTokenInformation(
        base,
        TokenElevationType,
        Some(std::ptr::from_mut(&mut elevation_type).cast()),
        size_of::<TOKEN_ELEVATION_TYPE>() as u32,
        &mut returned,
    )
    .ok()?;
    if elevation_type != TokenElevationTypeLimited {
        return None;
    }
    let mut linked = TOKEN_LINKED_TOKEN::default();
    GetTokenInformation(
        base,
        TokenLinkedToken,
        Some(std::ptr::from_mut(&mut linked).cast()),
        size_of::<TOKEN_LINKED_TOKEN>() as u32,
        &mut returned,
    )
    .ok()?;
    if linked.LinkedToken.is_invalid() {
        return None;
    }
    let linked_handle = Owned::new(linked.LinkedToken);
    let mut primary = HANDLE::default();
    // MAXIMUM_ALLOWED (0x0200_0000) keeps all privileges present on the linked admin token.
    DuplicateTokenEx(
        *linked_handle,
        TOKEN_ACCESS_MASK(0x0200_0000),
        None,
        SecurityImpersonation,
        TokenPrimary,
        &mut primary,
    )
    .ok()?;
    Some(Owned::new(primary))
}

fn spawn(
    path: &Path,
    args: &[&str],
    startup: Startup,
    extra_env: &[(&str, &str)],
    elevate: bool,
) -> Result<OwnedHandle> {
    let (process, thread) = spawn_inner(path, args, startup, extra_env, elevate, false)?;
    drop(thread);
    Ok(process)
}

fn spawn_suspended(
    path: &Path,
    args: &[&str],
    startup: Startup,
    extra_env: &[(&str, &str)],
    elevate: bool,
) -> Result<(OwnedHandle, OwnedHandle)> {
    spawn_inner(path, args, startup, extra_env, elevate, true)
}

fn spawn_inner(
    path: &Path,
    args: &[&str],
    startup: Startup,
    extra_env: &[(&str, &str)],
    elevate: bool,
    suspended: bool,
) -> Result<(OwnedHandle, OwnedHandle)> {
    let program = std::path::absolute(path)?;
    let exe = if matches!(startup, Startup::Relay(..)) {
        std::env::current_exe()?
    } else {
        program.clone()
    };
    let mut cmd: Vec<u16> = vec![34];
    cmd.extend(exe.as_os_str().encode_wide());
    cmd.push(34);
    if let Startup::Relay(channel, stream) = startup {
        let combined = if stream == OutputStream::Combined {
            " --combined"
        } else {
            ""
        };
        cmd.extend(
            format!(
                " session-command {channel} {}{combined} \"",
                std::process::id()
            )
            .encode_utf16(),
        );
        ensure!(
            !program.as_os_str().encode_wide().any(|c| c == 0 || c == 34),
            "invalid program path"
        );
        cmd.extend(program.as_os_str().encode_wide());
        cmd.extend("\" --".encode_utf16());
    }
    for arg in args {
        // Quote each argument separately, including app names with spaces.
        ensure!(!arg.contains(['"', '\0', '\\']), "invalid desktop argument");
        cmd.extend(format!(" \"{arg}\"").encode_utf16());
    }
    cmd.push(0);
    let app = HSTRING::from(exe.as_os_str());
    let cwd = HSTRING::from(
        exe.parent()
            .context("missing program directory")?
            .as_os_str(),
    );
    let mut desktop: Vec<_> = "winsta0\\default\0".encode_utf16().collect();
    let mut ex = STARTUPINFOEXW {
        StartupInfo: STARTUPINFOW {
            cb: size_of::<STARTUPINFOW>() as u32,
            lpDesktop: PWSTR(desktop.as_mut_ptr()),
            ..Default::default()
        },
        ..Default::default()
    };
    let mut child = PROCESS_INFORMATION::default();
    // SAFETY: the token and environment are owned here. Strings and standard
    // handles stay live through the synchronous Win32 call. Never fall back
    // to launching an IPC-configured binary under the service identity.
    unsafe {
        let mut token = HANDLE::default();
        let token = if matches!(startup, Startup::Redirected(..)) {
            ensure!(
                !service_session()?,
                "cannot inherit handles across sessions"
            );
            OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY,
                &mut token,
            )?;
            Owned::new(token)
        } else {
            let session = WTSGetActiveConsoleSessionId();
            ensure!(session != u32::MAX, "no interactive session");
            WTSQueryUserToken(session, &mut token).context("no logged-in console user")?;
            let base = Owned::new(token);
            // N1-09: Only elevate via linked admin token when explicitly required (e.g.
            // send-hotkey / stream-window); clipboard & lock helpers stay non-elevated!
            if elevate {
                match elevate_console_token(*base) {
                    Some(elevated) => elevated,
                    None => base,
                }
            } else {
                base
            }
        };
        let mut storage;
        let handles;
        let attributes;
        let mut flags = if let Startup::Redirected(input, output, stream) = startup {
            // The size query fails by design. The aligned allocation and the
            // two distinct handles must outlive the attribute list.
            let mut bytes = 0;
            let _ = InitializeProcThreadAttributeList(None, 1, None, &mut bytes);
            ensure!(bytes > 0, "missing process attribute list size");
            storage = vec![0u64; bytes.div_ceil(size_of::<u64>())];
            let list = LPPROC_THREAD_ATTRIBUTE_LIST(storage.as_mut_ptr().cast());
            InitializeProcThreadAttributeList(Some(list), 1, None, &mut bytes)?;
            // windows::core::Owned calls DeleteProcThreadAttributeList on drop,
            // including on failure to update attributes or create the process.
            attributes = Owned::new(list);
            handles = [input, output];
            UpdateProcThreadAttribute(
                *attributes,
                0,
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                Some(handles.as_ptr().cast()),
                size_of_val(&handles),
                None,
                None,
            )?;
            ex.lpAttributeList = *attributes;
            ex.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
            ex.StartupInfo.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
            ex.StartupInfo.wShowWindow = 0; // SW_HIDE
            ex.StartupInfo.hStdInput = input;
            ex.StartupInfo.hStdOutput = output;
            ex.StartupInfo.hStdError = match stream {
                OutputStream::StdoutOnly => input,
                OutputStream::Combined => output,
            };
            EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW
        } else if matches!(startup, Startup::Relay(..)) {
            ex.StartupInfo.dwFlags = STARTF_USESHOWWINDOW;
            ex.StartupInfo.wShowWindow = 0;
            CREATE_NO_WINDOW
        } else if let Startup::Interactive { high_priority } = startup {
            let prio = if high_priority {
                HIGH_PRIORITY_CLASS
            } else {
                PROCESS_CREATION_FLAGS(0)
            };
            CREATE_NEW_PROCESS_GROUP | DETACHED_PROCESS | prio
        } else {
            CREATE_NEW_PROCESS_GROUP | DETACHED_PROCESS
        };
        if suspended {
            flags |= CREATE_SUSPENDED;
        }
        let mut env = std::ptr::null_mut();
        CreateEnvironmentBlock(
            &mut env,
            Some(*token),
            matches!(startup, Startup::Redirected(..)),
        )?;
        let merged_env = (!extra_env.is_empty()).then(|| merge_utf16_env(env, extra_env));
        let env_ptr = merged_env.as_ref().map_or(env, |buf| {
            buf.as_ptr().cast::<std::ffi::c_void>().cast_mut()
        });
        let result = CreateProcessAsUserW(
            Some(*token),
            &app,
            Some(PWSTR(cmd.as_mut_ptr())),
            None,
            None,
            matches!(startup, Startup::Redirected(..)),
            CREATE_UNICODE_ENVIRONMENT | flags,
            Some(env_ptr),
            &cwd,
            &ex.StartupInfo,
            &mut child,
        );
        let _ = DestroyEnvironmentBlock(env);
        result?;
        Ok((
            OwnedHandle::from_raw_handle(child.hProcess.0),
            OwnedHandle::from_raw_handle(child.hThread.0),
        ))
    }
}

pub fn launch_with_options(
    path: &Path,
    args: &[&str],
    extra_env: &[(&str, &str)],
    high_priority: bool,
) -> Result<OwnedHandle> {
    spawn(
        path,
        args,
        Startup::Interactive { high_priority },
        extra_env,
        false,
    )
}

pub fn launch(path: &Path, args: &[&str]) -> Result<()> {
    launch_with_options(path, args, &[], false)?;
    Ok(())
}

pub fn read_local_clipboard_text() -> Result<String> {
    const MAX_UTF16_UNITS: usize = 512 * 1024;
    // SAFETY: Windows owns the clipboard handle until CloseClipboard.
    unsafe {
        OpenClipboard(None).context("剪贴板被其他程序占用")?;
        let text = (|| -> Result<String> {
            let handle =
                GetClipboardData(CF_UNICODETEXT.0 as u32).context("剪贴板当前没有文本内容")?;
            let hglobal = HGLOBAL(handle.0);
            let ptr = GlobalLock(hglobal).cast::<u16>();
            ensure!(!ptr.is_null(), "无法读取剪贴板内容");
            let mut len = 0usize;
            while len < MAX_UTF16_UNITS && *ptr.add(len) != 0 {
                len += 1;
            }
            let slice = std::slice::from_raw_parts(ptr, len);
            let out = String::from_utf16_lossy(slice);
            let _ = GlobalUnlock(hglobal);
            Ok(out)
        })();
        let _ = CloseClipboard();
        text
    }
}

fn pipe_name(channel: Uuid) -> String {
    format!(r"\\.\pipe\MoonDrop-{channel}")
}

// CreateProcessAsUserW cannot inherit handles across Terminal Services sessions.
// Run this short-lived copy of the daemon as the console user. Only the output
// crosses sessions, and the command comes from argv, never from the pipe.
pub fn session_command(
    channel: Uuid,
    parent: u32,
    combined: bool,
    path: &Path,
    args: &[String],
) -> Result<()> {
    ensure!(
        !service_session()?,
        "session command requires a user session"
    );
    let args: Vec<_> = args.iter().map(String::as_str).collect();
    let self_exe = std::env::current_exe().ok();
    let is_self_action = match args.as_slice() {
        ["read-clipboard"] => true,
        ["send-hotkey", combo] => {
            moondrop_core::protocol::RemoteHotkeyCombo::from_cli_name(combo).is_some()
        }
        ["stream-window", action] => crate::window_ctrl::parse_window_action(action).is_some(),
        _ => false,
    } && self_exe
        .as_deref()
        .and_then(|p| std::path::absolute(p).ok())
        .is_some_and(|me| std::path::absolute(path).ok().as_deref() == Some(me.as_path()));
    ensure!(
        is_self_action || matches!(args.as_slice(), ["list", _]),
        "invalid session command"
    );
    let stream = if combined {
        OutputStream::Combined
    } else {
        OutputStream::StdoutOnly
    };
    // N1-09: Explicit protected `SY + user_sid` DACL on relay pipe (NEVER default DACL!).
    let cur_sid = current_user_sid()?;
    let relay_sddl = if is_service_sid(&cur_sid) {
        "D:P(A;;GA;;;SY)".to_owned()
    } else {
        format!("D:P(A;;GA;;;SY)(A;;GA;;;{cur_sid})")
    };
    let (relay_sd, _relay_sd_mem) = sddl_to_security_descriptor(&relay_sddl)?;
    let relay_sa = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: relay_sd.0,
        bInheritHandle: false.into(),
    };
    // SAFETY: one local byte stream with explicit SY+user_sid DACL, owned here until inherited.
    let write = unsafe {
        let pipe = CreateNamedPipeW(
            &HSTRING::from(pipe_name(channel)),
            PIPE_ACCESS_OUTBOUND | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_REJECT_REMOTE_CLIENTS,
            1,
            65536,
            0,
            0,
            Some(&relay_sa),
        );
        if pipe.is_invalid() {
            return Err(windows::core::Error::from_win32().into());
        }
        let write = File::from_raw_handle(pipe.0);
        if let Err(error) = ConnectNamedPipe(pipe, None) {
            if error.code() != ERROR_PIPE_CONNECTED.to_hresult() {
                return Err(error.into());
            }
        }
        let mut client = 0;
        GetNamedPipeClientProcessId(pipe, &mut client)?;
        ensure!(client == parent, "unexpected command output reader");
        write
    };
    let input = File::options().read(true).write(true).open("NUL")?;
    let child = spawn(
        path,
        &args,
        Startup::Redirected(inherit(&input)?, inherit(&write)?, stream),
        &[],
        false,
    )?;
    drop(input);
    drop(write);
    // SAFETY: this helper has one child and exits with its status.
    unsafe {
        let process = HANDLE(child.as_raw_handle());
        ensure!(
            WaitForSingleObject(process, INFINITE) == WAIT_OBJECT_0,
            "command wait failed"
        );
        let mut code = 0;
        GetExitCodeProcess(process, &mut code)?;
        ensure!(code == 0, "session command exited with status {code}");
    }
    Ok(())
}

pub struct HiddenChild {
    process: OwnedHandle,
    _job: OwnedHandle,
}
impl HiddenChild {
    pub async fn start(
        path: &Path,
        args: &[&str],
        stream: OutputStream,
        elevate: bool,
    ) -> Result<(Self, NamedPipeClient)> {
        let channel = Uuid::new_v4();
        // N1-09: Spawn CREATE_SUSPENDED -> AssignProcessToJobObject -> ResumeThread
        // so the relay child can never spawn untracked grandchildren before Job binding!
        let child = unsafe {
            let job = OwnedHandle::from_raw_handle(CreateJobObjectW(None, None)?.0);
            let handle = HANDLE(job.as_raw_handle());
            let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
            limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            SetInformationJobObject(
                handle,
                JobObjectExtendedLimitInformation,
                std::ptr::from_ref(&limits).cast(),
                size_of_val(&limits) as u32,
            )?;
            let (process, thread) =
                spawn_suspended(path, args, Startup::Relay(channel, stream), &[], elevate)?;
            if let Err(err) = AssignProcessToJobObject(handle, HANDLE(process.as_raw_handle())) {
                let _ = TerminateProcess(HANDLE(process.as_raw_handle()), 1);
                return Err(err.into());
            }
            if ResumeThread(HANDLE(thread.as_raw_handle())) == u32::MAX {
                let _ = TerminateProcess(HANDLE(process.as_raw_handle()), 1);
                return Err(windows::core::Error::from_win32().into());
            }
            drop(thread);
            Self { process, _job: job }
        };
        // SAFETY: the process handle stays owned until the pipe is connected.
        let pid = unsafe { GetProcessId(HANDLE(child.process.as_raw_handle())) };
        ensure!(pid != 0, "missing command process ID");
        let pipe = Self::connect_output(channel, pid).await?;
        Ok((child, pipe))
    }

    async fn connect_output(channel: Uuid, pid: u32) -> Result<NamedPipeClient> {
        let name = pipe_name(channel);
        let mut options = ClientOptions::new();
        options
            .write(false)
            .security_qos_flags(SECURITY_ANONYMOUS.0);
        let pipe = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                match options.open(&name) {
                    Ok(pipe) => return Ok(pipe),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                    Err(e) => return Err(e),
                }
            }
        })
        .await??;
        // SAFETY: the pipe is owned here. Reject a local pipe name collision.
        unsafe {
            let mut server = 0;
            GetNamedPipeServerProcessId(HANDLE(pipe.as_raw_handle()), &mut server)?;
            ensure!(server == pid, "unexpected command output writer");
        }
        Ok(pipe)
    }
    pub async fn success(&self) -> Result<bool> {
        loop {
            // SAFETY: borrow our own process handle without blocking Tokio.
            unsafe {
                let handle = HANDLE(self.process.as_raw_handle());
                match WaitForSingleObject(handle, 0) {
                    WAIT_OBJECT_0 => {
                        let mut code = 0;
                        GetExitCodeProcess(handle, &mut code)?;
                        return Ok(code == 0);
                    }
                    WAIT_TIMEOUT => {}
                    _ => return Err(windows::core::Error::from_win32().into()),
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}
impl Drop for HiddenChild {
    fn drop(&mut self) {
        // SAFETY: cancel only the short-lived child created for this command.
        unsafe {
            let handle = HANDLE(self.process.as_raw_handle());
            if WaitForSingleObject(handle, 0) == WAIT_TIMEOUT {
                let _ = TerminateProcess(handle, 1);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    #[test]
    fn elevate_console_token_handles_current_process_token_safely() -> Result<()> {
        // SAFETY: read-only token query on the current process token; never mutates state.
        unsafe {
            let mut raw = HANDLE::default();
            OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &mut raw)?;
            let current = Owned::new(raw);
            // Already-elevated or standard non-SYSTEM tokens either return None or a valid primary handle.
            if let Some(elevated) = elevate_console_token(*current) {
                assert!(!elevated.is_invalid());
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn session_handle_list_delivers_stdout_and_eof() -> Result<()> {
        // Use libtest's --list to exercise a real console child without launching
        // an installed user application or requiring a service account.
        let exe = std::env::current_exe()?;
        let channel = Uuid::new_v4();
        let pid = std::process::id();
        let run =
            move || session_command(channel, pid, false, &exe, &["list".into(), "--list".into()]);
        if service_session()? {
            assert!(run().is_err());
            return Ok(());
        }
        let relay = std::thread::spawn(run);
        let mut pipe = HiddenChild::connect_output(channel, pid).await?;
        let mut text = String::new();
        tokio::time::timeout(Duration::from_secs(5), pipe.read_to_string(&mut text)).await??;
        relay.join().unwrap()?;
        assert!(text.contains("session_handle_list_delivers_stdout_and_eof"));
        Ok(())
    }

    #[test]
    fn n1_02_ipc_file_dacl_is_protected_and_never_world_readable() -> Result<()> {
        let user_sid = "S-1-5-21-100-200-300-1001";
        let svc_sddl = build_ipc_file_sddl(true, Some(user_sid), None);
        assert_eq!(
            svc_sddl,
            format!("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;{user_sid})")
        );
        ensure_dacl_not_world_readable(&svc_sddl, Path::new("ipc.json"))?;

        // Service SIDs are never granted read ACEs as console user.
        assert_eq!(
            build_ipc_file_sddl(true, Some("S-1-5-18"), None),
            "D:P(A;;FA;;;SY)(A;;FA;;;BA)"
        );

        let tmp = tempfile::tempdir()?;
        let ipc_path = tmp.path().join("ipc.json");
        write_private_ipc_file(&ipc_path, br#"{"port":29877,"token":"abc"}"#)?;
        let actual_dacl = read_path_dacl_sddl(&ipc_path, false)?;
        ensure_dacl_not_world_readable(&actual_dacl, &ipc_path)?;
        Ok(())
    }
}
