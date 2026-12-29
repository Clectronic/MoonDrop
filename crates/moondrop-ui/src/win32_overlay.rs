use anyhow::{bail, ensure, Result};
use moondrop_core::config::HotkeyConfig;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum StreamWindowState {
    Absent,
    Minimized,
    Visible(egui::Rect),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceInstallState {
    Running,
    Stopped,
    NotInstalled,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HotkeyAction {
    ToggleDropzone,
    OpenTransfers,
    ToggleRateLimit,
    CancelAllTransfers,
    OpenTerminal,
    SendRemoteCtrlAltDel,
}
impl HotkeyAction {
    pub const ALL: [Self; 5] = [
        Self::ToggleDropzone,
        Self::OpenTransfers,
        Self::ToggleRateLimit,
        Self::CancelAllTransfers,
        Self::OpenTerminal,
    ];
    pub fn binding(self, cfg: &mut HotkeyConfig) -> Option<&mut Option<String>> {
        match self {
            Self::ToggleDropzone => Some(&mut cfg.toggle_dropzone),
            Self::OpenTransfers => Some(&mut cfg.open_transfers),
            Self::ToggleRateLimit => Some(&mut cfg.toggle_rate_limit),
            Self::CancelAllTransfers => Some(&mut cfg.cancel_all_transfers),
            Self::OpenTerminal => Some(&mut cfg.open_terminal),
            Self::SendRemoteCtrlAltDel => None,
        }
    }
}
pub struct HotkeyParser;
impl HotkeyParser {
    pub fn parse(text: &str) -> Result<(u32, u32)> {
        let mut parts = text.split('+').map(str::trim);
        let key = parts.next_back().unwrap_or_default().to_ascii_uppercase();
        let mut mods = 0;
        for modifier in parts {
            let bit = match modifier.to_ascii_lowercase().as_str() {
                "ctrl" => 2,
                "alt" => 1,
                "shift" => 4,
                "win" => 8,
                _ => bail!("无效修饰键"),
            };
            ensure!(mods & bit == 0, "重复修饰键");
            mods |= bit;
        }
        ensure!(mods != 0, "请同时按下 Ctrl、Alt 或 Shift 等修饰键");
        let vk = match key.as_str() {
            "\\" | "BACKSLASH" => 0xdc,
            "/" => 0xbf,
            "." => 0xbe,
            "," => 0xbc,
            "-" => 0xbd,
            "=" => 0xbb,
            "[" => 0xdb,
            "]" => 0xdd,
            ";" => 0xba,
            "'" => 0xde,
            "SPACE" => 0x20,
            "ENTER" => 13,
            "TAB" => 9,
            "HOME" => 36,
            "END" => 35,
            "DELETE" => 46,
            "LEFT" | "ARROWLEFT" => 37,
            "UP" | "ARROWUP" => 38,
            "RIGHT" | "ARROWRIGHT" => 39,
            "DOWN" | "ARROWDOWN" => 40,
            s if s.len() == 1 && s.as_bytes()[0].is_ascii_alphanumeric() => s.as_bytes()[0] as u32,
            s if s.starts_with('F') => {
                let n = s[1..].parse::<u32>()?;
                ensure!((1..=24).contains(&n) && s == format!("F{n}"), "无效功能键");
                0x6f + n
            }
            _ => bail!("不支持此按键"),
        };
        Ok((mods, vk))
    }
    pub fn format(key: egui::Key, m: egui::Modifiers) -> Result<String> {
        let mut keys = Vec::new();
        if m.ctrl {
            keys.push("Ctrl")
        }
        if m.alt {
            keys.push("Alt")
        }
        if m.shift {
            keys.push("Shift")
        }
        keys.push(match key {
            egui::Key::Backslash => "\\",
            egui::Key::Slash => "/",
            egui::Key::Minus => "-",
            egui::Key::Equals => "=",
            egui::Key::Comma => ",",
            egui::Key::Period => ".",
            egui::Key::OpenBracket => "[",
            egui::Key::CloseBracket => "]",
            egui::Key::Semicolon => ";",
            egui::Key::Quote => "'",
            _ => key.name(),
        });
        let binding = keys.join("+");
        Self::parse(&binding)?;
        Ok(binding)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use egui::{Key, Modifiers as M};
    #[test]
    fn round_trip() {
        for (key, m, name, vk, bits) in [
            (Key::G, M::CTRL | M::ALT, "Ctrl+Alt+G", 71, 3),
            (Key::V, M::ALT | M::SHIFT, "Alt+Shift+V", 86, 5),
            (Key::Backslash, M::CTRL, "Ctrl+\\", 220, 2),
            (Key::F11, M::SHIFT, "Shift+F11", 122, 4),
        ] {
            assert_eq!(HotkeyParser::format(key, m).unwrap(), name);
            assert_eq!(HotkeyParser::parse(name).unwrap(), (bits, vk));
        }
    }
    #[test]
    fn rejects_invalid() {
        for s in [
            "",
            "Ctrl",
            "G",
            "Ctrl++A",
            "Ctrl+Ctrl+A",
            "Alt+Shift",
            "Ctrl+F25",
            "Shift+A+B",
            "Meta+V",
            "Alt+未知",
        ] {
            assert!(HotkeyParser::parse(s).is_err(), "{s}")
        }
    }
}

#[cfg(windows)]
pub use native::*;
#[cfg(windows)]
mod native {
    use super::*;
    use anyhow::Context;
    use moondrop_core::config::{StreamDisplayMode, WindowSizePreset};
    use std::{
        collections::HashSet,
        sync::{mpsc, LazyLock, Mutex, OnceLock},
        thread,
    };
    use windows::{
        core::{s, w, HSTRING, PCWSTR},
        Win32::{
            Foundation::*,
            Graphics::Dwm::*,
            System::{
                DataExchange::*,
                LibraryLoader::{GetProcAddress, LoadLibraryW},
                Memory::*,
                Ole::CF_UNICODETEXT,
                Registry::*,
                Services::*,
                Threading::CreateMutexW,
            },
            UI::{
                Input::KeyboardAndMouse::*,
                Shell::{DefSubclassProc, RemoveWindowSubclass, SetWindowSubclass, ShellExecuteW},
                WindowsAndMessaging::*,
            },
        },
    };

    pub struct Instance(HANDLE);
    impl Drop for Instance {
        fn drop(&mut self) {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
    pub fn single_instance() -> Result<Option<Instance>> {
        unsafe {
            let mutex = Instance(CreateMutexW(
                None,
                false,
                w!("Local\\MoonDropUI_SingleInstance"),
            )?);
            if GetLastError() == ERROR_ALREADY_EXISTS {
                if let Ok(hwnd) = FindWindowW(PCWSTR::null(), w!("MoonDrop")) {
                    let _ = ShowWindow(hwnd, SW_RESTORE);
                    let _ = SetForegroundWindow(hwnd);
                }
                return Ok(None);
            }
            Ok(Some(mutex))
        }
    }
    pub fn window(title: &str) -> Option<HWND> {
        let title = HSTRING::from(title);
        let mut after = None;
        unsafe {
            while let Ok(hwnd) = FindWindowExW(None, after, PCWSTR::null(), &title) {
                let mut pid = 0;
                GetWindowThreadProcessId(hwnd, Some(&mut pid));
                if pid == std::process::id() {
                    return Some(hwnd);
                }
                after = Some(hwnd);
            }
        }
        None
    }
    pub fn find_stream_window() -> Option<HWND> {
        unsafe extern "system" fn visit(hwnd: HWND, param: LPARAM) -> windows::core::BOOL {
            if !IsWindowVisible(hwnd).as_bool() {
                return true.into();
            }
            let mut class_buf = [0u16; 128];
            let class_len = GetClassNameW(hwnd, &mut class_buf);
            if class_len > 0 {
                let class_name = String::from_utf16_lossy(&class_buf[..class_len as usize]);
                if class_name == moondrop_player::STREAM_WINDOW_CLASS {
                    *(param.0 as *mut Option<HWND>) = Some(hwnd);
                    return false.into();
                }
            }
            let len = GetWindowTextLengthW(hwnd);
            if len > 0 {
                let mut buf = vec![0; len as usize + 1];
                let n = GetWindowTextW(hwnd, &mut buf);
                let title = String::from_utf16_lossy(&buf[..n as usize]);
                if title == "MoonDrop · 串流" || title.starts_with("MoonDrop · 串流 · ") {
                    *(param.0 as *mut Option<HWND>) = Some(hwnd);
                    return false.into();
                }
            }
            true.into()
        }
        let mut found = None;
        unsafe {
            let _ = EnumWindows(Some(visit), LPARAM(std::ptr::from_mut(&mut found) as isize));
        }
        found
    }
    pub fn stream_window_state(scale: f32) -> StreamWindowState {
        let Some(hwnd) = find_stream_window() else {
            return StreamWindowState::Absent;
        };
        unsafe {
            if IsIconic(hwnd).as_bool() {
                return StreamWindowState::Minimized;
            }
            let mut r = RECT::default();
            if GetWindowRect(hwnd, &mut r).is_err() {
                return StreamWindowState::Absent;
            }
            let s = scale.max(0.5);
            StreamWindowState::Visible(egui::Rect::from_min_max(
                egui::pos2(r.left as f32 / s, r.top as f32 / s),
                egui::pos2(r.right as f32 / s, r.bottom as f32 / s),
            ))
        }
    }
    pub fn restore_stream_window() -> bool {
        let Some(hwnd) = find_stream_window() else {
            return false;
        };
        unsafe {
            let _ = ShowWindow(hwnd, SW_RESTORE);
            let _ = SetForegroundWindow(hwnd);
        }
        true
    }
    pub fn minimize_stream_window() -> bool {
        let Some(hwnd) = find_stream_window() else {
            return false;
        };
        unsafe {
            let _ = ShowWindow(hwnd, SW_MINIMIZE);
        }
        true
    }
    pub fn hide_overlay_window(title: &str) {
        if let Some(hwnd) = window(title) {
            unsafe {
                if IsWindowVisible(hwnd).as_bool() {
                    let _ = ShowWindow(hwnd, SW_HIDE);
                }
            }
        }
    }
    pub fn is_stream_window_open() -> bool {
        find_stream_window().is_some()
    }
    pub fn close_stream_window() -> bool {
        let Some(hwnd) = find_stream_window() else {
            return false;
        };
        // Detach our OpenGL WS_EX_TOPMOST overlay before DXGI swapchain teardown
        // to avoid DWM/MPO watchdogs on discrete GPUs.
        hide_overlay_window("MoonDrop · 投放条");
        unsafe { PostMessageW(Some(hwnd), WM_CLOSE, WPARAM(0), LPARAM(0)).is_ok() }
    }
    pub fn resize_stream_window(preset: WindowSizePreset, display_mode: StreamDisplayMode) -> bool {
        if display_mode != StreamDisplayMode::Windowed {
            return true;
        }
        let Some(hwnd) = find_stream_window() else {
            return false;
        };
        if preset == WindowSizePreset::Auto {
            return true;
        }
        let mut r = RECT::default();
        unsafe {
            let _ = ShowWindow(hwnd, SW_RESTORE);
            if SystemParametersInfoW(
                SPI_GETWORKAREA,
                0,
                Some(std::ptr::from_mut(&mut r).cast()),
                Default::default(),
            )
            .is_err()
            {
                r.right = GetSystemMetrics(SM_CXSCREEN);
                r.bottom = GetSystemMetrics(SM_CYSCREEN);
            }
            let work_w = (r.right - r.left).max(640);
            let work_h = (r.bottom - r.top).max(480);
            let (w, h) = match preset.dimensions() {
                Some((pw, ph)) => (pw.min(work_w), ph.min(work_h)),
                None => ((work_w - 16).max(640), (work_h - 16).max(480)),
            };
            let x = r.left + (work_w - w) / 2;
            let y = r.top + (work_h - h) / 2;
            SetWindowPos(hwnd, None, x, y, w, h, SWP_NOZORDER | SWP_NOACTIVATE).is_ok()
        }
    }
    pub fn cursor_pos_logical(scale: f32) -> Option<egui::Pos2> {
        let mut pt = POINT::default();
        unsafe { GetCursorPos(&mut pt).ok()? };
        let s = scale.max(0.5);
        Some(egui::pos2(pt.x as f32 / s, pt.y as f32 / s))
    }
    pub fn connected_gamepad_count() -> u8 {
        type XInputGetStateFn = unsafe extern "system" fn(u32, *mut [u8; 16]) -> u32;
        static FN: OnceLock<Option<XInputGetStateFn>> = OnceLock::new();
        let get_state = *FN.get_or_init(|| unsafe {
            let module = LoadLibraryW(w!("xinput1_4.dll"))
                .or_else(|_| LoadLibraryW(w!("xinput9_1_0.dll")))
                .ok()?;
            let proc = GetProcAddress(module, s!("XInputGetState"))?;
            Some(std::mem::transmute::<
                unsafe extern "system" fn() -> isize,
                XInputGetStateFn,
            >(proc))
        });
        let Some(get_state) = get_state else {
            return 0;
        };
        let mut count = 0u8;
        for index in 0..4u32 {
            let mut state = [0u8; 16];
            // SAFETY: XInputGetState expects a 16-byte XINPUT_STATE struct and returns 0 on success.
            if unsafe { get_state(index, &mut state) } == 0 {
                count += 1;
            }
        }
        count
    }
    static STYLED_HWNDS: LazyLock<Mutex<HashSet<isize>>> = LazyLock::new(Default::default);
    static CONFIGURED_OVERLAY_HWNDS: LazyLock<Mutex<HashSet<isize>>> =
        LazyLock::new(Default::default);

    pub fn apply_dwm_rounded_corners(hwnd: HWND) {
        let key = hwnd.0 as isize;
        let mut guard = STYLED_HWNDS.lock().unwrap_or_else(|e| e.into_inner());
        guard.retain(|&h| unsafe { IsWindow(Some(HWND(h as *mut _))).as_bool() });
        if !guard.insert(key) {
            return;
        }
        drop(guard);
        unsafe {
            let pref = DWMWCP_ROUND;
            let _ = DwmSetWindowAttribute(
                hwnd,
                DWMWA_WINDOW_CORNER_PREFERENCE,
                std::ptr::from_ref(&pref).cast(),
                size_of_val(&pref) as u32,
            );
        }
    }
    // Hover-to-activate accessibility settings can send WM_MOUSEACTIVATE even
    // to a WS_EX_NOACTIVATE window. Keep clicks, but never take activation.
    unsafe extern "system" fn overlay_proc(
        hwnd: HWND,
        msg: u32,
        w: WPARAM,
        l: LPARAM,
        id: usize,
        _: usize,
    ) -> LRESULT {
        if msg == WM_MOUSEACTIVATE {
            return LRESULT(MA_NOACTIVATE as isize);
        }
        if msg == WM_NCDESTROY {
            let _ = RemoveWindowSubclass(hwnd, Some(overlay_proc), id);
        }
        DefSubclassProc(hwnd, msg, w, l)
    }
    fn configure_overlay(hwnd: HWND) -> bool {
        unsafe {
            let style = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
            let flags = (WS_EX_NOACTIVATE | WS_EX_TOOLWINDOW | WS_EX_TOPMOST).0 as isize;
            if style & flags != flags {
                let _ = SetWindowSubclass(hwnd, Some(overlay_proc), 1, 0);
                SetWindowLongPtrW(
                    hwnd,
                    GWL_EXSTYLE,
                    (style & !(WS_EX_APPWINDOW.0 as isize)) | flags,
                );
                let _ = SetWindowPos(
                    hwnd,
                    Some(HWND_TOPMOST),
                    0,
                    0,
                    0,
                    0,
                    SWP_NOACTIVATE | SWP_NOMOVE | SWP_NOSIZE | SWP_FRAMECHANGED,
                );
            }
            GetWindowLongPtrW(hwnd, GWL_EXSTYLE) & flags == flags
        }
    }
    pub fn apply_no_activate_overlay(hwnd: HWND) {
        let key = hwnd.0 as isize;
        let mut guard = CONFIGURED_OVERLAY_HWNDS
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.retain(|&h| unsafe { IsWindow(Some(HWND(h as *mut _))).as_bool() });
        let first_time = guard.insert(key);
        drop(guard);
        unsafe {
            let ok = if first_time {
                configure_overlay(hwnd)
            } else {
                true
            };
            if ok && !IsWindowVisible(hwnd).as_bool() {
                let _ = ShowWindow(hwnd, SW_SHOWNOACTIVATE);
            }
        }
    }
    pub fn work_area(scale: f32) -> egui::Rect {
        let mut r = RECT::default();
        unsafe {
            if SystemParametersInfoW(
                SPI_GETWORKAREA,
                0,
                Some(std::ptr::from_mut(&mut r).cast()),
                Default::default(),
            )
            .is_err()
            {
                r.right = GetSystemMetrics(SM_CXSCREEN);
                r.bottom = GetSystemMetrics(SM_CYSCREEN);
            }
        }
        egui::Rect::from_min_max(
            egui::pos2(r.left as f32 / scale, r.top as f32 / scale),
            egui::pos2(r.right as f32 / scale, r.bottom as f32 / scale),
        )
    }

    pub fn set_clipboard_text(text: &str) -> Result<()> {
        let owner = window("MoonDrop").context("主窗口不可用")?;
        let wide: Vec<_> = text.encode_utf16().chain([0]).collect();
        unsafe {
            OpenClipboard(Some(owner))?;
            let copy = (|| -> Result<()> {
                let h = GlobalAlloc(GMEM_MOVEABLE, wide.len() * 2)?;
                let write = (|| -> Result<()> {
                    let p = GlobalLock(h).cast::<u16>();
                    ensure!(!p.is_null(), "无法写入剪贴板");
                    std::ptr::copy_nonoverlapping(wide.as_ptr(), p, wide.len());
                    let _ = GlobalUnlock(h);
                    EmptyClipboard()?;
                    SetClipboardData(CF_UNICODETEXT.0 as u32, Some(HANDLE(h.0)))?;
                    Ok(())
                })();
                // SetClipboardData transfers ownership only on success.
                if write.is_err() {
                    let _ = GlobalFree(Some(h));
                }
                write
            })();
            let _ = CloseClipboard();
            copy
        }
    }
    pub fn get_clipboard_text() -> Result<String> {
        const MAX_UTF16_UNITS: usize = 512 * 1024;
        let owner = window("MoonDrop");
        unsafe {
            OpenClipboard(owner).context("剪贴板正被其他程序占用")?;
            let read = (|| -> Result<String> {
                let handle = GetClipboardData(CF_UNICODETEXT.0 as u32)
                    .context("本机剪贴板当前没有文本内容")?;
                let hglobal = HGLOBAL(handle.0);
                let ptr = GlobalLock(hglobal).cast::<u16>();
                ensure!(!ptr.is_null(), "无法读取剪贴板内容");
                let mut len = 0usize;
                while len < MAX_UTF16_UNITS && *ptr.add(len) != 0 {
                    len += 1;
                }
                let slice = std::slice::from_raw_parts(ptr, len);
                let text = String::from_utf16_lossy(slice);
                let _ = GlobalUnlock(hglobal);
                Ok(text)
            })();
            let _ = CloseClipboard();
            read
        }
    }
    pub fn open_folder_in_explorer(path: &str) -> Result<()> {
        ensure!(std::path::Path::new(path).is_dir(), "目录不存在");
        std::process::Command::new("explorer.exe")
            .arg(path)
            .spawn()?;
        Ok(())
    }
    const RUN: PCWSTR = w!("Software\\Microsoft\\Windows\\CurrentVersion\\Run");
    const VALUE: PCWSTR = w!("MoonDropUI");
    pub fn autostart_ui_enabled() -> bool {
        unsafe {
            RegGetValueW(
                HKEY_CURRENT_USER,
                RUN,
                VALUE,
                RRF_RT_REG_SZ,
                None,
                None,
                None,
            )
            .is_ok()
        }
    }
    pub fn set_autostart_ui(enabled: bool) -> Result<()> {
        unsafe {
            if enabled {
                let path = format!("\"{}\"", std::env::current_exe()?.display());
                let data: Vec<u16> = path.encode_utf16().chain([0]).collect();
                RegSetKeyValueW(
                    HKEY_CURRENT_USER,
                    RUN,
                    VALUE,
                    REG_SZ.0,
                    Some(data.as_ptr().cast()),
                    (data.len() * 2) as u32,
                )
                .ok()?;
            } else {
                let result = RegDeleteKeyValueW(HKEY_CURRENT_USER, RUN, VALUE);
                if result != ERROR_FILE_NOT_FOUND {
                    result.ok()?
                }
            }
        }
        Ok(())
    }
    pub fn service_install_state() -> ServiceInstallState {
        unsafe {
            let Ok(manager) = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT)
            else {
                return ServiceInstallState::Unknown;
            };
            let mut saw_stopped = false;
            let mut saw_unknown = false;
            for name in [w!("MoonDropService"), w!("MoonDropDaemon")] {
                match OpenServiceW(manager, name, SERVICE_QUERY_STATUS) {
                    Ok(service) => {
                        let mut status = SERVICE_STATUS::default();
                        let result = QueryServiceStatus(service, &mut status);
                        let _ = CloseServiceHandle(service);
                        if result.is_err() {
                            saw_unknown = true;
                        } else if matches!(
                            status.dwCurrentState,
                            SERVICE_RUNNING | SERVICE_START_PENDING | SERVICE_CONTINUE_PENDING
                        ) {
                            let _ = CloseServiceHandle(manager);
                            return ServiceInstallState::Running;
                        } else {
                            saw_stopped = true;
                        }
                    }
                    Err(err) if err.code() == ERROR_SERVICE_DOES_NOT_EXIST.to_hresult() => {}
                    Err(_) => {
                        saw_unknown = true;
                    }
                }
            }
            let _ = CloseServiceHandle(manager);
            if saw_stopped {
                ServiceInstallState::Stopped
            } else if saw_unknown {
                ServiceInstallState::Unknown
            } else {
                ServiceInstallState::NotInstalled
            }
        }
    }

    pub fn daemon_service_installed() -> bool {
        match service_install_state() {
            ServiceInstallState::Running | ServiceInstallState::Stopped => true,
            ServiceInstallState::NotInstalled => false,
            ServiceInstallState::Unknown => std::env::var_os("PROGRAMDATA").is_some_and(|dir| {
                let base = std::path::PathBuf::from(dir).join("MoonDrop");
                base.join(".moondrop-data").is_file() || base.join("daemon.toml").is_file()
            }),
        }
    }

    pub fn start_daemon_service_elevated() -> Result<()> {
        // SAFETY: static UTF-16 literals passed to ShellExecuteW("runas") to trigger
        // a single UAC prompt that starts `MoonDropService` (or legacy `MoonDropDaemon`).
        let code = unsafe {
            let result = ShellExecuteW(
                window("MoonDrop"),
                w!("runas"),
                w!("cmd.exe"),
                w!("/c sc start MoonDropService & sc start MoonDropDaemon"),
                PCWSTR::null(),
                SW_HIDE,
            );
            result.0 as isize
        };
        if code > 32 {
            Ok(())
        } else if code == 5 || code == 1223 {
            bail!("已取消管理员授权，未能启动 MoonDrop 系统服务")
        } else {
            bail!("请求管理员启动 MoonDrop 系统服务失败（代码 {code}）")
        }
    }

    pub fn service_status() -> &'static str {
        match service_install_state() {
            ServiceInstallState::Running => "Windows 服务正在运行",
            ServiceInstallState::Stopped => "Windows 服务未运行",
            ServiceInstallState::NotInstalled | ServiceInstallState::Unknown => {
                "未安装服务或无查询权限"
            }
        }
    }

    const REMOTE_CAD_HOTKEY_ID: i32 = 100;

    pub struct GlobalHotkeyManager {
        hwnd: HWND,
        tx: mpsc::Sender<(HotkeyConfig, bool)>,
        pub events: mpsc::Receiver<Result<HotkeyAction, String>>,
        worker: Option<thread::JoinHandle<()>>,
    }
    impl GlobalHotkeyManager {
        pub fn start(ctx: egui::Context) -> Result<Self> {
            let (tx, configs) = mpsc::channel::<(HotkeyConfig, bool)>();
            let (out, events) = mpsc::channel();
            let (ready, started) = mpsc::channel();
            let worker = thread::Builder::new()
                .name("moondrop-hotkeys".into())
                .spawn(move || unsafe {
                    // A predefined class suffices: WM_HOTKEY is posted to this thread's queue.
                    let Ok(hwnd) = CreateWindowExW(
                        Default::default(),
                        w!("STATIC"),
                        w!("MoonDropKeys"),
                        Default::default(),
                        0,
                        0,
                        0,
                        0,
                        Some(HWND_MESSAGE),
                        None,
                        None,
                        None,
                    ) else {
                        return;
                    };
                    let _ = ready.send(hwnd.0 as usize);
                    let mut registered = Vec::new();
                    let notify = |event| {
                        let _ = out.send(event);
                        ctx.request_repaint_of(egui::ViewportId::ROOT);
                    };
                    let mut msg = MSG::default();
                    while GetMessageW(&mut msg, None, 0, 0).0 > 0 {
                        match msg.message {
                            WM_APP => {
                                let Ok((mut config, enable_remote_cad)) = configs.try_recv() else {
                                    continue;
                                };
                                for id in registered.drain(..) {
                                    let _ = UnregisterHotKey(Some(hwnd), id);
                                }
                                for (i, action) in HotkeyAction::ALL.into_iter().enumerate() {
                                    let Some(value) =
                                        action.binding(&mut config).and_then(|v| v.as_deref())
                                    else {
                                        continue;
                                    };
                                    let id = 1 + i as i32;
                                    if HotkeyParser::parse(value).is_ok_and(|(mods, vk)| {
                                        RegisterHotKey(
                                            Some(hwnd),
                                            id,
                                            HOT_KEY_MODIFIERS(mods) | MOD_NOREPEAT,
                                            vk,
                                        )
                                        .is_ok()
                                    }) {
                                        registered.push(id)
                                    } else {
                                        notify(Err(format!("快捷键 {value} 无效或已被占用")))
                                    }
                                }
                                if enable_remote_cad
                                    && RegisterHotKey(
                                        Some(hwnd),
                                        REMOTE_CAD_HOTKEY_ID,
                                        MOD_CONTROL | MOD_ALT | MOD_NOREPEAT,
                                        VK_END.0 as u32,
                                    )
                                    .is_ok()
                                {
                                    registered.push(REMOTE_CAD_HOTKEY_ID);
                                }
                            }
                            WM_HOTKEY => {
                                if msg.wParam.0 as i32 == REMOTE_CAD_HOTKEY_ID {
                                    notify(Ok(HotkeyAction::SendRemoteCtrlAltDel));
                                } else if let Some(action) =
                                    HotkeyAction::ALL.get(msg.wParam.0.wrapping_sub(1))
                                {
                                    notify(Ok(*action))
                                }
                            }
                            WM_CLOSE => break,
                            _ => {
                                DispatchMessageW(&msg);
                            }
                        }
                    }
                    for id in registered {
                        let _ = UnregisterHotKey(Some(hwnd), id);
                    }
                    let _ = DestroyWindow(hwnd);
                })?;
            let hwnd = HWND(started.recv()? as *mut _);
            Ok(Self {
                hwnd,
                tx,
                events,
                worker: Some(worker),
            })
        }
        pub fn register(&self, cfg: HotkeyConfig, enable_remote_cad: bool) {
            let _ = self.tx.send((cfg, enable_remote_cad));
            unsafe {
                let _ = PostMessageW(Some(self.hwnd), WM_APP, WPARAM(0), LPARAM(0));
            }
        }
    }
    impl Drop for GlobalHotkeyManager {
        fn drop(&mut self) {
            unsafe {
                let _ = PostMessageW(Some(self.hwnd), WM_CLOSE, WPARAM(0), LPARAM(0));
            }
            if let Some(worker) = self.worker.take() {
                let _ = worker.join();
            }
        }
    }

    #[test]
    fn overlay_rejects_activation_before_first_show() -> Result<()> {
        unsafe {
            let hwnd = CreateWindowExW(
                Default::default(),
                w!("STATIC"),
                w!("MoonDrop test overlay"),
                WS_POPUP,
                0,
                0,
                1,
                1,
                None,
                None,
                None,
                None,
            )?;
            apply_dwm_rounded_corners(hwnd);
            let configured = configure_overlay(hwnd);
            let response = SendMessageW(hwnd, WM_MOUSEACTIVATE, None, None);
            let hidden = !IsWindowVisible(hwnd).as_bool();
            DestroyWindow(hwnd)?;
            assert!(hidden && configured);
            assert_eq!(response, LRESULT(MA_NOACTIVATE as isize));
        }
        Ok(())
    }
    #[test]
    fn message_only_window_dispatches_actions() -> Result<()> {
        let manager = GlobalHotkeyManager::start(egui::Context::default())?;
        for (index, expected) in HotkeyAction::ALL.into_iter().enumerate() {
            unsafe {
                PostMessageW(Some(manager.hwnd), WM_HOTKEY, WPARAM(index + 1), LPARAM(0))?;
            }
            assert_eq!(
                manager
                    .events
                    .recv_timeout(std::time::Duration::from_secs(3))?,
                Ok(expected)
            );
        }
        Ok(())
    }
}
