//! Dual-path elevated escape hotkey watcher (`WH_KEYBOARD_LL` + Raw Input `WM_INPUT`)
//! that toggles the native MoonDrop stream window minimize/restore even when system keys
//! and relative FPS mouse input are captured.
use anyhow::Result;
use moondrop_core::config::EscapeHotkeyMode;
use std::time::{Duration, Instant};

const DOUBLE_TAP_WINDOW: Duration = Duration::from_millis(350);
const TRIGGER_COOLDOWN: Duration = Duration::from_millis(250);
const VK_CONTROL: u16 = 0x11;
const VK_MENU: u16 = 0x12;
const VK_LWIN: u16 = 0x5B;
const VK_RWIN: u16 = 0x5C;
const VK_LCONTROL: u16 = 0xA2;
const VK_RCONTROL: u16 = 0xA3;
const VK_LMENU: u16 = 0xA4;
const VK_RMENU: u16 = 0xA5;
const VK_OEM_3: u16 = 0xC0;

#[cfg(windows)]
const WATCH_LOG_MAX_BYTES: u64 = 64 * 1024;

#[cfg(windows)]
fn escape_log_path() -> std::path::PathBuf {
    let program_data = std::path::PathBuf::from(
        std::env::var_os("PROGRAMDATA").unwrap_or_else(|| r"C:\ProgramData".into()),
    )
    .join("MoonDrop");
    if std::fs::create_dir_all(&program_data).is_ok() {
        return program_data.join("escape-watch.log");
    }
    std::env::temp_dir().join("moondrop-escape-watch.log")
}

#[cfg(windows)]
fn append_watch_log(msg: &str) {
    use std::io::Write;
    let path = escape_log_path();
    let truncate = std::fs::metadata(&path)
        .map(|m| m.len() >= WATCH_LOG_MAX_BYTES)
        .unwrap_or(false);
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).write(true);
    if truncate {
        opts.truncate(true);
    } else {
        opts.append(true);
    }
    let Ok(mut file) = opts.open(&path).or_else(|_| {
        let fallback = std::env::temp_dir().join("moondrop-escape-watch.log");
        let fb_trunc = std::fs::metadata(&fallback)
            .map(|m| m.len() >= WATCH_LOG_MAX_BYTES)
            .unwrap_or(false);
        let mut fb = std::fs::OpenOptions::new();
        fb.create(true).write(true);
        if fb_trunc {
            fb.truncate(true);
        } else {
            fb.append(true);
        }
        fb.open(fallback)
    }) else {
        return;
    };
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let _ = writeln!(file, "[{ts}] {msg}");
}

/// Pure state machine fed with Win32 Raw Input `RAWKEYBOARD` or `WH_KEYBOARD_LL` events.
/// For `DoubleLeftCtrl` / `DoubleRightCtrl`, Ctrl side is distinguished by `is_e0` on `VK_CONTROL`
/// (or explicit `VK_LCONTROL` / `VK_RCONTROL`). Auto-repeat keydowns and interleaved keys never
/// false-trigger, and a 250ms trigger cooldown prevents rapid double-toggles.
#[derive(Debug, Clone)]
pub struct EscapeDetector {
    mode: EscapeHotkeyMode,
    right_ctrl_down: bool,
    left_ctrl_down: bool,
    left_alt_down: bool,
    right_alt_down: bool,
    win_down: bool,
    grave_down: bool,
    swallow_next_tap_up: bool,
    first_tap_down_at: Option<Instant>,
    first_tap_released: bool,
    last_triggered_at: Option<Instant>,
}

impl EscapeDetector {
    pub fn new(mode: EscapeHotkeyMode) -> Self {
        Self {
            mode,
            right_ctrl_down: false,
            left_ctrl_down: false,
            left_alt_down: false,
            right_alt_down: false,
            win_down: false,
            grave_down: false,
            swallow_next_tap_up: false,
            first_tap_down_at: None,
            first_tap_released: false,
            last_triggered_at: None,
        }
    }

    fn reset_double_tap(&mut self) {
        self.first_tap_down_at = None;
        self.first_tap_released = false;
    }

    fn mark_trigger(&mut self, now: Instant) -> bool {
        if self
            .last_triggered_at
            .is_some_and(|prev| now.duration_since(prev) < TRIGGER_COOLDOWN)
        {
            return false;
        }
        self.last_triggered_at = Some(now);
        true
    }

    pub fn on_raw_key(&mut self, vkey: u16, is_e0: bool, is_break: bool, now: Instant) -> bool {
        if self.mode == EscapeHotkeyMode::Disabled {
            return false;
        }
        let is_right_ctrl = vkey == VK_RCONTROL || (vkey == VK_CONTROL && is_e0);
        let is_left_ctrl = vkey == VK_LCONTROL || (vkey == VK_CONTROL && !is_e0);
        let is_right_alt = vkey == VK_RMENU || (vkey == VK_MENU && is_e0);
        let is_left_alt = vkey == VK_LMENU || (vkey == VK_MENU && !is_e0);
        let is_win = vkey == VK_LWIN || vkey == VK_RWIN;

        if is_left_ctrl {
            self.left_ctrl_down = !is_break;
        } else if is_right_ctrl {
            self.right_ctrl_down = !is_break;
        } else if is_left_alt {
            self.left_alt_down = !is_break;
        } else if is_right_alt {
            self.right_alt_down = !is_break;
        } else if is_win {
            self.win_down = !is_break;
        }

        match self.mode {
            EscapeHotkeyMode::Disabled => false,
            EscapeHotkeyMode::DoubleLeftCtrl | EscapeHotkeyMode::DoubleRightCtrl => {
                let is_target_ctrl = if self.mode == EscapeHotkeyMode::DoubleLeftCtrl {
                    is_left_ctrl
                } else {
                    is_right_ctrl
                };
                if is_target_ctrl {
                    if !is_break {
                        if self.swallow_next_tap_up
                            || (self.first_tap_down_at.is_some() && !self.first_tap_released)
                        {
                            // Auto-repeat while holding tap 1 or triggering tap 2.
                            return false;
                        }
                        if self.first_tap_released
                            && self
                                .first_tap_down_at
                                .is_some_and(|t| now.duration_since(t) <= DOUBLE_TAP_WINDOW)
                        {
                            self.reset_double_tap();
                            self.swallow_next_tap_up = true;
                            return self.mark_trigger(now);
                        }
                        self.first_tap_down_at = Some(now);
                        self.first_tap_released = false;
                        false
                    } else {
                        if self.swallow_next_tap_up {
                            self.swallow_next_tap_up = false;
                            return false;
                        }
                        if let Some(t) = self.first_tap_down_at {
                            if now.duration_since(t) <= DOUBLE_TAP_WINDOW {
                                self.first_tap_released = true;
                            } else {
                                self.reset_double_tap();
                            }
                        }
                        false
                    }
                } else if !is_break {
                    // Any other key pressed breaks the double-tap sequence so combos
                    // like Ctrl+C / Ctrl+V / RightCtrl+C never false-trigger.
                    self.reset_double_tap();
                    false
                } else {
                    false
                }
            }
            EscapeHotkeyMode::AltGrave => {
                if vkey != VK_OEM_3 {
                    return false;
                }
                if is_break {
                    self.grave_down = false;
                    return false;
                }
                if self.grave_down {
                    return false;
                }
                self.grave_down = true;
                if (self.left_alt_down || self.right_alt_down)
                    && !self.left_ctrl_down
                    && !self.right_ctrl_down
                    && !self.win_down
                {
                    self.mark_trigger(now)
                } else {
                    false
                }
            }
        }
    }
}

/// Parses a Win32 `GetRawInputData(..., RID_INPUT, ...)` buffer for keyboard events.
/// Note: keyboard `RAWINPUT` returned by Windows x64 is ONLY 40 bytes
/// (`size_of::<RAWINPUTHEADER>()` [24] + `size_of::<RAWKEYBOARD>()` [16]), smaller
/// than `size_of::<RAWINPUT>()` (48 bytes because the union includes `RAWMOUSE`).
#[cfg(windows)]
fn parse_raw_keyboard_bytes(bytes: &[u8]) -> Option<(u16, bool, bool)> {
    use windows::Win32::UI::{
        Input::{RAWINPUT, RAWINPUTHEADER, RAWKEYBOARD, RIM_TYPEKEYBOARD},
        WindowsAndMessaging::{RI_KEY_BREAK, RI_KEY_E0},
    };
    let kb_offset = std::mem::offset_of!(RAWINPUT, data);
    let min_len = (size_of::<RAWINPUTHEADER>() + size_of::<RAWKEYBOARD>())
        .max(kb_offset + size_of::<RAWKEYBOARD>());
    if bytes.len() < min_len {
        return None;
    }
    // SAFETY: `bytes` length was checked against both header and keyboard offsets.
    let header = unsafe { std::ptr::read_unaligned(bytes.as_ptr().cast::<RAWINPUTHEADER>()) };
    if header.dwType != RIM_TYPEKEYBOARD.0 {
        return None;
    }
    // SAFETY: `bytes` has at least `kb_offset + size_of::<RAWKEYBOARD>()` bytes.
    let kb =
        unsafe { std::ptr::read_unaligned(bytes.as_ptr().add(kb_offset).cast::<RAWKEYBOARD>()) };
    let is_e0 = (kb.Flags & RI_KEY_E0 as u16) != 0;
    let is_break = (kb.Flags & RI_KEY_BREAK as u16) != 0;
    Some((kb.VKey, is_e0, is_break))
}

#[cfg(windows)]
fn is_process_alive(pid: u32) -> bool {
    use windows::Win32::{
        Foundation::CloseHandle,
        System::Threading::{GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION},
    };
    const STILL_ACTIVE: u32 = 259;
    // SAFETY: handle is valid only if OpenProcess succeeds and is always closed.
    unsafe {
        let Ok(handle) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) else {
            return false;
        };
        let mut code = 0u32;
        let alive = GetExitCodeProcess(handle, &mut code).is_ok() && code == STILL_ACTIVE;
        let _ = CloseHandle(handle);
        alive
    }
}

#[cfg(windows)]
pub fn run_escape_watcher(target_pid: u32, mode: EscapeHotkeyMode) -> Result<()> {
    use anyhow::Context;
    use moondrop_core::protocol::StreamWindowAction;
    use std::cell::RefCell;
    use windows::{
        core::w,
        Win32::{
            Foundation::{HINSTANCE, HWND, LPARAM, LRESULT, WPARAM},
            System::LibraryLoader::GetModuleHandleW,
            UI::{
                Input::{
                    GetRawInputData, RegisterRawInputDevices, HRAWINPUT, RAWINPUTDEVICE,
                    RAWINPUTHEADER, RIDEV_INPUTSINK, RID_INPUT,
                },
                WindowsAndMessaging::{
                    CallNextHookEx, CreateWindowExW, DefWindowProcW, DestroyWindow,
                    DispatchMessageW, GetMessageW, KillTimer, PostQuitMessage, RegisterClassW,
                    SetTimer, SetWindowsHookExW, TranslateMessage, UnhookWindowsHookEx, HC_ACTION,
                    HHOOK, HWND_MESSAGE, KBDLLHOOKSTRUCT, LLKHF_EXTENDED, MSG, WH_KEYBOARD_LL,
                    WINDOW_EX_STYLE, WINDOW_STYLE, WM_DESTROY, WM_INPUT, WM_KEYUP, WM_SYSKEYUP,
                    WM_TIMER, WNDCLASSW,
                },
            },
        },
    };

    const PID_TIMER_ID: usize = 1;
    const REHOOK_TIMER_ID: usize = 2;

    if mode == EscapeHotkeyMode::Disabled || target_pid == 0 || !is_process_alive(target_pid) {
        return Ok(());
    }

    struct WatcherState {
        target_pid: u32,
        mode: EscapeHotkeyMode,
        ll_detector: EscapeDetector,
        raw_detector: EscapeDetector,
        last_global_trigger: Option<Instant>,
        hook: Option<HHOOK>,
        hinstance: HINSTANCE,
    }

    impl WatcherState {
        fn try_consume_trigger(&mut self, now: Instant) -> bool {
            if self
                .last_global_trigger
                .is_some_and(|prev| now.duration_since(prev) < TRIGGER_COOLDOWN)
            {
                return false;
            }
            self.last_global_trigger = Some(now);
            true
        }
    }

    thread_local! {
        static WATCHER: RefCell<Option<WatcherState>> = const { RefCell::new(None) };
    }

    unsafe extern "system" fn ll_keyboard_proc(
        code: i32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        if code == HC_ACTION as i32 && lparam.0 != 0 {
            let kb = &*(lparam.0 as *const KBDLLHOOKSTRUCT);
            let vkey = kb.vkCode as u16;
            let is_e0 = (kb.flags.0 & LLKHF_EXTENDED.0) != 0;
            let is_break = wparam.0 == WM_KEYUP as usize || wparam.0 == WM_SYSKEYUP as usize;
            let now = Instant::now();
            let outcome = WATCHER.with(|cell| {
                let mut guard = cell.borrow_mut();
                let st = guard.as_mut()?;
                let matched = st.ll_detector.on_raw_key(vkey, is_e0, is_break, now);
                if !matched {
                    return None;
                }
                let fire = st.try_consume_trigger(now);
                let swallow = st.mode == EscapeHotkeyMode::AltGrave;
                Some((fire, swallow, st.mode))
            });
            if let Some((fire, swallow, active_mode)) = outcome {
                if fire {
                    let resp = crate::window_ctrl::control_local_stream_window(
                        StreamWindowAction::ToggleMinimize,
                    );
                    append_watch_log(&format!(
                        "trigger path=ll_hook mode={} acted={} running={} minimized={}",
                        active_mode.cli_name(),
                        resp.acted,
                        resp.running,
                        resp.minimized
                    ));
                }
                if swallow {
                    return LRESULT(1);
                }
            }
        }
        CallNextHookEx(None, code, wparam, lparam)
    }

    unsafe extern "system" fn wndproc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        match msg {
            WM_INPUT => {
                let mut size = 0u32;
                let header_size = size_of::<RAWINPUTHEADER>() as u32;
                let hraw = HRAWINPUT(lparam.0 as *mut _);
                if GetRawInputData(hraw, RID_INPUT, None, &mut size, header_size) == 0 && size > 0 {
                    let mut buf = vec![0u8; size as usize];
                    let read = GetRawInputData(
                        hraw,
                        RID_INPUT,
                        Some(buf.as_mut_ptr().cast()),
                        &mut size,
                        header_size,
                    );
                    if read != u32::MAX {
                        if let Some((vkey, is_e0, is_break)) =
                            parse_raw_keyboard_bytes(&buf[..read as usize])
                        {
                            let now = Instant::now();
                            let fire = WATCHER.with(|cell| {
                                let mut guard = cell.borrow_mut();
                                let st = guard.as_mut()?;
                                if !st.raw_detector.on_raw_key(vkey, is_e0, is_break, now) {
                                    return None;
                                }
                                st.try_consume_trigger(now).then_some(st.mode)
                            });
                            if let Some(active_mode) = fire {
                                let resp = crate::window_ctrl::control_local_stream_window(
                                    StreamWindowAction::ToggleMinimize,
                                );
                                append_watch_log(&format!(
                                    "trigger path=raw_input mode={} acted={} running={} minimized={}",
                                    active_mode.cli_name(),
                                    resp.acted,
                                    resp.running,
                                    resp.minimized
                                ));
                            }
                        }
                    }
                }
                DefWindowProcW(hwnd, msg, wparam, lparam)
            }
            WM_TIMER => {
                if wparam.0 == REHOOK_TIMER_ID {
                    let _ = KillTimer(Some(hwnd), REHOOK_TIMER_ID);
                    WATCHER.with(|cell| {
                        let mut guard = cell.borrow_mut();
                        if let Some(st) = guard.as_mut() {
                            if let Some(old) = st.hook.take() {
                                let _ = UnhookWindowsHookEx(old);
                            }
                            match SetWindowsHookExW(
                                WH_KEYBOARD_LL,
                                Some(ll_keyboard_proc),
                                Some(st.hinstance),
                                0,
                            ) {
                                Ok(new_hook) => {
                                    st.hook = Some(new_hook);
                                    append_watch_log("rehook ok");
                                }
                                Err(e) => append_watch_log(&format!("rehook err={e:?}")),
                            }
                        }
                    });
                    return LRESULT(0);
                }
                let dead_pid = WATCHER.with(|cell| {
                    cell.borrow()
                        .as_ref()
                        .and_then(|st| (!is_process_alive(st.target_pid)).then_some(st.target_pid))
                });
                if let Some(pid) = dead_pid {
                    append_watch_log(&format!("exit pid={pid} alive=false"));
                    let _ = DestroyWindow(hwnd);
                }
                LRESULT(0)
            }
            WM_DESTROY => {
                let _ = KillTimer(Some(hwnd), PID_TIMER_ID);
                let _ = KillTimer(Some(hwnd), REHOOK_TIMER_ID);
                WATCHER.with(|cell| {
                    if let Some(st) = cell.borrow_mut().as_mut() {
                        if let Some(hook) = st.hook.take() {
                            let _ = UnhookWindowsHookEx(hook);
                        }
                    }
                });
                PostQuitMessage(0);
                LRESULT(0)
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }

    append_watch_log(&format!("start pid={target_pid} mode={}", mode.cli_name()));

    // SAFETY: creates a message-only window and hooks bound to this thread's message loop.
    let result = unsafe {
        let hinstance: HINSTANCE = GetModuleHandleW(None)
            .context("GetModuleHandleW failed")?
            .into();
        let initial_hook =
            match SetWindowsHookExW(WH_KEYBOARD_LL, Some(ll_keyboard_proc), Some(hinstance), 0) {
                Ok(hook) => {
                    append_watch_log("ll_hook ok");
                    Some(hook)
                }
                Err(e) => {
                    append_watch_log(&format!("ll_hook err={e:?}"));
                    None
                }
            };
        WATCHER.with(|cell| {
            *cell.borrow_mut() = Some(WatcherState {
                target_pid,
                mode,
                ll_detector: EscapeDetector::new(mode),
                raw_detector: EscapeDetector::new(mode),
                last_global_trigger: None,
                hook: initial_hook,
                hinstance,
            });
        });

        let class_name = w!("MoonDropEscapeWatchClass");
        let wc = WNDCLASSW {
            lpfnWndProc: Some(wndproc),
            hInstance: hinstance,
            lpszClassName: class_name,
            ..Default::default()
        };
        let _ = RegisterClassW(&wc);
        let hwnd = CreateWindowExW(
            WINDOW_EX_STYLE(0),
            class_name,
            w!("MoonDropEscapeWatch"),
            WINDOW_STYLE(0),
            0,
            0,
            0,
            0,
            Some(HWND_MESSAGE),
            None,
            Some(hinstance),
            None,
        )
        .context("CreateWindowExW(HWND_MESSAGE) failed")?;
        let rid = [RAWINPUTDEVICE {
            usUsagePage: 0x01,
            usUsage: 0x06,
            dwFlags: RIDEV_INPUTSINK,
            hwndTarget: hwnd,
        }];
        let raw_res = RegisterRawInputDevices(&rid, size_of::<RAWINPUTDEVICE>() as u32);
        match &raw_res {
            Ok(()) => append_watch_log("raw_input ok"),
            Err(e) => append_watch_log(&format!("raw_input err={e:?}")),
        }
        if initial_hook.is_none() {
            raw_res.context("both WH_KEYBOARD_LL and RegisterRawInputDevices failed")?;
        }
        SetTimer(Some(hwnd), PID_TIMER_ID, 500, None);
        // Re-install WH_KEYBOARD_LL once after stream window initialization settles.
        SetTimer(Some(hwnd), REHOOK_TIMER_ID, 1500, None);
        let mut msg = MSG::default();
        while GetMessageW(&mut msg, None, 0, 0).as_bool() {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        Ok(())
    };
    WATCHER.with(|cell| {
        if let Some(mut st) = cell.borrow_mut().take() {
            if let Some(hook) = st.hook.take() {
                // SAFETY: unhook our own thread hook if WM_DESTROY did not run.
                unsafe {
                    let _ = UnhookWindowsHookEx(hook);
                }
            }
        }
    });
    result
}

#[cfg(not(windows))]
pub fn run_escape_watcher(_target_pid: u32, _mode: EscapeHotkeyMode) -> Result<()> {
    anyhow::bail!("escape hotkey watcher requires Windows")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn raw_keyboard_parser_accepts_40_byte_x64_buffer() {
        use windows::Win32::UI::{
            Input::{RAWINPUT, RAWINPUTHEADER, RAWKEYBOARD, RIM_TYPEKEYBOARD},
            WindowsAndMessaging::{RI_KEY_BREAK, RI_KEY_E0},
        };
        assert_eq!(size_of::<RAWINPUTHEADER>() + size_of::<RAWKEYBOARD>(), 40);
        assert!(size_of::<RAWINPUT>() >= 48);
        let mut buf = [0u8; 40];
        let header = RAWINPUTHEADER {
            dwType: RIM_TYPEKEYBOARD.0,
            dwSize: 40,
            ..Default::default()
        };
        let kb = RAWKEYBOARD {
            VKey: VK_CONTROL,
            Flags: (RI_KEY_E0 | RI_KEY_BREAK) as u16,
            ..Default::default()
        };
        unsafe {
            std::ptr::write_unaligned(buf.as_mut_ptr().cast::<RAWINPUTHEADER>(), header);
            std::ptr::write_unaligned(
                buf.as_mut_ptr()
                    .add(std::mem::offset_of!(RAWINPUT, data))
                    .cast::<RAWKEYBOARD>(),
                kb,
            );
        }
        assert_eq!(
            parse_raw_keyboard_bytes(&buf),
            Some((VK_CONTROL, true, true))
        );
        assert_eq!(parse_raw_keyboard_bytes(&buf[..39]), None);
    }

    #[test]
    fn double_right_ctrl_triggers_once_and_ignores_repeats_and_combos() {
        let mut d = EscapeDetector::new(EscapeHotkeyMode::DoubleRightCtrl);
        let t0 = Instant::now();
        // Tap 1 down + auto-repeat + release
        assert!(!d.on_raw_key(VK_CONTROL, true, false, t0));
        assert!(!d.on_raw_key(VK_CONTROL, true, false, t0 + Duration::from_millis(40)));
        assert!(!d.on_raw_key(VK_CONTROL, true, true, t0 + Duration::from_millis(90)));
        // Tap 2 down within 350ms -> triggers!
        assert!(d.on_raw_key(VK_CONTROL, true, false, t0 + Duration::from_millis(220)));
        // Holding tap 2 (auto-repeat) and releasing tap 2 must not re-fire.
        assert!(!d.on_raw_key(VK_CONTROL, true, false, t0 + Duration::from_millis(260)));
        assert!(!d.on_raw_key(VK_CONTROL, true, true, t0 + Duration::from_millis(300)));
        // Triple tap immediately starts a new first tap, does not double-fire.
        assert!(!d.on_raw_key(VK_CONTROL, true, false, t0 + Duration::from_millis(340)));

        // Slow double tap (> 350ms) must not trigger, and tap 2 becomes the new tap 1.
        let mut slow = EscapeDetector::new(EscapeHotkeyMode::DoubleRightCtrl);
        assert!(!slow.on_raw_key(VK_CONTROL, true, false, t0));
        assert!(!slow.on_raw_key(VK_CONTROL, true, true, t0 + Duration::from_millis(80)));
        assert!(!slow.on_raw_key(VK_CONTROL, true, false, t0 + Duration::from_millis(450)));
        assert!(!slow.on_raw_key(VK_CONTROL, true, true, t0 + Duration::from_millis(500)));
        assert!(slow.on_raw_key(VK_CONTROL, true, false, t0 + Duration::from_millis(620)));

        // Left Ctrl double-tap must never trigger DoubleRightCtrl.
        let mut left = EscapeDetector::new(EscapeHotkeyMode::DoubleRightCtrl);
        assert!(!left.on_raw_key(VK_CONTROL, false, false, t0));
        assert!(!left.on_raw_key(VK_CONTROL, false, true, t0 + Duration::from_millis(50)));
        assert!(!left.on_raw_key(VK_CONTROL, false, false, t0 + Duration::from_millis(120)));

        // Interleaved key (RightCtrl+C, then RightCtrl) must never trigger.
        let mut combo = EscapeDetector::new(EscapeHotkeyMode::DoubleRightCtrl);
        assert!(!combo.on_raw_key(VK_CONTROL, true, false, t0));
        assert!(!combo.on_raw_key(0x43, false, false, t0 + Duration::from_millis(30)));
        assert!(!combo.on_raw_key(0x43, false, true, t0 + Duration::from_millis(60)));
        assert!(!combo.on_raw_key(VK_CONTROL, true, true, t0 + Duration::from_millis(90)));
        assert!(!combo.on_raw_key(VK_CONTROL, true, false, t0 + Duration::from_millis(150)));
    }

    #[test]
    fn double_left_ctrl_triggers_only_on_pure_left_ctrl_double_tap() {
        let mut d = EscapeDetector::new(EscapeHotkeyMode::DoubleLeftCtrl);
        let t0 = Instant::now();
        assert!(!d.on_raw_key(VK_CONTROL, false, false, t0));
        assert!(!d.on_raw_key(VK_CONTROL, false, false, t0 + Duration::from_millis(40)));
        assert!(!d.on_raw_key(VK_CONTROL, false, true, t0 + Duration::from_millis(80)));
        assert!(d.on_raw_key(VK_CONTROL, false, false, t0 + Duration::from_millis(180)));
        assert!(!d.on_raw_key(VK_CONTROL, false, true, t0 + Duration::from_millis(220)));

        // Right Ctrl must not trigger DoubleLeftCtrl.
        assert!(!d.on_raw_key(VK_CONTROL, true, false, t0 + Duration::from_millis(500)));
        assert!(!d.on_raw_key(VK_CONTROL, true, true, t0 + Duration::from_millis(540)));
        assert!(!d.on_raw_key(VK_CONTROL, true, false, t0 + Duration::from_millis(600)));

        // Ctrl+C followed by LeftCtrl must not trigger.
        let mut copy = EscapeDetector::new(EscapeHotkeyMode::DoubleLeftCtrl);
        assert!(!copy.on_raw_key(VK_CONTROL, false, false, t0));
        assert!(!copy.on_raw_key(0x43, false, false, t0 + Duration::from_millis(30)));
        assert!(!copy.on_raw_key(0x43, false, true, t0 + Duration::from_millis(60)));
        assert!(!copy.on_raw_key(VK_CONTROL, false, true, t0 + Duration::from_millis(90)));
        assert!(!copy.on_raw_key(VK_CONTROL, false, false, t0 + Duration::from_millis(150)));
    }

    #[test]
    fn alt_grave_cooldown_and_disabled_modes() {
        let t0 = Instant::now();
        let mut d = EscapeDetector::new(EscapeHotkeyMode::AltGrave);
        // Bare grave without Alt -> false
        assert!(!d.on_raw_key(VK_OEM_3, false, false, t0));
        assert!(!d.on_raw_key(VK_OEM_3, false, true, t0 + Duration::from_millis(20)));
        // Alt + grave -> true once, ignores auto-repeat
        assert!(!d.on_raw_key(VK_MENU, false, false, t0 + Duration::from_millis(40)));
        assert!(d.on_raw_key(VK_OEM_3, false, false, t0 + Duration::from_millis(60)));
        assert!(!d.on_raw_key(VK_OEM_3, false, false, t0 + Duration::from_millis(100)));
        assert!(!d.on_raw_key(VK_OEM_3, false, true, t0 + Duration::from_millis(120)));
        // Re-pressing within 250ms cooldown must be suppressed.
        assert!(!d.on_raw_key(VK_OEM_3, false, false, t0 + Duration::from_millis(180)));
        assert!(!d.on_raw_key(VK_OEM_3, false, true, t0 + Duration::from_millis(220)));
        // After 250ms cooldown -> triggers again.
        assert!(d.on_raw_key(VK_OEM_3, false, false, t0 + Duration::from_millis(320)));
        assert!(!d.on_raw_key(VK_OEM_3, false, true, t0 + Duration::from_millis(340)));
        // Ctrl + Alt + grave -> false
        assert!(!d.on_raw_key(VK_CONTROL, false, false, t0 + Duration::from_millis(400)));
        assert!(!d.on_raw_key(VK_OEM_3, false, false, t0 + Duration::from_millis(420)));
        assert!(!d.on_raw_key(VK_OEM_3, false, true, t0 + Duration::from_millis(440)));
        assert!(!d.on_raw_key(VK_CONTROL, false, true, t0 + Duration::from_millis(460)));
        // Win + Alt + grave -> false
        assert!(!d.on_raw_key(VK_LWIN, true, false, t0 + Duration::from_millis(500)));
        assert!(!d.on_raw_key(VK_OEM_3, false, false, t0 + Duration::from_millis(520)));

        let mut off = EscapeDetector::new(EscapeHotkeyMode::Disabled);
        assert!(!off.on_raw_key(VK_CONTROL, true, false, t0));
        assert!(!off.on_raw_key(VK_CONTROL, true, true, t0 + Duration::from_millis(50)));
        assert!(!off.on_raw_key(VK_CONTROL, true, false, t0 + Duration::from_millis(100)));
        assert!(!off.on_raw_key(VK_MENU, false, false, t0 + Duration::from_millis(150)));
        assert!(!off.on_raw_key(VK_OEM_3, false, false, t0 + Duration::from_millis(170)));
    }
}
