//! Local native MoonDrop stream window control (invoked directly or via
//! elevated Session 1 helper when the daemon runs in Session 0).
use moondrop_core::{
    config::WindowSizePreset,
    protocol::{StreamWindowAction, StreamWindowResponse},
};

pub fn window_action_cli_name(action: StreamWindowAction) -> &'static str {
    match action {
        StreamWindowAction::Minimize => "minimize",
        StreamWindowAction::Restore => "restore",
        StreamWindowAction::ToggleMinimize => "toggle",
        StreamWindowAction::Close => "close",
        StreamWindowAction::Resize(WindowSizePreset::Auto) => "resize-auto",
        StreamWindowAction::Resize(WindowSizePreset::Hd720) => "resize-720",
        StreamWindowAction::Resize(WindowSizePreset::Hd900) => "resize-900",
        StreamWindowAction::Resize(WindowSizePreset::Fhd1080) => "resize-1080",
        StreamWindowAction::Resize(WindowSizePreset::WorkArea) => "resize-workarea",
    }
}

pub fn parse_window_action(arg: &str) -> Option<StreamWindowAction> {
    match arg.trim().to_ascii_lowercase().as_str() {
        "minimize" => Some(StreamWindowAction::Minimize),
        "restore" => Some(StreamWindowAction::Restore),
        "toggle" => Some(StreamWindowAction::ToggleMinimize),
        "close" => Some(StreamWindowAction::Close),
        "resize-auto" => Some(StreamWindowAction::Resize(WindowSizePreset::Auto)),
        "resize-720" => Some(StreamWindowAction::Resize(WindowSizePreset::Hd720)),
        "resize-900" => Some(StreamWindowAction::Resize(WindowSizePreset::Hd900)),
        "resize-1080" => Some(StreamWindowAction::Resize(WindowSizePreset::Fhd1080)),
        "resize-workarea" => Some(StreamWindowAction::Resize(WindowSizePreset::WorkArea)),
        _ => None,
    }
}

#[cfg(any(windows, test))]
fn is_stream_window_title(title: &str) -> bool {
    title == "MoonDrop · 串流" || title.starts_with("MoonDrop · 串流 · ")
}

/// Computes `(x, y, width, height)` centered inside `work = (left, top, right, bottom)`.
#[cfg(any(windows, test))]
fn compute_resize_rect(
    preset: WindowSizePreset,
    work: (i32, i32, i32, i32),
) -> Option<(i32, i32, i32, i32)> {
    let (left, top, right, bottom) = work;
    let avail_w = (right - left).max(1);
    let avail_h = (bottom - top).max(1);
    match preset {
        WindowSizePreset::Auto => None,
        WindowSizePreset::WorkArea => Some((left, top, avail_w, avail_h)),
        other => {
            let (dw, dh) = other.dimensions()?;
            let w = dw.min(avail_w);
            let h = dh.min(avail_h);
            let x = left + (avail_w - w) / 2;
            let y = top + (avail_h - h) / 2;
            Some((x, y, w, h))
        }
    }
}

#[cfg(windows)]
fn find_stream_hwnd() -> Option<windows::Win32::Foundation::HWND> {
    use windows::{
        core::BOOL,
        Win32::{
            Foundation::{HWND, LPARAM},
            UI::WindowsAndMessaging::{
                EnumWindows, GetClassNameW, GetWindowTextLengthW, GetWindowTextW, IsWindowVisible,
            },
        },
    };
    unsafe extern "system" fn enum_proc(hwnd: HWND, lparam: LPARAM) -> BOOL {
        if !IsWindowVisible(hwnd).as_bool() {
            return BOOL(1);
        }
        let mut class_buf = [0u16; 128];
        let class_len = GetClassNameW(hwnd, &mut class_buf);
        if class_len > 0 {
            let class_name = String::from_utf16_lossy(&class_buf[..class_len as usize]);
            if class_name == moondrop_player::STREAM_WINDOW_CLASS {
                let out = lparam.0 as *mut Option<HWND>;
                *out = Some(hwnd);
                return BOOL(0);
            }
        }
        let len = GetWindowTextLengthW(hwnd);
        if len <= 0 {
            return BOOL(1);
        }
        let mut buf = vec![0u16; len as usize + 1];
        let copied = GetWindowTextW(hwnd, &mut buf);
        if copied <= 0 {
            return BOOL(1);
        }
        let title = String::from_utf16_lossy(&buf[..copied as usize]);
        if is_stream_window_title(&title) {
            let out = lparam.0 as *mut Option<HWND>;
            *out = Some(hwnd);
            return BOOL(0);
        }
        BOOL(1)
    }
    let mut found: Option<HWND> = None;
    unsafe {
        let _ = EnumWindows(Some(enum_proc), LPARAM((&mut found as *mut _) as isize));
    }
    found
}

#[cfg(windows)]
pub fn control_local_stream_window(action: StreamWindowAction) -> StreamWindowResponse {
    use windows::Win32::{
        Foundation::{LPARAM, RECT, WPARAM},
        UI::WindowsAndMessaging::{
            BringWindowToTop, ClipCursor, GetForegroundWindow, GetShellWindow, IsIconic, IsWindow,
            PostMessageW, SetForegroundWindow, SetWindowPos, ShowWindow, SystemParametersInfoW,
            SPI_GETWORKAREA, SWP_NOZORDER, SWP_SHOWWINDOW, SW_MINIMIZE, SW_RESTORE,
            SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS, WM_CLOSE,
        },
    };
    let Some(hwnd) = find_stream_hwnd() else {
        return StreamWindowResponse {
            acted: false,
            running: false,
            minimized: false,
        };
    };
    unsafe {
        let minimize = || {
            let _ = ClipCursor(None);
            let _ = ShowWindow(hwnd, SW_MINIMIZE);
            if GetForegroundWindow() == hwnd {
                let shell = GetShellWindow();
                if !shell.is_invalid() {
                    let _ = SetForegroundWindow(shell);
                }
            }
        };
        let restore = || {
            let _ = ShowWindow(hwnd, SW_RESTORE);
            let _ = BringWindowToTop(hwnd);
            let _ = SetForegroundWindow(hwnd);
        };
        match action {
            StreamWindowAction::Minimize => minimize(),
            StreamWindowAction::Restore => restore(),
            StreamWindowAction::ToggleMinimize => {
                if IsIconic(hwnd).as_bool() {
                    restore();
                } else {
                    minimize();
                }
            }
            StreamWindowAction::Close => {
                let _ = ClipCursor(None);
                let _ = PostMessageW(Some(hwnd), WM_CLOSE, WPARAM(0), LPARAM(0));
            }
            StreamWindowAction::Resize(preset) => {
                if preset != WindowSizePreset::Auto {
                    restore();
                    let mut rc = RECT::default();
                    if SystemParametersInfoW(
                        SPI_GETWORKAREA,
                        0,
                        Some((&mut rc as *mut RECT).cast()),
                        SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS(0),
                    )
                    .is_ok()
                    {
                        if let Some((x, y, w, h)) =
                            compute_resize_rect(preset, (rc.left, rc.top, rc.right, rc.bottom))
                        {
                            let _ =
                                SetWindowPos(hwnd, None, x, y, w, h, SWP_NOZORDER | SWP_SHOWWINDOW);
                        }
                    }
                }
            }
        }
        StreamWindowResponse {
            acted: true,
            running: IsWindow(Some(hwnd)).as_bool(),
            minimized: IsIconic(hwnd).as_bool(),
        }
    }
}

#[cfg(not(windows))]
pub fn control_local_stream_window(_action: StreamWindowAction) -> StreamWindowResponse {
    StreamWindowResponse::default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn window_action_cli_roundtrips_all_variants() {
        for action in [
            StreamWindowAction::Minimize,
            StreamWindowAction::Restore,
            StreamWindowAction::ToggleMinimize,
            StreamWindowAction::Close,
            StreamWindowAction::Resize(WindowSizePreset::Auto),
            StreamWindowAction::Resize(WindowSizePreset::Hd720),
            StreamWindowAction::Resize(WindowSizePreset::Hd900),
            StreamWindowAction::Resize(WindowSizePreset::Fhd1080),
            StreamWindowAction::Resize(WindowSizePreset::WorkArea),
        ] {
            assert_eq!(
                parse_window_action(window_action_cli_name(action)),
                Some(action)
            );
        }
        assert_eq!(parse_window_action("bogus"), None);
    }

    #[test]
    fn stream_window_title_matching_and_resize_rect_math() {
        assert!(is_stream_window_title("MoonDrop · 串流"));
        assert!(is_stream_window_title("MoonDrop · 串流 · 卧室主机"));
        assert!(!is_stream_window_title("MoonDrop 设置"));
        assert!(!is_stream_window_title("Notepad"));

        let work = (0, 0, 1920, 1040);
        assert_eq!(compute_resize_rect(WindowSizePreset::Auto, work), None);
        assert_eq!(
            compute_resize_rect(WindowSizePreset::WorkArea, work),
            Some((0, 0, 1920, 1040))
        );
        assert_eq!(
            compute_resize_rect(WindowSizePreset::Hd720, work),
            Some((320, 160, 1280, 720))
        );
        assert_eq!(
            compute_resize_rect(WindowSizePreset::Fhd1080, work),
            Some((0, 0, 1920, 1040))
        );
    }
}
