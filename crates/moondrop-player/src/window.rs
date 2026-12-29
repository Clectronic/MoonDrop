//! Native Win32 stream window (`MoonDrop · 串流 · <设备别名>`), DPI-aware windowed presets,
//! real `WINDOWPLACEMENT` / DPI tracking across monitor switches (`P-M25`), borderless/exclusive
//! fullscreen sequencing, and RAII-safe Columbina icon hook (`P-L01`).

use crate::video::hdr::DisplayPresentMode;
use windows::Win32::{
    Foundation::{HWND, RECT},
    Graphics::Gdi::{
        BI_BITFIELDS, BITMAPV5HEADER, CreateDIBSection, DIB_RGB_COLORS, DeleteObject, GetDC, HDC,
        HGDIOBJ, ReleaseDC,
    },
    UI::{
        HiDpi::AdjustWindowRectExForDpi,
        WindowsAndMessaging::{
            CreateIconIndirect, GetClientRect, GetWindowPlacement, HICON, ICONINFO,
            WINDOW_EX_STYLE, WINDOW_STYLE, WINDOWPLACEMENT, WS_OVERLAPPEDWINDOW, WS_POPUP,
        },
    },
};

/// Native Win32 window class identifier (strictly MoonDrop branded).
pub const STREAM_WINDOW_CLASS: &str = "MoonDrop.StreamWindow.v3";

/// Formats the stream window title per Track P 2.6.
pub fn format_stream_window_title(device_alias: &str) -> String {
    let trimmed = device_alias.trim();
    if trimmed.is_empty() {
        "MoonDrop · 串流".to_owned()
    } else {
        format!("MoonDrop · 串流 · {trimmed}")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowSizePreset {
    P720,
    P900,
    P1080,
    WorkArea,
    Auto,
}

impl WindowSizePreset {
    pub const ALL: [Self; 5] = [
        Self::P720,
        Self::P900,
        Self::P1080,
        Self::WorkArea,
        Self::Auto,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            Self::P720 => "1280×720",
            Self::P900 => "1600×900",
            Self::P1080 => "1920×1080",
            Self::WorkArea => "工作区最大",
            Self::Auto => "自适应",
        }
    }

    pub const fn nominal_client_size(self) -> Option<(u32, u32)> {
        match self {
            Self::P720 => Some((1280, 720)),
            Self::P900 => Some((1600, 900)),
            Self::P1080 => Some((1920, 1080)),
            Self::WorkArea | Self::Auto => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowMode {
    Windowed(WindowSizePreset),
    BorderlessFullscreen,
    ExclusiveFullscreen,
}

impl WindowMode {
    pub const fn present_mode(self) -> DisplayPresentMode {
        match self {
            Self::Windowed(_) => DisplayPresentMode::Windowed,
            Self::BorderlessFullscreen => DisplayPresentMode::Borderless,
            Self::ExclusiveFullscreen => DisplayPresentMode::ExclusiveFullscreen,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MonitorGeometry {
    pub monitor_id: u64,
    pub adapter_luid: u64,
    pub dpi: u32,
    pub rc_monitor: (i32, i32, i32, i32), // left, top, right, bottom
    pub rc_work: (i32, i32, i32, i32),
}

impl MonitorGeometry {
    pub fn monitor_size(&self) -> (u32, u32) {
        (
            (self.rc_monitor.2 - self.rc_monitor.0).max(1) as u32,
            (self.rc_monitor.3 - self.rc_monitor.1).max(1) as u32,
        )
    }

    pub fn work_size(&self) -> (u32, u32) {
        (
            (self.rc_work.2 - self.rc_work.0).max(1) as u32,
            (self.rc_work.3 - self.rc_work.1).max(1) as u32,
        )
    }
}

/// Saved windowed placement snapshot restored accurately on the current monitor & DPI (P-M25).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowPlacementSnapshot {
    pub style: u32,
    pub ex_style: u32,
    pub monitor_id: u64,
    pub adapter_luid: u64,
    pub dpi: u32,
    pub window_rect: (i32, i32, i32, i32),
    pub client_size: (u32, u32),
    pub placement_flags: u32,
    pub show_cmd: u32,
}

/// Captures a real Win32 `WINDOWPLACEMENT` + client rect snapshot from a live `HWND` (P-M25).
pub fn capture_window_placement(
    hwnd: HWND,
    monitor: MonitorGeometry,
    style: u32,
    ex_style: u32,
) -> Option<WindowPlacementSnapshot> {
    let mut wp = WINDOWPLACEMENT {
        length: std::mem::size_of::<WINDOWPLACEMENT>() as u32,
        ..Default::default()
    };
    unsafe { GetWindowPlacement(hwnd, &mut wp) }.ok()?;
    let mut client = RECT::default();
    let _ = unsafe { GetClientRect(hwnd, &mut client) };
    let cw = (client.right - client.left).max(1) as u32;
    let ch = (client.bottom - client.top).max(1) as u32;
    Some(WindowPlacementSnapshot {
        style,
        ex_style,
        monitor_id: monitor.monitor_id,
        adapter_luid: monitor.adapter_luid,
        dpi: monitor.dpi,
        window_rect: (
            wp.rcNormalPosition.left,
            wp.rcNormalPosition.top,
            wp.rcNormalPosition.right,
            wp.rcNormalPosition.bottom,
        ),
        client_size: (cw, ch),
        placement_flags: wp.flags.0,
        show_cmd: wp.showCmd,
    })
}

/// Computes DPI-aware outer window rectangle for a desired client size, scaling down proportionally
/// whenever the preset would exceed the monitor work area.
pub fn compute_windowed_bounds(
    preset: WindowSizePreset,
    stream_size: (u32, u32),
    monitor: &MonitorGeometry,
) -> (i32, i32, i32, i32) {
    let (work_w, work_h) = monitor.work_size();
    let (desired_cw, desired_ch) = match preset.nominal_client_size() {
        Some((w, h)) => (w, h),
        None if preset == WindowSizePreset::WorkArea => (work_w, work_h),
        None => {
            let target_w = ((f64::from(work_w) * 0.85).round() as u32).max(640);
            let target_h = ((f64::from(work_h) * 0.85).round() as u32).max(360);
            fit_proportional(stream_size.0, stream_size.1, target_w, target_h)
        }
    };

    let (chrome_w, chrome_h) =
        measure_chrome_for_dpi(WS_OVERLAPPEDWINDOW, WINDOW_EX_STYLE(0), monitor.dpi);
    let max_cw = work_w.saturating_sub(chrome_w).max(320);
    let max_ch = work_h.saturating_sub(chrome_h).max(180);
    let (final_cw, final_ch) = fit_proportional(desired_cw, desired_ch, max_cw, max_ch);
    let outer_w = (final_cw + chrome_w).min(work_w) as i32;
    let outer_h = (final_ch + chrome_h).min(work_h) as i32;

    let left = monitor.rc_work.0 + ((work_w as i32) - outer_w) / 2;
    let top = monitor.rc_work.1 + ((work_h as i32) - outer_h) / 2;
    (left, top, left + outer_w, top + outer_h)
}

fn fit_proportional(w: u32, h: u32, max_w: u32, max_h: u32) -> (u32, u32) {
    let fw = f64::from(w.max(1));
    let fh = f64::from(h.max(1));
    let scale = (f64::from(max_w.max(1)) / fw)
        .min(f64::from(max_h.max(1)) / fh)
        .min(1.0);
    (
        (fw * scale).round().max(1.0) as u32,
        (fh * scale).round().max(1.0) as u32,
    )
}

pub fn measure_chrome_for_dpi(
    style: WINDOW_STYLE,
    ex_style: WINDOW_EX_STYLE,
    dpi: u32,
) -> (u32, u32) {
    let mut rc = RECT {
        left: 0,
        top: 0,
        right: 1280,
        bottom: 720,
    };
    if unsafe { AdjustWindowRectExForDpi(&mut rc, style, false, ex_style, dpi.max(96)) }.is_ok() {
        let dw = (rc.right - rc.left - 1280).max(0) as u32;
        let dh = (rc.bottom - rc.top - 720).max(0) as u32;
        (dw, dh)
    } else {
        (16, 39)
    }
}

/// Ordered transition steps emitted asynchronously from window thread to renderer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WindowTransitionStep {
    FindClosestMatchingMode {
        width: u32,
        height: u32,
        hz: u32,
    },
    ResizeTarget {
        width: u32,
        height: u32,
    },
    SetFullscreenState {
        fullscreen: bool,
        monitor_id: Option<u64>,
    },
    ResizeBuffers {
        width: u32,
        height: u32,
    },
    VerifyFullscreenState {
        expected: bool,
    },
    ApplyWindowStyle {
        style: u32,
        frame_changed: bool,
    },
    SetWindowRect(i32, i32, i32, i32),
    RebuildDeviceForNewAdapter {
        new_luid: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModeTransitionOutcome {
    Applied {
        mode: WindowMode,
        steps: Vec<WindowTransitionStep>,
    },
    BorderlessFallback {
        reason: &'static str,
        steps: Vec<WindowTransitionStep>,
    },
}

/// Stateful stream window mode controller tracking saved placement, cross-monitor LUID/DPI changes,
/// and exact exclusive fullscreen enter/exit sequences.
pub struct WindowModeController {
    pub mode: WindowMode,
    pub last_windowed_preset: WindowSizePreset,
    pub monitor: MonitorGeometry,
    pub saved_windowed: Option<WindowPlacementSnapshot>,
    pub exclusive_available: bool,
    pub stream_size: (u32, u32),
    pub stream_fps: u32,
    pub worker_restarts: u32,
}

impl WindowModeController {
    pub fn new(
        initial_preset: WindowSizePreset,
        monitor: MonitorGeometry,
        stream_size: (u32, u32),
        stream_fps: u32,
        exclusive_available: bool,
    ) -> Self {
        let rect = compute_windowed_bounds(initial_preset, stream_size, &monitor);
        let snap = WindowPlacementSnapshot {
            style: WS_OVERLAPPEDWINDOW.0,
            ex_style: 0,
            monitor_id: monitor.monitor_id,
            adapter_luid: monitor.adapter_luid,
            dpi: monitor.dpi,
            window_rect: rect,
            client_size: stream_size,
            placement_flags: 0,
            show_cmd: 1, // SW_SHOWNORMAL
        };
        Self {
            mode: WindowMode::Windowed(initial_preset),
            last_windowed_preset: initial_preset,
            monitor,
            saved_windowed: Some(snap),
            exclusive_available,
            stream_size,
            stream_fps,
            worker_restarts: 0,
        }
    }

    /// Updates saved placement from live `WINDOWPLACEMENT` before entering fullscreen (P-M25).
    pub fn record_live_windowed_placement(&mut self, snapshot: WindowPlacementSnapshot) {
        if matches!(self.mode, WindowMode::Windowed(_)) {
            self.saved_windowed = Some(snapshot);
        }
    }

    /// Switches window mode WITHOUT reconnecting or restarting media workers.
    pub fn set_mode(&mut self, next: WindowMode) -> ModeTransitionOutcome {
        let mut steps = Vec::new();
        if self.mode == WindowMode::ExclusiveFullscreen && next != WindowMode::ExclusiveFullscreen {
            steps.push(WindowTransitionStep::SetFullscreenState {
                fullscreen: false,
                monitor_id: None,
            });
            steps.push(WindowTransitionStep::VerifyFullscreenState { expected: false });
        }

        match next {
            WindowMode::Windowed(preset) => {
                // P-M25: Only reuse saved rect if it matches the CURRENT monitor & DPI!
                let rect = if let Some(saved) = self.saved_windowed
                    && saved.monitor_id == self.monitor.monitor_id
                    && saved.dpi == self.monitor.dpi
                    && matches!(
                        self.mode,
                        WindowMode::BorderlessFullscreen | WindowMode::ExclusiveFullscreen
                    ) {
                    saved.window_rect
                } else {
                    compute_windowed_bounds(preset, self.stream_size, &self.monitor)
                };
                steps.push(WindowTransitionStep::ApplyWindowStyle {
                    style: WS_OVERLAPPEDWINDOW.0,
                    frame_changed: true,
                });
                steps.push(WindowTransitionStep::SetWindowRect(
                    rect.0, rect.1, rect.2, rect.3,
                ));
                steps.push(WindowTransitionStep::ResizeBuffers {
                    width: (rect.2 - rect.0).max(1) as u32,
                    height: (rect.3 - rect.1).max(1) as u32,
                });
                self.mode = next;
                self.last_windowed_preset = preset;
                self.saved_windowed = Some(WindowPlacementSnapshot {
                    style: WS_OVERLAPPEDWINDOW.0,
                    ex_style: 0,
                    monitor_id: self.monitor.monitor_id,
                    adapter_luid: self.monitor.adapter_luid,
                    dpi: self.monitor.dpi,
                    window_rect: rect,
                    client_size: self.stream_size,
                    placement_flags: 0,
                    show_cmd: 1,
                });
                ModeTransitionOutcome::Applied { mode: next, steps }
            }
            WindowMode::BorderlessFullscreen => {
                let r = self.monitor.rc_monitor;
                let (w, h) = self.monitor.monitor_size();
                steps.push(WindowTransitionStep::ApplyWindowStyle {
                    style: WS_POPUP.0,
                    frame_changed: true,
                });
                steps.push(WindowTransitionStep::SetWindowRect(r.0, r.1, r.2, r.3));
                steps.push(WindowTransitionStep::ResizeBuffers {
                    width: w,
                    height: h,
                });
                self.mode = next;
                ModeTransitionOutcome::Applied { mode: next, steps }
            }
            WindowMode::ExclusiveFullscreen => {
                if !self.exclusive_available {
                    let r = self.monitor.rc_monitor;
                    let (w, h) = self.monitor.monitor_size();
                    steps.push(WindowTransitionStep::ApplyWindowStyle {
                        style: WS_POPUP.0,
                        frame_changed: true,
                    });
                    steps.push(WindowTransitionStep::SetWindowRect(r.0, r.1, r.2, r.3));
                    steps.push(WindowTransitionStep::ResizeBuffers {
                        width: w,
                        height: h,
                    });
                    self.mode = WindowMode::BorderlessFullscreen;
                    return ModeTransitionOutcome::BorderlessFallback {
                        reason: "exclusive fullscreen unavailable on current output",
                        steps,
                    };
                }
                let (w, h) = self.monitor.monitor_size();
                steps.push(WindowTransitionStep::FindClosestMatchingMode {
                    width: w,
                    height: h,
                    hz: self.stream_fps,
                });
                steps.push(WindowTransitionStep::ResizeTarget {
                    width: w,
                    height: h,
                });
                steps.push(WindowTransitionStep::SetFullscreenState {
                    fullscreen: true,
                    monitor_id: Some(self.monitor.monitor_id),
                });
                steps.push(WindowTransitionStep::ResizeBuffers {
                    width: w,
                    height: h,
                });
                steps.push(WindowTransitionStep::VerifyFullscreenState { expected: true });
                self.mode = next;
                ModeTransitionOutcome::Applied { mode: next, steps }
            }
        }
    }

    /// Handles moving the stream window to a different monitor/DPI (P-M25):
    /// Always updates `saved_windowed` for the new monitor & DPI so exiting fullscreen later
    /// restores onto the CURRENT monitor rather than jumping back to the old screen!
    pub fn on_monitor_changed(&mut self, next: MonitorGeometry) -> Vec<WindowTransitionStep> {
        let mut steps = Vec::new();
        let luid_changed = next.adapter_luid != self.monitor.adapter_luid;
        self.monitor = next;
        if luid_changed {
            steps.push(WindowTransitionStep::RebuildDeviceForNewAdapter {
                new_luid: next.adapter_luid,
            });
        }
        let preset = match self.mode {
            WindowMode::Windowed(p) => p,
            _ => self.last_windowed_preset,
        };
        let rect = compute_windowed_bounds(preset, self.stream_size, &self.monitor);
        self.saved_windowed = Some(WindowPlacementSnapshot {
            style: WS_OVERLAPPEDWINDOW.0,
            ex_style: 0,
            monitor_id: self.monitor.monitor_id,
            adapter_luid: self.monitor.adapter_luid,
            dpi: self.monitor.dpi,
            window_rect: rect,
            client_size: self.stream_size,
            placement_flags: 0,
            show_cmd: 1,
        });
        match self.mode {
            WindowMode::Windowed(_) => {
                steps.push(WindowTransitionStep::SetWindowRect(
                    rect.0, rect.1, rect.2, rect.3,
                ));
            }
            WindowMode::BorderlessFullscreen => {
                let r = self.monitor.rc_monitor;
                let (w, h) = self.monitor.monitor_size();
                steps.push(WindowTransitionStep::SetWindowRect(r.0, r.1, r.2, r.3));
                steps.push(WindowTransitionStep::ResizeBuffers {
                    width: w,
                    height: h,
                });
            }
            WindowMode::ExclusiveFullscreen => {}
        }
        steps
    }
}

/// P-L01: RAII guard ensuring `GetDC(NULL)` is ALWAYS released via `ReleaseDC` even on early `?` returns!
struct ScreenDcGuard(HDC);

impl Drop for ScreenDcGuard {
    fn drop(&mut self) {
        if !self.0.0.is_null() {
            unsafe {
                let _ = ReleaseDC(Some(HWND(std::ptr::null_mut())), self.0);
            }
        }
    }
}

/// RAII guard ensuring GDI bitmap objects are ALWAYS deleted on every exit path.
struct GdiObjectGuard(HGDIOBJ);

impl Drop for GdiObjectGuard {
    fn drop(&mut self) {
        if !self.0.0.is_null() {
            unsafe {
                let _ = DeleteObject(self.0);
            }
        }
    }
}

/// Columbina icon hook: creates a native Win32 `HICON` from RGBA8888 pixels with RAII GDI guards (P-L01).
pub fn create_rgba_icon(width: u32, height: u32, rgba: &[u8]) -> Result<HICON, String> {
    let expected = (width as usize)
        .checked_mul(height as usize)
        .and_then(|n| n.checked_mul(4))
        .ok_or_else(|| "icon dimension overflow".to_owned())?;
    if width == 0 || height == 0 || rgba.len() != expected {
        return Err("invalid RGBA icon buffer".into());
    }
    let hdc = ScreenDcGuard(unsafe { GetDC(Some(HWND(std::ptr::null_mut()))) });
    if hdc.0.0.is_null() {
        return Err("GetDC(NULL) returned null".into());
    }
    let mut bi = BITMAPV5HEADER {
        bV5Size: std::mem::size_of::<BITMAPV5HEADER>() as u32,
        bV5Width: width as i32,
        bV5Height: -(height as i32),
        bV5Planes: 1,
        bV5BitCount: 32,
        bV5Compression: BI_BITFIELDS,
        bV5RedMask: 0x00FF_0000,
        bV5GreenMask: 0x0000_FF00,
        bV5BlueMask: 0x0000_00FF,
        bV5AlphaMask: 0xFF00_0000,
        ..Default::default()
    };
    let mut bits: *mut std::ffi::c_void = std::ptr::null_mut();
    let color_bmp = unsafe {
        CreateDIBSection(
            Some(hdc.0),
            (&mut bi as *mut BITMAPV5HEADER) as *const _,
            DIB_RGB_COLORS,
            &mut bits,
            None,
            0,
        )
    }
    .map_err(|e| format!("CreateDIBSection failed: {e}"))?;
    let _color_guard = GdiObjectGuard(color_bmp.into());

    if !bits.is_null() {
        let dst = unsafe { std::slice::from_raw_parts_mut(bits as *mut u8, rgba.len()) };
        for (px_in, px_out) in rgba
            .as_chunks::<4>()
            .0
            .iter()
            .zip(dst.as_chunks_mut::<4>().0.iter_mut())
        {
            px_out[0] = px_in[2]; // B
            px_out[1] = px_in[1]; // G
            px_out[2] = px_in[0]; // R
            px_out[3] = px_in[3]; // A
        }
    }
    let mask_bmp = unsafe {
        windows::Win32::Graphics::Gdi::CreateBitmap(width as i32, height as i32, 1, 1, None)
    };
    if mask_bmp.0.is_null() {
        return Err("CreateBitmap mask failed".into());
    }
    let _mask_guard = GdiObjectGuard(mask_bmp.into());

    let ii = ICONINFO {
        fIcon: true.into(),
        xHotspot: 0,
        yHotspot: 0,
        hbmMask: mask_bmp,
        hbmColor: color_bmp,
    };
    unsafe { CreateIconIndirect(&ii) }.map_err(|e| format!("CreateIconIndirect failed: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows::Win32::UI::WindowsAndMessaging::DestroyIcon;

    #[test]
    fn window_title_presets_exclusive_sequencing_monitor_dpi_restore_and_icon_raii() {
        assert_eq!(
            format_stream_window_title("卧室主机"),
            "MoonDrop · 串流 · 卧室主机"
        );
        assert!(!STREAM_WINDOW_CLASS.to_ascii_lowercase().contains("qt"));
        assert!(
            !STREAM_WINDOW_CLASS
                .to_ascii_lowercase()
                .contains("moonlight")
        );

        let small_mon = MonitorGeometry {
            monitor_id: 1,
            adapter_luid: 10,
            dpi: 144,
            rc_monitor: (0, 0, 1366, 768),
            rc_work: (0, 0, 1366, 728),
        };
        let r = compute_windowed_bounds(WindowSizePreset::P1080, (1920, 1080), &small_mon);
        assert!(r.2 - r.0 <= 1366);
        assert!(r.3 - r.1 <= 728);

        let mut ctl =
            WindowModeController::new(WindowSizePreset::P720, small_mon, (1920, 1080), 144, true);
        let enter = ctl.set_mode(WindowMode::ExclusiveFullscreen);
        match enter {
            ModeTransitionOutcome::Applied { mode, steps } => {
                assert_eq!(mode, WindowMode::ExclusiveFullscreen);
                assert!(matches!(
                    steps[0],
                    WindowTransitionStep::FindClosestMatchingMode { .. }
                ));
                assert!(matches!(
                    steps[1],
                    WindowTransitionStep::ResizeTarget { .. }
                ));
                assert!(matches!(
                    steps[2],
                    WindowTransitionStep::SetFullscreenState {
                        fullscreen: true,
                        ..
                    }
                ));
                assert!(matches!(
                    steps[3],
                    WindowTransitionStep::ResizeBuffers { .. }
                ));
                assert!(matches!(
                    steps[4],
                    WindowTransitionStep::VerifyFullscreenState { expected: true }
                ));
            }
            _ => panic!("expected exclusive applied"),
        }

        // P-M25: Move monitor while in fullscreen -> exiting fullscreen MUST restore onto NEW monitor!
        let mon2 = MonitorGeometry {
            monitor_id: 2,
            adapter_luid: 20,
            dpi: 96,
            rc_monitor: (1366, 0, 3286, 1080),
            rc_work: (1366, 0, 3286, 1040),
        };
        let steps = ctl.on_monitor_changed(mon2);
        assert!(steps.contains(&WindowTransitionStep::RebuildDeviceForNewAdapter { new_luid: 20 }));
        assert_eq!(ctl.saved_windowed.unwrap().monitor_id, 2);
        assert_eq!(ctl.saved_windowed.unwrap().dpi, 96);

        let exit = ctl.set_mode(WindowMode::Windowed(WindowSizePreset::P720));
        match exit {
            ModeTransitionOutcome::Applied { steps, .. } => {
                assert!(matches!(
                    steps[0],
                    WindowTransitionStep::SetFullscreenState {
                        fullscreen: false,
                        ..
                    }
                ));
                let restored_rect = steps
                    .iter()
                    .find_map(|s| match *s {
                        WindowTransitionStep::SetWindowRect(l, t, r, b) => Some((l, t, r, b)),
                        _ => None,
                    })
                    .unwrap();
                assert!(
                    restored_rect.0 >= 1366,
                    "P-M25: restored window must stay on monitor 2, got {restored_rect:?}"
                );
            }
            _ => panic!("expected windowed restored"),
        }

        ctl.exclusive_available = false;
        assert!(matches!(
            ctl.set_mode(WindowMode::ExclusiveFullscreen),
            ModeTransitionOutcome::BorderlessFallback { .. }
        ));
        assert_eq!(ctl.worker_restarts, 0);

        // P-L01: Create & destroy real HICON cleanly via RAII DC/GDI guards!
        let rgba = vec![0x80u8; 16 * 16 * 4];
        let icon = create_rgba_icon(16, 16, &rgba).expect("create_rgba_icon");
        let _ = unsafe { DestroyIcon(icon) };
    }
}
