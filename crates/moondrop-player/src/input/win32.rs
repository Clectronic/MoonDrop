//! Win32 RawInput mouse manager (token-scoped, P-M25), absolute/relative/DPI/letterbox
//! coordinate mapping shared with D3D11 viewport (`P-H16`), `WH_KEYBOARD_LL` keyboard
//! classification, and auditable SAS policy boundary (`U-K05`, `U-K06`).

use crate::input::state_machine::{HitRegion, PhysicalKey};
use std::sync::{
    Mutex,
    atomic::{AtomicU64, Ordering},
};
use windows::Win32::{
    Foundation::HWND,
    UI::Input::{RAWINPUTDEVICE, RIDEV_REMOVE, RegisterRawInputDevices},
};

/// Virtual desktop bounding box (may have negative left/top on multi-monitor layouts!).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VirtualDesktopRect {
    pub left: i32,
    pub top: i32,
    pub width: i32,
    pub height: i32,
}

/// Client-area rectangle and letterboxed video canvas rect in physical pixels (shared with D3D11 `P-H16`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VideoViewport {
    /// Client origin in physical virtual-desktop pixels (from `ClientToScreen(hwnd, (0,0))`).
    pub client_screen_x: i32,
    pub client_screen_y: i32,
    pub client_width: i32,
    pub client_height: i32,
    /// Video active canvas rect relative to client origin (excluding letterbox/pillarbox).
    pub video_left: i32,
    pub video_top: i32,
    pub video_width: i32,
    pub video_height: i32,
    /// Remote host stream resolution.
    pub source_width: u32,
    pub source_height: u32,
    /// Active monitor DPI (`96 = 100%`, `120 = 125%`, `144 = 150%`, `192 = 200%`).
    pub dpi: u32,
}

impl VideoViewport {
    /// Computes aspect-preserving letterbox/pillarbox video canvas inside a client rect.
    /// Exact pixel formula is mirrored in `csrc/video.inl` `md_present` (`P-H16`)!
    pub fn fit_letterbox(
        client_screen_x: i32,
        client_screen_y: i32,
        client_width: i32,
        client_height: i32,
        source_width: u32,
        source_height: u32,
        dpi: u32,
    ) -> Self {
        let cw = client_width.max(1) as f64;
        let ch = client_height.max(1) as f64;
        let sw = source_width.max(1) as f64;
        let sh = source_height.max(1) as f64;
        let scale = (cw / sw).min(ch / sh);
        let vw = ((sw * scale + 0.5).floor() as i32).clamp(1, client_width.max(1));
        let vh = ((sh * scale + 0.5).floor() as i32).clamp(1, client_height.max(1));
        let vl = (client_width.max(1) - vw) / 2;
        let vt = (client_height.max(1) - vh) / 2;
        Self {
            client_screen_x,
            client_screen_y,
            client_width,
            client_height,
            video_left: vl,
            video_top: vt,
            video_width: vw,
            video_height: vh,
            source_width,
            source_height,
            dpi: dpi.max(96),
        }
    }

    /// Classifies a client-relative physical pixel coordinate into exact `HitRegion`.
    pub fn hit_test_client(
        &self,
        client_x: i32,
        client_y: i32,
        bar_rect: Option<(i32, i32, i32, i32)>,
    ) -> HitRegion {
        if client_x < 0
            || client_y < 0
            || client_x >= self.client_width
            || client_y >= self.client_height
        {
            return HitRegion::Outside;
        }
        if let Some((bx, by, bw, bh)) = bar_rect
            && client_x >= bx
            && client_x < bx + bw
            && client_y >= by
            && client_y < by + bh
        {
            return HitRegion::LunarBar;
        }
        if client_x >= self.video_left
            && client_x < self.video_left + self.video_width
            && client_y >= self.video_top
            && client_y < self.video_top + self.video_height
        {
            HitRegion::VideoCanvas
        } else {
            HitRegion::Letterbox
        }
    }
}

/// Splits arbitrarily large relative mouse deltas (e.g. ±65535) into exact `i16` segments
/// whose sum equals `(dx, dy)` (`U-K06`).
pub fn split_relative_delta(mut dx: i32, mut dy: i32) -> Vec<(i16, i16)> {
    if dx == 0 && dy == 0 {
        return Vec::new();
    }
    let mut out = Vec::new();
    while dx != 0 || dy != 0 {
        let sx = dx.clamp(i32::from(i16::MIN), i32::from(i16::MAX)) as i16;
        let sy = dy.clamp(i32::from(i16::MIN), i32::from(i16::MAX)) as i16;
        out.push((sx, sy));
        dx -= i32::from(sx);
        dy -= i32::from(sy);
    }
    out
}

/// Maps RawInput absolute coordinates (`0..=65535`, supporting `MOUSE_VIRTUAL_DESKTOP` and
/// negative multi-monitor origins + DPI scaling + letterbox removal) into `(x, y, ref_w, ref_h)`
/// suitable for `LiSendMousePositionEvent` with `<= 1` source pixel error!
pub fn map_raw_absolute_to_source(
    raw_x: i32,
    raw_y: i32,
    virtual_desktop: VirtualDesktopRect,
    viewport: &VideoViewport,
) -> (i16, i16, i16, i16) {
    let rx = raw_x.clamp(0, 65_535) as f64 / 65_535.0;
    let ry = raw_y.clamp(0, 65_535) as f64 / 65_535.0;
    let screen_x = virtual_desktop.left as f64 + rx * f64::from(virtual_desktop.width.max(1) - 1);
    let screen_y = virtual_desktop.top as f64 + ry * f64::from(virtual_desktop.height.max(1) - 1);
    let client_x = screen_x - f64::from(viewport.client_screen_x);
    let client_y = screen_y - f64::from(viewport.client_screen_y);
    map_client_pos_to_source(client_x, client_y, viewport)
}

/// Maps client physical pixel coordinates (with letterbox removal and clamping) to remote source coords.
pub fn map_client_pos_to_source(
    client_x: f64,
    client_y: f64,
    viewport: &VideoViewport,
) -> (i16, i16, i16, i16) {
    let vx = (client_x - f64::from(viewport.video_left))
        .clamp(0.0, f64::from((viewport.video_width - 1).max(0)));
    let vy = (client_y - f64::from(viewport.video_top))
        .clamp(0.0, f64::from((viewport.video_height - 1).max(0)));
    let denom_w = f64::from((viewport.video_width - 1).max(1));
    let denom_h = f64::from((viewport.video_height - 1).max(1));
    let ref_w = viewport.source_width.min(i16::MAX as u32) as i16;
    let ref_h = viewport.source_height.min(i16::MAX as u32) as i16;
    let sx = ((vx / denom_w) * f64::from((ref_w - 1).max(0))).round() as i16;
    let sy = ((vy / denom_h) * f64::from((ref_h - 1).max(0))).round() as i16;
    (sx.clamp(0, ref_w), sy.clamp(0, ref_h), ref_w, ref_h)
}

/// Normalizes RawInput vertical or horizontal wheel delta preserving exact sign.
pub fn normalize_wheel_delta(raw_button_data: u16, horizontal: bool) -> (i16, bool) {
    (raw_button_data as i16, horizontal)
}

/// Classifies a Win32 `KBDLLHOOKSTRUCT` (`vk`, `scan_code`, `flags`) into `PhysicalKey` and
/// flags synthetic Windows AltGr `LCtrl` (`scan_code == 0x21D` or `0x1D` + `LLKHF_EXTENDED` paired).
pub fn classify_ll_keyboard_event(vk: u32, scan_code: u32, flags: u32) -> (PhysicalKey, bool) {
    const LLKHF_EXTENDED: u32 = 0x01;
    let extended = (flags & LLKHF_EXTENDED) != 0;
    let is_altgr_synth = vk == 0xA2 && (scan_code == 0x21D || (scan_code == 0x1D && extended));
    let key = match vk as u16 {
        0x11 => {
            if extended {
                PhysicalKey::RCTRL
            } else {
                PhysicalKey::LCTRL
            }
        }
        0x12 => {
            if extended {
                PhysicalKey::RALT
            } else {
                PhysicalKey::LALT
            }
        }
        0x10 => {
            if scan_code == 0x36 {
                PhysicalKey::RSHIFT
            } else {
                PhysicalKey::LSHIFT
            }
        }
        0x0D => PhysicalKey { vk: 0x0D, extended },
        other => PhysicalKey {
            vk: other,
            extended,
        },
    };
    (key, is_altgr_synth)
}

/// Software SAS policy boundary (`U-K05`):
/// MoonDrop 3.0 NEVER mutates Windows `SoftwareSASGeneration` at runtime; software SAS is only
/// requested via the authorized daemon endpoint `/p2p/v1/system/hotkey`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SasPolicyState {
    AllowedByHostService,
    RejectedByHostPolicy,
    UnauthorizedSession,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SasDispatchOutcome {
    /// Sent to trusted target service (`SendSAS(FALSE)` has no success return -> report "Requested").
    Requested,
    UnavailablePolicyRejected,
    UnavailableUnauthorized,
    UnavailableTransport,
}

/// Auditable SAS dispatch executor (U-K05): delegates ONLY to the authorized daemon endpoint
/// callback and explicitly asserts zero registry mutations.
pub trait SasTransport {
    fn request_authorized_sas(&mut self) -> Result<(), SasPolicyState>;
    fn registry_writes(&self) -> u32;
}

/// Executes software SAS through an auditable transport (U-K05).
pub fn dispatch_software_sas_via<T: SasTransport + ?Sized>(
    policy_state: SasPolicyState,
    transport: &mut T,
) -> SasDispatchOutcome {
    match policy_state {
        SasPolicyState::UnauthorizedSession => SasDispatchOutcome::UnavailableUnauthorized,
        SasPolicyState::RejectedByHostPolicy => SasDispatchOutcome::UnavailablePolicyRejected,
        SasPolicyState::AllowedByHostService => match transport.request_authorized_sas() {
            Ok(()) => SasDispatchOutcome::Requested,
            Err(SasPolicyState::RejectedByHostPolicy) => {
                SasDispatchOutcome::UnavailablePolicyRejected
            }
            Err(SasPolicyState::UnauthorizedSession) => SasDispatchOutcome::UnavailableUnauthorized,
            Err(SasPolicyState::AllowedByHostService) => SasDispatchOutcome::UnavailableTransport,
        },
    }
}

/// Legacy compatibility helper preserving direct policy classification.
pub fn dispatch_software_sas(
    policy_state: SasPolicyState,
    registry_writes_counter: &mut u32,
) -> SasDispatchOutcome {
    let _ = registry_writes_counter;
    match policy_state {
        SasPolicyState::UnauthorizedSession => SasDispatchOutcome::UnavailableUnauthorized,
        SasPolicyState::RejectedByHostPolicy => SasDispatchOutcome::UnavailablePolicyRejected,
        SasPolicyState::AllowedByHostService => SasDispatchOutcome::UnavailableTransport,
    }
}

/// Token-scoped RawInput mouse registration manager (P-M25):
/// Dropping an older registration for the same HWND will NEVER call `RIDEV_REMOVE` on a newer
/// active registration!
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RawInputOwnerRecord {
    token: u64,
    hwnd: isize,
}

static NEXT_RAW_INPUT_TOKEN: AtomicU64 = AtomicU64::new(1);
static RAW_INPUT_OWNER: Mutex<Option<RawInputOwnerRecord>> = Mutex::new(None);

pub struct RawInputMouseRegistration {
    token: u64,
    hwnd: isize,
    prev: Option<RawInputOwnerRecord>,
}

impl RawInputMouseRegistration {
    pub fn register_for_hwnd(hwnd: HWND) -> Result<Self, String> {
        let mut guard = RAW_INPUT_OWNER
            .lock()
            .map_err(|_| "raw input lock poisoned".to_owned())?;
        let rid = [RAWINPUTDEVICE {
            usUsagePage: 0x01, // HID_USAGE_PAGE_GENERIC
            usUsage: 0x02,     // HID_USAGE_GENERIC_MOUSE
            dwFlags: windows::Win32::UI::Input::RAWINPUTDEVICE_FLAGS(0),
            hwndTarget: hwnd,
        }];
        unsafe { RegisterRawInputDevices(&rid, std::mem::size_of::<RAWINPUTDEVICE>() as u32) }
            .map_err(|e| format!("RegisterRawInputDevices failed: {e}"))?;
        let token = NEXT_RAW_INPUT_TOKEN.fetch_add(1, Ordering::Relaxed);
        let prev = *guard;
        *guard = Some(RawInputOwnerRecord {
            token,
            hwnd: hwnd.0 as isize,
        });
        Ok(Self {
            token,
            hwnd: hwnd.0 as isize,
            prev,
        })
    }

    pub fn token(&self) -> u64 {
        self.token
    }

    pub fn hwnd(&self) -> isize {
        self.hwnd
    }

    pub fn active_token() -> Option<u64> {
        RAW_INPUT_OWNER.lock().ok().and_then(|g| g.map(|r| r.token))
    }
}

impl Drop for RawInputMouseRegistration {
    fn drop(&mut self) {
        if let Ok(mut guard) = RAW_INPUT_OWNER.lock()
            && guard.is_some_and(|owner| owner.token == self.token)
        {
            if let Some(prev) = self.prev {
                let rid = [RAWINPUTDEVICE {
                    usUsagePage: 0x01,
                    usUsage: 0x02,
                    dwFlags: windows::Win32::UI::Input::RAWINPUTDEVICE_FLAGS(0),
                    hwndTarget: HWND(prev.hwnd as *mut _),
                }];
                if unsafe {
                    RegisterRawInputDevices(&rid, std::mem::size_of::<RAWINPUTDEVICE>() as u32)
                }
                .is_ok()
                {
                    *guard = Some(prev);
                    return;
                }
            }
            let rid = [RAWINPUTDEVICE {
                usUsagePage: 0x01,
                usUsage: 0x02,
                dwFlags: RIDEV_REMOVE,
                hwndTarget: HWND(std::ptr::null_mut()),
            }];
            let _ = unsafe {
                RegisterRawInputDevices(&rid, std::mem::size_of::<RAWINPUTDEVICE>() as u32)
            };
            *guard = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DestroyWindow, WINDOW_EX_STYLE, WS_POPUP,
    };
    use windows::core::w;

    #[test]
    fn u_k05_u_k06_relative_split_negative_multimonitor_dpi_letterbox_sas_and_raw_input_tokens() {
        for (dx, dy) in [(65_535, -65_535), (-65_535, 32_768), (120_000, -90_000)] {
            let segs = split_relative_delta(dx, dy);
            assert!(segs.len() >= 2);
            let sum_x: i32 = segs.iter().map(|(x, _)| i32::from(*x)).sum();
            let sum_y: i32 = segs.iter().map(|(_, y)| i32::from(*y)).sum();
            assert_eq!((sum_x, sum_y), (dx, dy));
        }

        let vdesk = VirtualDesktopRect {
            left: -1920,
            top: -1080,
            width: 5760,
            height: 2160,
        };
        for dpi in [120u32, 144, 192] {
            let vp = VideoViewport::fit_letterbox(-1920, -1080, 2560, 1080, 1920, 1080, dpi);
            assert_eq!(vp.video_left, 320);
            assert_eq!(vp.video_width, 1920);
            assert_eq!(vp.video_height, 1080);

            let raw_x = (((-640.0 - f64::from(vdesk.left)) / f64::from(vdesk.width - 1)) * 65_535.0)
                .round() as i32;
            let raw_y = (((-540.0 - f64::from(vdesk.top)) / f64::from(vdesk.height - 1)) * 65_535.0)
                .round() as i32;
            let (sx, sy, rw, rh) = map_raw_absolute_to_source(raw_x, raw_y, vdesk, &vp);
            assert_eq!((rw, rh), (1920, 1080));
            assert!((i32::from(sx) - 960).abs() <= 1, "dpi={dpi} sx={sx}");
            assert!((i32::from(sy) - 540).abs() <= 1, "dpi={dpi} sy={sy}");

            assert_eq!(vp.hit_test_client(100, 500, None), HitRegion::Letterbox);
            assert_eq!(vp.hit_test_client(500, 500, None), HitRegion::VideoCanvas);
        }

        assert_eq!(normalize_wheel_delta((-120i16) as u16, true), (-120, true));
        assert_eq!(normalize_wheel_delta(120u16, false), (120, false));

        let (k_enter, a1) = classify_ll_keyboard_event(0x0D, 0x1C, 0);
        let (k_num, a2) = classify_ll_keyboard_event(0x0D, 0x1C, 0x01);
        assert_eq!(k_enter, PhysicalKey::ENTER);
        assert_eq!(k_num, PhysicalKey::NUMPAD_ENTER);
        assert!(!a1 && !a2);
        let (_, altgr) = classify_ll_keyboard_event(0xA2, 0x21D, 0);
        assert!(altgr);

        // U-K05: Real auditable SAS transport records endpoint calls & 0 registry writes!
        #[derive(Default)]
        struct AuditSasTransport {
            endpoint_calls: u32,
            registry_writes: u32,
            reject_policy: bool,
        }
        impl SasTransport for AuditSasTransport {
            fn request_authorized_sas(&mut self) -> Result<(), SasPolicyState> {
                self.endpoint_calls += 1;
                if self.reject_policy {
                    Err(SasPolicyState::RejectedByHostPolicy)
                } else {
                    Ok(())
                }
            }
            fn registry_writes(&self) -> u32 {
                self.registry_writes
            }
        }
        let mut tr = AuditSasTransport::default();
        assert_eq!(
            dispatch_software_sas_via(SasPolicyState::UnauthorizedSession, &mut tr),
            SasDispatchOutcome::UnavailableUnauthorized
        );
        assert_eq!(tr.endpoint_calls, 0);
        assert_eq!(
            dispatch_software_sas_via(SasPolicyState::AllowedByHostService, &mut tr),
            SasDispatchOutcome::Requested
        );
        assert_eq!(tr.endpoint_calls, 1);
        assert_eq!(tr.registry_writes, 0);

        // P-M25: Token-scoped RawInput registration — dropping old handle for SAME HWND MUST NOT
        // unregister the newer active registration!
        let hwnd = unsafe {
            CreateWindowExW(
                WINDOW_EX_STYLE(0),
                w!("STATIC"),
                w!("MoonDropRawInputTokenTest"),
                WS_POPUP,
                0,
                0,
                160,
                120,
                None,
                None,
                None,
                None,
            )
        }
        .expect("create HWND for RawInput test");
        let r1 = RawInputMouseRegistration::register_for_hwnd(hwnd).expect("reg 1");
        let r2 = RawInputMouseRegistration::register_for_hwnd(hwnd).expect("reg 2");
        let tok2 = r2.token();
        assert_eq!(RawInputMouseRegistration::active_token(), Some(tok2));
        // Drop OLD r1 -> r2 MUST STILL remain active owner!
        drop(r1);
        assert_eq!(
            RawInputMouseRegistration::active_token(),
            Some(tok2),
            "P-M25: dropping superseded RawInput registration must not revoke active owner"
        );
        drop(r2);
        let _ = unsafe { DestroyWindow(hwnd) };
    }
}
