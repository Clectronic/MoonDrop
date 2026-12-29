//! Columbina Top Lunar Control Bar view-model, layout calculator, `LunarControlId`-based
//! focus retention across narrow/wide resizes (`P-L02`), keyboard navigation, accessibility
//! nodes, and D3D11 same-surface overlay composition hook.

use crate::{
    input::{state_machine::CaptureState, win32::SasDispatchOutcome},
    session::RouteKind,
    video::format::{RenderPath, VideoFormat},
    window::WindowMode,
};

/// Columbina lunar-night palette synced with `crates/moondrop-ui/src/theme.rs`.
pub const LUNAR_NIGHT_BG: u32 = 0xFF13_1126; // #131126
pub const LUNAR_NIGHT_SURFACE: u32 = 0xFF1E_1A38; // #1E1A38
pub const LUNAR_ACCENT_PRIMARY: u32 = 0xFF6B_5CE7; // #6B5CE7
pub const LUNAR_LINK_CYAN: u32 = 0xFF43_BEE8; // #43BEE8
pub const LUNAR_DANGER_RED: u32 = 0xFFE5_4555; // #E54555

/// Bar geometry constants from Track P 2.6.
pub const BAR_TOP_SAFE_OFFSET_DIP: f32 = 12.0;
pub const BAR_HEIGHT_DIP: f32 = 48.0;
pub const BAR_COMPACT_BREAKPOINT_DIP: f32 = 960.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MouseMode {
    Relative,
    Absolute,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LunarControlId {
    WindowModeMenu,
    MouseModeToggle,
    AudioMenu,
    SystemHotkeysMenu,
    FileDropTrigger,
    SoftwareSas,
    ReleaseControl,
    Disconnect,
    MoreOverflowMenu,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LunarMenuKind {
    WindowMode,
    Audio,
    SystemHotkeys,
    MoreOverflow,
    ConfirmSendSas,
    ConfirmDisconnect,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LunarBarCommand {
    SetWindowMode(WindowMode),
    ToggleMouseMode,
    SetVolume(u8),
    ToggleMute,
    ToggleMuteOnFocusLoss,
    ToggleAudioOnHost,
    SendSystemHotkey(&'static str),
    RequestSoftwareSas,
    TriggerFileDropPicker,
    ReleaseToLocalDesktop,
    DisconnectSession { quit_host_app: bool },
}

/// Live stream telemetry displayed inside the Top Lunar Bar.
#[derive(Debug, Clone, PartialEq)]
pub struct LunarTelemetrySnapshot {
    pub device_alias: String,
    pub route_kind: RouteKind,
    pub rtt_ms: Option<f32>,
    pub video_format: VideoFormat,
    pub width: u32,
    pub height: u32,
    pub stream_fps: u32,
    pub display_hz: f32,
    pub render_path: RenderPath,
    pub hdr10_active: bool,
    pub hdr_error: Option<i32>,
    pub drop_overlay_active: bool,
    pub pending_drop_batches: usize,
}

/// DIP rectangle for layout & hit testing.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DipRect {
    pub x: f32,
    pub y: f32,
    pub w: f32,
    pub h: f32,
}

impl DipRect {
    pub fn contains(&self, px: f32, py: f32) -> bool {
        px >= self.x && px < self.x + self.w && py >= self.y && py < self.y + self.h
    }
}

/// Native UI Automation / Accessibility descriptor for every interactive bar control.
#[derive(Debug, Clone, PartialEq)]
pub struct AccessibleNode {
    pub id: LunarControlId,
    pub label: &'static str,
    pub role: &'static str,
    pub bounds_dip: DipRect,
    pub focused: bool,
    pub enabled: bool,
    pub bitmap_label: &'static str,
    pub expanded: bool,
}

/// D3D11 same-surface overlay quad/layer description consumed by `md_present` overlay hook.
#[derive(Debug, Clone, PartialEq)]
pub struct LunarOverlayFrame {
    pub bar_bounds_dip: DipRect,
    pub bg_argb: u32,
    pub surface_argb: u32,
    pub accent_argb: u32,
    pub link_argb: u32,
    pub visible_controls: Vec<AccessibleNode>,
    pub open_menus: Vec<LunarMenuKind>,
}

/// Stateful Top Lunar Control Bar view-model synchronized with `InputStateMachine`.
#[derive(Debug, Clone)]
pub struct LunarBarState {
    pub visible: bool,
    pub telemetry: LunarTelemetrySnapshot,
    pub window_mode: WindowMode,
    pub mouse_mode: MouseMode,
    pub volume_percent: u8,
    pub muted: bool,
    pub mute_on_focus_loss: bool,
    pub audio_on_host: bool,
    pub sas_available: bool,
    pub sas_outcome: Option<SasDispatchOutcome>,
    /// P-L02: Authoritative focused control ID retained cleanly across narrow/wide resizes!
    pub focused_control: LunarControlId,
    pub focused_index: usize,
    pub open_menus: Vec<LunarMenuKind>,
}

impl LunarBarState {
    pub fn new(telemetry: LunarTelemetrySnapshot, window_mode: WindowMode) -> Self {
        Self {
            visible: false,
            telemetry,
            window_mode,
            mouse_mode: MouseMode::Relative,
            volume_percent: 100,
            muted: false,
            mute_on_focus_loss: true,
            audio_on_host: false,
            sas_available: false,
            sas_outcome: None,
            focused_control: LunarControlId::WindowModeMenu,
            focused_index: 0,
            open_menus: Vec::new(),
        }
    }

    /// Synchronizes visibility & focus from `CaptureState` (`Captured` / `LocalReleased` hide bar completely).
    pub fn sync_from_capture_state(&mut self, state: CaptureState) {
        let should_show = matches!(
            state,
            CaptureState::BarPeekHold | CaptureState::BarMenuLocked
        );
        if should_show && !self.visible {
            self.visible = true;
            self.focused_control = LunarControlId::WindowModeMenu;
            self.focused_index = 0;
        } else if !should_show {
            self.visible = false;
            self.open_menus.clear();
        }
    }

    pub fn menu_depth(&self) -> usize {
        self.open_menus.len()
    }

    pub fn open_menu(&mut self, menu: LunarMenuKind) {
        if self.visible && self.open_menus.last() != Some(&menu) {
            self.open_menus.push(menu);
        }
    }

    /// Esc unwinds exactly ONE menu level at a time. Returns `true` if a menu was closed.
    pub fn close_top_menu(&mut self) -> bool {
        self.open_menus.pop().is_some()
    }

    /// Computes primary visible controls for the viewport width (overflowing excess items into `More`).
    pub fn controls_for_width(&self, viewport_width_dip: f32) -> Vec<LunarControlId> {
        if viewport_width_dip < BAR_COMPACT_BREAKPOINT_DIP {
            vec![
                LunarControlId::WindowModeMenu,
                LunarControlId::ReleaseControl,
                LunarControlId::Disconnect,
                LunarControlId::MoreOverflowMenu,
            ]
        } else {
            vec![
                LunarControlId::WindowModeMenu,
                LunarControlId::MouseModeToggle,
                LunarControlId::AudioMenu,
                LunarControlId::SystemHotkeysMenu,
                LunarControlId::FileDropTrigger,
                LunarControlId::ReleaseControl,
                LunarControlId::Disconnect,
                LunarControlId::SoftwareSas,
            ]
        }
    }

    /// P-L02: Resolves focused `(LunarControlId, index)` for `viewport_width_dip`, preserving exact
    /// control identity when visible and migrating collapsed items cleanly to `MoreOverflowMenu`!
    fn resolve_focus(&self, ctrls: &[LunarControlId]) -> (LunarControlId, usize) {
        if let Some(idx) = ctrls.iter().position(|&id| id == self.focused_control) {
            return (self.focused_control, idx);
        }
        // Collapsed into compact overflow menu -> migrate focus deterministically to MoreOverflowMenu!
        if let Some(more_idx) = ctrls
            .iter()
            .position(|&id| id == LunarControlId::MoreOverflowMenu)
        {
            return (LunarControlId::MoreOverflowMenu, more_idx);
        }
        // Expanding back from MoreOverflowMenu to wide bar -> land on first overflowed control or index 0.
        if self.focused_control == LunarControlId::MoreOverflowMenu
            && let Some(idx) = ctrls
                .iter()
                .position(|&id| id == LunarControlId::MouseModeToggle)
        {
            return (LunarControlId::MouseModeToggle, idx);
        }
        let first = ctrls
            .first()
            .copied()
            .unwrap_or(LunarControlId::WindowModeMenu);
        (first, 0)
    }

    /// Re-validates focus explicitly after a viewport resize (P-L02).
    pub fn set_focused_control(&mut self, id: LunarControlId, viewport_width_dip: f32) {
        self.focused_control = id;
        let ctrls = self.controls_for_width(viewport_width_dip);
        let (resolved, idx) = self.resolve_focus(&ctrls);
        self.focused_control = resolved;
        self.focused_index = idx;
    }

    /// Keyboard navigation (`Tab`, `Shift+Tab`, `ArrowLeft`, `ArrowRight`).
    pub fn move_focus(&mut self, viewport_width_dip: f32, forward: bool) {
        let ctrls = self.controls_for_width(viewport_width_dip);
        if ctrls.is_empty() {
            self.focused_index = 0;
            return;
        }
        let (_, cur_idx) = self.resolve_focus(&ctrls);
        let n = ctrls.len();
        let next_idx = if forward {
            (cur_idx + 1) % n
        } else {
            (cur_idx + n - 1) % n
        };
        self.focused_index = next_idx;
        self.focused_control = ctrls[next_idx];
    }

    /// Activates the currently focused control (P-L02 resolves by `LunarControlId`, NEVER out-of-range!).
    pub fn activate_focused(&mut self, viewport_width_dip: f32) -> Option<LunarBarCommand> {
        if !self.visible {
            return None;
        }
        let ctrls = self.controls_for_width(viewport_width_dip);
        let (ctrl, idx) = self.resolve_focus(&ctrls);
        self.focused_control = ctrl;
        self.focused_index = idx;
        match ctrl {
            LunarControlId::WindowModeMenu => {
                self.open_menu(LunarMenuKind::WindowMode);
                None
            }
            LunarControlId::MouseModeToggle => {
                self.mouse_mode = match self.mouse_mode {
                    MouseMode::Relative => MouseMode::Absolute,
                    MouseMode::Absolute => MouseMode::Relative,
                };
                Some(LunarBarCommand::ToggleMouseMode)
            }
            LunarControlId::AudioMenu => {
                self.open_menu(LunarMenuKind::Audio);
                None
            }
            LunarControlId::SystemHotkeysMenu => {
                self.open_menu(LunarMenuKind::SystemHotkeys);
                None
            }
            LunarControlId::FileDropTrigger => None,
            LunarControlId::SoftwareSas => {
                if self.sas_available {
                    self.open_menu(LunarMenuKind::ConfirmSendSas);
                }
                None
            }
            LunarControlId::ReleaseControl => Some(LunarBarCommand::ReleaseToLocalDesktop),
            LunarControlId::Disconnect => {
                self.open_menu(LunarMenuKind::ConfirmDisconnect);
                None
            }
            LunarControlId::MoreOverflowMenu => {
                self.open_menu(LunarMenuKind::MoreOverflow);
                None
            }
        }
    }

    /// Computes exact top-centered floating bar bounds and accessible nodes.
    /// Returns `None` when hidden so ZERO transparent click area blocks the video canvas!
    pub fn layout(
        &self,
        viewport_width_dip: f32,
        top_safe_inset_dip: f32,
    ) -> Option<LunarOverlayFrame> {
        if !self.visible {
            return None;
        }
        let ctrls = self.controls_for_width(viewport_width_dip);
        let (resolved_focus, _) = self.resolve_focus(&ctrls);
        let compact = viewport_width_dip < BAR_COMPACT_BREAKPOINT_DIP;
        let bar_w = if compact {
            (viewport_width_dip - 24.0).clamp(320.0, 620.0)
        } else {
            (viewport_width_dip - 48.0).clamp(680.0, 920.0)
        };
        let bar_x = ((viewport_width_dip - bar_w) * 0.5).max(8.0);
        let bar_y = top_safe_inset_dip + BAR_TOP_SAFE_OFFSET_DIP;
        let bar_bounds_dip = DipRect {
            x: bar_x,
            y: bar_y,
            w: bar_w,
            h: BAR_HEIGHT_DIP,
        };

        let btn_w = 72.0f32;
        let gap = 6.0f32;
        let total_btns = ctrls.len() as f32 * btn_w + (ctrls.len().saturating_sub(1) as f32) * gap;
        let start_x = (bar_x + bar_w - total_btns - 12.0).max(bar_x + 12.0);
        let mut nodes = Vec::with_capacity(ctrls.len());
        for (i, id) in ctrls.into_iter().enumerate() {
            let (label, role, expanded) = match id {
                LunarControlId::WindowModeMenu => (
                    "窗口模式",
                    "menu_button",
                    self.open_menus.contains(&LunarMenuKind::WindowMode),
                ),
                LunarControlId::MouseModeToggle => ("鼠标模式", "toggle_button", false),
                LunarControlId::AudioMenu => (
                    "音量与音频",
                    "menu_button",
                    self.open_menus.contains(&LunarMenuKind::Audio),
                ),
                LunarControlId::SystemHotkeysMenu => (
                    "系统键",
                    "menu_button",
                    self.open_menus.contains(&LunarMenuKind::SystemHotkeys),
                ),
                LunarControlId::FileDropTrigger => ("文件选择不可用，可拖放", "button", false),
                LunarControlId::SoftwareSas => (
                    if self.sas_available {
                        "发送安全注意序列"
                    } else {
                        "安全注意序列不可用"
                    },
                    "button",
                    self.open_menus.contains(&LunarMenuKind::ConfirmSendSas),
                ),
                LunarControlId::ReleaseControl => ("释放控制", "button", false),
                LunarControlId::Disconnect => (
                    "断开连接",
                    "button",
                    self.open_menus.contains(&LunarMenuKind::ConfirmDisconnect),
                ),
                LunarControlId::MoreOverflowMenu => (
                    "更多",
                    "menu_button",
                    self.open_menus.contains(&LunarMenuKind::MoreOverflow),
                ),
            };
            let enabled = match id {
                LunarControlId::FileDropTrigger => false,
                LunarControlId::SoftwareSas => self.sas_available,
                _ => true,
            };
            let bitmap_label = match id {
                LunarControlId::WindowModeMenu => {
                    if expanded {
                        "NEXT"
                    } else {
                        "VIEW"
                    }
                }
                LunarControlId::MouseModeToggle => {
                    if self.mouse_mode == MouseMode::Relative {
                        "REL"
                    } else {
                        "ABS"
                    }
                }
                LunarControlId::AudioMenu => {
                    if self.muted {
                        "UNMUTE"
                    } else {
                        "MUTE"
                    }
                }
                LunarControlId::SystemHotkeysMenu => {
                    if expanded {
                        "ALT TAB"
                    } else {
                        "KEYS"
                    }
                }
                LunarControlId::FileDropTrigger => "FILE OFF",
                LunarControlId::ReleaseControl => "LOCAL",
                LunarControlId::Disconnect => {
                    if expanded {
                        "EXIT?"
                    } else {
                        "EXIT"
                    }
                }
                LunarControlId::MoreOverflowMenu => {
                    if expanded {
                        "MOUSE"
                    } else {
                        "MORE"
                    }
                }
                LunarControlId::SoftwareSas => match self.sas_outcome {
                    _ if expanded => "SAS?",
                    Some(SasDispatchOutcome::Requested) => "SENT",
                    Some(
                        SasDispatchOutcome::UnavailableUnauthorized
                        | SasDispatchOutcome::UnavailablePolicyRejected,
                    ) => "DENIED",
                    _ if !enabled => "SAS OFF",
                    _ => "SAS",
                },
            };
            nodes.push(AccessibleNode {
                enabled,
                bitmap_label,
                id,
                label,
                role,
                bounds_dip: DipRect {
                    x: start_x + (i as f32) * (btn_w + gap),
                    y: bar_y + 8.0,
                    w: btn_w,
                    h: 32.0,
                },
                focused: id == resolved_focus,
                expanded,
            });
        }

        Some(LunarOverlayFrame {
            bar_bounds_dip,
            bg_argb: LUNAR_NIGHT_BG,
            surface_argb: LUNAR_NIGHT_SURFACE,
            accent_argb: LUNAR_ACCENT_PRIMARY,
            link_argb: LUNAR_LINK_CYAN,
            visible_controls: nodes,
            open_menus: self.open_menus.clone(),
        })
    }

    /// Hit-tests a DIP coordinate against the bar. Always returns `false` when hidden!
    pub fn hit_test_dip(
        &self,
        viewport_width_dip: f32,
        top_safe_inset_dip: f32,
        x: f32,
        y: f32,
    ) -> bool {
        self.layout(viewport_width_dip, top_safe_inset_dip)
            .is_some_and(|frame| frame.bar_bounds_dip.contains(x, y))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::window::WindowSizePreset;

    #[test]
    fn lunar_bar_visibility_zero_hidden_hit_area_focus_retention_and_confirm() {
        let telem = LunarTelemetrySnapshot {
            device_alias: "书房主力机".into(),
            route_kind: RouteKind::DirectP2p,
            rtt_ms: Some(4.2),
            video_format: VideoFormat::HEVC_MAIN10,
            width: 2560,
            height: 1440,
            stream_fps: 144,
            display_hz: 165.0,
            render_path: RenderPath::DirectSample,
            hdr10_active: true,
            hdr_error: None,
            drop_overlay_active: false,
            pending_drop_batches: 0,
        };
        let mut bar = LunarBarState::new(telem, WindowMode::Windowed(WindowSizePreset::P1080));
        assert!(bar.layout(1920.0, 0.0).is_none());
        assert!(!bar.hit_test_dip(1920.0, 0.0, 960.0, 24.0));

        bar.sync_from_capture_state(CaptureState::BarPeekHold);
        let frame = bar.layout(1920.0, 0.0).unwrap();
        assert_eq!(frame.bar_bounds_dip.y, 12.0);
        assert_eq!(frame.bar_bounds_dip.h, 48.0);
        assert_eq!(frame.bg_argb, LUNAR_NIGHT_BG);
        assert_eq!(frame.accent_argb, LUNAR_ACCENT_PRIMARY);
        assert!(frame.visible_controls[0].focused);

        // P-L02: Focus Disconnect (index 6 in wide mode) -> shrink to 800 DIP -> Disconnect STAYS focused!
        bar.set_focused_control(LunarControlId::Disconnect, 1920.0);
        assert_eq!(bar.focused_index, 6);
        let compact = bar.layout(800.0, 0.0).unwrap();
        let focused_compact: Vec<_> = compact
            .visible_controls
            .iter()
            .filter(|n| n.focused)
            .collect();
        assert_eq!(focused_compact.len(), 1);
        assert_eq!(
            focused_compact[0].id,
            LunarControlId::Disconnect,
            "P-L02: Disconnect must retain focus across wide -> narrow resize!"
        );
        // Pressing Enter in narrow mode activates ConfirmDisconnect (never silently failing)!
        assert!(bar.activate_focused(800.0).is_none());
        assert_eq!(bar.open_menus, vec![LunarMenuKind::ConfirmDisconnect]);
        assert!(bar.close_top_menu());

        // P-L02: Focus AudioMenu (collapsed in narrow mode) -> migrates cleanly to MoreOverflowMenu!
        bar.set_focused_control(LunarControlId::AudioMenu, 1920.0);
        let compact2 = bar.layout(800.0, 0.0).unwrap();
        let focused_more: Vec<_> = compact2
            .visible_controls
            .iter()
            .filter(|n| n.focused)
            .collect();
        assert_eq!(focused_more.len(), 1);
        assert_eq!(focused_more[0].id, LunarControlId::MoreOverflowMenu);
        assert!(bar.activate_focused(800.0).is_none());
        assert_eq!(bar.open_menus, vec![LunarMenuKind::MoreOverflow]);
    }
}
