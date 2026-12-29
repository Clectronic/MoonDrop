//! Pure-Rust deterministic clock-injected input capture state machine (`U-K01..U-K05`, `U-K07`).
//!
//! Hardened guarantees:
//! - `P-H21`: Key ownership tracked on key-down; already-forwarded keys ALWAYS emit key-up even if
//!   modifiers or `capture_system_keys` change mid-press.
//! - `P-H22`: Click sequence tracking for `MenuClose` atomically consumes the closing down+up and
//!   NEVER swallows an up for a button already forwarded to remote.
//! - `P-H23`: Same-tick `ExternalFocusLost` + canvas click blocks recapture until a fresh foreground click.
//! - `P-H24`: Gamepad zeroing uses the reserved release channel; sampled vs confirmed-sent state separated.
//! - `P-M22`: Unified chronological confirmed-sent key+mouse reverse neutralization; unsent normal downs
//!   cancelled during neutralization NEVER generate orphaned ups.
//! - `P-M23`: Second-tap timeout flushes the 1st short tap BEFORE falling back to 2nd-tap normal hold.
//! - `P-M24`: Active `BarPeekHold` freezes its triggering hold combo until the gesture finishes.

use std::collections::{BTreeSet, VecDeque};

mod ownership;
pub use ownership::*;

pub const MODIFIER_SHIFT: u8 = 0x01;
pub const MODIFIER_CTRL: u8 = 0x02;
pub const MODIFIER_ALT: u8 = 0x04;
pub const MODIFIER_META: u8 = 0x08;
pub const MODIFIER_EXTENDED: u8 = 0x10;

/// Protocol VK + extended flag distinguishing `LCtrl`/`RCtrl`, `LAlt`/`RAlt`, `Enter`/`NumpadEnter`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PhysicalKey {
    pub vk: u16,
    pub extended: bool,
}

impl PhysicalKey {
    pub const LCTRL: Self = Self {
        vk: 0xA2,
        extended: false,
    };
    pub const RCTRL: Self = Self {
        vk: 0xA3,
        extended: true,
    };
    pub const LALT: Self = Self {
        vk: 0xA4,
        extended: false,
    };
    pub const RALT: Self = Self {
        vk: 0xA5,
        extended: true,
    };
    pub const LSHIFT: Self = Self {
        vk: 0xA0,
        extended: false,
    };
    pub const RSHIFT: Self = Self {
        vk: 0xA1,
        extended: false,
    };
    pub const LWIN: Self = Self {
        vk: 0x5B,
        extended: true,
    };
    pub const RWIN: Self = Self {
        vk: 0x5C,
        extended: true,
    };
    pub const ENTER: Self = Self {
        vk: 0x0D,
        extended: false,
    };
    pub const NUMPAD_ENTER: Self = Self {
        vk: 0x0D,
        extended: true,
    };
    pub const ESC: Self = Self {
        vk: 0x1B,
        extended: false,
    };
    pub const TAB: Self = Self {
        vk: 0x09,
        extended: false,
    };
    pub const DELETE: Self = Self {
        vk: 0x2E,
        extended: true,
    };
    pub const F4: Self = Self {
        vk: 0x73,
        extended: false,
    };
    pub const KEY_C: Self = Self {
        vk: 0x43,
        extended: false,
    };
    pub const KEY_W: Self = Self {
        vk: 0x57,
        extended: false,
    };
    pub const KEY_A: Self = Self {
        vk: 0x41,
        extended: false,
    };

    pub const fn new(vk: u16, extended: bool) -> Self {
        Self { vk, extended }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MouseButton {
    Left,
    Right,
    Middle,
    X1,
    X2,
}

impl MouseButton {
    pub const fn to_limelight(self) -> i32 {
        match self {
            Self::Left => 1,
            Self::Middle => 2,
            Self::Right => 3,
            Self::X1 => 4,
            Self::X2 => 5,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaptureState {
    Captured,
    BarPeekHold,
    BarMenuLocked,
    LocalReleased,
    Stopping,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FocusFamily {
    External,
    Canvas,
    LunarBar,
    LunarMenu,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HitRegion {
    TitleBar,
    Letterbox,
    VideoCanvas,
    LunarBar,
    Outside,
}

/// Customizable gesture & timing configuration with exact Track P 2.6 defaults.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InputBindingConfig {
    /// Hold combo to peek the Top Lunar Bar (default `[LCTRL, LALT]`).
    pub hold_keys: Vec<PhysicalKey>,
    /// Double-tap key to release control to local desktop (default `LCTRL`).
    pub release_tap_key: PhysicalKey,
    /// Optional legacy explicit hotkey to release control.
    pub legacy_release_combo: Option<Vec<PhysicalKey>>,
    /// Inclusive bounds for each tap's down duration (default `20..=180` ms).
    pub tap_min_down_ms: u64,
    pub tap_max_down_ms: u64,
    /// Minimum inclusive gap between 1st up and 2nd down (default `30` ms).
    pub tap_min_gap_ms: u64,
    /// Maximum inclusive window from 1st down to 2nd down (default `350` ms).
    pub tap_max_window_ms: u64,
    /// Cooldown after triggering double-tap release (default `250` ms).
    pub release_cooldown_ms: u64,
    /// Whether `Win`, `Alt+Tab`, `Alt+F4` are intercepted while `Captured`.
    pub capture_system_keys: bool,
    /// Relative mouse mode hides cursor while `Captured`.
    pub relative_mouse: bool,
}

impl Default for InputBindingConfig {
    fn default() -> Self {
        Self {
            hold_keys: vec![PhysicalKey::LCTRL, PhysicalKey::LALT],
            release_tap_key: PhysicalKey::LCTRL,
            legacy_release_combo: None,
            tap_min_down_ms: 20,
            tap_max_down_ms: 180,
            tap_min_gap_ms: 30,
            tap_max_window_ms: 350,
            release_cooldown_ms: 250,
            capture_system_keys: true,
            relative_mouse: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BindingError {
    EmptyHoldCombo,
    ReservedSasForbidden,
    ConflictBetweenHoldAndRelease,
    DuplicateKeyInCombo,
}

impl InputBindingConfig {
    pub fn validate(&self) -> Result<(), BindingError> {
        if self.hold_keys.is_empty() {
            return Err(BindingError::EmptyHoldCombo);
        }
        let unique: BTreeSet<PhysicalKey> = self.hold_keys.iter().copied().collect();
        if unique.len() != self.hold_keys.len() {
            return Err(BindingError::DuplicateKeyInCombo);
        }
        let is_sas = |keys: &[PhysicalKey]| {
            let has_ctrl = keys.contains(&PhysicalKey::LCTRL) || keys.contains(&PhysicalKey::RCTRL);
            let has_alt = keys.contains(&PhysicalKey::LALT) || keys.contains(&PhysicalKey::RALT);
            let has_del = keys.contains(&PhysicalKey::DELETE);
            has_ctrl && has_alt && has_del
        };
        if is_sas(&self.hold_keys) {
            return Err(BindingError::ReservedSasForbidden);
        }
        if self.hold_keys.len() == 1 && self.hold_keys[0] == self.release_tap_key {
            return Err(BindingError::ConflictBetweenHoldAndRelease);
        }
        if let Some(ref legacy) = self.legacy_release_combo {
            if legacy.is_empty() {
                return Err(BindingError::EmptyHoldCombo);
            }
            if is_sas(legacy) {
                return Err(BindingError::ReservedSasForbidden);
            }
            let leg_set: BTreeSet<PhysicalKey> = legacy.iter().copied().collect();
            if leg_set == unique {
                return Err(BindingError::ConflictBetweenHoldAndRelease);
            }
        }
        Ok(())
    }
}

/// Gamepad slot state tracked for neutralization.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GamepadState {
    pub connected: bool,
    pub buttons: u16,
    pub left_trigger: u8,
    pub right_trigger: u8,
    pub axes: [i16; 4],
}

impl GamepadState {
    pub fn is_nonzero(self) -> bool {
        self.buttons != 0
            || self.left_trigger != 0
            || self.right_trigger != 0
            || self.axes != [0; 4]
    }
}

/// Ordered input event fed into the deterministic state machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InputEvent {
    /// First frame presented while window is foreground and user initiated stream.
    FirstFrameAuthorized { ts_ms: u64 },
    /// Physical keyboard key down or up.
    Key {
        ts_ms: u64,
        key: PhysicalKey,
        down: bool,
        is_repeat: bool,
        /// True when Windows synthesized LCtrl as part of AltGr (`RAlt`).
        is_altgr_synthetic: bool,
    },
    /// Mouse button press/release with hit region.
    MouseButton {
        click_seq: u64,
        ts_ms: u64,
        button: MouseButton,
        down: bool,
        region: HitRegion,
    },
    /// Relative or absolute mouse motion.
    MouseMove { ts_ms: u64, dx: i32, dy: i32 },
    /// Mouse wheel scroll.
    MouseWheel {
        ts_ms: u64,
        delta: i16,
        horizontal: bool,
    },
    /// Gamepad reading update.
    GamepadInput {
        ts_ms: u64,
        slot: u8,
        state: GamepadState,
    },
    /// Host rumble request tagged with session epoch.
    HostRumble {
        epoch: u64,
        slot: u8,
        low: u16,
        high: u16,
        trigger_l: u16,
        trigger_r: u16,
    },
    /// Open a Lunar Bar menu or nested submenu (`menu_depth += 1`).
    MenuOpen { ts_ms: u64 },
    /// Close one Lunar Bar menu layer (`menu_depth -= 1`).
    MenuClose {
        ts_ms: u64,
        click: Option<(MouseButton, u64)>,
        release_requested: bool,
    },
    /// Explicit release command from Lunar Bar.
    ExplicitRelease { ts_ms: u64 },
    /// Internal focus transition (Canvas / LunarBar / LunarMenu) — NOT external blur!
    InternalFocusChanged { ts_ms: u64, family: FocusFamily },
    /// External focus loss, `WM_ACTIVATEAPP(FALSE)`, minimize, session lock, or hook error.
    ExternalFocusLost { ts_ms: u64 },
    /// Virtual clock tick for pending prefix (>180ms) or deferred tap (>350ms) expiration.
    Tick { ts_ms: u64 },
    /// Rebind hotkeys dynamically (cancels pending gestures; active hold freezes old binding).
    Rebind {
        ts_ms: u64,
        config: InputBindingConfig,
    },
    /// Disconnect, window destroy, or takeover -> terminal `Stopping`.
    Stop { ts_ms: u64 },
}

impl InputEvent {
    pub fn ts_ms(&self) -> u64 {
        match *self {
            Self::FirstFrameAuthorized { ts_ms }
            | Self::Key { ts_ms, .. }
            | Self::MouseButton { ts_ms, .. }
            | Self::MouseMove { ts_ms, .. }
            | Self::MouseWheel { ts_ms, .. }
            | Self::GamepadInput { ts_ms, .. }
            | Self::MenuOpen { ts_ms }
            | Self::MenuClose { ts_ms, .. }
            | Self::ExplicitRelease { ts_ms }
            | Self::InternalFocusChanged { ts_ms, .. }
            | Self::ExternalFocusLost { ts_ms }
            | Self::Tick { ts_ms }
            | Self::Rebind { ts_ms, .. }
            | Self::Stop { ts_ms } => ts_ms,
            Self::HostRumble { .. } => 0,
        }
    }

    /// Simultaneous-event priority matching Track P 2.6:
    /// `Stop/Blur (0) > ExplicitRelease (1) > MenuOpen/Close (2) > HoldEdge/Key (3) > Normal (4)`
    pub fn priority(&self) -> u8 {
        match self {
            Self::Stop { .. } | Self::ExternalFocusLost { .. } => 0,
            Self::ExplicitRelease { .. } => 1,
            Self::MenuOpen { .. } | Self::MenuClose { .. } => 2,
            Self::Key { .. } | Self::Rebind { .. } => 3,
            _ => 4,
        }
    }
}

/// Remote action emitted over the control stream (separated into normal vs reserved release channel).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteAction {
    KeyDown {
        epoch: u64,
        key: PhysicalKey,
        modifiers: u8,
    },
    KeyUp {
        epoch: u64,
        key: PhysicalKey,
        modifiers: u8,
    },
    MouseButtonDown {
        epoch: u64,
        button: MouseButton,
    },
    MouseButtonUp {
        epoch: u64,
        button: MouseButton,
    },
    MouseMove {
        epoch: u64,
        dx: i32,
        dy: i32,
    },
    MouseWheel {
        epoch: u64,
        delta: i16,
        horizontal: bool,
    },
    GamepadState {
        epoch: u64,
        slot: u8,
        state: GamepadState,
    },
    GamepadZero {
        epoch: u64,
        slot: u8,
    },
}

/// Local window/UI/hardware side effect produced by state transitions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalEffect {
    ClipCursorToCanvas,
    UnclipCursor,
    ReleaseMouseCapture,
    ShowLocalCursor,
    HideLocalCursor,
    ShowLunarBar,
    HideLunarBar,
    FocusLunarBar,
    FocusCanvas,
    ZeroAllRumble,
    SetRumble {
        slot: u8,
        low: u16,
        high: u16,
        trigger_l: u16,
        trigger_r: u16,
    },
    UnregisterHooksAndDrop,
}

/// Bounded remote send queue with a **dedicated reserved release channel** so neutralization
/// key-up / button-up / gamepad-zero packets are NEVER dropped even when normal traffic is saturated (`U-K04`)!
#[derive(Debug, Clone)]
pub struct InputOutbox {
    normal_cap: usize,
    next_seq: u64,
    normal: VecDeque<(u64, RemoteAction)>,
    reserved_releases: VecDeque<(u64, RemoteAction)>,
    pub dropped_normal: u64,
}

impl InputOutbox {
    pub fn new(normal_cap: usize) -> Self {
        Self {
            normal_cap: normal_cap.max(1),
            next_seq: 0,
            normal: VecDeque::new(),
            reserved_releases: VecDeque::new(),
            dropped_normal: 0,
        }
    }

    pub fn push_normal(&mut self, action: RemoteAction) -> bool {
        if self.normal.len() >= self.normal_cap {
            self.dropped_normal += 1;
            return false;
        }
        let seq = self.next_seq;
        self.next_seq += 1;
        self.normal.push_back((seq, action));
        true
    }

    /// Neutralization / key-up / gamepad-zero channel — NEVER drops due to normal queue congestion.
    pub fn push_release(&mut self, action: RemoteAction) {
        let seq = self.next_seq;
        self.next_seq += 1;
        self.reserved_releases.push_back((seq, action));
    }

    /// Drops stale-epoch unsent normal actions and returns the cancelled actions so the
    /// state machine NEVER emits orphaned ups for downs that were never transmitted (P-M22)!
    pub fn drop_stale_normal_returning_cancelled(
        &mut self,
        current_epoch: u64,
    ) -> Vec<RemoteAction> {
        let mut cancelled = Vec::new();
        let mut kept = VecDeque::with_capacity(self.normal.len());
        while let Some((seq, a)) = self.normal.pop_front() {
            let epoch = match a {
                RemoteAction::KeyDown { epoch, .. }
                | RemoteAction::KeyUp { epoch, .. }
                | RemoteAction::MouseButtonDown { epoch, .. }
                | RemoteAction::MouseButtonUp { epoch, .. }
                | RemoteAction::MouseMove { epoch, .. }
                | RemoteAction::MouseWheel { epoch, .. }
                | RemoteAction::GamepadState { epoch, .. }
                | RemoteAction::GamepadZero { epoch, .. } => epoch,
            };
            if epoch >= current_epoch {
                kept.push_back((seq, a));
            } else {
                // A completed press can still be entirely queued. Cancel only its
                // matching later up, preserving releases of earlier transmitted presses.
                if let Some(index) = self.reserved_releases.iter().position(|(up_seq, up)| {
                    *up_seq > seq
                        && match (&a, up) {
                            (
                                RemoteAction::KeyDown { key, .. },
                                RemoteAction::KeyUp { key: k, .. },
                            ) => key == k,
                            (
                                RemoteAction::MouseButtonDown { button, .. },
                                RemoteAction::MouseButtonUp { button: b, .. },
                            ) => button == b,
                            _ => false,
                        }
                }) {
                    self.reserved_releases.remove(index);
                } else {
                    cancelled.push(a);
                }
            }
        }
        self.normal = kept;
        cancelled
    }

    /// Drop stale normal events and matching unsent pairs. Releases for
    /// previously transmitted controls stay reserved.
    pub fn drop_stale_normal(&mut self, current_epoch: u64) {
        let _ = self.drop_stale_normal_returning_cancelled(current_epoch);
    }

    /// Drains all queued remote actions in exact chronological emission order.
    pub fn drain_all(&mut self) -> Vec<RemoteAction> {
        let mut out = Vec::with_capacity(self.normal.len() + self.reserved_releases.len());
        loop {
            match (self.normal.front(), self.reserved_releases.front()) {
                (Some((s1, _)), Some((s2, _))) => {
                    if s1 <= s2 {
                        out.push(self.normal.pop_front().unwrap().1);
                    } else {
                        out.push(self.reserved_releases.pop_front().unwrap().1);
                    }
                }
                (Some(_), None) => out.push(self.normal.pop_front().unwrap().1),
                (None, Some(_)) => out.push(self.reserved_releases.pop_front().unwrap().1),
                (None, None) => break,
            }
        }
        out
    }

    pub fn normal_len(&self) -> usize {
        self.normal.len()
    }

    pub fn release_len(&self) -> usize {
        self.reserved_releases.len()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TapState {
    Idle,
    FirstDown {
        down_at: u64,
    },
    AwaitSecondDown {
        first_down_at: u64,
        first_up_at: u64,
    },
    SecondDown {
        first_down_at: u64,
        second_down_at: u64,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PendingPrefix {
    key: PhysicalKey,
    down_at: u64,
}

/// Unified chronological held input entry for cross-device reverse neutralization (P-M22).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HeldInput {
    Key(PhysicalKey),
    Mouse(MouseButton),
}

/// Output of a single reducer step.
#[derive(Debug, Clone, Default)]
pub struct StepResult {
    /// Whether the event was consumed by the player (do NOT pass to local OS / `CallNextHookEx`).
    pub consumed_locally: bool,
    pub local_effects: Vec<LocalEffect>,
}

/// Pure-Rust deterministic input capture state machine.
pub struct InputStateMachine {
    config: InputBindingConfig,
    /// P-M24: Frozen hold binding while BarPeekHold / BarMenuLocked is active.
    active_hold_keys: Option<Vec<PhysicalKey>>,
    state: CaptureState,
    focus_family: FocusFamily,
    /// P-H23: Timestamp of latest external blur blocking same-tick canvas recapture.
    last_external_blur_ts: Option<u64>,
    epoch: u64,
    menu_depth: u32,
    physical_down: BTreeSet<PhysicalKey>,
    mouse_physically_down: BTreeSet<MouseButton>,
    /// Unified chronological press order of forwarded keys + mouse buttons (P-M22).
    held_stack: Vec<HeldInput>,
    forwarded_down: Vec<PhysicalKey>,
    forwarded_mouse_buttons: Vec<MouseButton>,
    suppressed_until_up: BTreeSet<PhysicalKey>,
    pending_prefix: Option<PendingPrefix>,
    deferred_single_tap: Option<PhysicalKey>,
    tap_state: TapState,
    last_release_at: Option<u64>,
    first_frame_authorized: bool,
    swallowed_clicks: BTreeSet<(MouseButton, u64)>,
    /// P-H24: Sampled local gamepad state vs confirmed/accepted remote non-zero slots.
    gamepads: [GamepadState; 4],
    remote_gamepad_nonzero: [bool; 4],
    rumble: [(u16, u16, u16, u16); 4],
    cursor_clipped: bool,
    cursor_visible: bool,
    bar_visible: bool,
    bar_focused: bool,
    canvas_focused: bool,
    stopped_cleaned: bool,
    pub outbox: InputOutbox,
    pub total_key_downs_forwarded: u64,
    pub total_key_ups_forwarded: u64,
    pub total_button_downs_forwarded: u64,
    pub total_button_ups_forwarded: u64,
}

impl InputStateMachine {
    pub fn new(config: InputBindingConfig, normal_queue_cap: usize) -> Result<Self, BindingError> {
        config.validate()?;
        Ok(Self {
            config,
            active_hold_keys: None,
            state: CaptureState::LocalReleased,
            focus_family: FocusFamily::Canvas,
            last_external_blur_ts: None,
            epoch: 1,
            menu_depth: 0,
            physical_down: BTreeSet::new(),
            mouse_physically_down: BTreeSet::new(),
            held_stack: Vec::new(),
            forwarded_down: Vec::new(),
            forwarded_mouse_buttons: Vec::new(),
            suppressed_until_up: BTreeSet::new(),
            pending_prefix: None,
            deferred_single_tap: None,
            tap_state: TapState::Idle,
            last_release_at: None,
            first_frame_authorized: false,
            swallowed_clicks: BTreeSet::new(),
            gamepads: [GamepadState::default(); 4],
            remote_gamepad_nonzero: [false; 4],
            rumble: [(0, 0, 0, 0); 4],
            cursor_clipped: false,
            cursor_visible: true,
            bar_visible: false,
            bar_focused: false,
            canvas_focused: false,
            stopped_cleaned: false,
            outbox: InputOutbox::new(normal_queue_cap),
            total_key_downs_forwarded: 0,
            total_key_ups_forwarded: 0,
            total_button_downs_forwarded: 0,
            total_button_ups_forwarded: 0,
        })
    }

    pub fn state(&self) -> CaptureState {
        self.state
    }
    pub fn epoch(&self) -> u64 {
        self.epoch
    }
    pub fn menu_depth(&self) -> u32 {
        self.menu_depth
    }
    pub fn first_frame_authorized(&self) -> bool {
        self.first_frame_authorized
    }
    pub fn gate_open(&self) -> bool {
        self.first_frame_authorized && self.state == CaptureState::Captured
    }
    pub fn cursor_clipped(&self) -> bool {
        self.cursor_clipped
    }
    pub fn cursor_visible(&self) -> bool {
        self.cursor_visible
    }
    pub fn bar_visible(&self) -> bool {
        self.bar_visible
    }
    pub fn bar_focused(&self) -> bool {
        self.bar_focused
    }
    pub fn canvas_focused(&self) -> bool {
        self.canvas_focused
    }
    pub fn focus_family(&self) -> FocusFamily {
        self.focus_family
    }
    pub fn forwarded_down(&self) -> &[PhysicalKey] {
        &self.forwarded_down
    }
    pub fn forwarded_mouse_buttons(&self) -> &[MouseButton] {
        &self.forwarded_mouse_buttons
    }
    pub fn physical_down(&self) -> &BTreeSet<PhysicalKey> {
        &self.physical_down
    }
    pub fn suppressed_until_up(&self) -> &BTreeSet<PhysicalKey> {
        &self.suppressed_until_up
    }
    pub fn gamepads(&self) -> &[GamepadState; 4] {
        &self.gamepads
    }
    pub fn rumble(&self) -> &[(u16, u16, u16, u16); 4] {
        &self.rumble
    }

    /// Reduces a batch of simultaneous events sorted strictly by priority (stable on equal priority).
    pub fn reduce_batch(&mut self, events: &[InputEvent]) -> Vec<StepResult> {
        let mut indexed: Vec<(usize, &InputEvent)> = events.iter().enumerate().collect();
        indexed.sort_by_key(|(idx, ev)| (ev.ts_ms(), ev.priority(), *idx));
        indexed
            .into_iter()
            .map(|(_, ev)| self.reduce(ev.clone()))
            .collect()
    }

    /// Asserts ALL Track P `U-K07` invariants after any reducer transition!
    pub fn check_invariants(&self) -> Result<(), String> {
        if self.gate_open() != (self.state == CaptureState::Captured) {
            return Err("gate_open mismatch with Captured state".into());
        }
        if self.state != CaptureState::Captured {
            if !self.forwarded_down.is_empty() {
                return Err(format!(
                    "non-empty forwarded_down {:?} while in {:?}",
                    self.forwarded_down, self.state
                ));
            }
            if !self.forwarded_mouse_buttons.is_empty() {
                return Err(format!(
                    "non-empty forwarded_mouse_buttons {:?} while in {:?}",
                    self.forwarded_mouse_buttons, self.state
                ));
            }
            if !self.held_stack.is_empty() {
                return Err(format!(
                    "non-empty held_stack {:?} while in {:?}",
                    self.held_stack, self.state
                ));
            }
            if self.gamepads.iter().any(|g| g.is_nonzero())
                || self.remote_gamepad_nonzero.iter().any(|&nz| nz)
            {
                return Err(format!("non-zero gamepad while in {:?}", self.state));
            }
            if self.rumble.iter().any(|&r| r != (0, 0, 0, 0)) {
                return Err(format!("non-zero rumble while in {:?}", self.state));
            }
        }
        if self.held_stack.len() != self.forwarded_down.len() + self.forwarded_mouse_buttons.len() {
            return Err("held_stack desynchronized from forwarded keys/buttons".into());
        }
        let expect_bar = matches!(
            self.state,
            CaptureState::BarPeekHold | CaptureState::BarMenuLocked
        );
        if self.bar_visible != expect_bar {
            return Err(format!(
                "bar_visible={} expected {expect_bar} in {:?}",
                self.bar_visible, self.state
            ));
        }
        if (self.state == CaptureState::BarMenuLocked) != (self.menu_depth > 0) {
            return Err(format!(
                "BarMenuLocked/menu_depth mismatch: state={:?}, depth={}",
                self.state, self.menu_depth
            ));
        }
        if matches!(
            self.state,
            CaptureState::LocalReleased | CaptureState::Stopping
        ) && (self.cursor_clipped || !self.cursor_visible)
        {
            return Err(format!(
                "cursor not restored in {:?}: clipped={} visible={}",
                self.state, self.cursor_clipped, self.cursor_visible
            ));
        }
        if self.state == CaptureState::Captured
            && (!self.cursor_clipped || !self.canvas_focused || self.bar_focused)
        {
            return Err(format!(
                "Captured focus/clip mismatch: clipped={} canvas={} bar={}",
                self.cursor_clipped, self.canvas_focused, self.bar_focused
            ));
        }
        let mut seen = BTreeSet::new();
        for &k in &self.forwarded_down {
            if !seen.insert(k) {
                return Err(format!("duplicate key {k:?} in forwarded_down"));
            }
            if !self.physical_down.contains(&k) {
                return Err(format!("forwarded key {k:?} is not in physical_down"));
            }
            if self.suppressed_until_up.contains(&k) {
                return Err(format!("forwarded key {k:?} is also suppressed"));
            }
        }
        if self.total_key_ups_forwarded + (self.forwarded_down.len() as u64)
            != self.total_key_downs_forwarded
        {
            return Err(format!(
                "key balance violation: downs={} ups={} active={}",
                self.total_key_downs_forwarded,
                self.total_key_ups_forwarded,
                self.forwarded_down.len()
            ));
        }
        if self.total_button_ups_forwarded + (self.forwarded_mouse_buttons.len() as u64)
            != self.total_button_downs_forwarded
        {
            return Err(format!(
                "button balance violation: downs={} ups={} active={}",
                self.total_button_downs_forwarded,
                self.total_button_ups_forwarded,
                self.forwarded_mouse_buttons.len()
            ));
        }
        Ok(())
    }

    fn current_modifiers(&self) -> u8 {
        let mut m = 0u8;
        if self.forwarded_down.contains(&PhysicalKey::LSHIFT)
            || self.forwarded_down.contains(&PhysicalKey::RSHIFT)
        {
            m |= MODIFIER_SHIFT;
        }
        if self.forwarded_down.contains(&PhysicalKey::LCTRL)
            || self.forwarded_down.contains(&PhysicalKey::RCTRL)
        {
            m |= MODIFIER_CTRL;
        }
        if self.forwarded_down.contains(&PhysicalKey::LALT)
            || self.forwarded_down.contains(&PhysicalKey::RALT)
        {
            m |= MODIFIER_ALT;
        }
        if self.forwarded_down.contains(&PhysicalKey::LWIN)
            || self.forwarded_down.contains(&PhysicalKey::RWIN)
        {
            m |= MODIFIER_META;
        }
        m
    }

    fn effective_hold_keys(&self) -> &[PhysicalKey] {
        self.active_hold_keys
            .as_deref()
            .unwrap_or(&self.config.hold_keys)
    }

    fn hold_satisfied(&self) -> bool {
        let keys = self.effective_hold_keys();
        !keys.is_empty() && keys.iter().all(|k| self.physical_down.contains(k))
    }

    fn legacy_release_satisfied(&self) -> bool {
        self.config
            .legacy_release_combo
            .as_ref()
            .is_some_and(|combo| {
                !combo.is_empty() && combo.iter().all(|k| self.physical_down.contains(k))
            })
    }

    fn is_prefix_key(&self, key: PhysicalKey) -> bool {
        self.config.hold_keys.contains(&key) || key == self.config.release_tap_key
    }

    fn forward_key_down(&mut self, key: PhysicalKey) {
        if self.state != CaptureState::Captured
            || self.forwarded_down.contains(&key)
            || !self.physical_down.contains(&key)
            || self.suppressed_until_up.contains(&key)
        {
            return;
        }
        let mut mods = self.current_modifiers();
        if key.extended {
            mods |= MODIFIER_EXTENDED;
        }
        if self.outbox.push_normal(RemoteAction::KeyDown {
            epoch: self.epoch,
            key,
            modifiers: mods,
        }) {
            self.forwarded_down.push(key);
            self.held_stack.push(HeldInput::Key(key));
            self.total_key_downs_forwarded += 1;
        }
    }

    fn forward_key_up(&mut self, key: PhysicalKey) {
        if let Some(pos) = self.forwarded_down.iter().position(|&k| k == key) {
            self.forwarded_down.remove(pos);
            if let Some(hpos) = self
                .held_stack
                .iter()
                .rposition(|&h| h == HeldInput::Key(key))
            {
                self.held_stack.remove(hpos);
            }
            let mut mods = self.current_modifiers();
            if key.extended {
                mods |= MODIFIER_EXTENDED;
            }
            self.outbox.push_release(RemoteAction::KeyUp {
                epoch: self.epoch,
                key,
                modifiers: mods,
            });
            self.total_key_ups_forwarded += 1;
        }
    }

    fn emit_synthetic_tap_pair(&mut self, key: PhysicalKey) {
        if self.state != CaptureState::Captured || self.forwarded_down.contains(&key) {
            return;
        }
        let mut mods = self.current_modifiers();
        if key.extended {
            mods |= MODIFIER_EXTENDED;
        }
        if self.outbox.push_normal(RemoteAction::KeyDown {
            epoch: self.epoch,
            key,
            modifiers: mods,
        }) {
            self.total_key_downs_forwarded += 1;
            self.outbox.push_release(RemoteAction::KeyUp {
                epoch: self.epoch,
                key,
                modifiers: mods,
            });
            self.total_key_ups_forwarded += 1;
        }
    }

    fn flush_pending_prefix(&mut self) {
        if let Some(prefix) = self.pending_prefix.take().filter(|prefix| {
            self.physical_down.contains(&prefix.key)
                && !self.suppressed_until_up.contains(&prefix.key)
        }) {
            self.forward_key_down(prefix.key);
        }
    }

    fn flush_deferred_single_tap(&mut self) {
        if let Some(key) = self.deferred_single_tap.take() {
            self.emit_synthetic_tap_pair(key);
        }
    }

    fn cancel_tap_candidate(&mut self, flush_deferred: bool) {
        self.tap_state = TapState::Idle;
        if flush_deferred {
            self.flush_deferred_single_tap();
        } else {
            self.deferred_single_tap = None;
        }
    }

    /// Closes remote gate, increments epoch, cancels any UNSENT normal downs (so ZERO orphaned ups
    /// are ever emitted — P-M22!), and releases all confirmed-sent keys & mouse buttons in strict
    /// unified reverse chronological order via the reserved release channel, plus zeroes all
    /// non-zero remote gamepads & rumble motors (P-H24).
    fn neutralize(&mut self, effects: &mut Vec<LocalEffect>) {
        self.epoch += 1;
        self.pending_prefix = None;
        self.deferred_single_tap = None;
        self.tap_state = TapState::Idle;

        // P-M22: Remove any UNSENT KeyDown / MouseButtonDown dropped from the normal queue so we
        // NEVER emit an orphaned KeyUp / MouseButtonUp for an event that was never sent!
        let cancelled = self
            .outbox
            .drop_stale_normal_returning_cancelled(self.epoch);
        for act in cancelled {
            match act {
                RemoteAction::KeyDown { key, .. } => {
                    if let Some(pos) = self.forwarded_down.iter().rposition(|&k| k == key) {
                        self.forwarded_down.remove(pos);
                        if let Some(hpos) = self
                            .held_stack
                            .iter()
                            .rposition(|&h| h == HeldInput::Key(key))
                        {
                            self.held_stack.remove(hpos);
                        }
                        self.total_key_downs_forwarded =
                            self.total_key_downs_forwarded.saturating_sub(1);
                    }
                }
                RemoteAction::MouseButtonDown { button, .. } => {
                    if let Some(pos) = self
                        .forwarded_mouse_buttons
                        .iter()
                        .rposition(|&b| b == button)
                    {
                        self.forwarded_mouse_buttons.remove(pos);
                        if let Some(hpos) = self
                            .held_stack
                            .iter()
                            .rposition(|&h| h == HeldInput::Mouse(button))
                        {
                            self.held_stack.remove(hpos);
                        }
                        self.total_button_downs_forwarded =
                            self.total_button_downs_forwarded.saturating_sub(1);
                    }
                }
                _ => {}
            }
        }

        // P-M22: Emit releases in EXACT unified reverse chronological order across keyboard + mouse!
        while let Some(held) = self.held_stack.pop() {
            match held {
                HeldInput::Key(key) => {
                    if let Some(pos) = self.forwarded_down.iter().rposition(|&k| k == key) {
                        self.forwarded_down.remove(pos);
                    }
                    let mut mods = self.current_modifiers();
                    if key.extended {
                        mods |= MODIFIER_EXTENDED;
                    }
                    self.outbox.push_release(RemoteAction::KeyUp {
                        epoch: self.epoch,
                        key,
                        modifiers: mods,
                    });
                    self.total_key_ups_forwarded += 1;
                }
                HeldInput::Mouse(button) => {
                    if let Some(pos) = self
                        .forwarded_mouse_buttons
                        .iter()
                        .rposition(|&b| b == button)
                    {
                        self.forwarded_mouse_buttons.remove(pos);
                    }
                    self.outbox.push_release(RemoteAction::MouseButtonUp {
                        epoch: self.epoch,
                        button,
                    });
                    self.total_button_ups_forwarded += 1;
                }
            }
        }
        self.forwarded_down.clear();
        self.forwarded_mouse_buttons.clear();

        // P-H24: Neutralize every slot that is locally non-zero OR confirmed non-zero on remote!
        for slot in 0..4usize {
            if self.gamepads[slot].is_nonzero() || self.remote_gamepad_nonzero[slot] {
                self.gamepads[slot].buttons = 0;
                self.gamepads[slot].left_trigger = 0;
                self.gamepads[slot].right_trigger = 0;
                self.gamepads[slot].axes = [0; 4];
                self.remote_gamepad_nonzero[slot] = false;
                self.outbox.push_release(RemoteAction::GamepadZero {
                    epoch: self.epoch,
                    slot: slot as u8,
                });
            }
        }
        let mut any_rumble = false;
        for r in &mut self.rumble {
            if *r != (0, 0, 0, 0) {
                *r = (0, 0, 0, 0);
                any_rumble = true;
            }
        }
        if any_rumble {
            effects.push(LocalEffect::ZeroAllRumble);
        }
        for &k in &self.physical_down {
            self.suppressed_until_up.insert(k);
        }
    }

    fn enter_captured(&mut self, effects: &mut Vec<LocalEffect>) {
        if !self.first_frame_authorized {
            return;
        }
        for &k in &self.physical_down {
            self.suppressed_until_up.insert(k);
        }
        self.active_hold_keys = None;
        self.state = CaptureState::Captured;
        self.focus_family = FocusFamily::Canvas;
        self.menu_depth = 0;
        self.bar_visible = false;
        self.bar_focused = false;
        self.canvas_focused = true;
        self.cursor_clipped = true;
        self.cursor_visible = !self.config.relative_mouse;
        effects.push(LocalEffect::HideLunarBar);
        effects.push(LocalEffect::FocusCanvas);
        effects.push(LocalEffect::ClipCursorToCanvas);
        if self.config.relative_mouse {
            effects.push(LocalEffect::HideLocalCursor);
        }
    }

    fn enter_bar_peek(&mut self, effects: &mut Vec<LocalEffect>) {
        self.neutralize(effects);
        // P-M24: Freeze the hold combo that triggered BarPeekHold until the gesture finishes!
        self.active_hold_keys = Some(self.config.hold_keys.clone());
        self.state = CaptureState::BarPeekHold;
        self.focus_family = FocusFamily::LunarBar;
        self.menu_depth = 0;
        self.cursor_clipped = false;
        self.cursor_visible = true;
        self.bar_visible = true;
        self.bar_focused = true;
        self.canvas_focused = false;
        effects.push(LocalEffect::UnclipCursor);
        effects.push(LocalEffect::ReleaseMouseCapture);
        effects.push(LocalEffect::ShowLocalCursor);
        effects.push(LocalEffect::ShowLunarBar);
        effects.push(LocalEffect::FocusLunarBar);
    }

    fn enter_local_released(
        &mut self,
        effects: &mut Vec<LocalEffect>,
        external_blur: bool,
        blur_ts: Option<u64>,
    ) {
        self.neutralize(effects);
        self.active_hold_keys = None;
        self.state = CaptureState::LocalReleased;
        if external_blur {
            self.focus_family = FocusFamily::External;
            if let Some(ts) = blur_ts {
                self.last_external_blur_ts = Some(ts);
            }
        }
        self.menu_depth = 0;
        self.cursor_clipped = false;
        self.cursor_visible = true;
        self.bar_visible = false;
        self.bar_focused = false;
        self.canvas_focused = false;
        effects.push(LocalEffect::UnclipCursor);
        effects.push(LocalEffect::ReleaseMouseCapture);
        effects.push(LocalEffect::ShowLocalCursor);
        effects.push(LocalEffect::HideLunarBar);
    }

    fn enter_stopping(&mut self, effects: &mut Vec<LocalEffect>) {
        if self.stopped_cleaned {
            return;
        }
        self.stopped_cleaned = true;
        self.neutralize(effects);
        self.active_hold_keys = None;
        self.state = CaptureState::Stopping;
        self.focus_family = FocusFamily::External;
        self.menu_depth = 0;
        self.cursor_clipped = false;
        self.cursor_visible = true;
        self.bar_visible = false;
        self.bar_focused = false;
        self.canvas_focused = false;
        effects.push(LocalEffect::ZeroAllRumble);
        effects.push(LocalEffect::UnclipCursor);
        effects.push(LocalEffect::ReleaseMouseCapture);
        effects.push(LocalEffect::ShowLocalCursor);
        effects.push(LocalEffect::HideLunarBar);
        effects.push(LocalEffect::UnregisterHooksAndDrop);
    }

    fn expire_timers(&mut self, ts_ms: u64) {
        if self.state != CaptureState::Captured {
            return;
        }
        // P-M23: When second-tap hold exceeds `tap_max_down_ms`, emit the 1st short tap FIRST,
        // THEN flush the 2nd press as a normal held modifier!
        if self.pending_prefix.is_some_and(|prefix| {
            ts_ms.saturating_sub(prefix.down_at) > self.config.tap_max_down_ms
        }) {
            if matches!(self.tap_state, TapState::SecondDown { .. }) {
                self.flush_deferred_single_tap();
            } else {
                self.deferred_single_tap = None;
            }
            self.tap_state = TapState::Idle;
            self.flush_pending_prefix();
        }
        if matches!(self.tap_state, TapState::AwaitSecondDown { first_down_at, .. } if ts_ms.saturating_sub(first_down_at) > self.config.tap_max_window_ms)
        {
            self.tap_state = TapState::Idle;
            self.flush_deferred_single_tap();
        }
    }

    pub fn reduce(&mut self, event: InputEvent) -> StepResult {
        let mut res = StepResult::default();
        if self.state == CaptureState::Stopping {
            return res;
        }

        match event {
            InputEvent::Stop { .. } => {
                self.enter_stopping(&mut res.local_effects);
            }
            InputEvent::ExternalFocusLost { ts_ms } => {
                self.enter_local_released(&mut res.local_effects, true, Some(ts_ms));
            }
            InputEvent::InternalFocusChanged { ts_ms, family } => {
                if family == FocusFamily::External {
                    self.enter_local_released(&mut res.local_effects, true, Some(ts_ms));
                } else {
                    self.focus_family = family;
                }
            }
            InputEvent::FirstFrameAuthorized { .. } => {
                self.first_frame_authorized = true;
                if self.state == CaptureState::LocalReleased
                    && self.focus_family != FocusFamily::External
                {
                    self.enter_captured(&mut res.local_effects);
                }
            }
            InputEvent::ExplicitRelease { ts_ms } => {
                self.last_release_at = Some(ts_ms);
                self.enter_local_released(&mut res.local_effects, false, None);
                res.consumed_locally = true;
            }
            InputEvent::Tick { ts_ms } => {
                self.expire_timers(ts_ms);
            }
            InputEvent::Rebind { config, .. } => {
                if config.validate().is_ok() {
                    self.config = config;
                    self.cancel_tap_candidate(false);
                    self.flush_pending_prefix();
                    // P-M24: `active_hold_keys` stays frozen while in BarPeekHold / BarMenuLocked!
                }
            }
            InputEvent::MenuOpen { .. } => {
                if matches!(
                    self.state,
                    CaptureState::BarPeekHold | CaptureState::BarMenuLocked
                ) {
                    self.menu_depth += 1;
                    self.state = CaptureState::BarMenuLocked;
                    self.focus_family = FocusFamily::LunarMenu;
                    self.bar_visible = true;
                    self.bar_focused = true;
                    res.consumed_locally = true;
                }
            }
            InputEvent::MenuClose {
                ts_ms,
                click,
                release_requested,
            } => {
                if self.state == CaptureState::BarMenuLocked {
                    if let Some(click) = click {
                        self.swallowed_clicks.insert(click);
                    }
                    res.consumed_locally = true;
                    if release_requested {
                        self.last_release_at = Some(ts_ms);
                        self.enter_local_released(&mut res.local_effects, false, None);
                    } else {
                        self.menu_depth = self.menu_depth.saturating_sub(1);
                        if self.menu_depth == 0 {
                            if self.focus_family == FocusFamily::External {
                                self.enter_local_released(&mut res.local_effects, true, None);
                            } else if self.hold_satisfied() {
                                self.state = CaptureState::BarPeekHold;
                                self.focus_family = FocusFamily::LunarBar;
                                self.bar_visible = true;
                                self.bar_focused = true;
                                res.local_effects.push(LocalEffect::FocusLunarBar);
                            } else {
                                self.enter_captured(&mut res.local_effects);
                            }
                        }
                    }
                }
            }
            InputEvent::HostRumble {
                epoch,
                slot,
                low,
                high,
                trigger_l,
                trigger_r,
            } => {
                if epoch == self.epoch && self.state == CaptureState::Captured && slot < 4 {
                    self.rumble[slot as usize] = (low, high, trigger_l, trigger_r);
                    res.local_effects.push(LocalEffect::SetRumble {
                        slot,
                        low,
                        high,
                        trigger_l,
                        trigger_r,
                    });
                }
            }
            InputEvent::GamepadInput { ts_ms, slot, state } => {
                self.expire_timers(ts_ms);
                if slot < 4 {
                    let idx = slot as usize;
                    if state.is_nonzero() {
                        self.cancel_tap_candidate(true);
                    }
                    if self.state == CaptureState::Captured {
                        self.gamepads[idx] = state;
                        if !state.is_nonzero() {
                            // P-H24: Always route gamepad zeroing over RESERVED release channel!
                            if self.remote_gamepad_nonzero[idx] {
                                self.remote_gamepad_nonzero[idx] = false;
                                self.outbox.push_release(RemoteAction::GamepadZero {
                                    epoch: self.epoch,
                                    slot,
                                });
                            }
                        } else if self.outbox.push_normal(RemoteAction::GamepadState {
                            epoch: self.epoch,
                            slot,
                            state,
                        }) {
                            self.remote_gamepad_nonzero[idx] = true;
                        }
                        res.consumed_locally = true;
                    }
                }
            }
            InputEvent::MouseMove { ts_ms, dx, dy } => {
                self.expire_timers(ts_ms);
                if self.state == CaptureState::Captured {
                    self.outbox.push_normal(RemoteAction::MouseMove {
                        epoch: self.epoch,
                        dx,
                        dy,
                    });
                    res.consumed_locally = true;
                }
            }
            InputEvent::MouseWheel {
                ts_ms,
                delta,
                horizontal,
            } => {
                self.expire_timers(ts_ms);
                if self.state == CaptureState::Captured {
                    self.cancel_tap_candidate(true);
                    self.flush_pending_prefix();
                    self.outbox.push_normal(RemoteAction::MouseWheel {
                        epoch: self.epoch,
                        delta,
                        horizontal,
                    });
                    res.consumed_locally = true;
                }
            }
            InputEvent::MouseButton {
                click_seq,
                ts_ms,
                button,
                down,
                region,
            } => {
                self.expire_timers(ts_ms);
                if down {
                    self.mouse_physically_down.insert(button);
                } else {
                    self.mouse_physically_down.remove(&button);
                }

                // P-H22: Atomic closing/recapture click handling!
                let click = (button, click_seq);
                if down {
                    self.swallowed_clicks
                        .retain(|&(b, s)| b != button || s == click_seq);
                }
                let swallowed = if down {
                    self.swallowed_clicks.contains(&click)
                } else {
                    self.swallowed_clicks.remove(&click)
                };
                if swallowed {
                    res.consumed_locally = true;
                    return res;
                }
                match self.state {
                    CaptureState::LocalReleased => {
                        // P-H23: Block same-tick ExternalFocusLost + canvas click AND require
                        // genuine foreground (focus_family != External) before recapture!
                        let blocked_by_blur = self.focus_family == FocusFamily::External
                            || self.last_external_blur_ts == Some(ts_ms);
                        if self.first_frame_authorized
                            && !blocked_by_blur
                            && down
                            && button == MouseButton::Left
                            && region == HitRegion::VideoCanvas
                        {
                            self.swallowed_clicks.insert(click);
                            self.enter_captured(&mut res.local_effects);
                            res.consumed_locally = true;
                        }
                    }
                    CaptureState::BarMenuLocked => {
                        if down && region != HitRegion::LunarBar {
                            self.swallowed_clicks.insert(click);
                            self.menu_depth = 0;
                            res.consumed_locally = true;
                            if self.focus_family == FocusFamily::External {
                                self.enter_local_released(&mut res.local_effects, true, None);
                            } else if self.hold_satisfied() {
                                self.state = CaptureState::BarPeekHold;
                                self.focus_family = FocusFamily::LunarBar;
                            } else {
                                self.enter_captured(&mut res.local_effects);
                            }
                        }
                    }
                    CaptureState::BarPeekHold => {}
                    CaptureState::Captured => {
                        self.cancel_tap_candidate(true);
                        self.flush_pending_prefix();
                        res.consumed_locally = true;
                        if down {
                            if !self.forwarded_mouse_buttons.contains(&button)
                                && self.outbox.push_normal(RemoteAction::MouseButtonDown {
                                    epoch: self.epoch,
                                    button,
                                })
                            {
                                self.forwarded_mouse_buttons.push(button);
                                self.held_stack.push(HeldInput::Mouse(button));
                                self.total_button_downs_forwarded += 1;
                            }
                        } else if let Some(pos) = self
                            .forwarded_mouse_buttons
                            .iter()
                            .position(|&b| b == button)
                        {
                            self.forwarded_mouse_buttons.remove(pos);
                            if let Some(hpos) = self
                                .held_stack
                                .iter()
                                .rposition(|&h| h == HeldInput::Mouse(button))
                            {
                                self.held_stack.remove(hpos);
                            }
                            self.outbox.push_release(RemoteAction::MouseButtonUp {
                                epoch: self.epoch,
                                button,
                            });
                            self.total_button_ups_forwarded += 1;
                        }
                    }
                    CaptureState::Stopping => {}
                }
            }
            InputEvent::Key {
                ts_ms,
                key,
                down,
                is_repeat,
                is_altgr_synthetic,
            } => {
                self.handle_key(ts_ms, key, down, is_repeat, is_altgr_synthetic, &mut res);
            }
        }
        res
    }

    fn handle_key(
        &mut self,
        ts_ms: u64,
        key: PhysicalKey,
        down: bool,
        is_repeat: bool,
        is_altgr_synthetic: bool,
        res: &mut StepResult,
    ) {
        self.expire_timers(ts_ms);

        if is_altgr_synthetic {
            if self.state == CaptureState::Captured {
                res.consumed_locally = true;
            }
            return;
        }

        let already_physically_down = self.physical_down.contains(&key);
        let is_repeat = is_repeat || (down && already_physically_down);
        if down {
            self.physical_down.insert(key);
        } else {
            self.physical_down.remove(&key);
        }

        if self.state == CaptureState::BarMenuLocked {
            if down && !is_repeat && key == PhysicalKey::ESC {
                res.consumed_locally = true;
                self.menu_depth = self.menu_depth.saturating_sub(1);
                if self.menu_depth == 0 {
                    if self.focus_family == FocusFamily::External {
                        self.enter_local_released(&mut res.local_effects, true, None);
                    } else if self.hold_satisfied() {
                        self.state = CaptureState::BarPeekHold;
                        self.focus_family = FocusFamily::LunarBar;
                        res.local_effects.push(LocalEffect::FocusLunarBar);
                    } else {
                        self.enter_captured(&mut res.local_effects);
                    }
                }
            }
            if !down {
                self.suppressed_until_up.remove(&key);
            }
            return;
        }

        if self.state == CaptureState::BarPeekHold {
            if !down {
                self.suppressed_until_up.remove(&key);
                // P-M24: Check against frozen active_hold_keys!
                if self.effective_hold_keys().contains(&key) && !self.hold_satisfied() {
                    res.consumed_locally = true;
                    self.enter_captured(&mut res.local_effects);
                }
            }
            return;
        }

        if self.state == CaptureState::LocalReleased {
            if !down {
                self.suppressed_until_up.remove(&key);
            }
            return;
        }

        // === State == Captured ===
        // 1. Physical SAS (Ctrl+Alt+Del) MUST NEVER be intercepted/swallowed!
        let is_physical_sas = down
            && key == PhysicalKey::DELETE
            && (self.physical_down.contains(&PhysicalKey::LCTRL)
                || self.physical_down.contains(&PhysicalKey::RCTRL))
            && (self.physical_down.contains(&PhysicalKey::LALT)
                || self.physical_down.contains(&PhysicalKey::RALT));
        if is_physical_sas {
            self.enter_local_released(&mut res.local_effects, true, Some(ts_ms));
            res.consumed_locally = false;
            return;
        }

        // 2. P-H21: Key ownership on UP takes priority over current system-key policy!
        //    If a key (e.g. Tab) was ALREADY forwarded down to the remote host, its matching UP
        //    MUST ALWAYS be delivered to remote even if LAlt was pressed in the meantime!
        if !down && self.forwarded_down.contains(&key) {
            res.consumed_locally = true;
            if key == self.config.release_tap_key {
                self.tap_state = TapState::Idle;
                self.pending_prefix.take_if(|p| p.key == key);
            }
            self.forward_key_up(key);
            return;
        }

        // 3. System keys policy (Win / Alt+Tab / Alt+F4) for keys NOT already owned by remote.
        if !self.config.capture_system_keys {
            let is_win = matches!(key, PhysicalKey::LWIN | PhysicalKey::RWIN);
            let alt_held = self.physical_down.contains(&PhysicalKey::LALT)
                || self.physical_down.contains(&PhysicalKey::RALT);
            let is_alt_sys = alt_held && matches!(key, PhysicalKey::TAB | PhysicalKey::F4);
            if is_win || is_alt_sys {
                res.consumed_locally = false;
                return;
            }
        }

        // 4. Suppressed keys (held across prior transition): swallow until physical up!
        if self.suppressed_until_up.contains(&key) {
            res.consumed_locally = true;
            if !down {
                self.suppressed_until_up.remove(&key);
            }
            return;
        }

        res.consumed_locally = true;

        if down {
            if !is_repeat && self.legacy_release_satisfied() {
                self.last_release_at = Some(ts_ms);
                self.enter_local_released(&mut res.local_effects, false, None);
                return;
            }

            if !is_repeat && self.hold_satisfied() {
                self.enter_bar_peek(&mut res.local_effects);
                return;
            }

            if key == self.config.release_tap_key {
                if is_repeat {
                    return;
                }
                let in_cooldown = self
                    .last_release_at
                    .is_some_and(|r| ts_ms.saturating_sub(r) < self.config.release_cooldown_ms);
                match self.tap_state {
                    TapState::Idle => {
                        if !in_cooldown {
                            self.tap_state = TapState::FirstDown { down_at: ts_ms };
                        }
                        self.pending_prefix = Some(PendingPrefix {
                            key,
                            down_at: ts_ms,
                        });
                    }
                    TapState::AwaitSecondDown {
                        first_down_at,
                        first_up_at,
                    } => {
                        let gap = ts_ms.saturating_sub(first_up_at);
                        let window = ts_ms.saturating_sub(first_down_at);
                        if !in_cooldown
                            && gap >= self.config.tap_min_gap_ms
                            && window <= self.config.tap_max_window_ms
                        {
                            self.tap_state = TapState::SecondDown {
                                first_down_at,
                                second_down_at: ts_ms,
                            };
                            self.pending_prefix = Some(PendingPrefix {
                                key,
                                down_at: ts_ms,
                            });
                        } else {
                            self.flush_deferred_single_tap();
                            if gap < self.config.tap_min_gap_ms {
                                self.tap_state = TapState::Idle;
                            } else if !in_cooldown {
                                self.tap_state = TapState::FirstDown { down_at: ts_ms };
                            } else {
                                self.tap_state = TapState::Idle;
                            }
                            self.pending_prefix = Some(PendingPrefix {
                                key,
                                down_at: ts_ms,
                            });
                        }
                    }
                    TapState::FirstDown { .. } | TapState::SecondDown { .. } => {}
                }
                return;
            }

            if self.is_prefix_key(key) && !is_repeat {
                self.cancel_tap_candidate(true);
                self.flush_pending_prefix();
                self.pending_prefix = Some(PendingPrefix {
                    key,
                    down_at: ts_ms,
                });
                return;
            }

            self.cancel_tap_candidate(true);
            self.flush_pending_prefix();
            self.forward_key_down(key);
        } else {
            if key == self.config.release_tap_key {
                match self.tap_state {
                    TapState::FirstDown { down_at } => {
                        let dur = ts_ms.saturating_sub(down_at);
                        let was_pending = self.pending_prefix.take_if(|p| p.key == key).is_some()
                            && !self.forwarded_down.contains(&key);
                        if (self.config.tap_min_down_ms..=self.config.tap_max_down_ms)
                            .contains(&dur)
                        {
                            self.tap_state = TapState::AwaitSecondDown {
                                first_down_at: down_at,
                                first_up_at: ts_ms,
                            };
                            if was_pending {
                                self.deferred_single_tap = Some(key);
                            } else {
                                self.forward_key_up(key);
                            }
                        } else {
                            self.tap_state = TapState::Idle;
                            if was_pending {
                                self.emit_synthetic_tap_pair(key);
                            } else {
                                self.forward_key_up(key);
                            }
                        }
                        return;
                    }
                    TapState::SecondDown { second_down_at, .. } => {
                        let dur = ts_ms.saturating_sub(second_down_at);
                        let was_pending = self.pending_prefix.take_if(|p| p.key == key).is_some()
                            && !self.forwarded_down.contains(&key);
                        if (self.config.tap_min_down_ms..=self.config.tap_max_down_ms)
                            .contains(&dur)
                        {
                            self.last_release_at = Some(ts_ms);
                            self.enter_local_released(&mut res.local_effects, false, None);
                        } else {
                            self.tap_state = TapState::Idle;
                            self.flush_deferred_single_tap();
                            if was_pending {
                                self.emit_synthetic_tap_pair(key);
                            } else {
                                self.forward_key_up(key);
                            }
                        }
                        return;
                    }
                    _ => {}
                }
            }

            if self.pending_prefix.is_some_and(|p| p.key == key) {
                self.pending_prefix = None;
                self.emit_synthetic_tap_pair(key);
                return;
            }

            self.forward_key_up(key);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn c2_27_menu_close_tracks_button_and_sequence() {
        for button in [MouseButton::Right, MouseButton::Middle] {
            let mut sm = captured_sm(64);
            sm.reduce(key_ev(1, PhysicalKey::LCTRL, true));
            sm.reduce(key_ev(2, PhysicalKey::LALT, true));
            sm.reduce(InputEvent::MenuOpen { ts_ms: 3 });
            sm.reduce(key_ev(4, PhysicalKey::LALT, false));
            sm.reduce(key_ev(5, PhysicalKey::LCTRL, false));
            sm.outbox.drain_all();
            sm.reduce(InputEvent::MenuClose {
                ts_ms: 6,
                click: Some((button, 44)),
                release_requested: false,
            });
            assert!(sm.gate_open());
            for click_seq in [44, 45] {
                for down in [true, false] {
                    sm.reduce(InputEvent::MouseButton {
                        ts_ms: 7,
                        button,
                        click_seq,
                        down,
                        region: HitRegion::VideoCanvas,
                    });
                }
                assert_eq!(
                    sm.outbox.drain_all().len(),
                    if click_seq == 44 { 0 } else { 2 }
                );
            }
        }
    }

    fn captured_sm(cap: usize) -> InputStateMachine {
        let mut sm = InputStateMachine::new(InputBindingConfig::default(), cap).unwrap();
        sm.reduce(InputEvent::FirstFrameAuthorized { ts_ms: 0 });
        assert_eq!(sm.state(), CaptureState::Captured);
        sm.outbox.drain_all();
        sm
    }

    fn key_ev(ts_ms: u64, key: PhysicalKey, down: bool) -> InputEvent {
        InputEvent::Key {
            ts_ms,
            key,
            down,
            is_repeat: false,
            is_altgr_synthetic: false,
        }
    }

    #[test]
    fn u_k01_hold_peek_forward_reverse_long_right_altgr_and_rebind_during_hold() {
        let mut sm = captured_sm(64);
        sm.reduce(key_ev(0, PhysicalKey::LCTRL, true));
        assert_eq!(sm.state(), CaptureState::Captured);
        assert!(sm.outbox.drain_all().is_empty());

        let r40 = sm.reduce(key_ev(40, PhysicalKey::LALT, true));
        assert_eq!(sm.state(), CaptureState::BarPeekHold);
        assert!(!sm.gate_open());
        assert!(!sm.cursor_clipped());
        assert!(r40.local_effects.contains(&LocalEffect::UnclipCursor));
        assert!(r40.local_effects.contains(&LocalEffect::ShowLunarBar));
        assert!(r40.local_effects.contains(&LocalEffect::FocusLunarBar));
        assert!(sm.outbox.drain_all().is_empty());

        // P-M24: Rebinding hold keys during active BarPeekHold MUST NOT strand the user!
        let new_cfg = InputBindingConfig {
            hold_keys: vec![PhysicalKey::RCTRL, PhysicalKey::RALT],
            ..InputBindingConfig::default()
        };
        sm.reduce(InputEvent::Rebind {
            ts_ms: 50,
            config: new_cfg,
        });
        assert_eq!(sm.state(), CaptureState::BarPeekHold);
        // Releasing original frozen LAlt MUST still exit BarPeekHold!
        let r65 = sm.reduce(key_ev(65, PhysicalKey::LALT, false));
        assert_eq!(sm.state(), CaptureState::Captured);
        assert!(sm.cursor_clipped());
        assert!(r65.local_effects.contains(&LocalEffect::HideLunarBar));
        assert!(sm.suppressed_until_up().contains(&PhysicalKey::LCTRL));
        sm.reduce(key_ev(90, PhysicalKey::LCTRL, false));
        assert!(sm.suppressed_until_up().is_empty());
        assert!(sm.outbox.drain_all().is_empty());

        // Restore default binding and test reverse order & long hold.
        sm.reduce(InputEvent::Rebind {
            ts_ms: 150,
            config: InputBindingConfig::default(),
        });
        sm.reduce(key_ev(200, PhysicalKey::LALT, true));
        sm.reduce(key_ev(220, PhysicalKey::LCTRL, true));
        assert_eq!(sm.state(), CaptureState::BarPeekHold);
        sm.reduce(key_ev(260, PhysicalKey::LCTRL, false));
        assert_eq!(sm.state(), CaptureState::Captured);
        sm.reduce(key_ev(290, PhysicalKey::LALT, false));
        assert!(sm.outbox.drain_all().is_empty());

        sm.reduce(key_ev(500, PhysicalKey::LCTRL, true));
        sm.reduce(InputEvent::Tick { ts_ms: 700 });
        let sent = sm.outbox.drain_all();
        assert_eq!(sent.len(), 1);
        assert_eq!(sm.forwarded_down(), &[PhysicalKey::LCTRL]);
        sm.reduce(key_ev(720, PhysicalKey::LALT, true));
        assert_eq!(sm.state(), CaptureState::BarPeekHold);
        assert!(sm.forwarded_down().is_empty());
        let acts = sm.outbox.drain_all();
        assert!(acts.iter().any(|a| matches!(
            a,
            RemoteAction::KeyUp {
                key: PhysicalKey::LCTRL,
                ..
            }
        )));
        sm.reduce(key_ev(750, PhysicalKey::LALT, false));
        sm.reduce(key_ev(770, PhysicalKey::LCTRL, false));

        sm.reduce(key_ev(1000, PhysicalKey::RCTRL, true));
        sm.reduce(key_ev(1020, PhysicalKey::RALT, true));
        assert_eq!(sm.state(), CaptureState::Captured);
        sm.reduce(key_ev(1040, PhysicalKey::RALT, false));
        sm.reduce(key_ev(1060, PhysicalKey::RCTRL, false));

        sm.reduce(InputEvent::Key {
            ts_ms: 1100,
            key: PhysicalKey::LCTRL,
            down: true,
            is_repeat: false,
            is_altgr_synthetic: true,
        });
        sm.reduce(key_ev(1100, PhysicalKey::RALT, true));
        assert_eq!(sm.state(), CaptureState::Captured);
        sm.check_invariants().unwrap();
    }

    #[test]
    fn u_k02_nested_menu_lock_full_closing_click_and_same_tick_blur_isolation() {
        let mut sm = captured_sm(64);
        sm.reduce(key_ev(0, PhysicalKey::LCTRL, true));
        sm.reduce(key_ev(10, PhysicalKey::LALT, true));
        assert_eq!(sm.state(), CaptureState::BarPeekHold);

        sm.reduce(InputEvent::MenuOpen { ts_ms: 20 });
        sm.reduce(InputEvent::MenuOpen { ts_ms: 30 });
        assert_eq!(sm.state(), CaptureState::BarMenuLocked);
        assert_eq!(sm.menu_depth(), 2);

        sm.reduce(key_ev(40, PhysicalKey::LALT, false));
        sm.reduce(key_ev(45, PhysicalKey::LCTRL, false));
        assert_eq!(sm.state(), CaptureState::BarMenuLocked);

        sm.reduce(key_ev(50, PhysicalKey::ESC, true));
        assert_eq!(sm.state(), CaptureState::BarMenuLocked);
        assert_eq!(sm.menu_depth(), 1);

        // P-H22: Simultaneous closing Left MouseButton(down) + MenuClose(via_click=true) at SAME tick,
        // followed by Left MouseButton(up) -> ENTIRE closing click (down AND up) must be atomically consumed
        // with ZERO remote mouse down leaked!
        sm.reduce_batch(&[
            InputEvent::MouseButton {
                click_seq: 1,
                ts_ms: 60,
                button: MouseButton::Left,
                down: true,
                region: HitRegion::VideoCanvas,
            },
            InputEvent::MenuClose {
                ts_ms: 60,
                click: Some((MouseButton::Left, 1)),
                release_requested: false,
            },
        ]);
        assert_eq!(sm.state(), CaptureState::Captured);
        assert_eq!(sm.menu_depth(), 0);
        assert!(
            sm.forwarded_mouse_buttons().is_empty(),
            "P-H22: closing click down must NOT leak to remote!"
        );
        sm.reduce(InputEvent::MouseButton {
            click_seq: 1,
            ts_ms: 65,
            button: MouseButton::Left,
            down: false,
            region: HitRegion::VideoCanvas,
        });
        assert!(
            sm.outbox.drain_all().is_empty(),
            "P-H22: full menu closing click down+up must produce ZERO remote actions"
        );

        // P-H23: Same-tick ExternalFocusLost + VideoCanvas click MUST NOT recapture!
        sm.reduce_batch(&[
            InputEvent::MouseButton {
                click_seq: 1,
                ts_ms: 80,
                button: MouseButton::Left,
                down: true,
                region: HitRegion::VideoCanvas,
            },
            InputEvent::ExternalFocusLost { ts_ms: 80 },
        ]);
        assert_eq!(sm.state(), CaptureState::LocalReleased);
        assert_eq!(sm.focus_family(), FocusFamily::External);
        // Clicking while still External MUST stay LocalReleased!
        sm.reduce(InputEvent::MouseButton {
            click_seq: 1,
            ts_ms: 85,
            button: MouseButton::Left,
            down: true,
            region: HitRegion::VideoCanvas,
        });
        assert_eq!(sm.state(), CaptureState::LocalReleased);
        // Only after genuine foreground restoration + fresh click does recapture occur!
        sm.reduce(InputEvent::InternalFocusChanged {
            ts_ms: 90,
            family: FocusFamily::Canvas,
        });
        sm.reduce(InputEvent::MouseButton {
            click_seq: 1,
            ts_ms: 95,
            button: MouseButton::Left,
            down: true,
            region: HitRegion::VideoCanvas,
        });
        sm.reduce(InputEvent::MouseButton {
            click_seq: 1,
            ts_ms: 98,
            button: MouseButton::Left,
            down: false,
            region: HitRegion::VideoCanvas,
        });
        assert_eq!(sm.state(), CaptureState::Captured);

        // Simultaneous MenuOpen and hold release -> MenuOpen wins!
        sm.reduce(key_ev(100, PhysicalKey::LCTRL, true));
        sm.reduce(key_ev(110, PhysicalKey::LALT, true));
        sm.reduce_batch(&[
            key_ev(120, PhysicalKey::LALT, false),
            InputEvent::MenuOpen { ts_ms: 120 },
        ]);
        assert_eq!(sm.state(), CaptureState::BarMenuLocked);
        sm.reduce(key_ev(130, PhysicalKey::LALT, true));
        sm.reduce(InputEvent::MenuClose {
            ts_ms: 140,
            click: None,
            release_requested: false,
        });
        assert_eq!(sm.state(), CaptureState::BarPeekHold);
        sm.check_invariants().unwrap();
    }

    #[test]
    fn u_k03_double_tap_exact_boundaries_cooldown_negatives_and_second_tap_hold_flush() {
        for (second_down, expect_release) in [(349u64, true), (350, true), (351, false)] {
            let mut sm = captured_sm(64);
            sm.reduce(key_ev(0, PhysicalKey::LCTRL, true));
            sm.reduce(key_ev(50, PhysicalKey::LCTRL, false));
            sm.reduce(key_ev(second_down, PhysicalKey::LCTRL, true));
            sm.reduce(key_ev(second_down + 50, PhysicalKey::LCTRL, false));
            assert_eq!(sm.state() == CaptureState::LocalReleased, expect_release);
        }

        for (dur, expect_release) in [(19u64, false), (20, true), (180, true), (181, false)] {
            let mut sm = captured_sm(64);
            sm.reduce(key_ev(0, PhysicalKey::LCTRL, true));
            sm.reduce(key_ev(dur, PhysicalKey::LCTRL, false));
            let d2 = dur + 40;
            sm.reduce(key_ev(d2, PhysicalKey::LCTRL, true));
            sm.reduce(key_ev(d2 + dur, PhysicalKey::LCTRL, false));
            assert_eq!(sm.state() == CaptureState::LocalReleased, expect_release);
        }

        for (gap, expect_release) in [(29u64, false), (30, true)] {
            let mut sm = captured_sm(64);
            sm.reduce(key_ev(0, PhysicalKey::LCTRL, true));
            sm.reduce(key_ev(50, PhysicalKey::LCTRL, false));
            sm.reduce(key_ev(50 + gap, PhysicalKey::LCTRL, true));
            sm.reduce(key_ev(100 + gap, PhysicalKey::LCTRL, false));
            assert_eq!(sm.state() == CaptureState::LocalReleased, expect_release);
        }

        // P-M23: 0ms LCtrl↓, 50ms LCtrl↑, 100ms LCtrl↓, 281ms Tick -> MUST emit 1st short tap
        // (LCtrl↓ + LCtrl↑) BEFORE emitting 2nd LCtrl↓ hold!
        let mut sm23 = captured_sm(64);
        sm23.reduce(key_ev(0, PhysicalKey::LCTRL, true));
        sm23.reduce(key_ev(50, PhysicalKey::LCTRL, false));
        sm23.reduce(key_ev(100, PhysicalKey::LCTRL, true));
        sm23.reduce(InputEvent::Tick { ts_ms: 281 });
        let out23 = sm23.outbox.drain_all();
        assert_eq!(
            out23.len(),
            3,
            "P-M23 expected [Down, Up, Down], got {out23:?}"
        );
        assert!(matches!(
            out23[0],
            RemoteAction::KeyDown {
                key: PhysicalKey::LCTRL,
                ..
            }
        ));
        assert!(matches!(
            out23[1],
            RemoteAction::KeyUp {
                key: PhysicalKey::LCTRL,
                ..
            }
        ));
        assert!(matches!(
            out23[2],
            RemoteAction::KeyDown {
                key: PhysicalKey::LCTRL,
                ..
            }
        ));
        assert_eq!(sm23.forwarded_down(), &[PhysicalKey::LCTRL]);
        sm23.check_invariants().unwrap();

        for (cooldown_dt, expect_second_release) in [(249u64, false), (250, true)] {
            let mut sm = captured_sm(64);
            sm.reduce(key_ev(0, PhysicalKey::LCTRL, true));
            sm.reduce(key_ev(50, PhysicalKey::LCTRL, false));
            sm.reduce(key_ev(100, PhysicalKey::LCTRL, true));
            sm.reduce(key_ev(150, PhysicalKey::LCTRL, false));
            assert_eq!(sm.state(), CaptureState::LocalReleased);

            sm.reduce(InputEvent::MouseButton {
                click_seq: 1,
                ts_ms: 200,
                button: MouseButton::Left,
                down: true,
                region: HitRegion::VideoCanvas,
            });
            sm.reduce(InputEvent::MouseButton {
                click_seq: 1,
                ts_ms: 210,
                button: MouseButton::Left,
                down: false,
                region: HitRegion::VideoCanvas,
            });
            assert_eq!(sm.state(), CaptureState::Captured);

            let t0 = 150 + cooldown_dt;
            sm.reduce(key_ev(t0, PhysicalKey::LCTRL, true));
            sm.reduce(key_ev(t0 + 50, PhysicalKey::LCTRL, false));
            sm.reduce(key_ev(t0 + 100, PhysicalKey::LCTRL, true));
            sm.reduce(key_ev(t0 + 150, PhysicalKey::LCTRL, false));
            assert_eq!(
                sm.state() == CaptureState::LocalReleased,
                expect_second_release
            );
        }
    }

    #[test]
    fn u_k04_p_m22_p_h24_unified_reverse_neutralization_no_orphan_ups_and_reserved_gamepad_zero() {
        for trigger in ["hold", "blur", "stop"] {
            let mut sm = captured_sm(4);
            // Send W↓, LShift↓, LMB↓, Gamepad non-zero and DRAIN them to confirm transmission!
            sm.reduce(key_ev(10, PhysicalKey::KEY_W, true));
            sm.reduce(key_ev(20, PhysicalKey::LSHIFT, true));
            sm.reduce(InputEvent::MouseButton {
                click_seq: 1,
                ts_ms: 30,
                button: MouseButton::Left,
                down: true,
                region: HitRegion::VideoCanvas,
            });
            sm.reduce(InputEvent::GamepadInput {
                ts_ms: 40,
                slot: 0,
                state: GamepadState {
                    connected: true,
                    buttons: 0x1000,
                    left_trigger: 200,
                    right_trigger: 0,
                    axes: [15_000, -10_000, 0, 0],
                },
            });
            let sent = sm.outbox.drain_all();
            assert_eq!(
                sent.len(),
                4,
                "all 4 downs must be confirmed sent before saturation"
            );

            sm.reduce(InputEvent::HostRumble {
                epoch: sm.epoch(),
                slot: 0,
                low: 40_000,
                high: 20_000,
                trigger_l: 0,
                trigger_r: 0,
            });
            // Now completely saturate normal queue with mouse moves!
            for i in 0..10 {
                sm.reduce(InputEvent::MouseMove {
                    ts_ms: 41 + i,
                    dx: 1,
                    dy: 1,
                });
            }
            assert!(sm.outbox.dropped_normal > 0);

            match trigger {
                "hold" => {
                    sm.reduce(key_ev(60, PhysicalKey::LCTRL, true));
                    sm.reduce(key_ev(70, PhysicalKey::LALT, true));
                }
                "blur" => {
                    sm.reduce(InputEvent::ExternalFocusLost { ts_ms: 60 });
                    sm.reduce(InputEvent::ExternalFocusLost { ts_ms: 65 });
                }
                "stop" => {
                    sm.reduce(InputEvent::Stop { ts_ms: 60 });
                    sm.reduce(InputEvent::Stop { ts_ms: 65 });
                }
                _ => unreachable!(),
            }

            // P-M22: Exact unified reverse chronological order: LMB↑ -> LShift↑ -> W↑ -> GamepadZero!
            let releases = sm.outbox.drain_all();
            assert_eq!(
                releases.len(),
                4,
                "{trigger}: expected exact 4 releases, got {releases:?}"
            );
            assert!(matches!(
                releases[0],
                RemoteAction::MouseButtonUp {
                    button: MouseButton::Left,
                    ..
                }
            ));
            assert!(matches!(
                releases[1],
                RemoteAction::KeyUp {
                    key: PhysicalKey::LSHIFT,
                    ..
                }
            ));
            assert!(matches!(
                releases[2],
                RemoteAction::KeyUp {
                    key: PhysicalKey::KEY_W,
                    ..
                }
            ));
            assert!(matches!(
                releases[3],
                RemoteAction::GamepadZero { slot: 0, .. }
            ));
            assert_eq!(sm.total_key_downs_forwarded, sm.total_key_ups_forwarded);
            assert_eq!(
                sm.total_button_downs_forwarded,
                sm.total_button_ups_forwarded
            );
            sm.check_invariants().unwrap();
        }

        // P-M22: Unsent W↓ still sitting in normal queue when blur occurs MUST be cancelled with ZERO orphaned W↑!
        let mut sm_unsent = captured_sm(4);
        sm_unsent.reduce(key_ev(10, PhysicalKey::KEY_W, true));
        // Deliberately DO NOT drain outbox before blur!
        sm_unsent.reduce(InputEvent::ExternalFocusLost { ts_ms: 20 });
        let out = sm_unsent.outbox.drain_all();
        assert!(
            out.is_empty(),
            "P-M22: unsent W↓ cancelled on blur must emit ZERO orphaned W↑, got {out:?}"
        );
        sm_unsent.check_invariants().unwrap();

        // P-H24: Non-zero gamepad confirmed sent -> normal queue saturated -> gamepad zeroing MUST
        // use reserved release channel and NEVER be dropped!
        let mut sm_pad = captured_sm(2);
        sm_pad.reduce(InputEvent::GamepadInput {
            ts_ms: 10,
            slot: 1,
            state: GamepadState {
                connected: true,
                buttons: 0x0010,
                left_trigger: 128,
                right_trigger: 0,
                axes: [12_000, 0, 0, 0],
            },
        });
        assert_eq!(sm_pad.outbox.drain_all().len(), 1);
        // Saturate normal queue
        for i in 0..5 {
            sm_pad.reduce(InputEvent::MouseMove {
                ts_ms: 11 + i,
                dx: 5,
                dy: 0,
            });
        }
        assert!(sm_pad.outbox.dropped_normal > 0);
        // Return gamepad to zero while normal queue is 100% full!
        sm_pad.reduce(InputEvent::GamepadInput {
            ts_ms: 20,
            slot: 1,
            state: GamepadState {
                connected: true,
                ..Default::default()
            },
        });
        let acts = sm_pad.outbox.drain_all();
        assert!(
            acts.iter()
                .any(|a| matches!(a, RemoteAction::GamepadZero { slot: 1, .. })),
            "P-H24: gamepad zeroing must survive full normal queue via reserved release channel"
        );
        sm_pad.check_invariants().unwrap();
    }

    #[test]
    fn u_k05_p_h21_recapture_regions_extended_vk_sas_and_system_key_ownership() {
        // P-H21: capture_system_keys = false -> Tab↓ forwarded -> LAlt↓ -> Tab↑ MUST STILL forward Tab↑!
        let cfg = InputBindingConfig {
            capture_system_keys: false,
            ..InputBindingConfig::default()
        };
        let mut sm_sys = InputStateMachine::new(cfg, 64).unwrap();
        sm_sys.reduce(InputEvent::FirstFrameAuthorized { ts_ms: 0 });
        sm_sys.reduce(key_ev(10, PhysicalKey::TAB, true));
        sm_sys.reduce(key_ev(20, PhysicalKey::LALT, true));
        sm_sys.reduce(key_ev(30, PhysicalKey::TAB, false));
        let acts = sm_sys.outbox.drain_all();
        assert!(
            acts.iter().any(|a| matches!(
                a,
                RemoteAction::KeyUp {
                    key: PhysicalKey::TAB,
                    ..
                }
            )),
            "P-H21: already-forwarded Tab↓ MUST deliver Tab↑ even when LAlt is held with capture_system_keys=false"
        );
        assert!(sm_sys.forwarded_down().is_empty());
        sm_sys.check_invariants().unwrap();

        let mut sm = InputStateMachine::new(InputBindingConfig::default(), 64).unwrap();
        assert_eq!(sm.state(), CaptureState::LocalReleased);

        sm.reduce(InputEvent::FirstFrameAuthorized { ts_ms: 1 });
        sm.reduce(InputEvent::ExplicitRelease { ts_ms: 2 });
        for bad_region in [
            HitRegion::TitleBar,
            HitRegion::Letterbox,
            HitRegion::Outside,
        ] {
            sm.reduce(InputEvent::MouseButton {
                click_seq: 1,
                ts_ms: 10,
                button: MouseButton::Left,
                down: true,
                region: bad_region,
            });
            assert_eq!(sm.state(), CaptureState::LocalReleased);
        }

        let d = sm.reduce(InputEvent::MouseButton {
            click_seq: 1,
            ts_ms: 20,
            button: MouseButton::Left,
            down: true,
            region: HitRegion::VideoCanvas,
        });
        assert!(d.consumed_locally);
        assert_eq!(sm.state(), CaptureState::Captured);
        let u = sm.reduce(InputEvent::MouseButton {
            click_seq: 1,
            ts_ms: 30,
            button: MouseButton::Left,
            down: false,
            region: HitRegion::VideoCanvas,
        });
        assert!(u.consumed_locally);
        assert!(sm.outbox.drain_all().is_empty());

        sm.reduce(key_ev(40, PhysicalKey::ENTER, true));
        sm.reduce(key_ev(50, PhysicalKey::ENTER, false));
        sm.reduce(key_ev(60, PhysicalKey::NUMPAD_ENTER, true));
        sm.reduce(key_ev(70, PhysicalKey::NUMPAD_ENTER, false));
        let acts = sm.outbox.drain_all();
        assert!(
            matches!(acts[0], RemoteAction::KeyDown { key: PhysicalKey::ENTER, modifiers, .. } if (modifiers & MODIFIER_EXTENDED) == 0)
        );
        assert!(
            matches!(acts[2], RemoteAction::KeyDown { key: PhysicalKey::NUMPAD_ENTER, modifiers, .. } if (modifiers & MODIFIER_EXTENDED) != 0)
        );

        sm.reduce(key_ev(100, PhysicalKey::RCTRL, true));
        sm.reduce(key_ev(110, PhysicalKey::RALT, true));
        let sas = sm.reduce(key_ev(120, PhysicalKey::DELETE, true));
        assert!(!sas.consumed_locally);
        assert_eq!(sm.state(), CaptureState::LocalReleased);
        sm.check_invariants().unwrap();
    }

    #[test]
    fn u_k07_ten_thousand_randomized_sequences_including_system_keys_seed_4d443330() {
        let mut rng: u64 = 0x4D44_3330;
        let mut next_u64 = || -> u64 {
            rng = rng.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = rng;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        };

        // Include real system keys (Tab, F4, LWin, RWin, Delete) in fuzz pool (Section 13 U-K07)!
        let keys = [
            PhysicalKey::LCTRL,
            PhysicalKey::LALT,
            PhysicalKey::RCTRL,
            PhysicalKey::RALT,
            PhysicalKey::KEY_W,
            PhysicalKey::KEY_C,
            PhysicalKey::LSHIFT,
            PhysicalKey::ESC,
            PhysicalKey::TAB,
            PhysicalKey::F4,
            PhysicalKey::LWIN,
            PhysicalKey::DELETE,
            PhysicalKey::ENTER,
            PhysicalKey::NUMPAD_ENTER,
        ];

        for seq_idx in 0..10_000u32 {
            let cfg = InputBindingConfig {
                capture_system_keys: (seq_idx % 2) == 0,
                ..InputBindingConfig::default()
            };
            let mut sm = InputStateMachine::new(cfg.clone(), 32).unwrap();
            let mut ts = 0u64;
            let mut history = Vec::with_capacity(100);
            sm.reduce(InputEvent::FirstFrameAuthorized { ts_ms: 0 });
            sm.check_invariants()
                .unwrap_or_else(|e| panic!("seed=0x4D443330 seq={seq_idx} init: {e}"));

            for step in 0..100u32 {
                ts += (next_u64() % 90) + 1;
                let choice = next_u64() % 18;
                let ev = match choice {
                    0..=7 => InputEvent::Key {
                        ts_ms: ts,
                        key: keys[(next_u64() as usize) % keys.len()],
                        down: (next_u64() & 1) == 0,
                        is_repeat: (next_u64() % 7) == 0,
                        is_altgr_synthetic: (next_u64() % 19) == 0,
                    },
                    8 | 9 => InputEvent::MouseButton {
                        click_seq: 1,
                        ts_ms: ts,
                        button: if (next_u64() & 1) == 0 {
                            MouseButton::Left
                        } else {
                            MouseButton::Right
                        },
                        down: (next_u64() & 1) == 0,
                        region: match next_u64() % 4 {
                            0 => HitRegion::VideoCanvas,
                            1 => HitRegion::TitleBar,
                            2 => HitRegion::Letterbox,
                            _ => HitRegion::LunarBar,
                        },
                    },
                    10 => InputEvent::MouseMove {
                        ts_ms: ts,
                        dx: ((next_u64() % 200) as i32) - 100,
                        dy: ((next_u64() % 200) as i32) - 100,
                    },
                    11 => InputEvent::MenuOpen { ts_ms: ts },
                    12 => InputEvent::MenuClose {
                        ts_ms: ts,
                        click: ((next_u64() & 1) == 0).then_some((MouseButton::Left, 1)),
                        release_requested: (next_u64() % 5) == 0,
                    },
                    13 => InputEvent::ExternalFocusLost { ts_ms: ts },
                    14 => InputEvent::InternalFocusChanged {
                        ts_ms: ts,
                        family: FocusFamily::Canvas,
                    },
                    15 => InputEvent::Tick { ts_ms: ts },
                    16 => InputEvent::GamepadInput {
                        ts_ms: ts,
                        slot: (next_u64() % 4) as u8,
                        state: GamepadState {
                            connected: true,
                            buttons: (next_u64() & 0xFFFF) as u16,
                            left_trigger: (next_u64() & 0xFF) as u8,
                            right_trigger: (next_u64() & 0xFF) as u8,
                            axes: [(next_u64() as i16), 0, 0, 0],
                        },
                    },
                    _ => InputEvent::ExplicitRelease { ts_ms: ts },
                };
                history.push(ev.clone());
                sm.reduce(ev);
                if (step % 4) == 0 {
                    // Simulate live single-sender draining periodically!
                    let _ = sm.outbox.drain_all();
                }
                if let Err(err) = sm.check_invariants() {
                    // Delta-minimize failing sequence for deterministic repro!
                    let mut minimal = history.clone();
                    let mut i = 0;
                    while i < minimal.len() {
                        let mut cand = minimal.clone();
                        cand.remove(i);
                        let mut test_sm = InputStateMachine::new(cfg.clone(), 32).unwrap();
                        test_sm.reduce(InputEvent::FirstFrameAuthorized { ts_ms: 0 });
                        let mut fails = false;
                        for (k, e) in cand.iter().cloned().enumerate() {
                            test_sm.reduce(e);
                            if (k % 4) == 0 {
                                let _ = test_sm.outbox.drain_all();
                            }
                            if test_sm.check_invariants().is_err() {
                                fails = true;
                                break;
                            }
                        }
                        if fails {
                            minimal = cand;
                        } else {
                            i += 1;
                        }
                    }
                    panic!(
                        "U-K07 invariant failure seed=0x4D443330 seq={seq_idx} step={step}: {err}\nminimal repro len={}: {:?}",
                        minimal.len(),
                        minimal
                    );
                }
            }
            sm.reduce(InputEvent::Stop { ts_ms: ts + 10 });
            sm.check_invariants()
                .unwrap_or_else(|e| panic!("seed=0x4D443330 seq={seq_idx} final stop: {e}"));
            assert!(sm.forwarded_down().is_empty());
            assert!(sm.forwarded_mouse_buttons().is_empty());
        }
    }
}
