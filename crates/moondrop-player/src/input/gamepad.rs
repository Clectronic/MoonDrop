//! Multi-gamepad manager (XInput 0..3 + optional WGI backend with strict entity deduplication,
//! backend transition updates (`U-K06`), hot-plug arrival/neutralize-before-unplug, rumble routing,
//! and stale-epoch filtering — `U-K06`).

use crate::input::state_machine::GamepadState;
use windows::Win32::UI::Input::XboxController::{
    XINPUT_STATE, XINPUT_VIBRATION, XInputGetState, XInputSetState,
};

/// Controller backend source for single-entity deduplication.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GamepadBackendKind {
    XInput,
    WindowsGamingInput,
}

/// Raw reading returned by an XInput or WGI poller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RawGamepadReading {
    /// Stable hardware entity ID used to prevent binding the same physical controller twice.
    pub entity_id: u64,
    pub backend: GamepadBackendKind,
    pub slot_hint: u8,
    pub buttons: u16,
    pub left_trigger: u8,
    pub right_trigger: u8,
    pub left_x: i16,
    pub left_y: i16,
    pub right_x: i16,
    pub right_y: i16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GamepadHostEvent {
    Arrival {
        slot: u8,
        active_mask: u16,
    },
    State {
        slot: u8,
        active_mask: u16,
        state: GamepadState,
    },
    /// Hot-unplug ALWAYS neutralizes axes/buttons BEFORE removing the slot bit from `active_mask`!
    RemovalNeutralize {
        slot: u8,
        active_mask_with_slot: u16,
    },
    RemovalComplete {
        slot: u8,
        active_mask_without_slot: u16,
    },
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RumbleCommand {
    pub slot: u8,
    pub backend: GamepadBackendKind,
    pub low_u16: u16,
    pub high_u16: u16,
    pub trigger_l_u16: u16,
    pub trigger_r_u16: u16,
    pub low_norm: f64,
    pub high_norm: f64,
}

fn apply_deadzone(value: i16, deadzone: i16) -> i16 {
    if i32::from(value).abs() < i32::from(deadzone) {
        0
    } else {
        value
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct TrackedSlot {
    entity_id: Option<u64>,
    backend: Option<GamepadBackendKind>,
    last_state: GamepadState,
}

/// Manages 4 gamepad slots (`0..=3`), deduplicating XInput vs WGI entities, tracking
/// `active_gamepad_mask`, updating slot backend on WGI<->XInput transitions, enforcing capture
/// isolation, and routing epoch-checked rumble.
pub struct GamepadManager {
    slots: [TrackedSlot; 4],
    active_mask: u16,
    deadzone_left: i16,
    deadzone_right: i16,
    epoch: u64,
}

impl Default for GamepadManager {
    fn default() -> Self {
        Self::new(7849, 8689)
    }
}

impl GamepadManager {
    pub fn new(deadzone_left: i16, deadzone_right: i16) -> Self {
        Self {
            slots: [TrackedSlot::default(); 4],
            active_mask: 0,
            deadzone_left,
            deadzone_right,
            epoch: 1,
        }
    }

    pub fn active_mask(&self) -> u16 {
        self.active_mask
    }

    pub fn set_epoch(&mut self, epoch: u64) {
        self.epoch = epoch;
    }

    pub fn slot_backend(&self, slot: u8) -> Option<GamepadBackendKind> {
        self.slots.get(usize::from(slot)).and_then(|s| s.backend)
    }

    /// Reconciles raw readings from XInput and/or WGI, preferring XInput for duplicate `entity_id`
    /// and updating the tracked backend when an existing slot switches between WGI and XInput (U-K06)!
    pub fn poll_readings(
        &mut self,
        readings: &[RawGamepadReading],
        gate_open: bool,
    ) -> Vec<GamepadHostEvent> {
        let mut events = Vec::new();
        let mut deduped: Vec<RawGamepadReading> = Vec::new();
        for &r in readings {
            if let Some(existing) = deduped.iter_mut().find(|e| e.entity_id == r.entity_id) {
                if existing.backend != GamepadBackendKind::XInput
                    && r.backend == GamepadBackendKind::XInput
                {
                    *existing = r;
                }
            } else {
                deduped.push(r);
            }
        }

        // 1. Detect removals: neutralize BEFORE clearing bit in `active_mask`!
        for slot in 0..4usize {
            if let Some(ent) = self.slots[slot].entity_id
                && !deduped.iter().any(|r| r.entity_id == ent)
            {
                let old_mask = self.active_mask;
                events.push(GamepadHostEvent::RemovalNeutralize {
                    slot: slot as u8,
                    active_mask_with_slot: old_mask,
                });
                self.active_mask &= !(1u16 << slot);
                self.slots[slot] = TrackedSlot::default();
                events.push(GamepadHostEvent::RemovalComplete {
                    slot: slot as u8,
                    active_mask_without_slot: self.active_mask,
                });
            }
        }

        // 2. Arrivals, backend updates (WGI <-> XInput), and state updates.
        for r in deduped {
            let slot = if let Some(s) = self
                .slots
                .iter()
                .position(|t| t.entity_id == Some(r.entity_id))
            {
                // P-H24 / U-K06: Always update active backend when slot transitions WGI -> XInput!
                self.slots[s].backend = Some(r.backend);
                s
            } else {
                let preferred = usize::from(r.slot_hint);
                let chosen = if preferred < 4 && self.slots[preferred].entity_id.is_none() {
                    preferred
                } else if let Some(free) = self.slots.iter().position(|t| t.entity_id.is_none()) {
                    free
                } else {
                    continue;
                };
                self.slots[chosen].entity_id = Some(r.entity_id);
                self.slots[chosen].backend = Some(r.backend);
                self.active_mask |= 1u16 << chosen;
                events.push(GamepadHostEvent::Arrival {
                    slot: chosen as u8,
                    active_mask: self.active_mask,
                });
                chosen
            };

            let state = GamepadState {
                connected: true,
                buttons: r.buttons,
                left_trigger: r.left_trigger,
                right_trigger: r.right_trigger,
                axes: [
                    apply_deadzone(r.left_x, self.deadzone_left),
                    apply_deadzone(r.left_y, self.deadzone_left),
                    apply_deadzone(r.right_x, self.deadzone_right),
                    apply_deadzone(r.right_y, self.deadzone_right),
                ],
            };
            if gate_open && state != self.slots[slot].last_state {
                self.slots[slot].last_state = state;
                events.push(GamepadHostEvent::State {
                    slot: slot as u8,
                    active_mask: self.active_mask,
                    state,
                });
            }
        }
        events
    }

    /// Routes host rumble to the active slot backend, rejecting stale epochs or isolated states.
    #[allow(clippy::too_many_arguments)]
    pub fn route_rumble(
        &self,
        epoch: u64,
        gate_open: bool,
        slot: u8,
        low: u16,
        high: u16,
        trigger_l: u16,
        trigger_r: u16,
    ) -> Option<RumbleCommand> {
        if epoch != self.epoch || !gate_open || slot >= 4 {
            return None;
        }
        let backend = self.slots[usize::from(slot)].backend?;
        Some(RumbleCommand {
            slot,
            backend,
            low_u16: low,
            high_u16: high,
            trigger_l_u16: trigger_l,
            trigger_r_u16: trigger_r,
            low_norm: f64::from(low) / 65_535.0,
            high_norm: f64::from(high) / 65_535.0,
        })
    }

    /// Produces zero-rumble commands for every connected slot on blur / release / disconnect.
    pub fn zero_all_rumble(&self) -> Vec<RumbleCommand> {
        let mut out = Vec::new();
        for (idx, s) in self.slots.iter().enumerate() {
            if let Some(backend) = s.backend {
                out.push(RumbleCommand {
                    slot: idx as u8,
                    backend,
                    low_u16: 0,
                    high_u16: 0,
                    trigger_l_u16: 0,
                    trigger_r_u16: 0,
                    low_norm: 0.0,
                    high_norm: 0.0,
                });
            }
        }
        out
    }
}

/// Reads all currently connected physical XInput controllers (`0..=3`) on Windows.
pub fn poll_live_xinput() -> Vec<RawGamepadReading> {
    let mut out = Vec::new();
    for slot in 0..4u32 {
        let mut st = XINPUT_STATE::default();
        if unsafe { XInputGetState(slot, &mut st) } == 0 {
            let gp = st.Gamepad;
            out.push(RawGamepadReading {
                entity_id: u64::from(slot) + 1,
                backend: GamepadBackendKind::XInput,
                slot_hint: slot as u8,
                buttons: gp.wButtons.0,
                left_trigger: gp.bLeftTrigger,
                right_trigger: gp.bRightTrigger,
                left_x: gp.sThumbLX,
                left_y: gp.sThumbLY,
                right_x: gp.sThumbRX,
                right_y: gp.sThumbRY,
            });
        }
    }
    out
}

/// Applies rumble directly to a live XInput controller slot (`0..=3`).
pub fn apply_live_xinput_rumble(slot: u8, low: u16, high: u16) -> u32 {
    if slot >= 4 {
        return 1167;
    }
    let vib = XINPUT_VIBRATION {
        wLeftMotorSpeed: low,
        wRightMotorSpeed: high,
    };
    unsafe { XInputSetState(u32::from(slot), &vib) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn u_k06_gamepad_slots_0_3_dedup_wgi_to_xinput_backend_switch_hotplug_and_rumble() {
        let mut mgr = GamepadManager::default();
        mgr.set_epoch(7);

        // First arrive on WGI ONLY!
        let wgi_pad = RawGamepadReading {
            entity_id: 100,
            backend: GamepadBackendKind::WindowsGamingInput,
            slot_hint: 0,
            buttons: 0x1000,
            left_trigger: 128,
            right_trigger: 0,
            left_x: 20_000,
            left_y: 100,
            right_x: 0,
            right_y: 0,
        };
        let _ = mgr.poll_readings(&[wgi_pad], true);
        assert_eq!(
            mgr.slot_backend(0),
            Some(GamepadBackendKind::WindowsGamingInput)
        );
        assert_eq!(
            mgr.route_rumble(7, true, 0, 10_000, 10_000, 0, 0)
                .unwrap()
                .backend,
            GamepadBackendKind::WindowsGamingInput
        );

        // Now BOTH WGI and XInput report entity 100 + entity 200 on slot 3:
        // Slot 0 MUST transition its backend to XInput so rumble routes to XInput (U-K06)!
        let xinput_pad0 = RawGamepadReading {
            backend: GamepadBackendKind::XInput,
            ..wgi_pad
        };
        let pad3 = RawGamepadReading {
            entity_id: 200,
            backend: GamepadBackendKind::XInput,
            slot_hint: 3,
            buttons: 0x2000,
            left_trigger: 0,
            right_trigger: 255,
            left_x: 0,
            left_y: 0,
            right_x: -30_000,
            right_y: 0,
        };
        let evs = mgr.poll_readings(&[wgi_pad, xinput_pad0, pad3], true);
        assert_eq!(mgr.active_mask(), 0b1001);
        assert_eq!(
            evs.iter()
                .filter(|e| matches!(e, GamepadHostEvent::Arrival { .. }))
                .count(),
            1,
            "entity 100 already arrived; only entity 200 arrives now"
        );
        assert_eq!(
            mgr.route_rumble(7, true, 0, 20_000, 10_000, 0, 0)
                .unwrap()
                .backend,
            GamepadBackendKind::XInput,
            "U-K06: WGI->XInput transition must update existing slot's backend for rumble routing!"
        );

        let r = mgr.route_rumble(7, true, 3, 65_535, 32_768, 0, 0).unwrap();
        assert_eq!(r.backend, GamepadBackendKind::XInput);
        assert!((r.low_norm - 1.0).abs() < 1e-6);
        assert!(mgr.route_rumble(6, true, 3, 1000, 1000, 0, 0).is_none());
        assert!(mgr.route_rumble(7, false, 3, 1000, 1000, 0, 0).is_none());

        let evs2 = mgr.poll_readings(&[pad3], true);
        assert_eq!(mgr.active_mask(), 0b1000);
        assert!(matches!(
            evs2[0],
            GamepadHostEvent::RemovalNeutralize {
                slot: 0,
                active_mask_with_slot: 0b1001
            }
        ));
        assert!(matches!(
            evs2[1],
            GamepadHostEvent::RemovalComplete {
                slot: 0,
                active_mask_without_slot: 0b1000
            }
        ));

        let zeros = mgr.zero_all_rumble();
        assert_eq!(zeros.len(), 1);
        assert_eq!(zeros[0].slot, 3);
        assert_eq!((zeros[0].low_u16, zeros[0].high_u16), (0, 0));
    }
}
