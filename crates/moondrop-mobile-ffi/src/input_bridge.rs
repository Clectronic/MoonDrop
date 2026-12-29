//! Translates C ABI `MdInput` records into `moondrop_stream_core::input::MultiSourceInput`
//! events with strict key/button/gamepad/multi-source ownership and neutralization.

use crate::abi::{
    MdInput, MD_ABS, MD_ACTION, MD_AXIS, MD_BUTTON, MD_HID, MD_KEY, MD_NEUTRAL, MD_PAD, MD_REL,
    MD_SCROLL,
};
use moondrop_stream_core::input::{
    GamepadState, HitRegion, InputDevice, InputEvent, InputSource, MouseButton, MultiSourceInput,
    PhysicalKey, StepResult,
};

// Action sub-codes for MD_ACTION (a field)
pub const ACTION_MENU_OPEN: i32 = 1;
pub const ACTION_MENU_CLOSE: i32 = 2;
pub const ACTION_EXTERNAL_FOCUS_LOST: i32 = 3;
pub const ACTION_FIRST_FRAME_AUTHORIZED: i32 = 4;
pub const ACTION_FOCUS_CANVAS: i32 = 5;
pub const ACTION_EXPLICIT_RELEASE: i32 = 6;
pub const ACTION_DEVICE_DETACH: i32 = 7;

#[derive(Debug, Default)]
pub struct InputBatchOutcome {
    pub steps: Vec<StepResult>,
    pub accepted_count: usize,
    pub stale_count: usize,
    pub invalid_count: usize,
    pub absolute_positions: Vec<(i32, i32, i32, i32)>,
}

/// Maps Android `KeyEvent.KEYCODE_*` (or already-mapped Win32 VK) to protocol `PhysicalKey`.
pub fn map_android_keycode(code: i32, scan_code: i32) -> Option<PhysicalKey> {
    if code <= 0 {
        return None;
    }
    let mapped = match code {
        113 => PhysicalKey::LCTRL,
        114 => PhysicalKey::RCTRL,
        57 => PhysicalKey::LALT,
        58 => PhysicalKey::RALT,
        59 => PhysicalKey::LSHIFT,
        60 => PhysicalKey::RSHIFT,
        117 => PhysicalKey::LWIN,
        118 => PhysicalKey::RWIN,
        111 => PhysicalKey::ESC,
        66 => PhysicalKey::ENTER,
        160 => PhysicalKey::NUMPAD_ENTER,
        61 => PhysicalKey::TAB,
        67 => PhysicalKey::new(0x08, false), // Backspace
        112 => PhysicalKey::DELETE,
        134 => PhysicalKey::F4,
        29..=54 => {
            // KEYCODE_A (29) .. KEYCODE_Z (54) -> VK_A (0x41) .. VK_Z (0x5A)
            let vk = 0x41u16 + (code - 29) as u16;
            PhysicalKey::new(vk, false)
        }
        7..=16 => {
            // KEYCODE_0 (7) .. KEYCODE_9 (16) -> VK_0 (0x30) .. VK_9 (0x39)
            let vk = 0x30u16 + (code - 7) as u16;
            PhysicalKey::new(vk, false)
        }
        62 => PhysicalKey::new(0x20, false), // Space
        131..=142 => {
            // KEYCODE_F1 (131) .. KEYCODE_F12 (142) -> VK_F1 (0x70) .. VK_F12 (0x7B)
            let vk = 0x70u16 + (code - 131) as u16;
            PhysicalKey::new(vk, false)
        }
        _ => {
            let vk = u16::try_from(code).ok()?;
            let extended = scan_code != 0 && (scan_code & 0xE000) != 0;
            PhysicalKey::new(vk, extended)
        }
    };
    Some(mapped)
}

/// Maps Android `MotionEvent.BUTTON_*` bitmask (`1,2,4,8,16`) to `MouseButton`.
pub fn map_mouse_button(mask: i32) -> Option<MouseButton> {
    match mask {
        1 => Some(MouseButton::Left),
        2 => Some(MouseButton::Right),
        4 => Some(MouseButton::Middle),
        8 => Some(MouseButton::X1),
        16 => Some(MouseButton::X2),
        _ => None,
    }
}

fn device_for(kind: i32, device_id: i32) -> InputDevice {
    let source = if kind == MD_HID {
        InputSource::Usb
    } else if device_id < 0 {
        InputSource::Virtual
    } else if device_id == 0 {
        InputSource::Platform
    } else {
        InputSource::Bluetooth
    };
    InputDevice {
        source,
        device_generation: device_id.unsigned_abs() as u64,
    }
}

/// Applies a validated batch of `MdInput` records to `MultiSourceInput`.
pub fn apply_input_batch(
    input: &mut MultiSourceInput,
    records: &[MdInput],
    click_seq_counter: &mut u64,
    active_click_seqs: &mut [Option<u64>; 5],
) -> InputBatchOutcome {
    let mut outcome = InputBatchOutcome::default();

    for rec in records {
        let current_epoch = input.machine().epoch();
        let is_neutral_or_lifecycle = matches!(rec.kind, MD_NEUTRAL | MD_ACTION);
        if !is_neutral_or_lifecycle && rec.epoch < current_epoch {
            outcome.stale_count += 1;
            continue;
        }

        let dev = device_for(rec.kind, rec.device);
        let stamp = input.stamp(dev);

        match rec.kind {
            MD_KEY | MD_HID => {
                let Some(key) = map_android_keycode(rec.a, rec.c) else {
                    outcome.invalid_count += 1;
                    continue;
                };
                let down = rec.b != 0;
                let is_repeat = rec.d > 0;
                let ev = InputEvent::Key {
                    ts_ms: rec.time_ms,
                    key,
                    down,
                    is_repeat,
                    is_altgr_synthetic: false,
                };
                outcome.steps.push(input.submit(stamp, ev));
                outcome.accepted_count += 1;
            }
            MD_REL => {
                let ev = InputEvent::MouseMove {
                    ts_ms: rec.time_ms,
                    dx: rec.a,
                    dy: rec.b,
                };
                outcome.steps.push(input.submit(stamp, ev));
                outcome.accepted_count += 1;
            }
            MD_ABS => {
                if rec.a < 0 || rec.b < 0 || rec.c < 0 || rec.d < 0 {
                    outcome.invalid_count += 1;
                    continue;
                }
                if input.machine().gate_open() {
                    outcome
                        .absolute_positions
                        .push((rec.a, rec.b, rec.c, rec.d));
                }
                outcome.accepted_count += 1;
            }
            MD_SCROLL => {
                if rec.a != 0 {
                    let delta = rec.a.clamp(i16::MIN as i32, i16::MAX as i32) as i16;
                    outcome.steps.push(input.submit(
                        stamp,
                        InputEvent::MouseWheel {
                            ts_ms: rec.time_ms,
                            delta,
                            horizontal: true,
                        },
                    ));
                }
                if rec.b != 0 {
                    let delta = rec.b.clamp(i16::MIN as i32, i16::MAX as i32) as i16;
                    outcome.steps.push(input.submit(
                        stamp,
                        InputEvent::MouseWheel {
                            ts_ms: rec.time_ms,
                            delta,
                            horizontal: false,
                        },
                    ));
                }
                outcome.accepted_count += 1;
            }
            MD_BUTTON => {
                let Some(button) = map_mouse_button(rec.a) else {
                    outcome.invalid_count += 1;
                    continue;
                };
                let idx = match button {
                    MouseButton::Left => 0,
                    MouseButton::Right => 1,
                    MouseButton::Middle => 2,
                    MouseButton::X1 => 3,
                    MouseButton::X2 => 4,
                };
                let down = rec.b != 0;
                let click_seq = if down {
                    *click_seq_counter = click_seq_counter.saturating_add(1);
                    let seq = *click_seq_counter;
                    active_click_seqs[idx] = Some(seq);
                    seq
                } else {
                    active_click_seqs[idx].take().unwrap_or(*click_seq_counter)
                };
                let ev = InputEvent::MouseButton {
                    click_seq,
                    ts_ms: rec.time_ms,
                    button,
                    down,
                    region: HitRegion::VideoCanvas,
                };
                outcome.steps.push(input.submit(stamp, ev));
                outcome.accepted_count += 1;
            }
            MD_PAD => {
                let Ok(slot) = u8::try_from(rec.a) else {
                    outcome.invalid_count += 1;
                    continue;
                };
                if slot >= 4 {
                    outcome.invalid_count += 1;
                    continue;
                }
                let mut state = input.machine().gamepads()[slot as usize];
                state.connected = true;
                if rec.b == 0 && rec.c == 0 {
                    state.buttons = 0;
                    state.left_trigger = 0;
                    state.right_trigger = 0;
                    state.axes = [0; 4];
                } else {
                    let bit = u16::try_from(rec.b & 0xFFFF).unwrap_or(0);
                    if rec.c != 0 {
                        state.buttons |= bit;
                    } else {
                        state.buttons &= !bit;
                    }
                }
                outcome.steps.push(input.submit(
                    stamp,
                    InputEvent::GamepadInput {
                        ts_ms: rec.time_ms,
                        slot,
                        state,
                    },
                ));
                outcome.accepted_count += 1;
            }
            MD_AXIS => {
                let Ok(slot) = u8::try_from(rec.a) else {
                    outcome.invalid_count += 1;
                    continue;
                };
                if slot >= 4 {
                    outcome.invalid_count += 1;
                    continue;
                }
                let mut state = input.machine().gamepads()[slot as usize];
                state.connected = true;
                let clamped_axis = rec.c.clamp(i16::MIN as i32, i16::MAX as i32) as i16;
                match rec.b {
                    0 => state.axes[0] = clamped_axis,
                    1 => state.axes[1] = clamped_axis,
                    11 => state.axes[2] = clamped_axis,
                    14 => state.axes[3] = clamped_axis,
                    17 | 23 => {
                        state.left_trigger = ((rec.c.clamp(0, 32767) as u32 * 255) / 32767) as u8;
                    }
                    18 | 22 => {
                        state.right_trigger = ((rec.c.clamp(0, 32767) as u32 * 255) / 32767) as u8;
                    }
                    _ => {}
                }
                outcome.steps.push(input.submit(
                    stamp,
                    InputEvent::GamepadInput {
                        ts_ms: rec.time_ms,
                        slot,
                        state,
                    },
                ));
                outcome.accepted_count += 1;
            }
            MD_NEUTRAL => {
                outcome
                    .steps
                    .push(input.local(InputEvent::ExplicitRelease { ts_ms: rec.time_ms }));
                outcome.accepted_count += 1;
            }
            MD_ACTION => {
                match rec.a {
                    ACTION_MENU_OPEN => {
                        outcome
                            .steps
                            .push(input.local(InputEvent::MenuOpen { ts_ms: rec.time_ms }));
                    }
                    ACTION_MENU_CLOSE => {
                        outcome.steps.push(input.local(InputEvent::MenuClose {
                            ts_ms: rec.time_ms,
                            click: None,
                            release_requested: rec.b != 0,
                        }));
                    }
                    ACTION_EXTERNAL_FOCUS_LOST => {
                        outcome.steps.push(
                            input.local(InputEvent::ExternalFocusLost { ts_ms: rec.time_ms }),
                        );
                    }
                    ACTION_FIRST_FRAME_AUTHORIZED => {
                        // Handled at actor level where TripleGeneration is checked.
                    }
                    ACTION_FOCUS_CANVAS => {
                        outcome
                            .steps
                            .push(input.local(InputEvent::InternalFocusChanged {
                                ts_ms: rec.time_ms,
                                family: moondrop_stream_core::input::FocusFamily::Canvas,
                            }));
                    }
                    ACTION_EXPLICIT_RELEASE => {
                        outcome
                            .steps
                            .push(input.local(InputEvent::ExplicitRelease { ts_ms: rec.time_ms }));
                    }
                    ACTION_DEVICE_DETACH => {
                        let detached_dev = device_for(MD_KEY, rec.device);
                        outcome
                            .steps
                            .extend(input.detach(detached_dev, rec.time_ms));
                    }
                    _ => {
                        outcome.invalid_count += 1;
                        continue;
                    }
                }
                outcome.accepted_count += 1;
            }
            _ => {
                outcome.invalid_count += 1;
            }
        }
    }

    // Ensure GamepadState type is cleanly referenced even when no pad events arrive.
    let _: GamepadState = input.machine().gamepads()[0];
    outcome
}
