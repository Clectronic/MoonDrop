//! Merge physical edges before the reducer recognizes gestures.
//! One instance per session. Device generations uniquely identify attachments.
use super::*;
use crate::session::{SessionGeneration, TripleGeneration};
use std::collections::BTreeMap;

#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum InputSource {
    Usb,
    Bluetooth,
    Virtual,
    Platform,
    Touch,
}

#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct InputDevice {
    pub source: InputSource,
    pub device_generation: u64,
}

#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct InputStamp {
    pub session_gen: SessionGeneration,
    pub input_epoch: u64,
    pub device: InputDevice,
}

#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Control {
    Key(PhysicalKey),
    Button(MouseButton),
}

/// Entries stamped with a retired epoch are physical suppression records
/// only. They cannot forward downs, but a current real up ends the gesture.
pub struct MultiSourceInput {
    machine: InputStateMachine,
    target: TripleGeneration,
    owners: BTreeMap<Control, BTreeMap<InputStamp, u64>>,
    detached: BTreeSet<InputDevice>,
    button_sequences: BTreeMap<MouseButton, u64>,
}

impl MultiSourceInput {
    pub fn new(
        target: TripleGeneration,
        config: InputBindingConfig,
        capacity: usize,
    ) -> Result<Self, BindingError> {
        Ok(Self {
            target,
            machine: InputStateMachine::new(config, capacity)?,
            owners: BTreeMap::new(),
            detached: BTreeSet::new(),
            button_sequences: BTreeMap::new(),
        })
    }

    pub fn machine(&self) -> &InputStateMachine {
        &self.machine
    }
    pub fn drain(&mut self) -> Vec<RemoteAction> {
        self.machine.outbox.drain_all()
    }
    pub fn stamp(&self, device: InputDevice) -> InputStamp {
        InputStamp {
            session_gen: self.target.session_gen,
            input_epoch: self.machine.epoch(),
            device,
        }
    }

    /// Called by the lifecycle owner before releasing an old output target.
    pub fn change_target(&mut self, next: TripleGeneration) -> StepResult {
        let mut result = StepResult::default();
        if next.session_gen == self.target.session_gen
            && next.surface_gen >= self.target.surface_gen
            && next.codec_gen >= self.target.codec_gen
            && next != self.target
            && self.machine.state() != CaptureState::Stopping
        {
            self.target = next;
            self.machine.first_frame_authorized = false;
            self.machine
                .enter_local_released(&mut result.local_effects, false, None);
        }
        result
    }

    /// Only a confirmed presentation on the current target can open the gate.
    pub fn presented(&mut self, target: TripleGeneration, ts_ms: u64) -> StepResult {
        if self.target != target || self.machine.first_frame_authorized() {
            return StepResult::default();
        }
        self.machine
            .reduce(InputEvent::FirstFrameAuthorized { ts_ms })
    }

    /// Submit lifecycle events on the session owner thread. Device callbacks
    /// must go through submit() with the stamp captured at enqueue time.
    pub fn local(&mut self, event: InputEvent) -> StepResult {
        match event {
            InputEvent::MenuOpen { .. }
            | InputEvent::MenuClose { .. }
            | InputEvent::ExplicitRelease { .. }
            | InputEvent::InternalFocusChanged { .. }
            | InputEvent::ExternalFocusLost { .. }
            | InputEvent::Tick { .. }
            | InputEvent::Rebind { .. }
            | InputEvent::Stop { .. }
            | InputEvent::HostRumble { .. } => self.machine.reduce(event),
            _ => StepResult::default(),
        }
    }

    pub fn submit(&mut self, stamp: InputStamp, mut event: InputEvent) -> StepResult {
        let device = stamp.device;
        if stamp != self.stamp(device)
            || self.detached.contains(&device)
            || self.machine.state() == CaptureState::Stopping
        {
            return StepResult::default();
        }
        let (control, down, sequence) = match event {
            InputEvent::Key {
                key,
                down,
                is_repeat,
                is_altgr_synthetic,
                ..
            } => {
                if is_altgr_synthetic || (down && is_repeat) {
                    return self.duplicate();
                }
                (Control::Key(key), down, 0)
            }
            InputEvent::MouseButton {
                button,
                down,
                click_seq,
                ..
            } => (Control::Button(button), down, click_seq),
            InputEvent::MouseMove { .. }
            | InputEvent::MouseWheel { .. }
            | InputEvent::GamepadInput { .. } => return self.machine.reduce(event),
            _ => return StepResult::default(),
        };
        if down {
            let owners = self.owners.entry(control).or_default();
            if owners.keys().any(|held| held.device == device) {
                return self.duplicate();
            }
            owners.insert(stamp, sequence);
            if owners.len() != 1 {
                return self.duplicate();
            }
            if let InputEvent::MouseButton {
                button, click_seq, ..
            } = event
            {
                self.button_sequences.insert(button, click_seq);
            }
        } else {
            let Some(owners) = self.owners.get_mut(&control) else {
                return self.duplicate();
            };
            let Some(held) = owners.keys().find(|held| held.device == device).copied() else {
                return self.duplicate();
            };
            // Check each physical click before translating the final up to
            // the logical first down, which can belong to another device.
            if owners[&held] != sequence {
                return self.duplicate();
            }
            owners.remove(&held);
            if !owners.is_empty() {
                return self.duplicate();
            }
            self.owners.remove(&control);
            if let InputEvent::MouseButton {
                button,
                ref mut click_seq,
                ..
            } = event
            {
                if let Some(seq) = self.button_sequences.remove(&button) {
                    *click_seq = seq;
                }
            }
        }
        self.machine.reduce(event)
    }

    fn duplicate(&self) -> StepResult {
        StepResult {
            consumed_locally: self.machine.gate_open(),
            ..Default::default()
        }
    }

    /// Unplug is a lifecycle event. No delayed hotkey tap may be synthesized by it.
    pub fn detach(&mut self, device: InputDevice, ts_ms: u64) -> Vec<StepResult> {
        let held: Vec<_> = self
            .owners
            .iter()
            .filter_map(|(&c, set)| {
                set.iter()
                    .find(|(stamp, _)| stamp.device == device)
                    .map(|(_, seq)| (c, *seq))
            })
            .collect();
        let mut results = Vec::new();
        for (control, sequence) in held {
            let event = match control {
                Control::Key(key) => {
                    if self.owners[&control].len() == 1
                        && self.machine.pending_prefix.is_some_and(|p| p.key == key)
                    {
                        self.machine.pending_prefix = None;
                        self.machine.cancel_tap_candidate(false);
                    }
                    InputEvent::Key {
                        ts_ms,
                        key,
                        down: false,
                        is_repeat: false,
                        is_altgr_synthetic: false,
                    }
                }
                Control::Button(button) => InputEvent::MouseButton {
                    ts_ms,
                    button,
                    down: false,
                    click_seq: sequence,
                    region: HitRegion::Outside,
                },
            };
            results.push(self.submit(self.stamp(device), event));
        }
        self.detached.insert(device);
        results
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const TARGET: TripleGeneration = TripleGeneration {
        session_gen: SessionGeneration(3),
        codec_gen: 1,
        surface_gen: 1,
    };
    const USB: InputDevice = InputDevice {
        source: InputSource::Usb,
        device_generation: 1,
    };
    const BT: InputDevice = InputDevice {
        source: InputSource::Bluetooth,
        device_generation: 1,
    };
    const VK: InputDevice = InputDevice {
        source: InputSource::Virtual,
        device_generation: 1,
    };
    fn input() -> MultiSourceInput {
        MultiSourceInput::new(TARGET, Default::default(), 8).unwrap()
    }
    fn ctrl(ts_ms: u64, down: bool) -> InputEvent {
        InputEvent::Key {
            ts_ms,
            key: PhysicalKey::LCTRL,
            down,
            is_repeat: false,
            is_altgr_synthetic: false,
        }
    }
    fn button(ts_ms: u64, down: bool) -> InputEvent {
        InputEvent::MouseButton {
            ts_ms,
            button: MouseButton::Right,
            click_seq: 1,
            down,
            region: HitRegion::VideoCanvas,
        }
    }

    #[test]
    fn late_mouse_up_does_not_release_a_new_sequence() {
        let mut s = input();
        s.presented(TARGET, 0);
        let mut newer = button(1, true);
        if let InputEvent::MouseButton {
            ref mut click_seq, ..
        } = newer
        {
            *click_seq = 2;
        }
        s.submit(s.stamp(USB), newer);
        s.submit(s.stamp(BT), button(2, true));
        s.submit(s.stamp(USB), button(3, false));
        s.detach(BT, 4);
        assert!(matches!(
            &s.drain()[..],
            [RemoteAction::MouseButtonDown { .. }]
        ));
        s.detach(USB, 5);
        assert!(matches!(
            &s.drain()[..],
            [RemoteAction::MouseButtonUp { .. }]
        ));
    }

    #[test]
    fn shared_ctrl_and_button_release_only_on_last_owner() {
        let mut s = input();
        s.presented(TARGET, 0);
        for d in [USB, BT, VK, USB] {
            s.submit(s.stamp(d), ctrl(5, true));
        }
        for d in [USB, BT, VK] {
            s.submit(s.stamp(d), button(6, true));
        }
        assert!(matches!(
            &s.drain()[..],
            [
                RemoteAction::KeyDown { .. },
                RemoteAction::MouseButtonDown { .. }
            ]
        ));
        s.detach(BT, 8);
        s.submit(s.stamp(USB), ctrl(9, false));
        s.submit(s.stamp(VK), button(10, false));
        assert!(s.drain().is_empty());
        s.submit(s.stamp(VK), ctrl(11, false));
        s.detach(USB, 12);
        s.submit(s.stamp(USB), button(13, true));
        assert!(matches!(
            &s.drain()[..],
            [
                RemoteAction::KeyUp { .. },
                RemoteAction::MouseButtonUp { .. }
            ]
        ));
    }

    #[test]
    fn stale_target_epoch_and_session_cannot_reenter() {
        let mut s = input();
        let stale = s.stamp(USB);
        s.submit(stale, button(1, true));
        s.submit(stale, button(2, false));
        s.submit(
            stale,
            InputEvent::GamepadInput {
                ts_ms: 3,
                slot: 0,
                state: GamepadState {
                    buttons: 1,
                    ..Default::default()
                },
            },
        );
        assert!(!s.machine().cursor_clipped());
        assert!(s.drain().is_empty());
        s.presented(TARGET, 4);
        s.submit(stale, button(5, true));
        s.drain();
        let next = TripleGeneration {
            surface_gen: 2,
            ..TARGET
        };
        s.change_target(next);
        assert!(matches!(
            &s.drain()[..],
            [RemoteAction::MouseButtonUp { .. }]
        ));
        s.presented(TARGET, 6);
        assert!(!s.machine().gate_open());
        s.presented(next, 7);
        s.submit(s.stamp(USB), button(8, false));
        s.submit(stale, button(9, true));
        s.submit(
            InputStamp {
                session_gen: SessionGeneration(99),
                ..s.stamp(USB)
            },
            button(10, true),
        );
        assert!(s.drain().is_empty());
    }

    #[test]
    fn unsent_completed_pair_has_no_orphan_release() {
        let mut s = input();
        s.presented(TARGET, 0);
        s.submit(s.stamp(USB), button(1, true));
        s.submit(s.stamp(USB), button(2, false));
        s.local(InputEvent::Stop { ts_ms: 3 });
        assert!(s.drain().is_empty());
    }
}
