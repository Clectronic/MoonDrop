use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum AudioRouteState {
    Stopped,
    Opening,
    Playing,
    FocusSuspended,
    RouteChanging,
    MutedAwaitingUser,
    Closing,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfirmedRoute {
    SafeHeadset,
    Speaker,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AudioRouteEvent {
    Start,
    Opened {
        focus_granted: bool,
        actual: Option<ConfirmedRoute>,
        pcm_generation: u64,
    },
    FocusLoss,
    FocusGain,
    PermanentLoss,
    RouteChange,
    ReopenHeadset,
    Noisy,
    Confirm(ConfirmedRoute),
    Stop,
    Closed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouteSnapshot {
    pub state: AudioRouteState,
    pub route_gen: u64,
    pub output_allowed: bool,
}

impl RouteSnapshot {
    pub fn allows_pcm(self, generation: u64) -> bool {
        self.output_allowed && self.route_gen == generation
    }
}

/// A single acquire load in the realtime callback. The low three bits hold
/// the state, bit 3 is explicit speaker consent. Playing is the output permit.
/// Any invalidation advances the generation before management work begins.
#[derive(Default)]
pub struct AudioRouteMachine(AtomicU64);

impl AudioRouteMachine {
    fn unpack(word: u64) -> RouteSnapshot {
        use AudioRouteState::*;
        let state = match word & 7 {
            0 => Stopped,
            1 => Opening,
            2 => Playing,
            3 => FocusSuspended,
            4 => RouteChanging,
            5 => MutedAwaitingUser,
            _ => Closing,
        };
        RouteSnapshot {
            state,
            route_gen: word >> 4,
            output_allowed: state == Playing,
        }
    }
    pub fn snapshot(&self) -> RouteSnapshot {
        Self::unpack(self.0.load(Ordering::Acquire))
    }

    /// Management transitions and callbacks are tagged with the generation
    /// observed at dispatch. A stale completion can never reopen the gate.
    pub fn apply(&self, generation: u64, event: AudioRouteEvent) -> RouteSnapshot {
        use AudioRouteEvent::*;
        use AudioRouteState::*;
        let mut word = self.0.load(Ordering::Acquire);
        loop {
            let current = Self::unpack(word);
            if current.route_gen != generation {
                return current;
            }
            let speaker = word & 8 != 0;
            let (next, allow_speaker, invalidate) = match (current.state, event) {
                (Stopped, Start) => (Opening, false, true),
                (Closing, Closed) => (Stopped, false, false),
                (Stopped | Closing, _) => return current,
                (_, Stop | PermanentLoss) => (Closing, false, true),
                (_, Noisy) => (MutedAwaitingUser, false, true),
                (MutedAwaitingUser, Confirm(route)) => {
                    (Opening, route == ConfirmedRoute::Speaker, true)
                }
                (MutedAwaitingUser, _) => return current,
                (_, RouteChange) => (RouteChanging, false, true),
                (RouteChanging, ReopenHeadset) => (Opening, false, false),
                (Playing | Opening, FocusLoss) => (FocusSuspended, false, true),
                (FocusSuspended, FocusGain) => (Opening, false, false),
                (
                    Opening,
                    Opened {
                        actual,
                        focus_granted,
                        pcm_generation,
                    },
                ) => {
                    if pcm_generation != generation {
                        return current;
                    }
                    match actual {
                        None => (MutedAwaitingUser, false, true),
                        Some(ConfirmedRoute::Speaker) if !speaker => {
                            (MutedAwaitingUser, false, true)
                        }
                        _ if !focus_granted => (FocusSuspended, false, true),
                        _ => (Playing, false, false),
                    }
                }
                _ => return current,
            };
            let next_word = ((generation + u64::from(invalidate)) << 4)
                | (u64::from(allow_speaker) << 3)
                | next as u64;
            match self
                .0
                .compare_exchange_weak(word, next_word, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Self::unpack(next_word),
                Err(observed) => word = observed,
            }
        }
    }

    /// Unscoped system broadcast. Retry against the current route if a
    /// simultaneous focus or route change advanced the generation.
    pub fn becoming_noisy(&self) -> RouteSnapshot {
        loop {
            let result = self.apply(self.snapshot().route_gen, AudioRouteEvent::Noisy);
            if matches!(
                result.state,
                AudioRouteState::Stopped
                    | AudioRouteState::Closing
                    | AudioRouteState::MutedAwaitingUser
            ) {
                return result;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use AudioRouteEvent::*;
    use AudioRouteState::*;
    use ConfirmedRoute::*;
    fn opened(g: u64, route: ConfirmedRoute) -> AudioRouteEvent {
        Opened {
            focus_granted: true,
            actual: Some(route),
            pcm_generation: g,
        }
    }

    #[test]
    fn noisy_is_latched_across_gain_and_stale_callbacks() {
        let m = AudioRouteMachine::default();
        let g = m.apply(0, Start).route_gen;
        assert!(m.apply(g, opened(g, SafeHeadset)).allows_pcm(g));
        let muted = m.becoming_noisy();
        assert!(!muted.output_allowed);
        for event in [
            FocusGain,
            FocusLoss,
            RouteChange,
            ReopenHeadset,
            opened(muted.route_gen, Speaker),
        ] {
            assert_eq!(m.apply(muted.route_gen, event), muted);
        }
        assert_eq!(m.apply(g, opened(g, SafeHeadset)), muted);
        let new = m.apply(muted.route_gen, Confirm(Speaker)).route_gen;
        assert!(!m.apply(new, opened(g, Speaker)).output_allowed);
        assert!(m.apply(new, opened(new, Speaker)).allows_pcm(new));
        assert!(!m.snapshot().allows_pcm(g));
    }

    #[test]
    fn unknown_route_and_unconfirmed_speaker_stay_silent() {
        let m = AudioRouteMachine::default();
        let g = m.apply(0, Start).route_gen;
        let suspended = m.apply(g, FocusLoss);
        assert_eq!(suspended.state, FocusSuspended);
        let g = suspended.route_gen;
        assert_eq!(m.apply(g, FocusGain).state, Opening);
        let new = m.apply(g, RouteChange);
        assert_eq!(new.state, RouteChanging);
        let g = new.route_gen;
        assert_eq!(m.apply(g, ReopenHeadset).state, Opening);
        let muted = m.apply(g, opened(g, Speaker));
        assert_eq!(muted.state, MutedAwaitingUser);
        let g = m.apply(muted.route_gen, Confirm(SafeHeadset)).route_gen;
        let muted = m.apply(
            g,
            Opened {
                focus_granted: true,
                actual: None,
                pcm_generation: g,
            },
        );
        assert_eq!(muted.state, MutedAwaitingUser);
        let closing = m.apply(muted.route_gen, Stop);
        assert_eq!(closing.state, Closing);
        assert_eq!(m.apply(closing.route_gen, Closed).state, Stopped);
    }
}
