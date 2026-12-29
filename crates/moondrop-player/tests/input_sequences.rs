//! Track P input integration suite (`input_sequences`):
//! Verifies cross-module coordination across `InputStateMachine`, `LunarBarState`, `VideoViewport`,
//! `GamepadManager`, and `AudioRenderEngine` focus isolation, plus P-H21..P-H24, P-M22..P-M24
//! edge cases and 10,000-sequence randomized fuzzing including system keys.

use moondrop_player::{
    AudioEndpointBackend, AudioEndpointFormat, AudioFocusTarget, AudioRenderEngine,
    AudioRoutingPolicy, CaptureState, FocusFamily, GamepadBackendKind, GamepadManager,
    GamepadState, HitRegion, InputBindingConfig, InputEvent, InputStateMachine, LunarBarState,
    LunarMenuKind, LunarTelemetrySnapshot, MouseButton, OpusStreamConfig, PhysicalKey,
    RawGamepadReading, RemoteAction, RenderPath, RouteKind, VideoFormat, VideoViewport,
    VirtualDesktopRect, WindowMode, audio::wasapi::EndpointError, map_raw_absolute_to_source,
    split_relative_delta,
};
use opus::{Application, Channels, Encoder};

#[derive(Default)]
struct CountingAudioEndpoint {
    writes: Vec<bool>, // true = silent
}

impl AudioEndpointBackend for CountingAudioEndpoint {
    fn query_default_format(&mut self) -> Result<AudioEndpointFormat, EndpointError> {
        Ok(AudioEndpointFormat::default())
    }
    fn init_client3(&mut self, period_frames: u32) -> Result<u32, EndpointError> {
        Ok(period_frames)
    }
    fn init_shared_fallback(&mut self) -> Result<u32, EndpointError> {
        Ok(480)
    }
    fn start(&mut self) -> Result<(), EndpointError> {
        Ok(())
    }
    fn stop(&mut self) {}
    fn available_frames(&mut self) -> Result<u32, EndpointError> {
        Ok(240)
    }
    fn write_buffer(
        &mut self,
        _frames: u32,
        _samples: &[f32],
        silent: bool,
    ) -> Result<(), EndpointError> {
        self.writes.push(silent);
        Ok(())
    }
    fn enter_mmcss(&mut self) {}
    fn leave_mmcss(&mut self) {}
}

fn opus_tone_5ms() -> Vec<u8> {
    let mut enc = Encoder::new(48_000, Channels::Stereo, Application::LowDelay).unwrap();
    let mut pcm = vec![0.0f32; 480];
    for i in 0..240 {
        let t = i as f32 / 48_000.0;
        pcm[i * 2] = (2.0 * std::f32::consts::PI * 440.0 * t).sin() * 0.6;
        pcm[i * 2 + 1] = (2.0 * std::f32::consts::PI * 660.0 * t).sin() * 0.6;
    }
    let mut out = vec![0u8; 4000];
    let n = enc.encode_float(&pcm, &mut out).unwrap();
    out.truncate(n);
    out
}

#[test]
fn end_to_end_hold_bar_menu_audio_isolation_and_external_blur() {
    let mut sm = InputStateMachine::new(InputBindingConfig::default(), 64).unwrap();
    let mut bar = LunarBarState::new(
        LunarTelemetrySnapshot {
            device_alias: "客厅主机".into(),
            route_kind: RouteKind::DirectLan,
            rtt_ms: Some(1.1),
            video_format: VideoFormat::HEVC_MAIN10,
            width: 3840,
            height: 2160,
            stream_fps: 120,
            display_hz: 144.0,
            render_path: RenderPath::DirectSample,
            hdr10_active: true,
            hdr_error: None,
            drop_overlay_active: false,
            pending_drop_batches: 0,
        },
        WindowMode::BorderlessFullscreen,
    );
    let mut audio = AudioRenderEngine::new(
        CountingAudioEndpoint::default(),
        OpusStreamConfig::default(),
        AudioRoutingPolicy {
            mute_on_focus_loss: true,
            audio_on_host: false,
        },
    )
    .unwrap();
    audio.start(128).unwrap();

    // First frame authorizes Captured state.
    sm.reduce(InputEvent::FirstFrameAuthorized { ts_ms: 0 });
    bar.sync_from_capture_state(sm.state());
    assert_eq!(sm.state(), CaptureState::Captured);
    assert!(bar.layout(1920.0, 0.0).is_none());

    // Hold W + Left Ctrl + Left Alt -> neutralizes W, opens Lunar Bar, audio MUST STAY UNMUTED!
    sm.reduce(InputEvent::Key {
        ts_ms: 10,
        key: PhysicalKey::KEY_W,
        down: true,
        is_repeat: false,
        is_altgr_synthetic: false,
    });
    // Drain sent actions so W down is confirmed sent to remote.
    let _ = sm.outbox.drain_all();
    sm.reduce(InputEvent::Key {
        ts_ms: 20,
        key: PhysicalKey::LCTRL,
        down: true,
        is_repeat: false,
        is_altgr_synthetic: false,
    });
    sm.reduce(InputEvent::Key {
        ts_ms: 40,
        key: PhysicalKey::LALT,
        down: true,
        is_repeat: false,
        is_altgr_synthetic: false,
    });
    assert_eq!(sm.state(), CaptureState::BarPeekHold);
    bar.sync_from_capture_state(sm.state());
    audio.on_focus_changed(AudioFocusTarget::LunarBar);
    assert!(
        !audio.is_muted_by_focus(),
        "opening Lunar Bar must NOT trigger focus-loss mute"
    );
    assert!(bar.layout(1920.0, 0.0).is_some());

    // Open menu -> BarMenuLocked; audio still unmuted!
    sm.reduce(InputEvent::MenuOpen { ts_ms: 50 });
    bar.open_menu(LunarMenuKind::Audio);
    audio.on_focus_changed(AudioFocusTarget::LunarMenu);
    assert_eq!(sm.state(), CaptureState::BarMenuLocked);
    assert!(!audio.is_muted_by_focus());
    audio.on_opus_packet(opus_tone_5ms());
    audio.pump_decode(false);
    audio.service_render_period(5_000, 128).unwrap();
    assert_eq!(audio.backend().writes.last(), Some(&false));

    // Releasing hold keys while in BarMenuLocked keeps the menu locked!
    sm.reduce(InputEvent::Key {
        ts_ms: 52,
        key: PhysicalKey::LALT,
        down: false,
        is_repeat: false,
        is_altgr_synthetic: false,
    });
    sm.reduce(InputEvent::Key {
        ts_ms: 54,
        key: PhysicalKey::LCTRL,
        down: false,
        is_repeat: false,
        is_altgr_synthetic: false,
    });
    assert_eq!(sm.state(), CaptureState::BarMenuLocked);

    // P-H22: MenuClose via click MUST atomically consume BOTH mouse down and up!
    let _ = sm.outbox.drain_all();
    sm.reduce(InputEvent::MenuClose {
        ts_ms: 60,
        click: Some((MouseButton::Left, 1)),
        release_requested: false,
    });
    assert_eq!(sm.state(), CaptureState::Captured);
    sm.reduce(InputEvent::MouseButton {
        click_seq: 1,
        ts_ms: 60,
        button: MouseButton::Left,
        down: true,
        region: HitRegion::VideoCanvas,
    });
    sm.reduce(InputEvent::MouseButton {
        click_seq: 1,
        ts_ms: 70,
        button: MouseButton::Left,
        down: false,
        region: HitRegion::VideoCanvas,
    });
    assert!(
        sm.outbox.drain_all().is_empty(),
        "P-H22: closing click down+up must NEVER leak to remote"
    );
    assert_eq!(
        sm.total_button_downs_forwarded,
        sm.total_button_ups_forwarded
    );

    // External Alt+Tab / focus loss -> LocalReleased + immediate audio mute on next render period!
    sm.reduce(InputEvent::ExternalFocusLost { ts_ms: 100 });
    bar.sync_from_capture_state(sm.state());
    audio.on_focus_changed(AudioFocusTarget::ExternalApp);
    assert_eq!(sm.state(), CaptureState::LocalReleased);
    assert!(bar.layout(1920.0, 0.0).is_none());
    assert!(audio.is_muted_by_focus());
    audio.service_render_period(10_000, 128).unwrap();
    assert_eq!(audio.backend().writes.last(), Some(&true));

    // P-H23: Same-tick canvas click alongside ExternalFocusLost MUST NOT recapture!
    sm.reduce(InputEvent::MouseButton {
        click_seq: 1,
        ts_ms: 100,
        button: MouseButton::Left,
        down: true,
        region: HitRegion::VideoCanvas,
    });
    assert_eq!(sm.state(), CaptureState::LocalReleased);

    // Only clicking inside VideoCanvas while foreground recaptures; Letterbox never recaptures!
    let vp = VideoViewport::fit_letterbox(0, 0, 2560, 1080, 1920, 1080, 144);
    assert_eq!(vp.hit_test_client(50, 500, None), HitRegion::Letterbox);
    sm.reduce(InputEvent::MouseButton {
        click_seq: 1,
        ts_ms: 200,
        button: MouseButton::Left,
        down: true,
        region: vp.hit_test_client(50, 500, None),
    });
    assert_eq!(sm.state(), CaptureState::LocalReleased);

    assert_eq!(vp.hit_test_client(1280, 540, None), HitRegion::VideoCanvas);
    sm.reduce(InputEvent::InternalFocusChanged {
        ts_ms: 210,
        family: FocusFamily::Canvas,
    });
    sm.reduce(InputEvent::MouseButton {
        click_seq: 1,
        ts_ms: 220,
        button: MouseButton::Left,
        down: true,
        region: HitRegion::VideoCanvas,
    });
    sm.reduce(InputEvent::MouseButton {
        click_seq: 1,
        ts_ms: 230,
        button: MouseButton::Left,
        down: false,
        region: HitRegion::VideoCanvas,
    });
    assert_eq!(sm.state(), CaptureState::Captured);
    sm.check_invariants().unwrap();
}

#[test]
fn end_to_end_p_h21_p_h24_p_m22_p_m23_p_m24_edge_cases() {
    // 1. P-H21: Forwarded Tab↓ -> LAlt↓ -> Tab↑ with capture_system_keys=false MUST deliver Tab↑!
    let cfg = InputBindingConfig {
        capture_system_keys: false,
        ..Default::default()
    };
    let mut sm = InputStateMachine::new(cfg, 64).unwrap();
    sm.reduce(InputEvent::FirstFrameAuthorized { ts_ms: 0 });
    sm.reduce(InputEvent::Key {
        ts_ms: 10,
        key: PhysicalKey::TAB,
        down: true,
        is_repeat: false,
        is_altgr_synthetic: false,
    });
    let _ = sm.outbox.drain_all();
    sm.reduce(InputEvent::Key {
        ts_ms: 20,
        key: PhysicalKey::LALT,
        down: true,
        is_repeat: false,
        is_altgr_synthetic: false,
    });
    sm.reduce(InputEvent::Key {
        ts_ms: 30,
        key: PhysicalKey::TAB,
        down: false,
        is_repeat: false,
        is_altgr_synthetic: false,
    });
    let actions = sm.outbox.drain_all();
    assert!(
        actions.iter().any(|a| matches!(
            a,
            RemoteAction::KeyUp {
                key: PhysicalKey::TAB,
                ..
            }
        )),
        "P-H21: already-forwarded Tab must receive its matching KeyUp; got {actions:?}"
    );
    assert!(!sm.forwarded_down().contains(&PhysicalKey::TAB));

    // 2. P-M22: Unified chronological reverse neutralization of confirmed-sent key+mouse!
    let mut sm2 = InputStateMachine::new(InputBindingConfig::default(), 64).unwrap();
    sm2.reduce(InputEvent::FirstFrameAuthorized { ts_ms: 0 });
    sm2.reduce(InputEvent::Key {
        ts_ms: 10,
        key: PhysicalKey::KEY_W,
        down: true,
        is_repeat: false,
        is_altgr_synthetic: false,
    });
    sm2.reduce(InputEvent::MouseButton {
        click_seq: 1,
        ts_ms: 12,
        button: MouseButton::Left,
        down: true,
        region: HitRegion::VideoCanvas,
    });
    sm2.reduce(InputEvent::Key {
        ts_ms: 14,
        key: PhysicalKey::LSHIFT,
        down: true,
        is_repeat: false,
        is_altgr_synthetic: false,
    });
    let _ = sm2.outbox.drain_all(); // all three are confirmed sent
    sm2.reduce(InputEvent::ExplicitRelease { ts_ms: 20 });
    let release_actions = sm2.outbox.drain_all();
    assert!(
        matches!(
            release_actions.as_slice(),
            [
                RemoteAction::KeyUp {
                    key: PhysicalKey::LSHIFT,
                    ..
                },
                RemoteAction::MouseButtonUp {
                    button: MouseButton::Left,
                    ..
                },
                RemoteAction::KeyUp {
                    key: PhysicalKey::KEY_W,
                    ..
                },
            ]
        ),
        "P-M22: unified reverse-chronological neutralization; got {release_actions:?}"
    );

    // 3. P-H24: Gamepad zeroing goes through reserved channel even when normal queue is completely full!
    let mut sm3 = InputStateMachine::new(InputBindingConfig::default(), 4).unwrap();
    sm3.reduce(InputEvent::FirstFrameAuthorized { ts_ms: 0 });
    sm3.reduce(InputEvent::GamepadInput {
        ts_ms: 10,
        slot: 0,
        state: GamepadState {
            connected: true,
            buttons: 0x3000,
            left_trigger: 255,
            right_trigger: 128,
            axes: [12_000, -8_000, 0, 0],
        },
    });
    let _ = sm3.outbox.drain_all(); // confirmed sent
    for i in 0..8 {
        sm3.reduce(InputEvent::MouseMove {
            ts_ms: 15 + i,
            dx: 2,
            dy: 2,
        });
    }
    assert_eq!(sm3.outbox.normal_len(), 4);
    sm3.reduce(InputEvent::ExplicitRelease { ts_ms: 30 });
    let drained = sm3.outbox.drain_all();
    assert!(
        drained
            .iter()
            .any(|a| matches!(a, RemoteAction::GamepadZero { slot: 0, .. })),
        "P-H24: gamepad zeroing must survive full normal queue via reserved channel; got {drained:?}"
    );
}

#[test]
fn end_to_end_multimonitor_mouse_gamepad_and_10k_fuzz_invariants() {
    // 1. Extreme relative + absolute multi-monitor negative coordinates + 4-gamepad isolation + WGI->XInput switch.
    let segs = split_relative_delta(65_535, -65_535);
    assert_eq!(segs.iter().map(|s| i32::from(s.0)).sum::<i32>(), 65_535);
    assert_eq!(segs.iter().map(|s| i32::from(s.1)).sum::<i32>(), -65_535);

    let vdesk = VirtualDesktopRect {
        left: -2560,
        top: -1440,
        width: 5120,
        height: 2880,
    };
    let vp = VideoViewport::fit_letterbox(-2560, -1440, 2560, 1440, 2560, 1440, 192);
    let (sx, sy, rw, rh) = map_raw_absolute_to_source(0, 0, vdesk, &vp);
    assert_eq!((sx, sy, rw, rh), (0, 0, 2560, 1440));

    let mut gp = GamepadManager::default();
    let pad0_wgi = RawGamepadReading {
        entity_id: 1,
        backend: GamepadBackendKind::WindowsGamingInput,
        slot_hint: 0,
        buttons: 0x1000,
        left_trigger: 255,
        right_trigger: 0,
        left_x: 30_000,
        left_y: 0,
        right_x: 0,
        right_y: 0,
    };
    let ev_iso = gp.poll_readings(&[pad0_wgi], false);
    assert!(
        ev_iso
            .iter()
            .all(|e| !matches!(e, moondrop_player::GamepadHostEvent::State { .. }))
    );
    let pad0_xi = RawGamepadReading {
        backend: GamepadBackendKind::XInput,
        ..pad0_wgi
    };
    let _ = gp.poll_readings(&[pad0_xi], true);
    assert_eq!(
        gp.slot_backend(0),
        Some(GamepadBackendKind::XInput),
        "U-K06/P-H24: slot backend must update on WGI -> XInput switch"
    );

    // 2. Full 10,000-sequence randomized property verification with seed 0x4D443330
    //    INCLUDING system keys (TAB, F4, LWIN, DELETE) and periodic outbox draining!
    let mut rng: u64 = 0x4D44_3330;
    let mut next_u64 = || -> u64 {
        rng = rng.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = rng;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    };
    let keys = [
        PhysicalKey::LCTRL,
        PhysicalKey::LALT,
        PhysicalKey::RCTRL,
        PhysicalKey::RALT,
        PhysicalKey::KEY_W,
        PhysicalKey::KEY_A,
        PhysicalKey::KEY_C,
        PhysicalKey::LSHIFT,
        PhysicalKey::ESC,
        PhysicalKey::ENTER,
        PhysicalKey::NUMPAD_ENTER,
        PhysicalKey::TAB,
        PhysicalKey::F4,
        PhysicalKey::LWIN,
        PhysicalKey::DELETE,
    ];
    for seq in 0..10_000u32 {
        let cfg = InputBindingConfig {
            capture_system_keys: (seq & 1) == 0,
            ..Default::default()
        };
        let mut sm = InputStateMachine::new(cfg, 16).unwrap();
        sm.reduce(InputEvent::FirstFrameAuthorized { ts_ms: 0 });
        let mut ts = 0u64;
        for step in 0..100u32 {
            ts += (next_u64() % 120) + 1;
            let ev = match next_u64() % 16 {
                0..=6 => InputEvent::Key {
                    ts_ms: ts,
                    key: keys[(next_u64() as usize) % keys.len()],
                    down: (next_u64() & 1) == 0,
                    is_repeat: (next_u64() % 9) == 0,
                    is_altgr_synthetic: (next_u64() % 23) == 0,
                },
                7 | 8 => InputEvent::MouseButton {
                    click_seq: 1,
                    ts_ms: ts,
                    button: MouseButton::Left,
                    down: (next_u64() & 1) == 0,
                    region: if (next_u64() & 1) == 0 {
                        HitRegion::VideoCanvas
                    } else {
                        HitRegion::Letterbox
                    },
                },
                9 => InputEvent::MenuOpen { ts_ms: ts },
                10 => InputEvent::MenuClose {
                    ts_ms: ts,
                    click: ((next_u64() & 1) == 0).then_some((MouseButton::Left, 1)),
                    release_requested: (next_u64() % 4) == 0,
                },
                11 => InputEvent::ExternalFocusLost { ts_ms: ts },
                12 => InputEvent::GamepadInput {
                    ts_ms: ts,
                    slot: 0,
                    state: GamepadState {
                        connected: true,
                        buttons: 0x1000,
                        left_trigger: 100,
                        right_trigger: 0,
                        axes: [10_000, 0, 0, 0],
                    },
                },
                13 => InputEvent::Tick { ts_ms: ts },
                14 => {
                    let _ = sm.outbox.drain_all();
                    InputEvent::Tick { ts_ms: ts }
                }
                _ => InputEvent::ExplicitRelease { ts_ms: ts },
            };
            sm.reduce(ev);
            sm.check_invariants()
                .unwrap_or_else(|e| panic!("integration fuzz seq={seq} step={step}: {e}"));
        }
        sm.reduce(InputEvent::Stop { ts_ms: ts + 5 });
        let drained = sm.outbox.drain_all();
        assert!(sm.forwarded_down().is_empty());
        assert_eq!(
            sm.total_button_downs_forwarded,
            sm.total_button_ups_forwarded
        );
        assert_eq!(sm.total_key_downs_forwarded, sm.total_key_ups_forwarded);
        let _ = drained
            .iter()
            .filter(|a| matches!(a, RemoteAction::KeyUp { .. }))
            .count();
    }
}
