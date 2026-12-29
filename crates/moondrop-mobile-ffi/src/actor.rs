//! Single-owner Tokio Session Actor for `libmoondrop_mobile.so` (`AD-27` / `AD-28`).
//!
//! Responsibilities:
//! - Owns one controlled Tokio runtime (`worker_threads(2)`), never invoking nested `block_on()`
//!   and never holding a state mutex across `MdPlatformV1` (`sign` / `video` / `opus`) callbacks.
//! - Enforces monotonic `(session_gen, codec_gen, surface_gen)` and `audio_route_gen` checks.
//! - Wires `moondrop_core`, `moondrop_stream_core`, `moondrop_client_core`, `moondrop_mesh`,
//!   and `moondrop_terminal` without duplicating business rules.
//! - Implements deterministic shutdown order and callback-drain gating for `md_mobile_stop`
//!   and `md_mobile_destroy`.

use crate::abi::{
    CallbackGate, MdBytes, MdGeneration, MdInput, MdVideo, PlatformBridge, PlatformIdentitySigner,
    ValidatedPlatform, MD_ACCESS_UNIT, MD_AV1, MD_AVC, MD_BUSY, MD_CSD, MD_DRAIN, MD_FAILURE,
    MD_HEVC, MD_INVALID, MD_LOST_REFERENCE, MD_NEED_IDR, MD_OK, MD_SMALL, MD_STALE,
};
use crate::config::{ResolvedTransportPolicy, SessionConfigDto};
use crate::events::EventQueue;
use crate::input_bridge::{apply_input_batch, ACTION_FIRST_FRAME_AUTHORIZED};
use moondrop_client_core::coord_client::{android_registration, CoordClient};
use moondrop_client_core::endpoint::{
    CapturePorts, DirectTransportProvider, TransportProvider, VerifiedPeerEndpoint,
};
use moondrop_client_core::route_selector::{
    quic_endpoint, Candidate, Link, NetworkChangeTracker, NetworkState, PathEvidence, RouteSelector,
};
use moondrop_client_core::transfer_source::{
    SourceCapabilities, SourceReader, StagingBudget, TransferResumeDecision, TransferSource,
};
use moondrop_core::config::StreamFecRouteTier;
use moondrop_core::path_guard;
use moondrop_core::protocol::{DeviceSummary, PeerPingResponse, SessionState};
use moondrop_mesh::{TunnelObservation, UserspaceMeshEngine};
use moondrop_stream_core::audio::{
    AudioPacket, AudioRouteEvent, AudioRouteMachine, AudioUplink, AvSyncClock, AvSyncMode,
    ConfirmedRoute, OpusFrame, OpusQueue, UnavailableUplink,
};
#[cfg(test)]
use moondrop_stream_core::input::CaptureState;
use moondrop_stream_core::input::{
    InputBindingConfig, LocalEffect, MultiSourceInput, RemoteAction,
};
use moondrop_stream_core::nvhttp::validate_session_url;
use moondrop_stream_core::pairing::{
    spki_server_id, PairAction, PairEvent, PairingStateMachine, SignAlgorithm, SignPurpose,
    SignRequest,
};
use moondrop_stream_core::session::{SessionGeneration, StreamRouteKind, TripleGeneration};
use moondrop_stream_core::video::{
    negotiate_video_mode, CapabilityProfile, CodecSpecificData, DecoderRecovery, ScmFlags,
    VideoCodec, VideoFormat, VideoRequest,
};
use moondrop_terminal::protocol::{GridSize, TERMINAL_ALPN};
use moondrop_terminal::ticket::Shell;
use moondrop_terminal::vt::VtTerminal;
use serde_json::{json, Map, Value};
use std::io;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::runtime::{Builder, Handle, Runtime};
use tracing::{debug, info, warn};
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LifecycleState {
    Created,
    Active,
    Stopping,
    Drained,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardedInputRecord {
    pub action: RemoteAction,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardedTextRecord {
    pub epoch: u64,
    pub text: String,
}

struct SessionInner {
    lifecycle: LifecycleState,
    session_gen: u64,
    created_at: Instant,
    config: SessionConfigDto,
    policy: ResolvedTransportPolicy,
    current_target: TripleGeneration,
    surface_attached: bool,
    first_frame_presented: bool,
    input: Option<MultiSourceInput>,
    click_seq_counter: u64,
    active_click_seqs: [Option<u64>; 5],
    forwarded_actions: Vec<RemoteAction>,
    forwarded_texts: Vec<ForwardedTextRecord>,
    decoder: Option<DecoderRecovery>,
    active_codec: VideoCodec,
    audio_route: AudioRouteMachine,
    audio_route_gen: u64,
    audio_enabled: bool,
    opus_queue: OpusQueue,
    av_clock: AvSyncClock,
    uplink: UnavailableUplink,
    network_tracker: NetworkChangeTracker,
    direct_transport: Arc<DirectTransportProvider>,
    pairing: Option<PairingStateMachine>,
    terminal: Option<VtTerminal>,
    mesh_engine: Option<UserspaceMeshEngine>,
    last_selected_route: Option<StreamRouteKind>,
    events: EventQueue,
    stopped_event_emitted: bool,
}

impl SessionInner {
    fn new() -> Self {
        let default_cfg = SessionConfigDto::default();
        let default_policy = default_cfg
            .validate()
            .expect("default SessionConfigDto must always be valid");
        let network_tracker = NetworkChangeTracker::new(NetworkState {
            network_id: 1,
            link: Link::Wifi,
            vpn_active: None,
            vpn_locked: None,
            virtual_ip: None,
        });
        Self {
            lifecycle: LifecycleState::Created,
            session_gen: 0,
            created_at: Instant::now(),
            config: default_cfg,
            policy: default_policy,
            current_target: TripleGeneration {
                session_gen: SessionGeneration(0),
                codec_gen: 0,
                surface_gen: 0,
            },
            surface_attached: false,
            first_frame_presented: false,
            input: None,
            click_seq_counter: 0,
            active_click_seqs: [None; 5],
            forwarded_actions: Vec::new(),
            forwarded_texts: Vec::new(),
            decoder: None,
            active_codec: VideoCodec::H264,
            audio_route: AudioRouteMachine::default(),
            audio_route_gen: 0,
            audio_enabled: false,
            opus_queue: OpusQueue::new(64),
            av_clock: AvSyncClock::new(AvSyncMode::GameLowLatency, 100_000),
            uplink: UnavailableUplink,
            network_tracker,
            direct_transport: Arc::new(DirectTransportProvider::new(1)),
            pairing: None,
            terminal: None,
            mesh_engine: None,
            last_selected_route: None,
            events: EventQueue::default(),
            stopped_event_emitted: false,
        }
    }

    fn elapsed_ms(&self) -> u64 {
        self.created_at.elapsed().as_millis() as u64
    }

    fn emit_event(
        &mut self,
        event_name: &str,
        fields: Map<String, Value>,
        critical: bool,
        terminal: bool,
    ) {
        if self.session_gen == 0 {
            return;
        }
        self.events
            .push_json(self.session_gen, event_name, fields, critical, terminal);
    }

    fn emit_stopped_once(&mut self) {
        if self.stopped_event_emitted || self.session_gen == 0 {
            return;
        }
        self.stopped_event_emitted = true;
        let mut fields = Map::new();
        fields.insert("drained".to_string(), json!(true));
        fields.insert(
            "forwarded_actions".to_string(),
            json!(self.forwarded_actions.len()),
        );
        self.emit_event("stopped", fields, true, true);
    }

    fn drain_input_outbox(&mut self) -> Vec<RemoteAction> {
        let Some(ref mut input) = self.input else {
            return Vec::new();
        };
        let drained = input.drain();
        if !drained.is_empty() {
            self.forwarded_actions.extend(drained.iter().copied());
        }
        drained
    }

    fn check_active_session(&self, session_gen: u64) -> Result<(), i32> {
        if session_gen == 0 {
            return Err(MD_INVALID);
        }
        if self.lifecycle != LifecycleState::Active || self.session_gen != session_gen {
            return Err(MD_STALE);
        }
        Ok(())
    }

    fn check_active_triple(&self, gen: MdGeneration) -> Result<TripleGeneration, i32> {
        self.check_active_session(gen.session_gen)?;
        let tag = TripleGeneration {
            session_gen: SessionGeneration(gen.session_gen),
            codec_gen: gen.codec_gen,
            surface_gen: gen.surface_gen,
        };
        if !self.surface_attached || tag != self.current_target {
            return Err(MD_STALE);
        }
        Ok(tag)
    }

    fn sync_audio_route(&mut self, route_gen: u64, enabled: bool) -> Result<(), i32> {
        if route_gen == 0 {
            return Err(MD_INVALID);
        }
        if route_gen < self.audio_route_gen {
            return Err(MD_STALE);
        }
        if route_gen > self.audio_route_gen {
            self.opus_queue.reset();
            self.av_clock.reset();
            let snap = self.audio_route.snapshot();
            if snap.state == moondrop_stream_core::audio::AudioRouteState::Stopped {
                let _ = self
                    .audio_route
                    .apply(snap.route_gen, AudioRouteEvent::Start);
            } else {
                let _ = self
                    .audio_route
                    .apply(snap.route_gen, AudioRouteEvent::RouteChange);
                let after = self.audio_route.snapshot();
                let _ = self
                    .audio_route
                    .apply(after.route_gen, AudioRouteEvent::ReopenHeadset);
            }
            self.audio_route_gen = route_gen;
        }

        let snap = self.audio_route.snapshot();
        if enabled {
            if snap.state == moondrop_stream_core::audio::AudioRouteState::Stopped {
                let opened = self
                    .audio_route
                    .apply(snap.route_gen, AudioRouteEvent::Start);
                let _ = self.audio_route.apply(
                    opened.route_gen,
                    AudioRouteEvent::Opened {
                        focus_granted: true,
                        actual: Some(ConfirmedRoute::SafeHeadset),
                        pcm_generation: opened.route_gen,
                    },
                );
            } else if snap.state == moondrop_stream_core::audio::AudioRouteState::Opening {
                let _ = self.audio_route.apply(
                    snap.route_gen,
                    AudioRouteEvent::Opened {
                        focus_granted: true,
                        actual: Some(ConfirmedRoute::SafeHeadset),
                        pcm_generation: snap.route_gen,
                    },
                );
            }
            self.audio_enabled = true;
        } else {
            self.audio_enabled = false;
            self.opus_queue.reset();
            let _ = self
                .audio_route
                .apply(snap.route_gen, AudioRouteEvent::FocusLoss);
        }
        Ok(())
    }

    fn handle_local_effects(&mut self, effects: &[LocalEffect]) {
        for effect in effects {
            match effect {
                LocalEffect::ShowLunarBar => {
                    self.emit_event("peek", Map::new(), true, false);
                }
                LocalEffect::HideLunarBar => {
                    self.emit_event("release", Map::new(), true, false);
                }
                _ => {}
            }
        }
    }
}

/// Opaque session handle exported across the C ABI (`typedef struct MdMobileHandle MdMobileHandle`).
pub struct MdMobileHandle {
    runtime: Option<Runtime>,
    platform: Arc<PlatformBridge>,
    state: Arc<Mutex<SessionInner>>,
    destroying: AtomicBool,
}

impl MdMobileHandle {
    pub fn create(platform: ValidatedPlatform) -> Result<Self, i32> {
        let runtime = Builder::new_multi_thread()
            .worker_threads(2)
            .max_blocking_threads(4)
            .thread_name("moondrop-mobile-actor")
            .enable_all()
            .build()
            .map_err(|_| MD_FAILURE)?;
        let gate = Arc::new(CallbackGate::new());
        let bridge = Arc::new(PlatformBridge::new(platform, gate));
        Ok(Self {
            runtime: Some(runtime),
            platform: bridge,
            state: Arc::new(Mutex::new(SessionInner::new())),
            destroying: AtomicBool::new(false),
        })
    }

    pub fn runtime_handle(&self) -> Result<Handle, i32> {
        self.runtime
            .as_ref()
            .map(Runtime::handle)
            .cloned()
            .ok_or(MD_FAILURE)
    }

    pub fn start(&self, session_gen: u64, config_json: &str) -> i32 {
        if session_gen == 0 {
            return MD_INVALID;
        }
        let raw_copy = Zeroizing::new(config_json.to_owned());
        let (dto, policy) = match SessionConfigDto::parse_and_validate(&raw_copy) {
            Ok(parsed) => parsed,
            Err(_) => return MD_INVALID,
        };

        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        match st.lifecycle {
            LifecycleState::Created => {}
            LifecycleState::Active => {
                return if session_gen <= st.session_gen {
                    MD_STALE
                } else {
                    MD_BUSY
                };
            }
            LifecycleState::Stopping | LifecycleState::Drained => return MD_STALE,
        }

        let initial_target = TripleGeneration {
            session_gen: SessionGeneration(session_gen),
            codec_gen: 0,
            surface_gen: 0,
        };
        let input = match MultiSourceInput::new(initial_target, InputBindingConfig::default(), 256)
        {
            Ok(m) => m,
            Err(_) => return MD_FAILURE,
        };

        st.lifecycle = LifecycleState::Active;
        st.session_gen = session_gen;
        st.config = dto;
        st.policy = policy.clone();
        st.current_target = initial_target;
        st.surface_attached = false;
        st.first_frame_presented = false;
        st.input = Some(input);
        st.decoder = Some(DecoderRecovery::new(
            initial_target,
            VideoCodec::H264,
            250,
            3,
        ));
        st.mesh_engine = Some(UserspaceMeshEngine::new());
        st.stopped_event_emitted = false;

        let mut fields = Map::new();
        fields.insert("execution_mode".to_string(), json!(policy.execution_mode));
        fields.insert("transport_mode".to_string(), json!(policy.transport_mode));
        fields.insert(
            "effective_kcp_proxy".to_string(),
            json!(policy.effective_kcp_proxy),
        );
        fields.insert(
            "effective_udp_fec".to_string(),
            json!(policy.effective_udp_fec),
        );
        fields.insert(
            "auto_fec_mesh_p2p".to_string(),
            json!(policy.auto_fec_mesh_p2p),
        );
        fields.insert(
            "auto_fec_relayed_or_unknown".to_string(),
            json!(policy.auto_fec_relayed_or_unknown),
        );
        fields.insert(
            "cloud_relay_max_bitrate_kbps".to_string(),
            json!(policy.cloud_relay_max_bitrate_kbps),
        );
        fields.insert("relay_fps_cap".to_string(), json!(policy.relay_fps_cap));
        fields.insert(
            "uplink_available".to_string(),
            json!(st.uplink.capabilities().available),
        );
        st.emit_event("started", fields, true, false);
        info!(
            session_gen,
            mode = policy.execution_mode,
            "mobile session started"
        );
        MD_OK
    }

    pub fn surface(&self, gen: MdGeneration, attached: u32) -> i32 {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Err(code) = st.check_active_session(gen.session_gen) {
            return code;
        }
        if gen.codec_gen == 0 || gen.surface_gen == 0 {
            return MD_INVALID;
        }

        let next = TripleGeneration {
            session_gen: SessionGeneration(gen.session_gen),
            codec_gen: gen.codec_gen,
            surface_gen: gen.surface_gen,
        };

        if attached != 0 {
            if next.surface_gen < st.current_target.surface_gen
                || next.codec_gen <= st.current_target.codec_gen
            {
                return MD_STALE;
            }
            st.current_target = next;
            st.surface_attached = true;
            st.first_frame_presented = false;
            if let Some(ref mut input) = st.input {
                let step = input.change_target(next);
                let effects = step.local_effects;
                let _ = st.drain_input_outbox();
                st.handle_local_effects(&effects);
            }
            let mut dec = DecoderRecovery::new(next, st.active_codec, 250, 3);
            let _ = dec.begin(next);
            st.decoder = Some(dec);

            let mut fields = Map::new();
            fields.insert("attached".to_string(), json!(true));
            fields.insert("codec_gen".to_string(), json!(next.codec_gen));
            fields.insert("surface_gen".to_string(), json!(next.surface_gen));
            st.emit_event("surface", fields, true, false);
            MD_OK
        } else {
            if !st.surface_attached || next != st.current_target {
                return MD_STALE;
            }
            let ts_ms = st.elapsed_ms();
            st.surface_attached = false;
            st.first_frame_presented = false;
            if let Some(ref mut input) = st.input {
                let step = input
                    .local(moondrop_stream_core::input::InputEvent::ExternalFocusLost { ts_ms });
                let effects = step.local_effects;
                let _ = st.drain_input_outbox();
                st.handle_local_effects(&effects);
            }
            if let Some(ref mut dec) = st.decoder {
                dec.stop(next);
                let _ = dec.drained(next);
            }
            let mut fields = Map::new();
            fields.insert("attached".to_string(), json!(false));
            fields.insert("codec_gen".to_string(), json!(next.codec_gen));
            fields.insert("surface_gen".to_string(), json!(next.surface_gen));
            st.emit_event("surface", fields, true, false);
            MD_OK
        }
    }

    pub fn input_batch(&self, gen: MdGeneration, records: &[MdInput]) -> i32 {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let tag = match st.check_active_triple(gen) {
            Ok(t) => t,
            Err(code) => return code,
        };

        // Handle first-frame action inline if present in batch.
        for rec in records {
            if rec.kind == crate::abi::MD_ACTION && rec.a == ACTION_FIRST_FRAME_AUTHORIZED {
                st.first_frame_presented = true;
                if let Some(ref mut input) = st.input {
                    let step = input.presented(tag, rec.time_ms);
                    let effects = step.local_effects;
                    st.handle_local_effects(&effects);
                }
            }
        }

        let SessionInner {
            ref mut input,
            ref mut click_seq_counter,
            ref mut active_click_seqs,
            ..
        } = *st;
        let Some(multi) = input.as_mut() else {
            return MD_STALE;
        };

        let outcome = apply_input_batch(multi, records, click_seq_counter, active_click_seqs);
        if outcome.invalid_count > 0 && outcome.accepted_count == 0 && outcome.stale_count == 0 {
            return MD_INVALID;
        }
        if outcome.stale_count > 0 && outcome.accepted_count == 0 {
            return MD_STALE;
        }

        let _ = st.drain_input_outbox();
        let all_effects: Vec<LocalEffect> = outcome
            .steps
            .into_iter()
            .flat_map(|s| s.local_effects)
            .collect();
        st.handle_local_effects(&all_effects);
        MD_OK
    }

    pub fn text(&self, gen: MdGeneration, epoch: u64, text: &str) -> i32 {
        if epoch == 0 {
            return MD_INVALID;
        }
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Err(code) = st.check_active_triple(gen) {
            return code;
        }
        let Some(ref input) = st.input else {
            return MD_STALE;
        };
        if epoch < input.machine().epoch() {
            return MD_STALE;
        }
        if !st.first_frame_presented || !input.machine().gate_open() {
            return MD_STALE;
        }
        if !text.is_empty() {
            st.forwarded_texts.push(ForwardedTextRecord {
                epoch,
                text: text.to_owned(),
            });
        }
        MD_OK
    }

    pub fn audio_route(&self, session_gen: u64, route_gen: u64, enabled: u32) -> i32 {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Err(code) = st.check_active_session(session_gen) {
            return code;
        }
        if let Err(code) = st.sync_audio_route(route_gen, enabled != 0) {
            return code;
        }
        MD_OK
    }

    pub fn command(&self, session_gen: u64, command_json: &str) -> i32 {
        let raw_copy = Zeroizing::new(command_json.to_owned());
        let value: Value = match serde_json::from_str(&raw_copy) {
            Ok(v) => v,
            Err(_) => return MD_INVALID,
        };
        let Some(obj) = value.as_object() else {
            return MD_INVALID;
        };
        let Some(op) = obj.get("op").and_then(Value::as_str) else {
            return MD_INVALID;
        };

        match op {
            "transport" => self.cmd_transport(session_gen, &raw_copy),
            "first_frame_presented" => self.cmd_first_frame(session_gen, obj),
            "invalidate_route" => self.cmd_invalidate_route(session_gen, obj),
            "stream_start" => self.cmd_stream_start(session_gen, obj),
            "stream_stop" => self.cmd_stream_stop(session_gen),
            "pair" | "spike_b" => self.cmd_pair(session_gen, obj),
            "sign_async" => self.cmd_sign_async(session_gen, obj),
            "video_csd" | "video_au" | "video_lost_reference" | "video_drain" => {
                self.cmd_video(session_gen, op, obj)
            }
            "audio_opus" => self.cmd_audio_opus(session_gen, obj),
            "file_drop" => self.cmd_file_drop(session_gen, obj),
            "transfer_checkpoint_stop" => self.cmd_transfer_stop(session_gen, obj),
            "terminal_open" => self.cmd_terminal_open(session_gen, obj),
            "terminal_input" => self.cmd_terminal_input(session_gen, obj),
            "terminal_resize" => self.cmd_terminal_resize(session_gen, obj),
            "terminal_close" => self.cmd_terminal_close(session_gen),
            "route_select" => self.cmd_route_select(session_gen, obj),
            "android_register_preview" => self.cmd_android_register_preview(session_gen, obj),
            "spike_a" | "spike_cancel" => self.cmd_spike_ack(session_gen, op, obj),
            _ => MD_INVALID,
        }
    }

    fn cmd_transport(&self, session_gen: u64, raw_json: &str) -> i32 {
        let (dto, policy) = match SessionConfigDto::parse_and_validate(raw_json) {
            Ok(v) => v,
            Err(_) => return MD_INVALID,
        };
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Err(code) = st.check_active_session(session_gen) {
            return code;
        }
        st.config = dto;
        st.policy = policy.clone();
        let mut fields = Map::new();
        fields.insert("transport_mode".to_string(), json!(policy.transport_mode));
        fields.insert(
            "effective_kcp_proxy".to_string(),
            json!(policy.effective_kcp_proxy),
        );
        fields.insert(
            "effective_udp_fec".to_string(),
            json!(policy.effective_udp_fec),
        );
        fields.insert(
            "auto_fec_mesh_p2p".to_string(),
            json!(policy.auto_fec_mesh_p2p),
        );
        fields.insert(
            "auto_fec_relayed_or_unknown".to_string(),
            json!(policy.auto_fec_relayed_or_unknown),
        );
        fields.insert(
            "effective_wan_yuv444".to_string(),
            json!(policy.effective_wan_yuv444),
        );
        fields.insert(
            "cloud_relay_max_bitrate_kbps".to_string(),
            json!(policy.cloud_relay_max_bitrate_kbps),
        );
        st.emit_event("transport_applied", fields, true, false);
        MD_OK
    }

    fn cmd_first_frame(&self, session_gen: u64, obj: &Map<String, Value>) -> i32 {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Err(code) = st.check_active_session(session_gen) {
            return code;
        }
        let codec_gen = obj
            .get("codec_gen")
            .and_then(Value::as_u64)
            .unwrap_or(st.current_target.codec_gen);
        let surface_gen = obj
            .get("surface_gen")
            .and_then(Value::as_u64)
            .unwrap_or(st.current_target.surface_gen);
        let ts_ms = obj
            .get("ts_ms")
            .and_then(Value::as_u64)
            .unwrap_or_else(|| st.elapsed_ms());
        let tag = TripleGeneration {
            session_gen: SessionGeneration(session_gen),
            codec_gen,
            surface_gen,
        };
        if !st.surface_attached || tag != st.current_target {
            return MD_STALE;
        }
        st.first_frame_presented = true;
        if let Some(ref mut input) = st.input {
            let step = input.presented(tag, ts_ms);
            let effects = step.local_effects;
            st.handle_local_effects(&effects);
        }
        let mut fields = Map::new();
        fields.insert("codec_gen".to_string(), json!(tag.codec_gen));
        fields.insert("surface_gen".to_string(), json!(tag.surface_gen));
        fields.insert("gate_open".to_string(), json!(true));
        st.emit_event("first_frame", fields, true, false);
        MD_OK
    }

    fn cmd_invalidate_route(&self, session_gen: u64, obj: &Map<String, Value>) -> i32 {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Err(code) = st.check_active_session(session_gen) {
            return code;
        }
        let next_network_id = obj
            .get("route_gen")
            .and_then(Value::as_u64)
            .unwrap_or_else(|| st.network_tracker.route_generation().saturating_add(1));
        let changed = st.network_tracker.update(NetworkState {
            network_id: next_network_id,
            link: Link::Other,
            vpn_active: obj.get("vpn_active").and_then(Value::as_bool),
            vpn_locked: obj.get("vpn_locked").and_then(Value::as_bool),
            virtual_ip: None,
        });
        let ts_ms = st.elapsed_ms();
        if let Some(ref mut input) = st.input {
            let step =
                input.local(moondrop_stream_core::input::InputEvent::ExternalFocusLost { ts_ms });
            let effects = step.local_effects;
            let _ = st.drain_input_outbox();
            st.handle_local_effects(&effects);
        }
        let mut fields = Map::new();
        fields.insert("active".to_string(), json!(false));
        fields.insert(
            "target".to_string(),
            json!(obj.get("target").and_then(Value::as_str).unwrap_or("")),
        );
        fields.insert(
            "route_generation".to_string(),
            json!(st.network_tracker.route_generation()),
        );
        fields.insert("invalidated".to_string(), json!(changed));
        st.emit_event("lease", fields, true, false);
        MD_OK
    }

    fn cmd_stream_start(&self, session_gen: u64, obj: &Map<String, Value>) -> i32 {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Err(code) = st.check_active_session(session_gen) {
            return code;
        }

        // Validate optional RTSP session URL using shared nvhttp validator.
        if let Some(url) = obj.get("session_url").and_then(Value::as_str) {
            let expected_host = obj
                .get("expected_host")
                .and_then(Value::as_str)
                .unwrap_or("");
            let expected_port = obj
                .get("expected_rtsp_port")
                .and_then(Value::as_u64)
                .and_then(|p| u16::try_from(p).ok())
                .unwrap_or(48010);
            if validate_session_url(url, expected_host, expected_port).is_err() {
                return MD_INVALID;
            }
        }

        let width = obj
            .get("width")
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(1920);
        let height = obj
            .get("height")
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(1080);
        let requested_fps = obj
            .get("fps")
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(60);
        let want_444 = obj.get("yuv444").and_then(Value::as_bool).unwrap_or(false);
        let route = st.last_selected_route.unwrap_or(StreamRouteKind::DirectP2p);

        let caps = CapabilityProfile {
            host_scm: ScmFlags(ScmFlags::H264 | ScmFlags::HEVC | ScmFlags::AV1_MAIN8),
            host_verified_formats: vec![
                VideoFormat::H264_420_8,
                VideoFormat::HEVC_MAIN,
                VideoFormat::AV1_MAIN8,
            ],
            gpu_hw_decode_formats: vec![
                VideoFormat::H264_420_8,
                VideoFormat::HEVC_MAIN,
                VideoFormat::AV1_MAIN8,
            ],
            gpu_direct_sample_supported: true,
            gpu_copy_supported: false,
            software_decode_formats: Vec::new(),
            host_hdr_display_active: Some(false),
            decoder_hdr10_formats: Vec::new(),
            surface_hdr10_supported: false,
            output_hdr10_supported: false,
            color_signaling_matches: true,
            metadata_valid: false,
            max_width: 3840,
            max_height: 2160,
            max_fps: 165,
        };
        let req = VideoRequest {
            preferred_codec: Some(VideoCodec::H264),
            width,
            height,
            fps: requested_fps,
            want_444,
            wan_yuv444: st.policy.wan_yuv444,
            route: Some(route),
            strict_hw: true,
            strict_zero_copy: true,
            ..VideoRequest::default()
        };
        let mode = match negotiate_video_mode(&req, &caps) {
            Ok(m) => m,
            Err(_) => return MD_INVALID,
        };
        st.active_codec = mode.video_format.codec();
        let tier = match route {
            StreamRouteKind::DirectLan => StreamFecRouteTier::DirectLan,
            StreamRouteKind::DirectIpv6 => StreamFecRouteTier::DirectIpv6,
            StreamRouteKind::DirectP2p => StreamFecRouteTier::MeshDirectP2p,
            StreamRouteKind::RelayedEmergency => StreamFecRouteTier::RelayedOrUnknown,
        };
        let fec_req = st
            .policy
            .capture_fec_request(tier, st.policy.effective_udp_fec);
        let stream_policy = route.policy();

        let mut fields = Map::new();
        fields.insert("fps".to_string(), json!(mode.fps));
        fields.insert("width".to_string(), json!(mode.width));
        fields.insert("height".to_string(), json!(mode.height));
        fields.insert("fec_percentage".to_string(), json!(fec_req.fec_percentage));
        fields.insert("packet_size".to_string(), json!(stream_policy.packet_size));
        fields.insert("remote".to_string(), json!(stream_policy.remote));
        st.emit_event("stream", fields, true, false);
        MD_OK
    }

    fn cmd_stream_stop(&self, session_gen: u64) -> i32 {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Err(code) = st.check_active_session(session_gen) {
            return code;
        }
        let ts_ms = st.elapsed_ms();
        st.first_frame_presented = false;
        if let Some(ref mut input) = st.input {
            let step =
                input.local(moondrop_stream_core::input::InputEvent::ExplicitRelease { ts_ms });
            let effects = step.local_effects;
            let _ = st.drain_input_outbox();
            st.handle_local_effects(&effects);
        }
        let mut fields = Map::new();
        fields.insert("active".to_string(), json!(false));
        fields.insert("target".to_string(), json!(""));
        st.emit_event("lease", fields, true, false);
        MD_OK
    }

    fn cmd_pair(&self, session_gen: u64, obj: &Map<String, Value>) -> i32 {
        let key_ref = match obj.get("key_ref").and_then(Value::as_str) {
            Some(k) if !k.is_empty() && k.len() <= crate::abi::MAX_KEY_REF_BYTES => k.to_owned(),
            _ => return MD_INVALID,
        };
        let target = obj
            .get("target")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let challenge = obj
            .get("challenge")
            .and_then(Value::as_str)
            .unwrap_or("pair-challenge")
            .as_bytes()
            .to_vec();

        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Err(code) = st.check_active_session(session_gen) {
                return code;
            }
            let now = st.elapsed_ms();
            let mut sm = PairingStateMachine::new(session_gen, now.saturating_add(30_000));
            let _ = sm.step(session_gen, now, PairEvent::Start);
            if let Some(server_spki) = obj.get("server_spki_hex").and_then(Value::as_str) {
                let server_id = spki_server_id(server_spki.as_bytes()).unwrap_or_default();
                let act = sm.step(
                    session_gen,
                    now.saturating_add(1),
                    PairEvent::Preflight {
                        authorized: true,
                        capture_online: true,
                        credentials_configured: true,
                        capture_server_id: &server_id,
                    },
                );
                debug!(?act, "pairing preflight evaluated");
            }
            st.pairing = Some(sm);
        }

        // Dispatch platform signing on our controlled Tokio worker WITHOUT holding state mutex!
        let Ok(handle) = self.runtime_handle() else {
            return MD_FAILURE;
        };
        let Some(worker_guard) = self.platform.gate().enter_worker() else {
            return MD_STALE;
        };
        let bridge = Arc::clone(&self.platform);
        let state = Arc::clone(&self.state);

        handle.spawn_blocking(move || {
            let _worker = worker_guard;
            let signer = PlatformIdentitySigner::new(bridge, session_gen, key_ref.clone());
            let req = SignRequest {
                key_ref: key_ref.clone(),
                purpose: SignPurpose::NvhttpPairChallenge,
                algorithm: SignAlgorithm::RsaPkcs1v15Sha256,
                message: challenge,
                generation: session_gen,
            };
            let result = req.delegate(
                &signer,
                &key_ref,
                SignPurpose::NvhttpPairChallenge,
                session_gen,
            );
            let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
            if st.session_gen != session_gen || st.lifecycle == LifecycleState::Drained {
                return;
            }
            match result {
                Ok(sig) => {
                    let mut fields = Map::new();
                    fields.insert("target".to_string(), json!(target));
                    fields.insert("key_ref".to_string(), json!(key_ref));
                    fields.insert("signature_len".to_string(), json!(sig.len()));
                    fields.insert("protocol_verified".to_string(), json!(false));
                    fields.insert("permissions_granted".to_string(), json!(false));
                    st.emit_event("pair_signed", fields, true, false);
                }
                Err(_) => {
                    let now = st.elapsed_ms();
                    if let Some(ref mut sm) = st.pairing {
                        let _ = sm.step(session_gen, now, PairEvent::Cancel);
                        let _ = sm.step(session_gen, now, PairEvent::Reconciled);
                    }
                    st.emit_event("reconciled", Map::new(), true, false);
                }
            }
        });

        MD_OK
    }

    fn cmd_sign_async(&self, session_gen: u64, obj: &Map<String, Value>) -> i32 {
        let key_ref = match obj.get("key_ref").and_then(Value::as_str) {
            Some(k) if !k.is_empty() && k.len() <= crate::abi::MAX_KEY_REF_BYTES => k.to_owned(),
            _ => return MD_INVALID,
        };
        let purpose = match obj.get("purpose").and_then(Value::as_str) {
            Some("tls") => SignPurpose::NvhttpsTlsHandshake,
            Some("pair") | None => SignPurpose::NvhttpPairChallenge,
            _ => return MD_INVALID,
        };
        let algorithm = match obj.get("algorithm").and_then(Value::as_str) {
            Some("rsa_pss_sha256") => SignAlgorithm::RsaPssSha256,
            Some("rsa_sha256") | None => SignAlgorithm::RsaPkcs1v15Sha256,
            _ => return MD_INVALID,
        };
        let message = obj
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("")
            .as_bytes()
            .to_vec();
        if message.len() > crate::abi::MAX_SIGN_MESSAGE_BYTES {
            return MD_INVALID;
        }

        {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Err(code) = st.check_active_session(session_gen) {
                return code;
            }
        }

        let Ok(handle) = self.runtime_handle() else {
            return MD_FAILURE;
        };
        let Some(worker_guard) = self.platform.gate().enter_worker() else {
            return MD_STALE;
        };
        let bridge = Arc::clone(&self.platform);
        let state = Arc::clone(&self.state);

        handle.spawn_blocking(move || {
            let _worker = worker_guard;
            let signer = PlatformIdentitySigner::new(bridge, session_gen, key_ref.clone());
            let req = SignRequest {
                key_ref: key_ref.clone(),
                purpose,
                algorithm,
                message,
                generation: session_gen,
            };
            let res = req.delegate(&signer, &key_ref, purpose, session_gen);
            let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
            if st.session_gen != session_gen || st.lifecycle == LifecycleState::Drained {
                return;
            }
            let mut fields = Map::new();
            fields.insert("key_ref".to_string(), json!(key_ref));
            match res {
                Ok(sig) => {
                    fields.insert("ok".to_string(), json!(true));
                    fields.insert("signature_len".to_string(), json!(sig.len()));
                }
                Err(err) => {
                    fields.insert("ok".to_string(), json!(false));
                    fields.insert("error".to_string(), json!(err.to_string()));
                }
            }
            st.emit_event("sign_result", fields, true, false);
        });
        MD_OK
    }

    fn cmd_video(&self, session_gen: u64, op: &str, obj: &Map<String, Value>) -> i32 {
        let (target, codec_enum) = {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Err(code) = st.check_active_session(session_gen) {
                return code;
            }
            if !st.surface_attached {
                return MD_STALE;
            }
            (st.current_target, st.active_codec)
        };

        let kind = match op {
            "video_csd" => MD_CSD,
            "video_au" => MD_ACCESS_UNIT,
            "video_lost_reference" => MD_LOST_REFERENCE,
            "video_drain" => MD_DRAIN,
            _ => return MD_INVALID,
        };
        let codec_id = match codec_enum {
            VideoCodec::H264 => MD_AVC,
            VideoCodec::Hevc => MD_HEVC,
            VideoCodec::Av1 => MD_AV1,
        };
        let width = obj.get("width").and_then(Value::as_u64).unwrap_or(1920) as u32;
        let height = obj.get("height").and_then(Value::as_u64).unwrap_or(1080) as u32;
        let profile = obj.get("profile").and_then(Value::as_u64).unwrap_or(8) as u32;
        let random_access = u32::from(
            obj.get("random_access")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        );
        let pts_us = obj.get("pts_us").and_then(Value::as_i64).unwrap_or(0);
        let decoder_name = obj
            .get("decoder_name")
            .and_then(Value::as_str)
            .unwrap_or("c2.android.avc.decoder")
            .as_bytes()
            .to_vec();
        let sps = parse_byte_array(obj.get("sps"));
        let pps = parse_byte_array(obj.get("pps"));
        let vps = parse_byte_array(obj.get("vps"));
        let payload = parse_byte_array(obj.get("payload"));

        if kind == MD_CSD {
            let valid = match codec_enum {
                VideoCodec::H264 => CodecSpecificData::H264 {
                    sps: &sps,
                    pps: &pps,
                }
                .valid_for(VideoCodec::H264),
                VideoCodec::Hevc => CodecSpecificData::Hevc {
                    vps: &vps,
                    sps: &sps,
                    pps: &pps,
                }
                .valid_for(VideoCodec::Hevc),
                VideoCodec::Av1 => CodecSpecificData::Av1 {
                    config_record: &[0x81, 0, 0, 0],
                    sequence_header_obu: &payload,
                }
                .valid_for(VideoCodec::Av1),
            };
            if !valid {
                return MD_INVALID;
            }
        }

        let video = MdVideo {
            gen: MdGeneration {
                session_gen: target.session_gen.0,
                codec_gen: target.codec_gen,
                surface_gen: target.surface_gen,
            },
            kind,
            codec: codec_id,
            width,
            height,
            profile,
            random_access,
            pts_us,
            decoder_name: MdBytes::from_slice(&decoder_name),
            vps: MdBytes::from_slice(&vps),
            sps: MdBytes::from_slice(&sps),
            pps: MdBytes::from_slice(&pps),
            payload: MdBytes::from_slice(&payload),
        };

        // Never hold actor mutex while calling platform.video!
        let rc = self.platform.invoke_video(&video);

        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.session_gen != session_gen || st.current_target != target {
            return MD_STALE;
        }
        if let Some(ref mut dec) = st.decoder {
            match kind {
                MD_CSD if rc == MD_OK || rc == MD_NEED_IDR => {
                    let csd = match codec_enum {
                        VideoCodec::H264 => CodecSpecificData::H264 {
                            sps: &sps,
                            pps: &pps,
                        },
                        VideoCodec::Hevc => CodecSpecificData::Hevc {
                            vps: &vps,
                            sps: &sps,
                            pps: &pps,
                        },
                        VideoCodec::Av1 => CodecSpecificData::Av1 {
                            config_record: &[0x81, 0, 0, 0],
                            sequence_header_obu: &payload,
                        },
                    };
                    if dec.configured(target, csd) {
                        let _ = dec.output_ready(target);
                    }
                }
                MD_ACCESS_UNIT => {
                    let _ = dec.submitted(target, random_access != 0, rc == MD_OK);
                }
                MD_LOST_REFERENCE => {
                    dec.lost_reference(target);
                }
                _ => {}
            }
        }
        rc
    }

    fn cmd_audio_opus(&self, session_gen: u64, obj: &Map<String, Value>) -> i32 {
        let frame_ms = obj.get("frame_ms").and_then(Value::as_u64).unwrap_or(10) as u32;
        let Some(frame) = OpusFrame::from_ms(frame_ms) else {
            return MD_INVALID;
        };
        let config = u32::from(obj.get("config").and_then(Value::as_bool).unwrap_or(false));
        let data = parse_byte_array(obj.get("data"));
        if config != 0 && !data.is_empty() {
            return MD_INVALID;
        }

        let route_gen = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Err(code) = st.check_active_session(session_gen) {
                return code;
            }
            if !st.audio_enabled || st.audio_route_gen == 0 {
                return MD_STALE;
            }
            let packet = if config != 0 {
                AudioPacket::Configure(frame)
            } else if data.is_empty() {
                AudioPacket::Plc
            } else {
                AudioPacket::Data(data.clone())
            };
            if st.opus_queue.push(packet).is_err() {
                return MD_BUSY;
            }
            let _ = st.opus_queue.pop();
            st.audio_route_gen
        };

        // Never hold actor mutex while calling platform.opus!
        self.platform
            .invoke_opus(session_gen, route_gen, config, frame_ms, &data)
    }

    fn cmd_file_drop(&self, session_gen: u64, obj: &Map<String, Value>) -> i32 {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Err(code) = st.check_active_session(session_gen) {
            return code;
        }
        let Some(display_name) = obj.get("display_name").and_then(Value::as_str) else {
            return MD_INVALID;
        };
        if path_guard::validate_single_name(display_name).is_err() {
            return MD_INVALID;
        }
        let Some(transfer_id) = obj.get("transfer_id").and_then(Value::as_str) else {
            return MD_INVALID;
        };
        let size = obj.get("size").and_then(Value::as_u64);
        let seekable = obj
            .get("seekable")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let reopenable = obj
            .get("reopenable")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let confirmed = obj
            .get("confirmed_offset")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let same_version = obj
            .get("same_version")
            .and_then(Value::as_bool)
            .unwrap_or(true);

        let probe = DescriptorTransferProbe {
            caps: SourceCapabilities {
                seekable,
                reopenable,
                stable_version: same_version,
            },
            size,
        };
        let decision = TransferResumeDecision::decide(
            &probe,
            confirmed,
            same_version,
            Some(StagingBudget {
                permitted: false,
                max_bytes: 0,
                free_bytes: 0,
            }),
        );
        if decision == TransferResumeDecision::Reject {
            return MD_INVALID;
        }

        let mut fields = Map::new();
        fields.insert("transfer_id".to_string(), json!(transfer_id));
        fields.insert("display_name".to_string(), json!(display_name));
        fields.insert("decision".to_string(), json!(format!("{decision:?}")));
        st.emit_event("transfer_queued", fields, true, false);
        MD_OK
    }

    fn cmd_transfer_stop(&self, session_gen: u64, obj: &Map<String, Value>) -> i32 {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Err(code) = st.check_active_session(session_gen) {
            return code;
        }
        let transfer_id = obj.get("transfer_id").and_then(Value::as_str).unwrap_or("");
        let mut fields = Map::new();
        fields.insert("transfer_id".to_string(), json!(transfer_id));
        st.emit_event("transfer_checkpointed", fields, true, false);
        MD_OK
    }

    fn cmd_terminal_open(&self, session_gen: u64, obj: &Map<String, Value>) -> i32 {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Err(code) = st.check_active_session(session_gen) {
            return code;
        }
        let cols = obj.get("cols").and_then(Value::as_u64).unwrap_or(80) as u16;
        let rows = obj.get("rows").and_then(Value::as_u64).unwrap_or(24) as u16;
        let Ok(grid) = GridSize::new(cols, rows) else {
            return MD_INVALID;
        };
        let shell_name = obj
            .get("shell")
            .and_then(Value::as_str)
            .unwrap_or("powershell");
        let shell = match shell_name {
            "cmd" => Shell::Cmd,
            "powershell" => Shell::PowerShell,
            _ => return MD_INVALID,
        };
        st.terminal = Some(VtTerminal::new(grid));
        let mut fields = Map::new();
        fields.insert(
            "alpn".to_string(),
            json!(String::from_utf8_lossy(TERMINAL_ALPN)),
        );
        fields.insert("shell".to_string(), json!(format!("{shell:?}")));
        fields.insert("cols".to_string(), json!(grid.cols()));
        fields.insert("rows".to_string(), json!(grid.rows()));
        st.emit_event("terminal_ready", fields, true, false);
        MD_OK
    }

    fn cmd_terminal_input(&self, session_gen: u64, obj: &Map<String, Value>) -> i32 {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Err(code) = st.check_active_session(session_gen) {
            return code;
        }
        let Some(data) = obj.get("data").and_then(Value::as_str) else {
            return MD_INVALID;
        };
        let Some(ref mut vt) = st.terminal else {
            return MD_STALE;
        };
        vt.feed(data.as_bytes());
        let first_row = vt.row_text(0);
        let mut fields = Map::new();
        fields.insert("text".to_string(), json!(first_row.trim_end()));
        st.emit_event("terminal_screen", fields, false, false);
        MD_OK
    }

    fn cmd_terminal_resize(&self, session_gen: u64, obj: &Map<String, Value>) -> i32 {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Err(code) = st.check_active_session(session_gen) {
            return code;
        }
        let cols = obj.get("cols").and_then(Value::as_u64).unwrap_or(0) as u16;
        let rows = obj.get("rows").and_then(Value::as_u64).unwrap_or(0) as u16;
        let Ok(grid) = GridSize::new(cols, rows) else {
            return MD_INVALID;
        };
        let Some(ref mut vt) = st.terminal else {
            return MD_STALE;
        };
        vt.resize(grid);
        MD_OK
    }

    fn cmd_terminal_close(&self, session_gen: u64) -> i32 {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Err(code) = st.check_active_session(session_gen) {
            return code;
        }
        st.terminal = None;
        st.emit_event("terminal_closed", Map::new(), true, false);
        MD_OK
    }

    fn cmd_route_select(&self, session_gen: u64, obj: &Map<String, Value>) -> i32 {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Err(code) = st.check_active_session(session_gen) {
            return code;
        }
        let Some(device_id) = obj.get("device_id").and_then(Value::as_str) else {
            return MD_INVALID;
        };
        let Some(ip_str) = obj.get("logical_ip").and_then(Value::as_str) else {
            return MD_INVALID;
        };
        let Ok(ip) = ip_str.parse::<IpAddr>() else {
            return MD_INVALID;
        };
        let Some(cert_sha256) = obj.get("daemon_cert_sha256").and_then(Value::as_str) else {
            return MD_INVALID;
        };
        let transfer_port = obj
            .get("transfer_port")
            .and_then(Value::as_u64)
            .and_then(|p| u16::try_from(p).ok())
            .unwrap_or(29876);
        let capture_base = obj
            .get("capture_base_port")
            .and_then(Value::as_u64)
            .and_then(|p| u16::try_from(p).ok())
            .unwrap_or(47989);
        let Ok(ports) = CapturePorts::new(capture_base) else {
            return MD_INVALID;
        };
        let summary = DeviceSummary {
            policy_gen: 0,
            proof_pubkey_b64: None,
            capabilities: None,
            device_id: device_id.to_owned(),
            name: device_id.to_owned(),
            os: "Windows".to_owned(),
            cert_sha256: cert_sha256.to_owned(),
            mesh_ipv4: ip.to_string(),
            mesh_ip: Some(ip.to_string()),
            public_ipv4: None,
            ipv6_addrs: Vec::new(),
            lan_addrs: Vec::new(),
            mac_addrs: Vec::new(),
            transfer_port,
            session_state: SessionState::Active,
            capture_online: true,
            capture_port: capture_base,
            capture_busy: false,
            active_controller_device_id: None,
            active_controller_name: None,
            terminal_ready: false,
            allow_control: true,
            allow_file_drop: true,
            wol_enabled: false,
            online: true,
            last_seen: 0,
        };
        let Ok(mut peer) = VerifiedPeerEndpoint::from_summary(&summary, ip, ports) else {
            return MD_INVALID;
        };
        if let Some(quic_port) = obj
            .get("quic_port")
            .and_then(Value::as_u64)
            .and_then(|p| u16::try_from(p).ok())
        {
            let ping = PeerPingResponse {
                device_id: device_id.to_owned(),
                device_name: device_id.to_owned(),
                session_state: SessionState::Active,
                capture_online: true,
                capture_credentials_configured: Some(true),
                capture_busy: false,
                terminal_ready: false,
                active_controller_device_id: None,
                active_controller_name: None,
                gamepad_driver_ready: None,
                virtual_display_ready: None,
                shared_drive_enabled: None,
                quic_port: Some(quic_port),
                capture_server_id: None,
                allow_control: true,
                allow_file_drop: true,
                server_time: 0,
            };
            if let Ok(updated) = peer.with_pinned_ping(&ping) {
                peer = updated;
            }
        }
        let obs = match obj.get("observation").and_then(Value::as_str) {
            Some("direct") => TunnelObservation::Direct,
            Some("relayed") => TunnelObservation::Relayed,
            _ => TunnelObservation::Unknown,
        };
        let udp_fec_active = obj
            .get("udp_fec_active")
            .and_then(Value::as_bool)
            .unwrap_or(st.policy.effective_udp_fec);
        let evidence = if ip.is_ipv6() {
            PathEvidence::Ipv6
        } else {
            PathEvidence::Mesh {
                observation: obs,
                udp_fec_active,
            }
        };
        let selector = RouteSelector {
            policy: st.config.route_policy,
            allow_relay: st.policy.allow_cloud_relay_emergency,
            force_relay: st.policy.force_bgp_relay,
            relay_max_kbps: st.policy.cloud_relay_max_bitrate_kbps,
            manual_fec: st.policy.fec_percentage_override,
        };
        let kbps = st.policy.wan_start_bitrate_kbps;
        let fps = st.config.preset.fps();
        let Some(selected) = selector.select(
            &[Candidate {
                peer: peer.clone(),
                evidence,
            }],
            kbps,
            fps,
        ) else {
            return MD_INVALID;
        };
        let quic = quic_endpoint(&selected.peer, Some(1200));
        st.last_selected_route = Some(selected.kind);

        let mut fields = Map::new();
        fields.insert(
            "route_kind".to_string(),
            json!(format!("{:?}", selected.kind)),
        );
        fields.insert("fec_percentage".to_string(), json!(selected.fec_percentage));
        fields.insert("max_kbps".to_string(), json!(selected.max_kbps));
        fields.insert("max_fps".to_string(), json!(selected.max_fps));
        fields.insert("verified_p2p".to_string(), json!(selected.verified_p2p()));
        fields.insert(
            "quic_endpoint".to_string(),
            json!(quic.map(|addr| addr.to_string())),
        );
        st.emit_event("route_selected", fields, true, false);
        MD_OK
    }

    fn cmd_android_register_preview(&self, session_gen: u64, obj: &Map<String, Value>) -> i32 {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Err(code) = st.check_active_session(session_gen) {
            return code;
        }
        let name = obj
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let cert_sha256 = obj
            .get("cert_sha256")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let proof_pubkey_b64 = obj
            .get("proof_pubkey_b64")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let Ok(reg) = android_registration(name, None, cert_sha256, proof_pubkey_b64) else {
            return MD_INVALID;
        };
        if let Some(primary) = obj.get("coord_url").and_then(Value::as_str) {
            let pins: Vec<String> = obj
                .get("coord_cert_pins")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            if CoordClient::new(primary, None, &pins).is_err() {
                return MD_INVALID;
            }
        }
        let mut fields = Map::new();
        fields.insert("os".to_string(), json!(reg.os));
        fields.insert("transfer_port".to_string(), json!(reg.transfer_port));
        fields.insert("capabilities".to_string(), json!(reg.capabilities));
        st.emit_event("register_validated", fields, true, false);
        MD_OK
    }

    fn cmd_spike_ack(&self, session_gen: u64, op: &str, obj: &Map<String, Value>) -> i32 {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Err(code) = st.check_active_session(session_gen) {
            return code;
        }
        let mut fields = Map::new();
        fields.insert("op".to_string(), json!(op));
        fields.insert(
            "target".to_string(),
            json!(obj.get("target").and_then(Value::as_str).unwrap_or("")),
        );
        st.emit_event("spike_ack", fields, true, false);
        MD_OK
    }

    pub fn poll_event(
        &self,
        session_gen: u64,
        out_cap: usize,
    ) -> Result<Option<Vec<u8>>, (i32, usize)> {
        if session_gen == 0 {
            return Err((MD_INVALID, 0));
        }
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.session_gen == 0 || st.session_gen != session_gen {
            return Err((MD_STALE, 0));
        }
        match st.events.poll_into(out_cap) {
            Ok(Some(bytes)) => Ok(Some(bytes)),
            Ok(None) => Ok(None),
            Err(required) => Err((MD_SMALL, required)),
        }
    }

    /// Deterministic shutdown sequence:
    /// 1. Neutralize input
    /// 2. Close new submissions
    /// 3. Cancel & wake I/O
    /// 4. Gate Surface / video
    /// 5. Stop audio
    /// 6. Callback drain -> mark drained -> emit `stopped` event
    pub fn stop(&self, session_gen: u64) -> i32 {
        if session_gen == 0 {
            return MD_INVALID;
        }
        let mesh_to_stop = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if st.session_gen == 0 || st.session_gen != session_gen {
                return MD_STALE;
            }
            if st.lifecycle == LifecycleState::Drained {
                return MD_OK;
            }

            let ts_ms = st.elapsed_ms();
            // 1. Neutralize input (releases all held keys/buttons/gamepads in reverse order)
            if let Some(ref mut input) = st.input {
                let step = input.local(moondrop_stream_core::input::InputEvent::Stop { ts_ms });
                let effects = step.local_effects;
                let _ = st.drain_input_outbox();
                st.handle_local_effects(&effects);
            }

            // 2. Close new submissions
            st.lifecycle = LifecycleState::Stopping;

            // 3. Cancel & wake I/O
            let cur_route_gen = st.network_tracker.route_generation();
            let _ = st.network_tracker.update(NetworkState {
                network_id: cur_route_gen.saturating_add(1),
                link: Link::Offline,
                vpn_active: None,
                vpn_locked: None,
                virtual_ip: None,
            });
            st.direct_transport.cancel_generation(cur_route_gen);
            let mesh = st.mesh_engine.take();
            if let Some(ref mut sm) = st.pairing {
                let _ = sm.step(session_gen, ts_ms, PairEvent::Cancel);
                let _ = sm.step(session_gen, ts_ms, PairEvent::Reconciled);
            }
            st.terminal = None;

            // 4. Gate Surface / video
            st.surface_attached = false;
            st.first_frame_presented = false;
            let target = st.current_target;
            if let Some(ref mut dec) = st.decoder {
                dec.stop(target);
                let _ = dec.drained(target);
            }

            // 5. Stop audio
            st.audio_enabled = false;
            st.opus_queue.reset();
            st.av_clock.reset();
            st.uplink.stop();
            let snap = st.audio_route.snapshot();
            let closing = st.audio_route.apply(snap.route_gen, AudioRouteEvent::Stop);
            let _ = st
                .audio_route
                .apply(closing.route_gen, AudioRouteEvent::Closed);
            mesh
        };

        // Stop userspace mesh cleanly if it was ever started.
        if let Some(mut engine) = mesh_to_stop {
            if engine.generation() > 0 {
                if let Ok(rt) = self.runtime_handle() {
                    if let Some(guard) = self.platform.gate().enter_worker() {
                        rt.spawn(async move {
                            let _guard = guard;
                            if let Err(err) = engine.stop().await {
                                warn!(?err, "userspace mesh stop returned error");
                            }
                        });
                    }
                }
            }
        }

        // 6. Callback drain -> mark drained -> emit `stopped` event
        let state_for_drain = Arc::clone(&self.state);
        self.platform.gate().begin_stop(Some(Box::new(move || {
            let mut st = state_for_drain.lock().unwrap_or_else(|e| e.into_inner());
            st.lifecycle = LifecycleState::Drained;
            st.emit_stopped_once();
        })));

        MD_OK
    }

    /// Checks whether this handle can be destroyed; returns `MD_BUSY` while any callback
    /// or background worker is still active, and `MD_OK` once completely drained.
    pub fn try_begin_destroy(&self) -> i32 {
        let session_gen = {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.session_gen
        };
        if session_gen != 0 {
            let _ = self.stop(session_gen);
        } else {
            let state_for_drain = Arc::clone(&self.state);
            self.platform.gate().begin_stop(Some(Box::new(move || {
                let mut st = state_for_drain.lock().unwrap_or_else(|e| e.into_inner());
                st.lifecycle = LifecycleState::Drained;
            })));
        }

        if !self.platform.gate().is_fully_drained() {
            return MD_BUSY;
        }
        if self
            .destroying
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return MD_BUSY;
        }
        if !self.platform.gate().is_fully_drained() {
            self.destroying.store(false, Ordering::SeqCst);
            return MD_BUSY;
        }
        MD_OK
    }

    /// Shuts down the owned Tokio runtime safely without panicking even if called from a Tokio thread.
    pub fn shutdown_runtime(mut self) {
        if let Some(rt) = self.runtime.take() {
            if Handle::try_current().is_ok() {
                rt.shutdown_background();
            } else {
                rt.shutdown_timeout(Duration::from_millis(250));
            }
        }
    }

    /// Internal inspection helper for tests (never exposed over C ABI).
    #[cfg(test)]
    pub(crate) fn snapshot_for_test(&self) -> TestSnapshot {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        TestSnapshot {
            lifecycle: st.lifecycle,
            session_gen: st.session_gen,
            surface_attached: st.surface_attached,
            first_frame_presented: st.first_frame_presented,
            capture_state: st.input.as_ref().map(|i| i.machine().state()),
            input_epoch: st.input.as_ref().map(|i| i.machine().epoch()).unwrap_or(0),
            forwarded_down_len: st
                .input
                .as_ref()
                .map(|i| i.machine().forwarded_down().len())
                .unwrap_or(0),
            forwarded_actions: st.forwarded_actions.clone(),
            forwarded_texts: st.forwarded_texts.clone(),
            policy: st.policy.clone(),
            in_flight_callbacks: self.platform.gate().in_flight_callbacks(),
            active_workers: self.platform.gate().active_workers(),
            drained: self.platform.gate().is_fully_drained(),
            event_queue_len: st.events.len(),
        }
    }

    #[cfg(test)]
    pub(crate) fn platform_bridge(&self) -> Arc<PlatformBridge> {
        Arc::clone(&self.platform)
    }
}

#[cfg(test)]
#[derive(Debug)]
pub(crate) struct TestSnapshot {
    pub lifecycle: LifecycleState,
    pub session_gen: u64,
    pub surface_attached: bool,
    pub first_frame_presented: bool,
    pub capture_state: Option<CaptureState>,
    pub input_epoch: u64,
    pub forwarded_down_len: usize,
    pub forwarded_actions: Vec<RemoteAction>,
    pub forwarded_texts: Vec<ForwardedTextRecord>,
    pub policy: ResolvedTransportPolicy,
    pub in_flight_callbacks: usize,
    pub active_workers: usize,
    pub drained: bool,
    pub event_queue_len: usize,
}

/// Lightweight metadata probe implementing `TransferSource` for SAF descriptor capability evaluation.
struct DescriptorTransferProbe {
    caps: SourceCapabilities,
    size: Option<u64>,
}

impl TransferSource for DescriptorTransferProbe {
    fn capabilities(&self) -> SourceCapabilities {
        self.caps
    }

    fn size(&self) -> Option<u64> {
        self.size
    }

    fn open(&self) -> io::Result<SourceReader> {
        Err(io::ErrorKind::Unsupported.into())
    }
}

fn parse_byte_array(value: Option<&Value>) -> Vec<u8> {
    value
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_u64().and_then(|n| u8::try_from(n).ok()))
                .collect()
        })
        .unwrap_or_default()
}

// Keep `moondrop_client_core::terminal_client` and `PairAction` explicitly wired & type-checked.
#[allow(dead_code)]
fn _assert_client_core_wiring() {
    fn _check_terminal_types(
        _: Option<moondrop_client_core::terminal_client::SshConnector>,
        _: Option<moondrop_client_core::terminal_client::TerminalSession>,
        _: Option<PairAction>,
    ) {
    }
    _check_terminal_types(None, None, None);
}
