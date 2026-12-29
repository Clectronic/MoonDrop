//! WASAPI `IAudioClient3` low-latency audio engine, `IAudioClient` base-first fallback (`P-H18`),
//! exact device period preservation & `PeriodLocked` handling (`P-H19`), `IMMNotificationClient`
//! default-endpoint change monitor (`P-M19`), `IAudioClock` sync (`P-M18`), MMCSS rollback (`P-M21`),
//! zero-frame `GetBuffer` guard (`P-M20`), and focus-loss mute (`U-A01`, `U-A02`).

use crate::audio::opus_dec::{
    AudioIngressItem, AvSyncClock, BoundedAudioPacketQueue, OpusStreamConfig, PcmRingBuffer,
    RING_TARGET_MAX_FRAMES, STREAM_SAMPLE_RATE, StatefulStereoResampler, StereoOpusDecoder,
};
use std::{
    mem::align_of,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};
use windows::{
    Win32::{
        Foundation::{
            CloseHandle, ERROR_NOT_FOUND, HANDLE, PROPERTYKEY, WAIT_OBJECT_0, WAIT_TIMEOUT,
        },
        Media::{
            Audio::{
                AUDCLNT_E_DEVICE_INVALIDATED, AUDCLNT_SHAREMODE_SHARED,
                AUDCLNT_STREAMFLAGS_EVENTCALLBACK, DEVICE_STATE, EDataFlow, ERole, IAudioClient,
                IAudioClient3, IAudioClock, IAudioRenderClient, IMMDeviceEnumerator,
                IMMNotificationClient, IMMNotificationClient_Impl, MMDeviceEnumerator,
                WAVE_FORMAT_PCM, WAVEFORMATEX, WAVEFORMATEXTENSIBLE, eConsole, eRender,
            },
            KernelStreaming::{KSDATAFORMAT_SUBTYPE_PCM, WAVE_FORMAT_EXTENSIBLE},
            Multimedia::{KSDATAFORMAT_SUBTYPE_IEEE_FLOAT, WAVE_FORMAT_IEEE_FLOAT},
        },
        System::{
            Com::{
                CLSCTX_ALL, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx, CoTaskMemFree,
                CoUninitialize,
            },
            Threading::{
                AvRevertMmThreadCharacteristics, AvSetMmThreadCharacteristicsW, CreateEventW,
                SetEvent, WaitForSingleObject,
            },
        },
    },
    core::{HRESULT, Interface, PCWSTR, implement, w},
};

/// 5 ms linear fade-in at 48 kHz after refocusing.
pub const REFOCUS_FADE_IN_FRAMES: usize = 240;

/// `AUDCLNT_E_ENGINE_PERIODICITY_LOCKED` (0x88890028) per Windows AudioClient.h (P-H19).
const AUDCLNT_E_ENGINE_PERIODICITY_LOCKED_HR: HRESULT = HRESULT(0x8889_0028u32 as i32);

/// WASAPI endpoint engine mode negotiated at startup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WasapiEngineMode {
    LowLatencyClient3 { period_frames: u32 },
    SharedEventFallback { period_frames: u32 },
}

/// Endpoint format descriptor returned by `GetMixFormat` and `GetSharedModeEnginePeriod`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AudioEndpointFormat {
    pub sample_rate: u32,
    pub channels: u16,
    pub default_period_frames: u32,
    pub fundamental_period_frames: u32,
    pub min_period_frames: u32,
    pub max_period_frames: u32,
}

impl Default for AudioEndpointFormat {
    fn default() -> Self {
        Self {
            sample_rate: STREAM_SAMPLE_RATE,
            channels: 2,
            default_period_frames: 480,
            fundamental_period_frames: 128,
            min_period_frames: 128,
            max_period_frames: 480,
        }
    }
}

/// Selects the smallest legal integer multiple of `fundamental_period_frames` within
/// `[min_period_frames, max_period_frames]` that meets `thread_min_sustainable_frames` (P-H19).
pub fn select_low_latency_period(
    fmt: &AudioEndpointFormat,
    thread_min_sustainable_frames: u32,
) -> u32 {
    let fund = fmt.fundamental_period_frames.max(1);
    let min_p = fmt.min_period_frames.max(fund);
    let max_p = fmt.max_period_frames.max(min_p);
    let floor = thread_min_sustainable_frames.max(min_p);
    let mult = floor.div_ceil(fund);
    let chosen = mult.saturating_mul(fund);
    if chosen <= max_p {
        chosen
    } else {
        // Round down to the largest legal integer multiple of `fund` <= max_p (at least min_p).
        let max_mult = (max_p / fund).saturating_mul(fund);
        if max_mult >= min_p { max_mult } else { min_p }
    }
}

/// Focus target distinguishing stream-internal UI from external applications (`U-A02`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AudioFocusTarget {
    StreamCanvas,
    LunarBar,
    LunarMenu,
    ExternalApp,
}

impl AudioFocusTarget {
    pub fn is_stream_family(self) -> bool {
        !matches!(self, Self::ExternalApp)
    }
}

/// User audio routing policy (`mute_on_focus_loss × audio_on_host`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AudioRoutingPolicy {
    pub mute_on_focus_loss: bool,
    pub audio_on_host: bool,
}

impl AudioRoutingPolicy {
    /// Drives `localAudioPlayMode` in `/launch` & `/resume` ONLY (never mutates local OS volume).
    pub fn local_audio_play_mode(self) -> u8 {
        u8::from(self.audio_on_host)
    }
}

/// Result of one render write cycle to the WASAPI endpoint.
#[derive(Debug, Clone, PartialEq)]
pub struct RenderWriteRecord {
    pub frames_written: u32,
    pub silent_flag: bool,
    pub samples: Vec<f32>,
}

/// Error returned by the audio endpoint backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndpointError {
    PeriodLocked { current_period_frames: u32 },
    Client3Unsupported,
    DeviceInvalidated,
    NoAudioDevice,
    UnsupportedMixFormat,
    InvalidBufferLength { expected: usize, actual: usize },
    EventHandleError(i32),
    Other(i32),
}

/// Verified WASAPI mix format sample encoding accepted by `LiveWasapiEndpoint`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WasapiSampleEncoding {
    Float32,
    Pcm16,
}

/// Inspects a `WAVEFORMATEX` (and `WAVEFORMATEXTENSIBLE` SubFormat when `wFormatTag == 0xFFFE`)
/// to validate sample encoding (`IEEE Float 32-bit` or `PCM 16-bit`) and channel count.
///
/// # Safety
/// `wf_ptr` must point to a valid `WAVEFORMATEX` (and full `WAVEFORMATEXTENSIBLE` when
/// `wFormatTag == WAVE_FORMAT_EXTENSIBLE && cbSize >= 22`).
pub unsafe fn classify_wasapi_mix_format(
    wf_ptr: *const WAVEFORMATEX,
) -> Result<(WasapiSampleEncoding, u16), EndpointError> {
    if wf_ptr.is_null() {
        return Err(EndpointError::UnsupportedMixFormat);
    }
    let wf = unsafe { std::ptr::read_unaligned(wf_ptr) };
    if wf.nChannels == 0 {
        return Err(EndpointError::UnsupportedMixFormat);
    }
    let tag = u32::from(wf.wFormatTag);
    if tag == WAVE_FORMAT_IEEE_FLOAT && wf.wBitsPerSample == 32 {
        return Ok((WasapiSampleEncoding::Float32, wf.nChannels));
    }
    if tag == WAVE_FORMAT_PCM && wf.wBitsPerSample == 16 {
        return Ok((WasapiSampleEncoding::Pcm16, wf.nChannels));
    }
    if tag == WAVE_FORMAT_EXTENSIBLE && usize::from(wf.cbSize) >= 22 {
        let ext = unsafe { std::ptr::read_unaligned(wf_ptr as *const WAVEFORMATEXTENSIBLE) };
        let sub = ext.SubFormat;
        if sub == KSDATAFORMAT_SUBTYPE_IEEE_FLOAT && wf.wBitsPerSample == 32 {
            return Ok((WasapiSampleEncoding::Float32, wf.nChannels));
        }
        if sub == KSDATAFORMAT_SUBTYPE_PCM && wf.wBitsPerSample == 16 {
            return Ok((WasapiSampleEncoding::Pcm16, wf.nChannels));
        }
    }
    Err(EndpointError::UnsupportedMixFormat)
}

/// Injectable WASAPI endpoint backend for deterministic `U-A01` / `U-A02` verification.
pub trait AudioEndpointBackend {
    fn query_default_format(&mut self) -> Result<AudioEndpointFormat, EndpointError>;
    fn init_client3(&mut self, period_frames: u32) -> Result<u32, EndpointError>;
    fn init_shared_fallback(&mut self) -> Result<u32, EndpointError>;
    fn start(&mut self) -> Result<(), EndpointError>;
    fn stop(&mut self);
    fn available_frames(&mut self) -> Result<u32, EndpointError>;
    fn write_buffer(
        &mut self,
        frames: u32,
        samples: &[f32],
        silent: bool,
    ) -> Result<(), EndpointError>;
    fn enter_mmcss(&mut self);
    fn leave_mmcss(&mut self);

    /// Returns true once if OS default output endpoint changed (`IMMNotificationClient`, P-M19).
    fn take_default_endpoint_changed(&mut self) -> bool {
        false
    }

    /// Queries real hardware playback position in microseconds via `IAudioClock` (P-M18).
    fn query_audio_clock_us(&self) -> Result<Option<u64>, EndpointError> {
        Ok(None)
    }
}

/// Complete testable WASAPI + Opus render engine implementing `U-A01` & `U-A02`.
pub struct AudioRenderEngine<B: AudioEndpointBackend> {
    backend: B,
    policy: AudioRoutingPolicy,
    decoder: StereoOpusDecoder,
    packet_queue: BoundedAudioPacketQueue,
    ring: PcmRingBuffer,
    resampler: StatefulStereoResampler,
    endpoint_format: AudioEndpointFormat,
    engine_mode: Option<WasapiEngineMode>,
    focus: AudioFocusTarget,
    muted_by_focus: bool,
    user_muted: bool,
    volume_percent: u8,
    fade_in_remaining: usize,
    mmcss_active: bool,
    pub device_switches: u64,
    pub system_volume_mutations: u64,
    pub av_clock: AvSyncClock,
}

impl<B: AudioEndpointBackend> AudioRenderEngine<B> {
    pub fn new(
        backend: B,
        opus_cfg: OpusStreamConfig,
        policy: AudioRoutingPolicy,
    ) -> Result<Self, crate::audio::opus_dec::AudioDecodeError> {
        let decoder = StereoOpusDecoder::new(opus_cfg)?;
        Ok(Self {
            backend,
            policy,
            decoder,
            packet_queue: BoundedAudioPacketQueue::new(64),
            ring: PcmRingBuffer::default_stream_ring(),
            resampler: StatefulStereoResampler::new(),
            endpoint_format: AudioEndpointFormat::default(),
            engine_mode: None,
            focus: AudioFocusTarget::StreamCanvas,
            muted_by_focus: false,
            user_muted: false,
            volume_percent: 100,
            fade_in_remaining: 0,
            mmcss_active: false,
            device_switches: 0,
            system_volume_mutations: 0,
            av_clock: AvSyncClock::default(),
        })
    }

    pub fn backend(&self) -> &B {
        &self.backend
    }

    pub fn backend_mut(&mut self) -> &mut B {
        &mut self.backend
    }

    pub fn ring(&self) -> &PcmRingBuffer {
        &self.ring
    }

    pub fn decoder(&self) -> &StereoOpusDecoder {
        &self.decoder
    }

    pub fn policy(&self) -> AudioRoutingPolicy {
        self.policy
    }

    pub fn engine_mode(&self) -> Option<WasapiEngineMode> {
        self.engine_mode
    }

    pub fn is_muted_by_focus(&self) -> bool {
        self.muted_by_focus
    }

    pub fn current_epoch(&self) -> u64 {
        self.ring.epoch()
    }

    /// Applies negotiated `AudioSetup` frame duration to the live Opus decoder (`N2-05`).
    pub fn update_opus_config(
        &mut self,
        cfg: OpusStreamConfig,
    ) -> Result<(), crate::audio::opus_dec::AudioDecodeError> {
        self.decoder.reconfigure(cfg)
    }

    pub fn set_user_muted(&mut self, muted: bool) {
        self.user_muted = muted;
    }

    pub fn set_volume_percent(&mut self, volume: u8) {
        self.volume_percent = volume.min(100);
    }

    pub fn set_mute_on_focus_loss(&mut self, enabled: bool) {
        self.policy.mute_on_focus_loss = enabled;
        self.on_focus_changed(self.focus);
    }

    /// Initializes the endpoint (`IAudioClient3` low-latency -> locked-period retry -> shared fallback)
    /// and enters MMCSS `Pro Audio`. Rolls back MMCSS/client/event immediately on any init failure (P-M21)!
    pub fn start(
        &mut self,
        min_sustainable_frames: u32,
    ) -> Result<WasapiEngineMode, EndpointError> {
        self.backend.enter_mmcss();
        self.mmcss_active = true;
        let res = (|| {
            let mode = self.open_endpoint(min_sustainable_frames)?;
            self.backend.start()?;
            Ok(mode)
        })();
        if res.is_err() {
            // P-M21: Transactional rollback of client, event handle, and MMCSS on startup failure!
            self.backend.stop();
            self.engine_mode = None;
            if self.mmcss_active {
                self.backend.leave_mmcss();
                self.mmcss_active = false;
            }
        }
        res
    }

    fn open_endpoint(
        &mut self,
        min_sustainable_frames: u32,
    ) -> Result<WasapiEngineMode, EndpointError> {
        let fmt = self.backend.query_default_format()?;
        self.endpoint_format = fmt;
        let target = select_low_latency_period(&fmt, min_sustainable_frames);
        let mode = match self.backend.init_client3(target) {
            Ok(actual) => WasapiEngineMode::LowLatencyClient3 {
                period_frames: actual,
            },
            Err(EndpointError::PeriodLocked {
                current_period_frames,
            }) => {
                let actual = self.backend.init_client3(current_period_frames)?;
                WasapiEngineMode::LowLatencyClient3 {
                    period_frames: actual,
                }
            }
            Err(EndpointError::Client3Unsupported) => {
                let actual = self.backend.init_shared_fallback()?;
                WasapiEngineMode::SharedEventFallback {
                    period_frames: actual,
                }
            }
            Err(e) => return Err(e),
        };
        self.engine_mode = Some(mode);
        Ok(mode)
    }

    fn flush_generation(&mut self) {
        self.packet_queue.clear();
        self.ring.flush_and_bump_epoch();
        // P-M16 & P-M18: Reset Opus decoder & fractional resampler on every epoch bump!
        self.decoder.reset();
        self.resampler.reset();
    }

    pub fn stop(&mut self) {
        self.backend.stop();
        self.engine_mode = None;
        if self.mmcss_active {
            self.backend.leave_mmcss();
            self.mmcss_active = false;
        }
        self.flush_generation();
    }

    /// Callback ingress: non-blocking copy into bounded queue tagged with active generation.
    pub fn on_opus_packet(&mut self, packet: Vec<u8>) -> bool {
        let epoch = self.ring.epoch();
        self.packet_queue.try_push(epoch, packet)
    }

    /// Callback ingress for `NativeEvent::AudioPacketLost` (`decodeAndPlaySample(NULL, 0)`, P-H17).
    pub fn on_opus_packet_lost(&mut self) -> bool {
        let epoch = self.ring.epoch();
        self.packet_queue.try_push_lost(epoch)
    }

    /// Updates stream window focus. Internal Lunar Bar / menus NEVER trigger focus-loss mute!
    /// External focus loss immediately flushes queue & ring, resets Opus decoder, bumps generation,
    /// and enters silent state.
    pub fn on_focus_changed(&mut self, target: AudioFocusTarget) {
        self.focus = target;
        if !self.policy.mute_on_focus_loss {
            self.muted_by_focus = false;
            return;
        }
        if target.is_stream_family() {
            if self.muted_by_focus {
                self.flush_generation();
                self.muted_by_focus = false;
                self.fade_in_remaining = REFOCUS_FADE_IN_FRAMES;
            }
        } else if !self.muted_by_focus {
            self.muted_by_focus = true;
            self.flush_generation();
            self.fade_in_remaining = 0;
        }
    }

    /// Decodes ordered queued packets & explicit `PacketLost` markers into the ring buffer (P-H17 / P-M16 / P-M17).
    pub fn pump_decode(&mut self, trigger_plc: bool) -> usize {
        let mut pushed_frames = 0usize;
        let current_epoch = self.ring.epoch();
        while let Some((pkt_epoch, item)) = self.packet_queue.pop_item() {
            if self.muted_by_focus || pkt_epoch != current_epoch {
                continue;
            }
            let decoded = match item {
                AudioIngressItem::Packet(bytes) => self.decoder.decode_packet(Some(&bytes)),
                AudioIngressItem::PacketLost => self.decoder.decode_packet(None),
            };
            if let Ok(pcm) = decoded {
                pushed_frames += self.ring.push_interleaved(current_epoch, &pcm);
            }
        }
        if trigger_plc
            && !self.muted_by_focus
            && let Ok(pcm) = self.decoder.decode_packet(None)
        {
            pushed_frames += self.ring.push_interleaved(current_epoch, &pcm);
        }
        self.ring.consumer_trim_excess(RING_TARGET_MAX_FRAMES);
        pushed_frames
    }

    /// Handles one WASAPI render event; automatically rebuilds endpoint on default-endpoint change (P-M19)
    /// OR `DeviceInvalidated`.
    pub fn service_render_period(
        &mut self,
        now_us: u64,
        min_sustainable_frames: u32,
    ) -> Result<u32, EndpointError> {
        // P-M19: React immediately to OS default render endpoint changes (e.g. speakers -> headphones)!
        if self.backend.take_default_endpoint_changed() {
            self.recover_endpoint(min_sustainable_frames)?;
            return Ok(0);
        }

        let avail = match self.backend.available_frames() {
            Ok(n) => n,
            Err(EndpointError::DeviceInvalidated) => {
                self.recover_endpoint(min_sustainable_frames)?;
                return Ok(0);
            }
            Err(e) => return Err(e),
        };
        if avail == 0 {
            return Ok(0);
        }

        let dst_rate = self.endpoint_format.sample_rate.max(1);
        let dst_ch = usize::from(self.endpoint_format.channels.max(1));

        if self.muted_by_focus {
            self.packet_queue.clear();
            let zeros = vec![0.0f32; (avail as usize) * dst_ch];
            match self.backend.write_buffer(avail, &zeros, true) {
                Ok(()) => {
                    self.ring.stats.silent_frames += u64::from(avail);
                    return Ok(avail);
                }
                Err(EndpointError::DeviceInvalidated) => {
                    self.recover_endpoint(min_sustainable_frames)?;
                    return Ok(0);
                }
                Err(e) => return Err(e),
            }
        }

        if let Ok(Some(hw_us)) = self.backend.query_audio_clock_us() {
            self.av_clock.on_hardware_audio_clock(hw_us);
        }
        let drift_ratio = self.av_clock.recommended_drift_ratio();

        let mut rendered = Vec::new();
        // Do not consume the 5 ms refocus anti-pop fade-in ramp on pre-audio suppressed PLC silence;
        // hold `fade_in_remaining` until the first valid packet of the new generation arrives (P-M16).
        let mut pre_audio_fade = 0usize;
        let active_fade = if self.decoder.has_valid_packet_in_epoch() {
            &mut self.fade_in_remaining
        } else {
            &mut pre_audio_fade
        };
        let (consumed_48k, mut all_silent) = self.resampler.pull_resampled(
            &mut self.ring,
            avail as usize,
            dst_rate,
            dst_ch,
            drift_ratio,
            active_fade,
            REFOCUS_FADE_IN_FRAMES,
            &mut rendered,
        );
        if self.user_muted || self.volume_percent == 0 {
            rendered.fill(0.0);
            all_silent = true;
        } else if self.volume_percent < 100 {
            let gain = f32::from(self.volume_percent) / 100.0;
            for s in &mut rendered {
                *s *= gain;
            }
        }

        match self.backend.write_buffer(avail, &rendered, all_silent) {
            Ok(()) => {
                self.av_clock.on_audio_rendered(consumed_48k as u64, now_us);
                Ok(avail)
            }
            Err(EndpointError::DeviceInvalidated) => {
                self.recover_endpoint(min_sustainable_frames)?;
                Ok(0)
            }
            Err(e) => Err(e),
        }
    }

    pub fn recover_endpoint(
        &mut self,
        min_sustainable_frames: u32,
    ) -> Result<WasapiEngineMode, EndpointError> {
        self.backend.stop();
        self.flush_generation();
        let mode = self.open_endpoint(min_sustainable_frames)?;
        self.backend.start()?;
        self.device_switches += 1;
        Ok(mode)
    }
}

/// Real Win32 COM `IMMNotificationClient` detecting OS default audio output changes (P-M19).
#[implement(IMMNotificationClient)]
struct DefaultEndpointNotifier {
    changed: Arc<AtomicBool>,
    wake_event: Arc<Mutex<Option<isize>>>,
}

impl IMMNotificationClient_Impl for DefaultEndpointNotifier_Impl {
    fn OnDeviceStateChanged(
        &self,
        _pwstrdeviceid: &PCWSTR,
        _dwnewstate: DEVICE_STATE,
    ) -> windows_core::Result<()> {
        Ok(())
    }

    fn OnDeviceAdded(&self, _pwstrdeviceid: &PCWSTR) -> windows_core::Result<()> {
        Ok(())
    }

    fn OnDeviceRemoved(&self, _pwstrdeviceid: &PCWSTR) -> windows_core::Result<()> {
        Ok(())
    }

    fn OnDefaultDeviceChanged(
        &self,
        flow: EDataFlow,
        role: ERole,
        _pwstrdefaultdeviceid: &PCWSTR,
    ) -> windows_core::Result<()> {
        if flow == eRender && role == eConsole {
            self.changed.store(true, Ordering::Release);
            if let Ok(g) = self.wake_event.lock()
                && let Some(raw) = *g
            {
                let _ = unsafe { SetEvent(HANDLE(raw as *mut _)) };
            }
        }
        Ok(())
    }

    fn OnPropertyValueChanged(
        &self,
        _pwstrdeviceid: &PCWSTR,
        _key: &PROPERTYKEY,
    ) -> windows_core::Result<()> {
        Ok(())
    }
}

/// Live Windows WASAPI endpoint adapter:
/// - Activates base `IAudioClient` FIRST, then attempts `cast::<IAudioClient3>()` (P-H18).
/// - Preserves real engine periods & handles `AUDCLNT_E_ENGINE_PERIODICITY_LOCKED` (P-H19).
/// - Registers `IMMNotificationClient` for default-device switches (P-M19).
/// - Acquires `IAudioClock` for hardware playback timestamps (P-M18).
/// - Guards `write_buffer` on `frames == 0` BEFORE `GetBuffer` (P-M20).
pub struct LiveWasapiEndpoint {
    com_inited: bool,
    mmcss_handle: Option<HANDLE>,
    event_handle: Option<HANDLE>,
    enumerator: Option<IMMDeviceEnumerator>,
    notifier: Option<IMMNotificationClient>,
    default_endpoint_changed: Arc<AtomicBool>,
    wake_event_slot: Arc<Mutex<Option<isize>>>,
    client: Option<IAudioClient>,
    client3: Option<IAudioClient3>,
    render: Option<IAudioRenderClient>,
    clock: Option<IAudioClock>,
    buffer_frames: u32,
    mix_encoding: WasapiSampleEncoding,
    mix_channels: u16,
    last_default_period_frames: u32,
    force_client3_unavailable: bool,
}

impl LiveWasapiEndpoint {
    pub fn new() -> Result<Self, String> {
        let hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
        let com_inited = hr.is_ok();
        let default_endpoint_changed = Arc::new(AtomicBool::new(false));
        let wake_event_slot = Arc::new(Mutex::new(None));

        let mut enumerator: Option<IMMDeviceEnumerator> = None;
        let mut notifier: Option<IMMNotificationClient> = None;
        if let Ok(en) = unsafe {
            CoCreateInstance::<_, IMMDeviceEnumerator>(&MMDeviceEnumerator, None, CLSCTX_ALL)
        } {
            let client_cb: IMMNotificationClient = DefaultEndpointNotifier {
                changed: Arc::clone(&default_endpoint_changed),
                wake_event: Arc::clone(&wake_event_slot),
            }
            .into();
            if unsafe { en.RegisterEndpointNotificationCallback(&client_cb) }.is_ok() {
                notifier = Some(client_cb);
            }
            enumerator = Some(en);
        }

        Ok(Self {
            com_inited,
            mmcss_handle: None,
            event_handle: None,
            enumerator,
            notifier,
            default_endpoint_changed,
            wake_event_slot,
            client: None,
            client3: None,
            render: None,
            clock: None,
            buffer_frames: 0,
            mix_encoding: WasapiSampleEncoding::Float32,
            mix_channels: 2,
            last_default_period_frames: 480,
            force_client3_unavailable: false,
        })
    }

    /// Fault-injection switch verifying stage-1 base `IAudioClient` fallback when `IAudioClient3` is absent (P-H18).
    pub fn set_force_client3_unavailable(&mut self, force: bool) {
        self.force_client3_unavailable = force;
        if force {
            self.client3 = None;
        }
    }

    pub fn has_event_handle(&self) -> bool {
        self.event_handle.is_some()
    }

    pub fn has_notifier(&self) -> bool {
        self.notifier.is_some()
    }

    pub fn mix_encoding(&self) -> WasapiSampleEncoding {
        self.mix_encoding
    }

    pub fn mix_channels(&self) -> u16 {
        self.mix_channels
    }

    /// Waits on the WASAPI buffer-ready event handle registered via `IAudioClient::SetEventHandle`.
    pub fn wait_for_event(&self, timeout_ms: u32) -> Result<bool, EndpointError> {
        let ev = self
            .event_handle
            .ok_or(EndpointError::EventHandleError(-1))?;
        let rc = unsafe { WaitForSingleObject(ev, timeout_ms) };
        if rc == WAIT_OBJECT_0 {
            Ok(true)
        } else if rc == WAIT_TIMEOUT {
            Ok(false)
        } else {
            Err(EndpointError::EventHandleError(rc.0 as i32))
        }
    }

    fn close_event_handle(&mut self) {
        if let Ok(mut g) = self.wake_event_slot.lock() {
            *g = None;
        }
        if let Some(ev) = self.event_handle.take() {
            let _ = unsafe { CloseHandle(ev) };
        }
    }

    fn bind_event_handle(&mut self, client: &IAudioClient) -> Result<(), EndpointError> {
        self.close_event_handle();
        let ev = unsafe { CreateEventW(None, false, false, None) }
            .map_err(|e| EndpointError::EventHandleError(e.code().0))?;
        if let Err(e) = unsafe { client.SetEventHandle(ev) } {
            let _ = unsafe { CloseHandle(ev) };
            return Err(EndpointError::EventHandleError(e.code().0));
        }
        if let Ok(mut g) = self.wake_event_slot.lock() {
            *g = Some(ev.0 as isize);
        }
        self.event_handle = Some(ev);
        Ok(())
    }

    /// P-H18: Always activates base `IAudioClient` FIRST, then opportunistically queries `IAudioClient3`!
    fn acquire_base_client(
        &mut self,
    ) -> Result<(IAudioClient, Option<IAudioClient3>), EndpointError> {
        if let Some(ref c) = self.client {
            let c3 = if self.force_client3_unavailable {
                None
            } else {
                self.client3.clone()
            };
            return Ok((c.clone(), c3));
        }
        let enumerator = if let Some(ref en) = self.enumerator {
            en.clone()
        } else {
            unsafe {
                CoCreateInstance::<_, IMMDeviceEnumerator>(&MMDeviceEnumerator, None, CLSCTX_ALL)
            }
            .map_err(|e| EndpointError::Other(e.code().0))?
        };
        let device =
            unsafe { enumerator.GetDefaultAudioEndpoint(eRender, eConsole) }.map_err(|e| {
                if e.code() == ERROR_NOT_FOUND.to_hresult() {
                    EndpointError::NoAudioDevice
                } else {
                    EndpointError::Other(e.code().0)
                }
            })?;
        let client: IAudioClient = unsafe { device.Activate(CLSCTX_ALL, None) }
            .map_err(|e| EndpointError::Other(e.code().0))?;
        let client3: Option<IAudioClient3> = if self.force_client3_unavailable {
            None
        } else {
            client.cast::<IAudioClient3>().ok()
        };
        self.client = Some(client.clone());
        self.client3 = client3.clone();
        Ok((client, client3))
    }

    fn rollback_stream_resources(&mut self) {
        self.render = None;
        self.clock = None;
        self.buffer_frames = 0;
        self.close_event_handle();
    }
}

impl AudioEndpointBackend for LiveWasapiEndpoint {
    fn query_default_format(&mut self) -> Result<AudioEndpointFormat, EndpointError> {
        // P-H18: Acquire base IAudioClient FIRST so missing IAudioClient3 never fails format query!
        let (client, client3) = self.acquire_base_client()?;
        let fmt_ptr =
            unsafe { client.GetMixFormat() }.map_err(|e| EndpointError::Other(e.code().0))?;
        let wf: WAVEFORMATEX = unsafe { std::ptr::read_unaligned(fmt_ptr) };
        let classified = unsafe { classify_wasapi_mix_format(fmt_ptr) };

        let mut def_hns = 0i64;
        let mut min_hns = 0i64;
        let _ = unsafe { client.GetDevicePeriod(Some(&mut def_hns), Some(&mut min_hns)) };
        let base_default_frames = (((def_hns.max(10_000) as u128) * u128::from(wf.nSamplesPerSec))
            / 10_000_000u128)
            .max(1) as u32;

        // P-H19: Check GetSharedModeEnginePeriod HRESULT explicitly and preserve exact device periods!
        let mut def_p = base_default_frames;
        let mut fund_p = base_default_frames;
        let mut min_p = base_default_frames;
        let mut max_p = base_default_frames;
        if let Some(ref c3) = client3 {
            let mut q_def = 0u32;
            let mut q_fund = 0u32;
            let mut q_min = 0u32;
            let mut q_max = 0u32;
            match unsafe {
                c3.GetSharedModeEnginePeriod(
                    fmt_ptr,
                    &mut q_def,
                    &mut q_fund,
                    &mut q_min,
                    &mut q_max,
                )
            } {
                Ok(()) if q_fund > 0 && q_min > 0 && q_max >= q_min => {
                    def_p = q_def.max(q_min);
                    fund_p = q_fund;
                    min_p = q_min;
                    max_p = q_max;
                }
                _ => {
                    // Driver does not support Client3 period query -> fall back to base IAudioClient!
                    self.client3 = None;
                }
            }
        }
        unsafe { CoTaskMemFree(Some(fmt_ptr as *const _)) };

        let (enc, ch) = classified?;
        self.mix_encoding = enc;
        self.mix_channels = ch;
        self.last_default_period_frames = def_p;

        Ok(AudioEndpointFormat {
            sample_rate: wf.nSamplesPerSec,
            channels: ch,
            default_period_frames: def_p,
            fundamental_period_frames: fund_p,
            min_period_frames: min_p,
            max_period_frames: max_p,
        })
    }

    fn init_client3(&mut self, period_frames: u32) -> Result<u32, EndpointError> {
        let (client, client3) = self.acquire_base_client()?;
        let Some(c3) = client3 else {
            return Err(EndpointError::Client3Unsupported);
        };
        let fmt_ptr = unsafe { c3.GetMixFormat() }.map_err(|e| EndpointError::Other(e.code().0))?;
        let classified = unsafe { classify_wasapi_mix_format(fmt_ptr) };
        let (enc, ch) = match classified {
            Ok(v) => v,
            Err(e) => {
                unsafe { CoTaskMemFree(Some(fmt_ptr as *const _)) };
                return Err(e);
            }
        };
        let res = unsafe {
            c3.InitializeSharedAudioStream(
                AUDCLNT_STREAMFLAGS_EVENTCALLBACK,
                period_frames,
                fmt_ptr,
                None,
            )
        };
        unsafe { CoTaskMemFree(Some(fmt_ptr as *const _)) };
        if let Err(e) = res {
            // P-H19: Map AUDCLNT_E_ENGINE_PERIODICITY_LOCKED to PeriodLocked with actual engine period!
            if e.code() == AUDCLNT_E_ENGINE_PERIODICITY_LOCKED_HR {
                let mut cur_fmt: *mut WAVEFORMATEX = std::ptr::null_mut();
                let mut cur_period = 0u32;
                let locked = if unsafe {
                    c3.GetCurrentSharedModeEnginePeriod(&mut cur_fmt, &mut cur_period)
                }
                .is_ok()
                {
                    if !cur_fmt.is_null() {
                        unsafe { CoTaskMemFree(Some(cur_fmt as *const _)) };
                    }
                    cur_period.max(1)
                } else {
                    self.last_default_period_frames.max(1)
                };
                return Err(EndpointError::PeriodLocked {
                    current_period_frames: locked,
                });
            }
            if e.code() == AUDCLNT_E_DEVICE_INVALIDATED {
                return Err(EndpointError::DeviceInvalidated);
            }
            return Err(EndpointError::Other(e.code().0));
        }

        if let Err(e) = self.bind_event_handle(&client) {
            self.rollback_stream_resources();
            return Err(e);
        }
        let buf = match unsafe { c3.GetBufferSize() } {
            Ok(b) => b,
            Err(e) => {
                self.rollback_stream_resources();
                return Err(EndpointError::Other(e.code().0));
            }
        };
        let render: IAudioRenderClient = match unsafe { c3.GetService() } {
            Ok(r) => r,
            Err(e) => {
                self.rollback_stream_resources();
                return Err(EndpointError::Other(e.code().0));
            }
        };
        self.clock = unsafe { c3.GetService::<IAudioClock>() }.ok();
        self.mix_encoding = enc;
        self.mix_channels = ch;
        self.buffer_frames = buf;
        self.render = Some(render);
        Ok(period_frames)
    }

    fn init_shared_fallback(&mut self) -> Result<u32, EndpointError> {
        let (c, _) = self.acquire_base_client()?;
        let fmt_ptr = unsafe { c.GetMixFormat() }.map_err(|e| EndpointError::Other(e.code().0))?;
        let classified = unsafe { classify_wasapi_mix_format(fmt_ptr) };
        let (enc, ch) = match classified {
            Ok(v) => v,
            Err(e) => {
                unsafe { CoTaskMemFree(Some(fmt_ptr as *const _)) };
                return Err(e);
            }
        };
        let res = unsafe {
            c.Initialize(
                AUDCLNT_SHAREMODE_SHARED,
                AUDCLNT_STREAMFLAGS_EVENTCALLBACK,
                200_000, // 20 ms in 100ns units
                0,
                fmt_ptr,
                None,
            )
        };
        unsafe { CoTaskMemFree(Some(fmt_ptr as *const _)) };
        res.map_err(|e| {
            if e.code() == AUDCLNT_E_DEVICE_INVALIDATED {
                EndpointError::DeviceInvalidated
            } else {
                EndpointError::Other(e.code().0)
            }
        })?;
        if let Err(e) = self.bind_event_handle(&c) {
            self.rollback_stream_resources();
            return Err(e);
        }
        let buf = match unsafe { c.GetBufferSize() } {
            Ok(b) => b,
            Err(e) => {
                self.rollback_stream_resources();
                return Err(EndpointError::Other(e.code().0));
            }
        };
        let render: IAudioRenderClient = match unsafe { c.GetService() } {
            Ok(r) => r,
            Err(e) => {
                self.rollback_stream_resources();
                return Err(EndpointError::Other(e.code().0));
            }
        };
        self.clock = unsafe { c.GetService::<IAudioClock>() }.ok();
        self.mix_encoding = enc;
        self.mix_channels = ch;
        self.buffer_frames = buf;
        self.render = Some(render);
        Ok(self.last_default_period_frames.max(1))
    }

    fn start(&mut self) -> Result<(), EndpointError> {
        if self.event_handle.is_none() {
            return Err(EndpointError::EventHandleError(-1));
        }
        let c = self
            .client
            .as_ref()
            .ok_or(EndpointError::DeviceInvalidated)?;
        unsafe { c.Start() }.map_err(|e| {
            if e.code() == AUDCLNT_E_DEVICE_INVALIDATED {
                EndpointError::DeviceInvalidated
            } else {
                EndpointError::Other(e.code().0)
            }
        })
    }

    fn stop(&mut self) {
        if let Some(ref c) = self.client {
            let _ = unsafe { c.Stop() };
        }
        self.rollback_stream_resources();
        self.client = None;
        self.client3 = None;
    }

    fn available_frames(&mut self) -> Result<u32, EndpointError> {
        let c = self
            .client
            .as_ref()
            .ok_or(EndpointError::DeviceInvalidated)?;
        let pad = unsafe { c.GetCurrentPadding() }.map_err(|e| {
            if e.code() == AUDCLNT_E_DEVICE_INVALIDATED {
                EndpointError::DeviceInvalidated
            } else {
                EndpointError::Other(e.code().0)
            }
        })?;
        Ok(self.buffer_frames.saturating_sub(pad))
    }

    fn write_buffer(
        &mut self,
        frames: u32,
        samples: &[f32],
        silent: bool,
    ) -> Result<(), EndpointError> {
        // P-M20: Guard frames == 0 BEFORE calling GetBuffer(0) (which may return null pointer!).
        if frames == 0 {
            if !silent && !samples.is_empty() {
                return Err(EndpointError::InvalidBufferLength {
                    expected: 0,
                    actual: samples.len(),
                });
            }
            return Ok(());
        }
        let expected = (frames as usize)
            .checked_mul(usize::from(self.mix_channels))
            .ok_or(EndpointError::InvalidBufferLength {
                expected: usize::MAX,
                actual: samples.len(),
            })?;
        if !silent && samples.len() != expected {
            return Err(EndpointError::InvalidBufferLength {
                expected,
                actual: samples.len(),
            });
        }
        let render = self
            .render
            .as_ref()
            .ok_or(EndpointError::DeviceInvalidated)?;
        let ptr = unsafe { render.GetBuffer(frames) }.map_err(|e| {
            if e.code() == AUDCLNT_E_DEVICE_INVALIDATED {
                EndpointError::DeviceInvalidated
            } else {
                EndpointError::Other(e.code().0)
            }
        })?;
        if ptr.is_null() {
            return Err(EndpointError::Other(-1));
        }
        if !silent {
            match self.mix_encoding {
                WasapiSampleEncoding::Float32 => {
                    if (ptr as usize).is_multiple_of(align_of::<f32>()) {
                        let dst =
                            unsafe { std::slice::from_raw_parts_mut(ptr as *mut f32, expected) };
                        dst.copy_from_slice(samples);
                    } else {
                        for (i, &s) in samples.iter().enumerate() {
                            unsafe {
                                std::ptr::write_unaligned((ptr as *mut f32).add(i), s);
                            }
                        }
                    }
                }
                WasapiSampleEncoding::Pcm16 => {
                    for (i, &src) in samples.iter().enumerate() {
                        let clamped = if src.is_finite() {
                            src.clamp(-1.0, 1.0)
                        } else {
                            0.0
                        };
                        let val = (clamped * 32767.0).round() as i16;
                        unsafe {
                            std::ptr::write_unaligned((ptr as *mut i16).add(i), val);
                        }
                    }
                }
            }
        }
        let flags = if silent { 0x2u32 } else { 0u32 };
        unsafe { render.ReleaseBuffer(frames, flags) }.map_err(|e| {
            if e.code() == AUDCLNT_E_DEVICE_INVALIDATED {
                EndpointError::DeviceInvalidated
            } else {
                EndpointError::Other(e.code().0)
            }
        })
    }

    fn enter_mmcss(&mut self) {
        let mut idx = 0u32;
        if let Ok(h) = unsafe { AvSetMmThreadCharacteristicsW(w!("Pro Audio"), &mut idx) } {
            self.mmcss_handle = Some(h);
        }
    }

    fn leave_mmcss(&mut self) {
        if let Some(h) = self.mmcss_handle.take() {
            let _ = unsafe { AvRevertMmThreadCharacteristics(h) };
        }
    }

    fn take_default_endpoint_changed(&mut self) -> bool {
        self.default_endpoint_changed.swap(false, Ordering::AcqRel)
    }

    fn query_audio_clock_us(&self) -> Result<Option<u64>, EndpointError> {
        let Some(ref clk) = self.clock else {
            return Ok(None);
        };
        let freq = unsafe { clk.GetFrequency() }.map_err(|e| EndpointError::Other(e.code().0))?;
        if freq == 0 {
            return Ok(None);
        }
        let mut pos = 0u64;
        unsafe { clk.GetPosition(&mut pos, None) }.map_err(|e| EndpointError::Other(e.code().0))?;
        let us = (u128::from(pos) * 1_000_000u128 / u128::from(freq)) as u64;
        Ok(Some(us))
    }
}

impl Drop for LiveWasapiEndpoint {
    fn drop(&mut self) {
        self.stop();
        self.leave_mmcss();
        if let (Some(en), Some(cb)) = (self.enumerator.take(), self.notifier.take()) {
            let _ = unsafe { en.UnregisterEndpointNotificationCallback(&cb) };
        }
        if self.com_inited {
            unsafe { CoUninitialize() };
            self.com_inited = false;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use opus::{Application, Channels, Encoder};

    #[derive(Default)]
    struct MockWasapi {
        format: AudioEndpointFormat,
        locked_period: Option<u32>,
        unsupported_client3: bool,
        fail_init_with: Option<EndpointError>,
        invalidate_next_write: bool,
        default_device_switched: bool,
        avail_frames: u32,
        writes: Vec<RenderWriteRecord>,
        mmcss_enters: u32,
        mmcss_leaves: u32,
        starts: u32,
        stops: u32,
    }

    impl AudioEndpointBackend for MockWasapi {
        fn query_default_format(&mut self) -> Result<AudioEndpointFormat, EndpointError> {
            Ok(self.format)
        }
        fn init_client3(&mut self, period_frames: u32) -> Result<u32, EndpointError> {
            if let Some(err) = self.fail_init_with.take() {
                return Err(err);
            }
            if self.unsupported_client3 {
                return Err(EndpointError::Client3Unsupported);
            }
            if let Some(locked) = self.locked_period.take() {
                return Err(EndpointError::PeriodLocked {
                    current_period_frames: locked,
                });
            }
            Ok(period_frames)
        }
        fn init_shared_fallback(&mut self) -> Result<u32, EndpointError> {
            Ok(480)
        }
        fn start(&mut self) -> Result<(), EndpointError> {
            self.starts += 1;
            Ok(())
        }
        fn stop(&mut self) {
            self.stops += 1;
        }
        fn available_frames(&mut self) -> Result<u32, EndpointError> {
            Ok(self.avail_frames)
        }
        fn write_buffer(
            &mut self,
            frames: u32,
            samples: &[f32],
            silent: bool,
        ) -> Result<(), EndpointError> {
            if self.invalidate_next_write {
                self.invalidate_next_write = false;
                return Err(EndpointError::DeviceInvalidated);
            }
            self.writes.push(RenderWriteRecord {
                frames_written: frames,
                silent_flag: silent,
                samples: samples.to_vec(),
            });
            Ok(())
        }
        fn enter_mmcss(&mut self) {
            self.mmcss_enters += 1;
        }
        fn leave_mmcss(&mut self) {
            self.mmcss_leaves += 1;
        }
        fn take_default_endpoint_changed(&mut self) -> bool {
            let v = self.default_device_switched;
            self.default_device_switched = false;
            v
        }
    }

    fn make_opus_packet(frame_len: usize, amp_l: f32, amp_r: f32) -> Vec<u8> {
        let mut enc = Encoder::new(48_000, Channels::Stereo, Application::LowDelay).unwrap();
        let mut pcm = vec![0.0f32; frame_len * 2];
        for i in 0..frame_len {
            let t = i as f32 / 48_000.0;
            pcm[i * 2] = (2.0 * std::f32::consts::PI * 500.0 * t).sin() * amp_l;
            pcm[i * 2 + 1] = (2.0 * std::f32::consts::PI * 750.0 * t).sin() * amp_r;
        }
        let mut out = vec![0u8; 4000];
        let n = enc.encode_float(&pcm, &mut out).unwrap();
        out.truncate(n);
        out
    }

    #[test]
    fn u_a01_period_multiples_device_invalidation_endpoint_switch_and_mmcss_rollback() {
        // P-H19: Fundamental=48, min=144, max=480 -> MUST choose integer multiple of 48 (144 or 192), NEVER 256!
        let fmt48 = AudioEndpointFormat {
            sample_rate: 48_000,
            channels: 2,
            default_period_frames: 480,
            fundamental_period_frames: 48,
            min_period_frames: 144,
            max_period_frames: 480,
        };
        assert_eq!(select_low_latency_period(&fmt48, 128), 144);
        assert_eq!(select_low_latency_period(&fmt48, 150), 192);
        assert_eq!(select_low_latency_period(&fmt48, 150) % 48, 0);

        // P-M21: Startup failure rolls back MMCSS immediately!
        let fail_mock = MockWasapi {
            format: fmt48,
            fail_init_with: Some(EndpointError::UnsupportedMixFormat),
            ..Default::default()
        };
        let mut fail_eng = AudioRenderEngine::new(
            fail_mock,
            OpusStreamConfig::default(),
            AudioRoutingPolicy::default(),
        )
        .unwrap();
        assert_eq!(
            fail_eng.start(128),
            Err(EndpointError::UnsupportedMixFormat)
        );
        assert_eq!(fail_eng.backend().mmcss_enters, 1);
        assert_eq!(
            fail_eng.backend().mmcss_leaves,
            1,
            "P-M21: failed start MUST immediately revert MMCSS"
        );

        let mut mock = MockWasapi {
            format: AudioEndpointFormat {
                sample_rate: 48_000,
                channels: 2,
                default_period_frames: 480,
                fundamental_period_frames: 128,
                min_period_frames: 128,
                max_period_frames: 480,
            },
            locked_period: Some(256),
            avail_frames: 240,
            ..Default::default()
        };
        mock.invalidate_next_write = true;

        let mut eng = AudioRenderEngine::new(
            mock,
            OpusStreamConfig::default(),
            AudioRoutingPolicy::default(),
        )
        .unwrap();
        let mode = eng.start(128).unwrap();
        assert_eq!(
            mode,
            WasapiEngineMode::LowLatencyClient3 { period_frames: 256 }
        );

        // Ordered packet + lost packet (P-H17) triggers real Opus PLC after valid packet!
        eng.on_opus_packet(make_opus_packet(240, 0.5, 0.5));
        eng.on_opus_packet_lost();
        eng.pump_decode(false);
        assert_eq!(eng.decoder().decoded_packets, 1);
        assert_eq!(eng.decoder().plc_packets, 1);

        // Write hits DeviceInvalidated -> automatically rebuilds & increments switch count!
        assert_eq!(eng.service_render_period(5_000, 128).unwrap(), 0);
        assert_eq!(eng.device_switches, 1);
        assert!(eng.ring().is_empty());

        // P-M19: Default endpoint switch (speakers -> headphones while old device valid) triggers rebuild!
        eng.backend_mut().default_device_switched = true;
        assert_eq!(eng.service_render_period(10_000, 128).unwrap(), 0);
        assert_eq!(eng.device_switches, 2);

        eng.backend_mut().unsupported_client3 = true;
        let fb = eng.recover_endpoint(128).unwrap();
        assert_eq!(
            fb,
            WasapiEngineMode::SharedEventFallback { period_frames: 480 }
        );
        eng.stop();
        assert_eq!(eng.backend().mmcss_enters, 1);
        assert_eq!(eng.backend().mmcss_leaves, 1);
    }

    #[test]
    fn u_a02_four_policy_matrix_internal_menu_external_blur_and_immediate_refocus_plc_silence() {
        let combos = [(false, false), (false, true), (true, false), (true, true)];

        for (mute_on_focus_loss, audio_on_host) in combos {
            let policy = AudioRoutingPolicy {
                mute_on_focus_loss,
                audio_on_host,
            };
            assert_eq!(policy.local_audio_play_mode(), u8::from(audio_on_host));

            let mock = MockWasapi {
                avail_frames: 240,
                ..Default::default()
            };
            let mut eng =
                AudioRenderEngine::new(mock, OpusStreamConfig::default(), policy).unwrap();
            eng.start(128).unwrap();

            eng.on_focus_changed(AudioFocusTarget::LunarBar);
            assert!(!eng.is_muted_by_focus());
            eng.on_focus_changed(AudioFocusTarget::LunarMenu);
            assert!(!eng.is_muted_by_focus());

            eng.on_opus_packet(make_opus_packet(240, 0.8, 0.8));
            eng.pump_decode(false);
            eng.service_render_period(5_000, 128).unwrap();
            assert!(!eng.backend().writes.last().unwrap().silent_flag);

            let old_epoch = eng.current_epoch();
            eng.on_opus_packet(make_opus_packet(240, 0.9, 0.9));
            eng.on_focus_changed(AudioFocusTarget::ExternalApp);
            eng.pump_decode(false);
            eng.service_render_period(10_000, 128).unwrap();

            if mute_on_focus_loss {
                assert!(eng.is_muted_by_focus());
                assert!(eng.current_epoch() > old_epoch);
                assert!(eng.backend().writes.last().unwrap().silent_flag);
                assert!(eng.ring().is_empty());

                // P-M16 & U-A02: Refocus + IMMEDIATE PacketLost (PLC before any new-epoch valid packet)
                // MUST NOT synthesize stale pre-blur Opus audio!
                eng.on_focus_changed(AudioFocusTarget::StreamCanvas);
                assert!(!eng.is_muted_by_focus());
                eng.on_opus_packet_lost();
                eng.pump_decode(false);
                eng.service_render_period(15_000, 128).unwrap();
                let plc_write = eng.backend().writes.last().unwrap();
                assert!(
                    plc_write.samples.iter().all(|&s| s == 0.0),
                    "P-M16: immediate PLC after refocus must produce pure silence, zero stale echo"
                );

                // New-generation valid packet fades in cleanly from 0.0!
                eng.on_opus_packet(make_opus_packet(240, 0.8, 0.8));
                eng.pump_decode(false);
                eng.service_render_period(20_000, 128).unwrap();
                let fade = eng.backend().writes.last().unwrap();
                assert!(!fade.silent_flag);
                assert_eq!(fade.samples[0], 0.0, "fade-in must start cleanly from 0");
            } else {
                assert!(!eng.is_muted_by_focus());
            }

            assert_eq!(eng.system_volume_mutations, 0);
            eng.stop();
        }
    }

    #[test]
    fn regression_live_wasapi_base_client_fallback_zero_frame_guard_and_event_lifecycle() {
        let wf_f32 = WAVEFORMATEX {
            wFormatTag: WAVE_FORMAT_IEEE_FLOAT as u16,
            nChannels: 2,
            nSamplesPerSec: 48_000,
            nAvgBytesPerSec: 384_000,
            nBlockAlign: 8,
            wBitsPerSample: 32,
            cbSize: 0,
        };
        assert_eq!(
            unsafe { classify_wasapi_mix_format(&wf_f32) },
            Ok((WasapiSampleEncoding::Float32, 2))
        );

        let wf_pcm16 = WAVEFORMATEX {
            wFormatTag: WAVE_FORMAT_PCM as u16,
            nChannels: 2,
            nSamplesPerSec: 48_000,
            nAvgBytesPerSec: 192_000,
            nBlockAlign: 4,
            wBitsPerSample: 16,
            cbSize: 0,
        };
        assert_eq!(
            unsafe { classify_wasapi_mix_format(&wf_pcm16) },
            Ok((WasapiSampleEncoding::Pcm16, 2))
        );

        let ext_f32 = WAVEFORMATEXTENSIBLE {
            Format: WAVEFORMATEX {
                wFormatTag: WAVE_FORMAT_EXTENSIBLE as u16,
                nChannels: 6,
                nSamplesPerSec: 48_000,
                nAvgBytesPerSec: 1_152_000,
                nBlockAlign: 24,
                wBitsPerSample: 32,
                cbSize: 22,
            },
            SubFormat: KSDATAFORMAT_SUBTYPE_IEEE_FLOAT,
            ..Default::default()
        };
        assert_eq!(
            unsafe { classify_wasapi_mix_format(&ext_f32 as *const _ as *const WAVEFORMATEX) },
            Ok((WasapiSampleEncoding::Float32, 6))
        );

        let wf_bad_24 = WAVEFORMATEX {
            wFormatTag: WAVE_FORMAT_PCM as u16,
            nChannels: 2,
            wBitsPerSample: 24,
            ..Default::default()
        };
        assert_eq!(
            unsafe { classify_wasapi_mix_format(&wf_bad_24) },
            Err(EndpointError::UnsupportedMixFormat)
        );

        let mut live = LiveWasapiEndpoint::new().expect("COM init");
        assert!(!live.has_event_handle());
        assert_eq!(live.start(), Err(EndpointError::EventHandleError(-1)));
        // P-M20: frames == 0 with empty slice MUST return Ok(()) BEFORE touching GetBuffer!
        assert_eq!(live.write_buffer(0, &[], false), Ok(()));
        assert_eq!(
            live.write_buffer(240, &[0.0f32; 10], false),
            Err(EndpointError::InvalidBufferLength {
                expected: 480,
                actual: 10
            })
        );

        // P-H18 & P-M21: Real live endpoint probe (distinguishing NoAudioDevice vs actual failure!).
        match live.query_default_format() {
            Err(EndpointError::NoAudioDevice) => {
                // Explicitly skip ONLY when host genuinely has no default render audio endpoint.
            }
            Err(other) => panic!("unexpected WASAPI query_default_format failure: {other:?}"),
            Ok(fmt) => {
                assert!(
                    live.has_notifier(),
                    "P-M19: IMMNotificationClient must be registered"
                );
                assert!(fmt.fundamental_period_frames > 0);
                let period = select_low_latency_period(&fmt, 128);
                assert_eq!(period % fmt.fundamental_period_frames, 0);

                // 1. Primary path (Client3 or fallback) MUST start, signal event, and write cleanly!
                match live.init_client3(period) {
                    Ok(_) => {}
                    Err(EndpointError::PeriodLocked {
                        current_period_frames,
                    }) => {
                        live.init_client3(current_period_frames)
                            .expect("retry with locked period");
                    }
                    Err(EndpointError::Client3Unsupported) => {
                        live.init_shared_fallback().expect("shared fallback");
                    }
                    Err(e) => panic!("init_client3 unexpected error: {e:?}"),
                }
                assert!(live.has_event_handle());
                live.start().expect("live WASAPI start");
                let signaled = live.wait_for_event(250).expect("wait_for_event");
                assert!(signaled, "WASAPI event handle must fire after Start()");
                let avail = live.available_frames().expect("available_frames");
                assert!(avail > 0);
                let zeros = vec![0.0f32; (avail as usize) * usize::from(live.mix_channels())];
                live.write_buffer(avail, &zeros, true)
                    .expect("write_buffer");
                live.stop();
                assert!(!live.has_event_handle());

                // 2. P-H18: Inject stage-1 IAudioClient3 absence -> query_default_format MUST STILL
                //    SUCCEED via base IAudioClient and fall back cleanly to init_shared_fallback!
                live.set_force_client3_unavailable(true);
                let fmt_base = live
                    .query_default_format()
                    .expect("P-H18: base IAudioClient query must succeed without IAudioClient3");
                assert!(fmt_base.sample_rate > 0);
                assert_eq!(
                    live.init_client3(period),
                    Err(EndpointError::Client3Unsupported)
                );
                live.init_shared_fallback()
                    .expect("P-H18: shared fallback must succeed on base IAudioClient");
                live.start().expect("fallback start");
                let sig2 = live.wait_for_event(250).expect("fallback event wait");
                assert!(sig2, "fallback WASAPI event handle must fire");
                live.stop();
            }
        }
    }
}
