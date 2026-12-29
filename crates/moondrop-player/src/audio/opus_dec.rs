//! Opus stereo decoder (`opus = "=0.4.0"`), SPSC sample-frame ring buffer, ordered packet-loss
//! queue (`P-H17`), epoch-gated PLC (`P-M16`), oldest-first overflow shedding (`P-M17`), and
//! stateful fractional-phase resampler (`P-M18`) (`U-A01`).

use opus::{Channels, Decoder};
use std::collections::VecDeque;

/// Fixed 48 kHz streaming sample rate.
pub const STREAM_SAMPLE_RATE: u32 = 48_000;
/// Stereo channel count.
pub const STREAM_CHANNELS: usize = 2;
/// Maximum valid Opus frame duration at 48 kHz (120 ms = 5760 stereo frames, N2-05).
pub const MAX_OPUS_FRAME_SAMPLES_48K: usize = 5760;
/// Ring buffer capacity: 2880 stereo sample frames (60 ms at 48 kHz).
pub const RING_CAPACITY_FRAMES: usize = 2880;
/// Low watermark target depth: 480 stereo sample frames (10 ms at 48 kHz).
pub const RING_TARGET_MIN_FRAMES: usize = 480;
/// High watermark target depth: 960 stereo sample frames (20 ms at 48 kHz).
pub const RING_TARGET_MAX_FRAMES: usize = 960;

/// Negotiated `OPUS_MULTISTREAM_CONFIGURATION` snapshot verified before decoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpusStreamConfig {
    pub sample_rate: u32,
    pub channel_count: u8,
    pub streams: u8,
    pub coupled_streams: u8,
    pub samples_per_frame: usize,
    pub mapping: [u8; 2],
}

impl Default for OpusStreamConfig {
    fn default() -> Self {
        Self {
            sample_rate: STREAM_SAMPLE_RATE,
            channel_count: 2,
            streams: 1,
            coupled_streams: 1,
            samples_per_frame: 240, // 5 ms default
            mapping: [0, 1],
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AudioDecodeError {
    UnsupportedConfig(String),
    OpusInit(String),
    DecodeFailed(String),
}

impl OpusStreamConfig {
    pub fn validate(&self) -> Result<(), AudioDecodeError> {
        if self.sample_rate != STREAM_SAMPLE_RATE {
            return Err(AudioDecodeError::UnsupportedConfig(format!(
                "expected 48000 Hz, got {}",
                self.sample_rate
            )));
        }
        if self.channel_count != 2
            || self.streams != 1
            || self.coupled_streams != 1
            || self.mapping != [0, 1]
        {
            return Err(AudioDecodeError::UnsupportedConfig(
                "only 1-stream coupled stereo [0,1] mapping is accepted; multistream must renegotiate"
                    .into(),
            ));
        }
        if !matches!(self.samples_per_frame, 240 | 480 | 960) {
            return Err(AudioDecodeError::UnsupportedConfig(format!(
                "unsupported samplesPerFrame={} (expected 240/480/960)",
                self.samples_per_frame
            )));
        }
        Ok(())
    }
}

/// Real `opus::Decoder` wrapper validating negotiated frame duration (5/10/20 ms),
/// resetting cleanly on epoch transitions and suppressing PLC until the first valid packet of
/// a new generation arrives (P-M16), and sanitizing all output samples to finite `[-1.0, 1.0]`.
pub struct StereoOpusDecoder {
    cfg: OpusStreamConfig,
    decoder: Decoder,
    has_valid_packet_in_epoch: bool,
    pub decoded_packets: u64,
    pub plc_packets: u64,
    pub suppressed_plc_packets: u64,
    pub decoded_frames: u64,
    pub plc_frames: u64,
}

impl StereoOpusDecoder {
    pub fn new(cfg: OpusStreamConfig) -> Result<Self, AudioDecodeError> {
        cfg.validate()?;
        let decoder = Decoder::new(cfg.sample_rate, Channels::Stereo)
            .map_err(|e| AudioDecodeError::OpusInit(e.to_string()))?;
        Ok(Self {
            cfg,
            decoder,
            has_valid_packet_in_epoch: false,
            decoded_packets: 0,
            plc_packets: 0,
            suppressed_plc_packets: 0,
            decoded_frames: 0,
            plc_frames: 0,
        })
    }

    pub fn config(&self) -> OpusStreamConfig {
        self.cfg
    }

    pub fn has_valid_packet_in_epoch(&self) -> bool {
        self.has_valid_packet_in_epoch
    }

    /// Updates the negotiated stream configuration (e.g. from `NativeEvent::AudioSetup`, N2-05),
    /// preserving PLC frame size accuracy without dropping decoder readiness.
    pub fn reconfigure(&mut self, cfg: OpusStreamConfig) -> Result<(), AudioDecodeError> {
        cfg.validate()?;
        if self.cfg != cfg {
            self.cfg = cfg;
        }
        Ok(())
    }

    /// Resets internal Opus LPC/pitch/synthesis state on generation change (blur/refocus/switch)
    /// and suppresses PLC until a valid packet from the new generation arrives (P-M16).
    pub fn reset(&mut self) {
        let _ = self.decoder.reset_state();
        self.has_valid_packet_in_epoch = false;
    }

    /// Decodes one Opus packet (`Some(bytes)`) or conceals one lost packet via Opus PLC (`None`).
    /// Returns interleaved stereo `f32` PCM (`frames * 2` samples) where every sample is finite.
    /// N2-05: Real packets decode into a max-Opus-frame buffer (`5760 * 2`) so 10ms/20ms (480/960)
    /// and arbitrary-duration packets never fail with `OPUS_BUFFER_TOO_SMALL`, while PLC preserves
    /// the exact negotiated `samples_per_frame`.
    pub fn decode_packet(&mut self, packet: Option<&[u8]>) -> Result<Vec<f32>, AudioDecodeError> {
        let (mut out, decoded) = match packet {
            Some(bytes) if !bytes.is_empty() => {
                let mut out = vec![0.0f32; MAX_OPUS_FRAME_SAMPLES_48K * STREAM_CHANNELS];
                let n = self
                    .decoder
                    .decode_float(bytes, &mut out, false)
                    .map_err(|e| AudioDecodeError::DecodeFailed(e.to_string()))?;
                self.has_valid_packet_in_epoch = true;
                self.decoded_packets += 1;
                self.decoded_frames += n as u64;
                (out, n)
            }
            _ => {
                let frames = self.cfg.samples_per_frame;
                let mut out = vec![0.0f32; frames * STREAM_CHANNELS];
                // P-M16: Never run PLC before the first valid packet of the current generation!
                if !self.has_valid_packet_in_epoch {
                    self.suppressed_plc_packets += 1;
                    return Ok(out); // clean silence
                }
                let n = self
                    .decoder
                    .decode_float(&[], &mut out, false)
                    .map_err(|e| AudioDecodeError::DecodeFailed(e.to_string()))?;
                self.plc_packets += 1;
                self.plc_frames += n as u64;
                (out, n)
            }
        };
        out.truncate(decoded * STREAM_CHANNELS);
        for s in &mut out {
            if !s.is_finite() {
                *s = 0.0;
            } else {
                *s = s.clamp(-1.0, 1.0);
            }
        }
        Ok(out)
    }
}

/// Separate telemetry counters required by Track P 2.5.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AudioRingStats {
    pub first_frame_pushed: bool,
    pub total_pushed_frames: u64,
    pub total_popped_frames: u64,
    pub overflow_dropped_frames: u64,
    pub underrun_events: u64,
    pub silent_frames: u64,
    pub generation_flushes: u64,
}

/// Bounded stereo-frame ring buffer (capacity 2880 frames = 60 ms at 48 kHz).
pub struct PcmRingBuffer {
    capacity_frames: usize,
    target_frames: usize,
    buf: Vec<[f32; 2]>,
    read_idx: usize,
    write_idx: usize,
    len_frames: usize,
    epoch: u64,
    pub stats: AudioRingStats,
}

impl PcmRingBuffer {
    pub fn new(capacity_frames: usize, target_frames: usize) -> Self {
        let cap = capacity_frames.max(240);
        let target = target_frames.clamp(1, cap);
        Self {
            capacity_frames: cap,
            target_frames: target,
            buf: vec![[0.0, 0.0]; cap],
            read_idx: 0,
            write_idx: 0,
            len_frames: 0,
            epoch: 1,
            stats: AudioRingStats::default(),
        }
    }

    pub fn default_stream_ring() -> Self {
        Self::new(RING_CAPACITY_FRAMES, RING_TARGET_MIN_FRAMES)
    }

    pub fn capacity_frames(&self) -> usize {
        self.capacity_frames
    }

    pub fn len_frames(&self) -> usize {
        self.len_frames
    }

    pub fn is_empty(&self) -> bool {
        self.len_frames == 0
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Pushes interleaved stereo PCM (`samples.len() % 2 == 0`), shedding OLDEST whole frames
    /// when capacity would be exceeded so the NEWEST audio always survives (P-M17)!
    pub fn push_interleaved(&mut self, epoch: u64, samples: &[f32]) -> usize {
        if epoch != self.epoch {
            return 0;
        }
        let total_incoming = samples.len() / STREAM_CHANNELS;
        if total_incoming == 0 {
            return 0;
        }
        // If a single push exceeds ring capacity, keep only its newest `capacity_frames` tail.
        let skip_prefix = total_incoming.saturating_sub(self.capacity_frames);
        if skip_prefix > 0 {
            self.stats.overflow_dropped_frames += skip_prefix as u64;
        }
        let incoming = total_incoming - skip_prefix;
        let free = self.capacity_frames - self.len_frames;
        if incoming > free {
            let need_shed = (incoming - free).min(self.len_frames);
            for _ in 0..need_shed {
                self.buf[self.read_idx] = [0.0, 0.0];
                self.read_idx = (self.read_idx + 1) % self.capacity_frames;
            }
            self.len_frames -= need_shed;
            self.stats.overflow_dropped_frames += need_shed as u64;
        }

        for i in 0..incoming {
            let src = (skip_prefix + i) * 2;
            let l = samples[src];
            let r = samples[src + 1];
            self.buf[self.write_idx] = [
                if l.is_finite() {
                    l.clamp(-1.0, 1.0)
                } else {
                    0.0
                },
                if r.is_finite() {
                    r.clamp(-1.0, 1.0)
                } else {
                    0.0
                },
            ];
            self.write_idx = (self.write_idx + 1) % self.capacity_frames;
        }
        self.len_frames += incoming;
        self.stats.first_frame_pushed = true;
        self.stats.total_pushed_frames += incoming as u64;
        incoming
    }

    /// Consumer-side overflow trim: when depth exceeds `max_frames`, discards oldest whole
    /// stereo frames down to `target_frames` so latency stays bounded and newest audio survives.
    pub fn consumer_trim_excess(&mut self, max_frames: usize) -> usize {
        if self.len_frames <= max_frames {
            return 0;
        }
        let drop_n = self.len_frames - self.target_frames.min(max_frames);
        for _ in 0..drop_n {
            self.buf[self.read_idx] = [0.0, 0.0];
            self.read_idx = (self.read_idx + 1) % self.capacity_frames;
        }
        self.len_frames -= drop_n;
        self.stats.overflow_dropped_frames += drop_n as u64;
        drop_n
    }

    /// Pops one stereo frame (scrubbing slot to 0.0) or returns `None` on empty ring.
    pub fn pop_one_frame(&mut self) -> Option<[f32; 2]> {
        if self.len_frames == 0 {
            return None;
        }
        let pair = self.buf[self.read_idx];
        self.buf[self.read_idx] = [0.0, 0.0];
        self.read_idx = (self.read_idx + 1) % self.capacity_frames;
        self.len_frames -= 1;
        self.stats.total_popped_frames += 1;
        Some(pair)
    }

    /// Consumer pops exactly `requested_frames` stereo frames into `out_interleaved`.
    /// Consumed slots are scrubbed to `0.0` so stale PCM can NEVER be replayed on underrun.
    pub fn pop_interleaved(
        &mut self,
        requested_frames: usize,
        out_interleaved: &mut Vec<f32>,
    ) -> (usize, usize, bool) {
        out_interleaved.clear();
        out_interleaved.resize(requested_frames * STREAM_CHANNELS, 0.0);
        let available = self.len_frames.min(requested_frames);
        for i in 0..available {
            let pair = self.buf[self.read_idx];
            self.buf[self.read_idx] = [0.0, 0.0];
            self.read_idx = (self.read_idx + 1) % self.capacity_frames;
            out_interleaved[i * 2] = pair[0];
            out_interleaved[i * 2 + 1] = pair[1];
        }
        self.len_frames -= available;
        self.stats.total_popped_frames += available as u64;

        let silent_tail = requested_frames - available;
        if silent_tail > 0 {
            self.stats.underrun_events += 1;
            self.stats.silent_frames += silent_tail as u64;
        }
        let all_silent = available == 0;
        (available, silent_tail, all_silent)
    }

    /// Clears all buffered PCM, zeroes memory, and advances the generation epoch.
    pub fn flush_and_bump_epoch(&mut self) -> u64 {
        self.buf.fill([0.0, 0.0]);
        self.read_idx = 0;
        self.write_idx = 0;
        self.len_frames = 0;
        self.epoch += 1;
        self.stats.generation_flushes += 1;
        self.epoch
    }
}

/// Ordered audio ingress item preserving stream order between packets and PLC loss markers (P-H17).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AudioIngressItem {
    Packet(Vec<u8>),
    PacketLost,
}

/// Bounded compressed-packet ingress queue decoupling `moonlight-common-c` audio callback from decoding.
pub struct BoundedAudioPacketQueue {
    cap: usize,
    queue: VecDeque<(u64, AudioIngressItem)>,
    pub dropped_on_full: u64,
}

impl BoundedAudioPacketQueue {
    pub fn new(cap: usize) -> Self {
        Self {
            cap: cap.max(4),
            queue: VecDeque::with_capacity(cap.max(4)),
            dropped_on_full: 0,
        }
    }

    pub fn try_push(&mut self, epoch: u64, packet: Vec<u8>) -> bool {
        if self.queue.len() >= self.cap {
            self.dropped_on_full += 1;
            return false;
        }
        self.queue
            .push_back((epoch, AudioIngressItem::Packet(packet)));
        true
    }

    /// Enqueues an explicit lost-packet marker in exact stream order (P-H17).
    pub fn try_push_lost(&mut self, epoch: u64) -> bool {
        if self.queue.len() >= self.cap {
            self.dropped_on_full += 1;
            return false;
        }
        self.queue.push_back((epoch, AudioIngressItem::PacketLost));
        true
    }

    pub fn pop_item(&mut self) -> Option<(u64, AudioIngressItem)> {
        self.queue.pop_front()
    }

    pub fn pop(&mut self) -> Option<(u64, Vec<u8>)> {
        while let Some((ep, item)) = self.queue.pop_front() {
            if let AudioIngressItem::Packet(bytes) = item {
                return Some((ep, bytes));
            }
        }
        None
    }

    pub fn clear(&mut self) {
        self.queue.clear();
    }

    pub fn len(&self) -> usize {
        self.queue.len()
    }

    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }
}

/// Stateful fractional-phase stereo resampler retaining sub-sample phase and boundary frames
/// across render periods to eliminate cumulative clock drift at non-48kHz endpoints (P-M18).
#[derive(Debug, Clone, Default)]
pub struct StatefulStereoResampler {
    primed: bool,
    prev_frame: [f32; 2],
    curr_frame: [f32; 2],
    /// Fractional offset in `[0.0, 1.0)` between `prev_frame` and `curr_frame`.
    phase: f64,
    pub total_source_frames_consumed: u64,
}

impl StatefulStereoResampler {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn reset(&mut self) {
        self.primed = false;
        self.prev_frame = [0.0, 0.0];
        self.curr_frame = [0.0, 0.0];
        self.phase = 0.0;
    }

    /// Pulls resampled & channel-mapped audio for `dst_frames` output frames directly from `ring`.
    /// Optionally applies a linear refocus fade-in across `fade_in_remaining` destination frames.
    /// Returns `(source_frames_consumed, all_silent)`.
    #[allow(clippy::too_many_arguments)]
    pub fn pull_resampled(
        &mut self,
        ring: &mut PcmRingBuffer,
        dst_frames: usize,
        dst_sample_rate: u32,
        dst_channels: usize,
        drift_ratio: f64,
        fade_in_remaining: &mut usize,
        fade_in_total: usize,
        out: &mut Vec<f32>,
    ) -> (usize, bool) {
        out.clear();
        if dst_frames == 0 || dst_channels == 0 || dst_sample_rate == 0 {
            return (0, true);
        }
        out.resize(dst_frames * dst_channels, 0.0);

        if ring.is_empty() && !self.primed {
            ring.stats.underrun_events += 1;
            ring.stats.silent_frames += dst_frames as u64;
            return (0, true);
        }

        // Source frames advanced per single destination frame.
        let src_step = f64::from(STREAM_SAMPLE_RATE)
            / (f64::from(dst_sample_rate) * drift_ratio.clamp(0.995, 1.005));

        let mut consumed = 0usize;
        let mut had_audio = false;
        let mut underrun_frames = 0usize;

        if !self.primed {
            if let Some(f0) = ring.pop_one_frame() {
                consumed += 1;
                self.prev_frame = f0;
                if let Some(f1) = ring.pop_one_frame() {
                    consumed += 1;
                    self.curr_frame = f1;
                } else {
                    self.curr_frame = f0;
                }
                self.phase = 0.0;
                self.primed = true;
            } else {
                ring.stats.underrun_events += 1;
                ring.stats.silent_frames += dst_frames as u64;
                return (0, true);
            }
        }

        for df in 0..dst_frames {
            let mut stepped_empty = false;
            while self.phase >= 1.0 {
                self.phase -= 1.0;
                self.prev_frame = self.curr_frame;
                if let Some(next) = ring.pop_one_frame() {
                    consumed += 1;
                    self.curr_frame = next;
                } else {
                    self.curr_frame = [0.0, 0.0];
                    self.prev_frame = [0.0, 0.0];
                    self.primed = false;
                    stepped_empty = true;
                    break;
                }
            }
            if stepped_empty {
                underrun_frames += dst_frames - df;
                break;
            }

            let frac = self.phase.clamp(0.0, 1.0) as f32;
            let mut l = self.prev_frame[0] * (1.0 - frac) + self.curr_frame[0] * frac;
            let mut r = self.prev_frame[1] * (1.0 - frac) + self.curr_frame[1] * frac;
            had_audio = true;

            if *fade_in_remaining > 0 && fade_in_total > 0 {
                let done = fade_in_total.saturating_sub(*fade_in_remaining);
                let gain = (done as f32) / (fade_in_total as f32);
                l *= gain;
                r *= gain;
                *fade_in_remaining -= 1;
            }

            let base = df * dst_channels;
            if dst_channels == 1 {
                out[base] = (l + r) * 0.5;
            } else {
                out[base] = l;
                out[base + 1] = r;
            }

            self.phase += src_step;
        }

        if underrun_frames > 0 {
            ring.stats.underrun_events += 1;
            ring.stats.silent_frames += underrun_frames as u64;
        }
        self.total_source_frames_consumed += consumed as u64;
        (consumed, !had_audio)
    }
}

/// Stateless one-shot stereo resampler helper (retained for compatibility).
pub fn resample_and_map_stereo(
    stereo_48k: &[f32],
    dst_sample_rate: u32,
    dst_channels: usize,
    drift_ratio: f64,
) -> Vec<f32> {
    let src_frames = stereo_48k.len() / STREAM_CHANNELS;
    if src_frames == 0 || dst_channels == 0 || dst_sample_rate == 0 {
        return Vec::new();
    }
    let ratio = (f64::from(dst_sample_rate) / f64::from(STREAM_SAMPLE_RATE))
        * drift_ratio.clamp(0.995, 1.005);
    let dst_frames = ((src_frames as f64) * ratio).round().max(1.0) as usize;
    let mut out = vec![0.0f32; dst_frames * dst_channels];

    for df in 0..dst_frames {
        let src_pos = (df as f64) / ratio;
        let idx0 = (src_pos.floor() as usize).min(src_frames - 1);
        let idx1 = (idx0 + 1).min(src_frames - 1);
        let frac = (src_pos - idx0 as f64).clamp(0.0, 1.0) as f32;
        let l = stereo_48k[idx0 * 2] * (1.0 - frac) + stereo_48k[idx1 * 2] * frac;
        let r = stereo_48k[idx0 * 2 + 1] * (1.0 - frac) + stereo_48k[idx1 * 2 + 1] * frac;
        let base = df * dst_channels;
        if dst_channels == 1 {
            out[base] = (l + r) * 0.5;
        } else {
            out[base] = l;
            out[base + 1] = r;
        }
    }
    out
}

/// Tracks A/V clock alignment between hardware `IAudioClock` / rendered samples and video PTS (P-M18).
#[derive(Debug, Clone, Default)]
pub struct AvSyncClock {
    rendered_audio_frames: u64,
    hardware_audio_clock_us: Option<u64>,
    last_video_pts_us: Option<u64>,
    audio_origin_us: Option<u64>,
}

impl AvSyncClock {
    pub fn on_audio_rendered(&mut self, frames_48k: u64, now_us: u64) {
        if self.audio_origin_us.is_none() {
            self.audio_origin_us = Some(now_us);
        }
        self.rendered_audio_frames += frames_48k;
    }

    /// Updates hardware playback clock from `IAudioClock::GetPosition / GetFrequency` (P-M18).
    pub fn on_hardware_audio_clock(&mut self, hw_pos_us: u64) {
        self.hardware_audio_clock_us = Some(hw_pos_us);
    }

    pub fn on_video_presented(&mut self, video_pts_us: u64) {
        self.last_video_pts_us = Some(video_pts_us);
    }

    /// Returns signed drift `audio_clock_us - video_pts_us` in milliseconds.
    pub fn drift_ms(&self) -> Option<f64> {
        let v_us = self.last_video_pts_us?;
        let audio_us = self
            .hardware_audio_clock_us
            .unwrap_or((self.rendered_audio_frames * 1_000_000) / u64::from(STREAM_SAMPLE_RATE));
        Some((audio_us as f64 - v_us as f64) / 1000.0)
    }

    /// Gentle resampling ratio (`0.997..=1.003`) to absorb long-term drift without dropping chunks.
    pub fn recommended_drift_ratio(&self) -> f64 {
        let Some(d) = self.drift_ms() else {
            return 1.0;
        };
        if d.abs() < 4.0 {
            1.0
        } else if d > 0.0 {
            (1.0 + (d * 0.0001).min(0.003)).min(1.003)
        } else {
            (1.0 - ((-d) * 0.0001).min(0.003)).max(0.997)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use opus::{Application, Encoder};

    #[test]
    fn u_a01_opus_5_10_20ms_plc_full_2880_ring_oldest_shed_and_fractional_resampler() {
        let bad_streams = OpusStreamConfig {
            streams: 2,
            ..Default::default()
        };
        assert!(StereoOpusDecoder::new(bad_streams).is_err());
        let bad_spf = OpusStreamConfig {
            samples_per_frame: 120,
            ..Default::default()
        };
        assert!(StereoOpusDecoder::new(bad_spf).is_err());

        for frame_len in [240usize, 480, 960] {
            let mut enc = Encoder::new(48_000, Channels::Stereo, Application::LowDelay).unwrap();
            let cfg = OpusStreamConfig {
                samples_per_frame: frame_len,
                ..Default::default()
            };
            let mut dec = StereoOpusDecoder::new(cfg).unwrap();

            // P-M16: PLC before first valid packet of epoch MUST produce pure silence!
            let pre_plc = dec.decode_packet(None).unwrap();
            assert!(pre_plc.iter().all(|&s| s == 0.0));
            assert_eq!(dec.plc_packets, 0);
            assert_eq!(dec.suppressed_plc_packets, 1);

            let mut pcm_in = vec![0.0f32; frame_len * 2];
            for i in 0..frame_len {
                let t = i as f32 / 48_000.0;
                pcm_in[i * 2] = (2.0 * std::f32::consts::PI * 440.0 * t).sin() * 0.5;
                pcm_in[i * 2 + 1] = (2.0 * std::f32::consts::PI * 880.0 * t).sin() * 0.25;
            }
            let mut encoded = vec![0u8; 4000];
            let nbytes = enc.encode_float(&pcm_in, &mut encoded).unwrap();
            encoded.truncate(nbytes);

            let decoded = dec.decode_packet(Some(&encoded)).unwrap();
            assert_eq!(decoded.len(), frame_len * 2);
            assert!(decoded.iter().all(|s| s.is_finite()));

            // After valid packet, missing packet triggers real Opus PLC!
            let plc = dec.decode_packet(None).unwrap();
            assert_eq!(plc.len(), frame_len * 2);
            assert!(plc.iter().all(|s| s.is_finite()));
            assert_eq!(dec.decoded_frames, frame_len as u64);
            assert_eq!(dec.plc_frames, frame_len as u64);

            // P-M16: After reset(), immediate PLC again emits clean silence!
            dec.reset();
            let post_reset_plc = dec.decode_packet(None).unwrap();
            assert!(post_reset_plc.iter().all(|&s| s == 0.0));
            assert_eq!(dec.suppressed_plc_packets, 2);
        }

        // P-M17 & U-A01: Push 4 distinct tagged 960-frame packets (total 3840 > 2880 capacity)!
        // Must hit FULL 2880-frame pressure, shed OLDEST packet 1 first, and keep NEWEST packet 4!
        let mut ring = PcmRingBuffer::default_stream_ring();
        assert_eq!(ring.capacity_frames(), 2880);
        let ep = ring.epoch();
        for marker in [0.1f32, 0.2, 0.3, 0.4] {
            let mut pkt = Vec::with_capacity(960 * 2);
            for _ in 0..960 {
                pkt.push(marker);
                pkt.push(-marker);
            }
            ring.push_interleaved(ep, &pkt);
        }
        assert_eq!(
            ring.len_frames(),
            2880,
            "ring must reach full 2880-frame capacity"
        );
        assert_eq!(ring.stats.overflow_dropped_frames, 960);

        // Consumer trim down to 480 frames MUST retain the NEWEST packet (marker 0.4), NOT 0.3!
        let trimmed = ring.consumer_trim_excess(RING_TARGET_MAX_FRAMES);
        assert_eq!(trimmed, 2400);
        assert_eq!(ring.len_frames(), RING_TARGET_MIN_FRAMES);
        let mut out = Vec::new();
        let (got, silent, _) = ring.pop_interleaved(RING_TARGET_MIN_FRAMES, &mut out);
        assert_eq!(got, 480);
        assert_eq!(silent, 0);
        assert!(
            (out[0] - 0.4).abs() < 1e-5 && (out[1] - (-0.4)).abs() < 1e-5,
            "P-M17: newest packet (0.4) must survive ring overflow, got L={} R={}",
            out[0],
            out[1]
        );

        // Drain empty -> underrun fills exact zeros (never stale PCM!).
        let (got2, silent2, flag_silent) = ring.pop_interleaved(240, &mut out);
        assert_eq!(got2, 0);
        assert_eq!(silent2, 240);
        assert!(flag_silent);
        assert!(out.iter().all(|&v| v == 0.0));

        // P-M18: Stateful fractional-phase resampler over 1000 x 128-frame periods at 44.1 kHz
        // consumes exact fractional 139.3197... frames/period -> < 2 frames error over 1000 periods!
        let mut r_ring = PcmRingBuffer::default_stream_ring();
        let r_ep = r_ring.epoch();
        let mut resampler = StatefulStereoResampler::new();
        let mut res_out = Vec::new();
        let mut fade = 0usize;
        let fill_block: Vec<f32> = (0..960).flat_map(|_| [0.5f32, -0.5]).collect();
        for _ in 0..1000 {
            if r_ring.len_frames() < 1000 {
                r_ring.push_interleaved(r_ep, &fill_block);
            }
            let (_, silent) = resampler.pull_resampled(
                &mut r_ring,
                128,
                44_100,
                6,
                1.0,
                &mut fade,
                0,
                &mut res_out,
            );
            assert!(!silent);
            assert_eq!(res_out.len(), 128 * 6);
            assert_eq!(res_out[2], 0.0);
            assert_eq!(res_out[5], 0.0);
        }
        let expected_src = (1000.0 * 128.0 * 48_000.0) / 44_100.0; // ~139319.73
        let diff = (resampler.total_source_frames_consumed as f64 - expected_src).abs();
        assert!(
            diff <= 2.5,
            "P-M18: fractional resampler drift too large: consumed={} expected={expected_src}",
            resampler.total_source_frames_consumed
        );
    }

    #[test]
    fn n2_05_default_5ms_decoder_decodes_10ms_and_20ms_packets_and_reconfigures_plc() {
        // Decoder starts with default 5ms (240 samples/frame) before AudioSetup arrives.
        let mut dec = StereoOpusDecoder::new(OpusStreamConfig::default()).unwrap();
        let mut enc = Encoder::new(48_000, Channels::Stereo, Application::LowDelay).unwrap();

        for (frame_len, freq) in [(480usize, 440.0f32), (960usize, 660.0f32)] {
            let mut pcm_in = vec![0.0f32; frame_len * 2];
            for i in 0..frame_len {
                let t = i as f32 / 48_000.0;
                pcm_in[i * 2] = (2.0 * std::f32::consts::PI * freq * t).sin() * 0.6;
                pcm_in[i * 2 + 1] = (2.0 * std::f32::consts::PI * (freq * 1.5) * t).sin() * 0.4;
            }
            let mut pkt = vec![0u8; 4000];
            let n = enc.encode_float(&pcm_in, &mut pkt).unwrap();
            pkt.truncate(n);

            // Real 10ms (480) and 20ms (960) packets MUST decode cleanly even while cfg is 240!
            let decoded = dec
                .decode_packet(Some(&pkt))
                .expect("N2-05: 10ms/20ms decode must succeed");
            assert_eq!(decoded.len(), frame_len * 2);
            assert!(
                decoded.iter().any(|&s| s.abs() > 1e-3),
                "decoded {frame_len}-frame Opus audio must not be silent"
            );
            assert!(decoded.iter().all(|s| s.is_finite()));

            // Reconfigure from AudioSetup -> PLC uses exact negotiated samples_per_frame!
            dec.reconfigure(OpusStreamConfig {
                samples_per_frame: frame_len,
                ..Default::default()
            })
            .unwrap();
            let plc = dec.decode_packet(None).expect("PLC after reconfigure");
            assert_eq!(plc.len(), frame_len * 2);
            assert!(plc.iter().all(|s| s.is_finite()));
        }
    }
}
