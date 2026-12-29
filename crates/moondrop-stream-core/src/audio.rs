//! Shared media clock and decoder queue. Device callbacks read the route
//! snapshot and preallocated PCM only. All decoding occurs on one worker.
use crate::session::SessionGeneration;
use std::collections::VecDeque;
mod route;
pub use route::*;

#[derive(Debug, Default, Copy, Clone, PartialEq, Eq)]
pub enum AvSyncMode {
    #[default]
    GameLowLatency,
    MediaSync,
}

/// Playback timestamp in the same media timeline as video. written_frames
/// excludes queued application PCM and uses the actual output sample rate.
#[derive(Debug, Clone, Copy)]
pub struct PlaybackHead {
    pub at_us: u64,
    pub media_us: i64,
    pub played_frames: u64,
    pub written_frames: u64,
    pub sample_rate: u32,
}

impl PlaybackHead {
    pub fn media_at(self, now_us: u64) -> Option<i64> {
        let elapsed = now_us.checked_sub(self.at_us)?;
        let remaining = self.written_frames.checked_sub(self.played_frames)?;
        let available =
            (u128::from(remaining) * 1_000_000).checked_div(u128::from(self.sample_rate))?;
        let advance = i64::try_from(available.min(u128::from(elapsed))).ok()?;
        self.media_us.checked_add(advance)
    }
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct SyncDecision {
    pub delta_av_us: Option<i64>,
    pub video_delay_us: u64,
    pub drop_stale_video: bool,
}

/// Samples are taken at presentation in monotonic microseconds.
pub struct AvSyncClock {
    mode: AvSyncMode,
    budget_us: u64,
    timeline: Option<(SessionGeneration, u64)>,
    last_us: Option<u64>,
    filtered_us: Option<i64>,
}

impl AvSyncClock {
    pub fn new(mode: AvSyncMode, budget_us: u64) -> Self {
        Self {
            mode,
            budget_us,
            timeline: None,
            last_us: None,
            filtered_us: None,
        }
    }
    pub fn reset(&mut self) {
        self.last_us = None;
        self.filtered_us = None;
    }

    /// A new session or route discards the old filter. Delayed timestamps
    /// from a retired output must not reset the current playback head.
    pub fn sample_for(
        &mut self,
        session: SessionGeneration,
        route_gen: u64,
        now_us: u64,
        presented_video_media_us: i64,
        head: Option<PlaybackHead>,
    ) -> Option<SyncDecision> {
        let timeline = (session, route_gen);
        if self.timeline.is_some_and(|current| timeline < current) {
            return None;
        }
        if self.timeline != Some(timeline) {
            self.reset();
            self.timeline = Some(timeline);
        }
        Some(self.sample(now_us, presented_video_media_us, head))
    }

    /// For callers with a dedicated clock per route. Reset on discontinuity.
    pub fn sample(
        &mut self,
        now_us: u64,
        presented_video_media_us: i64,
        head: Option<PlaybackHead>,
    ) -> SyncDecision {
        let delta = head
            .and_then(|h| h.media_at(now_us))
            .and_then(|a| presented_video_media_us.checked_sub(a));
        let mut decision = SyncDecision {
            delta_av_us: delta,
            video_delay_us: 0,
            drop_stale_video: false,
        };
        let Some(delta) = delta.filter(|_| self.last_us.is_none_or(|t| now_us >= t)) else {
            decision.delta_av_us = None;
            self.reset();
            return decision;
        };
        self.last_us = Some(now_us);
        if self.mode == AvSyncMode::MediaSync {
            if delta.unsigned_abs() > self.budget_us {
                decision.drop_stale_video = delta < 0;
                self.filtered_us = None;
            } else {
                // One-eighth correction per observation. Never delay for a late picture.
                let previous = self.filtered_us.unwrap_or(delta);
                let smooth = previous.saturating_add(delta.saturating_sub(previous) / 8);
                self.filtered_us = Some(smooth);
                decision.video_delay_us = smooth.min(delta).max(0) as u64;
            }
        }
        decision
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpusFrame {
    Ms5,
    Ms10,
    Ms20,
}

impl OpusFrame {
    pub fn from_ms(ms: u32) -> Option<Self> {
        match ms {
            5 => Some(Self::Ms5),
            10 => Some(Self::Ms10),
            20 => Some(Self::Ms20),
            _ => None,
        }
    }
    pub const fn samples_per_channel(self) -> usize {
        match self {
            Self::Ms5 => 240,
            Self::Ms10 => 480,
            Self::Ms20 => 960,
        }
    }
}

/// Initial 100 ms hard limit, in frames across all channels.
pub const fn pcm_cap_frames(actual_sample_rate: u32) -> usize {
    (actual_sample_rate / 10) as usize
}

#[derive(Debug, PartialEq, Eq)]
pub enum AudioPacket {
    Configure(OpusFrame),
    Data(Vec<u8>),
    Plc,
}

#[derive(Debug, PartialEq, Eq)]
pub struct DecodeItem {
    pub packet: AudioPacket,
    pub samples_per_channel: usize,
}

/// Ordered ingress for a single decoder. Backpressure returns the exact
/// rejected item. Retry it before the next callback or reset the stream.
pub struct OpusQueue {
    packets: VecDeque<AudioPacket>,
    capacity: usize,
    active: Option<OpusFrame>,
    configured: bool,
}

impl OpusQueue {
    pub fn new(capacity: usize) -> Self {
        Self {
            packets: VecDeque::with_capacity(capacity),
            capacity,
            active: None,
            configured: false,
        }
    }

    pub fn push(&mut self, packet: AudioPacket) -> Result<(), AudioPacket> {
        if self.packets.len() >= self.capacity
            || matches!(&packet,AudioPacket::Data(data) if data.is_empty())
        {
            return Err(packet);
        }
        if matches!(packet, AudioPacket::Configure(_)) {
            self.configured = true;
        }
        if !self.configured {
            return Err(packet);
        }
        self.packets.push_back(packet);
        Ok(())
    }

    pub fn pop(&mut self) -> Option<DecodeItem> {
        let packet = self.packets.pop_front()?;
        if let AudioPacket::Configure(frame) = packet {
            self.active = Some(frame);
        }
        Some(DecodeItem {
            packet,
            samples_per_channel: self.active?.samples_per_channel(),
        })
    }

    pub fn reset(&mut self) {
        self.packets.clear();
        self.active = None;
        self.configured = false;
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct UplinkCapabilities {
    pub available: bool,
}
#[derive(Debug, Clone, Copy)]
pub struct UplinkConfig {
    pub sample_rate: u32,
    pub channels: u8,
}

pub trait AudioUplink: Send {
    fn capabilities(&self) -> UplinkCapabilities {
        UplinkCapabilities::default()
    }
    fn start(&mut self, _config: UplinkConfig) -> anyhow::Result<()> {
        anyhow::bail!("audio uplink unavailable")
    }
    fn stop(&mut self) {}
}
#[derive(Default)]
pub struct UnavailableUplink;
impl AudioUplink for UnavailableUplink {}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ordered_plc_uses_configuration_at_loss() {
        use AudioPacket::*;
        let mut q = OpusQueue::new(4);
        assert_eq!(q.push(Plc), Err(Plc));
        for (ms, count) in [(5, 240), (10, 480), (20, 960)] {
            let frame = OpusFrame::from_ms(ms).unwrap();
            q.push(Configure(frame)).unwrap();
            q.push(Data(vec![1])).unwrap();
            q.push(Plc).unwrap();
            q.push(Configure(OpusFrame::Ms5)).unwrap();
            assert_eq!(q.push(Plc), Err(Plc));
            assert_eq!(q.pop().unwrap().packet, Configure(frame));
            assert_eq!(q.pop().unwrap().packet, Data(vec![1]));
            assert_eq!(
                q.pop(),
                Some(DecodeItem {
                    packet: Plc,
                    samples_per_channel: count
                })
            );
            assert_eq!(q.pop().unwrap().samples_per_channel, 240);
        }
        q.reset();
        assert_eq!(q.push(Plc), Err(Plc));
        assert_eq!(pcm_cap_frames(44_100), 4410);
        assert_eq!(pcm_cap_frames(48_000), 4800);
        assert!(!UnavailableUplink.capabilities().available);
        assert!(UnavailableUplink
            .start(UplinkConfig {
                sample_rate: 48000,
                channels: 1
            })
            .is_err());
    }

    #[test]
    fn audio_route_and_reconnect_retire_old_samples() {
        let mut c = AvSyncClock::new(AvSyncMode::MediaSync, 100_000);
        let h = Some(PlaybackHead {
            at_us: 0,
            media_us: 0,
            played_frames: 0,
            written_frames: 0,
            sample_rate: 48000,
        });
        let mut delay = |session, route, video| {
            c.sample_for(SessionGeneration(session), route, 0, video, h)
                .map(|d| d.video_delay_us)
        };
        assert_eq!(delay(1, 1, 8000), Some(8000));
        assert_eq!(delay(1, 1, 16000), Some(9000));
        assert_eq!(delay(1, 2, 32000), Some(32000));
        assert_eq!(delay(1, 1, 8000), None);
        assert_eq!(delay(2, 0, 48000), Some(48000));
        assert_eq!(delay(1, 3, 50000), None);
    }

    #[test]
    fn head_extrapolation_drift_and_reset() {
        let h = PlaybackHead {
            at_us: 0,
            media_us: 1000,
            played_frames: 480,
            written_frames: 960,
            sample_rate: 48000,
        };
        assert_eq!(h.media_at(20_000), Some(11_000));
        let mut c = AvSyncClock::new(AvSyncMode::GameLowLatency, 100_000);
        let d = c.sample(5000, 206_000, Some(h));
        assert_eq!(d.delta_av_us, Some(200_000));
        assert_eq!(d.video_delay_us, 0);
        let mut c = AvSyncClock::new(AvSyncMode::MediaSync, 100_000);
        assert_eq!(c.sample(5_000, 16_000, Some(h)).video_delay_us, 10_000);
        assert_eq!(c.sample(6_000, 25_000, Some(h)).video_delay_us, 11_000);
        c.reset();
        assert_eq!(c.sample(6_000, 25_000, Some(h)).video_delay_us, 18_000);
        assert!(c.sample(7_000, -100_000, Some(h)).drop_stale_video);
        assert_eq!(c.sample(8_000, 25_000, None).delta_av_us, None);
    }
}
