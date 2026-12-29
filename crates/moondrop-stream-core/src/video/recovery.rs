use super::VideoCodec;
use crate::session::TripleGeneration;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecoderState {
    Unconfigured,
    WaitingForCsd,
    Configured,
    WaitingForIdr,
    Decoding,
    Reconfiguring,
    Stopping,
}

/// Each parameter set is a single Annex B NAL including its start code.
/// The backend concatenates HEVC slices in VPS/SPS/PPS order for csd-0.
#[derive(Debug, Clone, Copy)]
pub enum CodecSpecificData<'a> {
    H264 {
        sps: &'a [u8],
        pps: &'a [u8],
    },
    Hevc {
        vps: &'a [u8],
        sps: &'a [u8],
        pps: &'a [u8],
    },
    Av1 {
        config_record: &'a [u8],
        sequence_header_obu: &'a [u8],
    },
}

fn nal(bytes: &[u8], kind: u8, hevc: bool) -> bool {
    let Some(n) = bytes
        .strip_prefix(&[0, 0, 0, 1])
        .or_else(|| bytes.strip_prefix(&[0, 0, 1]))
    else {
        return false;
    };
    if n.len() < 2 || n[0] & 0x80 != 0 || n.windows(3).any(|b| b == [0, 0, 1]) {
        return false;
    }
    if hevc {
        n.len() > 2 && (n[0] >> 1) == kind && n[1] & 7 != 0
    } else {
        n[0] & 31 == kind
    }
}

fn sequence_header(obu: &[u8]) -> bool {
    let Some((&header, mut rest)) = obu.split_first() else {
        return false;
    };
    if header & 0xf9 != 0x08 {
        return false;
    }
    if header & 4 != 0 {
        let Some((&ext, data)) = rest.split_first() else {
            return false;
        };
        if ext & 7 != 0 {
            return false;
        }
        rest = data;
    }
    if header & 2 == 0 {
        return !rest.is_empty();
    }
    let mut size = 0u64;
    for (index, &byte) in rest.iter().take(8).enumerate() {
        size |= u64::from(byte & 127) << (index * 7);
        if byte & 128 == 0 {
            return size != 0 && size == (rest.len() - index - 1) as u64;
        }
    }
    false
}

impl CodecSpecificData<'_> {
    /// Framing/type requirements. The decoder validates profile and dimensions.
    pub fn valid_for(self, codec: VideoCodec) -> bool {
        match (codec, self) {
            (VideoCodec::H264, Self::H264 { sps, pps }) => nal(sps, 7, false) && nal(pps, 8, false),
            (VideoCodec::Hevc, Self::Hevc { vps, sps, pps }) => {
                nal(vps, 32, true) && nal(sps, 33, true) && nal(pps, 34, true)
            }
            (
                VideoCodec::Av1,
                Self::Av1 {
                    config_record,
                    sequence_header_obu,
                },
            ) => {
                config_record.len() >= 4
                    && config_record[0] == 0x81
                    && sequence_header(sequence_header_obu)
            }
            _ => false,
        }
    }
}

pub struct DecoderRecovery {
    state: DecoderState,
    target: TripleGeneration,
    codec: VideoCodec,
    last_idr_ms: Option<u64>,
    interval_ms: u64,
    pending: bool,
    retries: u8,
    max_retries: u8,
}

impl DecoderRecovery {
    pub fn new(
        target: TripleGeneration,
        codec: VideoCodec,
        idr_interval_ms: u64,
        max_retries: u8,
    ) -> Self {
        Self {
            state: DecoderState::Unconfigured,
            target,
            codec,
            last_idr_ms: None,
            interval_ms: idr_interval_ms.max(1),
            pending: false,
            retries: 0,
            max_retries,
        }
    }

    pub fn state(&self) -> DecoderState {
        self.state
    }
    pub fn target(&self) -> TripleGeneration {
        self.target
    }
    pub fn accepts_output(&self, tag: TripleGeneration) -> bool {
        self.target == tag && self.state == DecoderState::Decoding
    }

    /// Use only after the stream format and surface are both available.
    pub fn begin(&mut self, tag: TripleGeneration) -> bool {
        if tag != self.target
            || !matches!(
                self.state,
                DecoderState::Unconfigured | DecoderState::Reconfiguring
            )
        {
            return false;
        }
        self.state = DecoderState::WaitingForCsd;
        true
    }

    /// Report successful configure/start with the same validated CSD.
    pub fn configured(&mut self, tag: TripleGeneration, csd: CodecSpecificData<'_>) -> bool {
        if tag != self.target
            || self.state != DecoderState::WaitingForCsd
            || !csd.valid_for(self.codec)
        {
            return false;
        }
        self.state = DecoderState::Configured;
        true
    }

    pub fn output_ready(&mut self, tag: TripleGeneration) -> bool {
        if tag != self.target || self.state != DecoderState::Configured {
            return false;
        }
        self.wait_for_idr();
        true
    }

    fn wait_for_idr(&mut self) {
        self.pending = true;
        self.state = DecoderState::WaitingForIdr;
    }

    /// Asynchronous loss. Repeated notifications coalesce until a request is issued.
    pub fn lost_reference(&mut self, tag: TripleGeneration) {
        if tag == self.target
            && matches!(
                self.state,
                DecoderState::WaitingForIdr | DecoderState::Decoding
            )
        {
            self.wait_for_idr();
        }
    }

    /// Take one request for the current target. A throttled request stays pending.
    pub fn take_idr_request(&mut self, tag: TripleGeneration, now_ms: u64) -> bool {
        if tag != self.target
            || self.state != DecoderState::WaitingForIdr
            || !self.pending
            || self
                .last_idr_ms
                .is_some_and(|last| now_ms.saturating_sub(last) < self.interval_ms)
        {
            return false;
        }
        self.pending = false;
        self.last_idr_ms = Some(now_ms);
        true
    }

    pub fn can_submit(&self, tag: TripleGeneration, random_access: bool) -> bool {
        self.accepts_output(tag)
            || (tag == self.target && self.state == DecoderState::WaitingForIdr && random_access)
    }

    /// Only a successfully submitted independent access unit restores the chain.
    /// A synchronous failure uses the same request budget as asynchronous loss.
    pub fn submitted(&mut self, tag: TripleGeneration, random_access: bool, success: bool) -> bool {
        if !self.can_submit(tag, random_access) {
            return false;
        }
        if !success {
            self.wait_for_idr();
            return false;
        }
        self.pending = false;
        self.state = DecoderState::Decoding;
        self.retries = 0;
        true
    }

    /// The owner invalidates old output before destroying the old surface.
    pub fn reconfigure(
        &mut self,
        tag: TripleGeneration,
        codec: VideoCodec,
        surface_gen: u64,
    ) -> bool {
        if tag != self.target
            || surface_gen < tag.surface_gen
            || matches!(
                self.state,
                DecoderState::Stopping | DecoderState::Unconfigured
            )
        {
            return false;
        }
        self.target.codec_gen += 1;
        self.target.surface_gen = surface_gen;
        self.codec = codec;
        self.state = DecoderState::Reconfiguring;
        self.pending = false;
        true
    }

    pub fn configure_failed(&mut self, tag: TripleGeneration) -> bool {
        if tag != self.target || self.state != DecoderState::WaitingForCsd {
            return false;
        }
        if self.retries == self.max_retries {
            self.stop(tag);
            return false;
        }
        self.retries += 1;
        self.reconfigure(tag, self.codec, tag.surface_gen)
    }

    pub fn stop(&mut self, tag: TripleGeneration) {
        if tag == self.target {
            self.pending = false;
            self.state = DecoderState::Stopping;
        }
    }
    pub fn drained(&mut self, tag: TripleGeneration) -> bool {
        if tag != self.target || self.state != DecoderState::Stopping {
            return false;
        }
        self.target.codec_gen += 1;
        self.state = DecoderState::Unconfigured;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::SessionGeneration;
    const TAG: TripleGeneration = TripleGeneration {
        session_gen: SessionGeneration(5),
        codec_gen: 2,
        surface_gen: 3,
    };
    const H264: CodecSpecificData = CodecSpecificData::H264 {
        sps: &[0, 0, 1, 0x67, 1],
        pps: &[0, 0, 0, 1, 0x68, 1],
    };
    #[test]
    fn csd_is_codec_specific() {
        assert!(H264.valid_for(VideoCodec::H264));
        assert!(!H264.valid_for(VideoCodec::Hevc));
        assert!(!CodecSpecificData::H264 {
            sps: &[0x67],
            pps: &[]
        }
        .valid_for(VideoCodec::H264));
        let hevc = CodecSpecificData::Hevc {
            vps: &[0, 0, 1, 64, 1, 1],
            sps: &[0, 0, 1, 66, 1, 1],
            pps: &[0, 0, 1, 68, 1, 1],
        };
        assert!(hevc.valid_for(VideoCodec::Hevc));
        for (obu, ok) in [
            (&[10, 1, 3][..], true),
            (&[10, 2, 3], false),
            (&[0, 0, 1], false),
            (&[], false),
        ] {
            assert_eq!(
                CodecSpecificData::Av1 {
                    config_record: &[0x81, 0, 0, 0],
                    sequence_header_obu: obu
                }
                .valid_for(VideoCodec::Av1),
                ok
            );
        }
    }

    #[test]
    fn idr_coalescing_and_triple_gate() {
        let mut s = DecoderRecovery::new(TAG, VideoCodec::H264, 100, 1);
        assert!(s.begin(TAG));
        assert!(s.configured(TAG, H264));
        assert!(!s.configured(TAG, H264));
        assert!(s.output_ready(TAG));
        assert!(!s.can_submit(TAG, false));
        assert!(s.take_idr_request(TAG, 20));
        assert!(!s.take_idr_request(TAG, 21));
        assert!(!s.submitted(TAG, true, false));
        for _ in 0..4 {
            s.lost_reference(TAG);
        }
        assert!(!s.take_idr_request(TAG, 119));
        assert!(s.take_idr_request(TAG, 120));
        assert!(s.submitted(TAG, true, true));
        assert!(s.accepts_output(TAG));
        for stale in [
            TripleGeneration {
                session_gen: SessionGeneration(4),
                ..TAG
            },
            TripleGeneration {
                codec_gen: 1,
                ..TAG
            },
            TripleGeneration {
                surface_gen: 2,
                ..TAG
            },
        ] {
            s.stop(stale);
            s.lost_reference(stale);
            assert!(!s.accepts_output(stale));
            assert!(s.accepts_output(TAG));
        }
        assert!(s.reconfigure(TAG, VideoCodec::Av1, 4));
        assert!(!s.accepts_output(TAG));
        assert!(!s.begin(TAG));
        assert!(s.begin(s.target()));
        assert!(s.configure_failed(s.target()));
        assert!(s.begin(s.target()));
        assert!(!s.configure_failed(s.target()));
        assert_eq!(s.state(), DecoderState::Stopping);
        assert!(!s.begin(s.target()));
        assert!(s.drained(s.target()));
        assert_eq!(s.state(), DecoderState::Unconfigured);
    }
}
