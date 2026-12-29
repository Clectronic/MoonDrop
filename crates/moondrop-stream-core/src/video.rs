//! Video capability intersection matrix (`U-P01`).
//!
//! - `ScmFlags` and `VideoFormat` are distinct strongly-typed wrappers so Rust prevents
//!   ever bitwise-ANDing `ServerCodecModeSupport` directly against `VIDEO_FORMAT_*`!
//! - Bit-depth (`8`/`10`) and transfer function (`TransferFunction::Sdr` vs `PqHdr10`) are tracked
//!   independently from `dynamic_range_mode` (P-H13).
//! - Strict 4:4:4 negotiation independently explores downgraded SDR/8-bit candidates (P-M13).

use crate::session::StreamRouteKind;
use std::fmt;
mod recovery;
pub use recovery::*;

/// Host `ServerCodecModeSupport` bitmask (`SCM_*` from `Limelight.h`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ScmFlags(pub u32);

impl ScmFlags {
    pub const H264: u32 = 0x0000_0001;
    pub const HEVC: u32 = 0x0000_0100;
    pub const HEVC_MAIN10: u32 = 0x0000_0200;
    pub const AV1_MAIN8: u32 = 0x0001_0000;
    pub const AV1_MAIN10: u32 = 0x0002_0000;
    pub const H264_HIGH8_444: u32 = 0x0004_0000;
    pub const HEVC_REXT8_444: u32 = 0x0008_0000;
    pub const HEVC_REXT10_444: u32 = 0x0010_0000;
    pub const AV1_HIGH8_444: u32 = 0x0020_0000;
    pub const AV1_HIGH10_444: u32 = 0x0040_0000;

    pub fn contains(self, bit: u32) -> bool {
        (self.0 & bit) == bit
    }
}

/// Client `VIDEO_FORMAT_*` bit (`Limelight.h`) — NEVER interchangeable with `ScmFlags`!
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct VideoFormat(u32);

impl VideoFormat {
    pub const H264_420_8: Self = Self(0x0000_0001);
    pub const H264_444_8: Self = Self(0x0000_0004);
    pub const HEVC_MAIN: Self = Self(0x0000_0100);
    pub const HEVC_MAIN10: Self = Self(0x0000_0200);
    pub const HEVC_REXT8_444: Self = Self(0x0000_0400);
    pub const HEVC_REXT10_444: Self = Self(0x0000_0800);
    pub const AV1_MAIN8: Self = Self(0x0000_1000);
    pub const AV1_MAIN10: Self = Self(0x0000_2000);
    pub const AV1_HIGH8_444: Self = Self(0x0000_4000);
    pub const AV1_HIGH10_444: Self = Self(0x0000_8000);

    pub const ALL: [Self; 10] = [
        Self::H264_420_8,
        Self::H264_444_8,
        Self::HEVC_MAIN,
        Self::HEVC_MAIN10,
        Self::HEVC_REXT8_444,
        Self::HEVC_REXT10_444,
        Self::AV1_MAIN8,
        Self::AV1_MAIN10,
        Self::AV1_HIGH8_444,
        Self::AV1_HIGH10_444,
    ];

    pub const fn bits(self) -> u32 {
        self.0
    }

    pub const fn scm_bit(self) -> u32 {
        match self.0 {
            0x0001 => ScmFlags::H264,
            0x0004 => ScmFlags::H264_HIGH8_444,
            0x0100 => ScmFlags::HEVC,
            0x0200 => ScmFlags::HEVC_MAIN10,
            0x0400 => ScmFlags::HEVC_REXT8_444,
            0x0800 => ScmFlags::HEVC_REXT10_444,
            0x1000 => ScmFlags::AV1_MAIN8,
            0x2000 => ScmFlags::AV1_MAIN10,
            0x4000 => ScmFlags::AV1_HIGH8_444,
            0x8000 => ScmFlags::AV1_HIGH10_444,
            _ => 0,
        }
    }

    pub const fn from_scm_single(scm_bit: u32) -> Option<Self> {
        match scm_bit {
            ScmFlags::H264 => Some(Self::H264_420_8),
            ScmFlags::H264_HIGH8_444 => Some(Self::H264_444_8),
            ScmFlags::HEVC => Some(Self::HEVC_MAIN),
            ScmFlags::HEVC_MAIN10 => Some(Self::HEVC_MAIN10),
            ScmFlags::HEVC_REXT8_444 => Some(Self::HEVC_REXT8_444),
            ScmFlags::HEVC_REXT10_444 => Some(Self::HEVC_REXT10_444),
            ScmFlags::AV1_MAIN8 => Some(Self::AV1_MAIN8),
            ScmFlags::AV1_MAIN10 => Some(Self::AV1_MAIN10),
            ScmFlags::AV1_HIGH8_444 => Some(Self::AV1_HIGH8_444),
            ScmFlags::AV1_HIGH10_444 => Some(Self::AV1_HIGH10_444),
            _ => None,
        }
    }

    pub const fn codec(self) -> VideoCodec {
        match self.0 {
            0x0001 | 0x0004 => VideoCodec::H264,
            0x0100 | 0x0200 | 0x0400 | 0x0800 => VideoCodec::Hevc,
            _ => VideoCodec::Av1,
        }
    }

    pub const fn is_10bit(self) -> bool {
        matches!(self.0, 0x0200 | 0x0800 | 0x2000 | 0x8000)
    }

    pub const fn bit_depth(self) -> u8 {
        if self.is_10bit() {
            10
        } else {
            8
        }
    }

    pub const fn is_444(self) -> bool {
        matches!(self.0, 0x0004 | 0x0400 | 0x0800 | 0x4000 | 0x8000)
    }

    /// H.264 has NO HDR10 profile per Table 2.3.
    pub const fn supports_hdr10(self) -> bool {
        self.is_10bit()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VideoCodec {
    H264,
    Hevc,
    Av1,
}

/// Transfer function strictly decoupled from sample bit depth (P-H13).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferFunction {
    Sdr,
    PqHdr10,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColorSpace {
    Rec601,
    Rec709,
    Rec2020,
}

impl ColorSpace {
    pub const fn as_limelight(self) -> u32 {
        match self {
            Self::Rec601 => 0,
            Self::Rec709 => 1,
            Self::Rec2020 => 2,
        }
    }

    pub const fn kr_kb(self) -> (f64, f64) {
        match self {
            Self::Rec601 => (0.299, 0.114),
            Self::Rec709 => (0.2126, 0.0722),
            Self::Rec2020 => (0.2627, 0.0593),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColorRange {
    Limited,
    Full,
}

impl ColorRange {
    pub const fn as_limelight(self) -> u32 {
        match self {
            Self::Limited => 0,
            Self::Full => 1,
        }
    }
}

/// GPU/CPU render path telemetry (`Z0` / `Z1` / `S`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RenderPath {
    /// Z0: Direct decoder output to the presentation target.
    DirectSample,
    /// Z1: GPU copy with no CPU readback.
    GpuCopy,
    /// S: Software decode + plane upload.
    SoftwareUpload,
}

impl RenderPath {
    /// ONLY Z0 (`DirectSample`) may be reported as zero-copy!
    pub const fn is_zero_copy(self) -> bool {
        matches!(self, Self::DirectSample)
    }
}

/// HLSL pixel shader layout index (`ps0..ps7`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum PixelLayout {
    Nv12 = 0,
    P010 = 1,
    Ayuv = 2,
    Y410 = 3,
    Yuv444p = 4,
    Yuv444p10le = 5,
    Yuv420p = 6,
    Yuv420p10le = 7,
}

impl PixelLayout {
    pub const fn is_10bit(self) -> bool {
        matches!(
            self,
            Self::P010 | Self::Y410 | Self::Yuv444p10le | Self::Yuv420p10le
        )
    }

    pub const fn is_444(self) -> bool {
        matches!(
            self,
            Self::Ayuv | Self::Y410 | Self::Yuv444p | Self::Yuv444p10le
        )
    }
}

/// Supported resolution/fps frame budgets from Track P 2.3.
pub const SUPPORTED_RESOLUTIONS: [(u32, u32); 3] = [(1920, 1080), (2560, 1440), (3840, 2160)];
pub const SUPPORTED_FPS: [u32; 6] = [30, 60, 90, 120, 144, 165];

pub fn frame_budget_ms(fps: u32) -> f64 {
    1000.0 / f64::from(fps.max(1))
}

/// Evidence for the current target, driver, dimensions and frame rate.
/// Only list combinations verified together for this operating point.
#[derive(Debug, Default, Clone)]
pub struct CapabilityProfile {
    pub host_scm: ScmFlags,
    pub host_verified_formats: Vec<VideoFormat>,
    pub gpu_hw_decode_formats: Vec<VideoFormat>,
    pub gpu_direct_sample_supported: bool,
    /// Requires separate output validation even when decoding succeeded.
    pub gpu_copy_supported: bool,
    /// Leave empty on hardware-only clients. Include only explicitly enabled profiles.
    pub software_decode_formats: Vec<VideoFormat>,
    pub host_hdr_display_active: Option<bool>,
    /// Verified decoder HDR10 combinations for this target.
    pub decoder_hdr10_formats: Vec<VideoFormat>,
    pub surface_hdr10_supported: bool,
    pub output_hdr10_supported: bool,
    pub color_signaling_matches: bool,
    pub metadata_valid: bool,
    pub max_width: u32,
    pub max_height: u32,
    pub max_fps: u32,
}

impl CapabilityProfile {
    pub fn supports_sw(&self, fmt: VideoFormat) -> bool {
        self.software_decode_formats.contains(&fmt)
    }

    pub fn supports_hdr10(&self, fmt: VideoFormat) -> bool {
        fmt.supports_hdr10()
            && self.host_hdr_display_active == Some(true)
            && self.decoder_hdr10_formats.contains(&fmt)
            && self.surface_hdr10_supported
            && self.output_hdr10_supported
            && self.color_signaling_matches
            && self.metadata_valid
    }

    pub fn supports_hw(&self, fmt: VideoFormat) -> bool {
        self.gpu_hw_decode_formats.contains(&fmt)
    }

    pub fn host_supports(&self, fmt: VideoFormat) -> bool {
        self.host_scm.contains(fmt.scm_bit()) && self.host_verified_formats.contains(&fmt)
    }
}

/// User request for video negotiation.
#[derive(Debug, Clone)]
pub struct VideoRequest {
    pub preferred_codec: Option<VideoCodec>,
    pub width: u32,
    pub height: u32,
    pub fps: u32,
    pub want_10bit: bool,
    pub want_hdr10: bool,
    pub want_444: bool,
    /// Additional WAN opt-in. Unknown routes use the WAN rule.
    pub wan_yuv444: bool,
    pub route: Option<StreamRouteKind>,
    pub strict_444: bool,
    pub strict_hdr: bool,
    pub strict_hw: bool,
    pub strict_zero_copy: bool,
    /// Consent to fall back from 4:4:4 -> 4:2:0, HDR -> SDR, or lower FPS in Auto mode.
    pub allow_fallback: bool,
}

impl Default for VideoRequest {
    fn default() -> Self {
        Self {
            preferred_codec: None,
            width: 1920,
            height: 1080,
            fps: 60,
            want_10bit: false,
            want_hdr10: false,
            want_444: false,
            wan_yuv444: false,
            route: None,
            strict_444: false,
            strict_hdr: false,
            strict_hw: false,
            strict_zero_copy: false,
            allow_fallback: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DegradationStep {
    DirectSampleToGpuCopy,
    HardwareToSoftwareDecode,
    Hdr10ToSdr,
    Yuv444ToYuv420,
    TenBitToEightBit,
    FpsCapped { from: u32, to: u32 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NegotiationError {
    NoCommonVideoFormat,
    Strict444Unavailable,
    StrictHdr10Unavailable,
    Sdr10BitUnavailableOnHdrHost,
    StrictHardwareDecodeUnavailable,
    StrictZeroCopyUnavailable,
    UnsupportedResolution { width: u32, height: u32 },
    H264Hdr10Unsupported,
}

impl fmt::Display for NegotiationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for NegotiationError {}

/// Single uniquely chosen `VIDEO_FORMAT` and exact decode/render configuration (P-H13).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NegotiatedVideoMode {
    pub video_format: VideoFormat,
    pub width: u32,
    pub height: u32,
    pub fps: u32,
    pub bit_depth: u8,
    pub transfer_function: TransferFunction,
    pub hdr10: bool,
    /// Explicit RTSP SDP `x-nv-video[0].dynamicRangeMode` (`0` = 8-bit SDR, `1` = 10-bit / HDR10).
    pub dynamic_range_mode: u8,
    pub hardware_decode: bool,
    pub render_path: RenderPath,
    pub pixel_layout: PixelLayout,
    pub degradations: Vec<DegradationStep>,
}

fn pixel_layout_for(fmt: VideoFormat, hardware: bool) -> PixelLayout {
    if hardware {
        match fmt {
            VideoFormat::H264_420_8 | VideoFormat::HEVC_MAIN | VideoFormat::AV1_MAIN8 => {
                PixelLayout::Nv12
            }
            VideoFormat::HEVC_MAIN10 | VideoFormat::AV1_MAIN10 => PixelLayout::P010,
            VideoFormat::AV1_HIGH8_444 => PixelLayout::Ayuv,
            VideoFormat::AV1_HIGH10_444 => PixelLayout::Y410,
            VideoFormat::H264_444_8 | VideoFormat::HEVC_REXT8_444 => PixelLayout::Yuv444p,
            VideoFormat::HEVC_REXT10_444 => PixelLayout::Yuv444p10le,
            _ => PixelLayout::Nv12,
        }
    } else {
        match fmt {
            VideoFormat::H264_420_8 | VideoFormat::HEVC_MAIN | VideoFormat::AV1_MAIN8 => {
                PixelLayout::Yuv420p
            }
            VideoFormat::HEVC_MAIN10 | VideoFormat::AV1_MAIN10 => PixelLayout::Yuv420p10le,
            VideoFormat::H264_444_8 | VideoFormat::HEVC_REXT8_444 | VideoFormat::AV1_HIGH8_444 => {
                PixelLayout::Yuv444p
            }
            VideoFormat::HEVC_REXT10_444 | VideoFormat::AV1_HIGH10_444 => PixelLayout::Yuv444p10le,
            _ => PixelLayout::Yuv420p,
        }
    }
}

fn codec_order(preferred: Option<VideoCodec>) -> [VideoCodec; 3] {
    match preferred {
        Some(VideoCodec::Av1) => [VideoCodec::Av1, VideoCodec::Hevc, VideoCodec::H264],
        Some(VideoCodec::Hevc) => [VideoCodec::Hevc, VideoCodec::Av1, VideoCodec::H264],
        Some(VideoCodec::H264) => [VideoCodec::H264, VideoCodec::Hevc, VideoCodec::Av1],
        None => [VideoCodec::Av1, VideoCodec::Hevc, VideoCodec::H264],
    }
}

fn format_for(codec: VideoCodec, yuv444: bool, bit10: bool) -> Option<VideoFormat> {
    match (codec, yuv444, bit10) {
        (VideoCodec::H264, false, false) => Some(VideoFormat::H264_420_8),
        (VideoCodec::H264, true, false) => Some(VideoFormat::H264_444_8),
        (VideoCodec::H264, _, true) => None,
        (VideoCodec::Hevc, false, false) => Some(VideoFormat::HEVC_MAIN),
        (VideoCodec::Hevc, false, true) => Some(VideoFormat::HEVC_MAIN10),
        (VideoCodec::Hevc, true, false) => Some(VideoFormat::HEVC_REXT8_444),
        (VideoCodec::Hevc, true, true) => Some(VideoFormat::HEVC_REXT10_444),
        (VideoCodec::Av1, false, false) => Some(VideoFormat::AV1_MAIN8),
        (VideoCodec::Av1, false, true) => Some(VideoFormat::AV1_MAIN10),
        (VideoCodec::Av1, true, false) => Some(VideoFormat::AV1_HIGH8_444),
        (VideoCodec::Av1, true, true) => Some(VideoFormat::AV1_HIGH10_444),
    }
}

/// Computes the unique legal `NegotiatedVideoMode` from `VideoRequest ∩ CapabilityProfile` (P-H13, P-M13).
pub fn negotiate_video_mode(
    req: &VideoRequest,
    caps: &CapabilityProfile,
) -> Result<NegotiatedVideoMode, NegotiationError> {
    if req.width == 0
        || req.height == 0
        || req.width > caps.max_width
        || req.height > caps.max_height
    {
        return Err(NegotiationError::UnsupportedResolution {
            width: req.width,
            height: req.height,
        });
    }
    if req.strict_hdr && req.preferred_codec == Some(VideoCodec::H264) {
        return Err(NegotiationError::H264Hdr10Unsupported);
    }

    if req.fps == 0 || caps.max_fps == 0 {
        return Err(NegotiationError::NoCommonVideoFormat);
    }
    let mut degradations = Vec::new();
    let want_444 =
        req.want_444 && (req.route == Some(StreamRouteKind::DirectLan) || req.wan_yuv444);
    if req.want_444 && !want_444 {
        if req.strict_444 || !req.allow_fallback {
            return Err(NegotiationError::Strict444Unavailable);
        }
        degradations.push(DegradationStep::Yuv444ToYuv420);
    }
    let max_fps = if req.route == Some(StreamRouteKind::RelayedEmergency) {
        caps.max_fps.min(60)
    } else {
        caps.max_fps
    };
    let mut target_fps = req.fps;
    if target_fps > max_fps {
        if !req.allow_fallback {
            return Err(NegotiationError::NoCommonVideoFormat);
        }
        degradations.push(DegradationStep::FpsCapped {
            from: target_fps,
            to: max_fps,
        });
        target_fps = max_fps;
    }

    let want_hdr = req.want_hdr10;
    let effective_hdr = if want_hdr {
        if VideoFormat::ALL
            .into_iter()
            .any(|fmt| caps.supports_hdr10(fmt) && caps.host_supports(fmt) && caps.supports_hw(fmt))
        {
            true
        } else if req.strict_hdr || !req.allow_fallback {
            return Err(NegotiationError::StrictHdr10Unavailable);
        } else {
            degradations.push(DegradationStep::Hdr10ToSdr);
            // HDR implies 10-bit. Record both changes when the user has
            // not independently requested 10-bit SDR.
            if !req.want_10bit {
                degradations.push(DegradationStep::TenBitToEightBit);
            }
            false
        }
    } else {
        false
    };

    // P-H13: On an HDR host display, the host forces PQ whenever `dynamicRangeMode=1`,
    // so SDR 10-bit cannot be delivered without PQ! Degrade cleanly to 8-bit SDR or fail explicitly.
    let mut want_10 = req.want_10bit || effective_hdr;
    if want_10 && !effective_hdr && caps.host_hdr_display_active != Some(false) {
        if !req.allow_fallback {
            return Err(NegotiationError::Sdr10BitUnavailableOnHdrHost);
        }
        degradations.push(DegradationStep::TenBitToEightBit);
        want_10 = false;
    }

    let codecs = codec_order(req.preferred_codec);

    // P-M13: Independently enumerate legal (try_444, try_10, try_hdr) candidates while strictly
    // preserving `strict_444` and `strict_hdr` constraints!
    let mut attempts: Vec<(bool, bool, bool, Vec<DegradationStep>)> = Vec::new();
    let mut push_unique = |t444: bool, t10: bool, thdr: bool, degs: Vec<DegradationStep>| {
        if !attempts
            .iter()
            .any(|(a, b, c, _)| *a == t444 && *b == t10 && *c == thdr)
        {
            attempts.push((t444, t10, thdr, degs));
        }
    };

    push_unique(want_444, want_10, effective_hdr, vec![]);

    if req.allow_fallback {
        // 1. Keep 4:4:4 (including strict_444!), downgrade HDR/10-bit -> SDR 8-bit when HDR not strict!
        if want_10 && !req.strict_hdr {
            let mut d = Vec::new();
            if effective_hdr {
                d.push(DegradationStep::Hdr10ToSdr);
            }
            d.push(DegradationStep::TenBitToEightBit);
            push_unique(want_444, false, false, d);
        }
        // 2. If 4:4:4 is NOT strict, try 4:2:0 keeping 10-bit / HDR.
        if want_444 && !req.strict_444 {
            push_unique(
                false,
                want_10,
                effective_hdr,
                vec![DegradationStep::Yuv444ToYuv420],
            );
        }
        // 3. If neither 4:4:4 nor HDR is strict, try 4:2:0 SDR 8-bit.
        if want_444 && !req.strict_444 && want_10 && !req.strict_hdr {
            let mut d = vec![DegradationStep::Yuv444ToYuv420];
            if effective_hdr {
                d.push(DegradationStep::Hdr10ToSdr);
            }
            d.push(DegradationStep::TenBitToEightBit);
            push_unique(false, false, false, d);
        }
    }

    for (try_444, try_10, try_hdr, step_degs) in attempts {
        for tier in 0..3 {
            if tier == 1 && req.strict_zero_copy {
                continue;
            }
            if tier == 2 && (req.strict_hw || req.strict_zero_copy) {
                continue;
            }
            for codec in codecs {
                let Some(vf) = format_for(codec, try_444, try_10) else {
                    continue;
                };
                if !caps.host_supports(vf) || (try_hdr && (tier == 2 || !caps.supports_hdr10(vf))) {
                    continue;
                }
                let ok = match tier {
                    0 => caps.supports_hw(vf) && caps.gpu_direct_sample_supported,
                    1 => caps.supports_hw(vf) && caps.gpu_copy_supported,
                    2 => caps.supports_sw(vf),
                    _ => false,
                };
                if !ok {
                    continue;
                }
                let mut all_degs = degradations.clone();
                all_degs.extend(step_degs);
                let (hardware_decode, render_path) = match tier {
                    0 => (true, RenderPath::DirectSample),
                    1 => {
                        all_degs.push(DegradationStep::DirectSampleToGpuCopy);
                        (true, RenderPath::GpuCopy)
                    }
                    _ => {
                        all_degs.push(DegradationStep::HardwareToSoftwareDecode);
                        (false, RenderPath::SoftwareUpload)
                    }
                };
                let hdr10 = try_hdr && vf.supports_hdr10();
                let transfer_function = if hdr10 {
                    TransferFunction::PqHdr10
                } else {
                    TransferFunction::Sdr
                };
                // P-H13: SDP dynamicRangeMode=1 for 10-bit HDR10 OR verified SDR-host 10-bit;
                // 0 for all 8-bit SDR streams!
                let dynamic_range_mode = u8::from(
                    hdr10 || (vf.is_10bit() && caps.host_hdr_display_active == Some(false)),
                );
                return Ok(NegotiatedVideoMode {
                    video_format: vf,
                    width: req.width,
                    height: req.height,
                    fps: target_fps,
                    bit_depth: vf.bit_depth(),
                    transfer_function,
                    hdr10,
                    dynamic_range_mode,
                    hardware_decode,
                    render_path,
                    pixel_layout: pixel_layout_for(vf, hardware_decode),
                    degradations: all_degs,
                });
            }
        }
    }

    if req.strict_444 {
        Err(NegotiationError::Strict444Unavailable)
    } else if req.strict_hdr {
        Err(NegotiationError::StrictHdr10Unavailable)
    } else if req.strict_zero_copy {
        Err(NegotiationError::StrictZeroCopyUnavailable)
    } else if req.strict_hw {
        Err(NegotiationError::StrictHardwareDecodeUnavailable)
    } else {
        Err(NegotiationError::NoCommonVideoFormat)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn full_caps() -> CapabilityProfile {
        CapabilityProfile {
            host_scm: ScmFlags(
                ScmFlags::H264
                    | ScmFlags::H264_HIGH8_444
                    | ScmFlags::HEVC
                    | ScmFlags::HEVC_MAIN10
                    | ScmFlags::HEVC_REXT8_444
                    | ScmFlags::HEVC_REXT10_444
                    | ScmFlags::AV1_MAIN8
                    | ScmFlags::AV1_MAIN10
                    | ScmFlags::AV1_HIGH8_444
                    | ScmFlags::AV1_HIGH10_444,
            ),
            host_verified_formats: VideoFormat::ALL.to_vec(),
            gpu_hw_decode_formats: vec![
                VideoFormat::H264_420_8,
                VideoFormat::HEVC_MAIN,
                VideoFormat::HEVC_MAIN10,
                VideoFormat::AV1_MAIN8,
                VideoFormat::AV1_MAIN10,
            ],
            gpu_direct_sample_supported: true,
            gpu_copy_supported: true,
            software_decode_formats: VideoFormat::ALL.to_vec(),
            host_hdr_display_active: Some(false),
            decoder_hdr10_formats: vec![VideoFormat::AV1_MAIN10, VideoFormat::HEVC_MAIN10],
            surface_hdr10_supported: true,
            output_hdr10_supported: true,
            color_signaling_matches: true,
            metadata_valid: true,
            max_width: 3840,
            max_height: 2160,
            max_fps: 165,
        }
    }

    #[test]
    fn u_p01_scm_matrix_strict_and_auto_negotiation_plus_p_h13_p_m13() {
        let table = [
            (0x0001u32, 0x0001u32),
            (0x40000, 0x0004),
            (0x0100, 0x0100),
            (0x0200, 0x0200),
            (0x80000, 0x0400),
            (0x100000, 0x0800),
            (0x10000, 0x1000),
            (0x20000, 0x2000),
            (0x200000, 0x4000),
            (0x400000, 0x8000),
        ];
        for (scm, vf) in table {
            let mapped = VideoFormat::from_scm_single(scm).expect("table entry");
            assert_eq!(mapped.bits(), vf);
            assert_eq!(mapped.scm_bit(), scm);
            if scm >= 0x10000 {
                assert_ne!(scm & vf, vf);
            }
        }

        // Single-bit host SCM negotiation for every format in Table 2.3 (SDR host display).
        for (scm, vf) in table {
            let fmt = VideoFormat::from_scm_single(scm).unwrap();
            let mut caps = full_caps();
            caps.host_scm = ScmFlags(scm);
            caps.host_verified_formats = vec![fmt];
            let req = VideoRequest {
                route: Some(StreamRouteKind::DirectLan),
                preferred_codec: Some(fmt.codec()),
                want_444: fmt.is_444(),
                want_10bit: fmt.is_10bit(),
                want_hdr10: false,
                ..Default::default()
            };
            let res = negotiate_video_mode(&req, &caps).expect("single SCM should match");
            assert_eq!(res.video_format.bits(), vf);
            assert_eq!(res.bit_depth, fmt.bit_depth());
            assert_eq!(res.transfer_function, TransferFunction::Sdr);
            assert!(!res.hdr10, "SDR 10-bit must NEVER enable PQ/HDR10");
            if matches!(
                fmt,
                VideoFormat::H264_444_8
                    | VideoFormat::HEVC_REXT8_444
                    | VideoFormat::HEVC_REXT10_444
            ) {
                assert!(!res.hardware_decode);
                assert_eq!(res.render_path, RenderPath::SoftwareUpload);
            }
        }

        // P-H13: SDR 10-bit requested against an HDR host display -> MUST NOT silently emit PQ!
        let mut hdr_host = full_caps();
        hdr_host.host_hdr_display_active = Some(true);
        let strict_sdr10 = VideoRequest {
            want_10bit: true,
            want_hdr10: false,
            allow_fallback: false,
            ..Default::default()
        };
        assert_eq!(
            negotiate_video_mode(&strict_sdr10, &hdr_host),
            Err(NegotiationError::Sdr10BitUnavailableOnHdrHost)
        );
        let auto_sdr10 = VideoRequest {
            want_10bit: true,
            want_hdr10: false,
            allow_fallback: true,
            ..Default::default()
        };
        let deg_res = negotiate_video_mode(&auto_sdr10, &hdr_host).unwrap();
        assert_eq!(deg_res.bit_depth, 8);
        assert_eq!(deg_res.dynamic_range_mode, 0);
        assert!(!deg_res.hdr10);
        assert!(deg_res
            .degradations
            .contains(&DegradationStep::TenBitToEightBit));

        // P-M13: Strict 4:4:4 + fallback-allowed HDR on H.264 4:4:4 8-bit host MUST succeed with
        // H264_444_8 + [Hdr10ToSdr, TenBitToEightBit] instead of Strict444Unavailable!
        let mut h264_444_only = full_caps();
        h264_444_only.host_scm = ScmFlags(ScmFlags::H264 | ScmFlags::H264_HIGH8_444);
        h264_444_only.host_verified_formats =
            vec![VideoFormat::H264_420_8, VideoFormat::H264_444_8];
        let req_m13 = VideoRequest {
            route: Some(StreamRouteKind::DirectLan),
            want_444: true,
            strict_444: true,
            want_hdr10: true,
            strict_hdr: false,
            allow_fallback: true,
            ..Default::default()
        };
        let res_m13 = negotiate_video_mode(&req_m13, &h264_444_only)
            .expect("P-M13: strict 4:4:4 with downgradable HDR must select H264_444_8");
        assert_eq!(res_m13.video_format, VideoFormat::H264_444_8);
        assert!(!res_m13.hdr10);
        assert_eq!(res_m13.dynamic_range_mode, 0);
        assert!(res_m13.degradations.contains(&DegradationStep::Hdr10ToSdr));
        assert!(res_m13
            .degradations
            .contains(&DegradationStep::TenBitToEightBit));

        // Host false advertisement rejected.
        let mut false_host = full_caps();
        false_host.host_scm = ScmFlags(ScmFlags::AV1_MAIN8);
        false_host.host_verified_formats = vec![];
        assert_eq!(
            negotiate_video_mode(&VideoRequest::default(), &false_host),
            Err(NegotiationError::NoCommonVideoFormat)
        );

        // HDR10 missing output support.
        let mut sdr_out = full_caps();
        sdr_out.output_hdr10_supported = false;
        assert_eq!(
            negotiate_video_mode(
                &VideoRequest {
                    want_hdr10: true,
                    strict_hdr: true,
                    ..Default::default()
                },
                &sdr_out
            ),
            Err(NegotiationError::StrictHdr10Unavailable)
        );
        let auto_res = negotiate_video_mode(
            &VideoRequest {
                want_hdr10: true,
                strict_hdr: false,
                allow_fallback: true,
                ..Default::default()
            },
            &sdr_out,
        )
        .unwrap();
        assert!(!auto_res.hdr10);
        assert!(auto_res.degradations.contains(&DegradationStep::Hdr10ToSdr));

        // Strict HW 4:4:4 fails cleanly.
        assert_eq!(
            negotiate_video_mode(
                &VideoRequest {
                    want_444: true,
                    strict_444: true,
                    strict_hw: true,
                    route: Some(StreamRouteKind::DirectLan),
                    ..Default::default()
                },
                &full_caps()
            ),
            Err(NegotiationError::Strict444Unavailable)
        );

        assert!((frame_budget_ms(60) - 16.6667).abs() < 0.001);
        assert!((frame_budget_ms(144) - 6.9444).abs() < 0.001);
        assert!((frame_budget_ms(165) - 6.0606).abs() < 0.001);
    }

    #[test]
    fn hardware_decode_alone_does_not_prove_an_output_path() {
        let mut caps = full_caps();
        caps.gpu_copy_supported = false;
        caps.gpu_direct_sample_supported = false;
        caps.software_decode_formats.clear();
        let req = VideoRequest::default();
        assert_eq!(
            negotiate_video_mode(&req, &caps),
            Err(NegotiationError::NoCommonVideoFormat)
        );
        caps.gpu_copy_supported = true;
        assert_eq!(
            negotiate_video_mode(&req, &caps).unwrap().render_path,
            RenderPath::GpuCopy
        );
    }

    #[test]
    fn six_independent_hdr_proofs_and_no_guessed_capabilities() {
        let req = VideoRequest {
            want_hdr10: true,
            strict_hdr: true,
            ..Default::default()
        };
        assert!(negotiate_video_mode(&req, &CapabilityProfile::default()).is_err());
        let mut caps = full_caps();
        caps.host_hdr_display_active = Some(true);
        let mode = negotiate_video_mode(&req, &caps).unwrap();
        assert_eq!(
            (
                mode.transfer_function,
                mode.bit_depth,
                mode.dynamic_range_mode
            ),
            (TransferFunction::PqHdr10, 10, 1)
        );
        for missing in 0..6 {
            let mut c = caps.clone();
            match missing {
                0 => c.host_hdr_display_active = None,
                1 => c.decoder_hdr10_formats.clear(),
                2 => c.surface_hdr10_supported = false,
                3 => c.output_hdr10_supported = false,
                4 => c.color_signaling_matches = false,
                _ => c.metadata_valid = false,
            }
            assert_eq!(
                negotiate_video_mode(&req, &c),
                Err(NegotiationError::StrictHdr10Unavailable)
            );
        }
        caps.host_hdr_display_active = None;
        let req = VideoRequest {
            want_10bit: true,
            ..Default::default()
        };
        assert_eq!(negotiate_video_mode(&req, &caps).unwrap().bit_depth, 8);
    }

    #[test]
    fn wan_chroma_opt_in_and_relay_fps_ceiling() {
        let mut req = VideoRequest {
            route: Some(StreamRouteKind::RelayedEmergency),
            want_444: true,
            fps: 165,
            ..Default::default()
        };
        let mut caps = full_caps();
        caps.gpu_hw_decode_formats.push(VideoFormat::AV1_HIGH8_444);
        let mode = negotiate_video_mode(&req, &caps).unwrap();
        assert_eq!(mode.fps, 60);
        assert!(!mode.video_format.is_444());
        req.wan_yuv444 = true;
        req.fps = 30;
        let mode = negotiate_video_mode(&req, &caps).unwrap();
        assert_eq!(mode.fps, 30);
        assert!(mode.video_format.is_444());
    }
}
