//! Video capability intersection matrix (`U-P01`) and double-precision CPU color reference (`U-P02`).
//!
//! - `ScmFlags` and `VideoFormat` are distinct strongly-typed wrappers so Rust prevents
//!   ever bitwise-ANDing `ServerCodecModeSupport` directly against `VIDEO_FORMAT_*`!
//! - Bit-depth (`8`/`10`) and transfer function (`TransferFunction::Sdr` vs `PqHdr10`) are tracked
//!   independently from `dynamic_range_mode` (P-H13).
//! - Strict 4:4:4 negotiation independently explores downgraded SDR/8-bit candidates (P-M13).

use std::fmt;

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
        if self.is_10bit() { 10 } else { 8 }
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
    /// Z0: Direct SRV sampling (or VideoProcessorBlt) on D3D11VA decoder array slice.
    DirectSample,
    /// Z1: Single-slice `CopySubresourceRegion` on GPU (zero CPU readback).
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

/// Verified host, FFmpeg, GPU, and display output capabilities.
#[derive(Debug, Clone)]
pub struct CapabilityProfile {
    pub host_scm: ScmFlags,
    /// Verified host encoder formats (protects against host falsely advertising unbacked SCM bits).
    pub host_verified_formats: Vec<VideoFormat>,
    /// Verified D3D11VA + FFmpeg hardware decode formats on the active GPU adapter.
    pub gpu_hw_decode_formats: Vec<VideoFormat>,
    /// Whether Z0 DirectSample SRV/VP on decoder array slice succeeded on this GPU.
    pub gpu_direct_sample_supported: bool,
    /// Verified FFmpeg software decoders (e.g. AV1 software requires actual `libdav1d`!).
    pub ffmpeg_sw_h264: bool,
    pub ffmpeg_sw_hevc: bool,
    pub ffmpeg_sw_libdav1d: bool,
    /// Display output supports HDR10 (`IDXGIOutput6` G2084/P2020 + `R10G10B10A2` PRESENT).
    pub output_hdr10_supported: bool,
    /// Whether the remote host display is currently in HDR mode (P-H13: when true, host treats
    /// `dynamicRangeMode=1` as PQ HDR10 and cannot deliver SDR 10-bit).
    pub host_hdr_display_active: bool,
    pub max_width: u32,
    pub max_height: u32,
    pub max_fps: u32,
}

impl CapabilityProfile {
    pub fn supports_sw(&self, fmt: VideoFormat) -> bool {
        match fmt.codec() {
            VideoCodec::H264 => self.ffmpeg_sw_h264,
            VideoCodec::Hevc => self.ffmpeg_sw_hevc,
            VideoCodec::Av1 => self.ffmpeg_sw_libdav1d,
        }
    }

    pub fn supports_hw(&self, fmt: VideoFormat) -> bool {
        if matches!(
            fmt,
            VideoFormat::H264_444_8 | VideoFormat::HEVC_REXT8_444 | VideoFormat::HEVC_REXT10_444
        ) {
            return false;
        }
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

    let mut degradations = Vec::new();
    let mut target_fps = req.fps;
    if target_fps > caps.max_fps {
        if !req.allow_fallback {
            return Err(NegotiationError::NoCommonVideoFormat);
        }
        degradations.push(DegradationStep::FpsCapped {
            from: target_fps,
            to: caps.max_fps,
        });
        target_fps = caps.max_fps;
    }

    let want_hdr = req.want_hdr10;
    let effective_hdr = if want_hdr {
        if caps.output_hdr10_supported {
            true
        } else if req.strict_hdr || !req.allow_fallback {
            return Err(NegotiationError::StrictHdr10Unavailable);
        } else {
            degradations.push(DegradationStep::Hdr10ToSdr);
            false
        }
    } else {
        false
    };

    // P-H13: On an HDR host display, Apollo/Sunshine forces PQ whenever `dynamicRangeMode=1`,
    // so SDR 10-bit cannot be delivered without PQ! Degrade cleanly to 8-bit SDR or fail explicitly.
    let mut want_10 = req.want_10bit || effective_hdr;
    if want_10 && !effective_hdr && caps.host_hdr_display_active {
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

    push_unique(req.want_444, want_10, effective_hdr, vec![]);

    if req.allow_fallback {
        // 1. Keep 4:4:4 (including strict_444!), downgrade HDR/10-bit -> SDR 8-bit when HDR not strict!
        if want_10 && !req.strict_hdr {
            let mut d = Vec::new();
            if effective_hdr {
                d.push(DegradationStep::Hdr10ToSdr);
            }
            d.push(DegradationStep::TenBitToEightBit);
            push_unique(req.want_444, false, false, d);
        }
        // 2. If 4:4:4 is NOT strict, try 4:2:0 keeping 10-bit / HDR.
        if req.want_444 && !req.strict_444 {
            push_unique(
                false,
                want_10,
                effective_hdr,
                vec![DegradationStep::Yuv444ToYuv420],
            );
        }
        // 3. If neither 4:4:4 nor HDR is strict, try 4:2:0 SDR 8-bit.
        if req.want_444 && !req.strict_444 && want_10 && !req.strict_hdr {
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
                if !caps.host_supports(vf) {
                    continue;
                }
                let ok = match tier {
                    0 => caps.supports_hw(vf) && caps.gpu_direct_sample_supported,
                    1 => caps.supports_hw(vf),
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
                let dynamic_range_mode =
                    u8::from(hdr10 || (vf.is_10bit() && !caps.host_hdr_display_active));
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

/// Independent double-precision CPU reference YUV->RGB converter matching Track P 2.4.7 (`U-P02`).
pub fn yuv_to_rgb_ref_f64(
    y_raw: u32,
    cb_raw: u32,
    cr_raw: u32,
    bit_depth: u32,
    space: ColorSpace,
    range: ColorRange,
) -> [f64; 3] {
    let scale = if bit_depth == 10 { 4.0 } else { 1.0 };
    let peak = if bit_depth == 10 { 1023.0 } else { 255.0 };
    let (kr, kb) = space.kr_kb();

    let y = match range {
        ColorRange::Full => f64::from(y_raw) / peak,
        ColorRange::Limited => (f64::from(y_raw) - 16.0 * scale) / (219.0 * scale),
    };
    let cb = match range {
        ColorRange::Full => (f64::from(cb_raw) - 128.0 * scale) / peak,
        ColorRange::Limited => (f64::from(cb_raw) - 128.0 * scale) / (224.0 * scale),
    };
    let cr = match range {
        ColorRange::Full => (f64::from(cr_raw) - 128.0 * scale) / peak,
        ColorRange::Limited => (f64::from(cr_raw) - 128.0 * scale) / (224.0 * scale),
    };

    let r = y + 2.0 * (1.0 - kr) * cr;
    let b = y + 2.0 * (1.0 - kb) * cb;
    let g = (y - kr * r - kb * b) / (1.0 - kr - kb);
    [r.clamp(0.0, 1.0), g.clamp(0.0, 1.0), b.clamp(0.0, 1.0)]
}

/// Independent double-precision CPU reference for SDR BT.2020 -> SDR BT.709 gamut conversion (P-M14).
pub fn yuv_bt2020_sdr_to_bt709_ref_f64(
    y_raw: u32,
    cb_raw: u32,
    cr_raw: u32,
    bit_depth: u32,
    range: ColorRange,
) -> [f64; 3] {
    let rgb2020 = yuv_to_rgb_ref_f64(y_raw, cb_raw, cr_raw, bit_depth, ColorSpace::Rec2020, range);
    let lin2020: [f64; 3] = rgb2020.map(|v| {
        let s = v.clamp(0.0, 1.0);
        if s < 0.0812428583 {
            s / 4.5
        } else {
            ((s + 0.0992968268) / 1.0992968268).powf(1.0 / 0.45)
        }
    });
    let r = (1.6604910 * lin2020[0] - 0.5876411 * lin2020[1] - 0.0728499 * lin2020[2]).max(0.0);
    let g = (-0.1245505 * lin2020[0] + 1.1328999 * lin2020[1] - 0.0083494 * lin2020[2]).max(0.0);
    let b = (-0.0181508 * lin2020[0] - 0.1005789 * lin2020[1] + 1.1187297 * lin2020[2]).max(0.0);
    [r, g, b].map(|c| {
        let s = c.clamp(0.0, 1.0);
        if s < 0.0031308 {
            s * 12.92
        } else {
            1.055 * s.powf(1.0 / 2.4) - 0.055
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ffi::{eval_hlsl_pattern, eval_hlsl_pixel};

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
            ffmpeg_sw_h264: true,
            ffmpeg_sw_hevc: true,
            ffmpeg_sw_libdav1d: true,
            output_hdr10_supported: true,
            host_hdr_display_active: false,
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
        hdr_host.host_hdr_display_active = true;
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
        assert!(
            deg_res
                .degradations
                .contains(&DegradationStep::TenBitToEightBit)
        );

        // P-M13: Strict 4:4:4 + fallback-allowed HDR on H.264 4:4:4 8-bit host MUST succeed with
        // H264_444_8 + [Hdr10ToSdr, TenBitToEightBit] instead of Strict444Unavailable!
        let mut h264_444_only = full_caps();
        h264_444_only.host_scm = ScmFlags(ScmFlags::H264 | ScmFlags::H264_HIGH8_444);
        h264_444_only.host_verified_formats =
            vec![VideoFormat::H264_420_8, VideoFormat::H264_444_8];
        let req_m13 = VideoRequest {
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
        assert!(
            res_m13
                .degradations
                .contains(&DegradationStep::TenBitToEightBit)
        );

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
    fn u_p02_gpu_hlsl_shaders_all_formats_444_420_odd_crop_and_sdr_bt2020_gamut() {
        let layouts = [
            PixelLayout::Nv12,
            PixelLayout::P010,
            PixelLayout::Ayuv,
            PixelLayout::Y410,
            PixelLayout::Yuv444p,
            PixelLayout::Yuv444p10le,
            PixelLayout::Yuv420p,
            PixelLayout::Yuv420p10le,
        ];
        let spaces = [ColorSpace::Rec601, ColorSpace::Rec709, ColorSpace::Rec2020];
        let ranges = [ColorRange::Limited, ColorRange::Full];
        let samples_8 = [
            (81u32, 90u32, 240u32),
            (41, 240, 110),
            (145, 54, 34),
            (235, 128, 128),
            (126, 128, 128),
        ];

        for layout in layouts {
            let depth = if layout.is_10bit() { 10 } else { 8 };
            let tol = if depth == 10 {
                4.0 / 1023.0
            } else {
                2.0 / 255.0
            };
            for space in spaces {
                for range in ranges {
                    for &(y8, u8v, v8) in &samples_8 {
                        let (y, u, v) = if depth == 10 {
                            (y8 * 4, u8v * 4, v8 * 4)
                        } else {
                            (y8, u8v, v8)
                        };
                        let gpu = eval_hlsl_pixel(
                            layout as u32,
                            space.as_limelight(),
                            range.as_limelight(),
                            y,
                            u,
                            v,
                        )
                        .expect("eval_hlsl_pixel");
                        let cpu = yuv_to_rgb_ref_f64(y, u, v, depth, space, range);
                        for ch in 0..3 {
                            let err = (f64::from(gpu[ch]) - cpu[ch]).abs();
                            assert!(
                                err <= tol,
                                "U-P02 error {err} > {tol} on {layout:?}/{space:?}/{range:?} ch={ch}"
                            );
                        }
                        assert!((gpu[3] - 1.0).abs() < 1e-4);
                    }
                }
            }
        }

        // P-M14: Verify SDR BT.2020 -> SDR BT.709 linear gamut conversion (`color_mode = 2`) on P010!
        let (y10, u10, v10) = (520u32, 420u32, 740u32);
        let y_ms = ((y10 & 0x3FF) as u16) << 6;
        let u_ms = ((u10 & 0x3FF) as u16) << 6;
        let v_ms = ((v10 & 0x3FF) as u16) << 6;
        let mut p0 = Vec::new();
        for _ in 0..4 {
            p0.extend_from_slice(&y_ms.to_le_bytes());
        }
        let mut p1 = Vec::new();
        p1.extend_from_slice(&u_ms.to_le_bytes());
        p1.extend_from_slice(&v_ms.to_le_bytes());
        let gpu_2020_to_709 = eval_hlsl_pattern(
            PixelLayout::P010 as u32,
            ColorSpace::Rec2020.as_limelight(),
            ColorRange::Limited.as_limelight(),
            2, // SDR BT.2020 -> BT.709 gamut convert
            2,
            2,
            0,
            0,
            1,
            1,
            &p0,
            4,
            Some((&p1, 4)),
            None,
        )
        .expect("SDR BT.2020->709 render");
        let ref_709 = yuv_bt2020_sdr_to_bt709_ref_f64(y10, u10, v10, 10, ColorRange::Limited);
        let raw_2020 =
            yuv_to_rgb_ref_f64(y10, u10, v10, 10, ColorSpace::Rec2020, ColorRange::Limited);
        // Must differ significantly from unconverted BT.2020 AND match reference BT.709 conversion!
        assert!(
            (f64::from(gpu_2020_to_709[0]) - raw_2020[0]).abs() > 0.05,
            "SDR BT.2020 must apply gamut conversion rather than passthrough"
        );
        for ch in 0..3 {
            let err = (f64::from(gpu_2020_to_709[ch]) - ref_709[ch]).abs();
            assert!(
                err <= 4.0 / 1023.0,
                "P-M14 SDR BT.2020->709 mismatch ch={ch}: gpu={} ref={}",
                gpu_2020_to_709[ch],
                ref_709[ch]
            );
        }

        // Verify odd crop on 4:4:4 (AYUV, YUV444P) AND 4:2:0 (NV12)!
        let tex_w = 8u32;
        let tex_h = 4u32;
        let mut ayuv = vec![0u8; (tex_w * tex_h * 4) as usize];
        let mut p_y = vec![0u8; (tex_w * tex_h) as usize];
        let mut p_u = vec![0u8; (tex_w * tex_h) as usize];
        let mut p_v = vec![0u8; (tex_w * tex_h) as usize];
        for row in 0..tex_h {
            for col in 0..tex_w {
                let (y, u, v) = if (col % 2) == 0 {
                    (81u8, 90u8, 240u8)
                } else {
                    (41u8, 240u8, 110u8)
                };
                let idx = (row * tex_w + col) as usize;
                p_y[idx] = y;
                p_u[idx] = u;
                p_v[idx] = v;
                ayuv[idx * 4] = v;
                ayuv[idx * 4 + 1] = u;
                ayuv[idx * 4 + 2] = y;
                ayuv[idx * 4 + 3] = 255;
            }
        }
        let out_ayuv = eval_hlsl_pattern(
            PixelLayout::Ayuv as u32,
            ColorSpace::Rec709.as_limelight(),
            ColorRange::Limited.as_limelight(),
            0,
            tex_w,
            tex_h,
            1,
            1,
            5,
            3,
            &ayuv,
            tex_w * 4,
            None,
            None,
        )
        .unwrap();
        let out_444 = eval_hlsl_pattern(
            PixelLayout::Yuv444p as u32,
            ColorSpace::Rec709.as_limelight(),
            ColorRange::Limited.as_limelight(),
            0,
            tex_w,
            tex_h,
            1,
            1,
            5,
            3,
            &p_y,
            tex_w,
            Some((&p_u, tex_w)),
            Some((&p_v, tex_w)),
        )
        .unwrap();
        for out in [&out_ayuv, &out_444] {
            assert!(out[2] > 0.85 && out[0] < 0.15);
            assert!(out[4] > 0.85 && out[6] < 0.15);
        }

        // Also verify 4:2:0 (NV12) odd crop (crop_x=1, crop_y=1) samples exact chroma block!
        let mut nv12_y = vec![41u8; (tex_w * tex_h) as usize];
        let mut nv12_uv = vec![0u8; ((tex_w / 2) * (tex_h / 2) * 2) as usize];
        for r in 0..tex_h {
            for c in 0..tex_w {
                nv12_y[(r * tex_w + c) as usize] = if c < 2 { 81 } else { 41 };
            }
        }
        for cr in 0..(tex_h / 2) {
            for cc in 0..(tex_w / 2) {
                let off = ((cr * (tex_w / 2) + cc) * 2) as usize;
                if cc == 0 {
                    nv12_uv[off] = 90;
                    nv12_uv[off + 1] = 240; // red block cols 0..2
                } else {
                    nv12_uv[off] = 240;
                    nv12_uv[off + 1] = 110; // blue block cols 2..8
                }
            }
        }
        let out_nv12 = eval_hlsl_pattern(
            PixelLayout::Nv12 as u32,
            ColorSpace::Rec709.as_limelight(),
            ColorRange::Limited.as_limelight(),
            0,
            tex_w,
            tex_h,
            1,
            1,
            4,
            2,
            &nv12_y,
            tex_w,
            Some((&nv12_uv, tex_w)),
            None,
        )
        .unwrap();
        // crop_x=1 -> col 0 is source x=1 (red), col 1 is source x=2 (blue)
        assert!(
            out_nv12[0] > 0.85 && out_nv12[2] < 0.15,
            "NV12 odd crop col 0 must be red"
        );
        assert!(
            out_nv12[6] > 0.85 && out_nv12[4] < 0.15,
            "NV12 odd crop col 1 must be blue"
        );
    }
}
