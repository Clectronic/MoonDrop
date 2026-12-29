//! HDR10 metadata validation, DXGI SwapChain color-space/tearing/exclusive policy (`U-P03`).

use crate::ffi::HdrMetaRaw;

/// DXGI swapchain & present constants mirrored as typed Rust values for pure policy logic.
pub const DXGI_FORMAT_B8G8R8A8_UNORM: u32 = 87;
pub const DXGI_FORMAT_R10G10B10A2_UNORM: u32 = 24;
pub const DXGI_COLOR_SPACE_RGB_FULL_G22_NONE_P709: u32 = 0;
pub const DXGI_COLOR_SPACE_RGB_FULL_G2084_NONE_P2020: u32 = 12;
pub const DXGI_SWAP_CHAIN_FLAG_ALLOW_TEARING: u32 = 0x0800;
pub const DXGI_SWAP_CHAIN_FLAG_FRAME_LATENCY_WAITABLE_OBJECT: u32 = 0x0040;
pub const DXGI_PRESENT_ALLOW_TEARING: u32 = 0x0000_0200;

/// Validated SMPTE ST.2086 / CTA-861.3 HDR10 mastering metadata.
/// Units match `DXGI_HDR_METADATA_HDR10` and `SS_HDR_METADATA`:
/// - primaries / white point: normalized to `50_000` (e.g. `0.708 -> 35400`)
/// - `max_mastering_luminance_nits`: integer nits
/// - `min_mastering_luminance_0001_nits`: `0.0001` nit units (e.g. `500 -> 0.05 nit`)
/// - `max_cll` / `max_fall`: nits (0 means unspecified)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValidatedHdr10Metadata {
    pub red_primary: [u16; 2],
    pub green_primary: [u16; 2],
    pub blue_primary: [u16; 2],
    pub white_point: [u16; 2],
    pub max_mastering_luminance_nits: u32,
    pub min_mastering_luminance_0001_nits: u32,
    pub max_cll: u16,
    pub max_fall: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HdrMetadataError {
    MissingMetadata,
    ChromaticityOutOfRange,
    DegeneratePrimaries,
    InvalidMasteringLuminance,
    InvalidLightLevels,
}

/// Validates raw host/stream HDR10 metadata without EVER fabricating missing fields.
pub fn validate_hdr10_metadata(
    raw: &HdrMetaRaw,
) -> Result<ValidatedHdr10Metadata, HdrMetadataError> {
    if raw.hdr_active == 0 {
        return Err(HdrMetadataError::MissingMetadata);
    }
    let coords = [
        raw.primary_x[0],
        raw.primary_y[0],
        raw.primary_x[1],
        raw.primary_y[1],
        raw.primary_x[2],
        raw.primary_y[2],
        raw.white_x,
        raw.white_y,
    ];
    if coords.iter().all(|&c| c == 0) && raw.max_display_nits == 0 {
        return Err(HdrMetadataError::MissingMetadata);
    }
    if coords.iter().any(|&c| c == 0 || c > 50_000) {
        return Err(HdrMetadataError::ChromaticityOutOfRange);
    }
    // Check non-zero signed area of the RGB primaries triangle (no collinear/duplicate primaries).
    let rx = i64::from(raw.primary_x[0]);
    let ry = i64::from(raw.primary_y[0]);
    let gx = i64::from(raw.primary_x[1]);
    let gy = i64::from(raw.primary_y[1]);
    let bx = i64::from(raw.primary_x[2]);
    let by = i64::from(raw.primary_y[2]);
    let area2 = (gx - rx) * (by - ry) - (gy - ry) * (bx - rx);
    if area2 == 0 {
        return Err(HdrMetadataError::DegeneratePrimaries);
    }

    let max_nits = u32::from(raw.max_display_nits);
    let min_0001 = u32::from(raw.min_display_0001_nits);
    if !(50..=10_000).contains(&max_nits) {
        return Err(HdrMetadataError::InvalidMasteringLuminance);
    }
    if min_0001 >= max_nits * 10_000 {
        return Err(HdrMetadataError::InvalidMasteringLuminance);
    }
    if raw.max_cll > 10_000 || raw.max_fall > 10_000 {
        return Err(HdrMetadataError::InvalidLightLevels);
    }
    if raw.max_cll > 0 && raw.max_fall > raw.max_cll {
        return Err(HdrMetadataError::InvalidLightLevels);
    }

    Ok(ValidatedHdr10Metadata {
        red_primary: [raw.primary_x[0], raw.primary_y[0]],
        green_primary: [raw.primary_x[1], raw.primary_y[1]],
        blue_primary: [raw.primary_x[2], raw.primary_y[2]],
        white_point: [raw.white_x, raw.white_y],
        max_mastering_luminance_nits: max_nits,
        min_mastering_luminance_0001_nits: min_0001,
        max_cll: raw.max_cll,
        max_fall: raw.max_fall,
    })
}

/// Active display presentation mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DisplayPresentMode {
    Windowed,
    Borderless,
    ExclusiveFullscreen,
}

/// SwapChain creation & present parameters computed from display capabilities.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SwapChainPlan {
    pub dxgi_format: u32,
    pub dxgi_color_space: u32,
    pub swap_chain_flags: u32,
    pub sync_interval: u32,
    pub present_flags: u32,
    pub hdr_active: bool,
    pub clear_hdr_metadata: bool,
}

/// Computes exact DXGI SwapChain & Present policy for SDR/HDR10 and Windowed/Borderless/Exclusive.
pub fn compute_swapchain_plan(
    mode: DisplayPresentMode,
    allow_tearing_supported: bool,
    vsync: bool,
    stream_hdr10: bool,
    output_hdr10_ready: bool,
    was_hdr_active: bool,
) -> SwapChainPlan {
    let hdr_active = stream_hdr10 && output_hdr10_ready;
    let clear_hdr_metadata = was_hdr_active && !hdr_active;
    let (dxgi_format, dxgi_color_space) = if hdr_active {
        (
            DXGI_FORMAT_R10G10B10A2_UNORM,
            DXGI_COLOR_SPACE_RGB_FULL_G2084_NONE_P2020,
        )
    } else {
        (
            DXGI_FORMAT_B8G8R8A8_UNORM,
            DXGI_COLOR_SPACE_RGB_FULL_G22_NONE_P709,
        )
    };

    // Exclusive fullscreen MUST NOT use ALLOW_TEARING or FRAME_LATENCY_WAITABLE_OBJECT!
    let (swap_chain_flags, sync_interval, present_flags) = match mode {
        DisplayPresentMode::ExclusiveFullscreen => {
            let sync = u32::from(vsync);
            (0, sync, 0)
        }
        DisplayPresentMode::Windowed | DisplayPresentMode::Borderless => {
            let mut flags = DXGI_SWAP_CHAIN_FLAG_FRAME_LATENCY_WAITABLE_OBJECT;
            if allow_tearing_supported {
                flags |= DXGI_SWAP_CHAIN_FLAG_ALLOW_TEARING;
            }
            if !vsync && allow_tearing_supported {
                (flags, 0, DXGI_PRESENT_ALLOW_TEARING)
            } else {
                (flags, 1, 0)
            }
        }
    };

    SwapChainPlan {
        dxgi_format,
        dxgi_color_space,
        swap_chain_flags,
        sync_interval,
        present_flags,
        hdr_active,
        clear_hdr_metadata,
    }
}

/// Tracks display/monitor state across monitor moves, `WM_DISPLAYCHANGE`, and HDR toggles.
#[derive(Debug, Clone)]
pub struct DisplayStateController {
    pub adapter_luid: u64,
    pub monitor_id: u64,
    pub mode: DisplayPresentMode,
    pub allow_tearing_supported: bool,
    pub output_hdr10_ready: bool,
    pub hdr_active: bool,
    pub active_metadata: Option<ValidatedHdr10Metadata>,
    pub outstanding_rtv_refs: u32,
    pub metadata_cleared_count: u32,
    pub swapchain_rebuilds: u32,
    pub device_rebuilds: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DisplayChangeAction {
    None,
    ResetToSdrAndClearMetadata(SwapChainPlan),
    ApplyHdr10(SwapChainPlan, Option<ValidatedHdr10Metadata>),
    RebuildSwapChain(SwapChainPlan),
    RebuildDeviceAndSwapChain(SwapChainPlan),
}

impl DisplayStateController {
    pub fn new(
        adapter_luid: u64,
        monitor_id: u64,
        mode: DisplayPresentMode,
        allow_tearing_supported: bool,
        output_hdr10_ready: bool,
    ) -> Self {
        Self {
            adapter_luid,
            monitor_id,
            mode,
            allow_tearing_supported,
            output_hdr10_ready,
            hdr_active: false,
            active_metadata: None,
            outstanding_rtv_refs: 1,
            metadata_cleared_count: 0,
            swapchain_rebuilds: 0,
            device_rebuilds: 0,
        }
    }

    /// Releases all backbuffer RTV/SRV references before `ResizeBuffers` / swapchain rebuild.
    pub fn release_backbuffer_refs(&mut self) {
        self.outstanding_rtv_refs = 0;
    }

    pub fn reacquire_backbuffer_refs(&mut self) {
        self.outstanding_rtv_refs = 1;
    }

    #[allow(clippy::too_many_arguments)]
    pub fn on_display_or_hdr_change(
        &mut self,
        new_adapter_luid: u64,
        new_monitor_id: u64,
        new_mode: DisplayPresentMode,
        new_output_hdr10: bool,
        stream_hdr10: bool,
        raw_meta: Option<&HdrMetaRaw>,
        vsync: bool,
    ) -> Result<DisplayChangeAction, &'static str> {
        if self.outstanding_rtv_refs != 0 {
            return Err("backbuffer references must be zero before swapchain/mode transition");
        }
        let luid_changed = new_adapter_luid != self.adapter_luid;
        let mode_changed = new_mode != self.mode;
        let monitor_changed = new_monitor_id != self.monitor_id;
        let was_hdr = self.hdr_active;

        let plan = compute_swapchain_plan(
            new_mode,
            self.allow_tearing_supported,
            vsync,
            stream_hdr10,
            new_output_hdr10,
            was_hdr,
        );

        self.adapter_luid = new_adapter_luid;
        self.monitor_id = new_monitor_id;
        self.mode = new_mode;
        self.output_hdr10_ready = new_output_hdr10;
        self.hdr_active = plan.hdr_active;

        if plan.clear_hdr_metadata {
            self.active_metadata = None;
            self.metadata_cleared_count += 1;
        } else if plan.hdr_active {
            self.active_metadata = raw_meta.and_then(|m| validate_hdr10_metadata(m).ok());
        } else {
            self.active_metadata = None;
        }

        if luid_changed {
            self.device_rebuilds += 1;
            self.swapchain_rebuilds += 1;
            return Ok(DisplayChangeAction::RebuildDeviceAndSwapChain(plan));
        }
        if mode_changed || monitor_changed {
            self.swapchain_rebuilds += 1;
            return Ok(DisplayChangeAction::RebuildSwapChain(plan));
        }
        if plan.clear_hdr_metadata {
            return Ok(DisplayChangeAction::ResetToSdrAndClearMetadata(plan));
        }
        if plan.hdr_active {
            return Ok(DisplayChangeAction::ApplyHdr10(plan, self.active_metadata));
        }
        Ok(DisplayChangeAction::None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_bt2020_meta() -> HdrMetaRaw {
        HdrMetaRaw {
            primary_x: [35400, 8500, 6550],
            primary_y: [14600, 39850, 2300],
            white_x: 15635,
            white_y: 16450,
            max_display_nits: 1000,
            min_display_0001_nits: 50,
            max_cll: 1000,
            max_fall: 400,
            max_full_frame_nits: 600,
            hdr_active: 1,
        }
    }

    #[test]
    fn u_p03_hdr_metadata_bounds_monitor_switch_tearing_and_exclusive() {
        // Zero / missing metadata must NEVER be fabricated.
        assert_eq!(
            validate_hdr10_metadata(&HdrMetaRaw::default()),
            Err(HdrMetadataError::MissingMetadata)
        );
        // Valid BT.2020 + D65 metadata parses exact units.
        let valid = validate_hdr10_metadata(&valid_bt2020_meta()).unwrap();
        assert_eq!(valid.red_primary, [35400, 14600]);
        assert_eq!(valid.white_point, [15635, 16450]);
        assert_eq!(valid.max_mastering_luminance_nits, 1000);
        assert_eq!(valid.min_mastering_luminance_0001_nits, 50);

        // Out-of-range chromaticity (>50000), min>=max, FALL>CLL all rejected.
        let mut bad_chroma = valid_bt2020_meta();
        bad_chroma.white_x = 50_001;
        assert_eq!(
            validate_hdr10_metadata(&bad_chroma),
            Err(HdrMetadataError::ChromaticityOutOfRange)
        );
        let mut bad_lum = valid_bt2020_meta();
        bad_lum.max_display_nits = 100;
        bad_lum.min_display_0001_nits = 50_000;
        assert!(validate_hdr10_metadata(&bad_lum).is_ok()); // 5 nits < 100 nits
        bad_lum.max_display_nits = 10; // below lower bound 50 nits
        assert_eq!(
            validate_hdr10_metadata(&bad_lum),
            Err(HdrMetadataError::InvalidMasteringLuminance)
        );
        let mut bad_fall = valid_bt2020_meta();
        bad_fall.max_cll = 400;
        bad_fall.max_fall = 500;
        assert_eq!(
            validate_hdr10_metadata(&bad_fall),
            Err(HdrMetadataError::InvalidLightLevels)
        );

        // Tearing unsupported -> sync=1, present_flags=0.
        let no_tear = compute_swapchain_plan(
            DisplayPresentMode::Windowed,
            false,
            false,
            false,
            false,
            false,
        );
        assert_eq!(
            no_tear.swap_chain_flags & DXGI_SWAP_CHAIN_FLAG_ALLOW_TEARING,
            0
        );
        assert_eq!(no_tear.present_flags, 0);
        assert_eq!(no_tear.sync_interval, 1);

        // Exclusive fullscreen MUST NEVER carry ALLOW_TEARING or WAITABLE_OBJECT.
        let excl = compute_swapchain_plan(
            DisplayPresentMode::ExclusiveFullscreen,
            true,
            false,
            true,
            true,
            false,
        );
        assert_eq!(excl.swap_chain_flags, 0);
        assert_eq!(excl.present_flags, 0);
        assert_eq!(excl.dxgi_format, DXGI_FORMAT_R10G10B10A2_UNORM);
        assert_eq!(
            excl.dxgi_color_space,
            DXGI_COLOR_SPACE_RGB_FULL_G2084_NONE_P2020
        );

        // Monitor / LUID / HDR->SDR transition requires RTV refs == 0 and clears HDR metadata on SDR.
        let mut ctrl =
            DisplayStateController::new(100, 1, DisplayPresentMode::Windowed, true, true);
        assert!(
            ctrl.on_display_or_hdr_change(
                100,
                1,
                DisplayPresentMode::Windowed,
                true,
                true,
                Some(&valid_bt2020_meta()),
                false
            )
            .is_err(),
            "must reject rebuild while backbuffer RTV refs > 0"
        );
        ctrl.release_backbuffer_refs();
        let act = ctrl
            .on_display_or_hdr_change(
                100,
                1,
                DisplayPresentMode::Windowed,
                true,
                true,
                Some(&valid_bt2020_meta()),
                false,
            )
            .unwrap();
        assert!(matches!(act, DisplayChangeAction::ApplyHdr10(_, Some(_))));
        assert!(ctrl.hdr_active);

        // Return to SDR clears metadata and resets to BGRA8 + P709.
        let sdr_act = ctrl
            .on_display_or_hdr_change(
                100,
                1,
                DisplayPresentMode::Windowed,
                false,
                false,
                None,
                false,
            )
            .unwrap();
        match sdr_act {
            DisplayChangeAction::ResetToSdrAndClearMetadata(plan) => {
                assert!(plan.clear_hdr_metadata);
                assert_eq!(plan.dxgi_format, DXGI_FORMAT_B8G8R8A8_UNORM);
                assert_eq!(
                    plan.dxgi_color_space,
                    DXGI_COLOR_SPACE_RGB_FULL_G22_NONE_P709
                );
            }
            other => panic!("expected ResetToSdrAndClearMetadata, got {other:?}"),
        }
        assert_eq!(ctrl.metadata_cleared_count, 1);
        assert!(ctrl.active_metadata.is_none());

        // Cross-adapter move triggers full device + swapchain rebuild.
        let cross = ctrl
            .on_display_or_hdr_change(
                200,
                2,
                DisplayPresentMode::ExclusiveFullscreen,
                false,
                false,
                None,
                false,
            )
            .unwrap();
        assert!(matches!(
            cross,
            DisplayChangeAction::RebuildDeviceAndSwapChain(_)
        ));
        assert_eq!(ctrl.device_rebuilds, 1);
    }
}
