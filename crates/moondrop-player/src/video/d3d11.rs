//! D3D11 + D3D11VA video pipeline controller, native wrapper (`NativeD3d11Player`),
//! production `NativeD3d11Backend` wired to real device-lost recovery (`P-H11`),
//! explicit `PresentOutcome` (`P-H10`), frame lifecycle (`U-P04`), and failure-injection (`U-P05`).

use crate::{
    ffi::{
        DR_NEED_IDR, DR_OK, HdrMetaRaw, MD_PRESENT_HEADLESS, MD_PRESENT_NO_FRAME,
        MD_PRESENT_OCCLUDED, MD_PRESENT_PRESENTED, MD_RESIZE_BORDERLESS_FALLBACK, MD_RESIZE_OK,
        Ptr, Stats, VerifiedMediaRuntime, VideoConfigRaw, load_media_verified, md_create,
        md_decode, md_destroy, md_present, md_resize, md_set_hdr_metadata, request_idr_frame,
    },
    video::{
        format::{NegotiatedVideoMode, RenderPath},
        hdr::ValidatedHdr10Metadata,
    },
};
use std::collections::VecDeque;

/// Maximum permitted assembled `DECODE_UNIT` payload (32 MiB per Track P 2.4.3).
pub const MAX_DECODE_UNIT_BYTES: usize = 32 * 1024 * 1024;
/// Maximum consecutive device-lost rebuild failures before safely terminating stream.
pub const MAX_CONSECUTIVE_REBUILDS: u32 = 2;

/// Well-known DXGI / D3D11 HRESULT codes.
pub const S_OK: i32 = 0;
/// Non-occluded status indicating no frame was ready or waitable semaphore timed out (`N2-04`).
pub const MD_STATUS_NO_FRAME: i32 = 0x087A_00FEu32 as i32;
pub const DXGI_STATUS_OCCLUDED: i32 = 0x087A_0001u32 as i32;
pub const DXGI_ERROR_DEVICE_REMOVED: i32 = 0x887A_0005u32 as i32;
pub const DXGI_ERROR_DEVICE_HUNG: i32 = 0x887A_0006u32 as i32;
pub const DXGI_ERROR_DRIVER_INTERNAL_ERROR: i32 = 0x887A_0020u32 as i32;
pub const DXGI_ERROR_DEVICE_RESET: i32 = 0x887A_0007u32 as i32;
pub const DXGI_ERROR_UNSUPPORTED: i32 = 0x887A_0004u32 as i32;
pub const E_OUTOFMEMORY: i32 = 0x8007_000Eu32 as i32;
pub const E_INVALIDARG: i32 = 0x8007_0057u32 as i32;
pub const E_ACCESSDENIED: i32 = 0x8007_0005u32 as i32;

/// Minimum interval (ms) between periodic DXGI occlusion recovery probes (`N2-04`).
pub const OCCLUDED_PROBE_INTERVAL_MS: u64 = 50;

/// Explicit DXGI presentation result (P-H10): ONLY `Presented` counts as a real frame shown on screen!
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PresentOutcome {
    /// Real non-occluded HWND `IDXGISwapChain1::Present` succeeded (`stats.presents` incremented).
    Presented(Stats),
    /// No decoded frame ready in slot or waitable timeout/cancelled.
    NoFrame(Stats),
    /// Decoded/bound/fenced with `HWND = 0` (headless); `stats.presents` NOT incremented.
    Headless(Stats),
    /// `DXGI_STATUS_OCCLUDED`; `stats.presents` NOT incremented.
    Occluded(Stats),
    /// `DXGI_ERROR_DEVICE_REMOVED` or `DXGI_ERROR_DEVICE_RESET` (triggers real recovery!).
    DeviceLost(i32),
    /// Other HRESULT error (e.g. `Map` failure, strict zero-copy violation).
    Failed(i32),
}

impl PresentOutcome {
    pub fn is_presented(self) -> bool {
        matches!(self, Self::Presented(_))
    }

    pub fn stats(self) -> Option<Stats> {
        match self {
            Self::Presented(s) | Self::NoFrame(s) | Self::Headless(s) | Self::Occluded(s) => {
                Some(s)
            }
            Self::DeviceLost(_) | Self::Failed(_) => None,
        }
    }
}

/// Outcome of `NativeD3d11Player::resize` (P-H15).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResizeOutcome {
    Applied,
    /// Exclusive fullscreen failed or could not be verified; fell back cleanly to borderless.
    BorderlessFallback,
}

/// Safe RAII wrapper around the native C11 D3D11 + FFmpeg D3D11VA player (`csrc/video.inl`).
pub struct NativeD3d11Player {
    ptr: Ptr,
    adapter_luid: u64,
    active_mode: i32,
    runtime_hdr: Option<Option<ValidatedHdr10Metadata>>,
    hwnd: isize,
    cfg: VideoConfigRaw,
    stats: Stats,
}

unsafe impl Send for NativeD3d11Player {}

impl NativeD3d11Player {
    /// Creates a native player after verifying `VerifiedMediaRuntime` proof (P-H08).
    pub fn new_verified(
        _runtime: VerifiedMediaRuntime,
        hwnd: isize,
        cfg: &VideoConfigRaw,
    ) -> Result<Self, i32> {
        Self::create_on_adapter(_runtime, hwnd, cfg, 0)
    }
    fn create_on_adapter(
        _runtime: VerifiedMediaRuntime,
        hwnd: isize,
        cfg: &VideoConfigRaw,
        adapter_luid: u64,
    ) -> Result<Self, i32> {
        let mut status = 0;
        let ptr = unsafe { md_create(hwnd as Ptr, adapter_luid, cfg, &mut status) };
        if ptr.is_null() {
            return Err(if status != 0 { status } else { -1 });
        }
        Ok(Self {
            ptr,
            adapter_luid,
            active_mode: 0,
            runtime_hdr: None,
            hwnd,
            cfg: *cfg,
            stats: Stats::default(),
        })
    }

    pub fn new(hwnd: isize, cfg: &VideoConfigRaw) -> Result<Self, i32> {
        let rt = load_media_verified().map_err(|_| crate::ffi::MD_ERR_MEDIA_UNVERIFIED)?;
        Self::new_verified(rt, hwnd, cfg)
    }

    pub fn hwnd(&self) -> isize {
        self.hwnd
    }

    pub fn config(&self) -> VideoConfigRaw {
        self.cfg
    }

    pub fn decode(&mut self, data: &[u8], pts_us: i64) -> Result<i32, i32> {
        if self.ptr.is_null() || data.is_empty() || data.len() > MAX_DECODE_UNIT_BYTES {
            return Err(-1);
        }
        let rc = unsafe {
            md_decode(
                self.ptr,
                data.as_ptr(),
                data.len() as i32,
                pts_us,
                &mut self.stats,
            )
        };
        if rc < 0 { Err(rc) } else { Ok(rc) }
    }

    /// Presents the latest decoded frame with an optional D3D11 overlay callback (P-H10 / P-H20).
    ///
    /// # Safety
    /// If `overlay` is `Some`, `user` must be valid for the duration of the callback invocation.
    pub unsafe fn present_with_overlay(
        &mut self,
        overlay: Option<extern "C" fn(Ptr, Ptr, Ptr)>,
        user: Ptr,
    ) -> PresentOutcome {
        if self.ptr.is_null() {
            return PresentOutcome::Failed(E_INVALIDARG);
        }
        let rc = unsafe { md_present(self.ptr, &mut self.stats, overlay, user) };
        match rc {
            MD_PRESENT_PRESENTED => PresentOutcome::Presented(self.stats),
            MD_PRESENT_NO_FRAME => PresentOutcome::NoFrame(self.stats),
            MD_PRESENT_HEADLESS => PresentOutcome::Headless(self.stats),
            MD_PRESENT_OCCLUDED => PresentOutcome::Occluded(self.stats),
            hr if matches!(classify_hresult(hr), HresultClass::DeviceLost) => {
                PresentOutcome::DeviceLost(hr)
            }
            hr => PresentOutcome::Failed(hr),
        }
    }

    pub fn present(&mut self) -> PresentOutcome {
        unsafe { self.present_with_overlay(None, std::ptr::null_mut()) }
    }

    /// Resizes or transitions display mode (`0=windowed, 1=borderless, 2=exclusive`, P-H15).
    pub fn resize(&mut self, mode: i32) -> Result<ResizeOutcome, i32> {
        if self.ptr.is_null() {
            return Err(-1);
        }
        self.active_mode = mode;
        let rc = unsafe { md_resize(self.ptr, mode) };
        if rc == MD_RESIZE_BORDERLESS_FALLBACK {
            self.active_mode = 1;
        }
        match rc {
            MD_RESIZE_OK => Ok(ResizeOutcome::Applied),
            MD_RESIZE_BORDERLESS_FALLBACK => Ok(ResizeOutcome::BorderlessFallback),
            err => Err(err),
        }
    }

    /// Applies validated HDR10 metadata to `IDXGISwapChain4`, or clears HDR metadata (`None`)
    /// and resets the swapchain color space to SDR BT.709 (P-H14).
    pub fn set_hdr_metadata(&mut self, meta: Option<&ValidatedHdr10Metadata>) -> Result<(), i32> {
        if self.ptr.is_null() {
            return Err(-1);
        }
        self.runtime_hdr = Some(meta.copied());
        let rc = match meta {
            Some(v) => {
                let raw = HdrMetaRaw {
                    primary_x: [v.red_primary[0], v.green_primary[0], v.blue_primary[0]],
                    primary_y: [v.red_primary[1], v.green_primary[1], v.blue_primary[1]],
                    white_x: v.white_point[0],
                    white_y: v.white_point[1],
                    max_display_nits: v.max_mastering_luminance_nits.min(u32::from(u16::MAX))
                        as u16,
                    min_display_0001_nits: v
                        .min_mastering_luminance_0001_nits
                        .min(u32::from(u16::MAX)) as u16,
                    max_cll: v.max_cll,
                    max_fall: v.max_fall,
                    max_full_frame_nits: 0,
                    hdr_active: 1,
                };
                unsafe { md_set_hdr_metadata(self.ptr, &raw) }
            }
            None => unsafe { md_set_hdr_metadata(self.ptr, std::ptr::null()) },
        };
        if rc == 0 { Ok(()) } else { Err(rc) }
    }

    /// Re-enumerates adapter and rebuilds device, decoder, shaders, and swapchain on DeviceLost (P-H11).
    pub fn rebuild_after_device_lost(&mut self) -> Result<(), i32> {
        let rt = load_media_verified().map_err(|_| crate::ffi::MD_ERR_MEDIA_UNVERIFIED)?;
        if !self.ptr.is_null() {
            unsafe { md_destroy(self.ptr) };
            self.ptr = std::ptr::null_mut();
        }
        let mode = self.active_mode;
        let hdr = self.runtime_hdr;
        *self = Self::create_on_adapter(rt, self.hwnd, &self.cfg, self.adapter_luid)?;
        if self.hwnd != 0 {
            self.resize(mode)?;
        }
        if let Some(meta) = hdr {
            self.set_hdr_metadata(meta.as_ref())?;
        }
        Ok(())
    }
    pub fn hdr_status(&self) -> Result<bool, i32> {
        match unsafe { crate::ffi::md_hdr_status(self.ptr) } {
            0 => Ok(false),
            1 => Ok(true),
            hr => Err(hr),
        }
    }

    pub fn stats(&self) -> Stats {
        self.stats
    }

    pub fn last_render_path(&self) -> Option<RenderPath> {
        match self.stats.last_path {
            1 => Some(RenderPath::DirectSample),
            2 => Some(RenderPath::GpuCopy),
            3 => Some(RenderPath::SoftwareUpload),
            _ => None,
        }
    }
}

impl Drop for NativeD3d11Player {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            unsafe { md_destroy(self.ptr) };
            self.ptr = std::ptr::null_mut();
        }
    }
}

/// Classification of DXGI / D3D11 HRESULT failures for `U-P05`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HresultClass {
    Ok,
    NoFrame,
    Occluded,
    DeviceLost,
    OutOfMemory,
    Fatal(i32),
}

pub fn classify_hresult(hr: i32) -> HresultClass {
    match hr {
        S_OK => HresultClass::Ok,
        MD_STATUS_NO_FRAME => HresultClass::NoFrame,
        DXGI_STATUS_OCCLUDED => HresultClass::Occluded,
        DXGI_ERROR_DEVICE_REMOVED
        | DXGI_ERROR_DEVICE_RESET
        | DXGI_ERROR_DEVICE_HUNG
        | DXGI_ERROR_DRIVER_INTERNAL_ERROR => HresultClass::DeviceLost,
        E_OUTOFMEMORY => HresultClass::OutOfMemory,
        other if other >= 0 => HresultClass::Ok,
        other => HresultClass::Fatal(other),
    }
}

/// Structured input representing one pulled `DECODE_UNIT` for deterministic pipeline testing (`U-P04`).
#[derive(Debug, Clone)]
pub struct DecodeUnitInput {
    pub handle_id: u64,
    pub generation: u64,
    pub frame_number: u32,
    pub is_idr: bool,
    pub declared_length: i64,
    pub buffers: Vec<Vec<u8>>,
    pub pts_us: u64,
}

/// Decoded frame held in the depth-1 display slot (retains `av_frame_ref` until GPU fence retires).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodedFrameRef {
    pub frame_ref_id: u64,
    pub generation: u64,
    pub array_slice: u32,
    pub pts_us: u64,
    pub path: RenderPath,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeCallOutcome {
    Frame(DecodedFrameRef),
    NeedDrainEagain,
    CorruptStream,
    NoOutputYet,
}

/// Injectable GPU/decoder backend trait covering every creation, decode, present, and teardown hook.
pub trait GpuBackend {
    fn create_device(&mut self) -> Result<(), i32>;
    fn apply_metadata(&mut self, _meta: Option<&ValidatedHdr10Metadata>) -> Result<(), i32> {
        Ok(())
    }
    fn hdr_status(&self) -> Result<bool, i32> {
        Ok(false)
    }
    fn create_decoder(&mut self, mode: &NegotiatedVideoMode) -> Result<(), i32>;
    fn create_texture(&mut self) -> Result<(), i32>;
    fn create_srv(&mut self) -> Result<(), i32>;
    fn create_video_processor(&mut self) -> Result<(), i32>;
    fn create_swapchain(&mut self) -> Result<(), i32>;
    fn resize_buffers(&mut self, width: u32, height: u32) -> Result<(), i32>;
    /// Single mode-aware resize (`0=windowed, 1=borderless, 2=exclusive`, `N2-03`).
    fn resize_buffers_for_mode(
        &mut self,
        width: u32,
        height: u32,
        mode: i32,
    ) -> Result<ResizeOutcome, i32> {
        let _ = mode;
        self.resize_buffers(width, height)
            .map(|()| ResizeOutcome::Applied)
    }
    /// Probes whether DXGI occlusion has cleared when no decoded frame is queued (`N2-04`).
    fn probe_occlusion_cleared(&mut self) -> Result<bool, i32> {
        Ok(true)
    }
    fn decode_packet(
        &mut self,
        payload: &[u8],
        generation: u64,
        pts_us: u64,
    ) -> Result<DecodeCallOutcome, i32>;
    fn drain_decoder(&mut self, generation: u64) -> Result<Option<DecodedFrameRef>, i32>;
    fn present_frame(&mut self, frame: &DecodedFrameRef) -> Result<(), i32>;
    fn wait_fence_and_release_frame(&mut self, frame_ref_id: u64);
    fn complete_video_frame(&mut self, handle_id: u64, dr_status: i32);
    fn request_idr(&mut self);
    fn device_removed_reason(&mut self) -> i32;
    fn release_frame_pool(&mut self);
    fn release_decoder(&mut self);
    fn release_views_and_swapchain(&mut self);
    fn release_device(&mut self);
    fn restore_cursor_and_window(&mut self);
}

/// Production `GpuBackend` wiring `NativeD3d11Player` directly into `VideoPipelineController`'s
/// adapter re-enumeration, resource rebuild, IDR request, and max-rebuild recovery pipeline (P-H11).
pub struct NativeD3d11Backend {
    adapter_luid: u64,
    hwnd: isize,
    cfg: VideoConfigRaw,
    player: Option<NativeD3d11Player>,
    overlay_cb: Option<extern "C" fn(Ptr, Ptr, Ptr)>,
    overlay_user: Ptr,
    next_ref_id: u64,
    last_outcome: Option<PresentOutcome>,
    last_removed_reason: i32,
    request_native_idr: bool,
    restore_cb: Box<dyn FnMut() + Send>,
}

unsafe impl Send for NativeD3d11Backend {}

impl NativeD3d11Backend {
    pub fn new(
        hwnd: isize,
        cfg: VideoConfigRaw,
        request_native_idr: bool,
        restore_cb: impl FnMut() + Send + 'static,
    ) -> Self {
        Self {
            hwnd,
            cfg,
            player: None,
            adapter_luid: 0,
            overlay_cb: None,
            overlay_user: std::ptr::null_mut(),
            next_ref_id: 0,
            last_outcome: None,
            last_removed_reason: 0,
            request_native_idr,
            restore_cb: Box::new(restore_cb),
        }
    }

    pub fn with_adapter(mut self, luid: u64) -> Self {
        self.adapter_luid = luid;
        self
    }
    pub fn set_overlay_callback(
        &mut self,
        overlay_cb: Option<extern "C" fn(Ptr, Ptr, Ptr)>,
        overlay_user: Ptr,
    ) {
        self.overlay_cb = overlay_cb;
        self.overlay_user = overlay_user;
    }

    pub fn player(&self) -> Option<&NativeD3d11Player> {
        self.player.as_ref()
    }

    pub fn player_mut(&mut self) -> Option<&mut NativeD3d11Player> {
        self.player.as_mut()
    }

    pub fn last_present_outcome(&self) -> Option<PresentOutcome> {
        self.last_outcome
    }

    pub fn resize_mode(&mut self, mode: i32) -> Result<ResizeOutcome, i32> {
        let player = self.player.as_mut().ok_or(E_INVALIDARG)?;
        player.resize(mode)
    }

    pub fn set_hdr_metadata(&mut self, meta: Option<&ValidatedHdr10Metadata>) -> Result<(), i32> {
        let player = self.player.as_mut().ok_or(E_INVALIDARG)?;
        player.set_hdr_metadata(meta)
    }
}

impl GpuBackend for NativeD3d11Backend {
    fn apply_metadata(&mut self, meta: Option<&ValidatedHdr10Metadata>) -> Result<(), i32> {
        self.set_hdr_metadata(meta)
    }
    fn hdr_status(&self) -> Result<bool, i32> {
        self.player.as_ref().ok_or(E_INVALIDARG)?.hdr_status()
    }
    fn create_device(&mut self) -> Result<(), i32> {
        let rt = load_media_verified().map_err(|_| crate::ffi::MD_ERR_MEDIA_UNVERIFIED)?;
        self.player = Some(NativeD3d11Player::create_on_adapter(
            rt,
            self.hwnd,
            &self.cfg,
            self.adapter_luid,
        )?);
        self.last_outcome = None;
        self.last_removed_reason = 0;
        Ok(())
    }

    fn create_decoder(&mut self, _mode: &NegotiatedVideoMode) -> Result<(), i32> {
        if self.player.is_some() {
            Ok(())
        } else {
            Err(E_INVALIDARG)
        }
    }

    fn create_texture(&mut self) -> Result<(), i32> {
        Ok(())
    }

    fn create_srv(&mut self) -> Result<(), i32> {
        Ok(())
    }

    fn create_video_processor(&mut self) -> Result<(), i32> {
        Ok(())
    }

    fn create_swapchain(&mut self) -> Result<(), i32> {
        Ok(())
    }

    fn resize_buffers(&mut self, width: u32, height: u32) -> Result<(), i32> {
        self.resize_buffers_for_mode(width, height, 0).map(|_| ())
    }

    fn resize_buffers_for_mode(
        &mut self,
        _width: u32,
        _height: u32,
        mode: i32,
    ) -> Result<ResizeOutcome, i32> {
        // Client size must never replace the decoder's coded dimensions.
        let player = self.player.as_mut().ok_or(E_INVALIDARG)?;
        player.resize(mode)
    }

    fn probe_occlusion_cleared(&mut self) -> Result<bool, i32> {
        let player = self.player.as_mut().ok_or(E_INVALIDARG)?;
        let outcome = unsafe { player.present_with_overlay(self.overlay_cb, self.overlay_user) };
        self.last_outcome = Some(outcome);
        match outcome {
            PresentOutcome::Presented(_)
            | PresentOutcome::Headless(_)
            | PresentOutcome::NoFrame(_) => Ok(true),
            PresentOutcome::Occluded(_) => Ok(false),
            PresentOutcome::DeviceLost(hr) => {
                self.last_removed_reason = player.stats().removed;
                Err(hr)
            }
            PresentOutcome::Failed(hr) => Err(hr),
        }
    }

    fn decode_packet(
        &mut self,
        payload: &[u8],
        generation: u64,
        pts_us: u64,
    ) -> Result<DecodeCallOutcome, i32> {
        let player = self.player.as_mut().ok_or(E_INVALIDARG)?;
        match player.decode(payload, pts_us as i64) {
            Ok(0) => Ok(DecodeCallOutcome::NoOutputYet),
            Ok(_) => {
                self.next_ref_id += 1;
                let stats = player.stats();
                let path = player
                    .last_render_path()
                    .unwrap_or(if self.cfg.hardware != 0 {
                        RenderPath::DirectSample
                    } else {
                        RenderPath::SoftwareUpload
                    });
                Ok(DecodeCallOutcome::Frame(DecodedFrameRef {
                    frame_ref_id: self.next_ref_id,
                    generation,
                    array_slice: stats.last_slice,
                    pts_us: u64::try_from(stats.pts).unwrap_or(pts_us),
                    path,
                }))
            }
            Err(rc) => {
                self.last_removed_reason = player.stats().removed;
                Err(rc)
            }
        }
    }

    fn drain_decoder(&mut self, _generation: u64) -> Result<Option<DecodedFrameRef>, i32> {
        Ok(None)
    }

    fn present_frame(&mut self, _frame: &DecodedFrameRef) -> Result<(), i32> {
        let player = self.player.as_mut().ok_or(E_INVALIDARG)?;
        let outcome = unsafe { player.present_with_overlay(self.overlay_cb, self.overlay_user) };
        self.last_outcome = Some(outcome);
        match outcome {
            PresentOutcome::Presented(_) => Ok(()),
            PresentOutcome::Headless(_) => Err(MD_PRESENT_HEADLESS),
            // N2-04: Never map NoFrame (waitable timeout / empty slot) to DXGI_STATUS_OCCLUDED!
            PresentOutcome::NoFrame(_) => Err(MD_STATUS_NO_FRAME),
            PresentOutcome::Occluded(_) => Err(DXGI_STATUS_OCCLUDED),
            PresentOutcome::DeviceLost(hr) => {
                self.last_removed_reason = player.stats().removed;
                Err(hr)
            }
            PresentOutcome::Failed(hr) => Err(hr),
        }
    }

    fn wait_fence_and_release_frame(&mut self, _frame_ref_id: u64) {}

    fn complete_video_frame(&mut self, _handle_id: u64, _dr_status: i32) {}

    fn request_idr(&mut self) {
        if self.request_native_idr {
            request_idr_frame();
        }
    }

    fn device_removed_reason(&mut self) -> i32 {
        if self.last_removed_reason != 0 {
            self.last_removed_reason
        } else {
            DXGI_ERROR_DEVICE_REMOVED
        }
    }

    fn release_frame_pool(&mut self) {}
    fn release_decoder(&mut self) {}
    fn release_views_and_swapchain(&mut self) {}
    fn release_device(&mut self) {
        self.player = None;
    }

    fn restore_cursor_and_window(&mut self) {
        (self.restore_cb)();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PipelineAction {
    Headless,
    Rendered,
    NoFrame,
    SkippedOccluded,
    RecoveredDeviceLost,
    FatalSafeExit(HresultClass),
    IgnoredStaleGeneration,
}

/// Full deterministic video pipeline controller implementing `U-P04` and `U-P05` guarantees:
/// - Exact-once `LiCompleteVideoFrame` per pulled handle.
/// - Safe `DECODE_UNIT` validation (empty/truncated/oversized/overflow/chain length).
/// - `EAGAIN` drain + retry without dropping reference frames.
/// - Depth-1 decoded slot dropping oldest unpresented decoded frame on backlog.
/// - Fence-guarded `av_frame_ref` release; stale generations never Present.
/// - Strict release order (`frame_pool -> decoder -> views_and_swapchain -> device`).
/// - Max 2 consecutive device-lost rebuild failures; consecutive failure counter resets
///   IMMEDIATELY upon rebuild success (P-M15)!
pub struct VideoPipelineController<B: GpuBackend> {
    backend: B,
    mode: NegotiatedVideoMode,
    generation: u64,
    initialized: bool,
    display: Option<(u32, u32, i32)>,
    runtime_hdr: Option<Option<ValidatedHdr10Metadata>>,
    hdr_fault: Option<i32>,
    pending_action: Option<PipelineAction>,
    borderless_fallback: bool,
    destroyed: bool,
    occluded: bool,
    last_occluded_probe_ms: Option<u64>,
    occluded_probe_interval_ms: u64,
    last_device_removed_hr: i32,
    consecutive_rebuild_failures: u32,
    last_idr_request_ms: Option<u64>,
    idr_min_interval_ms: u64,
    slot_frame: Option<DecodedFrameRef>,
    inflight_frame: Option<DecodedFrameRef>,
    last_frame_number: Option<u32>,
    pub dropped_decoded_frames: u64,
    pub presented_frames: u64,
    pub first_frame_presented: Option<u64>,
    pub idr_requests: u64,
    pub recovery_attempts: u32,
}

impl<B: GpuBackend> VideoPipelineController<B> {
    pub fn new(backend: B, mode: NegotiatedVideoMode, generation: u64) -> Self {
        Self {
            backend,
            mode,
            generation,
            initialized: false,
            display: None,
            runtime_hdr: None,
            hdr_fault: None,
            pending_action: None,
            borderless_fallback: false,
            destroyed: false,
            occluded: false,
            last_occluded_probe_ms: None,
            occluded_probe_interval_ms: OCCLUDED_PROBE_INTERVAL_MS,
            last_device_removed_hr: 0,
            consecutive_rebuild_failures: 0,
            last_idr_request_ms: None,
            idr_min_interval_ms: 250,
            slot_frame: None,
            inflight_frame: None,
            last_frame_number: None,
            dropped_decoded_frames: 0,
            presented_frames: 0,
            first_frame_presented: None,
            idr_requests: 0,
            recovery_attempts: 0,
        }
    }

    pub fn hdr_active(&self) -> bool {
        self.backend.hdr_status() == Ok(true)
    }
    pub fn hdr_error(&self) -> Option<i32> {
        self.backend.hdr_status().err().or(self.hdr_fault)
    }
    pub fn take_borderless_fallback(&mut self) -> bool {
        std::mem::take(&mut self.borderless_fallback)
    }
    fn apply_runtime_hdr(&mut self) -> Result<(), HresultClass> {
        if let Some(meta) = self.runtime_hdr {
            self.hdr_fault = None;
            if let Err(hr) = self.backend.apply_metadata(meta.as_ref()) {
                let class = classify_hresult(hr);
                if meta.is_none()
                    || matches!(class, HresultClass::DeviceLost | HresultClass::OutOfMemory)
                {
                    return Err(class);
                }
                self.backend
                    .apply_metadata(None)
                    .map_err(classify_hresult)?;
                self.hdr_fault = Some(hr);
                self.runtime_hdr = Some(None);
            }
        }
        Ok(())
    }
    pub fn set_runtime_hdr(
        &mut self,
        meta: Option<ValidatedHdr10Metadata>,
    ) -> Result<(), HresultClass> {
        self.runtime_hdr = Some(meta);
        match self.apply_runtime_hdr() {
            Err(HresultClass::DeviceLost) => self.recover_device_lost().map(|_| ()),
            result => result,
        }
    }
    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn consecutive_rebuild_failures(&self) -> u32 {
        self.consecutive_rebuild_failures
    }

    pub fn backend(&self) -> &B {
        &self.backend
    }

    pub fn backend_mut(&mut self) -> &mut B {
        &mut self.backend
    }

    pub fn is_destroyed(&self) -> bool {
        self.destroyed
    }

    pub fn is_occluded(&self) -> bool {
        self.occluded
    }

    pub fn last_device_removed_hr(&self) -> i32 {
        if self.last_device_removed_hr != 0 {
            self.last_device_removed_hr
        } else {
            DXGI_ERROR_DEVICE_REMOVED
        }
    }

    pub fn init(&mut self) -> Result<(), HresultClass> {
        if self.destroyed {
            return Err(HresultClass::Fatal(E_INVALIDARG));
        }
        type InitStep<T> = fn(&mut VideoPipelineController<T>) -> Result<(), i32>;
        let steps: [InitStep<B>; 6] = [
            |s| s.backend.create_device(),
            |s| s.backend.create_decoder(&s.mode),
            |s| s.backend.create_texture(),
            |s| s.backend.create_srv(),
            |s| s.backend.create_video_processor(),
            |s| s.backend.create_swapchain(),
        ];
        for step in steps {
            if let Err(hr) = step(self) {
                let class = classify_hresult(hr);
                if class == HresultClass::DeviceLost {
                    self.last_device_removed_hr = hr;
                }
                self.teardown_gpu_ordered();
                self.backend.restore_cursor_and_window();
                return Err(class);
            }
        }
        self.initialized = true;
        Ok(())
    }

    fn maybe_request_idr(&mut self, now_ms: u64) {
        let allowed = match self.last_idr_request_ms {
            None => true,
            Some(prev) => now_ms.saturating_sub(prev) >= self.idr_min_interval_ms,
        };
        if allowed {
            self.last_idr_request_ms = Some(now_ms);
            self.idr_requests += 1;
            self.backend.request_idr();
        }
    }

    /// Validates, assembles, decodes, and completes one `DECODE_UNIT` handle EXACTLY ONCE.
    pub fn process_decode_unit(&mut self, unit: &DecodeUnitInput, now_ms: u64) -> i32 {
        if self.destroyed || !self.initialized || unit.generation != self.generation {
            self.backend.complete_video_frame(unit.handle_id, DR_OK);
            return DR_OK;
        }
        if unit.declared_length <= 0
            || unit.declared_length as usize > MAX_DECODE_UNIT_BYTES
            || unit.buffers.is_empty()
            || unit.buffers.len() > 65_536
        {
            self.backend
                .complete_video_frame(unit.handle_id, DR_NEED_IDR);
            self.maybe_request_idr(now_ms);
            return DR_NEED_IDR;
        }
        let mut total: usize = 0;
        for b in &unit.buffers {
            if b.is_empty() {
                self.backend
                    .complete_video_frame(unit.handle_id, DR_NEED_IDR);
                self.maybe_request_idr(now_ms);
                return DR_NEED_IDR;
            }
            match total.checked_add(b.len()) {
                Some(next) if next <= unit.declared_length as usize => total = next,
                _ => {
                    self.backend
                        .complete_video_frame(unit.handle_id, DR_NEED_IDR);
                    self.maybe_request_idr(now_ms);
                    return DR_NEED_IDR;
                }
            }
        }
        if total != unit.declared_length as usize {
            self.backend
                .complete_video_frame(unit.handle_id, DR_NEED_IDR);
            self.maybe_request_idr(now_ms);
            return DR_NEED_IDR;
        }

        if let Some(prev) = self.last_frame_number
            && unit.frame_number <= prev
            && !unit.is_idr
        {
            self.backend
                .complete_video_frame(unit.handle_id, DR_NEED_IDR);
            self.maybe_request_idr(now_ms);
            return DR_NEED_IDR;
        }
        self.last_frame_number = Some(unit.frame_number);

        let mut assembled = Vec::with_capacity(total + 64);
        for b in &unit.buffers {
            assembled.extend_from_slice(b);
        }
        assembled.resize(total + 64, 0);

        let outcome =
            match self
                .backend
                .decode_packet(&assembled[..total], unit.generation, unit.pts_us)
            {
                Ok(DecodeCallOutcome::NeedDrainEagain) => self
                    .backend
                    .drain_decoder(unit.generation)
                    .and_then(|drained| {
                        if let Some(f) = drained {
                            self.replace_slot(f);
                        }
                        self.backend.decode_packet(
                            &assembled[..total],
                            unit.generation,
                            unit.pts_us,
                        )
                    }),
                other => other,
            };

        let dr_status = match outcome {
            Ok(DecodeCallOutcome::Frame(frame)) => {
                self.replace_slot(frame);
                DR_OK
            }
            Ok(DecodeCallOutcome::NoOutputYet) => DR_OK,
            Err(hr) if classify_hresult(hr) == HresultClass::DeviceLost => {
                self.backend
                    .complete_video_frame(unit.handle_id, DR_NEED_IDR);
                self.pending_action = Some(self.recovery_action(hr));
                return DR_NEED_IDR;
            }
            Ok(DecodeCallOutcome::CorruptStream)
            | Ok(DecodeCallOutcome::NeedDrainEagain)
            | Err(_) => {
                self.maybe_request_idr(now_ms);
                DR_NEED_IDR
            }
        };

        self.backend.complete_video_frame(unit.handle_id, dr_status);
        dr_status
    }

    fn replace_slot(&mut self, frame: DecodedFrameRef) {
        if let Some(old) = self.slot_frame.replace(frame) {
            self.dropped_decoded_frames += 1;
            self.backend.wait_fence_and_release_frame(old.frame_ref_id);
        }
    }

    /// Single mode-aware resize (`0=windowed, 1=borderless, 2=exclusive`, `N2-03`).
    pub fn resize_for_mode(
        &mut self,
        width: u32,
        height: u32,
        mode: i32,
    ) -> Result<ResizeOutcome, HresultClass> {
        if self.destroyed || !self.initialized {
            return Err(HresultClass::Fatal(E_INVALIDARG));
        }
        if width == 0 || height == 0 {
            self.occluded = true;
            self.last_occluded_probe_ms = None;
            return Ok(ResizeOutcome::Applied);
        }
        self.occluded = false;
        self.last_occluded_probe_ms = None;
        if let Some(inflight) = self.inflight_frame.take() {
            self.backend
                .wait_fence_and_release_frame(inflight.frame_ref_id);
        }
        self.display = Some((width, height, mode));
        match self.backend.resize_buffers_for_mode(width, height, mode) {
            Ok(outcome) => {
                if outcome == ResizeOutcome::BorderlessFallback {
                    self.display = Some((width, height, 1));
                }
                Ok(outcome)
            }
            Err(hr) => {
                let class = classify_hresult(hr);
                if class == HresultClass::DeviceLost {
                    let reason = self.backend.device_removed_reason();
                    self.last_device_removed_hr = if reason != 0 { reason } else { hr };
                    return self.recover_device_lost();
                }
                Err(class)
            }
        }
    }

    pub fn on_resize(&mut self, width: u32, height: u32) -> Result<(), HresultClass> {
        self.resize_for_mode(width, height, self.display.map_or(0, |d| d.2))
            .map(|_| ())
    }

    /// Presents the latest decoded frame (dropping stale generations, waiting previous fence,
    /// and periodically probing occlusion recovery without requiring a window resize, `N2-04`).
    pub fn present_next(&mut self, now_ms: u64) -> PipelineAction {
        if let Some(action) = self.pending_action.take() {
            return action;
        }
        if self.destroyed || !self.initialized {
            return PipelineAction::FatalSafeExit(HresultClass::Fatal(E_INVALIDARG));
        }
        if self.occluded {
            if let Some(last_probe) = self.last_occluded_probe_ms
                && now_ms.saturating_sub(last_probe) < self.occluded_probe_interval_ms
            {
                return PipelineAction::SkippedOccluded;
            }
            self.last_occluded_probe_ms = Some(now_ms);
            if self.slot_frame.is_none() {
                return match self.backend.probe_occlusion_cleared() {
                    Ok(true) => {
                        self.occluded = false;
                        self.last_occluded_probe_ms = None;
                        PipelineAction::NoFrame
                    }
                    Ok(false) => PipelineAction::SkippedOccluded,
                    Err(hr) => match classify_hresult(hr) {
                        HresultClass::Occluded => PipelineAction::SkippedOccluded,
                        HresultClass::DeviceLost => self.recovery_action(hr),
                        other => {
                            self.destroy();
                            PipelineAction::FatalSafeExit(other)
                        }
                    },
                };
            }
        }
        let Some(frame) = self.slot_frame.take() else {
            return PipelineAction::NoFrame;
        };
        if frame.generation != self.generation {
            self.backend
                .wait_fence_and_release_frame(frame.frame_ref_id);
            return PipelineAction::IgnoredStaleGeneration;
        }
        if let Some(prev) = self.inflight_frame.take() {
            self.backend.wait_fence_and_release_frame(prev.frame_ref_id);
        }

        match self.backend.present_frame(&frame) {
            Err(MD_PRESENT_HEADLESS) => {
                self.backend
                    .wait_fence_and_release_frame(frame.frame_ref_id);
                PipelineAction::Headless
            }
            Ok(()) => {
                self.occluded = false;
                self.last_occluded_probe_ms = None;
                self.first_frame_presented.get_or_insert(frame.pts_us);
                self.inflight_frame = Some(frame);
                self.presented_frames += 1;
                self.consecutive_rebuild_failures = 0;
                PipelineAction::Rendered
            }
            Err(hr) => match classify_hresult(hr) {
                HresultClass::NoFrame => {
                    // N2-04: Waitable timeout / empty slot is NOT occlusion! Preserve frame for retry.
                    if self.slot_frame.is_none() {
                        self.slot_frame = Some(frame);
                    } else {
                        self.backend
                            .wait_fence_and_release_frame(frame.frame_ref_id);
                    }
                    PipelineAction::NoFrame
                }
                HresultClass::Occluded => {
                    // N2-04: Retain frame so automatic periodic occlusion recovery immediately presents it!
                    if self.slot_frame.is_none() {
                        self.slot_frame = Some(frame);
                    } else {
                        self.backend
                            .wait_fence_and_release_frame(frame.frame_ref_id);
                    }
                    self.occluded = true;
                    self.last_occluded_probe_ms = Some(now_ms);
                    PipelineAction::SkippedOccluded
                }
                HresultClass::DeviceLost => {
                    self.backend
                        .wait_fence_and_release_frame(frame.frame_ref_id);
                    self.recovery_action(hr)
                }
                other => {
                    self.backend
                        .wait_fence_and_release_frame(frame.frame_ref_id);
                    self.destroy();
                    PipelineAction::FatalSafeExit(other)
                }
            },
        }
    }

    /// P-M15: Reset `consecutive_rebuild_failures` IMMEDIATELY on rebuild success; only
    /// increment on rebuild failure so every fresh DeviceLost gets a full 2-attempt budget!
    fn recovery_action(&mut self, hr: i32) -> PipelineAction {
        let reason = self.backend.device_removed_reason();
        self.last_device_removed_hr = if reason != 0 { reason } else { hr };
        match self.recover_device_lost() {
            Ok(_) => PipelineAction::RecoveredDeviceLost,
            Err(cls) => PipelineAction::FatalSafeExit(cls),
        }
    }
    fn replay_display(&mut self) -> Result<ResizeOutcome, HresultClass> {
        let outcome = if let Some((w, h, m)) = self.display {
            let outcome = self
                .backend
                .resize_buffers_for_mode(w, h, m)
                .map_err(classify_hresult)?;
            if outcome == ResizeOutcome::BorderlessFallback {
                self.display = Some((w, h, 1));
                self.borderless_fallback = true;
            }
            outcome
        } else {
            ResizeOutcome::Applied
        };
        self.apply_runtime_hdr()?;
        Ok(outcome)
    }
    fn recover_device_lost(&mut self) -> Result<ResizeOutcome, HresultClass> {
        self.teardown_gpu_ordered();
        self.generation += 1;
        self.last_frame_number = None;
        self.occluded = false;
        self.last_occluded_probe_ms = None;
        self.last_idr_request_ms = None;
        let mut failure = HresultClass::DeviceLost;
        while self.consecutive_rebuild_failures < MAX_CONSECUTIVE_REBUILDS {
            self.recovery_attempts += 1;
            match self.init().and_then(|_| self.replay_display()) {
                Ok(outcome) => {
                    self.consecutive_rebuild_failures = 0;
                    self.backend.request_idr();
                    self.idr_requests += 1;
                    return Ok(outcome);
                }
                Err(cls) => {
                    failure = cls;
                    if self.initialized {
                        self.teardown_gpu_ordered();
                    }
                }
            }
            self.consecutive_rebuild_failures += 1;
        }
        self.destroy();
        Err(failure)
    }

    fn teardown_gpu_ordered(&mut self) {
        if let Some(f) = self.slot_frame.take() {
            self.backend.wait_fence_and_release_frame(f.frame_ref_id);
        }
        if let Some(f) = self.inflight_frame.take() {
            self.backend.wait_fence_and_release_frame(f.frame_ref_id);
        }
        self.backend.release_frame_pool();
        self.backend.release_decoder();
        self.backend.release_views_and_swapchain();
        self.backend.release_device();
        self.initialized = false;
    }

    /// Idempotent destroy: safe against repeated/reentrant calls (zero double-free, zero deadlock).
    pub fn destroy(&mut self) {
        if self.destroyed {
            return;
        }
        self.destroyed = true;
        self.teardown_gpu_ordered();
        self.backend.restore_cursor_and_window();
    }
}

/// Queue backlog helper for unit tests simulating pull-renderer frame arrival.
#[derive(Default)]
pub struct PullQueue {
    items: VecDeque<DecodeUnitInput>,
    woken_for_cancel: bool,
}

impl PullQueue {
    pub fn push(&mut self, unit: DecodeUnitInput) {
        self.items.push_back(unit);
    }

    pub fn cancel(&mut self) {
        self.woken_for_cancel = true;
    }

    pub fn poll(&mut self) -> Option<DecodeUnitInput> {
        if self.woken_for_cancel {
            return None;
        }
        self.items.pop_front()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ffi::MD_ERR_STRICT_ZERO_COPY,
        input::win32::VideoViewport,
        video::format::{PixelLayout, TransferFunction, VideoFormat},
    };
    use std::collections::{BTreeMap, BTreeSet};

    #[derive(Default)]
    struct FaultMockGpu {
        fail_create_device: Vec<i32>,
        fail_create_decoder: Option<i32>,
        fail_create_texture: Option<i32>,
        fail_create_srv: Option<i32>,
        fail_create_vp: Option<i32>,
        fail_create_swapchain: Option<i32>,
        fail_resize: Option<i32>,
        fail_hdr: Option<i32>,
        hdr_calls: Vec<Option<ValidatedHdr10Metadata>>,
        fail_decode: Option<i32>,
        resize_calls: Vec<(u32, u32, i32)>,
        probe_clear_outcomes: VecDeque<Result<bool, i32>>,
        fail_present: VecDeque<i32>,
        next_decode_outcomes: VecDeque<DecodeCallOutcome>,
        drained_frame: Option<DecodedFrameRef>,

        completed: BTreeMap<u64, Vec<i32>>,
        live_frames: BTreeSet<u64>,
        presented_ids: Vec<(u64, u32)>,
        release_log: Vec<&'static str>,
        idr_count: u32,
        restored_window: u32,
        next_ref_id: u64,
    }

    impl FaultMockGpu {
        fn pop_or_ok(v: &mut Vec<i32>) -> Result<(), i32> {
            if v.is_empty() {
                Ok(())
            } else {
                let hr = v.remove(0);
                if hr == S_OK { Ok(()) } else { Err(hr) }
            }
        }
    }

    impl GpuBackend for FaultMockGpu {
        fn apply_metadata(&mut self, meta: Option<&ValidatedHdr10Metadata>) -> Result<(), i32> {
            self.hdr_calls.push(meta.copied());
            self.fail_hdr.take().map_or(Ok(()), Err)
        }
        fn create_device(&mut self) -> Result<(), i32> {
            Self::pop_or_ok(&mut self.fail_create_device)
        }
        fn create_decoder(&mut self, _: &NegotiatedVideoMode) -> Result<(), i32> {
            self.fail_create_decoder.take().map_or(Ok(()), Err)
        }
        fn create_texture(&mut self) -> Result<(), i32> {
            self.fail_create_texture.take().map_or(Ok(()), Err)
        }
        fn create_srv(&mut self) -> Result<(), i32> {
            self.fail_create_srv.take().map_or(Ok(()), Err)
        }
        fn create_video_processor(&mut self) -> Result<(), i32> {
            self.fail_create_vp.take().map_or(Ok(()), Err)
        }
        fn create_swapchain(&mut self) -> Result<(), i32> {
            self.fail_create_swapchain.take().map_or(Ok(()), Err)
        }
        fn resize_buffers(&mut self, w: u32, h: u32) -> Result<(), i32> {
            self.resize_calls.push((w, h, 0));
            self.fail_resize.take().map_or(Ok(()), Err)
        }
        fn resize_buffers_for_mode(
            &mut self,
            w: u32,
            h: u32,
            mode: i32,
        ) -> Result<ResizeOutcome, i32> {
            self.resize_calls.push((w, h, mode));
            self.fail_resize
                .take()
                .map_or(Ok(ResizeOutcome::Applied), Err)
        }
        fn probe_occlusion_cleared(&mut self) -> Result<bool, i32> {
            self.probe_clear_outcomes.pop_front().unwrap_or(Ok(true))
        }
        fn decode_packet(
            &mut self,
            _: &[u8],
            generation: u64,
            pts_us: u64,
        ) -> Result<DecodeCallOutcome, i32> {
            if let Some(hr) = self.fail_decode.take() {
                return Err(hr);
            }
            if let Some(out) = self.next_decode_outcomes.pop_front() {
                if let DecodeCallOutcome::Frame(ref f) = out {
                    self.live_frames.insert(f.frame_ref_id);
                }
                return Ok(out);
            }
            self.next_ref_id += 1;
            let f = DecodedFrameRef {
                frame_ref_id: self.next_ref_id,
                generation,
                array_slice: (self.next_ref_id % 3) as u32,
                pts_us,
                path: RenderPath::DirectSample,
            };
            self.live_frames.insert(f.frame_ref_id);
            Ok(DecodeCallOutcome::Frame(f))
        }
        fn drain_decoder(&mut self, _: u64) -> Result<Option<DecodedFrameRef>, i32> {
            let f = self.drained_frame.take();
            if let Some(ref fr) = f {
                self.live_frames.insert(fr.frame_ref_id);
            }
            Ok(f)
        }
        fn present_frame(&mut self, frame: &DecodedFrameRef) -> Result<(), i32> {
            if let Some(hr) = self.fail_present.pop_front()
                && hr != S_OK
            {
                return Err(hr);
            }
            self.presented_ids
                .push((frame.frame_ref_id, frame.array_slice));
            Ok(())
        }
        fn wait_fence_and_release_frame(&mut self, frame_ref_id: u64) {
            assert!(
                self.live_frames.remove(&frame_ref_id),
                "double-free of frame_ref_id {frame_ref_id}"
            );
        }
        fn complete_video_frame(&mut self, handle_id: u64, dr_status: i32) {
            self.completed.entry(handle_id).or_default().push(dr_status);
        }
        fn request_idr(&mut self) {
            self.idr_count += 1;
        }
        fn device_removed_reason(&mut self) -> i32 {
            DXGI_ERROR_DEVICE_REMOVED
        }
        fn release_frame_pool(&mut self) {
            self.release_log.push("frame_pool");
        }
        fn release_decoder(&mut self) {
            self.release_log.push("decoder");
        }
        fn release_views_and_swapchain(&mut self) {
            self.release_log.push("views_swapchain");
        }
        fn release_device(&mut self) {
            self.release_log.push("device");
        }
        fn restore_cursor_and_window(&mut self) {
            self.restored_window += 1;
        }
    }

    #[test]
    fn c2_02_static_desktop_retry_authorizes_first_present() {
        for status in [DXGI_STATUS_OCCLUDED, MD_STATUS_NO_FRAME] {
            let mut gpu = FaultMockGpu::default();
            gpu.fail_present.push_back(status);
            let mut ctl = VideoPipelineController::new(gpu, mode(), 1);
            ctl.init().unwrap();
            let unit = DecodeUnitInput {
                handle_id: 1,
                generation: 1,
                frame_number: 1,
                is_idr: true,
                declared_length: 1,
                buffers: vec![vec![1]],
                pts_us: 4242,
            };
            assert_eq!(ctl.process_decode_unit(&unit, 0), DR_OK);
            assert_ne!(ctl.present_next(0), PipelineAction::Rendered);
            assert_eq!(ctl.first_frame_presented, None);
            assert_eq!(
                ctl.present_next(OCCLUDED_PROBE_INTERVAL_MS),
                PipelineAction::Rendered
            );
            assert_eq!(ctl.first_frame_presented, Some(4242));
            assert_eq!(ctl.present_next(100), PipelineAction::NoFrame);
            assert_eq!(ctl.presented_frames, 1);
        }
    }
    #[test]
    fn c2_12_13_15_replay_resize_decode_hdr_and_headless() {
        let mut ctl = VideoPipelineController::new(FaultMockGpu::default(), mode(), 1);
        ctl.init().unwrap();
        let meta = ValidatedHdr10Metadata {
            red_primary: [35400, 14600],
            green_primary: [8500, 39850],
            blue_primary: [6550, 2300],
            white_point: [15635, 16450],
            max_mastering_luminance_nits: 1000,
            min_mastering_luminance_0001_nits: 50,
            max_cll: 1000,
            max_fall: 400,
        };
        ctl.set_runtime_hdr(Some(meta)).unwrap();
        ctl.backend_mut().fail_resize = Some(DXGI_ERROR_DEVICE_RESET);
        ctl.resize_for_mode(1280, 720, 2).unwrap();
        assert_eq!(ctl.backend().resize_calls, [(1280, 720, 2); 2]);
        assert_eq!(ctl.backend().hdr_calls, [Some(meta); 2]);
        assert_eq!(ctl.backend().idr_count, 1);
        let mut u = DecodeUnitInput {
            handle_id: 1,
            generation: 2,
            frame_number: 1,
            is_idr: true,
            declared_length: 1,
            buffers: vec![vec![1]],
            pts_us: 1,
        };
        ctl.process_decode_unit(&u, 10);
        u.handle_id += 1;
        u.frame_number += 1;
        ctl.backend_mut().fail_decode = Some(DXGI_ERROR_DEVICE_REMOVED);
        assert_eq!(ctl.process_decode_unit(&u, 11), DR_NEED_IDR);
        assert_eq!(ctl.present_next(11), PipelineAction::RecoveredDeviceLost);
        assert_eq!(ctl.backend().idr_count, 2);
        assert_eq!(ctl.backend().resize_calls, [(1280, 720, 2); 3]);
        assert_eq!(ctl.backend().hdr_calls, [Some(meta); 3]);
        assert!(ctl.backend().live_frames.is_empty());
        assert_eq!(ctl.present_next(12), PipelineAction::NoFrame);
        u.generation = ctl.generation();
        u.handle_id += 1;
        ctl.process_decode_unit(&u, 13);
        ctl.backend_mut()
            .fail_present
            .push_back(MD_PRESENT_HEADLESS);
        assert_eq!(ctl.present_next(13), PipelineAction::Headless);
        assert_eq!(ctl.presented_frames, 0);
        ctl.backend_mut().fail_hdr = Some(DXGI_ERROR_UNSUPPORTED);
        ctl.set_runtime_hdr(Some(meta)).unwrap();
        assert_eq!(ctl.backend().hdr_calls.last(), Some(&None));
        assert_eq!(ctl.hdr_error(), Some(DXGI_ERROR_UNSUPPORTED));
        ctl.backend_mut().fail_resize = Some(E_INVALIDARG);
        assert_eq!(ctl.on_resize(1, 1), Err(HresultClass::Fatal(E_INVALIDARG)));
    }
    fn mode() -> NegotiatedVideoMode {
        NegotiatedVideoMode {
            video_format: VideoFormat::HEVC_MAIN,
            width: 1920,
            height: 1080,
            fps: 60,
            bit_depth: 8,
            transfer_function: TransferFunction::Sdr,
            hdr10: false,
            dynamic_range_mode: 0,
            hardware_decode: true,
            render_path: RenderPath::DirectSample,
            pixel_layout: PixelLayout::Nv12,
            degradations: vec![],
        }
    }

    #[test]
    fn u_p04_decode_unit_edges_eagain_slice0_backlog_and_fence_release() {
        let mut gpu = FaultMockGpu::default();
        gpu.next_decode_outcomes
            .push_back(DecodeCallOutcome::NeedDrainEagain);
        gpu.drained_frame = Some(DecodedFrameRef {
            frame_ref_id: 100,
            generation: 1,
            array_slice: 0,
            pts_us: 1000,
            path: RenderPath::DirectSample,
        });
        gpu.next_decode_outcomes
            .push_back(DecodeCallOutcome::Frame(DecodedFrameRef {
                frame_ref_id: 101,
                generation: 1,
                array_slice: 5,
                pts_us: 2000,
                path: RenderPath::DirectSample,
            }));
        gpu.next_decode_outcomes
            .push_back(DecodeCallOutcome::CorruptStream);

        let mut ctl = VideoPipelineController::new(gpu, mode(), 1);
        ctl.init().unwrap();

        let bad_units = [
            DecodeUnitInput {
                handle_id: 1,
                generation: 1,
                frame_number: 1,
                is_idr: true,
                declared_length: 0,
                buffers: vec![],
                pts_us: 0,
            },
            DecodeUnitInput {
                handle_id: 2,
                generation: 1,
                frame_number: 2,
                is_idr: true,
                declared_length: 100,
                buffers: vec![vec![1, 2, 3]],
                pts_us: 0,
            },
            DecodeUnitInput {
                handle_id: 3,
                generation: 1,
                frame_number: 3,
                is_idr: true,
                declared_length: (MAX_DECODE_UNIT_BYTES as i64) + 1,
                buffers: vec![vec![0; 16]],
                pts_us: 0,
            },
        ];
        for (i, u) in bad_units.iter().enumerate() {
            assert_eq!(ctl.process_decode_unit(u, (i as u64) * 300), DR_NEED_IDR);
        }

        let ok_unit = DecodeUnitInput {
            handle_id: 4,
            generation: 1,
            frame_number: 10,
            is_idr: true,
            declared_length: 8,
            buffers: vec![vec![0, 0, 0, 1], vec![0x67, 1, 2, 3]],
            pts_us: 2000,
        };
        assert_eq!(ctl.process_decode_unit(&ok_unit, 1000), DR_OK);
        assert_eq!(ctl.dropped_decoded_frames, 1);
        assert_eq!(ctl.present_next(1010), PipelineAction::Rendered);
        assert_eq!(ctl.backend().presented_ids, vec![(101, 5)]);

        let ooo = DecodeUnitInput {
            handle_id: 5,
            generation: 1,
            frame_number: 9,
            is_idr: false,
            declared_length: 4,
            buffers: vec![vec![1, 2, 3, 4]],
            pts_us: 1500,
        };
        assert_eq!(ctl.process_decode_unit(&ooo, 1500), DR_NEED_IDR);

        let bad_idr = DecodeUnitInput {
            handle_id: 6,
            generation: 1,
            frame_number: 11,
            is_idr: true,
            declared_length: 4,
            buffers: vec![vec![0xFF; 4]],
            pts_us: 3000,
        };
        assert_eq!(ctl.process_decode_unit(&bad_idr, 2000), DR_NEED_IDR);

        let stale = DecodeUnitInput {
            handle_id: 7,
            generation: 99,
            frame_number: 12,
            is_idr: true,
            declared_length: 4,
            buffers: vec![vec![1; 4]],
            pts_us: 4000,
        };
        ctl.process_decode_unit(&stale, 2500);
        assert_eq!(ctl.presented_frames, 1);

        let mut q = PullQueue::default();
        q.push(ok_unit);
        q.cancel();
        assert!(q.poll().is_none());

        ctl.destroy();
        assert!(ctl.backend().live_frames.is_empty());
        for handle in 1..=7u64 {
            assert_eq!(ctl.backend().completed[&handle].len(), 1);
        }
    }

    #[test]
    fn u_p05_failure_injection_release_order_recovery_consumes_both_failures_and_idempotent_destroy()
     {
        for stage in 0..6 {
            let mut gpu = FaultMockGpu::default();
            match stage {
                0 => gpu.fail_create_device.push(E_OUTOFMEMORY),
                1 => gpu.fail_create_decoder = Some(E_INVALIDARG),
                2 => gpu.fail_create_texture = Some(E_OUTOFMEMORY),
                3 => gpu.fail_create_srv = Some(E_ACCESSDENIED),
                4 => gpu.fail_create_vp = Some(E_INVALIDARG),
                5 => gpu.fail_create_swapchain = Some(DXGI_ERROR_DEVICE_REMOVED),
                _ => unreachable!(),
            }
            let mut ctl = VideoPipelineController::new(gpu, mode(), 1);
            assert!(ctl.init().is_err(), "stage {stage} failure must propagate");
            assert_eq!(
                ctl.backend().release_log,
                vec!["frame_pool", "decoder", "views_swapchain", "device"]
            );
            assert_eq!(ctl.backend().restored_window, 1);
        }

        // P-M15: 1st recovery succeeds -> consecutive_rebuild_failures resets IMMEDIATELY to 0!
        // Next DeviceLost BEFORE any successful Present MUST still get full 2 rebuild attempts,
        // consuming BOTH DXGI_ERROR_DEVICE_REMOVED injections!
        let mut gpu = FaultMockGpu::default();
        gpu.fail_present.push_back(DXGI_ERROR_DEVICE_REMOVED);
        gpu.fail_present.push_back(DXGI_ERROR_DEVICE_RESET);
        gpu.fail_create_device = vec![
            S_OK,
            S_OK,
            DXGI_ERROR_DEVICE_REMOVED,
            DXGI_ERROR_DEVICE_REMOVED,
        ];
        let mut ctl = VideoPipelineController::new(gpu, mode(), 1);
        ctl.init().unwrap();

        let u1 = DecodeUnitInput {
            handle_id: 1,
            generation: 1,
            frame_number: 1,
            is_idr: true,
            declared_length: 4,
            buffers: vec![vec![1, 2, 3, 4]],
            pts_us: 100,
        };
        ctl.process_decode_unit(&u1, 100);
        assert_eq!(ctl.present_next(200), PipelineAction::RecoveredDeviceLost);
        assert_eq!(ctl.recovery_attempts, 1);
        assert_eq!(
            ctl.consecutive_rebuild_failures(),
            0,
            "P-M15: consecutive failure counter must reset immediately on rebuild success"
        );

        let u2 = DecodeUnitInput {
            handle_id: 2,
            generation: 2,
            frame_number: 2,
            is_idr: true,
            declared_length: 4,
            buffers: vec![vec![1, 2, 3, 4]],
            pts_us: 200,
        };
        ctl.process_decode_unit(&u2, 500);
        assert_eq!(
            ctl.present_next(600),
            PipelineAction::FatalSafeExit(HresultClass::DeviceLost)
        );
        assert_eq!(
            ctl.recovery_attempts, 3,
            "must execute 1st recovery + 2 full consecutive failure attempts"
        );
        assert!(
            ctl.backend().fail_create_device.is_empty(),
            "BOTH consecutive rebuild failures must be consumed!"
        );
        assert!(ctl.is_destroyed());
        assert!(ctl.backend().live_frames.is_empty());

        ctl.destroy();
        ctl.destroy();
        assert_eq!(
            ctl.present_next(700),
            PipelineAction::FatalSafeExit(HresultClass::Fatal(E_INVALIDARG))
        );
    }

    #[test]
    fn u_p03_p_h10_p_h11_p_h12_p_h16_real_hwnd_present_letterbox_headless_and_strict_zero_copy() {
        use crate::video::hdr::validate_hdr10_metadata;
        use std::path::Path;
        use windows::Win32::UI::WindowsAndMessaging::{
            CreateWindowExW, DestroyWindow, WINDOW_EX_STYLE, WS_POPUP,
        };
        use windows::core::w;

        // 1. REAL non-null Win32 HWND (1280x1024 client hosting 640x360 16:9 video -> letterbox!)
        let hwnd = unsafe {
            CreateWindowExW(
                WINDOW_EX_STYLE(0),
                w!("STATIC"),
                w!("MoonDropRealHwndPresentTest"),
                WS_POPUP,
                0,
                0,
                640,
                512, // 5:4 aspect -> 640x360 letterboxed with top=76, height=360!
                None,
                None,
                None,
                None,
            )
        }
        .expect("real Win32 HWND required for U-P03/P-H10");
        let _ = unsafe {
            windows::Win32::UI::WindowsAndMessaging::ShowWindow(
                hwnd,
                windows::Win32::UI::WindowsAndMessaging::SW_SHOWNOACTIVATE,
            )
        };
        assert!(!hwnd.0.is_null());

        let media = Path::new(r"F:\moondrop-build-cache\tmp-player\media\bars.h264");
        let h264_bytes = std::fs::read(media).expect("read pinned bars.h264");

        // P-H10: Headless HWND=0 MUST return PresentOutcome::Headless and presents == 0!
        let headless_cfg = VideoConfigRaw {
            width: 640,
            height: 360,
            format: VideoFormat::H264_420_8.bits(),
            hardware: 0,
            strict: 0,
            strict_zero_copy: 0,
            hdr: 0,
            space: 1,
            full: 0,
        };
        let mut headless = NativeD3d11Player::new(0, &headless_cfg).unwrap();
        assert!(headless.decode(&h264_bytes, 16_667).unwrap() >= 1);
        let h_out = headless.present();
        assert!(
            matches!(h_out, PresentOutcome::Headless(s) if s.presents == 0),
            "P-H10: headless present must NOT increment presents: {h_out:?}"
        );
        // Empty slot must return NoFrame!
        assert!(matches!(headless.present(), PresentOutcome::NoFrame(_)));
        drop(headless);

        // P-H12: strict_zero_copy=1 on software decode MUST fail with MD_ERR_STRICT_ZERO_COPY!
        let strict_zc_cfg = VideoConfigRaw {
            strict_zero_copy: 1,
            ..headless_cfg
        };
        let mut zc_player = NativeD3d11Player::new(0, &strict_zc_cfg).unwrap();
        assert!(zc_player.decode(&h264_bytes, 16_667).unwrap() >= 1);
        assert_eq!(
            zc_player.present(),
            PresentOutcome::Failed(MD_ERR_STRICT_ZERO_COPY),
            "P-H12: strict_zero_copy must fail explicitly when zero-copy is unavailable"
        );
        drop(zc_player);

        // Real HWND + NativeD3d11Backend wired to VideoPipelineController (P-H11 + P-H16 + U-P03)!
        let real_cfg = VideoConfigRaw {
            width: 640,
            height: 360,
            format: VideoFormat::H264_420_8.bits(),
            hardware: 1,
            strict: 0,
            strict_zero_copy: 0,
            hdr: 1,
            space: 1,
            full: 0,
        };
        // C2-14/16: probe and create against the HWND output, never the default GPU.
        use windows::Win32::Graphics::Gdi::{MONITOR_DEFAULTTONEAREST, MonitorFromWindow};
        let monitor = unsafe { MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST) };
        let (luid, hdr) = crate::ffi::query_output_hdr(monitor.0 as u64).unwrap();
        assert_ne!(luid, 0);
        let caps = crate::ffi::probe_ffmpeg_codecs_for_luid(luid).unwrap();
        assert_ne!(caps.h264_sw, 0);
        let mut wrong =
            NativeD3d11Backend::new(hwnd.0 as isize, real_cfg, false, || {}).with_adapter(u64::MAX);
        assert!(
            wrong.create_device().is_err(),
            "unknown LUID must not fall back to another adapter"
        );
        let backend =
            NativeD3d11Backend::new(hwnd.0 as isize, real_cfg, false, || {}).with_adapter(luid);
        let mut ctl = VideoPipelineController::new(backend, mode(), 1);
        ctl.init().expect("init real NativeD3d11Backend");
        assert_eq!(ctl.backend().player().unwrap().adapter_luid, luid);
        if !hdr {
            assert!(!ctl.hdr_active());
            assert_eq!(ctl.hdr_error(), Some(DXGI_ERROR_UNSUPPORTED));
        }

        let unit = DecodeUnitInput {
            handle_id: 1,
            generation: 1,
            frame_number: 1,
            is_idr: true,
            declared_length: h264_bytes.len() as i64,
            buffers: vec![h264_bytes],
            pts_us: 16_667,
        };
        assert_eq!(ctl.process_decode_unit(&unit, 100), DR_OK);
        let player = ctl.backend_mut().player_mut().unwrap();
        unsafe { crate::ffi::md_test_drop_rtv(player.ptr) };
        assert!(matches!(player.present(), PresentOutcome::Failed(_)));
        assert_eq!(player.stats().presents, 0);
        player.resize(0).unwrap();
        assert_eq!(ctl.present_next(116), PipelineAction::Rendered);

        let last_out = ctl
            .backend()
            .last_present_outcome()
            .expect("real present outcome");
        match last_out {
            PresentOutcome::Presented(st) => {
                assert_eq!(st.presents, 1, "real HWND must record presents == 1");
                // P-H16: Verify D3D11 rendered viewport matches VideoViewport::fit_letterbox EXACTLY!
                let expected_vp = VideoViewport::fit_letterbox(
                    0,
                    0,
                    st.client_w as i32,
                    st.client_h as i32,
                    640,
                    360,
                    96,
                );
                assert_eq!(st.vp_x, expected_vp.video_left);
                assert_eq!(st.vp_y, expected_vp.video_top);
                assert_eq!(st.vp_w, expected_vp.video_width);
                assert_eq!(st.vp_h, expected_vp.video_height);
            }
            other => panic!("expected PresentOutcome::Presented on real HWND, got {other:?}"),
        }

        // P-H14: Validate HDR metadata clear (None -> Ok) and apply (Ok on HDR display, DXGI_ERROR_UNSUPPORTED on SDR display).
        let valid_meta = validate_hdr10_metadata(&HdrMetaRaw {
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
        })
        .unwrap();
        let hdr_res = ctl.backend_mut().set_hdr_metadata(Some(&valid_meta));
        assert!(
            hdr_res.is_ok() || hdr_res == Err(DXGI_ERROR_UNSUPPORTED),
            "P-H14: HDR enable must either succeed on HDR output or return DXGI_ERROR_UNSUPPORTED on SDR output: {hdr_res:?}"
        );
        assert!(ctl.backend_mut().set_hdr_metadata(None).is_ok());
        // If HDR succeeded initially, toggling HDR -> SDR -> HDR MUST succeed again!
        if hdr_res.is_ok() {
            assert!(
                ctl.backend_mut()
                    .set_hdr_metadata(Some(&valid_meta))
                    .is_ok(),
                "P-H14: HDR -> SDR -> HDR toggle must succeed"
            );
            assert!(ctl.backend_mut().set_hdr_metadata(None).is_ok());
        }

        assert_eq!(
            ctl.backend_mut().resize_mode(0).unwrap(),
            ResizeOutcome::Applied
        );
        ctl.destroy();
        let _ = unsafe { DestroyWindow(hwnd) };
    }

    #[test]
    fn n2_03_n2_04_n2_06_no_frame_non_occluding_auto_occlusion_recovery_single_resize_and_av1_fallback()
     {
        use std::path::Path;

        // 1. N2-04: NoFrame (waitable timeout) MUST NEVER set occluded, and frame retries immediately!
        let mut gpu = FaultMockGpu::default();
        gpu.fail_present.push_back(MD_STATUS_NO_FRAME);
        gpu.fail_present.push_back(S_OK);
        // Then real DXGI_STATUS_OCCLUDED twice followed by S_OK recovery without any resize!
        gpu.fail_present.push_back(DXGI_STATUS_OCCLUDED);
        gpu.fail_present.push_back(DXGI_STATUS_OCCLUDED);
        gpu.fail_present.push_back(S_OK);
        gpu.probe_clear_outcomes.push_back(Ok(false));
        gpu.probe_clear_outcomes.push_back(Ok(true));

        let mut ctl = VideoPipelineController::new(gpu, mode(), 1);
        ctl.init().unwrap();

        let u1 = DecodeUnitInput {
            handle_id: 1,
            generation: 1,
            frame_number: 1,
            is_idr: true,
            declared_length: 4,
            buffers: vec![vec![1, 2, 3, 4]],
            pts_us: 100,
        };
        assert_eq!(ctl.process_decode_unit(&u1, 10), DR_OK);
        assert_eq!(ctl.present_next(10), PipelineAction::NoFrame);
        assert!(
            !ctl.is_occluded(),
            "N2-04: NoFrame (waitable timeout) must NEVER mark pipeline occluded"
        );
        // Immediate next tick (no 50ms delay, no resize) presents the preserved frame!
        assert_eq!(ctl.present_next(11), PipelineAction::Rendered);
        assert_eq!(ctl.presented_frames, 1);

        // 2. N2-04: Single DXGI_STATUS_OCCLUDED auto-recovers via periodic probe WITHOUT resize!
        let u2 = DecodeUnitInput {
            handle_id: 2,
            generation: 1,
            frame_number: 2,
            is_idr: false,
            declared_length: 4,
            buffers: vec![vec![5, 6, 7, 8]],
            pts_us: 200,
        };
        assert_eq!(ctl.process_decode_unit(&u2, 100), DR_OK);
        assert_eq!(ctl.present_next(100), PipelineAction::SkippedOccluded);
        assert!(ctl.is_occluded());
        // Within probe interval (< 50ms), skips without probing backend yet.
        assert_eq!(ctl.present_next(120), PipelineAction::SkippedOccluded);
        // At +50ms, probes backend (2nd DXGI_STATUS_OCCLUDED -> remains occluded).
        assert_eq!(ctl.present_next(150), PipelineAction::SkippedOccluded);
        assert!(ctl.is_occluded());
        // At +100ms, probes backend -> S_OK -> automatically clears occlusion and renders!
        assert_eq!(ctl.present_next(200), PipelineAction::Rendered);
        assert!(!ctl.is_occluded());
        assert_eq!(ctl.presented_frames, 2);

        // 3. N2-04: Empty-slot occlusion recovery (e.g. minimized -> restored without new frame).
        assert_eq!(ctl.resize_for_mode(0, 0, 0), Ok(ResizeOutcome::Applied));
        assert!(ctl.is_occluded());
        assert_eq!(ctl.present_next(300), PipelineAction::SkippedOccluded);
        assert!(ctl.is_occluded());
        assert_eq!(ctl.present_next(360), PipelineAction::NoFrame);
        assert!(
            !ctl.is_occluded(),
            "N2-04: empty-slot occlusion must clear via probe_occlusion_cleared without resize"
        );

        // 4. N2-03: Single mode-aware resize_for_mode invokes backend exactly once with mode=2!
        assert_eq!(
            ctl.resize_for_mode(1920, 1080, 2),
            Ok(ResizeOutcome::Applied)
        );
        assert_eq!(ctl.backend().resize_calls, vec![(1920, 1080, 2)]);

        // 5. N2-16: Post-reset IDR with lower frame_number MUST NOT be dropped!
        let post_reset_idr = DecodeUnitInput {
            handle_id: 3,
            generation: 1,
            frame_number: 1,
            is_idr: true,
            declared_length: 4,
            buffers: vec![vec![9, 9, 9, 9]],
            pts_us: 400,
        };
        assert_eq!(ctl.process_decode_unit(&post_reset_idr, 400), DR_OK);

        ctl.destroy();
        assert!(ctl.backend().live_frames.is_empty());

        // 6. N2-06: Real AV1 4:4:4 with hardware=1 + strict=1 fails (-205), while hardware=1 + strict=0
        //    cleanly falls back to software libdav1d and decodes pinned yuv444p.obu!
        let av1_strict_cfg = VideoConfigRaw {
            width: 640,
            height: 360,
            format: VideoFormat::AV1_HIGH8_444.bits(),
            hardware: 1,
            strict: 1,
            strict_zero_copy: 0,
            hdr: 0,
            space: 1,
            full: 0,
        };
        assert_eq!(
            NativeD3d11Player::new(0, &av1_strict_cfg).err(),
            Some(-205),
            "N2-06: strict HW AV1 4:4:4 must fail with -205 when GPU profile is unsupported"
        );
        let av1_fallback_cfg = VideoConfigRaw {
            strict: 0,
            ..av1_strict_cfg
        };
        let av1_bytes = std::fs::read(Path::new(
            r"F:\moondrop-build-cache\tmp-player\media\yuv444p.obu",
        ))
        .expect("read pinned yuv444p.obu");
        let mut av1_player = NativeD3d11Player::new(0, &av1_fallback_cfg)
            .expect("N2-06: non-strict HW AV1 must cleanly fall back to libdav1d");
        assert!(av1_player.decode(&av1_bytes, 16_667).unwrap() >= 1);
        assert!(matches!(av1_player.present(), PresentOutcome::Headless(_)));
        assert_eq!(
            av1_player.last_render_path(),
            Some(RenderPath::SoftwareUpload)
        );
    }
}
