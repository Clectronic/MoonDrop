//! MoonDrop 3.0 native Windows streaming player (`moondrop-player`).
//!
//! Directly linked by `moondrop-ui` via `LiveStreamRunner` and orchestrated with `moondrop-daemon`'s
//! `StreamPlan` and `POST /v1/drop` endpoints. All C structs, variadic logging, and FFmpeg struct
//! layouts remain inside the MSVC C11 bridge (`csrc/bridge.c` + `csrc/video.inl`).

pub mod audio;
pub mod drop;
pub mod ffi;
pub mod input;
pub mod live_runner;
pub mod lunar_bar;
pub mod nvhttp;
pub mod session;
pub mod video;
pub mod window;

// Top-level integration exports for `moondrop-ui` and `moondrop-daemon`.
pub use audio::{
    opus_dec::{
        AudioDecodeError, AudioIngressItem, OpusStreamConfig, PcmRingBuffer,
        StatefulStereoResampler, StereoOpusDecoder,
    },
    wasapi::{
        AudioEndpointBackend, AudioEndpointFormat, AudioFocusTarget, AudioRenderEngine,
        AudioRoutingPolicy, LiveWasapiEndpoint, WasapiEngineMode, WasapiSampleEncoding,
        classify_wasapi_mix_format,
    },
};
pub use drop::{
    DropAcceptedResponse, DropBatchProcessor, DropError, DropQueue, DropRegistrationManager,
    DropRegistrationMode, DropSecurityPolicy, DropSourceKind, DropSubmitRequest, DropTransport,
    HttpDaemonDropTransport, MAX_DROP_ITEMS_PER_BATCH, MAX_QUEUED_DROP_BATCHES, QueuedDropBatch,
    RawDropPayload, UiCallbackAudit, VerifiedFileIdentity, Win32HdropPayload, Win32OleDropTarget,
    Win32OleStgMediumPayload, build_hglobal_cf_hdrop, verify_open_file_identity,
};
pub use ffi::{
    ClientKeyPair, CodecCapsRaw, EndpointChannel, EndpointHook, EndpointRequest, FRAME_TYPE_IDR,
    FRAME_TYPE_PFRAME, HdrMetaRaw, MediaLoadError, NativeEvent, NativeEventReceiver,
    NativeStartParams, PairingPin, PullUnitError, PulledVideoUnit, SessionToken, Stats,
    VerifiedMediaRuntime, VideoConfigRaw, abi_valid, core_query, init_protocol, load_media,
    load_media_from_dir_strict, load_media_verified, load_media_with_optional_fallback,
    probe_ffmpeg_codecs, protocol_patch_manifest, start_native_connection,
    start_native_connection_channel, stop_native_connection,
};
pub use input::{
    gamepad::{
        GamepadBackendKind, GamepadHostEvent, GamepadManager, RawGamepadReading, RumbleCommand,
    },
    state_machine::{
        BindingError, CaptureState, FocusFamily, GamepadState, HitRegion, InputBindingConfig,
        InputEvent, InputOutbox, InputStateMachine, LocalEffect, MouseButton, PhysicalKey,
        RemoteAction, StepResult,
    },
    win32::{
        RawInputMouseRegistration, SasDispatchOutcome, SasPolicyState, SasTransport, VideoViewport,
        VirtualDesktopRect, dispatch_software_sas, dispatch_software_sas_via,
        map_client_pos_to_source, map_raw_absolute_to_source, split_relative_delta,
    },
};
pub use live_runner::{
    LiveStreamCommand, LiveStreamConfig, LiveStreamError, LiveStreamHandle, LiveStreamRunner,
    LiveStreamSummary, LunarOverlayRenderContext, lunar_bar_d3d11_overlay_cb,
};
pub use lunar_bar::{
    AccessibleNode, DipRect, LUNAR_ACCENT_PRIMARY, LUNAR_DANGER_RED, LUNAR_LINK_CYAN,
    LUNAR_NIGHT_BG, LUNAR_NIGHT_SURFACE, LunarBarCommand, LunarBarState, LunarControlId,
    LunarMenuKind, LunarOverlayFrame, LunarTelemetrySnapshot, MouseMode,
};
pub use nvhttp::{
    CanonicalRtspUrl, ClientIdentity, ExternalPairingSigner, LaunchParams, LaunchResponse,
    NvHttpClient, NvHttpError, NvHttpTarget, PairCancelHandle, PairOutcomeError, PairRecovery,
    PairedIdentity, PairedServer, PairingSocket, PairingTlsProvider, PairingTlsStream,
    PemPairingSigner, RemoteApp, ServerInfo, SessionKeys, dpapi_protect, dpapi_unprotect,
    parse_and_canonicalize_session_url, select_remote_app, validate_session_url,
};
pub use session::{
    CancelToken, ConnectionBackend, NativeConnectionBackend, ProcessSessionGuard, RouteKind,
    SessionCoordinator, SessionError, SessionState, StreamPlan, TerminationReason,
};
pub use video::{
    d3d11::{
        DecodeCallOutcome, DecodeUnitInput, DecodedFrameRef, GpuBackend, HresultClass,
        NativeD3d11Backend, NativeD3d11Player, PipelineAction, PresentOutcome, ResizeOutcome,
        VideoPipelineController,
    },
    format::{
        CapabilityProfile, ColorRange, ColorSpace, DegradationStep, NegotiatedVideoMode,
        NegotiationError, PixelLayout, RenderPath, ScmFlags, TransferFunction, VideoCodec,
        VideoFormat, VideoRequest, negotiate_video_mode, yuv_bt2020_sdr_to_bt709_ref_f64,
        yuv_to_rgb_ref_f64,
    },
    hdr::{
        DisplayChangeAction, DisplayPresentMode, DisplayStateController, HdrMetadataError,
        SwapChainPlan, ValidatedHdr10Metadata, compute_swapchain_plan, validate_hdr10_metadata,
    },
};
pub use window::{
    ModeTransitionOutcome, MonitorGeometry, STREAM_WINDOW_CLASS, WindowMode, WindowModeController,
    WindowPlacementSnapshot, WindowSizePreset, WindowTransitionStep, capture_window_placement,
    compute_windowed_bounds, create_rgba_icon, format_stream_window_title,
};
