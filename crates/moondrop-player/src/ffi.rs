//! Safe Rust wrappers around the C11 native bridge (`csrc/bridge.c` + `csrc/video.inl`).
//!
//! Security & ABI invariants:
//! - All upstream C structs, variadic logging, and FFmpeg struct layouts stay on the C side.
//! - Callbacks never unwind across FFI and NEVER run arbitrary blocking closures on protocol
//!   threads: `native_callback_trampoline` only performs bounded non-blocking `try_send` posts.
//! - Native start/stop requires an exclusive process-global `SessionToken` (obtained only via
//!   `ProcessSessionGuard`).
//! - Every FFmpeg entry point (including `PulledVideoUnit::pull` and `NativeD3d11Player::new`)
//!   requires verified `VerifiedMediaRuntime` proof before touching any delay-loaded FFmpeg DLL.
//! - **Final executable link requirement (P-H08)**: Because Rust library `build.rs` linker args
//!   do not propagate `/DELAYLOAD` reliably to downstream binaries, `crates/moondrop-ui/build.rs`
//!   (and any binary shipping `moondrop-player`) MUST emit:
//!   ```text
//!   cargo:rustc-link-lib=delayimp
//!   cargo:rustc-link-arg=/DELAYLOAD:avcodec-63.dll
//!   cargo:rustc-link-arg=/DELAYLOAD:avutil-61.dll
//!   ```

use sha2::{Digest, Sha256};
use std::{
    ffi::{CStr, CString, c_char, c_void},
    fmt,
    mem::{offset_of, size_of},
    net::{IpAddr, SocketAddr},
    os::windows::ffi::OsStrExt,
    path::Path,
    sync::{
        Arc, Mutex, Once, OnceLock,
        atomic::{AtomicU64, Ordering},
        mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TryRecvError, TrySendError},
    },
    thread::{self, JoinHandle, ThreadId},
    time::{Duration, Instant},
};
use windows::{
    Win32::System::LibraryLoader::{
        GetModuleHandleW, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32,
        LoadLibraryExW,
    },
    core::PCWSTR,
};
use zeroize::Zeroize;

pub(crate) type Ptr = *mut c_void;
pub(crate) type Str = *const c_char;
pub(crate) type Callback = extern "C" fn(u64, i32, i32, i32, i32, *const u8, usize);

/// `DR_OK` / `DR_NEED_IDR` constants matching `Limelight.h`.
pub const DR_OK: i32 = 0;
pub const DR_NEED_IDR: i32 = -1;

/// `FRAME_TYPE_*` constants matching `Limelight.h` (N2-16).
pub const FRAME_TYPE_PFRAME: u32 = 0x00;
pub const FRAME_TYPE_IDR: u32 = 0x01;

/// Native bridge error codes.
pub const MD_ERR_ALREADY_ACTIVE: i32 = -702;
pub const MD_ERR_ENDPOINT: i32 = -704;

/// Normalized upstream and generated SHA-256 digests plus the six build-verified policies.
pub fn protocol_patch_manifest() -> &'static str {
    include_str!(concat!(env!("OUT_DIR"), "/protocol-manifest.txt"))
}
pub const MD_ERR_MEDIA_UNVERIFIED: i32 = -900;
pub const MD_ERR_STRICT_ZERO_COPY: i32 = 0x8004_0720u32 as i32;

/// Native `md_present` status codes (P-H10).
pub const MD_PRESENT_NO_FRAME: i32 = 0;
pub const MD_PRESENT_PRESENTED: i32 = 1;
pub const MD_PRESENT_HEADLESS: i32 = 2;
pub const MD_PRESENT_OCCLUDED: i32 = 3;

/// Native `md_resize` status codes (P-H15).
pub const MD_RESIZE_OK: i32 = 0;
pub const MD_RESIZE_BORDERLESS_FALLBACK: i32 = 2;

/// Pairing status constants matching `Limelight.h`.
pub const LI_PS_OK: i32 = 0;
pub const LI_PS_SEND_REQ: i32 = 1;
pub const LI_PS_FAILED: i32 = -1;
pub const LI_PS_INCORRECT_PIN: i32 = -2;
pub const LI_PS_CRYPTO_ERROR: i32 = -3;
pub const LI_PS_INVALID_RESP: i32 = -4;
pub const LI_PS_MISSING_RESP: i32 = -5;
pub const LI_PS_ALREADY_IN_PROGRESS: i32 = -6;
pub const LI_PS_SERVER_ERROR: i32 = -7;
pub const LI_PS_SERVER_ID_MISMATCH: i32 = -8;

/// Server identity status constants matching `Limelight.h`.
pub const LI_SID_OK: i32 = 0;
pub const LI_SID_VERIFY_TRUST: i32 = 1;

/// Keyboard modifier flags matching `Limelight.h`.
pub const MODIFIER_SHIFT: u8 = 0x01;
pub const MODIFIER_CTRL: u8 = 0x02;
pub const MODIFIER_ALT: u8 = 0x04;
pub const MODIFIER_META: u8 = 0x08;
pub const MODIFIER_EXTENDED: u8 = 0x10;

/// Expected SHA-256 digests of the pinned FFmpeg 9.1 LGPL runtime DLLs.
pub const FFMPEG_RUNTIME_SHA256: [(&str, &str); 3] = [
    (
        "avutil-61.dll",
        "d163d27fb78d4d1c820da3f2604590bfc384328b5ec0cbec5b8751fcb4862b50",
    ),
    (
        "swresample-7.dll",
        "8621d32e6aa38ae1f70b096ed66fc3f22c6fe60bb6a8eacbe4d176e8890eaa64",
    ),
    (
        "avcodec-63.dll",
        "ec48b8bc62f6e9b2bb96b59d805a6e8bc6af82fd26b8d04e87d5bdb49fcc6307",
    ),
];

/// Bounded FFI event channel capacities (P-H04).
pub const NATIVE_CONTROL_CHANNEL_CAP: usize = 256;
pub const NATIVE_AUDIO_CHANNEL_CAP: usize = 128;

#[repr(C)]
pub(crate) struct Start {
    pub address: Str,
    pub version: Str,
    pub gfe: Str,
    pub url: Str,
    pub scm: u32,
    pub format: u32,
    pub width: u32,
    pub height: u32,
    pub fps: u32,
    pub kbps: u32,
    pub hz100: u32,
    pub space: u32,
    pub range: u32,
    pub remote: u32,
    pub hdr10: u32,
    pub dynamic_range_mode: u32,
    pub packet_size: u32,
    pub key: [u8; 16],
    pub iv: [u8; 16],
    pub generation: u64,
}

#[repr(C)]
#[derive(Default)]
pub(crate) struct Request {
    pub path: Str,
    pub query: Str,
    pub pin: Str,
    pub content_type: Str,
    pub body: *const u8,
    pub length: usize,
    pub timeout: u32,
    pub https: u32,
}

#[repr(C)]
#[derive(Default)]
pub(crate) struct Unit {
    pub handle: Ptr,
    pub bytes: *mut u8,
    pub length: i32,
    pub number: i32,
    pub pts: u64,
    pub receive: u64,
    pub queued: u64,
    pub rtp: u32,
    pub hdr: u32,
    pub space: u32,
    pub frame_type: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct VideoConfigRaw {
    pub width: u32,
    pub height: u32,
    pub format: u32,
    pub hardware: u32,
    pub strict: u32,
    pub strict_zero_copy: u32,
    pub hdr: u32,
    pub space: u32,
    pub full: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub direct: u64,
    pub copies: u64,
    pub uploads: u64,
    pub presents: u64,
    pub skipped: u64,
    pub pts: i64,
    pub last_slice: u32,
    pub last_path: u32,
    pub removed: i32,
    pub vp_x: i32,
    pub vp_y: i32,
    pub vp_w: i32,
    pub vp_h: i32,
    pub client_w: u32,
    pub client_h: u32,
    pub unexpected_pq: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HdrMetaRaw {
    pub primary_x: [u16; 3],
    pub primary_y: [u16; 3],
    pub white_x: u16,
    pub white_y: u16,
    pub max_display_nits: u16,
    pub min_display_0001_nits: u16,
    pub max_cll: u16,
    pub max_fall: u16,
    pub max_full_frame_nits: u16,
    pub hdr_active: u16,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CodecCapsRaw {
    pub h264_hw: u32,
    pub hevc_hw: u32,
    pub hevc_main10_hw: u32,
    pub av1_hw: u32,
    pub libdav1d: u32,
    pub h264_sw: u32,
    pub hevc_sw: u32,
    pub av1_sw: u32,
}

/// Zeroizing C-string buffer guaranteeing sensitive pairing/session strings are scrubbed on Drop (P-M06).
struct ZeroizingCString {
    bytes: Vec<u8>,
}

impl ZeroizingCString {
    fn new(s: &str) -> Result<Self, String> {
        if s.as_bytes().contains(&0) {
            return Err("interior NUL byte in sensitive FFI string".into());
        }
        let mut bytes = Vec::with_capacity(s.len() + 1);
        bytes.extend_from_slice(s.as_bytes());
        bytes.push(0);
        Ok(Self { bytes })
    }

    fn as_ptr(&self) -> Str {
        self.bytes.as_ptr() as Str
    }
}

impl Drop for ZeroizingCString {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

unsafe extern "C" {
    pub(crate) fn md_init();
    pub(crate) fn md_mark_media_verified();
    #[cfg(test)]
    pub(crate) fn md_is_media_verified() -> i32;
    fn md_set_endpoint_negotiated_hook(cb: Option<EndpointCallback>, ctx: Ptr);
    pub(crate) fn md_start(s: *const Start, cb: Callback) -> i32;
    pub(crate) fn md_stop(expected_generation: u64) -> i32;
    pub(crate) fn md_begin_pull_stop(generation: u64) -> i32;
    pub(crate) fn md_interrupt(generation: u64) -> i32;

    pub(crate) fn md_query() -> Str;
    pub(crate) fn md_stage_name(stage: i32) -> Str;
    pub(crate) fn md_host_feature_flags() -> u32;
    pub(crate) fn md_hdr_metadata(out: *mut HdrMetaRaw) -> i32;
    pub(crate) fn md_key() -> Ptr;
    pub(crate) fn md_pem(p: Ptr, key: i32) -> Str;
    pub(crate) fn md_free_key(p: Ptr);
    pub(crate) fn md_pin() -> *mut c_char;
    pub(crate) fn md_free_pin(p: *mut c_char);
    pub(crate) fn md_pair(
        pin: Str,
        cert: Str,
        sign: unsafe extern "C" fn(Ptr, *const u8, usize, *mut u8, usize) -> i32,
        active: unsafe extern "C" fn(Ptr) -> i32,
        sign_ctx: Ptr,
        uid: Str,
        version: Str,
        id: Str,
        host: Str,
        port: u16,
    ) -> Ptr;
    pub(crate) fn md_pair_free(p: Ptr);
    pub(crate) fn md_next(
        p: Ptr,
        req: *mut Request,
        owner: *mut Ptr,
        bytes: *const u8,
        len: usize,
    ) -> i32;
    pub(crate) fn md_request_free(p: Ptr);
    pub(crate) fn md_server_id_from_cert(
        cert_pem: Str,
        address: Str,
        https_port: u16,
        out_buf: *mut c_char,
        out_cap: usize,
    ) -> i32;
    pub(crate) fn md_input(kind: i32, a: i32, b: i32, c: i32, d: i32) -> i32;
    pub(crate) fn md_pad(
        slot: u8,
        mask: u16,
        buttons: u16,
        lt: u8,
        rt: u8,
        axis: *const i16,
    ) -> i32;
    pub(crate) fn md_take(u: *mut Unit, wait: i32) -> i32;
    pub(crate) fn md_finish(u: *mut Unit, status: i32);
    pub(crate) fn LiRequestIdrFrame();
    pub(crate) fn LiGetEstimatedRttInfo(rtt: *mut u32, var: *mut u32) -> bool;
    fn md_versions() -> i32;
    fn md_query_output_hdr(monitor: Ptr, luid: *mut u64) -> i32;
    fn md_codec_probe_for_luid(luid: u64, out: *mut CodecCapsRaw);
    fn md_abi(len: *mut usize) -> *const usize;
    pub(crate) fn md_create(
        hwnd: Ptr,
        luid: u64,
        cfg: *const VideoConfigRaw,
        status: *mut i32,
    ) -> Ptr;
    pub(crate) fn md_destroy(player: Ptr);
    pub(crate) fn md_decode(
        player: Ptr,
        data: *const u8,
        size: i32,
        pts: i64,
        stats: *mut Stats,
    ) -> i32;
    pub(crate) fn md_resize(player: Ptr, mode: i32) -> i32;
    pub(crate) fn md_hdr_status(player: Ptr) -> i32;
    pub(crate) fn md_set_hdr_metadata(player: Ptr, meta: *const HdrMetaRaw) -> i32;
    pub(crate) fn md_present(
        player: Ptr,
        stats: *mut Stats,
        overlay: Option<extern "C" fn(Ptr, Ptr, Ptr)>,
        user: Ptr,
    ) -> i32;
    #[cfg(any(test, feature = "gpu-test-readback"))]
    pub(crate) fn md_pixel(
        layout: u32,
        space: u32,
        full: u32,
        y: u32,
        u: u32,
        v: u32,
        out: *mut f32,
    ) -> i32;
    #[cfg(any(test, feature = "gpu-test-readback"))]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn md_render_pattern(
        layout: u32,
        space: u32,
        full: u32,
        color_mode: u32,
        tex_w: u32,
        tex_h: u32,
        crop_x: u32,
        crop_y: u32,
        vis_w: u32,
        vis_h: u32,
        p0: *const u8,
        s0: u32,
        p1: *const u8,
        s1: u32,
        p2: *const u8,
        s2: u32,
        out_rgba: *mut f32,
    ) -> i32;
    #[cfg(test)]
    pub(crate) fn md_test_drop_rtv(player: Ptr);
    #[cfg(test)]
    fn md_drain_pulls(count: *mut i32, wake: extern "C" fn());
    #[cfg(test)]
    pub(crate) fn md_test_install_sink(generation: u64, cb: Option<Callback>);
    #[cfg(test)]
    pub(crate) fn md_test_inject_audio_callback(p: *const c_char, n: i32);
    #[cfg(test)]
    pub(crate) fn md_test_inject_terminated_with_gen(frozen_gen: u64, err: i32);
}

/// Verifies Rust `#[repr(C)]` PODs and pinned upstream C struct `sizeof`/`offsetof` invariants.
pub fn abi_valid() -> bool {
    let mut len = 0usize;
    let data = unsafe { md_abi(&mut len) };
    if data.is_null() {
        return false;
    }
    let expected = [
        size_of::<Start>(),
        offset_of!(Start, packet_size),
        size_of::<Start>(),
        offset_of!(Start, key),
        size_of::<Start>(),
        offset_of!(Start, generation),
        size_of::<LocalEndpointRaw>(),
        offset_of!(LocalEndpointRaw, port),
        size_of::<LocalEndpointRaw>(),
        offset_of!(LocalEndpointRaw, use_override),
        size_of::<Request>(),
        offset_of!(Request, body),
        size_of::<Request>(),
        offset_of!(Request, https),
        size_of::<Unit>(),
        offset_of!(Unit, pts),
        size_of::<Unit>(),
        offset_of!(Unit, space),
        size_of::<Unit>(),
        offset_of!(Unit, frame_type),
        size_of::<VideoConfigRaw>(),
        offset_of!(VideoConfigRaw, full),
        size_of::<Stats>(),
        offset_of!(Stats, unexpected_pq),
        size_of::<HdrMetaRaw>(),
        offset_of!(HdrMetaRaw, hdr_active),
        size_of::<CodecCapsRaw>(),
        offset_of!(CodecCapsRaw, hevc_main10_hw),
        size_of::<CodecCapsRaw>(),
        offset_of!(CodecCapsRaw, av1_sw),
        // Pinned upstream C structs from MSVC x64 ABI probe (patches/player/native-dependencies.json)
        80,
        44, // STREAM_CONFIGURATION.encryptionFlags
        64,
        48, // DECODE_UNIT.bufferList
        64,
        56, // HTTP_REQUEST_DATA.postBodyLength
        424,
        360, // AVFrame.crop_left
        64,
        0, // AVD3D11VADeviceContext.device
        24,
        8, // AVD3D11VAFramesContext.BindFlags
    ];
    len == expected.len() && unsafe { std::slice::from_raw_parts(data, len) } == expected
}

/// Installs the sanitized `moonlight-common-c` logging callback once per process.
pub fn init_protocol() {
    static INIT: Once = Once::new();
    INIT.call_once(|| unsafe { md_init() });
}

/// Returns the upstream launch query suffix (e.g. `&corever=1`).
pub fn core_query() -> &'static str {
    let ptr = unsafe { md_query() };
    if ptr.is_null() {
        return "";
    }
    unsafe { CStr::from_ptr(ptr) }.to_str().unwrap_or_default()
}

/// Returns the human-readable `moonlight-common-c` stage name.
pub fn stage_name(stage: i32) -> &'static str {
    let ptr = unsafe { md_stage_name(stage) };
    if ptr.is_null() {
        return "unknown";
    }
    unsafe { CStr::from_ptr(ptr) }.to_str().unwrap_or("unknown")
}

/// Returns host feature flags reported by `LiGetHostFeatureFlags`.
pub fn host_feature_flags() -> u32 {
    unsafe { md_host_feature_flags() }
}

/// Queries the host HDR mode and mastering display metadata from `moonlight-common-c`.
pub fn query_host_hdr_metadata() -> Option<HdrMetaRaw> {
    let mut raw = HdrMetaRaw::default();
    let rc = unsafe { md_hdr_metadata(&mut raw) };
    if rc > 0 { Some(raw) } else { None }
}

/// Proof token demonstrating FFmpeg 9.1 DLLs passed ABI, SHA-256, safe `LoadLibraryExW`, and
/// runtime version checks (P-H08). Cannot be constructed outside `load_media_verified()`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedMediaRuntime {
    _sealed: (),
}

/// Structured error for verified FFmpeg runtime loading so hash mismatches always fail closed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MediaLoadError {
    AbiMismatch,
    MissingFile {
        dll: String,
        detail: String,
    },
    HashMismatch {
        dll: String,
        expected: String,
        actual: String,
    },
    LoadFailed {
        dll: String,
        detail: String,
    },
    VersionMismatch,
}

impl fmt::Display for MediaLoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

/// Verifies SHA-256 hashes of the pinned FFmpeg runtime DLLs in `dir`, preloads them with
/// `LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32`, checks `avcodec_version()`
/// / `avutil_version()`, and unlocks the C-side media verification gate (`md_mark_media_verified`).
pub fn load_media_from_dir_strict(dir: &Path) -> Result<VerifiedMediaRuntime, MediaLoadError> {
    if !abi_valid() {
        return Err(MediaLoadError::AbiMismatch);
    }
    let mut verified_paths = Vec::with_capacity(FFMPEG_RUNTIME_SHA256.len());
    let mut missing = None;
    for (dll, want_hash) in FFMPEG_RUNTIME_SHA256 {
        let path = dir.join(dll);
        let bytes = match std::fs::read(&path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // A missing dependency must not hide a tampered sibling.
                missing.get_or_insert_with(|| MediaLoadError::MissingFile {
                    dll: dll.to_owned(),
                    detail: format!("{}: {e}", path.display()),
                });
                continue;
            }
            Err(e) => {
                return Err(MediaLoadError::LoadFailed {
                    dll: dll.to_owned(),
                    detail: format!("{}: {e}", path.display()),
                });
            }
        };
        let actual = format!("{:x}", Sha256::digest(&bytes));
        if actual != want_hash {
            return Err(MediaLoadError::HashMismatch {
                dll: dll.to_owned(),
                expected: want_hash.to_owned(),
                actual,
            });
        }
        verified_paths.push((dll, path));
    }
    if let Some(err) = missing {
        return Err(err);
    }
    for (dll, path) in verified_paths {
        let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
        // Retain the LoadLibraryExW reference for the process lifetime. MSVC delayimp
        // loads by basename, which consults the loaded-module list before searching disk.
        let module = unsafe {
            LoadLibraryExW(
                PCWSTR(wide.as_ptr()),
                None,
                LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        }
        .map_err(|e| MediaLoadError::LoadFailed {
            dll: dll.to_owned(),
            detail: format!("LoadLibraryExW({}): {e}", path.display()),
        })?;
        let name: Vec<u16> = dll.encode_utf16().chain([0]).collect();
        if unsafe { GetModuleHandleW(PCWSTR(name.as_ptr())) }.ok() != Some(module) {
            return Err(MediaLoadError::LoadFailed {
                dll: dll.to_owned(),
                detail: format!("loaded module does not match {}", path.display()),
            });
        }
    }
    if unsafe { md_versions() } == 0 {
        return Err(MediaLoadError::VersionMismatch);
    }
    unsafe { md_mark_media_verified() };
    Ok(VerifiedMediaRuntime { _sealed: () })
}

/// Only absence permits trying another complete set. Preserve the primary diagnostic.
fn load_media_from_candidates<'a>(
    primary: &Path,
    alternatives: impl IntoIterator<Item = &'a Path>,
) -> Result<VerifiedMediaRuntime, MediaLoadError> {
    let first_missing = match load_media_from_dir_strict(primary) {
        Err(err @ MediaLoadError::MissingFile { .. }) => err,
        result => return result,
    };
    for dir in alternatives {
        match load_media_from_dir_strict(dir) {
            Err(MediaLoadError::MissingFile { .. }) => continue,
            result => return result,
        }
    }
    Err(first_missing)
}

/// Compatibility entry point for callers with a single optional fallback.
pub fn load_media_with_optional_fallback(
    primary_dir: &Path,
    fallback_dir: Option<&Path>,
) -> Result<VerifiedMediaRuntime, MediaLoadError> {
    load_media_from_candidates(primary_dir, fallback_dir)
}

pub fn load_media_from_dir(dir: &Path) -> Result<VerifiedMediaRuntime, String> {
    load_media_from_dir_strict(dir).map_err(|e| e.to_string())
}

/// Loads and verifies FFmpeg runtime DLLs once per process, returning the proof token `VerifiedMediaRuntime`.
/// Non-test builds NEVER reference build-time `OUT_DIR` and always fail closed on hash mismatch.
pub fn load_media_verified() -> Result<VerifiedMediaRuntime, MediaLoadError> {
    static READY: Mutex<Option<VerifiedMediaRuntime>> = Mutex::new(None);
    let mut ready = READY.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(runtime) = *ready {
        return Ok(runtime);
    }
    let exe = std::env::current_exe().map_err(|e| MediaLoadError::LoadFailed {
        dll: "current_exe".into(),
        detail: e.to_string(),
    })?;
    let dir = exe.parent().ok_or_else(|| MediaLoadError::LoadFailed {
        dll: "current_exe".into(),
        detail: "executable parent directory missing".into(),
    })?;
    let primary = dir.join("runtime").join("media");
    let alternatives = std::iter::once(dir);
    #[cfg(test)]
    let alternatives = alternatives.chain(option_env!("OUT_DIR").map(Path::new));
    let runtime = load_media_from_candidates(&primary, alternatives)?;
    *ready = Some(runtime);
    Ok(runtime)
}

/// Compatibility helper returning `Ok(())` once `VerifiedMediaRuntime` is established.
pub fn load_media() -> Result<(), String> {
    load_media_verified().map(|_| ()).map_err(|e| e.to_string())
}

/// Probes actual FFmpeg decoder and D3D11VA hardware config capabilities from verified DLLs.
pub fn probe_ffmpeg_codecs() -> Result<CodecCapsRaw, String> {
    probe_ffmpeg_codecs_for_luid(0)
}

pub(crate) fn query_output_hdr(monitor: u64) -> Result<(u64, bool), i32> {
    let mut luid = 0;
    let rc = unsafe { md_query_output_hdr(monitor as Ptr, &mut luid) };
    if rc < 0 || luid == 0 {
        Err(rc)
    } else {
        Ok((luid, rc == 1))
    }
}

pub(crate) fn probe_ffmpeg_codecs_for_luid(luid: u64) -> Result<CodecCapsRaw, String> {
    let _rt = load_media_verified().map_err(|e| e.to_string())?;
    let mut caps = CodecCapsRaw::default();
    unsafe { md_codec_probe_for_luid(luid, &mut caps) };
    Ok(caps)
}

/// Safe RAII wrapper for `LiGenerateClientKeyPair` (`RSA 2048`, `CN=MoonDrop`).
pub struct ClientKeyPair {
    ptr: Ptr,
}

unsafe impl Send for ClientKeyPair {}
unsafe impl Sync for ClientKeyPair {}

impl ClientKeyPair {
    pub fn generate_rsa2048_moondrop() -> Result<Self, String> {
        init_protocol();
        let ptr = unsafe { md_key() };
        if ptr.is_null() {
            return Err("LiGenerateClientKeyPair failed".into());
        }
        Ok(Self { ptr })
    }

    pub fn cert_pem(&self) -> Result<&str, String> {
        let p = unsafe { md_pem(self.ptr, 0) };
        if p.is_null() {
            return Err("client cert PEM null".into());
        }
        unsafe { CStr::from_ptr(p) }
            .to_str()
            .map_err(|e| e.to_string())
    }

    pub fn key_pem(&self) -> Result<&str, String> {
        let p = unsafe { md_pem(self.ptr, 1) };
        if p.is_null() {
            return Err("client key PEM null".into());
        }
        unsafe { CStr::from_ptr(p) }
            .to_str()
            .map_err(|e| e.to_string())
    }
}

impl fmt::Debug for ClientKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientKeyPair")
            .field("cn", &"MoonDrop")
            .field("private_key", &"<redacted>")
            .finish()
    }
}

impl Drop for ClientKeyPair {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            unsafe { md_free_key(self.ptr) };
            self.ptr = std::ptr::null_mut();
        }
    }
}

/// Safe RAII wrapper for `LiGeneratePairingPin`.
pub struct PairingPin {
    ptr: *mut c_char,
}

unsafe impl Send for PairingPin {}

impl PairingPin {
    pub fn generate() -> Result<Self, String> {
        init_protocol();
        let ptr = unsafe { md_pin() };
        if ptr.is_null() {
            return Err("LiGeneratePairingPin failed".into());
        }
        Ok(Self { ptr })
    }

    pub fn as_str(&self) -> &str {
        unsafe { CStr::from_ptr(self.ptr) }
            .to_str()
            .unwrap_or_default()
    }
}

impl fmt::Debug for PairingPin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PairingPin(<redacted>)")
    }
}

impl Drop for PairingPin {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            unsafe {
                let len = CStr::from_ptr(self.ptr).to_bytes().len();
                for i in 0..len {
                    std::ptr::write_volatile(self.ptr.add(i), 0);
                }
                md_free_pin(self.ptr);
            }
            self.ptr = std::ptr::null_mut();
        }
    }
}

/// Owned copy of one `HTTP_REQUEST_DATA` step emitted by `LiNextPairingStep`.
#[derive(Clone)]
pub struct PairingHttpRequest {
    pub path: String,
    pub query: String,
    pub use_https: bool,
    pub unverified_cert_pem: Option<String>,
    pub timeout_ms: u32,
    pub content_type: Option<String>,
    pub post_body: Option<Vec<u8>>,
}

impl fmt::Debug for PairingHttpRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PairingHttpRequest")
            .field("path", &self.path)
            .field("use_https", &self.use_https)
            .field("has_pinned_cert", &self.unverified_cert_pem.is_some())
            .field("timeout_ms", &self.timeout_ms)
            .field("has_body", &self.post_body.is_some())
            .finish()
    }
}

/// Outcome of one `LiNextPairingStep` transition.
#[derive(Debug)]
pub enum PairingStep {
    Completed,
    SendRequest(PairingHttpRequest),
    Failed(i32),
}

struct PairSignerContext {
    signer: Arc<dyn crate::nvhttp::ExternalPairingSigner>,
    public: openssl::pkey::PKey<openssl::pkey::Public>,
}

unsafe extern "C" fn pairing_active(ctx: Ptr) -> i32 {
    std::panic::catch_unwind(|| {
        unsafe { &*ctx.cast::<PairSignerContext>() }
            .signer
            .is_active()
    })
    .unwrap_or(false)
    .into()
}

// No allocation crosses CRT boundaries. The native context owns the output buffer.
// Verify the exact algorithm locally too: upstream accepts several fallback digests.
unsafe extern "C" fn sign_pairing_secret(
    ctx: Ptr,
    data: *const u8,
    len: usize,
    out: *mut u8,
    capacity: usize,
) -> i32 {
    let signed = std::panic::catch_unwind(|| -> Option<()> {
        if len != 16 || capacity != 256 {
            return None;
        }
        let context = unsafe { &*ctx.cast::<PairSignerContext>() };
        let secret = unsafe { std::slice::from_raw_parts(data, len) };
        let signature = zeroize::Zeroizing::new(context.signer.sign_sha256_pkcs1v15(secret).ok()?);
        if signature.len() != capacity {
            return None;
        }
        let mut verifier =
            openssl::sign::Verifier::new(openssl::hash::MessageDigest::sha256(), &context.public)
                .ok()?;
        verifier
            .set_rsa_padding(openssl::rsa::Padding::PKCS1)
            .ok()?;
        if !verifier.verify_oneshot(&signature, secret).ok()? {
            return None;
        }
        unsafe { std::ptr::copy_nonoverlapping(signature.as_ptr(), out, capacity) };
        Some(())
    });
    if matches!(signed, Ok(Some(()))) {
        0
    } else {
        LI_PS_CRYPTO_ERROR
    }
}

/// Safe RAII wrapper for `PPAIRING_CONTEXT` with zeroizing sensitive C-string storage (P-M06)
/// and mandatory `expected_server_id` enforcement (P-H01).
pub struct NativePairingContext {
    ptr: Ptr,
    _backing: Vec<ZeroizingCString>,
    // Stable allocation borrowed by C until md_pair_free returns.
    _signer: Box<PairSignerContext>,
}

unsafe impl Send for NativePairingContext {}

impl NativePairingContext {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        pin: &str,
        cert_pem: &str,
        key_pem: &str,
        unique_id: Option<&str>,
        app_version: Option<&str>,
        expected_server_id: &str,
        server_address: Option<&str>,
        https_port: u16,
    ) -> Result<Self, String> {
        let signer =
            crate::nvhttp::PemPairingSigner::new(cert_pem, key_pem).map_err(|e| e.to_string())?;
        Self::new_with_signer(
            pin,
            Arc::new(signer),
            unique_id,
            app_version,
            expected_server_id,
            server_address,
            https_port,
        )
    }

    pub fn new_with_signer(
        pin: &str,
        signer: Arc<dyn crate::nvhttp::ExternalPairingSigner>,
        unique_id: Option<&str>,
        app_version: Option<&str>,
        expected_server_id: &str,
        server_address: Option<&str>,
        https_port: u16,
    ) -> Result<Self, String> {
        init_protocol();
        if expected_server_id.trim().is_empty() {
            return Err("expected_server_id is required and must be non-empty".into());
        }
        let mut backing = Vec::with_capacity(7);
        let push_cstr = |s: &str, v: &mut Vec<ZeroizingCString>| -> Result<Str, String> {
            let cs = ZeroizingCString::new(s)?;
            let p = cs.as_ptr();
            v.push(cs);
            Ok(p)
        };
        let push_opt = |opt: Option<&str>, v: &mut Vec<ZeroizingCString>| -> Result<Str, String> {
            match opt {
                Some(s) => push_cstr(s, v),
                None => Ok(std::ptr::null()),
            }
        };
        let pin_p = push_cstr(pin, &mut backing)?;
        let cert_pem = signer.certificate_pem();
        let cert_p = push_cstr(cert_pem, &mut backing)?;
        if !signer.is_active() {
            return Err("pair interrupted".into());
        }
        let public = crate::nvhttp::pairing_public_key(cert_pem).map_err(|e| e.to_string())?;
        let mut context = Box::new(PairSignerContext { signer, public });
        let uid_p = push_opt(unique_id, &mut backing)?;
        let ver_p = push_opt(app_version, &mut backing)?;
        let sid_p = push_cstr(expected_server_id.trim(), &mut backing)?;
        let host_p = push_opt(server_address, &mut backing)?;

        let ptr = unsafe {
            md_pair(
                pin_p,
                cert_p,
                sign_pairing_secret,
                pairing_active,
                std::ptr::from_mut(&mut *context).cast(),
                uid_p,
                ver_p,
                sid_p,
                host_p,
                https_port,
            )
        };
        if ptr.is_null() {
            return Err("LiAllocatePairingContext returned null".into());
        }
        Ok(Self {
            ptr,
            _backing: backing,
            _signer: context,
        })
    }

    pub fn next_step(&mut self, prev_response: Option<&[u8]>) -> PairingStep {
        let mut view = Request::default();
        let mut owner: Ptr = std::ptr::null_mut();
        let (bytes_ptr, bytes_len) = match prev_response {
            Some(b) => (b.as_ptr(), b.len()),
            None => (std::ptr::null(), 0),
        };
        let status = unsafe { md_next(self.ptr, &mut view, &mut owner, bytes_ptr, bytes_len) };
        let result = if status == LI_PS_OK {
            PairingStep::Completed
        } else if status == LI_PS_SEND_REQ && !owner.is_null() {
            let to_str = |p: Str| -> String {
                if p.is_null() {
                    String::new()
                } else {
                    unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned()
                }
            };
            let to_opt = |p: Str| -> Option<String> {
                if p.is_null() {
                    None
                } else {
                    Some(unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned())
                }
            };
            let post_body = if !view.body.is_null() && view.length > 0 {
                Some(unsafe { std::slice::from_raw_parts(view.body, view.length) }.to_vec())
            } else {
                None
            };
            PairingStep::SendRequest(PairingHttpRequest {
                path: to_str(view.path),
                query: to_str(view.query),
                use_https: view.https != 0,
                unverified_cert_pem: to_opt(view.pin),
                timeout_ms: view.timeout,
                content_type: to_opt(view.content_type),
                post_body,
            })
        } else {
            PairingStep::Failed(status)
        };
        if !owner.is_null() {
            unsafe { md_request_free(owner) };
        }
        result
    }
}

impl Drop for NativePairingContext {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            unsafe { md_pair_free(self.ptr) };
            self.ptr = std::ptr::null_mut();
        }
    }
}

/// Server identity classification from `LiComputeServerIdentityFromCert`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerIdentityTrust {
    SelfSignedSpki,
    CaIssuedVerifyTrust,
}

/// Computes `spki-...` or `ca-...` deterministic server ID from a PEM certificate chain.
pub fn compute_server_identity_from_cert(
    cert_pem: &str,
    address: Option<&str>,
    https_port: u16,
) -> Result<(ServerIdentityTrust, String), i32> {
    init_protocol();
    let cert_c = CString::new(cert_pem).map_err(|_| -1)?;
    let addr_c = match address {
        Some(a) => Some(CString::new(a).map_err(|_| -1)?),
        None => None,
    };
    let mut buf = [0u8; 256];
    let rc = unsafe {
        md_server_id_from_cert(
            cert_c.as_ptr(),
            addr_c.as_ref().map_or(std::ptr::null(), |c| c.as_ptr()),
            https_port,
            buf.as_mut_ptr() as *mut c_char,
            buf.len(),
        )
    };
    if rc < 0 {
        return Err(rc);
    }
    let id = unsafe { CStr::from_ptr(buf.as_ptr() as *const c_char) }
        .to_string_lossy()
        .into_owned();
    let trust = if rc == LI_SID_VERIFY_TRUST {
        ServerIdentityTrust::CaIssuedVerifyTrust
    } else {
        ServerIdentityTrust::SelfSignedSpki
    };
    Ok((trust, id))
}

/// Generation-tagged event emitted by `moonlight-common-c` callbacks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NativeEvent {
    StageStarting(i32),
    StageComplete(i32),
    StageFailed {
        stage: i32,
        error: i32,
    },
    ConnectionStarted,
    ConnectionTerminated(i32),
    ConnectionStatus(i32),
    Rumble {
        controller: u16,
        low: u16,
        high: u16,
    },
    RumbleTriggers {
        controller: u16,
        left: u16,
        right: u16,
    },
    HdrMode(bool),
    VideoSetup {
        format: u32,
        width: u32,
        height: u32,
        fps: u32,
    },
    VideoStart,
    VideoStop,
    AudioSetup {
        samples_per_frame: u32,
        sample_rate: u32,
        channels: u32,
    },
    AudioPacket(Vec<u8>),
    /// P-H17: Explicitly emitted on `decodeAndPlaySample(NULL, 0)` preserving audio stream order.
    AudioPacketLost,
}

type EventSink = Arc<dyn Fn(u64, NativeEvent) + Send + Sync>;

/// Strictly bounded, non-blocking FFI event ingress (P-H04).
struct ActiveEventChannel {
    generation: u64,
    control_tx: SyncSender<(u64, NativeEvent)>,
    audio_tx: SyncSender<(u64, NativeEvent)>,
    dropped_control: Arc<AtomicU64>,
    dropped_audio: Arc<AtomicU64>,
}

struct DispatcherSlot {
    generation: u64,
    thread_id: ThreadId,
    handle: Option<JoinHandle<()>>,
}

static EVENT_CHANNEL: OnceLock<Mutex<Option<Arc<ActiveEventChannel>>>> = OnceLock::new();
static DISPATCHER_SLOT: OnceLock<Mutex<Option<DispatcherSlot>>> = OnceLock::new();

fn channel_cell() -> &'static Mutex<Option<Arc<ActiveEventChannel>>> {
    EVENT_CHANNEL.get_or_init(|| Mutex::new(None))
}

fn dispatcher_cell() -> &'static Mutex<Option<DispatcherSlot>> {
    DISPATCHER_SLOT.get_or_init(|| Mutex::new(None))
}

/// Non-blocking bounded event receiver returned by `start_native_connection_channel` (P-H04).
pub struct NativeEventReceiver {
    generation: u64,
    control_rx: Receiver<(u64, NativeEvent)>,
    audio_rx: Receiver<(u64, NativeEvent)>,
    dropped_control: Arc<AtomicU64>,
    dropped_audio: Arc<AtomicU64>,
}

impl NativeEventReceiver {
    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn try_recv_control(&self) -> Result<(u64, NativeEvent), TryRecvError> {
        self.control_rx.try_recv()
    }

    pub fn recv_control_timeout(
        &self,
        timeout: Duration,
    ) -> Result<(u64, NativeEvent), RecvTimeoutError> {
        self.control_rx.recv_timeout(timeout)
    }

    pub fn try_recv_audio(&self) -> Result<(u64, NativeEvent), TryRecvError> {
        self.audio_rx.try_recv()
    }

    pub fn recv_audio_timeout(
        &self,
        timeout: Duration,
    ) -> Result<(u64, NativeEvent), RecvTimeoutError> {
        self.audio_rx.recv_timeout(timeout)
    }

    pub fn dropped_control_events(&self) -> u64 {
        self.dropped_control.load(Ordering::Acquire)
    }

    pub fn dropped_audio_events(&self) -> u64 {
        self.dropped_audio.load(Ordering::Acquire)
    }

    /// Splits into independent control and audio receivers for dedicated control & audio threads.
    #[allow(clippy::type_complexity)]
    pub fn split(self) -> (Receiver<(u64, NativeEvent)>, Receiver<(u64, NativeEvent)>) {
        (self.control_rx, self.audio_rx)
    }
}

fn install_event_channel(generation: u64) -> Result<NativeEventReceiver, i32> {
    let mut guard = channel_cell().lock().map_err(|_| MD_ERR_ALREADY_ACTIVE)?;
    // P-H03: NEVER overwrite an active channel/sink!
    if guard.is_some() {
        return Err(MD_ERR_ALREADY_ACTIVE);
    }
    let (control_tx, control_rx) = mpsc::sync_channel(NATIVE_CONTROL_CHANNEL_CAP);
    let (audio_tx, audio_rx) = mpsc::sync_channel(NATIVE_AUDIO_CHANNEL_CAP);
    let dropped_control = Arc::new(AtomicU64::new(0));
    let dropped_audio = Arc::new(AtomicU64::new(0));
    *guard = Some(Arc::new(ActiveEventChannel {
        generation,
        control_tx,
        audio_tx,
        dropped_control: Arc::clone(&dropped_control),
        dropped_audio: Arc::clone(&dropped_audio),
    }));
    Ok(NativeEventReceiver {
        generation,
        control_rx,
        audio_rx,
        dropped_control,
        dropped_audio,
    })
}

fn clear_event_channel(generation: u64) {
    if let Ok(mut guard) = channel_cell().lock()
        && guard.as_ref().is_some_and(|c| c.generation == generation)
    {
        *guard = None;
    }
}

fn finish_dispatcher(generation: u64) {
    let slot = if let Ok(mut guard) = dispatcher_cell().lock() {
        if guard.as_ref().is_some_and(|s| s.generation == generation) {
            guard.take()
        } else {
            None
        }
    } else {
        None
    };
    if let Some(mut s) = slot
        && let Some(h) = s.handle.take()
        && s.thread_id != thread::current().id()
    {
        let _ = h.join();
    }
}

/// Panic-safe `extern "C"` callback trampoline (P-H04 / P-H17):
/// - NEVER executes arbitrary user closures on protocol threads!
/// - Strictly posts bounded non-blocking `try_send` events into control/audio queues.
/// - Drops stale generations unconditionally.
pub(crate) extern "C" fn native_callback_trampoline(
    generation: u64,
    kind: i32,
    a: i32,
    b: i32,
    c: i32,
    data: *const u8,
    len: usize,
) {
    let _ = std::panic::catch_unwind(|| {
        let chan = {
            let Ok(guard) = channel_cell().lock() else {
                return;
            };
            match guard.as_ref() {
                Some(ch) if ch.generation == generation => Some(Arc::clone(ch)),
                _ => None,
            }
        };
        let Some(chan) = chan else {
            return;
        };
        let (is_audio, event) = match kind {
            1 => (false, NativeEvent::StageStarting(a)),
            2 => (false, NativeEvent::StageComplete(a)),
            3 => (false, NativeEvent::StageFailed { stage: a, error: b }),
            4 => (false, NativeEvent::ConnectionTerminated(a)),
            5 => (
                false,
                NativeEvent::Rumble {
                    controller: a as u16,
                    low: b as u16,
                    high: c as u16,
                },
            ),
            6 => (
                false,
                NativeEvent::RumbleTriggers {
                    controller: a as u16,
                    left: b as u16,
                    right: c as u16,
                },
            ),
            7 => (false, NativeEvent::HdrMode(a != 0)),
            8 => (
                false,
                NativeEvent::VideoSetup {
                    format: a as u32,
                    width: b as u32,
                    height: ((c as u32) >> 16) & 0xFFFF,
                    fps: (c as u32) & 0xFFFF,
                },
            ),
            9 => (false, NativeEvent::VideoStart),
            10 => (false, NativeEvent::VideoStop),
            11 => (
                false,
                NativeEvent::AudioSetup {
                    samples_per_frame: a as u32,
                    sample_rate: b as u32,
                    channels: c as u32,
                },
            ),
            12 => {
                if data.is_null() || len == 0 || len > 8192 {
                    return;
                }
                let slice = unsafe { std::slice::from_raw_parts(data, len) };
                (true, NativeEvent::AudioPacket(slice.to_vec()))
            }
            13 => (false, NativeEvent::ConnectionStarted),
            14 => (false, NativeEvent::ConnectionStatus(a)),
            15 => (true, NativeEvent::AudioPacketLost),
            _ => return,
        };

        if is_audio {
            if let Err(TrySendError::Full(_)) = chan.audio_tx.try_send((generation, event)) {
                chan.dropped_audio.fetch_add(1, Ordering::Relaxed);
            }
        } else if let Err(TrySendError::Full(_)) = chan.control_tx.try_send((generation, event)) {
            chan.dropped_control.fetch_add(1, Ordering::Relaxed);
        }
    });
}

#[repr(C)]
struct LocalEndpointRaw {
    host: [c_char; 64],
    port: u16,
    use_override: i32,
}
type EndpointCallback = unsafe extern "C" fn(Ptr, u64, i32, Str, u16, *mut LocalEndpointRaw) -> i32;

#[repr(i32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EndpointChannel {
    Rtsp = 1,
    Audio = 2,
    Video = 3,
    ControlEnet = 4,
}

type ReadyResult = Result<Option<SocketAddr>, ()>;

/// One-use Ready barrier. Submit this to the transport worker immediately. Dropping
/// it without answering rejects startup. Late replies fail after abort or timeout.
pub struct EndpointRequest {
    pub generation: u64,
    pub channel: EndpointChannel,
    pub remote: SocketAddr,
    pub deadline: Instant,
    reply: Option<SyncSender<ReadyResult>>,
}

impl EndpointRequest {
    /// None selects the original socket. Only loopback is allowed for a bridge.
    pub fn ready(mut self, local: Option<SocketAddr>) -> bool {
        Instant::now() < self.deadline && self.reply.take().unwrap().try_send(Ok(local)).is_ok()
    }

    pub fn reject(self) {
        drop(self);
    }
}

impl Drop for EndpointRequest {
    fn drop(&mut self) {
        if let Some(reply) = self.reply.take() {
            let _ = reply.try_send(Err(()));
        }
    }
}

/// The submit callback must enqueue work without blocking. Release is invoked once
/// after native teardown, including partial startup, to revoke all mappings for this generation.
#[derive(Clone)]
pub struct EndpointHook {
    timeout: Duration,
    submit: Arc<dyn Fn(EndpointRequest) + Send + Sync>,
    release: Arc<dyn Fn(u64) + Send + Sync>,
}

impl EndpointHook {
    pub fn new(
        timeout: Duration,
        submit: impl Fn(EndpointRequest) + Send + Sync + 'static,
        release: impl Fn(u64) + Send + Sync + 'static,
    ) -> Self {
        Self {
            timeout,
            submit: Arc::new(submit),
            release: Arc::new(release),
        }
    }
}

struct EndpointWait {
    generation: u64,
    canceled: bool,
    wake: Option<SyncSender<ReadyResult>>,
}

static ENDPOINT_WAIT: Mutex<Option<EndpointWait>> = Mutex::new(None);

struct EndpointLease {
    generation: u64,
    remote: IpAddr,
    hook: EndpointHook,
}

impl Drop for EndpointLease {
    fn drop(&mut self) {
        (self.hook.release)(self.generation);
    }
}

impl EndpointLease {
    fn negotiate(&self, channel: EndpointChannel, port: u16) -> ReadyResult {
        let deadline = Instant::now().checked_add(self.hook.timeout).ok_or(())?;
        let (tx, rx) = mpsc::sync_channel(1);
        {
            let mut state = ENDPOINT_WAIT.lock().unwrap();
            let wait = state
                .as_mut()
                .filter(|w| w.generation == self.generation && !w.canceled)
                .ok_or(())?;
            wait.wake = Some(tx.clone());
        }
        let request = EndpointRequest {
            generation: self.generation,
            channel,
            remote: SocketAddr::new(self.remote, port),
            deadline,
            reply: Some(tx),
        };
        (self.hook.submit)(request);
        let result = rx.recv_timeout(deadline.saturating_duration_since(Instant::now()));
        let mut state = ENDPOINT_WAIT.lock().unwrap();
        let wait = state.as_mut().ok_or(())?;
        wait.wake = None;
        if wait.canceled || Instant::now() >= deadline {
            return Err(());
        }
        result.map_err(|_| ())?
    }
}

// The C callback is synchronous on this thread. The lease remains borrowed for
// md_start and Rust owns it until failed-start cleanup or md_stop completes.
unsafe extern "C" fn endpoint_callback(
    ctx: Ptr,
    generation: u64,
    channel: i32,
    host: Str,
    port: u16,
    out: *mut LocalEndpointRaw,
) -> i32 {
    let result = std::panic::catch_unwind(|| -> Result<(), ()> {
        let lease = unsafe { &*ctx.cast::<EndpointLease>() };
        let ip = unsafe { CStr::from_ptr(host) }
            .to_str()
            .map_err(|_| ())?
            .parse::<IpAddr>()
            .map_err(|_| ())?;
        if generation != lease.generation || ip != lease.remote {
            return Err(());
        }
        let channel = match channel {
            1 => EndpointChannel::Rtsp,
            2 => EndpointChannel::Audio,
            3 => EndpointChannel::Video,
            4 => EndpointChannel::ControlEnet,
            _ => return Err(()),
        };
        if let Some(local) = lease.negotiate(channel, port)? {
            if !local.ip().is_loopback() || matches!(local.port(), 0 | 47990) {
                return Err(());
            }
            let out = unsafe { &mut *out };
            for (dst, b) in out.host.iter_mut().zip(local.ip().to_string().bytes()) {
                *dst = b as c_char;
            }
            out.port = local.port();
            out.use_override = 1;
        }
        Ok(())
    });
    if matches!(result, Ok(Ok(()))) {
        0
    } else {
        MD_ERR_ENDPOINT
    }
}

/// Exclusive process-global native session token (P-H03).
/// Can ONLY be obtained via `ProcessSessionGuard` so no caller can bypass process exclusivity
/// or clobber another active session's native C globals.
pub struct SessionToken {
    generation: u64,
    active_connection: bool,
    endpoint_hook: Option<EndpointHook>,
    endpoints: Option<EndpointLease>,
}

impl SessionToken {
    pub(crate) fn new(generation: u64) -> Self {
        Self {
            generation,
            active_connection: false,
            endpoint_hook: None,
            endpoints: None,
        }
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Apply a transport to the next start on this exclusive token.
    pub fn set_endpoint_hook(&mut self, hook: EndpointHook) {
        self.endpoint_hook = Some(hook);
    }

    pub fn is_connection_active(&self) -> bool {
        self.active_connection
    }
}

/// Parameters for starting a native `moonlight-common-c` encrypted streaming connection.
/// Implements `Zeroize` + `Drop` so AES key/IV copies are scrubbed from memory (P-M06).
pub struct NativeStartParams {
    pub address: String,
    pub app_version: String,
    pub gfe_version: String,
    pub rtsp_session_url: String,
    pub server_codec_mode_support: u32,
    pub negotiated_video_format: u32,
    pub width: u32,
    pub height: u32,
    pub fps: u32,
    pub bitrate_kbps: u32,
    pub client_refresh_rate_x100: u32,
    pub color_space: u32,
    pub color_range: u32,
    pub remote: bool,
    pub hdr10: bool,
    pub dynamic_range_mode: u8,
    pub packet_size: u32,
    pub aes_key: [u8; 16],
    pub aes_iv: [u8; 16],
    pub generation: u64,
}

impl Zeroize for NativeStartParams {
    fn zeroize(&mut self) {
        self.aes_key.zeroize();
        self.aes_iv.zeroize();
    }
}

impl Drop for NativeStartParams {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for NativeStartParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NativeStartParams")
            .field("address", &self.address)
            .field("app_version", &self.app_version)
            .field("rtsp_session_url", &self.rtsp_session_url)
            .field(
                "scm",
                &format_args!("0x{:x}", self.server_codec_mode_support),
            )
            .field(
                "format",
                &format_args!("0x{:x}", self.negotiated_video_format),
            )
            .field("width", &self.width)
            .field("height", &self.height)
            .field("fps", &self.fps)
            .field("remote", &self.remote)
            .field("hdr10", &self.hdr10)
            .field("dynamic_range_mode", &self.dynamic_range_mode)
            .field("packet_size", &self.packet_size)
            .field("generation", &self.generation)
            .field("aes_key", &"<redacted>")
            .finish()
    }
}

/// Starts a native connection gated by an exclusive `SessionToken`, returning the strictly
/// bounded non-blocking `NativeEventReceiver` (P-H03 / P-H04).
pub fn start_native_connection_channel(
    token: &mut SessionToken,
    params: &NativeStartParams,
) -> Result<NativeEventReceiver, i32> {
    init_protocol();
    if token.active_connection || token.generation != params.generation || params.generation == 0 {
        return Err(MD_ERR_ALREADY_ACTIVE);
    }
    let mut endpoints = if let Some(hook) = token.endpoint_hook.take() {
        let remote = params
            .address
            .trim_matches(['[', ']'])
            .parse::<IpAddr>()
            .map_err(|_| MD_ERR_ENDPOINT)?;
        let port = params
            .rtsp_session_url
            .rsplit_once(':')
            .and_then(|(_, p)| p.parse().ok())
            .ok_or(-701)?;
        crate::nvhttp::validate_session_url(&params.rtsp_session_url, &params.address, port)
            .map_err(|_| -701)?;
        Some(EndpointLease {
            generation: params.generation,
            remote,
            hook,
        })
    } else {
        None
    };
    let host = if endpoints.is_some() {
        params.address.trim_matches(['[', ']'])
    } else {
        &params.address
    };
    let addr = CString::new(host).map_err(|_| -701)?;
    let ver = CString::new(params.app_version.as_str()).map_err(|_| -701)?;
    let gfe = CString::new(params.gfe_version.as_str()).map_err(|_| -701)?;
    let url = CString::new(params.rtsp_session_url.as_str()).map_err(|_| -701)?;

    let receiver = install_event_channel(params.generation)?;
    let mut raw = Start {
        address: addr.as_ptr(),
        version: ver.as_ptr(),
        gfe: gfe.as_ptr(),
        url: url.as_ptr(),
        scm: params.server_codec_mode_support,
        format: params.negotiated_video_format,
        width: params.width,
        height: params.height,
        fps: params.fps,
        kbps: params.bitrate_kbps,
        hz100: params.client_refresh_rate_x100,
        space: params.color_space,
        range: params.color_range,
        remote: u32::from(params.remote),
        hdr10: u32::from(params.hdr10),
        dynamic_range_mode: u32::from(params.dynamic_range_mode),
        packet_size: params.packet_size,
        key: params.aes_key,
        iv: params.aes_iv,
        generation: params.generation,
    };
    let rc = if let Some(lease) = endpoints.as_mut() {
        *ENDPOINT_WAIT.lock().unwrap() = Some(EndpointWait {
            generation: params.generation,
            canceled: false,
            wake: None,
        });
        let rc = unsafe {
            md_set_endpoint_negotiated_hook(
                Some(endpoint_callback),
                std::ptr::from_mut(lease).cast(),
            );
            let rc = md_start(&raw, native_callback_trampoline);
            md_set_endpoint_negotiated_hook(None, std::ptr::null_mut());
            rc
        };
        *ENDPOINT_WAIT.lock().unwrap() = None;
        rc
    } else {
        unsafe { md_start(&raw, native_callback_trampoline) }
    };
    // P-M06: Scrub key/IV stack copies immediately after md_start returns.
    raw.key.zeroize();
    raw.iv.zeroize();
    if rc != 0 {
        clear_event_channel(params.generation);
        return Err(rc);
    }
    token.endpoints = endpoints;
    token.active_connection = true;
    Ok(receiver)
}

/// Starts a native connection gated by `SessionToken`, dispatching bounded channel events
/// to `sink` on a dedicated off-protocol dispatcher thread (NEVER blocking protocol threads, P-H04).
pub fn start_native_connection(
    token: &mut SessionToken,
    params: &NativeStartParams,
    sink: EventSink,
) -> Result<(), i32> {
    let receiver = start_native_connection_channel(token, params)?;
    let generation = params.generation;
    let (ctrl_rx, audio_rx) = receiver.split();
    let (tid_tx, tid_rx) = mpsc::channel::<ThreadId>();
    let handle = thread::Builder::new()
        .name(format!("moondrop-ev-{generation}"))
        .spawn(move || {
            let _ = tid_tx.send(thread::current().id());
            loop {
                let mut did_work = false;
                while let Ok((g, ev)) = ctrl_rx.try_recv() {
                    did_work = true;
                    sink(g, ev);
                }
                while let Ok((g, ev)) = audio_rx.try_recv() {
                    did_work = true;
                    sink(g, ev);
                }
                if !did_work {
                    match ctrl_rx.recv_timeout(Duration::from_millis(2)) {
                        Ok((g, ev)) => sink(g, ev),
                        Err(RecvTimeoutError::Timeout) => {
                            if let Ok((g, ev)) = audio_rx.try_recv() {
                                sink(g, ev);
                            }
                        }
                        Err(RecvTimeoutError::Disconnected) => {
                            while let Ok((g, ev)) = audio_rx.try_recv() {
                                sink(g, ev);
                            }
                            break;
                        }
                    }
                }
            }
        })
        .map_err(|_| {
            unsafe { md_stop(generation) };
            clear_event_channel(generation);
            token.active_connection = false;
            token.endpoints = None;
            -703
        })?;
    let thread_id = tid_rx.recv().unwrap_or_else(|_| handle.thread().id());
    if let Ok(mut guard) = dispatcher_cell().lock() {
        *guard = Some(DispatcherSlot {
            generation,
            thread_id,
            handle: Some(handle),
        });
    }
    Ok(())
}

/// Stops an active native connection strictly for `token.generation()` (P-H03 / P-H06):
/// disallows pulls, wakes pullers, waits for in-flight handles, keeps callbacks active across
/// `LiStopConnection`, then clears channel & joins off-protocol dispatcher.
pub fn stop_native_connection(token: &mut SessionToken) {
    let generation = token.generation;
    if token.active_connection {
        unsafe { md_stop(generation) };
        token.active_connection = false;
        token.endpoints = None;
    }
    clear_event_channel(generation);
    finish_dispatcher(generation);
}

/// Begins disallowing new pulls and wakes blocked pullers before `stop_native_connection` (P-H06).
pub fn begin_pull_shutdown(generation: u64) {
    unsafe { md_begin_pull_stop(generation) };
}
pub fn interrupt_native_connection(generation: u64) {
    if let Some(wait) = ENDPOINT_WAIT
        .lock()
        .unwrap()
        .as_mut()
        .filter(|w| w.generation == generation)
    {
        wait.canceled = true;
        if let Some(wake) = &wait.wake {
            let _ = wake.try_send(Err(()));
        }
    }
    unsafe { md_interrupt(generation) };
}

pub fn request_idr_frame() {
    unsafe { LiRequestIdrFrame() };
}

pub fn estimated_rtt_info() -> Option<(u32, u32)> {
    let mut rtt = 0u32;
    let mut var = 0u32;
    if unsafe { LiGetEstimatedRttInfo(&mut rtt, &mut var) } {
        Some((rtt, var))
    } else {
        None
    }
}

/// Error emitted when a pulled `DECODE_UNIT` fails validation or media runtime is unverified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PullUnitError {
    MediaRuntimeUnverified,
    CorruptUnit,
}

/// Safe RAII wrapper for one pulled `DECODE_UNIT` guaranteeing `LiCompleteVideoFrame` exactly once.
pub struct PulledVideoUnit {
    unit: Unit,
    completed: bool,
}

unsafe impl Send for PulledVideoUnit {}

impl PulledVideoUnit {
    /// Pulls the next video decode unit after verifying `VerifiedMediaRuntime` proof (P-H08).
    pub fn pull_verified(
        _runtime: VerifiedMediaRuntime,
        wait: bool,
    ) -> Result<Option<Self>, PullUnitError> {
        let mut unit = Unit::default();
        let rc = unsafe { md_take(&mut unit, i32::from(wait)) };
        match rc {
            1 => Ok(Some(Self {
                unit,
                completed: false,
            })),
            0 => Ok(None),
            MD_ERR_MEDIA_UNVERIFIED => Err(PullUnitError::MediaRuntimeUnverified),
            _ => Err(PullUnitError::CorruptUnit),
        }
    }

    /// Safe convenience pull that enforces `load_media_verified()` BEFORE touching C/FFmpeg (P-H08).
    pub fn pull(wait: bool) -> Result<Option<Self>, PullUnitError> {
        let rt = load_media_verified().map_err(|_| PullUnitError::MediaRuntimeUnverified)?;
        Self::pull_verified(rt, wait)
    }

    pub fn data(&self) -> &[u8] {
        if self.unit.bytes.is_null() || self.unit.length <= 0 {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(self.unit.bytes, self.unit.length as usize) }
        }
    }

    pub fn frame_number(&self) -> i32 {
        self.unit.number
    }
    pub fn pts_us(&self) -> u64 {
        self.unit.pts
    }
    pub fn receive_us(&self) -> u64 {
        self.unit.receive
    }
    pub fn queued_us(&self) -> u64 {
        self.unit.queued
    }
    pub fn rtp_timestamp(&self) -> u32 {
        self.unit.rtp
    }
    pub fn hdr_active(&self) -> bool {
        self.unit.hdr != 0
    }
    pub fn colorspace(&self) -> u32 {
        self.unit.space
    }
    pub fn frame_type(&self) -> u32 {
        self.unit.frame_type
    }
    pub fn is_idr(&self) -> bool {
        self.unit.frame_type == FRAME_TYPE_IDR
    }

    /// Completes the video frame handle exactly once and releases its padded FFmpeg buffer.
    pub fn complete(mut self, dr_status: i32) {
        if !self.completed {
            unsafe { md_finish(&mut self.unit, dr_status) };
            self.completed = true;
        }
    }
}

impl Drop for PulledVideoUnit {
    fn drop(&mut self) {
        if !self.completed {
            unsafe { md_finish(&mut self.unit, DR_NEED_IDR) };
            self.completed = true;
        }
    }
}

// Native input forwarding helpers (thin safe wrappers over `md_input` / `md_pad`).

pub fn send_keyboard(vk: i16, down: bool, modifiers: u8, flags: u8) -> i32 {
    unsafe {
        md_input(
            0,
            i32::from(vk),
            i32::from(down),
            i32::from(modifiers),
            i32::from(flags),
        )
    }
}

pub fn send_mouse_button(button: i32, down: bool) -> i32 {
    unsafe { md_input(1, button, i32::from(down), 0, 0) }
}

pub fn send_mouse_move(dx: i16, dy: i16) -> i32 {
    unsafe { md_input(2, i32::from(dx), i32::from(dy), 0, 0) }
}

pub fn send_mouse_position(x: i16, y: i16, ref_w: i16, ref_h: i16) -> i32 {
    unsafe {
        md_input(
            3,
            i32::from(x),
            i32::from(y),
            i32::from(ref_w),
            i32::from(ref_h),
        )
    }
}

pub fn send_scroll(delta: i16, horizontal: bool) -> i32 {
    unsafe { md_input(4, i32::from(delta), i32::from(horizontal), 0, 0) }
}

pub fn send_controller_arrival(slot: u8, active_mask: u16) -> i32 {
    unsafe { md_input(5, i32::from(slot), i32::from(active_mask), 0, 0) }
}

pub fn send_multi_controller(
    slot: u8,
    active_mask: u16,
    buttons: u16,
    left_trigger: u8,
    right_trigger: u8,
    axes: [i16; 4],
) -> i32 {
    unsafe {
        md_pad(
            slot,
            active_mask,
            buttons,
            left_trigger,
            right_trigger,
            axes.as_ptr(),
        )
    }
}

/// Test-only HLSL pixel evaluator (gated behind `#[cfg(any(test, feature = "gpu-test-readback"))]`, P-H09).
#[cfg(any(test, feature = "gpu-test-readback"))]
pub fn eval_hlsl_pixel(
    layout: u32,
    space: u32,
    full: u32,
    y: u32,
    u: u32,
    v: u32,
) -> Result<[f32; 4], i32> {
    if layout >= 8 {
        return Err(-1);
    }
    let mut out = [0.0f32; 4];
    let rc = unsafe { md_pixel(layout, space, full, y, u, v, out.as_mut_ptr()) };
    if rc == 0 { Ok(out) } else { Err(rc) }
}

/// Validates plane counts, row bytes, strides, chroma dimensions, crop bounds, and checked
/// slice lengths before passing any Rust slice to C D3D11 texture creation (P-H09).
#[cfg(any(test, feature = "gpu-test-readback"))]
#[allow(clippy::too_many_arguments)]
fn validate_pattern_planes(
    layout: u32,
    tex_w: u32,
    tex_h: u32,
    crop_x: u32,
    crop_y: u32,
    vis_w: u32,
    vis_h: u32,
    p0: &[u8],
    s0: u32,
    p1: Option<(&[u8], u32)>,
    p2: Option<(&[u8], u32)>,
) -> Result<usize, i32> {
    const MAX_OUTPUT_FLOATS: usize = 64 * 1024 * 1024;
    if layout >= 8 || tex_w == 0 || tex_h == 0 || vis_w == 0 || vis_h == 0 {
        return Err(-1);
    }
    if crop_x.checked_add(vis_w).is_none_or(|end| end > tex_w)
        || crop_y.checked_add(vis_h).is_none_or(|end| end > tex_h)
    {
        return Err(-1);
    }
    let out_floats = (vis_w as usize)
        .checked_mul(vis_h as usize)
        .and_then(|n| n.checked_mul(4))
        .ok_or(-1)?;
    if out_floats > MAX_OUTPUT_FLOATS {
        return Err(-1);
    }

    let cw = (tex_w.checked_add(1).ok_or(-1)?) >> 1;
    let ch = (tex_h.checked_add(1).ok_or(-1)?) >> 1;

    // Expected (width, height, bpp) for each required plane of layouts 0..=7.
    let spec: &[(u32, u32, usize)] = match layout {
        0 => &[(tex_w, tex_h, 1), (cw, ch, 2)], // NV12
        1 => &[(tex_w, tex_h, 2), (cw, ch, 4)], // P010
        2 => &[(tex_w, tex_h, 4)],              // AYUV
        3 => &[(tex_w, tex_h, 4)],              // Y410
        4 => &[(tex_w, tex_h, 1), (tex_w, tex_h, 1), (tex_w, tex_h, 1)], // yuv444p
        5 => &[(tex_w, tex_h, 2), (tex_w, tex_h, 2), (tex_w, tex_h, 2)], // yuv444p10le
        6 => &[(tex_w, tex_h, 1), (cw, ch, 1), (cw, ch, 1)], // yuv420p
        7 => &[(tex_w, tex_h, 2), (cw, ch, 2), (cw, ch, 2)], // yuv420p10le
        _ => return Err(-1),
    };

    let provided = [Some((p0, s0)), p1, p2];
    for (idx, item) in provided.iter().enumerate() {
        if idx < spec.len() {
            let (slice, stride) = (*item).ok_or(-1)?;
            let (pw, ph, bpp) = spec[idx];
            if pw == 0 || ph == 0 {
                return Err(-1);
            }
            let row_bytes = (pw as usize).checked_mul(bpp).ok_or(-1)?;
            let stride_usize = stride as usize;
            if stride_usize < row_bytes {
                return Err(-1);
            }
            let required = (ph as usize - 1)
                .checked_mul(stride_usize)
                .and_then(|v| v.checked_add(row_bytes))
                .ok_or(-1)?;
            if slice.len() < required {
                return Err(-1);
            }
        } else if item.is_some() {
            return Err(-1);
        }
    }
    Ok(out_floats)
}

/// Test-only multi-plane HLSL shader evaluator with full memory bounds validation (P-H09).
#[cfg(any(test, feature = "gpu-test-readback"))]
#[allow(clippy::too_many_arguments)]
pub fn eval_hlsl_pattern(
    layout: u32,
    space: u32,
    full: u32,
    color_mode: u32,
    tex_w: u32,
    tex_h: u32,
    crop_x: u32,
    crop_y: u32,
    vis_w: u32,
    vis_h: u32,
    p0: &[u8],
    s0: u32,
    p1: Option<(&[u8], u32)>,
    p2: Option<(&[u8], u32)>,
) -> Result<Vec<f32>, i32> {
    let out_floats = validate_pattern_planes(
        layout, tex_w, tex_h, crop_x, crop_y, vis_w, vis_h, p0, s0, p1, p2,
    )?;
    let mut out = vec![0.0f32; out_floats];
    let (p1_ptr, s1) = p1.map_or((std::ptr::null(), 0), |(b, s)| (b.as_ptr(), s));
    let (p2_ptr, s2) = p2.map_or((std::ptr::null(), 0), |(b, s)| (b.as_ptr(), s));
    let rc = unsafe {
        md_render_pattern(
            layout,
            space,
            full,
            color_mode,
            tex_w,
            tex_h,
            crop_x,
            crop_y,
            vis_w,
            vis_h,
            p0.as_ptr(),
            s0,
            p1_ptr,
            s1,
            p2_ptr,
            s2,
            out.as_mut_ptr(),
        )
    };
    if rc == 0 { Ok(out) } else { Err(rc) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn endpoint_cancel_wakes_only_the_matching_generation() {
        let _guard = FFI_GLOBAL_SINK_TEST_LOCK
            .get_or_init(|| Mutex::new(()))
            .lock()
            .unwrap();
        let generation = u64::MAX;
        let (tx, rx) = mpsc::channel();
        let lease = EndpointLease {
            generation,
            remote: "127.0.0.1".parse().unwrap(),
            hook: EndpointHook::new(
                Duration::from_secs(10),
                move |req| tx.send(req).unwrap(),
                |_| {},
            ),
        };
        *ENDPOINT_WAIT.lock().unwrap() = Some(EndpointWait {
            generation,
            canceled: false,
            wake: None,
        });
        let worker = thread::spawn(move || lease.negotiate(EndpointChannel::Audio, 41001));
        let pending = rx.recv_timeout(Duration::from_secs(2)).unwrap();
        interrupt_native_connection(generation - 1);
        assert!(!ENDPOINT_WAIT.lock().unwrap().as_ref().unwrap().canceled);
        let start = Instant::now();
        interrupt_native_connection(generation);
        assert!(worker.join().unwrap().is_err());
        assert!(start.elapsed() < Duration::from_secs(1));
        assert!(!pending.ready(None));
        *ENDPOINT_WAIT.lock().unwrap() = None;
    }

    #[test]
    fn abi_table_and_media_load_verify() {
        assert!(abi_valid(), "C11 bridge sizeof/offsetof ABI mismatch");
        assert_eq!(core_query(), "&corever=1");
        let _rt = load_media_verified().expect("FFmpeg 9.1 DLL hash + version verification");
        assert_eq!(unsafe { md_is_media_verified() }, 1);
        let caps = probe_ffmpeg_codecs().expect("FFmpeg codec probe");
        assert!(caps.h264_sw != 0 && caps.hevc_sw != 0 && caps.av1_sw != 0);
        assert!(caps.libdav1d != 0, "software AV1 requires libdav1d");
        assert!(
            caps.h264_hw <= 1 && caps.hevc_hw <= 1 && caps.hevc_main10_hw <= 1 && caps.av1_hw <= 1
        );
        let kp = ClientKeyPair::generate_rsa2048_moondrop().expect("CN=MoonDrop keypair");
        assert!(kp.cert_pem().unwrap().contains("BEGIN CERTIFICATE"));
        assert!(kp.key_pem().unwrap().contains("PRIVATE KEY"));
        let pin = PairingPin::generate().expect("pairing pin");
        assert_eq!(pin.as_str().len(), 4);
    }

    #[test]
    fn media_installed_layout_resolves_delay_imports() {
        check_media_layout(Path::new("runtime").join("media"));
    }

    #[test]
    fn media_missing_installed_layout_uses_flat_dlls() {
        check_media_layout(PathBuf::new());
    }

    fn copy_media_dlls(to: &Path) {
        let out = Path::new(env!("OUT_DIR"));
        std::fs::create_dir_all(to).unwrap();
        for (dll, _) in FFMPEG_RUNTIME_SHA256 {
            std::fs::copy(out.join(dll), to.join(dll)).unwrap();
        }
    }

    fn media_test_dir() -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "moondrop-media-{}-{:?}",
            std::process::id(),
            thread::current().id()
        ));
        std::fs::create_dir(&dir).unwrap();
        dir
    }

    // A fresh process isolates both the delay import table and Cargo's staged DLLs.
    fn check_media_layout(relative: PathBuf) {
        const CHILD: &str = "MOONDROP_TEST_MEDIA_CHILD";
        let exe = std::env::current_exe().unwrap();
        if std::env::var_os(CHILD).is_some() {
            let root = exe.parent().unwrap();
            let dir = root.join(&relative);
            assert_eq!(unsafe { md_is_media_verified() }, 0);
            for (dll, _) in FFMPEG_RUNTIME_SHA256 {
                let name: Vec<_> = dll.encode_utf16().chain([0]).collect();
                assert!(unsafe { GetModuleHandleW(PCWSTR(name.as_ptr())) }.is_err());
                if dir != root {
                    assert!(!root.join(dll).exists());
                }
            }
            load_media_verified().unwrap();
            assert_ne!(unsafe { md_versions() }, 0);
            assert_eq!(unsafe { md_is_media_verified() }, 1);
            probe_ffmpeg_codecs().unwrap();
            for (dll, _) in FFMPEG_RUNTIME_SHA256 {
                let name: Vec<_> = dll.encode_utf16().chain([0]).collect();
                let full: Vec<_> = dir.join(dll).as_os_str().encode_wide().chain([0]).collect();
                unsafe {
                    assert_eq!(
                        GetModuleHandleW(PCWSTR(name.as_ptr())).unwrap(),
                        GetModuleHandleW(PCWSTR(full.as_ptr())).unwrap(),
                    );
                }
            }
            return;
        }
        let root = media_test_dir();
        let child = root.join("media-test.exe");
        std::fs::copy(exe, &child).unwrap();
        copy_media_dlls(&root.join(relative));
        let result = std::process::Command::new(child)
            .current_dir(&root)
            .env(CHILD, "1")
            .env("PATH", "")
            .arg("--exact")
            .arg(thread::current().name().unwrap())
            .output()
            .unwrap();
        std::fs::remove_dir_all(root).unwrap();
        assert!(
            result.status.success() && String::from_utf8_lossy(&result.stdout).contains("1 passed"),
            "{result:?}"
        );
    }

    #[test]
    fn media_tampered_primary_never_uses_valid_flat_dlls() {
        let root = media_test_dir();
        let primary = root.join("runtime/media");
        copy_media_dlls(&root);
        std::fs::create_dir_all(&primary).unwrap();
        std::fs::write(primary.join("avutil-61.dll"), b"tampered").unwrap();
        let result = load_media_from_candidates(&primary, [root.as_path()]);
        std::fs::remove_dir_all(root).unwrap();
        assert!(
            matches!(result, Err(MediaLoadError::HashMismatch { dll, .. }) if dll == "avutil-61.dll")
        );
    }

    #[test]
    fn media_missing_everywhere_reports_primary_path() {
        let root = media_test_dir();
        let primary = root.join("runtime/media");
        let result = load_media_from_candidates(&primary, [root.as_path()]);
        std::fs::remove_dir_all(root).unwrap();
        assert!(
            matches!(result, Err(MediaLoadError::MissingFile { dll, detail })
            if detail.contains(&primary.join(&dll).display().to_string()))
        );
    }

    #[test]
    fn regression_load_media_tampered_dll_fails_closed_no_fallback() {
        let dir = PathBuf::from(r"F:\moondrop-build-cache\tmp-player\tamper-dll-test");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("avutil-61.dll"), b"tampered-binary-payload").unwrap();
        let valid_fallback = option_env!("OUT_DIR").map(PathBuf::from);
        let res = load_media_with_optional_fallback(&dir, valid_fallback.as_deref());
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            matches!(res, Err(MediaLoadError::HashMismatch { ref dll, .. }) if dll == "avutil-61.dll"),
            "tampered DLL in image directory MUST fail closed with HashMismatch and never fall back: {res:?}"
        );
    }

    #[test]
    fn p_h09_eval_hlsl_pattern_rejects_undersized_planes_and_invalid_crop() {
        // Undersized NV12 Y plane
        let tiny = [0u8; 2];
        let uv = [128u8; 4];
        assert!(
            eval_hlsl_pattern(0, 1, 0, 0, 4, 4, 0, 0, 4, 4, &tiny, 4, Some((&uv, 4)), None)
                .is_err()
        );
        // Missing UV plane for NV12
        let full_y = [128u8; 16];
        assert!(eval_hlsl_pattern(0, 1, 0, 0, 4, 4, 0, 0, 4, 4, &full_y, 4, None, None).is_err());
        // Crop exceeds texture bounds
        assert!(
            eval_hlsl_pattern(
                0,
                1,
                0,
                0,
                4,
                4,
                2,
                0,
                3,
                4,
                &full_y,
                4,
                Some((&uv, 4)),
                None
            )
            .is_err()
        );
        // Stride smaller than row bytes for AYUV (4 bytes/pixel * 4 = 16)
        let ayuv = [0u8; 64];
        assert!(eval_hlsl_pattern(2, 1, 0, 0, 4, 4, 0, 0, 4, 4, &ayuv, 8, None, None).is_err());
        // Extra unexpected plane for AYUV
        assert!(
            eval_hlsl_pattern(
                2,
                1,
                0,
                0,
                4,
                4,
                0,
                0,
                4,
                4,
                &ayuv,
                16,
                Some((&uv, 4)),
                None
            )
            .is_err()
        );
        // Valid AYUV succeeds
        assert!(eval_hlsl_pattern(2, 1, 0, 0, 4, 4, 0, 0, 2, 2, &ayuv, 16, None, None).is_ok());
    }

    #[test]
    fn c2_08_11_native_rejects_old_generation_and_late_interrupt() {
        let _lock = FFI_GLOBAL_SINK_TEST_LOCK
            .get_or_init(|| Mutex::new(()))
            .lock()
            .unwrap();
        unsafe {
            md_test_install_sink(502, Some(native_callback_trampoline));
            assert_eq!(md_begin_pull_stop(501), 0);
            assert_eq!(md_interrupt(501), 0);
            assert_eq!(md_interrupt(502), 0);
            assert_eq!(md_stop(501), 0);
            md_test_install_sink(0, None);
        }
    }

    #[test]
    fn c2_10_pull_drain_waits_past_old_timeout() {
        use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
        static ENTERED: AtomicBool = AtomicBool::new(false);
        extern "C" fn wake() {
            ENTERED.store(true, Ordering::Release);
        }
        let pulls = AtomicI32::new(1);
        thread::scope(|scope| {
            let waiter = scope.spawn(|| unsafe { md_drain_pulls(pulls.as_ptr(), wake) });
            let started = std::time::Instant::now();
            while !ENTERED.load(Ordering::Acquire) && started.elapsed() < Duration::from_secs(2) {
                thread::yield_now();
            }
            thread::sleep(Duration::from_millis(2100));
            let early = waiter.is_finished();
            pulls.store(0, Ordering::Release);
            waiter.join().unwrap();
            assert!(ENTERED.load(Ordering::Acquire));
            assert!(!early, "cannot destroy a queue with a live frame");
        });
    }
    static FFI_GLOBAL_SINK_TEST_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

    #[test]
    fn p_h05_p_h17_c_callback_audio_packet_lost_and_stale_generation_termination() {
        let _lock = FFI_GLOBAL_SINK_TEST_LOCK
            .get_or_init(|| Mutex::new(()))
            .lock()
            .unwrap();
        let rx = install_event_channel(500).expect("install channel");
        unsafe { md_test_install_sink(500, Some(native_callback_trampoline)) };

        // P-H17: Real C bridge on_audio_packet(data) -> on_audio_packet(NULL, 0) -> on_audio_packet(data2)
        // must preserve exact ordering with explicit NativeEvent::AudioPacketLost!
        let pkt1 = [0xAAu8, 0xBB, 0xCC];
        let pkt2 = [0xDDu8, 0xEE];
        unsafe {
            md_test_inject_audio_callback(pkt1.as_ptr() as *const c_char, pkt1.len() as i32);
            md_test_inject_audio_callback(std::ptr::null(), 0);
            md_test_inject_audio_callback(pkt2.as_ptr() as *const c_char, pkt2.len() as i32);
        }
        assert_eq!(
            rx.try_recv_audio().unwrap(),
            (500, NativeEvent::AudioPacket(pkt1.to_vec()))
        );
        assert_eq!(
            rx.try_recv_audio().unwrap(),
            (500, NativeEvent::AudioPacketLost)
        );
        assert_eq!(
            rx.try_recv_audio().unwrap(),
            (500, NativeEvent::AudioPacket(pkt2.to_vec()))
        );

        // P-H05: Stale generation termination (gen=499) MUST be dropped while active gen=500 is live!
        unsafe {
            md_test_inject_terminated_with_gen(499, -1);
            md_test_inject_terminated_with_gen(500, -42);
        }
        assert_eq!(
            rx.try_recv_control().unwrap(),
            (500, NativeEvent::ConnectionTerminated(-42))
        );
        assert!(rx.try_recv_control().is_err());

        unsafe { md_test_install_sink(0, None) };
        clear_event_channel(500);
    }

    #[test]
    fn p_h04_bounded_trampoline_never_blocks_when_audio_queue_full() {
        let _lock = FFI_GLOBAL_SINK_TEST_LOCK
            .get_or_init(|| Mutex::new(()))
            .lock()
            .unwrap();
        let rx = install_event_channel(501).expect("install channel");
        unsafe { md_test_install_sink(501, Some(native_callback_trampoline)) };
        let pkt = [1u8, 2, 3, 4];
        for _ in 0..(NATIVE_AUDIO_CHANNEL_CAP + 50) {
            unsafe {
                md_test_inject_audio_callback(pkt.as_ptr() as *const c_char, pkt.len() as i32)
            };
        }
        assert_eq!(rx.dropped_audio_events(), 50);
        // Critical control event still arrives immediately on its own bounded channel!
        unsafe { md_test_inject_terminated_with_gen(501, -99) };
        assert_eq!(
            rx.try_recv_control().unwrap(),
            (501, NativeEvent::ConnectionTerminated(-99))
        );
        unsafe { md_test_install_sink(0, None) };
        clear_event_channel(501);
    }
}
