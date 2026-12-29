//! Exact C ABI definitions, compile-time layout proofs, pointer/UTF-8 validation,
//! callback-in-flight drain gating, and `IdentitySigner` bridge mirroring
//! `android/app/src/main/cpp/moondrop_mobile_abi.h` verbatim.

use moondrop_stream_core::pairing::{
    IdentitySigner, SignAlgorithm, SignPurpose, SignRequest, SignerError,
};
use std::ffi::c_void;
use std::mem::{align_of, offset_of, size_of};
use std::slice;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

pub const MD_MOBILE_ABI_VERSION: u32 = 1;

// Status & error codes (must match moondrop_mobile_abi.h verbatim)
pub const MD_OK: i32 = 0;
pub const MD_EMPTY: i32 = 1;
pub const MD_NEED_IDR: i32 = 2;
pub const MD_STALE: i32 = -1;
pub const MD_INVALID: i32 = -2;
pub const MD_UNAVAILABLE: i32 = -3;
pub const MD_BUSY: i32 = -4;
pub const MD_SMALL: i32 = -5;
pub const MD_FAILURE: i32 = -6;

// Sign purposes
pub const MD_PAIR: u32 = 1;
pub const MD_TLS: u32 = 2;
pub const MD_CERT_DER: u32 = 3;

// Sign algorithms
pub const MD_RSA_SHA256: u32 = 1;
pub const MD_RSA_PSS_SHA256: u32 = 2;

// Video codecs
pub const MD_AVC: u32 = 1;
pub const MD_HEVC: u32 = 2;
pub const MD_AV1: u32 = 3;

// Video payload kinds
pub const MD_CSD: u32 = 1;
pub const MD_ACCESS_UNIT: u32 = 2;
pub const MD_LOST_REFERENCE: u32 = 3;
pub const MD_DRAIN: u32 = 4;

// Input kinds
pub const MD_KEY: i32 = 1;
pub const MD_REL: i32 = 2;
pub const MD_ABS: i32 = 3;
pub const MD_SCROLL: i32 = 4;
pub const MD_BUTTON: i32 = 5;
pub const MD_PAD: i32 = 6;
pub const MD_NEUTRAL: i32 = 7;
pub const MD_ACTION: i32 = 8;
pub const MD_HID: i32 = 10;
pub const MD_AXIS: i32 = 11;

// Hard protocol bounds matching the JNI bridge & Android design freeze
pub const MAX_CONFIG_JSON_BYTES: usize = 1_048_576;
pub const MAX_COMMAND_JSON_BYTES: usize = 1_048_576;
pub const MAX_TEXT_UTF8_BYTES: usize = 65_536;
pub const MAX_INPUT_BATCH_COUNT: u32 = 128;
pub const MAX_KEY_REF_BYTES: usize = 256;
pub const MAX_SIGN_MESSAGE_BYTES: usize = 65_536;
pub const MAX_SIGNATURE_BYTES: usize = 4_096;
pub const MAX_CERT_DER_BYTES: usize = 65_536;

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct MdBytes {
    pub data: *const u8,
    pub len: u64,
}

impl MdBytes {
    pub const fn empty() -> Self {
        Self {
            data: std::ptr::null(),
            len: 0,
        }
    }

    pub const fn from_slice(bytes: &[u8]) -> Self {
        if bytes.is_empty() {
            Self::empty()
        } else {
            Self {
                data: bytes.as_ptr(),
                len: bytes.len() as u64,
            }
        }
    }
}

#[repr(C)]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MdGeneration {
    pub session_gen: u64,
    pub codec_gen: u64,
    pub surface_gen: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct MdVideo {
    pub gen: MdGeneration,
    pub kind: u32,
    pub codec: u32,
    pub width: u32,
    pub height: u32,
    pub profile: u32,
    pub random_access: u32,
    pub pts_us: i64,
    pub decoder_name: MdBytes,
    pub vps: MdBytes,
    pub sps: MdBytes,
    pub pps: MdBytes,
    pub payload: MdBytes,
}

#[repr(C)]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct MdInput {
    pub epoch: u64,
    pub time_ms: u64,
    pub kind: i32,
    pub device: i32,
    pub a: i32,
    pub b: i32,
    pub c: i32,
    pub d: i32,
}

pub type MdSign = unsafe extern "C" fn(
    context: *mut c_void,
    session_gen: u64,
    key_ref: MdBytes,
    purpose: u32,
    algorithm: u32,
    message: MdBytes,
    out: *mut u8,
    inout_len: *mut u64,
) -> i32;

pub type MdVideoFn = unsafe extern "C" fn(context: *mut c_void, video: *const MdVideo) -> i32;

pub type MdOpusFn = unsafe extern "C" fn(
    context: *mut c_void,
    session_gen: u64,
    audio_route_gen: u64,
    config: u32,
    frame_ms: u32,
    data: MdBytes,
) -> i32;

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct MdPlatformV1 {
    pub abi_version: u32,
    pub struct_size: u32,
    pub context: *mut c_void,
    pub sign: Option<MdSign>,
    pub video: Option<MdVideoFn>,
    pub opus: Option<MdOpusFn>,
}

// Compile-time C ABI layout proofs matching moondrop_mobile_abi.h on 64-bit targets.
const _: () = {
    assert!(size_of::<MdGeneration>() == 24);
    assert!(align_of::<MdGeneration>() == 8);
    assert!(offset_of!(MdGeneration, session_gen) == 0);
    assert!(offset_of!(MdGeneration, codec_gen) == 8);
    assert!(offset_of!(MdGeneration, surface_gen) == 16);

    assert!(size_of::<MdInput>() == 40);
    assert!(align_of::<MdInput>() == 8);
    assert!(offset_of!(MdInput, epoch) == 0);
    assert!(offset_of!(MdInput, time_ms) == 8);
    assert!(offset_of!(MdInput, kind) == 16);
    assert!(offset_of!(MdInput, device) == 20);
    assert!(offset_of!(MdInput, a) == 24);
    assert!(offset_of!(MdInput, b) == 28);
    assert!(offset_of!(MdInput, c) == 32);
    assert!(offset_of!(MdInput, d) == 36);

    #[cfg(target_pointer_width = "64")]
    {
        assert!(size_of::<MdBytes>() == 16);
        assert!(align_of::<MdBytes>() == 8);
        assert!(offset_of!(MdBytes, data) == 0);
        assert!(offset_of!(MdBytes, len) == 8);

        assert!(size_of::<MdVideo>() == 136);
        assert!(align_of::<MdVideo>() == 8);
        assert!(offset_of!(MdVideo, gen) == 0);
        assert!(offset_of!(MdVideo, kind) == 24);
        assert!(offset_of!(MdVideo, pts_us) == 48);
        assert!(offset_of!(MdVideo, decoder_name) == 56);
        assert!(offset_of!(MdVideo, payload) == 120);

        assert!(size_of::<MdPlatformV1>() == 40);
        assert!(align_of::<MdPlatformV1>() == 8);
        assert!(offset_of!(MdPlatformV1, abi_version) == 0);
        assert!(offset_of!(MdPlatformV1, struct_size) == 4);
        assert!(offset_of!(MdPlatformV1, context) == 8);
        assert!(offset_of!(MdPlatformV1, sign) == 16);
        assert!(offset_of!(MdPlatformV1, video) == 24);
        assert!(offset_of!(MdPlatformV1, opus) == 32);
    }
};

/// Validates a borrowed `MdBytes` buffer without dereferencing null pointers on zero length.
///
/// # Safety
/// Caller must ensure `bytes.data` is valid for reads of `bytes.len` bytes for the
/// lifetime `'a` whenever `bytes.len > 0`.
pub unsafe fn validate_bytes<'a>(bytes: MdBytes, max_len: usize) -> Result<&'a [u8], i32> {
    if bytes.len == 0 {
        return Ok(&[]);
    }
    if bytes.data.is_null() {
        return Err(MD_INVALID);
    }
    let len = usize::try_from(bytes.len).map_err(|_| MD_INVALID)?;
    if len > max_len || len > isize::MAX as usize {
        return Err(MD_INVALID);
    }
    // SAFETY: Caller guarantees pointer validity for `len` bytes during the FFI call.
    Ok(unsafe { slice::from_raw_parts(bytes.data, len) })
}

/// Validates a borrowed `MdBytes` buffer as strict UTF-8 within `max_len`.
///
/// # Safety
/// Same requirements as [`validate_bytes`].
pub unsafe fn validate_utf8<'a>(bytes: MdBytes, max_len: usize) -> Result<&'a str, i32> {
    let raw = unsafe { validate_bytes(bytes, max_len)? };
    std::str::from_utf8(raw).map_err(|_| MD_INVALID)
}

/// Validates a borrowed `MdInput` slice within [`MAX_INPUT_BATCH_COUNT`].
///
/// # Safety
/// Caller must ensure `inputs` points to `count` initialized `MdInput` values.
pub unsafe fn validate_inputs<'a>(
    inputs: *const MdInput,
    count: u32,
) -> Result<&'a [MdInput], i32> {
    if count == 0 || count > MAX_INPUT_BATCH_COUNT || inputs.is_null() {
        return Err(MD_INVALID);
    }
    if !(inputs as usize).is_multiple_of(align_of::<MdInput>()) {
        return Err(MD_INVALID);
    }
    // SAFETY: Non-null, aligned, bounded count validated above.
    Ok(unsafe { slice::from_raw_parts(inputs, count as usize) })
}

/// Copies and validates `MdPlatformV1` passed to `md_mobile_create`.
///
/// # Safety
/// Caller must ensure `platform` points to a readable `MdPlatformV1` struct.
pub unsafe fn validate_platform(platform: *const MdPlatformV1) -> Result<ValidatedPlatform, i32> {
    if platform.is_null() {
        return Err(MD_INVALID);
    }
    if !(platform as usize).is_multiple_of(align_of::<MdPlatformV1>()) {
        return Err(MD_INVALID);
    }
    // SAFETY: Non-null, aligned pointer to caller's MdPlatformV1.
    let raw = unsafe { *platform };
    if raw.abi_version != MD_MOBILE_ABI_VERSION {
        return Err(MD_INVALID);
    }
    if raw.struct_size as usize != size_of::<MdPlatformV1>() {
        return Err(MD_INVALID);
    }
    let sign = raw.sign.ok_or(MD_INVALID)?;
    let video = raw.video.ok_or(MD_INVALID)?;
    let opus = raw.opus.ok_or(MD_INVALID)?;
    Ok(ValidatedPlatform {
        context: raw.context,
        sign,
        video,
        opus,
    })
}

#[derive(Clone, Copy)]
pub struct ValidatedPlatform {
    pub context: *mut c_void,
    pub sign: MdSign,
    pub video: MdVideoFn,
    pub opus: MdOpusFn,
}

// SAFETY: Per moondrop_mobile_abi.h, the platform context and callbacks remain valid across
// serialized worker threads until md_mobile_destroy returns MD_OK.
unsafe impl Send for ValidatedPlatform {}
unsafe impl Sync for ValidatedPlatform {}

type DrainHook = Box<dyn FnOnce() + Send>;

/// Lock-free callback & worker drain gate ensuring `md_mobile_destroy` returns `MD_BUSY`
/// until every active callback and background worker has exited.
pub struct CallbackGate {
    stopping: AtomicBool,
    in_flight: AtomicUsize,
    active_workers: AtomicUsize,
    drained: AtomicBool,
    on_drained: Mutex<Option<DrainHook>>,
}

impl Default for CallbackGate {
    fn default() -> Self {
        Self::new()
    }
}

impl CallbackGate {
    pub fn new() -> Self {
        Self {
            stopping: AtomicBool::new(false),
            in_flight: AtomicUsize::new(0),
            active_workers: AtomicUsize::new(0),
            drained: AtomicBool::new(false),
            on_drained: Mutex::new(None),
        }
    }

    pub fn is_stopping(&self) -> bool {
        self.stopping.load(Ordering::SeqCst)
    }

    pub fn in_flight_callbacks(&self) -> usize {
        self.in_flight.load(Ordering::SeqCst)
    }

    pub fn active_workers(&self) -> usize {
        self.active_workers.load(Ordering::SeqCst)
    }

    pub fn is_fully_drained(&self) -> bool {
        self.drained.load(Ordering::SeqCst)
            && self.in_flight.load(Ordering::SeqCst) == 0
            && self.active_workers.load(Ordering::SeqCst) == 0
    }

    /// Acquires a callback execution guard unless stop has already begun.
    pub fn enter_callback(self: &Arc<Self>) -> Option<CallbackGuard> {
        self.in_flight.fetch_add(1, Ordering::SeqCst);
        if self.stopping.load(Ordering::SeqCst) {
            self.leave_callback();
            return None;
        }
        Some(CallbackGuard {
            gate: Arc::clone(self),
        })
    }

    /// Acquires a background worker execution guard unless stop has already begun.
    pub fn enter_worker(self: &Arc<Self>) -> Option<WorkerGuard> {
        self.active_workers.fetch_add(1, Ordering::SeqCst);
        if self.stopping.load(Ordering::SeqCst) {
            self.leave_worker();
            return None;
        }
        Some(WorkerGuard {
            gate: Arc::clone(self),
        })
    }

    /// Initiates stop and registers a one-shot hook executed exactly once when
    /// both `in_flight` and `active_workers` reach zero.
    pub fn begin_stop(&self, on_drained: Option<DrainHook>) -> bool {
        if let Some(hook) = on_drained {
            let mut slot = self.on_drained.lock().unwrap_or_else(|e| e.into_inner());
            if slot.is_none() && !self.drained.load(Ordering::SeqCst) {
                *slot = Some(hook);
            }
        }
        self.stopping.store(true, Ordering::SeqCst);
        self.try_complete_drain()
    }

    fn leave_callback(&self) {
        let prev = self.in_flight.fetch_sub(1, Ordering::SeqCst);
        debug_assert!(prev > 0);
        if prev == 1 {
            let _ = self.try_complete_drain();
        }
    }

    fn leave_worker(&self) {
        let prev = self.active_workers.fetch_sub(1, Ordering::SeqCst);
        debug_assert!(prev > 0);
        if prev == 1 {
            let _ = self.try_complete_drain();
        }
    }

    fn try_complete_drain(&self) -> bool {
        if !self.stopping.load(Ordering::SeqCst) {
            return false;
        }
        if self.in_flight.load(Ordering::SeqCst) != 0
            || self.active_workers.load(Ordering::SeqCst) != 0
        {
            return false;
        }
        let hook = {
            let mut slot = self.on_drained.lock().unwrap_or_else(|e| e.into_inner());
            if self.in_flight.load(Ordering::SeqCst) != 0
                || self.active_workers.load(Ordering::SeqCst) != 0
            {
                return false;
            }
            if self.drained.swap(true, Ordering::SeqCst) {
                return true;
            }
            slot.take()
        };
        if let Some(f) = hook {
            f();
        }
        true
    }
}

pub struct CallbackGuard {
    gate: Arc<CallbackGate>,
}

impl Drop for CallbackGuard {
    fn drop(&mut self) {
        self.gate.leave_callback();
    }
}

pub struct WorkerGuard {
    gate: Arc<CallbackGate>,
}

impl Drop for WorkerGuard {
    fn drop(&mut self) {
        self.gate.leave_worker();
    }
}

/// Safe wrapper over copied `MdPlatformV1` enforcing serialized video/opus dispatch,
/// callback-in-flight accounting, and bounded buffers.
pub struct PlatformBridge {
    table: ValidatedPlatform,
    gate: Arc<CallbackGate>,
    video_serial: Mutex<()>,
    opus_serial: Mutex<()>,
}

impl PlatformBridge {
    pub fn new(table: ValidatedPlatform, gate: Arc<CallbackGate>) -> Self {
        Self {
            table,
            gate,
            video_serial: Mutex::new(()),
            opus_serial: Mutex::new(()),
        }
    }

    pub fn gate(&self) -> &Arc<CallbackGate> {
        &self.gate
    }

    /// Invokes `platform.sign` with bounded buffer retry on `MD_SMALL`.
    /// Must NEVER be called while holding any actor state mutex.
    pub fn invoke_sign(
        &self,
        session_gen: u64,
        key_ref: &[u8],
        purpose: u32,
        algorithm: u32,
        message: &[u8],
        max_out: usize,
    ) -> Result<Zeroizing<Vec<u8>>, i32> {
        if key_ref.is_empty()
            || key_ref.len() > MAX_KEY_REF_BYTES
            || message.len() > MAX_SIGN_MESSAGE_BYTES
            || max_out == 0
        {
            return Err(MD_INVALID);
        }

        let initial_cap = max_out.min(if purpose == MD_CERT_DER { 4_096 } else { 512 });
        let mut out = Zeroizing::new(vec![0u8; initial_cap]);

        for attempt in 0..2 {
            let _guard = self.gate.enter_callback().ok_or(MD_STALE)?;
            let mut inout_len = out.len() as u64;
            let rc = unsafe {
                (self.table.sign)(
                    self.table.context,
                    session_gen,
                    MdBytes::from_slice(key_ref),
                    purpose,
                    algorithm,
                    MdBytes::from_slice(message),
                    out.as_mut_ptr(),
                    &mut inout_len,
                )
            };
            drop(_guard);

            match rc {
                MD_OK => {
                    let actual = usize::try_from(inout_len).map_err(|_| MD_FAILURE)?;
                    if actual == 0 || actual > out.len() {
                        return Err(MD_FAILURE);
                    }
                    out.truncate(actual);
                    return Ok(out);
                }
                MD_SMALL if attempt == 0 => {
                    let needed = usize::try_from(inout_len).map_err(|_| MD_FAILURE)?;
                    if needed == 0 || needed > max_out {
                        return Err(MD_INVALID);
                    }
                    out.resize(needed, 0);
                }
                err => return Err(err),
            }
        }
        Err(MD_FAILURE)
    }

    /// Invokes `platform.video` on a serialized lock independent of actor state.
    /// Must NEVER be called while holding any actor state mutex.
    pub fn invoke_video(&self, video: &MdVideo) -> i32 {
        let _serial = self.video_serial.lock().unwrap_or_else(|e| e.into_inner());
        let Some(_guard) = self.gate.enter_callback() else {
            return MD_STALE;
        };
        // SAFETY: `_guard` ensures platform context remains alive for the duration of the call.
        unsafe { (self.table.video)(self.table.context, video as *const MdVideo) }
    }

    /// Invokes `platform.opus` on an ordered lock independent of actor state.
    /// Must NEVER be called while holding any actor state mutex.
    pub fn invoke_opus(
        &self,
        session_gen: u64,
        audio_route_gen: u64,
        config: u32,
        frame_ms: u32,
        data: &[u8],
    ) -> i32 {
        let _serial = self.opus_serial.lock().unwrap_or_else(|e| e.into_inner());
        let Some(_guard) = self.gate.enter_callback() else {
            return MD_STALE;
        };
        // SAFETY: `_guard` ensures platform context remains alive for the duration of the call.
        unsafe {
            (self.table.opus)(
                self.table.context,
                session_gen,
                audio_route_gen,
                config,
                frame_ms,
                MdBytes::from_slice(data),
            )
        }
    }
}

/// Bridges `moondrop_stream_core::pairing::IdentitySigner` onto `MdPlatformV1::sign`.
pub struct PlatformIdentitySigner {
    bridge: Arc<PlatformBridge>,
    session_gen: u64,
    key_ref: String,
}

impl PlatformIdentitySigner {
    pub fn new(bridge: Arc<PlatformBridge>, session_gen: u64, key_ref: String) -> Self {
        Self {
            bridge,
            session_gen,
            key_ref,
        }
    }
}

impl IdentitySigner for PlatformIdentitySigner {
    fn certificate_chain_der(&self) -> Vec<Vec<u8>> {
        match self.bridge.invoke_sign(
            self.session_gen,
            self.key_ref.as_bytes(),
            MD_CERT_DER,
            0,
            &[],
            MAX_CERT_DER_BYTES,
        ) {
            Ok(der) => vec![der.to_vec()],
            Err(_) => Vec::new(),
        }
    }

    fn supported_algorithms(&self) -> Vec<SignAlgorithm> {
        vec![
            SignAlgorithm::RsaPkcs1v15Sha256,
            SignAlgorithm::RsaPssSha256,
        ]
    }

    fn sign(&self, req: &SignRequest) -> Result<Vec<u8>, SignerError> {
        if req.generation != self.session_gen || req.key_ref != self.key_ref {
            return Err(SignerError::Unauthorized);
        }
        let purpose = match req.purpose {
            SignPurpose::NvhttpPairChallenge => MD_PAIR,
            SignPurpose::NvhttpsTlsHandshake => MD_TLS,
        };
        let algorithm = match req.algorithm {
            SignAlgorithm::RsaPkcs1v15Sha256 => MD_RSA_SHA256,
            SignAlgorithm::RsaPssSha256 => MD_RSA_PSS_SHA256,
        };
        self.bridge
            .invoke_sign(
                req.generation,
                req.key_ref.as_bytes(),
                purpose,
                algorithm,
                &req.message,
                MAX_SIGNATURE_BYTES,
            )
            .map(|sig| sig.to_vec())
            .map_err(|code| match code {
                MD_STALE => SignerError::Unauthorized,
                MD_UNAVAILABLE => SignerError::KeyUnavailable,
                MD_INVALID => SignerError::UnsupportedAlgorithm,
                _ => SignerError::Failed,
            })
    }
}
