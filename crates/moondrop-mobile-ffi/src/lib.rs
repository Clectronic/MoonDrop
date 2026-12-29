//! Android C/JNI FFI session actor boundary (`libmoondrop_mobile.so`) for MoonDrop 3.0.
//!
//! Exports all 11 C ABI symbols declared in `android/app/src/main/cpp/moondrop_mobile_abi.h`
//! with strict zero-unwind `catch_unwind` guards, pointer/UTF-8/`abi_version`/`struct_size`
//! validation, monotonic generation gating, bounded event polling, and callback drain tracking.

pub mod abi;
pub mod actor;
pub mod config;
pub mod events;
pub mod input_bridge;

use crate::abi::{
    validate_inputs, validate_platform, validate_utf8, MdBytes, MdGeneration, MdInput,
    MdPlatformV1, MAX_COMMAND_JSON_BYTES, MAX_CONFIG_JSON_BYTES, MAX_TEXT_UTF8_BYTES, MD_EMPTY,
    MD_FAILURE, MD_INVALID, MD_MOBILE_ABI_VERSION, MD_OK, MD_SMALL,
};
pub use crate::actor::MdMobileHandle;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::slice;

fn ffi_guard<F: FnOnce() -> i32>(f: F) -> i32 {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or(MD_FAILURE)
}

#[no_mangle]
pub extern "C" fn md_mobile_abi_version() -> u32 {
    MD_MOBILE_ABI_VERSION
}

/// Creates a new opaque session handle using a copied `MdPlatformV1` table.
///
/// # Safety
/// `platform` must point to a valid `MdPlatformV1` and `out` must be a valid writable pointer.
#[no_mangle]
pub unsafe extern "C" fn md_mobile_create(
    platform: *const MdPlatformV1,
    out: *mut *mut MdMobileHandle,
) -> i32 {
    ffi_guard(|| {
        if out.is_null() {
            return MD_INVALID;
        }
        // SAFETY: `out` is non-null per check above; initialize to null before any fallible step.
        unsafe {
            *out = std::ptr::null_mut();
        }
        let validated = match unsafe { validate_platform(platform) } {
            Ok(v) => v,
            Err(code) => return code,
        };
        let handle = match MdMobileHandle::create(validated) {
            Ok(h) => h,
            Err(code) => return code,
        };
        // SAFETY: `out` was verified non-null above.
        unsafe {
            *out = Box::into_raw(Box::new(handle));
        }
        MD_OK
    })
}

/// Starts the session actor with `session_gen` and UTF-8 JSON `config_json`.
///
/// # Safety
/// `handle` must be a live handle returned by `md_mobile_create`; `config_json` must be valid
/// for reads during this call.
#[no_mangle]
pub unsafe extern "C" fn md_mobile_start(
    handle: *mut MdMobileHandle,
    session_gen: u64,
    config_json: MdBytes,
) -> i32 {
    ffi_guard(|| {
        if handle.is_null() {
            return MD_INVALID;
        }
        let json_str = match unsafe { validate_utf8(config_json, MAX_CONFIG_JSON_BYTES) } {
            Ok(s) => s,
            Err(code) => return code,
        };
        // SAFETY: `handle` is non-null and live per C ABI contract.
        let actor = unsafe { &*handle };
        actor.start(session_gen, json_str)
    })
}

/// Submits a non-blocking UTF-8 JSON control command to the active session.
///
/// # Safety
/// `handle` must be a live handle; `command_json` must be valid for reads during this call.
#[no_mangle]
pub unsafe extern "C" fn md_mobile_command(
    handle: *mut MdMobileHandle,
    session_gen: u64,
    command_json: MdBytes,
) -> i32 {
    ffi_guard(|| {
        if handle.is_null() {
            return MD_INVALID;
        }
        let json_str = match unsafe { validate_utf8(command_json, MAX_COMMAND_JSON_BYTES) } {
            Ok(s) => s,
            Err(code) => return code,
        };
        // SAFETY: `handle` is non-null and live per C ABI contract.
        let actor = unsafe { &*handle };
        actor.command(session_gen, json_str)
    })
}

/// Notifies Surface attachment (`attached != 0`) or detachment (`attached == 0`).
///
/// # Safety
/// `handle` must be a live handle returned by `md_mobile_create`.
#[no_mangle]
pub unsafe extern "C" fn md_mobile_surface(
    handle: *mut MdMobileHandle,
    gen: MdGeneration,
    attached: u32,
) -> i32 {
    ffi_guard(|| {
        if handle.is_null() {
            return MD_INVALID;
        }
        // SAFETY: `handle` is non-null and live per C ABI contract.
        let actor = unsafe { &*handle };
        actor.surface(gen, attached)
    })
}

/// Submits a batch of `MdInput` records tagged with `(session_gen, codec_gen, surface_gen)`.
///
/// # Safety
/// `handle` must be a live handle and `inputs` must point to `count` valid `MdInput` values.
#[no_mangle]
pub unsafe extern "C" fn md_mobile_input_batch(
    handle: *mut MdMobileHandle,
    gen: MdGeneration,
    inputs: *const MdInput,
    count: u32,
) -> i32 {
    ffi_guard(|| {
        if handle.is_null() {
            return MD_INVALID;
        }
        let records = match unsafe { validate_inputs(inputs, count) } {
            Ok(r) => r,
            Err(code) => return code,
        };
        // SAFETY: `handle` is non-null and live per C ABI contract.
        let actor = unsafe { &*handle };
        actor.input_batch(gen, records)
    })
}

/// Submits standard UTF-8 text (never Modified UTF-8) gated by generation and input epoch.
///
/// # Safety
/// `handle` must be a live handle and `utf8` must be valid for reads during this call.
#[no_mangle]
pub unsafe extern "C" fn md_mobile_text(
    handle: *mut MdMobileHandle,
    gen: MdGeneration,
    epoch: u64,
    utf8: MdBytes,
) -> i32 {
    ffi_guard(|| {
        if handle.is_null() {
            return MD_INVALID;
        }
        let text = match unsafe { validate_utf8(utf8, MAX_TEXT_UTF8_BYTES) } {
            Ok(s) => s,
            Err(code) => return code,
        };
        // SAFETY: `handle` is non-null and live per C ABI contract.
        let actor = unsafe { &*handle };
        actor.text(gen, epoch, text)
    })
}

/// Updates monotonic audio route generation and output gate (`enabled != 0`).
///
/// # Safety
/// `handle` must be a live handle returned by `md_mobile_create`.
#[no_mangle]
pub unsafe extern "C" fn md_mobile_audio_route(
    handle: *mut MdMobileHandle,
    session_gen: u64,
    route_gen: u64,
    enabled: u32,
) -> i32 {
    ffi_guard(|| {
        if handle.is_null() {
            return MD_INVALID;
        }
        // SAFETY: `handle` is non-null and live per C ABI contract.
        let actor = unsafe { &*handle };
        actor.audio_route(session_gen, route_gen, enabled)
    })
}

/// Polls the next UTF-8 JSON event into `out`.
///
/// On entry `*inout_len` is the capacity of `out`. On `MD_OK`, `*inout_len` receives the exact
/// written byte length. On `MD_SMALL`, `*inout_len` receives the required byte length and the
/// head event remains queued. On `MD_EMPTY`, `*inout_len` is set to `0`.
///
/// # Safety
/// `handle` must be live, `inout_len` must be a valid writable pointer, and when `*inout_len > 0`,
/// `out` must be valid for writes of `*inout_len` bytes.
#[no_mangle]
pub unsafe extern "C" fn md_mobile_poll_event(
    handle: *mut MdMobileHandle,
    session_gen: u64,
    out: *mut u8,
    inout_len: *mut u64,
) -> i32 {
    ffi_guard(|| {
        if handle.is_null() || inout_len.is_null() {
            return MD_INVALID;
        }
        // SAFETY: `inout_len` is verified non-null.
        let raw_cap = unsafe { *inout_len };
        if raw_cap > 0 && out.is_null() {
            return MD_INVALID;
        }
        let cap = usize::try_from(raw_cap).unwrap_or(usize::MAX);
        if cap > isize::MAX as usize {
            return MD_INVALID;
        }
        // SAFETY: `handle` is non-null and live per C ABI contract.
        let actor = unsafe { &*handle };
        match actor.poll_event(session_gen, cap) {
            Ok(Some(bytes)) => {
                if !bytes.is_empty() {
                    // SAFETY: `cap >= bytes.len() > 0` guarantees `out` is non-null and writable.
                    let dst = unsafe { slice::from_raw_parts_mut(out, bytes.len()) };
                    dst.copy_from_slice(&bytes);
                }
                // SAFETY: `inout_len` is valid and writable.
                unsafe {
                    *inout_len = bytes.len() as u64;
                }
                MD_OK
            }
            Ok(None) => {
                // SAFETY: `inout_len` is valid and writable.
                unsafe {
                    *inout_len = 0;
                }
                MD_EMPTY
            }
            Err((MD_SMALL, required)) => {
                // SAFETY: `inout_len` is valid and writable.
                unsafe {
                    *inout_len = required as u64;
                }
                MD_SMALL
            }
            Err((code, _)) => code,
        }
    })
}

/// Initiates deterministic shutdown and callback drain for `session_gen`.
///
/// # Safety
/// `handle` must be a live handle returned by `md_mobile_create`.
#[no_mangle]
pub unsafe extern "C" fn md_mobile_stop(handle: *mut MdMobileHandle, session_gen: u64) -> i32 {
    ffi_guard(|| {
        if handle.is_null() {
            return MD_INVALID;
        }
        // SAFETY: `handle` is non-null and live per C ABI contract.
        let actor = unsafe { &*handle };
        actor.stop(session_gen)
    })
}

/// Destroys `handle` once all callbacks and background workers have drained.
///
/// Returns `MD_BUSY` while callbacks or workers are still in flight (leaving `handle` alive for
/// retry). Returns `MD_OK` and consumes `handle` exactly once when drained.
///
/// # Safety
/// `handle` must be a live handle returned by `md_mobile_create` and must not be used again
/// after this call returns `MD_OK`.
#[no_mangle]
pub unsafe extern "C" fn md_mobile_destroy(handle: *mut MdMobileHandle) -> i32 {
    ffi_guard(|| {
        if handle.is_null() {
            return MD_INVALID;
        }
        // SAFETY: Inspect via shared reference before deciding whether to reclaim ownership.
        let actor = unsafe { &*handle };
        let rc = actor.try_begin_destroy();
        if rc != MD_OK {
            return rc;
        }
        // SAFETY: `try_begin_destroy` guaranteed zero in-flight callbacks/workers and unique
        // ownership of the destruction transition.
        let boxed = unsafe { Box::from_raw(handle) };
        boxed.shutdown_runtime();
        MD_OK
    })
}

#[cfg(test)]
mod tests;
