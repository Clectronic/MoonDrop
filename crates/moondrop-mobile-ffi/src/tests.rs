use crate::abi::*;
use crate::actor::LifecycleState;
use crate::config::{MobileTransportMode, SessionConfigDto};
use crate::events::{EventQueue, EVENT_QUEUE_CAPACITY};
use crate::*;
use moondrop_core::config::{EncoderProfile, StreamFecRouteTier};
use moondrop_stream_core::input::{CaptureState, MouseButton, PhysicalKey, RemoteAction};
use moondrop_stream_core::pairing::{
    IdentitySigner, SignAlgorithm, SignPurpose, SignRequest, SignerError,
};
use serde_json::{json, Map, Value};
use std::ffi::c_void;
use std::mem::size_of;
use std::ptr;
use std::slice;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

struct MockPlatformState {
    sign_calls: AtomicUsize,
    video_calls: AtomicUsize,
    opus_calls: AtomicUsize,
    sign_return_code: Mutex<i32>,
    sign_payload: Mutex<Vec<u8>>,
    cert_der: Mutex<Vec<u8>>,
    block_sign: Option<Arc<BlockingGate>>,
}

struct BlockingGate {
    entered: Mutex<bool>,
    entered_cv: Condvar,
    release: Mutex<bool>,
    release_cv: Condvar,
}

impl BlockingGate {
    fn new() -> Self {
        Self {
            entered: Mutex::new(false),
            entered_cv: Condvar::new(),
            release: Mutex::new(false),
            release_cv: Condvar::new(),
        }
    }

    fn enter_and_wait(&self) {
        {
            let mut entered = self.entered.lock().unwrap();
            *entered = true;
            self.entered_cv.notify_all();
        }
        let mut rel = self.release.lock().unwrap();
        while !*rel {
            rel = self.release_cv.wait(rel).unwrap();
        }
    }

    fn wait_until_entered(&self, timeout: Duration) -> bool {
        let mut entered = self.entered.lock().unwrap();
        let deadline = Instant::now() + timeout;
        while !*entered {
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            let (guard, _) = self
                .entered_cv
                .wait_timeout(entered, deadline - now)
                .unwrap();
            entered = guard;
        }
        true
    }

    fn release(&self) {
        let mut rel = self.release.lock().unwrap();
        *rel = true;
        self.release_cv.notify_all();
    }
}

impl MockPlatformState {
    fn new() -> Box<Self> {
        Box::new(Self {
            sign_calls: AtomicUsize::new(0),
            video_calls: AtomicUsize::new(0),
            opus_calls: AtomicUsize::new(0),
            sign_return_code: Mutex::new(MD_OK),
            sign_payload: Mutex::new(vec![0xAA; 64]),
            cert_der: Mutex::new(vec![0x30, 0x82, 0x01, 0x0A, 0x55, 0x66]),
            block_sign: None,
        })
    }

    fn platform_table(&mut self) -> MdPlatformV1 {
        MdPlatformV1 {
            abi_version: MD_MOBILE_ABI_VERSION,
            struct_size: size_of::<MdPlatformV1>() as u32,
            context: (self as *mut Self).cast::<c_void>(),
            sign: Some(mock_sign),
            video: Some(mock_video),
            opus: Some(mock_opus),
        }
    }
}

unsafe extern "C" fn mock_sign(
    ctx: *mut c_void,
    _session_gen: u64,
    key_ref: MdBytes,
    purpose: u32,
    _algorithm: u32,
    _message: MdBytes,
    out: *mut u8,
    inout_len: *mut u64,
) -> i32 {
    if ctx.is_null() || out.is_null() || inout_len.is_null() || key_ref.data.is_null() {
        return MD_INVALID;
    }
    let state = unsafe { &*(ctx.cast::<MockPlatformState>()) };
    state.sign_calls.fetch_add(1, Ordering::SeqCst);

    if let Some(ref gate) = state.block_sign {
        gate.enter_and_wait();
    }

    let forced_rc = *state.sign_return_code.lock().unwrap();
    if forced_rc != MD_OK {
        return forced_rc;
    }

    let bytes = if purpose == MD_CERT_DER {
        state.cert_der.lock().unwrap().clone()
    } else {
        state.sign_payload.lock().unwrap().clone()
    };

    let cap = unsafe { *inout_len } as usize;
    if cap < bytes.len() {
        unsafe {
            *inout_len = bytes.len() as u64;
        }
        return MD_SMALL;
    }
    unsafe {
        slice::from_raw_parts_mut(out, bytes.len()).copy_from_slice(&bytes);
        *inout_len = bytes.len() as u64;
    }
    MD_OK
}

unsafe extern "C" fn mock_video(ctx: *mut c_void, video: *const MdVideo) -> i32 {
    if ctx.is_null() || video.is_null() {
        return MD_INVALID;
    }
    let state = unsafe { &*(ctx.cast::<MockPlatformState>()) };
    state.video_calls.fetch_add(1, Ordering::SeqCst);
    let v = unsafe { &*video };
    if v.kind == MD_CSD {
        MD_NEED_IDR
    } else {
        MD_OK
    }
}

unsafe extern "C" fn mock_opus(
    ctx: *mut c_void,
    _session_gen: u64,
    _route_gen: u64,
    _config: u32,
    frame_ms: u32,
    _data: MdBytes,
) -> i32 {
    if ctx.is_null() || !matches!(frame_ms, 5 | 10 | 20) {
        return MD_INVALID;
    }
    let state = unsafe { &*(ctx.cast::<MockPlatformState>()) };
    state.opus_calls.fetch_add(1, Ordering::SeqCst);
    MD_OK
}

fn poll_all_events(handle: *mut MdMobileHandle, session_gen: u64) -> Vec<Value> {
    let mut out = Vec::new();
    let mut buf = vec![0u8; 65_536];
    loop {
        let mut len = buf.len() as u64;
        let rc = unsafe { md_mobile_poll_event(handle, session_gen, buf.as_mut_ptr(), &mut len) };
        if rc == MD_EMPTY {
            break;
        }
        assert_eq!(rc, MD_OK, "unexpected poll rc {rc}");
        let json: Value = serde_json::from_slice(&buf[..len as usize]).expect("valid event json");
        out.push(json);
    }
    out
}

#[test]
fn abi_version_struct_size_pointer_and_utf8_validation() {
    assert_eq!(md_mobile_abi_version(), 1);

    let mut mock = MockPlatformState::new();
    let valid_table = mock.platform_table();

    // Null out pointer rejected
    assert_eq!(
        unsafe { md_mobile_create(&valid_table, ptr::null_mut()) },
        MD_INVALID
    );

    // Null platform rejected and *out set to null
    let mut handle: *mut MdMobileHandle = ptr::dangling_mut();
    assert_eq!(
        unsafe { md_mobile_create(ptr::null(), &mut handle) },
        MD_INVALID
    );
    assert!(handle.is_null());

    // Wrong abi_version rejected
    let mut bad_ver = valid_table;
    bad_ver.abi_version = 2;
    assert_eq!(
        unsafe { md_mobile_create(&bad_ver, &mut handle) },
        MD_INVALID
    );
    assert!(handle.is_null());

    // Wrong struct_size rejected
    let mut bad_size = valid_table;
    bad_size.struct_size = (size_of::<MdPlatformV1>() - 4) as u32;
    assert_eq!(
        unsafe { md_mobile_create(&bad_size, &mut handle) },
        MD_INVALID
    );
    assert!(handle.is_null());

    // Missing required callbacks rejected
    let mut no_sign = valid_table;
    no_sign.sign = None;
    assert_eq!(
        unsafe { md_mobile_create(&no_sign, &mut handle) },
        MD_INVALID
    );
    let mut no_video = valid_table;
    no_video.video = None;
    assert_eq!(
        unsafe { md_mobile_create(&no_video, &mut handle) },
        MD_INVALID
    );
    let mut no_opus = valid_table;
    no_opus.opus = None;
    assert_eq!(
        unsafe { md_mobile_create(&no_opus, &mut handle) },
        MD_INVALID
    );

    // Null handle rejected across all entrypoints
    let gen = MdGeneration {
        session_gen: 1,
        codec_gen: 1,
        surface_gen: 1,
    };
    let mut len = 16u64;
    let mut buf = [0u8; 16];
    let sample_input = MdInput::default();
    assert_eq!(
        unsafe { md_mobile_start(ptr::null_mut(), 1, MdBytes::empty()) },
        MD_INVALID
    );
    assert_eq!(
        unsafe { md_mobile_command(ptr::null_mut(), 1, MdBytes::empty()) },
        MD_INVALID
    );
    assert_eq!(
        unsafe { md_mobile_surface(ptr::null_mut(), gen, 1) },
        MD_INVALID
    );
    assert_eq!(
        unsafe { md_mobile_input_batch(ptr::null_mut(), gen, &sample_input, 1) },
        MD_INVALID
    );
    assert_eq!(
        unsafe { md_mobile_text(ptr::null_mut(), gen, 1, MdBytes::empty()) },
        MD_INVALID
    );
    assert_eq!(
        unsafe { md_mobile_audio_route(ptr::null_mut(), 1, 1, 1) },
        MD_INVALID
    );
    assert_eq!(
        unsafe { md_mobile_poll_event(ptr::null_mut(), 1, buf.as_mut_ptr(), &mut len) },
        MD_INVALID
    );
    assert_eq!(unsafe { md_mobile_stop(ptr::null_mut(), 1) }, MD_INVALID);
    assert_eq!(unsafe { md_mobile_destroy(ptr::null_mut()) }, MD_INVALID);

    // Create valid handle and verify invalid UTF-8 / null-data-with-len rejection
    assert_eq!(
        unsafe { md_mobile_create(&valid_table, &mut handle) },
        MD_OK
    );
    assert!(!handle.is_null());

    let bad_utf8: [u8; 3] = [0xFF, 0xFE, 0xFD];
    assert_eq!(
        unsafe { md_mobile_start(handle, 1, MdBytes::from_slice(&bad_utf8)) },
        MD_INVALID
    );
    let null_with_len = MdBytes {
        data: ptr::null(),
        len: 10,
    };
    assert_eq!(
        unsafe { md_mobile_start(handle, 1, null_with_len) },
        MD_INVALID
    );
    assert_eq!(
        unsafe { md_mobile_start(handle, 0, MdBytes::from_slice(b"{}")) },
        MD_INVALID
    );

    assert_eq!(
        unsafe { md_mobile_start(handle, 1, MdBytes::from_slice(b"{}")) },
        MD_OK
    );
    assert_eq!(
        unsafe { md_mobile_command(handle, 1, MdBytes::from_slice(&bad_utf8)) },
        MD_INVALID
    );
    assert_eq!(
        unsafe { md_mobile_text(handle, gen, 1, MdBytes::from_slice(&bad_utf8)) },
        MD_INVALID
    );
    assert_eq!(
        unsafe { md_mobile_poll_event(handle, 1, ptr::null_mut(), ptr::null_mut()) },
        MD_INVALID
    );

    assert_eq!(unsafe { md_mobile_destroy(handle) }, MD_OK);
}

#[test]
fn full_lifecycle_input_neutralization_and_poll_md_small_preserves_head() {
    let mut mock = MockPlatformState::new();
    let table = mock.platform_table();
    let mut handle = ptr::null_mut();
    assert_eq!(unsafe { md_mobile_create(&table, &mut handle) }, MD_OK);

    let cfg =
        br#"{"mesh_transport_mode":"udp_preferred","mesh_execution_mode":"android_userspace"}"#;
    assert_eq!(
        unsafe { md_mobile_start(handle, 7, MdBytes::from_slice(cfg)) },
        MD_OK
    );

    // Verify MD_SMALL preserves head event and reports exact required length
    let mut tiny = [0u8; 4];
    let mut len = tiny.len() as u64;
    assert_eq!(
        unsafe { md_mobile_poll_event(handle, 7, tiny.as_mut_ptr(), &mut len) },
        MD_SMALL
    );
    let required = len as usize;
    assert!(required > 4, "started JSON event must exceed 4 bytes");

    // Second poll with exact required length reads the exact head JSON event
    let mut exact = vec![0u8; required];
    let mut exact_len = exact.len() as u64;
    assert_eq!(
        unsafe { md_mobile_poll_event(handle, 7, exact.as_mut_ptr(), &mut exact_len) },
        MD_OK
    );
    assert_eq!(exact_len as usize, required);
    let started: Value = serde_json::from_slice(&exact).expect("valid started json");
    assert_eq!(started["session_gen"], 7);
    assert_eq!(started["event"], "started");

    // Queue is now empty
    let mut empty_len = exact.len() as u64;
    assert_eq!(
        unsafe { md_mobile_poll_event(handle, 7, exact.as_mut_ptr(), &mut empty_len) },
        MD_EMPTY
    );
    assert_eq!(empty_len, 0);

    // Attach Surface (codec_gen=1, surface_gen=1)
    let g1 = MdGeneration {
        session_gen: 7,
        codec_gen: 1,
        surface_gen: 1,
    };
    assert_eq!(unsafe { md_mobile_surface(handle, g1, 1) }, MD_OK);

    // Input before first frame must NOT be forwarded even with current epoch!
    let cur_epoch = unsafe { &*handle }.snapshot_for_test().input_epoch;
    let pre_key = MdInput {
        epoch: cur_epoch,
        time_ms: 10,
        kind: MD_KEY,
        device: 1,
        a: 31, // KEYCODE_C held before first frame -> suppressed
        b: 1,
        c: 0,
        d: 0,
    };
    assert_eq!(
        unsafe { md_mobile_input_batch(handle, g1, &pre_key, 1) },
        MD_OK
    );
    assert_eq!(
        unsafe {
            md_mobile_text(
                handle,
                g1,
                cur_epoch,
                MdBytes::from_slice("blocked".as_bytes()),
            )
        },
        MD_STALE
    );
    {
        let snap = unsafe { &*handle }.snapshot_for_test();
        assert!(snap.forwarded_actions.is_empty());
        assert!(snap.forwarded_texts.is_empty());
    }

    // Present first frame -> opens input gate
    let ff = br#"{"op":"first_frame_presented","codec_gen":1,"surface_gen":1,"ts_ms":20}"#;
    assert_eq!(
        unsafe { md_mobile_command(handle, 7, MdBytes::from_slice(ff)) },
        MD_OK
    );

    // Submit key A down + Mouse Left down with current epoch
    let batch = [
        MdInput {
            epoch: cur_epoch,
            time_ms: 30,
            kind: MD_KEY,
            device: 1,
            a: 29, // KEYCODE_A -> VK_A
            b: 1,
            c: 0,
            d: 0,
        },
        MdInput {
            epoch: cur_epoch,
            time_ms: 31,
            kind: MD_BUTTON,
            device: 2,
            a: 1, // Left button
            b: 1,
            c: 0,
            d: 0,
        },
    ];
    assert_eq!(
        unsafe { md_mobile_input_batch(handle, g1, batch.as_ptr(), batch.len() as u32) },
        MD_OK
    );

    // Valid UTF-8 text (CJK + Emoji)
    let utf8_msg = "你好 MoonDrop 🚀";
    assert_eq!(
        unsafe {
            md_mobile_text(
                handle,
                g1,
                cur_epoch,
                MdBytes::from_slice(utf8_msg.as_bytes()),
            )
        },
        MD_OK
    );

    {
        let snap = unsafe { &*handle }.snapshot_for_test();
        assert_eq!(snap.session_gen, 7);
        assert!(snap.surface_attached);
        assert!(snap.first_frame_presented);
        assert_eq!(snap.capture_state, Some(CaptureState::Captured));
        assert_eq!(snap.forwarded_down_len, 1);
        assert_eq!(snap.forwarded_texts.len(), 1);
        assert_eq!(snap.forwarded_texts[0].text, utf8_msg);
        assert_eq!(snap.policy.execution_mode, "android_userspace");
        assert!(snap.event_queue_len >= 1);
        assert!(matches!(
            snap.forwarded_actions.as_slice(),
            [
                RemoteAction::KeyDown {
                    key: PhysicalKey::KEY_A,
                    ..
                },
                RemoteAction::MouseButtonDown {
                    button: MouseButton::Left,
                    ..
                }
            ]
        ));
    }

    // Detach surface -> MUST neutralize held key A & Mouse Left in reverse order!
    assert_eq!(unsafe { md_mobile_surface(handle, g1, 0) }, MD_OK);
    {
        let snap = unsafe { &*handle }.snapshot_for_test();
        assert!(!snap.surface_attached);
        assert_eq!(snap.capture_state, Some(CaptureState::LocalReleased));
        assert_eq!(snap.forwarded_down_len, 0);
        assert!(snap.input_epoch > cur_epoch);
        assert!(matches!(
            &snap.forwarded_actions[2..],
            [
                RemoteAction::MouseButtonUp {
                    button: MouseButton::Left,
                    ..
                },
                RemoteAction::KeyUp {
                    key: PhysicalKey::KEY_A,
                    ..
                }
            ]
        ));
    }

    // Stop & poll final "stopped" event & destroy
    assert_eq!(unsafe { md_mobile_stop(handle, 7) }, MD_OK);
    let events = poll_all_events(handle, 7);
    assert!(
        events
            .iter()
            .any(|e| e["event"] == "stopped" && e["session_gen"] == 7 && e["drained"] == true),
        "expected terminal stopped event, got: {events:?}"
    );
    assert_eq!(unsafe { md_mobile_destroy(handle) }, MD_OK);
}

#[test]
fn stale_generations_and_epochs_rejected_without_mutating_session() {
    let mut mock = MockPlatformState::new();
    let table = mock.platform_table();
    let mut handle = ptr::null_mut();
    assert_eq!(unsafe { md_mobile_create(&table, &mut handle) }, MD_OK);
    assert_eq!(
        unsafe { md_mobile_start(handle, 10, MdBytes::from_slice(b"{}")) },
        MD_OK
    );

    // Restart with stale session_gen rejected
    assert_eq!(
        unsafe { md_mobile_start(handle, 9, MdBytes::from_slice(b"{}")) },
        MD_STALE
    );
    assert_eq!(
        unsafe { md_mobile_start(handle, 10, MdBytes::from_slice(b"{}")) },
        MD_STALE
    );
    assert_eq!(
        unsafe { md_mobile_start(handle, 11, MdBytes::from_slice(b"{}")) },
        MD_BUSY
    );

    let g_active = MdGeneration {
        session_gen: 10,
        codec_gen: 2,
        surface_gen: 2,
    };
    assert_eq!(unsafe { md_mobile_surface(handle, g_active, 1) }, MD_OK);

    // Stale session_gen / codec_gen / surface_gen rejected
    let stale_session = MdGeneration {
        session_gen: 9,
        codec_gen: 2,
        surface_gen: 2,
    };
    let stale_codec = MdGeneration {
        session_gen: 10,
        codec_gen: 1,
        surface_gen: 2,
    };
    let stale_surface = MdGeneration {
        session_gen: 10,
        codec_gen: 3,
        surface_gen: 1,
    };
    assert_eq!(
        unsafe { md_mobile_surface(handle, stale_session, 1) },
        MD_STALE
    );
    assert_eq!(
        unsafe { md_mobile_surface(handle, stale_codec, 1) },
        MD_STALE
    );
    assert_eq!(
        unsafe { md_mobile_surface(handle, stale_surface, 1) },
        MD_STALE
    );

    // Audio route monotonic check
    assert_eq!(unsafe { md_mobile_audio_route(handle, 10, 5, 1) }, MD_OK);
    assert_eq!(unsafe { md_mobile_audio_route(handle, 10, 4, 1) }, MD_STALE);
    assert_eq!(unsafe { md_mobile_audio_route(handle, 9, 6, 1) }, MD_STALE);

    // First frame then stale epoch rejection
    let ff = br#"{"op":"first_frame_presented","codec_gen":2,"surface_gen":2,"ts_ms":50}"#;
    assert_eq!(
        unsafe { md_mobile_command(handle, 10, MdBytes::from_slice(ff)) },
        MD_OK
    );
    let epoch = unsafe { &*handle }.snapshot_for_test().input_epoch;
    assert!(epoch >= 2);
    let stale_input = MdInput {
        epoch: epoch - 1,
        time_ms: 51,
        kind: MD_KEY,
        device: 1,
        a: 29,
        b: 1,
        c: 0,
        d: 0,
    };
    assert_eq!(
        unsafe { md_mobile_input_batch(handle, g_active, &stale_input, 1) },
        MD_STALE
    );
    assert_eq!(
        unsafe { md_mobile_text(handle, g_active, epoch - 1, MdBytes::from_slice(b"old")) },
        MD_STALE
    );

    // Stale stop does NOT stop active session
    assert_eq!(unsafe { md_mobile_stop(handle, 9) }, MD_STALE);
    assert_eq!(
        unsafe { &*handle }.snapshot_for_test().lifecycle,
        LifecycleState::Active
    );

    assert_eq!(unsafe { md_mobile_stop(handle, 10) }, MD_OK);
    // Submissions after stop return MD_STALE
    assert_eq!(
        unsafe { md_mobile_command(handle, 10, MdBytes::from_slice(ff)) },
        MD_STALE
    );
    assert_eq!(unsafe { md_mobile_destroy(handle) }, MD_OK);
}

#[test]
fn destroy_returns_md_busy_while_callback_in_flight_then_md_ok_once_drained() {
    let gate = Arc::new(BlockingGate::new());
    let mut mock = MockPlatformState::new();
    mock.block_sign = Some(Arc::clone(&gate));
    let table = mock.platform_table();

    let mut handle = ptr::null_mut();
    assert_eq!(unsafe { md_mobile_create(&table, &mut handle) }, MD_OK);
    assert_eq!(
        unsafe { md_mobile_start(handle, 42, MdBytes::from_slice(b"{}")) },
        MD_OK
    );

    // Launch background signing callback via command
    let sign_cmd = br#"{"op":"sign_async","key_ref":"pair/test-key","purpose":"pair","algorithm":"rsa_sha256","message":"hello"}"#;
    assert_eq!(
        unsafe { md_mobile_command(handle, 42, MdBytes::from_slice(sign_cmd)) },
        MD_OK
    );

    // Wait until C sign callback is actively in flight
    assert!(
        gate.wait_until_entered(Duration::from_secs(3)),
        "sign callback did not enter in time"
    );

    // Stop must remain non-blocking even while callback is executing!
    assert_eq!(unsafe { md_mobile_stop(handle, 42) }, MD_OK);
    {
        let snap = unsafe { &*handle }.snapshot_for_test();
        assert_eq!(snap.lifecycle, LifecycleState::Stopping);
        assert!(snap.in_flight_callbacks >= 1);
        assert!(snap.active_workers >= 1);
        assert!(!snap.drained);
    }

    // md_mobile_destroy MUST return MD_BUSY while callback is in flight!
    assert_eq!(unsafe { md_mobile_destroy(handle) }, MD_BUSY);
    assert_eq!(unsafe { md_mobile_destroy(handle) }, MD_BUSY);

    // Unblock callback and wait for drain completion
    gate.release();
    let deadline = Instant::now() + Duration::from_secs(3);
    while !unsafe { &*handle }.snapshot_for_test().drained {
        assert!(Instant::now() < deadline, "callback failed to drain");
        std::thread::sleep(Duration::from_millis(5));
    }

    let events = poll_all_events(handle, 42);
    assert!(
        events
            .iter()
            .any(|e| e["event"] == "stopped" && e["drained"] == true),
        "expected drained stopped event after callback exit: {events:?}"
    );

    // Once drained, md_mobile_destroy succeeds with MD_OK and frees handle once
    assert_eq!(unsafe { md_mobile_destroy(handle) }, MD_OK);
}

#[test]
fn external_sign_bridge_identity_signer_and_md_small_retry() {
    let mut mock = MockPlatformState::new();
    // Large signature forcing MD_SMALL resize retry (> 512 bytes)
    *mock.sign_payload.lock().unwrap() = vec![0x5A; 768];
    *mock.cert_der.lock().unwrap() = vec![0x30; 5_000];
    let table = mock.platform_table();

    let mut handle = ptr::null_mut();
    assert_eq!(unsafe { md_mobile_create(&table, &mut handle) }, MD_OK);
    assert_eq!(
        unsafe { md_mobile_start(handle, 3, MdBytes::from_slice(b"{}")) },
        MD_OK
    );

    let bridge = unsafe { &*handle }.platform_bridge();
    let signer = PlatformIdentitySigner::new(bridge, 3, "pair/key-1".to_string());

    // Certificate chain retrieval handles MD_SMALL (> 4096 B initial buffer)
    let chain = signer.certificate_chain_der();
    assert_eq!(chain.len(), 1);
    assert_eq!(chain[0].len(), 5_000);

    // Pair challenge via RSA-PKCS1v15-SHA256
    let pair_req = SignRequest {
        key_ref: "pair/key-1".to_string(),
        purpose: SignPurpose::NvhttpPairChallenge,
        algorithm: SignAlgorithm::RsaPkcs1v15Sha256,
        message: b"raw-pair-challenge".to_vec(),
        generation: 3,
    };
    let sig = pair_req
        .delegate(&signer, "pair/key-1", SignPurpose::NvhttpPairChallenge, 3)
        .expect("pair sign should succeed after MD_SMALL retry");
    assert_eq!(sig.len(), 768);

    // TLS handshake via RSA-PSS-SHA256
    let tls_req = SignRequest {
        key_ref: "pair/key-1".to_string(),
        purpose: SignPurpose::NvhttpsTlsHandshake,
        algorithm: SignAlgorithm::RsaPssSha256,
        message: b"tls-verify-bytes".to_vec(),
        generation: 3,
    };
    let tls_sig = tls_req
        .delegate(&signer, "pair/key-1", SignPurpose::NvhttpsTlsHandshake, 3)
        .expect("tls sign should succeed");
    assert_eq!(tls_sig.len(), 768);

    // Unauthorized generation / key_ref / mismatched algorithm rejected before C callback
    let calls_before = mock.sign_calls.load(Ordering::SeqCst);
    assert_eq!(
        pair_req.delegate(&signer, "pair/other", SignPurpose::NvhttpPairChallenge, 3),
        Err(SignerError::Unauthorized)
    );
    assert_eq!(
        pair_req.delegate(&signer, "pair/key-1", SignPurpose::NvhttpPairChallenge, 4),
        Err(SignerError::Unauthorized)
    );
    assert_eq!(mock.sign_calls.load(Ordering::SeqCst), calls_before);

    // KeyUnavailable mapping
    *mock.sign_return_code.lock().unwrap() = MD_UNAVAILABLE;
    assert_eq!(
        pair_req.delegate(&signer, "pair/key-1", SignPurpose::NvhttpPairChallenge, 3),
        Err(SignerError::KeyUnavailable)
    );

    assert_eq!(unsafe { md_mobile_destroy(handle) }, MD_OK);
}

#[test]
fn cross_isp_config_validation_tcp_suppression_and_udp_fec_interlock() {
    // 1. TCP/BGP mode suppresses KCP proxy and UDP FEC; auto FEC stays route-tier (25% / 30%)
    let tcp_json = r#"{
        "mesh_transport_mode": "tcp_bgp_anti_throttle",
        "mesh_execution_mode": "android_userspace",
        "mesh_force_bgp_relay": true,
        "mesh_enable_kcp_proxy": true,
        "mesh_enable_udp_fec": true,
        "allow_cloud_relay_emergency": true,
        "mesh_relays": [{"priority": 1, "uri": "tcp://relay.example.com:11010"}],
        "fec_percentage": null,
        "wan_yuv444": false,
        "yuv444": true,
        "cloud_relay_max_bitrate_kbps": 12000
    }"#;
    let (_, tcp_policy) = SessionConfigDto::parse_and_validate(tcp_json).expect("valid tcp config");
    assert_eq!(
        tcp_policy.transport_mode,
        MobileTransportMode::TcpBgpAntiThrottle
    );
    assert!(!tcp_policy.effective_kcp_proxy);
    assert!(!tcp_policy.effective_udp_fec);
    assert_eq!(tcp_policy.auto_fec_lan, 10);
    assert_eq!(tcp_policy.auto_fec_ipv6, 15);
    assert_eq!(tcp_policy.auto_fec_mesh_p2p, 25);
    assert_eq!(tcp_policy.auto_fec_relayed_or_unknown, 30);
    assert!(!tcp_policy.effective_wan_yuv444);
    assert_eq!(
        tcp_policy.effective_wan_encoder_profile,
        EncoderProfile::WanStable
    );
    assert_eq!(tcp_policy.wan_start_bitrate_kbps, 12_000);
    assert_eq!(tcp_policy.relay_fps_cap, 60);

    // 2. UDP mode with mesh_enable_udp_fec=true clamps auto Capture FEC to 10% across all tiers
    let udp_fec_json = r#"{
        "mesh_transport_mode": "udp_preferred",
        "mesh_execution_mode": "android_userspace",
        "mesh_enable_kcp_proxy": true,
        "mesh_enable_udp_fec": true,
        "fec_percentage": null,
        "wan_yuv444": true,
        "yuv444": true,
        "cloud_relay_max_bitrate_kbps": 15000
    }"#;
    let (_, udp_policy) =
        SessionConfigDto::parse_and_validate(udp_fec_json).expect("valid udp fec config");
    assert!(udp_policy.effective_kcp_proxy);
    assert!(udp_policy.effective_udp_fec);
    assert_eq!(udp_policy.auto_fec_lan, 10);
    assert_eq!(udp_policy.auto_fec_ipv6, 10);
    assert_eq!(udp_policy.auto_fec_mesh_p2p, 10);
    assert_eq!(udp_policy.auto_fec_relayed_or_unknown, 10);
    assert_eq!(
        udp_policy
            .capture_fec_request(StreamFecRouteTier::RelayedOrUnknown, true)
            .fec_percentage,
        10
    );
    assert!(udp_policy.effective_wan_yuv444);

    // 3. Manual fec_percentage overrides interlock and clamps to 10..=40
    let manual_json = r#"{
        "mesh_transport_mode": "udp_preferred",
        "mesh_enable_udp_fec": true,
        "fec_percentage": 35
    }"#;
    let (_, manual_policy) = SessionConfigDto::parse_and_validate(manual_json).unwrap();
    assert_eq!(manual_policy.auto_fec_mesh_p2p, 35);
    assert_eq!(manual_policy.auto_fec_relayed_or_unknown, 35);

    // 4. Invalid configs rejected cleanly
    assert!(
        SessionConfigDto::parse_and_validate(r#"{"mesh_execution_mode":"windows_tun"}"#).is_err()
    );
    assert!(SessionConfigDto::parse_and_validate(
        r#"{"mesh_force_bgp_relay":true,"allow_cloud_relay_emergency":false}"#
    )
    .is_err());
    assert!(SessionConfigDto::parse_and_validate(r#"{"cloud_relay_max_bitrate_kbps":0}"#).is_err());
    assert!(
        SessionConfigDto::parse_and_validate(r#"{"cloud_relay_max_bitrate_kbps":60000}"#).is_err()
    );
    assert!(
        SessionConfigDto::parse_and_validate(
            r#"{"device_capabilities":{"version":1,"can_control":true,"can_host_capture":true,"can_host_terminal":false,"can_receive_drop":false}}"#
        )
        .is_err()
    );
}

#[test]
fn bounded_event_queue_preserves_critical_and_terminal_events() {
    let mut q = EventQueue::new(EVENT_QUEUE_CAPACITY);
    let mut crit = Map::new();
    crit.insert("tag".to_string(), json!("keep"));
    q.push_json(1, "lease", crit, true, false);

    // Flood with 300 non-critical telemetry events
    for i in 0..300u32 {
        let mut f = Map::new();
        f.insert("seq".to_string(), json!(i));
        q.push_json(1, "telemetry", f, false, false);
    }
    assert_eq!(q.len(), EVENT_QUEUE_CAPACITY);
    assert!(q.dropped_non_critical >= 45);
    assert_eq!(q.dropped_critical, 0);

    // Terminal stopped event must always be accepted
    q.push_json(1, "stopped", Map::new(), true, true);
    assert_eq!(q.len(), EVENT_QUEUE_CAPACITY);

    let mut saw_lease = false;
    let mut saw_stopped = false;
    while let Ok(Some(bytes)) = q.poll_into(65_536) {
        let v: Value = serde_json::from_slice(&bytes).unwrap();
        if v["event"] == "lease" {
            saw_lease = true;
        }
        if v["event"] == "stopped" {
            saw_stopped = true;
        }
    }
    assert!(saw_lease, "critical lease event must not be evicted");
    assert!(saw_stopped, "terminal stopped event must be preserved");
}

#[test]
fn media_terminal_transfer_and_route_commands_wire_upstream_crates() {
    let mut mock = MockPlatformState::new();
    let table = mock.platform_table();
    let mut handle = ptr::null_mut();
    assert_eq!(unsafe { md_mobile_create(&table, &mut handle) }, MD_OK);
    assert_eq!(
        unsafe { md_mobile_start(handle, 1, MdBytes::from_slice(b"{}")) },
        MD_OK
    );

    // Attach surface and push valid H.264 CSD + AU -> invokes platform.video
    let g1 = MdGeneration {
        session_gen: 1,
        codec_gen: 1,
        surface_gen: 1,
    };
    assert_eq!(unsafe { md_mobile_surface(handle, g1, 1) }, MD_OK);

    let bad_csd = br#"{"op":"video_csd","sps":[1,2],"pps":[3,4]}"#;
    assert_eq!(
        unsafe { md_mobile_command(handle, 1, MdBytes::from_slice(bad_csd)) },
        MD_INVALID
    );

    let good_csd =
        br#"{"op":"video_csd","sps":[0,0,0,1,103,66,0,30],"pps":[0,0,0,1,104,206,56,128]}"#;
    assert_eq!(
        unsafe { md_mobile_command(handle, 1, MdBytes::from_slice(good_csd)) },
        MD_NEED_IDR
    );
    let good_au =
        br#"{"op":"video_au","random_access":true,"pts_us":16667,"payload":[0,0,0,1,101,1]}"#;
    assert_eq!(
        unsafe { md_mobile_command(handle, 1, MdBytes::from_slice(good_au)) },
        MD_OK
    );
    assert_eq!(mock.video_calls.load(Ordering::SeqCst), 2);

    // Audio route + Opus config + packet + PLC -> invokes platform.opus
    assert_eq!(unsafe { md_mobile_audio_route(handle, 1, 1, 1) }, MD_OK);
    let opus_cfg = br#"{"op":"audio_opus","config":true,"frame_ms":10}"#;
    let opus_pkt = br#"{"op":"audio_opus","config":false,"frame_ms":10,"data":[1,2,3]}"#;
    let opus_plc = br#"{"op":"audio_opus","config":false,"frame_ms":10,"data":[]}"#;
    assert_eq!(
        unsafe { md_mobile_command(handle, 1, MdBytes::from_slice(opus_cfg)) },
        MD_OK
    );
    assert_eq!(
        unsafe { md_mobile_command(handle, 1, MdBytes::from_slice(opus_pkt)) },
        MD_OK
    );
    assert_eq!(
        unsafe { md_mobile_command(handle, 1, MdBytes::from_slice(opus_plc)) },
        MD_OK
    );
    assert_eq!(mock.opus_calls.load(Ordering::SeqCst), 3);

    // Stream start validates RTSP session URL (rejects plaintext rtsp://, accepts rtspenc://)
    let bad_rtsp = br#"{"op":"stream_start","session_url":"rtsp://10.144.0.2:48010","expected_host":"10.144.0.2","expected_rtsp_port":48010}"#;
    assert_eq!(
        unsafe { md_mobile_command(handle, 1, MdBytes::from_slice(bad_rtsp)) },
        MD_INVALID
    );
    let good_rtsp = br#"{"op":"stream_start","session_url":"rtspenc://10.144.0.2:48010","expected_host":"10.144.0.2","expected_rtsp_port":48010,"width":1920,"height":1080,"fps":60}"#;
    assert_eq!(
        unsafe { md_mobile_command(handle, 1, MdBytes::from_slice(good_rtsp)) },
        MD_OK
    );

    // Terminal VT lifecycle
    let term_open = br#"{"op":"terminal_open","shell":"powershell","cols":80,"rows":24}"#;
    let term_in = br#"{"op":"terminal_input","data":"MoonDrop OK\r\n"}"#;
    let term_resize = br#"{"op":"terminal_resize","cols":100,"rows":30}"#;
    let term_close = br#"{"op":"terminal_close"}"#;
    assert_eq!(
        unsafe { md_mobile_command(handle, 1, MdBytes::from_slice(term_open)) },
        MD_OK
    );
    assert_eq!(
        unsafe { md_mobile_command(handle, 1, MdBytes::from_slice(term_in)) },
        MD_OK
    );
    assert_eq!(
        unsafe { md_mobile_command(handle, 1, MdBytes::from_slice(term_resize)) },
        MD_OK
    );
    assert_eq!(
        unsafe { md_mobile_command(handle, 1, MdBytes::from_slice(term_close)) },
        MD_OK
    );

    // File drop path_guard rejects traversal and accepts valid single name
    let bad_drop = br#"{"op":"file_drop","transfer_id":"t1","display_name":"../evil.bin","size":100,"seekable":true}"#;
    assert_eq!(
        unsafe { md_mobile_command(handle, 1, MdBytes::from_slice(bad_drop)) },
        MD_INVALID
    );
    let good_drop = br#"{"op":"file_drop","transfer_id":"t1","display_name":"photo.png","size":1024,"seekable":true,"reopenable":true}"#;
    assert_eq!(
        unsafe { md_mobile_command(handle, 1, MdBytes::from_slice(good_drop)) },
        MD_OK
    );

    // Route selection using VerifiedPeerEndpoint + RouteSelector + quic_endpoint
    let cert_hex = "a".repeat(64);
    let route_cmd = json!({
        "op": "route_select",
        "device_id": "win-host-1",
        "logical_ip": "10.144.0.2",
        "daemon_cert_sha256": cert_hex,
        "transfer_port": 29876,
        "quic_port": 29878,
        "observation": "direct"
    })
    .to_string();
    assert_eq!(
        unsafe { md_mobile_command(handle, 1, MdBytes::from_slice(route_cmd.as_bytes())) },
        MD_OK
    );

    let events = poll_all_events(handle, 1);
    assert!(events.iter().any(|e| e["event"] == "terminal_ready"));
    assert!(events
        .iter()
        .any(|e| e["event"] == "terminal_screen" && e["text"] == "MoonDrop OK"));
    assert!(events.iter().any(|e| e["event"] == "transfer_queued"));
    assert!(events
        .iter()
        .any(|e| e["event"] == "route_selected" && e["verified_p2p"] == true));

    assert_eq!(unsafe { md_mobile_destroy(handle) }, MD_OK);
}

#[test]
fn panic_inside_ffi_guard_is_caught_and_never_unwinds() {
    let called = AtomicBool::new(false);
    let rc = ffi_guard(|| {
        called.store(true, Ordering::SeqCst);
        panic!("simulated internal panic");
    });
    assert!(called.load(Ordering::SeqCst));
    assert_eq!(rc, MD_FAILURE);
}

#[test]
fn multi_source_hid_and_bt_key_ownership_plus_transport_reconfig_and_route_invalidation() {
    let mut mock = MockPlatformState::new();
    let table = mock.platform_table();
    let mut handle = ptr::null_mut();
    assert_eq!(unsafe { md_mobile_create(&table, &mut handle) }, MD_OK);
    assert_eq!(
        unsafe { md_mobile_start(handle, 99, MdBytes::from_slice(b"{}")) },
        MD_OK
    );

    let g = MdGeneration {
        session_gen: 99,
        codec_gen: 1,
        surface_gen: 1,
    };
    assert_eq!(unsafe { md_mobile_surface(handle, g, 1) }, MD_OK);
    let ff = br#"{"op":"first_frame_presented","codec_gen":1,"surface_gen":1,"ts_ms":5}"#;
    assert_eq!(
        unsafe { md_mobile_command(handle, 99, MdBytes::from_slice(ff)) },
        MD_OK
    );

    let epoch = unsafe { &*handle }.snapshot_for_test().input_epoch;
    // Two distinct sources (Bluetooth device=1 and USB HID device=2) press KEYCODE_W (51)
    let downs = [
        MdInput {
            epoch,
            time_ms: 10,
            kind: MD_KEY,
            device: 1,
            a: 51,
            b: 1,
            c: 0,
            d: 0,
        },
        MdInput {
            epoch,
            time_ms: 11,
            kind: MD_HID,
            device: 2,
            a: 51,
            b: 1,
            c: 0,
            d: 0,
        },
        MdInput {
            epoch,
            time_ms: 12,
            kind: MD_PAD,
            device: 3,
            a: 0,
            b: 0x0010,
            c: 1,
            d: 1,
        },
    ];
    assert_eq!(
        unsafe { md_mobile_input_batch(handle, g, downs.as_ptr(), downs.len() as u32) },
        MD_OK
    );
    // Only ONE KeyDown emitted across both sources!
    {
        let snap = unsafe { &*handle }.snapshot_for_test();
        let key_downs = snap
            .forwarded_actions
            .iter()
            .filter(|a| {
                matches!(
                    a,
                    RemoteAction::KeyDown {
                        key: PhysicalKey::KEY_W,
                        ..
                    }
                )
            })
            .count();
        assert_eq!(key_downs, 1);
    }

    // Releasing Bluetooth source alone MUST NOT release remote KEY_W while USB HID still holds it
    let up_bt = MdInput {
        epoch,
        time_ms: 15,
        kind: MD_KEY,
        device: 1,
        a: 51,
        b: 0,
        c: 0,
        d: 0,
    };
    assert_eq!(
        unsafe { md_mobile_input_batch(handle, g, &up_bt, 1) },
        MD_OK
    );
    {
        let snap = unsafe { &*handle }.snapshot_for_test();
        assert_eq!(snap.forwarded_down_len, 1);
    }

    // Live route invalidation neutralizes remaining held USB HID key & gamepad!
    let inv = br#"{"op":"invalidate_route","route_gen":2,"target":"win-host-1"}"#;
    assert_eq!(
        unsafe { md_mobile_command(handle, 99, MdBytes::from_slice(inv)) },
        MD_OK
    );
    {
        let snap = unsafe { &*handle }.snapshot_for_test();
        assert_eq!(snap.forwarded_down_len, 0);
        assert!(snap.forwarded_actions.iter().any(|a| matches!(
            a,
            RemoteAction::KeyUp {
                key: PhysicalKey::KEY_W,
                ..
            }
        )));
        assert!(snap
            .forwarded_actions
            .iter()
            .any(|a| matches!(a, RemoteAction::GamepadZero { slot: 0, .. })));
    }

    // Live transport reconfiguration updates resolved policy cleanly
    let reconf =
        br#"{"op":"transport","mesh_transport_mode":"udp_preferred","mesh_enable_udp_fec":true}"#;
    assert_eq!(
        unsafe { md_mobile_command(handle, 99, MdBytes::from_slice(reconf)) },
        MD_OK
    );
    {
        let snap = unsafe { &*handle }.snapshot_for_test();
        assert!(snap.policy.effective_udp_fec);
        assert_eq!(snap.policy.auto_fec_mesh_p2p, 10);
    }

    assert_eq!(unsafe { md_mobile_destroy(handle) }, MD_OK);
}
