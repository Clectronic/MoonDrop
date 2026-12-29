//! Track P drag-and-drop integration suite (`I-D` / `drop_queue`):
//! - REAL Win32 STA HWND + real `OleInitialize` / `RegisterDragDrop` / `RevokeDragDrop` /
//!   `DragAcceptFiles` mutual exclusion (`P-H25`).
//! - REAL COM `IDataObject` (`CF_HDROP` via `build_hglobal_cf_hdrop`) -> real `Win32OleDropTarget`
//!   `IDropTarget::DragEnter` / `DragLeave` / `Drop` -> real `ReleaseStgMedium` + real `DragFinish`
//!   (`Win32HdropPayload`).
//! - Real 10,000-file directory tree + Unicode names on isolated `F:\moondrop-build-cache\tmp-player`.
//! - Real handle-based `validate_and_inspect_identities_on_worker` + `verify_open_file_identity`
//!   preventing TOCTOU swaps (`P-H27`).
//! - Real mid-extraction device-switch freeze proof (`P-H26`).
//! - Slow blocking daemon mock on background worker while real D3D11 + Lunar Bar overlay window
//!   (`LiveStreamRunner::smoke_test_live_window_and_overlay`) renders smoothly on the foreground!

use moondrop_player::{
    CaptureState, DropAcceptedResponse, DropBatchProcessor, DropError, DropQueue,
    DropRegistrationManager, DropRegistrationMode, DropSecurityPolicy, DropSourceKind,
    DropSubmitRequest, DropTransport, InputBindingConfig, InputEvent, InputStateMachine,
    LiveStreamRunner, RawDropPayload, Win32HdropPayload, build_hglobal_cf_hdrop,
    drop::verify_open_file_identity,
};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    io::Read,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
use windows::{
    Win32::{
        Foundation::{DV_E_FORMATETC, E_NOTIMPL, HGLOBAL, HWND, LPARAM, LRESULT, POINTL, WPARAM},
        System::{
            Com::{
                DATADIR_GET, DVASPECT_CONTENT, FORMATETC, IAdviseSink, IDataObject,
                IDataObject_Impl, IEnumFORMATETC, IEnumSTATDATA, STGMEDIUM, STGMEDIUM_0,
                TYMED_HGLOBAL,
            },
            LibraryLoader::GetModuleHandleW,
            Ole::{CF_HDROP, DROPEFFECT_COPY},
            SystemServices::MODIFIERKEYS_FLAGS,
        },
        UI::{
            Shell::HDROP,
            WindowsAndMessaging::{
                CreateWindowExW, DefWindowProcW, DestroyWindow, RegisterClassExW, WINDOW_EX_STYLE,
                WNDCLASSEXW, WS_OVERLAPPEDWINDOW,
            },
        },
    },
    core::{PCWSTR, Result as WinResult, implement},
};

#[implement(IDataObject)]
struct RealCfHdropDataObject {
    paths: Vec<PathBuf>,
}

#[allow(clippy::not_unsafe_ptr_arg_deref)]
impl IDataObject_Impl for RealCfHdropDataObject_Impl {
    fn GetData(&self, pformatetcin: *const FORMATETC) -> WinResult<STGMEDIUM> {
        let fmt = unsafe { &*pformatetcin };
        if fmt.cfFormat != CF_HDROP.0 || (fmt.tymed & (TYMED_HGLOBAL.0 as u32)) == 0 {
            return Err(DV_E_FORMATETC.into());
        }
        let hglob = build_hglobal_cf_hdrop(&self.paths).map_err(|_| DV_E_FORMATETC)?;
        Ok(STGMEDIUM {
            tymed: TYMED_HGLOBAL.0 as u32,
            u: STGMEDIUM_0 { hGlobal: hglob },
            pUnkForRelease: std::mem::ManuallyDrop::new(None),
        })
    }

    fn GetDataHere(&self, _: *const FORMATETC, _: *mut STGMEDIUM) -> WinResult<()> {
        Err(E_NOTIMPL.into())
    }

    fn QueryGetData(&self, pformatetc: *const FORMATETC) -> windows::core::HRESULT {
        let fmt = unsafe { &*pformatetc };
        if fmt.cfFormat == CF_HDROP.0 && (fmt.tymed & (TYMED_HGLOBAL.0 as u32)) != 0 {
            windows::Win32::Foundation::S_OK
        } else {
            DV_E_FORMATETC
        }
    }

    fn GetCanonicalFormatEtc(
        &self,
        _: *const FORMATETC,
        _: *mut FORMATETC,
    ) -> windows::core::HRESULT {
        E_NOTIMPL
    }

    fn SetData(
        &self,
        _: *const FORMATETC,
        _: *const STGMEDIUM,
        _: windows::core::BOOL,
    ) -> WinResult<()> {
        Err(E_NOTIMPL.into())
    }

    fn EnumFormatEtc(&self, _dwdirection: u32) -> WinResult<IEnumFORMATETC> {
        let _ = DATADIR_GET;
        let _ = DVASPECT_CONTENT;
        Err(E_NOTIMPL.into())
    }

    fn DAdvise(
        &self,
        _: *const FORMATETC,
        _: u32,
        _: windows::core::Ref<'_, IAdviseSink>,
    ) -> WinResult<u32> {
        Err(E_NOTIMPL.into())
    }

    fn DUnadvise(&self, _: u32) -> WinResult<()> {
        Err(E_NOTIMPL.into())
    }

    fn EnumDAdvise(&self) -> WinResult<IEnumSTATDATA> {
        Err(E_NOTIMPL.into())
    }
}

struct StaHwndGuard(HWND);

impl StaHwndGuard {
    fn create() -> Self {
        unsafe extern "system" fn wndproc(
            hwnd: HWND,
            msg: u32,
            wparam: WPARAM,
            lparam: LPARAM,
        ) -> LRESULT {
            unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
        }
        let cls: Vec<u16> = "MoonDropDropQueueTestWnd\0".encode_utf16().collect();
        let hinst = unsafe { GetModuleHandleW(None) }.unwrap_or_default();
        let wc = WNDCLASSEXW {
            cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
            lpfnWndProc: Some(wndproc),
            hInstance: hinst.into(),
            lpszClassName: PCWSTR(cls.as_ptr()),
            ..Default::default()
        };
        let _ = unsafe { RegisterClassExW(&wc) };
        let hwnd = unsafe {
            CreateWindowExW(
                WINDOW_EX_STYLE(0),
                PCWSTR(cls.as_ptr()),
                PCWSTR(cls.as_ptr()),
                WS_OVERLAPPEDWINDOW,
                0,
                0,
                320,
                240,
                None,
                None,
                Some(hinst.into()),
                None,
            )
        }
        .expect("create real STA HWND for I-D");
        Self(hwnd)
    }
}

impl Drop for StaHwndGuard {
    fn drop(&mut self) {
        if !self.0.0.is_null() {
            let _ = unsafe { DestroyWindow(self.0) };
        }
    }
}

type ReceivedTrees = Arc<Mutex<Vec<(DropSubmitRequest, BTreeMap<String, String>)>>>;

struct SlowMockDaemon {
    delay: Duration,
    tree_root: PathBuf,
    received_trees: ReceivedTrees,
}

impl DropTransport for SlowMockDaemon {
    fn submit_drop(&mut self, req: &DropSubmitRequest) -> Result<DropAcceptedResponse, String> {
        // Simulate a slow daemon / network handoff blocking ONLY the background worker thread!
        thread::sleep(self.delay);
        let mut hashes = BTreeMap::new();
        assert_eq!(
            req.paths,
            vec![self.tree_root.to_string_lossy().into_owned()],
            "N2-15: directory drop must submit validated top-level path without flattening leaf files"
        );
        assert_eq!(
            req.verified_files.len(),
            10_000,
            "DropBatchProcessor must provide VerifiedFileIdentity for every inspected leaf file"
        );
        for ident in &req.verified_files {
            // P-H27: Open each file and re-verify handle identity BEFORE reading bytes!
            let mut f = fs::File::open(&ident.path).map_err(|e| e.to_string())?;
            verify_open_file_identity(&f, ident).map_err(|e| format!("{e:?}"))?;
            let mut data = Vec::new();
            f.read_to_end(&mut data).map_err(|e| e.to_string())?;
            let rel = ident
                .path
                .strip_prefix(&self.tree_root)
                .map(|r| r.to_string_lossy().into_owned())
                .unwrap_or_else(|_| {
                    ident
                        .path
                        .file_name()
                        .unwrap()
                        .to_string_lossy()
                        .into_owned()
                });
            hashes.insert(rel, format!("{:x}", Sha256::digest(&data)));
        }
        let mut g = self.received_trees.lock().unwrap();
        let idx = g.len() + 1;
        g.push((req.clone(), hashes));
        Ok(DropAcceptedResponse {
            batch_id: format!("id-batch-{idx}"),
            transfer_ids: vec![format!("id-tx-{idx}")],
        })
    }
}

struct MidExtractionSwitchPayload {
    queue: Arc<DropQueue>,
    paths: Vec<PathBuf>,
    release_count: Arc<AtomicUsize>,
}

impl RawDropPayload for MidExtractionSwitchPayload {
    fn source_kind(&self) -> DropSourceKind {
        DropSourceKind::OleCfHdrop
    }
    fn is_virtual_or_blocking_stream(&self) -> bool {
        false
    }
    fn extract_paths(&mut self) -> Result<Vec<PathBuf>, DropError> {
        // P-H26: Host switches device DURING extraction — frozen batch MUST keep original device!
        self.queue
            .set_active_target_device("device-switched-mid-extract");
        Ok(self.paths.clone())
    }
    fn release_native(&mut self) {
        self.release_count.fetch_add(1, Ordering::AcqRel);
    }
}

#[test]
fn i_d_ten_thousand_files_real_sta_ole_wm_live_overlay_nonblocking_and_sha256_tree() {
    let root = PathBuf::from(r"F:\moondrop-build-cache\tmp-player\id-10k-fixture");
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();

    // Create 10,000 small files distributed across 50 subdirectories + Unicode folder & file names!
    let tree_dir = root.join("投放目录_日本語_🌙");
    let mut expected_hashes = BTreeMap::new();
    for bucket in 0..50u32 {
        let sub = tree_dir.join(format!("sub_{bucket:02}"));
        fs::create_dir_all(&sub).unwrap();
        for item in 0..200u32 {
            let file_idx = bucket * 200 + item;
            let fname = format!("f_{file_idx:05}.txt");
            let fpath = sub.join(&fname);
            let content = format!("md3-file-{file_idx}");
            fs::write(&fpath, content.as_bytes()).unwrap();
            let rel = fpath
                .strip_prefix(&tree_dir)
                .unwrap()
                .to_string_lossy()
                .into_owned();
            expected_hashes.insert(rel, format!("{:x}", Sha256::digest(content.as_bytes())));
        }
    }
    assert_eq!(expected_hashes.len(), 10_000);

    let queue = Arc::new(DropQueue::new("device-host-01"));

    // 1. REAL Win32 STA HWND + real OleInitialize + RegisterDragDrop + DragAcceptFiles mutual exclusion (P-H25)!
    let hwnd_guard = StaHwndGuard::create();
    let mut reg = DropRegistrationManager::default();
    let target_com = reg
        .enable_ole_for_hwnd(hwnd_guard.0, Arc::clone(&queue), None)
        .expect("real STA OleInitialize + RegisterDragDrop");
    let release_counter = reg.ole_release_counter();
    assert_eq!(reg.mode(), DropRegistrationMode::OlePrimary);

    // 2. Real COM IDropTarget::DragEnter shows overlay; DragLeave creates ZERO orders!
    let data_obj: IDataObject = RealCfHdropDataObject {
        paths: vec![tree_dir.clone()],
    }
    .into();
    let mut eff = DROPEFFECT_COPY;
    unsafe {
        target_com.DragEnter(
            &data_obj,
            MODIFIERKEYS_FLAGS(0),
            POINTL { x: 10, y: 10 },
            &mut eff,
        )
    }
    .expect("real IDropTarget::DragEnter");
    assert!(queue.is_overlay_active());
    unsafe { target_com.DragLeave() }.expect("real IDropTarget::DragLeave");
    assert!(!queue.is_overlay_active());
    assert!(queue.is_empty());

    // 3. Drop enters while input is Captured -> neutralize input first, NEVER forward drag mouse to remote!
    let mut sm = InputStateMachine::new(InputBindingConfig::default(), 32).unwrap();
    sm.reduce(InputEvent::FirstFrameAuthorized { ts_ms: 0 });
    assert_eq!(sm.state(), CaptureState::Captured);
    sm.reduce(InputEvent::ExplicitRelease { ts_ms: 10 });
    assert_eq!(sm.state(), CaptureState::LocalReleased);

    // 4. Real COM IDropTarget::Drop with 10,000-file directory on UI thread -> MUST return instantaneously
    //    and invoke real ReleaseStgMedium exactly once!
    let ui_tid = thread::current().id();
    let t0 = Instant::now();
    let mut drop_eff = DROPEFFECT_COPY;
    unsafe {
        target_com.Drop(
            &data_obj,
            MODIFIERKEYS_FLAGS(0),
            POINTL { x: 20, y: 20 },
            &mut drop_eff,
        )
    }
    .expect("real IDropTarget::Drop");
    let ui_elapsed = t0.elapsed();
    assert!(
        ui_elapsed < Duration::from_millis(25),
        "UI callback blocked for {ui_elapsed:?} — must be non-blocking!"
    );
    assert_eq!(
        release_counter.load(Ordering::Acquire),
        1,
        "P-H25: real ReleaseStgMedium must run once"
    );

    // Switch active device immediately AFTER drop -> immutable batch MUST still go to `device-host-01`!
    queue.set_active_target_device("device-other-02");

    let audit = queue.audit_snapshot();
    assert_eq!(audit.callback_thread_id, Some(ui_tid));
    assert!(audit.callback_qpc > 0);
    assert_eq!(audit.fs_stat_calls_on_ui, 0);
    assert_eq!(audit.network_calls_on_ui, 0);
    assert_eq!(audit.recursive_walks_on_ui, 0);

    // Verify mutual exclusion transition from OLE -> WM_DROPFILES revokes OLE on real HWND!
    reg.enable_wm_fallback_for_hwnd(hwnd_guard.0)
        .expect("enable WM_DROPFILES fallback on real HWND");
    assert_eq!(reg.mode(), DropRegistrationMode::WmDropFilesFallback);
    assert_eq!(reg.ole_revoke_calls, 1);

    // 5. Process on a SEPARATE background worker thread while a REAL D3D11 + Lunar Bar overlay window
    //    renders concurrently on the foreground (upgrading Section 13 I-D blindspot)!
    let received = Arc::new(Mutex::new(Vec::new()));
    let q_bg = Arc::clone(&queue);
    let recv_bg = Arc::clone(&received);
    let tree_root_bg = tree_dir.clone();
    let worker = thread::spawn(move || {
        let worker_tid = thread::current().id();
        assert_ne!(worker_tid, ui_tid, "drop worker MUST run off the UI thread");
        let batch = q_bg.try_pop().expect("queued batch");
        assert!(batch.drop_id.starts_with("drop-"));
        let mut proc = DropBatchProcessor::new(
            SlowMockDaemon {
                delay: Duration::from_millis(250),
                tree_root: tree_root_bg,
                received_trees: recv_bg,
            },
            DropSecurityPolicy::default(),
        );
        let resp1 = proc
            .process_batch(&q_bg, &batch)
            .expect("worker processes 10k tree");
        // Idempotent retry MUST return exact same batch without duplicate transfer!
        let resp2 = proc.process_batch(&q_bg, &batch).expect("idempotent retry");
        assert_eq!(resp1, resp2);
        assert_eq!(proc.accepted_submissions, 1);
    });

    // Stage pinned FFmpeg DLLs beside the integration-test binary so P-H08 strict SHA-256
    // verification loads strictly from `current_exe().parent()`.
    let exe_dir = std::env::current_exe()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    let ffmpeg_bin = Path::new(r"F:\moondrop-build-cache\deps\ffmpeg\bin");
    for dll in ["avutil-61.dll", "swresample-7.dll", "avcodec-63.dll"] {
        let dst = exe_dir.join(dll);
        if !dst.is_file() {
            fs::copy(ffmpeg_bin.join(dll), &dst).expect("stage pinned FFmpeg DLL next to test exe");
        }
    }

    // Execute real D3D11 + HWND + Lunar Bar overlay present on foreground while worker is blocked!
    let h264_bytes = fs::read(Path::new(
        r"F:\moondrop-build-cache\tmp-player\media\bars.h264",
    ))
    .expect("read pinned bars.h264");
    let (presents, overlay_draws) =
        LiveStreamRunner::smoke_test_live_window_and_overlay(&h264_bytes, 640, 360)
            .expect("live D3D11 + Lunar Bar overlay while drop worker runs");
    assert_eq!(presents, 1);
    assert_eq!(overlay_draws, 1);

    let mut ui_ticks = 0u32;
    while !worker.is_finished() {
        sm.reduce(InputEvent::Tick {
            ts_ms: 100 + u64::from(ui_ticks) * 16,
        });
        ui_ticks += 1;
        thread::sleep(Duration::from_millis(10));
    }
    worker.join().unwrap();

    // 6. Verify EXACT single submission, immutable target device, and 10,000-file SHA-256 tree integrity!
    {
        let rec = received.lock().unwrap();
        assert_eq!(rec.len(), 1);
        assert_eq!(rec[0].0.target_device_id.as_deref(), Some("device-host-01"));
        assert_eq!(rec[0].0.active_host_hint, None);
        assert_eq!(rec[0].1, expected_hashes);
    }

    // 7. P-H26: Verify mid-extraction device switch still freezes the original entry device!
    let q_freeze = Arc::new(DropQueue::new("device-frozen-orig"));
    let mid_rel = Arc::new(AtomicUsize::new(0));
    let mut mid_payload = MidExtractionSwitchPayload {
        queue: Arc::clone(&q_freeze),
        paths: vec![root.clone()],
        release_count: Arc::clone(&mid_rel),
    };
    let _ = q_freeze.enqueue_on_ui_callback(&mut mid_payload).unwrap();
    assert_eq!(mid_rel.load(Ordering::Acquire), 1);
    let frozen_batch = q_freeze.try_pop().unwrap();
    assert_eq!(frozen_batch.target_device_id, "device-frozen-orig");
    assert_eq!(
        q_freeze.active_target_device(),
        "device-switched-mid-extract"
    );

    // 8. Verify REAL Win32HdropPayload (DragQueryFileW + DragFinish) security rejection (UNC) creates ZERO transfers!
    let hglob_unc: HGLOBAL =
        build_hglobal_cf_hdrop(&[PathBuf::from(r"\\evil\share\payload.exe")]).unwrap();
    let mut bad_wm = Win32HdropPayload::new(HDROP(hglob_unc.0));
    let bad_id = queue.enqueue_on_ui_callback(&mut bad_wm).unwrap();
    let bad_batch = queue.try_pop().unwrap();
    assert_eq!(bad_batch.drop_id, bad_id);
    let mut proc_sec = DropBatchProcessor::new(
        SlowMockDaemon {
            delay: Duration::from_millis(1),
            tree_root: tree_dir.clone(),
            received_trees: Arc::clone(&received),
        },
        DropSecurityPolicy::default(),
    );
    assert!(matches!(
        proc_sec.process_batch(&queue, &bad_batch),
        Err(DropError::UncRejected(_))
    ));
    assert_eq!(
        received.lock().unwrap().len(),
        1,
        "rejected drop must produce 0 orders"
    );

    reg.revoke_all();
    let _ = fs::remove_dir_all(&root);
}
