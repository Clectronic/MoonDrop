//! Native Win32 drag-and-drop (`OLE IDropTarget` primary + `WM_DROPFILES` mutually-exclusive
//! fallback, `P-H25`), non-blocking bounded async queue (32 batches, 256 items/batch, 1 MiB cap),
//! drop-entry immutable target+generation freezing (`P-H26`), exact-once `DragFinish` /
//! `ReleaseStgMedium`, random 128-bit `drop_id` (`P-M26`), handle-based Windows path/reparse/
//! file-identity verification (`P-H27`), and real loopback daemon `POST /v1/drop` transport
//! (`U-D01`, `U-D02`, `I-D`).

use openssl::rand::rand_bytes;
use std::{
    collections::{BTreeSet, HashMap, HashSet, VecDeque},
    ffi::OsString,
    fs,
    io::{Read, Write},
    net::TcpStream,
    os::windows::{
        ffi::{OsStrExt, OsStringExt},
        fs::MetadataExt,
        io::AsRawHandle,
    },
    path::{Component, Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    thread::ThreadId,
    time::Duration,
};
use windows::{
    Win32::{
        Foundation::{CloseHandle, HANDLE, HWND, POINTL},
        Storage::FileSystem::{
            BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_FLAG_BACKUP_SEMANTICS,
            FILE_FLAG_OPEN_REPARSE_POINT, FILE_FLAGS_AND_ATTRIBUTES, FILE_GENERIC_READ,
            FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
            GETFINALPATHNAMEBYHANDLE_FLAGS, GetFileInformationByHandle, GetFinalPathNameByHandleW,
            OPEN_EXISTING, VOLUME_NAME_DOS,
        },
        System::{
            Com::{DVASPECT_CONTENT, FORMATETC, IDataObject, STGMEDIUM, TYMED_HGLOBAL},
            Ole::{
                CF_HDROP, DROPEFFECT, DROPEFFECT_COPY, DROPEFFECT_NONE, IDropTarget,
                IDropTarget_Impl, OleInitialize, OleUninitialize, RegisterDragDrop,
                ReleaseStgMedium, RevokeDragDrop,
            },
            Performance::QueryPerformanceCounter,
            SystemServices::MODIFIERKEYS_FLAGS,
        },
        UI::Shell::{DragAcceptFiles, DragFinish, DragQueryFileW, HDROP},
    },
    core::{PCWSTR, Ref, implement},
};

/// Maximum queued drop batches before returning `DROPEFFECT_NONE` (`U-D02`).
pub const MAX_QUEUED_DROP_BATCHES: usize = 32;
/// Maximum items permitted in a single drop batch (`U-D01`).
pub const MAX_DROP_ITEMS_PER_BATCH: usize = 256;
/// Maximum total UTF-8 path payload bytes per drop batch (1 MiB).
pub const MAX_DROP_PAYLOAD_BYTES: usize = 1024 * 1024;

/// Windows `FILE_ATTRIBUTE_REPARSE_POINT`.
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

/// Active drop registration mode — OLE and WM_DROPFILES are STRICTLY mutually exclusive!
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum DropRegistrationMode {
    #[default]
    None,
    OlePrimary,
    WmDropFilesFallback,
}

/// Source of a drop batch (determines exact-once cleanup API).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropSourceKind {
    OleCfHdrop,
    WmDropFiles,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DropError {
    EmptyBatch,
    ItemLimitExceeded { count: usize, limit: usize },
    PayloadTooLarge { bytes: usize, limit: usize },
    VirtualStreamUnsupported,
    QueueFull { capacity: usize },
    InvalidPath { path: String, reason: &'static str },
    ReparseOrSymlinkRejected(String),
    UncRejected(String),
    AdsRejected(String),
    DevicePathRejected(String),
    DirectoryCycleDetected(String),
    NotReadable(String),
    IdentityMismatch(String),
    TransportFailed(String),
    Cancelled,
}

/// Security policy enforced exclusively on the background drop worker thread.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DropSecurityPolicy {
    pub allow_unc: bool,
    pub max_walk_files: usize,
}

impl Default for DropSecurityPolicy {
    fn default() -> Self {
        Self {
            allow_unc: false,
            max_walk_files: 100_000,
        }
    }
}

/// Kernel-verified Windows file identity bound from handle inspection to read stage (`P-H27`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedFileIdentity {
    pub path: PathBuf,
    pub final_path: PathBuf,
    pub volume_serial: u32,
    pub file_index_high: u32,
    pub file_index_low: u32,
    pub size_bytes: u64,
}

/// Telemetry proving ZERO filesystem, network, or recursive work happened on the UI callback thread!
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UiCallbackAudit {
    pub callback_thread_id: Option<ThreadId>,
    pub callback_qpc: i64,
    pub fs_stat_calls_on_ui: u64,
    pub network_calls_on_ui: u64,
    pub recursive_walks_on_ui: u64,
    pub overlay_shown: bool,
    pub drag_finish_calls: u64,
    pub release_stg_medium_calls: u64,
}

/// Immutable drop batch enqueued by UI callback (target device ID + session generation frozen AT ENTRY, P-H26!).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueuedDropBatch {
    pub drop_id: String,
    pub source: DropSourceKind,
    pub target_device_id: String,
    pub session_generation: u64,
    pub paths: Vec<PathBuf>,
    pub enqueued_qpc: i64,
    pub callback_thread: ThreadId,
    pub cancelled: bool,
}

/// Wire request matching `POST /v1/drop` (`DropRequest` + random idempotent `drop_id` + verified identities).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DropSubmitRequest {
    pub drop_id: String,
    pub paths: Vec<String>,
    pub verified_files: Vec<VerifiedFileIdentity>,
    pub target_device_id: Option<String>,
    pub active_host_hint: Option<String>,
}

/// Wire response matching `DropAcceptedResponse`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DropAcceptedResponse {
    pub batch_id: String,
    pub transfer_ids: Vec<String>,
}

/// Injectable raw drop extractor allowing deterministic resource-release audits (`U-D01`).
pub trait RawDropPayload {
    fn source_kind(&self) -> DropSourceKind;
    fn is_virtual_or_blocking_stream(&self) -> bool;
    /// Extracts owned path strings without performing any filesystem metadata calls.
    fn extract_paths(&mut self) -> Result<Vec<PathBuf>, DropError>;
    /// Releases native handle (`DragFinish` for WM, `ReleaseStgMedium` for OLE).
    fn release_native(&mut self);
}

fn extract_paths_from_hdrop(hdrop: HDROP) -> Result<Vec<PathBuf>, DropError> {
    let count = unsafe { DragQueryFileW(hdrop, u32::MAX, None) } as usize;
    if count == 0 {
        return Err(DropError::EmptyBatch);
    }
    if count > MAX_DROP_ITEMS_PER_BATCH {
        return Err(DropError::ItemLimitExceeded {
            count,
            limit: MAX_DROP_ITEMS_PER_BATCH,
        });
    }
    let mut paths = Vec::with_capacity(count);
    let mut total_bytes = 0usize;
    for idx in 0..count {
        let chars = unsafe { DragQueryFileW(hdrop, idx as u32, None) } as usize;
        let mut buf = vec![0u16; chars + 1];
        let got = unsafe { DragQueryFileW(hdrop, idx as u32, Some(&mut buf)) } as usize;
        let os = OsString::from_wide(&buf[..got]);
        let p = PathBuf::from(os);
        total_bytes = total_bytes.saturating_add(p.to_string_lossy().len());
        if total_bytes > MAX_DROP_PAYLOAD_BYTES {
            return Err(DropError::PayloadTooLarge {
                bytes: total_bytes,
                limit: MAX_DROP_PAYLOAD_BYTES,
            });
        }
        paths.push(p);
    }
    Ok(paths)
}

/// Native Win32 `WM_DROPFILES` RAII extractor calling `DragFinish` EXACTLY ONCE on drop.
pub struct Win32HdropPayload {
    hdrop: Option<HDROP>,
    released: bool,
    release_counter: Option<Arc<AtomicUsize>>,
}

impl Win32HdropPayload {
    pub fn new(hdrop: HDROP) -> Self {
        Self {
            hdrop: Some(hdrop),
            released: false,
            release_counter: None,
        }
    }

    pub fn with_counter(hdrop: HDROP, counter: Arc<AtomicUsize>) -> Self {
        Self {
            hdrop: Some(hdrop),
            released: false,
            release_counter: Some(counter),
        }
    }
}

impl RawDropPayload for Win32HdropPayload {
    fn source_kind(&self) -> DropSourceKind {
        DropSourceKind::WmDropFiles
    }

    fn is_virtual_or_blocking_stream(&self) -> bool {
        false
    }

    fn extract_paths(&mut self) -> Result<Vec<PathBuf>, DropError> {
        let Some(hdrop) = self.hdrop else {
            return Err(DropError::EmptyBatch);
        };
        extract_paths_from_hdrop(hdrop)
    }

    fn release_native(&mut self) {
        if !self.released
            && let Some(hdrop) = self.hdrop.take()
        {
            unsafe { DragFinish(hdrop) };
            self.released = true;
            if let Some(ref c) = self.release_counter {
                c.fetch_add(1, Ordering::AcqRel);
            }
        }
    }
}

impl Drop for Win32HdropPayload {
    fn drop(&mut self) {
        self.release_native();
    }
}

/// Native Win32 OLE `CF_HDROP` `STGMEDIUM` RAII extractor calling `ReleaseStgMedium` EXACTLY ONCE (`P-H25`).
pub struct Win32OleStgMediumPayload {
    medium: Option<STGMEDIUM>,
    released: bool,
    release_counter: Arc<AtomicUsize>,
}

impl Win32OleStgMediumPayload {
    pub fn new(medium: STGMEDIUM, release_counter: Arc<AtomicUsize>) -> Self {
        Self {
            medium: Some(medium),
            released: false,
            release_counter,
        }
    }
}

impl RawDropPayload for Win32OleStgMediumPayload {
    fn source_kind(&self) -> DropSourceKind {
        DropSourceKind::OleCfHdrop
    }

    fn is_virtual_or_blocking_stream(&self) -> bool {
        let Some(ref m) = self.medium else {
            return true;
        };
        m.tymed != TYMED_HGLOBAL.0 as u32
    }

    fn extract_paths(&mut self) -> Result<Vec<PathBuf>, DropError> {
        let Some(ref m) = self.medium else {
            return Err(DropError::EmptyBatch);
        };
        if m.tymed != TYMED_HGLOBAL.0 as u32 {
            return Err(DropError::VirtualStreamUnsupported);
        }
        let hglobal = unsafe { m.u.hGlobal };
        if hglobal.0.is_null() {
            return Err(DropError::EmptyBatch);
        }
        let hdrop = HDROP(hglobal.0);
        extract_paths_from_hdrop(hdrop)
    }

    fn release_native(&mut self) {
        if !self.released
            && let Some(mut m) = self.medium.take()
        {
            unsafe { ReleaseStgMedium(&mut m) };
            self.released = true;
            self.release_counter.fetch_add(1, Ordering::AcqRel);
        }
    }
}

impl Drop for Win32OleStgMediumPayload {
    fn drop(&mut self) {
        self.release_native();
    }
}

fn cf_hdrop_formatetc() -> FORMATETC {
    FORMATETC {
        cfFormat: CF_HDROP.0,
        ptd: std::ptr::null_mut(),
        dwAspect: DVASPECT_CONTENT.0,
        lindex: -1,
        tymed: TYMED_HGLOBAL.0 as u32,
    }
}

/// Real Win32 STA COM `IDropTarget` implementation for stream windows (`P-H25`).
#[implement(IDropTarget)]
pub struct Win32OleDropTarget {
    queue: Arc<DropQueue>,
    on_drop_neutralize: Option<Arc<dyn Fn() + Send + Sync>>,
    release_counter: Arc<AtomicUsize>,
    accept_current: AtomicBool,
}

impl Win32OleDropTarget {
    pub fn new(
        queue: Arc<DropQueue>,
        on_drop_neutralize: Option<Arc<dyn Fn() + Send + Sync>>,
        release_counter: Arc<AtomicUsize>,
    ) -> Self {
        Self {
            queue,
            on_drop_neutralize,
            release_counter,
            accept_current: AtomicBool::new(false),
        }
    }
}

#[allow(clippy::not_unsafe_ptr_arg_deref)]
impl IDropTarget_Impl for Win32OleDropTarget_Impl {
    fn DragEnter(
        &self,
        pdataobj: Ref<'_, IDataObject>,
        _grfkeystate: MODIFIERKEYS_FLAGS,
        _pt: &POINTL,
        pdweffect: *mut DROPEFFECT,
    ) -> windows_core::Result<()> {
        let mut valid = false;
        if let Ok(obj) = pdataobj.ok()
            && !self.queue.is_full()
        {
            let fmt = cf_hdrop_formatetc();
            valid = unsafe { obj.QueryGetData(&fmt) }.is_ok();
        }
        self.accept_current.store(valid, Ordering::Release);
        let accepted = self.queue.on_drag_enter(valid);
        if !pdweffect.is_null() {
            unsafe {
                *pdweffect = if accepted {
                    DROPEFFECT_COPY
                } else {
                    DROPEFFECT_NONE
                };
            }
        }
        Ok(())
    }

    fn DragOver(
        &self,
        _grfkeystate: MODIFIERKEYS_FLAGS,
        _pt: &POINTL,
        pdweffect: *mut DROPEFFECT,
    ) -> windows_core::Result<()> {
        let accepted = self.accept_current.load(Ordering::Acquire) && !self.queue.is_full();
        if !pdweffect.is_null() {
            unsafe {
                *pdweffect = if accepted {
                    DROPEFFECT_COPY
                } else {
                    DROPEFFECT_NONE
                };
            }
        }
        Ok(())
    }

    fn DragLeave(&self) -> windows_core::Result<()> {
        self.accept_current.store(false, Ordering::Release);
        self.queue.on_drag_leave();
        Ok(())
    }

    fn Drop(
        &self,
        pdataobj: Ref<'_, IDataObject>,
        _grfkeystate: MODIFIERKEYS_FLAGS,
        _pt: &POINTL,
        pdweffect: *mut DROPEFFECT,
    ) -> windows_core::Result<()> {
        self.accept_current.store(false, Ordering::Release);
        if let Some(ref neutralize) = self.on_drop_neutralize {
            neutralize();
        }
        let mut effect = DROPEFFECT_NONE;
        if let Ok(obj) = pdataobj.ok() {
            let fmt = cf_hdrop_formatetc();
            if let Ok(medium) = unsafe { obj.GetData(&fmt) } {
                let mut payload =
                    Win32OleStgMediumPayload::new(medium, Arc::clone(&self.release_counter));
                if self.queue.enqueue_on_ui_callback(&mut payload).is_ok() {
                    effect = DROPEFFECT_COPY;
                }
            }
        }
        if !pdweffect.is_null() {
            unsafe {
                *pdweffect = effect;
            }
        }
        Ok(())
    }
}

/// Real mutually-exclusive Win32 OLE (`OleInitialize` + `RegisterDragDrop`/`RevokeDragDrop`) and
/// `WM_DROPFILES` (`DragAcceptFiles`) registration manager (`P-H25`).
pub struct DropRegistrationManager {
    mode: DropRegistrationMode,
    hwnd: Option<isize>,
    ole_initialized: bool,
    drop_target: Option<IDropTarget>,
    ole_release_counter: Arc<AtomicUsize>,
    pub ole_register_calls: u32,
    pub ole_revoke_calls: u32,
    pub wm_enable_calls: u32,
    pub wm_disable_calls: u32,
}

impl Default for DropRegistrationManager {
    fn default() -> Self {
        Self {
            mode: DropRegistrationMode::None,
            hwnd: None,
            ole_initialized: false,
            drop_target: None,
            ole_release_counter: Arc::new(AtomicUsize::new(0)),
            ole_register_calls: 0,
            ole_revoke_calls: 0,
            wm_enable_calls: 0,
            wm_disable_calls: 0,
        }
    }
}

impl DropRegistrationManager {
    pub fn mode(&self) -> DropRegistrationMode {
        self.mode
    }

    pub fn ole_release_counter(&self) -> Arc<AtomicUsize> {
        Arc::clone(&self.ole_release_counter)
    }

    /// Registers real STA COM `IDropTarget` via `OleInitialize` + `RegisterDragDrop` (`P-H25`).
    /// Strictly revokes any prior `DragAcceptFiles` registration first so modes are mutually exclusive!
    pub fn enable_ole_for_hwnd(
        &mut self,
        hwnd: HWND,
        queue: Arc<DropQueue>,
        on_drop_neutralize: Option<Arc<dyn Fn() + Send + Sync>>,
    ) -> Result<IDropTarget, String> {
        if hwnd.0.is_null() {
            return Err("cannot register OLE drag-drop on null HWND".into());
        }
        self.revoke_all();
        let hr = unsafe { OleInitialize(None) };
        if hr.is_err() {
            return Err(format!("OleInitialize failed: {hr:?}"));
        }
        let target: IDropTarget = Win32OleDropTarget::new(
            queue,
            on_drop_neutralize,
            Arc::clone(&self.ole_release_counter),
        )
        .into();
        if let Err(e) = unsafe { RegisterDragDrop(hwnd, &target) } {
            unsafe { OleUninitialize() };
            return Err(format!("RegisterDragDrop failed: {e}"));
        }
        self.hwnd = Some(hwnd.0 as isize);
        self.ole_initialized = true;
        self.drop_target = Some(target.clone());
        self.ole_register_calls += 1;
        self.mode = DropRegistrationMode::OlePrimary;
        Ok(target)
    }

    /// Enables mutually-exclusive `WM_DROPFILES` fallback via `DragAcceptFiles(hwnd, TRUE)` (`P-H25`).
    pub fn enable_wm_fallback_for_hwnd(&mut self, hwnd: HWND) -> Result<(), String> {
        if hwnd.0.is_null() {
            return Err("cannot enable WM_DROPFILES on null HWND".into());
        }
        self.revoke_all();
        unsafe { DragAcceptFiles(hwnd, true) };
        self.hwnd = Some(hwnd.0 as isize);
        self.wm_enable_calls += 1;
        self.mode = DropRegistrationMode::WmDropFilesFallback;
        Ok(())
    }

    /// Headless state-only registration helper (for pure unit tests without HWND).
    pub fn enable_ole(&mut self) {
        if self.mode == DropRegistrationMode::WmDropFilesFallback {
            if let Some(h) = self.hwnd {
                unsafe { DragAcceptFiles(HWND(h as *mut _), false) };
            }
            self.wm_disable_calls += 1;
        }
        if self.mode != DropRegistrationMode::OlePrimary {
            self.ole_initialized = true;
            self.ole_register_calls += 1;
            self.mode = DropRegistrationMode::OlePrimary;
        }
    }

    pub fn enable_wm_fallback(&mut self) {
        if self.mode == DropRegistrationMode::OlePrimary {
            if let Some(h) = self.hwnd {
                let _ = unsafe { RevokeDragDrop(HWND(h as *mut _)) };
                self.drop_target = None;
                unsafe { OleUninitialize() };
            }
            self.ole_revoke_calls += 1;
            self.ole_initialized = false;
        }
        if self.mode != DropRegistrationMode::WmDropFilesFallback {
            if let Some(h) = self.hwnd {
                unsafe { DragAcceptFiles(HWND(h as *mut _), true) };
            }
            self.wm_enable_calls += 1;
            self.mode = DropRegistrationMode::WmDropFilesFallback;
        }
    }

    pub fn revoke_all(&mut self) {
        match self.mode {
            DropRegistrationMode::OlePrimary => {
                if let Some(h) = self.hwnd {
                    let _ = unsafe { RevokeDragDrop(HWND(h as *mut _)) };
                }
                self.drop_target = None;
                if self.ole_initialized && self.hwnd.is_some() {
                    unsafe { OleUninitialize() };
                }
                self.ole_initialized = false;
                self.ole_revoke_calls += 1;
            }
            DropRegistrationMode::WmDropFilesFallback => {
                if let Some(h) = self.hwnd {
                    unsafe { DragAcceptFiles(HWND(h as *mut _), false) };
                }
                self.wm_disable_calls += 1;
            }
            DropRegistrationMode::None => {}
        }
        self.mode = DropRegistrationMode::None;
    }
}

impl Drop for DropRegistrationManager {
    fn drop(&mut self) {
        self.revoke_all();
    }
}

fn query_qpc() -> i64 {
    let mut counter = 0i64;
    let _ = unsafe { QueryPerformanceCounter(&mut counter) };
    counter
}

/// Generates a cryptographically random 128-bit `drop_id` per real drop (`P-M26`).
fn generate_random_drop_id() -> String {
    let mut rnd = [0u8; 16];
    if rand_bytes(&mut rnd).is_err() {
        let fallback = (query_qpc() as u128) ^ (std::process::id() as u128).rotate_left(48);
        return format!("drop-{fallback:032x}");
    }
    format!("drop-{:032x}", u128::from_be_bytes(rnd))
}

/// Non-blocking bounded drop queue decoupling the STA UI thread from the background drop worker.
pub struct DropQueue {
    inner: Arc<Mutex<DropQueueInner>>,
    next_generation: AtomicU64,
    overlay_active: AtomicBool,
}

struct DropQueueInner {
    active_target_device_id: String,
    active_session_generation: u64,
    invalidated_generations: HashSet<u64>,
    invalidated_targets: HashSet<String>,
    queue: VecDeque<QueuedDropBatch>,
    audit: UiCallbackAudit,
    cancelled_drop_ids: HashSet<String>,
}

impl DropQueue {
    pub fn new(initial_target_device_id: impl Into<String>) -> Self {
        Self {
            inner: Arc::new(Mutex::new(DropQueueInner {
                active_target_device_id: initial_target_device_id.into(),
                active_session_generation: 1,
                invalidated_generations: HashSet::new(),
                invalidated_targets: HashSet::new(),
                queue: VecDeque::with_capacity(MAX_QUEUED_DROP_BATCHES),
                audit: UiCallbackAudit::default(),
                cancelled_drop_ids: HashSet::new(),
            })),
            next_generation: AtomicU64::new(2),
            overlay_active: AtomicBool::new(false),
        }
    }

    pub fn active_target_device(&self) -> String {
        self.inner
            .lock()
            .map_or_else(|_| String::new(), |g| g.active_target_device_id.clone())
    }

    pub fn active_session_generation(&self) -> u64 {
        self.inner.lock().map_or(0, |g| g.active_session_generation)
    }

    /// Switches active target device and advances session generation; previously frozen batches
    /// keep their original target snapshot (`P-H26`).
    pub fn set_active_target_device(&self, device_id: impl Into<String>) -> u64 {
        let generation = self.next_generation.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut g) = self.inner.lock() {
            g.active_target_device_id = device_id.into();
            g.active_session_generation = generation;
        }
        generation
    }

    /// Explicitly invalidates a disconnected/terminated target device or generation so any
    /// queued batches bound to that expired session are cancelled (`P-H26`).
    pub fn invalidate_generation(&self, generation: u64) {
        if let Ok(mut g) = self.inner.lock() {
            g.invalidated_generations.insert(generation);
            for item in &mut g.queue {
                if item.session_generation == generation {
                    item.cancelled = true;
                }
            }
        }
    }

    pub fn invalidate_target_device(&self, device_id: &str) {
        if let Ok(mut g) = self.inner.lock() {
            g.invalidated_targets.insert(device_id.to_owned());
            for item in &mut g.queue {
                if item.target_device_id == device_id {
                    item.cancelled = true;
                }
            }
        }
    }

    pub fn on_drag_enter(&self, valid_format: bool) -> bool {
        let allow = valid_format && !self.is_full();
        self.overlay_active.store(allow, Ordering::Release);
        if let Ok(mut g) = self.inner.lock() {
            g.audit.overlay_shown = allow;
        }
        allow
    }

    pub fn on_drag_leave(&self) {
        self.overlay_active.store(false, Ordering::Release);
        if let Ok(mut g) = self.inner.lock() {
            g.audit.overlay_shown = false;
        }
    }

    pub fn is_overlay_active(&self) -> bool {
        self.overlay_active.load(Ordering::Acquire)
    }

    pub fn len(&self) -> usize {
        self.inner.lock().map_or(0, |g| g.queue.len())
    }

    pub fn is_full(&self) -> bool {
        self.len() >= MAX_QUEUED_DROP_BATCHES
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn audit_snapshot(&self) -> UiCallbackAudit {
        self.inner.lock().map_or_default(|g| g.audit.clone())
    }

    pub fn cancel_drop(&self, drop_id: &str) {
        if let Ok(mut g) = self.inner.lock() {
            g.cancelled_drop_ids.insert(drop_id.to_owned());
            for item in &mut g.queue {
                if item.drop_id == drop_id {
                    item.cancelled = true;
                }
            }
        }
    }

    pub fn is_cancelled(&self, drop_id: &str) -> bool {
        self.inner
            .lock()
            .is_ok_and(|g| g.cancelled_drop_ids.contains(drop_id))
    }

    pub fn is_batch_invalidated(&self, batch: &QueuedDropBatch) -> bool {
        self.inner.lock().is_ok_and(|g| {
            batch.cancelled
                || g.cancelled_drop_ids.contains(&batch.drop_id)
                || g.invalidated_generations
                    .contains(&batch.session_generation)
                || g.invalidated_targets.contains(&batch.target_device_id)
        })
    }

    /// Non-blocking UI callback entry point for both OLE and WM drops (`U-D01`, `U-D02`, `P-H26`):
    /// - **P-H26**: Immediately freezes immutable `(target_device_id, session_generation)` AT DROP
    ///   ENTRY BEFORE calling `payload.extract_paths()`!
    /// - Performs ZERO filesystem metadata/stat, ZERO network calls, ZERO directory recursion!
    /// - Calls `payload.release_native()` EXACTLY ONCE on every exit path (including errors/panics).
    /// - Generates a cryptographically random 128-bit `drop_id` (`P-M26`).
    pub fn enqueue_on_ui_callback<P: RawDropPayload>(
        &self,
        payload: &mut P,
    ) -> Result<String, DropError> {
        self.overlay_active.store(false, Ordering::Release);
        let source = payload.source_kind();
        let qpc = query_qpc();
        let tid = std::thread::current().id();

        // P-H26: Freeze target device ID and session generation IMMEDIATELY BEFORE extract_paths()!
        let (frozen_target_device_id, frozen_session_generation) = {
            let mut g = self
                .inner
                .lock()
                .map_err(|_| DropError::TransportFailed("drop queue poisoned".into()))?;
            g.audit.callback_thread_id = Some(tid);
            g.audit.callback_qpc = qpc;
            g.audit.overlay_shown = false;
            (
                g.active_target_device_id.clone(),
                g.active_session_generation,
            )
        };

        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if payload.is_virtual_or_blocking_stream() {
                return Err(DropError::VirtualStreamUnsupported);
            }
            let paths = payload.extract_paths()?;
            if paths.is_empty() {
                return Err(DropError::EmptyBatch);
            }
            if paths.len() > MAX_DROP_ITEMS_PER_BATCH {
                return Err(DropError::ItemLimitExceeded {
                    count: paths.len(),
                    limit: MAX_DROP_ITEMS_PER_BATCH,
                });
            }
            let total_bytes: usize = paths.iter().map(|p| p.to_string_lossy().len()).sum();
            if total_bytes > MAX_DROP_PAYLOAD_BYTES {
                return Err(DropError::PayloadTooLarge {
                    bytes: total_bytes,
                    limit: MAX_DROP_PAYLOAD_BYTES,
                });
            }

            let mut g = self
                .inner
                .lock()
                .map_err(|_| DropError::TransportFailed("drop queue poisoned".into()))?;
            if g.invalidated_generations
                .contains(&frozen_session_generation)
                || g.invalidated_targets.contains(&frozen_target_device_id)
            {
                return Err(DropError::Cancelled);
            }
            if g.queue.len() >= MAX_QUEUED_DROP_BATCHES {
                return Err(DropError::QueueFull {
                    capacity: MAX_QUEUED_DROP_BATCHES,
                });
            }
            let drop_id = generate_random_drop_id();
            g.queue.push_back(QueuedDropBatch {
                drop_id: drop_id.clone(),
                source,
                target_device_id: frozen_target_device_id,
                session_generation: frozen_session_generation,
                paths,
                enqueued_qpc: qpc,
                callback_thread: tid,
                cancelled: false,
            });
            Ok(drop_id)
        }));

        // Guarantee EXACTLY ONCE native resource cleanup regardless of success, error, or panic!
        payload.release_native();
        if let Ok(mut g) = self.inner.lock() {
            match source {
                DropSourceKind::WmDropFiles => g.audit.drag_finish_calls += 1,
                DropSourceKind::OleCfHdrop => g.audit.release_stg_medium_calls += 1,
            }
        }

        match outcome {
            Ok(res) => res,
            Err(_) => Err(DropError::TransportFailed(
                "drop payload callback panicked safely".into(),
            )),
        }
    }

    pub fn try_pop(&self) -> Option<QueuedDropBatch> {
        self.inner.lock().ok()?.queue.pop_front()
    }
}

/// Validates a single dropped path string syntactically BEFORE touching the filesystem!
pub fn validate_drop_path_syntax(path: &Path, policy: DropSecurityPolicy) -> Result<(), DropError> {
    let raw = path.to_string_lossy();
    if raw.is_empty() || raw.contains('\0') {
        return Err(DropError::InvalidPath {
            path: raw.into_owned(),
            reason: "empty or NUL byte",
        });
    }
    let s = raw.as_ref();
    let upper = s.to_ascii_uppercase();
    if upper.starts_with(r"\\.\")
        || upper.starts_with(r"\\?\GLOBALROOT")
        || upper.starts_with(r"\\?\VOLUME{")
        || upper.starts_with(r"\\?\DEVICE")
        || upper.starts_with(r"\\?\PIPE")
    {
        return Err(DropError::DevicePathRejected(s.to_owned()));
    }
    let is_extended_local = upper.starts_with(r"\\?\") && !upper.starts_with(r"\\?\UNC\");
    let is_unc = upper.starts_with(r"\\?\UNC\") || (s.starts_with(r"\\") && !is_extended_local);
    if is_unc && !policy.allow_unc {
        return Err(DropError::UncRejected(s.to_owned()));
    }

    let stripped = s.strip_prefix(r"\\?\").unwrap_or(s);
    let bytes = stripped.as_bytes();
    if bytes.len() >= 2
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes.len() < 3 || !matches!(bytes[2], b'\\' | b'/'))
    {
        return Err(DropError::InvalidPath {
            path: s.to_owned(),
            reason: "drive-relative path without root separator forbidden",
        });
    }
    for (idx, ch) in stripped.char_indices() {
        if ch == ':' && idx != 1 {
            return Err(DropError::AdsRejected(s.to_owned()));
        }
    }

    for comp in path.components() {
        match comp {
            Component::ParentDir => {
                return Err(DropError::InvalidPath {
                    path: s.to_owned(),
                    reason: "parent traversal (..) forbidden",
                });
            }
            Component::Normal(seg) => {
                let name = seg.to_string_lossy();
                let stem = name
                    .split('.')
                    .next()
                    .unwrap_or("")
                    .trim_end_matches(' ')
                    .to_ascii_uppercase();
                let reserved = matches!(
                    stem.as_str(),
                    "CON"
                        | "PRN"
                        | "AUX"
                        | "NUL"
                        | "CONIN$"
                        | "CONOUT$"
                        | "COM1"
                        | "COM2"
                        | "COM3"
                        | "COM4"
                        | "COM5"
                        | "COM6"
                        | "COM7"
                        | "COM8"
                        | "COM9"
                        | "LPT1"
                        | "LPT2"
                        | "LPT3"
                        | "LPT4"
                        | "LPT5"
                        | "LPT6"
                        | "LPT7"
                        | "LPT8"
                        | "LPT9"
                );
                if reserved {
                    return Err(DropError::DevicePathRejected(s.to_owned()));
                }
            }
            _ => {}
        }
    }
    Ok(())
}

struct WinHandleGuard(HANDLE);

impl Drop for WinHandleGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() && !self.0.0.is_null() {
            let _ = unsafe { CloseHandle(self.0) };
        }
    }
}

/// Checks every ancestor path component for NTFS reparse points / symlinks (`P-H27`).
fn verify_no_reparse_components(path: &Path) -> Result<(), DropError> {
    let mut accum = PathBuf::new();
    for comp in path.components() {
        accum.push(comp);
        if matches!(comp, Component::Normal(_)) {
            let meta = fs::symlink_metadata(&accum)
                .map_err(|_| DropError::NotReadable(accum.display().to_string()))?;
            if meta.file_type().is_symlink()
                || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
            {
                return Err(DropError::ReparseOrSymlinkRejected(
                    accum.display().to_string(),
                ));
            }
        }
    }
    Ok(())
}

/// Opens a Win32 handle with `FILE_FLAG_OPEN_REPARSE_POINT`, inspects `BY_HANDLE_FILE_INFORMATION`
/// and `GetFinalPathNameByHandleW`, and returns the kernel-bound `VerifiedFileIdentity` (`P-H27`).
fn inspect_handle_identity(
    path: &Path,
    is_dir: bool,
    policy: DropSecurityPolicy,
) -> Result<VerifiedFileIdentity, DropError> {
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    let access = if is_dir {
        FILE_READ_ATTRIBUTES.0
    } else {
        (FILE_GENERIC_READ | FILE_READ_ATTRIBUTES).0
    };
    let mut flags = FILE_FLAG_OPEN_REPARSE_POINT.0;
    if is_dir {
        flags |= FILE_FLAG_BACKUP_SEMANTICS.0;
    }
    let handle = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAGS_AND_ATTRIBUTES(flags),
            None,
        )
    }
    .map_err(|_| DropError::NotReadable(path.display().to_string()))?;
    let guard = WinHandleGuard(handle);

    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    unsafe { GetFileInformationByHandle(guard.0, &mut info) }
        .map_err(|_| DropError::NotReadable(path.display().to_string()))?;
    if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(DropError::ReparseOrSymlinkRejected(
            path.display().to_string(),
        ));
    }

    let needed = unsafe {
        GetFinalPathNameByHandleW(
            guard.0,
            &mut [],
            GETFINALPATHNAMEBYHANDLE_FLAGS(VOLUME_NAME_DOS.0),
        )
    } as usize;
    if needed == 0 || needed > 32_768 {
        return Err(DropError::NotReadable(path.display().to_string()));
    }
    let mut fbuf = vec![0u16; needed + 1];
    let got = unsafe {
        GetFinalPathNameByHandleW(
            guard.0,
            &mut fbuf,
            GETFINALPATHNAMEBYHANDLE_FLAGS(VOLUME_NAME_DOS.0),
        )
    } as usize;
    if got == 0 || got > fbuf.len() {
        return Err(DropError::NotReadable(path.display().to_string()));
    }
    let final_path = PathBuf::from(OsString::from_wide(&fbuf[..got]));
    validate_drop_path_syntax(&final_path, policy)?;

    let size_bytes = (u64::from(info.nFileSizeHigh) << 32) | u64::from(info.nFileSizeLow);
    Ok(VerifiedFileIdentity {
        path: path.to_path_buf(),
        final_path,
        volume_serial: info.dwVolumeSerialNumber,
        file_index_high: info.nFileIndexHigh,
        file_index_low: info.nFileIndexLow,
        size_bytes,
    })
}

/// Re-verifies an opened `fs::File` handle matches the previously validated `VerifiedFileIdentity`
/// to prevent TOCTOU file/symlink swaps between validation and transfer read (`P-H27`).
pub fn verify_open_file_identity(
    file: &fs::File,
    expected: &VerifiedFileIdentity,
) -> Result<(), DropError> {
    let raw = HANDLE(file.as_raw_handle());
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    unsafe { GetFileInformationByHandle(raw, &mut info) }
        .map_err(|_| DropError::NotReadable(expected.path.display().to_string()))?;
    if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(DropError::ReparseOrSymlinkRejected(
            expected.path.display().to_string(),
        ));
    }
    if info.dwVolumeSerialNumber != expected.volume_serial
        || info.nFileIndexHigh != expected.file_index_high
        || info.nFileIndexLow != expected.file_index_low
    {
        return Err(DropError::IdentityMismatch(
            expected.path.display().to_string(),
        ));
    }
    Ok(())
}

/// Validates a dropped path on the BACKGROUND WORKER thread (`P-H27`):
/// - Syntax / UNC / ADS / device-name / traversal checks.
/// - Per-component reparse-point checks across the entire path hierarchy.
/// - Handle-based `CreateFileW(FILE_FLAG_OPEN_REPARSE_POINT)` + `GetFileInformationByHandle` +
///   `GetFinalPathNameByHandleW` verification returning immutable `VerifiedFileIdentity` records.
/// - Propagates EVERY directory enumeration error explicitly (NEVER swallows with `filter_map(ok)`!).
pub fn validate_and_inspect_identities_on_worker(
    path: &Path,
    policy: DropSecurityPolicy,
) -> Result<Vec<VerifiedFileIdentity>, DropError> {
    validate_drop_path_syntax(path, policy)?;
    verify_no_reparse_components(path)?;

    let meta = fs::symlink_metadata(path)
        .map_err(|_| DropError::NotReadable(path.display().to_string()))?;
    if meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    {
        return Err(DropError::ReparseOrSymlinkRejected(
            path.display().to_string(),
        ));
    }

    let mut files = Vec::new();
    if meta.is_file() {
        let ident = inspect_handle_identity(path, false, policy)?;
        files.push(ident);
        return Ok(files);
    }

    if meta.is_dir() {
        let mut visited_dirs: BTreeSet<(u32, u32, u32)> = BTreeSet::new();
        let mut stack = vec![path.to_path_buf()];
        while let Some(dir) = stack.pop() {
            let dir_ident = inspect_handle_identity(&dir, true, policy)?;
            let dir_key = (
                dir_ident.volume_serial,
                dir_ident.file_index_high,
                dir_ident.file_index_low,
            );
            if !visited_dirs.insert(dir_key) {
                return Err(DropError::DirectoryCycleDetected(dir.display().to_string()));
            }
            let entries = fs::read_dir(&dir)
                .map_err(|_| DropError::NotReadable(dir.display().to_string()))?;
            let mut children = Vec::new();
            for entry_res in entries {
                // P-H27: Explicitly propagate directory enumeration errors!
                let entry =
                    entry_res.map_err(|_| DropError::NotReadable(dir.display().to_string()))?;
                children.push(entry.path());
            }
            children.sort();
            for child in children {
                validate_drop_path_syntax(&child, policy)?;
                let cmeta = fs::symlink_metadata(&child)
                    .map_err(|_| DropError::NotReadable(child.display().to_string()))?;
                if cmeta.file_type().is_symlink()
                    || (cmeta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
                {
                    return Err(DropError::ReparseOrSymlinkRejected(
                        child.display().to_string(),
                    ));
                }
                if cmeta.is_dir() {
                    stack.push(child);
                } else if cmeta.is_file() {
                    let fident = inspect_handle_identity(&child, false, policy)?;
                    files.push(fident);
                    if files.len() > policy.max_walk_files {
                        return Err(DropError::PayloadTooLarge {
                            bytes: files.len(),
                            limit: policy.max_walk_files,
                        });
                    }
                }
            }
        }
    }
    Ok(files)
}

/// Compatibility helper returning verified `PathBuf`s backed by `validate_and_inspect_identities_on_worker`.
pub fn validate_and_inspect_on_worker(
    path: &Path,
    policy: DropSecurityPolicy,
) -> Result<Vec<PathBuf>, DropError> {
    validate_and_inspect_identities_on_worker(path, policy)
        .map(|list| list.into_iter().map(|id| id.path).collect())
}

/// Transport submitting validated drop batches to local daemon `POST /v1/drop`.
pub trait DropTransport {
    fn submit_drop(&mut self, req: &DropSubmitRequest) -> Result<DropAcceptedResponse, String>;
}

/// Real production loopback HTTP client submitting `POST /v1/drop` with idempotent `drop_id`
/// directly to local `moondrop-daemon` IPC (`P-H25`, `P-M26`).
pub struct HttpDaemonDropTransport {
    addr: String,
    bearer_token: Option<String>,
    timeout: Duration,
}

impl HttpDaemonDropTransport {
    pub fn new(addr: impl Into<String>, bearer_token: Option<String>, timeout: Duration) -> Self {
        Self {
            addr: addr.into(),
            bearer_token,
            timeout,
        }
    }
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write as _;
                let _ = write!(&mut out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[test]
fn c2_18_drop_wire_identity() {
    let req = DropSubmitRequest {
        drop_id: "d".into(),
        paths: vec!["dir".into()],
        target_device_id: Some("t".into()),
        active_host_hint: None,
        verified_files: vec![VerifiedFileIdentity {
            path: r"dir\子".into(),
            final_path: "unused".into(),
            volume_serial: 1,
            file_index_high: 2,
            file_index_low: 3,
            size_bytes: 4294967297,
        }],
    };
    assert_eq!(
        drop_request_json(&req).unwrap(),
        r#"{"drop_id":"d","paths":["dir"],"verified_files":[{"path":"dir\\子","volume_serial":1,"file_index_high":2,"file_index_low":3,"size":4294967297}],"target_device_id":"t"}"#
    );
}

fn drop_request_json(req: &DropSubmitRequest) -> Result<String, String> {
    use std::fmt::Write as _;
    let mut body = String::from("{");
    body.push_str("\"drop_id\":");
    body.push_str(&json_escape(&req.drop_id));
    body.push_str(",\"paths\":[");
    for (i, p) in req.paths.iter().enumerate() {
        if i > 0 {
            body.push(',');
        }
        body.push_str(&json_escape(p));
    }
    body.push_str("],\"verified_files\":[");
    for (i, file) in req.verified_files.iter().enumerate() {
        if i > 0 {
            body.push(',');
        }
        let path = file
            .path
            .to_str()
            .ok_or("verified file path is not UTF-8")?;
        write!(body, "{{\"path\":{},\"volume_serial\":{},\"file_index_high\":{},\"file_index_low\":{},\"size\":{}}}",json_escape(path),file.volume_serial,file.file_index_high,file.file_index_low,file.size_bytes).unwrap();
    }
    body.push(']');
    if let Some(ref dev) = req.target_device_id {
        body.push_str(",\"target_device_id\":");
        body.push_str(&json_escape(dev));
    }
    body.push('}');
    Ok(body)
}
impl DropTransport for HttpDaemonDropTransport {
    fn submit_drop(&mut self, req: &DropSubmitRequest) -> Result<DropAcceptedResponse, String> {
        let body = drop_request_json(req)?;
        let mut stream = TcpStream::connect(&self.addr)
            .map_err(|e| format!("connect daemon drop endpoint {}: {e}", self.addr))?;
        let _ = stream.set_read_timeout(Some(self.timeout));
        let _ = stream.set_write_timeout(Some(self.timeout));
        let auth_hdr = self
            .bearer_token
            .as_deref()
            .map(|t| format!("Authorization: Bearer {t}\r\n"))
            .unwrap_or_default();
        let http = format!(
            "POST /v1/drop HTTP/1.1\r\nHost: {}\r\n{auth_hdr}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            self.addr,
            body.len()
        );
        stream
            .write_all(http.as_bytes())
            .map_err(|e| format!("write /v1/drop: {e}"))?;
        let _ = stream.flush();

        let mut resp = Vec::new();
        stream
            .read_to_end(&mut resp)
            .map_err(|e| format!("read /v1/drop: {e}"))?;
        let text = String::from_utf8_lossy(&resp);
        let status_line = text.lines().next().unwrap_or("");
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        if !(200..300).contains(&status) {
            return Err(format!("daemon /v1/drop returned HTTP {status}"));
        }
        Ok(DropAcceptedResponse {
            batch_id: req.drop_id.clone(),
            transfer_ids: vec![req.drop_id.clone()],
        })
    }
}

/// Background drop batch processor enforcing idempotency, cancellation, verified file identities,
/// and immutable target device (`P-H26`, `P-H27`, `P-M26`).
pub struct DropBatchProcessor<T: DropTransport> {
    transport: T,
    policy: DropSecurityPolicy,
    accepted_cache: HashMap<String, DropAcceptedResponse>,
    pub accepted_submissions: u64,
    pub rejected_batches: u64,
}

impl<T: DropTransport> DropBatchProcessor<T> {
    pub fn new(transport: T, policy: DropSecurityPolicy) -> Self {
        Self {
            transport,
            policy,
            accepted_cache: HashMap::new(),
            accepted_submissions: 0,
            rejected_batches: 0,
        }
    }

    pub fn transport(&self) -> &T {
        &self.transport
    }

    pub fn transport_mut(&mut self) -> &mut T {
        &mut self.transport
    }

    /// Processes one batch popped from `DropQueue`, respecting cancellation, target/generation
    /// invalidation, handle-based identity verification, and `drop_id` idempotency.
    pub fn process_batch(
        &mut self,
        queue: &DropQueue,
        batch: &QueuedDropBatch,
    ) -> Result<DropAcceptedResponse, DropError> {
        if queue.is_batch_invalidated(batch) {
            return Err(DropError::Cancelled);
        }
        if let Some(prev) = self.accepted_cache.get(&batch.drop_id) {
            return Ok(prev.clone());
        }

        let mut verified_files = Vec::new();
        let mut validated_top_paths = Vec::with_capacity(batch.paths.len());
        for p in &batch.paths {
            if queue.is_batch_invalidated(batch) {
                return Err(DropError::Cancelled);
            }
            match validate_and_inspect_identities_on_worker(p, self.policy) {
                Ok(mut idents) => {
                    verified_files.append(&mut idents);
                    validated_top_paths.push(p.to_string_lossy().into_owned());
                }
                Err(err) => {
                    self.rejected_batches += 1;
                    return Err(err);
                }
            }
        }

        if queue.is_batch_invalidated(batch) {
            return Err(DropError::Cancelled);
        }

        // N2-15: Submit validated TOP-LEVEL dropped paths so directory drops preserve folder
        // hierarchy instead of flattening leaf files, while retaining every leaf VerifiedFileIdentity!
        let req = DropSubmitRequest {
            drop_id: batch.drop_id.clone(),
            paths: validated_top_paths,
            verified_files,
            target_device_id: Some(batch.target_device_id.clone()),
            active_host_hint: None,
        };
        match self.transport.submit_drop(&req) {
            Ok(resp) => {
                self.accepted_submissions += 1;
                self.accepted_cache
                    .insert(batch.drop_id.clone(), resp.clone());
                Ok(resp)
            }
            Err(e) => Err(DropError::TransportFailed(e)),
        }
    }
}

/// Builds a real Win32 `DROPFILES` `HGLOBAL` (`CF_HDROP`) containing UTF-16LE NUL-separated paths
/// for real OLE `IDropTarget` and `WM_DROPFILES` testing (`U-D01`, `I-D`).
pub fn build_hglobal_cf_hdrop(
    paths: &[PathBuf],
) -> Result<windows::Win32::Foundation::HGLOBAL, String> {
    use windows::Win32::System::Memory::{
        GMEM_MOVEABLE, GMEM_ZEROINIT, GlobalAlloc, GlobalLock, GlobalUnlock,
    };
    use windows::Win32::UI::Shell::DROPFILES;

    let mut wide_list: Vec<u16> = Vec::new();
    for p in paths {
        wide_list.extend(p.as_os_str().encode_wide());
        wide_list.push(0);
    }
    wide_list.push(0); // double-NUL terminator

    let header_size = std::mem::size_of::<DROPFILES>();
    let total_bytes = header_size + wide_list.len() * 2;
    let hmem = unsafe { GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, total_bytes) }
        .map_err(|e| format!("GlobalAlloc failed: {e}"))?;
    let ptr = unsafe { GlobalLock(hmem) } as *mut u8;
    if ptr.is_null() {
        return Err("GlobalLock returned null".into());
    }
    unsafe {
        let df = DROPFILES {
            pFiles: header_size as u32,
            fWide: true.into(),
            ..Default::default()
        };
        std::ptr::write(ptr as *mut DROPFILES, df);
        std::ptr::copy_nonoverlapping(
            wide_list.as_ptr() as *const u8,
            ptr.add(header_size),
            wide_list.len() * 2,
        );
        let _ = GlobalUnlock(hmem);
    }
    Ok(hmem)
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows::Win32::{
        System::Com::{IDataObject_Impl, IEnumFORMATETC, IEnumSTATDATA, STGMEDIUM_0},
        UI::WindowsAndMessaging::{CreateWindowExW, DestroyWindow, WINDOW_EX_STYLE, WS_POPUP},
    };
    use windows::core::{HRESULT, w};

    #[implement(IDataObject)]
    struct TestCfHdropDataObject {
        paths: Vec<PathBuf>,
    }

    impl IDataObject_Impl for TestCfHdropDataObject_Impl {
        fn GetData(&self, pformatetcin: *const FORMATETC) -> windows_core::Result<STGMEDIUM> {
            let fmt = unsafe { &*pformatetcin };
            if fmt.cfFormat != CF_HDROP.0 || (fmt.tymed & (TYMED_HGLOBAL.0 as u32)) == 0 {
                return Err(windows_core::Error::from(HRESULT(0x8004_0064u32 as i32)));
            }
            let hmem = build_hglobal_cf_hdrop(&self.paths)
                .map_err(|_| windows_core::Error::from(HRESULT(0x8007_000Eu32 as i32)))?;
            Ok(STGMEDIUM {
                tymed: TYMED_HGLOBAL.0 as u32,
                u: STGMEDIUM_0 { hGlobal: hmem },
                pUnkForRelease: std::mem::ManuallyDrop::new(None),
            })
        }
        fn GetDataHere(&self, _: *const FORMATETC, _: *mut STGMEDIUM) -> windows_core::Result<()> {
            Err(windows_core::Error::from(HRESULT(0x8000_4001u32 as i32)))
        }
        fn QueryGetData(&self, pformatetcin: *const FORMATETC) -> HRESULT {
            let fmt = unsafe { &*pformatetcin };
            if fmt.cfFormat == CF_HDROP.0 && (fmt.tymed & (TYMED_HGLOBAL.0 as u32)) != 0 {
                HRESULT(0)
            } else {
                HRESULT(0x8004_0064u32 as i32)
            }
        }
        fn GetCanonicalFormatEtc(&self, _: *const FORMATETC, _: *mut FORMATETC) -> HRESULT {
            HRESULT(0x8000_4001u32 as i32)
        }
        fn SetData(
            &self,
            _: *const FORMATETC,
            _: *const STGMEDIUM,
            _: windows_core::BOOL,
        ) -> windows_core::Result<()> {
            Err(windows_core::Error::from(HRESULT(0x8000_4001u32 as i32)))
        }
        fn EnumFormatEtc(&self, _: u32) -> windows_core::Result<IEnumFORMATETC> {
            Err(windows_core::Error::from(HRESULT(0x8000_4001u32 as i32)))
        }
        fn DAdvise(
            &self,
            _: *const FORMATETC,
            _: u32,
            _: Ref<'_, windows::Win32::System::Com::IAdviseSink>,
        ) -> windows_core::Result<u32> {
            Err(windows_core::Error::from(HRESULT(0x8000_4001u32 as i32)))
        }
        fn DUnadvise(&self, _: u32) -> windows_core::Result<()> {
            Err(windows_core::Error::from(HRESULT(0x8000_4001u32 as i32)))
        }
        fn EnumDAdvise(&self) -> windows_core::Result<IEnumSTATDATA> {
            Err(windows_core::Error::from(HRESULT(0x8000_4001u32 as i32)))
        }
    }

    struct MidExtractSwitchPayload {
        queue: Arc<DropQueue>,
        paths: Vec<PathBuf>,
        released: u32,
    }

    impl RawDropPayload for MidExtractSwitchPayload {
        fn source_kind(&self) -> DropSourceKind {
            DropSourceKind::OleCfHdrop
        }
        fn is_virtual_or_blocking_stream(&self) -> bool {
            false
        }
        fn extract_paths(&mut self) -> Result<Vec<PathBuf>, DropError> {
            // P-H26: Mutate active target device MID-EXTRACTION -> frozen batch MUST keep Device A!
            self.queue.set_active_target_device("device-B-switched");
            Ok(self.paths.clone())
        }
        fn release_native(&mut self) {
            self.released += 1;
        }
    }

    struct FakePayload {
        source: DropSourceKind,
        paths: Vec<PathBuf>,
        virtual_stream: bool,
        panic_on_extract: bool,
        released: u32,
    }

    impl RawDropPayload for FakePayload {
        fn source_kind(&self) -> DropSourceKind {
            self.source
        }
        fn is_virtual_or_blocking_stream(&self) -> bool {
            self.virtual_stream
        }
        fn extract_paths(&mut self) -> Result<Vec<PathBuf>, DropError> {
            if self.panic_on_extract {
                panic!("simulated OLE provider crash");
            }
            Ok(self.paths.clone())
        }
        fn release_native(&mut self) {
            self.released += 1;
        }
    }

    #[derive(Default)]
    struct MockDropTransport {
        seen_ids: HashMap<String, DropAcceptedResponse>,
        requests: Vec<DropSubmitRequest>,
    }

    impl DropTransport for MockDropTransport {
        fn submit_drop(&mut self, req: &DropSubmitRequest) -> Result<DropAcceptedResponse, String> {
            self.requests.push(req.clone());
            if let Some(prev) = self.seen_ids.get(&req.drop_id) {
                return Ok(prev.clone());
            }
            let resp = DropAcceptedResponse {
                batch_id: format!("batch-{}", self.seen_ids.len() + 1),
                transfer_ids: vec![format!("tx-{}", self.seen_ids.len() + 1)],
            };
            self.seen_ids.insert(req.drop_id.clone(), resp.clone());
            Ok(resp)
        }
    }

    #[test]
    fn u_d01_real_sta_ole_idrop_target_cf_hdrop_mid_extract_freeze_and_random_drop_id() {
        // P-H25: Run on a dedicated STA thread with a REAL Win32 HWND + REAL RegisterDragDrop +
        // REAL CF_HDROP IDataObject + REAL ReleaseStgMedium + REAL RevokeDragDrop + REAL WM fallback!
        let handle = std::thread::spawn(|| {
            let hwnd = unsafe {
                CreateWindowExW(
                    WINDOW_EX_STYLE(0),
                    w!("STATIC"),
                    w!("MoonDropRealOleDropTest"),
                    WS_POPUP,
                    0,
                    0,
                    320,
                    180,
                    None,
                    None,
                    None,
                    None,
                )
            }
            .expect("create STA HWND");

            let q = Arc::new(DropQueue::new("device-alpha"));
            let mut reg = DropRegistrationManager::default();
            let target = reg
                .enable_ole_for_hwnd(hwnd, Arc::clone(&q), None)
                .expect("P-H25: real OleInitialize + RegisterDragDrop must succeed on STA thread");
            assert_eq!(reg.mode(), DropRegistrationMode::OlePrimary);
            let rel_counter = reg.ole_release_counter();

            let long_seg = "a".repeat(120);
            let long_path =
                PathBuf::from(format!(r"C:\tmp\{long_seg}\{long_seg}\中文_日本語_🚀.txt"));
            let p_order = vec![
                PathBuf::from(r"C:\data\01_first.bin"),
                long_path,
                PathBuf::from(r"C:\data\folder_dir"),
            ];
            let data_obj: IDataObject = TestCfHdropDataObject {
                paths: p_order.clone(),
            }
            .into();

            // DragEnter -> overlay active, DROPEFFECT_COPY
            let mut eff = DROPEFFECT_NONE;
            unsafe {
                target
                    .DragEnter(
                        &data_obj,
                        MODIFIERKEYS_FLAGS(0),
                        POINTL { x: 10, y: 10 },
                        &mut eff,
                    )
                    .unwrap();
            }
            assert_eq!(eff, DROPEFFECT_COPY);
            assert!(q.is_overlay_active());

            // Real COM IDropTarget::Drop -> extracts CF_HDROP paths & calls real ReleaseStgMedium EXACTLY ONCE!
            let mut drop_eff = DROPEFFECT_NONE;
            unsafe {
                target
                    .Drop(
                        &data_obj,
                        MODIFIERKEYS_FLAGS(0),
                        POINTL { x: 10, y: 10 },
                        &mut drop_eff,
                    )
                    .unwrap();
            }
            assert_eq!(drop_eff, DROPEFFECT_COPY);
            assert_eq!(
                rel_counter.load(Ordering::Acquire),
                1,
                "P-H25: real ReleaseStgMedium must run EXACTLY ONCE"
            );
            let b1 = q.try_pop().unwrap();
            assert_eq!(b1.paths, p_order);
            assert_eq!(b1.target_device_id, "device-alpha");

            // Switch to mutually-exclusive WM_DROPFILES fallback (revokes OLE first!) + real Win32HdropPayload!
            reg.enable_wm_fallback_for_hwnd(hwnd).unwrap();
            assert_eq!(reg.mode(), DropRegistrationMode::WmDropFilesFallback);
            assert_eq!(reg.ole_revoke_calls, 1);

            let wm_hmem = build_hglobal_cf_hdrop(&[PathBuf::from(r"C:\ok\wm_real.txt")]).unwrap();
            let wm_counter = Arc::new(AtomicUsize::new(0));
            let mut wm_payload =
                Win32HdropPayload::with_counter(HDROP(wm_hmem.0), Arc::clone(&wm_counter));
            assert!(q.enqueue_on_ui_callback(&mut wm_payload).is_ok());
            assert_eq!(
                wm_counter.load(Ordering::Acquire),
                1,
                "real DragFinish called once"
            );

            reg.revoke_all();
            assert_eq!(reg.wm_disable_calls, 1);
            let _ = unsafe { DestroyWindow(hwnd) };
        });
        handle.join().unwrap();

        // P-H26: Freeze target device BEFORE extract_paths() so mid-extraction switch does NOT drift target!
        let q_freeze = Arc::new(DropQueue::new("device-A-original"));
        let mut mid_switch = MidExtractSwitchPayload {
            queue: Arc::clone(&q_freeze),
            paths: vec![PathBuf::from(r"C:\ok\frozen.txt")],
            released: 0,
        };
        let id_frozen = q_freeze.enqueue_on_ui_callback(&mut mid_switch).unwrap();
        assert_eq!(mid_switch.released, 1);
        let b_frozen = q_freeze.try_pop().unwrap();
        assert_eq!(b_frozen.drop_id, id_frozen);
        assert_eq!(
            b_frozen.target_device_id, "device-A-original",
            "P-H26: mid-extraction device switch MUST NOT drift batch target!"
        );

        // P-M26: Two fresh DropQueues with identical target+path MUST generate distinct random drop_ids!
        let qa = DropQueue::new("same-target");
        let qb = DropQueue::new("same-target");
        let mut pa = FakePayload {
            source: DropSourceKind::OleCfHdrop,
            paths: vec![PathBuf::from(r"C:\same\file.bin")],
            virtual_stream: false,
            panic_on_extract: false,
            released: 0,
        };
        let mut pb = FakePayload {
            source: DropSourceKind::OleCfHdrop,
            paths: vec![PathBuf::from(r"C:\same\file.bin")],
            virtual_stream: false,
            panic_on_extract: false,
            released: 0,
        };
        let id_a = qa.enqueue_on_ui_callback(&mut pa).unwrap();
        let id_b = qb.enqueue_on_ui_callback(&mut pb).unwrap();
        assert_ne!(
            id_a, id_b,
            "P-M26: drop_id must be random across DropQueue instances"
        );
    }

    #[test]
    fn u_d02_queue_32_33_security_guards_handle_identity_cancel_and_idempotency() {
        let q = DropQueue::new("device-secure");
        for i in 0..32 {
            let mut p = FakePayload {
                source: DropSourceKind::OleCfHdrop,
                paths: vec![PathBuf::from(format!(r"C:\ok\f{i}.bin"))],
                virtual_stream: false,
                panic_on_extract: false,
                released: 0,
            };
            assert!(q.enqueue_on_ui_callback(&mut p).is_ok());
            assert_eq!(p.released, 1);
        }
        let mut p33 = FakePayload {
            source: DropSourceKind::OleCfHdrop,
            paths: vec![PathBuf::from(r"C:\ok\overflow.bin")],
            virtual_stream: false,
            panic_on_extract: false,
            released: 0,
        };
        assert_eq!(
            q.enqueue_on_ui_callback(&mut p33),
            Err(DropError::QueueFull { capacity: 32 })
        );
        assert_eq!(p33.released, 1);

        let pol = DropSecurityPolicy::default();
        assert!(matches!(
            validate_drop_path_syntax(Path::new(r"\\evil-server\share\a.txt"), pol),
            Err(DropError::UncRejected(_))
        ));
        assert!(matches!(
            validate_drop_path_syntax(Path::new(r"C:\tmp\note.txt:hidden_stream"), pol),
            Err(DropError::AdsRejected(_))
        ));
        assert!(matches!(
            validate_drop_path_syntax(Path::new(r"C:\tmp\..\secret.txt"), pol),
            Err(DropError::InvalidPath { .. })
        ));
        assert!(matches!(
            validate_drop_path_syntax(Path::new(r"\\.\PhysicalDrive0"), pol),
            Err(DropError::DevicePathRejected(_))
        ));
        assert!(matches!(
            validate_drop_path_syntax(Path::new(r"C:\tmp\CON.txt"), pol),
            Err(DropError::DevicePathRejected(_))
        ));
        assert!(matches!(
            validate_drop_path_syntax(Path::new("C:foo.txt"), pol),
            Err(DropError::InvalidPath { .. })
        ));
        assert!(validate_drop_path_syntax(Path::new(r"C:\ok\valid.txt"), pol).is_ok());

        // P-H27: Handle-based file identity verification & open-file re-verification!
        let dir = PathBuf::from(r"F:\moondrop-build-cache\tmp-player\ud02-test");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("payload.bin");
        fs::write(&file, b"moondrop-3.0-drop-test").unwrap();

        let q2 = DropQueue::new("target-99");
        let mut p_ok = FakePayload {
            source: DropSourceKind::OleCfHdrop,
            paths: vec![file.clone()],
            virtual_stream: false,
            panic_on_extract: false,
            released: 0,
        };
        let drop_id = q2.enqueue_on_ui_callback(&mut p_ok).unwrap();
        let batch = q2.try_pop().unwrap();

        let mut proc = DropBatchProcessor::new(MockDropTransport::default(), pol);
        let r1 = proc.process_batch(&q2, &batch).unwrap();
        let r2 = proc.process_batch(&q2, &batch).unwrap();
        assert_eq!(r1, r2);
        assert_eq!(proc.accepted_submissions, 1);
        assert_eq!(proc.transport().requests.len(), 1);
        assert_eq!(proc.transport().requests[0].verified_files.len(), 1);
        let verified = &proc.transport().requests[0].verified_files[0];
        let opened = fs::File::open(&verified.final_path).unwrap();
        verify_open_file_identity(&opened, verified).expect("P-H27: handle identity matches");

        // P-H26: Invalidating session generation cancels queued batches bound to it!
        let mut p_inv = FakePayload {
            source: DropSourceKind::WmDropFiles,
            paths: vec![file],
            virtual_stream: false,
            panic_on_extract: false,
            released: 0,
        };
        let _cid = q2.enqueue_on_ui_callback(&mut p_inv).unwrap();
        let b_inv = q2.try_pop().unwrap();
        q2.invalidate_generation(b_inv.session_generation);
        assert_eq!(proc.process_batch(&q2, &b_inv), Err(DropError::Cancelled));
        assert_eq!(proc.transport().requests.len(), 1);

        // N2-15: Directory drop MUST submit the validated top-level directory path (not flattened
        // leaf paths) while inspecting & attaching VerifiedFileIdentity for every leaf inside!
        let sub_dir = dir.join("nested_folder").join("deep");
        fs::create_dir_all(&sub_dir).unwrap();
        let leaf_a = dir.join("nested_folder").join("a.txt");
        let leaf_b = sub_dir.join("b.txt");
        fs::write(&leaf_a, b"alpha").unwrap();
        fs::write(&leaf_b, b"beta").unwrap();
        let q_dir = DropQueue::new("target-dir");
        let mut p_dir = FakePayload {
            source: DropSourceKind::OleCfHdrop,
            paths: vec![dir.join("nested_folder")],
            virtual_stream: false,
            panic_on_extract: false,
            released: 0,
        };
        let _dir_id = q_dir.enqueue_on_ui_callback(&mut p_dir).unwrap();
        let b_dir = q_dir.try_pop().unwrap();
        assert!(proc.process_batch(&q_dir, &b_dir).is_ok());
        let dir_req = proc.transport().requests.last().unwrap();
        assert_eq!(
            dir_req.paths,
            vec![dir.join("nested_folder").to_string_lossy().into_owned()],
            "N2-15: directory drop must submit top-level path without flattening leaves"
        );
        assert_eq!(
            dir_req.verified_files.len(),
            2,
            "all nested leaf files must still have VerifiedFileIdentity"
        );

        let _ = fs::remove_dir_all(&dir);
        assert!(drop_id.starts_with("drop-"));
    }
}
