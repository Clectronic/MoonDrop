//! Runs only in the approved interactive user's agent. Never call as a service.
use crate::{
    cred_store::{Identity, identity},
    protocol::{DATA_LIMIT, GridSize, QUEUE_LIMIT, WRITE_STALL},
    ticket::Shell,
};
use std::{
    collections::VecDeque,
    fs::File,
    io::{self, Read, Write},
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, SyncSender, TrySendError},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
use tokio::sync::Notify;
use windows::{
    Win32::{
        Foundation::{HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT},
        System::{
            Console::*, IO::CancelSynchronousIo, JobObjects::*, Pipes::CreatePipe,
            RemoteDesktop::*, StationsAndDesktops::*, SystemInformation::GetSystemDirectoryW,
            Threading::*,
        },
    },
    core::{PCWSTR, PWSTR},
};
use zeroize::{Zeroize, Zeroizing};

const GRACE: Duration = Duration::from_secs(3);
const STEP: Duration = Duration::from_millis(2);
const RESIZE_INTERVAL: Duration = Duration::from_millis(16);
type Bytes = Zeroizing<Vec<u8>>;
fn handle(h: &impl AsRawHandle) -> HANDLE {
    HANDLE(h.as_raw_handle())
}
fn coord(s: GridSize) -> COORD {
    COORD {
        X: s.cols() as i16,
        Y: s.rows() as i16,
    }
}
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}
fn denied() -> io::Error {
    io::ErrorKind::PermissionDenied.into()
}

#[derive(Clone)]
pub struct AgentUser {
    pub sid: String,
    pub session: u32,
}
impl AgentUser {
    /// For the local UI to identify its user. The daemon must independently
    /// bind this SID and session to the authenticated lease before launch.
    pub fn current() -> io::Result<Self> {
        let id = identity()?;
        Ok(Self {
            sid: id.sid,
            session: id.session,
        })
    }
    fn check(&self, id: &Identity) -> io::Result<()> {
        if id.session == 0
            || self.session != id.session
            || self.sid != id.sid
            || id.elevated
            || id.integrity >= 0x3000
            || matches!(id.sid.as_str(), "S-1-5-18" | "S-1-5-19" | "S-1-5-20")
        {
            return Err(denied());
        }
        Ok(())
    }
    fn verify(&self) -> io::Result<()> {
        self.check(&identity()?)?;
        unsafe {
            let mut state = PWSTR::null();
            let mut n = 0;
            WTSQuerySessionInformationW(None, self.session, WTSConnectState, &mut state, &mut n)?;
            if state.is_null() {
                return Err(denied());
            }
            let active = n as usize >= size_of::<WTS_CONNECTSTATE_CLASS>()
                && state.0.cast::<WTS_CONNECTSTATE_CLASS>().read_unaligned() == WTSActive;
            WTSFreeMemory(state.0.cast());
            if !active {
                return Err(denied());
            }
            let d = OpenInputDesktop(DESKTOP_CONTROL_FLAGS(0), false, DESKTOP_READOBJECTS)?;
            let mut name = [0u16; 128];
            let r = GetUserObjectInformationW(
                HANDLE(d.0),
                UOI_NAME,
                Some(name.as_mut_ptr().cast()),
                size_of_val(&name) as u32,
                None,
            );
            CloseDesktop(d)?;
            r?;
            let end = name.iter().position(|&v| v == 0).ok_or_else(denied)?;
            if !String::from_utf16_lossy(&name[..end]).eq_ignore_ascii_case("Default") {
                return Err(denied());
            }
        }
        Ok(())
    }
}

#[cfg(test)]
#[derive(Clone, Default)]
struct Fault {
    target: Option<&'static str>,
    hits: Option<Arc<std::sync::atomic::AtomicUsize>>,
    active_workers: Option<Arc<std::sync::atomic::AtomicUsize>>,
    console_closed: Option<Arc<AtomicBool>>,
    spawned_pid: Option<Arc<std::sync::atomic::AtomicU32>>,
}

#[cfg(not(test))]
#[derive(Clone, Default)]
struct Fault {
    _unused: (),
}

impl Fault {
    #[inline]
    fn check(&self, _step: &str) -> io::Result<()> {
        #[cfg(test)]
        if self.target == Some(_step) {
            if let Some(hits) = &self.hits {
                hits.fetch_add(1, Ordering::SeqCst);
            }
            return Err(io::Error::other(format!("injected-conpty-stage:{_step}")));
        }
        Ok(())
    }

    #[inline]
    fn worker_guard(&self) -> WorkerGuard {
        #[cfg(test)]
        if let Some(counter) = &self.active_workers {
            counter.fetch_add(1, Ordering::SeqCst);
            return WorkerGuard(Some(counter.clone()));
        }
        WorkerGuard(
            #[cfg(test)]
            None,
        )
    }

    #[inline]
    fn mark_console_closed(&self) {
        #[cfg(test)]
        if let Some(flag) = &self.console_closed {
            flag.store(true, Ordering::SeqCst);
        }
    }

    #[inline]
    fn record_spawned_pid(&self, _pid: u32) {
        #[cfg(test)]
        if let Some(slot) = &self.spawned_pid {
            slot.store(_pid, Ordering::SeqCst);
        }
    }
}

struct WorkerGuard(#[cfg(test)] Option<Arc<std::sync::atomic::AtomicUsize>>);
impl Drop for WorkerGuard {
    fn drop(&mut self) {
        #[cfg(test)]
        if let Some(counter) = self.0.take() {
            counter.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

struct InputQueueState {
    chunks: VecDeque<Bytes>,
    queued_bytes: usize,
    closed: bool,
}

struct InputQueue {
    state: Mutex<InputQueueState>,
    not_empty: Condvar,
    not_full: Condvar,
    space_notify: Notify,
    capacity: usize,
}

impl InputQueue {
    fn new(capacity: usize) -> Self {
        Self {
            state: Mutex::new(InputQueueState {
                chunks: VecDeque::new(),
                queued_bytes: 0,
                closed: false,
            }),
            not_empty: Condvar::new(),
            not_full: Condvar::new(),
            space_notify: Notify::new(),
            capacity,
        }
    }

    fn validate_chunk(bytes: &[u8]) -> io::Result<()> {
        if bytes.is_empty() || bytes.len() > DATA_LIMIT {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok(())
    }

    fn try_push(&self, bytes: &[u8]) -> io::Result<()> {
        Self::validate_chunk(bytes)?;
        let mut state = self.state.lock().unwrap();
        if state.closed {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        if state.queued_bytes.saturating_add(bytes.len()) > self.capacity {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        state.queued_bytes += bytes.len();
        state.chunks.push_back(Zeroizing::new(bytes.to_vec()));
        self.not_empty.notify_one();
        Ok(())
    }

    fn push_timeout(&self, bytes: &[u8], timeout: Duration) -> io::Result<()> {
        Self::validate_chunk(bytes)?;
        let deadline = Instant::now() + timeout;
        let mut state = self.state.lock().unwrap();
        loop {
            if state.closed {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            if state.queued_bytes.saturating_add(bytes.len()) <= self.capacity {
                state.queued_bytes += bytes.len();
                state.chunks.push_back(Zeroizing::new(bytes.to_vec()));
                self.not_empty.notify_one();
                return Ok(());
            }
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                return Err(io::ErrorKind::TimedOut.into());
            };
            if remaining.is_zero() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            let (guard, wait) = self.not_full.wait_timeout(state, remaining).unwrap();
            state = guard;
            if wait.timed_out()
                && !state.closed
                && state.queued_bytes.saturating_add(bytes.len()) > self.capacity
            {
                return Err(io::ErrorKind::TimedOut.into());
            }
        }
    }

    async fn push_async_timeout(&self, bytes: &[u8], timeout: Duration) -> io::Result<()> {
        Self::validate_chunk(bytes)?;
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let notified = self.space_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            match self.try_push(bytes) {
                Ok(()) => return Ok(()),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(e),
            }
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                return Err(io::ErrorKind::TimedOut.into());
            }
        }
    }

    fn pop(&self) -> Option<Bytes> {
        let mut state = self.state.lock().unwrap();
        loop {
            if state.closed {
                return None;
            }
            if let Some(chunk) = state.chunks.pop_front() {
                state.queued_bytes = state.queued_bytes.saturating_sub(chunk.len());
                self.not_full.notify_all();
                self.space_notify.notify_waiters();
                return Some(chunk);
            }
            state = self.not_empty.wait(state).unwrap();
        }
    }

    fn close(&self) {
        let mut state = self.state.lock().unwrap();
        state.closed = true;
        state.chunks.clear();
        state.queued_bytes = 0;
        self.not_empty.notify_all();
        self.not_full.notify_all();
        self.space_notify.notify_waiters();
    }

    fn queued_bytes(&self) -> usize {
        self.state.lock().unwrap().queued_bytes
    }
}

/// Cloneable byte-bounded input and resize handle decoupled from `ConPty::recv`.
#[derive(Clone)]
pub struct ConPtyInput {
    queue: Arc<InputQueue>,
    shared: Arc<Shared>,
}

impl ConPtyInput {
    pub fn try_write(&self, bytes: &[u8]) -> io::Result<()> {
        self.queue.try_push(bytes)
    }

    pub fn write_timeout(&self, bytes: &[u8], timeout: Duration) -> io::Result<()> {
        self.queue.push_timeout(bytes, timeout)
    }

    pub fn write_all_timeout(&self, bytes: &[u8], timeout: Duration) -> io::Result<()> {
        if bytes.is_empty() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let deadline = Instant::now() + timeout;
        for chunk in bytes.chunks(DATA_LIMIT) {
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .ok_or_else(|| io::Error::from(io::ErrorKind::TimedOut))?;
            self.queue.push_timeout(chunk, remaining)?;
        }
        Ok(())
    }

    pub async fn write_async(&self, bytes: &[u8]) -> io::Result<()> {
        self.write_async_timeout(bytes, WRITE_STALL).await
    }

    pub async fn write_async_timeout(&self, bytes: &[u8], timeout: Duration) -> io::Result<()> {
        if bytes.is_empty() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let deadline = tokio::time::Instant::now() + timeout;
        for chunk in bytes.chunks(DATA_LIMIT) {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            self.queue.push_async_timeout(chunk, remaining).await?;
        }
        Ok(())
    }

    pub fn resize(&self, size: GridSize) -> io::Result<()> {
        if self.shared.stopping() {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        *self.shared.resize.lock().unwrap() = Some(size);
        Ok(())
    }

    pub fn queued_bytes(&self) -> usize {
        self.queue.queued_bytes()
    }
}

fn pipe() -> io::Result<(File, File)> {
    let (mut r, mut w) = (HANDLE::default(), HANDLE::default());
    unsafe {
        CreatePipe(&mut r, &mut w, None, 0)?;
        Ok((File::from_raw_handle(r.0), File::from_raw_handle(w.0)))
    }
}
struct Attributes {
    list: LPPROC_THREAD_ATTRIBUTE_LIST,
    _storage: Vec<usize>,
}
impl Attributes {
    fn new(console: HPCON, f: &Fault) -> io::Result<Self> {
        unsafe {
            let mut n = 0;
            f.check("size")?;
            let _ = InitializeProcThreadAttributeList(None, 1, None, &mut n);
            if n == 0 {
                return Err(io::Error::last_os_error());
            }
            let mut storage = vec![0usize; n.div_ceil(size_of::<usize>())];
            let list = LPPROC_THREAD_ATTRIBUTE_LIST(storage.as_mut_ptr().cast());
            f.check("init")?;
            InitializeProcThreadAttributeList(Some(list), 1, None, &mut n)?;
            let attrs = Self {
                list,
                _storage: storage,
            };
            f.check("update")?;
            UpdateProcThreadAttribute(
                list,
                0,
                PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE as usize,
                Some(console.0 as *const _),
                size_of::<HPCON>(),
                None,
                None,
            )?;
            Ok(attrs)
        }
    }
}
impl Drop for Attributes {
    fn drop(&mut self) {
        unsafe { DeleteProcThreadAttributeList(self.list) }
    }
}

fn create_job(f: &Fault) -> io::Result<OwnedHandle> {
    unsafe {
        f.check("job")?;
        let job = OwnedHandle::from_raw_handle(CreateJobObjectW(None, PCWSTR::null())?.0);
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        f.check("limits")?;
        SetInformationJobObject(
            handle(&job),
            JobObjectExtendedLimitInformation,
            (&raw const limits).cast(),
            size_of_val(&limits) as u32,
        )?;
        Ok(job)
    }
}
fn launch(
    shell: Shell,
    console: HPCON,
    job: &OwnedHandle,
    user: &AgentUser,
    f: &Fault,
) -> io::Result<(OwnedHandle, u32)> {
    let attrs = Attributes::new(console, f)?;
    let mut buf = [0u16; 32768];
    let len = unsafe { GetSystemDirectoryW(Some(&mut buf)) } as usize;
    if len == 0 || len >= buf.len() {
        return Err(io::Error::last_os_error());
    }
    let base = String::from_utf16(&buf[..len]).map_err(|_| denied())?;
    let (name, args) = match shell {
        Shell::Cmd => ("cmd.exe", "/D"),
        Shell::PowerShell => (
            r"WindowsPowerShell\v1.0\powershell.exe",
            "-NoLogo -NoProfile",
        ),
    };
    let path = format!(r"{base}\{name}");
    let app = wide(&path);
    let mut line = wide(&format!("\"{path}\" {args}"));
    let startup = STARTUPINFOEXW {
        StartupInfo: STARTUPINFOW {
            cb: size_of::<STARTUPINFOEXW>() as u32,
            // Null standard handles force console initialization even when
            // the launching agent itself has redirected standard handles.
            dwFlags: STARTF_USESTDHANDLES,
            ..Default::default()
        },
        lpAttributeList: attrs.list,
    };
    let mut pi = PROCESS_INFORMATION::default();
    user.verify()?;
    f.check("process")?;
    unsafe {
        CreateProcessW(
            PCWSTR(app.as_ptr()),
            Some(PWSTR(line.as_mut_ptr())),
            None,
            None,
            false,
            EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT | CREATE_SUSPENDED,
            None,
            PCWSTR(buf.as_ptr()),
            &startup.StartupInfo,
            &mut pi,
        )?;
        let process = OwnedHandle::from_raw_handle(pi.hProcess.0);
        let _thread = OwnedHandle::from_raw_handle(pi.hThread.0);
        f.record_spawned_pid(pi.dwProcessId);
        let result = (|| -> io::Result<()> {
            f.check("assign")?;
            AssignProcessToJobObject(handle(job), pi.hProcess)?;
            f.check("resume")?;
            if ResumeThread(pi.hThread) == u32::MAX {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        })();
        if let Err(e) = result {
            // It may not yet belong to our Job. Never leave a suspended child.
            let _ = TerminateProcess(pi.hProcess, 1);
            WaitForSingleObject(pi.hProcess, 3000);
            return Err(e);
        }
        Ok((process, pi.dwProcessId))
    }
}

#[derive(Default)]
struct Shared {
    stopping: AtomicBool,
    discard: AtomicBool,
    failed: AtomicBool,
    resize: Mutex<Option<GridSize>>,
}
impl Shared {
    fn fail(&self) {
        self.failed.store(true, Ordering::Release)
    }
    fn stopping(&self) -> bool {
        self.stopping.load(Ordering::Acquire)
    }
}
fn drain(mut output: File, tx: SyncSender<Bytes>, s: Arc<Shared>, f: Fault, _guard: WorkerGuard) {
    let mut buf = Zeroizing::new(vec![0; 16384]);
    loop {
        let n = match output.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::BrokenPipe => break,
            Err(_) => {
                s.fail();
                break;
            }
        };
        if f.check("read").is_err() {
            s.fail()
        }
        let mut data = Zeroizing::new(buf[..n].to_vec());
        buf[..n].zeroize();
        while !s.discard.load(Ordering::Acquire) {
            match tx.try_send(data) {
                Ok(()) | Err(TrySendError::Disconnected(_)) => break,
                Err(TrySendError::Full(b)) => {
                    data = b;
                    thread::sleep(STEP)
                }
            }
        }
    }
}
fn write_input(
    mut input: File,
    queue: Arc<InputQueue>,
    s: Arc<Shared>,
    f: Fault,
    _guard: WorkerGuard,
) {
    while let Some(bytes) = queue.pop() {
        if s.stopping() {
            break;
        }
        if f.check("write")
            .and_then(|_| input.write_all(&bytes))
            .is_err()
        {
            if !s.stopping() {
                s.fail()
            }
            break;
        }
    }
}
fn resize_loop(console: HPCON, s: Arc<Shared>, f: Fault, _guard: WorkerGuard) {
    while !s.stopping() {
        let pending = s.resize.lock().unwrap().take();
        if let Some(size) = pending
            && (f.check("resize").is_err()
                || unsafe { ResizePseudoConsole(console, coord(size)) }.is_err())
        {
            s.fail();
            break;
        }
        let next = Instant::now() + RESIZE_INTERVAL;
        while !s.stopping() && Instant::now() < next {
            thread::park_timeout(next.saturating_duration_since(Instant::now()));
        }
    }
}

pub enum Event {
    Output(Bytes),
    Exit(u32),
    Timeout,
}
/// Dedicated blocking host. Drive recv on a worker, and close on lease expiry,
/// desktop lock or disconnect. Drop cancels immediately, without a grace period.
pub struct ConPty {
    id: u32,
    process: Option<OwnedHandle>,
    job: Option<OwnedHandle>,
    shared: Arc<Shared>,
    input: Option<Arc<InputQueue>>,
    output: Receiver<Bytes>,
    writer: Option<JoinHandle<()>>,
    reader: Option<JoinHandle<()>>,
    resizer: Option<JoinHandle<()>>,
    close_signal: Option<SyncSender<()>>,
    closer: Option<JoinHandle<()>>,
    closing: Option<Instant>,
    finished: bool,
    exit: Option<u32>,
}
impl ConPty {
    pub fn spawn(user: &AgentUser, shell: Shell, size: GridSize) -> io::Result<Self> {
        Self::start(user, shell, size, Fault::default())
    }
    fn start(user: &AgentUser, shell: Shell, size: GridSize, f: Fault) -> io::Result<Self> {
        user.verify()?;
        let job = create_job(&f)?;
        f.check("inpipe")?;
        let (in_read, in_write) = pipe()?;
        f.check("outpipe")?;
        let (out_read, out_write) = pipe()?;
        f.check("console")?;
        let console =
            unsafe { CreatePseudoConsole(coord(size), handle(&in_read), handle(&out_write), 0) }?;
        drop((in_read, out_write));
        let shared = Arc::new(Shared::default());
        let (tx, output) = mpsc::sync_channel(64);
        let input_queue = Arc::new(InputQueue::new(QUEUE_LIMIT));
        let (signal, wait) = mpsc::sync_channel(1);
        let s = shared.clone();
        // Pre-create a dedicated closer. Only this thread owns the HPCON after
        // startup. Dropping the signal also releases it during failed launches.
        if let Err(e) = f.check("closer") {
            unsafe { ClosePseudoConsole(console) };
            f.mark_console_closed();
            return Err(e);
        }
        let closer_guard = f.worker_guard();
        let closer_fault = f.clone();
        let closer = thread::Builder::new()
            .name("pty-close".into())
            .spawn(move || {
                let _guard = closer_guard;
                let _ = wait.recv();
                unsafe { ClosePseudoConsole(console) };
                closer_fault.mark_console_closed();
                if closer_fault.check("close").is_err() {
                    s.fail()
                }
            })
            .inspect_err(|_| {
                unsafe { ClosePseudoConsole(console) };
                f.mark_console_closed();
            })?;
        let mut host = Self {
            id: 0,
            process: None,
            job: Some(job),
            shared: shared.clone(),
            input: Some(input_queue.clone()),
            output,
            writer: None,
            reader: None,
            resizer: None,
            close_signal: Some(signal),
            closer: Some(closer),
            closing: None,
            finished: false,
            exit: None,
        };
        let s = shared.clone();
        f.check("reader")?;
        let reader_guard = f.worker_guard();
        let reader_fault = f.clone();
        host.reader = Some(
            thread::Builder::new()
                .name("pty-read".into())
                .spawn(move || drain(out_read, tx, s, reader_fault, reader_guard))?,
        );
        let s = shared.clone();
        f.check("writer")?;
        let writer_guard = f.worker_guard();
        let writer_fault = f.clone();
        host.writer = Some(
            thread::Builder::new()
                .name("pty-write".into())
                .spawn(move || write_input(in_write, input_queue, s, writer_fault, writer_guard))?,
        );
        f.check("resizer")?;
        let resizer_guard = f.worker_guard();
        let resizer_fault = f.clone();
        host.resizer = Some(
            thread::Builder::new()
                .name("pty-size".into())
                .spawn(move || resize_loop(console, shared, resizer_fault, resizer_guard))?,
        );
        let (process, id) = launch(shell, console, host.job.as_ref().unwrap(), user, &f)?;
        host.process = Some(process);
        host.id = id;
        Ok(host)
    }
    pub fn pid(&self) -> u32 {
        self.id
    }
    pub fn is_finished(&self) -> bool {
        self.finished
    }
    pub fn exit_code(&self) -> Option<u32> {
        self.exit
    }
    /// Returns a cloneable byte-bounded input/resize handle that can feed stdin
    /// concurrently while a worker drives `recv()`.
    pub fn input_handle(&self) -> io::Result<ConPtyInput> {
        let queue = self
            .input
            .as_ref()
            .ok_or_else(|| io::Error::from(io::ErrorKind::BrokenPipe))?
            .clone();
        Ok(ConPtyInput {
            queue,
            shared: self.shared.clone(),
        })
    }
    /// WouldBlock means the caller retains responsibility for retrying the bytes.
    pub fn write(&self, bytes: &[u8]) -> io::Result<()> {
        self.try_write(bytes)
    }
    pub fn try_write(&self, bytes: &[u8]) -> io::Result<()> {
        self.input
            .as_ref()
            .ok_or_else(|| io::Error::from(io::ErrorKind::BrokenPipe))?
            .try_push(bytes)
    }
    pub fn write_blocking(&self, bytes: &[u8], timeout: Duration) -> io::Result<()> {
        self.input
            .as_ref()
            .ok_or_else(|| io::Error::from(io::ErrorKind::BrokenPipe))?
            .push_timeout(bytes, timeout)
    }
    pub fn write_all_timeout(&self, bytes: &[u8], timeout: Duration) -> io::Result<()> {
        self.input_handle()?.write_all_timeout(bytes, timeout)
    }
    pub fn resize(&self, size: GridSize) -> io::Result<()> {
        if self.shared.stopping() {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        *self.shared.resize.lock().unwrap() = Some(size);
        Ok(())
    }
    fn status(&self) -> io::Result<Option<u32>> {
        let Some(p) = self.process.as_ref() else {
            return Ok(self.exit);
        };
        unsafe {
            match WaitForSingleObject(handle(p), 0) {
                WAIT_TIMEOUT => Ok(None),
                WAIT_OBJECT_0 => {
                    let mut code = 0;
                    GetExitCodeProcess(handle(p), &mut code)?;
                    Ok(Some(code))
                }
                _ => Err(io::Error::last_os_error()),
            }
        }
    }
    pub fn recv(&mut self, wait: Duration) -> io::Result<Event> {
        let start = Instant::now();
        loop {
            if self.finished {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            if self.shared.failed.load(Ordering::Acquire) {
                let _ = self.close();
                return Err(io::Error::other("terminal worker failed"));
            }
            if self.closing.is_none()
                && let Some(code) = self.status()?
            {
                self.exit = Some(code);
                self.begin_close();
            }
            self.enforce_deadline();
            match self.output.recv_timeout(
                wait.saturating_sub(start.elapsed())
                    .min(Duration::from_millis(20)),
            ) {
                Ok(b) => return Ok(Event::Output(b)),
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    self.close()?;
                    return self
                        .exit
                        .map(Event::Exit)
                        .ok_or_else(|| io::ErrorKind::UnexpectedEof.into());
                }
                _ if start.elapsed() >= wait => return Ok(Event::Timeout),
                _ => continue,
            }
        }
    }
    fn enforce_deadline(&mut self) {
        if self.closing.is_some_and(|t| t.elapsed() >= GRACE) {
            self.terminate_job()
        }
    }
    fn terminate_job(&mut self) {
        if let Some(job) = self.job.take() {
            unsafe {
                let _ = TerminateJobObject(handle(&job), 1);
            }
        }
    }
    fn begin_close(&mut self) {
        if self.closing.is_some() {
            return;
        }
        self.closing = Some(Instant::now());
        self.shared.stopping.store(true, Ordering::Release);
        if let Some(queue) = self.input.take() {
            queue.close();
        }
        if let Some(t) = self.writer.take() {
            while !t.is_finished() {
                unsafe {
                    let _ = CancelSynchronousIo(handle(&t));
                }
                self.enforce_deadline();
                thread::sleep(STEP);
            }
            if t.join().is_err() {
                self.shared.fail()
            }
        }
        if let Some(t) = self.resizer.take() {
            t.thread().unpark();
            while !t.is_finished() {
                self.enforce_deadline();
                thread::sleep(STEP)
            }
            if t.join().is_err() {
                self.shared.fail()
            }
        }
        self.close_signal.take();
    }
    /// Security cancellation. Once stdin is stopped and the independent closer
    /// has been signaled, revoke the process tree without waiting for cooperation.
    pub fn cancel(&mut self) -> io::Result<()> {
        if self.finished {
            return Ok(());
        }
        self.shared.discard.store(true, Ordering::Release);
        self.begin_close();
        self.terminate_job();
        self.close()
    }
    /// Graceful shutdown, with a three-second deadline for the job.
    pub fn close(&mut self) -> io::Result<()> {
        if self.finished {
            return Ok(());
        }
        self.shared.discard.store(true, Ordering::Release);
        self.begin_close();
        for t in [self.closer.take(), self.reader.take()]
            .into_iter()
            .flatten()
        {
            while !t.is_finished() {
                self.enforce_deadline();
                thread::sleep(STEP)
            }
            if t.join().is_err() {
                self.shared.fail()
            }
        }
        while self.output.try_recv().is_ok() {}
        self.job.take(); // kill-on-close also covers descendants
        if let Some(p) = &self.process {
            if unsafe { WaitForSingleObject(handle(p), 3000) } != WAIT_OBJECT_0 {
                self.shared.fail()
            }
            self.exit = self.status().ok().flatten();
        }
        self.process.take();
        self.finished = true;
        if self.shared.failed.load(Ordering::Acquire) {
            return Err(io::Error::other("terminal worker failed"));
        }
        Ok(())
    }
}
impl Drop for ConPty {
    fn drop(&mut self) {
        let _ = self.cancel();
    }
}

#[cfg(test)]
mod u_t05 {
    use super::*;
    use std::sync::atomic::{AtomicU32, AtomicUsize};

    static TEST_SERIAL: Mutex<()> = Mutex::new(());

    fn size() -> GridSize {
        GridSize::new(80, 24).unwrap()
    }
    fn process_handle_count() -> u32 {
        let mut count = 0u32;
        unsafe {
            GetProcessHandleCount(GetCurrentProcess(), &mut count)
                .expect("GetProcessHandleCount failed");
        }
        count
    }
    fn make_fault(
        step: &'static str,
    ) -> (
        Fault,
        Arc<AtomicUsize>,
        Arc<AtomicUsize>,
        Arc<AtomicBool>,
        Arc<AtomicU32>,
    ) {
        let hits = Arc::new(AtomicUsize::new(0));
        let workers = Arc::new(AtomicUsize::new(0));
        let console_closed = Arc::new(AtomicBool::new(false));
        let spawned_pid = Arc::new(AtomicU32::new(0));
        let fault = Fault {
            target: Some(step),
            hits: Some(hits.clone()),
            active_workers: Some(workers.clone()),
            console_closed: Some(console_closed.clone()),
            spawned_pid: Some(spawned_pid.clone()),
        };
        (fault, hits, workers, console_closed, spawned_pid)
    }

    #[test]
    fn rejects_wrong_session_system_and_elevated_token() {
        let _serial = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let approved = AgentUser {
            sid: "user".into(),
            session: 1,
        };
        for (sid, session, elevated, integrity) in [
            ("other", 1, false, 8192),
            ("user", 0, false, 8192),
            ("user", 2, false, 8192),
            ("user", 1, true, 8192),
            ("user", 1, false, 12288),
        ] {
            assert!(
                approved
                    .check(&Identity {
                        sid: sid.into(),
                        session,
                        elevated,
                        integrity
                    })
                    .is_err()
            )
        }
        let system = AgentUser {
            sid: "S-1-5-18".into(),
            session: 1,
        };
        assert!(
            system
                .check(&Identity {
                    sid: system.sid.clone(),
                    session: 1,
                    elevated: false,
                    integrity: 8192
                })
                .is_err()
        );
        let mut user = AgentUser::current().unwrap();
        user.session = 0;
        assert!(ConPty::spawn(&user, Shell::Cmd, size()).is_err())
    }
    #[test]
    fn rollback_every_startup_stage() {
        let _serial = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let user = AgentUser::current().unwrap();
        // Verify environment preconditions FIRST so a non-interactive environment
        // can never cause all 15 fault-injection stages to be skipped silently.
        user.verify()
            .expect("U-T05 requires an active, non-elevated interactive Default desktop session");

        // Warm up one clean lifecycle so one-time OS/loader handles are already allocated.
        let mut warmup = ConPty::spawn(&user, Shell::Cmd, size()).unwrap();
        warmup.close().unwrap();

        let stages = [
            ("job", false, false),
            ("limits", false, false),
            ("inpipe", false, false),
            ("outpipe", false, false),
            ("console", false, false),
            ("closer", true, false),
            ("reader", true, false),
            ("writer", true, false),
            ("resizer", true, false),
            ("size", true, false),
            ("init", true, false),
            ("update", true, false),
            ("process", true, false),
            ("assign", true, true),
            ("resume", true, true),
        ];

        let handles_before = process_handle_count();
        for (step, expects_console_close, expects_spawned_child) in stages {
            let (fault, hits, workers, console_closed, spawned_pid) = make_fault(step);
            let start = Instant::now();
            let err = match ConPty::start(&user, Shell::Cmd, size(), fault) {
                Ok(_) => panic!("stage {step} unexpectedly succeeded"),
                Err(e) => e,
            };
            assert_eq!(
                err.to_string(),
                format!("injected-conpty-stage:{step}"),
                "stage {step} failed with unexpected error instead of injected fault"
            );
            assert_eq!(
                hits.load(Ordering::SeqCst),
                1,
                "stage {step} fault hook must be hit exactly once"
            );
            assert_eq!(
                workers.load(Ordering::SeqCst),
                0,
                "stage {step} leaked worker threads"
            );
            assert_eq!(
                console_closed.load(Ordering::SeqCst),
                expects_console_close,
                "stage {step} HPCON cleanup mismatch"
            );
            let pid = spawned_pid.load(Ordering::SeqCst);
            if expects_spawned_child {
                assert_ne!(pid, 0, "stage {step} should have recorded child pid");
                unsafe {
                    if let Ok(proc_h) = OpenProcess(PROCESS_SYNCHRONIZE, false, pid) {
                        let proc_handle = OwnedHandle::from_raw_handle(proc_h.0);
                        assert_eq!(
                            WaitForSingleObject(handle(&proc_handle), 0),
                            WAIT_OBJECT_0,
                            "stage {step} left live child pid {pid}"
                        );
                    }
                }
            } else {
                assert_eq!(
                    pid, 0,
                    "stage {step} should not have created a child process"
                );
            }
            assert!(start.elapsed() < Duration::from_secs(6), "{step}");
        }
        let handles_after = process_handle_count();
        // Across all 15 startup stages (~60+ OS handles created), a real leak would grow
        // linearly; allow tiny OS threadpool/parallel-test noise while catching any leak.
        assert!(
            handles_after <= handles_before.saturating_add(16),
            "process handle count grew excessively across 15 rollback stages: before={handles_before}, after={handles_after}"
        );
    }
    #[test]
    fn read_write_resize_and_close_failure_cleanup() {
        let _serial = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let user = AgentUser::current().unwrap();
        user.verify()
            .expect("U-T05 requires an active, non-elevated interactive Default desktop session");
        for step in ["read", "write", "resize", "close"] {
            let (fault, hits, workers, console_closed, _) = make_fault(step);
            let mut host = ConPty::start(&user, Shell::Cmd, size(), fault).unwrap();
            let process = host.process.as_ref().unwrap().try_clone().unwrap();
            if step == "close" {
                assert!(host.close().is_err())
            } else {
                host.write(b"echo test\r").unwrap();
                host.resize(GridSize::new(79, 24).unwrap()).unwrap();
                let start = Instant::now();
                while host.recv(Duration::from_millis(20)).is_ok() {
                    assert!(start.elapsed() < GRACE)
                }
            }
            host.close().unwrap();
            host.close().unwrap();
            assert!(
                hits.load(Ordering::SeqCst) >= 1,
                "stage {step} was never hit"
            );
            assert_eq!(
                workers.load(Ordering::SeqCst),
                0,
                "stage {step} leaked threads"
            );
            assert!(
                console_closed.load(Ordering::SeqCst),
                "stage {step} leaked HPCON"
            );
            assert!(host.write(b"x").is_err());
            assert!(host.resize(size()).is_err());
            assert!(
                host.input.is_none()
                    && host.reader.is_none()
                    && host.writer.is_none()
                    && host.resizer.is_none()
                    && host.closer.is_none()
            );
            assert!(host.process.is_none() && host.job.is_none());
            assert_eq!(
                unsafe { WaitForSingleObject(handle(&process), 0) },
                WAIT_OBJECT_0
            )
        }
    }
    #[test]
    fn backpressured_input_cancels() {
        let _serial = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let mut h = ConPty::spawn(&AgentUser::current().unwrap(), Shell::Cmd, size()).unwrap();
        let huge = vec![b'a'; DATA_LIMIT];
        assert!((0..40).any(|_| {
            h.write(&huge)
                .is_err_and(|e| e.kind() == io::ErrorKind::WouldBlock)
        }));
        let start = Instant::now();
        h.close().unwrap();
        assert!(start.elapsed() < Duration::from_secs(6))
    }
    #[tokio::test]
    async fn byte_bounded_input_queue_backpressure_and_close() {
        let q = Arc::new(InputQueue::new(128));
        assert_eq!(q.queued_bytes(), 0);
        q.try_push(&[b'a'; 80]).unwrap();
        assert_eq!(q.queued_bytes(), 80);
        assert_eq!(
            q.try_push(&[b'b'; 64]).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(
            q.push_timeout(&[b'b'; 64], Duration::from_millis(30))
                .unwrap_err()
                .kind(),
            io::ErrorKind::TimedOut
        );
        assert_eq!(
            q.push_async_timeout(&[b'b'; 64], Duration::from_millis(30))
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::TimedOut
        );

        let q_pop = q.clone();
        let consumer = thread::spawn(move || {
            thread::sleep(Duration::from_millis(25));
            q_pop.pop()
        });
        q.push_async_timeout(&[b'b'; 64], Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(consumer.join().unwrap().unwrap().len(), 80);
        assert_eq!(q.queued_bytes(), 64);

        q.close();
        assert_eq!(q.queued_bytes(), 0);
        assert_eq!(
            q.try_push(b"x").unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
        assert_eq!(
            q.push_async_timeout(b"x", Duration::from_secs(1))
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::BrokenPipe
        );
    }
}
