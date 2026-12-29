#![cfg(windows)]
use moondrop_terminal::{
    conpty::{AgentUser, ConPty, Event},
    protocol::GridSize,
    ticket::Shell,
    vt::VtTerminal,
};
use std::{
    io::{Write, stdout},
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    thread,
    time::{Duration, Instant},
};
use windows::Win32::{
    Foundation::{HANDLE, WAIT_OBJECT_0},
    System::{Console::*, Threading::*},
};

fn spawn(shell: Shell) -> (ConPty, OwnedHandle, VtTerminal) {
    let size = GridSize::new(80, 24).unwrap();
    let host = ConPty::spawn(&AgentUser::current().unwrap(), shell, size).unwrap();
    let process = watch(host.pid());
    (host, process, VtTerminal::new(size))
}
fn watch(pid: u32) -> OwnedHandle {
    unsafe { OwnedHandle::from_raw_handle(OpenProcess(PROCESS_SYNCHRONIZE, false, pid).unwrap().0) }
}
fn dead(p: &OwnedHandle) {
    assert_eq!(
        unsafe { WaitForSingleObject(HANDLE(p.as_raw_handle()), 3000) },
        WAIT_OBJECT_0
    )
}
fn until(h: &mut ConPty, v: &mut VtTerminal, expected: &str) {
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(15) {
        if v.search_rows(expected)
            .iter()
            .any(|&y| v.row_text(y).trim() == expected)
        {
            return;
        }
        match h.recv(Duration::from_millis(100)).unwrap() {
            Event::Output(b) => {
                v.feed(&b);
                if v.search_rows(expected)
                    .iter()
                    .any(|&y| v.row_text(y).trim() == expected)
                {
                    return;
                }
            }
            Event::Exit(c) => panic!("early exit {c}"),
            _ => {}
        }
    }
    panic!("missing output line {expected}, cursor {:?}", v.cursor())
}
fn probe(mode: &str) {
    let mut info = CONSOLE_SCREEN_BUFFER_INFO::default();
    unsafe {
        GetConsoleScreenBufferInfo(GetStdHandle(STD_OUTPUT_HANDLE).unwrap(), &mut info).unwrap()
    }
    let r = info.srWindow;
    println!("\nSIZE_{}x{}", r.Right - r.Left + 1, r.Bottom - r.Top + 1);
    if mode == "burst" {
        for _ in 0..4096 {
            stdout().write_all(&[b'x'; 1024]).unwrap()
        }
        println!("\nEND_BURST");
    }
    if mode == "wait" {
        println!("CHILD_{}", std::process::id());
        thread::sleep(Duration::from_secs(60))
    }
    print!("\x1b[?1049halternate\x1b[?1049l\r\n\x1b[32m");
    for b in "中文".as_bytes() {
        stdout().write_all(&[*b]).unwrap();
        stdout().flush().unwrap()
    }
    print!("\x1b[0m\r\nPROMPT_731");
    stdout().flush().unwrap();
}
fn helper(shell: Shell, mode: &str) -> String {
    let exe = std::env::current_exe().unwrap();
    let prefix = match shell {
        Shell::Cmd => format!("set MD_PTY_PROBE={mode}&&\"{}\"", exe.display()),
        Shell::PowerShell => format!("$env:MD_PTY_PROBE='{mode}'; & '{}'", exe.display()),
    };
    format!("{prefix} --exact cmd_roundtrip --nocapture\r")
}
fn roundtrip(shell: Shell) {
    let (mut h, p, mut v) = spawn(shell);
    let (cmd, line) = match shell {
        Shell::Cmd => ("echo MD_START_731\r", "MD_START_731"),
        Shell::PowerShell => ("Write-Output ('MD_' + (721+10))\r", "MD_731"),
    };
    h.write(cmd.as_bytes()).unwrap();
    until(&mut h, &mut v, line);
    let size = GridSize::new(132, 43).unwrap();
    h.resize(GridSize::new(90, 30).unwrap()).unwrap();
    h.resize(size).unwrap();
    v.resize(size);
    thread::sleep(Duration::from_millis(100));
    h.write(helper(shell, "size").as_bytes()).unwrap();
    until(&mut h, &mut v, "SIZE_132x43");
    until(&mut h, &mut v, "中文");
    h.write(b"exit 37\r").unwrap();
    let start = Instant::now();
    loop {
        assert!(start.elapsed() < Duration::from_secs(15));
        match h.recv(Duration::from_millis(200)).unwrap() {
            Event::Exit(n) => {
                assert_eq!(n, 37);
                break;
            }
            Event::Output(b) => v.feed(&b),
            _ => {}
        }
    }
    assert!(h.recv(Duration::ZERO).is_err());
    h.close().unwrap();
    h.close().unwrap();
    dead(&p);
}
#[test]
fn cmd_roundtrip() {
    if let Ok(mode) = std::env::var("MD_PTY_PROBE") {
        return probe(&mode);
    }
    roundtrip(Shell::Cmd)
}
#[test]
fn powershell_roundtrip() {
    roundtrip(Shell::PowerShell)
}
#[test]
fn forced_cancel() {
    for shell in [Shell::Cmd, Shell::PowerShell] {
        let (mut h, p, mut v) = spawn(shell);
        h.write(helper(shell, "wait").as_bytes()).unwrap();
        let start = Instant::now();
        let child = loop {
            assert!(start.elapsed() < Duration::from_secs(15));
            if let Event::Output(b) = h.recv(Duration::from_millis(100)).unwrap() {
                v.feed(&b);
                if let Some(pid) = v
                    .search_rows("CHILD_")
                    .iter()
                    .find_map(|&y| v.row_text(y).trim().strip_prefix("CHILD_")?.parse().ok())
                {
                    break watch(pid);
                }
            }
        };
        h.close().unwrap();
        h.close().unwrap();
        dead(&p);
        dead(&child);
    }
}

fn wait_child(h: &mut ConPty, v: &mut VtTerminal) -> OwnedHandle {
    let start = Instant::now();
    loop {
        assert!(start.elapsed() < Duration::from_secs(12));
        if let Event::Output(b) = h.recv(Duration::from_millis(100)).unwrap() {
            v.feed(&b);
            if let Some(pid) = v
                .search_rows("CHILD_")
                .iter()
                .find_map(|&y| v.row_text(y).trim().strip_prefix("CHILD_")?.parse().ok())
            {
                return watch(pid);
            }
        }
    }
}
#[test]
fn ctrl_c_interrupts_child() {
    for shell in [Shell::Cmd, Shell::PowerShell] {
        let (mut h, p, mut v) = spawn(shell);
        h.write(helper(shell, "wait").as_bytes()).unwrap();
        let child = wait_child(&mut h, &mut v);
        h.write(&[3]).unwrap();
        dead(&child);
        let start = Instant::now();
        loop {
            assert!(
                start.elapsed() < Duration::from_secs(10),
                "no {shell:?} prompt after interrupt"
            );
            match h.recv(Duration::from_millis(100)).unwrap() {
                Event::Output(b) => v.feed(&b),
                Event::Exit(n) => panic!("unexpected exit {n}"),
                Event::Timeout if v.row_text(v.cursor().1).trim_end().ends_with('>') => break,
                Event::Timeout => {}
            }
        }
        h.write(b"exit 37\r").unwrap();
        let start = Instant::now();
        loop {
            assert!(start.elapsed() < Duration::from_secs(10), "{shell:?} exit");
            if let Event::Exit(n) = h.recv(Duration::from_millis(100)).unwrap() {
                assert_eq!(n, 37);
                break;
            }
        }
        dead(&p);
    }
}
#[test]
fn burst_slow_consumer_and_tree_cancel_50_rounds() {
    for _ in 0..50 {
        let (mut h, p, mut v) = spawn(Shell::Cmd);
        h.write(helper(Shell::Cmd, "burst").as_bytes()).unwrap();
        thread::sleep(Duration::from_millis(40));
        let mut bytes = Vec::new();
        let started = Instant::now();
        while !bytes.ends_with(b"END_BURST") {
            assert!(started.elapsed() < Duration::from_secs(15));
            match h.recv(Duration::from_millis(50)).unwrap() {
                Event::Exit(_) => panic!("lost burst"),
                Event::Timeout => continue,
                Event::Output(b) => {
                    let offset = bytes.len().saturating_sub(9);
                    bytes.extend_from_slice(&b);
                    if bytes[offset..].windows(9).any(|w| w == b"END_BURST") {
                        break;
                    }
                }
            }
        }
        assert!(bytes.len() >= 4 * 1024 * 1024);
        h.write(helper(Shell::Cmd, "wait").as_bytes()).unwrap();
        let child = wait_child(&mut h, &mut v);
        h.close().unwrap();
        h.close().unwrap();
        dead(&p);
        dead(&child);
    }
}

#[test]
fn drain_final_output_before_exit_and_blocking_write() {
    let (mut h, p, mut v) = spawn(Shell::Cmd);
    let input = h.input_handle().unwrap();
    input
        .write_all_timeout(
            b"echo FINAL_DRAIN_MARKER_991 && exit 37\r",
            Duration::from_secs(5),
        )
        .unwrap();
    let mut raw = Vec::new();
    let mut exit_code = None;
    let started = Instant::now();
    while started.elapsed() < Duration::from_secs(15) {
        match h.recv(Duration::from_millis(100)).unwrap() {
            Event::Output(b) => {
                v.feed(&b);
                raw.extend_from_slice(&b);
            }
            Event::Exit(code) => {
                exit_code = Some(code);
                break;
            }
            Event::Timeout => {}
        }
    }
    assert_eq!(exit_code, Some(37));
    assert!(h.is_finished());
    assert_eq!(h.exit_code(), Some(37));
    assert!(
        !v.search_rows("FINAL_DRAIN_MARKER_991").is_empty(),
        "final output lost before Exit: {:?}",
        String::from_utf8_lossy(&raw)
    );
    dead(&p);
}
