pub mod config;
pub mod engine;
#[cfg(windows)]
mod gui;
pub mod payload;

use clap::Parser;
#[cfg(any(windows, test))]
use std::ffi::OsString;
use std::{path::PathBuf, process::ExitCode};

#[derive(Debug, Clone, Parser)]
#[command(version, about = "MoonDrop 3.0 安装向导")]
pub struct Options {
    /// 无人值守安装
    #[arg(long)]
    pub silent: bool,
    /// 内部提权重启标记，防止 UAC 提权循环
    #[arg(long, hide = true)]
    pub elevated_relaunch: bool,
    #[arg(long, default_value = r"C:\Program Files\MoonDrop")]
    pub install_dir: PathBuf,
    #[arg(long, default_value = r"C:\ProgramData\MoonDrop")]
    pub data_dir: PathBuf,
    /// 默认沿用已有接收目录，首次安装使用当前用户桌面
    #[arg(long)]
    pub target_dir: Option<PathBuf>,
    /// 共享盘存储目录（默认 C:\Users\Public\MoonDropShared）
    #[arg(long)]
    pub shared_drive_dir: Option<PathBuf>,
    /// 共享盘容量上限（GB，1..=4096）
    #[arg(long)]
    pub shared_drive_quota_gb: Option<u64>,
    /// 测试用独立 ZIP 负载
    #[arg(long)]
    pub bundle: Option<PathBuf>,
    /// 导出安装向导预览图到指定目录后退出（无需管理员权限）
    #[arg(long)]
    pub export_previews: Option<PathBuf>,
    /// 安装完成后不自动启动 MoonDrop
    #[arg(long)]
    pub no_launch: bool,
    /// 仅部署客户端组件，跳过本机受控捕获引擎（默认关闭）
    #[arg(long)]
    pub skip_capture: bool,
}

pub fn export_previews_to(out_dir: &std::path::Path) -> ExitCode {
    #[cfg(windows)]
    {
        let opts = Options::parse_from(["setup"]);
        gui::export_previews(opts, out_dir)
    }
    #[cfg(not(windows))]
    {
        let _ = out_dir;
        ExitCode::FAILURE
    }
}

#[cfg(any(windows, test))]
fn format_win32_cmdline_args(args: &[OsString]) -> String {
    let mut out = String::new();
    for (idx, raw) in args.iter().enumerate() {
        if idx > 0 {
            out.push(' ');
        }
        let arg = raw.to_string_lossy();
        let needs_quotes = arg.is_empty()
            || arg
                .chars()
                .any(|c| matches!(c, ' ' | '\t' | '"' | '\n' | '\r'));
        if !needs_quotes {
            out.push_str(&arg);
            continue;
        }
        out.push('"');
        let mut backslashes = 0usize;
        for ch in arg.chars() {
            match ch {
                '\\' => backslashes += 1,
                '"' => {
                    for _ in 0..(backslashes * 2 + 1) {
                        out.push('\\');
                    }
                    out.push('"');
                    backslashes = 0;
                }
                _ => {
                    for _ in 0..backslashes {
                        out.push('\\');
                    }
                    backslashes = 0;
                    out.push(ch);
                }
            }
        }
        for _ in 0..(backslashes * 2) {
            out.push('\\');
        }
        out.push('"');
    }
    out
}

#[cfg(windows)]
fn is_process_elevated() -> bool {
    use std::mem::size_of;
    use windows::Win32::{
        Foundation::{CloseHandle, HANDLE},
        Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY},
        System::Threading::{GetCurrentProcess, OpenProcessToken},
    };
    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION::default();
        let mut ret_len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            Some(std::ptr::from_mut(&mut elevation).cast()),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        )
        .is_ok();
        let _ = CloseHandle(token);
        ok && elevation.TokenIsElevated != 0
    }
}

#[cfg(windows)]
fn relaunch_as_admin() -> Result<(), String> {
    use windows::{
        core::{w, HSTRING, PCWSTR},
        Win32::UI::{Shell::ShellExecuteW, WindowsAndMessaging::SW_SHOWNORMAL},
    };
    let exe = std::env::current_exe().map_err(|e| format!("无法定位当前安装程序路径：{e}"))?;
    let mut args: Vec<OsString> = std::env::args_os().skip(1).collect();
    if !args.iter().any(|a| a == "--elevated-relaunch") {
        args.push(OsString::from("--elevated-relaunch"));
    }
    let params = format_win32_cmdline_args(&args);
    let exe_w = HSTRING::from(exe.as_os_str());
    let params_w = HSTRING::from(params.as_str());
    // SAFETY: `exe_w` and `params_w` remain valid for the duration of `ShellExecuteW`.
    let code = unsafe {
        let handle = ShellExecuteW(
            None,
            w!("runas"),
            &exe_w,
            &params_w,
            PCWSTR::null(),
            SW_SHOWNORMAL,
        );
        handle.0 as isize
    };
    if code > 32 {
        Ok(())
    } else if code == 5 || code == 1223 {
        Err(
            "需要管理员权限才能安装 MoonDrop 3.0 系统服务与防火墙规则。\n\
             您已取消或拒绝管理员授权，请右键以“管理员身份运行”重试。"
                .into(),
        )
    } else {
        Err(format!(
            "需要管理员权限才能安装 MoonDrop 3.0 系统服务与防火墙规则。\n\
             自动请求管理员提权失败（错误代码 {code}），请右键以“管理员身份运行”重试。"
        ))
    }
}

#[cfg(windows)]
fn report_elevation_error(silent: bool, message: &str) {
    if silent {
        eprintln!("{message}");
    } else {
        rfd::MessageDialog::new()
            .set_title("MoonDrop 3.0 安装向导")
            .set_description(message)
            .set_level(rfd::MessageLevel::Error)
            .show();
    }
}

#[cfg(windows)]
pub fn run() -> ExitCode {
    if std::env::args_os().any(|s| {
        s == "--silent"
            || s == "--help"
            || s == "-h"
            || s == "--version"
            || s == "-V"
            || s == "--export-previews"
            || s.to_string_lossy().starts_with("--export-previews=")
    }) {
        use windows::Win32::System::Console::{AttachConsole, ATTACH_PARENT_PROCESS};
        // The release PE is a GUI application. Reuse the caller's console when present.
        unsafe {
            let _ = AttachConsole(ATTACH_PARENT_PROCESS);
        }
    }
    // Let clap handle --help/-h/--version/-V and argument validation without UAC elevation.
    let opts = Options::parse();
    if let Some(dir) = opts.export_previews.clone() {
        return gui::export_previews(opts, &dir);
    }
    if !is_process_elevated() {
        if opts.elevated_relaunch {
            report_elevation_error(
                opts.silent,
                "需要管理员权限才能安装 MoonDrop 3.0 系统服务与防火墙规则。\n\
                 提权重启后仍未获得管理员权限，请右键以“管理员身份运行”安装程序。",
            );
            return ExitCode::FAILURE;
        }
        match relaunch_as_admin() {
            Ok(()) => return ExitCode::SUCCESS,
            Err(message) => {
                report_elevation_error(opts.silent, &message);
                return ExitCode::FAILURE;
            }
        }
    }
    if opts.silent {
        engine::silent(opts)
    } else {
        match gui::run(opts) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                rfd::MessageDialog::new()
                    .set_title("MoonDrop 3.0 安装向导")
                    .set_description(err.to_string())
                    .set_level(rfd::MessageLevel::Error)
                    .show();
                ExitCode::FAILURE
            }
        }
    }
}

#[cfg(not(windows))]
pub fn run() -> ExitCode {
    eprintln!("MoonDrop 3.0 安装程序仅支持 Windows x64。");
    ExitCode::FAILURE
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    fn os_args(items: &[&str]) -> Vec<OsString> {
        items.iter().map(OsString::from).collect()
    }

    #[test]
    fn format_win32_cmdline_args_handles_empty_spaces_unicode_quotes_and_backslashes() {
        assert_eq!(format_win32_cmdline_args(&[]), "");
        assert_eq!(
            format_win32_cmdline_args(&os_args(&["--silent", "--no-launch"])),
            "--silent --no-launch"
        );
        assert_eq!(
            format_win32_cmdline_args(&os_args(&[
                "--install-dir",
                r"C:\Program Files\MoonDrop",
                "--elevated-relaunch",
            ])),
            r#"--install-dir "C:\Program Files\MoonDrop" --elevated-relaunch"#
        );
        assert_eq!(
            format_win32_cmdline_args(&os_args(&[
                "--target-dir",
                r"D:\远程 服务\文件 & 收件箱",
                "--data-dir",
                r"D:\收件箱",
            ])),
            r#"--target-dir "D:\远程 服务\文件 & 收件箱" --data-dir D:\收件箱"#
        );
        assert_eq!(
            format_win32_cmdline_args(&os_args(&[r#"say "hello""#, r#"a\"b"#, r#"a\\"b"#])),
            r#""say \"hello\"" "a\\\"b" "a\\\\\"b""#
        );
        assert_eq!(
            format_win32_cmdline_args(&os_args(&[r"C:\Program Files\", r"C:\My Dir\\"])),
            r#""C:\Program Files\\" "C:\My Dir\\\\""#
        );
        assert_eq!(
            format_win32_cmdline_args(&os_args(&["", "tab\there"])),
            "\"\" \"tab\there\""
        );
    }

    #[test]
    fn cli_help_is_clean_v3_with_zero_brand_leaks_and_hidden_relaunch() {
        let help = Options::command().render_help().to_string();
        assert!(!help.contains("elevated-relaunch"));
        assert!(help.contains("--skip-capture"));
        assert!(help.contains("--export-previews"));
        assert!(!payload::contains_forbidden_brand_token(&help));

        let parsed = Options::try_parse_from(["setup", "--elevated-relaunch", "--silent"]).unwrap();
        assert!(parsed.elevated_relaunch);
        assert!(parsed.silent);
        assert!(!parsed.skip_capture);
        assert!(parsed.export_previews.is_none());

        let client_only = Options::try_parse_from(["setup", "--skip-capture"]).unwrap();
        assert!(client_only.skip_capture);

        let preview =
            Options::try_parse_from(["setup", "--export-previews", r"C:\tmp\previews"]).unwrap();
        assert_eq!(
            preview.export_previews,
            Some(PathBuf::from(r"C:\tmp\previews"))
        );

        for flag in ["--help", "-h", "--version", "-V"] {
            let err = Options::try_parse_from(["setup", flag])
                .expect_err("info flag should exit via clap");
            assert!(
                matches!(
                    err.kind(),
                    clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
                ),
                "unexpected error kind for {flag}: {:?}",
                err.kind()
            );
        }
    }
}
