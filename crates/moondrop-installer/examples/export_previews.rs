use std::{path::PathBuf, process::ExitCode};

fn main() -> ExitCode {
    let out_dir = std::env::args_os()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("previews"));
    moondrop_installer::export_previews_to(&out_dir)
}
