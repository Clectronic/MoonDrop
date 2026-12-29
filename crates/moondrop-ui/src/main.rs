#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() -> anyhow::Result<()> {
    let mut args = std::env::args();
    let _exe = args.next();
    if let Some(first) = args.next() {
        if first == "--export-previews" {
            #[cfg(windows)]
            {
                let out_dir = args
                    .next()
                    .map(std::path::PathBuf::from)
                    .unwrap_or_else(|| std::path::PathBuf::from("previews"));
                return moondrop_ui::preview::export_all(&out_dir);
            }
            #[cfg(not(windows))]
            anyhow::bail!("--export-previews requires Windows");
        }
        if moondrop_daemon::is_daemon_cli_arg(&first) {
            return moondrop_daemon::run_from_env();
        }
    }

    #[cfg(windows)]
    {
        use moondrop_ui::{app::Desktop, theme, win32_overlay::single_instance};
        let _ = tracing_subscriber::fmt().with_target(false).try_init();
        let Some(_instance) = single_instance()? else {
            return Ok(());
        };
        let options = eframe::NativeOptions {
            viewport: egui::ViewportBuilder::default()
                .with_title("MoonDrop")
                .with_inner_size([1060., 680.])
                .with_min_inner_size([900., 600.])
                .with_decorations(false)
                .with_drag_and_drop(true)
                .with_icon(egui::IconData {
                    rgba: theme::generate_app_icon_rgba(128),
                    width: 128,
                    height: 128,
                }),
            centered: true,
            renderer: eframe::Renderer::Glow,
            ..Default::default()
        };
        eframe::run_native(
            "MoonDrop",
            options,
            Box::new(|cc| Ok(Box::new(Desktop::new(&cc.egui_ctx)?))),
        )
        .map_err(|e| anyhow::anyhow!("{e}"))
    }
    #[cfg(not(windows))]
    {
        eprintln!("MoonDrop 桌面端需要 Windows。");
        Ok(())
    }
}
