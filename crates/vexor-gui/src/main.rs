//! Vexor Desktop App entry point (macOS, Linux, Windows).
#![cfg_attr(windows, windows_subsystem = "windows")]

mod app;
mod autorepeater;
mod desktop;
mod fonts;
mod html_preview;
mod icons;
mod palette;
mod request_actions;
mod syntax;
mod tabs;
mod theme;
mod widgets;

use std::sync::Arc;

use anyhow::Result;
use vexor_core::config::Paths;
use vexor_core::VexorEngine;
use vexor_server::start_api_server;

fn main() -> Result<()> {
    let mut args = std::env::args_os().skip(1);
    let first = args.next();
    let project = match first.as_deref() {
        Some(arg) if arg == "--install-app" => {
            anyhow::ensure!(args.next().is_none(), "--install-app takes no arguments");
            return desktop::install();
        }
        Some(arg) if arg == "--" => args.next(),
        _ => first,
    };

    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .init();

    let project = project
        .as_deref()
        .map(|name| name.to_str().ok_or_else(|| anyhow::anyhow!("project name must be UTF-8")))
        .transpose()?;
    let rt = Arc::new(
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()?,
    );

    let paths = Paths::resolve(None, project);
    let engine = VexorEngine::open(paths)?;

    let (api_handle, startup_err) = rt.block_on(async {
        let proxy_res = engine.start_proxy().await;
        let api_res = start_api_server(engine.clone(), None).await;
        let err = proxy_res
            .err()
            .or_else(|| api_res.as_ref().err().map(|e| anyhow::anyhow!("{e}")));
        (api_res.ok(), err.map(|e| e.to_string()))
    });

    let viewport = egui::ViewportBuilder::default()
        .with_app_id("vexor")
        .with_title(format!("Vexor — [{}]", engine.paths().project))
        .with_icon(icons::window_icon())
        .with_inner_size([1440.0, 900.0])
        .with_min_inner_size([1024.0, 640.0]);

    let native_options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };

    let eng_for_shutdown = engine.clone();
    let rt_for_shutdown = rt.clone();
    let mut api_guard = api_handle;

    let run_res = eframe::run_native(
        "Vexor",
        native_options,
        Box::new(move |cc| {
            let loaded_fonts = fonts::install_fonts(&cc.egui_ctx);
            let mut app = app::VexorApp::new(engine, rt, startup_err, cc.egui_ctx.clone());
            app.loaded_fonts = loaded_fonts;
            theme::apply_theme(&cc.egui_ctx, &app.theme_settings);
            egui_extras::install_image_loaders(&cc.egui_ctx);
            Ok(Box::new(app))
        }),
    );

    if let Some(mut api) = api_guard.take() {
        api.shutdown();
    }
    rt_for_shutdown.block_on(async {
        eng_for_shutdown.shutdown().await;
    });

    run_res.map_err(|e| anyhow::anyhow!("eframe error: {e}"))
}
