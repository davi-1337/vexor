//! Browsers tab: launch headless Chrome profiles with customizable `data_dir`
//! and guaranteed proxy routing, view live screencasts, switch between Human
//! and AI control, and interact directly via mouse/keyboard or JS/DOM snapshot.

use std::path::PathBuf;

use egui::{Color32, Context, Key, PointerButton, Pos2, Rect, RichText, ScrollArea, Sense, Stroke, TextEdit};
use vexor_core::browser::{BrowserInfo, ControlMode, LaunchBrowserOptions, MouseKind};
use vexor_core::VexorEngine;

use crate::app::VexorApp;
use crate::theme::{method_color, pill, status_color, ACCENT, ACCENT_CYAN, BG_DARK, GREEN, PURPLE, RED, TEXT_MUTED};

pub struct BrowsersTabState {
    pub browsers: Vec<BrowserInfo>,
    pub selected: Option<String>,
    // Launch form
    pub new_name: String,
    pub new_data_dir: String,
    pub new_url: String,
    pub new_control: ControlMode,
    pub launching: bool,
    // Active browser controls
    pub address_bar: String,
    pub change_data_dir_buf: String,
    pub js_expr: String,
    pub console_output: String,
    pub show_drawer: bool,
}

impl BrowsersTabState {
    pub fn new(engine: &VexorEngine) -> Self {
        let browsers = engine.browsers.list();
        let selected = browsers.first().map(|b| b.id.clone());
        Self {
            browsers,
            selected,
            new_name: String::new(),
            new_data_dir: String::new(),
            new_url: "https://example.com".into(),
            new_control: ControlMode::Human,
            launching: false,
            address_bar: String::new(),
            change_data_dir_buf: String::new(),
            js_expr: "document.title".into(),
            console_output: String::new(),
            show_drawer: true,
        }
    }

    pub fn update_list(&mut self, browsers: Vec<BrowserInfo>) {
        self.launching = false;
        if let Some(sel) = &self.selected {
            if !browsers.iter().any(|b| &b.id == sel) {
                self.selected = browsers.first().map(|b| b.id.clone());
            }
        } else {
            self.selected = browsers.first().map(|b| b.id.clone());
        }
        if let Some(sel) = &self.selected {
            if let Some(b) = browsers.iter().find(|x| &x.id == sel) {
                if let Some(tab) = b.tabs.iter().find(|t| t.active) {
                    if !tab.url.is_empty() && self.address_bar.is_empty() {
                        self.address_bar = tab.url.clone();
                    }
                }
                if self.change_data_dir_buf.is_empty() {
                    self.change_data_dir_buf = b.data_dir.clone();
                }
            }
        }
        self.browsers = browsers;
    }
}

pub fn show(app: &mut VexorApp, ctx: &Context) {
    // Left Sidebar: Managed Browsers + Launch Form + Data Dir Switcher
    egui::SidePanel::left("browsers_sidebar")
        .resizable(true)
        .default_width(300.0)
        .min_width(240.0)
        .show(ctx, |ui| {
            ui.heading("Managed Browsers");
            ui.label(
                RichText::new("Headless Chrome instances with dedicated mitmproxy ports.")
                    .small()
                    .color(TEXT_MUTED),
            );
            ui.separator();

            // Active browsers list
            for b in &app.browsers_state.browsers.clone() {
                let is_sel = app.browsers_state.selected.as_deref() == Some(b.id.as_str());
                egui::Frame::group(ui.style())
                    .stroke(Stroke::new(if is_sel { 1.5_f32 } else { 1.0_f32 }, if is_sel { ACCENT } else { crate::theme::BORDER }))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            if ui
                                .selectable_label(is_sel, RichText::new(format!("[{}] {}", b.id, b.name)).strong())
                                .clicked()
                            {
                                app.browsers_state.selected = Some(b.id.clone());
                                app.browsers_state.change_data_dir_buf = b.data_dir.clone();
                                if let Some(t) = b.tabs.iter().find(|t| t.active) {
                                    app.browsers_state.address_bar = t.url.clone();
                                }
                            }
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                match b.control {
                                    ControlMode::Human => pill(ui, "HUMAN", GREEN),
                                    ControlMode::Ai => pill(ui, "AI", PURPLE),
                                }
                            });
                        });
                        ui.label(RichText::new(format!("Proxy: 127.0.0.1:{}", b.proxy_port)).small().monospace().color(ACCENT_CYAN));
                        ui.label(RichText::new(format!("Data: {}", b.data_dir)).small().color(TEXT_MUTED));
                        ui.horizontal(|ui| {
                            if ui.small_button("View Traffic").clicked() {
                                app.filter_history_by_browser(&b.id);
                            }
                            if ui.small_button(RichText::new("Stop").color(RED)).clicked() {
                                let eng = app.engine.clone();
                                let bid = b.id.clone();
                                app.rt.spawn(async move {
                                    let _ = eng.stop_browser(&bid).await;
                                });
                            }
                        });
                    });
                ui.add_space(4.0);
            }

            ui.separator();
            ui.strong("+ Launch New Browser");
            ui.label(RichText::new("Name (optional):").small());
            ui.text_edit_singleline(&mut app.browsers_state.new_name);

            ui.label(RichText::new("Custom Data Dir (blank = project profile):").small());
            ui.add(
                TextEdit::singleline(&mut app.browsers_state.new_data_dir)
                    .hint_text("/path/to/chrome-profile")
                    .font(egui::TextStyle::Monospace),
            );

            ui.label(RichText::new("Initial URL:").small());
            ui.add(TextEdit::singleline(&mut app.browsers_state.new_url).font(egui::TextStyle::Monospace));

            ui.horizontal(|ui| {
                ui.label(RichText::new("Control:").small());
                ui.selectable_value(&mut app.browsers_state.new_control, ControlMode::Human, "Human");
                ui.selectable_value(&mut app.browsers_state.new_control, ControlMode::Ai, "AI");
            });

            let launch_btn = ui.add_enabled(
                !app.browsers_state.launching,
                egui::Button::new(RichText::new("▶ Launch Headless Browser").color(Color32::BLACK).strong()).fill(ACCENT),
            );
            if launch_btn.clicked() {
                app.browsers_state.launching = true;
                let opts = LaunchBrowserOptions {
                    name: if app.browsers_state.new_name.trim().is_empty() {
                        None
                    } else {
                        Some(app.browsers_state.new_name.trim().to_string())
                    },
                    data_dir: if app.browsers_state.new_data_dir.trim().is_empty() {
                        None
                    } else {
                        Some(PathBuf::from(app.browsers_state.new_data_dir.trim()))
                    },
                    url: Some(app.browsers_state.new_url.trim().to_string()),
                    width: None,
                    height: None,
                    control: Some(app.browsers_state.new_control),
                    headless: Some(true),
                };
                let eng = app.engine.clone();
                app.rt.spawn(async move {
                    if let Err(e) = eng.launch_browser(opts).await {
                        eng.log("error", "browser", format!("launch failed: {e}"));
                    }
                });
            }

            // Live Data Dir Changer for Selected Browser
            if let Some(sel_id) = app.browsers_state.selected.clone() {
                ui.separator();
                ui.strong(format!("Change Data Dir ({sel_id})"));
                ui.label(
                    RichText::new("Swap Chrome profile folder on the fly while keeping proxy routing:")
                        .small()
                        .color(TEXT_MUTED),
                );
                ui.add(TextEdit::singleline(&mut app.browsers_state.change_data_dir_buf).font(egui::TextStyle::Monospace));
                ui.horizontal(|ui| {
                    if ui.small_button("Reset to Default").clicked() {
                        app.browsers_state.change_data_dir_buf = app
                            .engine
                            .paths
                            .browsers_dir()
                            .join(&sel_id)
                            .display()
                            .to_string();
                    }
                    if ui.small_button("Apply & Relaunch").clicked() {
                        let new_path = PathBuf::from(app.browsers_state.change_data_dir_buf.trim());
                        let eng = app.engine.clone();
                        app.rt.spawn(async move {
                            let _ = eng.change_browser_data_dir(&sel_id, new_path).await;
                        });
                    }
                });
            }
        });

    // Main Viewport + Live Traffic/Console Drawer
    let Some(sel_id) = app.browsers_state.selected.clone() else {
        egui::CentralPanel::default().show(ctx, |ui| {
            ui.vertical_centered(|ui| {
                ui.add_space(120.0);
                ui.heading("No Managed Browser Running");
                ui.label(
                    RichText::new(
                        "Click '▶ Launch Headless Browser' in the left sidebar (or let the AI open one via MCP/CLI).\nAll traffic is automatically captured and attributed in HTTP History.",
                    )
                    .color(TEXT_MUTED),
                );
            });
        });
        return;
    };

    let Some(browser) = app.browsers_state.browsers.iter().find(|b| b.id == sel_id).cloned() else {
        return;
    };

    if app.browsers_state.show_drawer {
        egui::TopBottomPanel::bottom("browser_bottom_drawer")
            .resizable(true)
            .default_height(190.0)
            .min_height(110.0)
            .show(ctx, |ui| {
                show_browser_drawer(app, ui, &browser);
            });
    }

    egui::CentralPanel::default().show(ctx, |ui| {
        // Control & Navigation Toolbar
        ui.horizontal(|ui| {
            // Human <-> AI Control Switch
            match browser.control {
                ControlMode::Human => {
                    let btn = egui::Button::new(RichText::new("🧑 Human Control (Click for AI)").color(Color32::BLACK).strong())
                        .fill(GREEN);
                    if ui.add(btn).clicked() {
                        let _ = app.engine.set_browser_control(&browser.id, ControlMode::Ai);
                    }
                }
                ControlMode::Ai => {
                    let btn = egui::Button::new(RichText::new("🤖 AI in Control — Take Control").color(Color32::WHITE).strong())
                        .fill(PURPLE);
                    if ui.add(btn).clicked() {
                        let _ = app.engine.set_browser_control(&browser.id, ControlMode::Human);
                    }
                }
            }

            if ui.button("◀").clicked() {
                let eng = app.engine.clone();
                let bid = browser.id.clone();
                app.rt.spawn(async move {
                    let _ = eng.browsers.history_go(&bid, -1).await;
                });
            }
            if ui.button("▶").clicked() {
                let eng = app.engine.clone();
                let bid = browser.id.clone();
                app.rt.spawn(async move {
                    let _ = eng.browsers.history_go(&bid, 1).await;
                });
            }
            if ui.button("⟳").clicked() {
                let eng = app.engine.clone();
                let bid = browser.id.clone();
                app.rt.spawn(async move {
                    let _ = eng.browsers.reload(&bid).await;
                });
            }

            let url_edit = ui.add(
                TextEdit::singleline(&mut app.browsers_state.address_bar)
                    .hint_text("https://target.example.com")
                    .desired_width(ui.available_width() - 210.0)
                    .font(egui::TextStyle::Monospace),
            );
            let nav_now = (url_edit.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter))) || ui.button("Go").clicked();
            if nav_now {
                let mut url = app.browsers_state.address_bar.trim().to_string();
                if !url.contains("://") && !url.starts_with("about:") {
                    url = format!("https://{url}");
                    app.browsers_state.address_bar = url.clone();
                }
                let eng = app.engine.clone();
                let bid = browser.id.clone();
                app.rt.spawn(async move {
                    let _ = eng.browsers.navigate(&bid, &url).await;
                });
            }

            ui.checkbox(&mut app.browsers_state.show_drawer, "Drawer");
        });

        // Browser Tabs Strip
        ui.horizontal_wrapped(|ui| {
            for t in &browser.tabs {
                let title = if t.title.is_empty() {
                    if t.url.is_empty() { "New Tab" } else { &t.url }
                } else {
                    &t.title
                };
                let short: String = title.chars().take(28).collect();
                if ui.selectable_label(t.active, short).clicked() {
                    app.browsers_state.address_bar = t.url.clone();
                    let eng = app.engine.clone();
                    let bid = browser.id.clone();
                    let tid = t.id.clone();
                    app.rt.spawn(async move {
                        let _ = eng.browsers.activate_tab(&bid, &tid).await;
                    });
                }
                if browser.tabs.len() > 1 && ui.small_button("×").clicked() {
                    let eng = app.engine.clone();
                    let bid = browser.id.clone();
                    let tid = t.id.clone();
                    app.rt.spawn(async move {
                        let _ = eng.browsers.close_tab(&bid, &tid).await;
                    });
                }
            }
            if ui.small_button("+ Tab").clicked() {
                let eng = app.engine.clone();
                let bid = browser.id.clone();
                app.rt.spawn(async move {
                    let _ = eng.browsers.new_tab(&bid, Some("about:blank")).await;
                });
            }
        });
        ui.separator();

        // AI Control Banner when AI owns the browser
        if browser.control == ControlMode::Ai {
            egui::Frame::none()
                .fill(Color32::from_rgba_unmultiplied(168, 85, 247, 38))
                .inner_margin(egui::Margin::symmetric(10.0, 4.0))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new("🤖 AI Control Mode Active — Watching live headless viewport. Click 'Take Control' above to send mouse & keyboard input.")
                                .color(Color32::WHITE)
                                .small(),
                        );
                    });
                });
        }

        // Interactive Screencast Canvas
        let avail = ui.available_size();
        if let Some(tex) = app.browser_textures.get(&browser.id) {
            let dw = tex.device_width.max(1.0);
            let dh = tex.device_height.max(1.0);
            let scale = (avail.x / dw).min(avail.y / dh).max(0.05);
            let draw_size = egui::vec2(dw * scale, dh * scale);

            ui.centered_and_justified(|ui| {
                let (rect, resp) = ui.allocate_exact_size(draw_size, Sense::click_and_drag());
                ui.painter().rect_filled(rect, 2.0, BG_DARK);
                ui.painter().image(
                    tex.handle.id(),
                    rect,
                    Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0)),
                    Color32::WHITE,
                );
                ui.painter().rect_stroke(
                    rect,
                    2.0,
                    Stroke::new(1.5_f32, if resp.has_focus() { ACCENT } else { crate::theme::BORDER }),
                );

                if browser.control == ControlMode::Human {
                    handle_human_canvas_input(&app.engine, &browser.id, ui, rect, &resp, dw, dh);
                }
            });
        } else {
            ui.centered_and_justified(|ui| {
                ui.label(RichText::new("Waiting for initial CDP screencast frame...").color(TEXT_MUTED));
            });
        }
    });
}

fn handle_human_canvas_input(
    engine: &VexorEngine,
    browser_id: &str,
    ui: &mut egui::Ui,
    rect: Rect,
    resp: &egui::Response,
    dw: f32,
    dh: f32,
) {
    let to_device = |p: Pos2| -> (f32, f32) {
        let nx = ((p.x - rect.min.x) / rect.width()).clamp(0.0, 1.0);
        let ny = ((p.y - rect.min.y) / rect.height()).clamp(0.0, 1.0);
        (nx * dw, ny * dh)
    };

    if resp.clicked() || resp.drag_started() {
        resp.request_focus();
    }

    if let Some(pos) = resp.hover_pos() {
        let (x, y) = to_device(pos);
        if ui.input(|i| i.pointer.delta().length_sq() > 0.0) {
            let _ = engine.browser_mouse(browser_id, MouseKind::Move, x, y, "none", 0, 0.0, 0.0);
        }
        for (btn, name) in [(PointerButton::Primary, "left"), (PointerButton::Secondary, "right")] {
            if ui.input(|i| i.pointer.button_pressed(btn)) {
                resp.request_focus();
                let _ = engine.browser_mouse(browser_id, MouseKind::Down, x, y, name, 1, 0.0, 0.0);
            }
            if ui.input(|i| i.pointer.button_released(btn)) {
                let _ = engine.browser_mouse(browser_id, MouseKind::Up, x, y, name, 1, 0.0, 0.0);
            }
        }
        let scroll = ui.input(|i| i.raw_scroll_delta);
        if scroll.length_sq() > 0.0 {
            let _ = engine.browser_mouse(browser_id, MouseKind::Wheel, x, y, "none", 0, -scroll.x, -scroll.y);
        }
    }

    if resp.has_focus() {
        let events = ui.input(|i| i.events.clone());
        for ev in events {
            match ev {
                egui::Event::Text(text) => {
                    let _ = engine.browser_key(browser_id, "char", "", "", Some(&text), 0);
                }
                egui::Event::Key { key, pressed, modifiers, .. } => {
                    if let Some(cdp_key) = map_egui_key(key) {
                        let kind = if pressed { "keyDown" } else { "keyUp" };
                        let mut mods = 0;
                        if modifiers.alt {
                            mods |= 1;
                        }
                        if modifiers.ctrl {
                            mods |= 2;
                        }
                        if modifiers.mac_cmd {
                            mods |= 4;
                        }
                        if modifiers.shift {
                            mods |= 8;
                        }
                        let _ = engine.browser_key(browser_id, kind, cdp_key, cdp_key, None, mods);
                    }
                }
                _ => {}
            }
        }
    }
}

fn map_egui_key(k: Key) -> Option<&'static str> {
    Some(match k {
        Key::Enter => "Enter",
        Key::Backspace => "Backspace",
        Key::Tab => "Tab",
        Key::Escape => "Escape",
        Key::Delete => "Delete",
        Key::ArrowUp => "ArrowUp",
        Key::ArrowDown => "ArrowDown",
        Key::ArrowLeft => "ArrowLeft",
        Key::ArrowRight => "ArrowRight",
        Key::Home => "Home",
        Key::End => "End",
        Key::PageUp => "PageUp",
        Key::PageDown => "PageDown",
        _ => return None,
    })
}

fn show_browser_drawer(app: &mut VexorApp, ui: &mut egui::Ui, browser: &BrowserInfo) {
    ui.columns(2, |cols| {
        // Left: Live traffic attributed to this specific browser
        cols[0].horizontal(|ui| {
            ui.strong(format!("Live Proxy Flows from [{}]", browser.id));
            if ui.small_button("Open Full Filter in History").clicked() {
                app.filter_history_by_browser(&browser.id);
            }
        });
        cols[0].separator();
        let flows = app
            .engine
            .query_flows(&format!("browser:{}", browser.id), 30, 0, false)
            .map(|(v, _)| v)
            .unwrap_or_default();
        let mut jump = None;
        ScrollArea::vertical().id_salt("b_drawer_flows").show(&mut cols[0], |ui| {
            for f in flows {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(format!("#{}", f.id)).small().monospace().color(TEXT_MUTED));
                    ui.label(RichText::new(&f.method).small().monospace().color(method_color(&f.method)).strong());
                    let st = f.status.map(|s| s.to_string()).unwrap_or_else(|| "…".into());
                    ui.label(RichText::new(st).small().monospace().color(status_color(f.status)));
                    if ui.small_button(RichText::new(format!("{}{}", f.host, f.path)).monospace()).clicked() {
                        jump = Some(f.id);
                    }
                });
            }
        });
        if let Some(fid) = jump {
            app.jump_to_flow(fid);
        }

        // Right: Quick JS Eval & DOM Snapshot
        cols[1].horizontal(|ui| {
            ui.strong("DevTools Eval / AI Snapshot");
            ui.add(TextEdit::singleline(&mut app.browsers_state.js_expr).desired_width(190.0).font(egui::TextStyle::Monospace));
            if ui.small_button("Run JS").clicked() {
                let eng = app.engine.clone();
                let bid = browser.id.clone();
                let expr = app.browsers_state.js_expr.clone();
                let res = app.rt.block_on(async move { eng.browsers.eval(&bid, &expr, true).await });
                app.browsers_state.console_output = match res {
                    Ok(v) => serde_json::to_string_pretty(&v).unwrap_or_default(),
                    Err(e) => format!("Error: {e}"),
                };
            }
            if ui.small_button("DOM Snapshot").clicked() {
                let eng = app.engine.clone();
                let bid = browser.id.clone();
                let res = app.rt.block_on(async move { eng.browsers.snapshot(&bid).await });
                app.browsers_state.console_output = match res {
                    Ok(v) => serde_json::to_string_pretty(&v).unwrap_or_default(),
                    Err(e) => format!("Error: {e}"),
                };
            }
        });
        cols[1].separator();
        ScrollArea::vertical().id_salt("b_drawer_console").show(&mut cols[1], |ui| {
            ui.add(
                TextEdit::multiline(&mut app.browsers_state.console_output)
                    .font(egui::TextStyle::Monospace)
                    .desired_width(f32::INFINITY)
                    .desired_rows(6),
            );
        });
    });
}
