//! Browsers tab: launch Chromium-family browsers with project or custom
//! profiles, guaranteed proxy routing, live screencasts, shared human/AI
//! input, traffic inspection, and JS/DOM tooling.

use std::path::PathBuf;

use egui::{Color32, Context, Key, PointerButton, Pos2, Rect, RichText, ScrollArea, Sense, Stroke, TextEdit};
use vexor_core::browser::{BrowserInfo, DetectedBrowser, LaunchBrowserOptions, MouseKind};
use vexor_core::VexorEngine;

use crate::app::VexorApp;
use crate::theme::{method_color, pill, status_color, ACCENT_CYAN, BG_DARK, GREEN, RED, TEXT_MUTED};

pub struct BrowsersTabState {
    pub browsers: Vec<BrowserInfo>,
    pub selected: Option<String>,
    // Launch form
    pub new_name: String,
    pub new_data_dir: String,
    pub new_url: String,
    pub new_executable: Option<String>,
    pub new_profile: Option<String>,
    pub new_headless: bool,
    pub launching: bool,
    pub detected_browsers: Vec<DetectedBrowser>,
    pub browser_profiles: Vec<String>,
    // Active browser controls
    pub address_bar: String,
    pub change_data_dir_buf: String,
    pub change_profile: Option<String>,
    pub js_expr: String,
    pub console_output: String,
    pub show_drawer: bool,
    profile_root: PathBuf,
    refresh_profiles: bool,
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
            new_executable: None,
            new_profile: None,
            new_headless: true,
            launching: false,
            detected_browsers: engine.detected_browsers(),
            browser_profiles: engine.browser_profiles(),
            address_bar: String::new(),
            change_data_dir_buf: String::new(),
            change_profile: None,
            js_expr: "document.title".into(),
            console_output: String::new(),
            show_drawer: true,
            profile_root: engine.paths().browsers_dir(),
            refresh_profiles: false,
        }
    }

    pub fn update_list(&mut self, browsers: Vec<BrowserInfo>) {
        let previous_selection = self.selected.clone();
        self.launching = false;
        self.refresh_profiles = true;
        if let Some(sel) = &self.selected {
            if !browsers.iter().any(|b| &b.id == sel) {
                self.selected = browsers.first().map(|b| b.id.clone());
            }
        } else {
            self.selected = browsers.first().map(|b| b.id.clone());
        }
        let selection_changed = previous_selection != self.selected;
        if let Some(sel) = &self.selected {
            if let Some(b) = browsers.iter().find(|x| &x.id == sel) {
                if let Some(tab) = b.tabs.iter().find(|t| t.active) {
                    if !tab.url.is_empty() && (selection_changed || self.address_bar.is_empty()) {
                        self.address_bar = tab.url.clone();
                    }
                }
                if selection_changed || self.change_data_dir_buf.is_empty() {
                    self.change_data_dir_buf = b.data_dir.clone();
                    self.change_profile = self.profile_for_data_dir(&b.data_dir);
                }
            }
        }
        self.browsers = browsers;
    }

    fn profile_for_data_dir(&self, data_dir: &str) -> Option<String> {
        let relative = PathBuf::from(data_dir).strip_prefix(&self.profile_root).ok()?.to_path_buf();
        (relative.components().count() == 1).then(|| relative.to_string_lossy().into_owned())
    }
}

pub fn show(app: &mut VexorApp, ctx: &Context) {
    let profile_root = app.engine.paths().browsers_dir();
    if app.browsers_state.profile_root != profile_root {
        app.browsers_state.profile_root = profile_root;
        app.browsers_state.refresh_profiles = true;
        app.browsers_state.new_profile = None;
        app.browsers_state.change_profile = None;
    }
    if app.browsers_state.refresh_profiles {
        app.browsers_state.browser_profiles = app.engine.browser_profiles();
        app.browsers_state.refresh_profiles = false;
    }

    // Left Sidebar: Managed Browsers + Launch Form + Data Dir Switcher
    egui::SidePanel::left("browsers_sidebar")
        .resizable(true)
        .default_width(300.0)
        .min_width(240.0)
        .show(ctx, |ui| {
            ScrollArea::vertical()
                .id_salt("browsers_sidebar_scroll")
                .auto_shrink([false, false])
                .show(ui, |ui| {
            ui.heading("Managed Browsers");
            ui.label(
                RichText::new("Shared live sessions: viewport input and AI/MCP automation stay available together.")
                    .small()
                    .color(TEXT_MUTED),
            );
            ui.separator();

            // Active browsers list
            for b in &app.browsers_state.browsers.clone() {
                let is_sel = app.browsers_state.selected.as_deref() == Some(b.id.as_str());
                egui::Frame::group(ui.style())
                    .stroke(Stroke::new(if is_sel { 1.5_f32 } else { 1.0_f32 }, if is_sel { crate::theme::accent(ui) } else { ui.visuals().widgets.noninteractive.bg_stroke.color }))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            if ui
                                .selectable_label(is_sel, RichText::new(format!("[{}] {}", b.id, b.name)).strong())
                                .clicked()
                            {
                                let selected_profile = app.browsers_state.profile_for_data_dir(&b.data_dir);
                                app.browsers_state.selected = Some(b.id.clone());
                                app.browsers_state.change_data_dir_buf = b.data_dir.clone();
                                app.browsers_state.change_profile = selected_profile;
                                if let Some(t) = b.tabs.iter().find(|t| t.active) {
                                    app.browsers_state.address_bar = t.url.clone();
                                }
                            }
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                pill(ui, "HUMAN + AI", GREEN);
                            });
                        });
                        ui.label(RichText::new(format!("Proxy: 127.0.0.1:{}", b.proxy_port)).small().monospace().color(ACCENT_CYAN));
                        ui.label(RichText::new(format!("Profile: {}", b.data_dir)).small().color(TEXT_MUTED));
                        ui.label(RichText::new(format!("Executable: {}", b.executable)).small().color(TEXT_MUTED));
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

            ui.horizontal(|ui| {
                ui.label(RichText::new("Compatible browser:").small());
                if ui.small_button("Refresh").clicked() {
                    app.browsers_state.detected_browsers = app.engine.detected_browsers();
                }
            });
            let mut executable = app.browsers_state.new_executable.clone();
            let executable_label = executable
                .as_ref()
                .and_then(|path| {
                    app.browsers_state
                        .detected_browsers
                        .iter()
                        .find(|b| &b.path == path)
                        .map(|b| b.name.clone())
                        .or_else(|| Some(path.clone()))
                })
                .unwrap_or_else(|| "Automatic (recommended)".into());
            egui::ComboBox::from_id_salt("launch_browser_executable")
                .selected_text(executable_label)
                .width(ui.available_width())
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut executable, None, "Automatic (settings or detected)");
                    for detected in &app.browsers_state.detected_browsers {
                        ui.selectable_value(
                            &mut executable,
                            Some(detected.path.clone()),
                            format!("{} — {}", detected.name, detected.path),
                        );
                    }
                });
            app.browsers_state.new_executable = executable;
            if app.browsers_state.detected_browsers.is_empty() {
                ui.label(RichText::new("No compatible browser detected. Automatic launch will use Settings or report an error.").small().color(TEXT_MUTED));
            }

            ui.label(RichText::new("Project profile (optional):").small());
            let mut launch_profile = app.browsers_state.new_profile.clone();
            egui::ComboBox::from_id_salt("launch_browser_profile")
                .selected_text(launch_profile.as_deref().unwrap_or("Automatic (unique browser profile)"))
                .width(ui.available_width())
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut launch_profile, None, "Automatic (unique browser profile)");
                    for profile in &app.browsers_state.browser_profiles {
                        ui.selectable_value(&mut launch_profile, Some(profile.clone()), profile.as_str());
                    }
                });
            app.browsers_state.new_profile = launch_profile;

            ui.label(RichText::new("Custom user-data-dir (optional):").small());
            let custom_dir = ui.add(
                TextEdit::singleline(&mut app.browsers_state.new_data_dir)
                    .hint_text("Overrides the project profile")
                    .font(egui::TextStyle::Monospace),
            );
            if custom_dir.changed() {
                app.browsers_state.new_profile = None;
            }

            ui.label(RichText::new("Initial URL:").small());
            ui.add(TextEdit::singleline(&mut app.browsers_state.new_url).font(egui::TextStyle::Monospace));
            ui.checkbox(&mut app.browsers_state.new_headless, "Headless");

            let launch_label = if app.browsers_state.new_headless {
                "▶ Launch Headless Browser"
            } else {
                "▶ Launch Browser"
            };
            let launch_btn = ui.add_enabled(
                !app.browsers_state.launching,
                egui::Button::new(RichText::new(launch_label).color(Color32::BLACK).strong()).fill(crate::theme::accent(ui)),
            );
            if launch_btn.clicked() {
                app.browsers_state.launching = true;
                let custom_dir = app.browsers_state.new_data_dir.trim();
                let opts = LaunchBrowserOptions {
                    name: if app.browsers_state.new_name.trim().is_empty() {
                        None
                    } else {
                        Some(app.browsers_state.new_name.trim().to_string())
                    },
                    executable: app.browsers_state.new_executable.clone(),
                    data_dir: if custom_dir.is_empty() {
                        app.browsers_state.new_profile.as_ref().map(PathBuf::from)
                    } else {
                        Some(PathBuf::from(custom_dir))
                    },
                    url: if app.browsers_state.new_url.trim().is_empty() {
                        None
                    } else {
                        Some(app.browsers_state.new_url.trim().to_string())
                    },
                    width: None,
                    height: None,
                    headless: Some(app.browsers_state.new_headless),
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
                ui.strong(format!("Profile / Data Dir ({sel_id})"));
                ui.label(
                    RichText::new("Switch to a saved project profile or any custom user-data-dir. The browser relaunches with the same dedicated proxy.")
                        .small()
                        .color(TEXT_MUTED),
                );
                let mut change_profile = app.browsers_state.change_profile.clone();
                egui::ComboBox::from_id_salt("change_browser_profile")
                    .selected_text(change_profile.as_deref().unwrap_or("Custom user-data-dir"))
                    .width(ui.available_width())
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut change_profile, None, "Custom user-data-dir");
                        for profile in &app.browsers_state.browser_profiles {
                            ui.selectable_value(&mut change_profile, Some(profile.clone()), profile.as_str());
                        }
                    });
                if change_profile != app.browsers_state.change_profile {
                    if let Some(profile) = &change_profile {
                        app.browsers_state.change_data_dir_buf = app
                            .engine
                            .paths()
                            .browsers_dir()
                            .join(profile)
                            .display()
                            .to_string();
                    }
                    app.browsers_state.change_profile = change_profile;
                }
                let data_dir_edit = ui.add(
                    TextEdit::singleline(&mut app.browsers_state.change_data_dir_buf)
                        .hint_text("/path/to/chrome-profile")
                        .font(egui::TextStyle::Monospace),
                );
                if data_dir_edit.changed() {
                    app.browsers_state.change_profile = None;
                }
                ui.horizontal(|ui| {
                    if ui.small_button("Reset to Default").clicked() {
                        app.browsers_state.change_profile = None;
                        app.browsers_state.change_data_dir_buf = app
                            .engine
                            .paths()
                            .browsers_dir()
                            .join(&sel_id)
                            .display()
                            .to_string();
                    }
                    let can_apply = app.browsers_state.change_profile.is_some()
                        || !app.browsers_state.change_data_dir_buf.trim().is_empty();
                    if ui.add_enabled(can_apply, egui::Button::new("Apply & Relaunch")).clicked() {
                        let new_path = app
                            .browsers_state
                            .change_profile
                            .as_ref()
                            .map(PathBuf::from)
                            .unwrap_or_else(|| PathBuf::from(app.browsers_state.change_data_dir_buf.trim()));
                        let eng = app.engine.clone();
                        app.rt.spawn(async move {
                            if let Err(e) = eng.change_browser_data_dir(&sel_id, new_path).await {
                                eng.log("error", "browser", format!("profile switch failed for {sel_id}: {e}"));
                            }
                        });
                    }
                });
            }
                });
        });

    // Main Viewport + Live Traffic/Console Drawer
    let Some(sel_id) = app.browsers_state.selected.clone() else {
        egui::CentralPanel::default().show(ctx, |ui| {
            ui.vertical_centered(|ui| {
                ui.add_space(120.0);
                ui.heading("No Managed Browser Running");
                ui.label(
                    RichText::new(
                        "Launch a browser in the left sidebar, or let an AI open one via MCP/CLI.\nHumans and AI can use the same session at once; all traffic is captured and attributed in HTTP History.",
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
        // Navigation Toolbar — shared by the human operator and AI/MCP clients.
        ui.horizontal(|ui| {
            pill(ui, "SHARED", GREEN);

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
                    .desired_width((ui.available_width() - 210.0).max(100.0))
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

        // Shared-control status: viewport input never disables AI/MCP automation.
        egui::Frame::none()
            .fill(ui.visuals().faint_bg_color)
            .inner_margin(egui::Margin::symmetric(10.0, 4.0))
            .show(ui, |ui| {
                ui.label(
                    RichText::new("Human + AI shared session — click the viewport for mouse/keyboard input while AI/MCP automation remains active.")
                        .color(ui.visuals().text_color())
                        .small(),
                );
            });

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
                    Stroke::new(1.5_f32, if resp.has_focus() { crate::theme::accent(ui) } else { ui.visuals().widgets.noninteractive.bg_stroke.color }),
                );

                handle_human_canvas_input(&app.engine, &browser.id, ui, rect, &resp, dw, dh);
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
            ui.strong("DevTools Eval / DOM Snapshot");
            ui.add(TextEdit::singleline(&mut app.browsers_state.js_expr).desired_width(190.0).font(egui::TextStyle::Monospace));
            if ui.small_button("Run JS").clicked() {
                let eng = app.engine.clone();
                let bid = browser.id.clone();
                let expr = app.browsers_state.js_expr.clone();
                let res = app.rt.block_on(async move { eng.browsers.eval(&bid, &expr).await });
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
