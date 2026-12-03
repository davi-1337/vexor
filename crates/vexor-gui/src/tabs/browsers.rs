//! Browsers tab: launch Chromium-family browsers with project or custom
//! profiles, guaranteed proxy routing, live screencasts, shared human/AI
//! input, traffic inspection, and JS/DOM tooling.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use egui::{Color32, Context, Key, PointerButton, Pos2, Rect, RichText, ScrollArea, Sense, Stroke, TextEdit};
use vexor_core::browser::{BrowserInfo, DetectedBrowser, LaunchBrowserOptions, MouseKind};
use vexor_core::model::FlowSummary;
use vexor_core::VexorEngine;

use crate::app::VexorApp;
use crate::theme::{method_color, pill, status_color, ACCENT_CYAN, BG_DARK, GREEN, RED, TEXT_MUTED};

/// Returns true for legacy auto-generated ephemeral profile dirs like `b1-12345-1`.
fn is_ephemeral_profile_name(name: &str) -> bool {
    let parts: Vec<&str> = name.split('-').collect();
    parts.len() == 3
        && parts[0].starts_with('b')
        && parts[0][1..].chars().all(|c| c.is_ascii_digit())
        && !parts[0][1..].is_empty()
        && parts[1].chars().all(|c| c.is_ascii_digit())
        && parts[2].chars().all(|c| c.is_ascii_digit())
}

pub struct BrowsersTabState {
    pub browsers: Vec<BrowserInfo>,
    pub selected: Option<String>,
    // Launch form
    pub new_name: String,
    pub new_data_dir: String,
    pub new_url: String,
    pub new_executable: Option<String>,
    pub new_profile: Option<String>,
    pub new_profile_name: String,
    pub launching: bool,
    pub detected_browsers: Vec<DetectedBrowser>,
    pub browser_profiles: Vec<String>,
    // Active browser controls
    pub address_bar: String,
    pub focus_address_bar: bool,
    pub change_data_dir_buf: String,
    pub change_profile: Option<String>,
    pub js_expr: String,
    pub console_output: String,
    pub show_drawer: bool,
    profile_root: PathBuf,
    refresh_profiles: bool,
    // Viewport pointer / click-streak state
    pressed_mask: i32,
    last_device_pos: Option<(f32, f32)>,
    last_move_sent: Option<Instant>,
    last_click_at: Option<Instant>,
    last_click_pos: Option<(f32, f32)>,
    click_streak: i32,
    // Cached per-browser drawer flows (avoid querying VQL on every UI frame!)
    drawer_flows: Vec<FlowSummary>,
    drawer_browser_id: Option<String>,
}

impl BrowsersTabState {
    pub fn new(engine: &VexorEngine) -> Self {
        let browsers = engine.browsers.list();
        let selected = browsers.first().map(|b| b.id.clone());
        let browser_profiles = engine.browser_profiles();
        // Always default to a persistent project profile ("default") so cookies,
        // logins, and localStorage survive across launches unless the user opts
        // for another profile or an ephemeral session.
        let default_profile = if browser_profiles.iter().any(|p| p == "default") {
            "default".to_string()
        } else {
            browser_profiles
                .iter()
                .find(|p| !is_ephemeral_profile_name(p))
                .cloned()
                .unwrap_or_else(|| "default".to_string())
        };
        Self {
            browsers,
            selected,
            new_name: String::new(),
            new_data_dir: String::new(),
            new_url: "https://example.com".into(),
            new_executable: None,
            new_profile: Some(default_profile),
            new_profile_name: String::new(),
            launching: false,
            detected_browsers: engine.detected_browsers(),
            browser_profiles,
            address_bar: String::new(),
            focus_address_bar: false,
            change_data_dir_buf: String::new(),
            change_profile: None,
            js_expr: "document.title".into(),
            console_output: String::new(),
            show_drawer: true,
            profile_root: engine.paths().browsers_dir(),
            refresh_profiles: false,
            pressed_mask: 0,
            last_device_pos: None,
            last_move_sent: None,
            last_click_at: None,
            last_click_pos: None,
            click_streak: 0,
            drawer_flows: Vec::new(),
            drawer_browser_id: None,
        }
    }

    pub fn refresh_drawer_flows(&mut self, engine: &VexorEngine) {
        if let Some(bid) = &self.selected {
            self.drawer_flows = engine
                .query_flows(&format!("browser:{bid}"), 30, 0, false)
                .map(|(v, _)| v)
                .unwrap_or_default();
            self.drawer_browser_id = Some(bid.clone());
        } else {
            self.drawer_flows.clear();
            self.drawer_browser_id = None;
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
            if ui
                .add_enabled(
                    !app.browsers_state.browsers.is_empty(),
                    egui::Button::new(RichText::new("Kill All").color(RED)),
                )
                .on_hover_text("Stop every managed browser and release all dedicated proxy ports")
                .clicked()
            {
                let eng = app.engine.clone();
                app.rt.spawn(async move {
                    eng.stop_all_browsers().await;
                });
            }
            ui.add_space(6.0);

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

            ui.label(RichText::new("Project Profile (persistent user-data-dir):").small().strong());
            let in_use_dirs: Vec<String> = app.browsers_state.browsers.iter().map(|b| b.data_dir.clone()).collect();
            let profile_root_snapshot = app.browsers_state.profile_root.clone();
            let profile_in_use = |name: &str| -> bool {
                let p = profile_root_snapshot.join(name).display().to_string();
                in_use_dirs.iter().any(|d| d == &p)
            };

            let mut profile_choices: Vec<String> = vec!["default".to_string()];
            for p in &app.browsers_state.browser_profiles {
                if !is_ephemeral_profile_name(p) && !profile_choices.contains(p) {
                    profile_choices.push(p.clone());
                }
            }

            let mut launch_profile = app.browsers_state.new_profile.clone();
            let selected_label = match launch_profile.as_deref() {
                Some(p) if profile_in_use(p) => format!("{p} (in use)"),
                Some("default") => "default (project persistent)".into(),
                Some(p) => p.to_string(),
                None => "Ephemeral (fresh temporary session)".into(),
            };
            egui::ComboBox::from_id_salt("launch_browser_profile")
                .selected_text(selected_label)
                .width(ui.available_width())
                .show_ui(ui, |ui| {
                    for profile in &profile_choices {
                        let label = if profile_in_use(profile) {
                            format!("{profile} (in use)")
                        } else if profile == "default" {
                            "default (project persistent)".to_string()
                        } else {
                            profile.clone()
                        };
                        ui.selectable_value(&mut launch_profile, Some(profile.clone()), label);
                    }
                    ui.separator();
                    ui.selectable_value(&mut launch_profile, None, "Ephemeral (fresh temporary session)");
                });
            app.browsers_state.new_profile = launch_profile.clone();

            // Quick inline "+ Create Profile" so users can maintain multiple named profiles per project
            ui.horizontal(|ui| {
                let name_resp = ui.add(
                    TextEdit::singleline(&mut app.browsers_state.new_profile_name)
                        .hint_text("new profile (e.g. admin, user-b)")
                        .desired_width((ui.available_width() - 62.0).max(90.0)),
                );
                let enter_pressed = name_resp.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
                if ui.small_button("+ Create").clicked() || enter_pressed {
                    let clean: String = app
                        .browsers_state
                        .new_profile_name
                        .trim()
                        .chars()
                        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '-' })
                        .collect();
                    if !clean.is_empty() {
                        let dir = app.browsers_state.profile_root.join(&clean);
                        if std::fs::create_dir_all(&dir).is_ok() {
                            app.browsers_state.browser_profiles = app.engine.browser_profiles();
                            app.browsers_state.new_profile = Some(clean.clone());
                            app.browsers_state.new_data_dir.clear();
                            app.browsers_state.new_profile_name.clear();
                            app.notify(format!("Created project browser profile '{clean}'."));
                        }
                    }
                }
            });

            if let Some(ref prof) = app.browsers_state.new_profile {
                if app.browsers_state.new_data_dir.trim().is_empty() && profile_in_use(prof) {
                    ui.label(
                        RichText::new(format!(
                            "Profile '{prof}' is already open in another browser. Select or create another profile to run a second instance."
                        ))
                        .small()
                        .color(crate::theme::AMBER),
                    );
                }
            }

            ui.label(RichText::new("Custom user-data-dir (optional override):").small());
            let custom_dir = ui.add(
                TextEdit::singleline(&mut app.browsers_state.new_data_dir)
                    .hint_text("Leave empty to use project profile")
                    .font(egui::TextStyle::Monospace),
            );
            if custom_dir.changed() && !app.browsers_state.new_data_dir.trim().is_empty() {
                app.browsers_state.new_profile = None;
            }

            ui.label(RichText::new("Initial URL:").small());
            ui.add(TextEdit::singleline(&mut app.browsers_state.new_url).font(egui::TextStyle::Monospace));
            ui.label(
                RichText::new("Managed browsers always run headless; the live page is rendered only inside Vexor.")
                    .small()
                    .color(TEXT_MUTED),
            );

            let launch_btn = ui
                .add_enabled_ui(!app.browsers_state.launching, |ui| {
                    crate::icons::icon_button(
                        ui,
                        crate::icons::Icon::Play,
                        "Launch Headless Browser",
                        Some(crate::theme::accent(ui)),
                        Color32::WHITE,
                        "Launch a shared human + AI browser routed through Vexor",
                    )
                })
                .inner;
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

            let txt_col = ui.visuals().text_color();
            if crate::icons::icon_only_button(ui, crate::icons::Icon::ChevronLeft, txt_col, "Back").clicked() {
                let eng = app.engine.clone();
                let bid = browser.id.clone();
                app.rt.spawn(async move {
                    let _ = eng.browsers.history_go(&bid, -1).await;
                });
            }
            if crate::icons::icon_only_button(ui, crate::icons::Icon::ChevronRight, txt_col, "Forward").clicked() {
                let eng = app.engine.clone();
                let bid = browser.id.clone();
                app.rt.spawn(async move {
                    let _ = eng.browsers.history_go(&bid, 1).await;
                });
            }
            if crate::icons::icon_only_button(ui, crate::icons::Icon::Refresh, txt_col, "Reload page").clicked() {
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
            if app.browsers_state.focus_address_bar {
                url_edit.request_focus();
                app.browsers_state.focus_address_bar = false;
            }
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

        // Interactive Screencast Canvas (pixel-accurate aspect-ratio mapping)
        let avail_rect = ui.available_rect_before_wrap();
        if let Some(tex) = app.browser_textures.get(&browser.id) {
            let dw = tex.device_width.max(1.0);
            let dh = tex.device_height.max(1.0);
            let scale = (avail_rect.width() / dw).min(avail_rect.height() / dh).max(0.05);
            let draw_size = egui::vec2(dw * scale, dh * scale);
            let img_rect = Rect::from_center_size(avail_rect.center(), draw_size);

            // Reserve space and interact on the exact image rectangle (no centered_and_justified stretching!)
            ui.allocate_rect(avail_rect, Sense::hover());
            let resp = ui.interact(
                img_rect,
                ui.id().with(("browser_canvas", &browser.id)),
                Sense::click_and_drag(),
            );

            ui.painter().rect_filled(avail_rect, 2.0, BG_DARK);
            ui.painter().image(
                tex.handle.id(),
                img_rect,
                Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0)),
                Color32::WHITE,
            );
            ui.painter().rect_stroke(
                img_rect,
                2.0,
                Stroke::new(
                    1.5_f32,
                    if resp.has_focus() {
                        crate::theme::accent(ui)
                    } else {
                        ui.visuals().widgets.noninteractive.bg_stroke.color
                    },
                ),
            );

            let eng = app.engine.clone();
            let rt = app.rt.clone();
            handle_human_canvas_input(
                &eng,
                &rt,
                &browser.id,
                &mut app.browsers_state,
                ui,
                img_rect,
                &resp,
                dw,
                dh,
            );
        } else {
            ui.centered_and_justified(|ui| {
                ui.label(RichText::new("Waiting for initial CDP screencast frame...").color(TEXT_MUTED));
            });
        }
    });
}

#[allow(clippy::too_many_arguments)]
fn handle_human_canvas_input(
    engine: &VexorEngine,
    rt: &tokio::runtime::Runtime,
    browser_id: &str,
    state: &mut BrowsersTabState,
    ui: &mut egui::Ui,
    rect: Rect,
    resp: &egui::Response,
    dw: f32,
    dh: f32,
) {
    let to_device = |p: Pos2| -> (f32, f32) {
        let nx = ((p.x - rect.min.x) / rect.width()).clamp(0.0, 1.0);
        let ny = ((p.y - rect.min.y) / rect.height()).clamp(0.0, 1.0);
        ((nx * dw).round(), (ny * dh).round())
    };

    let cdp_mods = ui.input(|i| {
        let m = i.modifiers;
        let mut bits = 0;
        if m.alt {
            bits |= 1;
        }
        if m.ctrl {
            bits |= 2;
        }
        if m.mac_cmd {
            bits |= 4;
        }
        if m.shift {
            bits |= 8;
        }
        bits
    });

    let pointer_pos = ui.input(|i| i.pointer.latest_pos());
    let in_rect = pointer_pos.map(|p| rect.contains(p)).unwrap_or(false);
    let dragging_or_hover = in_rect || state.pressed_mask != 0 || resp.dragged();

    if dragging_or_hover {
        if let Some(pos) = pointer_pos {
            let (x, y) = to_device(pos);

            // Track live pointer movement (throttle idle hover to ~60Hz so CDP queue never backs up)
            let can_send_move = state.pressed_mask != 0
                || state
                    .last_move_sent
                    .map(|t| t.elapsed() >= Duration::from_millis(16))
                    .unwrap_or(true);
            if state.last_device_pos != Some((x, y)) && can_send_move {
                state.last_device_pos = Some((x, y));
                state.last_move_sent = Some(Instant::now());
                let active_btn = if (state.pressed_mask & 1) != 0 {
                    "left"
                } else if (state.pressed_mask & 2) != 0 {
                    "right"
                } else if (state.pressed_mask & 4) != 0 {
                    "middle"
                } else {
                    "none"
                };
                let _ = engine.browser_mouse(
                    browser_id,
                    MouseKind::Move,
                    x,
                    y,
                    active_btn,
                    state.pressed_mask,
                    0,
                    0.0,
                    0.0,
                    cdp_mods,
                );
            }

            // Mouse button press & release
            for (btn, name, bit) in [
                (PointerButton::Primary, "left", 1),
                (PointerButton::Secondary, "right", 2),
                (PointerButton::Middle, "middle", 4),
            ] {
                if in_rect && ui.input(|i| i.pointer.button_pressed(btn)) {
                    resp.request_focus();
                    let _ = engine.browser_bring_to_front(browser_id);

                    // Compute single / double / triple click count
                    let now = Instant::now();
                    let is_streak = state
                        .last_click_at
                        .map(|t| now.duration_since(t).as_millis() < 420)
                        .unwrap_or(false)
                        && state
                            .last_click_pos
                            .map(|(lx, ly)| (lx - x).hypot(ly - y) < 8.0)
                            .unwrap_or(false);
                    state.click_streak = if is_streak { (state.click_streak % 3) + 1 } else { 1 };
                    state.last_click_at = Some(now);
                    state.last_click_pos = Some((x, y));
                    state.pressed_mask |= bit;

                    // Sync hover position right before press so hit-test is exact
                    let _ = engine.browser_mouse(
                        browser_id,
                        MouseKind::Move,
                        x,
                        y,
                        "none",
                        state.pressed_mask & !bit,
                        0,
                        0.0,
                        0.0,
                        cdp_mods,
                    );
                    let _ = engine.browser_mouse(
                        browser_id,
                        MouseKind::Down,
                        x,
                        y,
                        name,
                        state.pressed_mask,
                        state.click_streak,
                        0.0,
                        0.0,
                        cdp_mods,
                    );
                }

                if (state.pressed_mask & bit) != 0 && ui.input(|i| i.pointer.button_released(btn)) {
                    state.pressed_mask &= !bit;
                    let _ = engine.browser_mouse(
                        browser_id,
                        MouseKind::Up,
                        x,
                        y,
                        name,
                        state.pressed_mask,
                        state.click_streak.max(1),
                        0.0,
                        0.0,
                        cdp_mods,
                    );
                }
            }

            // Smooth trackpad & mouse wheel scrolling
            if in_rect {
                let scroll = ui.input(|i| i.smooth_scroll_delta);
                if scroll.length_sq() > 0.01 {
                    let _ = engine.browser_mouse(
                        browser_id,
                        MouseKind::Wheel,
                        x,
                        y,
                        "none",
                        state.pressed_mask,
                        0,
                        -scroll.x * 2.0,
                        -scroll.y * 2.0,
                        cdp_mods,
                    );
                }
            }
        }
    }

    if resp.has_focus() {
        let events = ui.input(|i| i.events.clone());
        for ev in events {
            match ev {
                egui::Event::Text(text) => {
                    let _ = engine.browser_key(browser_id, "char", "", "", Some(&text), 0);
                }
                egui::Event::Paste(text) => {
                    let _ = engine.browser_key(browser_id, "char", "", "", Some(&text), 0);
                }
                egui::Event::Copy => {
                    let bid = browser_id.to_string();
                    let browsers = engine.browsers.clone();
                    if let Ok(val) = rt.block_on(async move {
                        browsers.eval(&bid, "window.getSelection ? window.getSelection().toString() : ''").await
                    }) {
                        if let Some(sel) = val.as_str().filter(|s| !s.is_empty()) {
                            ui.ctx().copy_text(sel.to_string());
                        }
                    }
                }
                egui::Event::Cut => {
                    let bid = browser_id.to_string();
                    let browsers = engine.browsers.clone();
                    if let Ok(val) = rt.block_on(async move {
                        browsers.eval(&bid, "window.getSelection ? window.getSelection().toString() : ''").await
                    }) {
                        if let Some(sel) = val.as_str().filter(|s| !s.is_empty()) {
                            ui.ctx().copy_text(sel.to_string());
                        }
                    }
                    let _ = engine.browser_key(browser_id, "keyDown", "Backspace", "Backspace", None, 0);
                    let _ = engine.browser_key(browser_id, "keyUp", "Backspace", "Backspace", None, 0);
                }
                egui::Event::Key { key, pressed, modifiers, .. } => {
                    if pressed && modifiers.command {
                        match key {
                            Key::A => {
                                let _ = engine.browser_edit_command(browser_id, "selectAll");
                                continue;
                            }
                            Key::Z => {
                                let cmd = if modifiers.shift { "redo" } else { "undo" };
                                let _ = engine.browser_edit_command(browser_id, cmd);
                                continue;
                            }
                            _ => {}
                        }
                    }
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
    if app.browsers_state.drawer_browser_id.as_deref() != Some(browser.id.as_str()) {
        app.browsers_state.refresh_drawer_flows(&app.engine);
    }
    ui.columns(2, |cols| {
        // Left: Live traffic attributed to this specific browser (cached, zero per-frame VQL scan)
        cols[0].horizontal(|ui| {
            ui.strong(format!("Live Proxy Flows from [{}]", browser.id));
            if ui.small_button("Open Full Filter in History").clicked() {
                app.filter_history_by_browser(&browser.id);
            }
        });
        cols[0].separator();
        let mut jump = None;
        ScrollArea::vertical().id_salt("b_drawer_flows").show(&mut cols[0], |ui| {
            for f in &app.browsers_state.drawer_flows {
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use vexor_core::config::Paths;

    #[test]
    fn repro_sidebar_drift() {
        let temp = tempfile::tempdir().unwrap();
        let paths = Paths::resolve(Some(temp.path().to_path_buf()), Some("browsers-ui-test"));
        let engine = VexorEngine::open(paths).unwrap();
        let rt = Arc::new(
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .unwrap(),
        );
        let ctx = egui::Context::default();
        let _ = crate::fonts::install_fonts(&ctx);
        let mut app = VexorApp::new(engine, rt, None, ctx.clone());
        crate::theme::apply_theme(&ctx, &app.theme_settings);
        app.tab = crate::app::MainTab::Browsers;

        let mut widths = Vec::new();
        for frame in 0..30 {
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1440.0, 900.0))),
                ..Default::default()
            };
            let _ = ctx.run(input, |ctx| {
                show(&mut app, ctx);
            });
            let state = egui::panel::PanelState::load(&ctx, egui::Id::new("browsers_sidebar"));
            let w = state.map(|s| s.rect.width()).unwrap_or(-1.0);
            widths.push((frame, w));
        }
        eprintln!("Sidebar widths over 30 frames: {widths:?}");
        let first = widths[1].1;
        let last = widths.last().unwrap().1;
        assert!(
            (last - first).abs() < 1.0,
            "browsers_sidebar drifted from {first} to {last}: {widths:?}"
        );
    }
}
