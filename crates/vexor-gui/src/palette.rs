//! Raycast / Linear-style Command Palette (Cmd/Ctrl + K) for instant navigation and actions.

use egui::{Align, Context, Key, Layout, RichText, Rounding, ScrollArea, Stroke, TextEdit};

use crate::app::{MainTab, VexorApp};
use crate::icons::{inline_icon, Icon};
use crate::tabs::proxy::ProxySubTab;
use crate::theme::{accent, text_muted, ThemePreset};

#[derive(Default)]
pub struct PaletteState {
    pub open: bool,
    pub query: String,
    pub selected: usize,
    pub just_opened: bool,
}

impl PaletteState {
    pub fn toggle(&mut self) {
        self.open = !self.open;
        if self.open {
            self.query.clear();
            self.selected = 0;
            self.just_opened = true;
        }
    }

    pub fn close(&mut self) {
        self.open = false;
        self.query.clear();
        self.selected = 0;
    }
}

#[derive(Clone)]
enum PaletteAction {
    SwitchTab(MainTab),
    SwitchProxySubTab(ProxySubTab),
    FocusFilter,
    OpenPatterns,
    ToggleIntercept,
    ToggleProxy,
    NewRepeaterTab,
    ImportCurl,
    ExportHar,
    ToggleHistorySplit,
    OpenProxySetup,
    RefreshAll,
    SetTheme(ThemePreset),
    ZoomDelta(f32),
    ZoomReset,
    CopyCa,
    ResetTabOrder,
    OpenShortcuts,
    SwitchProject(String),
}

struct PaletteItem {
    category: &'static str,
    title: String,
    shortcut: String,
    action: PaletteAction,
}

fn build_items(app: &VexorApp) -> Vec<PaletteItem> {
    let mod_key = if cfg!(target_os = "macos") { "⌘" } else { "Ctrl+" };
    let mut items = Vec::with_capacity(32);

    // Tabs in current visual order
    for (idx, tab) in app.tab_order.iter().enumerate() {
        items.push(PaletteItem {
            category: "Tab",
            title: format!("Go to {}", app.tab_label(tab)),
            shortcut: if idx < 9 { format!("{mod_key}{}", idx + 1) } else { String::new() },
            action: PaletteAction::SwitchTab(tab.clone()),
        });
    }

    let settings = app.engine.settings();
    let intercept_on = settings.intercept_requests || settings.intercept_responses;
    items.push(PaletteItem {
        category: "Action",
        title: if intercept_on {
            "Turn Intercept OFF (Forwarding)".into()
        } else {
            "Turn Intercept ON".into()
        },
        shortcut: format!("{mod_key}⇧I"),
        action: PaletteAction::ToggleIntercept,
    });
    items.push(PaletteItem {
        category: "Action",
        title: if app.proxy_status.running {
            "Stop Proxy Listener".into()
        } else {
            "Start Proxy Listener".into()
        },
        shortcut: String::new(),
        action: PaletteAction::ToggleProxy,
    });
    items.push(PaletteItem {
        category: "Action",
        title: "Focus VQL / HTTP History Filter".into(),
        shortcut: format!("{mod_key}F"),
        action: PaletteAction::FocusFilter,
    });
    items.push(PaletteItem {
        category: "Action",
        title: "Open Pattern Matching Rules".into(),
        shortcut: format!("{mod_key}P"),
        action: PaletteAction::OpenPatterns,
    });
    items.push(PaletteItem {
        category: "Action",
        title: "New Repeater Tab".into(),
        shortcut: format!("{mod_key}T"),
        action: PaletteAction::NewRepeaterTab,
    });
    items.push(PaletteItem {
        category: "Action",
        title: "Import cURL Command into Repeater".into(),
        shortcut: String::new(),
        action: PaletteAction::ImportCurl,
    });
    items.push(PaletteItem {
        category: "Action",
        title: "Export Visible HTTP History as HAR 1.2".into(),
        shortcut: String::new(),
        action: PaletteAction::ExportHar,
    });
    items.push(PaletteItem {
        category: "Action",
        title: "Open Proxy Setup & Quick Connect Guide".into(),
        shortcut: String::new(),
        action: PaletteAction::OpenProxySetup,
    });
    items.push(PaletteItem {
        category: "Proxy",
        title: "Go to Proxy -> Intercept Queue".into(),
        shortcut: String::new(),
        action: PaletteAction::SwitchProxySubTab(ProxySubTab::Intercept),
    });
    items.push(PaletteItem {
        category: "Proxy",
        title: "Go to Proxy -> HTTP History".into(),
        shortcut: String::new(),
        action: PaletteAction::SwitchProxySubTab(ProxySubTab::History),
    });
    items.push(PaletteItem {
        category: "Proxy",
        title: "Go to Proxy -> Site Map".into(),
        shortcut: String::new(),
        action: PaletteAction::SwitchProxySubTab(ProxySubTab::SiteMap),
    });
    items.push(PaletteItem {
        category: "Proxy",
        title: "Go to Proxy -> Match & Replace".into(),
        shortcut: String::new(),
        action: PaletteAction::SwitchProxySubTab(ProxySubTab::MatchReplace),
    });
    items.push(PaletteItem {
        category: "Proxy",
        title: "Go to Proxy -> AutoRepeater".into(),
        shortcut: String::new(),
        action: PaletteAction::SwitchProxySubTab(ProxySubTab::AutoRepeater),
    });
    items.push(PaletteItem {
        category: "Action",
        title: "Refresh History & Findings".into(),
        shortcut: format!("{mod_key}⇧R"),
        action: PaletteAction::RefreshAll,
    });
    items.push(PaletteItem {
        category: "Action",
        title: "Copy CA Certificate Path".into(),
        shortcut: String::new(),
        action: PaletteAction::CopyCa,
    });

    // Projects
    let active_proj = app.engine.project_name();
    for p in &app.projects {
        if p.name != active_proj {
            items.push(PaletteItem {
                category: "Project",
                title: format!("Switch to project '{}'", p.name),
                shortcut: String::new(),
                action: PaletteAction::SwitchProject(p.name.clone()),
            });
        }
    }

    // Themes & View
    for &preset in ThemePreset::ALL {
        items.push(PaletteItem {
            category: "Theme",
            title: format!("Switch Theme: {}", preset.label()),
            shortcut: String::new(),
            action: PaletteAction::SetTheme(preset),
        });
    }
    items.push(PaletteItem {
        category: "View",
        title: if app.theme_settings.history_split_right {
            "Switch History Layout to Bottom Split".into()
        } else {
            "Switch History Layout to Right Side Split".into()
        },
        shortcut: String::new(),
        action: PaletteAction::ToggleHistorySplit,
    });
    items.push(PaletteItem {
        category: "View",
        title: "Zoom In (Larger UI)".into(),
        shortcut: format!("{mod_key}+"),
        action: PaletteAction::ZoomDelta(0.05),
    });
    items.push(PaletteItem {
        category: "View",
        title: "Zoom Out (Compact UI)".into(),
        shortcut: format!("{mod_key}-"),
        action: PaletteAction::ZoomDelta(-0.05),
    });
    items.push(PaletteItem {
        category: "View",
        title: "Reset UI Zoom (100%)".into(),
        shortcut: format!("{mod_key}0"),
        action: PaletteAction::ZoomReset,
    });
    items.push(PaletteItem {
        category: "View",
        title: "Reset Default Tab Order".into(),
        shortcut: String::new(),
        action: PaletteAction::ResetTabOrder,
    });
    items.push(PaletteItem {
        category: "Help",
        title: "Show Keyboard Shortcuts".into(),
        shortcut: "F1".into(),
        action: PaletteAction::OpenShortcuts,
    });

    items
}

pub fn show(app: &mut VexorApp, ctx: &Context) {
    if !app.palette.open {
        return;
    }

    let all_items = build_items(app);
    let q = app.palette.query.trim().to_ascii_lowercase();
    let filtered: Vec<PaletteItem> = all_items
        .into_iter()
        .filter(|item| {
            if q.is_empty() {
                return true;
            }
            let hay = format!("{} {}", item.category, item.title).to_ascii_lowercase();
            q.split_whitespace().all(|tok| hay.contains(tok))
        })
        .collect();

    if filtered.is_empty() {
        app.palette.selected = 0;
    } else if app.palette.selected >= filtered.len() {
        app.palette.selected = filtered.len() - 1;
    }

    let (move_down, move_up, confirm, escape) = ctx.input(|i| {
        (
            i.key_pressed(Key::ArrowDown),
            i.key_pressed(Key::ArrowUp),
            i.key_pressed(Key::Enter),
            i.key_pressed(Key::Escape),
        )
    });

    if escape {
        app.palette.close();
        return;
    }
    if move_down && !filtered.is_empty() {
        app.palette.selected = (app.palette.selected + 1) % filtered.len();
    }
    if move_up && !filtered.is_empty() {
        app.palette.selected = if app.palette.selected == 0 {
            filtered.len() - 1
        } else {
            app.palette.selected - 1
        };
    }

    let mut chosen: Option<PaletteAction> = None;
    if confirm {
        if let Some(item) = filtered.get(app.palette.selected) {
            chosen = Some(item.action.clone());
        }
    }

    let open_t = ctx.animate_bool_with_time(egui::Id::new("vexor_palette_anim"), app.palette.open, 0.14);
    let screen = ctx.screen_rect();
    let width = 540.0_f32.min(screen.width() - 40.0);
    let slide_offset = (1.0 - open_t) * -12.0;
    let pos = egui::pos2((screen.width() - width) * 0.5, screen.height().min(900.0) * 0.14 + slide_offset);

    // Subtle dim backdrop with smooth fade-in
    egui::Area::new(egui::Id::new("vexor_palette_backdrop"))
        .order(egui::Order::Foreground)
        .fixed_pos(screen.min)
        .show(ctx, |ui| {
            let resp = ui.allocate_response(screen.size(), egui::Sense::click());
            ui.painter()
                .rect_filled(screen, Rounding::ZERO, egui::Color32::from_black_alpha((90.0 * open_t) as u8));
            if resp.clicked() {
                app.palette.close();
            }
        });

    if !app.palette.open {
        return;
    }

    let panel_fill = ctx.style().visuals.window_fill;
    let border = ctx.style().visuals.widgets.noninteractive.bg_stroke.color;

    egui::Area::new(egui::Id::new("vexor_palette_modal"))
        .order(egui::Order::Tooltip)
        .fixed_pos(pos)
        .show(ctx, |ui| {
            egui::Frame::none()
                .fill(panel_fill)
                .stroke(Stroke::new(1.0_f32, border))
                .rounding(Rounding::same(12.0))
                .shadow(ctx.style().visuals.window_shadow)
                .inner_margin(egui::Margin::same(12.0))
                .show(ui, |ui| {
                    ui.set_width(width);
                    let accent_col = accent(ui);

                    ui.horizontal(|ui| {
                        inline_icon(ui, Icon::Search, 16.0, accent_col);
                        let resp = ui.add(
                            TextEdit::singleline(&mut app.palette.query)
                                .hint_text("Type a command, tab, project, or theme…")
                                .frame(false)
                                .desired_width(width - 70.0)
                                .font(egui::FontId::proportional(14.5)),
                        );
                        if app.palette.just_opened {
                            resp.request_focus();
                            app.palette.just_opened = false;
                        }
                        if resp.changed() {
                            app.palette.selected = 0;
                        }
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            ui.label(RichText::new("ESC").small().monospace().color(text_muted(ui)));
                        });
                    });

                    ui.add_space(6.0);
                    ui.separator();
                    ui.add_space(4.0);

                    ScrollArea::vertical()
                        .max_height(340.0)
                        .auto_shrink([false, true])
                        .show(ui, |ui| {
                            if filtered.is_empty() {
                                ui.add_space(12.0);
                                ui.centered_and_justified(|ui| {
                                    ui.label(RichText::new("No matching commands.").color(text_muted(ui)));
                                });
                                ui.add_space(12.0);
                                return;
                            }

                            for (idx, item) in filtered.iter().enumerate() {
                                let is_sel = idx == app.palette.selected;
                                let row_h = 30.0;
                                let (rect, resp) = ui.allocate_exact_size(
                                    egui::vec2(ui.available_width(), row_h),
                                    egui::Sense::click(),
                                );
                                if resp.hovered() {
                                    app.palette.selected = idx;
                                }

                                let bg = if is_sel {
                                    egui::Color32::from_rgba_unmultiplied(accent_col.r(), accent_col.g(), accent_col.b(), 30)
                                } else {
                                    egui::Color32::TRANSPARENT
                                };
                                ui.painter().rect_filled(rect, Rounding::same(6.0), bg);
                                if is_sel {
                                    let bar = egui::Rect::from_min_max(
                                        egui::pos2(rect.min.x + 2.0, rect.min.y + 5.0),
                                        egui::pos2(rect.min.x + 5.0, rect.max.y - 5.0),
                                    );
                                    ui.painter().rect_filled(bar, Rounding::same(1.5), accent_col);
                                }

                                let cy = rect.center().y;
                                let cat_galley = ui.painter().layout_no_wrap(
                                    item.category.to_string(),
                                    egui::FontId::proportional(10.5),
                                    accent_col,
                                );
                                let cat_rect = egui::Rect::from_min_size(
                                    egui::pos2(rect.min.x + 12.0, cy - 9.0),
                                    egui::vec2(54.0, 18.0),
                                );
                                ui.painter().rect_filled(
                                    cat_rect,
                                    Rounding::same(4.0),
                                    egui::Color32::from_rgba_unmultiplied(accent_col.r(), accent_col.g(), accent_col.b(), 24),
                                );
                                ui.painter().galley(
                                    egui::pos2(cat_rect.center().x - cat_galley.size().x * 0.5, cy - cat_galley.size().y * 0.5),
                                    cat_galley,
                                    accent_col,
                                );

                                let title_col = ui.visuals().text_color();
                                let title_galley = ui.painter().layout_no_wrap(
                                    item.title.clone(),
                                    egui::FontId::proportional(13.0),
                                    title_col,
                                );
                                ui.painter().galley(
                                    egui::pos2(cat_rect.max.x + 10.0, cy - title_galley.size().y * 0.5),
                                    title_galley,
                                    title_col,
                                );

                                if !item.shortcut.is_empty() {
                                    let sc_col = text_muted(ui);
                                    let sc_galley = ui.painter().layout_no_wrap(
                                        item.shortcut.clone(),
                                        egui::FontId::monospace(11.0),
                                        sc_col,
                                    );
                                    ui.painter().galley(
                                        egui::pos2(rect.max.x - 10.0 - sc_galley.size().x, cy - sc_galley.size().y * 0.5),
                                        sc_galley,
                                        sc_col,
                                    );
                                }

                                if resp.clicked() {
                                    chosen = Some(item.action.clone());
                                }
                            }
                        });
                });
        });

    if let Some(action) = chosen {
        app.palette.close();
        execute_action(app, ctx, action);
    }
}

fn execute_action(app: &mut VexorApp, ctx: &Context, action: PaletteAction) {
    match action {
        PaletteAction::SwitchTab(tab) => {
            let is_extensions = tab == MainTab::Extensions;
            app.tab = tab;
            if is_extensions {
                app.extensions_state.refresh(&app.engine);
            }
        }
        PaletteAction::SwitchProxySubTab(subtab) => {
            app.tab = MainTab::Proxy;
            app.proxy_state.subtab = subtab;
            if subtab == ProxySubTab::SiteMap {
                app.proxy_state.sitemap_roots = app.engine.sitemap(app.proxy_state.scope_only);
            } else if subtab == ProxySubTab::Intercept {
                app.proxy_state.sync_intercept(&app.engine);
            } else if subtab == ProxySubTab::History {
                app.proxy_state.refresh_flows(&app.engine);
            }
        }
        PaletteAction::ImportCurl => {
            app.tab = MainTab::Repeater;
            app.repeater_state.curl_import_open = true;
        }
        PaletteAction::ExportHar => {
            app.export_visible_flows_har(ctx, false);
        }
        PaletteAction::ToggleHistorySplit => {
            app.toggle_history_split_layout();
        }
        PaletteAction::OpenProxySetup => {
            app.open_proxy_setup();
        }
        PaletteAction::FocusFilter => {
            app.tab = MainTab::Proxy;
            app.proxy_state.subtab = ProxySubTab::History;
            app.focus_filter = true;
        }
        PaletteAction::OpenPatterns => {
            app.tab = MainTab::Proxy;
            app.proxy_state.subtab = ProxySubTab::Patterns;
        }
        PaletteAction::ToggleIntercept => {
            let s = app.engine.settings();
            let next = !(s.intercept_requests || s.intercept_responses);
            let _ = app.engine.set_intercept(Some(next), if next { None } else { Some(false) });
            app.notify(if next { "Intercept ON" } else { "Intercept OFF (Forwarding)" });
        }
        PaletteAction::ToggleProxy => {
            let eng = app.engine.clone();
            if app.proxy_status.running {
                app.rt.spawn(async move { eng.stop_proxy().await });
                app.notify("Stopping proxy listener…");
            } else {
                app.rt.spawn(async move {
                    if let Err(e) = eng.start_proxy().await {
                        eng.log("error", "proxy", format!("start failed: {e}"));
                    }
                });
                app.notify("Starting proxy listener…");
            }
        }
        PaletteAction::NewRepeaterTab => {
            let collection = app.repeater_state.active_collection();
            let tab = app.engine.repeater_new_tab_in_collection(None, collection);
            app.repeater_state.sync_from_engine(&app.engine);
            app.repeater_state.select(&tab.id);
            app.tab = MainTab::Repeater;
        }
        PaletteAction::RefreshAll => {
            app.proxy_state.refresh_flows(&app.engine);
            app.tools.refresh_findings(&app.engine);
            app.notify("History and findings refreshed.");
        }
        PaletteAction::SetTheme(preset) => {
            app.theme_settings.preset = preset;
            app.apply_theme_public(ctx);
            if preset == ThemePreset::Custom {
                app.open_theme_editor();
            }
        }
        PaletteAction::ZoomDelta(delta) => {
            app.adjust_ui_scale(ctx, delta);
        }
        PaletteAction::ZoomReset => {
            app.reset_ui_scale(ctx);
        }
        PaletteAction::CopyCa => {
            let ca = app.engine.paths().ca_cert().display().to_string();
            ctx.copy_text(ca);
            app.notify("CA certificate path copied.");
        }
        PaletteAction::ResetTabOrder => {
            app.reset_tab_order();
        }
        PaletteAction::OpenShortcuts => {
            app.open_shortcuts();
        }
        PaletteAction::SwitchProject(name) => {
            app.switch_project_public(name);
        }
    }
}
