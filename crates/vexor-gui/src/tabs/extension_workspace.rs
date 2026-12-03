//! Native top-level Suite Tab renderer for installed Vexor extensions.
//!
//! Every enabled extension that registers a Suite Tab (`ui.tab` / `ui.tabs`) or
//! active scanner operations mounts directly in Vexor's main tab bar like a
//! native tool (Burp Suite `registerSuiteTab` model). Supports both:
//! 1. Custom declarative interactive UI (`renderUi` + `onUiAction`)
//! 2. Dedicated per-extension Active Scanner, Jobs & Custom Result Tabs workbench.

use std::collections::HashMap;

use egui::{Color32, Context, RichText, ScrollArea, TextEdit, Ui};
use egui_extras::{Column, TableBuilder};
use serde_json::{json, Map, Value};
use vexor_core::extension::{
    ExtensionInfo, ExtensionJobSnapshot, ExtensionJobState, ExtensionRunRequest,
};
use vexor_core::http_raw::Target;

use crate::app::{MainTab, VexorApp};
use crate::icons::{icon_button, icon_only_button, inline_icon, Icon};
use crate::theme::{
    accent, is_dark, mini_badge, pill, status_color_for, text_muted, ACCENT_CYAN, AMBER, GREEN,
    PURPLE, RED,
};

/// Maps a manifest icon string (`"shield"`, `"decoder"`, etc.) to a Vexor vector icon.
pub fn extension_icon(name: &str) -> Icon {
    match name.trim().to_ascii_lowercase().as_str() {
        "proxy" => Icon::Proxy,
        "repeater" => Icon::Repeater,
        "intruder" => Icon::Intruder,
        "browsers" | "browser" => Icon::Browsers,
        "findings" | "flag" => Icon::Findings,
        "decoder" | "code" | "jwt" => Icon::Decoder,
        "comparer" | "diff" => Icon::Comparer,
        "settings" | "gear" => Icon::Settings,
        "shield" | "security" => Icon::Shield,
        "globe" | "web" => Icon::Globe,
        "lock" | "auth" => Icon::Lock,
        "play" | "race" => Icon::Play,
        "search" => Icon::Search,
        "history" | "log" => Icon::History,
        "replace" => Icon::Replace,
        "sitemap" => Icon::SiteMap,
        _ => Icon::Sparkles,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkspaceView {
    CustomUi,
    Scanner,
    Jobs,
}

pub struct PerExtensionState {
    pub view: WorkspaceView,
    pub target: String,
    pub raw_request: String,
    pub selected_operation: Option<String>,
    pub config: Value,
    pub config_json: String,
    pub config_json_editing: bool,
    pub config_json_error: Option<String>,
    pub selected_job: Option<String>,
    pub selected_exchange: Option<String>,
    pub selected_custom_tab: Option<String>,
    /// Draft buffers for interactive declarative inputs keyed by widget `id`.
    pub ui_inputs: HashMap<String, String>,
    pub initialized: bool,
}

impl Default for PerExtensionState {
    fn default() -> Self {
        Self {
            view: WorkspaceView::Scanner,
            target: "https://example.com".into(),
            raw_request: "POST / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: Vexor/1.0\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 3\r\n\r\nx=y".into(),
            selected_operation: None,
            config: Value::Object(Map::new()),
            config_json: "{}".into(),
            config_json_editing: false,
            config_json_error: None,
            selected_job: None,
            selected_exchange: None,
            selected_custom_tab: None,
            ui_inputs: HashMap::new(),
            initialized: false,
        }
    }
}

impl PerExtensionState {
    pub fn ensure_initialized(&mut self, ext: &ExtensionInfo) {
        if self.initialized {
            return;
        }
        self.initialized = true;
        self.view = if ext.capabilities.custom_ui {
            WorkspaceView::CustomUi
        } else {
            WorkspaceView::Scanner
        };
        self.selected_operation = ext.manifest.operations.first().map(|o| o.id.clone());
        self.reset_config(ext);
    }

    pub fn reset_config(&mut self, ext: &ExtensionInfo) {
        self.config = ext.manifest.default_config.clone();
        if let Some(op_id) = self.selected_operation.as_deref() {
            if let Some(op) = ext.manifest.operations.iter().find(|o| o.id == op_id) {
                merge_json_values(&mut self.config, op.default_config.clone());
            }
        }
        self.config_json =
            serde_json::to_string_pretty(&self.config).unwrap_or_else(|_| "{}".into());
        self.config_json_error = None;
        self.config_json_editing = false;
    }

    pub fn load_flow(
        &mut self,
        ext: &ExtensionInfo,
        operation: Option<&str>,
        target: String,
        raw_request: String,
    ) {
        self.ensure_initialized(ext);
        self.target = target;
        self.raw_request = raw_request;
        if let Some(op) = operation {
            if !op.is_empty() {
                self.selected_operation = Some(op.into());
                self.reset_config(ext);
            }
        }
        if !ext.capabilities.custom_ui || ext.capabilities.active_scanner {
            self.view = WorkspaceView::Scanner;
        }
    }
}

#[derive(Default)]
pub struct ExtensionWorkspacesState {
    pub workspaces: HashMap<String, PerExtensionState>,
}

impl ExtensionWorkspacesState {
    pub fn get_mut(&mut self, ext_id: &str) -> &mut PerExtensionState {
        self.workspaces.entry(ext_id.to_string()).or_default()
    }
}

struct PendingUiAction {
    action: String,
    payload: Value,
}

pub fn show(app: &mut VexorApp, ctx: &Context, extension_id: &str, tab_id: &str) {
    let ext = app
        .extensions_state
        .extensions
        .iter()
        .find(|e| e.manifest.id == extension_id)
        .cloned();

    let Some(ext) = ext else {
        egui::CentralPanel::default().show(ctx, |ui| {
            ui.centered_and_justified(|ui| {
                ui.vertical_centered(|ui| {
                    ui.heading("Extension not installed");
                    ui.label(
                        RichText::new(format!("Extension '{extension_id}' was unloaded or uninstalled."))
                            .color(text_muted(ui)),
                    );
                    ui.add_space(8.0);
                    if ui.button("Open Extensions Store").clicked() {
                        app.tab = MainTab::Extensions;
                    }
                });
            });
        });
        return;
    };

    if !ext.enabled {
        egui::CentralPanel::default().show(ctx, |ui| {
            ui.centered_and_justified(|ui| {
                ui.vertical_centered(|ui| {
                    ui.heading(&ext.manifest.name);
                    ui.label(
                        RichText::new("This extension is currently disabled.")
                            .color(text_muted(ui)),
                    );
                    ui.add_space(8.0);
                    if icon_button(
                        ui,
                        Icon::Play,
                        "Enable Extension",
                        Some(accent(ui)),
                        Color32::WHITE,
                        "Re-enable this extension",
                    )
                    .clicked()
                    {
                        if let Ok(_) = app.engine.extension_set_enabled(&ext.manifest.id, true) {
                            app.extensions_state.refresh(&app.engine);
                            app.sync_extension_tabs();
                            app.notify(format!("Enabled '{}'.", ext.manifest.name));
                        }
                    }
                });
            });
        });
        return;
    }

    let ws_init = app.extension_workspaces.get_mut(extension_id);
    ws_init.ensure_initialized(&ext);
    let current_view = ws_init.view;

    let ext_jobs: Vec<ExtensionJobSnapshot> = app
        .extensions_state
        .jobs
        .iter()
        .filter(|j| j.extension_id == extension_id)
        .cloned()
        .collect();
    let running_count = ext_jobs
        .iter()
        .filter(|j| j.state == ExtensionJobState::Running)
        .count();

    let mut open_manager = false;
    let mut open_editor = false;
    let mut open_logging = false;
    let mut disable_now = false;
    let mut next_view = current_view;

    let tab_spec = ext
        .manifest
        .suite_tabs()
        .into_iter()
        .find(|t| t.id == tab_id);
    let header_icon = extension_icon(
        tab_spec
            .as_ref()
            .map(|t| t.icon.as_str())
            .unwrap_or("sparkles"),
    );

    egui::TopBottomPanel::top(format!("ext_ws_hdr_{extension_id}_{tab_id}"))
        .frame(
            egui::Frame::none()
                .fill(ctx.style().visuals.window_fill)
                .inner_margin(egui::Margin::symmetric(14.0, 8.0))
                .stroke(egui::Stroke::new(
                    1.0_f32,
                    ctx.style().visuals.widgets.noninteractive.bg_stroke.color,
                )),
        )
        .show(ctx, |ui| {
            ui.horizontal(|ui| {
                inline_icon(ui, header_icon, 16.0, accent(ui));
                ui.heading(&ext.manifest.name);
                mini_badge(ui, &format!("v{}", ext.manifest.version), ACCENT_CYAN);
                if ext.manifest.hooks.on_flow && ext.capabilities.on_flow {
                    mini_badge(ui, "LIVE HOOK", GREEN);
                }
                if !ext.manifest.context_menus.is_empty() && ext.capabilities.context_menu {
                    mini_badge(ui, "CONTEXT MENU", PURPLE);
                }
                if running_count > 0 {
                    pill(ui, &format!("{running_count} running"), ACCENT_CYAN);
                }

                // Sub-view switcher when extension has multiple capabilities
                if ext.capabilities.custom_ui && (ext.capabilities.active_scanner || !ext_jobs.is_empty()) {
                    ui.separator();
                    if ui
                        .selectable_label(current_view == WorkspaceView::CustomUi, "Workspace")
                        .clicked()
                    {
                        next_view = WorkspaceView::CustomUi;
                    }
                    if ext.capabilities.active_scanner
                        && ui
                            .selectable_label(current_view == WorkspaceView::Scanner, "Active Scanner")
                            .clicked()
                    {
                        next_view = WorkspaceView::Scanner;
                    }
                    if ui
                        .selectable_label(
                            current_view == WorkspaceView::Jobs,
                            format!("Jobs ({})", ext_jobs.len()),
                        )
                        .clicked()
                    {
                        next_view = WorkspaceView::Jobs;
                    }
                } else if !ext.capabilities.custom_ui && ext.capabilities.active_scanner {
                    ui.separator();
                    if ui
                        .selectable_label(current_view == WorkspaceView::Scanner, "Scanner")
                        .clicked()
                    {
                        next_view = WorkspaceView::Scanner;
                    }
                    if ui
                        .selectable_label(
                            current_view == WorkspaceView::Jobs,
                            format!("Jobs ({})", ext_jobs.len()),
                        )
                        .clicked()
                    {
                        next_view = WorkspaceView::Jobs;
                    }
                }

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if icon_only_button(ui, Icon::Close, text_muted(ui), "Disable extension & hide tab").clicked() {
                        disable_now = true;
                    }
                    if icon_button(
                        ui,
                        Icon::Settings,
                        "Manage",
                        None,
                        ui.visuals().text_color(),
                        "Open in Extensions Manager",
                    )
                    .clicked()
                    {
                        open_manager = true;
                    }
                    if icon_button(
                        ui,
                        Icon::Decoder,
                        "Edit Code",
                        None,
                        ui.visuals().text_color(),
                        "Edit manifest.json and extension.js live",
                    )
                    .clicked()
                    {
                        open_editor = true;
                    }
                    if ui
                        .small_button("Extension Logs")
                        .on_hover_text("Inspect raw HTTP flows emitted by extensions")
                        .clicked()
                    {
                        open_logging = true;
                    }
                });
            });
        });

    if next_view != current_view {
        app.extension_workspaces.get_mut(extension_id).view = next_view;
    }
    if disable_now {
        if let Ok(_) = app.engine.extension_set_enabled(extension_id, false) {
            app.extensions_state.refresh(&app.engine);
            app.sync_extension_tabs();
            app.tab = MainTab::Extensions;
            app.notify(format!("Disabled '{}'.", ext.manifest.name));
        }
        return;
    }
    if open_manager {
        app.extensions_state.selected_extension = Some(extension_id.into());
        app.extensions_state.subtab = crate::tabs::extensions::ExtensionManagerSubTab::Installed;
        app.tab = MainTab::Extensions;
        return;
    }
    if open_editor {
        app.extensions_state.selected_extension = Some(extension_id.into());
        app.extensions_state.edit_extension(&app.engine, extension_id);
        app.extensions_state.subtab = crate::tabs::extensions::ExtensionManagerSubTab::Develop;
        app.tab = MainTab::Extensions;
        return;
    }
    if open_logging {
        app.extension_logging_state.refresh(&app.engine);
        app.tab = MainTab::ExtensionLogging;
        return;
    }

    match next_view {
        WorkspaceView::CustomUi if ext.capabilities.custom_ui => {
            show_declarative_ui(app, ctx, &ext, tab_id);
        }
        _ => {
            show_active_scanner_workspace(app, ctx, &ext, &ext_jobs, next_view == WorkspaceView::Jobs);
        }
    }
}

fn show_declarative_ui(app: &mut VexorApp, ctx: &Context, ext: &ExtensionInfo, tab_id: &str) {
    let snapshot = app.engine.extension_render_ui(&ext.manifest.id, tab_id);
    let mut actions: Vec<PendingUiAction> = Vec::new();
    let mut quick_repeater: Option<(String, Target, String)> = None;

    egui::CentralPanel::default().show(ctx, |ui| {
        let Some(snap) = snapshot else {
            ui.centered_and_justified(|ui| {
                ui.label(RichText::new("Extension did not return a UI view.").color(text_muted(ui)));
            });
            return;
        };

        if let Some(err) = &snap.error {
            egui::Frame::none()
                .fill(Color32::from_rgba_unmultiplied(RED.r(), RED.g(), RED.b(), 25))
                .stroke(egui::Stroke::new(1.0_f32, RED))
                .rounding(egui::Rounding::same(6.0))
                .inner_margin(egui::Margin::same(10.0))
                .show(ui, |ui| {
                    ui.colored_label(RED, format!("renderUi error: {err}"));
                });
            return;
        }

        ScrollArea::vertical()
            .id_salt(format!("ext_decl_ui_{}_{tab_id}", ext.manifest.id))
            .show(ui, |ui| {
                if !snap.subtitle.is_empty() {
                    ui.label(RichText::new(&snap.subtitle).small().color(text_muted(ui)));
                    ui.add_space(8.0);
                }
                let inputs = &mut app.extension_workspaces.get_mut(&ext.manifest.id).ui_inputs;
                for (idx, block) in snap.blocks.iter().enumerate() {
                    render_declarative_block(
                        ui,
                        block,
                        &format!("{}_{tab_id}_{idx}", ext.manifest.id),
                        inputs,
                        &mut actions,
                        &mut quick_repeater,
                    );
                    ui.add_space(6.0);
                }
            });
    });

    if let Some((name, target, raw_request)) = quick_repeater {
        let mut tab = app.engine.repeater_new_tab(Some(name));
        tab.target = target;
        tab.request_raw = raw_request;
        let _ = app.engine.repeater_update_tab(tab);
        app.repeater_state.sync_from_engine(&app.engine);
        app.tab = MainTab::Repeater;
        app.notify("Sent to Repeater.");
    }

    for act in actions {
        if let Err(err) = app
            .engine
            .extension_ui_action(&ext.manifest.id, tab_id, &act.action, act.payload)
        {
            app.notify(format!("Extension action error: {err:#}"));
        } else {
            app.extensions_state.refresh(&app.engine);
        }
    }
}

fn level_color(ui: &Ui, level: &str) -> Color32 {
    match level {
        "error" | "critical" | "high" | "danger" => RED,
        "warn" | "warning" | "medium" => AMBER,
        "success" | "ok" | "pass" => GREEN,
        "info" | "accent" => ACCENT_CYAN,
        _ => text_muted(ui),
    }
}

fn render_declarative_block(
    ui: &mut Ui,
    block: &Value,
    salt: &str,
    inputs: &mut HashMap<String, String>,
    actions: &mut Vec<PendingUiAction>,
    quick_repeater: &mut Option<(String, Target, String)>,
) {
    let btype = block.get("type").and_then(Value::as_str).unwrap_or("text");
    match btype {
        "heading" => {
            if let Some(t) = block.get("text").and_then(Value::as_str) {
                ui.heading(t);
            }
        }
        "text" => {
            if let Some(t) = block.get("text").and_then(Value::as_str) {
                let mut rt = RichText::new(t);
                if block.get("muted").and_then(Value::as_bool) == Some(true) {
                    rt = rt.color(text_muted(ui));
                }
                if block.get("strong").and_then(Value::as_bool) == Some(true) {
                    rt = rt.strong();
                }
                if block.get("monospace").and_then(Value::as_bool) == Some(true) {
                    rt = rt.monospace();
                }
                ui.label(rt);
            }
        }
        "divider" => {
            ui.separator();
        }
        "status" => {
            let label = block.get("label").and_then(Value::as_str).unwrap_or("INFO");
            let level = block.get("level").and_then(Value::as_str).unwrap_or("info");
            let detail = block.get("detail").and_then(Value::as_str).unwrap_or("");
            ui.horizontal_wrapped(|ui| {
                pill(ui, label, level_color(ui, level));
                if !detail.is_empty() {
                    ui.label(detail);
                }
            });
        }
        "toolbar" | "row" => {
            if let Some(items) = block.get("items").and_then(Value::as_array) {
                ui.horizontal_wrapped(|ui| {
                    for (i, item) in items.iter().enumerate() {
                        render_inline_item(ui, item, &format!("{salt}_i{i}"), inputs, actions);
                    }
                });
            }
        }
        "metrics" => {
            if let Some(items) = block.get("items").and_then(Value::as_array) {
                let border = ui.visuals().widgets.noninteractive.bg_stroke.color;
                let fill = ui.visuals().widgets.inactive.bg_fill;
                ui.horizontal_wrapped(|ui| {
                    for item in items {
                        let label = item.get("label").and_then(Value::as_str).unwrap_or("");
                        let value = item.get("value").and_then(Value::as_str).unwrap_or("-");
                        let level = item.get("level").and_then(Value::as_str).unwrap_or("neutral");
                        let col = if level == "neutral" {
                            ui.visuals().text_color()
                        } else {
                            level_color(ui, level)
                        };
                        egui::Frame::none()
                            .fill(fill)
                            .stroke(egui::Stroke::new(1.0_f32, border))
                            .rounding(egui::Rounding::same(8.0))
                            .inner_margin(egui::Margin::symmetric(14.0, 8.0))
                            .show(ui, |ui| {
                                ui.vertical(|ui| {
                                    ui.label(RichText::new(label).small().color(text_muted(ui)));
                                    ui.label(RichText::new(value).size(18.0).strong().color(col));
                                });
                            });
                    }
                });
            }
        }
        "card" | "section" => {
            let border = ui.visuals().widgets.noninteractive.bg_stroke.color;
            let fill = ui.visuals().widgets.inactive.bg_fill;
            egui::Frame::none()
                .fill(fill)
                .stroke(egui::Stroke::new(1.0_f32, border))
                .rounding(egui::Rounding::same(8.0))
                .inner_margin(egui::Margin::same(12.0))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    if let Some(title) = block.get("title").and_then(Value::as_str) {
                        ui.label(RichText::new(title).strong().size(13.5));
                        ui.add_space(4.0);
                    }
                    if let Some(children) = block.get("blocks").and_then(Value::as_array) {
                        for (i, child) in children.iter().enumerate() {
                            render_declarative_block(
                                ui,
                                child,
                                &format!("{salt}_c{i}"),
                                inputs,
                                actions,
                                quick_repeater,
                            );
                            ui.add_space(4.0);
                        }
                    }
                });
        }
        "columns" => {
            if let Some(cols) = block.get("columns").and_then(Value::as_array) {
                let n = cols.len().clamp(1, 4);
                ui.columns(n, |columns| {
                    for (ci, col_blocks) in cols.iter().take(n).enumerate() {
                        if let Some(arr) = col_blocks.as_array() {
                            for (bi, child) in arr.iter().enumerate() {
                                render_declarative_block(
                                    &mut columns[ci],
                                    child,
                                    &format!("{salt}_col{ci}_{bi}"),
                                    inputs,
                                    actions,
                                    quick_repeater,
                                );
                                columns[ci].add_space(4.0);
                            }
                        }
                    }
                });
            }
        }
        "input" => {
            let id = block.get("id").and_then(Value::as_str).unwrap_or(salt);
            let label = block.get("label").and_then(Value::as_str).unwrap_or("");
            let server_val = block.get("value").and_then(Value::as_str).unwrap_or("");
            let placeholder = block.get("placeholder").and_then(Value::as_str).unwrap_or("");
            if !label.is_empty() {
                ui.label(RichText::new(label).strong());
            }
            let buf = inputs
                .entry(id.to_string())
                .or_insert_with(|| server_val.to_string());
            let mut te = TextEdit::singleline(buf)
                .desired_width(f32::INFINITY)
                .hint_text(placeholder);
            if block.get("monospace").and_then(Value::as_bool) == Some(true) {
                te = te.font(egui::TextStyle::Monospace);
            }
            let resp = ui.add(te);
            if !resp.has_focus() && buf.as_str() != server_val {
                *buf = server_val.to_string();
            }
            if resp.changed() {
                actions.push(PendingUiAction {
                    action: id.to_string(),
                    payload: json!({ "value": buf.clone() }),
                });
            }
        }
        "multiline" | "code_input" => {
            let id = block.get("id").and_then(Value::as_str).unwrap_or(salt);
            let label = block.get("label").and_then(Value::as_str).unwrap_or("");
            let server_val = block.get("value").and_then(Value::as_str).unwrap_or("");
            let rows = block.get("rows").and_then(Value::as_u64).unwrap_or(6) as usize;
            if !label.is_empty() {
                ui.label(RichText::new(label).strong());
            }
            let buf = inputs
                .entry(id.to_string())
                .or_insert_with(|| server_val.to_string());
            let mut te = TextEdit::multiline(buf)
                .desired_width(f32::INFINITY)
                .desired_rows(rows);
            if btype == "code_input" || block.get("monospace").and_then(Value::as_bool) == Some(true)
            {
                te = te.font(egui::TextStyle::Monospace).code_editor();
            }
            let resp = ui.add(te);
            if !resp.has_focus() && buf.as_str() != server_val {
                *buf = server_val.to_string();
            }
            if resp.changed() {
                actions.push(PendingUiAction {
                    action: id.to_string(),
                    payload: json!({ "value": buf.clone() }),
                });
            }
        }
        "checkbox" => {
            let id = block.get("id").and_then(Value::as_str).unwrap_or(salt);
            let label = block.get("label").and_then(Value::as_str).unwrap_or(id);
            let mut checked = block.get("value").and_then(Value::as_bool).unwrap_or(false);
            if ui.checkbox(&mut checked, label).changed() {
                actions.push(PendingUiAction {
                    action: id.to_string(),
                    payload: json!({ "value": checked }),
                });
            }
        }
        "button" => {
            render_inline_item(ui, block, salt, inputs, actions);
        }
        "key_values" => {
            if let Some(title) = block.get("title").and_then(Value::as_str) {
                ui.label(RichText::new(title).strong());
            }
            if let Some(items) = block.get("items").and_then(Value::as_array) {
                egui::Grid::new(format!("ext_kv_{salt}"))
                    .num_columns(2)
                    .striped(true)
                    .spacing([14.0, 4.0])
                    .show(ui, |ui| {
                        for item in items {
                            let k = item.get("key").and_then(Value::as_str).unwrap_or("");
                            let v = item.get("value").and_then(Value::as_str).unwrap_or("");
                            ui.label(RichText::new(k).strong().color(text_muted(ui)));
                            ui.label(RichText::new(v).monospace());
                            ui.end_row();
                        }
                    });
            }
        }
        "code" => {
            if let Some(title) = block.get("title").and_then(Value::as_str) {
                ui.label(RichText::new(title).strong());
            }
            let mut content = block
                .get("content")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let rows = content.lines().count().clamp(2, 14);
            ui.add(
                TextEdit::multiline(&mut content)
                    .desired_width(f32::INFINITY)
                    .desired_rows(rows)
                    .font(egui::TextStyle::Monospace),
            );
        }
        "request_response" => {
            if let Some(title) = block.get("title").and_then(Value::as_str) {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(title).strong());
                    if let (Some(req), Some(t_val)) = (
                        block.get("request").and_then(Value::as_str),
                        block.get("target"),
                    ) {
                        if let Ok(target) = serde_json::from_value::<Target>(t_val.clone()) {
                            if ui.small_button("Send to Repeater").clicked() {
                                *quick_repeater = Some((title.to_string(), target, req.to_string()));
                            }
                        }
                    }
                });
            }
            ui.columns(2, |cols| {
                cols[0].label(RichText::new("Request").small().strong().color(text_muted(&cols[0])));
                let mut req = block
                    .get("request")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                cols[0].add(
                    TextEdit::multiline(&mut req)
                        .desired_width(f32::INFINITY)
                        .desired_rows(10)
                        .font(egui::TextStyle::Monospace),
                );
                cols[1].label(RichText::new("Response").small().strong().color(text_muted(&cols[1])));
                let mut resp = block
                    .get("response")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                cols[1].add(
                    TextEdit::multiline(&mut resp)
                        .desired_width(f32::INFINITY)
                        .desired_rows(10)
                        .font(egui::TextStyle::Monospace),
                );
            });
        }
        "table" => {
            if let Some(title) = block.get("title").and_then(Value::as_str) {
                ui.label(RichText::new(title).strong());
            }
            let columns: Vec<String> = block
                .get("columns")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default();
            let rows = block
                .get("rows")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let row_action = block.get("action").and_then(Value::as_str);

            if columns.is_empty() {
                return;
            }
            if rows.is_empty() {
                ui.label(RichText::new("No rows yet.").small().color(text_muted(ui)));
                return;
            }
            ScrollArea::horizontal()
                .id_salt(format!("ext_tbl_h_{salt}"))
                .show(ui, |ui| {
                    egui::Grid::new(format!("ext_tbl_{salt}"))
                        .num_columns(columns.len())
                        .striped(true)
                        .spacing([12.0, 5.0])
                        .show(ui, |ui| {
                            for col in &columns {
                                ui.strong(col);
                            }
                            ui.end_row();
                            for (r_idx, row) in rows.iter().enumerate() {
                                let (row_id, selected, cells): (Option<&str>, bool, Vec<&Value>) =
                                    if let Some(arr) = row.as_array() {
                                        (None, false, arr.iter().collect())
                                    } else if let Some(obj) = row.as_object() {
                                        let id = obj.get("id").and_then(Value::as_str);
                                        let sel = obj
                                            .get("selected")
                                            .and_then(Value::as_bool)
                                            .unwrap_or(false);
                                        let c = obj
                                            .get("cells")
                                            .and_then(Value::as_array)
                                            .map(|a| a.iter().collect())
                                            .unwrap_or_default();
                                        (id, sel, c)
                                    } else {
                                        continue;
                                    };
                                let mut clicked = false;
                                for (c_idx, cell) in cells.iter().enumerate() {
                                    if let Some(text) = cell.as_str() {
                                        if c_idx == 0 && row_action.is_some() {
                                            if ui.selectable_label(selected, text).clicked() {
                                                clicked = true;
                                            }
                                        } else {
                                            let r = ui.label(RichText::new(text).monospace());
                                            if row_action.is_some() && r.clicked() {
                                                clicked = true;
                                            }
                                        }
                                    } else if let Some(obj) = cell.as_object() {
                                        let text =
                                            obj.get("text").and_then(Value::as_str).unwrap_or("");
                                        let level =
                                            obj.get("level").and_then(Value::as_str).unwrap_or("neutral");
                                        if c_idx == 0 && row_action.is_some() {
                                            if ui
                                                .selectable_label(
                                                    selected,
                                                    RichText::new(text).strong().color(level_color(ui, level)),
                                                )
                                                .clicked()
                                            {
                                                clicked = true;
                                            }
                                        } else {
                                            mini_badge(ui, text, level_color(ui, level));
                                        }
                                    } else {
                                        ui.label(cell.to_string());
                                    }
                                }
                                if clicked {
                                    if let Some(act_name) = row_action {
                                        actions.push(PendingUiAction {
                                            action: act_name.to_string(),
                                            payload: json!({
                                                "row_index": r_idx,
                                                "row_id": row_id,
                                                "id": row_id
                                            }),
                                        });
                                    }
                                }
                                ui.end_row();
                            }
                        });
                });
        }
        _ => {}
    }
}

fn render_inline_item(
    ui: &mut Ui,
    item: &Value,
    salt: &str,
    inputs: &mut HashMap<String, String>,
    actions: &mut Vec<PendingUiAction>,
) {
    let itype = item.get("type").and_then(Value::as_str).unwrap_or("button");
    match itype {
        "status" => {
            let label = item.get("label").and_then(Value::as_str).unwrap_or("INFO");
            let level = item.get("level").and_then(Value::as_str).unwrap_or("info");
            pill(ui, label, level_color(ui, level));
        }
        "checkbox" => {
            let id = item.get("id").and_then(Value::as_str).unwrap_or(salt);
            let label = item.get("label").and_then(Value::as_str).unwrap_or(id);
            let mut checked = item.get("value").and_then(Value::as_bool).unwrap_or(false);
            if ui.checkbox(&mut checked, label).changed() {
                actions.push(PendingUiAction {
                    action: id.to_string(),
                    payload: json!({ "value": checked }),
                });
            }
        }
        "input" => {
            let id = item.get("id").and_then(Value::as_str).unwrap_or(salt);
            let server_val = item.get("value").and_then(Value::as_str).unwrap_or("");
            let placeholder = item.get("placeholder").and_then(Value::as_str).unwrap_or("");
            let buf = inputs
                .entry(id.to_string())
                .or_insert_with(|| server_val.to_string());
            let resp = ui.add(
                TextEdit::singleline(buf)
                    .hint_text(placeholder)
                    .desired_width(180.0),
            );
            if !resp.has_focus() && buf.as_str() != server_val {
                *buf = server_val.to_string();
            }
            if resp.changed() {
                actions.push(PendingUiAction {
                    action: id.to_string(),
                    payload: json!({ "value": buf.clone() }),
                });
            }
        }
        "button" => {
            let id = item.get("id").and_then(Value::as_str).unwrap_or(salt);
            let label = item.get("label").and_then(Value::as_str).unwrap_or(id);
            let style = item.get("style").and_then(Value::as_str).unwrap_or("secondary");
            let payload = item.get("payload").cloned().unwrap_or_else(|| json!({}));
            let clicked = match style {
                "primary" => {
                    ui.add(
                        egui::Button::new(RichText::new(label).color(Color32::WHITE).strong())
                            .fill(accent(ui)),
                    )
                    .clicked()
                }
                "danger" => {
                    ui.add(
                        egui::Button::new(RichText::new(label).color(Color32::WHITE))
                            .fill(RED),
                    )
                    .clicked()
                }
                _ => ui.button(label).clicked(),
            };
            if clicked {
                actions.push(PendingUiAction {
                    action: id.to_string(),
                    payload,
                });
            }
        }
        "text" => {
            if let Some(t) = item.get("text").and_then(Value::as_str) {
                ui.label(t);
            }
        }
        _ => {}
    }
}

fn show_active_scanner_workspace(
    app: &mut VexorApp,
    ctx: &Context,
    ext: &ExtensionInfo,
    ext_jobs: &[ExtensionJobSnapshot],
    jobs_only: bool,
) {
    let ext_id = ext.manifest.id.clone();
    let mut start = false;
    let mut import_from_proxy = false;

    if !jobs_only {
        egui::TopBottomPanel::top(format!("ext_scan_setup_{ext_id}"))
            .resizable(true)
            .default_height(340.0)
            .max_height(560.0)
            .show(ctx, |ui| {
                ui.label(RichText::new(&ext.manifest.description).color(text_muted(ui)));
                ui.separator();
                let ws = app.extension_workspaces.get_mut(&ext_id);
                ui.columns(2, |columns| {
                    ScrollArea::vertical()
                        .id_salt(format!("ext_req_ed_{ext_id}"))
                        .show(&mut columns[0], |ui| {
                            ui.horizontal(|ui| {
                                ui.strong("Target");
                                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                    if ui
                                        .small_button("Import from Proxy")
                                        .on_hover_text("Load the currently selected flow from Proxy HTTP History")
                                        .clicked()
                                    {
                                        import_from_proxy = true;
                                    }
                                });
                            });
                            ui.add(
                                TextEdit::singleline(&mut ws.target)
                                    .desired_width(f32::INFINITY)
                                    .font(egui::TextStyle::Monospace),
                            );
                            ui.add_space(6.0);
                            ui.strong("Base raw request");
                            ui.add(
                                TextEdit::multiline(&mut ws.raw_request)
                                    .desired_width(f32::INFINITY)
                                    .desired_rows(9)
                                    .font(egui::TextStyle::Monospace)
                                    .code_editor(),
                            );
                            ui.add_space(4.0);
                            if icon_button(
                                ui,
                                Icon::Sparkles,
                                "Start active scan",
                                Some(accent(ui)),
                                Color32::WHITE,
                                "Run this extension against the selected target",
                            )
                            .clicked()
                            {
                                start = true;
                            }
                        });

                    ScrollArea::vertical()
                        .id_salt(format!("ext_cfg_ed_{ext_id}"))
                        .show(&mut columns[1], |ui| {
                            ui.strong("Configuration");
                            if !ext.manifest.operations.is_empty() {
                                let mut operation = ws.selected_operation.clone().or_else(|| {
                                    ext.manifest.operations.first().map(|o| o.id.clone())
                                });
                                egui::ComboBox::from_id_salt(format!("ext_op_{ext_id}"))
                                    .selected_text(operation.as_deref().unwrap_or("Default"))
                                    .width(ui.available_width())
                                    .show_ui(ui, |ui| {
                                        for available in &ext.manifest.operations {
                                            if ui
                                                .selectable_label(
                                                    operation.as_deref() == Some(available.id.as_str()),
                                                    &available.id,
                                                )
                                                .on_hover_text(&available.description)
                                                .clicked()
                                            {
                                                operation = Some(available.id.clone());
                                            }
                                        }
                                    });
                                if operation != ws.selected_operation {
                                    ws.selected_operation = operation;
                                    ws.reset_config(ext);
                                }
                            }
                            show_config_schema(ui, &ext.manifest.config_schema, &mut ws.config);
                            if !ws.config_json_editing && ws.config_json_error.is_none() {
                                ws.config_json = serde_json::to_string_pretty(&ws.config)
                                    .unwrap_or_else(|_| "{}".into());
                            }
                            ui.collapsing("Advanced JSON", |ui| {
                                let response = ui.add(
                                    TextEdit::multiline(&mut ws.config_json)
                                        .desired_width(f32::INFINITY)
                                        .desired_rows(6)
                                        .font(egui::TextStyle::Monospace)
                                        .code_editor(),
                                );
                                if response.gained_focus() {
                                    ws.config_json_editing = true;
                                }
                                if response.changed() {
                                    match serde_json::from_str::<Value>(&ws.config_json) {
                                        Ok(config) => {
                                            ws.config = config;
                                            ws.config_json_error = None;
                                        }
                                        Err(error) => ws.config_json_error = Some(error.to_string()),
                                    }
                                }
                                if response.lost_focus() {
                                    ws.config_json_editing = false;
                                }
                                if let Some(error) = &ws.config_json_error {
                                    ui.colored_label(RED, format!("Invalid JSON: {error}"));
                                }
                            });
                        });
                });
            });
    }

    if import_from_proxy {
        if let Some(flow_id) = app.proxy_state.selected_flow_id {
            if let Ok(Some(flow)) = app.engine.get_flow(flow_id) {
                let target = Target::new(
                    flow.request.host.clone(),
                    flow.request.port,
                    flow.request.scheme.eq_ignore_ascii_case("https"),
                );
                let raw = String::from_utf8_lossy(&flow.request.to_raw()).into_owned();
                app.extension_workspaces
                    .get_mut(&ext_id)
                    .load_flow(ext, None, target.url_base(), raw);
                app.notify(format!("Loaded flow #{flow_id} into {}.", ext.manifest.name));
            }
        } else {
            app.notify("Select a flow in Proxy HTTP History first.");
        }
    }

    if start {
        let ws = app.extension_workspaces.get_mut(&ext_id);
        if ws.config_json_error.is_some() {
            app.notify("Fix invalid JSON configuration before starting.");
        } else {
            match Target::parse(&ws.target) {
                Ok(target) => {
                    let req = ExtensionRunRequest {
                        extension_id: ext_id.clone(),
                        target,
                        raw_request: ws.raw_request.clone(),
                        operation: ws.selected_operation.clone(),
                        config: ws.config.clone(),
                    };
                    match app.engine.extension_start(req) {
                        Ok(job) => {
                            ws.selected_job = Some(job.id);
                            ws.selected_exchange = None;
                            ws.selected_custom_tab = None;
                            app.extensions_state.refresh(&app.engine);
                            app.notify(format!("{} scan started.", ext.manifest.name));
                        }
                        Err(error) => app.notify(format!("Could not start scan: {error:#}")),
                    }
                }
                Err(error) => app.notify(format!("Invalid target: {error:#}")),
            }
        }
    }

    let selected_job_id = {
        let ws = app.extension_workspaces.get_mut(&ext_id);
        if ws
            .selected_job
            .as_ref()
            .map(|id| !ext_jobs.iter().any(|j| &j.id == id))
            .unwrap_or(true)
        {
            ws.selected_job = ext_jobs.first().map(|j| j.id.clone());
        }
        ws.selected_job.clone()
    };
    let selected_job = ext_jobs
        .iter()
        .find(|j| Some(&j.id) == selected_job_id.as_ref())
        .cloned();

    let mut open_findings = false;
    egui::TopBottomPanel::top(format!("ext_jobs_bar_{ext_id}")).show(ctx, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.strong("Job");
            let mut picked = selected_job_id.clone();
            egui::ComboBox::from_id_salt(format!("ext_job_sel_{ext_id}"))
                .selected_text(
                    selected_job
                        .as_ref()
                        .map(|j| format!("{} · {:?}", short_id(&j.id), j.state))
                        .unwrap_or_else(|| "No jobs yet".into()),
                )
                .width(240.0)
                .show_ui(ui, |ui| {
                    for job in ext_jobs {
                        ui.selectable_value(
                            &mut picked,
                            Some(job.id.clone()),
                            format!("{} · {:?} · {}", short_id(&job.id), job.state, job.target.url_base()),
                        );
                    }
                });
            if picked != selected_job_id {
                let ws = app.extension_workspaces.get_mut(&ext_id);
                ws.selected_job = picked;
                ws.selected_exchange = None;
                ws.selected_custom_tab = None;
            }

            if let Some(job) = &selected_job {
                let (label, color) = match job.state {
                    ExtensionJobState::Running => ("RUNNING", ACCENT_CYAN),
                    ExtensionJobState::Completed => ("COMPLETED", GREEN),
                    ExtensionJobState::Failed => ("FAILED", RED),
                    ExtensionJobState::Cancelled => ("CANCELLED", AMBER),
                };
                pill(ui, label, color);
                if job.state == ExtensionJobState::Running
                    && icon_only_button(ui, Icon::Stop, RED, "Cancel running job").clicked()
                {
                    app.engine.extension_cancel(&job.id);
                }
                if !job.finding_ids.is_empty()
                    && ui
                        .button(format!("{} Finding(s)", job.finding_ids.len()))
                        .clicked()
                {
                    open_findings = true;
                }
                if !job.custom_tabs.is_empty() {
                    ui.separator();
                    let ws = app.extension_workspaces.get_mut(&ext_id);
                    if ui
                        .selectable_label(ws.selected_custom_tab.is_none(), "Exchanges")
                        .clicked()
                    {
                        ws.selected_custom_tab = None;
                    }
                    for ct in &job.custom_tabs {
                        if ui
                            .selectable_label(
                                ws.selected_custom_tab.as_deref() == Some(ct.id.as_str()),
                                &ct.title,
                            )
                            .clicked()
                        {
                            ws.selected_custom_tab = Some(ct.id.clone());
                        }
                    }
                }
            }
        });
        if let Some(job) = &selected_job {
            let fraction = if job.total_actions == 0 {
                0.0
            } else {
                job.done_actions as f32 / job.total_actions as f32
            };
            ui.add(
                egui::ProgressBar::new(fraction.clamp(0.0, 1.0)).text(format!(
                    "{}/{} actions · {}",
                    job.done_actions,
                    job.total_actions,
                    job.target.url_base()
                )),
            );
            if let Some(err) = &job.error {
                ui.colored_label(RED, err);
            }
        }
    });

    if open_findings {
        app.tab = MainTab::Findings;
    }

    if let Some(job) = selected_job {
        egui::TopBottomPanel::bottom(format!("ext_live_logs_{ext_id}"))
            .resizable(true)
            .default_height(150.0)
            .min_height(80.0)
            .show(ctx, |ui| {
                ui.strong("Live log");
                ScrollArea::vertical()
                    .stick_to_bottom(true)
                    .id_salt(format!("ext_log_scroll_{ext_id}"))
                    .show(ui, |ui| {
                        for log in &job.logs {
                            let color = match log.level.as_str() {
                                "error" => RED,
                                "warn" => AMBER,
                                "debug" => text_muted(ui),
                                _ => ui.visuals().text_color(),
                            };
                            ui.horizontal_wrapped(|ui| {
                                if let Some(action) = &log.action_id {
                                    ui.label(
                                        RichText::new(format!("[{action}]"))
                                            .monospace()
                                            .color(text_muted(ui)),
                                    );
                                }
                                ui.label(RichText::new(&log.message).color(color));
                            });
                        }
                    });
            });

        let custom_tab_id = app
            .extension_workspaces
            .get_mut(&ext_id)
            .selected_custom_tab
            .clone();
        if let Some(ct_id) = custom_tab_id {
            if let Some(tab) = job.custom_tabs.iter().find(|t| t.id == ct_id) {
                let mut dummy_inputs = HashMap::new();
                let mut dummy_actions = Vec::new();
                let mut dummy_rep = None;
                egui::CentralPanel::default().show(ctx, |ui| {
                    ScrollArea::vertical().show(ui, |ui| {
                        ui.heading(&tab.title);
                        for (idx, block) in tab.blocks.iter().enumerate() {
                            render_declarative_block(
                                ui,
                                block,
                                &format!("ct_{ext_id}_{ct_id}_{idx}"),
                                &mut dummy_inputs,
                                &mut dummy_actions,
                                &mut dummy_rep,
                            );
                            ui.add_space(6.0);
                        }
                    });
                });
                return;
            }
        }

        egui::CentralPanel::default().show(ctx, |ui| {
            let rows: Vec<_> = job
                .results
                .iter()
                .flat_map(|res| {
                    res.exchanges.iter().map(move |ex| {
                        (
                            format!("{}:{}", res.action_id, ex.index),
                            res.label.clone(),
                            ex.clone(),
                        )
                    })
                })
                .collect();
            let dark = is_dark(ui);
            let ws = app.extension_workspaces.get_mut(&ext_id);
            ui.columns(2, |cols| {
                TableBuilder::new(&mut cols[0])
                    .striped(true)
                    .resizable(true)
                    .column(Column::initial(170.0))
                    .column(Column::initial(65.0))
                    .column(Column::initial(75.0))
                    .column(Column::initial(70.0))
                    .column(Column::remainder())
                    .header(22.0, |mut header| {
                        for title in ["Action", "Status", "Time", "Bytes", "Note"] {
                            header.col(|ui| {
                                ui.strong(title);
                            });
                        }
                    })
                    .body(|body| {
                        body.rows(22.0, rows.len(), |mut row| {
                            let (key, label, ex) = &rows[row.index()];
                            let selected = ws.selected_exchange.as_deref() == Some(key.as_str());
                            row.set_selected(selected);
                            row.col(|ui| {
                                if ui.selectable_label(selected, label).clicked() {
                                    ws.selected_exchange = Some(key.clone());
                                }
                            });
                            row.col(|ui| {
                                let status = ex.response.as_ref().map(|r| r.status);
                                mini_badge(
                                    ui,
                                    &status
                                        .map(|s| s.to_string())
                                        .unwrap_or_else(|| if ex.timed_out { "T/O".into() } else { "ERR".into() }),
                                    status_color_for(status, dark),
                                );
                            });
                            row.col(|ui| {
                                ui.label(format!("{:.0} ms", ex.elapsed_ms));
                            });
                            row.col(|ui| {
                                ui.label(
                                    ex.response
                                        .as_ref()
                                        .map(|r| r.body_bytes.to_string())
                                        .unwrap_or_else(|| "-".into()),
                                );
                            });
                            row.col(|ui| {
                                ui.label(
                                    ex.error
                                        .as_deref()
                                        .or_else(|| ex.response.as_ref().map(|r| r.reason.as_str()))
                                        .unwrap_or(""),
                                );
                            });
                        });
                    });

                ScrollArea::vertical()
                    .id_salt(format!("ext_ex_detail_{ext_id}"))
                    .show(&mut cols[1], |ui| {
                        if let Some((_, label, ex)) = ws
                            .selected_exchange
                            .as_deref()
                            .and_then(|sel| rows.iter().find(|(k, _, _)| k == sel))
                        {
                            ui.strong(label);
                            ui.label(RichText::new("Request").small().strong().color(text_muted(ui)));
                            let mut req = ex.request.clone();
                            ui.add(
                                TextEdit::multiline(&mut req)
                                    .desired_width(f32::INFINITY)
                                    .desired_rows(10)
                                    .font(egui::TextStyle::Monospace),
                            );
                            if let Some(resp) = &ex.response {
                                ui.add_space(6.0);
                                ui.label(
                                    RichText::new(format!("Response {} {}", resp.status, resp.reason))
                                        .small()
                                        .strong(),
                                );
                                let mut raw = format!(
                                    "{} {} {}\r\n{}\r\n\r\n{}",
                                    resp.http_version,
                                    resp.status,
                                    resp.reason,
                                    resp.headers
                                        .iter()
                                        .map(|(k, v)| format!("{k}: {v}"))
                                        .collect::<Vec<_>>()
                                        .join("\r\n"),
                                    resp.body
                                );
                                ui.add(
                                    TextEdit::multiline(&mut raw)
                                        .desired_width(f32::INFINITY)
                                        .desired_rows(12)
                                        .font(egui::TextStyle::Monospace),
                                );
                            } else if let Some(err) = &ex.error {
                                ui.colored_label(RED, err);
                            }
                        } else {
                            ui.centered_and_justified(|ui| {
                                ui.label(
                                    RichText::new("Select an exchange row to inspect raw request & response.")
                                        .color(text_muted(ui)),
                                );
                            });
                        }
                    });
            });
        });
    } else {
        egui::CentralPanel::default().show(ctx, |ui| {
            ui.centered_and_justified(|ui| {
                ui.label(
                    RichText::new(
                        "Configure a target & raw request above (or right-click any flow in Proxy HTTP History) and start a scan.",
                    )
                    .color(text_muted(ui)),
                );
            });
        });
    }
}

fn short_id(id: &str) -> &str {
    id.get(..8).unwrap_or(id)
}

pub fn merge_json_values(base: &mut Value, overlay: Value) {
    match (base, overlay) {
        (Value::Object(base), Value::Object(overlay)) => {
            for (key, value) in overlay {
                merge_json_values(base.entry(key).or_insert(Value::Null), value);
            }
        }
        (base, overlay) => *base = overlay,
    }
}

pub fn show_config_schema(ui: &mut Ui, schema: &Value, config: &mut Value) {
    let Some(properties) = schema.get("properties").and_then(Value::as_object) else {
        ui.label(
            RichText::new("No form schema declared. Use Advanced JSON below for custom options.")
                .small()
                .color(text_muted(ui)),
        );
        return;
    };
    let Some(config) = config.as_object_mut() else {
        *config = Value::Object(Map::new());
        return;
    };
    for (key, field) in properties {
        let title = field
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or(key)
            .to_string();
        let value = config
            .entry(key.clone())
            .or_insert_with(|| default_for_schema(field));
        match field.get("type").and_then(Value::as_str) {
            Some("boolean") => {
                let mut checked = value.as_bool().unwrap_or(false);
                if ui.checkbox(&mut checked, title).changed() {
                    *value = Value::Bool(checked);
                }
            }
            Some("integer") => {
                let mut number = value.as_i64().unwrap_or(0);
                let minimum = field.get("minimum").and_then(Value::as_i64).unwrap_or(i64::MIN);
                let maximum = field.get("maximum").and_then(Value::as_i64).unwrap_or(i64::MAX);
                ui.horizontal(|ui| {
                    ui.label(title);
                    if ui
                        .add(egui::DragValue::new(&mut number).range(minimum..=maximum))
                        .changed()
                    {
                        *value = Value::from(number);
                    }
                });
            }
            Some("string") => {
                let mut text = value.as_str().unwrap_or("").to_string();
                if let Some(options) = field.get("enum").and_then(Value::as_array) {
                    egui::ComboBox::from_id_salt(format!("ext-cfg-{key}"))
                        .selected_text(&text)
                        .width(ui.available_width())
                        .show_ui(ui, |ui| {
                            for option in options.iter().filter_map(Value::as_str) {
                                if ui.selectable_label(text == option, option).clicked() {
                                    text = option.into();
                                }
                            }
                        });
                    ui.label(RichText::new(title).small().color(text_muted(ui)));
                } else {
                    ui.label(title);
                    ui.add(TextEdit::singleline(&mut text).desired_width(f32::INFINITY));
                }
                *value = Value::String(text);
            }
            Some("array") => show_array_config(ui, &title, field, value),
            _ => {}
        }
        ui.add_space(4.0);
    }
}

fn default_for_schema(schema: &Value) -> Value {
    match schema.get("type").and_then(Value::as_str) {
        Some("boolean") => Value::Bool(false),
        Some("integer") => Value::from(schema.get("minimum").and_then(Value::as_i64).unwrap_or(0)),
        Some("array") => Value::Array(Vec::new()),
        _ => schema
            .get("enum")
            .and_then(Value::as_array)
            .and_then(|values| values.first().cloned())
            .unwrap_or_else(|| Value::String(String::new())),
    }
}

fn show_array_config(ui: &mut Ui, title: &str, schema: &Value, value: &mut Value) {
    let items = schema
        .get("items")
        .cloned()
        .unwrap_or_else(|| Value::Object(Map::new()));
    if !value.is_array() {
        *value = Value::Array(Vec::new());
    }
    let values = value.as_array_mut().expect("array");
    if let Some(options) = items.get("enum").and_then(Value::as_array) {
        ui.collapsing(format!("{title} ({})", values.len()), |ui| {
            ui.horizontal_wrapped(|ui| {
                for option in options.iter().filter_map(Value::as_str) {
                    let mut selected = values.iter().any(|v| v.as_str() == Some(option));
                    if ui.checkbox(&mut selected, option).changed() {
                        if selected {
                            values.push(Value::String(option.into()));
                        } else {
                            values.retain(|v| v.as_str() != Some(option));
                        }
                    }
                }
            });
        });
        return;
    }
    ui.label(title);
    if items.get("type").and_then(Value::as_str) == Some("integer") {
        let mut text = values
            .iter()
            .filter_map(Value::as_i64)
            .map(|v| v.to_string())
            .collect::<Vec<_>>()
            .join(", ");
        if ui
            .add(
                TextEdit::singleline(&mut text)
                    .hint_text("200, 201, 409")
                    .desired_width(f32::INFINITY),
            )
            .changed()
        {
            *values = text
                .split(',')
                .filter_map(|v| v.trim().parse::<i64>().ok())
                .map(Value::from)
                .collect();
        }
    } else {
        let mut text = values
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join("\n");
        if ui
            .add(
                TextEdit::multiline(&mut text)
                    .hint_text("One value per line")
                    .desired_rows(3)
                    .desired_width(f32::INFINITY),
            )
            .changed()
        {
            *values = text
                .lines()
                .filter(|v| !v.trim().is_empty())
                .map(|v| Value::String(v.into()))
                .collect();
        }
    }
}
