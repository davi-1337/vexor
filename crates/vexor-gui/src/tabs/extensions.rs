//! JavaScript extension catalog, schema-driven configuration and active job inspector.

use egui::{Color32, Context, RichText, ScrollArea, TextEdit};
use egui_extras::{Column, TableBuilder};
use serde_json::{Map, Value};
use vexor_core::extension::{
    ExtensionInfo, ExtensionJobSnapshot, ExtensionJobState, ExtensionManifest, ExtensionRunRequest,
    ExtensionSaveRequest,
};
use vexor_core::http_raw::Target;
use vexor_core::VexorEngine;

use crate::app::{MainTab, VexorApp};
use crate::icons::{icon_button, icon_nav_tab, icon_only_button, inline_icon, Icon};
use crate::theme::{
    accent, is_dark, mini_badge, pill, status_color_for, text_muted, ACCENT_CYAN, AMBER, GREEN, RED,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExtensionFilter {
    All,
    Builtin,
    Local,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExtensionSubTab {
    Scanner,
    Jobs,
    SdkDocs,
}

#[derive(Clone, Copy, Debug)]
enum ExtensionTemplate {
    Blank,
    HeaderDiff,
    RaceBurst,
}

pub struct ExtensionsTabState {
    pub extensions: Vec<ExtensionInfo>,
    pub errors: Vec<String>,
    pub jobs: Vec<ExtensionJobSnapshot>,
    pub selected_extension: Option<String>,
    pub selected_operation: Option<String>,
    pub selected_job: Option<String>,
    pub selected_exchange: Option<String>,
    pub search: String,
    pub filter: ExtensionFilter,
    pub subtab: ExtensionSubTab,
    pub target: String,
    pub raw_request: String,
    pub config: Value,
    pub config_json: String,
    pub config_json_editing: bool,
    pub config_json_error: Option<String>,
    pub editor_open: bool,
    pub editor_original: Option<String>,
    pub editor_can_delete: bool,
    pub manifest_draft: String,
    pub source_draft: String,
    pub editor_message: Option<(bool, String)>,
}

impl ExtensionsTabState {
    pub fn new(engine: &VexorEngine) -> Self {
        let mut state = Self {
            extensions: Vec::new(),
            errors: Vec::new(),
            jobs: Vec::new(),
            selected_extension: None,
            selected_operation: None,
            selected_job: None,
            selected_exchange: None,
            search: String::new(),
            filter: ExtensionFilter::All,
            subtab: ExtensionSubTab::Scanner,
            target: "https://example.com".into(),
            raw_request: "POST / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: Vexor/0.1\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 3\r\n\r\nx=y".into(),
            config: Value::Object(Map::new()),
            config_json: "{}".into(),
            config_json_editing: false,
            config_json_error: None,
            editor_open: false,
            editor_original: None,
            editor_can_delete: false,
            manifest_draft: String::new(),
            source_draft: String::new(),
            editor_message: None,
        };
        state.refresh(engine);
        state
    }

    pub fn load_target_and_request(&mut self, target: String, raw_request: String) {
        self.target = target;
        self.raw_request = raw_request;
        self.subtab = ExtensionSubTab::Scanner;
    }

    pub fn prepare_extension_scan(
        &mut self,
        extension_id: &str,
        operation: &str,
        target: String,
        raw_request: String,
    ) {
        self.selected_extension = Some(extension_id.into());
        self.selected_operation = Some(operation.into());
        self.load_target_and_request(target, raw_request);
        self.reset_config();
    }

    fn reset_config(&mut self) {
        let extension = self.selected_extension.as_ref().and_then(|id| {
            self.extensions
                .iter()
                .find(|extension| &extension.manifest.id == id)
        });
        self.config = extension
            .map(|extension| extension.manifest.default_config.clone())
            .unwrap_or_else(|| Value::Object(Map::new()));
        if let Some(operation) = self.selected_operation.as_ref().and_then(|id| {
            extension.and_then(|extension| extension.manifest.operations.iter().find(|operation| &operation.id == id))
        }) {
            merge_json_values(&mut self.config, operation.default_config.clone());
        }
        self.config_json =
            serde_json::to_string_pretty(&self.config).unwrap_or_else(|_| "{}".into());
        self.config_json_error = None;
        self.config_json_editing = false;
    }

    pub fn refresh(&mut self, engine: &VexorEngine) {
        self.extensions = engine.extension_list();
        self.errors = engine.extension_load_errors();
        self.jobs = engine.extension_jobs();
        if self
            .selected_extension
            .as_ref()
            .map(|id| {
                !self
                    .extensions
                    .iter()
                    .any(|extension| &extension.manifest.id == id)
            })
            .unwrap_or(true)
        {
            self.selected_extension = self
                .extensions
                .first()
                .map(|extension| extension.manifest.id.clone());
            self.selected_operation = self
                .extensions
                .first()
                .and_then(|extension| extension.manifest.operations.first())
                .map(|operation| operation.id.clone());
            self.reset_config();
        }
        if self
            .selected_job
            .as_ref()
            .map(|id| !self.jobs.iter().any(|job| &job.id == id))
            .unwrap_or(true)
        {
            self.selected_job = self.jobs.first().map(|job| job.id.clone());
        }
    }

    fn select_extension(&mut self, id: &str) {
        if self.selected_extension.as_deref() == Some(id) {
            return;
        }
        self.selected_extension = Some(id.into());
        self.selected_operation = self
            .extensions
            .iter()
            .find(|extension| extension.manifest.id == id)
            .and_then(|extension| extension.manifest.operations.first())
            .map(|operation| operation.id.clone());
        self.reset_config();
    }

    #[cfg(test)]
    fn new_extension(&mut self) {
        self.new_extension_from_template(ExtensionTemplate::Blank);
    }

    fn new_extension_from_template(&mut self, template: ExtensionTemplate) {
        let (id, name, desc, default_cfg, schema, source) = match template {
            ExtensionTemplate::Blank => (
                "custom-extension",
                "Custom Extension",
                "Custom active Vexor extension",
                serde_json::json!({"timeout_ms": 5000}),
                serde_json::json!({
                    "type": "object",
                    "properties": {
                        "timeout_ms": {"type": "integer", "minimum": 500, "maximum": 30000}
                    }
                }),
                r#"globalThis.VexorExtension = {
  start({ context }) {
    return {
      state: { done: false },
      actions: [{
        id: 'baseline',
        label: 'Baseline',
        mode: 'single',
        request: context.raw_request,
        options: { timeout_ms: context.config.timeout_ms }
      }]
    };
  },
  onResult({ state, result }) {
    const exchange = result.exchanges[0];
    return {
      state: { done: true },
      actions: [],
      logs: [{ level: 'info', message: JSON.stringify(exchange.response || exchange.error) }]
    };
  }
};
"#,
            ),
            ExtensionTemplate::HeaderDiff => (
                "header-differential-probe",
                "Header Differential Probe",
                "Compares baseline response against a custom header mutation (Burp/Caido differential style)",
                serde_json::json!({
                    "header_name": "X-Forwarded-For",
                    "header_value": "127.0.0.1",
                    "timeout_ms": 6000
                }),
                serde_json::json!({
                    "type": "object",
                    "properties": {
                        "header_name": {"type": "string"},
                        "header_value": {"type": "string"},
                        "timeout_ms": {"type": "integer", "minimum": 500, "maximum": 30000}
                    }
                }),
                r#"globalThis.VexorExtension = {
  start({ context }) {
    const { header_name, header_value, timeout_ms } = context.config;
    const mutated = context.raw_request.replace(/\r?\n\r?\n/, `\r\n${header_name}: ${header_value}\r\n\r\n`);
    return {
      state: { baselineStatus: null, baselineLen: null },
      actions: [
        { id: 'baseline', label: 'Baseline', mode: 'single', request: context.raw_request, options: { timeout_ms } },
        { id: 'mutated', label: `Mutated (${header_name})`, mode: 'single', request: mutated, options: { timeout_ms } }
      ]
    };
  },
  onResult({ state, result, context }) {
    const ex = result.exchanges[0];
    if (result.action_id === 'baseline') {
      return {
        state: {
          baselineStatus: ex.response ? ex.response.status : null,
          baselineLen: ex.response ? ex.response.body_len : null
        },
        actions: [],
        logs: [{ level: 'info', message: `Baseline: status=${ex.response?.status} len=${ex.response?.body_len}` }]
      };
    }
    const status = ex.response ? ex.response.status : null;
    const len = ex.response ? ex.response.body_len : null;
    const findings = [];
    if (status !== state.baselineStatus || Math.abs((len || 0) - (state.baselineLen || 0)) > 64) {
      findings.push({
        title: `Header differential on ${context.config.header_name}`,
        severity: 'info',
        description: `Baseline (${state.baselineStatus}, ${state.baselineLen}B) differed from mutated (${status}, ${len}B).`
      });
    }
    return {
      state,
      actions: [],
      findings,
      logs: [{ level: 'info', message: `Mutated: status=${status} len=${len}` }]
    };
  }
};
"#,
            ),
            ExtensionTemplate::RaceBurst => (
                "race-burst-probe",
                "Race Condition Burst",
                "Sends a synchronized parallel burst of identical requests to test concurrency handling",
                serde_json::json!({ "parallel_requests": 8, "timeout_ms": 8000 }),
                serde_json::json!({
                    "type": "object",
                    "properties": {
                        "parallel_requests": {"type": "integer", "minimum": 2, "maximum": 32},
                        "timeout_ms": {"type": "integer", "minimum": 500, "maximum": 30000}
                    }
                }),
                r#"globalThis.VexorExtension = {
  start({ context }) {
    const n = context.config.parallel_requests || 8;
    const requests = Array.from({ length: n }, () => context.raw_request);
    return {
      state: {},
      actions: [{
        id: 'burst',
        label: `Parallel Burst (${n}x)`,
        mode: 'race',
        requests,
        options: { timeout_ms: context.config.timeout_ms }
      }]
    };
  },
  onResult({ state, result }) {
    const okCount = result.exchanges.filter(e => e.response && e.response.status >= 200 && e.response.status < 300).length;
    return {
      state,
      actions: [],
      logs: [{ level: 'info', message: `Burst complete: ${okCount}/${result.exchanges.length} succeeded (2xx)` }]
    };
  }
};
"#,
            ),
        };
        let manifest = ExtensionManifest {
            id: id.into(),
            name: name.into(),
            version: "1.0.0".into(),
            description: desc.into(),
            entry: "extension.js".into(),
            author: String::new(),
            default_config: default_cfg,
            config_schema: schema,
            operations: vec![],
        };
        self.editor_original = None;
        self.editor_can_delete = false;
        self.manifest_draft = serde_json::to_string_pretty(&manifest).unwrap();
        self.source_draft = source.into();
        self.editor_message = None;
        self.editor_open = true;
    }

    fn edit_selected(&mut self, engine: &VexorEngine) {
        let Some(id) = self.selected_extension.clone() else {
            return;
        };
        if let Some(document) = engine.extension_document(&id) {
            self.open_document(document, false);
        }
    }

    fn duplicate_selected(&mut self, engine: &VexorEngine) {
        let Some(id) = self.selected_extension.clone() else {
            return;
        };
        if let Some(document) = engine.extension_document(&id) {
            self.open_document(document, true);
        }
    }

    fn open_document(
        &mut self,
        mut document: vexor_core::extension::ExtensionDocument,
        duplicate: bool,
    ) {
        let original = document.manifest.id.clone();
        if duplicate {
            let suffix = "-copy";
            let base: String = original.chars().take(64 - suffix.len()).collect();
            document.manifest.id = format!("{base}{suffix}");
            document.manifest.name = format!("{} Copy", document.manifest.name);
        }
        self.editor_original = (!duplicate).then_some(original);
        self.editor_can_delete = !duplicate && document.source_path.is_some();
        self.manifest_draft =
            serde_json::to_string_pretty(&document.manifest).unwrap_or_else(|_| "{}".into());
        self.source_draft = document.source;
        self.editor_message = None;
        self.editor_open = true;
    }
}

pub fn show(app: &mut VexorApp, ctx: &Context) {
    let mut reload = false;
    let running_count = app
        .extensions_state
        .jobs
        .iter()
        .filter(|j| j.state == ExtensionJobState::Running)
        .count();

    egui::SidePanel::left("extensions_catalog")
        .default_width(290.0)
        .min_width(240.0)
        .frame(
            egui::Frame::none()
                .fill(ctx.style().visuals.window_fill)
                .inner_margin(egui::Margin::symmetric(12.0, 10.0))
                .stroke(egui::Stroke::new(1.0_f32, ctx.style().visuals.widgets.noninteractive.bg_stroke.color)),
        )
        .show(ctx, |ui| {
            ui.horizontal(|ui| {
                inline_icon(ui, Icon::Sparkles, 16.0, accent(ui));
                ui.heading("Extensions");
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if icon_only_button(ui, Icon::Refresh, ui.visuals().text_color(), "Reload extensions from disk").clicked() {
                        reload = true;
                    }
                    ui.menu_button("+ New", |ui| {
                        ui.label(RichText::new("Extension Templates").small().strong().color(text_muted(ui)));
                        ui.separator();
                        if ui.button("Blank Active Scanner").clicked() {
                            app.extensions_state.new_extension_from_template(ExtensionTemplate::Blank);
                            ui.close_menu();
                        }
                        if ui.button("Header Differential Probe").clicked() {
                            app.extensions_state.new_extension_from_template(ExtensionTemplate::HeaderDiff);
                            ui.close_menu();
                        }
                        if ui.button("Race Condition Burst").clicked() {
                            app.extensions_state.new_extension_from_template(ExtensionTemplate::RaceBurst);
                            ui.close_menu();
                        }
                    });
                });
            });
            ui.label(
                RichText::new("Sandboxed JS plugins · Burp/Caido-style active scanners")
                    .small()
                    .color(text_muted(ui)),
            );
            ui.add_space(6.0);

            // Search bar + filter chips
            ui.horizontal(|ui| {
                inline_icon(ui, Icon::Search, 13.0, text_muted(ui));
                ui.add(
                    TextEdit::singleline(&mut app.extensions_state.search)
                        .hint_text("Filter extensions…")
                        .desired_width(ui.available_width()),
                );
            });
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.selectable_value(&mut app.extensions_state.filter, ExtensionFilter::All, "All");
                ui.selectable_value(&mut app.extensions_state.filter, ExtensionFilter::Builtin, "Built-in");
                ui.selectable_value(&mut app.extensions_state.filter, ExtensionFilter::Local, "Local");
            });
            ui.separator();

            let q = app.extensions_state.search.trim().to_ascii_lowercase();
            let filter = app.extensions_state.filter;
            let accent_col = accent(ui);
            let border_col = ui.visuals().widgets.noninteractive.bg_stroke.color;

            ScrollArea::vertical().show(ui, |ui| {
                let mut shown = 0usize;
                for extension in app.extensions_state.extensions.clone() {
                    let matches_filter = match filter {
                        ExtensionFilter::All => true,
                        ExtensionFilter::Builtin => extension.builtin,
                        ExtensionFilter::Local => !extension.builtin,
                    };
                    let matches_query = q.is_empty()
                        || extension.manifest.name.to_ascii_lowercase().contains(&q)
                        || extension.manifest.id.to_ascii_lowercase().contains(&q)
                        || extension.manifest.description.to_ascii_lowercase().contains(&q);
                    if !matches_filter || !matches_query {
                        continue;
                    }
                    shown += 1;
                    let selected = app.extensions_state.selected_extension.as_deref()
                        == Some(extension.manifest.id.as_str());
                    let ext_running = app
                        .extensions_state
                        .jobs
                        .iter()
                        .filter(|j| j.extension_id == extension.manifest.id && j.state == ExtensionJobState::Running)
                        .count();

                    let card_bg = if selected {
                        Color32::from_rgba_unmultiplied(accent_col.r(), accent_col.g(), accent_col.b(), 24)
                    } else {
                        ui.visuals().widgets.inactive.bg_fill
                    };
                    let card_stroke = if selected { accent_col } else { border_col };

                    let frame_resp = egui::Frame::none()
                        .fill(card_bg)
                        .stroke(egui::Stroke::new(1.0_f32, card_stroke))
                        .rounding(egui::Rounding::same(8.0))
                        .inner_margin(egui::Margin::symmetric(10.0, 8.0))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new(&extension.manifest.name)
                                        .strong()
                                        .color(if selected { accent_col } else { ui.visuals().text_color() }),
                                );
                                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                    if ext_running > 0 {
                                        mini_badge(ui, &format!("{ext_running} RUN"), ACCENT_CYAN);
                                    }
                                    mini_badge(ui, &format!("v{}", extension.manifest.version), text_muted(ui));
                                });
                            });
                            if !extension.manifest.description.is_empty() {
                                let short_desc = if extension.manifest.description.chars().count() > 84 {
                                    let s: String = extension.manifest.description.chars().take(83).collect();
                                    format!("{s}…")
                                } else {
                                    extension.manifest.description.clone()
                                };
                                ui.label(RichText::new(short_desc).small().color(text_muted(ui)));
                            }
                            ui.add_space(3.0);
                            ui.horizontal_wrapped(|ui| {
                                if extension.builtin {
                                    mini_badge(ui, "BUILT-IN", GREEN);
                                } else {
                                    mini_badge(ui, "LOCAL", AMBER);
                                }
                                mini_badge(ui, "ACTIVE JS", ACCENT_CYAN);
                            });
                        })
                        .response
                        .interact(egui::Sense::click());

                    if frame_resp.clicked() {
                        app.extensions_state.select_extension(&extension.manifest.id);
                    }
                    frame_resp.context_menu(|ui| {
                        if ui.button("Edit Source & Manifest").clicked() {
                            app.extensions_state.select_extension(&extension.manifest.id);
                            app.extensions_state.edit_selected(&app.engine);
                            ui.close_menu();
                        }
                        if ui.button("Duplicate Extension").clicked() {
                            app.extensions_state.select_extension(&extension.manifest.id);
                            app.extensions_state.duplicate_selected(&app.engine);
                            ui.close_menu();
                        }
                    });
                    ui.add_space(6.0);
                }

                if shown == 0 {
                    ui.add_space(12.0);
                    ui.label(RichText::new("No extensions match this filter.").small().color(text_muted(ui)));
                }
                for error in &app.extensions_state.errors {
                    ui.colored_label(RED, RichText::new(error).small());
                }
            });
        });
    if reload {
        app.engine.extension_reload();
        app.extensions_state.refresh(&app.engine);
    }

    // Sub-tab navigation bar (Burp Extender / Caido style)
    let jobs_badge = (!app.extensions_state.jobs.is_empty()).then(|| {
        if running_count > 0 {
            format!("{running_count} active")
        } else {
            app.extensions_state.jobs.len().to_string()
        }
    });
    egui::TopBottomPanel::top("extensions_subtabs")
        .frame(
            egui::Frame::none()
                .fill(ctx.style().visuals.window_fill)
                .inner_margin(egui::Margin::symmetric(12.0, 6.0))
                .stroke(egui::Stroke::new(1.0_f32, ctx.style().visuals.widgets.noninteractive.bg_stroke.color)),
        )
        .show(ctx, |ui| {
            ui.horizontal(|ui| {
                if icon_nav_tab(
                    ui,
                    app.extensions_state.subtab == ExtensionSubTab::Scanner,
                    false,
                    Icon::Sparkles,
                    "Scanner & Config",
                    None,
                    "Configure target, base request, and schema options",
                )
                .clicked()
                {
                    app.extensions_state.subtab = ExtensionSubTab::Scanner;
                }
                if icon_nav_tab(
                    ui,
                    app.extensions_state.subtab == ExtensionSubTab::Jobs,
                    false,
                    Icon::History,
                    "Jobs & Results",
                    jobs_badge.as_deref().map(|s| (s, if running_count > 0 { ACCENT_CYAN } else { GREEN })),
                    "Inspect running/completed scans, exchanges, and live logs",
                )
                .clicked()
                {
                    app.extensions_state.subtab = ExtensionSubTab::Jobs;
                }
                if icon_nav_tab(
                    ui,
                    app.extensions_state.subtab == ExtensionSubTab::SdkDocs,
                    false,
                    Icon::Decoder,
                    "API & SDK Docs",
                    None,
                    "JavaScript Extension SDK reference and quickstart",
                )
                .clicked()
                {
                    app.extensions_state.subtab = ExtensionSubTab::SdkDocs;
                }

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if icon_button(ui, Icon::Copy, "Duplicate", None, ui.visuals().text_color(), "Clone selected extension").clicked() {
                        app.extensions_state.duplicate_selected(&app.engine);
                    }
                    if icon_button(ui, Icon::Settings, "Edit Source", None, ui.visuals().text_color(), "Open manifest & JavaScript editor").clicked() {
                        app.extensions_state.edit_selected(&app.engine);
                    }
                });
            });
        });

    let selected_extension = app
        .extensions_state
        .extensions
        .iter()
        .find(|extension| {
            Some(&extension.manifest.id) == app.extensions_state.selected_extension.as_ref()
        })
        .cloned();

    let mut start = false;
    let mut import_from_proxy = false;

    if app.extensions_state.subtab == ExtensionSubTab::SdkDocs {
        egui::CentralPanel::default().show(ctx, |ui| {
            ScrollArea::vertical().show(ui, |ui| {
                ui.heading("Vexor JavaScript Extension SDK");
                ui.label(
                    RichText::new("Write lightweight, sandboxed active scanners & differential probes (inspired by Burp Extender & Caido Workflows).")
                        .color(text_muted(ui)),
                );
                ui.add_space(10.0);
                ui.strong("1. Lifecycle Hooks");
                ui.label(RichText::new("Export globalThis.VexorExtension with start({ context }) and onResult({ state, result, context }).").color(text_muted(ui)));
                ui.add_space(6.0);
                ui.strong("2. Action Modes");
                ui.label(RichText::new("• mode: 'single' — sends one raw HTTP request with full control over line endings & Content-Length.").small());
                ui.label(RichText::new("• mode: 'race'   — fires a synchronized parallel burst of requests (requests: string[]).").small());
                ui.add_space(6.0);
                ui.strong("3. Findings & Logs");
                ui.label(RichText::new("Return findings: [{ title, severity, description, evidence }] to persist directly into the Findings tab, and logs: [{ level, message }] for live output.").small());
                ui.add_space(12.0);
                ui.horizontal(|ui| {
                    if icon_button(ui, Icon::Plus, "Create Blank Extension", Some(accent(ui)), Color32::WHITE, "").clicked() {
                        app.extensions_state.new_extension_from_template(ExtensionTemplate::Blank);
                    }
                    if icon_button(ui, Icon::Sparkles, "Header Differential Template", None, ui.visuals().text_color(), "").clicked() {
                        app.extensions_state.new_extension_from_template(ExtensionTemplate::HeaderDiff);
                    }
                    if icon_button(ui, Icon::Play, "Race Burst Template", None, ui.visuals().text_color(), "").clicked() {
                        app.extensions_state.new_extension_from_template(ExtensionTemplate::RaceBurst);
                    }
                });
            });
        });
        show_editor(app, ctx);
        return;
    }

    if app.extensions_state.subtab == ExtensionSubTab::Scanner {
        egui::TopBottomPanel::top("extension_setup")
            .resizable(true)
            .default_height(350.0)
            .max_height(560.0)
            .show(ctx, |ui| {
                let Some(extension) = selected_extension else {
                    ui.centered_and_justified(|ui| {
                        ui.label("Add an extension under ./extensions/<name>/ with manifest.json and extension.js.");
                    });
                    return;
                };
                ui.horizontal(|ui| {
                    ui.heading(&extension.manifest.name);
                    mini_badge(ui, &extension.manifest.id, ACCENT_CYAN);
                    if !extension.manifest.author.is_empty() {
                        ui.label(RichText::new(format!("by {}", extension.manifest.author)).small().color(text_muted(ui)));
                    }
                });
                ui.label(RichText::new(&extension.manifest.description).color(text_muted(ui)));
                if let Some(path) = &extension.source_path {
                    ui.label(RichText::new(path).small().monospace().color(text_muted(ui)));
                }
                ui.separator();
                ui.columns(2, |columns| {
                    ScrollArea::vertical().id_salt("extension_request_editor").show(&mut columns[0], |ui| {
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
                        ui.add(TextEdit::singleline(&mut app.extensions_state.target).desired_width(f32::INFINITY).font(egui::TextStyle::Monospace));
                        ui.add_space(6.0);
                        ui.strong("Base raw request");
                        ui.add(
                            TextEdit::multiline(&mut app.extensions_state.raw_request)
                                .desired_width(f32::INFINITY)
                                .desired_rows(10)
                                .font(egui::TextStyle::Monospace)
                                .code_editor(),
                        );
                        ui.label(RichText::new("Active testing sends real requests and can change remote state. Use only on authorized targets.").small().color(AMBER));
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
                    ScrollArea::vertical().id_salt("extension_config_editor").show(&mut columns[1], |ui| {
                        ui.strong("Configuration");
                        if !extension.manifest.operations.is_empty() {
                            let mut operation = app.extensions_state.selected_operation.clone().or_else(|| extension.manifest.operations.first().map(|operation| operation.id.clone()));
                            egui::ComboBox::from_id_salt("extension_operation")
                                .selected_text(operation.as_deref().unwrap_or("Default"))
                                .width(ui.available_width())
                                .show_ui(ui, |ui| {
                                    for available in &extension.manifest.operations {
                                        if ui.selectable_label(operation.as_deref() == Some(available.id.as_str()), &available.id).on_hover_text(&available.description).clicked() {
                                            operation = Some(available.id.clone());
                                        }
                                    }
                                });
                            if operation != app.extensions_state.selected_operation {
                                app.extensions_state.selected_operation = operation;
                                app.extensions_state.reset_config();
                            }
                        }
                        show_config_schema(ui, &extension.manifest.config_schema, &mut app.extensions_state.config);
                        show_advanced_config(ui, &mut app.extensions_state);
                    });
                });
            });
    }

    if import_from_proxy {
        if let Some(flow_id) = app.proxy_state.selected_flow_id {
            app.send_flow_to_extension(flow_id);
        } else {
            app.notify("Select a flow in Proxy HTTP History first.");
        }
    }

    if start && app.extensions_state.config_json_error.is_some() {
        app.toast = Some("Fix the advanced JSON configuration before starting.".into());
        start = false;
    }
    if start {
        match Target::parse(&app.extensions_state.target) {
            Ok(target) => {
                let request = ExtensionRunRequest {
                    extension_id: app
                        .extensions_state
                        .selected_extension
                        .clone()
                        .unwrap_or_default(),
                    target,
                    raw_request: app.extensions_state.raw_request.clone(),
                    operation: app.extensions_state.selected_operation.clone(),
                    config: app.extensions_state.config.clone(),
                };
                match app.engine.extension_start(request) {
                    Ok(job) => {
                        app.extensions_state.selected_job = Some(job.id);
                        app.extensions_state.selected_exchange = None;
                        app.extensions_state.refresh(&app.engine);
                        app.notify("Active extension scan started.");
                    }
                    Err(error) => app.toast = Some(format!("Could not start extension: {error:#}")),
                }
            }
            Err(error) => app.toast = Some(format!("Invalid target: {error:#}")),
        }
    }

    let selected_job = app
        .extensions_state
        .jobs
        .iter()
        .find(|job| Some(&job.id) == app.extensions_state.selected_job.as_ref())
        .cloned();
    let mut open_findings = false;
    egui::TopBottomPanel::top("extension_jobs_bar").show(ctx, |ui| {
        ui.horizontal(|ui| {
            ui.strong("Job");
            let mut selected = app.extensions_state.selected_job.clone();
            egui::ComboBox::from_id_salt("extension_job_selector")
                .selected_text(
                    selected_job
                        .as_ref()
                        .map(|job| format!("{} · {}", job.extension_name, short_id(&job.id)))
                        .unwrap_or_else(|| "No jobs".into()),
                )
                .width(280.0)
                .show_ui(ui, |ui| {
                    for job in &app.extensions_state.jobs {
                        ui.selectable_value(
                            &mut selected,
                            Some(job.id.clone()),
                            format!(
                                "{} · {} · {:?}",
                                job.extension_name,
                                short_id(&job.id),
                                job.state
                            ),
                        );
                    }
                });
            if selected != app.extensions_state.selected_job {
                app.extensions_state.selected_job = selected;
                app.extensions_state.selected_exchange = None;
            }
            if let Some(job) = &selected_job {
                let (label, color) = match job.state {
                    ExtensionJobState::Running => ("RUNNING", ACCENT_CYAN),
                    ExtensionJobState::Completed => ("COMPLETED", GREEN),
                    ExtensionJobState::Failed => ("FAILED", RED),
                    ExtensionJobState::Cancelled => ("CANCELLED", AMBER),
                };
                pill(ui, label, color);
                if job.state == ExtensionJobState::Running {
                    if icon_only_button(ui, Icon::Stop, RED, "Cancel running job").clicked() {
                        app.engine.extension_cancel(&job.id);
                    }
                }
                if !job.finding_ids.is_empty()
                    && ui
                        .button(format!("{} Finding(s)", job.finding_ids.len()))
                        .clicked()
                {
                    open_findings = true;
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
            if let Some(error) = &job.error {
                ui.colored_label(RED, error);
            }
        }
    });
    if open_findings {
        app.tab = MainTab::Findings;
    }

    if let Some(job) = selected_job.clone() {
        egui::TopBottomPanel::bottom("extension_live_logs")
            .resizable(true)
            .default_height(190.0)
            .min_height(100.0)
            .show(ctx, |ui| {
                ui.strong("Live log");
                ScrollArea::vertical().stick_to_bottom(true).show(ui, |ui| {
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

        egui::CentralPanel::default().show(ctx, |ui| {
            ui.columns(2, |columns| {
                let rows: Vec<_> = job
                    .results
                    .iter()
                    .flat_map(|result| {
                        result
                            .exchanges
                            .iter()
                            .map(move |exchange| (result, exchange))
                    })
                    .collect();
                TableBuilder::new(&mut columns[0])
                    .striped(true)
                    .resizable(true)
                    .column(Column::initial(170.0))
                    .column(Column::initial(38.0))
                    .column(Column::initial(65.0))
                    .column(Column::initial(65.0))
                    .column(Column::initial(75.0))
                    .column(Column::remainder())
                    .header(23.0, |mut header| {
                        for title in ["Action", "#", "Status", "Bytes", "Time", "Evidence"] {
                            header.col(|ui| {
                                ui.strong(title);
                            });
                        }
                    })
                    .body(|body| {
                        body.rows(23.0, rows.len(), |mut row| {
                            let (result, exchange) = rows[row.index()];
                            let key = format!("{}:{}", result.action_id, exchange.index);
                            let selected = app.extensions_state.selected_exchange.as_deref()
                                == Some(key.as_str());
                            row.set_selected(selected);
                            row.col(|ui| {
                                if ui.selectable_label(selected, &result.label).clicked() {
                                    app.extensions_state.selected_exchange = Some(key.clone());
                                }
                            });
                            row.col(|ui| {
                                ui.label(exchange.index.to_string());
                            });
                            row.col(|ui| {
                                let status =
                                    exchange.response.as_ref().map(|response| response.status);
                                mini_badge(
                                    ui,
                                    &status
                                        .map(|status| status.to_string())
                                        .unwrap_or_else(|| "ERR".into()),
                                    status_color_for(status, is_dark(ui)),
                                );
                            });
                            row.col(|ui| {
                                ui.label(
                                    exchange
                                        .response
                                        .as_ref()
                                        .map(|response| response.body_bytes.to_string())
                                        .unwrap_or_else(|| "-".into()),
                                );
                            });
                            row.col(|ui| {
                                ui.label(format!("{:.0} ms", exchange.elapsed_ms));
                            });
                            row.col(|ui| {
                                if let Some(flow_id) = exchange.flow_id {
                                    if ui.small_button(format!("Flow #{flow_id}")).clicked() {
                                        app.jump_to_flow(flow_id);
                                    }
                                } else if let Some(error) = &exchange.error {
                                    ui.label(RichText::new(error).small().color(RED));
                                }
                            });
                        });
                    });

                ScrollArea::vertical()
                    .id_salt("extension_exchange_detail")
                    .show(&mut columns[1], |ui| {
                        if let Some((_, exchange)) = rows.iter().find(|(result, exchange)| {
                            app.extensions_state.selected_exchange.as_deref()
                                == Some(format!("{}:{}", result.action_id, exchange.index).as_str())
                        }) {
                            ui.strong(format!("Request #{}", exchange.index));
                            ui.add(
                                TextEdit::multiline(&mut exchange.request.as_str())
                                    .desired_width(f32::INFINITY)
                                    .desired_rows(9)
                                    .font(egui::TextStyle::Monospace),
                            );
                            ui.add_space(8.0);
                            if let Some(response) = &exchange.response {
                                ui.strong(format!(
                                    "Response {} {}",
                                    response.status, response.reason
                                ));
                                for (name, value) in &response.headers {
                                    ui.label(
                                        RichText::new(format!("{name}: {value}"))
                                            .monospace()
                                            .small()
                                            .color(text_muted(ui)),
                                    );
                                }
                                ui.separator();
                                ui.add(
                                    TextEdit::multiline(&mut response.body.as_str())
                                        .desired_width(f32::INFINITY)
                                        .desired_rows(14)
                                        .font(egui::TextStyle::Monospace),
                                );
                                if response.body_truncated {
                                    ui.label(
                                        RichText::new(format!(
                                            "Body truncated to 256 KiB; original: {} bytes",
                                            response.body_bytes
                                        ))
                                        .color(AMBER),
                                    );
                                }
                            } else if let Some(error) = &exchange.error {
                                ui.colored_label(RED, error);
                            }
                        } else {
                            ui.centered_and_justified(|ui| {
                                ui.label(
                                    RichText::new(
                                        "Select an exchange to inspect request and response.",
                                    )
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
                    RichText::new("Start an extension to see active requests, logs and findings.")
                        .color(text_muted(ui)),
                );
            });
        });
    }
    show_editor(app, ctx);
}

#[derive(Clone, Copy)]
enum EditorAction {
    Validate,
    Save,
    Delete,
}

fn show_editor(app: &mut VexorApp, ctx: &Context) {
    if !app.extensions_state.editor_open {
        return;
    }
    let mut open = true;
    let mut action = None;
    egui::Window::new("Extension Editor")
        .id(egui::Id::new("vexor_extension_editor"))
        .default_size([1100.0, 720.0])
        .min_size([760.0, 480.0])
        .resizable(true)
        .collapsible(false)
        .open(&mut open)
        .show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.strong("Manifest + JavaScript");
                if ui.button("Validate").clicked() {
                    action = Some(EditorAction::Validate);
                }
                if ui.add(egui::Button::new("Save override").fill(accent(ui))).clicked() {
                    action = Some(EditorAction::Save);
                }
                if ui
                    .add_enabled(app.extensions_state.editor_can_delete, egui::Button::new(RichText::new("Delete local").color(RED)))
                    .on_hover_text("Deletes only the local manifest and entry file; embedded defaults are restored.")
                    .clicked()
                {
                    action = Some(EditorAction::Delete);
                }
            });
            ui.label(RichText::new("Saving a built-in creates ./extensions/<id>/ as a local override. No requests are sent during validation.").small().color(text_muted(ui)));
            ui.separator();
            ui.columns(2, |columns| {
                columns[0].strong("manifest.json");
                columns[0].add(
                    TextEdit::multiline(&mut app.extensions_state.manifest_draft)
                        .desired_width(f32::INFINITY)
                        .desired_rows(30)
                        .font(egui::TextStyle::Monospace)
                        .code_editor(),
                );
                columns[1].strong("extension.js");
                columns[1].add(
                    TextEdit::multiline(&mut app.extensions_state.source_draft)
                        .desired_width(f32::INFINITY)
                        .desired_rows(30)
                        .font(egui::TextStyle::Monospace)
                        .code_editor(),
                );
            });
            if let Some((valid, message)) = app.extensions_state.editor_message.clone() {
                ui.colored_label(if valid { GREEN } else { RED }, message);
            }
        });
    app.extensions_state.editor_open = open;
    let Some(action) = action else {
        return;
    };

    if matches!(action, EditorAction::Delete) {
        let Some(id) = app.extensions_state.editor_original.clone() else {
            return;
        };
        match app.engine.extension_delete(&id) {
            Ok(_) => {
                app.extensions_state.editor_open = false;
                app.extensions_state.selected_extension = None;
                app.extensions_state.refresh(&app.engine);
                app.toast = Some(format!("Local extension '{id}' deleted."));
            }
            Err(error) => app.extensions_state.editor_message = Some((false, format!("{error:#}"))),
        }
        return;
    }

    let request = match editor_request(&app.extensions_state) {
        Ok(request) => request,
        Err(error) => {
            app.extensions_state.editor_message =
                Some((false, format!("Invalid manifest: {error}")));
            return;
        }
    };
    match action {
        EditorAction::Validate => match app.engine.extension_validate(request) {
            Ok(()) => {
                app.extensions_state.editor_message =
                    Some((true, "Manifest and JavaScript contract are valid.".into()))
            }
            Err(error) => app.extensions_state.editor_message = Some((false, format!("{error:#}"))),
        },
        EditorAction::Save => {
            let id = request.manifest.id.clone();
            match app.engine.extension_save(request) {
                Ok(_) => {
                    app.extensions_state.editor_open = false;
                    app.extensions_state.selected_extension = Some(id);
                    app.extensions_state.refresh(&app.engine);
                    app.extensions_state.reset_config();
                    app.toast = Some("Extension saved and reloaded.".into());
                }
                Err(error) => {
                    app.extensions_state.editor_message = Some((false, format!("{error:#}")))
                }
            }
        }
        EditorAction::Delete => unreachable!(),
    }
}

fn editor_request(state: &ExtensionsTabState) -> Result<ExtensionSaveRequest, serde_json::Error> {
    let manifest: ExtensionManifest = serde_json::from_str(&state.manifest_draft)?;
    Ok(ExtensionSaveRequest {
        manifest,
        source: state.source_draft.clone(),
    })
}

fn show_advanced_config(ui: &mut egui::Ui, state: &mut ExtensionsTabState) {
    if !state.config_json_editing {
        state.config_json =
            serde_json::to_string_pretty(&state.config).unwrap_or_else(|_| "{}".into());
    }
    ui.collapsing("Advanced JSON", |ui| {
        let response = ui.add(
            TextEdit::multiline(&mut state.config_json)
                .desired_width(f32::INFINITY)
                .desired_rows(7)
                .font(egui::TextStyle::Monospace)
                .code_editor(),
        );
        if response.gained_focus() {
            state.config_json_editing = true;
        }
        if response.changed() {
            match serde_json::from_str::<Value>(&state.config_json) {
                Ok(config) => {
                    state.config = config;
                    state.config_json_error = None;
                }
                Err(error) => state.config_json_error = Some(error.to_string()),
            }
        }
        if response.lost_focus() {
            state.config_json_editing = false;
        }
        if let Some(error) = &state.config_json_error {
            ui.colored_label(RED, format!("Invalid JSON: {error}"));
        } else {
            ui.label(RichText::new("Arbitrary JSON supported. Schema fields and JSON stay synchronized when valid.").small().color(text_muted(ui)));
        }
    });
}

fn short_id(id: &str) -> &str {
    id.get(..8).unwrap_or(id)
}

fn schema_title(key: &str, schema: &Value) -> String {
    schema
        .get("title")
        .and_then(Value::as_str)
        .unwrap_or(key)
        .into()
}

fn merge_json_values(base: &mut Value, overlay: Value) {
    match (base, overlay) {
        (Value::Object(base), Value::Object(overlay)) => {
            for (key, value) in overlay {
                merge_json_values(base.entry(key).or_insert(Value::Null), value);
            }
        }
        (base, overlay) => *base = overlay,
    }
}

fn show_config_schema(ui: &mut egui::Ui, schema: &Value, config: &mut Value) {
    let Some(properties) = schema.get("properties").and_then(Value::as_object) else {
        ui.label(RichText::new("This extension has no form schema. Use Advanced JSON below for arbitrary configuration.").color(text_muted(ui)));
        return;
    };
    let Some(config) = config.as_object_mut() else {
        *config = Value::Object(Map::new());
        return;
    };
    for (key, field) in properties {
        let title = schema_title(key, field);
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
                let minimum = field
                    .get("minimum")
                    .and_then(Value::as_i64)
                    .unwrap_or(i64::MIN);
                let maximum = field
                    .get("maximum")
                    .and_then(Value::as_i64)
                    .unwrap_or(i64::MAX);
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
                    egui::ComboBox::from_id_salt(format!("extension-config-{key}"))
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
            _ => {
                ui.label(
                    RichText::new(format!(
                        "{title}: unsupported schema type; use CLI/MCP JSON"
                    ))
                    .color(AMBER),
                );
            }
        }
        ui.add_space(5.0);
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

fn show_array_config(ui: &mut egui::Ui, title: &str, schema: &Value, value: &mut Value) {
    let items = schema
        .get("items")
        .cloned()
        .unwrap_or_else(|| Value::Object(Map::new()));
    let values = value.as_array_mut().expect("array config default");
    if let Some(options) = items.get("enum").and_then(Value::as_array) {
        ui.collapsing(format!("{title} ({})", values.len()), |ui| {
            ui.horizontal_wrapped(|ui| {
                for option in options.iter().filter_map(Value::as_str) {
                    let mut selected = values.iter().any(|value| value.as_str() == Some(option));
                    if ui.checkbox(&mut selected, option).changed() {
                        if selected {
                            values.push(Value::String(option.into()));
                        } else {
                            values.retain(|value| value.as_str() != Some(option));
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
            .map(|value| value.to_string())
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
                .filter_map(|value| value.trim().parse::<i64>().ok())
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
                .filter(|value| !value.trim().is_empty())
                .map(|value| Value::String(value.into()))
                .collect();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use vexor_core::config::Paths;

    fn contains_text(shape: &egui::Shape, needle: &str) -> bool {
        match shape {
            egui::Shape::Text(text) => text.galley.text().contains(needle),
            egui::Shape::Vec(shapes) => shapes.iter().any(|shape| contains_text(shape, needle)),
            _ => false,
        }
    }

    fn output_contains(output: &egui::FullOutput, needle: &str) -> bool {
        output
            .shapes
            .iter()
            .any(|clipped| contains_text(&clipped.shape, needle))
    }

    #[test]
    fn renders_catalog_and_source_editor() {
        let temp = tempfile::tempdir().unwrap();
        let paths = Paths::resolve(Some(temp.path().to_path_buf()), Some("gui-extension-test"));
        let engine = VexorEngine::open(paths).unwrap();
        let runtime = Arc::new(
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .unwrap(),
        );
        let context = egui::Context::default();
        let mut app = VexorApp::new(engine, runtime, None, context.clone());
        app.tab = MainTab::Extensions;
        let catalog = context.run(egui::RawInput::default(), |context| show(&mut app, context));
        assert!(output_contains(&catalog, "Request Smuggler"));
        assert!(output_contains(&catalog, "Race Condition + TOCTOU"));
        assert!(output_contains(&catalog, "Authorization Matrix (IDOR / BOLA)"));
        assert!(output_contains(&catalog, "Start active scan"));

        app.extensions_state.new_extension();
        assert!(app.extensions_state.editor_open);
        let _ = context.run(egui::RawInput::default(), |context| show(&mut app, context));
        let editor = context.run(egui::RawInput::default(), |context| show(&mut app, context));
        assert!(output_contains(&editor, "manifest.json"));
        assert!(output_contains(&editor, "extension.js"));
        assert!(output_contains(&editor, "Save override"));
    }
}
