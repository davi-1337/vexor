//! Burp Suite-style Extensions Store, Installed Manager & Developer Studio.
//!
//! The Extensions tab is dedicated to discovering, downloading, installing,
//! enabling/disabling, inspecting output/errors, and authoring extensions.
//! Installed & enabled extensions run freely as first-class top-level tabs,
//! live HTTP traffic hooks, and context menu actions across Vexor.

use std::path::PathBuf;
use std::sync::Arc;

use egui::{Color32, Context, RichText, ScrollArea, TextEdit};
use egui_extras::{Column, TableBuilder};
use parking_lot::Mutex;
use serde_json::json;
use vexor_core::extension::{
    ExtensionInfo, ExtensionJobSnapshot, ExtensionManifest, ExtensionSaveRequest,
    ExtensionStoreEntry, ExtensionSuiteTabSpec, ExtensionUiManifest,
};
use vexor_core::VexorEngine;

use crate::app::{MainTab, VexorApp};
use crate::icons::{icon_button, icon_nav_tab, icon_only_button, inline_icon, Icon};
use crate::tabs::extension_workspace::extension_icon;
use crate::theme::{
    accent, mini_badge, pill, text_muted, ACCENT_CYAN, AMBER, GREEN, PURPLE, RED,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExtensionManagerSubTab {
    Store,
    Installed,
    Develop,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InstalledDetailTab {
    Details,
    Output,
    Errors,
}

#[derive(Clone, Copy, Debug)]
pub enum ExtensionTemplate {
    NativeTabTool,
    PassiveFlowHook,
    ActiveScanner,
    Blank,
}

pub struct ExtensionsTabState {
    pub extensions: Vec<ExtensionInfo>,
    pub catalog: Vec<ExtensionStoreEntry>,
    pub errors: Vec<String>,
    pub jobs: Vec<ExtensionJobSnapshot>,
    pub subtab: ExtensionManagerSubTab,
    pub detail_tab: InstalledDetailTab,
    pub selected_extension: Option<String>,
    pub search: String,
    pub category_filter: String,
    // External installation (URL / GitHub / Local folder)
    pub install_url: String,
    pub install_dir: String,
    pub install_busy: bool,
    pub install_result: Arc<Mutex<Option<Result<String, String>>>>,
    // Developer Studio editor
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
            catalog: Vec::new(),
            errors: Vec::new(),
            jobs: Vec::new(),
            subtab: ExtensionManagerSubTab::Store,
            detail_tab: InstalledDetailTab::Details,
            selected_extension: None,
            search: String::new(),
            category_filter: "All".into(),
            install_url: String::new(),
            install_dir: String::new(),
            install_busy: false,
            install_result: Arc::new(Mutex::new(None)),
            editor_original: None,
            editor_can_delete: false,
            manifest_draft: String::new(),
            source_draft: String::new(),
            editor_message: None,
        };
        state.refresh(engine);
        state.load_template(ExtensionTemplate::NativeTabTool);
        state
    }

    pub fn refresh(&mut self, engine: &VexorEngine) {
        self.extensions = engine.extension_list();
        self.catalog = engine.extension_store_catalog();
        self.errors = engine.extension_load_errors();
        self.jobs = engine.extension_jobs();
        if self
            .selected_extension
            .as_ref()
            .map(|id| !self.extensions.iter().any(|e| &e.manifest.id == id))
            .unwrap_or(true)
        {
            self.selected_extension = self
                .extensions
                .first()
                .map(|e| e.manifest.id.clone());
        }
    }

    pub fn edit_extension(&mut self, engine: &VexorEngine, id: &str) {
        if let Some(doc) = engine.extension_document(id) {
            self.open_document(doc, false);
        }
    }

    pub fn duplicate_extension(&mut self, engine: &VexorEngine, id: &str) {
        if let Some(doc) = engine.extension_document(id) {
            self.open_document(doc, true);
        }
    }

    fn open_document(
        &mut self,
        mut doc: vexor_core::extension::ExtensionDocument,
        duplicate: bool,
    ) {
        let original = doc.manifest.id.clone();
        if duplicate {
            let suffix = "-copy";
            let base: String = original.chars().take(64 - suffix.len()).collect();
            doc.manifest.id = format!("{base}{suffix}");
            doc.manifest.name = format!("{} Copy", doc.manifest.name);
        }
        self.editor_original = (!duplicate).then_some(original);
        self.editor_can_delete = !duplicate && doc.source_path.is_some();
        self.manifest_draft =
            serde_json::to_string_pretty(&doc.manifest).unwrap_or_else(|_| "{}".into());
        self.source_draft = doc.source;
        self.editor_message = None;
        self.subtab = ExtensionManagerSubTab::Develop;
    }

    pub fn load_template(&mut self, template: ExtensionTemplate) {
        let (manifest, source) = match template {
            ExtensionTemplate::NativeTabTool => (
                ExtensionManifest {
                    id: "custom-tool".into(),
                    name: "Custom Suite Tool".into(),
                    version: "1.0.0".into(),
                    author: "You".into(),
                    category: "Utilities".into(),
                    description: "A first-class native top-level Vexor tab built in JavaScript with persistent storage and interactive controls.".into(),
                    entry: "extension.js".into(),
                    ui: ExtensionUiManifest {
                        tab: Some(ExtensionSuiteTabSpec {
                            id: "main".into(),
                            title: "My Tool".into(),
                            icon: "sparkles".into(),
                            tooltip: "Custom native extension tab".into(),
                        }),
                        tabs: vec![],
                    },
                    ..Default::default()
                },
                r#"globalThis.VexorExtension = {
  renderUi({ storage }) {
    const notes = storage.notes || "";
    const count = storage.count || 0;
    return {
      title: "Custom Suite Tool",
      subtitle: "Lives in the top tab bar just like a native Vexor feature",
      blocks: [
        {
          type: "toolbar",
          items: [
            { type: "button", id: "inc", label: "Increment Counter", style: "primary" },
            { type: "button", id: "reset", label: "Reset", style: "danger" }
          ]
        },
        {
          type: "metrics",
          items: [
            { label: "Counter", value: String(count), level: "info" },
            { label: "Encoded Length", value: String(vexor.base64Encode(notes).length), level: "neutral" }
          ]
        },
        { type: "multiline", id: "notes", label: "Scratchpad (persisted per project)", value: notes, rows: 5, monospace: true },
        { type: "code", title: "Base64 Preview", content: vexor.base64Encode(notes) }
      ]
    };
  },
  onUiAction({ action, payload, storage }) {
    const s = Object.assign({ notes: "", count: 0 }, storage || {});
    if (action === "inc") {
      s.count += 1;
      return { storage: s, badge: { text: String(s.count), level: "info" } };
    }
    if (action === "reset") {
      return { storage: { notes: "", count: 0 }, badge: null, notify: "Reset!" };
    }
    if (action === "notes") {
      s.notes = String(payload.value || "");
      return { storage: s };
    }
    return {};
  }
};
"#,
            ),
            ExtensionTemplate::PassiveFlowHook => (
                ExtensionManifest {
                    id: "passive-auditor".into(),
                    name: "Passive Traffic Auditor".into(),
                    version: "1.0.0".into(),
                    author: "You".into(),
                    category: "Passive Scanner".into(),
                    description: "Hooks every completed HTTP flow via onFlow, tags & highlights matches, and displays a live top-level dashboard.".into(),
                    entry: "extension.js".into(),
                    ui: ExtensionUiManifest {
                        tab: Some(ExtensionSuiteTabSpec {
                            id: "main".into(),
                            title: "Auditor".into(),
                            icon: "shield".into(),
                            tooltip: "Live passive HTTP header auditor".into(),
                        }),
                        tabs: vec![],
                    },
                    hooks: vexor_core::extension::ExtensionHooksManifest {
                        on_flow: true,
                        scope_only: false,
                    },
                    ..Default::default()
                },
                r#"globalThis.VexorExtension = {
  onFlow({ flow, storage }) {
    const s = Object.assign({ hits: [] }, storage || {});
    if (!flow.response) return {};
    const server = vexor.getHeader(flow.response.headers, "server");
    if (!server) return {};
    s.hits = [{ flow_id: flow.id, host: flow.host, server }, ...s.hits].slice(0, 100);
    return {
      storage: s,
      flow_updates: [{ flow_id: flow.id, add_tags: ["server-banner"], highlight: "amber" }],
      badge: { text: String(s.hits.length), level: "warn" },
      logs: [{ level: "info", message: `Flow #${flow.id} (${flow.host}) Server: ${server}` }]
    };
  },
  renderUi({ storage }) {
    const hits = (storage && storage.hits) || [];
    return {
      title: "Passive Server Banner Auditor",
      subtitle: "Automatically inspects live Proxy & Browser traffic via onFlow",
      blocks: [
        { type: "toolbar", items: [{ type: "button", id: "clear", label: "Clear", style: "danger" }] },
        {
          type: "table",
          title: `Observed Server Headers (${hits.length})`,
          columns: ["Flow", "Host", "Server Header"],
          rows: hits.map(h => [`#${h.flow_id}`, h.host, h.server])
        }
      ]
    };
  },
  onUiAction({ action }) {
    if (action === "clear") return { storage: { hits: [] }, badge: null };
    return {};
  }
};
"#,
            ),
            ExtensionTemplate::ActiveScanner => (
                ExtensionManifest {
                    id: "header-differential-probe".into(),
                    name: "Header Differential Probe".into(),
                    version: "1.0.0".into(),
                    author: "You".into(),
                    category: "Active Scanner".into(),
                    description: "Compares baseline response against a custom header mutation and saves Findings.".into(),
                    entry: "extension.js".into(),
                    ui: ExtensionUiManifest {
                        tab: Some(ExtensionSuiteTabSpec {
                            id: "main".into(),
                            title: "Header Diff".into(),
                            icon: "intruder".into(),
                            tooltip: "Header differential active scanner".into(),
                        }),
                        tabs: vec![],
                    },
                    default_config: json!({
                        "header_name": "X-Forwarded-For",
                        "header_value": "127.0.0.1",
                        "timeout_ms": 6000
                    }),
                    config_schema: json!({
                        "type": "object",
                        "properties": {
                            "header_name": {"type": "string", "title": "Header Name"},
                            "header_value": {"type": "string", "title": "Header Value"},
                            "timeout_ms": {"type": "integer", "title": "Timeout (ms)", "minimum": 500, "maximum": 30000}
                        }
                    }),
                    ..Default::default()
                },
                r#"globalThis.VexorExtension = {
  start({ context }) {
    const { header_name, header_value, timeout_ms } = context.config;
    const mutated = vexor.setHeader(context.raw_request, header_name, header_value);
    return {
      state: { baselineStatus: null, baselineLen: null },
      actions: [
        { id: "baseline", label: "Baseline", mode: "single", request: context.raw_request, options: { timeout_ms } },
        { id: "mutated", label: `Mutated (${header_name})`, mode: "single", request: mutated, options: { timeout_ms } }
      ]
    };
  },
  onResult({ state, result, context }) {
    const ex = result.exchanges[0];
    if (result.action_id === "baseline") {
      return {
        state: {
          baselineStatus: ex.response ? ex.response.status : null,
          baselineLen: ex.response ? ex.response.body_bytes : null
        },
        actions: [],
        logs: [{ level: "info", message: `Baseline: status=${ex.response?.status} bytes=${ex.response?.body_bytes}` }]
      };
    }
    const status = ex.response ? ex.response.status : null;
    const len = ex.response ? ex.response.body_bytes : null;
    const findings = [];
    if (status !== state.baselineStatus || Math.abs((len || 0) - (state.baselineLen || 0)) > 64) {
      findings.push({
        title: `Header differential on ${context.config.header_name}`,
        severity: "info",
        summary: `Baseline (${state.baselineStatus}, ${state.baselineLen}B) differed from mutated (${status}, ${len}B).`
      });
    }
    return { state, actions: [], findings, logs: [{ level: "info", message: `Mutated: status=${status} bytes=${len}` }] };
  }
};
"#,
            ),
            ExtensionTemplate::Blank => (
                ExtensionManifest {
                    id: "custom-extension".into(),
                    name: "Custom Extension".into(),
                    version: "1.0.0".into(),
                    author: "You".into(),
                    category: "Utilities".into(),
                    description: "Custom Vexor extension".into(),
                    entry: "extension.js".into(),
                    ui: ExtensionUiManifest {
                        tab: Some(ExtensionSuiteTabSpec {
                            id: "main".into(),
                            title: "Custom".into(),
                            icon: "sparkles".into(),
                            tooltip: "Custom extension".into(),
                        }),
                        tabs: vec![],
                    },
                    default_config: json!({ "timeout_ms": 5000 }),
                    config_schema: json!({
                        "type": "object",
                        "properties": {
                            "timeout_ms": {"type": "integer", "title": "Timeout (ms)", "minimum": 500, "maximum": 30000}
                        }
                    }),
                    ..Default::default()
                },
                r#"globalThis.VexorExtension = {
  start({ context }) {
    return {
      state: { done: false },
      actions: [{
        id: "baseline",
        label: "Baseline",
        mode: "single",
        request: context.raw_request,
        options: { timeout_ms: context.config.timeout_ms }
      }]
    };
  },
  onResult({ result }) {
    const ex = result.exchanges[0];
    return {
      state: { done: true },
      actions: [],
      logs: [{ level: "info", message: `Status: ${ex.response ? ex.response.status : ex.error}` }]
    };
  }
};
"#,
            ),
        };
        self.editor_original = None;
        self.editor_can_delete = false;
        self.manifest_draft = serde_json::to_string_pretty(&manifest).unwrap();
        self.source_draft = source.into();
        self.editor_message = None;
    }
}

pub fn show(app: &mut VexorApp, ctx: &Context) {
    // Poll async URL install completion without blocking UI thread
    let install_res = app.extensions_state.install_result.lock().take();
    if let Some(res) = install_res {
        app.extensions_state.install_busy = false;
        match res {
            Ok(msg) => {
                app.extensions_state.refresh(&app.engine);
                app.sync_extension_tabs();
                app.notify(msg);
            }
            Err(err) => {
                app.notify(format!("Install error: {err}"));
            }
        }
    }

    let installed_count = app.extensions_state.extensions.len();
    let enabled_count = app
        .extensions_state
        .extensions
        .iter()
        .filter(|e| e.enabled)
        .count();
    let mut reload = false;
    let mut open_ext_logging = false;

    egui::TopBottomPanel::top("extensions_manager_header")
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
            ui.horizontal_wrapped(|ui| {
                inline_icon(ui, Icon::Sparkles, 16.0, accent(ui));
                ui.heading("Extensions");
                ui.separator();

                let store_badge = app.extensions_state.catalog.len().to_string();
                if icon_nav_tab(
                    ui,
                    app.extensions_state.subtab == ExtensionManagerSubTab::Store,
                    false,
                    Icon::Globe,
                    "Store",
                    Some((&store_badge, ACCENT_CYAN)),
                    "Browse & install extensions (Burp BApp Store style)",
                )
                .clicked()
                {
                    app.extensions_state.subtab = ExtensionManagerSubTab::Store;
                }

                let inst_badge = format!("{enabled_count}/{installed_count}");
                if icon_nav_tab(
                    ui,
                    app.extensions_state.subtab == ExtensionManagerSubTab::Installed,
                    false,
                    Icon::Settings,
                    "Installed",
                    Some((&inst_badge, GREEN)),
                    "Enable/disable installed extensions, inspect Output & Errors",
                )
                .clicked()
                {
                    app.extensions_state.subtab = ExtensionManagerSubTab::Installed;
                }

                if icon_nav_tab(
                    ui,
                    app.extensions_state.subtab == ExtensionManagerSubTab::Develop,
                    false,
                    Icon::Decoder,
                    "Create & SDK",
                    None,
                    "Build or edit JavaScript extensions live with zero rebuild",
                )
                .clicked()
                {
                    app.extensions_state.subtab = ExtensionManagerSubTab::Develop;
                }

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if icon_only_button(
                        ui,
                        Icon::Refresh,
                        ui.visuals().text_color(),
                        "Reload all extensions from disk",
                    )
                    .clicked()
                    {
                        reload = true;
                    }
                    if ui
                        .small_button("Extension Logging")
                        .on_hover_text("Inspect HTTP requests emitted by extensions")
                        .clicked()
                    {
                        open_ext_logging = true;
                    }
                });
            });
        });

    if reload {
        app.engine.extension_reload();
        app.extensions_state.refresh(&app.engine);
        app.sync_extension_tabs();
        app.notify("Extensions reloaded from disk.");
    }
    if open_ext_logging {
        app.extension_logging_state.refresh(&app.engine);
        app.tab = MainTab::ExtensionLogging;
        return;
    }

    match app.extensions_state.subtab {
        ExtensionManagerSubTab::Store => show_store(app, ctx),
        ExtensionManagerSubTab::Installed => show_installed(app, ctx),
        ExtensionManagerSubTab::Develop => show_developer_studio(app, ctx),
    }
}

fn show_store(app: &mut VexorApp, ctx: &Context) {
    let mut install_catalog_id: Option<String> = None;
    let mut uninstall_id: Option<String> = None;
    let mut enable_id: Option<String> = None;
    let mut open_tab_target: Option<MainTab> = None;
    let mut do_url_install = false;
    let mut do_dir_install = false;

    egui::CentralPanel::default().show(ctx, |ui| {
        ScrollArea::vertical().id_salt("ext_store_scroll").show(ui, |ui| {
            // Hero intro + External Installer
            ui.horizontal_wrapped(|ui| {
                ui.vertical(|ui| {
                    ui.label(
                        RichText::new("Extension Store")
                            .strong()
                            .size(16.0),
                    );
                    ui.label(
                        RichText::new("Install extensions to add native top-level tabs, live HTTP hooks, context menus, and active scanners directly into Vexor — just like Burp Suite.")
                            .color(text_muted(ui)),
                    );
                });
            });
            ui.add_space(10.0);

            // External install bar (URL / GitHub / Local Folder)
            let border = ui.visuals().widgets.noninteractive.bg_stroke.color;
            let fill = ui.visuals().widgets.inactive.bg_fill;
            egui::Frame::none()
                .fill(fill)
                .stroke(egui::Stroke::new(1.0_f32, border))
                .rounding(egui::Rounding::same(8.0))
                .inner_margin(egui::Margin::symmetric(12.0, 10.0))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(RichText::new("Install External Extension").strong());
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("URL / GitHub:").small().color(text_muted(ui)));
                        let resp = ui.add(
                            TextEdit::singleline(&mut app.extensions_state.install_url)
                                .hint_text("https://github.com/user/repo/tree/main/my-ext  or  https://.../manifest.json")
                                .desired_width((ui.available_width() - 130.0).max(200.0)),
                        );
                        let enter = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                        ui.add_enabled_ui(!app.extensions_state.install_busy, |ui| {
                            if icon_button(
                                ui,
                                Icon::Plus,
                                if app.extensions_state.install_busy { "Installing..." } else { "Install URL" },
                                Some(accent(ui)),
                                Color32::WHITE,
                                "Download manifest.json + extension.js into ~/.vexor/extensions/",
                            )
                            .clicked()
                                || enter
                            {
                                do_url_install = true;
                            }
                        });
                    });
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("Local Folder:").small().color(text_muted(ui)));
                        let resp = ui.add(
                            TextEdit::singleline(&mut app.extensions_state.install_dir)
                                .hint_text("/path/to/my-extension-folder (containing manifest.json & extension.js)")
                                .desired_width((ui.available_width() - 130.0).max(200.0)),
                        );
                        let enter = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                        if ui.button("Load Folder").clicked() || enter {
                            do_dir_install = true;
                        }
                    });
                });

            ui.add_space(10.0);

            // Search & Category filter row
            ui.horizontal_wrapped(|ui| {
                inline_icon(ui, Icon::Search, 13.0, text_muted(ui));
                ui.add(
                    TextEdit::singleline(&mut app.extensions_state.search)
                        .hint_text("Search Store by name, capability, or description…")
                        .desired_width(280.0),
                );
                ui.separator();
                for cat in [
                    "All",
                    "Active Scanner",
                    "Passive Scanner",
                    "Authorization",
                    "Replay",
                    "Utilities",
                ] {
                    if ui
                        .selectable_label(app.extensions_state.category_filter == cat, cat)
                        .clicked()
                    {
                        app.extensions_state.category_filter = cat.into();
                    }
                }
            });
            ui.add_space(10.0);

            let q = app.extensions_state.search.trim().to_ascii_lowercase();
            let cat_filter = app.extensions_state.category_filter.clone();
            let filtered: Vec<ExtensionStoreEntry> = app
                .extensions_state
                .catalog
                .iter()
                .filter(|entry| {
                    let cat_ok = cat_filter == "All"
                        || entry.category.eq_ignore_ascii_case(&cat_filter);
                    let q_ok = q.is_empty()
                        || entry.name.to_ascii_lowercase().contains(&q)
                        || entry.id.to_ascii_lowercase().contains(&q)
                        || entry.description.to_ascii_lowercase().contains(&q)
                        || entry
                            .capabilities
                            .iter()
                            .any(|c| c.to_ascii_lowercase().contains(&q));
                    cat_ok && q_ok
                })
                .cloned()
                .collect();

            if filtered.is_empty() {
                ui.label(
                    RichText::new("No extensions match your filter.")
                        .color(text_muted(ui)),
                );
                return;
            }

            let accent_col = accent(ui);
            let cols = if ui.available_width() > 920.0 { 2 } else { 1 };
            for chunk in filtered.chunks(cols) {
                ui.columns(cols, |columns| {
                    for (idx, entry) in chunk.iter().enumerate() {
                        let ui = &mut columns[idx];
                        let card_stroke = if entry.installed && entry.enabled {
                            Color32::from_rgba_unmultiplied(
                                accent_col.r(),
                                accent_col.g(),
                                accent_col.b(),
                                130,
                            )
                        } else {
                            border
                        };
                        egui::Frame::none()
                            .fill(fill)
                            .stroke(egui::Stroke::new(1.0_f32, card_stroke))
                            .rounding(egui::Rounding::same(10.0))
                            .inner_margin(egui::Margin::same(14.0))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.horizontal(|ui| {
                                    let icon = entry
                                        .suite_tabs
                                        .first()
                                        .map(|t| extension_icon(&t.icon))
                                        .unwrap_or(Icon::Sparkles);
                                    inline_icon(ui, icon, 18.0, accent_col);
                                    ui.label(RichText::new(&entry.name).strong().size(14.5));
                                    mini_badge(ui, &format!("v{}", entry.version), ACCENT_CYAN);
                                    ui.with_layout(
                                        egui::Layout::right_to_left(egui::Align::Center),
                                        |ui| {
                                            if entry.installed && entry.enabled {
                                                pill(ui, "INSTALLED", GREEN);
                                            } else if entry.installed {
                                                pill(ui, "DISABLED", AMBER);
                                            } else {
                                                mini_badge(ui, "AVAILABLE", text_muted(ui));
                                            }
                                        },
                                    );
                                });
                                ui.horizontal_wrapped(|ui| {
                                    ui.label(
                                        RichText::new(format!("{} · by {}", entry.category, entry.author))
                                            .small()
                                            .color(text_muted(ui)),
                                    );
                                    for cap in &entry.capabilities {
                                        let col = match cap.as_str() {
                                            "Suite Tab" => ACCENT_CYAN,
                                            "Native UI" => PURPLE,
                                            "Live Hook" => GREEN,
                                            "Context Menu" => AMBER,
                                            _ => accent_col,
                                        };
                                        mini_badge(ui, cap, col);
                                    }
                                });
                                ui.add_space(6.0);
                                ui.label(
                                    RichText::new(&entry.description)
                                        .size(12.0)
                                        .color(text_muted(ui)),
                                );
                                ui.add_space(8.0);
                                ui.horizontal(|ui| {
                                    if !entry.installed {
                                        if icon_button(
                                            ui,
                                            Icon::Plus,
                                            "Install",
                                            Some(accent_col),
                                            Color32::WHITE,
                                            "Install and mount this extension into Vexor",
                                        )
                                        .clicked()
                                        {
                                            install_catalog_id = Some(entry.id.clone());
                                        }
                                    } else {
                                        if entry.enabled {
                                            if let Some(tab) = entry.suite_tabs.first() {
                                                if icon_button(
                                                    ui,
                                                    Icon::ArrowRight,
                                                    &format!("Open '{}' Tab", tab.title),
                                                    Some(accent_col),
                                                    Color32::WHITE,
                                                    "Switch directly to this extension's top-level tab",
                                                )
                                                .clicked()
                                                {
                                                    open_tab_target = Some(MainTab::ExtensionTab {
                                                        extension_id: entry.id.clone(),
                                                        tab_id: tab.id.clone(),
                                                    });
                                                }
                                            }
                                        } else if icon_button(
                                            ui,
                                            Icon::Play,
                                            "Enable",
                                            Some(GREEN),
                                            Color32::WHITE,
                                            "Enable extension",
                                        )
                                        .clicked()
                                        {
                                            enable_id = Some(entry.id.clone());
                                        }
                                        if ui
                                            .button("Uninstall")
                                            .on_hover_text("Remove extension and unmount its tab & hooks")
                                            .clicked()
                                        {
                                            uninstall_id = Some(entry.id.clone());
                                        }
                                    }
                                });
                            });
                    }
                });
                ui.add_space(8.0);
            }
        });
    });

    if let Some(id) = install_catalog_id {
        match app.engine.extension_install_from_catalog(&id) {
            Ok(info) => {
                app.extensions_state.refresh(&app.engine);
                app.sync_extension_tabs();
                app.notify(format!("Installed '{}' — mounted in top tab bar.", info.manifest.name));
            }
            Err(err) => app.notify(format!("Install failed: {err:#}")),
        }
    }
    if let Some(id) = enable_id {
        match app.engine.extension_set_enabled(&id, true) {
            Ok(info) => {
                app.extensions_state.refresh(&app.engine);
                app.sync_extension_tabs();
                app.notify(format!("Enabled '{}'.", info.manifest.name));
            }
            Err(err) => app.notify(format!("Enable failed: {err:#}")),
        }
    }
    if let Some(id) = uninstall_id {
        match app.engine.extension_uninstall(&id) {
            Ok(_) => {
                app.extensions_state.refresh(&app.engine);
                app.sync_extension_tabs();
                app.notify(format!("Uninstalled '{id}'. You can reinstall it anytime from the Store."));
            }
            Err(err) => app.notify(format!("Uninstall failed: {err:#}")),
        }
    }
    if let Some(tab) = open_tab_target {
        app.tab = tab;
    }
    if do_dir_install {
        let dir = app.extensions_state.install_dir.trim().to_string();
        if dir.is_empty() {
            app.notify("Enter a local extension folder path first.");
        } else {
            match app.engine.extension_install_from_dir(&PathBuf::from(&dir)) {
                Ok(info) => {
                    app.extensions_state.install_dir.clear();
                    app.extensions_state.refresh(&app.engine);
                    app.sync_extension_tabs();
                    app.notify(format!("Installed '{}' from folder.", info.manifest.name));
                }
                Err(err) => app.notify(format!("Folder install failed: {err:#}")),
            }
        }
    }
    if do_url_install {
        let url = app.extensions_state.install_url.trim().to_string();
        if url.is_empty() {
            app.notify("Paste a GitHub or manifest.json URL first.");
        } else {
            app.extensions_state.install_busy = true;
            let engine = app.engine.clone();
            let slot = app.extensions_state.install_result.clone();
            let ctx_wake = ctx.clone();
            app.rt.spawn(async move {
                let outcome = match engine.extension_install_from_url(&url).await {
                    Ok(info) => Ok(format!("Installed '{}' from URL!", info.manifest.name)),
                    Err(err) => Err(format!("{err:#}")),
                };
                *slot.lock() = Some(outcome);
                ctx_wake.request_repaint();
            });
        }
    }
}

fn show_installed(app: &mut VexorApp, ctx: &Context) {
    let mut toggle_enabled: Option<(String, bool)> = None;
    let mut uninstall_id: Option<String> = None;
    let mut edit_id: Option<String> = None;
    let mut duplicate_id: Option<String> = None;
    let mut open_tab_target: Option<MainTab> = None;
    let mut clear_output_id: Option<String> = None;

    let selected_info = app
        .extensions_state
        .selected_extension
        .as_ref()
        .and_then(|id| {
            app.extensions_state
                .extensions
                .iter()
                .find(|e| &e.manifest.id == id)
        })
        .cloned();

    // Bottom Burp-style Details / Output / Errors inspector
    egui::TopBottomPanel::bottom("installed_ext_console")
        .resizable(true)
        .default_height(240.0)
        .min_height(130.0)
        .show(ctx, |ui| {
            let Some(ext) = &selected_info else {
                ui.centered_and_justified(|ui| {
                    ui.label(
                        RichText::new("Select an installed extension above to inspect its Details, Output, and Errors.")
                            .color(text_muted(ui)),
                    );
                });
                return;
            };
            let output_logs = app.engine.extension_output(&ext.manifest.id);
            let err_count = output_logs.iter().filter(|l| l.level == "error").count();

            ui.horizontal(|ui| {
                ui.strong(&ext.manifest.name);
                ui.separator();
                ui.selectable_value(
                    &mut app.extensions_state.detail_tab,
                    InstalledDetailTab::Details,
                    "Details",
                );
                ui.selectable_value(
                    &mut app.extensions_state.detail_tab,
                    InstalledDetailTab::Output,
                    format!("Output ({})", output_logs.len()),
                );
                ui.selectable_value(
                    &mut app.extensions_state.detail_tab,
                    InstalledDetailTab::Errors,
                    format!("Errors ({err_count})"),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.small_button("Clear Output").clicked() {
                        clear_output_id = Some(ext.manifest.id.clone());
                    }
                    if ui.small_button("Duplicate").clicked() {
                        duplicate_id = Some(ext.manifest.id.clone());
                    }
                    if ui.small_button("Edit Source").clicked() {
                        edit_id = Some(ext.manifest.id.clone());
                    }
                });
            });
            ui.separator();

            ScrollArea::vertical()
                .id_salt("installed_detail_scroll")
                .stick_to_bottom(app.extensions_state.detail_tab != InstalledDetailTab::Details)
                .show(ui, |ui| match app.extensions_state.detail_tab {
                    InstalledDetailTab::Details => {
                        ui.label(&ext.manifest.description);
                        ui.add_space(6.0);
                        egui::Grid::new("ext_meta_grid")
                            .num_columns(2)
                            .spacing([16.0, 4.0])
                            .show(ui, |ui| {
                                ui.label(RichText::new("ID").strong().color(text_muted(ui)));
                                ui.label(RichText::new(&ext.manifest.id).monospace());
                                ui.end_row();
                                ui.label(RichText::new("Version / Author").strong().color(text_muted(ui)));
                                ui.label(format!("{} · {}", ext.manifest.version, ext.manifest.author));
                                ui.end_row();
                                ui.label(RichText::new("Source Path").strong().color(text_muted(ui)));
                                ui.label(
                                    RichText::new(ext.source_path.as_deref().unwrap_or("Built-in embedded"))
                                        .monospace(),
                                );
                                ui.end_row();
                                ui.label(RichText::new("Suite Tabs").strong().color(text_muted(ui)));
                                let tab_names: Vec<String> = ext
                                    .manifest
                                    .suite_tabs()
                                    .into_iter()
                                    .map(|t| t.title)
                                    .collect();
                                ui.label(if tab_names.is_empty() {
                                    "None".into()
                                } else {
                                    tab_names.join(", ")
                                });
                                ui.end_row();
                                ui.label(RichText::new("Hooks").strong().color(text_muted(ui)));
                                ui.label(if ext.manifest.hooks.on_flow && ext.capabilities.on_flow {
                                    "Live HTTP traffic (onFlow)"
                                } else {
                                    "None"
                                });
                                ui.end_row();
                                ui.label(RichText::new("Context Menus").strong().color(text_muted(ui)));
                                let menus: Vec<&str> = ext
                                    .manifest
                                    .context_menus
                                    .iter()
                                    .map(|m| m.label.as_str())
                                    .collect();
                                ui.label(if menus.is_empty() {
                                    "Default operations menu".into()
                                } else {
                                    menus.join(", ")
                                });
                                ui.end_row();
                            });
                    }
                    InstalledDetailTab::Output => {
                        if output_logs.is_empty() {
                            ui.label(
                                RichText::new("No output logged yet.")
                                    .small()
                                    .color(text_muted(ui)),
                            );
                        } else {
                            for log in &output_logs {
                                let col = match log.level.as_str() {
                                    "error" => RED,
                                    "warn" => AMBER,
                                    "debug" => text_muted(ui),
                                    _ => ui.visuals().text_color(),
                                };
                                ui.label(
                                    RichText::new(format!("[{}] {}", log.level.to_uppercase(), log.message))
                                        .monospace()
                                        .small()
                                        .color(col),
                                );
                            }
                        }
                    }
                    InstalledDetailTab::Errors => {
                        let errs: Vec<_> = output_logs.iter().filter(|l| l.level == "error").collect();
                        if errs.is_empty() && app.extensions_state.errors.is_empty() {
                            ui.label(
                                RichText::new("Zero errors reported.")
                                    .small()
                                    .color(GREEN),
                            );
                        } else {
                            for e in &app.extensions_state.errors {
                                ui.colored_label(RED, format!("[LOADER] {e}"));
                            }
                            for log in errs {
                                ui.label(
                                    RichText::new(&log.message)
                                        .monospace()
                                        .small()
                                        .color(RED),
                                );
                            }
                        }
                    }
                });
        });

    // Main Burp-style Installed Extensions table
    egui::CentralPanel::default().show(ctx, |ui| {
        if app.extensions_state.extensions.is_empty() {
            ui.centered_and_justified(|ui| {
                ui.vertical_centered(|ui| {
                    ui.heading("No extensions installed");
                    ui.label(
                        RichText::new("Install extensions from the Store tab to mount them into Vexor.")
                            .color(text_muted(ui)),
                    );
                    ui.add_space(8.0);
                    if ui.button("Browse Store").clicked() {
                        app.extensions_state.subtab = ExtensionManagerSubTab::Store;
                    }
                });
            });
            return;
        }

        let exts = app.extensions_state.extensions.clone();
        TableBuilder::new(ui)
            .striped(true)
            .resizable(true)
            .column(Column::initial(64.0))
            .column(Column::initial(220.0))
            .column(Column::initial(130.0))
            .column(Column::initial(210.0))
            .column(Column::initial(95.0))
            .column(Column::remainder())
            .header(26.0, |mut header| {
                for title in ["Loaded", "Extension", "Suite Tab", "Capabilities", "Origin", "Actions"] {
                    header.col(|ui| {
                        ui.strong(title);
                    });
                }
            })
            .body(|body| {
                body.rows(30.0, exts.len(), |mut row| {
                    let ext = &exts[row.index()];
                    let selected = app.extensions_state.selected_extension.as_deref()
                        == Some(ext.manifest.id.as_str());
                    row.set_selected(selected);

                    row.col(|ui| {
                        let mut enabled = ext.enabled;
                        if ui.checkbox(&mut enabled, "").changed() {
                            toggle_enabled = Some((ext.manifest.id.clone(), enabled));
                        }
                    });
                    row.col(|ui| {
                        if ui
                            .selectable_label(
                                selected,
                                format!("{}  v{}", ext.manifest.name, ext.manifest.version),
                            )
                            .clicked()
                        {
                            app.extensions_state.selected_extension = Some(ext.manifest.id.clone());
                        }
                    });
                    row.col(|ui| {
                        let tabs = ext.manifest.suite_tabs();
                        if let Some(first) = tabs.first() {
                            if ext.enabled {
                                if ui.link(&first.title).clicked() {
                                    open_tab_target = Some(MainTab::ExtensionTab {
                                        extension_id: ext.manifest.id.clone(),
                                        tab_id: first.id.clone(),
                                    });
                                }
                            } else {
                                ui.label(RichText::new(&first.title).color(text_muted(ui)));
                            }
                        } else {
                            ui.label(RichText::new("Headless").small().color(text_muted(ui)));
                        }
                    });
                    row.col(|ui| {
                        ui.horizontal(|ui| {
                            if ext.capabilities.custom_ui {
                                mini_badge(ui, "UI", PURPLE);
                            }
                            if ext.capabilities.on_flow && ext.manifest.hooks.on_flow {
                                mini_badge(ui, "HOOK", GREEN);
                            }
                            if ext.capabilities.context_menu && !ext.manifest.context_menus.is_empty()
                            {
                                mini_badge(ui, "MENU", AMBER);
                            }
                            if ext.capabilities.active_scanner {
                                mini_badge(ui, "SCAN", ACCENT_CYAN);
                            }
                        });
                    });
                    row.col(|ui| {
                        mini_badge(
                            ui,
                            if ext.builtin { "BUILT-IN" } else { "LOCAL" },
                            if ext.builtin { ACCENT_CYAN } else { GREEN },
                        );
                    });
                    row.col(|ui| {
                        ui.horizontal(|ui| {
                            if ui.small_button("Edit").clicked() {
                                edit_id = Some(ext.manifest.id.clone());
                            }
                            if ui.small_button("Uninstall").clicked() {
                                uninstall_id = Some(ext.manifest.id.clone());
                            }
                        });
                    });
                });
            });
    });

    if let Some((id, enabled)) = toggle_enabled {
        match app.engine.extension_set_enabled(&id, enabled) {
            Ok(info) => {
                app.extensions_state.refresh(&app.engine);
                app.sync_extension_tabs();
                app.notify(if enabled {
                    format!("Loaded '{}'.", info.manifest.name)
                } else {
                    format!("Unloaded '{}'.", info.manifest.name)
                });
            }
            Err(err) => app.notify(format!("Toggle failed: {err:#}")),
        }
    }
    if let Some(id) = uninstall_id {
        if app.engine.extension_uninstall(&id).is_ok() {
            app.extensions_state.refresh(&app.engine);
            app.sync_extension_tabs();
            app.notify(format!("Uninstalled '{id}'."));
        }
    }
    if let Some(id) = edit_id {
        app.extensions_state.edit_extension(&app.engine, &id);
    }
    if let Some(id) = duplicate_id {
        app.extensions_state.duplicate_extension(&app.engine, &id);
    }
    if let Some(id) = clear_output_id {
        app.engine.extension_clear_output(&id);
    }
    if let Some(tab) = open_tab_target {
        app.tab = tab;
    }
}

fn show_developer_studio(app: &mut VexorApp, ctx: &Context) {
    let mut validate = false;
    let mut save = false;
    let mut delete = false;

    egui::CentralPanel::default().show(ctx, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.strong("Templates:");
            if ui.button("Native Suite Tab Tool").clicked() {
                app.extensions_state
                    .load_template(ExtensionTemplate::NativeTabTool);
            }
            if ui.button("Passive Traffic Hook (onFlow)").clicked() {
                app.extensions_state
                    .load_template(ExtensionTemplate::PassiveFlowHook);
            }
            if ui.button("Active Scanner").clicked() {
                app.extensions_state
                    .load_template(ExtensionTemplate::ActiveScanner);
            }
            if ui.button("Blank").clicked() {
                app.extensions_state.load_template(ExtensionTemplate::Blank);
            }

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if icon_button(
                    ui,
                    Icon::Save,
                    "Save & Install",
                    Some(accent(ui)),
                    Color32::WHITE,
                    "Validate, write to disk, and immediately mount in Vexor",
                )
                .clicked()
                {
                    save = true;
                }
                if ui.button("Validate").clicked() {
                    validate = true;
                }
                if app.extensions_state.editor_can_delete && ui.button("Delete Override").clicked() {
                    delete = true;
                }
            });
        });

        if let Some((ok, message)) = &app.extensions_state.editor_message {
            ui.add_space(4.0);
            ui.colored_label(if *ok { GREEN } else { RED }, message);
        }

        ui.add_space(6.0);
        ui.collapsing("Vexor Extension API Reference (Burp Montoya-style)", |ui| {
            ui.label(
                RichText::new("Callbacks on globalThis.VexorExtension (implement any combination):")
                    .strong()
                    .small(),
            );
            ui.label(RichText::new("• renderUi({ tab_id, storage, config, jobs }) -> { title, subtitle, blocks: [...] }  (native top-level tab UI)").small());
            ui.label(RichText::new("• onUiAction({ action, payload, storage, config }) -> Host Effects").small());
            ui.label(RichText::new("• onFlow({ flow, storage, config }) -> Host Effects  (requires hooks.on_flow: true in manifest)").small());
            ui.label(RichText::new("• onContextMenu({ menu_id, flow, storage, config }) -> Host Effects  (requires context_menus in manifest)").small());
            ui.label(RichText::new("• start({ context }) & onResult({ context, state, result }) -> Active multi-step HTTP jobs (single/race/pipeline/H2)").small());
            ui.add_space(4.0);
            ui.label(
                RichText::new("Host Effects returnable from callbacks: storage, findings, flow_updates ({ flow_id, add_tags, note, highlight }), send_to_repeater, badge ({ text, level }), open_tab, notify, start_job, logs.")
                    .small()
                    .color(text_muted(ui)),
            );
            ui.label(
                RichText::new("Built-in globalThis.vexor stdlib: base64Encode, base64Decode, base64UrlEncode, base64UrlDecode, urlEncode, urlDecode, parseHttp, buildHttp, getHeader, setHeader, removeHeader, safeJson.")
                    .small()
                    .color(text_muted(ui)),
            );
        });

        ui.add_space(6.0);
        ui.columns(2, |columns| {
            columns[0].strong("manifest.json");
            ScrollArea::vertical()
                .id_salt("ext_dev_manifest")
                .show(&mut columns[0], |ui| {
                    ui.add(
                        TextEdit::multiline(&mut app.extensions_state.manifest_draft)
                            .desired_width(f32::INFINITY)
                            .desired_rows(26)
                            .font(egui::TextStyle::Monospace)
                            .code_editor(),
                    );
                });

            columns[1].strong("extension.js");
            ScrollArea::vertical()
                .id_salt("ext_dev_source")
                .show(&mut columns[1], |ui| {
                    ui.add(
                        TextEdit::multiline(&mut app.extensions_state.source_draft)
                            .desired_width(f32::INFINITY)
                            .desired_rows(26)
                            .font(egui::TextStyle::Monospace)
                            .code_editor(),
                    );
                });
        });
    });

    if validate || save {
        match serde_json::from_str::<ExtensionManifest>(&app.extensions_state.manifest_draft) {
            Ok(manifest) => {
                let request = ExtensionSaveRequest {
                    manifest,
                    source: app.extensions_state.source_draft.clone(),
                };
                if validate {
                    match app.engine.extension_validate(request) {
                        Ok(()) => {
                            app.extensions_state.editor_message =
                                Some((true, "Valid manifest and JavaScript contract.".into()));
                        }
                        Err(err) => {
                            app.extensions_state.editor_message =
                                Some((false, format!("Validation failed: {err:#}")));
                        }
                    }
                } else {
                    match app.engine.extension_save(request) {
                        Ok(doc) => {
                            let id = doc.manifest.id.clone();
                            let name = doc.manifest.name.clone();
                            app.extensions_state.editor_original = Some(id.clone());
                            app.extensions_state.editor_can_delete = true;
                            app.extensions_state.selected_extension = Some(id);
                            app.extensions_state.refresh(&app.engine);
                            app.sync_extension_tabs();
                            app.extensions_state.editor_message = Some((
                                true,
                                format!(
                                    "Saved & mounted '{}' ({}).",
                                    name,
                                    doc.source_path.unwrap_or_default()
                                ),
                            ));
                            app.notify(format!("Extension '{name}' saved and mounted live."));
                        }
                        Err(err) => {
                            app.extensions_state.editor_message =
                                Some((false, format!("Save failed: {err:#}")));
                        }
                    }
                }
            }
            Err(err) => {
                app.extensions_state.editor_message =
                    Some((false, format!("Invalid manifest JSON: {err}")));
            }
        }
    }

    if delete {
        if let Some(id) = app.extensions_state.editor_original.clone() {
            match app.engine.extension_delete(&id) {
                Ok(true) => {
                    app.extensions_state.editor_can_delete = false;
                    app.extensions_state.refresh(&app.engine);
                    app.sync_extension_tabs();
                    app.extensions_state.editor_message =
                        Some((true, format!("Deleted local override for '{id}'.")));
                    app.notify(format!("Deleted local override for '{id}'."));
                }
                Ok(false) => {
                    app.extensions_state.editor_message =
                        Some((false, "No local override to delete.".into()));
                }
                Err(err) => {
                    app.extensions_state.editor_message =
                        Some((false, format!("Delete failed: {err:#}")));
                }
            }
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
    fn renders_store_installed_manager_and_native_extension_tab() {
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

        // 1. Extensions Store renders all built-in + showcase extensions
        app.tab = MainTab::Extensions;
        let store_out = context.run(egui::RawInput::default(), |ctx| show(&mut app, ctx));
        assert!(output_contains(&store_out, "Request Smuggler"));
        assert!(output_contains(&store_out, "Secret & Token Hunter"));
        assert!(output_contains(&store_out, "JWT Workbench"));
        assert!(output_contains(&store_out, "Install External Extension"));

        // 2. Developer Studio renders manifest.json & extension.js editor
        app.extensions_state.subtab = ExtensionManagerSubTab::Develop;
        let dev_out = context.run(egui::RawInput::default(), |ctx| show(&mut app, ctx));
        assert!(output_contains(&dev_out, "manifest.json"));
        assert!(output_contains(&dev_out, "extension.js"));
        assert!(output_contains(&dev_out, "Save & Install"));

        // 3. Installed extensions mount freely as top-level Suite Tabs in tab_order!
        assert!(app.tab_order.iter().any(|t| matches!(
            t,
            MainTab::ExtensionTab { extension_id, .. } if extension_id == "secret-hunter"
        )));
        assert!(app.tab_order.iter().any(|t| matches!(
            t,
            MainTab::ExtensionTab { extension_id, .. } if extension_id == "jwt-workbench"
        )));

        // 4. Native top-level tab renders Secret Hunter declarative UI directly
        let ws_out = context.run(egui::RawInput::default(), |ctx| {
            crate::tabs::extension_workspace::show(&mut app, ctx, "secret-hunter", "main")
        });
        assert!(output_contains(&ws_out, "Secret & Token Hunter"));
        assert!(output_contains(&ws_out, "LIVE HOOK ON"));
    }
}
