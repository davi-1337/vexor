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
use crate::icons::{inline_icon, Icon};
use crate::theme::{
    accent, is_dark, mini_badge, pill, status_color_for, text_muted, ACCENT_CYAN, AMBER, GREEN, RED,
};

pub struct ExtensionsTabState {
    pub extensions: Vec<ExtensionInfo>,
    pub errors: Vec<String>,
    pub jobs: Vec<ExtensionJobSnapshot>,
    pub selected_extension: Option<String>,
    pub selected_job: Option<String>,
    pub selected_exchange: Option<String>,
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
            selected_job: None,
            selected_exchange: None,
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

    fn reset_config(&mut self) {
        self.config = self
            .selected_extension
            .as_ref()
            .and_then(|id| {
                self.extensions
                    .iter()
                    .find(|extension| &extension.manifest.id == id)
            })
            .map(|extension| extension.manifest.default_config.clone())
            .unwrap_or_else(|| Value::Object(Map::new()));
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
        self.reset_config();
    }

    fn new_extension(&mut self) {
        let manifest = ExtensionManifest {
            id: "custom-extension".into(),
            name: "Custom Extension".into(),
            version: "1.0.0".into(),
            description: "Custom active Vexor extension".into(),
            entry: "extension.js".into(),
            author: String::new(),
            default_config: serde_json::json!({"timeout_ms": 5000}),
            config_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "timeout_ms": {"type": "integer", "minimum": 500, "maximum": 30000}
                }
            }),
        };
        self.editor_original = None;
        self.editor_can_delete = false;
        self.manifest_draft = serde_json::to_string_pretty(&manifest).unwrap();
        self.source_draft = r#"globalThis.VexorExtension = {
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
"#
        .into();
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
    egui::SidePanel::left("extensions_catalog")
        .default_width(265.0)
        .min_width(220.0)
        .show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.heading("Extensions");
                if ui.small_button("Reload").clicked() {
                    reload = true;
                }
                if ui.small_button("New").clicked() {
                    app.extensions_state.new_extension();
                }
            });
            ui.horizontal(|ui| {
                if ui.small_button("Edit").clicked() {
                    app.extensions_state.edit_selected(&app.engine);
                }
                if ui.small_button("Duplicate").clicked() {
                    app.extensions_state.duplicate_selected(&app.engine);
                }
            });
            ui.label(
                RichText::new("Sandboxed JavaScript · active requests through Vexor")
                    .small()
                    .color(text_muted(ui)),
            );
            ui.separator();
            ScrollArea::vertical().show(ui, |ui| {
                for extension in app.extensions_state.extensions.clone() {
                    let selected = app.extensions_state.selected_extension.as_deref()
                        == Some(extension.manifest.id.as_str());
                    if ui
                        .selectable_label(
                            selected,
                            RichText::new(&extension.manifest.name).strong(),
                        )
                        .on_hover_text(&extension.manifest.description)
                        .clicked()
                    {
                        app.extensions_state
                            .select_extension(&extension.manifest.id);
                    }
                    ui.horizontal_wrapped(|ui| {
                        mini_badge(ui, &extension.manifest.version, ACCENT_CYAN);
                        if extension.builtin {
                            mini_badge(ui, "DEFAULT", GREEN);
                        } else {
                            mini_badge(ui, "LOCAL", AMBER);
                        }
                    });
                    ui.add_space(8.0);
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

    let selected_extension = app
        .extensions_state
        .extensions
        .iter()
        .find(|extension| {
            Some(&extension.manifest.id) == app.extensions_state.selected_extension.as_ref()
        })
        .cloned();
    let mut start = false;
    egui::TopBottomPanel::top("extension_setup")
        .resizable(true)
        .default_height(330.0)
        .max_height(520.0)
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
            });
            ui.label(RichText::new(&extension.manifest.description).color(text_muted(ui)));
            if let Some(path) = &extension.source_path {
                ui.label(RichText::new(path).small().monospace().color(text_muted(ui)));
            }
            ui.separator();
            ui.columns(2, |columns| {
                ScrollArea::vertical().id_salt("extension_request_editor").show(&mut columns[0], |ui| {
                    ui.strong("Target");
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
                    if crate::icons::icon_button(
                        ui,
                        crate::icons::Icon::Sparkles,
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
                    show_config_schema(ui, &extension.manifest.config_schema, &mut app.extensions_state.config);
                    show_advanced_config(ui, &mut app.extensions_state);
                });
            });
        });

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
                    config: app.extensions_state.config.clone(),
                };
                match app.engine.extension_start(request) {
                    Ok(job) => {
                        app.extensions_state.selected_job = Some(job.id);
                        app.extensions_state.selected_exchange = None;
                        app.extensions_state.refresh(&app.engine);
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
                    if inline_icon(ui, Icon::Stop, 24.0, RED)
                        .on_hover_text("Cancel job")
                        .clicked()
                    {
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
