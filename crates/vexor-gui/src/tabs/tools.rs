//! Decoder, Comparer, Findings, and Settings & Scope tabs.

use egui::{Color32, Context, RichText, ScrollArea, TextEdit};
use egui_extras::{Column, TableBuilder};
use vexor_core::codec::{smart_decode, Transform};
use vexor_core::comparer::{diff_lines, DiffKind, DiffSummary};
use vexor_core::config::Settings;
use vexor_core::model::{Finding, FlowId, FlowSummary, Severity};
use vexor_core::VexorEngine;

use crate::app::VexorApp;
use crate::theme::{pill, severity_color, GREEN, RED, TEXT_MUTED};

#[derive(Clone)]
struct FindingEditor {
    id: Option<i64>,
    severity: Severity,
    title: String,
    host: String,
    path: String,
    summary: String,
    steps_to_reproduce: String,
    impact: String,
    flow_ids: Vec<FlowId>,
    flow_to_add: Option<FlowId>,
    flow_choices: Vec<FlowSummary>,
}

impl FindingEditor {
    fn draft(engine: &VexorEngine) -> Self {
        Self {
            id: None,
            severity: Severity::Medium,
            title: String::new(),
            host: String::new(),
            path: String::new(),
            summary: String::new(),
            steps_to_reproduce: String::new(),
            impact: String::new(),
            flow_ids: Vec::new(),
            flow_to_add: None,
            flow_choices: recent_flows(engine),
        }
    }

    fn existing(engine: &VexorEngine, finding: &Finding) -> Self {
        Self {
            id: Some(finding.id),
            severity: finding.severity,
            title: finding.title.clone(),
            host: finding.host.clone(),
            path: finding.path.clone(),
            summary: finding.summary.clone(),
            steps_to_reproduce: finding.steps_to_reproduce.clone(),
            impact: finding.impact.clone(),
            flow_ids: finding.flow_ids.clone(),
            flow_to_add: None,
            flow_choices: recent_flows(engine),
        }
    }
}

fn recent_flows(engine: &VexorEngine) -> Vec<FlowSummary> {
    engine
        .query_flows("", 1000, 0, false)
        .map(|(flows, _)| flows)
        .unwrap_or_default()
}

pub struct ToolsState {
    // Decoder
    pub decoder_input: String,
    pub decoder_output: String,
    pub decoder_steps: String,
    pub decoder_transform: Transform,
    // Comparer
    pub comp_left: String,
    pub comp_right: String,
    pub comp_diff: Option<DiffSummary>,
    // Findings
    pub findings: Vec<Finding>,
    pub selected_finding: Option<usize>,
    pub findings_min_sev: Option<Severity>,
    pub findings_filter: String,
    finding_editor: Option<FindingEditor>,
    // Settings & Scope
    pub settings_buf: Settings,
    pub scope_include_text: String,
    pub scope_exclude_text: String,
    pub ignore_hosts_text: String,
}

impl ToolsState {
    pub fn new(engine: &VexorEngine) -> Self {
        let s = engine.settings();
        let findings = engine.findings().unwrap_or_default();
        Self {
            decoder_input: String::new(),
            decoder_output: String::new(),
            decoder_steps: String::new(),
            decoder_transform: Transform::Smart,
            comp_left: String::new(),
            comp_right: String::new(),
            comp_diff: None,
            findings,
            selected_finding: None,
            findings_min_sev: None,
            findings_filter: String::new(),
            finding_editor: None,
            scope_include_text: s.scope.include.join("\n"),
            scope_exclude_text: s.scope.exclude.join("\n"),
            ignore_hosts_text: s.ignore_hosts.join("\n"),
            settings_buf: s,
        }
    }

    pub fn sync_settings(&mut self, engine: &VexorEngine) {
        let s = engine.settings();
        self.scope_include_text = s.scope.include.join("\n");
        self.scope_exclude_text = s.scope.exclude.join("\n");
        self.ignore_hosts_text = s.ignore_hosts.join("\n");
        self.settings_buf = s;
    }

    pub fn refresh_findings(&mut self, engine: &VexorEngine) {
        let selected_id = self
            .selected_finding
            .and_then(|idx| self.findings.get(idx))
            .map(|finding| finding.id);
        self.findings = engine.findings().unwrap_or_default();
        self.selected_finding = selected_id
            .and_then(|id| self.findings.iter().position(|finding| finding.id == id));
    }

    pub fn run_decoder(&mut self) {
        if self.decoder_transform == Transform::Smart {
            let (steps, out) = smart_decode(&self.decoder_input);
            self.decoder_steps = if steps.is_empty() {
                "No layered encoding detected".into()
            } else {
                format!("Unwrapped chain: {}", steps.join(" -> "))
            };
            self.decoder_output = out;
        } else {
            self.decoder_steps = self.decoder_transform.label().to_string();
            match self.decoder_transform.apply(&self.decoder_input) {
                Ok(out) => self.decoder_output = out,
                Err(e) => self.decoder_output = format!("Error: {e}"),
            }
        }
    }

    pub fn recompute_diff(&mut self) {
        self.comp_diff = Some(diff_lines(&self.comp_left, &self.comp_right));
    }
}

pub fn show_decoder(app: &mut VexorApp, ctx: &Context) {
    egui::CentralPanel::default().show(ctx, |ui| {
        ui.horizontal_wrapped(|ui| {
            for t in Transform::ALL {
                let selected = app.tools.decoder_transform == *t;
                if ui.selectable_label(selected, t.label()).clicked() {
                    app.tools.decoder_transform = *t;
                    app.tools.run_decoder();
                }
            }
        });
        ui.separator();

        ui.horizontal(|ui| {
            if !app.tools.decoder_steps.is_empty() {
                pill(ui, &app.tools.decoder_steps, crate::theme::accent(ui));
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("Copy Output").clicked() {
                    ui.output_mut(|o| o.copied_text = app.tools.decoder_output.clone());
                }
                if crate::icons::icon_button(
                    ui,
                    crate::icons::Icon::ChevronUp,
                    "Use Output as Input",
                    None,
                    ui.visuals().text_color(),
                    "Feed decoded output back into input",
                )
                .clicked()
                {
                    app.tools.decoder_input = app.tools.decoder_output.clone();
                    app.tools.run_decoder();
                }
            });
        });

        ui.columns(2, |cols| {
            cols[0].strong("Input");
            if cols[0]
                .add(
                    TextEdit::multiline(&mut app.tools.decoder_input)
                        .hint_text("Paste URL-encoded, Base64, Hex, HTML-escaped, or JWT token...")
                        .font(egui::TextStyle::Monospace)
                        .code_editor()
                        .desired_width(f32::INFINITY)
                        .desired_rows(28),
                )
                .changed()
            {
                app.tools.run_decoder();
            }

            cols[1].strong("Decoded / Transformed Output");
            cols[1].add(
                TextEdit::multiline(&mut app.tools.decoder_output)
                    .font(egui::TextStyle::Monospace)
                    .code_editor()
                    .desired_width(f32::INFINITY)
                    .desired_rows(28),
            );
        });
    });
}

pub fn show_comparer(app: &mut VexorApp, ctx: &Context) {
    egui::CentralPanel::default().show(ctx, |ui| {
        ui.horizontal(|ui| {
            ui.strong("Response / Payload Comparer");
            if ui
                .add(egui::Button::new(RichText::new("Compare").color(Color32::BLACK).strong()).fill(crate::theme::accent(ui)))
                .clicked()
            {
                app.tools.recompute_diff();
            }
            if ui.button("Swap Left <-> Right").clicked() {
                std::mem::swap(&mut app.tools.comp_left, &mut app.tools.comp_right);
                app.tools.recompute_diff();
            }
            if let Some(d) = &app.tools.comp_diff {
                pill(ui, &format!("+{} added", d.added), GREEN);
                pill(ui, &format!("-{} removed", d.removed), RED);
                ui.label(RichText::new(format!("{} unchanged", d.unchanged)).color(TEXT_MUTED));
            }
        });
        ui.separator();

        ui.columns(2, |cols| {
            cols[0].label("Left (Baseline)");
            if cols[0]
                .add(
                    TextEdit::multiline(&mut app.tools.comp_left)
                        .font(egui::TextStyle::Monospace)
                        .code_editor()
                        .desired_width(f32::INFINITY)
                        .desired_rows(11),
                )
                .changed()
            {
                app.tools.recompute_diff();
            }

            cols[1].label("Right (Modified)");
            if cols[1]
                .add(
                    TextEdit::multiline(&mut app.tools.comp_right)
                        .font(egui::TextStyle::Monospace)
                        .code_editor()
                        .desired_width(f32::INFINITY)
                        .desired_rows(11),
                )
                .changed()
            {
                app.tools.recompute_diff();
            }
        });
        ui.separator();

        ScrollArea::vertical().id_salt("comparer_diff_scroll").show(ui, |ui| {
            if let Some(diff) = &app.tools.comp_diff {
                for line in &diff.lines {
                    let (prefix, bg, fg) = match line.kind {
                        DiffKind::Equal => (" ", Color32::TRANSPARENT, TEXT_MUTED),
                        DiffKind::Insert => ("+", Color32::from_rgba_unmultiplied(34, 197, 94, 34), GREEN),
                        DiffKind::Delete => ("-", Color32::from_rgba_unmultiplied(239, 68, 68, 34), RED),
                    };
                    egui::Frame::none().fill(bg).show(ui, |ui| {
                        ui.label(RichText::new(format!("{prefix} {}", line.text)).monospace().color(fg));
                    });
                }
            }
        });
    });
}

pub fn show_findings(app: &mut VexorApp, ctx: &Context) {
    let selected = app
        .tools
        .selected_finding
        .and_then(|idx| app.tools.findings.get(idx))
        .cloned();

    if app.tools.finding_editor.is_some() || selected.is_some() {
        let mut save = false;
        let mut cancel = false;
        let mut delete_id = None;
        let mut edit_finding = None;
        let mut jump_flow = None;
        let mut repeater_flow = None;

        egui::TopBottomPanel::bottom("finding_detail_panel")
            .resizable(true)
            .default_height(390.0)
            .show(ctx, |ui| {
                ScrollArea::vertical().id_salt("finding_report_scroll").show(ui, |ui| {
                    if let Some(editor) = app.tools.finding_editor.as_mut() {
                        ui.horizontal(|ui| {
                            ui.heading(if editor.id.is_some() { "Edit Report" } else { "New Report" });
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if ui.button("Cancel").clicked() {
                                    cancel = true;
                                }
                                if ui
                                    .add(egui::Button::new(RichText::new("Save Report").color(Color32::BLACK).strong()).fill(crate::theme::accent(ui)))
                                    .clicked()
                                {
                                    save = true;
                                }
                            });
                        });
                        ui.separator();

                        egui::Grid::new("finding_editor_metadata").num_columns(2).spacing([12.0, 8.0]).show(ui, |ui| {
                            ui.label("Title:");
                            ui.add(
                                TextEdit::singleline(&mut editor.title)
                                    .hint_text("Short, specific vulnerability title")
                                    .desired_width(f32::INFINITY),
                            );
                            ui.end_row();

                            ui.label("Severity:");
                            egui::ComboBox::from_id_salt("finding_editor_severity")
                                .selected_text(editor.severity.as_str())
                                .show_ui(ui, |ui| {
                                    for severity in [
                                        Severity::Info,
                                        Severity::Low,
                                        Severity::Medium,
                                        Severity::High,
                                        Severity::Critical,
                                    ] {
                                        ui.selectable_value(&mut editor.severity, severity, severity.as_str());
                                    }
                                });
                            ui.end_row();

                            ui.label("Host:");
                            ui.add(TextEdit::singleline(&mut editor.host).hint_text("example.com").desired_width(f32::INFINITY));
                            ui.end_row();

                            ui.label("Path:");
                            ui.add(TextEdit::singleline(&mut editor.path).hint_text("/vulnerable/endpoint").desired_width(f32::INFINITY));
                            ui.end_row();
                        });

                        ui.add_space(8.0);
                        ui.strong("Summary");
                        ui.add(
                            TextEdit::multiline(&mut editor.summary)
                                .hint_text("What is vulnerable, and why?")
                                .desired_width(f32::INFINITY)
                                .desired_rows(4),
                        );
                        ui.strong("Steps to Reproduce");
                        ui.add(
                            TextEdit::multiline(&mut editor.steps_to_reproduce)
                                .hint_text("1. Send the request…\n2. Observe…")
                                .desired_width(f32::INFINITY)
                                .desired_rows(7),
                        );
                        ui.strong("Impact");
                        ui.add(
                            TextEdit::multiline(&mut editor.impact)
                                .hint_text("Concrete security impact for an attacker")
                                .desired_width(f32::INFINITY)
                                .desired_rows(4),
                        );

                        ui.add_space(8.0);
                        ui.strong("Reproduction Flows");
                        ui.label(RichText::new("Attach every captured request needed to verify the report.").small().color(TEXT_MUTED));
                        ui.horizontal(|ui| {
                            egui::ComboBox::from_id_salt("finding_flow_picker")
                                .selected_text(match editor.flow_to_add {
                                    Some(id) => format!("Flow #{id}"),
                                    None => "Select a captured flow…".into(),
                                })
                                .show_ui(ui, |ui| {
                                    for flow in &editor.flow_choices {
                                        ui.selectable_value(
                                            &mut editor.flow_to_add,
                                            Some(flow.id),
                                            format!("#{} {} {}{}", flow.id, flow.method, flow.host, flow.path),
                                        );
                                    }
                                });
                            if ui.add_enabled(editor.flow_to_add.is_some(), egui::Button::new("Add Flow")).clicked() {
                                if let Some(id) = editor.flow_to_add.take() {
                                    if !editor.flow_ids.contains(&id) {
                                        editor.flow_ids.push(id);
                                    }
                                }
                            }
                            if editor.flow_choices.is_empty() {
                                ui.label(RichText::new("No captured flows available.").color(TEXT_MUTED));
                            }
                        });

                        let mut remove_flow = None;
                        for (position, flow_id) in editor.flow_ids.iter().enumerate() {
                            ui.horizontal(|ui| {
                                ui.label(RichText::new(format!("Flow #{flow_id}")).monospace());
                                if ui.small_button("Jump").clicked() {
                                    jump_flow = Some(*flow_id);
                                }
                                if ui.small_button("Send to Repeater").clicked() {
                                    repeater_flow = Some(*flow_id);
                                }
                                if ui.small_button("Remove").clicked() {
                                    remove_flow = Some(position);
                                }
                            });
                        }
                        if let Some(position) = remove_flow {
                            editor.flow_ids.remove(position);
                        }
                    } else if let Some(finding) = selected.as_ref() {
                        ui.horizontal(|ui| {
                            pill(ui, finding.severity.as_str().to_uppercase().as_str(), severity_color(finding.severity));
                            ui.heading(&finding.title);
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if ui.button(RichText::new("Delete").color(RED)).clicked() {
                                    delete_id = Some(finding.id);
                                }
                                if ui.button("Edit Report").clicked() {
                                    edit_finding = Some(finding.clone());
                                }
                                if ui.button("Copy Report").clicked() {
                                    ui.output_mut(|output| output.copied_text = finding.to_markdown());
                                }
                            });
                        });
                        ui.label(
                            RichText::new(format!("{}  {}", finding.host, finding.path))
                                .monospace()
                                .color(TEXT_MUTED),
                        );
                        ui.separator();

                        ui.strong("Summary");
                        ui.label(if finding.summary.trim().is_empty() { "Not provided." } else { &finding.summary });
                        ui.add_space(6.0);
                        ui.strong("Steps to Reproduce");
                        ui.label(if finding.steps_to_reproduce.trim().is_empty() {
                            "Not provided."
                        } else {
                            &finding.steps_to_reproduce
                        });
                        ui.add_space(6.0);
                        ui.strong("Impact");
                        ui.label(if finding.impact.trim().is_empty() { "Not provided." } else { &finding.impact });

                        ui.add_space(8.0);
                        ui.strong("Reproduction Flows");
                        if finding.flow_ids.is_empty() {
                            ui.label(RichText::new("No reproduction flows attached.").color(TEXT_MUTED));
                        }
                        for flow_id in &finding.flow_ids {
                            ui.horizontal(|ui| {
                                ui.label(RichText::new(format!("Flow #{flow_id}")).monospace());
                                if ui.button(format!("Jump to Flow #{flow_id}")).clicked() {
                                    jump_flow = Some(*flow_id);
                                }
                                if ui.button("Send to Repeater").clicked() {
                                    repeater_flow = Some(*flow_id);
                                }
                            });
                        }
                    }
                });
            });

        if let Some(finding) = edit_finding {
            app.tools.finding_editor = Some(FindingEditor::existing(&app.engine, &finding));
        }
        if save {
            if let Some(editor) = app.tools.finding_editor.clone() {
                if editor.title.trim().is_empty() {
                    app.toast = Some("A report title is required.".into());
                } else {
                    let result = match editor.id {
                        Some(id) => app.engine.update_finding(
                            id,
                            editor.severity,
                            editor.title,
                            editor.host,
                            editor.path,
                            editor.summary,
                            editor.steps_to_reproduce,
                            editor.impact,
                            editor.flow_ids,
                        ),
                        None => app.engine.add_finding(
                            editor.severity,
                            editor.title,
                            editor.host,
                            editor.path,
                            editor.summary,
                            editor.steps_to_reproduce,
                            editor.impact,
                            editor.flow_ids,
                        ),
                    };
                    match result {
                        Ok(finding) => {
                            let id = finding.id;
                            app.tools.refresh_findings(&app.engine);
                            app.tools.selected_finding = app.tools.findings.iter().position(|finding| finding.id == id);
                            app.tools.finding_editor = None;
                            app.toast = Some("Report saved.".into());
                        }
                        Err(error) => app.toast = Some(format!("Failed to save report: {error}")),
                    }
                }
            }
        }
        if cancel {
            app.tools.finding_editor = None;
        }
        if let Some(id) = delete_id {
            match app.engine.delete_finding(id) {
                Ok(()) => {
                    app.tools.refresh_findings(&app.engine);
                    app.tools.selected_finding = None;
                    app.tools.finding_editor = None;
                    app.toast = Some("Report deleted.".into());
                }
                Err(error) => app.toast = Some(format!("Failed to delete report: {error}")),
            }
        }
        if let Some(flow_id) = jump_flow {
            app.jump_to_flow(flow_id);
        }
        if let Some(flow_id) = repeater_flow {
            app.send_flow_to_repeater(flow_id);
        }
    }

    egui::CentralPanel::default().show(ctx, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.heading("Security Reports");
            ui.separator();
            ui.selectable_value(&mut app.tools.findings_min_sev, None, "All severities");
            for severity in [Severity::Low, Severity::Medium, Severity::High, Severity::Critical] {
                ui.selectable_value(
                    &mut app.tools.findings_min_sev,
                    Some(severity),
                    format!("≥ {}", severity.as_str()),
                );
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("New Report").clicked() {
                    app.tools.finding_editor = Some(FindingEditor::draft(&app.engine));
                    app.tools.selected_finding = None;
                }
            });
        });
        ui.horizontal(|ui| {
            ui.label("Filter:");
            ui.add(
                TextEdit::singleline(&mut app.tools.findings_filter)
                    .hint_text("Title, host, path, or report text…")
                    .desired_width(320.0),
            );
        });
        ui.separator();

        let query = app.tools.findings_filter.trim().to_lowercase();
        let filtered: Vec<(usize, &Finding)> = app
            .tools
            .findings
            .iter()
            .enumerate()
            .filter(|(_, finding)| {
                app.tools.findings_min_sev.map(|minimum| finding.severity >= minimum).unwrap_or(true)
                    && (query.is_empty()
                        || [
                            &finding.title,
                            &finding.host,
                            &finding.path,
                            &finding.summary,
                            &finding.steps_to_reproduce,
                            &finding.impact,
                        ]
                        .iter()
                        .any(|text| text.to_lowercase().contains(&query)))
            })
            .collect();

        let mut select_idx = app.tools.selected_finding;
        TableBuilder::new(ui)
            .striped(true)
            .resizable(true)
            .column(Column::initial(90.0))
            .column(Column::initial(260.0))
            .column(Column::initial(180.0))
            .column(Column::remainder())
            .column(Column::initial(70.0))
            .header(22.0, |mut header| {
                for column in ["Severity", "Title", "Host", "Path", "Flows"] {
                    header.col(|ui| {
                        ui.strong(column);
                    });
                }
            })
            .body(|body| {
                body.rows(24.0, filtered.len(), |mut row| {
                    let (original_index, finding) = filtered[row.index()];
                    row.set_selected(select_idx == Some(original_index));
                    row.col(|ui| {
                        pill(ui, &finding.severity.as_str().to_uppercase(), severity_color(finding.severity));
                    });
                    row.col(|ui| {
                        if ui.selectable_label(select_idx == Some(original_index), &finding.title).clicked() {
                            select_idx = Some(original_index);
                        }
                    });
                    row.col(|ui| {
                        ui.label(RichText::new(&finding.host).monospace());
                    });
                    row.col(|ui| {
                        ui.label(RichText::new(&finding.path).monospace().color(TEXT_MUTED));
                    });
                    row.col(|ui| {
                        ui.label(finding.flow_ids.len().to_string());
                    });
                });
            });
        if select_idx != app.tools.selected_finding {
            app.tools.finding_editor = None;
        }
        app.tools.selected_finding = select_idx;
    });
}

pub fn show_settings(app: &mut VexorApp, ctx: &Context) {
    egui::CentralPanel::default().show(ctx, |ui| {
        ScrollArea::vertical().show(ui, |ui| {
            ui.columns(2, |cols| {
                // Left: Scope & Filtering
                cols[0].heading("Target Scope");
                cols[0].label(
                    RichText::new("Patterns: *.example.com, api.example.com:8443/v1, or re:^https://... (one per line)")
                        .small()
                        .color(TEXT_MUTED),
                );
                cols[0].strong("Include in Scope:");
                cols[0].add(
                    TextEdit::multiline(&mut app.tools.scope_include_text)
                        .font(egui::TextStyle::Monospace)
                        .desired_width(f32::INFINITY)
                        .desired_rows(6),
                );
                cols[0].strong("Exclude from Scope:");
                cols[0].add(
                    TextEdit::multiline(&mut app.tools.scope_exclude_text)
                        .font(egui::TextStyle::Monospace)
                        .desired_width(f32::INFINITY)
                        .desired_rows(5),
                );

                cols[0].add_space(10.0);
                cols[0].strong("Drop Noise Filter (VQL — matching flows are never stored):");
                cols[0].add(
                    TextEdit::singleline(&mut app.tools.settings_buf.drop_filter)
                        .hint_text("e.g. host:google-analytics.com or ext:woff2")
                        .font(egui::TextStyle::Monospace)
                        .desired_width(f32::INFINITY),
                );

                cols[0].add_space(12.0);
                cols[0].heading("UI & Search Experience");
                if cols[0]
                    .checkbox(
                        &mut app.theme_settings.vql_autocomplete,
                        "Enable VQL search autocomplete (Caido-style suggestions on Tab)",
                    )
                    .changed()
                {
                    let _ = app.theme_settings.save(&app.engine.paths().home);
                    app.notify(if app.theme_settings.vql_autocomplete {
                        "VQL autocomplete enabled."
                    } else {
                        "VQL autocomplete disabled."
                    });
                }
                cols[0].horizontal(|ui| {
                    ui.label(
                        RichText::new(format!("{} saved search presets", app.theme_settings.search_presets.len()))
                            .small()
                            .color(TEXT_MUTED),
                    );
                    if ui.small_button("Reset Default Presets").clicked() {
                        app.theme_settings.search_presets = crate::theme::default_search_presets();
                        let _ = app.theme_settings.save(&app.engine.paths().home);
                        app.notify("Search presets reset to defaults.");
                    }
                });

                // Right: Proxy, TLS CA & Browser Defaults
                cols[1].heading("Proxy & Browser Settings");
                egui::Grid::new("settings_grid").num_columns(2).spacing([12.0, 8.0]).show(&mut cols[1], |ui| {
                    ui.label("Proxy Listen Host:");
                    ui.text_edit_singleline(&mut app.tools.settings_buf.proxy_host);
                    ui.end_row();

                    ui.label("Proxy Listen Port:");
                    let mut p = app.tools.settings_buf.proxy_port as u32;
                    if ui.add(egui::DragValue::new(&mut p).range(1..=65535)).changed() {
                        app.tools.settings_buf.proxy_port = p as u16;
                    }
                    ui.end_row();

                    ui.label("Upstream Proxy:");
                    let mut up = app.tools.settings_buf.upstream_proxy.clone().unwrap_or_default();
                    if ui.add(TextEdit::singleline(&mut up).hint_text("http://127.0.0.1:8081")).changed() {
                        app.tools.settings_buf.upstream_proxy = if up.trim().is_empty() { None } else { Some(up) };
                    }
                    ui.end_row();

                    ui.label("Browser Executable:");
                    let mut bexe = app.tools.settings_buf.browser_executable.clone().unwrap_or_default();
                    if ui.add(TextEdit::singleline(&mut bexe).hint_text("(auto-detect Chrome/Chromium)")).changed() {
                        app.tools.settings_buf.browser_executable = if bexe.trim().is_empty() { None } else { Some(bexe) };
                    }
                    ui.end_row();

                    ui.label("Browser Viewport:");
                    ui.horizontal(|ui| {
                        ui.add(egui::DragValue::new(&mut app.tools.settings_buf.browser_width).range(320..=3840));
                        ui.label("×");
                        ui.add(egui::DragValue::new(&mut app.tools.settings_buf.browser_height).range(240..=2160));
                    });
                    ui.end_row();
                });

                cols[1].add_space(8.0);
                cols[1].strong("TLS Passthrough / Ignore Hosts (regex, one per line):");
                cols[1].add(
                    TextEdit::multiline(&mut app.tools.ignore_hosts_text)
                        .font(egui::TextStyle::Monospace)
                        .desired_width(f32::INFINITY)
                        .desired_rows(4),
                );

                cols[1].add_space(8.0);
                let ca_path = app.engine.paths().ca_cert().display().to_string();
                cols[1].horizontal(|ui| {
                    ui.strong("mitmproxy CA Cert:");
                    ui.label(RichText::new(&ca_path).monospace().small());
                    if ui.small_button("Copy Path").clicked() {
                        ui.output_mut(|o| o.copied_text = ca_path);
                    }
                });
            });

            ui.add_space(10.0);
            if crate::icons::icon_button(
                ui,
                crate::icons::Icon::Save,
                "Save Settings & Push to Proxy",
                Some(crate::theme::accent(ui)),
                Color32::WHITE,
                "Persist configuration and reload proxy rules",
            )
            .clicked()
            {
                let mut s = app.tools.settings_buf.clone();
                s.scope.include = app
                    .tools
                    .scope_include_text
                    .lines()
                    .map(|l| l.trim().to_string())
                    .filter(|l| !l.is_empty())
                    .collect();
                s.scope.exclude = app
                    .tools
                    .scope_exclude_text
                    .lines()
                    .map(|l| l.trim().to_string())
                    .filter(|l| !l.is_empty())
                    .collect();
                s.ignore_hosts = app
                    .tools
                    .ignore_hosts_text
                    .lines()
                    .map(|l| l.trim().to_string())
                    .filter(|l| !l.is_empty())
                    .collect();
                if let Err(e) = app.engine.update_settings(s) {
                    app.toast = Some(format!("Failed to save settings: {e}"));
                } else {
                    app.toast = Some("Settings saved.".into());
                }
            }

            ui.separator();
            ui.strong("Engine Logs");
            let logs = app.engine.logs();
            for entry in logs.iter().rev().take(40) {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(format!("[{}]", entry.source)).monospace().color(crate::theme::accent(ui)));
                    ui.label(RichText::new(&entry.msg).monospace().small());
                });
            }
        });
    });
}
