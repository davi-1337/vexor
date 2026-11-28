//! Decoder, Comparer, Passive Findings, and Settings & Scope tabs.

use egui::{Color32, Context, RichText, ScrollArea, TextEdit};
use egui_extras::{Column, TableBuilder};
use vexor_core::codec::{smart_decode, Transform};
use vexor_core::comparer::{diff_lines, DiffKind, DiffSummary};
use vexor_core::config::Settings;
use vexor_core::model::{Finding, Severity};
use vexor_core::VexorEngine;

use crate::app::VexorApp;
use crate::theme::{pill, severity_color, ACCENT, GREEN, RED, TEXT_MUTED};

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
        self.findings = engine.findings().unwrap_or_default();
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
                pill(ui, &app.tools.decoder_steps, ACCENT);
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("Copy Output").clicked() {
                    ui.output_mut(|o| o.copied_text = app.tools.decoder_output.clone());
                }
                if ui.button("⬆ Use Output as Input").clicked() {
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
                .add(egui::Button::new(RichText::new("Compare").color(Color32::BLACK).strong()).fill(ACCENT))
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
    if let Some(idx) = app.tools.selected_finding {
        if let Some(f) = app.tools.findings.get(idx).cloned() {
            egui::TopBottomPanel::bottom("finding_detail_panel")
                .resizable(true)
                .default_height(210.0)
                .show(ctx, |ui| {
                    ui.horizontal(|ui| {
                        pill(ui, f.severity.as_str().to_uppercase().as_str(), severity_color(f.severity));
                        ui.strong(&f.title);
                        ui.label(RichText::new(format!("[{}]", f.rule)).monospace().color(TEXT_MUTED));
                        if let Some(fid) = f.flow_id {
                            if ui.button(format!("Jump to Flow #{fid}")).clicked() {
                                app.jump_to_flow(fid);
                            }
                        }
                    });
                    ui.separator();
                    ui.label(&f.detail);
                    ui.add_space(4.0);
                    ui.strong("Evidence:");
                    let mut ev = f.evidence.clone();
                    ui.add(
                        TextEdit::multiline(&mut ev)
                            .font(egui::TextStyle::Monospace)
                            .desired_width(f32::INFINITY)
                            .desired_rows(4),
                    );
                });
        }
    }

    egui::CentralPanel::default().show(ctx, |ui| {
        ui.horizontal(|ui| {
            ui.heading("Passive Security Scanner Findings");
            ui.separator();
            ui.selectable_value(&mut app.tools.findings_min_sev, None, "All");
            for sev in [Severity::Low, Severity::Medium, Severity::High, Severity::Critical] {
                ui.selectable_value(&mut app.tools.findings_min_sev, Some(sev), format!(">= {}", sev.as_str()));
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.small_button("Clear Findings").clicked() {
                    let _ = app.engine.clear_findings();
                    app.tools.refresh_findings(&app.engine);
                    app.tools.selected_finding = None;
                }
            });
        });
        ui.separator();

        let filtered: Vec<(usize, &Finding)> = app
            .tools
            .findings
            .iter()
            .enumerate()
            .filter(|(_, f)| app.tools.findings_min_sev.map(|m| f.severity >= m).unwrap_or(true))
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
            .header(22.0, |mut h| {
                for c in ["Severity", "Title", "Host", "Path", "Flow"] {
                    h.col(|ui| {
                        ui.strong(c);
                    });
                }
            })
            .body(|body| {
                body.rows(24.0, filtered.len(), |mut row| {
                    let (orig_idx, f) = filtered[row.index()];
                    row.set_selected(select_idx == Some(orig_idx));
                    row.col(|ui| {
                        pill(ui, &f.severity.as_str().to_uppercase(), severity_color(f.severity));
                    });
                    row.col(|ui| {
                        if ui.selectable_label(select_idx == Some(orig_idx), &f.title).clicked() {
                            select_idx = Some(orig_idx);
                        }
                    });
                    row.col(|ui| {
                        ui.label(RichText::new(&f.host).monospace());
                    });
                    row.col(|ui| {
                        ui.label(RichText::new(&f.path).monospace().color(TEXT_MUTED));
                    });
                    row.col(|ui| {
                        if let Some(fid) = f.flow_id {
                            ui.label(RichText::new(format!("#{fid}")).monospace());
                        }
                    });
                });
            });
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
                cols[0].checkbox(&mut app.tools.settings_buf.scanner_enabled, "Enable Passive Security Scanner");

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
                let ca_path = app.engine.paths.ca_cert().display().to_string();
                cols[1].horizontal(|ui| {
                    ui.strong("mitmproxy CA Cert:");
                    ui.label(RichText::new(&ca_path).monospace().small());
                    if ui.small_button("Copy Path").clicked() {
                        ui.output_mut(|o| o.copied_text = ca_path);
                    }
                });
            });

            ui.add_space(10.0);
            if ui
                .add(egui::Button::new(RichText::new("💾 Save Settings & Push to Proxy").color(Color32::BLACK).strong()).fill(ACCENT))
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
                    ui.label(RichText::new(format!("[{}]", entry.source)).monospace().color(ACCENT));
                    ui.label(RichText::new(&entry.msg).monospace().small());
                });
            }
        });
    });
}
