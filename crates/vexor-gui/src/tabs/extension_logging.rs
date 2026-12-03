//! Persistent extension-only traffic and extension-defined custom tabs.

use egui::{Context, RichText, ScrollArea, TextEdit};
use egui_extras::{Column, TableBuilder};
use vexor_core::extension::{ExtensionCustomTab, ExtensionJobSnapshot};
use vexor_core::model::{Flow, FlowId, FlowSummary};
use vexor_core::VexorEngine;

use crate::app::VexorApp;
use crate::theme::{
    is_dark, mini_badge, pill, status_color_for, text_muted, ACCENT_CYAN, AMBER, GREEN, RED,
};

pub struct ExtensionLoggingState {
    pub flows: Vec<FlowSummary>,
    pub jobs: Vec<ExtensionJobSnapshot>,
    pub selected_job: Option<String>,
    pub selected_flow: Option<FlowId>,
    pub selected_detail: Option<Flow>,
    pub selected_tab: String,
}

impl ExtensionLoggingState {
    pub fn new(engine: &VexorEngine) -> Self {
        let mut state = Self {
            flows: Vec::new(),
            jobs: Vec::new(),
            selected_job: None,
            selected_flow: None,
            selected_detail: None,
            selected_tab: "traffic".into(),
        };
        state.refresh(engine);
        state
    }

    pub fn refresh(&mut self, engine: &VexorEngine) {
        self.jobs = engine.extension_jobs();
        self.flows = engine
            .extension_flows(500, 0, self.selected_job.as_deref())
            .unwrap_or_default();
        if self
            .selected_flow
            .is_some_and(|id| !self.flows.iter().any(|flow| flow.id == id))
        {
            self.selected_flow = None;
            self.selected_detail = None;
        }
    }

    pub fn open_flow(&mut self, engine: &VexorEngine, flow: Flow) {
        self.selected_job = flow
            .client
            .as_deref()
            .and_then(|client| client.strip_prefix("extension:").map(str::to_string));
        self.selected_flow = Some(flow.id);
        self.selected_detail = Some(flow);
        self.selected_tab = "traffic".into();
        self.refresh(engine);
    }

    fn select_flow(&mut self, engine: &VexorEngine, id: FlowId) {
        self.selected_flow = Some(id);
        self.selected_detail = engine.get_flow(id).ok().flatten();
        self.selected_tab = "traffic".into();
    }
}

pub fn show(app: &mut VexorApp, ctx: &Context) {
    let mut clear = false;
    egui::TopBottomPanel::top("extension_logging_header").show(ctx, |ui| {
        ui.horizontal(|ui| {
            ui.heading("Extension Logging");
            mini_badge(ui, "EXTENSION ONLY", ACCENT_CYAN);
            if ui.small_button("Clear").clicked() {
                clear = true;
            }
            ui.separator();
            ui.label("Job:");
            let current_name = app
                .extension_logging_state
                .selected_job
                .as_ref()
                .and_then(|id| app.extension_logging_state.jobs.iter().find(|job| &job.id == id))
                .map(|job| format!("{} · {}", job.extension_name, short_id(&job.id)))
                .unwrap_or_else(|| "All jobs".into());
            let mut selected = app.extension_logging_state.selected_job.clone();
            egui::ComboBox::from_id_salt("extension_log_job")
                .selected_text(current_name)
                .width(260.0)
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut selected, None, "All jobs");
                    for job in &app.extension_logging_state.jobs {
                        ui.selectable_value(
                            &mut selected,
                            Some(job.id.clone()),
                            format!("{} · {}", job.extension_name, short_id(&job.id)),
                        );
                    }
                });
            if selected != app.extension_logging_state.selected_job {
                app.extension_logging_state.selected_job = selected;
                app.extension_logging_state.selected_flow = None;
                app.extension_logging_state.selected_detail = None;
                app.extension_logging_state.selected_tab = "traffic".into();
                app.extension_logging_state.refresh(&app.engine);
            }
        });
        ui.label(
            RichText::new("Active extension requests are stored here, not in ordinary HTTP History. Flow IDs remain available as finding evidence.")
                .small()
                .color(text_muted(ui)),
        );
    });
    if clear {
        let _ = app.engine.clear_extension_flows();
        app.extension_logging_state.selected_flow = None;
        app.extension_logging_state.selected_detail = None;
        app.extension_logging_state.refresh(&app.engine);
    }

    let selected_job = app
        .extension_logging_state
        .selected_job
        .as_ref()
        .and_then(|id| {
            app.extension_logging_state
                .jobs
                .iter()
                .find(|job| &job.id == id)
        })
        .cloned();
    if let Some(job) = &selected_job {
        egui::TopBottomPanel::top("extension_custom_tab_bar").show(ctx, |ui| {
            ui.horizontal_wrapped(|ui| {
                if ui
                    .selectable_label(
                        app.extension_logging_state.selected_tab == "traffic",
                        "Traffic",
                    )
                    .clicked()
                {
                    app.extension_logging_state.selected_tab = "traffic".into();
                }
                for tab in &job.custom_tabs {
                    if ui
                        .selectable_label(
                            app.extension_logging_state.selected_tab == tab.id,
                            &tab.title,
                        )
                        .clicked()
                    {
                        app.extension_logging_state.selected_tab = tab.id.clone();
                    }
                }
                if !job.finding_ids.is_empty() {
                    pill(ui, &format!("{} finding(s)", job.finding_ids.len()), AMBER);
                }
            });
        });
    }

    let selected_tab = app.extension_logging_state.selected_tab.clone();
    if selected_tab != "traffic" {
        if let Some(tab) = selected_job
            .as_ref()
            .and_then(|job| job.custom_tabs.iter().find(|tab| tab.id == selected_tab))
        {
            egui::CentralPanel::default().show(ctx, |ui| {
                ScrollArea::vertical().show(ui, |ui| show_custom_tab(ui, tab));
            });
            return;
        }
    }

    egui::CentralPanel::default().show(ctx, |ui| {
        ui.columns(2, |columns| {
            let flows = app.extension_logging_state.flows.clone();
            TableBuilder::new(&mut columns[0])
                .striped(true)
                .resizable(true)
                .column(Column::initial(55.0))
                .column(Column::initial(65.0))
                .column(Column::initial(65.0))
                .column(Column::initial(120.0))
                .column(Column::remainder())
                .column(Column::initial(75.0))
                .header(24.0, |mut header| {
                    for title in ["#", "Method", "Status", "Host", "Path", "Time"] {
                        header.col(|ui| {
                            ui.strong(title);
                        });
                    }
                })
                .body(|body| {
                    body.rows(24.0, flows.len(), |mut row| {
                        let flow = &flows[row.index()];
                        let selected = app.extension_logging_state.selected_flow == Some(flow.id);
                        row.set_selected(selected);
                        row.col(|ui| {
                            if ui
                                .selectable_label(selected, format!("#{}", flow.id))
                                .clicked()
                            {
                                app.extension_logging_state
                                    .select_flow(&app.engine, flow.id);
                            }
                        });
                        row.col(|ui| {
                            ui.label(RichText::new(&flow.method).monospace());
                        });
                        row.col(|ui| {
                            mini_badge(
                                ui,
                                &flow
                                    .status
                                    .map(|status| status.to_string())
                                    .unwrap_or_else(|| "ERR".into()),
                                status_color_for(flow.status, is_dark(ui)),
                            );
                        });
                        row.col(|ui| {
                            ui.label(&flow.host);
                        });
                        row.col(|ui| {
                            ui.label(RichText::new(&flow.path).monospace());
                        });
                        row.col(|ui| {
                            ui.label(
                                flow.duration_ms
                                    .map(|duration| format!("{duration:.0} ms"))
                                    .unwrap_or_else(|| "-".into()),
                            );
                        });
                    });
                });

            ScrollArea::vertical()
                .id_salt("extension_log_detail")
                .show(&mut columns[1], |ui| {
                    if let Some(flow) = &app.extension_logging_state.selected_detail {
                        ui.strong(format!(
                            "Flow #{} · {} {}",
                            flow.id, flow.request.method, flow.request.path
                        ));
                        ui.label(RichText::new("Request").strong());
                        let mut request =
                            String::from_utf8_lossy(&flow.request.to_raw()).to_string();
                        ui.add(
                            TextEdit::multiline(&mut request)
                                .desired_width(f32::INFINITY)
                                .desired_rows(13)
                                .font(egui::TextStyle::Monospace),
                        );
                        if let Some(response) = &flow.response {
                            ui.add_space(8.0);
                            ui.label(
                                RichText::new(format!(
                                    "Response {} {}",
                                    response.status, response.reason
                                ))
                                .strong(),
                            );
                            let mut raw =
                                String::from_utf8_lossy(&response.to_raw_decoded()).to_string();
                            ui.add(
                                TextEdit::multiline(&mut raw)
                                    .desired_width(f32::INFINITY)
                                    .desired_rows(16)
                                    .font(egui::TextStyle::Monospace),
                            );
                        } else if let Some(error) = &flow.error {
                            ui.colored_label(RED, error);
                        }
                    } else {
                        ui.centered_and_justified(|ui| {
                            ui.label(
                                RichText::new(
                                    "Select an extension request to inspect its evidence.",
                                )
                                .color(text_muted(ui)),
                            );
                        });
                    }
                });
        });
    });
}

fn short_id(id: &str) -> &str {
    id.get(..8).unwrap_or(id)
}

fn show_custom_tab(ui: &mut egui::Ui, tab: &ExtensionCustomTab) {
    ui.heading(&tab.title);
    for (block_index, block) in tab.blocks.iter().enumerate() {
        match block
            .get("type")
            .and_then(|value| value.as_str())
            .unwrap_or("text")
        {
            "table" => {
                let columns = block
                    .get("columns")
                    .and_then(|value| value.as_array())
                    .cloned()
                    .unwrap_or_default();
                let rows = block
                    .get("rows")
                    .and_then(|value| value.as_array())
                    .cloned()
                    .unwrap_or_default();
                egui::Grid::new(format!("extension-table-{}-{block_index}", tab.id))
                    .striped(true)
                    .show(ui, |ui| {
                        for column in columns {
                            ui.strong(column.as_str().unwrap_or(""));
                        }
                        ui.end_row();
                        for row in rows {
                            if let Some(cells) = row.as_array() {
                                for cell in cells {
                                    let (text, color) = cell_display(cell);
                                    ui.label(RichText::new(text).color(color));
                                }
                                ui.end_row();
                            }
                        }
                    });
            }
            "code" => {
                let mut text = block
                    .get("text")
                    .and_then(|value| value.as_str())
                    .unwrap_or("")
                    .to_string();
                ui.add(
                    TextEdit::multiline(&mut text)
                        .font(egui::TextStyle::Monospace)
                        .desired_width(f32::INFINITY)
                        .desired_rows(12),
                );
            }
            "key_values" => {
                egui::Grid::new(format!("extension-kv-{}-{block_index}", tab.id)).show(ui, |ui| {
                    for item in block
                        .get("items")
                        .and_then(|value| value.as_array())
                        .cloned()
                        .unwrap_or_default()
                    {
                        ui.strong(
                            item.get("key")
                                .and_then(|value| value.as_str())
                                .unwrap_or(""),
                        );
                        ui.label(
                            item.get("value")
                                .and_then(|value| value.as_str())
                                .unwrap_or(""),
                        );
                        ui.end_row();
                    }
                });
            }
            "status" => {
                let (text, color) = cell_display(block);
                pill(ui, &text, color);
            }
            _ => {
                if let Some(text) = block.get("text").and_then(|value| value.as_str()) {
                    ui.label(text);
                } else {
                    ui.label(RichText::new(block.to_string()).monospace());
                }
            }
        }
        ui.add_space(8.0);
    }
}

fn cell_display(value: &serde_json::Value) -> (String, egui::Color32) {
    let text = value
        .get("text")
        .and_then(|text| text.as_str())
        .map(str::to_string)
        .unwrap_or_else(|| {
            value
                .as_str()
                .map(str::to_string)
                .unwrap_or_else(|| value.to_string())
        });
    let color = match value
        .get("level")
        .and_then(|level| level.as_str())
        .unwrap_or("")
    {
        "success" => GREEN,
        "warn" => AMBER,
        "error" => RED,
        "info" => ACCENT_CYAN,
        _ => text_muted_ui(),
    };
    (text, color)
}

fn text_muted_ui() -> egui::Color32 {
    egui::Color32::GRAY
}

#[cfg(test)]
mod tests {
    use super::*;

    fn contains_text(shape: &egui::Shape, needle: &str) -> bool {
        match shape {
            egui::Shape::Text(text) => text.galley.text().contains(needle),
            egui::Shape::Vec(shapes) => shapes.iter().any(|shape| contains_text(shape, needle)),
            _ => false,
        }
    }

    #[test]
    fn renders_extension_defined_matrix_tab() {
        let tab = ExtensionCustomTab {
            id: "authorization-matrix".into(),
            title: "Authorization matrix".into(),
            blocks: vec![serde_json::json!({
                "type": "table",
                "columns": ["Role", "Verdict"],
                "rows": [["user-b", {"text": "BYPASSED", "level": "error"}]]
            })],
        };
        let context = egui::Context::default();
        let output = context.run(egui::RawInput::default(), |context| {
            egui::CentralPanel::default().show(context, |ui| show_custom_tab(ui, &tab));
        });
        let rendered = output
            .shapes
            .iter()
            .any(|clipped| contains_text(&clipped.shape, "BYPASSED"));
        assert!(rendered);
    }
}
