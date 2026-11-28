//! Intruder tab: parameterized HTTP batch runner with §payload§ markers.

use egui::{Context, RichText, ScrollArea, TextEdit};
use egui_extras::{Column, TableBuilder};
use vexor_core::http_raw::{SendOptions, Target};
use vexor_core::intruder::{AttackType, IntruderConfig, IntruderResult, JobStatus};
use vexor_core::model::Flow;
use vexor_core::VexorEngine;

use crate::app::VexorApp;
use crate::theme::{pill, status_color, GREEN, RED, TEXT_MUTED};

pub struct IntruderTabState {
    pub name: String,
    pub target: Target,
    pub attack_type: AttackType,
    pub template: String,
    pub payloads_1: String,
    pub payloads_2: String,
    pub concurrency: usize,
    pub delay_ms: u64,
    pub grep: String,
    pub jobs: Vec<JobStatus>,
    pub selected_job: Option<String>,
    pub selected_results: Vec<IntruderResult>,
}

impl Default for IntruderTabState {
    fn default() -> Self {
        Self {
            name: "Attack 1".into(),
            target: Target::new("example.com", 443, true),
            attack_type: AttackType::Sniper,
            template: "GET /api/items?id=§1§ HTTP/1.1\r\nHost: example.com\r\nUser-Agent: Vexor/0.1\r\n\r\n".into(),
            payloads_1: "1\n2\n3\n4\n5".into(),
            payloads_2: String::new(),
            concurrency: 8,
            delay_ms: 0,
            grep: String::new(),
            jobs: Vec::new(),
            selected_job: None,
            selected_results: Vec::new(),
        }
    }
}

impl IntruderTabState {
    pub fn load_from_flow(&mut self, flow: &Flow) {
        self.name = format!("{} {}", flow.request.method, flow.request.path_only());
        self.target = Target::from_request(&flow.request);
        self.template = String::from_utf8_lossy(&flow.request.to_raw()).to_string();
    }

    pub fn refresh(&mut self, engine: &VexorEngine) {
        self.jobs = engine.intruder_jobs();
        if self.selected_job.is_none() {
            self.selected_job = self.jobs.first().map(|j| j.id.clone());
        }
        if let Some(jid) = &self.selected_job {
            if let Some((_, res)) = engine.intruder_job_detail(jid) {
                self.selected_results = res;
            }
        }
    }
}

pub fn show(app: &mut VexorApp, ctx: &Context) {
    egui::CentralPanel::default().show(ctx, |ui| {
        // Top bar: Attack Config + Launch
        ui.horizontal(|ui| {
            if ui
                .add(egui::Button::new(RichText::new("▶ Start Intruder").color(egui::Color32::BLACK).strong()).fill(crate::theme::accent(ui)))
                .clicked()
            {
                let set1: Vec<String> = app.intruder_state.payloads_1.lines().map(|s| s.to_string()).collect();
                let mut sets = vec![set1];
                if !app.intruder_state.payloads_2.trim().is_empty() {
                    sets.push(app.intruder_state.payloads_2.lines().map(|s| s.to_string()).collect());
                }
                let cfg = IntruderConfig {
                    name: app.intruder_state.name.clone(),
                    target: app.intruder_state.target.clone(),
                    template: app.intruder_state.template.clone(),
                    attack_type: app.intruder_state.attack_type,
                    payload_sets: sets,
                    concurrency: app.intruder_state.concurrency,
                    delay_ms: app.intruder_state.delay_ms,
                    grep: if app.intruder_state.grep.is_empty() {
                        None
                    } else {
                        Some(app.intruder_state.grep.clone())
                    },
                    options: SendOptions::default(),
                    record_flows: true,
                };
                match app.engine.intruder_start(cfg) {
                    Ok(job) => {
                        app.intruder_state.selected_job = Some(job.id);
                        app.intruder_state.refresh(&app.engine);
                    }
                    Err(e) => app.toast = Some(format!("Intruder error: {e}")),
                }
            }

            ui.label("Host:");
            ui.add(TextEdit::singleline(&mut app.intruder_state.target.host).desired_width(160.0).font(egui::TextStyle::Monospace));
            let mut port = app.intruder_state.target.port as u32;
            if ui.add(egui::DragValue::new(&mut port).range(1..=65535)).changed() {
                app.intruder_state.target.port = port as u16;
            }
            ui.checkbox(&mut app.intruder_state.target.tls, "TLS");

            egui::ComboBox::from_id_salt("intruder_mode")
                .selected_text(format!("{:?}", app.intruder_state.attack_type))
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut app.intruder_state.attack_type, AttackType::Sniper, "Sniper (1 set)");
                    ui.selectable_value(&mut app.intruder_state.attack_type, AttackType::BatteringRam, "BatteringRam (1 set)");
                    ui.selectable_value(&mut app.intruder_state.attack_type, AttackType::Pitchfork, "Pitchfork (parallel)");
                    ui.selectable_value(&mut app.intruder_state.attack_type, AttackType::ClusterBomb, "ClusterBomb (cartesian)");
                });

            ui.label("Concurrency:");
            ui.add(egui::DragValue::new(&mut app.intruder_state.concurrency).range(1..=64));
            ui.label("Delay ms:");
            ui.add(egui::DragValue::new(&mut app.intruder_state.delay_ms).range(0..=10_000));
            ui.label("Grep:");
            ui.add(TextEdit::singleline(&mut app.intruder_state.grep).hint_text("match string").desired_width(110.0));
        });
        ui.separator();

        // Upper Split: Template Editor + Payloads
        ui.columns(2, |cols| {
            cols[0].horizontal(|ui| {
                ui.strong("Request Template (mark positions with §value§)");
                if ui.small_button("Insert §").clicked() {
                    app.intruder_state.template.push('§');
                }
                if ui.small_button("Clear §").clicked() {
                    app.intruder_state.template = app.intruder_state.template.replace('§', "");
                }
            });
            ScrollArea::vertical()
                .id_salt("intruder_tpl")
                .max_height(210.0)
                .show(&mut cols[0], |ui| {
                    ui.add(
                        TextEdit::multiline(&mut app.intruder_state.template)
                            .font(egui::TextStyle::Monospace)
                            .code_editor()
                            .desired_width(f32::INFINITY)
                            .desired_rows(10),
                    );
                });

            cols[1].horizontal(|ui| {
                ui.strong("Payload Set 1 (one per line)");
                if ui.small_button("1..50").clicked() {
                    app.intruder_state.payloads_1 = (1..=50).map(|n| n.to_string()).collect::<Vec<_>>().join("\n");
                }
                if ui.small_button("00..ff").clicked() {
                    app.intruder_state.payloads_1 = (0..=255).map(|n| format!("{n:02x}")).collect::<Vec<_>>().join("\n");
                }
            });
            cols[1].columns(
                if matches!(app.intruder_state.attack_type, AttackType::Pitchfork | AttackType::ClusterBomb) {
                    2
                } else {
                    1
                },
                |pcols| {
                    ScrollArea::vertical().id_salt("p1_scroll").max_height(210.0).show(&mut pcols[0], |ui| {
                        ui.add(
                            TextEdit::multiline(&mut app.intruder_state.payloads_1)
                                .font(egui::TextStyle::Monospace)
                                .desired_width(f32::INFINITY)
                                .desired_rows(9),
                        );
                    });
                    if pcols.len() > 1 {
                        ScrollArea::vertical().id_salt("p2_scroll").max_height(210.0).show(&mut pcols[1], |ui| {
                            ui.add(
                                TextEdit::multiline(&mut app.intruder_state.payloads_2)
                                    .hint_text("Payload Set 2 (one per line)")
                                    .font(egui::TextStyle::Monospace)
                                    .desired_width(f32::INFINITY)
                                    .desired_rows(9),
                            );
                        });
                    }
                },
            );
        });
        ui.separator();

        // Jobs selector & progress bar
        ui.horizontal(|ui| {
            ui.strong("Jobs:");
            for j in &app.intruder_state.jobs.clone() {
                let sel = app.intruder_state.selected_job.as_deref() == Some(j.id.as_str());
                let lbl = format!("{} ({}/{})", j.name, j.done, j.total);
                if ui.selectable_label(sel, lbl).clicked() {
                    app.intruder_state.selected_job = Some(j.id.clone());
                    app.intruder_state.refresh(&app.engine);
                }
                if j.running && sel && ui.small_button(RichText::new("Cancel").color(RED)).clicked() {
                    app.engine.intruder_cancel(&j.id);
                }
            }
        });

        if let Some(sel_id) = &app.intruder_state.selected_job {
            if let Some(j) = app.intruder_state.jobs.iter().find(|x| &x.id == sel_id) {
                let frac = if j.total == 0 { 0.0 } else { j.done as f32 / j.total as f32 };
                ui.add(egui::ProgressBar::new(frac).text(format!("{}/{} requests", j.done, j.total)));
            }
        }

        // Results Table
        let mut inspect_flow = None;
        let results = &app.intruder_state.selected_results;
        TableBuilder::new(ui)
            .striped(true)
            .resizable(true)
            .column(Column::initial(50.0))
            .column(Column::initial(220.0))
            .column(Column::initial(70.0))
            .column(Column::initial(80.0))
            .column(Column::initial(70.0))
            .column(Column::initial(80.0))
            .column(Column::initial(70.0))
            .column(Column::remainder())
            .header(22.0, |mut h| {
                for c in ["#", "Payload(s)", "Status", "Length", "Words", "Time", "Grep", "Action / Error"] {
                    h.col(|ui| {
                        ui.strong(c);
                    });
                }
            })
            .body(|body| {
                body.rows(22.0, results.len(), |mut row| {
                    let r = &results[row.index()];
                    row.col(|ui| {
                        ui.label(RichText::new(format!("{}", r.index + 1)).monospace());
                    });
                    row.col(|ui| {
                        ui.label(RichText::new(r.payloads.join(" | ")).monospace());
                    });
                    row.col(|ui| {
                        let s = r.status.map(|x| x.to_string()).unwrap_or_else(|| "-".into());
                        ui.label(RichText::new(s).color(status_color(r.status)).strong().monospace());
                    });
                    row.col(|ui| {
                        ui.label(RichText::new(r.length.map(|x| x.to_string()).unwrap_or_default()).monospace());
                    });
                    row.col(|ui| {
                        ui.label(RichText::new(r.words.map(|x| x.to_string()).unwrap_or_default()).monospace());
                    });
                    row.col(|ui| {
                        ui.label(
                            RichText::new(r.elapsed_ms.map(|d| format!("{d:.0}ms")).unwrap_or_default())
                                .monospace()
                                .color(TEXT_MUTED),
                        );
                    });
                    row.col(|ui| {
                        if r.grep_match {
                            pill(ui, "MATCH", GREEN);
                        }
                    });
                    row.col(|ui| {
                        if let Some(err) = &r.error {
                            ui.label(RichText::new(err).color(RED).small());
                        } else if let Some(fid) = r.flow_id {
                            if ui.small_button(format!("Inspect #{fid}")).clicked() {
                                inspect_flow = Some(fid);
                            }
                        }
                    });
                });
            });

        if let Some(fid) = inspect_flow {
            app.jump_to_flow(fid);
        }
    });
}
