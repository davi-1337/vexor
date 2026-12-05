//! Intruder tab: parameterized HTTP batch runner with §payload§ markers,
//! Regex Grep, Grep-Extract, and clickable column sorting.

use std::sync::Arc;

use egui::{Context, RichText, ScrollArea, TextEdit};
use egui_extras::{Column, TableBuilder};
use vexor_core::http_raw::{SendOptions, Target};
use vexor_core::intruder::{AttackType, IntruderConfig, IntruderResult, JobStatus};
use vexor_core::model::Flow;
use vexor_core::VexorEngine;

use crate::app::VexorApp;
use crate::theme::{is_dark, mini_badge, pill, status_color_for, text_muted, ACCENT_CYAN, AMBER, GREEN, RED};
use crate::widgets::{render_request_viewer, render_response_viewer, BodyView};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IntruderSort {
    Index,
    Payload,
    Status,
    Length,
    Words,
    Time,
    Grep,
    Extract,
}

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
    pub grep_regex: bool,
    pub grep_extract: String,
    pub jobs: Vec<JobStatus>,
    pub selected_job: Option<String>,
    pub selected_results: Vec<IntruderResult>,
    pub sort: IntruderSort,
    pub sort_desc: bool,
    pub result_filter: String,
    pub grep_only: bool,
    pub preview_flow: Option<Arc<Flow>>,
    pub preview_req_view: BodyView,
    pub preview_resp_view: BodyView,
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
            grep_regex: false,
            grep_extract: String::new(),
            jobs: Vec::new(),
            selected_job: None,
            selected_results: Vec::new(),
            sort: IntruderSort::Index,
            sort_desc: false,
            result_filter: String::new(),
            grep_only: false,
            preview_flow: None,
            preview_req_view: BodyView::Pretty,
            preview_resp_view: BodyView::Pretty,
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
            if let Some((_, mut res)) = engine.intruder_job_detail(jid) {
                sort_results(&mut res, self.sort, self.sort_desc);
                self.selected_results = res;
            }
        }
    }

    pub fn toggle_sort(&mut self, col: IntruderSort) {
        if self.sort == col {
            self.sort_desc = !self.sort_desc;
        } else {
            self.sort = col;
            self.sort_desc = matches!(col, IntruderSort::Length | IntruderSort::Status | IntruderSort::Time | IntruderSort::Grep);
        }
        sort_results(&mut self.selected_results, self.sort, self.sort_desc);
    }
}

fn sort_results(res: &mut [IntruderResult], col: IntruderSort, desc: bool) {
    res.sort_by(|a, b| {
        let ord = match col {
            IntruderSort::Index => a.index.cmp(&b.index),
            IntruderSort::Payload => a.payloads.cmp(&b.payloads),
            IntruderSort::Status => a.status.cmp(&b.status),
            IntruderSort::Length => a.length.cmp(&b.length),
            IntruderSort::Words => a.words.cmp(&b.words),
            IntruderSort::Time => a
                .elapsed_ms
                .unwrap_or(-1.0)
                .partial_cmp(&b.elapsed_ms.unwrap_or(-1.0))
                .unwrap_or(std::cmp::Ordering::Equal),
            IntruderSort::Grep => a.grep_match.cmp(&b.grep_match),
            IntruderSort::Extract => a.grep_extracted.cmp(&b.grep_extracted),
        };
        if desc { ord.reverse() } else { ord }
    });
}

fn count_markers(template: &str) -> usize {
    template.matches('§').count() / 2
}

fn estimate_requests(attack_type: AttackType, positions: usize, set1_len: usize, set2_len: usize) -> usize {
    if positions == 0 || set1_len == 0 {
        return 0;
    }
    match attack_type {
        AttackType::Sniper => positions * set1_len,
        AttackType::BatteringRam => set1_len,
        AttackType::Pitchfork => {
            if positions >= 2 && set2_len > 0 {
                set1_len.min(set2_len)
            } else {
                set1_len
            }
        }
        AttackType::ClusterBomb => {
            if positions >= 2 && set2_len > 0 {
                set1_len.saturating_mul(set2_len)
            } else {
                set1_len
            }
        }
    }
}

pub fn show(app: &mut VexorApp, ctx: &Context) {
    // Inline preview bottom panel when a result flow is selected
    let mut inspector_act = None;
    if let Some(preview) = app.intruder_state.preview_flow.clone() {
        egui::TopBottomPanel::bottom("intruder_flow_preview")
            .resizable(true)
            .default_height(280.0)
            .min_height(150.0)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.strong(format!("#{} {} {}", preview.id, preview.request.method, preview.request.url()));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.small_button("✕ Close").clicked() {
                            app.intruder_state.preview_flow = None;
                        }
                        if ui.small_button("Open in History").clicked() {
                            app.jump_to_flow(preview.id);
                        }
                        if ui.small_button(RichText::new("-> Repeater").color(crate::theme::accent(ui))).clicked() {
                            app.send_flow_to_repeater(preview.id);
                        }
                    });
                });
                ui.separator();
                let h = ui.available_height();
                let salt = format!("intr_prev_{}", preview.id);
                ui.columns(2, |cols| {
                    cols[0].set_min_height(h);
                    cols[1].set_min_height(h);
                    if let Some(a) = render_request_viewer(&mut cols[0], &salt, &preview.request, &mut app.intruder_state.preview_req_view) {
                        inspector_act = Some(a);
                    }
                    if let Some(a) = render_response_viewer(&mut cols[1], &salt, preview.response.as_ref(), &mut app.intruder_state.preview_resp_view) {
                        inspector_act = Some(a);
                    }
                });
            });
    }
    app.handle_inspector_action(inspector_act);

    egui::CentralPanel::default().show(ctx, |ui| {
        let dark = is_dark(ui);
        let positions = count_markers(&app.intruder_state.template);
        let p1_count = app.intruder_state.payloads_1.lines().filter(|l| !l.is_empty()).count();
        let p2_count = app.intruder_state.payloads_2.lines().filter(|l| !l.is_empty()).count();
        let est_total = estimate_requests(app.intruder_state.attack_type, positions, p1_count, p2_count);

        // Top bar: Attack Config + Launch
        ui.horizontal_wrapped(|ui| {
            if crate::icons::icon_button(
                ui,
                crate::icons::Icon::Play,
                "Start Intruder",
                Some(crate::theme::accent(ui)),
                egui::Color32::WHITE,
                "Run parameterized batch attack",
            )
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
                    grep: (!app.intruder_state.grep.is_empty()).then(|| app.intruder_state.grep.clone()),
                    grep_regex: app.intruder_state.grep_regex,
                    grep_extract: (!app.intruder_state.grep_extract.is_empty()).then(|| app.intruder_state.grep_extract.clone()),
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
            ui.add(TextEdit::singleline(&mut app.intruder_state.target.host).desired_width(150.0).font(egui::TextStyle::Monospace));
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

            ui.label("Threads:");
            ui.add(egui::DragValue::new(&mut app.intruder_state.concurrency).range(1..=64));
            ui.label("Delay ms:");
            ui.add(egui::DragValue::new(&mut app.intruder_state.delay_ms).range(0..=10_000));
            ui.label("Grep:");
            ui.add(TextEdit::singleline(&mut app.intruder_state.grep).hint_text("match text/regex").desired_width(120.0).font(egui::TextStyle::Monospace));
            ui.checkbox(&mut app.intruder_state.grep_regex, "Regex");
            ui.label("Extract:");
            ui.add(TextEdit::singleline(&mut app.intruder_state.grep_extract).hint_text(r#"e.g. "token":"([^"]+)""#).desired_width(145.0).font(egui::TextStyle::Monospace));
            pill(
                ui,
                &format!("{positions} pos · {est_total} reqs"),
                if est_total > 0 { ACCENT_CYAN } else { AMBER },
            );
        });
        ui.separator();

        // Upper Split: Template Editor + Payloads
        ui.columns(2, |cols| {
            cols[0].horizontal_wrapped(|ui| {
                ui.strong("Request Template (mark positions with §value§)");
                if ui.small_button("Auto-§ Params").on_hover_text("Automatically mark query, form, and JSON parameter values").clicked() {
                    app.intruder_state.template = crate::request_actions::auto_mark_intruder_params(&app.intruder_state.template);
                }
                if ui.small_button("Insert §").clicked() {
                    app.intruder_state.template.push('§');
                }
                if ui.small_button("Clear §").clicked() {
                    app.intruder_state.template = app.intruder_state.template.replace('§', "");
                }
            });
            ScrollArea::vertical()
                .id_salt("intruder_tpl")
                .max_height(190.0)
                .show(&mut cols[0], |ui| {
                    crate::widgets::http_code_editor(ui, &mut app.intruder_state.template, 10);
                });

            cols[1].horizontal_wrapped(|ui| {
                ui.strong(format!("Input Set 1 ({p1_count})"));
                if ui.small_button("1..50").clicked() {
                    app.intruder_state.payloads_1 = (1..=50).map(|n| n.to_string()).collect::<Vec<_>>().join("\n");
                }
                if ui.small_button("1..200").clicked() {
                    app.intruder_state.payloads_1 = (1..=200).map(|n| n.to_string()).collect::<Vec<_>>().join("\n");
                }
                if ui.small_button("00..ff").clicked() {
                    app.intruder_state.payloads_1 = (0..=255).map(|n| format!("{n:02x}")).collect::<Vec<_>>().join("\n");
                }
                if ui.small_button("Methods").clicked() {
                    app.intruder_state.payloads_1 = ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD", "TRACE"].join("\n");
                }
                if ui.small_button("Boundary").clicked() {
                    app.intruder_state.payloads_1 = ["0", "-1", "1", "999999", "2147483647", "null", "true", "false", "", "admin", "test"].join("\n");
                }
            });
            cols[1].columns(
                if matches!(app.intruder_state.attack_type, AttackType::Pitchfork | AttackType::ClusterBomb) {
                    2
                } else {
                    1
                },
                |pcols| {
                    ScrollArea::vertical().id_salt("p1_scroll").max_height(200.0).show(&mut pcols[0], |ui| {
                        ui.add(
                            TextEdit::multiline(&mut app.intruder_state.payloads_1)
                                .font(egui::TextStyle::Monospace)
                                .desired_width(f32::INFINITY)
                                .desired_rows(9),
                        );
                    });
                    if pcols.len() > 1 {
                        ScrollArea::vertical().id_salt("p2_scroll").max_height(200.0).show(&mut pcols[1], |ui| {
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

        // Jobs selector & results filter bar
        ui.horizontal_wrapped(|ui| {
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
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.checkbox(&mut app.intruder_state.grep_only, "Grep matches only");
                ui.add(
                    TextEdit::singleline(&mut app.intruder_state.result_filter)
                        .hint_text("Filter results (value, status, extract)…")
                        .desired_width(210.0),
                );
            });
        });

        if let Some(sel_id) = &app.intruder_state.selected_job {
            if let Some(j) = app.intruder_state.jobs.iter().find(|x| &x.id == sel_id) {
                let frac = if j.total == 0 { 0.0 } else { j.done as f32 / j.total as f32 };
                ui.add(egui::ProgressBar::new(frac).text(format!("{}/{} requests", j.done, j.total)));
            }
        }

        // Clickable-sort Results Table
        let mut preview_flow_id = None;
        let mut inspect_flow = None;
        let mut sort_clicked: Option<IntruderSort> = None;
        let active_sort = app.intruder_state.sort;
        let sort_desc = app.intruder_state.sort_desc;
        let filter_q = app.intruder_state.result_filter.trim().to_ascii_lowercase();
        let grep_only = app.intruder_state.grep_only;
        let current_preview_id = app.intruder_state.preview_flow.as_ref().map(|f| f.id);
        let filtered_results: Vec<&IntruderResult> = app
            .intruder_state
            .selected_results
            .iter()
            .filter(|r| {
                if grep_only && !r.grep_match {
                    return false;
                }
                if filter_q.is_empty() {
                    return true;
                }
                r.payloads.iter().any(|p| p.to_ascii_lowercase().contains(&filter_q))
                    || r.status.map(|s| s.to_string()).unwrap_or_default().contains(&filter_q)
                    || r.grep_extracted
                        .as_deref()
                        .unwrap_or("")
                        .to_ascii_lowercase()
                        .contains(&filter_q)
            })
            .collect();

        let cols_spec = [
            ("#", IntruderSort::Index),
            ("Payload(s)", IntruderSort::Payload),
            ("Status", IntruderSort::Status),
            ("Length", IntruderSort::Length),
            ("Words", IntruderSort::Words),
            ("Time", IntruderSort::Time),
            ("Grep", IntruderSort::Grep),
            ("Extract", IntruderSort::Extract),
        ];

        TableBuilder::new(ui)
            .striped(true)
            .resizable(true)
            .sense(egui::Sense::click())
            .column(Column::initial(48.0))
            .column(Column::initial(190.0))
            .column(Column::initial(68.0))
            .column(Column::initial(78.0))
            .column(Column::initial(64.0))
            .column(Column::initial(74.0))
            .column(Column::initial(72.0))
            .column(Column::initial(170.0))
            .column(Column::remainder())
            .header(24.0, |mut h| {
                for (title, col_sort) in cols_spec {
                    h.col(|ui| {
                        let arrow = if active_sort == col_sort {
                            if sort_desc { " ▼" } else { " ▲" }
                        } else {
                            ""
                        };
                        let txt = format!("{title}{arrow}");
                        let r = ui.selectable_label(active_sort == col_sort, RichText::new(txt).strong());
                        if r.clicked() {
                            sort_clicked = Some(col_sort);
                        }
                    });
                }
                h.col(|ui| {
                    ui.strong("Action / Error");
                });
            })
            .body(|body| {
                body.rows(22.0, filtered_results.len(), |mut row| {
                    let r = filtered_results[row.index()];
                    let is_sel = r.flow_id.is_some() && r.flow_id == current_preview_id;
                    row.set_selected(is_sel);
                    row.col(|ui| {
                        ui.label(RichText::new(format!("{}", r.index + 1)).monospace().color(text_muted(ui)));
                    });
                    row.col(|ui| {
                        if ui.selectable_label(is_sel, RichText::new(r.payloads.join(" | ")).monospace()).clicked() {
                            preview_flow_id = r.flow_id;
                        }
                    });
                    row.col(|ui| {
                        if let Some(code) = r.status {
                            mini_badge(ui, &code.to_string(), status_color_for(Some(code), dark));
                        } else {
                            ui.label(RichText::new("-").monospace().color(text_muted(ui)));
                        }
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
                                .color(text_muted(ui)),
                        );
                    });
                    row.col(|ui| {
                        if r.grep_match {
                            pill(ui, "MATCH", GREEN);
                        }
                    });
                    row.col(|ui| {
                        if let Some(ext) = &r.grep_extracted {
                            mini_badge(ui, ext, ACCENT_CYAN);
                        }
                    });
                    row.col(|ui| {
                        if let Some(err) = &r.error {
                            ui.label(RichText::new(err).color(RED).small());
                        } else if let Some(fid) = r.flow_id {
                            ui.horizontal(|ui| {
                                if ui.small_button("Preview").clicked() {
                                    preview_flow_id = Some(fid);
                                }
                                if ui.small_button(format!("#{fid}")).on_hover_text("Jump to HTTP History").clicked() {
                                    inspect_flow = Some(fid);
                                }
                            });
                        }
                    });
                    if row.response().clicked() {
                        preview_flow_id = r.flow_id;
                    }
                });
            });

        if let Some(col) = sort_clicked {
            app.intruder_state.toggle_sort(col);
        }
        if let Some(fid) = preview_flow_id {
            if let Ok(Some(f)) = app.engine.get_flow(fid) {
                app.intruder_state.preview_flow = Some(Arc::new(f));
            }
        }
        if let Some(fid) = inspect_flow {
            app.jump_to_flow(fid);
        }
    });
}
