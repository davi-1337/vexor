//! Repeater tab: multi-tab raw HTTP/1.x request editor and response viewer.

use egui::{Context, RichText, ScrollArea, TextEdit};
use vexor_core::repeater::RepeaterTab;
use vexor_core::VexorEngine;

use crate::app::VexorApp;
use crate::theme::{pill, GREEN, RED, TEXT_MUTED};
use crate::widgets::{render_response_viewer, BodyView};

pub struct RepeaterTabState {
    pub tabs: Vec<RepeaterTab>,
    pub selected_tab: Option<String>,
    pub history_cursor: Option<usize>,
    pub sending: bool,
    resp_view: BodyView,
    sni_buf: String,
}

impl RepeaterTabState {
    pub fn new(engine: &VexorEngine) -> Self {
        let tabs = engine.repeater_tabs();
        let selected_tab = tabs.first().map(|t| t.id.clone());
        Self {
            tabs,
            selected_tab,
            history_cursor: None,
            sending: false,
            resp_view: BodyView::Pretty,
            sni_buf: String::new(),
        }
    }

    pub fn sync_from_engine(&mut self, engine: &VexorEngine) {
        self.tabs = engine.repeater_tabs();
        if let Some(sel) = &self.selected_tab {
            if !self.tabs.iter().any(|t| &t.id == sel) {
                self.selected_tab = self.tabs.first().map(|t| t.id.clone());
            }
        } else {
            self.selected_tab = self.tabs.first().map(|t| t.id.clone());
        }
        self.sending = false;
    }
}

pub fn show(app: &mut VexorApp, ctx: &Context) {
    // Sub-header with Repeater tabs
    egui::TopBottomPanel::top("repeater_tabs_bar")
        .frame(egui::Frame::none().fill(ctx.style().visuals.window_fill).inner_margin(egui::Margin::symmetric(12.0, 5.0)))
        .show(ctx, |ui| {
            ui.horizontal_wrapped(|ui| {
                let mut close_id = None;
                for t in &app.repeater_state.tabs {
                    let is_sel = app.repeater_state.selected_tab.as_deref() == Some(t.id.as_str());
                    ui.horizontal(|ui| {
                        if ui.selectable_label(is_sel, &t.name).clicked() {
                            app.repeater_state.selected_tab = Some(t.id.clone());
                            app.repeater_state.history_cursor = None;
                            app.repeater_state.sni_buf = t.options.sni.clone().unwrap_or_default();
                        }
                        if app.repeater_state.tabs.len() > 1 && ui.small_button("×").clicked() {
                            close_id = Some(t.id.clone());
                        }
                    });
                }
                if ui.button("+ New Tab").clicked() {
                    let t = app.engine.repeater_new_tab(None);
                    app.repeater_state.sync_from_engine(&app.engine);
                    app.repeater_state.selected_tab = Some(t.id);
                    app.repeater_state.history_cursor = None;
                }
                if let Some(cid) = close_id {
                    app.engine.repeater_close_tab(&cid);
                    app.repeater_state.sync_from_engine(&app.engine);
                }
            });
        });

    egui::CentralPanel::default().show(ctx, |ui| {
        let Some(sel_id) = app.repeater_state.selected_tab.clone() else { return };
        let Some(tab_idx) = app.repeater_state.tabs.iter().position(|t| t.id == sel_id) else { return };

        let mut trigger_send = false;
        let mut save_tab = false;

        // Target + Send controls
        {
            let tab = &mut app.repeater_state.tabs[tab_idx];
            ui.horizontal(|ui| {
                let send_shortcut = ui.input(|i| i.modifiers.command && i.key_pressed(egui::Key::Enter));
                let send_btn = ui.add_enabled(
                    !app.repeater_state.sending,
                    egui::Button::new(RichText::new("▶ Send").color(egui::Color32::BLACK).strong()).fill(crate::theme::accent(ui)),
                );
                if send_btn.clicked() || send_shortcut {
                    trigger_send = true;
                }

                ui.separator();
                ui.label("Name:");
                if ui.add(TextEdit::singleline(&mut tab.name).desired_width(110.0)).lost_focus() {
                    save_tab = true;
                }
                ui.label("Host:");
                if ui.add(TextEdit::singleline(&mut tab.target.host).desired_width(180.0).font(egui::TextStyle::Monospace)).lost_focus() {
                    save_tab = true;
                }
                ui.label("Port:");
                let mut port_val = tab.target.port as u32;
                if ui.add(egui::DragValue::new(&mut port_val).range(1..=65535)).changed() {
                    tab.target.port = port_val as u16;
                    save_tab = true;
                }
                if ui.checkbox(&mut tab.target.tls, "TLS").changed() {
                    if tab.target.tls && tab.target.port == 80 {
                        tab.target.port = 443;
                    } else if !tab.target.tls && tab.target.port == 443 {
                        tab.target.port = 80;
                    }
                    save_tab = true;
                }
                if ui.checkbox(&mut tab.options.update_content_length, "Auto Content-Length").changed() {
                    save_tab = true;
                }
                ui.label("SNI:");
                if ui
                    .add(TextEdit::singleline(&mut app.repeater_state.sni_buf).hint_text("(optional)").desired_width(110.0))
                    .changed()
                {
                    tab.options.sni = if app.repeater_state.sni_buf.trim().is_empty() {
                        None
                    } else {
                        Some(app.repeater_state.sni_buf.trim().to_string())
                    };
                    save_tab = true;
                }

                // History stepper
                if !tab.history.is_empty() {
                    let len = tab.history.len();
                    let cur = app.repeater_state.history_cursor.unwrap_or(len - 1).min(len - 1);
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if let Some(entry) = tab.history.get(cur) {
                            if let Some(ms) = entry.elapsed_ms {
                                pill(ui, &format!("{ms:.0} ms"), GREEN);
                            }
                            if let Some(err) = &entry.error {
                                pill(ui, err, RED);
                            }
                        }
                        if ui.add_enabled(cur + 1 < len, egui::Button::new("▶")).clicked() {
                            app.repeater_state.history_cursor = Some(cur + 1);
                        }
                        ui.label(RichText::new(format!("{}/{len}", cur + 1)).color(TEXT_MUTED).small());
                        if ui.add_enabled(cur > 0, egui::Button::new("◀")).clicked() {
                            app.repeater_state.history_cursor = Some(cur - 1);
                        }
                    });
                }
            });
        }
        ui.separator();

        // Split Pane: Request Editor | Response Viewer
        let mut inspector_act = None;
        ui.columns(2, |cols| {
            // Left: Editable Raw Request
            {
                let tab = &mut app.repeater_state.tabs[tab_idx];
                cols[0].horizontal(|ui| {
                    ui.strong("Raw Request");
                    ui.label(RichText::new("(Cmd/Ctrl+Enter to Send)").small().color(TEXT_MUTED));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.small_button("-> Intruder").clicked() {
                            app.intruder_state.target = tab.target.clone();
                            app.intruder_state.template = tab.request_raw.clone();
                            app.tab = crate::app::MainTab::Intruder;
                        }
                        if ui.small_button("-> Decoder").clicked() {
                            inspector_act = Some(crate::widgets::InspectorAction::SendToDecoder(tab.request_raw.clone()));
                        }
                    });
                });
                cols[0].separator();
                ScrollArea::vertical()
                    .id_salt("repeater_req_scroll")
                    .auto_shrink([false, false])
                    .show(&mut cols[0], |ui| {
                        let r = ui.add(
                            TextEdit::multiline(&mut tab.request_raw)
                                .font(egui::TextStyle::Monospace)
                                .code_editor()
                                .desired_width(f32::INFINITY)
                                .desired_rows(34),
                        );
                        if r.lost_focus() {
                            save_tab = true;
                        }
                    });
            }

            // Right: Response
            {
                let tab = &app.repeater_state.tabs[tab_idx];
                let entry = if tab.history.is_empty() {
                    None
                } else {
                    let cur = app
                        .repeater_state
                        .history_cursor
                        .unwrap_or(tab.history.len() - 1)
                        .min(tab.history.len() - 1);
                    tab.history.get(cur)
                };
                if let Some(e) = entry {
                    if let Some(err) = &e.error {
                        cols[1].label(RichText::new(format!("Request error: {err}")).color(RED));
                    }
                }
                if let Some(a) = render_response_viewer(
                    &mut cols[1],
                    "repeater",
                    entry.and_then(|e| e.response.as_ref()),
                    &mut app.repeater_state.resp_view,
                ) {
                    inspector_act = Some(a);
                }
            }
        });

        if save_tab {
            let tab = app.repeater_state.tabs[tab_idx].clone();
            let _ = app.engine.repeater_update_tab(tab);
        }

        if trigger_send {
            let tab = app.repeater_state.tabs[tab_idx].clone();
            app.repeater_state.sending = true;
            app.repeater_state.history_cursor = None;
            let eng = app.engine.clone();
            app.rt.spawn(async move {
                eng.repeater_send(Some(&tab.id), tab.target, tab.request_raw, tab.options).await;
            });
        }

        app.handle_inspector_action(inspector_act);
    });
}
