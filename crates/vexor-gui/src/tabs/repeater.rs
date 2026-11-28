//! Repeater tab: multi-tab raw HTTP/1.x request editor and response viewer.

use std::collections::BTreeMap;

use egui::{Context, RichText, ScrollArea, TextEdit};
use vexor_core::codec::hexdump;
use vexor_core::http_raw::prepare;
use vexor_core::repeater::{RepeaterTab, DEFAULT_COLLECTION};
use vexor_core::VexorEngine;

use crate::app::VexorApp;
use crate::theme::{pill, AMBER, GREEN, PURPLE, RED, TEXT_MUTED};
use crate::widgets::{http_code_editor, readonly_code_view, render_response_viewer, BodyView};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum RequestByteView {
    Raw,
    Escaped,
    Hex,
}

fn escaped_wire(bytes: &[u8], max: usize) -> String {
    let mut out = String::with_capacity(bytes.len().min(max) * 2);
    for &byte in bytes.iter().take(max) {
        match byte {
            b'\r' => out.push_str("\\r"),
            b'\n' => out.push_str("\\n\n"),
            b'\t' => out.push_str("\\t"),
            0 => out.push_str("\\0"),
            0x20..=0x7e => out.push(byte as char),
            _ => out.push_str(&format!("\\x{byte:02x}")),
        }
    }
    if bytes.len() > max {
        out.push_str(&format!("\n... {} bytes omitted ...", bytes.len() - max));
    }
    out
}

pub struct RepeaterTabState {
    pub tabs: Vec<RepeaterTab>,
    pub selected_tab: Option<String>,
    pub history_cursor: Option<usize>,
    pub sending: bool,
    request_view: RequestByteView,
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
            request_view: RequestByteView::Raw,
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

    pub fn active_collection(&self) -> String {
        self.selected_tab
            .as_deref()
            .and_then(|id| self.tabs.iter().find(|tab| tab.id == id))
            .map(|tab| normalize_collection(&tab.collection))
            .unwrap_or_else(|| DEFAULT_COLLECTION.to_string())
    }

    pub fn select(&mut self, id: &str) {
        let Some(tab) = self.tabs.iter().find(|tab| tab.id == id) else {
            return;
        };
        self.sni_buf = tab.options.sni.clone().unwrap_or_default();
        self.selected_tab = Some(tab.id.clone());
        self.history_cursor = None;
        self.request_view = RequestByteView::Raw;
    }
}

fn normalize_collection(name: &str) -> String {
    let name = name.trim();
    if name.is_empty() {
        DEFAULT_COLLECTION.to_string()
    } else {
        name.to_string()
    }
}

fn select_repeater_tab(app: &mut VexorApp, id: String) {
    app.repeater_state.select(&id);
}

pub fn show(app: &mut VexorApp, ctx: &Context) {
    // Sub-header with scrollable, grouped Repeater tabs
    egui::TopBottomPanel::top("repeater_tabs_bar")
        .frame(egui::Frame::none().fill(ctx.style().visuals.window_fill).inner_margin(egui::Margin::symmetric(12.0, 5.0)))
        .show(ctx, |ui| {
            ui.horizontal(|ui| {
                let collection = app.repeater_state.active_collection();
                if ui
                    .button("+ New Tab")
                    .on_hover_text(format!("Create a tab in collection \"{collection}\""))
                    .clicked()
                {
                    let tab = app.engine.repeater_new_tab_in_collection(None, collection);
                    app.repeater_state.sync_from_engine(&app.engine);
                    select_repeater_tab(app, tab.id);
                }
                ui.separator();

                let mut groups: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
                for tab in &app.repeater_state.tabs {
                    groups
                        .entry(normalize_collection(&tab.collection))
                        .or_default()
                        .push((tab.id.clone(), tab.name.clone()));
                }
                let collections: Vec<String> = groups.keys().cloned().collect();
                let tab_count = app.repeater_state.tabs.len();
                let selected = app.repeater_state.selected_tab.clone();
                let mut select_id = None;
                let mut close_id = None;
                let mut move_tab = None;

                ScrollArea::horizontal()
                    .id_salt("repeater_tabs_hscroll")
                    .auto_shrink([false, true])
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            for (group_idx, (collection, tabs)) in groups.iter().enumerate() {
                                if group_idx > 0 {
                                    ui.separator();
                                }
                                ui.label(
                                    RichText::new(collection)
                                        .small()
                                        .strong()
                                        .color(TEXT_MUTED),
                                );
                                for (id, name) in tabs {
                                    let is_selected = selected.as_deref() == Some(id.as_str());
                                    ui.horizontal(|ui| {
                                        let response = ui.selectable_label(is_selected, name);
                                        if response.clicked() {
                                            select_id = Some(id.clone());
                                        }
                                        if response.middle_clicked() && tab_count > 1 {
                                            close_id = Some(id.clone());
                                        }
                                        response.context_menu(|ui| {
                                            if ui
                                                .add_enabled(tab_count > 1, egui::Button::new("Close tab"))
                                                .clicked()
                                            {
                                                close_id = Some(id.clone());
                                                ui.close_menu();
                                            }
                                            ui.menu_button("Move to collection", |ui| {
                                                for target in &collections {
                                                    if ui.button(target).clicked() {
                                                        move_tab = Some((id.clone(), target.clone()));
                                                        ui.close_menu();
                                                    }
                                                }
                                            });
                                        });
                                        if tab_count > 1 && ui.small_button("×").clicked() {
                                            close_id = Some(id.clone());
                                        }
                                    });
                                }
                            }
                        });
                    });

                if let Some(id) = select_id {
                    select_repeater_tab(app, id);
                }
                if let Some(cid) = close_id {
                    app.engine.repeater_close_tab(&cid);
                    app.repeater_state.sync_from_engine(&app.engine);
                    if let Some(id) = app.repeater_state.selected_tab.clone() {
                        select_repeater_tab(app, id);
                    }
                }
                if let Some((id, collection)) = move_tab {
                    if let Some(mut tab) = app.repeater_state.tabs.iter().find(|tab| tab.id == id).cloned() {
                        tab.collection = collection;
                        let _ = app.engine.repeater_update_tab(tab);
                        app.repeater_state.sync_from_engine(&app.engine);
                    }
                }
            });
        });

    egui::CentralPanel::default().show(ctx, |ui| {
        let Some(sel_id) = app.repeater_state.selected_tab.clone() else { return };
        let Some(tab_idx) = app.repeater_state.tabs.iter().position(|t| t.id == sel_id) else { return };
        let mut collection_names: Vec<String> = app
            .repeater_state
            .tabs
            .iter()
            .map(|tab| normalize_collection(&tab.collection))
            .collect();
        collection_names.sort();
        collection_names.dedup();

        let mut trigger_send = false;
        let mut save_tab = false;

        // Target + Send controls
        {
            let tab = &mut app.repeater_state.tabs[tab_idx];
            ui.horizontal_wrapped(|ui| {
                let send_shortcut = !app.repeater_state.sending
                    && ui.input(|i| {
                        let primary = i.modifiers.command || i.modifiers.ctrl;
                        primary && (i.key_pressed(egui::Key::Space) || i.key_pressed(egui::Key::Enter))
                    });
                let send_btn = ui.add_enabled(
                    !app.repeater_state.sending,
                    egui::Button::new(RichText::new("▶ Send").color(egui::Color32::BLACK).strong()).fill(crate::theme::accent(ui)),
                );
                if send_btn.on_hover_text("Send request · Ctrl/Cmd+Space or Ctrl/Cmd+Enter").clicked() || send_shortcut {
                    trigger_send = true;
                }

                ui.separator();
                ui.label("Name:");
                if ui.add(TextEdit::singleline(&mut tab.name).desired_width(110.0)).lost_focus() {
                    save_tab = true;
                }
                ui.label("Collection:");
                if ui
                    .add(
                        TextEdit::singleline(&mut tab.collection)
                            .desired_width(110.0)
                            .hint_text(DEFAULT_COLLECTION),
                    )
                    .on_hover_text("Type a collection name to create it or move this tab; right-click a tab to move it")
                    .lost_focus()
                {
                    tab.collection = normalize_collection(&tab.collection);
                    save_tab = true;
                }
                ui.menu_button("▾", |ui| {
                    for name in &collection_names {
                        if ui.selectable_label(name.as_str() == tab.collection.as_str(), name).clicked() {
                            tab.collection = name.clone();
                            save_tab = true;
                            ui.close_menu();
                        }
                    }
                })
                .response
                .on_hover_text("Choose an existing collection");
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
                ui.separator();
                if ui
                    .checkbox(&mut tab.options.http2, "HTTP/2 (experimental)")
                    .on_hover_text("Use ALPN h2 over TLS or h2c prior knowledge on cleartext. Off by default. HTTP/2 mode converts headers; Exact Wire line-ending controls do not apply.")
                    .changed()
                {
                    save_tab = true;
                }
                if tab.options.http2 {
                    pill(ui, "H2 EXPERIMENTAL", PURPLE);
                }
                if ui
                    .checkbox(&mut tab.options.normalize_line_endings, "Normalize CRLF")
                    .on_hover_text("HTTP/1.1 only: rebuild request headers with CRLF. Ignored in HTTP/2 mode.")
                    .changed()
                {
                    save_tab = true;
                }
                if ui
                    .checkbox(&mut tab.options.update_content_length, "Recalculate Content-Length")
                    .on_hover_text("Update Content-Length automatically. Disable to keep a wrong, duplicate, or missing length for wire-level testing.")
                    .changed()
                {
                    save_tab = true;
                }
                if ui.small_button("Safe auto").on_hover_text("Normalize CRLF and recalculate Content-Length").clicked() {
                    tab.options.normalize_line_endings = true;
                    tab.options.update_content_length = true;
                    save_tab = true;
                }
                if ui
                    .small_button(RichText::new("Exact wire").color(AMBER))
                    .on_hover_text("Send exactly the bytes in the editor: no CRLF rewrite, no Content-Length recalculation")
                    .clicked()
                {
                    tab.options.normalize_line_endings = false;
                    tab.options.update_content_length = false;
                    save_tab = true;
                }
                if !tab.options.normalize_line_endings && !tab.options.update_content_length {
                    pill(ui, "EXACT BYTES", AMBER);
                } else if !tab.options.normalize_line_endings || !tab.options.update_content_length {
                    pill(ui, "MUTATION MODE", AMBER);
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
        let pane_height = ui.available_height();
        ui.columns(2, |cols| {
            cols[0].set_min_height(pane_height);
            cols[1].set_min_height(pane_height);
            // Left: Raw / Escaped / Hex request
            {
                let mut request_view = app.repeater_state.request_view;
                let mut to_intruder = false;
                let mut to_decoder = false;
                cols[0].horizontal_wrapped(|ui| {
                    ui.strong("Request Bytes");
                    ui.label(RichText::new("(Ctrl/Cmd+Space or Enter to Send)").small().color(TEXT_MUTED));
                    ui.separator();
                    ui.selectable_value(&mut request_view, RequestByteView::Raw, "Raw");
                    ui.selectable_value(&mut request_view, RequestByteView::Escaped, "Escaped");
                    ui.selectable_value(&mut request_view, RequestByteView::Hex, "Hex");
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.small_button("-> Intruder").clicked() {
                            to_intruder = true;
                        }
                        if ui.small_button("-> Decoder").clicked() {
                            to_decoder = true;
                        }
                    });
                });
                app.repeater_state.request_view = request_view;
                cols[0].separator();

                match request_view {
                    RequestByteView::Raw => {
                        let tab = &mut app.repeater_state.tabs[tab_idx];
                        ScrollArea::both()
                            .id_salt("repeater_req_scroll")
                            .auto_shrink([false, false])
                            .show(&mut cols[0], |ui| {
                                let r = http_code_editor(ui, &mut tab.request_raw, 34);
                                if r.lost_focus() {
                                    save_tab = true;
                                }
                            });
                    }
                    RequestByteView::Escaped | RequestByteView::Hex => {
                        let (wire, normalize, update_cl, http2) = {
                            let tab = &app.repeater_state.tabs[tab_idx];
                            let wire = prepare(
                                tab.request_raw.as_bytes(),
                                tab.options.normalize_line_endings,
                                tab.options.update_content_length,
                            );
                            (
                                wire,
                                tab.options.normalize_line_endings,
                                tab.options.update_content_length,
                                tab.options.http2,
                            )
                        };
                        let text = match request_view {
                            RequestByteView::Escaped => escaped_wire(&wire, 256 * 1024),
                            RequestByteView::Hex => hexdump(&wire, 256 * 1024),
                            RequestByteView::Raw => unreachable!(),
                        };
                        cols[0].horizontal_wrapped(|ui| {
                            if http2 {
                                pill(ui, "HTTP/2 source view", PURPLE);
                                pill(ui, "HPACK frames hidden", AMBER);
                            } else {
                                pill(ui, &format!("{} wire bytes", wire.len()), AMBER);
                            }
                            if !http2 && !normalize {
                                pill(ui, "line endings preserved", AMBER);
                            }
                            if !update_cl {
                                pill(ui, "Content-Length untouched", AMBER);
                            }
                            if ui.small_button("Copy view").clicked() {
                                ui.ctx().copy_text(text.clone());
                            }
                        });
                        let id_salt = (format!("repeater-wire-{}", app.repeater_state.tabs[tab_idx].id), request_view);
                        readonly_code_view(&mut cols[0], &text, id_salt);
                    }
                }

                if to_intruder {
                    let tab = &app.repeater_state.tabs[tab_idx];
                    app.intruder_state.target = tab.target.clone();
                    app.intruder_state.template = tab.request_raw.clone();
                    app.tab = crate::app::MainTab::Intruder;
                }
                if to_decoder {
                    inspector_act = Some(crate::widgets::InspectorAction::SendToDecoder(
                        app.repeater_state.tabs[tab_idx].request_raw.clone(),
                    ));
                }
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
                    pill(
                        &mut cols[1],
                        e.protocol.as_str(),
                        if e.protocol == vexor_core::http_raw::WireProtocol::Http2 {
                            PURPLE
                        } else {
                            GREEN
                        },
                    );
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
