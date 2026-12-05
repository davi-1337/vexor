//! Repeater tab: multi-tab raw HTTP/1.x request editor and response viewer.

mod collections;
#[cfg(test)]
mod workspace_tests;

use std::collections::BTreeMap;
use std::fmt::Write as _;

use egui::{Context, Key, RichText, ScrollArea, TextEdit};
use regex::Regex;
use vexor_core::codec::hexdump;
use vexor_core::http_raw::prepare;
use tokio::sync::oneshot;
use vexor_core::repeater::{RepeaterCollection, RepeaterEntry, RepeaterTab, DEFAULT_COLLECTION};
use vexor_core::VexorEngine;

use crate::app::VexorApp;
use crate::theme::{pill, AMBER, GREEN, PURPLE, RED, TEXT_MUTED};
use crate::widgets::{
    http_code_editor_searched, readonly_code_view, render_response_viewer,
    cached_response_text, render_response_viewer_searched, BodyView,
};

#[derive(Default)]
struct RepeaterFindState {
    open: bool,
    query: String,
    case_sensitive: bool,
    regex: bool,
    active: usize,
    focus_query: bool,
    focus_pane: bool,
}

struct RepeaterFindView {
    regex: Option<Regex>,
    request_active: Option<(usize, usize)>,
    response_active: Option<(usize, usize)>,
    focus_request: bool,
    focus_response: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum RequestByteView {
    Raw,
    Escaped,
    Hex,
}

fn escaped_wire(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for &byte in bytes {
        match byte {
            b'\r' => out.push_str("\\r"),
            b'\n' => out.push_str("\\n\n"),
            b'\t' => out.push_str("\\t"),
            0 => out.push_str("\\0"),
            0x20..=0x7e => out.push(byte as char),
            _ => write!(&mut out, "\\x{byte:02x}").unwrap(),
        }
    }
    out
}

struct WireView {
    tab_id: String,
    view: RequestByteView,
    normalize: bool,
    update_cl: bool,
    byte_count: usize,
    text: String,
}

impl WireView {
    fn get<'a>(slot: &'a mut Option<Self>, tab: &RepeaterTab, view: RequestByteView) -> &'a Self {
        let normalize = tab.options.normalize_line_endings;
        let update_cl = tab.options.update_content_length;
        if !slot.as_ref().is_some_and(|w| w.tab_id == tab.id && w.view == view && w.normalize == normalize && w.update_cl == update_cl) {
            let bytes = prepare(tab.request_raw.as_bytes(), normalize, update_cl);
            let text = match view {
                RequestByteView::Hex => hexdump(&bytes, bytes.len()),
                RequestByteView::Escaped => escaped_wire(&bytes),
                RequestByteView::Raw => unreachable!("raw editor uses the original text"),
            };
            *slot = Some(Self { tab_id: tab.id.clone(), view, normalize, update_cl, byte_count: bytes.len(), text });
        }
        slot.as_ref().unwrap()
    }
}

struct PendingSend {
    done: oneshot::Receiver<bool>,
    advance_from: Option<String>,
}

pub struct RepeaterTabState {
    pub tabs: Vec<RepeaterTab>,
    pub selected_tab: Option<String>,
    pub history_cursor: Option<usize>,
    collections: Vec<RepeaterCollection>,
    collection_editor: Option<collections::Editor>,
    pending_send: Option<PendingSend>,
    advance_after_send: bool,
    wire_view: Option<WireView>,
    request_view: RequestByteView,
    resp_view: BodyView,
    sni_buf: String,
    tab_filter: String,
    dragging_tab_id: Option<String>,
    find_states: BTreeMap<String, RepeaterFindState>,
    pub curl_import_open: bool,
    pub curl_import_buf: String,
}

impl RepeaterTabState {
    pub fn new(engine: &VexorEngine) -> Self {
        let tabs = engine.repeater_tabs();
        let selected_tab = tabs.iter().find(|tab| tab.open).map(|t| t.id.clone());
        Self {
            tabs,
            selected_tab,
            history_cursor: None,
            collections: engine.repeater_collections(),
            collection_editor: None,
            pending_send: None,
            advance_after_send: false,
            wire_view: None,
            request_view: RequestByteView::Raw,
            resp_view: BodyView::Pretty,
            sni_buf: String::new(),
            tab_filter: String::new(),
            dragging_tab_id: None,
            find_states: BTreeMap::new(),
            curl_import_open: false,
            curl_import_buf: String::new(),
        }
    }

    pub fn sync_from_engine(&mut self, engine: &VexorEngine) {
        // A completed send can evict the oldest entry. Keep the same exchange,
        // not whatever happens to occupy its old index after the refresh.
        let preview = self.selected_tab.as_ref().and_then(|id| {
            self.tabs.iter().find(|t| t.id == *id)?.history.get(self.history_cursor?)
                .map(|e| e.id.clone())
        });
        self.tabs = engine.repeater_tabs();
        let live_tabs: Vec<&str> = self.tabs.iter().map(|tab| tab.id.as_str()).collect();
        self.find_states
            .retain(|id, _| live_tabs.iter().any(|live| *live == id));
        let selected_open = self
            .selected_tab
            .as_deref()
            .and_then(|id| self.tabs.iter().find(|tab| tab.id == id))
            .is_some_and(|tab| tab.open);
        if !selected_open {
            self.selected_tab = self.tabs.iter().find(|tab| tab.open).map(|tab| tab.id.clone());
        }
        self.history_cursor = preview.and_then(|entry| {
            self.tabs.iter().find(|t| Some(&t.id) == self.selected_tab.as_ref())?
                .history.iter().position(|e| e.id == entry)
        });
        if let Some(id) = self.selected_tab.clone() {
            self.refresh_sni(&id);
        } else {
            self.sni_buf.clear();
        }
        self.collections = engine.repeater_collections();
        self.wire_view = None;
    }

    fn poll_send(&mut self) {
        let Some(pending) = &mut self.pending_send else { return };
        let success = match pending.done.try_recv() {
            Ok(success) => success,
            Err(oneshot::error::TryRecvError::Empty) => return,
            Err(oneshot::error::TryRecvError::Closed) => false,
        };
        let from = pending.advance_from.take();
        self.pending_send = None;
        let Some(from) = from.filter(|id| success && self.selected_tab.as_ref() == Some(id)) else { return };
        let mut tabs = self.tabs.iter().skip_while(|t| t.id != from);
        let Some(current) = tabs.next() else { return };
        if let Some(id) = tabs.find(|t| t.open && t.collection == current.collection).map(|t| t.id.clone()) {
            self.select(&id);
        }
    }

    fn refresh_sni(&mut self, id: &str) {
        self.sni_buf = self
            .tabs
            .iter()
            .find(|tab| tab.id == id)
            .and_then(|tab| tab.options.sni.clone())
            .unwrap_or_default();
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
        self.selected_tab = Some(tab.id.clone());
        self.history_cursor = None;
        self.request_view = RequestByteView::Raw;
        self.refresh_sni(id);
    }

    /// Open/focus the find bar for the selected Repeater tab.
    pub fn open_find(&mut self) -> bool {
        let Some(id) = self.selected_tab.clone() else {
            return false;
        };
        let state = self.find_states.entry(id).or_default();
        state.open = true;
        state.focus_query = true;
        // Raw is the canonical editable view and supports live match highlighting.
        self.request_view = RequestByteView::Raw;
        if !matches!(self.resp_view, BodyView::Raw | BodyView::Pretty) {
            self.resp_view = BodyView::Raw;
        }
        true
    }

    /// Close the find bar for the selected tab. Returns true when one was open.
    pub fn close_find(&mut self) -> bool {
        let Some(id) = self.selected_tab.as_ref() else {
            return false;
        };
        let Some(state) = self.find_states.get_mut(id) else {
            return false;
        };
        let was_open = state.open;
        state.open = false;
        state.focus_query = false;
        state.focus_pane = false;
        was_open
    }
}

const MAX_FIND_MATCHES: usize = 500;

fn wrapped_find_index(current: usize, total: usize, delta: i32) -> usize {
    if total == 0 {
        return 0;
    }
    let current = current.min(total - 1) as i32;
    (current + delta).rem_euclid(total as i32) as usize
}

fn collect_matches(regex: &Regex, text: &str) -> Vec<(usize, usize)> {
    regex
        .find_iter(text)
        .filter(|m| m.start() < m.end())
        .take(MAX_FIND_MATCHES)
        .map(|m| (m.start(), m.end()))
        .collect()
}

fn selected_entry(tab: &RepeaterTab, cursor: Option<usize>) -> Option<&RepeaterEntry> {
    let last = tab.history.len().checked_sub(1)?;
    tab.history.get(cursor.unwrap_or(last).min(last))
}

fn history_options(entry: &RepeaterEntry) -> vexor_core::http_raw::SendOptions {
    entry.options.clone().unwrap_or_else(|| vexor_core::http_raw::SendOptions {
        http2: entry.protocol == vexor_core::http_raw::WireProtocol::Http2,
        ..Default::default()
    })
}

fn editable_copy(tab: &RepeaterTab, cursor: Option<usize>) -> RepeaterTab {
    let (name, target, raw, options) = match cursor.map(|i| (i, &tab.history[i])) {
        Some((i, e)) => (format!("{} (send {})", tab.name, i + 1), &e.target, &e.request_raw, history_options(e)),
        None => (format!("{} (copy)", tab.name), &tab.target, &tab.request_raw, tab.options.clone()),
    };
    RepeaterTab {
        id: uuid::Uuid::new_v4().to_string(), name, open: true,
        collection: tab.collection.clone(), target: target.clone(),
        request_raw: raw.clone(), options, history: Vec::new(),
    }
}

#[allow(clippy::too_many_arguments)]
fn show_repeater_find_bar(
    ui: &mut egui::Ui,
    tab_id: &str,
    state: &mut RepeaterFindState,
    request_text: &str,
    response_text: Option<&str>,
    nav: Option<i32>,
) -> RepeaterFindView {
    let query_id = ui.make_persistent_id(("repeater_find_query", tab_id));
    if state.focus_query {
        ui.memory_mut(|memory| memory.request_focus(query_id));
        state.focus_query = false;
    }

    let compile = |state: &RepeaterFindState| {
        if state.query.trim().is_empty() {
            Ok(None)
        } else {
            vexor_core::patterns::compile_pattern(&state.query, state.regex, !state.case_sensitive)
                .map(Some)
        }
    };

    let mut compiled = compile(state);
    let mut request_matches = compiled
        .as_ref()
        .ok()
        .and_then(|regex| regex.as_ref())
        .map(|regex| collect_matches(regex, request_text))
        .unwrap_or_default();
    let mut response_matches = response_text
        .and_then(|text| {
            compiled
                .as_ref()
                .ok()
                .and_then(|regex| regex.as_ref())
                .map(|regex| collect_matches(regex, text))
        })
        .unwrap_or_default();

    let mut query_changed = false;
    let mut action_nav = nav;
    let mut close = false;

    ui.horizontal_wrapped(|ui| {
        ui.label(RichText::new("Find").small().strong().color(TEXT_MUTED));
        let query_resp = ui.add(
            TextEdit::singleline(&mut state.query)
                .id(query_id)
                .hint_text("Search request and response...")
                .desired_width(260.0)
                .font(egui::TextStyle::Monospace),
        );
        if query_resp.changed() {
            query_changed = true;
        }
        if ui
            .toggle_value(&mut state.case_sensitive, "Aa")
            .on_hover_text("Case-sensitive search")
            .changed()
        {
            query_changed = true;
        }
        if ui
            .toggle_value(&mut state.regex, ".*")
            .on_hover_text("Regular expression search")
            .changed()
        {
            query_changed = true;
        }

        let total = request_matches.len() + response_matches.len();
        if state.query.trim().is_empty() {
            ui.label(RichText::new("Type to search").small().color(TEXT_MUTED));
        } else {
            match &compiled {
                Ok(Some(_)) if total == 0 => {
                    ui.label(RichText::new("No matches").small().color(TEXT_MUTED));
                }
                Ok(Some(_)) => {
                    let active = state.active.min(total - 1) + 1;
                    ui.label(
                        RichText::new(format!("{active}/{total}"))
                            .small()
                            .monospace()
                            .color(AMBER),
                    )
                    .on_hover_text(format!(
                        "Request: {} · Response: {} (Raw/Pretty views)",
                        request_matches.len(),
                        response_matches.len()
                    ));
                }
                Err(_) => {
                    ui.label(RichText::new("invalid regex").small().color(RED));
                }
                Ok(None) => {}
            }
        }

        if ui.add_enabled(total > 0, egui::Button::new("◀")).on_hover_text("Previous match (Shift+Enter / Shift+F3)").clicked() {
            action_nav = Some(-1);
        }
        if ui.add_enabled(total > 0, egui::Button::new("▶")).on_hover_text("Next match (Enter / F3)").clicked() {
            action_nav = Some(1);
        }
        if ui.small_button("×").on_hover_text("Close find (Esc)").clicked() {
            close = true;
        }

        let (enter, shift) = ui.input(|i| (i.key_pressed(Key::Enter), i.modifiers.shift));
        if enter && (query_resp.has_focus() || query_resp.lost_focus()) {
            action_nav = Some(if shift { -1 } else { 1 });
        }
    });

    if close {
        state.open = false;
        state.focus_query = false;
        state.focus_pane = false;
        return RepeaterFindView {
            regex: None,
            request_active: None,
            response_active: None,
            focus_request: false,
            focus_response: false,
        };
    }

    if query_changed {
        state.active = 0;
        compiled = compile(state);
        request_matches = compiled
            .as_ref()
            .ok()
            .and_then(|regex| regex.as_ref())
            .map(|regex| collect_matches(regex, request_text))
            .unwrap_or_default();
        response_matches = response_text
            .and_then(|text| {
                compiled
                    .as_ref()
                    .ok()
                    .and_then(|regex| regex.as_ref())
                    .map(|regex| collect_matches(regex, text))
            })
            .unwrap_or_default();
    }

    let total = request_matches.len() + response_matches.len();
    if let Some(delta) = action_nav {
        if total > 0 {
            state.active = wrapped_find_index(state.active, total, delta);
            state.focus_pane = true;
        }
    }
    if total == 0 {
        state.active = 0;
    } else if state.active >= total {
        state.active = 0;
    }

    let (request_active, response_active) = if state.active < request_matches.len() {
        (request_matches.get(state.active).copied(), None)
    } else {
        (
            None,
            response_matches
                .get(state.active.saturating_sub(request_matches.len()))
                .copied(),
        )
    };
    let focus = state.focus_pane && (request_active.is_some() || response_active.is_some());
    state.focus_pane = false;

    RepeaterFindView {
        regex: compiled.ok().flatten(),
        request_active,
        response_active,
        focus_request: focus && request_active.is_some(),
        focus_response: focus && response_active.is_some(),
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

fn hide_repeater_tab(app: &mut VexorApp, id: String) {
    match app.engine.repeater_set_tab_open(&id, false) {
        Ok(()) => app.repeater_state.sync_from_engine(&app.engine),
        Err(error) => app.notify(error.to_string()),
    }
}

fn reopen_repeater_tab(app: &mut VexorApp, id: String) {
    match app.engine.repeater_set_tab_open(&id, true) {
        Ok(()) => {
            app.repeater_state.sync_from_engine(&app.engine);
            app.repeater_state.select(&id);
        }
        Err(error) => app.notify(error.to_string()),
    }
}


fn show_repeater_tab_strip(app: &mut VexorApp, ui: &mut egui::Ui) {
    let open_tabs: Vec<(String, String, String)> = app
        .repeater_state
        .tabs
        .iter()
        .filter(|t| t.open)
        .map(|t| {
            let method = t
                .request_raw
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().next())
                .unwrap_or("REQ")
                .to_ascii_uppercase();
            (t.id.clone(), t.name.clone(), method)
        })
        .collect();

    let selected = app.repeater_state.selected_tab.clone();
    let accent = crate::theme::accent(ui);
    let dark = crate::theme::is_dark(ui);
    let pointer_pos = ui.input(|i| i.pointer.hover_pos());
    let pointer_released = ui.input(|i| i.pointer.any_released());

    let mut select_id: Option<String> = None;
    let mut close_id: Option<String> = None;
    let mut reorder_op: Option<(String, String, bool)> = None;
    let mut create_new = false;

    ScrollArea::horizontal()
        .id_salt("repeater_open_tab_strip")
        .scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::VisibleWhenNeeded)
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 4.0;
                for (id, name, method) in &open_tabs {
                    let is_selected = selected.as_deref() == Some(id.as_str());
                    let is_dragging = app.repeater_state.dragging_tab_id.as_deref() == Some(id.as_str());
                    let m_color = crate::theme::method_color_for(method, dark);

                    let m_galley = ui.painter().layout_no_wrap(
                        method.clone(),
                        egui::FontId::monospace(10.5),
                        m_color,
                    );
                    let display_name = if name.chars().count() > 22 {
                        let s: String = name.chars().take(21).collect();
                        format!("{s}…")
                    } else {
                        name.clone()
                    };
                    let n_color = if is_selected { accent } else { ui.visuals().text_color() };
                    let n_galley = ui.painter().layout_no_wrap(
                        display_name,
                        egui::FontId::proportional(12.0),
                        n_color,
                    );

                    let pad_x = 8.0;
                    let close_w = 16.0;
                    let width = pad_x + m_galley.size().x + 6.0 + n_galley.size().x + 6.0 + close_w + 4.0;
                    let height = 26.0;

                    let (rect, resp) = ui.allocate_exact_size(egui::vec2(width, height), egui::Sense::click_and_drag());
                    let close_rect = egui::Rect::from_center_size(
                        egui::pos2(rect.max.x - 11.0, rect.center().y),
                        egui::vec2(14.0, 14.0),
                    );
                    let close_hovered = pointer_pos.map(|p| close_rect.contains(p)).unwrap_or(false);

                    let bg = if is_dragging {
                        egui::Color32::from_rgba_unmultiplied(accent.r(), accent.g(), accent.b(), 44)
                    } else if is_selected {
                        egui::Color32::from_rgba_unmultiplied(accent.r(), accent.g(), accent.b(), 24)
                    } else if resp.hovered() {
                        ui.visuals().widgets.hovered.bg_fill
                    } else {
                        ui.visuals().widgets.inactive.bg_fill
                    };
                    let stroke_col = if is_selected || is_dragging {
                        accent
                    } else {
                        ui.visuals().widgets.noninteractive.bg_stroke.color
                    };

                    let p = ui.painter();
                    p.rect_filled(rect, egui::Rounding::same(6.0), bg);
                    p.rect_stroke(rect, egui::Rounding::same(6.0), egui::Stroke::new(1.0_f32, stroke_col));

                    let cy = rect.center().y;
                    let mut x = rect.min.x + pad_x;
                    p.galley(egui::pos2(x, cy - m_galley.size().y * 0.5), m_galley, m_color);
                    x += ui.painter().layout_no_wrap(method.clone(), egui::FontId::monospace(10.5), m_color).size().x + 6.0;
                    p.galley(egui::pos2(x, cy - n_galley.size().y * 0.5), n_galley, n_color);

                    if close_hovered {
                        p.rect_filled(close_rect, egui::Rounding::same(3.0), ui.visuals().widgets.hovered.bg_fill);
                    }
                    p.text(
                        close_rect.center(),
                        egui::Align2::CENTER_CENTER,
                        "×",
                        egui::FontId::proportional(12.0),
                        if close_hovered { RED } else { TEXT_MUTED },
                    );

                    if resp.drag_started() {
                        app.repeater_state.dragging_tab_id = Some(id.clone());
                    }
                    if resp.clicked() {
                        if close_hovered {
                            close_id = Some(id.clone());
                        } else {
                            select_id = Some(id.clone());
                        }
                    }
                    if resp.middle_clicked() {
                        close_id = Some(id.clone());
                    }

                    // Drop indicator when dragging another tab over this one
                    if let Some(drag_id) = app.repeater_state.dragging_tab_id.clone() {
                        ui.ctx().set_cursor_icon(egui::CursorIcon::Grabbing);
                        if drag_id != *id {
                            if let Some(pos) = pointer_pos {
                                if rect.expand2(egui::vec2(3.0, 2.0)).contains(pos) {
                                    let after = pos.x > rect.center().x;
                                    let line_x = if after { rect.max.x + 2.0 } else { rect.min.x - 2.0 };
                                    p.line_segment(
                                        [egui::pos2(line_x, rect.min.y + 2.0), egui::pos2(line_x, rect.max.y - 2.0)],
                                        egui::Stroke::new(2.5_f32, accent),
                                    );
                                    if pointer_released {
                                        reorder_op = Some((drag_id, id.clone(), after));
                                    }
                                }
                            }
                        }
                    }

                    resp.on_hover_text(format!("{name}\nDrag to reorder · Middle-click to close"));
                }

                if ui.small_button("+").on_hover_text("New Repeater tab · Ctrl/Cmd+T").clicked() {
                    create_new = true;
                }
                if ui
                    .small_button("Import cURL")
                    .on_hover_text("Paste any curl command to create a new Repeater tab")
                    .clicked()
                {
                    app.repeater_state.curl_import_open = true;
                }
            });
        });

    if pointer_released {
        app.repeater_state.dragging_tab_id = None;
    }
    if let Some((from_id, to_id, after)) = reorder_op {
        app.engine.repeater_reorder_tab(&from_id, &to_id, after);
        app.repeater_state.sync_from_engine(&app.engine);
    }
    if let Some(id) = select_id {
        select_repeater_tab(app, id);
    }
    if let Some(id) = close_id {
        hide_repeater_tab(app, id);
    }
    if create_new {
        let collection = app.repeater_state.active_collection();
        let tab = app.engine.repeater_new_tab_in_collection(None, collection);
        app.repeater_state.sync_from_engine(&app.engine);
        app.repeater_state.select(&tab.id);
    }
}

pub fn show(app: &mut VexorApp, ctx: &Context) {
    app.repeater_state.poll_send();
    let collection_action = egui::SidePanel::left("repeater_sidebar")
        .resizable(true)
        .default_width(240.0)
        .width_range(190.0..=380.0)
        .frame(
            egui::Frame::none()
                .fill(ctx.style().visuals.window_fill)
                .inner_margin(egui::Margin::symmetric(10.0, 6.0)),
        )
        .show(ctx, |ui| collections::sidebar(&mut app.repeater_state, ui)).inner;

    egui::CentralPanel::default().show(ctx, |ui| {
        show_repeater_tab_strip(app, ui);
        ui.separator();

        let Some(sel_id) = app.repeater_state.selected_tab.clone() else {
            ui.centered_and_justified(|ui| {
                ui.label(
                    RichText::new("All Repeater tabs are closed.\nOpen one from a collection in the sidebar.")
                        .color(TEXT_MUTED),
                );
            });
            return;
        };
        let Some(tab_idx) = app.repeater_state.tabs.iter().position(|t| t.id == sel_id) else { return };

        let mut trigger_send = false;
        let mut save_tab = false;
        let mut open_find = false;
        let mut duplicate_tab = !app.palette.open
            && app.repeater_state.collection_editor.is_none()
            && ctx.input(|i| i.events.iter().any(|event| matches!(event,
                egui::Event::Key { key: Key::R, pressed: true, repeat: false, modifiers, .. }
                    if (modifiers.command || modifiers.ctrl) && !modifiers.shift && !modifiers.alt
            ))) && !ctx.memory(|m| m.areas().visible_layer_ids().iter().any(|l| l.order == egui::Order::Middle));
        let state = &mut app.repeater_state;
        let len = state.tabs[tab_idx].history.len();
        let before = state.history_cursor;
        ui.horizontal_wrapped(|ui| {
            ui.strong("History");
            let pos = state.history_cursor.unwrap_or(len);
            if ui.add_enabled(pos > 0, egui::Button::new("Previous")).on_hover_text("View the previous sent request and response").clicked() {
                state.history_cursor = pos.checked_sub(1);
            }
            if ui.add_enabled(pos < len, egui::Button::new("Next")).on_hover_text("View the next send, or return to the draft").clicked() {
                state.history_cursor = (pos + 1 < len).then_some(pos + 1);
            }
            if let Some(i) = state.history_cursor {
                ui.label(format!("Send {} of {len}", i + 1));
                if ui.button("Back to draft").clicked() { state.history_cursor = None; }
                ui.menu_button("Restore in this tab…", |ui| {
                    ui.label(format!("Replace the current draft with send {}?", i + 1));
                    ui.weak("Use “Edit as new tab” to keep both versions.");
                    if ui.button("Replace draft").clicked() {
                        let tab = &mut state.tabs[tab_idx];
                        let entry = &tab.history[i];
                        tab.request_raw.clone_from(&entry.request_raw);
                        tab.target.clone_from(&entry.target);
                        tab.options = history_options(entry);
                        state.select(&sel_id);
                        state.wire_view = None;
                        save_tab = true;
                        ui.close_menu();
                    }
                });
            } else {
                ui.weak(format!("Draft · {len} sent"));
            }
            let label = if state.history_cursor.is_some() { "Edit as new tab" } else { "Duplicate tab" };
            if ui.button(label).on_hover_text("Open an editable copy without sending · Ctrl/Cmd+R").clicked() {
                duplicate_tab = true;
            }
        });
        // The focused editor is not rendered when entering history, so it
        // cannot emit lost_focus to save the text currently on screen.
        save_tab |= before.is_none() && state.history_cursor.is_some();
        let preview = state.history_cursor;

        // Target + Send controls
        if let Some(index) = preview {
            let entry = &app.repeater_state.tabs[tab_idx].history[index];
            ui.horizontal_wrapped(|ui| {
                ui.strong("Sent request");
                ui.monospace(entry.target.url_base());
                if entry.options.is_none() {
                    ui.weak("Legacy entry: restoring uses default options for the recorded protocol.");
                }
            });
        } else {
            let tab = &mut app.repeater_state.tabs[tab_idx];
            ui.horizontal_wrapped(|ui| {
                let ready = app.repeater_state.pending_send.is_none();
                let send_shortcut = ready && ui.input(|i| i.events.iter().any(|event| matches!(event,
                    egui::Event::Key { key: Key::Space | Key::Enter, pressed: true, repeat: false, modifiers, .. }
                        if modifiers.command || modifiers.ctrl
                )));
                let send_btn = ui.add_enabled_ui(ready, |ui| {
                    crate::icons::icon_button(
                        ui,
                        crate::icons::Icon::Send,
                        "Send",
                        Some(crate::theme::accent(ui)),
                        egui::Color32::WHITE,
                        "Send request · Ctrl/Cmd+Space or Ctrl/Cmd+Enter",
                    )
                })
                .inner;
                if send_btn.clicked() || send_shortcut {
                    trigger_send = true;
                }
                ui.menu_button(if app.repeater_state.advance_after_send { "Then next ▾" } else { "Then stay ▾" }, |ui| {
                    ui.weak("After a successful send");
                    if ui.selectable_value(&mut app.repeater_state.advance_after_send, false, "Stay on this request").clicked()
                        || ui.selectable_value(&mut app.repeater_state.advance_after_send, true, "Select next open request").clicked() {
                        ui.close_menu();
                    }
                }).response.on_hover_text("Only the current request is sent. The next request needs another click.");
                if ui
                    .small_button("Find")
                    .on_hover_text("Find in request and response · Ctrl/Cmd+F · Enter/F3 next · Shift+Enter/Shift+F3 previous")
                    .clicked()
                {
                    open_find = true;
                }

                ui.separator();
                ui.label("Host:");
                if ui.add(TextEdit::singleline(&mut tab.target.host).desired_width(175.0).font(egui::TextStyle::Monospace)).lost_focus() {
                    save_tab = true;
                }
                let mut port_val = tab.target.port as u32;
                if ui.add(egui::DragValue::new(&mut port_val).range(1..=65535).prefix(":")).changed() {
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

                // Compact Options & Wire Controls popover (keeps toolbar clean & single-row!)
                ui.menu_button("Options ▾", |ui| {
                    ui.set_min_width(290.0);
                    ui.strong("Tab Metadata");
                    ui.horizontal(|ui| {
                        ui.label("Name:");
                        if ui.add(TextEdit::singleline(&mut tab.name).desired_width(190.0)).lost_focus() {
                            save_tab = true;
                        }
                    });
                    ui.horizontal(|ui| {
                        ui.label("Collection:");
                        if ui
                            .add(
                                TextEdit::singleline(&mut tab.collection)
                                    .desired_width(135.0)
                                    .hint_text(DEFAULT_COLLECTION),
                            )
                            .lost_focus()
                        {
                            tab.collection = normalize_collection(&tab.collection);
                            save_tab = true;
                        }
                        ui.menu_button("▾", |ui| {
                            for group in &app.repeater_state.collections {
                                let name = &group.name;
                                if ui.selectable_label(name.as_str() == tab.collection.as_str(), name).clicked() {
                                    tab.collection = name.clone();
                                    save_tab = true;
                                    ui.close_menu();
                                }
                            }
                        });
                    });
                    ui.separator();
                    ui.strong("Protocol & Wire Options");
                    if ui
                        .checkbox(&mut tab.options.http2, "HTTP/2 (experimental)")
                        .on_hover_text("Use ALPN h2 over TLS or h2c prior knowledge on cleartext.")
                        .changed()
                    {
                        save_tab = true;
                    }
                    if ui
                        .checkbox(&mut tab.options.normalize_line_endings, "Normalize CRLF")
                        .on_hover_text("HTTP/1.1 only: rebuild request headers with CRLF.")
                        .changed()
                    {
                        save_tab = true;
                    }
                    if ui
                        .checkbox(&mut tab.options.update_content_length, "Recalculate Content-Length")
                        .on_hover_text("Update Content-Length automatically. Disable for wire-level tests.")
                        .changed()
                    {
                        save_tab = true;
                    }
                    ui.horizontal(|ui| {
                        if ui.small_button("Safe auto").clicked() {
                            tab.options.normalize_line_endings = true;
                            tab.options.update_content_length = true;
                            save_tab = true;
                        }
                        if ui.small_button(RichText::new("Exact wire").color(AMBER)).clicked() {
                            tab.options.normalize_line_endings = false;
                            tab.options.update_content_length = false;
                            save_tab = true;
                        }
                    });
                    ui.horizontal(|ui| {
                        ui.label("TLS SNI:");
                        if ui
                            .add(TextEdit::singleline(&mut app.repeater_state.sni_buf).hint_text("(optional)").desired_width(160.0))
                            .changed()
                        {
                            tab.options.sni = if app.repeater_state.sni_buf.trim().is_empty() {
                                None
                            } else {
                                Some(app.repeater_state.sni_buf.trim().to_string())
                            };
                            save_tab = true;
                        }
                    });
                });

                if tab.options.http2 {
                    pill(ui, "H2", PURPLE);
                }
                if !tab.options.normalize_line_endings && !tab.options.update_content_length {
                    pill(ui, "EXACT WIRE", AMBER);
                } else if !tab.options.normalize_line_endings || !tab.options.update_content_length {
                    pill(ui, "CUSTOM WIRE", AMBER);
                }
                if tab.options.sni.is_some() {
                    pill(ui, "SNI", crate::theme::ACCENT_CYAN);
                }

            });
        }

        if open_find {
            app.repeater_state.open_find();
        }

        let find_nav = ctx.input(|i| {
            i.key_pressed(Key::F3)
                .then_some(if i.modifiers.shift { -1 } else { 1 })
        });
        let state = &mut app.repeater_state;
        let find_view = if let Some(find) = state.find_states.get_mut(&sel_id).filter(|find| find.open) {
            let tab = &state.tabs[tab_idx];
            let request_text = if let Some(index) = preview {
                tab.history[index].request_raw.as_str()
            } else {
                match state.request_view {
                    RequestByteView::Raw => tab.request_raw.as_str(),
                    view => &WireView::get(&mut state.wire_view, tab, view).text,
                }
            };
            let response_text = selected_entry(tab, state.history_cursor).and_then(|entry| {
                cached_response_text(ctx, &entry.id, entry.response.as_ref()?, state.resp_view)
            });
            Some(show_repeater_find_bar(
                ui, &sel_id, find, request_text, response_text.as_deref().map(String::as_str), find_nav,
            ))
        } else {
            None
        };
        ui.separator();

        // Split Pane: Request Editor | Response Viewer
        let mut inspector_act = None;
        let pane_height = ui.available_height();
        let find_regex = find_view.as_ref().and_then(|view| view.regex.as_ref());
        let active_request = find_view.as_ref().and_then(|view| view.request_active);
        let active_response = find_view.as_ref().and_then(|view| view.response_active);
        let focus_request = find_view.as_ref().is_some_and(|view| view.focus_request);
        let focus_response = find_view.as_ref().is_some_and(|view| view.focus_response);
        ui.columns(2, |cols| {
            cols[0].set_min_height(pane_height);
            cols[1].set_min_height(pane_height);
            // Left: Raw / Escaped / Hex request
            if let Some(index) = preview {
                let entry = &app.repeater_state.tabs[tab_idx].history[index];
                cols[0].strong("Request at send time · read only");
                cols[0].separator();
                ScrollArea::both().id_salt(("sent_request", &entry.id)).show(&mut cols[0], |ui| {
                    let editor = ui.make_persistent_id(("sent_request_text", &entry.id));
                    http_code_editor_searched(ui, &mut entry.request_raw.as_str(), 34, editor,
                        find_regex, active_request, focus_request);
                });
            } else {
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

                let mut to_comp_l = false;
                let mut to_comp_r = false;
                let mut to_extension = false;
                let mut toast_msg: Option<String> = None;

                match request_view {
                    RequestByteView::Raw => {
                        let tab = &mut app.repeater_state.tabs[tab_idx];
                        ScrollArea::both()
                            .id_salt("repeater_req_scroll")
                            .auto_shrink([false, false])
                            .show(&mut cols[0], |ui| {
                                let editor_id = ui.make_persistent_id((
                                    "repeater_req_editor",
                                    tab.id.clone(),
                                ));
                                let r = http_code_editor_searched(
                                    ui,
                                    &mut tab.request_raw,
                                    34,
                                    editor_id,
                                    find_regex,
                                    active_request,
                                    focus_request,
                                );
                                if r.changed() {
                                    app.repeater_state.wire_view = None;
                                }
                                if r.lost_focus() {
                                    save_tab = true;
                                }
                                r.context_menu(|ui| {
                                    if ui.add_enabled(app.repeater_state.pending_send.is_none(), egui::Button::new("Send Request          Ctrl+Space")).clicked() {
                                        trigger_send = true;
                                        ui.close_menu();
                                    }
                                    ui.separator();
                                    ui.menu_button("Transform Request", |ui| {
                                        if ui.button("Change Request Method (GET <-> POST)").clicked() {
                                            if let Some(next) = crate::request_actions::toggle_get_post(&tab.request_raw, &tab.target) {
                                                tab.request_raw = next;
                                                save_tab = true;
                                            }
                                            ui.close_menu();
                                        }
                                        if ui.button("Convert Body (Form <-> JSON)").clicked() {
                                            if let Some(next) = crate::request_actions::toggle_body_form_json(&tab.request_raw, &tab.target) {
                                                tab.request_raw = next;
                                                save_tab = true;
                                            } else {
                                                toast_msg = Some("Body could not be converted between Form and JSON.".into());
                                            }
                                            ui.close_menu();
                                        }
                                        if ui.button("Beautify JSON Body").clicked() {
                                            if let Some(next) = crate::request_actions::beautify_request_json(&tab.request_raw, &tab.target) {
                                                tab.request_raw = next;
                                                save_tab = true;
                                            } else {
                                                toast_msg = Some("Request body is not valid JSON.".into());
                                            }
                                            ui.close_menu();
                                        }
                                        ui.separator();
                                        if ui.button("Strip Cookie Header").clicked() {
                                            if let Some(next) = crate::request_actions::strip_headers(&tab.request_raw, &tab.target, &["cookie"]) {
                                                tab.request_raw = next;
                                                save_tab = true;
                                            }
                                            ui.close_menu();
                                        }
                                        if ui.button("Strip Cache Headers").clicked() {
                                            if let Some(next) = crate::request_actions::strip_headers(
                                                &tab.request_raw,
                                                &tab.target,
                                                &["if-none-match", "if-modified-since", "cache-control"],
                                            ) {
                                                tab.request_raw = next;
                                                save_tab = true;
                                            }
                                            ui.close_menu();
                                        }
                                    });
                                    ui.menu_button("Copy as…", |ui| {
                                        if ui.button("Copy Raw Request").clicked() {
                                            ui.ctx().copy_text(tab.request_raw.clone());
                                            toast_msg = Some("Copied raw request.".into());
                                            ui.close_menu();
                                        }
                                        if ui.button("Copy Target URL").clicked() {
                                            let url = vexor_core::http_raw::parse_request(tab.request_raw.as_bytes(), &tab.target)
                                                .map(|req| req.url())
                                                .unwrap_or_else(|_| tab.target.url_base());
                                            ui.ctx().copy_text(url);
                                            toast_msg = Some("Copied URL.".into());
                                            ui.close_menu();
                                        }
                                        if ui.button("Copy as cURL").clicked() {
                                            if let Ok(req) = vexor_core::http_raw::parse_request(tab.request_raw.as_bytes(), &tab.target) {
                                                ui.ctx().copy_text(vexor_server::to_curl(&req));
                                                toast_msg = Some("Copied as cURL.".into());
                                            }
                                            ui.close_menu();
                                        }
                                        if ui.button("Copy as Python requests").clicked() {
                                            if let Ok(req) = vexor_core::http_raw::parse_request(tab.request_raw.as_bytes(), &tab.target) {
                                                ui.ctx().copy_text(crate::request_actions::to_python_requests(&req));
                                                toast_msg = Some("Copied as Python requests.".into());
                                            }
                                            ui.close_menu();
                                        }
                                        if ui.button("Copy as JS fetch()").clicked() {
                                            if let Ok(req) = vexor_core::http_raw::parse_request(tab.request_raw.as_bytes(), &tab.target) {
                                                ui.ctx().copy_text(crate::request_actions::to_js_fetch(&req));
                                                toast_msg = Some("Copied as JS fetch().".into());
                                            }
                                            ui.close_menu();
                                        }
                                        if ui.button("Copy as HTTPie").clicked() {
                                            if let Ok(req) = vexor_core::http_raw::parse_request(tab.request_raw.as_bytes(), &tab.target) {
                                                ui.ctx().copy_text(crate::request_actions::to_httpie(&req));
                                                toast_msg = Some("Copied as HTTPie.".into());
                                            }
                                            ui.close_menu();
                                        }
                                    });
                                    ui.separator();
                                    if ui.button("Send to Intruder").clicked() {
                                        to_intruder = true;
                                        ui.close_menu();
                                    }
                                    if ui.button("Send to Extension").clicked() {
                                        to_extension = true;
                                        ui.close_menu();
                                    }
                                    if ui.button("Send to Decoder").clicked() {
                                        to_decoder = true;
                                        ui.close_menu();
                                    }
                                    if ui.button("Send to Comparer (Left)").clicked() {
                                        to_comp_l = true;
                                        ui.close_menu();
                                    }
                                    if ui.button("Send to Comparer (Right)").clicked() {
                                        to_comp_r = true;
                                        ui.close_menu();
                                    }
                                    ui.separator();
                                    if ui.button("Duplicate tab    Ctrl/Cmd+R").clicked() {
                                        duplicate_tab = true;
                                        ui.close_menu();
                                    }
                                });
                            });
                    }
                    RequestByteView::Escaped | RequestByteView::Hex => {
                        let tab = &app.repeater_state.tabs[tab_idx];
                        let wire = WireView::get(&mut app.repeater_state.wire_view, tab, request_view);
                        let http2 = tab.options.http2;
                        cols[0].horizontal_wrapped(|ui| {
                            if http2 {
                                pill(ui, "HTTP/2 source view", PURPLE);
                                pill(ui, "HPACK frames hidden", AMBER);
                            } else {
                                pill(ui, &format!("{} wire bytes", wire.byte_count), AMBER);
                            }
                            if !http2 && !wire.normalize {
                                pill(ui, "line endings preserved", AMBER);
                            }
                            if !wire.update_cl {
                                pill(ui, "Content-Length untouched", AMBER);
                            }
                            if ui.small_button("Copy view").clicked() {
                                ui.ctx().copy_text(wire.text.clone());
                            }
                        });
                        readonly_code_view(&mut cols[0], &wire.text, (&tab.id, request_view));
                    }
                }

                if to_intruder {
                    let tab = &app.repeater_state.tabs[tab_idx];
                    app.intruder_state.target = tab.target.clone();
                    app.intruder_state.template = tab.request_raw.clone();
                    app.tab = crate::app::MainTab::Intruder;
                }
                if to_extension {
                    let tab = &app.repeater_state.tabs[tab_idx];
                    let target = tab.target.url_base();
                    let raw = tab.request_raw.clone();
                    app.send_raw_to_extension(target, raw);
                }
                if to_decoder {
                    inspector_act = Some(crate::widgets::InspectorAction::SendToDecoder(
                        app.repeater_state.tabs[tab_idx].request_raw.clone(),
                    ));
                }
                if to_comp_l {
                    inspector_act = Some(crate::widgets::InspectorAction::SendToComparerLeft(
                        app.repeater_state.tabs[tab_idx].request_raw.clone(),
                    ));
                }
                if to_comp_r {
                    inspector_act = Some(crate::widgets::InspectorAction::SendToComparerRight(
                        app.repeater_state.tabs[tab_idx].request_raw.clone(),
                    ));
                }
                if let Some(msg) = toast_msg {
                    app.toast = Some(msg);
                }
            }

            // Right: Response
            let mut diff_pair: Option<(String, String)> = None;
            {
                let tab = &app.repeater_state.tabs[tab_idx];
                let entry = selected_entry(tab, app.repeater_state.history_cursor);
                let cur_idx = tab
                    .history
                    .len()
                    .checked_sub(1)
                    .map(|last| app.repeater_state.history_cursor.unwrap_or(last).min(last));
                let prev_entry = cur_idx.and_then(|idx| idx.checked_sub(1)).and_then(|p| tab.history.get(p));
                let response_id = entry.map_or(tab.id.as_str(), |e| &e.id);
                if let Some(e) = entry {
                    cols[1].horizontal_wrapped(|ui| {
                        pill(ui, e.protocol.as_str(), if e.protocol == vexor_core::http_raw::WireProtocol::Http2 { PURPLE } else { GREEN });
                        if let Some(ms) = e.elapsed_ms { pill(ui, &format!("Total {ms:.1} ms"), GREEN); }
                        if let Some(ms) = e.ttfb_ms { pill(ui, &format!("TTFB {ms:.1} ms"), crate::theme::ACCENT_CYAN); }

                        if let Some(prev) = prev_entry {
                            if let (Some(cur_r), Some(prev_r)) = (&e.response, &prev.response) {
                                if cur_r.status != prev_r.status {
                                    pill(ui, &format!("{} → {}", prev_r.status, cur_r.status), AMBER);
                                }
                                let byte_delta = cur_r.body.len() as i64 - prev_r.body.len() as i64;
                                if byte_delta != 0 {
                                    let sign = if byte_delta > 0 { "+" } else { "" };
                                    pill(ui, &format!("Δ {sign}{byte_delta} B"), AMBER);
                                }
                                if ui
                                    .small_button("Diff vs Prev")
                                    .on_hover_text("Open previous and current responses side-by-side in Comparer")
                                    .clicked()
                                {
                                    diff_pair = Some((
                                        String::from_utf8_lossy(&prev_r.to_raw_decoded()).into_owned(),
                                        String::from_utf8_lossy(&cur_r.to_raw_decoded()).into_owned(),
                                    ));
                                }
                            }
                        }
                    });
                    if let Some(err) = &e.error {
                        cols[1].label(RichText::new(format!("Request error: {err}")).color(RED));
                    }
                }
                let action = if find_view.is_some() {
                    render_response_viewer_searched(
                        &mut cols[1],
                        response_id,
                        entry.and_then(|e| e.response.as_ref()),
                        &mut app.repeater_state.resp_view,
                        find_regex,
                        active_response,
                        focus_response,
                    )
                } else {
                    render_response_viewer(
                        &mut cols[1],
                        response_id,
                        entry.and_then(|e| e.response.as_ref()),
                        &mut app.repeater_state.resp_view,
                    )
                };
                if let Some(a) = action {
                    inspector_act = Some(a);
                }
            }
            if let Some((left, right)) = diff_pair {
                app.tools.comp_left = left;
                app.tools.comp_right = right;
                app.tools.recompute_diff();
                app.tab = crate::app::MainTab::Comparer;
            }
        });

        if save_tab || duplicate_tab {
            let draft = &app.repeater_state.tabs[tab_idx];
            let copy = duplicate_tab.then(|| editable_copy(draft, preview));
            let id = copy.as_ref().map(|t| t.id.clone());
            match app.engine.repeater_save_editor(draft, copy) {
                Ok(()) => if let Some(id) = id {
                    app.repeater_state.sync_from_engine(&app.engine);
                    app.repeater_state.select(&id);
                    return;
                },
                Err(error) => app.notify(error.to_string()),
            }
        }

        if trigger_send && app.repeater_state.pending_send.is_none() {
            let tab = &app.repeater_state.tabs[tab_idx];
            let (id, target, raw, options) = (tab.id.clone(), tab.target.clone(), tab.request_raw.clone(), tab.options.clone());
            let (sent, done) = oneshot::channel();
            app.repeater_state.pending_send = Some(PendingSend {
                done,
                advance_from: app.repeater_state.advance_after_send.then(|| id.clone()),
            });
            app.repeater_state.history_cursor = None;
            let eng = app.engine.clone();
            let ctx = ctx.clone();
            app.rt.spawn(async move {
                let result = eng.repeater_send(Some(&id), target, raw, options).await;
                let _ = sent.send(result.error.is_none());
                ctx.request_repaint();
            });
        }

        app.handle_inspector_action(inspector_act);
    });
    if let Some(action) = collection_action {
        action.apply(app);
    }

    // Import from cURL modal dialog
    if app.repeater_state.curl_import_open {
        let mut open = app.repeater_state.curl_import_open;
        let mut do_import = false;
        egui::Window::new("Import Request from cURL")
            .id(egui::Id::new("repeater_curl_import"))
            .collapsible(false)
            .resizable(true)
            .default_width(560.0)
            .open(&mut open)
            .show(ctx, |ui| {
                ui.label(
                    RichText::new("Paste any cURL command (from Chrome DevTools, Postman, or terminal) to create a Repeater tab.")
                        .small()
                        .color(TEXT_MUTED),
                );
                ui.add_space(6.0);
                ui.add(
                    TextEdit::multiline(&mut app.repeater_state.curl_import_buf)
                        .hint_text("curl -X POST 'https://api.example.com/v1/items' -H 'Authorization: Bearer ...' -d '{\"id\":1}'")
                        .font(egui::TextStyle::Monospace)
                        .code_editor()
                        .desired_width(f32::INFINITY)
                        .desired_rows(10),
                );
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if ui
                        .add(
                            egui::Button::new(RichText::new("Import into Repeater").color(egui::Color32::WHITE).strong())
                                .fill(crate::theme::accent(ui)),
                        )
                        .clicked()
                    {
                        do_import = true;
                    }
                    if ui.button("Clear").clicked() {
                        app.repeater_state.curl_import_buf.clear();
                    }
                });
            });
        app.repeater_state.curl_import_open = open;
        if do_import {
            if let Some((target, raw)) = crate::request_actions::parse_curl(&app.repeater_state.curl_import_buf) {
                let first_line = raw.lines().next().unwrap_or("cURL Import");
                let mut parts = first_line.split_whitespace();
                let method = parts.next().unwrap_or("REQ");
                let path = parts.next().unwrap_or("/");
                let short_path: String = path.split('?').next().unwrap_or(path).chars().take(30).collect();
                let name = format!("{method} {short_path}");
                let collection = app.repeater_state.active_collection();
                let mut tab = app.engine.repeater_create_custom_tab(name, target, raw, None);
                if tab.collection != collection {
                    tab.collection = collection;
                    let _ = app.engine.repeater_update_tab(tab.clone());
                }
                app.repeater_state.sync_from_engine(&app.engine);
                app.repeater_state.select(&tab.id);
                app.repeater_state.curl_import_buf.clear();
                app.repeater_state.curl_import_open = false;
                app.notify("Imported cURL command into new Repeater tab.");
            } else {
                app.notify("Error: could not parse cURL command (ensure a valid URL is included).");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn find_matches_are_case_insensitive_by_default_and_capped() {
        let regex = vexor_core::patterns::compile_pattern("foo", false, true).unwrap();
        assert_eq!(collect_matches(&regex, "FOO foo Foo"), vec![(0, 3), (4, 7), (8, 11)]);

        let regex = Regex::new("x").unwrap();
        let text = "x".repeat(MAX_FIND_MATCHES + 25);
        assert_eq!(collect_matches(&regex, &text).len(), MAX_FIND_MATCHES);
    }

    #[test]
    fn find_navigation_wraps_in_both_directions() {
        assert_eq!(wrapped_find_index(0, 3, 1), 1);
        assert_eq!(wrapped_find_index(2, 3, 1), 0);
        assert_eq!(wrapped_find_index(0, 3, -1), 2);
        assert_eq!(wrapped_find_index(99, 3, 0), 2);
        assert_eq!(wrapped_find_index(4, 0, 1), 0);
    }

    #[test]
    fn find_bar_renders_and_maps_request_then_response_matches() {
        let ctx = egui::Context::default();
        let mut state = RepeaterFindState {
            open: true,
            query: "token".into(),
            ..Default::default()
        };
        let request_text = "GET /token HTTP/1.1\nHost: example.com\n\n";
        let response_text = "HTTP/1.1 200 OK\n\nBearer token\n";
        let request_start = request_text.find("token").unwrap();
        let response_start = response_text.find("token").unwrap();
        let run = |ctx: &egui::Context, state: &mut RepeaterFindState, nav: Option<i32>| {
            let mut view = None;
            let _ = ctx.run(egui::RawInput::default(), |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    view = Some(show_repeater_find_bar(
                        ui,
                        "test-tab",
                        state,
                        request_text,
                        Some(response_text),
                        nav,
                    ));
                });
            });
            view.expect("find bar should render")
        };

        let first = run(&ctx, &mut state, None);
        assert!(first.regex.is_some());
        assert_eq!(
            first.request_active,
            Some((request_start, request_start + "token".len()))
        );
        assert_eq!(first.response_active, None);

        let second = run(&ctx, &mut state, Some(1));
        assert_eq!(second.request_active, None);
        assert_eq!(
            second.response_active,
            Some((response_start, response_start + "token".len()))
        );
        assert!(second.focus_response);
    }
}
