//! Repeater tab: multi-tab raw HTTP/1.x request editor and response viewer.

use std::collections::BTreeMap;

use egui::{Context, Key, RichText, ScrollArea, TextEdit};
use regex::Regex;
use vexor_core::codec::hexdump;
use vexor_core::http_raw::prepare;
use vexor_core::repeater::{RepeaterTab, DEFAULT_COLLECTION};
use vexor_core::VexorEngine;

use crate::app::VexorApp;
use crate::theme::{pill, AMBER, GREEN, PURPLE, RED, TEXT_MUTED};
use crate::widgets::{
    http_code_editor_searched, readonly_code_view, render_response_viewer,
    render_response_viewer_searched, response_text_for_view, BodyView,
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
    tab_filter: String,
    dragging_tab_id: Option<String>,
    find_states: BTreeMap<String, RepeaterFindState>,
}

impl RepeaterTabState {
    pub fn new(engine: &VexorEngine) -> Self {
        let tabs = engine.repeater_tabs();
        let selected_tab = tabs.iter().find(|tab| tab.open).map(|t| t.id.clone());
        Self {
            tabs,
            selected_tab,
            history_cursor: None,
            sending: false,
            request_view: RequestByteView::Raw,
            resp_view: BodyView::Pretty,
            sni_buf: String::new(),
            tab_filter: String::new(),
            dragging_tab_id: None,
            find_states: BTreeMap::new(),
        }
    }

    pub fn sync_from_engine(&mut self, engine: &VexorEngine) {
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
        if let Some(id) = self.selected_tab.clone() {
            self.refresh_sni(&id);
        } else {
            self.sni_buf.clear();
        }
        self.sending = false;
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

fn request_search_text(tab: &RepeaterTab, view: RequestByteView) -> String {
    match view {
        RequestByteView::Raw => tab.request_raw.clone(),
        RequestByteView::Escaped => {
            let wire = prepare(
                tab.request_raw.as_bytes(),
                tab.options.normalize_line_endings,
                tab.options.update_content_length,
            );
            escaped_wire(&wire, 256 * 1024)
        }
        RequestByteView::Hex => {
            let wire = prepare(
                tab.request_raw.as_bytes(),
                tab.options.normalize_line_endings,
                tab.options.update_content_length,
            );
            hexdump(&wire, 256 * 1024)
        }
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
    if let Some(mut tab) = app.repeater_state.tabs.iter().find(|tab| tab.id == id).cloned() {
        tab.open = false;
        let _ = app.engine.repeater_update_tab(tab);
        app.repeater_state.sync_from_engine(&app.engine);
    }
}

fn reopen_repeater_tab(app: &mut VexorApp, id: String) {
    if let Some(mut tab) = app.repeater_state.tabs.iter().find(|tab| tab.id == id).cloned() {
        tab.open = true;
        let _ = app.engine.repeater_update_tab(tab);
        app.repeater_state.sync_from_engine(&app.engine);
        app.repeater_state.select(&id);
    }
}

fn show_repeater_sidebar(app: &mut VexorApp, ui: &mut egui::Ui) {
    ui.add_space(4.0);
    ui.horizontal(|ui| {
        ui.label(RichText::new("COLLECTIONS").small().strong().color(TEXT_MUTED));
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let open = app.repeater_state.tabs.iter().filter(|tab| tab.open).count();
            ui.label(
                RichText::new(format!("{open}/{} open", app.repeater_state.tabs.len()))
                    .small()
                    .monospace()
                    .color(TEXT_MUTED),
            );
        });
    });
    ui.add_space(4.0);

    let collection = app.repeater_state.active_collection();
    if ui
        .button("+ New Tab")
        .on_hover_text(format!("Create an open tab in \"{collection}\""))
        .clicked()
    {
        let tab = app.engine.repeater_new_tab_in_collection(None, collection);
        app.repeater_state.sync_from_engine(&app.engine);
        select_repeater_tab(app, tab.id);
    }

    ui.horizontal(|ui| {
        let clear_width = if app.repeater_state.tab_filter.is_empty() { 0.0 } else { 24.0 };
        let width = (ui.available_width() - clear_width).max(80.0);
        ui.add_sized(
            [width, 22.0],
            TextEdit::singleline(&mut app.repeater_state.tab_filter).hint_text("Filter tabs..."),
        );
        if !app.repeater_state.tab_filter.is_empty() && ui.small_button("×").on_hover_text("Clear filter").clicked() {
            app.repeater_state.tab_filter.clear();
        }
    });
    ui.add_space(2.0);
    ui.separator();

    let filter = app.repeater_state.tab_filter.trim().to_lowercase();
    let mut groups: BTreeMap<String, Vec<(String, String, bool)>> = BTreeMap::new();
    for tab in &app.repeater_state.tabs {
        let collection = normalize_collection(&tab.collection);
        if !filter.is_empty()
            && !tab.name.to_lowercase().contains(&filter)
            && !collection.to_lowercase().contains(&filter)
        {
            continue;
        }
        groups
            .entry(collection)
            .or_default()
            .push((tab.id.clone(), tab.name.clone(), tab.open));
    }
    let mut collection_names: Vec<String> = app
        .repeater_state
        .tabs
        .iter()
        .map(|tab| normalize_collection(&tab.collection))
        .collect();
    collection_names.sort();
    collection_names.dedup();
    let selected = app.repeater_state.selected_tab.clone();
    let mut select_id = None;
    let mut close_id = None;
    let mut open_id = None;
    let mut move_tab = None;

    ScrollArea::vertical()
        .id_salt("repeater_collection_scroll")
        .scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::AlwaysVisible)
        .auto_shrink([false, false])
        .show(ui, |ui| {
            if groups.is_empty() {
                ui.add_space(8.0);
                ui.label(RichText::new("No tabs match this filter.").small().color(TEXT_MUTED));
            }
            for (collection, tabs) in &groups {
                let open_count = tabs.iter().filter(|(_, _, open)| *open).count();
                ui.add_space(7.0);
                ui.label(
                    RichText::new(format!("{collection}   {open_count}/{}", tabs.len()))
                        .small()
                        .strong()
                        .color(TEXT_MUTED),
                );
                for (id, name, open) in tabs {
                    let is_selected = selected.as_deref() == Some(id.as_str());
                    ui.horizontal(|ui| {
                        let color = if !open {
                            TEXT_MUTED
                        } else if is_selected {
                            crate::theme::accent(ui)
                        } else {
                            ui.visuals().text_color()
                        };
                        let label = format!("{} {name}", if *open { "●" } else { "○" });
                        let row_width = (ui.available_width() - if *open { 24.0 } else { 0.0 }).max(60.0);
                        let response = ui
                            .add_sized(
                                [row_width, 21.0],
                                egui::Button::new(RichText::new(label).small().color(color))
                                    .frame(false)
                                    .selected(is_selected)
                                    .truncate(),
                            )
                            .on_hover_text(format!(
                                "{name}\n{collection}\n{}",
                                if *open {
                                    "Click to select"
                                } else {
                                    "Closed and saved — click to reopen"
                                }
                            ));
                        if response.clicked() {
                            if *open {
                                select_id = Some(id.clone());
                            } else {
                                open_id = Some(id.clone());
                            }
                        }
                        response.context_menu(|ui| {
                            if *open {
                                if ui.button("Close tab (keeps it in collection)").clicked() {
                                    close_id = Some(id.clone());
                                    ui.close_menu();
                                }
                            } else if ui.button("Open tab").clicked() {
                                open_id = Some(id.clone());
                                ui.close_menu();
                            }
                            ui.menu_button("Move to collection", |ui| {
                                for target in &collection_names {
                                    if ui.button(target).clicked() {
                                        move_tab = Some((id.clone(), target.clone()));
                                        ui.close_menu();
                                    }
                                }
                            });
                        });
                        if *open
                            && ui
                                .small_button("×")
                                .on_hover_text("Close tab; it stays saved in this collection")
                                .clicked()
                        {
                            close_id = Some(id.clone());
                        }
                    });
                }
            }
        });

    if let Some(id) = select_id {
        select_repeater_tab(app, id);
    }
    if let Some(id) = open_id {
        reopen_repeater_tab(app, id);
    }
    if let Some(id) = close_id {
        hide_repeater_tab(app, id);
    }
    if let Some((id, collection)) = move_tab {
        if let Some(mut tab) = app.repeater_state.tabs.iter().find(|tab| tab.id == id).cloned() {
            tab.collection = collection;
            let _ = app.engine.repeater_update_tab(tab);
            app.repeater_state.sync_from_engine(&app.engine);
        }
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
    egui::SidePanel::left("repeater_sidebar")
        .resizable(true)
        .default_width(240.0)
        .width_range(190.0..=380.0)
        .frame(
            egui::Frame::none()
                .fill(ctx.style().visuals.window_fill)
                .inner_margin(egui::Margin::symmetric(10.0, 6.0)),
        )
        .show(ctx, |ui| show_repeater_sidebar(app, ui));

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
        let mut open_find = false;

        // Target + Send controls
        {
            let tab = &mut app.repeater_state.tabs[tab_idx];
            ui.horizontal_wrapped(|ui| {
                let send_shortcut = !app.repeater_state.sending
                    && ui.input(|i| {
                        let primary = i.modifiers.command || i.modifiers.ctrl;
                        primary && (i.key_pressed(egui::Key::Space) || i.key_pressed(egui::Key::Enter))
                    });
                let send_btn = ui.add_enabled_ui(!app.repeater_state.sending, |ui| {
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
                if ui
                    .small_button("Find")
                    .on_hover_text("Find in request and response · Ctrl/Cmd+F · Enter/F3 next · Shift+Enter/Shift+F3 previous")
                    .clicked()
                {
                    open_find = true;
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

        if open_find {
            app.repeater_state.open_find();
        }

        let find_nav = ctx.input(|i| {
            i.key_pressed(Key::F3)
                .then_some(if i.modifiers.shift { -1 } else { 1 })
        });
        let find_view = if let Some(tab_id) = app.repeater_state.selected_tab.clone() {
            let request_text = request_search_text(
                &app.repeater_state.tabs[tab_idx],
                app.repeater_state.request_view,
            );
            let response_text = {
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
                entry
                    .and_then(|entry| entry.response.as_ref())
                    .and_then(|resp| response_text_for_view(resp, app.repeater_state.resp_view))
            };
            let state = app
                .repeater_state
                .find_states
                .entry(tab_id.clone())
                .or_default();
            state.open.then(|| {
                show_repeater_find_bar(
                    ui,
                    &tab_id,
                    state,
                    &request_text,
                    response_text.as_deref(),
                    find_nav,
                )
            })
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

                let mut to_comp_l = false;
                let mut to_comp_r = false;
                let mut to_extension = false;
                let mut duplicate_tab = false;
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
                                if r.lost_focus() {
                                    save_tab = true;
                                }
                                r.context_menu(|ui| {
                                    if ui.button("Send Request          Ctrl+Space").clicked() {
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
                                    if ui.button("Duplicate Tab").clicked() {
                                        duplicate_tab = true;
                                        ui.close_menu();
                                    }
                                });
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
                if duplicate_tab {
                    let src = app.repeater_state.tabs[tab_idx].clone();
                    let mut new_tab = app.engine.repeater_create_custom_tab(
                        format!("{} (copy)", src.name),
                        src.target,
                        src.request_raw,
                        Some(src.options),
                    );
                    if new_tab.collection != src.collection {
                        new_tab.collection = src.collection;
                        let _ = app.engine.repeater_update_tab(new_tab.clone());
                    }
                    app.repeater_state.sync_from_engine(&app.engine);
                    app.repeater_state.select(&new_tab.id);
                }
                if let Some(msg) = toast_msg {
                    app.toast = Some(msg);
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
                let action = if find_view.is_some() {
                    render_response_viewer_searched(
                        &mut cols[1],
                        "repeater",
                        entry.and_then(|e| e.response.as_ref()),
                        &mut app.repeater_state.resp_view,
                        find_regex,
                        active_response,
                        focus_response,
                    )
                } else {
                    render_response_viewer(
                        &mut cols[1],
                        "repeater",
                        entry.and_then(|e| e.response.as_ref()),
                        &mut app.repeater_state.resp_view,
                    )
                };
                if let Some(a) = action {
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
