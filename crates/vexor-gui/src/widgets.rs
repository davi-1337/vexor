//! Reusable syntax-highlighted, line-numbered Request & Response inspector widgets
//! and live syntax-highlighted HTTP editor for Repeater / Intercept.

use egui::text::{CCursor, CCursorRange};
use egui::{Color32, Id, RichText, Rounding, ScrollArea, Stroke, TextEdit, Ui};
use vexor_core::codec::{hexdump, parse_query, pretty_json};
use vexor_core::model::{HttpRequest, HttpResponse};

use crate::icons::{inline_icon, Icon};
use crate::syntax::{highlight_http, highlight_http_with_search_active, SyntaxColors};
use crate::theme::{is_dark, method_color_for, mini_badge, pill, status_color_for, text_muted, AMBER, RED};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum BodyView {
    #[default]
    Pretty,
    Raw,
    Headers,
    Params,
    Hex,
}

pub enum InspectorAction {
    SendToDecoder(String),
    SendToComparerLeft(String),
    SendToComparerRight(String),
}

fn code_content_width(ui: &Ui, text: &str) -> f32 {
    let char_width = ui
        .fonts(|fonts| fonts.glyph_width(&egui::FontId::monospace(12.5), 'M'))
        .max(1.0);
    let longest_line = text.lines().map(|line| line.chars().count()).max().unwrap_or(1);
    (longest_line as f32 * char_width + 32.0).max(240.0)
}

fn finite_available_width(ui: &Ui) -> f32 {
    let width = ui.available_width();
    if width.is_finite() && width > 0.0 {
        width
    } else {
        240.0
    }
}

fn finite_available_height(ui: &Ui) -> f32 {
    let height = ui.available_height();
    if height.is_finite() && height > 0.0 {
        height
    } else {
        160.0
    }
}

/// Selectable, syntax-plain, horizontally and vertically scrollable read-only text.
pub fn readonly_code_view(ui: &mut Ui, text: &str, id_salt: impl std::hash::Hash) {
    let min_width = finite_available_width(ui);
    let min_height = finite_available_height(ui);
    let border = ui.visuals().widgets.noninteractive.bg_stroke.color;
    let code_bg = ui.visuals().extreme_bg_color;
    ScrollArea::both()
        .id_salt(id_salt)
        .auto_shrink([false, false])
        .show(ui, |ui| {
            egui::Frame::none()
                .fill(code_bg)
                .stroke(Stroke::new(1.0_f32, border))
                .rounding(Rounding::same(6.0))
                .inner_margin(egui::Margin::symmetric(8.0, 6.0))
                .show(ui, |ui| {
                    ui.set_min_size(egui::vec2(
                        (min_width - 18.0).max(160.0),
                        (min_height - 18.0).max(80.0),
                    ));
                    ui.add(
                        egui::Label::new(RichText::new(text).monospace().size(12.5))
                            .wrap_mode(egui::TextWrapMode::Extend)
                            .selectable(true),
                    );
                });
        });
}

fn apply_search_selection(ui: &Ui, id: Id, text: &str, active: Option<(usize, usize)>) {
    let Some((start, end)) = active else {
        return;
    };
    let start = start.min(text.len());
    let end = end.min(text.len()).max(start);
    let start_char = text[..start].chars().count();
    let end_char = text[..end].chars().count();
    let mut state = TextEdit::load_state(ui.ctx(), id).unwrap_or_default();
    state
        .cursor
        .set_char_range(Some(CCursorRange::two(CCursor::new(start_char), CCursor::new(end_char))));
    state.store(ui.ctx(), id);
    ui.memory_mut(|memory| memory.request_focus(id));
}

fn http_code_editor_impl(
    ui: &mut Ui,
    text: &mut String,
    rows: usize,
    editor_id: Option<Id>,
    search: Option<&regex::Regex>,
    active: Option<(usize, usize)>,
    focus_active: bool,
) -> egui::Response {
    let dark = is_dark(ui);
    let desired_width = code_content_width(ui, text).max(finite_available_width(ui));
    if focus_active {
        if let Some(id) = editor_id {
            apply_search_selection(ui, id, text, active);
        }
    }
    let mut layouter = move |ui: &Ui, string: &str, wrap_width: f32| {
        let job = if search.is_some() || active.is_some() {
            highlight_http_with_search_active(string, dark, wrap_width, search, active)
        } else {
            highlight_http(string, dark, wrap_width)
        };
        ui.fonts(|f| f.layout_job(job))
    };
    let mut editor = TextEdit::multiline(text)
        .font(egui::TextStyle::Monospace)
        .code_editor()
        .desired_width(desired_width)
        .desired_rows(rows)
        .layouter(&mut layouter);
    if let Some(id) = editor_id {
        editor = editor.id(id);
    }
    ui.add(editor)
}

/// Editable multiline HTTP code editor with live Burp/Caido syntax highlighting.
pub fn http_code_editor(ui: &mut Ui, text: &mut String, rows: usize) -> egui::Response {
    http_code_editor_impl(ui, text, rows, None, None, None, false)
}

/// Editable HTTP code editor with search highlighting and optional selection/focus
/// of the active match.
pub fn http_code_editor_searched(
    ui: &mut Ui,
    text: &mut String,
    rows: usize,
    editor_id: Id,
    search: Option<&regex::Regex>,
    active: Option<(usize, usize)>,
    focus_active: bool,
) -> egui::Response {
    http_code_editor_impl(
        ui,
        text,
        rows,
        Some(editor_id),
        search,
        active,
        focus_active,
    )
}

fn inline_find_bar(ui: &mut Ui, key: &str, haystack: &str) -> Option<regex::Regex> {
    let q_id = ui.id().with(("http_find_q", key));
    let rx_id = ui.id().with(("http_find_rx", key));
    let mut query: String = ui.data(|d| d.get_temp(q_id)).unwrap_or_default();
    let mut use_regex: bool = ui.data(|d| d.get_temp(rx_id)).unwrap_or(false);

    let compiled = if query.trim().is_empty() {
        Ok(None)
    } else {
        vexor_core::patterns::compile_pattern(&query, use_regex, true).map(Some)
    };
    let count = match &compiled {
        Ok(Some(rx)) => rx.find_iter(haystack).count(),
        _ => 0,
    };

    ui.horizontal(|ui| {
        ui.add(
            TextEdit::singleline(&mut query)
                .hint_text("Find pattern (literal or regex)...")
                .desired_width(190.0)
                .font(egui::TextStyle::Monospace),
        );
        ui.checkbox(&mut use_regex, "Regex");
        if !query.is_empty() {
            match &compiled {
                Ok(Some(_)) => {
                    mini_badge(
                        ui,
                        &format!("{count} match{}", if count == 1 { "" } else { "es" }),
                        if count > 0 { AMBER } else { text_muted(ui) },
                    );
                }
                Err(_) => mini_badge(ui, "invalid regex", RED),
                _ => {}
            }
            if ui.small_button("×").clicked() {
                query.clear();
            }
        }
    });

    ui.data_mut(|d| {
        d.insert_temp(q_id, query);
        d.insert_temp(rx_id, use_regex);
    });
    compiled.ok().flatten()
}

/// Read-only, line-numbered, syntax-highlighted HTTP viewer.
fn highlighted_http_pane(
    ui: &mut Ui,
    raw_text: &str,
    min_width: f32,
    min_height: f32,
    search: Option<&regex::Regex>,
    active: Option<(usize, usize)>,
    focus_active: bool,
    editor_id: Id,
) -> egui::Response {
    let dark = is_dark(ui);
    let mut display = if raw_text.len() > 256 * 1024 {
        let mut s = raw_text[..256 * 1024].to_string();
        s.push_str("\n\n... [truncated in viewer for responsiveness] ...");
        s
    } else {
        raw_text.to_string()
    };
    if focus_active {
        apply_search_selection(ui, editor_id, &display, active);
    }

    let line_count = display.lines().count().max(1);
    let code_width = code_content_width(ui, &display).max(min_width - 64.0);
    let gutter_text: String = (1..=line_count).map(|n| format!("{n:>4}\n")).collect();

    let border = ui.visuals().widgets.noninteractive.bg_stroke.color;
    let code_bg = ui.visuals().extreme_bg_color;
    let gutter_bg = if dark {
        Color32::from_rgb(13, 16, 24)
    } else {
        Color32::from_rgb(241, 244, 249)
    };
    let gutter_fg = text_muted(ui);

    egui::Frame::none()
        .fill(code_bg)
        .stroke(Stroke::new(1.0_f32, border))
        .rounding(Rounding::same(6.0))
        .inner_margin(egui::Margin::same(0.0))
        .show(ui, |ui| {
            ui.set_min_size(egui::vec2(code_width.max(min_width - 16.0), min_height.max(80.0)));
            ui.horizontal_top(|ui| {
                // Line number gutter
                egui::Frame::none()
                    .fill(gutter_bg)
                    .inner_margin(egui::Margin::symmetric(6.0, 6.0))
                    .show(ui, |ui| {
                        ui.label(RichText::new(gutter_text.trim_end()).monospace().size(12.5).color(gutter_fg));
                    });

                // Syntax-highlighted selectable code pane
                egui::Frame::none()
                    .inner_margin(egui::Margin::symmetric(8.0, 6.0))
                    .show(ui, |ui| {
                        let mut layouter = move |ui: &Ui, string: &str, wrap_width: f32| {
                            let job = highlight_http_with_search_active(
                                string,
                                dark,
                                wrap_width,
                                search,
                                active,
                            );
                            ui.fonts(|f| f.layout_job(job))
                        };
                        ui.add(
                            TextEdit::multiline(&mut display)
                                .id(editor_id)
                                .font(egui::TextStyle::Monospace)
                                .frame(false)
                                .desired_width(code_width)
                                .desired_rows(line_count)
                                .interactive(true)
                                .layouter(&mut layouter),
                        )
                    })
                    .inner
            })
            .inner
        })
        .inner
}

fn plain_code_pane(ui: &mut Ui, text: &mut String, min_width: f32, min_height: f32) {
    let slice = if text.len() > 256 * 1024 {
        let mut s = text[..256 * 1024].to_string();
        s.push_str("\n\n... [truncated in viewer for responsiveness] ...");
        *text = s;
        text
    } else {
        text
    };
    let desired_width = code_content_width(ui, slice).max(min_width - 16.0);
    let rows = slice.lines().count().max(1);
    let border = ui.visuals().widgets.noninteractive.bg_stroke.color;
    let code_bg = ui.visuals().extreme_bg_color;
    egui::Frame::none()
        .fill(code_bg)
        .stroke(Stroke::new(1.0_f32, border))
        .rounding(Rounding::same(6.0))
        .inner_margin(egui::Margin::symmetric(8.0, 6.0))
        .show(ui, |ui| {
            ui.set_min_size(egui::vec2(desired_width, min_height.max(80.0)));
            ui.add(
                TextEdit::multiline(slice)
                    .font(egui::TextStyle::Monospace)
                    .code_editor()
                    .desired_width(desired_width)
                    .desired_rows(rows)
                    .interactive(true),
            );
        });
}

pub fn render_request_viewer(
    ui: &mut Ui,
    id_salt: &str,
    req: &HttpRequest,
    view: &mut BodyView,
) -> Option<InspectorAction> {
    let mut act = None;
    let dark = is_dark(ui);
    let sc = SyntaxColors::for_theme(dark);

    ui.horizontal_wrapped(|ui| {
        inline_icon(ui, Icon::ArrowRight, 13.0, method_color_for(&req.method, dark));
        ui.strong("Request");
        mini_badge(ui, &req.method, method_color_for(&req.method, dark));
        ui.label(RichText::new(format!("{} B body", req.body.len())).small().color(text_muted(ui)));
        if let Some(cl) = req.header("content-length") {
            mini_badge(ui, &format!("CL {cl}"), sc.header_name);
        }
        if let Some(te) = req.header("transfer-encoding") {
            mini_badge(ui, &format!("TE {te}"), sc.header_sec);
        }
        ui.separator();
        ui.selectable_value(view, BodyView::Pretty, "Pretty");
        ui.selectable_value(view, BodyView::Raw, "Raw");
        ui.selectable_value(view, BodyView::Headers, "Headers");
        ui.selectable_value(view, BodyView::Params, "Params");
        ui.selectable_value(view, BodyView::Hex, "Hex");
        ui.separator();
        let raw_str = String::from_utf8_lossy(&req.to_raw()).to_string();
        if ui.small_button("Copy").clicked() {
            ui.output_mut(|o| o.copied_text = raw_str.clone());
        }
        ui.menu_button("Send", |ui| {
            if ui.button("Decoder").clicked() {
                act = Some(InspectorAction::SendToDecoder(String::from_utf8_lossy(&req.decoded_body()).to_string()));
                ui.close_menu();
            }
            if ui.button("Comparer (left)").clicked() {
                act = Some(InspectorAction::SendToComparerLeft(raw_str.clone()));
                ui.close_menu();
            }
        });
    });
    ui.separator();

    let req_text_for_view = match *view {
        BodyView::Raw => Some(String::from_utf8_lossy(&req.to_raw()).to_string()),
        BodyView::Pretty => {
            let decoded = req.decoded_body();
            let pretty_body = pretty_json(&decoded).unwrap_or_else(|| String::from_utf8_lossy(&decoded).to_string());
            let mut head = format!("{} {} {}\n", req.method, req.path, req.http_version);
            for (k, v) in &req.headers {
                head.push_str(&format!("{k}: {v}\n"));
            }
            if !pretty_body.is_empty() {
                head.push('\n');
                head.push_str(&pretty_body);
            }
            Some(head)
        }
        _ => None,
    };
    let req_search = req_text_for_view
        .as_deref()
        .and_then(|t| inline_find_bar(ui, &format!("req_{id_salt}"), t));

    let pane_width = finite_available_width(ui);
    let pane_height = finite_available_height(ui);
    ScrollArea::both()
        .id_salt(format!("req_scroll_{id_salt}"))
        .auto_shrink([false, false])
        .show(ui, |ui| {
            ui.set_min_size(egui::vec2((pane_width - 18.0).max(160.0), (pane_height - 18.0).max(80.0)));
            match *view {
            BodyView::Raw | BodyView::Pretty => {
                if let Some(s) = &req_text_for_view {
                    let req_editor_id = ui.make_persistent_id(("req_editor", id_salt));
                    let resp = highlighted_http_pane(
                        ui,
                        s,
                        pane_width,
                        pane_height,
                        req_search.as_ref(),
                        None,
                        false,
                        req_editor_id,
                    );
                    let raw_str = String::from_utf8_lossy(&req.to_raw()).to_string();
                    let body_str = String::from_utf8_lossy(&req.decoded_body()).to_string();
                    resp.context_menu(|ui| {
                        if ui.button("Copy Raw Request").clicked() {
                            ui.ctx().copy_text(raw_str.clone());
                            ui.close_menu();
                        }
                        if ui.button("Copy Body").clicked() {
                            ui.ctx().copy_text(body_str.clone());
                            ui.close_menu();
                        }
                        if ui.button("Copy as cURL").clicked() {
                            ui.ctx().copy_text(vexor_server::to_curl(req));
                            ui.close_menu();
                        }
                        if ui.button("Copy as Python requests").clicked() {
                            ui.ctx().copy_text(crate::request_actions::to_python_requests(req));
                            ui.close_menu();
                        }
                        if ui.button("Copy as JS fetch()").clicked() {
                            ui.ctx().copy_text(crate::request_actions::to_js_fetch(req));
                            ui.close_menu();
                        }
                        ui.separator();
                        if ui.button("Send Body to Decoder").clicked() {
                            act = Some(InspectorAction::SendToDecoder(body_str.clone()));
                            ui.close_menu();
                        }
                        if ui.button("Send to Comparer (Left)").clicked() {
                            act = Some(InspectorAction::SendToComparerLeft(raw_str.clone()));
                            ui.close_menu();
                        }
                        if ui.button("Send to Comparer (Right)").clicked() {
                            act = Some(InspectorAction::SendToComparerRight(raw_str.clone()));
                            ui.close_menu();
                        }
                    });
                }
            }
            BodyView::Headers => {
                egui::Grid::new(format!("req_hdrs_{id_salt}"))
                    .striped(true)
                    .num_columns(2)
                    .spacing([14.0, 5.0])
                    .show(ui, |ui| {
                        for (k, v) in &req.headers {
                            let kl = k.to_ascii_lowercase();
                            let col = if matches!(kl.as_str(), "cookie" | "authorization" | "x-api-key" | "origin") {
                                sc.header_sec
                            } else {
                                sc.header_name
                            };
                            ui.label(RichText::new(k).monospace().strong().color(col));
                            ui.label(RichText::new(v).monospace().color(sc.text));
                            ui.end_row();
                        }
                    });
            }
            BodyView::Params => {
                let qparams = req.query_params();
                let body_str = String::from_utf8_lossy(&req.decoded_body()).to_string();
                let bparams = if req
                    .header("content-type")
                    .map(|c| c.contains("x-www-form-urlencoded"))
                    .unwrap_or(false)
                {
                    parse_query(&body_str)
                } else {
                    vec![]
                };
                if qparams.is_empty() && bparams.is_empty() {
                    ui.label(RichText::new("No query or URL-encoded form parameters.").color(text_muted(ui)));
                } else {
                    egui::Grid::new(format!("req_params_{id_salt}"))
                        .striped(true)
                        .num_columns(3)
                        .spacing([14.0, 5.0])
                        .show(ui, |ui| {
                            for (k, v) in qparams {
                                mini_badge(ui, "query", sc.param_key);
                                ui.label(RichText::new(k).monospace().strong().color(sc.param_key));
                                ui.label(RichText::new(v).monospace().color(sc.param_val));
                                ui.end_row();
                            }
                            for (k, v) in bparams {
                                mini_badge(ui, "body", sc.json_num);
                                ui.label(RichText::new(k).monospace().strong().color(sc.param_key));
                                ui.label(RichText::new(v).monospace().color(sc.param_val));
                                ui.end_row();
                            }
                        });
                }
            }
            BodyView::Hex => {
                let mut h = hexdump(&req.to_raw(), 64 * 1024);
                plain_code_pane(ui, &mut h, pane_width, pane_height);
            }
            }
        });
    act
}

pub fn response_text_for_view(resp: &HttpResponse, view: BodyView) -> Option<String> {
    match view {
        BodyView::Raw => Some(String::from_utf8_lossy(&resp.to_raw_decoded()).to_string()),
        BodyView::Pretty => {
            let decoded = resp.decoded_body();
            let pretty_body =
                pretty_json(&decoded).unwrap_or_else(|| String::from_utf8_lossy(&decoded).to_string());
            let mut text = format!("{} {} {}\n", resp.http_version, resp.status, resp.reason);
            for (k, v) in &resp.headers {
                text.push_str(&format!("{k}: {v}\n"));
            }
            if !pretty_body.is_empty() {
                text.push('\n');
                text.push_str(&pretty_body);
            }
            Some(text)
        }
        BodyView::Headers | BodyView::Params | BodyView::Hex => None,
    }
}

pub fn render_response_viewer(
    ui: &mut Ui,
    id_salt: &str,
    resp: Option<&HttpResponse>,
    view: &mut BodyView,
) -> Option<InspectorAction> {
    render_response_viewer_impl(ui, id_salt, resp, view, None, None, false, true)
}

/// Response viewer driven by the Repeater-wide find bar. The inline find bar is
/// suppressed so request and response share one search query.
pub fn render_response_viewer_searched(
    ui: &mut Ui,
    id_salt: &str,
    resp: Option<&HttpResponse>,
    view: &mut BodyView,
    search: Option<&regex::Regex>,
    active: Option<(usize, usize)>,
    focus_active: bool,
) -> Option<InspectorAction> {
    render_response_viewer_impl(
        ui,
        id_salt,
        resp,
        view,
        search,
        active,
        focus_active,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
fn render_response_viewer_impl(
    ui: &mut Ui,
    id_salt: &str,
    resp: Option<&HttpResponse>,
    view: &mut BodyView,
    external_search: Option<&regex::Regex>,
    active: Option<(usize, usize)>,
    focus_active: bool,
    show_inline_find: bool,
) -> Option<InspectorAction> {
    let mut act = None;
    let dark = is_dark(ui);
    let sc = SyntaxColors::for_theme(dark);

    ui.horizontal_wrapped(|ui| {
        ui.strong("Response");
        if let Some(r) = resp {
            pill(ui, &format!("{} {}", r.status, r.reason), status_color_for(Some(r.status), dark));
            ui.label(RichText::new(format!("{} B body", r.body.len())).color(text_muted(ui)).small());
            if let Some(cl) = r.header("content-length") {
                mini_badge(ui, &format!("CL {cl}"), sc.header_name);
            }
            if let Some(te) = r.header("transfer-encoding") {
                mini_badge(ui, &format!("TE {te}"), sc.header_sec);
            }
            if let Some(ce) = r.header("content-encoding") {
                mini_badge(ui, &format!("CE {ce}"), sc.muted);
            }
        }
        ui.separator();
        ui.selectable_value(view, BodyView::Pretty, "Pretty");
        ui.selectable_value(view, BodyView::Raw, "Raw");
        ui.selectable_value(view, BodyView::Headers, "Headers");
        ui.selectable_value(view, BodyView::Hex, "Hex");
        if let Some(r) = resp {
            ui.separator();
            let raw_str = String::from_utf8_lossy(&r.to_raw_decoded()).to_string();
            if ui.small_button("Copy").clicked() {
                ui.output_mut(|o| o.copied_text = raw_str.clone());
            }
            ui.menu_button("Send", |ui| {
                if ui.button("Decoder").clicked() {
                    act = Some(InspectorAction::SendToDecoder(String::from_utf8_lossy(&r.decoded_body()).to_string()));
                    ui.close_menu();
                }
                if ui.button("Comparer (left)").clicked() {
                    act = Some(InspectorAction::SendToComparerLeft(raw_str.clone()));
                    ui.close_menu();
                }
                if ui.button("Comparer (right)").clicked() {
                    act = Some(InspectorAction::SendToComparerRight(raw_str.clone()));
                    ui.close_menu();
                }
            });
        }
    });
    ui.separator();

    let Some(r) = resp else {
        ui.label(RichText::new("Awaiting response...").color(text_muted(ui)));
        return None;
    };

    let resp_text_for_view = response_text_for_view(r, *view);
    let inline_search = if show_inline_find {
        resp_text_for_view
            .as_deref()
            .and_then(|t| inline_find_bar(ui, &format!("resp_{id_salt}"), t))
    } else {
        None
    };
    let resp_search = if show_inline_find {
        inline_search.as_ref()
    } else {
        external_search
    };
    let active = if show_inline_find { None } else { active };
    let focus_active = !show_inline_find && focus_active;

    let pane_width = finite_available_width(ui);
    let pane_height = finite_available_height(ui);
    ScrollArea::both()
        .id_salt(format!("resp_scroll_{id_salt}"))
        .auto_shrink([false, false])
        .show(ui, |ui| {
            ui.set_min_size(egui::vec2((pane_width - 18.0).max(160.0), (pane_height - 18.0).max(80.0)));
            match *view {
            BodyView::Raw | BodyView::Pretty => {
                if let Some(s) = &resp_text_for_view {
                    let resp_editor_id = ui.make_persistent_id(("resp_editor", id_salt));
                    let resp = highlighted_http_pane(
                        ui,
                        s,
                        pane_width,
                        pane_height,
                        resp_search,
                        active,
                        focus_active,
                        resp_editor_id,
                    );
                    let raw_str = String::from_utf8_lossy(&r.to_raw_decoded()).to_string();
                    let body_str = String::from_utf8_lossy(&r.decoded_body()).to_string();
                    resp.context_menu(|ui| {
                        if ui.button("Copy Raw Response").clicked() {
                            ui.ctx().copy_text(raw_str.clone());
                            ui.close_menu();
                        }
                        if ui.button("Copy Body").clicked() {
                            ui.ctx().copy_text(body_str.clone());
                            ui.close_menu();
                        }
                        ui.separator();
                        if ui.button("Send Body to Decoder").clicked() {
                            act = Some(InspectorAction::SendToDecoder(body_str.clone()));
                            ui.close_menu();
                        }
                        if ui.button("Send to Comparer (Left)").clicked() {
                            act = Some(InspectorAction::SendToComparerLeft(raw_str.clone()));
                            ui.close_menu();
                        }
                        if ui.button("Send to Comparer (Right)").clicked() {
                            act = Some(InspectorAction::SendToComparerRight(raw_str.clone()));
                            ui.close_menu();
                        }
                    });
                }
            }
            BodyView::Headers | BodyView::Params => {
                egui::Grid::new(format!("resp_hdrs_{id_salt}"))
                    .striped(true)
                    .num_columns(2)
                    .spacing([14.0, 5.0])
                    .show(ui, |ui| {
                        for (k, v) in &r.headers {
                            let kl = k.to_ascii_lowercase();
                            let col = if matches!(kl.as_str(), "set-cookie" | "access-control-allow-origin" | "content-security-policy") {
                                sc.header_sec
                            } else {
                                sc.header_name
                            };
                            ui.label(RichText::new(k).monospace().strong().color(col));
                            ui.label(RichText::new(v).monospace().color(sc.text));
                            ui.end_row();
                        }
                    });
            }
            BodyView::Hex => {
                let mut h = hexdump(&r.to_raw(), 64 * 1024);
                plain_code_pane(ui, &mut h, pane_width, pane_height);
            }
            }
        });
    act
}
