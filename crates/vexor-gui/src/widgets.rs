//! Reusable syntax-highlighted, line-numbered Request & Response inspector widgets
//! and live syntax-highlighted HTTP editor for Repeater / Intercept.

mod capture;
mod pretty;
mod viewport;
#[cfg(test)]
mod tests;

use std::sync::Arc;

use capture::Capture;
use viewport::Search;
use egui::text::{CCursor, CCursorRange};
use egui::{Id, RichText, Rounding, ScrollArea, Stroke, TextEdit, Ui};
use vexor_core::codec::parse_query;
use vexor_core::model::{HttpRequest, HttpResponse};

use crate::icons::{inline_icon, Icon};
use crate::syntax::{highlight_http, highlight_http_with_search_active, SyntaxColors};
use crate::theme::{is_dark, method_color_for, mini_badge, pill, status_color_for, text_muted};

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, Default)]
pub enum BodyView {
    #[default]
    Pretty,
    Raw,
    Headers,
    Params,
    Hex,
    Render,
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
    text: &mut dyn egui::TextBuffer,
    rows: usize,
    editor_id: Option<Id>,
    search: Option<&regex::Regex>,
    active: Option<(usize, usize)>,
    focus_active: bool,
) -> egui::Response {
    let dark = is_dark(ui);
    let desired_width = code_content_width(ui, text.as_str()).max(finite_available_width(ui));
    if focus_active {
        if let Some(id) = editor_id {
            apply_search_selection(ui, id, text.as_str(), active);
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
    text: &mut dyn egui::TextBuffer,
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

pub fn render_request_viewer(
    ui: &mut Ui,
    id_salt: &str,
    req: &HttpRequest,
    view: &mut BodyView,
) -> Option<InspectorAction> {
    let mut act = None;
    let dark = is_dark(ui);
    let sc = SyntaxColors::for_theme(dark);
    let capture = Capture::Request(req);
    if *view == BodyView::Render {
        *view = BodyView::Pretty;
    }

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
        capture.toolbar(ui, id_salt, *view, &mut act);
    });
    ui.separator();

    if matches!(view, BodyView::Raw | BodyView::Pretty | BodyView::Hex) {
        capture.pane(ui, id_salt, *view, Search::Inline, &mut act);
        return act;
    }
    ScrollArea::both()
        .id_salt(format!("req_scroll_{id_salt}"))
        .auto_shrink([false, false])
        .show(ui, |ui| {
            match *view {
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
                let bparams = if req
                    .header("content-type")
                    .map(|c| c.contains("x-www-form-urlencoded"))
                    .unwrap_or(false)
                {
                    parse_query(&String::from_utf8_lossy(&req.decoded_body()))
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
            BodyView::Raw | BodyView::Pretty | BodyView::Hex | BodyView::Render => unreachable!(),
            }
        });
    act
}

pub fn response_text_for_view(resp: &HttpResponse, view: BodyView) -> Option<String> {
    Capture::Response(resp).text(view)
}

/// Shared with Repeater find. The caller supplies the same project/exchange
/// identity as the viewer; switching responses evicts the previous document.
pub fn cached_response_text(ctx: &egui::Context, id_salt: &str, resp: &HttpResponse, view: BodyView) -> Option<Arc<String>> {
    Capture::Response(resp).cached_text(ctx, id_salt, view)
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
    let html = resp.is_some_and(|r| Capture::Response(r).html());
    if *view == BodyView::Render && !html {
        *view = BodyView::Pretty;
    }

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
        if html {
            ui.selectable_value(view, BodyView::Render, "Render");
        }
        ui.selectable_value(view, BodyView::Headers, "Headers");
        ui.selectable_value(view, BodyView::Hex, "Hex");
        if let Some(r) = resp {
            ui.separator();
            Capture::Response(r).toolbar(ui, id_salt, *view, &mut act);
        }
    });
    ui.separator();

    let Some(r) = resp else {
        ui.label(RichText::new("Awaiting response...").color(text_muted(ui)));
        return None;
    };

    if *view == BodyView::Render {
        crate::html_preview::show(ui, ui.make_persistent_id(("render", id_salt)), r);
        return act;
    }
    if matches!(view, BodyView::Raw | BodyView::Pretty | BodyView::Hex) {
        let search = if show_inline_find { Search::Inline } else {
            Search::External { regex: external_search, active, navigate: focus_active }
        };
        Capture::Response(r).pane(ui, id_salt, *view, search, &mut act);
        return act;
    }
    ScrollArea::both()
        .id_salt(format!("resp_scroll_{id_salt}"))
        .auto_shrink([false, false])
        .show(ui, |ui| {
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
        });
    act
}
