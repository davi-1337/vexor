//! Reusable Request & Response inspector widgets (Raw, Pretty, Headers, Params, Hex).

use egui::{RichText, ScrollArea, TextEdit, Ui};
use vexor_core::codec::{hexdump, parse_query, pretty_json};
use vexor_core::model::{HttpRequest, HttpResponse};

use crate::theme::{status_color, TEXT_MUTED};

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

pub fn render_request_viewer(
    ui: &mut Ui,
    id_salt: &str,
    req: &HttpRequest,
    view: &mut BodyView,
) -> Option<InspectorAction> {
    let mut act = None;
    ui.horizontal(|ui| {
        ui.strong("Request");
        ui.separator();
        ui.selectable_value(view, BodyView::Pretty, "Pretty");
        ui.selectable_value(view, BodyView::Raw, "Raw");
        ui.selectable_value(view, BodyView::Headers, "Headers");
        ui.selectable_value(view, BodyView::Params, "Params");
        ui.selectable_value(view, BodyView::Hex, "Hex");
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let raw_str = String::from_utf8_lossy(&req.to_raw()).to_string();
            if ui.small_button("Copy").clicked() {
                ui.output_mut(|o| o.copied_text = raw_str.clone());
            }
            if ui.small_button("-> Decoder").clicked() {
                act = Some(InspectorAction::SendToDecoder(String::from_utf8_lossy(&req.decoded_body()).to_string()));
            }
            if ui.small_button("-> Comp L").clicked() {
                act = Some(InspectorAction::SendToComparerLeft(raw_str));
            }
        });
    });
    ui.separator();

    ScrollArea::vertical()
        .id_salt(format!("req_scroll_{id_salt}"))
        .auto_shrink([false, false])
        .show(ui, |ui| match *view {
            BodyView::Raw => {
                let mut s = String::from_utf8_lossy(&req.to_raw()).to_string();
                code_box(ui, &mut s);
            }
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
                code_box(ui, &mut head);
            }
            BodyView::Headers => {
                egui::Grid::new(format!("req_hdrs_{id_salt}"))
                    .striped(true)
                    .num_columns(2)
                    .spacing([12.0, 4.0])
                    .show(ui, |ui| {
                        for (k, v) in &req.headers {
                            ui.label(RichText::new(k).monospace().strong());
                            ui.label(RichText::new(v).monospace());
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
                    ui.label(RichText::new("No query or URL-encoded form parameters.").color(TEXT_MUTED));
                } else {
                    egui::Grid::new(format!("req_params_{id_salt}"))
                        .striped(true)
                        .num_columns(3)
                        .spacing([12.0, 4.0])
                        .show(ui, |ui| {
                            for (k, v) in qparams {
                                ui.label(RichText::new("query").color(TEXT_MUTED).small());
                                ui.label(RichText::new(k).monospace().strong());
                                ui.label(RichText::new(v).monospace());
                                ui.end_row();
                            }
                            for (k, v) in bparams {
                                ui.label(RichText::new("body").color(TEXT_MUTED).small());
                                ui.label(RichText::new(k).monospace().strong());
                                ui.label(RichText::new(v).monospace());
                                ui.end_row();
                            }
                        });
                }
            }
            BodyView::Hex => {
                let mut h = hexdump(&req.to_raw(), 32 * 1024);
                code_box(ui, &mut h);
            }
        });
    act
}

pub fn render_response_viewer(
    ui: &mut Ui,
    id_salt: &str,
    resp: Option<&HttpResponse>,
    view: &mut BodyView,
) -> Option<InspectorAction> {
    let mut act = None;
    ui.horizontal(|ui| {
        ui.strong("Response");
        if let Some(r) = resp {
            crate::theme::pill(ui, &format!("{} {}", r.status, r.reason), status_color(Some(r.status)));
            ui.label(RichText::new(format!("{} B", r.body.len())).color(TEXT_MUTED).small());
        }
        ui.separator();
        ui.selectable_value(view, BodyView::Pretty, "Pretty");
        ui.selectable_value(view, BodyView::Raw, "Raw");
        ui.selectable_value(view, BodyView::Headers, "Headers");
        ui.selectable_value(view, BodyView::Hex, "Hex");
        if let Some(r) = resp {
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let raw_str = String::from_utf8_lossy(&r.to_raw_decoded()).to_string();
                if ui.small_button("Copy").clicked() {
                    ui.output_mut(|o| o.copied_text = raw_str.clone());
                }
                if ui.small_button("-> Decoder").clicked() {
                    act = Some(InspectorAction::SendToDecoder(String::from_utf8_lossy(&r.decoded_body()).to_string()));
                }
                if ui.small_button("-> Comp R").clicked() {
                    act = Some(InspectorAction::SendToComparerRight(raw_str.clone()));
                }
                if ui.small_button("-> Comp L").clicked() {
                    act = Some(InspectorAction::SendToComparerLeft(raw_str));
                }
            });
        }
    });
    ui.separator();

    let Some(r) = resp else {
        ui.label(RichText::new("Awaiting response...").color(TEXT_MUTED));
        return None;
    };

    ScrollArea::vertical()
        .id_salt(format!("resp_scroll_{id_salt}"))
        .auto_shrink([false, false])
        .show(ui, |ui| match *view {
            BodyView::Raw => {
                let mut s = String::from_utf8_lossy(&r.to_raw_decoded()).to_string();
                code_box(ui, &mut s);
            }
            BodyView::Pretty => {
                let decoded = r.decoded_body();
                let pretty_body = pretty_json(&decoded).unwrap_or_else(|| String::from_utf8_lossy(&decoded).to_string());
                let mut text = format!("{} {} {}\n", r.http_version, r.status, r.reason);
                for (k, v) in &r.headers {
                    text.push_str(&format!("{k}: {v}\n"));
                }
                if !pretty_body.is_empty() {
                    text.push('\n');
                    text.push_str(&pretty_body);
                }
                code_box(ui, &mut text);
            }
            BodyView::Headers | BodyView::Params => {
                egui::Grid::new(format!("resp_hdrs_{id_salt}"))
                    .striped(true)
                    .num_columns(2)
                    .spacing([12.0, 4.0])
                    .show(ui, |ui| {
                        for (k, v) in &r.headers {
                            ui.label(RichText::new(k).monospace().strong());
                            ui.label(RichText::new(v).monospace());
                            ui.end_row();
                        }
                    });
            }
            BodyView::Hex => {
                let mut h = hexdump(&r.decoded_body(), 32 * 1024);
                code_box(ui, &mut h);
            }
        });
    act
}

fn code_box(ui: &mut Ui, text: &mut String) {
    let slice = if text.len() > 256 * 1024 {
        let mut s = text[..256 * 1024].to_string();
        s.push_str("\n\n... [truncated in viewer for responsiveness] ...");
        *text = s;
        text
    } else {
        text
    };
    ui.add(
        TextEdit::multiline(slice)
            .font(egui::TextStyle::Monospace)
            .code_editor()
            .desired_width(f32::INFINITY)
            .interactive(true),
    );
}
