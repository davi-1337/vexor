use std::{borrow::Cow, fmt::Write as _, sync::Arc};

use egui::{Context, Id, Ui};
use vexor_core::{codec::{hexdump, pretty_json}, model::{HttpRequest, HttpResponse}};

use super::{pretty, viewport::{self, Search}, BodyView, InspectorAction};

#[derive(Clone, Copy)]
pub(super) enum Capture<'a> { Request(&'a HttpRequest), Response(&'a HttpResponse) }

fn into_text(bytes: Vec<u8>) -> String {
    String::from_utf8(bytes).unwrap_or_else(|err| String::from_utf8_lossy(err.as_bytes()).into_owned())
}

impl<'a> Capture<'a> {
    fn slot(self) -> Id {
        Id::new(match self { Self::Request(_) => "inspector_request", Self::Response(_) => "inspector_response" })
    }

    fn header(self, name: &str) -> Option<&'a str> {
        match self { Self::Request(r) => r.header(name), Self::Response(r) => r.header(name) }
    }

    pub(super) fn html(self) -> bool {
        self.header("content-type").and_then(|s| s.split(';').next()).is_some_and(|s| {
            let s = s.trim(); s.eq_ignore_ascii_case("text/html") || s.eq_ignore_ascii_case("application/xhtml+xml")
        })
    }

    fn wire(self) -> Vec<u8> {
        match self { Self::Request(r) => r.to_raw(), Self::Response(r) => r.to_raw() }
    }

    fn decoded(self) -> Cow<'a, [u8]> {
        match (self, self.header("content-encoding")) {
            (Self::Request(r), None) => Cow::Borrowed(&r.body),
            (Self::Response(r), None) => Cow::Borrowed(&r.body),
            (Self::Request(r), _) => Cow::Owned(r.decoded_body()),
            (Self::Response(r), _) => Cow::Owned(r.decoded_body()),
        }
    }

    fn raw(self) -> String {
        match self {
            Self::Response(r) if self.header("content-encoding").is_some() => into_text(r.to_raw_decoded()),
            _ => into_text(self.wire()),
        }
    }

    fn body_text(self) -> String { String::from_utf8_lossy(&self.decoded()).into_owned() }

    pub(super) fn text(self, view: BodyView) -> Option<String> {
        match view {
            BodyView::Raw => Some(self.raw()),
            BodyView::Pretty => {
                let (mut out, headers) = match self {
                    Self::Request(r) => (format!("{} {} {}\n", r.method, r.path, r.http_version), &r.headers),
                    Self::Response(r) => (format!("{} {} {}\n", r.http_version, r.status, r.reason), &r.headers),
                };
                for (k, v) in headers { writeln!(out, "{k}: {v}").unwrap(); }
                let body = self.decoded();
                if !body.is_empty() {
                    out.push('\n');
                    out.reserve(body.len());
                    if self.html() {
                        pretty::append_html(&mut out, &String::from_utf8_lossy(&body));
                    } else if let Some(json) = pretty_json(&body) {
                        out.push_str(&json);
                    } else {
                        out.push_str(&String::from_utf8_lossy(&body));
                    }
                }
                Some(out)
            }
            _ => None,
        }
    }

    pub(super) fn cached_text(self, ctx: &Context, salt: &str, view: BodyView) -> Option<Arc<String>> {
        if !matches!(view, BodyView::Raw | BodyView::Pretty) { return None; }
        Some(viewport::cached(ctx, self.slot().with("text"), Id::new((salt, view)), || {
            let text = match self {
                Self::Response(r) => super::response_text_for_view(r, view),
                Self::Request(_) => self.text(view),
            };
            Arc::new(text.expect("text view"))
        }))
    }

    fn copy(self, ui: &Ui, salt: &str, view: BodyView) {
        let text = if view == BodyView::Hex { hexdump(&self.wire(), usize::MAX) }
            else if let Some(text) = self.cached_text(ui.ctx(), salt, view) { (*text).clone() }
            else { self.raw() };
        ui.ctx().copy_text(text);
    }

    pub(super) fn toolbar(self, ui: &mut Ui, salt: &str, view: BodyView, action: &mut Option<InspectorAction>) {
        if ui.small_button("Copy").clicked() { self.copy(ui, salt, view); }
        ui.menu_button("Send", |ui| {
            if ui.button("Decoder").clicked() { *action = Some(InspectorAction::SendToDecoder(self.body_text())); ui.close_menu(); }
            if ui.button("Comparer (left)").clicked() { *action = Some(InspectorAction::SendToComparerLeft(self.raw())); ui.close_menu(); }
            if matches!(self, Self::Response(_)) && ui.button("Comparer (right)").clicked() { *action = Some(InspectorAction::SendToComparerRight(self.raw())); ui.close_menu(); }
        });
    }

    pub(super) fn pane(self, ui: &mut Ui, salt: &str, view: BodyView, search: Search<'_>, action: &mut Option<InspectorAction>) {
        let slot = self.slot();
        let key = slot.with((salt, view));
        if view == BodyView::Hex {
            let wire = viewport::cached(ui.ctx(), slot.with("wire"), key, || Arc::new(self.wire()));
            viewport::hex_pane(ui, key, &wire);
        } else if let Some(text) = self.cached_text(ui.ctx(), salt, view) {
            viewport::text_pane(ui, slot, (slot.with(salt), view), &text, search, |ui| {
                let label = match self { Self::Request(_) => "Copy Raw Request", Self::Response(_) => "Copy Raw Response" };
                if ui.button(label).clicked() { ui.ctx().copy_text(self.raw()); ui.close_menu(); }
                if ui.button("Copy Body").clicked() { ui.ctx().copy_text(self.body_text()); ui.close_menu(); }
                if let Self::Request(req) = self {
                    if ui.button("Copy as cURL").clicked() { ui.ctx().copy_text(vexor_server::to_curl(req)); ui.close_menu(); }
                    if ui.button("Copy as Python requests").clicked() { ui.ctx().copy_text(crate::request_actions::to_python_requests(req)); ui.close_menu(); }
                    if ui.button("Copy as JS fetch()").clicked() { ui.ctx().copy_text(crate::request_actions::to_js_fetch(req)); ui.close_menu(); }
                }
                ui.separator();
                if ui.button("Send Body to Decoder").clicked() { *action = Some(InspectorAction::SendToDecoder(self.body_text())); ui.close_menu(); }
                if ui.button("Send to Comparer (Left)").clicked() { *action = Some(InspectorAction::SendToComparerLeft(self.raw())); ui.close_menu(); }
                if ui.button("Send to Comparer (Right)").clicked() { *action = Some(InspectorAction::SendToComparerRight(self.raw())); ui.close_menu(); }
            });
        }
    }
}
