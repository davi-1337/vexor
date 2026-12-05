use std::sync::Arc;
use std::time::{Duration, Instant};

use egui::{Event, FullOutput, Key, Modifiers, Pos2, RawInput, Rect};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use vexor_core::config::Paths;
use vexor_core::http_raw::{Target, WireProtocol};
use vexor_core::model::HttpResponse;

use super::*;

fn workspace() -> (tempfile::TempDir, Context, VexorApp) {
    let temp = tempfile::tempdir().unwrap();
    let engine = VexorEngine::open(Paths::new(Some(temp.path().into()), "inspector")).unwrap();
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
    let ctx = Context::default();
    let app = VexorApp::new(engine, Arc::new(rt), None, ctx.clone());
    (temp, ctx, app)
}

fn frame(app: &mut VexorApp, ctx: &Context, events: Vec<Event>) -> FullOutput {
    let input = RawInput {
        screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(1440.0, 900.0))),
        events,
        ..Default::default()
    };
    ctx.run(input, |ctx| show(app, ctx))
}

fn text_rect(output: &FullOutput, needle: &str, sidebar_only: bool) -> Option<Rect> {
    fn locate(shape: &egui::Shape, needle: &str, sidebar_only: bool) -> Option<Rect> {
        match shape {
            egui::Shape::Text(s) if s.galley.text().contains(needle) && (!sidebar_only || s.pos.x < 240.0) => {
                Some(Rect::from_min_size(s.pos, s.galley.size()))
            }
            egui::Shape::Vec(children) => children.iter().find_map(|s| locate(s, needle, sidebar_only)),
            _ => None,
        }
    }
    output.shapes.iter().find_map(|s| locate(&s.shape, needle, sidebar_only))
}

#[test]
fn collapsed_collection_reveals_filtered_tab_without_reopening_the_group() {
    let (_tmp, ctx, mut app) = workspace();
    app.engine.repeater_new_tab_in_collection(Some("Invoices".into()), "Billing".into());
    app.repeater_state.sync_from_engine(&app.engine);
    frame(&mut app, &ctx, vec![]);
    let output = frame(&mut app, &ctx, vec![]);
    assert!(text_rect(&output, "Invoices", true).is_some());
    let pos = text_rect(&output, "Billing", true).unwrap().center();
    for pressed in [true, false] {
        frame(&mut app, &ctx, vec![Event::PointerMoved(pos), Event::PointerButton {
            pos, button: egui::PointerButton::Primary, pressed, modifiers: Modifiers::NONE,
        }]);
    }
    let closed = frame(&mut app, &ctx, vec![]);
    assert!(text_rect(&closed, "Invoices", true).is_none());
    app.repeater_state.tab_filter = "invoice".into();
    let filtered = frame(&mut app, &ctx, vec![]);
    assert!(text_rect(&filtered, "Invoices", true).is_some());
    assert!(app.engine.repeater_collections().iter().any(|g| g.name == "Billing" && g.collapsed));
    app.repeater_state.tab_filter.clear();
    assert!(text_rect(&frame(&mut app, &ctx, vec![]), "Invoices", true).is_none());
}

fn entry(id: &str, body: &str, total: f64, ttfb: Option<f64>) -> RepeaterEntry {
    RepeaterEntry {
        id: id.into(), ts: 0.0, flow_id: None, protocol: WireProtocol::Http1,
        options: None,
        target: Target::new("127.0.0.1", 80, false), request_raw: String::new(), error: None,
        response: Some(HttpResponse {
            status: 200, reason: "OK".into(), http_version: "HTTP/1.1".into(),
            headers: vec![("Content-Type".into(), "text/plain".into())], body: body.as_bytes().to_vec(),
        }),
        elapsed_ms: Some(total), ttfb_ms: ttfb,
    }
}

fn click(app: &mut VexorApp, ctx: &Context, label: &str) {
    let output = frame(app, ctx, vec![]);
    let pos = text_rect(&output, label, false).unwrap_or_else(|| panic!("missing {label}")).center();
    for pressed in [true, false] {
        frame(app, ctx, vec![Event::PointerMoved(pos), Event::PointerButton {
            pos, button: egui::PointerButton::Primary, pressed, modifiers: Modifiers::NONE,
        }]);
    }
}

#[test]
fn shortcut_and_history_keep_drafts_and_sent_versions_independent() {
    let (_tmp, ctx, mut app) = workspace();
    let mut tab = app.engine.repeater_tabs().remove(0);
    let source = tab.id.clone();
    tab.collection = "Examples".into();
    let mut sent = entry("record", "saved response", 12.0, None);
    sent.request_raw = "GET /old HTTP/1.1\r\nHost: localhost\r\n\r\n".into();
    sent.options = Some(vexor_core::http_raw::SendOptions { timeout_ms: 1234, ..Default::default() });
    tab.history.push(sent);
    app.engine.repeater_update_tab(tab).unwrap();
    app.repeater_state.sync_from_engine(&app.engine);
    frame(&mut app, &ctx, vec![]);
    app.repeater_state.tabs[0].request_raw = "unsent edit".into();
    let shortcut = Event::Key { key: Key::R, physical_key: None, pressed: true, repeat: false, modifiers: Modifiers::CTRL };
    frame(&mut app, &ctx, vec![shortcut]);
    let tabs = app.engine.repeater_tabs();
    assert_eq!(tabs.len(), 2);
    assert_eq!(tabs[0].request_raw, "unsent edit");
    assert_eq!(tabs[1].request_raw, "unsent edit");
    assert_eq!(tabs[1].collection, "Examples");
    assert_eq!(app.repeater_state.selected_tab.as_ref(), Some(&tabs[1].id));
    assert!(tabs[1].history.is_empty());
    app.repeater_state.select(&source);
    click(&mut app, &ctx, "Previous");
    let view = frame(&mut app, &ctx, vec![]);
    for text in ["/old", "saved response", "Send 1 of 1"] {
        assert!(text_rect(&view, text, false).is_some(), "{text}");
    }
    click(&mut app, &ctx, "Next");
    assert!(app.repeater_state.history_cursor.is_none());
    assert_eq!(app.repeater_state.tabs[0].request_raw, "unsent edit");
    click(&mut app, &ctx, "Previous");
    click(&mut app, &ctx, "Edit as new tab");
    let tabs = app.engine.repeater_tabs();
    assert_eq!(tabs.len(), 3);
    assert_eq!(tabs[0].request_raw, "unsent edit");
    assert_eq!(tabs[2].request_raw, tabs[0].history[0].request_raw);
    assert_eq!(tabs[2].target.port, 80);
    assert_eq!(tabs[2].options.timeout_ms, 1234);
    assert!(tabs[2].history.is_empty());
    app.repeater_state.select(&source);
    click(&mut app, &ctx, "Previous");
    click(&mut app, &ctx, "Restore in this tab");
    click(&mut app, &ctx, "Replace draft");
    let restored = &app.engine.repeater_tabs()[0];
    assert_eq!(restored.request_raw, tabs[2].request_raw);
    assert_eq!(restored.options.timeout_ms, 1234);
    assert_eq!(restored.history.len(), 1);
    assert!(app.repeater_state.history_cursor.is_none());
}

#[test]
fn history_navigation_changes_both_response_and_measurements() {
    let (_tmp, ctx, mut app) = workspace();
    app.repeater_state.tabs[0].history = vec![entry("first", "first body", 21.5, None), entry("second", "other body", 31.5, Some(12.5))];
    frame(&mut app, &ctx, vec![]);
    let latest = frame(&mut app, &ctx, vec![]);
    for text in ["other body", "Total 31.5 ms", "TTFB 12.5 ms"] { assert!(text_rect(&latest, text, false).is_some(), "{text}"); }
    app.repeater_state.history_cursor = Some(0);
    let previous = frame(&mut app, &ctx, vec![]);
    for text in ["first body", "Total 21.5 ms"] { assert!(text_rect(&previous, text, false).is_some(), "{text}"); }
    for text in ["other body", "Total 31.5 ms", "TTFB"] { assert!(text_rect(&previous, text, false).is_none(), "{text}"); }
}

#[test]
fn manual_send_advances_selection_but_does_not_send_the_next_request() {
    let (_tmp, ctx, mut app) = workspace();
    let listener = app.rt.block_on(tokio::net::TcpListener::bind(("127.0.0.1", 0))).unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut first = app.engine.repeater_tabs().remove(0);
    let id = first.id.clone();
    first.target = Target::new("127.0.0.1", port, false);
    first.request_raw = format!("GET /first HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
    app.engine.repeater_update_tab(first).unwrap();
    let closed = app.engine.repeater_new_tab(None);
    app.engine.repeater_set_tab_open(&closed.id, false).unwrap();
    app.engine.repeater_new_tab_in_collection(None, "Other".into());
    let mut next = app.engine.repeater_new_tab(Some("Next".into()));
    next.target = Target::new("127.0.0.1", port, false);
    next.request_raw = format!("GET /next HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
    let next_id = next.id.clone();
    app.engine.repeater_update_tab(next).unwrap();
    app.repeater_state.sync_from_engine(&app.engine);
    app.repeater_state.select(&id);
    app.repeater_state.advance_after_send = true;
    frame(&mut app, &ctx, vec![]);
    let send = |repeat| Event::Key { key: Key::Enter, physical_key: None, pressed: true, repeat,
        modifiers: Modifiers { command: true, ctrl: true, ..Modifiers::NONE } };
    frame(&mut app, &ctx, vec![send(false)]);
    assert!(app.repeater_state.pending_send.is_some());
    app.rt.block_on(async {
        tokio::time::timeout(Duration::from_secs(3), async {
            let (mut conn, _) = listener.accept().await.unwrap();
            let mut received = Vec::new();
            while !received.windows(4).any(|end| end == b"\r\n\r\n") { assert_ne!(conn.read_buf(&mut received).await.unwrap(), 0); }
            assert!(received.starts_with(b"GET /first HTTP/1.1\r\n"));
            conn.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndone").await.unwrap();
        }).await.unwrap();
    });
    let deadline = Instant::now() + Duration::from_secs(3);
    while app.repeater_state.pending_send.is_some() && Instant::now() < deadline { frame(&mut app, &ctx, vec![]); }
    assert_eq!(app.repeater_state.selected_tab.as_deref(), Some(next_id.as_str()));
    frame(&mut app, &ctx, vec![send(true)]);
    assert!(app.repeater_state.pending_send.is_none());
    let entries = app.engine.repeater_tabs();
    let history = &entries.iter().find(|t| t.id == id).unwrap().history;
    assert_eq!(history[0].response.as_ref().unwrap().body, b"done");
    assert!(history[0].ttfb_ms.unwrap() <= history[0].elapsed_ms.unwrap());
    assert!(entries.iter().filter(|t| t.id != id).all(|t| t.history.is_empty()));
}

#[test]
fn wire_views_include_the_tail_after_the_old_display_limit() {
    let mut tab = RepeaterTab::blank(1);
    let mut raw = "GET /doc HTTP/1.1\r\nHost: localhost\r\nX-Document: ".to_owned();
    raw.extend(std::iter::repeat('x').take(256 * 1024 - raw.len()));
    raw.push_str("TAIL界\r\n\r\n");
    tab.request_raw = raw;
    let mut slot = None;
    let escaped = WireView::get(&mut slot, &tab, RequestByteView::Escaped);
    assert!(escaped.text.ends_with("TAIL\\xe7\\x95\\x8c\\r\\n\n\\r\\n\n"));
    let hex = WireView::get(&mut slot, &tab, RequestByteView::Hex);
    assert!(hex.text.lines().last().unwrap().contains("54 41 49 4c e7 95 8c"));
}
