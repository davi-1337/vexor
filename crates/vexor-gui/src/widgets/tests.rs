use super::*;
use egui::{pos2, vec2, Context, Event, FullOutput, MouseWheelUnit, RawInput, Rect, Shape};

fn frame(ctx: &Context, events: Vec<Event>, mut show: impl FnMut(&mut Ui)) -> FullOutput {
    let input = RawInput {
        screen_rect: Some(Rect::from_min_size(pos2(0.0, 0.0), vec2(840.0, 320.0))),
        events,
        ..Default::default()
    };
    ctx.run(input, |ctx| { egui::CentralPanel::default().show(ctx, &mut show); })
}

fn rendered(output: &FullOutput, mut inspect: impl FnMut(&egui::epaint::TextShape)) {
    fn visit(shape: &Shape, clip: Rect, inspect: &mut impl FnMut(&egui::epaint::TextShape)) {
        match shape {
            Shape::Text(t) if t.visual_bounding_rect().intersects(clip) => inspect(t),
            Shape::Vec(v) => v.iter().for_each(|s| visit(s, clip, inspect)),
            _ => {},
        }
    }
    for s in &output.shapes { visit(&s.shape, s.clip_rect, &mut inspect); }
}

fn contains(output: &FullOutput, needle: &str) -> bool {
    let mut found = false;
    rendered(output, |t| found |= t.galley.text().contains(needle));
    found
}

fn click(output: &FullOutput, label: &str, draw: &mut impl FnMut(Vec<Event>) -> FullOutput) -> FullOutput {
    let mut pos = None;
    rendered(output, |t| {
        if t.galley.text() == label { pos = Some(t.visual_bounding_rect().center()); }
    });
    let pos = pos.unwrap_or_else(|| panic!("missing visible control: {label}"));
    let pointer = |pressed| Event::PointerButton { pos, button: egui::PointerButton::Primary, pressed, modifiers: Default::default() };
    draw(vec![Event::PointerMoved(pos), pointer(true)]);
    draw(vec![pointer(false)])
}

#[test]
fn pretty_html_preserves_quoted_attributes_and_verbatim_blocks() {
    let script = r#"<SCRIPT nonce='>'>self.__next_f.push([1,"<b>x</b>"]); if (a < b && s === '</scripted>') {} </ScRiPt>"#;
    let style = "<style>x::after { content: '<p></p>' }</style>";
    let literal = "<pre>  α\n  <q></q>  </pre><textarea>\n  <p>x</p>  </textarea>";
    let comment = "<!-- ><broken tag> -->";
    let body = format!(r#"<html><body title="a > b"><div>  text &amp; 字 </div>{comment}{script}{style}{literal}</body></html>"#);
    let r = HttpResponse { headers: vec![("Content-Type".into(), "Text/HTML; charset=utf-8".into())], body: body.as_bytes().to_vec(), ..Default::default() };
    let raw = response_text_for_view(&r, BodyView::Raw).unwrap();
    assert!(raw.ends_with(&body));
    let pretty = response_text_for_view(&r, BodyView::Pretty).unwrap();
    assert!(pretty.contains("<html>\n  <body title=\"a > b\">\n    <div>  text &amp; 字 </div>"));
    for intact in [comment, script, style, "<pre>  α\n  <q></q>  </pre>", "<textarea>\n  <p>x</p>  </textarea>"] {
        assert!(pretty.contains(intact));
    }
    assert!(pretty.ends_with("</body>\n</html>"));
}

#[test]
fn full_response_find_scrolls_and_paints_cross_row_utf8_match() {
    // Put the old 256 KiB display boundary inside a four-byte character, then
    // search well past it, across several soft rows of a single minified line.
    let rx = regex::Regex::new("Ω+TAIL").unwrap();
    for view in [BodyView::Raw, BodyView::Pretty] {
        let mut r = HttpResponse { http_version: "HTTP/1.1".into(), status: 200, reason: "OK".into(), headers: vec![("Content-Type".into(), "text/html".into())], body: b"<script>".to_vec() };
        let prefix = response_text_for_view(&r, view).unwrap().len();
        r.body.extend(std::iter::repeat(b'x').take(256 * 1024 - prefix - 1));
        r.body.extend_from_slice("🦀".as_bytes());
        r.body.extend(std::iter::repeat(b'y').take(8192));
        r.body.extend_from_slice("Ω".repeat(180).as_bytes());
        r.body.extend_from_slice(b"TAIL</script>");
        let text = response_text_for_view(&r, view).unwrap();
        let m = rx.find(&text).unwrap();
        let ctx = Context::default();
        let run = |navigate, active| frame(&ctx, vec![], |ui| {
            let mut selected = view;
            render_response_viewer_searched(ui, "response-42", Some(&r), &mut selected, Some(&rx), active, navigate);
        });
        let top = run(false, None);
        assert!(contains(&top, "HTTP/1.1"));
        assert!(!contains(&top, "Ω"));
        let next = run(true, Some((m.start(), m.end())));
        let mut highlight = String::new();
        rendered(&next, |t| {
            for section in &t.galley.job.sections {
                if [egui::Color32::from_rgb(234, 88, 12), egui::Color32::from_rgb(251, 146, 60)].contains(&section.format.background) {
                    highlight.push_str(&t.galley.job.text[section.byte_range.clone()]);
                }
            }
        });
        assert_eq!(highlight, m.as_str());
    }
}

#[test]
fn wheel_reaches_last_captured_request_and_hex_bytes() {
    let mut req = HttpRequest { method: "POST".into(), http_version: "HTTP/1.1".into(), path: "/".into(), host: "offline.test".into(), body: vec![b'x'; 270 * 1024], ..Default::default() };
    // Align the last four ASCII bytes within one hex row; in text views use
    // a real newline so the terminal marker is a single selectable label.
    let pad = (16 - req.to_raw().len() % 16) % 16;
    req.body.extend(std::iter::repeat(b' ').take(pad));
    req.body.extend_from_slice(b"\nTAIL");
    let resp = HttpResponse { http_version: "HTTP/1.1".into(), status: 200, reason: "OK".into(), body: req.body.clone(), ..Default::default() };
    for (is_req, view) in [(true, BodyView::Raw), (true, BodyView::Pretty), (true, BodyView::Hex), (false, BodyView::Hex)] {
        let ctx = Context::default();
        let draw = |events| frame(&ctx, events, |ui| {
            let mut view = view;
            if is_req { render_request_viewer(ui, "wheel-req", &req, &mut view); }
            else { render_response_viewer(ui, "wheel-resp", Some(&resp), &mut view); }
        });
        let top = draw(vec![]);
        assert!(!contains(&top, "TAIL"));
        draw(vec![Event::PointerMoved(pos2(200.0, 210.0)), Event::MouseWheel { unit: MouseWheelUnit::Point, delta: vec2(0.0, -20_000_000.0), modifiers: Default::default() }]);
        let bottom = draw(vec![]);
        // The byte offsets in request/response heads can differ, so verify the
        // terminal row by its actual hexdump text rather than a wrapping guess.
        let last = if view == BodyView::Hex {
            let wire = if is_req { req.to_raw() } else { resp.to_raw() };
            let offset = (wire.len() - 1) / 16 * 16;
            let row = vexor_core::codec::hexdump(&wire[offset..], usize::MAX);
            format!("{offset:08x}{}", row[8..].trim_end_matches('\n'))
        } else { "TAIL".to_string() };
        assert!(!last.is_empty() && contains(&bottom, &last), "tail missing for {view:?} (request={is_req})");
    }
}

#[test]
fn render_tab_requires_html_and_falls_back_for_other_captures() {
    let ctx = Context::default();
    let mut view = BodyView::Pretty;
    let mut r = HttpResponse::default();
    r.headers.push(("content-type".into(), "application/xhtml+xml; charset=UTF-8".into()));
    let html = frame(&ctx, vec![], |ui| {
        render_response_viewer(ui, "html", Some(&r), &mut view);
    });
    assert!(contains(&html, "Render"));
    view = BodyView::Render;
    r.headers[0].1 = "text/plain".into();
    let plain = frame(&ctx, vec![], |ui| {
        render_response_viewer(ui, "plain", Some(&r), &mut view);
    });
    assert!(!contains(&plain, "Render"));
    assert_eq!(view, BodyView::Pretty);
}

#[test]
fn toolbar_copies_the_full_pretty_document_not_visible_rows_or_raw() {
    let ctx = Context::default();
    let mut r = HttpResponse::default();
    r.headers.push(("Content-Type".into(), "text/html".into()));
    r.body = format!("<html><body>{}🦀tail</body></html>", "x".repeat(280_000)).into_bytes();
    let mut view = BodyView::Pretty;
    let mut draw = |events| frame(&ctx, events, |ui| {
        render_response_viewer(ui, "copy", Some(&r), &mut view);
    });
    let top = draw(vec![]);
    let copied = click(&top, "Copy", &mut draw).platform_output.copied_text;
    assert_eq!(copied, response_text_for_view(&r, BodyView::Pretty).unwrap());
    assert!(copied.ends_with("🦀tail</body>\n</html>"));
}

#[test]
fn inline_request_find_navigates_from_header_to_full_body_tail() {
    let ctx = Context::default();
    let mut req = HttpRequest { method: "GET".into(), path: "/needle".into(), body: vec![b'x'; 280_000], ..Default::default() };
    req.body.extend_from_slice(b"\nneedle at the tail");
    let mut view = BodyView::Raw;
    let mut draw = |events| frame(&ctx, events, |ui| {
        render_request_viewer(ui, "inline", &req, &mut view);
    });
    let start = draw(vec![]);
    click(&start, "Find pattern (literal or regex)...", &mut draw);
    let first = draw(vec![Event::Text("needle".into())]);
    assert!(contains(&first, "1/2 matches"));
    assert!(!contains(&first, "at the tail"));
    let second = click(&first, "›", &mut draw);
    assert!(contains(&second, "2/2 matches"));
    assert!(contains(&second, "needle at the tail"));
}
