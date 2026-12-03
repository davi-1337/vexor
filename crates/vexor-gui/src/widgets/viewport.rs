use std::fmt::Write as _;
use std::sync::Arc;

use egui::{Context, FontId, Id, Label, RichText, ScrollArea, Ui};
use regex::Regex;

use crate::syntax::{highlight_row, overlay_ranges, HttpRow};
use crate::theme::{is_dark, mini_badge, text_muted, AMBER, RED};

/// Fixed slots, not an egui memory entry per flow. Only the currently inspected
/// request and response (and their current representation) are kept alive.
pub(super) fn cached<T: Clone + Send + Sync + 'static>(ctx: &Context, slot: Id, key: Id, make: impl FnOnce() -> T) -> T {
    if let Some((_, value)) = ctx.data(|d| d.get_temp::<(Id, T)>(slot)).filter(|(k, _)| *k == key) {
        return value;
    }
    let value = make();
    ctx.data_mut(|d| d.insert_temp(slot, (key, value.clone())));
    value
}

#[derive(Clone, Copy)]
struct Cursor { byte: usize, line: usize }

/// A checkpoint per 128 visual rows bounds the index even for millions of blank lines.
struct RowIndex {
    columns: usize,
    anchors: Vec<Cursor>,
    len: usize,
    body: usize,
    body_kind: HttpRow,
}

impl RowIndex {
    fn new(text: &str, columns: usize) -> Self {
        let mut result = Self { columns, anchors: Vec::new(), len: 0, body: usize::MAX, body_kind: HttpRow::Body };
        let mut c = Cursor { byte: 0, line: 1 };
        loop {
            if result.len % 128 == 0 { result.anchors.push(c); }
            result.len += 1;
            let (end, next) = result.step(text, c);
            let Some(next) = next else { break };
            if end == c.byte && (c.byte == 0 || text.as_bytes()[c.byte - 1] == b'\n') {
                result.body = result.body.min(next.byte);
            }
            c = next;
        }
        if let Some(body) = text.get(result.body..) {
            result.body_kind = match body.trim_start().as_bytes().first() {
                Some(b'[' | b'{') => HttpRow::Json,
                Some(b'<') => HttpRow::Markup,
                _ => HttpRow::Body,
            };
        }
        result
    }

    /// Return the exclusive end of the visible text and the next row. Soft
    /// breaks have no backing character; CRLF/LF retain their document offsets.
    fn step(&self, text: &str, c: Cursor) -> (usize, Option<Cursor>) {
        let mut limit = (c.byte + self.columns).min(text.len());
        while !text.is_char_boundary(limit) { limit -= 1; }
        let bytes = text.as_bytes();
        if let Some(nl) = bytes[c.byte..(limit + 1).min(bytes.len())].iter().position(|&b| b == b'\n') {
            let end = c.byte + nl;
            return (end - usize::from(nl > 0 && bytes[end - 1] == b'\r'), Some(Cursor { byte: end + 1, line: c.line + 1 }));
        }
        if limit < bytes.len() && bytes[limit..].starts_with(b"\r\n") {
            return (limit, Some(Cursor { byte: limit + 2, line: c.line + 1 }));
        }
        (limit, (limit < bytes.len()).then_some(Cursor { byte: limit, line: c.line }))
    }

    fn cursor(&self, text: &str, row: usize) -> Cursor {
        let mut c = self.anchors[row / 128];
        for _ in 0..row % 128 { c = self.step(text, c).1.unwrap(); }
        c
    }

    fn row_at(&self, text: &str, byte: usize) -> usize {
        let block = self.anchors.partition_point(|c| c.byte <= byte).saturating_sub(1);
        let mut c = self.anchors[block];
        let mut row = block * 128;
        while let Some(next) = self.step(text, c).1 {
            if next.byte > byte { break; }
            c = next;
            row += 1;
        }
        row
    }
}

type Span = (usize, usize);

/// Compact adjacent equal-length hits (notably '.' against a minified document).
struct Run { start: usize, end: usize, width: usize, first: usize }
#[derive(Default)]
struct Hits { runs: Vec<Run>, count: usize }
impl Hits {
    fn new(text: &str, rx: &Regex) -> Self {
        let mut hits = Self::default();
        for m in rx.find_iter(text).filter(|m| !m.is_empty()) {
            let width = m.end() - m.start();
            if let Some(last) = hits.runs.last_mut().filter(|r| r.end == m.start() && r.width == width) {
                last.end = m.end();
            } else {
                hits.runs.push(Run { start: m.start(), end: m.end(), width, first: hits.count });
            }
            hits.count += 1;
        }
        hits
    }

    fn at(&self, i: usize) -> Option<Span> {
        if i >= self.count { return None; }
        let r = &self.runs[self.runs.partition_point(|r| r.first <= i) - 1];
        let start = r.start + (i - r.first) * r.width;
        Some((start, start + r.width))
    }

    fn clipped(&self, start: usize, end: usize) -> Vec<Span> {
        let mut local = Vec::new();
        for r in &self.runs[self.runs.partition_point(|r| r.end <= start)..] {
            if r.start >= end { break; }
            let first = r.start + start.saturating_sub(r.start) / r.width * r.width;
            for s in (first..end.min(r.end)).step_by(r.width) {
                local.push((s.max(start) - start, (s + r.width).min(end) - start));
            }
        }
        local
    }
}

fn hits(ui: &Ui, slot: Id, key: Id, text: &str, rx: &Regex) -> Arc<Hits> {
    cached(ui.ctx(), slot.with("matches"), key.with(rx.as_str()), || Arc::new(Hits::new(text, rx)))
}

pub(super) enum Search<'a> {
    Inline,
    External { regex: Option<&'a Regex>, active: Option<Span>, navigate: bool },
}

fn inline_find(ui: &mut Ui, slot: Id, capture: Id, key: Id, text: &str) -> (Option<Arc<Hits>>, Option<Span>, bool) {
    let id = ui.make_persistent_id(("inline_find", capture));
    let (mut query, mut regex, mut index): (String, bool, usize) = ui.data(|d| d.get_temp(id)).unwrap_or_default();
    let result = ui.horizontal(|ui| {
        let typed = ui.add(egui::TextEdit::singleline(&mut query).hint_text("Find pattern (literal or regex)...").desired_width(190.0));
        let changed = ui.checkbox(&mut regex, "Regex").changed() || typed.changed();
        if changed { index = 0; }
        if query.trim().is_empty() { return (None, None, false); }
        let compiled = cached(ui.ctx(), slot.with("regex"), Id::new((&query, regex)), || {
            vexor_core::patterns::compile_pattern(&query, regex, true).ok().map(Arc::new)
        });
        let Some(rx) = compiled else { mini_badge(ui, "invalid regex", RED); return (None, None, false); };
        let hits = hits(ui, slot, key, text, &rx);
        let n = hits.count;
        let mut nav = changed;
        if n > 0 {
            index = index.min(n - 1);
            if ui.small_button("‹").on_hover_text("Previous match").clicked() { index = (index + n - 1) % n; nav = true; }
            if ui.small_button("›").on_hover_text("Next match").clicked() || (typed.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter))) { index = (index + 1) % n; nav = true; }
        }
        mini_badge(ui, &format!("{}/{n} matches", if n == 0 { 0 } else { index + 1 }), if n == 0 { text_muted(ui) } else { AMBER });
        if ui.small_button("×").clicked() { query.clear(); return (None, None, false); }
        let active = hits.at(index);
        (Some(hits), active, nav)
    }).inner;
    ui.data_mut(|d| d.insert_temp(id, (query, regex, index)));
    result
}

pub(super) fn text_pane(ui: &mut Ui, slot: Id, (capture, view): (Id, super::BodyView), text: &str, search: Search<'_>, mut menu: impl FnMut(&mut Ui)) {
    let key = capture.with(view);
    let (found, active, navigate) = match search {
        Search::Inline => inline_find(ui, slot, capture, key, text),
        Search::External { regex, active, navigate } => (regex.map(|rx| hits(ui, slot, key, text, rx)), active, navigate),
    };
    let dark = is_dark(ui);
    let font = FontId::monospace(12.5);
    let (char_width, row_height) = ui.fonts(|f| (f.glyph_width(&font, 'M').max(1.0), f.row_height(&font)));
    let columns = ((super::finite_available_width(ui) - 80.0) / char_width).clamp(16.0, 256.0) as usize;
    let rows = cached(ui.ctx(), slot.with("rows"), key.with(columns), || Arc::new(RowIndex::new(text, columns)));
    let row_height = row_height.ceil().max(ui.spacing().interact_size.y);
    let stride = row_height + ui.spacing().item_spacing.y;
    let mut scroll = ScrollArea::both().id_salt(key).auto_shrink([false, false]);
    if let Some((start, _)) = active.filter(|&(s, _)| navigate && text.is_char_boundary(s)) {
        let row = rows.row_at(text, start);
        let height = super::finite_available_height(ui);
        let max_offset = (stride * rows.len as f32 - height).max(0.0);
        scroll = scroll.vertical_scroll_offset((stride * row as f32 - height / 2.0).clamp(0.0, max_offset));
        // Tabs and fallback glyphs can be wider than the nominal monospace
        // column. Reveal the match horizontally as well, using only this row.
        let c = rows.cursor(text, row);
        let end = rows.step(text, c).0;
        let prefix = &text[c.byte..start.min(end)];
        let x = ui.fonts(|f| f.layout_no_wrap(prefix.to_owned(), font.clone(), ui.visuals().text_color()).size().x);
        let width = super::finite_available_width(ui);
        scroll = scroll.horizontal_scroll_offset(if x + 80.0 < width { 0.0 } else { (x + 64.0 - width / 2.0).max(0.0) });
    }
    scroll.show_rows(ui, row_height, rows.len, |ui, range| {
        let mut c = rows.cursor(text, range.start);
        for _ in range {
            let (end, next) = rows.step(text, c);
            let continuation = c.byte > 0 && text.as_bytes()[c.byte - 1] != b'\n';
            let kind = if c.byte >= rows.body {
                rows.body_kind
            } else if continuation {
                HttpRow::Continuation
            } else if c.byte == 0 {
                HttpRow::Start
            } else {
                HttpRow::Header
            };
            let mut job = highlight_row(&text[c.byte..end], kind, dark);
            if let Some(found) = &found {
                let active_local = active.filter(|&(s, e)| s < end && e > c.byte).map(|(s,e)| (s.max(c.byte) - c.byte, e.min(end) - c.byte));
                overlay_ranges(&mut job, &found.clipped(c.byte, end), dark, active_local);
            }
            ui.horizontal(|ui| {
                ui.set_height(row_height);
                let gutter = if continuation { "    ·".into() } else { format!("{:>5}", c.line) };
                ui.add(Label::new(RichText::new(gutter).font(font.clone()).color(text_muted(ui))).selectable(false));
                let label = ui.add(Label::new(job).extend().selectable(true));
                label.context_menu(|ui| menu(ui));
            });
            let Some(next) = next else { break }; c = next;
        }
    });
}

pub(super) fn hex_pane(ui: &mut Ui, key: Id, bytes: &[u8]) {
    let font = FontId::monospace(12.5);
    let height = ui.fonts(|f| f.row_height(&font));
    ScrollArea::both().id_salt(key).auto_shrink([false, false]).show_rows(ui, height, bytes.len().div_ceil(16), |ui, rows| {
        let mut line = String::with_capacity(80);
        for index in rows {
            let offset = index * 16;
            let chunk = &bytes[offset..(offset + 16).min(bytes.len())];
            line.clear();
            write!(line, "{offset:08x}  ").unwrap();
            for i in 0..16 {
                if let Some(b) = chunk.get(i) { write!(line, "{b:02x} ").unwrap(); } else { line.push_str("   "); }
                if i == 7 { line.push(' '); }
            }
            line.push(' ');
            line.extend(chunk.iter().map(|&b| if b.is_ascii_graphic() || b == b' ' { b as char } else { '.' }));
            ui.add(Label::new(RichText::new(&line).font(font.clone())).extend().selectable(true));
        }
    });
}
