//! Rich Burp/Caido-style HTTP & JSON syntax highlighter for both Light and Dark themes.
//!
//! Highlights:
//! - Request line: HTTP method (color-coded), path, query `?key=val` parameters, HTTP version
//! - Response status line: HTTP version + color-coded status code & reason
//! - Headers: colored header names, muted colons, Cookie / Set-Cookie `name=value;` parsing
//! - Bodies: JSON (keys, strings, numbers, booleans, punctuation), HTML/XML tags, and URL-encoded forms

use egui::text::LayoutJob;
use egui::{Color32, FontId, TextFormat};

pub struct SyntaxColors {
    pub text: Color32,
    pub muted: Color32,
    pub header_name: Color32,
    pub header_sec: Color32,
    pub path: Color32,
    pub param_key: Color32,
    pub param_val: Color32,
    pub version: Color32,
    pub json_key: Color32,
    pub json_str: Color32,
    pub json_num: Color32,
    pub json_kw: Color32,
    pub punct: Color32,
    pub html_tag: Color32,
    pub html_attr: Color32,
}

impl SyntaxColors {
    pub fn for_theme(dark: bool) -> Self {
        if dark {
            // Caido Obsidian vibrant syntax palette
            Self {
                text: Color32::from_rgb(226, 232, 240),
                muted: Color32::from_rgb(122, 134, 158),
                header_name: Color32::from_rgb(250, 198, 92), // warm Caido gold
                header_sec: Color32::from_rgb(192, 132, 252), // violet for Auth/Cookie
                path: Color32::from_rgb(241, 245, 249),
                param_key: Color32::from_rgb(96, 165, 250),   // sky blue
                param_val: Color32::from_rgb(251, 113, 133),  // coral rose
                version: Color32::from_rgb(148, 163, 184),
                json_key: Color32::from_rgb(56, 189, 248),    // cyan
                json_str: Color32::from_rgb(74, 222, 128),    // emerald
                json_num: Color32::from_rgb(251, 146, 60),    // orange
                json_kw: Color32::from_rgb(192, 132, 252),    // purple
                punct: Color32::from_rgb(148, 163, 184),
                html_tag: Color32::from_rgb(244, 114, 182),   // pink
                html_attr: Color32::from_rgb(250, 204, 21),   // amber
            }
        } else {
            // Burp Suite Light classic crisp syntax palette
            Self {
                text: Color32::from_rgb(24, 30, 42),
                muted: Color32::from_rgb(118, 128, 148),
                header_name: Color32::from_rgb(24, 78, 184),  // Burp royal blue
                header_sec: Color32::from_rgb(124, 58, 237),  // crisp purple for Auth/Cookie
                path: Color32::from_rgb(17, 24, 39),
                param_key: Color32::from_rgb(29, 78, 216),    // blue
                param_val: Color32::from_rgb(185, 28, 28),    // Burp crimson-red
                version: Color32::from_rgb(100, 116, 139),
                json_key: Color32::from_rgb(3, 105, 161),     // deep sky
                json_str: Color32::from_rgb(21, 128, 61),     // forest green
                json_num: Color32::from_rgb(194, 65, 12),     // burnt orange
                json_kw: Color32::from_rgb(147, 51, 234),     // vivid purple
                punct: Color32::from_rgb(100, 116, 139),
                html_tag: Color32::from_rgb(190, 24, 93),     // rose
                html_attr: Color32::from_rgb(180, 83, 9),     // amber
            }
        }
    }
}

fn fmt(color: Color32, size: f32) -> TextFormat {
    TextFormat {
        font_id: FontId::monospace(size),
        color,
        ..Default::default()
    }
}

/// Produces a syntax-highlighted `LayoutJob` for any raw HTTP request or response string.
pub fn highlight_http(text: &str, dark: bool, wrap_width: f32) -> LayoutJob {
    highlight_http_with_search(text, dark, wrap_width, None)
}

/// Produces a syntax-highlighted `LayoutJob` with optional live regex/literal match highlighting.
pub fn highlight_http_with_search(
    text: &str,
    dark: bool,
    wrap_width: f32,
    search: Option<&regex::Regex>,
) -> LayoutJob {
    highlight_http_with_search_active(text, dark, wrap_width, search, None)
}

pub fn highlight_http_with_search_active(
    text: &str,
    dark: bool,
    wrap_width: f32,
    search: Option<&regex::Regex>,
    active_match: Option<(usize, usize)>,
) -> LayoutJob {
    let mut job = LayoutJob::default();
    job.wrap.max_width = wrap_width;
    let c = SyntaxColors::for_theme(dark);
    let sz = 12.5;

    let mut in_body = false;
    let mut first_line = true;
    let mut body_buf = String::new();

    for segment in text.split_inclusive('\n') {
        if in_body {
            body_buf.push_str(segment);
            continue;
        }
        let line_no_nl = segment.trim_end_matches(['\r', '\n']);
        let nl = &segment[line_no_nl.len()..];

        if line_no_nl.is_empty() {
            job.append(segment, 0.0, fmt(c.text, sz));
            in_body = true;
            first_line = false;
            continue;
        }

        if first_line {
            first_line = false;
            highlight_first_line(&mut job, line_no_nl, &c, dark, sz);
        } else {
            highlight_header(&mut job, line_no_nl, &c, sz);
        }
        job.append(nl, 0.0, fmt(c.text, sz));
    }
    if !body_buf.is_empty() {
        highlight_body(&mut job, &body_buf, &c, sz);
    }

    if let Some(rx) = search {
        overlay_search_matches(&mut job, rx, dark, active_match);
    }

    job
}

fn overlay_search_matches(
    job: &mut LayoutJob,
    rx: &regex::Regex,
    dark: bool,
    active_match: Option<(usize, usize)>,
) {
    let matches: Vec<(usize, usize)> = rx
        .find_iter(&job.text)
        .filter(|m| m.start() < m.end())
        .take(500)
        .map(|m| (m.start(), m.end()))
        .collect();
    overlay_ranges(job, &matches, dark, active_match);
}

/// Offsets are relative to this layout job, not to a soft-wrapped viewport.
pub(crate) fn overlay_ranges(
    job: &mut LayoutJob,
    matches: &[(usize, usize)],
    dark: bool,
    active_match: Option<(usize, usize)>,
) {
    if matches.is_empty() {
        return;
    }

    let hl_bg = if dark {
        Color32::from_rgb(180, 110, 12)
    } else {
        Color32::from_rgb(254, 240, 138)
    };
    let active_bg = if dark {
        Color32::from_rgb(234, 88, 12)
    } else {
        Color32::from_rgb(251, 146, 60)
    };
    let hl_fg = if dark {
        Color32::from_rgb(255, 255, 255)
    } else {
        Color32::from_rgb(20, 20, 20)
    };

    let mut new_sections = Vec::with_capacity(job.sections.len() + matches.len() * 2);
    for sec in &job.sections {
        let mut cur = sec.byte_range.start;
        let end = sec.byte_range.end;
        for &(ms, me) in matches {
            if me <= cur {
                continue;
            }
            if ms >= end {
                break;
            }
            let os = ms.max(cur);
            let oe = me.min(end);
            if os > cur {
                let mut s = sec.clone();
                s.byte_range = cur..os;
                new_sections.push(s);
            }
            let mut msec = sec.clone();
            msec.byte_range = os..oe;
            let is_active = active_match == Some((ms, me));
            msec.format.background = if is_active { active_bg } else { hl_bg };
            msec.format.color = hl_fg;
            new_sections.push(msec);
            cur = oe;
        }
        if cur < end {
            let mut s = sec.clone();
            s.byte_range = cur..end;
            new_sections.push(s);
        }
    }
    job.sections = new_sections;
}

#[derive(Clone, Copy)]
pub(crate) enum HttpRow { Start, Header, Body, Json, Markup, Continuation }

pub(crate) fn highlight_row(text: &str, kind: HttpRow, dark: bool) -> LayoutJob {
    let mut job = LayoutJob::default();
    let c = SyntaxColors::for_theme(dark);
    match kind {
        HttpRow::Start => highlight_first_line(&mut job, text, &c, dark, 12.5),
        HttpRow::Header => highlight_header(&mut job, text, &c, 12.5),
        HttpRow::Body => highlight_body(&mut job, text, &c, 12.5),
        HttpRow::Json => highlight_json(&mut job, text, &c, 12.5),
        HttpRow::Markup => highlight_markup(&mut job, text, &c, 12.5),
        HttpRow::Continuation => job.append(text, 0.0, fmt(c.text, 12.5)),
    }
    job
}

fn highlight_header(job: &mut LayoutJob, line: &str, c: &SyntaxColors, sz: f32) {
    if let Some((k, v)) = line.split_once(':') {
        let kl = k.to_ascii_lowercase();
        let is_sec = matches!(kl.as_str(),
            "cookie" | "set-cookie" | "authorization" | "x-api-key" | "origin" | "referer" | "x-csrf-token");
        job.append(k, 0.0, fmt(if is_sec { c.header_sec } else { c.header_name }, sz));
        job.append(":", 0.0, fmt(c.muted, sz));
        if kl == "cookie" || kl == "set-cookie" {
            highlight_kv_pairs(job, v, ';', c, sz);
        } else {
            job.append(v, 0.0, fmt(c.text, sz));
        }
    } else {
        job.append(line, 0.0, fmt(c.text, sz));
    }
}

fn highlight_first_line(job: &mut LayoutJob, line: &str, c: &SyntaxColors, dark: bool, sz: f32) {
    // Response line: HTTP/1.1 200 OK
    if line.starts_with("HTTP/") {
        let mut parts = line.splitn(3, ' ');
        let ver = parts.next().unwrap_or("");
        let code_str = parts.next();
        let reason = parts.next();
        let code_num = code_str.and_then(|s| s.parse::<u16>().ok());
        let st_col = crate::theme::status_color_for(code_num, dark);

        job.append(ver, 0.0, fmt(c.version, sz));
        if let Some(code_str) = code_str {
            job.append(" ", 0.0, fmt(c.text, sz));
            job.append(code_str, 0.0, fmt(st_col, sz));
        }
        if let Some(reason) = reason {
            job.append(" ", 0.0, fmt(c.text, sz));
            job.append(reason, 0.0, fmt(st_col, sz));
        }
        return;
    }

    // Request line: METHOD /path?a=1&b=2 HTTP/1.1
    let mut parts = line.splitn(3, ' ');
    let method = parts.next().unwrap_or("");
    let path = parts.next();
    let ver = parts.next();

    let mcol = crate::theme::method_color_for(method, dark);
    job.append(method, 0.0, fmt(mcol, sz));

    if let Some(path) = path {
        job.append(" ", 0.0, fmt(c.text, sz));
        if let Some((base, query)) = path.split_once('?') {
            job.append(base, 0.0, fmt(c.path, sz));
            job.append("?", 0.0, fmt(c.muted, sz));
            highlight_kv_pairs(job, query, '&', c, sz);
        } else {
            job.append(path, 0.0, fmt(c.path, sz));
        }
    }
    if let Some(ver) = ver {
        job.append(" ", 0.0, fmt(c.text, sz));
        job.append(ver, 0.0, fmt(c.version, sz));
    }
}

fn highlight_kv_pairs(job: &mut LayoutJob, input: &str, sep: char, c: &SyntaxColors, sz: f32) {
    let mut first = true;
    for part in input.split(sep) {
        if !first {
            job.append(&sep.to_string(), 0.0, fmt(c.muted, sz));
        }
        first = false;
        if let Some((k, v)) = part.split_once('=') {
            job.append(k, 0.0, fmt(c.param_key, sz));
            job.append("=", 0.0, fmt(c.muted, sz));
            job.append(v, 0.0, fmt(c.param_val, sz));
        } else {
            job.append(part, 0.0, fmt(c.text, sz));
        }
    }
}

fn highlight_body(job: &mut LayoutJob, body: &str, c: &SyntaxColors, sz: f32) {
    let trimmed = body.trim_start();
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        highlight_json(job, body, c, sz);
    } else if trimmed.starts_with('<') {
        highlight_markup(job, body, c, sz);
    } else if !body.contains('\n') && body.contains('=') && !body.contains(' ') {
        highlight_kv_pairs(job, body, '&', c, sz);
    } else {
        job.append(body, 0.0, fmt(c.text, sz));
    }
}

fn highlight_json(job: &mut LayoutJob, s: &str, c: &SyntaxColors, sz: f32) {
    let bytes = s.as_bytes();
    let mut i = 0;
    let n = bytes.len();

    while i < n {
        let b = bytes[i];
        if b == b'"' {
            let start = i;
            i += 1;
            while i < n {
                if bytes[i] == b'\\' && i + 1 < n {
                    i += 2;
                } else if bytes[i] == b'"' {
                    i += 1;
                    break;
                } else {
                    i += 1;
                }
            }
            // Look ahead past whitespace for ':' -> JSON key vs string value
            let mut j = i;
            while j < n && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            let is_key = j < n && bytes[j] == b':';
            job.append(&s[start..i], 0.0, fmt(if is_key { c.json_key } else { c.json_str }, sz));
        } else if matches!(b, b'{' | b'}' | b'[' | b']' | b':' | b',') {
            job.append(&s[i..i + 1], 0.0, fmt(c.punct, sz));
            i += 1;
        } else if b.is_ascii_digit() || (b == b'-' && i + 1 < n && bytes[i + 1].is_ascii_digit()) {
            let start = i;
            i += 1;
            while i < n && (bytes[i].is_ascii_digit() || matches!(bytes[i], b'.' | b'e' | b'E' | b'+' | b'-')) {
                i += 1;
            }
            job.append(&s[start..i], 0.0, fmt(c.json_num, sz));
        } else if s[i..].starts_with("true") {
            job.append("true", 0.0, fmt(c.json_kw, sz));
            i += 4;
        } else if s[i..].starts_with("false") {
            job.append("false", 0.0, fmt(c.json_kw, sz));
            i += 5;
        } else if s[i..].starts_with("null") {
            job.append("null", 0.0, fmt(c.json_kw, sz));
            i += 4;
        } else {
            let start = i;
            let ch = s[i..].chars().next().unwrap();
            i += ch.len_utf8();
            job.append(&s[start..i], 0.0, fmt(c.text, sz));
        }
    }
}

fn highlight_markup(job: &mut LayoutJob, s: &str, c: &SyntaxColors, sz: f32) {
    let mut rest = s;
    while let Some(lt) = rest.find('<') {
        if lt > 0 {
            job.append(&rest[..lt], 0.0, fmt(c.text, sz));
        }
        let after_lt = &rest[lt..];
        if let Some(gt) = after_lt.find('>') {
            let tag = &after_lt[..=gt];
            // Color tag name and attributes
            if let Some(sp) = tag.find(|ch: char| ch.is_whitespace()) {
                job.append(&tag[..sp], 0.0, fmt(c.html_tag, sz));
                job.append(&tag[sp..tag.len() - 1], 0.0, fmt(c.html_attr, sz));
                job.append(">", 0.0, fmt(c.html_tag, sz));
            } else {
                job.append(tag, 0.0, fmt(c.html_tag, sz));
            }
            rest = &after_lt[gt + 1..];
        } else {
            job.append(after_lt, 0.0, fmt(c.text, sz));
            return;
        }
    }
    if !rest.is_empty() {
        job.append(rest, 0.0, fmt(c.text, sz));
    }
}
