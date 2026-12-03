/// Add whitespace only *between* adjacent tags. Never parse and reserialize the
/// document: quotes, entities, comments, inline text and embedded programs are data.
pub(super) fn append_html(out: &mut String, html: &str) {
    let mut copied = 0;
    let mut scan = 0;
    let mut depth = 0_usize;
    while let Some(delta) = html[scan..].find('<') {
        let start = scan + delta;
        let tag = &html[start..];
        let closing = tag.starts_with("</");
        let name_start = if closing { 2 } else { 1 };
        let first = tag.as_bytes().get(name_start).copied().unwrap_or(0);
        let special = !closing && matches!(first, b'!' | b'?');
        if !first.is_ascii_alphabetic() && !special {
            scan = start + 1;
            continue;
        }
        let end = if tag.starts_with("<!--") {
            tag[4..].find("-->").map(|n| n + 7)
        } else if tag.starts_with("<![CDATA[") {
            tag[9..].find("]]>").map(|n| n + 12)
        } else {
            tag_end(tag)
        };
        let Some(end) = end else { break };
        let token = &tag[..end];
        let name_end = token[name_start..].find(['/', '>', ' ', '\t', '\r', '\n', '\x0c'])
            .map_or(end, |n| name_start + n);
        let name = &token[name_start..name_end];
        if closing { depth = depth.saturating_sub(1); }
        out.push_str(&html[copied..start]);
        if start != 0 && start == copied {
            out.push('\n');
            // Keep indentation bounded even on deeply nested or malformed input.
            for _ in 0..depth.min(24) { out.push_str("  "); }
        }
        let mut end = start + end;
        if !closing && !special {
            if ["script", "style", "pre", "textarea", "title"].iter().any(|s| name.eq_ignore_ascii_case(s)) {
                // Slashes in HTML start tags do not self-close raw text elements.
                end = raw_element_end(html, end, name).unwrap_or(html.len());
            } else if !token.ends_with("/>") && !["area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr"].iter().any(|s| name.eq_ignore_ascii_case(s)) {
                depth += 1;
            }
        }
        out.push_str(&html[start..end]);
        copied = end;
        scan = end;
    }
    out.push_str(&html[copied..]);
}

fn tag_end(tag: &str) -> Option<usize> {
    let mut quote = None;
    for (i, &b) in tag.as_bytes().iter().enumerate() {
        match quote {
            Some(q) if b == q => quote = None,
            Some(_) => {},
            None if matches!(b, b'\'' | b'"') => quote = Some(b),
            None if b == b'>' => return Some(i + 1),
            None => {},
        }
    }
    None
}

fn raw_element_end(html: &str, from: usize, name: &str) -> Option<usize> {
    for (delta, _) in html[from..].match_indices("</") {
        let start = from + delta;
        let tag = &html[start..];
        let end = 2 + name.len();
        if tag.as_bytes().get(2..end).is_some_and(|n| n.eq_ignore_ascii_case(name.as_bytes()))
            && tag.as_bytes().get(end).is_some_and(|b| b.is_ascii_whitespace() || matches!(b, b'/' | b'>')) {
            return tag_end(tag).map(|n| start + n);
        }
    }
    None
}
