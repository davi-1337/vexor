//! VQL — the Vexor query language used by HTTP history, the API, the CLI and
//! the AI skill to slice traffic.
//!
//! ```text
//! host:api.example.com method:POST status:2xx -ext:png
//! path~"^/api/v[0-9]+/users" and (status:>=500 or error:true)
//! resp:"password" mime:json browser:b1 scope:true
//! ```
//!
//! * Terms are `key<op>value`; ops: `:` (contains / smart), `=` (exact),
//!   `~` (regex), `!=`, `>`, `>=`, `<`, `<=`.
//! * Terms are AND-ed by default; `or` / `||`, `and` / `&&`, `not` / `-` / `!`
//!   and parentheses are supported.
//! * A bare word matches the URL (case-insensitive).

use regex::Regex;

use crate::model::{Flow, FlowSummary};

#[derive(Debug, Clone)]
pub enum Expr {
    And(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
    Not(Box<Expr>),
    Term(Term),
    True,
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Op {
    Contains,
    Eq,
    Ne,
    Re,
    Gt,
    Ge,
    Lt,
    Le,
}

#[derive(Debug, Clone)]
pub struct Term {
    key: String,
    op: Op,
    value: String,
    regex: Option<Regex>,
}

#[derive(Debug, Clone)]
pub struct Filter {
    expr: Expr,
    needs_full: bool,
    pub source: String,
}

impl Default for Filter {
    fn default() -> Self {
        Filter { expr: Expr::True, needs_full: false, source: String::new() }
    }
}

pub const KEYS: &[(&str, &str)] = &[
    ("host", "request host"),
    ("method", "HTTP method"),
    ("path", "path including query"),
    ("url", "full URL"),
    ("status", "status code: 200, 2xx, 400-499, >=500"),
    ("mime", "response MIME type / kind (json, html, script...)"),
    ("ext", "file extension of the path"),
    ("len", "response body length"),
    ("reqlen", "request body length"),
    ("time", "duration in ms"),
    ("port", "destination port"),
    ("scheme", "http / https"),
    ("source", "proxy / logger / repeater / intruder"),
    ("browser", "Vexor browser id (b1, b2...)"),
    ("title", "HTML title"),
    ("tag", "flow tag"),
    ("color", "highlight color"),
    ("id", "flow id"),
    ("req", "anything in the raw request"),
    ("resp", "anything in the raw response (decoded)"),
    ("body", "response body (decoded)"),
    ("reqbody", "request body"),
    ("header", "any request/response header line"),
    ("reqheader", "request header line"),
    ("respheader", "response header line"),
    ("param", "query/body parameter name"),
    ("scope", "true / false"),
    ("edited", "true / false"),
    ("ws", "websocket: true / false"),
    ("error", "true / false or error text"),
    ("has", "resp | params | notes | tags | error"),
];

const FULL_KEYS: &[&str] = &["req", "resp", "body", "reqbody", "header", "reqheader", "respheader", "param"];

#[derive(Debug, PartialEq, Clone)]
enum Tok {
    LParen,
    RParen,
    Word(String, bool), // text, was quoted
}

fn tokenize(s: &str) -> Result<Vec<Tok>, String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    let mut depth = 0usize; // parens nested inside the current word (regex groups)
    let mut chars = s.chars().peekable();
    let flush = |cur: &mut String, quoted: &mut bool, out: &mut Vec<Tok>| {
        if !cur.is_empty() || *quoted {
            out.push(Tok::Word(std::mem::take(cur), *quoted));
        }
        *quoted = false;
    };
    while let Some(c) = chars.next() {
        match c {
            '"' | '\'' => {
                if cur.is_empty() {
                    quoted = true;
                }
                let q = c;
                let mut closed = false;
                while let Some(d) = chars.next() {
                    if d == '\\' {
                        if let Some(e) = chars.next() {
                            if e != q && e != '\\' {
                                cur.push('\\');
                            }
                            cur.push(e);
                        }
                    } else if d == q {
                        closed = true;
                        break;
                    } else {
                        cur.push(d);
                    }
                }
                if !closed {
                    return Err("unterminated quote".into());
                }
            }
            '(' if cur.is_empty() => out.push(Tok::LParen),
            '(' => {
                depth += 1;
                cur.push('(');
            }
            ')' if depth > 0 => {
                depth -= 1;
                cur.push(')');
            }
            ')' => {
                flush(&mut cur, &mut quoted, &mut out);
                out.push(Tok::RParen);
            }
            c if c.is_whitespace() => {
                depth = 0;
                flush(&mut cur, &mut quoted, &mut out)
            }
            c => cur.push(c),
        }
    }
    flush(&mut cur, &mut quoted, &mut out);
    Ok(out)
}

struct Parser {
    toks: Vec<Tok>,
    pos: usize,
}

impl Parser {
    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos)
    }
    fn is_kw(&self, kws: &[&str]) -> bool {
        matches!(self.peek(), Some(Tok::Word(w, false)) if kws.iter().any(|k| w.eq_ignore_ascii_case(k)))
    }
    fn parse_or(&mut self) -> Result<Expr, String> {
        let mut left = self.parse_and()?;
        while self.is_kw(&["or", "||", "|"]) {
            self.pos += 1;
            let right = self.parse_and()?;
            left = Expr::Or(Box::new(left), Box::new(right));
        }
        Ok(left)
    }
    fn parse_and(&mut self) -> Result<Expr, String> {
        let mut left = self.parse_unary()?;
        loop {
            if self.is_kw(&["and", "&&", "&"]) {
                self.pos += 1;
            } else if self.peek().is_none() || matches!(self.peek(), Some(Tok::RParen)) || self.is_kw(&["or", "||", "|"]) {
                break;
            }
            let right = self.parse_unary()?;
            left = Expr::And(Box::new(left), Box::new(right));
        }
        Ok(left)
    }
    fn parse_unary(&mut self) -> Result<Expr, String> {
        match self.peek().cloned() {
            None => Err("unexpected end of query".into()),
            Some(Tok::LParen) => {
                self.pos += 1;
                let e = self.parse_or()?;
                if self.peek() != Some(&Tok::RParen) {
                    return Err("missing ')'".into());
                }
                self.pos += 1;
                Ok(e)
            }
            Some(Tok::RParen) => Err("unexpected ')'".into()),
            Some(Tok::Word(w, quoted)) => {
                if !quoted && (w.eq_ignore_ascii_case("not") || w == "!") {
                    self.pos += 1;
                    return Ok(Expr::Not(Box::new(self.parse_unary()?)));
                }
                self.pos += 1;
                if !quoted && w.len() > 1 && (w.starts_with('-') || w.starts_with('!')) {
                    return Ok(Expr::Not(Box::new(Expr::Term(parse_term(&w[1..], false)?))));
                }
                Ok(Expr::Term(parse_term(&w, quoted)?))
            }
        }
    }
}

fn parse_term(w: &str, quoted: bool) -> Result<Term, String> {
    let bare = |v: &str| Term { key: "url".into(), op: Op::Contains, value: v.to_ascii_lowercase(), regex: None };
    if quoted {
        return Ok(bare(w));
    }
    let key_end = w.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).unwrap_or(w.len());
    let key = w[..key_end].to_ascii_lowercase();
    if key.is_empty() || !KEYS.iter().any(|(k, _)| *k == key) || key_end == w.len() {
        return Ok(bare(w));
    }
    let rest = &w[key_end..];
    let (op, val) = if let Some(v) = rest.strip_prefix(":>=").or_else(|| rest.strip_prefix(">=")) {
        (Op::Ge, v)
    } else if let Some(v) = rest.strip_prefix(":<=").or_else(|| rest.strip_prefix("<=")) {
        (Op::Le, v)
    } else if let Some(v) = rest.strip_prefix(":>").or_else(|| rest.strip_prefix('>')) {
        (Op::Gt, v)
    } else if let Some(v) = rest.strip_prefix(":<").or_else(|| rest.strip_prefix('<')) {
        (Op::Lt, v)
    } else if let Some(v) = rest.strip_prefix("!=") {
        (Op::Ne, v)
    } else if let Some(v) = rest.strip_prefix(":~").or_else(|| rest.strip_prefix('~')) {
        (Op::Re, v)
    } else if let Some(v) = rest.strip_prefix(":=").or_else(|| rest.strip_prefix('=')) {
        (Op::Eq, v)
    } else if let Some(v) = rest.strip_prefix(':') {
        (Op::Contains, v)
    } else {
        return Ok(bare(w));
    };
    let regex = if op == Op::Re {
        Some(Regex::new(&format!("(?i){val}")).map_err(|e| format!("bad regex for {key}: {e}"))?)
    } else {
        None
    };
    Ok(Term { key, op, value: val.to_string(), regex })
}

fn has_full(e: &Expr) -> bool {
    match e {
        Expr::And(a, b) | Expr::Or(a, b) => has_full(a) || has_full(b),
        Expr::Not(a) => has_full(a),
        Expr::Term(t) => FULL_KEYS.contains(&t.key.as_str()),
        Expr::True => false,
    }
}

impl Filter {
    pub fn parse(src: &str) -> Result<Filter, String> {
        let toks = tokenize(src)?;
        if toks.is_empty() {
            return Ok(Filter { source: src.to_string(), ..Default::default() });
        }
        let mut p = Parser { toks, pos: 0 };
        let expr = p.parse_or()?;
        if p.pos != p.toks.len() {
            return Err("unexpected ')'".into());
        }
        Ok(Filter { needs_full: has_full(&expr), expr, source: src.to_string() })
    }

    pub fn is_empty(&self) -> bool {
        matches!(self.expr, Expr::True)
    }

    /// Whether evaluation requires the full flow (bodies / headers).
    pub fn needs_full(&self) -> bool {
        self.needs_full
    }

    /// Evaluates against a summary; `load` lazily fetches the full flow.
    pub fn matches(&self, s: &FlowSummary, load: &mut dyn FnMut() -> Option<Flow>) -> bool {
        let mut cache: Option<Option<Flow>> = None;
        eval(&self.expr, s, &mut cache, load)
    }

    pub fn matches_flow(&self, f: &Flow, in_scope: bool) -> bool {
        let s = f.summary(in_scope);
        let mut cache = Some(Some(f.clone()));
        eval(&self.expr, &s, &mut cache, &mut || None)
    }
}

fn eval(e: &Expr, s: &FlowSummary, cache: &mut Option<Option<Flow>>, load: &mut dyn FnMut() -> Option<Flow>) -> bool {
    match e {
        Expr::True => true,
        Expr::And(a, b) => eval(a, s, cache, load) && eval(b, s, cache, load),
        Expr::Or(a, b) => eval(a, s, cache, load) || eval(b, s, cache, load),
        Expr::Not(a) => !eval(a, s, cache, load),
        Expr::Term(t) => eval_term(t, s, cache, load),
    }
}

fn str_match(t: &Term, hay: &str) -> bool {
    match t.op {
        Op::Re => t.regex.as_ref().map(|r| r.is_match(hay)).unwrap_or(false),
        Op::Eq => hay.eq_ignore_ascii_case(&t.value),
        Op::Ne => !hay.eq_ignore_ascii_case(&t.value),
        _ => hay.to_ascii_lowercase().contains(&t.value.to_ascii_lowercase()),
    }
}

fn bytes_match(t: &Term, hay: &[u8]) -> bool {
    let text = String::from_utf8_lossy(hay);
    str_match(t, &text)
}

fn num_match(t: &Term, n: Option<f64>) -> bool {
    let Some(n) = n else { return false };
    let v = t.value.trim();
    match t.op {
        Op::Gt => v.parse::<f64>().map(|x| n > x).unwrap_or(false),
        Op::Ge => v.parse::<f64>().map(|x| n >= x).unwrap_or(false),
        Op::Lt => v.parse::<f64>().map(|x| n < x).unwrap_or(false),
        Op::Le => v.parse::<f64>().map(|x| n <= x).unwrap_or(false),
        Op::Ne => v.parse::<f64>().map(|x| n != x).unwrap_or(true),
        Op::Re => t.regex.as_ref().map(|r| r.is_match(&format!("{n}"))).unwrap_or(false),
        Op::Eq | Op::Contains => {
            if let Some((a, b)) = v.split_once('-') {
                match (a.parse::<f64>(), b.parse::<f64>()) {
                    (Ok(a), Ok(b)) => n >= a && n <= b,
                    _ => false,
                }
            } else if v.len() == 3 && v.ends_with("xx") {
                let d = v.as_bytes()[0];
                d.is_ascii_digit() && (n as i64) / 100 == (d - b'0') as i64
            } else {
                v.split(',').any(|p| p.trim().parse::<f64>().map(|x| x == n).unwrap_or(false))
            }
        }
    }
}

fn bool_match(t: &Term, b: bool) -> bool {
    let want = !matches!(t.value.to_ascii_lowercase().as_str(), "false" | "no" | "0" | "n");
    if t.op == Op::Ne {
        b != want
    } else {
        b == want
    }
}

fn full<'a>(cache: &'a mut Option<Option<Flow>>, load: &mut dyn FnMut() -> Option<Flow>) -> Option<&'a Flow> {
    if cache.is_none() {
        *cache = Some(load());
    }
    cache.as_ref().unwrap().as_ref()
}

fn eval_term(t: &Term, s: &FlowSummary, cache: &mut Option<Option<Flow>>, load: &mut dyn FnMut() -> Option<Flow>) -> bool {
    match t.key.as_str() {
        "host" => str_match(t, &s.host),
        "method" => str_match(t, &s.method),
        "path" => str_match(t, &s.path),
        "url" => str_match(t, &s.url),
        "status" => num_match(t, s.status.map(|x| x as f64)),
        "mime" => {
            let m = s.mime.clone().unwrap_or_default();
            str_match(t, &m) || str_match(t, &s.mime_kind)
        }
        "ext" => str_match(t, s.ext.as_deref().unwrap_or("")),
        "len" => num_match(t, s.resp_len.map(|x| x as f64)),
        "reqlen" => num_match(t, Some(s.req_len as f64)),
        "time" => num_match(t, s.duration_ms),
        "port" => num_match(t, Some(s.port as f64)),
        "id" => num_match(t, Some(s.id as f64)),
        "scheme" => str_match(t, &s.scheme),
        "source" => str_match(t, s.source.as_str()),
        "browser" => str_match(t, s.browser.as_deref().unwrap_or("")),
        "title" => str_match(t, s.title.as_deref().unwrap_or("")),
        "tag" => s.tags.iter().any(|x| str_match(t, x)),
        "color" => str_match(t, s.highlight.as_deref().unwrap_or("")),
        "scope" => bool_match(t, s.in_scope),
        "edited" => bool_match(t, s.edited),
        "ws" => bool_match(t, s.is_websocket),
        "error" => match t.value.to_ascii_lowercase().as_str() {
            "true" | "false" | "yes" | "no" => bool_match(t, s.error.is_some()),
            _ => s.error.as_deref().map(|e| str_match(t, e)).unwrap_or(false),
        },
        "has" => match t.value.to_ascii_lowercase().as_str() {
            "resp" | "response" => s.status.is_some(),
            "params" | "param" => s.params,
            "notes" | "note" => s.has_notes,
            "tags" | "tag" => !s.tags.is_empty(),
            "error" => s.error.is_some(),
            _ => false,
        },
        "req" => full(cache, load).map(|f| bytes_match(t, &f.request.to_raw())).unwrap_or(false),
        "reqbody" => full(cache, load).map(|f| bytes_match(t, &f.request.decoded_body())).unwrap_or(false),
        "resp" => full(cache, load)
            .and_then(|f| f.response.as_ref())
            .map(|r| bytes_match(t, &r.to_raw_decoded()))
            .unwrap_or(false),
        "body" => full(cache, load)
            .and_then(|f| f.response.as_ref())
            .map(|r| bytes_match(t, &r.decoded_body()))
            .unwrap_or(false),
        "header" | "reqheader" | "respheader" => {
            let Some(f) = full(cache, load) else { return false };
            let mut lines: Vec<String> = Vec::new();
            if t.key != "respheader" {
                lines.extend(f.request.headers.iter().map(|(k, v)| format!("{k}: {v}")));
            }
            if t.key != "reqheader" {
                if let Some(r) = &f.response {
                    lines.extend(r.headers.iter().map(|(k, v)| format!("{k}: {v}")));
                }
            }
            if t.op == Op::Ne {
                !lines.iter().any(|l| l.to_ascii_lowercase().contains(&t.value.to_ascii_lowercase()))
            } else {
                lines.iter().any(|l| str_match(t, l))
            }
        }
        "param" => {
            let Some(f) = full(cache, load) else { return false };
            let mut names: Vec<String> = f.request.query_params().into_iter().map(|(k, _)| k).collect();
            let ct = f.request.header("content-type").unwrap_or("");
            if ct.contains("x-www-form-urlencoded") {
                names.extend(
                    crate::codec::parse_query(&String::from_utf8_lossy(&f.request.body)).into_iter().map(|(k, _)| k),
                );
            } else if ct.contains("json") {
                if let Ok(serde_json::Value::Object(m)) = serde_json::from_slice::<serde_json::Value>(&f.request.body) {
                    names.extend(m.keys().cloned());
                }
            }
            names.iter().any(|n| str_match(t, n))
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s() -> FlowSummary {
        FlowSummary {
            id: 7,
            method: "POST".into(),
            host: "api.example.com".into(),
            path: "/api/v2/users?id=1".into(),
            url: "https://api.example.com/api/v2/users?id=1".into(),
            status: Some(201),
            mime_kind: "JSON".into(),
            mime: Some("application/json".into()),
            resp_len: Some(1500),
            ..Default::default()
        }
    }

    fn m(q: &str) -> bool {
        Filter::parse(q).unwrap().matches(&s(), &mut || None)
    }

    #[test]
    fn basics() {
        assert!(m("host:example.com method:POST"));
        assert!(m("status:2xx"));
        assert!(m("status:200-299"));
        assert!(!m("status:>=400"));
        assert!(m("len:>1000"));
        assert!(m("users"));
        assert!(m("-ext:png"));
        assert!(m("path~\"^/api/v[0-9]+/\""));
        assert!(m("mime:json"));
        assert!(m("method:GET or status:201"));
        assert!(!m("method:GET and status:201"));
        assert!(m("(method:GET or method:POST) host:api"));
        assert!(m("not method:GET"));
        assert!(m("id:7"));
    }

    #[test]
    fn errors() {
        assert!(Filter::parse("path~\"(\"").is_err());
        assert!(Filter::parse("(host:a").is_err());
    }
}
