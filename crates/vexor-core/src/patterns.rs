//! Pattern matching engine: global literal/regex search across captured flows,
//! context snippet extraction, and automatic tagging/highlighting rules.

use anyhow::{anyhow, Result};
use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};

use crate::model::{Flow, FlowId};

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum PatternTarget {
    #[default]
    Any,
    Url,
    Request,
    Response,
    Headers,
    Body,
}

impl PatternTarget {
    pub const ALL: &'static [PatternTarget] = &[
        PatternTarget::Any,
        PatternTarget::Url,
        PatternTarget::Request,
        PatternTarget::Response,
        PatternTarget::Headers,
        PatternTarget::Body,
    ];

    pub fn label(self) -> &'static str {
        match self {
            PatternTarget::Any => "Any",
            PatternTarget::Url => "URL",
            PatternTarget::Request => "Request",
            PatternTarget::Response => "Response",
            PatternTarget::Headers => "Headers",
            PatternTarget::Body => "Body",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PatternRule {
    pub id: String,
    pub enabled: bool,
    pub name: String,
    pub pattern: String,
    pub regex: bool,
    #[serde(default)]
    pub case_insensitive: bool,
    #[serde(default)]
    pub target: PatternTarget,
    #[serde(default)]
    pub tag: Option<String>,
    #[serde(default)]
    pub highlight: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PatternHit {
    pub flow_id: FlowId,
    pub method: String,
    pub host: String,
    pub path: String,
    pub status: Option<u16>,
    pub location: String,
    pub matched: String,
    pub snippet: String,
}

/// Curated, ready-to-toggle pattern matching presets for web security & debugging.
pub fn builtin_presets() -> Vec<PatternRule> {
    vec![
        PatternRule {
            id: "preset-jwt".into(),
            enabled: false,
            name: "JWT Tokens".into(),
            pattern: r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*".into(),
            regex: true,
            case_insensitive: false,
            target: PatternTarget::Any,
            tag: Some("jwt".into()),
            highlight: Some("purple".into()),
        },
        PatternRule {
            id: "preset-bearer".into(),
            enabled: false,
            name: "Bearer / API Keys".into(),
            pattern: r"(?i)(?:authorization:\s*bearer\s+[A-Za-z0-9._-]{12,}|(?:api[_-]?key|x-api-key|access[_-]?token)[=:\x22'\s]+[A-Za-z0-9._-]{12,})".into(),
            regex: true,
            case_insensitive: true,
            target: PatternTarget::Any,
            tag: Some("auth".into()),
            highlight: Some("orange".into()),
        },
        PatternRule {
            id: "preset-graphql".into(),
            enabled: false,
            name: "GraphQL Operations".into(),
            pattern: r"(?i)(?:/graphql\b|\x22operationName\x22\s*:\s*\x22[^\x22]+\x22)".into(),
            regex: true,
            case_insensitive: true,
            target: PatternTarget::Request,
            tag: Some("graphql".into()),
            highlight: Some("blue".into()),
        },
        PatternRule {
            id: "preset-emails".into(),
            enabled: false,
            name: "Email Addresses".into(),
            pattern: r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}".into(),
            regex: true,
            case_insensitive: true,
            target: PatternTarget::Response,
            tag: Some("email".into()),
            highlight: Some("yellow".into()),
        },
        PatternRule {
            id: "preset-errors".into(),
            enabled: false,
            name: "SQL / Stack Trace Errors".into(),
            pattern: r"(?i)(?:SQL syntax|PostgreSQL.*ERROR|SQLite\.Exception|ORA-\d{5}|Traceback \(most recent call last\)|Fatal error: Uncaught|NullPointerException)".into(),
            regex: true,
            case_insensitive: true,
            target: PatternTarget::Response,
            tag: Some("error".into()),
            highlight: Some("red".into()),
        },
        PatternRule {
            id: "preset-set-cookie".into(),
            enabled: false,
            name: "Set-Cookie Headers".into(),
            pattern: r"(?i)^set-cookie:".into(),
            regex: true,
            case_insensitive: true,
            target: PatternTarget::Headers,
            tag: Some("cookie".into()),
            highlight: Some("green".into()),
        },
        PatternRule {
            id: "preset-cloud-urls".into(),
            enabled: false,
            name: "Cloud Storage / Internal URLs".into(),
            pattern: r"(?i)https?://[A-Za-z0-9.-]*(?:s3\.amazonaws\.com|storage\.googleapis\.com|blob\.core\.windows\.net|\.internal\b|\.local\b)[^\s\x22'<>]*".into(),
            regex: true,
            case_insensitive: true,
            target: PatternTarget::Response,
            tag: Some("cloud-url".into()),
            highlight: Some("blue".into()),
        },
    ]
}

pub fn compile_pattern(pattern: &str, is_regex: bool, case_insensitive: bool) -> Result<Regex> {
    let raw = if is_regex {
        pattern.to_string()
    } else {
        regex::escape(pattern)
    };
    RegexBuilder::new(&raw)
        .case_insensitive(case_insensitive)
        .multi_line(true)
        .build()
        .map_err(|e| anyhow!("invalid pattern: {e}"))
}

fn make_snippet(text: &str, start: usize, end: usize) -> String {
    let left = text[..start]
        .char_indices()
        .rev()
        .nth(36)
        .map(|(i, _)| i)
        .unwrap_or(0);
    let right = text[end..]
        .char_indices()
        .nth(48)
        .map(|(i, _)| end + i)
        .unwrap_or(text.len());
    let mut s = text[left..right].replace(['\r', '\n'], " ");
    if left > 0 {
        s.insert_str(0, "…");
    }
    if right < text.len() {
        s.push('…');
    }
    s
}

fn flow_sections(flow: &Flow, target: PatternTarget) -> Vec<(&'static str, String)> {
    let mut sections = Vec::new();
    let req_hdrs = || {
        flow.request
            .headers
            .iter()
            .map(|(k, v)| format!("{k}: {v}"))
            .collect::<Vec<_>>()
            .join("\n")
    };
    let req_body = || String::from_utf8_lossy(&flow.request.decoded_body()).to_string();
    let resp_hdrs = || {
        flow.response
            .as_ref()
            .map(|r| {
                r.headers
                    .iter()
                    .map(|(k, v)| format!("{k}: {v}"))
                    .collect::<Vec<_>>()
                    .join("\n")
            })
            .unwrap_or_default()
    };
    let resp_body = || {
        flow.response
            .as_ref()
            .map(|r| String::from_utf8_lossy(&r.decoded_body()).to_string())
            .unwrap_or_default()
    };

    match target {
        PatternTarget::Url => {
            sections.push(("url", flow.request.url()));
        }
        PatternTarget::Request => {
            sections.push(("url", flow.request.url()));
            sections.push(("req_headers", req_hdrs()));
            sections.push(("req_body", req_body()));
        }
        PatternTarget::Response => {
            sections.push(("resp_headers", resp_hdrs()));
            sections.push(("resp_body", resp_body()));
        }
        PatternTarget::Headers => {
            sections.push(("req_headers", req_hdrs()));
            sections.push(("resp_headers", resp_hdrs()));
        }
        PatternTarget::Body => {
            sections.push(("req_body", req_body()));
            sections.push(("resp_body", resp_body()));
        }
        PatternTarget::Any => {
            sections.push(("url", flow.request.url()));
            sections.push(("req_headers", req_hdrs()));
            sections.push(("req_body", req_body()));
            sections.push(("resp_headers", resp_hdrs()));
            sections.push(("resp_body", resp_body()));
        }
    }
    sections
}

/// Searches a single flow for matches of `rx` in `target`, returning up to `max_per_flow` hits.
pub fn search_flow(flow: &Flow, rx: &Regex, target: PatternTarget, max_per_flow: usize) -> Vec<PatternHit> {
    let mut hits = Vec::new();
    for (loc, text) in flow_sections(flow, target) {
        if text.is_empty() {
            continue;
        }
        // Cap huge binary/minified responses to keep search snappy
        let slice = if text.len() > 512 * 1024 {
            let mut end = 512 * 1024;
            while !text.is_char_boundary(end) && end > 0 {
                end -= 1;
            }
            &text[..end]
        } else {
            &text
        };
        for m in rx.find_iter(slice) {
            hits.push(PatternHit {
                flow_id: flow.id,
                method: flow.request.method.clone(),
                host: flow.request.host.clone(),
                path: flow.request.path.clone(),
                status: flow.response.as_ref().map(|r| r.status),
                location: loc.to_string(),
                matched: m.as_str().chars().take(120).collect(),
                snippet: make_snippet(slice, m.start(), m.end()),
            });
            if hits.len() >= max_per_flow {
                return hits;
            }
        }
    }
    hits
}

/// Evaluates enabled `PatternRule`s against a flow and returns auto-tags and optional highlight color.
pub fn apply_rules(flow: &Flow, rules: &[PatternRule]) -> (Vec<String>, Option<String>) {
    let mut tags = Vec::new();
    let mut highlight = None;
    for rule in rules {
        if !rule.enabled || rule.pattern.trim().is_empty() {
            continue;
        }
        let Ok(rx) = compile_pattern(&rule.pattern, rule.regex, rule.case_insensitive) else {
            continue;
        };
        if !search_flow(flow, &rx, rule.target, 1).is_empty() {
            if let Some(t) = rule.tag.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                if !tags.iter().any(|x| x == t) {
                    tags.push(t.to_string());
                }
            }
            if highlight.is_none() {
                highlight = rule.highlight.clone().filter(|h| !h.trim().is_empty());
            }
        }
    }
    (tags, highlight)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{HttpRequest, HttpResponse};

    #[test]
    fn searches_and_applies_rules() {
        let flow = Flow {
            id: 7,
            request: HttpRequest {
                scheme: "https".into(),
                host: "api.example.com".into(),
                port: 443,
                method: "POST".into(),
                path: "/graphql".into(),
                headers: vec![("Authorization".into(), "Bearer super_secret_token_12345".into())],
                body: br#"{"operationName":"GetUser"}"#.to_vec(),
                ..Default::default()
            },
            response: Some(HttpResponse {
                status: 200,
                reason: "OK".into(),
                http_version: "HTTP/1.1".into(),
                headers: vec![("Set-Cookie".into(), "sid=abc".into())],
                body: br#"{"email":"alice@example.com"}"#.to_vec(),
            }),
            ..Default::default()
        };

        let rx = compile_pattern(r"alice@[a-z]+\.com", true, true).unwrap();
        let hits = search_flow(&flow, &rx, PatternTarget::Response, 5);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].matched, "alice@example.com");

        let mut rules = builtin_presets();
        for r in &mut rules {
            r.enabled = true;
        }
        let (tags, hl) = apply_rules(&flow, &rules);
        assert!(tags.contains(&"auth".to_string()));
        assert!(tags.contains(&"graphql".to_string()));
        assert!(tags.contains(&"email".to_string()));
        assert!(hl.is_some());
    }
}
