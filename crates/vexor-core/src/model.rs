//! Core data model shared by every Vexor component (engine, API, GUI, CLI).

use std::cmp::Ordering;

use serde::{Deserialize, Serialize};

use crate::codec;

pub type FlowId = i64;
pub type Headers = Vec<(String, String)>;

/// Serde helper: `Vec<u8>` <-> base64 string.
pub mod b64 {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&STANDARD.encode(v))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s: Option<String> = Option::deserialize(d)?;
        match s {
            None => Ok(Vec::new()),
            Some(s) => STANDARD.decode(s.as_bytes()).map_err(serde::de::Error::custom),
        }
    }
}

pub fn header_get<'a>(headers: &'a Headers, name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

pub fn header_set(headers: &mut Headers, name: &str, value: &str) {
    if let Some(h) = headers.iter_mut().find(|(k, _)| k.eq_ignore_ascii_case(name)) {
        h.1 = value.to_string();
    } else {
        headers.push((name.to_string(), value.to_string()));
    }
}

pub fn header_remove(headers: &mut Headers, name: &str) {
    headers.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
}

fn joined_header(headers: &Headers, name: &str) -> Option<String> {
    let values: Vec<&str> = headers
        .iter()
        .filter(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
        .collect();
    if values.is_empty() {
        None
    } else {
        Some(values.join(" | "))
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct HttpRequest {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub method: String,
    pub path: String,
    pub http_version: String,
    pub headers: Headers,
    #[serde(with = "b64", default)]
    pub body: Vec<u8>,
}

impl HttpRequest {
    pub fn header(&self, name: &str) -> Option<&str> {
        header_get(&self.headers, name)
    }

    pub fn is_tls(&self) -> bool {
        self.scheme.eq_ignore_ascii_case("https") || self.scheme.eq_ignore_ascii_case("wss")
    }

    fn default_port(&self) -> bool {
        (self.is_tls() && self.port == 443) || (!self.is_tls() && self.port == 80)
    }

    pub fn authority(&self) -> String {
        if self.default_port() {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    pub fn url(&self) -> String {
        format!("{}://{}{}", self.scheme, self.authority(), self.path)
    }

    pub fn path_only(&self) -> &str {
        self.path.split(['?', '#']).next().unwrap_or("")
    }

    pub fn query(&self) -> Option<&str> {
        self.path.split_once('?').map(|(_, q)| q.split('#').next().unwrap_or(""))
    }

    pub fn query_params(&self) -> Vec<(String, String)> {
        self.query().map(codec::parse_query).unwrap_or_default()
    }

    pub fn extension(&self) -> Option<String> {
        let p = self.path_only();
        let last = p.rsplit('/').next()?;
        let (_, ext) = last.rsplit_once('.')?;
        if ext.is_empty() || ext.len() > 8 {
            None
        } else {
            Some(ext.to_ascii_lowercase())
        }
    }

    /// Body with any `Content-Encoding` removed.
    pub fn decoded_body(&self) -> Vec<u8> {
        codec::decode_body(self.header("content-encoding"), &self.body)
    }

    /// HTTP/1.1-style raw text of the request, as shown in history / repeater.
    /// HTTP/2 requests get a synthesized `Host` header so they can be replayed.
    pub fn to_raw(&self) -> Vec<u8> {
        let version = if self.http_version.starts_with("HTTP/2") || self.http_version.starts_with("HTTP/3") {
            "HTTP/1.1"
        } else if self.http_version.is_empty() {
            "HTTP/1.1"
        } else {
            &self.http_version
        };
        let mut out = format!("{} {} {}\r\n", self.method, self.path, version).into_bytes();
        if self.header("host").is_none() {
            out.extend_from_slice(format!("Host: {}\r\n", self.authority()).as_bytes());
        }
        for (k, v) in &self.headers {
            out.extend_from_slice(k.as_bytes());
            out.extend_from_slice(b": ");
            out.extend_from_slice(v.as_bytes());
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(&self.body);
        out
    }

    pub fn raw_len(&self) -> usize {
        self.body.len()
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct HttpResponse {
    pub status: u16,
    pub reason: String,
    pub http_version: String,
    pub headers: Headers,
    #[serde(with = "b64", default)]
    pub body: Vec<u8>,
}

impl HttpResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        header_get(&self.headers, name)
    }

    pub fn mime(&self) -> Option<String> {
        self.header("content-type")
            .map(|ct| ct.split(';').next().unwrap_or("").trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
    }

    /// Short Burp-like MIME category: HTML, JSON, script, CSS, image, ...
    pub fn mime_kind(&self) -> &'static str {
        let m = self.mime().unwrap_or_default();
        if m.contains("html") {
            "HTML"
        } else if m.contains("json") {
            "JSON"
        } else if m.contains("javascript") || m.contains("ecmascript") {
            "script"
        } else if m.contains("css") {
            "CSS"
        } else if m.starts_with("image/") {
            "image"
        } else if m.contains("xml") {
            "XML"
        } else if m.starts_with("text/") {
            "text"
        } else if m.starts_with("font/") || m.contains("woff") {
            "font"
        } else if m.is_empty() {
            ""
        } else {
            "binary"
        }
    }

    pub fn decoded_body(&self) -> Vec<u8> {
        codec::decode_body(self.header("content-encoding"), &self.body)
    }

    pub fn to_raw(&self) -> Vec<u8> {
        self.to_raw_with_body(&self.body)
    }

    /// Raw text with the body decoded (no content-encoding), for humans and AIs.
    pub fn to_raw_decoded(&self) -> Vec<u8> {
        let body = self.decoded_body();
        let mut clone = self.clone();
        if self.header("content-encoding").is_some() && body != self.body {
            header_remove(&mut clone.headers, "content-encoding");
            header_set(&mut clone.headers, "Content-Length", &body.len().to_string());
        }
        clone.to_raw_with_body(&body)
    }

    fn to_raw_with_body(&self, body: &[u8]) -> Vec<u8> {
        let version = if self.http_version.is_empty() { "HTTP/1.1" } else { &self.http_version };
        let mut out = format!("{} {} {}\r\n", version, self.status, self.reason).into_bytes();
        for (k, v) in &self.headers {
            out.extend_from_slice(k.as_bytes());
            out.extend_from_slice(b": ");
            out.extend_from_slice(v.as_bytes());
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(body);
        out
    }

    /// `<title>` of an HTML response, if any.
    pub fn title(&self) -> Option<String> {
        if self.mime_kind() != "HTML" {
            return None;
        }
        let body = self.decoded_body();
        let text = String::from_utf8_lossy(&body[..body.len().min(64 * 1024)]);
        let lower = text.to_ascii_lowercase();
        let start = lower.find("<title")?;
        let open_end = lower[start..].find('>')? + start + 1;
        let end = lower[open_end..].find("</title")? + open_end;
        let t = html_escape::decode_html_entities(text[open_end..end].trim()).to_string();
        if t.is_empty() {
            None
        } else {
            Some(t.chars().take(120).collect())
        }
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, Hash, Default)]
#[serde(rename_all = "lowercase")]
pub enum FlowSource {
    #[default]
    Proxy,
    Repeater,
    Intruder,
    Logger,
    Extension,
}

impl FlowSource {
    pub fn as_str(&self) -> &'static str {
        match self {
            FlowSource::Proxy => "proxy",
            FlowSource::Repeater => "repeater",
            FlowSource::Intruder => "intruder",
            FlowSource::Logger => "logger",
            FlowSource::Extension => "extension",
        }
    }
    pub fn parse(s: &str) -> Self {
        match s {
            "repeater" => FlowSource::Repeater,
            "intruder" => FlowSource::Intruder,
            "logger" => FlowSource::Logger,
            "extension" => FlowSource::Extension,
            _ => FlowSource::Proxy,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct Flow {
    pub id: FlowId,
    /// mitmproxy flow id (uuid), or a generated one for repeater/intruder.
    pub uid: String,
    /// Unix timestamp (seconds) of the request.
    pub ts: f64,
    pub source: FlowSource,
    /// Vexor browser id (`b1`, `b2`, ...) when the request came from a managed browser.
    pub browser: Option<String>,
    pub request: HttpRequest,
    pub response: Option<HttpResponse>,
    pub error: Option<String>,
    pub duration_ms: Option<f64>,
    pub edited: bool,
    pub is_websocket: bool,
    pub tags: Vec<String>,
    pub notes: String,
    pub highlight: Option<String>,
    pub client: Option<String>,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum FlowSort {
    #[default]
    Id,
    Source,
    Method,
    Host,
    Path,
    Status,
    RequestLength,
    Length,
    Mime,
    Time,
    Title,
}

impl FlowSort {
    pub fn label(self) -> &'static str {
        match self {
            Self::Id => "#",
            Self::Source => "Src",
            Self::Method => "Method",
            Self::Host => "Host",
            Self::Path => "Path",
            Self::Status => "Status",
            Self::RequestLength => "Req CL",
            Self::Length => "Resp CL",
            Self::Mime => "MIME",
            Self::Time => "Time",
            Self::Title => "Title / Tags",
        }
    }
}

fn ordered(value: Ordering, descending: bool) -> Ordering {
    if descending {
        value.reverse()
    } else {
        value
    }
}

fn optional_ordered<T: Ord>(a: Option<T>, b: Option<T>, descending: bool) -> Ordering {
    match (a, b) {
        (Some(a), Some(b)) => ordered(a.cmp(&b), descending),
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => Ordering::Equal,
    }
}

fn optional_f64_ordered(a: Option<f64>, b: Option<f64>, descending: bool) -> Ordering {
    match (a, b) {
        (Some(a), Some(b)) => ordered(a.total_cmp(&b), descending),
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => Ordering::Equal,
    }
}

fn content_length_number(value: Option<&str>) -> Option<usize> {
    value?.split('|').next()?.trim().parse().ok()
}

/// Sorts already-filtered summaries. Missing numeric/string values sort last in both
/// directions so pending or untyped flows do not pollute extremes.
pub fn sort_flow_summaries(flows: &mut [FlowSummary], sort: FlowSort, descending: bool) {
    flows.sort_by(|a, b| match sort {
        FlowSort::Id => ordered(a.id.cmp(&b.id), descending),
        FlowSort::Source => ordered(
            a.source
                .as_str()
                .cmp(b.source.as_str())
                .then_with(|| a.browser.as_deref().unwrap_or("").cmp(b.browser.as_deref().unwrap_or(""))),
            descending,
        ),
        FlowSort::Method => ordered(a.method.cmp(&b.method), descending),
        FlowSort::Host => ordered(a.host.cmp(&b.host), descending),
        FlowSort::Path => ordered(a.path.cmp(&b.path), descending),
        FlowSort::Status => optional_ordered(a.status, b.status, descending),
        FlowSort::RequestLength => optional_ordered(
            content_length_number(a.req_content_length.as_deref()).or_else(|| (a.req_len > 0).then_some(a.req_len)),
            content_length_number(b.req_content_length.as_deref()).or_else(|| (b.req_len > 0).then_some(b.req_len)),
            descending,
        ),
        FlowSort::Length => optional_ordered(
            content_length_number(a.resp_content_length.as_deref()).or(a.resp_len),
            content_length_number(b.resp_content_length.as_deref()).or(b.resp_len),
            descending,
        ),
        FlowSort::Mime => ordered(a.mime_kind.cmp(&b.mime_kind), descending),
        FlowSort::Time => optional_f64_ordered(a.duration_ms, b.duration_ms, descending),
        FlowSort::Title => optional_ordered(a.title.as_deref(), b.title.as_deref(), descending),
    });
}

#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq)]
pub struct FlowSummary {
    pub id: FlowId,
    pub ts: f64,
    pub source: FlowSource,
    pub browser: Option<String>,
    pub method: String,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub path: String,
    pub url: String,
    pub http_version: String,
    pub status: Option<u16>,
    pub req_len: usize,
    pub resp_len: Option<usize>,
    #[serde(default)]
    pub req_content_length: Option<String>,
    #[serde(default)]
    pub resp_content_length: Option<String>,
    #[serde(default)]
    pub req_transfer_encoding: Option<String>,
    #[serde(default)]
    pub resp_transfer_encoding: Option<String>,
    #[serde(default)]
    pub resp_content_encoding: Option<String>,
    pub mime: Option<String>,
    pub mime_kind: String,
    pub ext: Option<String>,
    pub title: Option<String>,
    pub duration_ms: Option<f64>,
    pub error: Option<String>,
    pub edited: bool,
    pub is_websocket: bool,
    pub params: bool,
    pub tags: Vec<String>,
    pub has_notes: bool,
    pub highlight: Option<String>,
    pub in_scope: bool,
}

impl Flow {
    pub fn summary(&self, in_scope: bool) -> FlowSummary {
        let r = &self.request;
        let response = self.response.as_ref();
        FlowSummary {
            id: self.id,
            ts: self.ts,
            source: self.source,
            browser: self.browser.clone(),
            method: r.method.clone(),
            scheme: r.scheme.clone(),
            host: r.host.clone(),
            port: r.port,
            path: r.path.clone(),
            url: r.url(),
            http_version: r.http_version.clone(),
            status: response.map(|x| x.status),
            req_len: r.body.len(),
            resp_len: response.map(|x| x.body.len()),
            req_content_length: joined_header(&r.headers, "content-length"),
            resp_content_length: response.and_then(|x| joined_header(&x.headers, "content-length")),
            req_transfer_encoding: joined_header(&r.headers, "transfer-encoding"),
            resp_transfer_encoding: response.and_then(|x| joined_header(&x.headers, "transfer-encoding")),
            resp_content_encoding: response.and_then(|x| joined_header(&x.headers, "content-encoding")),
            mime: response.and_then(|x| x.mime()),
            mime_kind: response.map(|x| x.mime_kind().to_string()).unwrap_or_default(),
            ext: r.extension(),
            title: response.and_then(|x| x.title()),
            duration_ms: self.duration_ms,
            error: self.error.clone(),
            edited: self.edited,
            is_websocket: self.is_websocket,
            params: r.query().is_some() || !r.body.is_empty(),
            tags: self.tags.clone(),
            has_notes: !self.notes.is_empty(),
            highlight: self.highlight.clone(),
            in_scope,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WsMessage {
    pub id: i64,
    pub flow_id: FlowId,
    pub ts: f64,
    pub from_client: bool,
    pub is_text: bool,
    #[serde(with = "b64")]
    pub content: Vec<u8>,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }
    pub fn parse(s: &str) -> Self {
        match s {
            "low" => Severity::Low,
            "medium" => Severity::Medium,
            "high" => Severity::High,
            "critical" => Severity::Critical,
            _ => Severity::Info,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Finding {
    pub id: i64,
    pub ts: f64,
    pub severity: Severity,
    pub title: String,
    pub host: String,
    pub path: String,
    /// Concise summary of the issue.
    pub summary: String,
    /// Step-by-step reproduction instructions.
    pub steps_to_reproduce: String,
    /// Concise security impact.
    pub impact: String,
    /// One or more captured flow IDs that replicate the issue.
    #[serde(default)]
    pub flow_ids: Vec<FlowId>,
}

impl Finding {
    /// Renders a clean, concise, submission-ready Markdown report with only
    /// Summary, Steps to Reproduce, and Impact.
    pub fn to_markdown(&self) -> String {
        format!(
            "## Summary\n{}\n\n## Steps to Reproduce\n{}\n\n## Impact\n{}\n",
            self.summary.trim(),
            self.steps_to_reproduce.trim(),
            self.impact.trim(),
        )
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LogEntry {
    pub ts: f64,
    pub level: String,
    pub source: String,
    pub msg: String,
}

pub fn now() -> f64 {
    let d = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    d.as_secs_f64()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn summary(id: i64, host: &str, status: Option<u16>, duration_ms: Option<f64>) -> FlowSummary {
        FlowSummary {
            id,
            host: host.to_string(),
            status,
            duration_ms,
            ..FlowSummary::default()
        }
    }

    fn ids(flows: &[FlowSummary]) -> Vec<i64> {
        flows.iter().map(|flow| flow.id).collect()
    }

    #[test]
    fn sorts_by_id_and_host_in_both_directions() {
        let mut flows = vec![
            summary(2, "api.example.com", Some(200), Some(10.0)),
            summary(3, "www.example.com", Some(404), Some(30.0)),
            summary(1, "cdn.example.com", Some(302), Some(20.0)),
        ];

        sort_flow_summaries(&mut flows, FlowSort::Id, true);
        assert_eq!(ids(&flows), vec![3, 2, 1]);
        sort_flow_summaries(&mut flows, FlowSort::Id, false);
        assert_eq!(ids(&flows), vec![1, 2, 3]);

        sort_flow_summaries(&mut flows, FlowSort::Host, false);
        assert_eq!(ids(&flows), vec![2, 1, 3]);
    }

    #[test]
    fn keeps_missing_numeric_values_last() {
        let mut flows = vec![
            summary(1, "a.example.com", None, None),
            summary(2, "b.example.com", Some(500), Some(40.0)),
            summary(3, "c.example.com", Some(200), Some(10.0)),
        ];

        sort_flow_summaries(&mut flows, FlowSort::Status, false);
        assert_eq!(ids(&flows), vec![3, 2, 1]);
        sort_flow_summaries(&mut flows, FlowSort::Status, true);
        assert_eq!(ids(&flows), vec![2, 3, 1]);

        sort_flow_summaries(&mut flows, FlowSort::Time, true);
        assert_eq!(ids(&flows), vec![2, 3, 1]);
    }

    #[test]
    fn sorts_content_length_headers_before_body_fallback() {
        let mut flows = vec![
            FlowSummary {
                id: 1,
                req_content_length: Some("2 | 9".into()),
                resp_content_length: None,
                resp_len: Some(100),
                ..FlowSummary::default()
            },
            FlowSummary {
                id: 2,
                req_content_length: Some("30".into()),
                resp_content_length: Some("5".into()),
                ..FlowSummary::default()
            },
            FlowSummary {
                id: 3,
                req_content_length: None,
                req_len: 7,
                resp_content_length: None,
                resp_len: Some(20),
                ..FlowSummary::default()
            },
        ];

        sort_flow_summaries(&mut flows, FlowSort::RequestLength, false);
        assert_eq!(ids(&flows), vec![1, 3, 2]);
        sort_flow_summaries(&mut flows, FlowSort::Length, true);
        assert_eq!(ids(&flows), vec![1, 3, 2]);
    }
}
