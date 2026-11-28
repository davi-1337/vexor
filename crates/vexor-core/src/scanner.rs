//! Passive security scanner that inspects captured HTTP traffic without
//! sending extra requests.

use std::collections::HashSet;

use parking_lot::Mutex;
use regex::Regex;

use crate::model::{now, Finding, Flow, Severity};

/// Stateful deduplicating passive scanner.
pub struct PassiveScanner {
    seen: Mutex<HashSet<String>>,
}

impl Default for PassiveScanner {
    fn default() -> Self {
        Self::new()
    }
}

impl PassiveScanner {
    pub fn new() -> Self {
        Self { seen: Mutex::new(HashSet::new()) }
    }

    pub fn clear(&self) {
        self.seen.lock().clear();
    }

    /// Inspects a completed flow and returns newly discovered findings.
    pub fn scan(&self, flow: &Flow) -> Vec<Finding> {
        let mut out = Vec::new();
        let req = &flow.request;
        let host = req.host.as_str();
        let path = req.path_only();

        // 1. Sensitive tokens in query string (JWT, api_key, secret, token)
        if let Some(q) = req.query() {
            for (k, v) in crate::codec::parse_query(q) {
                let kl = k.to_ascii_lowercase();
                if matches!(kl.as_str(), "token" | "access_token" | "api_key" | "apikey" | "secret" | "password" | "jwt")
                    && !v.is_empty()
                {
                    self.push(
                        &mut out,
                        format!("query-secret:{host}:{path}:{kl}"),
                        Severity::Low,
                        "sensitive-query-param",
                        format!("Sensitive parameter `{k}` in URL query"),
                        host,
                        path,
                        Some(flow.id),
                        "Secrets passed in query strings are recorded in browser history, proxy logs and Referer headers.",
                        format!("?{k}=..."),
                    );
                }
                if v.starts_with("eyJ") && v.matches('.').count() == 2 && crate::codec::jwt_decode(&v).is_some() {
                    self.push(
                        &mut out,
                        format!("query-jwt:{host}:{path}"),
                        Severity::Medium,
                        "jwt-in-url",
                        "JWT transmitted in URL query parameter",
                        host,
                        path,
                        Some(flow.id),
                        "JSON Web Tokens in URLs can leak via Referer headers and server access logs.",
                        format!("{k}={}", &v[..v.len().min(32)]),
                    );
                }
            }
        }

        let Some(resp) = &flow.response else {
            return out;
        };

        // 2. CORS misconfiguration checks
        if let Some(acao) = resp.header("access-control-allow-origin") {
            let acac = resp
                .header("access-control-allow-credentials")
                .map(|v| v.eq_ignore_ascii_case("true"))
                .unwrap_or(false);
            if acao.trim() == "*" && acac {
                self.push(
                    &mut out,
                    format!("cors-wild-cred:{host}:{path}"),
                    Severity::High,
                    "cors-wildcard-credentials",
                    "CORS allows wildcard origin with credentials",
                    host,
                    path,
                    Some(flow.id),
                    "Access-Control-Allow-Origin: * paired with Access-Control-Allow-Credentials: true indicates a permissive CORS policy.",
                    format!("ACAO: {acao}, ACAC: true"),
                );
            } else if let Some(origin) = req.header("origin") {
                if !origin.is_empty() && origin != "null" && acao.trim().eq_ignore_ascii_case(origin.trim()) && acac {
                    self.push(
                        &mut out,
                        format!("cors-reflect:{host}:{path}"),
                        Severity::Medium,
                        "cors-origin-reflected",
                        "CORS reflects request Origin with credentials",
                        host,
                        path,
                        Some(flow.id),
                        "Verify whether Origin is strictly allowlisted; arbitrary Origin reflection with credentials exposes authenticated responses cross-origin.",
                        format!("Origin: {origin} -> ACAO: {acao}"),
                    );
                }
            }
        }

        // 3. Cookie security attributes
        for (name, val) in &resp.headers {
            if !name.eq_ignore_ascii_case("set-cookie") {
                continue;
            }
            let lower = val.to_ascii_lowercase();
            let cookie_name = val.split('=').next().unwrap_or("cookie").trim();
            let looks_session = {
                let cn = cookie_name.to_ascii_lowercase();
                cn.contains("sess") || cn.contains("auth") || cn.contains("token") || cn.contains("sid") || cn.contains("jwt")
            };
            let sev = if looks_session { Severity::Low } else { Severity::Info };
            if !lower.contains("httponly") {
                self.push(
                    &mut out,
                    format!("cookie-httponly:{host}:{cookie_name}"),
                    sev,
                    "cookie-missing-httponly",
                    format!("Cookie `{cookie_name}` missing HttpOnly flag"),
                    host,
                    path,
                    Some(flow.id),
                    "Cookies without HttpOnly are readable by JavaScript (increasing impact of XSS).",
                    val.chars().take(120).collect(),
                );
            }
            if req.is_tls() && !lower.contains("secure") {
                self.push(
                    &mut out,
                    format!("cookie-secure:{host}:{cookie_name}"),
                    sev,
                    "cookie-missing-secure",
                    format!("Cookie `{cookie_name}` missing Secure flag on HTTPS"),
                    host,
                    path,
                    Some(flow.id),
                    "Cookies without Secure may be sent over unencrypted HTTP requests to the same host.",
                    val.chars().take(120).collect(),
                );
            }
            if !lower.contains("samesite") {
                self.push(
                    &mut out,
                    format!("cookie-samesite:{host}:{cookie_name}"),
                    Severity::Info,
                    "cookie-missing-samesite",
                    format!("Cookie `{cookie_name}` missing SameSite attribute"),
                    host,
                    path,
                    Some(flow.id),
                    "Explicitly setting SameSite=Lax or Strict helps defend against CSRF.",
                    val.chars().take(120).collect(),
                );
            }
        }

        // 4. Security headers on HTML responses
        if resp.mime_kind() == "HTML" && resp.status < 400 {
            if resp.header("content-security-policy").is_none() {
                self.push(
                    &mut out,
                    format!("missing-csp:{host}"),
                    Severity::Info,
                    "missing-csp",
                    "Missing Content-Security-Policy header",
                    host,
                    path,
                    Some(flow.id),
                    "No Content-Security-Policy header was present on this HTML document.",
                    format!("{} {path}", resp.status),
                );
            }
            if resp.header("x-frame-options").is_none()
                && !resp
                    .header("content-security-policy")
                    .map(|c| c.to_ascii_lowercase().contains("frame-ancestors"))
                    .unwrap_or(false)
            {
                self.push(
                    &mut out,
                    format!("missing-xfo:{host}"),
                    Severity::Low,
                    "clickjacking-header-missing",
                    "Missing anti-clickjacking header (X-Frame-Options / frame-ancestors)",
                    host,
                    path,
                    Some(flow.id),
                    "Without X-Frame-Options or CSP frame-ancestors, the page may be embeddable in third-party iframes.",
                    format!("{} {path}", resp.status),
                );
            }
            if req.is_tls() && resp.header("strict-transport-security").is_none() {
                self.push(
                    &mut out,
                    format!("missing-hsts:{host}"),
                    Severity::Info,
                    "missing-hsts",
                    "Missing Strict-Transport-Security (HSTS) header",
                    host,
                    path,
                    Some(flow.id),
                    "HTTPS responses without HSTS allow initial plaintext connections before redirect.",
                    format!("https://{host}"),
                );
            }
        }

        if resp.header("x-content-type-options").is_none() && matches!(resp.mime_kind(), "HTML" | "JSON" | "script") {
            self.push(
                &mut out,
                format!("missing-nosniff:{host}"),
                Severity::Info,
                "missing-x-content-type-options",
                "Missing X-Content-Type-Options: nosniff",
                host,
                path,
                Some(flow.id),
                "Browsers may MIME-sniff responses without X-Content-Type-Options: nosniff.",
                resp.mime().unwrap_or_default(),
            );
        }

        // 5. Technology / server banner disclosure
        for hdr in ["x-powered-by", "x-aspnet-version", "server"] {
            if let Some(val) = resp.header(hdr) {
                if val.chars().any(|c| c.is_ascii_digit()) {
                    self.push(
                        &mut out,
                        format!("banner:{host}:{hdr}:{val}"),
                        Severity::Info,
                        "version-disclosure",
                        format!("Version banner disclosed in `{hdr}` header"),
                        host,
                        path,
                        Some(flow.id),
                        "Detailed server or runtime versions assist fingerprinting.",
                        format!("{hdr}: {val}"),
                    );
                }
            }
        }

        // 6. Open redirect candidate (query URL reflected in Location header)
        if (300..400).contains(&resp.status) {
            if let Some(loc) = resp.header("location") {
                if let Some(q) = req.query() {
                    for (k, v) in crate::codec::parse_query(q) {
                        if (v.starts_with("http://") || v.starts_with("https://") || v.starts_with("//"))
                            && loc.contains(&v)
                        {
                            self.push(
                                &mut out,
                                format!("open-redirect:{host}:{path}:{k}"),
                                Severity::Medium,
                                "open-redirect-candidate",
                                format!("Query parameter `{k}` reflected in Location redirect"),
                                host,
                                path,
                                Some(flow.id),
                                "Server redirected to a URL supplied in a query parameter; verify destination allowlisting.",
                                format!("{k}={v} -> Location: {loc}"),
                            );
                        }
                    }
                }
            }
        }

        // 7. Body inspection for text-like responses (up to 512 KiB)
        if matches!(resp.mime_kind(), "HTML" | "JSON" | "script" | "XML" | "text" | "") {
            let decoded = resp.decoded_body();
            let slice = &decoded[..decoded.len().min(512 * 1024)];
            if !slice.is_empty() {
                let text = String::from_utf8_lossy(slice);
                self.scan_body(&mut out, host, path, flow.id, req.is_tls(), resp.mime_kind(), &text);
            }
        }

        out
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_body(
        &self,
        out: &mut Vec<Finding>,
        host: &str,
        path: &str,
        flow_id: i64,
        is_tls: bool,
        mime_kind: &str,
        text: &str,
    ) {
        static RULES: std::sync::OnceLock<Vec<(&'static str, Severity, &'static str, &'static str, Regex)>> =
            std::sync::OnceLock::new();
        let rules = RULES.get_or_init(|| {
            vec![
                (
                    "aws-access-key",
                    Severity::High,
                    "Hardcoded AWS Access Key ID in response",
                    "Detected an AKIA/ASIA AWS access key identifier in response body.",
                    Regex::new(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b").unwrap(),
                ),
                (
                    "private-key-material",
                    Severity::Critical,
                    "Private key material exposed in response",
                    "PEM private key block appeared in HTTP response.",
                    Regex::new(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----").unwrap(),
                ),
                (
                    "sql-error-disclosure",
                    Severity::Medium,
                    "Database error message disclosed",
                    "SQL syntax or driver error string detected in response.",
                    Regex::new(r"(?i)(?:SQL syntax.*MySQL|Warning.*mysqli?_|PostgreSQL.*ERROR|SQLite\.Exception|ORA-\d{5}|Unclosed quotation mark after the character string)").unwrap(),
                ),
                (
                    "stack-trace-disclosure",
                    Severity::Low,
                    "Application stack trace / debug error disclosed",
                    "Unhandled exception or stack trace markers detected in response.",
                    Regex::new(r"(?:Traceback \(most recent call last\):|at [a-zA-Z0-9_$.]+\([A-Za-z0-9_]+\.(?:java|cs|js|ts):\d+\)|Fatal error: Uncaught )").unwrap(),
                ),
            ]
        });

        for (rule, sev, title, detail, rx) in rules {
            if let Some(m) = rx.find(text) {
                self.push(
                    out,
                    format!("body:{rule}:{host}:{path}"),
                    *sev,
                    rule,
                    title.to_string(),
                    host,
                    path,
                    Some(flow_id),
                    detail,
                    m.as_str().chars().take(120).collect(),
                );
            }
        }

        if is_tls && mime_kind == "HTML" {
            static MIXED_RX: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
            let mixed = MIXED_RX.get_or_init(|| Regex::new(r#"(?i)<(?:script|iframe)[^>]+src=["']http://[^"']+"#).unwrap());
            if let Some(m) = mixed.find(text) {
                self.push(
                    out,
                    format!("mixed-content:{host}:{path}"),
                    Severity::Medium,
                    "mixed-active-content",
                    "Active mixed content (http:// script/iframe on HTTPS page)",
                    host,
                    path,
                    Some(flow_id),
                    "Loading scripts or iframes over plain HTTP on an HTTPS page allows network tampering.",
                    m.as_str().chars().take(120).collect(),
                );
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn push(
        &self,
        out: &mut Vec<Finding>,
        dedup_key: String,
        severity: Severity,
        rule: &str,
        title: impl Into<String>,
        host: &str,
        path: &str,
        flow_id: Option<i64>,
        detail: &str,
        evidence: String,
    ) {
        if !self.seen.lock().insert(dedup_key) {
            return;
        }
        out.push(Finding {
            id: 0,
            ts: now(),
            severity,
            rule: rule.to_string(),
            title: title.into(),
            host: host.to_string(),
            path: path.to_string(),
            flow_id,
            detail: detail.to_string(),
            evidence,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{HttpRequest, HttpResponse};

    #[test]
    fn detects_cors_cookie_and_secret() {
        let scanner = PassiveScanner::new();
        let flow = Flow {
            id: 42,
            request: HttpRequest {
                scheme: "https".into(),
                host: "api.example.com".into(),
                port: 443,
                method: "GET".into(),
                path: "/v1/me?token=secret123".into(),
                ..Default::default()
            },
            response: Some(HttpResponse {
                status: 200,
                reason: "OK".into(),
                http_version: "HTTP/1.1".into(),
                headers: vec![
                    ("Access-Control-Allow-Origin".into(), "*".into()),
                    ("Access-Control-Allow-Credentials".into(), "true".into()),
                    ("Set-Cookie".into(), "session_id=abc".into()),
                    ("Content-Type".into(), "application/json".into()),
                ],
                body: b"{\"aws\":\"AKIAIOSFODNN7EXAMPLE\"}".to_vec(),
            }),
            ..Default::default()
        };
        let findings = scanner.scan(&flow);
        let rules: Vec<&str> = findings.iter().map(|f| f.rule.as_str()).collect();
        assert!(rules.contains(&"sensitive-query-param"));
        assert!(rules.contains(&"cors-wildcard-credentials"));
        assert!(rules.contains(&"cookie-missing-httponly"));
        assert!(rules.contains(&"cookie-missing-secure"));
        assert!(rules.contains(&"aws-access-key"));
        // Deduplication ensures repeated identical flow does not emit duplicates.
        assert!(scanner.scan(&flow).is_empty());
    }
}
