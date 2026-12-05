//! Request transformation, code-export, HAR export, cURL import, and structured
//! HTTP inspection utilities powering Vexor's UI.

use vexor_core::codec::{b64_encode, jwt_decode, parse_query, pretty_json, url_encode};
use vexor_core::http_raw::{parse_request, Target};
use vexor_core::model::{header_remove, header_set, Flow, HttpRequest};

/// Generates a clean Python `requests` snippet for an `HttpRequest`.
pub fn to_python_requests(req: &HttpRequest) -> String {
    let mut out = String::from("import requests\n\n");
    out.push_str(&format!("url = {:?}\n", req.url()));
    out.push_str("headers = {\n");
    for (k, v) in &req.headers {
        if k.eq_ignore_ascii_case("content-length") || k.eq_ignore_ascii_case("host") {
            continue;
        }
        out.push_str(&format!("    {k:?}: {v:?},\n"));
    }
    out.push_str("}\n");
    let method = req.method.to_ascii_lowercase();
    if req.body.is_empty() {
        out.push_str(&format!("resp = requests.{method}(url, headers=headers, verify=False)\n"));
    } else {
        let body = String::from_utf8_lossy(&req.decoded_body()).to_string();
        out.push_str(&format!("data = {body:?}\n"));
        out.push_str(&format!("resp = requests.{method}(url, headers=headers, data=data, verify=False)\n"));
    }
    out.push_str("print(resp.status_code, resp.text[:500])\n");
    out
}

/// Generates a JavaScript `fetch(...)` snippet for an `HttpRequest`.
pub fn to_js_fetch(req: &HttpRequest) -> String {
    let mut hdrs = serde_json::Map::new();
    for (k, v) in &req.headers {
        if k.eq_ignore_ascii_case("content-length") || k.eq_ignore_ascii_case("host") {
            continue;
        }
        hdrs.insert(k.clone(), serde_json::Value::String(v.clone()));
    }
    let hdrs_json = serde_json::to_string_pretty(&hdrs).unwrap_or_else(|_| "{}".into());
    if req.body.is_empty() {
        format!(
            "fetch({:?}, {{\n  method: {:?},\n  headers: {hdrs_json}\n}}).then(r => r.text()).then(console.log);",
            req.url(),
            req.method
        )
    } else {
        let body = String::from_utf8_lossy(&req.decoded_body()).to_string();
        format!(
            "fetch({:?}, {{\n  method: {:?},\n  headers: {hdrs_json},\n  body: {body:?}\n}}).then(r => r.text()).then(console.log);",
            req.url(),
            req.method
        )
    }
}

/// Burp-style "Change request method": converts GET <-> POST while migrating
/// query parameters <-> `application/x-www-form-urlencoded` body.
pub fn toggle_get_post(raw: &str, target: &Target) -> Option<String> {
    let mut req = parse_request(raw.as_bytes(), target).ok()?;
    if req.method.eq_ignore_ascii_case("GET") {
        req.method = "POST".into();
        if let Some((path_only, query)) = req.path.split_once('?') {
            req.body = query.as_bytes().to_vec();
            req.path = path_only.to_string();
            header_set(&mut req.headers, "Content-Type", "application/x-www-form-urlencoded");
            header_set(&mut req.headers, "Content-Length", &req.body.len().to_string());
        } else if req.header("content-type").is_none() {
            header_set(&mut req.headers, "Content-Type", "application/x-www-form-urlencoded");
        }
    } else {
        req.method = "GET".into();
        if !req.body.is_empty() {
            let body_str = String::from_utf8_lossy(&req.decoded_body()).trim().to_string();
            if !body_str.is_empty() && !body_str.starts_with('{') && !body_str.starts_with('[') {
                if req.path.contains('?') {
                    req.path.push('&');
                } else {
                    req.path.push('?');
                }
                req.path.push_str(&body_str);
            }
            req.body.clear();
        }
        header_remove(&mut req.headers, "content-type");
        header_remove(&mut req.headers, "content-length");
    }
    Some(String::from_utf8_lossy(&req.to_raw()).to_string())
}

/// Converts request body between `application/x-www-form-urlencoded` and JSON.
pub fn toggle_body_form_json(raw: &str, target: &Target) -> Option<String> {
    let mut req = parse_request(raw.as_bytes(), target).ok()?;
    let decoded = req.decoded_body();
    let text = String::from_utf8_lossy(&decoded).trim().to_string();

    if text.starts_with('{') {
        // JSON -> Form
        let val: serde_json::Value = serde_json::from_str(&text).ok()?;
        let obj = val.as_object()?;
        let pairs: Vec<String> = obj
            .iter()
            .map(|(k, v)| {
                let vs = match v {
                    serde_json::Value::String(s) => s.clone(),
                    other => other.to_string(),
                };
                format!("{}={}", url_encode(k), url_encode(&vs))
            })
            .collect();
        req.body = pairs.join("&").into_bytes();
        header_set(&mut req.headers, "Content-Type", "application/x-www-form-urlencoded");
        header_set(&mut req.headers, "Content-Length", &req.body.len().to_string());
    } else {
        // Form -> JSON
        let pairs = parse_query(&text);
        let mut map = serde_json::Map::new();
        for (k, v) in pairs {
            map.insert(k, serde_json::Value::String(v));
        }
        let json_str = serde_json::to_string_pretty(&serde_json::Value::Object(map)).ok()?;
        req.body = json_str.into_bytes();
        header_set(&mut req.headers, "Content-Type", "application/json");
        header_set(&mut req.headers, "Content-Length", &req.body.len().to_string());
    }
    Some(String::from_utf8_lossy(&req.to_raw()).to_string())
}

/// Pretty-prints a JSON body inside a raw HTTP request.
pub fn beautify_request_json(raw: &str, target: &Target) -> Option<String> {
    let mut req = parse_request(raw.as_bytes(), target).ok()?;
    let pretty = pretty_json(&req.decoded_body())?;
    req.body = pretty.into_bytes();
    header_set(&mut req.headers, "Content-Length", &req.body.len().to_string());
    Some(String::from_utf8_lossy(&req.to_raw()).to_string())
}

/// Removes specified headers (case-insensitive) from a raw HTTP request.
pub fn strip_headers(raw: &str, target: &Target, names: &[&str]) -> Option<String> {
    let mut req = parse_request(raw.as_bytes(), target).ok()?;
    for n in names {
        header_remove(&mut req.headers, n);
    }
    Some(String::from_utf8_lossy(&req.to_raw()).to_string())
}

/// Generates an HTTPie CLI snippet (`http METHOD URL ...`) for an `HttpRequest`.
pub fn to_httpie(req: &HttpRequest) -> String {
    let mut parts = vec!["http".to_string(), req.method.clone(), format!("{:?}", req.url())];
    for (k, v) in &req.headers {
        if k.eq_ignore_ascii_case("content-length") || k.eq_ignore_ascii_case("host") {
            continue;
        }
        parts.push(format!("{:?}", format!("{k}:{v}")));
    }
    let mut out = parts.join(" \\\n  ");
    if !req.body.is_empty() {
        let body = String::from_utf8_lossy(&req.decoded_body()).to_string();
        out = format!("printf %s {:?} | {out}", body);
    }
    out
}

/// Tokenizes a shell command line (handling single quotes, double quotes, and backslash escapes).
fn split_shell_words(input: &str) -> Vec<String> {
    let normalized = input.replace("\\\r\n", " ").replace("\\\n", " ");
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escape = false;
    let mut has_token = false;

    for ch in normalized.chars() {
        if escape {
            cur.push(ch);
            escape = false;
            has_token = true;
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                cur.push(ch);
            }
            has_token = true;
            continue;
        }
        if in_double {
            match ch {
                '"' => in_double = false,
                '\\' => escape = true,
                _ => cur.push(ch),
            }
            has_token = true;
            continue;
        }
        match ch {
            '\'' => {
                in_single = true;
                has_token = true;
            }
            '"' => {
                in_double = true;
                has_token = true;
            }
            '\\' => {
                escape = true;
                has_token = true;
            }
            c if c.is_whitespace() => {
                if has_token {
                    tokens.push(std::mem::take(&mut cur));
                    has_token = false;
                }
            }
            _ => {
                cur.push(ch);
                has_token = true;
            }
        }
    }
    if has_token {
        tokens.push(cur);
    }
    tokens
}

/// Parses a `curl` command into a Vexor `Target` and raw HTTP/1.1 request string.
pub fn parse_curl(input: &str) -> Option<(Target, String)> {
    let words = split_shell_words(input.trim());
    if words.is_empty() {
        return None;
    }

    let mut idx = 0usize;
    if words[0].eq_ignore_ascii_case("curl") {
        idx = 1;
    }

    let mut method: Option<String> = None;
    let mut url: Option<String> = None;
    let mut headers: Vec<(String, String)> = Vec::new();
    let mut body_parts: Vec<String> = Vec::new();
    let mut cookies: Vec<String> = Vec::new();
    let mut user_agent: Option<String> = None;
    let mut basic_auth: Option<String> = None;

    while idx < words.len() {
        let tok = &words[idx];
        match tok.as_str() {
            "-X" | "--request" => {
                idx += 1;
                if let Some(m) = words.get(idx) {
                    method = Some(m.to_ascii_uppercase());
                }
            }
            "-H" | "--header" => {
                idx += 1;
                if let Some(h) = words.get(idx) {
                    if let Some((k, v)) = h.split_once(':') {
                        headers.push((k.trim().to_string(), v.trim().to_string()));
                    }
                }
            }
            "-d" | "--data" | "--data-raw" | "--data-binary" | "--data-ascii" | "--data-urlencode" => {
                idx += 1;
                if let Some(d) = words.get(idx) {
                    body_parts.push(d.clone());
                }
            }
            "-b" | "--cookie" => {
                idx += 1;
                if let Some(c) = words.get(idx) {
                    cookies.push(c.clone());
                }
            }
            "-A" | "--user-agent" => {
                idx += 1;
                if let Some(ua) = words.get(idx) {
                    user_agent = Some(ua.clone());
                }
            }
            "-u" | "--user" => {
                idx += 1;
                if let Some(u) = words.get(idx) {
                    basic_auth = Some(u.clone());
                }
            }
            "--url" => {
                idx += 1;
                if let Some(u) = words.get(idx) {
                    url = Some(u.clone());
                }
            }
            "-I" | "--head" => {
                method = Some("HEAD".into());
            }
            "-G" | "--get" => {
                method = Some("GET".into());
            }
            "-k" | "--insecure" | "-i" | "--include" | "-s" | "--silent" | "-S" | "--show-error"
            | "-L" | "--location" | "-v" | "--verbose" | "--compressed" | "--http1.1" | "--http2" => {}
            "-x" | "--proxy" | "-o" | "--output" | "-m" | "--max-time" | "--connect-timeout" => {
                idx += 1; // skip value
            }
            other if other.starts_with("http://") || other.starts_with("https://") => {
                url = Some(other.to_string());
            }
            other if !other.starts_with('-') && url.is_none() && other.contains('.') => {
                url = Some(format!("https://{other}"));
            }
            _ => {}
        }
        idx += 1;
    }

    let raw_url = url?;
    let (tls, rest) = if let Some(r) = raw_url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = raw_url.strip_prefix("http://") {
        (false, r)
    } else {
        (true, raw_url.as_str())
    };

    let (authority, path_raw) = match rest.find('/') {
        Some(pos) => (&rest[..pos], &rest[pos..]),
        None => (rest, "/"),
    };
    let (host, port) = if let Some((h, p)) = authority.rsplit_once(':') {
        if let Ok(port_num) = p.parse::<u16>() {
            (h.to_string(), port_num)
        } else {
            (authority.to_string(), if tls { 443 } else { 80 })
        }
    } else {
        (authority.to_string(), if tls { 443 } else { 80 })
    };
    if host.is_empty() {
        return None;
    }

    let body = body_parts.join("&");
    let final_method = method.unwrap_or_else(|| if body.is_empty() { "GET".into() } else { "POST".into() });
    let mut path = path_raw.to_string();
    let mut final_body = body;
    if final_method == "GET" && !final_body.is_empty() {
        if path.contains('?') {
            path.push('&');
        } else {
            path.push('?');
        }
        path.push_str(&final_body);
        final_body.clear();
    }

    let has_header = |hdrs: &[(String, String)], name: &str| {
        hdrs.iter().any(|(k, _)| k.eq_ignore_ascii_case(name))
    };

    let host_header = if (tls && port == 443) || (!tls && port == 80) {
        host.clone()
    } else {
        format!("{host}:{port}")
    };
    if !has_header(&headers, "host") {
        headers.insert(0, ("Host".into(), host_header));
    }
    if let Some(ua) = user_agent {
        if !has_header(&headers, "user-agent") {
            headers.push(("User-Agent".into(), ua));
        }
    }
    if !cookies.is_empty() && !has_header(&headers, "cookie") {
        headers.push(("Cookie".into(), cookies.join("; ")));
    }
    if let Some(auth) = basic_auth {
        if !has_header(&headers, "authorization") {
            headers.push(("Authorization".into(), format!("Basic {}", b64_encode(auth.as_bytes()))));
        }
    }
    if !final_body.is_empty() {
        if !has_header(&headers, "content-type") {
            let ct = if final_body.trim_start().starts_with('{') || final_body.trim_start().starts_with('[') {
                "application/json"
            } else {
                "application/x-www-form-urlencoded"
            };
            headers.push(("Content-Type".into(), ct.into()));
        }
        header_set(&mut headers, "Content-Length", &final_body.len().to_string());
    }

    let mut raw = format!("{final_method} {path} HTTP/1.1\r\n");
    for (k, v) in &headers {
        raw.push_str(&format!("{k}: {v}\r\n"));
    }
    raw.push_str("\r\n");
    raw.push_str(&final_body);

    Some((Target::new(host, port, tls), raw))
}

/// Automatically wraps query string values, URL-encoded body values, and JSON leaf
/// values with Intruder `§...§` payload markers.
pub fn auto_mark_intruder_params(raw: &str) -> String {
    let cleaned = raw.replace('§', "");
    let sep = if cleaned.contains("\r\n\r\n") {
        "\r\n\r\n"
    } else if cleaned.contains("\n\n") {
        "\n\n"
    } else {
        ""
    };
    let (head, body) = if sep.is_empty() {
        (cleaned.as_str(), "")
    } else {
        cleaned.split_once(sep).unwrap_or((cleaned.as_str(), ""))
    };

    let line_sep = if head.contains("\r\n") { "\r\n" } else { "\n" };
    let mut head_lines: Vec<String> = head.split(line_sep).map(|s| s.to_string()).collect();

    // Mark query parameters in request line
    if let Some(first) = head_lines.first_mut() {
        let parts: Vec<&str> = first.splitn(3, ' ').collect();
        if parts.len() == 3 {
            if let Some((path_only, query)) = parts[1].split_once('?') {
                let marked_q: Vec<String> = query
                    .split('&')
                    .map(|kv| {
                        if let Some((k, v)) = kv.split_once('=') {
                            format!("{k}=§{v}§")
                        } else {
                            kv.to_string()
                        }
                    })
                    .collect();
                *first = format!("{} {}?{} {}", parts[0], path_only, marked_q.join("&"), parts[2]);
            }
        }
    }

    // Mark body parameters (JSON or form-urlencoded)
    let marked_body = if body.trim().is_empty() {
        body.to_string()
    } else if body.trim_start().starts_with('{') {
        let re = regex::Regex::new(r#"("[^"]+"\s*:\s*)("([^"\\]|\\.)*"|-?\d+(?:\.\d+)?|true|false)"#).unwrap();
        re.replace_all(body, |caps: &regex::Captures| {
            let prefix = &caps[1];
            let val = &caps[2];
            if val.starts_with('"') && val.ends_with('"') && val.len() >= 2 {
                format!("{prefix}\"§{}§\"", &val[1..val.len() - 1])
            } else {
                format!("{prefix}§{val}§")
            }
        })
        .into_owned()
    } else if body.contains('=') && !body.contains('\n') {
        body.split('&')
            .map(|kv| {
                if let Some((k, v)) = kv.split_once('=') {
                    format!("{k}=§{v}§")
                } else {
                    kv.to_string()
                }
            })
            .collect::<Vec<_>>()
            .join("&")
    } else {
        body.to_string()
    };

    if sep.is_empty() {
        head_lines.join(line_sep)
    } else {
        format!("{}{sep}{marked_body}", head_lines.join(line_sep))
    }
}

/// Exports captured Vexor flows to a standard HAR 1.2 JSON document.
pub fn flows_to_har(flows: &[Flow]) -> anyhow::Result<String> {
    let entries: Vec<serde_json::Value> = flows
        .iter()
        .map(|f| {
            let started = chrono::DateTime::from_timestamp_micros((f.ts * 1e6).round() as i64)
                .ok_or_else(|| anyhow::anyhow!("Invalid timestamp for flow #{}", f.id))?;
            let req_headers: Vec<serde_json::Value> = f
                .request
                .headers
                .iter()
                .map(|(k, v)| serde_json::json!({ "name": k, "value": v }))
                .collect();
            let query_string: Vec<serde_json::Value> = f
                .request
                .query_params()
                .into_iter()
                .map(|(k, v)| serde_json::json!({ "name": k, "value": v }))
                .collect();
            let req_body = String::from_utf8_lossy(&f.request.decoded_body()).into_owned();
            let req_mime = f
                .request
                .header("content-type")
                .unwrap_or("application/octet-stream");

            let resp_val = if let Some(r) = &f.response {
                let resp_headers: Vec<serde_json::Value> = r
                    .headers
                    .iter()
                    .map(|(k, v)| serde_json::json!({ "name": k, "value": v }))
                    .collect();
                let resp_body = String::from_utf8_lossy(&r.decoded_body()).into_owned();
                let resp_mime = r.header("content-type").unwrap_or("application/octet-stream");
                serde_json::json!({
                    "status": r.status,
                    "statusText": r.reason,
                    "httpVersion": r.http_version,
                    "headers": resp_headers,
                    "cookies": [],
                    "content": {
                        "size": r.body.len(),
                        "mimeType": resp_mime,
                        "text": resp_body
                    },
                    "redirectURL": r.header("location").unwrap_or(""),
                    "headersSize": -1,
                    "bodySize": r.body.len()
                })
            } else {
                serde_json::json!({
                    "status": 0,
                    "statusText": "",
                    "httpVersion": "HTTP/1.1",
                    "headers": [],
                    "cookies": [],
                    "content": { "size": 0, "mimeType": "", "text": "" },
                    "redirectURL": "",
                    "headersSize": -1,
                    "bodySize": 0
                })
            };

            let mut req_obj = serde_json::json!({
                "method": f.request.method,
                "url": f.request.url(),
                "httpVersion": f.request.http_version,
                "headers": req_headers,
                "queryString": query_string,
                "cookies": [],
                "headersSize": -1,
                "bodySize": f.request.body.len()
            });
            if !f.request.body.is_empty() {
                req_obj["postData"] = serde_json::json!({
                    "mimeType": req_mime,
                    "text": req_body
                });
            }

            Ok(serde_json::json!({
                "startedDateTime": started,
                "time": f.duration_ms.unwrap_or(0.0),
                "request": req_obj,
                "response": resp_val,
                "cache": {},
                "timings": { "send": 0, "wait": f.duration_ms.unwrap_or(0.0), "receive": 0 },
                "comment": format!("vexor_flow_id={}", f.id)
            }))
        })
        .collect::<anyhow::Result<_>>()?;

    let har = serde_json::json!({
        "log": {
            "version": "1.2",
            "creator": {
                "name": "Vexor Proxy",
                "version": env!("CARGO_PKG_VERSION")
            },
            "entries": entries
        }
    });
    Ok(serde_json::to_string_pretty(&har)?)
}

#[derive(Clone, Debug)]
pub struct SetCookieInfo {
    pub name: String,
    pub value: String,
    pub http_only: bool,
    pub secure: bool,
    pub same_site: Option<String>,
    pub path: Option<String>,
    pub domain: Option<String>,
}

#[derive(Clone, Debug)]
pub struct DetectedJwt {
    pub source: String,
    pub raw: String,
    pub decoded: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeaderAuditLevel {
    Good,
    Warn,
    Missing,
}

#[derive(Clone, Debug)]
pub struct HeaderAuditItem {
    pub name: &'static str,
    pub value: Option<String>,
    pub level: HeaderAuditLevel,
    pub note: &'static str,
}

#[derive(Clone, Debug, Default)]
pub struct FlowInspection {
    pub request_cookies: Vec<(String, String)>,
    pub set_cookies: Vec<SetCookieInfo>,
    pub jwts: Vec<DetectedJwt>,
    pub header_checks: Vec<HeaderAuditItem>,
}

/// Parses cookies, JWT tokens, and response HTTP security headers from a captured flow.
pub fn inspect_flow(flow: &Flow) -> FlowInspection {
    let mut out = FlowInspection::default();

    // 1. Request cookies
    for (k, v) in &flow.request.headers {
        if k.eq_ignore_ascii_case("cookie") {
            for pair in v.split(';') {
                let pair = pair.trim();
                if pair.is_empty() {
                    continue;
                }
                let (ck, cv) = pair.split_once('=').unwrap_or((pair, ""));
                let name = ck.trim().to_string();
                let val = cv.trim().to_string();
                if let Some(decoded) = maybe_decode_jwt(&val) {
                    out.jwts.push(DetectedJwt {
                        source: format!("Request Cookie: {name}"),
                        raw: val.clone(),
                        decoded,
                    });
                }
                out.request_cookies.push((name, val));
            }
        } else if k.eq_ignore_ascii_case("authorization") || k.to_ascii_lowercase().contains("token") {
            let candidate = v.strip_prefix("Bearer ").or_else(|| v.strip_prefix("bearer ")).unwrap_or(v).trim();
            if let Some(decoded) = maybe_decode_jwt(candidate) {
                out.jwts.push(DetectedJwt {
                    source: format!("Request Header: {k}"),
                    raw: candidate.to_string(),
                    decoded,
                });
            }
        }
    }

    // 2. Response Set-Cookie + Security Headers
    if let Some(resp) = &flow.response {
        for (k, v) in &resp.headers {
            if k.eq_ignore_ascii_case("set-cookie") {
                let mut parts = v.split(';').map(str::trim);
                if let Some(first) = parts.next() {
                    let (name, val) = first.split_once('=').unwrap_or((first, ""));
                    let mut info = SetCookieInfo {
                        name: name.trim().to_string(),
                        value: val.trim().to_string(),
                        http_only: false,
                        secure: false,
                        same_site: None,
                        path: None,
                        domain: None,
                    };
                    for attr in parts {
                        let lower = attr.to_ascii_lowercase();
                        if lower == "httponly" {
                            info.http_only = true;
                        } else if lower == "secure" {
                            info.secure = true;
                        } else if let Some((ak, av)) = attr.split_once('=') {
                            match ak.trim().to_ascii_lowercase().as_str() {
                                "samesite" => info.same_site = Some(av.trim().to_string()),
                                "path" => info.path = Some(av.trim().to_string()),
                                "domain" => info.domain = Some(av.trim().to_string()),
                                _ => {}
                            }
                        }
                    }
                    if let Some(decoded) = maybe_decode_jwt(&info.value) {
                        out.jwts.push(DetectedJwt {
                            source: format!("Response Set-Cookie: {}", info.name),
                            raw: info.value.clone(),
                            decoded,
                        });
                    }
                    out.set_cookies.push(info);
                }
            }
        }

        let checks: [(&'static str, &'static str); 7] = [
            ("Content-Security-Policy", "Mitigates XSS and script injection"),
            ("Strict-Transport-Security", "Enforces HTTPS transport"),
            ("X-Frame-Options", "Protects against clickjacking"),
            ("X-Content-Type-Options", "Prevents MIME sniffing"),
            ("Referrer-Policy", "Controls referrer leakage"),
            ("Permissions-Policy", "Restricts browser APIs"),
            ("Access-Control-Allow-Origin", "CORS origin policy"),
        ];

        for (hdr_name, note) in checks {
            let val = resp.header(&hdr_name.to_ascii_lowercase()).map(str::to_string);
            let level = match (&val, hdr_name) {
                (Some(v), "Access-Control-Allow-Origin") if v.trim() == "*" => HeaderAuditLevel::Warn,
                (Some(v), "Content-Security-Policy") if v.contains("unsafe-inline") || v.contains("unsafe-eval") => {
                    HeaderAuditLevel::Warn
                }
                (Some(_), _) => HeaderAuditLevel::Good,
                (None, "Access-Control-Allow-Origin") => HeaderAuditLevel::Good,
                (None, _) => HeaderAuditLevel::Missing,
            };
            out.header_checks.push(HeaderAuditItem {
                name: hdr_name,
                value: val,
                level,
                note,
            });
        }
    }

    out
}

fn maybe_decode_jwt(token: &str) -> Option<String> {
    if token.starts_with("eyJ") && token.matches('.').count() >= 2 {
        jwt_decode(token)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_curl_command_into_target_and_raw_request() {
        let cmd = r#"curl -X POST 'https://api.example.com:8443/v1/login?ref=home' \
            -H 'Content-Type: application/json' \
            -H 'X-Test: 1' \
            -b 'sid=abc123' \
            --data-raw '{"user":"alice"}'"#;
        let (target, raw) = parse_curl(cmd).expect("curl should parse");
        assert_eq!(target.host, "api.example.com");
        assert_eq!(target.port, 8443);
        assert!(target.tls);
        assert!(raw.starts_with("POST /v1/login?ref=home HTTP/1.1\r\n"));
        assert!(raw.contains("Cookie: sid=abc123\r\n"));
        assert!(raw.contains("X-Test: 1\r\n"));
        assert!(raw.ends_with("{\"user\":\"alice\"}"));
    }

    #[test]
    fn auto_marks_query_and_json_intruder_positions() {
        let raw = "POST /items?id=42&sort=asc HTTP/1.1\r\nHost: example.com\r\nContent-Type: application/json\r\n\r\n{\"name\":\"alice\",\"role\":1}";
        let marked = auto_mark_intruder_params(raw);
        assert!(marked.contains("POST /items?id=§42§&sort=§asc§ HTTP/1.1"));
        assert!(marked.contains("\"name\":\"§alice§\""));
        assert!(marked.contains("\"role\":§1§"));
    }

    #[test]
    fn exports_valid_har_1_2() {
        let req = HttpRequest {
            method: "GET".into(),
            scheme: "https".into(),
            host: "example.com".into(),
            port: 443,
            path: "/api/me?a=1".into(),
            http_version: "HTTP/1.1".into(),
            ..Default::default()
        };
        let flow = Flow {
            id: 7,
            ts: 1_735_689_600.125,
            duration_ms: Some(12.5),
            request: req,
            ..Default::default()
        };
        let har_str = flows_to_har(&[flow]).unwrap();
        let val: serde_json::Value = serde_json::from_str(&har_str).expect("valid HAR json");
        assert_eq!(val["log"]["version"], "1.2");
        assert_eq!(val["log"]["entries"].as_array().unwrap().len(), 1);
        assert_eq!(val["log"]["entries"][0]["request"]["method"], "GET");
        let start = val["log"]["entries"][0]["startedDateTime"].as_str().unwrap();
        assert_eq!(chrono::DateTime::parse_from_rfc3339(start).unwrap().timestamp_millis(), 1_735_689_600_125);
    }
}
