//! Request transformation & code-export utilities powering Vexor's right-click
//! context menus in HTTP History, Repeater, and Inspectors.

use vexor_core::codec::{parse_query, pretty_json, url_encode};
use vexor_core::http_raw::{parse_request, Target};
use vexor_core::model::{header_remove, header_set, HttpRequest};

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
