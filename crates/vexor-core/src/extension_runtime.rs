//! Sandboxed QuickJS callbacks for Vexor extensions.
//!
//! JavaScript is deliberately synchronous and stateless between callbacks. The
//! runner owns all I/O and passes serializable state back to the extension.

use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Result};
use rquickjs::{Context, Runtime};
use serde_json::Value;

const MEMORY_LIMIT: usize = 24 * 1024 * 1024;
const STACK_LIMIT: usize = 512 * 1024;
const TIME_LIMIT: Duration = Duration::from_millis(750);

/// Built-in helper standard library injected as `globalThis.vexor` in every extension runtime.
/// Gives extensions Burp Montoya-style HTTP, encoding, and header manipulation utilities out of the box.
const VEXOR_STDLIB_JS: &str = r#"
(() => {
  const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  function toUtf8Bytes(str) {
    const out = [];
    const s = String(str ?? "");
    for (let i = 0; i < s.length; i++) {
      let c = s.charCodeAt(i);
      if (c < 0x80) out.push(c);
      else if (c < 0x800) out.push(0xc0 | (c >> 6), 0x80 | (c & 0x3f));
      else if (c >= 0xd800 && c <= 0xdbff && i + 1 < s.length) {
        const c2 = s.charCodeAt(++i);
        const cp = 0x10000 + ((c - 0xd800) << 10) + (c2 - 0xdc00);
        out.push(0xf0 | (cp >> 18), 0x80 | ((cp >> 12) & 0x3f), 0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f));
      } else {
        out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 0x3f), 0x80 | (c & 0x3f));
      }
    }
    return out;
  }
  function fromUtf8Bytes(bytes) {
    let out = "";
    for (let i = 0; i < bytes.length; ) {
      const b0 = bytes[i++];
      if (b0 < 0x80) out += String.fromCharCode(b0);
      else if ((b0 & 0xe0) === 0xc0 && i < bytes.length) {
        const b1 = bytes[i++];
        out += String.fromCharCode(((b0 & 0x1f) << 6) | (b1 & 0x3f));
      } else if ((b0 & 0xf0) === 0xe0 && i + 1 < bytes.length) {
        const b1 = bytes[i++], b2 = bytes[i++];
        out += String.fromCharCode(((b0 & 0x0f) << 12) | ((b1 & 0x3f) << 6) | (b2 & 0x3f));
      } else if ((b0 & 0xf8) === 0xf0 && i + 2 < bytes.length) {
        const b1 = bytes[i++], b2 = bytes[i++], b3 = bytes[i++];
        const cp = ((b0 & 0x07) << 18) | ((b1 & 0x3f) << 12) | ((b2 & 0x3f) << 6) | (b3 & 0x3f) - 0x10000;
        out += String.fromCharCode(0xd800 + (cp >> 10), 0xdc00 + (cp & 0x3ff));
      } else {
        out += "\ufffd";
      }
    }
    return out;
  }
  function base64Encode(str) {
    const bytes = toUtf8Bytes(str);
    let out = "";
    for (let i = 0; i < bytes.length; i += 3) {
      const b0 = bytes[i], b1 = i + 1 < bytes.length ? bytes[i + 1] : 0, b2 = i + 2 < bytes.length ? bytes[i + 2] : 0;
      const n = (b0 << 16) | (b1 << 8) | b2;
      out += B64[(n >> 18) & 63] + B64[(n >> 12) & 63] + (i + 1 < bytes.length ? B64[(n >> 6) & 63] : "=") + (i + 2 < bytes.length ? B64[n & 63] : "=");
    }
    return out;
  }
  function base64Decode(str) {
    const clean = String(str ?? "").replace(/[\s=]+/g, "");
    const bytes = [];
    for (let i = 0; i < clean.length; i += 4) {
      const a = B64.indexOf(clean[i]);
      const b = i + 1 < clean.length ? B64.indexOf(clean[i + 1]) : -1;
      const c = i + 2 < clean.length ? B64.indexOf(clean[i + 2]) : -1;
      const d = i + 3 < clean.length ? B64.indexOf(clean[i + 3]) : -1;
      if (a < 0 || b < 0) break;
      bytes.push((a << 2) | (b >> 4));
      if (c >= 0) bytes.push(((b & 15) << 4) | (c >> 2));
      if (d >= 0) bytes.push(((c & 3) << 6) | d);
    }
    return fromUtf8Bytes(bytes);
  }
  function base64UrlEncode(str) {
    return base64Encode(str).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  }
  function base64UrlDecode(str) {
    let s = String(str ?? "").replace(/-/g, "+").replace(/_/g, "/");
    while (s.length % 4) s += "=";
    return base64Decode(s);
  }
  function parseHttp(raw) {
    const text = String(raw ?? "");
    const sep = text.indexOf("\r\n\r\n") >= 0 ? "\r\n\r\n" : "\n\n";
    const idx = text.indexOf(sep);
    const head = idx >= 0 ? text.slice(0, idx) : text;
    const body = idx >= 0 ? text.slice(idx + sep.length) : "";
    const lines = head.split(/\r?\n/);
    const first = (lines.shift() || "").split(" ");
    const method = first[0] || "GET";
    const path = first[1] || "/";
    const version = first[2] || "HTTP/1.1";
    const headers = [];
    for (const line of lines) {
      const col = line.indexOf(":");
      if (col > 0) headers.push([line.slice(0, col).trim(), line.slice(col + 1).trim()]);
    }
    return { method, path, version, headers, body };
  }
  function buildHttp(req) {
    const method = req.method || "GET";
    const path = req.path || "/";
    const version = req.version || "HTTP/1.1";
    const headers = Array.isArray(req.headers) ? req.headers : [];
    const body = req.body != null ? String(req.body) : "";
    const lines = [`${method} ${path} ${version}`];
    for (const [k, v] of headers) lines.push(`${k}: ${v}`);
    return lines.join("\r\n") + "\r\n\r\n" + body;
  }
  function getHeader(headers, name) {
    if (!Array.isArray(headers)) return null;
    const lower = String(name || "").toLowerCase();
    for (const pair of headers) {
      if (Array.isArray(pair) && String(pair[0] || "").toLowerCase() === lower) return String(pair[1] ?? "");
    }
    return null;
  }
  function setHeader(raw, name, value) {
    const parsed = parseHttp(raw);
    const lower = String(name || "").toLowerCase();
    let replaced = false;
    parsed.headers = parsed.headers.map(([k, v]) => {
      if (k.toLowerCase() === lower) { replaced = true; return [name, String(value)]; }
      return [k, v];
    });
    if (!replaced) parsed.headers.push([name, String(value)]);
    return buildHttp(parsed);
  }
  function removeHeader(raw, name) {
    const parsed = parseHttp(raw);
    const lower = String(name || "").toLowerCase();
    parsed.headers = parsed.headers.filter(([k]) => k.toLowerCase() !== lower);
    return buildHttp(parsed);
  }
  function urlEncode(s) { return encodeURIComponent(String(s ?? "")); }
  function urlDecode(s) { try { return decodeURIComponent(String(s ?? "").replace(/\+/g, " ")); } catch (_) { return String(s ?? ""); } }
  function safeJson(s, fallback) { try { return JSON.parse(String(s)); } catch (_) { return fallback === undefined ? null : fallback; } }
  globalThis.vexor = Object.freeze({
    base64Encode,
    base64Decode,
    base64UrlEncode,
    base64UrlDecode,
    urlEncode,
    urlDecode,
    parseHttp,
    buildHttp,
    getHeader,
    setHeader,
    removeHeader,
    safeJson,
  });
})();
"#;

fn new_runtime(started: Instant) -> Result<Runtime> {
    let runtime = Runtime::new().map_err(|e| anyhow!("create QuickJS runtime: {e}"))?;
    runtime.set_memory_limit(MEMORY_LIMIT);
    runtime.set_max_stack_size(STACK_LIMIT);
    runtime.set_interrupt_handler(Some(Box::new(move || started.elapsed() > TIME_LIMIT)));
    Ok(runtime)
}

#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct ExtensionCapabilities {
    pub active_scanner: bool,
    pub custom_ui: bool,
    pub ui_actions: bool,
    pub on_flow: bool,
    pub context_menu: bool,
}

/// Parses an extension, verifies its public contract, and reports its implemented JS capabilities.
pub fn inspect_capabilities(source: &str) -> Result<ExtensionCapabilities> {
    let runtime = new_runtime(Instant::now())?;
    let context = Context::full(&runtime).map_err(|e| anyhow!("create QuickJS context: {e}"))?;
    context.with(|ctx| {
        ctx.eval::<(), _>(VEXOR_STDLIB_JS)
            .map_err(|e| anyhow!("load vexor stdlib: {e}"))?;
        ctx.eval::<(), _>(source)
            .map_err(|e| anyhow!("evaluate extension source: {e}"))?;
        let contract = ctx
            .eval::<String, _>(
                "JSON.stringify({\
                   defined: !!globalThis.VexorExtension && typeof globalThis.VexorExtension === 'object',\
                   start: typeof globalThis.VexorExtension?.start,\
                   onResult: typeof globalThis.VexorExtension?.onResult,\
                   renderUi: typeof globalThis.VexorExtension?.renderUi,\
                   onUiAction: typeof globalThis.VexorExtension?.onUiAction,\
                   onFlow: typeof globalThis.VexorExtension?.onFlow,\
                   onContextMenu: typeof globalThis.VexorExtension?.onContextMenu\
                 })",
            )
            .map_err(|e| anyhow!("inspect extension contract: {e}"))?;
        let contract: Value = serde_json::from_str(&contract)?;
        if contract.get("defined").and_then(Value::as_bool) != Some(true) {
            bail!("globalThis.VexorExtension must be an object");
        }
        let has_start = contract.get("start").and_then(Value::as_str) == Some("function");
        let has_on_result = contract.get("onResult").and_then(Value::as_str) == Some("function");
        let has_render_ui = contract.get("renderUi").and_then(Value::as_str) == Some("function");
        let has_on_ui_action = contract.get("onUiAction").and_then(Value::as_str) == Some("function");
        let has_on_flow = contract.get("onFlow").and_then(Value::as_str) == Some("function");
        let has_on_context_menu = contract.get("onContextMenu").and_then(Value::as_str) == Some("function");

        if has_start && !has_on_result {
            bail!("VexorExtension.onResult(input) must be a function when start(input) is defined");
        }
        if !has_start && !has_render_ui && !has_on_flow && !has_on_context_menu {
            bail!(
                "VexorExtension must implement at least one callback: start+onResult, renderUi, onFlow, or onContextMenu"
            );
        }

        Ok(ExtensionCapabilities {
            active_scanner: has_start && has_on_result,
            custom_ui: has_render_ui,
            ui_actions: has_on_ui_action,
            on_flow: has_on_flow,
            context_menu: has_on_context_menu,
        })
    })
}

/// Parses an extension and verifies its public contract without invoking callbacks.
pub fn validate(source: &str) -> Result<()> {
    inspect_capabilities(source).map(|_| ())
}

pub fn invoke(source: &str, method: &str, input: Value) -> Result<Value> {
    if !matches!(
        method,
        "start" | "onResult" | "renderUi" | "onUiAction" | "onFlow" | "onContextMenu"
    ) {
        bail!("unsupported extension callback {method}");
    }
    let input = serde_json::to_string(&input)?;
    let started = Instant::now();
    let runtime = new_runtime(started)?;
    let context = Context::full(&runtime).map_err(|e| anyhow!("create QuickJS context: {e}"))?;

    context.with(|ctx| {
        ctx.eval::<(), _>(VEXOR_STDLIB_JS)
            .map_err(|e| anyhow!("load vexor stdlib: {e}"))?;
        ctx.globals()
            .set("__vexor_input", input)
            .map_err(|e| anyhow!("set extension input: {e}"))?;
        ctx.eval::<(), _>(source)
            .map_err(|e| anyhow!("evaluate extension source: {e}"))?;
        let callback = format!(
            "JSON.stringify((() => {{\n\
               try {{\n\
                 if (!globalThis.VexorExtension || typeof VexorExtension.{method} !== 'function') {{\n\
                   throw new Error('VexorExtension.{method}(input) is not defined');\n\
                 }}\n\
                 const value = VexorExtension.{method}(JSON.parse(__vexor_input));\n\
                 return {{ ok: true, value: value === undefined ? null : value }};\n\
               }} catch (error) {{\n\
                 return {{ ok: false, error: String(error && error.message || error) + (error && error.stack ? '\\n' + error.stack : '') }};\n\
               }}\n\
             }})())"
        );
        let output = ctx
            .eval::<String, _>(callback)
            .map_err(|e| anyhow!("execute extension {method}: {e}"))?;
        let envelope: Value = serde_json::from_str(&output)?;
        if envelope.get("ok").and_then(Value::as_bool) == Some(true) {
            Ok(envelope.get("value").cloned().unwrap_or(Value::Null))
        } else {
            bail!(
                "extension {method} failed: {}",
                envelope.get("error").and_then(Value::as_str).unwrap_or("unknown JavaScript error")
            )
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invokes_callbacks_with_json_state() {
        let source = r#"
            globalThis.VexorExtension = {
                start({ context }) {
                    return { state: { seen: context.value + 1 }, actions: [] };
                },
                onResult({ state, result }) {
                    return { state, logs: [{ level: 'info', message: result.message }], actions: [] };
                }
            };
        "#;
        let started = invoke(
            source,
            "start",
            serde_json::json!({"context": {"value": 41}}),
        )
        .unwrap();
        assert_eq!(started["state"]["seen"], 42);
        let finished = invoke(
            source,
            "onResult",
            serde_json::json!({"state": started["state"], "result": {"message": "done"}}),
        )
        .unwrap();
        assert_eq!(finished["logs"][0]["message"], "done");
    }

    #[test]
    fn reports_javascript_errors() {
        let source = "globalThis.VexorExtension = { start() { throw new Error('broken'); } };";
        let error = invoke(source, "start", serde_json::json!({})).unwrap_err();
        assert!(
            error.to_string().contains("broken"),
            "unexpected error: {error:#}"
        );
    }

    #[test]
    fn interrupts_non_terminating_scripts() {
        let source = "globalThis.VexorExtension = { start() { while (true) {} } };";
        let error = invoke(source, "start", serde_json::json!({})).unwrap_err();
        assert!(
            error.to_string().contains("interrupted")
                || error.to_string().contains("execute extension")
        );
    }

    #[test]
    fn supports_free_burp_style_callbacks_and_vexor_stdlib() {
        let source = r#"
            globalThis.VexorExtension = {
                renderUi({ storage }) {
                    const decoded = vexor.base64UrlDecode(storage.tok || "");
                    return { title: "Demo", blocks: [{ type: "text", text: decoded }] };
                },
                onUiAction({ action, payload }) {
                    const encoded = vexor.base64UrlEncode(payload.text || "");
                    return { storage: { tok: encoded }, notify: `action:${action}` };
                },
                onFlow({ flow }) {
                    const parsed = vexor.parseHttp(flow.raw_request);
                    const mutated = vexor.setHeader(flow.raw_request, "X-Test", "1");
                    return { logs: [{ level: "info", message: `${parsed.method}:${mutated.includes("X-Test: 1")}` }] };
                }
            };
        "#;
        let caps = inspect_capabilities(source).unwrap();
        assert!(!caps.active_scanner);
        assert!(caps.custom_ui);
        assert!(caps.ui_actions);
        assert!(caps.on_flow);
        assert!(!caps.context_menu);

        let act = invoke(
            source,
            "onUiAction",
            serde_json::json!({ "action": "encode", "payload": { "text": "{\"alg\":\"none\"}" } }),
        )
        .unwrap();
        assert_eq!(act["notify"], "action:encode");

        let ui = invoke(
            source,
            "renderUi",
            serde_json::json!({ "storage": act["storage"] }),
        )
        .unwrap();
        assert_eq!(ui["blocks"][0]["text"], "{\"alg\":\"none\"}");

        let flow = invoke(
            source,
            "onFlow",
            serde_json::json!({ "flow": { "raw_request": "GET /api HTTP/1.1\r\nHost: a.test\r\n\r\n" } }),
        )
        .unwrap();
        assert_eq!(flow["logs"][0]["message"], "GET:true");
    }
}
