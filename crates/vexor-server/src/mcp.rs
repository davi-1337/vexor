//! Model Context Protocol (MCP) stdio JSON-RPC 2.0 server for Vexor.
//!
//! Connects to an already-running Vexor engine via `api.json` (so AI and GUI
//! share the exact same live session), or starts an embedded engine when none is
//! running yet.

use std::sync::Arc;

use anyhow::Result;
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

use vexor_core::config::Paths;
use vexor_core::VexorEngine;

use crate::client::{urlencoded, VexorClient};
use crate::{start_api_server, ApiHandle};

pub async fn run_mcp_stdio(project: Option<&str>) -> Result<()> {
    let paths = Paths::resolve(None, project);
    let mut embedded_engine: Option<Arc<VexorEngine>> = None;
    let mut embedded_api: Option<ApiHandle> = None;

    let client = if let Ok(c) = VexorClient::from_api_file(&paths.api_file()) {
        if c.is_alive().await {
            c
        } else {
            start_embedded(&paths, &mut embedded_engine, &mut embedded_api).await?
        }
    } else {
        start_embedded(&paths, &mut embedded_engine, &mut embedded_api).await?
    };

    let stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();
    let mut lines = BufReader::new(stdin).lines();

    while let Ok(Some(line)) = lines.next_line().await {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let Ok(req) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        let id = req.get("id").cloned();
        let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");
        let params = req.get("params").cloned().unwrap_or(Value::Null);

        if id.is_none() {
            continue;
        }
        let resp = match method {
            "initialize" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": { "tools": {} },
                    "serverInfo": { "name": "vexor", "version": env!("CARGO_PKG_VERSION") }
                }
            }),
            "ping" => json!({ "jsonrpc": "2.0", "id": id, "result": {} }),
            "tools/list" => json!({ "jsonrpc": "2.0", "id": id, "result": { "tools": tool_defs() } }),
            "tools/call" => {
                let name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
                let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
                match dispatch_tool(&client, name, args).await {
                    Ok(content) => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": content,
                            "isError": false
                        }
                    }),
                    Err(e) => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [{ "type": "text", "text": format!("Error: {e}") }],
                            "isError": true
                        }
                    }),
                }
            }
            _ => json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32601, "message": format!("method not found: {method}") }
            }),
        };
        let out = serde_json::to_string(&resp)? + "\n";
        stdout.write_all(out.as_bytes()).await?;
        stdout.flush().await?;
    }

    if let Some(mut api) = embedded_api {
        api.shutdown();
    }
    if let Some(eng) = embedded_engine {
        eng.shutdown().await;
    }
    Ok(())
}

async fn start_embedded(
    paths: &Paths,
    engine_slot: &mut Option<Arc<VexorEngine>>,
    api_slot: &mut Option<ApiHandle>,
) -> Result<VexorClient> {
    let eng = VexorEngine::open(paths.clone())?;
    let _ = eng.start_proxy().await;
    let api = start_api_server(eng.clone(), None).await?;
    let c = VexorClient::new(format!("http://{}", api.info.addr), api.info.token.clone());
    *engine_slot = Some(eng);
    *api_slot = Some(api);
    Ok(c)
}

async fn dispatch_tool(c: &VexorClient, name: &str, a: Value) -> Result<Vec<Value>> {
    let txt = |v: Value| -> Vec<Value> {
        vec![json!({ "type": "text", "text": serde_json::to_string_pretty(&v).unwrap_or_default() })]
    };

    match name {
        "vexor_status" => Ok(txt(c.get("/api/v1/status").await?)),
        "vexor_projects_list" => Ok(txt(c.get("/api/v1/projects").await?)),
        "vexor_project_switch" => Ok(txt(c.post("/api/v1/projects/switch", &a).await?)),
        "vexor_project_delete" => {
            let name = a.get("name").and_then(|v| v.as_str()).ok_or_else(|| anyhow::anyhow!("missing name"))?;
            Ok(txt(c.delete(&format!("/api/v1/projects/{}", urlencoded(name))).await?))
        }
        "vexor_proxy_control" => {
            let action = a.get("action").and_then(|v| v.as_str()).unwrap_or("start");
            let path = if action == "stop" { "/api/v1/proxy/stop" } else { "/api/v1/proxy/start" };
            Ok(txt(c.post(path, &json!({})).await?))
        }
        "vexor_flows_search" => {
            let q = a.get("query").and_then(|v| v.as_str()).unwrap_or("");
            let limit = a.get("limit").and_then(|v| v.as_u64()).unwrap_or(50);
            let offset = a.get("offset").and_then(|v| v.as_u64()).unwrap_or(0);
            let scope_only = a.get("scope_only").and_then(|v| v.as_bool()).unwrap_or(false);
            let url = format!(
                "/api/v1/flows?q={}&limit={limit}&offset={offset}&scope_only={scope_only}",
                urlencoded(q)
            );
            Ok(txt(c.get(&url).await?))
        }
        "vexor_flow_get" => {
            let id = a.get("id").and_then(|v| v.as_i64()).ok_or_else(|| anyhow::anyhow!("missing id"))?;
            Ok(txt(c.get(&format!("/api/v1/flows/{id}")).await?))
        }
        "vexor_flow_ws_messages" => {
            let id = a.get("id").and_then(|v| v.as_i64()).ok_or_else(|| anyhow::anyhow!("missing id"))?;
            Ok(txt(c.get(&format!("/api/v1/flows/{id}/ws")).await?))
        }
        "vexor_flow_annotate" => {
            let id = a.get("id").and_then(|v| v.as_i64()).ok_or_else(|| anyhow::anyhow!("missing id"))?;
            Ok(txt(c.post(&format!("/api/v1/flows/{id}/meta"), &a).await?))
        }
        "vexor_sitemap" => {
            let scope_only = a.get("scope_only").and_then(|v| v.as_bool()).unwrap_or(false);
            Ok(txt(c.get(&format!("/api/v1/sitemap?scope_only={scope_only}")).await?))
        }
        "vexor_intercept_list" => Ok(txt(c.get("/api/v1/intercept").await?)),
        "vexor_intercept_toggle" => Ok(txt(c.post("/api/v1/intercept/toggle", &a).await?)),
        "vexor_intercept_resolve" => {
            let rid = a.get("rid").and_then(|v| v.as_str()).ok_or_else(|| anyhow::anyhow!("missing rid"))?;
            Ok(txt(c.post(&format!("/api/v1/intercept/{rid}/resolve"), &a).await?))
        }
        "vexor_repeater_send" => Ok(txt(c.post("/api/v1/repeater/send", &a).await?)),
        "vexor_repeater_tabs" => Ok(txt(c.get("/api/v1/repeater").await?)),
        "vexor_repeater_create" => Ok(txt(c.post("/api/v1/repeater/tabs", &a).await?)),
        "vexor_http_send" => Ok(txt(c.post("/api/v1/http/send", &a).await?)),
        "vexor_logs_list" => Ok(txt(c.get("/api/v1/logs").await?)),
        "vexor_extensions_list" => Ok(txt(c.get("/api/v1/extensions").await?)),
        "vexor_extensions_store" => Ok(txt(c.get("/api/v1/extensions/store").await?)),
        "vexor_extension_install" => Ok(txt(c.post("/api/v1/extensions/install", &a).await?)),
        "vexor_extension_enable" => {
            let id = a.get("id").and_then(|v| v.as_str()).ok_or_else(|| anyhow::anyhow!("missing extension id"))?;
            let enabled = a.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true);
            Ok(txt(c.post(&format!("/api/v1/extensions/{id}/enable"), &json!({ "enabled": enabled })).await?))
        }
        "vexor_extension_uninstall" => {
            let id = a.get("id").and_then(|v| v.as_str()).ok_or_else(|| anyhow::anyhow!("missing extension id"))?;
            Ok(txt(c.post(&format!("/api/v1/extensions/{id}/uninstall"), &json!({})).await?))
        }
        "vexor_extension_ui" => {
            let id = a.get("id").and_then(|v| v.as_str()).ok_or_else(|| anyhow::anyhow!("missing extension id"))?;
            let tab_id = a.get("tab_id").and_then(|v| v.as_str()).unwrap_or("main");
            Ok(txt(c.get(&format!("/api/v1/extensions/{id}/ui?tab_id={}", urlencoded(tab_id))).await?))
        }
        "vexor_extension_action" => {
            let id = a.get("id").and_then(|v| v.as_str()).ok_or_else(|| anyhow::anyhow!("missing extension id"))?;
            Ok(txt(c.post(&format!("/api/v1/extensions/{id}/action"), &a).await?))
        }
        "vexor_extension_context_menu" => {
            let id = a.get("id").and_then(|v| v.as_str()).ok_or_else(|| anyhow::anyhow!("missing extension id"))?;
            Ok(txt(c.post(&format!("/api/v1/extensions/{id}/context-menu"), &a).await?))
        }
        "vexor_extensions_reload" => Ok(txt(c.post("/api/v1/extensions/reload", &json!({})).await?)),
        "vexor_extension_get" => {
            let id = a.get("id").and_then(|v| v.as_str()).ok_or_else(|| anyhow::anyhow!("missing extension id"))?;
            Ok(txt(c.get(&format!("/api/v1/extensions/{id}")).await?))
        }
        "vexor_extension_validate" => Ok(txt(c.post("/api/v1/extensions/validate", &a).await?)),
        "vexor_extension_save" => {
            let id = a.get("manifest").and_then(|m| m.get("id")).and_then(|v| v.as_str()).ok_or_else(|| anyhow::anyhow!("missing manifest.id"))?;
            Ok(txt(c.put(&format!("/api/v1/extensions/{id}"), &a).await?))
        }
        "vexor_extension_duplicate" => {
            let id = a.get("id").and_then(|v| v.as_str()).ok_or_else(|| anyhow::anyhow!("missing extension id"))?;
            let new_id = a.get("new_id").and_then(|v| v.as_str()).ok_or_else(|| anyhow::anyhow!("missing new_id"))?;
            let document = c.get(&format!("/api/v1/extensions/{id}")).await?;
            let document = document.get("document").cloned().ok_or_else(|| anyhow::anyhow!("missing extension document"))?;
            let mut manifest = document.get("manifest").cloned().ok_or_else(|| anyhow::anyhow!("missing extension manifest"))?;
            manifest["id"] = json!(new_id);
            if let Some(name) = a.get("name").and_then(|v| v.as_str()) {
                manifest["name"] = json!(name);
            }
            let body = json!({ "manifest": manifest, "source": document.get("source") });
            Ok(txt(c.put(&format!("/api/v1/extensions/{new_id}"), &body).await?))
        }
        "vexor_extension_delete" => {
            let id = a.get("id").and_then(|v| v.as_str()).ok_or_else(|| anyhow::anyhow!("missing extension id"))?;
            Ok(txt(c.delete(&format!("/api/v1/extensions/{id}")).await?))
        }
        "vexor_extension_run" => Ok(txt(c.post("/api/v1/extensions/start", &a).await?)),
        "vexor_extension_logging" => {
            if a.get("clear").and_then(|value| value.as_bool()).unwrap_or(false) {
                Ok(txt(c.post("/api/v1/extensions/logging/clear", &json!({})).await?))
            } else {
                let limit = a.get("limit").and_then(|value| value.as_u64()).unwrap_or(200);
                let offset = a.get("offset").and_then(|value| value.as_u64()).unwrap_or(0);
                let job = a.get("job_id").and_then(|value| value.as_str()).map(urlencoded).unwrap_or_default();
                Ok(txt(c.get(&format!("/api/v1/extensions/logging?limit={limit}&offset={offset}&job_id={job}")).await?))
            }
        }
        "vexor_extension_status" => {
            if let Some(id) = a.get("id").and_then(|v| v.as_str()) {
                Ok(txt(c.get(&format!("/api/v1/extensions/jobs/{id}")).await?))
            } else {
                Ok(txt(c.get("/api/v1/extensions/jobs").await?))
            }
        }
        "vexor_extension_cancel" => {
            let id = a.get("id").and_then(|v| v.as_str()).ok_or_else(|| anyhow::anyhow!("missing job id"))?;
            Ok(txt(c.post(&format!("/api/v1/extensions/jobs/{id}/cancel"), &json!({})).await?))
        }
        "vexor_intruder_start" => Ok(txt(c.post("/api/v1/intruder/start", &a).await?)),
        "vexor_intruder_status" => {
            if let Some(id) = a.get("id").and_then(|v| v.as_str()) {
                Ok(txt(c.get(&format!("/api/v1/intruder/jobs/{id}")).await?))
            } else {
                Ok(txt(c.get("/api/v1/intruder/jobs").await?))
            }
        }
        "vexor_findings_list" => Ok(txt(c.get("/api/v1/findings").await?)),
        "vexor_findings_create" => Ok(txt(c.post("/api/v1/findings", &a).await?)),
        "vexor_findings_update" => {
            let id = a.get("id").and_then(|v| v.as_i64()).ok_or_else(|| anyhow::anyhow!("missing finding id"))?;
            Ok(txt(c.put(&format!("/api/v1/findings/{id}"), &a).await?))
        }
        "vexor_findings_delete" => {
            let id = a.get("id").and_then(|v| v.as_i64()).ok_or_else(|| anyhow::anyhow!("missing finding id"))?;
            Ok(txt(c.delete(&format!("/api/v1/findings/{id}")).await?))
        }
        "vexor_browser_list" => Ok(txt(c.get("/api/v1/browsers").await?)),
        "vexor_browser_detect" => Ok(txt(c.get("/api/v1/browsers/detected").await?)),
        "vexor_browser_launch" => Ok(txt(c.post("/api/v1/browsers/launch", &a).await?)),
        "vexor_browser_stop" => {
            let id = a.get("id").and_then(|v| v.as_str()).ok_or_else(|| anyhow::anyhow!("missing browser id"))?;
            Ok(txt(c.post(&format!("/api/v1/browsers/{id}/stop"), &json!({})).await?))
        }
        "vexor_browser_stop_all" => Ok(txt(c.post("/api/v1/browsers/kill-all", &json!({})).await?)),
        "vexor_browser_change_data_dir" => {
            let id = a.get("id").and_then(|v| v.as_str()).ok_or_else(|| anyhow::anyhow!("missing browser id"))?;
            Ok(txt(c.post(&format!("/api/v1/browsers/{id}/data_dir"), &a).await?))
        }
        "vexor_browser_navigate" => {
            let id = a.get("id").and_then(|v| v.as_str()).ok_or_else(|| anyhow::anyhow!("missing browser id"))?;
            Ok(txt(c.post(&format!("/api/v1/browsers/{id}/navigate"), &a).await?))
        }
        "vexor_browser_snapshot" => {
            let id = a.get("id").and_then(|v| v.as_str()).ok_or_else(|| anyhow::anyhow!("missing browser id"))?;
            Ok(txt(c.get(&format!("/api/v1/browsers/{id}/snapshot")).await?))
        }
        "vexor_browser_screenshot" => {
            let id = a.get("id").and_then(|v| v.as_str()).ok_or_else(|| anyhow::anyhow!("missing browser id"))?;
            let res = c.get(&format!("/api/v1/browsers/{id}/screenshot")).await?;
            let b64 = res.get("png_base64").and_then(|v| v.as_str()).unwrap_or("");
            Ok(vec![json!({ "type": "image", "data": b64, "mimeType": "image/png" })])
        }
        "vexor_browser_click" => {
            let id = a.get("id").and_then(|v| v.as_str()).ok_or_else(|| anyhow::anyhow!("missing browser id"))?;
            Ok(txt(c.post(&format!("/api/v1/browsers/{id}/click"), &a).await?))
        }
        "vexor_browser_type" => {
            let id = a.get("id").and_then(|v| v.as_str()).ok_or_else(|| anyhow::anyhow!("missing browser id"))?;
            Ok(txt(c.post(&format!("/api/v1/browsers/{id}/type"), &a).await?))
        }
        "vexor_browser_eval" => {
            let id = a.get("id").and_then(|v| v.as_str()).ok_or_else(|| anyhow::anyhow!("missing browser id"))?;
            Ok(txt(c.post(&format!("/api/v1/browsers/{id}/eval"), &a).await?))
        }
        "vexor_browser_cookies" => {
            let id = a.get("id").and_then(|v| v.as_str()).ok_or_else(|| anyhow::anyhow!("missing browser id"))?;
            Ok(txt(c.get(&format!("/api/v1/browsers/{id}/cookies")).await?))
        }
        "vexor_browser_tabs" => {
            let id = a.get("id").and_then(|v| v.as_str()).ok_or_else(|| anyhow::anyhow!("missing browser id"))?;
            Ok(txt(c.post(&format!("/api/v1/browsers/{id}/tabs"), &a).await?))
        }
        "vexor_decode" => Ok(txt(c.post("/api/v1/decode", &a).await?)),
        "vexor_compare" => Ok(txt(c.post("/api/v1/compare", &a).await?)),
        "vexor_scope_set" => Ok(txt(c.put("/api/v1/scope", &a).await?)),
        "vexor_match_replace_set" => {
            let rules = a.get("rules").cloned().unwrap_or_else(|| json!([]));
            Ok(txt(c.put("/api/v1/match_replace", &rules).await?))
        }
        _ => anyhow::bail!("unknown tool: {name}"),
    }
}

fn tool_defs() -> Vec<Value> {
    vec![
        tool("vexor_status", "Get Vexor proxy status, active browsers, intercept counts, CA cert path and flow stats.", json!({ "type": "object", "properties": {} })),
        tool("vexor_projects_list", "List projects, the active project, and the projects root.", json!({ "type": "object", "properties": {} })),
        tool("vexor_project_switch", "Switch the shared Vexor engine to another project; its flows, findings, Repeater tabs, and browser profiles become active.", json!({
            "type": "object",
            "properties": { "name": { "type": "string" } },
            "required": ["name"]
        })),
        tool("vexor_project_delete", "Delete a project by name.", json!({
            "type": "object",
            "properties": { "name": { "type": "string" } },
            "required": ["name"]
        })),
        tool("vexor_proxy_control", "Start or stop the mitmproxy engine.", json!({
            "type": "object",
            "properties": { "action": { "type": "string", "enum": ["start", "stop"] } },
            "required": ["action"]
        })),
        tool("vexor_flows_search", "Search captured HTTP/WS flows using VQL (e.g. 'host:api method:POST status:2xx -ext:png browser:b1').", json!({
            "type": "object",
            "properties": {
                "query": { "type": "string" },
                "limit": { "type": "integer", "default": 50 },
                "offset": { "type": "integer", "default": 0 },
                "scope_only": { "type": "boolean", "default": false }
            }
        })),
        tool("vexor_flow_get", "Get full request, decoded response, headers, notes and cURL command for a flow ID.", json!({
            "type": "object",
            "properties": { "id": { "type": "integer" } },
            "required": ["id"]
        })),
        tool("vexor_flow_ws_messages", "List WebSocket frames for a WebSocket flow ID.", json!({
            "type": "object",
            "properties": { "id": { "type": "integer" } },
            "required": ["id"]
        })),
        tool("vexor_flow_annotate", "Add tags, notes, or highlight color to a flow.", json!({
            "type": "object",
            "properties": {
                "id": { "type": "integer" },
                "tags": { "type": "array", "items": { "type": "string" } },
                "notes": { "type": "string" },
                "highlight": { "type": "string" }
            },
            "required": ["id"]
        })),
        tool("vexor_sitemap", "Build and return the hierarchical site map of captured hosts and endpoints.", json!({
            "type": "object",
            "properties": { "scope_only": { "type": "boolean", "default": false } }
        })),
        tool("vexor_intercept_list", "List currently paused requests/responses in the Intercept queue.", json!({ "type": "object", "properties": {} })),
        tool("vexor_intercept_toggle", "Enable or disable request/response interception.", json!({
            "type": "object",
            "properties": {
                "requests": { "type": "boolean" },
                "responses": { "type": "boolean" }
            }
        })),
        tool("vexor_intercept_resolve", "Forward (optionally edited) or drop an intercepted item by rid.", json!({
            "type": "object",
            "properties": {
                "rid": { "type": "string" },
                "action": { "type": "string", "enum": ["forward", "drop"] },
                "request": { "type": "object" },
                "response": { "type": "object" }
            },
            "required": ["rid", "action"]
        })),
        tool("vexor_repeater_send", "Send a byte-exact HTTP/1.x request through an existing Repeater tab and record it in that tab and history.", json!({
            "type": "object",
            "properties": {
                "tab_id": { "type": "string" },
                "target": {
                    "type": "object",
                    "properties": {
                        "host": { "type": "string" },
                        "port": { "type": "integer" },
                        "tls": { "type": "boolean" }
                    },
                    "required": ["host", "port", "tls"]
                },
                "raw_request": { "type": "string" },
                "options": {
                    "type": "object",
                    "properties": {
                        "timeout_ms": { "type": "integer", "default": 30000 },
                        "http2": { "type": "boolean", "default": false, "description": "Experimental HTTP/2 transport. Off by default; uses ALPN h2 over TLS or prior knowledge on cleartext." },
                        "normalize_line_endings": { "type": "boolean", "default": true, "description": "Rebuild request headers with CRLF. Set false to preserve typed line endings." },
                        "update_content_length": { "type": "boolean", "default": true, "description": "Recalculate Content-Length. Set false for exact or malformed wire tests." },
                        "sni": { "type": "string" },
                        "max_response_bytes": { "type": "integer", "default": 67108864 }
                    }
                }
            },
            "required": ["target", "raw_request"]
        })),
        tool("vexor_repeater_tabs", "List persistent Repeater tabs and their history.", json!({ "type": "object", "properties": {} })),
        tool("vexor_repeater_create", "Create a persistent Repeater tab only for an important reusable or security-relevant request; do not save routine probes. Supply from_flow, or target plus raw_request and optional options; name is optional.", json!({
            "type": "object",
            "properties": {
                "name": { "type": "string" },
                "from_flow": { "type": "integer" },
                "target": {
                    "type": "object",
                    "properties": {
                        "host": { "type": "string" },
                        "port": { "type": "integer" },
                        "tls": { "type": "boolean" }
                    },
                    "required": ["host", "port", "tls"]
                },
                "raw_request": { "type": "string" },
                "options": {
                    "type": "object",
                    "properties": {
                        "timeout_ms": { "type": "integer", "default": 30000 },
                        "http2": { "type": "boolean", "default": false, "description": "Experimental HTTP/2 transport. Off by default; uses ALPN h2 over TLS or prior knowledge on cleartext." },
                        "normalize_line_endings": { "type": "boolean", "default": true, "description": "Rebuild request headers with CRLF. Set false to preserve typed line endings." },
                        "update_content_length": { "type": "boolean", "default": true, "description": "Recalculate Content-Length. Set false for exact or malformed wire tests." },
                        "sni": { "type": "string" },
                        "max_response_bytes": { "type": "integer", "default": 67108864 }
                    }
                }
            }
        })),
        tool("vexor_http_send", "Send an ad-hoc byte-exact raw HTTP/1.x request through Logger. Records source=logger in history and never creates a Repeater tab.", json!({
            "type": "object",
            "properties": {
                "target": {
                    "type": "object",
                    "properties": {
                        "host": { "type": "string" },
                        "port": { "type": "integer" },
                        "tls": { "type": "boolean" }
                    },
                    "required": ["host", "port", "tls"]
                },
                "raw_request": { "type": "string" },
                "options": {
                    "type": "object",
                    "properties": {
                        "timeout_ms": { "type": "integer", "default": 30000 },
                        "http2": { "type": "boolean", "default": false, "description": "Experimental HTTP/2 transport. Off by default; uses ALPN h2 over TLS or prior knowledge on cleartext." },
                        "normalize_line_endings": { "type": "boolean", "default": true, "description": "Rebuild request headers with CRLF. Set false to preserve typed line endings." },
                        "update_content_length": { "type": "boolean", "default": true, "description": "Recalculate Content-Length. Set false for exact or malformed wire tests." },
                        "sni": { "type": "string" },
                        "max_response_bytes": { "type": "integer", "default": 67108864 }
                    }
                }
            },
            "required": ["target", "raw_request"]
        })),
        tool("vexor_logs_list", "Read Vexor application logs, including browser, proxy, and request-processing diagnostics.", json!({ "type": "object", "properties": {} })),
        tool("vexor_extensions_list", "List installed JavaScript extensions, capabilities, suite tabs, enabled status, manifests and loader errors.", json!({ "type": "object", "properties": {} })),
        tool("vexor_extensions_store", "Browse the Vexor Extension Store catalog (Burp BApp Store style), showing available and installed extensions and their capabilities.", json!({ "type": "object", "properties": {} })),
        tool("vexor_extension_install", "Install a Vexor extension from the built-in Store catalog (catalog_id), a remote GitHub/HTTP URL (url), or a local folder (dir).", json!({
            "type": "object",
            "properties": {
                "catalog_id": { "type": "string", "description": "Catalog id, e.g. secret-hunter or jwt-workbench" },
                "url": { "type": "string", "description": "HTTP/HTTPS or GitHub URL to manifest.json or extension directory" },
                "dir": { "type": "string", "description": "Local folder path containing manifest.json and extension.js" }
            }
        })),
        tool("vexor_extension_enable", "Enable or disable an installed extension (mounts/unmounts its top-level Suite Tab, passive onFlow hooks, and context menus).", json!({
            "type": "object",
            "properties": {
                "id": { "type": "string" },
                "enabled": { "type": "boolean" }
            },
            "required": ["id", "enabled"]
        })),
        tool("vexor_extension_uninstall", "Uninstall an extension by id, unmounting its Suite Tab and hooks (built-in catalog items remain installable from the Store).", json!({
            "type": "object",
            "properties": { "id": { "type": "string" } },
            "required": ["id"]
        })),
        tool("vexor_extension_ui", "Render the declarative native Suite Tab UI snapshot for an installed extension that implements renderUi.", json!({
            "type": "object",
            "properties": {
                "id": { "type": "string" },
                "tab_id": { "type": "string", "default": "main" }
            },
            "required": ["id"]
        })),
        tool("vexor_extension_action", "Invoke an interactive onUiAction callback on an extension's Suite Tab and return the updated UI snapshot.", json!({
            "type": "object",
            "properties": {
                "id": { "type": "string" },
                "tab_id": { "type": "string", "default": "main" },
                "action": { "type": "string" },
                "payload": { "type": "object" }
            },
            "required": ["id", "action"]
        })),
        tool("vexor_extension_context_menu", "Invoke a registered onContextMenu action on an extension for a specific captured flow_id.", json!({
            "type": "object",
            "properties": {
                "id": { "type": "string" },
                "menu_id": { "type": "string" },
                "flow_id": { "type": "integer" }
            },
            "required": ["id", "menu_id", "flow_id"]
        })),
        tool("vexor_extensions_reload", "Reload JavaScript extensions from ./extensions, ~/.vexor/extensions and the active project extensions directory.", json!({ "type": "object", "properties": {} })),
        tool("vexor_extension_get", "Get the complete editable manifest and JavaScript source for an installed extension.", json!({
            "type": "object",
            "properties": { "id": { "type": "string" } },
            "required": ["id"]
        })),
        tool("vexor_extension_validate", "Validate a manifest and JavaScript source contract without saving or sending requests.", json!({
            "type": "object",
            "properties": {
                "manifest": { "type": "object" },
                "source": { "type": "string" }
            },
            "required": ["manifest", "source"]
        })),
        tool("vexor_extension_save", "Create or replace a local extension override after validating its manifest and JavaScript. Built-ins remain available when the override is deleted.", json!({
            "type": "object",
            "properties": {
                "manifest": { "type": "object", "description": "Complete manifest including id, name, version, description, entry, default_config and config_schema" },
                "source": { "type": "string", "description": "Complete JavaScript source implementing VexorExtension.start and onResult" }
            },
            "required": ["manifest", "source"]
        })),
        tool("vexor_extension_duplicate", "Copy an installed extension, including custom overrides, to a new editable extension id.", json!({
            "type": "object",
            "properties": {
                "id": { "type": "string" },
                "new_id": { "type": "string" },
                "name": { "type": "string" }
            },
            "required": ["id", "new_id"]
        })),
        tool("vexor_extension_delete", "Delete a local extension override by id without recursive directory deletion; embedded defaults are restored if present.", json!({
            "type": "object",
            "properties": { "id": { "type": "string" } },
            "required": ["id"]
        })),
        tool("vexor_extension_run", "Start an active JavaScript extension job. The extension sends real requests through Vexor; use only on an authorized target. Returns a job id for polling logs, exchanges and finding_ids.", json!({
            "type": "object",
            "properties": {
                "extension_id": { "type": "string", "description": "Manifest id, e.g. request-smuggler or race-condition" },
                "target": {
                    "type": "object",
                    "properties": {
                        "host": { "type": "string" },
                        "port": { "type": "integer" },
                        "tls": { "type": "boolean" }
                    },
                    "required": ["host", "port", "tls"]
                },
                "raw_request": { "type": "string", "description": "Complete HTTP/1.1 request, including authentication and any extension placeholders." },
                "operation": { "type": "string", "description": "Optional operation published by the extension, e.g. differential, full, matrix, horizontal, vertical or unauthenticated." },
                "config": { "type": "object", "description": "Optional configuration overlaid on the selected operation and extension defaults." }
            },
            "required": ["extension_id", "target", "raw_request"]
        })),
        tool("vexor_extension_status", "List extension jobs or inspect one job's state, progress, logs, raw exchanges and persisted finding ids.", json!({
            "type": "object",
            "properties": { "id": { "type": "string" } }
        })),
        tool("vexor_extension_cancel", "Cancel a running extension job and close its in-flight network operations.", json!({
            "type": "object",
            "properties": { "id": { "type": "string" } },
            "required": ["id"]
        })),
        tool("vexor_extension_logging", "List or clear extension-only requests. These requests are excluded from ordinary HTTP History but remain valid finding evidence by flow id.", json!({
            "type": "object",
            "properties": {
                "limit": { "type": "integer", "default": 200 },
                "offset": { "type": "integer", "default": 0 },
                "job_id": { "type": "string" },
                "clear": { "type": "boolean", "default": false }
            }
        })),
        tool("vexor_intruder_start", "Start a parameterized Intruder batch request job using §payload§ markers.", json!({
            "type": "object",
            "properties": {
                "name": { "type": "string" },
                "target": { "type": "object" },
                "template": { "type": "string" },
                "attack_type": { "type": "string", "enum": ["sniper", "battering_ram", "pitchfork", "cluster_bomb"] },
                "payload_sets": { "type": "array", "items": { "type": "array", "items": { "type": "string" } } },
                "concurrency": { "type": "integer", "default": 8 },
                "grep": { "type": "string" }
            },
            "required": ["name", "target", "template", "attack_type", "payload_sets"]
        })),
        tool("vexor_intruder_status", "List Intruder jobs or inspect results for a specific job id.", json!({
            "type": "object",
            "properties": { "id": { "type": "string" } }
        })),
        tool("vexor_findings_list", "List AI-authored security findings for the active project.", json!({ "type": "object", "properties": {} })),
        tool("vexor_findings_create", "Create a finding only after verifying the issue. Link one or more confirmed flow_ids. The report contains exactly Summary, Steps to Reproduce, and Impact; keep it concise but complete.", json!({
            "type": "object",
            "properties": {
                "severity": { "type": "string", "enum": ["info", "low", "medium", "high", "critical"] },
                "title": { "type": "string" },
                "host": { "type": "string" },
                "path": { "type": "string" },
                "summary": { "type": "string", "description": "Summary section: the verified vulnerability and affected endpoint." },
                "steps_to_reproduce": { "type": "string", "description": "Steps to Reproduce section: concrete, repeatable verification steps." },
                "impact": { "type": "string", "description": "Impact section: concrete security consequences." },
                "flow_ids": { "type": "array", "items": { "type": "integer" }, "minItems": 1, "description": "One or more captured flow IDs that confirm the finding." }
            },
            "required": ["severity", "title", "summary", "steps_to_reproduce", "impact", "flow_ids"]
        })),
        tool("vexor_findings_update", "Replace a verified finding by id. Preserve exactly Summary, Steps to Reproduce, and Impact, and link one or more confirmed flow_ids.", json!({
            "type": "object",
            "properties": {
                "id": { "type": "integer" },
                "severity": { "type": "string", "enum": ["info", "low", "medium", "high", "critical"] },
                "title": { "type": "string" },
                "host": { "type": "string" },
                "path": { "type": "string" },
                "summary": { "type": "string" },
                "steps_to_reproduce": { "type": "string" },
                "impact": { "type": "string" },
                "flow_ids": { "type": "array", "items": { "type": "integer" }, "minItems": 1 }
            },
            "required": ["id", "severity", "title", "summary", "steps_to_reproduce", "impact", "flow_ids"]
        })),
        tool("vexor_findings_delete", "Delete a finding by id.", json!({
            "type": "object",
            "properties": { "id": { "type": "integer" } },
            "required": ["id"]
        })),
        tool("vexor_browser_list", "List active managed browsers, saved profiles, proxy ports, tabs, and data directories.", json!({ "type": "object", "properties": {} })),
        tool("vexor_browser_detect", "Auto-detect installed Chrome, Chromium, Brave, and Edge executables and list saved browser profiles for the active project.", json!({ "type": "object", "properties": {} })),
        tool("vexor_browser_launch", "Launch an always-headless managed browser routed through Vexor with its own proxy port; the page is visible only inside the Vexor Browsers viewport. Omit executable to auto-detect. data_dir may be a project-relative profile name or an absolute directory.", json!({
            "type": "object",
            "properties": {
                "name": { "type": "string" },
                "executable": { "type": "string", "description": "Optional browser executable path; omit to auto-detect." },
                "data_dir": { "type": "string", "description": "Project-relative profile name or absolute browser data directory." },
                "url": { "type": "string" },
                "width": { "type": "integer" },
                "height": { "type": "integer" }
            }
        })),
        tool("vexor_browser_stop", "Stop a managed browser by id (e.g. b1).", json!({
            "type": "object",
            "properties": { "id": { "type": "string" } },
            "required": ["id"]
        })),
        tool("vexor_browser_stop_all", "Stop every managed browser and release all dedicated proxy ports.", json!({
            "type": "object",
            "properties": {}
        })),
        tool("vexor_browser_change_data_dir", "Relaunch a managed browser with a different Chrome user-data-dir while preserving proxy routing.", json!({
            "type": "object",
            "properties": {
                "id": { "type": "string" },
                "data_dir": { "type": "string" }
            },
            "required": ["id", "data_dir"]
        })),
        tool("vexor_browser_navigate", "Navigate a managed browser tab to a URL.", json!({
            "type": "object",
            "properties": {
                "id": { "type": "string" },
                "url": { "type": "string" }
            },
            "required": ["id", "url"]
        })),
        tool("vexor_browser_snapshot", "Return URL, title, text excerpt and interactive elements with CSS selectors for a browser.", json!({
            "type": "object",
            "properties": { "id": { "type": "string" } },
            "required": ["id"]
        })),
        tool("vexor_browser_screenshot", "Capture a PNG screenshot of the active tab of a managed browser.", json!({
            "type": "object",
            "properties": { "id": { "type": "string" } },
            "required": ["id"]
        })),
        tool("vexor_browser_click", "Click a CSS selector or (x,y) coordinate in a managed browser.", json!({
            "type": "object",
            "properties": {
                "id": { "type": "string" },
                "selector": { "type": "string" },
                "x": { "type": "number" },
                "y": { "type": "number" },
            },
            "required": ["id"]
        })),
        tool("vexor_browser_type", "Type text into a selector or focused element in a managed browser.", json!({
            "type": "object",
            "properties": {
                "id": { "type": "string" },
                "selector": { "type": "string" },
                "text": { "type": "string" },
                "clear": { "type": "boolean", "default": false },
                "submit": { "type": "boolean", "default": false },
            },
            "required": ["id", "text"]
        })),
        tool("vexor_browser_eval", "Evaluate JavaScript in the active tab of a managed browser.", json!({
            "type": "object",
            "properties": {
                "id": { "type": "string" },
                "expression": { "type": "string" },
            },
            "required": ["id", "expression"]
        })),
        tool("vexor_browser_cookies", "Read all cookies from a managed browser.", json!({
            "type": "object",
            "properties": { "id": { "type": "string" } },
            "required": ["id"]
        })),
        tool("vexor_browser_tabs", "Create, activate, or close a tab in a managed browser. url applies to new; tab_id is required for activate and close.", json!({
            "type": "object",
            "properties": {
                "id": { "type": "string" },
                "action": { "type": "string", "enum": ["new", "activate", "close"] },
                "tab_id": { "type": "string" },
                "url": { "type": "string" }
            },
            "required": ["id", "action"]
        })),
        tool("vexor_decode", "Transform or smart-decode strings (smart, url_decode, base64_decode, jwt_decode, sha256, etc.).", json!({
            "type": "object",
            "properties": {
                "transform": { "type": "string" },
                "input": { "type": "string" }
            },
            "required": ["transform", "input"]
        })),
        tool("vexor_compare", "Compute a line diff between two strings.", json!({
            "type": "object",
            "properties": {
                "left": { "type": "string" },
                "right": { "type": "string" }
            },
            "required": ["left", "right"]
        })),
        tool("vexor_scope_set", "Set Scope include and exclude patterns (e.g. ['*.example.com']).", json!({
            "type": "object",
            "properties": {
                "include": { "type": "array", "items": { "type": "string" } },
                "exclude": { "type": "array", "items": { "type": "string" } }
            },
            "required": ["include", "exclude"]
        })),
        tool("vexor_match_replace_set", "Configure Match & Replace rules applied on the wire by mitmproxy.", json!({
            "type": "object",
            "properties": { "rules": { "type": "array", "items": { "type": "object" } } },
            "required": ["rules"]
        })),
    ]
}

fn tool(name: &str, description: &str, input_schema: Value) -> Value {
    json!({
        "name": name,
        "description": description,
        "inputSchema": input_schema
    })
}
