//! Native Tern Surface Protocol (TSP v1) dashboard and scrollback renderer for Vexor.
//!
//! Speaks the official Stencil Tern Surface Protocol (`ESC _ tsp;... ESC \`)
//! following the Designing Views guide (`Font::Sans`, flat 4-tile `stats` strip,
//! underline `tabs`, full-width selectable `table` beside a `48ch` detail `card`,
//! `danger` confirm strip in the `dock`), with an automatic plain-text fallback
//! when executed outside Tern.

use std::time::{Duration, Instant};

use anyhow::Result;
use serde_json::{json, Value};
use vexor_server::client::{urlencoded, VexorClient};

use crate::tsp::{TspInput, TspSession, WireNode};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Page {
    History,
    Findings,
    Extensions,
    Browsers,
}

impl Page {
    const ALL: [Self; 4] = [Self::History, Self::Findings, Self::Extensions, Self::Browsers];

    const fn id(self) -> &'static str {
        match self {
            Self::History => "history",
            Self::Findings => "findings",
            Self::Extensions => "extensions",
            Self::Browsers => "browsers",
        }
    }

    fn from_id(id: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|p| p.id() == id)
    }

    const fn index(self) -> usize {
        match self {
            Self::History => 0,
            Self::Findings => 1,
            Self::Extensions => 2,
            Self::Browsers => 3,
        }
    }

    const fn turn(self, back: bool) -> Self {
        let n = Self::ALL.len();
        Self::ALL[(self.index() + if back { n - 1 } else { 1 }) % n]
    }
}

#[derive(Clone, Debug)]
struct FlowRow {
    id: i64,
    method: String,
    host: String,
    path: String,
    scheme: String,
    status: Option<u16>,
    resp_len: usize,
    duration_ms: f64,
    mime: String,
    source: String,
}

#[derive(Clone, Debug)]
struct FindingRow {
    id: String,
    severity: String,
    title: String,
    description: String,
    evidence: String,
    flow_count: usize,
}

#[derive(Clone, Debug)]
struct ExtensionRow {
    id: String,
    name: String,
    version: String,
    description: String,
    builtin: bool,
    operations: Vec<String>,
}

#[derive(Clone, Debug)]
struct BrowserRow {
    id: String,
    name: String,
    proxy_port: u16,
    data_dir: String,
    executable: String,
    active_url: String,
    tab_count: usize,
}

struct Risk {
    button: &'static str,
    ask: String,
    then: &'static str,
}

pub struct TernDash {
    project: String,
    proxy_running: bool,
    proxy_listen: String,
    intercept_on: bool,
    intercept_pending: usize,
    total_flows: usize,
    query: String,
    limit: usize,
    flows: Vec<FlowRow>,
    findings: Vec<FindingRow>,
    extensions: Vec<ExtensionRow>,
    browsers: Vec<BrowserRow>,
    page: Page,
    selected: [Option<String>; 4],
    confirming: Option<(Page, String)>,
    note: String,
    error: Option<String>,
}

fn method_tone(method: &str) -> &'static str {
    match method {
        "GET" => "accent",
        "POST" => "success",
        "PUT" | "PATCH" => "warning",
        "DELETE" => "error",
        _ => "neutral",
    }
}

fn status_tone(status: Option<u16>) -> &'static str {
    match status {
        Some(200..=299) => "success",
        Some(300..=399) => "accent",
        Some(400..=499) => "warning",
        Some(500..=599) => "error",
        _ => "neutral",
    }
}

fn severity_tone(sev: &str) -> &'static str {
    match sev.to_ascii_lowercase().as_str() {
        "critical" | "high" => "error",
        "medium" => "warning",
        "low" => "accent",
        _ => "neutral",
    }
}

fn format_bytes(n: usize) -> String {
    if n >= 1024 * 1024 {
        format!("{:.1} MB", n as f64 / (1024.0 * 1024.0))
    } else if n >= 1024 {
        format!("{:.1} KB", n as f64 / 1024.0)
    } else {
        format!("{n} B")
    }
}

impl TernDash {
    fn new(query: String, limit: usize) -> Self {
        Self {
            project: "default".into(),
            proxy_running: false,
            proxy_listen: "127.0.0.1:8080".into(),
            intercept_on: false,
            intercept_pending: 0,
            total_flows: 0,
            query,
            limit,
            flows: Vec::new(),
            findings: Vec::new(),
            extensions: Vec::new(),
            browsers: Vec::new(),
            page: Page::History,
            selected: [None, None, None, None],
            confirming: None,
            note: "Connected".into(),
            error: None,
        }
    }

    async fn refresh(&mut self, client: &VexorClient) {
        let status = match client.get("/api/v1/status").await {
            Ok(v) => v,
            Err(e) => {
                self.error = Some(format!(
                    "Cannot reach Vexor API ({e}). Start `vexor serve` or `vexor-gui`."
                ));
                return;
            }
        };
        self.error = None;
        self.project = status
            .get("project")
            .and_then(|v| v.as_str())
            .unwrap_or("default")
            .to_string();
        if let Some(p) = status.get("proxy") {
            self.proxy_running = p.get("running").and_then(|v| v.as_bool()).unwrap_or(false);
            if let Some(l) = p.get("listen").and_then(|v| v.as_str()) {
                self.proxy_listen = l.to_string();
            }
        }
        self.intercept_on = status
            .get("intercept_requests")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
            || status
                .get("intercept_responses")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
        self.intercept_pending = status
            .get("intercept_pending")
            .and_then(|v| v.as_u64())
            .unwrap_or(0) as usize;

        let flow_path = format!(
            "/api/v1/flows?q={}&limit={}",
            urlencoded(&self.query),
            self.limit
        );
        if let Ok(v) = client.get(&flow_path).await {
            self.total_flows = v.get("total").and_then(|n| n.as_u64()).unwrap_or(0) as usize;
            self.flows = parse_flows(v.get("flows"));
        }
        if let Ok(v) = client.get("/api/v1/findings").await {
            self.findings = parse_findings(Some(&v));
        }
        if let Ok(v) = client.get("/api/v1/extensions").await {
            self.extensions = parse_extensions(v.get("extensions").or(Some(&v)));
        }
        if let Ok(v) = client.get("/api/v1/browsers").await {
            self.browsers = parse_browsers(v.get("browsers").or(Some(&v)));
        }

        for p in Page::ALL {
            self.pick(p, 0);
        }
    }

    fn ids(&self, page: Page) -> Vec<String> {
        match page {
            Page::History => self.flows.iter().map(|f| f.id.to_string()).collect(),
            Page::Findings => self.findings.iter().map(|f| f.id.clone()).collect(),
            Page::Extensions => self.extensions.iter().map(|e| e.id.clone()).collect(),
            Page::Browsers => self.browsers.iter().map(|b| b.id.clone()).collect(),
        }
    }

    fn pick(&mut self, page: Page, by: isize) {
        let ids = self.ids(page);
        let slot = &mut self.selected[page.index()];
        let Some(last) = ids.len().checked_sub(1) else {
            *slot = None;
            return;
        };
        let at = slot
            .as_ref()
            .and_then(|s| ids.iter().position(|id| id == s))
            .map_or(0, |i| i.saturating_add_signed(by).min(last));
        *slot = Some(ids[at].clone());
    }

    fn select(&mut self, page: Page, id: &str) {
        if self.ids(page).iter().any(|s| s == id) {
            self.selected[page.index()] = Some(id.to_string());
        }
    }

    fn risk(&self, page: Page, id: &str) -> Option<Risk> {
        match page {
            Page::History => self.flows.iter().find(|f| f.id.to_string() == id).map(|f| Risk {
                button: "Delete flow",
                ask: format!("Delete flow #{} ({} {})?", f.id, f.method, f.path),
                then: "Removes this captured flow from the active project's SQLite history.",
            }),
            Page::Findings => self.findings.iter().find(|f| f.id == id).map(|f| Risk {
                button: "Delete finding",
                ask: format!("Delete finding '{}'?", f.title),
                then: "Permanently deletes this finding from the active project.",
            }),
            Page::Browsers => self.browsers.iter().find(|b| b.id == id).map(|b| Risk {
                button: "Stop browser",
                ask: format!("Stop managed browser '{}' ({})?", b.name, b.id),
                then: "Closes the headless browser process (its persistent profile stays on disk).",
            }),
            Page::Extensions => None,
        }
    }

    async fn toggle_intercept(&mut self, client: &VexorClient) {
        let next = !self.intercept_on;
        match client
            .post(
                "/api/v1/intercept/toggle",
                &json!({ "requests": next, "responses": false }),
            )
            .await
        {
            Ok(_) => {
                self.intercept_on = next;
                self.note = if next {
                    "Intercept ON".into()
                } else {
                    "Intercept OFF (Forwarding)".into()
                };
            }
            Err(e) => self.note = format!("Intercept error: {e}"),
        }
    }

    async fn act_selected(&mut self, client: &VexorClient) {
        let Some(id) = self.selected[self.page.index()].clone() else {
            return;
        };
        match self.page {
            Page::History => {
                if let Ok(fid) = id.parse::<i64>() {
                    match client
                        .post("/api/v1/repeater/tabs", &json!({ "flow_id": fid }))
                        .await
                    {
                        Ok(_) => self.note = format!("Sent flow #{fid} to Repeater"),
                        Err(e) => self.note = format!("Repeater error: {e}"),
                    }
                }
            }
            Page::Extensions => match client.post("/api/v1/extensions/reload", &json!({})).await {
                Ok(_) => {
                    self.refresh(client).await;
                    self.note = "Reloaded extensions from disk".into();
                }
                Err(e) => self.note = format!("Reload error: {e}"),
            },
            Page::Findings | Page::Browsers => {
                self.refresh(client).await;
                self.note = "Refreshed".into();
            }
        }
    }

    async fn confirm_risk(&mut self, client: &VexorClient) {
        let Some((page, id)) = self.confirming.take() else {
            return;
        };
        let res = match page {
            Page::History => client.delete(&format!("/api/v1/flows/{id}")).await,
            Page::Findings => client.delete(&format!("/api/v1/findings/{id}")).await,
            Page::Browsers => client.delete(&format!("/api/v1/browsers/{id}")).await,
            Page::Extensions => Ok(Value::Null),
        };
        match res {
            Ok(_) => {
                self.note = format!("Completed action on {id}");
                self.refresh(client).await;
            }
            Err(e) => self.note = format!("Action failed: {e}"),
        }
    }

    /// Builds the official TSP v1 `main` and `dock` node trees.
    pub fn build_tsp_view(&self) -> (Vec<WireNode>, Vec<WireNode>) {
        let mut main = vec![self.head_node(), self.stats_node(), self.nav_node()];
        if let Some(err) = &self.error {
            main.push(
                WireNode::new("err", "card")
                    .prop("tone", json!("error"))
                    .prop("head", json!("Vexor API unreachable"))
                    .child(WireNode::new("err_txt", "text").prop("text", json!(err))),
            );
        } else {
            main.push(self.body_node());
        }

        let mut dock = Vec::new();
        if let Some((page, id)) = &self.confirming {
            if let Some(risk) = self.risk(*page, id) {
                dock.push(confirm_node(&risk));
            }
        }
        dock.push(self.legend_node());
        (main, dock)
    }

    /// Clean plain-text rendering for terminals that do not support TSP.
    pub fn render_plain(&self) -> String {
        let mut out = String::new();
        let status = if self.proxy_running { "ACTIVE" } else { "OFFLINE" };
        let intercept = if self.intercept_on { "INTERCEPT ON" } else { "FORWARDING" };
        out.push_str(&format!(
            "Vexor  [{}]  Proxy: {} ({})  {}\n",
            self.project, self.proxy_listen, status, intercept
        ));
        out.push_str(&format!(
            "Stats: {} flows ({} visible) · {} intercept · {} findings · {} extensions · {} browsers\n",
            self.total_flows,
            self.flows.len(),
            self.intercept_pending,
            self.findings.len(),
            self.extensions.len(),
            self.browsers.len()
        ));
        out.push_str(&"-".repeat(88));
        out.push('\n');

        if let Some(err) = &self.error {
            out.push_str(&format!("ERROR: {err}\n"));
            return out;
        }

        match self.page {
            Page::History => {
                out.push_str("History:\n");
                if self.flows.is_empty() {
                    out.push_str("  (no flows captured yet)\n");
                }
                for f in &self.flows {
                    let st = f.status.map(|s| s.to_string()).unwrap_or_else(|| "...".into());
                    out.push_str(&format!(
                        "  #{:<5} {:<7} {:<24} {:<32} {:>3}  {:>8}  {:>5.0}ms\n",
                        f.id,
                        f.method,
                        f.host,
                        f.path,
                        st,
                        format_bytes(f.resp_len),
                        f.duration_ms
                    ));
                }
            }
            Page::Findings => {
                out.push_str("Findings:\n");
                if self.findings.is_empty() {
                    out.push_str("  (no findings recorded)\n");
                }
                for f in &self.findings {
                    out.push_str(&format!(
                        "  [{:<8}] {} ({} flows)\n",
                        f.severity.to_uppercase(),
                        f.title,
                        f.flow_count
                    ));
                }
            }
            Page::Extensions => {
                out.push_str("Extensions:\n");
                for e in &self.extensions {
                    let origin = if e.builtin { "BUILT-IN" } else { "LOCAL" };
                    out.push_str(&format!(
                        "  {:<24} v{:<8} [{:<8}] ops: {}\n",
                        e.name,
                        e.version,
                        origin,
                        if e.operations.is_empty() {
                            "default".into()
                        } else {
                            e.operations.join(", ")
                        }
                    ));
                }
            }
            Page::Browsers => {
                out.push_str("Browsers:\n");
                if self.browsers.is_empty() {
                    out.push_str("  (no headless browsers running)\n");
                }
                for b in &self.browsers {
                    out.push_str(&format!(
                        "  {:<6} {:<18} 127.0.0.1:{:<5} {}\n",
                        b.id, b.name, b.proxy_port, b.active_url
                    ));
                }
            }
        }
        out
    }

    fn head_node(&self) -> WireNode {
        let meta = if self.query.is_empty() {
            format!("{} · {}", self.project, self.proxy_listen)
        } else {
            format!("{} · {} · VQL: {}", self.project, self.proxy_listen, self.query)
        };
        let title = WireNode::new("title", "text").prop(
            "spans",
            json!([
                { "text": "Vexor", "style": "title" },
                { "text": format!("  {meta}"), "style": "muted" }
            ]),
        );
        let proxy_badge = WireNode::new("proxy_badge", "badge")
            .prop("text", json!(if self.proxy_running { "Proxy Active" } else { "Proxy Offline" }))
            .prop("tone", json!(if self.proxy_running { "success" } else { "error" }));
        let intercept_btn = WireNode::new("btn_intercept", "button")
            .prop("text", json!(if self.intercept_on { "Intercept ON" } else { "Forwarding" }))
            .prop("variant", json!(if self.intercept_on { "primary" } else { "quiet" }))
            .prop("keys", json!(["i"]));
        let refresh_btn = WireNode::new("btn_refresh", "button")
            .prop("text", json!("Refresh"))
            .prop("icon", json!("repeat"))
            .prop("keys", json!(["r"]));

        WireNode::new("head", "row")
            .prop("justify", json!("between"))
            .prop("align", json!("center"))
            .child(title)
            .child(
                WireNode::new("head_end", "row")
                    .prop("gap", json!("sm"))
                    .prop("align", json!("center"))
                    .children(vec![proxy_badge, intercept_btn, refresh_btn]),
            )
    }

    fn stats_node(&self) -> WireNode {
        let items = json!([
            {
                "label": "Flows",
                "value": self.total_flows.to_string(),
                "sub": format!("{} visible", self.flows.len())
            },
            {
                "label": "Intercept",
                "value": self.intercept_pending.to_string(),
                "sub": if self.intercept_on { "paused live" } else { "forwarding" },
                "tone": if self.intercept_on || self.intercept_pending > 0 { "warning" } else { "neutral" }
            },
            {
                "label": "Findings",
                "value": self.findings.len().to_string(),
                "sub": "security reports",
                "tone": if self.findings.is_empty() { "neutral" } else { "error" }
            },
            {
                "label": "Browsers",
                "value": self.browsers.len().to_string(),
                "sub": format!("{} extensions", self.extensions.len())
            }
        ]);
        WireNode::new("stats", "stats").prop("items", items)
    }

    fn nav_node(&self) -> WireNode {
        WireNode::new("nav", "tabs")
            .prop("active", json!(self.page.id()))
            .prop(
                "tabs",
                json!([
                    { "id": "history", "label": format!("History ({})", self.flows.len()) },
                    { "id": "findings", "label": format!("Findings ({})", self.findings.len()) },
                    { "id": "extensions", "label": format!("Extensions ({})", self.extensions.len()) },
                    { "id": "browsers", "label": format!("Browsers ({})", self.browsers.len()) }
                ]),
            )
    }

    fn body_node(&self) -> WireNode {
        let selected = self.selected[self.page.index()].as_deref();
        let (table, detail) = match self.page {
            Page::History => (
                self.history_table_node(),
                selected
                    .and_then(|id| self.flows.iter().find(|f| f.id.to_string() == id))
                    .map(flow_card_node),
            ),
            Page::Findings => (
                self.findings_table_node(),
                selected
                    .and_then(|id| self.findings.iter().find(|f| f.id == id))
                    .map(finding_card_node),
            ),
            Page::Extensions => (
                self.extensions_table_node(),
                selected
                    .and_then(|id| self.extensions.iter().find(|e| e.id == id))
                    .map(extension_card_node),
            ),
            Page::Browsers => (
                self.browsers_table_node(),
                selected
                    .and_then(|id| self.browsers.iter().find(|b| b.id == id))
                    .map(browser_card_node),
            ),
        };

        let Some(card) = detail else {
            return table;
        };
        WireNode::new("body", "row")
            .prop("gap", json!("md"))
            .prop("align", json!("start"))
            .child(WireNode::new("table_col", "col").prop("grow", json!(1.0)).child(table))
            .child(
                WireNode::new("detail_col", "col")
                    .prop("width", json!({ "min": "44ch", "max": "56ch" }))
                    .child(card),
            )
    }

    fn history_table_node(&self) -> WireNode {
        let rows: Vec<Value> = self
            .flows
            .iter()
            .map(|f| {
                let st_text = f.status.map(|s| s.to_string()).unwrap_or_else(|| "...".into());
                json!({
                    "id": f.id.to_string(),
                    "cells": {
                        "id": f.id.to_string(),
                        "method": { "badge": f.method, "tone": method_tone(&f.method) },
                        "host": f.host,
                        "path": f.path,
                        "status": { "badge": st_text, "tone": status_tone(f.status) },
                        "len": format_bytes(f.resp_len),
                        "ms": format!("{:.0} ms", f.duration_ms),
                    }
                })
            })
            .collect();
        let mut t = WireNode::new("history_table", "table")
            .prop("selectable", json!(true))
            .prop("empty", json!("No HTTP flows captured yet."))
            .prop(
                "columns",
                json!([
                    { "key": "id", "label": "#", "align": "end", "mono": true, "priority": 3 },
                    { "key": "method", "label": "Method", "priority": 4 },
                    { "key": "host", "label": "Host", "mono": true, "priority": 4 },
                    { "key": "path", "label": "Path", "grow": 1.0, "mono": true, "priority": 10 },
                    { "key": "status", "label": "Status", "align": "end", "priority": 5 },
                    { "key": "len", "label": "Length", "align": "end", "mono": true, "priority": 2 },
                    { "key": "ms", "label": "Time", "align": "end", "mono": true, "priority": 1 }
                ]),
            )
            .prop("rows", json!(rows));
        if let Some(sel) = &self.selected[Page::History.index()] {
            t = t.prop("selected", json!(sel));
        }
        t
    }

    fn findings_table_node(&self) -> WireNode {
        let rows: Vec<Value> = self
            .findings
            .iter()
            .map(|f| {
                json!({
                    "id": f.id,
                    "cells": {
                        "sev": { "badge": f.severity.to_uppercase(), "tone": severity_tone(&f.severity) },
                        "title": f.title,
                        "flows": f.flow_count.to_string(),
                    }
                })
            })
            .collect();
        let mut t = WireNode::new("findings_table", "table")
            .prop("selectable", json!(true))
            .prop("empty", json!("No security findings recorded yet."))
            .prop(
                "columns",
                json!([
                    { "key": "sev", "label": "Severity", "priority": 5 },
                    { "key": "title", "label": "Title", "grow": 1.0, "priority": 10 },
                    { "key": "flows", "label": "Flows", "align": "end", "mono": true, "priority": 2 }
                ]),
            )
            .prop("rows", json!(rows));
        if let Some(sel) = &self.selected[Page::Findings.index()] {
            t = t.prop("selected", json!(sel));
        }
        t
    }

    fn extensions_table_node(&self) -> WireNode {
        let rows: Vec<Value> = self
            .extensions
            .iter()
            .map(|e| {
                json!({
                    "id": e.id,
                    "cells": {
                        "name": e.name,
                        "ver": format!("v{}", e.version),
                        "src": { "badge": if e.builtin { "BUILT-IN" } else { "LOCAL" }, "tone": if e.builtin { "success" } else { "warning" } },
                        "ops": e.operations.len().to_string(),
                    }
                })
            })
            .collect();
        let mut t = WireNode::new("extensions_table", "table")
            .prop("selectable", json!(true))
            .prop("empty", json!("No extensions loaded."))
            .prop(
                "columns",
                json!([
                    { "key": "name", "label": "Extension", "grow": 1.0, "priority": 10 },
                    { "key": "ver", "label": "Version", "mono": true, "priority": 3 },
                    { "key": "src", "label": "Origin", "priority": 4 },
                    { "key": "ops", "label": "Ops", "align": "end", "mono": true, "priority": 2 }
                ]),
            )
            .prop("rows", json!(rows));
        if let Some(sel) = &self.selected[Page::Extensions.index()] {
            t = t.prop("selected", json!(sel));
        }
        t
    }

    fn browsers_table_node(&self) -> WireNode {
        let rows: Vec<Value> = self
            .browsers
            .iter()
            .map(|b| {
                json!({
                    "id": b.id,
                    "cells": {
                        "id": { "text": b.id, "dot": "success" },
                        "name": b.name,
                        "url": if b.active_url.is_empty() { "about:blank" } else { &b.active_url },
                        "port": b.proxy_port.to_string(),
                    }
                })
            })
            .collect();
        let mut t = WireNode::new("browsers_table", "table")
            .prop("selectable", json!(true))
            .prop("empty", json!("No headless browsers running."))
            .prop(
                "columns",
                json!([
                    { "key": "id", "label": "ID", "mono": true, "priority": 4 },
                    { "key": "name", "label": "Name", "priority": 5 },
                    { "key": "url", "label": "Active URL", "grow": 1.0, "mono": true, "priority": 10 },
                    { "key": "port", "label": "Proxy Port", "align": "end", "mono": true, "priority": 3 }
                ]),
            )
            .prop("rows", json!(rows));
        if let Some(sel) = &self.selected[Page::Browsers.index()] {
            t = t.prop("selected", json!(sel));
        }
        t
    }

    fn legend_node(&self) -> WireNode {
        let keys = if self.confirming.is_some() {
            json!([
                { "text": "enter", "style": "key" }, { "text": " confirm  ", "style": "muted" },
                { "text": "esc", "style": "key" }, { "text": " cancel", "style": "muted" }
            ])
        } else {
            json!([
                { "text": "↑↓", "style": "key" }, { "text": " select  ", "style": "muted" },
                { "text": "tab", "style": "key" }, { "text": " view  ", "style": "muted" },
                { "text": "a", "style": "key" }, { "text": " action  ", "style": "muted" },
                { "text": "i", "style": "key" }, { "text": " intercept  ", "style": "muted" },
                { "text": "r", "style": "key" }, { "text": " refresh  ", "style": "muted" },
                { "text": "q", "style": "key" }, { "text": " quit", "style": "muted" }
            ])
        };
        WireNode::new("legend", "row")
            .prop("justify", json!("between"))
            .prop("align", json!("center"))
            .child(WireNode::new("keys", "text").prop("spans", keys))
            .child(WireNode::new("note", "text").prop("spans", json!([{ "text": self.note, "style": "muted" }])))
    }
}

fn flow_card_node(f: &FlowRow) -> WireNode {
    let st = f.status.map(|s| s.to_string()).unwrap_or_else(|| "pending".into());
    WireNode::new("detail", "card")
        .prop("head", json!(format!("Flow #{}", f.id)))
        .prop("meta", json!(f.host))
        .prop("end", json!("detail.end"))
        .child(
            WireNode::new("detail.end", "button")
                .prop("text", json!("Send to Repeater"))
                .prop("variant", json!("primary"))
                .prop("keys", json!(["a"])),
        )
        .child(WireNode::new("detail_kv", "kv").prop(
            "items",
            json!([
                { "k": "Method", "v": f.method },
                { "k": "Host", "v": format!("{}://{}", f.scheme, f.host) },
                { "k": "Path", "v": f.path },
                { "k": "Status", "v": st },
                { "k": "Length", "v": format_bytes(f.resp_len) },
                { "k": "Latency", "v": format!("{:.1} ms", f.duration_ms) },
                { "k": "MIME", "v": if f.mime.is_empty() { "-" } else { &f.mime } },
                { "k": "Source", "v": f.source }
            ]),
        ))
        .child(
            WireNode::new("detail_bar", "row").child(
                WireNode::new("btn_delete", "button")
                    .prop("text", json!("Delete flow"))
                    .prop("variant", json!("danger")),
            ),
        )
}

fn finding_card_node(f: &FindingRow) -> WireNode {
    WireNode::new("detail", "card")
        .prop("head", json!(f.title))
        .prop("meta", json!(f.id))
        .prop("tone", json!(severity_tone(&f.severity)))
        .child(WireNode::new("detail_kv", "kv").prop(
            "items",
            json!([
                { "k": "Severity", "v": f.severity.to_uppercase() },
                { "k": "Linked flows", "v": f.flow_count.to_string() },
                { "k": "Description", "v": f.description },
                { "k": "Evidence", "v": if f.evidence.is_empty() { "-" } else { &f.evidence } }
            ]),
        ))
        .child(
            WireNode::new("detail_bar", "row").child(
                WireNode::new("btn_delete", "button")
                    .prop("text", json!("Delete finding"))
                    .prop("variant", json!("danger")),
            ),
        )
}

fn extension_card_node(e: &ExtensionRow) -> WireNode {
    let ops = if e.operations.is_empty() {
        "default".to_string()
    } else {
        e.operations.join(", ")
    };
    WireNode::new("detail", "card")
        .prop("head", json!(e.name))
        .prop("meta", json!(e.id))
        .prop("end", json!("detail.end"))
        .child(
            WireNode::new("detail.end", "button")
                .prop("text", json!("Reload"))
                .prop("variant", json!("primary"))
                .prop("keys", json!(["a"])),
        )
        .child(WireNode::new("detail_kv", "kv").prop(
            "items",
            json!([
                { "k": "ID", "v": e.id },
                { "k": "Version", "v": e.version },
                { "k": "Origin", "v": if e.builtin { "Built-in" } else { "Local plug-and-play" } },
                { "k": "Operations", "v": ops },
                { "k": "Description", "v": e.description }
            ]),
        ))
}

fn browser_card_node(b: &BrowserRow) -> WireNode {
    WireNode::new("detail", "card")
        .prop("head", json!(b.name))
        .prop("meta", json!(b.id))
        .child(WireNode::new("detail_kv", "kv").prop(
            "items",
            json!([
                { "k": "ID", "v": b.id },
                { "k": "Proxy Port", "v": format!("127.0.0.1:{}", b.proxy_port) },
                { "k": "Tabs", "v": b.tab_count.to_string() },
                { "k": "Profile", "v": b.data_dir },
                { "k": "Executable", "v": b.executable }
            ]),
        ))
        .child(
            WireNode::new("detail_bar", "row").child(
                WireNode::new("btn_delete", "button")
                    .prop("text", json!("Stop browser"))
                    .prop("variant", json!("danger")),
            ),
        )
}

fn confirm_node(risk: &Risk) -> WireNode {
    WireNode::new("confirm", "card")
        .prop("tone", json!("error"))
        .prop("head", json!(risk.ask))
        .prop("end", json!("confirm.end"))
        .child(
            WireNode::new("confirm.end", "row")
                .prop("gap", json!("sm"))
                .child(
                    WireNode::new("btn_keep", "button")
                        .prop("text", json!("Keep"))
                        .prop("variant", json!("quiet"))
                        .prop("keys", json!(["esc"])),
                )
                .child(
                    WireNode::new("btn_confirm", "button")
                        .prop("text", json!(risk.button))
                        .prop("variant", json!("danger"))
                        .prop("keys", json!(["enter"])),
                ),
        )
        .child(WireNode::new("confirm_txt", "text").prop("text", json!(risk.then)))
}

fn parse_flows(val: Option<&Value>) -> Vec<FlowRow> {
    val.and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|item| {
                    Some(FlowRow {
                        id: item.get("id")?.as_i64()?,
                        method: item.get("method").and_then(|v| v.as_str()).unwrap_or("GET").to_string(),
                        host: item.get("host").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                        path: item.get("path").and_then(|v| v.as_str()).unwrap_or("/").to_string(),
                        scheme: item.get("scheme").and_then(|v| v.as_str()).unwrap_or("https").to_string(),
                        status: item.get("status").and_then(|v| v.as_u64()).map(|n| n as u16),
                        resp_len: item
                            .get("resp_len")
                            .or_else(|| item.get("response_len"))
                            .and_then(|v| v.as_u64())
                            .unwrap_or(0) as usize,
                        duration_ms: item.get("duration_ms").and_then(|v| v.as_f64()).unwrap_or(0.0),
                        mime: item.get("mime").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                        source: item.get("source").and_then(|v| v.as_str()).unwrap_or("proxy").to_string(),
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

fn parse_findings(val: Option<&Value>) -> Vec<FindingRow> {
    val.and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|item| {
                    Some(FindingRow {
                        id: item.get("id")?.as_str()?.to_string(),
                        severity: item.get("severity").and_then(|v| v.as_str()).unwrap_or("info").to_string(),
                        title: item.get("title").and_then(|v| v.as_str()).unwrap_or("Untitled").to_string(),
                        description: item.get("description").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                        evidence: item.get("evidence").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                        flow_count: item
                            .get("flow_ids")
                            .and_then(|v| v.as_array())
                            .map(|a| a.len())
                            .unwrap_or(0),
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

fn parse_extensions(val: Option<&Value>) -> Vec<ExtensionRow> {
    val.and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|item| {
                    let m = item.get("manifest")?;
                    let ops = m
                        .get("operations")
                        .and_then(|v| v.as_array())
                        .map(|a| {
                            a.iter()
                                .filter_map(|o| o.get("id").and_then(|s| s.as_str()).map(String::from))
                                .collect()
                        })
                        .unwrap_or_default();
                    Some(ExtensionRow {
                        id: m.get("id")?.as_str()?.to_string(),
                        name: m.get("name").and_then(|v| v.as_str()).unwrap_or("Extension").to_string(),
                        version: m.get("version").and_then(|v| v.as_str()).unwrap_or("1.0.0").to_string(),
                        description: m.get("description").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                        builtin: item.get("builtin").and_then(|v| v.as_bool()).unwrap_or(false),
                        operations: ops,
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

fn parse_browsers(val: Option<&Value>) -> Vec<BrowserRow> {
    val.and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|item| {
                    let tabs = item.get("tabs").and_then(|v| v.as_array());
                    let active_url = tabs
                        .and_then(|a| {
                            a.iter()
                                .find(|t| t.get("active").and_then(|b| b.as_bool()).unwrap_or(false))
                                .or_else(|| a.first())
                                .and_then(|t| t.get("url").and_then(|u| u.as_str()))
                        })
                        .unwrap_or("")
                        .to_string();
                    Some(BrowserRow {
                        id: item.get("id")?.as_str()?.to_string(),
                        name: item.get("name").and_then(|v| v.as_str()).unwrap_or("Browser").to_string(),
                        proxy_port: item.get("proxy_port").and_then(|v| v.as_u64()).unwrap_or(0) as u16,
                        data_dir: item.get("data_dir").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                        executable: item.get("executable").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                        active_url,
                        tab_count: tabs.map(|a| a.len()).unwrap_or(0),
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Runs the native Tern Surface Protocol dashboard (or prints a scrollback card / plain-text fallback).
pub async fn run_tern_ui(
    client: VexorClient,
    query: String,
    limit: usize,
    once: bool,
    interval_ms: u64,
) -> Result<()> {
    let mut dash = TernDash::new(query, limit);
    dash.refresh(&client).await;

    let handle = tokio::runtime::Handle::current();
    let tick = Duration::from_millis(interval_ms.max(250));

    tokio::task::spawn_blocking(move || -> Result<()> {
        let Some(mut session) = TspSession::connect("vexor", env!("CARGO_PKG_VERSION"))? else {
            print!("{}", dash.render_plain());
            return Ok(());
        };

        if once {
            session.open_flow("Vexor")?;
            let (main, dock) = dash.build_tsp_view();
            session.render(main, dock)?;
            session.close()?;
            return Ok(());
        }

        session.open_screen("Vexor")?;
        let (main, dock) = dash.build_tsp_view();
        session.render(main, dock)?;
        let mut next = Instant::now() + tick;

        loop {
            let left = next.saturating_duration_since(Instant::now());
            match session.next_input(left)? {
                None => {
                    handle.block_on(dash.refresh(&client));
                    next = Instant::now() + tick;
                }
                Some(TspInput::Event { kind, node_id, value }) => match (kind.as_str(), node_id.as_str()) {
                    ("close", _) => break,
                    ("click", "btn_refresh") => {
                        handle.block_on(dash.refresh(&client));
                        dash.note = "Refreshed".into();
                        next = Instant::now() + tick;
                    }
                    ("click", "btn_intercept") => handle.block_on(dash.toggle_intercept(&client)),
                    ("click", "detail.end") => handle.block_on(dash.act_selected(&client)),
                    ("click", "btn_delete") => {
                        if let Some(id) = dash.selected[dash.page.index()].clone() {
                            if dash.risk(dash.page, &id).is_some() {
                                dash.confirming = Some((dash.page, id));
                            }
                        }
                    }
                    ("click", "btn_confirm") => handle.block_on(dash.confirm_risk(&client)),
                    ("click", "btn_keep") => dash.confirming = None,
                    ("select", "nav") => {
                        if let Some(tab) = value.as_deref().and_then(Page::from_id) {
                            dash.page = tab;
                        }
                    }
                    ("select", "history_table") => {
                        if let Some(id) = value {
                            dash.select(Page::History, &id);
                        }
                    }
                    ("select", "findings_table") => {
                        if let Some(id) = value {
                            dash.select(Page::Findings, &id);
                        }
                    }
                    ("select", "extensions_table") => {
                        if let Some(id) = value {
                            dash.select(Page::Extensions, &id);
                        }
                    }
                    ("select", "browsers_table") => {
                        if let Some(id) = value {
                            dash.select(Page::Browsers, &id);
                        }
                    }
                    _ => continue,
                },
                Some(TspInput::Key(k)) => match k.as_str() {
                    "escape" if dash.confirming.is_some() => dash.confirming = None,
                    "enter" if dash.confirming.is_some() => handle.block_on(dash.confirm_risk(&client)),
                    "escape" | "q" | "ctrl+c" => break,
                    "tab" | "]" => dash.page = dash.page.turn(false),
                    "shift+tab" | "[" => dash.page = dash.page.turn(true),
                    "up" | "k" => dash.pick(dash.page, -1),
                    "down" | "j" => dash.pick(dash.page, 1),
                    "r" => {
                        handle.block_on(dash.refresh(&client));
                        dash.note = "Refreshed".into();
                        next = Instant::now() + tick;
                    }
                    "i" => handle.block_on(dash.toggle_intercept(&client)),
                    "a" => handle.block_on(dash.act_selected(&client)),
                    _ => continue,
                },
            }
            let (main, dock) = dash.build_tsp_view();
            session.render(main, dock)?;
        }

        session.close()?;
        Ok(())
    })
    .await?
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_dash() -> TernDash {
        let mut d = TernDash::new(String::new(), 50);
        d.project = "demo-app".into();
        d.proxy_running = true;
        d.total_flows = 2;
        d.flows = vec![
            FlowRow {
                id: 10,
                method: "GET".into(),
                host: "api.example.com".into(),
                path: "/v1/users".into(),
                scheme: "https".into(),
                status: Some(200),
                resp_len: 1420,
                duration_ms: 42.0,
                mime: "application/json".into(),
                source: "proxy".into(),
            },
            FlowRow {
                id: 11,
                method: "POST".into(),
                host: "api.example.com".into(),
                path: "/v1/login".into(),
                scheme: "https".into(),
                status: Some(401),
                resp_len: 128,
                duration_ms: 19.0,
                mime: "application/json".into(),
                source: "browser".into(),
            },
        ];
        d.findings = vec![FindingRow {
            id: "f-1".into(),
            severity: "high".into(),
            title: "Missing authorization check".into(),
            description: "User B accessed User A resource.".into(),
            evidence: "HTTP 200 (1420 B)".into(),
            flow_count: 2,
        }];
        d.extensions = vec![ExtensionRow {
            id: "request-smuggler".into(),
            name: "Request Smuggler".into(),
            version: "2.0.0".into(),
            description: "CL.TE / TE.CL / H2.CL differential scanner".into(),
            builtin: true,
            operations: vec!["differential".into(), "full".into()],
        }];
        d.browsers = vec![BrowserRow {
            id: "b1".into(),
            name: "Browser b1".into(),
            proxy_port: 54001,
            data_dir: "/tmp/default".into(),
            executable: "/usr/bin/chrome".into(),
            active_url: "https://api.example.com".into(),
            tab_count: 1,
        }];
        for p in Page::ALL {
            d.pick(p, 0);
        }
        d
    }

    #[test]
    fn builds_valid_tsp_trees_and_plain_fallback_for_all_pages() {
        let mut d = sample_dash();
        for page in Page::ALL {
            d.page = page;
            let (main, dock) = d.build_tsp_view();
            assert_eq!(main.len(), 4); // head, stats, nav, body
            assert_eq!(dock.len(), 1); // legend
            let plain = d.render_plain();
            assert!(plain.contains("Vexor"));
            assert!(plain.contains("demo-app"));
        }

        d.page = Page::History;
        d.pick(Page::History, 1);
        assert_eq!(d.selected[Page::History.index()].as_deref(), Some("11"));

        d.confirming = Some((Page::History, "11".into()));
        let (_, dock) = d.build_tsp_view();
        assert_eq!(dock.len(), 2); // confirm card + legend
        assert_eq!(dock[0].id, "confirm");
    }

    #[test]
    fn cycles_tabs_forward_and_backward() {
        assert_eq!(Page::History.turn(false), Page::Findings);
        assert_eq!(Page::Browsers.turn(false), Page::History);
        assert_eq!(Page::History.turn(true), Page::Browsers);
    }
}
