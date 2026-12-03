//! Native Tern Surface Protocol (TSP) dashboard and scrollback renderer for Vexor.
//!
//! Built directly on Stencil's official `tern-sdk` following the Designing Views guide:
//! - Head row with project/proxy status badges, Toggle Intercept, and Refresh
//! - Flat 4-tile `stats` strip (Flows, Intercept Queue, Findings, Browsers)
//! - Underline `tabs` (History, Findings, Extensions, Browsers)
//! - Full-width selectable `table` beside a `44ch–56ch` detail `card` with primary action
//!   and `danger` confirm strip in the dock
//! - Automatic plain-text fallback when executed outside Tern

use std::time::{Duration, Instant};

use anyhow::Result;
use serde_json::{json, Value};
use tern_sdk::{
    nodes, spans,
    ui::{
        self, BadgeSpec, Bound, Column, Extent, Node, StatItem, TableRow, Text, TextAlign,
        TextCell, Tone, View,
    },
    Font, Input, Options, Session, SurfaceOptions,
};
use vexor_server::client::{urlencoded, VexorClient};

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
enum Msg {
    Page(String),
    Select(Page, String),
    Refresh,
    ToggleIntercept,
    Act(Page, String),
    Ask(Page, String),
    Confirm,
    Keep,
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

fn mono(v: impl Into<String>) -> Text {
    ui::span(v).style("mono").into()
}

fn method_tone(method: &str) -> Tone {
    match method {
        "GET" => Tone::Accent,
        "POST" => Tone::Success,
        "PUT" | "PATCH" => Tone::Warning,
        "DELETE" => Tone::Error,
        _ => Tone::Neutral,
    }
}

fn status_tone(status: Option<u16>) -> Tone {
    match status {
        Some(200..=299) => Tone::Success,
        Some(300..=399) => Tone::Accent,
        Some(400..=499) => Tone::Warning,
        Some(500..=599) => Tone::Error,
        _ => Tone::Neutral,
    }
}

fn severity_tone(sev: &str) -> Tone {
    match sev.to_ascii_lowercase().as_str() {
        "critical" | "high" => Tone::Error,
        "medium" => Tone::Warning,
        "low" => Tone::Accent,
        _ => Tone::Neutral,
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

    async fn apply_msg(&mut self, msg: Msg, client: &VexorClient) {
        match msg {
            Msg::Page(id) => {
                if let Some(p) = Page::from_id(&id) {
                    self.page = p;
                }
            }
            Msg::Select(page, id) => self.select(page, &id),
            Msg::Refresh => {
                self.refresh(client).await;
                self.note = "Refreshed".into();
            }
            Msg::ToggleIntercept => {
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
            Msg::Act(page, id) => match page {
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
                Page::Extensions => {
                    match client.post("/api/v1/extensions/reload", &json!({})).await {
                        Ok(_) => {
                            self.refresh(client).await;
                            self.note = "Reloaded extensions from disk".into();
                        }
                        Err(e) => self.note = format!("Reload error: {e}"),
                    }
                }
                Page::Findings | Page::Browsers => {
                    self.refresh(client).await;
                    self.note = "Refreshed".into();
                }
            },
            Msg::Ask(page, id) => {
                if self.risk(page, &id).is_some() {
                    self.confirming = Some((page, id));
                }
            }
            Msg::Confirm => {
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
            Msg::Keep => self.confirming = None,
        }
    }

    fn act_selected_msg(&self) -> Option<Msg> {
        let id = self.selected[self.page.index()].clone()?;
        Some(Msg::Act(self.page, id))
    }

    fn view(&self, plain: bool) -> View<Msg> {
        let mut main = nodes![self.head(), self.stats().key("stats"), self.nav()];
        if let Some(err) = &self.error {
            main.push(
                ui::card()
                    .key("err")
                    .tone(Tone::Error)
                    .head("Vexor API unreachable")
                    .child(ui::text(err.clone()).key("err_txt"))
                    .into(),
            );
        } else {
            main.push(self.body(plain));
        }

        let mut dock: Vec<Node<Msg>> = Vec::new();
        if let Some((page, id)) = &self.confirming {
            if let Some(risk) = self.risk(*page, id) {
                dock.push(confirm_card(&risk).into());
            }
        }
        dock.push(self.legend().into());
        View::new().main(main).dock(dock)
    }

    fn head(&self) -> ui::Row<Msg> {
        let meta = if self.query.is_empty() {
            format!("{} · {}", self.project, self.proxy_listen)
        } else {
            format!("{} · {} · VQL: {}", self.project, self.proxy_listen, self.query)
        };
        let title = ui::text(spans![
            ui::span("Vexor").style("title"),
            " ",
            ui::span(meta).style("muted"),
        ])
        .key("title");

        let proxy_badge = if self.proxy_running {
            ui::badge("Proxy Active").tone(Tone::Success)
        } else {
            ui::badge("Proxy Offline").tone(Tone::Error)
        };
        let intercept_btn = ui::button(if self.intercept_on {
            "Intercept ON"
        } else {
            "Forwarding"
        })
        .key("intercept")
        .variant(if self.intercept_on { "primary" } else { "quiet" })
        .keys(["i"])
        .on_click(Msg::ToggleIntercept);
        let refresh = ui::button("Refresh")
            .key("refresh")
            .icon("repeat")
            .keys(["r"])
            .on_click(Msg::Refresh);

        ui::row()
            .key("head")
            .justify("between")
            .align("center")
            .child(title)
            .child(
                ui::row()
                    .key("end")
                    .gap("sm")
                    .align("center")
                    .children(nodes![proxy_badge.key("proxy_status"), intercept_btn, refresh]),
            )
    }

    fn stats(&self) -> ui::Stats<Msg> {
        let mut intercept_stat = StatItem::new("Intercept", self.intercept_pending.to_string())
            .sub(if self.intercept_on { "paused live" } else { "forwarding" });
        if self.intercept_pending > 0 || self.intercept_on {
            intercept_stat = intercept_stat.tone(Tone::Warning);
        }

        let mut findings_stat = StatItem::new("Findings", self.findings.len().to_string())
            .sub("security reports");
        if !self.findings.is_empty() {
            findings_stat = findings_stat.tone(Tone::Error);
        }

        ui::stats([
            StatItem::new("Flows", self.total_flows.to_string())
                .sub(format!("{} visible", self.flows.len())),
            intercept_stat,
            findings_stat,
            StatItem::new("Browsers", self.browsers.len().to_string())
                .sub(format!("{} extensions", self.extensions.len())),
        ])
    }

    fn nav(&self) -> ui::Tabs<Msg> {
        let count = |n: usize| ui::span(n.to_string()).style("muted");
        ui::tabs()
            .key("nav")
            .active(self.page.id())
            .tab("history", spans!["History ", count(self.flows.len())])
            .tab("findings", spans!["Findings ", count(self.findings.len())])
            .tab("extensions", spans!["Extensions ", count(self.extensions.len())])
            .tab("browsers", spans!["Browsers ", count(self.browsers.len())])
            .on_select(|id| Msg::Page(id.to_owned()))
    }

    fn body(&self, plain: bool) -> Node<Msg> {
        let selected = self.selected[self.page.index()].as_deref();
        let (table, detail): (Node<Msg>, Option<ui::Card<Msg>>) = match self.page {
            Page::History => (
                self.history_table().into(),
                selected
                    .and_then(|id| self.flows.iter().find(|f| f.id.to_string() == id))
                    .map(flow_card),
            ),
            Page::Findings => (
                self.findings_table().into(),
                selected
                    .and_then(|id| self.findings.iter().find(|f| f.id == id))
                    .map(finding_card),
            ),
            Page::Extensions => (
                self.extensions_table().into(),
                selected
                    .and_then(|id| self.extensions.iter().find(|e| e.id == id))
                    .map(extension_card),
            ),
            Page::Browsers => (
                self.browsers_table().into(),
                selected
                    .and_then(|id| self.browsers.iter().find(|b| b.id == id))
                    .map(browser_card),
            ),
        };

        let mut parts: Vec<Node<Msg>> = nodes![
            ui::col()
                .key("list")
                .gap("sm")
                .grow(1.0)
                .basis(0.0)
                .child(table)
        ];
        if let Some(card) = detail {
            parts.push(
                card.key("detail")
                    .min(Bound::w(Extent::Ch(44.0)))
                    .max(Bound::w(Extent::Ch(56.0)))
                    .into(),
            );
        }
        if plain {
            ui::col().key(self.page.id()).gap("md").children(parts).into()
        } else {
            ui::row()
                .key(self.page.id())
                .gap("md")
                .align("start")
                .children(parts)
                .into()
        }
    }

    fn history_table(&self) -> ui::Table<Msg> {
        let mut t = ui::table()
            .key("history_table")
            .selectable(true)
            .empty("No HTTP flows captured yet. Route a browser or send traffic through the proxy.")
            .cols([
                Column::new("id", "#").align(TextAlign::End).mono(true).priority(3.0),
                Column::new("method", "Method").priority(4.0),
                Column::new("host", "Host").mono(true).priority(4.0),
                Column::new("path", "Path").grow(1.0).mono(true).priority(10.0),
                Column::new("status", "Status").align(TextAlign::End).priority(5.0),
                Column::new("len", "Length").align(TextAlign::End).mono(true).priority(2.0),
                Column::new("ms", "Time").align(TextAlign::End).mono(true).priority(1.0),
            ])
            .on_select(|id| Msg::Select(Page::History, id.to_owned()));

        if let Some(sel) = &self.selected[Page::History.index()] {
            t = t.selected(sel.clone());
        }
        for f in &self.flows {
            let status_cell = match f.status {
                Some(code) => BadgeSpec::new(code.to_string()).tone(status_tone(Some(code))),
                None => BadgeSpec::new("...").tone(Tone::Neutral),
            };
            t = t.row(
                TableRow::new(f.id.to_string())
                    .cell("id", f.id.to_string())
                    .cell("method", BadgeSpec::new(&f.method).tone(method_tone(&f.method)))
                    .cell("host", TextCell::new(&f.host))
                    .cell("path", TextCell::new(&f.path))
                    .cell("status", status_cell)
                    .cell("len", format_bytes(f.resp_len))
                    .cell("ms", format!("{:.0} ms", f.duration_ms)),
            );
        }
        t
    }

    fn findings_table(&self) -> ui::Table<Msg> {
        let mut t = ui::table()
            .key("findings_table")
            .selectable(true)
            .empty("No security findings recorded yet.")
            .cols([
                Column::new("sev", "Severity").priority(5.0),
                Column::new("title", "Title").grow(1.0).priority(10.0),
                Column::new("flows", "Flows").align(TextAlign::End).mono(true).priority(2.0),
            ])
            .on_select(|id| Msg::Select(Page::Findings, id.to_owned()));

        if let Some(sel) = &self.selected[Page::Findings.index()] {
            t = t.selected(sel.clone());
        }
        for f in &self.findings {
            t = t.row(
                TableRow::new(&f.id)
                    .cell(
                        "sev",
                        BadgeSpec::new(f.severity.to_uppercase()).tone(severity_tone(&f.severity)),
                    )
                    .cell("title", TextCell::new(&f.title))
                    .cell("flows", f.flow_count.to_string()),
            );
        }
        t
    }

    fn extensions_table(&self) -> ui::Table<Msg> {
        let mut t = ui::table()
            .key("extensions_table")
            .selectable(true)
            .empty("No extensions loaded.")
            .cols([
                Column::new("name", "Extension").grow(1.0).priority(10.0),
                Column::new("ver", "Version").mono(true).priority(3.0),
                Column::new("src", "Origin").priority(4.0),
                Column::new("ops", "Ops").align(TextAlign::End).mono(true).priority(2.0),
            ])
            .on_select(|id| Msg::Select(Page::Extensions, id.to_owned()));

        if let Some(sel) = &self.selected[Page::Extensions.index()] {
            t = t.selected(sel.clone());
        }
        for e in &self.extensions {
            t = t.row(
                TableRow::new(&e.id)
                    .cell("name", TextCell::new(&e.name))
                    .cell("ver", format!("v{}", e.version))
                    .cell(
                        "src",
                        if e.builtin {
                            BadgeSpec::new("BUILT-IN").tone(Tone::Success)
                        } else {
                            BadgeSpec::new("LOCAL").tone(Tone::Warning)
                        },
                    )
                    .cell("ops", e.operations.len().to_string()),
            );
        }
        t
    }

    fn browsers_table(&self) -> ui::Table<Msg> {
        let mut t = ui::table()
            .key("browsers_table")
            .selectable(true)
            .empty("No headless browsers running. Launch one from `vexor browser launch` or `vexor-gui`.")
            .cols([
                Column::new("id", "ID").mono(true).priority(4.0),
                Column::new("name", "Name").priority(5.0),
                Column::new("url", "Active URL").grow(1.0).mono(true).priority(10.0),
                Column::new("port", "Proxy Port").align(TextAlign::End).mono(true).priority(3.0),
            ])
            .on_select(|id| Msg::Select(Page::Browsers, id.to_owned()));

        if let Some(sel) = &self.selected[Page::Browsers.index()] {
            t = t.selected(sel.clone());
        }
        for b in &self.browsers {
            t = t.row(
                TableRow::new(&b.id)
                    .cell("id", TextCell::new(&b.id).dot(Tone::Success))
                    .cell("name", TextCell::new(&b.name))
                    .cell(
                        "url",
                        TextCell::new(if b.active_url.is_empty() {
                            "about:blank"
                        } else {
                            &b.active_url
                        }),
                    )
                    .cell("port", b.proxy_port.to_string()),
            );
        }
        t
    }

    fn legend(&self) -> ui::Row<Msg> {
        let key = |k: &'static str| ui::span(k).style("key");
        let muted = |s: &str| ui::span(s).style("muted");
        let keys = if self.confirming.is_some() {
            spans![key("enter"), muted(" confirm  "), key("esc"), muted(" cancel")]
        } else {
            spans![
                key("↑↓"),
                muted(" select  "),
                key("tab"),
                muted(" view  "),
                key("a"),
                muted(" action  "),
                key("i"),
                muted(" intercept  "),
                key("r"),
                muted(" refresh  "),
                key("q"),
                muted(" quit"),
            ]
        };
        ui::row()
            .key("legend")
            .justify("between")
            .align("center")
            .child(ui::text(keys).key("keys"))
            .child(ui::text(muted(&self.note)).key("note"))
    }
}

fn flow_card(f: &FlowRow) -> ui::Card<Msg> {
    let status_str = f
        .status
        .map(|s| s.to_string())
        .unwrap_or_else(|| "pending".into());
    let kv = ui::kv()
        .item("Method", ui::span(&f.method).style("strong"))
        .item("Host", mono(format!("{}://{}", f.scheme, f.host)))
        .item("Path", mono(&f.path))
        .item("Status", mono(status_str))
        .item("Length", mono(format_bytes(f.resp_len)))
        .item("Latency", mono(format!("{:.1} ms", f.duration_ms)))
        .item("MIME", mono(if f.mime.is_empty() { "-" } else { &f.mime }))
        .item("Source", mono(&f.source));
    ui::card()
        .head(format!("Flow #{}", f.id))
        .meta(&f.host)
        .end(
            ui::button("Send to Repeater")
                .key("act")
                .variant("primary")
                .keys(["a"])
                .on_click(Msg::Act(Page::History, f.id.to_string())),
        )
        .child(kv.key("kv"))
        .child(
            ui::row().key("bar").child(
                ui::button("Delete flow")
                    .key("del")
                    .variant("danger")
                    .on_click(Msg::Ask(Page::History, f.id.to_string())),
            ),
        )
}

fn finding_card(f: &FindingRow) -> ui::Card<Msg> {
    let kv = ui::kv()
        .item("Severity", ui::span(f.severity.to_uppercase()).style("strong"))
        .item("Linked flows", mono(f.flow_count.to_string()))
        .item("Description", &f.description)
        .item("Evidence", mono(if f.evidence.is_empty() { "-" } else { &f.evidence }));
    ui::card()
        .head(&f.title)
        .meta(&f.id)
        .tone(severity_tone(&f.severity))
        .child(kv.key("kv"))
        .child(
            ui::row().key("bar").child(
                ui::button("Delete finding")
                    .key("del")
                    .variant("danger")
                    .on_click(Msg::Ask(Page::Findings, f.id.clone())),
            ),
        )
}

fn extension_card(e: &ExtensionRow) -> ui::Card<Msg> {
    let ops = if e.operations.is_empty() {
        "default".to_string()
    } else {
        e.operations.join(", ")
    };
    let kv = ui::kv()
        .item("ID", mono(&e.id))
        .item("Version", mono(&e.version))
        .item("Origin", if e.builtin { "Built-in" } else { "Local plug-and-play" })
        .item("Operations", mono(ops))
        .item("Description", &e.description);
    ui::card()
        .head(&e.name)
        .meta(&e.id)
        .end(
            ui::button("Reload")
                .key("act")
                .variant("primary")
                .keys(["a"])
                .on_click(Msg::Act(Page::Extensions, e.id.clone())),
        )
        .child(kv.key("kv"))
}

fn browser_card(b: &BrowserRow) -> ui::Card<Msg> {
    let kv = ui::kv()
        .item("ID", mono(&b.id))
        .item("Proxy Port", mono(format!("127.0.0.1:{}", b.proxy_port)))
        .item("Tabs", mono(b.tab_count.to_string()))
        .item("Profile", mono(&b.data_dir))
        .item("Executable", mono(&b.executable));
    ui::card()
        .head(&b.name)
        .meta(&b.id)
        .child(kv.key("kv"))
        .child(
            ui::row().key("bar").child(
                ui::button("Stop browser")
                    .key("del")
                    .variant("danger")
                    .on_click(Msg::Ask(Page::Browsers, b.id.clone())),
            ),
        )
}

fn confirm_card(risk: &Risk) -> ui::Card<Msg> {
    let buttons = ui::row()
        .gap("sm")
        .child(
            ui::button("Keep")
                .key("keep")
                .variant("quiet")
                .keys(["esc"])
                .on_click(Msg::Keep),
        )
        .child(
            ui::button(risk.button)
                .key("go")
                .variant("danger")
                .keys(["enter"])
                .on_click(Msg::Confirm),
        );
    ui::card()
        .key("confirm")
        .tone(Tone::Error)
        .head(risk.ask.clone())
        .end(buttons)
        .child(ui::text(risk.then).key("t"))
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
        let Some(mut session) = Session::<Msg>::connect(Options::new().app("vexor"))? else {
            print!("{}", dash.view(true).plain(100));
            return Ok(());
        };
        if once {
            let sf = session.open(
                SurfaceOptions::flow()
                    .title("Vexor")
                    .font(Font::Sans)
                    .listen(false),
            )?;
            session.render(sf, dash.view(false))?;
            session.close_surface(sf, true)?;
            session.close()?;
            return Ok(());
        }
        let sf = session.open(SurfaceOptions::screen().title("Vexor").font(Font::Sans))?;
        session.render(sf, dash.view(false))?;
        let mut next = Instant::now() + tick;

        loop {
            let left = next.saturating_duration_since(Instant::now());
            match session.next(Some(left))? {
                None => {
                    handle.block_on(dash.refresh(&client));
                    next = Instant::now() + tick;
                }
                Some(Input::Msg(msg, _)) => {
                    handle.block_on(dash.apply_msg(msg, &client));
                }
                Some(Input::Key(key)) => {
                    if key.is("escape") && dash.confirming.is_some() {
                        dash.confirming = None;
                    } else if key.is("enter") && dash.confirming.is_some() {
                        handle.block_on(dash.apply_msg(Msg::Confirm, &client));
                    } else if key.is("escape") || key.is("q") || key.is("ctrl+c") {
                        break;
                    } else if key.is("tab") || key.is("]") {
                        dash.page = dash.page.turn(false);
                    } else if key.is("shift+tab") || key.is("[") {
                        dash.page = dash.page.turn(true);
                    } else if key.is("up") || key.is("k") {
                        dash.pick(dash.page, -1);
                    } else if key.is("down") || key.is("j") {
                        dash.pick(dash.page, 1);
                    } else if key.is("r") {
                        handle.block_on(dash.apply_msg(Msg::Refresh, &client));
                        next = Instant::now() + tick;
                    } else if key.is("i") {
                        handle.block_on(dash.apply_msg(Msg::ToggleIntercept, &client));
                    } else if key.is("a") {
                        if let Some(m) = dash.act_selected_msg() {
                            handle.block_on(dash.apply_msg(m, &client));
                        }
                    } else {
                        continue;
                    }
                }
                Some(Input::Event(_) | Input::Clipboard(_)) => continue,
            }
            session.render(sf, dash.view(false))?;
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
    fn renders_all_four_pages_and_plain_fallback() {
        let mut d = sample_dash();
        for page in Page::ALL {
            d.page = page;
            let rendered = d.view(true).plain(100);
            assert!(rendered.contains("Vexor"));
            assert!(rendered.contains("demo-app"));
        }
        d.page = Page::History;
        let hist = d.view(true).plain(100);
        assert!(hist.contains("/v1/users"));
        assert!(hist.contains("Flow #10"));

        d.pick(Page::History, 1);
        assert_eq!(d.selected[Page::History.index()].as_deref(), Some("11"));

        d.confirming = Some((Page::History, "11".into()));
        let with_confirm = d.view(false).plain(100);
        assert!(with_confirm.contains("Delete flow #11"));
    }

    #[test]
    fn cycles_tabs_forward_and_backward() {
        assert_eq!(Page::History.turn(false), Page::Findings);
        assert_eq!(Page::Browsers.turn(false), Page::History);
        assert_eq!(Page::History.turn(true), Page::Browsers);
    }
}
