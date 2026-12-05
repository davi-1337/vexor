//! Central VexorEngine orchestrator tying together mitmproxy, `$HOME/.vexor`
//! multi-project SQLite stores, Intercept queue, Logger, SiteMap, Findings
//! reports, Repeater, Intruder and Shared Human+AI Managed Browsers.

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use anyhow::{anyhow, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use parking_lot::{Mutex, RwLock};
use serde_json::json;
use tokio::sync::{broadcast, Semaphore};

use crate::browser::{
    detect_browsers, list_profile_dirs, BrowserInfo, BrowserManager, DetectedBrowser,
    LaunchBrowserOptions, MouseKind,
};
use crate::comparer::{diff_lines, DiffSummary};
use crate::config::{sanitize_project_name, MatchReplaceRule, Paths, ProjectInfo, Scope, Settings};
use crate::events::{Event, Frame, ProxyStatus};
use crate::extension::{
    ExtensionDocument, ExtensionInfo, ExtensionJobSnapshot, ExtensionLog, ExtensionManager,
    ExtensionRunRequest, ExtensionSaveRequest, ExtensionStoreEntry, ExtensionUiSnapshot,
};
use crate::filter::Filter;
use crate::http_raw::{parse_request, send as raw_send, SendOptions, Target};
use crate::intercept::{InterceptAction, InterceptItem, InterceptQueue, InterceptResolution};
use crate::intruder::{
    execute_one, expand_requests, initial_job_status, IntruderConfig, IntruderJob, IntruderResult, JobStatus,
    SavedIntruderJob,
};
use crate::mitm::{serialize_request_edit, serialize_response_edit, BridgeIn, MitmHandle};
use crate::model::{now, sort_flow_summaries, Finding, Flow, FlowId, FlowSort, FlowSource, FlowSummary, LogEntry, Severity, WsMessage};
use crate::repeater::{make_entry, CollectionChange, RepeaterCollection, RepeaterEntry, RepeaterState, RepeaterTab};
use crate::sitemap::{build_sitemap, SiteMapNode};
use crate::store::Store;

pub struct VexorEngine {
    paths: RwLock<Paths>,
    store: RwLock<Arc<Store>>,
    settings: Mutex<Settings>,
    mitm: Arc<MitmHandle>,
    pub browsers: Arc<BrowserManager>,
    pub extensions: Arc<ExtensionManager>,
    pub intercept: Arc<InterceptQueue>,
    repeater: Mutex<RepeaterState>,
    intruder_jobs: Arc<Mutex<HashMap<String, IntruderJob>>>,
    summaries: Mutex<Vec<FlowSummary>>,
    uid_to_id: Mutex<HashMap<String, FlowId>>,
    logs: Mutex<VecDeque<LogEntry>>,
    events_tx: broadcast::Sender<Event>,
    frames_tx: broadcast::Sender<Frame>,
}

impl VexorEngine {
    pub fn open(paths: Paths) -> Result<Arc<Self>> {
        paths.ensure()?;
        let _ = paths.save_active_project();
        let store = Arc::new(Store::open(&paths.db())?);
        let settings: Settings = store.kv_get_json("settings").unwrap_or_default();
        let mut repeater: RepeaterState = store.kv_get_json("repeater").unwrap_or_default();
        repeater.ensure_non_empty();
        let intruder_map = load_saved_intruder_jobs(&store);

        let (events_tx, _) = broadcast::channel(4096);
        let (frames_tx, _) = broadcast::channel(256);

        let mut summaries = Vec::new();
        let mut uid_to_id = HashMap::new();
        store.for_each_flow(|f| {
            let in_scope = settings
                .scope
                .contains(&f.request.host, f.request.port, &f.request.path, &f.request.url());
            uid_to_id.insert(f.uid.clone(), f.id);
            summaries.push(f.summary(in_scope));
        })?;

        let browsers = Arc::new(BrowserManager::new(events_tx.clone(), frames_tx.clone()));
        let extensions = ExtensionManager::new(&paths);

        Ok(Arc::new(Self {
            paths: RwLock::new(paths),
            store: RwLock::new(store),
            settings: Mutex::new(settings),
            mitm: Arc::new(MitmHandle::empty()),
            browsers,
            extensions,
            intercept: Arc::new(InterceptQueue::new()),
            repeater: Mutex::new(repeater),
            intruder_jobs: Arc::new(Mutex::new(intruder_map)),
            summaries: Mutex::new(summaries),
            uid_to_id: Mutex::new(uid_to_id),
            logs: Mutex::new(VecDeque::with_capacity(500)),
            events_tx,
            frames_tx,
        }))
    }

    pub fn paths(&self) -> Paths {
        self.paths.read().clone()
    }

    pub fn project_name(&self) -> String {
        self.paths.read().project.clone()
    }

    pub fn store(&self) -> Arc<Store> {
        self.store.read().clone()
    }

    // --------------------------------------------------------- Multi-Project Management
    pub fn list_projects(&self) -> Vec<ProjectInfo> {
        self.paths.read().list_project_infos()
    }

    pub fn delete_project(&self, name: &str) -> Result<()> {
        self.paths.read().delete_project_dir(name)
    }

    /// Switches the running engine to another project under `$HOME/.vexor/projects/<name>/`
    /// (creating it if it doesn't exist), reloading its SQLite database, flows, findings,
    /// repeater tabs, intruder jobs and settings live without restarting Vexor.
    pub async fn switch_project(self: &Arc<Self>, name: &str) -> Result<ProjectInfo> {
        let safe_name = sanitize_project_name(name).map_err(|e| anyhow!(e))?;
        if safe_name == self.project_name() {
            return self
                .list_projects()
                .into_iter()
                .find(|p| p.name == safe_name)
                .ok_or_else(|| anyhow!("active project '{safe_name}' is unavailable"));
        }
        let home = self.paths.read().home.clone();
        let new_paths = Paths::new(Some(home), &safe_name);
        new_paths.ensure()?;
        new_paths.save_active_project()?;

        // Stop active browsers belonging to the previous project and flush pending intercepts.
        self.browsers.stop_all().await;
        for rid in self.intercept.resolve_all(InterceptAction::Forward) {
            self.emit(Event::InterceptResolved { rid });
        }

        let old_settings = self.settings();
        let new_store = Arc::new(Store::open(&new_paths.db())?);
        let mut new_settings: Settings = new_store.kv_get_json("settings").unwrap_or_else(|| {
            // Inherit proxy host/port on brand new projects so an active proxy port stays predictable.
            Settings {
                proxy_host: old_settings.proxy_host.clone(),
                proxy_port: old_settings.proxy_port,
                ..Settings::default()
            }
        });
        let _ = new_store.kv_set_json("settings", &new_settings);

        let mut new_repeater: RepeaterState = new_store.kv_get_json("repeater").unwrap_or_default();
        new_repeater.ensure_non_empty();
        let new_intruder = load_saved_intruder_jobs(&new_store);

        let mut summaries = Vec::new();
        let mut uid_to_id = HashMap::new();
        new_store.for_each_flow(|f| {
            let in_scope = new_settings
                .scope
                .contains(&f.request.host, f.request.port, &f.request.path, &f.request.url());
            uid_to_id.insert(f.uid.clone(), f.id);
            summaries.push(f.summary(in_scope));
        })?;

        // Cancel active jobs before replacing the project store.
        for j in self.intruder_jobs.lock().values() {
            j.cancel.store(true, Ordering::Relaxed);
        }
        self.extensions.reset(&new_paths).await;

        {
            *self.paths.write() = new_paths.clone();
            {
                // Keep a metadata write from crossing the project boundary.
                let mut repeater = self.repeater.lock();
                *self.store.write() = new_store;
                *repeater = new_repeater;
            }
            *self.settings.lock() = new_settings.clone();
            *self.intruder_jobs.lock() = new_intruder;
            *self.summaries.lock() = summaries;
            *self.uid_to_id.lock() = uid_to_id;
        }

        // Update api.json project metadata if present on disk.
        let api_file = new_paths.api_file();
        if let Ok(raw) = std::fs::read_to_string(&api_file) {
            if let Ok(mut v) = serde_json::from_str::<serde_json::Value>(&raw) {
                v["project"] = json!(safe_name);
                if let Ok(updated) = serde_json::to_string_pretty(&v) {
                    let _ = std::fs::write(&api_file, updated);
                }
            }
        }

        // Sync or restart mitmproxy if proxy bind/upstream changed while running.
        if self.mitm.status().running {
            let bind_changed = old_settings.proxy_host != new_settings.proxy_host
                || old_settings.proxy_port != new_settings.proxy_port
                || old_settings.upstream_proxy != new_settings.upstream_proxy;
            if bind_changed {
                if let Err(e) = self.start_proxy().await {
                    // Restore previous port if new port is busy
                    self.log("warn", "proxy", format!("could not rebind proxy on switch: {e}"));
                    new_settings.proxy_host = old_settings.proxy_host;
                    new_settings.proxy_port = old_settings.proxy_port;
                }
            } else {
                self.mitm.push_config(&new_settings, &[]);
            }
        }

        self.log("info", "project", format!("switched active project to '{safe_name}' ({})", new_paths.project_dir.display()));
        self.emit(Event::ProjectChanged { project: safe_name.clone() });
        self.emit(Event::SettingsChanged);
        self.emit(Event::RepeaterChanged);
        self.emit(Event::FlowsCleared);

        let info = new_paths
            .list_project_infos()
            .into_iter()
            .find(|p| p.name == safe_name)
            .unwrap_or(ProjectInfo {
                name: safe_name,
                dir: new_paths.project_dir.display().to_string(),
                db_path: new_paths.db().display().to_string(),
                size_bytes: 0,
                active: true,
                updated_ts: None,
            });
        Ok(info)
    }

    pub fn subscribe_events(&self) -> broadcast::Receiver<Event> {
        self.events_tx.subscribe()
    }

    pub fn subscribe_frames(&self) -> broadcast::Receiver<Frame> {
        self.frames_tx.subscribe()
    }

    pub fn emit(&self, ev: Event) {
        let _ = self.events_tx.send(ev);
    }

    pub fn log(&self, level: &str, source: &str, msg: impl Into<String>) {
        let entry = LogEntry {
            ts: now(),
            level: level.to_string(),
            source: source.to_string(),
            msg: msg.into(),
        };
        {
            let mut logs = self.logs.lock();
            if logs.len() >= 500 {
                logs.pop_front();
            }
            logs.push_back(entry.clone());
        }
        self.emit(Event::Log { entry });
    }

    pub fn logs(&self) -> Vec<LogEntry> {
        self.logs.lock().iter().cloned().collect()
    }

    pub fn settings(&self) -> Settings {
        self.settings.lock().clone()
    }

    pub fn update_settings(&self, new_settings: Settings) -> Result<()> {
        self.store().kv_set_json("settings", &new_settings)?;
        {
            let mut s = self.settings.lock();
            *s = new_settings.clone();
        }
        {
            let mut sums = self.summaries.lock();
            for s in sums.iter_mut() {
                s.in_scope = new_settings.scope.contains(&s.host, s.port, &s.path, &s.url);
            }
        }
        self.mitm.push_config(&new_settings, &self.browsers.proxy_ports());
        self.emit(Event::SettingsChanged);
        Ok(())
    }

    pub fn set_scope(&self, scope: Scope) -> Result<()> {
        let mut s = self.settings();
        s.scope = scope;
        self.update_settings(s)
    }

    pub fn set_match_replace(&self, rules: Vec<MatchReplaceRule>) -> Result<()> {
        let mut s = self.settings();
        s.match_replace = rules;
        self.update_settings(s)
    }

    pub fn set_intercept(&self, requests: Option<bool>, responses: Option<bool>) -> Result<Settings> {
        let mut s = self.settings();
        if let Some(r) = requests {
            s.intercept_requests = r;
        }
        if let Some(r) = responses {
            s.intercept_responses = r;
        }
        self.update_settings(s.clone())?;
        Ok(s)
    }

    pub fn proxy_status(&self) -> ProxyStatus {
        self.mitm.status()
    }

    pub async fn start_proxy(self: &Arc<Self>) -> Result<ProxyStatus> {
        let paths = self.paths();
        let settings = self.settings();
        let extra = self.browsers.proxy_ports();
        let eng = Arc::clone(self);
        let eng_status = Arc::clone(self);

        self.mitm
            .start(
                &paths,
                &settings,
                extra,
                move |msg| {
                    eng.handle_bridge_msg(msg);
                },
                move |st| {
                    eng_status.emit(Event::ProxyStatus { status: st });
                },
            )
            .await?;

        self.log("info", "proxy", format!("mitmdump started on {}:{}", settings.proxy_host, settings.proxy_port));
        Ok(self.mitm.status())
    }

    pub async fn stop_proxy(&self) {
        let resolved = self.intercept.resolve_all(InterceptAction::Forward);
        for rid in resolved {
            self.emit(Event::InterceptResolved { rid });
        }
        self.mitm.stop().await;
        self.emit(Event::ProxyStatus { status: self.mitm.status() });
        self.log("info", "proxy", "mitmdump stopped");
    }

    pub async fn shutdown(&self) {
        self.extensions.shutdown().await;
        self.browsers.stop_all().await;
        self.stop_proxy().await;
    }

    fn handle_bridge_msg(self: &Arc<Self>, msg: BridgeIn) {
        let store = self.store();
        match msg {
            BridgeIn::Hello { pid, protocol } => {
                self.log("info", "mitm", format!("bridge connected (pid={pid}, protocol={protocol})"));
            }
            BridgeIn::Log { level, msg } => {
                self.log(&level, "mitm", msg);
            }
            BridgeIn::Request { flow: br, edited } => {
                let browser = br.listen_port.and_then(|p| self.browsers.browser_for_port(p));
                let req = br.into_http_request();
                let settings = self.settings();
                let in_scope = settings.scope.contains(&req.host, req.port, &req.path, &req.url());
                let flow = Flow {
                    id: 0,
                    uid: br.id.clone(),
                    ts: br.ts,
                    source: FlowSource::Proxy,
                    browser,
                    request: req,
                    response: None,
                    error: None,
                    duration_ms: None,
                    edited,
                    is_websocket: br.is_websocket,
                    tags: vec![],
                    notes: String::new(),
                    highlight: None,
                    client: br.client,
                };
                if !settings.drop_filter.trim().is_empty() {
                    if let Ok(flt) = Filter::parse(&settings.drop_filter) {
                        if !flt.is_empty() && flt.matches_flow(&flow, in_scope) {
                            return;
                        }
                    }
                }
                if let Ok(id) = store.insert_flow(&flow) {
                    let mut stored = flow;
                    stored.id = id;
                    let summary = stored.summary(in_scope);
                    self.uid_to_id.lock().insert(stored.uid.clone(), id);
                    self.summaries.lock().push(summary.clone());
                    self.emit(Event::FlowNew { flow: summary });
                }
            }
            BridgeIn::Response { id: uid, response: br } => {
                let Some(flow_id) = self.uid_to_id.lock().get(&uid).copied() else {
                    return;
                };
                let resp = br.into_http_response();
                let duration_ms = match (br.ts_start, br.ts_end) {
                    (Some(a), Some(b)) if b >= a => Some((b - a) * 1000.0),
                    _ => None,
                };
                if store.set_response(flow_id, &resp, duration_ms).is_ok() {
                    if let Ok(Some(mut flow)) = store.get_flow(flow_id) {
                        let settings = self.settings();
                        if settings.pattern_rules.iter().any(|r| r.enabled) {
                            let (auto_tags, auto_hl) = crate::patterns::apply_rules(&flow, &settings.pattern_rules);
                            let mut changed = false;
                            for t in auto_tags {
                                if !flow.tags.contains(&t) {
                                    flow.tags.push(t);
                                    changed = true;
                                }
                            }
                            if flow.highlight.is_none() && auto_hl.is_some() {
                                flow.highlight = auto_hl;
                                changed = true;
                            }
                            if changed {
                                let _ = store.set_meta(flow_id, &flow.tags, &flow.notes, flow.highlight.as_deref());
                            }
                        }
                        let in_scope = settings
                            .scope
                            .contains(&flow.request.host, flow.request.port, &flow.request.path, &flow.request.url());
                        let summary = flow.summary(in_scope);
                        {
                            let mut sums = self.summaries.lock();
                            if let Some(slot) = sums.iter_mut().find(|s| s.id == flow_id) {
                                *slot = summary.clone();
                            }
                        }
                        self.emit(Event::FlowUpdated { flow: summary });
                        self.extensions.dispatch_flow_hooks(Arc::clone(self), flow, in_scope);
                    }
                }
            }
            BridgeIn::Error { id: uid, msg } => {
                if let Some(flow_id) = self.uid_to_id.lock().get(&uid).copied() {
                    let _ = store.set_error(flow_id, &msg);
                    if let Ok(Some(flow)) = store.get_flow(flow_id) {
                        let in_scope = self
                            .settings()
                            .scope
                            .contains(&flow.request.host, flow.request.port, &flow.request.path, &flow.request.url());
                        let summary = flow.summary(in_scope);
                        if let Some(slot) = self.summaries.lock().iter_mut().find(|s| s.id == flow_id) {
                            *slot = summary.clone();
                        }
                        self.emit(Event::FlowUpdated { flow: summary });
                    }
                }
            }
            BridgeIn::Intercept { rid, phase, flow: br, response } => {
                let browser = br.listen_port.and_then(|p| self.browsers.browser_for_port(p));
                let ts = br.ts;
                let uid = br.id.clone();
                let req = br.into_http_request();
                let resp = response.map(|r| r.into_http_response());
                let settings = self.settings();
                let in_scope = settings.scope.contains(&req.host, req.port, &req.path, &req.url());

                let mut should_hold = true;
                if settings.intercept_only_in_scope && !in_scope {
                    should_hold = false;
                }
                if should_hold && !settings.intercept_filter.trim().is_empty() {
                    if let Ok(flt) = Filter::parse(&settings.intercept_filter) {
                        let tmp = Flow {
                            id: 0,
                            uid: uid.clone(),
                            ts,
                            source: FlowSource::Proxy,
                            browser: browser.clone(),
                            request: req.clone(),
                            response: resp.clone(),
                            ..Default::default()
                        };
                        if !flt.matches_flow(&tmp, in_scope) {
                            should_hold = false;
                        }
                    }
                }

                if !should_hold {
                    self.mitm.send_json(json!({ "type": "resume", "rid": rid, "action": "forward" }));
                    return;
                }

                let item = InterceptItem {
                    rid: rid.clone(),
                    uid,
                    phase,
                    browser,
                    ts,
                    request: req,
                    response: resp,
                };
                let rx = self.intercept.push(item.clone());
                self.emit(Event::InterceptQueued { item });

                let mitm = self.mitm.clone();
                let events = self.events_tx.clone();
                tokio::spawn(async move {
                    let res = rx.await.unwrap_or(InterceptResolution {
                        action: InterceptAction::Forward,
                        request: None,
                        response: None,
                    });
                    let mut payload = json!({
                        "type": "resume",
                        "rid": rid,
                        "action": match res.action {
                            InterceptAction::Forward => "forward",
                            InterceptAction::Drop => "drop",
                        },
                    });
                    if let Some(req) = res.request {
                        payload["request"] = serialize_request_edit(&req);
                    }
                    if let Some(resp) = res.response {
                        payload["response"] = serialize_response_edit(&resp);
                    }
                    mitm.send_json(payload);
                    let _ = events.send(Event::InterceptResolved { rid });
                });
            }
            BridgeIn::WsStart { id: uid } => {
                if let Some(flow_id) = self.uid_to_id.lock().get(&uid).copied() {
                    let _ = store.set_websocket(flow_id);
                    if let Some(slot) = self.summaries.lock().iter_mut().find(|s| s.id == flow_id) {
                        slot.is_websocket = true;
                        self.emit(Event::FlowUpdated { flow: slot.clone() });
                    }
                }
            }
            BridgeIn::WsMessage { id: uid, from_client, is_text, content, ts } => {
                if let Some(flow_id) = self.uid_to_id.lock().get(&uid).copied() {
                    let bytes = content
                        .as_deref()
                        .and_then(|s| STANDARD.decode(s).ok())
                        .unwrap_or_default();
                    let mut msg = WsMessage {
                        id: 0,
                        flow_id,
                        ts,
                        from_client,
                        is_text,
                        content: bytes,
                    };
                    if let Ok(mid) = store.insert_ws(&msg) {
                        msg.id = mid;
                        self.emit(Event::WsMessage { message: msg });
                    }
                }
            }
            BridgeIn::WsEnd { .. } => {}
        }
    }

    // --------------------------------------------------------- Intercept
    pub fn intercept_list(&self) -> Vec<InterceptItem> {
        self.intercept.list()
    }

    pub fn intercept_resolve(&self, rid: &str, resolution: InterceptResolution) -> bool {
        self.intercept.resolve(rid, resolution)
    }

    pub fn intercept_resolve_all(&self, action: InterceptAction) -> usize {
        self.intercept.resolve_all(action).len()
    }

    // --------------------------------------------------------- Flows & History
    pub fn query_flows(&self, query: &str, limit: usize, offset: usize, scope_only: bool) -> Result<(Vec<FlowSummary>, usize)> {
        self.query_flows_sorted(query, limit, offset, scope_only, FlowSort::Id, true)
    }

    pub fn query_flows_sorted(
        &self,
        query: &str,
        limit: usize,
        offset: usize,
        scope_only: bool,
        sort: FlowSort,
        descending: bool,
    ) -> Result<(Vec<FlowSummary>, usize)> {
        let filter = Filter::parse(query).map_err(|e| anyhow!("VQL syntax error: {e}"))?;
        let store = self.store();
        let sums = self.summaries.lock();
        let mut matched: Vec<FlowSummary> = Vec::new();
        for s in sums.iter().rev() {
            if scope_only && !s.in_scope {
                continue;
            }
            let ok = if filter.is_empty() {
                true
            } else {
                filter.matches(s, &mut || store.get_flow(s.id).ok().flatten())
            };
            if ok {
                matched.push(s.clone());
            }
        }
        if sort != FlowSort::Id || !descending {
            sort_flow_summaries(&mut matched, sort, descending);
        }
        let total = matched.len();
        let page = matched.into_iter().skip(offset).take(limit).collect();
        Ok((page, total))
    }

    pub fn get_flow(&self, id: FlowId) -> Result<Option<Flow>> {
        self.store().get_flow(id)
    }

    pub fn get_ws_messages(&self, flow_id: Option<FlowId>, limit: usize) -> Result<Vec<WsMessage>> {
        self.store().list_ws(flow_id, limit)
    }

    pub fn annotate_flow(&self, id: FlowId, tags: Vec<String>, notes: String, highlight: Option<String>) -> Result<FlowSummary> {
        let store = self.store();
        store.set_meta(id, &tags, &notes, highlight.as_deref())?;
        let flow = store.get_flow(id)?.ok_or_else(|| anyhow!("flow {id} not found"))?;
        let in_scope = self
            .settings()
            .scope
            .contains(&flow.request.host, flow.request.port, &flow.request.path, &flow.request.url());
        let summary = flow.summary(in_scope);
        if let Some(slot) = self.summaries.lock().iter_mut().find(|s| s.id == id) {
            *slot = summary.clone();
        }
        self.emit(Event::FlowUpdated { flow: summary.clone() });
        Ok(summary)
    }

    pub fn delete_flows(&self, ids: &[FlowId]) -> Result<()> {
        self.store().delete_flows(ids)?;
        self.summaries.lock().retain(|s| !ids.contains(&s.id));
        self.emit(Event::FlowsDeleted { ids: ids.to_vec() });
        Ok(())
    }

    pub fn clear_flows(&self) -> Result<()> {
        self.store().clear_flows()?;
        self.summaries.lock().clear();
        self.uid_to_id.lock().clear();
        self.emit(Event::FlowsCleared);
        Ok(())
    }

    pub fn sitemap(&self, scope_only: bool) -> Vec<SiteMapNode> {
        let sums = self.summaries.lock();
        if scope_only {
            let filtered: Vec<FlowSummary> = sums.iter().filter(|s| s.in_scope).cloned().collect();
            build_sitemap(&filtered)
        } else {
            build_sitemap(&sums)
        }
    }

    pub fn record_local_flow(
        &self,
        source: FlowSource,
        target: &Target,
        raw_req: &[u8],
        res: &anyhow::Result<crate::http_raw::RawExchange>,
    ) -> Option<FlowId> {
        self.record_flow(source, target, raw_req, res, None, true)
    }

    /// Persists extension evidence without publishing it to ordinary HTTP History.
    pub fn record_extension_flow(
        &self,
        job_id: &str,
        target: &Target,
        raw_req: &[u8],
        res: &anyhow::Result<crate::http_raw::RawExchange>,
    ) -> Option<FlowId> {
        self.record_flow(
            FlowSource::Extension,
            target,
            raw_req,
            res,
            Some(format!("extension:{job_id}")),
            false,
        )
    }

    pub fn extension_flows(&self, limit: usize, offset: usize, job_id: Option<&str>) -> Result<Vec<FlowSummary>> {
        self.store().list_extension_flows(limit, offset, job_id)
    }

    pub fn clear_extension_flows(&self) -> Result<()> {
        self.store().clear_extension_flows()?;
        self.emit(Event::ExtensionsChanged);
        Ok(())
    }

    fn record_flow(
        &self,
        source: FlowSource,
        target: &Target,
        raw_req: &[u8],
        res: &anyhow::Result<crate::http_raw::RawExchange>,
        client: Option<String>,
        publish_history: bool,
    ) -> Option<FlowId> {
        let mut req = parse_request(raw_req, target).ok()?;
        if let Ok(exchange) = res {
            if exchange.protocol == crate::http_raw::WireProtocol::Http2 {
                req.http_version = "HTTP/2".into();
            }
        }
        let mut flow = Flow {
            id: 0,
            uid: uuid::Uuid::new_v4().to_string(),
            ts: now(),
            source,
            browser: None,
            request: req,
            response: res.as_ref().ok().map(|e| e.response.clone()),
            error: res.as_ref().err().map(|e| e.to_string()),
            duration_ms: res.as_ref().ok().map(|e| e.elapsed_ms),
            edited: false,
            is_websocket: false,
            tags: vec![],
            notes: String::new(),
            highlight: None,
            client: client.or_else(|| Some("vexor".into())),
        };
        if let Ok(id) = self.store().insert_flow(&flow) {
            flow.id = id;
            if publish_history {
                let in_scope = self
                    .settings()
                    .scope
                    .contains(&flow.request.host, flow.request.port, &flow.request.path, &flow.request.url());
                let summary = flow.summary(in_scope);
                self.uid_to_id.lock().insert(flow.uid.clone(), id);
                self.summaries.lock().push(summary.clone());
                self.emit(Event::FlowNew { flow: summary });
            } else {
                self.emit(Event::ExtensionsChanged);
            }
            return Some(id);
        }
        None
    }

    // --------------------------------------------------------- Findings (AI / Operator Reports)
    pub fn findings(&self) -> Result<Vec<Finding>> {
        self.store().list_findings()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn add_finding(
        &self,
        severity: Severity,
        title: String,
        host: String,
        path: String,
        summary: String,
        steps_to_reproduce: String,
        impact: String,
        flow_ids: Vec<FlowId>,
    ) -> Result<Finding> {
        let mut f = Finding {
            id: 0,
            ts: now(),
            severity,
            title,
            host,
            path,
            summary,
            steps_to_reproduce,
            impact,
            flow_ids,
        };
        f.id = self.store().insert_finding(&f)?;
        self.emit(Event::FindingsChanged);
        Ok(f)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn update_finding(
        &self,
        id: i64,
        severity: Severity,
        title: String,
        host: String,
        path: String,
        summary: String,
        steps_to_reproduce: String,
        impact: String,
        flow_ids: Vec<FlowId>,
    ) -> Result<Finding> {
        let existing_ts = self
            .store()
            .list_findings()?
            .into_iter()
            .find(|x| x.id == id)
            .map(|x| x.ts)
            .ok_or_else(|| anyhow!("finding {id} not found"))?;
        let f = Finding {
            id,
            ts: existing_ts,
            severity,
            title,
            host,
            path,
            summary,
            steps_to_reproduce,
            impact,
            flow_ids,
        };
        if !self.store().update_finding(&f)? {
            return Err(anyhow!("finding {id} not found"));
        }
        self.emit(Event::FindingsChanged);
        Ok(f)
    }

    pub fn delete_finding(&self, id: i64) -> Result<()> {
        self.store().delete_finding(id)?;
        self.emit(Event::FindingsChanged);
        Ok(())
    }

    pub fn clear_findings(&self) -> Result<()> {
        self.store().clear_findings()?;
        self.emit(Event::FindingsChanged);
        Ok(())
    }

    // --------------------------------------------------------- Ad-hoc HTTP Send (Logger)
    /// Sends a raw HTTP/1.x request without creating a Repeater tab; recorded as `FlowSource::Logger`.
    pub async fn send_ad_hoc(
        &self,
        target: Target,
        raw_request: String,
        opts: SendOptions,
    ) -> RepeaterEntry {
        let res = raw_send(&target, raw_request.as_bytes(), &opts).await;
        let flow_id = self.record_local_flow(FlowSource::Logger, &target, raw_request.as_bytes(), &res);
        make_entry(target, raw_request, flow_id, opts, res)
    }

    // --------------------------------------------------------- Repeater
    pub fn repeater_tabs(&self) -> Vec<RepeaterTab> {
        self.repeater.lock().tabs.clone()
    }

    pub fn repeater_collections(&self) -> Vec<RepeaterCollection> {
        self.repeater.lock().collections()
    }

    pub fn repeater_create_collection(&self, name: &str) -> Result<()> {
        self.change_repeater_collection(CollectionChange::Create(name))
    }

    pub fn repeater_rename_collection(&self, old: &str, new: &str) -> Result<()> {
        self.change_repeater_collection(CollectionChange::Rename(old, new))
    }

    pub fn repeater_delete_collection(&self, name: &str) -> Result<()> {
        self.change_repeater_collection(CollectionChange::Delete(name))
    }

    pub fn repeater_set_collection_collapsed(&self, name: &str, collapsed: bool) -> Result<()> {
        self.change_repeater_collection(CollectionChange::SetCollapsed(name, collapsed))
    }

    pub fn repeater_move_tab(&self, tab_id: &str, collection: &str) -> Result<()> {
        let mut state = self.repeater.lock();
        let name = collection.trim();
        if !state.has_collection(name) {
            return Err(anyhow!("collection '{name}' not found"));
        }
        self.set_repeater_tab_field(&mut state, tab_id, |tab| &mut tab.collection, name)
    }

    pub fn repeater_set_tab_open(&self, tab_id: &str, open: bool) -> Result<()> {
        self.set_repeater_tab_field(&mut self.repeater.lock(), tab_id, |tab| &mut tab.open, open)
    }

    fn set_repeater_tab_field<T, V>(
        &self,
        state: &mut RepeaterState,
        tab_id: &str,
        field: fn(&mut RepeaterTab) -> &mut T,
        value: V,
    ) -> Result<()>
    where
        T: PartialEq<V> + From<V>,
    {
        let index = state.tabs.iter().position(|tab| tab.id == tab_id)
            .ok_or_else(|| anyhow!("tab '{tab_id}' not found"))?;
        let slot = field(&mut state.tabs[index]);
        if *slot == value {
            return Ok(());
        }
        let previous = std::mem::replace(slot, value.into());
        if let Err(error) = self.save_repeater_locked(state) {
            *field(&mut state.tabs[index]) = previous;
            return Err(error);
        }
        Ok(())
    }

    fn change_repeater_collection(&self, change: CollectionChange<'_>) -> Result<()> {
        self.repeater.lock().change_collection(change, |state| self.save_repeater_locked(state))
    }

    fn save_repeater_locked(&self, state: &RepeaterState) -> Result<()> {
        self.store.read().kv_set_json("repeater", state)?;
        self.emit(Event::RepeaterChanged);
        Ok(())
    }

    fn save_repeater(&self) {
        let _ = self.save_repeater_locked(&self.repeater.lock());
    }

    pub fn repeater_new_tab(&self, name: Option<String>) -> RepeaterTab {
        self.repeater_new_tab_in_collection(name, crate::repeater::DEFAULT_COLLECTION.to_string())
    }

    pub fn repeater_new_tab_in_collection(&self, name: Option<String>, collection: String) -> RepeaterTab {
        let mut state = self.repeater.lock();
        let tab = state.new_tab_in_collection(name, collection).clone();
        let _ = self.save_repeater_locked(&state);
        tab
    }

    pub fn repeater_create_custom_tab(
        &self,
        name: String,
        target: Target,
        raw_request: String,
        options: Option<SendOptions>,
    ) -> RepeaterTab {
        let tab = RepeaterTab {
            id: uuid::Uuid::new_v4().to_string(),
            name,
            collection: crate::repeater::DEFAULT_COLLECTION.to_string(),
            open: true,
            target,
            request_raw: raw_request,
            options: options.unwrap_or_default(),
            history: Vec::new(),
        };
        let mut state = self.repeater.lock();
        state.tabs.push(tab.clone());
        let _ = self.save_repeater_locked(&state);
        tab
    }

    pub fn repeater_from_flow(&self, flow_id: FlowId) -> Result<RepeaterTab> {
        let flow = self.store().get_flow(flow_id)?.ok_or_else(|| anyhow!("flow {flow_id} not found"))?;
        let tab = RepeaterTab::from_flow(&flow);
        let mut state = self.repeater.lock();
        state.tabs.push(tab.clone());
        self.save_repeater_locked(&state)?;
        Ok(tab)
    }

    /// Save the visible editor, optionally opening a copy in the same transaction.
    pub fn repeater_save_editor(&self, draft: &RepeaterTab, copy: Option<RepeaterTab>) -> Result<()> {
        let mut state = self.repeater.lock();
        state.update_draft(draft)?;
        if let Some(copy) = copy {
            state.upsert_tab(copy);
        }
        self.save_repeater_locked(&state)
    }

    pub fn repeater_update_tab(&self, tab: RepeaterTab) -> Result<()> {
        let mut state = self.repeater.lock();
        state.upsert_tab(tab);
        self.save_repeater_locked(&state)
    }

    pub fn repeater_close_tab(&self, tab_id: &str) {
        {
            let mut st = self.repeater.lock();
            st.tabs.retain(|t| t.id != tab_id);
            st.ensure_non_empty();
        }
        self.save_repeater();
    }

    /// Reorders a Repeater tab relative to `target_id` (before or after) and persists the order.
    pub fn repeater_reorder_tab(&self, from_id: &str, target_id: &str, after: bool) {
        if from_id == target_id {
            return;
        }
        let changed = {
            let mut st = self.repeater.lock();
            let from_idx = st.tabs.iter().position(|t| t.id == from_id);
            let target_idx = st.tabs.iter().position(|t| t.id == target_id);
            if let (Some(fi), Some(ti)) = (from_idx, target_idx) {
                let item = st.tabs.remove(fi);
                let mut insert_at = if fi < ti { ti - 1 } else { ti };
                if after {
                    insert_at += 1;
                }
                let insert_at = insert_at.min(st.tabs.len());
                st.tabs.insert(insert_at, item);
                true
            } else {
                false
            }
        };
        if changed {
            self.save_repeater();
        }
    }

    pub async fn repeater_send(
        &self,
        tab_id: Option<&str>,
        target: Target,
        raw_request: String,
        opts: SendOptions,
    ) -> RepeaterEntry {
        let res = raw_send(&target, raw_request.as_bytes(), &opts).await;
        let flow_id = self.record_local_flow(FlowSource::Repeater, &target, raw_request.as_bytes(), &res);
        let Some(tid) = tab_id else {
            return make_entry(target, raw_request, flow_id, opts, res);
        };
        let entry = {
            let mut st = self.repeater.lock();
            if let Some(t) = st.tabs.iter_mut().find(|t| t.id == tid) {
                t.target.clone_from(&target);
                t.request_raw.clone_from(&raw_request);
                t.options.clone_from(&opts);
            }
            let entry = make_entry(target, raw_request, flow_id, opts, res);
            st.push_history(tid, entry.clone());
            entry
        };
        self.save_repeater();
        entry
    }

    // --------------------------------------------------------- Intruder
    fn save_intruder_jobs(&self) {
        let saved: Vec<SavedIntruderJob> = {
            let jobs = self.intruder_jobs.lock();
            let mut v: Vec<SavedIntruderJob> = jobs
                .values()
                .map(|j| SavedIntruderJob {
                    status: j.status.clone(),
                    results: j.results.clone(),
                })
                .collect();
            v.sort_by(|a, b| b.status.started_at.partial_cmp(&a.status.started_at).unwrap_or(std::cmp::Ordering::Equal));
            v.truncate(30);
            v
        };
        let _ = self.store().kv_set_json("intruder_jobs", &saved);
    }

    pub fn intruder_start(self: &Arc<Self>, cfg: IntruderConfig) -> Result<JobStatus> {
        let expanded = expand_requests(&cfg)?;
        let total = expanded.len();
        let id = uuid::Uuid::new_v4().to_string();
        let status = initial_job_status(id.clone(), &cfg, total);
        let cancel = Arc::new(AtomicBool::new(false));
        self.intruder_jobs.lock().insert(
            id.clone(),
            IntruderJob {
                status: status.clone(),
                results: Vec::with_capacity(total),
                cancel: cancel.clone(),
            },
        );
        self.emit(Event::Intruder { job: status.clone() });

        let engine = Arc::clone(self);
        let job_id = id.clone();
        tokio::spawn(async move {
            let sem = Arc::new(Semaphore::new(cfg.concurrency.clamp(1, 64)));
            let mut handles = Vec::with_capacity(expanded.len());
            for (idx, (raw, payloads)) in expanded.into_iter().enumerate() {
                let permit = sem.clone().acquire_owned().await;
                let eng = Arc::clone(&engine);
                let cfg_c = cfg.clone();
                let jid = job_id.clone();
                let cancel_c = cancel.clone();
                handles.push(tokio::spawn(async move {
                    let _p = permit;
                    let (mut r, ex_opt) = execute_one(
                        &cfg_c.target,
                        &raw,
                        &cfg_c.options,
                        cfg_c.grep.as_deref(),
                        cfg_c.grep_regex,
                        cfg_c.grep_extract.as_deref(),
                        cfg_c.delay_ms,
                        &cancel_c,
                    )
                    .await;
                    r.index = idx;
                    r.payloads = payloads;
                    if cfg_c.record_flows {
                        let exchange_res = match ex_opt {
                            Some(ex) => Ok(ex),
                            None => Err(anyhow!("{}", r.error.as_deref().unwrap_or("intruder error"))),
                        };
                        r.flow_id = eng.record_local_flow(FlowSource::Intruder, &cfg_c.target, raw.as_bytes(), &exchange_res);
                    }
                    let mut jobs = eng.intruder_jobs.lock();
                    if let Some(job) = jobs.get_mut(&jid) {
                        job.results.push(r);
                        job.status.done += 1;
                        if job.status.done % 5 == 0 || job.status.done == job.status.total {
                            eng.emit(Event::Intruder { job: job.status.clone() });
                        }
                    }
                }));
            }
            for h in handles {
                let _ = h.await;
            }
            let final_status = {
                let mut jobs = engine.intruder_jobs.lock();
                if let Some(job) = jobs.get_mut(&job_id) {
                    job.results.sort_by_key(|r| r.index);
                    job.status.running = false;
                    job.status.cancelled = cancel.load(Ordering::Relaxed);
                    job.status.finished_at = Some(now());
                    Some(job.status.clone())
                } else {
                    None
                }
            };
            engine.save_intruder_jobs();
            if let Some(st) = final_status {
                engine.emit(Event::Intruder { job: st });
            }
        });

        Ok(status)
    }

    pub fn intruder_cancel(&self, id: &str) -> bool {
        let jobs = self.intruder_jobs.lock();
        if let Some(j) = jobs.get(id) {
            j.cancel.store(true, Ordering::Relaxed);
            true
        } else {
            false
        }
    }

    pub fn intruder_jobs(&self) -> Vec<JobStatus> {
        let mut out: Vec<JobStatus> = self.intruder_jobs.lock().values().map(|j| j.status.clone()).collect();
        out.sort_by(|a, b| b.started_at.partial_cmp(&a.started_at).unwrap_or(std::cmp::Ordering::Equal));
        out
    }

    pub fn intruder_job_detail(&self, id: &str) -> Option<(JobStatus, Vec<IntruderResult>)> {
        self.intruder_jobs
            .lock()
            .get(id)
            .map(|j| (j.status.clone(), j.results.clone()))
    }

    // --------------------------------------------------------- JavaScript Extensions
    pub fn extension_list(&self) -> Vec<ExtensionInfo> {
        self.extensions.list()
    }

    pub fn extension_load_errors(&self) -> Vec<String> {
        self.extensions.load_errors()
    }

    pub fn extension_document(&self, id: &str) -> Option<ExtensionDocument> {
        self.extensions.document(id)
    }

    pub fn extension_validate(&self, request: ExtensionSaveRequest) -> Result<()> {
        ExtensionManager::validate_document(&request)
    }

    pub fn extension_save(&self, request: ExtensionSaveRequest) -> Result<ExtensionDocument> {
        let document = self.extensions.save(&self.paths(), request)?;
        self.emit(Event::ExtensionsChanged);
        Ok(document)
    }

    pub fn extension_delete(&self, id: &str) -> Result<bool> {
        let deleted = self.extensions.delete(&self.paths(), id)?;
        if deleted {
            self.emit(Event::ExtensionsChanged);
        }
        Ok(deleted)
    }

    pub fn extension_jobs(&self) -> Vec<ExtensionJobSnapshot> {
        self.extensions.jobs()
    }

    pub fn extension_job(&self, id: &str) -> Option<ExtensionJobSnapshot> {
        self.extensions.job(id)
    }

    pub fn extension_start(self: &Arc<Self>, request: ExtensionRunRequest) -> Result<ExtensionJobSnapshot> {
        let snapshot = self.extensions.start(self.clone(), request)?;
        self.log("info", "extensions", format!("started extension job {}", snapshot.id));
        Ok(snapshot)
    }

    pub fn extension_cancel(&self, id: &str) -> bool {
        let cancelled = self.extensions.cancel(id);
        self.emit(Event::ExtensionsChanged);
        cancelled
    }

    pub fn extension_reload(&self) {
        self.extensions.reload(&self.paths());
        self.emit(Event::ExtensionsChanged);
    }

    pub fn extension_fingerprint(&self) -> u64 {
        crate::extension::ExtensionManager::fingerprint(&self.paths())
    }

    pub fn extension_store_catalog(&self) -> Vec<ExtensionStoreEntry> {
        self.extensions.store_catalog()
    }

    pub fn extension_install_from_catalog(&self, id: &str) -> Result<ExtensionInfo> {
        let info = self.extensions.install_from_catalog(&self.paths(), id)?;
        self.emit(Event::ExtensionsChanged);
        Ok(info)
    }

    pub fn extension_install_from_dir(&self, dir: &std::path::Path) -> Result<ExtensionInfo> {
        let info = self.extensions.install_from_dir(&self.paths(), dir)?;
        self.emit(Event::ExtensionsChanged);
        Ok(info)
    }

    pub async fn extension_install_from_url(&self, url: &str) -> Result<ExtensionInfo> {
        let paths = self.paths();
        let info = self.extensions.install_from_url(&paths, url).await?;
        self.emit(Event::ExtensionsChanged);
        Ok(info)
    }

    pub fn extension_set_enabled(&self, id: &str, enabled: bool) -> Result<ExtensionInfo> {
        let info = self.extensions.set_enabled(&self.paths(), id, enabled)?;
        self.emit(Event::ExtensionsChanged);
        Ok(info)
    }

    pub fn extension_uninstall(&self, id: &str) -> Result<bool> {
        let removed = self.extensions.uninstall(&self.paths(), id)?;
        if removed {
            self.emit(Event::ExtensionsChanged);
        }
        Ok(removed)
    }

    pub fn extension_output(&self, id: &str) -> Vec<ExtensionLog> {
        self.extensions.output(id)
    }

    pub fn extension_clear_output(&self, id: &str) {
        self.extensions.clear_output(id);
        self.emit(Event::ExtensionsChanged);
    }

    pub fn extension_storage_get(&self, extension_id: &str) -> serde_json::Value {
        let key = format!("ext_storage:{extension_id}");
        self.store()
            .kv_get_json(&key)
            .unwrap_or_else(|| json!({}))
    }

    pub fn extension_storage_set(&self, extension_id: &str, value: serde_json::Value) {
        let key = format!("ext_storage:{extension_id}");
        let _ = self.store().kv_set_json(&key, &value);
    }

    pub fn extension_render_ui(
        &self,
        extension_id: &str,
        tab_id: &str,
    ) -> Option<ExtensionUiSnapshot> {
        self.extensions.render_ui(self, extension_id, tab_id)
    }

    pub fn extension_ui_action(
        self: &Arc<Self>,
        extension_id: &str,
        tab_id: &str,
        action: &str,
        payload: serde_json::Value,
    ) -> Result<()> {
        self.extensions
            .handle_ui_action(self, extension_id, tab_id, action, payload)
    }

    pub fn extension_context_menu(
        self: &Arc<Self>,
        extension_id: &str,
        menu_id: &str,
        flow_id: FlowId,
    ) -> Result<()> {
        let flow = self
            .get_flow(flow_id)?
            .ok_or_else(|| anyhow!("flow #{flow_id} not found"))?;
        let in_scope = self.settings().scope.contains(
            &flow.request.host,
            flow.request.port,
            &flow.request.path,
            &flow.request.url(),
        );
        self.extensions
            .handle_context_menu(self, extension_id, menu_id, &flow, in_scope)
    }

    pub fn apply_extension_flow_update(
        &self,
        flow_id: FlowId,
        add_tags: &[String],
        note: Option<&str>,
        highlight: Option<&str>,
    ) -> Result<()> {
        let store = self.store();
        let Some(mut flow) = store.get_flow(flow_id)? else {
            return Ok(());
        };
        let mut changed = false;
        for t in add_tags {
            let t = t.trim();
            if !t.is_empty() && !flow.tags.iter().any(|existing| existing == t) {
                flow.tags.push(t.to_string());
                changed = true;
            }
        }
        if let Some(n) = note {
            if !n.trim().is_empty() && !flow.notes.contains(n) {
                if !flow.notes.is_empty() {
                    flow.notes.push('\n');
                }
                flow.notes.push_str(n);
                changed = true;
            }
        }
        if let Some(hl) = highlight {
            if !hl.trim().is_empty() && flow.highlight.as_deref() != Some(hl) {
                flow.highlight = Some(hl.to_string());
                changed = true;
            }
        }
        if changed {
            store.set_meta(flow_id, &flow.tags, &flow.notes, flow.highlight.as_deref())?;
            let in_scope = self.settings().scope.contains(
                &flow.request.host,
                flow.request.port,
                &flow.request.path,
                &flow.request.url(),
            );
            let summary = flow.summary(in_scope);
            {
                let mut sums = self.summaries.lock();
                if let Some(slot) = sums.iter_mut().find(|s| s.id == flow_id) {
                    *slot = summary.clone();
                }
            }
            self.emit(Event::FlowUpdated { flow: summary });
        }
        Ok(())
    }

    // --------------------------------------------------------- Browsers
    pub fn detected_browsers(&self) -> Vec<DetectedBrowser> {
        detect_browsers()
    }

    pub fn browser_profiles(&self) -> Vec<String> {
        list_profile_dirs(&self.paths().browsers_dir())
    }

    pub async fn launch_browser(&self, opts: LaunchBrowserOptions) -> Result<BrowserInfo> {
        let browsers_dir = self.paths().browsers_dir();
        let s = self.settings();
        let mitm = self.mitm.clone();
        let settings_clone = s.clone();
        let info = self
            .browsers
            .launch(
                &browsers_dir,
                s.browser_executable.as_deref(),
                s.browser_width,
                s.browser_height,
                opts,
                move |ports| {
                    mitm.push_config(&settings_clone, &ports);
                },
            )
            .await?;
        self.log("info", "browser", format!("launched {} (proxy 127.0.0.1:{}, data_dir={})", info.id, info.proxy_port, info.data_dir));
        Ok(info)
    }

    pub async fn stop_browser(&self, id: &str) -> Result<()> {
        let s = self.settings();
        let mitm = self.mitm.clone();
        self.browsers
            .stop(id, move |ports| {
                mitm.push_config(&s, &ports);
            })
            .await?;
        self.log("info", "browser", format!("stopped {id}"));
        Ok(())
    }

    pub async fn stop_all_browsers(&self) {
        self.browsers.stop_all().await;
        self.mitm.push_config(&self.settings(), &[]);
        self.log("info", "browser", "stopped all managed browsers");
    }

    pub async fn change_browser_data_dir(&self, id: &str, data_dir: PathBuf) -> Result<BrowserInfo> {
        let browsers_dir = self.paths().browsers_dir();
        let s = self.settings();
        let mitm = self.mitm.clone();
        let s_clone = s.clone();
        let info = self
            .browsers
            .change_data_dir(
                id,
                data_dir,
                &browsers_dir,
                s.browser_executable.as_deref(),
                move |ports| {
                    mitm.push_config(&s_clone, &ports);
                },
            )
            .await?;
        self.log("info", "browser", format!("relaunched {id} with data_dir={}", info.data_dir));
        Ok(info)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn browser_mouse(
        &self,
        id: &str,
        kind: MouseKind,
        x: f32,
        y: f32,
        button: &str,
        buttons: i32,
        click_count: i32,
        delta_x: f32,
        delta_y: f32,
        modifiers: i32,
    ) -> Result<()> {
        self.browsers
            .dispatch_mouse(id, kind, x, y, button, buttons, click_count, delta_x, delta_y, modifiers)
    }

    pub fn browser_bring_to_front(&self, id: &str) -> Result<()> {
        self.browsers.bring_to_front(id)
    }

    pub fn browser_edit_command(&self, id: &str, command: &str) -> Result<()> {
        self.browsers.dispatch_edit_command(id, command)
    }

    pub fn browser_key(&self, id: &str, kind: &str, key: &str, code: &str, text: Option<&str>, modifiers: i32) -> Result<()> {
        self.browsers.dispatch_key(id, kind, key, code, text, modifiers)
    }

    // --------------------------------------------------------- Pattern Matching & Helpers
    pub fn set_pattern_rules(&self, rules: Vec<crate::patterns::PatternRule>) -> Result<()> {
        let mut s = self.settings();
        s.pattern_rules = rules;
        self.update_settings(s)
    }

    pub fn search_pattern(
        &self,
        pattern: &str,
        is_regex: bool,
        case_insensitive: bool,
        target: crate::patterns::PatternTarget,
        limit: usize,
    ) -> Result<Vec<crate::patterns::PatternHit>> {
        if pattern.trim().is_empty() {
            return Ok(Vec::new());
        }
        let rx = crate::patterns::compile_pattern(pattern, is_regex, case_insensitive)?;
        let ids: Vec<FlowId> = self.summaries.lock().iter().rev().map(|s| s.id).collect();
        let store = self.store();
        let mut hits = Vec::new();
        for id in ids {
            if let Ok(Some(flow)) = store.get_flow(id) {
                let mut f_hits = crate::patterns::search_flow(&flow, &rx, target, 4);
                hits.append(&mut f_hits);
                if hits.len() >= limit {
                    hits.truncate(limit);
                    break;
                }
            }
        }
        Ok(hits)
    }

    pub fn compare(&self, left: &str, right: &str) -> DiffSummary {
        diff_lines(left, right)
    }
}

fn load_saved_intruder_jobs(store: &Store) -> HashMap<String, IntruderJob> {
    let saved: Vec<SavedIntruderJob> = store.kv_get_json("intruder_jobs").unwrap_or_default();
    let mut map = HashMap::with_capacity(saved.len());
    for mut item in saved {
        item.status.running = false;
        map.insert(
            item.status.id.clone(),
            IntruderJob {
                status: item.status,
                results: item.results,
                cancel: Arc::new(AtomicBool::new(false)),
            },
        );
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn repeater_collections_migrate_legacy_json_and_persist_empty_collapsed_groups() {
        let temp = tempfile::tempdir().unwrap();
        let paths = Paths::new(Some(temp.path().to_owned()), "collections");
        paths.ensure().unwrap();
        let mut a = RepeaterTab::blank(1);
        a.collection = "  Notes  ".into();
        a.open = false;
        let mut b = RepeaterTab::blank(2);
        b.collection = " \t".into();
        let mut c = RepeaterTab::blank(3);
        c.collection = "Notes".into();
        let store = Store::open(&paths.db()).unwrap();
        store.kv_set_json("repeater", &json!({ "tabs": [a, b, c] })).unwrap();
        drop(store);

        let engine = VexorEngine::open(paths.clone()).unwrap();
        let flags = |engine: &VexorEngine| engine.repeater_collections().into_iter()
            .map(|c| (c.name, c.collapsed)).collect::<std::collections::BTreeMap<_, _>>();
        assert_eq!(flags(&engine), [("Default".into(), false), ("Notes".into(), false)].into());
        assert_eq!(engine.repeater_tabs().iter().map(|t| t.collection.as_str()).collect::<Vec<_>>(),
                   ["Notes", "Default", "Notes"]);
        engine.repeater_create_collection(" Archive ").unwrap();
        engine.repeater_set_collection_collapsed("Archive", true).unwrap();
        engine.repeater_set_collection_collapsed("Default", true).unwrap();
        drop(engine);

        let engine = VexorEngine::open(paths).unwrap();
        assert_eq!(flags(&engine), [("Default".into(), true), ("Notes".into(), false), ("Archive".into(), true)].into());
        let tabs = engine.repeater_tabs();
        assert_eq!(tabs.iter().map(|t| (&t.id, t.open)).collect::<Vec<_>>(),
                   [(&a.id, false), (&b.id, true), (&c.id, true)]);
        assert!(tabs.iter().all(|t| t.collection != "Archive"));
    }

    #[test]
    fn repeater_collections_rename_delete_preserve_open_and_closed_tab_histories() {
        let temp = tempfile::tempdir().unwrap();
        let paths = Paths::new(Some(temp.path().to_owned()), "collections");
        let engine = VexorEngine::open(paths.clone()).unwrap();
        let mut closed = engine.repeater_new_tab_in_collection(None, "  Work ".into());
        assert_eq!(closed.collection, "Work");
        closed.history.push(RepeaterEntry {
            id: "stored-entry".into(), ts: 1.0, flow_id: Some(7),
            target: closed.target.clone(), request_raw: closed.request_raw.clone(),
            protocol: crate::http_raw::WireProtocol::Http1,
            options: Some(SendOptions { timeout_ms: 1_234, ..SendOptions::default() }),
            response: Some(crate::model::HttpResponse { status: 200, body: vec![0, 255], ..Default::default() }),
            elapsed_ms: Some(12.0), ttfb_ms: Some(5.0), error: None,
        });
        let closed_id = closed.id.clone();
        let saved_history = json!(closed.history);
        engine.repeater_update_tab(closed).unwrap();
        engine.repeater_set_tab_open(&closed_id, false).unwrap();
        let mut open = engine.repeater_tabs().remove(0);
        open.collection = " Inbox  ".into();
        engine.repeater_update_tab(open).unwrap();
        assert!(engine.repeater_collections().iter().any(|c| c.name == "Inbox"));
        assert_eq!(engine.repeater_tabs()[0].collection, "Inbox");
        assert!(engine.repeater_move_tab(&closed_id, "Missing").is_err());
        assert!(engine.repeater_set_tab_open("missing-id", false).is_err());
        engine.repeater_move_tab(&closed_id, " Inbox ").unwrap();

        let mut expected = engine.repeater_tabs();
        assert_eq!(expected[1].collection, "Inbox");
        assert!(!expected[1].open);
        assert_eq!(json!(expected[1].history), saved_history);
        engine.repeater_set_collection_collapsed("Inbox", true).unwrap();
        let mut events = engine.subscribe_events();
        engine.repeater_rename_collection(" Inbox", " Review ").unwrap();
        assert!(matches!(events.try_recv(), Ok(Event::RepeaterChanged)));
        for tab in &mut expected {
            tab.collection = "Review".into();
        }
        assert_eq!(json!(engine.repeater_tabs()), json!(expected));
        assert!(engine.repeater_collections().iter().any(|c| c.name == "Review" && c.collapsed));
        assert!(!engine.repeater_collections().iter().any(|c| c.name == "Inbox"));
        engine.repeater_delete_collection("Review").unwrap();
        assert!(matches!(events.try_recv(), Ok(Event::RepeaterChanged)));
        drop(engine);

        let reopened = VexorEngine::open(paths).unwrap();
        for tab in &mut expected {
            tab.collection = "Default".into();
        }
        assert_eq!(json!(reopened.repeater_tabs()), json!(expected));
        assert!(!reopened.repeater_collections().iter().any(|c| c.name == "Review"));
        assert!(reopened.repeater_collections().iter().any(|c| c.name == "Work"));
        assert!(!reopened.repeater_collections().iter().any(|c| c.name == "Missing"));
        reopened.repeater_set_tab_open(&closed_id, true).unwrap();
        expected[1].open = true;
        assert_eq!(json!(reopened.repeater_tabs()), json!(expected));
    }

    #[tokio::test]
    async fn engine_sends_smuggling_payload_verbatim_and_target_parses_two_requests() {
        let tmp = tempfile::tempdir().unwrap();
        let engine = VexorEngine::open(Paths::new(Some(tmp.path().to_path_buf()), "smuggle-test")).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let payload = "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nGET /smuggled HTTP/1.1\r\nHost: localhost\r\n\r\n";
        let expected = payload.as_bytes().to_vec();
        let expected_len = expected.len();
        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut captured = Vec::new();
            let mut chunk = [0u8; 4096];
            while captured.len() < expected_len {
                let count = socket.read(&mut chunk).await.unwrap();
                if count == 0 {
                    break;
                }
                captured.extend_from_slice(&chunk[..count]);
            }
            let request_lines = String::from_utf8_lossy(&captured)
                .lines()
                .filter(|line| line.ends_with(" HTTP/1.1"))
                .count();
            let _ = tx.send((captured, request_lines));
            socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
                .await
                .unwrap();
        });

        let entry = engine
            .send_ad_hoc(
                Target::new("127.0.0.1", port, false),
                payload.to_string(),
                SendOptions {
                    http2: false,
                    normalize_line_endings: false,
                    update_content_length: false,
                    ..SendOptions::default()
                },
            )
            .await;
        assert!(entry.error.is_none(), "unexpected transport error: {:?}", entry.error);
        assert_eq!(entry.protocol, crate::http_raw::WireProtocol::Http1);
        assert!(entry.response.as_ref().is_some_and(|response| response.status == 200));
        let flow_id = entry.flow_id.expect("exact raw send should remain recorded in history");
        let flow = engine.get_flow(flow_id).unwrap().unwrap();
        assert!(String::from_utf8_lossy(&flow.request.body).contains("GET /smuggled HTTP/1.1"));

        let (captured, request_lines) = rx.await.unwrap();
        assert_eq!(request_lines, 2, "the target parser should see the smuggled request");
        assert_eq!(captured, expected, "Vexor must not normalize the exact-wire payload");
        engine.shutdown().await;
    }
}
