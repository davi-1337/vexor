//! Lightweight PortSwigger AutoRepeater-inspired differential replayer.
//!
//! Runs in a bounded Tokio background worker (`Semaphore`-throttled, ring-buffered
//! to 400 entries, zero overhead when disabled) that watches completed Proxy/Browser
//! flows, applies X -> Y replacement rules only when matched, replays the mutated
//! copy out-of-band, and highlights status/length discrepancies side-by-side.

use std::collections::{HashSet, VecDeque};
use std::sync::Arc;

use egui::{Color32, Context, RichText, ScrollArea, TextEdit};
use egui_extras::{Column, TableBuilder};
use parking_lot::Mutex;
use regex::Regex;
use tokio::runtime::Runtime;
use tokio::sync::{broadcast, Semaphore};
use vexor_core::events::Event;
use vexor_core::filter::Filter;
use vexor_core::http_raw::{send, SendOptions, Target};
use vexor_core::model::FlowId;
use vexor_core::VexorEngine;

use crate::app::{MainTab, VexorApp};
use crate::icons::{icon_button, icon_only_button, live_status_pill, Icon};
use crate::theme::{
    accent, is_dark, method_color_for, mini_badge, status_color_for, text_muted, ACCENT_CYAN, AMBER,
    GREEN, PURPLE, RED,
};
use crate::widgets::InspectorAction;

const MAX_RESULTS: usize = 400;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuleTarget {
    Raw,
    HeaderReplace,
    HeaderSet,
    HeaderRemove,
    Path,
    Body,
}

impl RuleTarget {
    pub fn label(self) -> &'static str {
        match self {
            Self::Raw => "Raw Request",
            Self::HeaderReplace => "Header Value",
            Self::HeaderSet => "Set / Add Header",
            Self::HeaderRemove => "Remove Header",
            Self::Path => "URL Path / Query",
            Self::Body => "Request Body",
        }
    }
}

#[derive(Clone, Debug)]
pub struct AutoRule {
    pub id: u64,
    pub enabled: bool,
    pub target: RuleTarget,
    /// Header name (for header targets) or Match X (for raw/path/body).
    pub header_name: String,
    pub match_x: String,
    pub replace_y: String,
    pub use_regex: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Same,
    Blocked,
    Different,
    Error,
}

impl Verdict {
    pub fn label(self) -> &'static str {
        match self {
            Self::Same => "SAME",
            Self::Blocked => "BLOCKED",
            Self::Different => "DIFF",
            Self::Error => "ERROR",
        }
    }

    pub fn color(self) -> Color32 {
        match self {
            Self::Same => AMBER,
            Self::Blocked => GREEN,
            Self::Different => ACCENT_CYAN,
            Self::Error => RED,
        }
    }
}

#[derive(Clone, Debug)]
pub struct AutoReplayEntry {
    pub id: u64,
    pub flow_id: FlowId,
    pub method: String,
    pub host: String,
    pub path: String,
    pub target: Target,
    pub orig_status: Option<u16>,
    pub rep_status: Option<u16>,
    pub orig_len: usize,
    pub rep_len: usize,
    pub elapsed_ms: f64,
    pub verdict: Verdict,
    pub orig_request: String,
    pub orig_response: String,
    pub rep_request: String,
    pub rep_response: String,
    pub error: Option<String>,
}

#[derive(Clone)]
pub struct AutoRepeaterConfig {
    pub enabled: bool,
    pub only_in_scope: bool,
    pub deduplicate: bool,
    pub condition_vql: String,
    pub max_concurrency: usize,
    pub timeout_ms: u64,
    pub len_threshold: usize,
    pub rules: Vec<AutoRule>,
}

impl Default for AutoRepeaterConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            only_in_scope: false,
            deduplicate: true,
            condition_vql: String::new(),
            max_concurrency: 3,
            timeout_ms: 6000,
            len_threshold: 64,
            rules: Vec::new(),
        }
    }
}

pub struct AutoRepeaterShared {
    pub config: AutoRepeaterConfig,
    pub results: VecDeque<AutoReplayEntry>,
    pub seen_flows: HashSet<FlowId>,
    pub seen_keys: HashSet<String>,
    pub next_entry_id: u64,
    pub in_flight: usize,
    pub total_skipped: u64,
}

impl Default for AutoRepeaterShared {
    fn default() -> Self {
        Self {
            config: AutoRepeaterConfig::default(),
            results: VecDeque::with_capacity(64),
            seen_flows: HashSet::new(),
            seen_keys: HashSet::new(),
            next_entry_id: 1,
            in_flight: 0,
            total_skipped: 0,
        }
    }
}

pub struct AutoRepeaterState {
    pub shared: Arc<Mutex<AutoRepeaterShared>>,
    pub selected_entry: Option<u64>,
    pub verdict_filter: Option<Verdict>,
    pub search: String,
    // New rule form
    pub draft_target: RuleTarget,
    pub draft_header: String,
    pub draft_match: String,
    pub draft_replace: String,
    pub draft_regex: bool,
    next_rule_id: u64,
    worker_started: bool,
}

impl Default for AutoRepeaterState {
    fn default() -> Self {
        Self {
            shared: Arc::new(Mutex::new(AutoRepeaterShared::default())),
            selected_entry: None,
            verdict_filter: None,
            search: String::new(),
            draft_target: RuleTarget::Raw,
            draft_header: "Authorization".into(),
            draft_match: String::new(),
            draft_replace: String::new(),
            draft_regex: false,
            next_rule_id: 1,
            worker_started: false,
        }
    }
}

impl AutoRepeaterState {
    pub fn ensure_worker(&mut self, engine: &Arc<VexorEngine>, rt: &Arc<Runtime>, ctx: &Context) {
        if self.worker_started {
            return;
        }
        self.worker_started = true;
        spawn_worker(self.shared.clone(), engine.clone(), rt, ctx.clone());
    }

    pub fn add_rule(&mut self, target: RuleTarget, header: String, match_x: String, replace_y: String, use_regex: bool) {
        let id = self.next_rule_id;
        self.next_rule_id += 1;
        self.shared.lock().config.rules.push(AutoRule {
            id,
            enabled: true,
            target,
            header_name: header,
            match_x,
            replace_y,
            use_regex,
        });
    }

    pub fn active_count(&self) -> usize {
        self.shared.lock().results.len()
    }

    pub fn is_enabled(&self) -> bool {
        self.shared.lock().config.enabled
    }
}

fn replace_text(input: &str, match_x: &str, replace_y: &str, use_regex: bool) -> String {
    if match_x.is_empty() {
        return input.to_string();
    }
    if use_regex {
        if let Ok(re) = Regex::new(match_x) {
            return re.replace_all(input, replace_y).into_owned();
        }
        return input.to_string();
    }
    input.replace(match_x, replace_y)
}

fn split_http(raw: &str) -> (&str, &str, &str) {
    if let Some(idx) = raw.find("\r\n\r\n") {
        (&raw[..idx], &raw[idx + 4..], "\r\n\r\n")
    } else if let Some(idx) = raw.find("\n\n") {
        (&raw[..idx], &raw[idx + 2..], "\n\n")
    } else {
        (raw, "", "\r\n\r\n")
    }
}

/// Applies all enabled rules in order. Returns `Some(mutated)` only if the request changed.
pub fn apply_rules(raw: &str, rules: &[AutoRule]) -> Option<String> {
    let mut current = raw.to_string();
    for rule in rules.iter().filter(|r| r.enabled) {
        current = apply_single_rule(&current, rule);
    }
    if current != raw {
        Some(current)
    } else {
        None
    }
}

fn apply_single_rule(raw: &str, rule: &AutoRule) -> String {
    match rule.target {
        RuleTarget::Raw => replace_text(raw, &rule.match_x, &rule.replace_y, rule.use_regex),
        RuleTarget::Body => {
            let (head, body, sep) = split_http(raw);
            let next_body = replace_text(body, &rule.match_x, &rule.replace_y, rule.use_regex);
            format!("{head}{sep}{next_body}")
        }
        RuleTarget::Path => {
            let (head, body, sep) = split_http(raw);
            let line_sep = if head.contains("\r\n") { "\r\n" } else { "\n" };
            let mut lines: Vec<String> = head.split(line_sep).map(|s| s.to_string()).collect();
            if let Some(first) = lines.first_mut() {
                let mut parts = first.splitn(3, ' ');
                if let (Some(m), Some(p), Some(v)) = (parts.next(), parts.next(), parts.next()) {
                    let np = replace_text(p, &rule.match_x, &rule.replace_y, rule.use_regex);
                    *first = format!("{m} {np} {v}");
                }
            }
            format!("{}{sep}{body}", lines.join(line_sep))
        }
        RuleTarget::HeaderRemove | RuleTarget::HeaderSet | RuleTarget::HeaderReplace => {
            let target_h = rule.header_name.trim();
            if target_h.is_empty() {
                return raw.to_string();
            }
            let (head, body, sep) = split_http(raw);
            let line_sep = if head.contains("\r\n") { "\r\n" } else { "\n" };
            let mut lines = head.split(line_sep);
            let Some(req_line) = lines.next() else {
                return raw.to_string();
            };
            let mut out: Vec<String> = vec![req_line.to_string()];
            let mut found = false;
            for line in lines {
                if let Some((name, val)) = line.split_once(':') {
                    if name.trim().eq_ignore_ascii_case(target_h) {
                        found = true;
                        match rule.target {
                            RuleTarget::HeaderRemove => continue,
                            RuleTarget::HeaderSet => {
                                out.push(format!("{target_h}: {}", rule.replace_y.trim()));
                                continue;
                            }
                            RuleTarget::HeaderReplace => {
                                let nv = replace_text(val.trim(), &rule.match_x, &rule.replace_y, rule.use_regex);
                                out.push(format!("{}: {nv}", name.trim()));
                                continue;
                            }
                            _ => {}
                        }
                    }
                }
                out.push(line.to_string());
            }
            if !found && rule.target == RuleTarget::HeaderSet && !rule.replace_y.is_empty() {
                out.push(format!("{target_h}: {}", rule.replace_y.trim()));
            }
            format!("{}{sep}{body}", out.join(line_sep))
        }
    }
}

fn compute_verdict(orig_status: Option<u16>, rep_status: Option<u16>, orig_len: usize, rep_len: usize, threshold: usize, err: bool) -> Verdict {
    if err || rep_status.is_none() {
        return Verdict::Error;
    }
    let rs = rep_status.unwrap();
    if rs == 401 || rs == 403 {
        return Verdict::Blocked;
    }
    let delta = orig_len.abs_diff(rep_len);
    if orig_status == Some(rs) && delta <= threshold {
        Verdict::Same
    } else {
        Verdict::Different
    }
}

fn spawn_worker(shared: Arc<Mutex<AutoRepeaterShared>>, engine: Arc<VexorEngine>, rt: &Arc<Runtime>, ctx: Context) {
    let mut rx = engine.subscribe_events();
    let sem = Arc::new(Semaphore::new(8));

    rt.spawn(async move {
        loop {
            let ev = match rx.recv().await {
                Ok(ev) => ev,
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(broadcast::error::RecvError::Closed) => break,
            };

            let summary = match ev {
                Event::FlowUpdated { flow } if flow.status.is_some() => flow,
                _ => continue,
            };

            // Fast-path: zero work if AutoRepeater is OFF or flow is non-organic (anti-loop!)
            let (cfg, should_skip) = {
                let mut st = shared.lock();
                if !st.config.enabled || st.config.rules.iter().all(|r| !r.enabled) {
                    continue;
                }
                let src = summary.source.as_str();
                if matches!(src, "repeater" | "intruder" | "extension" | "autorepeater") {
                    continue;
                }
                if !st.seen_flows.insert(summary.id) {
                    continue;
                }
                if st.config.only_in_scope && !summary.in_scope {
                    st.total_skipped += 1;
                    continue;
                }
                if st.config.deduplicate {
                    let key = format!("{}|{}|{}", summary.method, summary.host, summary.path);
                    if !st.seen_keys.insert(key) {
                        st.total_skipped += 1;
                        continue;
                    }
                }
                // Concurrency gate check
                if st.in_flight >= st.config.max_concurrency.clamp(1, 8) {
                    st.total_skipped += 1;
                    continue;
                }
                (st.config.clone(), false)
            };
            if should_skip {
                continue;
            }

            // Load full flow once and check optional VQL condition
            let Ok(Some(flow)) = engine.get_flow(summary.id) else {
                continue;
            };
            if !cfg.condition_vql.trim().is_empty() {
                if let Ok(filter) = Filter::parse(&cfg.condition_vql) {
                    if !filter.matches_flow(&flow, summary.in_scope) {
                        shared.lock().total_skipped += 1;
                        continue;
                    }
                }
            }

            let orig_req_str = String::from_utf8_lossy(&flow.request.to_raw()).into_owned();
            let Some(mutated_req) = apply_rules(&orig_req_str, &cfg.rules) else {
                // Request didn't contain X — skip without sending any network traffic!
                shared.lock().total_skipped += 1;
                continue;
            };

            let orig_resp_str = flow
                .response
                .as_ref()
                .map(|r| String::from_utf8_lossy(&r.to_raw_decoded()).into_owned())
                .unwrap_or_default();
            let orig_len = flow.response.as_ref().map(|r| r.body.len()).unwrap_or(0);
            let target = Target::from_request(&flow.request);

            let shared_c = shared.clone();
            let sem_c = sem.clone();
            let ctx_c = ctx.clone();

            {
                shared_c.lock().in_flight += 1;
            }

            tokio::spawn(async move {
                let _permit = sem_c.acquire().await.ok();
                let opts = SendOptions {
                    timeout_ms: cfg.timeout_ms,
                    update_content_length: true,
                    normalize_line_endings: true,
                    ..Default::default()
                };

                let res = send(&target, mutated_req.as_bytes(), &opts).await;
                let (rep_status, rep_len, elapsed_ms, rep_resp, err_msg) = match res {
                    Ok(ex) => (
                        Some(ex.response.status),
                        ex.response.body.len(),
                        ex.elapsed_ms,
                        String::from_utf8_lossy(&ex.response.to_raw_decoded()).into_owned(),
                        None,
                    ),
                    Err(e) => (None, 0, 0.0, String::new(), Some(e.to_string())),
                };

                let verdict = compute_verdict(
                    summary.status,
                    rep_status,
                    orig_len,
                    rep_len,
                    cfg.len_threshold,
                    err_msg.is_some(),
                );

                {
                    let mut st = shared_c.lock();
                    st.in_flight = st.in_flight.saturating_sub(1);
                    let id = st.next_entry_id;
                    st.next_entry_id += 1;
                    if st.results.len() >= MAX_RESULTS {
                        st.results.pop_back();
                    }
                    st.results.push_front(AutoReplayEntry {
                        id,
                        flow_id: summary.id,
                        method: summary.method,
                        host: summary.host,
                        path: summary.path,
                        target,
                        orig_status: summary.status,
                        rep_status,
                        orig_len,
                        rep_len,
                        elapsed_ms,
                        verdict,
                        orig_request: orig_req_str,
                        orig_response: orig_resp_str,
                        rep_request: mutated_req,
                        rep_response: rep_resp,
                        error: err_msg,
                    });
                }
                ctx_c.request_repaint();
            });
        }
    });
}

pub fn show(app: &mut VexorApp, ctx: &Context) {
    app.proxy_state.autorepeater.ensure_worker(&app.engine, &app.rt, ctx);

    let (enabled, in_flight, total_count, skipped, mut cfg_snapshot) = {
        let st = app.proxy_state.autorepeater.shared.lock();
        (
            st.config.enabled,
            st.in_flight,
            st.results.len(),
            st.total_skipped,
            st.config.clone(),
        )
    };

    let mut toggle_enabled = false;
    let mut clear_results = false;
    let mut cfg_changed = false;
    let mut delete_rule_id: Option<u64> = None;
    let mut toggle_rule_id: Option<u64> = None;

    // Top control bar + rules builder
    egui::TopBottomPanel::top("autorepeater_controls")
        .resizable(true)
        .default_height(215.0)
        .min_height(155.0)
        .max_height(360.0)
        .show(ctx, |ui| {
            ui.horizontal_wrapped(|ui| {
                if live_status_pill(
                    ui,
                    enabled,
                    if enabled { "AutoRepeater ON" } else { "AutoRepeater OFF" },
                    if enabled { GREEN } else { text_muted(ui) },
                    "Click to toggle live lightweight background auto-replaying",
                )
                .clicked()
                {
                    toggle_enabled = true;
                }

                ui.separator();
                if ui.checkbox(&mut cfg_snapshot.only_in_scope, "In Scope only").changed() {
                    cfg_changed = true;
                }
                if ui
                    .checkbox(&mut cfg_snapshot.deduplicate, "Deduplicate")
                    .on_hover_text("Skip identical METHOD + HOST + PATH already tested in this session")
                    .changed()
                {
                    cfg_changed = true;
                }
                ui.label(RichText::new("Max concurrent:").small().color(text_muted(ui)));
                let mut mc = cfg_snapshot.max_concurrency as u32;
                if ui.add(egui::DragValue::new(&mut mc).range(1..=8)).changed() {
                    cfg_snapshot.max_concurrency = mc as usize;
                    cfg_changed = true;
                }
                ui.label(RichText::new("Condition (VQL):").small().color(text_muted(ui)));
                if ui
                    .add(
                        TextEdit::singleline(&mut cfg_snapshot.condition_vql)
                            .hint_text("e.g. host:api method:POST (optional)")
                            .desired_width(210.0)
                            .font(egui::TextStyle::Monospace),
                    )
                    .changed()
                {
                    cfg_changed = true;
                }

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.small_button("Clear").clicked() {
                        clear_results = true;
                    }
                    ui.label(
                        RichText::new(format!("{total_count} replayed · {in_flight} in-flight · {skipped} skipped"))
                            .small()
                            .color(text_muted(ui)),
                    );
                });
            });

            ui.separator();

            // Quick presets + New Rule X -> Y form
            ui.horizontal_wrapped(|ui| {
                ui.strong("Replacement Rules (X -> Y)");
                ui.label(RichText::new("Only requests modified by a rule are replayed.").small().color(text_muted(ui)));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.menu_button("+ Quick Presets", |ui| {
                        if ui.button("Strip Authorization Header").clicked() {
                            app.proxy_state.autorepeater.add_rule(
                                RuleTarget::HeaderRemove,
                                "Authorization".into(),
                                String::new(),
                                String::new(),
                                false,
                            );
                            ui.close_menu();
                        }
                        if ui.button("Strip Cookie Header").clicked() {
                            app.proxy_state.autorepeater.add_rule(
                                RuleTarget::HeaderRemove,
                                "Cookie".into(),
                                String::new(),
                                String::new(),
                                false,
                            );
                            ui.close_menu();
                        }
                        if ui.button("Add X-Forwarded-For: 127.0.0.1").clicked() {
                            app.proxy_state.autorepeater.add_rule(
                                RuleTarget::HeaderSet,
                                "X-Forwarded-For".into(),
                                String::new(),
                                "127.0.0.1".into(),
                                false,
                            );
                            ui.close_menu();
                        }
                    });
                });
            });

            ui.horizontal_wrapped(|ui| {
                egui::ComboBox::from_id_salt("ar_draft_target")
                    .selected_text(app.proxy_state.autorepeater.draft_target.label())
                    .width(128.0)
                    .show_ui(ui, |ui| {
                        for t in [
                            RuleTarget::Raw,
                            RuleTarget::HeaderReplace,
                            RuleTarget::HeaderSet,
                            RuleTarget::HeaderRemove,
                            RuleTarget::Path,
                            RuleTarget::Body,
                        ] {
                            ui.selectable_value(&mut app.proxy_state.autorepeater.draft_target, t, t.label());
                        }
                    });

                let target = app.proxy_state.autorepeater.draft_target;
                if matches!(target, RuleTarget::HeaderReplace | RuleTarget::HeaderSet | RuleTarget::HeaderRemove) {
                    ui.add(
                        TextEdit::singleline(&mut app.proxy_state.autorepeater.draft_header)
                            .hint_text("Header (e.g. Cookie)")
                            .desired_width(130.0)
                            .font(egui::TextStyle::Monospace),
                    );
                }
                if !matches!(target, RuleTarget::HeaderRemove | RuleTarget::HeaderSet) {
                    ui.add(
                        TextEdit::singleline(&mut app.proxy_state.autorepeater.draft_match)
                            .hint_text("Match X…")
                            .desired_width(160.0)
                            .font(egui::TextStyle::Monospace),
                    );
                }
                if target != RuleTarget::HeaderRemove {
                    ui.add(
                        TextEdit::singleline(&mut app.proxy_state.autorepeater.draft_replace)
                            .hint_text("Replace with Y…")
                            .desired_width(160.0)
                            .font(egui::TextStyle::Monospace),
                    );
                }
                if !matches!(target, RuleTarget::HeaderRemove | RuleTarget::HeaderSet) {
                    ui.checkbox(&mut app.proxy_state.autorepeater.draft_regex, "Regex");
                }
                if icon_button(ui, Icon::Plus, "Add Rule", Some(accent(ui)), Color32::WHITE, "Add X -> Y replacement rule").clicked() {
                    let h = app.proxy_state.autorepeater.draft_header.clone();
                    let m = app.proxy_state.autorepeater.draft_match.clone();
                    let r = app.proxy_state.autorepeater.draft_replace.clone();
                    let rx = app.proxy_state.autorepeater.draft_regex;
                    app.proxy_state.autorepeater.add_rule(target, h, m, r, rx);
                    app.proxy_state.autorepeater.draft_match.clear();
                    app.proxy_state.autorepeater.draft_replace.clear();
                }
            });

            ui.add_space(4.0);
            ScrollArea::vertical().id_salt("ar_rules_list").max_height(88.0).show(ui, |ui| {
                if cfg_snapshot.rules.is_empty() {
                    ui.label(
                        RichText::new("No rules yet. Add a rule above (e.g. swap a session cookie or ID from X -> Y) and toggle AutoRepeater ON.")
                            .small()
                            .color(text_muted(ui)),
                    );
                }
                for rule in &cfg_snapshot.rules {
                    ui.horizontal(|ui| {
                        let mut en = rule.enabled;
                        if ui.checkbox(&mut en, "").changed() {
                            toggle_rule_id = Some(rule.id);
                        }
                        mini_badge(ui, rule.target.label(), PURPLE);
                        let summary = match rule.target {
                            RuleTarget::HeaderRemove => format!("Remove header '{}'", rule.header_name),
                            RuleTarget::HeaderSet => format!("Set '{}: {}'", rule.header_name, rule.replace_y),
                            RuleTarget::HeaderReplace => format!("In '{}': '{}' -> '{}'", rule.header_name, rule.match_x, rule.replace_y),
                            _ => format!("'{}' -> '{}'", rule.match_x, rule.replace_y),
                        };
                        ui.label(RichText::new(summary).monospace().small());
                        if rule.use_regex {
                            mini_badge(ui, "REGEX", AMBER);
                        }
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if icon_only_button(ui, Icon::Close, RED, "Remove rule").clicked() {
                                delete_rule_id = Some(rule.id);
                            }
                        });
                    });
                }
            });
        });

    if toggle_enabled {
        let mut st = app.proxy_state.autorepeater.shared.lock();
        st.config.enabled = !st.config.enabled;
        let now_on = st.config.enabled;
        drop(st);
        app.notify(if now_on { "AutoRepeater enabled." } else { "AutoRepeater paused." });
    }
    if cfg_changed {
        let mut st = app.proxy_state.autorepeater.shared.lock();
        st.config.only_in_scope = cfg_snapshot.only_in_scope;
        st.config.deduplicate = cfg_snapshot.deduplicate;
        st.config.max_concurrency = cfg_snapshot.max_concurrency;
        st.config.condition_vql = cfg_snapshot.condition_vql;
    }
    if let Some(rid) = toggle_rule_id {
        let mut st = app.proxy_state.autorepeater.shared.lock();
        if let Some(r) = st.config.rules.iter_mut().find(|r| r.id == rid) {
            r.enabled = !r.enabled;
        }
    }
    if let Some(rid) = delete_rule_id {
        app.proxy_state.autorepeater.shared.lock().config.rules.retain(|r| r.id != rid);
    }
    if clear_results {
        let mut st = app.proxy_state.autorepeater.shared.lock();
        st.results.clear();
        st.seen_flows.clear();
        st.seen_keys.clear();
        st.total_skipped = 0;
        app.proxy_state.autorepeater.selected_entry = None;
    }

    // Selected entry detail pane (Original vs Replayed side-by-side)
    let selected_entry = app.proxy_state.autorepeater.selected_entry.and_then(|id| {
        app.proxy_state
            .autorepeater
            .shared
            .lock()
            .results
            .iter()
            .find(|e| e.id == id)
            .cloned()
    });

    let mut send_to_comparer: Option<(String, String)> = None;
    let mut send_to_repeater: Option<(String, Target, String)> = None;

    if let Some(entry) = selected_entry {
        egui::TopBottomPanel::bottom("autorepeater_diff_pane")
            .resizable(true)
            .default_height(260.0)
            .min_height(150.0)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.strong(format!("#{} {} {}{}", entry.flow_id, entry.method, entry.host, entry.path));
                    mini_badge(ui, entry.verdict.label(), entry.verdict.color());
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.small_button("Close").clicked() {
                            app.proxy_state.autorepeater.selected_entry = None;
                        }
                        if ui.small_button("-> Comparer (Responses)").clicked() {
                            send_to_comparer = Some((entry.orig_response.clone(), entry.rep_response.clone()));
                        }
                        if ui.small_button("-> Comparer (Requests)").clicked() {
                            send_to_comparer = Some((entry.orig_request.clone(), entry.rep_request.clone()));
                        }
                        if ui.small_button("-> Repeater (Mutated)").clicked() {
                            send_to_repeater = Some((
                                format!("AR {} {}", entry.method, entry.path),
                                entry.target.clone(),
                                entry.rep_request.clone(),
                            ));
                        }
                    });
                });
                ui.separator();
                ui.columns(2, |cols| {
                    cols[0].strong(format!(
                        "Original Response ({:?} · {} B)",
                        entry.orig_status.unwrap_or(0),
                        entry.orig_len
                    ));
                    ScrollArea::both().id_salt("ar_orig_resp").show(&mut cols[0], |ui| {
                        ui.add(
                            TextEdit::multiline(&mut entry.orig_response.clone())
                                .font(egui::TextStyle::Monospace)
                                .desired_width(f32::INFINITY),
                        );
                    });

                    cols[1].strong(format!(
                        "Replayed Response ({:?} · {} B · {:.0} ms)",
                        entry.rep_status.unwrap_or(0),
                        entry.rep_len,
                        entry.elapsed_ms
                    ));
                    ScrollArea::both().id_salt("ar_rep_resp").show(&mut cols[1], |ui| {
                        let mut text = if let Some(err) = &entry.error {
                            format!("Replay error: {err}")
                        } else {
                            entry.rep_response.clone()
                        };
                        ui.add(
                            TextEdit::multiline(&mut text)
                                .font(egui::TextStyle::Monospace)
                                .desired_width(f32::INFINITY),
                        );
                    });
                });
            });
    }

    if let Some((left, right)) = send_to_comparer {
        app.handle_inspector_action(Some(InspectorAction::SendToComparerLeft(left)));
        app.handle_inspector_action(Some(InspectorAction::SendToComparerRight(right)));
    }
    if let Some((name, target, raw)) = send_to_repeater {
        let tab = app.engine.repeater_create_custom_tab(name, target, raw, None);
        app.repeater_state.sync_from_engine(&app.engine);
        app.repeater_state.select(&tab.id);
        app.tab = MainTab::Repeater;
    }

    // Main table of AutoReplayed flows
    egui::CentralPanel::default().show(ctx, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.selectable_value(&mut app.proxy_state.autorepeater.verdict_filter, None, "All");
            ui.selectable_value(&mut app.proxy_state.autorepeater.verdict_filter, Some(Verdict::Same), "SAME");
            ui.selectable_value(&mut app.proxy_state.autorepeater.verdict_filter, Some(Verdict::Different), "DIFF");
            ui.selectable_value(&mut app.proxy_state.autorepeater.verdict_filter, Some(Verdict::Blocked), "BLOCKED");
            ui.selectable_value(&mut app.proxy_state.autorepeater.verdict_filter, Some(Verdict::Error), "ERROR");
            ui.separator();
            ui.add(
                TextEdit::singleline(&mut app.proxy_state.autorepeater.search)
                    .hint_text("Filter host or path…")
                    .desired_width(220.0),
            );
        });
        ui.separator();

        let q = app.proxy_state.autorepeater.search.trim().to_ascii_lowercase();
        let vf = app.proxy_state.autorepeater.verdict_filter;
        let rows: Vec<AutoReplayEntry> = app
            .proxy_state
            .autorepeater
            .shared
            .lock()
            .results
            .iter()
            .filter(|e| {
                vf.map(|v| e.verdict == v).unwrap_or(true)
                    && (q.is_empty()
                        || e.host.to_ascii_lowercase().contains(&q)
                        || e.path.to_ascii_lowercase().contains(&q))
            })
            .cloned()
            .collect();

        let dark = is_dark(ui);
        let selected_id = app.proxy_state.autorepeater.selected_entry;
        let mut clicked_id: Option<u64> = None;

        TableBuilder::new(ui)
            .striped(true)
            .resizable(true)
            .sense(egui::Sense::click())
            .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
            .column(Column::initial(50.0)) // Flow #
            .column(Column::initial(62.0)) // Method
            .column(Column::initial(160.0)) // Host
            .column(Column::remainder().at_least(180.0)) // Path
            .column(Column::initial(62.0)) // Orig
            .column(Column::initial(62.0)) // Rep
            .column(Column::initial(74.0)) // Delta
            .column(Column::initial(80.0)) // Verdict
            .header(22.0, |mut h| {
                for title in ["Flow", "Method", "Host", "Path", "Orig", "Replayed", "Len Δ", "Verdict"] {
                    h.col(|ui| {
                        ui.label(RichText::new(title).small().strong().color(text_muted(ui)));
                    });
                }
            })
            .body(|body| {
                body.rows(24.0, rows.len(), |mut row| {
                    let e = &rows[row.index()];
                    row.set_selected(selected_id == Some(e.id));
                    row.col(|ui| {
                        ui.label(RichText::new(format!("#{}", e.flow_id)).monospace().small());
                    });
                    row.col(|ui| {
                        mini_badge(ui, &e.method, method_color_for(&e.method, dark));
                    });
                    row.col(|ui| {
                        ui.label(RichText::new(&e.host).monospace().small());
                    });
                    row.col(|ui| {
                        ui.label(RichText::new(&e.path).monospace().small());
                    });
                    row.col(|ui| {
                        if let Some(s) = e.orig_status {
                            mini_badge(ui, &s.to_string(), status_color_for(Some(s), dark));
                        }
                    });
                    row.col(|ui| {
                        if let Some(s) = e.rep_status {
                            mini_badge(ui, &s.to_string(), status_color_for(Some(s), dark));
                        } else {
                            mini_badge(ui, "ERR", RED);
                        }
                    });
                    row.col(|ui| {
                        let delta = e.rep_len as isize - e.orig_len as isize;
                        let txt = if delta == 0 { "0 B".into() } else { format!("{delta:+} B") };
                        ui.label(RichText::new(txt).monospace().small().color(text_muted(ui)));
                    });
                    row.col(|ui| {
                        mini_badge(ui, e.verdict.label(), e.verdict.color());
                    });
                    if row.response().clicked() {
                        clicked_id = Some(e.id);
                    }
                });
            });

        if let Some(id) = clicked_id {
            app.proxy_state.autorepeater.selected_entry = Some(id);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replaces_raw_and_headers_only_when_matched() {
        let req = "GET /api/users/101 HTTP/1.1\r\nHost: example.com\r\nAuthorization: Bearer userA\r\n\r\n";
        let rules = vec![
            AutoRule {
                id: 1,
                enabled: true,
                target: RuleTarget::HeaderReplace,
                header_name: "Authorization".into(),
                match_x: "userA".into(),
                replace_y: "userB".into(),
                use_regex: false,
            },
            AutoRule {
                id: 2,
                enabled: true,
                target: RuleTarget::Path,
                header_name: String::new(),
                match_x: "/101".into(),
                replace_y: "/102".into(),
                use_regex: false,
            },
        ];
        let out = apply_rules(req, &rules).expect("request should mutate");
        assert!(out.contains("GET /api/users/102 HTTP/1.1"));
        assert!(out.contains("Authorization: Bearer userB"));

        // Unmatched rule should return None (zero traffic wasted)
        let unmatched = vec![AutoRule {
            id: 3,
            enabled: true,
            target: RuleTarget::Raw,
            header_name: String::new(),
            match_x: "NON_EXISTENT_TOKEN".into(),
            replace_y: "Y".into(),
            use_regex: false,
        }];
        assert!(apply_rules(req, &unmatched).is_none());
    }
}
