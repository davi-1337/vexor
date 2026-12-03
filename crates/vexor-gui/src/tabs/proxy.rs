//! Proxy tab: Intercept queue, HTTP History (VQL + TableBuilder), Site Map,
//! and Match & Replace rules.

use egui::{Color32, Context, RichText, ScrollArea, TextEdit, Ui};
use egui_extras::{Column, TableBuilder};
use vexor_core::config::{MatchReplaceRule, Settings};
use vexor_core::http_raw::{parse_request, Target};
use vexor_core::intercept::{InterceptAction, InterceptItem, InterceptPhase, InterceptResolution};
use vexor_core::model::{Flow, FlowId, FlowSort, FlowSummary, HttpResponse, WsMessage};
use vexor_core::patterns::{PatternHit, PatternRule, PatternTarget};
use vexor_core::sitemap::SiteMapNode;
use vexor_core::VexorEngine;
use vexor_server::to_curl;

use crate::app::VexorApp;
use crate::icons::{icon_nav_tab, Icon};
use crate::theme::{
    highlight_bg, is_dark, method_color, method_color_for, mime_color, mini_badge, pill,
    source_color, status_color, status_color_for, text_muted, ACCENT_CYAN, AMBER, GREEN, RED,
    TEXT_MUTED,
};
use crate::widgets::{http_code_editor, render_request_viewer, render_response_viewer, BodyView};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProxySubTab {
    Intercept,
    History,
    SiteMap,
    MatchReplace,
    Patterns,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DetailPane {
    Split,
    WebSockets,
    Notes,
}

#[derive(Clone, Copy)]
struct HistoryColumn {
    sort: FlowSort,
    default_desc: bool,
}

const HISTORY_COLUMNS: [HistoryColumn; 11] = [
    HistoryColumn { sort: FlowSort::Id, default_desc: true },
    HistoryColumn { sort: FlowSort::Source, default_desc: false },
    HistoryColumn { sort: FlowSort::Method, default_desc: false },
    HistoryColumn { sort: FlowSort::Host, default_desc: false },
    HistoryColumn { sort: FlowSort::Status, default_desc: true },
    HistoryColumn { sort: FlowSort::RequestLength, default_desc: true },
    HistoryColumn { sort: FlowSort::Length, default_desc: true },
    HistoryColumn { sort: FlowSort::Mime, default_desc: false },
    HistoryColumn { sort: FlowSort::Time, default_desc: true },
    HistoryColumn { sort: FlowSort::Title, default_desc: false },
    HistoryColumn { sort: FlowSort::Path, default_desc: false },
];

pub struct ProxyTabState {
    pub subtab: ProxySubTab,
    // Intercept
    pub intercept_items: Vec<InterceptItem>,
    pub selected_rid: Option<String>,
    pub intercept_raw_edit: String,
    pub intercept_filter_buf: String,
    // History
    pub query: String,
    pub query_err: Option<String>,
    pub scope_only: bool,
    pub limit: usize,
    pub offset: usize,
    pub sort: FlowSort,
    pub sort_desc: bool,
    pub scroll_to_selected: bool,
    pub flows: Vec<FlowSummary>,
    pub total_flows: usize,
    pub selected_flow_id: Option<FlowId>,
    pub selected_flow: Option<Flow>,
    pub selected_ws: Vec<WsMessage>,
    detail_pane: DetailPane,
    req_view: BodyView,
    resp_view: BodyView,
    notes_buf: String,
    tags_buf: String,
    // SiteMap
    pub sitemap_roots: Vec<SiteMapNode>,
    pub sitemap_selected_flows: Vec<FlowId>,
    // Match & Replace
    pub mr_rules: Vec<MatchReplaceRule>,
    pub new_mr: MatchReplaceRule,
    // Pattern Matching
    pub pattern_query: String,
    pub pattern_regex: bool,
    pub pattern_case_insensitive: bool,
    pub pattern_target: PatternTarget,
    pub pattern_hits: Vec<PatternHit>,
    pub pattern_err: Option<String>,
    pub pattern_rules: Vec<PatternRule>,
    pub new_pattern_name: String,
    pub new_pattern_expr: String,
    pub new_pattern_tag: String,
    pub new_pattern_hl: String,
    pub new_pattern_regex: bool,
    pub new_pattern_target: PatternTarget,
}

impl ProxyTabState {
    pub fn new(engine: &VexorEngine) -> Self {
        let s = engine.settings();
        Self {
            subtab: ProxySubTab::History,
            intercept_items: engine.intercept_list(),
            selected_rid: None,
            intercept_raw_edit: String::new(),
            intercept_filter_buf: s.intercept_filter.clone(),
            query: String::new(),
            query_err: None,
            scope_only: s.history_only_in_scope,
            limit: 250,
            offset: 0,
            sort: FlowSort::Id,
            sort_desc: true,
            scroll_to_selected: false,
            flows: Vec::new(),
            total_flows: 0,
            selected_flow_id: None,
            selected_flow: None,
            selected_ws: Vec::new(),
            detail_pane: DetailPane::Split,
            req_view: BodyView::Pretty,
            resp_view: BodyView::Pretty,
            notes_buf: String::new(),
            tags_buf: String::new(),
            sitemap_roots: Vec::new(),
            sitemap_selected_flows: Vec::new(),
            mr_rules: s.match_replace.clone(),
            new_mr: MatchReplaceRule {
                enabled: true,
                target: "req_header".into(),
                pattern: String::new(),
                replace: String::new(),
                regex: false,
                comment: String::new(),
            },
            pattern_query: String::new(),
            pattern_regex: true,
            pattern_case_insensitive: true,
            pattern_target: PatternTarget::Any,
            pattern_hits: Vec::new(),
            pattern_err: None,
            pattern_rules: s.pattern_rules.clone(),
            new_pattern_name: String::new(),
            new_pattern_expr: String::new(),
            new_pattern_tag: String::new(),
            new_pattern_hl: "orange".into(),
            new_pattern_regex: true,
            new_pattern_target: PatternTarget::Any,
        }
    }

    pub fn sync_settings(&mut self, engine: &VexorEngine) {
        let s = engine.settings();
        self.mr_rules = s.match_replace;
        self.pattern_rules = s.pattern_rules;
        self.intercept_filter_buf = s.intercept_filter;
    }

    pub fn run_pattern_search(&mut self, engine: &VexorEngine) {
        match engine.search_pattern(
            &self.pattern_query,
            self.pattern_regex,
            self.pattern_case_insensitive,
            self.pattern_target,
            300,
        ) {
            Ok(hits) => {
                self.pattern_hits = hits;
                self.pattern_err = None;
            }
            Err(e) => {
                self.pattern_err = Some(e.to_string());
                self.pattern_hits.clear();
            }
        }
    }

    pub fn sync_intercept(&mut self, engine: &VexorEngine) {
        self.intercept_items = engine.intercept_list();
        if let Some(cur) = &self.selected_rid {
            if !self.intercept_items.iter().any(|i| &i.rid == cur) {
                self.selected_rid = None;
            }
        }
        if self.selected_rid.is_none() {
            if let Some(first) = self.intercept_items.first().cloned() {
                self.selected_rid = Some(first.rid.clone());
                self.load_intercept_editor(&first);
            }
        }
    }

    fn load_intercept_editor(&mut self, item: &InterceptItem) {
        self.intercept_raw_edit = match item.phase {
            InterceptPhase::Request => String::from_utf8_lossy(&item.request.to_raw()).to_string(),
            InterceptPhase::Response => item
                .response
                .as_ref()
                .map(|r| String::from_utf8_lossy(&r.to_raw_decoded()).to_string())
                .unwrap_or_default(),
        };
    }

    pub fn refresh_flows(&mut self, engine: &VexorEngine) {
        match engine.query_flows_sorted(
            &self.query,
            self.limit,
            self.offset,
            self.scope_only,
            self.sort,
            self.sort_desc,
        ) {
            Ok((flows, total)) => {
                self.flows = flows;
                self.total_flows = total;
                self.query_err = None;
            }
            Err(e) => {
                self.query_err = Some(e.to_string());
            }
        }
        if self.subtab == ProxySubTab::SiteMap {
            self.sitemap_roots = engine.sitemap(self.scope_only);
        }
    }

    pub fn select_flow(&mut self, engine: &VexorEngine, id: FlowId) {
        self.selected_flow_id = Some(id);
        self.reload_selected_flow(engine, id);
    }

    pub fn reload_selected_flow(&mut self, engine: &VexorEngine, id: FlowId) {
        if let Ok(Some(f)) = engine.get_flow(id) {
            self.notes_buf = f.notes.clone();
            self.tags_buf = f.tags.join(", ");
            if f.is_websocket {
                self.selected_ws = engine.get_ws_messages(Some(id), 500).unwrap_or_default();
            } else {
                self.selected_ws.clear();
            }
            self.selected_flow = Some(f);
        }
    }

    pub fn refresh_selected_ws(&mut self, engine: &VexorEngine) {
        if let Some(id) = self.selected_flow_id {
            self.selected_ws = engine.get_ws_messages(Some(id), 500).unwrap_or_default();
        }
    }
}

pub fn show(app: &mut VexorApp, ctx: &Context) {
    egui::TopBottomPanel::top("proxy_subtabs")
        .frame(egui::Frame::none().fill(ctx.style().visuals.window_fill).inner_margin(egui::Margin::symmetric(12.0, 5.0)))
        .show(ctx, |ui| {
            ui.horizontal(|ui| {
                let pending = app.proxy_state.intercept_items.len();
                let p_badge = (pending > 0).then(|| pending.to_string());
                let h_badge = (app.proxy_state.total_flows > 0).then(|| app.proxy_state.total_flows.to_string());
                let m_badge = (!app.proxy_state.mr_rules.is_empty()).then(|| app.proxy_state.mr_rules.len().to_string());

                if icon_nav_tab(
                    ui,
                    app.proxy_state.subtab == ProxySubTab::Intercept,
                    false,
                    Icon::Intercept,
                    "Intercept",
                    p_badge.as_deref().map(|s| (s, AMBER)),
                    "Pause, inspect, and edit live traffic",
                )
                .clicked()
                {
                    app.proxy_state.subtab = ProxySubTab::Intercept;
                    app.proxy_state.sync_intercept(&app.engine);
                }
                if icon_nav_tab(
                    ui,
                    app.proxy_state.subtab == ProxySubTab::History,
                    false,
                    Icon::History,
                    "HTTP History",
                    h_badge.as_deref().map(|s| (s, crate::theme::accent(ui))),
                    "Captured HTTP & WebSocket flows",
                )
                .clicked()
                {
                    app.proxy_state.subtab = ProxySubTab::History;
                    app.proxy_state.refresh_flows(&app.engine);
                }
                if icon_nav_tab(
                    ui,
                    app.proxy_state.subtab == ProxySubTab::SiteMap,
                    false,
                    Icon::SiteMap,
                    "Site Map",
                    None,
                    "Hierarchical tree of hosts and endpoints",
                )
                .clicked()
                {
                    app.proxy_state.subtab = ProxySubTab::SiteMap;
                    app.proxy_state.sitemap_roots = app.engine.sitemap(app.proxy_state.scope_only);
                }
                if icon_nav_tab(
                    ui,
                    app.proxy_state.subtab == ProxySubTab::MatchReplace,
                    false,
                    Icon::Replace,
                    "Match & Replace",
                    m_badge.as_deref().map(|s| (s, ACCENT_CYAN)),
                    "Wire-level request/response rewrite rules",
                )
                .clicked()
                {
                    app.proxy_state.subtab = ProxySubTab::MatchReplace;
                }
                let active_pat_rules = app.proxy_state.pattern_rules.iter().filter(|r| r.enabled).count();
                let pat_badge = (active_pat_rules > 0).then(|| active_pat_rules.to_string());
                if icon_nav_tab(
                    ui,
                    app.proxy_state.subtab == ProxySubTab::Patterns,
                    false,
                    Icon::Search,
                    "Patterns",
                    pat_badge.as_deref().map(|s| (s, crate::theme::PURPLE)),
                    "Global regex/literal search and live auto-tag pattern rules · Ctrl/Cmd+P",
                )
                .clicked()
                {
                    app.proxy_state.subtab = ProxySubTab::Patterns;
                }
            });
        });

    match app.proxy_state.subtab {
        ProxySubTab::Intercept => show_intercept(app, ctx),
        ProxySubTab::History => show_history(app, ctx),
        ProxySubTab::SiteMap => show_sitemap(app, ctx),
        ProxySubTab::MatchReplace => show_match_replace(app, ctx),
        ProxySubTab::Patterns => show_patterns(app, ctx),
    }
}

fn show_intercept(app: &mut VexorApp, ctx: &Context) {
    egui::CentralPanel::default().show(ctx, |ui| {
        let mut settings: Settings = app.engine.settings();
        let mut settings_dirty = false;

        ui.horizontal(|ui| {
            if ui.checkbox(&mut settings.intercept_requests, "Intercept Requests").changed() {
                settings_dirty = true;
            }
            if ui.checkbox(&mut settings.intercept_responses, "Intercept Responses").changed() {
                settings_dirty = true;
            }
            if ui.checkbox(&mut settings.intercept_only_in_scope, "In-Scope Only").changed() {
                settings_dirty = true;
            }
            ui.separator();
            ui.label("VQL Filter:");
            let r = ui.add(
                TextEdit::singleline(&mut app.proxy_state.intercept_filter_buf)
                    .hint_text("e.g. method:POST or host:api")
                    .desired_width(240.0),
            );
            if r.lost_focus() || (r.changed() && ui.input(|i| i.key_pressed(egui::Key::Enter))) {
                settings.intercept_filter = app.proxy_state.intercept_filter_buf.clone();
                settings_dirty = true;
            }

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button(RichText::new("Drop All").color(RED)).clicked() {
                    app.engine.intercept_resolve_all(InterceptAction::Drop);
                    app.proxy_state.sync_intercept(&app.engine);
                }
                if ui.button("Forward All").clicked() {
                    app.engine.intercept_resolve_all(InterceptAction::Forward);
                    app.proxy_state.sync_intercept(&app.engine);
                }
            });
        });

        if settings_dirty {
            let _ = app.engine.update_settings(settings);
        }
        ui.separator();

        if app.proxy_state.intercept_items.is_empty() {
            ui.vertical_centered(|ui| {
                ui.add_space(80.0);
                ui.heading("No intercepted flows waiting");
                ui.label(
                    RichText::new("Enable 'Intercept ON' in the top bar and browse through a Vexor browser or 127.0.0.1:8080.")
                        .color(TEXT_MUTED),
                );
            });
            return;
        }

        // Queue strip
        ui.horizontal_wrapped(|ui| {
            let items = app.proxy_state.intercept_items.clone();
            for item in &items {
                let label = format!(
                    "[{}] {} {}{}",
                    match item.phase {
                        InterceptPhase::Request => "REQ",
                        InterceptPhase::Response => "RESP",
                    },
                    item.request.method,
                    item.request.host,
                    item.request.path_only()
                );
                let selected = app.proxy_state.selected_rid.as_deref() == Some(item.rid.as_str());
                if ui.selectable_label(selected, label).clicked() {
                    app.proxy_state.selected_rid = Some(item.rid.clone());
                    app.proxy_state.load_intercept_editor(item);
                }
            }
        });
        ui.separator();

        let current = app
            .proxy_state
            .selected_rid
            .as_ref()
            .and_then(|rid| app.proxy_state.intercept_items.iter().find(|i| &i.rid == rid).cloned());

        let Some(item) = current else { return };

        ui.horizontal(|ui| {
            pill(
                ui,
                match item.phase {
                    InterceptPhase::Request => "INTERCEPTED REQUEST",
                    InterceptPhase::Response => "INTERCEPTED RESPONSE",
                },
                AMBER,
            );
            if let Some(b) = &item.browser {
                pill(ui, &format!("Browser {b}"), ACCENT_CYAN);
            }
            ui.label(RichText::new(item.request.url()).monospace());

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if crate::icons::icon_button(ui, Icon::Close, "Drop", None, RED, "Drop this intercepted request").clicked() {
                    app.engine.intercept_resolve(
                        &item.rid,
                        InterceptResolution {
                            action: InterceptAction::Drop,
                            request: None,
                            response: None,
                        },
                    );
                    app.proxy_state.sync_intercept(&app.engine);
                }
                if crate::icons::icon_button(ui, Icon::Play, "Forward", Some(GREEN), egui::Color32::WHITE, "Forward request to server").clicked() {
                    let res = build_edited_resolution(&item, &app.proxy_state.intercept_raw_edit);
                    app.engine.intercept_resolve(&item.rid, res);
                    app.proxy_state.sync_intercept(&app.engine);
                }
                if ui.button("-> Repeater").clicked() {
                    let tab = vexor_core::repeater::RepeaterTab {
                        id: uuid::Uuid::new_v4().to_string(),
                        name: format!("{} {}", item.request.method, item.request.path_only()),
                        collection: vexor_core::repeater::DEFAULT_COLLECTION.to_string(),
                        open: true,
                        target: Target::from_request(&item.request),
                        request_raw: String::from_utf8_lossy(&item.request.to_raw()).to_string(),
                        options: Default::default(),
                        history: vec![],
                    };
                    let tid = tab.id.clone();
                    let _ = app.engine.repeater_update_tab(tab);
                    app.repeater_state.sync_from_engine(&app.engine);
                    app.repeater_state.selected_tab = Some(tid);
                    app.tab = crate::app::MainTab::Repeater;
                }
            });
        });

        ScrollArea::both().auto_shrink([false, false]).show(ui, |ui| {
            http_code_editor(ui, &mut app.proxy_state.intercept_raw_edit, 28);
        });
    });
}

fn build_edited_resolution(item: &InterceptItem, raw_text: &str) -> InterceptResolution {
    match item.phase {
        InterceptPhase::Request => {
            let tgt = Target::from_request(&item.request);
            let edited_req = parse_request(raw_text.as_bytes(), &tgt).ok();
            InterceptResolution {
                action: InterceptAction::Forward,
                request: edited_req,
                response: None,
            }
        }
        InterceptPhase::Response => {
            let edited_resp = parse_raw_response(raw_text.as_bytes());
            InterceptResolution {
                action: InterceptAction::Forward,
                request: None,
                response: edited_resp,
            }
        }
    }
}

fn parse_raw_response(raw: &[u8]) -> Option<HttpResponse> {
    let mut hdrs = [httparse::EMPTY_HEADER; 128];
    let mut r = httparse::Response::new(&mut hdrs);
    if let Ok(httparse::Status::Complete(n)) = r.parse(raw) {
        Some(HttpResponse {
            status: r.code.unwrap_or(200),
            reason: r.reason.unwrap_or("OK").to_string(),
            http_version: format!("HTTP/1.{}", r.version.unwrap_or(1)),
            headers: r
                .headers
                .iter()
                .map(|h| (h.name.to_string(), String::from_utf8_lossy(h.value).to_string()))
                .collect(),
            body: raw[n..].to_vec(),
        })
    } else {
        None
    }
}

fn set_history_query(app: &mut VexorApp, query: String) {
    app.proxy_state.query = query;
    app.proxy_state.offset = 0;
    app.proxy_state.refresh_flows(&app.engine);
}

fn add_history_filter(app: &mut VexorApp, snippet: &str) {
    if app.proxy_state.query.contains(snippet) {
        return;
    }
    let mut query = app.proxy_state.query.trim().to_string();
    if !query.is_empty() {
        query.push(' ');
    }
    query.push_str(snippet);
    set_history_query(app, query);
}

fn show_history(app: &mut VexorApp, ctx: &Context) {
    // Bottom detail panel when a flow is selected
    if app.proxy_state.selected_flow.is_some() {
        egui::TopBottomPanel::bottom("history_detail_panel")
            .resizable(true)
            .default_height(350.0)
            .min_height(180.0)
            .show(ctx, |ui| {
                show_flow_detail(app, ui);
            });
    }

    egui::CentralPanel::default().show(ctx, |ui| {
        ui.horizontal(|ui| {
            ui.label(RichText::new("VQL").strong().color(crate::theme::accent(ui)))
                .on_hover_text("host:api method:POST status:2xx mime:json\nsource:logger browser:b1 has:params ws:true\nresp:\"token\" -ext:png -ext:js\nand / or / not, regex ~, comparisons >=, parentheses");
            let resp = ui.add(
                TextEdit::singleline(&mut app.proxy_state.query)
                    .hint_text("host:api method:POST status:2xx browser:b1 resp:\"token\"")
                    .desired_width((ui.available_width() - 230.0).max(260.0))
                    .font(egui::TextStyle::Monospace),
            );
            if app.focus_filter {
                resp.request_focus();
                app.focus_filter = false;
            }
            if resp.changed() {
                app.proxy_state.offset = 0;
                app.proxy_state.refresh_flows(&app.engine);
            }
            if !app.proxy_state.query.is_empty() && ui.small_button("Clear").clicked() {
                set_history_query(app, String::new());
            }
            if ui.checkbox(&mut app.proxy_state.scope_only, "In scope").changed() {
                app.proxy_state.offset = 0;
                app.proxy_state.refresh_flows(&app.engine);
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.small_button("Clear history").clicked() {
                    let _ = app.engine.clear_flows();
                    app.proxy_state.selected_flow = None;
                    app.proxy_state.selected_flow_id = None;
                    app.proxy_state.offset = 0;
                    app.proxy_state.refresh_flows(&app.engine);
                }
            });
        });

        ui.horizontal_wrapped(|ui| {
            let mut new_filter = None;
            egui::ComboBox::from_id_salt("history_method_filter")
                .selected_text("Method")
                .width(82.0)
                .show_ui(ui, |ui| {
                    for method in ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"] {
                        if ui.button(method).clicked() {
                            new_filter = Some(format!("method:{method}"));
                            ui.close_menu();
                        }
                    }
                });
            egui::ComboBox::from_id_salt("history_source_filter")
                .selected_text("Source")
                .width(82.0)
                .show_ui(ui, |ui| {
                    for (label, source) in [("Proxy", "proxy"), ("AI Logger", "logger"), ("Repeater", "repeater"), ("Intruder", "intruder")] {
                        if ui.button(label).clicked() {
                            new_filter = Some(format!("source:{source}"));
                            ui.close_menu();
                        }
                    }
                });
            let browsers = app.engine.browsers.list();
            if !browsers.is_empty() {
                egui::ComboBox::from_id_salt("history_browser_filter")
                    .selected_text("Browser")
                    .width(86.0)
                    .show_ui(ui, |ui| {
                        for browser in browsers {
                            if ui.button(format!("{} · {}", browser.id, browser.name)).clicked() {
                                new_filter = Some(format!("browser:{}", browser.id));
                                ui.close_menu();
                            }
                        }
                    });
            }
            if let Some(filter) = new_filter {
                add_history_filter(app, &filter);
            }

            ui.separator();
            for (label, snippet) in [
                ("2xx", "status:2xx"),
                ("4xx / 5xx", "status:>=400"),
                ("JSON", "mime:json"),
                ("Params", "has:params"),
                ("WebSockets", "ws:true"),
                ("Errors", "error:true"),
                ("Hide assets", "-ext:png -ext:jpg -ext:jpeg -ext:gif -ext:css -ext:woff -ext:woff2 -ext:svg -ext:ico"),
            ] {
                if ui.small_button(label).clicked() {
                    add_history_filter(app, snippet);
                }
            }
            ui.label(RichText::new(format!("{} matching flows", app.proxy_state.total_flows)).small().color(TEXT_MUTED));
        });

        if let Some(err) = &app.proxy_state.query_err {
            ui.label(RichText::new(err).color(RED).small());
        }
        ui.separator();

        if app.proxy_state.flows.is_empty() {
            ui.add_space(48.0);
            ui.vertical_centered(|ui| {
                crate::icons::draw_logo(ui, 42.0);
                ui.add_space(10.0);
                ui.heading(if app.proxy_state.query.is_empty() {
                    "No traffic captured yet"
                } else {
                    "No flows match these filters"
                });
                ui.label(
                    RichText::new(if app.proxy_state.query.is_empty() {
                        "Launch a shared browser, or send a request through the proxy listener."
                    } else {
                        "Refine the VQL query, or reset the active filters."
                    })
                    .color(TEXT_MUTED),
                );
                ui.add_space(12.0);
                ui.horizontal(|ui| {
                    let available = ui.available_width();
                    ui.add_space((available - 220.0).max(0.0) / 2.0);
                    if ui
                        .add(egui::Button::new(RichText::new("Open Browsers").strong()).fill(ui.visuals().widgets.inactive.bg_fill))
                        .clicked()
                    {
                        app.tab = crate::app::MainTab::Browsers;
                    }
                    if !app.proxy_state.query.is_empty() && ui.button("Clear filters").clicked() {
                        set_history_query(app, String::new());
                    }
                });
            });
            return;
        }

        // Virtualized Flows Table
        let mut click_select: Option<FlowId> = None;
        let mut to_repeater: Option<FlowId> = None;
        let mut to_intruder: Option<FlowId> = None;
        let mut to_extension: Option<FlowId> = None;
        let mut to_comparer_l: Option<FlowId> = None;
        let mut to_comparer_r: Option<FlowId> = None;
        let mut to_decoder: Option<FlowId> = None;
        let mut copy_curl: Option<FlowId> = None;
        let mut copy_python: Option<FlowId> = None;
        let mut copy_fetch: Option<FlowId> = None;
        let mut copy_raw_req: Option<FlowId> = None;
        let mut copy_raw_resp: Option<FlowId> = None;
        let mut add_scope_host: Option<String> = None;
        let mut exclude_scope_host: Option<String> = None;
        let mut filter_host: Option<String> = None;
        let mut exclude_host_vql: Option<String> = None;
        let mut filter_browser: Option<String> = None;
        let mut delete_id: Option<FlowId> = None;
        let mut set_color: Option<(FlowId, Option<String>)> = None;

        let rows = &app.proxy_state.flows;
        let selected_id = app.proxy_state.selected_flow_id;
        let dark = is_dark(ui);
        let selected_row = app
            .proxy_state
            .selected_flow_id
            .and_then(|id| rows.iter().position(|flow| flow.id == id));
        let mut new_sort: Option<(FlowSort, bool)> = None;
        let table_max_height = (ui.available_height() - 56.0).max(140.0);
        let table_width = (ui.available_width() + 500.0).max(1700.0);

        ScrollArea::horizontal()
            .id_salt("http_history_hscroll")
            .scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::AlwaysVisible)
            .auto_shrink([false, true])
            .show(ui, |ui| {
                ui.set_width(table_width);
                let mut table = TableBuilder::new(ui)
                    .id_salt("http_history")
                    .striped(true)
                    .resizable(true)
                    .sense(egui::Sense::click())
                    .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                    .auto_shrink([false, false])
                    .max_scroll_height(table_max_height)
                    .column(Column::initial(44.0).at_least(36.0)) // #
                    .column(Column::initial(52.0).at_least(40.0)) // Browser/Src
                    .column(Column::initial(58.0).at_least(45.0)) // Method
                    .column(Column::initial(150.0).at_least(80.0)) // Host
                    .column(Column::initial(50.0).at_least(42.0)) // Status
                    .column(Column::initial(60.0).at_least(46.0)) // Req Content-Length
                    .column(Column::initial(64.0).at_least(48.0)) // Resp Content-Length
                    .column(Column::initial(58.0).at_least(40.0)) // MIME
                    .column(Column::initial(60.0).at_least(44.0)) // Time
                    .column(Column::initial(110.0).at_least(60.0)) // Title / Tags
                    .column(Column::remainder().at_least(700.0)); // Path
                if app.proxy_state.scroll_to_selected {
                    if let Some(row) = selected_row {
                        table = table.scroll_to_row(row, Some(egui::Align::Center));
                    }
                }
        table
            .header(26.0, |mut header| {
                for column in HISTORY_COLUMNS {
                    header.col(|ui| {
                        let active = app.proxy_state.sort == column.sort;
                        let arrow = if active {
                            if app.proxy_state.sort_desc { " ▼" } else { " ▲" }
                        } else {
                            " ↕"
                        };
                        let color = if active { crate::theme::accent(ui) } else { text_muted(ui) };
                        let button = egui::Button::new(
                            RichText::new(format!("{}{arrow}", column.sort.label()))
                                .color(color)
                                .strong(),
                        )
                        .frame(false)
                        .fill(Color32::TRANSPARENT)
                        .min_size(egui::vec2(ui.available_width(), 22.0));
                        let response = ui.add(button);
                        if response.clicked() {
                            let descending = if active {
                                !app.proxy_state.sort_desc
                            } else {
                                column.default_desc
                            };
                            new_sort = Some((column.sort, descending));
                        }
                        response.on_hover_text(if active {
                            if app.proxy_state.sort_desc {
                                "Sorted descending — click for ascending"
                            } else {
                                "Sorted ascending — click for descending"
                            }
                        } else {
                            "Click to sort all matching flows by this column"
                        });
                    });
                }
            })
            .body(|body| {
                body.rows(24.0, rows.len(), |mut row| {
                    let f = &rows[row.index()];
                    row.set_selected(selected_id == Some(f.id));

                    let bg = highlight_bg(f.highlight.as_deref());
                    let cell_paint = |ui: &mut Ui| {
                        if let Some(c) = bg {
                            ui.painter().rect_filled(ui.max_rect(), 0.0, c);
                        }
                    };

                    row.col(|ui| {
                        cell_paint(ui);
                        if ui
                            .selectable_label(selected_id == Some(f.id), RichText::new(format!("{}", f.id)).monospace().color(text_muted(ui)))
                            .clicked()
                        {
                            click_select = Some(f.id);
                        }
                    });
                    row.col(|ui| {
                        cell_paint(ui);
                        let src_txt = f.browser.as_deref().unwrap_or_else(|| f.source.as_str());
                        let col = source_color(f.source.as_str(), f.browser.is_some(), dark);
                        if f.browser.is_some() || f.source.as_str() != "proxy" {
                            mini_badge(ui, src_txt, col);
                        } else {
                            ui.label(RichText::new(src_txt).color(col).small().monospace());
                        }
                    });
                    row.col(|ui| {
                        cell_paint(ui);
                        mini_badge(ui, &f.method, method_color_for(&f.method, dark));
                    });
                    row.col(|ui| {
                        cell_paint(ui);
                        let scheme_col = if f.scheme == "https" { GREEN } else { AMBER };
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 4.0;
                            crate::icons::inline_icon(
                                ui,
                                if f.scheme == "https" { Icon::Lock } else { Icon::Unlock },
                                11.0,
                                scheme_col,
                            );
                            ui.label(RichText::new(&f.host).monospace().strong());
                        });
                    });
                    row.col(|ui| {
                        cell_paint(ui);
                        if let Some(code) = f.status {
                            mini_badge(ui, &code.to_string(), status_color_for(Some(code), dark));
                        } else {
                            ui.label(RichText::new("…").color(text_muted(ui)).monospace());
                        }
                    });
                    row.col(|ui| {
                        cell_paint(ui);
                        let suspicious = f.req_content_length.as_deref().map(|v| v.contains('|')).unwrap_or(false)
                            || f.req_transfer_encoding.is_some();
                        let value = f.req_content_length.as_deref().unwrap_or("-").replace(" | ", "+");
                        let color = if suspicious { AMBER } else { ui.visuals().text_color() };
                        ui.label(RichText::new(value).monospace().color(color)).on_hover_text(format!(
                            "Request Content-Length: {}\nRequest body: {} B\nTransfer-Encoding: {}\nHTTP version: {}\nScheme: {}",
                            f.req_content_length.as_deref().unwrap_or("(missing)"),
                            f.req_len,
                            f.req_transfer_encoding.as_deref().unwrap_or("(none)"),
                            f.http_version,
                            f.scheme,
                        ));
                    });
                    row.col(|ui| {
                        cell_paint(ui);
                        let suspicious = f.resp_content_length.as_deref().map(|v| v.contains('|')).unwrap_or(false)
                            || f.resp_transfer_encoding.is_some();
                        let value = f.resp_content_length.as_deref().unwrap_or("-").replace(" | ", "+");
                        let color = if suspicious { AMBER } else { ui.visuals().text_color() };
                        ui.label(RichText::new(value).monospace().color(color)).on_hover_text(format!(
                            "Response Content-Length: {}\nResponse body: {} B\nTransfer-Encoding: {}\nContent-Encoding: {}\nMIME: {}",
                            f.resp_content_length.as_deref().unwrap_or("(missing)"),
                            f.resp_len.map(|n| n.to_string()).unwrap_or_else(|| "-".into()),
                            f.resp_transfer_encoding.as_deref().unwrap_or("(none)"),
                            f.resp_content_encoding.as_deref().unwrap_or("(none)"),
                            f.mime.as_deref().unwrap_or("(unknown)"),
                        ));
                    });
                    row.col(|ui| {
                        cell_paint(ui);
                        if !f.mime_kind.is_empty() {
                            mini_badge(ui, &f.mime_kind, mime_color(&f.mime_kind, dark));
                        }
                    });
                    row.col(|ui| {
                        cell_paint(ui);
                        let ms = f.duration_ms.map(|d| format!("{d:.0}ms")).unwrap_or_else(|| "-".into());
                        ui.label(RichText::new(ms).small().monospace().color(text_muted(ui)));
                    });
                    row.col(|ui| {
                        cell_paint(ui);
                        let mut info = f.title.clone().unwrap_or_default();
                        if !f.tags.is_empty() {
                            info = format!("[{}] {info}", f.tags.join(","));
                        }
                        ui.label(RichText::new(info).small().color(text_muted(ui)));
                    });
                    row.col(|ui| {
                        cell_paint(ui);
                        let mut job = egui::text::LayoutJob::default();
                        let font = egui::FontId::monospace(12.2);
                        let path_col = ui.visuals().text_color();
                        let query_col = if dark { Color32::from_rgb(251, 146, 60) } else { Color32::from_rgb(194, 65, 12) };
                        if let Some((base, q)) = f.path.split_once('?') {
                            job.append(base, 0.0, egui::TextFormat { font_id: font.clone(), color: path_col, ..Default::default() });
                            job.append(&format!("?{q}"), 0.0, egui::TextFormat { font_id: font, color: query_col, ..Default::default() });
                        } else {
                            job.append(&f.path, 0.0, egui::TextFormat { font_id: font, color: path_col, ..Default::default() });
                        }
                        let r = ui.selectable_label(selected_id == Some(f.id), job);
                        if r.clicked() {
                            click_select = Some(f.id);
                        }
                        if r.double_clicked() {
                            to_repeater = Some(f.id);
                        }
                    });

                    let row_response = row.response();
                    if row_response.clicked() {
                        click_select = Some(f.id);
                    }
                    if row_response.double_clicked() {
                        to_repeater = Some(f.id);
                    }
                    row_response.context_menu(|ui| {
                        ui.label(RichText::new(format!("#{} {} {}", f.id, f.method, f.host)).small().strong().color(text_muted(ui)));
                        ui.separator();
                        if ui.button("Send to Repeater        Ctrl+R").clicked() {
                            to_repeater = Some(f.id);
                            ui.close_menu();
                        }
                        if ui.button("Send to Intruder        Ctrl+I").clicked() {
                            to_intruder = Some(f.id);
                            ui.close_menu();
                        }
                        if ui.button("Send to Extension").clicked() {
                            to_extension = Some(f.id);
                            ui.close_menu();
                        }
                        ui.menu_button("Send to…", |ui| {
                            if ui.button("Comparer (Left)").clicked() {
                                to_comparer_l = Some(f.id);
                                ui.close_menu();
                            }
                            if ui.button("Comparer (Right)").clicked() {
                                to_comparer_r = Some(f.id);
                                ui.close_menu();
                            }
                            if ui.button("Decoder (Body)").clicked() {
                                to_decoder = Some(f.id);
                                ui.close_menu();
                            }
                        });
                        ui.separator();
                        ui.menu_button("Copy as…", |ui| {
                            if ui.button("Copy URL").clicked() {
                                ui.output_mut(|o| o.copied_text = f.url.clone());
                                ui.close_menu();
                            }
                            if ui.button("Copy as cURL").clicked() {
                                copy_curl = Some(f.id);
                                ui.close_menu();
                            }
                            if ui.button("Copy as Python requests").clicked() {
                                copy_python = Some(f.id);
                                ui.close_menu();
                            }
                            if ui.button("Copy as JS fetch()").clicked() {
                                copy_fetch = Some(f.id);
                                ui.close_menu();
                            }
                            ui.separator();
                            if ui.button("Copy Raw Request").clicked() {
                                copy_raw_req = Some(f.id);
                                ui.close_menu();
                            }
                            if ui.button("Copy Raw Response").clicked() {
                                copy_raw_resp = Some(f.id);
                                ui.close_menu();
                            }
                        });
                        ui.menu_button("Filter & Scope", |ui| {
                            if ui.button(format!("Filter host:{}", f.host)).clicked() {
                                filter_host = Some(f.host.clone());
                                ui.close_menu();
                            }
                            if ui.button(format!("Hide -host:{}", f.host)).clicked() {
                                exclude_host_vql = Some(f.host.clone());
                                ui.close_menu();
                            }
                            if let Some(b) = &f.browser {
                                if ui.button(format!("Filter browser:{b}")).clicked() {
                                    filter_browser = Some(b.clone());
                                    ui.close_menu();
                                }
                            }
                            ui.separator();
                            if ui.button(format!("Add {} to Scope", f.host)).clicked() {
                                add_scope_host = Some(f.host.clone());
                                ui.close_menu();
                            }
                            if ui.button(format!("Exclude {} from Scope", f.host)).clicked() {
                                exclude_scope_host = Some(f.host.clone());
                                ui.close_menu();
                            }
                        });
                        ui.menu_button("Highlight", |ui| {
                            for c in ["red", "orange", "yellow", "green", "blue", "purple"] {
                                if ui.button(c).clicked() {
                                    set_color = Some((f.id, Some(c.to_string())));
                                    ui.close_menu();
                                }
                            }
                            ui.separator();
                            if ui.button("Clear highlight").clicked() {
                                set_color = Some((f.id, None));
                                ui.close_menu();
                            }
                        });
                        ui.separator();
                        if ui.button(RichText::new("Delete flow").color(RED)).clicked() {
                            delete_id = Some(f.id);
                            ui.close_menu();
                        }
                    });
                    row_response.on_hover_text(format!(
                        "#{} {} {}\nStatus: {}\nHTTP: {} · {} · {} B request · {} B response\nMIME: {} · {} ms",
                        f.id,
                        f.method,
                        f.url,
                        f.status.map(|s| s.to_string()).unwrap_or_else(|| "pending".into()),
                        f.http_version,
                        f.scheme.to_uppercase(),
                        f.req_len,
                        f.resp_len.map(|n| n.to_string()).unwrap_or_else(|| "-".into()),
                        f.mime.as_deref().unwrap_or("(unknown)"),
                        f.duration_ms.map(|d| format!("{d:.0}")).unwrap_or_else(|| "-".into()),
                    ));
                });
            });
            });

        app.proxy_state.scroll_to_selected = false;

        if let Some((sort, descending)) = new_sort {
            app.proxy_state.sort = sort;
            app.proxy_state.sort_desc = descending;
            app.proxy_state.offset = 0;
            app.proxy_state.scroll_to_selected = false;
            app.proxy_state.refresh_flows(&app.engine);
        }

        if let Some(id) = click_select {
            app.proxy_state.select_flow(&app.engine, id);
        }
        if let Some(id) = to_repeater {
            app.send_flow_to_repeater(id);
        }
        if let Some(id) = to_intruder {
            app.send_flow_to_intruder(id);
        }
        if let Some(id) = to_extension {
            app.send_flow_to_extension(id);
        }
        if let Some(id) = to_comparer_l {
            if let Ok(Some(fl)) = app.engine.get_flow(id) {
                app.handle_inspector_action(Some(crate::widgets::InspectorAction::SendToComparerLeft(
                    String::from_utf8_lossy(&fl.request.to_raw()).to_string(),
                )));
            }
        }
        if let Some(id) = to_comparer_r {
            if let Ok(Some(fl)) = app.engine.get_flow(id) {
                let text = fl
                    .response
                    .as_ref()
                    .map(|r| String::from_utf8_lossy(&r.to_raw_decoded()).to_string())
                    .unwrap_or_else(|| String::from_utf8_lossy(&fl.request.to_raw()).to_string());
                app.handle_inspector_action(Some(crate::widgets::InspectorAction::SendToComparerRight(text)));
            }
        }
        if let Some(id) = to_decoder {
            if let Ok(Some(fl)) = app.engine.get_flow(id) {
                app.handle_inspector_action(Some(crate::widgets::InspectorAction::SendToDecoder(
                    String::from_utf8_lossy(&fl.request.decoded_body()).to_string(),
                )));
            }
        }
        if let Some(id) = copy_curl {
            if let Ok(Some(fl)) = app.engine.get_flow(id) {
                ctx.copy_text(to_curl(&fl.request));
                app.toast = Some(format!("Copied flow #{id} as cURL."));
            }
        }
        if let Some(id) = copy_python {
            if let Ok(Some(fl)) = app.engine.get_flow(id) {
                ctx.copy_text(crate::request_actions::to_python_requests(&fl.request));
                app.toast = Some(format!("Copied flow #{id} as Python requests."));
            }
        }
        if let Some(id) = copy_fetch {
            if let Ok(Some(fl)) = app.engine.get_flow(id) {
                ctx.copy_text(crate::request_actions::to_js_fetch(&fl.request));
                app.toast = Some(format!("Copied flow #{id} as JS fetch()."));
            }
        }
        if let Some(id) = copy_raw_req {
            if let Ok(Some(fl)) = app.engine.get_flow(id) {
                ctx.copy_text(String::from_utf8_lossy(&fl.request.to_raw()).to_string());
                app.toast = Some(format!("Copied raw request #{id}."));
            }
        }
        if let Some(id) = copy_raw_resp {
            if let Ok(Some(fl)) = app.engine.get_flow(id) {
                if let Some(r) = &fl.response {
                    ctx.copy_text(String::from_utf8_lossy(&r.to_raw_decoded()).to_string());
                    app.toast = Some(format!("Copied raw response #{id}."));
                }
            }
        }
        if let Some(host) = filter_host {
            add_history_filter(app, &format!("host:{host}"));
        }
        if let Some(host) = exclude_host_vql {
            add_history_filter(app, &format!("-host:{host}"));
        }
        if let Some(host) = add_scope_host {
            let mut sc = app.engine.settings().scope;
            if !sc.include.contains(&host) {
                sc.include.push(host.clone());
                let _ = app.engine.set_scope(sc);
                app.toast = Some(format!("Added {host} to Scope."));
            }
        }
        if let Some(host) = exclude_scope_host {
            let mut sc = app.engine.settings().scope;
            if !sc.exclude.contains(&host) {
                sc.exclude.push(host.clone());
                let _ = app.engine.set_scope(sc);
                app.toast = Some(format!("Excluded {host} from Scope."));
            }
        }
        if let Some(b) = filter_browser {
            app.filter_history_by_browser(&b);
        }
        if let Some(id) = delete_id {
            let _ = app.engine.delete_flows(&[id]);
            app.proxy_state.refresh_flows(&app.engine);
        }
        if let Some((id, col)) = set_color {
            if let Ok(Some(fl)) = app.engine.get_flow(id) {
                let _ = app.engine.annotate_flow(id, fl.tags, fl.notes, col);
                app.proxy_state.refresh_flows(&app.engine);
            }
        }

        let mut page_delta: i64 = 0;
        let mut new_limit = None;
        ui.horizontal(|ui| {
            let start = if app.proxy_state.total_flows == 0 { 0 } else { app.proxy_state.offset + 1 };
            let end = (app.proxy_state.offset + app.proxy_state.flows.len()).min(app.proxy_state.total_flows);
            if ui.add_enabled(app.proxy_state.offset > 0, egui::Button::new("◀ Previous")).clicked() {
                page_delta = -1;
            }
            if ui
                .add_enabled(end < app.proxy_state.total_flows, egui::Button::new("Next ▶"))
                .clicked()
            {
                page_delta = 1;
            }
            ui.label(
                RichText::new(format!("{start}–{end} of {}", app.proxy_state.total_flows))
                    .small()
                    .monospace()
                    .color(TEXT_MUTED),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                egui::ComboBox::from_id_salt("history_page_size")
                    .selected_text(format!("{} / page", app.proxy_state.limit))
                    .width(100.0)
                    .show_ui(ui, |ui| {
                        for size in [100, 250, 500, 1000, 2000] {
                            if ui.selectable_value(&mut app.proxy_state.limit, size, format!("{size} / page")).changed() {
                                new_limit = Some(size);
                            }
                        }
                    });
            });
        });
        if page_delta != 0 {
            if page_delta < 0 {
                app.proxy_state.offset = app.proxy_state.offset.saturating_sub(app.proxy_state.limit);
            } else {
                app.proxy_state.offset += app.proxy_state.limit;
            }
            app.proxy_state.refresh_flows(&app.engine);
        } else if new_limit.is_some() {
            app.proxy_state.offset = 0;
            app.proxy_state.refresh_flows(&app.engine);
        }
    });
}

fn show_flow_detail(app: &mut VexorApp, ui: &mut Ui) {
    let Some(flow) = app.proxy_state.selected_flow.clone() else { return };
    let mut act = None;

    ui.horizontal(|ui| {
        if let Some(resp) = &flow.response {
            pill(ui, &format!("{} {}", resp.status, resp.reason), status_color(Some(resp.status)));
        } else if flow.error.is_some() {
            pill(ui, "ERROR", RED);
        } else {
            pill(ui, "PENDING", AMBER);
        }
        ui.strong(format!("#{} {} {}", flow.id, flow.request.method, flow.request.url()));
        if let Some(b) = &flow.browser {
            pill(ui, &format!("Browser {b}"), ACCENT_CYAN);
        }
        ui.separator();
        ui.selectable_value(&mut app.proxy_state.detail_pane, DetailPane::Split, "Request / Response");
        if flow.is_websocket {
            ui.selectable_value(
                &mut app.proxy_state.detail_pane,
                DetailPane::WebSockets,
                format!("WebSocket Frames ({})", app.proxy_state.selected_ws.len()),
            );
        }
        ui.selectable_value(&mut app.proxy_state.detail_pane, DetailPane::Notes, "Notes & Tags");

        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if ui.small_button("✕ Close").clicked() {
                app.proxy_state.selected_flow = None;
                app.proxy_state.selected_flow_id = None;
            }
            if ui.small_button("Copy cURL").clicked() {
                ui.output_mut(|o| o.copied_text = to_curl(&flow.request));
            }
            if ui.small_button("-> Intruder").on_hover_text("Send flow to Intruder · Ctrl/Cmd+I").clicked() {
                app.send_flow_to_intruder(flow.id);
            }
            if ui
                .small_button(RichText::new("-> Repeater").color(crate::theme::accent(ui)))
                .on_hover_text("Send flow to Repeater · Ctrl/Cmd+R")
                .clicked()
            {
                app.send_flow_to_repeater(flow.id);
            }
        });
    });
    ui.horizontal_wrapped(|ui| {
        mini_badge(ui, &flow.request.http_version, text_muted(ui));
        ui.label(RichText::new(format!("req body {} B", flow.request.body.len())).small().color(TEXT_MUTED));
        if let Some(cl) = flow.request.header("content-length") {
            mini_badge(ui, &format!("req CL {cl}"), AMBER);
        }
        if let Some(te) = flow.request.header("transfer-encoding") {
            mini_badge(ui, &format!("req TE {te}"), RED);
        }
        if let Some(resp) = &flow.response {
            ui.separator();
            mini_badge(ui, &resp.http_version, text_muted(ui));
            ui.label(RichText::new(format!("resp body {} B", resp.body.len())).small().color(TEXT_MUTED));
            if let Some(cl) = resp.header("content-length") {
                mini_badge(ui, &format!("resp CL {cl}"), AMBER);
            }
            if let Some(te) = resp.header("transfer-encoding") {
                mini_badge(ui, &format!("resp TE {te}"), RED);
            }
            if let Some(ce) = resp.header("content-encoding") {
                mini_badge(ui, &format!("CE {ce}"), ACCENT_CYAN);
            }
        }
        if let Some(err) = &flow.error {
            mini_badge(ui, "ERROR", RED);
            ui.label(RichText::new(err).small().color(RED));
        }
    });
    ui.separator();

    match app.proxy_state.detail_pane {
        DetailPane::Split => {
            let pane_height = ui.available_height();
            ui.columns(2, |cols| {
                cols[0].set_min_height(pane_height);
                cols[1].set_min_height(pane_height);
                if let Some(a) = render_request_viewer(&mut cols[0], "hist", &flow.request, &mut app.proxy_state.req_view) {
                    act = Some(a);
                }
                if let Some(a) = render_response_viewer(
                    &mut cols[1],
                    "hist",
                    flow.response.as_ref(),
                    &mut app.proxy_state.resp_view,
                ) {
                    act = Some(a);
                }
            });
        }
        DetailPane::WebSockets => {
            ScrollArea::vertical().show(ui, |ui| {
                for m in &app.proxy_state.selected_ws {
                    let dir = if m.from_client { "▲ Client -> Server" } else { "▼ Server -> Client" };
                    let col = if m.from_client { crate::theme::accent(ui) } else { GREEN };
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(dir).color(col).strong());
                        ui.label(RichText::new(format!("({} B)", m.content.len())).small().color(TEXT_MUTED));
                    });
                    let txt = String::from_utf8_lossy(&m.content);
                    ui.label(RichText::new(txt.chars().take(1000).collect::<String>()).monospace());
                    ui.separator();
                }
            });
        }
        DetailPane::Notes => {
            ui.horizontal(|ui| {
                ui.label("Tags (comma-separated):");
                ui.text_edit_singleline(&mut app.proxy_state.tags_buf);
                if ui.button("Save Annotations").clicked() {
                    let tags: Vec<String> = app
                        .proxy_state
                        .tags_buf
                        .split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect();
                    let _ = app
                        .engine
                        .annotate_flow(flow.id, tags, app.proxy_state.notes_buf.clone(), flow.highlight.clone());
                    app.proxy_state.reload_selected_flow(&app.engine, flow.id);
                }
            });
            ui.add(
                TextEdit::multiline(&mut app.proxy_state.notes_buf)
                    .hint_text("Write bug bounty notes, auth observations, or parameter behavior here...")
                    .desired_width(f32::INFINITY)
                    .desired_rows(8),
            );
        }
    }

    app.handle_inspector_action(act);
}

fn show_sitemap(app: &mut VexorApp, ctx: &Context) {
    egui::SidePanel::left("sitemap_tree_panel")
        .resizable(true)
        .default_width(360.0)
        .show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.strong("Hosts & Endpoints");
                if ui.small_button("Refresh").clicked() {
                    app.proxy_state.sitemap_roots = app.engine.sitemap(app.proxy_state.scope_only);
                }
            });
            ui.separator();
            ScrollArea::vertical().show(ui, |ui| {
                let roots = app.proxy_state.sitemap_roots.clone();
                for root in &roots {
                    render_sitemap_node(ui, root, &mut app.proxy_state.sitemap_selected_flows);
                }
            });
        });

    egui::CentralPanel::default().show(ctx, |ui| {
        ui.strong(format!("Selected Endpoint Flows ({})", app.proxy_state.sitemap_selected_flows.len()));
        ui.separator();
        let mut jump = None;
        ScrollArea::vertical().show(ui, |ui| {
            for fid in &app.proxy_state.sitemap_selected_flows {
                if let Ok(Some(f)) = app.engine.get_flow(*fid) {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(format!("#{}", f.id)).monospace().color(TEXT_MUTED));
                        ui.label(RichText::new(&f.request.method).color(method_color(&f.request.method)).strong().monospace());
                        if let Some(r) = &f.response {
                            pill(ui, &r.status.to_string(), status_color(Some(r.status)));
                        }
                        ui.label(RichText::new(f.request.url()).monospace());
                        if ui.small_button("Inspect in History").clicked() {
                            jump = Some(f.id);
                        }
                    });
                }
            }
        });
        if let Some(id) = jump {
            app.jump_to_flow(id);
        }
    });
}

fn render_sitemap_node(ui: &mut Ui, node: &SiteMapNode, selected: &mut Vec<FlowId>) {
    let methods: Vec<&str> = node.methods.iter().map(|s| s.as_str()).collect();
    let badge = if methods.is_empty() {
        format!("{} ({})", node.name, node.count)
    } else {
        format!("{} [{}] ({})", node.name, methods.join(","), node.count)
    };
    if node.children.is_empty() {
        if ui.selectable_label(!node.flow_ids.is_empty() && *selected == node.flow_ids, badge).clicked() {
            *selected = node.flow_ids.clone();
        }
    } else {
        let header = egui::CollapsingHeader::new(badge).default_open(node.path == "/");
        let resp = header.show(ui, |ui| {
            for child in node.children.values() {
                render_sitemap_node(ui, child, selected);
            }
        });
        if resp.header_response.clicked() && !node.flow_ids.is_empty() {
            *selected = node.flow_ids.clone();
        }
    }
}

fn show_match_replace(app: &mut VexorApp, ctx: &Context) {
    egui::CentralPanel::default().show(ctx, |ui| {
        ui.heading("Wire-Level Match & Replace Rules");
        ui.label(RichText::new("Applied automatically by mitmproxy to live proxy traffic.").color(TEXT_MUTED));
        ui.separator();

        // Preset buttons
        ui.horizontal(|ui| {
            ui.label("Presets:");
            if ui.small_button("+ Strip CSP").clicked() {
                app.proxy_state.mr_rules.push(MatchReplaceRule {
                    enabled: true,
                    target: "resp_header".into(),
                    pattern: "^(?i)content-security-policy:.*$".into(),
                    replace: String::new(),
                    regex: true,
                    comment: "Remove Content-Security-Policy response header".into(),
                });
                let _ = app.engine.set_match_replace(app.proxy_state.mr_rules.clone());
            }
            if ui.small_button("+ X-Forwarded-For: 127.0.0.1").clicked() {
                app.proxy_state.mr_rules.push(MatchReplaceRule {
                    enabled: true,
                    target: "req_header".into(),
                    pattern: String::new(),
                    replace: "X-Forwarded-For: 127.0.0.1".into(),
                    regex: false,
                    comment: "Append X-Forwarded-For header".into(),
                });
                let _ = app.engine.set_match_replace(app.proxy_state.mr_rules.clone());
            }
        });
        ui.separator();

        // Add rule form
        ui.horizontal(|ui| {
            egui::ComboBox::from_id_salt("mr_target_combo")
                .selected_text(&app.proxy_state.new_mr.target)
                .show_ui(ui, |ui| {
                    for t in ["req_header", "req_body", "req_first_line", "resp_header", "resp_body"] {
                        ui.selectable_value(&mut app.proxy_state.new_mr.target, t.to_string(), t);
                    }
                });
            ui.add(TextEdit::singleline(&mut app.proxy_state.new_mr.pattern).hint_text("Match pattern (empty = append header)").desired_width(220.0));
            ui.add(TextEdit::singleline(&mut app.proxy_state.new_mr.replace).hint_text("Replacement").desired_width(220.0));
            ui.checkbox(&mut app.proxy_state.new_mr.regex, "Regex");
            ui.add(TextEdit::singleline(&mut app.proxy_state.new_mr.comment).hint_text("Comment").desired_width(160.0));
            if ui.button("+ Add Rule").clicked() {
                app.proxy_state.mr_rules.push(app.proxy_state.new_mr.clone());
                app.proxy_state.new_mr.pattern.clear();
                app.proxy_state.new_mr.replace.clear();
                app.proxy_state.new_mr.comment.clear();
                let _ = app.engine.set_match_replace(app.proxy_state.mr_rules.clone());
            }
        });
        ui.separator();

        let mut changed = false;
        let mut remove_idx = None;
        ScrollArea::vertical().show(ui, |ui| {
            egui::Grid::new("mr_rules_grid").striped(true).num_columns(6).spacing([10.0, 6.0]).show(ui, |ui| {
                ui.strong("On");
                ui.strong("Target");
                ui.strong("Match");
                ui.strong("Replace");
                ui.strong("Comment");
                ui.strong("");
                ui.end_row();
                for (i, r) in app.proxy_state.mr_rules.iter_mut().enumerate() {
                    if ui.checkbox(&mut r.enabled, "").changed() {
                        changed = true;
                    }
                    ui.label(RichText::new(&r.target).monospace());
                    ui.label(RichText::new(if r.pattern.is_empty() { "(append)" } else { &r.pattern }).monospace());
                    ui.label(RichText::new(&r.replace).monospace());
                    ui.label(RichText::new(&r.comment).color(TEXT_MUTED));
                    if ui.small_button(RichText::new("✕").color(RED)).clicked() {
                        remove_idx = Some(i);
                    }
                    ui.end_row();
                }
            });
        });

        if let Some(i) = remove_idx {
            app.proxy_state.mr_rules.remove(i);
            changed = true;
        }
        if changed {
            let _ = app.engine.set_match_replace(app.proxy_state.mr_rules.clone());
        }
    });
}

fn show_patterns(app: &mut VexorApp, ctx: &Context) {
    egui::CentralPanel::default().show(ctx, |ui| {
        ui.horizontal(|ui| {
            ui.heading("Pattern Matching & Live Auto-Highlight");
            ui.label(
                RichText::new("Search all captured requests/responses with Regex or enable live auto-tagging rules.")
                    .color(text_muted(ui)),
            );
        });
        ui.separator();

        // Global pattern search bar
        let mut run_search = false;
        ui.horizontal_wrapped(|ui| {
            let resp = ui.add(
                TextEdit::singleline(&mut app.proxy_state.pattern_query)
                    .hint_text(r"Regex or literal (e.g. eyJ[A-Za-z0-9_-]+\.eyJ... or password)")
                    .desired_width(360.0)
                    .font(egui::TextStyle::Monospace),
            );
            if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                run_search = true;
            }
            ui.checkbox(&mut app.proxy_state.pattern_regex, "Regex");
            ui.checkbox(&mut app.proxy_state.pattern_case_insensitive, "Ignore case");
            egui::ComboBox::from_id_salt("pat_search_target")
                .selected_text(app.proxy_state.pattern_target.label())
                .width(96.0)
                .show_ui(ui, |ui| {
                    for &t in PatternTarget::ALL {
                        ui.selectable_value(&mut app.proxy_state.pattern_target, t, t.label());
                    }
                });
            if ui
                .add(egui::Button::new(RichText::new("Search Flows").color(Color32::BLACK).strong()).fill(crate::theme::accent(ui)))
                .clicked()
            {
                run_search = true;
            }
            if !app.proxy_state.pattern_hits.is_empty() {
                pill(ui, &format!("{} match(es)", app.proxy_state.pattern_hits.len()), GREEN);
            }
        });

        // Quick preset search chips
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("Quick search:").small().color(text_muted(ui)));
            for preset in vexor_core::patterns::builtin_presets() {
                if ui.small_button(&preset.name).clicked() {
                    app.proxy_state.pattern_query = preset.pattern;
                    app.proxy_state.pattern_regex = preset.regex;
                    app.proxy_state.pattern_case_insensitive = preset.case_insensitive;
                    app.proxy_state.pattern_target = preset.target;
                    run_search = true;
                }
            }
        });

        if run_search {
            app.proxy_state.run_pattern_search(&app.engine);
        }
        if let Some(err) = &app.proxy_state.pattern_err {
            ui.label(RichText::new(err).color(RED).small());
        }
        ui.separator();

        // Split: top Search Hits table, bottom Auto-Tag & Highlight Rules
        let dark = is_dark(ui);
        let mut jump_flow: Option<FlowId> = None;
        let hits = &app.proxy_state.pattern_hits;

        ui.push_id("pattern_hits_area", |ui| {
            let max_h = (ui.available_height() * 0.45).max(130.0);
            TableBuilder::new(ui)
                .striped(true)
                .resizable(true)
                .max_scroll_height(max_h)
                .column(Column::initial(54.0))
                .column(Column::initial(70.0))
                .column(Column::initial(160.0))
                .column(Column::initial(95.0))
                .column(Column::initial(220.0))
                .column(Column::remainder())
                .header(24.0, |mut h| {
                    for title in ["#", "Method", "Host", "Location", "Matched", "Context Snippet"] {
                        h.col(|ui| {
                            ui.strong(title);
                        });
                    }
                })
                .body(|body| {
                    body.rows(22.0, hits.len(), |mut row| {
                        let hit = &hits[row.index()];
                        row.col(|ui| {
                            if ui.selectable_label(false, RichText::new(format!("#{}", hit.flow_id)).monospace()).clicked() {
                                jump_flow = Some(hit.flow_id);
                            }
                        });
                        row.col(|ui| {
                            mini_badge(ui, &hit.method, method_color_for(&hit.method, dark));
                        });
                        row.col(|ui| {
                            ui.label(RichText::new(&hit.host).monospace());
                        });
                        row.col(|ui| {
                            mini_badge(ui, &hit.location, ACCENT_CYAN);
                        });
                        row.col(|ui| {
                            if ui
                                .selectable_label(false, RichText::new(&hit.matched).monospace().color(AMBER).strong())
                                .clicked()
                            {
                                jump_flow = Some(hit.flow_id);
                            }
                        });
                        row.col(|ui| {
                            ui.label(RichText::new(&hit.snippet).monospace().small().color(text_muted(ui)));
                        });
                    });
                });
        });

        if let Some(fid) = jump_flow {
            app.jump_to_flow(fid);
            return;
        }

        ui.add_space(6.0);
        ui.separator();
        ui.strong("Live Auto-Tag & Auto-Highlight Pattern Rules (applied to incoming responses)");

        // Add custom pattern rule bar
        ui.horizontal_wrapped(|ui| {
            ui.add(TextEdit::singleline(&mut app.proxy_state.new_pattern_name).hint_text("Rule name").desired_width(130.0));
            ui.add(
                TextEdit::singleline(&mut app.proxy_state.new_pattern_expr)
                    .hint_text("Regex / literal pattern")
                    .desired_width(220.0)
                    .font(egui::TextStyle::Monospace),
            );
            ui.checkbox(&mut app.proxy_state.new_pattern_regex, "Regex");
            egui::ComboBox::from_id_salt("new_pat_target")
                .selected_text(app.proxy_state.new_pattern_target.label())
                .width(84.0)
                .show_ui(ui, |ui| {
                    for &t in PatternTarget::ALL {
                        ui.selectable_value(&mut app.proxy_state.new_pattern_target, t, t.label());
                    }
                });
            ui.add(TextEdit::singleline(&mut app.proxy_state.new_pattern_tag).hint_text("tag").desired_width(80.0));
            egui::ComboBox::from_id_salt("new_pat_hl")
                .selected_text(&app.proxy_state.new_pattern_hl)
                .width(74.0)
                .show_ui(ui, |ui| {
                    for c in ["red", "orange", "yellow", "green", "blue", "purple"] {
                        ui.selectable_value(&mut app.proxy_state.new_pattern_hl, c.to_string(), c);
                    }
                });
            if ui.button("+ Add Rule").clicked() && !app.proxy_state.new_pattern_expr.trim().is_empty() {
                let name = if app.proxy_state.new_pattern_name.trim().is_empty() {
                    app.proxy_state.new_pattern_expr.chars().take(24).collect()
                } else {
                    app.proxy_state.new_pattern_name.trim().to_string()
                };
                app.proxy_state.pattern_rules.push(PatternRule {
                    id: uuid::Uuid::new_v4().to_string(),
                    enabled: true,
                    name,
                    pattern: app.proxy_state.new_pattern_expr.trim().to_string(),
                    regex: app.proxy_state.new_pattern_regex,
                    case_insensitive: true,
                    target: app.proxy_state.new_pattern_target,
                    tag: (!app.proxy_state.new_pattern_tag.trim().is_empty())
                        .then(|| app.proxy_state.new_pattern_tag.trim().to_string()),
                    highlight: Some(app.proxy_state.new_pattern_hl.clone()),
                });
                app.proxy_state.new_pattern_name.clear();
                app.proxy_state.new_pattern_expr.clear();
                app.proxy_state.new_pattern_tag.clear();
                let _ = app.engine.set_pattern_rules(app.proxy_state.pattern_rules.clone());
            }
        });

        let mut rules_changed = false;
        let mut remove_rule = None;
        ScrollArea::vertical().id_salt("pattern_rules_scroll").show(ui, |ui| {
            egui::Grid::new("pat_rules_grid")
                .striped(true)
                .num_columns(7)
                .spacing([10.0, 5.0])
                .show(ui, |ui| {
                    ui.strong("On");
                    ui.strong("Name");
                    ui.strong("Target");
                    ui.strong("Pattern");
                    ui.strong("Tag");
                    ui.strong("Color");
                    ui.strong("");
                    ui.end_row();
                    for (i, r) in app.proxy_state.pattern_rules.iter_mut().enumerate() {
                        if ui.checkbox(&mut r.enabled, "").changed() {
                            rules_changed = true;
                        }
                        ui.label(RichText::new(&r.name).strong());
                        mini_badge(ui, r.target.label(), ACCENT_CYAN);
                        ui.label(RichText::new(r.pattern.chars().take(60).collect::<String>()).monospace().small());
                        ui.label(RichText::new(r.tag.as_deref().unwrap_or("-")).monospace().small());
                        ui.label(RichText::new(r.highlight.as_deref().unwrap_or("-")).small());
                        if ui.small_button(RichText::new("✕").color(RED)).clicked() {
                            remove_rule = Some(i);
                        }
                        ui.end_row();
                    }
                });
        });

        if let Some(idx) = remove_rule {
            app.proxy_state.pattern_rules.remove(idx);
            rules_changed = true;
        }
        if rules_changed {
            let _ = app.engine.set_pattern_rules(app.proxy_state.pattern_rules.clone());
        }
    });
}

#[allow(dead_code)]
const _: Color32 = Color32::WHITE;
