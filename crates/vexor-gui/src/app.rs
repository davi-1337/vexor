//! Root VexorApp state, event/screencast pump, top toolbar, and main tab bar.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use egui::{ColorImage, Context, RichText, TextureHandle, TextureOptions};
use parking_lot::Mutex;
use tokio::runtime::Runtime;
use tokio::sync::broadcast;
use vexor_core::events::{Event, ProxyStatus};
use vexor_core::model::{FlowId, FlowSource};
use vexor_core::VexorEngine;

use crate::icons::{draw_logo, icon_button, icon_nav_tab, icon_only_button, inline_icon, live_status_pill, status_dot, Icon};
use crate::tabs::{
    browsers::BrowsersTabState,
    extension_logging::ExtensionLoggingState,
    extension_workspace::{extension_icon, ExtensionWorkspacesState},
    extensions::ExtensionsTabState,
    intruder::IntruderTabState,
    proxy::{ProxySubTab, ProxyTabState},
    repeater::RepeaterTabState,
    tools::ToolsState,
};
use crate::theme::{accent, is_dark, text_muted, ThemePreset, ThemeSettings, ACCENT_CYAN, AMBER, GREEN, PURPLE, RED};
use crate::widgets::InspectorAction;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum MainTab {
    Proxy,
    Repeater,
    Intruder,
    Extensions,
    ExtensionLogging,
    Browsers,
    Decoder,
    Comparer,
    Findings,
    Settings,
    /// First-class top-level tab registered dynamically by an installed extension (Burp Suite model).
    ExtensionTab {
        extension_id: String,
        tab_id: String,
    },
}

impl MainTab {
    pub fn default_order() -> Vec<Self> {
        vec![
            Self::Proxy,
            Self::Repeater,
            Self::Intruder,
            Self::Browsers,
            Self::Findings,
            Self::Decoder,
            Self::Comparer,
            Self::Extensions,
            Self::ExtensionLogging,
            Self::Settings,
        ]
    }

    pub fn id(&self) -> String {
        match self {
            Self::Proxy => "proxy".into(),
            Self::Repeater => "repeater".into(),
            Self::Intruder => "intruder".into(),
            Self::Extensions => "extensions".into(),
            Self::ExtensionLogging => "extension-logging".into(),
            Self::Browsers => "browsers".into(),
            Self::Findings => "findings".into(),
            Self::Decoder => "decoder".into(),
            Self::Comparer => "comparer".into(),
            Self::Settings => "settings".into(),
            Self::ExtensionTab { extension_id, tab_id } => format!("ext:{extension_id}:{tab_id}"),
        }
    }

    pub fn from_id(s: &str) -> Option<Self> {
        match s {
            "proxy" => Some(Self::Proxy),
            "repeater" => Some(Self::Repeater),
            "intruder" => Some(Self::Intruder),
            "extensions" => Some(Self::Extensions),
            "extension-logging" => Some(Self::ExtensionLogging),
            "browsers" => Some(Self::Browsers),
            "findings" => Some(Self::Findings),
            "decoder" => Some(Self::Decoder),
            "comparer" => Some(Self::Comparer),
            "settings" => Some(Self::Settings),
            other => {
                let rest = other.strip_prefix("ext:")?;
                let (ext_id, tab_id) = rest.split_once(':')?;
                if ext_id.is_empty() || tab_id.is_empty() {
                    return None;
                }
                Some(Self::ExtensionTab {
                    extension_id: ext_id.into(),
                    tab_id: tab_id.into(),
                })
            }
        }
    }

    pub fn label(&self) -> &str {
        match self {
            Self::Proxy => "Proxy",
            Self::Repeater => "Repeater",
            Self::Intruder => "Intruder",
            Self::Extensions => "Extensions",
            Self::ExtensionLogging => "Ext. Logs",
            Self::Browsers => "Browsers",
            Self::Findings => "Findings",
            Self::Decoder => "Decoder",
            Self::Comparer => "Comparer",
            Self::Settings => "Settings",
            Self::ExtensionTab { extension_id, .. } => extension_id.as_str(),
        }
    }

    pub fn icon(&self) -> Icon {
        match self {
            Self::Proxy => Icon::Proxy,
            Self::Repeater => Icon::Repeater,
            Self::Intruder => Icon::Intruder,
            Self::Extensions => Icon::Sparkles,
            Self::ExtensionLogging => Icon::History,
            Self::Browsers => Icon::Browsers,
            Self::Findings => Icon::Findings,
            Self::Decoder => Icon::Decoder,
            Self::Comparer => Icon::Comparer,
            Self::Settings => Icon::Settings,
            Self::ExtensionTab { .. } => Icon::Sparkles,
        }
    }

    pub fn tooltip(&self) -> &str {
        match self {
            Self::Proxy => "HTTP history, Intercept, Site Map, Patterns",
            Self::Repeater => "Persistent raw HTTP requests",
            Self::Intruder => "Parameterized batch testing",
            Self::Extensions => "Extension Store, Installed Manager & Developer Studio",
            Self::ExtensionLogging => "Raw HTTP requests and custom views emitted by extensions",
            Self::Browsers => "Shared human + AI browsers",
            Self::Findings => "AI-authored security reports",
            Self::Decoder => "Decode and transform payloads",
            Self::Comparer => "Compare payloads and responses",
            Self::Settings => "Scope, proxy, browser defaults, logs",
            Self::ExtensionTab { .. } => "Installed extension workspace tab",
        }
    }

    pub fn resolve_order(saved: &[String]) -> Vec<Self> {
        let mut order = Vec::with_capacity(14);
        for id in saved {
            if let Some(t) = Self::from_id(id) {
                if !order.contains(&t) {
                    order.push(t);
                }
            }
        }
        for t in Self::default_order() {
            if !order.contains(&t) {
                order.push(t);
            }
        }
        order
    }
}

pub struct LiveTexture {
    pub handle: TextureHandle,
    pub device_width: f32,
    pub device_height: f32,
}

struct DecodedFrame {
    image: ColorImage,
    device_width: f32,
    device_height: f32,
}

pub struct VexorApp {
    pub engine: Arc<VexorEngine>,
    pub rt: Arc<Runtime>,
    pub tab: MainTab,
    pub toast: Option<String>,
    pub proxy_status: ProxyStatus,
    pub proxy_state: ProxyTabState,
    pub repeater_state: RepeaterTabState,
    pub intruder_state: IntruderTabState,
    pub extensions_state: ExtensionsTabState,
    pub extension_workspaces: ExtensionWorkspacesState,
    pub extension_logging_state: ExtensionLoggingState,
    pub browsers_state: BrowsersTabState,
    pub tools: ToolsState,
    pub theme_settings: ThemeSettings,
    pub loaded_fonts: crate::fonts::LoadedFonts,
    pub tab_order: Vec<MainTab>,
    dragging_tab: Option<MainTab>,
    pub palette: crate::palette::PaletteState,
    toast_since: Option<Instant>,
    last_toast_text: Option<String>,
    pub projects: Vec<vexor_core::config::ProjectInfo>,
    pub new_project: String,
    project_switching: bool,
    theme_editor_open: bool,
    shortcuts_open: bool,
    proxy_setup_open: bool,
    pub focus_filter: bool,
    pub browser_textures: HashMap<String, LiveTexture>,
    decoded_frames: Arc<Mutex<HashMap<String, DecodedFrame>>>,
    events_rx: broadcast::Receiver<Event>,
    flows_dirty: bool,
    extension_logs_dirty: bool,
    last_flow_refresh: Instant,
    last_extension_refresh: Instant,
    last_ext_fp: u64,
    last_ext_fp_check: Instant,
}

impl VexorApp {
    pub fn new(engine: Arc<VexorEngine>, rt: Arc<Runtime>, startup_err: Option<String>, egui_ctx: Context) -> Self {
        let events_rx = engine.subscribe_events();
        let mut frames_rx = engine.subscribe_frames();
        let decoded_frames: Arc<Mutex<HashMap<String, DecodedFrame>>> = Arc::new(Mutex::new(HashMap::new()));

        // Dedicated off-thread JPEG decoder that wakes egui immediately on every frame!
        {
            let slots = decoded_frames.clone();
            let ctx_wake = egui_ctx.clone();
            rt.spawn(async move {
                loop {
                    let first = match frames_rx.recv().await {
                        Ok(f) => f,
                        Err(broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(broadcast::error::RecvError::Closed) => break,
                    };
                    // Drain any queued frames so we only decode the freshest frame per browser.
                    let mut latest = HashMap::new();
                    latest.insert(first.browser.clone(), first);
                    while let Ok(f) = frames_rx.try_recv() {
                        latest.insert(f.browser.clone(), f);
                    }
                    for (bid, frame) in latest {
                        let jpeg = frame.jpeg;
                        let dw = frame.device_width;
                        let dh = frame.device_height;
                        if let Ok(Some(color_img)) = tokio::task::spawn_blocking(move || {
                            image::load_from_memory_with_format(&jpeg, image::ImageFormat::Jpeg).ok().map(|img| {
                                let rgba = img.to_rgba8();
                                let size = [rgba.width() as usize, rgba.height() as usize];
                                ColorImage::from_rgba_unmultiplied(size, rgba.as_flat_samples().as_slice())
                            })
                        })
                        .await
                        {
                            slots.lock().insert(
                                bid,
                                DecodedFrame {
                                    image: color_img,
                                    device_width: dw,
                                    device_height: dh,
                                },
                            );
                            ctx_wake.request_repaint();
                        }
                    }
                }
            });
        }

        let proxy_status = engine.proxy_status();
        let mut proxy_state = ProxyTabState::new(&engine);
        proxy_state.refresh_flows(&engine);
        let repeater_state = RepeaterTabState::new(&engine);
        let intruder_state = IntruderTabState::default();
        let extensions_state = ExtensionsTabState::new(&engine);
        let extension_logging_state = ExtensionLoggingState::new(&engine);
        let browsers_state = BrowsersTabState::new(&engine);
        let tools = ToolsState::new(&engine);
        let theme_settings = ThemeSettings::load(&engine.paths().home);
        let tab_order = MainTab::resolve_order(&theme_settings.tab_order);
        let projects = engine.list_projects();

        let last_ext_fp = engine.extension_fingerprint();

        let mut app = Self {
            engine,
            rt,
            tab: MainTab::Proxy,
            toast: startup_err,
            proxy_status,
            proxy_state,
            repeater_state,
            intruder_state,
            extensions_state,
            extension_workspaces: ExtensionWorkspacesState::default(),
            extension_logging_state,
            browsers_state,
            tools,
            theme_settings,
            loaded_fonts: crate::fonts::LoadedFonts::default(),
            tab_order,
            dragging_tab: None,
            palette: crate::palette::PaletteState::default(),
            toast_since: None,
            last_toast_text: None,
            projects,
            new_project: String::new(),
            project_switching: false,
            theme_editor_open: false,
            shortcuts_open: false,
            proxy_setup_open: false,
            focus_filter: false,
            browser_textures: HashMap::new(),
            decoded_frames,
            events_rx,
            flows_dirty: false,
            extension_logs_dirty: false,
            last_flow_refresh: Instant::now(),
            last_extension_refresh: Instant::now(),
            last_ext_fp,
            last_ext_fp_check: Instant::now(),
        };
        app.sync_extension_tabs();
        app
    }

    /// Synchronizes dynamic top-level extension Suite Tabs in `self.tab_order`
    /// with the currently installed and enabled extensions.
    pub fn sync_extension_tabs(&mut self) {
        let mut active_ext_tabs: Vec<MainTab> = Vec::new();
        for ext in &self.extensions_state.extensions {
            if !ext.enabled {
                continue;
            }
            for suite_tab in ext.manifest.suite_tabs() {
                active_ext_tabs.push(MainTab::ExtensionTab {
                    extension_id: ext.manifest.id.clone(),
                    tab_id: suite_tab.id,
                });
            }
        }
        // Remove extension tabs whose extension was disabled or uninstalled
        self.tab_order.retain(|t| match t {
            MainTab::ExtensionTab { .. } => active_ext_tabs.contains(t),
            _ => true,
        });
        // Add newly installed/enabled extension tabs
        for t in active_ext_tabs {
            if !self.tab_order.contains(&t) {
                self.tab_order.push(t);
            }
        }
        if matches!(self.tab, MainTab::ExtensionTab { .. }) && !self.tab_order.contains(&self.tab) {
            self.tab = MainTab::Extensions;
        }
    }

    pub fn tab_label(&self, tab: &MainTab) -> String {
        match tab {
            MainTab::ExtensionTab { extension_id, tab_id } => self
                .extensions_state
                .extensions
                .iter()
                .find(|e| &e.manifest.id == extension_id)
                .and_then(|e| {
                    e.manifest
                        .suite_tabs()
                        .into_iter()
                        .find(|t| &t.id == tab_id)
                        .map(|t| t.title)
                })
                .unwrap_or_else(|| extension_id.clone()),
            other => other.label().to_string(),
        }
    }

    pub fn tab_icon(&self, tab: &MainTab) -> Icon {
        match tab {
            MainTab::ExtensionTab { extension_id, tab_id } => self
                .extensions_state
                .extensions
                .iter()
                .find(|e| &e.manifest.id == extension_id)
                .and_then(|e| {
                    e.manifest
                        .suite_tabs()
                        .into_iter()
                        .find(|t| &t.id == tab_id)
                        .map(|t| extension_icon(&t.icon))
                })
                .unwrap_or(Icon::Sparkles),
            other => other.icon(),
        }
    }

    pub fn tab_tooltip(&self, tab: &MainTab) -> String {
        match tab {
            MainTab::ExtensionTab { extension_id, tab_id } => self
                .extensions_state
                .extensions
                .iter()
                .find(|e| &e.manifest.id == extension_id)
                .map(|e| {
                    e.manifest
                        .suite_tabs()
                        .into_iter()
                        .find(|t| &t.id == tab_id)
                        .filter(|t| !t.tooltip.is_empty())
                        .map(|t| t.tooltip)
                        .unwrap_or_else(|| e.manifest.description.clone())
                })
                .unwrap_or_else(|| "Extension tab".into()),
            other => other.tooltip().to_string(),
        }
    }

    pub fn open_extension_tab(&mut self, extension_id: &str) {
        if let Some(ext) = self
            .extensions_state
            .extensions
            .iter()
            .find(|e| e.manifest.id == extension_id)
            .cloned()
        {
            if let Some(first) = ext.manifest.suite_tabs().first() {
                self.tab = MainTab::ExtensionTab {
                    extension_id: ext.manifest.id,
                    tab_id: first.id.clone(),
                };
                return;
            }
        }
        self.tab = MainTab::Extensions;
    }

    pub fn trigger_extension_context_menu(&mut self, flow_id: FlowId, extension_id: &str, menu_id: &str) {
        match self.engine.extension_context_menu(extension_id, menu_id, flow_id) {
            Ok(()) => {
                self.extensions_state.refresh(&self.engine);
                self.sync_extension_tabs();
            }
            Err(err) => self.notify(format!("Extension menu error: {err:#}")),
        }
    }

    pub fn send_flow_to_repeater(&mut self, flow_id: FlowId) {
        match self.engine.repeater_from_flow(flow_id) {
            Ok(t) => {
                self.repeater_state.sync_from_engine(&self.engine);
                self.repeater_state.selected_tab = Some(t.id);
                self.tab = MainTab::Repeater;
            }
            Err(e) => self.toast = Some(format!("Repeater error: {e}")),
        }
    }

    pub fn send_flow_to_intruder(&mut self, flow_id: FlowId) {
        if let Ok(Some(flow)) = self.engine.get_flow(flow_id) {
            self.intruder_state.load_from_flow(&flow);
            self.tab = MainTab::Intruder;
        }
    }

    pub fn send_flow_to_extension(&mut self, flow_id: FlowId) {
        if let Ok(Some(flow)) = self.engine.get_flow(flow_id) {
            let target = vexor_core::http_raw::Target::from_request(&flow.request).url_base();
            let raw = String::from_utf8_lossy(&flow.request.to_raw()).into_owned();
            self.send_raw_to_extension(target, raw);
        }
    }

    pub fn send_raw_to_extension(&mut self, target: String, raw_request: String) {
        self.extensions_state.refresh(&self.engine);
        let first_scanner = self
            .extensions_state
            .extensions
            .iter()
            .find(|e| e.enabled && e.capabilities.active_scanner)
            .cloned();
        if let Some(ext) = first_scanner {
            self.extension_workspaces
                .get_mut(&ext.manifest.id)
                .load_flow(&ext, None, target, raw_request);
            self.open_extension_tab(&ext.manifest.id);
            self.notify(format!("Loaded request into {}.", ext.manifest.name));
        } else {
            self.tab = MainTab::Extensions;
            self.notify("Install an active scanner extension from the Store first.");
        }
    }

    pub fn configure_extension_from_flow(&mut self, flow_id: FlowId, extension_id: &str, operation: &str) {
        if let Ok(Some(flow)) = self.engine.get_flow(flow_id) {
            let target = vexor_core::http_raw::Target::from_request(&flow.request).url_base();
            let raw = String::from_utf8_lossy(&flow.request.to_raw()).into_owned();
            self.extensions_state.refresh(&self.engine);
            if let Some(ext) = self
                .extensions_state
                .extensions
                .iter()
                .find(|e| e.manifest.id == extension_id)
                .cloned()
            {
                self.extension_workspaces
                    .get_mut(extension_id)
                    .load_flow(&ext, Some(operation), target, raw);
                self.open_extension_tab(extension_id);
                self.notify(format!("Loaded flow #{flow_id} into {}.", ext.manifest.name));
            }
        }
    }

    pub fn run_extension_from_flow(&mut self, flow_id: FlowId, extension_id: &str, operation: &str) {
        let Ok(Some(flow)) = self.engine.get_flow(flow_id) else {
            self.toast = Some(format!("Flow #{flow_id} not found"));
            return;
        };
        let target = vexor_core::http_raw::Target::from_request(&flow.request);
        let raw = String::from_utf8_lossy(&flow.request.to_raw()).into_owned();
        self.extensions_state.refresh(&self.engine);
        let cfg = if let Some(ext) = self
            .extensions_state
            .extensions
            .iter()
            .find(|e| e.manifest.id == extension_id)
            .cloned()
        {
            let ws = self.extension_workspaces.get_mut(extension_id);
            ws.load_flow(&ext, Some(operation), target.url_base(), raw.clone());
            ws.config.clone()
        } else {
            serde_json::json!({})
        };
        let request = vexor_core::extension::ExtensionRunRequest {
            extension_id: extension_id.into(),
            target,
            raw_request: raw,
            operation: if operation.is_empty() { None } else { Some(operation.into()) },
            config: cfg,
        };
        match self.engine.extension_start(request) {
            Ok(job) => {
                self.extension_logging_state.selected_job = Some(job.id.clone());
                self.extension_logging_state.refresh(&self.engine);
                self.extension_workspaces.get_mut(extension_id).selected_job = Some(job.id);
                self.open_extension_tab(extension_id);
                self.notify(format!("Running {extension_id} ({operation})."));
            }
            Err(error) => self.toast = Some(format!("Extension error: {error:#}")),
        }
    }

    pub fn handle_inspector_action(&mut self, action: Option<InspectorAction>) {
        let Some(action) = action else { return };
        match action {
            InspectorAction::SendToDecoder(s) => {
                self.tools.decoder_input = s;
                self.tools.run_decoder();
                self.tab = MainTab::Decoder;
            }
            InspectorAction::SendToComparerLeft(s) => {
                self.tools.comp_left = s;
                self.tools.recompute_diff();
                self.tab = MainTab::Comparer;
            }
            InspectorAction::SendToComparerRight(s) => {
                self.tools.comp_right = s;
                self.tools.recompute_diff();
                self.tab = MainTab::Comparer;
            }
        }
    }

    pub fn filter_history_by_browser(&mut self, browser_id: &str) {
        self.proxy_state.query = format!("browser:{browser_id}");
        self.proxy_state.offset = 0;
        self.proxy_state.subtab = ProxySubTab::History;
        self.proxy_state.refresh_flows(&self.engine);
        self.tab = MainTab::Proxy;
    }

    pub fn jump_to_flow(&mut self, flow_id: FlowId) {
        if let Ok(Some(flow)) = self.engine.get_flow(flow_id) {
            if flow.source == FlowSource::Extension {
                self.extension_logging_state.open_flow(&self.engine, flow);
                self.tab = MainTab::ExtensionLogging;
                return;
            }
        }
        if !self.proxy_state.flows.iter().any(|f| f.id == flow_id) {
            self.proxy_state.query = format!("id:{flow_id}");
            self.proxy_state.offset = 0;
            self.proxy_state.refresh_flows(&self.engine);
        }
        self.proxy_state.select_flow(&self.engine, flow_id);
        self.proxy_state.subtab = ProxySubTab::History;
        self.tab = MainTab::Proxy;
    }

    fn switch_project(&mut self, name: String) {
        let name = name.trim().to_string();
        if name.is_empty() || name == self.engine.project_name() || self.project_switching {
            return;
        }
        self.project_switching = true;
        self.toast = Some(format!("Opening project {name}…"));
        let eng = self.engine.clone();
        self.rt.spawn(async move {
            if let Err(e) = eng.switch_project(&name).await {
                eng.log("error", "project", format!("could not open '{name}': {e}"));
            }
        });
    }

    fn reload_project_state(&mut self, ctx: &Context) {
        self.projects = self.engine.list_projects();
        self.proxy_state = ProxyTabState::new(&self.engine);
        self.proxy_state.refresh_flows(&self.engine);
        self.repeater_state = RepeaterTabState::new(&self.engine);
        self.intruder_state = IntruderTabState::default();
        self.intruder_state.refresh(&self.engine);
        self.extensions_state = ExtensionsTabState::new(&self.engine);
        self.extension_workspaces = ExtensionWorkspacesState::default();
        self.extension_logging_state = ExtensionLoggingState::new(&self.engine);
        self.sync_extension_tabs();
        self.browsers_state = BrowsersTabState::new(&self.engine);
        self.tools = ToolsState::new(&self.engine);
        self.browser_textures.clear();
        self.project_switching = false;
        self.toast = Some(format!("Project '{}' is active", self.engine.project_name()));
        ctx.send_viewport_cmd(egui::ViewportCommand::Title(format!("Vexor — [{}]", self.engine.project_name())));
    }

    fn apply_theme(&mut self, ctx: &Context) {
        crate::theme::apply_theme(ctx, &self.theme_settings);
        if let Err(e) = self.theme_settings.save(&self.engine.paths().home) {
            self.toast = Some(format!("Could not save theme: {e}"));
        }
    }

    pub fn notify(&mut self, msg: impl Into<String>) {
        self.toast = Some(msg.into());
        self.toast_since = Some(Instant::now());
        self.last_toast_text = self.toast.clone();
    }

    pub fn apply_theme_public(&mut self, ctx: &Context) {
        self.apply_theme(ctx);
    }

    pub fn open_theme_editor(&mut self) {
        self.theme_editor_open = true;
    }

    pub fn open_shortcuts(&mut self) {
        self.shortcuts_open = true;
    }

    pub fn open_proxy_setup(&mut self) {
        self.proxy_setup_open = true;
    }

    pub fn toggle_history_split_layout(&mut self) {
        self.theme_settings.history_split_right = !self.theme_settings.history_split_right;
        let _ = self.theme_settings.save(&self.engine.paths().home);
        self.notify(if self.theme_settings.history_split_right {
            "History layout: Side-by-side split (Right)."
        } else {
            "History layout: Horizontal split (Bottom)."
        });
    }

    pub fn create_finding_from_flow(&mut self, flow_id: FlowId) {
        if let Ok(Some(flow)) = self.engine.get_flow(flow_id) {
            self.tools.open_draft_from_flow(&self.engine, &flow);
            self.tab = MainTab::Findings;
            self.notify(format!("Drafting report from flow #{flow_id}."));
        }
    }

    pub fn export_visible_flows_har(&mut self, ctx: &Context, copy_only: bool) {
        let mut full_flows = Vec::with_capacity(self.proxy_state.flows.len());
        for summary in &self.proxy_state.flows {
            if let Ok(Some(f)) = self.engine.get_flow(summary.id) {
                full_flows.push(f);
            }
        }
        if full_flows.is_empty() {
            self.notify("No visible flows to export.");
            return;
        }
        let har = match crate::request_actions::flows_to_har(&full_flows) {
            Ok(har) => har,
            Err(error) => {
                self.notify(format!("HAR export error: {error}"));
                return;
            }
        };
        if copy_only {
            ctx.copy_text(har);
            self.notify(format!("Copied {} flow(s) as HAR 1.2 JSON.", full_flows.len()));
            return;
        }
        let exports_dir = self.engine.paths().project_dir.join("exports");
        let ts = chrono::Local::now().format("%Y%m%d-%H%M%S");
        let out_path = exports_dir.join(format!("vexor-history-{ts}.har"));
        match std::fs::create_dir_all(&exports_dir).and_then(|_| std::fs::write(&out_path, har)) {
            Ok(()) => {
                let p = out_path.display().to_string();
                ctx.copy_text(p.clone());
                self.notify(format!("Exported {} flow(s) to {p} (path copied).", full_flows.len()));
            }
            Err(e) => self.notify(format!("HAR export error: {e}")),
        }
    }

    pub fn switch_project_public(&mut self, name: String) {
        self.switch_project(name);
    }

    pub fn adjust_ui_scale(&mut self, ctx: &Context, delta: f32) {
        let next = ((self.theme_settings.ui_scale + delta) * 20.0).round() / 20.0;
        self.theme_settings.ui_scale = next.clamp(0.85, 1.35);
        self.apply_theme(ctx);
        self.notify(format!("UI scale: {}%", (self.theme_settings.ui_scale * 100.0).round() as i32));
    }

    pub fn reset_ui_scale(&mut self, ctx: &Context) {
        self.theme_settings.ui_scale = 1.0;
        self.apply_theme(ctx);
        self.notify("UI scale reset to 100%");
    }

    fn save_tab_order(&mut self) {
        self.theme_settings.tab_order = self.tab_order.iter().map(|t| t.id()).collect();
        let _ = self.theme_settings.save(&self.engine.paths().home);
    }

    pub fn reset_tab_order(&mut self) {
        self.tab_order = MainTab::default_order();
        self.sync_extension_tabs();
        self.save_tab_order();
        self.notify("Tab order reset to default.");
    }

    fn move_main_tab(&mut self, from: &MainTab, target: &MainTab, after: bool) {
        if from == target {
            return;
        }
        if let (Some(fi), Some(ti)) = (
            self.tab_order.iter().position(|t| t == from),
            self.tab_order.iter().position(|t| t == target),
        ) {
            let item = self.tab_order.remove(fi);
            let mut insert_at = if fi < ti { ti - 1 } else { ti };
            if after {
                insert_at += 1;
            }
            let insert_at = insert_at.min(self.tab_order.len());
            self.tab_order.insert(insert_at, item);
            self.save_tab_order();
        }
    }

    fn handle_shortcuts(&mut self, ctx: &Context) {
        let wants_text = ctx.wants_keyboard_input();
        let input = ctx.input(|i| {
            (
                i.modifiers.command || i.modifiers.ctrl,
                i.modifiers.shift,
                i.key_pressed(egui::Key::Escape),
                i.key_pressed(egui::Key::ArrowDown),
                i.key_pressed(egui::Key::ArrowUp),
                i.key_pressed(egui::Key::F1),
                i.key_pressed(egui::Key::Questionmark),
                i.key_pressed(egui::Key::K),
            )
        });
        let (primary, shift, escape, arrow_down, arrow_up, f1, question, key_k) = input;

        // Command Palette toggle (Cmd/Ctrl + K) always works
        if primary && key_k {
            self.palette.toggle();
            return;
        }
        // When Command Palette is open, let it own keyboard navigation
        if self.palette.open {
            return;
        }

        if f1 || (!wants_text && question) {
            self.shortcuts_open = !self.shortcuts_open;
        }
        if escape {
            if self.proxy_setup_open {
                self.proxy_setup_open = false;
            } else if self.shortcuts_open {
                self.shortcuts_open = false;
            } else if self.tab == MainTab::Repeater && self.repeater_state.close_find() {
                // Find closed; keep the Repeater tab and request focused.
            } else if self.toast.is_some() {
                self.toast = None;
            } else if self.tab == MainTab::Proxy && !wants_text && self.proxy_state.selected_flow_id.is_some() {
                self.proxy_state.selected_flow = None;
                self.proxy_state.selected_flow_id = None;
            }
        }

        if primary {
            let num_idx = ctx.input(|i| {
                if i.key_pressed(egui::Key::Num1) {
                    Some(0)
                } else if i.key_pressed(egui::Key::Num2) {
                    Some(1)
                } else if i.key_pressed(egui::Key::Num3) {
                    Some(2)
                } else if i.key_pressed(egui::Key::Num4) {
                    Some(3)
                } else if i.key_pressed(egui::Key::Num5) {
                    Some(4)
                } else if i.key_pressed(egui::Key::Num6) {
                    Some(5)
                } else if i.key_pressed(egui::Key::Num7) {
                    Some(6)
                } else if i.key_pressed(egui::Key::Num8) {
                    Some(7)
                } else if i.key_pressed(egui::Key::Num9) {
                    Some(8)
                } else {
                    None
                }
            });
            if let Some(idx) = num_idx {
                if let Some(tab) = self.tab_order.get(idx).cloned() {
                    if tab == MainTab::Extensions {
                        self.extensions_state.refresh(&self.engine);
                    }
                    self.tab = tab;
                }
            }

            let (zoom_in, zoom_out, zoom_reset) = ctx.input(|i| {
                (
                    i.key_pressed(egui::Key::Plus) || i.key_pressed(egui::Key::Equals),
                    i.key_pressed(egui::Key::Minus),
                    i.key_pressed(egui::Key::Num0),
                )
            });
            if zoom_in {
                self.adjust_ui_scale(ctx, 0.05);
            } else if zoom_out {
                self.adjust_ui_scale(ctx, -0.05);
            } else if zoom_reset {
                self.reset_ui_scale(ctx);
            }

            let (focus_filter, send_repeater, send_intruder, toggle_intercept, open_patterns, copy_url, refresh, new_repeater, focus_address) = ctx.input(|i| {
                (
                    i.key_pressed(egui::Key::F) && (i.modifiers.command || i.modifiers.ctrl) && !i.modifiers.shift,
                    i.key_pressed(egui::Key::R) && !shift,
                    i.key_pressed(egui::Key::I) && !shift,
                    i.key_pressed(egui::Key::I) && shift,
                    i.key_pressed(egui::Key::P) && !shift,
                    i.key_pressed(egui::Key::C) && shift,
                    i.key_pressed(egui::Key::R) && shift,
                    i.key_pressed(egui::Key::T) && !shift,
                    i.key_pressed(egui::Key::L) && !shift,
                )
            });

            if focus_filter {
                if self.tab == MainTab::Repeater {
                    self.repeater_state.open_find();
                } else {
                    self.tab = MainTab::Proxy;
                    self.proxy_state.subtab = ProxySubTab::History;
                    self.focus_filter = true;
                }
            }
            if open_patterns {
                self.tab = MainTab::Proxy;
                self.proxy_state.subtab = ProxySubTab::Patterns;
            }
            if toggle_intercept {
                let s = self.engine.settings();
                let next = !(s.intercept_requests || s.intercept_responses);
                let _ = self.engine.set_intercept(Some(next), if next { None } else { Some(false) });
                self.toast = Some(if next { "Intercept ON".into() } else { "Intercept OFF (Forwarding)".into() });
            }
            if refresh {
                self.proxy_state.refresh_flows(&self.engine);
                self.tools.refresh_findings(&self.engine);
                self.toast = Some("History refreshed.".into());
            }
            if send_repeater && self.tab == MainTab::Proxy {
                match self.proxy_state.selected_flow_id {
                    Some(id) => self.send_flow_to_repeater(id),
                    None => self.toast = Some("Select a flow first to send it to Repeater.".into()),
                }
            }
            if send_intruder && self.tab == MainTab::Proxy {
                match self.proxy_state.selected_flow_id {
                    Some(id) => self.send_flow_to_intruder(id),
                    None => self.toast = Some("Select a flow first to send it to Intruder.".into()),
                }
            }
            if copy_url {
                if let Some(id) = self.proxy_state.selected_flow_id {
                    if let Some(url) = self
                        .proxy_state
                        .flows
                        .iter()
                        .find(|flow| flow.id == id)
                        .map(|flow| flow.url.clone())
                    {
                        ctx.copy_text(url);
                        self.toast = Some("Flow URL copied.".into());
                    }
                }
            }
            if new_repeater && self.tab == MainTab::Repeater {
                let collection = self.repeater_state.active_collection();
                let tab = self.engine.repeater_new_tab_in_collection(None, collection);
                self.repeater_state.sync_from_engine(&self.engine);
                self.repeater_state.select(&tab.id);
            }
            if focus_address && self.tab == MainTab::Browsers {
                self.browsers_state.focus_address_bar = true;
            }
        }

        if !wants_text
            && self.tab == MainTab::Proxy
            && self.proxy_state.subtab == ProxySubTab::History
            && (arrow_down || arrow_up)
        {
            let len = self.proxy_state.flows.len();
            if len > 0 {
                let current = self
                    .proxy_state
                    .selected_flow_id
                    .and_then(|id| self.proxy_state.flows.iter().position(|flow| flow.id == id));
                let next = if arrow_down {
                    current.map(|idx| (idx + 1).min(len - 1)).unwrap_or(0)
                } else {
                    current.map(|idx| idx.saturating_sub(1)).unwrap_or(0)
                };
                if current != Some(next) {
                    let id = self.proxy_state.flows[next].id;
                    self.proxy_state.select_flow(&self.engine, id);
                    self.proxy_state.scroll_to_selected = true;
                }
            }
        }
    }

    fn pump_events(&mut self, ctx: &Context) {
        let mut dirty_flows = false;
        let mut reload_selected = false;
        let mut repaint = false;

        loop {
            let ev = match self.events_rx.try_recv() {
                Ok(ev) => ev,
                Err(broadcast::error::TryRecvError::Lagged(_)) => {
                    dirty_flows = true;
                    reload_selected = true;
                    continue;
                }
                Err(_) => break,
            };
            repaint = true;
            match ev {
                Event::FlowNew { flow } | Event::FlowUpdated { flow } => {
                    dirty_flows = true;
                    reload_selected |= self.proxy_state.selected_flow_id == Some(flow.id);
                }
                Event::FlowsDeleted { ids } => {
                    dirty_flows = true;
                    if self.proxy_state.selected_flow_id.is_some_and(|id| ids.contains(&id)) {
                        self.proxy_state.selected_flow_id = None;
                        self.proxy_state.selected_flow = None;
                    }
                }
                Event::FlowsCleared => {
                    self.proxy_state.selected_flow_id = None;
                    self.proxy_state.selected_flow = None;
                    dirty_flows = true;
                }
                Event::InterceptQueued { .. } | Event::InterceptResolved { .. } => {
                    self.proxy_state.sync_intercept(&self.engine);
                }
                Event::ProxyStatus { status } => {
                    self.proxy_status = status;
                }
                Event::Browsers { browsers } => {
                    self.browsers_state.update_list(browsers);
                }
                Event::FindingsChanged => {
                    self.tools.refresh_findings(&self.engine);
                }
                Event::RepeaterChanged => {
                    self.repeater_state.sync_from_engine(&self.engine);
                }
                Event::ExtensionsChanged => {
                    self.extensions_state.refresh(&self.engine);
                    self.sync_extension_tabs();
                    self.extension_logs_dirty = true;
                }
                Event::ExtensionNotify { message, .. } => {
                    self.notify(message);
                }
                Event::ExtensionNavigate { target } => {
                    self.extensions_state.refresh(&self.engine);
                    self.sync_extension_tabs();
                    if let Some(dest) = MainTab::from_id(target.trim()) {
                        self.tab = dest;
                    } else if let Some(fid) = target.trim().strip_prefix("flow:").and_then(|s| s.parse::<FlowId>().ok()) {
                        self.jump_to_flow(fid);
                    }
                }
                Event::Intruder { .. } => {
                    self.intruder_state.refresh(&self.engine);
                }
                Event::SettingsChanged => {
                    self.tools.sync_settings(&self.engine);
                    self.proxy_state.sync_settings(&self.engine);
                    dirty_flows = true;
                }
                Event::WsMessage { message } => {
                    if self.proxy_state.selected_flow_id == Some(message.flow_id) {
                        self.proxy_state.refresh_selected_ws(&self.engine);
                    }
                }
                Event::BrowserDialog { browser, kind, message, .. } => {
                    self.toast = Some(format!("[{browser}] JS {kind}: {message}"));
                }
                Event::ProjectChanged { .. } => {
                    self.reload_project_state(ctx);
                    dirty_flows = false;
                    reload_selected = false;
                }
                Event::Log { entry } => {
                    if entry.level == "error" {
                        if entry.source == "project" {
                            self.project_switching = false;
                        }
                        self.toast = Some(format!("[{}] {}", entry.source, entry.msg));
                    }
                }
            }
        }
        if reload_selected {
            if let Some(id) = self.proxy_state.selected_flow_id {
                self.proxy_state.reload_selected_flow(&self.engine, id);
            }
        }

        if self.extension_logs_dirty {
            self.extension_logs_dirty = false;
            if self.tab == MainTab::ExtensionLogging {
                self.extension_logging_state.refresh(&self.engine);
                self.last_extension_refresh = Instant::now();
            }
        }
        if self.tab == MainTab::ExtensionLogging && self.last_extension_refresh.elapsed() >= Duration::from_millis(250) {
            self.extension_logging_state.refresh(&self.engine);
            self.last_extension_refresh = Instant::now();
        }
        if dirty_flows {
            self.flows_dirty = true;
        }

        if self.flows_dirty && self.last_flow_refresh.elapsed() >= Duration::from_millis(120) {
            self.flows_dirty = false;
            self.last_flow_refresh = Instant::now();
            self.proxy_state.refresh_flows(&self.engine);
            if self.tab == MainTab::Browsers && self.browsers_state.show_drawer {
                self.browsers_state.refresh_drawer_flows(&self.engine);
            }
        }

        // Upload already-decoded frames straight to GPU texture (zero JPEG work on UI thread!).
        let ready: Vec<(String, DecodedFrame)> = self.decoded_frames.lock().drain().collect();
        for (bid, frame) in ready {
            if let Some(tex) = self.browser_textures.get_mut(&bid) {
                tex.handle.set(frame.image, TextureOptions::LINEAR);
                tex.device_width = frame.device_width;
                tex.device_height = frame.device_height;
            } else {
                let handle = ctx.load_texture(format!("browser_{bid}"), frame.image, TextureOptions::LINEAR);
                self.browser_textures.insert(
                    bid,
                    LiveTexture {
                        handle,
                        device_width: frame.device_width,
                        device_height: frame.device_height,
                    },
                );
            }
            repaint = true;
        }

        // Lightweight plug-and-play hot-reload: detect new/edited extensions on disk every 2s.
        if self.last_ext_fp_check.elapsed() >= Duration::from_secs(2) {
            self.last_ext_fp_check = Instant::now();
            let fp = self.engine.extension_fingerprint();
            if fp != self.last_ext_fp {
                self.last_ext_fp = fp;
                self.engine.extension_reload();
                self.extensions_state.refresh(&self.engine);
                self.sync_extension_tabs();
                self.notify("Extensions hot-reloaded from disk.");
            }
        }

        if repaint {
            ctx.request_repaint();
        } else if self.flows_dirty {
            ctx.request_repaint_after(Duration::from_millis(120));
        } else {
            ctx.request_repaint_after(Duration::from_millis(200));
        }
    }
}

impl eframe::App for VexorApp {
    fn update(&mut self, ctx: &Context, _frame: &mut eframe::Frame) {
        self.handle_shortcuts(ctx);
        self.pump_events(ctx);

        let panel_fill = ctx.style().visuals.window_fill;
        let border = ctx.style().visuals.widgets.noninteractive.bg_stroke.color;
        egui::TopBottomPanel::top("vexor_top_bar")
            .frame(
                egui::Frame::none()
                    .fill(panel_fill)
                    .inner_margin(egui::Margin::symmetric(14.0, 10.0))
                    .stroke(egui::Stroke::new(1.0_f32, border)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    let accent_color = accent(ui);
                    draw_logo(ui, 26.0).on_hover_text("Vexor — AI-Native Intercepting Web Proxy");
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 0.0;
                        ui.label(RichText::new("VEXOR").color(accent_color).strong().size(15.0));
                        ui.label(RichText::new("WEB PROXY").size(9.0).strong().color(text_muted(ui)));
                    });
                    ui.separator();

                    inline_icon(ui, Icon::Project, 14.0, accent_color);
                    let mut selected_project = None;
                    let mut create_new_project = None;
                    let active_project = self.engine.project_name().to_string();
                    ui.menu_button(
                        RichText::new(format!("{active_project} ▾")).strong().size(13.0),
                        |ui| {
                            ui.set_min_width(230.0);
                            ui.label(RichText::new("SWITCH PROJECT").small().strong().color(text_muted(ui)));
                            ui.separator();
                            for project in &self.projects {
                                let active = project.name == active_project;
                                let label = if active {
                                    RichText::new(format!("●  {}", project.name)).strong().color(accent_color)
                                } else {
                                    RichText::new(format!("    {}", project.name))
                                };
                                if ui.selectable_label(active, label).clicked() && !active {
                                    selected_project = Some(project.name.clone());
                                    ui.close_menu();
                                }
                            }
                            ui.separator();
                            ui.label(RichText::new("CREATE NEW PROJECT").small().strong().color(text_muted(ui)));
                            ui.horizontal(|ui| {
                                let resp = ui.add(
                                    egui::TextEdit::singleline(&mut self.new_project)
                                        .hint_text("project-name...")
                                        .desired_width(145.0),
                                );
                                let enter = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                                if ui.button("Create").clicked() || enter {
                                    let name = self.new_project.trim().to_string();
                                    if !name.is_empty() {
                                        create_new_project = Some(name);
                                        self.new_project.clear();
                                        ui.close_menu();
                                    }
                                }
                            });
                        },
                    )
                    .response
                    .on_hover_text("Switch or create an isolated Vexor project");
                    if let Some(name) = selected_project.or(create_new_project) {
                        self.switch_project(name);
                    }
                    if self.project_switching {
                        ui.spinner();
                    }

                    ui.separator();
                    let browsers_now = self.browsers_state.browsers.len();
                    if icon_button(
                        ui,
                        Icon::Globe,
                        if browsers_now > 0 { "Open Browser" } else { "+ Browser" },
                        None,
                        if browsers_now > 0 { ACCENT_CYAN } else { ui.visuals().text_color() },
                        "Open or launch a proxied Vexor browser session",
                    )
                    .clicked()
                    {
                        self.tab = MainTab::Browsers;
                    }

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if icon_only_button(
                            ui,
                            Icon::Shield,
                            text_muted(ui),
                            "Proxy Setup Guide (HTTP_PROXY, cURL, CA Cert)",
                        )
                        .clicked()
                        {
                            self.proxy_setup_open = !self.proxy_setup_open;
                        }
                        if self.proxy_status.running {
                            if icon_button(ui, Icon::Stop, "Stop", None, ui.visuals().text_color(), "Stop proxy listener").clicked() {
                                let eng = self.engine.clone();
                                self.rt.spawn(async move { eng.stop_proxy().await });
                            }
                            let listen_addr = self.proxy_status.listen.clone();
                            if live_status_pill(ui, true, &listen_addr, GREEN, "Proxy active · Click to copy address").clicked() {
                                ctx.copy_text(listen_addr.clone());
                                self.notify(format!("Copied proxy address: {listen_addr}"));
                            }
                        } else {
                            if icon_button(ui, Icon::Play, "Start Proxy", Some(GREEN), egui::Color32::WHITE, "Start proxy listener").clicked() {
                                let eng = self.engine.clone();
                                self.rt.spawn(async move {
                                    if let Err(e) = eng.start_proxy().await {
                                        eng.log("error", "proxy", format!("start failed: {e}"));
                                    }
                                });
                            }
                            let _ = live_status_pill(ui, false, "Proxy offline", RED, "Proxy is stopped");
                        }

                        ui.separator();

                        // Quick Light <-> Dark icon toggle with smooth hover
                        let dark_now = is_dark(ui);
                        if icon_only_button(
                            ui,
                            if dark_now { Icon::Sun } else { Icon::Moon },
                            if dark_now { AMBER } else { accent_color },
                            "Toggle Light / Dark theme",
                        )
                        .clicked()
                        {
                            self.theme_settings.preset = if dark_now { ThemePreset::Light } else { ThemePreset::Dark };
                            self.apply_theme(ctx);
                        }

                        if self.theme_settings.preset == ThemePreset::Custom && ui.small_button("Colors").clicked() {
                            self.theme_editor_open = true;
                        }
                        let mut selected_theme = None;
                        egui::ComboBox::from_id_salt("theme_preset")
                            .selected_text(self.theme_settings.preset.label())
                            .width(88.0)
                            .show_ui(ui, |ui| {
                                for &preset in ThemePreset::ALL {
                                    if ui.selectable_value(&mut self.theme_settings.preset, preset, preset.label()).changed() {
                                        selected_theme = Some(preset);
                                    }
                                }
                            });
                        if selected_theme.is_some() {
                            self.apply_theme(ctx);
                            if self.theme_settings.preset == ThemePreset::Custom {
                                self.theme_editor_open = true;
                            }
                        }

                        ui.separator();

                        // Command Palette trigger pill (Raycast / Linear style)
                        let mod_key = if cfg!(target_os = "macos") { "Cmd+K" } else { "Ctrl+K" };
                        if icon_button(
                            ui,
                            Icon::Search,
                            &format!("Commands  {mod_key}"),
                            None,
                            text_muted(ui),
                            "Open Command Palette (Cmd/Ctrl+K)",
                        )
                        .clicked()
                        {
                            self.palette.toggle();
                        }
                    });
                });

                ui.add_space(5.0);
                ui.horizontal_wrapped(|ui| {
                    let intercept_pending = self.engine.intercept.len();
                    let browsers_cnt = self.browsers_state.browsers.len();
                    let findings_cnt = self.tools.findings.len();
                    let repeater_cnt = self.repeater_state.tabs.len();

                    let p_badge = (intercept_pending > 0).then(|| intercept_pending.to_string());
                    let r_badge = (repeater_cnt > 0).then(|| repeater_cnt.to_string());
                    let b_badge = (browsers_cnt > 0).then(|| browsers_cnt.to_string());
                    let f_badge = (findings_cnt > 0).then(|| findings_cnt.to_string());
                    let extension_running = self.extensions_state.jobs.iter().filter(|job| job.finished_at.is_none()).count();
                    let x_badge = (extension_running > 0).then(|| extension_running.to_string());

                    let order_snapshot = self.tab_order.clone();
                    let pointer_pos = ui.input(|i| i.pointer.hover_pos());
                    let pointer_released = ui.input(|i| i.pointer.any_released());
                    let accent_col = accent(ui);

                    let mut reorder_op: Option<(MainTab, MainTab, bool)> = None;
                    let mut move_dir: Option<(MainTab, i32)> = None;
                    let mut do_reset_order = false;
                    let mut disable_ext_id: Option<String> = None;
                    let mut manage_ext_id: Option<String> = None;
                    let mod_key = if cfg!(target_os = "macos") { "⌘" } else { "Ctrl+" };

                    for (idx, tab_item) in order_snapshot.iter().enumerate() {
                        let dyn_badge: Option<(String, egui::Color32)> = match tab_item {
                            MainTab::Proxy => p_badge.clone().map(|s| (s, AMBER)),
                            MainTab::Repeater => r_badge.clone().map(|s| (s, PURPLE)),
                            MainTab::Extensions => x_badge.clone().map(|s| (s, ACCENT_CYAN)),
                            MainTab::Browsers => b_badge.clone().map(|s| (s, ACCENT_CYAN)),
                            MainTab::Findings => f_badge.clone().map(|s| (s, RED)),
                            MainTab::ExtensionTab { extension_id, .. } => {
                                let running_for_ext = self
                                    .extensions_state
                                    .jobs
                                    .iter()
                                    .filter(|j| j.extension_id == *extension_id && j.finished_at.is_none())
                                    .count();
                                if running_for_ext > 0 {
                                    Some((running_for_ext.to_string(), ACCENT_CYAN))
                                } else {
                                    self.extensions_state
                                        .extensions
                                        .iter()
                                        .find(|e| &e.manifest.id == extension_id)
                                        .and_then(|e| e.badge.as_ref())
                                        .map(|b| {
                                            let col = match b.level.as_str() {
                                                "error" | "critical" | "high" => RED,
                                                "warn" | "warning" => AMBER,
                                                "success" | "ok" => GREEN,
                                                _ => ACCENT_CYAN,
                                            };
                                            (b.text.clone(), col)
                                        })
                                }
                            }
                            _ => None,
                        };
                        let label_str = self.tab_label(tab_item);
                        let icon_val = self.tab_icon(tab_item);
                        let shortcut_hint = if idx < 9 {
                            format!(" · {mod_key}{}", idx + 1)
                        } else {
                            String::new()
                        };
                        let tooltip = format!(
                            "{}{shortcut_hint}\nDrag to reorder · Right-click for options",
                            self.tab_tooltip(tab_item)
                        );
                        let is_dragging = self.dragging_tab.as_ref() == Some(tab_item);
                        let resp = icon_nav_tab(
                            ui,
                            &self.tab == tab_item,
                            is_dragging,
                            icon_val,
                            &label_str,
                            dyn_badge.as_ref().map(|(s, c)| (s.as_str(), *c)),
                            &tooltip,
                        );
                        if resp.clicked() {
                            if *tab_item == MainTab::Extensions {
                                self.extensions_state.refresh(&self.engine);
                            }
                            self.tab = tab_item.clone();
                        }
                        if resp.drag_started() {
                            self.dragging_tab = Some(tab_item.clone());
                        }
                        resp.context_menu(|ui| {
                            if let MainTab::ExtensionTab { extension_id, .. } = tab_item {
                                if ui.button("Manage in Extensions").clicked() {
                                    manage_ext_id = Some(extension_id.clone());
                                    ui.close_menu();
                                }
                                if ui.button("Disable Extension").clicked() {
                                    disable_ext_id = Some(extension_id.clone());
                                    ui.close_menu();
                                }
                                ui.separator();
                            }
                            if idx > 0 && ui.button("← Move Left").clicked() {
                                move_dir = Some((tab_item.clone(), -1));
                                ui.close_menu();
                            }
                            if idx + 1 < order_snapshot.len() && ui.button("→ Move Right").clicked() {
                                move_dir = Some((tab_item.clone(), 1));
                                ui.close_menu();
                            }
                            ui.separator();
                            if ui.button("Reset Default Tab Order").clicked() {
                                do_reset_order = true;
                                ui.close_menu();
                            }
                        });

                        // Draw vertical drop indicator when dragging another tab over this one
                        if let Some(dragged) = self.dragging_tab.clone() {
                            ui.ctx().set_cursor_icon(egui::CursorIcon::Grabbing);
                            if &dragged != tab_item {
                                if let Some(pos) = pointer_pos {
                                    if resp.rect.expand2(egui::vec2(4.0, 2.0)).contains(pos) {
                                        let after = pos.x > resp.rect.center().x;
                                        let line_x = if after { resp.rect.max.x + 2.0 } else { resp.rect.min.x - 2.0 };
                                        ui.painter().line_segment(
                                            [
                                                egui::pos2(line_x, resp.rect.min.y + 3.0),
                                                egui::pos2(line_x, resp.rect.max.y - 3.0),
                                            ],
                                            egui::Stroke::new(2.5_f32, accent_col),
                                        );
                                        if pointer_released {
                                            reorder_op = Some((dragged, tab_item.clone(), after));
                                        }
                                    }
                                }
                            }
                        }
                    }

                    if pointer_released {
                        self.dragging_tab = None;
                    }
                    if let Some((from, to, after)) = reorder_op {
                        self.move_main_tab(&from, &to, after);
                    }
                    if let Some((tab_item, delta)) = move_dir {
                        if let Some(pos) = self.tab_order.iter().position(|t| *t == tab_item) {
                            let target_idx = (pos as i32 + delta).clamp(0, (self.tab_order.len() - 1) as i32) as usize;
                            if target_idx != pos {
                                self.tab_order.swap(pos, target_idx);
                                self.save_tab_order();
                            }
                        }
                    }
                    if do_reset_order {
                        self.reset_tab_order();
                    }
                    if let Some(ext_id) = manage_ext_id {
                        self.extensions_state.selected_extension = Some(ext_id);
                        self.extensions_state.subtab = crate::tabs::extensions::ExtensionManagerSubTab::Installed;
                        self.tab = MainTab::Extensions;
                    }
                    if let Some(ext_id) = disable_ext_id {
                        if let Ok(info) = self.engine.extension_set_enabled(&ext_id, false) {
                            self.extensions_state.refresh(&self.engine);
                            self.sync_extension_tabs();
                            self.notify(format!("Disabled '{}'.", info.manifest.name));
                        }
                    }

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if browsers_cnt > 0 {
                            crate::theme::pill(ui, &format!("{browsers_cnt} browser(s)"), ACCENT_CYAN);
                        }
                        let settings = self.engine.settings();
                        let intercept_on = settings.intercept_requests || settings.intercept_responses;
                        let btn_text = if intercept_on {
                            if intercept_pending > 0 {
                                format!("Intercept ON · {intercept_pending}")
                            } else {
                                "Intercept ON".into()
                            }
                        } else {
                            "Forwarding".into()
                        };
                        let normal_text = ui.visuals().text_color();
                        let resp = icon_button(
                            ui,
                            if intercept_on { Icon::Pause } else { Icon::Play },
                            &btn_text,
                            if intercept_on { Some(AMBER) } else { None },
                            if intercept_on { egui::Color32::BLACK } else { normal_text },
                            "Toggle live traffic interception (Cmd/Ctrl+Shift+I)",
                        );
                        if resp.clicked() {
                            let next = !intercept_on;
                            let _ = self.engine.set_intercept(Some(next), if next { None } else { Some(false) });
                        }
                    });
                });
            });

        let ca_path = self.engine.paths().ca_cert().display().to_string();
        let active_settings = self.engine.settings();
        let scope_count = active_settings.scope.include.len();
        let mr_active_count = active_settings.match_replace.iter().filter(|r| r.enabled).count();
        let pat_active_count = active_settings.pattern_rules.iter().filter(|r| r.enabled).count();

        egui::TopBottomPanel::bottom("vexor_status_bar")
            .frame(
                egui::Frame::none()
                    .fill(panel_fill)
                    .inner_margin(egui::Margin::symmetric(14.0, 4.0))
                    .stroke(egui::Stroke::new(1.0_f32, border)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    status_dot(ui, true, accent(ui), 7.0);
                    ui.label(RichText::new(self.engine.project_name()).color(accent(ui)).small().strong());
                    ui.separator();
                    if self.proxy_status.running {
                        if crate::theme::clickable_pill(
                            ui,
                            &self.proxy_status.listen,
                            GREEN,
                            "Proxy running · Click for Setup Guide",
                        )
                        .clicked()
                        {
                            self.open_proxy_setup();
                        }
                    } else {
                        crate::theme::pill(ui, "proxy offline", RED);
                    }
                    if scope_count > 0 {
                        if crate::theme::clickable_pill(
                            ui,
                            &format!("Scope: {scope_count}"),
                            ACCENT_CYAN,
                            "Click to manage Target Scope",
                        )
                        .clicked()
                        {
                            self.tab = MainTab::Settings;
                        }
                    }
                    if mr_active_count > 0 {
                        if crate::theme::clickable_pill(
                            ui,
                            &format!("M&R: {mr_active_count}"),
                            PURPLE,
                            "Active Match & Replace rules · Click to edit",
                        )
                        .clicked()
                        {
                            self.tab = MainTab::Proxy;
                            self.proxy_state.subtab = ProxySubTab::MatchReplace;
                        }
                    }
                    if pat_active_count > 0 {
                        if crate::theme::clickable_pill(
                            ui,
                            &format!("Patterns: {pat_active_count}"),
                            AMBER,
                            "Active auto-highlight pattern rules · Click to edit",
                        )
                        .clicked()
                        {
                            self.tab = MainTab::Proxy;
                            self.proxy_state.subtab = ProxySubTab::Patterns;
                        }
                    }
                    ui.label(
                        RichText::new(format!(
                            "{} flows · {} findings · {} browsers",
                            self.proxy_state.total_flows,
                            self.tools.findings.len(),
                            self.browsers_state.browsers.len()
                        ))
                        .small()
                        .color(text_muted(ui)),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let modifier = if cfg!(target_os = "macos") { "⌘" } else { "Ctrl" };
                        if ui.small_button("Shortcuts F1").clicked() {
                            self.shortcuts_open = true;
                        }
                        ui.separator();
                        if ui.small_button("Proxy Setup").clicked() {
                            self.open_proxy_setup();
                        }
                        if ui.small_button("Copy CA").on_hover_text(&ca_path).clicked() {
                            ctx.copy_text(ca_path.clone());
                            self.notify("CA certificate path copied.");
                        }
                        ui.separator();
                        ui.label(
                            RichText::new(format!("{modifier}+K commands · {modifier}+F filter · {modifier}+R repeater"))
                                .small()
                                .color(text_muted(ui)),
                        );
                        let scale_pct = (self.theme_settings.ui_scale * 100.0).round() as i32;
                        if scale_pct != 100 {
                            if ui
                                .small_button(format!("{scale_pct}%"))
                                .on_hover_text("Click to reset UI zoom to 100% (Cmd/Ctrl+0)")
                                .clicked()
                            {
                                self.reset_ui_scale(ctx);
                            }
                        }
                    });
                });
            });

        // Auto-dismiss floating toast after 4.5s
        if self.toast != self.last_toast_text {
            self.last_toast_text = self.toast.clone();
            self.toast_since = self.toast.as_ref().map(|_| Instant::now());
        }
        if let Some(since) = self.toast_since {
            if since.elapsed() >= Duration::from_millis(4500) {
                self.toast = None;
                self.toast_since = None;
                self.last_toast_text = None;
            }
        }

        match self.tab.clone() {
            MainTab::Proxy => crate::tabs::proxy::show(self, ctx),
            MainTab::Repeater => crate::tabs::repeater::show(self, ctx),
            MainTab::Intruder => crate::tabs::intruder::show(self, ctx),
            MainTab::Extensions => crate::tabs::extensions::show(self, ctx),
            MainTab::ExtensionLogging => crate::tabs::extension_logging::show(self, ctx),
            MainTab::Browsers => crate::tabs::browsers::show(self, ctx),
            MainTab::Decoder => crate::tabs::tools::show_decoder(self, ctx),
            MainTab::Comparer => crate::tabs::tools::show_comparer(self, ctx),
            MainTab::Findings => crate::tabs::tools::show_findings(self, ctx),
            MainTab::Settings => crate::tabs::tools::show_settings(self, ctx),
            MainTab::ExtensionTab { extension_id, tab_id } => {
                crate::tabs::extension_workspace::show(self, ctx, &extension_id, &tab_id)
            }
        }

        // Floating toast notification (bottom-right, smooth slide-in & fade-out)
        if let Some(msg) = self.toast.clone() {
            let elapsed = self.toast_since.map(|t| t.elapsed().as_secs_f32()).unwrap_or(0.0);
            let enter = (elapsed / 0.18).clamp(0.0, 1.0);
            let exit = ((4.5 - elapsed) / 0.30).clamp(0.0, 1.0);
            let alpha_t = enter.min(exit);
            let slide_y = (1.0 - enter) * 14.0;
            if enter < 1.0 || exit < 1.0 {
                ctx.request_repaint();
            }

            egui::Area::new(egui::Id::new("vexor_floating_toast"))
                .order(egui::Order::Foreground)
                .anchor(egui::Align2::RIGHT_BOTTOM, egui::vec2(-16.0, -36.0 + slide_y))
                .show(ctx, |ui| {
                    let is_err = msg.to_ascii_lowercase().contains("error") || msg.to_ascii_lowercase().contains("failed");
                    let bar_col = if is_err { RED } else { accent(ui) };
                    let a_bg = (255.0 * alpha_t) as u8;
                    let fill = egui::Color32::from_rgba_unmultiplied(panel_fill.r(), panel_fill.g(), panel_fill.b(), a_bg);
                    let stroke_c = egui::Color32::from_rgba_unmultiplied(border.r(), border.g(), border.b(), a_bg);
                    egui::Frame::none()
                        .fill(fill)
                        .stroke(egui::Stroke::new(1.0_f32, stroke_c))
                        .rounding(egui::Rounding::same(8.0))
                        .shadow(ctx.style().visuals.popup_shadow)
                        .inner_margin(egui::Margin::symmetric(12.0, 8.0))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                let (bar_rect, _) = ui.allocate_exact_size(egui::vec2(3.0, 16.0), egui::Sense::hover());
                                ui.painter().rect_filled(
                                    bar_rect,
                                    egui::Rounding::same(1.5),
                                    egui::Color32::from_rgba_unmultiplied(bar_col.r(), bar_col.g(), bar_col.b(), a_bg),
                                );
                                let txt_col = ui.visuals().text_color();
                                ui.label(
                                    RichText::new(&msg)
                                        .size(12.5)
                                        .color(egui::Color32::from_rgba_unmultiplied(txt_col.r(), txt_col.g(), txt_col.b(), a_bg)),
                                );
                                if icon_only_button(ui, Icon::Close, text_muted(ui), "Dismiss").clicked() {
                                    self.toast = None;
                                    self.toast_since = None;
                                    self.last_toast_text = None;
                                }
                            });
                        });
                });
        }

        crate::palette::show(self, ctx);

        let mut shortcuts_open = self.shortcuts_open;
        egui::Window::new("Keyboard shortcuts")
            .id(egui::Id::new("vexor_shortcuts"))
            .collapsible(false)
            .resizable(false)
            .default_width(470.0)
            .open(&mut shortcuts_open)
            .show(ctx, |ui| {
                shortcut_section(
                    ui,
                    "Global",
                    &[
                        ("Ctrl/Cmd + K", "Open Command Palette (tabs, actions, themes, projects)"),
                        ("Ctrl/Cmd + 1…9", "Switch workspace tabs (follows your custom tab order)"),
                        ("Ctrl/Cmd + F", "Find in Repeater (request + response); otherwise focus VQL / HTTP history"),
                        ("F3 / Shift+F3", "Next / previous match while Repeater find is open"),
                        ("Ctrl/Cmd + Shift + I", "Toggle Intercept ON / OFF"),
                        ("Ctrl/Cmd + Shift + R", "Refresh history and findings"),
                        ("Ctrl/Cmd + / - / 0", "Zoom UI in / out / reset to 100%"),
                        ("Drag tabs", "Drag main tabs or Repeater tabs to reorder them"),
                        ("F1 or ?", "Show or hide this shortcut panel"),
                        ("Esc", "Close palette, help, toast, or selected flow detail"),
                    ],
                );
                shortcut_section(
                    ui,
                    "Proxy / HTTP History",
                    &[
                        ("Double-click row", "Open flow directly in Repeater"),
                        ("Right-click row", "Context menu (Repeater, Intruder, Copy as cURL/Python/JS, Scope)"),
                        ("Ctrl/Cmd + R", "Send selected flow to Repeater"),
                        ("Ctrl/Cmd + I", "Send selected flow to Intruder"),
                        ("Ctrl/Cmd + Shift + C", "Copy selected flow URL"),
                        ("↑ / ↓", "Select previous / next visible flow"),
                        ("Click a column header", "Sort all matching flows; click again to invert"),
                    ],
                );
                shortcut_section(
                    ui,
                    "Repeater",
                    &[
                        ("Ctrl/Cmd + Space / Enter", "Send current request"),
                        ("Ctrl/Cmd + T", "Create a new Repeater tab"),
                        ("Right-click request", "Transform (GET↔POST, Form↔JSON, Beautify) & Copy as code"),
                        ("Middle-click tab", "Close open Repeater tab (stays saved in collection)"),
                    ],
                );
                shortcut_section(
                    ui,
                    "Browsers",
                    &[("Ctrl/Cmd + L", "Focus the browser address bar")],
                );
            });
        self.shortcuts_open = shortcuts_open;

        let mut theme_open = self.theme_editor_open;
        let mut theme_changed = false;
        egui::Window::new("Custom theme")
            .collapsible(false)
            .resizable(false)
            .open(&mut theme_open)
            .show(ctx, |ui| {
                ui.label(RichText::new("Colors & scale are saved globally and applied immediately.").color(text_muted(ui)));
                ui.add_space(8.0);
                theme_changed |= crate::theme::color_picker(ui, "Accent", &mut self.theme_settings.custom.accent);
                theme_changed |= crate::theme::color_picker(ui, "Background", &mut self.theme_settings.custom.background);
                theme_changed |= crate::theme::color_picker(ui, "Panels", &mut self.theme_settings.custom.panel);
                theme_changed |= crate::theme::color_picker(ui, "Text", &mut self.theme_settings.custom.text);
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.label("UI Scale:");
                    if ui
                        .add(egui::Slider::new(&mut self.theme_settings.ui_scale, 0.85..=1.35).step_by(0.05).fixed_decimals(2))
                        .changed()
                    {
                        theme_changed = true;
                    }
                });
                ui.add_space(8.0);
                if ui.button("Reset custom palette").clicked() {
                    self.theme_settings.custom = Default::default();
                    self.theme_settings.ui_scale = 1.0;
                    theme_changed = true;
                }
            });
        self.theme_editor_open = theme_open;
        if theme_changed {
            self.apply_theme(ctx);
        }

        // Proxy Setup & Quick Connect Guide Modal
        let mut setup_open = self.proxy_setup_open;
        let mut go_browsers = false;
        let mut toast_after_setup: Option<String> = None;
        let listen = self.proxy_status.listen.clone();
        let env_cmd = format!("export HTTP_PROXY=http://{listen} HTTPS_PROXY=http://{listen} NODE_TLS_REJECT_UNAUTHORIZED=0");
        let curl_cmd = format!("curl -x http://{listen} --cacert \"{ca_path}\" https://example.com");
        egui::Window::new("Proxy Setup & Quick Connect")
            .id(egui::Id::new("vexor_proxy_setup"))
            .collapsible(false)
            .resizable(false)
            .default_width(560.0)
            .open(&mut setup_open)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    if self.proxy_status.running {
                        crate::theme::pill(ui, &format!("LISTENING ON {listen}"), GREEN);
                    } else {
                        crate::theme::pill(ui, "PROXY OFFLINE", RED);
                    }
                    ui.label(RichText::new("Route browsers, CLI tools, or mobile devices through Vexor.").small().color(text_muted(ui)));
                });
                ui.add_space(8.0);

                crate::theme::section_card(ui).show(ui, |ui| {
                    ui.horizontal(|ui| {
                        inline_icon(ui, Icon::Globe, 15.0, ACCENT_CYAN);
                        ui.strong("Zero-Config Managed Browser (Recommended)");
                    });
                    ui.label(
                        RichText::new("Launch an isolated Chromium session pre-configured with Vexor's proxy and CA trust — no OS proxy settings required.")
                            .small()
                            .color(text_muted(ui)),
                    );
                    ui.add_space(4.0);
                    if icon_button(
                        ui,
                        Icon::Play,
                        "Open Browsers Workspace",
                        Some(accent(ui)),
                        egui::Color32::WHITE,
                        "Jump to the Managed Browsers tab",
                    )
                    .clicked()
                    {
                        go_browsers = true;
                    }
                });

                ui.add_space(8.0);
                crate::theme::section_card(ui).show(ui, |ui| {
                    ui.strong("Terminal / Shell Proxy Variables");
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(&env_cmd).monospace().small());
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.small_button("Copy").clicked() {
                                ctx.copy_text(env_cmd.clone());
                                toast_after_setup = Some("Copied shell proxy export command.".into());
                            }
                        });
                    });
                    ui.separator();
                    ui.strong("Test Request with cURL");
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(&curl_cmd).monospace().small());
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.small_button("Copy").clicked() {
                                ctx.copy_text(curl_cmd.clone());
                                toast_after_setup = Some("Copied cURL proxy test command.".into());
                            }
                        });
                    });
                    ui.separator();
                    ui.strong("TLS Root CA Certificate");
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(&ca_path).monospace().small());
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.small_button("Copy Path").clicked() {
                                ctx.copy_text(ca_path.clone());
                                toast_after_setup = Some("Copied CA certificate path.".into());
                            }
                        });
                    });
                });
            });
        self.proxy_setup_open = setup_open;
        if go_browsers {
            self.proxy_setup_open = false;
            self.tab = MainTab::Browsers;
        }
        if let Some(msg) = toast_after_setup {
            self.notify(msg);
        }
    }
}

fn shortcut_section(ui: &mut egui::Ui, title: &str, rows: &[(&str, &str)]) {
    ui.add_space(4.0);
    ui.label(RichText::new(title).strong().color(accent(ui)));
    egui::Grid::new(format!("shortcuts_{title}"))
        .num_columns(2)
        .spacing([18.0, 5.0])
        .striped(true)
        .show(ui, |ui| {
            for (keys, description) in rows {
                ui.label(RichText::new(*keys).monospace().strong());
                ui.label(RichText::new(*description).color(text_muted(ui)));
                ui.end_row();
            }
        });
}
