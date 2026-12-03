//! Root VexorApp state, event/screencast pump, top toolbar, and main tab bar.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use egui::{ColorImage, Context, RichText, TextureHandle, TextureOptions};
use parking_lot::Mutex;
use tokio::runtime::Runtime;
use tokio::sync::broadcast;
use vexor_core::events::{Event, ProxyStatus};
use vexor_core::model::FlowId;
use vexor_core::VexorEngine;

use crate::icons::{draw_logo, icon_nav_tab, inline_icon, Icon};
use crate::tabs::{
    browsers::BrowsersTabState,
    extensions::ExtensionsTabState,
    intruder::IntruderTabState,
    proxy::{ProxySubTab, ProxyTabState},
    repeater::RepeaterTabState,
    tools::ToolsState,
};
use crate::theme::{accent, is_dark, text_muted, ThemePreset, ThemeSettings, ACCENT_CYAN, AMBER, GREEN, PURPLE, RED};
use crate::widgets::InspectorAction;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MainTab {
    Proxy,
    Repeater,
    Intruder,
    Extensions,
    Browsers,
    Decoder,
    Comparer,
    Findings,
    Settings,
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
    pub browsers_state: BrowsersTabState,
    pub tools: ToolsState,
    pub theme_settings: ThemeSettings,
    pub projects: Vec<vexor_core::config::ProjectInfo>,
    pub new_project: String,
    project_switching: bool,
    theme_editor_open: bool,
    shortcuts_open: bool,
    pub focus_filter: bool,
    pub browser_textures: HashMap<String, LiveTexture>,
    decoded_frames: Arc<Mutex<HashMap<String, DecodedFrame>>>,
    events_rx: broadcast::Receiver<Event>,
    flows_dirty: bool,
    last_flow_refresh: Instant,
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
        let browsers_state = BrowsersTabState::new(&engine);
        let tools = ToolsState::new(&engine);
        let theme_settings = ThemeSettings::load(&engine.paths().home);
        let projects = engine.list_projects();

        Self {
            engine,
            rt,
            tab: MainTab::Proxy,
            toast: startup_err,
            proxy_status,
            proxy_state,
            repeater_state,
            intruder_state,
            extensions_state,
            browsers_state,
            tools,
            theme_settings,
            projects,
            new_project: String::new(),
            project_switching: false,
            theme_editor_open: false,
            shortcuts_open: false,
            focus_filter: false,
            browser_textures: HashMap::new(),
            decoded_frames,
            events_rx,
            flows_dirty: false,
            last_flow_refresh: Instant::now(),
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
            )
        });
        let (primary, shift, escape, arrow_down, arrow_up, f1, question) = input;

        if f1 || (!wants_text && question) {
            self.shortcuts_open = !self.shortcuts_open;
        }
        if escape {
            if self.shortcuts_open {
                self.shortcuts_open = false;
            } else if self.toast.is_some() {
                self.toast = None;
            } else if self.tab == MainTab::Proxy && !wants_text && self.proxy_state.selected_flow_id.is_some() {
                self.proxy_state.selected_flow = None;
                self.proxy_state.selected_flow_id = None;
            }
        }

        if primary {
            let shortcut = ctx.input(|i| {
                if i.key_pressed(egui::Key::Num1) {
                    Some(MainTab::Proxy)
                } else if i.key_pressed(egui::Key::Num2) {
                    Some(MainTab::Repeater)
                } else if i.key_pressed(egui::Key::Num3) {
                    Some(MainTab::Intruder)
                } else if i.key_pressed(egui::Key::Num4) {
                    Some(MainTab::Browsers)
                } else if i.key_pressed(egui::Key::Num5) {
                    Some(MainTab::Findings)
                } else if i.key_pressed(egui::Key::Num6) {
                    Some(MainTab::Decoder)
                } else if i.key_pressed(egui::Key::Num7) {
                    Some(MainTab::Comparer)
                } else if i.key_pressed(egui::Key::Num8) {
                    Some(MainTab::Settings)
                } else if i.key_pressed(egui::Key::Num9) {
                    Some(MainTab::Extensions)
                } else {
                    None
                }
            });
            if let Some(tab) = shortcut {
                self.tab = tab;
            }

            let (focus_filter, send_repeater, send_intruder, toggle_intercept, open_patterns, copy_url, refresh, new_repeater, focus_address) = ctx.input(|i| {
                (
                    i.key_pressed(egui::Key::K) || i.key_pressed(egui::Key::F),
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
                self.tab = MainTab::Proxy;
                self.proxy_state.subtab = ProxySubTab::History;
                self.focus_filter = true;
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
        let mut repaint = false;

        while let Ok(ev) = self.events_rx.try_recv() {
            repaint = true;
            match ev {
                Event::FlowNew { .. } | Event::FlowUpdated { .. } | Event::FlowsDeleted { .. } | Event::FlowsCleared => {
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
                    if self.tab == MainTab::Extensions {
                        self.extensions_state.refresh(&self.engine);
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

        if dirty_flows {
            self.flows_dirty = true;
        }

        if self.flows_dirty && self.last_flow_refresh.elapsed() >= Duration::from_millis(120) {
            self.flows_dirty = false;
            self.last_flow_refresh = Instant::now();
            self.proxy_state.refresh_flows(&self.engine);
            if let Some(id) = self.proxy_state.selected_flow_id {
                self.proxy_state.reload_selected_flow(&self.engine, id);
            }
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
                    ui.label(RichText::new("PROJECT").small().strong().color(text_muted(ui)));
                    let mut selected_project = None;
                    egui::ComboBox::from_id_salt("active_project")
                        .selected_text(RichText::new(self.engine.project_name()).strong())
                        .width(170.0)
                        .show_ui(ui, |ui| {
                            for project in &self.projects {
                                let active = project.name == self.engine.project_name();
                                if ui.selectable_label(active, &project.name).clicked() && !active {
                                    selected_project = Some(project.name.clone());
                                }
                            }
                        });
                    if let Some(name) = selected_project {
                        self.switch_project(name);
                    }
                    if self.project_switching {
                        ui.spinner();
                    }

                    let create_response = ui.add(
                        egui::TextEdit::singleline(&mut self.new_project)
                            .hint_text("new project...")
                            .desired_width(115.0),
                    );
                    let create_enter = create_response.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                    if ui.button("+ New").clicked() || create_enter {
                        let name = self.new_project.trim().to_string();
                        if !name.is_empty() {
                            self.switch_project(name);
                            self.new_project.clear();
                        }
                    }

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if self.proxy_status.running {
                            if ui.button("Stop").clicked() {
                                let eng = self.engine.clone();
                                self.rt.spawn(async move { eng.stop_proxy().await });
                            }
                            crate::theme::pill(ui, &format!("● {}", self.proxy_status.listen), GREEN);
                        } else {
                            if ui.button(RichText::new("Start Proxy").color(GREEN).strong()).clicked() {
                                let eng = self.engine.clone();
                                self.rt.spawn(async move {
                                    if let Err(e) = eng.start_proxy().await {
                                        eng.log("error", "proxy", format!("start failed: {e}"));
                                    }
                                });
                            }
                            crate::theme::pill(ui, "○ Proxy offline", RED);
                        }

                        ui.separator();

                        // Quick Light <-> Dark icon toggle
                        let dark_now = is_dark(ui);
                        let (t_rect, t_resp) = ui.allocate_exact_size(egui::vec2(26.0, 26.0), egui::Sense::click());
                        if t_resp.hovered() {
                            ui.painter().rect_filled(t_rect, egui::Rounding::same(6.0), ui.visuals().widgets.hovered.bg_fill);
                        }
                        crate::icons::paint_icon(
                            ui.painter(),
                            t_rect.shrink(5.0),
                            if dark_now { Icon::Sun } else { Icon::Moon },
                            if dark_now { AMBER } else { accent_color },
                        );
                        if t_resp.on_hover_text("Toggle Light / Dark theme").clicked() {
                            self.theme_settings.preset = if dark_now { ThemePreset::Light } else { ThemePreset::Dark };
                            self.apply_theme(ctx);
                        }

                        if self.theme_settings.preset == ThemePreset::Custom && ui.small_button("Colors").clicked() {
                            self.theme_editor_open = true;
                        }
                        let mut selected_theme = None;
                        egui::ComboBox::from_id_salt("theme_preset")
                            .selected_text(self.theme_settings.preset.label())
                            .width(86.0)
                            .show_ui(ui, |ui| {
                                for preset in [ThemePreset::Light, ThemePreset::Dark, ThemePreset::Midnight, ThemePreset::Custom] {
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

                    if icon_nav_tab(ui, self.tab == MainTab::Proxy, Icon::Proxy, "Proxy", p_badge.as_deref().map(|s| (s, AMBER)), "HTTP history, Intercept, Site Map · Ctrl/Cmd+1") {
                        self.tab = MainTab::Proxy;
                    }
                    if icon_nav_tab(ui, self.tab == MainTab::Repeater, Icon::Repeater, "Repeater", r_badge.as_deref().map(|s| (s, PURPLE)), "Persistent raw HTTP requests · Ctrl/Cmd+2") {
                        self.tab = MainTab::Repeater;
                    }
                    if icon_nav_tab(ui, self.tab == MainTab::Intruder, Icon::Intruder, "Intruder", None, "Parameterized batch testing · Ctrl/Cmd+3") {
                        self.tab = MainTab::Intruder;
                    }
                    if icon_nav_tab(ui, self.tab == MainTab::Extensions, Icon::Sparkles, "Extensions", x_badge.as_deref().map(|s| (s, ACCENT_CYAN)), "Sandboxed JavaScript and active scanners · Ctrl/Cmd+9") {
                        self.tab = MainTab::Extensions;
                        self.extensions_state.refresh(&self.engine);
                    }
                    if icon_nav_tab(ui, self.tab == MainTab::Browsers, Icon::Browsers, "Browsers", b_badge.as_deref().map(|s| (s, ACCENT_CYAN)), "Shared human + AI browsers · Ctrl/Cmd+4") {
                        self.tab = MainTab::Browsers;
                    }
                    if icon_nav_tab(ui, self.tab == MainTab::Findings, Icon::Findings, "Findings", f_badge.as_deref().map(|s| (s, RED)), "AI-authored security reports · Ctrl/Cmd+5") {
                        self.tab = MainTab::Findings;
                    }
                    if icon_nav_tab(ui, self.tab == MainTab::Decoder, Icon::Decoder, "Decoder", None, "Decode and transform payloads · Ctrl/Cmd+6") {
                        self.tab = MainTab::Decoder;
                    }
                    if icon_nav_tab(ui, self.tab == MainTab::Comparer, Icon::Comparer, "Comparer", None, "Compare payloads and responses · Ctrl/Cmd+7") {
                        self.tab = MainTab::Comparer;
                    }
                    if icon_nav_tab(ui, self.tab == MainTab::Settings, Icon::Settings, "Settings", None, "Scope, proxy, browser defaults, logs · Ctrl/Cmd+8") {
                        self.tab = MainTab::Settings;
                    }

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if browsers_cnt > 0 {
                            crate::theme::pill(ui, &format!("{browsers_cnt} browser(s)"), ACCENT_CYAN);
                        }
                        let settings = self.engine.settings();
                        let intercept_on = settings.intercept_requests || settings.intercept_responses;
                        let btn_text = if intercept_on {
                            if intercept_pending > 0 { format!("⏸ Intercept ON · {intercept_pending}") } else { "⏸ Intercept ON".into() }
                        } else {
                            "▶ Forwarding".into()
                        };
                        let normal_text = ui.visuals().text_color();
                        let btn = egui::Button::new(
                            RichText::new(btn_text)
                                .color(if intercept_on { egui::Color32::BLACK } else { normal_text })
                                .strong(),
                        )
                        .fill(if intercept_on { AMBER } else { ui.visuals().widgets.inactive.bg_fill });
                        if ui.add(btn).clicked() {
                            let next = !intercept_on;
                            let _ = self.engine.set_intercept(Some(next), if next { None } else { Some(false) });
                        }
                    });
                });
            });

        let ca_path = self.engine.paths().ca_cert().display().to_string();
        egui::TopBottomPanel::bottom("vexor_status_bar")
            .frame(
                egui::Frame::none()
                    .fill(panel_fill)
                    .inner_margin(egui::Margin::symmetric(14.0, 4.0))
                    .stroke(egui::Stroke::new(1.0_f32, border)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(format!("● {}", self.engine.project_name())).color(accent(ui)).small().strong());
                    ui.separator();
                    if self.proxy_status.running {
                        crate::theme::pill(ui, &self.proxy_status.listen, GREEN);
                    } else {
                        crate::theme::pill(ui, "proxy offline", RED);
                    }
                    ui.label(
                        RichText::new(format!(
                            "{} visible · {} findings · {} browsers",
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
                        ui.label(
                            RichText::new(format!("{modifier}+K filter · {modifier}+R repeater · ↑↓ flows"))
                                .small()
                                .color(text_muted(ui)),
                        );
                        ui.separator();
                        if ui.small_button("Copy CA").on_hover_text(&ca_path).clicked() {
                            ui.output_mut(|output| output.copied_text = ca_path.clone());
                        }
                        ui.label(RichText::new(self.theme_settings.preset.label()).small().color(text_muted(ui)));
                    });
                });
            });

        if let Some(msg) = self.toast.clone() {
            egui::TopBottomPanel::bottom("vexor_toast")
                .frame(egui::Frame::none().fill(panel_fill).inner_margin(egui::Margin::symmetric(14.0, 5.0)))
                .show(ctx, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(&msg).color(AMBER));
                        if ui.small_button("Dismiss").clicked() {
                            self.toast = None;
                        }
                    });
                });
        }

        match self.tab {
            MainTab::Proxy => crate::tabs::proxy::show(self, ctx),
            MainTab::Repeater => crate::tabs::repeater::show(self, ctx),
            MainTab::Intruder => crate::tabs::intruder::show(self, ctx),
            MainTab::Extensions => crate::tabs::extensions::show(self, ctx),
            MainTab::Browsers => crate::tabs::browsers::show(self, ctx),
            MainTab::Decoder => crate::tabs::tools::show_decoder(self, ctx),
            MainTab::Comparer => crate::tabs::tools::show_comparer(self, ctx),
            MainTab::Findings => crate::tabs::tools::show_findings(self, ctx),
            MainTab::Settings => crate::tabs::tools::show_settings(self, ctx),
        }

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
                        ("Ctrl/Cmd + 1…8", "Switch workspace tabs"),
                        ("Ctrl/Cmd + K or F", "Focus VQL / history filter"),
                        ("Ctrl/Cmd + Shift + R", "Refresh history and findings"),
                        ("F1 or ?", "Show or hide this shortcut panel"),
                        ("Esc", "Close help, toast, or selected flow detail"),
                    ],
                );
                shortcut_section(
                    ui,
                    "Proxy / HTTP History",
                    &[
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
                        ("Ctrl/Cmd + Space", "Send current request"),
                        ("Ctrl/Cmd + Enter", "Send current request"),
                        ("Ctrl/Cmd + T", "Create a new Repeater tab"),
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
                ui.label(RichText::new("Colors are saved globally and applied immediately.").color(text_muted(ui)));
                ui.add_space(8.0);
                theme_changed |= crate::theme::color_picker(ui, "Accent", &mut self.theme_settings.custom.accent);
                theme_changed |= crate::theme::color_picker(ui, "Background", &mut self.theme_settings.custom.background);
                theme_changed |= crate::theme::color_picker(ui, "Panels", &mut self.theme_settings.custom.panel);
                theme_changed |= crate::theme::color_picker(ui, "Text", &mut self.theme_settings.custom.text);
                ui.add_space(8.0);
                if ui.button("Reset custom palette").clicked() {
                    self.theme_settings.custom = Default::default();
                    theme_changed = true;
                }
            });
        self.theme_editor_open = theme_open;
        if theme_changed {
            self.apply_theme(ctx);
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
