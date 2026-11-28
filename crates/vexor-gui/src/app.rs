//! Root VexorApp state, event/screencast pump, top toolbar, and main tab bar.

use std::collections::HashMap;
use std::sync::Arc;

use egui::{ColorImage, Context, RichText, TextureHandle, TextureOptions};
use tokio::runtime::Runtime;
use tokio::sync::broadcast;
use vexor_core::events::{Event, Frame, ProxyStatus};
use vexor_core::model::FlowId;
use vexor_core::VexorEngine;

use crate::tabs::{
    browsers::BrowsersTabState,
    intruder::IntruderTabState,
    proxy::{ProxySubTab, ProxyTabState},
    repeater::RepeaterTabState,
    tools::ToolsState,
};
use crate::theme::{ACCENT, ACCENT_CYAN, AMBER, BG_DARK, GREEN, RED, TEXT_MUTED};
use crate::widgets::InspectorAction;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MainTab {
    Proxy,
    Repeater,
    Intruder,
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

pub struct VexorApp {
    pub engine: Arc<VexorEngine>,
    pub rt: Arc<Runtime>,
    pub tab: MainTab,
    pub toast: Option<String>,
    pub proxy_status: ProxyStatus,
    pub proxy_state: ProxyTabState,
    pub repeater_state: RepeaterTabState,
    pub intruder_state: IntruderTabState,
    pub browsers_state: BrowsersTabState,
    pub tools: ToolsState,
    pub browser_textures: HashMap<String, LiveTexture>,
    events_rx: broadcast::Receiver<Event>,
    frames_rx: broadcast::Receiver<Frame>,
}

impl VexorApp {
    pub fn new(engine: Arc<VexorEngine>, rt: Arc<Runtime>, startup_err: Option<String>) -> Self {
        let events_rx = engine.subscribe_events();
        let frames_rx = engine.subscribe_frames();
        let proxy_status = engine.proxy_status();
        let mut proxy_state = ProxyTabState::new(&engine);
        proxy_state.refresh_flows(&engine);
        let repeater_state = RepeaterTabState::new(&engine);
        let intruder_state = IntruderTabState::default();
        let browsers_state = BrowsersTabState::new(&engine);
        let tools = ToolsState::new(&engine);

        Self {
            engine,
            rt,
            tab: MainTab::Proxy,
            toast: startup_err,
            proxy_status,
            proxy_state,
            repeater_state,
            intruder_state,
            browsers_state,
            tools,
            browser_textures: HashMap::new(),
            events_rx,
            frames_rx,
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
        self.proxy_state.subtab = ProxySubTab::History;
        self.proxy_state.refresh_flows(&self.engine);
        self.tab = MainTab::Proxy;
    }

    pub fn jump_to_flow(&mut self, flow_id: FlowId) {
        self.proxy_state.select_flow(&self.engine, flow_id);
        self.proxy_state.subtab = ProxySubTab::History;
        self.tab = MainTab::Proxy;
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
                Event::Finding { .. } => {
                    self.tools.refresh_findings(&self.engine);
                }
                Event::RepeaterChanged => {
                    self.repeater_state.sync_from_engine(&self.engine);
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
                Event::Log { .. } => {}
            }
        }

        if dirty_flows {
            self.proxy_state.refresh_flows(&self.engine);
            if let Some(id) = self.proxy_state.selected_flow_id {
                self.proxy_state.reload_selected_flow(&self.engine, id);
            }
        }

        // Decode only the latest frame per browser in this tick so UI stays 60fps.
        let mut latest_frames: HashMap<String, Frame> = HashMap::new();
        while let Ok(frame) = self.frames_rx.try_recv() {
            latest_frames.insert(frame.browser.clone(), frame);
        }
        for (bid, frame) in latest_frames {
            if let Ok(img) = image::load_from_memory_with_format(&frame.jpeg, image::ImageFormat::Jpeg) {
                let rgba = img.to_rgba8();
                let size = [rgba.width() as usize, rgba.height() as usize];
                let color_img = ColorImage::from_rgba_unmultiplied(size, rgba.as_flat_samples().as_slice());
                if let Some(tex) = self.browser_textures.get_mut(&bid) {
                    tex.handle.set(color_img, TextureOptions::LINEAR);
                    tex.device_width = frame.device_width;
                    tex.device_height = frame.device_height;
                } else {
                    let handle = ctx.load_texture(format!("browser_{bid}"), color_img, TextureOptions::LINEAR);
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
        }

        if repaint || self.tab == MainTab::Browsers {
            ctx.request_repaint_after(std::time::Duration::from_millis(33));
        } else {
            ctx.request_repaint_after(std::time::Duration::from_millis(200));
        }
    }
}

impl eframe::App for VexorApp {
    fn update(&mut self, ctx: &Context, _frame: &mut eframe::Frame) {
        self.pump_events(ctx);

        // Top Navigation & Status Bar
        egui::TopBottomPanel::top("vexor_top_bar")
            .frame(
                egui::Frame::none()
                    .fill(BG_DARK)
                    .inner_margin(egui::Margin::symmetric(12.0, 7.0))
                    .stroke(egui::Stroke::new(1.0_f32, crate::theme::BORDER)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("◆ VEXOR").color(ACCENT).strong().size(15.5));
                    ui.label(RichText::new(format!("/ {}", self.engine.paths.project)).color(TEXT_MUTED));
                    ui.separator();

                    let intercept_pending = self.engine.intercept.len();
                    let browsers_cnt = self.browsers_state.browsers.len();
                    let findings_cnt = self.tools.findings.len();

                    let proxy_label = if intercept_pending > 0 {
                        format!("Proxy ({intercept_pending})")
                    } else {
                        "Proxy".into()
                    };
                    let browsers_label = if browsers_cnt > 0 {
                        format!("Browsers ({browsers_cnt})")
                    } else {
                        "Browsers".into()
                    };
                    let findings_label = if findings_cnt > 0 {
                        format!("Findings ({findings_cnt})")
                    } else {
                        "Findings".into()
                    };

                    ui.selectable_value(&mut self.tab, MainTab::Proxy, proxy_label);
                    ui.selectable_value(&mut self.tab, MainTab::Repeater, "Repeater");
                    ui.selectable_value(&mut self.tab, MainTab::Intruder, "Intruder");
                    ui.selectable_value(&mut self.tab, MainTab::Browsers, browsers_label);
                    ui.selectable_value(&mut self.tab, MainTab::Decoder, "Decoder");
                    ui.selectable_value(&mut self.tab, MainTab::Comparer, "Comparer");
                    ui.selectable_value(&mut self.tab, MainTab::Findings, findings_label);
                    ui.selectable_value(&mut self.tab, MainTab::Settings, "Settings & Scope");

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        // Proxy Start/Stop
                        if self.proxy_status.running {
                            if ui.button("Stop Proxy").clicked() {
                                let eng = self.engine.clone();
                                self.rt.spawn(async move {
                                    eng.stop_proxy().await;
                                });
                            }
                            crate::theme::pill(ui, &format!("● {}", self.proxy_status.listen), GREEN);
                        } else {
                            if ui.button(RichText::new("Start Proxy").color(GREEN)).clicked() {
                                let eng = self.engine.clone();
                                self.rt.spawn(async move {
                                    let _ = eng.start_proxy().await;
                                });
                            }
                            crate::theme::pill(ui, "○ Proxy Stopped", RED);
                        }

                        // Global Intercept Quick Toggle
                        let s = self.engine.settings();
                        let intercept_on = s.intercept_requests || s.intercept_responses;
                        let btn_text = if intercept_on {
                            if intercept_pending > 0 {
                                format!("⏸ Intercept ON ({intercept_pending})")
                            } else {
                                "⏸ Intercept ON".into()
                            }
                        } else {
                            "▶ Intercept OFF".into()
                        };
                        let btn = egui::Button::new(
                            RichText::new(btn_text)
                                .color(if intercept_on { Color32::BLACK } else { Color32::WHITE })
                                .strong(),
                        )
                        .fill(if intercept_on { AMBER } else { crate::theme::BG_ELEVATED });
                        if ui.add(btn).clicked() {
                            let next = !intercept_on;
                            let _ = self.engine.set_intercept(Some(next), if next { None } else { Some(false) });
                        }

                        if browsers_cnt > 0 {
                            crate::theme::pill(ui, &format!("{browsers_cnt} Browser(s)"), ACCENT_CYAN);
                        }
                    });
                });
            });

        // Bottom Toast / Status Footer
        if let Some(msg) = self.toast.clone() {
            egui::TopBottomPanel::bottom("vexor_toast")
                .frame(egui::Frame::none().fill(BG_DARK).inner_margin(egui::Margin::symmetric(12.0, 4.0)))
                .show(ctx, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(&msg).color(AMBER));
                        if ui.small_button("Dismiss").clicked() {
                            self.toast = None;
                        }
                    });
                });
        }

        // Active Tab Body
        match self.tab {
            MainTab::Proxy => crate::tabs::proxy::show(self, ctx),
            MainTab::Repeater => crate::tabs::repeater::show(self, ctx),
            MainTab::Intruder => crate::tabs::intruder::show(self, ctx),
            MainTab::Browsers => crate::tabs::browsers::show(self, ctx),
            MainTab::Decoder => crate::tabs::tools::show_decoder(self, ctx),
            MainTab::Comparer => crate::tabs::tools::show_comparer(self, ctx),
            MainTab::Findings => crate::tabs::tools::show_findings(self, ctx),
            MainTab::Settings => crate::tabs::tools::show_settings(self, ctx),
        }
    }
}

use egui::Color32;
