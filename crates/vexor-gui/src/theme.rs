//! Burp/Caido-inspired Light (default), Dark, Midnight, and Custom visual themes,
//! plus high-contrast badges for HTTP methods, status codes, MIME types, and sources.

use std::path::Path;

use egui::{Color32, Context, FontFamily, FontId, Rounding, Stroke, Style, TextStyle, Visuals};
use serde::{Deserialize, Serialize};
use vexor_core::model::Severity;

pub const BG_DARK: Color32 = Color32::from_rgb(13, 16, 23);
pub const ACCENT_CYAN: Color32 = Color32::from_rgb(14, 165, 233);
pub const GREEN: Color32 = Color32::from_rgb(22, 163, 74);
pub const AMBER: Color32 = Color32::from_rgb(217, 119, 6);
pub const RED: Color32 = Color32::from_rgb(220, 38, 38);
pub const PURPLE: Color32 = Color32::from_rgb(147, 51, 234);
pub const TEXT_MUTED: Color32 = Color32::from_rgb(122, 134, 158);

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ThemePreset {
    Light,
    Dark,
    Carbon,
    Midnight,
    Nord,
    Custom,
}

impl ThemePreset {
    pub const ALL: &'static [ThemePreset] = &[
        Self::Light,
        Self::Dark,
        Self::Carbon,
        Self::Midnight,
        Self::Nord,
        Self::Custom,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Light => "Light",
            Self::Dark => "Dark",
            Self::Carbon => "Carbon",
            Self::Midnight => "Midnight",
            Self::Nord => "Nord",
            Self::Custom => "Custom",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct CustomTheme {
    pub accent: [u8; 3],
    pub background: [u8; 3],
    pub panel: [u8; 3],
    pub text: [u8; 3],
}

impl Default for CustomTheme {
    fn default() -> Self {
        Self {
            accent: [232, 93, 26],      // Vibrant Burp/Vexor orange
            background: [245, 247, 251], // Clean bright snow-slate
            panel: [255, 255, 255],      // Pure crisp white panels
            text: [20, 26, 38],          // Deep ink
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SearchPreset {
    pub name: String,
    pub query: String,
}

pub fn default_search_presets() -> Vec<SearchPreset> {
    vec![
        SearchPreset {
            name: "API & JSON".into(),
            query: "mime:json".into(),
        },
        SearchPreset {
            name: "Errors (4xx / 5xx)".into(),
            query: "status:>=400".into(),
        },
        SearchPreset {
            name: "Auth & Cookies".into(),
            query: "req:\"Authorization\" or req:\"Cookie\" or resp:\"Set-Cookie\"".into(),
        },
        SearchPreset {
            name: "Mutations (POST/PUT/DELETE)".into(),
            query: "method:POST or method:PUT or method:PATCH or method:DELETE".into(),
        },
        SearchPreset {
            name: "Hide Static Assets".into(),
            query: "-ext:png -ext:jpg -ext:svg -ext:css -ext:woff2 -ext:ico".into(),
        },
    ]
}

fn default_true() -> bool {
    true
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct ThemeSettings {
    pub preset: ThemePreset,
    pub custom: CustomTheme,
    pub ui_scale: f32,
    pub tab_order: Vec<String>,
    #[serde(default = "default_true")]
    pub vql_autocomplete: bool,
    #[serde(default = "default_search_presets")]
    pub search_presets: Vec<SearchPreset>,
    #[serde(default)]
    pub history_split_right: bool,
}

impl Default for ThemeSettings {
    fn default() -> Self {
        Self {
            preset: ThemePreset::Light,
            custom: CustomTheme::default(),
            ui_scale: 1.0,
            tab_order: Vec::new(),
            vql_autocomplete: true,
            search_presets: default_search_presets(),
            history_split_right: false,
        }
    }
}

impl ThemeSettings {
    pub fn load(home: &Path) -> Self {
        std::fs::read_to_string(home.join("gui-theme.json"))
            .ok()
            .and_then(|raw| serde_json::from_str(&raw).ok())
            .unwrap_or_default()
    }

    pub fn save(&self, home: &Path) -> std::io::Result<()> {
        std::fs::create_dir_all(home)?;
        let json = serde_json::to_string_pretty(self).map_err(std::io::Error::other)?;
        std::fs::write(home.join("gui-theme.json"), json)
    }
}

fn rgb(value: [u8; 3]) -> Color32 {
    Color32::from_rgb(value[0], value[1], value[2])
}

pub fn accent(ui: &egui::Ui) -> Color32 {
    ui.visuals().hyperlink_color
}

pub fn text_muted(ui: &egui::Ui) -> Color32 {
    ui.visuals().weak_text_color()
}

pub fn is_dark(ui: &egui::Ui) -> bool {
    ui.visuals().dark_mode
}

pub fn apply_theme(ctx: &Context, settings: &ThemeSettings) {
    let (dark, palette) = match settings.preset {
        ThemePreset::Light => (false, CustomTheme::default()),
        ThemePreset::Dark => (
            true,
            CustomTheme {
                accent: [247, 146, 55],
                background: [13, 16, 23],
                panel: [20, 24, 34],
                text: [232, 237, 246],
            },
        ),
        ThemePreset::Carbon => (
            true,
            CustomTheme {
                accent: [255, 114, 76],
                background: [17, 18, 20],
                panel: [24, 25, 29],
                text: [238, 240, 244],
            },
        ),
        ThemePreset::Midnight => (
            true,
            CustomTheme {
                accent: [56, 189, 248],
                background: [12, 17, 30],
                panel: [18, 25, 43],
                text: [226, 236, 250],
            },
        ),
        ThemePreset::Nord => (
            true,
            CustomTheme {
                accent: [136, 192, 208],
                background: [36, 41, 51],
                panel: [46, 52, 64],
                text: [236, 239, 244],
            },
        ),
        ThemePreset::Custom => {
            let luminance = |c: [u8; 3]| {
                0.2126 * c[0] as f32 + 0.7152 * c[1] as f32 + 0.0722 * c[2] as f32
            };
            (luminance(settings.custom.background) < 128.0, settings.custom.clone())
        }
    };

    let accent = rgb(palette.accent);
    let background = rgb(palette.background);
    let panel = rgb(palette.panel);
    let text = rgb(palette.text);
    let border = if dark { Color32::from_rgb(38, 45, 62) } else { Color32::from_rgb(224, 229, 238) };
    let code = if dark { Color32::from_rgb(15, 19, 28) } else { Color32::from_rgb(250, 251, 254) };
    let widget = if dark { Color32::from_rgb(25, 30, 42) } else { Color32::from_rgb(246, 248, 252) };
    let hovered = if dark { Color32::from_rgb(35, 42, 58) } else { Color32::from_rgb(235, 240, 249) };
    let striped = if dark { Color32::from_rgb(20, 24, 34) } else { Color32::from_rgb(248, 250, 253) };

    let mut style: Style = (*ctx.style()).clone();
    let mut visuals = if dark { Visuals::dark() } else { Visuals::light() };
    visuals.dark_mode = dark;
    visuals.panel_fill = background;
    visuals.window_fill = panel;
    visuals.extreme_bg_color = code;
    visuals.faint_bg_color = striped;
    visuals.hyperlink_color = accent;
    visuals.selection.bg_fill = if dark {
        Color32::from_rgba_unmultiplied(accent.r(), accent.g(), accent.b(), 56)
    } else {
        Color32::from_rgb(219, 234, 254)
    };
    visuals.selection.stroke = Stroke::new(1.0_f32, accent);
    visuals.widgets.noninteractive.bg_fill = panel;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, border);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, text);
    visuals.widgets.noninteractive.rounding = Rounding::same(6.0);
    visuals.widgets.inactive.bg_fill = widget;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, border);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, text);
    visuals.widgets.inactive.rounding = Rounding::same(6.0);
    visuals.widgets.hovered.bg_fill = hovered;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, accent);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, text);
    visuals.widgets.hovered.rounding = Rounding::same(6.0);
    visuals.widgets.active.bg_fill = accent;
    visuals.widgets.active.fg_stroke = Stroke::new(1.0_f32, if dark { Color32::BLACK } else { Color32::WHITE });
    visuals.widgets.active.rounding = Rounding::same(6.0);
    visuals.window_rounding = Rounding::same(10.0);
    visuals.menu_rounding = Rounding::same(8.0);
    visuals.window_stroke = Stroke::new(1.0_f32, border);
    visuals.popup_shadow = egui::epaint::Shadow {
        offset: egui::vec2(0.0, 6.0),
        blur: 16.0,
        spread: 0.0,
        color: Color32::from_black_alpha(if dark { 110 } else { 32 }),
    };
    visuals.window_shadow = egui::epaint::Shadow {
        offset: egui::vec2(0.0, 10.0),
        blur: 24.0,
        spread: 0.0,
        color: Color32::from_black_alpha(if dark { 130 } else { 42 }),
    };

    style.visuals = visuals;
    style.spacing.item_spacing = egui::vec2(8.0, 6.0);
    style.spacing.button_padding = egui::vec2(10.0, 5.0);
    style.spacing.menu_margin = egui::Margin::same(6.0);
    style.spacing.window_margin = egui::Margin::same(14.0);
    style.spacing.scroll = egui::style::ScrollStyle::floating();
    style.text_styles.insert(TextStyle::Body, FontId::new(13.5, FontFamily::Proportional));
    style.text_styles.insert(TextStyle::Button, FontId::new(12.5, FontFamily::Proportional));
    style.text_styles.insert(TextStyle::Small, FontId::new(11.5, FontFamily::Proportional));
    style.text_styles.insert(TextStyle::Monospace, FontId::new(12.5, FontFamily::Monospace));
    style.text_styles.insert(TextStyle::Heading, FontId::new(17.0, FontFamily::Proportional));
    ctx.set_style(style);

    let scale = settings.ui_scale.clamp(0.85, 1.35);
    ctx.set_zoom_factor(scale);
}

pub fn color_picker(ui: &mut egui::Ui, label: &str, value: &mut [u8; 3]) -> bool {
    ui.horizontal(|ui| {
        ui.label(label);
        ui.color_edit_button_srgb(value).changed()
    })
    .inner
}

pub fn method_color_for(method: &str, dark: bool) -> Color32 {
    if dark {
        match method {
            "GET" => Color32::from_rgb(96, 165, 250),
            "POST" => Color32::from_rgb(74, 222, 128),
            "PUT" | "PATCH" => Color32::from_rgb(251, 191, 36),
            "DELETE" => Color32::from_rgb(248, 113, 113),
            "OPTIONS" | "HEAD" => Color32::from_rgb(192, 132, 252),
            _ => TEXT_MUTED,
        }
    } else {
        match method {
            "GET" => Color32::from_rgb(29, 78, 216),
            "POST" => Color32::from_rgb(21, 128, 61),
            "PUT" | "PATCH" => Color32::from_rgb(180, 83, 9),
            "DELETE" => Color32::from_rgb(185, 28, 28),
            "OPTIONS" | "HEAD" => Color32::from_rgb(126, 34, 206),
            _ => TEXT_MUTED,
        }
    }
}

pub fn method_color(method: &str) -> Color32 {
    method_color_for(method, true)
}

pub fn status_color_for(status: Option<u16>, dark: bool) -> Color32 {
    if dark {
        match status {
            Some(200..=299) => Color32::from_rgb(74, 222, 128),
            Some(300..=399) => Color32::from_rgb(56, 189, 248),
            Some(400..=499) => Color32::from_rgb(251, 191, 36),
            Some(500..=599) => Color32::from_rgb(248, 113, 113),
            _ => TEXT_MUTED,
        }
    } else {
        match status {
            Some(200..=299) => Color32::from_rgb(21, 128, 61),
            Some(300..=399) => Color32::from_rgb(2, 132, 199),
            Some(400..=499) => Color32::from_rgb(180, 83, 9),
            Some(500..=599) => Color32::from_rgb(185, 28, 28),
            _ => TEXT_MUTED,
        }
    }
}

pub fn status_color(status: Option<u16>) -> Color32 {
    status_color_for(status, true)
}

pub fn mime_color(mime_kind: &str, dark: bool) -> Color32 {
    if dark {
        match mime_kind {
            "JSON" => Color32::from_rgb(251, 191, 36),
            "HTML" => Color32::from_rgb(56, 189, 248),
            "script" => Color32::from_rgb(192, 132, 252),
            "XML" => Color32::from_rgb(45, 212, 191),
            "CSS" => Color32::from_rgb(244, 114, 182),
            _ => TEXT_MUTED,
        }
    } else {
        match mime_kind {
            "JSON" => Color32::from_rgb(180, 83, 9),
            "HTML" => Color32::from_rgb(3, 105, 161),
            "script" => Color32::from_rgb(126, 34, 206),
            "XML" => Color32::from_rgb(15, 118, 110),
            "CSS" => Color32::from_rgb(190, 24, 93),
            _ => TEXT_MUTED,
        }
    }
}

pub fn source_color(source: &str, is_browser: bool, dark: bool) -> Color32 {
    if is_browser {
        return if dark { Color32::from_rgb(56, 189, 248) } else { Color32::from_rgb(2, 132, 199) };
    }
    match source {
        "repeater" => if dark { Color32::from_rgb(192, 132, 252) } else { Color32::from_rgb(126, 34, 206) },
        "intruder" => if dark { Color32::from_rgb(251, 146, 60) } else { Color32::from_rgb(194, 65, 12) },
        "logger" => if dark { Color32::from_rgb(129, 140, 248) } else { Color32::from_rgb(67, 56, 202) },
        "extension" => if dark { Color32::from_rgb(244, 114, 182) } else { Color32::from_rgb(190, 24, 93) },
        _ => TEXT_MUTED,
    }
}

pub fn severity_color(sev: Severity) -> Color32 {
    match sev {
        Severity::Critical => Color32::from_rgb(225, 29, 72),
        Severity::High => RED,
        Severity::Medium => AMBER,
        Severity::Low => Color32::from_rgb(202, 138, 4),
        Severity::Info => ACCENT_CYAN,
    }
}

pub fn highlight_bg(name: Option<&str>) -> Option<Color32> {
    match name? {
        "red" => Some(Color32::from_rgba_unmultiplied(239, 68, 68, 38)),
        "orange" => Some(Color32::from_rgba_unmultiplied(245, 130, 32, 38)),
        "yellow" => Some(Color32::from_rgba_unmultiplied(250, 204, 21, 34)),
        "green" => Some(Color32::from_rgba_unmultiplied(34, 197, 94, 34)),
        "blue" => Some(Color32::from_rgba_unmultiplied(56, 189, 248, 34)),
        "purple" => Some(Color32::from_rgba_unmultiplied(168, 85, 247, 36)),
        _ => None,
    }
}

pub fn pill(ui: &mut egui::Ui, text: &str, color: Color32) {
    let alpha_bg = if ui.visuals().dark_mode { 36 } else { 26 };
    let alpha_stroke = if ui.visuals().dark_mode { 130 } else { 110 };
    egui::Frame::none()
        .fill(Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), alpha_bg))
        .stroke(Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), alpha_stroke)))
        .rounding(Rounding::same(5.0))
        .inner_margin(egui::Margin::symmetric(6.0, 2.0))
        .show(ui, |ui| {
            ui.label(egui::RichText::new(text).color(color).size(11.5).strong());
        });
}

/// Compact table pill for HTTP methods, status codes, MIME types, and sources.
pub fn mini_badge(ui: &mut egui::Ui, text: &str, color: Color32) {
    let alpha_bg = if ui.visuals().dark_mode { 34 } else { 24 };
    egui::Frame::none()
        .fill(Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), alpha_bg))
        .rounding(Rounding::same(4.0))
        .inner_margin(egui::Margin::symmetric(5.0, 1.0))
        .show(ui, |ui| {
            ui.label(egui::RichText::new(text).color(color).size(11.0).monospace().strong());
        });
}

/// Interactive toggleable filter chip with active accent styling.
pub fn filter_chip(ui: &mut egui::Ui, label: &str, active: bool, color: Color32) -> egui::Response {
    let dark = ui.visuals().dark_mode;
    let fill = if active {
        Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), if dark { 48 } else { 32 })
    } else {
        ui.visuals().widgets.inactive.bg_fill
    };
    let stroke = if active {
        Stroke::new(1.0_f32, color)
    } else {
        Stroke::new(1.0_f32, ui.visuals().widgets.noninteractive.bg_stroke.color)
    };
    let txt_col = if active { color } else { ui.visuals().text_color() };
    let btn = egui::Button::new(egui::RichText::new(label).size(11.5).color(txt_col).strong())
        .fill(fill)
        .stroke(stroke)
        .rounding(Rounding::same(12.0))
        .min_size(egui::vec2(0.0, 22.0));
    ui.add(btn)
}

/// Clickable status/action pill (e.g. for status bar shortcuts or inspector actions).
pub fn clickable_pill(ui: &mut egui::Ui, text: &str, color: Color32, tooltip: &str) -> egui::Response {
    let dark = ui.visuals().dark_mode;
    let fill = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), if dark { 34 } else { 24 });
    let stroke = Stroke::new(
        1.0_f32,
        Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), if dark { 120 } else { 100 }),
    );
    let resp = ui.add(
        egui::Button::new(egui::RichText::new(text).size(11.0).color(color).strong())
            .fill(fill)
            .stroke(stroke)
            .rounding(Rounding::same(6.0))
            .min_size(egui::vec2(0.0, 20.0)),
    );
    if tooltip.is_empty() {
        resp
    } else {
        resp.on_hover_text(tooltip)
    }
}

/// Elevated subtle card container for structured inspector views, setup dialogs, and summaries.
pub fn section_card(ui: &egui::Ui) -> egui::Frame {
    egui::Frame::none()
        .fill(ui.visuals().window_fill)
        .stroke(Stroke::new(1.0_f32, ui.visuals().widgets.noninteractive.bg_stroke.color))
        .rounding(Rounding::same(8.0))
        .inner_margin(egui::Margin::symmetric(12.0, 10.0))
}
