//! Burp/Caido-inspired light, dark, and custom visual themes.

use std::path::Path;

use egui::{Color32, Context, FontFamily, FontId, Rounding, Stroke, Style, TextStyle, Visuals};
use serde::{Deserialize, Serialize};
use vexor_core::model::Severity;

pub const BG_DARK: Color32 = Color32::from_rgb(13, 15, 20);
pub const ACCENT_CYAN: Color32 = Color32::from_rgb(56, 189, 248);
pub const GREEN: Color32 = Color32::from_rgb(34, 197, 94);
pub const AMBER: Color32 = Color32::from_rgb(245, 158, 11);
pub const RED: Color32 = Color32::from_rgb(239, 68, 68);
pub const PURPLE: Color32 = Color32::from_rgb(168, 85, 247);
pub const TEXT_MUTED: Color32 = Color32::from_rgb(142, 152, 173);

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ThemePreset {
    Light,
    Dark,
    Custom,
}

impl ThemePreset {
    pub fn label(self) -> &'static str {
        match self {
            Self::Light => "Light",
            Self::Dark => "Dark",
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
            accent: [216, 88, 22],
            background: [246, 248, 252],
            panel: [255, 255, 255],
            text: [23, 29, 40],
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct ThemeSettings {
    pub preset: ThemePreset,
    pub custom: CustomTheme,
}

impl Default for ThemeSettings {
    fn default() -> Self {
        Self { preset: ThemePreset::Light, custom: CustomTheme::default() }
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

pub fn nav_tab(ui: &mut egui::Ui, selected: bool, label: impl Into<String>, tooltip: &str) -> bool {
    let accent = accent(ui);
    let fill = if selected {
        Color32::from_rgba_unmultiplied(accent.r(), accent.g(), accent.b(), 30)
    } else {
        Color32::TRANSPARENT
    };
    let stroke = if selected {
        Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(accent.r(), accent.g(), accent.b(), 150))
    } else {
        Stroke::new(1.0_f32, Color32::TRANSPARENT)
    };
    let text = if selected { accent } else { ui.visuals().text_color() };
    ui.add(
        egui::Button::new(egui::RichText::new(label).color(text).strong())
            .fill(fill)
            .stroke(stroke)
            .min_size(egui::vec2(0.0, 28.0)),
    )
    .on_hover_text(tooltip)
    .clicked()
}

pub fn apply_theme(ctx: &Context, settings: &ThemeSettings) {
    let custom = CustomTheme::default();
    let (dark, palette) = match settings.preset {
        ThemePreset::Light => (false, custom),
        ThemePreset::Dark => (
            true,
            CustomTheme {
                accent: [247, 146, 55],
                background: [14, 16, 22],
                panel: [20, 23, 30],
                text: [232, 236, 245],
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
    let border = if dark { Color32::from_rgb(45, 51, 66) } else { Color32::from_rgb(220, 225, 234) };
    let code = if dark { Color32::from_rgb(16, 19, 26) } else { Color32::from_rgb(240, 243, 248) };
    let widget = if dark { Color32::from_rgb(28, 32, 43) } else { Color32::from_rgb(248, 250, 253) };
    let hovered = if dark { Color32::from_rgb(39, 45, 60) } else { Color32::from_rgb(235, 239, 246) };
    let striped = if dark { Color32::from_rgb(24, 27, 36) } else { Color32::from_rgb(249, 250, 253) };

    let mut style: Style = (*ctx.style()).clone();
    let mut visuals = if dark { Visuals::dark() } else { Visuals::light() };
    visuals.dark_mode = dark;
    visuals.panel_fill = background;
    visuals.window_fill = panel;
    visuals.extreme_bg_color = code;
    visuals.faint_bg_color = striped;
    visuals.hyperlink_color = accent;
    visuals.selection.bg_fill = Color32::from_rgba_unmultiplied(accent.r(), accent.g(), accent.b(), 55);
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
    visuals.window_stroke = Stroke::new(1.0_f32, border);

    style.visuals = visuals;
    style.spacing.item_spacing = egui::vec2(8.0, 6.0);
    style.spacing.button_padding = egui::vec2(11.0, 5.5);
    style.spacing.menu_margin = egui::Margin::same(6.0);
    style.text_styles.insert(TextStyle::Body, FontId::new(13.0, FontFamily::Proportional));
    style.text_styles.insert(TextStyle::Button, FontId::new(12.5, FontFamily::Proportional));
    style.text_styles.insert(TextStyle::Small, FontId::new(11.0, FontFamily::Proportional));
    style.text_styles.insert(TextStyle::Monospace, FontId::new(12.5, FontFamily::Monospace));
    style.text_styles.insert(TextStyle::Heading, FontId::new(17.0, FontFamily::Proportional));
    ctx.set_style(style);
}

pub fn color_picker(ui: &mut egui::Ui, label: &str, value: &mut [u8; 3]) -> bool {
    ui.horizontal(|ui| {
        ui.label(label);
        ui.color_edit_button_srgb(value).changed()
    })
    .inner
}

pub fn method_color(method: &str) -> Color32 {
    match method {
        "GET" => Color32::from_rgb(96, 165, 250),
        "POST" => GREEN,
        "PUT" | "PATCH" => AMBER,
        "DELETE" => RED,
        "OPTIONS" | "HEAD" => PURPLE,
        _ => TEXT_MUTED,
    }
}

pub fn status_color(status: Option<u16>) -> Color32 {
    match status {
        Some(200..=299) => GREEN,
        Some(300..=399) => ACCENT_CYAN,
        Some(400..=499) => AMBER,
        Some(500..=599) => RED,
        Some(_) => TEXT_MUTED,
        None => TEXT_MUTED,
    }
}

pub fn severity_color(sev: Severity) -> Color32 {
    match sev {
        Severity::Critical => Color32::from_rgb(244, 63, 94),
        Severity::High => RED,
        Severity::Medium => AMBER,
        Severity::Low => Color32::from_rgb(250, 204, 21),
        Severity::Info => ACCENT_CYAN,
    }
}

pub fn highlight_bg(name: Option<&str>) -> Option<Color32> {
    match name? {
        "red" => Some(Color32::from_rgba_unmultiplied(239, 68, 68, 42)),
        "orange" => Some(Color32::from_rgba_unmultiplied(245, 130, 32, 42)),
        "yellow" => Some(Color32::from_rgba_unmultiplied(250, 204, 21, 36)),
        "green" => Some(Color32::from_rgba_unmultiplied(34, 197, 94, 40)),
        "blue" => Some(Color32::from_rgba_unmultiplied(56, 189, 248, 40)),
        "purple" => Some(Color32::from_rgba_unmultiplied(168, 85, 247, 42)),
        _ => None,
    }
}

pub fn pill(ui: &mut egui::Ui, text: &str, color: Color32) {
    egui::Frame::none()
        .fill(Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 36))
        .stroke(Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 140)))
        .rounding(Rounding::same(4.0))
        .inner_margin(egui::Margin::symmetric(6.0, 2.0))
        .show(ui, |ui| {
            ui.label(egui::RichText::new(text).color(color).size(11.5).strong());
        });
}
