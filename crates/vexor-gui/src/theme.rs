//! Dark Burp/Caido-inspired visual palette, badges, and color helpers.

use egui::{Color32, Context, FontFamily, FontId, Rounding, Stroke, Style, TextStyle, Visuals};
use vexor_core::model::Severity;

pub const BG_DARK: Color32 = Color32::from_rgb(13, 15, 20);
pub const BG_PANEL: Color32 = Color32::from_rgb(20, 23, 31);
pub const BG_ELEVATED: Color32 = Color32::from_rgb(28, 32, 43);
pub const BG_CODE: Color32 = Color32::from_rgb(15, 17, 24);
pub const BORDER: Color32 = Color32::from_rgb(44, 50, 66);
pub const ACCENT: Color32 = Color32::from_rgb(245, 130, 32); // Burp/Vexor warm orange
pub const ACCENT_CYAN: Color32 = Color32::from_rgb(56, 189, 248);
pub const GREEN: Color32 = Color32::from_rgb(34, 197, 94);
pub const AMBER: Color32 = Color32::from_rgb(245, 158, 11);
pub const RED: Color32 = Color32::from_rgb(239, 68, 68);
pub const PURPLE: Color32 = Color32::from_rgb(168, 85, 247);
pub const TEXT_MUTED: Color32 = Color32::from_rgb(142, 152, 173);

pub fn apply_theme(ctx: &Context) {
    let mut style: Style = (*ctx.style()).clone();
    let mut visuals = Visuals::dark();

    visuals.panel_fill = BG_PANEL;
    visuals.window_fill = BG_PANEL;
    visuals.extreme_bg_color = BG_CODE;
    visuals.faint_bg_color = Color32::from_rgb(24, 28, 38);
    visuals.selection.bg_fill = Color32::from_rgba_unmultiplied(245, 130, 32, 65);
    visuals.selection.stroke = Stroke::new(1.0_f32, ACCENT);
    visuals.widgets.noninteractive.bg_fill = BG_PANEL;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, BORDER);
    visuals.widgets.inactive.bg_fill = BG_ELEVATED;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, BORDER);
    visuals.widgets.inactive.rounding = Rounding::same(5.0);
    visuals.widgets.hovered.bg_fill = Color32::from_rgb(38, 44, 59);
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, ACCENT);
    visuals.widgets.hovered.rounding = Rounding::same(5.0);
    visuals.widgets.active.bg_fill = ACCENT;
    visuals.widgets.active.fg_stroke = Stroke::new(1.5_f32, Color32::BLACK);
    visuals.widgets.active.rounding = Rounding::same(5.0);
    visuals.window_rounding = Rounding::same(8.0);

    style.visuals = visuals;
    style.spacing.item_spacing = egui::vec2(7.0, 5.0);
    style.spacing.button_padding = egui::vec2(9.0, 4.0);
    style.text_styles.insert(TextStyle::Body, FontId::new(13.0, FontFamily::Proportional));
    style.text_styles.insert(TextStyle::Button, FontId::new(12.5, FontFamily::Proportional));
    style.text_styles.insert(TextStyle::Small, FontId::new(11.0, FontFamily::Proportional));
    style.text_styles.insert(TextStyle::Monospace, FontId::new(12.5, FontFamily::Monospace));
    style.text_styles.insert(TextStyle::Heading, FontId::new(16.0, FontFamily::Proportional));

    ctx.set_style(style);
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
