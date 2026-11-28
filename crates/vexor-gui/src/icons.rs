//! Custom vector Vexor logo, window icon generator, and crisp vector UI icons.

use egui::{pos2, vec2, Align2, Color32, FontId, Painter, Rect, Rounding, Sense, Stroke, Ui, Vec2};

#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Icon {
    Proxy,
    Repeater,
    Intruder,
    Browsers,
    Findings,
    Decoder,
    Comparer,
    Settings,
    Project,
    Intercept,
    Play,
    Stop,
    Plus,
    Search,
    Sun,
    Moon,
    Palette,
    Copy,
    Trash,
    ArrowRight,
    Globe,
    Shield,
    Sparkles,
    History,
    SiteMap,
    Replace,
}

/// Paints the custom Vexor geometric prism-shield "V" logo.
pub fn draw_logo(ui: &mut Ui, size: f32) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(vec2(size, size), Sense::hover());
    let p = ui.painter();

    // Rich warm amber -> coral rounded emblem background
    let bg_dark = Color32::from_rgb(20, 22, 31);
    let accent_top = Color32::from_rgb(255, 149, 46);
    let accent_bot = Color32::from_rgb(225, 72, 24);
    let highlight = Color32::from_rgb(255, 214, 138);

    p.rect_filled(rect, Rounding::same(size * 0.24), bg_dark);
    p.rect_stroke(rect, Rounding::same(size * 0.24), Stroke::new(1.2_f32, accent_top));

    let c = rect.center();
    let r = size * 0.36;

    // Outer geometric V-prism (left wing + right wing + subtle top glow)
    let left_top = pos2(c.x - r * 0.92, c.y - r * 0.72);
    let left_inner = pos2(c.x - r * 0.36, c.y - r * 0.72);
    let right_top = pos2(c.x + r * 0.92, c.y - r * 0.72);
    let right_inner = pos2(c.x + r * 0.36, c.y - r * 0.72);
    let tip = pos2(c.x, c.y + r * 0.95);
    let inner_tip = pos2(c.x, c.y + r * 0.12);

    // Left facet (bright amber-orange)
    p.add(egui::Shape::convex_polygon(
        vec![left_top, left_inner, inner_tip, tip],
        accent_top,
        Stroke::NONE,
    ));
    // Right facet (deep coral-orange)
    p.add(egui::Shape::convex_polygon(
        vec![right_inner, right_top, tip, inner_tip],
        accent_bot,
        Stroke::NONE,
    ));
    // Small glowing center diamond (intercept prism)
    let d = r * 0.24;
    p.add(egui::Shape::convex_polygon(
        vec![
            pos2(c.x, c.y - r * 0.78),
            pos2(c.x + d, c.y - r * 0.48),
            pos2(c.x, c.y - r * 0.18),
            pos2(c.x - d, c.y - r * 0.48),
        ],
        highlight,
        Stroke::NONE,
    ));

    resp
}

/// Generates a 64x64 RGBA window icon matching the Vexor logo for macOS/Linux/Windows.
pub fn window_icon() -> egui::IconData {
    let w = 64usize;
    let h = 64usize;
    let mut rgba = vec![0u8; w * h * 4];

    for y in 0..h {
        for x in 0..w {
            let fx = (x as f32 + 0.5) / w as f32;
            let fy = (y as f32 + 0.5) / h as f32;

            // Rounded square SDF
            let dx = (fx - 0.5).abs() - 0.34;
            let dy = (fy - 0.5).abs() - 0.34;
            let dist = (dx.max(0.0).hypot(dy.max(0.0))) + dx.max(dy).min(0.0) - 0.14;
            if dist > 0.0 {
                continue;
            }

            let mut col = [20u8, 22u8, 31u8, 255u8];

            // Border glow
            if dist > -0.032 {
                col = [245, 130, 32, 255];
            } else {
                // V shape check
                let vx = fx - 0.5;
                let vy = fy - 0.24;
                if vy >= 0.0 && vy <= 0.58 {
                    let outer_x = 0.33 * (1.0 - vy / 0.58);
                    let inner_x = 0.14 * (1.0 - (vy / 0.36).min(1.0));
                    let ax = vx.abs();
                    if ax <= outer_x && ax >= inner_x {
                        col = if vx < 0.0 { [255, 149, 46, 255] } else { [225, 72, 24, 255] };
                    }
                }
                // Center diamond
                let ddist = (fx - 0.5).abs() + (fy - 0.33).abs();
                if ddist < 0.085 {
                    col = [255, 214, 138, 255];
                }
            }

            let idx = (y * w + x) * 4;
            rgba[idx..idx + 4].copy_from_slice(&col);
        }
    }

    egui::IconData {
        rgba,
        width: w as u32,
        height: h as u32,
    }
}

/// Paints a crisp vector icon centered inside `rect`.
pub fn paint_icon(p: &Painter, rect: Rect, icon: Icon, color: Color32) {
    let c = rect.center();
    let s = rect.width().min(rect.height()) * 0.5;
    let stroke = Stroke::new(1.5_f32, color);
    let thin = Stroke::new(1.25_f32, color);

    match icon {
        Icon::Proxy => {
            // Bidirectional intercept arrows
            let y1 = c.y - s * 0.32;
            let y2 = c.y + s * 0.32;
            p.line_segment([pos2(c.x - s * 0.7, y1), pos2(c.x + s * 0.7, y1)], stroke);
            p.line_segment([pos2(c.x + s * 0.35, y1 - s * 0.28), pos2(c.x + s * 0.7, y1)], stroke);
            p.line_segment([pos2(c.x + s * 0.35, y1 + s * 0.28), pos2(c.x + s * 0.7, y1)], stroke);

            p.line_segment([pos2(c.x + s * 0.7, y2), pos2(c.x - s * 0.7, y2)], stroke);
            p.line_segment([pos2(c.x - s * 0.35, y2 - s * 0.28), pos2(c.x - s * 0.7, y2)], stroke);
            p.line_segment([pos2(c.x - s * 0.35, y2 + s * 0.28), pos2(c.x - s * 0.7, y2)], stroke);
        }
        Icon::Repeater => {
            // Circular replay arc + arrowhead
            let r = s * 0.62;
            let steps = 14;
            let mut pts = Vec::with_capacity(steps);
            for i in 0..steps {
                let a = -std::f32::consts::FRAC_PI_4 + (i as f32 / (steps - 1) as f32) * (std::f32::consts::TAU * 0.78);
                pts.push(pos2(c.x + r * a.cos(), c.y + r * a.sin()));
            }
            p.add(egui::Shape::line(pts, stroke));
            let tip = pos2(c.x + r * 0.72, c.y - r * 0.68);
            p.line_segment([tip, pos2(tip.x - s * 0.36, tip.y - s * 0.04)], stroke);
            p.line_segment([tip, pos2(tip.x + s * 0.06, tip.y + s * 0.36)], stroke);
        }
        Icon::Intruder => {
            // Target crosshair
            p.circle_stroke(c, s * 0.56, stroke);
            p.circle_filled(c, s * 0.16, color);
            p.line_segment([pos2(c.x, c.y - s * 0.85), pos2(c.x, c.y - s * 0.36)], thin);
            p.line_segment([pos2(c.x, c.y + s * 0.36), pos2(c.x, c.y + s * 0.85)], thin);
            p.line_segment([pos2(c.x - s * 0.85, c.y), pos2(c.x - s * 0.36, c.y)], thin);
            p.line_segment([pos2(c.x + s * 0.36, c.y), pos2(c.x + s * 0.85, c.y)], thin);
        }
        Icon::Browsers | Icon::Globe => {
            // Globe
            let r = s * 0.7;
            p.circle_stroke(c, r, stroke);
            p.line_segment([pos2(c.x - r, c.y), pos2(c.x + r, c.y)], thin);
            p.line_segment([pos2(c.x, c.y - r), pos2(c.x, c.y + r)], thin);
            p.circle_stroke(c, r * 0.45, Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 140)));
        }
        Icon::Findings => {
            // Report flag
            let x = c.x - s * 0.45;
            p.line_segment([pos2(x, c.y - s * 0.75), pos2(x, c.y + s * 0.75)], stroke);
            p.add(egui::Shape::closed_line(
                vec![
                    pos2(x, c.y - s * 0.7),
                    pos2(c.x + s * 0.65, c.y - s * 0.35),
                    pos2(x, c.y + s * 0.08),
                ],
                stroke,
            ));
        }
        Icon::Decoder => {
            // Code brackets < / >
            p.line_segment([pos2(c.x - s * 0.32, c.y - s * 0.42), pos2(c.x - s * 0.72, c.y)], stroke);
            p.line_segment([pos2(c.x - s * 0.72, c.y), pos2(c.x - s * 0.32, c.y + s * 0.42)], stroke);
            p.line_segment([pos2(c.x + s * 0.32, c.y - s * 0.42), pos2(c.x + s * 0.72, c.y)], stroke);
            p.line_segment([pos2(c.x + s * 0.72, c.y), pos2(c.x + s * 0.32, c.y + s * 0.42)], stroke);
            p.line_segment([pos2(c.x + s * 0.12, c.y - s * 0.5), pos2(c.x - s * 0.12, c.y + s * 0.5)], thin);
        }
        Icon::Comparer => {
            // Split diff panes
            let box_r = Rect::from_center_size(c, vec2(s * 1.45, s * 1.25));
            p.rect_stroke(box_r, Rounding::same(2.0), stroke);
            p.line_segment([pos2(c.x, box_r.min.y), pos2(c.x, box_r.max.y)], thin);
            p.line_segment([pos2(box_r.min.x + 2.5, c.y - 2.0), pos2(c.x - 2.5, c.y - 2.0)], thin);
            p.line_segment([pos2(c.x + 2.5, c.y + 2.0), pos2(box_r.max.x - 2.5, c.y + 2.0)], thin);
        }
        Icon::Settings => {
            // Gear
            p.circle_stroke(c, s * 0.34, stroke);
            for i in 0..6 {
                let a = i as f32 * (std::f32::consts::TAU / 6.0);
                p.line_segment(
                    [
                        pos2(c.x + s * 0.42 * a.cos(), c.y + s * 0.42 * a.sin()),
                        pos2(c.x + s * 0.76 * a.cos(), c.y + s * 0.76 * a.sin()),
                    ],
                    stroke,
                );
            }
        }
        Icon::Project => {
            // Folder
            let r = Rect::from_center_size(c, vec2(s * 1.45, s * 1.1));
            p.rect_stroke(r, Rounding::same(2.0), stroke);
            p.line_segment([pos2(r.min.x, r.min.y - 2.0), pos2(r.min.x + s * 0.6, r.min.y - 2.0)], stroke);
        }
        Icon::Intercept => {
            // Pause bars / shield
            p.line_segment([pos2(c.x - s * 0.28, c.y - s * 0.55), pos2(c.x - s * 0.28, c.y + s * 0.55)], Stroke::new(2.2_f32, color));
            p.line_segment([pos2(c.x + s * 0.28, c.y - s * 0.55), pos2(c.x + s * 0.28, c.y + s * 0.55)], Stroke::new(2.2_f32, color));
        }
        Icon::Play => {
            p.add(egui::Shape::convex_polygon(
                vec![
                    pos2(c.x - s * 0.35, c.y - s * 0.55),
                    pos2(c.x + s * 0.6, c.y),
                    pos2(c.x - s * 0.35, c.y + s * 0.55),
                ],
                color,
                Stroke::NONE,
            ));
        }
        Icon::Stop => {
            p.rect_filled(Rect::from_center_size(c, vec2(s * 0.95, s * 0.95)), Rounding::same(2.0), color);
        }
        Icon::Plus => {
            p.line_segment([pos2(c.x - s * 0.55, c.y), pos2(c.x + s * 0.55, c.y)], stroke);
            p.line_segment([pos2(c.x, c.y - s * 0.55), pos2(c.x, c.y + s * 0.55)], stroke);
        }
        Icon::Search => {
            let oc = pos2(c.x - s * 0.14, c.y - s * 0.14);
            p.circle_stroke(oc, s * 0.45, stroke);
            p.line_segment([pos2(oc.x + s * 0.32, oc.y + s * 0.32), pos2(c.x + s * 0.65, c.y + s * 0.65)], stroke);
        }
        Icon::Sun => {
            p.circle_stroke(c, s * 0.34, stroke);
            for i in 0..8 {
                let a = i as f32 * (std::f32::consts::TAU / 8.0);
                p.line_segment(
                    [
                        pos2(c.x + s * 0.54 * a.cos(), c.y + s * 0.54 * a.sin()),
                        pos2(c.x + s * 0.78 * a.cos(), c.y + s * 0.78 * a.sin()),
                    ],
                    thin,
                );
            }
        }
        Icon::Moon => {
            p.circle_stroke(c, s * 0.56, stroke);
            p.circle_filled(pos2(c.x + s * 0.22, c.y - s * 0.18), s * 0.34, Color32::TRANSPARENT);
            p.line_segment([pos2(c.x + s * 0.12, c.y - s * 0.48), pos2(c.x + s * 0.12, c.y + s * 0.48)], thin);
        }
        Icon::Palette => {
            p.circle_stroke(c, s * 0.65, stroke);
            p.circle_filled(pos2(c.x - s * 0.22, c.y - s * 0.18), s * 0.14, color);
            p.circle_filled(pos2(c.x + s * 0.22, c.y - s * 0.18), s * 0.14, color);
            p.circle_filled(pos2(c.x, c.y + s * 0.24), s * 0.14, color);
        }
        Icon::Copy => {
            let r1 = Rect::from_center_size(pos2(c.x - s * 0.14, c.y - s * 0.14), vec2(s * 0.85, s * 0.95));
            let r2 = Rect::from_center_size(pos2(c.x + s * 0.18, c.y + s * 0.18), vec2(s * 0.85, s * 0.95));
            p.rect_stroke(r1, Rounding::same(1.5), thin);
            p.rect_stroke(r2, Rounding::same(1.5), stroke);
        }
        Icon::Trash => {
            p.line_segment([pos2(c.x - s * 0.55, c.y - s * 0.4), pos2(c.x + s * 0.55, c.y - s * 0.4)], stroke);
            p.rect_stroke(Rect::from_center_size(pos2(c.x, c.y + s * 0.12), vec2(s * 0.85, s * 0.95)), Rounding::same(1.5), thin);
        }
        Icon::ArrowRight => {
            p.line_segment([pos2(c.x - s * 0.55, c.y), pos2(c.x + s * 0.55, c.y)], stroke);
            p.line_segment([pos2(c.x + s * 0.15, c.y - s * 0.4), pos2(c.x + s * 0.55, c.y)], stroke);
            p.line_segment([pos2(c.x + s * 0.15, c.y + s * 0.4), pos2(c.x + s * 0.55, c.y)], stroke);
        }
        Icon::Shield => {
            p.add(egui::Shape::closed_line(
                vec![
                    pos2(c.x, c.y - s * 0.72),
                    pos2(c.x + s * 0.6, c.y - s * 0.42),
                    pos2(c.x + s * 0.5, c.y + s * 0.25),
                    pos2(c.x, c.y + s * 0.75),
                    pos2(c.x - s * 0.5, c.y + s * 0.25),
                    pos2(c.x - s * 0.6, c.y - s * 0.42),
                ],
                stroke,
            ));
        }
        Icon::Sparkles => {
            p.line_segment([pos2(c.x, c.y - s * 0.7), pos2(c.x, c.y + s * 0.7)], stroke);
            p.line_segment([pos2(c.x - s * 0.7, c.y), pos2(c.x + s * 0.7, c.y)], stroke);
            p.circle_filled(c, s * 0.18, color);
        }
        Icon::History => {
            p.circle_stroke(c, s * 0.64, stroke);
            p.line_segment([c, pos2(c.x, c.y - s * 0.36)], stroke);
            p.line_segment([c, pos2(c.x + s * 0.32, c.y + s * 0.14)], stroke);
        }
        Icon::SiteMap => {
            let top = pos2(c.x, c.y - s * 0.55);
            let bl = pos2(c.x - s * 0.52, c.y + s * 0.5);
            let br = pos2(c.x + s * 0.52, c.y + s * 0.5);
            p.line_segment([top, pos2(c.x, c.y)], thin);
            p.line_segment([pos2(bl.x, c.y), pos2(br.x, c.y)], thin);
            p.line_segment([pos2(bl.x, c.y), bl], thin);
            p.line_segment([pos2(br.x, c.y), br], thin);
            p.circle_filled(top, s * 0.18, color);
            p.circle_filled(bl, s * 0.18, color);
            p.circle_filled(br, s * 0.18, color);
        }
        Icon::Replace => {
            p.line_segment([pos2(c.x - s * 0.6, c.y - s * 0.3), pos2(c.x + s * 0.6, c.y - s * 0.3)], stroke);
            p.line_segment([pos2(c.x - s * 0.6, c.y + s * 0.3), pos2(c.x + s * 0.6, c.y + s * 0.3)], stroke);
            p.circle_filled(pos2(c.x - s * 0.18, c.y - s * 0.3), s * 0.18, color);
            p.circle_filled(pos2(c.x + s * 0.22, c.y + s * 0.3), s * 0.18, color);
        }
    }
}

/// Renders an inline icon-only square widget.
pub fn inline_icon(ui: &mut Ui, icon: Icon, size: f32, color: Color32) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(vec2(size, size), Sense::hover());
    paint_icon(ui.painter(), rect, icon, color);
    resp
}

/// Renders a sleek Burp/Caido navigation tab with vector icon, label, optional badge, and active underline.
pub fn icon_nav_tab(
    ui: &mut Ui,
    selected: bool,
    icon: Icon,
    label: &str,
    badge: Option<(&str, Color32)>,
    tooltip: &str,
) -> bool {
    let accent = crate::theme::accent(ui);
    let text_col = if selected { accent } else { ui.visuals().text_color() };
    let icon_col = if selected { accent } else { ui.visuals().weak_text_color() };

    let font = FontId::proportional(13.0);
    let label_galley = ui.painter().layout_no_wrap(label.to_string(), font.clone(), text_col);
    let badge_galley = badge.map(|(txt, col)| {
        (
            ui.painter().layout_no_wrap(txt.to_string(), FontId::proportional(10.5), col),
            col,
        )
    });

    let icon_sz = 14.0;
    let pad_x = 10.0;
    let gap = 6.0;
    let mut width = pad_x * 2.0 + icon_sz + gap + label_galley.size().x;
    if let Some((bg, _)) = &badge_galley {
        width += gap + bg.size().x + 10.0;
    }
    let height = 30.0;

    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, height), Sense::click());
    let hovered = resp.hovered();

    let bg_fill = if selected {
        Color32::from_rgba_unmultiplied(accent.r(), accent.g(), accent.b(), 24)
    } else if hovered {
        ui.visuals().widgets.hovered.bg_fill
    } else {
        Color32::TRANSPARENT
    };

    let p = ui.painter();
    p.rect_filled(rect, Rounding::same(6.0), bg_fill);

    // Bottom Burp-style accent underline on active tab
    if selected {
        let underline = Rect::from_min_max(
            pos2(rect.min.x + 6.0, rect.max.y - 2.5),
            pos2(rect.max.x - 6.0, rect.max.y),
        );
        p.rect_filled(underline, Rounding::same(1.5), accent);
    }

    let mut x = rect.min.x + pad_x;
    let cy = rect.center().y;
    let icon_rect = Rect::from_center_size(pos2(x + icon_sz * 0.5, cy), vec2(icon_sz, icon_sz));
    paint_icon(p, icon_rect, icon, icon_col);
    x += icon_sz + gap;

    p.galley(pos2(x, cy - label_galley.size().y * 0.5), label_galley, text_col);
    x += width - pad_x - x;

    if let Some((bg, bcol)) = badge_galley {
        let bw = bg.size().x + 10.0;
        let bh = 17.0;
        let brect = Rect::from_min_size(pos2(rect.max.x - pad_x - bw, cy - bh * 0.5), vec2(bw, bh));
        p.rect_filled(
            brect,
            Rounding::same(8.5),
            Color32::from_rgba_unmultiplied(bcol.r(), bcol.g(), bcol.b(), 34),
        );
        p.rect_stroke(
            brect,
            Rounding::same(8.5),
            Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(bcol.r(), bcol.g(), bcol.b(), 120)),
        );
        p.text(brect.center(), Align2::CENTER_CENTER, bg.text(), FontId::proportional(10.5), bcol);
    }
    let _ = x;

    resp.on_hover_text(tooltip).clicked()
}
