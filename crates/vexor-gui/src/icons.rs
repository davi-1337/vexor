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
    Pause,
    Refresh,
    ChevronLeft,
    ChevronRight,
    ChevronUp,
    Close,
    Save,
    Send,
    Lock,
    Unlock,
}

/// Paints a clean, minimalist geometric "V" Vexor logo mark.
pub fn draw_logo(ui: &mut Ui, size: f32) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(vec2(size, size), Sense::hover());
    let p = ui.painter();

    let accent = crate::theme::accent(ui);
    let radius = Rounding::same(size * 0.26);

    // Clean solid accent squircle with subtle top sheen
    p.rect_filled(rect, radius, accent);
    let sheen = Rect::from_min_max(rect.min, pos2(rect.max.x, rect.min.y + rect.height() * 0.45));
    p.rect_filled(sheen, radius, Color32::from_rgba_unmultiplied(255, 255, 255, 26));

    // Crisp minimalist geometric white "V" mark
    let c = rect.center();
    let w = size * 0.26;
    let h = size * 0.23;
    let stroke_w = (size * 0.13).max(2.2);
    let left = pos2(c.x - w, c.y - h);
    let tip = pos2(c.x, c.y + h + size * 0.04);
    let right = pos2(c.x + w, c.y - h);

    let v_stroke = Stroke::new(stroke_w, Color32::WHITE);
    p.line_segment([left, tip], v_stroke);
    p.line_segment([tip, right], v_stroke);
    // Clean rounded joints
    let cap_r = stroke_w * 0.5;
    p.circle_filled(left, cap_r, Color32::WHITE);
    p.circle_filled(tip, cap_r, Color32::WHITE);
    p.circle_filled(right, cap_r, Color32::WHITE);

    resp
}

/// Generates a crisp 64x64 RGBA window icon matching the minimalist Vexor logo.
pub fn window_icon() -> egui::IconData {
    let w = 64usize;
    let h = 64usize;
    let mut rgba = vec![0u8; w * h * 4];

    let dist_seg = |px: f32, py: f32, ax: f32, ay: f32, bx: f32, by: f32| -> f32 {
        let vx = bx - ax;
        let vy = by - ay;
        let wx = px - ax;
        let wy = py - ay;
        let len2 = vx * vx + vy * vy;
        let t = if len2 > 0.0 { ((wx * vx + wy * vy) / len2).clamp(0.0, 1.0) } else { 0.0 };
        let cx = ax + t * vx;
        let cy = ay + t * vy;
        (px - cx).hypot(py - cy)
    };

    for y in 0..h {
        for x in 0..w {
            let fx = (x as f32 + 0.5) / w as f32;
            let fy = (y as f32 + 0.5) / h as f32;

            // Rounded squircle SDF
            let dx = (fx - 0.5).abs() - 0.30;
            let dy = (fy - 0.5).abs() - 0.30;
            let dist = dx.max(0.0).hypot(dy.max(0.0)) + dx.max(dy).min(0.0) - 0.18;
            if dist > 0.0 {
                continue;
            }

            // Smooth warm orange vertical gradient
            let r = (245.0 - fy * 22.0) as u8;
            let g = (118.0 - fy * 34.0) as u8;
            let b = (34.0 - fy * 12.0) as u8;
            let mut col = [r, g, b, 255u8];

            // Crisp minimalist white V stroke
            let d1 = dist_seg(fx, fy, 0.25, 0.29, 0.50, 0.74);
            let d2 = dist_seg(fx, fy, 0.50, 0.74, 0.75, 0.29);
            if d1.min(d2) < 0.068 {
                col = [255, 255, 255, 255];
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
        Icon::Pause => {
            let bw = (s * 0.28).max(2.0);
            let bh = s * 1.05;
            p.rect_filled(Rect::from_center_size(pos2(c.x - s * 0.28, c.y), vec2(bw, bh)), Rounding::same(1.2), color);
            p.rect_filled(Rect::from_center_size(pos2(c.x + s * 0.28, c.y), vec2(bw, bh)), Rounding::same(1.2), color);
        }
        Icon::Refresh => {
            let r = s * 0.56;
            let pts: Vec<egui::Pos2> = (0..=14)
                .map(|i| {
                    let a = -0.35 + (i as f32 / 14.0) * (std::f32::consts::TAU * 0.78);
                    pos2(c.x + r * a.cos(), c.y + r * a.sin())
                })
                .collect();
            p.add(egui::Shape::line(pts, stroke));
            let tip = pos2(c.x + r * (-0.35_f32).cos(), c.y + r * (-0.35_f32).sin());
            p.line_segment([tip, pos2(tip.x - s * 0.34, tip.y - s * 0.14)], stroke);
            p.line_segment([tip, pos2(tip.x + s * 0.06, tip.y - s * 0.36)], stroke);
        }
        Icon::ChevronLeft => {
            p.line_segment([pos2(c.x + s * 0.24, c.y - s * 0.5), pos2(c.x - s * 0.28, c.y)], stroke);
            p.line_segment([pos2(c.x - s * 0.28, c.y), pos2(c.x + s * 0.24, c.y + s * 0.5)], stroke);
        }
        Icon::ChevronRight => {
            p.line_segment([pos2(c.x - s * 0.24, c.y - s * 0.5), pos2(c.x + s * 0.28, c.y)], stroke);
            p.line_segment([pos2(c.x + s * 0.28, c.y), pos2(c.x - s * 0.24, c.y + s * 0.5)], stroke);
        }
        Icon::ChevronUp => {
            p.line_segment([pos2(c.x - s * 0.48, c.y + s * 0.22), pos2(c.x, c.y - s * 0.28)], stroke);
            p.line_segment([pos2(c.x, c.y - s * 0.28), pos2(c.x + s * 0.48, c.y + s * 0.22)], stroke);
        }
        Icon::Close => {
            p.line_segment([pos2(c.x - s * 0.45, c.y - s * 0.45), pos2(c.x + s * 0.45, c.y + s * 0.45)], stroke);
            p.line_segment([pos2(c.x + s * 0.45, c.y - s * 0.45), pos2(c.x - s * 0.45, c.y + s * 0.45)], stroke);
        }
        Icon::Save => {
            let outer = Rect::from_center_size(c, vec2(s * 1.25, s * 1.25));
            p.rect_stroke(outer, Rounding::same(2.0), stroke);
            let top = Rect::from_min_max(pos2(outer.min.x + s * 0.28, outer.min.y), pos2(outer.max.x - s * 0.28, outer.min.y + s * 0.45));
            p.rect_stroke(top, Rounding::same(1.0), thin);
            let bot = Rect::from_min_max(pos2(outer.min.x + s * 0.24, outer.max.y - s * 0.48), pos2(outer.max.x - s * 0.24, outer.max.y));
            p.rect_stroke(bot, Rounding::same(1.0), thin);
        }
        Icon::Send => {
            let tip = pos2(c.x + s * 0.65, c.y);
            let top = pos2(c.x - s * 0.55, c.y - s * 0.52);
            let bot = pos2(c.x - s * 0.55, c.y + s * 0.52);
            let mid = pos2(c.x - s * 0.22, c.y);
            p.add(egui::Shape::closed_line(vec![top, tip, bot, mid], stroke));
            p.line_segment([mid, tip], thin);
        }
        Icon::Lock => {
            let body = Rect::from_center_size(pos2(c.x, c.y + s * 0.24), vec2(s * 1.05, s * 0.78));
            p.rect_stroke(body, Rounding::same(2.0), stroke);
            p.line_segment([pos2(c.x - s * 0.28, c.y - s * 0.15), pos2(c.x - s * 0.28, c.y - s * 0.45)], stroke);
            p.line_segment([pos2(c.x + s * 0.28, c.y - s * 0.15), pos2(c.x + s * 0.28, c.y - s * 0.45)], stroke);
            p.line_segment([pos2(c.x - s * 0.28, c.y - s * 0.45), pos2(c.x + s * 0.28, c.y - s * 0.45)], stroke);
        }
        Icon::Unlock => {
            let body = Rect::from_center_size(pos2(c.x, c.y + s * 0.24), vec2(s * 1.05, s * 0.78));
            p.rect_stroke(body, Rounding::same(2.0), stroke);
            p.line_segment([pos2(c.x - s * 0.28, c.y - s * 0.15), pos2(c.x - s * 0.28, c.y - s * 0.5)], stroke);
            p.line_segment([pos2(c.x - s * 0.28, c.y - s * 0.5), pos2(c.x + s * 0.26, c.y - s * 0.5)], stroke);
        }
    }
}

/// Renders an inline icon-only square widget.
pub fn inline_icon(ui: &mut Ui, icon: Icon, size: f32, color: Color32) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(vec2(size, size), Sense::hover());
    paint_icon(ui.painter(), rect, icon, color);
    resp
}

/// Renders a crisp vector status dot (filled or hollow ring) — never a font glyph.
pub fn status_dot(ui: &mut Ui, filled: bool, color: Color32, diameter: f32) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(vec2(diameter + 2.0, diameter + 2.0), Sense::hover());
    let r = diameter * 0.5;
    if filled {
        ui.painter().circle_filled(rect.center(), r, color);
    } else {
        ui.painter().circle_stroke(rect.center(), r, Stroke::new(1.3_f32, color));
    }
    resp
}

fn lerp_color(a: Color32, b: Color32, t: f32) -> Color32 {
    let t = t.clamp(0.0, 1.0);
    let mix = |x: u8, y: u8| -> u8 { (x as f32 + (y as f32 - x as f32) * t).round().clamp(0.0, 255.0) as u8 };
    Color32::from_rgba_unmultiplied(mix(a.r(), b.r()), mix(a.g(), b.g()), mix(a.b(), b.b()), mix(a.a(), b.a()))
}

/// Modern button with a crisp vector icon on the left and smooth hover transition.
pub fn icon_button(
    ui: &mut Ui,
    icon: Icon,
    label: &str,
    fill: Option<Color32>,
    text_color: Color32,
    tooltip: &str,
) -> egui::Response {
    let font = FontId::proportional(12.5);
    let galley = ui.painter().layout_no_wrap(label.to_string(), font, text_color);
    let icon_sz = 13.0;
    let pad_x = 10.0;
    let gap = 6.0;
    let width = pad_x * 2.0 + icon_sz + gap + galley.size().x;
    let height = 26.0;

    let (rect, resp) = ui.allocate_exact_size(vec2(width, height), Sense::click());
    let hover_t = ui.ctx().animate_bool_with_time(resp.id.with("hv"), resp.hovered(), 0.12);

    let base_fill = fill.unwrap_or(ui.visuals().widgets.inactive.bg_fill);
    let hover_fill = if let Some(f) = fill {
        lerp_color(f, Color32::WHITE, if ui.visuals().dark_mode { 0.12 } else { 0.16 })
    } else {
        ui.visuals().widgets.hovered.bg_fill
    };
    let bg = lerp_color(base_fill, hover_fill, hover_t);
    let border_col = if fill.is_some() {
        Color32::TRANSPARENT
    } else {
        lerp_color(
            ui.visuals().widgets.noninteractive.bg_stroke.color,
            crate::theme::accent(ui),
            hover_t * 0.7,
        )
    };

    let p = ui.painter();
    p.rect_filled(rect, Rounding::same(6.0), bg);
    if border_col != Color32::TRANSPARENT {
        p.rect_stroke(rect, Rounding::same(6.0), Stroke::new(1.0_f32, border_col));
    }

    let cy = rect.center().y;
    let icon_rect = Rect::from_center_size(pos2(rect.min.x + pad_x + icon_sz * 0.5, cy), vec2(icon_sz, icon_sz));
    paint_icon(p, icon_rect, icon, text_color);
    p.galley(pos2(rect.min.x + pad_x + icon_sz + gap, cy - galley.size().y * 0.5), galley, text_color);

    if tooltip.is_empty() { resp } else { resp.on_hover_text(tooltip) }
}

/// Compact square icon-only button with smooth animated hover background.
pub fn icon_only_button(ui: &mut Ui, icon: Icon, color: Color32, tooltip: &str) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(vec2(26.0, 26.0), Sense::click());
    let hover_t = ui.ctx().animate_bool_with_time(resp.id.with("ihv"), resp.hovered(), 0.12);
    if hover_t > 0.01 {
        let base = ui.visuals().widgets.hovered.bg_fill;
        let bg = Color32::from_rgba_unmultiplied(base.r(), base.g(), base.b(), (base.a() as f32 * hover_t) as u8);
        ui.painter().rect_filled(rect, Rounding::same(6.0), bg);
    }
    paint_icon(ui.painter(), rect.shrink(6.0), icon, color);
    if tooltip.is_empty() { resp } else { resp.on_hover_text(tooltip) }
}

/// Live status pill with a subtle animated pulse halo when active.
pub fn live_status_pill(ui: &mut Ui, active: bool, text: &str, color: Color32, tooltip: &str) -> egui::Response {
    let font = FontId::proportional(11.5);
    let galley = ui.painter().layout_no_wrap(text.to_string(), font, color);
    let pad_x = 9.0;
    let dot_space = 14.0;
    let width = pad_x * 2.0 + dot_space + galley.size().x;
    let height = 24.0;

    let (rect, resp) = ui.allocate_exact_size(vec2(width, height), Sense::click());
    let hover_t = ui.ctx().animate_bool_with_time(resp.id.with("lp"), resp.hovered(), 0.12);

    let bg_alpha = (26.0 + hover_t * 22.0) as u8;
    let stroke_alpha = (110.0 + hover_t * 60.0) as u8;
    let p = ui.painter();
    p.rect_filled(rect, Rounding::same(6.0), Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), bg_alpha));
    p.rect_stroke(
        rect,
        Rounding::same(6.0),
        Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), stroke_alpha)),
    );

    let dot_center = pos2(rect.min.x + pad_x + 4.0, rect.center().y);
    if active {
        let t = ui.input(|i| i.time) as f32;
        let wave = (t * 2.6).sin() * 0.5 + 0.5;
        let halo_r = 4.0 + wave * 3.5;
        let halo_a = ((1.0 - wave) * 95.0) as u8;
        p.circle_filled(dot_center, halo_r, Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), halo_a));
        p.circle_filled(dot_center, 3.6, color);
        ui.ctx().request_repaint_after(std::time::Duration::from_millis(60));
    } else {
        p.circle_stroke(dot_center, 3.6, Stroke::new(1.4_f32, color));
    }

    p.galley(
        pos2(rect.min.x + pad_x + dot_space, rect.center().y - galley.size().y * 0.5),
        galley,
        color,
    );
    if tooltip.is_empty() { resp } else { resp.on_hover_text(tooltip) }
}

/// Renders a sleek Burp/Caido navigation tab with vector icon, label, optional badge,
/// smooth animated active underline/hover, and click-and-drag support for reordering.
pub fn icon_nav_tab(
    ui: &mut Ui,
    selected: bool,
    dragging: bool,
    icon: Icon,
    label: &str,
    badge: Option<(&str, Color32)>,
    tooltip: &str,
) -> egui::Response {
    let accent = crate::theme::accent(ui);
    let icon_sz = 14.0;
    let pad_x = 10.0;
    let gap = 6.0;

    let font = FontId::proportional(13.0);
    let tmp_galley = ui.painter().layout_no_wrap(label.to_string(), font.clone(), Color32::WHITE);
    let badge_galley = badge.map(|(txt, col)| {
        (
            ui.painter().layout_no_wrap(txt.to_string(), FontId::proportional(10.5), col),
            col,
        )
    });

    let mut width = pad_x * 2.0 + icon_sz + gap + tmp_galley.size().x;
    if let Some((bg, _)) = &badge_galley {
        width += gap + bg.size().x + 10.0;
    }
    let height = 30.0;

    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, height), Sense::click_and_drag());
    let hover_t = ui.ctx().animate_bool_with_time(resp.id.with("tab_hv"), resp.hovered(), 0.13);
    let sel_t = ui.ctx().animate_bool_with_time(resp.id.with("tab_sel"), selected, 0.15);

    let text_col = lerp_color(ui.visuals().text_color(), accent, sel_t);
    let icon_col = lerp_color(ui.visuals().weak_text_color(), accent, sel_t.max(hover_t * 0.5));
    let label_galley = ui.painter().layout_no_wrap(label.to_string(), font, text_col);

    let hover_bg = ui.visuals().widgets.hovered.bg_fill;
    let sel_bg = Color32::from_rgba_unmultiplied(accent.r(), accent.g(), accent.b(), 24);
    let bg_fill = if dragging {
        Color32::from_rgba_unmultiplied(accent.r(), accent.g(), accent.b(), 44)
    } else if sel_t > 0.01 {
        lerp_color(Color32::TRANSPARENT, sel_bg, sel_t)
    } else if hover_t > 0.01 {
        Color32::from_rgba_unmultiplied(hover_bg.r(), hover_bg.g(), hover_bg.b(), (hover_bg.a() as f32 * hover_t) as u8)
    } else {
        Color32::TRANSPARENT
    };

    let p = ui.painter();
    p.rect_filled(rect, Rounding::same(6.0), bg_fill);
    if dragging {
        p.rect_stroke(rect, Rounding::same(6.0), Stroke::new(1.0_f32, accent));
    }

    // Smoothly expanding bottom accent underline on active tab
    if sel_t > 0.01 {
        let half_w = (rect.width() * 0.5 - 6.0).max(2.0) * sel_t;
        let cx = rect.center().x;
        let underline = Rect::from_min_max(
            pos2(cx - half_w, rect.max.y - 2.5),
            pos2(cx + half_w, rect.max.y),
        );
        p.rect_filled(underline, Rounding::same(1.5), accent);
    }

    let mut x = rect.min.x + pad_x;
    let cy = rect.center().y;
    let icon_rect = Rect::from_center_size(pos2(x + icon_sz * 0.5, cy), vec2(icon_sz, icon_sz));
    paint_icon(p, icon_rect, icon, icon_col);
    x += icon_sz + gap;

    p.galley(pos2(x, cy - label_galley.size().y * 0.5), label_galley, text_col);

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

    resp.on_hover_text(tooltip)
}
