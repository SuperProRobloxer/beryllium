use std::{f32::consts::TAU, fs, path::Path, sync::Arc};

use eframe::egui::{
    self, Align2, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, IconData,
    LayerId, Mesh, Order, Painter, Pos2, Rect, Response, RichText, Sense, Shape, Stroke,
    StrokeKind, Vec2,
};
use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
pub struct ThemeConfig {
    pub name: String,
    pub acrylic_tint: [u8; 4],
    pub panel_tint: [u8; 4],
    pub accent_rgb: [u8; 3],
    pub success_rgb: [u8; 3],
    pub warning_rgb: [u8; 3],
    pub danger_rgb: [u8; 3],
    pub specular_border_alpha: u8,
    pub corner_radius: f32,
}

impl Default for ThemeConfig {
    fn default() -> Self {
        Self {
            name: "Liquid Obsidian".to_owned(),
            acrylic_tint: [11, 12, 14, 232],
            panel_tint: [16, 17, 20, 205],
            accent_rgb: [110, 231, 135],
            success_rgb: [74, 222, 128],
            warning_rgb: [251, 191, 36],
            danger_rgb: [248, 113, 113],
            specular_border_alpha: 24,
            corner_radius: 10.0,
        }
    }
}

#[derive(Debug, Clone)]
pub struct BerylliumTheme {
    pub config: ThemeConfig,
    pub bg_base: Color32,
    pub glass_panel: Color32,
    pub glass_elevated: Color32,
    pub glass_surface: Color32,
    pub glass_button: Color32,
    pub glass_button_hover: Color32,
    pub glass_button_active: Color32,
    pub specular_border: Color32,
    pub specular_top_highlight: Color32,
    pub term_success: Color32,
    pub term_error: Color32,
    pub term_warning: Color32,
    pub term_info: Color32,
    pub lime_accent: Color32,
    pub lime_muted: Color32,
    pub text_primary: Color32,
    pub text_muted: Color32,
    pub corner_radius: CornerRadius,
}

impl BerylliumTheme {
    #[must_use]
    pub fn load_from_disk(path: &Path) -> Self {
        let cfg = fs::read_to_string(path)
            .ok()
            .and_then(|raw| toml::from_str::<ThemeConfig>(&raw).ok())
            .unwrap_or_default();
        Self::from_config(cfg)
    }

    #[must_use]
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    pub fn from_config(cfg: ThemeConfig) -> Self {
        let r = cfg.corner_radius.clamp(4.0, 20.0) as u8;
        let [ar, ag, ab] = cfg.accent_rgb;
        let [sr, sg, sb] = cfg.success_rgb;

        Self {
            bg_base: Color32::from_rgba_unmultiplied(
                cfg.acrylic_tint[0],
                cfg.acrylic_tint[1],
                cfg.acrylic_tint[2],
                cfg.acrylic_tint[3],
            ),
            glass_panel: Color32::from_rgba_unmultiplied(
                cfg.panel_tint[0],
                cfg.panel_tint[1],
                cfg.panel_tint[2],
                cfg.panel_tint[3],
            ),
            glass_elevated: Color32::from_rgba_unmultiplied(18, 19, 23, 210),
            glass_surface: Color32::from_rgba_unmultiplied(24, 26, 31, 220),
            glass_button: Color32::from_rgba_unmultiplied(26, 28, 33, 205),
            glass_button_hover: Color32::from_rgba_unmultiplied(36, 39, 46, 230),
            glass_button_active: Color32::from_rgba_unmultiplied(24, 34, 29, 235),
            specular_border: Color32::from_rgba_unmultiplied(
                255,
                255,
                255,
                cfg.specular_border_alpha,
            ),
            specular_top_highlight: Color32::from_rgba_unmultiplied(255, 255, 255, 36),
            term_success: Color32::from_rgb(sr, sg, sb),
            term_error: Color32::from_rgb(cfg.danger_rgb[0], cfg.danger_rgb[1], cfg.danger_rgb[2]),
            term_warning: Color32::from_rgb(
                cfg.warning_rgb[0],
                cfg.warning_rgb[1],
                cfg.warning_rgb[2],
            ),
            term_info: Color32::from_rgb(241, 245, 249),
            lime_accent: Color32::from_rgb(ar, ag, ab),
            lime_muted: Color32::from_rgb(
                (u16::from(ar) * 58 / 100) as u8,
                (u16::from(ag) * 72 / 100) as u8,
                (u16::from(ab) * 65 / 100) as u8,
            ),
            text_primary: Color32::from_rgb(232, 235, 240),
            text_muted: Color32::from_rgb(138, 144, 154),
            corner_radius: CornerRadius::same(r),
            config: cfg,
        }
    }

    pub fn apply_to_ctx(&self, ctx: &egui::Context, glass_alpha_scale: f32) {
        let mut style = (*ctx.global_style()).clone();
        let mut visuals = egui::Visuals::dark();

        let alpha = |c: Color32| -> Color32 {
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            let a =
                (f32::from(c.a()) * glass_alpha_scale.clamp(0.45, 1.15)).clamp(40.0, 255.0) as u8;
            Color32::from_rgba_unmultiplied(c.r(), c.g(), c.b(), a)
        };

        visuals.window_corner_radius = self.corner_radius;
        visuals.menu_corner_radius = CornerRadius::same(8);
        visuals.panel_fill = alpha(self.glass_panel);
        visuals.window_fill = alpha(self.glass_elevated);
        visuals.extreme_bg_color = Color32::from_rgba_unmultiplied(12, 13, 16, 232);
        visuals.faint_bg_color = Color32::from_rgba_unmultiplied(24, 26, 31, 160);

        visuals.widgets.noninteractive.bg_fill = alpha(self.glass_panel);
        visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0, self.text_primary);
        visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0, self.specular_border);

        visuals.widgets.inactive.bg_fill = self.glass_button;
        visuals.widgets.inactive.fg_stroke = Stroke::new(1.0, self.text_primary);
        visuals.widgets.inactive.bg_stroke = Stroke::new(1.0, self.specular_border);

        visuals.widgets.hovered.bg_fill = self.glass_button_hover;
        visuals.widgets.hovered.fg_stroke = Stroke::new(1.0, self.text_primary);
        visuals.widgets.hovered.bg_stroke =
            Stroke::new(1.0, Color32::from_rgba_unmultiplied(255, 255, 255, 65));

        visuals.widgets.active.bg_fill = self.glass_button_active;
        visuals.widgets.active.fg_stroke = Stroke::new(1.0, self.term_success);
        visuals.widgets.active.bg_stroke = Stroke::new(1.0, self.lime_accent);

        visuals.selection.bg_fill = Color32::from_rgba_unmultiplied(97, 161, 241, 64);
        visuals.selection.stroke = Stroke::new(1.0, Color32::from_rgb(97, 161, 241));

        style.spacing.item_spacing = Vec2::new(7.0, 5.0);
        style.spacing.button_padding = Vec2::new(9.0, 4.0);
        style.visuals = visuals;
        ctx.set_global_style(style);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VectorIcon {
    Home,
    Code,
    Globe,
    Shield,
    Gear,
    Cpu,
    Play,
    Trash,
    Folder,
    Save,
    Copy,
    Link,
    Terminal,
    Search,
    Filter,
    Ban,
    ChevronUp,
    ChevronDown,
    Sidebar,
    Plus,
    Close,
    Maximize,
    Minimize,
    Check,
}

/// Renders crisp geometric vector icons via `egui::Painter` (zero emojis).
pub fn paint_vector_icon(
    painter: &Painter,
    center: Pos2,
    size: f32,
    icon: VectorIcon,
    color: Color32,
) {
    let r = size * 0.42;
    let s = Stroke::new(1.35, color);

    match icon {
        VectorIcon::Home => {
            let pts = vec![
                Pos2::new(center.x - r, center.y - r * 0.05),
                Pos2::new(center.x, center.y - r * 0.9),
                Pos2::new(center.x + r, center.y - r * 0.05),
                Pos2::new(center.x + r * 0.72, center.y - r * 0.05),
                Pos2::new(center.x + r * 0.72, center.y + r * 0.85),
                Pos2::new(center.x - r * 0.72, center.y + r * 0.85),
                Pos2::new(center.x - r * 0.72, center.y - r * 0.05),
            ];
            painter.add(Shape::closed_line(pts, s));
        }
        VectorIcon::Code => {
            // `</>`
            painter.line_segment(
                [
                    Pos2::new(center.x - r * 0.45, center.y - r * 0.48),
                    Pos2::new(center.x - r * 0.92, center.y),
                ],
                s,
            );
            painter.line_segment(
                [
                    Pos2::new(center.x - r * 0.92, center.y),
                    Pos2::new(center.x - r * 0.45, center.y + r * 0.48),
                ],
                s,
            );
            painter.line_segment(
                [
                    Pos2::new(center.x + r * 0.45, center.y - r * 0.48),
                    Pos2::new(center.x + r * 0.92, center.y),
                ],
                s,
            );
            painter.line_segment(
                [
                    Pos2::new(center.x + r * 0.92, center.y),
                    Pos2::new(center.x + r * 0.45, center.y + r * 0.48),
                ],
                s,
            );
            painter.line_segment(
                [
                    Pos2::new(center.x + r * 0.16, center.y - r * 0.62),
                    Pos2::new(center.x - r * 0.16, center.y + r * 0.62),
                ],
                s,
            );
        }
        VectorIcon::Globe => {
            painter.circle_stroke(center, r * 0.88, s);
            painter.line_segment(
                [
                    Pos2::new(center.x - r * 0.88, center.y),
                    Pos2::new(center.x + r * 0.88, center.y),
                ],
                s,
            );
            painter.line_segment(
                [
                    Pos2::new(center.x, center.y - r * 0.88),
                    Pos2::new(center.x, center.y + r * 0.88),
                ],
                s,
            );
            let rx = r * 0.44;
            let ry = r * 0.86;
            let mut pts = Vec::with_capacity(17);
            for i in 0..=16 {
                let a = (i as f32 / 16.0) * TAU;
                pts.push(Pos2::new(center.x + rx * a.cos(), center.y + ry * a.sin()));
            }
            painter.add(Shape::line(pts, s));
        }
        VectorIcon::Shield => {
            let pts = vec![
                Pos2::new(center.x, center.y - r * 0.9),
                Pos2::new(center.x + r * 0.8, center.y - r * 0.55),
                Pos2::new(center.x + r * 0.65, center.y + r * 0.35),
                Pos2::new(center.x, center.y + r * 0.92),
                Pos2::new(center.x - r * 0.65, center.y + r * 0.35),
                Pos2::new(center.x - r * 0.8, center.y - r * 0.55),
            ];
            painter.add(Shape::closed_line(pts, s));
        }
        VectorIcon::Gear => {
            painter.circle_stroke(center, r * 0.42, s);
            for i in 0..8 {
                let a = (i as f32) * (TAU / 8.0);
                let p0 = Pos2::new(center.x + r * 0.62 * a.cos(), center.y + r * 0.62 * a.sin());
                let p1 = Pos2::new(center.x + r * 0.92 * a.cos(), center.y + r * 0.92 * a.sin());
                painter.line_segment([p0, p1], s);
            }
        }
        VectorIcon::Cpu => {
            let box_r = Rect::from_center_size(center, Vec2::splat(r * 1.2));
            painter.rect_stroke(box_r, CornerRadius::same(2), s, StrokeKind::Inside);
            for d in [-0.35_f32, 0.35] {
                painter.line_segment(
                    [
                        Pos2::new(center.x + r * d, box_r.top()),
                        Pos2::new(center.x + r * d, box_r.top() - r * 0.3),
                    ],
                    s,
                );
                painter.line_segment(
                    [
                        Pos2::new(center.x + r * d, box_r.bottom()),
                        Pos2::new(center.x + r * d, box_r.bottom() + r * 0.3),
                    ],
                    s,
                );
                painter.line_segment(
                    [
                        Pos2::new(box_r.left(), center.y + r * d),
                        Pos2::new(box_r.left() - r * 0.3, center.y + r * d),
                    ],
                    s,
                );
                painter.line_segment(
                    [
                        Pos2::new(box_r.right(), center.y + r * d),
                        Pos2::new(box_r.right() + r * 0.3, center.y + r * d),
                    ],
                    s,
                );
            }
        }
        VectorIcon::Play => {
            let pts = vec![
                Pos2::new(center.x - r * 0.45, center.y - r * 0.68),
                Pos2::new(center.x + r * 0.72, center.y),
                Pos2::new(center.x - r * 0.45, center.y + r * 0.68),
            ];
            painter.add(Shape::convex_polygon(pts, color, Stroke::NONE));
        }
        VectorIcon::Trash => {
            painter.line_segment(
                [
                    Pos2::new(center.x - r * 0.75, center.y - r * 0.45),
                    Pos2::new(center.x + r * 0.75, center.y - r * 0.45),
                ],
                s,
            );
            painter.line_segment(
                [
                    Pos2::new(center.x - r * 0.25, center.y - r * 0.75),
                    Pos2::new(center.x + r * 0.25, center.y - r * 0.75),
                ],
                s,
            );
            let body = Rect::from_min_max(
                Pos2::new(center.x - r * 0.55, center.y - r * 0.45),
                Pos2::new(center.x + r * 0.55, center.y + r * 0.8),
            );
            painter.rect_stroke(body, CornerRadius::same(2), s, StrokeKind::Inside);
        }
        VectorIcon::Folder => {
            let pts = vec![
                Pos2::new(center.x - r * 0.85, center.y - r * 0.65),
                Pos2::new(center.x - r * 0.2, center.y - r * 0.65),
                Pos2::new(center.x, center.y - r * 0.35),
                Pos2::new(center.x + r * 0.85, center.y - r * 0.35),
                Pos2::new(center.x + r * 0.85, center.y + r * 0.70),
                Pos2::new(center.x - r * 0.85, center.y + r * 0.70),
            ];
            painter.add(Shape::closed_line(pts, s));
        }
        VectorIcon::Save => {
            let box_r = Rect::from_center_size(center, Vec2::splat(r * 1.55));
            painter.rect_stroke(box_r, CornerRadius::same(2), s, StrokeKind::Inside);
            let slot = Rect::from_min_max(
                Pos2::new(center.x - r * 0.35, box_r.top()),
                Pos2::new(center.x + r * 0.35, center.y - r * 0.15),
            );
            painter.rect_stroke(slot, CornerRadius::ZERO, s, StrokeKind::Inside);
        }
        VectorIcon::Copy => {
            let back = Rect::from_min_max(
                Pos2::new(center.x - r * 0.75, center.y - r * 0.75),
                Pos2::new(center.x + r * 0.25, center.y + r * 0.30),
            );
            let front = Rect::from_min_max(
                Pos2::new(center.x - r * 0.25, center.y - r * 0.25),
                Pos2::new(center.x + r * 0.75, center.y + r * 0.80),
            );
            painter.rect_stroke(back, CornerRadius::same(2), s, StrokeKind::Inside);
            painter.rect_stroke(front, CornerRadius::same(2), s, StrokeKind::Inside);
        }
        VectorIcon::Link => {
            painter.line_segment(
                [
                    Pos2::new(center.x - r * 0.65, center.y + r * 0.35),
                    Pos2::new(center.x + r * 0.25, center.y - r * 0.55),
                ],
                s,
            );
            painter.line_segment(
                [
                    Pos2::new(center.x - r * 0.25, center.y + r * 0.65),
                    Pos2::new(center.x + r * 0.65, center.y - r * 0.25),
                ],
                s,
            );
            painter.circle_stroke(
                Pos2::new(center.x + r * 0.45, center.y - r * 0.45),
                r * 0.32,
                s,
            );
            painter.circle_stroke(
                Pos2::new(center.x - r * 0.45, center.y + r * 0.45),
                r * 0.32,
                s,
            );
        }
        VectorIcon::Terminal => {
            painter.line_segment(
                [
                    Pos2::new(center.x - r * 0.75, center.y - r * 0.45),
                    Pos2::new(center.x - r * 0.20, center.y),
                ],
                s,
            );
            painter.line_segment(
                [
                    Pos2::new(center.x - r * 0.20, center.y),
                    Pos2::new(center.x - r * 0.75, center.y + r * 0.45),
                ],
                s,
            );
            painter.line_segment(
                [
                    Pos2::new(center.x, center.y + r * 0.45),
                    Pos2::new(center.x + r * 0.75, center.y + r * 0.45),
                ],
                s,
            );
        }
        VectorIcon::Search => {
            let c = Pos2::new(center.x - r * 0.16, center.y - r * 0.16);
            painter.circle_stroke(c, r * 0.54, s);
            painter.line_segment(
                [
                    Pos2::new(c.x + r * 0.38, c.y + r * 0.38),
                    Pos2::new(center.x + r * 0.80, center.y + r * 0.80),
                ],
                s,
            );
        }
        VectorIcon::Filter => {
            let pts = vec![
                Pos2::new(center.x - r * 0.82, center.y - r * 0.65),
                Pos2::new(center.x + r * 0.82, center.y - r * 0.65),
                Pos2::new(center.x + r * 0.20, center.y + r * 0.08),
                Pos2::new(center.x + r * 0.20, center.y + r * 0.72),
                Pos2::new(center.x - r * 0.20, center.y + r * 0.52),
                Pos2::new(center.x - r * 0.20, center.y + r * 0.08),
            ];
            painter.add(Shape::closed_line(pts, s));
        }
        VectorIcon::Ban => {
            painter.circle_stroke(center, r * 0.76, s);
            painter.line_segment(
                [
                    Pos2::new(center.x - r * 0.52, center.y + r * 0.52),
                    Pos2::new(center.x + r * 0.52, center.y - r * 0.52),
                ],
                s,
            );
        }
        VectorIcon::ChevronUp => {
            painter.line_segment(
                [
                    Pos2::new(center.x - r * 0.65, center.y + r * 0.25),
                    Pos2::new(center.x, center.y - r * 0.35),
                ],
                s,
            );
            painter.line_segment(
                [
                    Pos2::new(center.x, center.y - r * 0.35),
                    Pos2::new(center.x + r * 0.65, center.y + r * 0.25),
                ],
                s,
            );
        }
        VectorIcon::ChevronDown => {
            painter.line_segment(
                [
                    Pos2::new(center.x - r * 0.65, center.y - r * 0.25),
                    Pos2::new(center.x, center.y + r * 0.35),
                ],
                s,
            );
            painter.line_segment(
                [
                    Pos2::new(center.x, center.y + r * 0.35),
                    Pos2::new(center.x + r * 0.65, center.y - r * 0.25),
                ],
                s,
            );
        }
        VectorIcon::Sidebar => {
            let box_r = Rect::from_center_size(center, Vec2::splat(r * 1.6));
            painter.rect_stroke(box_r, CornerRadius::same(2), s, StrokeKind::Inside);
            painter.line_segment(
                [
                    Pos2::new(box_r.left() + r * 0.55, box_r.top()),
                    Pos2::new(box_r.left() + r * 0.55, box_r.bottom()),
                ],
                s,
            );
        }
        VectorIcon::Plus => {
            painter.line_segment(
                [
                    Pos2::new(center.x - r * 0.65, center.y),
                    Pos2::new(center.x + r * 0.65, center.y),
                ],
                s,
            );
            painter.line_segment(
                [
                    Pos2::new(center.x, center.y - r * 0.65),
                    Pos2::new(center.x, center.y + r * 0.65),
                ],
                s,
            );
        }
        VectorIcon::Close => {
            painter.line_segment(
                [
                    Pos2::new(center.x - r * 0.58, center.y - r * 0.58),
                    Pos2::new(center.x + r * 0.58, center.y + r * 0.58),
                ],
                s,
            );
            painter.line_segment(
                [
                    Pos2::new(center.x + r * 0.58, center.y - r * 0.58),
                    Pos2::new(center.x - r * 0.58, center.y + r * 0.58),
                ],
                s,
            );
        }
        VectorIcon::Maximize => {
            let box_r = Rect::from_center_size(center, Vec2::splat(r * 1.25));
            painter.rect_stroke(box_r, CornerRadius::same(1), s, StrokeKind::Inside);
        }
        VectorIcon::Minimize => {
            painter.line_segment(
                [
                    Pos2::new(center.x - r * 0.65, center.y),
                    Pos2::new(center.x + r * 0.65, center.y),
                ],
                s,
            );
        }
        VectorIcon::Check => {
            painter.line_segment(
                [
                    Pos2::new(center.x - r * 0.65, center.y + r * 0.05),
                    Pos2::new(center.x - r * 0.15, center.y + r * 0.55),
                ],
                s,
            );
            painter.line_segment(
                [
                    Pos2::new(center.x - r * 0.15, center.y + r * 0.55),
                    Pos2::new(center.x + r * 0.72, center.y - r * 0.55),
                ],
                s,
            );
        }
    }
}

pub fn setup_clean_fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();

    let proportional_candidates = [
        r"C:\Windows\Fonts\segoeui.ttf",
        r"C:\Windows\Fonts\SegUIVar.ttf",
        "/System/Library/Fonts/SFNS.ttf",
        "/usr/share/fonts/truetype/inter/Inter-Regular.ttf",
    ];
    for path in proportional_candidates {
        if let Ok(bytes) = fs::read(path) {
            fonts
                .font_data
                .insert("clean_ui".to_owned(), Arc::new(FontData::from_owned(bytes)));
            fonts
                .families
                .entry(FontFamily::Proportional)
                .or_default()
                .insert(0, "clean_ui".to_owned());
            break;
        }
    }

    let mono_candidates = [
        r"C:\Windows\Fonts\CascadiaMono.ttf",
        r"C:\Windows\Fonts\CascadiaCode.ttf",
        r"C:\Windows\Fonts\consola.ttf",
        "/System/Library/Fonts/SFNSMono.ttf",
        "/usr/share/fonts/truetype/jetbrains/JetBrainsMono-Regular.ttf",
    ];
    for path in mono_candidates {
        if let Ok(bytes) = fs::read(path) {
            fonts.font_data.insert(
                "clean_mono".to_owned(),
                Arc::new(FontData::from_owned(bytes)),
            );
            fonts
                .families
                .entry(FontFamily::Monospace)
                .or_default()
                .insert(0, "clean_mono".to_owned());
            break;
        }
    }

    ctx.set_fonts(fonts);
}

pub fn paint_parallax_glass_backdrop(
    painter: &Painter,
    rect: Rect,
    parallax: Vec2,
    theme: &BerylliumTheme,
    opacity_scale: f32,
) {
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let scale = |base: f32| -> u8 { (base * opacity_scale).clamp(0.0, 255.0) as u8 };

    let top_left = Color32::from_rgba_unmultiplied(11, 12, 14, scale(236.0));
    let top_right = Color32::from_rgba_unmultiplied(18, 20, 24, scale(228.0));
    let bottom_left = Color32::from_rgba_unmultiplied(13, 14, 17, scale(232.0));
    let bottom_right = Color32::from_rgba_unmultiplied(9, 10, 12, scale(240.0));

    let mut mesh = Mesh::default();
    mesh.colored_vertex(rect.left_top(), top_left);
    mesh.colored_vertex(rect.right_top(), top_right);
    mesh.colored_vertex(rect.right_bottom(), bottom_right);
    mesh.colored_vertex(rect.left_bottom(), bottom_left);
    mesh.add_triangle(0, 1, 2);
    mesh.add_triangle(0, 2, 3);
    painter.add(Shape::mesh(mesh));

    let c1 = Pos2::new(
        rect.left() + rect.width() * 0.74 - parallax.x * 28.0,
        rect.top() + rect.height() * 0.24 - parallax.y * 20.0,
    );
    let c2 = Pos2::new(
        rect.left() + rect.width() * 0.28 + parallax.x * 22.0,
        rect.top() + rect.height() * 0.76 + parallax.y * 18.0,
    );

    let r_base = rect.width().max(640.0);
    painter.circle_filled(
        c1,
        r_base * 0.20,
        Color32::from_rgba_unmultiplied(210, 222, 228, scale(9.0)),
    );
    painter.circle_filled(
        c2,
        r_base * 0.24,
        Color32::from_rgba_unmultiplied(
            theme.lime_accent.r(),
            theme.lime_accent.g(),
            theme.lime_accent.b(),
            scale(7.0),
        ),
    );
}

pub fn paint_liquid_glass_chrome(
    painter: &Painter,
    rect: Rect,
    rounding: CornerRadius,
    theme: &BerylliumTheme,
) {
    let inset = rect.shrink(1.0);
    let top_l = Pos2::new(inset.left() + f32::from(rounding.nw), inset.top());
    let top_r = Pos2::new(inset.right() - f32::from(rounding.ne), inset.top());
    if top_r.x > top_l.x {
        painter.line_segment(
            [top_l, top_r],
            Stroke::new(1.0, theme.specular_top_highlight),
        );
    }
}

pub fn paint_cursor_highlight_overlay(ctx: &egui::Context, enabled: bool, theme: &BerylliumTheme) {
    if !enabled {
        return;
    }
    let Some(ptr) = ctx.input(|i| i.pointer.hover_pos()) else {
        return;
    };
    let fg = ctx.layer_painter(LayerId::new(
        Order::Foreground,
        egui::Id::unique("cursor_fx"),
    ));
    fg.circle_filled(
        ptr,
        18.0,
        Color32::from_rgba_unmultiplied(255, 255, 255, 10),
    );
    fg.circle_filled(
        ptr,
        7.5,
        Color32::from_rgba_unmultiplied(
            theme.lime_accent.r(),
            theme.lime_accent.g(),
            theme.lime_accent.b(),
            15,
        ),
    );
    fg.circle_stroke(
        ptr,
        13.0,
        Stroke::new(0.85, Color32::from_rgba_unmultiplied(255, 255, 255, 20)),
    );
}

/// Vector-icon + optional label smoked glass button (zero emojis, zero white buttons).
pub fn icon_button(
    ui: &mut egui::Ui,
    theme: &BerylliumTheme,
    icon: VectorIcon,
    label: Option<&str>,
    tooltip: &str,
    accent: bool,
) -> Response {
    let text_w = label.map_or(0.0, |l| {
        ui.fonts_mut(|f| {
            f.layout_no_wrap(
                l.to_owned(),
                FontId::new(12.0, FontFamily::Proportional),
                theme.text_primary,
            )
            .size()
            .x
        })
    });
    let width = if label.is_some() { text_w + 34.0 } else { 28.0 };
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, 26.0), Sense::click());
    let hover_t = ui
        .ctx()
        .animate_bool_with_time(resp.id, resp.hovered(), 0.14);

    if ui.is_rect_visible(rect) {
        let painter = ui.painter();
        let rounding = CornerRadius::same(7);
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let fill = if resp.is_pointer_button_down_on() {
            theme.glass_button_active
        } else if accent {
            Color32::from_rgba_unmultiplied(
                (28.0 + hover_t * 14.0) as u8,
                (34.0 + hover_t * 16.0) as u8,
                (31.0 + hover_t * 12.0) as u8,
                225,
            )
        } else {
            Color32::from_rgba_unmultiplied(
                (24.0 + hover_t * 11.0) as u8,
                (26.0 + hover_t * 12.0) as u8,
                (31.0 + hover_t * 13.0) as u8,
                if hover_t > 0.05 || label.is_some() {
                    205
                } else {
                    0
                },
            )
        };

        if fill.a() > 0 {
            painter.rect_filled(rect, rounding, fill);
        }

        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        if accent || hover_t > 0.05 {
            let border_col = if accent {
                Color32::from_rgba_unmultiplied(
                    theme.lime_accent.r(),
                    theme.lime_accent.g(),
                    theme.lime_accent.b(),
                    (75.0 + hover_t * 105.0) as u8,
                )
            } else {
                Color32::from_rgba_unmultiplied(255, 255, 255, (24.0 + hover_t * 42.0) as u8)
            };
            painter.rect_stroke(
                rect,
                rounding,
                Stroke::new(1.0, border_col),
                StrokeKind::Inside,
            );
        }

        let content_col = if accent {
            theme.term_success
        } else if resp.hovered() {
            theme.text_primary
        } else {
            Color32::from_rgb(205, 210, 218)
        };

        if let Some(txt) = label {
            let icon_center = Pos2::new(rect.left() + 14.0, rect.center().y);
            paint_vector_icon(painter, icon_center, 13.0, icon, content_col);
            painter.text(
                Pos2::new(rect.left() + 25.0, rect.center().y),
                Align2::LEFT_CENTER,
                txt,
                FontId::new(12.0, FontFamily::Proportional),
                content_col,
            );
        } else {
            paint_vector_icon(painter, rect.center(), 14.0, icon, content_col);
        }
    }

    resp.on_hover_text(tooltip)
}

#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
pub fn liquid_switch(
    ui: &mut egui::Ui,
    theme: &BerylliumTheme,
    id_salt: &str,
    label: &str,
    value: &mut bool,
    tooltip: &str,
) -> bool {
    let mut changed = false;
    let resp = ui
        .horizontal(|ui| {
            let switch_size = Vec2::new(32.0, 18.0);
            let (rect, toggle_resp) = ui.allocate_exact_size(switch_size, Sense::click());
            if toggle_resp.clicked() {
                *value = !*value;
                changed = true;
            }

            let t = ui.ctx().animate_bool_with_time(
                egui::Id::unique(("switch", id_salt)),
                *value,
                0.16,
            );

            if ui.is_rect_visible(rect) {
                let painter = ui.painter();
                let radius = CornerRadius::same(9);
                let track_fill = Color32::from_rgba_unmultiplied(
                    (22.0 + t * 18.0) as u8,
                    (25.0 + t * 44.0) as u8,
                    (29.0 + t * 20.0) as u8,
                    220,
                );
                let track_stroke = Color32::from_rgba_unmultiplied(
                    if *value { theme.lime_accent.r() } else { 255 },
                    if *value { theme.lime_accent.g() } else { 255 },
                    if *value { theme.lime_accent.b() } else { 255 },
                    (32.0 + t * 110.0) as u8,
                );

                painter.rect_filled(rect, radius, track_fill);
                painter.rect_stroke(
                    rect,
                    radius,
                    Stroke::new(1.0, track_stroke),
                    StrokeKind::Inside,
                );

                let knob_x = egui::lerp((rect.left() + 9.0)..=(rect.right() - 9.0), t);
                let knob_center = Pos2::new(knob_x, rect.center().y);
                let knob_col = if *value {
                    theme.term_success
                } else {
                    Color32::from_rgb(172, 180, 190)
                };
                painter.circle_filled(knob_center, 6.0, knob_col);
            }

            ui.label(RichText::new(label).size(11.5).color(if *value {
                theme.text_primary
            } else {
                theme.text_muted
            }));
            toggle_resp
        })
        .inner;

    let _ = resp.on_hover_text(tooltip);
    changed
}

#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
pub fn paint_be_atom(
    painter: &Painter,
    center: Pos2,
    radius: f32,
    orbit_angle: f32,
    theme: &BerylliumTheme,
    active_shell_progress: Option<f32>,
) {
    let tile_rect = Rect::from_center_size(center, Vec2::splat(radius * 2.0));
    let rounding = CornerRadius::same((radius * 0.28).clamp(4.0, 24.0) as u8);

    painter.circle_filled(
        center,
        radius * 1.18,
        Color32::from_rgba_unmultiplied(
            theme.lime_accent.r(),
            theme.lime_accent.g(),
            theme.lime_accent.b(),
            12,
        ),
    );
    painter.rect_filled(
        tile_rect,
        rounding,
        Color32::from_rgba_unmultiplied(8, 9, 11, 245),
    );
    painter.rect_stroke(
        tile_rect,
        rounding,
        Stroke::new(
            (radius * 0.032).clamp(1.0, 2.0),
            Color32::from_rgba_unmultiplied(
                theme.lime_accent.r(),
                theme.lime_accent.g(),
                theme.lime_accent.b(),
                105,
            ),
        ),
        StrokeKind::Inside,
    );

    painter.circle_filled(
        center,
        radius * 0.34,
        Color32::from_rgba_unmultiplied(
            theme.lime_accent.r(),
            theme.lime_accent.g(),
            theme.lime_accent.b(),
            26,
        ),
    );

    let r_inner = radius * 0.54;
    let r_outer = radius * 0.80;
    let ring_stroke = Stroke::new(
        (radius * 0.022).clamp(0.85, 1.8),
        Color32::from_rgba_unmultiplied(
            theme.lime_accent.r(),
            theme.lime_accent.g(),
            theme.lime_accent.b(),
            76,
        ),
    );
    painter.circle_stroke(center, r_inner, ring_stroke);
    painter.circle_stroke(center, r_outer, ring_stroke);

    if radius > 18.0 {
        for tilt in [0.58_f32, -0.58_f32] {
            let mut pts = Vec::with_capacity(49);
            let (st, ct) = tilt.sin_cos();
            for step in 0..=48 {
                let a = (step as f32 / 48.0) * TAU;
                let ex = (radius * 0.84) * a.cos();
                let ey = (radius * 0.34) * a.sin();
                pts.push(Pos2::new(
                    center.x + ex * ct - ey * st,
                    center.y + ex * st + ey * ct,
                ));
            }
            painter.add(Shape::line(
                pts,
                Stroke::new(
                    (radius * 0.015).max(0.75),
                    Color32::from_rgba_unmultiplied(
                        theme.lime_accent.r(),
                        theme.lime_accent.g(),
                        theme.lime_accent.b(),
                        36,
                    ),
                ),
            ));
        }
    }

    let base_k = orbit_angle + std::f32::consts::FRAC_PI_4;
    let base_l = -orbit_angle * 0.72 - std::f32::consts::FRAC_PI_4;
    let electron_specs = [
        (r_inner, base_k, 1.0_f32, 0.15_f32),
        (r_inner, base_k + std::f32::consts::PI, 1.0_f32, 0.40_f32),
        (r_outer, base_l, -0.72_f32, 0.68_f32),
        (r_outer, base_l + std::f32::consts::PI, -0.72_f32, 0.92_f32),
    ];

    let e_radius = (radius * 0.072).clamp(1.7, 5.5);
    for (shell_r, theta, dir_sign, threshold) in electron_specs {
        let lit = active_shell_progress.is_none_or(|p| p >= threshold);
        if lit && (active_shell_progress.is_some() || radius <= 16.0) {
            for trail_idx in 1..=4 {
                let t_alpha = ((5 - trail_idx) * 14) as u8;
                let trail_theta = theta - dir_sign * (trail_idx as f32) * 0.11;
                let tpos = Pos2::new(
                    center.x + shell_r * trail_theta.cos(),
                    center.y + shell_r * trail_theta.sin(),
                );
                painter.circle_filled(
                    tpos,
                    e_radius * (1.0 - (trail_idx as f32) * 0.12),
                    Color32::from_rgba_unmultiplied(
                        theme.term_success.r(),
                        theme.term_success.g(),
                        theme.term_success.b(),
                        t_alpha,
                    ),
                );
            }
        }

        let pos = Pos2::new(
            center.x + shell_r * theta.cos(),
            center.y + shell_r * theta.sin(),
        );
        let core_col = if lit {
            theme.term_success
        } else {
            Color32::from_rgb(42, 56, 48)
        };
        if lit {
            painter.circle_filled(
                pos,
                e_radius * 2.0,
                Color32::from_rgba_unmultiplied(
                    theme.term_success.r(),
                    theme.term_success.g(),
                    theme.term_success.b(),
                    48,
                ),
            );
        }
        painter.circle_filled(pos, e_radius, core_col);
    }

    painter.text(
        center,
        Align2::CENTER_CENTER,
        "Be",
        FontId::new((radius * 0.48).max(9.5), FontFamily::Proportional),
        Color32::from_rgb(240, 250, 244),
    );
}

#[must_use]
#[allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)]
pub fn generate_be_window_icon() -> Arc<IconData> {
    const OUT_SIZE: usize = 128;
    const SS: usize = 2;
    const HI_SIZE: usize = OUT_SIZE * SS;

    let mut hi = vec![0.0_f32; HI_SIZE * HI_SIZE * 4];
    let half = (HI_SIZE as f32) * 0.5;

    let dist_segment = |px: f32, py: f32, ax: f32, ay: f32, bx: f32, by: f32| -> f32 {
        let vx = bx - ax;
        let vy = by - ay;
        let wx = px - ax;
        let wy = py - ay;
        let len_sq = vx * vx + vy * vy;
        let t = if len_sq > 0.0 {
            ((wx * vx + wy * vy) / len_sq).clamp(0.0, 1.0)
        } else {
            0.0
        };
        (px - (ax + t * vx)).hypot(py - (ay + t * vy))
    };

    let blend = |dst: &mut [f32], x: usize, y: usize, sr: f32, sg: f32, sb: f32, sa: f32| {
        let idx = (y * HI_SIZE + x) * 4;
        let a = sa.clamp(0.0, 1.0);
        let inv = 1.0 - a;
        dst[idx] = dst[idx] * inv + sr * a;
        dst[idx + 1] = dst[idx + 1] * inv + sg * a;
        dst[idx + 2] = dst[idx + 2] * inv + sb * a;
        dst[idx + 3] = (dst[idx + 3] + a * (1.0 - dst[idx + 3])).clamp(0.0, 1.0);
    };

    let electrons = [
        (half + 64.0 * 0.707, half - 64.0 * 0.707),
        (half - 64.0 * 0.707, half + 64.0 * 0.707),
        (half - 96.0 * 0.707, half - 96.0 * 0.707),
        (half + 96.0 * 0.707, half + 96.0 * 0.707),
    ];

    for y in 0..HI_SIZE {
        for x in 0..HI_SIZE {
            let px = (x as f32) + 0.5;
            let py = (y as f32) + 0.5;
            let fx = px - half;
            let fy = py - half;

            let qx = fx.abs() - 80.0;
            let qy = fy.abs() - 80.0;
            let tile_sdf = qx.max(0.0).hypot(qy.max(0.0)) + qx.max(qy).min(0.0) - 36.0;
            let tile_alpha = (1.5 - tile_sdf).clamp(0.0, 1.0);
            if tile_alpha <= 0.0 {
                continue;
            }

            let dist = fx.hypot(fy);
            let radial = (1.0 - dist / 122.0).clamp(0.0, 1.0);
            let mut r = 7.0 + radial * 14.0;
            let mut g = 9.0 + radial * 32.0;
            let mut b = 9.0 + radial * 18.0;

            if fy < -26.0 && tile_sdf < -6.0 {
                let sheen = ((-26.0 - fy) / 76.0).clamp(0.0, 1.0) * 14.0;
                r += sheen;
                g += sheen;
                b += sheen;
            }

            let idx = (y * HI_SIZE + x) * 4;
            hi[idx] = r / 255.0;
            hi[idx + 1] = g / 255.0;
            hi[idx + 2] = b / 255.0;
            hi[idx + 3] = tile_alpha;

            let rim_alpha = (1.0 - (tile_sdf + 2.2).abs() / 2.2).clamp(0.0, 1.0);
            if rim_alpha > 0.0 {
                blend(
                    &mut hi,
                    x,
                    y,
                    0.45,
                    0.90,
                    0.54,
                    rim_alpha * 0.65 * tile_alpha,
                );
            }

            let inner_ring = (1.0 - (dist - 64.0).abs() / 2.6).clamp(0.0, 1.0);
            let outer_ring = (1.0 - (dist - 96.0).abs() / 2.6).clamp(0.0, 1.0);
            let ring_a = inner_ring.max(outer_ring);
            if ring_a > 0.0 {
                blend(&mut hi, x, y, 0.44, 0.88, 0.52, ring_a * 0.58);
            }

            let d_b_stem = dist_segment(fx, fy, -34.0, -24.0, -34.0, 24.0);
            let d_b_top = dist_segment(fx, fy, -34.0, -24.0, -14.0, -24.0);
            let d_b_mid = dist_segment(fx, fy, -34.0, 0.0, -12.0, 0.0);
            let d_b_bot = dist_segment(fx, fy, -34.0, 24.0, -12.0, 24.0);
            let b_arc1 = if fx >= -14.0 {
                ((fx + 14.0).hypot(fy + 12.0) - 12.0).abs()
            } else {
                99.0
            };
            let b_arc2 = if fx >= -12.0 {
                ((fx + 12.0).hypot(fy - 12.0) - 12.0).abs()
            } else {
                99.0
            };

            let e_cx = 22.0_f32;
            let e_cy = 7.0_f32;
            let e_rad = 16.5_f32;
            let e_angle = (fy - e_cy).atan2(fx - e_cx);
            let e_open = e_angle > 0.25 && e_angle < 0.82;
            let d_e_ring = if !e_open {
                ((fx - e_cx).hypot(fy - e_cy) - e_rad).abs()
            } else {
                99.0
            };
            let d_e_bar = dist_segment(fx, fy, e_cx - e_rad, e_cy, e_cx + e_rad, e_cy);

            let glyph_d = d_b_stem
                .min(d_b_top)
                .min(d_b_mid)
                .min(d_b_bot)
                .min(b_arc1)
                .min(b_arc2)
                .min(d_e_ring)
                .min(d_e_bar);

            let glyph_a = (4.2 - glyph_d).clamp(0.0, 1.0);
            if glyph_a > 0.0 {
                blend(&mut hi, x, y, 0.94, 0.99, 0.95, glyph_a);
            }

            for (ex, ey) in electrons {
                let ed = (px - ex).hypot(py - ey);
                if ed < 16.0 {
                    let halo = ((16.0 - ed) / 16.0).powi(2) * 0.45;
                    blend(&mut hi, x, y, 0.48, 0.94, 0.56, halo);
                }
                let core = (8.2 - ed).clamp(0.0, 1.0);
                if core > 0.0 {
                    blend(&mut hi, x, y, 0.52, 0.96, 0.60, core);
                }
            }
        }
    }

    let mut out = vec![0_u8; OUT_SIZE * OUT_SIZE * 4];
    for oy in 0..OUT_SIZE {
        for ox in 0..OUT_SIZE {
            let mut sum = [0.0_f32; 4];
            for sy in 0..SS {
                for sx in 0..SS {
                    let hi_idx = ((oy * SS + sy) * HI_SIZE + (ox * SS + sx)) * 4;
                    for c in 0..4 {
                        sum[c] += hi[hi_idx + c];
                    }
                }
            }
            let out_idx = (oy * OUT_SIZE + ox) * 4;
            for c in 0..4 {
                out[out_idx + c] = ((sum[c] * 0.25) * 255.0).clamp(0.0, 255.0) as u8;
            }
        }
    }

    Arc::new(IconData {
        rgba: out,
        width: OUT_SIZE as u32,
        height: OUT_SIZE as u32,
    })
}
