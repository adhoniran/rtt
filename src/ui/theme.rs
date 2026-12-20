// SPDX-FileCopyrightText: 2027 Adhoniran Gomes
// SPDX-License-Identifier: GPL-3.0-only
// SPDX-FileNotice:
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, version 3 of the License only.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program. If not, see <https://www.gnu.org/licenses/>.

use crate::model::ThemeMode;
use egui::{Color32, CornerRadius, FontFamily, FontId, Margin, Stroke, Style, TextStyle, Visuals};

/// Active semantic color palette derived from [`ThemeMode`].
#[derive(Debug, Clone, Copy)]
pub struct Palette {
    /// Primary application window background.
    pub bg_canvas: Color32,
    /// Elevated container fill for panels, toolbars, and modal windows.
    pub bg_surface: Color32,
    /// Button and badge surface background.
    pub bg_elevated: Color32,
    /// Even-row table fill for custom zebra striping.
    pub bg_row_even: Color32,
    /// Odd-row table fill for custom zebra striping.
    pub bg_row_odd: Color32,
    /// Collapsible group header row background.
    pub bg_group: Color32,
    /// Highlight fill for selected table rows.
    pub bg_selected: Color32,
    /// Subtle hairline border and divider color.
    pub border: Color32,
    /// High-contrast body and header foreground color.
    pub text_primary: Color32,
    /// Secondary muted foreground color for hints and metadata.
    pub text_muted: Color32,
    /// Primary accent hue used for latencies, links, and group headings.
    pub accent: Color32,
    /// Foreground color for healthy/online status badges.
    pub ok: Color32,
    /// Translucent background fill for healthy status badges.
    pub ok_bg: Color32,
    /// Foreground color for failure/error counters and badges.
    pub fail: Color32,
    /// Translucent background fill for failed status badges.
    pub fail_bg: Color32,
    /// Foreground color for paused/disabled target indicators.
    pub warn: Color32,
    /// Translucent background fill for paused target badges.
    pub warn_bg: Color32,
    /// Foreground color for waiting/unprobed targets.
    pub idle: Color32,
    /// Translucent background fill for waiting/unprobed badges.
    pub idle_bg: Color32,
}

/// Builds the color [`Palette`] corresponding to `mode`.
#[must_use]
pub fn palette_for(mode: ThemeMode) -> Palette {
    match mode {
        ThemeMode::ModernDark => Palette {
            bg_canvas: Color32::from_rgb(15, 20, 27),
            bg_surface: Color32::from_rgb(22, 29, 39),
            bg_elevated: Color32::from_rgb(29, 38, 51),
            bg_row_even: Color32::from_rgb(20, 26, 35),
            bg_row_odd: Color32::from_rgb(25, 33, 44),
            bg_group: Color32::from_rgb(31, 42, 58),
            bg_selected: Color32::from_rgba_unmultiplied(56, 189, 248, 50),
            border: Color32::from_rgb(44, 56, 74),
            text_primary: Color32::from_rgb(230, 237, 245),
            text_muted: Color32::from_rgb(142, 160, 184),
            accent: Color32::from_rgb(56, 189, 248),
            ok: Color32::from_rgb(74, 222, 128),
            ok_bg: Color32::from_rgba_unmultiplied(34, 197, 94, 34),
            fail: Color32::from_rgb(248, 113, 113),
            fail_bg: Color32::from_rgba_unmultiplied(239, 68, 68, 36),
            warn: Color32::from_rgb(251, 191, 36),
            warn_bg: Color32::from_rgba_unmultiplied(245, 158, 11, 34),
            idle: Color32::from_rgb(148, 163, 184),
            idle_bg: Color32::from_rgba_unmultiplied(148, 163, 184, 28),
        },
        ThemeMode::ModernLight => Palette {
            bg_canvas: Color32::from_rgb(244, 247, 251),
            bg_surface: Color32::from_rgb(255, 255, 255),
            bg_elevated: Color32::from_rgb(238, 242, 248),
            bg_row_even: Color32::from_rgb(255, 255, 255),
            bg_row_odd: Color32::from_rgb(246, 249, 253),
            bg_group: Color32::from_rgb(229, 236, 246),
            bg_selected: Color32::from_rgba_unmultiplied(14, 165, 233, 42),
            border: Color32::from_rgb(213, 222, 235),
            text_primary: Color32::from_rgb(15, 23, 42),
            text_muted: Color32::from_rgb(94, 108, 132),
            accent: Color32::from_rgb(2, 132, 199),
            ok: Color32::from_rgb(21, 128, 61),
            ok_bg: Color32::from_rgba_unmultiplied(34, 197, 94, 34),
            fail: Color32::from_rgb(185, 28, 28),
            fail_bg: Color32::from_rgba_unmultiplied(239, 68, 68, 30),
            warn: Color32::from_rgb(180, 83, 9),
            warn_bg: Color32::from_rgba_unmultiplied(245, 158, 11, 30),
            idle: Color32::from_rgb(100, 116, 139),
            idle_bg: Color32::from_rgba_unmultiplied(100, 116, 139, 22),
        },
        ThemeMode::BlackBackground => Palette {
            bg_canvas: Color32::BLACK,
            bg_surface: Color32::BLACK,
            bg_elevated: Color32::from_rgb(18, 18, 18),
            bg_row_even: Color32::BLACK,
            bg_row_odd: Color32::from_rgb(16, 16, 16),
            bg_group: Color32::from_rgb(28, 28, 28),
            bg_selected: Color32::from_rgba_unmultiplied(59, 130, 246, 90),
            border: Color32::from_rgb(56, 56, 56),
            text_primary: Color32::WHITE,
            text_muted: Color32::from_rgb(175, 175, 175),
            accent: Color32::from_rgb(96, 165, 250),
            ok: Color32::from_rgb(100, 255, 140),
            ok_bg: Color32::from_rgba_unmultiplied(34, 197, 94, 40),
            fail: Color32::from_rgb(255, 105, 105),
            fail_bg: Color32::from_rgba_unmultiplied(239, 68, 68, 45),
            warn: Color32::from_rgb(255, 210, 80),
            warn_bg: Color32::from_rgba_unmultiplied(245, 158, 11, 40),
            idle: Color32::from_rgb(180, 180, 180),
            idle_bg: Color32::from_rgba_unmultiplied(160, 160, 160, 30),
        },
    }
}

/// Applies theme colors, spacing, and typography sizes to the active [`egui::Context`].
pub fn apply_egui_theme(ctx: &egui::Context, mode: ThemeMode, font_size: f32, mono: bool) {
    let pal = palette_for(mode);
    let mut visuals = match mode {
        ThemeMode::ModernLight => Visuals::light(),
        ThemeMode::ModernDark | ThemeMode::BlackBackground => Visuals::dark(),
    };

    visuals.panel_fill = pal.bg_canvas;
    visuals.window_fill = pal.bg_surface;
    visuals.faint_bg_color = pal.bg_row_odd;
    visuals.extreme_bg_color = pal.bg_canvas;
    visuals.override_text_color = Some(pal.text_primary);
    visuals.selection.bg_fill = pal.bg_selected;
    visuals.selection.stroke = Stroke::new(1.0, pal.accent);
    visuals.window_stroke = Stroke::new(1.0, pal.border);
    visuals.window_corner_radius = CornerRadius::same(10);

    visuals.widgets.noninteractive.bg_fill = pal.bg_surface;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0, pal.border);
    visuals.widgets.inactive.bg_fill = pal.bg_elevated;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0, pal.border);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(6);
    visuals.widgets.hovered.bg_fill = pal.bg_group;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0, pal.accent);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(6);
    visuals.widgets.active.bg_fill = pal.bg_selected;
    visuals.widgets.active.corner_radius = CornerRadius::same(6);

    let mut style = Style {
        visuals,
        ..Default::default()
    };
    style.spacing.item_spacing = egui::vec2(8.0, 6.0);
    style.spacing.button_padding = egui::vec2(10.0, 5.0);
    style.spacing.window_margin = Margin::same(14);

    let family = if mono {
        FontFamily::Monospace
    } else {
        FontFamily::Proportional
    };
    let sz = font_size.clamp(10.0, 24.0);
    style
        .text_styles
        .insert(TextStyle::Body, FontId::new(sz, family.clone()));
    style
        .text_styles
        .insert(TextStyle::Button, FontId::new(sz, family.clone()));
    style.text_styles.insert(
        TextStyle::Small,
        FontId::new((sz - 1.5).max(9.0), family.clone()),
    );
    style.text_styles.insert(
        TextStyle::Heading,
        FontId::new(sz + 3.5, FontFamily::Proportional),
    );
    style.text_styles.insert(
        TextStyle::Monospace,
        FontId::new((sz - 0.5).max(9.5), FontFamily::Monospace),
    );

    let theme = match mode {
        ThemeMode::ModernLight => egui::Theme::Light,
        ThemeMode::ModernDark | ThemeMode::BlackBackground => egui::Theme::Dark,
    };
    ctx.set_theme(theme);
    ctx.set_style_of(theme, style);
}

/// Draws a rounded status badge pill with semantic foreground and background colors.
pub fn draw_status_pill(ui: &mut egui::Ui, label: &str, fg: Color32, bg: Color32) {
    egui::Frame::new()
        .fill(bg)
        .stroke(Stroke::new(1.0, fg.gamma_multiply(0.45)))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::symmetric(8, 2))
        .show(ui, |ui| {
            ui.label(egui::RichText::new(label).color(fg).strong().small());
        });
}
