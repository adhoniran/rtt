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

//! Conditional horizontal `ScrollArea` wrapper shared by upper and lower `egui_extras` tables.

use egui::scroll_area::ScrollBarVisibility;

/// Wraps an `egui_extras::TableBuilder` in a horizontal `ScrollArea` whose scrollbar
/// only appears when total rendered column widths exceed the available container width.
pub(super) fn with_horizontal_table_scroll(
    ui: &mut egui::Ui,
    id_salt: &str,
    default_col_widths: &[f32],
    header_height: f32,
    build_table: impl FnOnce(&mut egui::Ui, f32, &mut Vec<f32>) -> bool,
) {
    let col_count = default_col_widths.len();
    let spacing_per_col =
        ui.visuals().table.cell_margin.sum().x + ui.visuals().table_resize_stroke().width;
    let vscroll_reserve = ui.spacing().scroll.allocated_width();
    let default_total_w =
        default_col_widths.iter().sum::<f32>() + (col_count as f32) * spacing_per_col;

    // Cache last measured rendered column sum so user column resizing updates horizontal scroll bounds immediately.
    let cache_id = ui.make_persistent_id(format!("{id_salt}_measured_w"));
    let desired_w = ui
        .data(|d| d.get_temp::<(usize, f32)>(cache_id))
        .filter(|(cached_cnt, _)| *cached_cnt == col_count)
        .map_or(default_total_w, |(_, width)| width);

    let outer_avail = ui.available_size();
    let mut measured_widths: Vec<f32> = Vec::new();
    let mut vscroll_active = false;

    let out = egui::ScrollArea::horizontal()
        .id_salt(id_salt)
        .auto_shrink([false, false])
        .scroll_bar_visibility(ScrollBarVisibility::VisibleWhenNeeded)
        .show(ui, |ui| {
            let inner_avail_w = outer_avail.x.max(80.0);
            let inner_avail_h = ui.available_height().max(40.0);
            let target_w = desired_w.max(inner_avail_w);
            let body_max_h = (inner_avail_h - header_height - 10.0).max(24.0);

            let table_rect =
                egui::Rect::from_min_size(ui.cursor().min, egui::vec2(target_w, inner_avail_h));
            let mut table_ui = ui.new_child(
                egui::UiBuilder::new()
                    .max_rect(table_rect)
                    .layout(egui::Layout::top_down(egui::Align::Min)),
            );
            vscroll_active = build_table(&mut table_ui, body_max_h, &mut measured_widths);

            let actual_w = compute_total_width(
                &measured_widths,
                col_count,
                spacing_per_col,
                vscroll_active,
                vscroll_reserve,
                desired_w,
            );
            ui.set_min_width(actual_w);
            ui.set_min_height(inner_avail_h);
            ui.advance_cursor_after_rect(egui::Rect::from_min_size(
                table_rect.min,
                egui::vec2(actual_w, inner_avail_h),
            ));
        });

    let hscroll_needed = out.content_size.x > out.inner_rect.width() + 0.5;
    #[cfg(test)]
    ui.ctx().data_mut(|d| {
        d.insert_temp(
            egui::Id::unique(format!("{id_salt}_needed")),
            hscroll_needed,
        );
    });
    let _ = hscroll_needed;

    if measured_widths.len() == col_count {
        let actual_w = compute_total_width(
            &measured_widths,
            col_count,
            spacing_per_col,
            vscroll_active,
            vscroll_reserve,
            desired_w,
        );
        ui.data_mut(|d| d.insert_temp(cache_id, (col_count, actual_w)));
    }
}

fn compute_total_width(
    measured_widths: &[f32],
    col_count: usize,
    spacing_per_col: f32,
    vscroll_active: bool,
    vscroll_reserve: f32,
    fallback: f32,
) -> f32 {
    if measured_widths.len() != col_count {
        return fallback;
    }
    measured_widths.iter().sum::<f32>()
        + (col_count as f32) * spacing_per_col
        + if vscroll_active { vscroll_reserve } else { 0.0 }
}
