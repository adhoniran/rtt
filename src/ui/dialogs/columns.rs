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

//! Choose Columns modal dialog for toggling visible upper-table metrics.

use super::DialogsState;
use crate::i18n::Strings;
use crate::model::ColumnId;
use egui::{Align, Layout, ScrollArea};

/// Renders the Choose Columns dialog, returning the new column selection when applied.
pub fn render_choose_columns_dialog(
    ctx: &egui::Context,
    state: &mut DialogsState,
    strings: &Strings,
) -> Option<Vec<ColumnId>> {
    if !state.show_choose_columns {
        return None;
    }

    let mut applied = None;
    let mut open = state.show_choose_columns;

    egui::Window::new(strings.get("dlg_cols_title", "Choose Columns"))
        .open(&mut open)
        .default_size([400.0, 480.0])
        .resizable(true)
        .collapsible(false)
        .show(ctx, |ui| {
            ui.horizontal(|ui| {
                if ui
                    .button(strings.get("btn_select_all", "Select All"))
                    .clicked()
                {
                    state.draft_columns = ColumnId::all().to_vec();
                }
                if ui
                    .button(strings.get("btn_default_cols", "Essential Defaults"))
                    .clicked()
                {
                    state.draft_columns = vec![
                        ColumnId::HostName,
                        ColumnId::IpAddress,
                        ColumnId::MacAddress,
                        ColumnId::LastPingStatus,
                        ColumnId::LastPingTime,
                        ColumnId::AveragePingTime,
                        ColumnId::MinimumPingTime,
                        ColumnId::MaximumPingTime,
                        ColumnId::SucceedCount,
                        ColumnId::FailedCount,
                        ColumnId::PercentFailed,
                        ColumnId::Description,
                    ];
                }
            });
            ui.separator();
            ScrollArea::vertical().max_height(350.0).show(ui, |ui| {
                for col in ColumnId::all() {
                    let mut checked = state.draft_columns.contains(&col);
                    if ui
                        .checkbox(&mut checked, strings.column_header(col))
                        .changed()
                    {
                        if checked {
                            if !state.draft_columns.contains(&col) {
                                state.draft_columns.push(col);
                            }
                        } else if state.draft_columns.len() > 1 {
                            state.draft_columns.retain(|&c| c != col);
                        }
                    }
                }
            });
            ui.separator();
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui.button(strings.get("btn_cancel", "Cancel")).clicked() {
                    state.show_choose_columns = false;
                }
                if ui.button(strings.get("btn_apply", "Apply")).clicked() {
                    applied = Some(state.draft_columns.clone());
                    state.show_choose_columns = false;
                }
            });
        });

    if !open {
        state.show_choose_columns = false;
    }
    applied
}
