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

//! Toolbar actions, host search filter, display mode pills, and KPI banner shell for [`RttApp`].

use crate::engine::EngineCommand;
use crate::model::DisplayMode;
use crate::ui::RttApp;
use crate::ui::theme::Palette;
use egui::RichText;

impl RttApp {
    pub(in crate::ui) fn render_toolbar_and_kpis(&mut self, ui: &mut egui::Ui, pal: &Palette) {
        egui::Panel::top("rtt_toolbar")
            .frame(
                egui::Frame::new()
                    .fill(pal.bg_surface)
                    .inner_margin(egui::Margin::symmetric(12, 8))
                    .stroke(egui::Stroke::new(1.0, pal.border)),
            )
            .show(ui, |ui| {
                self.render_toolbar_controls(ui, pal);
                ui.add_space(4.0);
                self.render_kpi_strip(ui, pal);
            });
    }

    fn render_toolbar_controls(&mut self, ui: &mut egui::Ui, pal: &Palette) {
        ui.horizontal_wrapped(|ui| {
            if self.snapshot.running {
                let stop_lbl = self.strings.get("btn_stop", "■ Stop (F5)");
                if ui
                    .button(RichText::new(stop_lbl).strong().color(pal.fail))
                    .clicked()
                {
                    self.send_cmd(EngineCommand::Stop);
                }
            } else {
                let start_lbl = self.strings.get("btn_start", "▶ Start (F5)");
                if ui
                    .button(RichText::new(start_lbl).strong().color(pal.ok))
                    .clicked()
                {
                    self.send_cmd(EngineCommand::Start);
                }
            }

            if ui
                .button(self.strings.get("btn_ping_now", "↻ Ping Now"))
                .clicked()
            {
                self.send_cmd(EngineCommand::PingOnceNow);
            }
            if ui
                .button(self.strings.get("btn_reset", "⌫ Reset (F8)"))
                .clicked()
            {
                self.send_cmd(EngineCommand::ResetStats);
            }
            ui.separator();
            if ui
                .button(self.strings.get("btn_options", "⚙ Options (F4)"))
                .clicked()
            {
                self.dialogs.open_ping_options(&self.cfg);
            }
            if ui
                .button(self.strings.get("btn_advanced", "⚡ Advanced (F9)"))
                .clicked()
            {
                self.dialogs.open_advanced_options(&self.cfg);
            }
            if ui
                .button(self.strings.get("btn_columns", "▤ Columns"))
                .clicked()
            {
                self.dialogs.open_choose_columns(&self.cfg);
            }
            if ui
                .button(self.strings.get("btn_export", "⬇ Export"))
                .clicked()
            {
                let orders = self.selected_or_all_orders();
                self.export_rows_dialog(ui.ctx(), &orders);
            }

            ui.separator();
            ui.add(
                egui::TextEdit::singleline(&mut self.search_query)
                    .desired_width(210.0)
                    .hint_text(self.strings.get(
                        "search_placeholder",
                        "Filter host, IP, MAC, or description...",
                    )),
            );

            let mut disp_changed = false;
            for (mode, key, fallback) in [
                (DisplayMode::All, "display_all", "All"),
                (DisplayMode::SucceededOnly, "display_ok", "Succeeded"),
                (DisplayMode::FailedOnly, "display_fail", "Failed"),
            ] {
                disp_changed |= ui
                    .selectable_value(
                        &mut self.cfg.view.display_mode,
                        mode,
                        self.strings.get(key, fallback),
                    )
                    .changed();
            }
            if disp_changed {
                self.save_config();
            }
        });
    }
}
