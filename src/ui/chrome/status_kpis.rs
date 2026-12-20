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

//! Live KPI summary strip and transient status toast rendering for [`RttApp`].

use crate::ui::RttApp;
use crate::ui::theme::{Palette, draw_status_pill};
use egui::RichText;
use std::time::Duration;

impl RttApp {
    pub(in crate::ui) fn render_kpi_strip(&self, ui: &mut egui::Ui, pal: &Palette) {
        ui.horizontal_wrapped(|ui| {
            let total = self.snapshot.hosts.len();
            let ok = self
                .snapshot
                .hosts
                .iter()
                .filter(|h| !h.disabled && h.last_ping_succeeded == Some(true))
                .count();
            let fail = self
                .snapshot
                .hosts
                .iter()
                .filter(|h| !h.disabled && h.last_ping_succeeded == Some(false))
                .count();
            let disabled = self.snapshot.hosts.iter().filter(|h| h.disabled).count();

            draw_status_pill(
                ui,
                &format!("{}: {total}", self.strings.get("kpi_targets", "Targets")),
                pal.text_primary,
                pal.bg_elevated,
            );
            draw_status_pill(
                ui,
                &format!("{}: {ok}", self.strings.get("kpi_online", "Online")),
                pal.ok,
                pal.ok_bg,
            );
            draw_status_pill(
                ui,
                &format!("{}: {fail}", self.strings.get("kpi_failed", "Failed")),
                pal.fail,
                pal.fail_bg,
            );
            if disabled > 0 {
                draw_status_pill(
                    ui,
                    &format!("{}: {disabled}", self.strings.get("kpi_paused", "Paused")),
                    pal.warn,
                    pal.warn_bg,
                );
            }
            draw_status_pill(
                ui,
                &format!(
                    "{}: {}",
                    self.strings.get("kpi_cycles", "Cycles"),
                    self.snapshot.completed_cycles
                ),
                pal.accent,
                pal.bg_elevated,
            );
            if let Some(last) = self.snapshot.last_cycle_time {
                ui.label(
                    RichText::new(format!(
                        "{}: {}",
                        self.strings.get("kpi_last_cycle", "Last cycle"),
                        last.format("%H:%M:%S")
                    ))
                    .small()
                    .color(pal.text_muted),
                );
            }
            if let Some((msg, at)) = &self.status_toast
                && at.elapsed() < Duration::from_secs(6)
            {
                ui.label(RichText::new(format!("• {msg}")).small().color(pal.accent));
            }
        });
    }
}
