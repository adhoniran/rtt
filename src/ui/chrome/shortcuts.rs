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

//! Keyboard shortcut handling (`F4`, `F5`, `F8`, `F9`, `Space`, `Ctrl+C/S/O`) for [`RttApp`].

use crate::engine::EngineCommand;
use crate::ui::RttApp;
use egui::Key;

impl RttApp {
    pub(in crate::ui) fn handle_shortcuts(&mut self, ctx: &egui::Context) {
        if ctx.egui_wants_keyboard_input() {
            let (f4, f9) = ctx.input(|i| (i.key_pressed(Key::F4), i.key_pressed(Key::F9)));
            if f4 {
                self.dialogs.open_ping_options(&self.cfg);
            }
            if f9 {
                self.dialogs.open_advanced_options(&self.cfg);
            }
            return;
        }

        let (f4, f5, f8, f9, space, copy, save, open) = ctx.input(|i| {
            (
                i.key_pressed(Key::F4),
                i.key_pressed(Key::F5),
                i.key_pressed(Key::F8),
                i.key_pressed(Key::F9),
                i.key_pressed(Key::Space),
                i.modifiers.command && i.key_pressed(Key::C),
                i.modifiers.command && i.key_pressed(Key::S),
                i.modifiers.command && i.key_pressed(Key::O),
            )
        });

        if f4 {
            self.dialogs.open_ping_options(&self.cfg);
        }
        if f5 {
            let cmd = if self.snapshot.running {
                EngineCommand::Stop
            } else {
                EngineCommand::Start
            };
            self.send_cmd(cmd);
        }
        if f8 {
            self.send_cmd(EngineCommand::ResetStats);
        }
        if f9 {
            self.dialogs.open_advanced_options(&self.cfg);
        }
        if space && !self.table.selected_orders.is_empty() {
            let orders: Vec<usize> = self.table.selected_orders.iter().copied().collect();
            let disable = self
                .snapshot
                .hosts
                .iter()
                .any(|h| self.table.selected_orders.contains(&h.spec.order) && !h.disabled);
            self.set_hosts_disabled(&orders, disable);
        }
        if copy && !self.table.selected_orders.is_empty() {
            let orders: Vec<usize> = self.table.selected_orders.iter().copied().collect();
            self.copy_rows_to_clipboard(ctx, &orders);
        }
        if save {
            let orders = self.selected_or_all_orders();
            self.export_rows_dialog(ctx, &orders);
        }
        if open {
            self.load_hosts_from_file_dialog(ctx);
        }
    }
}
