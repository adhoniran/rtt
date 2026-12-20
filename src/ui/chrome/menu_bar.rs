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

//! Top menu bar (`File`, `Edit`, `View`, `Options`, `Help`) for [`RttApp`].

use crate::model::ThemeMode;
use crate::ui::RttApp;
use crate::ui::theme::apply_egui_theme;
use egui::{ViewportCommand, WindowLevel};

impl RttApp {
    pub(in crate::ui) fn render_menu_bar(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let m_file = self.strings.get("menu_file", "File").to_string();
        let m_edit = self.strings.get("menu_edit", "Edit").to_string();
        let m_view = self.strings.get("menu_view", "View").to_string();
        let m_opts = self.strings.get("menu_options", "Options").to_string();
        let m_help = self.strings.get("menu_help", "Help").to_string();

        egui::Panel::top("rtt_menubar").show(ui, |ui| {
            egui::MenuBar::new().ui(ui, |ui| {
                ui.menu_button(m_file, |ui| self.render_file_menu(ui, ctx));
                ui.menu_button(m_edit, |ui| self.render_edit_menu(ui, ctx));
                ui.menu_button(m_view, |ui| self.render_view_menu(ui, ctx));
                ui.menu_button(m_opts, |ui| self.render_options_menu(ui, ctx));
                ui.menu_button(m_help, |ui| self.render_help_menu(ui));
            });
        });
    }

    fn render_file_menu(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let lbl_ping = self
            .strings
            .get("ping_options", "Ping Options (F4)")
            .to_string();
        let lbl_load = self
            .strings
            .get("load_from_file", "Load Addresses From File...")
            .to_string();
        let lbl_export = self
            .strings
            .get("save_selected", "Export Report...")
            .to_string();
        let lbl_exit = self.strings.get("menu_exit", "Exit").to_string();

        if ui.button(lbl_ping).clicked() {
            self.dialogs.open_ping_options(&self.cfg);
            ui.close();
        }
        if ui.button(lbl_load).clicked() {
            self.load_hosts_from_file_dialog(ctx);
            ui.close();
        }
        if ui.button(lbl_export).clicked() {
            let orders = self.selected_or_all_orders();
            self.export_rows_dialog(ctx, &orders);
            ui.close();
        }
        ui.separator();
        if ui.button(lbl_exit).clicked() {
            self.save_config();
            ctx.send_viewport_cmd(ViewportCommand::Close);
            ui.close();
        }
    }

    fn render_edit_menu(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let lbl_all = self
            .strings
            .get("menu_select_all", "Select All")
            .to_string();
        let lbl_copy = self
            .strings
            .get("copy_selected", "Copy Selected Rows")
            .to_string();
        let lbl_dis = self
            .strings
            .get("disable_selected", "Disable Selected")
            .to_string();
        let lbl_ena = self
            .strings
            .get("enable_selected", "Enable Selected")
            .to_string();

        if ui.button(lbl_all).clicked() {
            self.table.selected_orders = self.snapshot.hosts.iter().map(|h| h.spec.order).collect();
            ui.close();
        }
        if ui.button(lbl_copy).clicked() {
            let orders = self.selected_or_all_orders();
            self.copy_rows_to_clipboard(ctx, &orders);
            ui.close();
        }
        ui.separator();
        if ui.button(lbl_dis).clicked() {
            let orders: Vec<usize> = self.table.selected_orders.iter().copied().collect();
            self.set_hosts_disabled(&orders, true);
            ui.close();
        }
        if ui.button(lbl_ena).clicked() {
            let orders: Vec<usize> = self.table.selected_orders.iter().copied().collect();
            self.set_hosts_disabled(&orders, false);
            ui.close();
        }
    }

    fn render_view_menu(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let lbl_cols = self
            .strings
            .get("choose_columns", "Choose Columns")
            .to_string();
        let lbl_zebra = self
            .strings
            .get("mark_odd_even", "Mark Odd/Even Rows")
            .to_string();
        let lbl_hide = self
            .strings
            .get("hide_disabled", "Hide Disabled Items")
            .to_string();
        let lbl_font = self.strings.get("font_label", "Font:").to_string();
        let lbl_mono = self
            .strings
            .get("font_monospace", "Monospace Font")
            .to_string();
        let lbl_dark = self.strings.get("theme_dark", "Modern Dark").to_string();
        let lbl_light = self.strings.get("theme_light", "Modern Light").to_string();
        let lbl_black = self
            .strings
            .get("theme_black", "Black Background (High Contrast)")
            .to_string();

        if ui.button(lbl_cols).clicked() {
            self.dialogs.open_choose_columns(&self.cfg);
            ui.close();
        }
        let mut changed_theme = ui
            .checkbox(&mut self.cfg.view.mark_odd_even_rows, lbl_zebra)
            .changed();
        if ui
            .checkbox(&mut self.cfg.view.hide_disabled_items, lbl_hide)
            .changed()
        {
            self.save_config();
        }
        ui.separator();
        for (mode, label) in [
            (ThemeMode::ModernDark, lbl_dark),
            (ThemeMode::ModernLight, lbl_light),
            (ThemeMode::BlackBackground, lbl_black),
        ] {
            changed_theme |= ui
                .radio_value(&mut self.cfg.view.theme_mode, mode, label)
                .changed();
        }
        ui.separator();
        ui.horizontal(|ui| {
            ui.label(lbl_font);
            changed_theme |= ui
                .add(egui::Slider::new(&mut self.cfg.view.font_size, 10.0..=22.0))
                .changed();
        });
        changed_theme |= ui
            .checkbox(&mut self.cfg.view.font_monospace, lbl_mono)
            .changed();
        if changed_theme {
            apply_egui_theme(
                ctx,
                self.cfg.view.theme_mode,
                self.cfg.view.font_size,
                self.cfg.view.font_monospace,
            );
            self.save_config();
        }
    }

    fn render_options_menu(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let lbl_adv = self
            .strings
            .get("advanced_options", "Advanced Options (F9)")
            .to_string();
        let lbl_lower = self
            .strings
            .get("show_lower_pane", "Show Lower Pane")
            .to_string();
        let lbl_hires = self
            .strings
            .get("high_res", "High Resolution (µs)")
            .to_string();
        let lbl_top = self
            .strings
            .get("always_on_top", "Always On Top")
            .to_string();
        let lbl_min = self
            .strings
            .get("minimize_on_start", "Minimize on Start (Start As Hidden)")
            .to_string();

        if ui.button(lbl_adv).clicked() {
            self.dialogs.open_advanced_options(&self.cfg);
            ui.close();
        }
        let lbl_udp = self
            .strings
            .get("btn_udp_payloads", "Manage UDP Payloads...")
            .to_string();
        if ui.button(lbl_udp).clicked() {
            self.udp_payloads_dialog.open_with(&self.cfg.udp_payloads);
            ui.close();
        }
        if ui
            .checkbox(&mut self.cfg.view.show_lower_pane, lbl_lower)
            .changed()
            || ui
                .checkbox(&mut self.cfg.view.high_resolution_ping_time, lbl_hires)
                .changed()
        {
            self.save_config();
        }
        if ui
            .checkbox(&mut self.cfg.view.always_on_top, lbl_top)
            .changed()
        {
            let lvl = if self.cfg.view.always_on_top {
                WindowLevel::AlwaysOnTop
            } else {
                WindowLevel::Normal
            };
            ctx.send_viewport_cmd(ViewportCommand::WindowLevel(lvl));
            self.save_config();
        }
        if ui
            .checkbox(&mut self.cfg.view.put_icon_on_tray, lbl_min)
            .changed()
        {
            self.cfg.view.start_as_hidden = self.cfg.view.put_icon_on_tray;
            self.save_config();
        }
    }

    fn render_help_menu(&mut self, ui: &mut egui::Ui) {
        let lbl_lang = self
            .strings
            .get("menu_generate_lang", "Generate rtt_lng.ini...")
            .to_string();
        let lbl_about = self.strings.get("dlg_about_title", "About RTT").to_string();

        if ui.button(lbl_lang).clicked() {
            let path = crate::i18n::default_lang_file_path();
            match self.strings.save_template(&path) {
                Ok(()) => self.notify(format!("Language template saved to {}", path.display())),
                Err(e) => self.notify(format!("Failed to generate language file: {e}")),
            }
            ui.close();
        }
        if ui.button(lbl_about).clicked() {
            self.dialogs.show_about = true;
            ui.close();
        }
    }
}
