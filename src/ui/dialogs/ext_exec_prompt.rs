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

//! Security confirmation modal for external alert commands loaded from `/cfg`.

use crate::config::AppConfig;
use crate::i18n::Strings;
use crate::ui::theme::Palette;
use egui::RichText;

pub(crate) enum ExternalExecPromptOutcome {
    Pending,
    Allow(bool, bool),
    Deny,
}

pub(crate) fn render_external_exec_prompt(
    ctx: &egui::Context,
    pending: Option<(bool, bool)>,
    external_config_label: Option<&str>,
    cfg: &AppConfig,
    strings: &Strings,
    pal: &Palette,
) -> ExternalExecPromptOutcome {
    let Some((want_fail, want_success)) = pending else {
        return ExternalExecPromptOutcome::Pending;
    };
    let mut outcome = ExternalExecPromptOutcome::Pending;
    let title = strings.get(
        "dlg_ext_cfg_title",
        "External Configuration Security Warning",
    );
    egui::Window::new(title)
        .collapsible(false)
        .resizable(false)
        .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
        .show(ctx, |ui| {
            let src = external_config_label.unwrap_or("external configuration");
            ui.label(
                RichText::new(format!(
                    "The external configuration ({src}) enables automatic command execution on ping events:"
                ))
                .color(pal.warn)
                .strong(),
            );
            ui.add_space(4.0);
            if want_fail {
                ui.monospace(format!("On Fail: {}", cfg.advanced.exec_on_fail_cmd));
            }
            if want_success {
                ui.monospace(format!(
                    "On Recovery: {}",
                    cfg.advanced.exec_on_success_cmd
                ));
            }
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                let allow_lbl = strings.get("btn_allow_ext_cmds", "Allow External Commands");
                if ui.button(RichText::new(allow_lbl).color(pal.fail)).clicked() {
                    outcome = ExternalExecPromptOutcome::Allow(want_fail, want_success);
                }
                let deny_lbl = strings.get("btn_keep_disabled", "Keep Disabled");
                if ui.button(deny_lbl).clicked() {
                    outcome = ExternalExecPromptOutcome::Deny;
                }
            });
        });
    outcome
}
