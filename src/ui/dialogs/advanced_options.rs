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

//! Advanced Options modal dialog (`F9`) for concurrency limits, alert chimes/commands, and logging.

use super::DialogsState;
use crate::engine::audio::trigger_beep;
use crate::i18n::Strings;
use crate::model::{AdvancedOptions, AutoExportFormat, BeepMode, LogFormat, LowerPaneMode};
use crate::ui::file_jobs::{FileJobsChannel, SavePathTarget};
use crate::ui::theme::Palette;
use egui::{Align, Layout, RichText, ScrollArea, TextEdit};

/// Renders the Advanced Options modal dialog (`F9`), returning updated options when saved.
pub fn render_advanced_options_dialog(
    ctx: &egui::Context,
    state: &mut DialogsState,
    strings: &Strings,
    pal: &Palette,
) -> Option<AdvancedOptions> {
    if !state.show_advanced_options {
        return None;
    }

    let mut committed = None;
    let mut open = state.show_advanced_options;

    egui::Window::new(strings.get("dlg_adv_title", "Advanced Options (F9)"))
        .open(&mut open)
        .default_size([660.0, 560.0])
        .resizable(true)
        .collapsible(false)
        .show(ctx, |ui| {
            ScrollArea::vertical().max_height(460.0).show(ui, |ui| {
                render_adv_perf_section(ui, &mut state.draft_advanced, strings);
                ui.separator();
                render_adv_alerts_section(ui, &mut state.draft_advanced, strings, pal);
                ui.separator();
                render_adv_logging_section(
                    ui,
                    &mut state.draft_advanced,
                    &state.file_jobs,
                    strings,
                );
            });

            ui.separator();
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui.button(strings.get("btn_cancel", "Cancel")).clicked() {
                    state.show_advanced_options = false;
                }
                let save_lbl = strings.get("btn_save", "Save Options");
                if ui
                    .button(RichText::new(save_lbl).strong().color(pal.ok))
                    .clicked()
                {
                    committed = Some(state.draft_advanced.clone());
                    state.show_advanced_options = false;
                }
            });
        });

    if !open {
        state.show_advanced_options = false;
    }
    committed
}

fn render_adv_perf_section(ui: &mut egui::Ui, draft: &mut AdvancedOptions, strings: &Strings) {
    ui.heading(strings.get("adv_sec_perf", "Performance & Lower Pane"));
    egui::Grid::new("adv_perf_grid")
        .num_columns(2)
        .spacing([14.0, 6.0])
        .show(ui, |ui| {
            ui.label(strings.get(
                "adv_max_concurrent",
                "Maximum concurrent pings (default 500):",
            ));
            ui.add(egui::DragValue::new(&mut draft.max_concurrent_pings).range(1..=5000));
            ui.end_row();

            ui.label(strings.get(
                "adv_max_accumulated",
                "Maximum accumulated pings in memory (default 50,000):",
            ));
            ui.add(
                egui::DragValue::new(&mut draft.max_accumulated_pings)
                    .range(100..=1_000_000)
                    .speed(100),
            );
            ui.end_row();

            ui.label(strings.get("adv_lower_mode", "Lower Pane Mode:"));
            ui.vertical(|ui| {
                for (mode, label) in [
                    (
                        LowerPaneMode::AllPings,
                        strings.get("adv_lower_all", "Add a line for every ping"),
                    ),
                    (
                        LowerPaneMode::StatusChangesOnly,
                        strings.get("adv_lower_changes", "Add a line only on status change"),
                    ),
                    (
                        LowerPaneMode::FailedOnly,
                        strings.get("adv_lower_failed", "Add failed pings only"),
                    ),
                    (
                        LowerPaneMode::Disabled,
                        strings.get(
                            "adv_lower_disabled",
                            "Do not add pings to lower pane (saves RAM)",
                        ),
                    ),
                ] {
                    ui.radio_value(&mut draft.lower_pane_mode, mode, label);
                }
            });
            ui.end_row();
        });
}

fn render_adv_alerts_section(
    ui: &mut egui::Ui,
    draft: &mut AdvancedOptions,
    strings: &Strings,
    pal: &Palette,
) {
    ui.heading(strings.get("adv_sec_alerts", "Sound Alerts & External Commands"));
    ui.horizontal(|ui| {
        ui.checkbox(
            &mut draft.beep_on_fail,
            strings.get("adv_beep_fail", "Beep on failure"),
        );
        ui.checkbox(
            &mut draft.beep_on_success_after_fail,
            strings.get("adv_beep_recovery", "Beep on recovery after failure"),
        );
        egui::ComboBox::from_id_salt("beep_type_combo")
            .selected_text(format!("{:?}", draft.beep_type))
            .show_ui(ui, |ui| {
                for mode in [
                    BeepMode::SystemDefault,
                    BeepMode::ShortAlert,
                    BeepMode::DoubleBeep,
                    BeepMode::RecoveryChime,
                ] {
                    ui.selectable_value(&mut draft.beep_type, mode, format!("{mode:?}"));
                }
            });
        if ui
            .button(strings.get("adv_test_sound", "Test Sound"))
            .clicked()
        {
            trigger_beep(draft.beep_type);
        }
    });

    ui.horizontal(|ui| {
        ui.label(strings.get(
            "adv_fail_threshold",
            "Consecutive failures required before alert/command:",
        ));
        ui.add(egui::DragValue::new(&mut draft.consecutive_fail_threshold).range(1..=1000));
    });

    ui.checkbox(
        &mut draft.exec_on_fail,
        strings.get("adv_exec_fail", "Execute command on ping failure:"),
    );
    ui.add_enabled(
        draft.exec_on_fail,
        TextEdit::singleline(&mut draft.exec_on_fail_cmd)
            .desired_width(f32::INFINITY)
            .hint_text(strings.get(
                "adv_exec_fail_hint",
                "e.g. notify-send \"Ping failed\" \"%HostName% (%IPAddress%)\"",
            )),
    );

    ui.checkbox(
        &mut draft.exec_on_success_after_fail,
        strings.get(
            "adv_exec_recovery",
            "Execute command when ping succeeds after failure:",
        ),
    );
    ui.add_enabled(
        draft.exec_on_success_after_fail,
        TextEdit::singleline(&mut draft.exec_on_success_cmd)
            .desired_width(f32::INFINITY)
            .hint_text(strings.get(
                "adv_exec_recovery_hint",
                "e.g. notify-send \"Host recovered\" \"%HostName%\"",
            )),
    );
    ui.label(
        RichText::new(strings.get(
            "adv_exec_help",
            "Direct execution without shell. Placeholders: %HostName%, %IPAddress%, %ReplyIPAddress%, %MACAddress%, %Description%, %ConsecutiveFailedCount%, %LastPingStatus%, %LastPingTime%, %LastFailedOn% (in sh/cmd use $RTT_HOSTNAME / !RTT_HOSTNAME!)",
        ))
        .small()
        .color(pal.text_muted),
    );
}

fn render_adv_logging_section(
    ui: &mut egui::Ui,
    draft: &mut AdvancedOptions,
    file_jobs: &FileJobsChannel,
    strings: &Strings,
) {
    ui.heading(strings.get(
        "adv_sec_logging",
        "Continuous Logging & Periodic Auto-Export",
    ));
    ui.checkbox(
        &mut draft.log_to_file,
        strings.get("adv_log_to_file", "Write continuous log to file"),
    );
    ui.horizontal(|ui| {
        ui.add_enabled(
            draft.log_to_file,
            TextEdit::singleline(&mut draft.log_file_path).desired_width(300.0),
        );
        if ui
            .add_enabled(draft.log_to_file, egui::Button::new("..."))
            .clicked()
        {
            file_jobs.spawn_pick_save_path(ui.ctx(), SavePathTarget::ContinuousLog);
        }
        ui.radio_value(&mut draft.log_format, LogFormat::Csv, "CSV");
        ui.radio_value(&mut draft.log_format, LogFormat::Tab, "Tab");
        ui.checkbox(
            &mut draft.log_failed_only,
            strings.get("adv_log_failed_only", "Failed pings only"),
        );
    });

    ui.checkbox(
        &mut draft.auto_export,
        strings.get("adv_auto_export", "Auto-export status periodically"),
    );
    ui.horizontal(|ui| {
        ui.add_enabled(
            draft.auto_export,
            TextEdit::singleline(&mut draft.auto_export_path).desired_width(240.0),
        );
        if ui
            .add_enabled(draft.auto_export, egui::Button::new("..."))
            .clicked()
        {
            file_jobs.spawn_pick_save_path(ui.ctx(), SavePathTarget::AutoExport);
        }
        ui.label(strings.get("adv_every_secs", "Every (s):"));
        ui.add_enabled(
            draft.auto_export,
            egui::DragValue::new(&mut draft.auto_export_seconds).range(5..=86400),
        );
        egui::ComboBox::from_id_salt("auto_exp_fmt")
            .selected_text(format!("{:?}", draft.auto_export_format))
            .show_ui(ui, |ui| {
                for fmt in [
                    AutoExportFormat::HtmlHorizontal,
                    AutoExportFormat::HtmlVertical,
                    AutoExportFormat::Csv,
                    AutoExportFormat::Tab,
                    AutoExportFormat::Xml,
                ] {
                    ui.selectable_value(&mut draft.auto_export_format, fmt, format!("{fmt:?}"));
                }
            });
    });
    ui.horizontal(|ui| {
        ui.checkbox(
            &mut draft.auto_export_timestamp_filename,
            strings.get("adv_auto_export_timestamp", "Include timestamp in filename"),
        );
        ui.checkbox(
            &mut draft.add_header_line_csv_tab,
            strings.get("adv_csv_header", "Include header line in CSV/Tab"),
        );
    });
}
