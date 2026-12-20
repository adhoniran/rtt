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

//! About RTT modal dialog with features summary, license notice, and active localization credits.

use super::DialogsState;
use crate::i18n::Strings;
use crate::ui::theme::Palette;
use egui::RichText;

/// Renders the About modal dialog displaying features, legal notices, and active localization metadata.
pub fn render_about_dialog(
    ctx: &egui::Context,
    state: &mut DialogsState,
    strings: &Strings,
    pal: &Palette,
) {
    if !state.show_about {
        return;
    }
    let mut open = state.show_about;
    egui::Window::new(strings.get("dlg_about_title", "About RTT"))
        .open(&mut open)
        .default_size([480.0, 330.0])
        .resizable(false)
        .collapsible(false)
        .show(ctx, |ui| {
            ui.heading(format!("RTT v{}", env!("CARGO_PKG_VERSION")));
            ui.label(strings.get(
                "about_subtitle",
                "Cross-platform ICMPv4/v6, TCP & UDP multi-host monitor in Rust + Tokio + eframe/egui (native GPU).",
            ));
            ui.label(
                RichText::new(strings.get(
                    "about_platforms",
                    "Platforms: Linux, Windows, and macOS",
                ))
                .color(pal.accent)
                .strong(),
            );
            ui.separator();
            ui.label(strings.get("about_features_heading", "Key features:"));
            ui.label(strings.get(
                "about_feat_1",
                "• ICMPv4/v6, TCP & UDP probes (with payload catalog), IP family/interface binding, and PMTUD DF",
            ));
            ui.label(strings.get(
                "about_feat_2",
                "• On-demand Traceroute, ARP/NDP neighbor diagnostics, MAC resolution, and dynamic DNS",
            ));
            ui.label(strings.get(
                "about_feat_3",
                "• Collapsible groups, 24 columns (with Jitter/StdDev), ping history log, and real-time latency plot",
            ));
            ui.label(strings.get(
                "about_feat_4",
                "• Sound alerts, direct external commands, continuous logs, and CLI export switches",
            ));
            ui.separator();
            ui.label(RichText::new("Copyright (C) 2027 Adhoniran Gomes").strong());
            ui.label(strings.get(
                "about_license_line",
                "Licensed under GNU General Public License v3.0 only (GPL-3.0-only).",
            ));
            ui.label(
                RichText::new(strings.get(
                    "about_warranty_line",
                    "This program comes with ABSOLUTELY NO WARRANTY; see LICENSE.md and NOTICE.md for details.",
                ))
                .small()
                .color(pal.text_muted),
            );
            ui.separator();
            ui.label(format!(
                "{}: {}",
                strings.get("about_localization", "Active localization"),
                strings.translator_name
            ));
            if !strings.translator_url.is_empty() {
                ui.hyperlink(&strings.translator_url);
            }
        });
    if !open {
        state.show_about = false;
    }
}
