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

//! Ping Options modal dialog (`F4`) for targets, timing intervals, source bindings, and probe flags.

use super::DialogsState;
use crate::engine::LocalInterfaceInfo;
use crate::i18n::Strings;
use crate::model::{IpFamilyPreference, PingOptions};
use crate::ui::theme::Palette;
use egui::{Align, Layout, RichText, ScrollArea, TextEdit};

/// Action returned when closing or submitting the Ping Options modal dialog.
pub enum PingOptionsAction {
    /// Dialog stayed open or was cancelled without applying changes.
    None,
    /// Apply edited options and immediately start probing.
    ApplyAndStart(PingOptions),
    /// Apply edited options without changing running state.
    ApplyOnly(PingOptions),
}

fn parse_ttl_input(raw: &str) -> Option<u8> {
    raw.trim().parse::<u8>().ok().filter(|&v| v > 0)
}

/// Renders the Ping Options modal dialog (`F4`) and returns any committed action.
pub fn render_ping_options_dialog(
    ctx: &egui::Context,
    state: &mut DialogsState,
    local_ipv4s: &[String],
    local_ipv6s: &[String],
    local_interfaces: &[LocalInterfaceInfo],
    strings: &Strings,
    pal: &Palette,
) -> PingOptionsAction {
    if !state.show_ping_options {
        return PingOptionsAction::None;
    }

    let mut action = PingOptionsAction::None;
    let mut open = state.show_ping_options;

    egui::Window::new(strings.get("dlg_ping_title", "Ping Options (F4)"))
        .open(&mut open)
        .default_size([680.0, 620.0])
        .resizable(true)
        .collapsible(false)
        .show(ctx, |ui| {
            render_ping_hosts_editor(ui, state, strings, pal);
            ui.separator();
            render_ping_timing_grid(
                ui,
                state,
                local_ipv4s,
                local_ipv6s,
                local_interfaces,
                strings,
            );
            ui.separator();
            render_ping_flags_columns(ui, state, strings);
            ui.add_space(10.0);
            action = render_ping_footer_buttons(ui, state, strings, pal);
        });

    if !open {
        state.show_ping_options = false;
    }
    action
}

fn render_ping_hosts_editor(
    ui: &mut egui::Ui,
    state: &mut DialogsState,
    strings: &Strings,
    pal: &Palette,
) {
    ui.label(
        RichText::new(strings.get(
            "ping_hosts_hint",
            "IP/Host (ICMP or icmp://IP), IP:Port (TCP or tcp://IP:Port), UDP (udp://IP:Port / IP:Port/udp / @profile), CIDR, or Ranges",
        ))
        .small()
        .color(pal.text_muted),
    );
    ui.horizontal(|ui| {
        if ui
            .button(strings.get("ping_load_file", "Load From File..."))
            .clicked()
        {
            state.file_jobs.spawn_pick_draft_hosts(ui.ctx());
        }
        if ui
            .button(strings.get("ping_insert_sample", "Insert Grouped Sample"))
            .clicked()
        {
            state.draft_ping.ip_host_desc_format = true;
            state.draft_ping.hosts_text = concat!(
                "# Ignored comment\n",
                "Group: Infrastructure\n",
                "1.1.1.1 Cloudflare DNS ICMP\n",
                "8.8.8.8 Google DNS ICMP\n",
                "1.1.1.1:443 Cloudflare HTTPS TCP\n",
                "udp://1.1.1.1:53 Cloudflare DNS UDP\n",
                "udp://1.1.1.1:443 Cloudflare QUIC UDP\n\n",
                "Group: Local\n",
                "127.0.0.1 Loopback IPv4\n",
                "::1 Loopback IPv6\n"
            )
            .to_string();
        }
        if ui
            .button(strings.get("btn_udp_payloads", "UDP Payloads..."))
            .clicked()
        {
            state.show_udp_payloads_requested = true;
        }
    });

    ScrollArea::vertical().max_height(210.0).show(ui, |ui| {
        ui.add_sized(
            [ui.available_width(), 200.0],
            TextEdit::multiline(&mut state.draft_ping.hosts_text)
                .code_editor()
                .desired_rows(10),
        );
    });
}

fn render_ping_timing_grid(
    ui: &mut egui::Ui,
    state: &mut DialogsState,
    local_ipv4s: &[String],
    local_ipv6s: &[String],
    local_interfaces: &[LocalInterfaceInfo],
    strings: &Strings,
) {
    let auto_lbl = strings.get("ping_source_auto", "Auto (OS Default)");
    egui::Grid::new("ping_opts_grid")
        .num_columns(2)
        .spacing([16.0, 8.0])
        .show(ui, |ui| {
            ui.label(strings.get("ping_timeout_ms", "Ping Timeout (ms):"));
            ui.add(
                egui::DragValue::new(&mut state.draft_ping.ping_timeout_ms)
                    .range(50..=60000)
                    .speed(25),
            );
            ui.end_row();

            ui.checkbox(
                &mut state.draft_ping.ping_every,
                strings.get("ping_every_seconds", "Ping every (seconds):"),
            );
            ui.add_enabled(
                state.draft_ping.ping_every,
                egui::DragValue::new(&mut state.draft_ping.ping_every_seconds).range(1..=86400),
            );
            ui.end_row();

            ui.label(strings.get("ping_num_cycles", "Number of cycles (0 = continuous):"));
            ui.add(
                egui::DragValue::new(&mut state.draft_ping.number_of_pings).range(0..=1_000_000),
            );
            ui.end_row();

            ui.label(strings.get("ping_buffer_size", "Packet size / Buffer (bytes):"));
            ui.add(egui::DragValue::new(&mut state.draft_ping.buffer_size).range(0..=65500));
            ui.end_row();

            ui.label(strings.get("ping_ttl_label", "Time To Live (TTL, empty = OS default):"));
            ui.text_edit_singleline(&mut state.ttl_input);
            ui.end_row();

            ui.label(strings.get("ping_ip_family", "IP Address Family:"));
            egui::ComboBox::from_id_salt("ip_family_combo")
                .selected_text(state.draft_ping.ip_family.label())
                .show_ui(ui, |ui| {
                    for fam in [
                        IpFamilyPreference::Auto,
                        IpFamilyPreference::Ipv4Only,
                        IpFamilyPreference::Ipv6Only,
                    ] {
                        ui.selectable_value(&mut state.draft_ping.ip_family, fam, fam.label());
                    }
                });
            ui.end_row();

            ui.label(strings.get("ping_interface_label", "Source Interface:"));
            render_interface_combo(
                ui,
                &mut state.draft_ping.source_interface,
                local_interfaces,
                auto_lbl,
            );
            ui.end_row();

            ui.label(strings.get("ping_source_ipv4", "Source IPv4 Address:"));
            render_opt_str_combo(
                ui,
                "source_ipv4_combo",
                &mut state.draft_ping.source_ipv4,
                local_ipv4s,
                auto_lbl,
            );
            ui.end_row();

            ui.label(strings.get("ping_source_ipv6", "Source IPv6 Address:"));
            render_opt_str_combo(
                ui,
                "source_ipv6_combo",
                &mut state.draft_ping.source_ipv6,
                local_ipv6s,
                auto_lbl,
            );
            ui.end_row();

            ui.label(strings.get("ping_udp_payload_hint", "Default UDP Fallback Payload:"));
            ui.add(
                TextEdit::singleline(&mut state.draft_ping.udp_custom_payload)
                    .hint_text("optional: hex:0102 or PING\\n"),
            );
            ui.end_row();

            ui.label(strings.get("adv_tcp_payload", "Optional TCP Payload (after connect):"));
            ui.add(
                TextEdit::singleline(&mut state.draft_ping.tcp_payload)
                    .hint_text("optional UTF-8 (disabled when empty)"),
            );
            ui.end_row();

            ui.label(strings.get("ping_window_title", "Window Title:"));
            ui.text_edit_singleline(&mut state.draft_ping.window_title);
            ui.end_row();
        });
}

fn render_interface_combo(
    ui: &mut egui::Ui,
    value: &mut Option<String>,
    interfaces: &[LocalInterfaceInfo],
    auto_lbl: &str,
) {
    let selected = value.as_deref().unwrap_or(auto_lbl);
    egui::ComboBox::from_id_salt("source_interface_combo")
        .selected_text(selected)
        .show_ui(ui, |ui| {
            if ui.selectable_label(value.is_none(), auto_lbl).clicked() {
                *value = None;
            }
            for iface in interfaces {
                let caption = if iface.index > 0 {
                    format!(
                        "{} (#{} - {}v4/{}v6)",
                        iface.name,
                        iface.index,
                        iface.ipv4.len(),
                        iface.ipv6.len()
                    )
                } else {
                    iface.name.clone()
                };
                if ui
                    .selectable_label(value.as_deref() == Some(iface.name.as_str()), caption)
                    .clicked()
                {
                    *value = Some(iface.name.clone());
                }
            }
        });
}

fn render_opt_str_combo(
    ui: &mut egui::Ui,
    salt: &str,
    value: &mut Option<String>,
    candidates: &[String],
    auto_lbl: &str,
) {
    let current = value.as_deref().unwrap_or(auto_lbl);
    egui::ComboBox::from_id_salt(salt)
        .selected_text(current)
        .show_ui(ui, |ui| {
            if ui.selectable_label(value.is_none(), auto_lbl).clicked() {
                *value = None;
            }
            for addr in candidates {
                if ui
                    .selectable_label(value.as_deref() == Some(addr.as_str()), addr)
                    .clicked()
                {
                    *value = Some(addr.clone());
                }
            }
        });
}

fn render_ping_flags_columns(ui: &mut egui::Ui, state: &mut DialogsState, strings: &Strings) {
    ui.columns(2, |cols| {
        cols[0].checkbox(
            &mut state.draft_ping.ip_host_desc_format,
            strings.get(
                "ping_flag_ip_host_desc",
                "Use IP-Host Description format (Group: / #)",
            ),
        );
        cols[0].checkbox(
            &mut state.draft_ping.skip_first_cidr,
            strings.get("ping_flag_skip_first_cidr", "Skip first address (CIDR)"),
        );
        cols[0].checkbox(
            &mut state.draft_ping.skip_last_cidr,
            strings.get("ping_flag_skip_last_cidr", "Skip last address (CIDR)"),
        );
        cols[1].checkbox(
            &mut state.draft_ping.dont_fragment,
            strings.get(
                "ping_flag_dont_fragment",
                "Don't Fragment / PMTUD (IPv4 & IPv6)",
            ),
        );
        cols[1].checkbox(
            &mut state.draft_ping.resolve_every_ping,
            strings.get("ping_flag_resolve_every", "Resolve host name on every ping"),
        );
        cols[1].checkbox(
            &mut state.draft_ping.start_immediately,
            strings.get(
                "ping_flag_start_immediately",
                "Start pinging immediately without showing this dialog",
            ),
        );
    });
}

fn render_ping_footer_buttons(
    ui: &mut egui::Ui,
    state: &mut DialogsState,
    strings: &Strings,
    pal: &Palette,
) -> PingOptionsAction {
    let mut action = PingOptionsAction::None;
    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
        if ui.button(strings.get("btn_cancel", "Cancel")).clicked() {
            state.show_ping_options = false;
        }
        if ui.button(strings.get("btn_apply", "Apply")).clicked() {
            state.draft_ping.ttl = parse_ttl_input(&state.ttl_input);
            action = PingOptionsAction::ApplyOnly(state.draft_ping.clone());
            state.show_ping_options = false;
        }
        let ok_label = strings.get("btn_ok_start", "OK (Apply and Start Pinging)");
        if ui
            .button(RichText::new(ok_label).strong().color(pal.ok))
            .clicked()
        {
            state.draft_ping.ttl = parse_ttl_input(&state.ttl_input);
            action = PingOptionsAction::ApplyAndStart(state.draft_ping.clone());
            state.show_ping_options = false;
        }
    });
    action
}
