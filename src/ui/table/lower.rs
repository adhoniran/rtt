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

//! Lower inspection panel displaying newest-first ping history logs and live latency plots.

use super::LowerTab;
use super::chart::render_lower_latency_chart;
use super::scroll::with_horizontal_table_scroll;
use crate::config::AppConfig;
use crate::i18n::Strings;
use crate::model::{HostHistory, HostState, LowerPaneMode, format_rtt_us};
use crate::ui::theme::{Palette, draw_status_pill};
use egui::{RichText, Sense};
use egui_extras::{Column, TableBuilder};

/// Renders the fixed-height lower panel containing either the newest-first ping log
/// or the real-time latency plot for the selected host.
pub fn render_lower_pane(
    ui: &mut egui::Ui,
    selected_host: Option<&HostState>,
    cfg: &mut AppConfig,
    strings: &Strings,
    lower_tab: &mut LowerTab,
    pal: &Palette,
) {
    render_lower_header(ui, selected_host, cfg, strings, lower_tab, pal);
    ui.separator();

    let Some(host) = selected_host else {
        return;
    };

    // Lock the body area strictly to the remaining height of the bottom panel so
    // arriving ping rows never expand the panel automatically.
    let body_rect = egui::Rect::from_min_size(
        ui.cursor().min,
        egui::vec2(
            ui.available_width().max(60.0),
            ui.available_height().max(40.0),
        ),
    );
    ui.allocate_rect(body_rect, Sense::hover());
    let mut body_ui = ui.new_child(
        egui::UiBuilder::new()
            .max_rect(body_rect)
            .layout(egui::Layout::top_down(egui::Align::Min)),
    );
    body_ui.set_clip_rect(body_rect.intersect(ui.clip_rect()));

    host.read_history(|history| {
        let scroll_to_top = compute_lower_scroll_to_top(&mut body_ui, host, history, cfg);

        match *lower_tab {
            LowerTab::Log => match cfg.advanced.lower_pane_mode {
                LowerPaneMode::Disabled => {
                    body_ui.label(
                        RichText::new(strings.get(
                            "lower_disabled_msg",
                            "Lower pane logging disabled in Advanced Options (F9).",
                        ))
                        .color(pal.text_muted),
                    );
                }
                LowerPaneMode::StatusChangesOnly => {
                    render_lower_grouped_table(
                        &mut body_ui,
                        history,
                        cfg,
                        strings,
                        pal,
                        scroll_to_top,
                    );
                }
                LowerPaneMode::AllPings | LowerPaneMode::FailedOnly => {
                    render_lower_raw_table(&mut body_ui, history, cfg, strings, pal, scroll_to_top);
                }
            },
            LowerTab::LatencyChart => {
                render_lower_latency_chart(
                    &mut body_ui,
                    host,
                    history,
                    cfg.view.high_resolution_ping_time,
                    strings,
                    pal,
                );
            }
        }
    });
}

fn render_lower_header(
    ui: &mut egui::Ui,
    selected_host: Option<&HostState>,
    cfg: &mut AppConfig,
    strings: &Strings,
    lower_tab: &mut LowerTab,
    pal: &Palette,
) {
    ui.horizontal(|ui| {
        if let Some(host) = selected_host {
            let ip_txt = host.ip_address.map_or_else(
                || strings.get("lower_unresolved", "unresolved").to_string(),
                |ip| ip.to_string(),
            );
            let details_lbl = strings.get("lower_details_prefix", "Details");
            ui.label(
                RichText::new(format!(
                    "{details_lbl}: {} ({ip_txt})",
                    host.host_name_display
                ))
                .strong()
                .color(pal.accent),
            );
        } else {
            ui.label(
                RichText::new(strings.get(
                    "lower_select_prompt",
                    "Select a host in the upper table to inspect history",
                ))
                .color(pal.text_muted),
            );
        }

        ui.separator();
        ui.selectable_value(
            lower_tab,
            LowerTab::Log,
            strings.get("lower_tab_log", "Ping History"),
        );
        ui.selectable_value(
            lower_tab,
            LowerTab::LatencyChart,
            strings.get("lower_tab_chart", "Latency Chart"),
        );
        ui.separator();
        ui.checkbox(
            &mut cfg.view.auto_scroll_lower_pane,
            strings.get("auto_scroll", "Auto-scroll"),
        );
        ui.label(
            RichText::new(format!(
                "{}: {:?}",
                strings.get("lower_mode_prefix", "Mode"),
                cfg.advanced.lower_pane_mode
            ))
            .small()
            .color(pal.text_muted),
        );
    });
    if let Some(host) = selected_host
        && let Some(summary) =
            format_lower_stats_summary(host, strings, cfg.view.high_resolution_ping_time)
    {
        ui.label(
            RichText::new(summary)
                .monospace()
                .small()
                .color(pal.text_muted),
        );
    }
}

fn format_lower_stats_summary(
    host: &HostState,
    strings: &Strings,
    high_res: bool,
) -> Option<String> {
    let avg = host
        .average_ping_time_us()
        .map(|us| format_rtt_us(us, high_res))?;
    let min = host
        .min_ping_time_us
        .map_or_else(|| "-".to_string(), |us| format_rtt_us(us as f64, high_res));
    let max = host
        .max_ping_time_us
        .map_or_else(|| "-".to_string(), |us| format_rtt_us(us as f64, high_res));
    let stddev = host
        .stddev_ping_time_us()
        .map_or_else(|| "-".to_string(), |us| format_rtt_us(us, high_res));
    let jitter = host
        .jitter_us()
        .map_or_else(|| "-".to_string(), |us| format_rtt_us(us, high_res));
    let prefix = strings.get("lower_stats_summary", "Stats");
    Some(format!(
        "{prefix}: Avg {avg}  |  Min {min}  |  Max {max}  |  StdDev {stddev}  |  Jitter {jitter}"
    ))
}

fn compute_lower_scroll_to_top(
    ui: &mut egui::Ui,
    host: &HostState,
    history: &HostHistory,
    cfg: &AppConfig,
) -> bool {
    let scroll_tracker_id = ui.make_persistent_id("rtt_lower_scroll_tracker");
    let latest_ts = match cfg.advanced.lower_pane_mode {
        LowerPaneMode::StatusChangesOnly => history
            .grouped_entries
            .back()
            .map_or(0, |entry| entry.end_time.timestamp_millis()),
        _ => history
            .lower_entries
            .back()
            .map_or(0, |entry| entry.timestamp.timestamp_millis()),
    };
    let current_marker = (host.spec.order, host.total_sent_pings, latest_ts);
    let prev_marker = ui.data(|d| d.get_temp::<(usize, u64, i64)>(scroll_tracker_id));
    let scroll_to_top = cfg.view.auto_scroll_lower_pane && prev_marker != Some(current_marker);
    ui.data_mut(|d| d.insert_temp(scroll_tracker_id, current_marker));
    scroll_to_top
}

fn draw_entry_status_pill(
    ui: &mut egui::Ui,
    succeeded: bool,
    status_text: &str,
    rtt_label: Option<&str>,
    pal: &Palette,
) {
    let (fg, bg) = if succeeded {
        (pal.ok, pal.ok_bg)
    } else {
        (pal.fail, pal.fail_bg)
    };
    let resp = ui
        .scope(|ui| draw_status_pill(ui, status_text, fg, bg))
        .response;
    if let Some(rtt) = rtt_label {
        resp.interact(Sense::hover())
            .on_hover_text(format!("Response time: {rtt}"));
    }
}

fn render_lower_grouped_table(
    body_ui: &mut egui::Ui,
    history: &HostHistory,
    cfg: &AppConfig,
    strings: &Strings,
    pal: &Palette,
    scroll_to_top: bool,
) {
    let col_widths = [250.0, 155.0, 90.0, 105.0, 105.0, 155.0];
    let header_h = 24.0;
    let high_res = cfg.view.high_resolution_ping_time;

    with_horizontal_table_scroll(
        body_ui,
        "rtt_lower_grouped_hscroll",
        &col_widths,
        header_h,
        |table_ui, body_max_h, measured_widths| {
            let mut builder = TableBuilder::new(table_ui)
                .id_salt("rtt_lower_grouped")
                .striped(cfg.view.mark_odd_even_rows)
                .auto_shrink([true, false])
                .min_scrolled_height(body_max_h)
                .max_scroll_height(body_max_h);
            if scroll_to_top && !history.grouped_entries.is_empty() {
                builder = builder.scroll_to_row(0, Some(egui::Align::TOP));
            }
            for width in col_widths {
                builder = builder.column(
                    Column::initial(width)
                        .at_least(48.0)
                        .resizable(true)
                        .clip(true),
                );
            }
            let scroll_out = builder
                .header(header_h, |mut header| {
                    for title in [
                        strings.get("lower_col_sent_span", "Sent On (Start -> End)"),
                        strings.get("lower_col_status", "Status"),
                        strings.get("lower_col_ping_count", "Ping Count"),
                        strings.get("lower_col_avg_rtt", "Average Time"),
                        strings.get("lower_col_last_rtt", "Last Time"),
                        strings.get("lower_col_reply_ip", "Reply IP Address"),
                    ] {
                        header.col(|ui| {
                            ui.label(RichText::new(title).strong().small());
                        });
                    }
                })
                .body(|body| {
                    *measured_widths = body.widths().to_vec();
                    let len = history.grouped_entries.len();
                    body.rows(22.0, len, |mut row| {
                        // Display newest grouped span at row 0 without mutating underlying VecDeque.
                        let entry = &history.grouped_entries[len - 1 - row.index()];
                        let window = format!(
                            "{} -> {}",
                            entry.start_time.format("%Y-%m-%d %H:%M:%S"),
                            entry.end_time.format("%H:%M:%S")
                        );
                        row.col(|ui| {
                            ui.label(RichText::new(window).monospace().small());
                        });
                        row.col(|ui| {
                            let rtt_tip = entry
                                .last_rtt_us
                                .map(|us| format_rtt_us(us as f64, high_res));
                            draw_entry_status_pill(
                                ui,
                                entry.succeeded,
                                &entry.status_text,
                                rtt_tip.as_deref(),
                                pal,
                            );
                        });
                        row.col(|ui| {
                            ui.label(entry.pings_count.to_string());
                        });
                        row.col(|ui| {
                            ui.label(
                                entry
                                    .avg_rtt_us
                                    .map_or_default(|us| format_rtt_us(us, high_res)),
                            );
                        });
                        row.col(|ui| {
                            ui.label(
                                entry
                                    .last_rtt_us
                                    .map_or_default(|us| format_rtt_us(us as f64, high_res)),
                            );
                        });
                        row.col(|ui| {
                            ui.label(entry.reply_ip.map_or_default(|ip| ip.to_string()));
                        });
                    });
                });
            scroll_out.content_size.y > scroll_out.inner_rect.height()
        },
    );
}

fn render_lower_raw_table(
    body_ui: &mut egui::Ui,
    history: &HostHistory,
    cfg: &AppConfig,
    strings: &Strings,
    pal: &Palette,
    scroll_to_top: bool,
) {
    let col_widths = [175.0, 90.0, 165.0, 105.0, 70.0, 155.0, 70.0];
    let header_h = 24.0;
    let high_res = cfg.view.high_resolution_ping_time;

    with_horizontal_table_scroll(
        body_ui,
        "rtt_lower_raw_hscroll",
        &col_widths,
        header_h,
        |table_ui, body_max_h, measured_widths| {
            let mut builder = TableBuilder::new(table_ui)
                .id_salt("rtt_lower_raw")
                .striped(cfg.view.mark_odd_even_rows)
                .auto_shrink([true, false])
                .min_scrolled_height(body_max_h)
                .max_scroll_height(body_max_h);
            if scroll_to_top && !history.lower_entries.is_empty() {
                builder = builder.scroll_to_row(0, Some(egui::Align::TOP));
            }
            for width in col_widths {
                builder = builder.column(
                    Column::initial(width)
                        .at_least(48.0)
                        .resizable(true)
                        .clip(true),
                );
            }
            let scroll_out = builder
                .header(header_h, |mut header| {
                    for title in [
                        strings.get("lower_col_timestamp", "Timestamp"),
                        strings.get("lower_col_protocol", "Protocol"),
                        strings.get("lower_col_status", "Status"),
                        strings.get("lower_col_latency", "Latency"),
                        strings.get("lower_col_ttl", "TTL"),
                        strings.get("lower_col_reply_ip", "Reply IP Address"),
                        strings.get("lower_col_bytes", "Bytes"),
                    ] {
                        header.col(|ui| {
                            ui.label(RichText::new(title).strong().small());
                        });
                    }
                })
                .body(|body| {
                    *measured_widths = body.widths().to_vec();
                    let len = history.lower_entries.len();
                    body.rows(22.0, len, |mut row| {
                        // Display newest ping probe at row 0.
                        let entry = &history.lower_entries[len - 1 - row.index()];
                        row.col(|ui| {
                            ui.label(
                                RichText::new(
                                    entry.timestamp.format("%Y-%m-%d %H:%M:%S%.3f").to_string(),
                                )
                                .monospace()
                                .small(),
                            );
                        });
                        row.col(|ui| {
                            ui.label(entry.protocol.label());
                        });
                        row.col(|ui| {
                            let rtt_tip = entry.rtt_us.map(|us| format_rtt_us(us as f64, high_res));
                            draw_entry_status_pill(
                                ui,
                                entry.succeeded,
                                &entry.status_text,
                                rtt_tip.as_deref(),
                                pal,
                            );
                        });
                        row.col(|ui| {
                            ui.label(
                                RichText::new(
                                    entry
                                        .rtt_us
                                        .map_or_default(|us| format_rtt_us(us as f64, high_res)),
                                )
                                .monospace(),
                            );
                        });
                        row.col(|ui| {
                            ui.label(entry.ttl.map_or_default(|ttl| ttl.to_string()));
                        });
                        row.col(|ui| {
                            ui.label(
                                RichText::new(entry.reply_ip.map_or_default(|ip| ip.to_string()))
                                    .monospace(),
                            );
                        });
                        row.col(|ui| {
                            ui.label(entry.data_size.to_string());
                        });
                    });
                });
            scroll_out.content_size.y > scroll_out.inner_rect.height()
        },
    );
}
