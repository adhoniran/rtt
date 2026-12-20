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

//! Upper monitoring host table filtering, grouping, sorting, selection, and cell rendering.

use super::scroll::with_horizontal_table_scroll;
use super::{TableAction, TableSort, TableViewState, UpperRowItem};
use crate::config::AppConfig;
use crate::i18n::Strings;
use crate::model::{ColumnId, DisplayMode, HostState, ThemeMode};
use crate::ui::theme::{Palette, draw_status_pill};
use egui::{Color32, RichText, Sense, Vec2};
use egui_extras::{Column, TableBuilder};
use std::collections::{HashMap, HashSet};

struct GroupHeaderSummary<'a> {
    name: &'a str,
    total: usize,
    online: usize,
    failed: usize,
    collapsed: bool,
}

struct HostRowContext<'a> {
    host: &'a HostState,
    hosts: &'a [HostState],
    rows: &'a [UpperRowItem],
    action_mods: egui::Modifiers,
    cfg: &'a AppConfig,
    strings: &'a Strings,
}

/// Filters, groups, and sorts host states into visible upper-table rows.
#[must_use]
pub fn build_upper_rows(
    hosts: &[HostState],
    cfg: &AppConfig,
    search_query: &str,
    sort: TableSort,
    collapsed_groups: &HashSet<String>,
) -> Vec<UpperRowItem> {
    let query_lower = search_query.trim().to_ascii_lowercase();
    let mut indices: Vec<usize> = hosts
        .iter()
        .enumerate()
        .filter(|(_, host)| host_matches_filters(host, cfg, &query_lower))
        .map(|(idx, _)| idx)
        .collect();

    let has_groups = indices.iter().any(|&idx| hosts[idx].spec.group.is_some());
    if !has_groups {
        sort_host_indices(
            &mut indices,
            hosts,
            sort,
            cfg.view.high_resolution_ping_time,
        );
        return indices.into_iter().map(UpperRowItem::Host).collect();
    }

    // Group filtered hosts in a single `O(N)` pass while preserving first-seen group order.
    let mut group_buckets: Vec<(Option<String>, Vec<usize>)> = Vec::new();
    let mut group_map: HashMap<Option<String>, usize> = HashMap::new();
    for idx in indices {
        let key = hosts[idx].spec.group.clone();
        let bucket_idx = match group_map.get(&key) {
            Some(&pos) => pos,
            None => {
                let pos = group_buckets.len();
                group_buckets.push((key.clone(), Vec::new()));
                group_map.insert(key, pos);
                pos
            }
        };
        group_buckets[bucket_idx].1.push(idx);
    }

    let mut rows = Vec::new();
    for (group_opt, mut group_indices) in group_buckets {
        sort_host_indices(
            &mut group_indices,
            hosts,
            sort,
            cfg.view.high_resolution_ping_time,
        );

        if let Some(name) = group_opt {
            let total = group_indices.len();
            let online = group_indices
                .iter()
                .filter(|&&idx| hosts[idx].last_ping_succeeded == Some(true))
                .count();
            let failed = group_indices
                .iter()
                .filter(|&&idx| hosts[idx].last_ping_succeeded == Some(false))
                .count();
            let collapsed = collapsed_groups.contains(&name);
            rows.push(UpperRowItem::GroupHeader {
                name,
                total,
                online,
                failed,
                collapsed,
            });
            if !collapsed {
                rows.extend(group_indices.into_iter().map(UpperRowItem::Host));
            }
        } else {
            rows.extend(group_indices.into_iter().map(UpperRowItem::Host));
        }
    }

    rows
}

fn host_matches_filters(host: &HostState, cfg: &AppConfig, query_lower: &str) -> bool {
    if cfg.view.hide_disabled_items && host.disabled {
        return false;
    }
    match cfg.view.display_mode {
        DisplayMode::All => {}
        DisplayMode::SucceededOnly => {
            if host.last_ping_succeeded != Some(true) {
                return false;
            }
        }
        DisplayMode::FailedOnly => {
            if host.last_ping_succeeded != Some(false) {
                return false;
            }
        }
    }
    if query_lower.is_empty() {
        return true;
    }
    let ip_str = host.ip_address.map_or_default(|ip| ip.to_string());
    let mac_str = host.mac_address.as_deref().unwrap_or("");
    let group_str = host.spec.group.as_deref().unwrap_or("");
    host.host_name_display
        .to_ascii_lowercase()
        .contains(query_lower)
        || ip_str.to_ascii_lowercase().contains(query_lower)
        || mac_str.to_ascii_lowercase().contains(query_lower)
        || host
            .spec
            .description
            .to_ascii_lowercase()
            .contains(query_lower)
        || group_str.to_ascii_lowercase().contains(query_lower)
}

fn sort_host_indices(indices: &mut [usize], hosts: &[HostState], sort: TableSort, high_res: bool) {
    indices.sort_by(|&a, &b| {
        let ord = compare_hosts(&hosts[a], &hosts[b], sort.column, high_res);
        if sort.ascending { ord } else { ord.reverse() }
    });
}

fn compare_hosts(
    a: &HostState,
    b: &HostState,
    col: ColumnId,
    high_res: bool,
) -> std::cmp::Ordering {
    match col {
        ColumnId::Order => a.spec.order.cmp(&b.spec.order),
        ColumnId::SucceedCount => a.succeed_count.cmp(&b.succeed_count),
        ColumnId::FailedCount => a.failed_count.cmp(&b.failed_count),
        ColumnId::ConsecutiveFailedCount => a
            .consecutive_failed_display
            .cmp(&b.consecutive_failed_display),
        ColumnId::MaxConsecutiveFailedCount => {
            a.max_consecutive_failed.cmp(&b.max_consecutive_failed)
        }
        ColumnId::TotalSentPings => a.total_sent_pings.cmp(&b.total_sent_pings),
        ColumnId::PercentFailed => a
            .percent_failed()
            .partial_cmp(&b.percent_failed())
            .unwrap_or(std::cmp::Ordering::Equal),
        ColumnId::LastPingTime => a.last_ping_time_us.cmp(&b.last_ping_time_us),
        ColumnId::LastPingTtl => a.last_ping_ttl.cmp(&b.last_ping_ttl),
        ColumnId::AveragePingTime => a
            .average_ping_time_us()
            .partial_cmp(&b.average_ping_time_us())
            .unwrap_or(std::cmp::Ordering::Equal),
        ColumnId::MinimumPingTime => a.min_ping_time_us.cmp(&b.min_ping_time_us),
        ColumnId::MaximumPingTime => a.max_ping_time_us.cmp(&b.max_ping_time_us),
        ColumnId::JitterPingTime => a
            .jitter_us()
            .partial_cmp(&b.jitter_us())
            .unwrap_or(std::cmp::Ordering::Equal),
        ColumnId::StdDevPingTime => a
            .stddev_ping_time_us()
            .partial_cmp(&b.stddev_ping_time_us())
            .unwrap_or(std::cmp::Ordering::Equal),
        _ => a
            .format_column(col, high_res)
            .to_ascii_lowercase()
            .cmp(&b.format_column(col, high_res).to_ascii_lowercase()),
    }
}

/// Renders the upper monitoring table with sorting, collapsible groups, multi-selection,
/// context menus, and a conditional horizontal scrollbar.
pub fn render_upper_table(
    ui: &mut egui::Ui,
    hosts: &[HostState],
    rows: &[UpperRowItem],
    cfg: &AppConfig,
    strings: &Strings,
    pal: &Palette,
    view: &mut TableViewState,
) -> TableAction {
    let mut action = TableAction::None;
    let visible_cols = &cfg.view.visible_columns;
    let action_mods = ui.ctx().input(|i| i.modifiers);
    let initial_widths: Vec<f32> = visible_cols
        .iter()
        .map(|col| view.width_for(*col))
        .collect();
    let header_h = 28.0;

    with_horizontal_table_scroll(
        ui,
        "rtt_upper_hscroll",
        &initial_widths,
        header_h,
        |table_ui, body_max_h, measured_widths| {
            let mut table = TableBuilder::new(table_ui)
                .id_salt("rtt_upper_table")
                .striped(
                    cfg.view.mark_odd_even_rows
                        && cfg.view.theme_mode != ThemeMode::BlackBackground,
                )
                .resizable(true)
                .auto_shrink([true, false])
                .min_scrolled_height(body_max_h)
                .max_scroll_height(body_max_h)
                .sense(Sense::click())
                .cell_layout(egui::Layout::left_to_right(egui::Align::Center));

            for &init_w in &initial_widths {
                table = table.column(
                    Column::initial(init_w)
                        .at_least(48.0)
                        .resizable(true)
                        .clip(true),
                );
            }

            let scroll_out = table
                .header(header_h, |mut header| {
                    render_upper_header(&mut header, visible_cols, strings, pal, &mut view.sort);
                })
                .body(|body| {
                    *measured_widths = body.widths().to_vec();
                    let row_h = (cfg.view.font_size + 13.0).max(24.0);
                    body.rows(row_h, rows.len(), |mut row| {
                        let row_idx = row.index();
                        match &rows[row_idx] {
                            UpperRowItem::GroupHeader {
                                name,
                                total,
                                online,
                                failed,
                                collapsed,
                            } => render_group_header_row(
                                &mut row,
                                visible_cols.len(),
                                &GroupHeaderSummary {
                                    name,
                                    total: *total,
                                    online: *online,
                                    failed: *failed,
                                    collapsed: *collapsed,
                                },
                                strings,
                                pal,
                                &mut view.collapsed_groups,
                            ),
                            UpperRowItem::Host(host_idx) => {
                                let host = &hosts[*host_idx];
                                let custom_bg =
                                    row_background(view, host.spec.order, row_idx, cfg, pal);
                                let ctx = HostRowContext {
                                    host,
                                    hosts,
                                    rows,
                                    action_mods,
                                    cfg,
                                    strings,
                                };
                                render_host_row_cells(
                                    &mut row,
                                    &ctx,
                                    view,
                                    visible_cols,
                                    custom_bg,
                                    pal,
                                );
                                handle_host_row_interactions(
                                    &row.response(),
                                    &ctx,
                                    view,
                                    &mut action,
                                );
                            }
                        }
                    });
                });
            sync_column_widths(&mut view.column_widths, visible_cols, measured_widths);
            scroll_out.content_size.y > scroll_out.inner_rect.height()
        },
    );

    action
}

fn sync_column_widths(
    column_widths: &mut std::collections::BTreeMap<ColumnId, f32>,
    visible_cols: &[ColumnId],
    measured_widths: &[f32],
) {
    if measured_widths.len() != visible_cols.len() {
        return;
    }
    for (&col, &w) in visible_cols.iter().zip(measured_widths.iter()) {
        if w.is_finite() && w >= 48.0 {
            column_widths.insert(col, w.min(2000.0));
        }
    }
}

fn render_upper_header(
    header: &mut egui_extras::TableRow<'_, '_>,
    visible_cols: &[ColumnId],
    strings: &Strings,
    pal: &Palette,
    sort: &mut TableSort,
) {
    for &col in visible_cols {
        header.col(|ui| {
            let arrow = if sort.column == col {
                if sort.ascending { " ▲" } else { " ▼" }
            } else {
                ""
            };
            let title = format!("{}{}", strings.column_header(col), arrow);
            let resp = ui.add(
                egui::Label::new(RichText::new(title).strong().color(pal.text_primary))
                    .sense(Sense::click()),
            );
            if resp.clicked() {
                if sort.column == col {
                    sort.ascending = !sort.ascending;
                } else {
                    sort.column = col;
                    sort.ascending = true;
                }
            }
        });
    }
}

fn render_group_header_row(
    row: &mut egui_extras::TableRow<'_, '_>,
    col_count: usize,
    summary: &GroupHeaderSummary<'_>,
    strings: &Strings,
    pal: &Palette,
    collapsed_groups: &mut HashSet<String>,
) {
    for col_idx in 0..col_count {
        row.col(|ui| {
            ui.painter().rect_filled(ui.max_rect(), 0.0, pal.bg_group);
            if col_idx == 0 {
                let icon = if summary.collapsed { "▶" } else { "▼" };
                ui.label(
                    RichText::new(format!("{icon} {}", summary.name))
                        .strong()
                        .color(pal.accent),
                );
            } else if col_idx == 1 {
                let online_lbl = strings.get("group_online_label", "online");
                let failed_lbl = strings.get("group_failed_label", "failed");
                ui.label(
                    RichText::new(format!(
                        "{}/{} {online_lbl} • {} {failed_lbl}",
                        summary.online, summary.total, summary.failed
                    ))
                    .small()
                    .color(pal.text_muted),
                );
            }
        });
    }

    let resp = row.response();
    if resp.clicked() || resp.double_clicked() {
        if summary.collapsed {
            collapsed_groups.remove(summary.name);
        } else {
            collapsed_groups.insert(summary.name.to_string());
        }
    }
}

fn row_background(
    view: &TableViewState,
    order: usize,
    row_idx: usize,
    cfg: &AppConfig,
    pal: &Palette,
) -> Option<Color32> {
    if view.selected_orders.contains(&order) {
        Some(pal.bg_selected)
    } else if cfg.view.theme_mode == ThemeMode::BlackBackground && cfg.view.mark_odd_even_rows {
        Some(if row_idx.is_multiple_of(2) {
            pal.bg_row_even
        } else {
            pal.bg_row_odd
        })
    } else {
        None
    }
}

fn render_host_row_cells(
    row: &mut egui_extras::TableRow<'_, '_>,
    ctx: &HostRowContext<'_>,
    view: &TableViewState,
    visible_cols: &[ColumnId],
    custom_row_bg: Option<Color32>,
    pal: &Palette,
) {
    row.set_selected(view.selected_orders.contains(&ctx.host.spec.order));
    for &col in visible_cols {
        row.col(|ui| {
            if let Some(bg) = custom_row_bg {
                ui.painter().rect_filled(ui.max_rect(), 0.0, bg);
            }
            render_host_cell(
                ui,
                ctx.host,
                col,
                ctx.cfg.view.high_resolution_ping_time,
                ctx.strings,
                pal,
            );
        });
    }
}

fn handle_host_row_interactions(
    resp: &egui::Response,
    ctx: &HostRowContext<'_>,
    view: &mut TableViewState,
    action: &mut TableAction,
) {
    let order = ctx.host.spec.order;
    if resp.clicked() {
        apply_click_selection(view, order, ctx.action_mods, ctx.hosts, ctx.rows);
    }
    if resp.double_clicked() {
        *action = TableAction::OpenPingOptions;
    }

    resp.context_menu(|ui| {
        if !view.selected_orders.contains(&order) {
            view.selected_orders.clear();
            view.selected_orders.insert(order);
            view.last_clicked_order = Some(order);
        }
        let target_orders: Vec<usize> = view.selected_orders.iter().copied().collect();
        render_host_context_menu(ui, &target_orders, ctx, action);
    });
}

fn apply_click_selection(
    view: &mut TableViewState,
    order: usize,
    mods: egui::Modifiers,
    hosts: &[HostState],
    rows: &[UpperRowItem],
) {
    if mods.ctrl || mods.mac_cmd {
        if !view.selected_orders.remove(&order) {
            view.selected_orders.insert(order);
        }
        view.last_clicked_order = Some(order);
        return;
    }

    if mods.shift
        && let Some(anchor) = view.last_clicked_order
    {
        let visible_orders: Vec<usize> = rows
            .iter()
            .filter_map(|row| match row {
                UpperRowItem::Host(idx) => Some(hosts[*idx].spec.order),
                UpperRowItem::GroupHeader { .. } => None,
            })
            .collect();
        if let (Some(pos_a), Some(pos_b)) = (
            visible_orders.iter().position(|&o| o == anchor),
            visible_orders.iter().position(|&o| o == order),
        ) {
            let (lo, hi) = if pos_a <= pos_b {
                (pos_a, pos_b)
            } else {
                (pos_b, pos_a)
            };
            view.selected_orders.clear();
            for &selected_order in &visible_orders[lo..=hi] {
                view.selected_orders.insert(selected_order);
            }
            return;
        }
    }

    view.selected_orders.clear();
    view.selected_orders.insert(order);
    view.last_clicked_order = Some(order);
}

fn render_host_context_menu(
    ui: &mut egui::Ui,
    target_orders: &[usize],
    ctx: &HostRowContext<'_>,
    action: &mut TableAction,
) {
    let strings = ctx.strings;
    if ui.button(strings.get("ctx_ping_now", "Ping Now")).clicked() {
        *action = TableAction::PingNow;
        ui.close();
    }
    let selected_set: HashSet<usize> = target_orders.iter().copied().collect();
    let any_enabled = ctx
        .hosts
        .iter()
        .any(|host| selected_set.contains(&host.spec.order) && !host.disabled);
    if any_enabled {
        if ui
            .button(strings.get("disable_selected", "Disable Selected"))
            .clicked()
        {
            *action = TableAction::SetDisabled(target_orders.to_vec(), true);
            ui.close();
        }
    } else if ui
        .button(strings.get("enable_selected", "Enable Selected"))
        .clicked()
    {
        *action = TableAction::SetDisabled(target_orders.to_vec(), false);
        ui.close();
    }

    ui.separator();
    if ui
        .button(strings.get("ctx_copy_selected", "Copy Selected Rows"))
        .clicked()
    {
        *action = TableAction::CopyRows(target_orders.to_vec());
        ui.close();
    }
    if ui
        .button(strings.get("ctx_export_selected", "Export Selected..."))
        .clicked()
    {
        *action = TableAction::ExportRows(target_orders.to_vec());
        ui.close();
    }
    if ui
        .button(strings.get("ctx_reset_stats", "Reset Statistics"))
        .clicked()
    {
        *action = TableAction::ResetStats;
        ui.close();
    }
    ui.separator();
    if ui
        .button(strings.get("ctx_trace_route", "Trace Route..."))
        .clicked()
    {
        *action = TableAction::TraceRoute(Box::new(ctx.host.clone()));
        ui.close();
    }
    if ui
        .button(strings.get("ctx_probe_neighbor", "Probe Local Neighbor (ARP/NDP)"))
        .clicked()
    {
        *action = TableAction::ProbeNeighbor(Box::new(ctx.host.clone()));
        ui.close();
    }

    if !ctx.cfg.custom_menu.is_empty() {
        ui.separator();
        for item in &ctx.cfg.custom_menu {
            if item.is_separator() {
                ui.separator();
            } else if ui.button(&item.caption).clicked() {
                *action = TableAction::RunCustomAction {
                    template: item.command.clone(),
                    host: Box::new(ctx.host.clone()),
                };
                ui.close();
            }
        }
    }
}

fn render_host_cell(
    ui: &mut egui::Ui,
    host: &HostState,
    col: ColumnId,
    high_res: bool,
    strings: &Strings,
    pal: &Palette,
) {
    let text = host.format_column(col, high_res);
    match col {
        ColumnId::LastPingStatus => {
            if host.disabled {
                draw_status_pill(
                    ui,
                    strings.get("status_paused", "PAUSED"),
                    pal.warn,
                    pal.warn_bg,
                );
            } else if host.last_ping_succeeded == Some(true) {
                draw_status_pill(ui, &text, pal.ok, pal.ok_bg);
            } else if host.last_ping_succeeded == Some(false) {
                draw_status_pill(ui, &text, pal.fail, pal.fail_bg);
            } else {
                draw_status_pill(
                    ui,
                    strings.get("status_waiting", "Waiting"),
                    pal.idle,
                    pal.idle_bg,
                );
            }
        }
        ColumnId::HostName => {
            let color = if host.disabled {
                pal.text_muted
            } else {
                pal.text_primary
            };
            ui.horizontal(|ui| {
                let dot_color = if host.disabled {
                    pal.warn
                } else {
                    match host.last_ping_succeeded {
                        Some(true) => pal.ok,
                        Some(false) => pal.fail,
                        None => pal.idle,
                    }
                };
                let (rect, _) = ui.allocate_exact_size(Vec2::splat(8.0), Sense::hover());
                ui.painter().circle_filled(rect.center(), 3.8, dot_color);
                ui.label(RichText::new(text).color(color).strong());
            });
        }
        ColumnId::IpAddress | ColumnId::ReplyIpAddress | ColumnId::MacAddress => {
            ui.label(RichText::new(text).monospace().color(pal.text_primary));
        }
        ColumnId::FailedCount
        | ColumnId::ConsecutiveFailedCount
        | ColumnId::MaxConsecutiveFailedCount => {
            let has_fail = text != "0";
            let color = if has_fail { pal.fail } else { pal.text_muted };
            ui.label(RichText::new(text).color(color));
        }
        ColumnId::LastPingTime
        | ColumnId::AveragePingTime
        | ColumnId::MinimumPingTime
        | ColumnId::MaximumPingTime
        | ColumnId::JitterPingTime
        | ColumnId::StdDevPingTime => {
            let color = if host.last_ping_succeeded == Some(true) {
                pal.accent
            } else {
                pal.text_muted
            };
            ui.label(RichText::new(text).monospace().color(color));
        }
        _ => {
            let color = if host.disabled {
                pal.text_muted
            } else {
                pal.text_primary
            };
            if col.is_numeric() {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(RichText::new(text).monospace().color(color));
                });
            } else {
                ui.label(RichText::new(text).color(color));
            }
        }
    }
}
