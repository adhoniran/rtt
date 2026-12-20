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

//! Native GPU desktop GUI built with `eframe` and `egui`.

mod chrome;
/// Modal dialogs for Ping Options (`F4`), Advanced Options (`F9`), Column Selection, Traceroute, Neighbor, UDP Payloads, and About.
pub mod dialogs;
mod file_jobs;
/// Upper host table and lower history/chart inspection panel rendering.
pub mod table;
/// Color palettes, status badges, and `egui` visual theme configuration.
pub mod theme;

/// Compatibility alias for [`dialogs::route`].
pub use dialogs::route as route_dialog;
/// Compatibility alias for [`dialogs::udp_payloads`].
pub use dialogs::udp_payloads as udp_payloads_dialog;

use crate::config::AppConfig;
use crate::engine::external_exec::run_custom_menu_action_for_host;
use crate::engine::{EngineCommand, EngineHandle, EngineSnapshot};
use crate::export::{ExportFormat, render_export};
use crate::i18n::Strings;
use crate::model::{HostState, PingOptions};
use crate::ui::dialogs::{
    DialogsState, ExternalExecPromptOutcome, NeighborDialogState, PingOptionsAction,
    RouteDialogState, UdpPayloadsDialogState, render_about_dialog, render_advanced_options_dialog,
    render_choose_columns_dialog, render_external_exec_prompt, render_ping_options_dialog,
    render_udp_payloads_dialog,
};
use crate::ui::file_jobs::{ExportDialogJob, MainFileNotice};
use crate::ui::table::{
    LowerTab, TableAction, TableViewState, build_upper_rows, render_lower_pane, render_upper_table,
};
use crate::ui::theme::{Palette, apply_egui_theme, palette_for};
use egui::{ViewportCommand, WindowLevel};
use std::collections::HashSet;
use std::path::PathBuf;
use std::time::Duration;
use tokio::sync::mpsc;

/// Startup launch options forwarded from CLI handling into [`RttApp::new`].
#[derive(Debug, Default, Clone)]
pub struct UiLaunchOptions {
    /// External alert-command flags `(exec_on_fail, exec_on_success_after_fail)` disabled pending user consent.
    pub pending_external_exec: Option<(bool, bool)>,
    /// Display path of an explicit external `/cfg` file loaded at startup.
    pub external_config_label: Option<String>,
    /// Optional non-fatal startup notice (for example a missing `/loadfile` path) shown as an initial toast.
    pub startup_notice: Option<String>,
}

/// Disarms automatic command alerts from untrusted external `/cfg` files until confirmed in the UI.
#[must_use]
pub fn disarm_external_exec_alerts(
    cfg: &mut AppConfig,
    external_config_used: bool,
) -> Option<(bool, bool)> {
    if !external_config_used
        || (!cfg.advanced.exec_on_fail && !cfg.advanced.exec_on_success_after_fail)
    {
        return None;
    }
    let requested = (
        cfg.advanced.exec_on_fail,
        cfg.advanced.exec_on_success_after_fail,
    );
    cfg.advanced.exec_on_fail = false;
    cfg.advanced.exec_on_success_after_fail = false;
    Some(requested)
}

/// Main `eframe`/`egui` application window state for RTT.
pub struct RttApp {
    pub(in crate::ui) cfg: AppConfig,
    cfg_path: PathBuf,
    pub(in crate::ui) strings: Strings,
    engine: EngineHandle,
    pub(in crate::ui) snapshot: EngineSnapshot,
    pub(in crate::ui) dialogs: DialogsState,
    pub(in crate::ui) udp_payloads_dialog: UdpPayloadsDialogState,
    route_dialog: RouteDialogState,
    neighbor_dialog: NeighborDialogState,
    pub(in crate::ui) table: TableViewState,
    lower_tab: LowerTab,
    lower_pane_height: f32,
    last_window_size: [f32; 2],
    last_window_pos: Option<[f32; 2]>,
    last_window_maximized: bool,
    pub(in crate::ui) search_query: String,
    pub(in crate::ui) status_toast: Option<(String, std::time::Instant)>,
    pending_external_exec: Option<(bool, bool)>,
    external_config_label: Option<String>,
    ui_notice_tx: mpsc::UnboundedSender<String>,
    ui_notice_rx: mpsc::UnboundedReceiver<String>,
    applied_initial_viewport: bool,
}

impl RttApp {
    /// Constructs the GUI application state and applies the initial theme and dialog defaults.
    #[must_use]
    pub fn new(
        cc: &eframe::CreationContext<'_>,
        cfg: AppConfig,
        cfg_path: PathBuf,
        strings: Strings,
        engine: EngineHandle,
        launch: UiLaunchOptions,
    ) -> Self {
        apply_egui_theme(
            &cc.egui_ctx,
            cfg.view.theme_mode,
            cfg.view.font_size,
            cfg.view.font_monospace,
        );
        let snapshot = engine.snapshot_rx.borrow().clone();
        let mut dialogs = DialogsState::from_config(&cfg);
        if !cfg.ping.start_immediately {
            dialogs.open_ping_options(&cfg);
        }
        let table = TableViewState::from_session(&cfg.session);
        let lower_pane_height = cfg.session.lower_pane_height;
        let last_window_size = cfg.session.window_size;
        let last_window_pos = cfg.session.window_pos;
        let last_window_maximized = cfg.session.window_maximized;
        let status_toast = launch
            .startup_notice
            .map(|msg| (msg, std::time::Instant::now()));
        let (ui_notice_tx, ui_notice_rx) = mpsc::unbounded_channel();

        let route_dialog = RouteDialogState::closed(&cfg);

        Self {
            cfg,
            cfg_path,
            strings,
            engine,
            snapshot,
            dialogs,
            udp_payloads_dialog: UdpPayloadsDialogState::closed(),
            route_dialog,
            neighbor_dialog: NeighborDialogState::closed(),
            table,
            lower_tab: LowerTab::Log,
            lower_pane_height,
            last_window_size,
            last_window_pos,
            last_window_maximized,
            search_query: String::new(),
            status_toast,
            pending_external_exec: launch.pending_external_exec,
            external_config_label: launch.external_config_label,
            ui_notice_tx,
            ui_notice_rx,
            applied_initial_viewport: false,
        }
    }

    fn sync_session_to_config(&mut self) {
        self.cfg.session.window_size = self.last_window_size;
        self.cfg.session.window_pos = self.last_window_pos;
        self.cfg.session.window_maximized = self.last_window_maximized;
        self.cfg.session.lower_pane_height = self.lower_pane_height;
        self.cfg.session.sort_column = self.table.sort.column;
        self.cfg.session.sort_ascending = self.table.sort.ascending;
        self.cfg.session.collapsed_groups = self.table.collapsed_groups.iter().cloned().collect();
        self.cfg.session.column_widths = self.table.column_widths.clone();
    }

    pub(in crate::ui) fn save_config(&mut self) {
        self.sync_session_to_config();
        if let Err(e) = self.cfg.save(&self.cfg_path) {
            tracing::warn!(path = %self.cfg_path.display(), error = %e, "Failed to save configuration");
            self.notify(format!("Failed to save configuration: {e}"));
        }
    }

    pub(in crate::ui) fn send_cmd(&self, cmd: EngineCommand) {
        if let Err(err) = self.engine.cmd_tx.send(cmd) {
            tracing::error!(error = %err, "Failed to send command to Tokio engine");
            let _ = self
                .ui_notice_tx
                .send("Internal error: network engine stopped".to_string());
        }
    }

    pub(in crate::ui) fn notify(&mut self, msg: impl Into<String>) {
        self.status_toast = Some((msg.into(), std::time::Instant::now()));
    }

    pub(in crate::ui) fn selected_or_all_orders(&self) -> Vec<usize> {
        if self.table.selected_orders.is_empty() {
            self.snapshot.hosts.iter().map(|h| h.spec.order).collect()
        } else {
            self.table.selected_orders.iter().copied().collect()
        }
    }

    pub(in crate::ui) fn set_hosts_disabled(&self, orders: &[usize], disabled: bool) {
        for &order in orders {
            self.send_cmd(EngineCommand::SetHostDisabled { order, disabled });
        }
    }

    fn push_config_to_engine(&self) {
        self.send_cmd(EngineCommand::ApplyConfig(Box::new(self.cfg.clone())));
    }

    fn handle_dropped_files(&mut self, ctx: &egui::Context) {
        let dropped = ctx.input(|i| i.raw.dropped_files.clone());
        for file in dropped {
            self.dialogs
                .spawn_load_dropped_hosts(ctx, file.path().to_path_buf());
        }
    }

    pub(in crate::ui) fn load_hosts_from_file_dialog(&self, ctx: &egui::Context) {
        self.dialogs.spawn_load_main_hosts(ctx);
    }

    fn process_async_file_events(&mut self) {
        for notice in self.dialogs.drain_file_events() {
            match notice {
                MainFileNotice::LoadedHosts { path, content } => {
                    self.cfg.ping.hosts_text = content;
                    self.save_config();
                    self.push_config_to_engine();
                    self.notify(format!("Loaded: {}", path.display()));
                }
                MainFileNotice::Exported { path } => {
                    self.notify(format!("Exported to {}", path.display()));
                }
                MainFileNotice::Error(msg) => self.notify(msg),
            }
        }
        while let Ok(msg) = self.engine.notice_rx.try_recv() {
            self.notify(msg);
        }
        while let Ok(msg) = self.ui_notice_rx.try_recv() {
            self.notify(msg);
        }
    }

    fn track_viewport_geometry(&mut self, ctx: &egui::Context) {
        ctx.input(|i| {
            let vp = i.viewport();
            let minimized = vp.minimized.unwrap_or(false);
            let maximized = vp.maximized.unwrap_or(false);
            self.last_window_maximized = maximized;
            if !minimized && !maximized {
                let size = vp
                    .inner_rect
                    .map_or_else(|| i.content_rect().size(), |r| r.size());
                if size.x.is_finite() && size.y.is_finite() && size.x >= 820.0 && size.y >= 480.0 {
                    self.last_window_size = [size.x.min(7680.0), size.y.min(4320.0)];
                }
                if let Some(outer) = vp.outer_rect
                    && outer.min.x.is_finite()
                    && outer.min.y.is_finite()
                    && (-4000.0..=16000.0).contains(&outer.min.x)
                    && (-4000.0..=16000.0).contains(&outer.min.y)
                {
                    self.last_window_pos = Some([outer.min.x, outer.min.y]);
                }
            }
        });
    }

    fn collect_hosts_by_orders(&self, orders: &[usize]) -> Vec<HostState> {
        let order_set: HashSet<usize> = orders.iter().copied().collect();
        self.snapshot
            .hosts
            .iter()
            .filter(|h| order_set.contains(&h.spec.order))
            .cloned()
            .collect()
    }

    pub(in crate::ui) fn copy_rows_to_clipboard(&mut self, ctx: &egui::Context, orders: &[usize]) {
        let subset = self.collect_hosts_by_orders(orders);
        if let Ok(tsv) = render_export(
            &subset,
            &self.cfg.view.visible_columns,
            ExportFormat::Tab,
            self.cfg.view.high_resolution_ping_time,
            self.cfg.advanced.add_header_line_csv_tab,
        ) {
            let mut copied = false;
            if let Ok(mut cb) = arboard::Clipboard::new()
                && cb.set_text(tsv.clone()).is_ok()
            {
                copied = true;
            }
            if !copied {
                ctx.copy_text(tsv);
            }
            self.notify(format!("{} row(s) copied to clipboard", subset.len()));
        }
    }

    pub(in crate::ui) fn export_rows_dialog(&self, ctx: &egui::Context, orders: &[usize]) {
        let job = ExportDialogJob {
            subset: self.collect_hosts_by_orders(orders),
            columns: self.cfg.view.visible_columns.clone(),
            high_res: self.cfg.view.high_resolution_ping_time,
            include_header: self.cfg.advanced.add_header_line_csv_tab,
        };
        self.dialogs.spawn_export_rows(ctx, job);
    }

    fn apply_initial_viewport_if_needed(&mut self, ctx: &egui::Context) {
        if self.applied_initial_viewport {
            return;
        }
        self.applied_initial_viewport = true;
        ctx.send_viewport_cmd(ViewportCommand::Title(self.cfg.ping.window_title.clone()));
        if self.cfg.view.always_on_top {
            ctx.send_viewport_cmd(ViewportCommand::WindowLevel(WindowLevel::AlwaysOnTop));
        }
        if self.cfg.view.start_as_hidden && self.cfg.view.put_icon_on_tray {
            ctx.send_viewport_cmd(ViewportCommand::Minimized(true));
        }
    }

    fn render_lower_panel(&mut self, ui: &mut egui::Ui, pal: &Palette) {
        if !self.cfg.view.show_lower_pane {
            return;
        }
        let panel_resp = egui::Panel::bottom("rtt_lower_pane")
            .resizable(true)
            .default_size(self.lower_pane_height)
            .min_size(120.0)
            .frame(
                egui::Frame::new()
                    .fill(pal.bg_surface)
                    .inner_margin(egui::Margin::same(10))
                    .stroke(egui::Stroke::new(1.0, pal.border)),
            )
            .show(ui, |ui| {
                let selected_host = self
                    .table
                    .last_clicked_order
                    .or_else(|| self.table.selected_orders.iter().next().copied())
                    .and_then(|o| self.snapshot.hosts.iter().find(|h| h.spec.order == o));
                render_lower_pane(
                    ui,
                    selected_host,
                    &mut self.cfg,
                    &self.strings,
                    &mut self.lower_tab,
                    pal,
                );
            });
        let h = panel_resp.response.rect.height();
        if h.is_finite() && h >= 120.0 {
            self.lower_pane_height = h.min(900.0);
        }
    }

    fn render_central_panel(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, pal: &Palette) {
        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .fill(pal.bg_canvas)
                    .inner_margin(egui::Margin::same(8)),
            )
            .show(ui, |ui| {
                let rows = build_upper_rows(
                    &self.snapshot.hosts,
                    &self.cfg,
                    &self.search_query,
                    self.table.sort,
                    &self.table.collapsed_groups,
                );
                let action = render_upper_table(
                    ui,
                    &self.snapshot.hosts,
                    &rows,
                    &self.cfg,
                    &self.strings,
                    pal,
                    &mut self.table,
                );
                match action {
                    TableAction::None => {}
                    TableAction::PingNow => {
                        self.send_cmd(EngineCommand::PingOnceNow);
                    }
                    TableAction::SetDisabled(orders, disabled) => {
                        self.set_hosts_disabled(&orders, disabled);
                    }
                    TableAction::CopyRows(orders) => self.copy_rows_to_clipboard(ctx, &orders),
                    TableAction::ExportRows(orders) => self.export_rows_dialog(ctx, &orders),
                    TableAction::ResetStats => {
                        self.send_cmd(EngineCommand::ResetStats);
                    }
                    TableAction::OpenPingOptions => {
                        self.dialogs.open_ping_options(&self.cfg);
                    }
                    TableAction::TraceRoute(host) => {
                        self.route_dialog.open_for_host(&host, &self.cfg);
                    }
                    TableAction::ProbeNeighbor(host) => {
                        self.neighbor_dialog.open_for_host(&host, &self.cfg);
                    }
                    TableAction::RunCustomAction { template, host } => {
                        if let Err(err) = run_custom_menu_action_for_host(
                            &template,
                            &host,
                            self.cfg.view.high_resolution_ping_time,
                            Some(self.ui_notice_tx.clone()),
                        ) {
                            self.notify(err);
                        }
                    }
                }
            });
    }

    fn apply_ping_options(&mut self, ctx: &egui::Context, new_ping: PingOptions, start: bool) {
        self.cfg.ping = new_ping;
        ctx.send_viewport_cmd(ViewportCommand::Title(self.cfg.ping.window_title.clone()));
        self.save_config();
        self.push_config_to_engine();
        if start {
            self.send_cmd(EngineCommand::Start);
        }
    }

    fn render_dialogs(&mut self, ctx: &egui::Context, pal: &Palette) {
        match render_ping_options_dialog(
            ctx,
            &mut self.dialogs,
            &self.snapshot.local_ipv4_addrs,
            &self.snapshot.local_ipv6_addrs,
            &self.snapshot.local_interfaces,
            &self.strings,
            pal,
        ) {
            PingOptionsAction::None => {}
            PingOptionsAction::ApplyOnly(new_ping) => self.apply_ping_options(ctx, new_ping, false),
            PingOptionsAction::ApplyAndStart(new_ping) => {
                self.apply_ping_options(ctx, new_ping, true);
            }
        }

        if let Some(new_adv) =
            render_advanced_options_dialog(ctx, &mut self.dialogs, &self.strings, pal)
        {
            self.cfg.advanced = new_adv;
            self.save_config();
            self.push_config_to_engine();
        }

        if let Some(new_cols) = render_choose_columns_dialog(ctx, &mut self.dialogs, &self.strings)
        {
            self.cfg.view.visible_columns = new_cols;
            self.save_config();
        }

        render_about_dialog(ctx, &mut self.dialogs, &self.strings, pal);

        if self.dialogs.show_udp_payloads_requested {
            self.dialogs.show_udp_payloads_requested = false;
            self.udp_payloads_dialog.open_with(&self.cfg.udp_payloads);
        }
        let udp_res =
            render_udp_payloads_dialog(ctx, &mut self.udp_payloads_dialog, &self.strings, pal);
        if let Some(profiles) = udp_res.committed_profiles {
            self.cfg.udp_payloads = profiles;
            self.save_config();
            self.push_config_to_engine();
        }
        if let Some(line) = udp_res.insert_host_line {
            if !self.dialogs.show_ping_options {
                self.dialogs.open_ping_options(&self.cfg);
            }
            if !self.dialogs.draft_ping.hosts_text.is_empty()
                && !self.dialogs.draft_ping.hosts_text.ends_with('\n')
            {
                self.dialogs.draft_ping.hosts_text.push('\n');
            }
            self.dialogs.draft_ping.hosts_text.push_str(&line);
            self.notify(format!("Added '{line}' to Hosts list"));
        }

        if self
            .route_dialog
            .render(ctx, &mut self.cfg, &self.strings, pal)
        {
            self.save_config();
        }
        self.neighbor_dialog.render(ctx, &self.strings, pal);

        match render_external_exec_prompt(
            ctx,
            self.pending_external_exec,
            self.external_config_label.as_deref(),
            &self.cfg,
            &self.strings,
            pal,
        ) {
            ExternalExecPromptOutcome::Pending => {}
            ExternalExecPromptOutcome::Allow(want_fail, want_success) => {
                self.cfg.advanced.exec_on_fail = want_fail;
                self.cfg.advanced.exec_on_success_after_fail = want_success;
                self.push_config_to_engine();
                self.pending_external_exec = None;
                self.notify("External alert commands enabled for this session");
            }
            ExternalExecPromptOutcome::Deny => {
                self.pending_external_exec = None;
                self.notify("External alert commands remain disabled");
            }
        }
    }
}

impl eframe::App for RttApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        self.apply_initial_viewport_if_needed(&ctx);
        self.track_viewport_geometry(&ctx);
        self.process_async_file_events();

        if self.engine.snapshot_rx.has_changed().unwrap_or(false) {
            self.snapshot = self.engine.snapshot_rx.borrow_and_update().clone();
        }
        if self.snapshot.running {
            ctx.request_repaint_after(Duration::from_millis(250));
        }

        self.handle_shortcuts(&ctx);
        self.handle_dropped_files(&ctx);

        let pal = palette_for(self.cfg.view.theme_mode);
        self.render_menu_bar(ui, &ctx);
        self.render_toolbar_and_kpis(ui, &pal);
        self.render_lower_panel(ui, &pal);
        self.render_central_panel(ui, &ctx, &pal);
        self.render_dialogs(&ctx, &pal);
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.save_config();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn external_cfg_disarms_auto_exec_commands_until_confirmed() {
        let mut cfg = AppConfig::default();
        cfg.advanced.exec_on_fail = true;
        cfg.advanced.exec_on_success_after_fail = true;

        assert_eq!(disarm_external_exec_alerts(&mut cfg, false), None);
        assert!(cfg.advanced.exec_on_fail);

        let pending = disarm_external_exec_alerts(&mut cfg, true);
        assert_eq!(pending, Some((true, true)));
        assert!(!cfg.advanced.exec_on_fail);
        assert!(!cfg.advanced.exec_on_success_after_fail);

        assert_eq!(disarm_external_exec_alerts(&mut cfg, true), None);
    }
}
