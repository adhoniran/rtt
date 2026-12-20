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

//! Table view state types, public rendering entry points, and headless layout tests.

mod chart;
mod lower;
mod scroll;
mod upper;

pub use lower::render_lower_pane;
pub use upper::{build_upper_rows, render_upper_table};

use crate::model::{ColumnId, HostState, SessionState};
use std::collections::{BTreeMap, BTreeSet, HashSet};

/// Active sort column and direction for the upper host table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TableSort {
    /// Column currently used as sort key.
    pub column: ColumnId,
    /// Sort direction (`true` for ascending, `false` for descending).
    pub ascending: bool,
}

impl Default for TableSort {
    fn default() -> Self {
        Self {
            column: ColumnId::Order,
            ascending: true,
        }
    }
}

/// Persistent interactive table state kept across UI frames.
#[derive(Debug, Clone, Default)]
pub struct TableViewState {
    /// Current sort column and order.
    pub sort: TableSort,
    /// Set of selected host `order` IDs.
    pub selected_orders: BTreeSet<usize>,
    /// Most recently clicked host `order` (Shift-selection anchor and lower-pane target).
    pub last_clicked_order: Option<usize>,
    /// Group titles currently collapsed in the upper table.
    pub collapsed_groups: HashSet<String>,
    /// Resized widths per visible column preserved across sessions.
    pub column_widths: BTreeMap<ColumnId, f32>,
}

impl TableViewState {
    /// Restores table sort order, collapsed groups, and resized column widths from persisted [`SessionState`].
    #[must_use]
    pub fn from_session(session: &SessionState) -> Self {
        Self {
            sort: TableSort {
                column: session.sort_column,
                ascending: session.sort_ascending,
            },
            selected_orders: BTreeSet::new(),
            last_clicked_order: None,
            collapsed_groups: session.collapsed_groups.iter().cloned().collect(),
            column_widths: session.column_widths.clone(),
        }
    }

    /// Returns the persisted column width when available, otherwise `col.default_width()`.
    #[must_use]
    pub fn width_for(&self, col: ColumnId) -> f32 {
        self.column_widths
            .get(&col)
            .copied()
            .unwrap_or_else(|| col.default_width())
    }
}

/// Sub-view displayed in the lower inspection panel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LowerTab {
    /// Tabular ping history log (raw or grouped by status spans).
    Log,
    /// Real-time latency time-series plot via `egui_plot`.
    LatencyChart,
}

/// Flattened display item in the upper monitoring table (group header or host row).
#[derive(Debug, Clone)]
pub enum UpperRowItem {
    /// Collapsible section row summarizing group health.
    GroupHeader {
        /// Group heading name.
        name: String,
        /// Total targets matching filters inside this group.
        total: usize,
        /// Number of online targets in this group.
        online: usize,
        /// Number of failed targets in this group.
        failed: usize,
        /// Whether child host rows are hidden.
        collapsed: bool,
    },
    /// Monitored host row referencing an index into the active host snapshot slice.
    Host(usize),
}

/// User actions triggered from row clicks, double-clicks, or context menus.
pub enum TableAction {
    /// No user action occurred in this frame.
    None,
    /// Dispatch an immediate probe sweep.
    PingNow,
    /// Enable or pause probing for the listed host `order` IDs.
    SetDisabled(Vec<usize>, bool),
    /// Copy formatted rows for the listed host `order` IDs to the clipboard.
    CopyRows(Vec<usize>),
    /// Open export dialog prefilled with the listed host `order` IDs.
    ExportRows(Vec<usize>),
    /// Clear accumulated probe counters across all hosts.
    ResetStats,
    /// Open the Ping Options (`F4`) modal dialog.
    OpenPingOptions,
    /// Open an on-demand Traceroute dialog targeting the selected host.
    TraceRoute(Box<HostState>),
    /// Probe Layer-2 ARP/NDP neighbor reachability & MAC address on demand.
    ProbeNeighbor(Box<HostState>),
    /// Execute a `[CustomMenu]` command or URL template against the clicked host.
    RunCustomAction {
        /// Raw `[CustomMenu]` command or URL template before placeholder expansion.
        template: String,
        /// Host snapshot used to resolve placeholders and `RTT_*` environment variables.
        host: Box<HostState>,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AppConfig;
    use crate::i18n::Strings;
    use crate::model::{HostState, LowerPaneMode, PingProbeResult, ProtocolKind, TargetSpec};
    use crate::ui::theme::palette_for;
    use chrono::{Local, TimeDelta};

    fn make_host_with_pings(count: usize) -> HostState {
        let spec = TargetSpec {
            order: 1,
            raw_input: "127.0.0.1".into(),
            host: "127.0.0.1".into(),
            initial_ip: Some("127.0.0.1".parse().unwrap()),
            scope_zone: None,
            protocol: ProtocolKind::Icmp,
            udp_payload_spec: None,
            description: "Local".into(),
            group: None,
        };
        let mut host = HostState::new(spec);
        let t0 = Local::now();
        for i in 0..count {
            host.record_probe(
                PingProbeResult {
                    timestamp: t0 + TimeDelta::seconds(i as i64),
                    target_ip: host.ip_address,
                    resolved_hostname: None,
                    reply_ip: host.ip_address,
                    succeeded: true,
                    status_text: format!("Ping-{i}"),
                    rtt_us: Some(1000 + i as u64),
                    ttl: Some(64),
                    data_size: 32,
                    protocol: ProtocolKind::Icmp,
                },
                LowerPaneMode::AllPings,
                50_000,
                1,
            );
        }
        host
    }

    struct TableTestHarness {
        ctx: egui::Context,
        cfg: AppConfig,
        strings: Strings,
        lower_tab: LowerTab,
        view: TableViewState,
    }

    impl TableTestHarness {
        fn new() -> Self {
            let mut view = TableViewState {
                last_clicked_order: Some(1),
                ..Default::default()
            };
            view.selected_orders.insert(1);
            Self {
                ctx: egui::Context::default(),
                cfg: AppConfig::default(),
                strings: Strings::default(),
                lower_tab: LowerTab::Log,
                view,
            }
        }

        fn sample_frames(
            &mut self,
            hosts: &[HostState],
            size: (f32, f32),
            frames: usize,
        ) -> (f32, bool, bool, egui::FullOutput) {
            let mut res = None;
            for _ in 0..frames {
                res = Some(self.run_frame(hosts, size));
            }
            res.expect("at least one frame")
        }

        fn run_frame(
            &mut self,
            hosts: &[HostState],
            size: (f32, f32),
        ) -> (f32, bool, bool, egui::FullOutput) {
            let pal = palette_for(self.cfg.view.theme_mode);
            let mut panel_h = 0.0;
            let mut upper_hscroll = false;
            let mut lower_hscroll = false;
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(size.0, size.1),
                )),
                ..Default::default()
            };
            let mut out = self.ctx.run_ui(input, |ui| {
                let p_resp = egui::Panel::bottom("rtt_lower_pane")
                    .resizable(true)
                    .default_size(210.0)
                    .min_size(120.0)
                    .show(ui, |ui| {
                        render_lower_pane(
                            ui,
                            hosts.first(),
                            &mut self.cfg,
                            &self.strings,
                            &mut self.lower_tab,
                            &pal,
                        );
                    });
                panel_h = p_resp.response.rect.height();

                lower_hscroll = ui.ctx().data(|d| {
                    d.get_temp::<bool>(egui::Id::unique("rtt_lower_raw_hscroll_needed"))
                        .unwrap_or(false)
                });

                egui::CentralPanel::default().show(ui, |ui| {
                    let rows = build_upper_rows(
                        hosts,
                        &self.cfg,
                        "",
                        self.view.sort,
                        &self.view.collapsed_groups,
                    );
                    render_upper_table(
                        ui,
                        hosts,
                        &rows,
                        &self.cfg,
                        &self.strings,
                        &pal,
                        &mut self.view,
                    );
                    upper_hscroll = ui.ctx().data(|d| {
                        d.get_temp::<bool>(egui::Id::unique("rtt_upper_hscroll_needed"))
                            .unwrap_or(false)
                    });
                });
            });
            out.textures_delta.clear();
            (panel_h, upper_hscroll, lower_hscroll, out)
        }
    }

    fn text_shape_y(out: &egui::FullOutput, label: &str) -> Option<f32> {
        out.shapes.iter().find_map(|clipped| {
            if let egui::epaint::Shape::Text(ts) = &clipped.shape
                && ts.galley.text() == label
            {
                Some(ts.pos.y)
            } else {
                None
            }
        })
    }

    #[test]
    fn lower_pane_keeps_fixed_height_newest_first_and_horizontal_scroll_when_needed() {
        let mut harness = TableTestHarness::new();
        let mut hosts = vec![make_host_with_pings(0)];

        let (h1, _, _, _) = harness.sample_frames(&hosts, (900.0, 760.0), 2);
        assert!((h1 - 210.0).abs() < 2.0, "expected ~210px, got {h1}");

        hosts[0] = make_host_with_pings(120);
        let (final_h, upper_needed, lower_needed, last_out) =
            harness.sample_frames(&hosts, (700.0, 760.0), 3);
        assert!(
            (final_h - h1).abs() < 2.0,
            "lower pane auto-resized from {h1} to {final_h} when pings arrived"
        );
        assert!(
            upper_needed,
            "upper table should require horizontal scroll at 700px"
        );
        assert!(
            lower_needed,
            "lower table should require horizontal scroll at 700px"
        );

        let (_, upper_1240, lower_1240, _) = harness.sample_frames(&hosts, (1240.0, 760.0), 3);
        assert!(
            upper_1240,
            "upper table (22 cols) should need horizontal scroll at 1240px"
        );
        assert!(
            !lower_1240,
            "lower table (~830px) should NOT show horizontal scroll at 1240px"
        );

        match (
            text_shape_y(&last_out, "Ping-119"),
            text_shape_y(&last_out, "Ping-118"),
        ) {
            (Some(y_new), Some(y_old)) => assert!(
                y_new < y_old,
                "newest ping (y={y_new}) must be above older ping (y={y_old})"
            ),
            (y_new, y_old) => panic!(
                "expected Ping-119 and Ping-118 text shapes in lower pane: {y_new:?} / {y_old:?}"
            ),
        }
    }

    #[test]
    fn table_view_state_restores_session_layout() {
        let mut session = SessionState {
            sort_column: ColumnId::AveragePingTime,
            sort_ascending: false,
            ..Default::default()
        };
        session.collapsed_groups.insert("WAN Links".to_string());
        session.column_widths.insert(ColumnId::HostName, 265.0);

        let view = TableViewState::from_session(&session);
        assert_eq!(view.sort.column, ColumnId::AveragePingTime);
        assert!(!view.sort.ascending);
        assert!(view.collapsed_groups.contains("WAN Links"));
        assert_eq!(view.width_for(ColumnId::HostName), 265.0);
        assert_eq!(
            view.width_for(ColumnId::IpAddress),
            ColumnId::IpAddress.default_width()
        );
    }
}
