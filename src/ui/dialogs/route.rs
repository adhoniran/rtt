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

//! Interactive on-demand Traceroute window (`Trace Route...` from host context menu).

use crate::config::AppConfig;
use crate::engine::network::{resolve_interface_index, resolve_scope_id};
use crate::engine::route::{
    RouteConfig, RouteEvent, RouteHandle, RouteHopRow, RouteProbeSample, spawn_traceroute,
};
use crate::i18n::Strings;
use crate::model::{HostState, TargetSpec};
use crate::parser::split_ipv6_zone;
use crate::ui::theme::{Palette, draw_status_pill};
use egui::{RichText, ScrollArea};
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

/// Stateful live view model for the on-demand Traceroute dialog window.
pub struct RouteDialogState {
    /// Whether the Traceroute window is open.
    pub open: bool,
    target_label: String,
    target_ip: Option<IpAddr>,
    target_spec: Option<TargetSpec>,
    max_hops: u8,
    timeout_ms: u64,
    resolve_hostnames: bool,
    running: bool,
    reached: bool,
    backend_label: String,
    status_line: String,
    hops: Vec<RouteHopRow>,
    handle: Option<RouteHandle>,
}

impl RouteDialogState {
    /// Initializes a closed Traceroute dialog carrying saved hop/rDNS session defaults.
    #[must_use]
    pub fn closed(cfg: &AppConfig) -> Self {
        Self {
            open: false,
            target_label: String::new(),
            target_ip: None,
            target_spec: None,
            max_hops: cfg.session.trace_max_hops.clamp(1, 64),
            timeout_ms: cfg.ping.ping_timeout_ms.clamp(100, 10_000),
            resolve_hostnames: cfg.session.trace_resolve_hostnames,
            running: false,
            reached: false,
            backend_label: String::new(),
            status_line: String::new(),
            hops: Vec::new(),
            handle: None,
        }
    }

    /// Opens the Traceroute window for `host` and immediately begins tracing if an IP is known.
    pub fn open_for_host(&mut self, host: &HostState, cfg: &AppConfig) {
        self.stop_trace();
        self.open = true;
        self.target_label = host.host_name_display.clone();
        self.target_ip = host.ip_address.or(host.spec.initial_ip);
        self.target_spec = Some(host.spec.clone());
        self.max_hops = cfg.session.trace_max_hops.clamp(1, 64);
        self.timeout_ms = cfg.ping.ping_timeout_ms.clamp(100, 10_000);
        self.resolve_hostnames = cfg.session.trace_resolve_hostnames;
        self.hops.clear();
        self.reached = false;
        self.backend_label.clear();

        if self.target_ip.is_some() {
            self.start_trace(cfg);
        } else {
            self.running = false;
            self.status_line =
                "No resolved IP address yet; run Ping Now first to resolve the target.".to_string();
        }
    }

    fn stop_trace(&mut self) {
        if let Some(mut handle) = self.handle.take() {
            handle.cancel();
        }
        self.running = false;
    }

    fn start_trace(&mut self, cfg: &AppConfig) {
        self.stop_trace();
        let Some(ip) = self.target_ip else {
            return;
        };
        let interface_index = cfg
            .ping
            .source_interface
            .as_deref()
            .and_then(resolve_interface_index);
        let source_ipv4 = cfg
            .ping
            .source_ipv4
            .as_deref()
            .and_then(|s| s.parse::<Ipv4Addr>().ok());
        let source_ipv6 = cfg
            .ping
            .source_ipv6
            .as_deref()
            .and_then(|s| split_ipv6_zone(s).0.parse::<Ipv6Addr>().ok());
        let scope_zone = self
            .target_spec
            .as_ref()
            .and_then(|s| s.scope_zone.as_deref());
        let target_scope_id = resolve_scope_id(ip, scope_zone, interface_index);

        let route_cfg = RouteConfig {
            max_hops: self.max_hops.clamp(1, 64),
            timeout: Duration::from_millis(self.timeout_ms.clamp(100, 10_000)),
            resolve_hostnames: self.resolve_hostnames,
            source_ipv4,
            source_ipv6,
            interface_index,
            target_scope_id,
        };
        self.hops.clear();
        self.reached = false;
        self.running = true;
        self.status_line = format!("Starting trace to {} ({ip})...", self.target_label);
        self.handle = Some(spawn_traceroute(self.target_label.clone(), ip, route_cfg));
    }

    fn poll_events(&mut self) {
        let Some(handle) = &mut self.handle else {
            return;
        };
        while let Ok(ev) = handle.rx.try_recv() {
            match ev {
                RouteEvent::Started {
                    target,
                    ip,
                    max_hops,
                    backend,
                } => {
                    self.backend_label = backend.to_string();
                    self.status_line = format!("Tracing {target} ({ip}) max {max_hops} hops...");
                }
                RouteEvent::HopCompleted(row) => {
                    if row.probes.iter().any(|p| p.reached) {
                        self.reached = true;
                    }
                    self.hops.push(*row);
                }
                RouteEvent::Finished { reached } => {
                    self.running = false;
                    self.reached = reached;
                    self.status_line = if reached {
                        "Trace completed: destination reached.".to_string()
                    } else {
                        "Trace completed without destination reply.".to_string()
                    };
                }
                RouteEvent::Cancelled => {
                    self.running = false;
                    self.status_line = "Trace stopped by user.".to_string();
                }
                RouteEvent::Failed(err) => {
                    self.running = false;
                    self.status_line = format!("Trace failed: {err}");
                }
            }
        }
    }

    fn format_route_clipboard(&self) -> String {
        let mut out = format!(
            "Traceroute to {} ({})\nHop\tProbe 1\tProbe 2\tProbe 3\tResponding Node\n",
            self.target_label,
            self.target_ip
                .map_or_else(|| "?".to_string(), |ip| ip.to_string())
        );
        for row in &self.hops {
            let p1 = format_probe_cell(&row.probes[0]);
            let p2 = format_probe_cell(&row.probes[1]);
            let p3 = format_probe_cell(&row.probes[2]);
            let node = format_responding_node(row);
            let _ = writeln!(out, "{}\t{p1}\t{p2}\t{p3}\t{node}", row.hop);
        }
        out
    }

    /// Renders the Traceroute window; returns `true` when persistent trace preferences changed.
    pub fn render(
        &mut self,
        ctx: &egui::Context,
        cfg: &mut AppConfig,
        strings: &Strings,
        pal: &Palette,
    ) -> bool {
        if !self.open {
            return false;
        }
        self.poll_events();
        if self.running {
            ctx.request_repaint_after(Duration::from_millis(50));
        }

        let mut open = self.open;
        let mut prefs_changed = false;
        let mut start_clicked = false;
        let mut stop_clicked = false;
        let mut copy_clicked = false;

        let title = format!(
            "{} - {}",
            strings.get("dlg_trace_title", "Trace Route"),
            self.target_label
        );
        egui::Window::new(title)
            .open(&mut open)
            .default_size([760.0, 460.0])
            .resizable(true)
            .collapsible(false)
            .show(ctx, |ui| {
                render_trace_header_controls(
                    ui,
                    self,
                    cfg,
                    strings,
                    pal,
                    &mut prefs_changed,
                    &mut start_clicked,
                    &mut stop_clicked,
                    &mut copy_clicked,
                );
                ui.separator();
                render_trace_hops_table(ui, self, strings, pal);
            });

        if start_clicked {
            self.start_trace(cfg);
        }
        if stop_clicked {
            self.stop_trace();
        }
        if copy_clicked {
            ctx.copy_text(self.format_route_clipboard());
        }
        if !open {
            self.stop_trace();
            self.open = false;
        }
        prefs_changed
    }
}

#[allow(clippy::too_many_arguments)]
fn render_trace_header_controls(
    ui: &mut egui::Ui,
    state: &mut RouteDialogState,
    cfg: &mut AppConfig,
    strings: &Strings,
    pal: &Palette,
    prefs_changed: &mut bool,
    start_clicked: &mut bool,
    stop_clicked: &mut bool,
    copy_clicked: &mut bool,
) {
    ui.horizontal_wrapped(|ui| {
        if let Some(ip) = state.target_ip {
            ui.label(RichText::new(format!("Target: {} ({ip})", state.target_label)).strong());
        } else {
            ui.label(RichText::new(format!("Target: {}", state.target_label)).strong());
        }
        if state.reached {
            draw_status_pill(
                ui,
                strings.get("trace_reached", "REACHED"),
                pal.ok,
                pal.ok_bg,
            );
        }
        if !state.backend_label.is_empty() {
            ui.label(
                RichText::new(format!("[{}]", state.backend_label))
                    .small()
                    .color(pal.text_muted),
            );
        }
    });

    ui.horizontal_wrapped(|ui| {
        ui.label("Max Hops:");
        if ui
            .add_enabled(
                !state.running,
                egui::DragValue::new(&mut state.max_hops).range(1..=64),
            )
            .changed()
        {
            cfg.session.trace_max_hops = state.max_hops;
            *prefs_changed = true;
        }
        ui.label("Timeout (ms):");
        ui.add_enabled(
            !state.running,
            egui::DragValue::new(&mut state.timeout_ms)
                .range(100..=10_000)
                .speed(50),
        );
        if ui
            .add_enabled(
                !state.running,
                egui::Checkbox::new(&mut state.resolve_hostnames, "Resolve hostnames"),
            )
            .changed()
        {
            cfg.session.trace_resolve_hostnames = state.resolve_hostnames;
            *prefs_changed = true;
        }

        if state.running {
            if ui.button("■ Stop").clicked() {
                *stop_clicked = true;
            }
        } else if ui
            .add_enabled(
                state.target_ip.is_some(),
                egui::Button::new("▶ Start Trace"),
            )
            .clicked()
        {
            *start_clicked = true;
        }
        if ui
            .add_enabled(!state.hops.is_empty(), egui::Button::new("Copy Route"))
            .clicked()
        {
            *copy_clicked = true;
        }
    });

    ui.label(
        RichText::new(&state.status_line)
            .small()
            .color(pal.text_muted),
    );
}

fn render_trace_hops_table(
    ui: &mut egui::Ui,
    state: &RouteDialogState,
    strings: &Strings,
    pal: &Palette,
) {
    ScrollArea::vertical()
        .id_salt("trace_hops_scroll")
        .max_height(330.0)
        .show(ui, |ui| {
            egui::Grid::new("trace_hops_grid")
                .num_columns(5)
                .striped(true)
                .spacing([18.0, 5.0])
                .show(ui, |ui| {
                    ui.label(RichText::new(strings.get("trace_hop", "Hop")).strong());
                    ui.label(RichText::new("Probe 1").strong());
                    ui.label(RichText::new("Probe 2").strong());
                    ui.label(RichText::new("Probe 3").strong());
                    ui.label(RichText::new("Responding Node").strong());
                    ui.end_row();

                    for row in &state.hops {
                        let reached_row = row.probes.iter().any(|p| p.reached);
                        ui.label(format!("{}", row.hop));
                        for sample in &row.probes {
                            let color = if sample.timed_out {
                                pal.text_muted
                            } else if sample.error.is_some() {
                                pal.warn
                            } else if sample.reached {
                                pal.ok
                            } else {
                                pal.text_primary
                            };
                            let lbl = if sample.timed_out {
                                strings.get("trace_timeout", "*").to_string()
                            } else {
                                format_probe_cell(sample)
                            };
                            ui.label(RichText::new(lbl).monospace().color(color));
                        }
                        let node_lbl = format_responding_node(row);
                        ui.label(RichText::new(node_lbl).monospace().color(if reached_row {
                            pal.ok
                        } else {
                            pal.text_primary
                        }));
                        ui.end_row();
                    }
                });
        });
}

fn format_probe_cell(sample: &RouteProbeSample) -> String {
    if sample.timed_out {
        return "*".to_string();
    }
    if let Some(err) = &sample.error {
        return err.clone();
    }
    if let Some(us) = sample.rtt_us {
        return format!("{:.2} ms", us as f64 / 1000.0);
    }
    "OK".to_string()
}

fn format_responding_node(row: &RouteHopRow) -> String {
    let first = row.probes.iter().find(|p| p.address.is_some());
    match first {
        Some(sample) => match (sample.hostname.as_deref(), sample.address) {
            (Some(host), Some(ip)) => format!("{host} ({ip})"),
            (None, Some(ip)) => ip.to_string(),
            _ => "*".to_string(),
        },
        None => "Request timed out.".to_string(),
    }
}
