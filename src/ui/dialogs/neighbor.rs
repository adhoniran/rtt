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

//! Interactive on-demand dialog showing a local-subnet ARP/NDP neighbor probe result.

use crate::config::AppConfig;
use crate::engine::neighbor::{NeighborProbeOutcome, probe_local_neighbor};
use crate::engine::network::{resolve_interface_index, resolve_scope_id};
use crate::i18n::Strings;
use crate::model::HostState;
use crate::ui::theme::Palette;
use egui::RichText;
use std::net::IpAddr;
use std::time::Duration;
use tokio::sync::oneshot;

/// Interactive on-demand dialog showing a local-subnet ARP/NDP neighbor probe result.
pub struct NeighborDialogState {
    /// Whether the neighbor diagnostic window is visible.
    pub open: bool,
    target_label: String,
    target_ip: Option<IpAddr>,
    in_flight: bool,
    outcome: Option<NeighborProbeOutcome>,
    rx: Option<oneshot::Receiver<NeighborProbeOutcome>>,
}

impl NeighborDialogState {
    /// Initializes a closed neighbor diagnostic state.
    #[must_use]
    pub fn closed() -> Self {
        Self {
            open: false,
            target_label: String::new(),
            target_ip: None,
            in_flight: false,
            outcome: None,
            rx: None,
        }
    }

    /// Triggers an on-demand local ARP/NDP probe for `host` and opens the result modal.
    pub fn open_for_host(&mut self, host: &HostState, cfg: &AppConfig) {
        self.open = true;
        self.target_label = host.host_name_display.clone();
        self.target_ip = host.ip_address.or(host.spec.initial_ip);
        self.outcome = None;

        let Some(ip) = self.target_ip else {
            self.in_flight = false;
            self.rx = None;
            return;
        };

        let interface_index = cfg
            .ping
            .source_interface
            .as_deref()
            .and_then(resolve_interface_index);
        let scope_id = resolve_scope_id(ip, host.spec.scope_zone.as_deref(), interface_index);
        let timeout = Duration::from_millis(cfg.ping.ping_timeout_ms.clamp(100, 2000));
        let (tx, rx) = oneshot::channel();
        self.in_flight = true;
        self.rx = Some(rx);
        tokio::spawn(async move {
            let res = probe_local_neighbor(ip, scope_id, timeout).await;
            let _ = tx.send(res);
        });
    }

    /// Polls any pending probe completion and renders the neighbor diagnostic window.
    pub fn render(&mut self, ctx: &egui::Context, strings: &Strings, pal: &Palette) {
        if !self.open {
            return;
        }
        if let Some(rx) = &mut self.rx
            && let Ok(res) = rx.try_recv()
        {
            self.outcome = Some(res);
            self.in_flight = false;
            self.rx = None;
        }
        if self.in_flight {
            ctx.request_repaint_after(Duration::from_millis(50));
        }

        let mut open = self.open;
        let title = format!(
            "{} - {}",
            strings.get("dlg_neighbor_title", "Local Neighbor Probe (ARP / NDP)"),
            self.target_label
        );
        egui::Window::new(title)
            .open(&mut open)
            .default_size([480.0, 230.0])
            .resizable(true)
            .collapsible(false)
            .show(ctx, |ui| {
                render_neighbor_contents(ui, self, strings, pal);
            });

        if !open {
            self.open = false;
            self.rx = None;
            self.in_flight = false;
        }
    }
}

fn render_neighbor_contents(
    ui: &mut egui::Ui,
    state: &NeighborDialogState,
    strings: &Strings,
    pal: &Palette,
) {
    if state.target_ip.is_none() {
        ui.label(
            RichText::new("Target has no resolved IP address yet; run Ping Now first.")
                .color(pal.warn),
        );
        return;
    }
    if state.in_flight {
        ui.horizontal(|ui| {
            ui.spinner();
            ui.label("Probing local L2 neighbor (ARP / NDP)...");
        });
        return;
    }
    let Some(res) = &state.outcome else {
        return;
    };

    egui::Grid::new("neighbor_diag_grid")
        .num_columns(2)
        .spacing([14.0, 6.0])
        .show(ui, |ui| {
            ui.label(RichText::new("Target IP:").strong());
            ui.monospace(res.ip.to_string());
            ui.end_row();

            ui.label(RichText::new("MAC Address:").strong());
            if let Some(mac) = &res.mac {
                ui.label(RichText::new(mac).monospace().color(pal.ok));
            } else {
                ui.label(RichText::new("Unavailable").color(pal.warn));
            }
            ui.end_row();

            ui.label(RichText::new("Neighbor State:").strong());
            ui.label(&res.state_label);
            ui.end_row();

            if let Some(iface) = &res.interface_name {
                ui.label(RichText::new("Interface:").strong());
                ui.monospace(iface);
                ui.end_row();
            }
            if let Some(us) = res.rtt_us {
                ui.label(RichText::new("Elapsed:").strong());
                ui.monospace(format!("{:.2} ms", us as f64 / 1000.0));
                ui.end_row();
            }
        });

    ui.separator();
    ui.label(
        RichText::new(format!(
            "{}: {}",
            strings.get("neighbor_kernel_note", "Backend Note"),
            res.backend_note
        ))
        .small()
        .color(pal.text_muted),
    );
}
