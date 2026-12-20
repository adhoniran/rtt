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

//! Modal dialogs for options, column visibility, traceroute, neighbor probing, and UDP payloads.

mod about;
mod advanced_options;
mod columns;
mod ext_exec_prompt;
pub mod neighbor;
mod ping_options;
pub mod route;
pub mod udp_payloads;

pub use about::render_about_dialog;
pub use advanced_options::render_advanced_options_dialog;
pub use columns::render_choose_columns_dialog;
pub(crate) use ext_exec_prompt::{ExternalExecPromptOutcome, render_external_exec_prompt};
pub use neighbor::NeighborDialogState;
pub use ping_options::{PingOptionsAction, render_ping_options_dialog};
pub use route::RouteDialogState;
pub use udp_payloads::{
    UdpPayloadsDialogResult, UdpPayloadsDialogState, render_udp_payloads_dialog,
};

use crate::config::AppConfig;
use crate::model::{AdvancedOptions, ColumnId, PingOptions};
use crate::ui::file_jobs::{
    AsyncFileEvent, ExportDialogJob, FileJobsChannel, MainFileNotice, SavePathTarget,
};
use std::path::PathBuf;

/// Modal dialog visibility flags and uncommitted draft values.
pub struct DialogsState {
    /// Controls visibility of the Ping Options (`F4`) window.
    pub show_ping_options: bool,
    /// Uncommitted copy of target/timing settings edited inside Ping Options.
    pub draft_ping: PingOptions,
    /// Raw text input for optional IPv4 TTL / IPv6 Hop Limit.
    pub ttl_input: String,

    /// Controls visibility of the Advanced Options (`F9`) window.
    pub show_advanced_options: bool,
    /// Uncommitted copy of performance, alert, and logging settings.
    pub draft_advanced: AdvancedOptions,

    /// Controls visibility of the Choose Columns modal window.
    pub show_choose_columns: bool,
    /// Uncommitted ordered column list edited in Choose Columns.
    pub draft_columns: Vec<ColumnId>,

    /// Controls visibility of the About dialog.
    pub show_about: bool,

    /// Set when the user clicks `UDP Payloads...` inside Ping Options (`F4`).
    pub show_udp_payloads_requested: bool,

    pub(crate) file_jobs: FileJobsChannel,
}

impl DialogsState {
    /// Initializes modal drafts from the active [`AppConfig`].
    #[must_use]
    pub fn from_config(cfg: &AppConfig) -> Self {
        Self {
            show_ping_options: false,
            draft_ping: cfg.ping.clone(),
            ttl_input: cfg.ping.ttl.map_or_default(|v| v.to_string()),
            show_advanced_options: false,
            draft_advanced: cfg.advanced.clone(),
            show_choose_columns: false,
            draft_columns: cfg.view.visible_columns.clone(),
            show_about: false,
            show_udp_payloads_requested: false,
            file_jobs: FileJobsChannel::new(),
        }
    }

    /// Loads fresh ping options into the Ping Options draft and opens the dialog.
    pub fn open_ping_options(&mut self, cfg: &AppConfig) {
        self.draft_ping = cfg.ping.clone();
        self.ttl_input = cfg.ping.ttl.map_or_default(|v| v.to_string());
        self.show_ping_options = true;
    }

    /// Loads fresh advanced options into the Advanced Options draft and opens the dialog.
    pub fn open_advanced_options(&mut self, cfg: &AppConfig) {
        self.draft_advanced = cfg.advanced.clone();
        self.show_advanced_options = true;
    }

    /// Loads the visible column list into the Choose Columns draft and opens the dialog.
    pub fn open_choose_columns(&mut self, cfg: &AppConfig) {
        self.draft_columns = cfg.view.visible_columns.clone();
        self.show_choose_columns = true;
    }

    pub(crate) fn spawn_load_main_hosts(&self, ctx: &egui::Context) {
        self.file_jobs.spawn_load_main_hosts(ctx);
    }

    pub(crate) fn spawn_load_dropped_hosts(&self, ctx: &egui::Context, path: PathBuf) {
        self.file_jobs.spawn_load_dropped_hosts(ctx, path);
    }

    pub(crate) fn spawn_export_rows(&self, ctx: &egui::Context, job: ExportDialogJob) {
        self.file_jobs.spawn_export_rows(ctx, job);
    }

    pub(crate) fn drain_file_events(&mut self) -> Vec<MainFileNotice> {
        let mut notices = Vec::new();
        while let Some(evt) = self.file_jobs.try_recv() {
            match evt {
                AsyncFileEvent::LoadedDraftHosts {
                    result: Ok(content),
                } => {
                    self.draft_ping.hosts_text = content;
                }
                AsyncFileEvent::LoadedDraftHosts { result: Err(err) } => {
                    notices.push(MainFileNotice::Error(format!("Failed to read file: {err}")));
                }
                AsyncFileEvent::SelectedSavePath { target, path } => match target {
                    SavePathTarget::ContinuousLog => self.draft_advanced.log_file_path = path,
                    SavePathTarget::AutoExport => self.draft_advanced.auto_export_path = path,
                },
                AsyncFileEvent::LoadedMainHosts { path, result } => match result {
                    Ok(content) => notices.push(MainFileNotice::LoadedHosts { path, content }),
                    Err(err) => {
                        notices.push(MainFileNotice::Error(format!("Failed to read file: {err}")));
                    }
                },
                AsyncFileEvent::ExportFinished { path, result } => match result {
                    Ok(()) => notices.push(MainFileNotice::Exported { path }),
                    Err(err) => {
                        notices.push(MainFileNotice::Error(format!("Failed to export: {err}")));
                    }
                },
            }
        }
        notices
    }
}
