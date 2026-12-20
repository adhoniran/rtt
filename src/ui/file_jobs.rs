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

//! Asynchronous native file pickers (`rfd`) and background file I/O jobs for the UI.

use crate::export::{ExportFormat, write_export_file};
use crate::model::{ColumnId, HostState};
use std::path::{Path, PathBuf};
use tokio::sync::mpsc;

pub(crate) enum SavePathTarget {
    ContinuousLog,
    AutoExport,
}

pub(crate) struct ExportDialogJob {
    pub(crate) subset: Vec<HostState>,
    pub(crate) columns: Vec<ColumnId>,
    pub(crate) high_res: bool,
    pub(crate) include_header: bool,
}

pub(crate) enum MainFileNotice {
    LoadedHosts { path: PathBuf, content: String },
    Exported { path: PathBuf },
    Error(String),
}

pub(crate) enum AsyncFileEvent {
    LoadedMainHosts {
        path: PathBuf,
        result: Result<String, String>,
    },
    LoadedDraftHosts {
        result: Result<String, String>,
    },
    SelectedSavePath {
        target: SavePathTarget,
        path: String,
    },
    ExportFinished {
        path: PathBuf,
        result: Result<(), String>,
    },
}

pub(crate) struct FileJobsChannel {
    tx: mpsc::UnboundedSender<AsyncFileEvent>,
    rx: mpsc::UnboundedReceiver<AsyncFileEvent>,
}

impl FileJobsChannel {
    pub(crate) fn new() -> Self {
        let (tx, rx) = mpsc::unbounded_channel();
        Self { tx, rx }
    }

    pub(crate) fn try_recv(&mut self) -> Option<AsyncFileEvent> {
        self.rx.try_recv().ok()
    }

    pub(crate) fn spawn_load_main_hosts(&self, ctx: &egui::Context) {
        let tx = self.tx.clone();
        let ctx_c = ctx.clone();
        spawn_ui_task(async move {
            let Some(handle) = rfd::AsyncFileDialog::new()
                .add_filter("Host Lists", &["txt", "hosts", "cfg", "csv"])
                .pick_file()
                .await
            else {
                return;
            };
            let path = handle.path().to_path_buf();
            let result = tokio::fs::read_to_string(&path)
                .await
                .map_err(|err| err.to_string());
            let _ = tx.send(AsyncFileEvent::LoadedMainHosts { path, result });
            ctx_c.request_repaint();
        });
    }

    pub(crate) fn spawn_load_dropped_hosts(&self, ctx: &egui::Context, path: PathBuf) {
        let tx = self.tx.clone();
        let ctx_c = ctx.clone();
        spawn_ui_task(async move {
            let result = tokio::fs::read_to_string(&path)
                .await
                .map_err(|err| err.to_string());
            let _ = tx.send(AsyncFileEvent::LoadedMainHosts { path, result });
            ctx_c.request_repaint();
        });
    }

    pub(crate) fn spawn_export_rows(&self, ctx: &egui::Context, job: ExportDialogJob) {
        let tx = self.tx.clone();
        let ctx_c = ctx.clone();
        spawn_ui_task(async move {
            let Some(handle) = rfd::AsyncFileDialog::new()
                .set_file_name("rtt_report.html")
                .add_filter("HTML Report", &["html", "htm"])
                .add_filter("CSV", &["csv"])
                .add_filter("Tab-Delimited", &["tsv", "tab"])
                .add_filter("Text", &["txt"])
                .add_filter("XML", &["xml"])
                .add_filter("JSON", &["json"])
                .save_file()
                .await
            else {
                return;
            };
            let path = handle.path().to_path_buf();
            let fmt = infer_export_format(&path);
            let result = write_export_file(
                &path,
                &job.subset,
                &job.columns,
                fmt,
                job.high_res,
                job.include_header,
            )
            .await
            .map_err(|err| err.to_string());
            let _ = tx.send(AsyncFileEvent::ExportFinished { path, result });
            ctx_c.request_repaint();
        });
    }

    pub(crate) fn spawn_pick_draft_hosts(&self, ctx: &egui::Context) {
        let tx_c = self.tx.clone();
        let ctx_c = ctx.clone();
        spawn_ui_task(async move {
            let Some(handle) = rfd::AsyncFileDialog::new()
                .add_filter("Host Lists", &["txt", "hosts", "cfg", "csv"])
                .pick_file()
                .await
            else {
                return;
            };
            let result = tokio::fs::read_to_string(handle.path())
                .await
                .map_err(|err| err.to_string());
            let _ = tx_c.send(AsyncFileEvent::LoadedDraftHosts { result });
            ctx_c.request_repaint();
        });
    }

    pub(crate) fn spawn_pick_save_path(&self, ctx: &egui::Context, target: SavePathTarget) {
        let tx_c = self.tx.clone();
        let ctx_c = ctx.clone();
        spawn_ui_task(async move {
            let Some(handle) = rfd::AsyncFileDialog::new().save_file().await else {
                return;
            };
            let path = handle.path().display().to_string();
            let _ = tx_c.send(AsyncFileEvent::SelectedSavePath { target, path });
            ctx_c.request_repaint();
        });
    }
}

fn spawn_ui_task(fut: impl std::future::Future<Output = ()> + Send + 'static) {
    if let Ok(rt) = tokio::runtime::Handle::try_current() {
        rt.spawn(fut);
    }
}

fn infer_export_format(path: &Path) -> ExportFormat {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("txt")
        .to_ascii_lowercase();
    match ext.as_str() {
        "html" | "htm" => ExportFormat::HtmlHorizontal,
        "csv" => ExportFormat::Csv,
        "tsv" | "tab" => ExportFormat::Tab,
        "xml" => ExportFormat::Xml,
        "json" => ExportFormat::Json,
        _ => ExportFormat::Text,
    }
}
