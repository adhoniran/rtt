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

//! Report exporters, continuous CSV/Tab probe loggers, and timed auto-export writers.

mod formats;

use crate::config::AppConfig;
use crate::model::{
    AutoExportFormat, ColumnId, HostState, LogFormat, PingProbeResult, format_rtt_us,
};
use anyhow::Result;
use chrono::Local;
use std::path::{Path, PathBuf};
use tokio::io::AsyncWriteExt;

/// Supported output formats for manual exports, clipboard copies, and auto-exports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportFormat {
    /// Human-readable vertical key-value blocks separated by rules.
    Text,
    /// Tab-delimited plain table.
    Tab,
    /// Comma-separated values (`RFC 4180`).
    Csv,
    /// Space-padded fixed-width ASCII table.
    Tabular,
    /// Multi-column HTML report table.
    HtmlHorizontal,
    /// Vertical stacked HTML report per host.
    HtmlVertical,
    /// Structured `<ping_list>` XML document.
    Xml,
    /// Pretty-printed JSON array.
    Json,
}

impl From<AutoExportFormat> for ExportFormat {
    fn from(f: AutoExportFormat) -> Self {
        match f {
            AutoExportFormat::Csv => Self::Csv,
            AutoExportFormat::Tab => Self::Tab,
            AutoExportFormat::HtmlHorizontal => Self::HtmlHorizontal,
            AutoExportFormat::HtmlVertical => Self::HtmlVertical,
            AutoExportFormat::Xml => Self::Xml,
        }
    }
}

/// Renders the provided host rows and visible columns into `format`.
///
/// # Errors
///
/// Returns an error if serialization (CSV, XML, JSON, or UTF-8 conversion) fails.
pub fn render_export(
    hosts: &[HostState],
    columns: &[ColumnId],
    format: ExportFormat,
    high_res: bool,
    include_header: bool,
) -> Result<String> {
    match format {
        ExportFormat::Text => Ok(formats::render_text(hosts, columns, high_res)),
        ExportFormat::Tab => {
            formats::render_delimited(hosts, columns, b'\t', high_res, include_header)
        }
        ExportFormat::Csv => {
            formats::render_delimited(hosts, columns, b',', high_res, include_header)
        }
        ExportFormat::Tabular => Ok(formats::render_tabular(
            hosts,
            columns,
            high_res,
            include_header,
        )),
        ExportFormat::HtmlHorizontal => {
            Ok(formats::render_html_horizontal(hosts, columns, high_res))
        }
        ExportFormat::HtmlVertical => Ok(formats::render_html_vertical(hosts, columns, high_res)),
        ExportFormat::Xml => formats::render_xml(hosts, columns, high_res),
        ExportFormat::Json => formats::render_json(hosts, columns, high_res),
    }
}

/// Renders and asynchronously writes an export report to `path`, creating parent directories if needed.
///
/// # Errors
///
/// Returns an error if rendering fails or the filesystem operation returns an I/O error.
pub async fn write_export_file(
    path: &Path,
    hosts: &[HostState],
    columns: &[ColumnId],
    format: ExportFormat,
    high_res: bool,
    include_header: bool,
) -> Result<()> {
    let data = render_export(hosts, columns, format, high_res, include_header)?;
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        tokio::fs::create_dir_all(parent).await?;
    }
    tokio::fs::write(path, data).await?;
    Ok(())
}

/// Renders and synchronously writes an export report to `path` (used by interactive UI saves).
///
/// # Errors
///
/// Returns an error if rendering fails or writing to `path` fails.
pub fn write_export_file_sync(
    path: &Path,
    hosts: &[HostState],
    columns: &[ColumnId],
    format: ExportFormat,
    high_res: bool,
    include_header: bool,
) -> Result<()> {
    let data = render_export(hosts, columns, format, high_res, include_header)?;
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, data)?;
    Ok(())
}

/// Runs periodic auto-export configured in `AppConfig::advanced`, optionally adding a timestamp suffix.
///
/// # Errors
///
/// Returns an error if rendering or writing the auto-export file fails.
pub async fn run_auto_export(hosts: &[HostState], cfg: &AppConfig) -> Result<()> {
    let raw_path = cfg.advanced.auto_export_path.trim();
    if raw_path.is_empty() {
        return Ok(());
    }
    let path = if cfg.advanced.auto_export_timestamp_filename {
        timestamped_path(Path::new(raw_path))
    } else {
        PathBuf::from(raw_path)
    };
    write_export_file(
        &path,
        hosts,
        &cfg.view.visible_columns,
        cfg.advanced.auto_export_format.into(),
        cfg.view.high_resolution_ping_time,
        cfg.advanced.add_header_line_csv_tab,
    )
    .await
}

/// Appends newly completed ping probe rows to the configured continuous CSV/TSV log file.
///
/// # Errors
///
/// Returns an error if creating directories, formatting CSV records, or appending to the log file fails.
pub async fn append_continuous_log(
    cfg: &AppConfig,
    rows: &[(HostState, PingProbeResult)],
) -> Result<()> {
    let path = Path::new(cfg.advanced.log_file_path.trim());
    let log_failed_only = cfg.advanced.log_failed_only;
    let filtered: Vec<&(HostState, PingProbeResult)> = rows
        .iter()
        .filter(|(_, probe)| !log_failed_only || !probe.succeeded)
        .collect();
    if path.as_os_str().is_empty() || filtered.is_empty() {
        return Ok(());
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        tokio::fs::create_dir_all(parent).await?;
    }

    let needs_header = cfg.advanced.add_header_line_csv_tab
        && match tokio::fs::metadata(path).await {
            Ok(m) => m.len() == 0,
            Err(_) => true,
        };

    let delimiter = match cfg.advanced.log_format {
        LogFormat::Csv => b',',
        LogFormat::Tab => b'\t',
    };

    let mut wtr = csv::WriterBuilder::new()
        .delimiter(delimiter)
        .from_writer(Vec::new());

    if needs_header {
        wtr.write_record([
            "Timestamp",
            "Host Name",
            "IP Address",
            "Reply IP Address",
            "MAC Address",
            "Protocol",
            "Status",
            "Ping Time",
            "TTL",
            "Description",
        ])?;
    }

    let high_res = cfg.view.high_resolution_ping_time;
    for (host, probe) in filtered {
        let ts = probe.timestamp.format("%Y-%m-%d %H:%M:%S%.3f").to_string();
        let target_ip = probe.target_ip.map_or_default(|ip| ip.to_string());
        let reply_ip = probe.reply_ip.map_or_default(|ip| ip.to_string());
        let mac = host.mac_address.as_deref().unwrap_or("");
        let proto = probe.protocol.label();
        let rtt = probe
            .rtt_us
            .map_or_default(|us| format_rtt_us(us as f64, high_res));
        let ttl = probe.ttl.map_or_default(|t| t.to_string());
        wtr.write_record([
            &ts,
            &host.host_name_display,
            &target_ip,
            &reply_ip,
            mac,
            &proto,
            &probe.status_text,
            &rtt,
            &ttl,
            &host.spec.description,
        ])?;
    }

    let bytes = wtr.into_inner()?;
    let mut file = tokio::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .await?;
    file.write_all(&bytes).await?;
    Ok(())
}

fn timestamped_path(base: &Path) -> PathBuf {
    let stamp = Local::now().format("%Y%m%d_%H%M%S").to_string();
    let stem = base
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("rtt_export");
    let ext = base.extension().and_then(|e| e.to_str());
    let new_name = match ext {
        Some(e) => format!("{stem}_{stamp}.{e}"),
        None => format!("{stem}_{stamp}"),
    };
    base.with_file_name(new_name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{LogFormat, ProtocolKind, TargetSpec};

    fn sample_spec() -> TargetSpec {
        TargetSpec {
            order: 1,
            raw_input: "1.1.1.1".into(),
            host: "1.1.1.1".into(),
            initial_ip: Some("1.1.1.1".parse().unwrap()),
            scope_zone: None,
            protocol: ProtocolKind::Icmp,
            udp_payload_spec: None,
            description: "Cloudflare".into(),
            group: Some("DNS".into()),
        }
    }

    #[test]
    fn exports_all_formats_cleanly() {
        let hosts = vec![HostState::new(sample_spec())];
        let cols = vec![
            ColumnId::HostName,
            ColumnId::IpAddress,
            ColumnId::Description,
        ];

        for (fmt, expected) in [
            (ExportFormat::Text, "Description"),
            (ExportFormat::Tab, "Host Name\tIP Address\tDescription"),
            (ExportFormat::Csv, "Host Name,IP Address,Description"),
            (ExportFormat::Tabular, "Cloudflare"),
            (ExportFormat::HtmlHorizontal, "<table>"),
            (ExportFormat::HtmlVertical, "Vertical Report"),
            (ExportFormat::Xml, "<Description>Cloudflare</Description>"),
            (ExportFormat::Json, "\"Description\": \"Cloudflare\""),
        ] {
            let rendered = render_export(&hosts, &cols, fmt, true, true).unwrap();
            assert!(
                rendered.contains(expected),
                "format {fmt:?} missing `{expected}`"
            );
        }
        assert_eq!(
            formats::escape_html("a&b<c>\"d\"'e'"),
            "a&amp;b&lt;c&gt;&quot;d&quot;&#39;e&#39;"
        );
    }

    #[tokio::test]
    async fn continuous_log_writes_header_once_and_filters_failed_only() {
        let dir = std::env::temp_dir().join(format!("rtt_log_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let log_path = dir.join("events.csv");

        let host = HostState::new(sample_spec());
        let ok_probe = PingProbeResult {
            timestamp: Local::now(),
            target_ip: host.ip_address,
            resolved_hostname: None,
            reply_ip: host.ip_address,
            succeeded: true,
            status_text: "Succeeded".into(),
            rtt_us: Some(1200),
            ttl: Some(64),
            data_size: 32,
            protocol: ProtocolKind::Icmp,
        };
        let fail_probe = PingProbeResult {
            timestamp: Local::now(),
            target_ip: host.ip_address,
            resolved_hostname: None,
            reply_ip: None,
            succeeded: false,
            status_text: "Timed out".into(),
            rtt_us: None,
            ttl: None,
            data_size: 32,
            protocol: ProtocolKind::Icmp,
        };

        let mut cfg = AppConfig::default();
        cfg.advanced.log_file_path = log_path.to_string_lossy().into_owned();
        cfg.advanced.log_format = LogFormat::Csv;
        cfg.advanced.add_header_line_csv_tab = true;
        cfg.advanced.log_failed_only = true;

        append_continuous_log(&cfg, &[(host.clone(), ok_probe), (host, fail_probe)])
            .await
            .unwrap();
        append_continuous_log(
            &cfg,
            &[(
                HostState::new(sample_spec()),
                PingProbeResult {
                    timestamp: Local::now(),
                    target_ip: None,
                    resolved_hostname: None,
                    reply_ip: None,
                    succeeded: false,
                    status_text: "SecondFail".into(),
                    rtt_us: None,
                    ttl: None,
                    data_size: 32,
                    protocol: ProtocolKind::Icmp,
                },
            )],
        )
        .await
        .unwrap();

        let content = tokio::fs::read_to_string(&log_path).await.unwrap();
        let header_count = content.matches("Timestamp,Host Name,IP Address").count();
        assert_eq!(header_count, 1, "CSV header repeated:\n{content}");
        assert!(
            !content.contains("Succeeded"),
            "log_failed_only leaked:\n{content}"
        );
        assert!(content.contains("Timed out"));
        assert!(content.contains("SecondFail"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn auto_export_writes_timestamped_report() {
        let dir = std::env::temp_dir().join(format!("rtt_autoexp_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let base_path = dir.join("status.csv");

        let mut cfg = AppConfig::default();
        cfg.advanced.auto_export_path = base_path.to_string_lossy().into_owned();
        cfg.advanced.auto_export_format = AutoExportFormat::Csv;
        cfg.advanced.auto_export_timestamp_filename = true;
        let hosts = vec![HostState::new(sample_spec())];

        run_auto_export(&hosts, &cfg).await.unwrap();
        let entries: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(Result::ok)
            .collect();
        assert_eq!(entries.len(), 1);
        let name = entries[0].file_name().to_string_lossy().into_owned();
        assert!(name.starts_with("status_") && name.ends_with(".csv"));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
