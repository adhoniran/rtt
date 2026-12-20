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

//! Per-format renderers (`Text`, `Tab`, `CSV`, `Tabular`, `HTML`, `XML`, and `JSON`).

use crate::model::{ColumnId, HostState};
use anyhow::Result;
use chrono::Local;
use quick_xml::Writer;
use quick_xml::events::{BytesEnd, BytesStart, BytesText, Event};
use serde::Serialize;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::Cursor;

pub(super) fn render_text(hosts: &[HostState], columns: &[ColumnId], high_res: bool) -> String {
    let mut out = String::new();
    for (idx, host) in hosts.iter().enumerate() {
        if idx > 0 {
            out.push_str("\n==================================================\n");
        }
        for &col in columns {
            let _ = writeln!(
                out,
                "{:<28}: {}",
                col.default_header(),
                host.format_column(col, high_res)
            );
        }
    }
    out
}

pub(super) fn render_delimited(
    hosts: &[HostState],
    columns: &[ColumnId],
    delimiter: u8,
    high_res: bool,
    include_header: bool,
) -> Result<String> {
    let mut wtr = csv::WriterBuilder::new()
        .delimiter(delimiter)
        .from_writer(Vec::new());
    if include_header {
        let headers: Vec<&str> = columns.iter().map(|c| c.default_header()).collect();
        wtr.write_record(headers)?;
    }
    for host in hosts {
        let row: Vec<String> = columns
            .iter()
            .map(|&c| host.format_column(c, high_res))
            .collect();
        wtr.write_record(row)?;
    }
    let bytes = wtr.into_inner()?;
    Ok(String::from_utf8(bytes)?)
}

pub(super) fn render_tabular(
    hosts: &[HostState],
    columns: &[ColumnId],
    high_res: bool,
    include_header: bool,
) -> String {
    let mut widths: Vec<usize> = columns
        .iter()
        .map(|c| c.default_header().chars().count())
        .collect();
    let rows: Vec<Vec<String>> = hosts
        .iter()
        .map(|h| {
            columns
                .iter()
                .enumerate()
                .map(|(i, &c)| {
                    let val = h.format_column(c, high_res);
                    widths[i] = widths[i].max(val.chars().count());
                    val
                })
                .collect()
        })
        .collect();

    let mut out = String::new();
    if include_header {
        for (i, col) in columns.iter().enumerate() {
            if i > 0 {
                out.push_str("  ");
            }
            let _ = write!(out, "{:<width$}", col.default_header(), width = widths[i]);
        }
        out.push('\n');
        for (i, w) in widths.iter().enumerate() {
            if i > 0 {
                out.push_str("  ");
            }
            for _ in 0..*w {
                out.push('-');
            }
        }
        out.push('\n');
    }

    for row in rows {
        for (i, cell) in row.iter().enumerate() {
            if i > 0 {
                out.push_str("  ");
            }
            let _ = write!(out, "{cell:<width$}", width = widths[i]);
        }
        out.push('\n');
    }
    out
}

pub(super) fn render_html_horizontal(
    hosts: &[HostState],
    columns: &[ColumnId],
    high_res: bool,
) -> String {
    let now = Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
    let mut html = String::new();
    html.push_str("<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">");
    html.push_str("<title>RTT Report</title>");
    html.push_str("<style>body{font-family:system-ui,-apple-system,sans-serif;background:#0f172a;color:#e2e8f0;padding:24px;}h2{margin:0 0 6px 0;}p.meta{color:#94a3b8;margin:0 0 16px 0;}table{border-collapse:collapse;width:100%;font-size:13px;}th,td{border:1px solid #334155;padding:8px 10px;text-align:left;}th{background:#1e293b;color:#f8fafc;}tr:nth-child(even){background:#162033;}tr.ok td.status{color:#4ade80;font-weight:600;}tr.fail td.status{color:#f87171;font-weight:600;}</style></head><body>");
    let _ = write!(
        html,
        "<h2>RTT Status Report</h2><p class=\"meta\">Generated at {} &bull; {} targets</p><table><thead><tr>",
        escape_html(&now),
        hosts.len()
    );
    for col in columns {
        let _ = write!(html, "<th>{}</th>", escape_html(col.default_header()));
    }
    html.push_str("</tr></thead><tbody>");
    for host in hosts {
        let cls = match host.last_ping_succeeded {
            Some(true) => "ok",
            Some(false) => "fail",
            None => "",
        };
        let _ = write!(html, "<tr class=\"{cls}\">");
        for &col in columns {
            let td_cls = if col == ColumnId::LastPingStatus {
                " class=\"status\""
            } else {
                ""
            };
            let _ = write!(
                html,
                "<td{td_cls}>{}</td>",
                escape_html(&host.format_column(col, high_res))
            );
        }
        html.push_str("</tr>");
    }
    html.push_str("</tbody></table></body></html>\n");
    html
}

pub(super) fn render_html_vertical(
    hosts: &[HostState],
    columns: &[ColumnId],
    high_res: bool,
) -> String {
    let now = Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
    let mut html = String::new();
    html.push_str("<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">");
    html.push_str("<title>RTT Vertical Report</title>");
    html.push_str("<style>body{font-family:system-ui,-apple-system,sans-serif;background:#0f172a;color:#e2e8f0;padding:24px;}table{border-collapse:collapse;width:100%;max-width:760px;margin-bottom:20px;font-size:13px;}th,td{border:1px solid #334155;padding:7px 10px;text-align:left;}th{width:240px;background:#1e293b;color:#cbd5e1;}</style></head><body>");
    let _ = write!(
        html,
        "<h2>RTT Vertical Report</h2><p>Generated at {} &bull; {} targets</p>",
        escape_html(&now),
        hosts.len()
    );
    for host in hosts {
        html.push_str("<table><tbody>");
        for &col in columns {
            let _ = write!(
                html,
                "<tr><th>{}</th><td>{}</td></tr>",
                escape_html(col.default_header()),
                escape_html(&host.format_column(col, high_res))
            );
        }
        html.push_str("</tbody></table>");
    }
    html.push_str("</body></html>\n");
    html
}

pub(super) fn render_xml(
    hosts: &[HostState],
    columns: &[ColumnId],
    high_res: bool,
) -> Result<String> {
    let mut writer = Writer::new_with_indent(Cursor::new(Vec::new()), b' ', 2);
    writer.write_event(Event::Start(BytesStart::new("ping_list")))?;
    for host in hosts {
        writer.write_event(Event::Start(BytesStart::new("item")))?;
        for &col in columns {
            let tag = col.var_name();
            writer.write_event(Event::Start(BytesStart::new(tag)))?;
            let val = host.format_column(col, high_res);
            writer.write_event(Event::Text(BytesText::new(&val)))?;
            writer.write_event(Event::End(BytesEnd::new(tag)))?;
        }
        writer.write_event(Event::End(BytesEnd::new("item")))?;
    }
    writer.write_event(Event::End(BytesEnd::new("ping_list")))?;
    let bytes = writer.into_inner().into_inner();
    Ok(String::from_utf8(bytes)?)
}

#[derive(Serialize)]
struct JsonRow<'a> {
    group: Option<&'a str>,
    fields: BTreeMap<&'static str, String>,
}

pub(super) fn render_json(
    hosts: &[HostState],
    columns: &[ColumnId],
    high_res: bool,
) -> Result<String> {
    let rows: Vec<JsonRow<'_>> = hosts
        .iter()
        .map(|h| {
            let mut fields = BTreeMap::new();
            for &c in columns {
                fields.insert(c.var_name(), h.format_column(c, high_res));
            }
            JsonRow {
                group: h.spec.group.as_deref(),
                fields,
            }
        })
        .collect();
    Ok(serde_json::to_string_pretty(&rows)?)
}

pub(super) fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}
