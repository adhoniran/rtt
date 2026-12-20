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

//! INI serializers writing `[General]`, `[Advanced]`, `[View]`, `[Session]`, `[CustomMenu]`, and `[Overrides]`.

use crate::model::{
    AdvancedOptions, AutoExportFormat, CustomMenuItem, DisplayMode, LogFormat, PingOptions,
    SessionState, ThemeMode, ViewOptions,
};
use std::collections::BTreeMap;
use std::fmt::Write as _;

pub(super) fn escape_multiline(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('\n', "\\n")
        .replace('\r', "")
}

fn bool_num(b: bool) -> u8 {
    u8::from(b)
}

pub(super) fn write_general_section(ping: &PingOptions, s: &mut String) {
    let _ = writeln!(s, "[General]");
    let _ = writeln!(s, "HostsText={}", escape_multiline(&ping.hosts_text));
    let _ = writeln!(s, "PingTimeout={}", ping.ping_timeout_ms);
    let _ = writeln!(s, "PingEvery={}", bool_num(ping.ping_every));
    let _ = writeln!(s, "PingEverySeconds={}", ping.ping_every_seconds);
    let _ = writeln!(s, "NumberOfPings={}", ping.number_of_pings);
    let _ = writeln!(s, "BufferSize={}", ping.buffer_size);
    let _ = writeln!(
        s,
        "TTL={}",
        ping.ttl.map_or_else(String::new, |v| v.to_string())
    );
    let _ = writeln!(s, "DontFragment={}", bool_num(ping.dont_fragment));
    let _ = writeln!(s, "IpFamily={}", ping.ip_family.as_code());
    let _ = writeln!(
        s,
        "SourceInterface={}",
        ping.source_interface.as_deref().unwrap_or("")
    );
    let _ = writeln!(
        s,
        "SourceIPv4Address={}",
        ping.source_ipv4.as_deref().unwrap_or("")
    );
    let _ = writeln!(
        s,
        "SourceIPv6Address={}",
        ping.source_ipv6.as_deref().unwrap_or("")
    );
    if !ping.udp_custom_payload.is_empty() {
        let _ = writeln!(
            s,
            "UdpCustomPayload={}",
            escape_multiline(&ping.udp_custom_payload)
        );
    }
    if !ping.tcp_payload.is_empty() {
        let _ = writeln!(s, "TcpPayload={}", escape_multiline(&ping.tcp_payload));
    }
    let _ = writeln!(s, "ResolveEveryPing={}", bool_num(ping.resolve_every_ping));
    let _ = writeln!(s, "IPHostDescFormat={}", bool_num(ping.ip_host_desc_format));
    let _ = writeln!(s, "SkipFirstCIDR={}", bool_num(ping.skip_first_cidr));
    let _ = writeln!(s, "SkipLastCIDR={}", bool_num(ping.skip_last_cidr));
    let _ = writeln!(s, "StartImmediately={}", bool_num(ping.start_immediately));
    let _ = writeln!(s, "WindowTitle={}", ping.window_title);
}

pub(super) fn write_advanced_section(adv: &AdvancedOptions, s: &mut String) {
    let _ = writeln!(s, "\n[Advanced]");
    let _ = writeln!(s, "MaxConcurrentPings={}", adv.max_concurrent_pings);
    let _ = writeln!(s, "MaxAccumulatedPings={}", adv.max_accumulated_pings);
    let _ = writeln!(s, "LowerPaneMode={}", adv.lower_pane_mode.as_code());
    let _ = writeln!(s, "BeepOnFail={}", bool_num(adv.beep_on_fail));
    let _ = writeln!(
        s,
        "BeepOnSuccessAfterFail={}",
        bool_num(adv.beep_on_success_after_fail)
    );
    let _ = writeln!(s, "BeepType={}", adv.beep_type.as_code());
    let _ = writeln!(
        s,
        "ConsecutiveFailThreshold={}",
        adv.consecutive_fail_threshold
    );
    let _ = writeln!(s, "ExecOnFail={}", bool_num(adv.exec_on_fail));
    let _ = writeln!(s, "ExecOnFailCmd={}", adv.exec_on_fail_cmd);
    let _ = writeln!(
        s,
        "ExecOnSuccessAfterFail={}",
        bool_num(adv.exec_on_success_after_fail)
    );
    let _ = writeln!(s, "ExecOnSuccessCmd={}", adv.exec_on_success_cmd);
    let _ = writeln!(s, "LogToFile={}", bool_num(adv.log_to_file));
    let _ = writeln!(s, "LogFilePath={}", adv.log_file_path);
    let _ = writeln!(
        s,
        "LogFormat={}",
        match adv.log_format {
            LogFormat::Csv => "csv",
            LogFormat::Tab => "tab",
        }
    );
    let _ = writeln!(s, "LogFailedOnly={}", bool_num(adv.log_failed_only));
    let _ = writeln!(s, "AutoExport={}", bool_num(adv.auto_export));
    let _ = writeln!(s, "AutoExportPath={}", adv.auto_export_path);
    let _ = writeln!(
        s,
        "AutoExportFormat={}",
        match adv.auto_export_format {
            AutoExportFormat::Csv => "csv",
            AutoExportFormat::Tab => "tab",
            AutoExportFormat::HtmlHorizontal => "html",
            AutoExportFormat::HtmlVertical => "htmlv",
            AutoExportFormat::Xml => "xml",
        }
    );
    let _ = writeln!(s, "AutoExportSeconds={}", adv.auto_export_seconds);
    let _ = writeln!(
        s,
        "AutoExportTimestampFilename={}",
        bool_num(adv.auto_export_timestamp_filename)
    );
    let _ = writeln!(s, "AddHeaderLine={}", bool_num(adv.add_header_line_csv_tab));
}

pub(super) fn write_view_section(view: &ViewOptions, s: &mut String) {
    let _ = writeln!(s, "\n[View]");
    let _ = writeln!(s, "ShowLowerPane={}", bool_num(view.show_lower_pane));
    let _ = writeln!(
        s,
        "AutoScrollLowerPane={}",
        bool_num(view.auto_scroll_lower_pane)
    );
    let _ = writeln!(
        s,
        "DisplayMode={}",
        match view.display_mode {
            DisplayMode::All => "0",
            DisplayMode::SucceededOnly => "1",
            DisplayMode::FailedOnly => "2",
        }
    );
    let _ = writeln!(
        s,
        "HideDisabledItems={}",
        bool_num(view.hide_disabled_items)
    );
    let _ = writeln!(
        s,
        "ThemeMode={}",
        match view.theme_mode {
            ThemeMode::ModernDark => "dark",
            ThemeMode::ModernLight => "light",
            ThemeMode::BlackBackground => "black",
        }
    );
    let _ = writeln!(s, "MarkOddEvenRows={}", bool_num(view.mark_odd_even_rows));
    let _ = writeln!(
        s,
        "HighResolutionPingTime={}",
        bool_num(view.high_resolution_ping_time)
    );
    let _ = writeln!(s, "AlwaysOnTop={}", bool_num(view.always_on_top));
    let _ = writeln!(s, "PutIconOnTray={}", bool_num(view.put_icon_on_tray));
    let _ = writeln!(s, "StartAsHidden={}", bool_num(view.start_as_hidden));
    let _ = writeln!(s, "FontSize={:.1}", view.font_size);
    let _ = writeln!(s, "FontMonospace={}", bool_num(view.font_monospace));
    let cols_csv: Vec<&'static str> = view.visible_columns.iter().map(|c| c.var_name()).collect();
    let _ = writeln!(s, "VisibleColumns={}", cols_csv.join(","));
}

pub(super) fn write_session_section(session: &SessionState, s: &mut String) {
    let _ = writeln!(s, "\n[Session]");
    let _ = writeln!(
        s,
        "WindowSize={:.0},{:.0}",
        session.window_size[0], session.window_size[1]
    );
    if let Some([x, y]) = session.window_pos {
        let _ = writeln!(s, "WindowPos={x:.0},{y:.0}");
    }
    let _ = writeln!(s, "WindowMaximized={}", bool_num(session.window_maximized));
    let _ = writeln!(s, "LowerPaneHeight={:.1}", session.lower_pane_height);
    let _ = writeln!(s, "SortColumn={}", session.sort_column.var_name());
    let _ = writeln!(s, "SortAscending={}", bool_num(session.sort_ascending));
    if !session.collapsed_groups.is_empty() {
        let joined = session
            .collapsed_groups
            .iter()
            .cloned()
            .collect::<Vec<_>>()
            .join("\n");
        let _ = writeln!(s, "CollapsedGroups={}", escape_multiline(&joined));
    }
    if !session.column_widths.is_empty() {
        let widths_csv: Vec<String> = session
            .column_widths
            .iter()
            .map(|(col, w)| format!("{}:{w:.1}", col.var_name()))
            .collect();
        let _ = writeln!(s, "ColumnWidths={}", widths_csv.join(","));
    }
    let _ = writeln!(s, "TraceMaxHops={}", session.trace_max_hops);
    let _ = writeln!(
        s,
        "TraceResolveHostnames={}",
        bool_num(session.trace_resolve_hostnames)
    );
}

pub(super) fn write_custom_menu_and_overrides(
    custom_menu: &[CustomMenuItem],
    raw_overrides: &BTreeMap<String, String>,
    s: &mut String,
) {
    let _ = writeln!(s, "\n[CustomMenu]");
    for item in custom_menu.iter().take(10) {
        let _ = writeln!(s, "Caption{}={}", item.index, item.caption);
        if !item.is_separator() {
            let _ = writeln!(s, "Command{}={}", item.index, item.command);
        }
    }

    if !raw_overrides.is_empty() {
        let _ = writeln!(s, "\n[Overrides]");
        for (k, v) in raw_overrides {
            let _ = writeln!(s, "{k}={v}");
        }
    }
}
