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

//! Section decoders for reading `rtt.cfg` and `PingInfoView`-compatible `.cfg` keys.

use crate::model::{
    AdvancedOptions, AutoExportFormat, BeepMode, ColumnId, DisplayMode, IpFamilyPreference,
    LogFormat, LowerPaneMode, PingOptions, SessionState, ThemeMode, ViewOptions,
};
use std::collections::BTreeMap;

pub(super) fn apply_ping_key(ping: &mut PingOptions, k_lower: &str, val: &str) -> bool {
    match k_lower {
        "hoststext" | "hosts" => ping.hosts_text = unescape_multiline(val),
        "pingtimeout" => {
            if let Ok(v) = val.parse::<u64>() {
                ping.ping_timeout_ms = v.max(50);
            }
        }
        "pingevery" => ping.ping_every = parse_bool(val),
        "pingeveryseconds" => {
            if let Ok(v) = val.parse::<u64>() {
                ping.ping_every_seconds = v.max(1);
            }
        }
        "numberofpings" => {
            if let Ok(v) = val.parse::<u64>() {
                ping.number_of_pings = v;
            }
        }
        "buffersize" | "pingsize" => {
            if let Ok(v) = val.parse::<usize>() {
                ping.buffer_size = v.min(65500);
            }
        }
        "ttl" => ping.ttl = val.parse::<u8>().ok().filter(|&x| x > 0),
        "dontfragment" => ping.dont_fragment = parse_bool(val),
        "ipfamily" => ping.ip_family = IpFamilyPreference::from_str_or_code(val),
        "sourceinterface" | "interface" => ping.source_interface = clean_auto_opt(val),
        "sourceipv4address" | "sourceip" => ping.source_ipv4 = clean_auto_opt(val),
        "sourceipv6address" | "sourceipv6" => ping.source_ipv6 = clean_auto_opt(val),
        "udpcustompayload" | "udppayload" => ping.udp_custom_payload = unescape_multiline(val),
        "tcppayload" => ping.tcp_payload = unescape_multiline(val),
        "resolvehostnameoneveryping" | "resolveeveryping" => {
            ping.resolve_every_ping = parse_bool(val);
        }
        "iphostdescformat" | "useiphostdescformat" => ping.ip_host_desc_format = parse_bool(val),
        "skipfirstcidr" | "skipfirstaddress" => ping.skip_first_cidr = parse_bool(val),
        "skiplastcidr" | "skiplastaddress" => ping.skip_last_cidr = parse_bool(val),
        "startimmediately" => ping.start_immediately = parse_bool(val),
        "windowtitle" => {
            if !val.is_empty() {
                ping.window_title = val.to_string();
            }
        }
        _ => return false,
    }
    true
}

pub(super) fn apply_advanced_key(adv: &mut AdvancedOptions, k_lower: &str, val: &str) -> bool {
    match k_lower {
        "maxconcurrentpings" => {
            if let Ok(v) = val.parse::<usize>() {
                adv.max_concurrent_pings = v.clamp(1, 5000);
            }
        }
        "maxaccumulatedpings" => {
            if let Ok(v) = val.parse::<usize>() {
                adv.max_accumulated_pings = v.max(100);
            }
        }
        "lowerpanemode" => {
            if let Ok(c) = val.parse::<u8>() {
                adv.lower_pane_mode = LowerPaneMode::from_code(c);
            }
        }
        "beeponfail" | "beeponfailedpings" => adv.beep_on_fail = parse_bool(val),
        "beeponsuccessafterfail" | "beeponsucceededpings" => {
            adv.beep_on_success_after_fail = parse_bool(val);
        }
        "beeptype" => {
            if let Ok(c) = val.parse::<u8>() {
                adv.beep_type = BeepMode::from_code(c);
            }
        }
        "consecutivefailthreshold" => {
            if let Ok(v) = val.parse::<u32>() {
                adv.consecutive_fail_threshold = v.max(1);
            }
        }
        "execonfail" => adv.exec_on_fail = parse_bool(val),
        "execonfailcmd" => adv.exec_on_fail_cmd = val.to_string(),
        "execonsuccessafterfail" => adv.exec_on_success_after_fail = parse_bool(val),
        "execonsuccesscmd" => adv.exec_on_success_cmd = val.to_string(),
        "logtofile" => adv.log_to_file = parse_bool(val),
        "logfilepath" => adv.log_file_path = val.to_string(),
        "logformat" => {
            adv.log_format = if val.eq_ignore_ascii_case("tab") {
                LogFormat::Tab
            } else {
                LogFormat::Csv
            };
        }
        "logfailedonly" => adv.log_failed_only = parse_bool(val),
        "autoexport" => adv.auto_export = parse_bool(val),
        "autoexportpath" => adv.auto_export_path = val.to_string(),
        "autoexportformat" => {
            adv.auto_export_format = match val.to_ascii_lowercase().as_str() {
                "csv" => AutoExportFormat::Csv,
                "tab" => AutoExportFormat::Tab,
                "htmlv" | "sverhtml" => AutoExportFormat::HtmlVertical,
                "xml" => AutoExportFormat::Xml,
                _ => AutoExportFormat::HtmlHorizontal,
            };
        }
        "autoexportseconds" => {
            if let Ok(v) = val.parse::<u64>() {
                adv.auto_export_seconds = v.max(5);
            }
        }
        "autoexporttimestampfilename" => adv.auto_export_timestamp_filename = parse_bool(val),
        "addheaderline" | "addheaderlinetocsvtab" => {
            adv.add_header_line_csv_tab = parse_bool(val);
        }
        _ => return false,
    }
    true
}

pub(super) fn apply_view_key(view: &mut ViewOptions, k_lower: &str, val: &str) -> bool {
    match k_lower {
        "showlowerpane" => view.show_lower_pane = parse_bool(val),
        "autoscrolllowerpane" => view.auto_scroll_lower_pane = parse_bool(val),
        "displaymode" => {
            view.display_mode = match val.to_ascii_lowercase().as_str() {
                "1" | "succeeded" => DisplayMode::SucceededOnly,
                "2" | "failed" => DisplayMode::FailedOnly,
                _ => DisplayMode::All,
            };
        }
        "hidedisableditems" => view.hide_disabled_items = parse_bool(val),
        "blackbackground" => {
            if parse_bool(val) {
                view.theme_mode = ThemeMode::BlackBackground;
            } else if view.theme_mode == ThemeMode::BlackBackground {
                view.theme_mode = ThemeMode::ModernDark;
            }
        }
        "thememode" => {
            view.theme_mode = match val.to_ascii_lowercase().as_str() {
                "light" => ThemeMode::ModernLight,
                "black" | "blackbackground" => ThemeMode::BlackBackground,
                _ => ThemeMode::ModernDark,
            };
        }
        "markoddevenrows" => view.mark_odd_even_rows = parse_bool(val),
        "highresolutionpingtime" => view.high_resolution_ping_time = parse_bool(val),
        "alwaysontop" => view.always_on_top = parse_bool(val),
        "puticonontray" => view.put_icon_on_tray = parse_bool(val),
        "startashidden" => view.start_as_hidden = parse_bool(val),
        "fontsize" => {
            if let Ok(v) = val.parse::<f32>() {
                view.font_size = v.clamp(10.0, 24.0);
            }
        }
        "fontmonospace" => view.font_monospace = parse_bool(val),
        "visiblecolumns" => {
            let cols: Vec<ColumnId> = val.split(',').filter_map(ColumnId::from_var_name).collect();
            if !cols.is_empty() {
                view.visible_columns = cols;
            }
        }
        _ => return false,
    }
    true
}

pub(super) fn apply_session_key(session: &mut SessionState, k_lower: &str, val: &str) -> bool {
    match k_lower {
        "windowsize" => {
            if let Some([w, h]) = parse_pair_f32(val) {
                session.window_size = [w.clamp(820.0, 7680.0), h.clamp(480.0, 4320.0)];
            }
        }
        "windowpos" => {
            session.window_pos = parse_pair_f32(val).filter(|&[x, y]| {
                (-4000.0..=16000.0).contains(&x) && (-4000.0..=16000.0).contains(&y)
            });
        }
        "windowmaximized" => session.window_maximized = parse_bool(val),
        "lowerpaneheight" => {
            if let Ok(h) = val.parse::<f32>()
                && h.is_finite()
            {
                session.lower_pane_height = h.clamp(120.0, 900.0);
            }
        }
        "sortcolumn" => {
            if let Some(col) = ColumnId::from_var_name(val) {
                session.sort_column = col;
            }
        }
        "sortascending" => session.sort_ascending = parse_bool(val),
        "collapsedgroups" => {
            let raw = unescape_multiline(val);
            session.collapsed_groups = raw
                .lines()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .collect();
        }
        "columnwidths" => {
            for entry in val.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                if let Some((col_name, w_str)) = entry.split_once(':')
                    && let Some(col) = ColumnId::from_var_name(col_name.trim())
                    && let Ok(w) = w_str.trim().parse::<f32>()
                    && w.is_finite()
                {
                    session.column_widths.insert(col, w.clamp(48.0, 2000.0));
                }
            }
        }
        "tracemaxhops" => {
            if let Ok(hops) = val.parse::<u8>() {
                session.trace_max_hops = hops.clamp(1, 64);
            }
        }
        "traceresolvehostnames" => session.trace_resolve_hostnames = parse_bool(val),
        _ => return false,
    }
    true
}

pub(super) fn parse_custom_menu_entry(
    key: &str,
    val: &str,
    captions: &mut BTreeMap<usize, String>,
    commands: &mut BTreeMap<usize, String>,
) {
    if let Some(idx_str) = key.strip_prefix("Caption")
        && let Ok(idx) = idx_str.parse::<usize>()
        && idx < 10
    {
        captions.insert(idx, val.to_string());
    } else if let Some(idx_str) = key.strip_prefix("Command")
        && let Ok(idx) = idx_str.parse::<usize>()
        && idx < 10
    {
        commands.insert(idx, val.to_string());
    }
}

pub(super) fn unescape_multiline(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('\\') | None => out.push('\\'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn clean_auto_opt(val: &str) -> Option<String> {
    let trimmed = val.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("auto") {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn parse_bool(val: &str) -> bool {
    matches!(
        val.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

fn parse_pair_f32(val: &str) -> Option<[f32; 2]> {
    let (a, b) = val.split_once(',')?;
    let x = a.trim().parse::<f32>().ok()?;
    let y = b.trim().parse::<f32>().ok()?;
    (x.is_finite() && y.is_finite()).then_some([x, y])
}
