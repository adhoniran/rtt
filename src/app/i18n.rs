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

use crate::model::ColumnId;
use anyhow::Result;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

/// Runtime localization table supporting `rtt_lng.ini` (`/savelangfile`), modeled after `PingInfoView_lng.ini`.
#[derive(Debug, Clone)]
pub struct Strings {
    /// Author or translation attribution displayed in the About dialog.
    pub translator_name: String,
    /// Optional translator credit URL rendered as a clickable link in About.
    pub translator_url: String,
    entries: BTreeMap<String, String>,
}

impl Default for Strings {
    fn default() -> Self {
        Self::english()
    }
}

const ENGLISH_PAIRS: &[(&str, &str)] = &[
    // Menus
    ("menu_file", "File"),
    ("menu_edit", "Edit"),
    ("menu_view", "View"),
    ("menu_options", "Options"),
    ("menu_help", "Help"),
    ("menu_exit", "Exit"),
    ("menu_select_all", "Select All"),
    ("menu_generate_lang", "Generate rtt_lng.ini..."),
    ("ping_options", "Ping Options (F4)"),
    ("advanced_options", "Advanced Options (F9)"),
    ("choose_columns", "Choose Columns"),
    ("load_from_file", "Load Addresses From File..."),
    ("save_selected", "Export Report..."),
    ("copy_selected", "Copy Selected Rows"),
    ("disable_selected", "Disable Selected"),
    ("enable_selected", "Enable Selected"),
    // Toolbar & View
    ("btn_start", "▶ Start (F5)"),
    ("btn_stop", "■ Stop (F5)"),
    ("btn_ping_now", "↻ Ping Now"),
    ("btn_reset", "⌫ Reset (F8)"),
    ("btn_options", "⚙ Options (F4)"),
    ("btn_advanced", "⚡ Advanced (F9)"),
    ("btn_columns", "▤ Columns"),
    ("btn_export", "⬇ Export"),
    ("show_lower_pane", "Show Lower Pane"),
    ("auto_scroll", "Auto-scroll"),
    ("hide_disabled", "Hide Disabled Items"),
    ("mark_odd_even", "Mark Odd/Even Rows"),
    ("high_res", "High Resolution (µs)"),
    ("always_on_top", "Always On Top"),
    ("minimize_on_start", "Minimize on Start (Start As Hidden)"),
    ("font_label", "Font:"),
    ("font_monospace", "Monospace Font"),
    ("theme_dark", "Modern Dark"),
    ("theme_light", "Modern Light"),
    ("theme_black", "Black Background (High Contrast)"),
    ("display_all", "All"),
    ("display_ok", "Succeeded"),
    ("display_fail", "Failed"),
    (
        "search_placeholder",
        "Filter host, IP, MAC, or description...",
    ),
    // KPI & Upper table
    ("kpi_targets", "Targets"),
    ("kpi_online", "Online"),
    ("kpi_failed", "Failed"),
    ("kpi_paused", "Paused"),
    ("kpi_cycles", "Cycles"),
    ("kpi_last_cycle", "Last cycle"),
    ("group_online_label", "online"),
    ("group_failed_label", "failed"),
    ("status_paused", "PAUSED"),
    ("status_waiting", "Waiting"),
    ("ctx_ping_now", "Ping Now"),
    ("ctx_copy_selected", "Copy Selected Rows"),
    ("ctx_export_selected", "Export Selected..."),
    ("ctx_reset_stats", "Reset Statistics"),
    ("ctx_trace_route", "Trace Route..."),
    ("ctx_probe_neighbor", "Probe Local Neighbor (ARP/NDP)"),
    ("dlg_trace_title", "Trace Route"),
    ("dlg_neighbor_title", "Local Neighbor Probe (ARP / NDP)"),
    ("neighbor_kernel_note", "Backend Note"),
    ("trace_hop", "Hop"),
    ("trace_reached", "REACHED"),
    ("trace_timeout", "*"),
    // Lower pane
    ("lower_unresolved", "unresolved"),
    ("lower_details_prefix", "Details"),
    (
        "lower_select_prompt",
        "Select a host in the upper table to inspect history",
    ),
    ("lower_tab_log", "Ping History"),
    ("lower_tab_chart", "Latency Chart"),
    ("lower_mode_prefix", "Mode"),
    ("lower_stats_summary", "Stats"),
    (
        "lower_disabled_msg",
        "Lower pane logging disabled in Advanced Options (F9).",
    ),
    ("lower_col_sent_span", "Sent On (Start -> End)"),
    ("lower_col_status", "Status"),
    ("lower_col_ping_count", "Ping Count"),
    ("lower_col_avg_rtt", "Average Time"),
    ("lower_col_last_rtt", "Last Time"),
    ("lower_col_reply_ip", "Reply IP Address"),
    ("lower_col_timestamp", "Timestamp"),
    ("lower_col_protocol", "Protocol"),
    ("lower_col_latency", "Latency"),
    ("lower_col_ttl", "TTL"),
    ("lower_col_bytes", "Bytes"),
    ("plot_latency_ms", "Latency (ms)"),
    ("plot_mean_avg", "Mean (Avg)"),
    ("plot_mean_plus_sd", "Mean + StdDev"),
    ("plot_mean_minus_sd", "Mean - StdDev"),
    ("plot_failures", "Failures"),
    // Dialogs
    ("dlg_ping_title", "Ping Options (F4)"),
    ("dlg_adv_title", "Advanced Options (F9)"),
    ("dlg_cols_title", "Choose Columns"),
    ("dlg_about_title", "About RTT"),
    (
        "dlg_ext_cfg_title",
        "External Configuration Security Warning",
    ),
    ("btn_apply", "Apply"),
    ("btn_cancel", "Cancel"),
    ("btn_save", "Save Options"),
    ("btn_ok_start", "OK (Apply and Start Pinging)"),
    ("btn_select_all", "Select All"),
    ("btn_default_cols", "Essential Defaults"),
    ("btn_allow_ext_cmds", "Allow External Commands"),
    ("btn_keep_disabled", "Keep Disabled"),
    // Ping options fields
    (
        "ping_hosts_hint",
        "IP/Host (ICMP or icmp://IP), IP:Port (TCP or tcp://IP:Port), UDP (udp://IP:Port / IP:Port/udp / @profile), CIDR, or Ranges",
    ),
    ("ping_udp_payload_hint", "Default UDP Fallback Payload:"),
    ("adv_tcp_payload", "Optional TCP Payload (after connect):"),
    ("btn_udp_payloads", "Manage UDP Payloads..."),
    ("dlg_udp_payloads_title", "Manage UDP Payloads"),
    ("udp_search_hint", "Filter profiles or ports..."),
    ("btn_new", "+ New"),
    ("udp_custom_heading", "Custom Profiles"),
    ("udp_none_saved", "No custom profiles yet."),
    (
        "udp_builtins_heading",
        "Built-in Safe Presets (Auto-matched)",
    ),
    ("udp_profile_name", "Profile Name ([a-z0-9_-]+):"),
    ("udp_auto_port", "Auto-match UDP Port (optional):"),
    ("udp_description", "Description:"),
    ("udp_encoding", "Encoding:"),
    ("udp_enc_text", "Text (UTF-8 + \\r\\n\\t\\xNN)"),
    ("udp_enc_hex", "Hex (bytes)"),
    ("udp_min_pad", "Min Pad Bytes (optional):"),
    ("udp_payload_data", "Payload Data:"),
    ("udp_insert_template", "Insert Template ▾"),
    ("udp_save_profile", "Save Profile"),
    ("udp_insert_hosts", "Insert in Hosts List"),
    ("btn_save_close", "Save & Close"),
    ("udp_err_invalid_hex", "Invalid UDP payload definition"),
    ("udp_warn_silent_port", "Silent / Unidirectional UDP Port"),
    ("ping_load_file", "Load From File..."),
    ("ping_insert_sample", "Insert Grouped Sample"),
    ("ping_timeout_ms", "Ping Timeout (ms):"),
    ("ping_every_seconds", "Ping every (seconds):"),
    ("ping_num_cycles", "Number of cycles (0 = continuous):"),
    ("ping_buffer_size", "Packet size / Buffer (bytes):"),
    ("ping_ttl_label", "Time To Live (TTL, empty = OS default):"),
    ("ping_ip_family", "IP Address Family:"),
    ("ping_interface_label", "Source Interface:"),
    ("ping_source_ipv4", "Source IPv4 Address:"),
    ("ping_source_ipv6", "Source IPv6 Address:"),
    ("ping_source_auto", "Auto (OS Default)"),
    ("ping_window_title", "Window Title:"),
    (
        "ping_flag_ip_host_desc",
        "Use IP-Host Description format (Group: / #)",
    ),
    ("ping_flag_skip_first_cidr", "Skip first address (CIDR)"),
    ("ping_flag_skip_last_cidr", "Skip last address (CIDR)"),
    (
        "ping_flag_dont_fragment",
        "Don't Fragment / PMTUD (IPv4 & IPv6)",
    ),
    ("ping_flag_resolve_every", "Resolve host name on every ping"),
    (
        "ping_flag_start_immediately",
        "Start pinging immediately without showing this dialog",
    ),
    // Advanced options fields
    ("adv_sec_perf", "Performance & Lower Pane"),
    (
        "adv_max_concurrent",
        "Maximum concurrent pings (default 500):",
    ),
    (
        "adv_max_accumulated",
        "Maximum accumulated pings in memory (default 50,000):",
    ),
    ("adv_lower_mode", "Lower Pane Mode:"),
    ("adv_lower_all", "Add a line for every ping"),
    ("adv_lower_changes", "Add a line only on status change"),
    ("adv_lower_failed", "Add failed pings only"),
    (
        "adv_lower_disabled",
        "Do not add pings to lower pane (saves RAM)",
    ),
    ("adv_sec_alerts", "Sound Alerts & External Commands"),
    ("adv_beep_fail", "Beep on failure"),
    ("adv_beep_recovery", "Beep on recovery after failure"),
    ("adv_test_sound", "Test Sound"),
    (
        "adv_fail_threshold",
        "Consecutive failures required before alert/command:",
    ),
    ("adv_exec_fail", "Execute command on ping failure:"),
    (
        "adv_exec_fail_hint",
        "e.g. notify-send \"Ping failed\" \"%HostName% (%IPAddress%)\"",
    ),
    (
        "adv_exec_recovery",
        "Execute command when ping succeeds after failure:",
    ),
    (
        "adv_exec_recovery_hint",
        "e.g. notify-send \"Host recovered\" \"%HostName%\"",
    ),
    (
        "adv_exec_help",
        "Direct execution without shell. Placeholders: %HostName%, %IPAddress%, %ReplyIPAddress%, %MACAddress%, %Description%, %ConsecutiveFailedCount%, %LastPingStatus%, %LastPingTime%, %LastFailedOn% (in sh/cmd use $RTT_HOSTNAME / !RTT_HOSTNAME!)",
    ),
    (
        "adv_sec_logging",
        "Continuous Logging & Periodic Auto-Export",
    ),
    ("adv_log_to_file", "Write continuous log to file"),
    ("adv_log_failed_only", "Failed pings only"),
    ("adv_auto_export", "Auto-export status periodically"),
    ("adv_every_secs", "Every (s):"),
    ("adv_auto_export_timestamp", "Include timestamp in filename"),
    ("adv_csv_header", "Include header line in CSV/Tab"),
    // About dialog
    (
        "about_subtitle",
        "Cross-platform ICMPv4/v6, TCP & UDP multi-host monitor in Rust + Tokio + eframe/egui (native GPU).",
    ),
    ("about_platforms", "Platforms: Linux, Windows, and macOS"),
    ("about_features_heading", "Key features:"),
    (
        "about_feat_1",
        "• ICMPv4/v6, TCP & UDP probes (with payload catalog), IP family/interface binding, and PMTUD DF",
    ),
    (
        "about_feat_2",
        "• On-demand Traceroute, ARP/NDP neighbor diagnostics, MAC resolution, and dynamic DNS",
    ),
    (
        "about_feat_3",
        "• Collapsible groups, 24 columns (with Jitter/StdDev), ping history log, and real-time latency plot",
    ),
    (
        "about_feat_4",
        "• Sound alerts, direct external commands, continuous logs, and CLI export switches",
    ),
    (
        "about_license_line",
        "Licensed under GNU General Public License v3.0 only (GPL-3.0-only).",
    ),
    (
        "about_warranty_line",
        "This program comes with ABSOLUTELY NO WARRANTY; see LICENSE.md and NOTICE.md for details.",
    ),
    ("about_localization", "Active localization"),
    // Extra column localization defaults
    ("col_Jitter", "Jitter"),
    ("col_StdDevPingTime", "Std Dev"),
];

impl Strings {
    /// Built-in English localization table.
    #[must_use]
    pub fn english() -> Self {
        let mut m = BTreeMap::new();
        for &(k, v) in ENGLISH_PAIRS {
            m.insert(k.to_string(), v.to_string());
        }
        Self {
            translator_name: "RTT Built-in (English)".to_string(),
            translator_url: String::new(),
            entries: m,
        }
    }

    /// Loads `rtt_lng.ini` or `PingInfoView_lng.ini` from adjacent/config directories if present.
    #[must_use]
    pub fn load_default_adjacent() -> Self {
        let mut base = Self::default();
        for candidate in candidate_lng_paths() {
            if candidate.exists()
                && let Ok(content) = fs::read_to_string(&candidate)
            {
                base.apply_ini(&content);
                break;
            }
        }
        base
    }

    /// Looks up a localized string by `key`, returning `fallback` if absent.
    #[must_use]
    pub fn get<'a>(&'a self, key: &str, fallback: &'a str) -> &'a str {
        self.entries.get(key).map_or(fallback, String::as_str)
    }

    /// Returns the localized header label for `col`.
    #[must_use]
    pub fn column_header(&self, col: ColumnId) -> &str {
        let key = format!("col_{}", col.var_name());
        self.entries
            .get(&key)
            .map_or_else(|| col.default_header(), String::as_str)
    }

    /// Merges entries from an INI translation file.
    pub fn apply_ini(&mut self, content: &str) {
        for raw in content.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('[') || line.starts_with(';') {
                continue;
            }
            if let Some((k, v)) = line.split_once('=') {
                let key = k.trim();
                let val = v.trim();
                if key.eq_ignore_ascii_case("TranslatorName") {
                    self.translator_name = val.to_string();
                } else if key.eq_ignore_ascii_case("TranslatorURL") {
                    self.translator_url = val.to_string();
                } else if !val.is_empty() {
                    self.entries.insert(key.to_string(), val.to_string());
                }
            }
        }
    }

    /// Writes a template INI language file containing all UI keys and column names.
    ///
    /// # Errors
    /// Returns an error if writing `path` fails.
    pub fn save_template(&self, path: &Path) -> Result<()> {
        let mut out = String::new();
        let _ = writeln!(out, "[general]");
        let _ = writeln!(out, "TranslatorName={}", self.translator_name);
        let _ = writeln!(out, "TranslatorURL={}", self.translator_url);
        let _ = writeln!(out, "\n[strings]");
        for (k, v) in &self.entries {
            let _ = writeln!(out, "{k}={v}");
        }
        let _ = writeln!(out, "\n[columns]");
        for col in ColumnId::all() {
            let key = format!("col_{}", col.var_name());
            let val = self
                .entries
                .get(&key)
                .map_or_else(|| col.default_header(), String::as_str);
            let _ = writeln!(out, "{key}={val}");
        }
        fs::write(path, out)?;
        Ok(())
    }
}

/// Returns the default path for saving `rtt_lng.ini` next to the executable.
#[must_use]
pub fn default_lang_file_path() -> PathBuf {
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        return dir.join("rtt_lng.ini");
    }
    PathBuf::from("rtt_lng.ini")
}

fn candidate_lng_paths() -> Vec<PathBuf> {
    let mut paths = Vec::new();
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        paths.push(dir.join("rtt_lng.ini"));
        paths.push(dir.join("PingInfoView_lng.ini"));
    }
    if let Some(cfg_dir) = dirs::config_dir() {
        paths.push(cfg_dir.join("rtt").join("rtt_lng.ini"));
    }
    paths.push(PathBuf::from("rtt_lng.ini"));
    paths
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_strings_are_english_and_include_dialog_and_lower_pane_keys() {
        let s = Strings::default();
        assert_eq!(s.translator_name, "RTT Built-in (English)");
        assert_eq!(s.get("menu_file", ""), "File");
        assert_eq!(s.get("theme_black", ""), "Black Background (High Contrast)");
        assert_eq!(s.get("dlg_ping_title", ""), "Ping Options (F4)");
        assert_eq!(s.get("dlg_adv_title", ""), "Advanced Options (F9)");
        assert_eq!(s.get("lower_tab_log", ""), "Ping History");
        assert_eq!(s.get("lower_col_latency", ""), "Latency");
        assert_eq!(s.get("group_failed_label", ""), "failed");
    }
}
