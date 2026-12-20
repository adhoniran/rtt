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

//! Application options, display modes, alert preferences, and UI session state models.

use crate::model::{ColumnId, IpFamilyPreference};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Main Ping Options configuration dialog model (`F4` / File > Ping Options).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PingOptions {
    /// Raw multiline hosts, CIDR ranges, TCP/UDP endpoints, comments, and groups text.
    pub hosts_text: String,
    /// Timeout waiting for a single probe response in milliseconds.
    pub ping_timeout_ms: u64,
    /// Whether continuous periodic probing is enabled (`Ping every`).
    pub ping_every: bool,
    /// Interval between scheduled probe sweeps in seconds.
    pub ping_every_seconds: u64,
    /// Maximum number of sweeps before stopping (`0` = unlimited).
    pub number_of_pings: u64,
    /// Echo payload buffer size in bytes.
    pub buffer_size: usize,
    /// Optional explicit IPv4 TTL or IPv6 Hop Limit.
    pub ttl: Option<u8>,
    /// Sets the IPv4 Don't Fragment (`DF`) / IPv6 PMTUD flag on sockets when supported.
    pub dont_fragment: bool,
    /// Restricts name resolution and IP selection (`Auto`, `IPv4 Only`, or `IPv6 Only`).
    pub ip_family: IpFamilyPreference,
    /// Optional network interface name (`eth0`, `en0`, adapter name) to bind outgoing probes to.
    pub source_interface: Option<String>,
    /// Optional local IPv4 interface address to bind outgoing probes to.
    pub source_ipv4: Option<String>,
    /// Optional local IPv6 interface address to bind outgoing probes to.
    pub source_ipv6: Option<String>,
    /// Optional global fallback custom UDP payload (`hex:...` or escaped text) when no inline/profile/preset applies.
    pub udp_custom_payload: String,
    /// Optional UTF-8 TCP payload sent immediately after handshake succeeds (empty disables sending).
    pub tcp_payload: String,
    /// Re-runs DNS lookup before every sweep instead of caching initial resolution.
    pub resolve_every_ping: bool,
    /// Parses `IP/Host Description`, `#` comments, and `Group:` headings.
    pub ip_host_desc_format: bool,
    /// Excludes the network address when expanding CIDR blocks.
    pub skip_first_cidr: bool,
    /// Excludes the broadcast address when expanding IPv4 CIDR blocks.
    pub skip_last_cidr: bool,
    /// Starts pinging automatically on launch without opening the Ping Options modal.
    pub start_immediately: bool,
    /// Main desktop window title.
    pub window_title: String,
}

impl Default for PingOptions {
    fn default() -> Self {
        Self {
            hosts_text: concat!(
                "Group: Public DNS\n",
                "1.1.1.1 Cloudflare DNS\n",
                "8.8.8.8 Google DNS\n",
                "9.9.9.9 Quad9 DNS\n",
                "\n",
                "Group: Web Services (TCP)\n",
                "1.1.1.1:443 Cloudflare HTTPS\n",
                "8.8.8.8:53 Google DNS TCP\n",
                "\n",
                "Group: Localhost\n",
                "127.0.0.1 Loopback IPv4\n",
                "::1 Loopback IPv6\n"
            )
            .to_string(),
            ping_timeout_ms: 2000,
            ping_every: true,
            ping_every_seconds: 5,
            number_of_pings: 0,
            buffer_size: 32,
            ttl: None,
            dont_fragment: false,
            ip_family: IpFamilyPreference::Auto,
            source_interface: None,
            source_ipv4: None,
            source_ipv6: None,
            udp_custom_payload: String::new(),
            tcp_payload: String::new(),
            resolve_every_ping: false,
            ip_host_desc_format: true,
            skip_first_cidr: true,
            skip_last_cidr: true,
            start_immediately: false,
            window_title: "RTT - Multi-Host Ping Monitor".to_string(),
        }
    }
}

/// Strategy controlling how ping events are recorded in the lower pane.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LowerPaneMode {
    /// Record one entry for every completed probe.
    AllPings,
    /// Aggregate consecutive probes sharing the same status into summary spans.
    StatusChangesOnly,
    /// Record failed probes only.
    FailedOnly,
    /// Do not retain lower-pane history entries.
    Disabled,
}

impl LowerPaneMode {
    /// Converts the mode to its `PingInfoView`-compatible numeric INI code (`0..=3`).
    #[must_use]
    pub fn as_code(self) -> u8 {
        match self {
            Self::AllPings => 0,
            Self::StatusChangesOnly => 1,
            Self::FailedOnly => 2,
            Self::Disabled => 3,
        }
    }

    /// Parses a numeric INI code (`0..=3`) into a [`LowerPaneMode`], defaulting to [`LowerPaneMode::AllPings`].
    #[must_use]
    pub fn from_code(code: u8) -> Self {
        match code {
            1 => Self::StatusChangesOnly,
            2 => Self::FailedOnly,
            3 => Self::Disabled,
            _ => Self::AllPings,
        }
    }
}

/// Sound/beep profile used for failure and recovery alerts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BeepMode {
    /// Uses system notification bell or platform default tone.
    SystemDefault,
    /// Plays a brief alert beep.
    ShortAlert,
    /// Plays two rapid alert beeps.
    DoubleBeep,
    /// Plays a celebratory rising chime on host recovery.
    RecoveryChime,
}

impl BeepMode {
    /// Converts the profile to its numeric INI code (`0..=3`).
    #[must_use]
    pub fn as_code(self) -> u8 {
        match self {
            Self::SystemDefault => 0,
            Self::ShortAlert => 1,
            Self::DoubleBeep => 2,
            Self::RecoveryChime => 3,
        }
    }

    /// Parses a numeric INI code (`0..=3`) into a [`BeepMode`], defaulting to [`BeepMode::SystemDefault`].
    #[must_use]
    pub fn from_code(code: u8) -> Self {
        match code {
            1 => Self::ShortAlert,
            2 => Self::DoubleBeep,
            3 => Self::RecoveryChime,
            _ => Self::SystemDefault,
        }
    }
}

/// Serialization format used for continuous ping logs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LogFormat {
    /// Comma-separated values.
    Csv,
    /// Tab-delimited values.
    Tab,
}

/// File format used by periodic background auto-export.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AutoExportFormat {
    /// Comma-separated values.
    Csv,
    /// Tab-delimited values.
    Tab,
    /// Multi-column HTML report table.
    HtmlHorizontal,
    /// Stacked per-host vertical HTML report.
    HtmlVertical,
    /// Structured XML report.
    Xml,
}

/// Advanced Options dialog model (`F9`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdvancedOptions {
    /// Maximum concurrent async probe tasks per sweep.
    pub max_concurrent_pings: usize,
    /// Maximum history entries kept in memory per host for the lower pane.
    pub max_accumulated_pings: usize,
    /// Lower-pane history accumulation policy.
    pub lower_pane_mode: LowerPaneMode,
    /// Plays an audible beep when consecutive failures reach the threshold.
    pub beep_on_fail: bool,
    /// Plays a chime when a previously failing host recovers.
    pub beep_on_success_after_fail: bool,
    /// Audio profile played on failure alerts.
    pub beep_type: BeepMode,
    /// Number of consecutive failed pings required before alerting/running commands.
    pub consecutive_fail_threshold: u32,
    /// Executes an external shell command on failure alert.
    pub exec_on_fail: bool,
    /// Command template executed when a failure alert triggers.
    pub exec_on_fail_cmd: String,
    /// Executes an external shell command on recovery after an active failure streak.
    pub exec_on_success_after_fail: bool,
    /// Command template executed on host recovery.
    pub exec_on_success_cmd: String,
    /// Continuously appends probe outcomes to a log file.
    pub log_to_file: bool,
    /// Destination path for continuous ping logging.
    pub log_file_path: String,
    /// Delimiter format used for continuous ping logs.
    pub log_format: LogFormat,
    /// Logs failed probes only when continuous logging is active.
    pub log_failed_only: bool,
    /// Periodically exports current host status snapshots to disk.
    pub auto_export: bool,
    /// Base destination path for periodic auto-exports.
    pub auto_export_path: String,
    /// Output format written by periodic auto-export.
    pub auto_export_format: AutoExportFormat,
    /// Interval between periodic auto-exports in seconds.
    pub auto_export_seconds: u64,
    /// Inserts a timestamp before the extension of auto-exported filenames.
    pub auto_export_timestamp_filename: bool,
    /// Prepends column header names to CSV and Tab exports/logs.
    pub add_header_line_csv_tab: bool,
}

impl Default for AdvancedOptions {
    fn default() -> Self {
        Self {
            max_concurrent_pings: 500,
            max_accumulated_pings: 50_000,
            lower_pane_mode: LowerPaneMode::AllPings,
            beep_on_fail: false,
            beep_on_success_after_fail: false,
            beep_type: BeepMode::SystemDefault,
            consecutive_fail_threshold: 1,
            exec_on_fail: false,
            exec_on_fail_cmd: String::new(),
            exec_on_success_after_fail: false,
            exec_on_success_cmd: String::new(),
            log_to_file: false,
            log_file_path: "rtt_log.csv".to_string(),
            log_format: LogFormat::Csv,
            log_failed_only: false,
            auto_export: false,
            auto_export_path: "rtt_status.html".to_string(),
            auto_export_format: AutoExportFormat::HtmlHorizontal,
            auto_export_seconds: 60,
            auto_export_timestamp_filename: false,
            add_header_line_csv_tab: true,
        }
    }
}

/// Color theme presets available in the View menu.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ThemeMode {
    /// Slate-inspired modern dark theme.
    ModernDark,
    /// Clean daylight theme.
    ModernLight,
    /// Classic high-contrast pure black theme (`PingInfoView` v3.20).
    BlackBackground,
}

/// Toolbar filter controlling which host statuses remain visible in the upper table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DisplayMode {
    /// Show all hosts matching search/disabled filters.
    All,
    /// Show only hosts whose latest probe succeeded.
    SucceededOnly,
    /// Show only hosts whose latest probe failed.
    FailedOnly,
}

/// Visual and session layout preferences persisted to `rtt.cfg`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ViewOptions {
    /// Displays the lower inspection panel below the host table.
    pub show_lower_pane: bool,
    /// Scrolls the lower log to the newest row automatically when new pings arrive.
    pub auto_scroll_lower_pane: bool,
    /// Filter mode applied to host rows in the upper table.
    pub display_mode: DisplayMode,
    /// Hides disabled hosts from the upper table.
    pub hide_disabled_items: bool,
    /// Active UI color theme.
    pub theme_mode: ThemeMode,
    /// Alternates row background tint for easier horizontal reading.
    pub mark_odd_even_rows: bool,
    /// Formats RTT values with microsecond-derived 3-decimal precision (`ms`).
    pub high_resolution_ping_time: bool,
    /// Keeps the application window above other windows.
    pub always_on_top: bool,
    /// Minimizes window into tray/minimized state on launch when paired with `start_as_hidden`.
    pub put_icon_on_tray: bool,
    /// Starts minimized/hidden on launch.
    pub start_as_hidden: bool,
    /// Base UI font size in points.
    pub font_size: f32,
    /// Uses a monospace font across UI controls and tables.
    pub font_monospace: bool,
    /// Ordered list of columns displayed in the upper host table and exports.
    pub visible_columns: Vec<ColumnId>,
}

impl Default for ViewOptions {
    fn default() -> Self {
        Self {
            show_lower_pane: true,
            auto_scroll_lower_pane: true,
            display_mode: DisplayMode::All,
            hide_disabled_items: false,
            theme_mode: ThemeMode::ModernDark,
            mark_odd_even_rows: true,
            high_resolution_ping_time: true,
            always_on_top: false,
            put_icon_on_tray: false,
            start_as_hidden: false,
            font_size: 13.5,
            font_monospace: false,
            visible_columns: ColumnId::all().to_vec(),
        }
    }
}

/// Custom right-click context menu entry configured in `[CustomMenu]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomMenuItem {
    /// Menu order index (`MenuItem1`, `MenuItem2`, ...).
    pub index: usize,
    /// Visible menu label (or `"-"` for a separator).
    pub caption: String,
    /// Shell command or URL template expanded with `%ColumnVar%` placeholders.
    pub command: String,
}

impl CustomMenuItem {
    /// Returns `true` when this menu entry represents a divider line (`"-"`).
    #[must_use]
    pub fn is_separator(&self) -> bool {
        self.caption.trim() == "-"
    }
}

/// Persisted UI session geometry, table layout, sort order, and collapsed group state (`[Session]`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SessionState {
    /// Last non-maximized window content size `[width, height]` in logical points.
    pub window_size: [f32; 2],
    /// Last non-maximized outer window position `[x, y]` in logical points, if reported by the OS.
    pub window_pos: Option<[f32; 2]>,
    /// Whether the main window was maximized when last saved.
    pub window_maximized: bool,
    /// Height of the resizable lower inspection panel in logical points.
    pub lower_pane_height: f32,
    /// Active sort column in the upper host table.
    pub sort_column: ColumnId,
    /// Active sort direction (`true` for ascending).
    pub sort_ascending: bool,
    /// Group titles currently collapsed in the upper table.
    pub collapsed_groups: BTreeSet<String>,
    /// User-resized widths keyed by [`ColumnId`].
    pub column_widths: BTreeMap<ColumnId, f32>,
    /// Default max hop limit for on-demand Traceroute dialogs.
    pub trace_max_hops: u8,
    /// Whether on-demand Traceroute resolves router IP addresses via reverse DNS.
    pub trace_resolve_hostnames: bool,
}

impl Default for SessionState {
    fn default() -> Self {
        Self {
            window_size: [1240.0, 760.0],
            window_pos: None,
            window_maximized: false,
            lower_pane_height: 210.0,
            sort_column: ColumnId::Order,
            sort_ascending: true,
            collapsed_groups: BTreeSet::new(),
            column_widths: BTreeMap::new(),
            trace_max_hops: 30,
            trace_resolve_hostnames: true,
        }
    }
}
