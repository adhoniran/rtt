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

//! Upper monitoring table column definitions and metadata.

use serde::{Deserialize, Serialize};

/// All 24 upper-pane monitoring columns (`PingInfoView` v3.25 + Jitter/StdDev).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ColumnId {
    /// Monitored host name (or resolved hostname).
    HostName,
    /// Resolved target IPv4 or IPv6 address.
    IpAddress,
    /// Source IP address that sent the reply packet.
    ReplyIpAddress,
    /// Resolved MAC address for local-subnet targets.
    MacAddress,
    /// Total count of succeeded probes.
    SucceedCount,
    /// Total count of failed probes.
    FailedCount,
    /// Current or last failure streak count.
    ConsecutiveFailedCount,
    /// Maximum consecutive failure streak observed.
    MaxConsecutiveFailedCount,
    /// Timestamp when the longest failure streak peaked.
    MaxConsecutiveFailedTime,
    /// Percentage of total sent probes that failed.
    PercentFailed,
    /// Total probes dispatched to this host.
    TotalSentPings,
    /// Outcome status text of the latest probe.
    LastPingStatus,
    /// Round-trip time of the latest probe.
    LastPingTime,
    /// IPv4 TTL or IPv6 Hop Limit reported for the latest reply.
    LastPingTtl,
    /// Arithmetic mean RTT across succeeded probes.
    AveragePingTime,
    /// Minimum observed RTT across succeeded probes.
    MinimumPingTime,
    /// Maximum observed RTT across succeeded probes.
    MaximumPingTime,
    /// Mean absolute delta between consecutive valid RTT samples.
    JitterPingTime,
    /// Population standard deviation across succeeded RTT samples (Welford).
    StdDevPingTime,
    /// Timestamp of the most recent successful probe.
    LastSucceedOn,
    /// Timestamp of the most recent failed probe.
    LastFailedOn,
    /// User-supplied description from the target list.
    Description,
    /// One-based input order index.
    Order,
    /// Whether probing is currently disabled for this host.
    Disabled,
}

impl ColumnId {
    /// Returns all 24 supported columns in canonical default order.
    #[must_use]
    pub const fn all() -> [ColumnId; 24] {
        [
            Self::HostName,
            Self::IpAddress,
            Self::ReplyIpAddress,
            Self::MacAddress,
            Self::SucceedCount,
            Self::FailedCount,
            Self::ConsecutiveFailedCount,
            Self::MaxConsecutiveFailedCount,
            Self::MaxConsecutiveFailedTime,
            Self::PercentFailed,
            Self::TotalSentPings,
            Self::LastPingStatus,
            Self::LastPingTime,
            Self::LastPingTtl,
            Self::AveragePingTime,
            Self::MinimumPingTime,
            Self::MaximumPingTime,
            Self::JitterPingTime,
            Self::StdDevPingTime,
            Self::LastSucceedOn,
            Self::LastFailedOn,
            Self::Description,
            Self::Order,
            Self::Disabled,
        ]
    }

    /// Returns the default header caption used in tables, XML tags, and exports.
    #[must_use]
    pub const fn default_header(self) -> &'static str {
        match self {
            Self::HostName => "Host Name",
            Self::IpAddress => "IP Address",
            Self::ReplyIpAddress => "Reply IP Address",
            Self::MacAddress => "MAC Address",
            Self::SucceedCount => "Succeed Count",
            Self::FailedCount => "Failed Count",
            Self::ConsecutiveFailedCount => "Consecutive Failed Count",
            Self::MaxConsecutiveFailedCount => "Max Consecutive Failed Count",
            Self::MaxConsecutiveFailedTime => "Max Consecutive Failed Time",
            Self::PercentFailed => "% Failed",
            Self::TotalSentPings => "Total Sent Pings",
            Self::LastPingStatus => "Last Ping Status",
            Self::LastPingTime => "Last Ping Time",
            Self::LastPingTtl => "Last Ping TTL",
            Self::AveragePingTime => "Average Ping Time",
            Self::MinimumPingTime => "Minimum Ping Time",
            Self::MaximumPingTime => "Maximum Ping Time",
            Self::JitterPingTime => "Jitter",
            Self::StdDevPingTime => "Std Dev",
            Self::LastSucceedOn => "Last Succeed On",
            Self::LastFailedOn => "Last Failed On",
            Self::Description => "Description",
            Self::Order => "Order",
            Self::Disabled => "Disabled",
        }
    }

    /// Variable token name (column name without spaces, `%` stripped).
    #[must_use]
    pub const fn var_name(self) -> &'static str {
        match self {
            Self::HostName => "HostName",
            Self::IpAddress => "IPAddress",
            Self::ReplyIpAddress => "ReplyIPAddress",
            Self::MacAddress => "MACAddress",
            Self::SucceedCount => "SucceedCount",
            Self::FailedCount => "FailedCount",
            Self::ConsecutiveFailedCount => "ConsecutiveFailedCount",
            Self::MaxConsecutiveFailedCount => "MaxConsecutiveFailedCount",
            Self::MaxConsecutiveFailedTime => "MaxConsecutiveFailedTime",
            Self::PercentFailed => "PercentFailed",
            Self::TotalSentPings => "TotalSentPings",
            Self::LastPingStatus => "LastPingStatus",
            Self::LastPingTime => "LastPingTime",
            Self::LastPingTtl => "LastPingTTL",
            Self::AveragePingTime => "AveragePingTime",
            Self::MinimumPingTime => "MinimumPingTime",
            Self::MaximumPingTime => "MaximumPingTime",
            Self::JitterPingTime => "Jitter",
            Self::StdDevPingTime => "StdDevPingTime",
            Self::LastSucceedOn => "LastSucceedOn",
            Self::LastFailedOn => "LastFailedOn",
            Self::Description => "Description",
            Self::Order => "Order",
            Self::Disabled => "Disabled",
        }
    }

    /// Environment variable name (`RTT_*`) exported for external alert commands and `[CustomMenu]`.
    #[must_use]
    pub const fn env_var_name(self) -> &'static str {
        match self {
            Self::HostName => "RTT_HOSTNAME",
            Self::IpAddress => "RTT_IP_ADDRESS",
            Self::ReplyIpAddress => "RTT_REPLY_IP_ADDRESS",
            Self::MacAddress => "RTT_MAC_ADDRESS",
            Self::SucceedCount => "RTT_SUCCEED_COUNT",
            Self::FailedCount => "RTT_FAILED_COUNT",
            Self::ConsecutiveFailedCount => "RTT_CONSECUTIVE_FAILED_COUNT",
            Self::MaxConsecutiveFailedCount => "RTT_MAX_CONSECUTIVE_FAILED_COUNT",
            Self::MaxConsecutiveFailedTime => "RTT_MAX_CONSECUTIVE_FAILED_TIME",
            Self::PercentFailed => "RTT_PERCENT_FAILED",
            Self::TotalSentPings => "RTT_TOTAL_SENT_PINGS",
            Self::LastPingStatus => "RTT_LAST_PING_STATUS",
            Self::LastPingTime => "RTT_LAST_PING_TIME",
            Self::LastPingTtl => "RTT_LAST_PING_TTL",
            Self::AveragePingTime => "RTT_AVERAGE_PING_TIME",
            Self::MinimumPingTime => "RTT_MINIMUM_PING_TIME",
            Self::MaximumPingTime => "RTT_MAXIMUM_PING_TIME",
            Self::JitterPingTime => "RTT_JITTER",
            Self::StdDevPingTime => "RTT_STDDEV_PING_TIME",
            Self::LastSucceedOn => "RTT_LAST_SUCCEED_ON",
            Self::LastFailedOn => "RTT_LAST_FAILED_ON",
            Self::Description => "RTT_DESCRIPTION",
            Self::Order => "RTT_ORDER",
            Self::Disabled => "RTT_DISABLED",
        }
    }

    /// Suggested initial column width in logical UI points.
    #[must_use]
    pub const fn default_width(self) -> f32 {
        match self {
            Self::HostName => 150.0,
            Self::IpAddress | Self::ReplyIpAddress => 130.0,
            Self::MacAddress => 135.0,
            Self::SucceedCount => 88.0,
            Self::FailedCount | Self::LastPingTtl => 80.0,
            Self::ConsecutiveFailedCount => 110.0,
            Self::MaxConsecutiveFailedCount => 125.0,
            Self::MaxConsecutiveFailedTime
            | Self::LastPingStatus
            | Self::LastSucceedOn
            | Self::LastFailedOn => 145.0,
            Self::PercentFailed => 75.0,
            Self::TotalSentPings
            | Self::LastPingTime
            | Self::JitterPingTime
            | Self::StdDevPingTime => 95.0,
            Self::AveragePingTime | Self::MinimumPingTime | Self::MaximumPingTime => 105.0,
            Self::Description => 170.0,
            Self::Order => 58.0,
            Self::Disabled => 70.0,
        }
    }

    /// Returns `true` when this column stores numeric data suited for right-alignment.
    #[must_use]
    pub const fn is_numeric(self) -> bool {
        matches!(
            self,
            Self::SucceedCount
                | Self::FailedCount
                | Self::ConsecutiveFailedCount
                | Self::MaxConsecutiveFailedCount
                | Self::PercentFailed
                | Self::TotalSentPings
                | Self::LastPingTime
                | Self::LastPingTtl
                | Self::AveragePingTime
                | Self::MinimumPingTime
                | Self::MaximumPingTime
                | Self::JitterPingTime
                | Self::StdDevPingTime
                | Self::Order
        )
    }

    /// Looks up a [`ColumnId`] by case-insensitive variable token name (for example `HostName`).
    #[must_use]
    pub fn from_var_name(name: &str) -> Option<Self> {
        Self::all()
            .into_iter()
            .find(|c| c.var_name().eq_ignore_ascii_case(name.trim()))
    }
}
