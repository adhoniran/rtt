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

//! Domain target models: IP address family preferences, transport protocols, and parsed targets.

use crate::model::UdpTargetPayloadRef;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

/// IP address family filter applied when resolving or probing targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum IpFamilyPreference {
    /// Resolve automatically using OS default preference (`AF_UNSPEC`).
    #[default]
    Auto,
    /// Restrict probes and name resolution to IPv4 addresses only.
    Ipv4Only,
    /// Restrict probes and name resolution to IPv6 addresses only.
    Ipv6Only,
}

impl IpFamilyPreference {
    /// Converts the preference to its numeric INI code (`0=Auto`, `1=IPv4`, `2=IPv6`).
    #[must_use]
    pub const fn as_code(self) -> u8 {
        match self {
            Self::Auto => 0,
            Self::Ipv4Only => 1,
            Self::Ipv6Only => 2,
        }
    }

    /// Parses an INI value (`0|1|2|auto|ipv4|ipv6`) into [`IpFamilyPreference`].
    #[must_use]
    pub fn from_str_or_code(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "1" | "ipv4" | "v4" | "4" => Self::Ipv4Only,
            "2" | "ipv6" | "v6" | "6" => Self::Ipv6Only,
            _ => Self::Auto,
        }
    }

    /// Returns `true` when `ip` satisfies this address family constraint.
    #[must_use]
    pub const fn allows(self, ip: IpAddr) -> bool {
        match self {
            Self::Auto => true,
            Self::Ipv4Only => ip.is_ipv4(),
            Self::Ipv6Only => ip.is_ipv6(),
        }
    }

    /// Human-readable display label for the Ping Options selector.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Auto => "Auto (IPv4 / IPv6)",
            Self::Ipv4Only => "IPv4 Only",
            Self::Ipv6Only => "IPv6 Only",
        }
    }
}

/// Transport protocol and port used when probing a target host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ProtocolKind {
    /// Standard ICMP/ICMPv6 Echo Request & Reply.
    Icmp,
    /// Asynchronous TCP handshake check against a destination port.
    Tcp(u16),
    /// Asynchronous UDP datagram probe against a destination port.
    Udp(u16),
}

impl ProtocolKind {
    /// Formats a protocol badge label (`ICMP`, `TCP:<port>`, or `UDP:<port>`).
    #[must_use]
    pub fn label(&self) -> String {
        match self {
            ProtocolKind::Icmp => "ICMP".to_string(),
            ProtocolKind::Tcp(port) => format!("TCP:{port}"),
            ProtocolKind::Udp(port) => format!("UDP:{port}"),
        }
    }
}

/// Parsed target specification produced from user input or host list file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetSpec {
    /// One-based insertion order matching original input lines.
    pub order: usize,
    /// Raw address/host token before expansion or DNS resolution.
    pub raw_input: String,
    /// Hostname or IP literal extracted without port suffix.
    pub host: String,
    /// Pre-parsed IP address when the target token is an IP literal.
    pub initial_ip: Option<IpAddr>,
    /// Optional IPv6 link-local interface zone suffix (e.g. `eth0` in `fe80::1%eth0`).
    pub scope_zone: Option<String>,
    /// Probe protocol (ICMP, TCP port, or UDP port).
    pub protocol: ProtocolKind,
    /// Optional inline payload or named profile attached to a UDP target (`@name`, `#hex:...`, `#text:...`).
    pub udp_payload_spec: Option<UdpTargetPayloadRef>,
    /// Optional human-readable host description.
    pub description: String,
    /// Optional collapsible group heading (`Group: ...`).
    pub group: Option<String>,
}
