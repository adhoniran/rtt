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

//! Domain data models for host targets, options, columns, command templates, and target parsing.

mod columns;
mod command_vars;
mod host_state;
mod options;
pub mod parser;
mod target;
mod udp_payload;

pub use columns::ColumnId;
pub use host_state::{
    HostHistory, HostState, LowerPaneEntry, LowerPaneGroupedEntry, PingProbeResult, PlotSample,
    format_opt_dt, format_rtt_us,
};
pub use options::{
    AdvancedOptions, AutoExportFormat, BeepMode, CustomMenuItem, DisplayMode, LogFormat,
    LowerPaneMode, PingOptions, SessionState, ThemeMode, ViewOptions,
};
pub use target::{IpFamilyPreference, ProtocolKind, TargetSpec};
pub use udp_payload::{
    MAX_UDP_PAYLOAD_BYTES, UDP_IPV4_MTU_WARNING_BYTES, UdpPayloadEncoding, UdpPayloadProfile,
    UdpTargetPayloadRef, decode_udp_payload, format_hex_ascii_preview, is_valid_udp_profile_name,
};
