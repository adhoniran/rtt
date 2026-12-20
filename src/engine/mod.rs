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

//! Asynchronous ping orchestration engine built on Tokio.

/// Non-blocking cross-platform alert audio chimes with burst coalescing.
pub mod audio;
/// Shell-free external command tokenization, placeholder validation, and URL opening.
pub mod external_exec;
pub mod icmp;
/// Layer-2 MAC address resolution and on-demand ARP/NDP neighbor probing.
pub mod neighbor;
pub mod network;
mod orchestrator;
/// On-demand asynchronous multi-platform Traceroute engine.
pub mod route;
pub(crate) mod socket_opts;
/// Asynchronous TCP handshake reachability probe (`SYN -> SYN-ACK`).
pub mod tcp;
/// Asynchronous UDP datagram probe engine and 3-layer payload catalog.
pub mod udp;

/// Compatibility facade over [`audio`] and [`external_exec`].
pub mod actions {
    pub use super::audio::trigger_beep;
    pub use super::external_exec::{
        PreparedExternalCommand, prepare_external_command, run_custom_menu_action_for_host,
        spawn_prepared_command,
    };
}

/// Compatibility alias for [`neighbor`].
pub use neighbor as mac;

pub use network::{
    LocalInterfaceInfo, list_local_interfaces, list_local_ipv4_addresses, list_local_ipv6_addresses,
};
pub use orchestrator::{
    EngineCommand, EngineHandle, EngineSnapshot, run_one_shot_sweep, run_timed_sweep, spawn_engine,
    spawn_engine_with_stop_after,
};
