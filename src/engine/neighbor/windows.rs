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

//! Windows neighbor discovery via `SendARP` (IPv4) and `ResolveIpNetEntry2` / `GetIpNetEntry2` (IPv6).

use super::{NeighborProbeOutcome, format_mac6, send_udp_discard_stimulus};
use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

pub(super) fn probe_windows_neighbor(
    ip: IpAddr,
    scope_id: Option<u32>,
    _timeout: Duration,
) -> NeighborProbeOutcome {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetIpNetEntry2, MIB_IPNET_ROW2, ResolveIpNetEntry2, SendARP,
    };
    use windows_sys::Win32::Networking::WinSock::{
        AF_INET6, IN6_ADDR, IN6_ADDR_0, NlnsDelay, NlnsIncomplete, NlnsPermanent, NlnsProbe,
        NlnsReachable, NlnsStale, SOCKADDR_IN6, SOCKADDR_IN6_0, SOCKADDR_INET,
    };

    let start = Instant::now();
    match ip {
        IpAddr::V4(v4) => {
            let dest_ip = u32::from_ne_bytes(v4.octets());
            let mut mac = [0u8; 6];
            let mut len = 6u32;
            // SAFETY: `mac` is writable for `len = 6` bytes synchronously inside `SendARP`.
            let status = unsafe { SendARP(dest_ip, 0, mac.as_mut_ptr().cast(), &raw mut len) };
            let rtt_us = (start.elapsed().as_micros() as u64).max(1);
            if status == 0 && len == 6 {
                NeighborProbeOutcome {
                    ip,
                    mac: format_mac6(&mac),
                    interface_name: None,
                    state_label: "ARP Resolved (SendARP)".to_string(),
                    rtt_us: Some(rtt_us),
                    backend_note: "Windows SendARP active L2 ARP resolution.".to_string(),
                }
            } else {
                NeighborProbeOutcome {
                    ip,
                    mac: None,
                    interface_name: None,
                    state_label: format!("Unresolved (Win32 error {status})"),
                    rtt_us: None,
                    backend_note: "Windows SendARP active L2 ARP resolution.".to_string(),
                }
            }
        }
        IpAddr::V6(v6) => {
            let mut row = MIB_IPNET_ROW2 {
                Address: SOCKADDR_INET {
                    Ipv6: SOCKADDR_IN6 {
                        sin6_family: AF_INET6,
                        sin6_addr: IN6_ADDR {
                            u: IN6_ADDR_0 { Byte: v6.octets() },
                        },
                        Anonymous: SOCKADDR_IN6_0 {
                            sin6_scope_id: if v6.is_unicast_link_local() {
                                scope_id.unwrap_or(0)
                            } else {
                                0
                            },
                        },
                        ..Default::default()
                    },
                },
                ..Default::default()
            };
            // SAFETY: `row` is stack-allocated and initialized for IPv6 neighbor lookup.
            let mut rc = unsafe { ResolveIpNetEntry2(&raw mut row, std::ptr::null()) };
            if rc != 0 {
                send_udp_discard_stimulus(ip, scope_id);
                std::thread::sleep(Duration::from_millis(60));
                // SAFETY: retries kernel NDP table read after link-local UDP stimulus.
                rc = unsafe { GetIpNetEntry2(&raw mut row) };
            }
            let rtt_us = (start.elapsed().as_micros() as u64).max(1);
            let mac = if rc == 0 && row.PhysicalAddressLength >= 6 {
                format_mac6(&row.PhysicalAddress[..row.PhysicalAddressLength as usize])
            } else {
                None
            };
            let state_label = if rc == 0 {
                match row.State {
                    s if s == NlnsReachable => "REACHABLE",
                    s if s == NlnsPermanent => "PERMANENT",
                    s if s == NlnsStale => "STALE",
                    s if s == NlnsDelay => "DELAY",
                    s if s == NlnsProbe => "PROBE",
                    s if s == NlnsIncomplete => "INCOMPLETE",
                    _ => "UNREACHABLE",
                }
                .to_string()
            } else {
                format!("Unresolved (Win32 error {rc})")
            };
            NeighborProbeOutcome {
                ip,
                mac,
                interface_name: None,
                state_label,
                rtt_us: (rc == 0).then_some(rtt_us),
                backend_note: "Windows ResolveIpNetEntry2 / GetIpNetEntry2 NDP resolution."
                    .to_string(),
            }
        }
    }
}

pub(super) fn resolve_windows_arp(ips: &[IpAddr]) -> HashMap<IpAddr, String> {
    use windows_sys::Win32::NetworkManagement::IpHelper::SendARP;

    let mut result = HashMap::new();
    for ip in ips {
        if let IpAddr::V4(v4) = ip {
            let dest_ip = u32::from_ne_bytes(v4.octets());
            let mut mac = [0u8; 6];
            let mut len = 6u32;
            // SAFETY: `mac` is a writable 6-byte stack buffer matching initial `len = 6`; `SendARP` validates bounds via `len`.
            let status = unsafe { SendARP(dest_ip, 0, mac.as_mut_ptr().cast(), &raw mut len) };
            if status == 0 && len == 6 {
                let formatted = format!(
                    "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
                    mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
                );
                result.insert(*ip, formatted);
            }
        }
    }
    result
}
