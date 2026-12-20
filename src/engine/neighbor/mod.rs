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

//! Layer-2 MAC address resolution and on-demand local-subnet ARP/NDP neighbor probing.

mod cache;
#[cfg(any(target_os = "linux", test))]
mod linux;
#[cfg(any(target_os = "macos", test))]
mod macos;
#[cfg(target_os = "windows")]
mod windows;

use cache::global_mac_cache;
use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

/// Result returned by an on-demand local-subnet ARP/NDP neighbor probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NeighborProbeOutcome {
    /// Target neighbor IP address that was probed.
    pub ip: IpAddr,
    /// Resolved link-layer MAC address (`XX:XX:XX:XX:XX:XX`) when present on L2 subnet.
    pub mac: Option<String>,
    /// Local interface name used/reported by the OS neighbor entry when known.
    pub interface_name: Option<String>,
    /// Neighbor entry reachability state label (e.g. `REACHABLE`, `STALE`, `ARP Resolved`).
    pub state_label: String,
    /// Observed probe/resolution elapsed latency in microseconds.
    pub rtt_us: Option<u64>,
    /// OS-specific transparency note explaining privilege/cache semantics.
    pub backend_note: String,
}

/// Probes a single local-subnet neighbor on demand (`UDP:9` + Netlink / Win32 `IpHelper` / macOS `arp`/`ndp`),
/// refreshes the shared in-memory MAC cache, and returns diagnostic MAC + state information without running inside bulk loops.
pub async fn probe_local_neighbor(
    ip: IpAddr,
    target_scope_id: Option<u32>,
    timeout: Duration,
) -> NeighborProbeOutcome {
    let outcome = probe_local_neighbor_platform(ip, target_scope_id, timeout).await;
    if let Some(mac) = &outcome.mac {
        let mut fresh = HashMap::new();
        fresh.insert(ip, mac.clone());
        let mut cache = global_mac_cache().lock().unwrap_or_else(|e| e.into_inner());
        cache.record_batch(&[ip], &fresh, Instant::now());
    }
    outcome
}

async fn probe_local_neighbor_platform(
    ip: IpAddr,
    target_scope_id: Option<u32>,
    timeout: Duration,
) -> NeighborProbeOutcome {
    #[cfg(target_os = "linux")]
    {
        return linux::probe_linux_netlink_neighbor(ip, target_scope_id, timeout).await;
    }
    #[cfg(target_os = "windows")]
    {
        return tokio::task::spawn_blocking(move || {
            windows::probe_windows_neighbor(ip, target_scope_id, timeout)
        })
        .await
        .unwrap_or_else(|err| NeighborProbeOutcome {
            ip,
            mac: None,
            interface_name: None,
            state_label: format!("Task error: {err}"),
            rtt_us: None,
            backend_note: "Windows IpHelper neighbor probe".to_string(),
        });
    }
    #[cfg(target_os = "macos")]
    {
        return macos::probe_macos_neighbor(ip, target_scope_id, timeout).await;
    }
    #[allow(unreachable_code)]
    NeighborProbeOutcome {
        ip,
        mac: None,
        interface_name: None,
        state_label: "Unsupported platform".to_string(),
        rtt_us: None,
        backend_note: String::new(),
    }
}

/// Resolves MAC addresses for targets residing on the local L2 subnet across Linux, macOS, and Windows.
///
/// Uses an in-memory TTL cache (`45s` for resolved MACs, `15s` for off-LAN misses) to avoid
/// spawning subprocesses (`ip -6 neigh`, `arp -a -n`) or calling `SendARP` on every ping cycle.
pub async fn resolve_mac_batch(ips: Vec<IpAddr>) -> HashMap<IpAddr, String> {
    if ips.is_empty() {
        return HashMap::new();
    }

    let now = Instant::now();
    let (mut hits, pending) = {
        let mut cache = global_mac_cache().lock().unwrap_or_else(|e| e.into_inner());
        cache.partition_fresh(&ips, now)
    };
    if pending.is_empty() {
        return hits;
    }

    let fresh = resolve_mac_uncached(pending.clone()).await;
    let recorded_at = Instant::now();
    {
        let mut cache = global_mac_cache().lock().unwrap_or_else(|e| e.into_inner());
        cache.record_batch(&pending, &fresh, recorded_at);
    }
    hits.extend(fresh);
    hits
}

async fn resolve_mac_uncached(ips: Vec<IpAddr>) -> HashMap<IpAddr, String> {
    #[cfg(target_os = "linux")]
    {
        return linux::resolve_linux_neighbors(&ips).await;
    }

    #[cfg(target_os = "macos")]
    {
        return macos::resolve_macos_arp(&ips).await;
    }

    #[cfg(target_os = "windows")]
    {
        return tokio::task::spawn_blocking(move || windows::resolve_windows_arp(&ips))
            .await
            .unwrap_or_default();
    }

    #[allow(unreachable_code)]
    HashMap::new()
}

/// Formats 6 raw Ethernet address bytes as uppercase colon-delimited hex (`AA:BB:CC:DD:EE:FF`).
#[cfg(any(target_os = "linux", target_os = "windows", test))]
fn format_mac6(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 6 {
        return None;
    }
    let formatted = format!(
        "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]
    );
    (formatted != "00:00:00:00:00:00").then_some(formatted)
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn send_udp_discard_stimulus(ip: IpAddr, scope_id: Option<u32>) {
    use std::net::{SocketAddr, SocketAddrV6, UdpSocket};
    let bind_addr = match ip {
        IpAddr::V4(_) => "0.0.0.0:0",
        IpAddr::V6(_) => "[::]:0",
    };
    let Ok(sock) = UdpSocket::bind(bind_addr) else {
        return;
    };
    let _ = sock.set_nonblocking(true);
    let dest = match ip {
        IpAddr::V4(_) => SocketAddr::new(ip, 9),
        IpAddr::V6(v6) => SocketAddr::V6(SocketAddrV6::new(v6, 9, 0, scope_id.unwrap_or(0))),
    };
    if sock.connect(dest).is_ok() {
        let _ = sock.send(&[0u8]);
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn filter_requested_macs(
    table: &HashMap<IpAddr, String>,
    ips: &[IpAddr],
) -> HashMap<IpAddr, String> {
    let mut result = HashMap::new();
    for ip in ips {
        if let Some(mac) = table.get(ip) {
            result.insert(*ip, mac.clone());
        }
    }
    result
}

#[cfg(any(target_os = "linux", target_os = "macos", test))]
fn is_valid_mac(mac: &str) -> bool {
    !mac.is_empty() && mac != "00:00:00:00:00:00" && mac != "(incomplete)" && mac.contains(':')
}

#[cfg(test)]
mod tests {
    use super::linux::parse_netlink_neigh_replies;
    use super::macos::{parse_macos_arp_line, parse_macos_ndp_line};
    use super::*;

    #[test]
    fn parses_synthetic_netlink_neighbor_reply_and_macos_ndp_line() {
        // Build a synthetic RTM_NEWNEIGH Netlink reply for 192.168.1.50 -> 00:11:22:33:44:55 (NUD_REACHABLE=0x02, ifindex=7).
        let mut msg = Vec::new();
        // nlmsghdr (16B): len placeholder, type=28 (RTM_NEWNEIGH), flags=0, seq=1, pid=0
        msg.extend_from_slice(&0u32.to_ne_bytes());
        msg.extend_from_slice(&28u16.to_ne_bytes());
        msg.extend_from_slice(&0u16.to_ne_bytes());
        msg.extend_from_slice(&1u32.to_ne_bytes());
        msg.extend_from_slice(&0u32.to_ne_bytes());
        // ndmsg (12B): family=2(AF_INET), pad, ifindex=7, state=2(NUD_REACHABLE), flags=0, type=1
        msg.push(2);
        msg.extend_from_slice(&[0, 0, 0]);
        msg.extend_from_slice(&7i32.to_ne_bytes());
        msg.extend_from_slice(&0x0002u16.to_ne_bytes());
        msg.extend_from_slice(&[0, 1]);
        // rtattr NDA_DST (len=8, type=1, ipv4=192.168.1.50)
        msg.extend_from_slice(&8u16.to_ne_bytes());
        msg.extend_from_slice(&1u16.to_ne_bytes());
        msg.extend_from_slice(&[192, 168, 1, 50]);
        // rtattr NDA_LLADDR (len=10, type=2, mac=00:11:22:33:44:55 + 2 pad bytes)
        msg.extend_from_slice(&10u16.to_ne_bytes());
        msg.extend_from_slice(&2u16.to_ne_bytes());
        msg.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0, 0]);
        let total = (msg.len() as u32).to_ne_bytes();
        msg[0..4].copy_from_slice(&total);

        let target: IpAddr = "192.168.1.50".parse().unwrap();
        let (found, _) = parse_netlink_neigh_replies(&msg, target);
        assert_eq!(
            found,
            Some((Some("00:11:22:33:44:55".to_string()), 0x0002, 7))
        );

        let (miss, _) = parse_netlink_neigh_replies(&msg, "192.168.1.99".parse().unwrap());
        assert_eq!(miss, None);

        assert_eq!(
            parse_macos_ndp_line("fe80::1%en0  0:a:b:c:d:e  en0  23s  R"),
            Some(("fe80::1".parse().unwrap(), "00:0A:0B:0C:0D:0E".to_string()))
        );
    }

    #[test]
    fn macos_arp_parser_handles_valid_and_malformed_parentheses() {
        assert_eq!(
            parse_macos_arp_line("? (192.168.1.1) at 0:a:b:c:d:e on en0 ifscope [ethernet]"),
            Some((
                "192.168.1.1".parse().unwrap(),
                "00:0A:0B:0C:0D:0E".to_string()
            ))
        );
        // Malformed line with `)` before `(` must return None cleanly instead of panicking.
        assert_eq!(
            parse_macos_arp_line(") (192.168.1.1 at aa:bb:cc:dd:ee:ff"),
            None
        );
        assert_eq!(
            parse_macos_arp_line("? (192.168.1.2) at (incomplete) on en0"),
            None
        );
    }
}
