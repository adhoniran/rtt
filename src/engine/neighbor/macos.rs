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

//! macOS neighbor discovery via unprivileged `UDP:9` stimulus and `arp` / `ndp` table queries.

use super::is_valid_mac;
#[cfg(target_os = "macos")]
use super::{NeighborProbeOutcome, filter_requested_macs, send_udp_discard_stimulus};
#[cfg(target_os = "macos")]
use std::collections::HashMap;
use std::net::IpAddr;
#[cfg(target_os = "macos")]
use std::time::{Duration, Instant};

#[cfg(target_os = "macos")]
pub(super) async fn probe_macos_neighbor(
    ip: IpAddr,
    scope_id: Option<u32>,
    _timeout: Duration,
) -> NeighborProbeOutcome {
    let start = Instant::now();
    send_udp_discard_stimulus(ip, scope_id);
    tokio::time::sleep(Duration::from_millis(65)).await;
    let rtt_us = (start.elapsed().as_micros() as u64).max(1);

    let (mac, state_label) = match ip {
        IpAddr::V4(_) => {
            let mut found = None;
            if let Ok(out) = tokio::process::Command::new("arp")
                .args(["-a", "-n"])
                .output()
                .await
            {
                let txt = String::from_utf8_lossy(&out.stdout);
                for line in txt.lines() {
                    if let Some((entry_ip, entry_mac)) = parse_macos_arp_line(line)
                        && entry_ip == ip
                    {
                        found = Some(entry_mac);
                        break;
                    }
                }
            }
            let lbl = if found.is_some() {
                "OS ARP Cache Hit".to_string()
            } else {
                "Not present in OS ARP table".to_string()
            };
            (found, lbl)
        }
        IpAddr::V6(_) => {
            let mut found = None;
            if let Ok(out) = tokio::process::Command::new("ndp")
                .arg("-an")
                .output()
                .await
            {
                let txt = String::from_utf8_lossy(&out.stdout);
                for line in txt.lines() {
                    if let Some((entry_ip, entry_mac)) = parse_macos_ndp_line(line)
                        && entry_ip == ip
                    {
                        found = Some(entry_mac);
                        break;
                    }
                }
            }
            let lbl = if found.is_some() {
                "OS NDP Cache Hit".to_string()
            } else {
                "Not present in OS NDP table".to_string()
            };
            (found, lbl)
        }
    };

    NeighborProbeOutcome {
        ip,
        mac: mac.clone(),
        interface_name: None,
        state_label,
        rtt_us: mac.map(|_| rtt_us),
        backend_note:
            "macOS unprivileged UDP:9 trigger + kernel ARP/NDP cache (reflects OS cache, not guaranteed active L2 proof)."
                .to_string(),
    }
}

#[cfg(any(target_os = "macos", test))]
pub(super) fn parse_macos_ndp_line(line: &str) -> Option<(IpAddr, String)> {
    // Format: `fe80::1%en0  0:a:b:c:d:e  en0  expired/R ...`
    let mut parts = line.split_whitespace();
    let raw_addr = parts.next()?;
    let (ip_str, _) = crate::parser::split_ipv6_zone(raw_addr);
    let ip = ip_str.parse::<IpAddr>().ok()?;
    let mac_raw = parts.next()?;
    is_valid_mac(mac_raw).then(|| (ip, normalize_mac(mac_raw)))
}

#[cfg(target_os = "macos")]
pub(super) async fn resolve_macos_arp(ips: &[IpAddr]) -> HashMap<IpAddr, String> {
    let mut table = HashMap::new();
    match tokio::process::Command::new("arp")
        .args(["-a", "-n"])
        .output()
        .await
    {
        Ok(out) => {
            let txt = String::from_utf8_lossy(&out.stdout);
            for line in txt.lines() {
                if let Some((ip, mac)) = parse_macos_arp_line(line) {
                    table.insert(ip, mac);
                }
            }
        }
        Err(err) => {
            tracing::debug!(error = %err, "Failed to run `arp -a -n` for MAC resolution");
        }
    }

    filter_requested_macs(&table, ips)
}

#[cfg(any(target_os = "macos", test))]
pub(super) fn parse_macos_arp_line(line: &str) -> Option<(IpAddr, String)> {
    // Line format: `? (192.168.1.1) at aa:bb:cc:dd:ee:ff on en0 ...`
    let open = line.find('(')?;
    let rest_after_open = &line[open + 1..];
    let close_rel = rest_after_open.find(')')?;
    let ip = rest_after_open[..close_rel].parse::<IpAddr>().ok()?;
    let after_close = &rest_after_open[close_rel + 1..];
    let at_idx = after_close.find(" at ")?;
    let rest = after_close[at_idx + 4..].trim();
    let mac_raw = rest.split_whitespace().next()?;
    is_valid_mac(mac_raw).then(|| (ip, normalize_mac(mac_raw)))
}

#[cfg(any(target_os = "macos", test))]
fn normalize_mac(raw: &str) -> String {
    raw.split(':')
        .map(|oct| format!("{oct:0>2}"))
        .collect::<Vec<_>>()
        .join(":")
        .to_ascii_uppercase()
}
