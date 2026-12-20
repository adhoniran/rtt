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

//! Linux neighbor discovery via `/proc/net/arp`, `ip -6 neigh`, and Netlink `RTM_GETNEIGH`.

use super::format_mac6;
#[cfg(target_os = "linux")]
use super::{NeighborProbeOutcome, filter_requested_macs, is_valid_mac, send_udp_discard_stimulus};
#[cfg(target_os = "linux")]
use std::collections::HashMap;
use std::net::IpAddr;
#[cfg(target_os = "linux")]
use std::time::{Duration, Instant};

#[cfg(target_os = "linux")]
pub(super) async fn probe_linux_netlink_neighbor(
    ip: IpAddr,
    scope_id: Option<u32>,
    timeout: Duration,
) -> NeighborProbeOutcome {
    let start = Instant::now();
    send_udp_discard_stimulus(ip, scope_id);
    let budget = timeout.clamp(Duration::from_millis(80), Duration::from_millis(600));
    let deadline = Instant::now() + budget;

    let mut best: Option<(Option<String>, u16, i32)> = None;
    loop {
        let current = tokio::task::spawn_blocking(move || query_linux_netlink_neigh(ip))
            .await
            .ok()
            .flatten();
        if let Some((mac, nud_state, ifindex)) = current {
            let ready = mac.is_some()
                && (nud_state & (libc::NUD_REACHABLE | libc::NUD_PERMANENT | libc::NUD_DELAY)) != 0;
            best = Some((mac, nud_state, ifindex));
            if ready {
                break;
            }
        }
        if Instant::now() >= deadline {
            break;
        }
        tokio::time::sleep(Duration::from_millis(45)).await;
    }

    let elapsed_us = (start.elapsed().as_micros() as u64).max(1);
    let backend_note =
        "Linux unprivileged UDP:9 trigger + Netlink RTM_GETNEIGH kernel table query.".to_string();
    if let Some((mac, nud_state, ifindex)) = best {
        let iface_name = crate::engine::network::list_local_interfaces()
            .into_iter()
            .find(|iface| iface.index == ifindex as u32)
            .map(|iface| iface.name);
        NeighborProbeOutcome {
            ip,
            mac,
            interface_name: iface_name,
            state_label: nud_state_label(nud_state),
            rtt_us: Some(elapsed_us),
            backend_note,
        }
    } else {
        NeighborProbeOutcome {
            ip,
            mac: None,
            interface_name: None,
            state_label: "Not in local neighbor table (off-LAN or unresolved)".to_string(),
            rtt_us: None,
            backend_note,
        }
    }
}

#[cfg(target_os = "linux")]
fn nud_state_label(state: u16) -> String {
    if (state & libc::NUD_REACHABLE) != 0 {
        "REACHABLE".to_string()
    } else if (state & libc::NUD_PERMANENT) != 0 {
        "PERMANENT".to_string()
    } else if (state & libc::NUD_DELAY) != 0 {
        "DELAY".to_string()
    } else if (state & libc::NUD_STALE) != 0 {
        "STALE".to_string()
    } else if (state & libc::NUD_PROBE) != 0 {
        "PROBE".to_string()
    } else if (state & libc::NUD_INCOMPLETE) != 0 {
        "INCOMPLETE".to_string()
    } else if (state & libc::NUD_FAILED) != 0 {
        "FAILED".to_string()
    } else {
        format!("NUD(0x{state:02x})")
    }
}

#[cfg(target_os = "linux")]
fn query_linux_netlink_neigh(target_ip: IpAddr) -> Option<(Option<String>, u16, i32)> {
    const NETLINK_ROUTE: libc::c_int = 0;
    const RTM_GETNEIGH: u16 = 30;
    const NLM_F_REQUEST_DUMP: u16 = 0x0001 | 0x0300; // NLM_F_REQUEST | NLM_F_DUMP
    struct OwnedFd(libc::c_int);
    impl Drop for OwnedFd {
        fn drop(&mut self) {
            if self.0 >= 0 {
                // SAFETY: `self.0` was opened by `libc::socket` and is closed once.
                unsafe {
                    libc::close(self.0);
                }
            }
        }
    }

    // SAFETY: creates an unprivileged Netlink route socket closed on drop.
    let fd = OwnedFd(unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_DGRAM, NETLINK_ROUTE) });
    if fd.0 < 0 {
        return None;
    }

    let tv = libc::timeval {
        tv_sec: 0,
        tv_usec: 300_000,
    };
    // SAFETY: valid stack `timeval` sized with `socklen_t` for `SO_RCVTIMEO`.
    unsafe {
        libc::setsockopt(
            fd.0,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&raw const tv).cast::<libc::c_void>(),
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        );
    }

    // Build 28-byte Netlink nlmsghdr (16B) + ndmsg (12B) RTM_GETNEIGH dump request.
    let mut req = [0u8; 28];
    req[0..4].copy_from_slice(&28u32.to_ne_bytes()); // nlmsg_len
    req[4..6].copy_from_slice(&RTM_GETNEIGH.to_ne_bytes()); // nlmsg_type
    req[6..8].copy_from_slice(&NLM_F_REQUEST_DUMP.to_ne_bytes()); // nlmsg_flags
    req[8..12].copy_from_slice(&1u32.to_ne_bytes()); // nlmsg_seq
    req[16] = if target_ip.is_ipv6() {
        libc::AF_INET6 as u8
    } else {
        libc::AF_INET as u8
    };

    // Kernel sockaddr_nl `{ nl_family: AF_NETLINK, nl_pad: 0, nl_pid: 0, nl_groups: 0 }` = 12 bytes.
    let mut sa_nl = [0u8; 12];
    sa_nl[0..2].copy_from_slice(&(libc::AF_NETLINK as u16).to_ne_bytes());

    // SAFETY: `fd.0` is an open Netlink fd; `req` and `sa_nl` are valid stack byte arrays.
    let sent = unsafe {
        libc::sendto(
            fd.0,
            req.as_ptr().cast::<libc::c_void>(),
            req.len(),
            0,
            sa_nl.as_ptr().cast::<libc::sockaddr>(),
            sa_nl.len() as libc::socklen_t,
        )
    };
    if sent < 0 {
        return None;
    }

    let mut recv_buf = vec![0u8; 16_384];
    loop {
        // SAFETY: `fd.0` is open and `recv_buf` is writable for `recv_buf.len()` bytes.
        let n = unsafe {
            libc::recv(
                fd.0,
                recv_buf.as_mut_ptr().cast::<libc::c_void>(),
                recv_buf.len(),
                0,
            )
        };
        if n <= 0 {
            break;
        }
        let chunk = &recv_buf[..n as usize];
        let (found, done) = parse_netlink_neigh_replies(chunk, target_ip);
        if found.is_some() {
            return found;
        }
        if done {
            break;
        }
    }
    None
}

#[cfg(any(target_os = "linux", test))]
pub(super) fn parse_netlink_neigh_replies(
    buf: &[u8],
    target_ip: IpAddr,
) -> (Option<(Option<String>, u16, i32)>, bool) {
    const NLMSG_ALIGNTO: usize = 4;
    const NLMSG_HDRLEN: usize = 16;
    const NDMSG_LEN: usize = 12;
    const NLMSG_DONE: u16 = 3;
    const NLMSG_ERROR: u16 = 2;
    const RTM_NEWNEIGH: u16 = 28;
    const NDA_DST: u16 = 1;
    const NDA_LLADDR: u16 = 2;

    let align4 = |len: usize| (len + NLMSG_ALIGNTO - 1) & !(NLMSG_ALIGNTO - 1);
    let expected_dst: Vec<u8> = match target_ip {
        IpAddr::V4(v4) => v4.octets().to_vec(),
        IpAddr::V6(v6) => v6.octets().to_vec(),
    };

    let mut offset = 0usize;
    let mut saw_done = false;
    while offset + NLMSG_HDRLEN <= buf.len() {
        let nlmsg_len = u32::from_ne_bytes([
            buf[offset],
            buf[offset + 1],
            buf[offset + 2],
            buf[offset + 3],
        ]) as usize;
        let nlmsg_type = u16::from_ne_bytes([buf[offset + 4], buf[offset + 5]]);
        if nlmsg_len < NLMSG_HDRLEN || offset + nlmsg_len > buf.len() {
            break;
        }
        if nlmsg_type == NLMSG_DONE {
            saw_done = true;
            break;
        }
        if nlmsg_type == NLMSG_ERROR {
            break;
        }

        if nlmsg_type == RTM_NEWNEIGH && nlmsg_len >= NLMSG_HDRLEN + NDMSG_LEN {
            let nd_off = offset + NLMSG_HDRLEN;
            let ifindex = i32::from_ne_bytes([
                buf[nd_off + 4],
                buf[nd_off + 5],
                buf[nd_off + 6],
                buf[nd_off + 7],
            ]);
            let nud_state = u16::from_ne_bytes([buf[nd_off + 8], buf[nd_off + 9]]);

            let mut attr_off = nd_off + NDMSG_LEN;
            let msg_end = offset + nlmsg_len;
            let mut matched_dst = false;
            let mut lladdr = None;

            while attr_off + 4 <= msg_end {
                let rta_len = u16::from_ne_bytes([buf[attr_off], buf[attr_off + 1]]) as usize;
                let rta_type = u16::from_ne_bytes([buf[attr_off + 2], buf[attr_off + 3]]);
                if rta_len < 4 || attr_off + rta_len > msg_end {
                    break;
                }
                let payload = &buf[attr_off + 4..attr_off + rta_len];
                if rta_type == NDA_DST && payload == expected_dst.as_slice() {
                    matched_dst = true;
                } else if rta_type == NDA_LLADDR && payload.len() >= 6 {
                    lladdr = format_mac6(payload);
                }
                let step = align4(rta_len);
                if step == 0 {
                    break;
                }
                attr_off = attr_off.saturating_add(step);
            }

            if matched_dst {
                return (Some((lladdr, nud_state, ifindex)), saw_done);
            }
        }

        let step = align4(nlmsg_len);
        if step == 0 {
            break;
        }
        offset = offset.saturating_add(step);
    }

    (None, saw_done)
}

#[cfg(target_os = "linux")]
pub(super) async fn resolve_linux_neighbors(ips: &[IpAddr]) -> HashMap<IpAddr, String> {
    let mut table = HashMap::new();
    match tokio::fs::read_to_string("/proc/net/arp").await {
        Ok(arp) => {
            for line in arp.lines().skip(1) {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 4
                    && let Ok(ip) = parts[0].parse::<IpAddr>()
                {
                    let mac = parts[3].trim();
                    if is_valid_mac(mac) {
                        table.insert(ip, mac.to_ascii_uppercase());
                    }
                }
            }
        }
        Err(err) => {
            tracing::debug!(error = %err, "Unable to read /proc/net/arp for MAC resolution");
        }
    }

    // Fallback/IPv6 neighbor lookup via `ip neigh show` only when uncached IPv6 addresses are present.
    if ips.iter().any(IpAddr::is_ipv6) {
        match tokio::process::Command::new("ip")
            .args(["-6", "neigh", "show"])
            .output()
            .await
        {
            Ok(out) => {
                let txt = String::from_utf8_lossy(&out.stdout);
                for line in txt.lines() {
                    let parts: Vec<&str> = line.split_whitespace().collect();
                    if let Some(ip) = parts.first().and_then(|s| s.parse::<IpAddr>().ok())
                        && let Some(ll_idx) = parts.iter().position(|&p| p == "lladdr")
                        && let Some(mac) = parts.get(ll_idx + 1)
                        && is_valid_mac(mac)
                    {
                        table.insert(ip, mac.to_ascii_uppercase());
                    }
                }
            }
            Err(err) => {
                tracing::debug!(error = %err, "Failed to query IPv6 NDP table via `ip -6 neigh show`");
            }
        }
    }

    filter_requested_macs(&table, ips)
}
