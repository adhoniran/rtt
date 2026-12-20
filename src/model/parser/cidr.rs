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

//! Bounded CIDR block and IPv4 address-range expanders.

use super::ExpandedTarget;
use crate::model::ProtocolKind;
use ipnet::IpNet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub(super) fn expand_cidr(net: IpNet, skip_first: bool, skip_last: bool) -> Vec<ExpandedTarget> {
    // Cap absurdly large CIDR ranges (like /8 or IPv6 /64) to protect memory/UI.
    const MAX_CIDR_EXPAND: usize = 65_536;
    match net {
        IpNet::V4(v4) => {
            let all_addrs: Vec<Ipv4Addr> = if v4.prefix_len() >= 31 {
                v4.hosts().take(MAX_CIDR_EXPAND).collect()
            } else {
                let raw: Vec<Ipv4Addr> = std::iter::once(v4.network())
                    .chain(v4.hosts())
                    .chain(std::iter::once(v4.broadcast()))
                    .take(MAX_CIDR_EXPAND + 2)
                    .collect();
                let start = usize::from(skip_first);
                let end = if skip_last && raw.len() > start {
                    raw.len() - 1
                } else {
                    raw.len()
                };
                raw[start..end.max(start)].to_vec()
            };
            all_addrs
                .into_iter()
                .take(MAX_CIDR_EXPAND)
                .map(|ip| {
                    (
                        ip.to_string(),
                        Some(IpAddr::V4(ip)),
                        None,
                        ProtocolKind::Icmp,
                        None,
                    )
                })
                .collect()
        }
        IpNet::V6(v6) => {
            let mut addrs: Vec<Ipv6Addr> = v6.hosts().take(MAX_CIDR_EXPAND + 2).collect();
            if addrs.is_empty() {
                addrs.push(v6.addr());
            }
            if skip_first && !addrs.is_empty() && v6.prefix_len() < 127 {
                addrs.remove(0);
            }
            if skip_last && !addrs.is_empty() && v6.prefix_len() < 127 {
                addrs.pop();
            }
            addrs
                .into_iter()
                .take(MAX_CIDR_EXPAND)
                .map(|ip| {
                    (
                        ip.to_string(),
                        Some(IpAddr::V6(ip)),
                        None,
                        ProtocolKind::Icmp,
                        None,
                    )
                })
                .collect()
        }
    }
}

pub(super) fn try_parse_ipv4_range(token: &str) -> Option<Vec<Ipv4Addr>> {
    let (left, right) = token.split_once('-')?;
    let start_ip: Ipv4Addr = left.trim().parse().ok()?;
    let end_ip: Ipv4Addr = if let Ok(full) = right.trim().parse::<Ipv4Addr>() {
        full
    } else if let Ok(last_octet) = right.trim().parse::<u8>() {
        let o = start_ip.octets();
        Ipv4Addr::new(o[0], o[1], o[2], last_octet)
    } else {
        return None;
    };

    let start_u32 = u32::from(start_ip);
    let end_u32 = u32::from(end_ip);
    if end_u32 < start_u32 {
        return None;
    }
    let count = (end_u32 - start_u32).min(65_535);
    Some(
        (start_u32..=start_u32 + count)
            .map(Ipv4Addr::from)
            .collect(),
    )
}
