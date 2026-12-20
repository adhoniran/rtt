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

//! DNS resolution, reverse PTR lookups, and local IPv4/IPv6 network interface discovery.

#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

use crate::model::{IpFamilyPreference, TargetSpec};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

#[cfg(unix)]
use unix::{collect_unix_interfaces as collect_interfaces, reverse_dns_blocking};
#[cfg(windows)]
use windows::{collect_windows_interfaces as collect_interfaces, reverse_dns_blocking};

/// Local network interface metadata with OS index and assigned IPv4/IPv6 addresses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalInterfaceInfo {
    /// Platform interface name (`eth0`, `en0`, or Windows adapter friendly name).
    pub name: String,
    /// Platform non-zero interface index when available (`if_nametoindex` / Win32 `IfIndex`).
    pub index: u32,
    /// Assigned local IPv4 addresses on this interface.
    pub ipv4: Vec<Ipv4Addr>,
    /// Assigned local IPv6 addresses on this interface.
    pub ipv6: Vec<Ipv6Addr>,
}

/// Forward or reverse DNS lookup outcome for a monitored target.
#[derive(Debug, Clone)]
pub(crate) struct ResolvedTarget {
    /// Resolved IP address (if lookup succeeded or literal IP was given).
    pub(crate) ip: Option<IpAddr>,
    /// Resolved or original display hostname.
    pub(crate) hostname: Option<String>,
    /// Human-readable error reason when `ip` is `None`.
    pub(crate) error: Option<String>,
}

/// Resolves `spec` while honoring [`IpFamilyPreference`] (both for literals and DNS results).
pub(crate) async fn resolve_target(
    spec: &TargetSpec,
    ip_family: IpFamilyPreference,
) -> ResolvedTarget {
    if let Some(ip) = spec.initial_ip {
        if !ip_family.allows(ip) {
            return ResolvedTarget {
                ip: None,
                hostname: None,
                error: Some(format!(
                    "Address {ip} excluded by {} filter",
                    ip_family.label()
                )),
            };
        }
        let hostname = reverse_dns_lookup(ip).await;
        return ResolvedTarget {
            ip: Some(ip),
            hostname,
            error: None,
        };
    }

    match tokio::net::lookup_host((spec.host.as_str(), 0)).await {
        Ok(addrs) => select_resolved_ip_for_family(&spec.host, addrs, ip_family),
        Err(_) => ResolvedTarget {
            ip: None,
            hostname: None,
            error: Some("DNS resolution failed".to_string()),
        },
    }
}

pub(crate) fn select_resolved_ip_for_family(
    host: &str,
    addrs: impl IntoIterator<Item = SocketAddr>,
    ip_family: IpFamilyPreference,
) -> ResolvedTarget {
    let mut saw_any = false;
    for sa in addrs {
        saw_any = true;
        let ip = sa.ip();
        if ip_family.allows(ip) {
            return ResolvedTarget {
                ip: Some(ip),
                hostname: Some(host.to_string()),
                error: None,
            };
        }
    }
    ResolvedTarget {
        ip: None,
        hostname: None,
        error: Some(if saw_any {
            format!("No {} address found", ip_family.label())
        } else {
            "DNS resolution failed".to_string()
        }),
    }
}

pub(crate) async fn reverse_dns_lookup(ip: IpAddr) -> Option<String> {
    tokio::task::spawn_blocking(move || reverse_dns_blocking(ip))
        .await
        .ok()
        .flatten()
}

/// Lists available local IPv4 addresses across Linux, macOS, and Windows for the Source IPv4 dropdown.
#[must_use]
pub fn list_local_ipv4_addresses() -> Vec<String> {
    let mut out = Vec::new();
    for iface in list_local_interfaces() {
        for ip in iface.ipv4 {
            let s = ip.to_string();
            if !out.contains(&s) {
                out.push(s);
            }
        }
    }
    out
}

/// Lists available local IPv6 addresses across Linux, macOS, and Windows for the Source IPv6 dropdown.
#[must_use]
pub fn list_local_ipv6_addresses() -> Vec<String> {
    let mut out = Vec::new();
    for iface in list_local_interfaces() {
        for ip in iface.ipv6 {
            let s = ip.to_string();
            if !out.contains(&s) {
                out.push(s);
            }
        }
    }
    out
}

/// Lists local network interfaces with OS index, IPv4, and IPv6 addresses across Linux, macOS, and Windows.
#[must_use]
pub fn list_local_interfaces() -> Vec<LocalInterfaceInfo> {
    collect_interfaces()
}

/// Resolves an interface name or numeric index string (`eth0`, `en0`, `12`) to its OS interface index.
#[must_use]
pub fn resolve_interface_index(name: &str) -> Option<u32> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(num) = trimmed.parse::<u32>()
        && num > 0
    {
        return Some(num);
    }
    #[cfg(unix)]
    if let Ok(cstr) = std::ffi::CString::new(trimmed) {
        // SAFETY: `cstr` is NUL-terminated for the duration of `if_nametoindex`.
        let idx = unsafe { libc::if_nametoindex(cstr.as_ptr()) };
        if idx > 0 {
            return Some(idx);
        }
    }
    list_local_interfaces()
        .into_iter()
        .find(|iface| iface.name.eq_ignore_ascii_case(trimmed) && iface.index > 0)
        .map(|iface| iface.index)
}

/// Resolves an IPv6 link-local scope ID from an explicit target `%zone` or fallback interface index.
#[must_use]
pub(crate) fn resolve_scope_id(
    ip: IpAddr,
    scope_zone: Option<&str>,
    fallback_iface_index: Option<u32>,
) -> Option<u32> {
    let IpAddr::V6(v6) = ip else {
        return None;
    };
    if !v6.is_unicast_link_local() {
        return None;
    }
    scope_zone
        .and_then(resolve_interface_index)
        .or(fallback_iface_index)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enumerates_local_interfaces_and_reverse_dns_without_ub() {
        let ifaces = list_local_interfaces();
        assert!(
            !ifaces.is_empty(),
            "expected at least one network interface"
        );
        let addrs = list_local_ipv4_addresses();
        assert!(!addrs.is_empty(), "expected at least loopback IPv4 address");
        let _ = reverse_dns_blocking(IpAddr::V4(Ipv4Addr::LOCALHOST));
    }

    #[test]
    fn filters_resolved_ips_by_family_preference() {
        let mixed = [
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 0),
            SocketAddr::new(
                IpAddr::V6("2606:2800:220:1:248:1893:25c8:1946".parse().unwrap()),
                0,
            ),
        ];
        let v4 = select_resolved_ip_for_family("example.com", mixed, IpFamilyPreference::Ipv4Only);
        assert!(v4.ip.is_some_and(|ip| ip.is_ipv4()));

        let v6 = select_resolved_ip_for_family("example.com", mixed, IpFamilyPreference::Ipv6Only);
        assert!(v6.ip.is_some_and(|ip| ip.is_ipv6()));

        let only_v4 = [mixed[0]];
        let mismatch =
            select_resolved_ip_for_family("example.com", only_v4, IpFamilyPreference::Ipv6Only);
        assert!(mismatch.ip.is_none());
        assert!(
            mismatch
                .error
                .as_deref()
                .is_some_and(|e| e.contains("IPv6"))
        );
    }
}
