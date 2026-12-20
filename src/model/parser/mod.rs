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

//! Multiline target list parser for hostnames, IPs, URI schemes (`icmp://`, `tcp://`, `udp://`), CIDRs, and groups.

mod cidr;
mod uri;

use crate::model::{PingOptions, ProtocolKind, TargetSpec, UdpTargetPayloadRef};
use cidr::{expand_cidr, try_parse_ipv4_range};
use ipnet::IpNet;
use std::net::{IpAddr, Ipv6Addr};
use uri::{TargetScheme, split_protocol_endpoint};

pub(super) type ExpandedTarget = (
    String,
    Option<IpAddr>,
    Option<String>,
    ProtocolKind,
    Option<UdpTargetPayloadRef>,
);

/// Parses the multiline host list configured in `PingOptions` or loaded from a file.
///
/// Supports:
/// - Plain hostnames (`www.nirsoft.net`)
/// - IPv4 / IPv6 literals (`1.1.1.1`, `::1`, `fe80::1%eth0`)
/// - Explicit ICMP (`icmp://1.1.1.1`, `icmp://1.1.1.1:80`, `1.1.1.1/icmp`, `icmp://192.168.1.0/24`)
/// - TCP pings (`host:port`, `192.168.0.10:80`, `[2606:4700:4700::1111]:443`, `tcp://IP:Port`, `IP:Port/tcp`)
/// - UDP pings (`udp://host:port`, `host:port/udp`, `[::1]:5060/udp`, `@profile`, `#hex:...`, `#text:...`)
/// - IPv4 ranges (`192.168.0.10-192.168.0.20` or `192.168.0.10-20`)
/// - CIDR ranges (`192.168.0.0/24`) honoring `skip_first_cidr` and `skip_last_cidr`
/// - `Use IP-Host Description format`: `#` comments, `Group: <Name>` headers, `<target> <description>`
#[must_use]
pub fn parse_targets(opts: &PingOptions) -> Vec<TargetSpec> {
    parse_targets_text(
        &opts.hosts_text,
        opts.ip_host_desc_format,
        opts.skip_first_cidr,
        opts.skip_last_cidr,
    )
}

/// Splits an IPv6 literal with optional `%zone` suffix (`fe80::1%eth0` -> `("fe80::1", Some("eth0"))`).
#[must_use]
pub fn split_ipv6_zone(host: &str) -> (&str, Option<&str>) {
    if let Some((ip_part, zone_part)) = host.split_once('%') {
        let zone = zone_part.trim();
        if !zone.is_empty() && ip_part.parse::<Ipv6Addr>().is_ok() {
            return (ip_part, Some(zone));
        }
    }
    (host, None)
}

/// Parses raw host-list text into expanded `TargetSpec` entries.
#[must_use]
pub fn parse_targets_text(
    input: &str,
    ip_host_desc_format: bool,
    skip_first_cidr: bool,
    skip_last_cidr: bool,
) -> Vec<TargetSpec> {
    let mut specs = Vec::new();
    let mut current_group: Option<String> = None;
    let mut next_order = 1usize;

    for raw_line in input.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        if ip_host_desc_format && let Some(rest) = strip_group_prefix(line) {
            let name = rest.trim();
            current_group = if name.is_empty() {
                None
            } else {
                Some(name.to_string())
            };
            continue;
        }

        let (target_token, description) = if ip_host_desc_format {
            split_first_whitespace(line)
        } else {
            (line, "")
        };

        if target_token.is_empty() {
            continue;
        }

        let expanded = expand_target_token(target_token, skip_first_cidr, skip_last_cidr);
        for (host, initial_ip, scope_zone, protocol, udp_payload_spec) in expanded {
            specs.push(TargetSpec {
                order: next_order,
                raw_input: target_token.to_string(),
                host,
                initial_ip,
                scope_zone,
                protocol,
                udp_payload_spec,
                description: description.to_string(),
                group: current_group.clone(),
            });
            next_order += 1;
        }
    }

    specs
}

/// Splits `[IPv6]:port`, `IPv4:port`, or `hostname:port` without misparsing bare IPv6 addresses.
#[must_use]
pub fn split_target_and_port(token: &str) -> (&str, Option<u16>) {
    let trimmed = token.trim();
    if let Some(rest) = trimmed.strip_prefix('[')
        && let Some(close_idx) = rest.find(']')
    {
        let host = &rest[..close_idx];
        let after = &rest[close_idx + 1..];
        if let Some(port_str) = after.strip_prefix(':')
            && let Ok(port) = port_str.parse::<u16>()
            && port > 0
        {
            return (host, Some(port));
        }
        return (host, None);
    }

    if trimmed.matches(':').count() >= 2 {
        return (trimmed, None);
    }

    if let Some(colon_idx) = trimmed.rfind(':') {
        let host = &trimmed[..colon_idx];
        let port_str = &trimmed[colon_idx + 1..];
        if !host.is_empty()
            && let Ok(port) = port_str.parse::<u16>()
            && port > 0
        {
            return (host, Some(port));
        }
    }

    (trimmed, None)
}

fn strip_group_prefix(line: &str) -> Option<&str> {
    if line
        .get(..6)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("group:"))
    {
        line.get(6..)
    } else {
        None
    }
}

fn split_first_whitespace(line: &str) -> (&str, &str) {
    match line.find(char::is_whitespace) {
        Some(idx) => {
            let token = &line[..idx];
            let desc = line[idx..].trim();
            (token, desc)
        }
        None => (line, ""),
    }
}

fn expand_target_token(
    token: &str,
    skip_first_cidr: bool,
    skip_last_cidr: bool,
) -> Vec<ExpandedTarget> {
    let (endpoint, scheme, udp_payload_spec) = split_protocol_endpoint(token);
    let (base_token, port_opt) = split_target_and_port(endpoint);
    let (host_no_zone, zone_opt) = split_ipv6_zone(base_token);

    if matches!(scheme, TargetScheme::Default | TargetScheme::Icmp)
        && port_opt.is_none()
        && zone_opt.is_none()
    {
        if let Ok(net) = host_no_zone.parse::<IpNet>() {
            return expand_cidr(net, skip_first_cidr, skip_last_cidr);
        }
        if let Some(range_ips) = try_parse_ipv4_range(host_no_zone) {
            return range_ips
                .into_iter()
                .map(|ip| {
                    (
                        ip.to_string(),
                        Some(IpAddr::V4(ip)),
                        None,
                        ProtocolKind::Icmp,
                        None,
                    )
                })
                .collect();
        }
    }

    let (protocol, final_udp_spec) = match (scheme, port_opt) {
        (TargetScheme::Udp, Some(p)) => (ProtocolKind::Udp(p), udp_payload_spec),
        (TargetScheme::Tcp | TargetScheme::Default, Some(p)) => (ProtocolKind::Tcp(p), None),
        (TargetScheme::Icmp | TargetScheme::Default, None) | (TargetScheme::Icmp, Some(_)) => {
            (ProtocolKind::Icmp, None)
        }
        (TargetScheme::Tcp | TargetScheme::Udp, None) => (ProtocolKind::Icmp, None),
    };
    let initial_ip = host_no_zone.parse::<IpAddr>().ok();
    vec![(
        host_no_zone.to_string(),
        initial_ip,
        zone_opt.map(ToOwned::to_owned),
        protocol,
        final_udp_spec,
    )]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ip_host_desc_groups_comments_and_tcp_ports() {
        let input = "\
# Commented line
Group: Core Servers
192.168.1.10 Web Primary
192.168.1.11:443 HTTPS Portal
[2001:db8::1]:8080 IPv6 API
2001:db8::2 Bare IPv6
";
        let specs = parse_targets_text(input, true, true, true);
        assert_eq!(specs.len(), 4);
        assert_eq!(specs[0].group.as_deref(), Some("Core Servers"));
        assert_eq!(specs[0].host, "192.168.1.10");
        assert_eq!(specs[0].description, "Web Primary");
        assert_eq!(specs[0].protocol, ProtocolKind::Icmp);

        assert_eq!(specs[1].host, "192.168.1.11");
        assert_eq!(specs[1].protocol, ProtocolKind::Tcp(443));
        assert_eq!(specs[1].description, "HTTPS Portal");

        assert_eq!(specs[2].host, "2001:db8::1");
        assert_eq!(specs[2].protocol, ProtocolKind::Tcp(8080));

        assert_eq!(specs[3].host, "2001:db8::2");
        assert_eq!(specs[3].protocol, ProtocolKind::Icmp);
    }

    #[test]
    fn expands_cidr_and_ipv4_ranges() {
        let specs = parse_targets_text("192.168.10.0/30\n10.0.0.1-10.0.0.3", false, true, true);
        let hosts: Vec<_> = specs.iter().map(|s| s.host.as_str()).collect();
        assert_eq!(
            hosts,
            vec![
                "192.168.10.1",
                "192.168.10.2",
                "10.0.0.1",
                "10.0.0.2",
                "10.0.0.3"
            ]
        );
    }

    #[test]
    fn handles_multibyte_utf8_lines_without_panicking() {
        let specs = parse_targets_text(
            "abcdeé.example.com Node\nGroup: São Paulo\n1.1.1.1 Edge é\n",
            true,
            true,
            true,
        );
        assert_eq!(specs.len(), 2);
        assert_eq!(specs[0].host, "abcdeé.example.com");
        assert_eq!(specs[1].group.as_deref(), Some("São Paulo"));
    }

    #[test]
    fn extracts_ipv6_link_local_scope_zones_with_and_without_ports() {
        let specs = parse_targets_text(
            "fe80::1%eth0 LinkLocalIcmp\n[fe80::2%en0]:443 LinkLocalTcp\n",
            true,
            true,
            true,
        );
        assert_eq!(specs.len(), 2);
        assert_eq!(specs[0].host, "fe80::1");
        assert_eq!(specs[0].initial_ip, Some("fe80::1".parse().unwrap()));
        assert_eq!(specs[0].scope_zone.as_deref(), Some("eth0"));
        assert_eq!(specs[0].protocol, ProtocolKind::Icmp);

        assert_eq!(specs[1].host, "fe80::2");
        assert_eq!(specs[1].initial_ip, Some("fe80::2".parse().unwrap()));
        assert_eq!(specs[1].scope_zone.as_deref(), Some("en0"));
        assert_eq!(specs[1].protocol, ProtocolKind::Tcp(443));
    }

    #[test]
    fn parses_udp_endpoints_profiles_inline_payloads_and_preserves_descriptions() {
        let input = "\
udp://1.1.1.1:53 Cloudflare DNS UDP
udp://[2001:4860:4860::8888]:53 Google IPv6 UDP
10.0.0.5:5060/udp@corp_sip Proxy SIP Matriz
[fe80::1%eth0]:5353/udp#hex:00000001 Local mDNS Probe
udp://127.0.0.1:9000#text:PING%20check\\n Custom Inline Text
1.1.1.1:53 Cloudflare DNS TCP
";
        let specs = parse_targets_text(input, true, true, true);
        assert_eq!(specs.len(), 6);

        assert_eq!(specs[0].host, "1.1.1.1");
        assert_eq!(specs[0].protocol, ProtocolKind::Udp(53));
        assert_eq!(specs[0].udp_payload_spec, None);
        assert_eq!(specs[0].description, "Cloudflare DNS UDP");

        assert_eq!(specs[1].host, "2001:4860:4860::8888");
        assert_eq!(specs[1].protocol, ProtocolKind::Udp(53));
        assert_eq!(specs[1].description, "Google IPv6 UDP");

        assert_eq!(specs[2].host, "10.0.0.5");
        assert_eq!(specs[2].protocol, ProtocolKind::Udp(5060));
        assert_eq!(
            specs[2].udp_payload_spec,
            Some(UdpTargetPayloadRef::NamedProfile("corp_sip".to_string()))
        );
        assert_eq!(specs[2].description, "Proxy SIP Matriz");

        assert_eq!(specs[3].host, "fe80::1");
        assert_eq!(specs[3].scope_zone.as_deref(), Some("eth0"));
        assert_eq!(specs[3].protocol, ProtocolKind::Udp(5353));
        assert_eq!(
            specs[3].udp_payload_spec,
            Some(UdpTargetPayloadRef::InlineHex("00000001".to_string()))
        );
        assert_eq!(specs[3].description, "Local mDNS Probe");

        assert_eq!(specs[4].host, "127.0.0.1");
        assert_eq!(specs[4].protocol, ProtocolKind::Udp(9000));
        assert_eq!(
            specs[4].udp_payload_spec,
            Some(UdpTargetPayloadRef::InlineText(
                r"PING\x20check\n".to_string()
            ))
        );
        assert_eq!(specs[4].description, "Custom Inline Text");

        assert_eq!(specs[5].host, "1.1.1.1");
        assert_eq!(specs[5].protocol, ProtocolKind::Tcp(53));
        assert_eq!(specs[5].udp_payload_spec, None);
    }

    #[test]
    fn parses_tcp_and_icmp_uri_schemes_and_suffixes_preserving_defaults() {
        let input = "\
1.1.1.1 Bare IP defaults to ICMP
1.1.1.1:443 Bare IP:Port defaults to TCP
tcp://8.8.8.8:443 Explicit TCP scheme
tcp://[2001:db8::1%eth0]:8443 Explicit IPv6 TCP with zone
8.8.4.4:8080/tcp Explicit TCP suffix
icmp://9.9.9.9 Explicit ICMP scheme
icmp://9.9.9.9:80 Explicit ICMP with port ignored
[fe80::1%eth0]:443/icmp Explicit IPv6 ICMP suffix
icmp://10.0.0.0/30 Explicit ICMP CIDR
";
        let specs = parse_targets_text(input, true, true, true);
        assert_eq!(specs.len(), 10);

        assert_eq!(specs[0].protocol, ProtocolKind::Icmp);
        assert_eq!(specs[1].protocol, ProtocolKind::Tcp(443));

        assert_eq!(specs[2].host, "8.8.8.8");
        assert_eq!(specs[2].protocol, ProtocolKind::Tcp(443));
        assert_eq!(specs[2].description, "Explicit TCP scheme");

        assert_eq!(specs[3].host, "2001:db8::1");
        assert_eq!(specs[3].scope_zone.as_deref(), Some("eth0"));
        assert_eq!(specs[3].protocol, ProtocolKind::Tcp(8443));

        assert_eq!(specs[4].host, "8.8.4.4");
        assert_eq!(specs[4].protocol, ProtocolKind::Tcp(8080));

        assert_eq!(specs[5].host, "9.9.9.9");
        assert_eq!(specs[5].protocol, ProtocolKind::Icmp);

        assert_eq!(specs[6].host, "9.9.9.9");
        assert_eq!(specs[6].initial_ip, Some("9.9.9.9".parse().unwrap()));
        assert_eq!(specs[6].protocol, ProtocolKind::Icmp);

        assert_eq!(specs[7].host, "fe80::1");
        assert_eq!(specs[7].scope_zone.as_deref(), Some("eth0"));
        assert_eq!(specs[7].protocol, ProtocolKind::Icmp);

        assert_eq!(specs[8].host, "10.0.0.1");
        assert_eq!(specs[8].protocol, ProtocolKind::Icmp);
        assert_eq!(specs[9].host, "10.0.0.2");
        assert_eq!(specs[9].protocol, ProtocolKind::Icmp);
    }
}
