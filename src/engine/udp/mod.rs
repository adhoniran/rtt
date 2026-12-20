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

//! Asynchronous UDP probe engine, 3-layer built-in/template payload catalog, and probe planner.

mod catalog;
mod planner;

pub use catalog::{
    UdpBuiltinPresetInfo, UdpTemplateCategory, UdpTemplateSpec, builtin_presets,
    silent_port_warning, template_library,
};
pub use planner::{CompiledUdpConfig, DynamicPresetKind, UdpProbePlan};

use crate::engine::icmp::IcmpOutcome;
use crate::engine::socket_opts::{
    apply_dont_fragment_v4, apply_dont_fragment_v6, apply_interface_index_v4,
    apply_interface_index_v6,
};
use socket2::{Domain, Protocol, SockAddr, SockRef, Socket, Type};
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::time::{Duration, Instant};

/// Parameters controlling a single asynchronous connected UDP probe.
#[derive(Debug, Clone)]
pub struct UdpRequestConfig {
    /// Probe response timeout duration.
    pub timeout: Duration,
    /// Optional IPv4 TTL or IPv6 Hop Limit.
    pub ttl: Option<u8>,
    /// Optional Don't Fragment / PMTUD flag (`IP_MTU_DISCOVER` / `IP_DONTFRAGMENT`).
    pub dont_fragment: bool,
    /// Optional local IPv4 source address.
    pub source_ipv4: Option<Ipv4Addr>,
    /// Optional local IPv6 source address.
    pub source_ipv6: Option<Ipv6Addr>,
    /// Optional OS interface index resolved from `source_interface`.
    pub interface_index: Option<u32>,
    /// Optional IPv6 link-local scope ID (`%zone` or interface index).
    pub target_scope_id: Option<u32>,
}

/// Executes an async connected UDP probe and returns reachability and round-trip latency.
pub async fn udp_ping(
    target: IpAddr,
    port: u16,
    payload: &[u8],
    cfg: &UdpRequestConfig,
) -> IcmpOutcome {
    let socket = match create_and_configure_udp_socket(target, cfg) {
        Ok(sock) => sock,
        Err(err) => return IcmpOutcome::failure(err),
    };

    let dest = match target {
        IpAddr::V4(_) => SocketAddr::new(target, port),
        IpAddr::V6(v6) => {
            let scope = if v6.is_unicast_link_local() {
                cfg.target_scope_id.or(cfg.interface_index).unwrap_or(0)
            } else {
                0
            };
            SocketAddr::V6(SocketAddrV6::new(v6, port, 0, scope))
        }
    };

    if let Err(err) = socket.connect(dest).await {
        return IcmpOutcome::failure(format!("UDP:{port} {err}"));
    }

    let start = Instant::now();
    if let Err(err) = socket.send(payload).await {
        return IcmpOutcome::failure(format!("UDP:{port} Send error: {err}"));
    }

    let mut recv_buf = [0u8; 4096];
    match tokio::time::timeout(cfg.timeout, socket.recv(&mut recv_buf)).await {
        Ok(Ok(len)) => {
            let us = (start.elapsed().as_micros() as u64).max(1);
            IcmpOutcome {
                succeeded: true,
                status_text: format!("Responded ({len}B)"),
                rtt_us: Some(us),
                ttl: None,
                reply_ip: Some(target),
            }
        }
        Ok(Err(err)) => classify_udp_recv_error(port, &err),
        Err(_) => IcmpOutcome::timed_out(),
    }
}

fn classify_udp_recv_error(port: u16, err: &std::io::Error) -> IcmpOutcome {
    match err.kind() {
        // Unix raises `ECONNREFUSED` and Windows WinSock raises `WSAECONNRESET` (10054)
        // when a connected UDP socket receives ICMP Port Unreachable.
        ErrorKind::ConnectionRefused | ErrorKind::ConnectionReset => {
            IcmpOutcome::failure("Port unreachable (ICMP)")
        }
        _ => IcmpOutcome::failure(format!("UDP:{port} {err}")),
    }
}

fn create_and_configure_udp_socket(
    target: IpAddr,
    cfg: &UdpRequestConfig,
) -> Result<tokio::net::UdpSocket, String> {
    let domain = match target {
        IpAddr::V4(_) => Domain::IPV4,
        IpAddr::V6(_) => Domain::IPV6,
    };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))
        .map_err(|e| format!("UDP socket error: {e}"))?;
    sock.set_nonblocking(true)
        .map_err(|e| format!("UDP nonblocking error: {e}"))?;

    let sref = SockRef::from(&sock);
    apply_udp_socket_options(&sock, &sref, target, cfg)
        .map_err(|e| format!("Bind/socket config error: {e}"))?;

    let std_sock: std::net::UdpSocket = sock.into();
    tokio::net::UdpSocket::from_std(std_sock).map_err(|e| format!("UDP Tokio registration: {e}"))
}

fn apply_udp_socket_options(
    sock: &Socket,
    sref: &SockRef<'_>,
    target: IpAddr,
    cfg: &UdpRequestConfig,
) -> std::io::Result<()> {
    match target {
        IpAddr::V4(_) => {
            if let Some(ttl) = cfg.ttl {
                let _ = sock.set_ttl_v4(u32::from(ttl));
            }
            if cfg.dont_fragment {
                apply_dont_fragment_v4(sref);
            }
            if let Some(idx) = cfg.interface_index {
                apply_interface_index_v4(sref, Some(idx))?;
            }
            if let Some(src4) = cfg.source_ipv4 {
                sock.bind(&SockAddr::from(SocketAddr::new(IpAddr::V4(src4), 0)))?;
            }
        }
        IpAddr::V6(v6) => {
            if let Some(hops) = cfg.ttl {
                let _ = sock.set_unicast_hops_v6(u32::from(hops));
            }
            if cfg.dont_fragment {
                apply_dont_fragment_v6(sref);
            }
            if let Some(idx) = cfg.interface_index {
                apply_interface_index_v6(sref, Some(idx))?;
            }
            if let Some(src6) = cfg.source_ipv6 {
                let scope = if v6.is_unicast_link_local() && src6.is_unicast_link_local() {
                    cfg.target_scope_id.or(cfg.interface_index).unwrap_or(0)
                } else {
                    0
                };
                sock.bind(&SockAddr::from(SocketAddrV6::new(src6, 0, 0, scope)))?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::planner::resolve_builtin_preset;
    use super::*;
    use crate::config::AppConfig;
    use crate::model::{
        IpFamilyPreference, ProtocolKind, TargetSpec, UdpPayloadEncoding, UdpPayloadProfile,
        UdpTargetPayloadRef, decode_udp_payload,
    };
    use tokio::net::UdpSocket;

    fn sample_udp_spec(port: u16, inline: Option<UdpTargetPayloadRef>) -> TargetSpec {
        TargetSpec {
            order: 1,
            raw_input: format!("udp://127.0.0.1:{port}"),
            host: "127.0.0.1".into(),
            initial_ip: Some("127.0.0.1".parse().unwrap()),
            scope_zone: None,
            protocol: ProtocolKind::Udp(port),
            udp_payload_spec: inline,
            description: String::new(),
            group: None,
        }
    }

    #[test]
    fn validates_all_builtin_presets_and_templates_decode_cleanly() {
        for preset in builtin_presets() {
            let decoded =
                decode_udp_payload(preset.encoding, preset.raw_data, preset.min_pad_bytes)
                    .expect("built-in preset should decode");
            assert!(
                !decoded.is_empty(),
                "preset {} must be non-empty",
                preset.id
            );
        }
        for tpl in template_library() {
            let decoded = decode_udp_payload(tpl.encoding, tpl.raw_data, tpl.min_pad_bytes)
                .expect("template preset should decode");
            assert!(!decoded.is_empty(), "template {} must be non-empty", tpl.id);
        }

        // Dynamic QUIC 443 and 853 must meet RFC 9000 1200-byte minimum with GREASE version.
        let quic = resolve_builtin_preset(443)
            .expect("443 preset")
            .materialize_bytes()
            .into_owned();
        assert_eq!(quic.len(), 1200);
        assert_eq!(&quic[..5], &[0xc0, 0x0a, 0x0a, 0x0a, 0x0a]);

        // SNMPv3 Discovery must keep Reportable bit (0x04) in msgFlags at byte index 18.
        let snmp = resolve_builtin_preset(161)
            .expect("161 preset")
            .materialize_bytes()
            .into_owned();
        assert_eq!(snmp.len(), 60);
        assert_eq!(snmp[18], 0x04);

        // Layer C silent ports advisory check.
        assert!(silent_port_warning(514).is_some());
        assert!(silent_port_warning(51820).is_some());
        assert!(silent_port_warning(53).is_none());
    }

    #[test]
    fn resolves_five_layer_udp_payload_precedence() {
        let mut cfg = AppConfig::default();
        cfg.ping.buffer_size = 40;
        cfg.ping.udp_custom_payload = r"text:GLOBAL\n".to_string();
        cfg.udp_payloads = vec![
            UdpPayloadProfile {
                name: "dns_override".into(),
                port: Some(53),
                encoding: UdpPayloadEncoding::Hex,
                raw_data: "aa bb cc".into(),
                min_pad_bytes: None,
                description: String::new(),
            },
            UdpPayloadProfile {
                name: "custom_only".into(),
                port: None,
                encoding: UdpPayloadEncoding::Text,
                raw_data: "BYNAME".into(),
                min_pad_bytes: None,
                description: String::new(),
            },
        ];

        let (compiled, warnings) = CompiledUdpConfig::from_app_config(&cfg);
        assert!(warnings.is_empty());

        // 1. Inline beats profile & built-in.
        let spec_inline = sample_udp_spec(53, Some(UdpTargetPayloadRef::InlineHex("de ad".into())));
        assert_eq!(
            compiled
                .resolve_target_plan(&spec_inline, 53)
                .unwrap()
                .materialize_bytes()
                .as_ref(),
            &[0xde, 0xad]
        );

        // 2. Named @profile beats port override/built-in.
        let spec_named = sample_udp_spec(
            53,
            Some(UdpTargetPayloadRef::NamedProfile("custom_only".into())),
        );
        assert_eq!(
            compiled
                .resolve_target_plan(&spec_named, 53)
                .unwrap()
                .materialize_bytes()
                .as_ref(),
            b"BYNAME"
        );

        // 2b. Port-bound profile beats Layer A built-in (port 53).
        let spec_port_override = sample_udp_spec(53, None);
        assert_eq!(
            compiled
                .resolve_target_plan(&spec_port_override, 53)
                .unwrap()
                .materialize_bytes()
                .as_ref(),
            &[0xaa, 0xbb, 0xcc]
        );

        // 3. Built-in beats global UdpCustomPayload (port 123).
        let spec_builtin = sample_udp_spec(123, None);
        let ntp = compiled
            .resolve_target_plan(&spec_builtin, 123)
            .unwrap()
            .materialize_bytes()
            .into_owned();
        assert_eq!(ntp.len(), 48);
        assert_eq!(ntp[0], 0x1b);

        // 4. Global UdpCustomPayload beats generic buffer_size on unknown port 9999.
        let spec_global = sample_udp_spec(9999, None);
        assert_eq!(
            compiled
                .resolve_target_plan(&spec_global, 9999)
                .unwrap()
                .materialize_bytes()
                .as_ref(),
            b"GLOBAL\n"
        );

        // 5. Generic buffer_size used when global UdpCustomPayload is empty.
        cfg.ping.udp_custom_payload.clear();
        let (compiled_no_global, _) = CompiledUdpConfig::from_app_config(&cfg);
        assert_eq!(
            compiled_no_global
                .resolve_target_plan(&spec_global, 9999)
                .unwrap()
                .materialize_bytes()
                .len(),
            40
        );

        // Unknown @profile yields explicit error.
        let spec_missing = sample_udp_spec(
            9999,
            Some(UdpTargetPayloadRef::NamedProfile("missing".into())),
        );
        assert!(compiled.resolve_target_plan(&spec_missing, 9999).is_err());
        let _ = IpFamilyPreference::Auto;
    }

    #[tokio::test]
    async fn udp_ping_loopback_handles_reply_and_closed_port() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let open_port = server.local_addr().unwrap().port();
        let srv_task = tokio::spawn(async move {
            let mut buf = [0u8; 256];
            if let Ok((len, peer)) = server.recv_from(&mut buf).await {
                let _ = server.send_to(&buf[..len], peer).await;
            }
        });

        let cfg = UdpRequestConfig {
            timeout: Duration::from_millis(800),
            ttl: None,
            dont_fragment: false,
            source_ipv4: None,
            source_ipv6: None,
            interface_index: None,
            target_scope_id: None,
        };
        let ip: IpAddr = "127.0.0.1".parse().unwrap();

        let ok = udp_ping(ip, open_port, b"rtt-probe", &cfg).await;
        assert!(ok.succeeded);
        assert_eq!(ok.status_text, "Responded (9B)");
        assert!(ok.rtt_us.is_some());
        srv_task.abort();

        // Bind-and-drop ephemeral socket to probe an unreachable loopback UDP port quickly.
        let closed_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let closed_port = closed_sock.local_addr().unwrap().port();
        drop(closed_sock);

        let closed = udp_ping(ip, closed_port, b"rtt-probe", &cfg).await;
        assert!(!closed.succeeded);
        assert!(
            closed.status_text.contains("unreachable")
                || closed.status_text.contains("Timed out")
                || closed.status_text.contains("refused"),
            "unexpected closed-port UDP status: {}",
            closed.status_text
        );
    }

    #[test]
    fn udp_recv_error_classifier_maps_refused_and_win32_reset_to_port_unreachable() {
        for kind in [ErrorKind::ConnectionRefused, ErrorKind::ConnectionReset] {
            let err = std::io::Error::new(kind, "icmp port unreachable");
            let outcome = classify_udp_recv_error(5353, &err);
            assert!(!outcome.succeeded);
            assert_eq!(outcome.status_text, "Port unreachable (ICMP)");
        }
        let other = std::io::Error::new(ErrorKind::PermissionDenied, "denied");
        let outcome = classify_udp_recv_error(5353, &other);
        assert!(!outcome.succeeded);
        assert!(outcome.status_text.starts_with("UDP:5353 "));
    }
}
