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

use crate::engine::icmp::IcmpOutcome;
use crate::engine::socket_opts::{
    apply_dont_fragment_v4, apply_dont_fragment_v6, apply_interface_index_v4,
    apply_interface_index_v6,
};
use socket2::SockRef;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::time::{Duration, Instant};
use tokio::net::TcpSocket;

/// Parameters controlling a single TCP connect probe (and optional Phase 5 PMTUD / payload).
#[derive(Debug, Clone)]
pub struct TcpRequestConfig {
    /// Connect timeout duration.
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
    /// Optional raw UTF-8 payload written after TCP connect completes.
    pub tcp_payload: Option<String>,
}

/// Executes an async TCP handshake ping (`SYN -> SYN-ACK`), optionally writing `tcp_payload`.
pub async fn tcp_ping(target: IpAddr, port: u16, cfg: &TcpRequestConfig) -> IcmpOutcome {
    let socket = match create_tcp_socket(target) {
        Ok(s) => s,
        Err(e) => return IcmpOutcome::failure(format!("TCP socket error: {e}")),
    };

    if let Err(e) = configure_tcp_socket(&socket, target, cfg) {
        return IcmpOutcome::failure(format!("Bind/socket config error: {e}"));
    }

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

    let start = Instant::now();
    match tokio::time::timeout(cfg.timeout, socket.connect(dest)).await {
        Ok(Ok(mut stream)) => {
            if let Some(payload) = cfg.tcp_payload.as_deref()
                && !payload.is_empty()
            {
                use tokio::io::AsyncWriteExt;
                let write_res =
                    tokio::time::timeout(cfg.timeout, stream.write_all(payload.as_bytes())).await;
                let us = start.elapsed().as_micros() as u64;
                return match write_res {
                    Ok(Ok(())) => IcmpOutcome {
                        succeeded: true,
                        status_text: format!("TCP:{port} Connected (payload sent)"),
                        rtt_us: Some(us.max(1)),
                        ttl: None,
                        reply_ip: Some(target),
                    },
                    _ => IcmpOutcome::failure(format!("TCP:{port} Payload write failed")),
                };
            }
            let us = start.elapsed().as_micros() as u64;
            IcmpOutcome {
                succeeded: true,
                status_text: format!("TCP:{port} Succeeded"),
                rtt_us: Some(us.max(1)),
                ttl: None,
                reply_ip: Some(target),
            }
        }
        Ok(Err(err)) => IcmpOutcome::failure(format!("TCP:{port} {err}")),
        Err(_) => IcmpOutcome::failure(format!("TCP:{port} Timed out")),
    }
}

fn create_tcp_socket(target: IpAddr) -> std::io::Result<TcpSocket> {
    match target {
        IpAddr::V4(_) => TcpSocket::new_v4(),
        IpAddr::V6(_) => TcpSocket::new_v6(),
    }
}

fn configure_tcp_socket(
    socket: &TcpSocket,
    target: IpAddr,
    cfg: &TcpRequestConfig,
) -> std::io::Result<()> {
    let sref = SockRef::from(socket);
    match target {
        IpAddr::V4(_) => {
            if let Some(src) = cfg.source_ipv4 {
                socket.bind(SocketAddr::new(IpAddr::V4(src), 0))?;
            }
            apply_interface_index_v4(&sref, cfg.interface_index)?;
            if let Some(hops) = cfg.ttl
                && let Err(err) = sref.set_ttl_v4(hops as u32)
            {
                tracing::debug!(ttl = hops, error = %err, "Failed to set IP_TTL on TCP IPv4 socket");
            }
            if cfg.dont_fragment {
                apply_dont_fragment_v4(&sref);
            }
        }
        IpAddr::V6(_) => {
            if let Some(src6) = cfg.source_ipv6 {
                let scope = if src6.is_unicast_link_local() {
                    cfg.target_scope_id.or(cfg.interface_index).unwrap_or(0)
                } else {
                    0
                };
                socket.bind(SocketAddr::V6(SocketAddrV6::new(src6, 0, 0, scope)))?;
            }
            apply_interface_index_v6(&sref, cfg.interface_index)?;
            if let Some(hops) = cfg.ttl
                && let Err(err) = sref.set_unicast_hops_v6(hops as u32)
            {
                tracing::debug!(ttl = hops, error = %err, "Failed to set IPV6_UNICAST_HOPS on TCP IPv6 socket");
            }
            if cfg.dont_fragment {
                apply_dont_fragment_v6(&sref);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn tcp_ping_supports_dont_fragment_and_optional_payload() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = [0u8; 32];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                return buf[..n].to_vec();
            }
            Vec::new()
        });

        let cfg = TcpRequestConfig {
            timeout: Duration::from_millis(800),
            ttl: Some(64),
            dont_fragment: true,
            source_ipv4: None,
            source_ipv6: None,
            interface_index: None,
            target_scope_id: None,
            tcp_payload: Some("PING-TCP\r\n".to_string()),
        };

        let out = tcp_ping(IpAddr::V4(Ipv4Addr::LOCALHOST), port, &cfg).await;
        assert!(out.succeeded);
        assert_eq!(
            out.status_text,
            format!("TCP:{port} Connected (payload sent)")
        );
        let received = srv.await.unwrap();
        assert_eq!(received, b"PING-TCP\r\n");
    }
}
