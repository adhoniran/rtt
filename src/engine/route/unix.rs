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

//! Unix traceroute probes: unprivileged `IP_RECVERR`/`IPV6_RECVERR` on Linux and DGRAM ICMP / subprocess fallback on macOS.

#[cfg(any(target_os = "macos", test))]
use super::RouteHopRow;
use super::{RouteConfig, RouteProbeSample};
use crate::engine::socket_opts::{apply_interface_index_v4, apply_interface_index_v6};
use socket2::{Domain, Protocol, SockAddr, SockRef, Socket, Type};
use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr, SocketAddrV6};
#[cfg(target_os = "linux")]
use std::net::{Ipv4Addr, Ipv6Addr};
#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd;
use std::time::Instant;
#[cfg(target_os = "linux")]
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;

#[cfg(target_os = "macos")]
use super::RouteEvent;
#[cfg(target_os = "macos")]
use tokio::sync::{mpsc, oneshot};

pub(super) async fn trace_hop_probe(
    target_ip: IpAddr,
    hop: u8,
    probe_idx: u8,
    cfg: &RouteConfig,
) -> RouteProbeSample {
    #[cfg(target_os = "linux")]
    {
        trace_hop_linux_errqueue(target_ip, hop, probe_idx, cfg).await
    }
    #[cfg(not(target_os = "linux"))]
    {
        trace_hop_dgram_icmp(target_ip, hop, probe_idx, cfg).await
    }
}

#[cfg(target_os = "linux")]
async fn trace_hop_linux_errqueue(
    target_ip: IpAddr,
    hop: u8,
    probe_idx: u8,
    cfg: &RouteConfig,
) -> RouteProbeSample {
    let sock = match open_linux_trace_socket(target_ip, hop, probe_idx, cfg) {
        Ok(s) => s,
        Err(err) => return RouteProbeSample::failure(err),
    };
    // SAFETY: `sock` is owned exclusively inside `AsyncFd` and remains open for its lifetime.
    let Ok(async_fd) = (unsafe { AsyncFd::register(sock) }) else {
        return RouteProbeSample::failure("Failed to register AsyncFd");
    };

    let start = Instant::now();
    if let Err(err) = async_fd.get_ref().send(b"RTT-TRACE") {
        if err.kind() == ErrorKind::WouldBlock {
            // Rare on small UDP dgram; continue wait.
        } else {
            return RouteProbeSample::failure(format!("Send failed: {err}"));
        }
    }

    let deadline = tokio::time::Instant::now() + cfg.timeout;
    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return RouteProbeSample::timed_out();
        }
        let wait = tokio::time::timeout(
            deadline - now,
            async_fd.ready(Interest::READABLE | Interest::ERROR),
        )
        .await;
        let Ok(Ok(mut guard)) = wait else {
            return RouteProbeSample::timed_out();
        };

        let rtt_us = (start.elapsed().as_micros() as u64).max(1);
        let fd = async_fd.get_ref().as_raw_fd();
        if let Some(sample) = try_read_linux_errqueue(fd, target_ip, rtt_us) {
            return sample;
        }
        let mut buf = [std::mem::MaybeUninit::uninit(); 256];
        match async_fd.get_ref().recv(&mut buf) {
            Ok(_) => {
                return RouteProbeSample {
                    address: Some(target_ip),
                    hostname: None,
                    rtt_us: Some(rtt_us),
                    timed_out: false,
                    error: None,
                    reached: true,
                };
            }
            Err(err) if err.kind() == ErrorKind::WouldBlock => {
                guard.clear_ready();
            }
            Err(err) if err.kind() == ErrorKind::ConnectionRefused => {
                if let Some(sample) = try_read_linux_errqueue(fd, target_ip, rtt_us) {
                    return sample;
                }
                return RouteProbeSample {
                    address: Some(target_ip),
                    hostname: None,
                    rtt_us: Some(rtt_us),
                    timed_out: false,
                    error: None,
                    reached: true,
                };
            }
            Err(_) => {
                guard.clear_ready();
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn open_linux_trace_socket(
    target_ip: IpAddr,
    hop: u8,
    probe_idx: u8,
    cfg: &RouteConfig,
) -> Result<Socket, String> {
    let domain = match target_ip {
        IpAddr::V4(_) => Domain::IPV4,
        IpAddr::V6(_) => Domain::IPV6,
    };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))
        .map_err(|e| format!("Socket error: {e}"))?;
    sock.set_nonblocking(true)
        .map_err(|e| format!("Nonblocking error: {e}"))?;
    let sref = SockRef::from(&sock);

    let port = 33_434u16
        .saturating_add(u16::from(hop) * 3)
        .saturating_add(u16::from(probe_idx));

    let dest: SockAddr = match target_ip {
        IpAddr::V4(_) => {
            if let Some(idx) = cfg.interface_index {
                apply_interface_index_v4(&sref, Some(idx))
                    .map_err(|e| format!("Interface bind error: {e}"))?;
            }
            if let Some(src4) = cfg.source_ipv4 {
                sock.bind(&SockAddr::from(SocketAddr::new(IpAddr::V4(src4), 0)))
                    .map_err(|e| format!("Source bind error: {e}"))?;
            }
            sock.set_ttl_v4(u32::from(hop))
                .map_err(|e| format!("Set TTL error: {e}"))?;
            set_linux_recverr_v4(&sock)?;
            SockAddr::from(SocketAddr::new(target_ip, port))
        }
        IpAddr::V6(v6) => {
            if let Some(idx) = cfg.interface_index {
                apply_interface_index_v6(&sref, Some(idx))
                    .map_err(|e| format!("Interface bind error: {e}"))?;
            }
            if let Some(src6) = cfg.source_ipv6 {
                let scope = if src6.is_unicast_link_local() {
                    cfg.target_scope_id.or(cfg.interface_index).unwrap_or(0)
                } else {
                    0
                };
                sock.bind(&SockAddr::from(SocketAddrV6::new(src6, 0, 0, scope)))
                    .map_err(|e| format!("Source bind error: {e}"))?;
            }
            sock.set_unicast_hops_v6(u32::from(hop))
                .map_err(|e| format!("Set HopLimit error: {e}"))?;
            set_linux_recverr_v6(&sock)?;
            let scope = if v6.is_unicast_link_local() {
                cfg.target_scope_id.or(cfg.interface_index).unwrap_or(0)
            } else {
                0
            };
            SockAddr::from(SocketAddrV6::new(v6, port, 0, scope))
        }
    };

    sock.connect(&dest)
        .map_err(|e| format!("Connect error: {e}"))?;
    Ok(sock)
}

#[cfg(target_os = "linux")]
fn set_linux_recverr_v4(sock: &Socket) -> Result<(), String> {
    let val: libc::c_int = 1;
    // SAFETY: `sock` owns an open IPv4 UDP fd; `val` matches `c_int` for `IP_RECVERR`.
    let rc = unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::IPPROTO_IP,
            libc::IP_RECVERR,
            (&raw const val).cast::<libc::c_void>(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(format!(
            "IP_RECVERR error: {}",
            std::io::Error::last_os_error()
        ))
    }
}

#[cfg(target_os = "linux")]
fn set_linux_recverr_v6(sock: &Socket) -> Result<(), String> {
    let val: libc::c_int = 1;
    // SAFETY: `sock` owns an open IPv6 UDP fd; `val` matches `c_int` for `IPV6_RECVERR`.
    let rc = unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::IPPROTO_IPV6,
            libc::IPV6_RECVERR,
            (&raw const val).cast::<libc::c_void>(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(format!(
            "IPV6_RECVERR error: {}",
            std::io::Error::last_os_error()
        ))
    }
}

#[cfg(target_os = "linux")]
fn try_read_linux_errqueue(
    fd: libc::c_int,
    target_ip: IpAddr,
    rtt_us: u64,
) -> Option<RouteProbeSample> {
    let mut data_buf = [0u8; 256];
    let mut cbuf = [0u8; 512];
    // SAFETY: `sockaddr_storage` and `msghdr` are C POD structs for which all-zero is valid.
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut iov = libc::iovec {
        iov_base: data_buf.as_mut_ptr().cast::<libc::c_void>(),
        iov_len: data_buf.len(),
    };
    // SAFETY: `msghdr` is zero-initialized before setting stack-owned pointer/length fields.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_name = (&raw mut storage).cast::<libc::c_void>();
    msg.msg_namelen = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    msg.msg_iov = &raw mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf.as_mut_ptr().cast::<libc::c_void>();
    msg.msg_controllen = cbuf.len() as _;

    // SAFETY: `fd` is open and `msg` points exclusively to valid stack buffers for this call.
    let n = unsafe { libc::recvmsg(fd, &raw mut msg, libc::MSG_ERRQUEUE) };
    if n < 0 {
        return None;
    }
    extract_errqueue_sample(&msg, target_ip, rtt_us)
}

#[cfg(target_os = "linux")]
fn extract_errqueue_sample(
    msg: &libc::msghdr,
    target_ip: IpAddr,
    rtt_us: u64,
) -> Option<RouteProbeSample> {
    if (msg.msg_flags & libc::MSG_CTRUNC) != 0 || msg.msg_control.is_null() {
        return None;
    }
    let ctrl_start = msg.msg_control as usize;
    #[allow(clippy::unnecessary_cast)]
    let ctrl_len = msg.msg_controllen as usize;
    let ctrl_end = ctrl_start.saturating_add(ctrl_len);
    let ee_size = std::mem::size_of::<libc::sock_extended_err>();

    // SAFETY: `msg_control` and `msg_controllen` describe a bounded buffer returned by `recvmsg`.
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(msg);
        while !cmsg.is_null() {
            let cmsg_addr = cmsg as usize;
            if cmsg_addr < ctrl_start
                || cmsg_addr.saturating_add(std::mem::size_of::<libc::cmsghdr>()) > ctrl_end
            {
                break;
            }
            let header = std::ptr::read_unaligned(cmsg);
            #[allow(clippy::unnecessary_cast)]
            let cmsg_len = header.cmsg_len as usize;
            let cmsg_end = cmsg_addr.saturating_add(cmsg_len);
            if cmsg_end > ctrl_end {
                break;
            }

            let is_err_cmsg = (header.cmsg_level == libc::SOL_IP
                && header.cmsg_type == libc::IP_RECVERR)
                || (header.cmsg_level == libc::SOL_IPV6 && header.cmsg_type == libc::IPV6_RECVERR);
            let data_ptr = libc::CMSG_DATA(cmsg);
            let data_addr = data_ptr as usize;
            if is_err_cmsg && data_addr.saturating_add(ee_size) <= cmsg_end {
                let ee = std::ptr::read_unaligned(data_ptr.cast::<libc::sock_extended_err>());
                let offender_ptr = libc::SO_EE_OFFENDER(data_ptr.cast::<libc::sock_extended_err>());
                let offender_ip = read_offender_ip(offender_ptr, cmsg_end);
                if let Some(sample) = classify_linux_extended_err(
                    ee.ee_origin,
                    ee.ee_type,
                    ee.ee_code,
                    offender_ip,
                    target_ip,
                    rtt_us,
                ) {
                    return Some(sample);
                }
            }
            cmsg = libc::CMSG_NXTHDR(msg, cmsg);
        }
    }
    None
}

#[cfg(target_os = "linux")]
unsafe fn read_offender_ip(ptr: *const libc::sockaddr, cmsg_end: usize) -> Option<IpAddr> {
    if ptr.is_null() {
        return None;
    }
    let addr = ptr as usize;
    if addr.saturating_add(std::mem::size_of::<libc::sockaddr>()) > cmsg_end {
        return None;
    }
    // SAFETY: bounds verified against `cmsg_end`; `read_unaligned` handles arbitrary packing.
    let sa_family = unsafe { std::ptr::read_unaligned(ptr).sa_family as libc::c_int };
    match sa_family {
        libc::AF_INET
            if addr.saturating_add(std::mem::size_of::<libc::sockaddr_in>()) <= cmsg_end =>
        {
            // SAFETY: remaining bytes fit `sockaddr_in`.
            let sin = unsafe { std::ptr::read_unaligned(ptr.cast::<libc::sockaddr_in>()) };
            let bytes = u32::from_be(sin.sin_addr.s_addr).to_be_bytes();
            Some(IpAddr::V4(Ipv4Addr::from(bytes)))
        }
        libc::AF_INET6
            if addr.saturating_add(std::mem::size_of::<libc::sockaddr_in6>()) <= cmsg_end =>
        {
            // SAFETY: remaining bytes fit `sockaddr_in6`.
            let sin6 = unsafe { std::ptr::read_unaligned(ptr.cast::<libc::sockaddr_in6>()) };
            Some(IpAddr::V6(Ipv6Addr::from(sin6.sin6_addr.s6_addr)))
        }
        _ => None,
    }
}

#[cfg(any(target_os = "linux", test))]
fn classify_linux_extended_err(
    origin: u8,
    ee_type: u8,
    ee_code: u8,
    offender_ip: Option<IpAddr>,
    target_ip: IpAddr,
    rtt_us: u64,
) -> Option<RouteProbeSample> {
    const ORIGIN_ICMP: u8 = 2;
    const ORIGIN_ICMP6: u8 = 3;

    match (origin, ee_type) {
        // ICMPv4 Time Exceeded (11) or ICMPv6 Time Exceeded (3) -> intermediate hop.
        (ORIGIN_ICMP, 11) | (ORIGIN_ICMP6, 3) => Some(RouteProbeSample {
            address: offender_ip,
            hostname: None,
            rtt_us: Some(rtt_us),
            timed_out: false,
            error: None,
            reached: false,
        }),
        // ICMPv4 Dest Unreachable (3) -> Port Unreachable (code 3) reaches final destination.
        (ORIGIN_ICMP, 3) => {
            let reached = ee_code == 3 || offender_ip == Some(target_ip);
            Some(RouteProbeSample {
                address: offender_ip.or(Some(target_ip)),
                hostname: None,
                rtt_us: Some(rtt_us),
                timed_out: false,
                error: (!reached).then(|| format!("ICMP unreach code {ee_code}")),
                reached,
            })
        }
        // ICMPv6 Dest Unreachable (1) -> Port Unreachable (code 4) reaches final destination.
        (ORIGIN_ICMP6, 1) => {
            let reached = ee_code == 4 || offender_ip == Some(target_ip);
            Some(RouteProbeSample {
                address: offender_ip.or(Some(target_ip)),
                hostname: None,
                rtt_us: Some(rtt_us),
                timed_out: false,
                error: (!reached).then(|| format!("ICMPv6 unreach code {ee_code}")),
                reached,
            })
        }
        _ => None,
    }
}

#[cfg(not(target_os = "linux"))]
async fn trace_hop_dgram_icmp(
    target_ip: IpAddr,
    hop: u8,
    probe_idx: u8,
    cfg: &RouteConfig,
) -> RouteProbeSample {
    use crate::engine::icmp::build_icmp_echo_packet;
    let is_v6 = target_ip.is_ipv6();
    let domain = if is_v6 { Domain::IPV6 } else { Domain::IPV4 };
    let proto = if is_v6 {
        Protocol::ICMPV6
    } else {
        Protocol::ICMPV4
    };
    let sock = match Socket::new(domain, Type::DGRAM, Some(proto)) {
        Ok(s) => s,
        Err(err) => return RouteProbeSample::failure(format!("ICMP DGRAM unavailable: {err}")),
    };
    if let Err(err) = sock.set_nonblocking(true) {
        return RouteProbeSample::failure(format!("Nonblocking error: {err}"));
    }
    let sref = SockRef::from(&sock);
    if is_v6 {
        if let Some(idx) = cfg.interface_index {
            let _ = apply_interface_index_v6(&sref, Some(idx));
        }
        let _ = sock.set_unicast_hops_v6(u32::from(hop));
    } else {
        if let Some(idx) = cfg.interface_index {
            let _ = apply_interface_index_v4(&sref, Some(idx));
        }
        let _ = sock.set_ttl_v4(u32::from(hop));
    }

    // SAFETY: `sock` is owned exclusively inside `AsyncFd` and remains open for its lifetime.
    let Ok(async_fd) = (unsafe { AsyncFd::register(sock) }) else {
        return RouteProbeSample::failure("AsyncFd error");
    };
    let ident = (std::process::id() as u16) ^ 0x5254;
    let seq = u16::from(hop) * 16 + u16::from(probe_idx);
    let pkt = build_icmp_echo_packet(is_v6, ident, seq, 32, Some(u64::from(seq)));
    let dest = match target_ip {
        IpAddr::V4(_) => SockAddr::from(SocketAddr::new(target_ip, 0)),
        IpAddr::V6(v6) => {
            let scope = if v6.is_unicast_link_local() {
                cfg.target_scope_id.or(cfg.interface_index).unwrap_or(0)
            } else {
                0
            };
            SockAddr::from(SocketAddrV6::new(v6, 0, 0, scope))
        }
    };

    let start = Instant::now();
    if let Err(err) = async_fd.get_ref().send_to(&pkt, &dest) {
        return RouteProbeSample::failure(format!("Send error: {err}"));
    }

    let deadline = tokio::time::Instant::now() + cfg.timeout;
    let mut buf = [std::mem::MaybeUninit::<u8>::uninit(); 2048];
    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return RouteProbeSample::timed_out();
        }
        let Ok(Ok(mut guard)) = tokio::time::timeout(deadline - now, async_fd.readable()).await
        else {
            return RouteProbeSample::timed_out();
        };
        while let Ok(Ok((n, peer))) = guard.try_io(|inner| inner.get_ref().recv_from(&mut buf)) {
            let n = n.min(buf.len());
            // SAFETY: `recv_from` initializes the first `n` bytes of `buf`, and
            // `MaybeUninit<u8>` has identical layout and alignment to `u8`.
            let packet = unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), n) };
            // SAFETY: `recv_from` initializes `sockaddr_storage` up to `peer.len()`.
            let peer_ip = unsafe {
                let ptr = (&peer as *const SockAddr).cast::<libc::sockaddr_storage>();
                crate::engine::icmp::sockaddr_storage_to_ip(&*ptr, peer.len())
            };
            if let Some(reached) = parse_icmp_trace_packet(is_v6, packet, seq) {
                let rtt_us = (start.elapsed().as_micros() as u64).max(1);
                return RouteProbeSample {
                    address: peer_ip.or(reached.then_some(target_ip)),
                    hostname: None,
                    rtt_us: Some(rtt_us),
                    timed_out: false,
                    error: None,
                    reached,
                };
            }
        }
    }
}

#[cfg(any(not(target_os = "linux"), test))]
fn parse_icmp_trace_packet(is_v6: bool, packet: &[u8], expected_seq: u16) -> Option<bool> {
    if !is_v6 {
        let icmp = if packet.len() >= 20 && (packet[0] >> 4) == 4 {
            let ihl = usize::from(packet[0] & 0x0f) * 4;
            if ihl < 20 || packet.len() < ihl + 8 {
                return None;
            }
            &packet[ihl..]
        } else if packet.len() >= 8 {
            packet
        } else {
            return None;
        };

        if icmp[0] == 0 {
            let seq = u16::from_be_bytes([icmp[6], icmp[7]]);
            return (seq == expected_seq).then_some(true);
        }
        if icmp[0] == 11 && icmp.len() >= 8 + 20 + 8 {
            let inner = &icmp[8..];
            let inner_ihl = usize::from(inner[0] & 0x0f) * 4;
            if inner_ihl >= 20 && inner.len() >= inner_ihl + 8 {
                let q_icmp = &inner[inner_ihl..];
                let seq = u16::from_be_bytes([q_icmp[6], q_icmp[7]]);
                return (q_icmp[0] == 8 && seq == expected_seq).then_some(false);
            }
        }
        return None;
    }

    if packet.len() < 8 {
        return None;
    }
    if packet[0] == 129 {
        let seq = u16::from_be_bytes([packet[6], packet[7]]);
        return (seq == expected_seq).then_some(true);
    }
    if packet[0] == 3 && packet.len() >= 8 + 40 + 8 {
        let q_icmp = &packet[8 + 40..];
        let seq = u16::from_be_bytes([q_icmp[6], q_icmp[7]]);
        return (q_icmp[0] == 128 && seq == expected_seq).then_some(false);
    }
    None
}

#[cfg(target_os = "macos")]
pub(super) async fn maybe_run_macos_subproc_if_restricted(
    target_ip: IpAddr,
    max_hops: u8,
    cfg: &RouteConfig,
    tx: &mpsc::UnboundedSender<RouteEvent>,
    cancel_rx: &mut oneshot::Receiver<()>,
) -> Option<bool> {
    let domain = if target_ip.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let proto = if target_ip.is_ipv6() {
        Protocol::ICMPV6
    } else {
        Protocol::ICMPV4
    };
    match Socket::new(domain, Type::DGRAM, Some(proto)) {
        Ok(_) => None,
        Err(err)
            if matches!(
                err.kind(),
                ErrorKind::PermissionDenied | ErrorKind::Unsupported
            ) =>
        {
            run_macos_traceroute_subproc(target_ip, max_hops, cfg, tx, cancel_rx).await;
            Some(true)
        }
        Err(_) => None,
    }
}

#[cfg(target_os = "macos")]
async fn run_macos_traceroute_subproc(
    target_ip: IpAddr,
    max_hops: u8,
    cfg: &RouteConfig,
    tx: &mpsc::UnboundedSender<RouteEvent>,
    cancel_rx: &mut oneshot::Receiver<()>,
) {
    use tokio::io::{AsyncBufReadExt, BufReader};
    use tokio::process::Command;

    let bin = if target_ip.is_ipv6() {
        "/usr/sbin/traceroute6"
    } else {
        "/usr/sbin/traceroute"
    };
    let wait_secs = cfg.timeout.as_secs().max(1);
    let mut cmd = Command::new(bin);
    cmd.args([
        "-n",
        "-m",
        &max_hops.to_string(),
        "-w",
        &wait_secs.to_string(),
    ]);
    if !cfg.resolve_hostnames {
        cmd.arg("-n");
    }
    cmd.arg(target_ip.to_string())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null());

    let Ok(mut child) = cmd.spawn() else {
        let _ = tx.send(RouteEvent::Failed(format!("Failed to launch {bin}")));
        return;
    };
    let Some(stdout) = child.stdout.take() else {
        let _ = child.kill().await;
        return;
    };
    let mut lines = BufReader::new(stdout).lines();
    let mut reached = false;

    loop {
        tokio::select! {
            _ = &mut *cancel_rx => {
                let _ = child.kill().await;
                let _ = tx.send(RouteEvent::Cancelled);
                return;
            }
            next = lines.next_line() => {
                match next {
                    Ok(Some(line)) => {
                        if let Some(row) = parse_macos_traceroute_line(&line, target_ip) {
                            if row.probes.iter().any(|p| p.reached) {
                                reached = true;
                            }
                            if tx.send(RouteEvent::HopCompleted(Box::new(row))).is_err() {
                                let _ = child.kill().await;
                                return;
                            }
                        }
                    }
                    Ok(None) | Err(_) => break,
                }
            }
        }
    }
    let _ = child.wait().await;
    let _ = tx.send(RouteEvent::Finished { reached });
}

#[cfg(any(target_os = "macos", test))]
fn parse_macos_traceroute_line(line: &str, target_ip: IpAddr) -> Option<RouteHopRow> {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    let hop = tokens.first()?.parse::<u8>().ok()?;
    let mut samples = Vec::with_capacity(3);
    let mut current_ip: Option<IpAddr> = None;
    let mut i = 1usize;

    while i < tokens.len() && samples.len() < 3 {
        let tok = tokens[i];
        if tok == "*" {
            samples.push(RouteProbeSample::timed_out());
            i += 1;
            continue;
        }
        if let Ok(ip) = tok.parse::<IpAddr>() {
            current_ip = Some(ip);
            i += 1;
            continue;
        }
        if let Ok(ms) = tok.parse::<f64>()
            && tokens.get(i + 1).is_some_and(|u| u.starts_with("ms"))
        {
            samples.push(RouteProbeSample {
                address: current_ip,
                hostname: None,
                rtt_us: Some(((ms * 1000.0).round() as u64).max(1)),
                timed_out: false,
                error: None,
                reached: current_ip == Some(target_ip),
            });
            i += 2;
            continue;
        }
        i += 1;
    }

    while samples.len() < 3 {
        samples.push(RouteProbeSample::timed_out());
    }
    Some(RouteHopRow {
        hop,
        probes: [samples.remove(0), samples.remove(0), samples.remove(0)],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_linux_extended_errors_for_icmpv4_and_icmpv6() {
        let router_v4: IpAddr = "10.0.0.1".parse().unwrap();
        let target_v4: IpAddr = "1.1.1.1".parse().unwrap();

        let hop = classify_linux_extended_err(2, 11, 0, Some(router_v4), target_v4, 2400).unwrap();
        assert!(!hop.reached);
        assert_eq!(hop.address, Some(router_v4));
        assert_eq!(hop.rtt_us, Some(2400));

        let done = classify_linux_extended_err(2, 3, 3, Some(target_v4), target_v4, 8900).unwrap();
        assert!(done.reached);
        assert_eq!(done.address, Some(target_v4));

        let router_v6: IpAddr = "2001:db8::1".parse().unwrap();
        let target_v6: IpAddr = "2606:4700:4700::1111".parse().unwrap();
        let hop6 = classify_linux_extended_err(3, 3, 0, Some(router_v6), target_v6, 3100).unwrap();
        assert!(!hop6.reached);
        let done6 = classify_linux_extended_err(3, 1, 4, Some(target_v6), target_v6, 9200).unwrap();
        assert!(done6.reached);
    }

    #[test]
    fn parses_synthetic_icmp_time_exceeded_and_macos_traceroute_lines() {
        // Synthetic ICMPv4 Time Exceeded containing quoted Echo Request seq = 42.
        let mut pkt = vec![0u8; 20 + 8 + 20 + 8];
        pkt[0] = 0x45;
        pkt[20] = 11; // Time Exceeded
        pkt[28] = 0x45;
        pkt[48] = 8; // Original Echo Request
        pkt[54..56].copy_from_slice(&42u16.to_be_bytes());
        assert_eq!(parse_icmp_trace_packet(false, &pkt, 42), Some(false));
        assert_eq!(parse_icmp_trace_packet(false, &pkt, 99), None);

        let target: IpAddr = "1.1.1.1".parse().unwrap();
        let row = parse_macos_traceroute_line(" 3  10.1.0.1  1.25 ms *  1.45 ms", target).unwrap();
        assert_eq!(row.hop, 3);
        assert_eq!(row.probes[0].rtt_us, Some(1250));
        assert!(row.probes[1].timed_out);
        assert_eq!(row.probes[2].rtt_us, Some(1450));
    }
}
