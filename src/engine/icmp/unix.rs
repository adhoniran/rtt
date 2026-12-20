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

//! Unix multiplexed ICMP implementation using `AsyncFd` and system `ping` subprocess fallback.

use super::packet::{build_icmp_echo_packet, parse_echo_reply};
use super::{IcmpOutcome, IcmpRequestConfig};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::num::NonZeroU32;
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::unix::AsyncFd;
use tokio::sync::{Mutex as AsyncMutex, oneshot};

#[derive(Debug, Clone, PartialEq, Eq)]
struct SocketKey {
    is_v6: bool,
    ttl: Option<u8>,
    dont_fragment: bool,
    source_ipv4: Option<Ipv4Addr>,
    source_ipv6: Option<Ipv6Addr>,
    interface_index: Option<u32>,
}

struct EchoReplyNotice {
    reply_ip: IpAddr,
    ttl: Option<u8>,
    received_at: Instant,
}

struct PendingWaiter {
    token: Option<u64>,
    expected_ip: IpAddr,
    tx: oneshot::Sender<EchoReplyNotice>,
}

struct MultiplexSocket {
    key: SocketKey,
    icmp_id: u16,
    fd: Arc<AsyncFd<Socket>>,
    pending: Arc<Mutex<HashMap<u16, PendingWaiter>>>,
    reader_task: tokio::task::JoinHandle<()>,
}

impl Drop for MultiplexSocket {
    fn drop(&mut self) {
        self.reader_task.abort();
    }
}

pub(super) struct UnixIcmpEngine {
    seq: AtomicU16,
    token_gen: AtomicU64,
    v4_sock: AsyncMutex<Option<Arc<MultiplexSocket>>>,
    v6_sock: AsyncMutex<Option<Arc<MultiplexSocket>>>,
}

impl UnixIcmpEngine {
    pub(super) fn new() -> Self {
        Self {
            seq: AtomicU16::new(1),
            token_gen: AtomicU64::new(1),
            v4_sock: AsyncMutex::new(None),
            v6_sock: AsyncMutex::new(None),
        }
    }

    async fn get_or_create_socket(&self, key: SocketKey) -> std::io::Result<Arc<MultiplexSocket>> {
        let slot = if key.is_v6 {
            &self.v6_sock
        } else {
            &self.v4_sock
        };
        let mut guard = slot.lock().await;
        if let Some(existing) = guard.as_ref()
            && existing.key == key
        {
            return Ok(Arc::clone(existing));
        }

        let sock = create_multiplex_socket(key)?;
        let arc = Arc::new(sock);
        *guard = Some(Arc::clone(&arc));
        Ok(arc)
    }

    pub(super) async fn ping(&self, target: IpAddr, cfg: &IcmpRequestConfig) -> IcmpOutcome {
        let is_v6 = target.is_ipv6();
        let target_scope_id = cfg.target_scope_id.or(cfg.interface_index).unwrap_or(0);
        let key = SocketKey {
            is_v6,
            ttl: cfg.ttl,
            dont_fragment: cfg.dont_fragment,
            source_ipv4: if is_v6 { None } else { cfg.source_ipv4 },
            source_ipv6: if is_v6 { cfg.source_ipv6 } else { None },
            interface_index: cfg.interface_index,
        };

        let sock = match self.get_or_create_socket(key).await {
            Ok(sock) => sock,
            Err(err) if is_permission_err(&err) => {
                return ping_via_subprocess(target, cfg).await;
            }
            Err(err) => return IcmpOutcome::failure(format!("Socket error: {err}")),
        };

        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        let token = if cfg.buffer_size >= 8 {
            Some(self.token_gen.fetch_add(1, Ordering::Relaxed))
        } else {
            None
        };
        let packet = build_icmp_echo_packet(is_v6, sock.icmp_id, seq, cfg.buffer_size, token);
        let dest = match target {
            IpAddr::V4(_) => SockAddr::from(SocketAddr::new(target, 0)),
            IpAddr::V6(v6) => {
                let scope = if v6.is_unicast_link_local() {
                    target_scope_id
                } else {
                    0
                };
                SockAddr::from(SocketAddr::V6(SocketAddrV6::new(v6, 0, 0, scope)))
            }
        };

        let (tx, rx) = oneshot::channel();
        {
            let mut map = sock.pending.lock().unwrap_or_else(|e| e.into_inner());
            map.insert(
                seq,
                PendingWaiter {
                    token,
                    expected_ip: target,
                    tx,
                },
            );
        }

        let start = Instant::now();
        if let Err(err) = send_packet_async(&sock.fd, &packet, &dest).await {
            sock.pending
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&seq);
            if is_permission_err(&err) {
                return ping_via_subprocess(target, cfg).await;
            }
            return IcmpOutcome::failure(format!("Send error: {err}"));
        }

        match tokio::time::timeout(cfg.timeout, rx).await {
            Ok(Ok(notice)) => {
                let rtt_us = notice
                    .received_at
                    .saturating_duration_since(start)
                    .as_micros() as u64;
                IcmpOutcome {
                    succeeded: true,
                    status_text: "Succeeded".to_string(),
                    rtt_us: Some(rtt_us.max(1)),
                    ttl: notice.ttl,
                    reply_ip: Some(notice.reply_ip),
                }
            }
            _ => {
                sock.pending
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&seq);
                IcmpOutcome::timed_out()
            }
        }
    }
}

async fn send_packet_async(
    fd: &AsyncFd<Socket>,
    packet: &[u8],
    dest: &SockAddr,
) -> std::io::Result<usize> {
    loop {
        let mut ready = fd.writable().await?;
        match ready.try_io(|inner| inner.get_ref().send_to(packet, dest)) {
            Ok(res) => return res,
            Err(_would_block) => continue,
        }
    }
}

fn is_permission_err(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::Unsupported
    ) || matches!(
        err.raw_os_error(),
        Some(libc::EACCES | libc::EPERM | libc::EPROTONOSUPPORT)
    )
}

fn create_multiplex_socket(key: SocketKey) -> std::io::Result<MultiplexSocket> {
    let domain = if key.is_v6 {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let proto = if key.is_v6 {
        Protocol::ICMPV6
    } else {
        Protocol::ICMPV4
    };

    // Prefer unprivileged `SOCK_DGRAM` ICMP (supported on macOS and modern Linux kernels),
    // falling back to `SOCK_RAW` when capabilities allow.
    let (socket, is_raw) = match Socket::new(domain, Type::DGRAM, Some(proto)) {
        Ok(sock) => (sock, false),
        Err(dgram_err) if is_permission_err(&dgram_err) => {
            let sock = Socket::new(domain, Type::RAW, Some(proto))?;
            (sock, true)
        }
        Err(err) => return Err(err),
    };

    socket.set_nonblocking(true)?;
    configure_socket_options(&socket, &key)?;

    let icmp_id = socket
        .local_addr()
        .ok()
        .and_then(|addr| addr.as_socket())
        .map(|sa| sa.port())
        .filter(|&port| port != 0)
        .unwrap_or_else(|| (std::process::id() & 0xFFFF) as u16);

    // SAFETY: `socket` is owned exclusively inside `AsyncFd` and remains open for its lifetime.
    let async_fd = Arc::new(unsafe { AsyncFd::register(socket) }.map_err(|e| e.into_parts().1)?);
    let pending = Arc::new(Mutex::new(HashMap::new()));
    let reader_task = spawn_reply_reader(
        Arc::clone(&async_fd),
        Arc::clone(&pending),
        key.is_v6,
        is_raw,
    );

    Ok(MultiplexSocket {
        key,
        icmp_id,
        fd: async_fd,
        pending,
        reader_task,
    })
}

fn configure_socket_options(socket: &Socket, key: &SocketKey) -> std::io::Result<()> {
    if !key.is_v6 {
        let bind_ip = key.source_ipv4.unwrap_or(Ipv4Addr::UNSPECIFIED);
        socket.bind(&SockAddr::from(SocketAddr::new(IpAddr::V4(bind_ip), 0)))?;
        if let Some(nz) = key.interface_index.and_then(NonZeroU32::new)
            && let Err(err) = socket.bind_device_by_index_v4(Some(nz))
        {
            if is_permission_err(&err) {
                return Err(err);
            }
            tracing::debug!(if_index = nz.get(), error = %err, "Failed to bind ICMPv4 socket to interface");
        }
        if let Some(ttl) = key.ttl
            && let Err(err) = socket.set_ttl_v4(ttl as u32)
        {
            tracing::debug!(ttl, error = %err, "Failed to set IP_TTL on ICMPv4 socket");
        }
        if key.dont_fragment {
            set_dont_fragment_v4(socket);
        }
        enable_recv_ttl_v4(socket);
    } else {
        let bind_ip = key.source_ipv6.unwrap_or(Ipv6Addr::UNSPECIFIED);
        let scope = if bind_ip.is_unicast_link_local() {
            key.interface_index.unwrap_or(0)
        } else {
            0
        };
        socket.bind(&SockAddr::from(SocketAddr::V6(SocketAddrV6::new(
            bind_ip, 0, 0, scope,
        ))))?;
        if let Some(nz) = key.interface_index.and_then(NonZeroU32::new)
            && let Err(err) = socket.bind_device_by_index_v6(Some(nz))
        {
            if is_permission_err(&err) {
                return Err(err);
            }
            tracing::debug!(if_index = nz.get(), error = %err, "Failed to bind ICMPv6 socket to interface");
        }
        if let Some(ttl) = key.ttl
            && let Err(err) = socket.set_unicast_hops_v6(ttl as u32)
        {
            tracing::debug!(ttl, error = %err, "Failed to set IPV6_UNICAST_HOPS on ICMPv6 socket");
        }
        if key.dont_fragment {
            set_dont_fragment_v6(socket);
        }
        enable_recv_hoplimit_v6(socket);
    }
    Ok(())
}

fn spawn_reply_reader(
    fd: Arc<AsyncFd<Socket>>,
    pending: Arc<Mutex<HashMap<u16, PendingWaiter>>>,
    is_v6: bool,
    is_raw: bool,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        loop {
            let Ok(mut guard) = fd.readable().await else {
                break;
            };
            while let Ok(Ok((n, reply_ip, cmsg_ttl))) =
                guard.try_io(|inner| recv_icmp_msg(inner.get_ref(), &mut buf))
            {
                dispatch_received_packet(&pending, is_v6, is_raw, &buf[..n], reply_ip, cmsg_ttl);
            }
        }
    })
}

fn dispatch_received_packet(
    pending: &Mutex<HashMap<u16, PendingWaiter>>,
    is_v6: bool,
    is_raw: bool,
    packet: &[u8],
    reply_ip: IpAddr,
    cmsg_ttl: Option<u8>,
) {
    let recv_at = Instant::now();
    let Some((seq, token, ip_ttl)) = parse_echo_reply(is_v6, is_raw, packet) else {
        return;
    };
    let ttl = ip_ttl.or(cmsg_ttl);

    let mut map = pending.lock().unwrap_or_else(|e| e.into_inner());
    let is_match = map
        .get(&seq)
        .is_some_and(|waiter| matches_pending_waiter(waiter, token, reply_ip));
    if is_match && let Some(waiter) = map.remove(&seq) {
        let _ = waiter.tx.send(EchoReplyNotice {
            reply_ip,
            ttl,
            received_at: recv_at,
        });
    }
}

fn matches_pending_waiter(
    waiter: &PendingWaiter,
    reply_token: Option<u64>,
    reply_ip: IpAddr,
) -> bool {
    match (waiter.token, reply_token) {
        (Some(expected), Some(actual)) => expected == actual,
        _ => waiter.expected_ip == reply_ip,
    }
}

fn set_sockopt_int(socket: &Socket, level: libc::c_int, optname: libc::c_int, val: libc::c_int) {
    // SAFETY: `socket` owns a valid open fd; `val` is a valid `c_int` with exact `socklen_t` size.
    unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            level,
            optname,
            (&raw const val).cast::<libc::c_void>(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
}

fn set_dont_fragment_v4(socket: &Socket) {
    #[cfg(target_os = "linux")]
    set_sockopt_int(
        socket,
        libc::IPPROTO_IP,
        libc::IP_MTU_DISCOVER,
        libc::IP_PMTUDISC_DO,
    );
    #[cfg(target_os = "macos")]
    {
        const IP_DONTFRAG: libc::c_int = 28;
        set_sockopt_int(socket, libc::IPPROTO_IP, IP_DONTFRAG, 1);
    }
}

fn set_dont_fragment_v6(socket: &Socket) {
    #[cfg(target_os = "linux")]
    set_sockopt_int(
        socket,
        libc::IPPROTO_IPV6,
        libc::IPV6_MTU_DISCOVER,
        libc::IPV6_PMTUDISC_DO,
    );
    #[cfg(target_os = "macos")]
    {
        const IPV6_DONTFRAG: libc::c_int = 62;
        set_sockopt_int(socket, libc::IPPROTO_IPV6, IPV6_DONTFRAG, 1);
    }
}

fn enable_recv_ttl_v4(socket: &Socket) {
    set_sockopt_int(socket, libc::IPPROTO_IP, libc::IP_RECVTTL, 1);
}

fn enable_recv_hoplimit_v6(socket: &Socket) {
    set_sockopt_int(socket, libc::IPPROTO_IPV6, libc::IPV6_RECVHOPLIMIT, 1);
}

fn recv_icmp_msg(socket: &Socket, buf: &mut [u8]) -> std::io::Result<(usize, IpAddr, Option<u8>)> {
    // SAFETY: `libc::sockaddr_storage` and `libc::msghdr` are C POD structs for which all-zero is valid.
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast::<libc::c_void>(),
        iov_len: buf.len(),
    };
    let mut cbuf = [0u8; 256];
    // SAFETY: `msghdr` is zero-initialized before populating pointer/length fields below.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_name = (&raw mut storage).cast::<libc::c_void>();
    msg.msg_namelen = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    msg.msg_iov = &raw mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf.as_mut_ptr().cast::<libc::c_void>();
    msg.msg_controllen = cbuf.len() as _;

    // SAFETY: `socket` is open, and `msg` points exclusively to stack/slice buffers valid for this call.
    let n = unsafe { libc::recvmsg(socket.as_raw_fd(), &raw mut msg, 0) };
    if n < 0 {
        return Err(std::io::Error::last_os_error());
    }

    let src_ip = sockaddr_storage_to_ip(&storage, msg.msg_namelen)
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid addr"))?;
    let ttl = extract_ttl_from_cmsg(&msg);
    Ok((n as usize, src_ip, ttl))
}

pub(super) fn sockaddr_storage_to_ip(
    storage: &libc::sockaddr_storage,
    namelen: libc::socklen_t,
) -> Option<IpAddr> {
    let len = namelen as usize;
    match storage.ss_family as libc::c_int {
        libc::AF_INET if len >= std::mem::size_of::<libc::sockaddr_in>() => {
            // SAFETY: `namelen` guarantees enough bytes for `sockaddr_in`; `read_unaligned` avoids alignment UB.
            let sa = unsafe {
                std::ptr::read_unaligned(
                    (storage as *const libc::sockaddr_storage).cast::<libc::sockaddr_in>(),
                )
            };
            let bytes = u32::from_be(sa.sin_addr.s_addr).to_be_bytes();
            Some(IpAddr::V4(Ipv4Addr::from(bytes)))
        }
        libc::AF_INET6 if len >= std::mem::size_of::<libc::sockaddr_in6>() => {
            // SAFETY: `namelen` guarantees enough bytes for `sockaddr_in6`; `read_unaligned` avoids alignment UB.
            let sa = unsafe {
                std::ptr::read_unaligned(
                    (storage as *const libc::sockaddr_storage).cast::<libc::sockaddr_in6>(),
                )
            };
            Some(IpAddr::V6(Ipv6Addr::from(sa.sin6_addr.s6_addr)))
        }
        _ => None,
    }
}

pub(super) fn extract_ttl_from_cmsg(msg: &libc::msghdr) -> Option<u8> {
    if (msg.msg_flags & libc::MSG_CTRUNC) != 0 || msg.msg_control.is_null() {
        return None;
    }
    // SAFETY: pure size calculation macro for an integer cmsg payload.
    let min_cmsg_len =
        unsafe { libc::CMSG_LEN(std::mem::size_of::<libc::c_int>() as u32) as usize };
    let ctrl_start = msg.msg_control as usize;
    #[allow(clippy::unnecessary_cast)]
    // `msg_controllen` is `socklen_t` on macOS/BSD and `usize` on glibc Linux.
    let ctrl_len = msg.msg_controllen as usize;
    let ctrl_end = ctrl_start.saturating_add(ctrl_len);

    // SAFETY: `msg.msg_control` and `msg.msg_controllen` were populated by `recvmsg` over `cbuf`.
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
            let level = header.cmsg_level;
            let ty = header.cmsg_type;
            #[allow(clippy::unnecessary_cast)] // `cmsg_len` width varies across Unix targets.
            let cmsg_len = header.cmsg_len as usize;
            if is_ttl_control_msg(level, ty)
                && cmsg_len >= min_cmsg_len
                && cmsg_addr.saturating_add(cmsg_len) <= ctrl_end
            {
                let mut raw = [0u8; std::mem::size_of::<libc::c_int>()];
                // SAFETY: `cmsg_len >= min_cmsg_len` ensures `raw.len()` payload bytes fit before `ctrl_end`.
                std::ptr::copy_nonoverlapping(
                    libc::CMSG_DATA(cmsg).cast::<u8>(),
                    raw.as_mut_ptr(),
                    raw.len(),
                );
                let val = libc::c_int::from_ne_bytes(raw);
                if (0..=255).contains(&val) {
                    return Some(val as u8);
                }
            }
            cmsg = libc::CMSG_NXTHDR(msg, cmsg);
        }
    }
    None
}

fn is_ttl_control_msg(level: libc::c_int, ty: libc::c_int) -> bool {
    (level == libc::IPPROTO_IP && (ty == libc::IP_TTL || ty == libc::IP_RECVTTL))
        || (level == libc::IPPROTO_IPV6
            && (ty == libc::IPV6_HOPLIMIT || ty == libc::IPV6_RECVHOPLIMIT))
}

/// Fallback when neither `SOCK_DGRAM` nor `SOCK_RAW` ICMP sockets are permitted by OS policy.
async fn ping_via_subprocess(target: IpAddr, cfg: &IcmpRequestConfig) -> IcmpOutcome {
    let mut cmd = build_subprocess_ping_cmd(target, cfg);
    let start = Instant::now();
    match tokio::time::timeout(cfg.timeout + Duration::from_millis(500), cmd.output()).await {
        Ok(Ok(out)) if out.status.success() => {
            let text = String::from_utf8_lossy(&out.stdout);
            let rtt_us =
                parse_ping_time_us(&text).unwrap_or_else(|| start.elapsed().as_micros() as u64);
            let ttl = parse_ping_ttl(&text);
            IcmpOutcome {
                succeeded: true,
                status_text: "Succeeded".to_string(),
                rtt_us: Some(rtt_us.max(1)),
                ttl,
                reply_ip: Some(target),
            }
        }
        Ok(Ok(out)) => {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            let msg = if stderr.is_empty() {
                "Timed out".to_string()
            } else {
                stderr
            };
            IcmpOutcome::failure(msg)
        }
        _ => IcmpOutcome::timed_out(),
    }
}

pub(super) fn build_subprocess_ping_cmd(
    target: IpAddr,
    cfg: &IcmpRequestConfig,
) -> tokio::process::Command {
    #[cfg(target_os = "macos")]
    let mut cmd = tokio::process::Command::new(if target.is_ipv6() { "ping6" } else { "ping" });
    #[cfg(not(target_os = "macos"))]
    let mut cmd = tokio::process::Command::new("ping");

    // Force `C` locale so subprocess `time=` / `ttl=` output is parsed reliably on localized OSes.
    cmd.env("LC_ALL", "C");

    #[cfg(target_os = "linux")]
    {
        cmd.arg(if target.is_ipv6() { "-6" } else { "-4" });
        cmd.arg("-n").arg("-c").arg("1");
        let secs = (cfg.timeout.as_millis() as f64 / 1000.0).max(0.2);
        cmd.arg("-W").arg(format!("{secs:.2}"));
        cmd.arg("-s").arg(cfg.buffer_size.to_string());
        if let Some(ttl) = cfg.ttl {
            cmd.arg("-t").arg(ttl.to_string());
        }
        if cfg.dont_fragment {
            cmd.arg("-M").arg("do");
        }
        if let Some(iface) = cfg.source_interface.as_deref() {
            cmd.arg("-I").arg(iface);
        } else if let Some(src) = cfg.source_ipv4
            && !target.is_ipv6()
        {
            cmd.arg("-I").arg(src.to_string());
        } else if let Some(src6) = cfg.source_ipv6
            && target.is_ipv6()
        {
            cmd.arg("-I").arg(src6.to_string());
        }
    }

    #[cfg(target_os = "macos")]
    {
        // BSD `ping` does not accept `-4`, and IPv6 uses `ping6` with `-h` for hop limit.
        cmd.arg("-n").arg("-c").arg("1");
        cmd.arg("-s").arg(cfg.buffer_size.to_string());
        if target.is_ipv6() {
            if let Some(ttl) = cfg.ttl {
                cmd.arg("-h").arg(ttl.to_string());
            }
            if cfg.dont_fragment {
                cmd.arg("-m");
            }
            if let Some(src6) = cfg.source_ipv6 {
                cmd.arg("-S").arg(src6.to_string());
            }
        } else {
            cmd.arg("-W")
                .arg(cfg.timeout.as_millis().max(100).to_string());
            if let Some(ttl) = cfg.ttl {
                cmd.arg("-m").arg(ttl.to_string());
            }
            if cfg.dont_fragment {
                cmd.arg("-D");
            }
            if let Some(src) = cfg.source_ipv4 {
                cmd.arg("-S").arg(src.to_string());
            }
        }
    }

    let target_arg = match target {
        IpAddr::V6(v6) if v6.is_unicast_link_local() => {
            if let Some(iface) = cfg.source_interface.as_deref() {
                format!("{target}%{iface}")
            } else if let Some(scope) = cfg.target_scope_id {
                format!("{target}%{scope}")
            } else {
                target.to_string()
            }
        }
        _ => target.to_string(),
    };
    cmd.arg(target_arg);
    cmd
}

fn parse_ping_time_us(output: &str) -> Option<u64> {
    let idx = output.find("time=")?;
    let rest = &output[idx + 5..];
    let num_str: String = rest
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    let ms: f64 = num_str.parse().ok()?;
    Some((ms * 1000.0).round() as u64)
}

fn parse_ping_ttl(output: &str) -> Option<u8> {
    let lower = output.to_ascii_lowercase();
    let idx = lower.find("ttl=")?;
    let rest = &lower[idx + 4..];
    let num_str: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    num_str.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subprocess_ping_cmd_and_parsers_match_platform_conventions() {
        let cfg = IcmpRequestConfig {
            timeout: Duration::from_millis(900),
            buffer_size: 40,
            ttl: Some(48),
            dont_fragment: true,
            source_ipv4: None,
            source_ipv6: None,
            interface_index: None,
            source_interface: None,
            target_scope_id: None,
        };
        let v4_cmd = build_subprocess_ping_cmd(IpAddr::V4(Ipv4Addr::LOCALHOST), &cfg);
        let v4_std = v4_cmd.as_std();
        let v4_args: Vec<String> = v4_std
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(v4_std.get_program().to_string_lossy(), "ping");
        #[cfg(target_os = "macos")]
        {
            assert!(!v4_args.contains(&"-4".to_string()));
            assert!(v4_args.contains(&"-D".to_string()));
            assert!(v4_args.contains(&"-m".to_string()));
        }
        #[cfg(target_os = "linux")]
        {
            assert!(v4_args.contains(&"-4".to_string()));
            assert!(v4_args.contains(&"-M".to_string()));
            assert!(v4_args.contains(&"-t".to_string()));
        }

        let v6_cmd = build_subprocess_ping_cmd(IpAddr::V6(Ipv6Addr::LOCALHOST), &cfg);
        let v6_std = v6_cmd.as_std();
        #[cfg(target_os = "macos")]
        assert_eq!(v6_std.get_program().to_string_lossy(), "ping6");
        #[cfg(target_os = "linux")]
        assert_eq!(v6_std.get_program().to_string_lossy(), "ping");

        assert_eq!(
            parse_ping_time_us("64 bytes from 127.0.0.1: icmp_seq=1 ttl=64 time=0.452 ms"),
            Some(452)
        );
        assert_eq!(parse_ping_ttl("ttl=55 time=1.2 ms"), Some(55));
    }
}
