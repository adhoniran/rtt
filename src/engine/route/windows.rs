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

//! Windows `IpHelper` (`IcmpSendEcho2` / `Icmp6SendEcho2`) TTL-incrementing Traceroute backend.

use super::{RouteConfig, RouteProbeSample};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Instant;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ICMPV6_ECHO_REPLY_LH, IP_OPTION_INFORMATION, IP_SUCCESS, IP_TTL_EXPIRED_TRANSIT,
    Icmp6CreateFile, Icmp6SendEcho2, IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho2,
    IcmpSendEcho2Ex,
};
use windows_sys::Win32::Networking::WinSock::{
    AF_INET6, IN6_ADDR, IN6_ADDR_0, SOCKADDR_IN6, SOCKADDR_IN6_0,
};

#[cfg(all(windows, target_pointer_width = "64"))]
#[repr(C)]
#[derive(Clone, Copy)]
struct Win64IcmpEchoReply {
    address: u32,
    status: u32,
    round_trip_time: u32,
    data_size: u16,
    reserved: u16,
    data_ptr32: u32,
    options_ttl: u8,
    options_tos: u8,
    options_flags: u8,
    options_size: u8,
    options_data_ptr32: u32,
}

#[cfg(not(target_pointer_width = "64"))]
use windows_sys::Win32::NetworkManagement::IpHelper::ICMP_ECHO_REPLY;

pub(super) async fn trace_hop_probe(
    target_ip: IpAddr,
    hop: u8,
    cfg: &RouteConfig,
) -> RouteProbeSample {
    let cfg_c = cfg.clone();
    match tokio::task::spawn_blocking(move || trace_hop_blocking(target_ip, hop, &cfg_c)).await {
        Ok(sample) => sample,
        Err(err) => RouteProbeSample::failure(format!("Task error: {err}")),
    }
}

fn trace_hop_blocking(target_ip: IpAddr, hop: u8, cfg: &RouteConfig) -> RouteProbeSample {
    let timeout_ms = cfg.timeout.as_millis().clamp(50, u32::MAX as u128) as u32;
    let payload = [b'r'; 32];
    let opts = IP_OPTION_INFORMATION {
        Ttl: hop,
        Tos: 0,
        Flags: 0,
        OptionsSize: 0,
        OptionsData: std::ptr::null_mut(),
    };

    match target_ip {
        IpAddr::V4(dest_v4) => {
            trace_v4_blocking(dest_v4, cfg.source_ipv4, &payload, &opts, timeout_ms)
        }
        IpAddr::V6(dest_v6) => trace_v6_blocking(
            dest_v6,
            cfg.source_ipv6,
            cfg.target_scope_id.or(cfg.interface_index),
            &payload,
            &opts,
            timeout_ms,
        ),
    }
}

struct OwnedIcmpHandle(HANDLE);
impl Drop for OwnedIcmpHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 as isize != -1 {
            // SAFETY: `self.0` was opened via `IcmpCreateFile`/`Icmp6CreateFile` and is closed once.
            unsafe {
                IcmpCloseHandle(self.0);
            }
        }
    }
}

fn trace_v4_blocking(
    dest_v4: Ipv4Addr,
    source_ipv4: Option<Ipv4Addr>,
    payload: &[u8],
    opts: &IP_OPTION_INFORMATION,
    timeout_ms: u32,
) -> RouteProbeSample {
    // SAFETY: `IcmpCreateFile` takes no parameters and returns an owned handle or INVALID_HANDLE_VALUE.
    let raw_handle = unsafe { IcmpCreateFile() };
    if raw_handle.is_null() || raw_handle as isize == -1 {
        return RouteProbeSample::failure("IcmpCreateFile failed");
    }
    let handle = OwnedIcmpHandle(raw_handle);

    #[cfg(target_pointer_width = "64")]
    let hdr_size = std::mem::size_of::<Win64IcmpEchoReply>();
    #[cfg(not(target_pointer_width = "64"))]
    let hdr_size = std::mem::size_of::<ICMP_ECHO_REPLY>();

    let mut reply_buf = vec![0u64; (hdr_size + payload.len() + 64).div_ceil(8)];
    let reply_bytes = (reply_buf.len() * std::mem::size_of::<u64>()) as u32;
    let dest_u32 = u32::from_ne_bytes(dest_v4.octets());

    let start = Instant::now();
    // SAFETY: handle and synchronous stack/heap slices remain valid until `IcmpSendEcho2*` returns.
    let count = unsafe {
        if let Some(src4) = source_ipv4 {
            IcmpSendEcho2Ex(
                handle.0,
                std::ptr::null_mut(),
                None,
                std::ptr::null(),
                u32::from_ne_bytes(src4.octets()),
                dest_u32,
                payload.as_ptr().cast(),
                payload.len() as u16,
                opts,
                reply_buf.as_mut_ptr().cast(),
                reply_bytes,
                timeout_ms,
            )
        } else {
            IcmpSendEcho2(
                handle.0,
                std::ptr::null_mut(),
                None,
                std::ptr::null(),
                dest_u32,
                payload.as_ptr().cast(),
                payload.len() as u16,
                opts,
                reply_buf.as_mut_ptr().cast(),
                reply_bytes,
                timeout_ms,
            )
        }
    };
    let elapsed_us = start.elapsed().as_micros() as u64;
    if count == 0 || (reply_bytes as usize) < hdr_size {
        return RouteProbeSample::timed_out();
    }
    let (status, rtt_ms, addr_u32) = decode_v4_trace_header(&reply_buf);
    let reply_ip = IpAddr::V4(Ipv4Addr::from(addr_u32.to_ne_bytes()));
    classify_win32_trace_status(status, rtt_ms, reply_ip, elapsed_us)
}

fn decode_v4_trace_header(reply_buf: &[u64]) -> (u32, u32, u32) {
    #[cfg(target_pointer_width = "64")]
    {
        // SAFETY: callers guarantee `reply_buf` holds at least one `Win64IcmpEchoReply`.
        let r =
            unsafe { std::ptr::read_unaligned(reply_buf.as_ptr().cast::<Win64IcmpEchoReply>()) };
        (r.status, r.round_trip_time, r.address)
    }
    #[cfg(not(target_pointer_width = "64"))]
    {
        // SAFETY: callers guarantee `reply_buf` holds at least one `ICMP_ECHO_REPLY`.
        let r = unsafe { std::ptr::read_unaligned(reply_buf.as_ptr().cast::<ICMP_ECHO_REPLY>()) };
        (r.Status, r.RoundTripTime, r.Address)
    }
}

fn trace_v6_blocking(
    dest_v6: Ipv6Addr,
    source_ipv6: Option<Ipv6Addr>,
    scope_id: Option<u32>,
    payload: &[u8],
    opts: &IP_OPTION_INFORMATION,
    timeout_ms: u32,
) -> RouteProbeSample {
    // SAFETY: `Icmp6CreateFile` takes no parameters and returns an owned handle or INVALID_HANDLE_VALUE.
    let raw_handle = unsafe { Icmp6CreateFile() };
    if raw_handle.is_null() || raw_handle as isize == -1 {
        return RouteProbeSample::failure("Icmp6CreateFile failed");
    }
    let handle = OwnedIcmpHandle(raw_handle);

    let mut src_sa = SOCKADDR_IN6 {
        sin6_family: AF_INET6,
        ..Default::default()
    };
    if let Some(src6) = source_ipv6 {
        src_sa.sin6_addr = IN6_ADDR {
            u: IN6_ADDR_0 {
                Byte: src6.octets(),
            },
        };
        if src6.is_unicast_link_local() {
            src_sa.Anonymous.sin6_scope_id = scope_id.unwrap_or(0);
        }
    }
    let dest_sa = SOCKADDR_IN6 {
        sin6_family: AF_INET6,
        sin6_addr: IN6_ADDR {
            u: IN6_ADDR_0 {
                Byte: dest_v6.octets(),
            },
        },
        Anonymous: SOCKADDR_IN6_0 {
            sin6_scope_id: if dest_v6.is_unicast_link_local() {
                scope_id.unwrap_or(0)
            } else {
                0
            },
        },
        ..Default::default()
    };

    let hdr_size = std::mem::size_of::<ICMPV6_ECHO_REPLY_LH>();
    let mut reply_buf = vec![0u64; (hdr_size + payload.len() + 64).div_ceil(8)];
    let reply_bytes = (reply_buf.len() * std::mem::size_of::<u64>()) as u32;

    let start = Instant::now();
    // SAFETY: handle and stack/heap slices remain valid until `Icmp6SendEcho2` returns.
    let count = unsafe {
        Icmp6SendEcho2(
            handle.0,
            std::ptr::null_mut(),
            None,
            std::ptr::null(),
            &src_sa,
            &dest_sa,
            payload.as_ptr().cast(),
            payload.len() as u16,
            opts,
            reply_buf.as_mut_ptr().cast(),
            reply_bytes,
            timeout_ms,
        )
    };
    let elapsed_us = start.elapsed().as_micros() as u64;
    if count == 0 || (reply_bytes as usize) < hdr_size {
        return RouteProbeSample::timed_out();
    }
    // SAFETY: `count > 0` guarantees initialized `ICMPV6_ECHO_REPLY_LH` header at start of `reply_buf`.
    let reply =
        unsafe { std::ptr::read_unaligned(reply_buf.as_ptr().cast::<ICMPV6_ECHO_REPLY_LH>()) };
    let mut bytes = [0u8; 16];
    for (i, word) in reply.Address.sin6_addr.iter().enumerate() {
        let raw = word.to_ne_bytes();
        bytes[i * 2] = raw[0];
        bytes[i * 2 + 1] = raw[1];
    }
    let reply_ip = IpAddr::V6(Ipv6Addr::from(bytes));
    classify_win32_trace_status(reply.Status, reply.RoundTripTime, reply_ip, elapsed_us)
}

pub(crate) fn classify_win32_trace_status(
    status: u32,
    rtt_ms: u32,
    reply_ip: IpAddr,
    elapsed_us: u64,
) -> RouteProbeSample {
    let rtt_us = if rtt_ms > 0 {
        u64::from(rtt_ms) * 1000
    } else {
        elapsed_us.max(1)
    };
    if status == IP_SUCCESS {
        RouteProbeSample {
            address: Some(reply_ip),
            hostname: None,
            rtt_us: Some(rtt_us),
            timed_out: false,
            error: None,
            reached: true,
        }
    } else if status == IP_TTL_EXPIRED_TRANSIT {
        RouteProbeSample {
            address: Some(reply_ip),
            hostname: None,
            rtt_us: Some(rtt_us),
            timed_out: false,
            error: None,
            reached: false,
        }
    } else if status == 11010 {
        RouteProbeSample::timed_out()
    } else {
        RouteProbeSample {
            address: Some(reply_ip),
            hostname: None,
            rtt_us: None,
            timed_out: false,
            error: Some(format!("ICMP status {status}")),
            reached: false,
        }
    }
}
