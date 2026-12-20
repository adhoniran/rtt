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

//! Windows `IpHelper` ICMP backend (`IcmpSendEcho2` / `IcmpSendEcho2Ex` / `Icmp6SendEcho2`).

use super::{IcmpOutcome, IcmpRequestConfig};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tokio::sync::Semaphore;
use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};
#[cfg(not(target_pointer_width = "64"))]
use windows_sys::Win32::NetworkManagement::IpHelper::ICMP_ECHO_REPLY;
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ICMPV6_ECHO_REPLY_LH, IP_FLAG_DF, IP_OPTION_INFORMATION, Icmp6CreateFile, Icmp6SendEcho2,
    IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho2, IcmpSendEcho2Ex,
};
use windows_sys::Win32::Networking::WinSock::{
    AF_INET6, IN6_ADDR, IN6_ADDR_0, SOCKADDR_IN6, SOCKADDR_IN6_0,
};

/// Reserve headroom inside Tokio's 512-thread blocking pool for DNS and `SendARP` calls.
const MAX_WINDOWS_BLOCKING_PROBES: usize = 256;

struct SharedIcmpHandle(HANDLE);

// SAFETY: `IcmpSendEcho2`/`IcmpSendEcho2Ex`/`Icmp6SendEcho2` support concurrent synchronous calls
// on one shared ICMP handle without mutating the handle value inside Rust.
unsafe impl Send for SharedIcmpHandle {}
// SAFETY: Concurrent shared references only pass the immutable OS handle token to thread-safe IpHelper APIs.
unsafe impl Sync for SharedIcmpHandle {}

impl Drop for SharedIcmpHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: `self.0` was created by `IcmpCreateFile`/`Icmp6CreateFile` and is closed once when the last `Arc` drops.
            unsafe {
                IcmpCloseHandle(self.0);
            }
        }
    }
}

pub(super) struct WindowsIcmpEngine {
    v4_handle: Mutex<Option<Arc<SharedIcmpHandle>>>,
    v6_handle: Mutex<Option<Arc<SharedIcmpHandle>>>,
    blocking_sem: Arc<Semaphore>,
}

impl WindowsIcmpEngine {
    pub(super) fn new() -> Self {
        Self {
            v4_handle: Mutex::new(None),
            v6_handle: Mutex::new(None),
            blocking_sem: Arc::new(Semaphore::new(MAX_WINDOWS_BLOCKING_PROBES)),
        }
    }

    fn get_or_create_handle(&self, is_v6: bool) -> Result<Arc<SharedIcmpHandle>, &'static str> {
        let slot = if is_v6 {
            &self.v6_handle
        } else {
            &self.v4_handle
        };
        let mut guard = slot.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = guard.as_ref() {
            return Ok(Arc::clone(existing));
        }

        // SAFETY: `IcmpCreateFile` and `Icmp6CreateFile` take no parameters and return an owned handle or `INVALID_HANDLE_VALUE`.
        let raw = unsafe {
            if is_v6 {
                Icmp6CreateFile()
            } else {
                IcmpCreateFile()
            }
        };
        if raw.is_null() || raw == INVALID_HANDLE_VALUE {
            return Err(if is_v6 {
                "Icmp6CreateFile failed"
            } else {
                "IcmpCreateFile failed"
            });
        }
        let shared = Arc::new(SharedIcmpHandle(raw));
        *guard = Some(Arc::clone(&shared));
        Ok(shared)
    }

    pub(super) async fn ping(&self, target: IpAddr, cfg: &IcmpRequestConfig) -> IcmpOutcome {
        let Ok(_permit) = self.blocking_sem.acquire().await else {
            return IcmpOutcome::failure("Blocking pool closed");
        };
        let handle = match self.get_or_create_handle(target.is_ipv6()) {
            Ok(handle) => handle,
            Err(err_msg) => return IcmpOutcome::failure(err_msg),
        };
        let cfg_cloned = cfg.clone();
        match tokio::task::spawn_blocking(move || ping_blocking(&handle, target, &cfg_cloned)).await
        {
            Ok(res) => res,
            Err(err) => IcmpOutcome::failure(format!("Task error: {err}")),
        }
    }
}

fn ping_blocking(
    handle: &SharedIcmpHandle,
    target: IpAddr,
    cfg: &IcmpRequestConfig,
) -> IcmpOutcome {
    let payload = vec![b'm'; cfg.buffer_size.clamp(1, 65500)];
    let timeout_ms = cfg.timeout.as_millis().clamp(50, u32::MAX as u128) as u32;
    let opts = IP_OPTION_INFORMATION {
        Ttl: cfg.ttl.unwrap_or(128),
        Tos: 0,
        Flags: if cfg.dont_fragment {
            IP_FLAG_DF as u8
        } else {
            0
        },
        OptionsSize: 0,
        OptionsData: std::ptr::null_mut(),
    };

    match target {
        IpAddr::V4(dest_v4) => ping_ipv4_blocking(
            handle.0,
            dest_v4,
            cfg.source_ipv4,
            &payload,
            &opts,
            timeout_ms,
        ),
        IpAddr::V6(dest_v6) => ping_ipv6_blocking(
            handle.0,
            dest_v6,
            cfg.source_ipv6,
            cfg.target_scope_id.or(cfg.interface_index),
            &payload,
            &opts,
            timeout_ms,
        ),
    }
}

#[cfg(target_pointer_width = "64")]
#[repr(C)]
#[derive(Clone, Copy)]
struct Win64IcmpEchoReply {
    address: u32,
    status: u32,
    round_trip_time: u32,
    data_size: u16,
    reserved: u16,
    // Win64 IpHelper writes `ICMP_ECHO_REPLY32` with 32-bit pointer offsets (`POINTER_32`).
    data_ptr32: u32,
    options_ttl: u8,
    options_tos: u8,
    options_flags: u8,
    options_size: u8,
    options_data_ptr32: u32,
}

fn ping_ipv4_blocking(
    handle: HANDLE,
    dest_v4: Ipv4Addr,
    source_ipv4: Option<Ipv4Addr>,
    payload: &[u8],
    opts: &IP_OPTION_INFORMATION,
    timeout_ms: u32,
) -> IcmpOutcome {
    #[cfg(target_pointer_width = "64")]
    let hdr_size = std::mem::size_of::<Win64IcmpEchoReply>();
    #[cfg(not(target_pointer_width = "64"))]
    let hdr_size = std::mem::size_of::<ICMP_ECHO_REPLY>();

    let reply_size = hdr_size + payload.len() + 64;
    // 8-byte aligned backing storage for the reply header and payload.
    let mut reply_buf = vec![0u64; reply_size.div_ceil(8)];
    let reply_bytes = reply_buf.len() * std::mem::size_of::<u64>();
    let dest_u32 = u32::from_ne_bytes(dest_v4.octets());

    let start = Instant::now();
    // SAFETY: `handle` is shared and valid across threads; `payload`, `opts`, and `reply_buf` stay valid synchronously.
    let count = unsafe {
        if let Some(src_v4) = source_ipv4 {
            let src_u32 = u32::from_ne_bytes(src_v4.octets());
            IcmpSendEcho2Ex(
                handle,
                std::ptr::null_mut(),
                None,
                std::ptr::null(),
                src_u32,
                dest_u32,
                payload.as_ptr().cast(),
                payload.len() as u16,
                opts,
                reply_buf.as_mut_ptr().cast(),
                reply_bytes as u32,
                timeout_ms,
            )
        } else {
            IcmpSendEcho2(
                handle,
                std::ptr::null_mut(),
                None,
                std::ptr::null(),
                dest_u32,
                payload.as_ptr().cast(),
                payload.len() as u16,
                opts,
                reply_buf.as_mut_ptr().cast(),
                reply_bytes as u32,
                timeout_ms,
            )
        }
    };

    let elapsed_us = start.elapsed().as_micros() as u64;
    if count > 0 && reply_bytes >= hdr_size {
        let (status, round_trip_ms, addr_u32, ttl) = decode_ipv4_reply_header(&reply_buf);
        if status == 0 {
            let rtt_us = if round_trip_ms > 0 {
                u64::from(round_trip_ms) * 1000
            } else {
                elapsed_us.max(1)
            };
            let reply_ip = IpAddr::V4(Ipv4Addr::from(addr_u32.to_ne_bytes()));
            return IcmpOutcome {
                succeeded: true,
                status_text: "Succeeded".to_string(),
                rtt_us: Some(rtt_us),
                ttl: Some(ttl),
                reply_ip: Some(reply_ip),
            };
        }
        return IcmpOutcome::failure(format!("ICMP error {status}"));
    }
    IcmpOutcome::timed_out()
}

fn decode_ipv4_reply_header(reply_buf: &[u64]) -> (u32, u32, u32, u8) {
    #[cfg(target_pointer_width = "64")]
    {
        // SAFETY: callers guarantee `reply_buf` holds at least `size_of::<Win64IcmpEchoReply>()` bytes.
        let reply =
            unsafe { std::ptr::read_unaligned(reply_buf.as_ptr().cast::<Win64IcmpEchoReply>()) };
        (
            reply.status,
            reply.round_trip_time,
            reply.address,
            reply.options_ttl,
        )
    }
    #[cfg(not(target_pointer_width = "64"))]
    {
        // SAFETY: callers guarantee `reply_buf` holds at least `size_of::<ICMP_ECHO_REPLY>()` bytes.
        let reply =
            unsafe { std::ptr::read_unaligned(reply_buf.as_ptr().cast::<ICMP_ECHO_REPLY>()) };
        (
            reply.Status,
            reply.RoundTripTime,
            reply.Address,
            reply.Options.Ttl,
        )
    }
}

fn ping_ipv6_blocking(
    handle: HANDLE,
    dest_v6: Ipv6Addr,
    source_ipv6: Option<Ipv6Addr>,
    scope_id: Option<u32>,
    payload: &[u8],
    opts: &IP_OPTION_INFORMATION,
    timeout_ms: u32,
) -> IcmpOutcome {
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
    let reply_size = std::mem::size_of::<ICMPV6_ECHO_REPLY_LH>() + payload.len() + 64;
    // 8-byte aligned backing storage for `ICMPV6_ECHO_REPLY_LH`.
    let mut reply_buf = vec![0u64; reply_size.div_ceil(8)];
    let reply_bytes = reply_buf.len() * std::mem::size_of::<u64>();

    let start = Instant::now();
    // SAFETY: `handle` is shared and valid across threads; address structs, `payload`, `opts`, and `reply_buf` are valid synchronously.
    let count = unsafe {
        Icmp6SendEcho2(
            handle,
            std::ptr::null_mut(),
            None,
            std::ptr::null(),
            &src_sa,
            &dest_sa,
            payload.as_ptr().cast(),
            payload.len() as u16,
            opts,
            reply_buf.as_mut_ptr().cast(),
            reply_bytes as u32,
            timeout_ms,
        )
    };

    let elapsed_us = start.elapsed().as_micros() as u64;
    if count > 0 && reply_bytes >= std::mem::size_of::<ICMPV6_ECHO_REPLY_LH>() {
        // SAFETY: `count > 0` guarantees `reply_buf` begins with an initialized `ICMPV6_ECHO_REPLY_LH`.
        let reply =
            unsafe { std::ptr::read_unaligned(reply_buf.as_ptr().cast::<ICMPV6_ECHO_REPLY_LH>()) };
        if reply.Status == 0 {
            let rtt_us = if reply.RoundTripTime > 0 {
                u64::from(reply.RoundTripTime) * 1000
            } else {
                elapsed_us.max(1)
            };
            let mut bytes = [0u8; 16];
            for (i, word) in reply.Address.sin6_addr.iter().enumerate() {
                let raw = word.to_ne_bytes();
                bytes[i * 2] = raw[0];
                bytes[i * 2 + 1] = raw[1];
            }
            return IcmpOutcome {
                succeeded: true,
                status_text: "Succeeded".to_string(),
                rtt_us: Some(rtt_us),
                ttl: None,
                reply_ip: Some(IpAddr::V6(Ipv6Addr::from(bytes))),
            };
        }
        return IcmpOutcome::failure(format!("ICMPv6 error {}", reply.Status));
    }
    IcmpOutcome::timed_out()
}

#[cfg(all(test, target_pointer_width = "64"))]
mod tests {
    use super::*;

    #[test]
    fn win64_reply_header_matches_pointer_32_layout() {
        assert_eq!(std::mem::size_of::<Win64IcmpEchoReply>(), 28);
        assert_eq!(std::mem::offset_of!(Win64IcmpEchoReply, options_ttl), 20);

        let mut buf = [0u64; 4];
        let raw = Win64IcmpEchoReply {
            address: u32::from_ne_bytes([127, 0, 0, 1]),
            status: 0,
            round_trip_time: 7,
            data_size: 32,
            reserved: 0,
            data_ptr32: 0,
            options_ttl: 128,
            options_tos: 0,
            options_flags: 0,
            options_size: 0,
            options_data_ptr32: 0,
        };
        // SAFETY: `buf` is `[u64; 4]` (32 bytes), strictly larger than 28-byte `Win64IcmpEchoReply`.
        unsafe {
            std::ptr::write_unaligned(buf.as_mut_ptr().cast::<Win64IcmpEchoReply>(), raw);
        }
        assert_eq!(
            decode_ipv4_reply_header(&buf),
            (0, 7, u32::from_ne_bytes([127, 0, 0, 1]), 128)
        );
    }
}
