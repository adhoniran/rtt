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

//! Windows (`GetNameInfoW` / `GetAdaptersAddresses`) network helpers.

use super::LocalInterfaceInfo;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub(crate) fn reverse_dns_blocking(ip: IpAddr) -> Option<String> {
    use windows_sys::Win32::Networking::WinSock::{
        AF_INET, AF_INET6, GetNameInfoW, IN_ADDR, IN_ADDR_0, IN6_ADDR, IN6_ADDR_0, NI_NAMEREQD,
        SOCKADDR_IN, SOCKADDR_IN6,
    };
    let mut host_buf = [0u16; 256];
    // SAFETY: `sa` matches `SOCKADDR_IN`/`SOCKADDR_IN6` length; `host_buf` holds 256 UTF-16 code units.
    let rc = unsafe {
        match ip {
            IpAddr::V4(v4) => {
                let sa = SOCKADDR_IN {
                    sin_family: AF_INET,
                    sin_port: 0,
                    sin_addr: IN_ADDR {
                        S_un: IN_ADDR_0 {
                            S_addr: u32::from_ne_bytes(v4.octets()),
                        },
                    },
                    sin_zero: [0; 8],
                };
                GetNameInfoW(
                    (&raw const sa).cast(),
                    std::mem::size_of::<SOCKADDR_IN>() as i32,
                    host_buf.as_mut_ptr(),
                    host_buf.len() as u32,
                    std::ptr::null_mut(),
                    0,
                    NI_NAMEREQD as i32,
                )
            }
            IpAddr::V6(v6) => {
                let sa = SOCKADDR_IN6 {
                    sin6_family: AF_INET6,
                    sin6_port: 0,
                    sin6_flowinfo: 0,
                    sin6_addr: IN6_ADDR {
                        u: IN6_ADDR_0 { Byte: v6.octets() },
                    },
                    ..Default::default()
                };
                GetNameInfoW(
                    (&raw const sa).cast(),
                    std::mem::size_of::<SOCKADDR_IN6>() as i32,
                    host_buf.as_mut_ptr(),
                    host_buf.len() as u32,
                    std::ptr::null_mut(),
                    0,
                    NI_NAMEREQD as i32,
                )
            }
        }
    };
    if rc == 0 {
        let len = host_buf
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(host_buf.len());
        let s = String::from_utf16_lossy(&host_buf[..len]);
        if !s.is_empty() {
            return Some(s);
        }
    }
    None
}

pub(crate) fn collect_windows_interfaces() -> Vec<LocalInterfaceInfo> {
    use windows_sys::Win32::Foundation::ERROR_BUFFER_OVERFLOW;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST,
        GetAdaptersAddresses, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::Networking::WinSock::{
        AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6,
    };

    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    let mut size = 16_384u32;
    let mut buf: Vec<u64>;
    loop {
        buf = vec![0u64; (size as usize).div_ceil(8).max(1)];
        let ptr = buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        // SAFETY: `ptr` is writable for `buf.len() * 8` bytes and matches `&mut size`.
        let rc = unsafe {
            GetAdaptersAddresses(
                u32::from(AF_UNSPEC),
                flags,
                std::ptr::null(),
                ptr,
                &mut size,
            )
        };
        if rc == 0 {
            break;
        }
        if rc == ERROR_BUFFER_OVERFLOW && size > 0 && size <= 4 * 1024 * 1024 {
            continue;
        }
        return Vec::new();
    }

    let mut out = Vec::new();
    let mut cur = buf.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
    while !cur.is_null() {
        // SAFETY: `cur` points inside `buf` populated by `GetAdaptersAddresses`.
        let adapter = unsafe { std::ptr::read_unaligned(cur) };
        let name = read_windows_adapter_name(&adapter);
        // SAFETY: `Anonymous1.Anonymous` is active for `IP_ADAPTER_ADDRESSES_LH` populated by Win32.
        let v4_idx = unsafe { adapter.Anonymous1.Anonymous.IfIndex };
        let index = v4_idx.max(adapter.Ipv6IfIndex);
        let mut ipv4 = Vec::new();
        let mut ipv6 = Vec::new();

        let mut uaddr_ptr = adapter.FirstUnicastAddress;
        while !uaddr_ptr.is_null() {
            // SAFETY: `uaddr_ptr` walks the adapter's unicast linked list inside `buf`.
            let uaddr = unsafe { std::ptr::read_unaligned(uaddr_ptr) };
            let sa_ptr = uaddr.Address.lpSockaddr;
            let sa_len = uaddr.Address.iSockaddrLength as usize;
            if !sa_ptr.is_null() && sa_len >= std::mem::size_of::<u16>() {
                // SAFETY: `sa_ptr` holds at least `ADDRESS_FAMILY` bytes.
                let family = unsafe { std::ptr::read_unaligned(sa_ptr.cast::<u16>()) };
                if family == AF_INET && sa_len >= std::mem::size_of::<SOCKADDR_IN>() {
                    // SAFETY: `family == AF_INET` and `sa_len` verified for `SOCKADDR_IN`.
                    let sin = unsafe { std::ptr::read_unaligned(sa_ptr.cast::<SOCKADDR_IN>()) };
                    // SAFETY: `S_addr` is a 4-byte POD integer field in `IN_ADDR_0`.
                    let raw_ip = unsafe { sin.sin_addr.S_un.S_addr };
                    let ip = Ipv4Addr::from(raw_ip.to_ne_bytes());
                    if !ipv4.contains(&ip) {
                        ipv4.push(ip);
                    }
                } else if family == AF_INET6 && sa_len >= std::mem::size_of::<SOCKADDR_IN6>() {
                    // SAFETY: `family == AF_INET6` and `sa_len` verified for `SOCKADDR_IN6`.
                    let sin6 = unsafe { std::ptr::read_unaligned(sa_ptr.cast::<SOCKADDR_IN6>()) };
                    // SAFETY: `Byte` is a `[u8; 16]` POD field inside `IN6_ADDR_0`.
                    let octets = unsafe { sin6.sin6_addr.u.Byte };
                    let ip = Ipv6Addr::from(octets);
                    if !ipv6.contains(&ip) {
                        ipv6.push(ip);
                    }
                }
            }
            uaddr_ptr = uaddr.Next;
        }
        if !name.is_empty() {
            out.push(LocalInterfaceInfo {
                name,
                index,
                ipv4,
                ipv6,
            });
        }
        cur = adapter.Next;
    }
    out
}

fn read_windows_adapter_name(
    adapter: &windows_sys::Win32::NetworkManagement::IpHelper::IP_ADAPTER_ADDRESSES_LH,
) -> String {
    if !adapter.FriendlyName.is_null() {
        let mut len = 0usize;
        while len < 512 {
            // SAFETY: `FriendlyName` is a NUL-terminated UTF-16 string allocated by IpHelper.
            if unsafe { *adapter.FriendlyName.add(len) } == 0 {
                break;
            }
            len += 1;
        }
        // SAFETY: `FriendlyName` is valid for `len` `u16` elements.
        let slice = unsafe { std::slice::from_raw_parts(adapter.FriendlyName, len) };
        let name = String::from_utf16_lossy(slice);
        if !name.is_empty() {
            return name;
        }
    }
    if !adapter.AdapterName.is_null() {
        // SAFETY: `AdapterName` is a NUL-terminated ANSI string allocated by IpHelper.
        return unsafe { std::ffi::CStr::from_ptr(adapter.AdapterName.cast()) }
            .to_string_lossy()
            .into_owned();
    }
    String::new()
}
